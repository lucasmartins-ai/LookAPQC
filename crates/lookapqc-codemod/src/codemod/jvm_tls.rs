//! Runtime-gated JSSE TLS codemod for Java, Kotlin and Scala sources (`LPQC003`).
//!
//! Every edit is anchored to the exact call or property assignment the scanner reported and
//! touches only plain string literals. Anything the codemod cannot prove (constants, non-literal
//! arrays, interpolated strings, syntax errors, unknown APIs) is refused with a reason so the
//! caller can route the finding to `lookapqc slice` instead.

use tree_sitter::{Language, Node, Parser};

use lookapqc_core::Finding;
use lookapqc_core::walker::{FileKind, classify_path};

use crate::codemod::patch::TextEdit;

/// JVM source languages handled by this codemod.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JvmLang {
    Java,
    Kotlin,
    Scala,
}

impl JvmLang {
    /// Maps a repo-relative path to a JVM source language. Gradle Kotlin DSL manifests
    /// (`build.gradle.kts`) classify as runtime manifests and are never returned here.
    pub fn from_path(rel_path: &str) -> Option<Self> {
        match classify_path(rel_path)? {
            FileKind::Java => Some(Self::Java),
            FileKind::Kotlin => Some(Self::Kotlin),
            FileKind::Scala => Some(Self::Scala),
            _ => None,
        }
    }

    /// Human-readable language name used in refusal reasons.
    pub fn name(self) -> &'static str {
        match self {
            Self::Java => "Java",
            Self::Kotlin => "Kotlin",
            Self::Scala => "Scala",
        }
    }

    /// The embedded tree-sitter grammar for this language.
    pub fn grammar(self) -> Language {
        match self {
            Self::Java => tree_sitter_java::LANGUAGE.into(),
            Self::Kotlin => tree_sitter_kotlin_ng::LANGUAGE.into(),
            Self::Scala => tree_sitter_scala::LANGUAGE.into(),
        }
    }
}

const HYBRID_GROUP: &str = "X25519MLKEM768";
const SLICE_HINT: &str = "use `lookapqc slice` for an agent refactor";

/// The call or property assignment the scanner anchored the finding to.
struct PinSite<'t> {
    receiver: Option<Node<'t>>,
    member: String,
    args: Vec<Node<'t>>,
    /// `true` for Kotlin Java-bean property assignments (`params.namedGroups = ...`).
    is_assignment: bool,
}

/// Plans a surgical `TextEdit` for an `LPQC003` JSSE TLS pin. Never returns a no-op: every
/// case that cannot be rewritten safely is an `Err` carrying the refusal reason.
pub fn plan_edit(src: &str, finding: &Finding, lang: JvmLang) -> Result<TextEdit, String> {
    if finding.rule != "LPQC003" {
        return Err(format!(
            "{} TLS codemod only handles LPQC003, got `{}`",
            lang.name(),
            finding.rule
        ));
    }

    let mut parser = Parser::new();
    parser
        .set_language(&lang.grammar())
        .map_err(|e| format!("failed to initialize the {} grammar: {e}", lang.name()))?;
    let tree = parser
        .parse(src, None)
        .ok_or_else(|| format!("failed to parse {} AST", lang.name()))?;
    let root = tree.root_node();
    if root.has_error() {
        return Err(format!(
            "{} file contains syntax errors; refusing codemod",
            lang.name()
        ));
    }

    let node = find_site_node(root, finding, lang).ok_or_else(|| {
        format!(
            "no {} TLS call or assignment found at `{}`; {SLICE_HINT}",
            lang.name(),
            finding.primary.compact_ref()
        )
    })?;
    let site = pin_site(node, src, lang)?;

    match (site.is_assignment, site.member.as_str()) {
        (false, "setNamedGroups") | (true, "namedGroups") => {
            edit_named_groups(&site, src, lang, finding)
        }
        (false, "setProtocols" | "setEnabledProtocols")
        | (true, "protocols" | "enabledProtocols") => edit_protocols(&site, src, lang, finding),
        (false, "setProperty") => edit_system_property(&site, src, lang, finding),
        (false, "getInstance") => edit_ssl_context(&site, src, lang, finding),
        (_, member) => Err(format!(
            "`{member}` TLS pin in {} has no surgical codemod; {SLICE_HINT}",
            lang.name()
        )),
    }
}

/// Finds the call/assignment node whose span equals the finding's primary span exactly.
fn find_site_node<'t>(root: Node<'t>, finding: &Finding, lang: JvmLang) -> Option<Node<'t>> {
    let span = &finding.primary;
    let target_row = span.start_line as usize;
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        let start = node.start_position();
        let end = node.end_position();
        if start.row + 1 > target_row || end.row + 1 < target_row {
            continue;
        }
        let kind_matches = match lang {
            JvmLang::Java => node.kind() == "method_invocation",
            JvmLang::Kotlin => matches!(node.kind(), "call_expression" | "assignment"),
            JvmLang::Scala => node.kind() == "call_expression",
        };
        if kind_matches
            && start.row + 1 == target_row
            && start.column + 1 == span.start_col as usize
            && end.row + 1 == span.end_line as usize
            && end.column + 1 == span.end_col as usize
        {
            return Some(node);
        }
        let mut cursor = node.walk();
        let children: Vec<Node<'t>> = node.children(&mut cursor).collect();
        stack.extend(children.into_iter().rev());
    }
    None
}

fn pin_site<'t>(node: Node<'t>, src: &str, lang: JvmLang) -> Result<PinSite<'t>, String> {
    let unsupported = || {
        format!(
            "unsupported {} call shape at the finding span; {SLICE_HINT}",
            lang.name()
        )
    };
    match (lang, node.kind()) {
        (JvmLang::Java, _) => {
            let name = node.child_by_field_name("name").ok_or_else(unsupported)?;
            let args = node
                .child_by_field_name("arguments")
                .ok_or_else(unsupported)?;
            Ok(PinSite {
                receiver: node.child_by_field_name("object"),
                member: node_text(name, src).trim().to_string(),
                args: expr_children(args),
                is_assignment: false,
            })
        }
        (JvmLang::Kotlin, "assignment") => {
            let left = node.child_by_field_name("left").ok_or_else(unsupported)?;
            let right = node.child_by_field_name("right").ok_or_else(unsupported)?;
            let operator = src
                .get(left.end_byte()..right.start_byte())
                .unwrap_or("")
                .trim();
            if operator != "=" {
                return Err(format!(
                    "Kotlin `{operator}` compound assignment is not rewritten; {SLICE_HINT}"
                ));
            }
            let (receiver, member) = split_kotlin_callee(left, src).ok_or_else(unsupported)?;
            Ok(PinSite {
                receiver,
                member,
                args: vec![right],
                is_assignment: true,
            })
        }
        (JvmLang::Kotlin, _) => {
            let (callee, value_args) = kotlin_call_parts(node).ok_or_else(unsupported)?;
            let (receiver, member) = split_kotlin_callee(callee, src).ok_or_else(unsupported)?;
            Ok(PinSite {
                receiver,
                member,
                args: kotlin_value_args(value_args, src)?,
                is_assignment: false,
            })
        }
        (JvmLang::Scala, _) => {
            let function = node
                .child_by_field_name("function")
                .ok_or_else(unsupported)?;
            let args = node
                .child_by_field_name("arguments")
                .ok_or_else(unsupported)?;
            let (receiver, member) = match function.kind() {
                "field_expression" => (
                    function.child_by_field_name("value"),
                    function
                        .child_by_field_name("field")
                        .ok_or_else(unsupported)?,
                ),
                "identifier" => (None, function),
                _ => return Err(unsupported()),
            };
            Ok(PinSite {
                receiver,
                member: node_text(member, src).trim().to_string(),
                args: expr_children(args),
                is_assignment: false,
            })
        }
    }
}

/// Splits a Kotlin `call_expression` into its callee and `value_arguments` nodes.
fn kotlin_call_parts(node: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    let mut callee = None;
    let mut value_args = None;
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        match child.kind() {
            "value_arguments" => value_args = Some(child),
            "annotated_lambda" => return None,
            "type_arguments" => {}
            _ if callee.is_none() && !is_comment(child) => callee = Some(child),
            _ => {}
        }
    }
    Some((callee?, value_args?))
}

/// Splits a Kotlin callee or assignment target into `(receiver, member)`.
fn split_kotlin_callee<'t>(callee: Node<'t>, src: &str) -> Option<(Option<Node<'t>>, String)> {
    match callee.kind() {
        "navigation_expression" => {
            let parts = expr_children(callee);
            if parts.len() < 2 {
                return None;
            }
            let member = parts.last()?;
            Some((Some(parts[0]), node_text(*member, src).trim().to_string()))
        }
        "identifier" | "simple_identifier" => {
            Some((None, node_text(callee, src).trim().to_string()))
        }
        _ => None,
    }
}

/// Unwraps Kotlin `value_argument` nodes, refusing named and spread arguments.
fn kotlin_value_args<'t>(value_args: Node<'t>, src: &str) -> Result<Vec<Node<'t>>, String> {
    let mut out = Vec::new();
    let mut cursor = value_args.walk();
    for arg in value_args.named_children(&mut cursor) {
        if is_comment(arg) {
            continue;
        }
        let exprs = expr_children(arg);
        if arg.kind() != "value_argument"
            || exprs.len() != 1
            || node_text(arg, src).trim_start().starts_with('*')
        {
            return Err(format!(
                "named or spread Kotlin arguments are not rewritten; {SLICE_HINT}"
            ));
        }
        out.push(exprs[0]);
    }
    Ok(out)
}

/// Returns the elements of an array literal (`new String[] {...}`, `arrayOf(...)`,
/// `Array(...)`) or `None` when `node` is not a literal array construction.
fn array_literal_elements<'t>(node: Node<'t>, src: &str, lang: JvmLang) -> Option<Vec<Node<'t>>> {
    match lang {
        JvmLang::Java => {
            if node.kind() != "array_creation_expression" {
                return None;
            }
            let init = node.child_by_field_name("value")?;
            (init.kind() == "array_initializer").then(|| expr_children(init))
        }
        JvmLang::Kotlin => {
            if node.kind() != "call_expression" {
                return None;
            }
            let (callee, value_args) = kotlin_call_parts(node)?;
            let callee_txt = node_text(callee, src).trim();
            let base = callee_txt.split('<').next().unwrap_or(callee_txt).trim();
            if !matches!(base, "arrayOf" | "kotlin.arrayOf") {
                return None;
            }
            kotlin_value_args(value_args, src).ok()
        }
        JvmLang::Scala => {
            if node.kind() != "call_expression" {
                return None;
            }
            let function = node.child_by_field_name("function")?;
            let fn_txt = node_text(function, src).trim();
            let base = fn_txt.split('[').next().unwrap_or(fn_txt).trim();
            if !matches!(base, "Array" | "scala.Array") {
                return None;
            }
            node.child_by_field_name("arguments").map(expr_children)
        }
    }
}

/// Returns the body of a single-line, non-interpolated, escape-free string literal.
fn plain_string_literal(node: Node<'_>, src: &str, lang: JvmLang) -> Option<String> {
    let kind_ok = match lang {
        JvmLang::Java | JvmLang::Kotlin => node.kind() == "string_literal",
        JvmLang::Scala => node.kind() == "string",
    };
    if !kind_ok {
        return None;
    }
    let raw = node_text(node, src);
    if raw.len() < 2 || !raw.starts_with('"') || !raw.ends_with('"') || raw.starts_with("\"\"\"") {
        return None;
    }
    let body = &raw[1..raw.len() - 1];
    if body.contains(['\\', '$', '"', '\n', '\r']) {
        return None;
    }
    Some(body.to_string())
}

/// Resolves the single array-literal argument of a named-group or protocol pin.
fn literal_array_arg<'t>(
    site: &PinSite<'t>,
    src: &str,
    lang: JvmLang,
) -> Result<(Vec<Node<'t>>, Vec<String>), String> {
    let not_literal =
        || format!("argument is not an array literal of plain string literals; {SLICE_HINT}");
    let [arg] = site.args.as_slice() else {
        return Err(not_literal());
    };
    let elements = array_literal_elements(*arg, src, lang).ok_or_else(not_literal)?;
    let values = elements
        .iter()
        .map(|e| plain_string_literal(*e, src, lang))
        .collect::<Option<Vec<String>>>()
        .ok_or_else(not_literal)?;
    if values.is_empty() {
        return Err(format!("array literal is empty; {SLICE_HINT}"));
    }
    Ok((elements, values))
}

/// Returns the indentation of `byte`'s line when only whitespace precedes it on that line.
fn own_line_indent(src: &str, byte: usize) -> Option<&str> {
    let line_start = src[..byte].rfind('\n').map_or(0, |i| i + 1);
    let prefix = &src[line_start..byte];
    prefix
        .chars()
        .all(|c| c == ' ' || c == '\t')
        .then_some(prefix)
}

fn carries_hybrid_group(value: &str) -> bool {
    let upper = value.to_ascii_uppercase();
    upper.contains("MLKEM") || upper.contains("ML-KEM")
}

fn edit_named_groups(
    site: &PinSite<'_>,
    src: &str,
    lang: JvmLang,
    finding: &Finding,
) -> Result<TextEdit, String> {
    let (elements, values) = literal_array_arg(site, src, lang)?;
    if values.iter().any(|v| carries_hybrid_group(v)) {
        return Err("named-group list already contains a hybrid ML-KEM group".to_string());
    }
    let first = elements[0].start_byte();
    let replacement = match own_line_indent(src, first) {
        Some(indent) => format!("\"{HYBRID_GROUP}\",\n{indent}"),
        None => format!("\"{HYBRID_GROUP}\", "),
    };
    Ok(TextEdit {
        start_byte: first,
        end_byte: first,
        replacement,
        finding_id: finding.id.clone(),
        description: format!(
            "Prepend {HYBRID_GROUP} to the {} JSSE named-group list",
            lang.name()
        ),
    })
}

fn edit_protocols(
    site: &PinSite<'_>,
    src: &str,
    lang: JvmLang,
    finding: &Finding,
) -> Result<TextEdit, String> {
    let (elements, values) = literal_array_arg(site, src, lang)?;
    let mut has_tls12 = false;
    for value in &values {
        match value.to_ascii_lowercase().as_str() {
            "tlsv1.2" => has_tls12 = true,
            "tlsv1.3" => {
                return Err("protocol list already enables TLSv1.3".to_string());
            }
            _ => {
                return Err(format!(
                    "protocol list contains `{value}`, which this codemod does not rewrite; {SLICE_HINT}"
                ));
            }
        }
    }
    if !has_tls12 {
        return Err(format!("protocol list does not pin TLSv1.2; {SLICE_HINT}"));
    }
    let last = elements[elements.len() - 1];
    let replacement = match own_line_indent(src, last.start_byte()) {
        Some(indent) => format!(",\n{indent}\"TLSv1.3\""),
        None => ", \"TLSv1.3\"".to_string(),
    };
    Ok(TextEdit {
        start_byte: last.end_byte(),
        end_byte: last.end_byte(),
        replacement,
        finding_id: finding.id.clone(),
        description: format!("Append TLSv1.3 to the {} JSSE protocol list", lang.name()),
    })
}

fn edit_system_property(
    site: &PinSite<'_>,
    src: &str,
    lang: JvmLang,
    finding: &Finding,
) -> Result<TextEdit, String> {
    let receiver = site.receiver.map(|n| node_text(n, src).trim());
    if !matches!(receiver, Some("System" | "java.lang.System")) {
        return Err(format!(
            "`setProperty` receiver is not `System`; {SLICE_HINT}"
        ));
    }
    let [key_node, value_node] = site.args.as_slice() else {
        return Err(format!(
            "`System.setProperty` needs exactly two arguments; {SLICE_HINT}"
        ));
    };
    let key = plain_string_literal(*key_node, src, lang)
        .ok_or_else(|| format!("property key is not a plain string literal; {SLICE_HINT}"))?;
    match key.as_str() {
        "jdk.tls.namedGroups" => {}
        "jdk.tls.client.protocols" => {
            return Err(format!(
                "`jdk.tls.client.protocols` pins need a manual protocol review; {SLICE_HINT}"
            ));
        }
        other => {
            return Err(format!(
                "system property `{other}` is not a JSSE named-group pin; {SLICE_HINT}"
            ));
        }
    }
    let value = plain_string_literal(*value_node, src, lang).ok_or_else(|| {
        format!("`jdk.tls.namedGroups` value is not a plain string literal; {SLICE_HINT}")
    })?;
    if value.trim().is_empty() {
        return Err(format!(
            "`jdk.tls.namedGroups` value is empty; {SLICE_HINT}"
        ));
    }
    if carries_hybrid_group(&value) {
        return Err("`jdk.tls.namedGroups` already contains a hybrid ML-KEM group".to_string());
    }
    let insert_at = value_node.start_byte() + 1;
    Ok(TextEdit {
        start_byte: insert_at,
        end_byte: insert_at,
        replacement: format!("{HYBRID_GROUP},"),
        finding_id: finding.id.clone(),
        description: format!(
            "Prepend {HYBRID_GROUP} to the {} jdk.tls.namedGroups property",
            lang.name()
        ),
    })
}

fn edit_ssl_context(
    site: &PinSite<'_>,
    src: &str,
    lang: JvmLang,
    finding: &Finding,
) -> Result<TextEdit, String> {
    if let Some(receiver) = site.receiver.map(|n| node_text(n, src).trim())
        && receiver != "SSLContext"
        && !receiver.ends_with(".SSLContext")
    {
        return Err(format!(
            "`getInstance` receiver `{receiver}` is not SSLContext; {SLICE_HINT}"
        ));
    }
    let Some(proto_node) = site.args.first().filter(|_| site.args.len() <= 2) else {
        return Err(format!(
            "`SSLContext.getInstance` has an unexpected argument list; {SLICE_HINT}"
        ));
    };
    let proto = plain_string_literal(*proto_node, src, lang).ok_or_else(|| {
        format!("SSLContext protocol is not a plain string literal; {SLICE_HINT}")
    })?;
    if !proto.eq_ignore_ascii_case("TLSv1.2") {
        return Err(format!(
            "SSLContext protocol `{proto}` is not a TLSv1.2 pin; {SLICE_HINT}"
        ));
    }
    Ok(TextEdit {
        start_byte: proto_node.start_byte() + 1,
        end_byte: proto_node.end_byte() - 1,
        replacement: "TLS".to_string(),
        finding_id: finding.id.clone(),
        description: format!(
            "Replace the {} SSLContext TLSv1.2 pin with the TLS 1.3-capable `TLS` context",
            lang.name()
        ),
    })
}

fn is_comment(node: Node<'_>) -> bool {
    node.kind().contains("comment")
}

/// Named children of `node`, skipping comments.
fn expr_children(node: Node<'_>) -> Vec<Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .filter(|c| !is_comment(*c))
        .collect()
}

fn node_text<'a>(node: Node<'_>, src: &'a str) -> &'a str {
    node.utf8_text(src.as_bytes()).unwrap_or("")
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use lookapqc_core::{
        LookapqcConfig, ReadinessStatus, Report, Severity, SourceSpan, ThreatClass, scan_repo,
    };

    use super::*;
    use crate::codemod::patch::apply_edits_in_memory;
    use crate::codemod::{CodemodOptions, CodemodReport, run_codemod};

    const TEMURIN_27: &str = "FROM eclipse-temurin:27-jre\n";

    fn write_repo(files: &[(&str, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (rel, body) in files {
            let path = dir.path().join(rel);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, body).unwrap();
        }
        dir
    }

    fn scan_and_apply(dir: &Path) -> (Report, CodemodReport) {
        let cfg = LookapqcConfig::default();
        let report = scan_repo(dir, &cfg, None).unwrap();
        let res = run_codemod(
            dir,
            &report,
            &cfg,
            &CodemodOptions {
                apply: true,
                only: vec![],
                verify_tools: false,
            },
        )
        .unwrap();
        (report, res)
    }

    fn lpqc003_in<'r>(report: &'r Report, path: &str) -> Vec<&'r Finding> {
        report
            .findings
            .iter()
            .filter(|f| f.rule == "LPQC003" && f.primary.path == path)
            .collect()
    }

    fn line_col(src: &str, byte: usize) -> (u32, u32) {
        let before = &src[..byte];
        let line = before.matches('\n').count() + 1;
        let col = byte - before.rfind('\n').map_or(0, |i| i + 1) + 1;
        (line as u32, col as u32)
    }

    /// Builds a safe `LPQC003` finding whose span covers exactly `snippet` inside `src`.
    fn finding_at(path: &str, src: &str, snippet: &str) -> Finding {
        let start = src.find(snippet).unwrap();
        let (start_line, start_col) = line_col(src, start);
        let (end_line, end_col) = line_col(src, start + snippet.len());
        Finding {
            id: "f-jvm".into(),
            rule: "LPQC003".into(),
            severity: Severity::High,
            threat_class: ThreatClass::HndlConfidentiality,
            readiness: ReadinessStatus::BlockedByPin,
            primary: SourceSpan::new(path, start_line, end_line, start_col, end_col),
            related: vec![],
            current_alg: String::new(),
            target_alg: "X25519MLKEM768".into(),
            size_budget: None,
            safe_to_codemod: true,
            mosca_urgent: false,
            action: String::new(),
        }
    }

    fn assert_refused(path: &str, src: &str, snippet: &str, lang: JvmLang, needle: &str) {
        let finding = finding_at(path, src, snippet);
        let err = plan_edit(src, &finding, lang).unwrap_err();
        assert!(
            err.contains(needle),
            "expected refusal containing `{needle}`, got `{err}`"
        );
    }

    #[test]
    fn maps_jvm_source_paths_and_excludes_gradle_kotlin_dsl() {
        assert_eq!(JvmLang::from_path("src/A.java"), Some(JvmLang::Java));
        assert_eq!(JvmLang::from_path("src/A.kt"), Some(JvmLang::Kotlin));
        assert_eq!(JvmLang::from_path("scripts/a.kts"), Some(JvmLang::Kotlin));
        assert_eq!(JvmLang::from_path("src/A.scala"), Some(JvmLang::Scala));
        assert_eq!(JvmLang::from_path("scripts/a.sc"), Some(JvmLang::Scala));
        assert_eq!(JvmLang::from_path("build.gradle.kts"), None);
        assert_eq!(JvmLang::from_path("src/A.cs"), None);
    }

    #[test]
    fn java_codemod_rewrites_named_groups_property_protocols_and_ssl_context() {
        let path = "src/main/java/com/acme/tls/TlsConfig.java";
        let java = r#"package com.acme.tls;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;

public class TlsConfig {
    public SSLContext configure(SSLParameters params) throws Exception {
        params.setNamedGroups(new String[] {"secp256r1", "x25519"});
        params.setProtocols(new String[] {"TLSv1.2"});
        System.setProperty("jdk.tls.namedGroups", "secp256r1,x25519");
        return SSLContext.getInstance("TLSv1.2");
    }
}
"#;
        let dir = write_repo(&[("Dockerfile", TEMURIN_27), (path, java)]);
        let (report, res) = scan_and_apply(dir.path());

        let targets = lpqc003_in(&report, path);
        assert_eq!(targets.len(), 4, "{:#?}", report.findings);
        assert!(targets.iter().all(|f| f.safe_to_codemod));
        assert!(
            res.skipped_unsafe.iter().all(|s| s.rule != "LPQC003"),
            "{:#?}",
            res.skipped_unsafe
        );
        assert!(res.applied && res.verification_passed);

        let patched = fs::read_to_string(dir.path().join(path)).unwrap();
        assert!(patched.contains(
            r#"params.setNamedGroups(new String[] {"X25519MLKEM768", "secp256r1", "x25519"});"#
        ));
        assert!(patched.contains(r#"params.setProtocols(new String[] {"TLSv1.2", "TLSv1.3"});"#));
        assert!(patched.contains(
            r#"System.setProperty("jdk.tls.namedGroups", "X25519MLKEM768,secp256r1,x25519");"#
        ));
        assert!(patched.contains(r#"return SSLContext.getInstance("TLS");"#));

        let rescan = scan_repo(dir.path(), &LookapqcConfig::default(), None).unwrap();
        assert!(lpqc003_in(&rescan, path).is_empty());
    }

    #[test]
    fn java_ssl_context_codemod_passes_layer1_despite_the_new_client_hello_advisory() {
        let path = "src/main/java/com/acme/TlsConfig.java";
        let java = r#"package com.acme;

import javax.net.ssl.SSLContext;

public class TlsConfig {
    SSLContext build() throws Exception {
        return SSLContext.getInstance("TLSv1.2");
    }
}
"#;
        let dir = write_repo(&[("Dockerfile", TEMURIN_27), (path, java)]);
        let client_hello = |report: &Report| -> Vec<Finding> {
            report
                .findings
                .iter()
                .filter(|f| f.rule == "LPQC009" && f.primary.path == path)
                .cloned()
                .collect()
        };
        let (report, res) = scan_and_apply(dir.path());

        // The TLSv1.2 pin rules out a hybrid ClientHello, so no size advisory is reported yet.
        assert_eq!(lpqc003_in(&report, path).len(), 1);
        assert!(client_hello(&report).is_empty());
        assert!(res.applied && res.verification_passed, "{res:#?}");
        let patched = fs::read_to_string(dir.path().join(path)).unwrap();
        assert!(patched.contains(r#"return SSLContext.getInstance("TLS");"#));

        // Unpinning TLS 1.3 enlarges the ClientHello, which surfaces as an advisory only.
        let rescan = scan_repo(dir.path(), &LookapqcConfig::default(), None).unwrap();
        assert!(lpqc003_in(&rescan, path).is_empty());
        let advisories = client_hello(&rescan);
        assert_eq!(advisories.len(), 1, "{advisories:#?}");
        assert!(advisories[0].is_advisory());
    }

    #[test]
    fn kotlin_codemod_rewrites_property_assignments_and_keeps_multiline_layout() {
        let path = "src/main/kotlin/com/acme/tls/TlsConfig.kt";
        let kotlin = r#"package com.acme.tls

import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters

fun configure(params: SSLParameters): SSLContext {
    params.namedGroups = arrayOf(
        "secp256r1",
        "x25519",
    )
    params.protocols = arrayOf("TLSv1.2")
    System.setProperty("jdk.tls.namedGroups", "secp256r1")
    return SSLContext.getInstance("TLSv1.2")
}
"#;
        let dir = write_repo(&[("Dockerfile", TEMURIN_27), (path, kotlin)]);
        let (report, res) = scan_and_apply(dir.path());

        assert_eq!(lpqc003_in(&report, path).len(), 4, "{:#?}", report.findings);
        assert!(
            res.skipped_unsafe.iter().all(|s| s.rule != "LPQC003"),
            "{:#?}",
            res.skipped_unsafe
        );
        assert!(res.applied && res.verification_passed);

        let patched = fs::read_to_string(dir.path().join(path)).unwrap();
        assert!(patched.contains(
            "params.namedGroups = arrayOf(\n        \"X25519MLKEM768\",\n        \"secp256r1\",\n        \"x25519\",\n    )"
        ));
        assert!(patched.contains(r#"params.protocols = arrayOf("TLSv1.2", "TLSv1.3")"#));
        assert!(
            patched.contains(
                r#"System.setProperty("jdk.tls.namedGroups", "X25519MLKEM768,secp256r1")"#
            )
        );
        assert!(patched.contains(r#"return SSLContext.getInstance("TLS")"#));

        let rescan = scan_repo(dir.path(), &LookapqcConfig::default(), None).unwrap();
        assert!(lpqc003_in(&rescan, path).is_empty());
    }

    #[test]
    fn scala_codemod_rewrites_setters_property_and_ssl_context() {
        let path = "src/main/scala/com/acme/tls/TlsConfig.scala";
        let scala = r#"package com.acme.tls

import javax.net.ssl.{SSLContext, SSLParameters}

object TlsConfig {
  def configure(params: SSLParameters): SSLContext = {
    params.setNamedGroups(Array("secp256r1"))
    params.setEnabledProtocols(Array("TLSv1.2"))
    System.setProperty("jdk.tls.namedGroups", "x25519")
    SSLContext.getInstance("TLSv1.2")
  }
}
"#;
        let dir = write_repo(&[("Dockerfile", TEMURIN_27), (path, scala)]);
        let (report, res) = scan_and_apply(dir.path());

        assert_eq!(lpqc003_in(&report, path).len(), 4, "{:#?}", report.findings);
        assert!(
            res.skipped_unsafe.iter().all(|s| s.rule != "LPQC003"),
            "{:#?}",
            res.skipped_unsafe
        );
        assert!(res.applied && res.verification_passed);

        let patched = fs::read_to_string(dir.path().join(path)).unwrap();
        assert!(patched.contains(r#"params.setNamedGroups(Array("X25519MLKEM768", "secp256r1"))"#));
        assert!(patched.contains(r#"params.setEnabledProtocols(Array("TLSv1.2", "TLSv1.3"))"#));
        assert!(
            patched
                .contains(r#"System.setProperty("jdk.tls.namedGroups", "X25519MLKEM768,x25519")"#)
        );
        assert!(patched.contains(r#"SSLContext.getInstance("TLS")"#));

        let rescan = scan_repo(dir.path(), &LookapqcConfig::default(), None).unwrap();
        assert!(lpqc003_in(&rescan, path).is_empty());
    }

    #[test]
    fn refuses_non_literal_named_group_array_without_touching_disk() {
        let path = "src/main/java/com/acme/tls/Pins.java";
        let java = r#"package com.acme.tls;

import javax.net.ssl.SSLParameters;

public class Pins {
    private static final String[] GROUPS = {"secp256r1"};

    void configure(SSLParameters params) {
        params.setNamedGroups(GROUPS);
    }
}
"#;
        let dir = write_repo(&[("Dockerfile", TEMURIN_27), (path, java)]);
        let (report, res) = scan_and_apply(dir.path());

        let targets = lpqc003_in(&report, path);
        assert_eq!(targets.len(), 1, "{:#?}", report.findings);
        assert!(targets[0].safe_to_codemod);
        assert!(res.patches.is_empty() && !res.applied);
        assert!(
            res.skipped_unsafe
                .iter()
                .any(|s| s.finding_id == targets[0].id && s.reason.contains("array literal")),
            "{:#?}",
            res.skipped_unsafe
        );
        assert_eq!(fs::read_to_string(dir.path().join(path)).unwrap(), java);
    }

    #[test]
    fn refuses_build_target_only_runtime_without_touching_disk() {
        let path = "src/main/java/com/acme/tls/TlsConfig.java";
        let java = r#"package com.acme.tls;

import javax.net.ssl.SSLParameters;

public class TlsConfig {
    void configure(SSLParameters params) {
        params.setNamedGroups(new String[] {"secp256r1"});
    }
}
"#;
        let dir = write_repo(&[(".java-version", "27\n"), (path, java)]);
        let (report, res) = scan_and_apply(dir.path());

        let targets = lpqc003_in(&report, path);
        assert_eq!(targets.len(), 1, "{:#?}", report.findings);
        assert!(!targets[0].safe_to_codemod);
        assert!(res.patches.is_empty() && !res.applied);
        assert!(
            res.skipped_unsafe
                .iter()
                .any(|s| s.finding_id == targets[0].id
                    && s.reason.contains("runtime not confirmed PQC-capable")),
            "{:#?}",
            res.skipped_unsafe
        );
        assert_eq!(fs::read_to_string(dir.path().join(path)).unwrap(), java);
    }

    #[test]
    fn refuses_lists_that_already_carry_the_hybrid_group_or_tls13() {
        let java = r#"class A { void f(javax.net.ssl.SSLParameters p) {
    p.setNamedGroups(new String[] {"X25519MLKEM768", "secp256r1"});
    p.setProtocols(new String[] {"TLSv1.2", "TLSv1.3"});
} }
"#;
        assert_refused(
            "A.java",
            java,
            r#"p.setNamedGroups(new String[] {"X25519MLKEM768", "secp256r1"})"#,
            JvmLang::Java,
            "already contains",
        );
        assert_refused(
            "A.java",
            java,
            r#"p.setProtocols(new String[] {"TLSv1.2", "TLSv1.3"})"#,
            JvmLang::Java,
            "already enables TLSv1.3",
        );

        let kotlin = r#"fun f() {
    System.setProperty("jdk.tls.namedGroups", "X25519MLKEM768,secp256r1")
}
"#;
        assert_refused(
            "A.kt",
            kotlin,
            r#"System.setProperty("jdk.tls.namedGroups", "X25519MLKEM768,secp256r1")"#,
            JvmLang::Kotlin,
            "already contains",
        );
    }

    #[test]
    fn refuses_syntax_errors_interpolation_and_unsupported_pins() {
        let broken = r#"class A { void f(javax.net.ssl.SSLParameters p) {
    p.setNamedGroups(new String[] {"secp256r1"});
    int = ;
} }
"#;
        assert_refused(
            "A.java",
            broken,
            r#"p.setNamedGroups(new String[] {"secp256r1"})"#,
            JvmLang::Java,
            "syntax errors",
        );

        let kotlin = r#"fun f(p: javax.net.ssl.SSLParameters, g: String) {
    p.setNamedGroups(arrayOf("$g", "secp256r1"))
    System.setProperty("jdk.tls.client.protocols", "TLSv1.2")
}
"#;
        assert_refused(
            "A.kt",
            kotlin,
            r#"p.setNamedGroups(arrayOf("$g", "secp256r1"))"#,
            JvmLang::Kotlin,
            "plain string literal",
        );
        assert_refused(
            "A.kt",
            kotlin,
            r#"System.setProperty("jdk.tls.client.protocols", "TLSv1.2")"#,
            JvmLang::Kotlin,
            "jdk.tls.client.protocols",
        );

        let scala = r#"object A {
  val ka = javax.crypto.KeyAgreement.getInstance("ECDH")
  val ctx = SSLContext.getInstance(Proto)
}
"#;
        assert_refused(
            "A.scala",
            scala,
            r#"javax.crypto.KeyAgreement.getInstance("ECDH")"#,
            JvmLang::Scala,
            "not SSLContext",
        );
        assert_refused(
            "A.scala",
            scala,
            "SSLContext.getInstance(Proto)",
            JvmLang::Scala,
            "plain string literal",
        );
        assert_refused(
            "A.scala",
            scala,
            "val ka",
            JvmLang::Scala,
            "no Scala TLS call",
        );
    }

    #[test]
    fn plans_single_line_and_multiline_edits_in_memory() {
        let java = r#"class A { void f(javax.net.ssl.SSLParameters p) {
    p.setProtocols(new String[] {
        "TLSv1.2",
    });
} }
"#;
        let snippet = "p.setProtocols(new String[] {\n        \"TLSv1.2\",\n    })";
        let finding = finding_at("A.java", java, snippet);
        let edit = plan_edit(java, &finding, JvmLang::Java).unwrap();
        let patched = apply_edits_in_memory("A.java", java, &[edit]).unwrap();
        assert!(patched.contains(
            "p.setProtocols(new String[] {\n        \"TLSv1.2\",\n        \"TLSv1.3\",\n    });"
        ));
    }

    #[test]
    fn deeply_nested_expressions_before_the_pin_do_not_exhaust_the_stack() {
        let depth = 60_000;
        let src = format!(
            "class A {{ void f(SSLParameters p) {{ int x = {}1{}; p.setNamedGroups(new String[]{{\"x25519\"}}); }} }}\n",
            "(".repeat(depth),
            ")".repeat(depth)
        );
        let finding = finding_at("A.java", &src, "p.setNamedGroups(new String[]{\"x25519\"})");
        let outcome = std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || plan_edit(&src, &finding, JvmLang::Java).map(|e| e.replacement))
            .unwrap()
            .join()
            .expect("codemod must not overflow the stack");
        assert_eq!(outcome.unwrap(), "\"X25519MLKEM768\", ");
    }
}
