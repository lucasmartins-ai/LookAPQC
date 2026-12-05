//! Runtime-gated C# TLS codemod for `EnabledSslProtocols` pins (`LPQC003`).
//!
//! Only a plain `EnabledSslProtocols = <SslProtocols flags>` assignment (statement or object
//! initializer) whose flags are literal `Tls12` members is rewritten, by OR-ing in `Tls13` with
//! the same qualifier. `CipherSuitesPolicy` pins and every other protocol API are refused so the
//! planner can route them to an agent refactor.

use lookapqc_core::Finding;
use lookapqc_core::walker::{FileKind, classify_path};
use tree_sitter::{Node, Parser};

use crate::codemod::patch::TextEdit;

/// Returns `true` for paths the walker classifies as C# sources.
pub fn is_csharp_source(rel_path: &str) -> bool {
    matches!(classify_path(rel_path), Some(FileKind::CSharp))
}

const SLICE_HINT: &str = "use `lookapqc slice` for an agent refactor";

/// The embedded tree-sitter C# grammar.
pub fn grammar() -> tree_sitter::Language {
    tree_sitter_c_sharp::LANGUAGE.into()
}

/// Plans a surgical `TextEdit` for an `LPQC003` C# TLS protocol pin. Never returns a no-op:
/// every case that cannot be rewritten safely is an `Err` carrying the refusal reason.
pub fn plan_edit(src: &str, finding: &Finding) -> Result<TextEdit, String> {
    if finding.rule != "LPQC003" {
        return Err(format!(
            "C# TLS codemod only handles LPQC003, got `{}`",
            finding.rule
        ));
    }

    let mut parser = Parser::new();
    parser
        .set_language(&grammar())
        .map_err(|e| format!("failed to initialize the C# grammar: {e}"))?;
    let tree = parser
        .parse(src, None)
        .ok_or_else(|| "failed to parse C# AST".to_string())?;
    let root = tree.root_node();
    if root.has_error() {
        return Err("C# file contains syntax errors; refusing codemod".to_string());
    }

    let not_found = || {
        format!(
            "no C# TLS protocol assignment found at `{}`; {SLICE_HINT}",
            finding.primary.compact_ref()
        )
    };
    let node = find_site_node(root, finding).ok_or_else(not_found)?;
    if node.kind() == "object_creation_expression" {
        let type_txt = node
            .child_by_field_name("type")
            .map(|t| compact(node_text(t, src)))
            .unwrap_or_default();
        if type_txt == "CipherSuitesPolicy" || type_txt.ends_with(".CipherSuitesPolicy") {
            return Err(format!(
                "`CipherSuitesPolicy` pins have no surgical codemod and are routed to an agent refactor; {SLICE_HINT}"
            ));
        }
        return Err(not_found());
    }

    let (Some(left), Some(right)) = (
        node.child_by_field_name("left"),
        node.child_by_field_name("right"),
    ) else {
        return Err(not_found());
    };
    let left_txt = compact(node_text(left, src));
    let member = left_txt.rsplit('.').next().unwrap_or(&left_txt);
    if member != "EnabledSslProtocols" {
        return Err(format!(
            "`{member}` protocol pins are not rewritten automatically; {SLICE_HINT}"
        ));
    }
    let operator = node
        .child_by_field_name("operator")
        .map(|op| node_text(op, src).trim())
        .unwrap_or("=");
    if operator != "=" {
        return Err(format!(
            "`{operator}` compound assignment of EnabledSslProtocols is not rewritten; {SLICE_HINT}"
        ));
    }

    let allow_bare =
        compact(src).contains("usingstaticSystem.Security.Authentication.SslProtocols;");
    let mut operands = Vec::new();
    collect_flag_operands(right, src, allow_bare, 0, &mut operands).ok_or_else(|| {
        format!("EnabledSslProtocols value is not a literal SslProtocols mask; {SLICE_HINT}")
    })?;
    let mut tls12_qualifier: Option<String> = None;
    for (qualifier, flag) in &operands {
        match flag.as_str() {
            "Tls12" => {
                tls12_qualifier.get_or_insert_with(|| qualifier.clone());
            }
            "Tls13" => {
                return Err("EnabledSslProtocols already enables Tls13".to_string());
            }
            other => {
                return Err(format!(
                    "EnabledSslProtocols flag `{other}` is not rewritten; {SLICE_HINT}"
                ));
            }
        }
    }
    let qualifier = tls12_qualifier
        .ok_or_else(|| format!("EnabledSslProtocols does not pin Tls12; {SLICE_HINT}"))?;
    // A bare `Tls13` from `using static` could bind to a local, field or parameter of the same
    // name, so qualify it fully whenever the name already appears in the file, rooted at
    // `global::` so that a local or member named `System` cannot capture the qualifier either.
    let qualifier = if qualifier.is_empty() && mentions_identifier(src, "Tls13") {
        "global::System.Security.Authentication.SslProtocols.".to_string()
    } else {
        qualifier
    };

    Ok(TextEdit {
        start_byte: right.end_byte(),
        end_byte: right.end_byte(),
        replacement: format!(" | {qualifier}Tls13"),
        finding_id: finding.id.clone(),
        description: format!("OR {qualifier}Tls13 into the C# EnabledSslProtocols mask"),
    })
}

/// Finds the assignment or object creation whose span equals the finding's span exactly.
/// Iterative, so deeply nested expressions in the file cannot exhaust the stack.
fn find_site_node<'t>(root: Node<'t>, finding: &Finding) -> Option<Node<'t>> {
    let span = &finding.primary;
    let target_row = span.start_line as usize;
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        let start = node.start_position();
        let end = node.end_position();
        if start.row + 1 > target_row || end.row + 1 < target_row {
            continue;
        }
        if matches!(
            node.kind(),
            "assignment_expression" | "object_creation_expression"
        ) && start.row + 1 == target_row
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

/// Deepest `|`/parenthesis nesting accepted in a literal `SslProtocols` mask.
const MAX_MASK_DEPTH: usize = 64;

/// Flattens a `|` mask of `SslProtocols` members into `(qualifier, flag)` pairs, where the
/// qualifier keeps the operand's own prefix (`SslProtocols.`, a fully qualified name, an alias
/// or empty for `using static`). Returns `None` for anything that is not a literal member;
/// bare identifiers count only when `allow_bare` (a `using static` of `SslProtocols`) holds.
/// Masks nested deeper than `MAX_MASK_DEPTH` are refused rather than recursed into.
fn collect_flag_operands(
    node: Node<'_>,
    src: &str,
    allow_bare: bool,
    depth: usize,
    out: &mut Vec<(String, String)>,
) -> Option<()> {
    if depth > MAX_MASK_DEPTH {
        return None;
    }
    match node.kind() {
        "parenthesized_expression" => {
            let mut cursor = node.walk();
            let inner: Vec<Node<'_>> = node
                .named_children(&mut cursor)
                .filter(|c| !c.kind().contains("comment"))
                .collect();
            let [only] = inner.as_slice() else {
                return None;
            };
            collect_flag_operands(*only, src, allow_bare, depth + 1, out)
        }
        "binary_expression" => {
            let operator = node.child_by_field_name("operator")?;
            if node_text(operator, src).trim() != "|" {
                return None;
            }
            let left = node.child_by_field_name("left")?;
            let right = node.child_by_field_name("right")?;
            collect_flag_operands(left, src, allow_bare, depth + 1, out)?;
            collect_flag_operands(right, src, allow_bare, depth + 1, out)
        }
        "member_access_expression" => {
            let full = compact(node_text(node, src));
            let (owner, flag) = full.rsplit_once('.')?;
            if owner.is_empty() || flag.is_empty() {
                return None;
            }
            out.push((format!("{owner}."), flag.to_string()));
            Some(())
        }
        "identifier" if allow_bare => {
            out.push((String::new(), node_text(node, src).trim().to_string()));
            Some(())
        }
        _ => None,
    }
}

/// `true` when `ident` occurs in `src` as a whole identifier token (comments and strings
/// included, which only makes the caller more conservative).
fn mentions_identifier(src: &str, ident: &str) -> bool {
    let is_ident = |c: char| c.is_alphanumeric() || c == '_';
    src.match_indices(ident).any(|(idx, _)| {
        let before = src[..idx].chars().next_back();
        let after = src[idx + ident.len()..].chars().next();
        !before.is_some_and(is_ident) && !after.is_some_and(is_ident)
    })
}

fn compact(text: &str) -> String {
    text.chars().filter(|c| !c.is_whitespace()).collect()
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
    use crate::codemod::{CodemodOptions, CodemodReport, run_codemod};

    const ASPNET_11: &str = "FROM mcr.microsoft.com/dotnet/aspnet:11.0\n";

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
    fn finding_at(src: &str, snippet: &str) -> Finding {
        let start = src.find(snippet).unwrap();
        let (start_line, start_col) = line_col(src, start);
        let (end_line, end_col) = line_col(src, start + snippet.len());
        Finding {
            id: "f-cs".into(),
            rule: "LPQC003".into(),
            severity: Severity::High,
            threat_class: ThreatClass::HndlConfidentiality,
            readiness: ReadinessStatus::BlockedByPin,
            primary: SourceSpan::new("Tls.cs", start_line, end_line, start_col, end_col),
            related: vec![],
            current_alg: "TLSv1.2".into(),
            target_alg: "TLS 1.3 (X25519MLKEM768)".into(),
            size_budget: None,
            safe_to_codemod: true,
            mosca_urgent: false,
            action: String::new(),
        }
    }

    fn assert_refused(src: &str, snippet: &str, needle: &str) {
        let err = plan_edit(src, &finding_at(src, snippet)).unwrap_err();
        assert!(
            err.contains(needle),
            "expected refusal containing `{needle}`, got `{err}`"
        );
    }

    #[test]
    fn rewrites_initializer_assignment_and_using_static_masks() {
        let tls_path = "src/Acme.Tls/TlsSetup.cs";
        let tls = r#"using System.Net.Security;
using System.Security.Authentication;

namespace Acme.Tls;

public static class TlsSetup
{
    public static SslServerAuthenticationOptions Server() => new SslServerAuthenticationOptions
    {
        EnabledSslProtocols = SslProtocols.Tls12,
    };

    public static void Client(SslClientAuthenticationOptions opts)
    {
        opts.EnabledSslProtocols = System.Security.Authentication.SslProtocols.Tls12;
    }
}
"#;
        let static_path = "src/Acme.Tls/StaticSetup.cs";
        let static_cs = r#"using System.Net.Security;
using static System.Security.Authentication.SslProtocols;

namespace Acme.Tls;

public static class StaticSetup
{
    public static SslServerAuthenticationOptions Server() => new SslServerAuthenticationOptions
    {
        EnabledSslProtocols = Tls12
    };
}
"#;
        let dir = write_repo(&[
            ("Dockerfile", ASPNET_11),
            (tls_path, tls),
            (static_path, static_cs),
        ]);
        let (report, res) = scan_and_apply(dir.path());

        assert_eq!(
            lpqc003_in(&report, tls_path).len(),
            2,
            "{:#?}",
            report.findings
        );
        assert_eq!(
            lpqc003_in(&report, static_path).len(),
            1,
            "{:#?}",
            report.findings
        );
        assert!(
            report
                .findings
                .iter()
                .filter(|f| f.rule == "LPQC003")
                .all(|f| f.safe_to_codemod)
        );
        assert!(
            res.skipped_unsafe.iter().all(|s| s.rule != "LPQC003"),
            "{:#?}",
            res.skipped_unsafe
        );
        assert!(res.applied && res.verification_passed);

        let patched = fs::read_to_string(dir.path().join(tls_path)).unwrap();
        assert!(patched.contains("EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,"));
        assert!(patched.contains(
            "opts.EnabledSslProtocols = System.Security.Authentication.SslProtocols.Tls12 | System.Security.Authentication.SslProtocols.Tls13;"
        ));
        let patched_static = fs::read_to_string(dir.path().join(static_path)).unwrap();
        assert!(patched_static.contains("EnabledSslProtocols = Tls12 | Tls13\n"));

        let rescan = scan_repo(dir.path(), &LookapqcConfig::default(), None).unwrap();
        assert!(lpqc003_in(&rescan, tls_path).is_empty());
        assert!(lpqc003_in(&rescan, static_path).is_empty());
    }

    #[test]
    fn refuses_cipher_suites_policy_without_touching_disk() {
        let path = "src/Acme.Tls/Policy.cs";
        let cs = r#"using System.Net.Security;

namespace Acme.Tls;

public static class Policy
{
    public static CipherSuitesPolicy Build() => new CipherSuitesPolicy(new[]
    {
        TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    });
}
"#;
        let dir = write_repo(&[("Dockerfile", ASPNET_11), (path, cs)]);
        let (report, res) = scan_and_apply(dir.path());

        let targets = lpqc003_in(&report, path);
        assert_eq!(targets.len(), 1, "{:#?}", report.findings);
        assert_eq!(
            targets[0].current_alg,
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
        );
        assert!(targets[0].safe_to_codemod);
        assert!(res.patches.is_empty() && !res.applied);
        assert!(
            res.skipped_unsafe
                .iter()
                .any(|s| s.finding_id == targets[0].id && s.reason.contains("agent refactor")),
            "{:#?}",
            res.skipped_unsafe
        );
        assert_eq!(fs::read_to_string(dir.path().join(path)).unwrap(), cs);
    }

    #[test]
    fn refuses_unsafe_protocol_shapes() {
        let cs = r#"class A {
    void F(System.Net.Security.SslClientAuthenticationOptions o, System.Net.Http.HttpClientHandler h, SslProtocols configured) {
        o.EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
        o.EnabledSslProtocols = configured;
        o.EnabledSslProtocols &= SslProtocols.Tls12;
        h.SslProtocols = SslProtocols.Tls12;
        System.Net.ServicePointManager.SecurityProtocol = System.Net.SecurityProtocolType.Tls12;
    }
}
"#;
        assert_refused(
            cs,
            "o.EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13",
            "already enables Tls13",
        );
        assert_refused(
            cs,
            "o.EnabledSslProtocols = configured",
            "literal SslProtocols",
        );
        assert_refused(cs, "o.EnabledSslProtocols &= SslProtocols.Tls12", "`&=`");
        assert_refused(
            cs,
            "h.SslProtocols = SslProtocols.Tls12",
            "`SslProtocols` protocol pins",
        );
        assert_refused(
            cs,
            "System.Net.ServicePointManager.SecurityProtocol = System.Net.SecurityProtocolType.Tls12",
            "`SecurityProtocol` protocol pins",
        );
        assert_refused(cs, "void F", "no C# TLS protocol assignment");

        let broken = "class A { void F(SslClientAuthenticationOptions o) {\n    o.EnabledSslProtocols = SslProtocols.Tls12;\n    int = ;\n} }\n";
        assert_refused(
            broken,
            "o.EnabledSslProtocols = SslProtocols.Tls12",
            "syntax errors",
        );
    }

    #[test]
    fn qualifies_tls13_when_the_bare_name_is_already_taken() {
        let path = "src/Acme.Tls/Shadow.cs";
        let cs = r#"using System.Net.Security;
using static System.Security.Authentication.SslProtocols;

namespace Acme.Tls;

public static class Shadow
{
    public static SslServerAuthenticationOptions Build()
    {
        string Tls13 = "label";
        return new SslServerAuthenticationOptions
        {
            EnabledSslProtocols = Tls12
        };
    }
}
"#;
        let dir = write_repo(&[("Dockerfile", ASPNET_11), (path, cs)]);
        let (report, res) = scan_and_apply(dir.path());
        assert_eq!(lpqc003_in(&report, path).len(), 1, "{:#?}", report.findings);
        assert!(res.applied, "{:#?}", res.skipped_unsafe);
        let written = fs::read_to_string(dir.path().join(path)).unwrap();
        assert!(
            written.contains(
                "EnabledSslProtocols = Tls12 | global::System.Security.Authentication.SslProtocols.Tls13"
            ),
            "{written}"
        );
    }

    #[test]
    fn deeply_nested_expressions_before_the_pin_do_not_exhaust_the_stack() {
        let depth = 60_000;
        let src = format!(
            "class A {{ object F() {{ var x = {}1{}; return new SslServerAuthenticationOptions {{ EnabledSslProtocols = SslProtocols.Tls12 }}; }} }}\n",
            "(".repeat(depth),
            ")".repeat(depth)
        );
        let finding = finding_at(&src, "EnabledSslProtocols = SslProtocols.Tls12");
        let outcome = std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || plan_edit(&src, &finding).map(|e| e.replacement))
            .unwrap()
            .join()
            .expect("codemod must not overflow the stack");
        assert_eq!(outcome.unwrap(), " | SslProtocols.Tls13");
    }
}
