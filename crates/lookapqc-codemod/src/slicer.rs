use std::collections::BTreeSet;
use std::fmt::Write;
use std::path::Path;

use serde::{Deserialize, Serialize};
use tree_sitter::{Node, Parser};

use lookapqc_core::{
    Finding, LookapqcConfig, ReadinessStatus, Report, SizeBudgetKind, ThreatClass,
};

use crate::codemod::csharp_tls;
use crate::codemod::jvm_tls::JvmLang;
use crate::codemod::patch::read_repo_file_utf8;
use crate::error::RemediateError;
use crate::planner;

const FORBIDDEN_DRAFT_IDENTIFIERS: &[&str] = &[
    "Kyber512",
    "Kyber768",
    "Kyber1024",
    "Dilithium2",
    "Dilithium3",
    "Dilithium5",
    "SPHINCS+",
    "Falcon-512",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SliceRange {
    pub start_line: u32,
    pub end_line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SliceBudgetConstraint {
    pub kind: SizeBudgetKind,
    pub projected_bytes: usize,
    pub limit_bytes: usize,
    pub required_min_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SliceInvariants {
    pub target_algorithm: String,
    pub forbidden_identifiers: Vec<String>,
    pub preserve_classical_fallback: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub byte_budget_constraints: Option<SliceBudgetConstraint>,
    pub target_api_hint: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SliceMetrics {
    pub full_file_bytes: usize,
    pub slice_bytes: usize,
    pub estimated_full_tokens: usize,
    pub estimated_slice_tokens: usize,
    pub reduction_pct: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RefactorSlice {
    pub schema_version: String,
    pub finding_id: String,
    pub rule: String,
    pub readiness: ReadinessStatus,
    pub threat_class: ThreatClass,
    pub file: String,
    pub slice_range: SliceRange,
    pub redacted: bool,
    pub imports: Vec<String>,
    pub local_constants: Vec<String>,
    pub code: String,
    pub related_evidence: Vec<String>,
    pub invariants: SliceInvariants,
    pub metrics: SliceMetrics,
}

/// Extracts a minimal AST/block refactor slice + PQC invariants for `finding_id`.
pub fn extract_slice(
    repo_root: &Path,
    report: &Report,
    _config: &LookapqcConfig,
    finding_id: &str,
) -> Result<RefactorSlice, RemediateError> {
    let finding = report
        .findings
        .iter()
        .find(|f| f.id == finding_id)
        .ok_or_else(|| RemediateError::FindingNotFound {
            id: finding_id.to_string(),
        })?;

    let rel_path = &finding.primary.path;
    let raw_text = read_repo_file_utf8(repo_root, rel_path)?;
    let full_file_bytes = raw_text.len();

    // SECRET-HANDLING INVARIANT: Never return raw bytes or PEM body of private keys.
    if is_private_key_surface(rel_path, &raw_text) {
        let code = "[REDACTED PRIVATE KEY FILE]".to_string();
        let metrics = compute_metrics(full_file_bytes, &[], &[], &code);
        return Ok(RefactorSlice {
            schema_version: "1.0".to_string(),
            finding_id: finding.id.clone(),
            rule: finding.rule.clone(),
            readiness: finding.readiness,
            threat_class: finding.threat_class,
            file: rel_path.clone(),
            slice_range: SliceRange {
                start_line: finding.primary.start_line,
                end_line: finding.primary.end_line,
            },
            redacted: true,
            imports: Vec::new(),
            local_constants: Vec::new(),
            code,
            related_evidence: finding.related.iter().map(|s| s.compact_ref()).collect(),
            invariants: build_invariants(finding),
            metrics,
        });
    }

    let target_line = finding.primary.start_line;
    let extracted = extract_surface_slice(rel_path, &raw_text, target_line);
    let metrics = compute_metrics(
        full_file_bytes,
        &extracted.imports,
        &extracted.local_constants,
        &extracted.code,
    );

    Ok(RefactorSlice {
        schema_version: "1.0".to_string(),
        finding_id: finding.id.clone(),
        rule: finding.rule.clone(),
        readiness: finding.readiness,
        threat_class: finding.threat_class,
        file: rel_path.clone(),
        slice_range: extracted.range,
        redacted: false,
        imports: extracted.imports,
        local_constants: extracted.local_constants,
        code: extracted.code,
        related_evidence: finding.related.iter().map(|s| s.compact_ref()).collect(),
        invariants: build_invariants(finding),
        metrics,
    })
}

/// Extracts minimal refactor slices for every `slice_ready` step in the deterministic `MigrationPlan`.
pub fn extract_all_agent_slices(
    repo_root: &Path,
    report: &Report,
    config: &LookapqcConfig,
) -> Result<Vec<RefactorSlice>, RemediateError> {
    let plan = planner::build_plan(report, config);
    let mut slices = Vec::new();
    for step in &plan.steps {
        if step.slice_ready {
            slices.push(extract_slice(repo_root, report, config, &step.finding_id)?);
        }
    }
    Ok(slices)
}

pub fn render_slice_json(slice: &RefactorSlice) -> Result<String, RemediateError> {
    serde_json::to_string_pretty(slice).map_err(|err| RemediateError::Io {
        path: std::path::PathBuf::from("refactor-slice.json"),
        source: std::io::Error::other(err.to_string()),
    })
}

pub fn render_slices_json(slices: &[RefactorSlice]) -> Result<String, RemediateError> {
    serde_json::to_string_pretty(slices).map_err(|err| RemediateError::Io {
        path: std::path::PathBuf::from("refactor-slices.json"),
        source: std::io::Error::other(err.to_string()),
    })
}

pub fn render_slice_terminal(slices: &[RefactorSlice], no_color: bool) -> String {
    let mut out = String::new();
    let bold = if no_color { "" } else { "\x1b[1m" };
    let reset = if no_color { "" } else { "\x1b[0m" };
    let cyan = if no_color { "" } else { "\x1b[36m" };

    if slices.is_empty() {
        let _ = writeln!(out, "{bold}LookAPQC Refactor Slices{reset}\n  (none)");
        return out;
    }

    for (idx, s) in slices.iter().enumerate() {
        if idx > 0 {
            let _ = writeln!(out, "\n---");
        }
        let _ = writeln!(
            out,
            "{bold}Slice {} ({}) — {}:{}-{}{reset} | tokens: {} -> {} ({cyan}-{:.1}%{reset})",
            s.finding_id,
            s.rule,
            s.file,
            s.slice_range.start_line,
            s.slice_range.end_line,
            s.metrics.estimated_full_tokens,
            s.metrics.estimated_slice_tokens,
            s.metrics.reduction_pct
        );
        let _ = writeln!(
            out,
            "  target={}  hint={}",
            s.invariants.target_algorithm, s.invariants.target_api_hint
        );
        if let Some(ref budget) = s.invariants.byte_budget_constraints {
            let _ = writeln!(
                out,
                "  budget[{}]: projected={} B, current_limit={} B, required_min={} B",
                budget.kind.as_str(),
                budget.projected_bytes,
                budget.limit_bytes,
                budget.required_min_bytes
            );
        }
        if !s.imports.is_empty() {
            let _ = writeln!(out, "  imports:");
            for imp in &s.imports {
                let _ = writeln!(out, "    {imp}");
            }
        }
        if !s.local_constants.is_empty() {
            let _ = writeln!(out, "  constants:");
            for c in &s.local_constants {
                let _ = writeln!(out, "    {c}");
            }
        }
        let _ = writeln!(out, "  code:\n{}", indent_lines(&s.code, "    "));
    }

    out
}

fn indent_lines(text: &str, prefix: &str) -> String {
    text.lines()
        .map(|l| format!("{prefix}{l}"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn is_private_key_surface(rel_path: &str, text: &str) -> bool {
    rel_path.to_ascii_lowercase().ends_with(".key")
        || (text.contains("BEGIN ") && text.contains("PRIVATE KEY"))
}

struct ExtractedRaw {
    range: SliceRange,
    imports: Vec<String>,
    local_constants: Vec<String>,
    code: String,
}

fn extract_surface_slice(rel_path: &str, text: &str, target_line: u32) -> ExtractedRaw {
    let lower = rel_path.to_ascii_lowercase();
    if let Some((flavor, language)) = MemberFlavor::from_path(rel_path) {
        if let Some(res) = extract_member_slice(text, target_line, language, flavor) {
            return res;
        }
    } else if lower.ends_with(".ts")
        || lower.ends_with(".tsx")
        || lower.ends_with(".mts")
        || lower.ends_with(".cts")
        || lower.ends_with(".js")
        || lower.ends_with(".jsx")
        || lower.ends_with(".mjs")
        || lower.ends_with(".cjs")
    {
        let lang = if lower.ends_with(".tsx") {
            tree_sitter_typescript::LANGUAGE_TSX.into()
        } else if lower.ends_with(".ts") || lower.ends_with(".mts") || lower.ends_with(".cts") {
            tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()
        } else {
            tree_sitter_javascript::LANGUAGE.into()
        };
        if let Some(res) = extract_ast_slice(text, target_line, lang, AstFlavor::TsJs) {
            return res;
        }
    } else if lower.ends_with(".go") {
        if let Some(res) = extract_ast_slice(
            text,
            target_line,
            tree_sitter_go::LANGUAGE.into(),
            AstFlavor::Go,
        ) {
            return res;
        }
    } else if lower.ends_with(".py") {
        if let Some(res) = extract_ast_slice(
            text,
            target_line,
            tree_sitter_python::LANGUAGE.into(),
            AstFlavor::Python,
        ) {
            return res;
        }
    } else if lower.ends_with(".prisma") {
        if let Some(res) = extract_prisma_model_slice(text, target_line) {
            return res;
        }
    } else if lower.ends_with(".sql") {
        if let Some(res) = extract_sql_statement_slice(text, target_line) {
            return res;
        }
    } else if lower.ends_with("nginx.conf")
        || lower.ends_with(".conf")
        || lower.ends_with("caddyfile")
        || lower.contains("caddyfile.")
        || lower.ends_with(".caddy")
    {
        if let Some(res) = extract_brace_block_slice(text, target_line) {
            return res;
        }
    } else if lower.ends_with(".tf") {
        if let Some(res) = extract_terraform_resource_slice(text, target_line) {
            return res;
        }
    } else if lower.ends_with("envoy.yaml")
        || lower.ends_with("envoy.yml")
        || lower.contains("/envoy/")
        || lower.starts_with("envoy/")
    {
        if let Some(res) = extract_yaml_subtree_slice(text, target_line) {
            return res;
        }
    } else if lower.ends_with("sshd_config") {
        return extract_sshd_slice(text, target_line);
    } else if lower.contains("dockerfile") {
        return extract_dockerfile_stage_slice(text, target_line);
    }

    fallback_window_slice(text, target_line, 15)
}

#[derive(Clone, Copy)]
enum AstFlavor {
    TsJs,
    Go,
    Python,
}

fn extract_ast_slice(
    text: &str,
    target_line: u32,
    language: tree_sitter::Language,
    flavor: AstFlavor,
) -> Option<ExtractedRaw> {
    let mut parser = Parser::new();
    parser.set_language(&language).ok()?;
    let tree = parser.parse(text, None)?;
    let root = tree.root_node();

    let row = target_line.saturating_sub(1) as usize;
    let leaf = deepest_node_on_row(root, row)?;
    let scope_node = find_enclosing_scope(leaf, flavor)?;

    let start_line = (scope_node.start_position().row + 1) as u32;
    let end_line = (scope_node.end_position().row + 1) as u32;
    let code = slice_lines_inclusive(text, start_line, end_line);

    let (imports, local_constants) = collect_referenced_context(root, text, &code, flavor);

    Some(ExtractedRaw {
        range: SliceRange {
            start_line,
            end_line,
        },
        imports,
        local_constants,
        code,
    })
}

/// JVM and C# grammars, whose slices are member-scoped: the enclosing method (fallback: the
/// enclosing type) plus the imports/usings and the immutable fields it references.
#[derive(Clone, Copy)]
enum MemberFlavor {
    Java,
    Kotlin,
    Scala,
    CSharp,
}

impl MemberFlavor {
    fn from_path(rel_path: &str) -> Option<(Self, tree_sitter::Language)> {
        if let Some(lang) = JvmLang::from_path(rel_path) {
            let flavor = match lang {
                JvmLang::Java => Self::Java,
                JvmLang::Kotlin => Self::Kotlin,
                JvmLang::Scala => Self::Scala,
            };
            return Some((flavor, lang.grammar()));
        }
        csharp_tls::is_csharp_source(rel_path).then(|| (Self::CSharp, csharp_tls::grammar()))
    }

    /// Method-level scopes; the walk for context never descends into one.
    fn member_kinds(self) -> &'static [&'static str] {
        match self {
            Self::Java => &[
                "method_declaration",
                "constructor_declaration",
                "compact_constructor_declaration",
                "static_initializer",
            ],
            Self::Kotlin => &[
                "function_declaration",
                "secondary_constructor",
                "anonymous_initializer",
            ],
            Self::Scala => &["function_definition"],
            Self::CSharp => &[
                "method_declaration",
                "constructor_declaration",
                "destructor_declaration",
                "operator_declaration",
                "conversion_operator_declaration",
                "property_declaration",
                "indexer_declaration",
            ],
        }
    }

    /// Type-level scopes used when the finding sits outside any method.
    fn type_kinds(self) -> &'static [&'static str] {
        match self {
            Self::Java => &[
                "class_declaration",
                "interface_declaration",
                "enum_declaration",
                "record_declaration",
            ],
            Self::Kotlin => &[
                "class_declaration",
                "object_declaration",
                "companion_object",
            ],
            Self::Scala => &[
                "class_definition",
                "object_definition",
                "trait_definition",
                "enum_definition",
            ],
            Self::CSharp => &[
                "class_declaration",
                "struct_declaration",
                "record_declaration",
                "interface_declaration",
            ],
        }
    }

    fn import_kinds(self) -> &'static [&'static str] {
        match self {
            Self::Java | Self::Scala => &["import_declaration"],
            Self::Kotlin => &["import", "import_header"],
            Self::CSharp => &["using_directive"],
        }
    }

    fn constant_kinds(self) -> &'static [&'static str] {
        match self {
            Self::Java => &["field_declaration", "constant_declaration"],
            Self::Kotlin => &["property_declaration"],
            Self::Scala => &["val_definition"],
            Self::CSharp => &["field_declaration"],
        }
    }
}

fn extract_member_slice(
    text: &str,
    target_line: u32,
    language: tree_sitter::Language,
    flavor: MemberFlavor,
) -> Option<ExtractedRaw> {
    let mut parser = Parser::new();
    parser.set_language(&language).ok()?;
    let tree = parser.parse(text, None)?;
    let root = tree.root_node();

    let row = target_line.saturating_sub(1) as usize;
    let leaf = deepest_node_on_row(root, row)?;
    let scope_node = find_member_or_type_scope(leaf, flavor)?;

    let start_line = (scope_node.start_position().row + 1) as u32;
    let end_line = (scope_node.end_position().row + 1) as u32;
    let code = slice_lines_inclusive(text, start_line, end_line);
    let (imports, local_constants) = collect_member_context(root, text, scope_node, &code, flavor);

    Some(ExtractedRaw {
        range: SliceRange {
            start_line,
            end_line,
        },
        imports,
        local_constants,
        code,
    })
}

fn find_member_or_type_scope<'a>(mut node: Node<'a>, flavor: MemberFlavor) -> Option<Node<'a>> {
    let mut nearest_type = None;
    loop {
        let kind = node.kind();
        if flavor.member_kinds().contains(&kind) {
            return Some(node);
        }
        if nearest_type.is_none() && flavor.type_kinds().contains(&kind) {
            nearest_type = Some(node);
        }
        match node.parent() {
            Some(parent) => node = parent,
            None => return nearest_type,
        }
    }
}

/// Collects the imports/usings and immutable fields declared outside `scope` that the slice
/// references. Iterative so deeply nested types cannot exhaust the stack; never descends into
/// another method body, so locals are never reported as constants.
fn collect_member_context(
    root: Node<'_>,
    src: &str,
    scope: Node<'_>,
    scope_code: &str,
    flavor: MemberFlavor,
) -> (Vec<String>, Vec<String>) {
    let mut imports = BTreeSet::new();
    let mut consts = BTreeSet::new();
    let scope_range = scope.byte_range();

    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        let range = node.byte_range();
        if range.start >= scope_range.start && range.end <= scope_range.end {
            continue;
        }
        let kind = node.kind();
        if flavor.import_kinds().contains(&kind) {
            let stmt = node_text(node, src).trim();
            let keep = match import_bound_names(stmt, flavor) {
                None => true,
                Some(names) => names.iter().any(|n| contains_identifier(scope_code, n)),
            };
            if keep {
                imports.insert(stmt.to_string());
            }
            continue;
        }
        // Method bodies and free-standing blocks (initializers, block arguments) hold locals the
        // scope cannot see, unless they enclose it (a Scala `locally { import …; object … }`).
        let encloses_scope = range.start <= scope_range.start && range.end >= scope_range.end;
        if !encloses_scope && (flavor.member_kinds().contains(&kind) || kind == "block") {
            continue;
        }
        if flavor.constant_kinds().contains(&kind) {
            let names = immutable_field_names(node, src, flavor);
            if names.iter().any(|n| contains_identifier(scope_code, n)) {
                consts.insert(node_text(node, src).trim().to_string());
            }
            continue;
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }

    (imports.into_iter().collect(), consts.into_iter().collect())
}

/// Names an import or using directive binds. `None` means it brings a whole namespace or a
/// wildcard into scope, which cannot be matched by name, so it is always kept.
fn import_bound_names(stmt: &str, flavor: MemberFlavor) -> Option<Vec<String>> {
    let body = stmt.trim().trim_end_matches(';');
    let mut tokens = body.split_whitespace().peekable();
    match flavor {
        MemberFlavor::Java => {
            tokens.next();
            if tokens.peek() == Some(&"static") {
                tokens.next();
            }
            let path: String = tokens.collect();
            if path.ends_with('*') {
                return None;
            }
            Some(vec![last_path_segment(&path)])
        }
        MemberFlavor::Kotlin => {
            tokens.next();
            let rest: Vec<&str> = tokens.collect();
            if let Some(pos) = rest.iter().position(|t| *t == "as") {
                return rest
                    .get(pos + 1)
                    .map(|alias| vec![alias.trim_matches('`').to_string()]);
            }
            let path: String = rest.concat();
            if path.ends_with('*') {
                return None;
            }
            Some(vec![last_path_segment(&path)])
        }
        MemberFlavor::Scala => scala_import_bound_names(body.strip_prefix("import")?.trim()),
        MemberFlavor::CSharp => {
            let rest = body.trim_start_matches("global").trim_start();
            let rest = rest.strip_prefix("using").unwrap_or(rest);
            rest.split_once('=').map(|(alias, _)| {
                let alias = alias.split_whitespace().last().unwrap_or("");
                vec![alias.to_string()]
            })
        }
    }
}

fn scala_import_bound_names(exprs: &str) -> Option<Vec<String>> {
    let normalized = exprs.split_whitespace().collect::<Vec<_>>().join(" ");
    let exprs = normalized.as_str();
    let mut names = Vec::new();
    let mut wildcard = false;
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut parts = Vec::new();
    for (idx, ch) in exprs.char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(&exprs[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(&exprs[start..]);

    let mut bind = |selector: &str, names: &mut Vec<String>| {
        let selector = selector.trim();
        let renamed = selector
            .split_once("=>")
            .or_else(|| selector.split_once('\u{21d2}'))
            .or_else(|| selector.split_once(" as "))
            .map(|(_, to)| to.trim());
        match renamed {
            Some("_") => {}
            Some(to) => names.push(to.trim_matches('`').to_string()),
            None if selector == "_"
                || selector == "*"
                || selector == "given"
                || selector.starts_with("given ") =>
            {
                wildcard = true;
            }
            None if !selector.is_empty() => names.push(selector.trim_matches('`').to_string()),
            None => {}
        }
    };

    for part in parts {
        let part = part.trim();
        if let Some(open) = part.find('{') {
            let close = part.rfind('}').unwrap_or(part.len());
            for selector in part.get(open + 1..close).unwrap_or("").split(',') {
                bind(selector, &mut names);
            }
        } else {
            let last = match part.split_once(" as ") {
                Some((path, alias)) => format!("{} => {alias}", last_path_segment(path)),
                None => last_path_segment(part),
            };
            bind(&last, &mut names);
        }
    }
    if wildcard { None } else { Some(names) }
}

fn last_path_segment(path: &str) -> String {
    path.rsplit('.')
        .next()
        .unwrap_or(path)
        .trim()
        .trim_matches('`')
        .to_string()
}

/// Names declared by an immutable field with an initializer (`final`, `const`/`readonly`,
/// `val`); empty for anything mutable or uninitialized.
fn immutable_field_names(node: Node<'_>, src: &str, flavor: MemberFlavor) -> Vec<String> {
    let mut names = Vec::new();
    let mut cursor = node.walk();
    match flavor {
        MemberFlavor::Java => {
            let is_final = node.kind() == "constant_declaration"
                || node.children(&mut cursor).any(|ch| {
                    ch.kind() == "modifiers"
                        && node_text(ch, src).split_whitespace().any(|t| t == "final")
                });
            if !is_final {
                return names;
            }
            for decl in node.named_children(&mut cursor) {
                if decl.kind() == "variable_declarator"
                    && decl.child_by_field_name("value").is_some()
                    && let Some(name) = decl.child_by_field_name("name")
                {
                    names.push(node_text(name, src).to_string());
                }
            }
        }
        MemberFlavor::Kotlin => {
            let is_val = node.children(&mut cursor).any(|ch| ch.kind() == "val");
            let has_init = node.children(&mut cursor).any(|ch| ch.kind() == "=");
            if !is_val || !has_init {
                return names;
            }
            for decl in node.named_children(&mut cursor) {
                if decl.kind() == "variable_declaration" {
                    let mut dc = decl.walk();
                    if let Some(id) = decl
                        .named_children(&mut dc)
                        .find(|ch| ch.kind() == "identifier")
                    {
                        names.push(node_text(id, src).to_string());
                    }
                }
            }
        }
        MemberFlavor::Scala => {
            if node.child_by_field_name("value").is_none() {
                return names;
            }
            if let Some(pattern) = node.child_by_field_name("pattern") {
                match pattern.kind() {
                    "identifier" => names.push(node_text(pattern, src).to_string()),
                    "identifiers" => {
                        let mut pc = pattern.walk();
                        for id in pattern.named_children(&mut pc) {
                            if id.kind() == "identifier" {
                                names.push(node_text(id, src).to_string());
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        MemberFlavor::CSharp => {
            let immutable = node.children(&mut cursor).any(|ch| {
                ch.kind() == "modifier" && matches!(node_text(ch, src), "const" | "readonly")
            });
            if !immutable {
                return names;
            }
            for decl_list in node.named_children(&mut cursor) {
                if decl_list.kind() != "variable_declaration" {
                    continue;
                }
                let mut lc = decl_list.walk();
                for decl in decl_list.named_children(&mut lc) {
                    if decl.kind() != "variable_declarator" {
                        continue;
                    }
                    let mut dc = decl.walk();
                    let has_init = decl.children(&mut dc).any(|ch| ch.kind() == "=");
                    let name = decl
                        .child_by_field_name("name")
                        .or_else(|| decl.named_child(0).filter(|n| n.kind() == "identifier"));
                    if has_init && let Some(name) = name {
                        names.push(node_text(name, src).to_string());
                    }
                }
            }
        }
    }
    names
}

/// The first leaf (in source order) on `target_row`. Iterative, so deeply nested expressions
/// cannot exhaust the stack.
fn deepest_node_on_row<'a>(node: Node<'a>, target_row: usize) -> Option<Node<'a>> {
    let covers =
        |n: Node<'_>| n.start_position().row <= target_row && target_row <= n.end_position().row;
    if !covers(node) {
        return None;
    }
    let mut current = node;
    loop {
        let mut cursor = current.walk();
        let next = current.children(&mut cursor).find(|child| covers(*child));
        match next {
            Some(child) => current = child,
            None => return Some(current),
        }
    }
}

fn find_enclosing_scope<'a>(mut node: Node<'a>, flavor: AstFlavor) -> Option<Node<'a>> {
    loop {
        let kind = node.kind();
        let is_scope = match flavor {
            AstFlavor::TsJs => matches!(
                kind,
                "function_declaration"
                    | "generator_function_declaration"
                    | "method_definition"
                    | "export_statement"
                    | "lexical_declaration"
                    | "variable_statement"
                    | "class_declaration"
            ),
            AstFlavor::Go => matches!(
                kind,
                "function_declaration"
                    | "method_declaration"
                    | "const_declaration"
                    | "var_declaration"
            ),
            AstFlavor::Python => matches!(
                kind,
                "decorated_definition" | "function_definition" | "class_definition"
            ),
        };
        if is_scope {
            // If a function is wrapped in `export_statement` or `decorated_definition`, prefer the outer wrapper.
            if let Some(parent) = node.parent()
                && matches!(parent.kind(), "export_statement" | "decorated_definition")
            {
                return Some(parent);
            }
            return Some(node);
        }
        node = node.parent()?;
    }
}

fn collect_referenced_context(
    root: Node<'_>,
    src: &str,
    scope_code: &str,
    flavor: AstFlavor,
) -> (Vec<String>, Vec<String>) {
    let mut imports = BTreeSet::new();
    let mut consts = BTreeSet::new();

    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        match flavor {
            AstFlavor::TsJs => match child.kind() {
                "import_statement" => {
                    let stmt = node_text(child, src).trim();
                    let bound = extract_ts_import_names(child, src);
                    if bound.iter().any(|id| contains_identifier(scope_code, id)) {
                        imports.insert(stmt.to_string());
                    }
                }
                "lexical_declaration" | "variable_statement" => {
                    let stmt = node_text(child, src).trim();
                    if stmt != scope_code.trim()
                        && let Some(id) = extract_first_identifier_after_kw(stmt)
                        && contains_identifier(scope_code, &id)
                    {
                        consts.insert(stmt.to_string());
                    }
                }
                _ => {}
            },
            AstFlavor::Go => match child.kind() {
                "import_declaration" => {
                    let mut ic = child.walk();
                    collect_go_matching_imports(child, &mut ic, src, scope_code, &mut imports);
                }
                "const_declaration" => {
                    let stmt = node_text(child, src).trim();
                    if stmt != scope_code.trim()
                        && let Some(id) = extract_first_identifier_after_kw(stmt)
                        && contains_identifier(scope_code, &id)
                    {
                        consts.insert(stmt.to_string());
                    }
                }
                _ => {}
            },
            AstFlavor::Python => match child.kind() {
                "import_statement" | "import_from_statement" => {
                    let stmt = node_text(child, src).trim();
                    let bound = extract_py_import_names(stmt);
                    if bound.iter().any(|id| contains_identifier(scope_code, id)) {
                        imports.insert(stmt.to_string());
                    }
                }
                "expression_statement" => {
                    let stmt = node_text(child, src).trim();
                    if let Some((lhs, _)) = stmt.split_once('=') {
                        let id = lhs.trim();
                        if !id.is_empty()
                            && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                            && stmt != scope_code.trim()
                            && contains_identifier(scope_code, id)
                        {
                            consts.insert(stmt.to_string());
                        }
                    }
                }
                _ => {}
            },
        }
    }

    (imports.into_iter().collect(), consts.into_iter().collect())
}

fn collect_go_matching_imports(
    node: Node<'_>,
    _cursor: &mut tree_sitter::TreeCursor<'_>,
    src: &str,
    scope_code: &str,
    imports: &mut BTreeSet<String>,
) {
    if node.kind() == "import_spec" {
        let spec_text = node_text(node, src).trim();
        let pkg_path = node
            .child_by_field_name("path")
            .map(|n| node_text(n, src).trim().trim_matches('"').trim_matches('`'))
            .unwrap_or("");
        let alias = node
            .child_by_field_name("name")
            .map(|n| node_text(n, src).trim().to_string())
            .unwrap_or_else(|| pkg_path.rsplit('/').next().unwrap_or(pkg_path).to_string());

        if !alias.is_empty() && contains_identifier(scope_code, &alias) {
            imports.insert(format!("import {spec_text}"));
        }
        return;
    }

    let mut c = node.walk();
    for ch in node.children(&mut c) {
        let mut inner = ch.walk();
        collect_go_matching_imports(ch, &mut inner, src, scope_code, imports);
    }
}

fn extract_ts_import_names(node: Node<'_>, src: &str) -> Vec<String> {
    let text = node_text(node, src);
    let before_from = text.split(" from ").next().unwrap_or(text);
    let cleaned = before_from
        .trim_start_matches("import")
        .replace(['{', '}', '*', ',', ';'], " ");
    let mut names = Vec::new();
    let tokens: Vec<&str> = cleaned.split_whitespace().collect();
    let mut i = 0;
    while i < tokens.len() {
        if tokens[i] == "as" && i + 1 < tokens.len() {
            names.push(tokens[i + 1].to_string());
            i += 2;
        } else if tokens[i] != "type" {
            names.push(tokens[i].to_string());
            i += 1;
        } else {
            i += 1;
        }
    }
    names
}

fn extract_py_import_names(stmt: &str) -> Vec<String> {
    let mut names = Vec::new();
    if let Some(after_import) = stmt.split(" import ").nth(1) {
        for part in after_import.split(',') {
            let trimmed = part.trim();
            if let Some((_, alias)) = trimmed.split_once(" as ") {
                names.push(alias.trim().to_string());
            } else if !trimmed.is_empty() {
                names.push(trimmed.to_string());
            }
        }
    } else if let Some(rest) = stmt.strip_prefix("import ") {
        for part in rest.split(',') {
            let trimmed = part.trim();
            if let Some((_, alias)) = trimmed.split_once(" as ") {
                names.push(alias.trim().to_string());
            } else if let Some(top) = trimmed.split('.').next()
                && !top.is_empty()
            {
                names.push(top.to_string());
            }
        }
    }
    names
}

fn extract_first_identifier_after_kw(stmt: &str) -> Option<String> {
    let mut parts = stmt.split_whitespace();
    let first = parts.next()?;
    if matches!(first, "export") {
        let _kw = parts.next()?;
    }
    let name_tok = parts.next()?;
    let ident: String = name_tok
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if ident.is_empty() { None } else { Some(ident) }
}

fn contains_identifier(haystack: &str, ident: &str) -> bool {
    if ident.is_empty() {
        return false;
    }
    let bytes = haystack.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = haystack[start..].find(ident) {
        let idx = start + rel;
        let end = idx + ident.len();
        let left_ok =
            idx == 0 || !(bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_');
        let right_ok =
            end == bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
        if left_ok && right_ok {
            return true;
        }
        start = idx + ident.len();
    }
    false
}

fn extract_prisma_model_slice(text: &str, target_line: u32) -> Option<ExtractedRaw> {
    let lines: Vec<&str> = text.lines().collect();
    let idx = (target_line as usize).saturating_sub(1);
    if idx >= lines.len() {
        return None;
    }

    let mut start = idx;
    while start > 0 && !lines[start].trim_start().starts_with("model ") {
        start -= 1;
    }
    if !lines[start].trim_start().starts_with("model ") {
        return None;
    }

    let mut end = start;
    while end + 1 < lines.len() && lines[end].trim() != "}" {
        end += 1;
    }

    let s1 = (start + 1) as u32;
    let e1 = (end + 1) as u32;
    Some(ExtractedRaw {
        range: SliceRange {
            start_line: s1,
            end_line: e1,
        },
        imports: Vec::new(),
        local_constants: Vec::new(),
        code: slice_lines_inclusive(text, s1, e1),
    })
}

fn extract_sql_statement_slice(text: &str, target_line: u32) -> Option<ExtractedRaw> {
    let lines: Vec<&str> = text.lines().collect();
    let idx = (target_line as usize).saturating_sub(1);
    if idx >= lines.len() {
        return None;
    }

    let mut start = idx;
    while start > 0 {
        let upper = lines[start].trim_start().to_ascii_uppercase();
        if upper.starts_with("CREATE TABLE") || upper.starts_with("ALTER TABLE") {
            break;
        }
        start -= 1;
    }

    let mut end = idx;
    while end + 1 < lines.len() && !lines[end].trim_end().ends_with(';') {
        end += 1;
    }

    let s1 = (start + 1) as u32;
    let e1 = (end + 1) as u32;
    Some(ExtractedRaw {
        range: SliceRange {
            start_line: s1,
            end_line: e1,
        },
        imports: Vec::new(),
        local_constants: Vec::new(),
        code: slice_lines_inclusive(text, s1, e1),
    })
}

fn extract_brace_block_slice(text: &str, target_line: u32) -> Option<ExtractedRaw> {
    let lines: Vec<&str> = text.lines().collect();
    let idx = (target_line as usize).saturating_sub(1);
    if idx >= lines.len() {
        return None;
    }

    // Walk backward to nearest opening `{` header above or on target_line.
    let mut start = idx;
    let mut found_open = false;
    while !lines[start].contains('{') {
        if start == 0 {
            break;
        }
        start -= 1;
    }
    if lines[start].contains('{') {
        found_open = true;
    }
    if !found_open {
        return None;
    }

    let mut depth = 0i32;
    let mut end = start;
    for (i, line) in lines.iter().enumerate().skip(start) {
        for ch in line.chars() {
            if ch == '{' {
                depth += 1;
            } else if ch == '}' {
                depth -= 1;
            }
        }
        end = i;
        if depth <= 0 {
            break;
        }
    }

    let s1 = (start + 1) as u32;
    let e1 = (end + 1) as u32;
    Some(ExtractedRaw {
        range: SliceRange {
            start_line: s1,
            end_line: e1,
        },
        imports: Vec::new(),
        local_constants: Vec::new(),
        code: slice_lines_inclusive(text, s1, e1),
    })
}

fn extract_sshd_slice(text: &str, target_line: u32) -> ExtractedRaw {
    let lines: Vec<&str> = text.lines().collect();
    let idx = (target_line as usize)
        .saturating_sub(1)
        .min(lines.len().saturating_sub(1));
    let mut start = idx;
    while start > 0 {
        if lines[start]
            .trim_start()
            .to_ascii_lowercase()
            .starts_with("match ")
        {
            break;
        }
        start -= 1;
    }
    if !lines
        .get(start)
        .is_some_and(|l| l.trim_start().to_ascii_lowercase().starts_with("match "))
    {
        return fallback_window_slice(text, target_line, 5);
    }

    let s1 = (start + 1) as u32;
    let e1 = (idx + 1) as u32;
    ExtractedRaw {
        range: SliceRange {
            start_line: s1,
            end_line: e1,
        },
        imports: Vec::new(),
        local_constants: Vec::new(),
        code: slice_lines_inclusive(text, s1, e1),
    }
}

fn extract_terraform_resource_slice(text: &str, target_line: u32) -> Option<ExtractedRaw> {
    let lines: Vec<&str> = text.lines().collect();
    let target_idx = target_line.checked_sub(1)? as usize;
    if target_idx >= lines.len() {
        return None;
    }

    let mut depth: isize = 0;
    let mut resource_start: Option<usize> = None;
    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if depth == 0 && trimmed.starts_with("resource ") && trimmed.contains('{') {
            resource_start = Some(i);
        }
        let opens = line.bytes().filter(|&b| b == b'{').count() as isize;
        let closes = line.bytes().filter(|&b| b == b'}').count() as isize;
        depth += opens - closes;

        if depth <= 0 {
            depth = 0;
            if let Some(start_idx) = resource_start.take()
                && target_idx >= start_idx
                && target_idx <= i
            {
                let s1 = (start_idx + 1) as u32;
                let e1 = (i + 1) as u32;
                return Some(ExtractedRaw {
                    range: SliceRange {
                        start_line: s1,
                        end_line: e1,
                    },
                    imports: Vec::new(),
                    local_constants: Vec::new(),
                    code: slice_lines_inclusive(text, s1, e1),
                });
            }
        }
    }
    extract_brace_block_slice(text, target_line)
}

fn extract_yaml_subtree_slice(text: &str, target_line: u32) -> Option<ExtractedRaw> {
    let lines: Vec<&str> = text.lines().collect();
    let idx = target_line.checked_sub(1)? as usize;
    if idx >= lines.len() {
        return None;
    }
    let anchor_idx = (0..=idx)
        .rev()
        .find(|&i| {
            let t = lines[i].trim_start();
            t.starts_with("tls_params:")
                || t.starts_with("common_tls_context:")
                || t.starts_with("http_connection_manager:")
                || t.starts_with("transport_socket:")
        })
        .unwrap_or(idx);
    let anchor_indent = lines[anchor_idx].len() - lines[anchor_idx].trim_start().len();
    let mut end_idx = idx;
    for (j, line) in lines.iter().enumerate().skip(anchor_idx + 1) {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        if indent <= anchor_indent && !t.starts_with('-') {
            break;
        }
        end_idx = j;
    }
    let s1 = (anchor_idx + 1) as u32;
    let e1 = (end_idx + 1).max(anchor_idx + 1) as u32;
    Some(ExtractedRaw {
        range: SliceRange {
            start_line: s1,
            end_line: e1,
        },
        imports: Vec::new(),
        local_constants: Vec::new(),
        code: slice_lines_inclusive(text, s1, e1),
    })
}

fn extract_dockerfile_stage_slice(text: &str, target_line: u32) -> ExtractedRaw {
    let lines: Vec<&str> = text.lines().collect();
    if lines.is_empty() {
        return fallback_window_slice(text, target_line, 5);
    }
    let idx = (target_line as usize)
        .saturating_sub(1)
        .min(lines.len() - 1);
    let mut start = idx;
    while start > 0
        && !lines[start]
            .trim_start()
            .to_ascii_uppercase()
            .starts_with("FROM ")
    {
        start -= 1;
    }
    let mut end = idx;
    while end + 1 < lines.len()
        && !lines[end + 1]
            .trim_start()
            .to_ascii_uppercase()
            .starts_with("FROM ")
    {
        end += 1;
    }
    let s1 = (start + 1) as u32;
    let e1 = (end + 1) as u32;
    ExtractedRaw {
        range: SliceRange {
            start_line: s1,
            end_line: e1,
        },
        imports: Vec::new(),
        local_constants: Vec::new(),
        code: slice_lines_inclusive(text, s1, e1),
    }
}

fn fallback_window_slice(text: &str, target_line: u32, radius: u32) -> ExtractedRaw {
    let total_lines = text.lines().count().max(1) as u32;
    let s1 = target_line.saturating_sub(radius).max(1);
    let e1 = target_line.saturating_add(radius).min(total_lines).max(s1);
    ExtractedRaw {
        range: SliceRange {
            start_line: s1,
            end_line: e1,
        },
        imports: Vec::new(),
        local_constants: Vec::new(),
        code: slice_lines_inclusive(text, s1, e1),
    }
}

fn slice_lines_inclusive(text: &str, start_line: u32, end_line: u32) -> String {
    text.lines()
        .enumerate()
        .filter_map(|(idx, line)| {
            let ln = (idx + 1) as u32;
            if ln >= start_line && ln <= end_line {
                Some(line)
            } else {
                None
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn build_invariants(finding: &Finding) -> SliceInvariants {
    let byte_budget_constraints = finding.size_budget.as_ref().map(|b| SliceBudgetConstraint {
        kind: b.kind,
        projected_bytes: b.projected_bytes,
        limit_bytes: b.limit_bytes,
        required_min_bytes: b.projected_bytes,
    });

    SliceInvariants {
        target_algorithm: finding.target_alg.clone(),
        forbidden_identifiers: FORBIDDEN_DRAFT_IDENTIFIERS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        preserve_classical_fallback: true,
        byte_budget_constraints,
        target_api_hint: finding.action.clone(),
    }
}

fn compute_metrics(
    full_file_bytes: usize,
    imports: &[String],
    local_constants: &[String],
    code: &str,
) -> SliceMetrics {
    let imp_bytes: usize = imports.iter().map(|s| s.len() + 1).sum();
    let const_bytes: usize = local_constants.iter().map(|s| s.len() + 1).sum();
    let slice_bytes = imp_bytes + const_bytes + code.len();
    let estimated_full_tokens = full_file_bytes.div_ceil(4);
    let estimated_slice_tokens = slice_bytes.div_ceil(4);
    let reduction_pct = if full_file_bytes == 0 || slice_bytes >= full_file_bytes {
        0.0
    } else {
        (((full_file_bytes - slice_bytes) as f64 / full_file_bytes as f64) * 1000.0).round() / 10.0
    };

    SliceMetrics {
        full_file_bytes,
        slice_bytes,
        estimated_full_tokens,
        estimated_slice_tokens,
        reduction_pct,
    }
}

fn node_text<'a>(node: Node<'_>, src: &'a str) -> &'a str {
    node.utf8_text(src.as_bytes()).unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;
    use lookapqc_core::{LookapqcConfig, scan_repo};
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn extracts_minimal_ts_slice_with_referenced_imports_and_50pct_reduction() {
        let dir = tempdir().unwrap();
        let mut ts = String::from(
            "import jwt from 'jsonwebtoken';\nimport fs from 'node:fs';\nconst JWT_ALG = 'RS256';\nconst UNUSED_CONST = 'noop';\n\n",
        );
        for i in 0..40 {
            ts.push_str(&format!(
                "export function helper{i}(x: number): number {{ return x + {i}; }}\n"
            ));
        }
        ts.push_str(
            "export function signAuth(payload: object, key: string) {\n  return jwt.sign(payload, key, { algorithm: JWT_ALG });\n}\n",
        );
        for i in 40..60 {
            ts.push_str(&format!(
                "export function helper{i}(x: number): number {{ return x + {i}; }}\n"
            ));
        }

        fs::write(dir.path().join("auth.ts"), &ts).unwrap();
        let cfg = LookapqcConfig::default();
        let report = scan_repo(dir.path(), &cfg, None).unwrap();
        let f7 = report
            .findings
            .iter()
            .find(|f| f.rule == "LPQC007")
            .unwrap();

        let slice = extract_slice(dir.path(), &report, &cfg, &f7.id).unwrap();
        assert!(!slice.redacted);
        assert!(slice.code.contains("signAuth"));
        assert!(!slice.code.contains("helper0"));
        assert_eq!(slice.imports, vec!["import jwt from 'jsonwebtoken';"]);
        assert_eq!(slice.local_constants, vec!["const JWT_ALG = 'RS256';"]);
        assert!(
            slice.metrics.reduction_pct >= 50.0,
            "expected >=50% token reduction, got {}",
            slice.metrics.reduction_pct
        );
    }

    #[test]
    fn extracts_prisma_model_block_and_budget_constraints() {
        let dir = tempdir().unwrap();
        let prisma = r#"datasource db {
  provider = "postgresql"
  url      = env("DATABASE_URL")
}

model User {
  id    String @id
  email String
}

model Session {
  id          String @id
  userId      String
  accessToken String @db.VarChar(512)
}

model AuditLog {
  id Int @id
}
"#;
        fs::write(dir.path().join("schema.prisma"), prisma).unwrap();
        let cfg = LookapqcConfig::default();
        let report = scan_repo(dir.path(), &cfg, None).unwrap();
        let f12 = report
            .findings
            .iter()
            .find(|f| f.rule == "LPQC012")
            .unwrap();

        let slice = extract_slice(dir.path(), &report, &cfg, &f12.id).unwrap();
        assert!(slice.code.contains("model Session"));
        assert!(!slice.code.contains("model User"));
        assert!(!slice.code.contains("model AuditLog"));
        let budget = slice.invariants.byte_budget_constraints.unwrap();
        assert_eq!(budget.limit_bytes, 512);
        assert_eq!(budget.projected_bytes, 4750);
    }

    #[test]
    fn redacts_private_key_files_completely() {
        let dir = tempdir().unwrap();
        let key_content = concat!(
            "-----BEGIN RSA PRIVATE KEY-----\n",
            "SECRET_SLICE_SENTINEL_MUST_NOT_APPEAR\n",
            "-----END RSA PRIVATE KEY-----\n",
        );
        fs::write(dir.path().join("server.key"), key_content).unwrap();

        let cfg = LookapqcConfig::default();
        let report = scan_repo(dir.path(), &cfg, None).unwrap();
        let f8 = report
            .findings
            .iter()
            .find(|f| f.rule == "LPQC008")
            .unwrap();

        let slice = extract_slice(dir.path(), &report, &cfg, &f8.id).unwrap();
        assert!(slice.redacted);
        assert_eq!(slice.code, "[REDACTED PRIVATE KEY FILE]");
        let json = render_slice_json(&slice).unwrap();
        assert!(!json.contains("SECRET_SLICE_SENTINEL"));
    }

    fn padded(
        head: &str,
        before: &str,
        target: &str,
        after: &str,
        tail: &str,
        helper: impl Fn(usize) -> String,
    ) -> String {
        let mut src = String::from(head);
        src.push_str(before);
        for i in 0..40 {
            src.push_str(&helper(i));
        }
        src.push_str(target);
        for i in 40..60 {
            src.push_str(&helper(i));
        }
        src.push_str(after);
        src.push_str(tail);
        src
    }

    fn line_of(src: &str, needle: &str) -> u32 {
        src.lines()
            .position(|l| l.contains(needle))
            .map(|i| i as u32 + 1)
            .expect("needle present")
    }

    struct SliceCase<'a> {
        file: &'a str,
        src: String,
        anchor: &'a str,
        scope_first_line: &'a str,
        imports: &'a [&'a str],
        constants: &'a [&'a str],
    }

    fn assert_signer_slice(case: SliceCase<'_>) {
        let dir = tempdir().unwrap();
        let path = dir.path().join(case.file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, &case.src).unwrap();
        let cfg = LookapqcConfig::default();
        let report = scan_repo(dir.path(), &cfg, None).unwrap();
        let anchor_line = line_of(&case.src, case.anchor);
        let finding = report
            .findings
            .iter()
            .find(|f| {
                f.rule == "LPQC008"
                    && f.primary.path == case.file
                    && f.primary.start_line == anchor_line
            })
            .unwrap_or_else(|| {
                panic!(
                    "no LPQC008 at {}:{anchor_line}: {:#?}",
                    case.file, report.findings
                )
            });

        let slice = extract_slice(dir.path(), &report, &cfg, &finding.id).unwrap();
        assert!(!slice.redacted);
        assert_eq!(
            slice.slice_range.start_line,
            line_of(&case.src, case.scope_first_line)
        );
        assert!(slice.code.contains(case.anchor), "{}", slice.code);
        assert!(!slice.code.contains("elper0"), "{}", slice.code);
        assert!(!slice.code.contains("elper59"), "{}", slice.code);
        assert_eq!(slice.imports, case.imports);
        assert_eq!(slice.local_constants, case.constants);
        assert!(slice.code.len() < case.src.len());
        assert!(
            slice.metrics.reduction_pct >= 50.0,
            "expected >=50% token reduction, got {}",
            slice.metrics.reduction_pct
        );
    }

    #[test]
    fn slices_java_signer_method_with_used_imports_and_resolved_constant() {
        let src = padded(
            "package com.acme.sign;\n\nimport java.security.PrivateKey;\nimport java.security.Signature;\nimport java.util.List;\nimport javax.crypto.*;\n\npublic class TokenSigner {\n    private static final String SIGN_ALG = \"SHA256withRSA\";\n    private static final String UNUSED_ALG = \"noop\";\n\n",
            "",
            "    public byte[] sign(byte[] data, PrivateKey key) throws Exception {\n        Signature signer = Signature.getInstance(SIGN_ALG);\n        signer.initSign(key);\n        signer.update(data);\n        return signer.sign();\n    }\n",
            "",
            "}\n",
            |i| format!("    public int helper{i}(int x) {{ return x + {i}; }}\n"),
        );
        assert_signer_slice(SliceCase {
            file: "src/main/java/com/acme/sign/TokenSigner.java",
            src,
            anchor: "Signature.getInstance(SIGN_ALG)",
            scope_first_line: "public byte[] sign(",
            imports: &[
                "import java.security.PrivateKey;",
                "import java.security.Signature;",
                "import javax.crypto.*;",
            ],
            constants: &["private static final String SIGN_ALG = \"SHA256withRSA\";"],
        });
    }

    #[test]
    fn slices_kotlin_signer_function_with_aliased_import_and_top_level_const() {
        let src = padded(
            "package com.acme.sign\n\nimport java.security.PrivateKey\nimport java.security.Signature\nimport java.util.Base64 as B64\nimport java.util.UUID\n\nconst val SIGN_ALG = \"SHA256withRSA\"\nconst val UNUSED_ALG = \"noop\"\n\nclass TokenSigner {\n",
            "",
            "    fun sign(data: ByteArray, key: PrivateKey): ByteArray {\n        val signer = Signature.getInstance(SIGN_ALG)\n        signer.initSign(key)\n        signer.update(data)\n        return B64.getEncoder().encode(signer.sign())\n    }\n",
            "",
            "}\n",
            |i| format!("    fun helper{i}(x: Int): Int = x + {i}\n"),
        );
        assert_signer_slice(SliceCase {
            file: "src/main/kotlin/TokenSigner.kt",
            src,
            anchor: "Signature.getInstance(SIGN_ALG)",
            scope_first_line: "fun sign(",
            imports: &[
                "import java.security.PrivateKey",
                "import java.security.Signature",
                "import java.util.Base64 as B64",
            ],
            constants: &["const val SIGN_ALG = \"SHA256withRSA\""],
        });
    }

    #[test]
    fn slices_scala_signer_def_with_selector_import_and_object_val() {
        let src = padded(
            "package com.acme.sign\n\nimport java.security.{PrivateKey, Signature}\nimport java.util.{UUID => Uid}\n\nobject TokenSigner {\n  final val SignAlg = \"SHA256withRSA\"\n  final val UnusedAlg = \"noop\"\n\n",
            "",
            "  def sign(data: Array[Byte], key: PrivateKey): Array[Byte] = {\n    val signer = Signature.getInstance(SignAlg)\n    signer.initSign(key)\n    signer.update(data)\n    signer.sign()\n  }\n",
            "",
            "}\n",
            |i| format!("  def helper{i}(x: Int): Int = x + {i}\n"),
        );
        assert_signer_slice(SliceCase {
            file: "src/main/scala/TokenSigner.scala",
            src,
            anchor: "Signature.getInstance(SignAlg)",
            scope_first_line: "def sign(",
            imports: &["import java.security.{PrivateKey, Signature}"],
            constants: &["final val SignAlg = \"SHA256withRSA\""],
        });
    }

    #[test]
    fn slices_csharp_signer_method_with_usings_and_const_in_file_scoped_namespace() {
        let src = padded(
            "using System;\nusing System.Security.Cryptography;\nusing Hash = System.Security.Cryptography.HashAlgorithmName;\nusing Unused = System.Text.StringBuilder;\n\nnamespace Acme.Signing;\n\npublic class TokenSigner\n{\n    private const int KeyBits = 3072;\n    private const int UnusedBits = 1024;\n\n",
            "",
            "    public byte[] Sign(byte[] data)\n    {\n        using var rsa = RSA.Create(KeyBits);\n        return rsa.SignData(data, Hash.SHA256, RSASignaturePadding.Pkcs1);\n    }\n",
            "",
            "}\n",
            |i| format!("    public int Helper{i}(int x) {{ return x + {i}; }}\n"),
        );
        assert_signer_slice(SliceCase {
            file: "src/Acme/TokenSigner.cs",
            src,
            anchor: "RSA.Create(KeyBits)",
            scope_first_line: "public byte[] Sign(",
            imports: &[
                "using Hash = System.Security.Cryptography.HashAlgorithmName;",
                "using System.Security.Cryptography;",
                "using System;",
            ],
            constants: &["private const int KeyBits = 3072;"],
        });
    }

    #[test]
    fn jvm_field_initializer_falls_back_to_the_enclosing_class() {
        let dir = tempdir().unwrap();
        let src = "package a;\n\nimport java.security.Signature;\n\npublic class Holder {\n    private static final Signature SIGNER = Signature.getInstance(\"SHA256withRSA\");\n}\n";
        fs::write(dir.path().join("Holder.java"), src).unwrap();
        let cfg = LookapqcConfig::default();
        let report = scan_repo(dir.path(), &cfg, None).unwrap();
        let finding = report
            .findings
            .iter()
            .find(|f| f.rule == "LPQC008" && f.primary.path == "Holder.java")
            .expect("LPQC008 on the field initializer");
        let slice = extract_slice(dir.path(), &report, &cfg, &finding.id).unwrap();
        assert_eq!(slice.slice_range.start_line, 5);
        assert_eq!(slice.slice_range.end_line, 7);
        assert_eq!(slice.imports, vec!["import java.security.Signature;"]);
    }

    #[test]
    fn redacts_jvm_and_csharp_sources_that_embed_a_private_key() {
        let pem =
            "-----BEGIN PRIVATE KEY-----\\nSECRET_JVM_SLICE_SENTINEL\\n-----END PRIVATE KEY-----";
        let cases = [
            (
                "Signer.java",
                format!(
                    "import java.security.Signature;\nclass Signer {{\n    static final String KEY = \"{pem}\";\n    void s() throws Exception {{ Signature.getInstance(\"SHA256withRSA\"); }}\n}}\n"
                ),
            ),
            (
                "Signer.cs",
                format!(
                    "using System.Security.Cryptography;\nclass Signer {{\n    const string Key = \"{pem}\";\n    void S() {{ RSA.Create(2048); }}\n}}\n"
                ),
            ),
        ];
        for (file, src) in cases {
            let dir = tempdir().unwrap();
            fs::write(dir.path().join(file), &src).unwrap();
            let cfg = LookapqcConfig::default();
            let report = scan_repo(dir.path(), &cfg, None).unwrap();
            let finding = report
                .findings
                .iter()
                .find(|f| f.rule == "LPQC008" && f.primary.path == file)
                .unwrap_or_else(|| panic!("no LPQC008 in {file}: {:#?}", report.findings));
            let slice = extract_slice(dir.path(), &report, &cfg, &finding.id).unwrap();
            assert!(slice.redacted, "{file}");
            assert_eq!(slice.code, "[REDACTED PRIVATE KEY FILE]");
            assert!(slice.imports.is_empty() && slice.local_constants.is_empty());
            let json = render_slice_json(&slice).unwrap();
            assert!(!json.contains("SECRET_JVM_SLICE_SENTINEL"), "{file}");
        }
    }

    #[test]
    fn import_binding_rules_for_jvm_and_csharp() {
        let names = |stmt: &str, flavor| import_bound_names(stmt, flavor);
        let v = |xs: &[&str]| Some(xs.iter().map(|x| x.to_string()).collect::<Vec<_>>());
        assert_eq!(
            names("import java.security.Signature;", MemberFlavor::Java),
            v(&["Signature"])
        );
        assert_eq!(
            names(
                "import static java.util.Objects.requireNonNull;",
                MemberFlavor::Java
            ),
            v(&["requireNonNull"])
        );
        assert_eq!(names("import java.util.*;", MemberFlavor::Java), None);
        assert_eq!(names("import a.b.C as D", MemberFlavor::Kotlin), v(&["D"]));
        assert_eq!(names("import a.b.*", MemberFlavor::Kotlin), None);
        assert_eq!(
            names(
                "import java.security.{KeyPairGenerator => Kpg, Cipher, Mac => _}",
                MemberFlavor::Scala
            ),
            v(&["Kpg", "Cipher"])
        );
        assert_eq!(names("import a.b.C as D", MemberFlavor::Scala), v(&["D"]));
        assert_eq!(
            names("import a.b.C, x.y.Z", MemberFlavor::Scala),
            v(&["C", "Z"])
        );
        assert_eq!(names("import java.util._", MemberFlavor::Scala), None);
        assert_eq!(names("import a.b.{given, C}", MemberFlavor::Scala), None);
        assert_eq!(
            names("using System.Security.Cryptography;", MemberFlavor::CSharp),
            None
        );
        assert_eq!(
            names("using static System.Math;", MemberFlavor::CSharp),
            None
        );
        assert_eq!(
            names(
                "global using H = X.HashAlgorithmName;",
                MemberFlavor::CSharp
            ),
            v(&["H"])
        );
        assert_eq!(
            names("import a.b.{givenName, C}", MemberFlavor::Scala),
            v(&["givenName", "C"])
        );
        assert_eq!(
            names("import a.b.{given Ord, C}", MemberFlavor::Scala),
            None
        );
        assert_eq!(
            names(
                "import a.b.{\n  X =>\n    Y,\n  P \u{21d2} Q,\n  M\n    as N\n}",
                MemberFlavor::Scala
            ),
            v(&["Y", "Q", "N"])
        );
        assert_eq!(
            names("using unsafe P = int*;", MemberFlavor::CSharp),
            v(&["P"])
        );
    }

    #[test]
    fn deeply_nested_expressions_do_not_exhaust_the_stack() {
        let depth = 60_000;
        let src = format!(
            "class Deep {{\n    int f() {{\n        return {}1{};\n    }}\n}}\n",
            "(".repeat(depth),
            ")".repeat(depth)
        );
        let handle = std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || extract_surface_slice("Deep.java", &src, 3).range)
            .unwrap();
        let range = handle.join().expect("slicer must not overflow the stack");
        assert_eq!((range.start_line, range.end_line), (2, 4));
    }

    #[test]
    fn scala_block_locals_outside_the_scope_are_not_reported_as_constants() {
        let src = "object A {\n  foo {\n    val Alg = \"SHA256withRSA\"\n  }\n  final val Bits = 2048\n  def sign(): Unit = {\n    use(Alg, Bits)\n  }\n}\n";
        let raw = extract_surface_slice("A.scala", src, 7);
        assert_eq!(raw.range.start_line, 6);
        assert_eq!(raw.local_constants, vec!["final val Bits = 2048"]);
    }

    #[test]
    fn imports_inside_a_block_that_encloses_the_scope_are_kept() {
        let src = "object Outer {\n  locally {\n    import java.security.Signature\n    object Inner {\n      def sign(): Unit = {\n        Signature.getInstance(\"SHA256withRSA\")\n      }\n    }\n  }\n}\n";
        let raw = extract_surface_slice("Outer.scala", src, 6);
        assert_eq!(raw.range.start_line, 5);
        assert_eq!(raw.imports, vec!["import java.security.Signature"]);
    }
}
