use std::collections::{HashMap, HashSet};

use tree_sitter::Node;

use crate::extractors::ast::jvm::MAX_AST_DEPTH;
use crate::extractors::ast::{
    classify_cookie_token_signal, detect_obsolete_draft, node_text, parse_tree, span_for_node,
};
use crate::extractors::manifests::gradle::strip_c_style_comments;
use crate::extractors::schema::classify_crypto_column;
use crate::model::{
    ColumnStorage, CookieFact, CryptoFact, CryptoPurpose, DiagnosticKind, FactStore, Language,
    ProxyDirective, ProxyFact, ProxySystem, ScanDiagnostic, SchemaFact, SchemaSource, SourceSpan,
};

const CRYPTO_NS: &[&str] = &["System.Security.Cryptography"];
const NET_SECURITY_NS: &[&str] = &["System.Net.Security"];
const AUTH_NS: &[&str] = &["System.Security.Authentication"];
const NET_NS: &[&str] = &["System.Net"];
const NET_HTTP_NS: &[&str] = &["System.Net.Http"];
const IDENTITY_TOKENS_NS: &[&str] = &["Microsoft.IdentityModel.Tokens"];
const DATA_ANNOTATIONS_NS: &[&str] = &["System.ComponentModel.DataAnnotations"];
const DATA_ANNOTATIONS_SCHEMA_NS: &[&str] = &["System.ComponentModel.DataAnnotations.Schema"];
const KESTREL_CORE_NS: &[&str] = &["Microsoft.AspNetCore.Server.Kestrel.Core"];

#[derive(Debug, Default, Clone)]
pub(crate) struct CSharpProjectContext {
    pub(crate) globals: CSharpImports,
    /// Non-generic type declarations grouped by full namespace (`""` for global namespace)
    /// across all files in the same unambiguous `.csproj` project.
    pub(crate) types_by_namespace: HashMap<String, HashSet<String>>,
}

impl CSharpProjectContext {
    pub(crate) fn merge_from(&mut self, other: &CSharpProjectContext) {
        self.globals.merge_from(&other.globals);
        for (ns, types) in &other.types_by_namespace {
            self.types_by_namespace
                .entry(ns.clone())
                .or_default()
                .extend(types.iter().cloned());
        }
    }
}

#[derive(Debug, Default, Clone)]
pub(crate) struct CSharpImports {
    namespaces: HashSet<String>,
    static_types: HashSet<String>,
    aliases: HashMap<String, String>,
    local_types: HashSet<String>,
}

impl CSharpImports {
    fn add_namespace(&mut self, ns: &str) {
        let cleaned = strip_global_prefix(ns);
        if !cleaned.is_empty() {
            self.namespaces.insert(cleaned.to_string());
        }
    }

    fn add_static_type(&mut self, target: &str) {
        let cleaned = strip_global_prefix(target);
        if !cleaned.is_empty() {
            self.static_types.insert(cleaned.to_string());
        }
    }

    fn add_alias(&mut self, alias: &str, target: &str) {
        let alias = alias.trim();
        let target = strip_global_prefix(target);
        if !alias.is_empty() && !target.is_empty() {
            self.aliases.insert(alias.to_string(), target.to_string());
        }
    }

    fn add_local_type(&mut self, name: &str) {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            self.local_types.insert(trimmed.to_string());
        }
    }

    pub(crate) fn merge_from(&mut self, other: &CSharpImports) {
        self.namespaces.extend(other.namespaces.iter().cloned());
        self.static_types.extend(other.static_types.iter().cloned());
        for (k, v) in &other.aliases {
            self.aliases.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }

    fn has_namespace(&self, ns: &str) -> bool {
        self.namespaces.contains(ns)
    }

    fn has_namespace_prefix(&self, prefix: &str) -> bool {
        self.namespaces
            .iter()
            .any(|ns| ns == prefix || ns.starts_with(&format!("{prefix}.")))
            || self
                .aliases
                .values()
                .any(|t| t == prefix || t.starts_with(&format!("{prefix}.")))
    }

    fn has_static_type(&self, fq_type: &str) -> bool {
        self.static_types.contains(fq_type)
    }

    fn is_local_type(&self, type_name: &str) -> bool {
        self.local_types.contains(type_name)
    }

    /// Resolves a type/qualifier expression against expected namespaces and type name,
    /// supporting `using`, `global using`, aliases (`using X = ...`, both `.` and `::`),
    /// `global::`, FQNs, and local type shadowing.
    fn matches_type(&self, raw_expr: &str, expected_namespaces: &[&str], type_name: &str) -> bool {
        let compact: String = raw_expr.chars().filter(|c| !c.is_whitespace()).collect();
        let expr = strip_global_prefix(&compact);
        if expr.is_empty() {
            return false;
        }

        // 1. Direct FQN match (`System.Security.Cryptography.RSA`).
        if expected_namespaces
            .iter()
            .any(|ns| expr == format!("{ns}.{type_name}"))
        {
            return true;
        }

        // 2. Exact type alias (`using RsaAlg = System.Security.Cryptography.RSA;`).
        if let Some(target) = self.aliases.get(expr) {
            return expected_namespaces
                .iter()
                .any(|ns| target == &format!("{ns}.{type_name}"));
        }

        // 3. Namespace alias prefix (`using Crypto = System.Security.Cryptography;` -> `Crypto.RSA` or `Crypto::RSA`).
        if let Some((head, tail)) = expr.split_once("::").or_else(|| expr.split_once('.'))
            && let Some(target) = self.aliases.get(head)
        {
            let expanded = format!("{target}.{tail}");
            return expected_namespaces
                .iter()
                .any(|ns| expanded == format!("{ns}.{type_name}"));
        }

        // 4. Unqualified simple type name resolved via imported namespaces unless shadowed by a
        //    locally declared type (`class MLDsa {}`) in scope.
        if expr == type_name {
            if self.local_types.contains(type_name) {
                return false;
            }
            return expected_namespaces
                .iter()
                .any(|ns| self.namespaces.contains(*ns));
        }

        false
    }
}

#[derive(Debug, Default)]
struct CSharpConsts {
    strings: HashMap<String, String>,
    ints: HashMap<String, usize>,
    /// Maps `(ClassName, PropertyOrFieldName)` to `ColumnStorage` for same-file EF Core Fluent
    /// API binary/text resolution.
    member_storage: HashMap<(String, String), ColumnStorage>,
}

/// Fast-path extractor for project-wide `global using` directives and top-level/namespace
/// non-generic type declarations in a C# source file.
pub(crate) fn extract_project_context_from_bytes(bytes: &[u8]) -> CSharpProjectContext {
    let mut out = CSharpProjectContext::default();
    let Ok(raw_text) = std::str::from_utf8(bytes) else {
        return out;
    };
    let text = raw_text.strip_prefix('\u{feff}').unwrap_or(raw_text);
    let mut parser = tree_sitter::Parser::new();
    if parser
        .set_language(&tree_sitter_c_sharp::LANGUAGE.into())
        .is_err()
    {
        return out;
    }
    let Some(tree) = parser.parse(text, None) else {
        return out;
    };
    let root = tree.root_node();
    let mut ns_stack = Vec::new();
    collect_project_context_node(root, text, 0, &mut ns_stack, &mut out);
    out
}

fn collect_project_context_node(
    node: Node<'_>,
    src: &str,
    depth: usize,
    ns_stack: &mut Vec<String>,
    out: &mut CSharpProjectContext,
) {
    if depth >= MAX_AST_DEPTH {
        return;
    }
    match node.kind() {
        "compilation_unit" => {
            let base_ns = ns_stack.len();
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                match child.kind() {
                    "using_directive" => {
                        let cleaned = strip_c_style_comments(node_text(child, src));
                        if strip_keyword(cleaned.trim(), "global").is_some() {
                            parse_using_directive(child, src, &mut out.globals);
                        }
                    }
                    "file_scoped_namespace_declaration" => {
                        if let Some(name) = child.child_by_field_name("name") {
                            let ns = compact_ident(node_text(name, src));
                            if !ns.is_empty() {
                                ns_stack.push(ns);
                            }
                        }
                        let mut nc = child.walk();
                        for sub in child.children(&mut nc) {
                            if Some(sub.id()) != child.child_by_field_name("name").map(|n| n.id()) {
                                collect_project_context_node(sub, src, depth + 1, ns_stack, out);
                            }
                        }
                    }
                    _ => collect_project_context_node(child, src, depth + 1, ns_stack, out),
                }
            }
            ns_stack.truncate(base_ns);
        }
        "namespace_declaration" => {
            let ns = node
                .child_by_field_name("name")
                .map(|n| compact_ident(node_text(n, src)))
                .filter(|s| !s.is_empty());
            if let Some(ref ns_name) = ns {
                ns_stack.push(ns_name.clone());
            }
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                if child.kind() == "declaration_list" {
                    collect_project_context_node(child, src, depth + 1, ns_stack, out);
                }
            }
            if ns.is_some() {
                ns_stack.pop();
            }
        }
        "declaration_list" => {
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                collect_project_context_node(child, src, depth + 1, ns_stack, out);
            }
        }
        "class_declaration"
        | "struct_declaration"
        | "record_declaration"
        | "interface_declaration"
        | "enum_declaration"
        | "delegate_declaration" => {
            if !has_type_parameters(node)
                && let Some(name) = node.child_by_field_name("name")
            {
                let trimmed = node_text(name, src).trim();
                if !trimmed.is_empty() {
                    let full_ns = ns_stack.join(".");
                    out.types_by_namespace
                        .entry(full_ns)
                        .or_default()
                        .insert(trimmed.to_string());
                }
            }
        }
        _ => {}
    }
}

fn has_type_parameters(decl_node: Node<'_>) -> bool {
    if decl_node.child_by_field_name("type_parameters").is_some() {
        return true;
    }
    let mut cursor = decl_node.walk();
    decl_node
        .children(&mut cursor)
        .any(|c| c.kind() == "type_parameter_list")
}

fn apply_project_namespace_types(
    ns_stack: &[String],
    project_types: Option<&HashMap<String, HashSet<String>>>,
    imports: &mut CSharpImports,
) {
    let Some(types_by_ns) = project_types else {
        return;
    };
    if let Some(global_types) = types_by_ns.get("") {
        for t in global_types {
            imports.add_local_type(t);
        }
    }
    let full = ns_stack.join(".");
    if full.is_empty() {
        return;
    }
    let mut prefix = String::new();
    for seg in full.split('.') {
        if seg.is_empty() {
            continue;
        }
        if !prefix.is_empty() {
            prefix.push('.');
        }
        prefix.push_str(seg);
        if let Some(ns_types) = types_by_ns.get(&prefix) {
            for t in ns_types {
                imports.add_local_type(t);
            }
        }
    }
}

pub fn extract(rel_path: &str, bytes: &[u8], store: &mut FactStore) {
    extract_with_project_context(rel_path, bytes, None, store);
}

pub(crate) fn extract_with_project_context(
    rel_path: &str,
    bytes: &[u8],
    project_ctx: Option<&CSharpProjectContext>,
    store: &mut FactStore,
) {
    let Ok(raw_text) = std::str::from_utf8(bytes) else {
        store.diagnostics.push(ScanDiagnostic {
            path: rel_path.to_string(),
            extractor: "ast_csharp".to_string(),
            kind: DiagnosticKind::UnsupportedEncoding,
            message: "C# file is not valid UTF-8".to_string(),
        });
        return;
    };
    let text = raw_text.strip_prefix('\u{feff}').unwrap_or(raw_text);

    let Some(tree) = parse_tree(
        rel_path,
        text,
        tree_sitter_c_sharp::LANGUAGE.into(),
        "ast_csharp",
        store,
    ) else {
        return;
    };

    let root = tree.root_node();
    let mut imports = CSharpImports::default();
    if let Some(ctx) = project_ctx {
        imports.merge_from(&ctx.globals);
    }
    // Collect root-level `using_directive`s and top-level non-generic local types into `imports`
    // first so namespace-scoped `using` blocks cannot overwrite sibling namespaces' aliases.
    collect_scope_usings_and_types(root, text, &mut imports);

    let mut consts = CSharpConsts::default();
    let mut type_stack = Vec::new();
    collect_csharp_context(root, text, 0, &mut type_stack, &imports, &mut consts);

    let mut seen_drafts: HashSet<(u32, &'static str)> = HashSet::new();
    let mut ns_stack = Vec::new();
    let mut walk_types = Vec::new();
    let mut table_stack = Vec::new();
    let mut config_entity_stack = Vec::new();
    let mut method_stack = Vec::new();
    let mut var_types: HashMap<String, String> = HashMap::new();
    let project_types = project_ctx.map(|c| &c.types_by_namespace);

    walk_csharp_node(
        root,
        rel_path,
        text,
        0,
        &imports,
        project_types,
        &consts,
        &mut var_types,
        &mut ns_stack,
        &mut walk_types,
        &mut table_stack,
        &mut config_entity_stack,
        &mut method_stack,
        &mut seen_drafts,
        store,
    );
}

fn collect_scope_usings_and_types(scope_node: Node<'_>, src: &str, imports: &mut CSharpImports) {
    let mut cursor = scope_node.walk();
    for child in scope_node.children(&mut cursor) {
        match child.kind() {
            "using_directive" => {
                parse_using_directive(child, src, imports);
            }
            "class_declaration"
            | "struct_declaration"
            | "record_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "delegate_declaration" => {
                if !has_type_parameters(child)
                    && let Some(name) = child.child_by_field_name("name")
                {
                    imports.add_local_type(node_text(name, src));
                }
            }
            "file_scoped_namespace_declaration" => {
                collect_scope_usings_and_types(child, src, imports);
            }
            "declaration_list" => {
                collect_scope_usings_and_types(child, src, imports);
            }
            _ => {}
        }
    }
}

fn strip_global_prefix(s: &str) -> &str {
    let trimmed = s.trim();
    trimmed.strip_prefix("global::").unwrap_or(trimmed)
}

fn collect_csharp_context(
    node: Node<'_>,
    src: &str,
    depth: usize,
    type_stack: &mut Vec<String>,
    imports: &CSharpImports,
    consts: &mut CSharpConsts,
) {
    if depth >= MAX_AST_DEPTH {
        return;
    }

    match node.kind() {
        "using_directive" => return,
        "namespace_declaration" => {
            let mut ns_imports = imports.clone();
            collect_scope_usings_and_types(node, src, &mut ns_imports);
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                collect_csharp_context(child, src, depth + 1, type_stack, &ns_imports, consts);
            }
            return;
        }
        "class_declaration"
        | "struct_declaration"
        | "record_declaration"
        | "interface_declaration" => {
            let name = node
                .child_by_field_name("name")
                .map(|n| node_text(n, src).trim().to_string());
            if let Some(ref cls) = name {
                type_stack.push(cls.clone());
            }
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                collect_csharp_context(child, src, depth + 1, type_stack, imports, consts);
            }
            if name.is_some() {
                type_stack.pop();
            }
            return;
        }
        "field_declaration" => {
            collect_csharp_field_consts(node, src, type_stack, imports, consts);
            collect_csharp_field_storage(node, src, type_stack, consts);
            return;
        }
        "property_declaration" => {
            if let Some(cls) = type_stack.last()
                && let (Some(type_node), Some(name_node)) = (
                    node.child_by_field_name("type"),
                    node.child_by_field_name("name"),
                )
                && let Some(storage) = csharp_column_storage(node_text(type_node, src))
            {
                let prop_name = node_text(name_node, src).trim().to_string();
                if !prop_name.is_empty() {
                    consts
                        .member_storage
                        .insert((cls.clone(), prop_name), storage);
                }
            }
            return;
        }
        "parameter" => {
            if let Some(cls) = type_stack.last()
                && node
                    .parent()
                    .and_then(|p| p.parent())
                    .is_some_and(|gp| gp.kind() == "record_declaration")
                && let (Some(type_node), Some(name_node)) = (
                    node.child_by_field_name("type"),
                    node.child_by_field_name("name"),
                )
                && let Some(storage) = csharp_column_storage(node_text(type_node, src))
            {
                let prop_name = node_text(name_node, src).trim().to_string();
                if !prop_name.is_empty() {
                    consts
                        .member_storage
                        .insert((cls.clone(), prop_name), storage);
                }
            }
            return;
        }
        "local_declaration_statement" => {
            // Collect top-level `const` declarations (e.g. `Program.cs`) outside methods,
            // while never hoisting method-local variables into file-wide constant maps.
            if type_stack.is_empty() {
                collect_csharp_const_decl(node, src, type_stack, imports, consts);
            }
            return;
        }
        "method_declaration" | "constructor_declaration" | "local_function_statement" => {
            // Do not hoist method-local variables into file-wide constant maps.
            return;
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_csharp_context(child, src, depth + 1, type_stack, imports, consts);
    }
}

fn parse_using_directive(node: Node<'_>, src: &str, imports: &mut CSharpImports) {
    let cleaned = strip_c_style_comments(node_text(node, src));
    let mut rest = cleaned.trim().trim_end_matches(';').trim();

    // Strip optional `global` and `using` keywords.
    if let Some(after) = strip_keyword(rest, "global") {
        rest = after;
    }
    let Some(after_using) = strip_keyword(rest, "using") else {
        return;
    };
    rest = after_using;

    let is_static = if let Some(after_static) = strip_keyword(rest, "static") {
        rest = after_static;
        true
    } else {
        false
    };

    if !is_static && let Some((alias_raw, target_raw)) = rest.split_once('=') {
        let alias = alias_raw.trim();
        let target: String = target_raw.split_whitespace().collect();
        imports.add_alias(alias, &target);
        return;
    }

    let target: String = rest.split_whitespace().collect();
    if target.is_empty() {
        return;
    }

    if is_static {
        imports.add_static_type(&target);
    } else {
        imports.add_namespace(&target);
    }
}

fn strip_keyword<'a>(input: &'a str, kw: &str) -> Option<&'a str> {
    let rest = input.strip_prefix(kw)?;
    if rest.chars().next().is_some_and(char::is_whitespace) {
        Some(rest.trim_start())
    } else {
        None
    }
}

fn collect_csharp_field_consts(
    field_node: Node<'_>,
    src: &str,
    type_stack: &[String],
    imports: &CSharpImports,
    consts: &mut CSharpConsts,
) {
    let mut has_const = false;
    let mut has_static = false;
    let mut has_readonly = false;
    let mut cursor = field_node.walk();
    for child in field_node.children(&mut cursor) {
        if child.kind() == "modifier" {
            match node_text(child, src).trim() {
                "const" => has_const = true,
                "static" => has_static = true,
                "readonly" => has_readonly = true,
                _ => {}
            }
        }
    }
    if !has_const && !(has_static && has_readonly) {
        return;
    }
    collect_csharp_const_decl(field_node, src, type_stack, imports, consts);
}

fn collect_csharp_const_decl(
    parent_node: Node<'_>,
    src: &str,
    type_stack: &[String],
    imports: &CSharpImports,
    consts: &mut CSharpConsts,
) {
    if parent_node.kind() == "local_declaration_statement" {
        let mut cursor = parent_node.walk();
        let is_const = parent_node
            .children(&mut cursor)
            .any(|c| node_text(c, src).trim() == "const");
        if !is_const {
            return;
        }
    }

    let mut cursor = parent_node.walk();
    let Some(var_decl) = parent_node
        .named_children(&mut cursor)
        .find(|c| c.kind() == "variable_declaration")
    else {
        return;
    };

    let Some(type_node) = var_decl.child_by_field_name("type") else {
        return;
    };
    let type_txt = strip_global_prefix(node_text(type_node, src).trim()).trim_end_matches('?');
    let is_string = matches!(type_txt, "string" | "String" | "System.String");
    let is_int = matches!(
        type_txt,
        "int" | "Int32" | "System.Int32" | "long" | "Int64" | "System.Int64"
    );
    if !is_string && !is_int {
        return;
    }

    let mut vc = var_decl.walk();
    for decl in var_decl.named_children(&mut vc) {
        if decl.kind() != "variable_declarator" {
            continue;
        }
        let Some(name_node) = decl.child_by_field_name("name") else {
            continue;
        };
        let name = node_text(name_node, src).trim().to_string();
        if name.is_empty() {
            continue;
        }
        let Some(val_node) = declarator_initializer(decl) else {
            continue;
        };

        if is_string {
            if let Some(val) = extract_csharp_string_const_value(val_node, src, imports) {
                consts.strings.insert(name.clone(), val.clone());
                if let Some(cls) = type_stack.last() {
                    consts.strings.insert(format!("{cls}.{name}"), val);
                }
            }
        } else if is_int && let Some(n) = eval_csharp_usize_expr(val_node, src, consts) {
            consts.ints.insert(name.clone(), n);
            if let Some(cls) = type_stack.last() {
                consts.ints.insert(format!("{cls}.{name}"), n);
            }
        }
    }
}

fn declarator_initializer(decl: Node<'_>) -> Option<Node<'_>> {
    let name_id = decl.child_by_field_name("name").map(|n| n.id());
    let mut cursor = decl.walk();
    for child in decl.named_children(&mut cursor) {
        if Some(child.id()) == name_id || child.kind() == "bracketed_argument_list" {
            continue;
        }
        // In tree-sitter-c-sharp, `equals_value_clause` or the direct expression child holds the RHS.
        if child.kind() == "equals_value_clause" {
            let mut ec = child.walk();
            return child.named_children(&mut ec).next();
        }
        return Some(child);
    }
    None
}

fn extract_csharp_string_const_value(
    node: Node<'_>,
    src: &str,
    imports: &CSharpImports,
) -> Option<String> {
    if let Some(lit) = unquote_csharp_string_node(node, src) {
        return Some(lit);
    }
    // Support `private static readonly string Alg = SecurityAlgorithms.RsaSha256;`.
    classify_security_algorithm_expr(node, src, imports)
}

#[allow(clippy::too_many_arguments)]
fn walk_csharp_node(
    node: Node<'_>,
    rel_path: &str,
    src: &str,
    depth: usize,
    imports: &CSharpImports,
    project_types: Option<&HashMap<String, HashSet<String>>>,
    consts: &CSharpConsts,
    var_types: &mut HashMap<String, String>,
    ns_stack: &mut Vec<String>,
    type_stack: &mut Vec<String>,
    table_stack: &mut Vec<String>,
    config_entity_stack: &mut Vec<Option<String>>,
    method_stack: &mut Vec<String>,
    seen_drafts: &mut HashSet<(u32, &'static str)>,
    store: &mut FactStore,
) {
    if depth >= MAX_AST_DEPTH {
        return;
    }

    match node.kind() {
        "compilation_unit" => {
            let base_ns_len = ns_stack.len();
            let mut active_imports = imports.clone();
            apply_project_namespace_types(ns_stack, project_types, &mut active_imports);
            let mut unit_vars = var_types.clone();
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                if child.kind() == "file_scoped_namespace_declaration" {
                    let ns_name = child
                        .child_by_field_name("name")
                        .map(|n| compact_ident(node_text(n, src)))
                        .filter(|s| !s.is_empty());
                    if let Some(ns) = ns_name {
                        ns_stack.push(ns);
                        apply_project_namespace_types(ns_stack, project_types, &mut active_imports);
                    }
                    // Walk any nested declarations if this grammar attaches them under the node.
                    let mut nc = child.walk();
                    for sub in child.children(&mut nc) {
                        if Some(sub.id()) != child.child_by_field_name("name").map(|n| n.id()) {
                            walk_csharp_node(
                                sub,
                                rel_path,
                                src,
                                depth + 1,
                                &active_imports,
                                project_types,
                                consts,
                                &mut unit_vars,
                                ns_stack,
                                type_stack,
                                table_stack,
                                config_entity_stack,
                                method_stack,
                                seen_drafts,
                                store,
                            );
                        }
                    }
                } else {
                    walk_csharp_node(
                        child,
                        rel_path,
                        src,
                        depth + 1,
                        &active_imports,
                        project_types,
                        consts,
                        &mut unit_vars,
                        ns_stack,
                        type_stack,
                        table_stack,
                        config_entity_stack,
                        method_stack,
                        seen_drafts,
                        store,
                    );
                }
            }
            ns_stack.truncate(base_ns_len);
            return;
        }
        "namespace_declaration" => {
            let ns_name = node
                .child_by_field_name("name")
                .map(|n| compact_ident(node_text(n, src)))
                .filter(|s| !s.is_empty());
            if let Some(ref ns) = ns_name {
                ns_stack.push(ns.clone());
            }
            let mut ns_imports = imports.clone();
            collect_scope_usings_and_types(node, src, &mut ns_imports);
            apply_project_namespace_types(ns_stack, project_types, &mut ns_imports);
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                walk_csharp_node(
                    child,
                    rel_path,
                    src,
                    depth + 1,
                    &ns_imports,
                    project_types,
                    consts,
                    var_types,
                    ns_stack,
                    type_stack,
                    table_stack,
                    config_entity_stack,
                    method_stack,
                    seen_drafts,
                    store,
                );
            }
            if ns_name.is_some() {
                ns_stack.pop();
            }
            return;
        }
        "class_declaration"
        | "struct_declaration"
        | "record_declaration"
        | "interface_declaration" => {
            let cls_name = node
                .child_by_field_name("name")
                .map(|n| node_text(n, src).trim().to_string())
                .filter(|s| !s.is_empty());
            if let Some(ref cls) = cls_name {
                type_stack.push(cls.clone());
                let table = extract_efcore_table_attribute(node, src, imports, consts)
                    .unwrap_or_else(|| cls.clone());
                table_stack.push(table);
                config_entity_stack.push(extract_entity_type_config_target(node, src));
            }
            if node.kind() == "record_declaration"
                && let Some(table_name) = table_stack.last()
            {
                inspect_efcore_record_params(
                    node, rel_path, src, table_name, imports, consts, store,
                );
            }
            let mut cls_imports = imports.clone();
            collect_nested_local_types(node, src, &mut cls_imports);
            let mut cls_vars = var_types.clone();
            collect_type_member_var_types(node, src, &mut cls_vars);

            let saved_methods = std::mem::take(method_stack);
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                walk_csharp_node(
                    child,
                    rel_path,
                    src,
                    depth + 1,
                    &cls_imports,
                    project_types,
                    consts,
                    &mut cls_vars,
                    ns_stack,
                    type_stack,
                    table_stack,
                    config_entity_stack,
                    method_stack,
                    seen_drafts,
                    store,
                );
            }
            *method_stack = saved_methods;
            if cls_name.is_some() {
                type_stack.pop();
                table_stack.pop();
                config_entity_stack.pop();
            }
            return;
        }
        "method_declaration" | "constructor_declaration" | "local_function_statement" => {
            let m_name = node
                .child_by_field_name("name")
                .map(|n| node_text(n, src).trim().to_string())
                .filter(|s| !s.is_empty());
            if let Some(ref m) = m_name {
                method_stack.push(m.clone());
            }
            let mut fn_vars = var_types.clone();
            collect_parameter_list_var_types(node, src, &mut fn_vars);
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                walk_csharp_node(
                    child,
                    rel_path,
                    src,
                    depth + 1,
                    imports,
                    project_types,
                    consts,
                    &mut fn_vars,
                    ns_stack,
                    type_stack,
                    table_stack,
                    config_entity_stack,
                    method_stack,
                    seen_drafts,
                    store,
                );
            }
            if m_name.is_some() {
                method_stack.pop();
            }
            return;
        }
        "lambda_expression" | "anonymous_method_expression" => {
            let mut lam_vars = var_types.clone();
            collect_parameter_list_var_types(node, src, &mut lam_vars);
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                walk_csharp_node(
                    child,
                    rel_path,
                    src,
                    depth + 1,
                    imports,
                    project_types,
                    consts,
                    &mut lam_vars,
                    ns_stack,
                    type_stack,
                    table_stack,
                    config_entity_stack,
                    method_stack,
                    seen_drafts,
                    store,
                );
            }
            return;
        }
        "block" | "using_statement" | "foreach_statement" => {
            let mut inner_vars = var_types.clone();
            if node.kind() == "using_statement" {
                collect_var_types_from_decl(node, src, &mut inner_vars);
            } else if node.kind() == "foreach_statement"
                && let (Some(ty), Some(left)) = (
                    node.child_by_field_name("type"),
                    node.child_by_field_name("left"),
                )
            {
                record_var_type(
                    node_text(left, src),
                    node_text(ty, src),
                    None,
                    src,
                    &mut inner_vars,
                );
            }
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                walk_csharp_node(
                    child,
                    rel_path,
                    src,
                    depth + 1,
                    imports,
                    project_types,
                    consts,
                    &mut inner_vars,
                    ns_stack,
                    type_stack,
                    table_stack,
                    config_entity_stack,
                    method_stack,
                    seen_drafts,
                    store,
                );
            }
            return;
        }
        "local_declaration_statement" => {
            collect_var_types_from_decl(node, src, var_types);
        }
        "property_declaration" => {
            if let Some(table_name) = table_stack.last() {
                inspect_efcore_property(node, rel_path, src, table_name, imports, consts, store);
            }
        }
        "field_declaration" => {
            if let Some(table_name) = table_stack.last() {
                inspect_efcore_field(node, rel_path, src, table_name, imports, consts, store);
            }
        }
        _ => {}
    }

    let enclosing = format_enclosing_symbol(ns_stack, type_stack, method_stack);

    // Obsolete pre-standard draft detection (`Kyber768`, `Dilithium3`, `SPHINCS+`, `Falcon-512`).
    if matches!(
        node.kind(),
        "identifier"
            | "string_literal"
            | "verbatim_string_literal"
            | "raw_string_literal"
            | "string_content"
            | "comment"
    ) {
        let txt = node_text(node, src);
        if let Some(draft) = detect_obsolete_draft(txt) {
            let line = (node.start_position().row + 1) as u32;
            if seen_drafts.insert((line, draft)) {
                store.cryptos.push(CryptoFact {
                    language: Language::CSharp,
                    library: "ast".to_string(),
                    api_symbol: "obsolete_draft_reference".to_string(),
                    algorithm: draft.to_string(),
                    purpose: CryptoPurpose::KeyExchange,
                    is_explicit_pin: true,
                    is_obsolete_draft: true,
                    enclosing_symbol: enclosing.clone(),
                    span: span_for_node(rel_path, node),
                });
            }
        }
    }

    match node.kind() {
        "invocation_expression" => {
            inspect_csharp_invocation(
                node,
                rel_path,
                src,
                imports,
                consts,
                var_types,
                table_stack.last().map(String::as_str),
                config_entity_stack.last().and_then(|e| e.as_deref()),
                enclosing.as_deref(),
                store,
            );
        }
        "object_creation_expression" => {
            inspect_csharp_object_creation(
                node,
                rel_path,
                src,
                imports,
                consts,
                enclosing.as_deref(),
                store,
            );
        }
        "implicit_object_creation_expression" => {
            inspect_csharp_implicit_new(
                node,
                rel_path,
                src,
                imports,
                consts,
                enclosing.as_deref(),
                store,
            );
        }
        "assignment_expression" => {
            inspect_csharp_assignment(
                node,
                rel_path,
                src,
                imports,
                consts,
                var_types,
                enclosing.as_deref(),
                store,
            );
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_csharp_node(
            child,
            rel_path,
            src,
            depth + 1,
            imports,
            project_types,
            consts,
            var_types,
            ns_stack,
            type_stack,
            table_stack,
            config_entity_stack,
            method_stack,
            seen_drafts,
            store,
        );
    }
}

fn collect_nested_local_types(type_node: Node<'_>, src: &str, imports: &mut CSharpImports) {
    let mut cursor = type_node.walk();
    for child in type_node.children(&mut cursor) {
        if child.kind() == "declaration_list" {
            let mut dc = child.walk();
            for member in child.children(&mut dc) {
                if matches!(
                    member.kind(),
                    "class_declaration"
                        | "struct_declaration"
                        | "record_declaration"
                        | "interface_declaration"
                        | "enum_declaration"
                        | "delegate_declaration"
                ) && !has_type_parameters(member)
                    && let Some(name) = member.child_by_field_name("name")
                {
                    imports.add_local_type(node_text(name, src));
                }
            }
        }
    }
}

fn collect_type_member_var_types(
    type_node: Node<'_>,
    src: &str,
    var_types: &mut HashMap<String, String>,
) {
    collect_parameter_list_var_types(type_node, src, var_types);
    let mut cursor = type_node.walk();
    for child in type_node.children(&mut cursor) {
        if child.kind() == "declaration_list" {
            let mut dc = child.walk();
            for member in child.children(&mut dc) {
                match member.kind() {
                    "field_declaration" => collect_var_types_from_decl(member, src, var_types),
                    "property_declaration" => {
                        if let (Some(ty), Some(name)) = (
                            member.child_by_field_name("type"),
                            member.child_by_field_name("name"),
                        ) {
                            record_var_type(
                                node_text(name, src),
                                node_text(ty, src),
                                None,
                                src,
                                var_types,
                            );
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

fn collect_parameter_list_var_types(
    owner: Node<'_>,
    src: &str,
    var_types: &mut HashMap<String, String>,
) {
    let mut cursor = owner.walk();
    for child in owner.children(&mut cursor) {
        if child.kind() == "parameter_list" {
            let mut pc = child.walk();
            for param in child.named_children(&mut pc) {
                if param.kind() == "parameter"
                    && let (Some(ty), Some(name)) = (
                        param.child_by_field_name("type"),
                        param.child_by_field_name("name"),
                    )
                {
                    record_var_type(
                        node_text(name, src),
                        node_text(ty, src),
                        None,
                        src,
                        var_types,
                    );
                }
            }
        }
    }
}

fn collect_var_types_from_decl(
    parent: Node<'_>,
    src: &str,
    var_types: &mut HashMap<String, String>,
) {
    let mut cursor = parent.walk();
    for child in parent.named_children(&mut cursor) {
        if child.kind() == "variable_declaration"
            && let Some(ty_node) = child.child_by_field_name("type")
        {
            let raw_ty = node_text(ty_node, src);
            let mut vc = child.walk();
            for decl in child.named_children(&mut vc) {
                if decl.kind() == "variable_declarator"
                    && let Some(name_node) = decl.child_by_field_name("name")
                {
                    let init = declarator_initializer(decl);
                    record_var_type(node_text(name_node, src), raw_ty, init, src, var_types);
                }
            }
        }
    }
}

fn record_var_type(
    raw_name: &str,
    raw_ty: &str,
    init: Option<Node<'_>>,
    src: &str,
    var_types: &mut HashMap<String, String>,
) {
    let name = raw_name.trim().trim_start_matches('@');
    if name.is_empty() {
        return;
    }
    let ty_trimmed = raw_ty.trim().trim_end_matches('?').trim();
    if ty_trimmed.is_empty() || ty_trimmed == "dynamic" {
        return;
    }
    if ty_trimmed == "var" {
        if let Some(init_node) = init {
            let mut cur = init_node;
            let mut hops = 0;
            while cur.kind() == "parenthesized_expression" && hops < 8 {
                let mut c = cur.walk();
                let Some(inner) = cur.named_children(&mut c).next() else {
                    break;
                };
                cur = inner;
                hops += 1;
            }
            if cur.kind() == "object_creation_expression"
                && let Some(t) = cur.child_by_field_name("type")
            {
                let inferred = node_text(t, src).trim().trim_end_matches('?').trim();
                if !inferred.is_empty() {
                    var_types.insert(name.to_string(), inferred.to_string());
                }
            }
        }
        return;
    }
    var_types.insert(name.to_string(), ty_trimmed.to_string());
}

fn lookup_var_type<'a>(expr: &str, var_types: &'a HashMap<String, String>) -> Option<&'a str> {
    let compact: String = expr.chars().filter(|c| !c.is_whitespace()).collect();
    let norm = compact
        .strip_prefix("this.")
        .unwrap_or(&compact)
        .trim_end_matches(['?', '!'])
        .trim_start_matches('@');
    var_types.get(norm).map(String::as_str)
}

fn is_kestrel_type(decl_ty: &str, expected_type: &str, imports: &CSharpImports) -> bool {
    if imports.matches_type(decl_ty, KESTREL_CORE_NS, expected_type) {
        return true;
    }
    let compact: String = decl_ty.chars().filter(|c| !c.is_whitespace()).collect();
    let expr = strip_global_prefix(&compact).trim_end_matches('?');
    expr == expected_type
        && !imports.is_local_type(expected_type)
        && imports.has_namespace_prefix("Microsoft.AspNetCore")
}

fn format_enclosing_symbol(
    ns_stack: &[String],
    type_stack: &[String],
    method_stack: &[String],
) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for ns in ns_stack {
        if !ns.is_empty() {
            parts.push(ns.as_str());
        }
    }
    for ty in type_stack {
        if !ty.is_empty() {
            parts.push(ty.as_str());
        }
    }
    for m in method_stack {
        if !m.is_empty() {
            parts.push(m.as_str());
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("."))
    }
}

fn compact_ident(raw: &str) -> String {
    let cleaned = strip_c_style_comments(raw);
    cleaned.split_whitespace().collect()
}

#[allow(clippy::too_many_arguments)]
fn inspect_csharp_invocation(
    call_node: Node<'_>,
    rel_path: &str,
    src: &str,
    imports: &CSharpImports,
    consts: &CSharpConsts,
    var_types: &HashMap<String, String>,
    current_table: Option<&str>,
    config_entity: Option<&str>,
    enclosing: Option<&str>,
    store: &mut FactStore,
) {
    let Some(func_node) = call_node.child_by_field_name("function") else {
        return;
    };
    let args_node = call_node.child_by_field_name("arguments");
    let args = args_node.map(collect_argument_nodes).unwrap_or_default();

    let (receiver_opt, method_name) = split_invocation_target(func_node, src);
    let method = method_name.trim();
    if method.is_empty() {
        return;
    }

    // 1. PQC APIs (`MLKem`, `MLDsa`, `SlhDsa`, `CompositeMLDsa`) -> `QuantumSafe` assets.
    if let Some(pqc_fact) = try_classify_pqc_call(
        receiver_opt.as_deref(),
        method,
        &args,
        rel_path,
        src,
        imports,
        enclosing,
        call_node,
    ) {
        store.cryptos.push(pqc_fact);
        return;
    }

    // 2. Long-lived classical signatures (`RSA.Create`, `ECDsa.Create`, `DSA.Create`).
    if method == "Create" {
        if matches_static_crypto_owner(receiver_opt.as_deref(), imports, "RSA") {
            store.cryptos.push(CryptoFact {
                language: Language::CSharp,
                library: "System.Security.Cryptography".to_string(),
                api_symbol: "RSA.Create".to_string(),
                algorithm: "RSA".to_string(),
                purpose: CryptoPurpose::SignatureLongLived,
                is_explicit_pin: true,
                is_obsolete_draft: false,
                enclosing_symbol: enclosing.map(str::to_string),
                span: span_for_node(rel_path, call_node),
            });
            return;
        }
        if matches_static_crypto_owner(receiver_opt.as_deref(), imports, "ECDsa") {
            let curve = args.first().and_then(|a| extract_eccurve_name(*a, src));
            let alg = match curve {
                Some(c) => format!("ECDSA ({c})"),
                None => "ECDSA".to_string(),
            };
            store.cryptos.push(CryptoFact {
                language: Language::CSharp,
                library: "System.Security.Cryptography".to_string(),
                api_symbol: "ECDsa.Create".to_string(),
                algorithm: alg,
                purpose: CryptoPurpose::SignatureLongLived,
                is_explicit_pin: true,
                is_obsolete_draft: false,
                enclosing_symbol: enclosing.map(str::to_string),
                span: span_for_node(rel_path, call_node),
            });
            return;
        }
        if matches_static_crypto_owner(receiver_opt.as_deref(), imports, "DSA") {
            store.cryptos.push(CryptoFact {
                language: Language::CSharp,
                library: "System.Security.Cryptography".to_string(),
                api_symbol: "DSA.Create".to_string(),
                algorithm: "DSA".to_string(),
                purpose: CryptoPurpose::SignatureLongLived,
                is_explicit_pin: true,
                is_obsolete_draft: false,
                enclosing_symbol: enclosing.map(str::to_string),
                span: span_for_node(rel_path, call_node),
            });
            return;
        }

        // 3. Classical KEX (`ECDiffieHellman.Create`).
        if matches_static_crypto_owner(receiver_opt.as_deref(), imports, "ECDiffieHellman") {
            let alg = args
                .first()
                .and_then(|a| extract_eccurve_name(*a, src))
                .unwrap_or_else(|| "ECDH".to_string());
            store.cryptos.push(CryptoFact {
                language: Language::CSharp,
                library: "System.Security.Cryptography".to_string(),
                api_symbol: "ECDiffieHellman.Create".to_string(),
                algorithm: alg,
                purpose: CryptoPurpose::KeyExchange,
                is_explicit_pin: true,
                is_obsolete_draft: false,
                enclosing_symbol: enclosing.map(str::to_string),
                span: span_for_node(rel_path, call_node),
            });
            return;
        }

        // 4. Obsolete symmetric ciphers (`DES.Create`, `TripleDES.Create`, `RC2.Create`).
        for (cls, alg) in [("DES", "DES"), ("TripleDES", "TripleDES"), ("RC2", "RC2")] {
            if matches_static_crypto_owner(receiver_opt.as_deref(), imports, cls) {
                store.cryptos.push(CryptoFact {
                    language: Language::CSharp,
                    library: "System.Security.Cryptography".to_string(),
                    api_symbol: format!("{cls}.Create"),
                    algorithm: alg.to_string(),
                    purpose: CryptoPurpose::DataEncryption,
                    is_explicit_pin: true,
                    is_obsolete_draft: false,
                    enclosing_symbol: enclosing.map(str::to_string),
                    span: span_for_node(rel_path, call_node),
                });
                return;
            }
        }

        // `SymmetricAlgorithm.Create("DES" | "TripleDES" | "3DES" | "RC2")`.
        if matches_static_crypto_owner(receiver_opt.as_deref(), imports, "SymmetricAlgorithm")
            && let Some(arg0) = args.first()
            && let Some(alg_raw) = resolve_csharp_string(*arg0, src, consts)
            && let Some(alg) = normalize_obsolete_dotnet_symmetric(&alg_raw)
        {
            store.cryptos.push(CryptoFact {
                language: Language::CSharp,
                library: "System.Security.Cryptography".to_string(),
                api_symbol: "SymmetricAlgorithm.Create".to_string(),
                algorithm: alg.to_string(),
                purpose: CryptoPurpose::DataEncryption,
                is_explicit_pin: true,
                is_obsolete_draft: false,
                enclosing_symbol: enclosing.map(str::to_string),
                span: span_for_node(rel_path, call_node),
            });
            return;
        }
    }

    if method == "CreateFromName"
        && matches_static_crypto_owner(receiver_opt.as_deref(), imports, "CryptoConfig")
        && let Some(arg0) = args.first()
        && let Some(alg_raw) = resolve_csharp_string(*arg0, src, consts)
        && let Some(alg) = normalize_obsolete_dotnet_symmetric(&alg_raw)
    {
        store.cryptos.push(CryptoFact {
            language: Language::CSharp,
            library: "System.Security.Cryptography".to_string(),
            api_symbol: "CryptoConfig.CreateFromName".to_string(),
            algorithm: alg.to_string(),
            purpose: CryptoPurpose::DataEncryption,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            enclosing_symbol: enclosing.map(str::to_string),
            span: span_for_node(rel_path, call_node),
        });
        return;
    }

    // 5. Explicit ECB methods (`aes.EncryptEcb(...)`, `aes.DecryptEcb(...)`).
    if matches!(method, "EncryptEcb" | "DecryptEcb")
        && imports.has_namespace("System.Security.Cryptography")
    {
        store.cryptos.push(CryptoFact {
            language: Language::CSharp,
            library: "System.Security.Cryptography".to_string(),
            api_symbol: format!("SymmetricAlgorithm.{method}"),
            algorithm: "ECB".to_string(),
            purpose: CryptoPurpose::DataEncryption,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            enclosing_symbol: enclosing.map(str::to_string),
            span: span_for_node(rel_path, call_node),
        });
        return;
    }

    // 6. Kestrel `UseHttps(...)` default TLS usage (unless the arguments contain an unconditional pin).
    if method == "UseHttps"
        && is_kestrel_use_https_context(receiver_opt.as_deref(), call_node, src, imports, var_types)
    {
        let has_nested_pin =
            args_node.is_some_and(|n| subtree_has_active_tls_pin(n, src, imports, 0));
        if !has_nested_pin {
            store.cryptos.push(CryptoFact {
                language: Language::CSharp,
                library: "Microsoft.AspNetCore.Server.Kestrel".to_string(),
                api_symbol: "ListenOptions.UseHttps".to_string(),
                algorithm: "default".to_string(),
                purpose: CryptoPurpose::KeyExchange,
                is_explicit_pin: false,
                is_obsolete_draft: false,
                enclosing_symbol: enclosing.map(str::to_string),
                span: span_for_node(rel_path, call_node),
            });
        }
        return;
    }

    // 7. `SslStream.AuthenticateAsServer[Async]` / `AuthenticateAsClient[Async]` protocol pins.
    let ssl_receiver_ok = if let Some(recv) = receiver_opt.as_deref() {
        if let Some(decl_ty) = lookup_var_type(recv, var_types) {
            imports.matches_type(decl_ty, NET_SECURITY_NS, "SslStream")
        } else {
            let lower = recv.to_ascii_lowercase();
            imports.has_namespace("System.Net.Security")
                || lower.contains("sslstream")
                || lower.contains("ssl_stream")
        }
    } else {
        imports.has_namespace("System.Net.Security")
    };
    if matches!(
        method,
        "AuthenticateAsServer"
            | "AuthenticateAsServerAsync"
            | "AuthenticateAsClient"
            | "AuthenticateAsClientAsync"
    ) && ssl_receiver_ok
    {
        for arg in &args {
            if let Some(proto_pin) = extract_protocol_pin_expr(*arg, src, imports, true) {
                store.cryptos.push(CryptoFact {
                    language: Language::CSharp,
                    library: "System.Net.Security".to_string(),
                    api_symbol: format!("SslStream.{method}"),
                    algorithm: proto_pin,
                    purpose: CryptoPurpose::ProtocolConfig,
                    is_explicit_pin: true,
                    is_obsolete_draft: false,
                    enclosing_symbol: enclosing.map(str::to_string),
                    span: span_for_node(rel_path, call_node),
                });
                return;
            }
        }
    }

    // 8. ASP.NET Core HTTP response cookie (`Response.Cookies.Append(name, value)`).
    if method == "Append"
        && let Some(ref recv) = receiver_opt
        && is_cookie_collection_receiver(recv, imports)
    {
        let name_node =
            find_named_arg_with_src(args_node, "key", src).or_else(|| args.first().copied());
        let val_node =
            find_named_arg_with_src(args_node, "value", src).or_else(|| args.get(1).copied());
        let cookie_name = name_node.and_then(|n| resolve_csharp_string(n, src, consts));
        let value_expr = val_node.map(|n| node_text(n, src)).unwrap_or("");
        if let Some(is_explicit_jwt_cookie) =
            classify_cookie_token_signal(cookie_name.as_deref(), value_expr)
        {
            store.cookies.push(CookieFact {
                language: Language::CSharp,
                api_symbol: "Response.Cookies.Append".to_string(),
                cookie_name,
                is_explicit_jwt_cookie,
                span: span_for_node(rel_path, call_node),
            });
        }
        return;
    }

    // 9. EF Core Fluent API (`builder.Property(x => x.Signature).HasMaxLength(256)`).
    if method == "HasMaxLength" && imports.has_namespace_prefix("Microsoft.EntityFrameworkCore") {
        inspect_efcore_fluent_has_max_length(
            call_node,
            func_node,
            args_node,
            &args,
            rel_path,
            src,
            consts,
            current_table,
            config_entity,
            store,
        );
    }
}

fn inspect_csharp_object_creation(
    new_node: Node<'_>,
    rel_path: &str,
    src: &str,
    imports: &CSharpImports,
    consts: &CSharpConsts,
    enclosing: Option<&str>,
    store: &mut FactStore,
) {
    let Some(type_node) = new_node.child_by_field_name("type") else {
        return;
    };
    let type_txt = node_text(type_node, src).trim();
    let args_node = new_node.child_by_field_name("arguments");
    let args = args_node.map(collect_argument_nodes).unwrap_or_default();

    // 1. Long-lived classical signature constructors.
    for (cls, alg) in [
        ("RSACryptoServiceProvider", "RSA"),
        ("RSACng", "RSA"),
        ("ECDsaCng", "ECDSA"),
        ("ECDsaCryptoServiceProvider", "ECDSA"),
        ("DSACryptoServiceProvider", "DSA"),
        ("DSACng", "DSA"),
    ] {
        if imports.matches_type(type_txt, CRYPTO_NS, cls) {
            store.cryptos.push(CryptoFact {
                language: Language::CSharp,
                library: "System.Security.Cryptography".to_string(),
                api_symbol: cls.to_string(),
                algorithm: alg.to_string(),
                purpose: CryptoPurpose::SignatureLongLived,
                is_explicit_pin: true,
                is_obsolete_draft: false,
                enclosing_symbol: enclosing.map(str::to_string),
                span: span_for_node(rel_path, new_node),
            });
            return;
        }
    }

    // 2. Classical KEX constructors (`new ECDiffieHellmanCng(...)`, `new CipherSuitesPolicy(...)`).
    if imports.matches_type(type_txt, CRYPTO_NS, "ECDiffieHellmanCng") {
        store.cryptos.push(CryptoFact {
            language: Language::CSharp,
            library: "System.Security.Cryptography".to_string(),
            api_symbol: "ECDiffieHellmanCng".to_string(),
            algorithm: "ECDH".to_string(),
            purpose: CryptoPurpose::KeyExchange,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            enclosing_symbol: enclosing.map(str::to_string),
            span: span_for_node(rel_path, new_node),
        });
        return;
    }

    if imports.matches_type(type_txt, NET_SECURITY_NS, "CipherSuitesPolicy") {
        if let Some(alg) = classify_cipher_suites_policy_arg(args.first().copied(), src) {
            store.cryptos.push(CryptoFact {
                language: Language::CSharp,
                library: "System.Net.Security".to_string(),
                api_symbol: "CipherSuitesPolicy".to_string(),
                algorithm: alg,
                purpose: CryptoPurpose::KeyExchange,
                is_explicit_pin: true,
                is_obsolete_draft: false,
                enclosing_symbol: enclosing.map(str::to_string),
                span: span_for_node(rel_path, new_node),
            });
        }
        return;
    }

    // 3. Default TLS usage (`new SslStream(...)`, `new HttpClient(...)`).
    if imports.matches_type(type_txt, NET_SECURITY_NS, "SslStream") {
        store.cryptos.push(CryptoFact {
            language: Language::CSharp,
            library: "System.Net.Security".to_string(),
            api_symbol: "SslStream".to_string(),
            algorithm: "default".to_string(),
            purpose: CryptoPurpose::KeyExchange,
            is_explicit_pin: false,
            is_obsolete_draft: false,
            enclosing_symbol: enclosing.map(str::to_string),
            span: span_for_node(rel_path, new_node),
        });
        return;
    }

    if imports.matches_type(type_txt, NET_HTTP_NS, "HttpClient") {
        let has_nested_pin =
            args_node.is_some_and(|n| subtree_has_active_tls_pin(n, src, imports, 0));
        if !has_nested_pin {
            store.cryptos.push(CryptoFact {
                language: Language::CSharp,
                library: "System.Net.Http".to_string(),
                api_symbol: "HttpClient".to_string(),
                algorithm: "default".to_string(),
                purpose: CryptoPurpose::KeyExchange,
                is_explicit_pin: false,
                is_obsolete_draft: false,
                enclosing_symbol: enclosing.map(str::to_string),
                span: span_for_node(rel_path, new_node),
            });
        }
        return;
    }

    // 4. Obsolete symmetric cipher constructors.
    for (cls, alg) in [
        ("DESCryptoServiceProvider", "DES"),
        ("TripleDESCryptoServiceProvider", "TripleDES"),
        ("TripleDESCng", "TripleDES"),
        ("RC2CryptoServiceProvider", "RC2"),
    ] {
        if imports.matches_type(type_txt, CRYPTO_NS, cls) {
            store.cryptos.push(CryptoFact {
                language: Language::CSharp,
                library: "System.Security.Cryptography".to_string(),
                api_symbol: cls.to_string(),
                algorithm: alg.to_string(),
                purpose: CryptoPurpose::DataEncryption,
                is_explicit_pin: true,
                is_obsolete_draft: false,
                enclosing_symbol: enclosing.map(str::to_string),
                span: span_for_node(rel_path, new_node),
            });
            return;
        }
    }

    // 5. Ephemeral JWT signing (`new SigningCredentials(key, SecurityAlgorithms.RsaSha256)`).
    if imports.matches_type(type_txt, IDENTITY_TOKENS_NS, "SigningCredentials") {
        emit_signing_credentials_fact(
            new_node, args_node, &args, rel_path, src, imports, consts, enclosing, store,
        );
    }
}

/// Handles C# 9+ target-typed `new(...)` expressions for `SigningCredentials`, e.g.:
/// `SigningCredentials creds = new(key, SecurityAlgorithms.RsaSha256);` or
/// `new SecurityTokenDescriptor { SigningCredentials = new(key, SecurityAlgorithms.RsaSha256) }`.
fn inspect_csharp_implicit_new(
    new_node: Node<'_>,
    rel_path: &str,
    src: &str,
    imports: &CSharpImports,
    consts: &CSharpConsts,
    enclosing: Option<&str>,
    store: &mut FactStore,
) {
    if !imports.has_namespace("Microsoft.IdentityModel.Tokens")
        && !imports.has_namespace_prefix("Microsoft.IdentityModel")
    {
        return;
    }

    let is_signing_creds_target = new_node.parent().is_some_and(|parent| match parent.kind() {
        "assignment_expression" => parent
            .child_by_field_name("left")
            .is_some_and(|lhs| node_text(lhs, src).trim().ends_with("SigningCredentials")),
        "property_declaration" => parent.child_by_field_name("type").is_some_and(|t| {
            imports.matches_type(
                node_text(t, src).trim(),
                IDENTITY_TOKENS_NS,
                "SigningCredentials",
            )
        }),
        "arrow_expression_clause" => parent.parent().is_some_and(|gp| match gp.kind() {
            "property_declaration" => gp.child_by_field_name("type").is_some_and(|t| {
                imports.matches_type(
                    node_text(t, src).trim(),
                    IDENTITY_TOKENS_NS,
                    "SigningCredentials",
                )
            }),
            "method_declaration" => gp.child_by_field_name("returns").is_some_and(|t| {
                imports.matches_type(
                    node_text(t, src).trim(),
                    IDENTITY_TOKENS_NS,
                    "SigningCredentials",
                )
            }),
            _ => false,
        }),
        "variable_declarator" | "equals_value_clause" => {
            let mut cur = Some(parent);
            while let Some(n) = cur {
                if n.kind() == "variable_declaration" || n.kind() == "property_declaration" {
                    return n.child_by_field_name("type").is_some_and(|t| {
                        imports.matches_type(
                            node_text(t, src).trim(),
                            IDENTITY_TOKENS_NS,
                            "SigningCredentials",
                        )
                    });
                }
                cur = n.parent();
            }
            false
        }
        _ => false,
    });

    if !is_signing_creds_target {
        return;
    }

    let mut cursor = new_node.walk();
    let args_node = new_node
        .named_children(&mut cursor)
        .find(|c| c.kind() == "argument_list");
    let args = args_node.map(collect_argument_nodes).unwrap_or_default();

    emit_signing_credentials_fact(
        new_node, args_node, &args, rel_path, src, imports, consts, enclosing, store,
    );
}

#[allow(clippy::too_many_arguments)]
fn emit_signing_credentials_fact(
    node: Node<'_>,
    args_node: Option<Node<'_>>,
    args: &[Node<'_>],
    rel_path: &str,
    src: &str,
    imports: &CSharpImports,
    consts: &CSharpConsts,
    enclosing: Option<&str>,
    store: &mut FactStore,
) {
    let alg_node =
        find_named_arg_with_src(args_node, "algorithm", src).or_else(|| args.get(1).copied());
    let Some(alg_expr) = alg_node else {
        return;
    };
    let alg = classify_security_algorithm_expr(alg_expr, src, imports).or_else(|| {
        resolve_csharp_string(alg_expr, src, consts).and_then(|s| normalize_dotnet_jwt_alg(&s))
    });
    if let Some(algorithm) = alg {
        store.cryptos.push(CryptoFact {
            language: Language::CSharp,
            library: "Microsoft.IdentityModel.Tokens".to_string(),
            api_symbol: "SigningCredentials".to_string(),
            algorithm,
            purpose: CryptoPurpose::SignatureEphemeralToken,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            enclosing_symbol: enclosing.map(str::to_string),
            span: span_for_node(rel_path, node),
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn inspect_csharp_assignment(
    assign_node: Node<'_>,
    rel_path: &str,
    src: &str,
    imports: &CSharpImports,
    consts: &CSharpConsts,
    var_types: &HashMap<String, String>,
    enclosing: Option<&str>,
    store: &mut FactStore,
) {
    let (Some(lhs), Some(rhs)) = (
        assign_node.child_by_field_name("left"),
        assign_node.child_by_field_name("right"),
    ) else {
        return;
    };

    let lhs_compact: String = node_text(lhs, src)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let lhs_member = lhs_compact
        .rsplit('.')
        .next()
        .unwrap_or(lhs_compact.as_str());

    let op_text = assign_node
        .child_by_field_name("operator")
        .map(|op| node_text(op, src).trim())
        .unwrap_or("=");
    let is_plain_assign = op_text == "=";
    // Compound `|=` preserves any existing TLS 1.3 bit, whereas plain `=` and bitwise `&=`
    // restrict the enabled mask to the RHS (stripping TLS 1.3 if omitted from RHS).
    let allows_tls12_cap = matches!(op_text, "=" | "&=");

    // 1. `EnabledSslProtocols = SslProtocols.Tls12` / `SslProtocols = ...` / `ServicePointManager.SecurityProtocol = ...`
    if matches!(lhs_member, "EnabledSslProtocols" | "SslProtocols")
        && let Some(proto_pin) = extract_protocol_pin_expr(rhs, src, imports, allows_tls12_cap)
    {
        store.cryptos.push(CryptoFact {
            language: Language::CSharp,
            library: "System.Net.Security".to_string(),
            api_symbol: lhs_member.to_string(),
            algorithm: proto_pin,
            purpose: CryptoPurpose::ProtocolConfig,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            enclosing_symbol: enclosing.map(str::to_string),
            span: span_for_node(rel_path, assign_node),
        });
        return;
    }

    if lhs_member == "SecurityProtocol"
        && (lhs_compact.ends_with("ServicePointManager.SecurityProtocol")
            || imports.has_static_type("System.Net.ServicePointManager"))
        && let Some(proto_pin) = extract_protocol_pin_expr(rhs, src, imports, allows_tls12_cap)
    {
        store.cryptos.push(CryptoFact {
            language: Language::CSharp,
            library: "System.Net".to_string(),
            api_symbol: "ServicePointManager.SecurityProtocol".to_string(),
            algorithm: proto_pin,
            purpose: CryptoPurpose::ProtocolConfig,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            enclosing_symbol: enclosing.map(str::to_string),
            span: span_for_node(rel_path, assign_node),
        });
        return;
    }

    // 2. `aes.Mode = CipherMode.ECB` / `Mode = CipherMode.ECB`.
    if lhs_member == "Mode" && is_cipher_mode_ecb(rhs, src, imports) {
        store.cryptos.push(CryptoFact {
            language: Language::CSharp,
            library: "System.Security.Cryptography".to_string(),
            api_symbol: "CipherMode.ECB".to_string(),
            algorithm: "ECB".to_string(),
            purpose: CryptoPurpose::DataEncryption,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            enclosing_symbol: enclosing.map(str::to_string),
            span: span_for_node(rel_path, assign_node),
        });
        return;
    }

    // 3. Kestrel code header limit (`options.Limits.MaxRequestHeadersTotalSize = 65536`).
    if lhs_member == "MaxRequestHeadersTotalSize"
        && is_plain_assign
        && is_kestrel_limits_context(assign_node, &lhs_compact, src, imports, var_types)
        && let Some(bytes) = eval_csharp_usize_expr(rhs, src, consts)
        && bytes > 0
        && bytes <= i32::MAX as usize
    {
        store.proxies.push(ProxyFact {
            system: ProxySystem::Kestrel,
            scope_path: vec!["Kestrel".to_string(), "Limits".to_string()],
            directive: ProxyDirective::MaxRequestHeaderBytes,
            values: vec![bytes.to_string()],
            effective_header_limit_bytes: Some(bytes),
            span: span_for_node(rel_path, assign_node),
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn try_classify_pqc_call(
    receiver_opt: Option<&str>,
    method: &str,
    args: &[Node<'_>],
    rel_path: &str,
    src: &str,
    imports: &CSharpImports,
    enclosing: Option<&str>,
    call_node: Node<'_>,
) -> Option<CryptoFact> {
    let is_pqc_method =
        method == "GenerateKey" || method == "Create" || method.starts_with("Import");
    if !is_pqc_method {
        return None;
    }

    let first_arg_text = args.first().map(|a| node_text(*a, src)).unwrap_or("");

    if matches_static_crypto_owner(receiver_opt, imports, "MLKem") {
        let alg = extract_mlkem_algorithm(first_arg_text);
        return Some(CryptoFact {
            language: Language::CSharp,
            library: "System.Security.Cryptography".to_string(),
            api_symbol: format!("MLKem.{method}"),
            algorithm: alg.to_string(),
            purpose: CryptoPurpose::KeyExchange,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            enclosing_symbol: enclosing.map(str::to_string),
            span: span_for_node(rel_path, call_node),
        });
    }

    if matches_static_crypto_owner(receiver_opt, imports, "MLDsa") {
        let alg = extract_mldsa_algorithm(first_arg_text);
        return Some(CryptoFact {
            language: Language::CSharp,
            library: "System.Security.Cryptography".to_string(),
            api_symbol: format!("MLDsa.{method}"),
            algorithm: alg.to_string(),
            purpose: CryptoPurpose::SignatureLongLived,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            enclosing_symbol: enclosing.map(str::to_string),
            span: span_for_node(rel_path, call_node),
        });
    }

    if matches_static_crypto_owner(receiver_opt, imports, "SlhDsa") {
        let alg = extract_slhdsa_algorithm(first_arg_text);
        return Some(CryptoFact {
            language: Language::CSharp,
            library: "System.Security.Cryptography".to_string(),
            api_symbol: format!("SlhDsa.{method}"),
            algorithm: alg,
            purpose: CryptoPurpose::SignatureLongLived,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            enclosing_symbol: enclosing.map(str::to_string),
            span: span_for_node(rel_path, call_node),
        });
    }

    if matches_static_crypto_owner(receiver_opt, imports, "CompositeMLDsa") {
        let alg = extract_composite_mldsa_algorithm(first_arg_text);
        return Some(CryptoFact {
            language: Language::CSharp,
            library: "System.Security.Cryptography".to_string(),
            api_symbol: format!("CompositeMLDsa.{method}"),
            algorithm: alg.to_string(),
            purpose: CryptoPurpose::SignatureLongLived,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            enclosing_symbol: enclosing.map(str::to_string),
            span: span_for_node(rel_path, call_node),
        });
    }

    None
}

fn extract_mlkem_algorithm(arg_text: &str) -> &'static str {
    let upper = arg_text.to_ascii_uppercase();
    if upper.contains("MLKEM512") || upper.contains("ML-KEM-512") {
        "ML-KEM-512"
    } else if upper.contains("MLKEM768") || upper.contains("ML-KEM-768") {
        "ML-KEM-768"
    } else if upper.contains("MLKEM1024") || upper.contains("ML-KEM-1024") {
        "ML-KEM-1024"
    } else {
        "ML-KEM"
    }
}

fn extract_mldsa_algorithm(arg_text: &str) -> &'static str {
    let upper = arg_text.to_ascii_uppercase();
    if upper.contains("MLDSA44") || upper.contains("ML-DSA-44") {
        "ML-DSA-44"
    } else if upper.contains("MLDSA65") || upper.contains("ML-DSA-65") {
        "ML-DSA-65"
    } else if upper.contains("MLDSA87") || upper.contains("ML-DSA-87") {
        "ML-DSA-87"
    } else {
        "ML-DSA"
    }
}

fn extract_slhdsa_algorithm(arg_text: &str) -> String {
    let member = arg_text.trim().rsplit('.').next().unwrap_or("").trim();
    if let Some(rest) = member.strip_prefix("SlhDsa")
        && !rest.is_empty()
    {
        let normalized = rest.replace('_', "-");
        return format!("SLH-DSA-{normalized}");
    }
    "SLH-DSA".to_string()
}

fn extract_composite_mldsa_algorithm(arg_text: &str) -> &'static str {
    let upper = arg_text.to_ascii_uppercase();
    if upper.contains("MLDSA44") || upper.contains("ML-DSA-44") {
        "Composite-ML-DSA-44"
    } else if upper.contains("MLDSA65") || upper.contains("ML-DSA-65") {
        "Composite-ML-DSA-65"
    } else if upper.contains("MLDSA87") || upper.contains("ML-DSA-87") {
        "Composite-ML-DSA-87"
    } else {
        "Composite-ML-DSA"
    }
}

fn matches_static_crypto_owner(
    receiver_opt: Option<&str>,
    imports: &CSharpImports,
    class_name: &str,
) -> bool {
    match receiver_opt {
        Some(recv) => imports.matches_type(recv, CRYPTO_NS, class_name),
        None => imports.has_static_type(&format!("System.Security.Cryptography.{class_name}")),
    }
}

fn is_cipher_mode_ecb(expr: Node<'_>, src: &str, imports: &CSharpImports) -> bool {
    let compact: String = node_text(expr, src)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if let Some((owner, member)) = compact.rsplit_once('.') {
        return member == "ECB" && imports.matches_type(owner, CRYPTO_NS, "CipherMode");
    }
    compact == "ECB" && imports.has_static_type("System.Security.Cryptography.CipherMode")
}

fn is_kestrel_use_https_context(
    receiver_opt: Option<&str>,
    call_node: Node<'_>,
    src: &str,
    imports: &CSharpImports,
    var_types: &HashMap<String, String>,
) -> bool {
    if has_enclosing_kestrel_listener_call(call_node, src) {
        return true;
    }
    if let Some(recv) = receiver_opt {
        if let Some(decl_ty) = lookup_var_type(recv, var_types) {
            return is_kestrel_type(decl_ty, "ListenOptions", imports);
        }
        if imports.has_namespace_prefix("Microsoft.AspNetCore") {
            let lower = recv.to_ascii_lowercase();
            if lower.contains("listen") || lower.contains("kestrel") {
                return true;
            }
        }
    }
    false
}

fn has_enclosing_kestrel_listener_call(node: Node<'_>, src: &str) -> bool {
    let mut cur = node.parent();
    let mut hops = 0;
    while let Some(n) = cur {
        if hops > 10 {
            break;
        }
        if n.kind() == "invocation_expression"
            && let Some(fn_node) = n.child_by_field_name("function")
        {
            let (_, m) = split_invocation_target(fn_node, src);
            if matches!(
                m.as_str(),
                "ConfigureKestrel"
                    | "UseKestrel"
                    | "ConfigureEndpointDefaults"
                    | "Listen"
                    | "ListenAnyIP"
                    | "ListenLocalhost"
                    | "ListenUnixSocket"
                    | "ListenHandle"
            ) {
                return true;
            }
        }
        cur = n.parent();
        hops += 1;
    }
    false
}

fn is_kestrel_limits_context(
    assign_node: Node<'_>,
    lhs_compact: &str,
    src: &str,
    imports: &CSharpImports,
    var_types: &HashMap<String, String>,
) -> bool {
    // 1. Direct `new KestrelServerLimits { MaxRequestHeadersTotalSize = ... }` initializer.
    if let Some(init) = assign_node.parent()
        && init.kind() == "initializer_expression"
        && let Some(new_expr) = init.parent()
        && new_expr.kind() == "object_creation_expression"
        && let Some(ty) = new_expr.child_by_field_name("type")
    {
        let ty_txt = node_text(ty, src).trim();
        let simple = strip_global_prefix(ty_txt)
            .rsplit('.')
            .next()
            .unwrap_or(ty_txt);
        if simple == "KestrelServerLimits" && !imports.is_local_type("KestrelServerLimits") {
            return true;
        }
    }

    // 2. Inside `ConfigureKestrel(...)` / `UseKestrel(...)` (works with .NET implicit usings).
    if has_enclosing_kestrel_listener_call(assign_node, src) {
        return true;
    }

    // 3. Declared receiver type (`KestrelServerLimits limits` or `KestrelServerOptions opts`).
    if let Some(recv) = lhs_compact.strip_suffix(".MaxRequestHeadersTotalSize") {
        if let Some(decl_ty) = lookup_var_type(recv, var_types) {
            return is_kestrel_type(decl_ty, "KestrelServerLimits", imports);
        }
        if let Some(base) = recv.strip_suffix(".Limits")
            && let Some(decl_ty) = lookup_var_type(base, var_types)
        {
            return is_kestrel_type(decl_ty, "KestrelServerOptions", imports);
        }
    }

    // 4. `options.Limits.MaxRequestHeadersTotalSize` with ASP.NET Core / Kestrel namespace imported.
    if lhs_compact.ends_with(".Limits.MaxRequestHeadersTotalSize")
        && imports.has_namespace_prefix("Microsoft.AspNetCore")
    {
        return true;
    }

    // 5. Direct Kestrel namespace import with `Limits` or `Kestrel` qualifier.
    imports.has_namespace_prefix("Microsoft.AspNetCore.Server.Kestrel")
        && (lhs_compact.contains("Limits.") || lhs_compact.contains("Kestrel"))
}

fn subtree_has_active_tls_pin(
    node: Node<'_>,
    src: &str,
    imports: &CSharpImports,
    depth: usize,
) -> bool {
    if depth >= 32 {
        return false;
    }
    match node.kind() {
        // Conditional / coalescing branches (`handler ?? new HttpClientHandler { ... }`, `c ? a : b`,
        // `if`, `switch`) leave a non-pinned execution path active, so never suppress default TLS.
        "conditional_expression"
        | "coalesce_expression"
        | "switch_expression"
        | "switch_statement"
        | "if_statement"
        | "catch_clause" => return false,
        "binary_expression" => {
            if node
                .child_by_field_name("operator")
                .is_some_and(|op| node_text(op, src).trim() == "??")
            {
                return false;
            }
        }
        "assignment_expression" => {
            if let (Some(lhs), Some(rhs)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) {
                let op_text = node
                    .child_by_field_name("operator")
                    .map(|op| node_text(op, src).trim())
                    .unwrap_or("=");
                let allows_tls12_cap = matches!(op_text, "=" | "&=");
                let lhs_txt: String = node_text(lhs, src)
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect();
                let member = lhs_txt.rsplit('.').next().unwrap_or(&lhs_txt);
                if matches!(member, "SslProtocols" | "EnabledSslProtocols")
                    && extract_protocol_pin_expr(rhs, src, imports, allows_tls12_cap).is_some()
                {
                    return true;
                }
            }
        }
        "object_creation_expression" => {
            if let Some(ty) = node.child_by_field_name("type")
                && imports.matches_type(
                    node_text(ty, src).trim(),
                    NET_SECURITY_NS,
                    "CipherSuitesPolicy",
                )
            {
                let args = node
                    .child_by_field_name("arguments")
                    .map(collect_argument_nodes)
                    .unwrap_or_default();
                if classify_cipher_suites_policy_arg(args.first().copied(), src).is_some() {
                    return true;
                }
            }
        }
        _ => {}
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if subtree_has_active_tls_pin(child, src, imports, depth + 1) {
            return true;
        }
    }
    false
}

fn is_cookie_collection_receiver(receiver: &str, imports: &CSharpImports) -> bool {
    let compact: String = receiver.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.ends_with("Response.Cookies") {
        return true;
    }
    let last = compact.rsplit('.').next().unwrap_or(&compact);
    last == "Cookies"
        && (imports.has_namespace_prefix("Microsoft.AspNetCore")
            || compact.contains("Response")
            || compact.contains("HttpContext"))
}

fn extract_eccurve_name(arg_node: Node<'_>, src: &str) -> Option<String> {
    let txt = node_text(arg_node, src).trim();
    if !txt.contains("NamedCurves") && !txt.contains("ECCurve") {
        return None;
    }
    let member = txt.rsplit('.').next()?.trim();
    if member.is_empty() {
        None
    } else {
        Some(member.to_string())
    }
}

fn classify_cipher_suites_policy_arg(arg_opt: Option<Node<'_>>, src: &str) -> Option<String> {
    let Some(arg) = arg_opt else {
        return Some("CipherSuitesPolicy".to_string());
    };
    // Only inspect direct literal sequence expressions (arrays, collection expressions, list
    // initializers, `ImmutableArray.Create(...)`). Arbitrary expressions like LINQ `Where(...)`
    // filters or variables may exclude TLS 1.3 suites and conservatively report as an explicit pin.
    let Some(suites) = extract_literal_cipher_suites(arg, src) else {
        return Some("CipherSuitesPolicy".to_string());
    };
    if suites.is_empty() {
        return Some("CipherSuitesPolicy".to_string());
    }
    let allows_tls13 = suites.iter().any(|s| is_tls13_cipher_suite(s));
    if allows_tls13 {
        None
    } else {
        Some(suites.join(","))
    }
}

fn extract_literal_cipher_suites(node: Node<'_>, src: &str) -> Option<Vec<String>> {
    let mut cur = node;
    let mut unwrap_depth = 0;
    while cur.kind() == "parenthesized_expression" && unwrap_depth < 16 {
        let mut c = cur.walk();
        cur = cur.named_children(&mut c).next()?;
        unwrap_depth += 1;
    }

    let elements: Vec<Node<'_>> = match cur.kind() {
        "array_creation_expression" | "implicit_array_creation_expression" => {
            let mut c = cur.walk();
            let init = cur
                .named_children(&mut c)
                .find(|ch| ch.kind() == "initializer_expression")?;
            let mut ic = init.walk();
            init.named_children(&mut ic).collect()
        }
        "collection_expression" => {
            let mut c = cur.walk();
            let mut elems = Vec::new();
            for ch in cur.named_children(&mut c) {
                if ch.kind() == "collection_element" {
                    let mut ec = ch.walk();
                    elems.push(ch.named_children(&mut ec).next()?);
                } else {
                    elems.push(ch);
                }
            }
            elems
        }
        "object_creation_expression" => {
            let init = cur.child_by_field_name("initializer")?;
            let mut ic = init.walk();
            init.named_children(&mut ic).collect()
        }
        "invocation_expression" => {
            let f = cur.child_by_field_name("function")?;
            let (recv, method) = split_invocation_target(f, src);
            let is_literal_factory = method == "Create"
                && recv
                    .as_deref()
                    .is_some_and(|r| r.ends_with("ImmutableArray") || r.ends_with("ImmutableList"));
            if !is_literal_factory {
                return None;
            }
            cur.child_by_field_name("arguments")
                .map(collect_argument_nodes)
                .unwrap_or_default()
        }
        _ => return None,
    };

    let mut suites = Vec::with_capacity(elements.len());
    for elem in elements {
        let suite = parse_direct_tls_cipher_suite(elem, src)?;
        suites.push(suite);
    }
    Some(suites)
}

fn parse_direct_tls_cipher_suite(mut node: Node<'_>, src: &str) -> Option<String> {
    let mut unwrap_depth = 0;
    while node.kind() == "parenthesized_expression" && unwrap_depth < 16 {
        let mut c = node.walk();
        node = node.named_children(&mut c).next()?;
        unwrap_depth += 1;
    }
    if node.kind() == "member_access_expression" {
        let txt: String = node_text(node, src)
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if let Some((owner, member)) = txt.rsplit_once('.')
            && (owner == "TlsCipherSuite" || owner.ends_with(".TlsCipherSuite"))
            && member.starts_with("TLS_")
        {
            return Some(member.to_string());
        }
    } else if node.kind() == "identifier" {
        let txt = node_text(node, src).trim();
        if txt.starts_with("TLS_") {
            return Some(txt.to_string());
        }
    }
    None
}

fn is_tls13_cipher_suite(suite: &str) -> bool {
    matches!(
        suite,
        "TLS_AES_128_GCM_SHA256"
            | "TLS_AES_256_GCM_SHA384"
            | "TLS_CHACHA20_POLY1305_SHA256"
            | "TLS_AES_128_CCM_SHA256"
            | "TLS_AES_128_CCM_8_SHA256"
    )
}

/// Evaluates a bitwise-OR expression of `SslProtocols.*` or `SecurityProtocolType.*` flags.
/// Returns `Some(joined)` when deprecated protocols (`< TLS 1.2`) are enabled or (when
/// `allow_tls12_cap` is true and every operand resolved cleanly) when the mask caps TLS at 1.2
/// without allowing TLS 1.3.
fn extract_protocol_pin_expr(
    node: Node<'_>,
    src: &str,
    imports: &CSharpImports,
    allow_tls12_cap: bool,
) -> Option<String> {
    let mut protos: Vec<&'static str> = Vec::new();
    let mut has_unknown = false;
    collect_protocol_flags(node, src, imports, 0, &mut protos, &mut has_unknown);
    if protos.is_empty() {
        return None;
    }

    let mut has_deprecated = false;
    let mut has_tls12 = false;
    let mut has_tls13 = false;

    for &p in &protos {
        match p {
            "SSLv2" | "SSLv3" | "TLSv1.0" | "TLSv1.1" => has_deprecated = true,
            "TLSv1.2" => has_tls12 = true,
            "TLSv1.3" => has_tls13 = true,
            _ => {}
        }
    }

    if has_deprecated || (allow_tls12_cap && has_tls12 && !has_tls13 && !has_unknown) {
        let mut deduped = Vec::new();
        for p in protos {
            if !deduped.contains(&p) {
                deduped.push(p);
            }
        }
        Some(deduped.join(","))
    } else {
        None
    }
}

fn collect_protocol_flags(
    node: Node<'_>,
    src: &str,
    imports: &CSharpImports,
    depth: usize,
    out: &mut Vec<&'static str>,
    has_unknown: &mut bool,
) {
    if depth >= 32 {
        *has_unknown = true;
        return;
    }
    match node.kind() {
        "parenthesized_expression" => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                collect_protocol_flags(child, src, imports, depth + 1, out, has_unknown);
            }
        }
        "binary_expression" => {
            let is_bitor = node
                .child_by_field_name("operator")
                .is_some_and(|op| node_text(op, src).trim() == "|");
            if is_bitor {
                if let Some(l) = node.child_by_field_name("left") {
                    collect_protocol_flags(l, src, imports, depth + 1, out, has_unknown);
                } else {
                    *has_unknown = true;
                }
                if let Some(r) = node.child_by_field_name("right") {
                    collect_protocol_flags(r, src, imports, depth + 1, out, has_unknown);
                } else {
                    *has_unknown = true;
                }
            } else {
                *has_unknown = true;
            }
        }
        "member_access_expression" | "identifier" => {
            let compact: String = node_text(node, src)
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            let member = if let Some((owner, m)) = compact.rsplit_once('.') {
                let is_ssl_proto = imports.matches_type(owner, AUTH_NS, "SslProtocols");
                let is_sec_proto = imports.matches_type(owner, NET_NS, "SecurityProtocolType");
                if !is_ssl_proto && !is_sec_proto {
                    *has_unknown = true;
                    return;
                }
                m
            } else if imports.has_static_type("System.Security.Authentication.SslProtocols")
                || imports.has_static_type("System.Net.SecurityProtocolType")
            {
                compact.as_str()
            } else {
                *has_unknown = true;
                return;
            };

            match member {
                "Ssl2" => out.push("SSLv2"),
                "Ssl3" => out.push("SSLv3"),
                "Tls" => out.push("TLSv1.0"),
                "Tls11" => out.push("TLSv1.1"),
                "Tls12" => out.push("TLSv1.2"),
                "Tls13" => out.push("TLSv1.3"),
                // `SslProtocols.Default` = `Ssl3 | Tls` (deprecated in .NET).
                "Default" => {
                    out.push("SSLv3");
                    out.push("TLSv1.0");
                }
                // `None` / `SystemDefault` delegate protocol choice to the OS.
                "None" | "SystemDefault" => {}
                _ => {
                    *has_unknown = true;
                }
            }
        }
        _ => {
            *has_unknown = true;
        }
    }
}

fn classify_security_algorithm_expr(
    node: Node<'_>,
    src: &str,
    imports: &CSharpImports,
) -> Option<String> {
    let compact: String = node_text(node, src)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let member = if let Some((owner, m)) = compact.rsplit_once('.') {
        if !imports.matches_type(owner, IDENTITY_TOKENS_NS, "SecurityAlgorithms") {
            return None;
        }
        m
    } else if imports.has_static_type("Microsoft.IdentityModel.Tokens.SecurityAlgorithms") {
        compact.as_str()
    } else {
        return None;
    };

    map_security_algorithm_constant(member)
}

fn map_security_algorithm_constant(member: &str) -> Option<String> {
    match member {
        "RsaSha256" | "RsaSha256Signature" => Some("RS256".to_string()),
        "RsaSha384" | "RsaSha384Signature" => Some("RS384".to_string()),
        "RsaSha512" | "RsaSha512Signature" => Some("RS512".to_string()),
        "EcdsaSha256" | "EcdsaSha256Signature" => Some("ES256".to_string()),
        "EcdsaSha384" | "EcdsaSha384Signature" => Some("ES384".to_string()),
        "EcdsaSha512" | "EcdsaSha512Signature" => Some("ES512".to_string()),
        "RsaSsaPssSha256" | "RsaSsaPssSha256Signature" => Some("PS256".to_string()),
        "RsaSsaPssSha384" | "RsaSsaPssSha384Signature" => Some("PS384".to_string()),
        "RsaSsaPssSha512" | "RsaSsaPssSha512Signature" => Some("PS512".to_string()),
        "MlDsa44" => Some("ML-DSA-44".to_string()),
        "MlDsa65" => Some("ML-DSA-65".to_string()),
        "MlDsa87" => Some("ML-DSA-87".to_string()),
        _ => None,
    }
}

fn normalize_dotnet_jwt_alg(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some(mapped) = map_security_algorithm_constant(trimmed) {
        return Some(mapped);
    }
    let upper = trimmed.to_ascii_uppercase();
    match upper.as_str() {
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" | "ES256" | "ES384" | "ES512" => {
            Some(upper)
        }
        "EDDSA" => Some("EdDSA".to_string()),
        "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87" => Some(upper),
        _ => None,
    }
}

fn normalize_obsolete_dotnet_symmetric(raw: &str) -> Option<&'static str> {
    let upper = raw.trim().to_ascii_uppercase();
    match upper.as_str() {
        "DES" | "SYSTEM.SECURITY.CRYPTOGRAPHY.DES" => Some("DES"),
        "3DES" | "TRIPLEDES" | "TRIPLE DES" | "SYSTEM.SECURITY.CRYPTOGRAPHY.TRIPLEDES" => {
            Some("TripleDES")
        }
        "RC2" | "SYSTEM.SECURITY.CRYPTOGRAPHY.RC2" => Some("RC2"),
        _ => None,
    }
}

fn split_invocation_target(func_node: Node<'_>, src: &str) -> (Option<String>, String) {
    match func_node.kind() {
        "member_access_expression" => {
            let recv = func_node
                .child_by_field_name("expression")
                .map(|n| node_text(n, src).trim().to_string());
            let name = func_node
                .child_by_field_name("name")
                .map(|n| strip_generic_args(node_text(n, src).trim()).to_string())
                .unwrap_or_default();
            (recv, name)
        }
        "identifier" | "generic_name" => {
            let name = strip_generic_args(node_text(func_node, src).trim()).to_string();
            (None, name)
        }
        _ => (None, String::new()),
    }
}

fn strip_generic_args(s: &str) -> &str {
    s.split('<').next().unwrap_or(s).trim()
}

fn collect_argument_nodes(args_list: Node<'_>) -> Vec<Node<'_>> {
    let mut out = Vec::new();
    let mut cursor = args_list.walk();
    for child in args_list.named_children(&mut cursor) {
        if child.kind() == "argument" {
            if let Some(expr) = unwrap_argument_expr(child) {
                out.push(expr);
            }
        } else {
            out.push(child);
        }
    }
    out
}

fn unwrap_argument_expr(arg: Node<'_>) -> Option<Node<'_>> {
    let name_id = arg.child_by_field_name("name").map(|n| n.id());
    let mut cursor = arg.walk();
    for child in arg.named_children(&mut cursor) {
        if Some(child.id()) == name_id || child.kind() == "name_colon" {
            continue;
        }
        return Some(child);
    }
    None
}

fn find_named_arg_with_src<'a>(
    args_list: Option<Node<'a>>,
    want_name: &str,
    src: &str,
) -> Option<Node<'a>> {
    let args_list = args_list?;
    let mut cursor = args_list.walk();
    for child in args_list.named_children(&mut cursor) {
        if child.kind() != "argument" {
            continue;
        }
        let has_name = child
            .child_by_field_name("name")
            .is_some_and(|n| node_text(n, src).trim() == want_name)
            || {
                let mut ac = child.walk();
                child.named_children(&mut ac).any(|sub| {
                    sub.kind() == "name_colon"
                        && node_text(sub, src).trim().trim_end_matches(':').trim() == want_name
                })
            };
        if has_name {
            return unwrap_argument_expr(child);
        }
    }
    None
}

fn unquote_csharp_string_node(node: Node<'_>, src: &str) -> Option<String> {
    let raw = node_text(node, src).trim();
    match node.kind() {
        "string_literal" => {
            let inner = raw.strip_prefix('"')?.strip_suffix('"')?;
            Some(unescape_csharp_regular_string(inner))
        }
        "verbatim_string_literal" => {
            let inner = raw.strip_prefix("@\"")?.strip_suffix('"')?;
            Some(inner.replace("\"\"", "\""))
        }
        "raw_string_literal" => {
            let quote_count = raw.bytes().take_while(|&b| b == b'"').count();
            if quote_count < 3 || raw.len() < quote_count * 2 {
                return None;
            }
            let inner = raw.get(quote_count..raw.len() - quote_count)?;
            Some(inner.trim().to_string())
        }
        _ => None,
    }
}

fn unescape_csharp_regular_string(inner: &str) -> String {
    if !inner.contains('\\') {
        return inner.to_string();
    }
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\'
            && let Some(next) = chars.next()
        {
            match next {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                '\\' => out.push('\\'),
                '"' => out.push('"'),
                '\'' => out.push('\''),
                other => {
                    out.push('\\');
                    out.push(other);
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn resolve_csharp_string(node: Node<'_>, src: &str, consts: &CSharpConsts) -> Option<String> {
    if let Some(lit) = unquote_csharp_string_node(node, src) {
        return Some(lit);
    }
    let compact: String = node_text(node, src)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if compact.is_empty() {
        return None;
    }
    consts.strings.get(&compact).cloned().or_else(|| {
        compact
            .rsplit_once('.')
            .and_then(|(_, last)| consts.strings.get(last).cloned())
    })
}

fn eval_csharp_usize_expr(node: Node<'_>, src: &str, consts: &CSharpConsts) -> Option<usize> {
    eval_csharp_usize_expr_bounded(node, src, consts, 0)
}

fn eval_csharp_usize_expr_bounded(
    node: Node<'_>,
    src: &str,
    consts: &CSharpConsts,
    depth: usize,
) -> Option<usize> {
    const MAX_EXPR_DEPTH: usize = 32;
    if depth >= MAX_EXPR_DEPTH {
        return None;
    }
    match node.kind() {
        "parenthesized_expression" => {
            let mut cursor = node.walk();
            let inner = node.named_children(&mut cursor).next()?;
            eval_csharp_usize_expr_bounded(inner, src, consts, depth + 1)
        }
        "integer_literal" => parse_csharp_int_literal(node_text(node, src)),
        "binary_expression" => {
            let op = node
                .child_by_field_name("operator")
                .map(|n| node_text(n, src).trim())?;
            let lhs = eval_csharp_usize_expr_bounded(
                node.child_by_field_name("left")?,
                src,
                consts,
                depth + 1,
            )?;
            let rhs = eval_csharp_usize_expr_bounded(
                node.child_by_field_name("right")?,
                src,
                consts,
                depth + 1,
            )?;
            match op {
                "*" => lhs.checked_mul(rhs),
                "+" => lhs.checked_add(rhs),
                "-" => lhs.checked_sub(rhs),
                _ => None,
            }
        }
        "identifier" | "member_access_expression" => {
            let compact: String = node_text(node, src)
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            consts.ints.get(&compact).copied().or_else(|| {
                compact
                    .rsplit_once('.')
                    .and_then(|(_, last)| consts.ints.get(last).copied())
            })
        }
        _ => None,
    }
}

fn parse_csharp_int_literal(raw: &str) -> Option<usize> {
    let cleaned = raw
        .trim()
        .trim_end_matches(['u', 'U', 'l', 'L'])
        .replace('_', "");
    if let Some(hex) = cleaned
        .strip_prefix("0x")
        .or_else(|| cleaned.strip_prefix("0X"))
    {
        usize::from_str_radix(hex, 16).ok()
    } else {
        cleaned.parse::<usize>().ok()
    }
}

// --- EF Core schema column extraction (DataAnnotations + Fluent API) ---

fn csharp_column_storage(raw_type: &str) -> Option<ColumnStorage> {
    let compact: String = raw_type.chars().filter(|c| !c.is_whitespace()).collect();
    let base = strip_global_prefix(&compact).trim_end_matches('?');
    match base {
        "string" | "String" | "System.String" => Some(ColumnStorage::Text),
        "byte[]" | "Byte[]" | "System.Byte[]" => Some(ColumnStorage::Binary),
        _ => None,
    }
}

fn collect_csharp_field_storage(
    field_node: Node<'_>,
    src: &str,
    type_stack: &[String],
    consts: &mut CSharpConsts,
) {
    let Some(cls) = type_stack.last() else {
        return;
    };
    let mut cursor = field_node.walk();
    let Some(var_decl) = field_node
        .named_children(&mut cursor)
        .find(|c| c.kind() == "variable_declaration")
    else {
        return;
    };
    let Some(type_node) = var_decl.child_by_field_name("type") else {
        return;
    };
    let Some(storage) = csharp_column_storage(node_text(type_node, src)) else {
        return;
    };
    let mut vc = var_decl.walk();
    for decl in var_decl.named_children(&mut vc) {
        if decl.kind() == "variable_declarator"
            && let Some(name_node) = decl.child_by_field_name("name")
        {
            let name = node_text(name_node, src).trim().to_string();
            if !name.is_empty() {
                consts.member_storage.insert((cls.clone(), name), storage);
            }
        }
    }
}

fn collect_attributes<'a>(node: Node<'a>) -> Vec<Node<'a>> {
    let mut attrs = Vec::new();
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == "attribute_list" {
            let mut ac = child.walk();
            for sub in child.named_children(&mut ac) {
                if sub.kind() == "attribute" {
                    attrs.push(sub);
                }
            }
        }
    }
    attrs
}

fn matches_csharp_attribute(
    attr: Node<'_>,
    src: &str,
    imports: &CSharpImports,
    expected_ns: &[&str],
    short_name: &str,
) -> bool {
    let Some(name_node) = attr.child_by_field_name("name") else {
        return false;
    };
    let raw = node_text(name_node, src).trim();
    let full_name = format!("{short_name}Attribute");
    imports.matches_type(raw, expected_ns, short_name)
        || imports.matches_type(raw, expected_ns, &full_name)
}

fn extract_attr_positional_arg<'a>(attr: Node<'a>, index: usize) -> Option<Node<'a>> {
    let mut cursor = attr.walk();
    let args_list = attr
        .named_children(&mut cursor)
        .find(|c| c.kind() == "attribute_argument_list")?;
    let mut pos = 0usize;
    let mut ac = args_list.walk();
    for arg in args_list.named_children(&mut ac) {
        if arg.kind() != "attribute_argument" {
            continue;
        }
        if arg.child_by_field_name("name").is_some() {
            continue;
        }
        if pos == index {
            let mut ec = arg.walk();
            return arg.named_children(&mut ec).next();
        }
        pos += 1;
    }
    None
}

fn extract_attr_named_arg<'a>(attr: Node<'a>, want_name: &str, src: &str) -> Option<Node<'a>> {
    let mut cursor = attr.walk();
    let args_list = attr
        .named_children(&mut cursor)
        .find(|c| c.kind() == "attribute_argument_list")?;
    let mut ac = args_list.walk();
    for arg in args_list.named_children(&mut ac) {
        if arg.kind() != "attribute_argument" {
            continue;
        }
        let Some(name_node) = arg.child_by_field_name("name") else {
            continue;
        };
        if node_text(name_node, src).trim() == want_name {
            let name_id = name_node.id();
            let mut ec = arg.walk();
            return arg.named_children(&mut ec).find(|c| c.id() != name_id);
        }
    }
    None
}

fn extract_efcore_table_attribute(
    type_node: Node<'_>,
    src: &str,
    imports: &CSharpImports,
    consts: &CSharpConsts,
) -> Option<String> {
    for attr in collect_attributes(type_node) {
        if matches_csharp_attribute(attr, src, imports, DATA_ANNOTATIONS_SCHEMA_NS, "Table") {
            let arg = extract_attr_positional_arg(attr, 0)
                .or_else(|| extract_attr_named_arg(attr, "name", src))
                .or_else(|| extract_attr_named_arg(attr, "Name", src));
            if let Some(n) = arg
                .and_then(|a| resolve_csharp_string(a, src, consts))
                .filter(|s| !s.trim().is_empty())
            {
                return Some(n);
            }
        }
    }
    None
}

/// Extracts `TEntity` from a class implementing `IEntityTypeConfiguration<TEntity>`.
fn extract_entity_type_config_target(type_node: Node<'_>, src: &str) -> Option<String> {
    let mut cursor = type_node.walk();
    let base_list = type_node
        .named_children(&mut cursor)
        .find(|c| c.kind() == "base_list")?;
    let txt = node_text(base_list, src);
    let idx = txt.find("IEntityTypeConfiguration<")?;
    let after = &txt[idx + "IEntityTypeConfiguration<".len()..];
    let end = after.find('>')?;
    let inner = after[..end].trim();
    let simple = inner.rsplit('.').next().unwrap_or(inner).trim();
    if simple.is_empty() {
        None
    } else {
        Some(simple.to_string())
    }
}

fn inspect_efcore_record_params(
    record_node: Node<'_>,
    rel_path: &str,
    src: &str,
    table_name: &str,
    imports: &CSharpImports,
    consts: &CSharpConsts,
    store: &mut FactStore,
) {
    let mut cursor = record_node.walk();
    let Some(param_list) = record_node
        .named_children(&mut cursor)
        .find(|c| c.kind() == "parameter_list")
    else {
        return;
    };
    let mut pc = param_list.walk();
    for param in param_list.named_children(&mut pc) {
        if param.kind() != "parameter" {
            continue;
        }
        let (Some(type_node), Some(name_node)) = (
            param.child_by_field_name("type"),
            param.child_by_field_name("name"),
        ) else {
            continue;
        };
        let Some(storage) = csharp_column_storage(node_text(type_node, src)) else {
            continue;
        };
        let prop_name = node_text(name_node, src).trim();
        if prop_name.is_empty() {
            continue;
        }
        emit_efcore_annotated_member(
            param, prop_name, storage, table_name, rel_path, src, imports, consts, store,
        );
    }
}

fn inspect_efcore_property(
    prop_node: Node<'_>,
    rel_path: &str,
    src: &str,
    table_name: &str,
    imports: &CSharpImports,
    consts: &CSharpConsts,
    store: &mut FactStore,
) {
    let (Some(type_node), Some(name_node)) = (
        prop_node.child_by_field_name("type"),
        prop_node.child_by_field_name("name"),
    ) else {
        return;
    };
    let Some(storage) = csharp_column_storage(node_text(type_node, src)) else {
        return;
    };
    let prop_name = node_text(name_node, src).trim();
    if prop_name.is_empty() {
        return;
    }
    emit_efcore_annotated_member(
        prop_node, prop_name, storage, table_name, rel_path, src, imports, consts, store,
    );
}

fn inspect_efcore_field(
    field_node: Node<'_>,
    rel_path: &str,
    src: &str,
    table_name: &str,
    imports: &CSharpImports,
    consts: &CSharpConsts,
    store: &mut FactStore,
) {
    let mut cursor = field_node.walk();
    let Some(var_decl) = field_node
        .named_children(&mut cursor)
        .find(|c| c.kind() == "variable_declaration")
    else {
        return;
    };
    let Some(type_node) = var_decl.child_by_field_name("type") else {
        return;
    };
    let Some(storage) = csharp_column_storage(node_text(type_node, src)) else {
        return;
    };
    let mut vc = var_decl.walk();
    for decl in var_decl.named_children(&mut vc) {
        if decl.kind() == "variable_declarator"
            && let Some(name_node) = decl.child_by_field_name("name")
        {
            let name = node_text(name_node, src).trim();
            if !name.is_empty() {
                emit_efcore_annotated_member(
                    field_node, name, storage, table_name, rel_path, src, imports, consts, store,
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_efcore_annotated_member(
    member_node: Node<'_>,
    member_name: &str,
    storage: ColumnStorage,
    table_name: &str,
    rel_path: &str,
    src: &str,
    imports: &CSharpImports,
    consts: &CSharpConsts,
    store: &mut FactStore,
) {
    let attrs = collect_attributes(member_node);
    if attrs.is_empty() {
        return;
    }

    let mut max_len: Option<usize> = None;
    let mut declared_attr: Option<String> = None;
    let mut explicit_col_name: Option<String> = None;
    let mut col_type_name: Option<String> = None;

    for attr in attrs {
        if matches_csharp_attribute(attr, src, imports, DATA_ANNOTATIONS_NS, "MaxLength") {
            let arg = extract_attr_positional_arg(attr, 0)
                .or_else(|| extract_attr_named_arg(attr, "length", src));
            if let Some(n) = arg
                .and_then(|a| eval_csharp_usize_expr(a, src, consts))
                .filter(|&n| n > 0)
                && max_len.is_none_or(|prev| n < prev)
            {
                max_len = Some(n);
                declared_attr = Some(match storage {
                    ColumnStorage::Text => format!("[MaxLength({n})] string"),
                    ColumnStorage::Binary => format!("[MaxLength({n})] byte[]"),
                });
            }
        } else if matches_csharp_attribute(attr, src, imports, DATA_ANNOTATIONS_NS, "StringLength")
            && storage == ColumnStorage::Text
        {
            let arg = extract_attr_positional_arg(attr, 0)
                .or_else(|| extract_attr_named_arg(attr, "maximumLength", src));
            if let Some(n) = arg
                .and_then(|a| eval_csharp_usize_expr(a, src, consts))
                .filter(|&n| n > 0)
                && max_len.is_none_or(|prev| n < prev)
            {
                max_len = Some(n);
                declared_attr = Some(format!("[StringLength({n})] string"));
            }
        } else if matches_csharp_attribute(attr, src, imports, DATA_ANNOTATIONS_SCHEMA_NS, "Column")
        {
            if let Some(col_arg) = extract_attr_positional_arg(attr, 0)
                .or_else(|| extract_attr_named_arg(attr, "name", src))
                .or_else(|| extract_attr_named_arg(attr, "Name", src))
                && let Some(name) = resolve_csharp_string(col_arg, src, consts)
                && !name.trim().is_empty()
            {
                explicit_col_name = Some(name);
            }
            if let Some(ty_arg) = extract_attr_named_arg(attr, "TypeName", src)
                && let Some(ty) = resolve_csharp_string(ty_arg, src, consts)
                && !ty.trim().is_empty()
            {
                col_type_name = Some(ty);
            }
        }
    }

    // Honor explicit SQL column type & width from `[Column(TypeName = "varchar(256)")]`:
    // take the tighter width if both `[MaxLength]`/`[StringLength]` and `TypeName` are specified,
    // and adopt the SQL column's text/binary storage class.
    let mut effective_storage = storage;
    if let Some(ref ty_name) = col_type_name {
        if is_binary_sql_type_name(ty_name) {
            effective_storage = ColumnStorage::Binary;
        } else if is_text_sql_type_name(ty_name) {
            effective_storage = ColumnStorage::Text;
        }
        if let Some(sql_len) = parse_sql_type_name_length(ty_name)
            && max_len.is_none_or(|prev| sql_len < prev)
        {
            max_len = Some(sql_len);
            declared_attr = Some(ty_name.trim().to_string());
        }
    }

    // Per `compat/orm-defaults.toml`, EF Core has no conventional string max length
    // (provider-dependent), so unconstrained properties emit no fact.
    let Some(limit) = max_len else {
        return;
    };

    let target_col = explicit_col_name.as_deref().unwrap_or(member_name);
    let Some((hint, confidence)) = classify_crypto_column(target_col, table_name) else {
        return;
    };

    store.schemas.push(SchemaFact {
        source: SchemaSource::EfCore,
        table_name: table_name.to_string(),
        column_name: target_col.to_string(),
        artifact_hint: hint,
        confidence,
        storage: effective_storage,
        declared_type: declared_attr.unwrap_or_else(|| format!("MaxLength({limit})")),
        max_length: Some(limit),
        span: span_for_node(rel_path, member_node),
    });
}

fn parse_sql_type_name_length(raw: &str) -> Option<usize> {
    let upper = raw.trim().to_ascii_uppercase();
    if upper.contains("(MAX)") {
        return None;
    }
    let open = upper.find('(')?;
    let close = upper[open + 1..].find(')')?;
    let prefix = upper[..open].trim();
    if !matches!(
        prefix,
        "VARCHAR"
            | "NVARCHAR"
            | "CHAR"
            | "NCHAR"
            | "CHARACTER VARYING"
            | "CHARACTER"
            | "VARBINARY"
            | "BINARY"
    ) {
        return None;
    }
    let num = upper[open + 1..open + 1 + close]
        .trim()
        .parse::<usize>()
        .ok()?;
    (num > 0).then_some(num)
}

fn is_binary_sql_type_name(raw: &str) -> bool {
    let upper = raw.trim().to_ascii_uppercase();
    upper.starts_with("VARBINARY")
        || upper.starts_with("BINARY")
        || upper == "BYTEA"
        || upper == "BLOB"
        || upper == "IMAGE"
}

fn is_text_sql_type_name(raw: &str) -> bool {
    let upper = raw.trim().to_ascii_uppercase();
    upper.starts_with("VARCHAR")
        || upper.starts_with("NVARCHAR")
        || upper.starts_with("CHAR")
        || upper.starts_with("NCHAR")
        || upper.starts_with("CHARACTER")
        || upper == "TEXT"
        || upper == "NTEXT"
        || upper == "CLOB"
}

fn extract_has_conversion_storage(
    func_node: Node<'_>,
    args: &[Node<'_>],
    src: &str,
) -> Option<ColumnStorage> {
    if let Some(ty) = extract_generic_type_arg(func_node, src) {
        return csharp_column_storage(&ty);
    }
    if let Some(a0) = args.first() {
        let raw = node_text(*a0, src).trim();
        if let Some(inner) = raw
            .strip_prefix("typeof(")
            .and_then(|s| s.strip_suffix(')'))
        {
            return csharp_column_storage(inner);
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn inspect_efcore_fluent_has_max_length(
    call_node: Node<'_>,
    func_node: Node<'_>,
    args_node: Option<Node<'_>>,
    args: &[Node<'_>],
    rel_path: &str,
    src: &str,
    consts: &CSharpConsts,
    current_table: Option<&str>,
    config_entity: Option<&str>,
    store: &mut FactStore,
) {
    let len_arg =
        find_named_arg_with_src(args_node, "maxLength", src).or_else(|| args.first().copied());
    let Some(max_len) = len_arg
        .and_then(|n| eval_csharp_usize_expr(n, src, consts))
        .filter(|&n| n > 0)
    else {
        return;
    };

    // Walk backward through the fluent receiver chain (`builder.Property(...).IsRequired().HasMaxLength(N)`).
    let mut prop_call: Option<Node<'_>> = None;
    let mut chained_entity: Option<String> = None;
    let mut chained_to_table: Option<String> = None;
    let mut explicit_col_name: Option<String> = None;
    let mut col_type_hint: Option<String> = None;
    let mut conversion_storage: Option<ColumnStorage> = None;

    let mut cur_expr = func_node.child_by_field_name("expression");
    let mut hops = 0;
    while let Some(expr) = cur_expr {
        if hops > 16 {
            break;
        }
        if expr.kind() != "invocation_expression" {
            break;
        }
        let Some(f) = expr.child_by_field_name("function") else {
            break;
        };
        let (_, m) = split_invocation_target(f, src);
        let m_args_node = expr.child_by_field_name("arguments");
        let m_args = m_args_node.map(collect_argument_nodes).unwrap_or_default();

        match m.as_str() {
            "Property" if prop_call.is_none() => {
                prop_call = Some(expr);
            }
            "ToTable" if prop_call.is_some() => {
                if chained_to_table.is_none()
                    && let Some(a0) = m_args.first()
                {
                    chained_to_table = resolve_csharp_string(*a0, src, consts);
                }
            }
            "Entity" if prop_call.is_some() => {
                chained_entity = extract_entity_call_target(f, &m_args, src, consts);
                break;
            }
            "HasColumnName" => {
                if explicit_col_name.is_none()
                    && let Some(a0) = m_args.first()
                {
                    explicit_col_name = resolve_csharp_string(*a0, src, consts);
                }
            }
            "HasColumnType" => {
                if col_type_hint.is_none()
                    && let Some(a0) = m_args.first()
                {
                    col_type_hint = resolve_csharp_string(*a0, src, consts);
                }
            }
            "HasConversion" if conversion_storage.is_none() => {
                conversion_storage = extract_has_conversion_storage(f, &m_args, src);
            }
            _ => {}
        }

        cur_expr = f.child_by_field_name("expression");
        hops += 1;
    }

    let Some(prop_node) = prop_call else {
        return;
    };

    // Also inspect chained calls AFTER `.HasMaxLength(N)` (e.g. `.HasMaxLength(256).HasColumnName("sig")`).
    let mut cur_parent = call_node.parent();
    let mut up_hops = 0;
    while let Some(p) = cur_parent {
        if up_hops > 12 {
            break;
        }
        if p.kind() == "member_access_expression"
            && let Some(gp) = p.parent()
            && gp.kind() == "invocation_expression"
            && gp.child_by_field_name("function").map(|n| n.id()) == Some(p.id())
        {
            let (_, m) = split_invocation_target(p, src);
            let m_args = gp
                .child_by_field_name("arguments")
                .map(collect_argument_nodes)
                .unwrap_or_default();
            if m == "HasColumnName"
                && explicit_col_name.is_none()
                && let Some(a0) = m_args.first()
            {
                explicit_col_name = resolve_csharp_string(*a0, src, consts);
            } else if m == "HasColumnType"
                && col_type_hint.is_none()
                && let Some(a0) = m_args.first()
            {
                col_type_hint = resolve_csharp_string(*a0, src, consts);
            } else if m == "HasConversion" && conversion_storage.is_none() {
                conversion_storage = extract_has_conversion_storage(p, &m_args, src);
            }
            cur_parent = gp.parent();
            up_hops += 1;
            continue;
        }
        break;
    }

    let prop_args = prop_node
        .child_by_field_name("arguments")
        .map(collect_argument_nodes)
        .unwrap_or_default();
    let Some(prop_arg0) = prop_args.first() else {
        return;
    };
    let Some(prop_name) = extract_fluent_property_name(*prop_arg0, src, consts) else {
        return;
    };

    // Resolve entity name (for same-file type lookup) and table name (for corroboration).
    // Only scan the enclosing method for `ToTable(...)` when inside `IEntityTypeConfiguration<T>`,
    // never across unrelated `modelBuilder.Entity<Other>().ToTable(...)` calls in `OnModelCreating`.
    let allow_method_to_table = chained_entity.is_none() && config_entity.is_some();
    let (enclosing_entity, enclosing_to_table) =
        find_enclosing_efcore_entity_and_table(call_node, src, consts, allow_method_to_table);
    let entity_name = chained_entity
        .or(enclosing_entity)
        .or_else(|| config_entity.map(str::to_string));
    let same_entity_method_to_table = if chained_to_table.is_none() && enclosing_to_table.is_none()
    {
        entity_name.as_deref().and_then(|target| {
            find_entity_to_table_in_enclosing_method(call_node, target, src, consts)
        })
    } else {
        None
    };
    let table_name = chained_to_table
        .or(enclosing_to_table)
        .or(same_entity_method_to_table)
        .or_else(|| entity_name.clone())
        .or_else(|| current_table.map(str::to_string))
        .unwrap_or_else(|| "Entity".to_string());

    // Resolve storage (`Text` vs `Binary`): explicit SQL `HasColumnType` > `HasConversion<T>` >
    // generic `Property<T>` > same-file entity property type > default `Text`.
    let sql_type_storage = col_type_hint.as_deref().and_then(|t| {
        if is_binary_sql_type_name(t) {
            Some(ColumnStorage::Binary)
        } else if is_text_sql_type_name(t) {
            Some(ColumnStorage::Text)
        } else {
            None
        }
    });
    let generic_storage = prop_node
        .child_by_field_name("function")
        .and_then(|f| extract_generic_type_arg(f, src))
        .and_then(|t| csharp_column_storage(&t));
    let storage = sql_type_storage
        .or(conversion_storage)
        .or(generic_storage)
        .or_else(|| {
            entity_name.as_deref().and_then(|e| {
                consts
                    .member_storage
                    .get(&(e.to_string(), prop_name.clone()))
                    .copied()
            })
        })
        .unwrap_or(ColumnStorage::Text);

    // If `.HasColumnType("varchar(256)")` specifies a tighter explicit SQL width than
    // `.HasMaxLength(4096)`, use the tighter effective limit.
    let (effective_len, declared_type) = match col_type_hint
        .as_deref()
        .and_then(|t| parse_sql_type_name_length(t).map(|n| (n, t)))
    {
        Some((sql_len, raw_ty)) if sql_len < max_len => (sql_len, raw_ty.trim().to_string()),
        _ => (max_len, format!("HasMaxLength({max_len})")),
    };

    let target_col = explicit_col_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(prop_name.as_str());
    let Some((hint, confidence)) = classify_crypto_column(target_col, &table_name) else {
        return;
    };

    store.schemas.push(SchemaFact {
        source: SchemaSource::EfCore,
        table_name,
        column_name: target_col.to_string(),
        artifact_hint: hint,
        confidence,
        storage,
        declared_type,
        max_length: Some(effective_len),
        span: SourceSpan::new(
            rel_path,
            (call_node.start_position().row + 1) as u32,
            (call_node.end_position().row + 1) as u32,
            (call_node.start_position().column + 1) as u32,
            (call_node.end_position().column + 1) as u32,
        ),
    });
}

fn extract_fluent_property_name(
    arg_node: Node<'_>,
    src: &str,
    consts: &CSharpConsts,
) -> Option<String> {
    if arg_node.kind() == "lambda_expression" {
        let body = arg_node.child_by_field_name("body")?;
        if body.kind() == "member_access_expression" {
            let name = body
                .child_by_field_name("name")
                .map(|n| node_text(n, src).trim().to_string())?;
            return (!name.is_empty()).then_some(name);
        }
        return None;
    }

    if arg_node.kind() == "invocation_expression"
        && let Some(fn_node) = arg_node.child_by_field_name("function")
        && node_text(fn_node, src).trim() == "nameof"
    {
        let inner_args = arg_node
            .child_by_field_name("arguments")
            .map(collect_argument_nodes)
            .unwrap_or_default();
        if let Some(a0) = inner_args.first() {
            let raw = node_text(*a0, src).trim();
            let last = raw.rsplit('.').next().unwrap_or(raw).trim();
            if !last.is_empty() {
                return Some(last.to_string());
            }
        }
    }

    resolve_csharp_string(arg_node, src, consts).filter(|s| !s.trim().is_empty())
}

fn extract_generic_type_arg(func_node: Node<'_>, src: &str) -> Option<String> {
    let name_node = match func_node.kind() {
        "member_access_expression" => func_node.child_by_field_name("name")?,
        "generic_name" => func_node,
        _ => return None,
    };
    let raw = node_text(name_node, src);
    let open = raw.find('<')?;
    let close = raw.rfind('>')?;
    if close <= open + 1 {
        return None;
    }
    Some(raw[open + 1..close].trim().to_string())
}

fn extract_entity_call_target(
    func_node: Node<'_>,
    args: &[Node<'_>],
    src: &str,
    consts: &CSharpConsts,
) -> Option<String> {
    if let Some(type_arg) = extract_generic_type_arg(func_node, src) {
        let simple = type_arg.rsplit('.').next().unwrap_or(&type_arg).trim();
        if !simple.is_empty() {
            return Some(simple.to_string());
        }
    }
    if let Some(a0) = args.first()
        && let Some(name) = resolve_csharp_string(*a0, src, consts)
        && !name.trim().is_empty()
    {
        return Some(name);
    }
    None
}

/// Finds the innermost enclosing `modelBuilder.Entity<T>(e => { ... })` entity name and any
/// `ToTable("...")` call inside the innermost entity configuration block (`lambda_expression` or
/// `Configure` method body).
fn find_enclosing_efcore_entity_and_table(
    start_node: Node<'_>,
    src: &str,
    consts: &CSharpConsts,
    allow_method_to_table: bool,
) -> (Option<String>, Option<String>) {
    let mut entity: Option<String> = None;
    let mut to_table: Option<String> = None;

    let mut cur = start_node.parent();
    let mut hops = 0;
    while let Some(n) = cur {
        if hops > 32 {
            break;
        }
        match n.kind() {
            "lambda_expression" => {
                if to_table.is_none()
                    && let Some(body) = n.child_by_field_name("body")
                {
                    to_table = find_to_table_in_block(body, src, consts, 0);
                }
                // Check if this lambda is an argument to `modelBuilder.Entity<T>(e => ...)`.
                if entity.is_none()
                    && let Some(inv) = find_enclosing_invocation_for_arg(n)
                    && let Some(f) = inv.child_by_field_name("function")
                {
                    let (_, m) = split_invocation_target(f, src);
                    if m == "Entity" {
                        let args = inv
                            .child_by_field_name("arguments")
                            .map(collect_argument_nodes)
                            .unwrap_or_default();
                        entity = extract_entity_call_target(f, &args, src, consts);
                    }
                }
                break;
            }
            "method_declaration" => {
                if allow_method_to_table
                    && to_table.is_none()
                    && let Some(body) = n.child_by_field_name("body")
                {
                    to_table = find_to_table_in_block(body, src, consts, 0);
                }
                break;
            }
            _ => {}
        }
        cur = n.parent();
        hops += 1;
    }

    (entity, to_table)
}

fn find_enclosing_invocation_for_arg(node: Node<'_>) -> Option<Node<'_>> {
    let mut cur = node.parent();
    for _ in 0..4 {
        let p = cur?;
        if p.kind() == "invocation_expression" {
            return Some(p);
        }
        cur = p.parent();
    }
    None
}

fn find_to_table_in_block(
    node: Node<'_>,
    src: &str,
    consts: &CSharpConsts,
    depth: usize,
) -> Option<String> {
    if depth >= 16 {
        return None;
    }
    if node.kind() == "invocation_expression"
        && let Some(f) = node.child_by_field_name("function")
    {
        let (_, m) = split_invocation_target(f, src);
        if m == "ToTable" {
            let args = node
                .child_by_field_name("arguments")
                .map(collect_argument_nodes)
                .unwrap_or_default();
            if let Some(a0) = args.first()
                && let Some(name) = resolve_csharp_string(*a0, src, consts)
                && !name.trim().is_empty()
            {
                return Some(name);
            }
        }
    }
    // Do not descend into nested lambdas (sibling `Entity<Other>(...)` configurations).
    if depth > 0 && node.kind() == "lambda_expression" {
        return None;
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if let Some(found) = find_to_table_in_block(child, src, consts, depth + 1) {
            return Some(found);
        }
    }
    None
}

/// Scans the enclosing method (`OnModelCreating`) for a separate statement configuring `ToTable`
/// on the exact same entity (`modelBuilder.Entity<Target>().ToTable("...")` or
/// `modelBuilder.Entity<Target>(e => { e.ToTable("..."); })`), never bleeding across entities.
fn find_entity_to_table_in_enclosing_method(
    start_node: Node<'_>,
    target_entity: &str,
    src: &str,
    consts: &CSharpConsts,
) -> Option<String> {
    let mut cur = start_node.parent();
    let mut hops = 0;
    while let Some(n) = cur {
        if hops > 32 {
            break;
        }
        if matches!(n.kind(), "method_declaration" | "local_function_statement") {
            let body = n.child_by_field_name("body")?;
            return scan_method_for_entity_to_table(body, target_entity, src, consts, 0);
        }
        cur = n.parent();
        hops += 1;
    }
    None
}

fn scan_method_for_entity_to_table(
    node: Node<'_>,
    target_entity: &str,
    src: &str,
    consts: &CSharpConsts,
    depth: usize,
) -> Option<String> {
    if depth >= 24 {
        return None;
    }
    if node.kind() == "invocation_expression"
        && let Some(f) = node.child_by_field_name("function")
    {
        let (_, m) = split_invocation_target(f, src);
        if m == "ToTable" {
            let args = node
                .child_by_field_name("arguments")
                .map(collect_argument_nodes)
                .unwrap_or_default();
            if let Some(a0) = args.first()
                && let Some(table) = resolve_csharp_string(*a0, src, consts)
                && !table.trim().is_empty()
                && to_table_targets_entity(node, f, target_entity, src, consts)
            {
                return Some(table);
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if let Some(found) =
            scan_method_for_entity_to_table(child, target_entity, src, consts, depth + 1)
        {
            return Some(found);
        }
    }
    None
}

fn to_table_targets_entity(
    to_table_call: Node<'_>,
    to_table_fn: Node<'_>,
    target_entity: &str,
    src: &str,
    consts: &CSharpConsts,
) -> bool {
    // 1. Chained form: `modelBuilder.Entity<Target>().ToTable("...")`.
    let mut cur_expr = to_table_fn.child_by_field_name("expression");
    let mut hops = 0;
    while let Some(expr) = cur_expr {
        if hops > 8 {
            break;
        }
        if expr.kind() != "invocation_expression" {
            break;
        }
        let Some(f) = expr.child_by_field_name("function") else {
            break;
        };
        let (_, m) = split_invocation_target(f, src);
        if m == "Entity" {
            let args = expr
                .child_by_field_name("arguments")
                .map(collect_argument_nodes)
                .unwrap_or_default();
            return extract_entity_call_target(f, &args, src, consts).as_deref()
                == Some(target_entity);
        }
        cur_expr = f.child_by_field_name("expression");
        hops += 1;
    }

    // 2. Lambda form: `modelBuilder.Entity<Target>(e => { e.ToTable("..."); })`.
    let mut cur = to_table_call.parent();
    let mut up = 0;
    while let Some(p) = cur {
        if up > 16 {
            break;
        }
        if p.kind() == "lambda_expression" {
            if let Some(inv) = find_enclosing_invocation_for_arg(p)
                && let Some(f) = inv.child_by_field_name("function")
            {
                let (_, m) = split_invocation_target(f, src);
                if m == "Entity" {
                    let args = inv
                        .child_by_field_name("arguments")
                        .map(collect_argument_nodes)
                        .unwrap_or_default();
                    return extract_entity_call_target(f, &args, src, consts).as_deref()
                        == Some(target_entity);
                }
            }
            return false;
        }
        cur = p.parent();
        up += 1;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compat::CompatDb;
    use crate::engines::runtime_pin;
    use crate::engines::scope::ServiceScopeResolver;
    use crate::model::{
        ReadinessStatus, RuntimeConfidence, RuntimeFact, RuntimeKind, SourceSpan, TargetDsa,
    };

    fn extract_cs(src: &str) -> FactStore {
        let mut store = FactStore::default();
        extract("src/Auth/TokenService.cs", src.as_bytes(), &mut store);
        store
    }

    #[test]
    fn resolves_usings_aliases_constants_and_file_scoped_enclosing_symbol() {
        let cs = r#"
global using System.Security.Cryptography;
using SecAlgs = Microsoft.IdentityModel.Tokens.SecurityAlgorithms;
using Creds = Microsoft.IdentityModel.Tokens.SigningCredentials;
using static System.Security.Authentication.SslProtocols;
using Crypto = System.Security.Cryptography;

namespace Acme.Auth;

public class TokenService
{
    private const string JwtAlg = "RS256";
    private static readonly string StaticAlg = SecAlgs.EcdsaSha256;

    public void SignTokens(object key)
    {
        using var rsa = Crypto.RSA.Create(2048);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var c1 = new Creds(key, JwtAlg);
        var c2 = new Creds(key, StaticAlg);
        var opts = new System.Net.Security.SslServerAuthenticationOptions
        {
            EnabledSslProtocols = Tls12
        };
    }
}
"#;
        let store = extract_cs(cs);
        assert!(store.diagnostics.is_empty(), "{:?}", store.diagnostics);

        let rsa = store
            .cryptos
            .iter()
            .find(|c| c.api_symbol == "RSA.Create")
            .expect("RSA.Create fact");
        assert_eq!(rsa.language, Language::CSharp);
        assert_eq!(rsa.purpose, CryptoPurpose::SignatureLongLived);
        assert_eq!(
            rsa.enclosing_symbol.as_deref(),
            Some("Acme.Auth.TokenService.SignTokens")
        );

        let ecdsa = store
            .cryptos
            .iter()
            .find(|c| c.api_symbol == "ECDsa.Create")
            .expect("ECDsa.Create fact");
        assert_eq!(ecdsa.algorithm, "ECDSA (nistP256)");
        assert_eq!(
            ecdsa.enclosing_symbol.as_deref(),
            Some("Acme.Auth.TokenService.SignTokens")
        );

        let jwts: Vec<&str> = store
            .cryptos
            .iter()
            .filter(|c| c.purpose == CryptoPurpose::SignatureEphemeralToken)
            .map(|c| c.algorithm.as_str())
            .collect();
        assert_eq!(jwts, vec!["RS256", "ES256"]);

        let tls_pin = store
            .cryptos
            .iter()
            .find(|c| c.purpose == CryptoPurpose::ProtocolConfig)
            .expect("EnabledSslProtocols pin");
        assert_eq!(tls_pin.api_symbol, "EnabledSslProtocols");
        assert_eq!(tls_pin.algorithm, "TLSv1.2");
    }

    #[test]
    fn covers_full_dotnet_detection_matrix_except_orm_and_kestrel_limits() {
        let cs = r#"
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.IdentityModel.Tokens;

namespace Acme.Security
{
    public class CryptoSuite
    {
        public void Run(HttpResponse Response, SecurityKey key, System.IO.Stream stream)
        {
            // Long-lived signature
            var legacyRsa = new RSACryptoServiceProvider(2048);

            // KEX pins
            var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
            var policy = new CipherSuitesPolicy(new[] {
                TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
            });
            // CipherSuitesPolicy WITH TLS 1.3 suite must NOT emit a classical pin
            var modernPolicy = new CipherSuitesPolicy(new[] {
                TlsCipherSuite.TLS_AES_256_GCM_SHA384
            });

            // Default TLS
            var ssl = new SslStream(stream);
            var http = new HttpClient();

            // Protocol bounds: deprecated + TLS 1.2 cap + clean TLS 1.3
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls11 | SecurityProtocolType.Tls12;
            var okOpts = new SslClientAuthenticationOptions {
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
            };
            var osDefault = new SslClientAuthenticationOptions {
                EnabledSslProtocols = SslProtocols.None
            };

            // Obsolete symmetric
            using var des = DES.Create();
            using var tdes = TripleDES.Create();
            using var rc2 = RC2.Create();
            using var aes = Aes.Create();
            aes.Mode = CipherMode.ECB;

            // Ephemeral JWT: asymmetric emitted, HMAC ignored
            var rsaCreds = new SigningCredentials(key, SecurityAlgorithms.RsaSsaPssSha256);
            var hmacCreds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

            // Cookie
            Response.Cookies.Append("access_token", "signedJwt");
            Response.Cookies.Append("csrf_token", "randomCsrf");

            // PQC assets (.NET 10)
            using var kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
            using var dsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
            using var slh = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s);
            using var comp = CompositeMLDsa.GenerateKey(CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256);
            if (!MLDsa.IsSupported) return;

            // Obsolete draft reference (Kyber768)
        }
    }
}
"#;
        let store = extract_cs(cs);
        assert!(store.diagnostics.is_empty(), "{:?}", store.diagnostics);

        assert!(store.cryptos.iter().any(|c| {
            c.api_symbol == "RSACryptoServiceProvider"
                && c.purpose == CryptoPurpose::SignatureLongLived
                && c.enclosing_symbol.as_deref() == Some("Acme.Security.CryptoSuite.Run")
        }));
        assert!(store.cryptos.iter().any(|c| {
            c.api_symbol == "ECDiffieHellman.Create"
                && c.algorithm == "nistP384"
                && c.is_explicit_pin
        }));
        let cipher_policies: Vec<&CryptoFact> = store
            .cryptos
            .iter()
            .filter(|c| c.api_symbol == "CipherSuitesPolicy")
            .collect();
        assert_eq!(cipher_policies.len(), 1);
        assert_eq!(
            cipher_policies[0].algorithm,
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
        );
        assert!(store.cryptos.iter().any(|c| {
            c.api_symbol == "SslStream"
                && c.purpose == CryptoPurpose::KeyExchange
                && !c.is_explicit_pin
        }));
        assert!(store.cryptos.iter().any(|c| {
            c.api_symbol == "HttpClient"
                && c.purpose == CryptoPurpose::KeyExchange
                && !c.is_explicit_pin
        }));

        // Only the deprecated ServicePointManager protocol bound fires; TLS 1.2|1.3 and None are clean.
        let proto_facts: Vec<&CryptoFact> = store
            .cryptos
            .iter()
            .filter(|c| c.purpose == CryptoPurpose::ProtocolConfig)
            .collect();
        assert_eq!(proto_facts.len(), 1, "{proto_facts:?}");
        assert_eq!(proto_facts[0].algorithm, "TLSv1.1,TLSv1.2");

        // Obsolete symmetric ciphers.
        let sym_algs: Vec<&str> = store
            .cryptos
            .iter()
            .filter(|c| c.purpose == CryptoPurpose::DataEncryption)
            .map(|c| c.algorithm.as_str())
            .collect();
        assert!(sym_algs.contains(&"DES"));
        assert!(sym_algs.contains(&"TripleDES"));
        assert!(sym_algs.contains(&"RC2"));
        assert!(sym_algs.contains(&"ECB"));

        // Asymmetric JWT only (HMAC ignored).
        let jwt_facts: Vec<&CryptoFact> = store
            .cryptos
            .iter()
            .filter(|c| c.purpose == CryptoPurpose::SignatureEphemeralToken)
            .collect();
        assert_eq!(jwt_facts.len(), 1);
        assert_eq!(jwt_facts[0].algorithm, "PS256");
        assert_eq!(jwt_facts[0].library, "Microsoft.IdentityModel.Tokens");

        // Cookie: `access_token` captured, `csrf_token` ignored.
        assert_eq!(store.cookies.len(), 1);
        assert_eq!(
            store.cookies[0].cookie_name.as_deref(),
            Some("access_token")
        );
        assert!(store.cookies[0].is_explicit_jwt_cookie);

        // Obsolete draft in comment -> LPQC001.
        assert!(
            store
                .cryptos
                .iter()
                .any(|c| c.is_obsolete_draft && c.algorithm == "Kyber768")
        );

        // Evaluate through runtime_pin with OpenSSL 3.5 to verify PQC QuantumSafe assets & rules.
        let mut eval_store = store;
        eval_store.runtimes.push(RuntimeFact {
            kind: RuntimeKind::OpenSslHint,
            name: "openssl".to_string(),
            version_raw: "3.5.0".to_string(),
            confidence: RuntimeConfidence::Exact,
            is_final_stage: true,
            stage_index: 1,
            span: SourceSpan::new("Dockerfile", 2, 2, 1, 30),
        });
        let db = CompatDb::load_embedded().unwrap();
        let scope = ServiceScopeResolver::new(&[]).unwrap();
        let out = runtime_pin::evaluate(&eval_store, TargetDsa::MlDsa65, &scope, &db);

        let pqc_assets: Vec<&str> = out
            .assets
            .iter()
            .filter(|a| a.readiness == ReadinessStatus::QuantumSafe)
            .map(|a| a.name.as_str())
            .collect();
        assert!(pqc_assets.contains(&"ML-KEM-768"), "{pqc_assets:?}");
        assert!(pqc_assets.contains(&"ML-DSA-65"), "{pqc_assets:?}");
        assert!(pqc_assets.contains(&"SLH-DSA-Sha2-128s"), "{pqc_assets:?}");
        assert!(
            pqc_assets.contains(&"Composite-ML-DSA-65"),
            "{pqc_assets:?}"
        );
    }

    #[test]
    fn enabled_ssl_protocols_tls12_evaluates_to_lpqc003_on_modern_openssl() {
        let cs = r#"
using System.Net.Security;
using System.Security.Authentication;

namespace Acme.Tls;
public class ServerConfig {
    public SslServerAuthenticationOptions Build() => new SslServerAuthenticationOptions {
        EnabledSslProtocols = SslProtocols.Tls12
    };
}
"#;
        let mut store = extract_cs(cs);
        store.runtimes.push(RuntimeFact {
            kind: RuntimeKind::OpenSslHint,
            name: "openssl".to_string(),
            version_raw: "3.5.0".to_string(),
            confidence: RuntimeConfidence::Exact,
            is_final_stage: true,
            stage_index: 1,
            span: SourceSpan::new("Dockerfile", 2, 2, 1, 30),
        });
        let db = CompatDb::load_embedded().unwrap();
        let scope = ServiceScopeResolver::new(&[]).unwrap();
        let out = runtime_pin::evaluate(&store, TargetDsa::MlDsa65, &scope, &db);
        let pin = out
            .findings
            .iter()
            .find(|f| f.rule == "LPQC003")
            .expect("EnabledSslProtocols = Tls12 must emit LPQC003 on OpenSSL 3.5+");
        assert!(pin.safe_to_codemod);
    }

    #[test]
    fn plain_aspnet_controller_emits_zero_facts_and_syntax_error_emits_diagnostic() {
        let controller = r#"
using Microsoft.AspNetCore.Mvc;

namespace Acme.Web.Controllers;

[ApiController]
[Route("api/[controller]")]
public class HealthController : ControllerBase
{
    [HttpGet]
    public IActionResult Get()
    {
        return Ok(new { status = "healthy" });
    }
}
"#;
        let store = extract_cs(controller);
        assert!(store.cryptos.is_empty(), "{:?}", store.cryptos);
        assert!(store.cookies.is_empty(), "{:?}", store.cookies);
        assert!(store.schemas.is_empty(), "{:?}", store.schemas);
        assert!(store.diagnostics.is_empty(), "{:?}", store.diagnostics);

        let broken = "namespace Acme; public class Broken { void F( { }";
        let broken_store = extract_cs(broken);
        assert!(
            broken_store
                .diagnostics
                .iter()
                .any(|d| d.kind == DiagnosticKind::ParseError)
        );
    }

    #[test]
    fn handles_kestrel_use_https_target_typed_new_and_unresolvable_variables() {
        let cs = r#"
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Hosting;
using Microsoft.IdentityModel.Tokens;

namespace Acme.Host;

public class Startup
{
    public void Configure(dynamic webBuilder, SecurityKey key, string unknownAlg, SslStream stream)
    {
        // Plain UseHttps and UseHttps with TLS 1.2|1.3 emit default TLS usage.
        webBuilder.ConfigureKestrel((Action<dynamic>)(o => {
            o.ListenAnyIP(443, (Action<dynamic>)(lo => lo.UseHttps()));
            o.ListenAnyIP(8443, (Action<dynamic>)(lo => lo.UseHttps((Action<dynamic>)(h => {
                h.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13;
            }))));
            // UseHttps with TLS 1.2-only emits only the ProtocolConfig pin.
            o.ListenAnyIP(9443, (Action<dynamic>)(lo => lo.UseHttps((Action<dynamic>)(h => {
                h.SslProtocols = SslProtocols.Tls12;
            }))));
        }));

        // Target-typed new(...) for SigningCredentials (local + object initializer).
        SigningCredentials creds = new(key, SecurityAlgorithms.RsaSha256);
        var desc = new SecurityTokenDescriptor {
            SigningCredentials = new(key, SecurityAlgorithms.EcdsaSha384)
        };

        // Unresolvable variables must NOT be guessed.
        var dynCreds = new SigningCredentials(key, unknownAlg);
        var dynSym = SymmetricAlgorithm.Create(unknownAlg);

        // SslStream.AuthenticateAsServerAsync with Tls12 pin.
        stream.AuthenticateAsServerAsync(null, false, SslProtocols.Tls12, false);
    }
}
"#;
        let store = extract_cs(cs);
        assert!(store.diagnostics.is_empty(), "{:?}", store.diagnostics);

        let use_https_defaults = store
            .cryptos
            .iter()
            .filter(|c| c.api_symbol == "ListenOptions.UseHttps" && !c.is_explicit_pin)
            .count();
        assert_eq!(use_https_defaults, 2);

        let proto_pins: Vec<(&str, &str)> = store
            .cryptos
            .iter()
            .filter(|c| c.purpose == CryptoPurpose::ProtocolConfig)
            .map(|c| (c.api_symbol.as_str(), c.algorithm.as_str()))
            .collect();
        assert_eq!(
            proto_pins,
            vec![
                ("SslProtocols", "TLSv1.2"),
                ("SslStream.AuthenticateAsServerAsync", "TLSv1.2"),
            ]
        );

        let jwts: Vec<&str> = store
            .cryptos
            .iter()
            .filter(|c| c.purpose == CryptoPurpose::SignatureEphemeralToken)
            .map(|c| c.algorithm.as_str())
            .collect();
        assert_eq!(jwts, vec!["RS256", "ES384"]);
        assert!(
            !store
                .cryptos
                .iter()
                .any(|c| c.purpose == CryptoPurpose::DataEncryption)
        );
    }

    #[test]
    fn extracts_efcore_data_annotations_and_skips_unconstrained_strings() {
        use crate::model::{ArtifactConfidence, ArtifactHint};

        let cs = r#"
using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace Acme.Data;

[Table("auth_sessions")]
public class SessionEntity
{
    private const int KeyLimit = 512;

    [MaxLength(KeyLimit)]
    public string PublicKey { get; set; } = string.Empty;

    [StringLength(256, MinimumLength = 10)]
    public string AccessToken { get; set; } = string.Empty;

    [MaxLength(256)]
    public byte[] Signature { get; set; } = Array.Empty<byte>();

    // Explicitly renamed to an excluded opaque token -> ignored.
    [Column("csrf_token")]
    [MaxLength(128)]
    public string Token { get; set; } = string.Empty;

    // Unconstrained string & bare [MaxLength] (MAX) -> provider-dependent, no claim.
    public string IdToken { get; set; } = string.Empty;

    [MaxLength]
    public string Certificate { get; set; } = string.Empty;

    [Column(TypeName = "nvarchar(max)")]
    public string RefreshToken { get; set; } = string.Empty;
}

public class DocumentEntity
{
    [MaxLength(256)]
    public byte[] Signature { get; set; } = Array.Empty<byte>();
}

public record KeyRecord([property: MaxLength(512)] string PublicKey);
"#;
        let store = extract_cs(cs);
        assert!(store.diagnostics.is_empty(), "{:?}", store.diagnostics);
        assert_eq!(store.schemas.len(), 5, "{:?}", store.schemas);

        let pk = store
            .schemas
            .iter()
            .find(|s| s.table_name == "auth_sessions" && s.column_name == "PublicKey")
            .expect("PublicKey fact");
        assert_eq!(pk.source, SchemaSource::EfCore);
        assert_eq!(pk.artifact_hint, ArtifactHint::PublicKey);
        assert_eq!(pk.confidence, ArtifactConfidence::High);
        assert_eq!(pk.storage, ColumnStorage::Text);
        assert_eq!(pk.max_length, Some(512));

        let tok = store
            .schemas
            .iter()
            .find(|s| s.column_name == "AccessToken")
            .expect("AccessToken fact");
        assert_eq!(tok.source, SchemaSource::EfCore);
        assert_eq!(tok.artifact_hint, ArtifactHint::Token);
        assert_eq!(tok.confidence, ArtifactConfidence::High);
        assert_eq!(tok.storage, ColumnStorage::Text);
        assert_eq!(tok.max_length, Some(256));

        let auth_sig = store
            .schemas
            .iter()
            .find(|s| s.table_name == "auth_sessions" && s.column_name == "Signature")
            .expect("auth_sessions.Signature fact");
        assert_eq!(auth_sig.storage, ColumnStorage::Binary);
        // Corroborated by `[Table("auth_sessions")]` -> High confidence.
        assert_eq!(auth_sig.confidence, ArtifactConfidence::High);
        assert_eq!(auth_sig.max_length, Some(256));

        let doc_sig = store
            .schemas
            .iter()
            .find(|s| s.table_name == "DocumentEntity" && s.column_name == "Signature")
            .expect("DocumentEntity.Signature fact");
        assert_eq!(doc_sig.storage, ColumnStorage::Binary);
        assert_eq!(doc_sig.confidence, ArtifactConfidence::Ambiguous);

        let rec_pk = store
            .schemas
            .iter()
            .find(|s| s.table_name == "KeyRecord" && s.column_name == "PublicKey")
            .expect("record primary constructor PublicKey fact");
        assert_eq!(rec_pk.max_length, Some(512));
    }

    #[test]
    fn extracts_efcore_fluent_has_max_length_and_correlates_to_lpqc012() {
        use crate::config::LookapqcConfig;
        use crate::engines::blast_radius;
        use crate::model::{ArtifactConfidence, SizeBudgetStatus};

        let cs = r#"
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Acme.Persistence;

public class AuthCredential
{
    public byte[] Signature { get; set; } = Array.Empty<byte>();
    public string PublicKey { get; set; } = string.Empty;
}

public class PlainDoc
{
    public string Signature { get; set; } = string.Empty;
}

public class AuthCredentialConfig : IEntityTypeConfiguration<AuthCredential>
{
    public void Configure(EntityTypeBuilder<AuthCredential> builder)
    {
        builder.Property(x => x.Signature).HasMaxLength(256);
        builder.Property(x => x.PublicKey).IsRequired().HasMaxLength(512).HasColumnName("user_public_key");
    }
}

public class AppDbContext : DbContext
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<PlainDoc>(entity =>
        {
            entity.ToTable("plain_docs");
            entity.Property(x => x.Signature).HasMaxLength(256);
        });
        modelBuilder.Entity<AuthCredential>()
            .Property<byte[]>("Certificate")
            .HasMaxLength(1024);
        modelBuilder.Entity<AuthCredential>()
            .Property(nameof(AuthCredential.PublicKey))
            .HasMaxLength(256);
    }
}
"#;
        let store = extract_cs(cs);
        assert!(store.diagnostics.is_empty(), "{:?}", store.diagnostics);
        assert_eq!(store.schemas.len(), 5, "{:?}", store.schemas);

        // `builder.Property(x => x.Signature).HasMaxLength(256)` resolves same-file `byte[]` -> Binary
        // and `AuthCredential` table corroboration -> High.
        let cred_sig = store
            .schemas
            .iter()
            .find(|s| s.table_name == "AuthCredential" && s.column_name == "Signature")
            .expect("AuthCredential.Signature fluent fact");
        assert_eq!(cred_sig.source, SchemaSource::EfCore);
        assert_eq!(cred_sig.storage, ColumnStorage::Binary);
        assert_eq!(cred_sig.confidence, ArtifactConfidence::High);
        assert_eq!(cred_sig.max_length, Some(256));

        // Chained `.HasColumnName("user_public_key")` after `.HasMaxLength(512)`.
        let cred_pk = store
            .schemas
            .iter()
            .find(|s| s.column_name == "user_public_key")
            .expect("user_public_key fluent fact");
        assert_eq!(cred_pk.storage, ColumnStorage::Text);
        assert_eq!(cred_pk.max_length, Some(512));

        // `PlainDoc` with `ToTable("plain_docs")` stays Ambiguous.
        let plain_sig = store
            .schemas
            .iter()
            .find(|s| s.table_name == "plain_docs" && s.column_name == "Signature")
            .expect("plain_docs.Signature fluent fact");
        assert_eq!(plain_sig.storage, ColumnStorage::Text);
        assert_eq!(plain_sig.confidence, ArtifactConfidence::Ambiguous);

        // Generic `Property<byte[]>("Certificate").HasMaxLength(1024)` -> Binary.
        let cert = store
            .schemas
            .iter()
            .find(|s| s.column_name == "Certificate")
            .expect("Certificate fluent fact");
        assert_eq!(cert.storage, ColumnStorage::Binary);
        assert_eq!(cert.max_length, Some(1024));

        // End-to-end blast_radius check: LPQC012 emits SizeOverflow for High and SizeAdvisory for Ambiguous.
        let scope = ServiceScopeResolver::new(&[]).unwrap();
        let findings = blast_radius::evaluate(
            &store,
            &LookapqcConfig::default(),
            &scope,
            &crate::compat::CompatDb::load_embedded().unwrap(),
        );
        let overflow_count = findings
            .iter()
            .filter(|f| {
                f.rule == "LPQC012"
                    && f.size_budget
                        .as_ref()
                        .is_some_and(|b| b.status == SizeBudgetStatus::SizeOverflow)
            })
            .count();
        let advisory_count = findings
            .iter()
            .filter(|f| {
                f.rule == "LPQC012"
                    && f.size_budget
                        .as_ref()
                        .is_some_and(|b| b.status == SizeBudgetStatus::SizeAdvisory)
            })
            .count();
        assert_eq!(overflow_count, 4);
        assert_eq!(advisory_count, 1);
    }

    #[test]
    fn extracts_kestrel_max_request_headers_total_size_from_csharp_code() {
        let cs = r#"
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Core;

namespace Acme.Web;

public class KestrelSetup
{
    private const int CustomHeaderLimit = 16_384;

    public void Configure(IWebHostBuilder webBuilder, int dynamicLimit)
    {
        webBuilder.ConfigureKestrel(options =>
        {
            options.Limits.MaxRequestHeadersTotalSize = 65536;
            options.Limits.MaxRequestHeadersTotalSize = 64 * 1024;
            options.Limits.MaxRequestHeadersTotalSize = CustomHeaderLimit;
            // Non-constant, zero, compound assignment, and > i32::MAX must not emit facts.
            options.Limits.MaxRequestHeadersTotalSize = dynamicLimit;
            options.Limits.MaxRequestHeadersTotalSize = 0;
            options.Limits.MaxRequestHeadersTotalSize += 1024;
            options.Limits.MaxRequestHeadersTotalSize = 3_000_000_000;
        });

        var limits = new KestrelServerLimits
        {
            MaxRequestHeadersTotalSize = 8192
        };
    }
}
"#;
        let store = extract_cs(cs);
        assert!(store.diagnostics.is_empty(), "{:?}", store.diagnostics);

        let limits: Vec<Option<usize>> = store
            .proxies
            .iter()
            .filter(|p| {
                p.system == ProxySystem::Kestrel
                    && p.directive == ProxyDirective::MaxRequestHeaderBytes
            })
            .map(|p| p.effective_header_limit_bytes)
            .collect();
        assert_eq!(
            limits,
            vec![Some(65_536), Some(65_536), Some(16_384), Some(8_192)]
        );
    }

    #[test]
    fn codex_hardening_csharp_precision_bounds_scoping_and_efcore_edges() {
        use crate::model::{ArtifactConfidence, ReadinessStatus};

        // 1. Deeply nested arithmetic does not stack-overflow (`eval_csharp_usize_expr` bounded).
        let nested_expr = format!("{}1{}", "(".repeat(200), " + 1)".repeat(200));
        let deep_cs = format!(
            "using Microsoft.AspNetCore.Server.Kestrel.Core;\nclass Deep {{ void F(KestrelServerOptions o) {{ o.Limits.MaxRequestHeadersTotalSize = {nested_expr}; }} }}\n"
        );
        let deep_store = extract_cs(&deep_cs);
        assert!(deep_store.proxies.is_empty());

        // 2. Local type shadowing (`class MLDsa`) prevents false `QuantumSafe`, namespace-scoped
        //    aliases do not overwrite each other, `::` alias qualifier works, and local functions
        //    include parent method in `enclosing_symbol`.
        let scoped_cs = r#"
namespace First
{
    using System.Security.Cryptography;
    using Crypto = System.Security.Cryptography;
    using Signer = System.Security.Cryptography.RSA;

    public class MLDsa
    {
        public static void GenerateKey() { Signer.Create(2048); }
    }

    public class Service
    {
        public void Sign()
        {
            void Run() { Crypto::RSA.Create(2048); }
            Run();
            MLDsa.GenerateKey();
        }
        public void Verify()
        {
            void Run() { Signer.Create(2048); }
            Run();
        }
    }
}

namespace Second
{
    using Signer = MyApp.CustomSigner;
    public class Other
    {
        public void Go() { Signer.Create(); }
    }
}
"#;
        let scoped_store = extract_cs(scoped_cs);
        assert!(
            scoped_store.diagnostics.is_empty(),
            "{:?}",
            scoped_store.diagnostics
        );
        assert!(
            !scoped_store
                .cryptos
                .iter()
                .any(|c| c.api_symbol.starts_with("MLDsa.")),
            "shadowed local MLDsa must not emit QuantumSafe fact: {:?}",
            scoped_store.cryptos
        );
        let syms: Vec<Option<&str>> = scoped_store
            .cryptos
            .iter()
            .map(|c| c.enclosing_symbol.as_deref())
            .collect();
        assert!(syms.contains(&Some("First.Service.Sign.Run")), "{syms:?}");
        assert!(syms.contains(&Some("First.Service.Verify.Run")), "{syms:?}");
        // `Second.Other.Go` uses custom `Signer` alias -> must not emit.
        assert!(!syms.contains(&Some("Second.Other.Go")), "{syms:?}");

        // 3. Compound `|=` with Tls12, partial mask `Tls12 | extra`, LINQ-filtered CipherSuitesPolicy,
        //    HttpClient with pinned handler, non-Kestrel UseHttps, DTO MaxRequestHeadersTotalSize,
        //    non-SslStream AuthenticateAsClient, and property-initializer SigningCredentials.
        let precision_cs = r#"
using System.Linq;
using System.Net.Http;
using System.Net.Security;
using System.Security.Authentication;
using Microsoft.AspNetCore.Mvc;
using Microsoft.IdentityModel.Tokens;

namespace Acme.Precision;

public class EdgeCases
{
    public SigningCredentials Creds { get; } = new(null, SecurityAlgorithms.RsaSha256);
    public SigningCredentials BuildCreds() => new(null, SecurityAlgorithms.EcdsaSha256);

    public void Check(
        SslServerAuthenticationOptions opts,
        SslProtocols extra,
        TlsCipherSuite[] allSuites,
        dynamic customObj,
        dynamic dto)
    {
        // Compound `|=` with Tls12 preserves TLS 1.3 -> NO cap finding; `|= Tls11` -> deprecated.
        opts.EnabledSslProtocols |= SslProtocols.Tls12;
        opts.EnabledSslProtocols |= SslProtocols.Tls11;

        // Partial mask with unknown variable -> NO TLS 1.2 cap; with Tls11 -> deprecated.
        opts.EnabledSslProtocols = SslProtocols.Tls12 | extra;
        opts.EnabledSslProtocols = SslProtocols.Tls11 | extra;

        // LINQ filter excluding TLS 1.3 suite must STILL emit explicit CipherSuitesPolicy pin.
        var filtered = new CipherSuitesPolicy(allSuites.Where(s => s != TlsCipherSuite.TLS_AES_128_GCM_SHA256));

        // HttpClient wrapping a pinned handler must NOT also emit a default HttpClient fact.
        var pinnedClient = new HttpClient(new HttpClientHandler { SslProtocols = SslProtocols.Tls12 });

        // Non-Kestrel `UseHttps` and non-Kestrel DTO `MaxRequestHeadersTotalSize` emit nothing.
        customObj.UseHttps();
        dto.MaxRequestHeadersTotalSize = 1024;
    }
}
"#;
        let prec_store = extract_cs(precision_cs);
        assert!(
            prec_store.diagnostics.is_empty(),
            "{:?}",
            prec_store.diagnostics
        );
        assert!(prec_store.proxies.is_empty(), "{:?}", prec_store.proxies);
        assert!(
            !prec_store
                .cryptos
                .iter()
                .any(|c| c.api_symbol == "ListenOptions.UseHttps"),
            "{:?}",
            prec_store.cryptos
        );
        assert!(
            !prec_store
                .cryptos
                .iter()
                .any(|c| c.api_symbol == "HttpClient"),
            "{:?}",
            prec_store.cryptos
        );
        let jwts: Vec<&str> = prec_store
            .cryptos
            .iter()
            .filter(|c| c.purpose == CryptoPurpose::SignatureEphemeralToken)
            .map(|c| c.algorithm.as_str())
            .collect();
        assert_eq!(jwts, vec!["RS256", "ES256"]);
        assert!(prec_store.cryptos.iter().any(|c| {
            c.api_symbol == "CipherSuitesPolicy" && c.algorithm == "CipherSuitesPolicy"
        }));
        let proto_algs: Vec<&str> = prec_store
            .cryptos
            .iter()
            .filter(|c| c.purpose == CryptoPurpose::ProtocolConfig)
            .map(|c| c.algorithm.as_str())
            .collect();
        // Expect: Tls11 (from |=), Tls11 (from | extra), and Tls12 (from HttpClientHandler).
        assert_eq!(proto_algs, vec!["TLSv1.1", "TLSv1.1", "TLSv1.2"]);

        // Non-SslStream `AuthenticateAsClient` without `System.Net.Security` emits nothing.
        let custom_auth = r#"
using System.Security.Authentication;
class Custom { void Run() { this.AuthenticateAsClient("h", SslProtocols.Tls12); } }
"#;
        let custom_auth_store = extract_cs(custom_auth);
        assert!(custom_auth_store.cryptos.is_empty());

        // 4. EF Core SQL width/type precedence + `HasConversion<string>()` + `OnModelCreating` ToTable isolation.
        let ef_cs = r#"
using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;
using Microsoft.EntityFrameworkCore;

namespace Acme.EfEdge;

public class EntityA { public string Name { get; set; } = ""; }
public class EntityB
{
    [MaxLength(4096)]
    [Column(TypeName = "varchar(256)")]
    public string Signature { get; set; } = "";

    public byte[] PublicKey { get; set; } = Array.Empty<byte>();
}

public class Ctx : DbContext
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<EntityA>().ToTable("auth");
        modelBuilder.Entity<EntityB>().Property(x => x.Signature).HasMaxLength(512);
        modelBuilder.Entity<EntityB>()
            .Property(x => x.PublicKey)
            .HasConversion<string>()
            .HasColumnType("varchar(256)")
            .HasMaxLength(4096);
    }
}
"#;
        let ef_store = extract_cs(ef_cs);
        assert!(
            ef_store.diagnostics.is_empty(),
            "{:?}",
            ef_store.diagnostics
        );
        let ann_sig = ef_store
            .schemas
            .iter()
            .find(|s| s.column_name == "Signature" && s.max_length == Some(256))
            .expect("DataAnnotation uses tighter varchar(256)");
        assert_eq!(ann_sig.storage, ColumnStorage::Text);

        // Fluent `EntityB.Signature` must NOT inherit `EntityA`'s `ToTable("auth")`.
        let fluent_sig = ef_store
            .schemas
            .iter()
            .find(|s| s.column_name == "Signature" && s.max_length == Some(512))
            .expect("Fluent EntityB.Signature");
        assert_eq!(fluent_sig.table_name, "EntityB");
        assert_eq!(fluent_sig.confidence, ArtifactConfidence::Ambiguous);

        // Fluent `byte[]` with `HasConversion<string>().HasColumnType("varchar(256)").HasMaxLength(4096)`
        // reports Text storage and width 256.
        let fluent_pk = ef_store
            .schemas
            .iter()
            .find(|s| s.column_name == "PublicKey")
            .expect("Fluent EntityB.PublicKey");
        assert_eq!(fluent_pk.storage, ColumnStorage::Text);
        assert_eq!(fluent_pk.max_length, Some(256));

        // 5. Unresolved `CompositeMLDsa.GenerateKey(unknownAlg)` does not inherit `--target-dsa` level.
        let comp_cs = r#"
using System.Security.Cryptography;
class Comp { void F(CompositeMLDsaAlgorithm alg) { CompositeMLDsa.GenerateKey(alg); } }
"#;
        let comp_store = extract_cs(comp_cs);
        let db = CompatDb::load_embedded().unwrap();
        let scope = ServiceScopeResolver::new(&[]).unwrap();
        let out44 = runtime_pin::evaluate(&comp_store, TargetDsa::MlDsa44, &scope, &db);
        let out87 = runtime_pin::evaluate(&comp_store, TargetDsa::MlDsa87, &scope, &db);
        let a44 = out44
            .assets
            .iter()
            .find(|a| a.readiness == ReadinessStatus::QuantumSafe)
            .expect("CompositeMLDsa asset");
        let a87 = out87
            .assets
            .iter()
            .find(|a| a.readiness == ReadinessStatus::QuantumSafe)
            .expect("CompositeMLDsa asset");
        assert_eq!(a44.nist_quantum_level, None);
        assert_eq!(a87.nist_quantum_level, None);

        // 6. Cross-file `global using` works within the same `.csproj` and does not bleed into siblings.
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("svc-a")).unwrap();
        std::fs::create_dir_all(dir.path().join("svc-b")).unwrap();
        std::fs::write(
            dir.path().join("svc-a/A.csproj"),
            "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup></Project>",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("svc-a/GlobalUsings.cs"),
            "global using System.Security.Cryptography;\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("svc-a/Signer.cs"),
            "class S { void F() { RSA.Create(2048); } }\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("svc-b/B.csproj"),
            "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup></Project>",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("svc-b/NoImport.cs"),
            "class S { void F() { RSA.Create(2048); } }\n",
        )
        .unwrap();
        let rep = crate::scan_repo(dir.path(), &crate::LookapqcConfig::default(), None).unwrap();
        assert!(
            rep.findings
                .iter()
                .any(|f| f.rule == "LPQC008" && f.primary.path == "svc-a/Signer.cs"),
            "{:?}",
            rep.findings
        );
        assert!(
            !rep.findings
                .iter()
                .any(|f| f.primary.path == "svc-b/NoImport.cs"),
            "svc-a GlobalUsings.cs must not bleed into svc-b: {:?}",
            rep.findings
        );
    }

    #[test]
    fn csharp_delta_regressions_arity_typed_receivers_bitand_parens_coalesce_totable_and_cross_file_shadowing()
     {
        // 1. Generic `class RSA<T>` does NOT shadow non-generic `System.Security.Cryptography.RSA`.
        let gen_cs = r#"
using System.Security.Cryptography;
namespace App {
    public class RSA<T> {}
    public class Svc { void Sign() { RSA.Create(2048); } }
}
"#;
        let gen_store = extract_cs(gen_cs);
        assert!(
            gen_store
                .cryptos
                .iter()
                .any(|c| c.api_symbol == "RSA.Create" && c.algorithm == "RSA"),
            "generic class RSA<T> must not shadow RSA.Create: {:?}",
            gen_store.cryptos
        );

        // 2. Typed `System.Net.Security.SslStream stream` without `using System.Net.Security;`
        //    still detects `stream.AuthenticateAsClient(..., SslProtocols.Tls11, false)`.
        let ssl_cs = r#"
using System.Security.Authentication;
class Client {
    void Connect(System.Net.Security.SslStream stream) {
        stream.AuthenticateAsClient("host", null, SslProtocols.Tls11, false);
    }
}
"#;
        let ssl_store = extract_cs(ssl_cs);
        assert!(
            ssl_store
                .cryptos
                .iter()
                .any(|c| c.api_symbol == "SslStream.AuthenticateAsClient"
                    && c.algorithm == "TLSv1.1"),
            "typed SslStream parameter must emit TLSv1.1 pin: {:?}",
            ssl_store.cryptos
        );

        // 3. Bitwise `&=` with `SslProtocols.Tls12` strips TLS 1.3 and reports TLSv1.2 cap.
        let bitand_cs = r#"
using System.Net.Security;
using System.Security.Authentication;
class TlsCfg {
    void Apply(SslServerAuthenticationOptions opts) {
        opts.EnabledSslProtocols &= SslProtocols.Tls12;
    }
}
"#;
        let bitand_store = extract_cs(bitand_cs);
        assert!(
            bitand_store
                .cryptos
                .iter()
                .any(|c| c.api_symbol == "EnabledSslProtocols" && c.algorithm == "TLSv1.2"),
            "&= SslProtocols.Tls12 must emit TLSv1.2 cap: {:?}",
            bitand_store.cryptos
        );

        // 4. Parenthesized TLS 1.3 literal suite in `CipherSuitesPolicy` is not flagged as a pin.
        let paren_cs = r#"
using System.Net.Security;
class Policy {
    CipherSuitesPolicy Build() => new CipherSuitesPolicy(new[] { (TlsCipherSuite.TLS_AES_128_GCM_SHA256) });
}
"#;
        let paren_store = extract_cs(paren_cs);
        assert!(
            !paren_store
                .cryptos
                .iter()
                .any(|c| c.api_symbol == "CipherSuitesPolicy"),
            "parenthesized TLS 1.3 cipher suite must not emit CipherSuitesPolicy pin: {:?}",
            paren_store.cryptos
        );

        // 5. Conditional / null-coalescing handler fallback does not suppress default `HttpClient`.
        let coal_cs = r#"
using System.Net.Http;
using System.Security.Authentication;
class Api {
    HttpClient Build(HttpMessageHandler? handler) =>
        new HttpClient(handler ?? new HttpClientHandler { SslProtocols = SslProtocols.Tls12 });
}
"#;
        let coal_store = extract_cs(coal_cs);
        assert!(
            coal_store
                .cryptos
                .iter()
                .any(|c| c.api_symbol == "HttpClient" && c.algorithm == "default"),
            "coalescing fallback pin must not suppress default HttpClient: {:?}",
            coal_store.cryptos
        );
        assert!(
            coal_store
                .cryptos
                .iter()
                .any(|c| c.api_symbol == "SslProtocols" && c.algorithm == "TLSv1.2"),
            "fallback pin must still be reported: {:?}",
            coal_store.cryptos
        );

        // 6. Typed Kestrel helpers (`ListenOptions options` -> `options.UseHttps()`,
        //    `KestrelServerLimits limits` -> `limits.MaxRequestHeadersTotalSize = 8192`).
        let kestrel_cs = r#"
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Core;
class KestrelHelpers {
    void ConfigureEndpoint(ListenOptions options) {
        options.UseHttps();
    }
    void ConfigureLimits(KestrelServerLimits limits) {
        limits.MaxRequestHeadersTotalSize = 8192;
    }
}
"#;
        let kestrel_store = extract_cs(kestrel_cs);
        assert!(
            kestrel_store
                .cryptos
                .iter()
                .any(|c| c.api_symbol == "ListenOptions.UseHttps"),
            "typed ListenOptions helper must emit ListenOptions.UseHttps: {:?}",
            kestrel_store.cryptos
        );
        assert!(
            kestrel_store
                .proxies
                .iter()
                .any(|p| p.system == ProxySystem::Kestrel
                    && p.effective_header_limit_bytes == Some(8192)),
            "typed KestrelServerLimits helper must emit Kestrel header limit: {:?}",
            kestrel_store.proxies
        );

        // 7. Separate `Entity<Entry>().ToTable("auth_sessions")` statement in `OnModelCreating`
        //    correlates to `Entity<Entry>().Property(x => x.Signature).HasMaxLength(256)`.
        let ef_same_cs = r#"
using Microsoft.EntityFrameworkCore;
class Entry { public string Signature { get; set; } = ""; }
class AppDb : DbContext {
    protected override void OnModelCreating(ModelBuilder modelBuilder) {
        modelBuilder.Entity<Entry>().ToTable("auth_sessions");
        modelBuilder.Entity<Entry>().Property(x => x.Signature).HasMaxLength(256);
    }
}
"#;
        let ef_same_store = extract_cs(ef_same_cs);
        let sig_col = ef_same_store
            .schemas
            .iter()
            .find(|s| s.column_name == "Signature")
            .expect("Signature column present");
        assert_eq!(sig_col.table_name, "auth_sessions");
        assert_eq!(sig_col.confidence, crate::model::ArtifactConfidence::High);

        // 8. Cross-file local type `App.MLDsa` shadows `global using System.Security.Cryptography`.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("App.csproj"),
            "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup></Project>",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("GlobalUsings.cs"),
            "global using System.Security.Cryptography;\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("CustomMLDsa.cs"),
            "namespace App { public class MLDsa { public static void GenerateKey() {} } }\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("Caller.cs"),
            "namespace App { class Caller { void F() { MLDsa.GenerateKey(); } } }\n",
        )
        .unwrap();
        let rep = crate::scan_repo(dir.path(), &crate::LookapqcConfig::default(), None).unwrap();
        assert!(
            !rep.assets
                .iter()
                .any(|a| a.readiness == ReadinessStatus::QuantumSafe),
            "cross-file local App.MLDsa must shadow global using System.Security.Cryptography: {:?}",
            rep.assets
        );
    }

    #[test]
    fn csharp_flags_hybrid_draft_group_literal_as_obsolete_draft() {
        let positive = r#"
using System.Net.Security;

namespace Acme.Edge;

public static class Groups
{
    public const string Draft = "X25519Kyber768Draft00";
}
"#;
        let mut store = FactStore::default();
        extract("Groups.cs", positive.as_bytes(), &mut store);
        assert!(store.diagnostics.is_empty(), "{:?}", store.diagnostics);
        let drafts: Vec<_> = store
            .cryptos
            .iter()
            .filter(|c| c.is_obsolete_draft)
            .collect();
        assert_eq!(drafts.len(), 1, "{drafts:?}");
        assert_eq!(drafts[0].algorithm, "Kyber768");
        assert_eq!(drafts[0].span.start_line, 8);

        let negative = r#"
using System.Net.Security;

namespace Acme.Edge;

public static class Groups
{
    public const string Hybrid = "X25519MLKEM768";
    public const string Kem = "ML-KEM-768";
}
"#;
        let mut store = FactStore::default();
        extract("Groups.cs", negative.as_bytes(), &mut store);
        assert!(store.diagnostics.is_empty(), "{:?}", store.diagnostics);
        assert!(
            !store.cryptos.iter().any(|c| c.is_obsolete_draft),
            "{:?}",
            store.cryptos
        );
    }
}
