use std::collections::{HashMap, HashSet};

use tree_sitter::Node;

use crate::extractors::ast::jvm::MAX_AST_DEPTH;
use crate::extractors::ast::{
    classify_cookie_token_signal, detect_obsolete_draft, node_text, parse_tree, span_for_node,
};
use crate::extractors::manifests::gradle::strip_c_style_comments;
use crate::model::{
    CookieFact, CryptoFact, CryptoPurpose, DiagnosticKind, FactStore, Language, ScanDiagnostic,
};

const CRYPTO_NS: &[&str] = &["System.Security.Cryptography"];
const NET_SECURITY_NS: &[&str] = &["System.Net.Security"];
const AUTH_NS: &[&str] = &["System.Security.Authentication"];
const NET_NS: &[&str] = &["System.Net"];
const NET_HTTP_NS: &[&str] = &["System.Net.Http"];
const IDENTITY_TOKENS_NS: &[&str] = &["Microsoft.IdentityModel.Tokens"];

#[derive(Debug, Default)]
struct CSharpImports {
    namespaces: HashSet<String>,
    static_types: HashSet<String>,
    aliases: HashMap<String, String>,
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

    /// Resolves a type/qualifier expression against expected namespaces and type name,
    /// supporting `using`, `global using`, aliases (`using X = ...`), `global::`, and FQNs.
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

        // 3. Namespace alias prefix (`using Crypto = System.Security.Cryptography;` -> `Crypto.RSA`).
        if let Some((head, tail)) = expr.split_once('.')
            && let Some(target) = self.aliases.get(head)
        {
            let expanded = format!("{target}.{tail}");
            return expected_namespaces
                .iter()
                .any(|ns| expanded == format!("{ns}.{type_name}"));
        }

        // 4. Unqualified simple type name resolved via imported namespaces.
        if expr == type_name {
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
}

pub fn extract(rel_path: &str, bytes: &[u8], store: &mut FactStore) {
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
    let mut consts = CSharpConsts::default();
    let mut type_stack = Vec::new();
    collect_csharp_context(root, text, 0, &mut type_stack, &mut imports, &mut consts);

    let mut seen_drafts: HashSet<(u32, &'static str)> = HashSet::new();
    let mut ns_stack = Vec::new();
    let mut walk_types = Vec::new();
    let mut method_stack = Vec::new();

    walk_csharp_node(
        root,
        rel_path,
        text,
        0,
        &imports,
        &consts,
        &mut ns_stack,
        &mut walk_types,
        &mut method_stack,
        &mut seen_drafts,
        store,
    );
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
    imports: &mut CSharpImports,
    consts: &mut CSharpConsts,
) {
    if depth >= MAX_AST_DEPTH {
        return;
    }

    match node.kind() {
        "using_directive" => {
            parse_using_directive(node, src, imports);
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
    consts: &CSharpConsts,
    ns_stack: &mut Vec<String>,
    type_stack: &mut Vec<String>,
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
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                if child.kind() == "file_scoped_namespace_declaration" {
                    let ns_name = child
                        .child_by_field_name("name")
                        .map(|n| compact_ident(node_text(n, src)))
                        .filter(|s| !s.is_empty());
                    if let Some(ns) = ns_name {
                        ns_stack.push(ns);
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
                                imports,
                                consts,
                                ns_stack,
                                type_stack,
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
                        imports,
                        consts,
                        ns_stack,
                        type_stack,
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
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                walk_csharp_node(
                    child,
                    rel_path,
                    src,
                    depth + 1,
                    imports,
                    consts,
                    ns_stack,
                    type_stack,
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
            }
            let saved_methods = std::mem::take(method_stack);
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                walk_csharp_node(
                    child,
                    rel_path,
                    src,
                    depth + 1,
                    imports,
                    consts,
                    ns_stack,
                    type_stack,
                    method_stack,
                    seen_drafts,
                    store,
                );
            }
            *method_stack = saved_methods;
            if cls_name.is_some() {
                type_stack.pop();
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
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                walk_csharp_node(
                    child,
                    rel_path,
                    src,
                    depth + 1,
                    imports,
                    consts,
                    ns_stack,
                    type_stack,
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
            inspect_csharp_assignment(node, rel_path, src, imports, enclosing.as_deref(), store);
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
            consts,
            ns_stack,
            type_stack,
            method_stack,
            seen_drafts,
            store,
        );
    }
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
    if let Some(m) = method_stack.last()
        && !m.is_empty()
    {
        parts.push(m.as_str());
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

fn inspect_csharp_invocation(
    call_node: Node<'_>,
    rel_path: &str,
    src: &str,
    imports: &CSharpImports,
    consts: &CSharpConsts,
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

    // 6. Kestrel `UseHttps(...)` default TLS usage (unless the arguments contain an active pin).
    if method == "UseHttps"
        && is_kestrel_use_https_context(receiver_opt.as_deref(), call_node, src, imports)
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
    if matches!(
        method,
        "AuthenticateAsServer"
            | "AuthenticateAsServerAsync"
            | "AuthenticateAsClient"
            | "AuthenticateAsClientAsync"
    ) {
        for arg in &args {
            if let Some(proto_pin) = extract_protocol_pin_expr(*arg, src, imports) {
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
        "variable_declarator" | "equals_value_clause" => {
            let mut cur = Some(parent);
            while let Some(n) = cur {
                if n.kind() == "variable_declaration" {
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

fn inspect_csharp_assignment(
    assign_node: Node<'_>,
    rel_path: &str,
    src: &str,
    imports: &CSharpImports,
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

    // 1. `EnabledSslProtocols = SslProtocols.Tls12` / `SslProtocols = ...` / `ServicePointManager.SecurityProtocol = ...`
    if matches!(lhs_member, "EnabledSslProtocols" | "SslProtocols")
        && let Some(proto_pin) = extract_protocol_pin_expr(rhs, src, imports)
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
        && let Some(proto_pin) = extract_protocol_pin_expr(rhs, src, imports)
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
) -> bool {
    if imports.has_namespace_prefix("Microsoft.AspNetCore") {
        return true;
    }
    if let Some(recv) = receiver_opt {
        let lower = recv.to_ascii_lowercase();
        if lower.contains("listen") || lower.contains("kestrel") {
            return true;
        }
    }
    let mut cur = call_node.parent();
    let mut hops = 0;
    while let Some(n) = cur {
        if hops > 8 {
            break;
        }
        if n.kind() == "invocation_expression"
            && let Some(fn_node) = n.child_by_field_name("function")
        {
            let fn_txt = node_text(fn_node, src);
            if fn_txt.contains("ConfigureKestrel")
                || fn_txt.contains("UseKestrel")
                || fn_txt.contains("Listen")
            {
                return true;
            }
        }
        cur = n.parent();
        hops += 1;
    }
    false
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
        "assignment_expression" => {
            if let (Some(lhs), Some(rhs)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) {
                let lhs_txt: String = node_text(lhs, src)
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect();
                let member = lhs_txt.rsplit('.').next().unwrap_or(&lhs_txt);
                if matches!(member, "SslProtocols" | "EnabledSslProtocols")
                    && extract_protocol_pin_expr(rhs, src, imports).is_some()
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
    let mut suites = Vec::new();
    collect_tls_cipher_suite_members(arg, src, 0, &mut suites);
    if suites.is_empty() {
        // Non-literal or variable suite list -> treat as an explicit pin (codemod refuses it).
        return Some("CipherSuitesPolicy".to_string());
    }
    let allows_tls13 = suites.iter().any(|s| is_tls13_cipher_suite(s));
    if allows_tls13 {
        None
    } else {
        Some(suites.join(","))
    }
}

fn collect_tls_cipher_suite_members(
    node: Node<'_>,
    src: &str,
    depth: usize,
    out: &mut Vec<String>,
) {
    if depth >= 32 {
        return;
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
            out.push(member.to_string());
            return;
        }
    } else if node.kind() == "identifier" {
        let txt = node_text(node, src).trim();
        if txt.starts_with("TLS_") {
            out.push(txt.to_string());
            return;
        }
    }

    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        collect_tls_cipher_suite_members(child, src, depth + 1, out);
    }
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
/// Returns `Some(joined)` when deprecated protocols (`< TLS 1.2`) are enabled or when the mask
/// caps TLS at 1.2 without allowing TLS 1.3. Returns `None` when TLS 1.3 is allowed with no
/// deprecated protocols, when `None`/`SystemDefault` is used, or when unrecognized.
fn extract_protocol_pin_expr(node: Node<'_>, src: &str, imports: &CSharpImports) -> Option<String> {
    let mut protos: Vec<&'static str> = Vec::new();
    collect_protocol_flags(node, src, imports, 0, &mut protos);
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

    if has_deprecated || (has_tls12 && !has_tls13) {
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
) {
    if depth >= 32 {
        return;
    }
    match node.kind() {
        "parenthesized_expression" => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                collect_protocol_flags(child, src, imports, depth + 1, out);
            }
        }
        "binary_expression" => {
            let is_bitor = node
                .child_by_field_name("operator")
                .is_some_and(|op| node_text(op, src).trim() == "|");
            if is_bitor {
                if let Some(l) = node.child_by_field_name("left") {
                    collect_protocol_flags(l, src, imports, depth + 1, out);
                }
                if let Some(r) = node.child_by_field_name("right") {
                    collect_protocol_flags(r, src, imports, depth + 1, out);
                }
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
                    return;
                }
                m
            } else if imports.has_static_type("System.Security.Authentication.SslProtocols")
                || imports.has_static_type("System.Net.SecurityProtocolType")
            {
                compact.as_str()
            } else {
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
                _ => {}
            }
        }
        _ => {}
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
    match node.kind() {
        "parenthesized_expression" => {
            let mut cursor = node.walk();
            let inner = node.named_children(&mut cursor).next()?;
            eval_csharp_usize_expr(inner, src, consts)
        }
        "integer_literal" => parse_csharp_int_literal(node_text(node, src)),
        "binary_expression" => {
            let op = node
                .child_by_field_name("operator")
                .map(|n| node_text(n, src).trim())?;
            let lhs = eval_csharp_usize_expr(node.child_by_field_name("left")?, src, consts)?;
            let rhs = eval_csharp_usize_expr(node.child_by_field_name("right")?, src, consts)?;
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
}
