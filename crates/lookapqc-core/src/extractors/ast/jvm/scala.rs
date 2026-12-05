use std::collections::{HashMap, HashSet};

use tree_sitter::Node;

use crate::extractors::ast::jvm::{
    JPA_PACKAGES, JpaColumnAnnotation, JvmImports, JwtLibraryKind, MAX_AST_DEPTH, classify_jca,
    classify_jwt_alg, classify_protocol_pin, emit_jpa_column_fact, resolve_auth0_algorithm_method,
    resolve_jca_receiver,
};
use crate::extractors::ast::{
    classify_cookie_token_signal, detect_obsolete_draft, node_text, parse_tree, span_for_node,
    unquote_string,
};
use crate::extractors::manifests::gradle::strip_c_style_comments;
use crate::model::{
    ColumnStorage, CookieFact, CryptoFact, CryptoPurpose, DiagnosticKind, FactStore, Language,
    ScanDiagnostic,
};

#[derive(Debug, Default)]
struct ScalaConsts {
    strings: HashMap<String, String>,
    string_arrays: HashMap<String, Vec<String>>,
    ints: HashMap<String, usize>,
}

pub fn extract(rel_path: &str, bytes: &[u8], store: &mut FactStore) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        store.diagnostics.push(ScanDiagnostic {
            path: rel_path.to_string(),
            extractor: "ast_scala".to_string(),
            kind: DiagnosticKind::UnsupportedEncoding,
            message: "Scala file is not valid UTF-8".to_string(),
        });
        return;
    };

    let Some(tree) = parse_tree(
        rel_path,
        text,
        tree_sitter_scala::LANGUAGE.into(),
        "ast_scala",
        store,
    ) else {
        return;
    };

    let root = tree.root_node();
    let mut imports = JvmImports::default();
    let mut consts = ScalaConsts::default();
    let mut class_stack = Vec::new();
    collect_scala_context(root, text, 0, &mut class_stack, &mut imports, &mut consts);

    let mut seen_drafts: HashSet<(u32, &'static str)> = HashSet::new();
    let mut walk_classes = Vec::new();
    let mut table_stack = Vec::new();
    let mut current_method: Option<String> = None;
    walk_scala_node(
        root,
        rel_path,
        text,
        0,
        &imports,
        &consts,
        &mut walk_classes,
        &mut table_stack,
        &mut current_method,
        &mut seen_drafts,
        store,
    );
}

fn collect_scala_context(
    node: Node<'_>,
    src: &str,
    depth: usize,
    class_stack: &mut Vec<String>,
    imports: &mut JvmImports,
    consts: &mut ScalaConsts,
) {
    if depth >= MAX_AST_DEPTH {
        return;
    }
    match node.kind() {
        "package_clause" => {
            if let Some(name_node) = node.child_by_field_name("name") {
                let cleaned = strip_c_style_comments(node_text(name_node, src));
                let pkg: String = cleaned.split_whitespace().collect();
                if !pkg.is_empty() {
                    imports.package_name = Some(pkg);
                }
            }
        }
        "import_declaration" => {
            parse_scala_import(node_text(node, src), imports);
        }
        "class_definition" | "object_definition" | "trait_definition" => {
            let name = node
                .child_by_field_name("name")
                .map(|n| node_text(n, src).trim().to_string());
            if let Some(ref cls) = name {
                class_stack.push(cls.clone());
            }
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                collect_scala_context(child, src, depth + 1, class_stack, imports, consts);
            }
            if name.is_some() {
                class_stack.pop();
            }
            return;
        }
        "val_definition" => {
            collect_scala_val_const(node, src, class_stack, consts);
        }
        "function_definition" | "lambda_expression" => {
            // Do not hoist method-local `val` definitions into file-wide constant maps.
            return;
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_scala_context(child, src, depth + 1, class_stack, imports, consts);
    }
}

/// Parses Scala 2 and Scala 3 `import` declarations including `{A => B}`, `{A as B}`,
/// `{A, B}`, wildcard `._` / `.*`, hiding `{X => _}`, and comma-separated multi-imports.
fn parse_scala_import(raw: &str, imports: &mut JvmImports) {
    let cleaned = strip_c_style_comments(raw);
    let trimmed = cleaned
        .trim()
        .strip_prefix("import")
        .unwrap_or(cleaned.trim())
        .trim_end_matches(';')
        .trim();
    if trimmed.is_empty() {
        return;
    }

    for clause in split_top_level_commas(trimmed) {
        let clause = clause.trim();
        if clause.is_empty() {
            continue;
        }

        if let (Some(open), Some(close)) = (clause.find('{'), clause.rfind('}'))
            && open < close
        {
            let base = clause[..open].trim().trim_end_matches('.').trim();
            let inner = &clause[open + 1..close];
            if base.is_empty() {
                continue;
            }
            for raw_item in inner.split(',') {
                let item = raw_item.trim();
                if item.is_empty() {
                    continue;
                }
                if item == "_" || item == "*" {
                    imports.add_wildcard(base);
                    imports.add_static_wildcard(base);
                    continue;
                }
                if let Some((orig, alias)) =
                    item.split_once("=>").or_else(|| item.split_once(" as "))
                {
                    let orig = orig.trim();
                    let alias = alias.trim();
                    if orig.is_empty() || alias.is_empty() || alias == "_" {
                        // `X => _` hides `X` in Scala.
                        continue;
                    }
                    imports.add_single(&format!("{base}.{orig}"), Some(alias));
                    imports.add_static_member(base, orig, Some(alias));
                } else {
                    imports.add_single(&format!("{base}.{item}"), None);
                    imports.add_static_member(base, item, None);
                }
            }
            continue;
        }

        if let Some(prefix) = clause
            .strip_suffix("._")
            .or_else(|| clause.strip_suffix(".*"))
        {
            imports.add_wildcard(prefix);
            imports.add_static_wildcard(prefix);
        } else if let Some((path, alias)) = clause.split_once(" as ") {
            let path = path.trim();
            let alias = alias.trim();
            if !path.is_empty() && !alias.is_empty() && alias != "_" {
                imports.add_single(path, Some(alias));
                if let Some((owner, member)) = path.rsplit_once('.') {
                    imports.add_static_member(owner, member, Some(alias));
                }
            }
        } else {
            imports.add_single(clause, None);
            if let Some((owner, member)) = clause.rsplit_once('.') {
                imports.add_static_member(owner, member, None);
            }
        }
    }
}

fn split_top_level_commas(input: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, b) in input.bytes().enumerate() {
        match b {
            b'{' => depth += 1,
            b'}' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                out.push(&input[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    out.push(&input[start..]);
    out
}

fn collect_scala_val_const(
    node: Node<'_>,
    src: &str,
    class_stack: &[String],
    consts: &mut ScalaConsts,
) {
    let (Some(pat_node), Some(val_node)) = (
        node.child_by_field_name("pattern"),
        node.child_by_field_name("value"),
    ) else {
        return;
    };
    if pat_node.kind() != "identifier" {
        return;
    }
    let name = node_text(pat_node, src).trim().to_string();
    if name.is_empty() {
        return;
    }

    if let Some(lit) = unquote_scala_string_node(val_node, src) {
        consts.strings.insert(name.clone(), lit.clone());
        if let Some(cls) = class_stack.last() {
            consts.strings.insert(format!("{cls}.{name}"), lit);
        }
    } else if let Some(items) = extract_scala_string_array(val_node, src, consts) {
        consts.string_arrays.insert(name.clone(), items.clone());
        if let Some(cls) = class_stack.last() {
            consts.string_arrays.insert(format!("{cls}.{name}"), items);
        }
    } else if let Ok(n) = node_text(val_node, src)
        .trim()
        .replace('_', "")
        .parse::<usize>()
    {
        consts.ints.insert(name.clone(), n);
        if let Some(cls) = class_stack.last() {
            consts.ints.insert(format!("{cls}.{name}"), n);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_scala_node(
    node: Node<'_>,
    rel_path: &str,
    src: &str,
    depth: usize,
    imports: &JvmImports,
    consts: &ScalaConsts,
    class_stack: &mut Vec<String>,
    table_stack: &mut Vec<String>,
    current_method: &mut Option<String>,
    seen_drafts: &mut HashSet<(u32, &'static str)>,
    store: &mut FactStore,
) {
    if depth >= MAX_AST_DEPTH {
        return;
    }
    match node.kind() {
        "class_definition" | "object_definition" | "trait_definition" => {
            let name = node
                .child_by_field_name("name")
                .map(|n| node_text(n, src).trim().to_string());
            if let Some(ref cls) = name {
                class_stack.push(cls.clone());
                let table = extract_scala_jpa_table_name(node, src, imports, consts)
                    .unwrap_or_else(|| cls.clone());
                table_stack.push(table);
            }
            let prev_method = current_method.take();
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                walk_scala_node(
                    child,
                    rel_path,
                    src,
                    depth + 1,
                    imports,
                    consts,
                    class_stack,
                    table_stack,
                    current_method,
                    seen_drafts,
                    store,
                );
            }
            *current_method = prev_method;
            if name.is_some() {
                class_stack.pop();
                table_stack.pop();
            }
            return;
        }
        "function_definition" => {
            let prev_method = current_method.take();
            *current_method = node
                .child_by_field_name("name")
                .map(|n| node_text(n, src).trim().to_string());
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                walk_scala_node(
                    child,
                    rel_path,
                    src,
                    depth + 1,
                    imports,
                    consts,
                    class_stack,
                    table_stack,
                    current_method,
                    seen_drafts,
                    store,
                );
            }
            *current_method = prev_method;
            return;
        }
        "val_definition" | "var_definition" => {
            if let Some(table_name) = table_stack.last() {
                inspect_scala_jpa_val_or_var(
                    node, rel_path, src, table_name, imports, consts, store,
                );
            }
        }
        "class_parameter" => {
            if let Some(table_name) = table_stack.last() {
                inspect_scala_jpa_class_param(
                    node, rel_path, src, table_name, imports, consts, store,
                );
            }
        }
        _ => {}
    }

    let enclosing = imports.format_enclosing_symbol(class_stack, current_method.as_deref());

    if matches!(
        node.kind(),
        "string" | "interpolated_string" | "identifier" | "comment" | "block_comment"
    ) {
        let txt = node_text(node, src);
        if let Some(draft) = detect_obsolete_draft(txt) {
            let line = (node.start_position().row + 1) as u32;
            if seen_drafts.insert((line, draft)) {
                store.cryptos.push(CryptoFact {
                    language: Language::Scala,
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

    if node.kind() == "call_expression" {
        inspect_scala_call(
            node,
            rel_path,
            src,
            imports,
            consts,
            enclosing.as_deref(),
            store,
        );
    } else if node.kind() == "instance_expression" {
        inspect_scala_new(
            node,
            rel_path,
            src,
            imports,
            consts,
            enclosing.as_deref(),
            store,
        );
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_scala_node(
            child,
            rel_path,
            src,
            depth + 1,
            imports,
            consts,
            class_stack,
            table_stack,
            current_method,
            seen_drafts,
            store,
        );
    }
}

fn inspect_scala_call(
    call_node: Node<'_>,
    rel_path: &str,
    src: &str,
    imports: &JvmImports,
    consts: &ScalaConsts,
    enclosing: Option<&str>,
    store: &mut FactStore,
) {
    let Some(fn_node) = call_node.child_by_field_name("function") else {
        return;
    };
    let args = call_node
        .child_by_field_name("arguments")
        .map(extract_scala_arg_exprs)
        .unwrap_or_default();

    let fn_text = node_text(fn_node, src).trim();
    let (obj_text, method) = split_scala_callee(fn_node, src);

    // 0. Scala 3 universal apply constructors (without `new`).
    let type_name = fn_text.split('[').next().unwrap_or(fn_text).trim();
    if inspect_scala_ctor_like(
        call_node, type_name, &args, rel_path, src, imports, consts, enclosing, store,
    ) {
        return;
    }

    // 1. JCA / JSSE `getInstance(...)` (including static/aliased imports)
    if let Some((jca_class, default_lib)) = resolve_jca_receiver(obj_text, method, imports) {
        if let Some(first_arg) = args.first()
            && let Some(alg) = resolve_scala_string(*first_arg, src, consts)
            && let Some(classif) = classify_jca(jca_class, &alg)
        {
            let library = if jca_class == "SSLContext"
                && args
                    .get(1)
                    .and_then(|p| resolve_scala_string(*p, src, consts))
                    .is_some_and(|p| p.eq_ignore_ascii_case("BCJSSE"))
            {
                "org.bouncycastle.jsse"
            } else {
                default_lib
            };
            store.cryptos.push(CryptoFact {
                language: Language::Scala,
                library: library.to_string(),
                api_symbol: format!("{jca_class}.getInstance"),
                algorithm: classif.algorithm,
                purpose: classif.purpose,
                is_explicit_pin: classif.is_explicit_pin,
                is_obsolete_draft: false,
                enclosing_symbol: enclosing.map(str::to_string),
                span: span_for_node(rel_path, call_node),
            });
        }
        return;
    }

    // 2. Default TLS
    if method == "getDefault"
        && obj_text.is_some_and(|o| imports.matches_class(o, &["javax.net.ssl"], "SSLContext"))
    {
        store.cryptos.push(CryptoFact {
            language: Language::Scala,
            library: "javax.net.ssl".to_string(),
            api_symbol: "SSLContext.getDefault".to_string(),
            algorithm: "default".to_string(),
            purpose: CryptoPurpose::KeyExchange,
            is_explicit_pin: false,
            is_obsolete_draft: false,
            enclosing_symbol: enclosing.map(str::to_string),
            span: span_for_node(rel_path, call_node),
        });
        return;
    }

    if matches!(method, "newHttpClient" | "newBuilder")
        && obj_text.is_some_and(|o| imports.matches_class(o, &["java.net.http"], "HttpClient"))
    {
        store.cryptos.push(CryptoFact {
            language: Language::Scala,
            library: "java.net.http".to_string(),
            api_symbol: format!("HttpClient.{method}"),
            algorithm: "default".to_string(),
            purpose: CryptoPurpose::KeyExchange,
            is_explicit_pin: false,
            is_obsolete_draft: false,
            enclosing_symbol: enclosing.map(str::to_string),
            span: span_for_node(rel_path, call_node),
        });
        return;
    }

    // 3. JSSE KEX pin `setNamedGroups(...)` (`null` resets to JVM default)
    if method == "setNamedGroups"
        && imports.has_package_prefix("javax.net.ssl")
        && let Some(arg0) = args.first()
    {
        let raw_arg = node_text(*arg0, src).trim();
        if arg0.kind() == "null_literal" || raw_arg == "null" {
            return;
        }
        let alg = extract_scala_string_array(*arg0, src, consts)
            .filter(|items| !items.is_empty())
            .map(|items| items.join(","))
            .unwrap_or_else(|| raw_arg.to_string());
        if !alg.is_empty() {
            store.cryptos.push(CryptoFact {
                language: Language::Scala,
                library: "javax.net.ssl".to_string(),
                api_symbol: "SSLParameters.setNamedGroups".to_string(),
                algorithm: alg,
                purpose: CryptoPurpose::KeyExchange,
                is_explicit_pin: true,
                is_obsolete_draft: false,
                enclosing_symbol: enclosing.map(str::to_string),
                span: span_for_node(rel_path, call_node),
            });
        }
        return;
    }

    // 4. JSSE protocol pin `setProtocols(...)` / `setEnabledProtocols(...)`
    if matches!(method, "setProtocols" | "setEnabledProtocols")
        && imports.has_package_prefix("javax.net.ssl")
        && let Some(arg0) = args.first()
        && let Some(protos) = extract_scala_string_array(*arg0, src, consts)
        && let Some(alg) = classify_protocol_pin(&protos)
    {
        store.cryptos.push(CryptoFact {
            language: Language::Scala,
            library: "javax.net.ssl".to_string(),
            api_symbol: format!("SSLParameters.{method}"),
            algorithm: alg,
            purpose: CryptoPurpose::ProtocolConfig,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            enclosing_symbol: enclosing.map(str::to_string),
            span: span_for_node(rel_path, call_node),
        });
        return;
    }

    // 5. `System.setProperty(...)`
    if method == "setProperty"
        && obj_text.is_some_and(|o| imports.matches_class(o, &["java.lang"], "System"))
        && args.len() >= 2
        && let Some(prop_key) = resolve_scala_string(args[0], src, consts)
        && let Some(prop_val) = resolve_scala_string(args[1], src, consts)
    {
        if prop_key == "jdk.tls.namedGroups" && !prop_val.trim().is_empty() {
            store.cryptos.push(CryptoFact {
                language: Language::Scala,
                library: "javax.net.ssl".to_string(),
                api_symbol: "System.setProperty(jdk.tls.namedGroups)".to_string(),
                algorithm: prop_val.trim().to_string(),
                purpose: CryptoPurpose::KeyExchange,
                is_explicit_pin: true,
                is_obsolete_draft: false,
                enclosing_symbol: enclosing.map(str::to_string),
                span: span_for_node(rel_path, call_node),
            });
            return;
        }
        if prop_key == "jdk.tls.client.protocols" {
            let protos: Vec<String> = prop_val
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if let Some(alg) = classify_protocol_pin(&protos) {
                store.cryptos.push(CryptoFact {
                    language: Language::Scala,
                    library: "javax.net.ssl".to_string(),
                    api_symbol: "System.setProperty(jdk.tls.client.protocols)".to_string(),
                    algorithm: alg,
                    purpose: CryptoPurpose::ProtocolConfig,
                    is_explicit_pin: true,
                    is_obsolete_draft: false,
                    enclosing_symbol: enclosing.map(str::to_string),
                    span: span_for_node(rel_path, call_node),
                });
            }
            return;
        }
    }

    // 6. jjwt `signWith(...)`
    if method == "signWith" && imports.has_package_prefix("io.jsonwebtoken") {
        for arg in &args {
            if let Some(alg) = classify_jwt_alg(JwtLibraryKind::Jjwt, node_text(*arg, src)) {
                store.cryptos.push(CryptoFact {
                    language: Language::Scala,
                    library: JwtLibraryKind::Jjwt.canonical_library().to_string(),
                    api_symbol: "JwtBuilder.signWith".to_string(),
                    algorithm: alg,
                    purpose: CryptoPurpose::SignatureEphemeralToken,
                    is_explicit_pin: true,
                    is_obsolete_draft: false,
                    enclosing_symbol: enclosing.map(str::to_string),
                    span: span_for_node(rel_path, call_node),
                });
                return;
            }
        }
        return;
    }

    // 7. Auth0 `Algorithm.RSA256(...)` / `ECDSA256(...)`
    if let Some(orig_method) = resolve_auth0_algorithm_method(obj_text, method, imports)
        && let Some(alg) = classify_jwt_alg(JwtLibraryKind::Auth0, orig_method)
    {
        store.cryptos.push(CryptoFact {
            language: Language::Scala,
            library: JwtLibraryKind::Auth0.canonical_library().to_string(),
            api_symbol: format!("Algorithm.{orig_method}"),
            algorithm: alg,
            purpose: CryptoPurpose::SignatureEphemeralToken,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            enclosing_symbol: enclosing.map(str::to_string),
            span: span_for_node(rel_path, call_node),
        });
        return;
    }

    // 8. Nimbus `JWSAlgorithm.parse(...)`
    if method == "parse"
        && obj_text
            .is_some_and(|o| imports.matches_class(o, &["com.nimbusds.jose"], "JWSAlgorithm"))
        && let Some(arg0) = args.first()
        && let Some(raw_alg) = resolve_scala_string(*arg0, src, consts)
        && let Some(alg) = classify_jwt_alg(JwtLibraryKind::Nimbus, &raw_alg)
    {
        store.cryptos.push(CryptoFact {
            language: Language::Scala,
            library: JwtLibraryKind::Nimbus.canonical_library().to_string(),
            api_symbol: "JWSAlgorithm.parse".to_string(),
            algorithm: alg,
            purpose: CryptoPurpose::SignatureEphemeralToken,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            enclosing_symbol: enclosing.map(str::to_string),
            span: span_for_node(rel_path, call_node),
        });
        return;
    }

    // 9. Spring Security `JwsHeader.with(...)`
    if method == "with"
        && obj_text.is_some_and(|o| {
            imports.matches_class(o, &["org.springframework.security.oauth2.jwt"], "JwsHeader")
        })
        && let Some(arg0) = args.first()
        && let Some(alg) = classify_jwt_alg(JwtLibraryKind::SpringSecurity, node_text(*arg0, src))
    {
        store.cryptos.push(CryptoFact {
            language: Language::Scala,
            library: JwtLibraryKind::SpringSecurity
                .canonical_library()
                .to_string(),
            api_symbol: "JwsHeader.with".to_string(),
            algorithm: alg,
            purpose: CryptoPurpose::SignatureEphemeralToken,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            enclosing_symbol: enclosing.map(str::to_string),
            span: span_for_node(rel_path, call_node),
        });
        return;
    }

    // 10. Spring `ResponseCookie.from(name, value)`
    if method == "from"
        && obj_text.is_some_and(|o| {
            imports.matches_class(o, &["org.springframework.http"], "ResponseCookie")
        })
        && args.len() >= 2
    {
        let cookie_name = resolve_scala_string(args[0], src, consts);
        let val_expr = node_text(args[1], src);
        if let Some(is_explicit) = classify_cookie_token_signal(cookie_name.as_deref(), val_expr) {
            store.cookies.push(CookieFact {
                language: Language::Scala,
                api_symbol: "ResponseCookie.from".to_string(),
                cookie_name,
                is_explicit_jwt_cookie: is_explicit,
                span: span_for_node(rel_path, call_node),
            });
        }
    }
}

fn inspect_scala_new(
    new_node: Node<'_>,
    rel_path: &str,
    src: &str,
    imports: &JvmImports,
    consts: &ScalaConsts,
    enclosing: Option<&str>,
    store: &mut FactStore,
) {
    let mut type_text: Option<&str> = None;
    let mut cursor = new_node.walk();
    for child in new_node.named_children(&mut cursor) {
        if matches!(
            child.kind(),
            "type_identifier" | "stable_type_identifier" | "generic_type"
        ) {
            type_text = Some(node_text(child, src).trim());
            break;
        }
    }
    let Some(raw_type) = type_text else {
        return;
    };
    let type_name = raw_type.split('[').next().unwrap_or(raw_type).trim();
    let args = new_node
        .child_by_field_name("arguments")
        .map(extract_scala_arg_exprs)
        .unwrap_or_default();

    inspect_scala_ctor_like(
        new_node, type_name, &args, rel_path, src, imports, consts, enclosing, store,
    );
}

#[allow(clippy::too_many_arguments)]
fn inspect_scala_ctor_like(
    node: Node<'_>,
    type_name: &str,
    args: &[Node<'_>],
    rel_path: &str,
    src: &str,
    imports: &JvmImports,
    consts: &ScalaConsts,
    enclosing: Option<&str>,
    store: &mut FactStore,
) -> bool {
    if imports.matches_class(
        type_name,
        &["javax.servlet.http", "jakarta.servlet.http"],
        "Cookie",
    ) && args.len() >= 2
    {
        let cookie_name = resolve_scala_string(args[0], src, consts);
        let val_expr = node_text(args[1], src);
        if let Some(is_explicit) = classify_cookie_token_signal(cookie_name.as_deref(), val_expr) {
            store.cookies.push(CookieFact {
                language: Language::Scala,
                api_symbol: "new Cookie".to_string(),
                cookie_name,
                is_explicit_jwt_cookie: is_explicit,
                span: span_for_node(rel_path, node),
            });
        }
        return true;
    }

    let is_nimbus_header = imports.matches_class(type_name, &["com.nimbusds.jose"], "JWSHeader")
        || imports.matches_class(type_name, &["com.nimbusds.jose.JWSHeader"], "Builder");
    if is_nimbus_header
        && let Some(arg0) = args.first()
        && let Some(alg) = classify_jwt_alg(JwtLibraryKind::Nimbus, node_text(*arg0, src))
    {
        store.cryptos.push(CryptoFact {
            language: Language::Scala,
            library: JwtLibraryKind::Nimbus.canonical_library().to_string(),
            api_symbol: format!("new {type_name}"),
            algorithm: alg,
            purpose: CryptoPurpose::SignatureEphemeralToken,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            enclosing_symbol: enclosing.map(str::to_string),
            span: span_for_node(rel_path, node),
        });
        return true;
    }

    if imports.matches_class(
        type_name,
        &["org.springframework.security.oauth2.jwt"],
        "NimbusJwtEncoder",
    ) {
        store.cryptos.push(CryptoFact {
            language: Language::Scala,
            library: JwtLibraryKind::SpringSecurity
                .canonical_library()
                .to_string(),
            api_symbol: "NimbusJwtEncoder".to_string(),
            algorithm: "RS256".to_string(),
            purpose: CryptoPurpose::SignatureEphemeralToken,
            is_explicit_pin: false,
            is_obsolete_draft: false,
            enclosing_symbol: enclosing.map(str::to_string),
            span: span_for_node(rel_path, node),
        });
        return true;
    }

    false
}

fn extract_scala_jpa_table_name(
    class_node: Node<'_>,
    src: &str,
    imports: &JvmImports,
    consts: &ScalaConsts,
) -> Option<String> {
    let mut table_name: Option<String> = None;
    let mut entity_name: Option<String> = None;

    let mut cursor = class_node.walk();
    for child in class_node.named_children(&mut cursor) {
        if child.kind() != "annotation" {
            continue;
        }
        let Some(name_node) = child.child_by_field_name("name") else {
            continue;
        };
        let ann_name = node_text(name_node, src).trim();
        if imports.matches_class(ann_name, JPA_PACKAGES, "Table") {
            if let Some(n) = extract_scala_ann_string_arg(child, "name", src, consts)
                .filter(|s| !s.trim().is_empty())
            {
                table_name = Some(n);
            }
        } else if imports.matches_class(ann_name, JPA_PACKAGES, "Entity")
            && let Some(n) = extract_scala_ann_string_arg(child, "name", src, consts)
                .filter(|s| !s.trim().is_empty())
        {
            entity_name = Some(n);
        }
    }
    table_name.or(entity_name)
}

fn inspect_scala_jpa_val_or_var(
    node: Node<'_>,
    rel_path: &str,
    src: &str,
    table_name: &str,
    imports: &JvmImports,
    consts: &ScalaConsts,
    store: &mut FactStore,
) {
    let Some(pat_node) = node.child_by_field_name("pattern") else {
        return;
    };
    let Some(type_node) = node.child_by_field_name("type") else {
        return;
    };
    let field_name = node_text(pat_node, src).trim();
    let Some(storage) = scala_type_storage(node_text(type_node, src)) else {
        return;
    };
    inspect_scala_jpa_annotations_and_emit(
        node, rel_path, src, table_name, field_name, storage, imports, consts, store,
    );
}

fn inspect_scala_jpa_class_param(
    node: Node<'_>,
    rel_path: &str,
    src: &str,
    table_name: &str,
    imports: &JvmImports,
    consts: &ScalaConsts,
    store: &mut FactStore,
) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let Some(type_node) = node.child_by_field_name("type") else {
        return;
    };
    let field_name = node_text(name_node, src).trim();
    let Some(storage) = scala_type_storage(node_text(type_node, src)) else {
        return;
    };
    inspect_scala_jpa_annotations_and_emit(
        node, rel_path, src, table_name, field_name, storage, imports, consts, store,
    );
}

#[allow(clippy::too_many_arguments)]
fn inspect_scala_jpa_annotations_and_emit(
    target_node: Node<'_>,
    rel_path: &str,
    src: &str,
    table_name: &str,
    field_name: &str,
    storage: ColumnStorage,
    imports: &JvmImports,
    consts: &ScalaConsts,
    store: &mut FactStore,
) {
    let mut has_column = false;
    let mut has_lob = false;
    let mut col_ann = JpaColumnAnnotation::default();

    let mut cursor = target_node.walk();
    for child in target_node.named_children(&mut cursor) {
        if child.kind() != "annotation" {
            continue;
        }
        let Some(name_node) = child.child_by_field_name("name") else {
            continue;
        };
        let ann_name = node_text(name_node, src).trim();
        if imports.matches_class(ann_name, JPA_PACKAGES, "Lob") {
            has_lob = true;
        } else if imports.matches_class(ann_name, JPA_PACKAGES, "Column") {
            has_column = true;
            col_ann.name = extract_scala_ann_string_arg(child, "name", src, consts);
            col_ann.length_specified = find_scala_ann_arg(child, "length", src).is_some();
            col_ann.length = extract_scala_ann_usize_arg(child, "length", src, consts);
            col_ann.column_definition =
                extract_scala_ann_string_arg(child, "columnDefinition", src, consts);
        }
    }

    if !has_column {
        return;
    }

    emit_jpa_column_fact(
        table_name,
        field_name,
        storage,
        &col_ann,
        has_lob,
        span_for_node(rel_path, target_node),
        store,
    );
}

fn scala_type_storage(raw_type: &str) -> Option<ColumnStorage> {
    let clean = raw_type.trim();
    match clean {
        "String" | "java.lang.String" | "Option[String]" => Some(ColumnStorage::Text),
        "Array[Byte]" | "scala.Array[Byte]" | "Option[Array[Byte]]" => Some(ColumnStorage::Binary),
        _ => None,
    }
}

fn find_scala_ann_arg<'a>(ann: Node<'a>, key: &str, src: &str) -> Option<Node<'a>> {
    let args = ann.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    for child in args.named_children(&mut cursor) {
        if child.kind() == "assignment_expression"
            && let (Some(l), Some(r)) = (
                child.child_by_field_name("left"),
                child.child_by_field_name("right"),
            )
            && node_text(l, src).trim() == key
        {
            return Some(r);
        }
    }
    None
}

fn extract_scala_ann_string_arg(
    ann: Node<'_>,
    key: &str,
    src: &str,
    consts: &ScalaConsts,
) -> Option<String> {
    let val = find_scala_ann_arg(ann, key, src)?;
    resolve_scala_string(val, src, consts)
}

fn extract_scala_ann_usize_arg(
    ann: Node<'_>,
    key: &str,
    src: &str,
    consts: &ScalaConsts,
) -> Option<usize> {
    let val = find_scala_ann_arg(ann, key, src)?;
    let raw = node_text(val, src).trim();
    if let Ok(n) = raw.replace('_', "").parse::<usize>() {
        return Some(n);
    }
    consts.ints.get(raw).copied()
}

fn split_scala_callee<'a>(fn_node: Node<'_>, src: &'a str) -> (Option<&'a str>, &'a str) {
    if fn_node.kind() == "field_expression"
        && let (Some(v), Some(f)) = (
            fn_node.child_by_field_name("value"),
            fn_node.child_by_field_name("field"),
        )
    {
        return (Some(node_text(v, src).trim()), node_text(f, src).trim());
    }
    let raw = node_text(fn_node, src).trim();
    if let Some((o, m)) = raw.rsplit_once('.') {
        (Some(o.trim()), m.trim())
    } else {
        (None, raw)
    }
}

fn extract_scala_arg_exprs<'a>(args_node: Node<'a>) -> Vec<Node<'a>> {
    let mut out = Vec::new();
    let mut cursor = args_node.walk();
    for child in args_node.named_children(&mut cursor) {
        if child.kind() == "assignment_expression"
            && let Some(rhs) = child.child_by_field_name("right")
        {
            out.push(rhs);
        } else {
            out.push(child);
        }
    }
    out
}

fn unquote_scala_string_node(node: Node<'_>, src: &str) -> Option<String> {
    if node.kind() != "string" {
        return None;
    }
    let raw = node_text(node, src).trim();
    if let Some(inner) = raw
        .strip_prefix("\"\"\"")
        .and_then(|s| s.strip_suffix("\"\"\""))
    {
        return Some(inner.to_string());
    }
    if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
        return Some(unquote_string(raw));
    }
    None
}

fn resolve_scala_string(node: Node<'_>, src: &str, consts: &ScalaConsts) -> Option<String> {
    if let Some(lit) = unquote_scala_string_node(node, src) {
        return Some(lit);
    }
    let raw = node_text(node, src).trim();
    if raw.is_empty() {
        return None;
    }
    consts.strings.get(raw).cloned()
}

fn extract_scala_string_array(
    node: Node<'_>,
    src: &str,
    consts: &ScalaConsts,
) -> Option<Vec<String>> {
    if node.kind() == "call_expression"
        && let Some(fn_node) = node.child_by_field_name("function")
    {
        let fn_txt = node_text(fn_node, src).trim();
        let base_fn = fn_txt.split('[').next().unwrap_or(fn_txt).trim();
        if matches!(base_fn, "Array" | "scala.Array" | "Seq" | "List")
            && let Some(args_node) = node.child_by_field_name("arguments")
        {
            let mut items = Vec::new();
            for arg in extract_scala_arg_exprs(args_node) {
                items.push(resolve_scala_string(arg, src, consts)?);
            }
            return Some(items);
        }
    }
    let raw = node_text(node, src).trim();
    consts.string_arrays.get(raw).cloned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        ArtifactConfidence, ArtifactHint, ColumnStorage, CryptoPurpose, DiagnosticKind, Language,
        SchemaSource,
    };

    #[test]
    fn extracts_scala_crypto_renaming_imports_final_vals_arrays_jwt_cookies_and_pqc() {
        let scala = r#"
package com.acme.sc

import java.security.{KeyPairGenerator => Kpg, Signature}
import javax.crypto.{Cipher, KeyAgreement}
import javax.net.ssl.{SSLContext, SSLParameters}
import java.net.http.HttpClient
import io.jsonwebtoken.{Jwts, SignatureAlgorithm}
import com.auth0.jwt.algorithms.Algorithm
import com.nimbusds.jose.{JWSAlgorithm, JWSHeader}
import org.springframework.http.ResponseCookie
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder
import jakarta.servlet.http.Cookie

object ScalaCryptoService {
  final val SignAlg = "SHA256withRSA"
  final val LegacyCipher = "RC4"

  def cryptoOps(params: SSLParameters, unknownAlg: String): Unit = {
    Kpg.getInstance("RSA")
    Signature.getInstance(SignAlg)
    KeyAgreement.getInstance("ECDH")
    Cipher.getInstance(LegacyCipher)
    Cipher.getInstance("AES/ECB/PKCS5Padding")
    params.setNamedGroups(Array("secp256r1", "x25519"))
    params.setProtocols(Array("TLSv1.2"))
    System.setProperty("jdk.tls.namedGroups", "secp256r1,x25519")
    SSLContext.getDefault()
    SSLContext.getInstance("TLSv1.2")
    HttpClient.newHttpClient()
    Kpg.getInstance(unknownAlg)
    Kpg.getInstance("ML-KEM-768")
    // Legacy draft reference: Kyber768
  }

  def authOps(key: AnyRef, jwkSource: AnyRef, signedJwt: String): Unit = {
    Jwts.builder().signWith(key, SignatureAlgorithm.RS256).compact()
    Jwts.builder().signWith(key, Jwts.SIG.ES256).compact()
    Jwts.builder().signWith(key, SignatureAlgorithm.HS256).compact()
    Algorithm.RSA256(null, null)
    new JWSHeader(JWSAlgorithm.PS384)
    new NimbusJwtEncoder(jwkSource)

    new Cookie("access_token", signedJwt)
    ResponseCookie.from("id_token", signedJwt).build()
    ResponseCookie.from("locale", "en").build()
  }
}
"#;
        let mut store = FactStore::default();
        extract(
            "src/main/scala/ScalaCryptoService.scala",
            scala.as_bytes(),
            &mut store,
        );
        assert!(store.diagnostics.is_empty(), "{:?}", store.diagnostics);

        let has = |purpose: CryptoPurpose, alg: &str, sym: &str| {
            store.cryptos.iter().any(|c| {
                c.language == Language::Scala
                    && c.purpose == purpose
                    && c.algorithm == alg
                    && c.enclosing_symbol.as_deref() == Some(sym)
            })
        };

        assert!(has(
            CryptoPurpose::SignatureLongLived,
            "RSA",
            "com.acme.sc.ScalaCryptoService#cryptoOps"
        ));
        assert!(has(
            CryptoPurpose::SignatureLongLived,
            "SHA256withRSA",
            "com.acme.sc.ScalaCryptoService#cryptoOps"
        ));
        assert!(has(
            CryptoPurpose::KeyExchange,
            "ECDH",
            "com.acme.sc.ScalaCryptoService#cryptoOps"
        ));
        assert!(has(
            CryptoPurpose::DataEncryption,
            "RC4",
            "com.acme.sc.ScalaCryptoService#cryptoOps"
        ));
        assert!(has(
            CryptoPurpose::DataEncryption,
            "AES-ECB",
            "com.acme.sc.ScalaCryptoService#cryptoOps"
        ));
        assert!(has(
            CryptoPurpose::KeyExchange,
            "secp256r1,x25519",
            "com.acme.sc.ScalaCryptoService#cryptoOps"
        ));
        assert!(has(
            CryptoPurpose::ProtocolConfig,
            "TLSv1.2",
            "com.acme.sc.ScalaCryptoService#cryptoOps"
        ));
        assert!(has(
            CryptoPurpose::KeyExchange,
            "ML-KEM-768",
            "com.acme.sc.ScalaCryptoService#cryptoOps"
        ));
        assert!(
            store
                .cryptos
                .iter()
                .any(|c| c.is_obsolete_draft && c.algorithm == "Kyber768")
        );

        let jwts: Vec<(&str, &str)> = store
            .cryptos
            .iter()
            .filter(|c| c.purpose == CryptoPurpose::SignatureEphemeralToken)
            .map(|c| (c.library.as_str(), c.algorithm.as_str()))
            .collect();
        assert!(
            jwts.contains(&("io.jsonwebtoken:jjwt-api", "RS256")),
            "{jwts:?}"
        );
        assert!(
            jwts.contains(&("io.jsonwebtoken:jjwt-api", "ES256")),
            "{jwts:?}"
        );
        assert!(jwts.contains(&("com.auth0:java-jwt", "RS256")), "{jwts:?}");
        assert!(
            jwts.contains(&("com.nimbusds:nimbus-jose-jwt", "PS384")),
            "{jwts:?}"
        );
        assert!(
            store
                .cryptos
                .iter()
                .any(|c| c.api_symbol == "NimbusJwtEncoder")
        );
        assert!(!jwts.iter().any(|(_, a)| a.starts_with("HS")));

        let cookies: Vec<Option<&str>> = store
            .cookies
            .iter()
            .map(|c| c.cookie_name.as_deref())
            .collect();
        assert_eq!(cookies, vec![Some("access_token"), Some("id_token")]);
    }

    #[test]
    fn extracts_scala_jpa_columns_and_handles_plain_and_malformed_files() {
        let entity = r#"
package com.acme.model

import jakarta.persistence._

@Entity
@Table(name = "auth_sessions")
class SessionEntity {
  @Column(length = 255)
  var publicKey: String = _

  @Column
  var accessToken: String = _

  @Column(length = 512)
  var signature: Array[Byte] = _

  @Lob
  @Column
  var certificate: String = _
}
"#;
        let mut store = FactStore::default();
        extract("SessionEntity.scala", entity.as_bytes(), &mut store);
        assert!(store.diagnostics.is_empty(), "{:?}", store.diagnostics);

        let pk = store
            .schemas
            .iter()
            .find(|s| s.column_name == "publicKey")
            .expect("expected publicKey");
        assert_eq!(pk.source, SchemaSource::Jpa);
        assert_eq!(pk.artifact_hint, ArtifactHint::PublicKey);
        assert_eq!(pk.confidence, ArtifactConfidence::High);
        assert_eq!(pk.max_length, Some(255));

        let access = store
            .schemas
            .iter()
            .find(|s| s.column_name == "accessToken")
            .expect("expected accessToken default 255");
        assert_eq!(access.max_length, Some(255));

        let sig = store
            .schemas
            .iter()
            .find(|s| s.column_name == "signature")
            .expect("expected binary signature");
        assert_eq!(sig.storage, ColumnStorage::Binary);
        assert_eq!(sig.max_length, Some(512));

        assert!(!store.schemas.iter().any(|s| s.column_name == "certificate"));

        let plain = "package com.acme\nobject Health { def ok(): String = \"ok\" }\n";
        let mut plain_store = FactStore::default();
        extract("Health.scala", plain.as_bytes(), &mut plain_store);
        assert!(plain_store.cryptos.is_empty());
        assert!(plain_store.cookies.is_empty());
        assert!(plain_store.schemas.is_empty());
        assert!(plain_store.diagnostics.is_empty());

        let broken = "object Broken { def f( = { ";
        let mut bad_store = FactStore::default();
        extract("Broken.scala", broken.as_bytes(), &mut bad_store);
        assert!(
            bad_store
                .diagnostics
                .iter()
                .any(|d| d.kind == DiagnosticKind::ParseError)
        );
    }

    #[test]
    fn hardens_scala_aliased_static_import_comments_null_named_groups_and_const_jpa() {
        let sc = r#"
package com.acme.schardened

import java.security.KeyPairGenerator.{
  // aliased static factory
  getInstance => kpgGet
}
import javax.net.ssl.SSLParameters
import jakarta.persistence.{Column, Entity, Table}

@Entity
@Table(name = "")
class HardenedScala {
  final val KeyLen = 4096
  final val Alg = "RSA"

  @Column(length = KeyLen)
  var publicKey: String = _

  @Column(length = ExternalLen)
  var accessToken: String = _

  @Column(name = "csrf_token", length = 64)
  var refreshToken: String = _

  def reset(params: SSLParameters): Unit = {
    params.setNamedGroups(null)
  }

  def run(): Unit = {
    val Alg = "IgnoredLocal"
    kpgGet(Alg)
  }
}
"#;
        let mut store = FactStore::default();
        extract("HardenedScala.scala", sc.as_bytes(), &mut store);
        assert!(store.diagnostics.is_empty(), "{:?}", store.diagnostics);

        assert!(
            !store
                .cryptos
                .iter()
                .any(|c| c.api_symbol == "SSLParameters.setNamedGroups"),
            "setNamedGroups(null) must not emit pin: {:?}",
            store.cryptos
        );

        let rsa = store
            .cryptos
            .iter()
            .find(|c| c.algorithm == "RSA")
            .expect("expected aliased kpgGet(Alg) -> RSA");
        assert_eq!(rsa.api_symbol, "KeyPairGenerator.getInstance");
        assert_eq!(
            rsa.enclosing_symbol.as_deref(),
            Some("com.acme.schardened.HardenedScala#run")
        );

        assert_eq!(store.schemas.len(), 1, "{:?}", store.schemas);
        assert_eq!(store.schemas[0].table_name, "HardenedScala");
        assert_eq!(store.schemas[0].column_name, "publicKey");
        assert_eq!(store.schemas[0].max_length, Some(4096));
    }

    #[test]
    fn scala_flags_hybrid_draft_group_literal_as_obsolete_draft() {
        let positive = r#"
package com.acme.edge

import javax.net.ssl.SSLParameters

object Groups {
  def pin(params: SSLParameters): Unit =
    params.setNamedGroups(Array("X25519Kyber768Draft00", "x25519"))
}
"#;
        let mut store = FactStore::default();
        extract("Groups.scala", positive.as_bytes(), &mut store);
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
package com.acme.edge

import javax.net.ssl.SSLParameters

object Groups {
  final val Kem = "ML-KEM-768"

  def pin(params: SSLParameters): Unit =
    params.setNamedGroups(Array("X25519MLKEM768", "x25519"))
}
"#;
        let mut store = FactStore::default();
        extract("Groups.scala", negative.as_bytes(), &mut store);
        assert!(store.diagnostics.is_empty(), "{:?}", store.diagnostics);
        assert!(
            !store.cryptos.iter().any(|c| c.is_obsolete_draft),
            "{:?}",
            store.cryptos
        );
    }
}
