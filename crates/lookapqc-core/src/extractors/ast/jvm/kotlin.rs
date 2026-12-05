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
struct KotlinConsts {
    strings: HashMap<String, String>,
    string_arrays: HashMap<String, Vec<String>>,
    ints: HashMap<String, usize>,
}

pub fn extract(rel_path: &str, bytes: &[u8], store: &mut FactStore) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        store.diagnostics.push(ScanDiagnostic {
            path: rel_path.to_string(),
            extractor: "ast_kotlin".to_string(),
            kind: DiagnosticKind::UnsupportedEncoding,
            message: "Kotlin file is not valid UTF-8".to_string(),
        });
        return;
    };

    let Some(tree) = parse_tree(
        rel_path,
        text,
        tree_sitter_kotlin_ng::LANGUAGE.into(),
        "ast_kotlin",
        store,
    ) else {
        return;
    };

    let root = tree.root_node();
    let mut imports = JvmImports::default();
    let mut consts = KotlinConsts::default();
    let mut class_stack = Vec::new();
    collect_kotlin_context(root, text, 0, &mut class_stack, &mut imports, &mut consts);

    let mut seen_drafts: HashSet<(u32, &'static str)> = HashSet::new();
    let mut walk_classes = Vec::new();
    let mut table_stack = Vec::new();
    let mut current_method: Option<String> = None;
    walk_kotlin_node(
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

fn collect_kotlin_context(
    node: Node<'_>,
    src: &str,
    depth: usize,
    class_stack: &mut Vec<String>,
    imports: &mut JvmImports,
    consts: &mut KotlinConsts,
) {
    if depth >= MAX_AST_DEPTH {
        return;
    }
    match node.kind() {
        "package_header" => {
            let cleaned = strip_c_style_comments(node_text(node, src));
            let raw = cleaned.trim();
            let pkg: String = raw
                .strip_prefix("package")
                .unwrap_or(raw)
                .trim_end_matches(';')
                .split_whitespace()
                .collect();
            if !pkg.is_empty() {
                imports.package_name = Some(pkg);
            }
        }
        "import" => {
            parse_kotlin_import(node_text(node, src), imports);
        }
        "class_declaration" | "object_declaration" => {
            let name = node
                .child_by_field_name("name")
                .map(|n| node_text(n, src).trim().to_string());
            if let Some(ref cls) = name {
                class_stack.push(cls.clone());
            }
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                collect_kotlin_context(child, src, depth + 1, class_stack, imports, consts);
            }
            if name.is_some() {
                class_stack.pop();
            }
            return;
        }
        "property_declaration" => {
            collect_kotlin_val_const(node, src, class_stack, consts);
        }
        "function_declaration" | "lambda_literal" | "anonymous_initializer" => {
            // Do not hoist function-local `val` declarations into file-wide constant maps.
            return;
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_kotlin_context(child, src, depth + 1, class_stack, imports, consts);
    }
}

fn parse_kotlin_import(raw: &str, imports: &mut JvmImports) {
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

    if let Some((path, alias)) = trimmed.split_once(" as ") {
        let path_clean: String = path.split_whitespace().collect();
        let alias_clean = alias.trim();
        if !path_clean.is_empty() && !alias_clean.is_empty() {
            imports.add_single(&path_clean, Some(alias_clean));
            if let Some((owner, member)) = path_clean.rsplit_once('.') {
                imports.add_static_member(owner, member, Some(alias_clean));
            }
        }
        return;
    }

    let compact: String = trimmed.split_whitespace().collect();
    if let Some(prefix) = compact.strip_suffix(".*") {
        imports.add_wildcard(prefix);
        imports.add_static_wildcard(prefix);
    } else {
        imports.add_single(&compact, None);
        if let Some((owner, member)) = compact.rsplit_once('.') {
            imports.add_static_member(owner, member, None);
        }
    }
}

fn collect_kotlin_val_const(
    node: Node<'_>,
    src: &str,
    class_stack: &[String],
    consts: &mut KotlinConsts,
) {
    // Only capture immutable `val` / `const val` declarations, not mutable `var`.
    let is_val = {
        let mut cursor = node.walk();
        node.children(&mut cursor)
            .any(|c| !c.is_named() && node_text(c, src).trim() == "val")
    };
    if !is_val {
        return;
    }

    let mut var_name: Option<String> = None;
    let mut init_expr: Option<Node<'_>> = None;
    let mut seen_eq = false;

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if !child.is_named() && node_text(child, src).trim() == "=" {
            seen_eq = true;
            continue;
        }
        if child.kind() == "variable_declaration" {
            let mut vc = child.walk();
            for vchild in child.named_children(&mut vc) {
                if vchild.kind() == "identifier" {
                    var_name = Some(node_text(vchild, src).trim().to_string());
                    break;
                }
            }
        } else if seen_eq && child.is_named() && init_expr.is_none() {
            init_expr = Some(child);
        }
    }

    let (Some(name), Some(expr)) = (var_name, init_expr) else {
        return;
    };
    if name.is_empty() {
        return;
    }

    if let Some(lit) = unquote_kotlin_string_node(expr, src) {
        consts.strings.insert(name.clone(), lit.clone());
        if let Some(cls) = class_stack.last() {
            consts.strings.insert(format!("{cls}.{name}"), lit);
        }
    } else if let Some(items) = extract_kotlin_string_array(expr, src, consts) {
        consts.string_arrays.insert(name.clone(), items.clone());
        if let Some(cls) = class_stack.last() {
            consts.string_arrays.insert(format!("{cls}.{name}"), items);
        }
    } else if let Ok(n) = node_text(expr, src)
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
fn walk_kotlin_node(
    node: Node<'_>,
    rel_path: &str,
    src: &str,
    depth: usize,
    imports: &JvmImports,
    consts: &KotlinConsts,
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
        "class_declaration" | "object_declaration" => {
            let name = node
                .child_by_field_name("name")
                .map(|n| node_text(n, src).trim().to_string());
            if let Some(ref cls) = name {
                class_stack.push(cls.clone());
                let table = extract_kotlin_jpa_table_name(node, src, imports, consts)
                    .unwrap_or_else(|| cls.clone());
                table_stack.push(table);
            }
            let prev_method = current_method.take();
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                walk_kotlin_node(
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
        "function_declaration" => {
            let prev_method = current_method.take();
            *current_method = node
                .child_by_field_name("name")
                .map(|n| node_text(n, src).trim().to_string());
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                walk_kotlin_node(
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
        "class_parameter" => {
            if let Some(table_name) = table_stack.last() {
                inspect_kotlin_jpa_class_param(
                    node, rel_path, src, table_name, imports, consts, store,
                );
            }
        }
        "property_declaration" => {
            if let Some(table_name) = table_stack.last() {
                inspect_kotlin_jpa_property(
                    node, rel_path, src, table_name, imports, consts, store,
                );
            }
        }
        _ => {}
    }

    let enclosing = imports.format_enclosing_symbol(class_stack, current_method.as_deref());

    if matches!(
        node.kind(),
        "string_literal"
            | "multiline_string_literal"
            | "identifier"
            | "line_comment"
            | "block_comment"
    ) {
        let txt = node_text(node, src);
        if let Some(draft) = detect_obsolete_draft(txt) {
            let line = (node.start_position().row + 1) as u32;
            if seen_drafts.insert((line, draft)) {
                store.cryptos.push(CryptoFact {
                    language: Language::Kotlin,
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
        inspect_kotlin_call(
            node,
            rel_path,
            src,
            imports,
            consts,
            enclosing.as_deref(),
            store,
        );
    } else if node.kind() == "assignment" {
        inspect_kotlin_assignment(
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
        walk_kotlin_node(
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

fn inspect_kotlin_call(
    call_node: Node<'_>,
    rel_path: &str,
    src: &str,
    imports: &JvmImports,
    consts: &KotlinConsts,
    enclosing: Option<&str>,
    store: &mut FactStore,
) {
    let mut callee_opt: Option<Node<'_>> = None;
    let mut value_args_opt: Option<Node<'_>> = None;
    let mut cursor = call_node.walk();
    for child in call_node.named_children(&mut cursor) {
        if child.kind() == "value_arguments" {
            value_args_opt = Some(child);
        } else if callee_opt.is_none()
            && child.kind() != "type_arguments"
            && child.kind() != "annotated_lambda"
        {
            callee_opt = Some(child);
        }
    }
    let Some(callee) = callee_opt else {
        return;
    };
    let args = value_args_opt
        .map(extract_kotlin_arg_exprs)
        .unwrap_or_default();

    let callee_text = node_text(callee, src).trim();
    let (obj_text, method) = split_kotlin_callee(callee, src);

    // 0. Constructor calls (Kotlin has no `new` keyword).
    let type_name = callee_text.split('<').next().unwrap_or(callee_text).trim();
    if imports.matches_class(
        type_name,
        &["javax.servlet.http", "jakarta.servlet.http"],
        "Cookie",
    ) && args.len() >= 2
    {
        let cookie_name = resolve_kotlin_string(args[0], src, consts);
        let val_expr = node_text(args[1], src);
        if let Some(is_explicit) = classify_cookie_token_signal(cookie_name.as_deref(), val_expr) {
            store.cookies.push(CookieFact {
                language: Language::Kotlin,
                api_symbol: "Cookie".to_string(),
                cookie_name,
                is_explicit_jwt_cookie: is_explicit,
                span: span_for_node(rel_path, call_node),
            });
        }
        return;
    }

    let is_nimbus_header = imports.matches_class(type_name, &["com.nimbusds.jose"], "JWSHeader")
        || imports.matches_class(type_name, &["com.nimbusds.jose.JWSHeader"], "Builder");
    if is_nimbus_header
        && let Some(arg0) = args.first()
        && let Some(alg) = classify_jwt_alg(JwtLibraryKind::Nimbus, node_text(*arg0, src))
    {
        store.cryptos.push(CryptoFact {
            language: Language::Kotlin,
            library: JwtLibraryKind::Nimbus.canonical_library().to_string(),
            api_symbol: type_name.to_string(),
            algorithm: alg,
            purpose: CryptoPurpose::SignatureEphemeralToken,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            enclosing_symbol: enclosing.map(str::to_string),
            span: span_for_node(rel_path, call_node),
        });
        return;
    }

    if imports.matches_class(
        type_name,
        &["org.springframework.security.oauth2.jwt"],
        "NimbusJwtEncoder",
    ) {
        store.cryptos.push(CryptoFact {
            language: Language::Kotlin,
            library: JwtLibraryKind::SpringSecurity
                .canonical_library()
                .to_string(),
            api_symbol: "NimbusJwtEncoder".to_string(),
            algorithm: "RS256".to_string(),
            purpose: CryptoPurpose::SignatureEphemeralToken,
            is_explicit_pin: false,
            is_obsolete_draft: false,
            enclosing_symbol: enclosing.map(str::to_string),
            span: span_for_node(rel_path, call_node),
        });
        return;
    }

    // 1. JCA / JSSE `getInstance(...)` (including static/aliased imports)
    if let Some((jca_class, default_lib)) = resolve_jca_receiver(obj_text, method, imports) {
        if let Some(first_arg) = args.first()
            && let Some(alg) = resolve_kotlin_string(*first_arg, src, consts)
            && let Some(classif) = classify_jca(jca_class, &alg)
        {
            let library = if jca_class == "SSLContext"
                && args
                    .get(1)
                    .and_then(|p| resolve_kotlin_string(*p, src, consts))
                    .is_some_and(|p| p.eq_ignore_ascii_case("BCJSSE"))
            {
                "org.bouncycastle.jsse"
            } else {
                default_lib
            };
            store.cryptos.push(CryptoFact {
                language: Language::Kotlin,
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
            language: Language::Kotlin,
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
            language: Language::Kotlin,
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
        let alg = extract_kotlin_string_array(*arg0, src, consts)
            .filter(|items| !items.is_empty())
            .map(|items| items.join(","))
            .unwrap_or_else(|| raw_arg.to_string());
        if !alg.is_empty() {
            store.cryptos.push(CryptoFact {
                language: Language::Kotlin,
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
        && let Some(protos) = extract_kotlin_string_array(*arg0, src, consts)
        && let Some(alg) = classify_protocol_pin(&protos)
    {
        store.cryptos.push(CryptoFact {
            language: Language::Kotlin,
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
        && let Some(prop_key) = resolve_kotlin_string(args[0], src, consts)
        && let Some(prop_val) = resolve_kotlin_string(args[1], src, consts)
    {
        if prop_key == "jdk.tls.namedGroups" && !prop_val.trim().is_empty() {
            store.cryptos.push(CryptoFact {
                language: Language::Kotlin,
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
                    language: Language::Kotlin,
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
                    language: Language::Kotlin,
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
            language: Language::Kotlin,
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
        && let Some(raw_alg) = resolve_kotlin_string(*arg0, src, consts)
        && let Some(alg) = classify_jwt_alg(JwtLibraryKind::Nimbus, &raw_alg)
    {
        store.cryptos.push(CryptoFact {
            language: Language::Kotlin,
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
            language: Language::Kotlin,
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
        let cookie_name = resolve_kotlin_string(args[0], src, consts);
        let val_expr = node_text(args[1], src);
        if let Some(is_explicit) = classify_cookie_token_signal(cookie_name.as_deref(), val_expr) {
            store.cookies.push(CookieFact {
                language: Language::Kotlin,
                api_symbol: "ResponseCookie.from".to_string(),
                cookie_name,
                is_explicit_jwt_cookie: is_explicit,
                span: span_for_node(rel_path, call_node),
            });
        }
    }
}

/// Handles Kotlin Java-bean property assignments (`params.namedGroups = arrayOf(...)`,
/// `params.protocols = arrayOf("TLSv1.2")`).
fn inspect_kotlin_assignment(
    assign_node: Node<'_>,
    rel_path: &str,
    src: &str,
    imports: &JvmImports,
    consts: &KotlinConsts,
    enclosing: Option<&str>,
    store: &mut FactStore,
) {
    if !imports.has_package_prefix("javax.net.ssl") {
        return;
    }
    let mut cursor = assign_node.walk();
    let children: Vec<Node<'_>> = assign_node.named_children(&mut cursor).collect();
    if children.len() < 2 {
        return;
    }
    let lhs = node_text(children[0], src).trim();
    let rhs = children[1];

    if lhs.ends_with(".namedGroups") {
        let raw_rhs = node_text(rhs, src).trim();
        if rhs.kind() == "null_literal" || raw_rhs == "null" {
            return;
        }
        let alg = extract_kotlin_string_array(rhs, src, consts)
            .filter(|items| !items.is_empty())
            .map(|items| items.join(","))
            .unwrap_or_else(|| raw_rhs.to_string());
        if !alg.is_empty() {
            store.cryptos.push(CryptoFact {
                language: Language::Kotlin,
                library: "javax.net.ssl".to_string(),
                api_symbol: "SSLParameters.setNamedGroups".to_string(),
                algorithm: alg,
                purpose: CryptoPurpose::KeyExchange,
                is_explicit_pin: true,
                is_obsolete_draft: false,
                enclosing_symbol: enclosing.map(str::to_string),
                span: span_for_node(rel_path, assign_node),
            });
        }
    } else if (lhs.ends_with(".protocols") || lhs.ends_with(".enabledProtocols"))
        && let Some(protos) = extract_kotlin_string_array(rhs, src, consts)
        && let Some(alg) = classify_protocol_pin(&protos)
    {
        store.cryptos.push(CryptoFact {
            language: Language::Kotlin,
            library: "javax.net.ssl".to_string(),
            api_symbol: "SSLParameters.setProtocols".to_string(),
            algorithm: alg,
            purpose: CryptoPurpose::ProtocolConfig,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            enclosing_symbol: enclosing.map(str::to_string),
            span: span_for_node(rel_path, assign_node),
        });
    }
}

fn extract_kotlin_jpa_table_name(
    class_node: Node<'_>,
    src: &str,
    imports: &JvmImports,
    consts: &KotlinConsts,
) -> Option<String> {
    let mut table_name: Option<String> = None;
    let mut entity_name: Option<String> = None;

    for ann in collect_kotlin_annotations(class_node) {
        let Some((ann_name, args_opt)) = parse_kotlin_annotation_head(ann, src) else {
            continue;
        };
        if imports.matches_class(&ann_name, JPA_PACKAGES, "Table") {
            if let Some(args) = args_opt
                && let Some(n) = extract_kotlin_named_string_arg(args, "name", src, consts)
                    .filter(|s| !s.trim().is_empty())
            {
                table_name = Some(n);
            }
        } else if imports.matches_class(&ann_name, JPA_PACKAGES, "Entity")
            && let Some(args) = args_opt
            && let Some(n) = extract_kotlin_named_string_arg(args, "name", src, consts)
                .filter(|s| !s.trim().is_empty())
        {
            entity_name = Some(n);
        }
    }
    table_name.or(entity_name)
}

fn inspect_kotlin_jpa_class_param(
    param_node: Node<'_>,
    rel_path: &str,
    src: &str,
    table_name: &str,
    imports: &JvmImports,
    consts: &KotlinConsts,
    store: &mut FactStore,
) {
    let mut field_name: Option<&str> = None;
    let mut storage: Option<ColumnStorage> = None;
    let mut cursor = param_node.walk();
    for child in param_node.named_children(&mut cursor) {
        match child.kind() {
            "identifier" if field_name.is_none() => {
                field_name = Some(node_text(child, src).trim());
            }
            "user_type" | "nullable_type" => {
                storage = kotlin_type_storage(node_text(child, src));
            }
            _ => {}
        }
    }
    let (Some(name), Some(st)) = (field_name, storage) else {
        return;
    };
    inspect_kotlin_jpa_annotations_and_emit(
        param_node, rel_path, src, table_name, name, st, imports, consts, store,
    );
}

fn inspect_kotlin_jpa_property(
    prop_node: Node<'_>,
    rel_path: &str,
    src: &str,
    table_name: &str,
    imports: &JvmImports,
    consts: &KotlinConsts,
    store: &mut FactStore,
) {
    let mut field_name: Option<&str> = None;
    let mut storage: Option<ColumnStorage> = None;
    let mut cursor = prop_node.walk();
    for child in prop_node.named_children(&mut cursor) {
        if child.kind() == "variable_declaration" {
            let mut vc = child.walk();
            for vchild in child.named_children(&mut vc) {
                match vchild.kind() {
                    "identifier" if field_name.is_none() => {
                        field_name = Some(node_text(vchild, src).trim());
                    }
                    "user_type" | "nullable_type" => {
                        storage = kotlin_type_storage(node_text(vchild, src));
                    }
                    _ => {}
                }
            }
        }
    }
    let (Some(name), Some(st)) = (field_name, storage) else {
        return;
    };
    inspect_kotlin_jpa_annotations_and_emit(
        prop_node, rel_path, src, table_name, name, st, imports, consts, store,
    );
}

#[allow(clippy::too_many_arguments)]
fn inspect_kotlin_jpa_annotations_and_emit(
    target_node: Node<'_>,
    rel_path: &str,
    src: &str,
    table_name: &str,
    field_name: &str,
    storage: ColumnStorage,
    imports: &JvmImports,
    consts: &KotlinConsts,
    store: &mut FactStore,
) {
    let mut has_column = false;
    let mut has_lob = false;
    let mut col_ann = JpaColumnAnnotation::default();

    for ann in collect_kotlin_annotations(target_node) {
        let Some((ann_name, args_opt)) = parse_kotlin_annotation_head(ann, src) else {
            continue;
        };
        if imports.matches_class(&ann_name, JPA_PACKAGES, "Lob") {
            has_lob = true;
        } else if imports.matches_class(&ann_name, JPA_PACKAGES, "Column") {
            has_column = true;
            if let Some(args) = args_opt {
                col_ann.name = extract_kotlin_named_string_arg(args, "name", src, consts);
                col_ann.length_specified = find_kotlin_named_arg(args, "length", src).is_some();
                col_ann.length = extract_kotlin_named_usize_arg(args, "length", src, consts);
                col_ann.column_definition =
                    extract_kotlin_named_string_arg(args, "columnDefinition", src, consts);
            }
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

fn kotlin_type_storage(raw_type: &str) -> Option<ColumnStorage> {
    let clean = raw_type.trim().trim_end_matches('?').trim();
    match clean {
        "String" | "kotlin.String" | "java.lang.String" => Some(ColumnStorage::Text),
        "ByteArray" | "kotlin.ByteArray" | "Array<Byte>" => Some(ColumnStorage::Binary),
        _ => None,
    }
}

fn collect_kotlin_annotations<'a>(node: Node<'a>) -> Vec<Node<'a>> {
    let mut anns = Vec::new();
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "modifiers" {
            let mut mc = child.walk();
            for mchild in child.named_children(&mut mc) {
                if mchild.kind() == "annotation" {
                    anns.push(mchild);
                }
            }
        } else if child.kind() == "annotation" {
            anns.push(child);
        }
    }
    anns
}

fn parse_kotlin_annotation_head<'a>(
    ann: Node<'a>,
    src: &str,
) -> Option<(String, Option<Node<'a>>)> {
    let raw = node_text(ann, src).trim();
    let without_at = raw.strip_prefix('@')?.trim();
    // Strip Kotlin use-site target (`@field:Column`, `@get:Column`, `@property:Lob`, etc.).
    let without_target = match without_at.split_once(':') {
        Some((target, rest))
            if matches!(
                target.trim(),
                "field"
                    | "property"
                    | "get"
                    | "set"
                    | "param"
                    | "setparam"
                    | "receiver"
                    | "delegate"
            ) =>
        {
            rest.trim()
        }
        _ => without_at,
    };
    let name = without_target.split(['(', '<']).next()?.trim().to_string();
    if name.is_empty() {
        return None;
    }
    let args = find_descendant_by_kind(ann, "value_arguments", 0);
    Some((name, args))
}

fn find_descendant_by_kind<'a>(node: Node<'a>, kind: &str, depth: usize) -> Option<Node<'a>> {
    if depth >= MAX_AST_DEPTH {
        return None;
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == kind {
            return Some(child);
        }
        if let Some(found) = find_descendant_by_kind(child, kind, depth + 1) {
            return Some(found);
        }
    }
    None
}

fn find_kotlin_named_arg<'a>(args_node: Node<'a>, key: &str, src: &str) -> Option<Node<'a>> {
    let mut cursor = args_node.walk();
    for arg in args_node.named_children(&mut cursor) {
        if arg.kind() != "value_argument" {
            continue;
        }
        let mut ac = arg.walk();
        let parts: Vec<Node<'_>> = arg.named_children(&mut ac).collect();
        if parts.len() >= 2
            && parts[0].kind() == "identifier"
            && node_text(parts[0], src).trim() == key
        {
            return Some(parts[1]);
        }
    }
    None
}

fn extract_kotlin_named_string_arg(
    args_node: Node<'_>,
    key: &str,
    src: &str,
    consts: &KotlinConsts,
) -> Option<String> {
    let val = find_kotlin_named_arg(args_node, key, src)?;
    resolve_kotlin_string(val, src, consts)
}

fn extract_kotlin_named_usize_arg(
    args_node: Node<'_>,
    key: &str,
    src: &str,
    consts: &KotlinConsts,
) -> Option<usize> {
    let val = find_kotlin_named_arg(args_node, key, src)?;
    let raw = node_text(val, src).trim();
    if let Ok(n) = raw.replace('_', "").parse::<usize>() {
        return Some(n);
    }
    consts.ints.get(raw).copied()
}

fn split_kotlin_callee<'a>(callee: Node<'_>, src: &'a str) -> (Option<&'a str>, &'a str) {
    if callee.kind() == "navigation_expression" {
        let mut cursor = callee.walk();
        let children: Vec<Node<'_>> = callee.named_children(&mut cursor).collect();
        if children.len() >= 2 {
            let lhs = node_text(children[0], src).trim();
            let rhs = node_text(children[children.len() - 1], src).trim();
            return (Some(lhs), rhs);
        }
    }
    let raw = node_text(callee, src).trim();
    if let Some((o, m)) = raw.rsplit_once('.') {
        (Some(o.trim()), m.trim())
    } else {
        (None, raw)
    }
}

fn extract_kotlin_arg_exprs<'a>(args_node: Node<'a>) -> Vec<Node<'a>> {
    let mut out = Vec::new();
    let mut cursor = args_node.walk();
    for child in args_node.named_children(&mut cursor) {
        if child.kind() == "value_argument" {
            let mut ac = child.walk();
            let parts: Vec<Node<'_>> = child.named_children(&mut ac).collect();
            if let Some(expr) = parts.last() {
                out.push(*expr);
            }
        }
    }
    out
}

fn unquote_kotlin_string_node(node: Node<'_>, src: &str) -> Option<String> {
    if !matches!(node.kind(), "string_literal" | "multiline_string_literal") {
        return None;
    }
    // Reject interpolated strings (`"prefix $var"`).
    if find_descendant_by_kind(node, "interpolation", 0).is_some() {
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

fn resolve_kotlin_string(node: Node<'_>, src: &str, consts: &KotlinConsts) -> Option<String> {
    if let Some(lit) = unquote_kotlin_string_node(node, src) {
        return Some(lit);
    }
    let raw = node_text(node, src).trim();
    if raw.is_empty() {
        return None;
    }
    consts.strings.get(raw).cloned()
}

fn extract_kotlin_string_array(
    node: Node<'_>,
    src: &str,
    consts: &KotlinConsts,
) -> Option<Vec<String>> {
    if node.kind() == "call_expression" {
        let mut callee_opt = None;
        let mut args_opt = None;
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if child.kind() == "value_arguments" {
                args_opt = Some(child);
            } else if callee_opt.is_none() {
                callee_opt = Some(child);
            }
        }
        let callee_txt = callee_opt.map(|n| node_text(n, src).trim()).unwrap_or("");
        let base_callee = callee_txt.split('<').next().unwrap_or(callee_txt).trim();
        if matches!(base_callee, "arrayOf" | "kotlin.arrayOf" | "listOf")
            && let Some(args_node) = args_opt
        {
            let mut items = Vec::new();
            for arg in extract_kotlin_arg_exprs(args_node) {
                items.push(resolve_kotlin_string(arg, src, consts)?);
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
    fn extracts_kotlin_crypto_aliases_consts_jwt_cookies_and_pqc() {
        let kt = r#"
package com.acme.kt

import java.security.KeyPairGenerator as Kpg
import java.security.Signature
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import java.net.http.HttpClient
import io.jsonwebtoken.Jwts
import io.jsonwebtoken.SignatureAlgorithm
import com.auth0.jwt.algorithms.Algorithm
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import org.springframework.http.ResponseCookie
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder
import jakarta.servlet.http.Cookie

const val SIGN_ALG = "SHA256withECDSA"
val LEGACY_CIPHER = "DESede/CBC/PKCS5Padding"

class KotlinCryptoService {
    fun cryptoOps(params: SSLParameters, unknownAlg: String) {
        Kpg.getInstance("RSA")
        Signature.getInstance(SIGN_ALG)
        KeyAgreement.getInstance("X25519")
        Cipher.getInstance(LEGACY_CIPHER)
        Cipher.getInstance("AES/ECB/PKCS5Padding")
        params.setNamedGroups(arrayOf("secp256r1", "x25519"))
        params.setProtocols(arrayOf("TLSv1.2"))
        System.setProperty("jdk.tls.namedGroups", "secp256r1")
        SSLContext.getDefault()
        SSLContext.getInstance("TLSv1.2")
        HttpClient.newHttpClient()
        Kpg.getInstance(unknownAlg)
        Kpg.getInstance("ML-DSA-65")
        // Draft marker: Dilithium3
    }

    fun authOps(key: Any, jwkSource: Any, signedJwt: String) {
        Jwts.builder().signWith(key, SignatureAlgorithm.RS256).compact()
        Jwts.builder().signWith(key, Jwts.SIG.ES384).compact()
        Jwts.builder().signWith(key, SignatureAlgorithm.HS256).compact()
        Algorithm.RSA256(null, null)
        JWSHeader(JWSAlgorithm.PS256)
        NimbusJwtEncoder(jwkSource)

        Cookie("access_token", signedJwt)
        ResponseCookie.from("id_token", signedJwt).httpOnly(true).build()
        ResponseCookie.from("theme", "dark").build()
    }
}
"#;
        let mut store = FactStore::default();
        extract(
            "src/main/kotlin/KotlinCryptoService.kt",
            kt.as_bytes(),
            &mut store,
        );
        assert!(store.diagnostics.is_empty(), "{:?}", store.diagnostics);

        let has = |purpose: CryptoPurpose, alg: &str, sym: &str| {
            store.cryptos.iter().any(|c| {
                c.language == Language::Kotlin
                    && c.purpose == purpose
                    && c.algorithm == alg
                    && c.enclosing_symbol.as_deref() == Some(sym)
            })
        };

        assert!(has(
            CryptoPurpose::SignatureLongLived,
            "RSA",
            "com.acme.kt.KotlinCryptoService#cryptoOps"
        ));
        assert!(has(
            CryptoPurpose::SignatureLongLived,
            "SHA256withECDSA",
            "com.acme.kt.KotlinCryptoService#cryptoOps"
        ));
        assert!(has(
            CryptoPurpose::KeyExchange,
            "X25519",
            "com.acme.kt.KotlinCryptoService#cryptoOps"
        ));
        assert!(has(
            CryptoPurpose::DataEncryption,
            "DESede-CBC",
            "com.acme.kt.KotlinCryptoService#cryptoOps"
        ));
        assert!(has(
            CryptoPurpose::DataEncryption,
            "AES-ECB",
            "com.acme.kt.KotlinCryptoService#cryptoOps"
        ));
        assert!(has(
            CryptoPurpose::KeyExchange,
            "secp256r1,x25519",
            "com.acme.kt.KotlinCryptoService#cryptoOps"
        ));
        assert!(has(
            CryptoPurpose::ProtocolConfig,
            "TLSv1.2",
            "com.acme.kt.KotlinCryptoService#cryptoOps"
        ));
        assert!(has(
            CryptoPurpose::SignatureLongLived,
            "ML-DSA-65",
            "com.acme.kt.KotlinCryptoService#cryptoOps"
        ));
        assert!(
            store
                .cryptos
                .iter()
                .any(|c| c.is_obsolete_draft && c.algorithm == "Dilithium3")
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
            jwts.contains(&("io.jsonwebtoken:jjwt-api", "ES384")),
            "{jwts:?}"
        );
        assert!(jwts.contains(&("com.auth0:java-jwt", "RS256")), "{jwts:?}");
        assert!(
            jwts.contains(&("com.nimbusds:nimbus-jose-jwt", "PS256")),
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
    fn extracts_kotlin_jpa_annotations_on_constructor_and_body_properties() {
        let kt = r#"
package com.acme.model

import jakarta.persistence.Column
import jakarta.persistence.Entity
import jakarta.persistence.Lob
import jakarta.persistence.Table

@Entity
@Table(name = "auth_sessions")
data class SessionEntity(
    @Column(length = 255)
    val publicKey: String,
    @field:Column
    val accessToken: String?,
    @field:Column(length = 512)
    val signature: ByteArray,
    @Lob
    @Column
    val certificate: String,
    @Column(length = 255)
    val token: String
) {
    @Column(length = 128)
    var refreshToken: String = ""
}
"#;
        let mut store = FactStore::default();
        extract("SessionEntity.kt", kt.as_bytes(), &mut store);
        assert!(store.diagnostics.is_empty(), "{:?}", store.diagnostics);

        let pk = store
            .schemas
            .iter()
            .find(|s| s.column_name == "publicKey")
            .expect("expected publicKey");
        assert_eq!(pk.source, SchemaSource::Jpa);
        assert_eq!(pk.table_name, "auth_sessions");
        assert_eq!(pk.artifact_hint, ArtifactHint::PublicKey);
        assert_eq!(pk.confidence, ArtifactConfidence::High);
        assert_eq!(pk.storage, ColumnStorage::Text);
        assert_eq!(pk.max_length, Some(255));

        let access = store
            .schemas
            .iter()
            .find(|s| s.column_name == "accessToken")
            .expect("expected accessToken with default 255");
        assert_eq!(access.max_length, Some(255));

        let sig = store
            .schemas
            .iter()
            .find(|s| s.column_name == "signature")
            .expect("expected binary signature");
        assert_eq!(sig.storage, ColumnStorage::Binary);
        assert_eq!(sig.max_length, Some(512));

        let tok = store
            .schemas
            .iter()
            .find(|s| s.column_name == "token")
            .expect("expected corroborated token");
        assert_eq!(tok.confidence, ArtifactConfidence::High);

        let refresh = store
            .schemas
            .iter()
            .find(|s| s.column_name == "refreshToken")
            .expect("expected body property refreshToken");
        assert_eq!(refresh.max_length, Some(128));

        assert!(!store.schemas.iter().any(|s| s.column_name == "certificate"));
    }

    #[test]
    fn plain_kotlin_controller_emits_zero_facts_and_syntax_error_emits_diagnostic() {
        let plain = r#"
package com.acme.web

class HealthController {
    fun health(): String = "ok"
}
"#;
        let mut store = FactStore::default();
        extract("HealthController.kt", plain.as_bytes(), &mut store);
        assert!(store.cryptos.is_empty());
        assert!(store.cookies.is_empty());
        assert!(store.schemas.is_empty());
        assert!(store.diagnostics.is_empty());

        let broken = "class Broken { fun f( { ";
        let mut bad_store = FactStore::default();
        extract("Broken.kt", broken.as_bytes(), &mut bad_store);
        assert!(
            bad_store
                .diagnostics
                .iter()
                .any(|d| d.kind == DiagnosticKind::ParseError)
        );
    }

    #[test]
    fn hardens_kotlin_aliased_static_null_named_groups_const_jpa_and_local_scoping() {
        let kt = r#"
package /* header */ com.acme.kthardened

import java.security.KeyPairGenerator.getInstance as kpgGet
import javax.net.ssl.SSLParameters
import jakarta.persistence.Column
import jakarta.persistence.Entity
import jakarta.persistence.Table

const val KEY_LEN = 4096
const val SIGN_ALG = "RSA"

@Entity
@Table(name = "")
data class HardenedKt(
    @Column(length = KEY_LEN)
    val publicKey: String,
    @Column(length = EXTERNAL_LEN)
    val accessToken: String,
    @Column(name = "csrf_token", length = 64)
    val refreshToken: String
) {
    fun reset(params: SSLParameters) {
        params.setNamedGroups(null)
        params.namedGroups = null
    }

    fun callAliased() {
        val SIGN_ALG = "IgnoredLocal"
        kpgGet(SIGN_ALG)
    }
}
"#;
        let mut store = FactStore::default();
        extract("HardenedKt.kt", kt.as_bytes(), &mut store);
        assert!(store.diagnostics.is_empty(), "{:?}", store.diagnostics);

        assert!(
            !store
                .cryptos
                .iter()
                .any(|c| c.api_symbol == "SSLParameters.setNamedGroups"),
            "null namedGroups must not emit pin: {:?}",
            store.cryptos
        );

        let rsa = store
            .cryptos
            .iter()
            .find(|c| c.algorithm == "RSA")
            .expect("expected aliased static kpgGet(SIGN_ALG) -> RSA");
        assert_eq!(rsa.api_symbol, "KeyPairGenerator.getInstance");
        assert_eq!(
            rsa.enclosing_symbol.as_deref(),
            Some("com.acme.kthardened.HardenedKt#callAliased")
        );

        assert_eq!(store.schemas.len(), 1, "{:?}", store.schemas);
        assert_eq!(store.schemas[0].table_name, "HardenedKt");
        assert_eq!(store.schemas[0].column_name, "publicKey");
        assert_eq!(store.schemas[0].max_length, Some(4096));
    }

    #[test]
    fn kotlin_flags_hybrid_draft_group_literal_as_obsolete_draft() {
        let positive = r#"
package com.acme.edge

import javax.net.ssl.SSLParameters

fun upstreamParameters(params: SSLParameters): SSLParameters {
    params.setNamedGroups(arrayOf("X25519Kyber768Draft00", "x25519"))
    return params
}
"#;
        let mut store = FactStore::default();
        extract("TlsClient.kt", positive.as_bytes(), &mut store);
        assert!(store.diagnostics.is_empty(), "{:?}", store.diagnostics);
        let drafts: Vec<_> = store
            .cryptos
            .iter()
            .filter(|c| c.is_obsolete_draft)
            .collect();
        assert_eq!(drafts.len(), 1, "{drafts:?}");
        assert_eq!(drafts[0].algorithm, "Kyber768");
        assert_eq!(drafts[0].span.start_line, 7);

        let negative = r#"
package com.acme.edge

import javax.net.ssl.SSLParameters

const val KEM = "ML-KEM-768"

fun upstreamParameters(params: SSLParameters): SSLParameters {
    params.setNamedGroups(arrayOf("X25519MLKEM768", "x25519"))
    return params
}
"#;
        let mut store = FactStore::default();
        extract("TlsClient.kt", negative.as_bytes(), &mut store);
        assert!(store.diagnostics.is_empty(), "{:?}", store.diagnostics);
        assert!(
            !store.cryptos.iter().any(|c| c.is_obsolete_draft),
            "{:?}",
            store.cryptos
        );
    }
}
