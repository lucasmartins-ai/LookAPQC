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
struct JavaConsts {
    strings: HashMap<String, String>,
    string_arrays: HashMap<String, Vec<String>>,
    ints: HashMap<String, usize>,
}

pub fn extract(rel_path: &str, bytes: &[u8], store: &mut FactStore) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        store.diagnostics.push(ScanDiagnostic {
            path: rel_path.to_string(),
            extractor: "ast_java".to_string(),
            kind: DiagnosticKind::UnsupportedEncoding,
            message: "Java file is not valid UTF-8".to_string(),
        });
        return;
    };

    let Some(tree) = parse_tree(
        rel_path,
        text,
        tree_sitter_java::LANGUAGE.into(),
        "ast_java",
        store,
    ) else {
        return;
    };

    let root = tree.root_node();
    let mut imports = JvmImports::default();
    let mut consts = JavaConsts::default();
    let mut class_stack = Vec::new();
    collect_java_context(root, text, 0, &mut class_stack, &mut imports, &mut consts);

    let mut seen_drafts: HashSet<(u32, &'static str)> = HashSet::new();
    let mut walk_classes = Vec::new();
    let mut table_stack = Vec::new();
    let mut current_method: Option<String> = None;
    walk_java_node(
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

fn collect_java_context(
    node: Node<'_>,
    src: &str,
    depth: usize,
    class_stack: &mut Vec<String>,
    imports: &mut JvmImports,
    consts: &mut JavaConsts,
) {
    if depth >= MAX_AST_DEPTH {
        return;
    }
    match node.kind() {
        "package_declaration" => {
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
        "import_declaration" => {
            parse_java_import(node_text(node, src), imports);
        }
        "class_declaration"
        | "interface_declaration"
        | "enum_declaration"
        | "record_declaration" => {
            let name = node
                .child_by_field_name("name")
                .map(|n| node_text(n, src).trim().to_string());
            if let Some(ref cls) = name {
                class_stack.push(cls.clone());
            }
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                collect_java_context(child, src, depth + 1, class_stack, imports, consts);
            }
            if name.is_some() {
                class_stack.pop();
            }
            return;
        }
        "field_declaration" => {
            collect_java_field_consts(node, src, class_stack, consts);
        }
        "method_declaration" | "constructor_declaration" => {
            // Do not hoist method-local variables into file-wide constant maps.
            return;
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_java_context(child, src, depth + 1, class_stack, imports, consts);
    }
}

fn parse_java_import(raw: &str, imports: &mut JvmImports) {
    let cleaned = strip_c_style_comments(raw);
    let trimmed = cleaned
        .trim()
        .strip_prefix("import")
        .unwrap_or(cleaned.trim())
        .trim_end_matches(';')
        .trim();
    let (is_static, path_raw) = if let Some(rest) = trimmed.strip_prefix("static") {
        (true, rest.trim())
    } else {
        (false, trimmed)
    };
    let path: String = path_raw.split_whitespace().collect();
    if path.is_empty() {
        return;
    }

    if let Some(prefix) = path.strip_suffix(".*") {
        if is_static {
            imports.add_static_wildcard(prefix);
        } else {
            imports.add_wildcard(prefix);
        }
    } else if is_static {
        if let Some((owner, member)) = path.rsplit_once('.') {
            imports.add_static_member(owner, member, None);
        }
    } else {
        imports.add_single(&path, None);
    }
}

fn collect_java_field_consts(
    node: Node<'_>,
    src: &str,
    class_stack: &[String],
    consts: &mut JavaConsts,
) {
    let Some(type_node) = node.child_by_field_name("type") else {
        return;
    };
    let type_txt = node_text(type_node, src).trim();
    let is_string = type_txt == "String" || type_txt == "java.lang.String";
    let is_string_array = type_txt == "String[]" || type_txt == "java.lang.String[]";
    let is_int = matches!(type_txt, "int" | "Integer" | "java.lang.Integer");
    if !is_string && !is_string_array && !is_int {
        return;
    }

    // Require `final` so mutable non-constant fields are not treated as constants.
    let has_final = {
        let mut cursor = node.walk();
        node.children(&mut cursor)
            .any(|c| c.kind() == "modifiers" && node_text(c, src).contains("final"))
    };
    if !has_final {
        return;
    }

    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() != "variable_declarator" {
            continue;
        }
        let (Some(name_node), Some(val_node)) = (
            child.child_by_field_name("name"),
            child.child_by_field_name("value"),
        ) else {
            continue;
        };
        let name = node_text(name_node, src).trim().to_string();
        if name.is_empty() {
            continue;
        }

        if is_string {
            if let Some(lit) = unquote_java_string_node(val_node, src) {
                consts.strings.insert(name.clone(), lit.clone());
                if let Some(cls) = class_stack.last() {
                    consts.strings.insert(format!("{cls}.{name}"), lit);
                }
            }
        } else if is_string_array {
            if let Some(items) = extract_java_string_array(val_node, src, consts) {
                consts.string_arrays.insert(name.clone(), items.clone());
                if let Some(cls) = class_stack.last() {
                    consts.string_arrays.insert(format!("{cls}.{name}"), items);
                }
            }
        } else if is_int
            && let Ok(n) = node_text(val_node, src)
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
}

#[allow(clippy::too_many_arguments)]
fn walk_java_node(
    node: Node<'_>,
    rel_path: &str,
    src: &str,
    depth: usize,
    imports: &JvmImports,
    consts: &JavaConsts,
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
        "class_declaration"
        | "interface_declaration"
        | "enum_declaration"
        | "record_declaration" => {
            let name = node
                .child_by_field_name("name")
                .map(|n| node_text(n, src).trim().to_string());
            if let Some(ref cls) = name {
                class_stack.push(cls.clone());
                let table = extract_java_jpa_table_name(node, src, imports, consts)
                    .unwrap_or_else(|| cls.clone());
                table_stack.push(table);
            }
            let prev_method = current_method.take();
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                walk_java_node(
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
        "method_declaration" | "constructor_declaration" => {
            let prev_method = current_method.take();
            *current_method = node
                .child_by_field_name("name")
                .map(|n| node_text(n, src).trim().to_string());
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                walk_java_node(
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
        "field_declaration" => {
            if let Some(table_name) = table_stack.last() {
                inspect_java_jpa_field(node, rel_path, src, table_name, imports, consts, store);
            }
        }
        _ => {}
    }

    let enclosing = imports.format_enclosing_symbol(class_stack, current_method.as_deref());

    if matches!(
        node.kind(),
        "string_literal" | "identifier" | "line_comment" | "block_comment"
    ) {
        let txt = node_text(node, src);
        if let Some(draft) = detect_obsolete_draft(txt) {
            let line = (node.start_position().row + 1) as u32;
            if seen_drafts.insert((line, draft)) {
                store.cryptos.push(CryptoFact {
                    language: Language::Java,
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

    if node.kind() == "method_invocation" {
        inspect_java_call(
            node,
            rel_path,
            src,
            imports,
            consts,
            enclosing.as_deref(),
            store,
        );
    } else if node.kind() == "object_creation_expression" {
        inspect_java_new(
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
        walk_java_node(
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

fn extract_java_jpa_table_name(
    class_node: Node<'_>,
    src: &str,
    imports: &JvmImports,
    consts: &JavaConsts,
) -> Option<String> {
    let mut table_name: Option<String> = None;
    let mut entity_name: Option<String> = None;

    let mut cursor = class_node.walk();
    for child in class_node.children(&mut cursor) {
        if child.kind() != "modifiers" {
            continue;
        }
        let mut mc = child.walk();
        for ann in child.named_children(&mut mc) {
            if !matches!(ann.kind(), "annotation" | "marker_annotation") {
                continue;
            }
            let Some(ann_name_node) = ann.child_by_field_name("name") else {
                continue;
            };
            let ann_name = node_text(ann_name_node, src).trim();
            if imports.matches_class(ann_name, JPA_PACKAGES, "Table") {
                if let Some(n) = extract_java_annotation_string_arg(ann, "name", src, consts)
                    .filter(|s| !s.trim().is_empty())
                {
                    table_name = Some(n);
                }
            } else if imports.matches_class(ann_name, JPA_PACKAGES, "Entity")
                && let Some(n) = extract_java_annotation_string_arg(ann, "name", src, consts)
                    .filter(|s| !s.trim().is_empty())
            {
                entity_name = Some(n);
            }
        }
    }
    table_name.or(entity_name)
}

fn inspect_java_jpa_field(
    field_node: Node<'_>,
    rel_path: &str,
    src: &str,
    table_name: &str,
    imports: &JvmImports,
    consts: &JavaConsts,
    store: &mut FactStore,
) {
    let Some(type_node) = field_node.child_by_field_name("type") else {
        return;
    };
    let type_txt = node_text(type_node, src).trim();
    let storage = match type_txt {
        "String" | "java.lang.String" => ColumnStorage::Text,
        "byte[]" | "Byte[]" | "java.lang.Byte[]" => ColumnStorage::Binary,
        _ => return,
    };

    let mut has_column = false;
    let mut has_lob = false;
    let mut col_ann = JpaColumnAnnotation::default();

    let mut cursor = field_node.walk();
    for child in field_node.children(&mut cursor) {
        if child.kind() != "modifiers" {
            continue;
        }
        let mut mc = child.walk();
        for ann in child.named_children(&mut mc) {
            if !matches!(ann.kind(), "annotation" | "marker_annotation") {
                continue;
            }
            let Some(ann_name_node) = ann.child_by_field_name("name") else {
                continue;
            };
            let ann_name = node_text(ann_name_node, src).trim();
            if imports.matches_class(ann_name, JPA_PACKAGES, "Lob") {
                has_lob = true;
            } else if imports.matches_class(ann_name, JPA_PACKAGES, "Column") {
                has_column = true;
                col_ann.name = extract_java_annotation_string_arg(ann, "name", src, consts);
                col_ann.length_specified = find_java_annotation_arg(ann, "length", src).is_some();
                col_ann.length = extract_java_annotation_usize_arg(ann, "length", src, consts);
                col_ann.column_definition =
                    extract_java_annotation_string_arg(ann, "columnDefinition", src, consts);
            }
        }
    }

    if !has_column {
        return;
    }

    let mut vc = field_node.walk();
    for child in field_node.named_children(&mut vc) {
        if child.kind() != "variable_declarator" {
            continue;
        }
        let Some(name_node) = child.child_by_field_name("name") else {
            continue;
        };
        let field_name = node_text(name_node, src).trim();
        if field_name.is_empty() {
            continue;
        }
        emit_jpa_column_fact(
            table_name,
            field_name,
            storage,
            &col_ann,
            has_lob,
            span_for_node(rel_path, field_node),
            store,
        );
    }
}

fn find_java_annotation_arg<'a>(ann: Node<'a>, key: &str, src: &str) -> Option<Node<'a>> {
    let args = ann.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    for child in args.named_children(&mut cursor) {
        if child.kind() == "element_value_pair"
            && let (Some(k), Some(v)) = (
                child.child_by_field_name("key"),
                child.child_by_field_name("value"),
            )
            && node_text(k, src).trim() == key
        {
            return Some(v);
        }
    }
    None
}

fn extract_java_annotation_string_arg(
    ann: Node<'_>,
    key: &str,
    src: &str,
    consts: &JavaConsts,
) -> Option<String> {
    let val = find_java_annotation_arg(ann, key, src)?;
    resolve_java_string(val, src, consts)
}

fn extract_java_annotation_usize_arg(
    ann: Node<'_>,
    key: &str,
    src: &str,
    consts: &JavaConsts,
) -> Option<usize> {
    let val = find_java_annotation_arg(ann, key, src)?;
    let raw = node_text(val, src).trim();
    if let Ok(n) = raw.replace('_', "").parse::<usize>() {
        return Some(n);
    }
    consts.ints.get(raw).copied()
}

fn inspect_java_call(
    call_node: Node<'_>,
    rel_path: &str,
    src: &str,
    imports: &JvmImports,
    consts: &JavaConsts,
    enclosing: Option<&str>,
    store: &mut FactStore,
) {
    let Some(name_node) = call_node.child_by_field_name("name") else {
        return;
    };
    let Some(args_node) = call_node.child_by_field_name("arguments") else {
        return;
    };
    let method = node_text(name_node, src).trim();
    let obj_text = call_node
        .child_by_field_name("object")
        .map(|n| node_text(n, src).trim());
    let args = collect_named_children(args_node);

    // 1. JCA / JSSE `getInstance(...)` (including static/aliased imports)
    if let Some((jca_class, default_lib)) = resolve_jca_receiver(obj_text, method, imports) {
        if let Some(first_arg) = args.first()
            && let Some(alg) = resolve_java_string(*first_arg, src, consts)
            && let Some(classif) = classify_jca(jca_class, &alg)
        {
            let library = if jca_class == "SSLContext"
                && args
                    .get(1)
                    .and_then(|p| resolve_java_string(*p, src, consts))
                    .is_some_and(|p| p.eq_ignore_ascii_case("BCJSSE"))
            {
                "org.bouncycastle.jsse"
            } else {
                default_lib
            };
            store.cryptos.push(CryptoFact {
                language: Language::Java,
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

    // 2. Default TLS: `SSLContext.getDefault()` and `HttpClient.newHttpClient()` / `newBuilder()`
    if method == "getDefault"
        && obj_text.is_some_and(|o| imports.matches_class(o, &["javax.net.ssl"], "SSLContext"))
    {
        store.cryptos.push(CryptoFact {
            language: Language::Java,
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
            language: Language::Java,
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

    // 3. JSSE KEX pin: `SSLParameters.setNamedGroups(...)` (`null` resets to JVM default)
    if method == "setNamedGroups"
        && imports.has_package_prefix("javax.net.ssl")
        && let Some(arg0) = args.first()
    {
        let raw_arg = node_text(*arg0, src).trim();
        if arg0.kind() == "null_literal" || raw_arg == "null" {
            return;
        }
        let alg = extract_java_string_array(*arg0, src, consts)
            .filter(|items| !items.is_empty())
            .map(|items| items.join(","))
            .unwrap_or_else(|| raw_arg.to_string());
        if !alg.is_empty() {
            store.cryptos.push(CryptoFact {
                language: Language::Java,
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

    // 4. JSSE protocol bounds: `SSLParameters.setProtocols(...)` / `SSLSocket.setEnabledProtocols(...)`
    if matches!(method, "setProtocols" | "setEnabledProtocols")
        && imports.has_package_prefix("javax.net.ssl")
        && let Some(arg0) = args.first()
        && let Some(protos) = extract_java_string_array(*arg0, src, consts)
        && let Some(alg) = classify_protocol_pin(&protos)
    {
        store.cryptos.push(CryptoFact {
            language: Language::Java,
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

    // 5. `System.setProperty("jdk.tls.namedGroups" | "jdk.tls.client.protocols", ...)`
    if method == "setProperty"
        && obj_text.is_some_and(|o| imports.matches_class(o, &["java.lang"], "System"))
        && args.len() >= 2
        && let Some(prop_key) = resolve_java_string(args[0], src, consts)
        && let Some(prop_val) = resolve_java_string(args[1], src, consts)
    {
        if prop_key == "jdk.tls.namedGroups" && !prop_val.trim().is_empty() {
            store.cryptos.push(CryptoFact {
                language: Language::Java,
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
                    language: Language::Java,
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

    // 6. jjwt `signWith(..., SignatureAlgorithm.RS256)` / `signWith(..., Jwts.SIG.RS256)`
    if method == "signWith" && imports.has_package_prefix("io.jsonwebtoken") {
        for arg in &args {
            let arg_txt = node_text(*arg, src).trim();
            if let Some(alg) = classify_jwt_alg(JwtLibraryKind::Jjwt, arg_txt) {
                store.cryptos.push(CryptoFact {
                    language: Language::Java,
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

    // 7. Auth0 `Algorithm.RSA256(...)` / `Algorithm.ECDSA256(...)`
    if let Some(orig_method) = resolve_auth0_algorithm_method(obj_text, method, imports)
        && let Some(alg) = classify_jwt_alg(JwtLibraryKind::Auth0, orig_method)
    {
        store.cryptos.push(CryptoFact {
            language: Language::Java,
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

    // 8. Nimbus `JWSAlgorithm.parse("RS256")`
    if method == "parse"
        && obj_text
            .is_some_and(|o| imports.matches_class(o, &["com.nimbusds.jose"], "JWSAlgorithm"))
        && let Some(arg0) = args.first()
        && let Some(raw_alg) = resolve_java_string(*arg0, src, consts)
        && let Some(alg) = classify_jwt_alg(JwtLibraryKind::Nimbus, &raw_alg)
    {
        store.cryptos.push(CryptoFact {
            language: Language::Java,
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

    // 9. Spring Security `JwsHeader.with(SignatureAlgorithm.RS256)`
    if method == "with"
        && obj_text.is_some_and(|o| {
            imports.matches_class(o, &["org.springframework.security.oauth2.jwt"], "JwsHeader")
        })
        && let Some(arg0) = args.first()
        && let Some(alg) = classify_jwt_alg(JwtLibraryKind::SpringSecurity, node_text(*arg0, src))
    {
        store.cryptos.push(CryptoFact {
            language: Language::Java,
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
        let cookie_name = resolve_java_string(args[0], src, consts);
        let val_expr = node_text(args[1], src);
        if let Some(is_explicit) = classify_cookie_token_signal(cookie_name.as_deref(), val_expr) {
            store.cookies.push(CookieFact {
                language: Language::Java,
                api_symbol: "ResponseCookie.from".to_string(),
                cookie_name,
                is_explicit_jwt_cookie: is_explicit,
                span: span_for_node(rel_path, call_node),
            });
        }
    }
}

fn inspect_java_new(
    new_node: Node<'_>,
    rel_path: &str,
    src: &str,
    imports: &JvmImports,
    consts: &JavaConsts,
    enclosing: Option<&str>,
    store: &mut FactStore,
) {
    let Some(type_node) = new_node.child_by_field_name("type") else {
        return;
    };
    let Some(args_node) = new_node.child_by_field_name("arguments") else {
        return;
    };
    let raw_type = node_text(type_node, src).trim();
    let type_name = raw_type.split('<').next().unwrap_or(raw_type).trim();
    let args = collect_named_children(args_node);

    // 1. Servlet `new Cookie(name, value)` (`javax.servlet.http` / `jakarta.servlet.http`)
    if imports.matches_class(
        type_name,
        &["javax.servlet.http", "jakarta.servlet.http"],
        "Cookie",
    ) && args.len() >= 2
    {
        let cookie_name = resolve_java_string(args[0], src, consts);
        let val_expr = node_text(args[1], src);
        if let Some(is_explicit) = classify_cookie_token_signal(cookie_name.as_deref(), val_expr) {
            store.cookies.push(CookieFact {
                language: Language::Java,
                api_symbol: "new Cookie".to_string(),
                cookie_name,
                is_explicit_jwt_cookie: is_explicit,
                span: span_for_node(rel_path, new_node),
            });
        }
        return;
    }

    // 2. Nimbus `new JWSHeader(JWSAlgorithm.RS256)` / `new JWSHeader.Builder(JWSAlgorithm.RS256)`
    let is_nimbus_header = imports.matches_class(type_name, &["com.nimbusds.jose"], "JWSHeader")
        || imports.matches_class(type_name, &["com.nimbusds.jose.JWSHeader"], "Builder");
    if is_nimbus_header
        && let Some(arg0) = args.first()
        && let Some(alg) = classify_jwt_alg(JwtLibraryKind::Nimbus, node_text(*arg0, src))
    {
        store.cryptos.push(CryptoFact {
            language: Language::Java,
            library: JwtLibraryKind::Nimbus.canonical_library().to_string(),
            api_symbol: format!("new {type_name}"),
            algorithm: alg,
            purpose: CryptoPurpose::SignatureEphemeralToken,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            enclosing_symbol: enclosing.map(str::to_string),
            span: span_for_node(rel_path, new_node),
        });
        return;
    }

    // 3. Spring Security `new NimbusJwtEncoder(...)`
    if imports.matches_class(
        type_name,
        &["org.springframework.security.oauth2.jwt"],
        "NimbusJwtEncoder",
    ) {
        store.cryptos.push(CryptoFact {
            language: Language::Java,
            library: JwtLibraryKind::SpringSecurity
                .canonical_library()
                .to_string(),
            api_symbol: "NimbusJwtEncoder".to_string(),
            algorithm: "RS256".to_string(),
            purpose: CryptoPurpose::SignatureEphemeralToken,
            is_explicit_pin: false,
            is_obsolete_draft: false,
            enclosing_symbol: enclosing.map(str::to_string),
            span: span_for_node(rel_path, new_node),
        });
    }
}

fn collect_named_children<'a>(node: Node<'a>) -> Vec<Node<'a>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor).collect()
}

fn unquote_java_string_node(node: Node<'_>, src: &str) -> Option<String> {
    if node.kind() != "string_literal" {
        return None;
    }
    let raw = node_text(node, src).trim();
    if let Some(inner) = raw
        .strip_prefix("\"\"\"")
        .and_then(|s| s.strip_suffix("\"\"\""))
    {
        return Some(inner.trim().to_string());
    }
    if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
        return Some(unquote_string(raw));
    }
    None
}

fn resolve_java_string(node: Node<'_>, src: &str, consts: &JavaConsts) -> Option<String> {
    if let Some(lit) = unquote_java_string_node(node, src) {
        return Some(lit);
    }
    let raw = node_text(node, src).trim();
    if raw.is_empty() {
        return None;
    }
    consts.strings.get(raw).cloned()
}

fn extract_java_string_array(
    node: Node<'_>,
    src: &str,
    consts: &JavaConsts,
) -> Option<Vec<String>> {
    match node.kind() {
        "array_creation_expression" => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if child.kind() == "array_initializer" {
                    return extract_java_array_initializer(child, src, consts);
                }
            }
            None
        }
        "array_initializer" => extract_java_array_initializer(node, src, consts),
        _ => {
            let raw = node_text(node, src).trim();
            consts.string_arrays.get(raw).cloned()
        }
    }
}

fn extract_java_array_initializer(
    init_node: Node<'_>,
    src: &str,
    consts: &JavaConsts,
) -> Option<Vec<String>> {
    let mut items = Vec::new();
    let mut cursor = init_node.walk();
    for elem in init_node.named_children(&mut cursor) {
        let resolved = resolve_java_string(elem, src, consts)?;
        items.push(resolved);
    }
    Some(items)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{CryptoPurpose, DiagnosticKind, Language};

    #[test]
    fn extracts_java_jca_jsse_imports_consts_and_enclosing_symbol() {
        let java = r#"
package com.acme.crypto;

import java.security.*;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import java.net.http.HttpClient;

public class SecurityService {
    private static final String SIGN_ALG = "SHA256withRSA";
    private static final String LEGACY_CIPHER = "AES/ECB/PKCS5Padding";
    private static final String NAMED_GROUPS_PROP = "jdk.tls.namedGroups";
    private static final String CLIENT_PROTOS_PROP = "jdk.tls.client.protocols";

    public void generateKeys() throws Exception {
        KeyPairGenerator.getInstance("RSA");
        java.security.KeyPairGenerator.getInstance("Ed25519");
        Signature.getInstance(SIGN_ALG);
        KeyAgreement.getInstance("ECDH");
        Cipher.getInstance("DES/CBC/PKCS5Padding");
        Cipher.getInstance(LEGACY_CIPHER);
        Cipher.getInstance("AES/GCM/NoPadding");
    }

    public void configureTls(SSLParameters params, String unknownAlg) throws Exception {
        params.setNamedGroups(new String[]{"secp256r1", "x25519"});
        params.setProtocols(new String[]{"TLSv1.2"});
        System.setProperty(NAMED_GROUPS_PROP, "secp256r1,x25519");
        System.setProperty(CLIENT_PROTOS_PROP, "TLSv1.1,TLSv1.2");
        SSLContext.getDefault();
        SSLContext.getInstance("TLS");
        SSLContext.getInstance("TLSv1.2");
        SSLContext.getInstance("TLSv1.1");
        HttpClient.newHttpClient();
        // Unresolvable variable must emit nothing.
        KeyPairGenerator.getInstance(unknownAlg);
    }

    public void pqcAndDraft() throws Exception {
        KeyPairGenerator.getInstance("ML-DSA-65");
        KeyPairGenerator.getInstance("ML-KEM-768");
        Signature.getInstance("SLH-DSA-SHA2-128s");
        // Legacy draft comment: Kyber768
    }
}
"#;
        let mut store = FactStore::default();
        extract(
            "src/main/java/com/acme/crypto/SecurityService.java",
            java.as_bytes(),
            &mut store,
        );
        assert!(store.diagnostics.is_empty(), "{:?}", store.diagnostics);

        let has = |purpose: CryptoPurpose, alg: &str, sym: &str| {
            store.cryptos.iter().any(|c| {
                c.language == Language::Java
                    && c.purpose == purpose
                    && c.algorithm == alg
                    && c.enclosing_symbol.as_deref() == Some(sym)
            })
        };

        assert!(has(
            CryptoPurpose::SignatureLongLived,
            "RSA",
            "com.acme.crypto.SecurityService#generateKeys"
        ));
        assert!(has(
            CryptoPurpose::SignatureLongLived,
            "Ed25519",
            "com.acme.crypto.SecurityService#generateKeys"
        ));
        assert!(has(
            CryptoPurpose::SignatureLongLived,
            "SHA256withRSA",
            "com.acme.crypto.SecurityService#generateKeys"
        ));
        assert!(has(
            CryptoPurpose::KeyExchange,
            "ECDH",
            "com.acme.crypto.SecurityService#generateKeys"
        ));
        assert!(has(
            CryptoPurpose::DataEncryption,
            "DES-CBC",
            "com.acme.crypto.SecurityService#generateKeys"
        ));
        assert!(has(
            CryptoPurpose::DataEncryption,
            "AES-ECB",
            "com.acme.crypto.SecurityService#generateKeys"
        ));
        assert!(has(
            CryptoPurpose::KeyExchange,
            "secp256r1,x25519",
            "com.acme.crypto.SecurityService#configureTls"
        ));
        assert!(has(
            CryptoPurpose::ProtocolConfig,
            "TLSv1.2",
            "com.acme.crypto.SecurityService#configureTls"
        ));
        assert!(has(
            CryptoPurpose::ProtocolConfig,
            "TLSv1.1",
            "com.acme.crypto.SecurityService#configureTls"
        ));
        assert!(has(
            CryptoPurpose::ProtocolConfig,
            "TLSv1.1,TLSv1.2",
            "com.acme.crypto.SecurityService#configureTls"
        ));
        let default_tls_count = store
            .cryptos
            .iter()
            .filter(|c| c.purpose == CryptoPurpose::KeyExchange && !c.is_explicit_pin)
            .count();
        assert_eq!(default_tls_count, 3, "{:?}", store.cryptos);

        assert!(has(
            CryptoPurpose::SignatureLongLived,
            "ML-DSA-65",
            "com.acme.crypto.SecurityService#pqcAndDraft"
        ));
        assert!(has(
            CryptoPurpose::KeyExchange,
            "ML-KEM-768",
            "com.acme.crypto.SecurityService#pqcAndDraft"
        ));
        assert!(has(
            CryptoPurpose::SignatureLongLived,
            "SLH-DSA-SHA2-128s",
            "com.acme.crypto.SecurityService#pqcAndDraft"
        ));

        assert!(
            store
                .cryptos
                .iter()
                .any(|c| c.is_obsolete_draft && c.algorithm == "Kyber768")
        );
    }

    #[test]
    fn extracts_java_jwt_libraries_and_servlet_spring_cookies() {
        let java = r#"
package com.acme.auth;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import com.auth0.jwt.algorithms.Algorithm;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import org.springframework.http.ResponseCookie;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import jakarta.servlet.http.Cookie;

public class AuthController {
    public void issue(Object key, Object jwkSource, String signedJwt) {
        Jwts.builder().signWith(key, SignatureAlgorithm.RS256).compact();
        Jwts.builder().signWith(key, Jwts.SIG.ES256).compact();
        Jwts.builder().signWith(key, SignatureAlgorithm.HS256).compact();
        Algorithm.RSA256(null, null);
        Algorithm.ECDSA256(null, null);
        Algorithm.HMAC256("secret");
        new JWSHeader(JWSAlgorithm.PS256);
        new JWSHeader.Builder(JWSAlgorithm.ES384).build();
        new NimbusJwtEncoder(jwkSource);

        new Cookie("access_token", signedJwt);
        new Cookie("theme", "dark");
        ResponseCookie.from("id_token", signedJwt).httpOnly(true).build();
        ResponseCookie.from("csrf_token", "abc").build();
    }
}
"#;
        let mut store = FactStore::default();
        extract("AuthController.java", java.as_bytes(), &mut store);
        assert!(store.diagnostics.is_empty(), "{:?}", store.diagnostics);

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
        assert!(jwts.contains(&("com.auth0:java-jwt", "ES256")), "{jwts:?}");
        assert!(
            jwts.contains(&("com.nimbusds:nimbus-jose-jwt", "PS256")),
            "{jwts:?}"
        );
        assert!(
            jwts.contains(&("com.nimbusds:nimbus-jose-jwt", "ES384")),
            "{jwts:?}"
        );
        assert!(
            jwts.iter().any(|(_, a)| *a == "RS256")
                && store
                    .cryptos
                    .iter()
                    .any(|c| c.api_symbol == "NimbusJwtEncoder"),
            "{jwts:?}"
        );
        assert!(
            !jwts
                .iter()
                .any(|(_, a)| a.starts_with("HS") || a.starts_with("HMAC"))
        );

        let cookies: Vec<Option<&str>> = store
            .cookies
            .iter()
            .map(|c| c.cookie_name.as_deref())
            .collect();
        assert_eq!(cookies, vec![Some("access_token"), Some("id_token")]);
        assert!(store.cookies.iter().all(|c| c.is_explicit_jwt_cookie));
    }

    #[test]
    fn plain_spring_controller_emits_zero_facts_and_syntax_error_emits_diagnostic() {
        let plain = r#"
package com.acme.web;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class HealthController {
    @GetMapping("/health")
    public String health() {
        return "ok";
    }
}
"#;
        let mut store = FactStore::default();
        extract("HealthController.java", plain.as_bytes(), &mut store);
        assert!(store.cryptos.is_empty());
        assert!(store.cookies.is_empty());
        assert!(store.schemas.is_empty());
        assert!(store.diagnostics.is_empty());

        let broken = "package com.acme; public class Broken { void f( { ";
        let mut bad_store = FactStore::default();
        extract("Broken.java", broken.as_bytes(), &mut bad_store);
        assert!(
            bad_store
                .diagnostics
                .iter()
                .any(|d| d.kind == DiagnosticKind::ParseError)
        );
    }

    #[test]
    fn extracts_jpa_columns_with_orm_defaults_lob_exclusion_binary_and_table_corroboration() {
        use crate::model::{ArtifactConfidence, ArtifactHint, ColumnStorage, SchemaSource};

        let java = r#"
package com.acme.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Lob;
import jakarta.persistence.Table;

@Entity
@Table(name = "auth_sessions")
public class SessionRecord {
    @Column(length = 255)
    private String publicKey;

    @Column
    private String accessToken;

    @Lob
    @Column(name = "pem_certificate")
    private String certificate;

    @Column(length = 512)
    private byte[] signature;

    @Column(length = 255)
    private String token;

    @Column(columnDefinition = "TEXT")
    private String idToken;

    @Column(length = 255)
    private String username;
}

@Entity
class GenericDocument {
    @Column(length = 128)
    private byte[] signature;
}
"#;
        let mut store = FactStore::default();
        extract("SessionRecord.java", java.as_bytes(), &mut store);
        assert!(store.diagnostics.is_empty(), "{:?}", store.diagnostics);

        // 1. @Column(length = 255) String publicKey -> Jpa, High, Text, 255
        let pk = store
            .schemas
            .iter()
            .find(|s| s.column_name == "publicKey")
            .expect("expected publicKey schema fact");
        assert_eq!(pk.source, SchemaSource::Jpa);
        assert_eq!(pk.table_name, "auth_sessions");
        assert_eq!(pk.artifact_hint, ArtifactHint::PublicKey);
        assert_eq!(pk.confidence, ArtifactConfidence::High);
        assert_eq!(pk.storage, ColumnStorage::Text);
        assert_eq!(pk.max_length, Some(255));

        // 2. @Column without length -> 255 from compat/orm-defaults.toml
        let access = store
            .schemas
            .iter()
            .find(|s| s.column_name == "accessToken")
            .expect("expected accessToken schema fact");
        assert_eq!(access.source, SchemaSource::Jpa);
        assert_eq!(access.storage, ColumnStorage::Text);
        assert_eq!(access.max_length, Some(255));

        // 3. @Lob and columnDefinition="TEXT" -> no length limit, so no fact
        assert!(
            !store
                .schemas
                .iter()
                .any(|s| s.column_name == "certificate" || s.column_name == "pem_certificate")
        );
        assert!(!store.schemas.iter().any(|s| s.column_name == "idToken"));
        assert!(!store.schemas.iter().any(|s| s.column_name == "username"));

        // 4. byte[] signature -> Binary; corroborated by @Table(name = "auth_sessions") -> High
        let auth_sig = store
            .schemas
            .iter()
            .find(|s| s.table_name == "auth_sessions" && s.column_name == "signature")
            .expect("expected auth_sessions.signature");
        assert_eq!(auth_sig.storage, ColumnStorage::Binary);
        assert_eq!(auth_sig.max_length, Some(512));
        assert_eq!(auth_sig.confidence, ArtifactConfidence::High);

        // 5. Ambiguous `token` corroborated by `@Table(name = "auth_sessions")` -> High
        let auth_tok = store
            .schemas
            .iter()
            .find(|s| s.table_name == "auth_sessions" && s.column_name == "token")
            .expect("expected auth_sessions.token");
        assert_eq!(auth_tok.artifact_hint, ArtifactHint::Token);
        assert_eq!(auth_tok.confidence, ArtifactConfidence::High);

        // 6. Uncorroborated `signature` on `GenericDocument` -> Binary + Ambiguous
        let doc_sig = store
            .schemas
            .iter()
            .find(|s| s.table_name == "GenericDocument" && s.column_name == "signature")
            .expect("expected GenericDocument.signature");
        assert_eq!(doc_sig.storage, ColumnStorage::Binary);
        assert_eq!(doc_sig.max_length, Some(128));
        assert_eq!(doc_sig.confidence, ArtifactConfidence::Ambiguous);
    }

    #[test]
    fn hardens_java_null_named_groups_const_jpa_length_unscoped_locals_and_comments() {
        let java = r#"
package /* header */ com.acme.hardened;

import javax.net.ssl.SSLParameters;
import java.security.KeyPairGenerator;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Table;

@Entity
@Table(name = "")
public class HardenedEntity {
    public static final int KEY_LEN = 4096;
    private static final String ALG = "RSA";

    @Column(length = KEY_LEN)
    private String publicKey;

    @Column(length = EXTERNAL_LEN)
    private String accessToken;

    @Column(name = "csrf_token", length = 64)
    private String refreshToken;

    public void reset(SSLParameters params) {
        // Resetting named groups to JVM default must NOT emit a pin finding.
        params.setNamedGroups(null);
    }

    public void otherMethod() throws Exception {
        // Method-local variable must NOT clobber class constant `ALG`.
        String ALG = "NotAnAlg";
        KeyPairGenerator.getInstance(HardenedEntity.ALG);
    }
}
"#;
        let mut store = FactStore::default();
        extract("HardenedEntity.java", java.as_bytes(), &mut store);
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
            .expect("expected HardenedEntity.ALG to stay RSA");
        assert_eq!(
            rsa.enclosing_symbol.as_deref(),
            Some("com.acme.hardened.HardenedEntity#otherMethod")
        );

        // KEY_LEN resolved to 4096; EXTERNAL_LEN did NOT fall back to 255; csrf_token excluded.
        assert_eq!(store.schemas.len(), 1, "{:?}", store.schemas);
        assert_eq!(store.schemas[0].table_name, "HardenedEntity");
        assert_eq!(store.schemas[0].column_name, "publicKey");
        assert_eq!(store.schemas[0].max_length, Some(4096));
    }

    #[test]
    fn java_flags_hybrid_draft_group_literal_as_obsolete_draft() {
        let positive = r#"
package com.acme.edge;

import javax.net.ssl.SSLParameters;

class Groups {
    void pin(SSLParameters params) {
        params.setNamedGroups(new String[] {"X25519Kyber768Draft00", "x25519"});
    }
}
"#;
        let mut store = FactStore::default();
        extract("Groups.java", positive.as_bytes(), &mut store);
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
package com.acme.edge;

import javax.net.ssl.SSLParameters;

class Groups {
    static final String KEM = "ML-KEM-768";

    void pin(SSLParameters params) {
        params.setNamedGroups(new String[] {"X25519MLKEM768", "x25519"});
    }
}
"#;
        let mut store = FactStore::default();
        extract("Groups.java", negative.as_bytes(), &mut store);
        assert!(store.diagnostics.is_empty(), "{:?}", store.diagnostics);
        assert!(
            !store.cryptos.iter().any(|c| c.is_obsolete_draft),
            "{:?}",
            store.cryptos
        );
    }
}
