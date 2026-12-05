use std::collections::{HashMap, HashSet};

use tree_sitter::Node;

use crate::extractors::ast::{
    classify_cookie_token_signal, detect_obsolete_draft, is_asymmetric_jwt_alg, node_text,
    parse_tree, resolve_string_or_const, span_for_node, unquote_string,
};
use crate::extractors::schema::classify_crypto_column;
use crate::model::{
    ColumnStorage, CookieFact, CryptoFact, CryptoPurpose, DiagnosticKind, FactStore, Language,
    ScanDiagnostic, SchemaFact, SchemaSource,
};
use crate::walker::FileKind;

#[derive(Debug, Default)]
struct TsImports {
    has_jsonwebtoken: bool,
    jsonwebtoken_aliases: HashSet<String>,
    jwt_fn_aliases: HashSet<String>,
    has_jose: bool,
    jose_aliases: HashSet<String>,
    has_tls: bool,
    tls_aliases: HashSet<String>,
    has_crypto: bool,
    crypto_aliases: HashSet<String>,
    has_drizzle: bool,
    drizzle_table_fns: HashSet<String>,
    /// Local name -> real Drizzle column builder (`varchar`, `char`, `text`, `binary`, `varbinary`).
    drizzle_col_fns: HashMap<String, String>,
    /// Local identifiers bound from `cookies()` / `await cookies()` (e.g. Next.js `const jar = await cookies()`).
    cookie_store_aliases: HashSet<String>,
}

pub fn extract(rel_path: &str, bytes: &[u8], kind: FileKind, store: &mut FactStore) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        store.diagnostics.push(ScanDiagnostic {
            path: rel_path.to_string(),
            extractor: "ast_ts_js".to_string(),
            kind: DiagnosticKind::UnsupportedEncoding,
            message: "source file is not valid UTF-8".to_string(),
        });
        return;
    };

    let (ts_lang, model_lang) = match kind {
        FileKind::TypeScript => {
            if rel_path.to_ascii_lowercase().ends_with(".tsx") {
                (
                    tree_sitter_typescript::LANGUAGE_TSX.into(),
                    Language::TypeScript,
                )
            } else {
                (
                    tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
                    Language::TypeScript,
                )
            }
        }
        FileKind::JavaScript => (
            tree_sitter_javascript::LANGUAGE.into(),
            Language::JavaScript,
        ),
        _ => return,
    };

    let Some(tree) = parse_tree(rel_path, text, ts_lang, "ast_ts_js", store) else {
        return;
    };

    let root = tree.root_node();
    let mut imports = TsImports::default();
    let mut consts: HashMap<String, String> = HashMap::new();
    collect_imports_and_consts(root, text, &mut imports, &mut consts);

    let mut seen_draft_lines: HashSet<(u32, &'static str)> = HashSet::new();
    walk_ts_node(
        root,
        rel_path,
        text,
        model_lang,
        &imports,
        &consts,
        &mut seen_draft_lines,
        store,
    );
}

fn collect_imports_and_consts(
    node: Node<'_>,
    src: &str,
    imports: &mut TsImports,
    consts: &mut HashMap<String, String>,
) {
    match node.kind() {
        "import_statement" => {
            if let Some(source_node) = node.child_by_field_name("source") {
                let mod_name = unquote_string(node_text(source_node, src));
                let mut names = Vec::new();
                collect_import_identifiers(node, src, &mut names);
                register_module_aliases(&mod_name, &names, imports);
            }
        }
        "variable_declarator" => {
            if let (Some(name_node), Some(val_node)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("value"),
            ) {
                if val_node.kind() == "string" || val_node.kind() == "template_string" {
                    let key = node_text(name_node, src).trim().to_string();
                    if !key.is_empty() && name_node.kind() == "identifier" {
                        consts.insert(key, unquote_string(node_text(val_node, src)));
                    }
                } else if name_node.kind() == "identifier" && is_cookies_factory_expr(val_node, src)
                {
                    imports
                        .cookie_store_aliases
                        .insert(node_text(name_node, src).trim().to_string());
                } else if val_node.kind() == "call_expression"
                    && let Some(fn_node) = val_node.child_by_field_name("function")
                    && node_text(fn_node, src).trim() == "require"
                    && let Some(args) = val_node.child_by_field_name("arguments")
                {
                    let mut cursor = args.walk();
                    if let Some(first_arg) = args.named_children(&mut cursor).next() {
                        let mod_name = unquote_string(node_text(first_arg, src));
                        let mut names = Vec::new();
                        collect_binding_identifiers(name_node, src, &mut names);
                        register_module_aliases(&mod_name, &names, imports);
                    }
                }
            }
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_imports_and_consts(child, src, imports, consts);
    }
}

fn collect_import_identifiers(node: Node<'_>, src: &str, out: &mut Vec<(Option<String>, String)>) {
    match node.kind() {
        "import_clause" => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if child.kind() == "identifier" {
                    out.push((None, node_text(child, src).to_string()));
                } else {
                    collect_import_identifiers(child, src, out);
                }
            }
        }
        "namespace_import" => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if child.kind() == "identifier" {
                    out.push((None, node_text(child, src).to_string()));
                }
            }
        }
        "import_specifier" => {
            let orig = node
                .child_by_field_name("name")
                .map(|n| node_text(n, src).to_string());
            let alias = node
                .child_by_field_name("alias")
                .map(|n| node_text(n, src).to_string())
                .or_else(|| orig.clone());
            if let Some(local) = alias {
                out.push((orig, local));
            }
        }
        _ => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if child.kind() != "string" {
                    collect_import_identifiers(child, src, out);
                }
            }
        }
    }
}

fn collect_binding_identifiers(node: Node<'_>, src: &str, out: &mut Vec<(Option<String>, String)>) {
    match node.kind() {
        "identifier" => out.push((None, node_text(node, src).to_string())),
        "object_pattern" => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if child.kind() == "shorthand_property_identifier_pattern" {
                    let s = node_text(child, src).to_string();
                    out.push((Some(s.clone()), s));
                } else if child.kind() == "pair_pattern" {
                    let key = child
                        .child_by_field_name("key")
                        .map(|n| node_text(n, src).to_string());
                    if let Some(val) = child.child_by_field_name("value") {
                        out.push((key, node_text(val, src).to_string()));
                    }
                }
            }
        }
        _ => {}
    }
}

fn register_module_aliases(
    mod_name: &str,
    names: &[(Option<String>, String)],
    imports: &mut TsImports,
) {
    match mod_name {
        "jsonwebtoken" => {
            imports.has_jsonwebtoken = true;
            for (orig, local) in names {
                if matches!(orig.as_deref(), Some("sign" | "verify")) {
                    imports.jwt_fn_aliases.insert(local.clone());
                } else {
                    imports.jsonwebtoken_aliases.insert(local.clone());
                }
            }
        }
        "jose" => {
            imports.has_jose = true;
            for (_, local) in names {
                imports.jose_aliases.insert(local.clone());
            }
        }
        "tls" | "node:tls" | "https" | "node:https" => {
            imports.has_tls = true;
            for (_, local) in names {
                imports.tls_aliases.insert(local.clone());
            }
        }
        "crypto" | "node:crypto" => {
            imports.has_crypto = true;
            for (_, local) in names {
                imports.crypto_aliases.insert(local.clone());
            }
        }
        m if m.starts_with("drizzle-orm") => {
            imports.has_drizzle = true;
            for (orig, local) in names {
                let real = orig.as_deref().unwrap_or(local.as_str());
                if matches!(real, "pgTable" | "mysqlTable" | "sqliteTable") {
                    imports.drizzle_table_fns.insert(local.clone());
                } else if DRIZZLE_COLUMN_BUILDERS.contains(&real) {
                    imports
                        .drizzle_col_fns
                        .insert(local.clone(), real.to_string());
                }
            }
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_ts_node(
    node: Node<'_>,
    rel_path: &str,
    src: &str,
    lang: Language,
    imports: &TsImports,
    consts: &HashMap<String, String>,
    seen_drafts: &mut HashSet<(u32, &'static str)>,
    store: &mut FactStore,
) {
    if matches!(
        node.kind(),
        "string" | "template_string" | "identifier" | "comment"
    ) {
        let txt = node_text(node, src);
        if let Some(draft) = detect_obsolete_draft(txt) {
            let line = (node.start_position().row + 1) as u32;
            if seen_drafts.insert((line, draft)) {
                store.cryptos.push(CryptoFact {
                    language: lang,
                    library: "ast".to_string(),
                    api_symbol: "obsolete_draft_reference".to_string(),
                    algorithm: draft.to_string(),
                    purpose: CryptoPurpose::KeyExchange,
                    is_explicit_pin: true,
                    is_obsolete_draft: true,
                    enclosing_symbol: None,
                    span: span_for_node(rel_path, node),
                });
            }
        }
    }

    if node.kind() == "call_expression" {
        inspect_ts_call(node, rel_path, src, lang, imports, consts, store);
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_ts_node(
            child,
            rel_path,
            src,
            lang,
            imports,
            consts,
            seen_drafts,
            store,
        );
    }
}

fn inspect_ts_call(
    call_node: Node<'_>,
    rel_path: &str,
    src: &str,
    lang: Language,
    imports: &TsImports,
    consts: &HashMap<String, String>,
    store: &mut FactStore,
) {
    let Some(fn_node) = call_node.child_by_field_name("function") else {
        return;
    };
    let Some(args_node) = call_node.child_by_field_name("arguments") else {
        return;
    };

    let fn_text = node_text(fn_node, src).trim();
    let args = collect_named_args(args_node);

    // 1. Drizzle ORM table definitions -> SchemaFact
    if imports.has_drizzle
        && (imports.drizzle_table_fns.contains(fn_text)
            || matches!(fn_text, "pgTable" | "mysqlTable" | "sqliteTable"))
    {
        extract_drizzle_table(rel_path, src, &args, imports, store);
        return;
    }

    // Split `obj.method` if member expression
    let (obj_name, method_name) = if let Some((o, m)) = fn_text.rsplit_once('.') {
        (Some(o.trim()), m.trim())
    } else {
        (None, fn_text)
    };

    // 2. jsonwebtoken
    if imports.has_jsonwebtoken
        && ((obj_name.is_some_and(|o| imports.jsonwebtoken_aliases.contains(o))
            && matches!(method_name, "sign" | "verify"))
            || imports.jwt_fn_aliases.contains(method_name))
    {
        let alg = extract_alg_from_args(&args, src, consts);
        if let Some(alg_val) = alg {
            if is_asymmetric_jwt_alg(&alg_val) {
                store.cryptos.push(CryptoFact {
                    language: lang,
                    library: "jsonwebtoken".to_string(),
                    api_symbol: fn_text.to_string(),
                    algorithm: alg_val,
                    purpose: CryptoPurpose::SignatureEphemeralToken,
                    is_explicit_pin: true,
                    is_obsolete_draft: false,
                    enclosing_symbol: None,
                    span: span_for_node(rel_path, call_node),
                });
            }
        } else if args.len() >= 2 {
            // Check if key variable name strongly suggests RSA/private key when algorithm omitted.
            let key_arg = node_text(args[1], src).to_ascii_lowercase();
            if key_arg.contains("rsa") || key_arg.contains("private") || key_arg.contains("pem") {
                store.cryptos.push(CryptoFact {
                    language: lang,
                    library: "jsonwebtoken".to_string(),
                    api_symbol: fn_text.to_string(),
                    algorithm: "RS256".to_string(),
                    purpose: CryptoPurpose::SignatureEphemeralToken,
                    is_explicit_pin: false,
                    is_obsolete_draft: false,
                    enclosing_symbol: None,
                    span: span_for_node(rel_path, call_node),
                });
            }
        }
        return;
    }

    // 3. jose (`setProtectedHeader({ alg })`, `jwtVerify`, `importSPKI`)
    if imports.has_jose
        && (matches!(
            method_name,
            "setProtectedHeader" | "jwtVerify" | "importSPKI" | "importPKCS8"
        ) || imports.jose_aliases.contains(method_name))
        && let Some(alg_val) = extract_alg_from_args(&args, src, consts).or_else(|| {
            args.get(1)
                .and_then(|n| resolve_string_or_const(*n, src, consts))
        })
        && is_asymmetric_jwt_alg(&alg_val)
    {
        store.cryptos.push(CryptoFact {
            language: lang,
            library: "jose".to_string(),
            api_symbol: fn_text.to_string(),
            algorithm: alg_val,
            purpose: CryptoPurpose::SignatureEphemeralToken,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            enclosing_symbol: None,
            span: span_for_node(rel_path, call_node),
        });
        return;
    }

    // 4. node:tls / node:https (`createServer`, `connect`)
    if imports.has_tls
        && obj_name.is_some_and(|o| imports.tls_aliases.contains(o))
        && matches!(
            method_name,
            "createServer" | "connect" | "createSecureContext"
        )
    {
        let mut emitted_pin = false;
        if let Some(opts) = args.first()
            && opts.kind() == "object"
        {
            if let Some(curve) = extract_object_prop_value(*opts, "ecdhCurve", src, consts) {
                store.cryptos.push(CryptoFact {
                    language: lang,
                    library: "node:tls".to_string(),
                    api_symbol: format!("{fn_text}.ecdhCurve"),
                    algorithm: curve,
                    purpose: CryptoPurpose::KeyExchange,
                    is_explicit_pin: true,
                    is_obsolete_draft: false,
                    enclosing_symbol: None,
                    span: span_for_node(rel_path, *opts),
                });
                emitted_pin = true;
            }
            if let Some(max_v) = extract_object_prop_value(*opts, "maxVersion", src, consts) {
                store.cryptos.push(CryptoFact {
                    language: lang,
                    library: "node:tls".to_string(),
                    api_symbol: format!("{fn_text}.maxVersion"),
                    algorithm: max_v,
                    purpose: CryptoPurpose::ProtocolConfig,
                    is_explicit_pin: true,
                    is_obsolete_draft: false,
                    enclosing_symbol: None,
                    span: span_for_node(rel_path, *opts),
                });
            }
            if let Some(min_v) = extract_object_prop_value(*opts, "minVersion", src, consts) {
                store.cryptos.push(CryptoFact {
                    language: lang,
                    library: "node:tls".to_string(),
                    api_symbol: format!("{fn_text}.minVersion"),
                    algorithm: min_v,
                    purpose: CryptoPurpose::ProtocolConfig,
                    is_explicit_pin: true,
                    is_obsolete_draft: false,
                    enclosing_symbol: None,
                    span: span_for_node(rel_path, *opts),
                });
            }
        }
        if !emitted_pin {
            store.cryptos.push(CryptoFact {
                language: lang,
                library: "node:tls".to_string(),
                api_symbol: fn_text.to_string(),
                algorithm: "default".to_string(),
                purpose: CryptoPurpose::KeyExchange,
                is_explicit_pin: false,
                is_obsolete_draft: false,
                enclosing_symbol: None,
                span: span_for_node(rel_path, call_node),
            });
        }
        return;
    }

    // 5. node:crypto (`generateKeyPair`, `createSign`, `createCipheriv`)
    if imports.has_crypto
        && obj_name.is_some_and(|o| imports.crypto_aliases.contains(o))
        && matches!(
            method_name,
            "generateKeyPair" | "generateKeyPairSync" | "createSign" | "createCipheriv"
        )
        && let Some(first) = args.first()
        && let Some(alg) = resolve_string_or_const(*first, src, consts)
    {
        let purpose = if method_name == "createCipheriv" {
            CryptoPurpose::DataEncryption
        } else {
            CryptoPurpose::SignatureLongLived
        };
        store.cryptos.push(CryptoFact {
            language: lang,
            library: "node:crypto".to_string(),
            api_symbol: fn_text.to_string(),
            algorithm: alg,
            purpose,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            enclosing_symbol: None,
            span: span_for_node(rel_path, call_node),
        });
        return;
    }

    // 6. Browser response cookies (`res.cookie`, `setCookie`, `cookies().set`, `jar.set`, `setHeader('Set-Cookie', ...)`)
    inspect_ts_cookie_call(
        call_node,
        fn_text,
        obj_name,
        method_name,
        &args,
        rel_path,
        src,
        lang,
        imports,
        consts,
        store,
    );
}

fn is_cookies_factory_expr(node: Node<'_>, src: &str) -> bool {
    let target = if node.kind() == "await_expression" {
        node.named_child(0).unwrap_or(node)
    } else {
        node
    };
    if target.kind() == "call_expression"
        && let Some(fn_node) = target.child_by_field_name("function")
    {
        return node_text(fn_node, src).trim() == "cookies";
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn inspect_ts_cookie_call(
    call_node: Node<'_>,
    fn_text: &str,
    obj_name: Option<&str>,
    method_name: &str,
    args: &[Node<'_>],
    rel_path: &str,
    src: &str,
    lang: Language,
    imports: &TsImports,
    consts: &HashMap<String, String>,
    store: &mut FactStore,
) {
    let mut cookie_name: Option<String> = None;
    let mut val_expr = String::new();
    let mut matched = false;

    let is_cookie_jar_set = method_name == "set"
        && (fn_text.to_ascii_lowercase().contains("cookie")
            || obj_name.is_some_and(|o| imports.cookie_store_aliases.contains(o)));

    if matches!(method_name, "cookie" | "setCookie") && !args.is_empty() {
        if args[0].kind() == "object" {
            cookie_name = extract_object_prop_value(args[0], "name", src, consts);
            val_expr = extract_raw_object_prop(args[0], "value", src).unwrap_or_default();
            matched = true;
        } else if args.len() >= 3
            && (method_name == "setCookie"
                || (resolve_string_or_const(args[0], src, consts).is_none()
                    && resolve_string_or_const(args[1], src, consts).is_some()))
        {
            // Hono-style `setCookie(c, name, val, ...)` (even when `name` is dynamic like `getCookieName()`).
            cookie_name = resolve_string_or_const(args[1], src, consts);
            val_expr = node_text(args[2], src).to_string();
            matched = true;
        } else if args.len() >= 2 {
            cookie_name = resolve_string_or_const(args[0], src, consts);
            val_expr = node_text(args[1], src).to_string();
            matched = true;
        }
    } else if is_cookie_jar_set && !args.is_empty() {
        if args[0].kind() == "object" {
            cookie_name = extract_object_prop_value(args[0], "name", src, consts);
            val_expr = extract_raw_object_prop(args[0], "value", src).unwrap_or_default();
            matched = true;
        } else if args.len() >= 2 {
            cookie_name = resolve_string_or_const(args[0], src, consts);
            val_expr = node_text(args[1], src).to_string();
            matched = true;
        }
    } else if matches!(method_name, "setHeader" | "append" | "set")
        && args.len() >= 2
        && resolve_string_or_const(args[0], src, consts)
            .is_some_and(|h| h.eq_ignore_ascii_case("set-cookie"))
    {
        let raw_val = node_text(args[1], src);
        val_expr = raw_val.to_string();
        if let Some(resolved) = resolve_string_or_const(args[1], src, consts)
            && let Some((lhs, _)) = resolved.split_once('=')
        {
            let trimmed = lhs.trim();
            if !trimmed.is_empty() {
                cookie_name = Some(trimmed.to_string());
            }
        }
        matched = true;
    }

    if matched
        && let Some(is_explicit) = classify_cookie_token_signal(cookie_name.as_deref(), &val_expr)
    {
        store.cookies.push(CookieFact {
            language: lang,
            api_symbol: fn_text.to_string(),
            cookie_name,
            is_explicit_jwt_cookie: is_explicit,
            span: span_for_node(rel_path, call_node),
        });
    }
}

/// Drizzle column builders whose declared length bounds a stored artifact.
const DRIZZLE_COLUMN_BUILDERS: &[&str] = &["varchar", "char", "text", "binary", "varbinary"];

fn extract_drizzle_table(
    rel_path: &str,
    src: &str,
    args: &[Node<'_>],
    imports: &TsImports,
    store: &mut FactStore,
) {
    let Some(table_node) = args.first() else {
        return;
    };
    let Some(cols_obj) = args.get(1) else {
        return;
    };
    if cols_obj.kind() != "object" {
        return;
    }
    let table_name = unquote_string(node_text(*table_node, src));

    let mut cursor = cols_obj.walk();
    for child in cols_obj.named_children(&mut cursor) {
        if child.kind() != "pair" {
            continue;
        }
        let Some(val) = child.child_by_field_name("value") else {
            continue;
        };
        if let Some((col_name, declared_type, max_length, storage)) =
            parse_drizzle_column_call(val, src, imports)
            && let Some((hint, confidence)) = classify_crypto_column(&col_name, &table_name)
        {
            store.schemas.push(SchemaFact {
                source: SchemaSource::DrizzleTs,
                table_name: table_name.clone(),
                column_name: col_name,
                artifact_hint: hint,
                confidence,
                storage,
                declared_type,
                max_length,
                span: span_for_node(rel_path, child),
            });
        }
    }
}

fn parse_drizzle_column_call(
    node: Node<'_>,
    src: &str,
    imports: &TsImports,
) -> Option<(String, String, Option<usize>, ColumnStorage)> {
    if node.kind() != "call_expression" {
        return None;
    }
    let fn_node = node.child_by_field_name("function")?;
    let fn_name = node_text(fn_node, src).trim();
    let method = match imports.drizzle_col_fns.get(fn_name) {
        Some(real) => real.as_str(),
        None => fn_name.rsplit('.').next().unwrap_or(fn_name),
    };
    if !DRIZZLE_COLUMN_BUILDERS.contains(&method) {
        return None;
    }
    let storage = if matches!(method, "binary" | "varbinary") {
        ColumnStorage::Binary
    } else {
        ColumnStorage::Text
    };

    let args_node = node.child_by_field_name("arguments")?;
    let args = collect_named_args(args_node);
    let col_node = args.first()?;
    let col_name = unquote_string(node_text(*col_node, src));

    if method == "text" {
        return Some((col_name, "text".to_string(), None, storage));
    }

    let mut max_len = None;
    if let Some(opts) = args.get(1)
        && opts.kind() == "object"
        && let Some(len_str) = extract_raw_object_prop(*opts, "length", src)
    {
        max_len = len_str.trim().parse::<usize>().ok();
    }
    let declared = match max_len {
        Some(n) => format!("{method}({n})"),
        None => method.to_string(),
    };
    Some((col_name, declared, max_len, storage))
}

fn collect_named_args(args_node: Node<'_>) -> Vec<Node<'_>> {
    let mut cursor = args_node.walk();
    args_node.named_children(&mut cursor).collect()
}

fn extract_alg_from_args(
    args: &[Node<'_>],
    src: &str,
    consts: &HashMap<String, String>,
) -> Option<String> {
    for arg in args {
        if arg.kind() == "object" {
            if let Some(v) = extract_object_prop_value(*arg, "algorithm", src, consts) {
                return Some(v);
            }
            if let Some(v) = extract_object_prop_value(*arg, "alg", src, consts) {
                return Some(v);
            }
            if let Some(arr_node) = find_object_prop_node(*arg, "algorithms", src)
                && arr_node.kind() == "array"
            {
                let mut cursor = arr_node.walk();
                for item in arr_node.named_children(&mut cursor) {
                    if let Some(v) = resolve_string_or_const(item, src, consts) {
                        return Some(v);
                    }
                }
            }
        }
    }
    None
}

fn find_object_prop_node<'a>(obj: Node<'a>, prop_name: &str, src: &str) -> Option<Node<'a>> {
    let mut cursor = obj.walk();
    for child in obj.named_children(&mut cursor) {
        if child.kind() == "pair"
            && let Some(key) = child.child_by_field_name("key")
        {
            let k = unquote_string(node_text(key, src));
            if k == prop_name {
                return child.child_by_field_name("value");
            }
        }
    }
    None
}

fn extract_raw_object_prop(obj: Node<'_>, prop_name: &str, src: &str) -> Option<String> {
    let val = find_object_prop_node(obj, prop_name, src)?;
    Some(node_text(val, src).trim().to_string())
}

fn extract_object_prop_value(
    obj: Node<'_>,
    prop_name: &str,
    src: &str,
    consts: &HashMap<String, String>,
) -> Option<String> {
    let val = find_object_prop_node(obj, prop_name, src)?;
    resolve_string_or_const(val, src, consts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_jsonwebtoken_with_const_resolution_and_node_tls() {
        let ts = r#"
import jwt from 'jsonwebtoken';
import https from 'node:https';
import { pgTable, varchar } from 'drizzle-orm/pg-core';

const JWT_ALG = 'RS256';

export function issueToken(payload: object, key: string) {
  return jwt.sign(payload, key, { algorithm: JWT_ALG });
}

export const srv = https.createServer({ ecdhCurve: 'prime256v1' });

export const sessions = pgTable('sessions', {
  id: varchar('id', { length: 36 }),
  accessToken: varchar('access_token', { length: 256 }),
});
"#;
        let mut store = FactStore::default();
        extract(
            "src/auth.ts",
            ts.as_bytes(),
            FileKind::TypeScript,
            &mut store,
        );

        assert!(store.diagnostics.is_empty());
        assert_eq!(store.cryptos.len(), 2);
        assert_eq!(store.cryptos[0].library, "jsonwebtoken");
        assert_eq!(store.cryptos[0].algorithm, "RS256");
        assert_eq!(
            store.cryptos[0].purpose,
            CryptoPurpose::SignatureEphemeralToken
        );
        assert_eq!(store.cryptos[1].library, "node:tls");
        assert_eq!(store.cryptos[1].algorithm, "prime256v1");

        assert_eq!(store.schemas.len(), 1);
        assert_eq!(store.schemas[0].source, SchemaSource::DrizzleTs);
        assert_eq!(store.schemas[0].column_name, "access_token");
        assert_eq!(store.schemas[0].max_length, Some(256));
    }

    #[test]
    fn plain_crud_ts_produces_zero_crypto_findings() {
        let ts = r#"
export interface User { id: string; name: string; }
export function greet(u: User): string {
  return `Hello ${u.name}`;
}
"#;
        let mut store = FactStore::default();
        extract(
            "src/users.ts",
            ts.as_bytes(),
            FileKind::TypeScript,
            &mut store,
        );
        assert!(store.cryptos.is_empty());
        assert!(store.schemas.is_empty());
        assert!(store.diagnostics.is_empty());
    }

    #[test]
    fn syntax_error_ts_emits_diagnostic_without_panic() {
        let bad = "import jwt from 'jsonwebtoken'; const x = {";
        let mut store = FactStore::default();
        extract(
            "src/broken.ts",
            bad.as_bytes(),
            FileKind::TypeScript,
            &mut store,
        );
        assert_eq!(store.diagnostics.len(), 1);
        assert_eq!(store.diagnostics[0].kind, DiagnosticKind::ParseError);
    }

    #[test]
    fn extracts_jwt_browser_cookies_without_flagging_preferences() {
        let ts = r#"
import { cookies } from 'next/headers';

export async function handler(res: any, c: any, jwt: string, getCookieName: () => string) {
  res.cookie('access_token', jwt, { httpOnly: true });
  const jar = await cookies();
  jar.set('id_token', jwt);
  setCookie(c, getCookieName(), jwt);
  cookies().set('theme', 'dark');
  res.setHeader('Set-Cookie', 'csrf_token=abc; Path=/');
}
"#;
        let mut store = FactStore::default();
        extract(
            "src/bff.ts",
            ts.as_bytes(),
            FileKind::TypeScript,
            &mut store,
        );
        assert!(store.diagnostics.is_empty());
        assert_eq!(store.cookies.len(), 3);
        assert_eq!(
            store.cookies[0].cookie_name.as_deref(),
            Some("access_token")
        );
        assert_eq!(store.cookies[1].cookie_name.as_deref(), Some("id_token"));
        assert_eq!(store.cookies[2].api_symbol, "setCookie");
        assert!(store.cookies.iter().all(|c| c.is_explicit_jwt_cookie));
    }

    #[test]
    fn ts_flags_hybrid_draft_group_literal_as_obsolete_draft() {
        let positive = r#"
export const groups = ['X25519Kyber768Draft00', 'x25519'];
"#;
        let mut store = FactStore::default();
        extract(
            "src/groups.ts",
            positive.as_bytes(),
            FileKind::TypeScript,
            &mut store,
        );
        assert!(store.diagnostics.is_empty(), "{:?}", store.diagnostics);
        let drafts: Vec<_> = store
            .cryptos
            .iter()
            .filter(|c| c.is_obsolete_draft)
            .collect();
        assert_eq!(drafts.len(), 1, "{drafts:?}");
        assert_eq!(drafts[0].algorithm, "Kyber768");
        assert_eq!(drafts[0].span.start_line, 2);

        let negative = r#"
export const groups = ['X25519MLKEM768', 'x25519'];
export const kem = 'ML-KEM-768';
"#;
        let mut store = FactStore::default();
        extract(
            "src/groups.ts",
            negative.as_bytes(),
            FileKind::TypeScript,
            &mut store,
        );
        assert!(store.diagnostics.is_empty(), "{:?}", store.diagnostics);
        assert!(
            !store.cryptos.iter().any(|c| c.is_obsolete_draft),
            "{:?}",
            store.cryptos
        );
    }
}
