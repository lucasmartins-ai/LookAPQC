use std::collections::{HashMap, HashSet};

use tree_sitter::Node;

use crate::extractors::ast::{
    classify_cookie_token_signal, detect_obsolete_draft, is_asymmetric_jwt_alg, node_text,
    parse_tree, span_for_node, unquote_string,
};
use crate::model::{
    CookieFact, CryptoFact, CryptoPurpose, DiagnosticKind, FactStore, Language, ScanDiagnostic,
};

#[derive(Debug, Default)]
struct GoImports {
    tls_aliases: HashSet<String>,
    http_aliases: HashSet<String>,
    jwt_aliases: HashSet<String>,
    rsa_aliases: HashSet<String>,
    ecdsa_aliases: HashSet<String>,
    ed25519_aliases: HashSet<String>,
}

pub fn extract(rel_path: &str, bytes: &[u8], store: &mut FactStore) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        store.diagnostics.push(ScanDiagnostic {
            path: rel_path.to_string(),
            extractor: "ast_go".to_string(),
            kind: DiagnosticKind::UnsupportedEncoding,
            message: "Go file is not valid UTF-8".to_string(),
        });
        return;
    };

    let Some(tree) = parse_tree(
        rel_path,
        text,
        tree_sitter_go::LANGUAGE.into(),
        "ast_go",
        store,
    ) else {
        return;
    };

    let root = tree.root_node();
    let mut imports = GoImports::default();
    let mut consts: HashMap<String, String> = HashMap::new();
    let mut cookie_vars: HashMap<String, (Option<String>, String)> = HashMap::new();
    collect_go_imports_and_consts(root, text, &mut imports, &mut consts);
    collect_go_cookie_vars(root, text, &imports, &consts, &mut cookie_vars);

    let mut seen_drafts: HashSet<(u32, &'static str)> = HashSet::new();
    walk_go_node(
        root,
        rel_path,
        text,
        &imports,
        &consts,
        &cookie_vars,
        &mut seen_drafts,
        store,
    );
}

fn collect_go_imports_and_consts(
    node: Node<'_>,
    src: &str,
    imports: &mut GoImports,
    consts: &mut HashMap<String, String>,
) {
    match node.kind() {
        "import_spec" => {
            if let Some(path_node) = node.child_by_field_name("path") {
                let pkg_path = unquote_string(node_text(path_node, src));
                let alias = node
                    .child_by_field_name("name")
                    .map(|n| node_text(n, src).trim().to_string())
                    .unwrap_or_else(|| {
                        pkg_path.rsplit('/').next().unwrap_or(&pkg_path).to_string()
                    });
                match pkg_path.as_str() {
                    "crypto/tls" => {
                        imports.tls_aliases.insert(alias);
                    }
                    "net/http" => {
                        imports.http_aliases.insert(alias);
                    }
                    "crypto/rsa" => {
                        imports.rsa_aliases.insert(alias);
                    }
                    "crypto/ecdsa" => {
                        imports.ecdsa_aliases.insert(alias);
                    }
                    "crypto/ed25519" => {
                        imports.ed25519_aliases.insert(alias);
                    }
                    p if p.starts_with("github.com/golang-jwt/jwt") => {
                        let name = node
                            .child_by_field_name("name")
                            .map(|n| node_text(n, src).trim().to_string())
                            .unwrap_or_else(|| "jwt".to_string());
                        imports.jwt_aliases.insert(name);
                    }
                    _ => {}
                }
            }
        }
        "const_spec" => {
            if let (Some(name_node), Some(val_node)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("value"),
            ) {
                let val_txt = node_text(val_node, src).trim();
                if val_txt.starts_with('"') || val_txt.starts_with('`') {
                    consts.insert(
                        node_text(name_node, src).trim().to_string(),
                        unquote_string(val_txt),
                    );
                }
            }
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_go_imports_and_consts(child, src, imports, consts);
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_go_node(
    node: Node<'_>,
    rel_path: &str,
    src: &str,
    imports: &GoImports,
    consts: &HashMap<String, String>,
    cookie_vars: &HashMap<String, (Option<String>, String)>,
    seen_drafts: &mut HashSet<(u32, &'static str)>,
    store: &mut FactStore,
) {
    if matches!(
        node.kind(),
        "interpreted_string_literal" | "raw_string_literal" | "identifier" | "comment"
    ) {
        let txt = node_text(node, src);
        if let Some(draft) = detect_obsolete_draft(txt) {
            let line = (node.start_position().row + 1) as u32;
            if seen_drafts.insert((line, draft)) {
                store.cryptos.push(CryptoFact {
                    language: Language::Go,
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

    if node.kind() == "composite_literal" {
        inspect_go_composite_literal(node, rel_path, src, imports, store);
    } else if node.kind() == "call_expression" {
        inspect_go_call(node, rel_path, src, imports, consts, cookie_vars, store);
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_go_node(
            child,
            rel_path,
            src,
            imports,
            consts,
            cookie_vars,
            seen_drafts,
            store,
        );
    }
}

fn inspect_go_composite_literal(
    node: Node<'_>,
    rel_path: &str,
    src: &str,
    imports: &GoImports,
    store: &mut FactStore,
) {
    let Some(type_node) = node.child_by_field_name("type") else {
        return;
    };
    let type_text = node_text(type_node, src).trim();
    let Some((pkg, ty)) = type_text.split_once('.') else {
        return;
    };
    if ty != "Config" || !imports.tls_aliases.contains(pkg) {
        return;
    }

    let Some(body) = node.child_by_field_name("body") else {
        return;
    };

    let mut has_curve_pin = false;
    let mut cursor = body.walk();
    for child in body.named_children(&mut cursor) {
        if child.kind() != "keyed_element" {
            continue;
        }
        let mut inner = child.walk();
        let elems: Vec<Node<'_>> = child.named_children(&mut inner).collect();
        if elems.len() < 2 {
            continue;
        }
        let field_name = node_text(elems[0], src).trim();
        let val_text = node_text(elems[1], src).trim();

        match field_name {
            "CurvePreferences" => {
                has_curve_pin = true;
                let curves = extract_go_curve_ids(val_text);
                let alg = if curves.is_empty() {
                    val_text.to_string()
                } else {
                    curves.join(",")
                };
                store.cryptos.push(CryptoFact {
                    language: Language::Go,
                    library: "crypto/tls".to_string(),
                    api_symbol: "tls.Config.CurvePreferences".to_string(),
                    algorithm: alg,
                    purpose: CryptoPurpose::KeyExchange,
                    is_explicit_pin: true,
                    is_obsolete_draft: false,
                    enclosing_symbol: None,
                    span: span_for_node(rel_path, child),
                });
            }
            "MinVersion" | "MaxVersion" => {
                store.cryptos.push(CryptoFact {
                    language: Language::Go,
                    library: "crypto/tls".to_string(),
                    api_symbol: format!("tls.Config.{field_name}"),
                    algorithm: val_text.to_string(),
                    purpose: CryptoPurpose::ProtocolConfig,
                    is_explicit_pin: true,
                    is_obsolete_draft: false,
                    enclosing_symbol: None,
                    span: span_for_node(rel_path, child),
                });
            }
            _ => {}
        }
    }

    if !has_curve_pin {
        store.cryptos.push(CryptoFact {
            language: Language::Go,
            library: "crypto/tls".to_string(),
            api_symbol: "tls.Config".to_string(),
            algorithm: "default".to_string(),
            purpose: CryptoPurpose::KeyExchange,
            is_explicit_pin: false,
            is_obsolete_draft: false,
            enclosing_symbol: None,
            span: span_for_node(rel_path, node),
        });
    }
}

fn extract_go_curve_ids(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for curve in [
        "X25519MLKEM768",
        "CurveP256",
        "CurveP384",
        "CurveP521",
        "X25519",
    ] {
        if raw.contains(curve) {
            out.push(curve.to_string());
        }
    }
    out
}

fn inspect_go_call(
    node: Node<'_>,
    rel_path: &str,
    src: &str,
    imports: &GoImports,
    consts: &HashMap<String, String>,
    cookie_vars: &HashMap<String, (Option<String>, String)>,
    store: &mut FactStore,
) {
    let Some(fn_node) = node.child_by_field_name("function") else {
        return;
    };
    let fn_text = node_text(fn_node, src).trim();
    let Some((pkg, method)) = fn_text.split_once('.') else {
        return;
    };

    if imports.jwt_aliases.contains(pkg)
        && matches!(method, "NewWithClaims" | "New" | "GetSigningMethod")
        && let Some(args) = node.child_by_field_name("arguments")
    {
        let args_txt = node_text(args, src);
        if let Some(alg) = extract_go_jwt_method(args_txt, consts)
            && is_asymmetric_jwt_alg(&alg)
        {
            store.cryptos.push(CryptoFact {
                language: Language::Go,
                library: "golang-jwt".to_string(),
                api_symbol: fn_text.to_string(),
                algorithm: alg,
                purpose: CryptoPurpose::SignatureEphemeralToken,
                is_explicit_pin: true,
                is_obsolete_draft: false,
                enclosing_symbol: None,
                span: span_for_node(rel_path, node),
            });
        }
        return;
    }

    if imports.rsa_aliases.contains(pkg) && method == "GenerateKey" {
        store.cryptos.push(CryptoFact {
            language: Language::Go,
            library: "crypto/rsa".to_string(),
            api_symbol: fn_text.to_string(),
            algorithm: "RSA".to_string(),
            purpose: CryptoPurpose::SignatureLongLived,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            enclosing_symbol: None,
            span: span_for_node(rel_path, node),
        });
    } else if imports.ecdsa_aliases.contains(pkg) && method == "GenerateKey" {
        store.cryptos.push(CryptoFact {
            language: Language::Go,
            library: "crypto/ecdsa".to_string(),
            api_symbol: fn_text.to_string(),
            algorithm: "ECDSA".to_string(),
            purpose: CryptoPurpose::SignatureLongLived,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            enclosing_symbol: None,
            span: span_for_node(rel_path, node),
        });
    } else if imports.ed25519_aliases.contains(pkg) && method == "GenerateKey" {
        store.cryptos.push(CryptoFact {
            language: Language::Go,
            library: "crypto/ed25519".to_string(),
            api_symbol: fn_text.to_string(),
            algorithm: "Ed25519".to_string(),
            purpose: CryptoPurpose::SignatureLongLived,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            enclosing_symbol: None,
            span: span_for_node(rel_path, node),
        });
    } else if method == "SetCookie"
        && let Some(args) = node.child_by_field_name("arguments")
    {
        inspect_go_set_cookie(
            node,
            args,
            rel_path,
            src,
            fn_text,
            pkg,
            imports,
            consts,
            cookie_vars,
            store,
        );
    }
}

fn collect_go_cookie_vars(
    node: Node<'_>,
    src: &str,
    imports: &GoImports,
    consts: &HashMap<String, String>,
    cookie_vars: &mut HashMap<String, (Option<String>, String)>,
) {
    if matches!(node.kind(), "short_var_declaration" | "var_spec")
        && let (Some(left), Some(right)) = (
            node.child_by_field_name("left")
                .or_else(|| node.child_by_field_name("name")),
            node.child_by_field_name("right")
                .or_else(|| node.child_by_field_name("value")),
        )
    {
        let mut lc = left.walk();
        let mut rc = right.walk();
        let lhs_nodes: Vec<Node<'_>> = left.named_children(&mut lc).collect();
        let rhs_nodes: Vec<Node<'_>> = right.named_children(&mut rc).collect();
        if let (Some(l), Some(r)) = (
            lhs_nodes.first().or(Some(&left)),
            rhs_nodes.first().or(Some(&right)),
        ) && let Some(parsed) = extract_http_cookie_literal(*r, src, imports, consts)
        {
            let var_name = node_text(*l, src).trim().to_string();
            if !var_name.is_empty() {
                cookie_vars.insert(var_name, parsed);
            }
        }
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_go_cookie_vars(child, src, imports, consts, cookie_vars);
    }
}

fn extract_http_cookie_literal(
    expr: Node<'_>,
    src: &str,
    imports: &GoImports,
    consts: &HashMap<String, String>,
) -> Option<(Option<String>, String)> {
    let lit = if expr.kind() == "unary_expression" {
        expr.child_by_field_name("operand").unwrap_or(expr)
    } else {
        expr
    };
    if lit.kind() != "composite_literal" {
        return None;
    }
    let type_txt = lit
        .child_by_field_name("type")
        .map(|n| node_text(n, src).trim())
        .unwrap_or("");
    let is_http_cookie = type_txt
        .split_once('.')
        .is_some_and(|(pkg, ty)| ty == "Cookie" && imports.http_aliases.contains(pkg));
    if !is_http_cookie {
        return None;
    }

    let body = lit.child_by_field_name("body")?;
    let mut cookie_name: Option<String> = None;
    let mut val_expr = String::new();
    let mut inner = body.walk();
    for child in body.named_children(&mut inner) {
        if child.kind() != "keyed_element" {
            continue;
        }
        let mut kc = child.walk();
        let elems: Vec<Node<'_>> = child.named_children(&mut kc).collect();
        if elems.len() < 2 {
            continue;
        }
        let field = node_text(elems[0], src).trim();
        let val_txt = node_text(elems[1], src).trim();
        if field == "Name" {
            cookie_name = go_resolve_string_or_const(elems[1], src, consts);
        } else if field == "Value" {
            val_expr = val_txt.to_string();
        }
    }
    Some((cookie_name, val_expr))
}

#[allow(clippy::too_many_arguments)]
fn inspect_go_set_cookie(
    call_node: Node<'_>,
    args_node: Node<'_>,
    rel_path: &str,
    src: &str,
    fn_text: &str,
    pkg: &str,
    imports: &GoImports,
    consts: &HashMap<String, String>,
    cookie_vars: &HashMap<String, (Option<String>, String)>,
    store: &mut FactStore,
) {
    let mut cursor = args_node.walk();
    let args: Vec<Node<'_>> = args_node.named_children(&mut cursor).collect();

    let mut cookie_name: Option<String> = None;
    let mut val_expr = String::new();

    if imports.http_aliases.contains(pkg)
        && let Some(cookie_arg) = args.get(1)
    {
        if let Some((n, v)) = extract_http_cookie_literal(*cookie_arg, src, imports, consts) {
            cookie_name = n;
            val_expr = v;
        } else if let Some((n, v)) = cookie_vars.get(node_text(*cookie_arg, src).trim()) {
            cookie_name = n.clone();
            val_expr = v.clone();
        } else {
            val_expr = node_text(*cookie_arg, src).to_string();
        }
    } else if args.len() == 1 {
        // Echo style `c.SetCookie(&http.Cookie{...})` or `c.SetCookie(cookieVar)`
        if let Some((n, v)) = extract_http_cookie_literal(args[0], src, imports, consts) {
            cookie_name = n;
            val_expr = v;
        } else if let Some((n, v)) = cookie_vars.get(node_text(args[0], src).trim()) {
            cookie_name = n.clone();
            val_expr = v.clone();
        }
    } else if args.len() >= 2 {
        // Gin style `c.SetCookie(name, value, ...)`
        cookie_name = go_resolve_string_or_const(args[0], src, consts);
        val_expr = node_text(args[1], src).to_string();
    }

    if let Some(is_explicit) = classify_cookie_token_signal(cookie_name.as_deref(), &val_expr) {
        store.cookies.push(CookieFact {
            language: Language::Go,
            api_symbol: fn_text.to_string(),
            cookie_name,
            is_explicit_jwt_cookie: is_explicit,
            span: span_for_node(rel_path, call_node),
        });
    }
}

fn go_resolve_string_or_const(
    node: Node<'_>,
    src: &str,
    consts: &HashMap<String, String>,
) -> Option<String> {
    let raw = node_text(node, src).trim();
    if raw.starts_with('"') || raw.starts_with('`') {
        Some(unquote_string(raw))
    } else {
        consts.get(raw).cloned()
    }
}

fn extract_go_jwt_method(args_txt: &str, consts: &HashMap<String, String>) -> Option<String> {
    for alg in [
        "SigningMethodRS256",
        "SigningMethodRS384",
        "SigningMethodRS512",
        "SigningMethodPS256",
        "SigningMethodES256",
        "SigningMethodES384",
        "SigningMethodES512",
        "SigningMethodEdDSA",
    ] {
        if args_txt.contains(alg) {
            return Some(alg.trim_start_matches("SigningMethod").to_string());
        }
    }
    for (k, v) in consts {
        if args_txt.contains(k) {
            return Some(v.clone());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_go_tls_pin_implicit_default_jwt_and_draft() {
        let go_src = r#"
package main

import (
    mytls "crypto/tls"
    "github.com/golang-jwt/jwt/v5"
)

func pinnedServer() *mytls.Config {
    return &mytls.Config{
        CurvePreferences: []mytls.CurveID{mytls.CurveP256},
    }
}

func defaultServer() *mytls.Config {
    return &mytls.Config{
        MinVersion: mytls.VersionTLS13,
    }
}

func token() {
    _ = jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{})
    _ = "Kyber768"
}
"#;
        let mut store = FactStore::default();
        extract("server.go", go_src.as_bytes(), &mut store);
        assert!(store.diagnostics.is_empty());

        assert!(store.cryptos.iter().any(|c| {
            c.library == "crypto/tls" && c.is_explicit_pin && c.algorithm == "CurveP256"
        }));
        assert!(store.cryptos.iter().any(|c| {
            c.library == "crypto/tls" && !c.is_explicit_pin && c.algorithm == "default"
        }));
        assert!(
            store
                .cryptos
                .iter()
                .any(|c| { c.library == "golang-jwt" && c.algorithm == "RS256" })
        );
        assert!(
            store
                .cryptos
                .iter()
                .any(|c| c.is_obsolete_draft && c.algorithm == "Kyber768")
        );
    }

    #[test]
    fn plain_go_http_handler_has_zero_crypto_facts() {
        let go_src = r#"
package main
import "net/http"
func health(w http.ResponseWriter, r *http.Request) {
    w.WriteHeader(200)
}
"#;
        let mut store = FactStore::default();
        extract("handler.go", go_src.as_bytes(), &mut store);
        assert!(store.cryptos.is_empty());
        assert!(store.diagnostics.is_empty());
    }

    #[test]
    fn extracts_go_net_http_jwt_cookie() {
        let go_src = r#"
package main
import "net/http"
func login(w http.ResponseWriter, c any, jwtSigned string) {
    http.SetCookie(w, &http.Cookie{Name: "access_token", Value: jwtSigned})
    localCookie := &http.Cookie{Name: "id_token", Value: jwtSigned}
    http.SetCookie(w, localCookie)
    c.SetCookie(&http.Cookie{Name: "session_jwt", Value: jwtSigned})
    http.SetCookie(w, &http.Cookie{Name: "theme", Value: "light"})
}
"#;
        let mut store = FactStore::default();
        extract("auth.go", go_src.as_bytes(), &mut store);
        assert_eq!(store.cookies.len(), 3);
        assert_eq!(
            store.cookies[0].cookie_name.as_deref(),
            Some("access_token")
        );
        assert_eq!(store.cookies[1].cookie_name.as_deref(), Some("id_token"));
        assert_eq!(store.cookies[2].cookie_name.as_deref(), Some("session_jwt"));
        assert!(store.cookies.iter().all(|c| c.is_explicit_jwt_cookie));
    }

    #[test]
    fn go_flags_hybrid_draft_group_literal_as_obsolete_draft() {
        let positive = r#"
package main

const group = "X25519Kyber768Draft00"
"#;
        let mut store = FactStore::default();
        extract("groups.go", positive.as_bytes(), &mut store);
        assert!(store.diagnostics.is_empty(), "{:?}", store.diagnostics);
        let drafts: Vec<_> = store
            .cryptos
            .iter()
            .filter(|c| c.is_obsolete_draft)
            .collect();
        assert_eq!(drafts.len(), 1, "{drafts:?}");
        assert_eq!(drafts[0].algorithm, "Kyber768");
        assert_eq!(drafts[0].span.start_line, 4);

        let negative = r#"
package main

const group = "X25519MLKEM768"
const kem = "ML-KEM-768"
"#;
        let mut store = FactStore::default();
        extract("groups.go", negative.as_bytes(), &mut store);
        assert!(store.diagnostics.is_empty(), "{:?}", store.diagnostics);
        assert!(
            !store.cryptos.iter().any(|c| c.is_obsolete_draft),
            "{:?}",
            store.cryptos
        );
    }
}
