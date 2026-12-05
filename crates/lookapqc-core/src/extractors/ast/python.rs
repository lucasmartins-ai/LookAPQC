use std::collections::{HashMap, HashSet};

use tree_sitter::Node;

use crate::extractors::ast::{
    classify_cookie_token_signal, detect_obsolete_draft, is_asymmetric_jwt_alg, node_text,
    parse_tree, resolve_string_or_const, span_for_node, unquote_string,
};
use crate::model::{
    CookieFact, CryptoFact, CryptoPurpose, DiagnosticKind, FactStore, Language, ScanDiagnostic,
};

#[derive(Debug, Default)]
struct PyImports {
    ssl_aliases: HashSet<String>,
    jwt_aliases: HashSet<String>,
    jwt_fn_aliases: HashSet<String>,
    cryptography_rsa: HashSet<String>,
    cryptography_ec: HashSet<String>,
    pycryptodome_rsa: HashSet<String>,
}

pub fn extract(rel_path: &str, bytes: &[u8], store: &mut FactStore) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        store.diagnostics.push(ScanDiagnostic {
            path: rel_path.to_string(),
            extractor: "ast_python".to_string(),
            kind: DiagnosticKind::UnsupportedEncoding,
            message: "Python file is not valid UTF-8".to_string(),
        });
        return;
    };

    let Some(tree) = parse_tree(
        rel_path,
        text,
        tree_sitter_python::LANGUAGE.into(),
        "ast_python",
        store,
    ) else {
        return;
    };

    let root = tree.root_node();
    let mut imports = PyImports::default();
    let mut consts: HashMap<String, String> = HashMap::new();
    collect_py_imports_and_consts(root, text, &mut imports, &mut consts);

    let mut seen_drafts: HashSet<(u32, &'static str)> = HashSet::new();
    walk_py_node(
        root,
        rel_path,
        text,
        &imports,
        &consts,
        &mut seen_drafts,
        store,
    );
}

fn collect_py_imports_and_consts(
    node: Node<'_>,
    src: &str,
    imports: &mut PyImports,
    consts: &mut HashMap<String, String>,
) {
    match node.kind() {
        "import_statement" => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                match child.kind() {
                    "dotted_name" => {
                        let name = node_text(child, src).trim();
                        register_py_import(name, name, imports);
                    }
                    "aliased_import" => {
                        if let (Some(orig), Some(alias)) = (
                            child.child_by_field_name("name"),
                            child.child_by_field_name("alias"),
                        ) {
                            register_py_import(
                                node_text(orig, src).trim(),
                                node_text(alias, src).trim(),
                                imports,
                            );
                        }
                    }
                    _ => {}
                }
            }
        }
        "import_from_statement" => {
            if let Some(mod_node) = node.child_by_field_name("module_name") {
                let mod_name = node_text(mod_node, src).trim();
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    if child.id() == mod_node.id() {
                        continue;
                    }
                    let (orig, local) = match child.kind() {
                        "dotted_name" => {
                            let s = node_text(child, src).trim();
                            (s.to_string(), s.to_string())
                        }
                        "aliased_import" => {
                            let o = child
                                .child_by_field_name("name")
                                .map(|n| node_text(n, src).trim().to_string())
                                .unwrap_or_default();
                            let a = child
                                .child_by_field_name("alias")
                                .map(|n| node_text(n, src).trim().to_string())
                                .unwrap_or_else(|| o.clone());
                            (o, a)
                        }
                        _ => continue,
                    };

                    if mod_name == "jwt" && matches!(orig.as_str(), "encode" | "decode") {
                        imports.jwt_fn_aliases.insert(local);
                    } else if mod_name.starts_with("cryptography") {
                        if orig == "rsa" {
                            imports.cryptography_rsa.insert(local);
                        } else if orig == "ec" {
                            imports.cryptography_ec.insert(local);
                        }
                    } else if (mod_name.starts_with("Crypto.PublicKey")
                        || mod_name.starts_with("Cryptodome.PublicKey"))
                        && orig == "RSA"
                    {
                        imports.pycryptodome_rsa.insert(local);
                    }
                }
            }
        }
        "assignment" => {
            if let (Some(left), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) && left.kind() == "identifier"
                && right.kind() == "string"
            {
                consts.insert(
                    node_text(left, src).trim().to_string(),
                    unquote_string(node_text(right, src)),
                );
            }
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_py_imports_and_consts(child, src, imports, consts);
    }
}

fn register_py_import(orig: &str, alias: &str, imports: &mut PyImports) {
    match orig {
        "ssl" => {
            imports.ssl_aliases.insert(alias.to_string());
        }
        "jwt" => {
            imports.jwt_aliases.insert(alias.to_string());
        }
        _ => {}
    }
}

fn walk_py_node(
    node: Node<'_>,
    rel_path: &str,
    src: &str,
    imports: &PyImports,
    consts: &HashMap<String, String>,
    seen_drafts: &mut HashSet<(u32, &'static str)>,
    store: &mut FactStore,
) {
    if matches!(node.kind(), "string" | "identifier" | "comment") {
        let txt = node_text(node, src);
        if let Some(draft) = detect_obsolete_draft(txt) {
            let line = (node.start_position().row + 1) as u32;
            if seen_drafts.insert((line, draft)) {
                store.cryptos.push(CryptoFact {
                    language: Language::Python,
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

    if node.kind() == "call" {
        inspect_py_call(node, rel_path, src, imports, consts, store);
    } else if node.kind() == "assignment" {
        inspect_py_ssl_version_attr(node, rel_path, src, store);
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_py_node(child, rel_path, src, imports, consts, seen_drafts, store);
    }
}

fn inspect_py_call(
    node: Node<'_>,
    rel_path: &str,
    src: &str,
    imports: &PyImports,
    consts: &HashMap<String, String>,
    store: &mut FactStore,
) {
    let Some(fn_node) = node.child_by_field_name("function") else {
        return;
    };
    let Some(args_node) = node.child_by_field_name("arguments") else {
        return;
    };
    let fn_text = node_text(fn_node, src).trim();
    let (obj, method) = if let Some((o, m)) = fn_text.rsplit_once('.') {
        (Some(o.trim()), m.trim())
    } else {
        (None, fn_text)
    };

    // 1. PyJWT `jwt.encode` / `jwt.decode`
    if (obj.is_some_and(|o| imports.jwt_aliases.contains(o))
        && matches!(method, "encode" | "decode"))
        || imports.jwt_fn_aliases.contains(method)
    {
        if let Some(alg) = extract_py_jwt_alg(args_node, src, consts)
            && is_asymmetric_jwt_alg(&alg)
        {
            store.cryptos.push(CryptoFact {
                language: Language::Python,
                library: "PyJWT".to_string(),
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

    // 2. Python `ssl`
    if method == "set_ecdh_curve" {
        let mut cursor = args_node.walk();
        if let Some(first) = args_node.named_children(&mut cursor).next()
            && let Some(curve) = resolve_string_or_const(first, src, consts)
        {
            store.cryptos.push(CryptoFact {
                language: Language::Python,
                library: "ssl".to_string(),
                api_symbol: fn_text.to_string(),
                algorithm: curve,
                purpose: CryptoPurpose::KeyExchange,
                is_explicit_pin: true,
                is_obsolete_draft: false,
                enclosing_symbol: None,
                span: span_for_node(rel_path, node),
            });
        }
        return;
    }

    if obj.is_some_and(|o| imports.ssl_aliases.contains(o))
        && matches!(method, "SSLContext" | "create_default_context")
    {
        store.cryptos.push(CryptoFact {
            language: Language::Python,
            library: "ssl".to_string(),
            api_symbol: fn_text.to_string(),
            algorithm: "default".to_string(),
            purpose: CryptoPurpose::KeyExchange,
            is_explicit_pin: false,
            is_obsolete_draft: false,
            enclosing_symbol: None,
            span: span_for_node(rel_path, node),
        });
        return;
    }

    // 3. cryptography / PyCryptodome
    if obj.is_some_and(|o| imports.cryptography_rsa.contains(o)) && method == "generate_private_key"
    {
        store.cryptos.push(CryptoFact {
            language: Language::Python,
            library: "cryptography".to_string(),
            api_symbol: fn_text.to_string(),
            algorithm: "RSA".to_string(),
            purpose: CryptoPurpose::SignatureLongLived,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            enclosing_symbol: None,
            span: span_for_node(rel_path, node),
        });
    } else if obj.is_some_and(|o| imports.cryptography_ec.contains(o))
        && method == "generate_private_key"
    {
        store.cryptos.push(CryptoFact {
            language: Language::Python,
            library: "cryptography".to_string(),
            api_symbol: fn_text.to_string(),
            algorithm: "ECDSA".to_string(),
            purpose: CryptoPurpose::SignatureLongLived,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            enclosing_symbol: None,
            span: span_for_node(rel_path, node),
        });
    } else if obj.is_some_and(|o| imports.pycryptodome_rsa.contains(o)) && method == "generate" {
        store.cryptos.push(CryptoFact {
            language: Language::Python,
            library: "pycryptodome".to_string(),
            api_symbol: fn_text.to_string(),
            algorithm: "RSA".to_string(),
            purpose: CryptoPurpose::SignatureLongLived,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            enclosing_symbol: None,
            span: span_for_node(rel_path, node),
        });
    } else if method == "set_cookie" {
        let mut positional = Vec::new();
        let mut cookie_name: Option<String> = None;
        let mut val_expr = String::new();
        let mut cursor = args_node.walk();
        for child in args_node.named_children(&mut cursor) {
            if child.kind() == "keyword_argument" {
                if let (Some(k), Some(v)) = (
                    child.child_by_field_name("name"),
                    child.child_by_field_name("value"),
                ) {
                    let k_name = node_text(k, src).trim();
                    if k_name == "key" || k_name == "name" {
                        cookie_name = resolve_string_or_const(v, src, consts);
                    } else if k_name == "value" {
                        val_expr = node_text(v, src).to_string();
                    }
                }
            } else {
                positional.push(child);
            }
        }
        if cookie_name.is_none()
            && let Some(first) = positional.first()
        {
            cookie_name = resolve_string_or_const(*first, src, consts);
        }
        if val_expr.is_empty()
            && let Some(second) = positional.get(1)
        {
            val_expr = node_text(*second, src).to_string();
        }
        if let Some(is_explicit) = classify_cookie_token_signal(cookie_name.as_deref(), &val_expr) {
            store.cookies.push(CookieFact {
                language: Language::Python,
                api_symbol: fn_text.to_string(),
                cookie_name,
                is_explicit_jwt_cookie: is_explicit,
                span: span_for_node(rel_path, node),
            });
        }
    }
}

fn inspect_py_ssl_version_attr(node: Node<'_>, rel_path: &str, src: &str, store: &mut FactStore) {
    let (Some(left), Some(right)) = (
        node.child_by_field_name("left"),
        node.child_by_field_name("right"),
    ) else {
        return;
    };
    let left_txt = node_text(left, src).trim();
    if left_txt.ends_with(".minimum_version") || left_txt.ends_with(".maximum_version") {
        let right_txt = node_text(right, src).trim();
        let attr = left_txt.rsplit('.').next().unwrap_or(left_txt);
        store.cryptos.push(CryptoFact {
            language: Language::Python,
            library: "ssl".to_string(),
            api_symbol: format!("SSLContext.{attr}"),
            algorithm: right_txt.to_string(),
            purpose: CryptoPurpose::ProtocolConfig,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            enclosing_symbol: None,
            span: span_for_node(rel_path, node),
        });
    }
}

fn extract_py_jwt_alg(
    args_node: Node<'_>,
    src: &str,
    consts: &HashMap<String, String>,
) -> Option<String> {
    let mut cursor = args_node.walk();
    for child in args_node.named_children(&mut cursor) {
        if child.kind() == "keyword_argument"
            && let (Some(k), Some(v)) = (
                child.child_by_field_name("name"),
                child.child_by_field_name("value"),
            )
        {
            let k_name = node_text(k, src).trim();
            if k_name == "algorithm" {
                return resolve_string_or_const(v, src, consts);
            }
            if k_name == "algorithms" && v.kind() == "list" {
                let mut lc = v.walk();
                if let Some(first) = v.named_children(&mut lc).next() {
                    return resolve_string_or_const(first, src, consts);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_pyjwt_ssl_pin_and_cryptography() {
        let py = r#"
import ssl
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

JWT_ALG = "RS256"

def create_token(payload, key):
    return jwt.encode(payload, key, algorithm=JWT_ALG)

def tls_ctx():
    ctx = ssl.create_default_context()
    ctx.set_ecdh_curve("prime256v1")
    return ctx

def gen_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)
"#;
        let mut store = FactStore::default();
        extract("app.py", py.as_bytes(), &mut store);
        assert!(store.diagnostics.is_empty());

        assert!(
            store
                .cryptos
                .iter()
                .any(|c| c.library == "PyJWT" && c.algorithm == "RS256")
        );
        assert!(
            store
                .cryptos
                .iter()
                .any(|c| c.library == "ssl" && c.is_explicit_pin && c.algorithm == "prime256v1")
        );
        assert!(
            store
                .cryptos
                .iter()
                .any(|c| c.library == "cryptography" && c.algorithm == "RSA")
        );
    }

    #[test]
    fn plain_python_fastapi_produces_zero_crypto_facts() {
        let py = r#"
def add(a: int, b: int) -> int:
    return a + b
"#;
        let mut store = FactStore::default();
        extract("math_utils.py", py.as_bytes(), &mut store);
        assert!(store.cryptos.is_empty());
        assert!(store.diagnostics.is_empty());
    }

    #[test]
    fn extracts_python_set_cookie_jwt() {
        let py = r#"
def login(resp, self_handler, jwt_token):
    resp.set_cookie(key="id_token", value=jwt_token, httponly=True)
    self_handler.set_cookie(name="access_token", value=jwt_token)
    resp.set_cookie("locale", "en-US")
"#;
        let mut store = FactStore::default();
        extract("auth.py", py.as_bytes(), &mut store);
        assert_eq!(store.cookies.len(), 2);
        assert_eq!(store.cookies[0].cookie_name.as_deref(), Some("id_token"));
        assert_eq!(
            store.cookies[1].cookie_name.as_deref(),
            Some("access_token")
        );
        assert!(store.cookies.iter().all(|c| c.is_explicit_jwt_cookie));
    }

    #[test]
    fn python_flags_hybrid_draft_group_literal_as_obsolete_draft() {
        let positive = r#"
GROUPS = ["X25519Kyber768Draft00", "x25519"]
"#;
        let mut store = FactStore::default();
        extract("groups.py", positive.as_bytes(), &mut store);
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
GROUPS = ["X25519MLKEM768", "x25519"]
KEM = "ML-KEM-768"
"#;
        let mut store = FactStore::default();
        extract("groups.py", negative.as_bytes(), &mut store);
        assert!(store.diagnostics.is_empty(), "{:?}", store.diagnostics);
        assert!(
            !store.cryptos.iter().any(|c| c.is_obsolete_draft),
            "{:?}",
            store.cryptos
        );
    }
}
