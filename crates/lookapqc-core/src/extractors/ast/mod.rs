pub mod csharp;
pub mod go;
pub mod jvm;
pub mod python;
pub mod ts_js;

use std::collections::HashMap;

use tree_sitter::{Node, Parser, Tree};

use crate::model::{DiagnosticKind, FactStore, ScanDiagnostic, SourceSpan};

/// Parses source text with the given `tree-sitter` language without panicking.
/// Records a `ScanDiagnostic` if the parser fails or detects syntax errors.
pub fn parse_tree(
    rel_path: &str,
    text: &str,
    language: tree_sitter::Language,
    extractor_name: &str,
    store: &mut FactStore,
) -> Option<Tree> {
    let mut parser = Parser::new();
    if let Err(err) = parser.set_language(&language) {
        store.diagnostics.push(ScanDiagnostic {
            path: rel_path.to_string(),
            extractor: extractor_name.to_string(),
            kind: DiagnosticKind::ParseError,
            message: format!("failed to configure tree-sitter language: {err}"),
        });
        return None;
    }

    let Some(tree) = parser.parse(text, None) else {
        store.diagnostics.push(ScanDiagnostic {
            path: rel_path.to_string(),
            extractor: extractor_name.to_string(),
            kind: DiagnosticKind::ParseError,
            message: "tree-sitter failed to produce syntax tree".to_string(),
        });
        return None;
    };

    if tree.root_node().has_error() {
        store.diagnostics.push(ScanDiagnostic {
            path: rel_path.to_string(),
            extractor: extractor_name.to_string(),
            kind: DiagnosticKind::ParseError,
            message: "syntax error detected while parsing AST".to_string(),
        });
    }

    Some(tree)
}

pub fn node_text<'a>(node: Node<'_>, src: &'a str) -> &'a str {
    node.utf8_text(src.as_bytes()).unwrap_or("")
}

pub fn span_for_node(rel_path: &str, node: Node<'_>) -> SourceSpan {
    let start = node.start_position();
    let end = node.end_position();
    SourceSpan::new(
        rel_path,
        (start.row + 1) as u32,
        (end.row + 1) as u32,
        (start.column + 1) as u32,
        (end.column + 1) as u32,
    )
}

pub fn unquote_string(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 {
        let first = trimmed.as_bytes()[0];
        let last = trimmed.as_bytes()[trimmed.len() - 1];
        if (first == b'"' && last == b'"')
            || (first == b'\'' && last == b'\'')
            || (first == b'`' && last == b'`')
        {
            return trimmed[1..trimmed.len() - 1].to_string();
        }
    }
    trimmed.to_string()
}

pub fn resolve_string_or_const(
    node: Node<'_>,
    src: &str,
    consts: &HashMap<String, String>,
) -> Option<String> {
    let raw = node_text(node, src).trim();
    if raw.is_empty() {
        return None;
    }
    if (raw.starts_with('"') && raw.ends_with('"'))
        || (raw.starts_with('\'') && raw.ends_with('\''))
        || (raw.starts_with('`') && raw.ends_with('`'))
    {
        return Some(unquote_string(raw));
    }
    consts.get(raw).cloned()
}

/// Detects pre-standard NIST round-3/draft PQC algorithm identifiers.
pub fn detect_obsolete_draft(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    let candidates: &[(&str, &str)] = &[
        ("kyber1024", "Kyber1024"),
        ("kyber768", "Kyber768"),
        ("kyber512", "Kyber512"),
        ("kyber", "Kyber"),
        ("dilithium5", "Dilithium5"),
        ("dilithium3", "Dilithium3"),
        ("dilithium2", "Dilithium2"),
        ("dilithium", "Dilithium"),
        ("sphincs+", "SPHINCS+"),
        ("sphincs", "SPHINCS"),
        ("falcon-1024", "Falcon-1024"),
        ("falcon1024", "Falcon1024"),
        ("falcon-512", "Falcon-512"),
        ("falcon512", "Falcon512"),
    ];

    for &(needle, canonical) in candidates {
        if has_word_boundary_match(&lower, needle) {
            return Some(canonical);
        }
    }
    None
}

fn has_word_boundary_match(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(needle) {
        let idx = start + rel;
        let end = idx + needle.len();
        let left_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphabetic();
        let right_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
        if left_ok && right_ok {
            return true;
        }
        start = idx + needle.len();
    }
    false
}

pub fn is_asymmetric_jwt_alg(alg: &str) -> bool {
    let upper = alg.to_ascii_uppercase();
    upper.starts_with("RS")
        || upper.starts_with("PS")
        || upper.starts_with("ES")
        || upper == "EDDSA"
        || upper.starts_with("ML-DSA")
}

pub fn is_pqc_alg(alg: &str) -> bool {
    let upper = alg.to_ascii_uppercase();
    upper.contains("ML-DSA")
        || upper.contains("ML-KEM")
        || upper.contains("MLKEM")
        || upper.contains("SLH-DSA")
}

/// Classifies an HTTP response cookie setter for `LPQC013` browser 4 KB checks.
/// Returns `Some(true)` when explicit JWT evidence appears in the value expression or an
/// unambiguous JWT cookie name, `Some(false)` for generic `session`/`auth`/`token`/`refresh_token`
/// cookies requiring a scoped asymmetric JWT (emitted as `SizeAdvisory`), and `None` for
/// non-JWT cookies (`csrf`, `theme`, `locale`, opaque IDs).
pub fn classify_cookie_token_signal(cookie_name: Option<&str>, value_expr: &str) -> Option<bool> {
    const NEGATIVE_SEGMENTS: &[&str] = &[
        "csrf",
        "xsrf",
        "theme",
        "locale",
        "lang",
        "language",
        "consent",
        "analytics",
        "sidebar",
        "fcm",
        "push",
        "captcha",
        "utm",
        "preferences",
        "prefs",
        "timezone",
        "tz",
        "currency",
    ];
    const EXPLICIT_VALUE_JWT_MARKERS: &[&str] = &[
        "jwt",
        "jws",
        "id_token",
        "idtoken",
        "access_token",
        "accesstoken",
        "session_jwt",
        "sessionjwt",
        "bearer",
    ];
    const UNAMBIGUOUS_JWT_COOKIE_NAMES: &[&str] = &[
        "jwt",
        "session_jwt",
        "sessionjwt",
        "id_token",
        "idtoken",
        "access_token",
        "accesstoken",
    ];
    const AMBIGUOUS_COOKIE_NAMES: &[&str] = &[
        "refresh_token",
        "refreshtoken",
        "auth_token",
        "authtoken",
        "session",
        "session_id",
        "sessionid",
        "auth",
        "token",
        "sid",
        "ssid",
    ];
    const OPAQUE_VALUE_MARKERS: &[&str] = &[
        "opaque",
        "session_id",
        "sessionid",
        "uuid",
        "random",
        "nanoid",
        "cuid",
    ];

    let name_lower = cookie_name.map(|n| n.trim().to_ascii_lowercase());
    let val_lower = value_expr.to_ascii_lowercase();

    if let Some(ref name) = name_lower
        && name
            .split(['_', '-', '.'])
            .any(|seg| matches!(seg, "csrf" | "xsrf"))
    {
        return None;
    }

    if EXPLICIT_VALUE_JWT_MARKERS
        .iter()
        .any(|m| val_lower.contains(m))
    {
        return Some(true);
    }

    if let Some(ref name) = name_lower {
        if name
            .split(['_', '-', '.'])
            .any(|seg| NEGATIVE_SEGMENTS.contains(&seg))
            || name == "device_token"
            || name == "device_id"
        {
            return None;
        }
        if UNAMBIGUOUS_JWT_COOKIE_NAMES
            .iter()
            .any(|m| name.contains(m))
        {
            return if OPAQUE_VALUE_MARKERS.iter().any(|m| val_lower.contains(m)) {
                None
            } else {
                Some(true)
            };
        }
        if AMBIGUOUS_COOKIE_NAMES
            .iter()
            .any(|m| name == m || name.split(['_', '-', '.']).any(|seg| seg == *m))
        {
            return if OPAQUE_VALUE_MARKERS.iter().any(|m| val_lower.contains(m)) {
                None
            } else {
                Some(false)
            };
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_signal_handles_device_access_token_and_opaque_refresh_token() {
        assert_eq!(
            classify_cookie_token_signal(Some("device_access_token"), "signedJwt"),
            Some(true)
        );
        assert_eq!(
            classify_cookie_token_signal(Some("device_token"), "fcmToken"),
            None
        );
        assert_eq!(
            classify_cookie_token_signal(Some("refresh_token"), "opaque_id"),
            None
        );
        assert_eq!(
            classify_cookie_token_signal(Some("refresh_token"), "refreshVal"),
            Some(false)
        );
    }

    /// Wave-1 grammar compatibility gate: every grammar must load into `tree-sitter = 0.25`
    /// and parse a small sample without error nodes.
    fn assert_parses_cleanly(language: tree_sitter::Language, sample: &str, name: &str) {
        let mut parser = Parser::new();
        parser
            .set_language(&language)
            .unwrap_or_else(|err| panic!("{name} grammar is ABI-incompatible: {err}"));
        let tree = parser
            .parse(sample, None)
            .unwrap_or_else(|| panic!("{name} grammar produced no tree"));
        assert!(
            !tree.root_node().has_error(),
            "{name} sample has syntax errors: {}",
            tree.root_node().to_sexp()
        );
    }

    #[test]
    fn wave1_java_grammar_is_compatible() {
        assert_parses_cleanly(
            tree_sitter_java::LANGUAGE.into(),
            "import java.security.KeyPairGenerator;\nclass A {\n  void f() throws Exception {\n    KeyPairGenerator.getInstance(\"RSA\");\n  }\n}\n",
            "java",
        );
    }

    #[test]
    fn wave1_kotlin_grammar_is_compatible() {
        assert_parses_cleanly(
            tree_sitter_kotlin_ng::LANGUAGE.into(),
            "import java.security.KeyPairGenerator\nconst val ALG = \"RSA\"\nfun f() {\n  KeyPairGenerator.getInstance(ALG)\n}\n",
            "kotlin",
        );
    }

    #[test]
    fn wave1_scala_grammar_is_compatible() {
        assert_parses_cleanly(
            tree_sitter_scala::LANGUAGE.into(),
            "import java.security.KeyPairGenerator\nobject A {\n  final val Alg = \"RSA\"\n  def f(): Unit = KeyPairGenerator.getInstance(Alg)\n}\n",
            "scala",
        );
    }

    #[test]
    fn wave1_csharp_grammar_is_compatible() {
        assert_parses_cleanly(
            tree_sitter_c_sharp::LANGUAGE.into(),
            "using System.Security.Cryptography;\nclass A {\n  void F() {\n    using var rsa = RSA.Create(2048);\n  }\n}\n",
            "csharp",
        );
    }
}
