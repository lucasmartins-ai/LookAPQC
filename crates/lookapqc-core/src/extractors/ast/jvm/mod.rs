//! Shared JCA/JSSE/JWT classifier tables, import tracking, and constant-resolution helpers
//! used by the Java, Kotlin, and Scala AST extractors.

pub mod java;
pub mod kotlin;
pub mod scala;

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use crate::compat::{CompatDb, CompatOwner};
use crate::extractors::schema::classify_crypto_column;
use crate::model::{ColumnStorage, CryptoPurpose, FactStore, SchemaFact, SchemaSource, SourceSpan};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JcaClassification {
    pub purpose: CryptoPurpose,
    pub algorithm: String,
    pub is_explicit_pin: bool,
    pub is_quantum_safe: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwtLibraryKind {
    Jjwt,
    Auth0,
    Nimbus,
    SpringSecurity,
}

impl JwtLibraryKind {
    pub fn canonical_library(self) -> &'static str {
        match self {
            Self::Jjwt => "io.jsonwebtoken:jjwt-api",
            Self::Auth0 => "com.auth0:java-jwt",
            Self::Nimbus => "com.nimbusds:nimbus-jose-jwt",
            Self::SpringSecurity => "org.springframework.security:spring-security-oauth2-jose",
        }
    }
}

/// Classifies a JCA/JSSE `getInstance(alg)` call for `KeyPairGenerator`, `Signature`,
/// `KeyAgreement`, `KEM`, `Cipher`, and `SSLContext`. Returns `None` for unknown classes
/// or unknown/untracked algorithms.
pub fn classify_jca(class_name: &str, alg_literal: &str) -> Option<JcaClassification> {
    let simple_class = class_name
        .trim()
        .rsplit('.')
        .next()
        .unwrap_or(class_name.trim());
    let alg = alg_literal.trim();
    if simple_class.is_empty() || alg.is_empty() {
        return None;
    }

    match simple_class {
        "KeyPairGenerator" => classify_key_pair_generator(alg),
        "Signature" => classify_signature(alg),
        "KeyAgreement" => classify_key_agreement(alg),
        "KEM" => classify_kem(alg),
        "Cipher" => classify_cipher(alg),
        "SSLContext" => classify_ssl_context(alg),
        _ => None,
    }
}

fn canonical_pqc_sig(alg: &str) -> Option<String> {
    let upper = alg.to_ascii_uppercase();
    if upper == "ML-DSA" || upper == "MLDSA" {
        return Some("ML-DSA".to_string());
    }
    if upper.starts_with("ML-DSA-") {
        return Some(upper);
    }
    if let Some(rest) = upper.strip_prefix("MLDSA")
        && matches!(rest, "44" | "65" | "87")
    {
        return Some(format!("ML-DSA-{rest}"));
    }
    if upper == "SLH-DSA" || upper == "SLHDSA" {
        return Some("SLH-DSA".to_string());
    }
    if upper.starts_with("SLH-DSA-") {
        return Some(alg.to_string());
    }
    None
}

fn canonical_pqc_kem(alg: &str) -> Option<String> {
    let upper = alg.to_ascii_uppercase();
    if upper == "ML-KEM" || upper == "MLKEM" {
        return Some("ML-KEM".to_string());
    }
    if upper.starts_with("ML-KEM-") {
        return Some(upper);
    }
    if let Some(rest) = upper.strip_prefix("MLKEM")
        && matches!(rest, "512" | "768" | "1024")
    {
        return Some(format!("ML-KEM-{rest}"));
    }
    None
}

fn classify_key_pair_generator(alg: &str) -> Option<JcaClassification> {
    if let Some(pqc) = canonical_pqc_sig(alg) {
        return Some(JcaClassification {
            purpose: CryptoPurpose::SignatureLongLived,
            algorithm: pqc,
            is_explicit_pin: true,
            is_quantum_safe: true,
        });
    }
    if let Some(pqc) = canonical_pqc_kem(alg) {
        return Some(JcaClassification {
            purpose: CryptoPurpose::KeyExchange,
            algorithm: pqc,
            is_explicit_pin: true,
            is_quantum_safe: true,
        });
    }

    let upper = alg.to_ascii_uppercase();
    match upper.as_str() {
        "RSA" | "RSASSA-PSS" => Some(JcaClassification {
            purpose: CryptoPurpose::SignatureLongLived,
            algorithm: if upper == "RSA" {
                "RSA".to_string()
            } else {
                "RSASSA-PSS".to_string()
            },
            is_explicit_pin: true,
            is_quantum_safe: false,
        }),
        "EC" | "ECDSA" => Some(JcaClassification {
            purpose: CryptoPurpose::SignatureLongLived,
            algorithm: upper,
            is_explicit_pin: true,
            is_quantum_safe: false,
        }),
        "DSA" => Some(JcaClassification {
            purpose: CryptoPurpose::SignatureLongLived,
            algorithm: "DSA".to_string(),
            is_explicit_pin: true,
            is_quantum_safe: false,
        }),
        "ED25519" => Some(JcaClassification {
            purpose: CryptoPurpose::SignatureLongLived,
            algorithm: "Ed25519".to_string(),
            is_explicit_pin: true,
            is_quantum_safe: false,
        }),
        "ED448" => Some(JcaClassification {
            purpose: CryptoPurpose::SignatureLongLived,
            algorithm: "Ed448".to_string(),
            is_explicit_pin: true,
            is_quantum_safe: false,
        }),
        "EDDSA" => Some(JcaClassification {
            purpose: CryptoPurpose::SignatureLongLived,
            algorithm: "EdDSA".to_string(),
            is_explicit_pin: true,
            is_quantum_safe: false,
        }),
        "DH" | "DIFFIEHELLMAN" | "XDH" | "X25519" | "X448" => Some(JcaClassification {
            purpose: CryptoPurpose::KeyExchange,
            algorithm: alg.to_string(),
            is_explicit_pin: true,
            is_quantum_safe: false,
        }),
        _ => None,
    }
}

fn classify_signature(alg: &str) -> Option<JcaClassification> {
    if let Some(pqc) = canonical_pqc_sig(alg) {
        return Some(JcaClassification {
            purpose: CryptoPurpose::SignatureLongLived,
            algorithm: pqc,
            is_explicit_pin: true,
            is_quantum_safe: true,
        });
    }
    let upper = alg.to_ascii_uppercase();
    if upper.contains("WITHRSA")
        || upper.contains("WITHECDSA")
        || upper.contains("WITHDSA")
        || matches!(upper.as_str(), "ED25519" | "ED448" | "EDDSA" | "RSASSA-PSS")
    {
        return Some(JcaClassification {
            purpose: CryptoPurpose::SignatureLongLived,
            algorithm: alg.to_string(),
            is_explicit_pin: true,
            is_quantum_safe: false,
        });
    }
    None
}

fn classify_key_agreement(alg: &str) -> Option<JcaClassification> {
    if let Some(pqc) = canonical_pqc_kem(alg) {
        return Some(JcaClassification {
            purpose: CryptoPurpose::KeyExchange,
            algorithm: pqc,
            is_explicit_pin: true,
            is_quantum_safe: true,
        });
    }
    let upper = alg.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "ECDH" | "XDH" | "X25519" | "X448" | "DH" | "DIFFIEHELLMAN"
    ) {
        return Some(JcaClassification {
            purpose: CryptoPurpose::KeyExchange,
            algorithm: alg.to_string(),
            is_explicit_pin: true,
            is_quantum_safe: false,
        });
    }
    None
}

fn classify_kem(alg: &str) -> Option<JcaClassification> {
    if let Some(pqc) = canonical_pqc_kem(alg) {
        return Some(JcaClassification {
            purpose: CryptoPurpose::KeyExchange,
            algorithm: pqc,
            is_explicit_pin: true,
            is_quantum_safe: true,
        });
    }
    if alg.eq_ignore_ascii_case("DHKEM") {
        return Some(JcaClassification {
            purpose: CryptoPurpose::KeyExchange,
            algorithm: "DHKEM".to_string(),
            is_explicit_pin: true,
            is_quantum_safe: false,
        });
    }
    None
}

fn classify_cipher(alg: &str) -> Option<JcaClassification> {
    let mut parts = alg.split('/');
    let base_raw = parts.next()?.trim();
    let mode_raw = parts.next().map(str::trim).unwrap_or("");
    let pad_raw = parts.next().map(str::trim).unwrap_or("");

    let base_upper = base_raw.to_ascii_uppercase();
    let mode_upper = mode_raw.to_ascii_uppercase();
    let pad_upper = pad_raw.to_ascii_uppercase();

    // Asymmetric RSA cipher: JCA uses `/ECB/` as a dummy mode token, so handle RSA BEFORE
    // checking symmetric ECB mode to avoid misclassifying RSA-OAEP as symmetric ECB.
    if base_upper == "RSA" {
        let normalized = if pad_upper.contains("OAEP") {
            "RSA-OAEP".to_string()
        } else {
            "RSA".to_string()
        };
        return Some(JcaClassification {
            purpose: CryptoPurpose::DataEncryption,
            algorithm: normalized,
            is_explicit_pin: true,
            is_quantum_safe: false,
        });
    }

    let with_mode = |name: &str| {
        if mode_upper.is_empty() {
            name.to_string()
        } else {
            format!("{name}-{mode_upper}")
        }
    };

    // Obsolete symmetric ciphers.
    match base_upper.as_str() {
        "DES" => {
            return Some(JcaClassification {
                purpose: CryptoPurpose::DataEncryption,
                algorithm: with_mode("DES"),
                is_explicit_pin: true,
                is_quantum_safe: false,
            });
        }
        "DESEDE" | "TRIPLEDES" | "3DES" => {
            return Some(JcaClassification {
                purpose: CryptoPurpose::DataEncryption,
                algorithm: with_mode("DESede"),
                is_explicit_pin: true,
                is_quantum_safe: false,
            });
        }
        "RC4" | "ARCFOUR" => {
            return Some(JcaClassification {
                purpose: CryptoPurpose::DataEncryption,
                algorithm: "RC4".to_string(),
                is_explicit_pin: true,
                is_quantum_safe: false,
            });
        }
        "RC2" => {
            return Some(JcaClassification {
                purpose: CryptoPurpose::DataEncryption,
                algorithm: with_mode("RC2"),
                is_explicit_pin: true,
                is_quantum_safe: false,
            });
        }
        "BLOWFISH" => {
            return Some(JcaClassification {
                purpose: CryptoPurpose::DataEncryption,
                algorithm: with_mode("Blowfish"),
                is_explicit_pin: true,
                is_quantum_safe: false,
            });
        }
        _ => {}
    }

    // Legacy PBE cipher schemes built on DES / DESede / RC2 / RC4.
    if base_upper.starts_with("PBEWITH") {
        if base_upper.contains("DESEDE") {
            return Some(JcaClassification {
                purpose: CryptoPurpose::DataEncryption,
                algorithm: "DESede".to_string(),
                is_explicit_pin: true,
                is_quantum_safe: false,
            });
        }
        if base_upper.ends_with("DES") || base_upper.contains("ANDDES") {
            return Some(JcaClassification {
                purpose: CryptoPurpose::DataEncryption,
                algorithm: "DES".to_string(),
                is_explicit_pin: true,
                is_quantum_safe: false,
            });
        }
        if base_upper.contains("RC4") {
            return Some(JcaClassification {
                purpose: CryptoPurpose::DataEncryption,
                algorithm: "RC4".to_string(),
                is_explicit_pin: true,
                is_quantum_safe: false,
            });
        }
        if base_upper.contains("RC2") {
            return Some(JcaClassification {
                purpose: CryptoPurpose::DataEncryption,
                algorithm: "RC2".to_string(),
                is_explicit_pin: true,
                is_quantum_safe: false,
            });
        }
    }

    // Explicit ECB mode on any block cipher (e.g., `AES/ECB/PKCS5Padding`, `AES_256/ECB/NoPadding`).
    if mode_upper == "ECB" {
        let clean_base = base_upper.replace('_', "-");
        return Some(JcaClassification {
            purpose: CryptoPurpose::DataEncryption,
            algorithm: format!("{clean_base}-ECB"),
            is_explicit_pin: true,
            is_quantum_safe: false,
        });
    }

    // Explicitly sized 256-bit AEAD / stream ciphers are quantum-safe assets; 128/192-bit are tracked.
    match base_upper.as_str() {
        "CHACHA20-POLY1305" => Some(JcaClassification {
            purpose: CryptoPurpose::DataEncryption,
            algorithm: "ChaCha20-Poly1305".to_string(),
            is_explicit_pin: true,
            is_quantum_safe: true,
        }),
        "CHACHA20" => Some(JcaClassification {
            purpose: CryptoPurpose::DataEncryption,
            algorithm: "ChaCha20".to_string(),
            is_explicit_pin: true,
            is_quantum_safe: true,
        }),
        "AES_256" => Some(JcaClassification {
            purpose: CryptoPurpose::DataEncryption,
            algorithm: with_mode("AES-256"),
            is_explicit_pin: true,
            is_quantum_safe: true,
        }),
        "AES_128" => Some(JcaClassification {
            purpose: CryptoPurpose::DataEncryption,
            algorithm: with_mode("AES-128"),
            is_explicit_pin: true,
            is_quantum_safe: false,
        }),
        "AES_192" => Some(JcaClassification {
            purpose: CryptoPurpose::DataEncryption,
            algorithm: with_mode("AES-192"),
            is_explicit_pin: true,
            is_quantum_safe: false,
        }),
        _ => None,
    }
}

fn classify_ssl_context(alg: &str) -> Option<JcaClassification> {
    match alg.to_ascii_uppercase().as_str() {
        // In SunJSSE, `"SSL"` is a standard alias for the generic TLSContext (supports TLS 1.2 +
        // TLS 1.3 by default), NOT deprecated SSLv3.
        "TLS" | "SSL" | "DEFAULT" => Some(JcaClassification {
            purpose: CryptoPurpose::KeyExchange,
            algorithm: "default".to_string(),
            is_explicit_pin: false,
            is_quantum_safe: false,
        }),
        "TLSV1.3" => Some(JcaClassification {
            purpose: CryptoPurpose::KeyExchange,
            algorithm: "TLSv1.3".to_string(),
            is_explicit_pin: false,
            is_quantum_safe: false,
        }),
        "TLSV1.2" => Some(JcaClassification {
            purpose: CryptoPurpose::ProtocolConfig,
            algorithm: "TLSv1.2".to_string(),
            is_explicit_pin: true,
            is_quantum_safe: false,
        }),
        "TLSV1.1" => Some(JcaClassification {
            purpose: CryptoPurpose::ProtocolConfig,
            algorithm: "TLSv1.1".to_string(),
            is_explicit_pin: true,
            is_quantum_safe: false,
        }),
        "TLSV1" | "TLSV1.0" => Some(JcaClassification {
            purpose: CryptoPurpose::ProtocolConfig,
            algorithm: "TLSv1.0".to_string(),
            is_explicit_pin: true,
            is_quantum_safe: false,
        }),
        "SSLV3" => Some(JcaClassification {
            purpose: CryptoPurpose::ProtocolConfig,
            algorithm: "SSLv3".to_string(),
            is_explicit_pin: true,
            is_quantum_safe: false,
        }),
        "SSLV2" | "SSLV2HELLO" => Some(JcaClassification {
            purpose: CryptoPurpose::ProtocolConfig,
            algorithm: "SSLv2".to_string(),
            is_explicit_pin: true,
            is_quantum_safe: false,
        }),
        _ => None,
    }
}

/// Classifies an asymmetric JWT algorithm identifier for jjwt (`SignatureAlgorithm.RS256` /
/// `Jwts.SIG.RS256`), Auth0 (`Algorithm.RSA256` / `ECDSA256`), Nimbus (`JWSAlgorithm.RS256`),
/// and Spring Security (`SignatureAlgorithm.RS256`). Symmetric HMAC (`HS*` / `HMAC*`) and
/// unknown tokens return `None`.
pub fn classify_jwt_alg(lib: JwtLibraryKind, token: &str) -> Option<String> {
    let raw = token.trim().rsplit('.').next().unwrap_or(token.trim());
    let upper = raw.to_ascii_uppercase();

    if let Some(pqc) = canonical_pqc_sig(raw) {
        return Some(pqc);
    }

    match lib {
        JwtLibraryKind::Auth0 => match upper.as_str() {
            "RSA256" => Some("RS256".to_string()),
            "RSA384" => Some("RS384".to_string()),
            "RSA512" => Some("RS512".to_string()),
            "ECDSA256" => Some("ES256".to_string()),
            "ECDSA256K" => Some("ES256K".to_string()),
            "ECDSA384" => Some("ES384".to_string()),
            "ECDSA512" => Some("ES512".to_string()),
            _ => None,
        },
        JwtLibraryKind::Jjwt | JwtLibraryKind::Nimbus | JwtLibraryKind::SpringSecurity => {
            match upper.as_str() {
                "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" | "ES256" | "ES256K"
                | "ES384" | "ES512" => Some(upper),
                "EDDSA" => Some("EdDSA".to_string()),
                _ => None,
            }
        }
    }
}

/// Classifies a TLS protocol list (from `setProtocols(...)` or `jdk.tls.client.protocols`).
/// Returns `Some(joined)` when the list contains deprecated protocols (`< TLSv1.2`) or caps
/// TLS at 1.2 without allowing `TLSv1.3`; returns `None` when TLS 1.3 is enabled with no
/// deprecated protocols or the list is empty/unrecognized.
pub fn classify_protocol_pin(protocols: &[String]) -> Option<String> {
    let cleaned: Vec<&str> = protocols
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if cleaned.is_empty() {
        return None;
    }

    let mut has_deprecated = false;
    let mut has_tls12 = false;
    let mut has_tls13 = false;

    for proto in &cleaned {
        match proto.to_ascii_lowercase().as_str() {
            "sslv2" | "sslv2hello" | "sslv3" | "tlsv1" | "tlsv1.0" | "tlsv1.1" => {
                has_deprecated = true;
            }
            "tlsv1.2" => has_tls12 = true,
            "tlsv1.3" => has_tls13 = true,
            _ => {}
        }
    }

    if has_deprecated || (has_tls12 && !has_tls13) {
        Some(cleaned.join(","))
    } else {
        None
    }
}

/// Returns the JPA `@Column.length` default value loaded from `compat/orm-defaults.toml`.
pub fn jpa_default_column_length() -> usize {
    static DEFAULT_LEN: OnceLock<usize> = OnceLock::new();
    *DEFAULT_LEN.get_or_init(|| {
        CompatDb::load_embedded()
            .ok()
            .and_then(|db| {
                db.component_entry(CompatOwner::Jpa, "Column.length")
                    .and_then(|e| e.default_value)
            })
            .map_or(255, |v| v as usize)
    })
}

pub(crate) const JPA_PACKAGES: &[&str] = &["jakarta.persistence", "javax.persistence"];

/// Maximum tree-sitter AST recursion depth to prevent stack overflow on pathological inputs.
pub(crate) const MAX_AST_DEPTH: usize = 256;

pub(crate) fn resolve_jca_receiver(
    obj_text: Option<&str>,
    method: &str,
    imports: &JvmImports,
) -> Option<(&'static str, &'static str)> {
    const JCA_CLASSES: &[(&str, &str)] = &[
        ("KeyPairGenerator", "java.security"),
        ("Signature", "java.security"),
        ("KeyAgreement", "javax.crypto"),
        ("KEM", "javax.crypto"),
        ("Cipher", "javax.crypto"),
        ("SSLContext", "javax.net.ssl"),
    ];

    if let Some(obj) = obj_text {
        if method != "getInstance" {
            return None;
        }
        for &(cls, pkg) in JCA_CLASSES {
            if imports.matches_class(obj, &[pkg], cls) {
                return Some((cls, pkg));
            }
        }
        return None;
    }

    if let Some((owner, orig)) = imports.static_members.get(method)
        && orig == "getInstance"
    {
        for &(cls, pkg) in JCA_CLASSES {
            if owner == &format!("{pkg}.{cls}") {
                return Some((cls, pkg));
            }
        }
    }
    if method == "getInstance" {
        for &(cls, pkg) in JCA_CLASSES {
            if imports.static_wildcards.contains(&format!("{pkg}.{cls}")) {
                return Some((cls, pkg));
            }
        }
    }
    None
}

pub(crate) fn resolve_auth0_algorithm_method<'a>(
    obj_text: Option<&str>,
    method: &'a str,
    imports: &'a JvmImports,
) -> Option<&'a str> {
    if let Some(obj) = obj_text {
        return imports
            .matches_class(obj, &["com.auth0.jwt.algorithms"], "Algorithm")
            .then_some(method);
    }
    if let Some((owner, orig)) = imports.static_members.get(method)
        && owner == "com.auth0.jwt.algorithms.Algorithm"
    {
        return Some(orig.as_str());
    }
    imports
        .static_wildcards
        .contains("com.auth0.jwt.algorithms.Algorithm")
        .then_some(method)
}

#[derive(Debug, Default)]
pub(crate) struct JpaColumnAnnotation {
    pub name: Option<String>,
    pub length: Option<usize>,
    /// True when `@Column(length = ...)` was explicitly present, even if its value could not be
    /// statically resolved (e.g., external constant). Prevents false fallback to JPA's default 255.
    pub length_specified: bool,
    pub column_definition: Option<String>,
}

/// Shared JPA `@Column` fact emitter used by Java, Kotlin, and Scala extractors.
#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_jpa_column_fact(
    table_name: &str,
    field_name: &str,
    storage: ColumnStorage,
    col_ann: &JpaColumnAnnotation,
    has_lob: bool,
    span: SourceSpan,
    store: &mut FactStore,
) {
    if has_lob {
        return;
    }

    // Check explicit `columnDefinition` first (e.g. `TEXT`, `BYTEA`, `VARCHAR(512)`).
    let mut effective_length = col_ann.length;
    let mut declared_type_override: Option<String> = None;
    if let Some(ref def) = col_ann.column_definition {
        let upper = def.trim().to_ascii_uppercase();
        if is_unbounded_jpa_column_def(&upper) {
            return;
        }
        if effective_length.is_none()
            && let Some(n) = parse_jpa_column_def_length(&upper)
        {
            effective_length = Some(n);
            declared_type_override = Some(def.trim().to_string());
        }
    }

    // Per `compat/orm-defaults.toml`, `@Column.length` defaults to 255 for string-valued columns
    // when `length` is omitted. If `length = <unresolved>` was explicitly provided, do not assume 255.
    if effective_length.is_none() && !col_ann.length_specified && storage == ColumnStorage::Text {
        effective_length = Some(jpa_default_column_length());
    }

    let Some(max_length) = effective_length else {
        return;
    };

    // Per JPA spec, empty `@Column(name = "")` falls back to the property name.
    // When a non-empty explicit column name is supplied, classify strictly against that DB column
    // name so negative exclusions (e.g., `@Column(name = "csrf_token")`) are honored.
    let explicit_name = col_ann
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let target_col = explicit_name.unwrap_or(field_name);
    let Some((hint, confidence)) = classify_crypto_column(target_col, table_name) else {
        return;
    };
    let column_name = target_col.to_string();

    let declared_type = declared_type_override.unwrap_or_else(|| match (storage, col_ann.length) {
        (ColumnStorage::Text, Some(n)) => format!("@Column(length = {n})"),
        (ColumnStorage::Text, None) => format!("@Column (default length = {max_length})"),
        (ColumnStorage::Binary, Some(n)) => format!("@Column(length = {n}) byte[]"),
        (ColumnStorage::Binary, None) => format!("@Column(length = {max_length}) byte[]"),
    });

    store.schemas.push(SchemaFact {
        source: SchemaSource::Jpa,
        table_name: table_name.to_string(),
        column_name,
        artifact_hint: hint,
        confidence,
        storage,
        declared_type,
        max_length: Some(max_length),
        span,
    });
}

fn is_unbounded_jpa_column_def(upper: &str) -> bool {
    if upper.contains("(MAX)") {
        return true;
    }
    let first_tok = upper
        .split(|c: char| c.is_ascii_whitespace() || c == '(')
        .next()
        .unwrap_or("");
    matches!(
        first_tok,
        "TEXT"
            | "MEDIUMTEXT"
            | "LONGTEXT"
            | "LONGVARCHAR"
            | "CLOB"
            | "NCLOB"
            | "BYTEA"
            | "BLOB"
            | "MEDIUMBLOB"
            | "LONGBLOB"
            | "JSON"
            | "JSONB"
            | "CITEXT"
            | "XML"
    )
}

fn parse_jpa_column_def_length(upper: &str) -> Option<usize> {
    for kw in [
        "CHARACTER VARYING",
        "NVARCHAR2",
        "NVARCHAR",
        "VARCHAR2",
        "VARCHAR",
        "CHARACTER",
        "CHAR",
        "VARBINARY",
        "BINARY",
    ] {
        let mut search_from = 0;
        while let Some(rel) = upper[search_from..].find(kw) {
            let pos = search_from + rel;
            let left_ok = pos == 0 || !upper.as_bytes()[pos - 1].is_ascii_alphanumeric();
            let after = upper[pos + kw.len()..].trim_start();
            if left_ok
                && let Some(inner) = after.strip_prefix('(')
                && let Some(end) = inner.find(')')
                && let Some(num_tok) = inner[..end].split_whitespace().next()
                && let Ok(n) = num_tok.parse::<usize>()
            {
                return Some(n);
            }
            search_from = pos + kw.len();
        }
    }
    None
}

/// Tracks JVM package declaration, single/aliased/wildcard/static imports across
/// Java, Kotlin, and Scala files.
#[derive(Debug, Default)]
pub struct JvmImports {
    pub package_name: Option<String>,
    /// Local simple name -> fully qualified class name (`KeyPairGenerator` -> `java.security.KeyPairGenerator`).
    pub aliases: HashMap<String, String>,
    /// Wildcard-imported packages without trailing `.*` (`java.security`, `javax.net.ssl`, ...).
    pub wildcards: HashSet<String>,
    /// Static/member imports: local member name -> `(owner_fqn, original_member)`.
    pub static_members: HashMap<String, (String, String)>,
    /// Wildcard static imports (`owner_fqn` whose static members are in scope).
    pub static_wildcards: HashSet<String>,
}

impl JvmImports {
    pub fn add_single(&mut self, fqn: &str, alias: Option<&str>) {
        let fqn_clean = fqn.trim();
        if fqn_clean.is_empty() {
            return;
        }
        let local = alias
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .or_else(|| fqn_clean.rsplit('.').next())
            .unwrap_or(fqn_clean);
        self.aliases
            .insert(local.to_string(), fqn_clean.to_string());
    }

    pub fn add_wildcard(&mut self, pkg: &str) {
        let clean = pkg.trim().trim_end_matches(".*").trim_end_matches("._");
        if !clean.is_empty() {
            self.wildcards.insert(clean.to_string());
        }
    }

    pub fn add_static_member(&mut self, owner_fqn: &str, member: &str, alias: Option<&str>) {
        let owner = owner_fqn.trim();
        let orig = member.trim();
        let local = alias
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .unwrap_or(orig);
        if !owner.is_empty() && !orig.is_empty() && !local.is_empty() {
            self.static_members
                .insert(local.to_string(), (owner.to_string(), orig.to_string()));
        }
    }

    pub fn add_static_wildcard(&mut self, owner_fqn: &str) {
        let clean = owner_fqn
            .trim()
            .trim_end_matches(".*")
            .trim_end_matches("._");
        if !clean.is_empty() {
            self.static_wildcards.insert(clean.to_string());
        }
    }

    /// Resolves a receiver/type expression (simple, aliased, or FQN) to a known FQN when
    /// it matches one of `expected_packages` and `expected_class`.
    pub fn matches_class(
        &self,
        ident: &str,
        expected_packages: &[&str],
        expected_class: &str,
    ) -> bool {
        let raw = ident.trim();
        if raw.is_empty() {
            return false;
        }
        if let Some((pkg, cls)) = raw.rsplit_once('.') {
            if cls == expected_class && expected_packages.contains(&pkg) {
                return true;
            }
            if let Some(resolved_outer) = self.aliases.get(pkg) {
                let full = format!("{resolved_outer}.{cls}");
                if let Some((fp, fc)) = full.rsplit_once('.')
                    && fc == expected_class
                    && expected_packages.contains(&fp)
                {
                    return true;
                }
            }
            if !pkg.contains('.') && cls == expected_class {
                for wc in &self.wildcards {
                    let candidate = format!("{wc}.{pkg}");
                    if expected_packages.contains(&candidate.as_str()) {
                        return true;
                    }
                }
            }
            return false;
        }
        if let Some(fqn) = self.aliases.get(raw)
            && let Some((pkg, cls)) = fqn.rsplit_once('.')
            && cls == expected_class
            && expected_packages.contains(&pkg)
        {
            return true;
        }
        raw == expected_class
            && (expected_packages.contains(&"java.lang")
                || expected_packages
                    .iter()
                    .any(|p| self.wildcards.contains(*p)))
    }

    pub fn has_package_prefix(&self, prefix: &str) -> bool {
        self.aliases.values().any(|v| v.starts_with(prefix))
            || self.wildcards.iter().any(|w| w.starts_with(prefix))
            || self
                .static_members
                .values()
                .any(|(owner, _)| owner.starts_with(prefix))
            || self.static_wildcards.iter().any(|w| w.starts_with(prefix))
    }

    /// Formats `enclosing_symbol` as `pkg.Class#method` (or `Class#method` without package).
    pub fn format_enclosing_symbol(
        &self,
        class_stack: &[String],
        method: Option<&str>,
    ) -> Option<String> {
        let mut prefix = String::new();
        if let Some(pkg) = self.package_name.as_deref().filter(|p| !p.is_empty()) {
            prefix.push_str(pkg);
        }
        if !class_stack.is_empty() {
            if !prefix.is_empty() {
                prefix.push('.');
            }
            prefix.push_str(&class_stack.join("."));
        }
        match (prefix.is_empty(), method) {
            (true, None) => None,
            (true, Some(m)) => Some(m.to_string()),
            (false, None) => Some(prefix),
            (false, Some(m)) => Some(format!("{prefix}#{m}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_jca_keypair_signature_keyagreement_cipher_and_sslcontext() {
        // KeyPairGenerator
        let rsa = classify_jca("KeyPairGenerator", "RSA").unwrap();
        assert_eq!(rsa.purpose, CryptoPurpose::SignatureLongLived);
        assert_eq!(rsa.algorithm, "RSA");
        assert!(!rsa.is_quantum_safe);

        let ec = classify_jca("KeyPairGenerator", "EC").unwrap();
        assert_eq!(ec.purpose, CryptoPurpose::SignatureLongLived);
        assert_eq!(ec.algorithm, "EC");

        let ed = classify_jca("KeyPairGenerator", "Ed25519").unwrap();
        assert_eq!(ed.purpose, CryptoPurpose::SignatureLongLived);
        assert_eq!(ed.algorithm, "Ed25519");

        // Signature
        let sig_rsa = classify_jca("Signature", "SHA256withRSA").unwrap();
        assert_eq!(sig_rsa.purpose, CryptoPurpose::SignatureLongLived);
        assert_eq!(sig_rsa.algorithm, "SHA256withRSA");

        let sig_ecdsa = classify_jca("Signature", "SHA384withECDSA").unwrap();
        assert_eq!(sig_ecdsa.purpose, CryptoPurpose::SignatureLongLived);
        assert_eq!(sig_ecdsa.algorithm, "SHA384withECDSA");

        // KeyAgreement
        let ecdh = classify_jca("KeyAgreement", "ECDH").unwrap();
        assert_eq!(ecdh.purpose, CryptoPurpose::KeyExchange);
        assert_eq!(ecdh.algorithm, "ECDH");
        assert!(ecdh.is_explicit_pin);

        let x25519 = classify_jca("KeyAgreement", "X25519").unwrap();
        assert_eq!(x25519.purpose, CryptoPurpose::KeyExchange);
        assert_eq!(x25519.algorithm, "X25519");

        // Cipher (obsolete / ECB vs safe AES-GCM)
        let des = classify_jca("Cipher", "DES/CBC/PKCS5Padding").unwrap();
        assert_eq!(des.purpose, CryptoPurpose::DataEncryption);
        assert_eq!(des.algorithm, "DES-CBC");

        let desede = classify_jca("Cipher", "DESede/CBC/PKCS5Padding").unwrap();
        assert_eq!(desede.purpose, CryptoPurpose::DataEncryption);
        assert_eq!(desede.algorithm, "DESede-CBC");

        let rc4 = classify_jca("Cipher", "RC4").unwrap();
        assert_eq!(rc4.purpose, CryptoPurpose::DataEncryption);
        assert_eq!(rc4.algorithm, "RC4");

        let aes_ecb = classify_jca("Cipher", "AES/ECB/PKCS5Padding").unwrap();
        assert_eq!(aes_ecb.purpose, CryptoPurpose::DataEncryption);
        assert_eq!(aes_ecb.algorithm, "AES-ECB");

        // RSA/ECB/OAEPWithSHA-256AndMGF1Padding uses JCA's dummy ECB mode and is NOT symmetric ECB.
        let rsa_oaep = classify_jca("Cipher", "RSA/ECB/OAEPWithSHA-256AndMGF1Padding").unwrap();
        assert_eq!(rsa_oaep.purpose, CryptoPurpose::DataEncryption);
        assert_eq!(rsa_oaep.algorithm, "RSA-OAEP");

        // Key-size-ambiguous AES/GCM/NoPadding returns None to avoid false positives.
        assert_eq!(classify_jca("Cipher", "AES/GCM/NoPadding"), None);

        // SSLContext
        let tls_default = classify_jca("SSLContext", "TLS").unwrap();
        assert_eq!(tls_default.purpose, CryptoPurpose::KeyExchange);
        assert!(!tls_default.is_explicit_pin);

        // `"SSL"` in SunJSSE is an alias for generic TLSContext, not deprecated SSLv3.
        let ssl_alias = classify_jca("SSLContext", "SSL").unwrap();
        assert_eq!(ssl_alias.purpose, CryptoPurpose::KeyExchange);
        assert!(!ssl_alias.is_explicit_pin);

        let sslv3 = classify_jca("SSLContext", "SSLv3").unwrap();
        assert_eq!(sslv3.purpose, CryptoPurpose::ProtocolConfig);
        assert_eq!(sslv3.algorithm, "SSLv3");

        let tls12 = classify_jca("SSLContext", "TLSv1.2").unwrap();
        assert_eq!(tls12.purpose, CryptoPurpose::ProtocolConfig);
        assert_eq!(tls12.algorithm, "TLSv1.2");
        assert!(tls12.is_explicit_pin);

        let tls11 = classify_jca("SSLContext", "TLSv1.1").unwrap();
        assert_eq!(tls11.purpose, CryptoPurpose::ProtocolConfig);
        assert_eq!(tls11.algorithm, "TLSv1.1");
    }

    #[test]
    fn classifies_pqc_jca_algorithms_as_quantum_safe() {
        let mldsa = classify_jca("KeyPairGenerator", "ML-DSA-65").unwrap();
        assert_eq!(mldsa.purpose, CryptoPurpose::SignatureLongLived);
        assert_eq!(mldsa.algorithm, "ML-DSA-65");
        assert!(mldsa.is_quantum_safe);

        let slh = classify_jca("Signature", "SLH-DSA-SHA2-128s").unwrap();
        assert_eq!(slh.purpose, CryptoPurpose::SignatureLongLived);
        assert!(slh.is_quantum_safe);

        let mlkem = classify_jca("KeyPairGenerator", "ML-KEM-768").unwrap();
        assert_eq!(mlkem.purpose, CryptoPurpose::KeyExchange);
        assert_eq!(mlkem.algorithm, "ML-KEM-768");
        assert!(mlkem.is_quantum_safe);

        let kem = classify_jca("KEM", "ML-KEM-1024").unwrap();
        assert_eq!(kem.purpose, CryptoPurpose::KeyExchange);
        assert!(kem.is_quantum_safe);
    }

    #[test]
    fn classifies_jwt_constants_and_rejects_hmac_or_unknown() {
        assert_eq!(
            classify_jwt_alg(JwtLibraryKind::Jjwt, "RS256"),
            Some("RS256".to_string())
        );
        assert_eq!(
            classify_jwt_alg(JwtLibraryKind::Jjwt, "ES384"),
            Some("ES384".to_string())
        );
        assert_eq!(
            classify_jwt_alg(JwtLibraryKind::Jjwt, "EdDSA"),
            Some("EdDSA".to_string())
        );
        assert_eq!(classify_jwt_alg(JwtLibraryKind::Jjwt, "HS256"), None);

        assert_eq!(
            classify_jwt_alg(JwtLibraryKind::Auth0, "RSA256"),
            Some("RS256".to_string())
        );
        assert_eq!(
            classify_jwt_alg(JwtLibraryKind::Auth0, "ECDSA384"),
            Some("ES384".to_string())
        );
        assert_eq!(classify_jwt_alg(JwtLibraryKind::Auth0, "HMAC256"), None);

        assert_eq!(
            classify_jwt_alg(JwtLibraryKind::Nimbus, "PS256"),
            Some("PS256".to_string())
        );
        assert_eq!(
            classify_jwt_alg(JwtLibraryKind::Nimbus, "ES256K"),
            Some("ES256K".to_string())
        );
        assert_eq!(classify_jwt_alg(JwtLibraryKind::Nimbus, "HS512"), None);

        assert_eq!(classify_jca("UnknownClass", "RSA"), None);
        assert_eq!(classify_jca("KeyPairGenerator", "NotAnAlg"), None);
        assert_eq!(classify_jca("Signature", ""), None);
    }

    #[test]
    fn classifies_protocol_pins_and_loads_jpa_default_from_compat_db() {
        assert_eq!(
            classify_protocol_pin(&["TLSv1.2".to_string()]),
            Some("TLSv1.2".to_string())
        );
        assert_eq!(
            classify_protocol_pin(&["TLSv1.1".to_string(), "TLSv1.2".to_string()]),
            Some("TLSv1.1,TLSv1.2".to_string())
        );
        assert_eq!(
            classify_protocol_pin(&["TLSv1.2".to_string(), "TLSv1.3".to_string()]),
            None
        );
        assert_eq!(
            classify_protocol_pin(&["TLSv1.1".to_string(), "TLSv1.3".to_string()]),
            Some("TLSv1.1,TLSv1.3".to_string())
        );
        assert_eq!(jpa_default_column_length(), 255);
    }

    #[test]
    fn parses_jpa_column_definitions_unbounded_types_and_explicit_column_names() {
        assert_eq!(
            parse_jpa_column_def_length("VARCHAR2(4000 BYTE)"),
            Some(4000)
        );
        assert_eq!(parse_jpa_column_def_length("NVARCHAR2(2048)"), Some(2048));
        assert_eq!(parse_jpa_column_def_length("CHARACTER(128)"), Some(128));
        assert_eq!(
            parse_jpa_column_def_length("CHARACTER VARYING(512)"),
            Some(512)
        );
        assert!(is_unbounded_jpa_column_def("JSONB"));
        assert!(is_unbounded_jpa_column_def("JSON"));
        assert!(is_unbounded_jpa_column_def("CITEXT"));
        assert!(is_unbounded_jpa_column_def("XML"));
        assert!(is_unbounded_jpa_column_def("LONGVARCHAR"));

        // Explicit unresolved `length_specified` does NOT fall back to 255.
        let mut store = FactStore::default();
        emit_jpa_column_fact(
            "auth_sessions",
            "publicKey",
            ColumnStorage::Text,
            &JpaColumnAnnotation {
                name: None,
                length: None,
                length_specified: true,
                column_definition: None,
            },
            false,
            SourceSpan::new("A.java", 1, 1, 1, 10),
            &mut store,
        );
        assert!(store.schemas.is_empty());

        // Explicit negative `@Column(name = "csrf_token")` is NOT bypassed by field name.
        emit_jpa_column_fact(
            "auth_sessions",
            "accessToken",
            ColumnStorage::Text,
            &JpaColumnAnnotation {
                name: Some("csrf_token".to_string()),
                length: Some(64),
                length_specified: true,
                column_definition: None,
            },
            false,
            SourceSpan::new("A.java", 2, 2, 1, 10),
            &mut store,
        );
        assert!(store.schemas.is_empty());

        // Empty `@Column(name = "")` falls back to field name cleanly.
        emit_jpa_column_fact(
            "auth_sessions",
            "accessToken",
            ColumnStorage::Text,
            &JpaColumnAnnotation {
                name: Some(String::new()),
                length: None,
                length_specified: false,
                column_definition: None,
            },
            false,
            SourceSpan::new("A.java", 3, 3, 1, 10),
            &mut store,
        );
        assert_eq!(store.schemas.len(), 1);
        assert_eq!(store.schemas[0].column_name, "accessToken");
    }
}
