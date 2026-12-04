use serde::{Deserialize, Serialize};

use super::SourceSpan;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeKind {
    OsBaseImage,
    OpenSslHint,
    GoToolchain,
    OpenSshRuntime,
    NodeRuntime,
    PythonRuntime,
    EnvoyRuntime,
    CaddyRuntime,
    GoDebugDisableMlKem,
    PackageDependency,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeConfidence {
    Exact,
    InferredFromBaseImage,
    Unknown,
}

/// Versioned runtime, base OS image, or package dependency discovered in the repository.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RuntimeFact {
    pub kind: RuntimeKind,
    pub name: String,
    pub version_raw: String,
    pub confidence: RuntimeConfidence,
    /// True for final runtime stage in multi-stage Dockerfiles or direct non-Docker manifests.
    pub is_final_stage: bool,
    /// 1-based stage index inside Dockerfiles (`0` for non-Docker manifests).
    #[serde(default)]
    pub stage_index: u32,
    pub span: SourceSpan,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxySystem {
    Nginx,
    OpenSsh,
    Envoy,
    Caddy,
    CloudTlsPolicy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyDirective {
    SslProtocols,
    SslEcdhCurve,
    SslCiphers,
    LargeClientHeaderBuffers,
    ClientHeaderBufferSize,
    KexAlgorithms,
    HostKeyAlgorithms,
    PubkeyAcceptedAlgorithms,
    Ciphers,
    EcdhCurves,
    TlsMinVersion,
    TlsMaxVersion,
    CloudSecurityPolicy,
    MaxRequestHeadersKb,
}

/// Effective reverse-proxy or SSH daemon directive with inherited scope path.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ProxyFact {
    pub system: ProxySystem,
    pub scope_path: Vec<String>,
    pub directive: ProxyDirective,
    pub values: Vec<String>,
    pub effective_header_limit_bytes: Option<usize>,
    pub span: SourceSpan,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertKind {
    X509Certificate,
    PrivateKeyHeader,
    SshPublicKey,
}

/// Certificate or header-only private-key metadata (never stores raw key bytes or base64 bodies).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CertFact {
    pub kind: CertKind,
    pub subject_cn: Option<String>,
    pub public_key_alg: String,
    pub key_bits: Option<u32>,
    pub signature_alg: Option<String>,
    pub der_bytes: Option<usize>,
    pub chain_length: u32,
    /// Self-signed (root) certificates in the bundle besides the head certificate. Set on the
    /// bundle head only; servers should not send roots, so IW10 projections exclude them.
    pub chain_roots: u32,
    pub not_after_epoch: Option<i64>,
    pub span: SourceSpan,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SchemaSource {
    SqlDdl,
    Prisma,
    DrizzleTs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactHint {
    Token,
    Signature,
    PublicKey,
    Certificate,
}

/// How strongly a column name implies it stores a cryptographic artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactConfidence {
    /// Name is specific to a signed/structured artifact (`jwt`, `id_token`, `public_key`, ...),
    /// or an ambiguous name corroborated by an auth/session/PKI table name.
    High,
    /// Generic name (`token`, `sig`, `cert`, `signature`) that often holds opaque random values.
    Ambiguous,
}

/// Column storage class: text columns hold base64url/PEM; binary columns hold raw bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ColumnStorage {
    Text,
    Binary,
}

/// Database or ORM column potentially storing cryptographic artifacts.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SchemaFact {
    pub source: SchemaSource,
    pub table_name: String,
    pub column_name: String,
    pub artifact_hint: ArtifactHint,
    pub confidence: ArtifactConfidence,
    pub storage: ColumnStorage,
    pub declared_type: String,
    pub max_length: Option<usize>,
    pub span: SourceSpan,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Language {
    TypeScript,
    JavaScript,
    Go,
    Python,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CryptoPurpose {
    KeyExchange,
    DataEncryption,
    SignatureLongLived,
    SignatureEphemeralToken,
    ProtocolConfig,
}

/// Cryptographic API or configuration usage extracted from source ASTs.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CryptoFact {
    pub language: Language,
    pub library: String,
    pub api_symbol: String,
    pub algorithm: String,
    pub purpose: CryptoPurpose,
    pub is_explicit_pin: bool,
    pub is_obsolete_draft: bool,
    pub span: SourceSpan,
}

/// HTTP response cookie setter detected in application code for RFC 6265 4 KB budget checks.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CookieFact {
    pub language: Language,
    pub api_symbol: String,
    pub cookie_name: Option<String>,
    /// True when the cookie name or value expression explicitly indicates a JWT/access/id/refresh
    /// token; false for generic `session`/`auth`/`token` cookies requiring a scoped asymmetric JWT.
    pub is_explicit_jwt_cookie: bool,
    pub span: SourceSpan,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticKind {
    ParseError,
    IncludeCycle,
    IncludeDepthExceeded,
    FileTooLarge,
    UnsupportedEncoding,
}

/// Per-file extraction error isolated so sibling files continue scanning cleanly.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ScanDiagnostic {
    pub path: String,
    pub extractor: String,
    pub kind: DiagnosticKind,
    pub message: String,
}

/// Unified typed fact repository populated by parallel extractors and sorted canonically.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FactStore {
    pub runtimes: Vec<RuntimeFact>,
    pub proxies: Vec<ProxyFact>,
    pub certs: Vec<CertFact>,
    pub schemas: Vec<SchemaFact>,
    pub cryptos: Vec<CryptoFact>,
    #[serde(default)]
    pub cookies: Vec<CookieFact>,
    pub diagnostics: Vec<ScanDiagnostic>,
}

impl FactStore {
    /// Merges another `FactStore` into `self`.
    pub fn extend(&mut self, other: FactStore) {
        self.runtimes.extend(other.runtimes);
        self.proxies.extend(other.proxies);
        self.certs.extend(other.certs);
        self.schemas.extend(other.schemas);
        self.cryptos.extend(other.cryptos);
        self.cookies.extend(other.cookies);
        self.diagnostics.extend(other.diagnostics);
    }

    /// Sorts all collections canonically so parallel extraction yields byte-identical results.
    pub fn sort_canonical(&mut self) {
        self.runtimes
            .sort_by(|a, b| a.span.cmp(&b.span).then_with(|| a.cmp(b)));
        self.proxies.sort_by(|a, b| {
            a.span
                .cmp(&b.span)
                .then_with(|| a.system.cmp(&b.system))
                .then_with(|| a.directive.cmp(&b.directive))
                .then_with(|| b.scope_path.len().cmp(&a.scope_path.len()))
                .then_with(|| a.cmp(b))
        });
        self.proxies.dedup_by(|a, b| {
            a.system == b.system && a.directive == b.directive && a.span == b.span
        });
        self.certs
            .sort_by(|a, b| a.span.cmp(&b.span).then_with(|| a.cmp(b)));
        self.schemas
            .sort_by(|a, b| a.span.cmp(&b.span).then_with(|| a.cmp(b)));
        self.cryptos
            .sort_by(|a, b| a.span.cmp(&b.span).then_with(|| a.cmp(b)));
        self.cookies
            .sort_by(|a, b| a.span.cmp(&b.span).then_with(|| a.cmp(b)));
        self.cookies.dedup();
        self.diagnostics.sort();
        self.diagnostics.dedup();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fact_store_sorts_canonically_by_span() {
        let mut store = FactStore::default();
        store.cryptos.push(CryptoFact {
            language: Language::Go,
            library: "crypto/tls".into(),
            api_symbol: "tls.Config".into(),
            algorithm: "P-256".into(),
            purpose: CryptoPurpose::KeyExchange,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            span: SourceSpan::new("z/server.go", 20, 20, 1, 10),
        });
        store.cryptos.push(CryptoFact {
            language: Language::TypeScript,
            library: "jsonwebtoken".into(),
            api_symbol: "jwt.sign".into(),
            algorithm: "RS256".into(),
            purpose: CryptoPurpose::SignatureEphemeralToken,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            span: SourceSpan::new("a/auth.ts", 5, 5, 1, 10),
        });

        store.sort_canonical();
        assert_eq!(store.cryptos[0].span.path, "a/auth.ts");
        assert_eq!(store.cryptos[1].span.path, "z/server.go");
    }
}
