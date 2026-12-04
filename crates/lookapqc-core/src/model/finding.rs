use serde::{Deserialize, Serialize};

use super::{ScanDiagnostic, SourceSpan};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PolicyProfile {
    #[serde(rename = "ncsc-2028")]
    Ncsc2028,
    #[serde(rename = "dora")]
    Dora,
    #[serde(rename = "nist-8547")]
    Nist8547,
}

impl PolicyProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ncsc2028 => "ncsc-2028",
            Self::Dora => "dora",
            Self::Nist8547 => "nist-8547",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TargetDsa {
    #[serde(rename = "ml-dsa-44")]
    MlDsa44,
    #[serde(rename = "ml-dsa-65")]
    MlDsa65,
    #[serde(rename = "ml-dsa-87")]
    MlDsa87,
}

impl TargetDsa {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    pub fn cli_str(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ml-dsa-44",
            Self::MlDsa65 => "ml-dsa-65",
            Self::MlDsa87 => "ml-dsa-87",
        }
    }

    pub fn nist_quantum_level(self) -> u8 {
        match self {
            Self::MlDsa44 => 2,
            Self::MlDsa65 => 3,
            Self::MlDsa87 => 5,
        }
    }
}

#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum CbomSpecVersion {
    #[serde(rename = "1.6")]
    V1_6,
    #[serde(rename = "1.7")]
    #[default]
    V1_7,
}

impl CbomSpecVersion {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V1_6 => "1.6",
            Self::V1_7 => "1.7",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailOn {
    None,
    Low,
    Medium,
    High,
    Critical,
    Blocker,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn elevate(self) -> Self {
        match self {
            Self::Low => Self::Medium,
            Self::Medium => Self::High,
            Self::High | Self::Critical => Self::Critical,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreatClass {
    HndlConfidentiality,
    ForgeLaterLongLived,
    ForgeLaterEphemeral,
    HygieneObsolete,
}

impl ThreatClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HndlConfidentiality => "hndl_confidentiality",
            Self::ForgeLaterLongLived => "forge_later_long_lived",
            Self::ForgeLaterEphemeral => "forge_later_ephemeral",
            Self::HygieneObsolete => "hygiene_obsolete",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadinessStatus {
    QuantumSafe,
    ReadyByDefault,
    BlockedByPin,
    BlockedByRuntime,
    ExternalBlocker,
    ObsoleteDraft,
    UnknownRuntime,
}

impl ReadinessStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::QuantumSafe => "quantum_safe",
            Self::ReadyByDefault => "ready_by_default",
            Self::BlockedByPin => "blocked_by_pin",
            Self::BlockedByRuntime => "blocked_by_runtime",
            Self::ExternalBlocker => "external_blocker",
            Self::ObsoleteDraft => "obsolete_draft",
            Self::UnknownRuntime => "unknown_runtime",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SizeBudgetStatus {
    SizeOk,
    SizeTight,
    /// Projected size exceeds an operational limit that degrades rather than breaks
    /// (extra TCP segments, an extra handshake RTT), or the artifact behind the limit is
    /// unconfirmed (ambiguous column names). Reported, never a `--fail-on blocker` trigger,
    /// and never elevated by policy profiles or the Mosca rule.
    SizeAdvisory,
    SizeOverflow,
}

impl SizeBudgetStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SizeOk => "size_ok",
            Self::SizeTight => "size_tight",
            Self::SizeAdvisory => "size_advisory",
            Self::SizeOverflow => "size_overflow",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SizeBudgetKind {
    TlsClientHelloMss,
    TlsClientHelloMtu,
    TlsClientHelloQuic,
    X509ChainIw10,
    HttpHeader,
    HttpCookie,
    SchemaColumn,
}

impl SizeBudgetKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TlsClientHelloMss => "tls_client_hello_mss",
            Self::TlsClientHelloMtu => "tls_client_hello_mtu",
            Self::TlsClientHelloQuic => "tls_client_hello_quic",
            Self::X509ChainIw10 => "x509_chain_iw10",
            Self::HttpHeader => "http_header",
            Self::HttpCookie => "http_cookie",
            Self::SchemaColumn => "schema_column",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SizeBudget {
    pub kind: SizeBudgetKind,
    pub projected_bytes: usize,
    pub limit_bytes: usize,
    pub ratio: f64,
    pub status: SizeBudgetStatus,
}

/// Actionable correlated finding produced by LookAPQC engines.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub rule: String,
    pub severity: Severity,
    pub threat_class: ThreatClass,
    pub readiness: ReadinessStatus,
    pub primary: SourceSpan,
    pub related: Vec<SourceSpan>,
    pub current_alg: String,
    pub target_alg: String,
    pub size_budget: Option<SizeBudget>,
    pub safe_to_codemod: bool,
    pub mosca_urgent: bool,
    pub action: String,
}

impl Finding {
    /// True when the finding carries a non-blocking `SizeAdvisory` budget.
    pub fn is_advisory(&self) -> bool {
        self.size_budget
            .as_ref()
            .is_some_and(|b| b.status == SizeBudgetStatus::SizeAdvisory)
    }

    pub fn is_blocker(&self) -> bool {
        self.severity == Severity::Critical
            || self.readiness == ReadinessStatus::ObsoleteDraft
            || self
                .size_budget
                .as_ref()
                .is_some_and(|b| b.status == SizeBudgetStatus::SizeOverflow)
            || (self.readiness == ReadinessStatus::BlockedByRuntime
                && self.threat_class == ThreatClass::HndlConfidentiality)
    }

    pub fn matches_fail_on(&self, gate: FailOn) -> bool {
        match gate {
            FailOn::None => false,
            FailOn::Low => self.severity >= Severity::Low,
            FailOn::Medium => self.severity >= Severity::Medium,
            FailOn::High => self.severity >= Severity::High,
            FailOn::Critical => self.severity >= Severity::Critical,
            FailOn::Blocker => self.is_blocker(),
        }
    }
}

/// Inventory entry for CBOM rendering (includes ReadyByDefault and QuantumSafe assets).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct AssetRecord {
    pub bom_ref: String,
    pub name: String,
    pub asset_type: String,
    pub primitive: Option<String>,
    pub parameter_set: Option<String>,
    pub oid: Option<String>,
    pub nist_quantum_level: Option<u8>,
    pub key_bits: Option<u32>,
    pub readiness: ReadinessStatus,
    pub threat_class: ThreatClass,
    pub safe_to_codemod: bool,
    pub policy_status: String,
    pub span: SourceSpan,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportSummary {
    pub quantum_safe: usize,
    pub ready_by_default: usize,
    pub blocked_by_pin: usize,
    pub blocked_by_runtime: usize,
    pub external_blocker: usize,
    pub obsolete_draft: usize,
    pub unknown_runtime: usize,
    pub size_overflows: usize,
    pub size_advisories: usize,
    pub diagnostics: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub policy: PolicyProfile,
    pub target_dsa: TargetDsa,
    #[serde(default)]
    pub cbom_spec: CbomSpecVersion,
    pub timestamp: Option<String>,
    /// `db_version` of the compatibility database the verdicts were computed with.
    #[serde(default)]
    pub compat_db_version: String,
    /// True when `[compat] db_dir` merged an override over the embedded database.
    #[serde(default)]
    pub compat_db_overridden: bool,
    pub summary: ReportSummary,
    pub findings: Vec<Finding>,
    pub assets: Vec<AssetRecord>,
    pub diagnostics: Vec<ScanDiagnostic>,
}

impl Report {
    /// Sorts findings, assets, and diagnostics canonically and assigns deterministic `f-0001..` IDs.
    pub fn sort_canonical(&mut self) {
        for finding in &mut self.findings {
            finding.related.sort();
            finding.related.dedup();
        }
        self.findings.sort_by(|a, b| {
            a.primary
                .cmp(&b.primary)
                .then_with(|| a.rule.cmp(&b.rule))
                .then_with(|| a.current_alg.cmp(&b.current_alg))
                .then_with(|| a.target_alg.cmp(&b.target_alg))
                .then_with(|| a.action.cmp(&b.action))
        });
        for (idx, finding) in self.findings.iter_mut().enumerate() {
            finding.id = format!("f-{:04}", idx + 1);
        }

        self.assets
            .sort_by(|a, b| a.span.cmp(&b.span).then_with(|| a.cmp(b)));
        self.diagnostics.sort();
        self.diagnostics.dedup();
    }

    pub fn exceeds_fail_on(&self, gate: FailOn) -> bool {
        self.findings.iter().any(|f| f.matches_fail_on(gate))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_finding(
        severity: Severity,
        readiness: ReadinessStatus,
        threat: ThreatClass,
    ) -> Finding {
        Finding {
            id: String::new(),
            rule: "LPQC003".into(),
            severity,
            threat_class: threat,
            readiness,
            primary: SourceSpan::new("nginx.conf", 10, 10, 1, 20),
            related: vec![],
            current_alg: "prime256v1".into(),
            target_alg: "X25519MLKEM768".into(),
            size_budget: None,
            safe_to_codemod: false,
            mosca_urgent: false,
            action: "Remove classical pin".into(),
        }
    }

    #[test]
    fn blocker_gate_predicate_matches_spec() {
        let low_ephemeral = sample_finding(
            Severity::Medium,
            ReadinessStatus::ExternalBlocker,
            ThreatClass::ForgeLaterEphemeral,
        );
        assert!(!low_ephemeral.matches_fail_on(FailOn::Blocker));

        let blocked_hndl = sample_finding(
            Severity::High,
            ReadinessStatus::BlockedByRuntime,
            ThreatClass::HndlConfidentiality,
        );
        assert!(blocked_hndl.matches_fail_on(FailOn::Blocker));

        let draft = sample_finding(
            Severity::High,
            ReadinessStatus::ObsoleteDraft,
            ThreatClass::HygieneObsolete,
        );
        assert!(draft.matches_fail_on(FailOn::Blocker));

        let mut overflow = sample_finding(
            Severity::Medium,
            ReadinessStatus::ExternalBlocker,
            ThreatClass::ForgeLaterEphemeral,
        );
        overflow.size_budget = Some(SizeBudget {
            kind: SizeBudgetKind::HttpHeader,
            projected_bytes: 4757,
            limit_bytes: 4096,
            ratio: 1.16,
            status: SizeBudgetStatus::SizeOverflow,
        });
        assert!(overflow.matches_fail_on(FailOn::Blocker));

        let mut advisory = sample_finding(
            Severity::Low,
            ReadinessStatus::ReadyByDefault,
            ThreatClass::HndlConfidentiality,
        );
        advisory.size_budget = Some(SizeBudget {
            kind: SizeBudgetKind::TlsClientHelloMss,
            projected_bytes: 1620,
            limit_bytes: 1460,
            ratio: 1.11,
            status: SizeBudgetStatus::SizeAdvisory,
        });
        assert!(advisory.is_advisory());
        assert!(!advisory.matches_fail_on(FailOn::Blocker));
    }
}
