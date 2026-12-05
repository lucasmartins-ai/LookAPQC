use std::borrow::Cow;
use std::cell::OnceCell;
use std::collections::BTreeMap;
use std::fmt::Write;

use serde::{Deserialize, Serialize};

use lookapqc_core::{
    CompatDb, CompatOwner, Finding, LookapqcConfig, PolicyProfile, Report, Severity, TargetDsa,
    ThreatClass,
};

use crate::codemod::csharp_tls;
use crate::codemod::jvm_tls::JvmLang;
use crate::error::RemediateError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanBucket {
    ImmediateHygiene,
    AutoCodemod,
    RuntimeUpgradeRequired,
    AgentRefactor,
}

impl PlanBucket {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ImmediateHygiene => "immediate_hygiene",
            Self::AutoCodemod => "auto_codemod",
            Self::RuntimeUpgradeRequired => "runtime_upgrade_required",
            Self::AgentRefactor => "agent_refactor",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanStep {
    pub id: String,
    pub bucket: PlanBucket,
    pub priority: u8,
    pub finding_id: String,
    pub rule: String,
    pub severity: Severity,
    pub primary: String,
    pub related: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub unblocks: Vec<String>,
    pub codemod_eligible: bool,
    pub slice_ready: bool,
    pub action: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalBlockerEntry {
    pub supplier: String,
    pub rule: String,
    pub threat_class: ThreatClass,
    pub target_alg: String,
    pub locations: Vec<String>,
    pub finding_ids: Vec<String>,
    pub governance_action: String,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanSummary {
    pub immediate_hygiene: usize,
    pub auto_codemod: usize,
    pub runtime_upgrade_required: usize,
    pub agent_refactor: usize,
    pub external_blockers: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationPlan {
    pub schema_version: String,
    pub policy: PolicyProfile,
    pub target_dsa: TargetDsa,
    pub summary: PlanSummary,
    pub steps: Vec<PlanStep>,
    pub external_blockers: Vec<ExternalBlockerEntry>,
}

/// Builds a deterministic, priority-ordered `MigrationPlan` from a Phase 1 `Report`.
pub fn build_plan(report: &Report, config: &LookapqcConfig) -> MigrationPlan {
    let mut steps: Vec<PlanStep> = Vec::new();
    let mut blocker_groups: BTreeMap<(String, String), ExternalBlockerEntry> = BTreeMap::new();
    let supplier_db: OnceCell<Option<Cow<'_, CompatDb>>> = OnceCell::new();

    for finding in &report.findings {
        match finding.rule.as_str() {
            "LPQC001" | "LPQC002" => {
                steps.push(PlanStep {
                    id: String::new(),
                    bucket: PlanBucket::ImmediateHygiene,
                    priority: 1,
                    finding_id: finding.id.clone(),
                    rule: finding.rule.clone(),
                    severity: finding.severity,
                    primary: finding.primary.compact_ref(),
                    related: finding.related.iter().map(|s| s.compact_ref()).collect(),
                    unblocks: Vec::new(),
                    codemod_eligible: false,
                    slice_ready: !is_cert_or_key_path(&finding.primary.path),
                    action: finding.action.clone(),
                });
            }
            "LPQC003" | "LPQC005" if finding.safe_to_codemod && !needs_agent_refactor(finding) => {
                steps.push(PlanStep {
                    id: String::new(),
                    bucket: PlanBucket::AutoCodemod,
                    priority: 2,
                    finding_id: finding.id.clone(),
                    rule: finding.rule.clone(),
                    severity: finding.severity,
                    primary: finding.primary.compact_ref(),
                    related: finding.related.iter().map(|s| s.compact_ref()).collect(),
                    unblocks: Vec::new(),
                    codemod_eligible: true,
                    slice_ready: false,
                    action: finding.action.clone(),
                });
            }
            "LPQC011" if has_explicit_nginx_buffer_ref(finding) => {
                steps.push(PlanStep {
                    id: String::new(),
                    bucket: PlanBucket::AutoCodemod,
                    priority: 2,
                    finding_id: finding.id.clone(),
                    rule: finding.rule.clone(),
                    severity: finding.severity,
                    primary: finding.primary.compact_ref(),
                    related: finding.related.iter().map(|s| s.compact_ref()).collect(),
                    unblocks: Vec::new(),
                    codemod_eligible: true,
                    slice_ready: false,
                    action: finding.action.clone(),
                });
            }
            "LPQC004" | "LPQC006" => {
                let primary = finding
                    .related
                    .first()
                    .map(|s| s.compact_ref())
                    .unwrap_or_else(|| finding.primary.compact_ref());
                let related: Vec<String> = finding
                    .related
                    .iter()
                    .skip(1)
                    .map(|s| s.compact_ref())
                    .collect();
                steps.push(PlanStep {
                    id: String::new(),
                    bucket: PlanBucket::RuntimeUpgradeRequired,
                    priority: 3,
                    finding_id: finding.id.clone(),
                    rule: finding.rule.clone(),
                    severity: finding.severity,
                    primary,
                    related,
                    unblocks: vec![finding.primary.compact_ref()],
                    codemod_eligible: false,
                    slice_ready: false,
                    action: finding.action.clone(),
                });
            }
            "LPQC012" | "LPQC013" | "LPQC011" | "LPQC003" | "LPQC005" => {
                steps.push(PlanStep {
                    id: String::new(),
                    bucket: PlanBucket::AgentRefactor,
                    priority: 4,
                    finding_id: finding.id.clone(),
                    rule: finding.rule.clone(),
                    severity: finding.severity,
                    primary: finding.primary.compact_ref(),
                    related: finding.related.iter().map(|s| s.compact_ref()).collect(),
                    unblocks: Vec::new(),
                    codemod_eligible: false,
                    slice_ready: true,
                    action: finding.action.clone(),
                });
            }
            "LPQC008" if is_source_code_path(&finding.primary.path) => {
                steps.push(PlanStep {
                    id: String::new(),
                    bucket: PlanBucket::AgentRefactor,
                    priority: 4,
                    finding_id: finding.id.clone(),
                    rule: finding.rule.clone(),
                    severity: finding.severity,
                    primary: finding.primary.compact_ref(),
                    related: finding.related.iter().map(|s| s.compact_ref()).collect(),
                    unblocks: Vec::new(),
                    codemod_eligible: false,
                    slice_ready: true,
                    action: finding.action.clone(),
                });
            }
            "LPQC007" | "LPQC008" | "LPQC009" | "LPQC010" => {
                let supplier = infer_supplier(finding);
                let key = (supplier.clone(), finding.rule.clone());
                let entry = blocker_groups.entry(key).or_insert_with(|| {
                    let mut governance_action = finding.action.clone();
                    if finding.rule == "LPQC007"
                        && let Some(db) = supplier_db.get_or_init(|| scan_compat_db(config, report))
                        && let Some(status) = jwt_supplier_status(db, &supplier)
                    {
                        governance_action.push(' ');
                        governance_action.push_str(&status);
                    }
                    ExternalBlockerEntry {
                        supplier,
                        rule: finding.rule.clone(),
                        threat_class: finding.threat_class,
                        target_alg: finding.target_alg.clone(),
                        locations: Vec::new(),
                        finding_ids: Vec::new(),
                        governance_action,
                    }
                });
                entry.locations.push(finding.primary.compact_ref());
                entry.finding_ids.push(finding.id.clone());
            }
            _ => {
                steps.push(PlanStep {
                    id: String::new(),
                    bucket: PlanBucket::AgentRefactor,
                    priority: 4,
                    finding_id: finding.id.clone(),
                    rule: finding.rule.clone(),
                    severity: finding.severity,
                    primary: finding.primary.compact_ref(),
                    related: finding.related.iter().map(|s| s.compact_ref()).collect(),
                    unblocks: Vec::new(),
                    codemod_eligible: false,
                    slice_ready: true,
                    action: finding.action.clone(),
                });
            }
        }
    }

    steps.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.primary.cmp(&b.primary))
            .then_with(|| a.rule.cmp(&b.rule))
            .then_with(|| a.finding_id.cmp(&b.finding_id))
    });
    for (idx, step) in steps.iter_mut().enumerate() {
        step.id = format!("p-{:04}", idx + 1);
    }

    let mut external_blockers: Vec<ExternalBlockerEntry> = blocker_groups.into_values().collect();
    for entry in &mut external_blockers {
        entry.locations.sort();
        entry.locations.dedup();
        entry.finding_ids.sort();
        entry.finding_ids.dedup();
    }

    let mut summary = PlanSummary {
        external_blockers: external_blockers.len(),
        ..PlanSummary::default()
    };
    for step in &steps {
        match step.bucket {
            PlanBucket::ImmediateHygiene => summary.immediate_hygiene += 1,
            PlanBucket::AutoCodemod => summary.auto_codemod += 1,
            PlanBucket::RuntimeUpgradeRequired => summary.runtime_upgrade_required += 1,
            PlanBucket::AgentRefactor => summary.agent_refactor += 1,
        }
    }

    MigrationPlan {
        schema_version: "1.0".to_string(),
        policy: config.policy.profile,
        target_dsa: config.policy.target_dsa,
        summary,
        steps,
        external_blockers,
    }
}

pub fn render_plan_json(plan: &MigrationPlan) -> Result<String, RemediateError> {
    serde_json::to_string_pretty(plan).map_err(|err| RemediateError::Io {
        path: std::path::PathBuf::from("migration-plan.json"),
        source: std::io::Error::other(err.to_string()),
    })
}

pub fn render_plan_terminal(plan: &MigrationPlan, no_color: bool) -> String {
    let mut out = String::new();
    let bold = if no_color { "" } else { "\x1b[1m" };
    let reset = if no_color { "" } else { "\x1b[0m" };
    let cyan = if no_color { "" } else { "\x1b[36m" };
    let yellow = if no_color { "" } else { "\x1b[33m" };
    let green = if no_color { "" } else { "\x1b[32m" };

    let _ = writeln!(
        out,
        "{bold}LookAPQC Migration Plan{reset} (policy: {}, target: {})",
        plan.policy.as_str(),
        plan.target_dsa.cli_str()
    );
    let _ = writeln!(
        out,
        "  immediate_hygiene={}  {green}auto_codemod={}{reset}  {yellow}runtime_upgrade={}{reset}  {cyan}agent_refactor={}{reset}  external_blockers={}",
        plan.summary.immediate_hygiene,
        plan.summary.auto_codemod,
        plan.summary.runtime_upgrade_required,
        plan.summary.agent_refactor,
        plan.summary.external_blockers
    );

    if plan.steps.is_empty() {
        let _ = writeln!(out, "\nExecutable Steps:\n  (none)");
    } else {
        let _ = writeln!(out, "\n{bold}Executable Steps{reset}");
        for step in &plan.steps {
            let unblocks = if step.unblocks.is_empty() {
                String::new()
            } else {
                format!(" | unblocks: {}", step.unblocks.join(", "))
            };
            let tags = match (step.codemod_eligible, step.slice_ready) {
                (true, _) => " [auto_codemod]",
                (false, true) => " [slice_ready]",
                _ => "",
            };
            let _ = writeln!(
                out,
                "  {} [P{} {}] {} ({}) -> {}{}{}\n    {}",
                step.id,
                step.priority,
                step.bucket.as_str(),
                step.primary,
                step.rule,
                step.finding_id,
                tags,
                unblocks,
                step.action
            );
        }
    }

    let _ = writeln!(out, "\n{bold}External & Supplier Blockers{reset}");
    if plan.external_blockers.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        for b in &plan.external_blockers {
            let _ = writeln!(
                out,
                "  [{}] {} ({}) locations=[{}] findings=[{}]\n    {}",
                b.rule,
                b.supplier,
                b.target_alg,
                b.locations.join(", "),
                b.finding_ids.join(", "),
                b.governance_action
            );
        }
    }

    out
}

pub fn has_explicit_nginx_buffer_ref(finding: &Finding) -> bool {
    finding.related.iter().any(|s| is_nginx_path(&s.path))
}

fn is_nginx_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with("nginx.conf")
        || (lower.contains("nginx") && lower.ends_with(".conf"))
        || lower.contains("/conf.d/") && lower.ends_with(".conf")
        || lower.starts_with("conf.d/") && lower.ends_with(".conf")
}

fn is_cert_or_key_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".pem")
        || lower.ends_with(".crt")
        || lower.ends_with(".cer")
        || lower.ends_with(".key")
        || lower.ends_with(".pub")
}

fn is_source_code_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".ts")
        || lower.ends_with(".tsx")
        || lower.ends_with(".mts")
        || lower.ends_with(".cts")
        || lower.ends_with(".js")
        || lower.ends_with(".jsx")
        || lower.ends_with(".mjs")
        || lower.ends_with(".cjs")
        || lower.ends_with(".go")
        || lower.ends_with(".py")
        || JvmLang::from_path(path).is_some()
        || csharp_tls::is_csharp_source(path)
}

/// Target the scanner gives a TLS 1.2-cap protocol pin: the only `LPQC003` shape the C#
/// codemod rewrites (`EnabledSslProtocols`).
const PROTOCOL_CAP_TARGET: &str = "TLS 1.3 (X25519MLKEM768)";

/// C# `LPQC003` pins other than protocol caps (`CipherSuitesPolicy`, `ECDiffieHellman.Create`,
/// `ECDiffieHellmanCng`) have no surgical codemod, so they need an agent refactor even when the
/// runtime is confirmed.
fn needs_agent_refactor(finding: &Finding) -> bool {
    finding.rule == "LPQC003"
        && csharp_tls::is_csharp_source(&finding.primary.path)
        && finding.target_alg != PROTOCOL_CAP_TARGET
}

/// The compatibility database the scan used: the preloaded override when `[compat] db_dir`
/// was resolved (CLI config loading, MCP confinement), else the embedded database. An override
/// that was configured but never resolved, or a database whose version or override flag
/// differs from the one recorded in the report, yields `None`, so supplier status is left out
/// instead of being read from another database than the scan's.
fn scan_compat_db<'a>(config: &'a LookapqcConfig, report: &Report) -> Option<Cow<'a, CompatDb>> {
    let db = if let Some(db) = config.compat.resolved_db() {
        Cow::Borrowed(db)
    } else if config.compat.db_dir.is_some() {
        return None;
    } else {
        Cow::Owned(CompatDb::load_embedded().ok()?)
    };
    (db.db_version() == report.compat_db_version
        && db.is_overridden() == report.compat_db_overridden)
        .then_some(db)
}

/// RFC 9964 (ML-DSA for JOSE) status of a JWT library from `compat/jwt-libraries.toml`, or
/// `None` when the database has no entry for it. States what the database records about the
/// library only; the report carries no dependency versions to compare against.
fn jwt_supplier_status(db: &CompatDb, library: &str) -> Option<String> {
    let entry = db.component_entry(CompatOwner::JwtLibrary, library)?;
    let status = match entry.compatible_from {
        Some(version) => format!("ML-DSA support available from version {version}"),
        None => format!("no ML-DSA support yet ({})", entry.default_behavior),
    };
    let caveats = if entry.exceptions.is_empty() {
        String::new()
    } else {
        format!(" Caveats: {}.", entry.exceptions.join("; "))
    };
    Some(format!(
        "Supplier status (compat DB `{}`, verified {}): {status}.{caveats} Source: {}",
        entry.id, entry.last_verified, entry.source
    ))
}

fn infer_supplier(finding: &Finding) -> String {
    match finding.rule.as_str() {
        "LPQC007" => {
            if let Some(lib) = extract_backticked(&finding.action) {
                return lib;
            }
            "JWT SDK".to_string()
        }
        "LPQC008" => {
            if finding.primary.path.ends_with("sshd_config")
                || finding.primary.path.ends_with(".pub")
            {
                "OpenSSH Host / Public Keys".to_string()
            } else {
                "X.509 PKI / Certificate Authority".to_string()
            }
        }
        "LPQC009" => "Edge / Middlebox / Transport MTU".to_string(),
        "LPQC010" => "X.509 PKI Chain Budget".to_string(),
        _ => "External Dependency".to_string(),
    }
}

fn extract_backticked(text: &str) -> Option<String> {
    let start = text.find('`')?;
    let rest = &text[start + 1..];
    let end = rest.find('`')?;
    let inner = rest[..end].trim();
    if inner.is_empty() {
        None
    } else {
        Some(inner.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lookapqc_core::{
        PolicyProfile, ReportSummary, SizeBudget, SizeBudgetKind, SizeBudgetStatus, SourceSpan,
        TargetDsa,
    };

    #[allow(clippy::too_many_arguments)]
    fn make_finding(
        id: &str,
        rule: &str,
        severity: Severity,
        threat: ThreatClass,
        readiness: lookapqc_core::ReadinessStatus,
        path: &str,
        line: u32,
        related: Vec<SourceSpan>,
        safe_to_codemod: bool,
        action: &str,
    ) -> Finding {
        Finding {
            id: id.into(),
            rule: rule.into(),
            severity,
            threat_class: threat,
            readiness,
            primary: SourceSpan::new(path, line, line, 1, 20),
            related,
            current_alg: "classical".into(),
            target_alg: "PQC".into(),
            size_budget: None,
            safe_to_codemod,
            mosca_urgent: false,
            action: action.into(),
        }
    }

    #[test]
    fn builds_deterministic_prioritized_plan_with_unblocks_and_suppliers() {
        let mut lpqc011 = make_finding(
            "f-0005",
            "LPQC011",
            Severity::Critical,
            ThreatClass::ForgeLaterEphemeral,
            lookapqc_core::ReadinessStatus::ExternalBlocker,
            "src/auth.ts",
            10,
            vec![SourceSpan::new("deploy/nginx.conf", 3, 3, 1, 30)],
            false,
            "Raise Nginx header buffers",
        );
        lpqc011.size_budget = Some(SizeBudget {
            kind: SizeBudgetKind::HttpHeader,
            projected_bytes: 4757,
            limit_bytes: 4096,
            ratio: 1.16,
            status: SizeBudgetStatus::SizeOverflow,
        });

        let report = Report {
            policy: PolicyProfile::Ncsc2028,
            target_dsa: TargetDsa::MlDsa65,
            cbom_spec: Default::default(),
            timestamp: None,
            compat_db_version: String::new(),
            compat_db_overridden: false,
            summary: ReportSummary::default(),
            findings: vec![
                make_finding(
                    "f-0001",
                    "LPQC012",
                    Severity::Critical,
                    ThreatClass::ForgeLaterEphemeral,
                    lookapqc_core::ReadinessStatus::ExternalBlocker,
                    "prisma/schema.prisma",
                    9,
                    vec![],
                    false,
                    "Widen column",
                ),
                make_finding(
                    "f-0002",
                    "LPQC004",
                    Severity::High,
                    ThreatClass::HndlConfidentiality,
                    lookapqc_core::ReadinessStatus::BlockedByRuntime,
                    "old/nginx.conf",
                    5,
                    vec![SourceSpan::new("old/Dockerfile", 1, 1, 1, 20)],
                    false,
                    "Upgrade base image",
                ),
                make_finding(
                    "f-0003",
                    "LPQC003",
                    Severity::High,
                    ThreatClass::HndlConfidentiality,
                    lookapqc_core::ReadinessStatus::BlockedByPin,
                    "modern/nginx.conf",
                    4,
                    vec![SourceSpan::new("modern/Dockerfile", 1, 1, 1, 18)],
                    true,
                    "Update ssl_ecdh_curve",
                ),
                make_finding(
                    "f-0004",
                    "LPQC001",
                    Severity::Critical,
                    ThreatClass::HygieneObsolete,
                    lookapqc_core::ReadinessStatus::ObsoleteDraft,
                    "server.go",
                    8,
                    vec![],
                    false,
                    "Replace Kyber768",
                ),
                lpqc011,
                make_finding(
                    "f-0006",
                    "LPQC007",
                    Severity::Medium,
                    ThreatClass::ForgeLaterEphemeral,
                    lookapqc_core::ReadinessStatus::ExternalBlocker,
                    "src/auth.ts",
                    10,
                    vec![],
                    false,
                    "Track RFC 9964 (ML-DSA-65) support in `jsonwebtoken`.",
                ),
            ],
            assets: vec![],
            diagnostics: vec![],
        };

        let cfg = LookapqcConfig::default();
        let p1 = build_plan(&report, &cfg);
        let p2 = build_plan(&report, &cfg);
        assert_eq!(
            render_plan_json(&p1).unwrap(),
            render_plan_json(&p2).unwrap()
        );

        assert_eq!(p1.summary.immediate_hygiene, 1);
        assert_eq!(p1.summary.auto_codemod, 2);
        assert_eq!(p1.summary.runtime_upgrade_required, 1);
        assert_eq!(p1.summary.agent_refactor, 1);
        assert_eq!(p1.summary.external_blockers, 1);

        assert_eq!(p1.steps[0].bucket, PlanBucket::ImmediateHygiene);
        assert_eq!(p1.steps[0].id, "p-0001");

        let rt_step = p1
            .steps
            .iter()
            .find(|s| s.bucket == PlanBucket::RuntimeUpgradeRequired)
            .unwrap();
        assert_eq!(rt_step.primary, "old/Dockerfile:1");
        assert_eq!(rt_step.unblocks, vec!["old/nginx.conf:5"]);

        assert_eq!(p1.external_blockers[0].supplier, "jsonwebtoken");
        let term = render_plan_terminal(&p1, true);
        assert!(!term.contains("\x1b["));
        assert!(term.contains("[auto_codemod]"));
    }

    fn jwt_report(config: &LookapqcConfig) -> Report {
        use lookapqc_core::{CryptoFact, CryptoPurpose, FactStore, Language};
        let jwt = |language: Language, library: &str, path: &str| CryptoFact {
            language,
            library: library.into(),
            api_symbol: "sign".into(),
            algorithm: "RS256".into(),
            purpose: CryptoPurpose::SignatureEphemeralToken,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            enclosing_symbol: None,
            span: SourceSpan::new(path, 7, 7, 1, 40),
        };
        let mut store = FactStore::default();
        store.cryptos.push(jwt(
            Language::Java,
            "io.jsonwebtoken:jjwt-api",
            "billing/src/Auth.java",
        ));
        store.cryptos.push(jwt(
            Language::CSharp,
            "Microsoft.IdentityModel.Tokens",
            "orders/TokenService.cs",
        ));
        store.cryptos.push(jwt(
            Language::Java,
            "com.nimbusds:nimbus-jose-jwt",
            "billing/src/Jose.java",
        ));
        store
            .cryptos
            .push(jwt(Language::TypeScript, "jsonwebtoken", "web/auth.ts"));
        store.sort_canonical();
        let db = lookapqc_core::CompatDb::load(std::path::Path::new("."), &config.compat).unwrap();
        lookapqc_core::engines::correlate(&store, config, &db, None).unwrap()
    }

    fn blocker<'a>(plan: &'a MigrationPlan, supplier: &str) -> &'a ExternalBlockerEntry {
        plan.external_blockers
            .iter()
            .find(|b| b.rule == "LPQC007" && b.supplier == supplier)
            .unwrap_or_else(|| panic!("no LPQC007 blocker for {supplier}"))
    }

    fn finding_action<'a>(report: &'a Report, library: &str) -> &'a str {
        report
            .findings
            .iter()
            .find(|f| f.rule == "LPQC007" && f.action.contains(&format!("`{library}`")))
            .map(|f| f.action.as_str())
            .unwrap()
    }

    #[test]
    fn lpqc007_supplier_blockers_carry_rfc9964_status_from_the_compat_db() {
        let cfg = LookapqcConfig::default();
        let report = jwt_report(&cfg);
        let plan = build_plan(&report, &cfg);

        // jjwt: the DB records no ML-DSA support yet.
        let jjwt = blocker(&plan, "io.jsonwebtoken:jjwt-api");
        assert!(
            jjwt.governance_action
                .starts_with(finding_action(&report, "io.jsonwebtoken:jjwt-api")),
            "{}",
            jjwt.governance_action
        );
        for needle in [
            "compat DB `jwt-jjwt-ml-dsa`",
            "verified 2026-12-04",
            "no ML-DSA support yet",
            "up to 0.14.0",
            "https://github.com/jwtk/jjwt/blob/master/CHANGELOG.md",
        ] {
            assert!(
                jjwt.governance_action.contains(needle),
                "missing `{needle}` in {}",
                jjwt.governance_action
            );
        }

        // Microsoft.IdentityModel: the DB records the first version with ML-DSA.
        let identity_model = blocker(&plan, "Microsoft.IdentityModel.Tokens");
        assert!(
            identity_model
                .governance_action
                .contains("compat DB `jwt-microsoft-identitymodel-ml-dsa`"),
            "{}",
            identity_model.governance_action
        );
        assert!(
            identity_model
                .governance_action
                .contains("ML-DSA support available from version 8.19"),
            "{}",
            identity_model.governance_action
        );

        // Libraries without a DB entry keep today's generic text, byte for byte.
        for lib in ["com.nimbusds:nimbus-jose-jwt", "jsonwebtoken"] {
            assert_eq!(
                blocker(&plan, lib).governance_action,
                finding_action(&report, lib)
            );
        }

        // Deterministic across runs.
        assert_eq!(
            render_plan_json(&plan).unwrap(),
            render_plan_json(&build_plan(&report, &cfg)).unwrap()
        );
    }

    #[test]
    fn lpqc007_supplier_status_uses_the_scan_db_and_never_falls_back_silently() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("jwt.toml"),
            r#"
schema = 1
db_version = "2026.12.05"

[[entry]]
id = "jwt-jjwt-ml-dsa"
owner = "jwt_library"
component = "io.jsonwebtoken:jjwt-api"
compatible_from = "0.13"
default_behavior = "override for test"
source = "https://example.com/jjwt"
last_verified = "2026-12-05"
"#,
        )
        .unwrap();

        // A preloaded override DB (CLI `load_and_merge`, MCP confinement) is the one consulted.
        let mut overridden = LookapqcConfig::default();
        overridden
            .compat
            .set_resolved_db(lookapqc_core::CompatDb::load_from_resolved_dir(dir.path()).unwrap());
        let report = jwt_report(&overridden);
        let plan = build_plan(&report, &overridden);
        let jjwt = blocker(&plan, "io.jsonwebtoken:jjwt-api");
        assert!(
            jjwt.governance_action
                .contains("ML-DSA support available from version 0.13"),
            "{}",
            jjwt.governance_action
        );
        assert!(jjwt.governance_action.contains("verified 2026-12-05"));

        // `db_dir` configured but never resolved: no status rather than the embedded DB.
        let mut unresolved = LookapqcConfig::default();
        unresolved.compat.db_dir = Some("compat-override".into());
        let report = jwt_report(&LookapqcConfig::default());
        let plan = build_plan(&report, &unresolved);
        assert_eq!(
            blocker(&plan, "io.jsonwebtoken:jjwt-api").governance_action,
            finding_action(&report, "io.jsonwebtoken:jjwt-api")
        );

        // A report computed with another database than the one the config yields (e.g.
        // `engines::correlate` called with an override directly): no status either.
        let mut foreign = jwt_report(&LookapqcConfig::default());
        foreign.compat_db_overridden = true;
        let plan = build_plan(&foreign, &LookapqcConfig::default());
        assert_eq!(
            blocker(&plan, "io.jsonwebtoken:jjwt-api").governance_action,
            finding_action(&foreign, "io.jsonwebtoken:jjwt-api")
        );
        let mut other_version = jwt_report(&LookapqcConfig::default());
        other_version.compat_db_version = "1999.01.01".into();
        let plan = build_plan(&other_version, &LookapqcConfig::default());
        assert_eq!(
            blocker(&plan, "io.jsonwebtoken:jjwt-api").governance_action,
            finding_action(&other_version, "io.jsonwebtoken:jjwt-api")
        );
    }

    #[test]
    fn jvm_and_dotnet_refactors_land_in_agent_refactor_with_slices() {
        use lookapqc_core::scan_repo;
        use std::fs;

        let files: &[(&str, &str)] = &[
            ("Dockerfile", "FROM mcr.microsoft.com/dotnet/aspnet:11.0\n"),
            (
                "appsettings.json",
                "{\n  \"Kestrel\": {\n    \"Limits\": {\n      \"MaxRequestHeadersTotalSize\": 4096\n    }\n  }\n}\n",
            ),
            (
                "src/Acme/TokenService.cs",
                "using System.Net.Security;\nusing System.Security.Authentication;\nusing System.Security.Cryptography;\nusing Microsoft.IdentityModel.Tokens;\n\nnamespace Acme;\n\npublic class TokenService\n{\n    public void Sign(SecurityKey key)\n    {\n        using var rsa = RSA.Create(2048);\n        var creds = new SigningCredentials(key, SecurityAlgorithms.RsaSha256);\n    }\n\n    public SslServerAuthenticationOptions Tls() => new SslServerAuthenticationOptions\n    {\n        EnabledSslProtocols = SslProtocols.Tls12\n    };\n\n    public CipherSuitesPolicy Policy() => new CipherSuitesPolicy(new[]\n    {\n        TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,\n    });\n}\n",
            ),
            (
                "src/Acme/SessionEntity.cs",
                "using System.ComponentModel.DataAnnotations;\nusing System.ComponentModel.DataAnnotations.Schema;\n\nnamespace Acme.Data;\n\n[Table(\"auth_sessions\")]\npublic class SessionEntity\n{\n    [MaxLength(256)]\n    public string PublicKey { get; set; } = string.Empty;\n}\n",
            ),
            (
                "src/main/java/com/acme/SessionRecord.java",
                "package com.acme;\n\nimport jakarta.persistence.Column;\nimport jakarta.persistence.Entity;\nimport jakarta.persistence.Table;\n\n@Entity\n@Table(name = \"auth_sessions\")\npublic class SessionRecord {\n    @Column(length = 512)\n    private byte[] signature;\n}\n",
            ),
            (
                "src/main/java/com/acme/Signer.java",
                "package com.acme;\n\nimport io.jsonwebtoken.Jwts;\nimport io.jsonwebtoken.SignatureAlgorithm;\nimport java.security.Key;\nimport java.security.Signature;\nimport org.springframework.http.ResponseCookie;\n\npublic class Signer {\n    public void sign(Key key) throws Exception {\n        Signature.getInstance(\"SHA256withRSA\");\n        String signedJwt = Jwts.builder().signWith(key, SignatureAlgorithm.RS256).compact();\n        ResponseCookie.from(\"id_token\", signedJwt).httpOnly(true).build();\n    }\n}\n",
            ),
            (
                "src/main/kotlin/Signer.kt",
                "import java.security.Signature\n\nclass KtSigner {\n    fun sign() {\n        Signature.getInstance(\"SHA256withECDSA\")\n    }\n}\n",
            ),
            (
                "src/main/scala/Signer.scala",
                "import java.security.Signature\n\nobject ScSigner {\n  def sign(): Unit = {\n    Signature.getInstance(\"SHA256withRSA\")\n  }\n}\n",
            ),
        ];
        let dir = tempfile::tempdir().unwrap();
        for (path, body) in files {
            let full = dir.path().join(path);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(full, body).unwrap();
        }
        let cfg = LookapqcConfig::default();
        let report = scan_repo(dir.path(), &cfg, None).unwrap();
        let plan = build_plan(&report, &cfg);

        let step_for = |f: &Finding| plan.steps.iter().find(|s| s.finding_id == f.id);
        let assert_agent_refactor = |f: &Finding| {
            let step = step_for(f).unwrap_or_else(|| {
                panic!(
                    "{} at {} has no plan step: {:#?}",
                    f.rule,
                    f.primary.compact_ref(),
                    plan
                )
            });
            assert_eq!(step.bucket, PlanBucket::AgentRefactor, "{f:#?}");
            assert!(step.slice_ready && !step.codemod_eligible, "{step:#?}");
            assert!(
                plan.external_blockers
                    .iter()
                    .all(|b| !b.finding_ids.contains(&f.id)),
                "{f:#?}"
            );
        };
        let find_all = |rule: &str, path: &str| -> Vec<&Finding> {
            report
                .findings
                .iter()
                .filter(|f| f.rule == rule && f.primary.path == path)
                .collect()
        };
        let expect = |rule: &str, path: &str| -> Vec<&Finding> {
            let hits = find_all(rule, path);
            assert!(
                !hits.is_empty(),
                "no {rule} in {path}: {:#?}",
                report.findings
            );
            hits
        };

        // Signature migration in every JVM language and C#.
        for path in [
            "src/main/java/com/acme/Signer.java",
            "src/main/kotlin/Signer.kt",
            "src/main/scala/Signer.scala",
            "src/Acme/TokenService.cs",
        ] {
            expect("LPQC008", path)
                .into_iter()
                .for_each(assert_agent_refactor);
        }
        // ORM column widening from JPA and EF Core sources.
        expect("LPQC012", "src/main/java/com/acme/SessionRecord.java")
            .into_iter()
            .for_each(assert_agent_refactor);
        expect("LPQC012", "src/Acme/SessionEntity.cs")
            .into_iter()
            .for_each(assert_agent_refactor);
        // JWT header (Kestrel limit) and cookie overflow.
        expect("LPQC011", "src/Acme/TokenService.cs")
            .into_iter()
            .for_each(assert_agent_refactor);
        expect("LPQC013", "src/main/java/com/acme/Signer.java")
            .into_iter()
            .for_each(assert_agent_refactor);

        // A runtime-confirmed `CipherSuitesPolicy` key-exchange pin has no surgical codemod, so it
        // is routed to an agent refactor; the `EnabledSslProtocols` pin stays an auto codemod.
        let tls_pins = expect("LPQC003", "src/Acme/TokenService.cs");
        let policy_pin = tls_pins
            .iter()
            .find(|f| {
                f.current_alg
                    .contains("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384")
            })
            .expect("CipherSuitesPolicy pin");
        assert!(policy_pin.safe_to_codemod);
        assert_agent_refactor(policy_pin);
        let protocol_pin = tls_pins
            .iter()
            .find(|f| f.id != policy_pin.id)
            .expect("EnabledSslProtocols pin");
        assert!(protocol_pin.safe_to_codemod);
        let step = step_for(protocol_pin).unwrap();
        assert_eq!(step.bucket, PlanBucket::AutoCodemod);
        assert!(step.codemod_eligible);

        // Every slice-ready step resolves to a slice.
        let slices = crate::slicer::extract_all_agent_slices(dir.path(), &report, &cfg).unwrap();
        let ready = plan.steps.iter().filter(|s| s.slice_ready).count();
        assert_eq!(slices.len(), ready);
        let java_sig = slices
            .iter()
            .find(|s| s.rule == "LPQC008" && s.file == "src/main/java/com/acme/Signer.java")
            .unwrap();
        assert!(
            java_sig
                .code
                .trim_start()
                .starts_with("public void sign(Key key)")
        );
        assert!(
            java_sig
                .imports
                .contains(&"import java.security.Signature;".to_string())
        );
    }

    #[test]
    fn jvm_and_csharp_sources_count_as_source_code_but_gradle_kotlin_dsl_does_not() {
        for path in ["A.java", "b/C.kt", "d/E.kts", "F.scala", "g.sc", "H.cs"] {
            assert!(is_source_code_path(path), "{path}");
        }
        for path in [
            "build.gradle.kts",
            "app/build.gradle.kts",
            "settings.gradle.kts",
        ] {
            assert!(!is_source_code_path(path), "{path}");
        }
    }
}
