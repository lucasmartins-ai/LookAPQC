use std::collections::BTreeMap;
use std::fmt::Write;

use serde::{Deserialize, Serialize};

use lookapqc_core::{
    Finding, LookapqcConfig, PolicyProfile, Report, Severity, TargetDsa, ThreatClass,
};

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
            "LPQC003" | "LPQC005" if finding.safe_to_codemod => {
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
                let entry = blocker_groups
                    .entry(key)
                    .or_insert_with(|| ExternalBlockerEntry {
                        supplier,
                        rule: finding.rule.clone(),
                        threat_class: finding.threat_class,
                        target_alg: finding.target_alg.clone(),
                        locations: Vec::new(),
                        finding_ids: Vec::new(),
                        governance_action: finding.action.clone(),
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
}
