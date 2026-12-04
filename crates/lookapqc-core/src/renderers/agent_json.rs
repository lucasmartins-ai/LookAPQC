use serde::Serialize;

use crate::error::CoreError;
use crate::model::{Report, ReportSummary, ScanDiagnostic};

#[derive(Serialize)]
struct AgentJsonReport<'a> {
    schema_version: &'static str,
    policy: &'static str,
    target_dsa: &'static str,
    compat_db_version: &'a str,
    compat_db_overridden: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    timestamp: Option<&'a str>,
    summary: &'a ReportSummary,
    findings: Vec<AgentFinding>,
    diagnostics: &'a [ScanDiagnostic],
}

#[derive(Serialize)]
struct AgentFinding {
    id: String,
    rule: String,
    severity: &'static str,
    threat_class: &'static str,
    readiness: &'static str,
    primary: String,
    related: Vec<String>,
    current_alg: String,
    target_alg: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    size_budget: Option<AgentSizeBudget>,
    safe_to_codemod: bool,
    action: String,
}

#[derive(Serialize)]
struct AgentSizeBudget {
    kind: &'static str,
    projected_bytes: usize,
    limit_bytes: usize,
    ratio: f64,
    status: &'static str,
}

pub fn render(report: &Report) -> Result<String, CoreError> {
    let findings = report
        .findings
        .iter()
        .map(|f| AgentFinding {
            id: f.id.clone(),
            rule: f.rule.clone(),
            severity: f.severity.as_str(),
            threat_class: f.threat_class.as_str(),
            readiness: f.readiness.as_str(),
            primary: f.primary.compact_ref(),
            related: f.related.iter().map(|s| s.compact_ref()).collect(),
            current_alg: f.current_alg.clone(),
            target_alg: f.target_alg.clone(),
            size_budget: f.size_budget.as_ref().map(|b| AgentSizeBudget {
                kind: b.kind.as_str(),
                projected_bytes: b.projected_bytes,
                limit_bytes: b.limit_bytes,
                ratio: b.ratio,
                status: b.status.as_str(),
            }),
            safe_to_codemod: f.safe_to_codemod,
            action: f.action.clone(),
        })
        .collect();

    let payload = AgentJsonReport {
        schema_version: "1.1",
        policy: report.policy.as_str(),
        target_dsa: report.target_dsa.cli_str(),
        compat_db_version: &report.compat_db_version,
        compat_db_overridden: report.compat_db_overridden,
        timestamp: report.timestamp.as_deref(),
        summary: &report.summary,
        findings,
        diagnostics: &report.diagnostics,
    };

    serde_json::to_string_pretty(&payload).map_err(|err| CoreError::IoError {
        path: std::path::PathBuf::from("agent-json"),
        source: std::io::Error::other(err.to_string()),
    })
}
