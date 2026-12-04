use std::fmt::Write;

use crate::error::VerifyError;
use crate::gates::{BaselineSource, GateStatus, VerifySandboxReport};
use crate::tls_probe::TlsProbeOutcome;

pub fn render_verify_json(report: &VerifySandboxReport) -> Result<String, VerifyError> {
    serde_json::to_string_pretty(report).map_err(|err| VerifyError::Io {
        path: std::path::PathBuf::from("verify-sandbox.json"),
        source: std::io::Error::other(err.to_string()),
    })
}

pub fn render_verify_terminal(report: &VerifySandboxReport, no_color: bool) -> String {
    let mut out = String::new();
    let bold = if no_color { "" } else { "\x1b[1m" };
    let reset = if no_color { "" } else { "\x1b[0m" };
    let green = if no_color { "" } else { "\x1b[32m" };
    let red = if no_color { "" } else { "\x1b[31m" };
    let yellow = if no_color { "" } else { "\x1b[33m" };

    let verdict = if report.passed {
        format!("{green}PASSED{reset}")
    } else {
        format!("{red}FAILED{reset}")
    };
    let baseline_str = match &report.baseline_source {
        BaselineSource::None => "none".to_string(),
        BaselineSource::InlineReport => "inline_report".to_string(),
        BaselineSource::GitRef {
            reference,
            commit_oid,
        } => {
            let short = &commit_oid[..commit_oid.len().min(8)];
            format!("git:{reference} ({short})")
        }
    };

    let _ = writeln!(
        out,
        "{bold}LookAPQC verify_sandbox [{verdict}]{reset} baseline={baseline_str} gates={}/{} advisories={}",
        report.summary.passed_gates, report.summary.total_gates, report.summary.size_advisories
    );

    for gate in &report.gates {
        let status_label = match gate.status {
            GateStatus::Pass => format!("{green}PASS{reset}"),
            GateStatus::Fail => format!("{red}FAIL{reset}"),
            GateStatus::Skipped => format!("{yellow}SKIP{reset}"),
        };
        let _ = writeln!(out, "  [{status_label}] {}", gate.gate);
        for v in &gate.violations {
            let _ = writeln!(out, "    - {} {}:{}: {}", v.rule, v.path, v.line, v.message);
        }
    }

    if !report.tls_probes.is_empty() {
        let _ = writeln!(out, "\n{bold}Live PQC TLS Probes{reset}");
        for p in &report.tls_probes {
            let badge = match p.outcome {
                TlsProbeOutcome::HybridPqcNegotiated => format!("{green}PASS{reset}"),
                _ => format!("{red}FAIL{reset}"),
            };
            let _ = writeln!(
                out,
                "  [{badge}] {} ({}) -> {:?} ({} ms): {}",
                p.target, p.resolved_addr, p.outcome, p.latency_ms, p.detail
            );
        }
    }

    out
}
