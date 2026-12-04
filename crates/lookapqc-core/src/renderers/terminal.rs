use std::fmt::Write;

use crate::model::{ReadinessStatus, Report, Severity};

pub fn render(report: &Report, no_color: bool) -> String {
    let mut out = String::new();
    let bold = if no_color { "" } else { "\x1b[1m" };
    let reset = if no_color { "" } else { "\x1b[0m" };
    let red = if no_color { "" } else { "\x1b[31m" };
    let yellow = if no_color { "" } else { "\x1b[33m" };
    let green = if no_color { "" } else { "\x1b[32m" };
    let cyan = if no_color { "" } else { "\x1b[36m" };

    // 1. Readiness Summary
    let _ = writeln!(
        out,
        "{bold}LookAPQC Pre-flight Report{reset} (policy: {}, target: {})",
        report.policy.as_str(),
        report.target_dsa.cli_str()
    );
    if let Some(ts) = &report.timestamp {
        let _ = writeln!(out, "Timestamp: {ts}");
    }
    let s = &report.summary;
    let _ = writeln!(
        out,
        "\n{bold}[1/4] Readiness Summary{reset}\n  {green}quantum_safe={}{reset}  {cyan}ready_by_default={}{reset}  {yellow}blocked_by_pin={}{reset}  {red}blocked_by_runtime={}{reset}\n  external_blocker={}  {red}obsolete_draft={}{reset}  unknown_runtime={}  {red}size_overflows={}{reset}  size_advisories={}  diagnostics={}",
        s.quantum_safe,
        s.ready_by_default,
        s.blocked_by_pin,
        s.blocked_by_runtime,
        s.external_blocker,
        s.obsolete_draft,
        s.unknown_runtime,
        s.size_overflows,
        s.size_advisories,
        s.diagnostics
    );

    // 2. High-ROI Pins & Runtimes
    let _ = writeln!(out, "\n{bold}[2/4] High-ROI Pins & Runtimes{reset}");
    let pin_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| {
            matches!(
                f.rule.as_str(),
                "LPQC001" | "LPQC002" | "LPQC003" | "LPQC004" | "LPQC005" | "LPQC006"
            )
        })
        .collect();
    if pin_findings.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        for f in pin_findings {
            let sev_color = color_for_sev(f.severity, red, yellow, cyan);
            let codemod = if f.safe_to_codemod {
                " [safe_to_codemod]"
            } else {
                ""
            };
            let rel = format_related(&f.related);
            let _ = writeln!(
                out,
                "  {sev_color}[{}]{reset} {} {} ({}) {} -> {}{}{}\n    action: {}",
                f.severity.as_str().to_ascii_uppercase(),
                f.rule,
                f.primary.compact_ref(),
                f.readiness.as_str(),
                f.current_alg,
                f.target_alg,
                codemod,
                rel,
                f.action
            );
        }
    }

    // 3. Byte-Budget Blast Radius
    let _ = writeln!(out, "\n{bold}[3/4] Byte-Budget Blast Radius{reset}");
    let size_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.size_budget.is_some())
        .collect();
    if size_findings.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        for f in size_findings {
            let sev_color = color_for_sev(f.severity, red, yellow, cyan);
            if let Some(b) = &f.size_budget {
                let rel = format_related(&f.related);
                let _ = writeln!(
                    out,
                    "  {sev_color}[{}]{reset} {} {} [{}] {} B -> limit {} B (ratio {:.2}, {}){}\n    action: {}",
                    f.severity.as_str().to_ascii_uppercase(),
                    f.rule,
                    f.primary.compact_ref(),
                    b.kind.as_str(),
                    b.projected_bytes,
                    b.limit_bytes,
                    b.ratio,
                    b.status.as_str(),
                    rel,
                    f.action
                );
            }
        }
    }

    // 4. External Blockers & Parse Diagnostics
    let _ = writeln!(
        out,
        "\n{bold}[4/4] External Blockers & Parse Diagnostics{reset}"
    );
    let ext_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| {
            f.size_budget.is_none()
                && (matches!(f.rule.as_str(), "LPQC007" | "LPQC008")
                    || f.readiness == ReadinessStatus::ExternalBlocker)
        })
        .collect();
    if ext_findings.is_empty() && report.diagnostics.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        for f in ext_findings {
            let rel = format_related(&f.related);
            let _ = writeln!(
                out,
                "  [{}] {} {} ({}) {} -> {}{}\n    action: {}",
                f.severity.as_str().to_ascii_uppercase(),
                f.rule,
                f.primary.compact_ref(),
                f.threat_class.as_str(),
                f.current_alg,
                f.target_alg,
                rel,
                f.action
            );
        }
        for d in &report.diagnostics {
            let _ = writeln!(
                out,
                "  [DIAGNOSTIC] {} ({}): {}",
                d.path, d.extractor, d.message
            );
        }
    }

    out
}

fn color_for_sev<'a>(sev: Severity, red: &'a str, yellow: &'a str, cyan: &'a str) -> &'a str {
    match sev {
        Severity::Critical | Severity::High => red,
        Severity::Medium => yellow,
        Severity::Low => cyan,
    }
}

fn format_related(related: &[crate::model::SourceSpan]) -> String {
    if related.is_empty() {
        String::new()
    } else {
        let refs: Vec<String> = related.iter().map(|s| s.compact_ref()).collect();
        format!(" | related: {}", refs.join(", "))
    }
}
