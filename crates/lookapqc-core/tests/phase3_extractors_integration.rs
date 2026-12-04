use std::path::Path;

use lookapqc_core::renderers::{self, OutputFormat};
use lookapqc_core::{LookapqcConfig, ReadinessStatus, scan_repo};

fn fixture_path(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(name)
}

#[test]
fn fixture_envoy_pinned_and_draft_detects_draft_pin_and_header_budget() {
    let report = scan_repo(
        &fixture_path("envoy-pinned-and-draft"),
        &LookapqcConfig::default(),
        None,
    )
    .unwrap();

    assert!(report.findings.iter().any(|f| {
        f.rule == "LPQC001" && f.readiness == ReadinessStatus::ObsoleteDraft && !f.safe_to_codemod
    }));
    assert!(report.findings.iter().any(|f| {
        f.rule == "LPQC003" && f.readiness == ReadinessStatus::BlockedByPin && !f.safe_to_codemod
    }));
    assert!(report.findings.iter().any(|f| f.rule == "LPQC011"));
}

#[test]
fn fixture_terraform_aws_alb_detects_classical_legacy_and_pq_policies() {
    let report = scan_repo(
        &fixture_path("terraform-aws-alb"),
        &LookapqcConfig::default(),
        None,
    )
    .unwrap();

    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule == "LPQC002" && !f.safe_to_codemod)
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule == "LPQC003" && !f.safe_to_codemod)
    );
    assert!(
        report
            .assets
            .iter()
            .any(|a| a.readiness == ReadinessStatus::QuantumSafe)
    );
}

#[test]
fn fixture_caddy_pinned_marks_blocked_by_pin_without_auto_codemod() {
    let report = scan_repo(
        &fixture_path("caddy-pinned"),
        &LookapqcConfig::default(),
        None,
    )
    .unwrap();

    let f3 = report
        .findings
        .iter()
        .find(|f| f.rule == "LPQC003")
        .expect("expected LPQC003 in caddy-pinned fixture");
    assert!(!f3.safe_to_codemod);
    assert_eq!(f3.primary.path, "Caddyfile");
}

#[test]
fn phase3_fixtures_are_byte_deterministic_across_repeated_scans() {
    let cfg = LookapqcConfig::default();
    for name in [
        "envoy-pinned-and-draft",
        "terraform-aws-alb",
        "caddy-pinned",
    ] {
        let dir = fixture_path(name);
        let r1 = scan_repo(&dir, &cfg, None).unwrap();
        let r2 = scan_repo(&dir, &cfg, None).unwrap();
        let j1 = renderers::render(&r1, OutputFormat::AgentJson, true).unwrap();
        let j2 = renderers::render(&r2, OutputFormat::AgentJson, true).unwrap();
        assert_eq!(j1, j2, "non-deterministic scan on {name}");
    }
}
