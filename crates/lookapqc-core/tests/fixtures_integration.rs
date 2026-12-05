use std::path::{Path, PathBuf};

use lookapqc_core::renderers::{OutputFormat, render};
use lookapqc_core::{LookapqcConfig, ReadinessStatus, SizeBudgetStatus, scan_repo};

fn fixture_dir(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(name)
}

#[test]
fn fixture_nginx_old_openssl_blocks_by_runtime_and_forbids_codemod() {
    let dir = fixture_dir("nginx-old-openssl");
    let report = scan_repo(&dir, &LookapqcConfig::default(), None).unwrap();

    let f4 = report
        .findings
        .iter()
        .find(|f| f.rule == "LPQC004")
        .expect("expected LPQC004 on Bookworm + nginx");
    assert_eq!(f4.readiness, ReadinessStatus::BlockedByRuntime);
    assert!(!f4.safe_to_codemod);
    assert!(f4.related.iter().any(|s| s.path == "Dockerfile"));
}

#[test]
fn fixture_nginx_modern_pinned_marks_safe_to_codemod() {
    let dir = fixture_dir("nginx-modern-pinned");
    let report = scan_repo(&dir, &LookapqcConfig::default(), None).unwrap();

    let f3 = report
        .findings
        .iter()
        .find(|f| f.rule == "LPQC003")
        .expect("expected LPQC003 on Alpine 3.22 + prime256v1");
    assert_eq!(f3.readiness, ReadinessStatus::BlockedByPin);
    assert!(f3.safe_to_codemod);
    assert!(f3.related.iter().any(|s| s.path == "Dockerfile"));
}

#[test]
fn fixture_fullstack_jwt_overflow_correlates_code_nginx_and_prisma() {
    let dir = fixture_dir("fullstack-jwt-overflow");
    let report = scan_repo(&dir, &LookapqcConfig::default(), None).unwrap();

    let f7 = report
        .findings
        .iter()
        .find(|f| f.rule == "LPQC007")
        .expect("expected LPQC007 for jsonwebtoken");
    assert_eq!(f7.readiness, ReadinessStatus::ExternalBlocker);
    assert!(f7.related.iter().any(|s| s.path == "package-lock.json"));

    let f11 = report
        .findings
        .iter()
        .find(|f| f.rule == "LPQC011")
        .expect("expected LPQC011 for Nginx 4k header buffer overflow");
    assert_eq!(
        f11.size_budget.as_ref().unwrap().status,
        SizeBudgetStatus::SizeOverflow
    );
    assert!(f11.related.iter().any(|s| s.path == "deploy/nginx.conf"));
    assert!(f11.related.iter().any(|s| s.path == "prisma/schema.prisma"));

    let f12 = report
        .findings
        .iter()
        .find(|f| f.rule == "LPQC012")
        .expect("expected LPQC012 for Prisma @db.VarChar(512)");
    assert_eq!(
        f12.size_budget.as_ref().unwrap().status,
        SizeBudgetStatus::SizeOverflow
    );
    assert!(f12.related.iter().any(|s| s.path == "src/auth.ts"));
}

#[test]
fn fixture_go_tls_pin_and_obsolete_draft() {
    let dir = fixture_dir("go-tls-pin-and-draft");
    let report = scan_repo(&dir, &LookapqcConfig::default(), None).unwrap();

    let f3 = report
        .findings
        .iter()
        .find(|f| f.rule == "LPQC003")
        .expect("expected LPQC003 on Go 1.24 CurvePreferences pin");
    assert!(f3.safe_to_codemod);
    assert!(f3.related.iter().any(|s| s.path == "go.mod"));

    let f1 = report
        .findings
        .iter()
        .find(|f| f.rule == "LPQC001")
        .expect("expected LPQC001 on Kyber768");
    assert_eq!(f1.readiness, ReadinessStatus::ObsoleteDraft);
    assert!(!f1.safe_to_codemod);
}

#[test]
fn fixture_python_crypto_and_three_cert_bundle() {
    let dir = fixture_dir("python-crypto-and-certs");
    let report = scan_repo(&dir, &LookapqcConfig::default(), None).unwrap();

    assert!(report.findings.iter().any(|f| f.rule == "LPQC007"));
    let f10 = report
        .findings
        .iter()
        .find(|f| f.rule == "LPQC010")
        .expect("expected LPQC010 IW10 projection on 3-cert bundle");
    let budget = f10.size_budget.as_ref().unwrap();
    // 3 served ML-DSA-65 certs (5,800 B each) + ServerHello (1,200 B) + CertificateVerify
    // (3,317 B). Over IW10, but an extra round trip is an advisory, not a blocker.
    assert_eq!(budget.projected_bytes, 21_917);
    assert_eq!(budget.status, SizeBudgetStatus::SizeAdvisory);
    assert!(!f10.matches_fail_on(lookapqc_core::FailOn::Blocker));
}

/// Every committed fixture directory, sorted by name.
fn all_fixture_names() -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(fixture_dir(""))
        .expect("fixtures dir")
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn parallel_scans_produce_byte_identical_outputs_across_all_renderers() {
    let fixture_names = all_fixture_names();
    assert!(
        fixture_names.len() >= 12,
        "expected the 9 phase 1-3 fixtures plus the 3 wave-1 fixtures: {fixture_names:?}"
    );
    let formats = [
        OutputFormat::Terminal,
        OutputFormat::AgentJson,
        OutputFormat::Cyclonedx,
        OutputFormat::Sarif,
    ];

    for name in &fixture_names {
        let dir = fixture_dir(name);
        let cfg = LookapqcConfig::default();
        // Run both scans at the same time so they compete for the rayon pool.
        let (r1, r2) = std::thread::scope(|s| {
            let a = s.spawn(|| scan_repo(&dir, &cfg, None).unwrap());
            let b = s.spawn(|| scan_repo(&dir, &cfg, None).unwrap());
            (a.join().unwrap(), b.join().unwrap())
        });

        for fmt in formats {
            let out1 = render(&r1, fmt, true).unwrap();
            let out2 = render(&r2, fmt, true).unwrap();
            assert_eq!(
                out1, out2,
                "non-deterministic output on fixture {name} for format {fmt:?}"
            );
        }
    }
}
