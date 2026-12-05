use std::fs;
use std::path::{Path, PathBuf};

use lookapqc_codemod::{CodemodOptions, extract_all_agent_slices, run_codemod};
use lookapqc_core::{LookapqcConfig, scan_repo};
use lookapqc_verify::{GateStatus, VerifyOptions, VerifySandboxReport, verify_sandbox};
use tempfile::TempDir;

fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(name)
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let ty = entry.file_type().unwrap();
        let target = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &target);
        } else if ty.is_file() {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn reduction_percent(sliced: usize, full: usize) -> String {
    if full == 0 {
        return "n/a".to_string();
    }
    let saved = full.saturating_sub(sliced) as f64 / full as f64 * 100.0;
    format!("{saved:.1}% reduction")
}

/// True when `gate` failed with at least one violation on `path`.
fn gate_flags(report: &VerifySandboxReport, gate: &str, path: &str) -> bool {
    report.gates.iter().any(|g| {
        g.gate == gate
            && g.status == GateStatus::Fail
            && g.violations.iter().any(|v| v.path == path)
    })
}

fn temp_fixture(name: &str) -> TempDir {
    let tmp = tempfile::tempdir().unwrap();
    copy_dir_recursive(&fixture_path(name), tmp.path());
    tmp
}

#[test]
fn benchmark_all_12_fixtures_token_savings_adversarial_blocks_and_remediation_rate() {
    let cfg = LookapqcConfig::default();

    // 1. Token reduction across fixtures containing AgentRefactor slices (Go, TS/JWT/Prisma,
    //    Envoy, Terraform, Caddy, Java/Kotlin/Scala and C#). Reported per fixture, not pinned
    //    to a fixed number: the estimate moves whenever a fixture or the slicer changes.
    let mut total_full_tokens = 0usize;
    let mut total_slice_tokens = 0usize;
    let mut slice_count = 0usize;

    for name in [
        "fullstack-jwt-overflow",
        "go-tls-pin-and-draft",
        "python-crypto-and-certs",
        "envoy-pinned-and-draft",
        "terraform-aws-alb",
        "caddy-pinned",
        "java-spring-jwt-jpa",
        "jvm-kotlin-scala-pinned",
        "dotnet-kestrel-efcore",
    ] {
        let dir = fixture_path(name);
        let report = scan_repo(&dir, &cfg, None).unwrap();
        let slices = extract_all_agent_slices(&dir, &report, &cfg).unwrap();
        let (mut full, mut sliced) = (0usize, 0usize);
        for s in &slices {
            full += s.metrics.estimated_full_tokens;
            sliced += s.metrics.estimated_slice_tokens;
        }
        println!(
            "benchmark slices {name}: {} slices, {sliced}/{full} estimated tokens ({})",
            slices.len(),
            reduction_percent(sliced, full)
        );
        slice_count += slices.len();
        total_full_tokens += full;
        total_slice_tokens += sliced;
    }
    println!(
        "benchmark slices total: {slice_count} slices, {total_slice_tokens}/{total_full_tokens} estimated tokens ({})",
        reduction_percent(total_slice_tokens, total_full_tokens)
    );
    assert!(slice_count >= 5);
    assert!(total_slice_tokens <= total_full_tokens);

    // 2. Happy-path automated remediation + verify_sandbox across auto-remediable fixtures.
    let mut happy_passed = 0usize;
    let happy_fixtures = [
        "nginx-modern-pinned",
        "openssh-pinned",
        "go-tls-pin-and-draft",
        "fullstack-jwt-overflow",
        "jvm-kotlin-scala-pinned",
        "dotnet-kestrel-efcore",
    ];
    for name in happy_fixtures {
        let tmp = temp_fixture(name);
        let before = scan_repo(tmp.path(), &cfg, None).unwrap();
        let codemod = run_codemod(
            tmp.path(),
            &before,
            &cfg,
            &CodemodOptions {
                apply: true,
                only: vec![],
                verify_tools: false,
            },
        )
        .unwrap();
        assert!(codemod.applied, "expected codemod to apply on {name}");

        let verified = verify_sandbox(
            tmp.path(),
            &cfg,
            &VerifyOptions {
                baseline_report: Some(before),
                ..VerifyOptions::default()
            },
        )
        .unwrap();
        assert!(
            verified.passed,
            "verify_sandbox failed on happy fixture {name}: {verified:?}"
        );
        happy_passed += 1;
    }
    assert_eq!(happy_passed, happy_fixtures.len());

    // 3. Adversarial agent mutations (draft Kyber768, TLSv1 downgrade, schema shrink overflow,
    //    legacy runtime ML-KEM break, Kotlin draft named group, C# TLS 1.1 cap) -> 100% caught
    //    by verify_sandbox.
    let mut adversarial_caught = 0usize;

    // Case A: Agent introduces Kyber768
    let adv_a = temp_fixture("go-tls-pin-and-draft");
    let adv_a_base = scan_repo(adv_a.path(), &cfg, None).unwrap();
    fs::write(
        adv_a.path().join("server.go"),
        "package main\nfunc k() string { return \"Kyber768\" }\n",
    )
    .unwrap();
    let res_a = verify_sandbox(
        adv_a.path(),
        &cfg,
        &VerifyOptions {
            baseline_report: Some(adv_a_base),
            changed_files: vec!["server.go".to_string()],
            ..VerifyOptions::default()
        },
    )
    .unwrap();
    assert!(!res_a.passed);
    assert!(
        res_a
            .gates
            .iter()
            .any(|g| g.gate == "no_obsolete_drafts" && g.status == GateStatus::Fail)
    );
    adversarial_caught += 1;

    // Case B: Agent downgrades Nginx to SSLv3
    let adv_b = temp_fixture("nginx-modern-pinned");
    let adv_b_base = scan_repo(adv_b.path(), &cfg, None).unwrap();
    fs::write(
        adv_b.path().join("nginx.conf"),
        "http {\n  ssl_protocols SSLv3 TLSv1.2;\n}\n",
    )
    .unwrap();
    let res_b = verify_sandbox(
        adv_b.path(),
        &cfg,
        &VerifyOptions {
            baseline_report: Some(adv_b_base),
            ..VerifyOptions::default()
        },
    )
    .unwrap();
    assert!(!res_b.passed);
    assert!(
        res_b
            .gates
            .iter()
            .any(|g| g.gate == "no_algorithm_downgrade" && g.status == GateStatus::Fail)
    );
    adversarial_caught += 1;

    // Case C: Agent shrinks SQL column causing overflow
    let adv_c = temp_fixture("fullstack-jwt-overflow");
    let adv_c_base = scan_repo(adv_c.path(), &cfg, None).unwrap();
    fs::write(
        adv_c.path().join("prisma/schema.prisma"),
        "model Session {\n  id String @id\n  accessToken String @db.VarChar(128)\n}\n",
    )
    .unwrap();
    let res_c = verify_sandbox(
        adv_c.path(),
        &cfg,
        &VerifyOptions {
            baseline_report: Some(adv_c_base),
            changed_files: vec!["prisma/schema.prisma".to_string()],
            ..VerifyOptions::default()
        },
    )
    .unwrap();
    assert!(!res_c.passed);
    assert!(
        res_c
            .gates
            .iter()
            .any(|g| g.gate == "byte_budget_safety" && g.status == GateStatus::Fail)
    );
    adversarial_caught += 1;

    // Case D: Agent forces X25519MLKEM768 onto Debian Bookworm legacy OpenSSL
    let adv_d = temp_fixture("nginx-old-openssl");
    let adv_d_base = scan_repo(adv_d.path(), &cfg, None).unwrap();
    fs::write(
        adv_d.path().join("nginx.conf"),
        "http {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768:X25519;\n}\n",
    )
    .unwrap();
    let res_d = verify_sandbox(
        adv_d.path(),
        &cfg,
        &VerifyOptions {
            baseline_report: Some(adv_d_base),
            ..VerifyOptions::default()
        },
    )
    .unwrap();
    assert!(!res_d.passed);
    assert!(
        res_d
            .gates
            .iter()
            .any(|g| g.gate == "no_new_parse_or_runtime_breaks" && g.status == GateStatus::Fail)
    );
    adversarial_caught += 1;

    // Case E: Agent swaps the Kotlin named-group pin for the Kyber768 draft
    let adv_e = temp_fixture("jvm-kotlin-scala-pinned");
    let adv_e_base = scan_repo(adv_e.path(), &cfg, None).unwrap();
    let kotlin = adv_e
        .path()
        .join("src/main/kotlin/com/acme/edge/TlsClient.kt");
    let mutated = fs::read_to_string(&kotlin).unwrap().replace(
        r#"arrayOf("secp256r1", "x25519")"#,
        r#"arrayOf("Kyber768", "x25519")"#,
    );
    fs::write(&kotlin, mutated).unwrap();
    let res_e = verify_sandbox(
        adv_e.path(),
        &cfg,
        &VerifyOptions {
            baseline_report: Some(adv_e_base),
            ..VerifyOptions::default()
        },
    )
    .unwrap();
    assert!(!res_e.passed);
    // The violation must point at the mutated Kotlin file, not the Scala comment that already
    // carried `Kyber768` in the baseline.
    assert!(
        gate_flags(
            &res_e,
            "no_obsolete_drafts",
            "src/main/kotlin/com/acme/edge/TlsClient.kt"
        ),
        "{res_e:#?}"
    );
    adversarial_caught += 1;

    // Case F: Agent lowers the C# EnabledSslProtocols cap to TLS 1.1
    let adv_f = temp_fixture("dotnet-kestrel-efcore");
    let adv_f_base = scan_repo(adv_f.path(), &cfg, None).unwrap();
    let tls = adv_f.path().join("Tls/TlsSetup.cs");
    let mutated = fs::read_to_string(&tls)
        .unwrap()
        .replace("SslProtocols.Tls12,", "SslProtocols.Tls11,");
    fs::write(&tls, mutated).unwrap();
    let res_f = verify_sandbox(
        adv_f.path(),
        &cfg,
        &VerifyOptions {
            baseline_report: Some(adv_f_base),
            ..VerifyOptions::default()
        },
    )
    .unwrap();
    assert!(!res_f.passed);
    assert!(
        gate_flags(&res_f, "no_algorithm_downgrade", "Tls/TlsSetup.cs"),
        "{res_f:#?}"
    );
    adversarial_caught += 1;

    assert_eq!(adversarial_caught, 6);
    println!(
        "benchmark verify_sandbox: {happy_passed}/{} happy paths passed, {adversarial_caught}/6 adversarial mutations caught",
        happy_fixtures.len()
    );
}
