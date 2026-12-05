use std::fs;
use std::path::{Path, PathBuf};

use lookapqc_codemod::{
    CodemodOptions, PlanBucket, build_plan, extract_all_agent_slices, render_codemod_json,
    render_plan_json, render_slices_json, run_codemod,
};
use lookapqc_core::{LookapqcConfig, scan_repo};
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

fn temp_fixture_copy(name: &str) -> TempDir {
    let tmp = tempfile::tempdir().unwrap();
    copy_dir_recursive(&fixture_path(name), tmp.path());
    tmp
}

#[test]
fn nginx_old_openssl_skips_safely_and_leaves_disk_untouched() {
    let tmp = temp_fixture_copy("nginx-old-openssl");
    let before = fs::read_to_string(tmp.path().join("nginx.conf")).unwrap();
    let cfg = LookapqcConfig::default();
    let report = scan_repo(tmp.path(), &cfg, None).unwrap();

    let codemod_res = run_codemod(
        tmp.path(),
        &report,
        &cfg,
        &CodemodOptions {
            apply: true,
            only: vec![],
            verify_tools: false,
        },
    )
    .unwrap();

    assert!(codemod_res.patches.is_empty());
    assert!(!codemod_res.applied);
    assert!(
        codemod_res
            .skipped_unsafe
            .iter()
            .any(|s| s.rule == "LPQC004")
    );
    assert_eq!(
        fs::read_to_string(tmp.path().join("nginx.conf")).unwrap(),
        before
    );
}

#[test]
fn nginx_modern_pinned_applies_codemod_and_clears_lpqc003_on_rescan() {
    let tmp = temp_fixture_copy("nginx-modern-pinned");
    let cfg = LookapqcConfig::default();
    let report = scan_repo(tmp.path(), &cfg, None).unwrap();
    assert!(report.findings.iter().any(|f| f.rule == "LPQC003"));

    let codemod_res = run_codemod(
        tmp.path(),
        &report,
        &cfg,
        &CodemodOptions {
            apply: true,
            only: vec![],
            verify_tools: false,
        },
    )
    .unwrap();

    assert!(codemod_res.applied);
    assert_eq!(codemod_res.patches.len(), 1);
    assert!(
        fs::read_to_string(tmp.path().join("nginx.conf"))
            .unwrap()
            .contains("X25519MLKEM768:X25519:prime256v1")
    );

    let after = scan_repo(tmp.path(), &cfg, None).unwrap();
    assert!(!after.findings.iter().any(|f| f.rule == "LPQC003"));
}

#[test]
fn go_tls_pin_applies_codemod_and_routes_draft_to_slice() {
    let tmp = temp_fixture_copy("go-tls-pin-and-draft");
    let cfg = LookapqcConfig::default();
    let report = scan_repo(tmp.path(), &cfg, None).unwrap();

    let codemod_res = run_codemod(
        tmp.path(),
        &report,
        &cfg,
        &CodemodOptions {
            apply: true,
            only: vec![],
            verify_tools: false,
        },
    )
    .unwrap();
    assert!(codemod_res.applied);
    assert!(
        fs::read_to_string(tmp.path().join("server.go"))
            .unwrap()
            .contains("tls.X25519MLKEM768, tls.CurveP256")
    );

    let after = scan_repo(tmp.path(), &cfg, None).unwrap();
    assert!(!after.findings.iter().any(|f| f.rule == "LPQC003"));
    assert!(after.findings.iter().any(|f| f.rule == "LPQC001"));

    let slices = extract_all_agent_slices(tmp.path(), &after, &cfg).unwrap();
    assert!(slices.iter().any(|s| s.rule == "LPQC001"));
}

#[test]
fn fullstack_jwt_overflow_updates_nginx_buffers_and_leaves_prisma_for_slice() {
    let tmp = temp_fixture_copy("fullstack-jwt-overflow");
    let prisma_before = fs::read_to_string(tmp.path().join("prisma/schema.prisma")).unwrap();
    let cfg = LookapqcConfig::default();
    let report = scan_repo(tmp.path(), &cfg, None).unwrap();

    let plan = build_plan(&report, &cfg);
    assert!(
        plan.steps
            .iter()
            .any(|s| s.bucket == PlanBucket::AutoCodemod && s.rule == "LPQC011")
    );
    assert!(
        plan.steps
            .iter()
            .any(|s| s.bucket == PlanBucket::AgentRefactor && s.rule == "LPQC012")
    );
    assert!(
        plan.external_blockers
            .iter()
            .any(|b| b.supplier == "jsonwebtoken" && b.rule == "LPQC007")
    );

    let codemod_res = run_codemod(
        tmp.path(),
        &report,
        &cfg,
        &CodemodOptions {
            apply: true,
            only: vec![],
            verify_tools: false,
        },
    )
    .unwrap();
    assert!(codemod_res.applied);
    assert!(
        fs::read_to_string(tmp.path().join("deploy/nginx.conf"))
            .unwrap()
            .contains("large_client_header_buffers 4 16k;")
    );
    assert_eq!(
        fs::read_to_string(tmp.path().join("prisma/schema.prisma")).unwrap(),
        prisma_before
    );

    let after = scan_repo(tmp.path(), &cfg, None).unwrap();
    assert!(!after.findings.iter().any(|f| f.rule == "LPQC011"));

    let slices = extract_all_agent_slices(tmp.path(), &after, &cfg).unwrap();
    assert!(
        slices
            .iter()
            .any(|s| s.rule == "LPQC012" && s.code.contains("model Session"))
    );
}

#[test]
fn openssh_pinned_applies_codemod_and_clears_lpqc005_on_rescan() {
    let tmp = temp_fixture_copy("openssh-pinned");
    let cfg = LookapqcConfig::default();
    let report = scan_repo(tmp.path(), &cfg, None).unwrap();
    assert!(report.findings.iter().any(|f| f.rule == "LPQC005"));

    let codemod_res = run_codemod(
        tmp.path(),
        &report,
        &cfg,
        &CodemodOptions {
            apply: true,
            only: vec![],
            verify_tools: false,
        },
    )
    .unwrap();
    assert!(codemod_res.applied);
    assert!(
        fs::read_to_string(tmp.path().join("sshd_config"))
            .unwrap()
            .contains("KexAlgorithms mlkem768x25519-sha256,curve25519-sha256,ecdh-sha2-nistp256")
    );

    let after = scan_repo(tmp.path(), &cfg, None).unwrap();
    assert!(!after.findings.iter().any(|f| f.rule == "LPQC005"));
}

#[test]
fn python_crypto_and_certs_routes_blockers_and_runtime_cleanly() {
    let tmp = temp_fixture_copy("python-crypto-and-certs");
    let cfg = LookapqcConfig::default();
    let report = scan_repo(tmp.path(), &cfg, None).unwrap();
    let plan = build_plan(&report, &cfg);

    assert!(plan.external_blockers.iter().any(|b| b.rule == "LPQC007"));
    assert!(plan.external_blockers.iter().any(|b| b.rule == "LPQC010"));
    assert!(
        plan.steps
            .iter()
            .any(|s| s.bucket == PlanBucket::RuntimeUpgradeRequired)
    );
}

/// Every file under `root` with its bytes, keyed by repo-relative path.
fn tree_snapshot(root: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    fn walk(root: &Path, dir: &Path, out: &mut std::collections::BTreeMap<PathBuf, Vec<u8>>) {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if entry.file_type().unwrap().is_dir() {
                walk(root, &path, out);
            } else {
                let rel = path.strip_prefix(root).unwrap().to_path_buf();
                out.insert(rel, fs::read(&path).unwrap());
            }
        }
    }
    let mut out = std::collections::BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn apply_all() -> CodemodOptions {
    CodemodOptions {
        apply: true,
        only: vec![],
        verify_tools: false,
    }
}

#[test]
fn java_spring_jwt_jpa_refuses_the_legacy_jdk_pin_and_routes_the_rest_to_agents() {
    let tmp = temp_fixture_copy("java-spring-jwt-jpa");
    let before = tree_snapshot(tmp.path());
    let cfg = LookapqcConfig::default();
    let report = scan_repo(tmp.path(), &cfg, None).unwrap();

    let res = run_codemod(tmp.path(), &report, &cfg, &apply_all()).unwrap();
    assert!(res.patches.is_empty(), "{:#?}", res.patches);
    assert!(!res.applied);
    let pin_refusal = res
        .skipped_unsafe
        .iter()
        .find(|s| {
            s.rule == "LPQC004" && s.location == "src/main/java/com/acme/tls/TlsConfig.java:9"
        })
        .expect("the setNamedGroups pin on JDK 21 is refused");
    assert!(!pin_refusal.reason.is_empty());
    assert_eq!(
        tree_snapshot(tmp.path()),
        before,
        "a refusal must not touch disk"
    );

    let plan = build_plan(&report, &cfg);
    assert_eq!(plan.summary.auto_codemod, 0);
    assert!(plan.steps.iter().any(|s| {
        s.bucket == PlanBucket::RuntimeUpgradeRequired
            && s.rule == "LPQC004"
            && s.primary.starts_with("Dockerfile:")
    }));
    for rule in ["LPQC008", "LPQC011", "LPQC012", "LPQC013"] {
        assert!(
            plan.steps
                .iter()
                .any(|s| s.bucket == PlanBucket::AgentRefactor && s.rule == rule && s.slice_ready),
            "{rule} should be a slice-ready agent refactor: {:#?}",
            plan.steps
        );
    }
    assert!(
        plan.external_blockers
            .iter()
            .any(|b| b.rule == "LPQC007" && b.supplier == "io.jsonwebtoken:jjwt-api")
    );

    let slices = extract_all_agent_slices(tmp.path(), &report, &cfg).unwrap();
    assert!(
        slices.iter().any(
            |s| s.rule == "LPQC008" && s.code.contains("KeyPairGenerator.getInstance(\"RSA\")")
        )
    );
}

#[test]
fn jvm_kotlin_scala_pinned_applies_both_kotlin_pins_and_keeps_scala_findings() {
    let tmp = temp_fixture_copy("jvm-kotlin-scala-pinned");
    let kotlin = "src/main/kotlin/com/acme/edge/TlsClient.kt";
    let scala = "src/main/scala/com/acme/signing/TokenSigner.scala";
    let scala_before = fs::read(tmp.path().join(scala)).unwrap();
    let cfg = LookapqcConfig::default();
    let report = scan_repo(tmp.path(), &cfg, None).unwrap();

    let res = run_codemod(tmp.path(), &report, &cfg, &apply_all()).unwrap();
    assert!(res.applied && res.verification_passed, "{res:#?}");
    assert!(res.skipped_unsafe.iter().all(|s| s.rule != "LPQC003"));
    assert_eq!(res.patches.len(), 1);
    assert_eq!(res.patches[0].path, kotlin);
    assert_eq!(res.patches[0].finding_ids.len(), 2);

    let patched = fs::read_to_string(tmp.path().join(kotlin)).unwrap();
    assert!(
        patched
            .contains(r#"params.setNamedGroups(arrayOf("X25519MLKEM768", "secp256r1", "x25519"))"#)
    );
    assert!(patched.contains(r#"val context = SSLContext.getInstance("TLS")"#));
    assert_eq!(fs::read(tmp.path().join(scala)).unwrap(), scala_before);

    let after = scan_repo(tmp.path(), &cfg, None).unwrap();
    assert!(!after.findings.iter().any(|f| f.rule == "LPQC003"));
    assert!(after.findings.iter().any(|f| f.rule == "LPQC001"));
    assert!(after.findings.iter().any(|f| f.rule == "LPQC008"));
    assert!(after.diagnostics.is_empty(), "{:#?}", after.diagnostics);
}

#[test]
fn dotnet_kestrel_efcore_adds_tls13_and_leaves_schema_and_jwt_for_agents() {
    let tmp = temp_fixture_copy("dotnet-kestrel-efcore");
    let tls = "Tls/TlsSetup.cs";
    let before = tree_snapshot(tmp.path());
    let cfg = LookapqcConfig::default();
    let report = scan_repo(tmp.path(), &cfg, None).unwrap();

    let plan = build_plan(&report, &cfg);
    assert!(
        plan.steps
            .iter()
            .any(|s| s.bucket == PlanBucket::AutoCodemod && s.rule == "LPQC003")
    );
    assert!(
        plan.steps
            .iter()
            .any(|s| s.bucket == PlanBucket::AgentRefactor && s.rule == "LPQC012")
    );

    let res = run_codemod(tmp.path(), &report, &cfg, &apply_all()).unwrap();
    assert!(res.applied && res.verification_passed, "{res:#?}");
    assert_eq!(res.patches.len(), 1);
    assert_eq!(res.patches[0].path, tls);
    assert!(
        fs::read_to_string(tmp.path().join(tls))
            .unwrap()
            .contains("EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,")
    );

    // Only the TLS setup file changed.
    let mut after_tree = tree_snapshot(tmp.path());
    let mut before_tree = before;
    after_tree.remove(Path::new(tls));
    before_tree.remove(Path::new(tls));
    assert_eq!(after_tree, before_tree);

    let after = scan_repo(tmp.path(), &cfg, None).unwrap();
    assert!(!after.findings.iter().any(|f| f.rule == "LPQC003"));
    for rule in ["LPQC007", "LPQC011", "LPQC012", "LPQC013"] {
        assert!(
            after.findings.iter().any(|f| f.rule == rule),
            "{rule} must remain"
        );
    }
    assert!(after.diagnostics.is_empty(), "{:#?}", after.diagnostics);
}

#[test]
fn phase2_outputs_are_byte_identical_across_repeated_runs_for_all_fixtures() {
    let mut fixtures: Vec<String> = fs::read_dir(fixture_path(""))
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    fixtures.sort();
    assert!(fixtures.len() >= 12, "{fixtures:?}");

    let cfg = LookapqcConfig::default();
    for name in &fixtures {
        let dir = fixture_path(name);
        let (r1, r2) = std::thread::scope(|s| {
            let a = s.spawn(|| scan_repo(&dir, &cfg, None).unwrap());
            let b = s.spawn(|| scan_repo(&dir, &cfg, None).unwrap());
            (a.join().unwrap(), b.join().unwrap())
        });

        let p1 = render_plan_json(&build_plan(&r1, &cfg)).unwrap();
        let p2 = render_plan_json(&build_plan(&r2, &cfg)).unwrap();
        assert_eq!(p1, p2, "non-deterministic plan on fixture {name}");

        let dry = CodemodOptions::default();
        let c1 = render_codemod_json(&run_codemod(&dir, &r1, &cfg, &dry).unwrap()).unwrap();
        let c2 = render_codemod_json(&run_codemod(&dir, &r2, &cfg, &dry).unwrap()).unwrap();
        assert_eq!(
            c1, c2,
            "non-deterministic dry-run codemod on fixture {name}"
        );

        let s1 = render_slices_json(&extract_all_agent_slices(&dir, &r1, &cfg).unwrap()).unwrap();
        let s2 = render_slices_json(&extract_all_agent_slices(&dir, &r2, &cfg).unwrap()).unwrap();
        assert_eq!(s1, s2, "non-deterministic slices on fixture {name}");
    }
}
