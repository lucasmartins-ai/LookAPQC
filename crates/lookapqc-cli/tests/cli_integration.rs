use std::fs;
use std::process::Command;
use tempfile::tempdir;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_lookapqc")
}

#[test]
fn init_creates_config_and_fails_with_exit_2_when_present() {
    let dir = tempdir().unwrap();

    let first = Command::new(bin_path())
        .arg("init")
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert_eq!(first.status.code(), Some(0));
    assert!(dir.path().join("lookapqc.toml").exists());

    let second = Command::new(bin_path())
        .arg("init")
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert_eq!(second.status.code(), Some(2));
}

#[test]
fn scan_writes_multi_outputs_and_enforces_fail_on_blocker_and_no_color() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("Dockerfile"), "FROM alpine:3.22\n").unwrap();
    fs::write(
        dir.path().join("nginx.conf"),
        "http {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve prime256v1;\n  large_client_header_buffers 4 4k;\n}\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("auth.ts"),
        "import jwt from 'jsonwebtoken';\nexport function f(p: any, k: string) { return jwt.sign(p, k, { algorithm: 'RS256' }); }\n",
    )
    .unwrap();

    let out_dir = tempdir().unwrap();
    let cbom = out_dir.path().join("nested/cbom.json");
    let sarif = out_dir.path().join("nested/out.sarif");
    let json = out_dir.path().join("nested/agent.json");

    let run_pass = Command::new(bin_path())
        .arg("scan")
        .arg(dir.path())
        .arg("--out-cbom")
        .arg(&cbom)
        .arg("--out-sarif")
        .arg(&sarif)
        .arg("--out-json")
        .arg(&json)
        .arg("--fail-on")
        .arg("none")
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert_eq!(run_pass.status.code(), Some(0));

    let stdout_str = String::from_utf8_lossy(&run_pass.stdout);
    assert!(!stdout_str.contains("\x1b["));
    assert!(cbom.exists());
    assert!(sarif.exists());
    assert!(json.exists());

    let run_fail = Command::new(bin_path())
        .arg("scan")
        .arg(dir.path())
        .arg("--fail-on")
        .arg("blocker")
        .output()
        .unwrap();
    assert_eq!(run_fail.status.code(), Some(1));
}

#[test]
fn invalid_config_returns_exit_code_2() {
    let dir = tempdir().unwrap();
    let bad_cfg = dir.path().join("bad.toml");
    fs::write(&bad_cfg, "[policy\nfail").unwrap();

    let res = Command::new(bin_path())
        .arg("scan")
        .arg(dir.path())
        .arg("--config")
        .arg(&bad_cfg)
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(2));
}

#[test]
fn accepts_documented_policy_names_and_rejects_shared_output_paths() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("app.py"), "x = 1\n").unwrap();

    for policy in ["ncsc-2028", "dora", "nist-8547"] {
        let res = Command::new(bin_path())
            .arg("scan")
            .arg(dir.path())
            .arg("--policy")
            .arg(policy)
            .output()
            .unwrap();
        assert_eq!(
            res.status.code(),
            Some(0),
            "expected exit 0 for --policy {policy}"
        );
    }

    let out_dir = tempdir().unwrap();
    let shared = out_dir.path().join("report.json");
    let collision = Command::new(bin_path())
        .arg("scan")
        .arg(dir.path())
        .arg("--out-sarif")
        .arg(&shared)
        .arg("--out-json")
        .arg(&shared)
        .output()
        .unwrap();
    assert_eq!(collision.status.code(), Some(2));
}

#[cfg(unix)]
#[test]
fn refuses_symlink_output_and_dangling_init_target() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("app.py"), "x = 1\n").unwrap();

    let outside = tempdir().unwrap();
    let victim = outside.path().join("victim.json");
    fs::write(&victim, "keep-me").unwrap();

    let symlink_out = dir.path().join("out.json");
    std::os::unix::fs::symlink(&victim, &symlink_out).unwrap();

    let res = Command::new(bin_path())
        .arg("scan")
        .arg(dir.path())
        .arg("--out-json")
        .arg(&symlink_out)
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(2));
    assert_eq!(fs::read_to_string(&victim).unwrap(), "keep-me");

    let dangling_toml = dir.path().join("lookapqc.toml");
    std::os::unix::fs::symlink(outside.path().join("nonexistent.toml"), &dangling_toml).unwrap();
    let init_res = Command::new(bin_path())
        .arg("init")
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert_eq!(init_res.status.code(), Some(2));
}

#[test]
fn plan_codemod_and_slice_cli_workflow_end_to_end() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("Dockerfile"), "FROM alpine:3.22\n").unwrap();
    let orig_nginx = "http {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve prime256v1;\n  large_client_header_buffers 4 4k;\n}\n";
    fs::write(dir.path().join("nginx.conf"), orig_nginx).unwrap();
    fs::write(
        dir.path().join("auth.ts"),
        "import jwt from 'jsonwebtoken';\nexport function sign(p: any, k: string) { return jwt.sign(p, k, { algorithm: 'RS256' }); }\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("schema.prisma"),
        "model Session {\n  id String @id\n  accessToken String @db.VarChar(512)\n}\n",
    )
    .unwrap();

    let out_dir = tempdir().unwrap();
    let plan_out = out_dir.path().join("plan.json");

    // 1. plan --format json --out
    let plan_res = Command::new(bin_path())
        .args(["plan"])
        .arg(dir.path())
        .args(["--format", "json", "--out"])
        .arg(&plan_out)
        .output()
        .unwrap();
    assert_eq!(plan_res.status.code(), Some(0));
    assert!(plan_out.exists());

    // 2. codemod default (dry-run) must NOT mutate nginx.conf
    let dry_res = Command::new(bin_path())
        .args(["codemod"])
        .arg(dir.path())
        .args(["--format", "json"])
        .output()
        .unwrap();
    assert_eq!(dry_res.status.code(), Some(0));
    assert_eq!(
        fs::read_to_string(dir.path().join("nginx.conf")).unwrap(),
        orig_nginx
    );

    // 3. codemod --apply mutates nginx.conf cleanly
    let apply_res = Command::new(bin_path())
        .args(["codemod"])
        .arg(dir.path())
        .args(["--apply", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(apply_res.status.code(), Some(0));
    let updated_nginx = fs::read_to_string(dir.path().join("nginx.conf")).unwrap();
    assert!(updated_nginx.contains("X25519MLKEM768:X25519:prime256v1"));
    assert!(updated_nginx.contains("large_client_header_buffers 4 16k;"));

    // 4. slice --all-agent-refactors --format json outputs schema slice
    let slice_res = Command::new(bin_path())
        .args(["slice"])
        .arg(dir.path())
        .args(["--all-agent-refactors", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(slice_res.status.code(), Some(0));
    let slice_stdout = String::from_utf8_lossy(&slice_res.stdout);
    assert!(slice_stdout.contains("model Session"));

    // 5. slice --finding missing ID returns exit code 2
    let bad_slice = Command::new(bin_path())
        .args(["slice"])
        .arg(dir.path())
        .args(["--finding", "f-9999"])
        .output()
        .unwrap();
    assert_eq!(bad_slice.status.code(), Some(2));

    // 6. verify passes (exit 0) on the remediated nginx.conf, and fails (exit 1) when draft injected
    let verify_ok = Command::new(bin_path())
        .args(["verify"])
        .arg(dir.path())
        .args(["--changed", "nginx.conf", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(verify_ok.status.code(), Some(0));

    fs::write(
        dir.path().join("draft.ts"),
        "export const k = 'Kyber768';\n",
    )
    .unwrap();
    let verify_fail = Command::new(bin_path())
        .args(["verify"])
        .arg(dir.path())
        .args(["--changed", "draft.ts"])
        .output()
        .unwrap();
    assert_eq!(verify_fail.status.code(), Some(1));

    // 7. verify with --probe without --allow-network-probe returns exit code 2
    let verify_denied = Command::new(bin_path())
        .args(["verify"])
        .arg(dir.path())
        .args(["--probe", "example.com:443"])
        .output()
        .unwrap();
    assert_eq!(verify_denied.status.code(), Some(2));
}

#[test]
fn scan_supports_cbom_spec_1_6_and_detects_lpqc013_cookie_overflow() {
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join("bff.ts"),
        "export function login(res: any, jwt: string) { res.cookie('id_token', jwt); }\n",
    )
    .unwrap();

    let cbom_res = Command::new(bin_path())
        .args(["scan"])
        .arg(dir.path())
        .args([
            "--format",
            "cyclonedx",
            "--cbom-spec",
            "1.6",
            "--fail-on",
            "blocker",
        ])
        .output()
        .unwrap();
    assert_eq!(cbom_res.status.code(), Some(1));
    let body = String::from_utf8_lossy(&cbom_res.stdout);
    assert!(body.contains("\"specVersion\": \"1.6\""));

    let json_res = Command::new(bin_path())
        .args(["scan"])
        .arg(dir.path())
        .args(["--format", "agent-json"])
        .output()
        .unwrap();
    assert_eq!(json_res.status.code(), Some(0));
    let agent = String::from_utf8_lossy(&json_res.stdout);
    assert!(agent.contains("\"rule\": \"LPQC013\""));
}

#[test]
fn scan_exits_2_on_invalid_compat_override_and_applies_a_valid_one() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("Dockerfile"), "FROM alpine:3.22\n").unwrap();
    fs::write(
        dir.path().join("nginx.conf"),
        "http {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve prime256v1;\n}\n",
    )
    .unwrap();
    fs::create_dir(dir.path().join("compat-overrides")).unwrap();
    fs::write(
        dir.path().join("lookapqc.toml"),
        "[compat]\ndb_dir = \"compat-overrides\"\n",
    )
    .unwrap();

    fs::write(
        dir.path().join("compat-overrides/openssl.toml"),
        "schema = 1\n[[entry]\nid = \"broken\"\n",
    )
    .unwrap();
    let bad = Command::new(bin_path())
        .arg("scan")
        .arg(dir.path())
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("compatibility database"));

    fs::write(
        dir.path().join("compat-overrides/openssl.toml"),
        "schema = 1\n\n[[entry]]\nid = \"openssl-hybrid-kex-default\"\nowner = \"openssl\"\ncompatible_from = \"3.6\"\ndefault_behavior = \"operator pin\"\nsource = \"https://example.org/policy\"\nlast_verified = \"2026-12-04\"\n",
    )
    .unwrap();
    let good = Command::new(bin_path())
        .arg("scan")
        .arg(dir.path())
        .arg("--format")
        .arg("agent-json")
        .output()
        .unwrap();
    assert_eq!(good.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&good.stdout);
    // alpine:3.22 ships OpenSSL 3.5, below the overridden 3.6 boundary.
    assert!(stdout.contains("\"LPQC004\""), "{stdout}");
}
