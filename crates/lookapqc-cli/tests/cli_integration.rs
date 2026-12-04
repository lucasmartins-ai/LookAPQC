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
