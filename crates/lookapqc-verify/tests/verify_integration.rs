use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::thread;

use lookapqc_core::{
    Finding, LookapqcConfig, ReadinessStatus, Severity, SizeBudgetKind, SizeBudgetStatus,
    SourceSpan, ThreatClass, scan_repo,
};
use lookapqc_verify::{
    BaselineSource, GateStatus, ProbePolicy, TlsProbeOutcome, VerifyError, VerifyOptions,
    is_ip_allowed, verify_sandbox,
};
use rcgen::{CertifiedKey, generate_simple_self_signed};
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use tempfile::TempDir;

fn init_git_repo(dir: &Path) {
    let run = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .expect("git command should run");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-q"]);
    run(&["config", "user.email", "test@lookapqc.local"]);
    run(&["config", "user.name", "LookAPQC Test"]);
    run(&["add", "."]);
    run(&["commit", "-q", "-m", "baseline"]);
}

#[test]
fn static_gates_enforce_draft_downgrade_budget_runtime_and_secrets_with_git_baseline() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("Dockerfile"), "FROM alpine:3.22\n").unwrap();
    fs::write(
        dir.path().join("nginx.conf"),
        "http {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768:X25519;\n}\n",
    )
    .unwrap();
    init_git_repo(dir.path());

    let cfg = LookapqcConfig::default();

    // 1. Clean state passes all static gates (and preserves ClientHello SizeAdvisory without failing!).
    let clean = verify_sandbox(
        dir.path(),
        &cfg,
        &VerifyOptions {
            baseline_ref: Some("HEAD".to_string()),
            ..VerifyOptions::default()
        },
    )
    .unwrap();
    assert!(clean.passed);
    assert!(clean.gates.iter().all(|g| g.status != GateStatus::Fail));

    // 2. Reject leading-dash baseline ref (flag-injection guard).
    let bad_ref = verify_sandbox(
        dir.path(),
        &cfg,
        &VerifyOptions {
            baseline_ref: Some("--upload-pack=evil".to_string()),
            ..VerifyOptions::default()
        },
    )
    .unwrap_err();
    assert!(matches!(bad_ref, VerifyError::InvalidBaselineRef { .. }));

    // 3. Inject obsolete draft (`Kyber768`), TLSv1.0 downgrade, and a private key block -> Fail.
    fs::write(
        dir.path().join("tls.go"),
        "package main\nimport \"crypto/tls\"\nfunc cfg() *tls.Config { return &tls.Config{ MinVersion: tls.VersionTLS10 } }\n// Kyber768\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("app.ts"),
        "export const alg = 'Kyber768';\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("leaked.key"),
        "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ\n-----END PRIVATE KEY-----\n",
    )
    .unwrap();

    let blocked = verify_sandbox(
        dir.path(),
        &cfg,
        &VerifyOptions {
            baseline_ref: Some("HEAD".to_string()),
            changed_files: vec![
                "tls.go".to_string(),
                "app.ts".to_string(),
                "leaked.key".to_string(),
            ],
            ..VerifyOptions::default()
        },
    )
    .unwrap();
    assert!(!blocked.passed);

    let gate_status = |name: &str| {
        blocked
            .gates
            .iter()
            .find(|g| g.gate == name)
            .map(|g| g.status)
            .unwrap()
    };
    assert_eq!(gate_status("no_obsolete_drafts"), GateStatus::Fail);
    assert_eq!(gate_status("no_algorithm_downgrade"), GateStatus::Fail);
    assert_eq!(gate_status("secret_hygiene"), GateStatus::Fail);

    // Ensure private key base64 body never leaks into violations JSON!
    let json_text = lookapqc_verify::render_verify_json(&blocked).unwrap();
    assert!(!json_text.contains("MIIEvQIBADAN"));
}

fn copy_fixture(name: &str, dst: &Path) {
    fn copy_dir(src: &Path, dst: &Path) {
        fs::create_dir_all(dst).unwrap();
        for entry in fs::read_dir(src).unwrap() {
            let entry = entry.unwrap();
            let target = dst.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_dir(&entry.path(), &target);
            } else {
                fs::copy(entry.path(), target).unwrap();
            }
        }
    }
    let src = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(name);
    copy_dir(&src, dst);
}

#[test]
fn wave1_codemods_pass_verify_sandbox_against_the_git_baseline() {
    for (fixture, patched_file) in [
        (
            "jvm-kotlin-scala-pinned",
            "src/main/kotlin/com/acme/edge/TlsClient.kt",
        ),
        ("dotnet-kestrel-efcore", "Tls/TlsSetup.cs"),
    ] {
        let dir = TempDir::new().unwrap();
        copy_fixture(fixture, dir.path());
        init_git_repo(dir.path());

        let cfg = LookapqcConfig::default();
        let before = scan_repo(dir.path(), &cfg, None).unwrap();
        let codemod = lookapqc_codemod::run_codemod(
            dir.path(),
            &before,
            &cfg,
            &lookapqc_codemod::CodemodOptions {
                apply: true,
                only: vec![],
                verify_tools: false,
            },
        )
        .unwrap();
        assert!(
            codemod.applied && codemod.verification_passed,
            "{fixture}: {codemod:#?}"
        );
        let patched: Vec<&str> = codemod.patches.iter().map(|p| p.path.as_str()).collect();
        assert_eq!(patched, [patched_file], "{fixture}");
        // The tree under verification differs from the HEAD baseline in exactly the patched file.
        assert_eq!(
            git_stdout(dir.path(), &["diff", "--name-only", "HEAD"]),
            format!("{patched_file}\n"),
            "{fixture}"
        );
        let head_oid = git_stdout(dir.path(), &["rev-parse", "HEAD"]);

        let verified = verify_sandbox(
            dir.path(),
            &cfg,
            &VerifyOptions {
                baseline_ref: Some("HEAD".to_string()),
                ..VerifyOptions::default()
            },
        )
        .unwrap();
        assert_eq!(
            verified.baseline_source,
            BaselineSource::GitRef {
                reference: "HEAD".to_string(),
                commit_oid: head_oid.trim().to_string(),
            },
            "{fixture}"
        );
        assert!(verified.passed, "{fixture}: {verified:#?}");
        assert!(
            verified.gates.iter().all(|g| g.status != GateStatus::Fail),
            "{fixture}: {:#?}",
            verified.gates
        );
    }
}

#[test]
fn verify_blocks_kotlin_named_group_swapped_for_hybrid_kyber_draft() {
    const KOTLIN: &str = "src/main/kotlin/com/acme/edge/TlsClient.kt";
    let dir = TempDir::new().unwrap();
    copy_fixture("jvm-kotlin-scala-pinned", dir.path());
    init_git_repo(dir.path());

    let kotlin = dir.path().join(KOTLIN);
    let original = fs::read_to_string(&kotlin).unwrap();
    let mutated = original.replace(
        r#"arrayOf("secp256r1", "x25519")"#,
        r#"arrayOf("X25519Kyber768Draft00", "x25519")"#,
    );
    assert_ne!(
        mutated, original,
        "fixture no longer has the named-group pin"
    );
    fs::write(&kotlin, mutated).unwrap();

    // No `changed_files`: the lexical token scan stays off, so only an `LPQC001` finding from
    // the Kotlin AST extractor can block this mutation.
    let cfg = LookapqcConfig::default();
    let verified = verify_sandbox(
        dir.path(),
        &cfg,
        &VerifyOptions {
            baseline_ref: Some("HEAD".to_string()),
            ..VerifyOptions::default()
        },
    )
    .unwrap();
    assert!(!verified.passed, "{verified:#?}");
    let gate = verified
        .gates
        .iter()
        .find(|g| g.gate == "no_obsolete_drafts")
        .expect("no_obsolete_drafts gate is always evaluated");
    assert_eq!(gate.status, GateStatus::Fail, "{gate:#?}");
    assert_eq!(gate.violations.len(), 1, "{gate:#?}");
    let violation = &gate.violations[0];
    assert_eq!(violation.rule, "LPQC001");
    assert_eq!(violation.path, KOTLIN);
    assert_eq!(violation.line, 7);
    assert!(
        violation
            .message
            .starts_with("obsolete draft identifier `Kyber768`"),
        "{violation:#?}"
    );
}

fn git_stdout(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .expect("git command should run");
    assert!(out.status.success(), "git {args:?} failed");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Base64-alphabet marker shared by every injected private-key body line.
const KEY_BODY_SENTINEL: &str = "TFBRQ0xFQUtTRU5USU5FT";

/// Private keys planted after the git baseline: a PKCS#8 `.key` file and PEM blocks embedded in
/// Java and C# sources that also carry an `LPQC008` signer, so the slicer has to redact them.
const PLANTED_KEYS: &[(&str, &str)] = &[
    (
        "secrets/service.key",
        "-----BEGIN PRIVATE KEY-----\nTFBRQ0xFQUtTRU5USU5FTEJPRFlMSU5FT05F\nTFBRQ0xFQUtTRU5USU5FTEJPRFlMSU5FVFdP\n-----END PRIVATE KEY-----\n",
    ),
    (
        "src/main/java/com/acme/leak/EmbeddedKey.java",
        "package com.acme.leak;\n\nimport java.security.KeyPairGenerator;\n\npublic class EmbeddedKey {\n    static final String PEM = \"\"\"\n        -----BEGIN PRIVATE KEY-----\n        TFBRQ0xFQUtTRU5USU5FTEpBVkFCTE9DSw\n        -----END PRIVATE KEY-----\n        \"\"\";\n\n    public Object generate() throws Exception {\n        return KeyPairGenerator.getInstance(\"RSA\").generateKeyPair();\n    }\n}\n",
    ),
    (
        "Leak/EmbeddedKey.cs",
        "using System.Security.Cryptography;\n\nnamespace Acme.Leak;\n\npublic static class EmbeddedKey\n{\n    public const string Pem = @\"-----BEGIN EC PRIVATE KEY-----\nTFBRQ0xFQUtTRU5USU5FTENTSEFSUA\n-----END EC PRIVATE KEY-----\";\n\n    public static RSA Create() => RSA.Create(3072);\n}\n",
    ),
];

#[test]
fn no_output_of_any_fixture_leaks_planted_private_key_bytes() {
    use lookapqc_codemod::{
        CodemodOptions, build_plan, extract_all_agent_slices, render_codemod_json,
        render_codemod_terminal, render_plan_json, render_plan_terminal, render_slice_terminal,
        render_slices_json, run_codemod,
    };
    use lookapqc_core::renderers::{OutputFormat, render};

    let fixtures_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures");
    let mut fixtures: Vec<String> = fs::read_dir(&fixtures_root)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    fixtures.sort();
    assert!(fixtures.len() >= 12, "{fixtures:?}");

    let cfg = LookapqcConfig::default();
    for fixture in &fixtures {
        let dir = TempDir::new().unwrap();
        copy_fixture(fixture, dir.path());
        init_git_repo(dir.path());
        for (rel, body) in PLANTED_KEYS {
            let path = dir.path().join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, body).unwrap();
        }

        let report = scan_repo(dir.path(), &cfg, None).unwrap();
        let plan = build_plan(&report, &cfg);
        let codemod = run_codemod(dir.path(), &report, &cfg, &CodemodOptions::default()).unwrap();
        let slices = extract_all_agent_slices(dir.path(), &report, &cfg).unwrap();
        let verified = verify_sandbox(
            dir.path(),
            &cfg,
            &VerifyOptions {
                baseline_ref: Some("HEAD".to_string()),
                changed_files: PLANTED_KEYS.iter().map(|(p, _)| p.to_string()).collect(),
                ..VerifyOptions::default()
            },
        )
        .unwrap();

        // The planted keys were seen: metadata-only findings, redacted slices, a failed gate.
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.primary.path == "secrets/service.key"),
            "{fixture}: the .key file must be reported"
        );
        for source in [
            "src/main/java/com/acme/leak/EmbeddedKey.java",
            "Leak/EmbeddedKey.cs",
        ] {
            assert!(
                slices.iter().any(|s| s.file == source && s.redacted),
                "{fixture}: expected a redacted LPQC008 slice for {source}"
            );
        }
        let hygiene = verified
            .gates
            .iter()
            .find(|g| g.gate == "secret_hygiene")
            .unwrap();
        assert_eq!(hygiene.status, GateStatus::Fail, "{fixture}");
        for (rel, _) in PLANTED_KEYS {
            assert!(
                hygiene.violations.iter().any(|v| v.path == *rel),
                "{fixture}: secret_hygiene missed {rel}: {:#?}",
                hygiene.violations
            );
        }

        let mut outputs = vec![
            ("plan json", render_plan_json(&plan).unwrap()),
            ("plan terminal", render_plan_terminal(&plan, true)),
            ("codemod json", render_codemod_json(&codemod).unwrap()),
            ("codemod terminal", render_codemod_terminal(&codemod, true)),
            ("slices json", render_slices_json(&slices).unwrap()),
            ("slices terminal", render_slice_terminal(&slices, true)),
            (
                "verify json",
                lookapqc_verify::render_verify_json(&verified).unwrap(),
            ),
            (
                "verify terminal",
                lookapqc_verify::render_verify_terminal(&verified, true),
            ),
        ];
        for format in [
            OutputFormat::Terminal,
            OutputFormat::AgentJson,
            OutputFormat::Cyclonedx,
            OutputFormat::Sarif,
        ] {
            outputs.push(("scan", render(&report, format, true).unwrap()));
        }
        let markers = leak_markers();
        for (name, text) in outputs {
            for marker in &markers {
                assert!(
                    !text.contains(marker.as_str()),
                    "{fixture}: {name} output leaks private-key body bytes ({marker})"
                );
            }
        }
    }
}

#[test]
fn secret_hygiene_catches_pem_blocks_added_after_the_git_baseline_without_changed_paths() {
    let [
        (key_path, key_body),
        (java_path, java_body),
        (cs_path, cs_body),
    ] = PLANTED_KEYS
    else {
        panic!("PLANTED_KEYS must hold the .key file, the Java source and the C# source");
    };
    let dir = TempDir::new().unwrap();
    let write = |rel: &str, body: &[u8]| {
        let path = dir.path().join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, body).unwrap();
    };
    // Baseline: the Java source exists without a key, and a committed C# file already embeds one.
    write(
        java_path,
        b"package com.acme.leak;\n\npublic class EmbeddedKey {\n}\n",
    );
    write("legacy/Committed.cs", cs_body.as_bytes());
    write("config/swap.sh", key_body.as_bytes());
    write("config/prepend.sh", key_body.as_bytes());
    // Above `max_file_bytes` but within the baseline extraction cap.
    write(
        "config/grown.sh",
        format!("{key_body}{}\n", "#".repeat(70_000)).as_bytes(),
    );
    write(".gitignore", b"ignored/\n");
    init_git_repo(dir.path());
    // A different key with the same header count: the planted body lines in reverse order.
    let mut rotated: Vec<&str> = key_body.lines().collect();
    rotated[1..3].reverse();
    let rotated = format!("{}\n", rotated.join("\n"));
    assert_ne!(rotated, *key_body);

    let mut cfg = LookapqcConfig::default();
    cfg.scan.max_file_bytes = 65_536;
    let baseline_only = VerifyOptions {
        baseline_ref: Some("HEAD".to_string()),
        ..VerifyOptions::default()
    };
    let hygiene = |report: &lookapqc_verify::VerifySandboxReport| {
        report
            .gates
            .iter()
            .find(|g| g.gate == "secret_hygiene")
            .cloned()
            .unwrap()
    };

    // A key that is already in the baseline is not a new violation.
    let clean = verify_sandbox(dir.path(), &cfg, &baseline_only).unwrap();
    assert_eq!(hygiene(&clean).status, GateStatus::Pass, "{clean:#?}");

    // Planted after the baseline, with no `--changed` paths: a tracked source edited to embed a
    // key, a new C# source, a new `.key` file and a file type the scanner does not classify.
    write(java_path, java_body.as_bytes());
    write(cs_path, cs_body.as_bytes());
    write(key_path, key_body.as_bytes());
    write("deploy/bootstrap.sh", key_body.as_bytes());
    // A key pasted without its END line is still key material.
    let footerless: String = key_body
        .lines()
        .filter(|l| !l.starts_with("-----END"))
        .map(|l| format!("{l}\n"))
        .collect();
    assert_eq!(footerless.lines().count(), 3);
    write("deploy/footerless.sh", footerless.as_bytes());
    // Same number of headers as the baseline: one key replaced, one inserted before the old one.
    write("config/swap.sh", rotated.as_bytes());
    write(
        "config/prepend.sh",
        format!("{rotated}{key_body}").as_bytes(),
    );
    // Not flagged: an unrelated edit to the file whose key predates the baseline, a script that
    // only searches for PEM headers, a gitignored file, a binary (NUL) file and a file above
    // `max_file_bytes`.
    write(
        "legacy/Committed.cs",
        format!("{cs_body}// unrelated edit\n").as_bytes(),
    );
    // The baseline copy of this file was above `max_file_bytes`; its key is not new.
    write(
        "config/grown.sh",
        format!("{key_body}# trimmed\n").as_bytes(),
    );
    write(
        "scripts/find-keys.sh",
        b"grep -E 'BEGIN [A-Z ]*PRIVATE KEY' \"$1\"\ngrep -E -- '-----BEGIN .* PRIVATE KEY-----' \"$1\"\n",
    );
    write("ignored/local.sh", key_body.as_bytes());
    write("blob.dat", format!("{key_body}\0").as_bytes());
    write(
        "huge.txt",
        format!("{key_body}{}", "#".repeat(70_000)).as_bytes(),
    );

    let verified = verify_sandbox(dir.path(), &cfg, &baseline_only).unwrap();
    assert!(!verified.passed);
    let gate = hygiene(&verified);
    assert_eq!(gate.status, GateStatus::Fail);
    let flagged: std::collections::BTreeSet<&str> =
        gate.violations.iter().map(|v| v.path.as_str()).collect();
    assert_eq!(
        flagged,
        [
            *cs_path,
            "config/prepend.sh",
            "config/swap.sh",
            "deploy/bootstrap.sh",
            "deploy/footerless.sh",
            *java_path,
            *key_path,
        ]
        .into_iter()
        .collect(),
        "{:#?}",
        gate.violations
    );
    // One violation per file, even for the `.key` file that scan findings also report.
    assert_eq!(
        gate.violations.len(),
        flagged.len(),
        "{:#?}",
        gate.violations
    );
    // Metadata only: the header line of the new block, never its body.
    let line_of = |path: &str| {
        let v = gate.violations.iter().find(|v| v.path == path).unwrap();
        assert_eq!(v.rule, "SECRET_HYGIENE");
        v.line
    };
    assert_eq!(line_of(java_path), 7);
    assert_eq!(line_of("config/swap.sh"), 1);
    assert_eq!(line_of("config/prepend.sh"), 1);
    assert_eq!(line_of("deploy/footerless.sh"), 1);

    // `--changed` mode applies the same block definition to a footerless key.
    let changed = verify_sandbox(
        dir.path(),
        &cfg,
        &VerifyOptions {
            baseline_ref: Some("HEAD".to_string()),
            changed_files: vec!["deploy/footerless.sh".to_string()],
            ..VerifyOptions::default()
        },
    )
    .unwrap();
    let changed_gate = hygiene(&changed);
    assert_eq!(changed_gate.status, GateStatus::Fail);
    assert!(
        changed_gate
            .violations
            .iter()
            .any(|v| v.path == "deploy/footerless.sh" && v.line == 1),
        "{:#?}",
        changed_gate.violations
    );

    for text in [
        lookapqc_verify::render_verify_json(&verified).unwrap(),
        lookapqc_verify::render_verify_terminal(&verified, true),
        lookapqc_verify::render_verify_json(&changed).unwrap(),
        lookapqc_verify::render_verify_terminal(&changed, true),
    ] {
        for marker in leak_markers() {
            assert!(
                !text.contains(marker.as_str()),
                "verify output leaks private-key body bytes ({marker})"
            );
        }
    }
}

/// Shortest private-key body fragment the leak test looks for.
const LEAK_WINDOW: usize = 12;

/// Every `LEAK_WINDOW`-byte window of every planted key body line, so an output that leaks only
/// part of a line (not just its sentinel prefix) is still caught.
fn leak_markers() -> Vec<String> {
    let mut markers = Vec::new();
    let mut body_lines = 0;
    for (_, file) in PLANTED_KEYS {
        for line in file.lines().map(str::trim) {
            if !line.starts_with(KEY_BODY_SENTINEL) {
                continue;
            }
            body_lines += 1;
            for start in 0..=line.len() - LEAK_WINDOW {
                markers.push(line[start..start + LEAK_WINDOW].to_string());
            }
        }
    }
    assert_eq!(
        body_lines, 4,
        "every planted key body line must carry the sentinel"
    );
    markers.sort();
    markers.dedup();
    markers
}

#[test]
fn byte_budget_gate_blocks_size_overflow_but_allows_size_advisory() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("Dockerfile"), "FROM alpine:3.22\n").unwrap();
    fs::write(
        dir.path().join("nginx.conf"),
        "http {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768:X25519;\n}\n",
    )
    .unwrap();
    let cfg = LookapqcConfig::default();

    // Baseline already clean (has only ClientHello SizeAdvisory LPQC009, zero SizeOverflow).
    let base = scan_repo(dir.path(), &cfg, None).unwrap();
    assert!(base.findings.iter().any(|f| {
        f.rule == "LPQC009"
            && f.size_budget
                .as_ref()
                .is_some_and(|b| b.status == SizeBudgetStatus::SizeAdvisory)
    }));

    let advisory_only = verify_sandbox(
        dir.path(),
        &cfg,
        &VerifyOptions {
            baseline_report: Some(base),
            ..VerifyOptions::default()
        },
    )
    .unwrap();
    assert!(advisory_only.passed);
    let budget_gate = advisory_only
        .gates
        .iter()
        .find(|g| g.gate == "byte_budget_safety")
        .unwrap();
    assert_eq!(budget_gate.status, GateStatus::Pass);

    // Now add small Nginx header buffer + JWT -> hard SizeOverflow LPQC011 must FAIL Gate 3.
    fs::write(
        dir.path().join("nginx.conf"),
        "http {\n  large_client_header_buffers 4 4k;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768:X25519;\n}\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("auth.ts"),
        "import jwt from 'jsonwebtoken';\nexport function s(k: string) { return jwt.sign({}, k, { algorithm: 'RS256' }); }\n",
    )
    .unwrap();

    let overflow_rep = verify_sandbox(dir.path(), &cfg, &VerifyOptions::default()).unwrap();
    assert!(!overflow_rep.passed);
    let budget_gate2 = overflow_rep
        .gates
        .iter()
        .find(|g| g.gate == "byte_budget_safety")
        .unwrap();
    assert_eq!(budget_gate2.status, GateStatus::Fail);
    assert!(budget_gate2.violations.iter().any(|v| v.rule == "LPQC011"));

    // Keep unused imports check clean (synthetic types validated at compile time).
    let _ = (
        SizeBudgetKind::HttpHeader,
        ThreatClass::HndlConfidentiality,
        ReadinessStatus::ReadyByDefault,
        Severity::Low,
        Finding {
            id: String::new(),
            rule: String::new(),
            severity: Severity::Low,
            threat_class: ThreatClass::HndlConfidentiality,
            readiness: ReadinessStatus::ReadyByDefault,
            primary: SourceSpan::new("a", 1, 1, 1, 1),
            related: vec![],
            current_alg: String::new(),
            target_alg: String::new(),
            size_budget: None,
            safe_to_codemod: false,
            mosca_urgent: false,
            action: String::new(),
        },
    );
}

fn spawn_local_tls_server(
    groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
    max_accepts: usize,
) -> (u16, Vec<u8>, thread::JoinHandle<()>) {
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .unwrap();
    let cert_der = cert.der().to_vec();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));

    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = groups;
    let server_cfg = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(cert_der.clone())], key_der)
            .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        for _ in 0..max_accepts {
            let Ok((tcp, _)) = listener.accept() else {
                break;
            };
            let _ = tcp.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let _ = tcp.set_write_timeout(Some(std::time::Duration::from_secs(2)));
            let cfg = Arc::clone(&server_cfg);
            thread::spawn(move || {
                if let Ok(conn) = ServerConnection::new(cfg) {
                    let mut stream = StreamOwned::new(conn, tcp);
                    while stream.conn.is_handshaking() {
                        if stream.conn.complete_io(&mut stream.sock).is_err() {
                            return;
                        }
                    }
                    stream.conn.send_close_notify();
                    let _ = stream.flush();
                }
            });
        }
    });

    (port, cert_der, handle)
}

#[test]
fn live_tls_probe_detects_x25519mlkem768_classical_fallback_and_middlebox_mtu_drop() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("README.txt"), "empty").unwrap();
    let cfg = LookapqcConfig::default();

    // 1. Server supporting X25519MLKEM768 -> HybridPqcNegotiated (PASS).
    let (pqc_port, pqc_cert, h1) =
        spawn_local_tls_server(vec![kx_group::X25519MLKEM768, kx_group::X25519], 1);
    let rep_pqc = verify_sandbox(
        dir.path(),
        &cfg,
        &VerifyOptions {
            probe_targets: vec![format!("localhost:{pqc_port}")],
            probe_policy: ProbePolicy {
                allow_network_probe: true,
                allowed_hosts: vec!["localhost".to_string()],
                allow_loopback_probe: true,
                timeout_ms: 3_000,
                extra_root_certs_der: vec![pqc_cert],
            },
            ..VerifyOptions::default()
        },
    )
    .unwrap();
    h1.join().unwrap();
    assert!(rep_pqc.passed, "rep_pqc failed: {rep_pqc:#?}");
    assert_eq!(
        rep_pqc.tls_probes[0].outcome,
        TlsProbeOutcome::HybridPqcNegotiated
    );
    assert!(
        rep_pqc.tls_probes[0]
            .negotiated_group
            .as_deref()
            .unwrap()
            .contains("X25519MLKEM768")
    );
    assert!(rep_pqc.tls_probes[0].cert_chain_bytes.unwrap() > 100);

    // 2. Server supporting ONLY classical X25519 -> ClassicalFallbackOnly (FAIL).
    let (cls_port, cls_cert, h2) = spawn_local_tls_server(vec![kx_group::X25519], 1);
    let rep_cls = verify_sandbox(
        dir.path(),
        &cfg,
        &VerifyOptions {
            probe_targets: vec![format!("localhost:{cls_port}")],
            probe_policy: ProbePolicy {
                allow_network_probe: true,
                allowed_hosts: vec!["localhost".to_string()],
                allow_loopback_probe: true,
                timeout_ms: 3_000,
                extra_root_certs_der: vec![cls_cert],
            },
            ..VerifyOptions::default()
        },
    )
    .unwrap();
    h2.join().unwrap();
    assert!(!rep_cls.passed);
    assert_eq!(
        rep_cls.tls_probes[0].outcome,
        TlsProbeOutcome::ClassicalFallbackOnly
    );

    // 3. Synthetic middlebox MTU dropper: drops connections with ClientHello record > 1000 B,
    //    proxies smaller classical ClientHellos -> MiddleboxMtuDrop (FAIL).
    let (backend_port, backend_cert, h_back) = spawn_local_tls_server(vec![kx_group::X25519], 1);
    let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let h_proxy = thread::spawn(move || {
        for _ in 0..2 {
            let Ok((mut client, _)) = proxy_listener.accept() else {
                break;
            };
            let _ = client.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let _ = client.set_write_timeout(Some(std::time::Duration::from_secs(2)));
            let mut hdr = [0u8; 5];
            if client.read_exact(&mut hdr).is_err() {
                continue;
            }
            let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            if rec_len > 1000 {
                // Drop oversized ML-KEM ClientHello immediately (simulating broken middlebox/DPI).
                let _ = client.shutdown(std::net::Shutdown::Both);
                drop(client);
                continue;
            }
            let mut payload = vec![0u8; rec_len];
            if client.read_exact(&mut payload).is_err() {
                continue;
            }
            if let Ok(mut backend) = TcpStream::connect(("127.0.0.1", backend_port)) {
                let _ = backend.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let _ = backend.set_write_timeout(Some(std::time::Duration::from_secs(2)));
                let _ = backend.write_all(&hdr);
                let _ = backend.write_all(&payload);
                let _ = backend.flush();
                let mut c2 = client.try_clone().unwrap();
                let mut b2 = backend.try_clone().unwrap();
                let t1 = thread::spawn(move || {
                    let _ = std::io::copy(&mut c2, &mut b2);
                    let _ = b2.shutdown(std::net::Shutdown::Write);
                });
                let _ = std::io::copy(&mut backend, &mut client);
                let _ = client.shutdown(std::net::Shutdown::Both);
                let _ = t1.join();
            }
        }
    });

    let rep_mtu = verify_sandbox(
        dir.path(),
        &cfg,
        &VerifyOptions {
            probe_targets: vec![format!("localhost:{proxy_port}")],
            probe_policy: ProbePolicy {
                allow_network_probe: true,
                allowed_hosts: vec!["localhost".to_string()],
                allow_loopback_probe: true,
                timeout_ms: 3_000,
                extra_root_certs_der: vec![backend_cert],
            },
            ..VerifyOptions::default()
        },
    )
    .unwrap();
    h_proxy.join().unwrap();
    h_back.join().unwrap();

    assert!(!rep_mtu.passed);
    assert_eq!(
        rep_mtu.tls_probes[0].outcome,
        TlsProbeOutcome::MiddleboxMtuDrop
    );
}

#[test]
fn ssrf_guard_blocks_unapproved_hosts_and_non_public_ips() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("README.txt"), "empty").unwrap();
    let cfg = LookapqcConfig::default();

    // Missing opt-in
    let e1 = verify_sandbox(
        dir.path(),
        &cfg,
        &VerifyOptions {
            probe_targets: vec!["example.com:443".to_string()],
            probe_policy: ProbePolicy::default(),
            ..VerifyOptions::default()
        },
    )
    .unwrap_err();
    assert!(matches!(e1, VerifyError::ProbePolicyDenied { .. }));

    // Empty allowlist
    let e2 = verify_sandbox(
        dir.path(),
        &cfg,
        &VerifyOptions {
            probe_targets: vec!["example.com:443".to_string()],
            probe_policy: ProbePolicy {
                allow_network_probe: true,
                allowed_hosts: vec![],
                ..ProbePolicy::default()
            },
            ..VerifyOptions::default()
        },
    )
    .unwrap_err();
    assert!(matches!(e2, VerifyError::ProbePolicyDenied { .. }));

    // Host not in allowlist
    let e3 = verify_sandbox(
        dir.path(),
        &cfg,
        &VerifyOptions {
            probe_targets: vec!["evil.com:443".to_string()],
            probe_policy: ProbePolicy {
                allow_network_probe: true,
                allowed_hosts: vec!["*.staging.example.com".to_string()],
                ..ProbePolicy::default()
            },
            ..VerifyOptions::default()
        },
    )
    .unwrap_err();
    assert!(matches!(e3, VerifyError::ProbePolicyDenied { .. }));

    // Loopback / RFC1918 / metadata IPs blocked by SSRF check when allow_loopback_probe is false
    for addr in [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.5.4",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "fc00::1",
        "fe80::1",
        "fec0::1",
        "64:ff9b:1::1",
        "168.63.129.16",
    ] {
        let ip: IpAddr = addr.parse().unwrap();
        assert!(!is_ip_allowed(ip, false), "IP {addr} should be blocked");
    }
    assert!(is_ip_allowed("127.0.0.1".parse().unwrap(), true));
    assert!(is_ip_allowed("93.184.216.34".parse().unwrap(), false));
}
