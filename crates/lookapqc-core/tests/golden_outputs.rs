//! Byte-for-byte golden snapshots of every renderer for every committed fixture.
//!
//! Run with `LOOKAPQC_BLESS=1 cargo test -p lookapqc-core --test golden_outputs` to regenerate
//! the snapshots after an intentional output change; review the diff before committing.

use std::fs;
use std::path::{Path, PathBuf};

use lookapqc_core::renderers::{OutputFormat, render};
use lookapqc_core::{CliOverrides, LookapqcConfig, scan_repo};

const FIXTURES: &[&str] = &[
    "caddy-pinned",
    "dotnet-kestrel-efcore",
    "envoy-pinned-and-draft",
    "fullstack-jwt-overflow",
    "go-tls-pin-and-draft",
    "java-spring-jwt-jpa",
    "jvm-kotlin-scala-pinned",
    "nginx-modern-pinned",
    "nginx-old-openssl",
    "openssh-pinned",
    "python-crypto-and-certs",
    "terraform-aws-alb",
];

const FORMATS: &[(OutputFormat, &str)] = &[
    (OutputFormat::AgentJson, "agent-json"),
    (OutputFormat::Sarif, "sarif"),
    (OutputFormat::Cyclonedx, "cyclonedx"),
    (OutputFormat::Terminal, "terminal"),
];

fn manifest_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

fn golden_path(fixture: &str, ext: &str) -> PathBuf {
    manifest_dir()
        .join("tests/golden")
        .join(format!("{fixture}.{ext}"))
}

fn render_fixture(fixture: &str, format: OutputFormat) -> String {
    let root = manifest_dir().join("../../fixtures").join(fixture);
    let config = LookapqcConfig::load_and_merge(&root, None, &CliOverrides::default())
        .unwrap_or_else(|err| panic!("config for {fixture}: {err}"));
    let report = scan_repo(&root, &config, None).unwrap_or_else(|err| panic!("{fixture}: {err}"));
    render(&report, format, true).unwrap_or_else(|err| panic!("render {fixture}: {err}"))
}

#[test]
fn every_fixture_matches_committed_golden_outputs() {
    let bless = std::env::var_os("LOOKAPQC_BLESS").is_some_and(|v| v == "1");
    let mut mismatches = Vec::new();

    for fixture in FIXTURES {
        for (format, ext) in FORMATS {
            let actual = render_fixture(fixture, *format);
            let path = golden_path(fixture, ext);
            if bless {
                fs::create_dir_all(path.parent().expect("golden dir has a parent"))
                    .expect("create golden dir");
                fs::write(&path, &actual).expect("write golden snapshot");
                continue;
            }
            match fs::read_to_string(&path) {
                Ok(expected) if expected == actual => {}
                Ok(_) => mismatches.push(format!("{fixture}.{ext}: output differs")),
                Err(err) => mismatches.push(format!("{fixture}.{ext}: missing snapshot ({err})")),
            }
        }
    }

    assert!(
        mismatches.is_empty(),
        "golden mismatches (re-bless with LOOKAPQC_BLESS=1 only for intentional changes):\n{}",
        mismatches.join("\n")
    );
}

#[test]
fn golden_fixture_list_covers_every_fixture_directory() {
    let mut on_disk: Vec<String> = fs::read_dir(manifest_dir().join("../../fixtures"))
        .expect("fixtures dir")
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    on_disk.sort();
    assert_eq!(on_disk, FIXTURES, "add new fixtures to the golden harness");
}
