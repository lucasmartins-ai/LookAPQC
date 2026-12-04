#![forbid(unsafe_code)]

pub mod config;
pub mod engines;
pub mod error;
pub mod extractors;
pub mod model;
pub mod renderers;
pub mod walker;

pub use config::{
    CliOverrides, LookapqcConfig, MoscaConfig, MoscaPathRule, NetworkConfig, PolicyConfig,
    ScanConfig,
};
pub use error::CoreError;
pub use model::{
    ArtifactHint, AssetRecord, CertFact, CertKind, CryptoFact, CryptoPurpose, DiagnosticKind,
    FactStore, FailOn, Finding, Language, PolicyProfile, ProxyDirective, ProxyFact, ProxySystem,
    ReadinessStatus, Report, ReportSummary, RuntimeConfidence, RuntimeFact, RuntimeKind,
    ScanDiagnostic, SchemaFact, SchemaSource, Severity, SizeBudget, SizeBudgetKind,
    SizeBudgetStatus, SourceSpan, TargetDsa, ThreatClass,
};
pub use renderers::OutputFormat;

use std::collections::BTreeMap;
use std::path::Path;

use rayon::prelude::*;

/// Scans `root` deterministically in parallel and returns a canonically sorted `Report`.
pub fn scan_repo(
    root: &Path,
    config: &LookapqcConfig,
    timestamp: Option<String>,
) -> Result<Report, CoreError> {
    scan_repo_with_overrides(root, config, &BTreeMap::new(), timestamp)
}

/// Scans `root` deterministically using in-memory `overrides` (keyed by repo-relative POSIX path)
/// before touching disk. Used for Layer-1 post-patch verification while keeping `lookapqc-core`
/// strictly read-only.
pub fn scan_repo_with_overrides(
    root: &Path,
    config: &LookapqcConfig,
    overrides: &BTreeMap<String, Vec<u8>>,
    timestamp: Option<String>,
) -> Result<Report, CoreError> {
    let walk_output = walker::walk_repo(root, config)?;

    let mut store = walk_output
        .files
        .par_iter()
        .map(|file| extractors::extract_file_with_overrides(root, file, overrides))
        .reduce(FactStore::default, |mut acc, next| {
            acc.extend(next);
            acc
        });

    store.diagnostics.extend(walk_output.diagnostics);
    store.sort_canonical();

    engines::correlate(&store, config, timestamp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn scan_repo_with_overrides_resolves_patched_nginx_and_include_in_memory() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("Dockerfile"), "FROM alpine:3.22\n").unwrap();
        fs::create_dir_all(dir.path().join("conf.d")).unwrap();
        fs::write(
            dir.path().join("nginx.conf"),
            "http {\n  include conf.d/*.conf;\n}\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("conf.d/tls.conf"),
            "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve prime256v1;\n}\n",
        )
        .unwrap();

        let disk_report = scan_repo(dir.path(), &LookapqcConfig::default(), None).unwrap();
        assert!(disk_report.findings.iter().any(|f| f.rule == "LPQC003"));

        let mut overrides = BTreeMap::new();
        overrides.insert(
            "conf.d/tls.conf".to_string(),
            b"server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;\n}\n".to_vec(),
        );
        let mem_report =
            scan_repo_with_overrides(dir.path(), &LookapqcConfig::default(), &overrides, None)
                .unwrap();
        assert!(!mem_report.findings.iter().any(|f| f.rule == "LPQC003"));
        // Disk remains untouched
        let on_disk = fs::read_to_string(dir.path().join("conf.d/tls.conf")).unwrap();
        assert!(on_disk.contains("prime256v1;"));
    }
}
