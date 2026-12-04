#![forbid(unsafe_code)]

pub mod compat;
pub mod config;
pub mod engines;
pub mod error;
pub mod extractors;
pub mod model;
pub mod renderers;
pub mod walker;

pub use compat::{CompatDb, CompatOwner};
pub use config::{
    CliOverrides, CompatConfig, LookapqcConfig, MoscaConfig, MoscaPathRule, NetworkConfig,
    PolicyConfig, ScanConfig, ServiceScopeRule,
};
pub use error::CoreError;
pub use model::{
    ArtifactConfidence, ArtifactHint, AssetRecord, CbomSpecVersion, CertFact, CertKind,
    ColumnStorage, CookieFact, CryptoFact, CryptoPurpose, DiagnosticKind, FactStore, FailOn,
    Finding, KexOwner, Language, PolicyProfile, ProxyDirective, ProxyFact, ProxySystem,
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

    if !overrides.is_empty() {
        for file in &walk_output.files {
            if has_backslash_component(root, &file.abs_path)
                && overrides.contains_key(&file.rel_path)
            {
                return Err(CoreError::InvalidRootPath {
                    path: file.abs_path.clone(),
                    reason: format!(
                        "ambiguous normalized path `{}` collides with literal backslash filename",
                        file.rel_path
                    ),
                });
            }
        }
    }

    // Collect project-scoped C# `global using` directives (keyed by nearest ancestor `*.csproj`
    // directory, falling back to repo root) when C# source files are present.
    let csharp_globals_by_root =
        collect_csharp_project_globals(root, &walk_output.files, overrides);

    let results: Vec<(FactStore, Option<ScanDiagnostic>)> = walk_output
        .files
        .par_iter()
        .map(|file| {
            let max_bytes = if file.kind.is_cert_or_key() {
                walker::MAX_CERT_FILE_BYTES
            } else {
                config.scan.max_file_bytes
            };
            if let Some(overridden) = overrides.get(&file.rel_path)
                && overridden.len() > max_bytes
            {
                return (
                    FactStore::default(),
                    Some(ScanDiagnostic {
                        path: file.rel_path.clone(),
                        extractor: "walker".to_string(),
                        kind: DiagnosticKind::FileTooLarge,
                        message: format!(
                            "override size {} bytes exceeds limit of {} bytes",
                            overridden.len(),
                            max_bytes
                        ),
                    }),
                );
            }
            if file.kind == walker::FileKind::CSharp && !csharp_globals_by_root.is_empty() {
                let bytes = effective_file_bytes(root, file, overrides);
                let globals =
                    lookup_csharp_project_globals(&file.rel_path, &csharp_globals_by_root);
                let mut fstore = FactStore::default();
                extractors::ast::csharp::extract_with_global_usings(
                    &file.rel_path,
                    bytes,
                    globals,
                    &mut fstore,
                );
                return (fstore, None);
            }
            (
                extractors::extract_file_with_overrides(root, file, overrides),
                None,
            )
        })
        .collect();

    let mut store = FactStore::default();
    for (file_store, diag) in results {
        store.extend(file_store);
        if let Some(d) = diag {
            store.diagnostics.push(d);
        }
    }

    store.diagnostics.extend(walk_output.diagnostics);
    let dotnet_manifests: Vec<(&str, &[u8])> = walk_output
        .files
        .iter()
        .filter(|f| {
            f.kind == walker::FileKind::RuntimeManifest
                && extractors::manifests::dotnet::is_dotnet_manifest_path(&f.rel_path)
        })
        .map(|f| {
            (
                f.rel_path.as_str(),
                effective_file_bytes(root, f, overrides),
            )
        })
        .collect();
    extractors::manifests::dotnet::reconcile_dotnet_runtimes_with_files(
        &mut store,
        &dotnet_manifests,
    );
    store.sort_canonical();

    let db = CompatDb::load(root, &config.compat)?;
    engines::correlate(&store, config, &db, timestamp)
}

fn effective_file_bytes<'a>(
    root: &Path,
    file: &'a walker::WalkedFile,
    overrides: &'a BTreeMap<String, Vec<u8>>,
) -> &'a [u8] {
    if has_backslash_component(root, &file.abs_path) {
        &file.bytes
    } else {
        overrides
            .get(&file.rel_path)
            .map(Vec::as_slice)
            .unwrap_or(&file.bytes)
    }
}

fn collect_csharp_project_globals(
    root: &Path,
    files: &[walker::WalkedFile],
    overrides: &BTreeMap<String, Vec<u8>>,
) -> BTreeMap<String, extractors::ast::csharp::CSharpImports> {
    let has_cs = files.iter().any(|f| f.kind == walker::FileKind::CSharp);
    if !has_cs {
        return BTreeMap::new();
    }
    let csproj_dirs: Vec<&str> = files
        .iter()
        .filter(|f| {
            f.kind == walker::FileKind::RuntimeManifest
                && f.rel_path.to_ascii_lowercase().ends_with(".csproj")
        })
        .map(|f| engines::scope::dir_of(&f.rel_path))
        .collect();

    let project_root_for = |rel_path: &str| -> String {
        let dir = engines::scope::dir_of(rel_path);
        csproj_dirs
            .iter()
            .copied()
            .filter(|cs_dir| engines::scope::is_ancestor_dir(cs_dir, dir))
            .max_by_key(|cs_dir| cs_dir.len())
            .unwrap_or("")
            .to_string()
    };

    let mut by_root: BTreeMap<String, extractors::ast::csharp::CSharpImports> = BTreeMap::new();
    for file in files {
        if file.kind != walker::FileKind::CSharp {
            continue;
        }
        let bytes = effective_file_bytes(root, file, overrides);
        let globals = extractors::ast::csharp::extract_global_usings_from_bytes(bytes);
        let proj_root = project_root_for(&file.rel_path);
        by_root.entry(proj_root).or_default().merge_from(&globals);
    }
    by_root
}

fn lookup_csharp_project_globals<'a>(
    rel_path: &str,
    by_root: &'a BTreeMap<String, extractors::ast::csharp::CSharpImports>,
) -> Option<&'a extractors::ast::csharp::CSharpImports> {
    let dir = engines::scope::dir_of(rel_path);
    by_root
        .iter()
        .filter(|(proj_root, _)| engines::scope::is_ancestor_dir(proj_root, dir))
        .max_by_key(|(proj_root, _)| proj_root.len())
        .map(|(_, imp)| imp)
}

fn has_backslash_component(root: &Path, abs_path: &Path) -> bool {
    let rel = abs_path.strip_prefix(root).unwrap_or(abs_path);
    rel.components()
        .any(|c| c.as_os_str().to_string_lossy().contains('\\'))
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

    #[test]
    fn scan_repo_with_overrides_enforces_max_file_bytes_on_override() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("Dockerfile"), "FROM alpine:3.22\n").unwrap();
        fs::write(
            dir.path().join("nginx.conf"),
            "http {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve prime256v1;\n}\n",
        )
        .unwrap();

        let mut cfg = LookapqcConfig::default();
        cfg.scan.max_file_bytes = 128;

        let mut overrides = BTreeMap::new();
        overrides.insert("nginx.conf".to_string(), vec![b' '; 256]);
        let report = scan_repo_with_overrides(dir.path(), &cfg, &overrides, None).unwrap();
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.path == "nginx.conf" && d.kind == DiagnosticKind::FileTooLarge)
        );
    }

    #[cfg(unix)]
    #[test]
    fn scan_repo_with_overrides_rejects_ambiguous_backslash_override() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("Dockerfile"), "FROM alpine:3.22\n").unwrap();
        fs::create_dir_all(dir.path().join("conf.d")).unwrap();
        fs::write(
            dir.path().join("conf.d\\tls.conf"),
            "server {\n  ssl_protocols TLSv1.3;\n}\n",
        )
        .unwrap();

        let mut overrides = BTreeMap::new();
        overrides.insert(
            "conf.d/tls.conf".to_string(),
            b"server {\n  ssl_protocols TLSv1.3;\n}\n".to_vec(),
        );
        let err =
            scan_repo_with_overrides(dir.path(), &LookapqcConfig::default(), &overrides, None)
                .unwrap_err();
        assert!(matches!(err, CoreError::InvalidRootPath { .. }));
    }
}
