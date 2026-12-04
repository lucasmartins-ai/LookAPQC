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

    // Collect project-scoped C# `global using` directives and cross-file namespace type
    // declarations (keyed by nearest ancestor `*.csproj` directory when unambiguous) when C#
    // source files are present. Oversized overrides are excluded before cross-file collection.
    let csharp_context =
        collect_csharp_project_context(root, &walk_output.files, overrides, config);

    let results: Vec<(FactStore, Option<ScanDiagnostic>)> = walk_output
        .files
        .par_iter()
        .map(|file| {
            if let Some((override_len, max_bytes)) = override_exceeds_limit(file, overrides, config)
            {
                return (
                    FactStore::default(),
                    Some(ScanDiagnostic {
                        path: file.rel_path.clone(),
                        extractor: "walker".to_string(),
                        kind: DiagnosticKind::FileTooLarge,
                        message: format!(
                            "override size {} bytes exceeds limit of {} bytes",
                            override_len, max_bytes
                        ),
                    }),
                );
            }
            if file.kind == walker::FileKind::CSharp && !csharp_context.is_empty() {
                let bytes = effective_file_bytes(root, file, overrides);
                let proj_ctx = csharp_context.lookup(&file.rel_path);
                let mut fstore = FactStore::default();
                extractors::ast::csharp::extract_with_project_context(
                    &file.rel_path,
                    bytes,
                    proj_ctx,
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
                && override_exceeds_limit(f, overrides, config).is_none()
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

fn override_exceeds_limit(
    file: &walker::WalkedFile,
    overrides: &BTreeMap<String, Vec<u8>>,
    config: &LookapqcConfig,
) -> Option<(usize, usize)> {
    let max_bytes = if file.kind.is_cert_or_key() {
        walker::MAX_CERT_FILE_BYTES
    } else {
        config.scan.max_file_bytes
    };
    overrides
        .get(&file.rel_path)
        .filter(|b| b.len() > max_bytes)
        .map(|b| (b.len(), max_bytes))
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

#[derive(Default)]
struct CSharpProjectContextMap {
    /// Count of `*.csproj` files in each directory; directories with `> 1` project have ambiguous
    /// MSBuild `<Compile>` item sets so cross-file `global using` and type merging is disabled.
    csproj_count_by_dir: BTreeMap<String, usize>,
    by_root: BTreeMap<String, extractors::ast::csharp::CSharpProjectContext>,
}

impl CSharpProjectContextMap {
    fn is_empty(&self) -> bool {
        self.by_root.is_empty()
    }

    fn resolve_unambiguous_root(&self, rel_path: &str) -> Option<String> {
        let dir = engines::scope::dir_of(rel_path);
        if let Some((cs_dir, &count)) = self
            .csproj_count_by_dir
            .iter()
            .filter(|(cs_dir, _)| engines::scope::is_ancestor_dir(cs_dir, dir))
            .max_by_key(|(cs_dir, _)| cs_dir.len())
        {
            if count > 1 {
                None
            } else {
                Some(cs_dir.clone())
            }
        } else {
            Some(String::new())
        }
    }

    fn lookup(&self, rel_path: &str) -> Option<&extractors::ast::csharp::CSharpProjectContext> {
        let proj_root = self.resolve_unambiguous_root(rel_path)?;
        self.by_root.get(&proj_root)
    }
}

fn collect_csharp_project_context(
    root: &Path,
    files: &[walker::WalkedFile],
    overrides: &BTreeMap<String, Vec<u8>>,
    config: &LookapqcConfig,
) -> CSharpProjectContextMap {
    let mut map = CSharpProjectContextMap::default();
    let has_cs = files.iter().any(|f| f.kind == walker::FileKind::CSharp);
    if !has_cs {
        return map;
    }

    for f in files {
        if f.kind == walker::FileKind::RuntimeManifest
            && f.rel_path.to_ascii_lowercase().ends_with(".csproj")
        {
            *map.csproj_count_by_dir
                .entry(engines::scope::dir_of(&f.rel_path).to_string())
                .or_insert(0) += 1;
        }
    }

    for file in files {
        if file.kind != walker::FileKind::CSharp {
            continue;
        }
        if override_exceeds_limit(file, overrides, config).is_some() {
            continue;
        }
        let Some(proj_root) = map.resolve_unambiguous_root(&file.rel_path) else {
            continue;
        };
        let bytes = effective_file_bytes(root, file, overrides);
        let file_ctx = extractors::ast::csharp::extract_project_context_from_bytes(bytes);
        map.by_root
            .entry(proj_root)
            .or_default()
            .merge_from(&file_ctx);
    }
    map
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

    #[test]
    fn oversized_override_is_excluded_from_cross_file_csharp_and_dotnet_cpm() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("App.csproj"),
            "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup><ItemGroup><PackageReference Include=\"Microsoft.IdentityModel.Tokens\" /></ItemGroup></Project>",
        )
        .unwrap();
        fs::write(dir.path().join("GlobalUsings.cs"), "// small\n").unwrap();
        fs::write(
            dir.path().join("Signer.cs"),
            "class S { void F() { RSA.Create(2048); } }\n",
        )
        .unwrap();
        fs::write(dir.path().join("Directory.Packages.props"), "<Project />\n").unwrap();

        let mut cfg = LookapqcConfig::default();
        cfg.scan.max_file_bytes = 256;

        let mut oversized_cs = b"global using System.Security.Cryptography;\n".to_vec();
        oversized_cs.extend(std::iter::repeat_n(b' ', 400));
        let mut oversized_cpm = br#"<Project><ItemGroup><PackageVersion Include="Microsoft.IdentityModel.Tokens" Version="8.19.0" /></ItemGroup></Project>"#.to_vec();
        oversized_cpm.extend(std::iter::repeat_n(b' ', 400));

        let mut overrides = BTreeMap::new();
        overrides.insert("GlobalUsings.cs".to_string(), oversized_cs);
        overrides.insert("Directory.Packages.props".to_string(), oversized_cpm);

        let rep = scan_repo_with_overrides(dir.path(), &cfg, &overrides, None).unwrap();
        assert!(
            rep.diagnostics
                .iter()
                .any(|d| d.path == "GlobalUsings.cs" && d.kind == DiagnosticKind::FileTooLarge)
        );
        assert!(rep.diagnostics.iter().any(
            |d| d.path == "Directory.Packages.props" && d.kind == DiagnosticKind::FileTooLarge
        ));
        assert!(
            !rep.findings
                .iter()
                .any(|f| f.primary.path == "Signer.cs" && f.rule == "LPQC008"),
            "oversized GlobalUsings.cs override must not supply global using to Signer.cs: {:?}",
            rep.findings
        );
    }

    #[test]
    fn shared_dir_multiple_csproj_does_not_bleed_global_usings() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("A.csproj"),
            "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup></Project>",
        )
        .unwrap();
        fs::write(
            dir.path().join("B.csproj"),
            "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup></Project>",
        )
        .unwrap();
        fs::write(
            dir.path().join("GlobalA.cs"),
            "global using MyRsa = System.Security.Cryptography.RSA;\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("CodeB.cs"),
            "class CodeB { void Run() { MyRsa.Create(2048); } }\n",
        )
        .unwrap();

        let rep = scan_repo(dir.path(), &LookapqcConfig::default(), None).unwrap();
        assert!(
            !rep.findings
                .iter()
                .any(|f| f.primary.path == "CodeB.cs" && f.rule == "LPQC008"),
            "multiple .csproj in same folder must not share global using aliases: {:?}",
            rep.findings
        );
    }
}
