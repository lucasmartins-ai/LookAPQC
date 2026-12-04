use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use globset::{Glob, GlobSet, GlobSetBuilder};
use ignore::WalkBuilder;

use crate::config::LookapqcConfig;
use crate::error::CoreError;
use crate::model::{DiagnosticKind, ScanDiagnostic, normalize_posix_path};

/// Maximum file size (bytes) for certificate, PEM, and key files (512 KiB).
pub const MAX_CERT_FILE_BYTES: usize = 524_288;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FileKind {
    Dockerfile,
    NginxConf,
    SshdConfig,
    EnvoyConf,
    Caddyfile,
    TerraformHcl,
    PemOrCert,
    DerCert,
    SshPublicKey,
    RuntimeManifest,
    SqlSchema,
    PrismaSchema,
    TypeScript,
    JavaScript,
    Go,
    Python,
}

impl FileKind {
    pub fn is_cert_or_key(self) -> bool {
        matches!(self, Self::PemOrCert | Self::DerCert | Self::SshPublicKey)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkedFile {
    pub rel_path: String,
    pub abs_path: PathBuf,
    pub kind: FileKind,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct WalkOutput {
    pub files: Vec<WalkedFile>,
    pub diagnostics: Vec<ScanDiagnostic>,
}

/// Traverses `root` deterministically without following symlinks, applying ignore rules,
/// size caps, binary NUL checks, and UTF-8 validation.
pub fn walk_repo(root: &Path, config: &LookapqcConfig) -> Result<WalkOutput, CoreError> {
    let root_meta = std::fs::symlink_metadata(root).map_err(|err| CoreError::InvalidRootPath {
        path: root.to_path_buf(),
        reason: format!("cannot inspect root path: {err}"),
    })?;
    if root_meta.file_type().is_symlink() {
        return Err(CoreError::InvalidRootPath {
            path: root.to_path_buf(),
            reason: "root path cannot be a symlink".to_string(),
        });
    }
    if !root_meta.is_dir() {
        return Err(CoreError::InvalidRootPath {
            path: root.to_path_buf(),
            reason: "path is not a directory".to_string(),
        });
    }

    let ignore_globs = compile_ignore_globs(&config.scan.ignore)?;
    let skip_vendor_dirs = !lookapqcignore_has_negation(root);
    let mut output = WalkOutput::default();

    let mut builder = WalkBuilder::new(root);
    builder
        .follow_links(false)
        .hidden(false)
        .add_custom_ignore_filename(".lookapqcignore")
        .filter_entry(move |entry| {
            if entry.depth() == 0 {
                return true;
            }
            if !entry.file_type().is_some_and(|ft| ft.is_dir()) {
                return true;
            }
            let Some(name) = entry.file_name().to_str() else {
                return true;
            };
            if matches!(name, ".git" | ".terraform") {
                return false;
            }
            if skip_vendor_dirs
                && matches!(
                    name,
                    "node_modules" | ".venv" | "__pycache__" | ".next" | ".nuxt"
                )
            {
                return false;
            }
            true
        });

    for result in builder.build() {
        let entry = match result {
            Ok(e) => e,
            Err(err) => {
                output.diagnostics.push(ScanDiagnostic {
                    path: ".".to_string(),
                    extractor: "walker".to_string(),
                    kind: DiagnosticKind::UnsupportedEncoding,
                    message: format!("directory walk warning: {err}"),
                });
                continue;
            }
        };

        let Some(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_file() {
            continue;
        }

        let abs_path = entry.path().to_path_buf();
        let rel_os = abs_path.strip_prefix(root).unwrap_or(&abs_path);
        if rel_os.to_str().is_none() {
            output.diagnostics.push(ScanDiagnostic {
                path: rel_os.to_string_lossy().replace('\\', "/"),
                extractor: "walker".to_string(),
                kind: DiagnosticKind::UnsupportedEncoding,
                message: "non-UTF-8 file path skipped".to_string(),
            });
            continue;
        }
        let rel_path = normalize_posix_path(root, &abs_path);

        if ignore_globs.is_match(&rel_path) {
            continue;
        }

        let Some(initial_kind) = classify_path(&rel_path) else {
            continue;
        };

        let max_bytes = if initial_kind.is_cert_or_key() {
            MAX_CERT_FILE_BYTES
        } else {
            config.scan.max_file_bytes
        };

        if let Ok(meta) = entry.metadata()
            && meta.len() > max_bytes as u64
        {
            output.diagnostics.push(ScanDiagnostic {
                path: rel_path,
                extractor: "walker".to_string(),
                kind: DiagnosticKind::FileTooLarge,
                message: format!(
                    "file size {} bytes exceeds limit of {} bytes",
                    meta.len(),
                    max_bytes
                ),
            });
            continue;
        }

        let bytes = match read_bounded(&abs_path, max_bytes) {
            Ok(Some(b)) => b,
            Ok(None) => {
                output.diagnostics.push(ScanDiagnostic {
                    path: rel_path,
                    extractor: "walker".to_string(),
                    kind: DiagnosticKind::FileTooLarge,
                    message: format!("file size exceeds limit of {} bytes", max_bytes),
                });
                continue;
            }
            Err(err) => {
                output.diagnostics.push(ScanDiagnostic {
                    path: rel_path,
                    extractor: "walker".to_string(),
                    kind: DiagnosticKind::UnsupportedEncoding,
                    message: format!("failed to read file: {err}"),
                });
                continue;
            }
        };

        let has_nul = bytes.contains(&0);

        let final_kind = if has_nul {
            if is_der_cert_extension(&rel_path) {
                FileKind::DerCert
            } else {
                // Skip binary files silently per specification.
                continue;
            }
        } else {
            initial_kind
        };

        if final_kind != FileKind::DerCert && std::str::from_utf8(&bytes).is_err() {
            output.diagnostics.push(ScanDiagnostic {
                path: rel_path,
                extractor: "walker".to_string(),
                kind: DiagnosticKind::UnsupportedEncoding,
                message: "file is not valid UTF-8".to_string(),
            });
            continue;
        }

        output.files.push(WalkedFile {
            rel_path,
            abs_path,
            kind: final_kind,
            bytes,
        });
    }

    output.files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    output.diagnostics.sort();
    output.diagnostics.dedup();
    Ok(output)
}

fn lookapqcignore_has_negation(root: &Path) -> bool {
    let path = root.join(".lookapqcignore");
    let Ok(Some(bytes)) = read_bounded(&path, 65_536) else {
        return false;
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return false;
    };
    text.lines().any(|line| {
        let trimmed = line.trim_start();
        trimmed.starts_with('!')
    })
}

fn compile_ignore_globs(patterns: &[String]) -> Result<GlobSet, CoreError> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        let glob = Glob::new(pattern).map_err(|source| CoreError::GlobCompileError {
            pattern: pattern.clone(),
            source,
        })?;
        builder.add(glob);
    }
    builder
        .build()
        .map_err(|source| CoreError::GlobCompileError {
            pattern: patterns.join(","),
            source,
        })
}

fn read_bounded(path: &Path, max_bytes: usize) -> std::io::Result<Option<Vec<u8>>> {
    let pre_meta = std::fs::symlink_metadata(path)?;
    if pre_meta.file_type().is_symlink() || !pre_meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to read symlink or non-regular file",
        ));
    }
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "opened target is not a regular file",
        ));
    }
    let mut buf = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    file.take(limit).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        Ok(None)
    } else {
        Ok(Some(buf))
    }
}

fn is_der_cert_extension(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    lower.ends_with(".crt") || lower.ends_with(".cer")
}

/// Maps a repo-relative POSIX path to a supported Phase 1 `FileKind`.
pub fn classify_path(rel_path: &str) -> Option<FileKind> {
    let file_name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    let lower_name = file_name.to_ascii_lowercase();
    let lower_path = rel_path.to_ascii_lowercase();

    if lower_name.starts_with("dockerfile") || lower_name.ends_with(".dockerfile") {
        return Some(FileKind::Dockerfile);
    }
    if lower_name.ends_with(".pem")
        || lower_name.ends_with(".crt")
        || lower_name.ends_with(".cer")
        || lower_name.ends_with(".key")
    {
        return Some(FileKind::PemOrCert);
    }
    if lower_name.ends_with(".pub") {
        return Some(FileKind::SshPublicKey);
    }
    if lower_name == "nginx.conf"
        || (lower_path.contains("nginx") && lower_name.ends_with(".conf"))
        || lower_path.contains("/conf.d/") && lower_name.ends_with(".conf")
        || lower_path.starts_with("conf.d/") && lower_name.ends_with(".conf")
        || lower_path.contains("/sites-enabled/")
        || lower_path.starts_with("sites-enabled/")
        || lower_path.contains("/sites-available/")
        || lower_path.starts_with("sites-available/")
    {
        return Some(FileKind::NginxConf);
    }
    if lower_name == "sshd_config"
        || (lower_path.contains("sshd_config.d/") && lower_name.ends_with(".conf"))
    {
        return Some(FileKind::SshdConfig);
    }
    if lower_name == "envoy.yaml"
        || lower_name == "envoy.yml"
        || ((lower_path.contains("/envoy/") || lower_path.starts_with("envoy/"))
            && (lower_name.ends_with(".yaml") || lower_name.ends_with(".yml")))
    {
        return Some(FileKind::EnvoyConf);
    }
    if lower_name == "caddyfile"
        || lower_name.starts_with("caddyfile.")
        || lower_name.ends_with(".caddy")
    {
        return Some(FileKind::Caddyfile);
    }
    if lower_name.ends_with(".tf") {
        return Some(FileKind::TerraformHcl);
    }
    if matches!(
        file_name,
        "package.json"
            | "package-lock.json"
            | "pnpm-lock.yaml"
            | "go.mod"
            | "Cargo.toml"
            | "pyproject.toml"
            | "requirements.txt"
    ) || (lower_name.starts_with("requirements") && lower_name.ends_with(".txt"))
    {
        return Some(FileKind::RuntimeManifest);
    }
    if lower_name.ends_with(".sql") {
        return Some(FileKind::SqlSchema);
    }
    if lower_name == "schema.prisma" || lower_name.ends_with(".prisma") {
        return Some(FileKind::PrismaSchema);
    }
    if lower_name.ends_with(".ts")
        || lower_name.ends_with(".tsx")
        || lower_name.ends_with(".mts")
        || lower_name.ends_with(".cts")
    {
        return Some(FileKind::TypeScript);
    }
    if lower_name.ends_with(".js")
        || lower_name.ends_with(".jsx")
        || lower_name.ends_with(".mjs")
        || lower_name.ends_with(".cjs")
    {
        return Some(FileKind::JavaScript);
    }
    if lower_name.ends_with(".go") {
        return Some(FileKind::Go);
    }
    if lower_name.ends_with(".py") {
        return Some(FileKind::Python);
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn respects_gitignore_lookapqcignore_and_config_ignore() {
        let dir = tempdir().unwrap();
        // Initialize .gitignore rules cleanly (ignore works in git repos or with .ignore/.gitignore)
        fs::create_dir_all(dir.path().join(".git")).unwrap();
        fs::write(dir.path().join(".gitignore"), "ignored_by_git.ts\n").unwrap();
        fs::write(dir.path().join(".lookapqcignore"), "ignored_by_looka.ts\n").unwrap();
        fs::create_dir_all(dir.path().join("vendor")).unwrap();

        fs::write(dir.path().join("ignored_by_git.ts"), "const a = 1;").unwrap();
        fs::write(dir.path().join("ignored_by_looka.ts"), "const b = 2;").unwrap();
        fs::write(dir.path().join("vendor/lib.ts"), "const c = 3;").unwrap();
        fs::write(dir.path().join("app.ts"), "const d = 4;").unwrap();

        let mut cfg = LookapqcConfig::default();
        cfg.scan.ignore = vec!["vendor/**".into()];

        let out = walk_repo(dir.path(), &cfg).unwrap();
        let paths: Vec<&str> = out.files.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(paths, vec!["app.ts"]);
    }

    #[cfg(unix)]
    #[test]
    fn skips_symlinks_by_default() {
        let dir = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let secret_file = outside.path().join("secret.ts");
        fs::write(&secret_file, "const s = 'x';").unwrap();
        fs::write(dir.path().join("ok.go"), "package main\n").unwrap();
        std::os::unix::fs::symlink(&secret_file, dir.path().join("link.ts")).unwrap();

        let out = walk_repo(dir.path(), &LookapqcConfig::default()).unwrap();
        let paths: Vec<&str> = out.files.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(paths, vec!["ok.go"]);
    }

    #[test]
    fn skips_binary_files_but_keeps_der_certs() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("bad.ts"), b"const x = 1;\x00binary").unwrap();
        fs::write(dir.path().join("cert.crt"), b"\x30\x82\x01\x00\x00der").unwrap();

        let out = walk_repo(dir.path(), &LookapqcConfig::default()).unwrap();
        assert_eq!(out.files.len(), 1);
        assert_eq!(out.files[0].rel_path, "cert.crt");
        assert_eq!(out.files[0].kind, FileKind::DerCert);
    }

    #[test]
    fn enforces_max_file_bytes_and_pem_cap_with_diagnostics() {
        let dir = tempdir().unwrap();
        let mut cfg = LookapqcConfig::default();
        cfg.scan.max_file_bytes = 32;

        fs::write(dir.path().join("big.ts"), "a".repeat(64)).unwrap();
        fs::write(
            dir.path().join("big.pem"),
            "b".repeat(MAX_CERT_FILE_BYTES + 10),
        )
        .unwrap();
        fs::write(dir.path().join("ok.py"), "x = 1\n").unwrap();

        let out = walk_repo(dir.path(), &cfg).unwrap();
        assert_eq!(out.files.len(), 1);
        assert_eq!(out.files[0].rel_path, "ok.py");
        assert_eq!(out.diagnostics.len(), 2);
        assert!(
            out.diagnostics
                .iter()
                .all(|d| d.kind == DiagnosticKind::FileTooLarge)
        );
    }

    #[test]
    fn rejects_invalid_utf8_with_diagnostic() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("bad_utf8.py"), [0xff_u8, 0xfe, 0xfa]).unwrap();

        let out = walk_repo(dir.path(), &LookapqcConfig::default()).unwrap();
        assert!(out.files.is_empty());
        assert_eq!(out.diagnostics.len(), 1);
        assert_eq!(out.diagnostics[0].kind, DiagnosticKind::UnsupportedEncoding);
    }

    #[test]
    fn classifies_key_in_sites_available_as_pem_not_nginx() {
        assert_eq!(
            classify_path("sites-available/server.key"),
            Some(FileKind::PemOrCert)
        );
        assert_eq!(
            classify_path("sites-available/app.conf"),
            Some(FileKind::NginxConf)
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_scan_root() {
        let target = tempdir().unwrap();
        let parent = tempdir().unwrap();
        let link = parent.path().join("repo-link");
        std::os::unix::fs::symlink(target.path(), &link).unwrap();

        let err = walk_repo(&link, &LookapqcConfig::default()).unwrap_err();
        assert!(matches!(err, CoreError::InvalidRootPath { .. }));
    }

    #[test]
    fn skips_dependency_and_cache_dirs_without_gitignore() {
        let dir = tempdir().unwrap();
        for rel in [
            "node_modules/pkg/index.ts",
            ".venv/lib/mod.py",
            "__pycache__/foo.py",
            ".next/server.js",
            ".nuxt/dist.ts",
            "src/app.ts",
        ] {
            let path = dir.path().join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, "export const ok = 1;\n").unwrap();
        }

        let out = walk_repo(dir.path(), &LookapqcConfig::default()).unwrap();
        let paths: Vec<&str> = out.files.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(paths, vec!["src/app.ts"]);
    }

    #[test]
    fn allows_lookapqcignore_reinclusion_of_vendor_dirs() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join(".git")).unwrap();
        fs::create_dir_all(dir.path().join("fixtures/node_modules")).unwrap();
        fs::write(dir.path().join(".gitignore"), "node_modules/\n").unwrap();
        fs::write(
            dir.path().join(".lookapqcignore"),
            "!fixtures/node_modules/\n!fixtures/node_modules/**\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("fixtures/node_modules/case.ts"),
            "export const x = 1;\n",
        )
        .unwrap();

        let out = walk_repo(dir.path(), &LookapqcConfig::default()).unwrap();
        let paths: Vec<&str> = out.files.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(paths, vec!["fixtures/node_modules/case.ts"]);
    }
}
