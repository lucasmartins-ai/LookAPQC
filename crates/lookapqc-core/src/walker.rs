use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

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
    AppConfig,
    Java,
    Kotlin,
    Scala,
    CSharp,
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

/// A regular file under the repository root that survives the walker's ignore rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedFile {
    pub rel_path: String,
    pub abs_path: PathBuf,
}

/// Lists every regular, non-symlink file with a UTF-8 path under `root`, sorted by `rel_path`,
/// applying the same ignore rules as [`walk_repo`] but without classifying or reading files.
pub fn list_repo_files(root: &Path, config: &LookapqcConfig) -> Result<Vec<ListedFile>, CoreError> {
    let builder = repo_walk_builder(root)?;
    let ignore_globs = compile_ignore_globs(&config.scan.ignore)?;
    let mut files = Vec::new();
    for entry in builder.build().flatten() {
        let Some(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_file() {
            continue;
        }
        let abs_path = entry.path().to_path_buf();
        let rel_os = abs_path.strip_prefix(root).unwrap_or(&abs_path);
        if rel_os.to_str().is_none() {
            continue;
        }
        let rel_path = normalize_posix_path(root, &abs_path);
        if ignore_globs.is_match(&rel_path) {
            continue;
        }
        files.push(ListedFile { rel_path, abs_path });
    }
    files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(files)
}

/// Traverses `root` deterministically without following symlinks, applying ignore rules,
/// size caps, binary NUL checks, and UTF-8 validation.
pub fn walk_repo(root: &Path, config: &LookapqcConfig) -> Result<WalkOutput, CoreError> {
    let builder = repo_walk_builder(root)?;
    let ignore_globs = compile_ignore_globs(&config.scan.ignore)?;
    let mut output = WalkOutput::default();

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

/// Validates `root` and builds the shared, symlink-refusing walker behind [`walk_repo`] and
/// [`list_repo_files`]: `.gitignore`, `.lookapqcignore`, `.git`/`.terraform` and the default
/// skip directories.
fn repo_walk_builder(root: &Path) -> Result<WalkBuilder, CoreError> {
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

    let root_owned = root.to_path_buf();
    let negation_cache: Mutex<HashMap<PathBuf, Vec<String>>> = Mutex::new(HashMap::new());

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
            if is_default_skip_dir(name)
                && !is_dir_negated_by_lookapqcignore(
                    &root_owned,
                    entry.path(),
                    name,
                    &negation_cache,
                )
            {
                return false;
            }
            true
        });
    Ok(builder)
}

fn is_default_skip_dir(name: &str) -> bool {
    matches!(
        name,
        "node_modules"
            | ".venv"
            | "__pycache__"
            | ".next"
            | ".nuxt"
            | "target"
            | ".gradle"
            | "build"
            | "bin"
            | "obj"
    )
}

/// Checks `.lookapqcignore` files in every ancestor directory from `dir_path.parent()` up to
/// `root` and returns `true` only when a `!` negation pattern actually targets `dir_path`.
fn is_dir_negated_by_lookapqcignore(
    root: &Path,
    dir_path: &Path,
    dir_name: &str,
    cache: &Mutex<HashMap<PathBuf, Vec<String>>>,
) -> bool {
    let mut anc = dir_path.parent();
    while let Some(cur_anc) = anc {
        if !cur_anc.starts_with(root) {
            break;
        }
        let negations = {
            let mut map = cache.lock().unwrap_or_else(|e| e.into_inner());
            map.entry(cur_anc.to_path_buf())
                .or_insert_with(|| read_lookapqcignore_negations(cur_anc))
                .clone()
        };
        if !negations.is_empty() {
            let rel_dir = normalize_posix_path(cur_anc, dir_path);
            if negations
                .iter()
                .any(|pat| negation_matches_dir(pat, &rel_dir, dir_name))
            {
                return true;
            }
        }
        if cur_anc == root {
            break;
        }
        anc = cur_anc.parent();
    }
    false
}

fn read_lookapqcignore_negations(dir: &Path) -> Vec<String> {
    let path = dir.join(".lookapqcignore");
    let Ok(Some(bytes)) = read_bounded(&path, 65_536) else {
        return Vec::new();
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            trimmed.strip_prefix('!').map(|p| p.trim().to_string())
        })
        .filter(|p| !p.is_empty())
        .collect()
}

fn negation_matches_dir(pattern: &str, rel_dir: &str, dir_name: &str) -> bool {
    let raw = pattern.trim().trim_end_matches('/');
    if raw.is_empty() {
        return false;
    }
    let anchored = raw.starts_with('/');
    let pat = raw.trim_start_matches('/');
    if pat.is_empty() {
        return false;
    }

    // Unanchored single-segment pattern (e.g. `!build/`): matches directories by name.
    if !anchored && !pat.contains('/') {
        return pat == dir_name
            || (pat.contains(['*', '?', '['])
                && Glob::new(pat).is_ok_and(|g| g.compile_matcher().is_match(dir_name)));
    }

    // Path-bearing or anchored pattern (e.g. `!fixtures/node_modules/`, `!target/kept.java`,
    // `!service/**`, `!**/build/`): match exact dir, parent wildcard covering `rel_dir`, or a
    // deeper target path that requires descending through `rel_dir`.
    if pat == rel_dir || pat.starts_with(&format!("{rel_dir}/")) {
        return true;
    }
    let base = pat.trim_end_matches("/**").trim_end_matches("/*");
    if base == rel_dir || (!base.is_empty() && rel_dir.starts_with(&format!("{base}/"))) {
        return true;
    }
    if pat.contains(['*', '?', '[']) {
        if Glob::new(pat).is_ok_and(|g| g.compile_matcher().is_match(rel_dir))
            || (!base.is_empty()
                && base != pat
                && Glob::new(base).is_ok_and(|g| g.compile_matcher().is_match(rel_dir)))
        {
            return true;
        }
        // Check a concrete-length prefix of a deeper glob pattern (e.g. `!*/build/sub/**`
        // while deciding on `service/build`), avoiding a degenerate `**`-only prefix.
        let rel_depth = rel_dir.split('/').count();
        let pat_parts: Vec<&str> = pat.split('/').collect();
        if pat_parts.len() > rel_depth && !pat_parts[..rel_depth].iter().all(|p| *p == "**") {
            let prefix = pat_parts[..rel_depth].join("/");
            if Glob::new(&prefix).is_ok_and(|g| g.compile_matcher().is_match(rel_dir)) {
                return true;
            }
        }
    }
    false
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

/// Reads a regular, non-symlink file, returning `Ok(None)` when it holds more than `max_bytes`.
pub fn read_bounded(path: &Path, max_bytes: usize) -> std::io::Result<Option<Vec<u8>>> {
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
    if is_spring_app_config(&lower_name) || is_appsettings_json(&lower_name) {
        return Some(FileKind::AppConfig);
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
            | "pom.xml"
            | "build.gradle"
            | "build.gradle.kts"
            | "settings.gradle"
            | "settings.gradle.kts"
            | "build.sbt"
            | "global.json"
            | "packages.lock.json"
            | ".java-version"
            | ".sdkmanrc"
            | ".tool-versions"
    ) || matches!(
        lower_name.as_str(),
        "directory.packages.props" | "directory.build.props"
    ) || (lower_name.starts_with("requirements") && lower_name.ends_with(".txt"))
        || (lower_name.ends_with(".csproj") && lower_name.len() > ".csproj".len())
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
    if lower_name.ends_with(".java") {
        return Some(FileKind::Java);
    }
    if lower_name.ends_with(".kt") || lower_name.ends_with(".kts") {
        return Some(FileKind::Kotlin);
    }
    if lower_name.ends_with(".scala") || lower_name.ends_with(".sc") {
        return Some(FileKind::Scala);
    }
    if lower_name.ends_with(".cs") {
        return Some(FileKind::CSharp);
    }

    None
}

fn is_spring_app_config(lower_name: &str) -> bool {
    let Some(rest) = lower_name.strip_prefix("application") else {
        return false;
    };
    (rest.starts_with('.') || rest.starts_with('-'))
        && (lower_name.ends_with(".properties")
            || lower_name.ends_with(".yml")
            || lower_name.ends_with(".yaml"))
}

fn is_appsettings_json(lower_name: &str) -> bool {
    let Some(rest) = lower_name.strip_prefix("appsettings") else {
        return false;
    };
    (rest.starts_with('.') || rest.starts_with('-')) && lower_name.ends_with(".json")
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
    fn list_repo_files_keeps_unclassified_files_under_the_same_ignore_rules() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join(".git")).unwrap();
        fs::write(dir.path().join(".git/config"), "[core]\n").unwrap();
        fs::write(dir.path().join(".gitignore"), "ignored_by_git.sh\n").unwrap();
        fs::write(dir.path().join(".lookapqcignore"), "ignored_by_looka.sh\n").unwrap();
        for rel in [
            "ignored_by_git.sh",
            "ignored_by_looka.sh",
            "vendor/lib.sh",
            "target/out.txt",
            "deploy/run.sh",
            "app.ts",
            "blob.bin",
        ] {
            let path = dir.path().join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, "x").unwrap();
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.path().join("app.ts"), dir.path().join("link.ts")).unwrap();

        let mut cfg = LookapqcConfig::default();
        cfg.scan.ignore = vec!["vendor/**".into()];

        let listed = list_repo_files(dir.path(), &cfg).unwrap();
        let paths: Vec<&str> = listed.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(
            paths,
            [
                ".gitignore",
                ".lookapqcignore",
                "app.ts",
                "blob.bin",
                "deploy/run.sh"
            ]
        );
        assert!(
            listed
                .iter()
                .all(|f| f.abs_path == dir.path().join(&f.rel_path))
        );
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

    #[test]
    fn classifies_wave1_sources_manifests_and_app_configs() {
        let cases: &[(&str, Option<FileKind>)] = &[
            // Sources
            ("src/main/java/com/acme/Auth.java", Some(FileKind::Java)),
            ("src/main/kotlin/Auth.kt", Some(FileKind::Kotlin)),
            ("scripts/deploy.kts", Some(FileKind::Kotlin)),
            ("src/main/scala/Auth.scala", Some(FileKind::Scala)),
            ("scripts/check.sc", Some(FileKind::Scala)),
            ("src/Auth/TokenService.cs", Some(FileKind::CSharp)),
            // Manifests (including Gradle Kotlin DSL taking precedence over Kotlin source)
            ("pom.xml", Some(FileKind::RuntimeManifest)),
            ("services/api/pom.xml", Some(FileKind::RuntimeManifest)),
            ("build.gradle", Some(FileKind::RuntimeManifest)),
            ("build.gradle.kts", Some(FileKind::RuntimeManifest)),
            ("app/build.gradle.kts", Some(FileKind::RuntimeManifest)),
            ("settings.gradle", Some(FileKind::RuntimeManifest)),
            ("settings.gradle.kts", Some(FileKind::RuntimeManifest)),
            ("build.sbt", Some(FileKind::RuntimeManifest)),
            ("src/WebApi/WebApi.csproj", Some(FileKind::RuntimeManifest)),
            ("Directory.Packages.props", Some(FileKind::RuntimeManifest)),
            ("Directory.Build.props", Some(FileKind::RuntimeManifest)),
            ("global.json", Some(FileKind::RuntimeManifest)),
            ("packages.lock.json", Some(FileKind::RuntimeManifest)),
            (".java-version", Some(FileKind::RuntimeManifest)),
            (".sdkmanrc", Some(FileKind::RuntimeManifest)),
            (".tool-versions", Some(FileKind::RuntimeManifest)),
            // App configs
            (
                "src/main/resources/application.properties",
                Some(FileKind::AppConfig),
            ),
            (
                "src/main/resources/application-prod.properties",
                Some(FileKind::AppConfig),
            ),
            (
                "src/main/resources/application.yml",
                Some(FileKind::AppConfig),
            ),
            (
                "src/main/resources/application-staging.yaml",
                Some(FileKind::AppConfig),
            ),
            ("appsettings.json", Some(FileKind::AppConfig)),
            ("appsettings.Production.json", Some(FileKind::AppConfig)),
            // Spring config under a service named `envoy` must NOT fall into EnvoyConf.
            (
                "services/envoy/src/main/resources/application-prod.yml",
                Some(FileKind::AppConfig),
            ),
            // Real Envoy YAML still classifies as EnvoyConf.
            ("services/envoy/cluster.yaml", Some(FileKind::EnvoyConf)),
            // Negatives
            ("deploy/applications.yaml", None),
            ("README.md", None),
            (".csproj", None),
        ];

        for &(path, expected) in cases {
            assert_eq!(
                classify_path(path),
                expected,
                "unexpected classification for {path}"
            );
        }
    }

    #[test]
    fn skips_wave1_build_dirs_by_default_and_allows_lookapqcignore_reinclusion() {
        let dir = tempdir().unwrap();
        for rel in [
            "target/generated/Foo.java",
            ".gradle/caches/init.kts",
            "build/classes/Bar.kt",
            "bin/Debug/App.cs",
            "obj/Release/Generated.cs",
            "src/Main.java",
        ] {
            let path = dir.path().join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, "class X {}\n").unwrap();
        }

        let out = walk_repo(dir.path(), &LookapqcConfig::default()).unwrap();
        let paths: Vec<&str> = out.files.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(paths, vec!["src/Main.java"]);

        // Re-include every skipped wave-1 dir through `.lookapqcignore` negation.
        fs::create_dir_all(dir.path().join(".git")).unwrap();
        fs::write(
            dir.path().join(".gitignore"),
            "target/\n.gradle/\nbuild/\nbin/\nobj/\n",
        )
        .unwrap();
        fs::write(
            dir.path().join(".lookapqcignore"),
            "!target/\n!target/**\n!.gradle/\n!.gradle/**\n!build/\n!build/**\n!bin/\n!bin/**\n!obj/\n!obj/**\n",
        )
        .unwrap();

        let reincluded = walk_repo(dir.path(), &LookapqcConfig::default()).unwrap();
        let paths: Vec<&str> = reincluded
            .files
            .iter()
            .map(|f| f.rel_path.as_str())
            .collect();
        assert_eq!(
            paths,
            vec![
                ".gradle/caches/init.kts",
                "bin/Debug/App.cs",
                "build/classes/Bar.kt",
                "obj/Release/Generated.cs",
                "src/Main.java",
                "target/generated/Foo.java",
            ]
        );
    }

    #[test]
    fn nested_lookapqcignore_negation_is_scoped_and_unrelated_root_negation_keeps_pruning() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join(".git")).unwrap();
        fs::write(dir.path().join(".gitignore"), "build/\ntarget/\ndocs/\n").unwrap();
        // Unrelated root negation must NOT unprune `target/` or `other/build/`.
        fs::write(dir.path().join(".lookapqcignore"), "!docs/\n!docs/**\n").unwrap();
        // Nested `service/.lookapqcignore` unprunes ONLY `service/build/`.
        fs::create_dir_all(dir.path().join("service")).unwrap();
        fs::write(
            dir.path().join("service/.lookapqcignore"),
            "!build/\n!build/**\n",
        )
        .unwrap();

        for rel in [
            "docs/Sample.java",
            "target/Out.java",
            "other/build/Drop.java",
            "service/build/Keep.java",
        ] {
            let path = dir.path().join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, "class X {}\n").unwrap();
        }

        let out = walk_repo(dir.path(), &LookapqcConfig::default()).unwrap();
        let paths: Vec<&str> = out.files.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(paths, vec!["docs/Sample.java", "service/build/Keep.java"]);

        // Even WITHOUT a .gitignore, an unrelated root negation must NOT disable default pruning.
        let dir2 = tempdir().unwrap();
        fs::write(dir2.path().join(".lookapqcignore"), "!docs/Sample.java\n").unwrap();
        for rel in [
            "docs/Sample.java",
            "target/Out.java",
            "other/build/Drop.java",
        ] {
            let path = dir2.path().join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, "class X {}\n").unwrap();
        }
        let out2 = walk_repo(dir2.path(), &LookapqcConfig::default()).unwrap();
        let paths2: Vec<&str> = out2.files.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(paths2, vec!["docs/Sample.java"]);
    }
}
