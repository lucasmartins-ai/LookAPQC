use std::fs::{self, File};
use std::io::{Cursor, Read};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use lookapqc_core::{LookapqcConfig, Report, scan_repo};
use tar::{Archive, EntryType};
use tempfile::TempDir;

use crate::error::VerifyError;

const MAX_ARCHIVE_BYTES: u64 = 128 * 1024 * 1024; // 128 MiB cap for baseline tar + extracted tree
const MAX_ARCHIVE_FILES: usize = 50_000;

pub struct GitBaselineSnapshot {
    pub commit_oid: String,
    pub report: Report,
    /// The extracted `git archive` tree, kept alive so gates can compare file contents with it.
    pub tree: TempDir,
}

/// Validates a git ref strictly against leading dashes, NUL/whitespace, `..`, and shell metacharacters.
pub fn validate_git_ref(raw_ref: &str) -> Result<&str, VerifyError> {
    let trimmed = raw_ref.trim();
    if trimmed.is_empty() {
        return Err(VerifyError::InvalidBaselineRef {
            reference: raw_ref.to_string(),
            reason: "reference cannot be empty".to_string(),
        });
    }
    if trimmed.starts_with('-') {
        return Err(VerifyError::InvalidBaselineRef {
            reference: raw_ref.to_string(),
            reason: "reference cannot begin with `-` (flag-injection guard)".to_string(),
        });
    }
    if trimmed.contains("..") || trimmed.contains("@{") || trimmed.ends_with('/') {
        return Err(VerifyError::InvalidBaselineRef {
            reference: raw_ref.to_string(),
            reason: "reference contains disallowed revision syntax".to_string(),
        });
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | '~' | '^' | '-' | ':'))
    {
        return Err(VerifyError::InvalidBaselineRef {
            reference: raw_ref.to_string(),
            reason: "reference contains disallowed characters".to_string(),
        });
    }
    Ok(trimmed)
}

/// Safely loads and scans a clean read-only tree snapshot for `git_ref` without modifying the repo or running hooks.
pub fn scan_git_baseline(
    repo_root: &Path,
    raw_ref: &str,
    config: &LookapqcConfig,
) -> Result<GitBaselineSnapshot, VerifyError> {
    let git_ref = validate_git_ref(raw_ref)?;

    let root_meta = fs::symlink_metadata(repo_root).map_err(|source| VerifyError::Io {
        path: repo_root.to_path_buf(),
        source,
    })?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(VerifyError::InvalidBaselineRef {
            reference: raw_ref.to_string(),
            reason: "repository root is not a non-symlink directory".to_string(),
        });
    }

    let canon_root = fs::canonicalize(repo_root).map_err(|source| VerifyError::Io {
        path: repo_root.to_path_buf(),
        source,
    })?;

    let rev_spec = format!("{git_ref}^{{commit}}");
    let rev_out = Command::new("git")
        .arg("-C")
        .arg(&canon_root)
        .args(["rev-parse", "--verify", "--end-of-options", &rev_spec])
        .output()
        .map_err(|source| VerifyError::Io {
            path: canon_root.clone(),
            source,
        })?;

    if !rev_out.status.success() {
        let stderr = String::from_utf8_lossy(&rev_out.stderr).trim().to_string();
        return Err(VerifyError::InvalidBaselineRef {
            reference: raw_ref.to_string(),
            reason: if stderr.is_empty() {
                "git rev-parse failed".to_string()
            } else {
                stderr
            },
        });
    }

    let commit_oid = String::from_utf8_lossy(&rev_out.stdout).trim().to_string();
    if commit_oid.is_empty() || !commit_oid.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(VerifyError::InvalidBaselineRef {
            reference: raw_ref.to_string(),
            reason: "git rev-parse returned an invalid commit hash".to_string(),
        });
    }

    let mut child = Command::new("git")
        .arg("-C")
        .arg(&canon_root)
        .args(["archive", "--format=tar", &commit_oid])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|source| VerifyError::Io {
            path: canon_root.clone(),
            source,
        })?;

    let mut tar_bytes = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        stdout
            .take(MAX_ARCHIVE_BYTES + 1)
            .read_to_end(&mut tar_bytes)
            .map_err(|source| VerifyError::Io {
                path: canon_root.clone(),
                source,
            })?;
    }
    if tar_bytes.len() as u64 > MAX_ARCHIVE_BYTES {
        let _ = child.kill();
        let _ = child.wait();
        return Err(VerifyError::InvalidBaselineRef {
            reference: raw_ref.to_string(),
            reason: format!("baseline archive exceeds {MAX_ARCHIVE_BYTES} B safety limit"),
        });
    }

    let status = child.wait().map_err(|source| VerifyError::Io {
        path: canon_root.clone(),
        source,
    })?;
    if !status.success() {
        let mut stderr = String::new();
        if let Some(err_pipe) = child.stderr.take() {
            let _ = err_pipe.take(8192).read_to_string(&mut stderr);
        }
        return Err(VerifyError::InvalidBaselineRef {
            reference: raw_ref.to_string(),
            reason: if stderr.trim().is_empty() {
                "git archive failed".to_string()
            } else {
                stderr.trim().to_string()
            },
        });
    }

    let snap_dir = TempDir::new().map_err(|source| VerifyError::Io {
        path: canon_root.clone(),
        source,
    })?;

    extract_safe_tar(&tar_bytes, snap_dir.path(), config)?;

    let report = scan_repo(snap_dir.path(), config, None)?;
    Ok(GitBaselineSnapshot {
        commit_oid,
        report,
        tree: snap_dir,
    })
}

fn extract_safe_tar(
    tar_bytes: &[u8],
    dest_root: &Path,
    config: &LookapqcConfig,
) -> Result<(), VerifyError> {
    let max_entry_bytes = config.scan.max_file_bytes.max(524_288) as u64;
    let mut total_extracted_bytes: u64 = 0;
    let mut extracted_files: usize = 0;

    let mut archive = Archive::new(Cursor::new(tar_bytes));
    let entries = archive.entries().map_err(|source| VerifyError::Io {
        path: dest_root.to_path_buf(),
        source,
    })?;

    for entry_res in entries {
        let mut entry = entry_res.map_err(|source| VerifyError::Io {
            path: dest_root.to_path_buf(),
            source,
        })?;
        let entry_type = entry.header().entry_type();
        if matches!(
            entry_type,
            EntryType::XHeader
                | EntryType::XGlobalHeader
                | EntryType::GNULongName
                | EntryType::GNULongLink
        ) {
            continue;
        }

        let entry_path = entry
            .path()
            .map_err(|source| VerifyError::Io {
                path: dest_root.to_path_buf(),
                source,
            })?
            .into_owned();

        let Some(rel_clean) = sanitize_tar_rel_path(&entry_path) else {
            continue;
        };
        if rel_clean.as_os_str().is_empty() || rel_clean.is_absolute() {
            continue;
        }
        let target = dest_root.join(&rel_clean);

        if entry_type == EntryType::Directory {
            fs::create_dir_all(&target).map_err(|source| VerifyError::Io {
                path: target,
                source,
            })?;
            continue;
        }

        if entry_type != EntryType::Regular {
            // Skip symlinks, hardlinks, FIFOs, and device nodes safely.
            continue;
        }

        extracted_files += 1;
        if extracted_files > MAX_ARCHIVE_FILES {
            return Err(VerifyError::InvalidBaselineRef {
                reference: "archive".to_string(),
                reason: format!("baseline archive exceeds {MAX_ARCHIVE_FILES} file limit"),
            });
        }

        // Check PAX-resolved effective size (`entry.size()`) and also enforce bounded copy.
        let size = entry.size();
        if size > max_entry_bytes {
            continue;
        }
        total_extracted_bytes = total_extracted_bytes.saturating_add(size);
        if total_extracted_bytes > MAX_ARCHIVE_BYTES {
            return Err(VerifyError::InvalidBaselineRef {
                reference: "archive".to_string(),
                reason: format!("baseline extracted content exceeds {MAX_ARCHIVE_BYTES} B limit"),
            });
        }

        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|source| VerifyError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        let mut out_file = File::create(&target).map_err(|source| VerifyError::Io {
            path: target.clone(),
            source,
        })?;
        let copied = std::io::copy(&mut entry.by_ref().take(max_entry_bytes + 1), &mut out_file)
            .map_err(|source| VerifyError::Io {
                path: target.clone(),
                source,
            })?;
        if copied > max_entry_bytes {
            let _ = fs::remove_file(&target);
            return Err(VerifyError::InvalidBaselineRef {
                reference: "archive".to_string(),
                reason: format!(
                    "tar entry `{}` exceeded declared size limit",
                    rel_clean.display()
                ),
            });
        }
    }

    Ok(())
}

fn sanitize_tar_rel_path(path: &Path) -> Option<PathBuf> {
    let mut clean = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(p) => {
                let s = p.to_str()?;
                // Reject NUL, literal backslashes, and Windows drive-prefix colons inside components.
                if s.contains('\0') || s.contains('\\') || s.contains(':') {
                    return None;
                }
                clean.push(s);
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(clean)
}
