use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::error::RemediateError;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextEdit {
    pub start_byte: usize,
    pub end_byte: usize,
    pub replacement: String,
    pub finding_id: String,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilePatch {
    pub path: String,
    pub finding_ids: Vec<String>,
    pub edits: Vec<TextEdit>,
    pub unified_diff: String,
}

/// Validates and applies non-overlapping byte-range `TextEdit`s in memory,
/// preserving all untouched bytes, comments, and formatting.
pub fn apply_edits_in_memory(
    path: &str,
    original: &str,
    edits: &[TextEdit],
) -> Result<String, RemediateError> {
    if edits.is_empty() {
        return Ok(original.to_string());
    }

    let mut sorted = edits.to_vec();
    sorted.sort_by(|a, b| {
        a.start_byte
            .cmp(&b.start_byte)
            .then_with(|| a.end_byte.cmp(&b.end_byte))
    });

    for edit in &sorted {
        if edit.start_byte > edit.end_byte
            || edit.end_byte > original.len()
            || !original.is_char_boundary(edit.start_byte)
            || !original.is_char_boundary(edit.end_byte)
        {
            return Err(RemediateError::OverlappingEdits {
                path: path.to_string(),
            });
        }
    }

    for pair in sorted.windows(2) {
        if pair[0].end_byte > pair[1].start_byte {
            return Err(RemediateError::OverlappingEdits {
                path: path.to_string(),
            });
        }
    }

    let mut result = original.to_string();
    for edit in sorted.iter().rev() {
        result.replace_range(edit.start_byte..edit.end_byte, &edit.replacement);
    }

    Ok(result)
}

/// Validates that `rel_path` stays strictly inside `repo_root` and traverses zero symlinks.
pub fn validate_repo_relative_path(
    repo_root: &Path,
    rel_path: &str,
) -> Result<PathBuf, RemediateError> {
    if rel_path.is_empty() {
        return Err(RemediateError::PathEscape {
            path: rel_path.to_string(),
        });
    }

    let root_meta = fs::symlink_metadata(repo_root).map_err(|source| RemediateError::Io {
        path: repo_root.to_path_buf(),
        source,
    })?;
    if root_meta.file_type().is_symlink() {
        return Err(RemediateError::SymlinkRefused {
            path: repo_root.display().to_string(),
        });
    }

    let rel = Path::new(rel_path);
    if rel.is_absolute() {
        return Err(RemediateError::PathEscape {
            path: rel_path.to_string(),
        });
    }

    let mut current = repo_root.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(part) => {
                current.push(part);
                match fs::symlink_metadata(&current) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(RemediateError::SymlinkRefused {
                                path: rel_path.to_string(),
                            });
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(source) => {
                        return Err(RemediateError::Io {
                            path: current,
                            source,
                        });
                    }
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(RemediateError::PathEscape {
                    path: rel_path.to_string(),
                });
            }
        }
    }

    let canon_root = fs::canonicalize(repo_root).map_err(|source| RemediateError::Io {
        path: repo_root.to_path_buf(),
        source,
    })?;

    if let Some(parent) = current.parent()
        && parent.exists()
    {
        let canon_parent = fs::canonicalize(parent).map_err(|source| RemediateError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
        if !canon_parent.starts_with(&canon_root) {
            return Err(RemediateError::PathEscape {
                path: rel_path.to_string(),
            });
        }
    }

    Ok(current)
}

/// Safely reads a repository file after enforcing anti-symlink and path-escape guards.
pub fn read_repo_file_utf8(repo_root: &Path, rel_path: &str) -> Result<String, RemediateError> {
    let target = validate_repo_relative_path(repo_root, rel_path)?;
    let meta = fs::symlink_metadata(&target).map_err(|source| RemediateError::Io {
        path: target.clone(),
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(RemediateError::SymlinkRefused {
            path: rel_path.to_string(),
        });
    }
    fs::read_to_string(&target).map_err(|source| RemediateError::Io {
        path: target,
        source,
    })
}

/// Writes `patched` to `rel_path` atomically via a sibling temp file, refusing symlinks
/// and path escapes, preserving original permissions.
pub fn write_patched_atomic(
    repo_root: &Path,
    rel_path: &str,
    patched: &str,
) -> Result<(), RemediateError> {
    let target = validate_repo_relative_path(repo_root, rel_path)?;
    let orig_meta = fs::symlink_metadata(&target).map_err(|source| RemediateError::Io {
        path: target.clone(),
        source,
    })?;
    if orig_meta.file_type().is_symlink() || !orig_meta.file_type().is_file() {
        return Err(RemediateError::SymlinkRefused {
            path: rel_path.to_string(),
        });
    }

    let parent = target.parent().ok_or_else(|| RemediateError::PathEscape {
        path: rel_path.to_string(),
    })?;
    let file_name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("target");

    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let temp_name = format!(".{file_name}.lookapqc.tmp.{}.{seq}", std::process::id());
    let temp_path = parent.join(temp_name);

    let mut open_opts = OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }

    // Open temp file BEFORE attaching cleanup so `create_new` collision cannot unlink an existing file.
    let mut temp_file = open_opts
        .open(&temp_path)
        .map_err(|source| RemediateError::Io {
            path: temp_path.clone(),
            source,
        })?;

    let write_res: Result<(), RemediateError> = (|| {
        temp_file
            .write_all(patched.as_bytes())
            .map_err(|source| RemediateError::Io {
                path: temp_path.clone(),
                source,
            })?;
        temp_file
            .set_permissions(orig_meta.permissions())
            .map_err(|source| RemediateError::Io {
                path: temp_path.clone(),
                source,
            })?;
        temp_file.sync_all().map_err(|source| RemediateError::Io {
            path: temp_path.clone(),
            source,
        })?;
        drop(temp_file);

        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, chown};
            if let Err(err) = chown(&temp_path, Some(orig_meta.uid()), Some(orig_meta.gid())) {
                if err.kind() == std::io::ErrorKind::PermissionDenied {
                    let _ = chown(&temp_path, None, Some(orig_meta.gid()));
                } else {
                    return Err(RemediateError::Io {
                        path: temp_path.clone(),
                        source: err,
                    });
                }
            }
        }

        // Re-validate immediately prior to atomic rename to narrow directory-swap windows.
        let verified_target = validate_repo_relative_path(repo_root, rel_path)?;
        let current_meta =
            fs::symlink_metadata(&verified_target).map_err(|source| RemediateError::Io {
                path: verified_target.clone(),
                source,
            })?;
        if current_meta.file_type().is_symlink() || !current_meta.file_type().is_file() {
            return Err(RemediateError::SymlinkRefused {
                path: rel_path.to_string(),
            });
        }

        replace_target_atomically(&temp_path, &verified_target)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    write_res
}

fn replace_target_atomically(
    temp_path: &Path,
    verified_target: &Path,
) -> Result<(), RemediateError> {
    #[cfg(not(windows))]
    {
        fs::rename(temp_path, verified_target).map_err(|source| RemediateError::Io {
            path: verified_target.to_path_buf(),
            source,
        })
    }

    #[cfg(windows)]
    {
        // On Windows, `fs::rename` fails when `verified_target` already exists.
        // Swap via a sibling backup file and restore if installing the new file fails.
        let parent = verified_target.parent().unwrap_or_else(|| Path::new("."));
        let name = verified_target
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("target");
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let backup_path = parent.join(format!(".{name}.lookapqc.bak.{}.{seq}", std::process::id()));

        fs::rename(verified_target, &backup_path).map_err(|source| RemediateError::Io {
            path: verified_target.to_path_buf(),
            source,
        })?;

        if let Err(err) = fs::rename(temp_path, verified_target) {
            let _ = fs::rename(&backup_path, verified_target);
            return Err(RemediateError::Io {
                path: verified_target.to_path_buf(),
                source: err,
            });
        }

        let _ = fs::remove_file(&backup_path);
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiffOp<'a> {
    Equal(&'a str),
    Delete(&'a str),
    Insert(&'a str),
}

/// Renders a deterministic unified diff (`--- a/<path>` / `+++ b/<path>`) with 3 lines of context.
pub fn render_unified_diff(rel_path: &str, original: &str, patched: &str) -> String {
    if original == patched {
        return String::new();
    }

    let old_lines: Vec<&str> = original.lines().collect();
    let new_lines: Vec<&str> = patched.lines().collect();

    let ops = compute_line_diff(&old_lines, &new_lines);
    let hunks = build_hunks(&ops, 3);

    let mut out = format!("--- a/{rel_path}\n+++ b/{rel_path}\n");
    for hunk in hunks {
        out.push_str(&hunk);
    }
    out
}

fn compute_line_diff<'a>(old: &[&'a str], new: &[&'a str]) -> Vec<DiffOp<'a>> {
    // Guard memory for unexpectedly huge files; normally configs/Go files are small.
    if old.len().saturating_mul(new.len()) > 2_000_000 {
        let mut ops = Vec::with_capacity(old.len() + new.len());
        for &l in old {
            ops.push(DiffOp::Delete(l));
        }
        for &l in new {
            ops.push(DiffOp::Insert(l));
        }
        return ops;
    }

    let n = old.len();
    let m = new.len();
    let mut dp = vec![vec![0usize; m + 1]; n + 1];

    for i in (0..n).rev() {
        for j in (0..m).rev() {
            if old[i] == new[j] {
                dp[i][j] = dp[i + 1][j + 1] + 1;
            } else {
                dp[i][j] = dp[i + 1][j].max(dp[i][j + 1]);
            }
        }
    }

    let mut ops = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if old[i] == new[j] {
            ops.push(DiffOp::Equal(old[i]));
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            ops.push(DiffOp::Delete(old[i]));
            i += 1;
        } else {
            ops.push(DiffOp::Insert(new[j]));
            j += 1;
        }
    }
    while i < n {
        ops.push(DiffOp::Delete(old[i]));
        i += 1;
    }
    while j < m {
        ops.push(DiffOp::Insert(new[j]));
        j += 1;
    }
    ops
}

fn build_hunks(ops: &[DiffOp<'_>], context: usize) -> Vec<String> {
    let mut change_indices = Vec::new();
    for (idx, op) in ops.iter().enumerate() {
        if !matches!(op, DiffOp::Equal(_)) {
            change_indices.push(idx);
        }
    }
    if change_indices.is_empty() {
        return Vec::new();
    }

    // Group changes whose context windows overlap.
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for idx in change_indices {
        let start = idx.saturating_sub(context);
        let end = (idx + context + 1).min(ops.len());
        if let Some(last) = ranges.last_mut()
            && start <= last.1
        {
            last.1 = last.1.max(end);
        } else {
            ranges.push((start, end));
        }
    }

    // Precompute 1-indexed old/new line numbers before each op.
    let mut old_pos = vec![1usize; ops.len() + 1];
    let mut new_pos = vec![1usize; ops.len() + 1];
    for (i, op) in ops.iter().enumerate() {
        old_pos[i + 1] =
            old_pos[i] + usize::from(matches!(op, DiffOp::Equal(_) | DiffOp::Delete(_)));
        new_pos[i + 1] =
            new_pos[i] + usize::from(matches!(op, DiffOp::Equal(_) | DiffOp::Insert(_)));
    }

    let mut out = Vec::new();
    for (start, end) in ranges {
        let old_start = old_pos[start];
        let new_start = new_pos[start];
        let old_count = old_pos[end] - old_pos[start];
        let new_count = new_pos[end] - new_pos[start];

        let mut hunk = format!("@@ -{old_start},{old_count} +{new_start},{new_count} @@\n");
        for op in &ops[start..end] {
            match op {
                DiffOp::Equal(line) => {
                    hunk.push(' ');
                    hunk.push_str(line);
                    hunk.push('\n');
                }
                DiffOp::Delete(line) => {
                    hunk.push('-');
                    hunk.push_str(line);
                    hunk.push('\n');
                }
                DiffOp::Insert(line) => {
                    hunk.push('+');
                    hunk.push_str(line);
                    hunk.push('\n');
                }
            }
        }
        out.push(hunk);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn applies_multiple_edits_in_reverse_preserving_surrounding_text() {
        let orig = "line1 # keep\nfoo bar\nbaz qux\n";
        let edits = vec![
            TextEdit {
                start_byte: 17,
                end_byte: 20,
                replacement: "BAR2".into(),
                finding_id: "f-0001".into(),
                description: "second".into(),
            },
            TextEdit {
                start_byte: 25,
                end_byte: 28,
                replacement: "QUX2".into(),
                finding_id: "f-0002".into(),
                description: "third".into(),
            },
        ];
        let patched = apply_edits_in_memory("test.conf", orig, &edits).unwrap();
        assert_eq!(patched, "line1 # keep\nfoo BAR2\nbaz QUX2\n");

        let diff = render_unified_diff("test.conf", orig, &patched);
        assert!(diff.contains("--- a/test.conf"));
        assert!(diff.contains("+++ b/test.conf"));
        assert!(diff.contains("-foo bar"));
        assert!(diff.contains("+foo BAR2"));
    }

    #[test]
    fn rejects_overlapping_edits() {
        let orig = "abcdef";
        let edits = vec![
            TextEdit {
                start_byte: 1,
                end_byte: 4,
                replacement: "X".into(),
                finding_id: "f-1".into(),
                description: "a".into(),
            },
            TextEdit {
                start_byte: 3,
                end_byte: 5,
                replacement: "Y".into(),
                finding_id: "f-2".into(),
                description: "b".into(),
            },
        ];
        let err = apply_edits_in_memory("a.txt", orig, &edits).unwrap_err();
        assert!(matches!(err, RemediateError::OverlappingEdits { .. }));
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_preserves_permissions_and_refuses_symlinks_and_escapes() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().unwrap();
        let file = dir.path().join("nginx.conf");
        fs::write(&file, "old").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();

        write_patched_atomic(dir.path(), "nginx.conf", "new").unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "new");
        let mode = fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);

        let outside = tempdir().unwrap();
        let victim = outside.path().join("victim.conf");
        fs::write(&victim, "keep").unwrap();
        let link = dir.path().join("link.conf");
        std::os::unix::fs::symlink(&victim, &link).unwrap();

        let err_sym = write_patched_atomic(dir.path(), "link.conf", "pwn").unwrap_err();
        assert!(matches!(err_sym, RemediateError::SymlinkRefused { .. }));
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep");

        let err_esc = write_patched_atomic(dir.path(), "../escape.conf", "pwn").unwrap_err();
        assert!(matches!(err_esc, RemediateError::PathEscape { .. }));
    }
}
