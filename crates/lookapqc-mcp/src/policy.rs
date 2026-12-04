use std::fs;
use std::path::{Component, Path, PathBuf};

use lookapqc_core::LookapqcConfig;
use lookapqc_verify::ProbePolicy;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum McpPolicyError {
    #[error("invalid workspace root `{path}`: {reason}")]
    InvalidWorkspaceRoot { path: PathBuf, reason: String },

    #[error("path `{path}` escapes confined workspace root")]
    WorkspaceEscape { path: String },

    #[error("refusing symlink path `{path}` inside workspace")]
    SymlinkRefused { path: String },

    #[error("operation denied: `{reason}`")]
    PermissionDenied { reason: String },

    #[error("{0}")]
    CompatDb(String),

    #[error("I/O error on `{path}`: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

#[derive(Debug, Clone)]
pub struct McpServerPolicy {
    pub workspace_root: PathBuf,
    pub allow_apply: bool,
    pub probe_policy: ProbePolicy,
}

impl McpServerPolicy {
    pub fn new(
        raw_root: &Path,
        allow_apply: bool,
        mut probe_policy: ProbePolicy,
    ) -> Result<Self, McpPolicyError> {
        let meta = fs::symlink_metadata(raw_root).map_err(|source| McpPolicyError::Io {
            path: raw_root.to_path_buf(),
            source,
        })?;
        if meta.file_type().is_symlink() {
            return Err(McpPolicyError::InvalidWorkspaceRoot {
                path: raw_root.to_path_buf(),
                reason: "workspace root cannot be a symlink".to_string(),
            });
        }
        if !meta.is_dir() {
            return Err(McpPolicyError::InvalidWorkspaceRoot {
                path: raw_root.to_path_buf(),
                reason: "workspace root must be a directory".to_string(),
            });
        }
        let canon = fs::canonicalize(raw_root).map_err(|source| McpPolicyError::Io {
            path: raw_root.to_path_buf(),
            source,
        })?;

        // SECURITY INVARIANT: Loopback probing and custom trust roots are forbidden from MCP calls.
        probe_policy.allow_loopback_probe = false;
        probe_policy.extra_root_certs_der.clear();

        Ok(Self {
            workspace_root: canon,
            allow_apply,
            probe_policy,
        })
    }

    pub fn resolve_dir_inside_workspace(
        &self,
        raw: Option<&str>,
    ) -> Result<PathBuf, McpPolicyError> {
        let resolved = self.resolve_path_inside_workspace(raw)?;
        let meta = fs::symlink_metadata(&resolved).map_err(|source| McpPolicyError::Io {
            path: resolved.clone(),
            source,
        })?;
        if meta.file_type().is_symlink() {
            return Err(McpPolicyError::SymlinkRefused {
                path: resolved.display().to_string(),
            });
        }
        if !meta.is_dir() {
            return Err(McpPolicyError::WorkspaceEscape {
                path: resolved.display().to_string(),
            });
        }
        Ok(resolved)
    }

    pub fn resolve_optional_file_inside_workspace(
        &self,
        raw: Option<&str>,
    ) -> Result<Option<PathBuf>, McpPolicyError> {
        let Some(r) = raw else {
            return Ok(None);
        };
        let resolved = self.resolve_path_inside_workspace(Some(r))?;
        let meta = fs::symlink_metadata(&resolved).map_err(|source| McpPolicyError::Io {
            path: resolved.clone(),
            source,
        })?;
        if meta.file_type().is_symlink() {
            return Err(McpPolicyError::SymlinkRefused {
                path: r.to_string(),
            });
        }
        if !meta.is_file() {
            return Err(McpPolicyError::WorkspaceEscape {
                path: r.to_string(),
            });
        }
        Ok(Some(resolved))
    }

    pub fn resolve_path_inside_workspace(
        &self,
        raw: Option<&str>,
    ) -> Result<PathBuf, McpPolicyError> {
        let Some(raw_str) = raw.map(str::trim).filter(|s| !s.is_empty() && *s != ".") else {
            return Ok(self.workspace_root.clone());
        };

        if raw_str.contains('\0') {
            return Err(McpPolicyError::WorkspaceEscape {
                path: raw_str.to_string(),
            });
        }

        let candidate = Path::new(raw_str);
        let rel = if candidate.is_absolute() {
            let Ok(canon_candidate) = fs::canonicalize(candidate) else {
                return Err(McpPolicyError::WorkspaceEscape {
                    path: raw_str.to_string(),
                });
            };
            let Ok(stripped) = canon_candidate.strip_prefix(&self.workspace_root) else {
                return Err(McpPolicyError::WorkspaceEscape {
                    path: raw_str.to_string(),
                });
            };
            stripped.to_path_buf()
        } else {
            candidate.to_path_buf()
        };

        let mut cur = self.workspace_root.clone();
        for comp in rel.components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(part) => {
                    cur.push(part);
                    match fs::symlink_metadata(&cur) {
                        Ok(meta) => {
                            if meta.file_type().is_symlink() {
                                return Err(McpPolicyError::SymlinkRefused {
                                    path: raw_str.to_string(),
                                });
                            }
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                            return Err(McpPolicyError::WorkspaceEscape {
                                path: raw_str.to_string(),
                            });
                        }
                        Err(source) => {
                            return Err(McpPolicyError::Io { path: cur, source });
                        }
                    }
                }
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(McpPolicyError::WorkspaceEscape {
                        path: raw_str.to_string(),
                    });
                }
            }
        }

        let canon =
            fs::canonicalize(&cur).map_err(|source| McpPolicyError::Io { path: cur, source })?;
        if !canon.starts_with(&self.workspace_root) {
            return Err(McpPolicyError::WorkspaceEscape {
                path: raw_str.to_string(),
            });
        }
        Ok(canon)
    }

    /// Validates `[compat] db_dir` against the confined workspace root BEFORE any external
    /// filesystem metadata lookup, refuses intermediate and final symlinks, loads the merged
    /// `CompatDb` immediately from that confined directory, and binds it onto `config` so
    /// downstream scans never re-resolve `db_dir` by path.
    pub fn confine_and_load_compat_db(
        &self,
        scan_dir: &Path,
        config: &mut LookapqcConfig,
    ) -> Result<(), McpPolicyError> {
        let Some(raw_owned) = config.compat.db_dir.clone() else {
            return Ok(());
        };
        let raw = raw_owned.trim();
        if raw.is_empty() || raw.contains('\0') {
            return Err(McpPolicyError::WorkspaceEscape { path: raw_owned });
        }

        let candidate = Path::new(raw);
        let (mut cur, walk_rel): (PathBuf, PathBuf) = if candidate.is_absolute() {
            // Syntactic boundary check FIRST so paths outside `workspace_root` are refused
            // without probing external filesystem metadata (no existence oracle).
            if let Some(stripped) = strip_workspace_prefix(candidate, &self.workspace_root) {
                (self.workspace_root.clone(), stripped)
            } else {
                return Err(McpPolicyError::WorkspaceEscape {
                    path: raw.to_string(),
                });
            }
        } else {
            let scan_canon = if scan_dir.starts_with(&self.workspace_root) {
                scan_dir.to_path_buf()
            } else {
                return Err(McpPolicyError::WorkspaceEscape {
                    path: raw.to_string(),
                });
            };
            (scan_canon, candidate.to_path_buf())
        };

        for comp in walk_rel.components() {
            match comp {
                Component::CurDir => {}
                Component::ParentDir => {
                    if !cur.pop() || !cur.starts_with(&self.workspace_root) {
                        return Err(McpPolicyError::WorkspaceEscape {
                            path: raw.to_string(),
                        });
                    }
                }
                Component::Normal(part) => {
                    cur.push(part);
                    match fs::symlink_metadata(&cur) {
                        Ok(meta) => {
                            if meta.file_type().is_symlink() {
                                return Err(McpPolicyError::SymlinkRefused {
                                    path: raw.to_string(),
                                });
                            }
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                            return Err(McpPolicyError::WorkspaceEscape {
                                path: raw.to_string(),
                            });
                        }
                        Err(source) => {
                            return Err(McpPolicyError::Io { path: cur, source });
                        }
                    }
                }
                Component::RootDir | Component::Prefix(_) => {
                    return Err(McpPolicyError::WorkspaceEscape {
                        path: raw.to_string(),
                    });
                }
            }
        }

        let dir_meta = fs::symlink_metadata(&cur).map_err(|source| McpPolicyError::Io {
            path: cur.clone(),
            source,
        })?;
        if dir_meta.file_type().is_symlink() {
            return Err(McpPolicyError::SymlinkRefused {
                path: raw.to_string(),
            });
        }
        if !dir_meta.is_dir() {
            return Err(McpPolicyError::WorkspaceEscape {
                path: raw.to_string(),
            });
        }

        let canon =
            fs::canonicalize(&cur).map_err(|source| McpPolicyError::Io { path: cur, source })?;
        if !canon.starts_with(&self.workspace_root) {
            return Err(McpPolicyError::WorkspaceEscape {
                path: raw.to_string(),
            });
        }

        let db = lookapqc_core::CompatDb::load_from_resolved_dir(&canon)
            .map_err(|e| McpPolicyError::CompatDb(e.to_string()))?;

        // Re-verify the directory stayed pinned inside workspace_root across the read.
        let post_canon = fs::canonicalize(&canon).map_err(|source| McpPolicyError::Io {
            path: canon.clone(),
            source,
        })?;
        if post_canon != canon || !post_canon.starts_with(&self.workspace_root) {
            return Err(McpPolicyError::WorkspaceEscape {
                path: raw.to_string(),
            });
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let post_meta = fs::symlink_metadata(&canon).map_err(|source| McpPolicyError::Io {
                path: canon.clone(),
                source,
            })?;
            if post_meta.file_type().is_symlink()
                || post_meta.dev() != dir_meta.dev()
                || post_meta.ino() != dir_meta.ino()
            {
                return Err(McpPolicyError::SymlinkRefused {
                    path: raw.to_string(),
                });
            }
        }

        config.compat.set_resolved_db(db);
        config.compat.db_dir = canon.to_str().map(str::to_string);
        Ok(())
    }
}

/// Syntactically strips `workspace_root` from an absolute `candidate` without probing the
/// filesystem, accounting for macOS `/var`/`/tmp`/`/etc` -> `/private/*` aliases and Windows
/// `\\?\` verbatim canonicalization prefixes.
fn strip_workspace_prefix(candidate: &Path, workspace_root: &Path) -> Option<PathBuf> {
    if let Ok(stripped) = candidate.strip_prefix(workspace_root) {
        return Some(stripped.to_path_buf());
    }
    #[cfg(target_os = "macos")]
    {
        for prefix in ["/var", "/tmp", "/etc"] {
            if let Ok(rest) = candidate.strip_prefix(prefix) {
                let mut aliased = PathBuf::from("/private");
                aliased.push(&prefix[1..]);
                aliased.push(rest);
                if let Ok(stripped) = aliased.strip_prefix(workspace_root) {
                    return Some(stripped.to_path_buf());
                }
            }
        }
    }
    #[cfg(windows)]
    {
        if let Some(ws_str) = workspace_root.to_str()
            && let Some(plain_ws) = ws_str.strip_prefix(r"\\?\")
            && let Ok(stripped) = candidate.strip_prefix(Path::new(plain_ws))
        {
            return Some(stripped.to_path_buf());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use lookapqc_core::{CliOverrides, CompatDb, CompatOwner};

    const VALID_OVERRIDE: &str = "schema = 1\n\n[[entry]]\nid = \"openssl-hybrid-kex-default\"\nowner = \"openssl\"\ncompatible_from = \"3.6\"\ndefault_behavior = \"pin\"\nsource = \"https://example.org/o\"\nlast_verified = \"2026-12-04\"\n";

    fn policy(root: &Path) -> McpServerPolicy {
        McpServerPolicy::new(root, false, ProbePolicy::default()).unwrap()
    }

    fn load_raw(scan_root: &Path, db_dir: &str) -> LookapqcConfig {
        fs::write(
            scan_root.join("lookapqc.toml"),
            format!("[compat]\ndb_dir = {db_dir:?}\n"),
        )
        .unwrap();
        LookapqcConfig::load_and_merge_without_compat(scan_root, None, &CliOverrides::default())
            .unwrap()
    }

    #[test]
    fn compat_db_dir_inside_workspace_is_loaded_and_bound() {
        let ws = tempfile::tempdir().unwrap();
        fs::create_dir(ws.path().join("overrides")).unwrap();
        fs::write(ws.path().join("overrides/openssl.toml"), VALID_OVERRIDE).unwrap();
        let pol = policy(ws.path());
        let scan_dir = pol.resolve_dir_inside_workspace(None).unwrap();

        let mut cfg = load_raw(ws.path(), "overrides");
        pol.confine_and_load_compat_db(&scan_dir, &mut cfg).unwrap();
        assert_eq!(
            cfg.compat
                .resolved_db()
                .unwrap()
                .boundary(CompatOwner::OpenSsl),
            Some((3, 6))
        );

        // Removing the directory after confinement proves downstream CompatDb::load uses the
        // preloaded DB rather than re-opening db_dir by path.
        fs::remove_dir_all(ws.path().join("overrides")).unwrap();
        let loaded = CompatDb::load(&scan_dir, &cfg.compat).unwrap();
        assert_eq!(loaded.boundary(CompatOwner::OpenSsl), Some((3, 6)));

        let mut default_cfg = LookapqcConfig::default();
        assert!(
            pol.confine_and_load_compat_db(&scan_dir, &mut default_cfg)
                .is_ok()
        );
    }

    #[test]
    fn compat_db_dir_outside_workspace_is_refused_without_existence_oracle() {
        let base = tempfile::tempdir().unwrap();
        let ws = base.path().join("ws");
        let outside_existing = base.path().join("outside-exists");
        let outside_missing = base.path().join("outside-missing");
        fs::create_dir(&ws).unwrap();
        fs::create_dir(&outside_existing).unwrap();
        fs::write(outside_existing.join("o.toml"), VALID_OVERRIDE).unwrap();

        let pol = policy(&ws);
        let scan_dir = pol.resolve_dir_inside_workspace(None).unwrap();

        let mut relative = load_raw(&ws, "../outside-exists");
        assert!(matches!(
            pol.confine_and_load_compat_db(&scan_dir, &mut relative),
            Err(McpPolicyError::WorkspaceEscape { .. })
        ));

        let mut abs_exists = load_raw(&ws, outside_existing.to_str().unwrap());
        let mut abs_missing = load_raw(&ws, outside_missing.to_str().unwrap());
        assert!(matches!(
            pol.confine_and_load_compat_db(&scan_dir, &mut abs_exists),
            Err(McpPolicyError::WorkspaceEscape { .. })
        ));
        assert!(matches!(
            pol.confine_and_load_compat_db(&scan_dir, &mut abs_missing),
            Err(McpPolicyError::WorkspaceEscape { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn intermediate_symlink_in_compat_db_dir_is_refused_in_mcp() {
        let base = tempfile::tempdir().unwrap();
        let ws = base.path().join("ws");
        let outside = base.path().join("outside");
        fs::create_dir_all(outside.join("overrides")).unwrap();
        fs::write(outside.join("overrides/o.toml"), VALID_OVERRIDE).unwrap();
        fs::create_dir(&ws).unwrap();
        std::os::unix::fs::symlink(&outside, ws.join("linked")).unwrap();

        let pol = policy(&ws);
        let scan_dir = pol.resolve_dir_inside_workspace(None).unwrap();
        let mut cfg = load_raw(&ws, "linked/overrides");
        assert!(matches!(
            pol.confine_and_load_compat_db(&scan_dir, &mut cfg),
            Err(McpPolicyError::SymlinkRefused { .. })
        ));
    }
}
