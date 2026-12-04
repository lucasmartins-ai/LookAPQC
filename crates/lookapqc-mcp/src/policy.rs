use std::fs;
use std::path::{Component, Path, PathBuf};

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
}
