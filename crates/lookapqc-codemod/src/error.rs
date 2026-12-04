use std::path::PathBuf;
use thiserror::Error;

use lookapqc_core::CoreError;

/// Errors returned by Phase 2 remediation planning, patching, and slicing operations.
#[derive(Debug, Error)]
pub enum RemediateError {
    #[error(transparent)]
    Core(#[from] CoreError),

    #[error("finding `{id}` not found in scan report")]
    FindingNotFound { id: String },

    #[error("overlapping edits detected in `{path}`")]
    OverlappingEdits { path: String },

    #[error("refusing path `{path}` outside repository root")]
    PathEscape { path: String },

    #[error("refusing symlink target `{path}`")]
    SymlinkRefused { path: String },

    #[error("post-patch verification failed for `{path}`: {reason}")]
    VerificationFailed { path: String, reason: String },

    #[error("I/O error on `{path}`: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}
