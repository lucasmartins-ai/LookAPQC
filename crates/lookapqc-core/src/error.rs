use std::path::PathBuf;
use thiserror::Error;

/// Fatal configuration or I/O errors surfaced by `lookapqc-core`.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid root path `{path}`: {reason}")]
    InvalidRootPath { path: PathBuf, reason: String },

    #[error("failed to parse configuration `{path}`: {source}")]
    ConfigParseError {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },

    #[error("invalid glob pattern `{pattern}` in configuration: {source}")]
    GlobCompileError {
        pattern: String,
        #[source]
        source: globset::Error,
    },

    #[error("failed to write output `{path}`: {source}")]
    OutputWriteError {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("invalid compatibility database file `{file}`: {message}")]
    CompatDbInvalid { file: String, message: String },

    #[error("I/O error on `{path}`: {source}")]
    IoError {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}
