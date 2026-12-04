use std::path::PathBuf;
use thiserror::Error;

use lookapqc_codemod::RemediateError;
use lookapqc_core::CoreError;

#[derive(Debug, Error)]
pub enum VerifyError {
    #[error(transparent)]
    Core(#[from] CoreError),

    #[error(transparent)]
    Remediate(#[from] RemediateError),

    #[error("invalid baseline git reference `{reference}`: {reason}")]
    InvalidBaselineRef { reference: String, reason: String },

    #[error("live TLS probe denied by SSRF/allowlist policy for `{target}`: {reason}")]
    ProbePolicyDenied { target: String, reason: String },

    #[error(
        "live TLS probe requested for `{target}`, but `live-tls-probe` feature is disabled at compile time"
    )]
    ProbeFeatureDisabled { target: String },

    #[error("invalid changed file path `{path}`: {reason}")]
    InvalidChangedPath { path: String, reason: String },

    #[error("I/O error on `{path}`: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}
