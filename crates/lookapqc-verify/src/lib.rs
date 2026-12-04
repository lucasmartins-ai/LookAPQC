#![forbid(unsafe_code)]

pub mod baseline;
pub mod error;
pub mod gates;
pub mod render;
pub mod tls_probe;

pub use error::VerifyError;
pub use gates::{
    BaselineSource, GateStatus, SandboxViolation, VerificationGateResult, VerifyOptions,
    VerifySandboxReport, VerifySummary, verify_sandbox,
};
pub use render::{render_verify_json, render_verify_terminal};
pub use tls_probe::{ProbePolicy, TlsProbeOutcome, TlsProbeResult, is_ip_allowed};
