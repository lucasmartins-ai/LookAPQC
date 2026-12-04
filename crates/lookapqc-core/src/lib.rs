#![forbid(unsafe_code)]

pub mod config;
pub mod engines;
pub mod error;
pub mod extractors;
pub mod model;
pub mod renderers;
pub mod walker;

pub use config::{
    CliOverrides, LookapqcConfig, MoscaConfig, MoscaPathRule, NetworkConfig, PolicyConfig,
    ScanConfig,
};
pub use error::CoreError;
pub use model::{
    ArtifactHint, AssetRecord, CertFact, CertKind, CryptoFact, CryptoPurpose, DiagnosticKind,
    FactStore, FailOn, Finding, Language, PolicyProfile, ProxyDirective, ProxyFact, ProxySystem,
    ReadinessStatus, Report, ReportSummary, RuntimeConfidence, RuntimeFact, RuntimeKind,
    ScanDiagnostic, SchemaFact, SchemaSource, Severity, SizeBudget, SizeBudgetKind,
    SizeBudgetStatus, SourceSpan, TargetDsa, ThreatClass,
};
pub use renderers::OutputFormat;

use std::path::Path;

use rayon::prelude::*;

/// Scans `root` deterministically in parallel and returns a canonically sorted `Report`.
pub fn scan_repo(
    root: &Path,
    config: &LookapqcConfig,
    timestamp: Option<String>,
) -> Result<Report, CoreError> {
    let walk_output = walker::walk_repo(root, config)?;

    let mut store = walk_output
        .files
        .par_iter()
        .map(|file| extractors::extract_file(root, file))
        .reduce(FactStore::default, |mut acc, next| {
            acc.extend(next);
            acc
        });

    store.diagnostics.extend(walk_output.diagnostics);
    store.sort_canonical();

    engines::correlate(&store, config, timestamp)
}
