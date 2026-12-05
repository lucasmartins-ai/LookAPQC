pub mod blast_radius;
pub mod policy_risk;
pub mod runtime_pin;
pub mod scope;

use crate::compat::CompatDb;
use crate::config::LookapqcConfig;
use crate::error::CoreError;
use crate::model::{FactStore, Report};

/// Runs the three sequential correlation engines (`runtime_pin -> blast_radius -> policy_risk`)
/// over a canonically sorted `FactStore`.
pub fn correlate(
    store: &FactStore,
    config: &LookapqcConfig,
    db: &CompatDb,
    timestamp: Option<String>,
) -> Result<Report, CoreError> {
    let scope = scope::ServiceScopeResolver::new(&config.services)?;
    let pin_out = runtime_pin::evaluate(store, config.policy.target_dsa, &scope, db);
    let mut findings = pin_out.findings;
    findings.extend(blast_radius::evaluate(store, config, &scope, db));
    policy_risk::finalize(store, findings, pin_out.assets, config, db, timestamp)
}
