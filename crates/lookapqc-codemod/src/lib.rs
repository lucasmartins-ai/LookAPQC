#![forbid(unsafe_code)]

pub mod codemod;
pub mod error;
pub mod planner;

pub use codemod::patch::{FilePatch, TextEdit};
pub use codemod::{
    CodemodOptions, CodemodReport, SkippedUnsafe, ToolCheckResult, ToolCheckStatus,
    render_codemod_json, render_codemod_terminal, run_codemod,
};
pub use error::RemediateError;
pub use planner::{
    ExternalBlockerEntry, MigrationPlan, PlanBucket, PlanStep, PlanSummary, build_plan,
    render_plan_json, render_plan_terminal,
};
