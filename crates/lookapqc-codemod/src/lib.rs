#![forbid(unsafe_code)]

pub mod codemod;
pub mod error;
pub mod planner;

pub use codemod::patch::{FilePatch, TextEdit};

pub use error::RemediateError;
pub use planner::{
    ExternalBlockerEntry, MigrationPlan, PlanBucket, PlanStep, PlanSummary, build_plan,
    render_plan_json, render_plan_terminal,
};
