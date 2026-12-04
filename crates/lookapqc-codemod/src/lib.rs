#![forbid(unsafe_code)]

pub mod codemod;
pub mod error;
pub mod planner;
pub mod slicer;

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
pub use slicer::{
    RefactorSlice, SliceBudgetConstraint, SliceInvariants, SliceMetrics, SliceRange,
    extract_all_agent_slices, extract_slice, render_slice_json, render_slice_terminal,
    render_slices_json,
};
