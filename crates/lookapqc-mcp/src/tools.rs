use std::path::Path;

use lookapqc_codemod::{
    CodemodOptions, build_plan, extract_all_agent_slices, extract_slice, run_codemod,
};
use lookapqc_core::renderers::{self, OutputFormat};
use lookapqc_core::{
    CbomSpecVersion, CliOverrides, LookapqcConfig, PolicyProfile, TargetDsa, scan_repo,
};
use lookapqc_verify::{VerifyOptions, verify_sandbox};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::policy::{McpPolicyError, McpServerPolicy};

pub enum ToolDispatchError {
    InvalidParams(String),
    ToolExecutionError(String),
}

pub fn tool_definitions() -> Vec<Value> {
    build_tool_definitions(true)
}

pub fn tool_definitions_for_policy(policy: &McpServerPolicy) -> Vec<Value> {
    let probe_enabled = policy.probe_policy.allow_network_probe
        && has_valid_probe_allowlist(&policy.probe_policy.allowed_hosts);
    build_tool_definitions(probe_enabled)
}

fn has_valid_probe_allowlist(allowed_hosts: &[String]) -> bool {
    allowed_hosts.iter().any(|entry| {
        let pat = entry.trim().trim_end_matches('.');
        !pat.is_empty()
            && pat != "*"
            && pat
                .strip_prefix("*.")
                .is_none_or(|suffix| !suffix.is_empty())
    })
}

fn build_tool_definitions(verify_open_world: bool) -> Vec<Value> {
    vec![
        json!({
            "name": "scan_cbom",
            "description": "Scan the workspace repository in read-only mode to produce a deterministic PQC cryptographic bill of materials (agent-json, cyclonedx 1.6/1.7, or sarif), runtime pin findings (LPQC001-LPQC013), and byte-budget analysis.",
            "inputSchema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "path": { "type": "string", "description": "Subdirectory inside the workspace root (defaults to workspace root)." },
                    "format": { "type": "string", "enum": ["agent-json", "cyclonedx", "sarif"], "default": "agent-json" },
                    "cbom_spec": { "type": "string", "enum": ["1.6", "1.7"], "default": "1.7" },
                    "policy": { "type": "string", "enum": ["ncsc-2028", "dora", "nist-8547"] },
                    "target_dsa": { "type": "string", "enum": ["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"] },
                    "config": { "type": "string", "description": "Path inside workspace to lookapqc.toml." },
                    "max_file_bytes": { "type": "integer", "minimum": 1024 }
                }
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }),
        json!({
            "name": "plan_migration",
            "description": "Group repository PQC findings into dependency-ordered migration buckets (AutoCodemod, RuntimeUpgradeRequired, AgentRefactor, ImmediateHygiene, ExternalBlocker).",
            "inputSchema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "path": { "type": "string" },
                    "policy": { "type": "string", "enum": ["ncsc-2028", "dora", "nist-8547"] },
                    "target_dsa": { "type": "string", "enum": ["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"] },
                    "config": { "type": "string" },
                    "max_file_bytes": { "type": "integer", "minimum": 1024 }
                }
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }),
        json!({
            "name": "apply_codemod",
            "description": "Preview (dry-run by default) or apply runtime-gated surgical codemods for Nginx, OpenSSH, Go crypto/tls, JVM JSSE (Java, Kotlin, Scala), Dockerfile JVM options, and C# EnabledSslProtocols pins. Mutating disk (`apply: true`) requires the server `--allow-apply` flag and always runs Layer-1 verification before touching disk.",
            "inputSchema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "path": { "type": "string" },
                    "apply": { "type": "boolean", "default": false },
                    "only": { "type": "array", "items": { "type": "string" } },
                    "verify_tools": { "type": "boolean", "default": false },
                    "policy": { "type": "string", "enum": ["ncsc-2028", "dora", "nist-8547"] },
                    "target_dsa": { "type": "string", "enum": ["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"] },
                    "config": { "type": "string" },
                    "max_file_bytes": { "type": "integer", "minimum": 1024 }
                }
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }),
        json!({
            "name": "get_refactor_slice",
            "description": "Extract minimal AST or configuration block slices, PQC invariants, byte-budget constraints, and token-reduction metrics for findings requiring AI coding agent reasoning.",
            "inputSchema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "path": { "type": "string" },
                    "finding_id": { "type": "string" },
                    "all_agent_refactors": { "type": "boolean", "default": false },
                    "policy": { "type": "string", "enum": ["ncsc-2028", "dora", "nist-8547"] },
                    "target_dsa": { "type": "string", "enum": ["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"] },
                    "config": { "type": "string" },
                    "max_file_bytes": { "type": "integer", "minimum": 1024 }
                }
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }),
        json!({
            "name": "verify_sandbox",
            "description": "Run pre-PR cryptographic verification gates (anti-draft Kyber/Dilithium, anti-downgrade, SizeOverflow budget safety, parse/runtime breaks, secret hygiene) and optional allowlisted hybrid PQC TLS staging probes.",
            "inputSchema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "path": { "type": "string" },
                    "baseline_ref": { "type": "string" },
                    "changed_files": { "type": "array", "items": { "type": "string" } },
                    "verify_tools": { "type": "boolean", "default": false },
                    "probe_targets": { "type": "array", "items": { "type": "string" } },
                    "policy": { "type": "string", "enum": ["ncsc-2028", "dora", "nist-8547"] },
                    "target_dsa": { "type": "string", "enum": ["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"] },
                    "config": { "type": "string" },
                    "max_file_bytes": { "type": "integer", "minimum": 1024 }
                }
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": verify_open_world
            }
        }),
    ]
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanCbomArgs {
    path: Option<String>,
    format: Option<String>,
    cbom_spec: Option<String>,
    policy: Option<String>,
    target_dsa: Option<String>,
    config: Option<String>,
    max_file_bytes: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanArgs {
    path: Option<String>,
    policy: Option<String>,
    target_dsa: Option<String>,
    config: Option<String>,
    max_file_bytes: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplyCodemodArgs {
    path: Option<String>,
    #[serde(default)]
    apply: bool,
    #[serde(default)]
    only: Vec<String>,
    #[serde(default)]
    verify_tools: bool,
    policy: Option<String>,
    target_dsa: Option<String>,
    config: Option<String>,
    max_file_bytes: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct SliceArgs {
    path: Option<String>,
    finding_id: Option<String>,
    #[serde(default)]
    all_agent_refactors: bool,
    policy: Option<String>,
    target_dsa: Option<String>,
    config: Option<String>,
    max_file_bytes: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyArgs {
    path: Option<String>,
    baseline_ref: Option<String>,
    #[serde(default)]
    changed_files: Vec<String>,
    #[serde(default)]
    verify_tools: bool,
    #[serde(default)]
    probe_targets: Vec<String>,
    policy: Option<String>,
    target_dsa: Option<String>,
    config: Option<String>,
    max_file_bytes: Option<usize>,
}

pub fn call_tool(
    policy: &McpServerPolicy,
    name: &str,
    raw_args: Value,
) -> Result<Value, ToolDispatchError> {
    let args_val = if raw_args.is_null() {
        json!({})
    } else {
        raw_args
    };

    match name {
        "scan_cbom" => handle_scan_cbom(policy, args_val),
        "plan_migration" => handle_plan_migration(policy, args_val),
        "apply_codemod" => handle_apply_codemod(policy, args_val),
        "get_refactor_slice" => handle_get_refactor_slice(policy, args_val),
        "verify_sandbox" => handle_verify_sandbox(policy, args_val),
        other => Err(ToolDispatchError::InvalidParams(format!(
            "unknown tool `{other}`"
        ))),
    }
}

fn handle_scan_cbom(policy: &McpServerPolicy, raw: Value) -> Result<Value, ToolDispatchError> {
    let args: ScanCbomArgs = serde_json::from_value(raw)
        .map_err(|e| ToolDispatchError::InvalidParams(format!("invalid scan_cbom params: {e}")))?;
    let format = match args.format.as_deref().unwrap_or("agent-json") {
        "agent-json" => OutputFormat::AgentJson,
        "cyclonedx" => OutputFormat::Cyclonedx,
        "sarif" => OutputFormat::Sarif,
        other => {
            return Err(ToolDispatchError::InvalidParams(format!(
                "unsupported scan_cbom format `{other}` (expected agent-json, cyclonedx, or sarif)"
            )));
        }
    };
    let cbom_spec = match args.cbom_spec.as_deref() {
        None => None,
        Some("1.6") => Some(CbomSpecVersion::V1_6),
        Some("1.7") => Some(CbomSpecVersion::V1_7),
        Some(other) => {
            return Err(ToolDispatchError::InvalidParams(format!(
                "unsupported cbom_spec `{other}` (expected 1.6 or 1.7)"
            )));
        }
    };
    let (target_dir, resolved_cfg) = load_scoped_config(
        policy,
        args.path.as_deref(),
        args.config.as_deref(),
        args.policy.as_deref(),
        args.target_dsa.as_deref(),
        cbom_spec,
        args.max_file_bytes,
    )?;

    let report = scan_repo(&target_dir, &resolved_cfg, None)
        .map_err(|e| ToolDispatchError::ToolExecutionError(e.to_string()))?;
    let rendered = renderers::render(&report, format, true)
        .map_err(|e| ToolDispatchError::ToolExecutionError(e.to_string()))?;
    let structured: Value = serde_json::from_str(&rendered)
        .map_err(|e| ToolDispatchError::ToolExecutionError(e.to_string()))?;
    Ok(structured)
}

fn handle_plan_migration(policy: &McpServerPolicy, raw: Value) -> Result<Value, ToolDispatchError> {
    let args: PlanArgs = serde_json::from_value(raw).map_err(|e| {
        ToolDispatchError::InvalidParams(format!("invalid plan_migration params: {e}"))
    })?;
    let (target_dir, resolved_cfg) = load_scoped_config(
        policy,
        args.path.as_deref(),
        args.config.as_deref(),
        args.policy.as_deref(),
        args.target_dsa.as_deref(),
        None,
        args.max_file_bytes,
    )?;

    let report = scan_repo(&target_dir, &resolved_cfg, None)
        .map_err(|e| ToolDispatchError::ToolExecutionError(e.to_string()))?;
    let plan = build_plan(&report, &resolved_cfg);
    serde_json::to_value(plan).map_err(|e| ToolDispatchError::ToolExecutionError(e.to_string()))
}

fn handle_apply_codemod(policy: &McpServerPolicy, raw: Value) -> Result<Value, ToolDispatchError> {
    let args: ApplyCodemodArgs = serde_json::from_value(raw).map_err(|e| {
        ToolDispatchError::InvalidParams(format!("invalid apply_codemod params: {e}"))
    })?;

    if args.apply && !policy.allow_apply {
        return Err(ToolDispatchError::ToolExecutionError(
            McpPolicyError::PermissionDenied {
                reason: "disk mutation (`apply: true`) refused because server started without `--allow-apply`".to_string(),
            }
            .to_string(),
        ));
    }

    let (target_dir, resolved_cfg) = load_scoped_config(
        policy,
        args.path.as_deref(),
        args.config.as_deref(),
        args.policy.as_deref(),
        args.target_dsa.as_deref(),
        None,
        args.max_file_bytes,
    )?;
    let report = scan_repo(&target_dir, &resolved_cfg, None)
        .map_err(|e| ToolDispatchError::ToolExecutionError(e.to_string()))?;
    let codemod_report = run_codemod(
        &target_dir,
        &report,
        &resolved_cfg,
        &CodemodOptions {
            apply: args.apply,
            only: args.only,
            verify_tools: args.verify_tools,
        },
    )
    .map_err(|e| ToolDispatchError::ToolExecutionError(e.to_string()))?;

    serde_json::to_value(codemod_report)
        .map_err(|e| ToolDispatchError::ToolExecutionError(e.to_string()))
}

fn handle_get_refactor_slice(
    policy: &McpServerPolicy,
    raw: Value,
) -> Result<Value, ToolDispatchError> {
    let args: SliceArgs = serde_json::from_value(raw).map_err(|e| {
        ToolDispatchError::InvalidParams(format!("invalid get_refactor_slice params: {e}"))
    })?;

    if args.finding_id.is_none() && !args.all_agent_refactors {
        return Err(ToolDispatchError::InvalidParams(
            "provide either `finding_id` or `all_agent_refactors: true`".to_string(),
        ));
    }
    if args.finding_id.is_some() && args.all_agent_refactors {
        return Err(ToolDispatchError::InvalidParams(
            "`finding_id` and `all_agent_refactors` are mutually exclusive".to_string(),
        ));
    }

    let (target_dir, resolved_cfg) = load_scoped_config(
        policy,
        args.path.as_deref(),
        args.config.as_deref(),
        args.policy.as_deref(),
        args.target_dsa.as_deref(),
        None,
        args.max_file_bytes,
    )?;
    let report = scan_repo(&target_dir, &resolved_cfg, None)
        .map_err(|e| ToolDispatchError::ToolExecutionError(e.to_string()))?;

    if let Some(finding_id) = args.finding_id {
        let slice = extract_slice(&target_dir, &report, &resolved_cfg, &finding_id)
            .map_err(|e| ToolDispatchError::ToolExecutionError(e.to_string()))?;
        serde_json::to_value(slice)
            .map_err(|e| ToolDispatchError::ToolExecutionError(e.to_string()))
    } else {
        let slices = extract_all_agent_slices(&target_dir, &report, &resolved_cfg)
            .map_err(|e| ToolDispatchError::ToolExecutionError(e.to_string()))?;
        serde_json::to_value(json!({ "slices": slices }))
            .map_err(|e| ToolDispatchError::ToolExecutionError(e.to_string()))
    }
}

fn handle_verify_sandbox(policy: &McpServerPolicy, raw: Value) -> Result<Value, ToolDispatchError> {
    let args: VerifyArgs = serde_json::from_value(raw).map_err(|e| {
        ToolDispatchError::InvalidParams(format!("invalid verify_sandbox params: {e}"))
    })?;

    let (target_dir, resolved_cfg) = load_scoped_config(
        policy,
        args.path.as_deref(),
        args.config.as_deref(),
        args.policy.as_deref(),
        args.target_dsa.as_deref(),
        None,
        args.max_file_bytes,
    )?;

    let opts = VerifyOptions {
        baseline_ref: args.baseline_ref,
        baseline_report: None,
        changed_files: args.changed_files,
        verify_tools: args.verify_tools,
        probe_targets: args.probe_targets,
        probe_policy: policy.probe_policy.clone(),
    };

    let verify_report = verify_sandbox(&target_dir, &resolved_cfg, &opts)
        .map_err(|e| ToolDispatchError::ToolExecutionError(e.to_string()))?;

    serde_json::to_value(verify_report)
        .map_err(|e| ToolDispatchError::ToolExecutionError(e.to_string()))
}

fn load_scoped_config(
    policy: &McpServerPolicy,
    path_arg: Option<&str>,
    config_arg: Option<&str>,
    profile_arg: Option<&str>,
    dsa_arg: Option<&str>,
    cbom_spec: Option<CbomSpecVersion>,
    max_file_bytes: Option<usize>,
) -> Result<(std::path::PathBuf, LookapqcConfig), ToolDispatchError> {
    let target_dir = policy
        .resolve_dir_inside_workspace(path_arg)
        .map_err(|e| ToolDispatchError::ToolExecutionError(e.to_string()))?;
    let config_file = policy
        .resolve_optional_file_inside_workspace(config_arg)
        .map_err(|e| ToolDispatchError::ToolExecutionError(e.to_string()))?;

    let profile = match profile_arg {
        None => None,
        Some("ncsc-2028") => Some(PolicyProfile::Ncsc2028),
        Some("dora") => Some(PolicyProfile::Dora),
        Some("nist-8547") => Some(PolicyProfile::Nist8547),
        Some(other) => {
            return Err(ToolDispatchError::InvalidParams(format!(
                "invalid policy `{other}`"
            )));
        }
    };
    let target_dsa = match dsa_arg {
        None => None,
        Some("ml-dsa-44") => Some(TargetDsa::MlDsa44),
        Some("ml-dsa-65") => Some(TargetDsa::MlDsa65),
        Some("ml-dsa-87") => Some(TargetDsa::MlDsa87),
        Some(other) => {
            return Err(ToolDispatchError::InvalidParams(format!(
                "invalid target_dsa `{other}`"
            )));
        }
    };

    let overrides = CliOverrides {
        profile,
        target_dsa,
        fail_on: None,
        max_file_bytes,
        cbom_spec,
    };

    let mut cfg = LookapqcConfig::load_and_merge_without_compat(
        Path::new(&target_dir),
        config_file.as_deref(),
        &overrides,
    )
    .map_err(|e| ToolDispatchError::ToolExecutionError(e.to_string()))?;
    policy
        .confine_and_load_compat_db(&target_dir, &mut cfg)
        .map_err(|e| ToolDispatchError::ToolExecutionError(e.to_string()))?;

    Ok((target_dir, cfg))
}
