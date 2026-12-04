pub mod go_tls;
pub mod nginx;
pub mod openssh;
pub mod patch;

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write;
use std::path::Path;
use std::process::Command;

use serde::{Deserialize, Serialize};

use lookapqc_core::{DiagnosticKind, Finding, LookapqcConfig, Report, scan_repo_with_overrides};

use crate::codemod::patch::{
    FilePatch, TextEdit, apply_edits_in_memory, read_repo_file_utf8, render_unified_diff,
    write_patched_atomic,
};
use crate::error::RemediateError;
use crate::planner;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CodemodOptions {
    pub apply: bool,
    pub only: Vec<String>,
    pub verify_tools: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedUnsafe {
    pub finding_id: String,
    pub rule: String,
    pub location: String,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolCheckStatus {
    Passed,
    Failed,
    ToolUnavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCheckResult {
    pub tool: String,
    pub file: String,
    pub status: ToolCheckStatus,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodemodReport {
    pub schema_version: String,
    pub dry_run: bool,
    pub applied: bool,
    pub patches: Vec<FilePatch>,
    pub skipped_unsafe: Vec<SkippedUnsafe>,
    pub verification_passed: bool,
    pub tool_checks: Vec<ToolCheckResult>,
}

/// Computes and optionally applies deterministic, runtime-gated codemods.
/// Layer-1 in-memory re-scan verification ALWAYS executes before touching disk.
pub fn run_codemod(
    repo_root: &Path,
    report: &Report,
    config: &LookapqcConfig,
    opts: &CodemodOptions,
) -> Result<CodemodReport, RemediateError> {
    let only_finding_ids = resolve_only_filter(report, config, &opts.only);

    let mut edits_by_file: BTreeMap<String, Vec<TextEdit>> = BTreeMap::new();
    let mut skipped_unsafe: Vec<SkippedUnsafe> = Vec::new();
    let mut cached_files: BTreeMap<String, String> = BTreeMap::new();
    let mut targeted_findings: Vec<&Finding> = Vec::new();

    for finding in &report.findings {
        if let Some(ref filter) = only_finding_ids
            && !filter.contains(&finding.id)
        {
            continue;
        }

        match finding.rule.as_str() {
            "LPQC003" if finding.safe_to_codemod => {
                let path = finding.primary.path.clone();
                let src = load_cached(repo_root, &path, &mut cached_files)?;
                let edit_res = if is_nginx_file(&path) {
                    nginx::plan_edit(&src, finding, finding.primary.start_line)
                } else if path.ends_with(".go") {
                    go_tls::plan_edit(&src, finding)
                } else {
                    Err("application-layer TLS pin requires refactor slice instead of infra codemod"
                        .to_string())
                };

                match edit_res {
                    Ok(Some(edit)) => {
                        edits_by_file.entry(path).or_default().push(edit);
                        targeted_findings.push(finding);
                    }
                    Ok(None) => {}
                    Err(reason) => skipped_unsafe.push(SkippedUnsafe {
                        finding_id: finding.id.clone(),
                        rule: finding.rule.clone(),
                        location: finding.primary.compact_ref(),
                        reason,
                    }),
                }
            }
            "LPQC005" if finding.safe_to_codemod => {
                let path = finding.primary.path.clone();
                let src = load_cached(repo_root, &path, &mut cached_files)?;
                match openssh::plan_edit(&src, finding) {
                    Ok(Some(edit)) => {
                        edits_by_file.entry(path).or_default().push(edit);
                        targeted_findings.push(finding);
                    }
                    Ok(None) => {}
                    Err(reason) => skipped_unsafe.push(SkippedUnsafe {
                        finding_id: finding.id.clone(),
                        rule: finding.rule.clone(),
                        location: finding.primary.compact_ref(),
                        reason,
                    }),
                }
            }
            "LPQC011" if planner::has_explicit_nginx_buffer_ref(finding) => {
                if let Some(nginx_span) = finding.related.iter().find(|s| is_nginx_file(&s.path)) {
                    let path = nginx_span.path.clone();
                    let src = load_cached(repo_root, &path, &mut cached_files)?;
                    match nginx::plan_edit(&src, finding, nginx_span.start_line) {
                        Ok(Some(edit)) => {
                            edits_by_file.entry(path).or_default().push(edit);
                            targeted_findings.push(finding);
                        }
                        Ok(None) => {}
                        Err(reason) => skipped_unsafe.push(SkippedUnsafe {
                            finding_id: finding.id.clone(),
                            rule: finding.rule.clone(),
                            location: nginx_span.compact_ref(),
                            reason,
                        }),
                    }
                }
            }
            "LPQC003" | "LPQC004" | "LPQC005" | "LPQC006" => {
                let rt_note = finding
                    .related
                    .first()
                    .map(|s| format!(" (runtime ref `{}`)", s.compact_ref()))
                    .unwrap_or_default();
                skipped_unsafe.push(SkippedUnsafe {
                    finding_id: finding.id.clone(),
                    rule: finding.rule.clone(),
                    location: finding.primary.compact_ref(),
                    reason: format!(
                        "runtime not confirmed PQC-capable (`{}`){rt_note}; codemod refused",
                        finding.readiness.as_str()
                    ),
                });
            }
            _ => {
                skipped_unsafe.push(SkippedUnsafe {
                    finding_id: finding.id.clone(),
                    rule: finding.rule.clone(),
                    location: finding.primary.compact_ref(),
                    reason: format!(
                        "rule `{}` is not eligible for automatic codemod; use `lookapqc plan` / `lookapqc slice`",
                        finding.rule
                    ),
                });
            }
        }
    }

    let mut patches: Vec<FilePatch> = Vec::new();
    let mut patched_contents: BTreeMap<String, String> = BTreeMap::new();
    let mut overrides: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    for (rel_path, edits) in edits_by_file {
        let original = cached_files.get(&rel_path).cloned().unwrap_or_default();
        let patched = apply_edits_in_memory(&rel_path, &original, &edits)?;
        if patched == original {
            continue;
        }

        let unified_diff = render_unified_diff(&rel_path, &original, &patched);
        let mut finding_ids: Vec<String> = edits.iter().map(|e| e.finding_id.clone()).collect();
        finding_ids.sort();
        finding_ids.dedup();

        overrides.insert(rel_path.clone(), patched.as_bytes().to_vec());
        patched_contents.insert(rel_path.clone(), patched);
        patches.push(FilePatch {
            path: rel_path,
            finding_ids,
            edits,
            unified_diff,
        });
    }

    // Layer-1 Mandatory In-Memory Verification BEFORE any disk write.
    if !overrides.is_empty() {
        verify_in_memory(repo_root, report, config, &overrides, &targeted_findings)?;
    }

    // Atomic disk writes ONLY when `--apply` is explicitly enabled.
    if opts.apply {
        for (rel_path, content) in &patched_contents {
            write_patched_atomic(repo_root, rel_path, content)?;
        }
    }

    let tool_checks = if opts.verify_tools && opts.apply {
        run_optional_tool_checks(repo_root, &patches)
    } else {
        Vec::new()
    };

    skipped_unsafe.sort_by(|a, b| {
        a.location
            .cmp(&b.location)
            .then_with(|| a.rule.cmp(&b.rule))
            .then_with(|| a.finding_id.cmp(&b.finding_id))
    });

    Ok(CodemodReport {
        schema_version: "1.0".to_string(),
        dry_run: !opts.apply,
        applied: opts.apply && !patches.is_empty(),
        patches,
        skipped_unsafe,
        verification_passed: true,
        tool_checks,
    })
}

fn verify_in_memory(
    repo_root: &Path,
    original_report: &Report,
    config: &LookapqcConfig,
    overrides: &BTreeMap<String, Vec<u8>>,
    targeted_findings: &[&Finding],
) -> Result<(), RemediateError> {
    let re_report = scan_repo_with_overrides(repo_root, config, overrides, None)?;

    // 1. Assert zero new ParseError diagnostics on patched files.
    let old_parse_errors: HashSet<&str> = original_report
        .diagnostics
        .iter()
        .filter(|d| d.kind == DiagnosticKind::ParseError)
        .map(|d| d.path.as_str())
        .collect();

    for diag in &re_report.diagnostics {
        if diag.kind == DiagnosticKind::ParseError
            && overrides.contains_key(&diag.path)
            && !old_parse_errors.contains(diag.path.as_str())
        {
            return Err(RemediateError::VerificationFailed {
                path: diag.path.clone(),
                reason: format!("patched file introduced parse error: {}", diag.message),
            });
        }
    }

    // 2. Assert every targeted finding was resolved.
    for target in targeted_findings {
        let still_failing = re_report.findings.iter().any(|f| {
            f.rule == target.rule
                && f.primary.path == target.primary.path
                && f.primary.start_line == target.primary.start_line
        });
        if still_failing {
            return Err(RemediateError::VerificationFailed {
                path: target.primary.path.clone(),
                reason: format!(
                    "finding `{}` ({}) remained unresolved after patch",
                    target.id, target.rule
                ),
            });
        }
    }

    Ok(())
}

fn run_optional_tool_checks(repo_root: &Path, patches: &[FilePatch]) -> Vec<ToolCheckResult> {
    let mut results = Vec::new();
    for fp in patches {
        let abs = repo_root.join(&fp.path);
        if fp.path.ends_with(".go") {
            results.push(run_tool_cmd("gofmt", &fp.path, "gofmt", &["-e"], &abs));
        } else if fp.path.ends_with("sshd_config") || fp.path.contains("sshd_config.d/") {
            results.push(run_tool_cmd("sshd", &fp.path, "sshd", &["-t", "-f"], &abs));
        } else if is_nginx_file(&fp.path) {
            results.push(run_tool_cmd(
                "nginx",
                &fp.path,
                "nginx",
                &["-t", "-c"],
                &abs,
            ));
        }
    }
    results
}

fn run_tool_cmd(
    tool_label: &str,
    rel_path: &str,
    bin: &str,
    args: &[&str],
    target_abs: &Path,
) -> ToolCheckResult {
    match Command::new(bin).args(args).arg(target_abs).output() {
        Ok(out) if out.status.success() => ToolCheckResult {
            tool: tool_label.to_string(),
            file: rel_path.to_string(),
            status: ToolCheckStatus::Passed,
            detail: "syntax check passed".to_string(),
        },
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            ToolCheckResult {
                tool: tool_label.to_string(),
                file: rel_path.to_string(),
                status: ToolCheckStatus::Failed,
                detail: if stderr.is_empty() {
                    format!("exited with status {}", out.status)
                } else {
                    stderr
                },
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => ToolCheckResult {
            tool: tool_label.to_string(),
            file: rel_path.to_string(),
            status: ToolCheckStatus::ToolUnavailable,
            detail: format!("`{bin}` binary not installed in PATH"),
        },
        Err(err) => ToolCheckResult {
            tool: tool_label.to_string(),
            file: rel_path.to_string(),
            status: ToolCheckStatus::ToolUnavailable,
            detail: format!("could not execute `{bin}`: {err}"),
        },
    }
}

fn resolve_only_filter(
    report: &Report,
    config: &LookapqcConfig,
    only: &[String],
) -> Option<HashSet<String>> {
    if only.is_empty() {
        return None;
    }
    let plan = planner::build_plan(report, config);
    let mut set = HashSet::new();
    for item in only {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(step) = plan.steps.iter().find(|s| s.id == trimmed) {
            set.insert(step.finding_id.clone());
        } else {
            set.insert(trimmed.to_string());
        }
    }
    Some(set)
}

fn load_cached(
    repo_root: &Path,
    rel_path: &str,
    cache: &mut BTreeMap<String, String>,
) -> Result<String, RemediateError> {
    if let Some(existing) = cache.get(rel_path) {
        return Ok(existing.clone());
    }
    let content = read_repo_file_utf8(repo_root, rel_path)?;
    cache.insert(rel_path.to_string(), content.clone());
    Ok(content)
}

fn is_nginx_file(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with("nginx.conf")
        || (lower.contains("nginx") && lower.ends_with(".conf"))
        || lower.contains("/conf.d/") && lower.ends_with(".conf")
        || lower.starts_with("conf.d/") && lower.ends_with(".conf")
}

pub fn render_codemod_json(report: &CodemodReport) -> Result<String, RemediateError> {
    serde_json::to_string_pretty(report).map_err(|err| RemediateError::Io {
        path: std::path::PathBuf::from("codemod-report.json"),
        source: std::io::Error::other(err.to_string()),
    })
}

pub fn render_codemod_terminal(report: &CodemodReport, no_color: bool) -> String {
    let mut out = String::new();
    let bold = if no_color { "" } else { "\x1b[1m" };
    let reset = if no_color { "" } else { "\x1b[0m" };
    let green = if no_color { "" } else { "\x1b[32m" };
    let yellow = if no_color { "" } else { "\x1b[33m" };

    let mode = if report.dry_run { "DRY-RUN" } else { "APPLIED" };
    let _ = writeln!(
        out,
        "{bold}LookAPQC Codemod ({mode}){reset} patches={} skipped_unsafe={} verification_passed={}",
        report.patches.len(),
        report.skipped_unsafe.len(),
        report.verification_passed
    );

    if report.patches.is_empty() {
        let _ = writeln!(out, "\nPatches:\n  (none)");
    } else {
        let _ = writeln!(out, "\n{bold}Patches{reset}");
        for fp in &report.patches {
            let _ = writeln!(
                out,
                "  {green}{}{reset} (findings: {})",
                fp.path,
                fp.finding_ids.join(", ")
            );
            for line in fp.unified_diff.lines() {
                let _ = writeln!(out, "    {line}");
            }
        }
    }

    if !report.skipped_unsafe.is_empty() {
        let _ = writeln!(out, "\n{bold}Skipped (Safety Gate){reset}");
        for s in &report.skipped_unsafe {
            let _ = writeln!(
                out,
                "  {yellow}[SKIP]{reset} {} {} {}: {}",
                s.finding_id, s.rule, s.location, s.reason
            );
        }
    }

    if !report.tool_checks.is_empty() {
        let _ = writeln!(out, "\n{bold}Tool Verification Checks{reset}");
        for tc in &report.tool_checks {
            let _ = writeln!(
                out,
                "  {} ({}) -> {:?}: {}",
                tc.tool, tc.file, tc.status, tc.detail
            );
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use lookapqc_core::scan_repo;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn refuses_blocked_by_runtime_without_touching_disk() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("Dockerfile"), "FROM debian:bookworm-slim\n").unwrap();
        let orig_nginx = "http {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve prime256v1;\n}\n";
        fs::write(dir.path().join("nginx.conf"), orig_nginx).unwrap();

        let cfg = LookapqcConfig::default();
        let report = scan_repo(dir.path(), &cfg, None).unwrap();
        let res = run_codemod(
            dir.path(),
            &report,
            &cfg,
            &CodemodOptions {
                apply: true,
                only: vec![],
                verify_tools: false,
            },
        )
        .unwrap();

        assert!(res.patches.is_empty());
        assert!(!res.applied);
        assert!(res.skipped_unsafe.iter().any(|s| s.rule == "LPQC004"));
        assert_eq!(
            fs::read_to_string(dir.path().join("nginx.conf")).unwrap(),
            orig_nginx
        );
    }

    #[test]
    fn layer1_verification_aborts_before_disk_write_if_patch_leaves_finding_unresolved() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("Dockerfile"), "FROM alpine:3.22\n").unwrap();
        // Second identical pin or nested issue simulated: here we call verify_in_memory directly
        // with an ineffective override and assert VerificationFailed is returned.
        let orig_nginx = "http {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve prime256v1;\n}\n";
        fs::write(dir.path().join("nginx.conf"), orig_nginx).unwrap();

        let cfg = LookapqcConfig::default();
        let report = scan_repo(dir.path(), &cfg, None).unwrap();
        let f3 = report
            .findings
            .iter()
            .find(|f| f.rule == "LPQC003")
            .unwrap();

        let mut bad_overrides = BTreeMap::new();
        bad_overrides.insert("nginx.conf".to_string(), orig_nginx.as_bytes().to_vec());

        let err = verify_in_memory(dir.path(), &report, &cfg, &bad_overrides, &[f3]).unwrap_err();
        assert!(matches!(err, RemediateError::VerificationFailed { .. }));
        assert_eq!(
            fs::read_to_string(dir.path().join("nginx.conf")).unwrap(),
            orig_nginx
        );
    }
}
