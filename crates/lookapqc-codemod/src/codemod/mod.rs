pub mod csharp_tls;
pub mod dockerfile_jvm;
pub mod go_tls;
pub mod jvm_tls;
pub mod nginx;
pub mod openssh;
pub mod patch;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};
use tempfile::TempDir;

use lookapqc_core::{
    DiagnosticKind, Finding, LookapqcConfig, Report, SizeBudgetStatus, SourceSpan, scan_repo,
    scan_repo_with_overrides,
};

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
    let fresh_report = scan_repo(repo_root, config, None)?;
    let only_finding_ids = resolve_only_filter(report, config, &opts.only);

    let mut edits_by_file: BTreeMap<String, Vec<TextEdit>> = BTreeMap::new();
    let mut skipped_unsafe: Vec<SkippedUnsafe> = Vec::new();
    let mut cached_files: BTreeMap<String, String> = BTreeMap::new();
    let mut targeted_findings: Vec<&Finding> = Vec::new();
    let mut stale_downgrade_detected = false;

    for finding in &report.findings {
        if let Some(ref filter) = only_finding_ids
            && !filter.contains(&finding.id)
        {
            continue;
        }

        match finding.rule.as_str() {
            "LPQC003" if finding.safe_to_codemod => {
                if !is_still_safe_on_disk(&fresh_report, finding) {
                    stale_downgrade_detected = true;
                    skipped_unsafe.push(SkippedUnsafe {
                        finding_id: finding.id.clone(),
                        rule: finding.rule.clone(),
                        location: finding.primary.compact_ref(),
                        reason: "runtime compatibility on disk changed since initial scan; codemod refused".to_string(),
                    });
                    continue;
                }
                let path = finding.primary.path.clone();
                let src = load_cached(repo_root, &path, &mut cached_files)?;
                let edit_res = if is_nginx_file(&path) {
                    nginx::plan_edit(&src, finding, finding.primary.start_line)
                } else if path.ends_with(".go") {
                    go_tls::plan_edit(&src, finding)
                } else if let Some(lang) = jvm_tls::JvmLang::from_path(&path) {
                    jvm_tls::plan_edit(&src, finding, lang).map(Some)
                } else if dockerfile_jvm::is_dockerfile(&path) {
                    dockerfile_jvm::plan_edit(&src, finding).map(Some)
                } else if csharp_tls::is_csharp_source(&path) {
                    csharp_tls::plan_edit(&src, finding).map(Some)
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
                if !is_still_safe_on_disk(&fresh_report, finding) {
                    stale_downgrade_detected = true;
                    skipped_unsafe.push(SkippedUnsafe {
                        finding_id: finding.id.clone(),
                        rule: finding.rule.clone(),
                        location: finding.primary.compact_ref(),
                        reason: "runtime compatibility on disk changed since initial scan; codemod refused".to_string(),
                    });
                    continue;
                }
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

    if stale_downgrade_detected && opts.apply {
        return Err(RemediateError::VerificationFailed {
            path: ".".to_string(),
            reason: "runtime compatibility changed on disk since initial scan; refusing `--apply`"
                .to_string(),
        });
    }

    let VerifiedPatches {
        patches,
        patched_contents,
    } = build_verified_patches(
        repo_root,
        &fresh_report,
        config,
        &cached_files,
        &edits_by_file,
        &targeted_findings,
    )?;

    // Layer-2 Staging Tool Verification BEFORE touching disk (`--apply --verify-tools`).
    let tool_checks = if opts.verify_tools && opts.apply && !patched_contents.is_empty() {
        let checks = run_staged_tool_checks(repo_root, &patched_contents, &patches)?;
        if let Some(failed) = checks.iter().find(|c| c.status == ToolCheckStatus::Failed) {
            return Err(RemediateError::VerificationFailed {
                path: failed.file.clone(),
                reason: format!("{} check failed: {}", failed.tool, failed.detail),
            });
        }
        checks
    } else {
        Vec::new()
    };

    // Refuse concurrent edits + atomic disk writes with multi-file rollback ONLY when `--apply`.
    if opts.apply && !patched_contents.is_empty() {
        for rel_path in patched_contents.keys() {
            let current = read_repo_file_utf8(repo_root, rel_path)?;
            if Some(&current) != cached_files.get(rel_path) {
                return Err(RemediateError::VerificationFailed {
                    path: rel_path.clone(),
                    reason:
                        "file modified concurrently on disk after planning; refusing to overwrite"
                            .to_string(),
                });
            }
        }

        let mut written: Vec<(&str, &str)> = Vec::new();
        for (rel_path, content) in &patched_contents {
            if let Err(err) = write_patched_atomic(repo_root, rel_path, content) {
                for (prev_path, prev_orig) in written.into_iter().rev() {
                    let _ = write_patched_atomic(repo_root, prev_path, prev_orig);
                }
                return Err(err);
            }
            if let Some(orig) = cached_files.get(rel_path) {
                written.push((rel_path.as_str(), orig.as_str()));
            }
        }
    }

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

/// Patched file contents that passed the re-parse gate and Layer-1 verification.
struct VerifiedPatches {
    patches: Vec<FilePatch>,
    patched_contents: BTreeMap<String, String>,
}

/// Applies planned edits in memory, then runs the gates that must pass BEFORE any disk write:
/// the tree-sitter re-parse gate for JVM/C# sources, then Layer-1 in-memory re-scan.
fn build_verified_patches(
    repo_root: &Path,
    fresh_report: &Report,
    config: &LookapqcConfig,
    cached_files: &BTreeMap<String, String>,
    edits_by_file: &BTreeMap<String, Vec<TextEdit>>,
    targeted_findings: &[&Finding],
) -> Result<VerifiedPatches, RemediateError> {
    let mut patches: Vec<FilePatch> = Vec::new();
    let mut patched_contents: BTreeMap<String, String> = BTreeMap::new();
    let mut overrides: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    for (rel_path, edits) in edits_by_file {
        let original = cached_files.get(rel_path).cloned().unwrap_or_default();
        let patched = apply_edits_in_memory(rel_path, &original, edits)?;
        if patched == original {
            continue;
        }

        let unified_diff = render_unified_diff(rel_path, &original, &patched);
        let mut finding_ids: Vec<String> = edits.iter().map(|e| e.finding_id.clone()).collect();
        finding_ids.sort();
        finding_ids.dedup();

        overrides.insert(rel_path.clone(), patched.as_bytes().to_vec());
        patched_contents.insert(rel_path.clone(), patched);
        patches.push(FilePatch {
            path: rel_path.clone(),
            finding_ids,
            edits: edits.clone(),
            unified_diff,
        });
    }

    // Re-parse gate: an edited Java/Kotlin/Scala/C# file must parse with zero error nodes.
    verify_reparse(&patched_contents)?;

    // Layer-1 Mandatory In-Memory Verification BEFORE any disk write.
    if !overrides.is_empty() {
        verify_in_memory_with_edits(
            repo_root,
            fresh_report,
            config,
            &overrides,
            targeted_findings,
            cached_files,
            edits_by_file,
        )?;
    }

    Ok(VerifiedPatches {
        patches,
        patched_contents,
    })
}

/// Returns the language name and grammar of source files whose edits must re-parse cleanly.
fn reparse_grammar(rel_path: &str) -> Option<(&'static str, tree_sitter::Language)> {
    if let Some(lang) = jvm_tls::JvmLang::from_path(rel_path) {
        return Some((lang.name(), lang.grammar()));
    }
    csharp_tls::is_csharp_source(rel_path).then(|| ("C#", csharp_tls::grammar()))
}

/// Refuses any patched JVM or C# source that no longer parses with zero tree-sitter error or
/// missing nodes.
fn verify_reparse(patched_contents: &BTreeMap<String, String>) -> Result<(), RemediateError> {
    for (rel_path, content) in patched_contents {
        let Some((lang_name, grammar)) = reparse_grammar(rel_path) else {
            continue;
        };
        let mut parser = tree_sitter::Parser::new();
        let clean = parser.set_language(&grammar).is_ok()
            && parser
                .parse(content, None)
                .is_some_and(|tree| !tree.root_node().has_error());
        if !clean {
            return Err(RemediateError::VerificationFailed {
                path: rel_path.clone(),
                reason: format!(
                    "patched {lang_name} file does not re-parse cleanly (tree-sitter error nodes); refusing to write"
                ),
            });
        }
    }
    Ok(())
}

fn is_still_safe_on_disk(fresh_report: &Report, old_finding: &Finding) -> bool {
    fresh_report.findings.iter().any(|f| {
        f.rule == old_finding.rule
            && f.primary.path == old_finding.primary.path
            && f.primary.start_line == old_finding.primary.start_line
            && f.safe_to_codemod
    })
}

#[cfg(test)]
fn verify_in_memory(
    repo_root: &Path,
    original_report: &Report,
    config: &LookapqcConfig,
    overrides: &BTreeMap<String, Vec<u8>>,
    targeted_findings: &[&Finding],
) -> Result<(), RemediateError> {
    let mut originals = BTreeMap::new();
    for rel_path in overrides.keys() {
        originals.insert(rel_path.clone(), read_repo_file_utf8(repo_root, rel_path)?);
    }
    verify_in_memory_with_edits(
        repo_root,
        original_report,
        config,
        overrides,
        targeted_findings,
        &originals,
        &BTreeMap::new(),
    )
}

fn verify_in_memory_with_edits(
    repo_root: &Path,
    original_report: &Report,
    config: &LookapqcConfig,
    overrides: &BTreeMap<String, Vec<u8>>,
    targeted_findings: &[&Finding],
    cached_files: &BTreeMap<String, String>,
    edits_by_file: &BTreeMap<String, Vec<TextEdit>>,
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

    // 2. Assert per-(rule, path) finding counts decreased by at least the number of targeted findings,
    // and check each target's post-patch shifted line span does not still trigger the same rule.
    let mut targeted_counts: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for target in targeted_findings {
        *targeted_counts
            .entry((target.rule.as_str(), target.primary.path.as_str()))
            .or_insert(0) += 1;
    }

    for ((rule, path), target_count) in targeted_counts {
        let before_count = original_report
            .findings
            .iter()
            .filter(|f| f.rule == rule && f.primary.path == path)
            .count();
        let after_count = re_report
            .findings
            .iter()
            .filter(|f| f.rule == rule && f.primary.path == path)
            .count();
        let expected_max = before_count.saturating_sub(target_count);
        if after_count > expected_max {
            return Err(RemediateError::VerificationFailed {
                path: path.to_string(),
                reason: format!(
                    "expected `{rule}` count in `{path}` to drop from {before_count} to <= {expected_max}, remained {after_count}"
                ),
            });
        }
    }

    for target in targeted_findings {
        let shifted_start = shifted_start_line(
            target.primary.start_line,
            cached_files.get(&target.primary.path).map(String::as_str),
            edits_by_file
                .get(&target.primary.path)
                .map(Vec::as_slice)
                .unwrap_or(&[]),
        );
        let still_at_shifted_line = re_report.findings.iter().any(|f| {
            f.rule == target.rule
                && f.primary.path == target.primary.path
                && f.primary.start_line == shifted_start
        });
        if still_at_shifted_line {
            return Err(RemediateError::VerificationFailed {
                path: target.primary.path.clone(),
                reason: format!(
                    "finding `{}` ({}) remained unresolved after patch at line {}",
                    target.id, target.rule, shifted_start
                ),
            });
        }
    }

    // 3. Assert each patched file holds only the findings it held before, minus the targets:
    // no new finding of any rule may appear, save a `SizeAdvisory` one (see
    // `first_unexpected_finding`).
    for (rel_path, patched_bytes) in overrides {
        let Some(original_src) = cached_files.get(rel_path) else {
            return Err(RemediateError::VerificationFailed {
                path: rel_path.clone(),
                reason: "original content of patched file unavailable for comparison".to_string(),
            });
        };
        let patched_src = String::from_utf8_lossy(patched_bytes);
        let original_lines = LineIndex::new(original_src);
        let patched_lines = LineIndex::new(&patched_src);
        let edits = edits_by_file.get(rel_path).map_or(&[][..], Vec::as_slice);
        let edited = edited_line_ranges(&original_lines, &patched_lines, edits);

        let mut expected: Vec<&Finding> = original_report
            .findings
            .iter()
            .filter(|f| f.primary.path == *rel_path)
            .collect();
        for target in targeted_findings
            .iter()
            .filter(|t| t.primary.path == *rel_path)
        {
            if let Some(i) = expected.iter().position(|f| {
                f.rule == target.rule
                    && f.primary == target.primary
                    && f.current_alg == target.current_alg
            }) {
                expected.remove(i);
            }
        }
        let found: Vec<&Finding> = re_report
            .findings
            .iter()
            .filter(|f| f.primary.path == *rel_path)
            .collect();

        let new = first_unexpected_finding(
            &FindingSide {
                lines: &original_lines,
                findings: &expected,
                edited_lines: &edited.original,
            },
            &FindingSide {
                lines: &patched_lines,
                findings: &found,
                edited_lines: &edited.patched,
            },
        );
        if let Some(new) = new {
            // Rule and line only: the line text may come from a file holding key material.
            return Err(RemediateError::VerificationFailed {
                path: rel_path.clone(),
                reason: format!(
                    "patch introduced a new `{}` finding in `{rel_path}` at line {}; refusing to write",
                    new.rule, new.primary.start_line
                ),
            });
        }
    }

    Ok(())
}

/// One side of the Layer-1 comparison of a patched file.
struct FindingSide<'a, 'f> {
    /// The file text the findings' line numbers refer to.
    lines: &'a LineIndex<'a>,
    /// Findings whose primary span lies in the file.
    findings: &'a [&'f Finding],
    /// 1-based inclusive line ranges each edit rewrote in this text, one entry per edit in the
    /// same order on both sides.
    edited_lines: &'a [(u32, u32)],
}

/// Returns the first finding (in canonical order) on the `found` side that the `expected` side
/// does not account for.
///
/// A finding is identified by its rule and the whitespace-normalized text of its full primary
/// lines, compared as a multiset so repeated identical lines count. Line numbers are left out
/// because edits shift them, and columns because extractors do not set them consistently.
/// A finding on a rewritten line keeps its rule and algorithm but not its text (the `LPQC009`
/// advisory on a named-groups line, say), so a leftover found finding may still pair with a
/// leftover expected finding that has the same rule and `current_alg` when one edit rewrote
/// both of their lines. Neither match lets a `SizeOverflow` finding stand in for one that was
/// not an overflow before.
///
/// A new `SizeAdvisory` finding is tolerated: a larger ClientHello (`LPQC009`) is the intended
/// effect of letting TLS 1.3 hybrid key exchange through, so it is no regression, and
/// `verify_sandbox` likewise blocks `SizeOverflow` without blocking `SizeAdvisory`.
fn first_unexpected_finding<'f>(
    expected: &FindingSide<'_, 'f>,
    found: &FindingSide<'_, 'f>,
) -> Option<&'f Finding> {
    let mut texts = TextIds::default();
    let mut unmatched: HashMap<(&str, usize), Occurrences> = HashMap::new();
    let mut expected_memo = HashMap::new();
    for (i, finding) in expected.findings.iter().enumerate() {
        let text = texts.id(expected.lines, &mut expected_memo, &finding.primary);
        let occurrences = unmatched.entry((finding.rule.as_str(), text)).or_default();
        if expected
            .edited_lines
            .iter()
            .any(|&range| overlaps(range, &finding.primary))
        {
            occurrences.rewritten.push(i);
        } else {
            occurrences.untouched.push(i);
        }
    }

    let mut consumed = vec![false; expected.findings.len()];
    let mut found_memo = HashMap::new();
    let mut leftovers: Vec<&'f Finding> = Vec::new();
    for &finding in found.findings {
        let text = texts.id(found.lines, &mut found_memo, &finding.primary);
        match unmatched
            .get_mut(&(finding.rule.as_str(), text))
            .and_then(Occurrences::take)
        {
            Some(i) if !escalates_to_overflow(expected.findings[i], finding) => consumed[i] = true,
            _ => leftovers.push(finding),
        }
    }

    leftovers.into_iter().find(|finding| {
        // A new `SizeAdvisory` finding is no regression: a larger ClientHello is the intended
        // effect of TLS 1.3 hybrid, and `verify_sandbox` passes advisories too. It is tolerated
        // without taking a partner, which stays free for a finding that needs one.
        if finding.is_advisory() {
            return false;
        }
        let partner = (0..consumed.len()).find(|&i| {
            let candidate = expected.findings[i];
            !consumed[i]
                && candidate.rule == finding.rule
                && candidate.current_alg == finding.current_alg
                && !escalates_to_overflow(candidate, finding)
                && expected
                    .edited_lines
                    .iter()
                    .zip(found.edited_lines)
                    .any(|(&before, &after)| {
                        overlaps(before, &candidate.primary) && overlaps(after, &finding.primary)
                    })
        });
        match partner {
            Some(i) => {
                consumed[i] = true;
                false
            }
            None => true,
        }
    })
}

/// True when `after` carries a `SizeOverflow` budget that `before` did not.
fn escalates_to_overflow(before: &Finding, after: &Finding) -> bool {
    let overflows = |f: &Finding| {
        f.size_budget
            .as_ref()
            .is_some_and(|b| b.status == SizeBudgetStatus::SizeOverflow)
    };
    overflows(after) && !overflows(before)
}

/// Unmatched expected occurrences (indices) of one finding identity, split by whether an edit
/// rewrote their lines.
#[derive(Default)]
struct Occurrences {
    untouched: Vec<usize>,
    rewritten: Vec<usize>,
}

impl Occurrences {
    /// Takes an untouched occurrence first: a rewritten one may still be needed by the
    /// same-edit pairing.
    fn take(&mut self) -> Option<usize> {
        self.untouched.pop().or_else(|| self.rewritten.pop())
    }
}

/// Gives each distinct whitespace-normalized line text one id, so a span is normalized once per
/// side and findings compare by id rather than by copies of their lines.
#[derive(Default)]
struct TextIds {
    ids: HashMap<String, usize>,
}

impl TextIds {
    fn id(
        &mut self,
        lines: &LineIndex<'_>,
        memo: &mut HashMap<(u32, u32), usize>,
        span: &SourceSpan,
    ) -> usize {
        let range = (span.start_line, span.end_line);
        if let Some(&id) = memo.get(&range) {
            return id;
        }
        let next = self.ids.len();
        let id = *self
            .ids
            .entry(lines.text(span.start_line, span.end_line))
            .or_insert(next);
        memo.insert(range, id);
        id
    }
}

/// True when the line range of `span` overlaps the inclusive line range `(lo, hi)`.
fn overlaps((lo, hi): (u32, u32), span: &SourceSpan) -> bool {
    span.start_line <= hi && lo <= span.end_line.max(span.start_line)
}

/// Byte offsets where each line of a text starts, for line lookups without rescanning it.
struct LineIndex<'a> {
    src: &'a str,
    starts: Vec<usize>,
}

impl<'a> LineIndex<'a> {
    fn new(src: &'a str) -> Self {
        let starts = std::iter::once(0)
            .chain(src.match_indices('\n').map(|(at, _)| at + 1))
            .collect();
        Self { src, starts }
    }

    /// 1-based line holding byte offset `byte` (offsets past the end count as the last line).
    fn line_at(&self, byte: usize) -> u32 {
        u32::try_from(self.starts.partition_point(|&start| start <= byte)).unwrap_or(u32::MAX)
    }

    /// 1-based inclusive lines holding the bytes `start..end`; an empty range touches the line
    /// of `start`.
    fn line_range(&self, start: usize, end: usize) -> (u32, u32) {
        let last_byte = if end > start { end - 1 } else { start };
        (self.line_at(start), self.line_at(last_byte))
    }

    /// Whitespace-normalized text of the full lines `start_line..=end_line` (1-based); empty
    /// past the end of the text.
    fn text(&self, start_line: u32, end_line: u32) -> String {
        let first = start_line.max(1) as usize;
        let last = (end_line as usize).max(first);
        let Some(&from) = self.starts.get(first - 1) else {
            return String::new();
        };
        let to = self.starts.get(last).copied().unwrap_or(self.src.len());
        self.src
            .get(from..to)
            .unwrap_or_default()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// 1-based inclusive line ranges rewritten by `edits`, in the original and in the patched text.
struct EditedLines {
    original: Vec<(u32, u32)>,
    patched: Vec<(u32, u32)>,
}

/// Locates each edit in both texts; edits are applied in `(start_byte, end_byte)` order, as
/// `apply_edits_in_memory` does, so each one shifts the patched offsets of those after it.
fn edited_line_ranges(
    original: &LineIndex<'_>,
    patched: &LineIndex<'_>,
    edits: &[TextEdit],
) -> EditedLines {
    let mut sorted: Vec<&TextEdit> = edits.iter().collect();
    sorted.sort_by_key(|e| (e.start_byte, e.end_byte));
    let mut ranges = EditedLines {
        original: Vec::with_capacity(sorted.len()),
        patched: Vec::with_capacity(sorted.len()),
    };
    let mut shift: isize = 0;
    for edit in sorted {
        ranges
            .original
            .push(original.line_range(edit.start_byte, edit.end_byte));
        let patched_start = edit.start_byte.saturating_add_signed(shift);
        ranges.patched.push(patched.line_range(
            patched_start,
            patched_start.saturating_add(edit.replacement.len()),
        ));
        let removed = edit.end_byte.saturating_sub(edit.start_byte);
        shift += edit.replacement.len() as isize - removed as isize;
    }
    ranges
}

fn shifted_start_line(orig_start_line: u32, original_src: Option<&str>, edits: &[TextEdit]) -> u32 {
    let Some(src) = original_src else {
        return orig_start_line;
    };
    let Some(target_offset) = line_start_byte_offset(src, orig_start_line) else {
        return orig_start_line;
    };
    let mut delta: isize = 0;
    for edit in edits {
        if edit.end_byte <= target_offset
            && let Some(replaced_slice) = src.get(edit.start_byte..edit.end_byte)
        {
            let old_newlines = replaced_slice.matches('\n').count() as isize;
            let new_newlines = edit.replacement.matches('\n').count() as isize;
            delta += new_newlines - old_newlines;
        }
    }
    let adjusted = (orig_start_line as isize + delta).max(1);
    u32::try_from(adjusted).unwrap_or(u32::MAX)
}

fn line_start_byte_offset(src: &str, one_based_line: u32) -> Option<usize> {
    if one_based_line <= 1 {
        return Some(0);
    }
    let mut cur_line = 1u32;
    for (idx, b) in src.bytes().enumerate() {
        if b == b'\n' {
            cur_line += 1;
            if cur_line == one_based_line {
                return Some(idx + 1);
            }
        }
    }
    None
}

/// Runs external syntax verification (`gofmt -e`, `sshd -t`, `nginx -t` without `load_module`)
/// inside an isolated temporary staging copy of `repo_root` without mutating disk.
pub fn verify_repo_tools_staged(
    repo_root: &Path,
    rel_paths: &[String],
) -> Result<Vec<ToolCheckResult>, RemediateError> {
    let mut patches: Vec<FilePatch> = Vec::new();
    for rel in rel_paths {
        patches.push(FilePatch {
            path: rel.clone(),
            finding_ids: Vec::new(),
            edits: Vec::new(),
            unified_diff: String::new(),
        });
    }
    if patches.is_empty() {
        return Ok(Vec::new());
    }
    run_staged_tool_checks(repo_root, &BTreeMap::new(), &patches)
}

fn run_staged_tool_checks(
    repo_root: &Path,
    patched_contents: &BTreeMap<String, String>,
    patches: &[FilePatch],
) -> Result<Vec<ToolCheckResult>, RemediateError> {
    let stage = TempDir::new().map_err(|source| RemediateError::Io {
        path: repo_root.to_path_buf(),
        source,
    })?;
    let canon_root = fs::canonicalize(repo_root).map_err(|source| RemediateError::Io {
        path: repo_root.to_path_buf(),
        source,
    })?;
    stage_relevant_configs(&canon_root, &canon_root, stage.path())?;

    for (rel_path, content) in patched_contents {
        let dest = stage.path().join(rel_path);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|source| RemediateError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        fs::write(&dest, content.as_bytes())
            .map_err(|source| RemediateError::Io { path: dest, source })?;
    }

    let canon_stage = fs::canonicalize(stage.path()).map_err(|source| RemediateError::Io {
        path: stage.path().to_path_buf(),
        source,
    })?;
    let stage_has_load_module = nginx_tree_has_load_module(&canon_stage);

    let mut results = Vec::new();
    for fp in patches {
        let target_abs = canon_stage.join(&fp.path);
        if fp.path.ends_with(".go") {
            results.push(run_tool_cmd(
                "gofmt",
                &fp.path,
                "gofmt",
                &["-e"],
                &target_abs,
            ));
        } else if fp.path.ends_with("sshd_config") || fp.path.contains("sshd_config.d/") {
            results.push(run_tool_cmd(
                "sshd",
                &fp.path,
                "sshd",
                &["-t", "-f"],
                &target_abs,
            ));
        } else if is_nginx_file(&fp.path) {
            if stage_has_load_module {
                results.push(ToolCheckResult {
                    tool: "nginx".to_string(),
                    file: fp.path.clone(),
                    status: ToolCheckStatus::Failed,
                    detail: "refused `nginx -t` because config contains `load_module` dynamic module directive"
                        .to_string(),
                });
            } else {
                let entrypoint = resolve_nginx_entrypoint(&canon_stage, &fp.path);
                let stage_prefix = canon_stage.to_string_lossy().into_owned();
                results.push(run_tool_cmd(
                    "nginx",
                    &fp.path,
                    "nginx",
                    &["-t", "-p", &stage_prefix, "-c"],
                    &entrypoint,
                ));
            }
        }
    }
    Ok(results)
}

fn stage_relevant_configs(
    canon_root: &Path,
    dir: &Path,
    stage_root: &Path,
) -> Result<(), RemediateError> {
    let entries = fs::read_dir(dir).map_err(|source| RemediateError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| RemediateError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|source| RemediateError::Io {
            path: path.clone(),
            source,
        })?;
        if meta.file_type().is_symlink() {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if meta.is_dir() {
            if matches!(name_str.as_ref(), ".git" | "target" | "node_modules") {
                continue;
            }
            stage_relevant_configs(canon_root, &path, stage_root)?;
        } else if meta.is_file() && meta.len() <= 2_097_152 {
            let rel = path.strip_prefix(canon_root).unwrap_or(&path);
            let rel_str = rel.to_string_lossy();
            let relevant = is_nginx_file(&rel_str)
                || rel_str.ends_with(".go")
                || rel_str.ends_with("sshd_config")
                || rel_str.contains("sshd_config.d/")
                || rel_str.ends_with("mime.types");
            if relevant {
                let dest = stage_root.join(rel);
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent).map_err(|source| RemediateError::Io {
                        path: parent.to_path_buf(),
                        source,
                    })?;
                }
                fs::copy(&path, &dest)
                    .map_err(|source| RemediateError::Io { path: dest, source })?;
            }
        }
    }
    Ok(())
}

fn nginx_tree_has_load_module(root: &Path) -> bool {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file()
                && is_nginx_file(&path.to_string_lossy())
                && let Ok(text) = fs::read_to_string(&path)
                && nginx_contains_load_module(&text)
            {
                return true;
            }
        }
    }
    false
}

fn nginx_contains_load_module(text: &str) -> bool {
    for raw_line in text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("load_module")
            && lower
                .strip_prefix("load_module")
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace))
        {
            return true;
        }
    }
    false
}

fn resolve_nginx_entrypoint(canon_stage: &Path, rel_path: &str) -> PathBuf {
    let root_conf = canon_stage.join("nginx.conf");
    if rel_path != "nginx.conf" && root_conf.is_file() {
        return root_conf;
    }
    let deploy_conf = canon_stage.join("deploy/nginx.conf");
    if rel_path != "deploy/nginx.conf" && deploy_conf.is_file() {
        return deploy_conf;
    }
    canon_stage.join(rel_path)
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

    #[test]
    fn refuses_apply_when_runtime_downgraded_after_initial_scan() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("Dockerfile"), "FROM alpine:3.22\n").unwrap();
        let orig_nginx = "http {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve prime256v1;\n}\n";
        fs::write(dir.path().join("nginx.conf"), orig_nginx).unwrap();

        let cfg = LookapqcConfig::default();
        let stale_report = scan_repo(dir.path(), &cfg, None).unwrap();
        assert!(
            stale_report
                .findings
                .iter()
                .any(|f| f.rule == "LPQC003" && f.safe_to_codemod)
        );

        // Downgrade Dockerfile on disk AFTER initial scan.
        fs::write(dir.path().join("Dockerfile"), "FROM debian:bookworm-slim\n").unwrap();

        let err = run_codemod(
            dir.path(),
            &stale_report,
            &cfg,
            &CodemodOptions {
                apply: true,
                only: vec![],
                verify_tools: false,
            },
        )
        .unwrap_err();
        assert!(matches!(err, RemediateError::VerificationFailed { .. }));
        assert_eq!(
            fs::read_to_string(dir.path().join("nginx.conf")).unwrap(),
            orig_nginx
        );
    }

    #[test]
    fn refuses_verify_tools_when_nginx_contains_load_module_without_touching_disk() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("Dockerfile"), "FROM alpine:3.22\n").unwrap();
        let orig_nginx = "load_module modules/evil.so;\nhttp {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve prime256v1;\n}\n";
        fs::write(dir.path().join("nginx.conf"), orig_nginx).unwrap();

        let cfg = LookapqcConfig::default();
        let report = scan_repo(dir.path(), &cfg, None).unwrap();

        let err = run_codemod(
            dir.path(),
            &report,
            &cfg,
            &CodemodOptions {
                apply: true,
                only: vec![],
                verify_tools: true,
            },
        )
        .unwrap_err();
        assert!(matches!(err, RemediateError::VerificationFailed { .. }));
        assert_eq!(
            fs::read_to_string(dir.path().join("nginx.conf")).unwrap(),
            orig_nginx
        );
    }

    #[test]
    fn shifted_start_line_accounts_for_multiline_insertions() {
        let src = "line1\nline2\nline3\nline4\n";
        let edit = TextEdit {
            start_byte: 0,
            end_byte: 5,
            replacement: "line1a\nline1b".to_string(),
            finding_id: "f-1".to_string(),
            description: "insert 1 newline before line 3".to_string(),
        };
        assert_eq!(shifted_start_line(3, Some(src), &[edit]), 4);
    }

    const JAVA_TLS_PATH: &str = "src/main/java/com/acme/TlsConfig.java";
    const JAVA_TLS_SRC: &str = r#"package com.acme;

import javax.net.ssl.SSLParameters;

public class TlsConfig {
    void configure(SSLParameters params) {
        params.setNamedGroups(new String[] {"secp256r1"});
    }
}
"#;

    /// `JAVA_TLS_SRC` plus an RSA key pair generator, which raises a non-targeted `LPQC008`.
    const JAVA_TLS_RSA_SRC: &str = r#"package com.acme;

import javax.net.ssl.SSLParameters;

public class TlsConfig {
    void configure(SSLParameters params) throws Exception {
        params.setNamedGroups(new String[] {"secp256r1"});
        java.security.KeyPairGenerator.getInstance("RSA");
    }
}
"#;

    /// Scans a JDK 27 repo holding `JAVA_TLS_SRC` and returns its single `LPQC003` finding.
    fn java_tls_repo() -> (tempfile::TempDir, Report, Finding) {
        java_tls_repo_with(JAVA_TLS_SRC)
    }

    /// Scans a JDK 27 repo holding `src` at `JAVA_TLS_PATH` and returns its `LPQC003` finding.
    fn java_tls_repo_with(src: &str) -> (tempfile::TempDir, Report, Finding) {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("Dockerfile"),
            "FROM eclipse-temurin:27-jre\n",
        )
        .unwrap();
        let java_path = dir.path().join(JAVA_TLS_PATH);
        fs::create_dir_all(java_path.parent().unwrap()).unwrap();
        fs::write(&java_path, src).unwrap();
        let report = scan_repo(dir.path(), &LookapqcConfig::default(), None).unwrap();
        let finding = report
            .findings
            .iter()
            .find(|f| f.rule == "LPQC003" && f.primary.path == JAVA_TLS_PATH)
            .cloned()
            .unwrap();
        (dir, report, finding)
    }

    /// Runs the post-planning gates on one injected edit, exactly as `run_codemod` would.
    fn verify_injected_edit(
        dir: &Path,
        report: &Report,
        finding: &Finding,
        needle: &str,
        replacement: &str,
    ) -> Result<VerifiedPatches, RemediateError> {
        verify_injected_edits(dir, report, finding, JAVA_TLS_SRC, &[(needle, replacement)])
    }

    /// Like `verify_injected_edit`, for several insertions into `src`, each placed just before
    /// its needle.
    fn verify_injected_edits(
        dir: &Path,
        report: &Report,
        finding: &Finding,
        src: &str,
        insertions: &[(&str, &str)],
    ) -> Result<VerifiedPatches, RemediateError> {
        let edits: Vec<TextEdit> = insertions
            .iter()
            .map(|(needle, replacement)| {
                let at = src.find(needle).unwrap();
                TextEdit {
                    start_byte: at,
                    end_byte: at,
                    replacement: (*replacement).to_string(),
                    finding_id: finding.id.clone(),
                    description: "injected test edit".to_string(),
                }
            })
            .collect();
        let cached = BTreeMap::from([(JAVA_TLS_PATH.to_string(), src.to_string())]);
        let edits = BTreeMap::from([(JAVA_TLS_PATH.to_string(), edits)]);
        build_verified_patches(
            dir,
            report,
            &LookapqcConfig::default(),
            &cached,
            &edits,
            &[finding],
        )
    }

    #[test]
    fn reparse_gate_rejects_a_broken_jvm_edit_before_any_write() {
        let (dir, report, finding) = java_tls_repo();
        // Missing comma between array elements: a syntax error only the re-parse gate names.
        let err = verify_injected_edit(
            dir.path(),
            &report,
            &finding,
            "\"secp256r1\"",
            "\"X25519MLKEM768\" ",
        )
        .err()
        .unwrap();
        match err {
            RemediateError::VerificationFailed { path, reason } => {
                assert_eq!(path, JAVA_TLS_PATH);
                assert!(reason.contains("re-parse"), "{reason}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        assert_eq!(
            fs::read_to_string(dir.path().join(JAVA_TLS_PATH)).unwrap(),
            JAVA_TLS_SRC
        );
    }

    #[test]
    fn layer1_verification_aborts_a_java_patch_that_leaves_the_finding_unresolved() {
        let (dir, report, finding) = java_tls_repo();
        // Parses cleanly but leaves the classical-only pin in place.
        let err = verify_injected_edit(
            dir.path(),
            &report,
            &finding,
            "\"secp256r1\"",
            "/* reviewed */ ",
        )
        .err()
        .unwrap();
        match err {
            RemediateError::VerificationFailed { path, reason } => {
                assert_eq!(path, JAVA_TLS_PATH);
                assert!(reason.contains("LPQC003"), "{reason}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        assert_eq!(
            fs::read_to_string(dir.path().join(JAVA_TLS_PATH)).unwrap(),
            JAVA_TLS_SRC
        );
    }

    /// The edit `jvm_tls` plans for `JAVA_TLS_SRC` and `JAVA_TLS_RSA_SRC`.
    const FIX_JAVA_PIN: (&str, &str) = ("\"secp256r1\"", "\"X25519MLKEM768\", ");

    /// Asserts a Layer-1 refusal that names `rule` and leaves `src` on disk.
    fn assert_new_finding_refused(
        dir: &Path,
        src: &str,
        res: Result<VerifiedPatches, RemediateError>,
        rule: &str,
    ) {
        match res.err().unwrap() {
            RemediateError::VerificationFailed { path, reason } => {
                assert_eq!(path, JAVA_TLS_PATH);
                assert!(reason.contains(rule), "{reason}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        assert_eq!(fs::read_to_string(dir.join(JAVA_TLS_PATH)).unwrap(), src);
    }

    #[test]
    fn layer1_verification_rejects_a_patch_that_adds_a_finding_of_another_rule() {
        let (dir, report, finding) = java_tls_repo();

        // Control: the fix alone passes, although the `LPQC009` advisory on the rewritten line
        // now reads differently.
        let fixed =
            verify_injected_edits(dir.path(), &report, &finding, JAVA_TLS_SRC, &[FIX_JAVA_PIN]);
        assert_eq!(fixed.unwrap().patches.len(), 1);

        // The same fix plus a DES/ECB cipher in the patched file raises a new `LPQC002`.
        let des_line = "        javax.crypto.Cipher.getInstance(\"DES/ECB/PKCS5Padding\");\n";
        let res = verify_injected_edits(
            dir.path(),
            &report,
            &finding,
            JAVA_TLS_SRC,
            &[FIX_JAVA_PIN, ("    }\n}", des_line)],
        );
        assert_new_finding_refused(dir.path(), JAVA_TLS_SRC, res, "LPQC002");
    }

    #[test]
    fn layer1_verification_counts_repeated_findings_instead_of_deduplicating_them() {
        let (dir, report, finding) = java_tls_repo_with(JAVA_TLS_RSA_SRC);

        // Control: the fix alone leaves the existing `LPQC008` as it was and passes.
        let fixed = verify_injected_edits(
            dir.path(),
            &report,
            &finding,
            JAVA_TLS_RSA_SRC,
            &[FIX_JAVA_PIN],
        );
        assert_eq!(fixed.unwrap().patches.len(), 1);

        // A second, identical RSA line has the same identity as the existing `LPQC008`, so only
        // a count, not a set, notices it.
        let rsa_line = "        java.security.KeyPairGenerator.getInstance(\"RSA\");\n";
        let res = verify_injected_edits(
            dir.path(),
            &report,
            &finding,
            JAVA_TLS_RSA_SRC,
            &[FIX_JAVA_PIN, (rsa_line, rsa_line)],
        );
        assert_new_finding_refused(dir.path(), JAVA_TLS_RSA_SRC, res, "LPQC008");
    }

    #[test]
    fn layer1_verification_pairs_rewritten_findings_only_within_the_same_edit() {
        let (dir, report, finding) = java_tls_repo_with(JAVA_TLS_RSA_SRC);

        // One edit comments out the existing RSA call, another adds a different one: same rule
        // and algorithm, but no edit rewrote the old finding into the new one.
        let rsa_line = "        java.security.KeyPairGenerator.getInstance(\"RSA\");\n";
        let other_rsa =
            "        java.security.KeyPairGenerator.getInstance(\"RSA\").generateKeyPair();\n";
        let res = verify_injected_edits(
            dir.path(),
            &report,
            &finding,
            JAVA_TLS_RSA_SRC,
            &[FIX_JAVA_PIN, (rsa_line, "// "), ("    }\n}", other_rsa)],
        );
        assert_new_finding_refused(dir.path(), JAVA_TLS_RSA_SRC, res, "LPQC008");
    }

    /// Two identical RSA lines, so their `LPQC008` findings share an identity.
    const JAVA_TWIN_RSA_SRC: &str = r#"package com.acme;

import javax.net.ssl.SSLParameters;

public class TlsConfig {
    void configure(SSLParameters params) throws Exception {
        params.setNamedGroups(new String[] {"secp256r1"});
        java.security.KeyPairGenerator.getInstance("RSA");
        java.security.KeyPairGenerator.getInstance("RSA");
    }
}
"#;

    #[test]
    fn layer1_verification_leaves_a_rewritten_twin_for_its_own_edit() {
        let (dir, report, finding) = java_tls_repo_with(JAVA_TWIN_RSA_SRC);

        // Rewriting only the second RSA line keeps its `LPQC008` (same rule and algorithm); the
        // intact first line must take the untouched occurrence, leaving the rewritten one for
        // its own edit.
        let fixed = verify_injected_edits(
            dir.path(),
            &report,
            &finding,
            JAVA_TWIN_RSA_SRC,
            &[
                FIX_JAVA_PIN,
                (
                    "java.security.KeyPairGenerator.getInstance(\"RSA\");\n    }",
                    "/* reviewed */ ",
                ),
            ],
        );
        assert_eq!(fixed.unwrap().patches.len(), 1);
    }

    /// The size status of the finding `first_unexpected_finding` reports, if any. Both sides
    /// share `edited`, as an in-line edit leaves line numbers in place.
    fn unexpected_status(
        before: (&LineIndex<'_>, &[&Finding]),
        after: (&LineIndex<'_>, &[&Finding]),
        edited: &[(u32, u32)],
    ) -> Option<Option<SizeBudgetStatus>> {
        let before = FindingSide {
            lines: before.0,
            findings: before.1,
            edited_lines: edited,
        };
        let after = FindingSide {
            lines: after.0,
            findings: after.1,
            edited_lines: edited,
        };
        first_unexpected_finding(&before, &after).map(|f| f.size_budget.as_ref().map(|b| b.status))
    }

    #[test]
    fn layer1_comparison_tolerates_new_advisories_but_refuses_new_overflows() {
        // The real `LPQC009` advisory on the Java pin line, and the same finding as an overflow.
        let (_dir, report, _) = java_tls_repo();
        let advisory = report
            .findings
            .iter()
            .find(|f| f.rule == "LPQC009" && f.primary.path == JAVA_TLS_PATH)
            .unwrap();
        assert!(advisory.is_advisory());
        let mut overflow = advisory.clone();
        overflow.size_budget.as_mut().unwrap().status = SizeBudgetStatus::SizeOverflow;
        let overflow = &overflow;
        let pin_line = (advisory.primary.start_line, advisory.primary.start_line);

        let original = LineIndex::new(JAVA_TLS_SRC);
        let (needle, insert) = FIX_JAVA_PIN;
        let fixed_src = JAVA_TLS_SRC.replacen(needle, &format!("{insert}{needle}"), 1);
        let fixed = LineIndex::new(&fixed_src);
        let overflowed = Some(Some(SizeBudgetStatus::SizeOverflow));

        // A new advisory is tolerated; a new overflow is not.
        assert_eq!(
            unexpected_status((&original, &[]), (&original, &[advisory]), &[]),
            None
        );
        assert_eq!(
            unexpected_status((&original, &[]), (&original, &[overflow]), &[]),
            overflowed
        );
        // An advisory that turns into an overflow is a new overflow, whether its line is
        // untouched (same identity) or rewritten by the edit (paired by rule and algorithm).
        assert_eq!(
            unexpected_status((&original, &[advisory]), (&original, &[overflow]), &[]),
            overflowed
        );
        assert_eq!(
            unexpected_status((&original, &[advisory]), (&fixed, &[overflow]), &[pin_line]),
            overflowed
        );
        // Control: the rewritten advisory that stays an advisory still pairs.
        assert_eq!(
            unexpected_status((&original, &[advisory]), (&fixed, &[advisory]), &[pin_line]),
            None
        );
    }

    #[test]
    fn line_index_ranges_stop_at_the_last_rewritten_byte() {
        let lines = LineIndex::new("a\nb\nc\n");
        // Replacing "a\n" rewrites line 1 only; inserting at the start of line 2 touches line 2.
        assert_eq!(lines.line_range(0, 2), (1, 1));
        assert_eq!(lines.line_range(2, 2), (2, 2));
        assert_eq!(lines.line_range(2, 5), (2, 3));
        assert_eq!(lines.text(2, 3), "b c");
        assert_eq!(lines.text(0, 0), "a");
        assert_eq!(lines.text(9, 9), "");
    }

    #[test]
    fn reparse_gate_checks_jvm_and_csharp_sources_only() {
        let broken = BTreeMap::from([
            (
                "src/Tls.cs".to_string(),
                "class A { void F(SslClientAuthenticationOptions o) { o.EnabledSslProtocols = SslProtocols.Tls12 |; } }\n".to_string(),
            ),
        ]);
        assert!(matches!(
            verify_reparse(&broken),
            Err(RemediateError::VerificationFailed { .. })
        ));

        let kotlin = BTreeMap::from([(
            "src/Tls.kt".to_string(),
            "fun f(p: SSLParameters) { p.namedGroups = arrayOf(\"X25519MLKEM768\", ) ) }\n"
                .to_string(),
        )]);
        assert!(verify_reparse(&kotlin).is_err());

        let clean = BTreeMap::from([
            (
                "src/Tls.cs".to_string(),
                "class A { void F(SslClientAuthenticationOptions o) { o.EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13; } }\n".to_string(),
            ),
            ("Dockerfile".to_string(), "FROM ((( not parsed here\n".to_string()),
            ("build.gradle.kts".to_string(), "plugins { (((\n".to_string()),
        ]);
        assert!(verify_reparse(&clean).is_ok());
    }
}
