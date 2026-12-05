use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path};

use lookapqc_codemod::codemod::patch::read_repo_file_utf8;
use lookapqc_codemod::codemod::{ToolCheckStatus, verify_repo_tools_staged};
use lookapqc_core::walker::{
    FileKind, MAX_CERT_FILE_BYTES, classify_path, list_repo_files, read_bounded,
};
use lookapqc_core::{
    AssetRecord, DiagnosticKind, LookapqcConfig, ReadinessStatus, Report, SizeBudgetStatus,
    scan_repo,
};
use serde::{Deserialize, Serialize};
use tempfile::TempDir;

use crate::baseline::{self, GitBaselineSnapshot};
use crate::error::VerifyError;
use crate::tls_probe::{self, ProbePolicy, TlsProbeOutcome, TlsProbeResult};

const FORBIDDEN_DRAFT_TOKENS: &[&str] = &[
    "Kyber512",
    "Kyber768",
    "Kyber1024",
    "Dilithium2",
    "Dilithium3",
    "Dilithium5",
    "X25519Kyber768Draft00",
];

#[derive(Debug, Default, Clone)]
pub struct VerifyOptions {
    pub baseline_ref: Option<String>,
    pub baseline_report: Option<Report>,
    pub changed_files: Vec<String>,
    pub verify_tools: bool,
    pub probe_targets: Vec<String>,
    pub probe_policy: ProbePolicy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateStatus {
    Pass,
    Fail,
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SandboxViolation {
    pub rule: String,
    pub path: String,
    pub line: u32,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationGateResult {
    pub gate: String,
    pub status: GateStatus,
    pub violations: Vec<SandboxViolation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BaselineSource {
    None,
    GitRef {
        reference: String,
        commit_oid: String,
    },
    InlineReport,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifySummary {
    pub total_gates: usize,
    pub passed_gates: usize,
    pub failed_gates: usize,
    pub skipped_gates: usize,
    pub total_violations: usize,
    pub size_advisories: usize,
    pub probes_executed: usize,
    pub probes_failed: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifySandboxReport {
    pub schema_version: String,
    pub passed: bool,
    pub baseline_source: BaselineSource,
    pub gates: Vec<VerificationGateResult>,
    pub tls_probes: Vec<TlsProbeResult>,
    pub summary: VerifySummary,
}

pub fn verify_sandbox(
    repo_root: &Path,
    config: &LookapqcConfig,
    opts: &VerifyOptions,
) -> Result<VerifySandboxReport, VerifyError> {
    let changed_set = normalize_changed_files(&opts.changed_files)?;
    let current = scan_repo(repo_root, config, None)?;

    let (baseline_source, baseline_opt, baseline_tree): (
        BaselineSource,
        Option<Report>,
        Option<TempDir>,
    ) = if let Some(ref raw_ref) = opts.baseline_ref {
        let GitBaselineSnapshot {
            commit_oid,
            report,
            tree,
        } = baseline::scan_git_baseline(repo_root, raw_ref, config)?;
        (
            BaselineSource::GitRef {
                reference: raw_ref.trim().to_string(),
                commit_oid,
            },
            Some(report),
            Some(tree),
        )
    } else if let Some(ref rep) = opts.baseline_report {
        (BaselineSource::InlineReport, Some(rep.clone()), None)
    } else {
        (BaselineSource::None, None, None)
    };

    let mut gates = vec![
        eval_no_obsolete_drafts(repo_root, &current, baseline_opt.as_ref(), &changed_set)?,
        eval_no_algorithm_downgrade(&current, baseline_opt.as_ref(), &changed_set),
        eval_byte_budget_safety(&current, baseline_opt.as_ref(), &changed_set),
        eval_no_new_parse_or_runtime_breaks(&current, baseline_opt.as_ref(), &changed_set),
        eval_secret_hygiene(
            repo_root,
            config,
            &current,
            baseline_opt.as_ref(),
            baseline_tree.as_ref().map(TempDir::path),
            &changed_set,
        )?,
    ];

    if opts.verify_tools {
        gates.push(eval_staged_tool_checks(repo_root, &current, &changed_set)?);
    }

    let (probe_gate, tls_probes) = if opts.probe_targets.is_empty() {
        (
            VerificationGateResult {
                gate: "live_tls_probe".to_string(),
                status: GateStatus::Skipped,
                violations: Vec::new(),
            },
            Vec::new(),
        )
    } else {
        let probes = tls_probe::run_probes(&opts.probe_targets, &opts.probe_policy)?;
        let mut violations = Vec::new();
        for p in &probes {
            if p.outcome != TlsProbeOutcome::HybridPqcNegotiated {
                violations.push(SandboxViolation {
                    rule: "LIVE_TLS_PROBE".to_string(),
                    path: p.target.clone(),
                    line: 1,
                    message: format!("{:?}: {}", p.outcome, p.detail),
                });
            }
        }
        violations.sort();
        violations.dedup();
        let status = if violations.is_empty() {
            GateStatus::Pass
        } else {
            GateStatus::Fail
        };
        (
            VerificationGateResult {
                gate: "live_tls_probe".to_string(),
                status,
                violations,
            },
            probes,
        )
    };
    gates.push(probe_gate);

    let passed_gates = gates
        .iter()
        .filter(|g| g.status == GateStatus::Pass)
        .count();
    let failed_gates = gates
        .iter()
        .filter(|g| g.status == GateStatus::Fail)
        .count();
    let skipped_gates = gates
        .iter()
        .filter(|g| g.status == GateStatus::Skipped)
        .count();
    let total_violations: usize = gates.iter().map(|g| g.violations.len()).sum();
    let probes_failed = tls_probes
        .iter()
        .filter(|p| p.outcome != TlsProbeOutcome::HybridPqcNegotiated)
        .count();

    let summary = VerifySummary {
        total_gates: gates.len(),
        passed_gates,
        failed_gates,
        skipped_gates,
        total_violations,
        size_advisories: current.summary.size_advisories,
        probes_executed: tls_probes.len(),
        probes_failed,
    };

    Ok(VerifySandboxReport {
        schema_version: "1.0".to_string(),
        passed: failed_gates == 0 && probes_failed == 0,
        baseline_source,
        gates,
        tls_probes,
        summary,
    })
}

fn normalize_changed_files(changed: &[String]) -> Result<BTreeSet<String>, VerifyError> {
    let mut set = BTreeSet::new();
    for raw in changed {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let posix = trimmed.replace('\\', "/");
        let p = Path::new(&posix);
        if p.is_absolute()
            || p.components().any(|c| {
                matches!(
                    c,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            })
        {
            return Err(VerifyError::InvalidChangedPath {
                path: raw.clone(),
                reason: "changed file must be a safe repo-relative path".to_string(),
            });
        }
        let clean = posix.trim_start_matches("./").to_string();
        if !clean.is_empty() {
            set.insert(clean);
        }
    }
    Ok(set)
}

fn is_scoped_path(path: &str, changed: &BTreeSet<String>) -> bool {
    changed.is_empty() || changed.contains(path)
}

fn is_test_or_fixture_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.starts_with("fixtures/") || lower.contains("/fixtures/")
}

fn eval_no_obsolete_drafts(
    repo_root: &Path,
    current: &Report,
    baseline: Option<&Report>,
    changed: &BTreeSet<String>,
) -> Result<VerificationGateResult, VerifyError> {
    let base_counts = finding_rule_counts(baseline, "LPQC001");
    let mut current_counts: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    let mut violations = Vec::new();

    for f in current.findings.iter().filter(|f| f.rule == "LPQC001") {
        *current_counts
            .entry((f.primary.path.as_str(), f.current_alg.as_str()))
            .or_insert(0) += 1;
        let idx = current_counts[&(f.primary.path.as_str(), f.current_alg.as_str())];
        let base_c = base_counts
            .get(&(f.primary.path.as_str(), f.current_alg.as_str()))
            .copied()
            .unwrap_or(0);

        let should_flag = if baseline.is_some() {
            idx > base_c && is_scoped_path(&f.primary.path, changed)
        } else {
            is_scoped_path(&f.primary.path, changed)
        };
        if should_flag {
            violations.push(SandboxViolation {
                rule: "LPQC001".to_string(),
                path: f.primary.path.clone(),
                line: f.primary.start_line,
                message: format!(
                    "obsolete draft identifier `{}` blocked by verify_sandbox",
                    f.current_alg
                ),
            });
        }
    }

    // Defensive lexical scan on explicitly listed changed_files for unsupported file types.
    for rel in changed {
        if is_test_or_fixture_path(rel) {
            continue;
        }
        let Ok(text) = read_repo_file_utf8(repo_root, rel) else {
            continue;
        };
        for (idx, line) in text.lines().enumerate() {
            let trim = line.trim_start();
            if trim.starts_with('#') || trim.starts_with("//") {
                continue;
            }
            for token in FORBIDDEN_DRAFT_TOKENS {
                if contains_token_case_insensitive(line, token) {
                    violations.push(SandboxViolation {
                        rule: "LPQC001".to_string(),
                        path: rel.clone(),
                        line: (idx + 1) as u32,
                        message: format!(
                            "forbidden pre-standard draft identifier `{token}` detected in `{rel}`"
                        ),
                    });
                }
            }
        }
    }

    finalize_gate("no_obsolete_drafts", violations)
}

fn eval_no_algorithm_downgrade(
    current: &Report,
    baseline: Option<&Report>,
    changed: &BTreeSet<String>,
) -> VerificationGateResult {
    let mut violations = Vec::new();
    let base_counts = finding_rule_counts(baseline, "LPQC002");
    let mut cur_counts: BTreeMap<(&str, &str), usize> = BTreeMap::new();

    for f in current.findings.iter().filter(|f| f.rule == "LPQC002") {
        *cur_counts
            .entry((f.primary.path.as_str(), f.current_alg.as_str()))
            .or_insert(0) += 1;
        let idx = cur_counts[&(f.primary.path.as_str(), f.current_alg.as_str())];
        let base_c = base_counts
            .get(&(f.primary.path.as_str(), f.current_alg.as_str()))
            .copied()
            .unwrap_or(0);

        let is_new = if baseline.is_some() {
            idx > base_c && is_scoped_path(&f.primary.path, changed)
        } else {
            is_scoped_path(&f.primary.path, changed)
        };
        if is_new {
            violations.push(SandboxViolation {
                rule: "LPQC002".to_string(),
                path: f.primary.path.clone(),
                line: f.primary.start_line,
                message: format!(
                    "obsolete/weak cryptography downgrade `{}` detected",
                    f.current_alg
                ),
            });
        }
    }

    if let Some(base) = baseline {
        let cur_compliant_assets: BTreeSet<(&str, &str)> = current
            .assets
            .iter()
            .filter(|a| {
                matches!(
                    a.readiness,
                    ReadinessStatus::QuantumSafe | ReadinessStatus::ReadyByDefault
                )
            })
            .map(|a| (a.bom_ref.as_str(), a.span.path.as_str()))
            .collect();

        for base_asset in base.assets.iter().filter(|a| {
            matches!(
                a.readiness,
                ReadinessStatus::QuantumSafe | ReadinessStatus::ReadyByDefault
            )
        }) {
            if !is_scoped_path(&base_asset.span.path, changed) {
                continue;
            }
            if !cur_compliant_assets
                .contains(&(base_asset.bom_ref.as_str(), base_asset.span.path.as_str()))
            {
                let regressed_finding = current.findings.iter().find(|f| {
                    f.primary.path == base_asset.span.path
                        && matches!(
                            f.readiness,
                            ReadinessStatus::BlockedByPin
                                | ReadinessStatus::BlockedByRuntime
                                | ReadinessStatus::ExternalBlocker
                                | ReadinessStatus::ObsoleteDraft
                                | ReadinessStatus::UnknownRuntime
                        )
                });
                if let Some(rf) = regressed_finding {
                    violations.push(SandboxViolation {
                        rule: rf.rule.clone(),
                        path: rf.primary.path.clone(),
                        line: rf.primary.start_line,
                        message: format!(
                            "asset `{}` regressed from `{}` to `{}` (`{}`)",
                            base_asset.name,
                            base_asset.readiness.as_str(),
                            rf.readiness.as_str(),
                            rf.current_alg
                        ),
                    });
                }
            }
        }
    }

    finalize_gate("no_algorithm_downgrade", violations).unwrap_or_else(|_| unreachable!())
}

fn eval_byte_budget_safety(
    current: &Report,
    baseline: Option<&Report>,
    changed: &BTreeSet<String>,
) -> VerificationGateResult {
    let mut base_overflow_projected: BTreeMap<(&str, &str, &str), usize> = BTreeMap::new();
    if let Some(base) = baseline {
        for f in &base.findings {
            if let Some(ref b) = f.size_budget
                && b.status == SizeBudgetStatus::SizeOverflow
            {
                let key = (
                    f.rule.as_str(),
                    f.primary.path.as_str(),
                    f.current_alg.as_str(),
                );
                let entry = base_overflow_projected.entry(key).or_insert(0);
                *entry = (*entry).max(b.projected_bytes);
            }
        }
    }

    let mut violations = Vec::new();
    for f in &current.findings {
        let Some(ref b) = f.size_budget else {
            continue;
        };
        // Only hard `SizeOverflow` triggers gate failure; `SizeAdvisory` is strictly non-blocking.
        if b.status != SizeBudgetStatus::SizeOverflow {
            continue;
        }
        if !is_scoped_path(&f.primary.path, changed) {
            continue;
        }
        let key = (
            f.rule.as_str(),
            f.primary.path.as_str(),
            f.current_alg.as_str(),
        );
        let flagged = if baseline.is_some() {
            match base_overflow_projected.get(&key) {
                None => true,
                Some(&prev_proj) => b.projected_bytes > prev_proj,
            }
        } else {
            true
        };
        if flagged {
            violations.push(SandboxViolation {
                rule: f.rule.clone(),
                path: f.primary.path.clone(),
                line: f.primary.start_line,
                message: format!(
                    "hard byte-budget overflow (`{}`): projected {} B > limit {} B",
                    b.kind.as_str(),
                    b.projected_bytes,
                    b.limit_bytes
                ),
            });
        }
    }

    finalize_gate("byte_budget_safety", violations).unwrap_or_else(|_| unreachable!())
}

fn eval_no_new_parse_or_runtime_breaks(
    current: &Report,
    baseline: Option<&Report>,
    changed: &BTreeSet<String>,
) -> VerificationGateResult {
    let mut base_parse_errs: BTreeSet<(&str, &str)> = BTreeSet::new();
    let mut base_runtime_blocks: BTreeSet<(&str, &str)> = BTreeSet::new();
    if let Some(base) = baseline {
        for d in &base.diagnostics {
            if d.kind == DiagnosticKind::ParseError {
                base_parse_errs.insert((d.path.as_str(), d.message.as_str()));
            }
        }
        for f in &base.findings {
            if f.readiness == ReadinessStatus::BlockedByRuntime {
                base_runtime_blocks.insert((f.primary.path.as_str(), f.current_alg.as_str()));
            }
        }
    }

    let mut violations = Vec::new();
    for d in &current.diagnostics {
        if d.kind != DiagnosticKind::ParseError || !is_scoped_path(&d.path, changed) {
            continue;
        }
        if baseline.is_none() || !base_parse_errs.contains(&(d.path.as_str(), d.message.as_str())) {
            violations.push(SandboxViolation {
                rule: "PARSE_ERROR".to_string(),
                path: d.path.clone(),
                line: 1,
                message: format!(
                    "parse failure in `{}` ({}): {}",
                    d.path, d.extractor, d.message
                ),
            });
        }
    }

    for f in &current.findings {
        if f.readiness != ReadinessStatus::BlockedByRuntime
            || !is_scoped_path(&f.primary.path, changed)
        {
            continue;
        }
        let is_new = baseline.is_none()
            || !base_runtime_blocks.contains(&(f.primary.path.as_str(), f.current_alg.as_str()));
        if is_new && f.current_alg.to_ascii_uppercase().contains("MLKEM") {
            violations.push(SandboxViolation {
                rule: f.rule.clone(),
                path: f.primary.path.clone(),
                line: f.primary.start_line,
                message: format!(
                    "ML-KEM configured on incompatible legacy runtime (`{}`)",
                    f.current_alg
                ),
            });
        }
    }

    // Also reject enabling ML-KEM in QuantumSafe assets on a file if the repo has a legacy runtime
    // warning on the same proxy/runtime class.
    let has_legacy_runtime_block = current
        .findings
        .iter()
        .any(|f| f.readiness == ReadinessStatus::BlockedByRuntime);
    if has_legacy_runtime_block {
        for a in &current.assets {
            if a.readiness == ReadinessStatus::QuantumSafe
                && a.parameter_set
                    .as_deref()
                    .is_some_and(|p| p.to_ascii_uppercase().contains("MLKEM"))
                && is_scoped_path(&a.span.path, changed)
                && asset_shares_legacy_runtime(a, current)
            {
                violations.push(SandboxViolation {
                    rule: "RUNTIME_INCOMPATIBLE_MLKEM".to_string(),
                    path: a.span.path.clone(),
                    line: a.span.start_line,
                    message: format!(
                        "asset `{}` enables ML-KEM while repository runtime is blocked",
                        a.name
                    ),
                });
            }
        }
    }

    finalize_gate("no_new_parse_or_runtime_breaks", violations).unwrap_or_else(|_| unreachable!())
}

fn asset_shares_legacy_runtime(asset: &AssetRecord, report: &Report) -> bool {
    let lower_ref = asset.bom_ref.to_ascii_lowercase();
    report.findings.iter().any(|f| {
        if f.readiness != ReadinessStatus::BlockedByRuntime {
            return false;
        }
        let lower_alg = f.current_alg.to_ascii_lowercase();
        (lower_ref.contains("nginx") && lower_alg.contains("openssl"))
            || (lower_ref.contains("openssh") && f.rule == "LPQC004")
            || (lower_ref.contains("go") && lower_alg.contains("go"))
    })
}

fn eval_secret_hygiene(
    repo_root: &Path,
    config: &LookapqcConfig,
    current: &Report,
    baseline: Option<&Report>,
    baseline_tree: Option<&Path>,
    changed: &BTreeSet<String>,
) -> Result<VerificationGateResult, VerifyError> {
    let base_key_paths: BTreeSet<&str> = baseline
        .map(|b| {
            b.findings
                .iter()
                .filter(|f| f.current_alg.to_ascii_lowercase().contains("private key"))
                .map(|f| f.primary.path.as_str())
                .collect()
        })
        .unwrap_or_default();

    let mut violations = Vec::new();
    for f in &current.findings {
        if !f.current_alg.to_ascii_lowercase().contains("private key") {
            continue;
        }
        if is_test_or_fixture_path(&f.primary.path) {
            continue;
        }
        let in_scope = if changed.is_empty() {
            baseline.is_some() && !base_key_paths.contains(f.primary.path.as_str())
        } else {
            changed.contains(&f.primary.path)
        };
        if in_scope {
            violations.push(SandboxViolation {
                rule: "SECRET_HYGIENE".to_string(),
                path: f.primary.path.clone(),
                line: f.primary.start_line,
                message: "private key file or PEM private key block detected in verified changes"
                    .to_string(),
            });
        }
    }

    // One violation per file: a path already reported from scan findings is not reported again.
    let mut flagged: BTreeSet<String> = violations.iter().map(|v| v.path.clone()).collect();

    for rel in changed {
        if is_test_or_fixture_path(rel) || flagged.contains(rel) {
            continue;
        }
        let Ok(text) = read_repo_file_utf8(repo_root, rel) else {
            continue;
        };
        if let Some((line, _)) = pem_private_key_blocks(&text).into_iter().next() {
            flagged.insert(rel.clone());
            violations.push(SandboxViolation {
                rule: "SECRET_HYGIENE".to_string(),
                path: rel.clone(),
                line,
                message: "PEM private key header detected in changed file (body redacted)"
                    .to_string(),
            });
        }
    }

    // Baseline-only mode: derive the changed files from the `git archive` snapshot, so a PEM
    // block embedded in a source file is caught without `--changed` paths.
    if changed.is_empty()
        && let Some(baseline_root) = baseline_tree
    {
        violations.extend(
            pem_blocks_added_since_baseline(repo_root, baseline_root, config)?
                .into_iter()
                .filter(|v| !flagged.contains(&v.path)),
        );
    }

    finalize_gate("secret_hygiene", violations)
}

/// Flags every file under `repo_root` that differs from its counterpart in `baseline_root`
/// (absent there, or different bytes) and holds a PEM private-key block that counterpart does
/// not, comparing whole blocks so a replaced key is caught. Violations carry the path and the
/// new block's header line only, never the key body.
fn pem_blocks_added_since_baseline(
    repo_root: &Path,
    baseline_root: &Path,
    config: &LookapqcConfig,
) -> Result<Vec<SandboxViolation>, VerifyError> {
    let mut violations = Vec::new();
    for file in list_repo_files(repo_root, config)? {
        if is_test_or_fixture_path(&file.rel_path) {
            continue;
        }
        let max_bytes = if classify_path(&file.rel_path).is_some_and(FileKind::is_cert_or_key) {
            MAX_CERT_FILE_BYTES
        } else {
            config.scan.max_file_bytes
        };
        let Some(text) = read_text_bounded(&file.abs_path, max_bytes) else {
            continue;
        };
        let blocks = pem_private_key_blocks(&text);
        if blocks.is_empty() {
            continue;
        }
        let base_text = file.abs_path.strip_prefix(repo_root).ok().and_then(|rel| {
            // The snapshot keeps files up to the extraction cap; read them whole so a file
            // that shrank below `max_bytes` is still compared with its baseline version.
            let base_cap = config.scan.max_file_bytes.max(MAX_CERT_FILE_BYTES);
            read_text_bounded(&baseline_root.join(rel), base_cap)
        });
        if base_text.as_deref() == Some(text.as_str()) {
            continue;
        }
        let mut base_blocks: BTreeMap<String, usize> = BTreeMap::new();
        for (_, block) in base_text
            .as_deref()
            .map(pem_private_key_blocks)
            .unwrap_or_default()
        {
            *base_blocks.entry(block).or_insert(0) += 1;
        }
        let first_new =
            blocks
                .into_iter()
                .find_map(|(line, block)| match base_blocks.get_mut(&block) {
                    Some(n) if *n > 0 => {
                        *n -= 1;
                        None
                    }
                    _ => Some(line),
                });
        if let Some(line) = first_new {
            violations.push(SandboxViolation {
                rule: "SECRET_HYGIENE".to_string(),
                path: file.rel_path,
                line,
                message: "PEM private key block added since the baseline (body redacted)"
                    .to_string(),
            });
        }
    }
    Ok(violations)
}

/// Reads a regular file of at most `max_bytes` as UTF-8 text; `None` for an absent, oversized,
/// binary (NUL) or non-UTF-8 file.
fn read_text_bounded(path: &Path, max_bytes: usize) -> Option<String> {
    let bytes = read_bounded(path, max_bytes).ok()??;
    if bytes.contains(&0) {
        return None;
    }
    String::from_utf8(bytes).ok()
}

/// Byte range of the first `-----<kind> <LABEL>-----` marker in `line` whose label contains
/// `PRIVATE KEY` and only uppercase ASCII letters, digits, spaces and hyphens (RFC 7468 style).
fn pem_private_key_marker(line: &str, kind: &str) -> Option<(usize, usize)> {
    let open = format!("-----{kind} ");
    let mut from = 0;
    while let Some(found) = line.get(from..).and_then(|rest| rest.find(&open)) {
        let start = from + found;
        let label_start = start + open.len();
        let rest = line.get(label_start..)?;
        if let Some(label_len) = rest.find("-----") {
            let label = &rest[..label_len];
            if label.contains("PRIVATE KEY")
                && label
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ' || b == b'-')
            {
                return Some((start, label_start + label_len + "-----".len()));
            }
        }
        from = label_start;
    }
    None
}

/// Shortest base64 run a PEM body must hold, so a header and footer with nothing between them
/// (a search pattern, documentation) are not mistaken for a key.
const PEM_BODY_MIN_BASE64_RUN: usize = 16;

fn has_base64_run(text: &str) -> bool {
    let mut run = 0;
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=') {
            run += 1;
            if run >= PEM_BODY_MIN_BASE64_RUN {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

/// Every PEM private-key block in `text` as `(1-based header line, block identity)`. A block
/// starts at a BEGIN marker and needs a base64 body. It ends at the next END marker, on the same
/// line (such as an escaped `\n` string literal) or a later one; without an END marker before
/// the next BEGIN marker, it ends at the last consecutive line holding base64, so a key pasted
/// without its footer is still a block. The identity is the block's text with each line
/// trimmed, so moving or re-indenting a block, or editing code around it, keeps it equal while a
/// different key does not. It holds key bytes and stays in memory: only the line number may be
/// reported.
fn pem_private_key_blocks(text: &str) -> Vec<(u32, String)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut blocks = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        let header_line = u32::try_from(i + 1).unwrap_or(u32::MAX);
        let mut next_line = i + 1;
        let mut pos = 0;
        while let Some((begin, after_begin)) = line
            .get(pos..)
            .and_then(|rest| pem_private_key_marker(rest, "BEGIN"))
            .map(|(b, a)| (pos + b, pos + a))
        {
            let tail = &line[after_begin..];
            if let Some((end_start, end)) = pem_private_key_marker(tail, "END") {
                if has_base64_run(&tail[..end_start]) {
                    blocks.push((header_line, line[begin..after_begin + end].to_string()));
                }
                pos = after_begin + end;
                continue;
            }
            // The block continues on the following lines.
            let mut identity = line[begin..].trim_end().to_string();
            let mut has_body = has_base64_run(tail);
            let next_marker = (i + 1..lines.len()).find(|&j| {
                pem_private_key_marker(lines[j], "BEGIN").is_some()
                    || pem_private_key_marker(lines[j], "END").is_some()
            });
            let closing = next_marker.and_then(|j| {
                let is_end = pem_private_key_marker(lines[j], "BEGIN").is_none();
                pem_private_key_marker(lines[j], "END")
                    .filter(|_| is_end)
                    .map(|marker| (j, marker))
            });
            if let Some((j, (end_start, end))) = closing {
                for body in &lines[i + 1..j] {
                    has_body |= has_base64_run(body);
                    identity.push('\n');
                    identity.push_str(body.trim());
                }
                has_body |= has_base64_run(&lines[j][..end_start]);
                identity.push('\n');
                identity.push_str(lines[j][..end].trim_start());
                next_line = j + 1;
            } else {
                // No footer: the body is the run of base64-bearing lines after the header.
                let mut j = i + 1;
                while j < lines.len()
                    && has_base64_run(lines[j])
                    && pem_private_key_marker(lines[j], "BEGIN").is_none()
                {
                    identity.push('\n');
                    identity.push_str(lines[j].trim());
                    has_body = true;
                    j += 1;
                }
                next_line = j;
            }
            if has_body {
                blocks.push((header_line, identity));
            }
            break;
        }
        i = next_line;
    }
    blocks
}

fn eval_staged_tool_checks(
    repo_root: &Path,
    current: &Report,
    changed: &BTreeSet<String>,
) -> Result<VerificationGateResult, VerifyError> {
    let mut candidate_paths: BTreeSet<String> = changed.clone();
    if candidate_paths.is_empty() {
        for a in &current.assets {
            candidate_paths.insert(a.span.path.clone());
        }
        for f in &current.findings {
            candidate_paths.insert(f.primary.path.clone());
        }
    }
    let rel_vec: Vec<String> = candidate_paths.into_iter().collect();
    let results = verify_repo_tools_staged(repo_root, &rel_vec)?;
    let mut violations = Vec::new();
    for res in results {
        if res.status == ToolCheckStatus::Failed {
            violations.push(SandboxViolation {
                rule: format!("TOOL_{}", res.tool.to_ascii_uppercase()),
                path: res.file,
                line: 1,
                message: res.detail,
            });
        }
    }
    finalize_gate("staged_tool_checks", violations)
}

fn finding_rule_counts<'a>(
    report: Option<&'a Report>,
    rule: &str,
) -> BTreeMap<(&'a str, &'a str), usize> {
    let mut map = BTreeMap::new();
    if let Some(rep) = report {
        for f in rep.findings.iter().filter(|f| f.rule == rule) {
            *map.entry((f.primary.path.as_str(), f.current_alg.as_str()))
                .or_insert(0) += 1;
        }
    }
    map
}

fn contains_token_case_insensitive(haystack: &str, token: &str) -> bool {
    let h_bytes = haystack.as_bytes();
    let t_bytes = token.as_bytes();
    if t_bytes.len() > h_bytes.len() {
        return false;
    }
    for i in 0..=(h_bytes.len() - t_bytes.len()) {
        if h_bytes[i..i + t_bytes.len()].eq_ignore_ascii_case(t_bytes) {
            let left_ok = i == 0 || !is_ident_byte(h_bytes[i - 1]);
            let right_idx = i + t_bytes.len();
            let right_ok = right_idx == h_bytes.len() || !is_ident_byte(h_bytes[right_idx]);
            if left_ok && right_ok {
                return true;
            }
        }
    }
    false
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn finalize_gate(
    gate: &str,
    mut violations: Vec<SandboxViolation>,
) -> Result<VerificationGateResult, VerifyError> {
    violations.sort();
    violations.dedup();
    let status = if violations.is_empty() {
        GateStatus::Pass
    } else {
        GateStatus::Fail
    };
    Ok(VerificationGateResult {
        gate: gate.to_string(),
        status,
        violations,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const BODY: &str = "MC4CAQAwBQYDK2VwBCIEIBODYBODYBODYBODYBODYBODYBODYBODYBODYBODYBOD";
    const OTHER: &str = "MC4CAQAwBQYDK2VwBCIEIOTHEROTHEROTHEROTHEROTHEROTHEROTHEROTHEROTH";

    fn lines_of(text: &str) -> Vec<u32> {
        pem_private_key_blocks(text)
            .iter()
            .map(|(line, _)| *line)
            .collect()
    }

    #[test]
    fn pem_blocks_need_delimited_markers_and_a_base64_body() {
        let text = format!(
            concat!(
                "grep -E 'BEGIN [A-Z ]*PRIVATE KEY' f\n",
                "grep -E -- '-----BEGIN .* PRIVATE KEY-----' f\n",
                "grep -F -- '-----BEGIN PRIVATE KEY-----' f\n",
                "grep -e '-----BEGIN PRIVATE KEY-----' -e '-----END PRIVATE KEY-----' f\n",
                "-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n",
                "k = \"-----BEGIN PRIVATE KEY-----\\n{body}\\n-----END PRIVATE KEY-----\"\n",
                "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n{body}\n-----END PGP PRIVATE KEY BLOCK-----\n",
                "-----BEGIN ML-DSA-65 PRIVATE KEY-----\n{body}\n-----END ML-DSA-65 PRIVATE KEY-----\n",
                "-----BEGIN EC PRIVATE KEY-----\n-----END EC PRIVATE KEY-----\n",
            ),
            body = BODY
        );
        assert_eq!(lines_of(&text), [8, 9, 13]);
        assert_eq!(
            pem_private_key_blocks(&text)[0].1,
            format!("-----BEGIN PRIVATE KEY-----\\n{BODY}\\n-----END PRIVATE KEY-----")
        );
    }

    #[test]
    fn every_block_on_a_line_is_its_own_block() {
        let one = format!("-----BEGIN PRIVATE KEY-----\\n{BODY}\\n-----END PRIVATE KEY-----");
        let two = format!("-----BEGIN PRIVATE KEY-----\\n{OTHER}\\n-----END PRIVATE KEY-----");
        let blocks = pem_private_key_blocks(&format!("keys = [\"{one}\", \"{two}\"]\n"));
        let ids: Vec<&str> = blocks.iter().map(|(_, b)| b.as_str()).collect();
        assert_eq!(ids, [one.as_str(), two.as_str()]);
        assert!(blocks.iter().all(|(line, _)| *line == 1));
    }

    #[test]
    fn pem_block_identity_ignores_indentation_and_surrounding_code() {
        let before = format!(
            "const A = `\n  -----BEGIN EC PRIVATE KEY-----\n  {BODY}\n  -----END EC PRIVATE KEY-----`;\n"
        );
        let after = format!(
            "export const B =\n`-----BEGIN EC PRIVATE KEY-----\n{BODY}\n-----END EC PRIVATE KEY-----`; // moved\n"
        );
        let rotated = before.replace(BODY, OTHER);
        let id = |t: &str| {
            pem_private_key_blocks(t)
                .into_iter()
                .map(|(_, b)| b)
                .collect::<Vec<_>>()
        };
        assert_eq!(id(&before).len(), 1);
        assert_eq!(id(&before), id(&after));
        assert_ne!(id(&before), id(&rotated));
    }

    #[test]
    fn a_key_without_its_footer_is_still_a_block() {
        let text = format!(
            "-----BEGIN PRIVATE KEY-----\n{BODY}\n{OTHER}\nfn after() {{}}\n// a later edit\n"
        );
        let blocks = pem_private_key_blocks(&text);
        assert_eq!(blocks.len(), 1);
        assert_eq!(
            blocks[0].1,
            format!("-----BEGIN PRIVATE KEY-----\n{BODY}\n{OTHER}")
        );
        let edited = text.replace("a later edit", "another edit");
        assert_eq!(pem_private_key_blocks(&edited), blocks);
    }

    #[test]
    fn a_long_block_is_compared_whole() {
        let lines = vec![BODY; 2_000].join("\n");
        let block = format!("-----BEGIN PRIVATE KEY-----\n{lines}\n-----END PRIVATE KEY-----\n");
        let changed_tail = block.replacen(
            &format!("{BODY}\n-----END"),
            &format!("{OTHER}\n-----END"),
            1,
        );
        assert_ne!(
            pem_private_key_blocks(&block),
            pem_private_key_blocks(&changed_tail)
        );
    }
}
