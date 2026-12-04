# LookAPQC Phase 2 Implementation Plan

- **Status:** Ready for Review
- **Date:** 2026-12-04
- **Specification:** [`docs/superpowers/specs/2026-12-04-lookapqc-phase2-design.md`](../specs/2026-12-04-lookapqc-phase2-design.md)
- **Workspace MSRV:** `1.89`
- **Rust Edition:** `2024`
- **License:** `Apache-2.0`
- **External Dependencies:** Zero new crates added (reuses existing `Cargo.lock` workspace dependencies: `serde`, `serde_json`, `thiserror`, `tree-sitter` `0.25`, `tree-sitter-typescript`, `tree-sitter-javascript`, `tree-sitter-go`, `tree-sitter-python`, `tempfile`)

---

## 1. Guardrails & Toolchain

1. **`#![forbid(unsafe_code)]`** enforced across `lookapqc-core`, `lookapqc-codemod`, and `lookapqc-cli`.
2. **Read-Only `lookapqc-core` Preserved:** Layer-1 in-memory post-patch verification uses a pure read-only `lookapqc_core::scan_repo_with_overrides(root, config, &overrides, timestamp)` helper (and `nginx::extract_with_overrides` so included Nginx configs resolve against in-memory buffers too) before touching disk.
3. **Zero Panics on Untrusted Inputs:** Zero `.unwrap()` or `.expect()` in production crate/CLI code (tests may use `.unwrap()`).
4. **Secret-Handling Invariant:** `slicer.rs` redacts any `.key` file or content containing `BEGIN ` + `PRIVATE KEY` before returning slice text (`redacted: true`).
5. **Toolchain & Verification Gate (every task):**
   ```bash
   export PATH="$HOME/.rustup/toolchains/stable-aarch64-apple-darwin/bin:$PATH"
   export RUSTC="$HOME/.rustup/toolchains/stable-aarch64-apple-darwin/bin/rustc"
   cd /Users/Master/Downloads/LookAPQC && cargo fmt && cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace
   ```

---

## 2. Sequential Implementation Tasks (TDD)

### Task 1 — Workspace Crate Scaffolding, `RemediateError`, and `scan_repo_with_overrides`

- **Files to Create / Modify:**
  - Modify root `Cargo.toml`: add `"crates/lookapqc-codemod"` to `members`.
  - Create `crates/lookapqc-codemod/Cargo.toml` (depends on `lookapqc-core`, `serde`, `serde_json`, `thiserror`, `tree-sitter`, `tree-sitter-go`, `tree-sitter-javascript`, `tree-sitter-python`, `tree-sitter-typescript`; dev-dep `tempfile`).
  - Create `crates/lookapqc-codemod/src/lib.rs` (`#![forbid(unsafe_code)]`) and `crates/lookapqc-codemod/src/error.rs` (`RemediateError`: `Core`, `FindingNotFound`, `OverlappingEdits`, `PathEscape`, `SymlinkRefused`, `VerificationFailed`, `Io`).
  - Modify `crates/lookapqc-core/src/lib.rs` to add `pub fn scan_repo_with_overrides(root: &Path, config: &LookapqcConfig, overrides: &BTreeMap<String, Vec<u8>>, timestamp: Option<String>) -> Result<Report, CoreError>`.
  - Modify `crates/lookapqc-core/src/extractors/mod.rs` (`extract_file_with_overrides`) and `crates/lookapqc-core/src/extractors/nginx.rs` (`extract_with_overrides`) so relative `include` targets consult `overrides` before reading disk.
- **Tests First:**
  - `scan_repo_with_overrides` resolves an in-memory patched `nginx.conf` (and included `conf.d/tls.conf`) without modifying files on disk.
- **Verification Command:**
  `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`
- **Commit Message:**
  `feat: scaffold lookapqc-codemod crate and read-only in-memory scan overrides`

---

### Task 2 — Migration Planner (`crates/lookapqc-codemod/src/planner.rs`)

- **Files to Create / Modify:**
  - Create `crates/lookapqc-codemod/src/planner.rs` and export in `crates/lookapqc-codemod/src/lib.rs`.
- **Exact Types & Behavior:**
  - `PlanBucket`: `ImmediateHygiene`, `AutoCodemod`, `RuntimeUpgradeRequired`, `AgentRefactor`.
  - `PlanStep { id, bucket, priority, finding_id, rule, severity, primary, related, unblocks, codemod_eligible, slice_ready, action }`.
  - `ExternalBlockerEntry { supplier, rule, threat_class, target_alg, locations, finding_ids, governance_action }`.
  - `PlanSummary { immediate_hygiene, auto_codemod, runtime_upgrade_required, agent_refactor, external_blockers }`.
  - `MigrationPlan { schema_version: "1.0", policy, target_dsa, summary, steps, external_blockers }`.
  - `build_plan(report: &Report, config: &LookapqcConfig) -> MigrationPlan`:
    - Routes `LPQC001`/`LPQC002` -> `ImmediateHygiene` (priority `1`, `slice_ready: true` for source code).
    - Routes `LPQC003`/`LPQC005` with `safe_to_codemod == true`, plus `LPQC011` when `related` references an Nginx config -> `AutoCodemod` (priority `2`, `codemod_eligible: true`).
    - Routes `LPQC004`/`LPQC006` -> `RuntimeUpgradeRequired` (priority `3`), populating `unblocks` with the primary config ref (`finding.primary.compact_ref()`).
    - Routes `LPQC012`, non-codemodable `LPQC003`/`LPQC005`, and app-code `LPQC008` -> `AgentRefactor` (priority `4`, `slice_ready: true`).
    - Groups `LPQC007`, `LPQC008`, `LPQC009`, `LPQC010` into `external_blockers` by supplier/library (`jsonwebtoken`, `PyJWT`, `golang-jwt`, `X.509 PKI`, `Edge / Middlebox`, etc.).
    - Sorts steps canonically by `(priority, primary, rule, finding_id)` and assigns `p-0001..` IDs.
  - `render_plan_terminal(&MigrationPlan, no_color: bool) -> String` and `render_plan_json(&MigrationPlan) -> Result<String, RemediateError>`.
- **Tests First:**
  - Synthetic `Report` covering `LPQC001`–`LPQC012` verifies bucket placement, `unblocks` references, supplier grouping, terminal & JSON rendering, and repeated-call determinism.
- **Verification Command:**
  `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`
- **Commit Message:**
  `feat: implement deterministic migration planner and supplier blocker report`

---

### Task 3 — Surgical `TextEdit` Engine & Atomic Anti-Symlink Writer (`crates/lookapqc-codemod/src/codemod/patch.rs`)

- **Files to Create / Modify:**
  - Create `crates/lookapqc-codemod/src/codemod/mod.rs` (initial module stub) and `crates/lookapqc-codemod/src/codemod/patch.rs`.
- **Exact Types & Behavior:**
  - `TextEdit { start_byte: usize, end_byte: usize, replacement: String, finding_id: String, description: String }`.
  - `FilePatch { path: String, finding_ids: Vec<String>, edits: Vec<TextEdit>, unified_diff: String }`.
  - `apply_edits_in_memory(path: &str, original: &str, edits: &[TextEdit]) -> Result<String, RemediateError>`:
    - Validates `start_byte <= end_byte <= original.len()` and `is_char_boundary` on both offsets.
    - Sorts ascending by `(start_byte, end_byte)` and rejects any `prev.end_byte > next.start_byte` with `RemediateError::OverlappingEdits`.
    - Splices in reverse `start_byte` order into a fresh `String`.
  - `render_unified_diff(rel_path: &str, original: &str, patched: &str) -> String`: deterministic 3-line-context unified diff (`--- a/<path>\n+++ b/<path>`).
  - `write_patched_atomic(repo_root: &Path, rel_path: &str, patched: &str) -> Result<(), RemediateError>`:
    - Canonicalizes `repo_root` and target's parent directory; refuses escape (`RemediateError::PathEscape`).
    - Walks existing relative path components plus target file with `fs::symlink_metadata`; refuses any symlink (`RemediateError::SymlinkRefused`).
    - Creates sibling temp file (`.<filename>.lookapqc.tmp.<pid>`) with `OpenOptions::new().write(true).create_new(true)`, writes bytes, copies original file permissions, calls `sync_all()`, atomically `fs::rename`s over target, and cleans up temp file on error.
- **Tests First:**
  - Multi-edit reverse byte splice preserves surrounding text/comments.
  - Overlapping edits return `RemediateError::OverlappingEdits`.
  - `render_unified_diff` emits exact headers and 3-line context hunks.
  - `write_patched_atomic` writes cleanly, preserves mode bits, refuses symlink target, and refuses `..` path escape.
- **Verification Command:**
  `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`
- **Commit Message:**
  `feat: add surgical TextEdit patch engine, unified diff, and atomic anti-symlink writer`

---

### Task 4 — Nginx, OpenSSH, and Go TLS Codemods + Verified Orchestrator (`crates/lookapqc-codemod/src/codemod/{nginx,openssh,go_tls,mod}.rs`)

- **Files to Create / Modify:**
  - Create `crates/lookapqc-codemod/src/codemod/{nginx.rs,openssh.rs,go_tls.rs}` and complete `crates/lookapqc-codemod/src/codemod/mod.rs`.
  - Export `codemod` types and `run_codemod` from `crates/lookapqc-codemod/src/lib.rs`.
- **Exact Types & Behavior:**
  - **`nginx.rs`:**
    - Locates directive argument byte spans accurately (skipping `#` comments and quoted tokens) near `finding.primary.start_line`:
      1. `ssl_ecdh_curve <classical>;` (`LPQC003`, `safe_to_codemod`) -> `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`.
      2. `ssl_protocols <list>;` (`LPQC003`, `safe_to_codemod`, no `SSLv2`/`SSLv3`/`TLSv1`/`TLSv1.0`/`TLSv1.1`) -> append `TLSv1.3` before `;`.
      3. `large_client_header_buffers <N> <size>;` (`LPQC011`) -> keep `<N>` (clamped `>= 4`), select smallest tier in `["8k", "16k", "32k", "64k"]` where `tier_bytes >= projected_bytes * 2` (e.g., `4 4k` -> `4 16k` for `ML-DSA-65` 4,757 B).
  - **`openssh.rs`:**
    - Locates `KexAlgorithms <list>` at `finding.primary.start_line` (`LPQC005`, `safe_to_codemod`):
      - Refuses lines containing `-mlkem` (returns `SkipReason` -> `skipped_unsafe`).
      - Prepends `mlkem768x25519-sha256,` immediately before the existing comma list, preserving inline `#` comments.
  - **`go_tls.rs`:**
    - Uses `tree-sitter-go` on the Go source file (`LPQC003`, `safe_to_codemod`):
      - Detects local `crypto/tls` import alias (`tls` default or custom alias e.g. `mytls`).
      - Inside the `CurvePreferences: []<alias>.CurveID{ ... }` literal covering `finding.primary.start_line`, inserts `<alias>.X25519MLKEM768, ` after `{` (preserving multiline formatting/indentation when elements are on new lines).
      - Inside `MaxVersion: <alias>.VersionTLS12`, replaces `VersionTLS12` with `VersionTLS13`.
  - **`codemod/mod.rs`:**
    - `CodemodOptions { apply: bool, only: Vec<String>, verify_tools: bool }`.
    - `CodemodReport { schema_version: "1.0", dry_run: bool, applied: bool, patches: Vec<FilePatch>, skipped_unsafe: Vec<SkippedUnsafe>, verification_passed: bool, tool_checks: Vec<ToolCheckResult> }`.
    - Enforces `safe_to_codemod` gate, records every ineligible finding in `skipped_unsafe[]`, groups `TextEdit`s per file, applies in memory via `patch::apply_edits_in_memory`, runs **Layer-1 mandatory verification** (`scan_repo_with_overrides` asserting 0 new `ParseError`s and every targeted finding resolved -> `VerificationFailed` aborts BEFORE touching disk), writes atomically only if `opts.apply == true`, runs optional Layer-2 `--verify-tools` (`gofmt -e`, `sshd -t -f`, `nginx -t`), and implements `render_codemod_terminal` + `render_codemod_json`.
- **Tests First:**
  - Unit tests for Nginx (`ssl_ecdh_curve`, `ssl_protocols`, `large_client_header_buffers 4 4k -> 4 16k`, preserving `#` comments), OpenSSH (`curve25519-sha256` prepend + `-mlkem768` refusal), Go (`mytls` alias `CurvePreferences` + `MaxVersion`), `BlockedByRuntime` refusal, and Layer-1 `VerificationFailed` leaving original file untouched on disk.
- **Verification Command:**
  `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`
- **Commit Message:**
  `feat: implement runtime-gated nginx, openssh, and Go TLS codemods with in-memory verification`

---

### Task 5 — Minimal AST & Block Refactor Slicer (`crates/lookapqc-codemod/src/slicer.rs`)

- **Files to Create / Modify:**
  - Create `crates/lookapqc-codemod/src/slicer.rs` and export types + `extract_slice` / `extract_all_agent_slices` in `crates/lookapqc-codemod/src/lib.rs`.
- **Exact Types & Behavior:**
  - `SliceRange { start_line: u32, end_line: u32 }`.
  - `SliceBudgetConstraint { kind: SizeBudgetKind, projected_bytes: usize, limit_bytes: usize, required_min_bytes: usize }`.
  - `SliceInvariants { target_algorithm: String, forbidden_identifiers: Vec<String>, preserve_classical_fallback: bool, byte_budget_constraints: Option<SliceBudgetConstraint>, target_api_hint: String }`.
  - `SliceMetrics { full_file_bytes: usize, slice_bytes: usize, estimated_full_tokens: usize, estimated_slice_tokens: usize, reduction_pct: f64 }`.
  - `RefactorSlice { schema_version: "1.0", finding_id: String, rule: String, readiness: ReadinessStatus, threat_class: ThreatClass, file: String, slice_range: SliceRange, redacted: bool, imports: Vec<String>, local_constants: Vec<String>, code: String, related_evidence: Vec<String>, invariants: SliceInvariants, metrics: SliceMetrics }`.
  - Extraction rules:
    1. **Secret redaction first:** if path ends with `.key` or raw text contains `BEGIN ` and `PRIVATE KEY`, return `redacted: true`, `code: "[REDACTED PRIVATE KEY FILE]"` with zero secret bytes.
    2. **TS/JS, Go, Python AST (`tree-sitter 0.25`):** locate deepest node covering `finding.primary.start_line`, walk up to smallest self-contained declaration (`function_declaration`, `method_definition`, `lexical_declaration` arrow/func, `export_statement`, Go `function_declaration`/`method_declaration`, Python `function_definition`/`class_definition`), falling back to `±15` lines if top-level. Filter file imports and local constants to only those whose identifier appears inside the extracted scope code.
    3. **Prisma / SQL:** extract enclosing `model { ... }` block or `CREATE TABLE` / `ALTER TABLE` statement.
    4. **Nginx / OpenSSH / Dockerfile:** extract enclosing `server`/`location`/`Match` block or `FROM` stage.
    5. Metrics: `estimated_full_tokens = full_file_bytes.div_ceil(4)`, `estimated_slice_tokens = slice_bytes.div_ceil(4)`, `reduction_pct` rounded to 1 decimal.
  - `render_slice_terminal(&[RefactorSlice], no_color: bool) -> String` and `render_slice_json(&RefactorSlice)` / `render_slices_json(&[RefactorSlice])`.
- **Tests First:**
  - Multi-function TS, Go, and Python files (`~100+` lines with unrelated handlers/helpers) verify `reduction_pct >= 50.0` and accurate referenced import/constant inclusion.
  - Prisma `model Session` block extraction leaves unrelated models out.
  - `.key` / PEM private key file returns `redacted: true` and zero secret sentinel bytes in JSON/terminal output.
- **Verification Command:**
  `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`
- **Commit Message:**
  `feat: implement minimal AST/block refactor slicer with invariants and token-reduction metrics`

---

### Task 6 — CLI Subcommands (`plan`, `codemod`, `slice`) & Integration Tests

- **Files to Create / Modify:**
  - Modify `crates/lookapqc-cli/Cargo.toml` to depend on `lookapqc-codemod = { path = "../lookapqc-codemod" }`.
  - Modify `crates/lookapqc-cli/src/main.rs` to add `Commands::Plan`, `Commands::Codemod`, and `Commands::Slice`:
    - Shared overrides: `--policy`, `--target-dsa`, `--config`, `--max-file-bytes`.
    - `plan`: `--format <terminal|json>`, `--out <PATH>` (symlink-safe).
    - `codemod`: `--dry-run` (`conflicts_with = "apply"`), `--apply`, `--only <ID,...>` (`value_delimiter = ','`), `--verify-tools`, `--format <terminal|json>`.
    - `slice`: `--finding <ID>` (`conflicts_with = "all_agent_refactors"`), `--all-agent-refactors` (`required_unless_present = "finding"`), `--format <terminal|json>`.
  - Extend `crates/lookapqc-cli/tests/cli_integration.rs`.
- **Tests First:**
  - `lookapqc plan --format json --out <path>` writes deterministic plan and exits `0`; symlink `--out` exits `2`.
  - `lookapqc codemod` defaults to dry-run (leaves disk untouched), `--apply` updates eligible files and exits `0`.
  - `lookapqc slice --finding f-0001 --format json` outputs valid `RefactorSlice` JSON; unknown ID `--finding f-9999` exits `2`.
- **Verification Command:**
  `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`
- **Commit Message:**
  `feat: wire plan, codemod, and slice CLI subcommands with integration tests`

---

### Task 7 — `fixtures/openssh-pinned`, End-to-End Matrix, Determinism Suite, Docs Sync & Codex Review

- **Files to Create / Modify:**
  - Create `fixtures/openssh-pinned/Dockerfile` (`FROM alpine:3.22`) and `fixtures/openssh-pinned/sshd_config` (`KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256`).
  - Create `crates/lookapqc-codemod/tests/remediation_integration.rs` testing temporary copies (`tempfile`) of all 6 fixtures (`nginx-old-openssl`, `nginx-modern-pinned`, `go-tls-pin-and-draft`, `fullstack-jwt-overflow`, `openssh-pinned`, `python-crypto-and-certs`), verifying post-apply re-scans, slice extraction, and byte-for-byte determinism across 2 consecutive runs of `plan`, `codemod --dry-run`, and `slice`.
  - Update `AGENTS.md`, `ARCHITECTURE.md`, `ROADMAP.md`, `README.md`, and `CHANGELOG.md` for Phase 2 completion.
- **Verification & Codex Review Steps:**
  1. Run full verification gate (`cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`) and commit Task 7:
     `test: add openssh-pinned fixture, end-to-end remediation suite, and Phase 2 docs sync`
  2. Run **ONE** scoped `codex-reviewer` pass (`gpt-6.2-sol`, `high`) over the Phase 2 high-risk Rust files (`codemod/patch.rs`, `codemod/mod.rs`, `codemod/nginx.rs`, `codemod/openssh.rs`, `codemod/go_tls.rs`, `slicer.rs`, `crates/lookapqc-cli/src/main.rs`) staying within the ~40 KB diff cap (`rtk proxy git diff`, `/bin/cat`, `RULES` + numbered risk surfaces), triage every finding (`real / not real / unsure`), fix real bugs, re-run full verification gate, and commit any fixes cleanly.
  3. Confirm `git status` is clean before delivering the final pt-BR summary + Codex triage table.
