# LookAPQC Phase 2 Design Specification — Runtime-Gated Remediation & Refactor Slicing

- **Status:** Draft for Review
- **Date:** 2026-12-04
- **Depends On:** Phase 1 Core (`docs/superpowers/specs/2026-12-04-lookapqc-phase1-design.md`)
- **License Target:** Apache-2.0 (Open-Core)
- **Scope:** `crates/lookapqc-codemod` (`plan_migration`, `apply_codemod`, `get_refactor_slice`) and CLI subcommands (`lookapqc plan`, `lookapqc codemod`, `lookapqc slice`)

---

## 1. Overview & Goals

Phase 1 established LookAPQC as a deterministic, read-only Pre-flight & Blast-Radius Guardrail (`lookapqc-core` + `lookapqc-cli`). Phase 2 builds the remediation and AI-context-compression layer directly on top of Phase 1's `Report`, `Finding`, `FactStore`, and `LookapqcConfig`:

1. **`plan_migration` (`lookapqc plan`):** Converts Phase 1 findings into a deterministic, dependency-ordered migration roadmap separating automatic zero-token codemods, prerequisite runtime upgrades, agent-assisted refactors, and external supplier/SDK blockers.
2. **`apply_codemod` (`lookapqc codemod`):** Applies surgical byte-range edits (`TextEdit`) to supported infrastructure and Go TLS configs—defaulting to `--dry-run`, gated strictly by Phase 1's confirmed-runtime checks (`safe_to_codemod == true`), written atomically without following symlinks, and verified in memory before touching disk.
3. **`get_refactor_slice` (`lookapqc slice`):** Extracts minimal enclosing AST/block slices plus referenced imports, local constants, mandatory PQC invariants, and byte-budget constraints for application code and database schemas—cutting agent token consumption while eliminating algorithm-name hallucinations.

**Core Architectural Principle:** `lookapqc-core` remains **100% read-only** (`#![forbid(unsafe_code)]`, zero disk mutations, zero process exits). All remediation planning, file patching, atomic writes, and refactor slicing live in a dedicated workspace crate `crates/lookapqc-codemod` (`#![forbid(unsafe_code)]`), exposing the exact library APIs that Phase 3's `lookapqc-mcp` server will wrap over `stdio`.

---

## 2. Scope & Explicit Non-Goals

### 2.1 In Scope (Phase 2)

- New workspace crate `crates/lookapqc-codemod`:
  - `planner`: `build_plan`, `MigrationPlan`, `PlanBucket`, `PlanStep`, `ExternalBlockerEntry`.
  - `codemod`: `run_codemod`, `CodemodOptions`, `CodemodReport`, surgical `TextEdit` engine (`patch.rs`), unified diff generator, atomic anti-symlink disk writer, mandatory Layer-1 in-memory re-scan verification, optional Layer-2 `--verify-tools` runner, and transforms for `nginx.conf`, `sshd_config`, and Go `crypto/tls`.
  - `slicer`: `extract_slice`, `extract_all_agent_slices`, `RefactorSlice`, AST slicing via `tree-sitter 0.25` (TS/JS, Go, Python), block slicing for Prisma/SQL/Nginx/OpenSSH/Dockerfile, secret-safe `.key`/private-key redaction, and token-reduction metrics.
- New CLI subcommands in `crates/lookapqc-cli`: `lookapqc plan`, `lookapqc codemod`, and `lookapqc slice`.
- New synthetic fixture `fixtures/openssh-pinned/` plus end-to-end integration tests over temporary copies of all 6 fixtures.

### 2.2 Explicit Non-Goals (Deferred or Forbidden)

- **No automatic database schema edits:** `LPQC012` (`schema.prisma`, `.sql`, Drizzle) is never mutated by `apply_codemod`; it routes to `AgentRefactor` + `get_refactor_slice` because `ALTER TABLE` / Prisma migrations carry production lock and backfill risks.
- **No unsafe config mutations on legacy or unknown runtimes:** `LPQC004` (`BlockedByRuntime`), `LPQC006` (`UnknownRuntime`), `LPQC007`/`LPQC008` (`ExternalBlocker`), and explicit OpenSSH negative exclusions (`-mlkem*`) are always skipped safely (`skipped_unsafe[]`).
- **No MCP `stdio` server or live TLS network probes:** Deferred to Phase 3 (`crates/lookapqc-mcp` and `verify_sandbox`).
- **No C/C++ cryptographic dependencies:** Zero `aws-lc-rs`, CMake, or system OpenSSL build dependencies.

---

## 3. Workspace & Crate Layout

```text
LookAPQC/
├── Cargo.toml                      # adds crates/lookapqc-codemod to workspace members
└── crates/
    ├── lookapqc-core/              # unchanged read-only engine (#![forbid(unsafe_code)])
    ├── lookapqc-codemod/           # new remediation crate (#![forbid(unsafe_code)])
    │   ├── Cargo.toml              # deps: lookapqc-core, serde, serde_json, thiserror, tree-sitter 0.25 + grammars
    │   └── src/
    │       ├── lib.rs              # public APIs + canonical sorting/determinism
    │       ├── error.rs            # RemediateError (thiserror)
    │       ├── planner.rs          # build_plan() -> MigrationPlan
    │       ├── codemod/
    │       │   ├── mod.rs          # run_codemod() orchestrator + Layer 1 & 2 verification
    │       │   ├── patch.rs        # TextEdit, overlap guard, unified diff, atomic anti-symlink write
    │       │   ├── nginx.rs        # ssl_ecdh_curve, ssl_protocols, large_client_header_buffers
    │       │   ├── openssh.rs      # KexAlgorithms
    │       │   └── go_tls.rs       # Go AST CurvePreferences / MaxVersion
    │       └── slicer.rs           # extract_slice() / extract_all_agent_slices() -> RefactorSlice
    └── lookapqc-cli/               # depends on lookapqc-core + lookapqc-codemod
```

Note: `lookapqc-codemod` reuses crates already present in `Cargo.lock` (`serde`, `serde_json`, `thiserror`, `tree-sitter` `0.25`, `tree-sitter-typescript`, `tree-sitter-javascript`, `tree-sitter-go`, `tree-sitter-python`) with zero new external dependencies.

### Public Rust API (`lookapqc-codemod`)

```rust
pub fn build_plan(report: &Report, config: &LookapqcConfig) -> MigrationPlan;

pub fn run_codemod(
    repo_root: &Path,
    report: &Report,
    config: &LookapqcConfig,
    opts: &CodemodOptions,
) -> Result<CodemodReport, RemediateError>;

pub fn extract_slice(
    repo_root: &Path,
    report: &Report,
    config: &LookapqcConfig,
    finding_id: &str,
) -> Result<RefactorSlice, RemediateError>;

pub fn extract_all_agent_slices(
    repo_root: &Path,
    report: &Report,
    config: &LookapqcConfig,
) -> Result<Vec<RefactorSlice>, RemediateError>;
```

---

## 4. Subsystem 1 — `plan_migration` (`planner.rs`)

### 4.1 Deterministic Priority Buckets

`build_plan` maps every `Finding` in the Phase 1 `Report` into one of four ordered execution buckets or the external supplier governance table:

| Priority | Bucket (`PlanBucket`) | Included Rules / Conditions | Purpose |
| ---: | --- | --- | --- |
| `1` | `ImmediateHygiene` | `LPQC001` (drafts), `LPQC002` (TLS < 1.2, RSA < 2048, SHA-1) | Eliminate broken/pre-standard hygiene issues immediately (`slice_ready: true` when source AST) |
| `2` | `AutoCodemod` | `LPQC003` / `LPQC005` (`safe_to_codemod == true`), plus `LPQC011` when Nginx has explicit `large_client_header_buffers` | Zero-token deterministic infra/Go KEX and header buffer patches |
| `3` | `RuntimeUpgradeRequired` | `LPQC004` (`BlockedByRuntime`), `LPQC006` (`UnknownRuntime`) | Ordered prerequisites with explicit `unblocks: Vec<String>` showing which pinned files unlock once `Dockerfile`/`go.mod` is upgraded |
| `4` | `AgentRefactor` | `LPQC012` (DB/ORM schema columns), complex non-codemodable code findings (`LPQC008` in app crypto) | Routed to `get_refactor_slice` (`slice_ready: true`) |
| `—` | `ExternalBlockers` | `LPQC007` (JWT SDKs), `LPQC008` (PKI/certs), `LPQC009` (MTU/middlebox), `LPQC010` (X.509 IW10) | Grouped by supplier/library (`jsonwebtoken`, `PyJWT`, `golang-jwt`, `X.509 PKI`, `Edge/Middlebox`) for DORA RTS & NCSC 2028 tracking |

### 4.2 `MigrationPlan` Schema (`schema_version: "1.0"`)

- `steps` sorted canonically by `(priority, primary, rule, finding_id)` and assigned deterministic sequential IDs `p-0001`, `p-0002`, etc.
- Each `PlanStep` carries:
  - `id: String` (`p-0001..`)
  - `bucket: PlanBucket`
  - `priority: u8` (`1..=4`)
  - `finding_id: String` (`f-0001..`)
  - `rule: String` (`LPQC001`–`LPQC012`)
  - `severity: Severity`
  - `primary: String` (`path:line`)
  - `related: Vec<String>`
  - `unblocks: Vec<String>` (non-empty for `RuntimeUpgradeRequired`, e.g., `["nginx.conf:5"]`)
  - `codemod_eligible: bool`
  - `slice_ready: bool`
  - `action: String`
- `external_blockers: Vec<ExternalBlockerEntry>` carries `{ supplier, rule, threat_class, target_alg, locations: Vec<String>, finding_ids: Vec<String>, governance_action }`.

---

## 5. Subsystem 2 — `apply_codemod` (`codemod/`)

### 5.1 Safety Gate & Default Mode

- **Dry-run by default:** `CodemodOptions::apply` defaults to `false`. Dry-run computes all `TextEdit`s, runs mandatory in-memory verification, generates unified diffs, and performs **zero filesystem writes**.
- **Strict eligibility:**
  - `LPQC003` and `LPQC005` mutate ONLY when `finding.safe_to_codemod == true` (positively confirmed `OpenSSL >= 3.5`, `Go >= 1.24`, or `OpenSSH >= 9.9`).
  - `LPQC011` mutates ONLY when an explicit Nginx `large_client_header_buffers` directive exists in the file referenced by `finding.related`.
  - Any `LPQC004`, `LPQC006`, `LPQC007`, `LPQC008`, `LPQC009`, `LPQC010`, `LPQC012`, `LPQC001`, `LPQC002`, or OpenSSH `KexAlgorithms` line containing `-mlkem*` is never mutated and is recorded in `CodemodReport.skipped_unsafe[]` with `(finding_id, rule, location, reason)`.
  - Optional `--only <id,...>` filter restricts applied edits to specific `finding_id`s or `plan_id`s (still obeying all safety gates).

### 5.2 Surgical Transformation Catalog

Every transform modifies only the minimal directive/expression byte range, preserving surrounding comments, whitespace, and classical fallback compatibility:

1. **`nginx.rs` — `ssl_ecdh_curve <classical>;` (`LPQC003`, `safe_to_codemod == true`):**
   - Replaces the argument token span with `X25519MLKEM768:X25519:prime256v1`.
2. **`nginx.rs` — `ssl_protocols <list>;` (`LPQC003` missing `TLSv1.3`, `safe_to_codemod == true`):**
   - Appends `TLSv1.3` to the protocol list (e.g., `ssl_protocols TLSv1.2;` → `ssl_protocols TLSv1.2 TLSv1.3;`).
   - Refuses lines containing `SSLv2`, `SSLv3`, `TLSv1`, `TLSv1.0`, or `TLSv1.1` (`LPQC002`).
3. **`nginx.rs` — `large_client_header_buffers <N> <size>;` (`LPQC011`):**
   - Preserves `<N>` (clamped to `>= 4`) and bumps `<size>` to the smallest clean tier in `[8k, 16k, 32k, 64k]` where `limit >= projected_bytes * 2` (guaranteeing `<= 50%` buffer utilization so `Cookie` and tracing headers retain headroom — e.g., `4 4k` → `4 16k` for `ML-DSA-65` `Bearer` JWT of `4,757 B`).
4. **`openssh.rs` — `KexAlgorithms <classical_list>` (`LPQC005`, `safe_to_codemod == true`):**
   - Prepends `mlkem768x25519-sha256,` immediately before the existing algorithm list (keeping comments on the same line intact).
   - Refuses lines containing `-mlkem*` (`skipped_unsafe`).
5. **`go_tls.rs` — `crypto/tls` (`LPQC003`, `go.mod >= 1.24`, `safe_to_codemod == true`):**
   - Uses `tree-sitter-go` AST byte offsets to locate `&<alias>.Config{ ... }` and its `CurvePreferences` slice literal or `MaxVersion` field.
   - For `CurvePreferences: []<alias>.CurveID{...}`: inserts `<alias>.X25519MLKEM768, ` immediately after the opening `{` (or multiline indentation match).
   - For `MaxVersion: <alias>.VersionTLS12`: replaces `VersionTLS12` with `VersionTLS13`.

### 5.3 Surgical `TextEdit` Engine & Atomic Anti-Symlink Write (`patch.rs`)

- **`TextEdit { start_byte: usize, end_byte: usize, replacement: String, finding_id: String, description: String }`.**
- Validation before splice:
  1. `start_byte <= end_byte <= original.len()`, both on UTF-8 char boundaries (`is_char_boundary`).
  2. Sort edits ascending by `(start_byte, end_byte)` and reject any `prev.end_byte > next.start_byte` (`RemediateError::OverlappingEdits`).
- Application: splice edits in descending `start_byte` order into a fresh `String` buffer.
- Unified diff: generate deterministic `--- a/<rel_path>\n+++ b/<rel_path>` with 3-line context hunks in pure Rust.
- **Atomic disk write (`--apply`):**
  1. Canonicalize `repo_root` and verify target's parent directory canonical path starts with `canon_root` (`RemediateError::PathEscape`).
  2. Inspect every existing relative path component and the target file itself with `fs::symlink_metadata`; refuse immediately if any symlink is encountered (`RemediateError::SymlinkRefused`).
  3. Create sibling temp file (`.<filename>.lookapqc.tmp.<pid>`) with `OpenOptions::new().write(true).create_new(true)` (never follows symlinks), write patched bytes, copy original permissions, `sync_all`, and atomically `fs::rename` over target (removing temp file on any error).

### 5.4 Two-Layer Post-Patch Verification

1. **Layer 1 — Mandatory In-Memory Verification (runs on both `--dry-run` and `--apply` BEFORE any disk write):**
   - Re-parses each modified file buffer using `lookapqc-core`'s extractor (`nginx`, `openssh`, or `ast::go`) + correlation against the repository's `FactStore`.
   - Asserts **zero new `ScanDiagnostic::ParseError`** and **every targeted `finding_id` in that file is resolved** (`QuantumSafe` / `SizeOk` / absent from findings).
   - If any check fails, aborts BEFORE writing any file to disk (`RemediateError::VerificationFailed`).
2. **Layer 2 — Optional External Tool Validators (`--verify-tools`, only when `--apply` writes files or via temp copy):**
   - Checks `PATH` for `gofmt` (`gofmt -e <file>`), `sshd` (`sshd -t -f <file>`), and `nginx` (`nginx -t` only if self-contained without host `/etc/nginx` paths).
   - Records `ToolCheckResult { tool, status: Passed | Failed | ToolUnavailable, detail }` in `CodemodReport` without crashing CI runners lacking `nginx`/`sshd`.

---

## 6. Subsystem 3 — `get_refactor_slice` (`slicer.rs`)

### 6.1 Surface-Aware Extraction Strategy

Given a `finding_id`:

1. **Secret-Handling Guard (first check):** If `finding.primary.path` ends with `.key` or the file content contains `BEGIN ` + `PRIVATE KEY`, return a redacted `RefactorSlice { redacted: true, code: "[REDACTED PRIVATE KEY FILE]".into(), .. }` with metadata, invariants, and zero file bytes exposed.
2. **AST Languages (`TS/JS`, `Go`, `Python` via `tree-sitter 0.25`):**
   - Locate the deepest AST node covering `finding.primary.start_line`.
   - Climb to the smallest self-contained enclosing declaration (`function_declaration`, `arrow_function` variable binding, `method_definition`, `export_statement`, Go `function_declaration`/`method_declaration`, Python `function_definition`/`class_definition`), falling back to `±15` lines around `start_line` for top-level statements.
   - Parse imports and top-level/file-scope constant declarations (`const`, `let`, Go `const`, Python assignments) and include **only** those whose bound identifier appears in the extracted slice text.
3. **Schemas (`schema.prisma`, `.sql`):**
   - Prisma: extract only the enclosing `model <Name> { ... }` block.
   - SQL: extract only the enclosing `CREATE TABLE ...;` or `ALTER TABLE ...;` statement.
4. **Infra (`nginx.conf`, `sshd_config`, `Dockerfile`):**
   - Nginx: extract the enclosing `server { ... }` or `location { ... }` block (or top-level `http { ... }` header lines if not in `server`).
   - OpenSSH: extract matching directive line + enclosing `Match ...` header if inside a `Match` block.
   - Dockerfile: extract the relevant `FROM ...` stage lines.

### 6.2 `RefactorSlice` Schema (`schema_version: "1.0"`)

```json
{
  "schema_version": "1.0",
  "finding_id": "f-0001",
  "rule": "LPQC012",
  "readiness": "external_blocker",
  "threat_class": "forge_later_ephemeral",
  "file": "prisma/schema.prisma",
  "slice_range": { "start_line": 6, "end_line": 10 },
  "redacted": false,
  "imports": [],
  "local_constants": [],
  "code": "model Session {\n  id          String @id\n  userId      String\n  accessToken String @db.VarChar(512)\n}",
  "related_evidence": ["src/auth.ts:6"],
  "invariants": {
    "target_algorithm": "ML-DSA-65",
    "forbidden_identifiers": ["Kyber512", "Kyber768", "Kyber1024", "Dilithium2", "Dilithium3", "Dilithium5", "SPHINCS+", "Falcon-512"],
    "preserve_classical_fallback": true,
    "byte_budget_constraints": {
      "kind": "schema_column",
      "projected_bytes": 4750,
      "limit_bytes": 512,
      "required_min_bytes": 4750
    },
    "target_api_hint": "Widen Session.accessToken to unbounded Text (@db.Text / TEXT) before storing ML-DSA-65 JWTs (~4,750 chars)."
  },
  "metrics": {
    "full_file_bytes": 168,
    "slice_bytes": 104,
    "estimated_full_tokens": 42,
    "estimated_slice_tokens": 26,
    "reduction_pct": 38.1
  }
}
```

Token estimation uses deterministic `bytes.div_ceil(4)` (`(bytes + 3) / 4`), and `reduction_pct` is rounded to 1 decimal place (`((full - slice) as f64 / full as f64 * 1000.0).round() / 10.0`).

---

## 7. CLI Contract (`lookapqc-cli`)

Phase 1 `scan` and `init` commands remain 100% unchanged. Phase 2 adds three subcommands sharing `--policy`, `--target-dsa`, `--config`, and `--max-file-bytes`:

1. **`lookapqc plan [PATH]`** (default `.`)
   - `--format <terminal|json>` (default `terminal`)
   - `--out <PATH>` (optional file output, symlink-safe)
   - Exit codes: `0` success, `2` usage/config/IO error.
2. **`lookapqc codemod [PATH]`** (default `.`)
   - `--dry-run` (default behavior; explicit flag accepted)
   - `--apply` (mutates eligible files atomically; mutually exclusive with `--dry-run`)
   - `--only <ID,...>` (comma-separated `f-0001` or `p-0001` IDs)
   - `--verify-tools` (run optional external `gofmt`/`sshd`/`nginx` checks when installed)
   - `--format <terminal|json>` (default `terminal`)
   - Exit codes: `0` success (whether patches applied, dry-run diff produced, or skipped safely), `2` config/symlink/overlap/verification/IO error.
3. **`lookapqc slice [PATH]`** (default `.`)
   - `--finding <ID>` (extract slice for a single `finding_id`, e.g., `f-0001`)
   - `--all-agent-refactors` (extract slices for all `AgentRefactor` + `ImmediateHygiene` findings; mutually exclusive with `--finding`)
   - `--format <terminal|json>` (default `terminal`)
   - Exit codes: `0` success, `2` missing `finding_id`, usage, config, or IO error.

---

## 8. Error Handling, Security Invariants & Verification Strategy

### 8.1 Error Model (`RemediateError`)

```rust
#[derive(Debug, Error)]
pub enum RemediateError {
    #[error(transparent)]
    Core(#[from] CoreError),
    #[error("finding `{id}` not found in scan report")]
    FindingNotFound { id: String },
    #[error("overlapping edits detected in `{path}`")]
    OverlappingEdits { path: String },
    #[error("refusing path `{path}` outside repository root")]
    PathEscape { path: String },
    #[error("refusing symlink target `{path}`")]
    SymlinkRefused { path: String },
    #[error("post-patch verification failed for `{path}`: {reason}")]
    VerificationFailed { path: String, reason: String },
    #[error("I/O error on `{path}`: {source}")]
    Io { path: PathBuf, #[source] source: std::io::Error },
}
```

### 8.2 Verification Matrix

1. **Unit Tests (`lookapqc-codemod`):**
   - `planner`: bucket ordering, `unblocks` cross-references, supplier grouping for `ExternalBlockers`.
   - `patch`: multi-edit reverse splice, overlap rejection, UTF-8 boundary check, unified diff format, symlink refusal, path escape refusal.
   - `codemod`: Nginx `ssl_ecdh_curve`, `ssl_protocols`, `large_client_header_buffers` (`4 4k -> 4 16k` for `ML-DSA-65`), OpenSSH `KexAlgorithms` (and `-mlkem*` refusal), Go `CurvePreferences` with custom package alias `mytls` preserving comments, Layer-1 `VerificationFailed` aborting before disk touch.
   - `slicer`: multi-function TS/Go/Python files asserting `reduction_pct >= 50.0%` and exact referenced import/constant extraction; `.key` private key redaction test verifying zero secret bytes in `RefactorSlice`.
2. **New Fixture + End-to-End Integration Suite (`crates/lookapqc-codemod/tests/remediation_integration.rs`):**
   - Add `fixtures/openssh-pinned/` (`Dockerfile` Alpine 3.22 + `sshd_config` pinning `KexAlgorithms curve25519-sha256`).
   - Run end-to-end tests on temporary copies (`tempfile`) of all 6 fixtures:
     - `nginx-old-openssl`: `codemod --apply` skips safely (`skipped_unsafe`), file untouched.
     - `nginx-modern-pinned`: `codemod --apply` updates `ssl_ecdh_curve`, re-scan removes `LPQC003`.
     - `go-tls-pin-and-draft`: `codemod --apply` updates `CurvePreferences` (`LPQC003` resolved), `Kyber768` (`LPQC001`) routes to `slice`.
     - `fullstack-jwt-overflow`: `codemod --apply` updates `large_client_header_buffers 4 4k -> 4 16k` (`LPQC011` resolved), leaves `prisma/schema.prisma` untouched (`LPQC012` in `AgentRefactor` + `slice`), keeps `jsonwebtoken` in `ExternalBlockers`.
     - `openssh-pinned`: `codemod --apply` prepends `mlkem768x25519-sha256,`, re-scan removes `LPQC005`.
     - `python-crypto-and-certs`: `plan` places 3-cert IW10 and `PyJWT` in `ExternalBlockers`, `ctx.set_ecdh_curve` in `RuntimeUpgradeRequired`/`UnknownRuntime`.
3. **Determinism & Quality Gate:**
   - Assert byte-for-byte identical outputs across two consecutive runs of `plan`, `codemod --dry-run`, and `slice`.
   - CLI integration tests for `lookapqc plan`, `lookapqc codemod --dry-run`/`--apply`, and `lookapqc slice`.
   - `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and `codex-reviewer` pass before completion.
