# AGENTS.md — Operational Contract for LookAPQC

This file defines the working contract for AI coding agents and human contributors working in `LookAPQC`.

## 1. Project Overview & Lifecycle Status

- **Product:** LookAPQC — a local-first, deterministic Rust **Pre-flight & Blast-Radius Guardrail** for Post-Quantum Cryptography (PQC) readiness (Open-Core, Apache-2.0 core).
- **Current Status:** Phases 1–3 implemented (`lookapqc-core` + `lookapqc-codemod` + `lookapqc-verify` + `lookapqc-mcp` + `lookapqc-cli`, rules `LPQC001`–`LPQC013`, `ServiceScope` monorepo & multi-stage correlation, `GODEBUG=tlsmlkem=0` guard, RFC 6265 4 KB cookie check, `--cbom-spec 1.6|1.7`, migration planner, runtime-gated codemods, minimal-token AST/block slicer, `verify_sandbox` + hybrid PQC TLS probe, `stdio` MCP server, 9 synthetic fixture repositories).
- **Language Policy:** All source code, documentation, comments, identifiers, fixtures, and commit messages MUST be in **English**. Never add `Co-Authored-By` or AI/agent attribution trailers.

## 2. Workspace Layout

```text
LookAPQC/
├── Cargo.toml                  # Workspace root (edition = "2024", rust-version = "1.89")
├── Cargo.lock                  # Committed for deterministic CLI builds
├── crates/
│   ├── lookapqc-core/          # Pure read-only analysis engine (zero-C, no terminal I/O, no exit codes)
│   ├── lookapqc-codemod/       # Migration planner, runtime-gated codemod engine, and AST slicer (zero-C)
│   ├── lookapqc-verify/        # verify_sandbox static/baseline gates + optional hybrid PQC TLS probe
│   ├── lookapqc-mcp/           # Confined stdio JSON-RPC 2.0 MCP server wrapping all 5 primitives
│   └── lookapqc-cli/           # clap CLI binary (`lookapqc`)
├── fixtures/                   # Synthetic test repositories & golden contract files
└── docs/superpowers/specs/     # Approved design specifications
```

## 3. Standard Verification Commands

Once the Rust workspace is scaffolded, every code change MUST pass all three checks cleanly before claiming completion:

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo check -p lookapqc-verify --no-default-features
```

Before committing code or configuration changes, also run the required code review workflow if applicable to the active harness.

## 4. Non-Negotiable Engineering Invariants

1. **Pure Core Separation:** `lookapqc-core` MUST NEVER print to stdout/stderr or call `std::process::exit`. All I/O framing and exit codes (`0` clean, `1` fail-on gate triggered, `2` usage/config/IO error) belong strictly to `lookapqc-cli`.
2. **Secret Handling:** Files matching `.key` or PEM blocks matching `BEGIN * PRIVATE KEY` MUST NEVER have raw key bytes, base64 bodies, or PEM payload snippets copied into `FactStore`, `ScanDiagnostic`, logs, or any rendered report. Record metadata only (algorithm, key bits, `SourceSpan`).
3. **Byte-for-Byte Determinism:**
   - Extract in parallel (`rayon`), then sort all facts, findings, and diagnostics canonically by `(path_posix, start_line, end_line, rule_id, id)`.
   - Normalize all emitted paths to repo-relative POSIX `/` separators.
   - Omit wall-clock timestamps by default (enabled only with `--timestamp`) and derive CycloneDX `serialNumber` as a deterministic UUIDv5 over the canonical report digest.
4. **Zero Panics on Untrusted Inputs:** Never use `.unwrap()` or `.expect()` on repository files, non-UTF-8 paths, malformed SQL/AST, corrupt PEM/DER, or invalid proxy configs. Isolate per-file errors into `ScanDiagnostic`.
5. **Safe Traversal:** Keep `follow_links(false)` enabled by default, skip binary files (NUL byte check), and enforce `--max-file-bytes` (default `2_097_152` B; `524_288` B for PEM/cert).
6. **Zero C/C++ Crypto Toolchain in Phase 1:** Do not introduce `aws-lc-rs`, CMake, or system OpenSSL dependencies in Phase 1. Keep Phase 1 pure Rust plus embedded `tree-sitter` grammars.
7. **Honest Classification & Mosca Policy:**
   - Never inflate ephemeral token signing (`ForgeLaterEphemeral`) as `HndlConfidentiality`.
   - Never compute Mosca (`x + y > z`) unless `data_retention_years` is explicitly declared in `lookapqc.toml`.
   - Set `safe_to_codemod = true` ONLY for `BlockedByPin` with positively confirmed compatible runtime (`Exact` or `InferredFromBaseImage`).

## 5. Extension Checklists

### Adding a New Extractor
1. Define or reuse typed facts in `crates/lookapqc-core/src/model/` anchored to `SourceSpan`. Never emit raw `Finding`s from an extractor.
2. Implement the extractor under `crates/lookapqc-core/src/extractors/` and wire it into `extractors/mod.rs`.
3. Enforce size limits, NUL-byte/encoding safety, and private-key redaction invariants.
4. Add unit tests covering positive matches, zero-false-positive negative cases, and malformed input isolation (`ScanDiagnostic`).
5. Update `ARCHITECTURE.md` and `CHANGELOG.md` (`[Unreleased]`).

### Adding a New Rule (`LPQC0xx`)
1. Assign the next sequential stable ID (`LPQC014+`; never renumber `LPQC001`–`LPQC013`).
2. Implement the correlation logic in the appropriate engine (`runtime_pin.rs`, `blast_radius.rs`, or `policy_risk.rs`).
3. Map `ThreatClass`, `ReadinessStatus`, and per-profile severity (`ncsc-2028`, `dora`, `nist-8547`).
4. Register the rule metadata in SARIF 2.1.0 (`renderers/sarif.rs`) and verify `agent-json`, `cyclonedx`, and `terminal` rendering.
5. Add an integration test or fixture assertion and document the rule in `CHANGELOG.md`.

### Adding a New Output Renderer
1. Implement `Renderer` under `crates/lookapqc-core/src/renderers/`.
2. Guarantee deterministic ordering and verify zero private-key leakage.
3. Wire the format into `lookapqc-cli` (`--format` or `--out-*` flag) and add contract + parallel-determinism tests.

## 6. CLI & MCP Contract Reference (Phases 1–3)

- Subcommands (`lookapqc`):
  - `lookapqc scan [PATH]` (default `.`) — pre-flight analysis and CBOM/SARIF/JSON reporting.
  - `lookapqc init` — scaffold starter `lookapqc.toml`.
  - `lookapqc plan [PATH]` — bucketized PQC migration plan (`--format <terminal|json>`).
  - `lookapqc codemod [PATH]` — runtime-gated surgical PQC remediation (dry-run by default; `--apply`, `--verify-tools`, `--only <ID,...>`).
  - `lookapqc slice [PATH] --finding <ID>` / `--all-agent-refactors` — extract minimal-token refactor context slices (`--format <terminal|json>`).
  - `lookapqc verify [PATH]` — pre-PR `verify_sandbox` gate (`--baseline <GIT_REF>`, `--changed <REL_PATH>`, `--verify-tools`, `--probe <HOST[:PORT]>`, `--allow-network-probe`, `--allow-probe-host <HOST>`, `--allow-loopback-probe`, `--format <terminal|json>`).
- MCP server (`lookapqc-mcp`):
  - Flags: `--workspace-root <DIR>` (confined canonical non-symlink root), `--allow-apply`, `--allow-network-probe`, `--allow-probe-host <HOST>`, `--probe-timeout-ms <MS>`.
  - Tools: `scan_cbom`, `plan_migration`, `apply_codemod`, `get_refactor_slice`, `verify_sandbox`. Loopback probing is always disabled in MCP mode.
- Key flags (`scan` / shared): `--format <terminal|agent-json|cyclonedx|sarif>`, `--cbom-spec <1.6|1.7>`, `--out-cbom <path>`, `--out-sarif <path>`, `--out-json <path>`, `--policy <ncsc-2028|dora|nist-8547>`, `--target-dsa <ml-dsa-44|ml-dsa-65|ml-dsa-87>`, `--fail-on <none|low|medium|high|critical|blocker>`, `--config <path>`, `--max-file-bytes <N>`, `--timestamp`.
- Exit codes: `0` (pass), `1` (`--fail-on` threshold violated, or `verify`/`codemod` verification/safety refusal), `2` (CLI/config/SSRF-policy/IO error).
- Phase 2–3 invariants: `lookapqc-core` & `lookapqc-codemod` remain zero-C (`lookapqc-core` read-only); `lookapqc-codemod` uses atomic anti-symlink writes and Layer-1 in-memory verification; `lookapqc-verify` isolates `rustls`/`aws-lc-rs` behind feature `live-tls-probe` with strict SSRF checks and blocks `SizeOverflow` without blocking `SizeAdvisory`.

## 7. Documentation Maintenance

Keep `README.md`, `ARCHITECTURE.md`, `ROADMAP.md`, and `CHANGELOG.md` synchronized whenever public CLI flags, rule IDs, or phase milestones change.
