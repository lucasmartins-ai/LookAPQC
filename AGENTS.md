# AGENTS.md — Operational Contract for LookAPQC

This file defines the working contract for AI coding agents and human contributors working in `LookAPQC`.

## 1. Project Overview & Lifecycle Status

- **Product:** LookAPQC — a local-first, deterministic Rust **Pre-flight & Blast-Radius Guardrail** for Post-Quantum Cryptography (PQC) readiness (Open-Core, Apache-2.0 core).
- **Current Status:** `0.3.0` — Phases 1–3 plus language-expansion wave 1 implemented (`lookapqc-core` + `lookapqc-codemod` + `lookapqc-verify` + `lookapqc-mcp` + `lookapqc-cli`, rules `LPQC001`–`LPQC013`, versioned compatibility database `compat/*.toml`, per-ecosystem `KexOwner` resolution, `ServiceScope` monorepo & multi-stage correlation, `GODEBUG=tlsmlkem=0` guard, RFC 6265 4 KB cookie check, `--cbom-spec 1.6|1.7`, migration planner, runtime-gated codemods (nginx, OpenSSH, Go, JSSE, Dockerfile JVM options, C#), minimal-token AST/block slicer, `verify_sandbox` + hybrid PQC TLS probe, `stdio` MCP server, AST coverage for TypeScript/JavaScript, Go, Python, Java, Kotlin, Scala and C#, 12 synthetic fixture repositories). Next: wave 2 (`0.4.0`, C/C++ and Rust), wave 3 (`0.5.0`, PHP and Ruby); see `ROADMAP.md`.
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
├── compat/                     # Versioned compatibility database (*.toml, embedded via include_str!)
├── fixtures/                   # 12 synthetic test repositories
├── scripts/benchmark.py        # Reproduces the README measurements (stdlib Python)
├── crates/lookapqc-core/tests/golden/  # Golden snapshots (LOOKAPQC_BLESS=1 regenerates)
├── docs/benchmarks.md          # Benchmark method and recorded results
└── docs/superpowers/           # Approved design specifications (specs/) and implementation plans (plans/)
```

## 3. Standard Verification Commands

Once the Rust workspace is scaffolded, every code change MUST pass all four checks cleanly before claiming completion:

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
   - Set `safe_to_codemod = true` ONLY for `BlockedByPin` with positively confirmed compatible runtime (`Exact` or `InferredFromBaseImage`). `InferredFromBuildTarget` (Maven/Gradle/sbt release, `.java-version`, `<TargetFramework>`) may report `Compatible` but never sets it.
8. **Sourced Compatibility Boundaries:** Every runtime boundary lives in `compat/*.toml` with a primary `source` URL and `last_verified` date. Never hardcode a version threshold in an engine, and never ship a boundary no primary source confirms (omit it so the owner resolves `Unknown`).
9. **No New Rule IDs per Language:** New ecosystems map their facts onto `LPQC001`–`LPQC013`.

## 5. Extension Checklists

### Adding a New Extractor
1. Define or reuse typed facts in `crates/lookapqc-core/src/model/` anchored to `SourceSpan`. Never emit raw `Finding`s from an extractor. Append new enum variants (never reorder) so existing outputs keep their order.
2. Classify the file in `walker.rs` (`FileKind`), implement the extractor under `crates/lookapqc-core/src/extractors/` (`manifests/` for dependency/build files, `app_config.rs` for framework configs, `ast/` for source), and wire it into `extractors/mod.rs`.
   - Current `FileKind`s include `Java` (`.java`), `Kotlin` (`.kt`, `.kts` except `build.gradle.kts`/`settings.gradle.kts`), `Scala` (`.scala`, `.sc`), `CSharp` (`.cs`), `AppConfig` (`application*.properties|yml|yaml`, `appsettings*.json`) and `RuntimeManifest` (`pom.xml`, `build.gradle(.kts)`, `settings.gradle(.kts)`, `build.sbt`, `*.csproj`, `Directory.Packages.props`, `Directory.Build.props`, `global.json`, `packages.lock.json`, `.java-version`, `.sdkmanrc`, `.tool-versions`, plus the npm/Python/Go/Cargo manifests).
   - The walker skips `node_modules`, `.venv`, `__pycache__`, `.next`, `.nuxt`, `target`, `.gradle`, `build`, `bin` and `obj` by default; `.lookapqcignore` negation re-includes them.
   - Map the new facts onto existing rules and document the mapping per language in `README.md` (see the JVM & .NET table).
3. Enforce size limits, NUL-byte/encoding safety, and private-key redaction invariants.
4. Add unit tests covering positive matches, zero-false-positive negative cases, and malformed input isolation (`ScanDiagnostic`).
5. Re-bless golden snapshots only for intentional output changes (`LOOKAPQC_BLESS=1 cargo test -p lookapqc-core --test golden_outputs`) and review the diff.
6. Update `ARCHITECTURE.md` and `CHANGELOG.md` (`[Unreleased]`).

### Adding or Updating a Compatibility Entry
1. Edit the owner's file under `compat/` (`jdk.toml`, `dotnet.toml`, `base-images.toml`, `app-servers.toml`, `orm-defaults.toml`, `jwt-libraries.toml`, …) with `id`, `owner`, the boundary or default, `source` (primary, `https`) and `last_verified`.
2. Keep one boundary per `(owner, component)` and bump `db_version` consistently across files; the loader rejects anything else.
3. Add a test proving the verdict changes with the boundary, then re-bless goldens if `compat_db_version` changes.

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

## 6. CLI & MCP Contract Reference (0.3.0)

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
- Config: `lookapqc.toml` `[compat] db_dir = "<dir>"` merges `*.toml` entries over the embedded compatibility database by `id` (symlinks and invalid files refused; in MCP mode it must sit inside `--workspace-root`).
- Output schema: `agent-json` `schema_version` `1.1` (adds `compat_db_version`, `compat_db_overridden`).
- Exit codes: `0` (pass), `1` (`--fail-on` threshold violated, or `verify`/`codemod` verification/safety refusal), `2` (CLI/config/SSRF-policy/IO error).
- Phase 2–3 invariants: `lookapqc-core` & `lookapqc-codemod` remain zero-C (`lookapqc-core` read-only); `lookapqc-codemod` uses atomic anti-symlink writes and Layer-1 in-memory verification; `lookapqc-verify` isolates `rustls`/`aws-lc-rs` behind feature `live-tls-probe` with strict SSRF checks and blocks `SizeOverflow` without blocking `SizeAdvisory`.
- Wave-1 invariants: edited Java/Kotlin/Scala/C# files must re-parse with zero tree-sitter error nodes before Layer-1 verification and any write; Layer-1 refuses a patch that adds a finding of any rule to a patched file (new `size_advisory` findings are tolerated); signature-algorithm and schema-widening changes are never codemods (agent refactor + slice).

## 7. Documentation Maintenance

Keep `README.md`, `ARCHITECTURE.md`, `ROADMAP.md`, `CHANGELOG.md`, and this file synchronized whenever public CLI flags, rule IDs, language coverage, compatibility boundaries, or phase/wave milestones change.
