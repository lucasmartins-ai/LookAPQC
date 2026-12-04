# LookAPQC Roadmap

LookAPQC is built in three focused phases. Each phase produces an independently verifiable deliverable with explicit scope boundaries.

## Phase 1 — Core Pre-flight & Blast-Radius Guardrail (CLI)

**Goal:** Deliver a zero-C-dependency, deterministic Rust CLI (`lookapqc`) that exposes classical pins sabotaging PQC defaults, legacy runtimes, byte-budget overflows, and external blockers across code, infra, certs, and schemas.

- **Scope:**
  - Cargo workspace (`lookapqc-core` + `lookapqc-cli`) with `scan` and `init` commands.
  - Extractors: `Dockerfile`, `nginx.conf`, `sshd_config`, `.pem`/`.crt`/`.key`/`.pub`, lockfiles/manifests (`package.json`, `package-lock.json`, `pnpm-lock.yaml`, `go.mod`, `Cargo.toml`, `pyproject.toml`, `requirements.txt`), SQL/Prisma/Drizzle schemas, and `tree-sitter` AST (TS/JS, Go, Python).
  - Engines: `runtime_pin` compatibility resolver, `blast_radius` byte-budget engine (`ClientHello` MSS/MTU/QUIC, X.509 IW10, HTTP header buffers, DB columns), and `policy_risk` (`ncsc-2028`, `dora`, `nist-8547`, opt-in Mosca, rules `LPQC001`–`LPQC012`).
  - Renderers: `terminal`, CycloneDX 1.7 CBOM (`cyclonedx`), Agent Compact JSON `1.0` (`agent-json`), and SARIF 2.1.0 (`sarif`) with multi-output flags (`--out-cbom`, `--out-sarif`, `--out-json`).
- **Exit Criteria:**
  - `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` pass cleanly.
  - All 5 synthetic fixture repositories produce expected cross-file findings and `safe_to_codemod` flags.
  - Two consecutive parallel scans produce byte-identical outputs across all JSON/SARIF/terminal formats.
  - Zero private-key material leaks into any output or diagnostic.
- **Non-Goals:** No automated file edits, no MCP server, no live network TLS probes.

## Phase 2 — Runtime-Gated Remediation & Refactor Slicing (Implemented)

**Goal:** Enable deterministic, runtime-safe infrastructure remediation and minimal-token AST slicing for AI coding agents.

- **Scope (Delivered in `lookapqc-codemod` + `lookapqc-cli`):**
  - `plan` (`build_plan`): maps each `Finding` to NIST/RFC targets (`X25519MLKEM768`, `ML-DSA-*`, `SLH-DSA-*`), classifies `ExternalBlocker` items into supplier-readiness reports, and separates safe deterministic codemods from `AgentRefactor` items (`LPQC012` schema sizing, Go RSA signing, etc.).
  - `codemod` (`run_codemod`): deterministic surgical `TextEdit` transformations for Nginx, OpenSSH, and Go `tls.Config` pins — **strictly gated** by Phase 1 `safe_to_codemod == true`, dry-run by default (`--apply`), verified in memory via `scan_repo_with_overrides` before atomic anti-symlink disk writes (plus optional `--verify-tools` `nginx -t` / `sshd -T` checks).
  - `slice` (`extract_slice` / `extract_all_agent_slices`): extracts minimal enclosing AST/block slices, required cryptographic invariants, private-key redactions, and token reduction metrics for application code and schemas where AI agent reasoning is needed.
- **Exit Criteria:**
  - Verified across 6 synthetic fixture repositories (`nginx-pinned`, `openssh-pinned`, `jwt-ephemeral`, `go-tls-custom`, `sql-schema-bloat`, `postgres-mldsa-runtime`) with byte-deterministic outputs and runtime-safety refusal checks.

## Phase 3 — Local MCP Server & `verify_sandbox`

**Goal:** Expose all five primitives (`scan_cbom`, `plan_migration`, `apply_codemod`, `get_refactor_slice`, `verify_sandbox`) over Model Context Protocol (`stdio`) and enforce pre-PR cryptographic verification.

- **Scope:**
  - `crates/lookapqc-mcp`: local `stdio` MCP server wrapping `lookapqc-core`.
  - `verify_sandbox`: pre-commit/pre-PR verification gate that blocks obsolete draft names (`Kyber*`, `Dilithium*`), prevents algorithm downgrades, re-runs byte-budget checks after edits, and optionally performs hybrid PQC TLS handshake probes (`rustls` / `aws-lc-rs`) against staging endpoints to catch middlebox MTU/fragmentation drops.
  - Expanded extractor pack (Envoy, Terraform/HCL, Caddy) prioritized by real-world demand.
- **Exit Criteria:**
  - End-to-end agent benchmark across open-source repositories measuring fix pass rate, prevented draft/downgrade hallucinations, and token savings vs. baseline agent runs.

## Beyond MVP (Commercial / Pro Horizon)

- Fleet multi-repository orchestration (GitHub App / GitLab CI PR automation).
- Active production endpoint & WAF/middlebox probing for assets outside Git.
- Signed compliance evidence bundles mapped to NCSC 2028, DORA RTS, and NIST IR 8547.
- Custom enterprise policy packs and third-party vendor readiness tracking.
