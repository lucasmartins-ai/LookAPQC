# LookAPQC Roadmap

LookAPQC was built in three focused phases (0.1.0–0.2.0) and now grows in language waves (0.3.0–0.5.0). Each phase or wave produces an independently verifiable deliverable with explicit scope boundaries.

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

## Phase 3 — Local MCP Server, `verify_sandbox` & Expanded Extractors (Implemented)

**Goal:** Expose all five primitives (`scan_cbom`, `plan_migration`, `apply_codemod`, `get_refactor_slice`, `verify_sandbox`) over Model Context Protocol (`stdio`) and enforce pre-PR cryptographic verification.

- **Scope (Delivered in `lookapqc-core` + `lookapqc-verify` + `lookapqc-mcp` + `lookapqc-cli`):**
  - `crates/lookapqc-verify`: `verify_sandbox` gate blocking obsolete drafts (`Kyber*`/`Dilithium*`/`X25519Kyber768Draft00`), algorithm downgrades, `SizeOverflow` byte-budget regressions (without blocking `SizeAdvisory`), parse/runtime incompatibilities, and private-key leaks against clean read-only `git archive` snapshots, plus an optional live hybrid PQC TLS 1.3 probe (`rustls` + `aws-lc-rs` behind `live-tls-probe`) with strict SSRF allowlists and synthetic middlebox MTU drop detection.
  - `crates/lookapqc-mcp`: synchronous NDJSON `stdio` MCP server enforcing `--workspace-root` confinement and explicit `--allow-apply` / `--allow-network-probe` / `--allow-probe-host` opt-ins.
  - Expanded pure-Rust extractors and block slicers for Envoy (`envoy.yaml`), Caddy (`Caddyfile`), and Terraform/HCL (`*.tf`).
  - CLI `lookapqc verify` subcommand and 3 new fixtures (`envoy-pinned-and-draft`, `terraform-aws-alb`, `caddy-pinned`).
- **Exit Criteria:**
  - Deterministic offline test suite + reproducible benchmark harness (`agent_benchmark.rs`) verified across all 9 fixture repositories (token reduction, 100% adversarial draft/downgrade/overflow/runtime catch rate, automated codemod + verify happy path, and live in-process `X25519MLKEM768` / `MiddleboxMtuDrop` handshake tests).

## Language Expansion Waves

Every wave answers *"what breaks when I actually replace this algorithm?"* for its ecosystems: crypto API discovery mapped onto the existing rules `LPQC001`–`LPQC013` (no new rule IDs), blast-radius surfaces (ORM columns, app-server header limits, cookies), runtime gates read from the versioned compatibility database, runtime-gated `LPQC003` codemods, and minimal-token slices. Signature-algorithm and schema-widening edits stay agent refactors. Design: [`docs/superpowers/specs/2026-12-04-lookapqc-language-expansion-design.md`](./docs/superpowers/specs/2026-12-04-lookapqc-language-expansion-design.md).

### Wave 1 — `0.3.0`: Compatibility DB, JVM & .NET (Implemented, open-source launch)

- **Scope:**
  - Versioned compatibility database (`compat/*.toml`, primary source + `last_verified` per entry, `[compat] db_dir` override, `compat_db_version` in every report).
  - Per-ecosystem `KexOwner` resolution (`Jsse` with the JDK 27 boundary, `BouncyCastle`, `DotNetOs`) and `RuntimeConfidence::InferredFromBuildTarget`.
  - Java, Kotlin, Scala and C# AST extractors; Maven/Gradle/sbt and .NET manifests; JDK and `mcr.microsoft.com/dotnet` images; Spring Boot and Kestrel header limits; JPA and EF Core columns.
  - Codemods for JSSE named groups and protocol caps, Dockerfile `-Djdk.tls.namedGroups`, and C# `EnabledSslProtocols`; Java/Kotlin/Scala/C# slicer; JWT library ML-DSA status in the plan.
- **Exit Criteria (met):**
  - 12 fixtures (`java-spring-jwt-jpa`, `jvm-kotlin-scala-pinned`, `dotnet-kestrel-efcore` added) with golden snapshots in all four renderers, byte-identical parallel scans, and zero private-key leakage.
  - 6/6 codemod happy paths and 6/6 adversarial mutations in the `verify_sandbox` benchmark.
  - Release binary measured and recorded (`lookapqc` 36,985,984 B on macOS arm64; revisit above ~40 MB). [`scripts/benchmark.py`](./scripts/benchmark.py) reproduces the `0.3.0` measurements; results in [`docs/benchmarks.md`](./docs/benchmarks.md).

### Wave 2 — `0.4.0`: C/C++ & Rust

- **C/C++:** OpenSSL API family (OpenSSL, LibreSSL, BoringSSL, AWS-LC `SSL_CTX_*`) under `KexOwner::OpenSsl`; fixed-size signature/key buffers passed to `EVP_DigestSign`/`ECDSA_sign`/`RSA_sign`; codemods for `SSL_CTX_set1_groups_list` and `SSL_CTX_set_max_proto_version`.
- **Rust:** `rustls` with `aws-lc-rs` / `ring` providers (`KexOwner::RustlsAwsLc` / `RustlsRing`) and the `openssl` crate; Diesel `Varchar` columns, hyper/axum header limits; codemods for rustls key-exchange group lists plus provider feature advice.
- Wave-2 fixtures and a binary-size check against the ~40 MB threshold (four more grammars).

### Wave 3 — `0.5.0`: PHP & Ruby (commercial launch)

- **PHP:** `KexOwner::OpenSsl`; Laravel `$table->string()` (default 255), Doctrine `Column(length)`, `setcookie`; codemods for stream-context `ecdh_curve`.
- **Ruby:** `KexOwner::OpenSsl`; Rails cookie store 4 KB (`CookieOverflow`), ActiveRecord `limit:` (adapter-dependent, advisory); codemods for `SSLContext#ecdh_curves=`.
- wolfSSL and mbedTLS are deferred past `0.5.0`.

## Commercial / Pro Horizon (after 0.5.0)

- Fleet multi-repository orchestration (GitHub App / GitLab CI PR automation).
- Active production endpoint & WAF/middlebox probing for assets outside Git.
- Signed compliance evidence bundles mapped to NCSC 2028, DORA RTS, and NIST IR 8547.
- Custom enterprise policy packs and third-party vendor readiness tracking.
