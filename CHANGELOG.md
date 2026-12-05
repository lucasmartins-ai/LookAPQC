# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Versioned compatibility database (`compat/*.toml`, embedded with `include_str!`): every runtime boundary and base-image OpenSSL mapping now carries a primary `source` URL and a `last_verified` date. `runtime_pin` reads OpenSSL 3.5, Go 1.24, OpenSSH 9.9, Envoy 1.33 and Caddy 2.10 from it instead of hardcoded values (findings unchanged).
- `[compat] db_dir` in `lookapqc.toml`: a directory of `*.toml` files merged over the embedded database by `id`. Symlinks, invalid files and (in MCP mode) directories outside `--workspace-root` are refused; the CLI exits `2`.
- Report metadata: `compat_db_version` and `compat_db_overridden` in `agent-json`, CycloneDX `metadata.properties` (`lookapqc:compat_db_version`, `lookapqc:compat_db_overridden`) and SARIF `runs[].properties` (`compatDbVersion`, `compatDbOverridden`).
- `lookapqc plan` / MCP `plan_migration`: `LPQC007` supplier blockers for a JWT library listed in `compat/jwt-libraries.toml` (jjwt, auth0 java-jwt, Microsoft.IdentityModel) append its RFC 9964 (ML-DSA) status, entry id, verification date and source to `governance_action`. The status comes from the same database the scan used (including a `[compat] db_dir` override); libraries without an entry keep the previous text.
- `lookapqc codemod` / MCP `apply_codemod`: runtime-gated `LPQC003` codemod for Java, Kotlin and Scala JSSE pins. It prepends `X25519MLKEM768` to a literal `setNamedGroups` array (Kotlin `namedGroups = arrayOf(...)` too) and to a literal `System.setProperty("jdk.tls.namedGroups", ...)` value, appends `"TLSv1.3"` to a literal `setProtocols` / `setEnabledProtocols` list capped at TLS 1.2, and turns `SSLContext.getInstance("TLSv1.2")` into `"TLS"`. It runs only when the runtime is confirmed (`Exact` or `InferredFromBaseImage`); constants, non-literal arrays, interpolated strings, syntax errors and other APIs are refused with a reason that points to `lookapqc slice`.
- `lookapqc codemod` / MCP `apply_codemod`: runtime-gated `LPQC003` codemod for `-Djdk.tls.namedGroups=` in a Dockerfile `ENV` (`JAVA_TOOL_OPTIONS`, `JAVA_OPTS`, `JDK_JAVA_OPTIONS`), `ENTRYPOINT` or `CMD`. It inserts `X25519MLKEM768,` inside the existing value, so shell quoting, exec-form JSON quoting and `\` continuations stay as they were. Pins in a non-final stage (including one a `FROM <alias>` stage inherits), build variables, repeated options and a non-default `# escape=` directive are refused.
- `lookapqc codemod` / MCP `apply_codemod`: runtime-gated `LPQC003` codemod for C# `EnabledSslProtocols = SslProtocols.Tls12` (statement or object initializer, qualified, fully qualified, aliased or `using static`). It ORs in `Tls13` with the same qualifier. Masks that already include `Tls13`, non-literal or compound (`&=`) assignments, `SslProtocols` / `ServicePointManager.SecurityProtocol` pins and `CipherSuitesPolicy` are refused; `CipherSuitesPolicy` needs an agent refactor.
- `lookapqc codemod`: an edited Java, Kotlin, Scala or C# file must re-parse with zero tree-sitter error nodes before Layer-1 verification, Layer-2 tool checks and any disk write; otherwise the run fails with `VerificationFailed` and nothing is written.
- `lookapqc slice`: Java, Kotlin, Scala and C# findings slice to the enclosing method (fallback: the enclosing type) plus the imports/usings it references (wildcard, namespace and `using static` directives are always kept) and the immutable fields it uses (`final`, `const`/`readonly`, `val`); files embedding a private key stay fully redacted.
- `lookapqc plan`: Java, Kotlin, Scala and C# sources count as source code, so JVM/.NET signature migrations (`LPQC008`) become slice-ready `agent_refactor` steps instead of external blockers (`build.gradle.kts`/`settings.gradle.kts` stay manifests); runtime-confirmed C# key-exchange pins (`CipherSuitesPolicy`, `ECDiffieHellman.Create`, `ECDiffieHellmanCng`) are routed to `agent_refactor`, while `EnabledSslProtocols` caps stay `auto_codemod`. JPA/EF Core column widening (`LPQC012`) and JWT header/cookie overflow (`LPQC011`/`LPQC013`) are covered by end-to-end plan tests.

### Changed
- `agent-json` `schema_version` is now `1.1` (adds the two compatibility-database fields; nothing removed).
- `LPQC011` budgets a JWT against the smallest request-header limit among nginx, Envoy, Spring Boot and Kestrel in its `ServiceScope` (previously nginx, then Envoy, by precedence). Without an explicit limit, the Spring Boot (8,192 B) and Kestrel (32,768 B) defaults come from `compat/app-servers.toml`, and only when Spring Boot or ASP.NET Core is a dependency in that scope; a Spring limit set only through `${...}` placeholders is unknown statically, so the default is still budgeted (profiles that leave it unset use it) and the action says the limit comes from a placeholder. The action names the hop that binds: Envoy's `max_request_headers_kb` when Envoy is the smallest limit (previously the nginx wording), and the Spring property that set the limit, including the pre-3.0 `server.max-http-header-size`. `LPQC012` and `LPQC013` now have test coverage for JPA/EF Core columns and JVM/.NET cookie setters.

### Fixed
- `lookapqc codemod` / MCP `apply_codemod`: Layer-1 verification refuses a patch that adds a finding of any rule to a file it patches, not only one that leaves a targeted finding in place. Each patched file is compared before and after by rule and the text of the finding's lines, counting repeats; a finding on a line the patch rewrote (such as the `LPQC009` ClientHello advisory on a named-groups line) still matches when the same edit rewrote both lines and its rule and algorithm are unchanged. A new advisory size finding (`size_advisory`, such as the `LPQC009` advisory that appears once a `TLSv1.2` pin is lifted) is tolerated, as in `verify`; a new `size_overflow` finding, including one that replaces an advisory, is not. The run fails with `VerificationFailed` before any disk write.

## [0.2.0] - 2026-12-04

### Added
- `ServiceScope` monorepo boundary resolution (`crates/lookapqc-core/src/engines/scope.rs` + optional `[[services]]` glob rules in `lookapqc.toml`), preventing cross-service runtime/proxy/schema bleeding and enforcing strict final-stage Docker evaluation for OpenSSL, Envoy, and Caddy while preserving Go builder stage (`FROM golang:X.Y`) toolchain detection.
- Dockerfile `ENV GODEBUG=tlsmlkem=0` detection (`LPQC003` pin warning without auto-codemod).
- Browser response cookie 4 KB budget rule `LPQC013` (`Set-Cookie` / `res.cookie` / `cookies().set` / Python `set_cookie` / Go `http.SetCookie`) against RFC 6265 §6.1, routed to `AgentRefactor`.
- Configurable CycloneDX spec output `--cbom-spec <1.6|1.7>` across CLI (`scan`), `lookapqc.toml` (`policy.cbom_spec`), MCP (`scan_cbom`), and deterministic UUIDv5 serial derivation (and verified IETF RFC 9964 applicability).
- Windows safe backup-swap file replacement in `lookapqc-codemod` (`patch.rs`).

### Fixed
- Aligned CycloneDX `algorithmProperties.primitive` for key-agreement algorithms to `"key-agree"` to satisfy CycloneDX 1.6 and 1.7 JSON schema validation.

## [0.1.0] - 2026-12-04

### Added
- Repository release assets: root `LICENSE` (Apache-2.0), GitHub Actions CI workflow (`.github/workflows/ci.yml` covering `fmt`, `clippy`, `--no-default-features`, cross-OS tests, and MSRV 1.89), release packaging workflow (`.github/workflows/release.yml`), and updated `README.md` with measured dogfooding and live probe results.

### Fixed
- Classified 256-bit symmetric ciphers (`AES-256-GCM`, `AES-256-CBC`, `ChaCha20-Poly1305`) under `CryptoPurpose::DataEncryption` as `QuantumSafe` instead of false-positive `LPQC008`, flagged obsolete/ECB ciphers (`*-ECB`, `DES`/`3DES`, `RC4`) as `LPQC002`, and directed 128/192-bit ciphers to `AES-256-GCM` rather than `ML-DSA`.
- Excluded `node_modules`, `.venv`, `__pycache__`, `.next`, and `.nuxt` directories by default in `walker.rs` even when repositories omit `.gitignore`.

### Added
- Phase 3 MCP server, `verify_sandbox`, live hybrid TLS probe, and expanded extractor pack (`crates/lookapqc-verify`, `crates/lookapqc-mcp`, `lookapqc verify`, Envoy/Caddy/Terraform):
  - Pure-Rust extractors and block slicers for Envoy (`envoy.yaml` `ecdh_curves`, draft detection, `max_request_headers_kb`), Caddy (`Caddyfile` `tls { protocols ... curves ... }`), and Terraform/HCL (`*.tf` AWS ALB/CloudFront, Cloudflare, GCP SSL policies), plus Dockerfile version hints for Envoy and Caddy.
  - `crates/lookapqc-verify` enforcing 5 deterministic pre-PR gates (`no_obsolete_drafts`, `no_algorithm_downgrade`, `byte_budget_safety` distinguishing `SizeOverflow` from non-blocking `SizeAdvisory`, `no_new_parse_or_runtime_breaks`, `secret_hygiene`) over clean `git archive` baselines plus optional `live-tls-probe` (`rustls` + `aws-lc-rs`, `X25519MLKEM768` verification, `MiddleboxMtuDrop` detection, strict SSRF allowlists).
  - `crates/lookapqc-mcp` synchronous NDJSON `stdio` MCP server exposing `scan_cbom`, `plan_migration`, `apply_codemod`, `get_refactor_slice`, and `verify_sandbox` with workspace confinement and explicit `--allow-apply` / `--allow-network-probe` / `--allow-probe-host` guards.
  - `lookapqc verify` CLI subcommand, 3 synthetic fixtures (`envoy-pinned-and-draft`, `terraform-aws-alb`, `caddy-pinned`), offline `X25519MLKEM768` / `MiddleboxMtuDrop` TLS server tests, and reproducible 9-fixture `agent_benchmark` suite.
- Phase 2 remediation & slicing workspace extensions (`crates/lookapqc-codemod`, `lookapqc scan_repo_with_overrides`, CLI subcommands `plan`, `codemod`, `slice`):
  - Bucketized migration planner (`build_plan`, terminal & JSON output) separating deterministic codemods, agent refactor items, and external blockers.
  - Runtime-gated surgical codemods for Nginx (`nginx.conf` KEX pins + `large_client_header_buffers`), OpenSSH (`sshd_config`), and Go `tls.Config` (`CurvePreferences` with `go.mod >= 1.24`), verified in memory before atomic anti-symlink writes (dry-run by default, optional `--verify-tools`).
  - Minimal-token AST and schema block slicer (`extract_slice`, `extract_all_agent_slices`) with private-key redaction and token-reduction reporting.
  - `openssh-pinned` synthetic fixture repository and end-to-end remediation/determinism integration suite.
- Phase 1 core workspace (`crates/lookapqc-core`, `crates/lookapqc-cli`, `Cargo.lock`) targeting Rust Edition 2024 and MSRV 1.89.
- Deterministic safe repository walker (`walker.rs`) with `.gitignore`/`.lookapqcignore`/config glob filtering, `follow_links(false)`, 8 KiB NUL-byte binary sniff (preserving DER `.crt`/`.cer`), size caps, and UTF-8 diagnostics.
- Extractors for `Dockerfile` (multi-stage, `ARG`, `RUN` OpenSSL hints), `go.mod`, `package.json`/`package-lock.json`/`pnpm-lock.yaml`, `pyproject.toml`/`requirements.txt`/`Cargo.toml`, `nginx.conf` (relative `include` with cycle/depth-16 guard and `http -> server -> location` inheritance), `sshd_config` (first-match + `Match`), secret-safe PEM/X.509/SSH inspection (`x509-parser`, header-only private-key redaction), SQL/Prisma schemas, and `tree-sitter` 0.25 ASTs (TypeScript/JavaScript + Drizzle, Go, Python).
- Correlation engines (`runtime_pin`, `blast_radius`, `policy_risk`) implementing rules `LPQC001`–`LPQC012`, strict `safe_to_codemod` gating, deterministic byte-budget projections (`ClientHello`, X.509 IW10, HTTP header buffers, SQL/ORM columns), policy profiles (`ncsc-2028`, `dora`, `nist-8547`), and opt-in Mosca evaluation.
- Pure deterministic renderers (`terminal`, CycloneDX 1.7 `cyclonedx` with UUIDv5 `serialNumber`, `agent-json` v1.0, SARIF 2.1.0) and `lookapqc` CLI (`scan`, `init`, multi-output flags, `--fail-on` gates, exit codes `0`/`1`/`2`).
- Five synthetic end-to-end fixture repositories under `fixtures/` (`nginx-old-openssl`, `nginx-modern-pinned`, `fullstack-jwt-overflow`, `go-tls-pin-and-draft`, `python-crypto-and-certs`) and parallel-determinism integration tests.
- Phase 1 architecture and design specification (`docs/superpowers/specs/2026-12-04-lookapqc-phase1-design.md`), implementation plan (`docs/superpowers/plans/2026-12-04-lookapqc-phase1-implementation.md`), and repository documentation (`AGENTS.md`, `ARCHITECTURE.md`, `ROADMAP.md`, `README.md`, `CHANGELOG.md`, `.gitignore`).
