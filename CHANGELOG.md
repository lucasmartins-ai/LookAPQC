# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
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
