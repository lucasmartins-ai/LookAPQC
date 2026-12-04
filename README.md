# LookAPQC

**Local-first, deterministic Rust Pre-flight & Blast-Radius Guardrail for Post-Quantum Cryptography (PQC) migrations.**

> **Project Status:** Phases 1–2 implemented (`lookapqc-core` + `lookapqc-codemod` + `lookapqc-cli`). See [`ROADMAP.md`](./ROADMAP.md) for Phase 3 (`lookapqc-mcp`) milestones.

---

## Why LookAPQC?

Modern runtimes released in 2025–2026—**OpenSSL 3.5+**, **Go 1.24+**, **OpenSSH 9.9+**, and **`rustls` 0.23.27+**—already enable hybrid PQC key exchange (`X25519MLKEM768` / `mlkem768x25519-sha256`) by default. Meanwhile, passive CBOM scanners already list algorithms.

Where migrations actually break in production is **across layers**:

1. **Classical pins silently disable PQC defaults** (e.g., `ssl_ecdh_curve prime256v1;`, `CurvePreferences`, `KexAlgorithms`) — or conversely, blindly adding PQC directives breaks `nginx -t` on containers still running `OpenSSL < 3.5`.
2. **PQC size expansion overflows production budgets:**
   - `X25519MLKEM768` pushes TLS `ClientHello` to ~1,620 bytes, exceeding IPv4 TCP MSS (1,460 B) and Ethernet MTU (1,500 B).
   - `ML-DSA-65` signatures (3,309 B) expand JWT `Authorization: Bearer` headers to ~4.8 KB, overflowing default Nginx `large_client_header_buffers` or `VARCHAR(512)` database columns.
   - `ML-DSA` X.509 chains can exceed TCP Initial Window 10 (14,600 B).
3. **Confusing threat models wastes engineering time:** Ephemeral short-lived JWT signing (`ForgeLaterEphemeral`) is not Harvest-Now-Decrypt-Later (`HndlConfidentiality`), and SDK gaps (`jsonwebtoken`, `PyJWT`, `golang-jwt`) are external blockers rather than code refactors.

LookAPQC correlates your codebase, `Dockerfile`/lockfiles, reverse-proxy configs, X.509 bundles, and SQL/ORM schemas locally in milliseconds—giving both CI pipelines and AI coding agents deterministic facts before a single line is changed.

## Phase 1 Capabilities

- **Surfaces Inspected:**
  - Infrastructure & Runtimes: `Dockerfile`, `nginx.conf` (with `include` resolution and block inheritance), `sshd_config`, `.pem`/`.crt`/`.cer`/`.key`/`.pub`, and manifests/lockfiles (`package.json`, `package-lock.json`, `pnpm-lock.yaml`, `go.mod`, `Cargo.toml`, `pyproject.toml`, `requirements.txt`).
  - Data Schemas: SQL DDL/migrations (`.sql`), Prisma (`schema.prisma`), and Drizzle TypeScript tables.
  - Application AST (`tree-sitter`): TypeScript/JavaScript, Go, and Python (with single-file import and constant resolution, plus detection of obsolete draft names like `Kyber*` and `Dilithium*`).
- **Correlation Engines:**
  - **Runtime & Pin Resolver:** Distinguishes `BlockedByPin` (`safe_to_codemod: true` on verified modern runtimes) from `BlockedByRuntime`, `ExternalBlocker`, and `ObsoleteDraft`.
  - **Size Blast-Radius Engine:** Deterministic byte-budget checks for TLS `ClientHello`, X.509 chains vs. IW10, HTTP headers vs. proxy buffers, and DB columns vs. PQC tokens/keys/certs.
  - **Policy & Risk Engine:** Aligned with **NCSC 2028** (default), **DORA**, and **NIST IR 8547** (rules `LPQC001`–`LPQC012`), plus opt-in Mosca evaluation when `data_retention_years` is declared in `lookapqc.toml`.
- **Outputs (single-pass, byte-for-byte deterministic):**
  - Human-readable `terminal` summary
  - **CycloneDX 1.7 CBOM** (`--format cyclonedx` / `--out-cbom`)
  - **Agent Compact JSON `1.0`** (`--format agent-json` / `--out-json`)
  - **SARIF 2.1.0** (`--format sarif` / `--out-sarif`) for GitHub Code Scanning

## CLI Quickstart (Phases 1–2)

```bash
# Build from source (MSRV 1.89+)
cargo build --release --bin lookapqc

# Terminal summary against NCSC 2028 policy (default)
cargo run --bin lookapqc -- scan .

# CI multi-output pass with fail gate
lookapqc scan . \
  --policy ncsc-2028 \
  --target-dsa ml-dsa-65 \
  --out-cbom cbom.cdx.json \
  --out-sarif lookapqc.sarif \
  --out-json agent-summary.json \
  --fail-on blocker

# Generate a bucketized PQC migration plan (Phase 2)
lookapqc plan . --format json

# Preview safe runtime-gated infrastructure codemods (dry-run by default; pass --apply to write)
lookapqc codemod .
lookapqc codemod . --apply

# Extract minimal-token AST/schema refactor slices for AI agents (never auto-edits SQL/ORMs)
lookapqc slice . --all-agent --format json

# Generate optional lookapqc.toml overrides
lookapqc init
```

Exit codes: `0` (clean / below threshold), `1` (`--fail-on` threshold triggered, or `codemod` safety/verification refusal), `2` (invalid CLI arguments, malformed config, or unreadable path).

## Documentation

- [`docs/superpowers/specs/2026-12-04-lookapqc-phase1-design.md`](./docs/superpowers/specs/2026-12-04-lookapqc-phase1-design.md) — Detailed Phase 1 technical specification
- [`ARCHITECTURE.md`](./ARCHITECTURE.md) — Pipeline architecture, module boundaries, and ADRs
- [`ROADMAP.md`](./ROADMAP.md) — Phases 1, 2, 3, and beyond
- [`AGENTS.md`](./AGENTS.md) — Operational contract and checklists for contributors and coding agents
- [`CHANGELOG.md`](./CHANGELOG.md) — Release and change history

## License

Core open-source components are licensed under **Apache-2.0**.
