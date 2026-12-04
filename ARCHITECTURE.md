# LookAPQC Architecture

This document describes the technical architecture of LookAPQC Phases 1–3 (Pre-flight Guardrail, Runtime-Gated Codemods, Minimal-Token Refactor Slicing, `verify_sandbox`, Live Hybrid PQC TLS Probing, and Local `stdio` MCP Server).

## 1. High-Level Data Flow

LookAPQC uses a deterministic three-stage pipeline operating over a unified intermediate `FactStore`:

```mermaid
flowchart TD
    Repo["Repository Files"] --> Walker["Walker (ignore, no-symlinks, size caps)"]
    Walker --> Extractors["Parallel Extractors (rayon)"]
    Extractors -->|"RuntimeFact"| FactStore["Unified FactStore (canonical sorted)"]
    Extractors -->|"ProxyFact"| FactStore
    Extractors -->|"CertFact"| FactStore
    Extractors -->|"SchemaFact"| FactStore
    Extractors -->|"CryptoFact"| FactStore
    Extractors -->|"ScanDiagnostic"| FactStore

    FactStore --> Engine1["1. Runtime & Pin Resolver"]
    Engine1 --> Engine2["2. Size Blast-Radius Engine"]
    Engine2 --> Engine3["3. Policy & Risk Engine"]
    Engine3 --> Report["Canonical Report"]

    Report --> Term["Terminal Renderer"]
    Report --> CDX["CycloneDX 1.7 CBOM"]
    Report --> AgentJSON["Agent Compact JSON 1.0"]
    Report --> SARIF["SARIF 2.1.0"]
```

## 2. Crate & Module Responsibilities

Dependency direction is strictly unidirectional: `lookapqc-cli` + `lookapqc-mcp` -> `lookapqc-verify` + `lookapqc-codemod` -> `lookapqc-core` (`renderers` -> `engines` -> `extractors` -> `model`). `lookapqc-core` and `lookapqc-codemod` remain 100% pure Rust and zero-C (`lookapqc-core` strictly read-only via `scan_repo` / `scan_repo_with_overrides`); `lookapqc-codemod` owns `planner`, `codemod`, and `slicer`; `lookapqc-verify` isolates `verify_sandbox` gates and optional `rustls`/`aws-lc-rs` probing behind `live-tls-probe` with SSRF guards; `lookapqc-mcp` exposes the confined NDJSON JSON-RPC 2.0 `stdio` server.

| Layer | Module | Responsibility | Forbidden |
| --- | --- | --- | --- |
| **CLI** | `lookapqc-cli` | Parse CLI args (`clap`), load `lookapqc.toml` with precedence merge, invoke `lookapqc-core`, write stdout/files, map exit codes (`0`/`1`/`2`). | Cryptographic parsing or policy rules. |
| **Model** | `core::model` | `SourceSpan`, `FactStore`, `Finding`, `SizeBudget`, `ThreatClass`, `ReadinessStatus`, `ScanDiagnostic`, `Report`. | I/O or global mutable state. |
| **Config** | `core::config` | Deserialize `lookapqc.toml`, validate globs/limits, merge `defaults < toml < cli`. | Direct filesystem traversal. |
| **Walker** | `core::walker` | `.gitignore`/`.lookapqcignore` traversal, symlink block, NUL-byte binary filter, size caps. | Parsing file semantics. |
| **Extractors** | `core::extractors::*` | Parse single surfaces (`runtime`, `nginx`, `openssh`, `pem`, `schema`, `ast/{ts_js,go,python}`) into typed facts. | Cross-file correlation or severity assignment. |
| **Engines** | `core::engines::*` | Correlate cross-file facts (`runtime_pin`, `blast_radius`, `policy_risk`) and produce sorted `Finding`s. | File reading or formatting strings for terminal colors. |
| **Renderers** | `core::renderers::*` | Pure serialization of `Report` into `terminal`, `cyclonedx` (1.6 / 1.7), `agent-json` (1.0), and `sarif` (2.1.0). | Re-evaluating policy logic. |

## 3. Extractor Surfaces (Phases 1–3)

- **Runtime (`runtime.rs`):** Extracts OS/OpenSSL base image hints (`Dockerfile` with 1-based stage indices, `golang:*` builder tags, and `ENV GODEBUG=tlsmlkem=0` detection), Envoy (`envoyproxy/envoy:*`) & Caddy (`caddy:*`) container image versions, Go toolchain (`go.mod`), Python/Node crypto/JWT library versions (`package.json`, `package-lock.json`, `pnpm-lock.yaml`, `pyproject.toml`, `requirements.txt`, `Cargo.toml`).
- **Nginx (`nginx.rs`):** Dedicated parser resolving relative `include`s (cycle guard, max depth `16`) and scope inheritance (`http -> server -> location`) for TLS protocols, `ssl_ecdh_curve`, ciphers, and header buffer limits (`large_client_header_buffers`, `client_header_buffer_size`).
- **OpenSSH (`openssh.rs`):** First-match `sshd_config` parser extracting `KexAlgorithms`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`, and `Ciphers`.
- **Envoy (`envoy.rs`), Caddy (`caddy.rs`), Terraform/HCL (`terraform.rs`):** Pure-Rust structural extractors for `envoy.yaml` (`ecdh_curves`, TLS bounds, `max_request_headers_kb`, draft detection), `Caddyfile` (`tls { protocols ... curves ... }`), and `*.tf` cloud TLS policies (`aws_lb_listener`, `aws_cloudfront_distribution`, `cloudflare_zone_settings_override`, `google_compute_ssl_policy`), routed as non-codemod `AgentRefactor` slices.
- **PEM/X.509 (`pem.rs`):** Pure-Rust `x509-parser` + `pem` inspection of `.pem`/`.crt`/`.cer`/`.pub` bundles (algorithm, bit size, DER byte length, chain length, `not_after`) and redacted header-only metadata for private keys.
- **Schemas (`schema.rs` + Drizzle in `ast/ts_js.rs`):** SQL (`sqlparser` + resilient DDL fallback), `schema.prisma`, and Drizzle TS `varchar` columns filtered by positive crypto-storage patterns and negative exclusions (`*_id`, `*_hash`, `*_at`, `csrf_token`, etc.).
- **AST (`ast/{ts_js,go,python}.rs`):** `tree-sitter` queries with single-file import alias tracking and local constant resolution covering TLS configs, crypto primitives, JWT signing/verification, HTTP response cookie setters (`LPQC013`), and obsolete draft identifiers (`Kyber*`, `Dilithium*`, `SPHINCS*`).

## 4. Correlation Engines

1. **Service Scope Resolver (`scope.rs`):** Prevents monorepo cross-bleeding by resolving runtime ownership via explicit `[[services]]` path globs in `lookapqc.toml` or nearest-ancestor directory lookup, while keeping final-stage container semantics strict for OpenSSL/Envoy/Caddy.
2. **Runtime & Pin Resolver (`runtime_pin.rs`):** Evaluates `CryptoFact` and `ProxyFact` against the scoped compatibility matrix (`OpenSSL >= 3.5`, `Go >= 1.24`, `OpenSSH >= 9.9`, and JWT SDK RFC 9964 readiness, plus `GODEBUG=tlsmlkem=0` pins). Determines `ReadinessStatus` and sets `safe_to_codemod = true` strictly for `BlockedByPin` with confirmed PQC-capable runtime.
3. **Size Blast-Radius Engine (`blast_radius.rs`):** Computes deterministic byte projections for `X25519MLKEM768` (`1,620 B` `ClientHello`) and `ML-DSA-44/65/87` (`JWT`, `Signature`, `PublicKey`, `X.509 DER`), flagging `SizeOverflow` (`> 100%`), `SizeTight` (`> 70%`), and non-blocking `SizeAdvisory` across MSS (`1,460 B`), MTU (`1,500 B`), QUIC (`1,200 B` minimum Initial), TCP IW10 (`14,600 B` first flight), Nginx/Node HTTP header buffers, RFC 6265 4 KB browser cookies (`LPQC013`), and SQL/ORM column capacities.
4. **Policy & Risk Engine (`policy_risk.rs`):** Separates `HndlConfidentiality`, `ForgeLaterLongLived`, `ForgeLaterEphemeral`, and `HygieneObsolete`; maps severities under `ncsc-2028`, `dora`, or `nist-8547`; applies opt-in Mosca scoring only when `data_retention_years` is declared in `lookapqc.toml`; assigns stable rule IDs `LPQC001`–`LPQC013`.

## 5. Architectural Decision Records (ADRs)

- **ADR-001 — Unified `FactStore` over independent per-file linters:** Cross-file risks (`Dockerfile` x `nginx.conf`, `auth.ts` x `nginx.conf` x `schema.prisma`) cannot be modeled cleanly by isolated per-file rules. Extracting typed facts first enables deterministic multi-file correlation and clean SARIF `relatedLocations`.
- **ADR-002 — Dedicated config/schema parsers instead of `tree-sitter` everywhere:** `tree-sitter` excels at TS/JS, Go, and Python, whereas Nginx (`include` + block inheritance), OpenSSH (first-match semantics), X.509 DER, and SQL/Prisma DDL require domain-aware parsers for low false-positive rates.
- **ADR-003 — Zero C/C++ cryptographic dependencies in Phase 1:** Deferring `aws-lc-rs` and live TLS probing to Phase 3 keeps Phase 1 pure Rust (`x509-parser` + `tree-sitter`), eliminating CMake/OpenSSL build friction across developer machines and CI runners.
- **ADR-004 — Opt-in Mosca rule (`x + y > z`):** Static source inspection cannot observe data confidentiality lifetimes (`x`). Computing Mosca only when `data_retention_years` is declared in `lookapqc.toml` prevents fabricated risk scores.
- **ADR-005 — Deterministic report identifiers and omitted timestamps by default:** CycloneDX `serialNumber` uses UUIDv5 over the canonical report digest and timestamps require `--timestamp`, ensuring byte-for-byte reproducible outputs across parallel `rayon` runs.
- **ADR-006 — Workspace split (`core` + `codemod` + `verify` + `mcp` + `cli`):** Keeping `lookapqc-core` and `lookapqc-codemod` pure Rust/zero-C while isolating `aws-lc-rs`/`rustls` probing inside `lookapqc-verify` (`live-tls-probe` feature) and protocol framing inside `lookapqc-mcp` preserves fast offline builds and guarantees identical analysis/remediation behavior across CLI and AI agents.
