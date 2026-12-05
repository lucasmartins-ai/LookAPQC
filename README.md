# LookAPQC

[![CI](https://github.com/lucasmartins-ai/LookAPQC/actions/workflows/ci.yml/badge.svg)](https://github.com/lucasmartins-ai/LookAPQC/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/lucasmartins-ai/LookAPQC?include_prereleases)](https://github.com/lucasmartins-ai/LookAPQC/releases)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)
[![Rust 1.89+](https://img.shields.io/badge/rust-1.89%2B-orange.svg)](https://www.rust-lang.org)

**Local-first, deterministic Rust pre-flight and blast-radius guardrail for Post-Quantum Cryptography (PQC) migrations.**

Most PQC tools stop at listing algorithms in a passive inventory. **LookAPQC** correlates your application ASTs (TypeScript/JavaScript, Go, Python, Java, Kotlin, Scala, C#), `Dockerfile` base images, lockfiles and build manifests, reverse-proxy and app-server configs, Terraform TLS policies, X.509 certificates, and SQL/ORM schemas locally in milliseconds, then enforces surgical codemods and pre-PR verification gates before a deploy breaks TLS handshakes or overflows database columns.

---

## Why PQC Migrations Fail in Production

Runtimes shipped in 2025 and 2026 (**OpenSSL 3.5+**, **Go 1.24+**, **OpenSSH 9.9+**, **Envoy 1.33+**, **Caddy 2.10+**, **JDK 27+ SunJSSE**, **.NET on OpenSSL 3.5+**, and **`rustls` 0.23.27+**) enable hybrid PQC key exchange (`X25519MLKEM768` / `mlkem768x25519-sha256`) out of the box. Production outages happen across stack boundaries:

1. **Classical pins override PQC defaults, and blind edits crash old containers.**
   `ssl_ecdh_curve prime256v1;`, Go `tls.Config.CurvePreferences`, JSSE `setNamedGroups` / `-Djdk.tls.namedGroups`, C# `SslProtocols.Tls12` caps, or OpenSSH `KexAlgorithms` pins disable hybrid PQC silently. Removing a pin or injecting `X25519MLKEM768` onto a Debian Bookworm container (`OpenSSL 3.0`) fails `nginx -t` at deploy time.
2. **PQC signatures and keys overflow production byte budgets.**
   - `X25519MLKEM768` expands a TLS `ClientHello` to ~1,620 B, crossing the 1,460 B IPv4 TCP MSS and 1,500 B Ethernet MTU.
   - `ML-DSA-65` signatures (3,309 B) expand JWT `Authorization: Bearer` headers and `Set-Cookie` payloads to ~4.8 KB, overflowing browser 4 KB cookie caps (RFC 6265), Nginx header buffers, Spring Boot/Kestrel request-header limits, and `VARCHAR(512)` or JPA `@Column(length = 255)` database columns.
   - `ML-DSA` certificate chains can exceed the 14,600 B TCP Initial Window 10 (IW10) threshold.
3. **False urgency wastes engineering sprints.**
   Short-lived JWT signing is `ForgeLaterEphemeral`, rather than `HndlConfidentiality`, and 256-bit symmetric ciphers (`AES-256-GCM`, `ChaCha20-Poly1305`) already maintain a 128-bit post-quantum security margin under Grover's algorithm.

---

## Five Deterministic Primitives

Every capability runs both as a local CLI command and as an MCP tool over `stdio`:

| Command | MCP Tool | What It Does |
| :--- | :--- | :--- |
| `lookapqc scan` | `scan_cbom` | Single-pass static correlation across infra, schemas, certs, and ASTs (`terminal`, CycloneDX 1.6/1.7 CBOM, Compact Agent JSON, SARIF 2.1.0). |
| `lookapqc plan` | `plan_migration` | Buckets findings into safe runtime-gated codemods, minimal-token agent refactors, and external blockers (`jsonwebtoken`, `PyJWT`, `jjwt`, CA rotation), naming each JWT library's ML-DSA status from the compatibility database. |
| `lookapqc codemod` | `apply_codemod` | Applies surgical, atomic, anti-symlink edits to classical pins (nginx, OpenSSH, Go, JSSE, Dockerfile JVM options, C# `EnabledSslProtocols`) for verified modern runtimes (`dry-run` by default; pass `--apply` to write). |
| `lookapqc slice` | `get_refactor_slice` | Extracts minimal AST and schema blocks with redacted private keys and exact token savings metrics for AI coding agents. |
| `lookapqc verify` | `verify_sandbox` | Runs 5 pre-PR safety gates against a clean Git baseline, plus optional allowlisted hybrid PQC TLS endpoint probing (`X25519MLKEM768`). |

---

## Measured Results

All measurements below were captured locally on Apple Silicon. The live probe and dogfooding numbers were measured on 0.1.0; the fixture suite numbers on 0.3.0.

- **Live hybrid PQC TLS probing (`lookapqc verify --probe`):**
  - `cloudflare.com:443`: `hybrid_pqc_negotiated` (`X25519MLKEM768`, `TLSv1.3`, 2,558 B cert chain, 101 ms latency) -> `live_tls_probe` **PASS**.
  - `github.com:443`: `classical_fallback_only` (`X25519`, `TLSv1.3`, 2,725 B cert chain, 43 ms latency) -> `live_tls_probe` **FAIL**.
- **Real repository dogfooding (6 local TypeScript, Go, Next.js, and Python/Node repositories):**
  - Full release scans completed in **10 ms to 898 ms** with zero panics and zero false positives on `AES-256-GCM` (`LookaBerry`: `quantum_safe: 1`, `external_blocker: 0`).
  - Correlated cross-layer Python `ssl` bindings against `FROM node:22-bookworm-slim` to flag 26 `BlockedByRuntime` (`LPQC004`) call sites deterministically.
- **Fixture & adversarial verification suite:**
  - **12 synthetic multi-stack fixtures** covering Nginx, OpenSSH, Envoy, Caddy, Terraform/HCL, Go, Python, TypeScript, Prisma, Drizzle, SQL DDL, Java (Spring Boot, jjwt, JPA), Kotlin, Scala, and C# (ASP.NET Core, Kestrel, EF Core).
  - **36.9% token reduction** (1,510 slice tokens vs. 2,393 full-file tokens across 17 slices) via `lookapqc slice`: 56.8% on the 8 TypeScript/Go/Envoy/Terraform/Caddy slices (378 vs. 874) and 25.5% on the 9 JVM/.NET slices (1,132 vs. 1,519), whose method slices keep the imports and fields they reference.
  - **6/6 adversarial agent mutations blocked** by `verify_sandbox`: draft `Kyber768` injection, `SSLv3` protocol downgrade, `VARCHAR(128)` token column shrink, forcing `X25519MLKEM768` onto legacy OpenSSL, a Kotlin `Kyber768` named group, and a C# `SslProtocols.Tls11` downgrade; **6/6 codemod happy paths** pass `verify_sandbox`.
  - **318/318 automated workspace tests passing**, zero Clippy warnings (`-D warnings`).
  - Release binaries (unstripped, macOS arm64): `lookapqc` 36.9 MB, `lookapqc-mcp` 37.0 MB.

---

## Quickstart

### Install from Release Binary

Download the archive for Linux (`x86_64-unknown-linux-gnu`) or macOS Apple Silicon (`aarch64-apple-darwin`) from [GitHub Releases](https://github.com/lucasmartins-ai/LookAPQC/releases), verify `SHA256SUMS.txt`, and place `lookapqc` and `lookapqc-mcp` on your `PATH`.

### Build from Source

Requires Rust **1.89+** (`cmake` and a C compiler are needed for the default `live-tls-probe` feature; build `lookapqc-verify` with `--no-default-features` for pure-Rust static gates):

```bash
cargo build --release --workspace
```

### Common Workflows

```bash
# 1. Terminal audit under NCSC 2028 policy (default)
lookapqc scan .

# 2. Generate CycloneDX CBOM (`--cbom-spec 1.6` or `1.7`), SARIF 2.1.0, and Compact Agent JSON with a CI fail gate
lookapqc scan . \
  --policy ncsc-2028 \
  --target-dsa ml-dsa-65 \
  --cbom-spec 1.7 \
  --out-cbom cbom.cdx.json \
  --out-sarif lookapqc.sarif \
  --out-json agent-summary.json \
  --fail-on blocker

# 3. Bucketize the migration plan
lookapqc plan . --format json

# 4. Preview and apply runtime-gated pin codemods (dry-run by default)
lookapqc codemod .
lookapqc codemod . --apply

# 5. Extract minimal-token AST/schema slices for an AI coding agent
lookapqc slice . --all-agent-refactors --format json

# 6. Pre-PR verification against HEAD + allowlisted live hybrid PQC TLS probe
lookapqc verify . --baseline HEAD --format json
lookapqc verify . --baseline HEAD \
  --allow-network-probe \
  --allow-probe-host staging.example.com \
  --probe staging.example.com:443

# 7. Scaffold optional lookapqc.toml policy overrides and Mosca data retention rules
lookapqc init
```

Exit codes: `0` (clean / below `--fail-on` threshold / gates passed), `1` (`--fail-on` violated or `verify`/`codemod` safety gate failed), `2` (CLI syntax error, invalid config, SSRF allowlist denial, or unreadable path).

---

## MCP Server (`lookapqc-mcp`)

Add `lookapqc-mcp` to Antigravity, Claude Code (`.mcp.json`), or Cursor (`.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "lookapqc": {
      "command": "lookapqc-mcp",
      "args": [
        "--workspace-root",
        "/path/to/repo"
      ]
    }
  }
}
```

Security controls in MCP mode:
- `--workspace-root` confines every read, write, slice, and verify call to a canonical, non-symlink root directory.
- `apply_codemod(apply: true)` stays disabled unless `--allow-apply` is explicitly passed.
- Network TLS probes stay disabled unless `--allow-network-probe` and at least one `--allow-probe-host <HOST>` are passed. Private IPs, link-local metadata endpoints, and loopback addresses are rejected by the SSRF policy (loopback probing is permanently disabled in MCP mode).

---

## Coverage, Rules & Policy Profiles

| Layer | Inspected Formats & Surfaces |
| :--- | :--- |
| **Runtimes & Containers** | `Dockerfile` (multi-stage, `ARG`, OpenSSL hints, JDK and `mcr.microsoft.com/dotnet/*` images, `-Djdk.tls.namedGroups` options), `go.mod`, `Cargo.toml`, `package.json`, `package-lock.json`, `pnpm-lock.yaml`, `pyproject.toml`, `requirements*.txt` |
| **JVM & .NET Manifests** | `pom.xml`, `build.gradle(.kts)`, `build.sbt`, `.java-version`, `.sdkmanrc`, `.tool-versions`, `*.csproj`, `Directory.Packages.props`, `Directory.Build.props`, `global.json`, `packages.lock.json` |
| **Proxies, App Servers & SSH** | `nginx.conf` (`include` traversal + `http -> server -> location` inheritance), `sshd_config`, `envoy.yaml`, `Caddyfile`, Spring Boot `application*.properties` / `application*.yml`, ASP.NET Core `appsettings*.json` (Kestrel limits) |
| **Cloud IaC** | Terraform/HCL (`*.tf` AWS ALB/CloudFront, Cloudflare, GCP SSL policies) |
| **Keys & Certificates** | `.pem`, `.crt`, `.cer`, `.key`, `.pub` (X.509 DER & PEM parsing, header-only key inspection) |
| **Schemas & ORMs** | SQL DDL (`.sql`), Prisma (`schema.prisma`), Drizzle ORM (TypeScript), JPA `@Column(length)` (Java/Kotlin/Scala), EF Core `[MaxLength]` / `[StringLength]` / `HasMaxLength` (C#) |
| **Application AST** | TypeScript/JavaScript, Go, Python, Java, Kotlin, Scala, C# via embedded `tree-sitter` grammars + obsolete round-3 draft detection (`Kyber*`, `Dilithium*`, `Falcon*`, `SPHINCS+`) |

Runtime boundaries (OpenSSL 3.5, Go 1.24, OpenSSH 9.9, Envoy 1.33, Caddy 2.10, JDK 27, .NET image OS mappings, app-server header defaults, JWT library ML-DSA status) come from the versioned compatibility database in [`compat/`](./compat/). Every entry names its primary source and verification date; `[compat] db_dir` in `lookapqc.toml` merges your own entries over it.

### JVM & .NET Rule Mapping

| Signal | Java / Kotlin / Scala | C# | Rule |
| :--- | :--- | :--- | :--- |
| Long-lived signature | `KeyPairGenerator.getInstance("RSA"/"EC")`, `Signature.getInstance("SHA256withRSA")` | `RSA.Create`, `RSACryptoServiceProvider`, `ECDsa.Create` | `LPQC008` |
| Key-exchange pin | `SSLParameters.setNamedGroups`, `jdk.tls.namedGroups` (code or Dockerfile `-D`) | `CipherSuitesPolicy`, `ECDiffieHellman.Create(curve)` | `LPQC003` / `LPQC004` / `LPQC006` |
| Protocol cap | `SSLContext.getInstance("TLSv1.2")`, `setProtocols`, `jdk.tls.client.protocols` | `SslProtocols.Tls12`, `ServicePointManager.SecurityProtocol` | `LPQC003`; `LPQC002` below TLS 1.2 |
| Default TLS | `SSLContext.getDefault()`, `HttpClient.newHttpClient()` | `SslStream`, `HttpClient`, Kestrel `UseHttps` | asset, `LPQC004` / `LPQC006` |
| Broken cipher | `Cipher.getInstance("DES…"/"RC4"/"…/ECB/…")` | `DES`, `TripleDES`, `RC2`, `CipherMode.ECB` | `LPQC002` |
| Ephemeral JWT | jjwt, auth0 java-jwt, nimbus RS/ES algorithms | `SigningCredentials` with `SecurityAlgorithms.RsaSha256` / `EcdsaSha256` | `LPQC007` + `LPQC011` |
| Cookie | servlet `Cookie`, Spring `ResponseCookie.from` | `Response.Cookies.Append` | `LPQC013` |
| DB column | JPA `@Column(length = N)` (omitted → 255) | `[MaxLength(N)]`, `[StringLength(N)]`, `HasMaxLength(N)` | `LPQC012` |
| Header limit | `server.max-http-request-header-size` (default 8 KB) | `Kestrel:Limits:MaxRequestHeadersTotalSize` (default 32 KB) | `LPQC011` |
| PQC in use | `"ML-DSA-*"`, `"ML-KEM-*"`, `"SLH-DSA-*"` | `MLKem`, `MLDsa`, `SlhDsa`, `CompositeMLDsa` | `QuantumSafe` asset |
| Obsolete draft | `Kyber*`, `Dilithium*` identifiers, strings, comments | same | `LPQC001` |

JSSE pins resolve against the final-stage JDK image (JDK 27+ enables `X25519MLKEM768` by default); a build target alone never makes a pin codemod-safe. .NET pins resolve against the container's OpenSSL, never `<TargetFramework>`.

Rules **`LPQC001`–`LPQC013`** evaluate obsolete drafts, broken protocols/ciphers (`SSLv3`, `TLSv1.0`, `TLSv1.1`, `RSA < 2048`, `SHA-1`, ECB/DES/RC4), classical pins or `GODEBUG=tlsmlkem=0` overrides on compatible vs. legacy vs. unknown runtimes (scoped per monorepo service via nearest ancestor or `[[services]]` in `lookapqc.toml`), external SDK/CA blockers, `ClientHello` MSS/MTU advisories, X.509 IW10 first-flight advisories, Nginx/Envoy/Node/Spring Boot/Kestrel request-header overflows, RFC 6265 4 KB browser cookie JWT overflows (`LPQC013`), and SQL/JPA/EF Core column overflows.

Policies: **`ncsc-2028`** (default), **`dora`**, and **`nist-8547`**, plus opt-in Mosca urgency (`x + y > z`) strictly when `data_retention_years` is declared in `lookapqc.toml`.

---

## Security & Determinism Guarantees

- **Private-key redaction:** `.key` files and `BEGIN * PRIVATE KEY` PEM blocks never enter `FactStore`, diagnostics, refactor slices, or reports as raw key bytes or base64 payloads.
- **Safe traversal:** `follow_links(false)`, bounded reads (`--max-file-bytes`, 512 KiB cert cap), 8 KiB NUL-byte binary skipping, and isolated per-file `ScanDiagnostic` records without panics on malformed inputs.
- **Byte-for-byte reproducible outputs:** Repo-relative POSIX paths, canonical sorting, no wall-clock timestamps by default (opt in via `--timestamp`), and deterministic CycloneDX `serialNumber` UUIDv5 digests.
- **Zero-C core:** `lookapqc-core` and `lookapqc-codemod` contain zero C/C++ cryptographic dependencies; `rustls` + `aws-lc-rs` reside strictly behind `lookapqc-verify`'s `live-tls-probe` feature flag.

---

## Open-Core Model & Roadmap

The core CLI (`lookapqc`), MCP server (`lookapqc-mcp`), all extractors, rules `LPQC001`–`LPQC013`, codemods, AST/schema slicer, and pre-PR `verify_sandbox` engine are open source under Apache-2.0. See [`ROADMAP.md`](./ROADMAP.md) for the next language waves (0.4.0: C/C++ and Rust; 0.5.0: PHP and Ruby) and the commercial horizon (fleet orchestration, signed compliance evidence).

## Documentation

- [`ARCHITECTURE.md`](./ARCHITECTURE.md): Crate boundaries, correlation pipeline, and architectural decision records
- [`AGENTS.md`](./AGENTS.md): Engineering invariants and extension checklists
- [`CHANGELOG.md`](./CHANGELOG.md): Release history
- [`docs/superpowers/specs/`](./docs/superpowers/specs/): Phase 1–3 and wave-1 language-expansion design specifications

## License

Apache License, Version 2.0. See [`LICENSE`](./LICENSE).
