# LookAPQC

[![CI](https://github.com/lucasmartins-ai/LookAPQC/actions/workflows/ci.yml/badge.svg)](https://github.com/lucasmartins-ai/LookAPQC/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/lucasmartins-ai/LookAPQC?include_prereleases)](https://github.com/lucasmartins-ai/LookAPQC/releases)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)
[![Rust 1.89+](https://img.shields.io/badge/rust-1.89%2B-orange.svg)](https://www.rust-lang.org)

**Pre-flight checks for post-quantum TLS and signature migrations. LookAPQC finds the config line that will break your rollout, patches the pins it can prove safe, and blocks regressions before merge.**

`TS/JS · Go · Python · Java · Kotlin · Scala · C#` · `nginx · Envoy · Caddy · OpenSSH · Spring Boot · Kestrel · Terraform` · `CLI + MCP` · `CycloneDX 1.6/1.7 & SARIF 2.1.0` · `Offline & deterministic`

An inventory lists where your services use RSA and X25519. LookAPQC correlates Dockerfiles, proxy and app-server configs, build manifests, certificates, database schemas and application ASTs in one local pass to show what breaks when you switch them:

- **Classical pins blocking PQC defaults:** finds the `ssl_ecdh_curve`, Go `CurvePreferences`, JSSE `setNamedGroups`, C# `SslProtocols.Tls12` or `sshd_config` line keeping a modern runtime off `X25519MLKEM768`, and refuses to touch pins on containers that cannot negotiate it yet.
- **Byte-budget overflows before deploy:** flags ML-DSA-65 bearer JWTs (~4,757 B) over 4 KB proxy/app-server header limits, `Set-Cookie` tokens (~4,830 B) over the 4,096 B RFC 6265 cap, and public keys or tokens (~2,700 to 4,750 B) over `VARCHAR(255)` / `512` SQL, Prisma, Drizzle, JPA and EF Core columns.
- **Deterministic guardrails for coding agents:** exposes the same five primitives over `stdio` MCP (`lookapqc-mcp`) and runs pre-PR verification (`verify_sandbox`) to block pre-standard drafts (`Kyber768`, `X25519Kyber768Draft00`), algorithm downgrades, schema overflows and leaked private keys.

## Install in 30 seconds

Prebuilt binaries for `lookapqc` and `lookapqc-mcp` are published on [GitHub Releases](https://github.com/lucasmartins-ai/LookAPQC/releases) with SHA-256 checksums.

**macOS (Apple Silicon):**

```bash
curl -fsSLO https://github.com/lucasmartins-ai/LookAPQC/releases/download/v0.3.0/lookapqc-v0.3.0-aarch64-apple-darwin.tar.gz
curl -fsSLO https://github.com/lucasmartins-ai/LookAPQC/releases/download/v0.3.0/SHA256SUMS.txt
grep 'aarch64-apple-darwin' SHA256SUMS.txt | shasum -a 256 -c -
tar -xzf lookapqc-v0.3.0-aarch64-apple-darwin.tar.gz lookapqc lookapqc-mcp
sudo install -m 755 lookapqc lookapqc-mcp /usr/local/bin/
```

**Linux (`x86_64`):**

```bash
curl -fsSLO https://github.com/lucasmartins-ai/LookAPQC/releases/download/v0.3.0/lookapqc-v0.3.0-x86_64-unknown-linux-gnu.tar.gz
curl -fsSLO https://github.com/lucasmartins-ai/LookAPQC/releases/download/v0.3.0/SHA256SUMS.txt
grep 'x86_64-unknown-linux-gnu' SHA256SUMS.txt | sha256sum -c -
tar -xzf lookapqc-v0.3.0-x86_64-unknown-linux-gnu.tar.gz lookapqc lookapqc-mcp
sudo install -m 755 lookapqc lookapqc-mcp /usr/local/bin/
```

<details>
<summary>Build from source (other architectures or custom builds)</summary>

Requires Rust 1.89+ plus `cmake` and a C compiler for the default live TLS probe (`aws-lc-rs`):

```bash
git clone https://github.com/lucasmartins-ai/LookAPQC.git
cd LookAPQC
cargo build --release --workspace
# Binaries land in target/release/lookapqc and target/release/lookapqc-mcp
```

</details>

## Quickstart

From the root of any Git repository (or clone this repo and pass `fixtures/jvm-kotlin-scala-pinned` or `fixtures/dotnet-kestrel-efcore` to try it immediately):

```bash
lookapqc scan .                     # findings ranked by severity, with file, line and related runtime
lookapqc plan . --format json       # bucket into safe codemods, agent refactors and external blockers
lookapqc codemod .                  # dry-run diff of pin fixes proven safe for your runtime
lookapqc codemod . --apply          # apply atomically (verifies in memory first, refuses symlinks)
lookapqc verify . --baseline HEAD   # pre-PR gate: drafts, downgrades, overflows, runtime breaks, keys
```

### What a run looks like

**1. Runtime-gated TLS pins, codemod and pre-PR regression gate** ([`fixtures/jvm-kotlin-scala-pinned`](./fixtures/jvm-kotlin-scala-pinned/), which builds on `gradle:8.14-jdk21` and ships on `eclipse-temurin:27-jre`):

```text
$ lookapqc scan fixtures/jvm-kotlin-scala-pinned
[2/4] High-ROI Pins & Runtimes
  [HIGH] LPQC003 src/main/kotlin/com/acme/edge/TlsClient.kt:7 (blocked_by_pin) secp256r1,x25519 -> X25519MLKEM768 [safe_to_codemod] | related: Dockerfile:6
  [HIGH] LPQC003 src/main/kotlin/com/acme/edge/TlsClient.kt:12 (blocked_by_pin) TLSv1.2 -> TLS 1.3 (X25519MLKEM768) [safe_to_codemod] | related: Dockerfile:6
  [CRITICAL] LPQC001 src/main/scala/com/acme/signing/TokenSigner.scala:5 (obsolete_draft) Kyber768 -> X25519MLKEM768 / ML-DSA-65

$ lookapqc codemod . --apply
-    params.setNamedGroups(arrayOf("secp256r1", "x25519"))
+    params.setNamedGroups(arrayOf("X25519MLKEM768", "secp256r1", "x25519"))
-    val context = SSLContext.getInstance("TLSv1.2")
+    val context = SSLContext.getInstance("TLS")
```

The codemod skips the `Kyber768` draft and the RSA signer and routes them to `lookapqc slice`. Commit the patch. If a coding agent later replaces `X25519MLKEM768` with the pre-standard `X25519Kyber768Draft00`, `verify` fails two gates and exits `1`:

```text
$ lookapqc verify . --baseline HEAD
LookAPQC verify_sandbox [FAILED] baseline=git:HEAD (33a4578a) gates=3/6 advisories=1
  [FAIL] no_obsolete_drafts
    - LPQC001 src/main/kotlin/com/acme/edge/TlsClient.kt:7: obsolete draft identifier `Kyber768` blocked by verify_sandbox
  [FAIL] no_algorithm_downgrade
    - LPQC003 src/main/kotlin/com/acme/edge/TlsClient.kt:7: asset `X25519MLKEM768,secp256r1,x25519` regressed from `quantum_safe` to `blocked_by_pin` (`X25519Kyber768Draft00,secp256r1,x25519`)
```

**2. Cross-layer byte-budget blast radius** ([`fixtures/dotnet-kestrel-efcore`](./fixtures/dotnet-kestrel-efcore/), correlating `appsettings.json`, C# JWT/cookie code and EF Core `[MaxLength]`):

```text
$ lookapqc scan fixtures/dotnet-kestrel-efcore
[3/4] Byte-Budget Blast Radius
  [CRITICAL] LPQC011 Auth/TokenService.cs:19 [http_header] 4757 B -> limit 4096 B (ratio 1.16, size_overflow) | related: appsettings.json:9
  [CRITICAL] LPQC013 Auth/TokenService.cs:27 [http_cookie] 4830 B -> limit 4096 B (ratio 1.18, size_overflow) | related: Auth/TokenService.cs:19
  [CRITICAL] LPQC012 Data/ApiClient.cs:12 [schema_column] 2700 B -> limit 512 B (ratio 5.27, size_overflow)
```

Output trimmed. Each excerpt comes directly from a local `0.3.0` release build.

## Five deterministic primitives (CLI + MCP)

Every capability runs as a local CLI command and as an MCP tool over `stdio`:

| Command | MCP tool | What it does |
| :--- | :--- | :--- |
| `lookapqc scan` | `scan_cbom` | Single-pass correlation across infra, schemas, certificates and ASTs. Emits `terminal`, CycloneDX 1.6/1.7 CBOM, Compact Agent JSON (`1.1`) and SARIF 2.1.0. |
| `lookapqc plan` | `plan_migration` | Buckets findings into runtime-gated codemods, minimal-token agent refactors and external blockers (`jsonwebtoken`, `PyJWT`, `jjwt`, CA rotation), naming each JWT library's ML-DSA status from [`compat/`](./compat/). |
| `lookapqc codemod` | `apply_codemod` | Surgical, atomic, symlink-refusing edits to classical pins (nginx, OpenSSH, Go, JSSE, Dockerfile JVM options, C# `EnabledSslProtocols`) on confirmed modern runtimes. Dry-run by default; `--apply` writes. |
| `lookapqc slice` | `get_refactor_slice` | Minimal AST and schema blocks for a coding agent, with private keys redacted and token estimates reported. |
| `lookapqc verify` | `verify_sandbox` | Five pre-PR gates against a clean Git baseline, plus an optional allowlisted hybrid PQC TLS probe (`X25519MLKEM768`). |

Register `lookapqc-mcp` in Claude Code (`.mcp.json`), Cursor (`.cursor/mcp.json`) or Antigravity:

```json
{
  "mcpServers": {
    "lookapqc": {
      "command": "lookapqc-mcp",
      "args": ["--workspace-root", "/path/to/repo"]
    }
  }
}
```

By default, `lookapqc-mcp` is strictly read-only and offline: disk writes require `--allow-apply`, and TLS probes require `--allow-network-probe` plus at least one `--allow-probe-host`.

## Add to GitHub Actions (CI + SARIF)

Run `lookapqc` on pull requests to upload SARIF findings to GitHub Code Scanning and block PQC regressions against the base branch:

```yaml
name: PQC Pre-flight
on:
  pull_request:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  lookapqc:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Install LookAPQC v0.3.0
        run: |
          curl -fsSLO https://github.com/lucasmartins-ai/LookAPQC/releases/download/v0.3.0/lookapqc-v0.3.0-x86_64-unknown-linux-gnu.tar.gz
          curl -fsSLO https://github.com/lucasmartins-ai/LookAPQC/releases/download/v0.3.0/SHA256SUMS.txt
          grep 'x86_64-unknown-linux-gnu' SHA256SUMS.txt | sha256sum -c -
          tar -xzf lookapqc-v0.3.0-x86_64-unknown-linux-gnu.tar.gz lookapqc
          sudo install -m 755 lookapqc /usr/local/bin/

      - name: Scan and export SARIF + CycloneDX CBOM
        run: |
          lookapqc scan . \
            --policy ncsc-2028 \
            --cbom-spec 1.7 \
            --out-sarif lookapqc.sarif \
            --out-cbom cbom.cdx.json \
            --fail-on none

      - name: Upload SARIF to GitHub Code Scanning
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: lookapqc.sarif

      - name: Block PQC regressions against base branch
        run: lookapqc verify . --baseline origin/${{ github.base_ref }}
```

## Measured on 0.3.0

Measured on 2026-12-05 on an Apple M1 Max (macOS 27.2, `rustc 1.100.1`). Run `python3 scripts/benchmark.py` to reproduce the first two rows locally; [`docs/benchmarks.md`](./docs/benchmarks.md) holds the method and per-fixture numbers.

| What | Result | Source |
| :--- | :--- | :--- |
| Agent gate | `verify_sandbox` blocked **6 of 6** scripted agent mutations (draft `Kyber768`, `SSLv3` downgrade, `VarChar(128)` token column, `X25519MLKEM768` forced onto legacy OpenSSL, Kotlin `Kyber768` named group, C# `SslProtocols.Tls11`) and passed **6 of 6** codemod runs | `agent_benchmark.rs` |
| Scan time | **5.7 to 7.5 ms** median per fixture over 20 runs (4.1 ms process start-up); **13.5 ms** on this repository (208 files). Byte-identical output on every run | `scripts/benchmark.py` |
| Live TLS probe | On 2026-12-06, `verify --probe` negotiated **`X25519MLKEM768`** over TLS 1.3 with `cloudflare.com:443` (**5 of 5** runs, PASS) and got classical `X25519` from `github.com:443` (**5 of 5** runs, FAIL) | [`docs/benchmarks.md`](./docs/benchmarks.md#live-tls-probe-030) |

Scope notes for these measurements:
- The 12 fixtures are small synthetic repos (1 to 8 files), and the 6 mutations are the project's own scripted cases run through the library API. They verify gate behavior and fixture speed, not scan latency on a monorepo or catch rate on arbitrary LLM output.
- Across 17 slices from 8 short fixture files, `lookapqc slice` estimates 1,510 tokens vs. 2,393 for the full files (36.9% fewer, measured as bytes ÷ 4 with no model tokenizer). Release binaries are ~37 MB each; exact sizes and CI matrix details live in [`docs/benchmarks.md`](./docs/benchmarks.md).
- The probe row reflects how those two public hosts were configured on 2026-12-06 and changes whenever their TLS settings change.

## Who it is for

- **Platform and SRE teams** running TLS through nginx, Envoy, Caddy, OpenSSH, the JDK or .NET who need to see which services get hybrid PQC after a runtime upgrade and which ones a classical pin holds back.
- **Application teams** on TypeScript/JavaScript, Go, Python, Java, Kotlin, Scala or C# moving JWT or certificate signing to ML-DSA who want the exact headers, cookies and database columns that overflow first.
- **Engineering teams letting AI agents edit crypto code** who want a deterministic verification gate in front of pull requests.
- **Security and compliance owners** who need repeatable CycloneDX 1.6/1.7 CBOMs and SARIF 2.1.0 reports mapped to NCSC 2028, DORA or NIST IR 8547.

## Open core & roadmap

Everything in this repository is **Apache-2.0**: the CLI, the MCP server, every extractor, rules `LPQC001` to `LPQC013`, the codemods, the slicer and `verify_sandbox`. The next two language waves stay Apache-2.0 as well:
- **`0.4.0` (Wave 2):** C/C++ (OpenSSL family) and Rust (`rustls` + `openssl` crate)
- **`0.5.0` (Wave 3):** PHP (Laravel/Doctrine) and Ruby (Rails)

Commercial tooling begins after `0.5.0` for fleet multi-repository orchestration and signed compliance evidence bundles (see [`ROADMAP.md`](./ROADMAP.md)).

- **Found a false positive or want a language prioritized?** Open a [GitHub issue](https://github.com/lucasmartins-ai/LookAPQC/issues).
- **Planning a multi-repo rollout or NCSC 2028 / DORA / NIST IR 8547 compliance pilot?** Reach out at `lucas@lookadev.com`.

---

# Reference

## Why PQC migrations break in production

OpenSSL 3.5+, Go 1.24+ `crypto/tls`, OpenSSH 9.9+ (`mlkem768x25519-sha256`), Caddy 2.10+ and the JDK 27 SunJSSE provider offer hybrid key exchange by default. .NET on Linux follows the container's OpenSSL. Envoy 1.33+ accepts `X25519MLKEM768` in `ecdh_curves` while keeping X25519 and P-256 as its default curves. Each boundary lives in [`compat/`](./compat/) with its primary source. Outages come from the seams between layers:

1. **A classical pin overrides the new default, and a blind fix breaks old containers.** `ssl_ecdh_curve prime256v1;`, Go `tls.Config.CurvePreferences`, JSSE `setNamedGroups` or `-Djdk.tls.namedGroups`, a C# `SslProtocols.Tls12` cap or an OpenSSH `KexAlgorithms` list keeps the service classical. Add `X25519MLKEM768` to an nginx config on Debian Bookworm (OpenSSL 3.0) and `nginx -t` fails at deploy time.
2. **ML-DSA artifacts outgrow byte budgets set for RSA and ECDSA.** An ML-DSA-65 signature is 3,309 B. LookAPQC projects an ML-DSA-65 JWT at 4,757 B as a bearer header, over any 4 KB header limit in the path, and at 4,830 B as a `Set-Cookie`, over the 4,096 B browser cookie limit (RFC 6265). An encoded public key comes to 2,700 B, against `VARCHAR(512)` or JPA `@Column(length = 255)` columns. Certificate chains can pass the 14,600 B TCP initial window (IW10). A hybrid `ClientHello` (about 1,620 B) no longer fits one 1,500 B Ethernet frame; TCP handles that, though some legacy middleboxes do not, so LookAPQC reports it as an advisory.
3. **False urgency burns sprints.** A short-lived JWT signature carries a forge-later risk, so LookAPQC labels it `ForgeLaterEphemeral` and keeps it out of the harvest-now-decrypt-later class. 256-bit symmetric ciphers (`AES-256-GCM`, `ChaCha20-Poly1305`) keep a 128-bit margin against Grover's algorithm, and LookAPQC reports them as quantum-safe. It computes Mosca urgency only when you declare `data_retention_years`.

## CLI workflows

```bash
# Terminal audit under the NCSC 2028 policy (default)
lookapqc scan .

# CycloneDX CBOM, SARIF and Compact Agent JSON in one pass, with a CI fail gate
lookapqc scan . \
  --policy ncsc-2028 \
  --target-dsa ml-dsa-65 \
  --cbom-spec 1.7 \
  --out-cbom cbom.cdx.json \
  --out-sarif lookapqc.sarif \
  --out-json agent-summary.json \
  --fail-on blocker

# Migration plan
lookapqc plan . --format json

# Runtime-gated pin codemods (dry-run, then write)
lookapqc codemod .
lookapqc codemod . --apply

# Minimal-token slices for a coding agent
lookapqc slice . --all-agent-refactors --format json

# Pre-PR verification against HEAD, with an allowlisted live hybrid PQC TLS probe
lookapqc verify . --baseline HEAD --format json
lookapqc verify . --baseline HEAD \
  --allow-network-probe \
  --allow-probe-host staging.example.com \
  --probe staging.example.com:443

# Starter lookapqc.toml (policy overrides, services, Mosca data retention)
lookapqc init
```

Exit codes: `0` clean, below the `--fail-on` threshold, or all gates passed; `1` `--fail-on` threshold reached or a `verify`/`codemod` safety gate failed; `2` CLI syntax error, invalid config, SSRF allowlist denial or unreadable path.

## MCP server (`lookapqc-mcp`)

Flags: `--workspace-root <DIR>`, `--allow-apply`, `--allow-network-probe`, `--allow-probe-host <HOST>`, `--probe-timeout-ms <MS>`.

- `--workspace-root` confines every read, write, slice and verify call to one canonical, non-symlink directory.
- `apply_codemod` with `apply: true` stays disabled unless you pass `--allow-apply`.
- Network TLS probes stay disabled unless you pass `--allow-network-probe` and at least one `--allow-probe-host <HOST>`. The SSRF policy rejects private IPs, link-local metadata endpoints and loopback; loopback probing is always off in MCP mode.

## Coverage

| Layer | Formats and surfaces |
| :--- | :--- |
| **Runtimes & containers** | `Dockerfile` (multi-stage, `ARG`, OpenSSL hints, JDK and `mcr.microsoft.com/dotnet/*` images, `-Djdk.tls.namedGroups` options), `go.mod`, `Cargo.toml`, `package.json`, `package-lock.json`, `pnpm-lock.yaml`, `pyproject.toml`, `requirements*.txt` |
| **JVM & .NET manifests** | `pom.xml`, `build.gradle(.kts)`, `build.sbt`, `.java-version`, `.sdkmanrc`, `.tool-versions`, `*.csproj`, `Directory.Packages.props`, `Directory.Build.props`, `global.json`, `packages.lock.json` |
| **Proxies, app servers & SSH** | `nginx.conf` (`include` traversal and `http -> server -> location` inheritance), `sshd_config`, `envoy.yaml`, `Caddyfile`, Spring Boot `application*.properties` / `application*.yml`, ASP.NET Core `appsettings*.json` (Kestrel limits) |
| **Cloud IaC** | Terraform/HCL (`*.tf`: AWS ALB/CloudFront, Cloudflare, GCP SSL policies) |
| **Keys & certificates** | `.pem`, `.crt`, `.cer`, `.key`, `.pub` (X.509 DER and PEM parsing, header-only key inspection) |
| **Schemas & ORMs** | SQL DDL (`.sql`), Prisma (`schema.prisma`), Drizzle ORM (TypeScript), JPA `@Column(length)` (Java/Kotlin/Scala), EF Core `[MaxLength]` / `[StringLength]` / `HasMaxLength` (C#) |
| **Application AST** | TypeScript/JavaScript, Go, Python, Java, Kotlin, Scala and C# through embedded `tree-sitter` grammars, plus obsolete round-3 draft detection (`Kyber*`, `Dilithium*`, `Falcon*`, `SPHINCS+`, hybrid draft group names such as `X25519Kyber768Draft00`) |

Runtime boundaries (OpenSSL 3.5, Go 1.24, OpenSSH 9.9, Envoy 1.33, Caddy 2.10, JDK 27, .NET image OS mappings, app-server header defaults, JWT library ML-DSA status) come from the versioned compatibility database in [`compat/`](./compat/). Every entry names its primary source and verification date; `[compat] db_dir` in `lookapqc.toml` merges your own entries over it.

### JVM & .NET rule mapping

| Signal | Java / Kotlin / Scala | C# | Rule |
| :--- | :--- | :--- | :--- |
| Long-lived signature | `KeyPairGenerator.getInstance("RSA"/"EC")`, `Signature.getInstance("SHA256withRSA")` | `RSA.Create`, `RSACryptoServiceProvider`, `ECDsa.Create` | `LPQC008` |
| Key-exchange pin | `SSLParameters.setNamedGroups`, `jdk.tls.namedGroups` (code or Dockerfile `-D`) | `CipherSuitesPolicy`, `ECDiffieHellman.Create(curve)` | `LPQC003` / `LPQC004` / `LPQC006` |
| Protocol cap | `SSLContext.getInstance("TLSv1.2")`, `setProtocols`, `jdk.tls.client.protocols` | `SslProtocols.Tls12`, `ServicePointManager.SecurityProtocol` | `LPQC003`; `LPQC002` below TLS 1.2 |
| Default TLS | `SSLContext.getDefault()`, `HttpClient.newHttpClient()` | `SslStream`, `HttpClient`, Kestrel `UseHttps` | asset, `LPQC004` / `LPQC006` |
| Broken cipher | `Cipher.getInstance("DES…"/"RC4"/"…/ECB/…")` | `DES`, `TripleDES`, `RC2`, `CipherMode.ECB` | `LPQC002` |
| Ephemeral JWT | jjwt, auth0 java-jwt, nimbus RS/ES algorithms | `SigningCredentials` with `SecurityAlgorithms.RsaSha256` / `EcdsaSha256` | `LPQC007` + `LPQC011` |
| Cookie | servlet `Cookie`, Spring `ResponseCookie.from` | `Response.Cookies.Append` | `LPQC013` |
| DB column | JPA `@Column(length = N)` (omitted -> 255) | `[MaxLength(N)]`, `[StringLength(N)]`, `HasMaxLength(N)` | `LPQC012` |
| Header limit | `server.max-http-request-header-size` (default 8 KB) | `Kestrel:Limits:MaxRequestHeadersTotalSize` (default 32 KB) | `LPQC011` |
| PQC in use | `"ML-DSA-*"`, `"ML-KEM-*"`, `"SLH-DSA-*"` | `MLKem`, `MLDsa`, `SlhDsa`, `CompositeMLDsa` | `QuantumSafe` asset |
| Obsolete draft | `Kyber*`, `Dilithium*` identifiers, strings, comments, `X25519Kyber768Draft00` group names | same | `LPQC001` |

JSSE pins resolve against the final-stage JDK image (JDK 27+ enables `X25519MLKEM768` by default); a build target alone never makes a pin codemod-safe. .NET pins resolve against the container's OpenSSL, never `<TargetFramework>`.

## Rules

| Rule | Name | Fires when |
| :--- | :--- | :--- |
| `LPQC001` | `obsolete-draft-algorithm` | A pre-standard round-3 or draft PQC identifier appears (`Kyber768`, `X25519Kyber768Draft00`, `Dilithium3`). |
| `LPQC002` | `legacy-protocol-or-weak-key` | TLS below 1.2, an RSA key under 2048 bits, a DSA key, a SHA-1 signature, or an ECB/DES/RC4 cipher. |
| `LPQC003` | `tls-kex-blocked-by-pin` | A classical curve or TLS pin blocks the PQC default on a runtime that supports it. |
| `LPQC004` | `tls-kex-blocked-by-runtime` | The OS, OpenSSL, Go or JDK runtime cannot negotiate hybrid key exchange until you upgrade it. |
| `LPQC005` | `ssh-kex-blocked-by-pin` | `sshd_config` pins classical `KexAlgorithms` over the OpenSSH PQC default. |
| `LPQC006` | `tls-kex-unknown-runtime` | A classical TLS config or pin appears with no detectable runtime. |
| `LPQC007` | `ephemeral-jwt-external-blocker` | The JWT library in use lacks RFC 9964 (ML-DSA) support at the pinned version. |
| `LPQC008` | `long-lived-signature-classical` | Classical asymmetric signing or certificate material needs a PKI/CA migration. |
| `LPQC009` | `client-hello-mtu-mss-overflow` | Advisory: the projected hybrid `ClientHello` spans more than one TCP segment or the configured MTU. |
| `LPQC010` | `x509-chain-iw10-budget` | Advisory: the projected PQC server first flight approaches or exceeds TCP IW10. |
| `LPQC011` | `http-header-jwt-buffer-budget` | A projected ML-DSA bearer JWT exceeds or approaches the smallest proxy or server header limit in its service. |
| `LPQC012` | `schema-column-size-overflow` | A database or ORM column is shorter than the projected PQC artifact. |
| `LPQC013` | `browser-cookie-jwt-overflow` | A projected ML-DSA JWT in `Set-Cookie` exceeds or approaches the 4,096 B RFC 6265 limit. |

Pins and runtimes resolve per monorepo service (nearest ancestor, or `[[services]]` in `lookapqc.toml`), and `GODEBUG=tlsmlkem=0` counts as a pin. Policies: **`ncsc-2028`** (default), **`dora`** and **`nist-8547`**. Mosca urgency (`x + y > z`) runs only when `data_retention_years` is declared in `lookapqc.toml`.

## Security and determinism guarantees

- **Private-key redaction:** raw key bytes and base64 payloads from `.key` files and `BEGIN * PRIVATE KEY` PEM blocks never reach `FactStore`, diagnostics, slices or reports.
- **Safe traversal:** `follow_links(false)`, bounded reads (`--max-file-bytes`, 512 KiB cap for keys and certificates), an 8 KiB NUL-byte binary check, and per-file `ScanDiagnostic` records instead of panics on malformed input.
- **Byte-for-byte reproducible output:** repo-relative POSIX paths, canonical sorting, no wall-clock timestamps unless you pass `--timestamp`, and a deterministic CycloneDX `serialNumber` (UUIDv5 over the report digest).
- **Zero-C core:** `lookapqc-core` and `lookapqc-codemod` have no C/C++ crypto dependencies; `rustls` and `aws-lc-rs` sit behind the `live-tls-probe` feature of `lookapqc-verify`.
- **Vulnerability disclosure:** see [`SECURITY.md`](./SECURITY.md).

## Known limitations

- `plan` counts codemod-safe `LPQC003` findings that have no surgical handler (for example `jdk.tls.client.protocols`) as `auto_codemod`; `codemod` then refuses them and points to `lookapqc slice`.
- `CipherSuitesPolicy`, `ServicePointManager.SecurityProtocol` and `jdk.tls.client.protocols` pins, and `-Djdk.tls.namedGroups` pins inherited from a non-final Dockerfile stage, go to the slicer rather than the codemod.
- A finding on a field (a JPA or EF Core column) slices to the whole enclosing class.
- Layer-1 codemod verification re-checks each patched file only; `verify` covers the rest of the tree afterwards.
- Baseline-only `verify` compares against a `git archive` snapshot, which leaves out submodules, `export-ignore` paths and files above the size cap, so a PEM private key in those paths counts as new. It also skips the default build directories (`target`, `build`, `bin`, `obj`, `node_modules` and others) and compares per path, so a moved file with an existing key reports it again.
- Draft names that put a letter right before the KEM token (`HybridKyber768`) do not match the obsolete-draft detector.
- .NET `LPQC007` findings carry no related `.csproj` span, and `plan` does not compare a pinned `System.IdentityModel.Tokens.Jwt` version with the 8.19 ML-DSA boundary.
- C/C++, Rust, PHP and Ruby source is not parsed yet (see [`ROADMAP.md`](./ROADMAP.md)).

[`CHANGELOG.md`](./CHANGELOG.md) `[0.3.0]` has the complete list.

## Documentation

- [`ARCHITECTURE.md`](./ARCHITECTURE.md): crate boundaries, correlation pipeline, architectural decision records
- [`AGENTS.md`](./AGENTS.md): engineering invariants and extension checklists
- [`CHANGELOG.md`](./CHANGELOG.md): release history
- [`ROADMAP.md`](./ROADMAP.md): language waves and the commercial horizon
- [`SECURITY.md`](./SECURITY.md): security guarantees and vulnerability reporting
- [`docs/benchmarks.md`](./docs/benchmarks.md): measurement method and full results
- [`docs/superpowers/specs/`](./docs/superpowers/specs/): Phase 1 to 3 and wave-1 design specifications

## License

Apache License, Version 2.0. See [`LICENSE`](./LICENSE).
