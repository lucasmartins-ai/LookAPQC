# LookAPQC Phase 1 Design Specification — Pre-flight & Blast-Radius Guardrail

- **Status:** Draft for Review
- **Date:** 2026-12-04
- **License Target:** Apache-2.0 (Open-Core foundation)
- **Scope:** Phase 1 Core CLI & Correlation Engine (`lookapqc-core` + `lookapqc-cli`)

---

## 1. Overview & Product Positioning

LookAPQC is a local-first, deterministic Rust **Pre-flight & Blast-Radius Guardrail** for Post-Quantum Cryptography (PQC) readiness.

Modern cryptographic runtimes released in 2025–2026—including OpenSSL 3.5+, Go 1.24+, OpenSSH 9.9+, and `rustls` 0.23.27+—already enable hybrid PQC key exchange (`X25519MLKEM768` / `mlkem768x25519-sha256`) by default. Meanwhile, passive CBOM scanners (`CBOMkit`, `cdxgen`, `qScan`) already inventory cryptographic assets, leaving a different operational gap: **pre-merge cross-layer verification**.

LookAPQC differentiates by correlating codebase, runtime base images, proxy configurations, certificates, and database schemas before deployment to answer three deterministic questions:

1. **Runtime & Pin Readiness:** Where are modern PQC defaults actively blocked by classical algorithm pins (`ssl_ecdh_curve`, `CurvePreferences`, `KexAlgorithms`) versus blocked by outdated base images/libraries (`OpenSSL < 3.5`, `Go < 1.24`, SDKs lacking RFC 9964 support)?
2. **Deterministic Byte-Budget Blast Radius:** Where will enabling PQC key exchanges, certificates, or signatures silently break production limits? Specifically:
   - TLS `ClientHello` (~1,620 B with `X25519MLKEM768`) vs. IPv4 TCP MSS (1,460 B), Ethernet MTU (1,500 B), and QUIC Initial packet limits (1,200 B).
   - X.509 ML-DSA certificate chains vs. TCP IW10 (~14,600 B).
   - RFC 9964 `ML-DSA-*` JWTs (`Authorization: Bearer ...`) vs. reverse proxy header buffers (Nginx `large_client_header_buffers`, Node `maxHeaderSize`).
   - Database storage columns (`VARCHAR(N)` / `CHAR(N)` in SQL, Prisma, and Drizzle) vs. PQC token, signature, public key, and certificate lengths.
3. **Threat-Class & Compliance Discipline:** Strict separation of Harvest-Now-Decrypt-Later (`HndlConfidentiality`) risks from long-lived signing (`ForgeLaterLongLived`), ephemeral token signing (`ForgeLaterEphemeral`), and pre-standard draft names (`HygieneObsolete`). Aligned with **NCSC 2028** (default profile), **DORA**, and **NIST IR 8547**.

---

## 2. Phase 1 Scope & Explicit Boundaries

### 2.1 In Scope (Phase 1)

- **Workspace Crates:**
  - `lookapqc-core`: pure analysis library (no stdout/stderr output, no process exit codes).
  - `lookapqc-cli`: static CLI binary (`lookapqc`) supporting `scan` and `init`.
- **Surfaces & Extractors:**
  - **Infrastructure & Runtimes:** `Dockerfile` (`FROM` base image inference + `apt`/`apk` OpenSSL hints), `nginx.conf` (including relative `include`s and block inheritance), `sshd_config`, X.509/PEM files (`.pem`, `.crt`, `.cer`, `.key`, `.pub`), and dependency manifests/lockfiles (`package.json`, `package-lock.json`, `pnpm-lock.yaml`, `go.mod`, `Cargo.toml`, `pyproject.toml`, `requirements.txt`).
  - **Data Schemas:** SQL DDL/migrations (`.sql`), Prisma (`schema.prisma`), and Drizzle TypeScript schemas (`varchar(..., { length })`).
  - **Application AST (`tree-sitter`):** TypeScript / JavaScript, Go, and Python.
- **Correlation Engines:**
  - Runtime & Pin Resolver (`runtime_pin`)
  - Size Blast-Radius Engine (`blast_radius`)
  - Policy & Risk Engine (`policy_risk`)
- **Configuration & Outputs:**
  - Optional `lookapqc.toml` for overrides (policy profile, target DSA parameter set, MTU budget, ignores, opt-in Mosca retention horizon).
  - Four deterministic renderers: `terminal`, `cyclonedx` (CycloneDX 1.7 CBOM), `agent-json` (`schema_version: "1.0"`), and `sarif` (SARIF 2.1.0), writable individually or simultaneously in one pass.

### 2.2 Out of Scope (Deferred to Phases 2–3)

- `plan_migration`, `apply_codemod`, and `get_refactor_slice` primitives (**Phase 2**).
- Local MCP `stdio` server and `verify_sandbox` live TLS/staging handshake probing (**Phase 3**).
- Direct `aws-lc-rs` / `rustls` cryptographic runtime dependencies (**Phase 3**).
- Additional extractors such as Envoy, Terraform/HCL, Java, C#, or Rust AST (**Post-Phase 1**).

---

## 3. Workspace & Dependency Architecture

### 3.1 Cargo Workspace Layout

```text
LookAPQC/
├── Cargo.toml                  # workspace (edition = "2024", license = "Apache-2.0", rust-version = "1.87")
├── Cargo.lock                  # committed for reproducible binary builds
├── crates/
│   ├── lookapqc-core/
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── config.rs       # lookapqc.toml schema & precedence merge
│   │       ├── model/          # SourceSpan, FactStore, Finding, Report, ScanDiagnostic
│   │       ├── walker.rs       # ignore-based deterministic file traversal
│   │       ├── extractors/
│   │       │   ├── mod.rs
│   │       │   ├── runtime.rs  # Dockerfile + package/lockfile parsers
│   │       │   ├── nginx.rs    # recursive include + http/server/location inheritance
│   │       │   ├── openssh.rs  # sshd_config first-match parser
│   │       │   ├── pem.rs      # x509-parser + pem header-only private key inspection
│   │       │   ├── schema.rs   # SQL (sqlparser + fallback), Prisma, Drizzle
│   │       │   └── ast/
│   │       │       ├── mod.rs
│   │       │       ├── ts_js.rs
│   │       │       ├── go.rs
│   │       │       └── python.rs
│   │       ├── engines/
│   │       │   ├── mod.rs
│   │       │   ├── runtime_pin.rs
│   │       │   ├── blast_radius.rs
│   │       │   └── policy_risk.rs
│   │       └── renderers/
│   │           ├── mod.rs
│   │           ├── terminal.rs
│   │           ├── cyclonedx.rs
│   │           ├── agent_json.rs
│   │           └── sarif.rs
│   └── lookapqc-cli/
│       ├── Cargo.toml
│       └── src/
│           └── main.rs         # clap CLI, config loading, multi-file output, exit codes
└── fixtures/                   # 5 synthetic repos + golden contract outputs
```

### 3.2 Phase 1 Dependency Policy

Phase 1 avoids C/C++ cryptographic toolchains (`aws-lc-rs`, CMake, system OpenSSL) so the static binary builds cleanly across targets:

- **Core & Parsing:** `ignore`, `rayon`, `x509-parser`, `pem`, `sqlparser`, `serde`, `serde_json`, `toml`, `thiserror`, `sha2` / `uuid` (for deterministic UUIDv5 CBOM serial numbers).
- **AST Grammars:** `tree-sitter`, `tree-sitter-typescript`, `tree-sitter-javascript`, `tree-sitter-go`, `tree-sitter-python`.
- **CLI:** `clap` (derive).

---

## 4. Traversal & Non-Negotiable Invariants

### 4.1 Deterministic Traversal (`walker.rs`)

- Uses `ignore::WalkBuilder` respecting `.gitignore` and `.lookapqcignore`.
- **Symlinks disabled by default** (`follow_links(false)`) to prevent path traversal outside the repository root and directory loops.
- **Binary file skip:** inspects up to the first 8,192 bytes and skips files containing a `0x00` NUL byte (unless recognized as a DER certificate extension when explicitly handled; Phase 1 PEM/CRT parser handles ASCII PEM and binary `.crt`/`.cer` DER within size bounds).
- **Size limits:** defaults to `2_097_152` bytes (2 MiB) for source/config/schema files (`--max-file-bytes` override) and `524_288` bytes (512 KiB) for certificate/PEM files. Files exceeding limits emit a `ScanDiagnostic` (`FileTooLarge`) and are skipped safely.

### 4.2 Hard Invariants

1. **Secret-Handling Invariant:** Files matching `.key` or PEM blocks matching `BEGIN * PRIVATE KEY` (e.g., `RSA PRIVATE KEY`, `EC PRIVATE KEY`, `PRIVATE KEY`, `OPENSSH PRIVATE KEY`) MUST NEVER have raw key bytes, PEM body lines, or base64 material copied into `FactStore`, `ScanDiagnostic`, logs, or any rendered report. Only key metadata (detected algorithm, bit length when safely derivable from header/ASN.1 structure, `SourceSpan`) may be recorded.
2. **Determinism Invariant:** File extraction runs in parallel via `rayon`, followed by canonical sorting across all facts, findings, and diagnostics using `(path_posix, start_line, end_line, rule_id, id)`. All emitted paths are repo-relative with POSIX `/` separators. Wall-clock timestamps are omitted by default (opt-in via `--timestamp`), and CycloneDX `serialNumber` is computed deterministically as a UUIDv5 derived from the SHA-256 digest of the canonical finding/asset list. Two parallel executions on an unchanged directory MUST produce byte-for-byte identical outputs.
3. **No-Panic Invariant:** Zero `.unwrap()` or `.expect()` calls on untrusted repository inputs (file contents, non-UTF-8 paths, malformed SQL/AST, corrupt PEM/DER, or invalid `nginx.conf` syntax). Errors are isolated to the failing file via `ScanDiagnostic` without aborting the repository scan.

---

## 5. Unified Intermediate Model (`FactStore`) & Extractors

Extractors emit typed facts anchored to `SourceSpan` rather than standalone alerts:

```rust
pub struct SourceSpan {
    pub path: String,       // repo-relative POSIX path
    pub start_line: u32,    // 1-indexed
    pub end_line: u32,      // 1-indexed
    pub start_col: u32,     // 1-indexed
    pub end_col: u32,       // 1-indexed
}
```

### 5.1 Fact Types in `FactStore`

1. **`RuntimeFact`**
   - `kind`: `OsBaseImage` | `OpenSslHint` | `GoToolchain` | `OpenSshRuntime` | `NodeRuntime` | `PythonRuntime` | `PackageDependency`
   - `name`: e.g., `"openssl"`, `"go"`, `"jsonwebtoken"`, `"jose"`, `"PyJWT"`, `"golang-jwt"`, `"cryptography"`
   - `version_raw`: extracted string (e.g., `"debian:bookworm"`, `"1.24.1"`, `"^9.0.2"`)
   - `confidence`: `Exact` (lockfile / `go.mod` / explicit package pin) | `InferredFromBaseImage` (OS mapping from `Dockerfile` `FROM`) | `Unknown`
   - `span`: `SourceSpan`
2. **`ProxyFact`**
   - `system`: `Nginx` | `OpenSsh`
   - `scope_path`: e.g., `["http", "server", "location /api"]` or `["global"]` / `["Match User ..."]`
   - `directive`: `SslProtocols` | `SslEcdhCurve` | `SslCiphers` | `LargeClientHeaderBuffers` | `ClientHeaderBufferSize` | `KexAlgorithms` | `HostKeyAlgorithms` | `PubkeyAcceptedAlgorithms` | `Ciphers`
   - `values`: normalized list of tokens / parsed byte limits
   - `effective_header_limit_bytes`: `Option<usize>` (for Nginx buffer directives)
   - `span`: `SourceSpan`
3. **`CertFact`**
   - `kind`: `X509Certificate` | `PrivateKeyHeader` | `SshPublicKey`
   - `subject_cn`: `Option<String>` (certificates only; redacted/omitted for private keys)
   - `public_key_alg`: normalized algorithm (`RSA`, `ECDSA-P256`, `ECDSA-P384`, `Ed25519`, `ML-DSA-65`, `Unknown`)
   - `key_bits`: `Option<u32>`
   - `signature_alg`: `Option<String>`
   - `der_bytes`: `Option<usize>`
   - `chain_length`: `u32` (number of certificates parsed in a bundle)
   - `not_after_epoch`: `Option<i64>`
   - `span`: `SourceSpan`
4. **`SchemaFact`**
   - `source`: `SqlDdl` | `Prisma` | `DrizzleTs`
   - `table_name`: `String`
   - `column_name`: `String`
   - `artifact_hint`: `Token` | `Signature` | `PublicKey` | `Certificate`
   - `declared_type`: `String` (e.g., `"VARCHAR(512)"`, `"@db.VarChar(255)"`, `"varchar({ length: 128 })"`)
   - `max_length`: `Option<usize>` (`None` for unbounded `TEXT` / `VARCHAR`)
   - `span`: `SourceSpan`
5. **`CryptoFact`**
   - `language`: `TypeScript` | `JavaScript` | `Go` | `Python`
   - `library`: e.g., `"node:crypto"`, `"node:tls"`, `"jsonwebtoken"`, `"jose"`, `"crypto/tls"`, `"golang-jwt"`, `"ssl"`, `"cryptography"`, `"PyJWT"`
   - `api_symbol`: call or configuration symbol
   - `algorithm`: normalized identifier or `"default"` (for implicit `tls.Config{}` / `https.createServer`)
   - `purpose`: `KeyExchange` | `DataEncryption` | `SignatureLongLived` | `SignatureEphemeralToken` | `ProtocolConfig`
   - `is_explicit_pin`: `bool`
   - `is_obsolete_draft`: `bool`
   - `span`: `SourceSpan`
6. **`ScanDiagnostic`**
   - `path`: `String`
   - `extractor`: `String`
   - `kind`: `ParseError` | `IncludeCycle` | `IncludeDepthExceeded` | `FileTooLarge` | `UnsupportedEncoding`
   - `message`: `String`

### 5.2 Dedicated Extractor Rules

- **Nginx (`extractors/nginx.rs`):**
  - Resolves relative `include` directives within the repository root with a visited-path cycle guard and maximum include depth of `16`.
  - Tracks block inheritance (`http -> server -> location`) so child blocks inherit parent `ssl_*` and buffer settings unless overridden locally.
  - Parses `large_client_header_buffers <num> <size>` (converting `k`/`K`, `m`/`M`) and `client_header_buffer_size <size>`; computes `effective_header_limit_bytes` from the single-header buffer ceiling (`size` in `large_client_header_buffers`, defaulting to `8,192` bytes when Nginx is present without explicit override).
- **OpenSSH (`extractors/openssh.rs`):**
  - Parses `sshd_config` honoring OpenSSH first-match semantics (for repeated global directives, the first directive wins; `Match` blocks are tracked as scoped contexts).
  - Extracts `KexAlgorithms`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`, and `Ciphers`, including `+`/`-`/`^` prefix modifiers.
- **Schemas (`extractors/schema.rs` + Drizzle in `ast/ts_js.rs`):**
  - Uses `sqlparser` (`PostgreSQL` / `MySQL` / `Generic` dialects) with a resilient line-level `CREATE TABLE` / `ALTER TABLE` fallback when migrations contain non-standard template variables.
  - Parses `schema.prisma` `model` blocks and `@db.VarChar(N)` / `@db.Char(N)` attributes.
  - **False-positive control:** A column is emitted as a `SchemaFact` only if its normalized lowercase name matches a positive pattern AND does not match any negative exclusion:
    - **Positive patterns (`artifact_hint`):**
      - `Token`: `jwt`, `token`, `access_token`, `refresh_token`, `id_token`, `auth_token`, `bearer_token`, `session_jwt`
      - `Signature`: `signature`, `sig`, `jws`
      - `PublicKey`: `public_key`, `pubkey`, `jwks`
      - `Certificate`: `cert`, `certificate`, `x509`, `pem`
    - **Negative exclusions (always ignored):** `*_id`, `*_hash`, `*_at`, `*_date`, `*_time`, `*_count`, `*_type`, `*_status`, `*_version`, `*_enabled`, `*_expires*`, `csrf_token`, `reset_token`, `verification_token`, `invite_token`, `mfa_token`, `otp_token`.
- **AST (`extractors/ast/{ts_js,go,python}.rs`):**
  - Single-file import resolution (maps aliases like `import * as jwt from 'jsonwebtoken'` or `import mytls "crypto/tls"`) and single-file local constant resolution (`const ALG = 'RS256'`, Go `const`, Python module-level uppercase constants).
  - Recognizes implicit defaults (`tls.Config{}` without `CurvePreferences`, `https.createServer(...)` without `ecdhCurve`) as `is_explicit_pin: false` so `runtime_pin` can evaluate whether the underlying runtime protects them by default.
  - Flags obsolete NIST round-3 / draft algorithm identifiers (`Kyber`, `Kyber512`, `Kyber768`, `Kyber1024`, `Dilithium`, `Dilithium2`, `Dilithium3`, `Dilithium5`, `SPHINCS+`, `Falcon-512` draft references) with `is_obsolete_draft: true`.

---

## 6. Correlation Engines

The three engines execute sequentially over the completed `FactStore`.

### 6.1 Runtime & Pin Resolver (`engines/runtime_pin.rs`)

Uses an embedded, versioned compatibility matrix:

| Runtime / Library | PQC-Capable Baseline | Incompatible / Legacy Examples | Notes |
| --- | --- | --- | --- |
| OpenSSL | `>= 3.5.0` | `< 3.5` (3.0, 3.2, 3.3, 3.4) | `X25519MLKEM768` enabled by default in TLS 1.3 |
| Base OS Images | `debian:trixie` (13+), `ubuntu:25.04`+, `alpine:3.22`+ | `debian:bookworm` (12), `debian:bullseye` (11), `ubuntu:22.04`, `ubuntu:24.04`, `alpine:3.21` and older | Mapped to `InferredFromBaseImage` OpenSSL versions |
| Go Toolchain | `>= 1.24.0` | `< 1.24.0` | `X25519MLKEM768` default in `crypto/tls` when `CurvePreferences` is nil |
| OpenSSH | `>= 9.9` (`>= 10.0` `mlkem768x25519-sha256` default) | `< 9.9` | Checks explicit `KexAlgorithms` overrides |
| `jsonwebtoken` (Node) | No RFC 9964 (`ML-DSA-*`) support | All current versions in matrix | Triggers `ExternalBlocker` when signing/verifying JWTs |
| `jose` (Node) | Checks lockfile version vs. matrix threshold | Older major versions without `AKP`/`ML-DSA-*` | Updates via matrix table |
| `PyJWT` / `cryptography` | Checks lockfile / `pyproject.toml` vs. matrix | Legacy `PyJWT` without `ML-DSA-*` | Triggers `ExternalBlocker` |
| `golang-jwt` | Checks `go.mod` version vs. matrix | Versions without RFC 9964 `SigningMethod` | Triggers `ExternalBlocker` |

**Readiness Taxonomy (`ReadinessStatus`):**
- `QuantumSafe`: Already configured with NIST-standardized PQC (`X25519MLKEM768`, `ML-KEM-*`, `ML-DSA-*`, `SLH-DSA-*`, `mlkem768x25519-sha256`).
- `ReadyByDefault`: Runtime meets PQC baseline and no classical pin or legacy protocol restricts it (e.g., Go `>= 1.24` with empty `tls.Config{}` or Nginx on OpenSSL `>= 3.5` without `ssl_ecdh_curve` pin).
- `BlockedByPin`: Runtime positively meets PQC baseline, **but** an explicit classical setting disables PQC (e.g., `ssl_ecdh_curve prime256v1;`, `CurvePreferences: []tls.CurveID{tls.CurveP256}`, `KexAlgorithms curve25519-sha256`, or TLS max version `< 1.3`).
- `BlockedByRuntime`: Base image or toolchain version is below the PQC baseline (`OpenSSL < 3.5`, `Go < 1.24`).
- `ExternalBlocker`: Application-level library/SDK (`jsonwebtoken`, `PyJWT`, `golang-jwt`) or external IdP contract does not support target PQC algorithms in the current dependency version.
- `ObsoleteDraft`: Pre-standard draft algorithm name detected (`Kyber*`, `Dilithium*`, `SPHINCS*`).
- `UnknownRuntime`: Classical pin or config found without any detectable `Dockerfile` / `go.mod` / runtime baseline in the repository.

**Codemod Safety Gate:**
- `safe_to_codemod` is `true` **if and only if** `readiness == ReadinessStatus::BlockedByPin` AND the correlated `RuntimeFact` has confidence `Exact` or `InferredFromBaseImage` meeting the PQC baseline.
- `BlockedByRuntime`, `UnknownRuntime`, and `ExternalBlocker` ALWAYS set `safe_to_codemod = false`.

### 6.2 Size Blast-Radius Engine (`engines/blast_radius.rs`)

Uses deterministic constants derived from FIPS 203, FIPS 204, and RFC 9964:

| Algorithm / Profile | Public Key (B) | Signature / KeyShare (B) | Projected Compact JWT (B) | Projected PEM Public Key (B) | Projected X.509 DER Cert (B) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `X25519MLKEM768` | — | `1,216` (`32 + 1,184`) | — | — | — |
| `ML-DSA-44` | `1,312` | `2,420` | `3,550` | `1,850` | `4,200` |
| `ML-DSA-65` *(default)* | `1,952` | `3,309` | `4,750` | `2,700` | `5,800` |
| `ML-DSA-87` | `2,592` | `4,627` | `6,500` | `3,550` | `7,800` |

*TLS `ClientHello` projection:* `350 B` classical TLS 1.3 baseline + `1,216 B` `X25519MLKEM768` key share + `54 B` extension framing = **`1,620 B`**.

**Four Deterministic Budget Checks:**
1. **`ClientHello` vs. Transport MTU/MSS:** Whenever TLS PQC key exchange is active or targeted (`ReadyByDefault`, `BlockedByPin`, `QuantumSafe` on TLS), evaluates `1,620 B` against:
   - IPv4 TCP MSS (`1,460 B`) → `SizeOverflow` (triggers staging middlebox fragmentation check).
   - Ethernet MTU (`1,500 B`, overridable via `network.mtu` in `lookapqc.toml`) → `SizeOverflow` if `1,620 > mtu`.
   - QUIC Initial (`1,200 B`, evaluated if HTTP/3 / QUIC config detected or configured) → `SizeOverflow`.
2. **X.509 Chain vs. TCP IW10 (`14,600 B`):** For each `CertFact` bundle (`chain_length >= 1`), computes `chain_length * projected_cert_der_bytes`. Emits `SizeOverflow` if `> 14,600 B`, or `SizeTight` if `> 10,220 B` (70% of IW10, leaving room for TLS record framing).
3. **Authorization Header vs. Proxy/Server Buffer:** When JWT signing/verification (`CryptoFact`) exists in the repo, computes `Authorization: Bearer <JWT>` length (`7 + projected_jwt_bytes`, i.e., `4,757 B` for `ML-DSA-65`) and checks against:
   - Parsed Nginx `effective_header_limit_bytes` (or Nginx default `8,192 B` when `nginx.conf` is present without explicit `large_client_header_buffers`).
   - Node HTTP server default (`16,384 B`) if Node runtime is present without Nginx.
   - Emits `SizeOverflow` if `projected > limit`, or `SizeTight` if `projected > 0.70 * limit` (since `Cookie`, `User-Agent`, and tracing headers share the buffer).
4. **Schema Column Capacity vs. PQC Artifacts:** For every `SchemaFact` with `max_length: Some(limit)`, compares `limit` against the projected serialized character length for its `artifact_hint`:
   - `Token` → `projected_jwt_bytes` (`3,550` / `4,750` / `6,500`)
   - `Signature` → base64url signature length (`ceil(sig_bytes * 4 / 3)`: `3,227` / `4,412` / `6,170`)
   - `PublicKey` → `projected_pem_pk_bytes` (`1,850` / `2,700` / `3,550`)
   - `Certificate` → projected PEM cert length (`ceil(der_bytes * 4 / 3) + 64`: `5,664` / `7,798` / `10,464`)
   - Emits `SizeOverflow` when `projected > limit` (or `SizeTight` when `projected > 0.70 * limit`), attaching cross-file `related` spans to matching `CryptoFact` or `CertFact` entries when present.

### 6.3 Policy & Risk Engine (`engines/policy_risk.rs`)

- **Threat Classification (`ThreatClass`):**
  - `HndlConfidentiality`: TLS/SSH key exchange, data encryption at rest (`node:crypto` ciphers).
  - `ForgeLaterLongLived`: X.509 certificates, SSH host keys, long-lived artifact signatures.
  - `ForgeLaterEphemeral`: Short-lived JWTs/API bearer tokens (`RS256`/`ES256`). Never inflated as HNDL critical.
  - `HygieneObsolete`: Draft names (`Kyber`/`Dilithium`), TLS `< 1.2`, RSA `< 2048` bits, SHA-1 signatures.
- **Policy Profiles (`--policy`):**
  - `ncsc-2028` *(default)*: Elevates `HndlConfidentiality` blockers (`BlockedByPin`, `BlockedByRuntime`) and `SizeOverflow` to `High`/`Critical`, reflecting UK NCSC 2028 discovery/planning and 2031 early-migration priorities.
  - `dora`: Elevates hardcoded pins (`BlockedByPin`, anti-crypto-agility) and `ExternalBlocker` (ICT third-party dependency tracking) by one severity tier up to `High`/`Critical`.
  - `nist-8547`: Maps findings to NIST IR 8547 milestones (2030 deprecation / 2035 disallowance) and enforces target parameter minimums (`ML-KEM-768` / `ML-DSA-65`).
- **Opt-In Mosca Rule (`x + y > z`):** Disabled by default because `x` (data secrecy lifetime) cannot be inferred statically from source code. Enabled only when `data_retention_years` is explicitly declared in `lookapqc.toml` (global or per-path glob), using default `migration_years = 2` and `crqc_horizon_years = 10` (both configurable). When `retention + migration > crqc_horizon`, upgrades `HndlConfidentiality` findings to `Critical`.

### 6.4 Stable Rule Catalog (`LPQC001`–`LPQC012`)

| Rule ID | Name | Trigger Condition | Threat Class | Default Severity (`ncsc-2028`) |
| --- | --- | --- | --- | --- |
| `LPQC001` | `obsolete-draft-algorithm` | Pre-standard draft name (`Kyber*`, `Dilithium*`, `SPHINCS*`) | `HygieneObsolete` | `Critical` |
| `LPQC002` | `legacy-protocol-or-weak-key` | TLS `< 1.2`, SSLv3, RSA `< 2048` bits, or SHA-1 cert signature | `HygieneObsolete` | `Critical` |
| `LPQC003` | `tls-kex-blocked-by-pin` | PQC-capable runtime with explicit classical curve/KEX pin | `HndlConfidentiality` | `High` |
| `LPQC004` | `tls-kex-blocked-by-runtime` | Classical TLS config on legacy runtime (`OpenSSL < 3.5`, `Go < 1.24`) | `HndlConfidentiality` | `High` |
| `LPQC005` | `ssh-kex-blocked-by-pin` | `sshd_config` pins classical `KexAlgorithms` overriding PQC default | `HndlConfidentiality` | `High` |
| `LPQC006` | `tls-kex-unknown-runtime` | Classical pin or TLS config without detectable runtime baseline | `HndlConfidentiality` | `Medium` |
| `LPQC007` | `ephemeral-jwt-external-blocker` | JWT lib (`jsonwebtoken`, `PyJWT`, `golang-jwt`) lacks RFC 9964 support | `ForgeLaterEphemeral` | `Medium` |
| `LPQC008` | `long-lived-signature-classical` | Classical X.509 cert or SSH host key / long-lived signing key | `ForgeLaterLongLived` | `Medium` |
| `LPQC009` | `client-hello-mtu-mss-overflow` | Projected `X25519MLKEM768` `ClientHello` (1,620 B) > MSS/MTU/QUIC | `HndlConfidentiality` | `Medium` |
| `LPQC010` | `x509-chain-iw10-budget` | Projected PQC cert chain exceeds or approaches TCP IW10 (14,600 B) | `ForgeLaterLongLived` | `Medium` (`Tight`) / `High` (`Overflow`) |
| `LPQC011` | `http-header-jwt-buffer-budget` | Projected `Bearer` PQC JWT exceeds or >70% of proxy/server header limit | `ForgeLaterEphemeral` | `Medium` (`Tight`) / `Critical` (`Overflow`) |
| `LPQC012` | `schema-column-size-overflow` | SQL/Prisma/Drizzle column `max_length` smaller than PQC artifact | `ForgeLaterEphemeral` / `ForgeLaterLongLived` | `Medium` (`Tight`) / `Critical` (`Overflow`) |

*(Note: `ReadyByDefault` and `QuantumSafe` assets are recorded in CycloneDX CBOM and `agent-json` summary counters without polluting error findings.)*

---

## 7. CLI, `lookapqc.toml`, Output Formats & Exit Codes

### 7.1 CLI Contract

- **`lookapqc scan [PATH]`** (defaults to `.`)
  - `--format <terminal|agent-json|cyclonedx|sarif>` *(default: `terminal`)*
  - `--out-cbom <path>` — write CycloneDX 1.7 JSON to `<path>` in the same scan pass
  - `--out-sarif <path>` — write SARIF 2.1.0 JSON to `<path>` in the same scan pass
  - `--out-json <path>` — write Agent Compact JSON (`1.0`) to `<path>` in the same scan pass
  - `--policy <ncsc-2028|dora|nist-8547>` *(default: `ncsc-2028`)*
  - `--target-dsa <ml-dsa-44|ml-dsa-65|ml-dsa-87>` *(default: `ml-dsa-65`)*
  - `--fail-on <none|low|medium|high|critical|blocker>` *(default: `none`)*
  - `--config <path>` — path to `lookapqc.toml` (auto-discovers `<PATH>/lookapqc.toml` if omitted)
  - `--max-file-bytes <N>` *(default: `2097152`)*
  - `--timestamp` — opt-in UTC RFC 3339 timestamp in reports (omitted by default for byte-identical determinism)
- **`lookapqc init`**
  - Generates a documented `lookapqc.toml` with safe defaults in the current directory (fails with exit code `2` if the file already exists).

### 7.2 `--fail-on` Gate Semantics & Exit Codes

- Severity ordering: `Low < Medium < High < Critical`.
- `--fail-on blocker` triggers if any finding has:
  - `severity == Critical`, OR
  - `readiness == ObsoleteDraft`, OR
  - `size_budget.status == SizeOverflow`, OR
  - `readiness == BlockedByRuntime && threat_class == HndlConfidentiality`.
- **Exit Codes:**
  - `0`: Scan succeeded and no finding violated `--fail-on`.
  - `1`: Scan succeeded and one or more findings violated `--fail-on`.
  - `2`: Invalid CLI flags, malformed `lookapqc.toml`, or unreadable target path.

### 7.3 Precedence & `lookapqc.toml` Schema

Configuration precedence: **built-in defaults < `lookapqc.toml` < CLI flags**.

```toml
# lookapqc.toml — optional repository configuration
[policy]
profile = "ncsc-2028"          # ncsc-2028 | dora | nist-8547
target_dsa = "ml-dsa-65"       # ml-dsa-44 | ml-dsa-65 | ml-dsa-87
fail_on = "none"               # none | low | medium | high | critical | blocker

[network]
mtu = 1500                     # Ethernet/VPN MTU in bytes for ClientHello checks
default_nginx_header_limit = 8192

[scan]
max_file_bytes = 2097152
ignore = ["vendor/**", "dist/**", "fixtures/**"]

# Optional Mosca rule (disabled unless data_retention_years is set)
[mosca]
# data_retention_years = 7
migration_years = 2
crqc_horizon_years = 10

[[mosca.paths]]
glob = "payments/**"
data_retention_years = 10
```

### 7.4 Output Renderer Specifications

1. **Terminal (`terminal`):** Four compact sections — (1) *Readiness Summary* (counts by `ReadinessStatus`), (2) *High-ROI Pins & Runtimes* (`safe_to_codemod` indicator + cross-file evidence), (3) *Byte-Budget Blast Radius* (projected bytes vs. limit + ratio + linked files), (4) *External Blockers & Parse Diagnostics*. Honors `NO_COLOR`.
2. **CycloneDX 1.7 CBOM (`cyclonedx`):**
   - `bomFormat: "CycloneDX"`, `specVersion: "1.7"`, `serialNumber: "urn:uuid:<deterministic-uuidv5>"`, `version: 1`.
   - `components[]` entries of `type: "cryptographic-asset"` with `cryptoProperties`:
     - `assetType`: `"algorithm"` | `"certificate"` | `"related-crypto-material"` | `"protocol"`
     - `algorithmProperties` (including `primitive`, `parameterSetIdentifier`, `nistQuantumSecurityLevel`, `oid` when known)
     - `certificateProperties` / `relatedCryptoMaterialProperties` (key size, never private key bytes)
   - `evidence.occurrences[]` (`location`, `line`) and custom `properties[]`: `lookapqc:readiness`, `lookapqc:threat_class`, `lookapqc:policy_status`, `lookapqc:safe_to_codemod`.
3. **Agent Compact JSON (`agent-json`):**
   ```json
   {
     "schema_version": "1.0",
     "policy": "ncsc-2028",
     "target_dsa": "ml-dsa-65",
     "summary": {
       "quantum_safe": 1,
       "ready_by_default": 2,
       "blocked_by_pin": 1,
       "blocked_by_runtime": 1,
       "external_blocker": 1,
       "obsolete_draft": 1,
       "size_overflows": 2,
       "diagnostics": 0
     },
     "findings": [
       {
         "id": "f-0001",
         "rule": "LPQC011",
         "severity": "critical",
         "threat_class": "forge_later_ephemeral",
         "readiness": "external_blocker",
         "primary": "src/auth.ts:14",
         "related": ["deploy/nginx.conf:28", "prisma/schema.prisma:19"],
         "current_alg": "RS256",
         "target_alg": "ML-DSA-65",
         "size_budget": {
           "kind": "http_header",
           "projected_bytes": 4757,
           "limit_bytes": 4096,
           "ratio": 1.16,
           "status": "size_overflow"
         },
         "safe_to_codemod": false,
         "action": "Raise large_client_header_buffers above 8k and track RFC 9964 support in jsonwebtoken."
       }
     ],
     "diagnostics": []
   }
   ```
4. **SARIF 2.1.0 (`sarif`):**
   - `version: "2.1.0"`, `runs[0].tool.driver` listing rules `LPQC001`–`LPQC012`.
   - Each result maps `primary` to `locations[0].physicalLocation` and cross-file evidence (`Dockerfile`, `nginx.conf`, `schema.prisma`) to `relatedLocations[]` for GitHub Code Scanning PR annotations.

---

## 8. Error Handling & Verification Strategy

### 8.1 Error Isolation

- File-level failures produce `ScanDiagnostic` records without interrupting sibling files.
- `lookapqc-core` exposes typed `thiserror` errors only for fatal configuration/root-path failures (`ConfigParseError`, `InvalidRootPath`, `OutputWriteError`).

### 8.2 Test Matrix

1. **Unit Tests (per extractor & engine):**
   - Positive detection across all supported syntaxes and local constant resolution (`const ALG = 'RS256'`).
   - Negative / zero-false-positive suites: plain CRUD code with zero crypto findings; non-crypto DB columns (`user_id`, `password_hash`, `created_at`, `csrf_token`, `reset_token`) producing zero `SchemaFact`s.
   - Edge cases: cyclic Nginx `include`s, malformed SQL templates, corrupt `.pem`/`.crt` files, binary files, symlinks skipped, private key redaction check verifying zero PEM body bytes in output.
2. **End-to-End Integration Fixtures (`fixtures/`):**
   - `nginx-old-openssl`: Debian Bookworm `Dockerfile` (OpenSSL 3.0) + `nginx.conf` → `LPQC004` (`BlockedByRuntime`, `safe_to_codemod: false`).
   - `nginx-modern-pinned`: Alpine 3.22 `Dockerfile` (OpenSSL 3.5) + `ssl_ecdh_curve prime256v1` → `LPQC003` (`BlockedByPin`, `safe_to_codemod: true`).
   - `fullstack-jwt-overflow`: `auth.ts` (`jsonwebtoken` `RS256`) + `nginx.conf` (`large_client_header_buffers 4 4k`) + `schema.prisma` (`@db.VarChar(512)`) → `LPQC007` + `LPQC011` + `LPQC012` with cross-file `related` spans.
   - `go-tls-pin-and-draft`: `go.mod` Go 1.24 + `server.go` (`CurvePreferences: []tls.CurveID{tls.CurveP256}`) + `Kyber768` comment/identifier → `LPQC003` (`safe_to_codemod: true`) + `LPQC001` (`ObsoleteDraft`).
   - `python-crypto-and-certs`: `pyproject.toml` + `app.py` (`PyJWT`, `ssl`) + 3-cert RSA-2048 `.pem` bundle → `CertFact` + `LPQC010` (IW10 projection) + `LPQC007`.
3. **Contract & Determinism Tests:**
   - Structural validation of CycloneDX 1.7, SARIF 2.1.0, and Agent JSON `1.0`.
   - Parallel determinism assertion: two consecutive `scan` executions produce byte-for-byte identical outputs across all four renderers.
