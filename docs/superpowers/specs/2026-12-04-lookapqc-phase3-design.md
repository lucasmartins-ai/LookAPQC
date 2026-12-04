# LookAPQC Phase 3 Design Specification — Local MCP Server, `verify_sandbox`, Live PQC TLS Probing & Expanded Extractors

- **Status:** Draft for Review
- **Date:** 2026-12-04
- **Depends On:** Phase 1 Core (`docs/superpowers/specs/2026-12-04-lookapqc-phase1-design.md`) & Phase 2 Remediation (`docs/superpowers/specs/2026-12-04-lookapqc-phase2-design.md`)
- **License Target:** Apache-2.0 (Open-Core)
- **Scope:** Expanded extractors (`Envoy`, `Caddy`, `Terraform/HCL`) + `crates/lookapqc-verify` (`verify_sandbox` + hybrid PQC TLS probe) + `crates/lookapqc-mcp` (`stdio` MCP server) + CLI `lookapqc verify` + 3 new synthetic fixtures + deterministic benchmark harness

---

## 1. Overview, Goals & Scope Boundaries

Phase 1 delivered the read-only deterministic analysis core (`lookapqc-core` + `lookapqc-cli scan/init`) and Phase 2 added runtime-gated remediation and minimal-token AST/schema slicing (`lookapqc-codemod` + `lookapqc plan/codemod/slice`). Phase 3 exposes the entire guardrail to AI coding agents and CI pre-PR gates while expanding infrastructure coverage:

1. **Expanded Infrastructure Extractors (`lookapqc-core`):** Pure-Rust, zero-network extractors and slicer support for **Envoy** (`envoy.yaml`), **Caddy** (`Caddyfile`), and **Terraform/HCL** (`*.tf` managed cloud TLS listeners/policies).
2. **`verify_sandbox` & Hybrid PQC TLS Probe (`crates/lookapqc-verify`):** A pre-commit/pre-PR verification engine enforcing five deterministic static/baseline gates (anti-draft `Kyber*`/`Dilithium*`, anti-downgrade, `SizeOverflow` byte-budget protection, parse/runtime safety, secret hygiene) plus an optional sixth gate that performs real hybrid PQC TLS 1.3 handshakes (`X25519MLKEM768` via `rustls` + `aws-lc-rs`) under strict SSRF controls to catch middlebox MTU/fragmentation drops.
3. **Local MCP `stdio` Server (`crates/lookapqc-mcp`):** A lightweight, synchronous JSON-RPC 2.0 `stdio` MCP binary wrapping all five LookAPQC primitives (`scan_cbom`, `plan_migration`, `apply_codemod`, `get_refactor_slice`, `verify_sandbox`) behind strict `--workspace-root` confinement and opt-in process flags (`--allow-apply`, `--allow-network-probe`, `--allow-probe-host`).
4. **CLI Verification Gate (`lookapqc verify`):** Exposes `verify_sandbox` cleanly for human operators and CI workflows with exit codes `0` (passed), `1` (gate/probe failure), and `2` (usage/config/SSRF policy/IO error).

### 1.1 Unidirectional Architecture & Invariants

```text
lookapqc-cli   ──┬──▶ lookapqc-verify ──┐
                 ├──▶ lookapqc-codemod ─┼──▶ lookapqc-core (pure Rust, read-only, zero-C, offline)
lookapqc-mcp   ──┴──────────────────────┘
```

- **`lookapqc-core` remains 100% read-only, pure Rust, offline, and zero-C (`#![forbid(unsafe_code)]`).** Neither `aws-lc-rs` nor `rustls` nor MCP transport code enters `lookapqc-core`.
- **`lookapqc-codemod` remains 100% pure Rust, offline, and zero-C (`#![forbid(unsafe_code)]`).**
- **`lookapqc-verify` isolates all TLS/C dependencies (`rustls` + `aws-lc-rs`)** behind the default Cargo feature `live-tls-probe` over synchronous `std::net::TcpStream` (no `tokio` runtime). Zero-C builds remain available via `--no-default-features`.
- **`lookapqc-mcp` uses `#![forbid(unsafe_code)]` and synchronous NDJSON I/O (`stdin`/`stdout`)** with zero `tokio` runtime overhead and strict `stderr`-only diagnostic logging.

### 1.2 Explicit Non-Goals

- **No auto-codemod on Envoy, Caddy, Terraform/HCL, or SQL/ORM schemas:** New formats emit findings with `safe_to_codemod: false` and route to `AgentRefactor` + `get_refactor_slice`.
- **No silent outbound network access:** Live TLS probing never runs unless both process-level `--allow-network-probe` and an explicit host allowlist (`--allow-probe-host`) are configured.
- **No `allow_loopback_probe` in MCP arguments:** Loopback probing (`127.0.0.1`/`::1`) is strictly forbidden for MCP tool calls and is available only in CLI/library `ProbePolicy` (`--allow-loopback-probe`) for explicit local staging and offline tests.
- **No `stdout` pollution in MCP mode:** Any operational log, warning, or panic hook goes strictly to `stderr`; `stdout` emits only valid newline-delimited JSON-RPC 2.0 frames.

---

## 2. Workspace & Crate Layout

```text
LookAPQC/
├── Cargo.toml                           # adds crates/lookapqc-verify and crates/lookapqc-mcp
├── crates/
│   ├── lookapqc-core/
│   │   └── src/
│   │       ├── model/facts.rs           # ProxySystem::{Envoy,Caddy,CloudTlsPolicy}, ProxyDirective, RuntimeKind
│   │       ├── walker.rs                # FileKind::{EnvoyConf,TerraformHcl,Caddyfile} + classify_path rules
│   │       ├── extractors/
│   │       │   ├── mod.rs
│   │       │   ├── envoy.rs             # Envoy YAML tls_params + max_request_headers_kb + runtime hints
│   │       │   ├── caddy.rs             # Caddyfile tls { protocols ... curves ... } + runtime hints
│   │       │   └── terraform.rs         # *.tf AWS ALB/CloudFront, Cloudflare, GCP SSL policies
│   │       └── engines/
│   │           ├── runtime_pin.rs       # Envoy/Caddy/CloudTlsPolicy correlation -> LPQC001-LPQC004, LPQC006
│   │           └── blast_radius.rs      # Envoy max_request_headers_kb header-budget integration (LPQC011)
│   ├── lookapqc-codemod/
│   │   └── src/slicer.rs                # Block slicers for Envoy tls_params, Caddy tls{}, Terraform resources
│   ├── lookapqc-verify/                 # new crate (#![forbid(unsafe_code)])
│   │   ├── Cargo.toml                   # feature `live-tls-probe` (default): rustls + aws-lc-rs
│   │   └── src/
│   │       ├── lib.rs                   # verify_sandbox() API + canonical report sorting
│   │       ├── error.rs                 # VerifyError (thiserror)
│   │       ├── baseline.rs              # Safe git rev-parse + git archive read-only snapshot loader
│   │       ├── gates.rs                 # 5 deterministic static/baseline gates + optional tool checks
│   │       ├── tls_probe.rs             # Hybrid X25519MLKEM768 probe + middlebox MTU check + SSRF guard
│   │       └── render.rs                # Terminal & JSON report renderers
│   ├── lookapqc-mcp/                    # new crate & binary (#![forbid(unsafe_code)])
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs                   # Re-exports McpServer & policy types for integration testing
│   │       ├── main.rs                  # CLI arg parsing + stdio loop (stdin/stdout)
│   │       ├── policy.rs                # Workspace confinement, opt-in apply & SSRF allowlist policy
│   │       ├── protocol.rs              # Synchronous NDJSON JSON-RPC 2.0 + MCP handshake/framing
│   │       └── tools.rs                 # Handlers & Draft 2020-12 JSON Schemas for the 5 MCP tools
│   └── lookapqc-cli/
│       └── src/main.rs                  # Adds `lookapqc verify` subcommand
└── fixtures/
    ├── envoy-pinned-and-draft/          # Envoy v1.33 + X25519Kyber768Draft00 + X25519 + header budget
    ├── terraform-aws-alb/               # AWS ALB classical (LPQC003), legacy TLS 1.0 (LPQC002), PQ-safe
    └── caddy-pinned/                    # Caddy 2.10 + tls { curves x25519 secp256r1 }
```

---

## 3. Expanded Extractor Pack (`lookapqc-core`) & Slicer Extensions

### 3.1 `FileKind` Detection & False-Positive Guards

- **`FileKind::EnvoyConf` (`extractors/envoy.rs`):**
  - Classified when basename matches `envoy.yaml` or `envoy.yml`, OR path contains `/envoy/` / starts with `envoy/` with `.yaml`/`.yml` extension.
  - Content guard inside `envoy::extract`: before emitting facts, verify Envoy structural markers (`static_resources:`, `tls_params:`, `transport_socket:`, `common_tls_context:`). Generic YAML files (Kubernetes manifests, GitHub Actions workflows, Compose files) without Envoy markers emit zero facts and zero parse errors.
- **`FileKind::Caddyfile` (`extractors/caddy.rs`):**
  - Classified when lowercase basename equals `caddyfile`, starts with `caddyfile.`, or ends with `.caddy`.
- **`FileKind::TerraformHcl` (`extractors/terraform.rs`):**
  - Classified when lowercase basename ends with `.tf`. (Generated `.terraform/` caches are ignored via walker rules or default `.gitignore`).

All three file kinds respect `--max-file-bytes`, NUL binary skipping, UTF-8 checking, and zero-panic parsing (malformed configs record `ScanDiagnostic { kind: DiagnosticKind::ParseError, .. }`).

### 3.2 `model/facts.rs` Additions

- `RuntimeKind`: add `EnvoyRuntime`, `CaddyRuntime`.
  - Dockerfile extractor (`extractors/runtime.rs`) recognizes `envoyproxy/envoy:vX.Y...` (`>= 1.33` marks BoringSSL ML-KEM capable; `< 1.33` marks legacy) and `caddy:X.Y...` (`>= 2.10` marks Go 1.24+ ML-KEM capable; `< 2.10` marks legacy).
- `ProxySystem`: add `Envoy`, `Caddy`, `CloudTlsPolicy`.
- `ProxyDirective`: add:
  - `EcdhCurves`
  - `TlsMinVersion`
  - `TlsMaxVersion`
  - `CloudSecurityPolicy`
  - `MaxRequestHeadersKb`

### 3.3 Extractor Rules & `LPQC001`–`LPQC012` Mapping

No new rule IDs are introduced; existing stable rule IDs `LPQC001`–`LPQC012` apply uniformly:

1. **Envoy (`extractors/envoy.rs` -> `runtime_pin.rs` & `blast_radius.rs`):**
   - Scans indentation-aware YAML keys under `tls_params`, `common_tls_context`, and `http_connection_manager`.
   - `ecdh_curves` containing draft identifiers (`X25519Kyber768Draft00`, `Kyber*`): emits `CryptoFact` / `LPQC001` (`ObsoleteDraft`, `Critical`, `safe_to_codemod: false`).
   - `ecdh_curves` containing classical-only curves (`X25519`, `P-256`, `prime256v1`) or `tls_maximum_protocol_version: TLSv1_2`: correlates against `EnvoyRuntime` (`>= 1.33` -> `LPQC003` `BlockedByPin`, `safe_to_codemod: false`; `< 1.33` -> `LPQC004` `BlockedByRuntime`; none -> `LPQC006` `UnknownRuntime`).
   - `ecdh_curves` containing `X25519MLKEM768` (or modern Envoy `>= 1.33` with TLS 1.3 and no pin): emits `QuantumSafe` / `ReadyByDefault` `AssetRecord`.
   - `tls_minimum_protocol_version` in `TLSv1_0` | `TLSv1_1`: emits `LPQC002` (`HygieneObsolete`, `Critical`).
   - `max_request_headers_kb: N` -> sets `effective_header_limit_bytes = Some(N * 1024)` so `blast_radius.rs` correlates PQC JWT / OIDC header growth against Envoy's header budget (`LPQC011`).

2. **Caddy (`extractors/caddy.rs` -> `runtime_pin.rs`):**
   - Parses brace-delimited Caddyfile blocks (`tls { ... }`) ignoring `#` comments.
   - `curves` pinned classically without `x25519mlkem768` (case-insensitive) or `protocols` capped at `tls1.2`: correlates against `CaddyRuntime` / `GoToolchain` (`>= 2.10` / Go `>= 1.24` -> `LPQC003`; older -> `LPQC004`; absent -> `LPQC006`), always with `safe_to_codemod: false`.
   - `protocols` permitting `tls1.0` or `tls1.1`: emits `LPQC002` (`HygieneObsolete`, `Critical`).
   - `curves` containing `x25519mlkem768`: emits `QuantumSafe` `AssetRecord`.

3. **Terraform / HCL (`extractors/terraform.rs` -> `runtime_pin.rs`):**
   - Structural HCL block scanner handling `#`, `//`, `/* ... */` comments, heredocs, and double-quoted strings without panics.
   - Supported resource types and attributes:
     - `aws_lb_listener` / `aws_alb_listener` (`ssl_policy`)
     - `aws_cloudfront_distribution` -> nested `viewer_certificate` (`minimum_protocol_version`)
     - `cloudflare_zone_settings_override` -> nested `settings` (`min_tls_version`)
     - `google_compute_ssl_policy` (`min_tls_version`, `profile`)
   - Policy classification (`ProxySystem::CloudTlsPolicy`, `safe_to_codemod: false`):
     - PQ-enabled policies (e.g., `ELBSecurityPolicy-TLS13-1-2-PQ-*`, `ELBSecurityPolicy-TLS13-1-3-PQ-*`) -> `QuantumSafe` `AssetRecord`.
     - Policies allowing TLS 1.0 / TLS 1.1 (`TLSv1`, `TLSv1_2016`, `1.0`, `1.1`, `TLS_1_0`, `TLS_1_1`, `ELBSecurityPolicy-2016-*`) -> `LPQC002` (`HygieneObsolete`, `Critical`).
     - Classical TLS 1.2 / non-PQ TLS 1.3 policies (e.g., `ELBSecurityPolicy-TLS-1-2-*`, `ELBSecurityPolicy-TLS13-1-2-2021-*`, `TLSv1.2_2021`, GCP `MODERN`/`RESTRICTED` without PQ profile) -> `LPQC003` (`BlockedByPin`, target `ELBSecurityPolicy-TLS13-1-2-PQ-2025-07` / PQ TLS 1.3 profile).

### 3.4 Slicer Extensions (`lookapqc-codemod/src/slicer.rs`)

Add dedicated block extractors matching existing Nginx/OpenSSH/Prisma behavior:
- **Envoy:** enclose the smallest `tls_params` / `common_tls_context` / `transport_socket` / `http_connection_manager` subtree containing the target line.
- **Caddyfile:** enclose the matching `tls { ... }` block (or enclosing site block if `tls` is a one-liner directive).
- **Terraform/HCL:** enclose the enclosing `resource "<type>" "<name>" { ... }` block (or `viewer_certificate` / `settings` sub-block for large CloudFront resources, keeping resource header context).

---

## 4. `crates/lookapqc-verify`: `verify_sandbox` Engine & Hybrid PQC TLS Probe

### 4.1 Core Data Types

```rust
pub struct ProbePolicy {
    pub allow_network_probe: bool,
    pub allowed_hosts: Vec<String>,   // empty denies all; supports exact match and `*.domain` suffix
    pub allow_loopback_probe: bool,   // CLI/test-only; MCP always forces `false`
    pub timeout_ms: u64,              // default 5_000, clamped [500, 30_000]
}

pub struct VerifyOptions {
    pub baseline_ref: Option<String>,
    pub baseline_report: Option<Report>,
    pub changed_files: Vec<String>,   // repo-relative POSIX paths (normalized & validated)
    pub verify_tools: bool,           // delegates to staged syntax checks
    pub probe_targets: Vec<String>,   // `"host"` (defaults :443) or `"host:port"`
    pub probe_policy: ProbePolicy,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateStatus { Pass, Fail, Skipped }

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsProbeOutcome {
    HybridPqcNegotiated,
    ClassicalFallbackOnly,
    MiddleboxMtuDrop,
    EndpointUnreachable,
    TlsHandshakeError,
}
```

`VerifySandboxReport` contains:
- `schema_version: "1.0"`
- `passed: bool` (`true` iff zero gates have `GateStatus::Fail` and zero TLS probes failed/errored)
- `baseline_source: BaselineSource` (`None`, `GitRef { reference, commit_oid }`, `InlineReport`)
- `gates: Vec<VerificationGateResult>` (5 static gates + optional `staged_tool_checks` + optional `live_tls_probe`)
- `tls_probes: Vec<TlsProbeResult>` (each recording `target`, `resolved_addr`, `outcome`, `negotiated_group`, `tls_version`, `cert_chain_bytes`, `iw10_advisory`, `latency_ms`, `detail`)
- `summary: VerifySummary`

### 4.2 Safe Baseline Acquisition (`baseline.rs`)

When `baseline_ref` is supplied (e.g. `HEAD`, `main`, commit SHA):
1. Reject any string starting with `-`, empty, containing whitespace/NUL/control chars, or `..` traversal tricks before invoking `git`.
2. Resolve commit + tree safely using `git -C <canon_root> rev-parse --verify --end-of-options <ref>^{tree}`. If `repo_root` is not a Git repository or the ref does not exist, fail with `VerifyError::InvalidBaselineRef` (exit `2`).
3. Extract a clean read-only tree snapshot into a `TempDir` using `git -C <canon_root> archive --format=tar <commit_oid>` piped directly into pure-Rust tar extraction (`tar` crate, refusing symlinks/hardlinks/`..` outside `TempDir` — never invoking shell pipelines or git checkout hooks).
4. Run `lookapqc_core::scan_repo` on the snapshot `TempDir` to construct the baseline `Report`.

### 4.3 Deterministic Static & Sandbox Gates (`gates.rs`)

LookAPQC always scans the full current repository (`lookapqc_core::scan_repo`) so cross-file links (`Dockerfile` ↔ `nginx.conf`, `auth.ts` ↔ `schema.prisma`) remain accurate even when `changed_files` is passed to scope change attribution:

1. **`no_obsolete_drafts`:** Fails if any `LPQC001` (`ObsoleteDraft`) finding exists in the current scan (or was added relative to baseline / appears in `changed_files`). Also performs a defensive case-insensitive scan of `changed_files` for legacy draft tokens (`Kyber512`, `Kyber768`, `Kyber1024`, `Dilithium2`, `Dilithium3`, `Dilithium5`, `X25519Kyber768Draft00`) outside test/fixture exclusions if an unsupported file extension was edited.
2. **`no_algorithm_downgrade`:** Fails if:
   - Any new `LPQC002` (`HygieneObsolete`) finding appeared relative to baseline (or exists in `changed_files` when no baseline is provided); OR
   - An asset or component previously classified `QuantumSafe` or `ReadyByDefault` in the baseline regressed to `BlockedByPin`, `BlockedByRuntime`, `ExternalBlocker`, `ObsoleteDraft`, or `UnknownRuntime`.
3. **`byte_budget_safety`:** Aligned strictly with `lookapqc-core`'s `SizeBudgetStatus` model:
   - Fails on any new or worsened **`SizeBudgetStatus::SizeOverflow`** finding (`LPQC008`, `LPQC009`, `LPQC011`, `LPQC012` confirmed column/header/cookie/budget overflows) relative to baseline (or present in `changed_files` when no baseline exists).
   - **`SizeBudgetStatus::SizeAdvisory`** findings (e.g., ClientHello extra IPv4 TCP segments, X.509 IW10 extra-RTT advisories, or ambiguous column names where `finding.is_advisory() == true`) are **never** treated as gate blockers; they are preserved as non-blocking advisories in the report summary (`size_advisories`).
4. **`no_new_parse_or_runtime_breaks`:** Fails if any new `DiagnosticKind::ParseError` appeared in the current scan vs. baseline (or in `changed_files`), or if a config enables ML-KEM / PQC curves while correlated against a `BlockedByRuntime` runtime in the same repository.
5. **`secret_hygiene`:** Fails if any `changed_files` entry introduces a `CertKind::PrivateKeyHeader` / `.key` / `BEGIN * PRIVATE KEY` block outside explicit test fixtures, and enforces that zero raw key bytes or base64 bodies ever enter `VerifySandboxReport`.
6. *(Optional)* **`staged_tool_checks`:** When `verify_tools: true`, stages config files (without mutating disk) and invokes `lookapqc-codemod`'s isolated tool verifier (including Nginx `load_module` refusal and canonical `-p`/`-c` flags).

### 4.4 Live Hybrid PQC TLS Probe (`tls_probe.rs`, feature `live-tls-probe`)

Compiled by default using `rustls` (`aws-lc-rs` crypto provider) + `std::net::TcpStream` + `std::net::ToSocketAddrs`:
- When `live-tls-probe` is disabled (`--no-default-features`), any non-empty `probe_targets` returns `VerifyError::ProbeFeatureDisabled` (exit `2`), while static gates work with zero C/CMake dependencies.
- **Strict Pre-Connection SSRF Guard:**
  1. Empty `probe_targets` skips Gate 6 (`GateStatus::Skipped`).
  2. Non-empty `probe_targets` with `probe_policy.allow_network_probe == false` OR empty `probe_policy.allowed_hosts` immediately returns `VerifyError::ProbePolicyDenied` (exit `2`) before performing any DNS lookup.
  3. Parses `"host"` (defaults to port `443`) or `"host:port"` / `"[ipv6]:port"` (rejecting URLs, whitespace, or port `0`). Checks hostname case-insensitively against `allowed_hosts` (exact host match or single-label/subdomain `*.suffix` match). Rejects IP literals unless explicitly in `allowed_hosts` AND valid under the IP policy below.
  4. Resolves DNS (`ToSocketAddrs`) **once** and rejects every address that is not globally routable (`is_loopback()`, RFC 1918 private, RFC 6598 CGNAT `100.64.0.0/10`, link-local `169.254.0.0/16` / `fe80::/10`, IPv6 ULA `fc00::/7`, IPv4-mapped IPv6 non-public addresses, multicast, unspecified, documentation ranges), unless `addr.ip().is_loopback()` AND `probe_policy.allow_loopback_probe == true`.
  5. Connects directly via `TcpStream::connect_timeout(&validated_socket_addr, timeout)` (zero TOCTOU DNS rebinding) with `ServerName` set to the validated hostname.
- **Middlebox MTU & PQC Negotiation Protocol:**
  1. **Probe 1 (Hybrid PQC TLS 1.3):** Configures `rustls::ClientConfig` with `aws_lc_rs::default_provider()` supporting `[X25519MLKEM768, X25519, SECP256R1]` (`ClientHello` ~1.5–1.7 KB). Completes TLS handshake within `timeout_ms`:
     - Inspects `conn.negotiated_key_exchange_group()` and `conn.protocol_version()`:
       - `X25519MLKEM768` -> `HybridPqcNegotiated` (**Pass**); sums `peer_certificates().iter().map(|c| c.as_ref().len()).sum::<usize>()` and sets `iw10_advisory = cert_chain_bytes > 10_240` (or `> 14_600` advisory note matching Phase 1 IW10 model).
       - Classical group (`X25519` / `secp256r1` / etc.) or TLS 1.2 -> `ClassicalFallbackOnly` (**Fail**).
  2. **Probe 2 (Middlebox Control on Network/EOF Failure):** If Probe 1 fails with timeout, `ConnectionReset`, `ConnectionAborted`, or `UnexpectedEof` (after TCP connect succeeded), immediately connects once more to the same validated `SocketAddr` with classical-only key exchange `[X25519, SECP256R1]` (`ClientHello` < 512 B):
     - Control handshake succeeds -> **`MiddleboxMtuDrop` (Fail)** with diagnostic explaining that a classical `ClientHello` succeeded while the fragmented hybrid ML-KEM `ClientHello` was dropped.
     - Control handshake also fails -> **`EndpointUnreachable`** or **`TlsHandshakeError` (Fail)**.

---

## 5. `crates/lookapqc-mcp`: MCP `stdio` Server, Permission Model & Tool Contracts

### 5.1 Process CLI & Security Boundary

```bash
lookapqc-mcp \
  --workspace-root <DIR> \
  [--allow-apply] \
  [--allow-network-probe] \
  [--allow-probe-host <HOST>] \
  [--probe-timeout-ms <N>]
```

- **Workspace Confinement (`policy.rs`):**
  - Resolves `--workspace-root` (default `.`) at startup using `fs::symlink_metadata` (refusing symlink roots) and canonicalizes it (`canon_root`).
  - Any `path` or `config` argument supplied by an MCP client is optional (defaulting to `canon_root` / auto-discovered `lookapqc.toml`). If supplied, it is validated via `validate_inside_workspace(&canon_root, user_path)` using lexical + `symlink_metadata` component checks (`..`, escaping symlinks, and external absolute paths are rejected with `isError: true`).
- **Process-Locked Privilege Flags:**
  - `apply_codemod` mutates disk **only** when `--allow-apply` was passed on the server CLI **and** the tool request specifies `"apply": true`. Calling `"apply": true` on a read-only server fails with `isError: true`.
  - `verify_sandbox` runs live TLS probes **only** when `--allow-network-probe` was passed on the server CLI and each host matches `--allow-probe-host`. `allow_loopback_probe` is unconditionally forced to `false` inside `lookapqc-mcp`.

### 5.2 Synchronous NDJSON JSON-RPC 2.0 Transport (`protocol.rs`)

- Reads UTF-8 lines from `stdin` (capped at `4 * 1024 * 1024` bytes per line to prevent OOM; oversized frames return `-32600` Invalid Request and skip gracefully) and writes single-line compact JSON-RPC 2.0 responses to `stdout`, flushing after each message.
- Zero `println!` / logging to `stdout`; server diagnostics use `eprintln!` (`stderr`) only.
- Supported JSON-RPC methods:
  - `initialize`: negotiates protocol version (`"2025-03-26"` if supported by client, or echoes `"2024-11-05"`), returning `capabilities: { "tools": { "listChanged": false } }` and `serverInfo: { "name": "lookapqc-mcp", "version": env!("CARGO_PKG_VERSION") }`.
  - `notifications/initialized` & `notifications/cancelled`: accepted silently (notifications produce no response).
  - `ping`: returns empty object `{}`.
  - `tools/list`: returns the 5 tool definitions with Draft 2020-12 `inputSchema` and MCP `annotations`.
  - `tools/call`: dispatches to the named tool handler. Domain/policy errors return `{ "content": [{"type": "text", "text": "..."}], "isError": true }`; unknown tool or invalid schema params return `-32602` Invalid Params; unknown RPC method returns `-32601`.

### 5.3 Tool Contracts

Shared optional inputs across tools: `path` (string, relative or inside workspace), `policy` (`"ncsc-2028" | "dora" | "nist-8547"`), `target_dsa` (`"ml-dsa-44" | "ml-dsa-65" | "ml-dsa-87"`), `config` (string path to `lookapqc.toml`), `max_file_bytes` (integer).

1. **`scan_cbom`** (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`)
   - Additional input: `format` (`"agent-json"` default | `"cyclonedx"` | `"sarif"`).
   - Output: deterministic rendered JSON in `structuredContent` + compact text JSON in `content[0].text`. For `agent-json`, summary exposes `quantum_safe`, `ready_by_default`, `blocked_by_pin`, `blocked_by_runtime`, `external_blocker`, `obsolete_draft`, `unknown_runtime`, `size_overflows`, `size_advisories`, and `diagnostics`.
2. **`plan_migration`** (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`)
   - Output: `MigrationPlan` JSON (`AutoCodemod`, `RuntimeUpgradeRequired`, `AgentRefactor`, `ImmediateHygiene`, `ExternalBlocker`) with step IDs, dependencies, targets, and supplier blockers.
3. **`apply_codemod`** (`readOnlyHint: false`, `destructiveHint: false`, `idempotentHint: true`)
   - Additional inputs: `apply` (boolean, default `false`), `only` (array of `finding_id` / `step_id`), `verify_tools` (boolean, default `false`).
   - Output: `CodemodReport` JSON (`dry_run`, `applied`, `patches[]`, `skipped_unsafe[]`, `verification_passed`, `tool_checks[]`). Enforces Layer-1 in-memory verification, runtime re-check, concurrent-edit guard, and `--allow-apply` gate.
4. **`get_refactor_slice`** (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`)
   - Additional inputs: `finding_id` (string) or `all_agent_refactors` (boolean, mutually exclusive, at least one required).
   - Output: `RefactorSlice` (or array) JSON including `imports`, `local_constants`, `code`, `invariants` (`target_algorithm`, `forbidden_identifiers`, `byte_budget_constraints`), private-key redaction, and `metrics` (`reduction_pct`).
5. **`verify_sandbox`** (`readOnlyHint: true`, `destructiveHint: false`, `openWorldHint: true` only if `probe_targets` enabled)
   - Additional inputs: `baseline_ref` (string), `changed_files` (array of strings), `verify_tools` (boolean, default `false`), `probe_targets` (array of `"host[:port]"`).
   - Output: `VerifySandboxReport` JSON (`passed`, `baseline_source`, `gates[]`, `tls_probes[]`, `summary`); returns `isError: false` with structured `passed: false` when static gates/TLS probes catch issues so the calling agent can inspect violations, and `isError: true` when policy/SSRF/baseline ref itself is invalid.

### 5.4 Client Configuration Examples

Ready-to-use `stdio` client registration snippets (compatible with Antigravity, Claude Code `.mcp.json`, and Cursor `.cursor/mcp.json`):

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

To allow agent-driven `--apply` codemods and staging TLS probes, add explicit server flags:

```json
{
  "mcpServers": {
    "lookapqc": {
      "command": "lookapqc-mcp",
      "args": [
        "--workspace-root",
        "/path/to/repo",
        "--allow-apply",
        "--allow-network-probe",
        "--allow-probe-host",
        "staging.example.com"
      ]
    }
  }
}
```

---

## 6. CLI Integration (`lookapqc verify`)

Add `Verify` subcommand to `crates/lookapqc-cli/src/main.rs`:

```bash
lookapqc verify [PATH] \
  [--baseline <GIT_REF>] \
  [--changed <REL_PATH>]... \
  [--verify-tools] \
  [--probe <HOST[:PORT]>]... \
  [--allow-network-probe] \
  [--allow-probe-host <HOST>]... \
  [--allow-loopback-probe] \
  [--probe-timeout-ms <N>] \
  [--format <terminal|json>] \
  [--policy <ncsc-2028|dora|nist-8547>] \
  [--target-dsa <ml-dsa-44|ml-dsa-65|ml-dsa-87>] \
  [--config <PATH>] \
  [--max-file-bytes <N>]
```

- **Exit codes:**
  - `0`: `report.passed == true` (zero failing gates or failing TLS probes).
  - `1`: `report.passed == false` (one or more verification gates or live TLS probes failed — CI/pre-PR blocker).
  - `2`: invalid CLI usage, invalid `lookapqc.toml`, invalid `--baseline` git ref, SSRF/allowlist policy denial (`VerifyError::ProbePolicyDenied`), `--probe` without `live-tls-probe` feature, or I/O error.

---

## 7. Fixtures, Offline Test Matrix & Reproducible Agent Benchmark

### 7.1 Synthetic Fixtures (6 -> 9 Total)

1. `fixtures/envoy-pinned-and-draft/`:
   - `Dockerfile`: `FROM envoyproxy/envoy:v1.33-latest`
   - `envoy.yaml`: includes `X25519Kyber768Draft00` (`LPQC001`), classical `ecdh_curves: X25519` (`LPQC003`), and `max_request_headers_kb: 4` alongside an oversize header/JWT source or strict header context (`LPQC011`).
2. `fixtures/terraform-aws-alb/`:
   - `main.tf`: contains `aws_lb_listener` with `ELBSecurityPolicy-TLS-1-2-2017-01` (`LPQC003`), `aws_lb_listener` with `ELBSecurityPolicy-2016-08` (`LPQC002`), and a CloudFront/ALB PQ policy (`ELBSecurityPolicy-TLS13-1-2-PQ-2025-07` -> `QuantumSafe`).
3. `fixtures/caddy-pinned/`:
   - `Dockerfile`: `FROM caddy:2.10-alpine`
   - `Caddyfile`: `tls { curves x25519 secp256r1 }` (`LPQC003`, `safe_to_codemod: false`, sliceable block).

### 7.2 Deterministic Offline Test Suite

- **`lookapqc-core`:** unit + integration tests for Envoy, Caddy, and Terraform/HCL extractors (positive matches, K8s YAML non-collision false-positive guard, malformed HCL/YAML isolated into `ScanDiagnostic`, parallel determinism across all 9 fixtures).
- **`lookapqc-verify`:**
  - Temp Git repository baseline tests: clean pass after valid fix; rejection of new `Kyber768` (`no_obsolete_drafts`), TLS 1.2 downgrade (`no_algorithm_downgrade`), `SizeOverflow` (`byte_budget_safety`), `SizeAdvisory`-only preservation (must NOT fail Gate 3), syntax error / legacy runtime break (`no_new_parse_or_runtime_breaks`), `BEGIN PRIVATE KEY` leak (`secret_hygiene`), and git `--baseline=-foo` flag injection refusal.
  - Real in-process TLS 1.3 handshake tests bound to `127.0.0.1:0` (with test-only `allow_loopback_probe: true`):
    1. `rustls` + `aws-lc-rs` server negotiating **`X25519MLKEM768`** -> asserts `HybridPqcNegotiated` and exact `cert_chain_bytes`.
    2. `rustls` classical-only server (`[X25519]`) -> asserts `ClassicalFallbackOnly`.
    3. Synthetic TCP middlebox MTU dropper reading the initial TLS ClientHello record header and dropping connections when record payload > 1000 bytes (while forwarding small classical ClientHellos to the classical server) -> asserts **`MiddleboxMtuDrop`**.
  - SSRF matrix asserting `ProbePolicyDenied` (zero network sockets opened) for missing `--allow-network-probe`, empty allowlist, non-matching host, and loopback/RFC-1918/metadata/ULA IP checks when `allow_loopback_probe` is `false`.
- **`lookapqc-mcp`:** full in-memory JSON-RPC protocol suite (`initialize` negotiation, `tools/list`, calling all 5 tools, workspace path traversal rejection, symlink rejection, `--allow-apply` guard, `allow_loopback_probe` always disabled from MCP, oversized JSON line guard).

### 7.3 Reproducible Agent Benchmark (`crates/lookapqc-mcp/tests/agent_benchmark.rs`)

Deterministic harness running in-process across all 9 fixtures verifying:
- **Token Reduction:** compares raw repository UTF-8 tokens (`bytes / 4`) against `scan_cbom(agent-json)` + `get_refactor_slice(all_agent_refactors: true)` across `AgentRefactor` files.
- **Adversarial Guardrail Catch Rate:** simulates broken agent outputs (`Kyber768` insertion, `SSLv3`/`TLSv1` downgrade, `max_length: 128` schema shrink overflow, enabling ML-KEM on Debian Bookworm legacy OpenSSL) and asserts `verify_sandbox` rejects 100% of unsafe mutations with structured reasons.
- **Automated Happy-Path Rate:** executes `plan_migration` -> `apply_codemod(apply: true)` -> `verify_sandbox` on auto-remediable fixtures (`nginx-modern-pinned`, `openssh-pinned`, `go-tls-pin-and-draft`, `fullstack-jwt-overflow`) and verifies `passed == true`.

---

## 8. Documentation & Workspace Verification Gate

Upon Phase 3 implementation completion:
- Synchronize `README.md` (with MCP JSON config snippets for Antigravity, Claude Code, and Cursor + `lookapqc verify` CLI quickstart), `AGENTS.md`, `ARCHITECTURE.md`, `ROADMAP.md`, and `CHANGELOG.md`.
- Every Phase 3 code/doc milestone must pass cleanly:
  - `cargo fmt --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test --workspace`
  - `cargo check -p lookapqc-verify --no-default-features`
