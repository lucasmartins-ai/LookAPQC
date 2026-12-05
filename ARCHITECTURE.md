# LookAPQC Architecture

This document describes the technical architecture of LookAPQC 0.3.0: Phases 1–3 (Pre-flight Guardrail, Runtime-Gated Codemods, Minimal-Token Refactor Slicing, `verify_sandbox`, Live Hybrid PQC TLS Probing, and Local `stdio` MCP Server) plus language-expansion wave 1 (versioned compatibility database, Java/Kotlin/Scala and C#).

## 1. High-Level Data Flow

LookAPQC uses a deterministic three-stage pipeline operating over a unified intermediate `FactStore`:

```mermaid
flowchart TD
    Repo["Repository Files"] --> Walker["Walker (ignore, no-symlinks, size caps)"]
    Walker --> Extractors["Parallel Extractors (rayon)"]
    CompatDB["Compatibility DB (compat/*.toml + db_dir override)"] --> Engine1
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
    Report --> AgentJSON["Agent Compact JSON 1.1"]
    Report --> SARIF["SARIF 2.1.0"]
```

## 2. Crate & Module Responsibilities

Dependency direction is strictly unidirectional: `lookapqc-cli` + `lookapqc-mcp` -> `lookapqc-verify` + `lookapqc-codemod` -> `lookapqc-core` (`renderers` -> `engines` -> `extractors` -> `model`). `lookapqc-core` and `lookapqc-codemod` remain 100% pure Rust and zero-C (`lookapqc-core` strictly read-only via `scan_repo` / `scan_repo_with_overrides`); `lookapqc-codemod` owns `planner`, `codemod`, and `slicer`; `lookapqc-verify` isolates `verify_sandbox` gates and optional `rustls`/`aws-lc-rs` probing behind `live-tls-probe` with SSRF guards; `lookapqc-mcp` exposes the confined NDJSON JSON-RPC 2.0 `stdio` server.

| Layer | Module | Responsibility | Forbidden |
| --- | --- | --- | --- |
| **CLI** | `lookapqc-cli` | Parse CLI args (`clap`), load `lookapqc.toml` with precedence merge, invoke `lookapqc-core`, write stdout/files, map exit codes (`0`/`1`/`2`). | Cryptographic parsing or policy rules. |
| **Model** | `core::model` | `SourceSpan`, `FactStore`, `Finding`, `SizeBudget`, `ThreatClass`, `ReadinessStatus`, `ScanDiagnostic`, `Report`, `KexOwner`. | I/O or global mutable state. |
| **Compat DB** | `core::compat` | Embed `compat/*.toml` (`include_str!`), validate every entry (primary `source`, `last_verified`, one boundary per owner/component), merge a `[compat] db_dir` override by `id`, expose boundaries and base-image OpenSSL mappings. | Network lookups or unverified boundaries. |
| **Config** | `core::config` | Deserialize `lookapqc.toml`, validate globs/limits, merge `defaults < toml < cli`. | Direct filesystem traversal. |
| **Walker** | `core::walker` | `.gitignore`/`.lookapqcignore` traversal, symlink block, NUL-byte binary filter, size caps. | Parsing file semantics. |
| **Extractors** | `core::extractors::*` | Parse single surfaces (`runtime`, `manifests/*`, `app_config`, `nginx`, `openssh`, `envoy`, `caddy`, `terraform`, `pem`, `schema`, `ast/{ts_js,go,python,csharp}`, `ast/jvm/{java,kotlin,scala}`) into typed facts. | Cross-file correlation or severity assignment. |
| **Engines** | `core::engines::*` | Correlate cross-file facts (`runtime_pin`, `blast_radius`, `policy_risk`) and produce sorted `Finding`s. | File reading or formatting strings for terminal colors. |
| **Renderers** | `core::renderers::*` | Pure serialization of `Report` into `terminal`, `cyclonedx` (1.6 / 1.7), `agent-json` (1.1), and `sarif` (2.1.0). | Re-evaluating policy logic. |
| **Remediation** | `lookapqc-codemod` | `planner` (buckets), `codemod/{nginx,openssh,go_tls,jvm_tls,dockerfile_jvm,csharp_tls}` (runtime-gated `LPQC003` edits, Layer-1 in-memory re-scan, tree-sitter re-parse for JVM/C#, atomic anti-symlink writes), `slicer` (minimal-token slices with private-key redaction). | Editing anything not `safe_to_codemod`. |

## 3. Extractor Surfaces (Phases 1–3 and Wave 1)

- **Runtime (`runtime.rs`):** Parses `Dockerfile`s: OS/OpenSSL base image hints (1-based stage indices, `golang:*` builder tags, `ENV GODEBUG=tlsmlkem=0` detection), Envoy (`envoyproxy/envoy:*`) & Caddy (`caddy:*`) image versions, JDK images (`eclipse-temurin`, `openjdk`, `amazoncorretto`; `maven`/`gradle` as builder stages), `mcr.microsoft.com/dotnet/{aspnet,runtime,runtime-deps,sdk}`, and `-Djdk.tls.namedGroups=` in `ENV JAVA_TOOL_OPTIONS|JAVA_OPTS|JDK_JAVA_OPTIONS`, `ENTRYPOINT` and `CMD` (emitted as a JSSE key-exchange pin).
- **Manifests (`manifests/`):** Go toolchain (`go.mod`), npm/pnpm, Python and `Cargo.toml` dependency versions; Maven `pom.xml` (bounded XML tokenizer in `xml.rs`: no DTD, no external entities, depth/size limits), Gradle Groovy/Kotlin DSL, sbt, `.java-version`/`.sdkmanrc`/`.tool-versions` build targets; `*.csproj`, `Directory.Packages.props` (central package management), `Directory.Build.props`, `global.json` and `packages.lock.json` (lockfile wins).
- **App config (`app_config.rs`):** Spring Boot `application*.properties` / `application*.yml|yaml` request-header limits (`server.max-http-request-header-size`, `server.tomcat.max-http-request-header-size`, pre-3.0 `server.max-http-header-size`; `${...}` placeholders stay unknown) and ASP.NET Core `appsettings*.json` `Kestrel:Limits:MaxRequestHeadersTotalSize`.
- **Nginx (`nginx.rs`):** Dedicated parser resolving relative `include`s (cycle guard, max depth `16`) and scope inheritance (`http -> server -> location`) for TLS protocols, `ssl_ecdh_curve`, ciphers, and header buffer limits (`large_client_header_buffers`, `client_header_buffer_size`).
- **OpenSSH (`openssh.rs`):** First-match `sshd_config` parser extracting `KexAlgorithms`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`, and `Ciphers`.
- **Envoy (`envoy.rs`), Caddy (`caddy.rs`), Terraform/HCL (`terraform.rs`):** Pure-Rust structural extractors for `envoy.yaml` (`ecdh_curves`, TLS bounds, `max_request_headers_kb`, draft detection), `Caddyfile` (`tls { protocols ... curves ... }`), and `*.tf` cloud TLS policies (`aws_lb_listener`, `aws_cloudfront_distribution`, `cloudflare_zone_settings_override`, `google_compute_ssl_policy`), routed as non-codemod `AgentRefactor` slices.
- **PEM/X.509 (`pem.rs`):** Pure-Rust `x509-parser` + `pem` inspection of `.pem`/`.crt`/`.cer`/`.pub` bundles (algorithm, bit size, DER byte length, chain length, `not_after`) and redacted header-only metadata for private keys.
- **Schemas (`schema.rs` + Drizzle in `ast/ts_js.rs`):** SQL (`sqlparser` + resilient DDL fallback), `schema.prisma`, and Drizzle TS `varchar` columns filtered by positive crypto-storage patterns and negative exclusions (`*_id`, `*_hash`, `*_at`, `csrf_token`, etc.).
- **AST (`ast/{ts_js,go,python}.rs`):** `tree-sitter` queries with single-file import alias tracking and local constant resolution covering TLS configs, crypto primitives, JWT signing/verification, HTTP response cookie setters (`LPQC013`), and obsolete draft identifiers (`Kyber*`, `Dilithium*`, `SPHINCS*`, and hybrid draft group names such as `X25519Kyber768Draft00`, shared with the JVM and C# extractors).
- **JVM AST (`ast/jvm/{mod,java,kotlin,scala}.rs`):** One shared JCA/JSSE/JWT classifier (`mod.rs`) behind three grammar front ends (`tree-sitter-java`, `tree-sitter-kotlin-ng`, `tree-sitter-scala`). Resolves imports, wildcard imports, Kotlin `import … as`, Scala `import x.{Y => Z}` and in-file string constants (`static final`, `const val`, `final val`); an unresolvable `getInstance(x)` emits nothing. Covers `KeyPairGenerator`/`Signature`, `setNamedGroups`, `jdk.tls.namedGroups`, `SSLContext` protocols, `setProtocols`, `jdk.tls.client.protocols`, `Cipher` transformations, jjwt/auth0/nimbus signing, servlet and Spring cookies, JPA `@Column(length)` (omitted length → 255 from `orm-defaults.toml`) and JCA `ML-DSA`/`ML-KEM`/`SLH-DSA` names. Facts carry `enclosing_symbol` (`com.acme.AuthService#sign`).
- **C# AST (`ast/csharp.rs`):** `tree-sitter-c-sharp` with `using`, `using static`, `global using`, aliases and `const`/`static readonly` strings. Covers `RSA`/`ECDsa`/`ECDiffieHellman`, `CipherSuitesPolicy`, `SslProtocols`, `ServicePointManager.SecurityProtocol`, `SslStream`/`HttpClient`/Kestrel `UseHttps`, legacy symmetric ciphers, `SigningCredentials` + `SecurityAlgorithms`, `Response.Cookies.Append`, EF Core `[MaxLength]`/`[StringLength]`/`HasMaxLength`, Kestrel limits set in code, and `MLKem`/`MLDsa`/`SlhDsa`/`CompositeMLDsa` assets.

## 4. Correlation Engines

1. **Service Scope Resolver (`scope.rs`):** Prevents monorepo cross-bleeding by resolving runtime ownership via explicit `[[services]]` path globs in `lookapqc.toml` or nearest-ancestor directory lookup, while keeping final-stage container semantics strict for OpenSSL/Envoy/Caddy.
2. **Runtime & Pin Resolver (`runtime_pin.rs`):** Derives each `CryptoFact`'s `KexOwner` from `(language, library)` and evaluates it against the compatibility database within its `ServiceScope`:
   - `GoTls` (`Go >= 1.24`) and `OpenSsl` (`OpenSSL >= 3.5`, from `OpenSslHint` or `base-images.toml`), plus OpenSSH 9.9, Envoy 1.33, Caddy 2.10 and `GODEBUG=tlsmlkem=0` pins.
   - `Jsse`: the final-stage JDK image (`Exact` / `InferredFromBaseImage`, JDK 27 boundary) always beats a build target. A build target alone resolves `Compatible` with `InferredFromBuildTarget` (never codemod-safe) or `Unknown` (`LPQC006`, never `LPQC004`). Pre-release or unparseable image tags resolve `Unknown`.
   - `BouncyCastle`: a `bctls` dependency in the same service takes precedence over `Jsse` (no verified boundary ships yet, so it resolves `Unknown`).
   - `DotNetOs`: the Linux container's OpenSSL decides; `<TargetFramework>` only gates `MLKem`/`MLDsa` asset availability. No container evidence resolves `Unknown` (Windows Schannel config is outside the repository).
   - `RustlsAwsLc` / `RustlsRing` are reserved for wave 2.

   Determines `ReadinessStatus` and sets `safe_to_codemod = true` strictly for `BlockedByPin` with a runtime confirmed by `Exact` or `InferredFromBaseImage` evidence.
3. **Size Blast-Radius Engine (`blast_radius.rs`):** Computes deterministic byte projections for `X25519MLKEM768` (`1,620 B` `ClientHello`) and `ML-DSA-44/65/87` (`JWT`, `Signature`, `PublicKey`, `X.509 DER`), flagging `SizeOverflow` (`> 100%`), `SizeTight` (`> 70%`), and non-blocking `SizeAdvisory` across MSS (`1,460 B`), MTU (`1,500 B`), QUIC (`1,200 B` minimum Initial), TCP IW10 (`14,600 B` first flight), HTTP request-header limits (`LPQC011` budgets a JWT against the smallest of nginx, Envoy, Spring Boot and Kestrel in its `ServiceScope`; Spring Boot 8,192 B and Kestrel 32,768 B defaults apply only when that framework is a dependency in scope), RFC 6265 4 KB browser cookies (`LPQC013`), and SQL/Prisma/Drizzle/JPA/EF Core column capacities (`LPQC012`).
4. **Policy & Risk Engine (`policy_risk.rs`):** Separates `HndlConfidentiality`, `ForgeLaterLongLived`, `ForgeLaterEphemeral`, and `HygieneObsolete`; maps severities under `ncsc-2028`, `dora`, or `nist-8547`; applies opt-in Mosca scoring only when `data_retention_years` is declared in `lookapqc.toml`; assigns stable rule IDs `LPQC001`–`LPQC013`.

## 5. Architectural Decision Records (ADRs)

- **ADR-001 — Unified `FactStore` over independent per-file linters:** Cross-file risks (`Dockerfile` x `nginx.conf`, `auth.ts` x `nginx.conf` x `schema.prisma`) cannot be modeled cleanly by isolated per-file rules. Extracting typed facts first enables deterministic multi-file correlation and clean SARIF `relatedLocations`.
- **ADR-002 — Dedicated config/schema parsers instead of `tree-sitter` everywhere:** `tree-sitter` excels at TS/JS, Go, and Python, whereas Nginx (`include` + block inheritance), OpenSSH (first-match semantics), X.509 DER, and SQL/Prisma DDL require domain-aware parsers for low false-positive rates.
- **ADR-003 — Zero C/C++ cryptographic dependencies in Phase 1:** Deferring `aws-lc-rs` and live TLS probing to Phase 3 keeps Phase 1 pure Rust (`x509-parser` + `tree-sitter`), eliminating CMake/OpenSSL build friction across developer machines and CI runners.
- **ADR-004 — Opt-in Mosca rule (`x + y > z`):** Static source inspection cannot observe data confidentiality lifetimes (`x`). Computing Mosca only when `data_retention_years` is declared in `lookapqc.toml` prevents fabricated risk scores.
- **ADR-005 — Deterministic report identifiers and omitted timestamps by default:** CycloneDX `serialNumber` uses UUIDv5 over the canonical report digest and timestamps require `--timestamp`, ensuring byte-for-byte reproducible outputs across parallel `rayon` runs.
- **ADR-006 — Workspace split (`core` + `codemod` + `verify` + `mcp` + `cli`):** Keeping `lookapqc-core` and `lookapqc-codemod` pure Rust/zero-C while isolating `aws-lc-rs`/`rustls` probing inside `lookapqc-verify` (`live-tls-probe` feature) and protocol framing inside `lookapqc-mcp` preserves fast offline builds and guarantees identical analysis/remediation behavior across CLI and AI agents.
- **ADR-007 — Versioned compatibility database instead of hardcoded thresholds:** Runtime boundaries change faster than the engine. Every boundary lives in `compat/*.toml` with a primary `source` and `last_verified` date, is embedded at compile time (offline, deterministic), and is reported as `compat_db_version`. Boundaries without primary confirmation are omitted and resolve `Unknown` rather than guessed.
- **ADR-008 — Per-ecosystem key-exchange ownership:** Which library negotiates TLS decides whether hybrid PQC is on by default (OpenSSL, Go `crypto/tls`, SunJSSE, BCJSSE, the .NET host OS). `KexOwner` makes that explicit and keeps final-stage image evidence ahead of build targets, so a JDK 21 build that ships on a JDK 27 image is not misreported.
- **ADR-009 — No new rule IDs per language:** JVM and .NET signals map onto `LPQC001`–`LPQC013`, so SARIF baselines, CI gates and policy profiles keep working as languages are added.

## 6. Known Limitations (0.3.0)

- Codemod-safe `LPQC003` findings without a surgical handler (for example `jdk.tls.client.protocols`) are counted as `auto_codemod` by the planner but refused by `codemod` with a pointer to `lookapqc slice`.
- `CipherSuitesPolicy`, `ServicePointManager.SecurityProtocol` and `jdk.tls.client.protocols` pins, and `-Djdk.tls.namedGroups` pins inherited from a non-final Dockerfile stage, are refused and routed to the slicer.
- Field-level findings (JPA/EF Core columns) slice to the whole enclosing class.
- Layer-1 verification compares each patched file before and after the edit (by rule and finding-line text) and tolerates new `size_advisory` findings; findings a patch could add to other files are left to `verify`.
- Baseline-only `secret_hygiene` compares file contents with the `git archive` snapshot, which lacks submodule contents, `export-ignore` paths and baseline files above the extraction cap, so a PEM block there counts as new. It walks with the scanner's default skip list (`target`, `build`, `bin`, `obj`, `node_modules`, …) and compares per path, so a moved file with an existing key is reported again.
- Draft names with a letter right before the KEM token (`HybridKyber768`) do not match the obsolete-draft detector.
- .NET `LPQC007` findings carry no related `.csproj` span, and the planner does not compare a pinned `System.IdentityModel.Tokens.Jwt` version with the 8.19 ML-DSA boundary.
