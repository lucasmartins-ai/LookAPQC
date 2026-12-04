# LookAPQC Language Expansion Design Specification — Wave 1 (JVM + .NET) & Compatibility Database

- **Status:** Draft for Review
- **Date:** 2026-12-04
- **Depends On:** Phase 1–3 specs (`2026-12-04-lookapqc-phase{1,2,3}-design.md`)
- **Target Release:** `0.3.0` (public open-source launch)
- **Scope:** Versioned compatibility database, per-ecosystem KEX ownership in `runtime_pin`, Java/Kotlin/Scala and C# extractors with ecosystem blast-radius surfaces, wave-1 codemods, slicer/planner extensions, 3 new fixtures.
- **Out of Scope (separate specs/sessions):** Waves 2–3 (C/C++ + Rust in `0.4.0`, PHP + Ruby in `0.5.0`), distribution (GitHub Action, Homebrew, crates.io, MCP Registry), README/community files, semantic fingerprint fix in `lookapqc-verify/src/gates.rs`, deployment dependency graph (Compose/Kubernetes/Helm).

---

## 1. Positioning, Goals & Non-Goals

LookAPQC is a **migration safety and verification engine**, not another cryptographic inventory scanner. Every new ecosystem must answer *"what breaks when I actually replace this algorithm?"*, not only *"where is RSA?"*. Each language therefore ships with:

1. Crypto API discovery (facts mapped to existing rules `LPQC001`–`LPQC013`).
2. Ecosystem **blast-radius surfaces** (ORM column widths, app-server header limits, cookie setters).
3. Ecosystem **runtime gates** deciding whether hybrid PQC key exchange is on by default.
4. Runtime-gated **codemods** for `LPQC003` classical pins, plus minimal-token slices for agent refactors.

### 1.1 Release Plan

| Release | Content | Launch |
|---|---|---|
| `0.3.0` | Compatibility DB + Java/Kotlin/Scala + C# (this spec) | Public open-source launch |
| `0.4.0` | C/C++ (OpenSSL API family incl. LibreSSL/BoringSSL/AWS-LC) + Rust | — |
| `0.5.0` | PHP + Ruby | Commercial launch |

wolfSSL and mbedTLS are deferred past `0.5.0`.

### 1.2 Non-Goals

- **No new rule IDs.** All new facts map onto `LPQC001`–`LPQC013`.
- **No signature-algorithm codemods** (RSA/ECDSA → ML-DSA). They remain `AgentRefactor` + `get_refactor_slice`.
- **No schema-widening codemods** (`@Column(length)`, `HasMaxLength`): they require database migrations.
- **No compiler invocation** (`javac`, `kotlinc`, `scalac`, `dotnet build`) in `--verify-tools`.
- **No per-language Cargo features.** All grammars ship in the default binary. Binary size is measured per wave and revisited only if it exceeds ~40 MB (currently 20 MB).

### 1.3 Invariants (unchanged from `AGENTS.md`)

- `lookapqc-core` stays read-only, no terminal I/O, no exit codes, no C/C++ crypto dependencies (tree-sitter grammars are the only C code, as today).
- Determinism: canonical sort, repo-relative POSIX paths, no timestamps by default.
- No `.unwrap()`/`.expect()` on untrusted input; per-file errors become `ScanDiagnostic`.
- Existing outputs for the 9 current fixtures stay **byte-identical** except for the `agent-json` `schema_version` bump and new compatibility-DB metadata fields (Section 2.4).

---

## 2. Versioned Compatibility Database

### 2.1 Layout

```text
compat/
├── base-images.toml        # image/tag → OS family, OpenSSL major.minor
├── openssl.toml
├── golang.toml
├── openssh.toml
├── envoy.toml
├── caddy.toml
├── jdk.toml                # SunJSSE hybrid named groups
├── bouncycastle.toml       # bctls hybrid support
├── dotnet.toml             # OS-delegated TLS, MLKem/MLDsa API availability, mcr image OS mapping
├── app-servers.toml        # Spring Boot/Tomcat, Kestrel default header limits
├── orm-defaults.toml       # JPA default column length, EF Core conventions
└── jwt-libraries.toml      # jjwt, nimbus, auth0 java-jwt, System.IdentityModel ML-DSA (RFC 9964) status
```

### 2.2 Entry Schema

```toml
schema = 1
db_version = "2026.12.04"

[[entry]]
id = "jdk-sunjsse-hybrid-kex"
owner = "jsse"                      # matches KexOwner (Section 3)
compatible_from = "27"              # inclusive version boundary
default_behavior = "X25519MLKEM768 enabled by default in SunJSSE named groups"
exceptions = ["jdk.tls.namedGroups or SSLParameters.setNamedGroups overrides the default"]
source = "https://openjdk.org/jeps/527"
last_verified = "2026-12-04"
```

- Every entry MUST have `source` (primary/authoritative URL) and `last_verified`.
- Every version boundary is verified against its primary source while the wave is implemented. Boundaries not confirmed by a primary source are not shipped. These ones are still unconfirmed at spec time: the BCJSSE version that ships `X25519MLKEM768`, the OS/OpenSSL behind each default `mcr.microsoft.com/dotnet/*` tag, the Spring Boot/Tomcat and Kestrel default header limits.

### 2.3 Loading

- Embedded at compile time via `include_str!` into `lookapqc-core` (`compat/mod.rs`), parsed once with `toml` and validated (unknown owner, missing `source`, malformed version → build-time test failure).
- **Override:** `lookapqc.toml` `[compat] db_dir = "<dir>"`. The override merges by `id` (override wins) and may only add or replace entries. Its directory is canonicalized and must not be a symlink. In MCP mode it must sit inside `--workspace-root`. Parse or validation errors → `CoreError` → CLI exit `2`.
- The existing hardcoded thresholds move into the DB: OpenSSL `3.5`, Go `1.24`, OpenSSH `9.9`, Envoy `1.33`, Caddy `2.10`, and the modern/legacy base-image lists in `runtime_pin.rs`. Golden tests prove byte-identical findings for all 9 existing fixtures.

### 2.4 Report Metadata

- `agent-json`: `schema_version` `1.0` → `1.1`; adds `compat_db_version` and `compat_db_overridden: bool`.
- CycloneDX: adds `metadata.properties` entries `lookapqc:compat_db_version` and `lookapqc:compat_db_overridden`.
- SARIF: adds `run.properties.compatDbVersion`.

---

## 3. Per-Ecosystem KEX Ownership (`runtime_pin`)

### 3.1 `KexOwner`

Replace the binary `if crypto.library == "crypto/tls" { go } else { openssl }` with:

```rust
pub enum KexOwner { GoTls, OpenSsl, Jsse, BouncyCastle, DotNetOs, RustlsAwsLc, RustlsRing }
impl CryptoFact { pub fn kex_owner(&self) -> KexOwner } // derived from (language, library); no schema change
```

`RustlsAwsLc`/`RustlsRing` are declared now for wave 2 and are unreachable in wave 1.

### 3.2 Resolution Table

| Owner | Compatible | Legacy (`LPQC004`) | Unknown (`LPQC006`) |
|---|---|---|---|
| `GoTls`, `OpenSsl` | unchanged | unchanged | unchanged |
| `Jsse` | final-stage image JDK ≥ DB boundary; or build target ≥ boundary | final-stage image JDK < boundary | only a build target < boundary is known (code may run on a newer JDK) |
| `BouncyCastle` | `bctls` ≥ DB boundary in the same `ServiceScope` (takes precedence over `Jsse`) | `bctls` < boundary | — |
| `DotNetOs` | Linux container whose OpenSSL resolves ≥ 3.5 (`OpenSslHint` or `base-images.toml`) | Linux container with OpenSSL < 3.5 | no container evidence (Windows Schannel config is not in the repository; hybrid is off by default there) |

**Precedence:** evidence from the final-stage image (`Exact` / `InferredFromBaseImage`) always beats a build target in the same `ServiceScope`. A build target only decides the status when no image evidence exists. For `DotNetOs`, `<TargetFramework>` only gates `MLKem`/`MLDsa` API availability (assets), never TLS KEX status.

### 3.3 Runtime Confidence

Add `RuntimeConfidence::InferredFromBuildTarget` (from `maven.compiler.release`, Gradle `JavaLanguageVersion.of(N)`, sbt `javacOptions --release`, `.java-version`, `<TargetFramework>`). It may resolve **Compatible** for reporting but **never** sets `safe_to_codemod` (only `Exact` and `InferredFromBaseImage` do, per `AGENTS.md` §4.7).

### 3.4 New Runtime Kinds

`RuntimeKind::{JdkRuntime, DotNetRuntime}` now. `PhpRuntime`, `RubyRuntime` and `RustlsCryptoProvider` arrive in later waves. Dockerfile parsing recognizes `eclipse-temurin`, `openjdk`, `amazoncorretto`, `maven`/`gradle` builder images (builder stage, not final) and `mcr.microsoft.com/dotnet/{aspnet,runtime,runtime-deps,sdk}`. It also recognizes `-Djdk.tls.namedGroups=` inside `ENV JAVA_TOOL_OPTIONS|JAVA_OPTS|JDK_JAVA_OPTIONS` and `ENTRYPOINT`/`CMD` (emitted as a JSSE KEX pin `CryptoFact`, analogous to the `GODEBUG` guard).

---

## 4. Wave-1 Extractors

### 4.1 Module Layout

```text
crates/lookapqc-core/src/extractors/
├── ast/jvm/mod.rs        # shared JCA/JSSE/JWT classifier tables + const resolution helpers
├── ast/jvm/java.rs
├── ast/jvm/kotlin.rs
├── ast/jvm/scala.rs
├── ast/csharp.rs
├── manifests/{mod.rs, maven.rs, gradle.rs, sbt.rs, dotnet.rs}  # split out of runtime.rs (1070 lines)
└── app_config.rs         # application.properties/.yml, appsettings*.json
```

Existing `runtime.rs` parsers (`go.mod`, npm, Python, Cargo) move under `manifests/` unchanged; `runtime.rs` keeps Dockerfile parsing.

### 4.2 Grammars (`Cargo.toml` workspace deps)

`tree-sitter-java`, `tree-sitter-kotlin-ng`, `tree-sitter-scala`, `tree-sitter-c-sharp`. Compatibility with `tree-sitter = 0.25` (via `tree-sitter-language`) is checked before adoption. A grammar that pins an incompatible core version is replaced or vendored as a documented decision.

### 4.3 `FileKind` Additions

- Source: `Java` (`.java`), `Kotlin` (`.kt`, `.kts` except `build.gradle.kts`), `Scala` (`.scala`, `.sc`), `CSharp` (`.cs`).
- Manifests (`RuntimeManifest`): `pom.xml`, `build.gradle`, `build.gradle.kts`, `settings.gradle(.kts)` (ignored for deps), `build.sbt`, `*.csproj`, `Directory.Packages.props`, `Directory.Build.props`, `global.json`, `packages.lock.json`, `.java-version`, `.sdkmanrc`, `.tool-versions`.
- App config (`AppConfig`): `application*.properties`, `application*.yml|yaml` (Spring), `appsettings*.json`.
- `pom.xml` is parsed with a minimal bounded XML tokenizer (no external entity resolution, depth/size limited). No XML crate with DTD support is introduced.

### 4.4 Vendor/Build Directory Skips

Add `target`, `.gradle`, `build`, `bin`, `obj` to the default skip list. `.lookapqcignore` negation re-includes them (existing behavior).

### 4.5 Detection Matrix

| Signal | JVM (Java/Kotlin/Scala) | .NET (C#) | Fact → Rule |
|---|---|---|---|
| Long-lived signature | `KeyPairGenerator.getInstance("RSA"/"EC"/"Ed25519")`, `Signature.getInstance("SHA256withRSA"/"…withECDSA")` | `RSA.Create`, `new RSACryptoServiceProvider`, `ECDsa.Create(ECCurve.NamedCurves.nistP*)` | `CryptoFact(SignatureLongLived)` → `LPQC008` |
| KEX pin | `SSLParameters.setNamedGroups`, `System.setProperty("jdk.tls.namedGroups", …)`, `-Djdk.tls.namedGroups` | `CipherSuitesPolicy`, `ECDiffieHellman.Create(curve)` | `CryptoFact(KeyExchange, explicit)` → `LPQC003`/`004`/`006` |
| Default TLS usage | `SSLContext.getDefault()`, `SSLContext.getInstance("TLS")`, `HttpClient.newHttpClient()` | `new SslStream`, `HttpClient`, Kestrel `UseHttps` | `CryptoFact(KeyExchange, default)` → asset / `LPQC004`/`006` |
| Protocol bounds | `SSLContext.getInstance("TLSv1.2"/"TLSv1.1")`, `setProtocols(...)`, `jdk.tls.client.protocols` | `SslProtocols.Tls12/Tls11/Tls/Ssl3`, `ServicePointManager.SecurityProtocol` | `CryptoFact(ProtocolConfig)` → `LPQC002`/`003` |
| Symmetric | `Cipher.getInstance("DES…"/"DESede…"/"RC4"/"…/ECB/…")` | `DES.Create`, `TripleDES.Create`, `RC2.Create`, `CipherMode.ECB` | `CryptoFact(DataEncryption)` → `LPQC002` |
| Ephemeral JWT | jjwt `signWith(…, SignatureAlgorithm.RS256)` / `Jwts.SIG.RS256`, auth0 `Algorithm.RSA256/ECDSA256`, nimbus `JWSAlgorithm.RS256`, Spring `NimbusJwtEncoder` | `SecurityAlgorithms.RsaSha256/EcdsaSha256/RsaSsaPssSha256` in `SigningCredentials` | `CryptoFact(SignatureEphemeralToken)` → `LPQC007` + `LPQC011` |
| Cookie | `new Cookie(name, …)` (javax/jakarta servlet), `ResponseCookie.from(name, …)` | `Response.Cookies.Append(name, …)` | `CookieFact` → `LPQC013` |
| DB column | JPA `@Column(length = N)` on artifact-named fields; omitted `length` → 255 (from `orm-defaults.toml`) | `[MaxLength(N)]`, `[StringLength(N)]`, `.Property(x => x.Prop).HasMaxLength(N)` | `SchemaFact(Jpa/EfCore)` → `LPQC012` |
| Header limit | `server.max-http-request-header-size` (Spring Boot), `server.tomcat.max-http-request-header-size` | `Kestrel:Limits:MaxRequestHeadersTotalSize` (config) and `options.Limits.MaxRequestHeadersTotalSize = N` (code) | `ProxyFact(SpringBoot/Kestrel, MaxRequestHeaderBytes)` → `LPQC011` |
| PQC already used | `"ML-DSA-*"`, `"ML-KEM-*"`, `"SLH-DSA-*"` in JCA `getInstance` | `MLKem`, `MLDsa`, `SlhDsa`, `CompositeMLDsa` | `QuantumSafe` asset |
| Obsolete drafts | identifiers/strings/comments via shared `detect_obsolete_draft` | same | `LPQC001` |

Artifact-named fields reuse the existing schema name heuristics (`schema.rs`): `High` vs `Ambiguous` confidence and `Text` vs `Binary` storage. `byte[]` / `byte[]`-typed properties map to `Binary`.

### 4.6 Precision Rules

- Import/alias tracking: `import java.security.KeyPairGenerator`, wildcard `java.security.*`, fully qualified calls; Kotlin `import … as …`; Scala `import x.{Y => Z}`; C# `using`, `using static`, `global using`, aliases.
- Constant resolution within the file: `static final String`, Kotlin `const val`/top-level `val` with string literal, Scala `final val`, C# `const string`/`static readonly string`.
- Unknown receivers are not guessed: `getInstance(x)` with unresolvable `x` emits nothing.

### 4.7 Model Additions (additive; existing outputs unchanged)

- `Language::{Java, Kotlin, Scala, CSharp}` (serde: `java`, `kotlin`, `scala`, `csharp`); `Rust`, `C`, `Cpp`, `Php`, `Ruby` are added by their waves.
- `CryptoFact.enclosing_symbol: Option<String>` (`#[serde(default, skip_serializing_if = "Option::is_none")]`). Filled by the new extractors (`com.acme.AuthService#sign`, `Acme.Auth.TokenService.Sign`), which prepares the semantic fingerprints that a later `gates.rs` fix will use.
- `SchemaSource::{Jpa, EfCore}`.
- `ProxySystem::{SpringBoot, Kestrel}`, `ProxyDirective::MaxRequestHeaderBytes`.
- `DiagnosticKind` unchanged.

---

## 5. Codemods, Slicer & Planner (`lookapqc-codemod`)

### 5.1 Codemods (`LPQC003` only, `safe_to_codemod == true` only)

| Pin | Edit |
|---|---|
| `setNamedGroups(new String[]{…})` / Kotlin `arrayOf(…)` / Scala `Array(…)` | Prepend `"X25519MLKEM768"`; no-op refusal if already present |
| `System.setProperty("jdk.tls.namedGroups", "…")` | Prepend `X25519MLKEM768,` to the literal |
| Dockerfile `-Djdk.tls.namedGroups=…` | Prepend `X25519MLKEM768,` |
| `setProtocols({"TLSv1.2"})` (only when max is 1.2) | Append `"TLSv1.3"` |
| `SSLContext.getInstance("TLSv1.2")` | Replace literal with `"TLS"` |
| C# `SslProtocols.Tls12` in `EnabledSslProtocols` | `SslProtocols.Tls12 \| SslProtocols.Tls13` |

Modules: `codemod/jvm_tls.rs`, `codemod/csharp_tls.rs`, `codemod/dockerfile_jvm.rs`.

**Refusals:** non-literal arrays/strings, syntax errors in the target file, `CipherSuitesPolicy` without TLS 1.3 suites (→ `AgentRefactor`), and any finding whose runtime confidence is `InferredFromBuildTarget` or `Unknown`.

**Verification:** unchanged Layer-1 pipeline (in-memory re-scan with overrides; the finding must disappear and no new finding may appear), plus a tree-sitter re-parse of the edited file with zero error nodes before the atomic anti-symlink write.

### 5.2 Slicer

`slicer.rs` adds Java, Kotlin, Scala and C# grammars. A slice is the enclosing method (fallback: class) plus the import/using block and the resolved constants it references. Private-key redaction and token metrics are unchanged.

### 5.3 Planner

- New `AgentRefactor` kinds: JVM/.NET signature migration, ORM column widening (`LPQC012` with `Jpa`/`EfCore` source), JWT header/cookie overflow.
- `ExternalBlocker` items consult `jwt-libraries.toml` to name the library whose ML-DSA support unblocks the item.
- MCP: no new tools. The five existing tools cover the new languages through the core.

---

## 6. Testing, Fixtures & Release

### 6.1 New Fixtures (9 → 12)

| Fixture | Contents | Expected |
|---|---|---|
| `java-spring-jwt-jpa` | Spring Boot (Java), jjwt RS256 → `ResponseCookie`, `@Column(length=255) publicKey`, `server.max-http-request-header-size=8KB`, Dockerfile final `eclipse-temurin:21-jre`, `setNamedGroups("secp256r1","x25519")` | `LPQC004` on the KEX pin (legacy JDK, codemod refused), `LPQC007`, `LPQC011`, `LPQC012`, `LPQC013`, `LPQC008` |
| `jvm-kotlin-scala-pinned` | Kotlin `setNamedGroups(arrayOf(…))`, Scala `KeyPairGenerator.getInstance("RSA")`, `SSLContext.getInstance("TLSv1.2")`, Dockerfile final `eclipse-temurin:27-jre`, `build.gradle.kts` toolchain 21 | `LPQC003` with `safe_to_codemod=true` (codemod + verify happy path), `LPQC008`, `Kyber768` comment → `LPQC001` |
| `dotnet-kestrel-efcore` | ASP.NET Core, `SigningCredentials(RsaSha256)` → `Cookies.Append("access_token")`, `[MaxLength(512)] PublicKey`, `appsettings.json` Kestrel header limit, `EnabledSslProtocols = SslProtocols.Tls12`, Dockerfile final `mcr.microsoft.com/dotnet/aspnet` with `openssl` ≥ 3.5 hint, `MLDsa` usage | `LPQC003` codemod happy path, `LPQC007`, `LPQC011`, `LPQC012`, `LPQC013`, `QuantumSafe` asset |

### 6.2 Test Matrix

- Per extractor: positive cases, zero-false-positive negatives (plain Spring/ASP.NET apps → zero facts), malformed input → `ScanDiagnostic` with no panic, non-UTF-8, oversized files.
- Compat DB: schema validation, override merge, symlink/escape refusal, `last_verified`/`source` presence.
- Byte-identical golden outputs for the 9 existing fixtures after the DB refactor.
- Parallel determinism: two consecutive scans of all 12 fixtures are byte-identical in every format.
- Zero private-key leakage across the new fixtures (existing leak test extended).
- Codemod: happy path, runtime-downgrade refusal, `InferredFromBuildTarget` refusal, Layer-1 abort.
- Gates: `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `cargo check -p lookapqc-verify --no-default-features`.
- Release-binary size recorded in `CHANGELOG.md`.

### 6.3 Documentation

`README.md`, `ARCHITECTURE.md`, `ROADMAP.md` (waves 1–3 replace "Beyond MVP" ordering), `CHANGELOG.md` (`[0.3.0]`), and `AGENTS.md` (layout, compat DB, new FileKinds) are updated together. Every new rule mapping is documented per language.

---

## 7. Waves 2–3 Outline (detailed in their own specs)

| Wave | Language | KEX owner | Blast-radius surfaces | Codemod targets |
|---|---|---|---|---|
| `0.4.0` | C/C++ | `OpenSsl` (OpenSSL/LibreSSL/BoringSSL/AWS-LC `SSL_CTX_*` API) | fixed-size signature/key buffers passed to `EVP_DigestSign`/`ECDSA_sign`/`RSA_sign` | `SSL_CTX_set1_groups_list`, `SSL_CTX_set_max_proto_version` |
| `0.4.0` | Rust | `RustlsAwsLc`/`RustlsRing`/`OpenSsl` (`openssl` crate) | Diesel `schema.rs` `Varchar`, hyper/axum header limits | rustls KEX group lists, provider feature advice |
| `0.5.0` | PHP | `OpenSsl` | Laravel `$table->string()` (default 255), Doctrine `Column(length)`, `setcookie` | stream context `ecdh_curve` |
| `0.5.0` | Ruby | `OpenSsl` | Rails cookie store 4 KB (`CookieOverflow`), ActiveRecord `limit:` (adapter-dependent → advisory) | `SSLContext#ecdh_curves=` |
