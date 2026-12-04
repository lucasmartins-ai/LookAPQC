# LookAPQC Wave 1 Implementation Plan — Compatibility DB, JVM & .NET

- **Spec:** `docs/superpowers/specs/2026-12-04-lookapqc-language-expansion-design.md` (approved 2026-12-04)
- **Target:** `0.3.0`
- **Method:** test-first per task. Every task ends green on `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` and `cargo check -p lookapqc-verify --no-default-features`, then gets its own commit (English, no AI attribution).
- **Resource rule:** run `~/.agents/scripts/agent-guard status` before every full `cargo test --workspace`; one build at a time.

Each task lists: **Files**, **Test first**, **Done when**.

---

## Phase A — Foundation (no behavior change for existing users)

### A1. Grammar compatibility spike
- **Files:** `Cargo.toml`, `crates/lookapqc-core/Cargo.toml`, `crates/lookapqc-core/src/extractors/ast/mod.rs` (test only).
- **Test first:** one test per grammar (`tree-sitter-java`, `tree-sitter-kotlin-ng`, `tree-sitter-scala`, `tree-sitter-c-sharp`) parses a 5-line sample with `tree-sitter = 0.25` and `!root.has_error()`.
- **Done when:** all four parse; the release binary size is recorded in the commit message. **Gate:** if a grammar fails ABI/version compatibility, stop and report alternatives (other crate, vendoring) before continuing.

### A2. Golden snapshot harness for existing fixtures
- **Files:** `crates/lookapqc-core/tests/golden_outputs.rs`, `crates/lookapqc-core/tests/golden/<fixture>.<format>` (9 fixtures × `agent-json`, `sarif`, `cyclonedx`, `terminal --no-color`).
- **Test first:** the harness compares current output to the committed snapshots. `LOOKAPQC_BLESS=1` regenerates them.
- **Done when:** snapshots are committed from the current `main` and the test passes. Every later phase must keep these byte-identical except where a task explicitly re-blesses them.

### A3. Compatibility DB module (existing thresholds only)
- **Files:** `compat/{base-images,openssl,golang,openssh,envoy,caddy}.toml`, `crates/lookapqc-core/src/compat/mod.rs`, `lib.rs`.
- **Test first:** load and validate the embedded DB; reject a missing `source`, a missing `last_verified`, an unknown `owner`, a malformed version and duplicate `id`s; `boundary("openssl")` returns `(3,5)`; base-image modern/legacy lookups match today's lists entry for entry.
- **Done when:** the DB loads via `include_str!` and its contents mirror the current hardcoded values exactly.

### A4. `runtime_pin` reads thresholds from the DB
- **Files:** `engines/runtime_pin.rs`, `engines/mod.rs` (pass `&CompatDb`), `lib.rs` scan entry points.
- **Test first:** the existing unit tests plus the A2 goldens.
- **Done when:** no version literal or image list is left in `runtime_pin.rs` and the goldens are byte-identical.

### A5. Compat DB override
- **Files:** `config.rs` (`[compat] db_dir`), `compat/mod.rs`, `lookapqc-cli` error mapping, `lookapqc-mcp` confinement.
- **Test first:** an override replaces one entry by `id` and adds a new one; symlink `db_dir` is refused; `db_dir` outside `--workspace-root` is refused in MCP; an invalid TOML exits the CLI with `2`.
- **Done when:** all refusal paths are covered and no override is applied silently.

### A6. Report metadata and `agent-json` 1.1
- **Files:** `renderers/{agent_json,cyclonedx,sarif}.rs`, sarif/agent-json tests.
- **Test first:** `schema_version == "1.1"`; `compat_db_version` and `compat_db_overridden` are present in all three formats.
- **Done when:** the goldens are re-blessed **only** for these fields (the diff reviewed in the commit) and `CHANGELOG` `[Unreleased]` mentions the schema bump.

### A7. Primary-source verification of wave-1 boundaries
- **Files:** `compat/{jdk,bouncycastle,dotnet,app-servers,orm-defaults,jwt-libraries}.toml`, `base-images.toml` (JDK and `mcr` image rows).
- **Work:** confirm from primary sources (OpenJDK JEP 527 and JDK release notes; Bouncy Castle release notes; Microsoft .NET container docs and Dockerfiles for the default `aspnet` tags; Spring Boot and Tomcat docs; Kestrel `KestrelServerLimits` docs; Jakarta Persistence `@Column.length`; library changelogs for RFC 9964 support).
- **Test first:** the DB validation test covers the new files.
- **Done when:** every entry has `source` and `last_verified = 2026-12-04` (or the actual date). Any boundary without primary confirmation is omitted, and its row resolves `Unknown`, which the commit message lists.

### A8. Model additions
- **Files:** `model/facts.rs`, `model/finding.rs` if needed, renderers.
- **Adds:** `Language::{Java,Kotlin,Scala,CSharp}`, `CryptoFact.enclosing_symbol` (serde default + skip-if-none), `SchemaSource::{Jpa,EfCore}`, `ProxySystem::{SpringBoot,Kestrel}`, `ProxyDirective::MaxRequestHeaderBytes`, `RuntimeKind::{JdkRuntime,DotNetRuntime}`, `RuntimeConfidence::InferredFromBuildTarget`.
- **Test first:** serde round-trip of the new variants; a fact without `enclosing_symbol` serializes exactly as before; the SARIF, CycloneDX and terminal renderers accept the new languages.
- **Done when:** the goldens are unchanged.

### A9. `KexOwner` and per-owner resolution
- **Files:** `model/facts.rs` (`KexOwner`, `CryptoFact::kex_owner`), `engines/runtime_pin.rs`.
- **Test first:** one test per row of spec table 3.2, including: precedence (image beats build target); `bctls` beats `Jsse`; .NET without a container → `LPQC006`; build target `< 27` → `Unknown`, never `Legacy`; `InferredFromBuildTarget` never sets `safe_to_codemod` (extends the `policy_risk` truth-table test).
- **Done when:** the `crypto/tls`/OpenSSL dispatch is replaced by `kex_owner()` and the goldens are unchanged.

### A10. Split `runtime.rs` into `manifests/`
- **Files:** `extractors/manifests/{mod,go,npm,python,cargo}.rs`; `runtime.rs` keeps the Dockerfile code.
- **Test first:** the existing tests move with their code.
- **Done when:** this is a pure move (no logic diff) and the goldens are unchanged.

### A11. Walker classification and skip dirs
- **Files:** `walker.rs`, `extractors/mod.rs` dispatch (stubs for the new kinds).
- **Test first:** classification table for every new filename and extension in spec §4.3 (including `build.gradle.kts` → manifest and not Kotlin source); `target/`, `.gradle/`, `build/`, `bin/`, `obj/` skipped and re-included through `.lookapqcignore` negation.
- **Done when:** the new kinds dispatch to no-op stubs and the goldens are unchanged.

---

## Phase B — JVM

### B1. Bounded XML tokenizer (shared by Maven and .NET)
- **Files:** `extractors/manifests/xml.rs`.
- **Test first:** element/text/attribute extraction; `<!DOCTYPE>` and `<!ENTITY>` are ignored, never expanded; depth limit (64) and token limit become a `ScanDiagnostic`; CDATA and comments; non-UTF-8 and truncated input cause no panic.
- **Done when:** fuzz-style malformed inputs (≥ 20 cases) all return a diagnostic or a partial result without panicking.

### B2. Maven, Gradle, sbt and version-file manifests
- **Files:** `manifests/{maven,gradle,sbt,java_version}.rs`.
- **Emits:** `JdkRuntime(InferredFromBuildTarget)` from `maven.compiler.release|target`, `<java.version>`, Gradle `JavaLanguageVersion.of(N)` / `sourceCompatibility`, sbt `--release`, `.java-version`, `.sdkmanrc`, `.tool-versions`. Also `PackageDependency` for `bcprov*`/`bctls*`, jjwt, nimbus-jose-jwt, java-jwt and spring-boot (which drives the Spring default header limit). Maven `${property}` interpolation is one level, bounded.
- **Test first:** positive and negative cases per format; a `pom.xml` containing an XXE payload yields no expansion.

### B3. Dockerfile JVM support
- **Files:** `extractors/runtime.rs`.
- **Test first:** `eclipse-temurin:21-jre` final → `JdkRuntime(Exact, 21)`; `maven:3-eclipse-temurin-27` builder → non-final; `ENV JAVA_TOOL_OPTIONS="-Djdk.tls.namedGroups=secp256r1,x25519"` and an `ENTRYPOINT ["java","-Djdk.tls.namedGroups=…"]` → JSSE KEX pin `CryptoFact`; ARG substitution reused.

### B4. Shared JVM classifier (`ast/jvm/mod.rs`)
- **Files:** `extractors/ast/jvm/mod.rs`.
- **Test first:** pure-function tables: `classify_jca(class, alg_literal)` → `(purpose, algorithm)` for `KeyPairGenerator`, `Signature`, `KeyAgreement`, `Cipher`, `SSLContext`; JWT alg constants for jjwt, auth0 and nimbus; ML-DSA/ML-KEM/SLH-DSA → quantum-safe; unknown inputs → `None`.

### B5. Java extractor
- **Files:** `extractors/ast/jvm/java.rs`.
- **Test first:** imports (single, wildcard, FQN); constants (`static final String`); `enclosing_symbol` = `pkg.Class#method`; every row of spec §4.5 for JVM except DB columns and header limits; obsolete drafts; a plain Spring controller → zero facts; syntax error → diagnostic.

### B6. JPA columns
- **Files:** `java.rs` (+ `schema.rs` name heuristics, exposed `pub(crate)`).
- **Test first:** `@Column(length = 255) String publicKey` → `SchemaFact(Jpa, High, Text, 255)`; `@Column` without length → 255 taken from `orm-defaults.toml`; `@Lob` → no length limit, so no fact; `byte[] signature` → `Binary`; an `@Entity` table name corroborating an ambiguous column name.

### B7. Kotlin extractor
- **Files:** `extractors/ast/jvm/kotlin.rs`.
- **Test first:** same matrix with Kotlin syntax (no `new`, `arrayOf`, `const val`, `import … as`), JPA annotations on constructor properties, `ResponseCookie.from`.

### B8. Scala extractor
- **Files:** `extractors/ast/jvm/scala.rs`.
- **Test first:** same matrix with Scala syntax (`Array(…)`, `final val`, renaming imports `{X => Y}`).

### B9. Spring application config
- **Files:** `extractors/app_config.rs`.
- **Test first:** `server.max-http-request-header-size=8KB` / `16384` / `1MB` in `.properties` and nested `.yml` → `ProxyFact(SpringBoot, MaxRequestHeaderBytes, bytes)`; profile files (`application-prod.yml`) are included; an invalid YAML subset → diagnostic. YAML reuses the existing lightweight line-based approach (no new YAML crate) and supports nested keys only by indentation.

---

## Phase C — .NET

### C1. .NET manifests
- **Files:** `manifests/dotnet.rs` (uses B1 `xml.rs`).
- **Emits:** `DotNetRuntime(InferredFromBuildTarget)` from `<TargetFramework(s)>` and `global.json` `sdk.version`; `PackageDependency` for `System.IdentityModel.Tokens.Jwt`, `Microsoft.IdentityModel.*`, `BouncyCastle.Cryptography`, `Portable.BouncyCastle` and `Microsoft.AspNetCore.*` (drives the Kestrel default header limit). Sources: `*.csproj`, `Directory.Packages.props` (central versions), `Directory.Build.props` and `packages.lock.json` (exact versions).
- **Test first:** multi-targeting, central package management, lockfile precedence.

### C2. Dockerfile .NET support
- **Files:** `extractors/runtime.rs`, `base-images.toml`.
- **Test first:** `mcr.microsoft.com/dotnet/aspnet:<tag>` final → `DotNetRuntime(Exact)` plus an OS/OpenSSL resolution from `base-images.toml` (only for tags verified in A7; unverified tags → `Unknown`); an explicit `openssl` install hint overrides it.

### C3. C# extractor
- **Files:** `extractors/ast/csharp.rs`.
- **Test first:** `using`, `using static`, `global using`, aliases; `const string` and `static readonly string`; `enclosing_symbol` = `Namespace.Class.Method` (including file-scoped namespaces); every .NET row of spec §4.5 except DB columns and header limits; `MLKem`/`MLDsa` assets; plain ASP.NET controller → zero facts.

### C4. EF Core columns
- **Files:** `csharp.rs`.
- **Test first:** `[MaxLength(512)] public string PublicKey` and `[StringLength(…)]` → `SchemaFact(EfCore)`; fluent `builder.Property(x => x.Signature).HasMaxLength(256)` resolved to its property name; `byte[]` → `Binary`; an unconstrained string → no fact (provider-dependent, so no claim).

### C5. Kestrel limits
- **Files:** `app_config.rs`, `csharp.rs`.
- **Test first:** `appsettings*.json` `Kestrel:Limits:MaxRequestHeadersTotalSize` → `ProxyFact(Kestrel)`; code `options.Limits.MaxRequestHeadersTotalSize = 65536` → same fact; malformed JSON → diagnostic.

---

## Phase D — Engine wiring

### D1. Blast-radius correlation for JVM and .NET
- **Files:** `engines/blast_radius.rs`.
- **Test first:** `LPQC011` uses the smallest limit among nginx/Envoy/Spring/Kestrel in the same `ServiceScope`, falling back to the DB default only when Spring Boot or ASP.NET Core is a scoped dependency; `LPQC012` for `Jpa`/`EfCore` (ambiguous → advisory, matching existing behavior); `LPQC013` for JVM/.NET cookies; monorepo isolation (a Kestrel limit doesn't bleed into a sibling Java service).

### D2. Supplier readiness from `jwt-libraries.toml`
- **Files:** `lookapqc-codemod/src/planner.rs`, `compat/jwt-libraries.toml`.
- **Test first:** an `LPQC007` finding for jjwt names the library and its RFC 9964 status from the DB; an unknown library → generic text, as today.

---

## Phase E — Remediation

### E1. JVM TLS codemod
- **Files:** `lookapqc-codemod/src/codemod/jvm_tls.rs`, `codemod/mod.rs` dispatch.
- **Test first (Java, Kotlin, Scala):** prepend `"X25519MLKEM768"` to a literal `setNamedGroups` array; prepend to the `System.setProperty("jdk.tls.namedGroups", …)` literal; append `"TLSv1.3"` to `setProtocols`; `SSLContext.getInstance("TLSv1.2")` → `"TLS"`; refusals: non-literal array, already contains the hybrid group, syntax error, `InferredFromBuildTarget`.

### E2. Dockerfile JVM codemod
- **Files:** `codemod/dockerfile_jvm.rs`.
- **Test first:** `ENV` and exec-form `ENTRYPOINT` edits keep quoting intact; refused when the pin sits in a non-final stage.

### E3. C# TLS codemod
- **Files:** `codemod/csharp_tls.rs`.
- **Test first:** `SslProtocols.Tls12` → `SslProtocols.Tls12 | SslProtocols.Tls13` in `EnabledSslProtocols` (object initializer and assignment); refusal when the expression already includes `Tls13`, for non-literal expressions, and for `CipherSuitesPolicy` (routed to `AgentRefactor`).

### E4. Layer-1 verification and re-parse gate
- **Files:** `codemod/mod.rs`.
- **Test first:** the edited Java/Kotlin/Scala/C# file must re-parse with zero error nodes before the write; an edit that leaves the finding unresolved aborts with no disk write (extends the existing tests).

### E5. Slicer grammars
- **Files:** `lookapqc-codemod/src/slicer.rs`.
- **Test first:** the slice for a Java RSA signer contains the enclosing method, the imports and the resolved constant, and is smaller than the file (token reduction asserted); same for Kotlin, Scala and C#; private-key redaction holds.

### E6. Planner `AgentRefactor` kinds
- **Files:** `planner.rs`.
- **Test first:** JVM/.NET signature migration, ORM widening (`Jpa`/`EfCore`) and JWT overflow appear as `AgentRefactor` with slice references; `CipherSuitesPolicy` lands in `AgentRefactor`.

---

## Phase F — Fixtures, hardening and release

### F1. Three fixtures and integration tests
- **Files:** `fixtures/{java-spring-jwt-jpa,jvm-kotlin-scala-pinned,dotnet-kestrel-efcore}/`, `crates/lookapqc-core/tests/wave1_fixtures_integration.rs`, `crates/lookapqc-codemod/tests/remediation_integration.rs`.
- **Test first:** the expected rule sets from spec §6.1; codemod + `verify` happy paths for `jvm-kotlin-scala-pinned` and `dotnet-kestrel-efcore`; codemod refusal for `java-spring-jwt-jpa`.

### F2. Determinism, leaks and benchmark
- **Files:** existing determinism/leak tests, `crates/lookapqc-mcp/tests/agent_benchmark.rs`.
- **Test first:** two parallel scans of all 12 fixtures are byte-identical in every format; zero private-key leakage; the benchmark harness covers the 3 new fixtures (token reduction is reported, not asserted against a fixed number).

### F3. Documentation and version
- **Files:** `README.md`, `ARCHITECTURE.md`, `ROADMAP.md`, `CHANGELOG.md` (`[0.3.0]`), `AGENTS.md`, workspace `version = "0.3.0"`.
- **Done when:** the docs match the CLI and the rule mapping, and the binary size is recorded.

### F4. Final gate
- Full verification commands, `codex-reviewer` on the wave-1 diff (one review plus at most one delta re-review), real findings fixed, then the final commit. No tag, push or release without your explicit approval.
