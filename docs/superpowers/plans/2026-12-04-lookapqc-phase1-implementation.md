# LookAPQC Phase 1 Implementation Plan

- **Status:** Ready for Review
- **Date:** 2026-12-04
- **Specification:** [`docs/superpowers/specs/2026-12-04-lookapqc-phase1-design.md`](../specs/2026-12-04-lookapqc-phase1-design.md)
- **Target Toolchain:** `rustc 1.97.1`
- **Workspace MSRV:** `1.89`
- **Rust Edition:** `2024`
- **License:** `Apache-2.0`

---

## 1. Dependency & Invariant Guardrails

Verified live against `crates.io` and local `rustc 1.97.1`:

1. **`tree-sitter` ABI Alignment:** Pin `tree-sitter = "0.25"` (`0.25.10`) so it shares `tree-sitter-language = "0.1"` identically with `tree-sitter-typescript = "0.23.2"`, `tree-sitter-javascript = "0.25"`, `tree-sitter-go = "0.25"`, and `tree-sitter-python = "0.25"`. (`tree-sitter 0.27` bumps MSRV to `1.90`.)
2. **MSRV Bump (`1.87` -> `1.89`):** Current `ignore = "0.4"` (`0.4.35`, MSRV `1.88`), `sha2 = "0.11"` (MSRV `1.88`), `globset = "0.4"` (`0.4.22`, MSRV `1.88`), and `uuid = "1"` (`1.29.3`, MSRV `1.89`, `features = ["v5"]`) require Rust `1.89`. Task 1 sets `rust-version = "1.89"` in the workspace `Cargo.toml` and syncs `AGENTS.md` and the Phase 1 spec.
3. **Minimal Pure-Rust Dependency Footprint:**
   - Use `x509-parser = "0.18"` (built-in PEM certificate iterator) plus direct header-line scanning for `BEGIN * PRIVATE KEY` so private key base64 bodies are never base64-decoded into memory (eliminates a separate `pem` crate).
   - Use `std::time::SystemTime` with a small pure-`std` UTC RFC 3339 formatter for `--timestamp` (zero `chrono` or `time` dependency).
   - Remaining verified crates: `sqlparser = "0.64"`, `rayon = "1.12"`, `serde = { version = "1", features = ["derive"] }`, `serde_json = "1"`, `toml = "1.2"`, `thiserror = "2"`, `clap = { version = "4", features = ["derive"] }`, and dev-dependency `tempfile = "3"`.
4. **Hard Engineering Invariants:**
   - Zero C/C++ crypto toolchains (`aws-lc-rs`, CMake, system OpenSSL) in Phase 1.
   - `lookapqc-core` never writes to stdout/stderr or calls `std::process::exit`.
   - Zero `.unwrap()` or `.expect()` on untrusted repository files, non-UTF-8 paths, malformed SQL/AST, or corrupt PEM/DER; isolate file errors into `ScanDiagnostic`.
   - Header-only private-key inspection: never copy raw key bytes, PEM bodies, or base64 payloads into `FactStore`, diagnostics, logs, or rendered outputs.
   - Parallel `rayon` extraction followed by canonical sorting `(path_posix, start_line, end_line, rule_id, id)` for byte-for-byte deterministic output.
5. **Standard Verification Gate (every task):**
   ```bash
   cargo fmt --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   ```

---

## 2. Sequential Implementation Tasks (TDD)

### Task 1 — Workspace Scaffolding, Core Model & Config

- **Files to Create / Modify:**
  - Create `Cargo.toml` (workspace root: `members = ["crates/lookapqc-core", "crates/lookapqc-cli"]`, `resolver = "3"`, `[workspace.package]` with `edition = "2024"`, `rust-version = "1.89"`, `license = "Apache-2.0"`, shared `[workspace.dependencies]`).
  - Create `crates/lookapqc-core/Cargo.toml` and `crates/lookapqc-cli/Cargo.toml`.
  - Create `crates/lookapqc-core/src/lib.rs`, `error.rs`, `config.rs`, and `model/{mod.rs,span.rs,facts.rs,finding.rs}`.
  - Create minimal compiling stub `crates/lookapqc-cli/src/main.rs`.
  - Modify `AGENTS.md` and `docs/superpowers/specs/2026-12-04-lookapqc-phase1-design.md` to update MSRV `1.87` -> `1.89` and note direct header-line private-key scanning via `x509-parser` without the separate `pem` crate.
- **Exact Implementation Details & Types:**
  - `model/span.rs`: `SourceSpan { path: String, start_line: u32, end_line: u32, start_col: u32, end_col: u32 }` implementing `Ord`, `PartialOrd`, `Eq`, `PartialEq`, `Hash`, `Serialize`, `Deserialize`, with a helper `normalize_posix_path(&Path, &Path) -> String`.
  - `model/facts.rs`: `FactStore` holding sorted `Vec`s of `RuntimeFact`, `ProxyFact`, `CertFact`, `SchemaFact`, `CryptoFact`, and `ScanDiagnostic` plus `FactStore::sort_canonical()`. Define `RuntimeKind`, `RuntimeConfidence` (`Exact`, `InferredFromBaseImage`, `Unknown`), `ProxySystem` (`Nginx`, `OpenSsh`), `ProxyDirective`, `CertKind`, `SchemaSource`, `ArtifactHint` (`Token`, `Signature`, `PublicKey`, `Certificate`), `Language`, `CryptoPurpose`, and `DiagnosticKind`.
  - `model/finding.rs`: `PolicyProfile` (`Ncsc2028`, `Dora`, `Nist8547`), `TargetDsa` (`MlDsa44`, `MlDsa65`, `MlDsa87`), `FailOn` (`None`, `Low`, `Medium`, `High`, `Critical`, `Blocker`), `Severity` (`Low < Medium < High < Critical`), `ThreatClass` (`HndlConfidentiality`, `ForgeLaterLongLived`, `ForgeLaterEphemeral`, `HygieneObsolete`), `ReadinessStatus` (`QuantumSafe`, `ReadyByDefault`, `BlockedByPin`, `BlockedByRuntime`, `ExternalBlocker`, `ObsoleteDraft`, `UnknownRuntime`), `SizeBudgetStatus` (`SizeOk`, `SizeTight`, `SizeOverflow`), `SizeBudgetKind`, `SizeBudget`, `Finding`, `ReportSummary`, and `Report`.
  - `config.rs`: `LookapqcConfig` (`[policy]`, `[network]`, `[scan]`, `[mosca]`, `[[mosca.paths]]`), `CliOverrides`, `Config::load_and_merge(root, config_path, overrides)`, and `LookapqcConfig::default_template()` for `lookapqc init`. Enforce `defaults < lookapqc.toml < CLI flags`.
  - `error.rs`: `CoreError` (`ConfigParseError`, `InvalidRootPath`, `OutputWriteError`, `GlobCompileError`) via `thiserror`.
- **Tests First:**
  - Parse full and partial `lookapqc.toml` documents; verify default values (`ncsc-2028`, `ml-dsa-65`, `mtu = 1500`, `default_nginx_header_limit = 8192`, `max_file_bytes = 2_097_152`, `mosca.data_retention_years = None`).
  - Verify precedence: CLI flags override `lookapqc.toml`, which overrides built-in defaults.
  - Verify invalid TOML returns `CoreError::ConfigParseError` without panicking.
  - Verify `FactStore::sort_canonical()` orders stably by `(path, start_line, end_line, start_col)`.
- **Verification Command:**
  `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`
- **Commit Message:**
  `feat: scaffold cargo workspace, core model, and config precedence`

---

### Task 2 — Deterministic Safe Walker (`walker.rs`)

- **Files to Create / Modify:**
  - Create `crates/lookapqc-core/src/walker.rs`.
  - Update `crates/lookapqc-core/src/lib.rs` to export `walker`.
- **Exact Implementation Details & Types:**
  - `FileKind` enum: `Dockerfile`, `NginxConf`, `SshdConfig`, `PemOrCert`, `DerCert`, `SshPublicKey`, `RuntimeManifest`, `SqlSchema`, `PrismaSchema`, `TypeScript`, `JavaScript`, `Go`, `Python`.
  - `WalkedFile { rel_path: String, abs_path: PathBuf, kind: FileKind, bytes: Vec<u8> }`.
  - `WalkOutput { files: Vec<WalkedFile>, diagnostics: Vec<ScanDiagnostic> }`.
  - Configure `ignore::WalkBuilder::new(root)` with `.follow_links(false)`, `.hidden(false)` (while ignoring `.git/`), `.add_custom_ignore_filename(".lookapqcignore")`, plus compiled `globset::GlobSet` from `config.scan.ignore`.
  - Classify target files deterministically (including `Dockerfile*`, `*.dockerfile`, `nginx.conf`, `conf.d/*.conf`, `sites-enabled/*`, `sshd_config`, `sshd_config.d/*.conf`, `.pem`/`.crt`/`.cer`/`.key`/`.pub`, manifests/lockfiles, `.sql`, `schema.prisma`, `.ts`/`.tsx`/`.mts`/`.cts`, `.js`/`.jsx`/`.mjs`/`.cjs`, `.go`, `.py`).
  - Enforce caps before full read (`fs::metadata` length check + bounded read): `524_288` B for `PemOrCert`/`DerCert`/`SshPublicKey`, `config.scan.max_file_bytes` (`2_097_152` B default) for all other files; oversized files push `ScanDiagnostic { kind: FileTooLarge }`.
  - Inspect first `8,192` bytes for `0x00` NUL byte; skip binary files silently except `.crt`/`.cer` handled as `DerCert`. For text surfaces, reject invalid UTF-8 with `ScanDiagnostic { kind: UnsupportedEncoding }` rather than panicking.
  - Sort `files` by `rel_path` before returning.
- **Tests First:**
  - `.gitignore`, `.lookapqcignore`, and `config.scan.ignore` patterns exclude matching files.
  - Symlink pointing outside or inside the repo is skipped (`follow_links(false)`).
  - Binary file containing `0x00` in first 8 KiB is skipped; binary `.crt` DER is kept as `DerCert`.
  - File exceeding `max_file_bytes` or `524_288` B (for `.pem`) emits `ScanDiagnostic { kind: FileTooLarge }`.
  - Non-UTF-8 `.ts` file emits `ScanDiagnostic { kind: UnsupportedEncoding }` without panicking.
- **Verification Command:**
  `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`
- **Commit Message:**
  `feat: add deterministic safe repository walker with size and encoding guards`

---

### Task 3 — Runtime & Manifest Extractor (`extractors/runtime.rs`)

- **Files to Create / Modify:**
  - Create `crates/lookapqc-core/src/extractors/mod.rs` and `crates/lookapqc-core/src/extractors/runtime.rs`.
  - Export `extractors` in `crates/lookapqc-core/src/lib.rs`.
- **Exact Implementation Details & Types:**
  - `Dockerfile` parser: handles multi-stage `FROM [--platform=...] <image> [AS <stage>]`, `ARG` substitution for simple base tags, and `RUN` hints installing explicit OpenSSL versions (`apk add`/`apt-get install openssl=...`). Emits `RuntimeFact { kind: OsBaseImage | OpenSslHint, confidence: InferredFromBaseImage | Exact }`.
  - `go.mod`: extracts `go X.Y[.Z]` (`GoToolchain`) and `require` lines for `github.com/golang-jwt/jwt/v*` (`PackageDependency`).
  - `package.json`: extracts `engines.node` (`NodeRuntime`) and `dependencies`/`devDependencies` for `jsonwebtoken`, `jose`, `drizzle-orm` (`PackageDependency`).
  - `package-lock.json` (lockfile v2/v3 `packages` map + v1 `dependencies`) and `pnpm-lock.yaml` (lightweight line/indentation parser for `packages:` / `dependencies:` entries, avoiding deprecated `serde_yaml`) to resolve `Exact` installed versions of `jsonwebtoken` and `jose`.
  - `pyproject.toml` (via `toml`) and `requirements.txt` (line parser handling `==`, `>=`, `~=`, comments, extras `[crypto]`): extracts `requires-python` (`PythonRuntime`) and `PyJWT`, `cryptography`, `pycryptodome`/`pycryptodomex`.
  - `Cargo.toml` (via `toml`): extracts `rustls`, `aws-lc-rs`, `ml-kem`, `ml-dsa`, `slh-dsa`, `jsonwebtoken` dependencies.
- **Tests First:**
  - `Dockerfile` mapping `debian:bookworm`, `debian:trixie-slim`, `alpine:3.21`, `alpine:3.22`, `ubuntu:24.04`, `ubuntu:25.04`, multi-stage `FROM`.
  - `go.mod` extracting `go 1.24.1` and `golang-jwt/jwt/v5`.
  - `package.json`, `package-lock.json`, and `pnpm-lock.yaml` resolving `jsonwebtoken` and `jose` versions.
  - `pyproject.toml` and `requirements.txt` extracting `PyJWT==2.9.0` and `cryptography>=43.0`.
  - Malformed `package.json` or `pyproject.toml` emits `ScanDiagnostic { kind: ParseError }` without panicking.
- **Verification Command:**
  `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`
- **Commit Message:**
  `feat: add runtime and lockfile extractor for Dockerfile, Go, Node, Python, and Cargo`

---

### Task 4 — Proxy & Certificate Extractors (`extractors/{nginx,openssh,pem}.rs`)

- **Files to Create / Modify:**
  - Create `crates/lookapqc-core/src/extractors/{nginx,openssh,pem}.rs`.
  - Wire into `crates/lookapqc-core/src/extractors/mod.rs`.
- **Exact Implementation Details & Types:**
  - **`nginx.rs`:**
    - Tokenizes Nginx config preserving line/column spans (`#` comments skipped).
    - Tracks block stack (`http`, `server`, `location <pat>`) and inherits `ssl_protocols`, `ssl_ecdh_curve`, `ssl_ciphers`, `large_client_header_buffers`, and `client_header_buffer_size` down the block hierarchy unless overridden in the child block.
    - Resolves relative `include` globs inside the repository root only (rejects `..` escapes outside repo root, tracks visited canonical paths for `IncludeCycle`, caps recursion at depth `16` emitting `IncludeDepthExceeded`).
    - Parses Nginx size tokens (`k`/`K`, `m`/`M`) for `large_client_header_buffers <num> <size>` and `client_header_buffer_size <size>`; sets `effective_header_limit_bytes`.
  - **`openssh.rs`:**
    - Line parser tracking `Match ...` blocks vs. global context.
    - Enforces OpenSSH first-match semantics for repeated global directives (`KexAlgorithms`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`, `Ciphers`), keeping line spans and `+`/`-`/`^` prefix modifiers intact.
  - **`pem.rs`:**
    - **Header-only private key guard:** Scans line-by-line for `-----BEGIN (.*PRIVATE KEY)-----` BEFORE any base64 decoding. Never allocates or stores decoded key bytes or base64 body lines; infers `RSA`, `ECDSA`, `OpenSSH`, or `PKCS8` label from the header string alone and skips until `-----END ...-----`, emitting `CertFact { kind: PrivateKeyHeader, subject_cn: None, .. }`.
    - For public certificates (`-----BEGIN CERTIFICATE-----`) and binary DER `.crt`/`.cer`, parses with `x509-parser` (`Pem::iter_from_buffer` for certificate blocks only, or `parse_x509_certificate` for DER). Extracts `subject_cn`, `public_key_alg`, `key_bits`, `signature_alg`, `der_bytes`, `chain_length`, and `not_after_epoch`.
    - For `.pub` OpenSSH public keys, parses prefix (`ssh-rsa`, `ecdsa-sha2-nistp256`, `ssh-ed25519`, `sk-ssh-ed25519@openssh.com`) and emits `CertFact { kind: SshPublicKey }`.
    - Corrupt PEM/DER emits `ScanDiagnostic { kind: ParseError }`.
- **Tests First:**
  - Nginx block inheritance (`http` -> `server` -> `location` override), `large_client_header_buffers 4 4k` -> `4096`, relative `include` expansion, cyclic `include` -> `IncludeCycle`, depth `> 16` -> `IncludeDepthExceeded`.
  - `sshd_config` first-match precedence (second global `KexAlgorithms` ignored) and `+`/`-` modifiers.
  - Private key redaction test: feed a synthetic PEM private key marker + fake base64 sentinel string (`SECRET_SENTINEL_DO_NOT_LEAK`) and assert zero occurrences of the sentinel in `FactStore` or `ScanDiagnostic`.
  - X.509 3-cert bundle parsing (`chain_length == 3`, RSA-2048 bits, DER size) and corrupt DER diagnostic isolation.
- **Verification Command:**
  `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`
- **Commit Message:**
  `feat: add nginx, openssh, and secret-safe pem/x509 extractors`

---

### Task 5 — Schema Extractor (`extractors/schema.rs`)

- **Files to Create / Modify:**
  - Create `crates/lookapqc-core/src/extractors/schema.rs`.
  - Wire into `crates/lookapqc-core/src/extractors/mod.rs`.
- **Exact Implementation Details & Types:**
  - Shared `classify_crypto_column(column_name: &str) -> Option<ArtifactHint>` function (also exported for Drizzle TS AST in Task 6):
    - Negative exclusions (checked first, case-insensitive): suffixes `_id`, `_hash`, `_at`, `_date`, `_time`, `_count`, `_type`, `_status`, `_version`, `_enabled`, contains `_expires`, and exact names `csrf_token`, `reset_token`, `verification_token`, `invite_token`, `mfa_token`, `otp_token`.
    - Positive patterns:
      - `Token`: `jwt`, `token`, `access_token`, `refresh_token`, `id_token`, `auth_token`, `bearer_token`, `session_jwt`
      - `Signature`: `signature`, `sig`, `jws`
      - `PublicKey`: `public_key`, `pubkey`, `jwks`
      - `Certificate`: `cert`, `certificate`, `x509`, `pem`
  - **SQL extractor:** Attempts `sqlparser::parser::Parser::parse_sql` across `PostgreSqlDialect`, `MySqlDialect`, and `GenericDialect` for `CREATE TABLE` and `ALTER TABLE ... ADD/ALTER COLUMN`. If `sqlparser` fails (e.g., template variables like `${schema}` or Flyway placeholders), records `ScanDiagnostic` only if fallback also finds unparseable DDL or falls back cleanly to a resilient line-level `CREATE TABLE` / `ALTER TABLE` scanner extracting `VARCHAR(N)` / `CHAR(N)` / `CHARACTER VARYING(N)` lengths.
  - **Prisma extractor:** Parses `model <Name> { ... }` blocks in `schema.prisma`, reads `@db.VarChar(N)` and `@db.Char(N)` (plus unbounded `String` -> `max_length: None`) with exact line spans.
- **Tests First:**
  - PostgreSQL / MySQL `CREATE TABLE` and `ALTER TABLE` with `VARCHAR(512)` vs. `TEXT`.
  - Templated migration fallback (`CREATE TABLE ${env}.sessions (access_token VARCHAR(255));`).
  - `schema.prisma` `@db.VarChar(512)` on `access_token` vs. ignored `user_id`, `password_hash`, `created_at`, `csrf_token`, `reset_token`, `token_expires_at`.
  - Verify zero false positives on a standard user/order schema.
- **Verification Command:**
  `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`
- **Commit Message:**
  `feat: add SQL and Prisma schema extractors with false-positive column filtering`

---

### Task 6 — Multi-Language AST Extractors (`extractors/ast/{mod,ts_js,go,python}.rs`)

- **Files to Create / Modify:**
  - Create `crates/lookapqc-core/src/extractors/ast/{mod.rs,ts_js.rs,go.rs,python.rs}`.
  - Wire into `crates/lookapqc-core/src/extractors/mod.rs`.
- **Exact Implementation Details & Types:**
  - `ast/mod.rs`: shared single-file constant symbol table (`HashMap<String, String>`), shared obsolete-draft matcher (`Kyber`, `Kyber512`, `Kyber768`, `Kyber1024`, `Dilithium`, `Dilithium2`, `Dilithium3`, `Dilithium5`, `SPHINCS`, `Falcon-512` / `Falcon512`), and safe `tree-sitter` parser helper returning `ScanDiagnostic` on `tree.root_node().has_error()` while still extracting valid subtrees if helpful or isolating malformed blocks cleanly without panicking.
  - **`ts_js.rs`:** Uses `tree-sitter-typescript` (`LANGUAGE_TYPESCRIPT` / `LANGUAGE_TSX`) and `tree-sitter-javascript` (`LANGUAGE`).
    - Tracks `import ... from '...'` and `require('...')` aliases for `node:crypto`/`crypto`, `node:tls`/`tls`, `node:https`/`https`, `jsonwebtoken`, `jose`, and `drizzle-orm/*`.
    - Extracts: `jwt.sign` / `jwt.verify` (resolving `{ algorithm: ALG }` and local constants, defaulting to `RS256`/classical hint when omitted or asymmetric key options seen, tagging `SignatureEphemeralToken`), `jose` (`SignJWT`, `jwtVerify`, `importSPKI`, `ML-DSA-*`), `tls.createServer` / `https.createServer` (`ecdhCurve`, `minVersion`, `maxVersion`, or implicit default `is_explicit_pin: false`), `crypto.generateKeyPair*` / `createSign` / `createCipheriv`.
    - Also extracts Drizzle `pgTable`/`mysqlTable`/`sqliteTable` `varchar('col_name', { length: N })` definitions into `SchemaFact { source: DrizzleTs }` using Task 5's `classify_crypto_column`.
  - **`go.rs`:** Uses `tree-sitter-go`.
    - Tracks package aliases for `crypto/tls`, `crypto/rsa`, `crypto/ecdsa`, `crypto/ed25519`, `github.com/golang-jwt/jwt/v*`.
    - Extracts `&tls.Config{...}` literals: detects `CurvePreferences` (`tls.X25519MLKEM768` vs. `tls.CurveP256`/`tls.X25519`), `MinVersion`/`MaxVersion`, and empty/unpinned `tls.Config{}` (`algorithm: "default"`, `is_explicit_pin: false`), plus `jwt.NewWithClaims(jwt.SigningMethodRS256, ...)`.
  - **`python.rs`:** Uses `tree-sitter-python`.
    - Tracks `import ...` and `from ... import ...` aliases for `ssl`, `jwt` (`PyJWT`), `cryptography.hazmat.*`, `Crypto.*` / `Cryptodome.*`.
    - Extracts `ssl.SSLContext` / `set_ecdh_curve` / `minimum_version` / `maximum_version`, `jwt.encode` / `jwt.decode` (resolving `algorithm=ALG` / `algorithms=[...]`), `rsa.generate_private_key`, `ec.generate_private_key`, and obsolete draft names in strings/identifiers.
- **Tests First:**
  - TS/JS: `jsonwebtoken` with local `const ALG = 'RS256'`, `https.createServer` with `ecdhCurve: 'prime256v1'`, `jose` with `ML-DSA-65`, Drizzle `pgTable` `varchar('access_token', { length: 256 })` emitting `SchemaFact`.
  - Go: `&tls.Config{}` (unpinned default) vs. `CurvePreferences: []tls.CurveID{tls.CurveP256}`, `golang-jwt` `SigningMethodRS256`, `Kyber768` obsolete draft detection.
  - Python: `PyJWT` `jwt.encode` with `ALGORITHM = "RS256"`, `ssl.create_default_context()` + `set_ecdh_curve("prime256v1")`, `cryptography` `rsa.generate_private_key`.
  - Negative CRUD suite: plain Express/FastAPI/Go HTTP handlers with zero crypto or schema matches -> 0 `CryptoFact`s.
  - Syntax-error source files emit `ScanDiagnostic { kind: ParseError }` without panicking.
- **Verification Command:**
  `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`
- **Commit Message:**
  `feat: add tree-sitter AST extractors for TypeScript/JS, Go, and Python`

---

### Task 7 — Correlation Engines (`engines/{mod,runtime_pin,blast_radius,policy_risk}.rs`)

- **Files to Create / Modify:**
  - Create `crates/lookapqc-core/src/engines/{mod.rs,runtime_pin.rs,blast_radius.rs,policy_risk.rs}`.
  - Export `engines` in `crates/lookapqc-core/src/lib.rs`.
- **Exact Implementation Details & Types:**
  - **`runtime_pin.rs`:**
    - Embedded compatibility matrix: OpenSSL `>= 3.5.0` (mapped from `debian:trixie`/13+, `ubuntu:25.04`+, `alpine:3.22`+ vs. older Bookworm/Bullseye/22.04/24.04/<=3.21), Go `>= 1.24.0`, OpenSSH `>= 9.9` (`>= 10.0` default), and RFC 9964 matrix for `jsonwebtoken`, `jose`, `PyJWT`, `golang-jwt`, `cryptography`.
    - Correlates `ProxyFact` (Nginx/OpenSSH) and `CryptoFact` against `RuntimeFact`s to produce candidate findings with `ReadinessStatus`, `related` spans (e.g., `Dockerfile:1`), and `safe_to_codemod` (`true` **only** when `ReadinessStatus::BlockedByPin` AND correlated `RuntimeFact` is `Exact` or `InferredFromBaseImage` meeting minimum baseline).
    - Emits `ReadyByDefault` and `QuantumSafe` asset records for CBOM/summary tracking without generating error findings.
  - **`blast_radius.rs`:**
    - Exact FIPS 203/204/RFC 9964 size tables for `X25519MLKEM768` (`ClientHello = 1,620 B`) and `ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87`.
    - Implements all 4 budget checks (`LPQC009` `ClientHello` vs. `1,460 B` MSS / `config.network.mtu` / `1,200 B` QUIC; `LPQC010` X.509 chain vs. `14,600 B` IW10; `LPQC011` `Bearer <JWT>` `7 + jwt_bytes` vs. Nginx `effective_header_limit_bytes` / `default_nginx_header_limit` / Node `16,384 B`; `LPQC012` `SchemaFact.max_length` vs. `Token`/`Signature`/`PublicKey`/`Certificate` projected chars, linking related `CryptoFact`/`CertFact` spans).
    - Computes `ratio = projected_bytes as f64 / limit_bytes as f64` (rounded deterministically to 2 decimal places in JSON) and `SizeOverflow` (`> 1.0`) vs. `SizeTight` (`> 0.70`).
  - **`policy_risk.rs`:**
    - Maps rule IDs `LPQC001`–`LPQC012`, enforces `ThreatClass` separation (never inflating `ForgeLaterEphemeral` into `HndlConfidentiality`), applies `PolicyProfile` severity adjustments (`ncsc-2028`, `dora`, `nist-8547`), applies opt-in Mosca rule (`retention + migration > crqc_horizon` ONLY when `data_retention_years` is explicitly configured globally or via `[[mosca.paths]]` glob), evaluates `--fail-on` (including `Blocker` predicate), populates `ReportSummary`, and sorts `Report` canonically with deterministic `f-0001..` IDs.
- **Tests First:**
  - `safe_to_codemod` truth table: `BlockedByPin` + Alpine 3.22 -> `true`; `BlockedByPin` + Bookworm -> `BlockedByRuntime` / `false`; `BlockedByPin` + no Dockerfile -> `UnknownRuntime` / `false`; `ExternalBlocker` -> `false`.
  - Byte-budget boundary tests: `1,620 > 1,500` (`SizeOverflow`), `Bearer` `ML-DSA-65` `4,757 > 4,096` (`SizeOverflow`), `4,757 / 8,192 = 0.58` (`SizeOk`), `6,507 / 8,192 = 0.79` (`ML-DSA-87`, `SizeTight`), 3-cert chain `3 * 5,800 = 17,400 > 14,600` (`SizeOverflow`), `VARCHAR(512)` vs. `4,750` (`SizeOverflow`).
  - Policy profiles (`dora` elevates `BlockedByPin`/`ExternalBlocker`; opt-in Mosca disabled by default, activates only when `data_retention_years` is declared).
  - `--fail-on blocker` predicate tests.
- **Verification Command:**
  `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`
- **Commit Message:**
  `feat: implement runtime_pin, blast_radius, and policy_risk correlation engines`

---

### Task 8 — Pure Deterministic Renderers (`renderers/{mod,terminal,cyclonedx,agent_json,sarif}.rs`)

- **Files to Create / Modify:**
  - Create `crates/lookapqc-core/src/renderers/{mod.rs,terminal.rs,cyclonedx.rs,agent_json.rs,sarif.rs}`.
  - Export `renderers` in `crates/lookapqc-core/src/lib.rs`.
- **Exact Implementation Details & Types:**
  - Shared pure-`std` UTC RFC 3339 formatter using `SystemTime::UNIX_EPOCH` (used only when `--timestamp` is enabled).
  - **`terminal.rs`:** Renders the 4 compact sections (*Readiness Summary*, *High-ROI Pins & Runtimes*, *Byte-Budget Blast Radius*, *External Blockers & Parse Diagnostics*). Respects `no_color: bool` (`NO_COLOR` env check handled in CLI, passed as parameter to keep `core` pure).
  - **`cyclonedx.rs`:** Emits CycloneDX 1.7 JSON (`bomFormat: "CycloneDX"`, `specVersion: "1.7"`, `serialNumber: "urn:uuid:<uuidv5>"`, `version: 1`, optional `metadata.timestamp` when `--timestamp` is set). Derives UUIDv5 deterministically via `Uuid::new_v5(&Uuid::NAMESPACE_URL, &sha256_of_canonical_components)`. Emits `components[]` (`type: "cryptographic-asset"`, `cryptoProperties`, `evidence.occurrences`, `lookapqc:*` properties).
  - **`agent_json.rs`:** Emits `schema_version: "1.0"`, `policy`, `target_dsa`, `summary`, `findings[]`, `diagnostics[]` matching Section 7.4 of the spec.
  - **`sarif.rs`:** Emits SARIF 2.1.0 (`runs[0].tool.driver` with `rules` `LPQC001`–`LPQC012`, `results[]` with `locations` and cross-file `relatedLocations`).
- **Tests First:**
  - Structural contract tests verifying required keys/values for CycloneDX 1.7 (`specVersion == "1.7"`, valid `urn:uuid:` format), Agent JSON (`schema_version == "1.0"`), SARIF 2.1.0 (`version == "2.1.0"`, all 12 rules present, `relatedLocations` populated), and Terminal (`no_color = true` strips ANSI escapes).
  - Determinism test: rendering the same `Report` twice yields identical bytes (`timestamp: false`), and changing a finding changes `serialNumber` deterministically.
  - Private-key redaction assertion across all 4 serialized render outputs.
- **Verification Command:**
  `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`
- **Commit Message:**
  `feat: add deterministic terminal, CycloneDX 1.7, agent-json, and SARIF 2.1.0 renderers`

---

### Task 9 — Pipeline Wiring & CLI Binary (`lookapqc_core::scan`, `crates/lookapqc-cli/src/main.rs`)

- **Files to Create / Modify:**
  - Update `crates/lookapqc-core/src/lib.rs` with `pub fn scan_repo(root: &Path, config: &LookapqcConfig, timestamp: Option<String>) -> Result<Report, CoreError>`.
  - Implement `crates/lookapqc-cli/src/main.rs` (`clap` derive parser + exit codes `0`/`1`/`2`).
- **Exact Implementation Details & Types:**
  - `lookapqc_core::scan_repo`: runs `walker::walk(root, config)` -> parallel `rayon` extraction over `WalkedFile`s -> collects into `FactStore` + `ScanDiagnostic`s -> `FactStore::sort_canonical()` -> `engines::correlate(&store, config, timestamp)`.
  - `lookapqc-cli`:
    - `lookapqc scan [PATH]` (default `.`) with all 10 flags: `--format`, `--out-cbom`, `--out-sarif`, `--out-json`, `--policy`, `--target-dsa`, `--fail-on`, `--config`, `--max-file-bytes`, `--timestamp`.
    - `lookapqc init` writes commented `lookapqc.toml` in CWD; exits `2` if `lookapqc.toml` already exists.
    - Reads `NO_COLOR` env var in CLI and passes `no_color` to terminal renderer.
    - Writes primary `--format` output to stdout and any `--out-*` files in a single scan pass.
    - Evaluates `report.exceeds_fail_on(effective_fail_on)` to return exit code `0` or `1`; maps `CoreError` / `clap` errors / IO errors to exit code `2`.
- **Tests First:**
  - CLI integration tests (running compiled `lookapqc` binary via `std::process::Command` in `tempfile` dirs):
    - `lookapqc init` creates `lookapqc.toml` (exit `0`), second run fails (exit `2`).
    - `lookapqc scan` with `--out-cbom`, `--out-sarif`, `--out-json` writes all three files in one pass and exits `0` when `--fail-on none`.
    - `--fail-on blocker` exits `1` when blocker finding exists; invalid `--config` exits `2`.
- **Verification Command:**
  `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`
- **Commit Message:**
  `feat: wire parallel scan pipeline and clap CLI with multi-output and fail-on gates`

---

### Task 10 — Synthetic Fixture Repos, Parallel Determinism Tests, Docs Sync & Codex Review

- **Files to Create / Modify:**
  - Create 5 synthetic fixture repositories under `fixtures/`:
    1. `fixtures/nginx-old-openssl/` (`Dockerfile` Debian Bookworm + `nginx.conf` -> `LPQC004`, `safe_to_codemod: false`)
    2. `fixtures/nginx-modern-pinned/` (`Dockerfile` Alpine 3.22 + `nginx.conf` with `ssl_ecdh_curve prime256v1` -> `LPQC003`, `safe_to_codemod: true`)
    3. `fixtures/fullstack-jwt-overflow/` (`package.json`, `package-lock.json`, `src/auth.ts`, `deploy/nginx.conf`, `prisma/schema.prisma` -> `LPQC007` + `LPQC011` + `LPQC012` with cross-file `related` spans)
    4. `fixtures/go-tls-pin-and-draft/` (`go.mod` Go 1.24 + `server.go` with `CurvePreferences` + `Kyber768` identifier -> `LPQC003` + `LPQC001`)
    5. `fixtures/python-crypto-and-certs/` (`pyproject.toml` + `app.py` with `PyJWT`/`ssl` + generated real self-signed RSA-2048 3-cert public `.pem` bundle — **public certificates only, zero private keys committed** -> `LPQC010` IW10 + `LPQC007`)
  - Create `crates/lookapqc-core/tests/fixtures_integration.rs` asserting exact rules, `safe_to_codemod`, cross-file `related` spans, zero private-key leakage, and **byte-for-byte determinism across two parallel executions** for all 4 renderers (`terminal`, `cyclonedx`, `agent-json`, `sarif`).
  - Update `AGENTS.md` (reflect scaffolded Phase 1 workspace status), `README.md` (verified CLI quickstart), and `CHANGELOG.md` (`[Unreleased]` listing implemented Phase 1 modules, CLI, rules `LPQC001`–`LPQC012`, and fixtures).
- **Verification & Review Steps:**
  1. Run full verification suite:
     ```bash
     cargo fmt --check
     cargo clippy --workspace --all-targets -- -D warnings
     cargo test --workspace
     ```
  2. Run `codex-reviewer` (`gpt-6.2-sol`, `high`) over the Phase 1 Rust code/config diff per `AGENTS.md` / `HARNESS §2`, triage any findings, fix real issues, and re-run the full verification suite.
- **Commit Message:**
  `test: add 5 synthetic fixture repositories, determinism suite, and sync docs`

---

## 3. Execution Options

Once this plan is approved, execution can proceed in one of two ways:
1. **Sequential Task-by-Task Execution (Recommended for Phase 1):** Implement Tasks 1–10 sequentially in this workspace, running `cargo fmt --check`, `cargo clippy`, and `cargo test` at each commit boundary.
2. **Milestone / Subagent Execution:** Dispatch isolated subagents for independent extractors (Tasks 3–6) after Task 2 lands, then integrate and verify in Tasks 7–10.
