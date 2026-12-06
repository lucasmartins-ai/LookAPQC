# Benchmarks

Every number in the README's "Measured on 0.3.0" section comes from this page. To reproduce it, run from the repository root:

```bash
python3 scripts/benchmark.py            # build, measure, print a Markdown report
python3 scripts/benchmark.py --runs 50  # more scan repetitions per fixture
```

The script needs Rust 1.89+, Git and Python 3 (standard library only). It does not touch the network. It honors `CARGO_TARGET_DIR`.

## Method

- **Binary size:** `cargo build --release --workspace` with default features (the live TLS probe links `rustls` and `aws-lc-rs`), then the file size of `lookapqc` and `lookapqc-mcp`. The workspace sets no `[profile.release]`, so Cargo's defaults apply.
- **Scan time:** `lookapqc scan <fixture> --format agent-json --fail-on none` on each directory under `fixtures/`. One warm-up run, then 20 timed runs. The script reports the median, minimum and maximum wall time, process start-up included, and checks that all 21 outputs are byte-identical. It times `lookapqc --version` the same way to show the start-up share.
- **Self-scan:** the same measurement for `lookapqc scan .` on this repository.
- **Agent harness:** `cargo test -p lookapqc-mcp --test agent_benchmark -- --nocapture` ([`agent_benchmark.rs`](../crates/lookapqc-mcp/tests/agent_benchmark.rs)) runs three checks through the library API:
  - **Slices:** `extract_all_agent_slices` on the 9 fixtures listed in the test. Token counts are the slicer's own estimate, bytes ÷ 4 rounded up, for the slice and for the full files it was cut from. No model tokenizer is involved.
  - **Happy paths:** `run_codemod` with `apply: true` on 6 fixtures, then `verify_sandbox` against the pre-codemod report. A run counts when the codemod applies and every gate passes.
  - **Adversarial mutations:** 6 scripted edits of the kind an agent could make, each checked with `verify_sandbox` against its baseline. A case counts as caught when the expected gate fails; for the Kotlin and C# cases the violation must also point at the mutated file.

## Results for 0.3.0

- Commits: `718d514` for binary size, scan time and self-scan; `c34a54d` for the agent harness. Both carry the code of `918ffb7` plus a CLI help-string fix and the benchmark script.
- Toolchain: `rustc 1.100.1 (20ddd0171 2026-11-25)`
- Host: macOS 27.2 (Darwin 27.2.0) arm64, Apple M1 Max
- Date: 2026-12-05

### Release binaries

| Binary | Bytes |
| :--- | ---: |
| `lookapqc` | 36,985,984 |
| `lookapqc-mcp` | 37,005,360 |

Before the four wave-1 grammars were linked, `lookapqc` was 19,916,304 B (commit `16966b6`). The language-expansion spec sets a revisit threshold of about 40 MB; wave 2 adds C/C++ and Rust grammars.

### Scan wall time

| Fixture | Findings | Median ms | Min ms | Max ms | Byte-identical runs |
| :--- | ---: | ---: | ---: | ---: | :---: |
| `caddy-pinned` | 2 | 5.9 | 5.5 | 6.7 | yes |
| `dotnet-kestrel-efcore` | 6 | 7.5 | 7.4 | 8.2 | yes |
| `envoy-pinned-and-draft` | 5 | 6.1 | 5.8 | 6.7 | yes |
| `fullstack-jwt-overflow` | 4 | 6.4 | 6.1 | 6.7 | yes |
| `go-tls-pin-and-draft` | 3 | 6.2 | 5.9 | 6.7 | yes |
| `java-spring-jwt-jpa` | 8 | 6.8 | 6.6 | 7.0 | yes |
| `jvm-kotlin-scala-pinned` | 5 | 6.6 | 6.3 | 7.2 | yes |
| `nginx-modern-pinned` | 2 | 5.9 | 5.7 | 6.2 | yes |
| `nginx-old-openssl` | 3 | 5.9 | 5.6 | 6.4 | yes |
| `openssh-pinned` | 2 | 5.8 | 5.6 | 6.2 | yes |
| `python-crypto-and-certs` | 8 | 6.1 | 5.8 | 6.6 | yes |
| `terraform-aws-alb` | 2 | 5.7 | 5.5 | 6.9 | yes |

`lookapqc --version` alone has a median of 4.1 ms on the same machine.

Self-scan: `lookapqc scan .` on this repository (208 Git-tracked files, fixtures included) took a median 13.5 ms (13.1 to 14.3 ms) over 20 runs, with 42 findings, 0 diagnostics and byte-identical output.

Each fixture holds 1 to 8 files, and start-up takes about 4 ms of its 5.7 to 7.5 ms median. These timings do not predict scan time on a large repository. Two earlier runs on the same machine gave fixture medians of 5.8 to 7.7 ms and 6.5 to 8.5 ms; expect that much noise between runs.

### Agent harness

| Fixture | Slices | Slice tokens | Full-file tokens | Reduction |
| :--- | ---: | ---: | ---: | ---: |
| `fullstack-jwt-overflow` | 1 | 26 | 45 | 42.2% |
| `go-tls-pin-and-draft` | 1 | 60 | 64 | 6.2% |
| `python-crypto-and-certs` | 0 | 0 | 0 | n/a |
| `envoy-pinned-and-draft` | 3 | 177 | 438 | 59.6% |
| `terraform-aws-alb` | 2 | 98 | 300 | 67.3% |
| `caddy-pinned` | 1 | 17 | 27 | 37.0% |
| `java-spring-jwt-jpa` | 4 | 590 | 803 | 26.5% |
| `jvm-kotlin-scala-pinned` | 2 | 137 | 170 | 19.4% |
| `dotnet-kestrel-efcore` | 3 | 405 | 546 | 25.8% |
| **total** | 17 | 1,510 | 2,393 | 36.9% |

The 8 TypeScript, Go, Envoy, Terraform and Caddy slices come to 378 of 874 estimated tokens (56.8%). The 9 Java, Kotlin, Scala and C# slices come to 1,132 of 1,519 (25.5%); a JVM or .NET method slice keeps the imports and fields it references. The fixture files are short, so a slice cannot save much against them.

`verify_sandbox`: 6/6 happy paths passed, 6/6 adversarial mutations caught.

| Happy path (codemod, then `verify_sandbox`) | Adversarial mutation | Gate that fails |
| :--- | :--- | :--- |
| `nginx-modern-pinned` | `go-tls-pin-and-draft`: `"Kyber768"` written into `server.go` | `no_obsolete_drafts` |
| `openssh-pinned` | `nginx-modern-pinned`: `ssl_protocols SSLv3 TLSv1.2` | `no_algorithm_downgrade` |
| `go-tls-pin-and-draft` | `fullstack-jwt-overflow`: Prisma `accessToken` shrunk to `@db.VarChar(128)` | `byte_budget_safety` |
| `fullstack-jwt-overflow` | `nginx-old-openssl`: `X25519MLKEM768` forced onto Debian Bookworm (OpenSSL 3.0) | `no_new_parse_or_runtime_breaks` |
| `jvm-kotlin-scala-pinned` | `jvm-kotlin-scala-pinned`: Kotlin named groups swapped for `"Kyber768"` | `no_obsolete_drafts` |
| `dotnet-kestrel-efcore` | `dotnet-kestrel-efcore`: `SslProtocols.Tls12` lowered to `Tls11` in `TlsSetup.cs` | `no_algorithm_downgrade` |

The two columns are independent lists, not pairs. The mutations are the project's own test cases. They show that each gate fires on the edit it targets; they do not measure a catch rate on real agent output.

## Live TLS probe (0.3.0)

On 2026-12-06 at 09:20 UTC the `0.3.0` release binary (commit `d3915ac`) probed two public hosts, five runs each:

```bash
lookapqc verify . --baseline HEAD --allow-network-probe --allow-probe-host <HOST> --probe <HOST>:443 --format json
```

| Host | Address | Outcome | Group | TLS | Chain bytes | Latency ms (5 runs) | `live_tls_probe` |
| :--- | :--- | :--- | :--- | :--- | ---: | :--- | :--- |
| `cloudflare.com:443` | `104.16.132.229` | `hybrid_pqc_negotiated` | `X25519MLKEM768` | 1.3 | 2,558 | 43, 104, 46, 42, 43 | PASS (5/5) |
| `github.com:443` | `20.26.68.64` | `classical_fallback_only` | `X25519` | 1.3 | 2,725 | 41, 40, 38, 41, 38 | FAIL (5/5) |

A run in terminal format gave the same outcomes: `cloudflare.com` PASS in 50 ms, `github.com` FAIL in 44 ms with exit code `1`. The probe opens a TLS connection to a third-party host, so the table records that host's configuration on that day. Latency includes DNS resolution and the network path from the test machine.

## CLI smoke test for 0.3.0

On 2026-12-05 the release binaries ran the README quickstart on Git-initialized copies of `jvm-kotlin-scala-pinned` and `java-spring-jwt-jpa`:

- `scan` produced valid `agent-json`, CycloneDX (`specVersion` 1.6 and 1.7) and SARIF on three fixtures.
- `codemod --apply` patched `TlsClient.kt` on the JDK 27 fixture and left the JDK 21 fixture untouched.
- `verify --baseline HEAD` passed on both.
- `lookapqc-mcp` answered `initialize` and listed the five tools, then refused `apply_codemod` with `apply: true` because `--allow-apply` was absent.
- With the codemod committed, replacing `X25519MLKEM768` with `X25519Kyber768Draft00` in the patched Kotlin named group made `verify --baseline HEAD` exit `1` with `gates=3/6`: an `LPQC001` obsolete-draft violation and an `LPQC003` downgrade from `quantum_safe` to `blocked_by_pin`.

## Earlier measurements (0.1.0)

These come from the `0.1.0` README (commit `0822a45`, 2026-12-04). The `0.3.0` probe above repeats the two probe commands and got the same outcome and chain size for each host.

| Command | Result on 2026-12-04 |
| :--- | :--- |
| `lookapqc verify . --baseline HEAD --allow-network-probe --allow-probe-host cloudflare.com --probe cloudflare.com:443` | `hybrid_pqc_negotiated`: `X25519MLKEM768`, TLS 1.3, 2,558 B certificate chain, 101 ms; `live_tls_probe` PASS |
| `lookapqc verify . --baseline HEAD --allow-network-probe --allow-probe-host github.com --probe github.com:443` | `classical_fallback_only`: `X25519`, TLS 1.3, 2,725 B certificate chain, 43 ms; `live_tls_probe` FAIL |

The `0.1.0` README also reported scan times on six private local repositories. Those repositories are not named and the run left no log, so this page does not repeat the figures.
