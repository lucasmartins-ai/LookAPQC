# Security Policy

## Supported Versions

Security fixes are released on the latest minor release line:

| Version | Supported |
| :--- | :---: |
| `0.3.x` | Yes |
| `< 0.3.0` | No |

## Reporting a Vulnerability

Do not open a public GitHub issue for a security vulnerability.

Email **`lucas@lookadev.com`** with:

- A clear description of the issue and its impact.
- Reproduction steps, a minimal proof-of-concept file or command, and the `lookapqc --version` output.
- Any relevant platform details (OS, architecture, CLI vs. `lookapqc-mcp`).

You will receive an acknowledgement within 3 business days and a status update once the issue is triaged. Please allow coordinated disclosure before publishing details.

## Security Scope

LookAPQC runs locally on untrusted repositories and exposes an optional MCP server and network TLS probe. Reports in the following areas are explicitly in scope:

- **Private-key leakage:** raw key material or base64 PEM payloads from `.key` files or `BEGIN * PRIVATE KEY` blocks reaching `FactStore`, `ScanDiagnostic`, logs, slices, CBOM/SARIF/JSON reports or terminal output.
- **Workspace confinement and filesystem safety:** symlink escapes, path traversal outside `--workspace-root` in `lookapqc-mcp`, or writes occurring without `--apply` / `--allow-apply`.
- **SSRF policy bypasses:** `live-tls-probe` contacting private IP ranges, link-local metadata endpoints, loopback addresses (always disallowed in MCP mode) or non-allowlisted hosts.
- **Parser denial of service or panics:** panics, unbounded recursion or unbounded memory allocation triggered by malformed source code, XML/YAML/JSON configs, SQL/ORM schemas, PEM/DER certificates or Dockerfiles.
- **Release artifact integrity:** tampering or checksum mismatches in published `SHA256SUMS.txt` release archives.

Out of scope: false positives or false negatives in cryptographic detection rules (report those as regular [GitHub issues](https://github.com/lucasmartins-ai/LookAPQC/issues)).
