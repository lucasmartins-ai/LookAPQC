#![forbid(unsafe_code)]

use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use lookapqc_mcp::{McpServer, McpServerPolicy};
use lookapqc_verify::ProbePolicy;

#[derive(Debug, Parser)]
#[command(
    name = "lookapqc-mcp",
    version,
    about = "Local stdio Model Context Protocol (MCP) server for LookAPQC PQC pre-flight, codemod, slicing, and verify_sandbox"
)]
struct McpCli {
    /// Confine all filesystem reads and codemod writes strictly inside this directory
    #[arg(long, default_value = ".", value_name = "DIR")]
    workspace_root: PathBuf,

    /// Permit `apply_codemod` to persist edits to disk when called with `apply: true`
    #[arg(long)]
    allow_apply: bool,

    /// Permit `verify_sandbox` to execute outbound TLS probes against allowlisted hosts
    #[arg(long)]
    allow_network_probe: bool,

    /// Allowlisted hostname or wildcard (`*.staging.example.com`) for outbound TLS probes
    #[arg(long = "allow-probe-host", value_name = "HOST")]
    allow_probe_hosts: Vec<String>,

    /// Timeout in milliseconds for outbound TLS probe connections (default: 5000)
    #[arg(long, default_value_t = 5000, value_name = "MS")]
    probe_timeout_ms: u64,
}

fn main() -> ExitCode {
    let cli = McpCli::parse();
    let probe_policy = ProbePolicy {
        allow_network_probe: cli.allow_network_probe,
        allowed_hosts: cli.allow_probe_hosts,
        allow_loopback_probe: false,
        timeout_ms: cli.probe_timeout_ms,
        extra_root_certs_der: Vec::new(),
    };

    let policy = match McpServerPolicy::new(&cli.workspace_root, cli.allow_apply, probe_policy) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("lookapqc-mcp error: {err}");
            return ExitCode::from(2);
        }
    };

    let server = McpServer::new(policy);
    let stdin = io::stdin().lock();
    let stdout = io::stdout().lock();

    if let Err(err) = server.serve(stdin, stdout) {
        eprintln!("lookapqc-mcp transport error: {err}");
        return ExitCode::from(2);
    }

    ExitCode::SUCCESS
}
