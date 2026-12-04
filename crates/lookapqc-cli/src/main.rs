#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::time::SystemTime;

use clap::{Parser, Subcommand, ValueEnum};
use lookapqc_codemod::{
    CodemodOptions, RemediateError, build_plan, extract_all_agent_slices, extract_slice,
    render_codemod_json, render_codemod_terminal, render_plan_json, render_plan_terminal,
    render_slice_json, render_slice_terminal, render_slices_json, run_codemod,
};
use lookapqc_core::renderers::{self, OutputFormat};
use lookapqc_core::{
    CbomSpecVersion, CliOverrides, CoreError, FailOn, LookapqcConfig, PolicyProfile, TargetDsa,
    scan_repo,
};
use lookapqc_verify::{
    ProbePolicy, VerifyError, VerifyOptions, render_verify_json, render_verify_terminal,
    verify_sandbox,
};

enum CliError {
    Core(CoreError),
    Remediate(RemediateError),
    Verify(VerifyError),
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Core(e) => write!(f, "{e}"),
            Self::Remediate(e) => write!(f, "{e}"),
            Self::Verify(e) => write!(f, "{e}"),
        }
    }
}

impl From<CoreError> for CliError {
    fn from(value: CoreError) -> Self {
        Self::Core(value)
    }
}

impl From<RemediateError> for CliError {
    fn from(value: RemediateError) -> Self {
        Self::Remediate(value)
    }
}

impl From<VerifyError> for CliError {
    fn from(value: VerifyError) -> Self {
        Self::Verify(value)
    }
}

#[derive(Parser)]
#[command(
    name = "lookapqc",
    version,
    about = "Local-first, deterministic Pre-flight & Blast-Radius Guardrail for Post-Quantum Cryptography"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan a repository for PQC readiness, runtime pins, and byte-budget blast radius
    Scan {
        /// Target repository directory to scan
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Primary output format printed to stdout
        #[arg(long, value_enum, default_value_t = FormatArg::Terminal)]
        format: FormatArg,

        /// Write CycloneDX CBOM JSON to <PATH> in the same pass
        #[arg(long, value_name = "PATH")]
        out_cbom: Option<PathBuf>,

        /// CycloneDX specVersion to emit (`1.6` or `1.7`, default `1.7`)
        #[arg(long, value_enum)]
        cbom_spec: Option<CbomSpecArg>,

        /// Write SARIF 2.1.0 JSON to <PATH> in the same pass
        #[arg(long, value_name = "PATH")]
        out_sarif: Option<PathBuf>,

        /// Write Agent Compact JSON (schema 1.0) to <PATH> in the same pass
        #[arg(long, value_name = "PATH")]
        out_json: Option<PathBuf>,

        /// Regulatory policy profile
        #[arg(long, value_enum)]
        policy: Option<PolicyArg>,

        /// Target ML-DSA parameter set for signature/JWT/certificate byte-budget projections
        #[arg(long, value_enum)]
        target_dsa: Option<TargetDsaArg>,

        /// Fail gate threshold (exit code 1 when violated)
        #[arg(long, value_enum)]
        fail_on: Option<FailOnArg>,

        /// Path to lookapqc.toml (auto-discovers <PATH>/lookapqc.toml when omitted)
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,

        /// Maximum file size in bytes for source/config/schema files
        #[arg(long, value_name = "N")]
        max_file_bytes: Option<usize>,

        /// Include opt-in UTC RFC 3339 wall-clock timestamp in outputs
        #[arg(long)]
        timestamp: bool,
    },

    /// Build a deterministic, dependency-ordered PQC migration plan
    Plan {
        /// Target repository directory to analyze
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Output format (`terminal` or `json`)
        #[arg(long, value_enum, default_value_t = SubFormatArg::Terminal)]
        format: SubFormatArg,

        /// Write plan output to <PATH>
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,

        /// Regulatory policy profile
        #[arg(long, value_enum)]
        policy: Option<PolicyArg>,

        /// Target ML-DSA parameter set
        #[arg(long, value_enum)]
        target_dsa: Option<TargetDsaArg>,

        /// Path to lookapqc.toml
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,

        /// Maximum file size in bytes for source/config/schema files
        #[arg(long, value_name = "N")]
        max_file_bytes: Option<usize>,
    },

    /// Preview or apply runtime-gated deterministic codemods (dry-run by default)
    Codemod {
        /// Target repository directory
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Preview diffs without modifying files (default behavior)
        #[arg(long, conflicts_with = "apply")]
        dry_run: bool,

        /// Atomically write verified codemod changes to disk
        #[arg(long)]
        apply: bool,

        /// Comma-separated list of finding IDs (f-*) or plan step IDs (p-*) to apply
        #[arg(long, value_delimiter = ',', value_name = "ID,...")]
        only: Vec<String>,

        /// Run optional external validators (gofmt, sshd, nginx) when available in PATH
        #[arg(long)]
        verify_tools: bool,

        /// Output format (`terminal` or `json`)
        #[arg(long, value_enum, default_value_t = SubFormatArg::Terminal)]
        format: SubFormatArg,

        /// Regulatory policy profile
        #[arg(long, value_enum)]
        policy: Option<PolicyArg>,

        /// Target ML-DSA parameter set
        #[arg(long, value_enum)]
        target_dsa: Option<TargetDsaArg>,

        /// Path to lookapqc.toml
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,

        /// Maximum file size in bytes for source/config/schema files
        #[arg(long, value_name = "N")]
        max_file_bytes: Option<usize>,
    },

    /// Extract minimal AST/block refactor slices and PQC invariants for AI coding agents
    Slice {
        /// Target repository directory
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Finding ID (e.g. f-0001) to slice
        #[arg(long, value_name = "ID", conflicts_with = "all_agent_refactors")]
        finding: Option<String>,

        /// Extract slices for all AgentRefactor and ImmediateHygiene findings
        #[arg(long, required_unless_present = "finding")]
        all_agent_refactors: bool,

        /// Output format (`terminal` or `json`)
        #[arg(long, value_enum, default_value_t = SubFormatArg::Terminal)]
        format: SubFormatArg,

        /// Regulatory policy profile
        #[arg(long, value_enum)]
        policy: Option<PolicyArg>,

        /// Target ML-DSA parameter set
        #[arg(long, value_enum)]
        target_dsa: Option<TargetDsaArg>,

        /// Path to lookapqc.toml
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,

        /// Maximum file size in bytes for source/config/schema files
        #[arg(long, value_name = "N")]
        max_file_bytes: Option<usize>,
    },

    /// Pre-PR verification gate blocking obsolete drafts, downgrades, SizeOverflow regressions, and optional live PQC TLS probes
    Verify {
        /// Target repository directory
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Git revision baseline (e.g., HEAD or main) for semantic diff comparison
        #[arg(long, value_name = "GIT_REF")]
        baseline: Option<String>,

        /// Scope regression checks to specific repo-relative POSIX paths (repeatable)
        #[arg(long = "changed", value_name = "REL_PATH")]
        changed_files: Vec<String>,

        /// Also run staged syntax checks (gofmt, sshd -t, nginx -t) without modifying disk
        #[arg(long)]
        verify_tools: bool,

        /// Target endpoint (`host` or `host:port`) for hybrid X25519MLKEM768 + middlebox MTU TLS probe (repeatable)
        #[arg(long = "probe", value_name = "HOST[:PORT]")]
        probe_targets: Vec<String>,

        /// Opt in to live network probing for `--probe`
        #[arg(long)]
        allow_network_probe: bool,

        /// Allowlisted hostname or wildcard (`*.staging.example.com`) for `--probe` (repeatable)
        #[arg(long = "allow-probe-host", value_name = "HOST")]
        allow_probe_hosts: Vec<String>,

        /// Explicitly permit probing loopback addresses (`127.0.0.1` / `::1`) for local staging verification
        #[arg(long)]
        allow_loopback_probe: bool,

        /// Timeout in milliseconds for outbound TLS probe connections (default: 5000)
        #[arg(long, default_value_t = 5000, value_name = "MS")]
        probe_timeout_ms: u64,

        /// Output format (`terminal` or `json`)
        #[arg(long, value_enum, default_value_t = SubFormatArg::Terminal)]
        format: SubFormatArg,

        /// Regulatory policy profile
        #[arg(long, value_enum)]
        policy: Option<PolicyArg>,

        /// Target ML-DSA parameter set
        #[arg(long, value_enum)]
        target_dsa: Option<TargetDsaArg>,

        /// Path to lookapqc.toml
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,

        /// Maximum file size in bytes for source/config/schema files
        #[arg(long, value_name = "N")]
        max_file_bytes: Option<usize>,
    },

    /// Generate a documented lookapqc.toml with safe defaults in the current directory
    Init,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum FormatArg {
    Terminal,
    AgentJson,
    Cyclonedx,
    Sarif,
}

impl From<FormatArg> for OutputFormat {
    fn from(value: FormatArg) -> Self {
        match value {
            FormatArg::Terminal => Self::Terminal,
            FormatArg::AgentJson => Self::AgentJson,
            FormatArg::Cyclonedx => Self::Cyclonedx,
            FormatArg::Sarif => Self::Sarif,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum SubFormatArg {
    Terminal,
    Json,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum PolicyArg {
    #[value(name = "ncsc-2028")]
    Ncsc2028,
    Dora,
    #[value(name = "nist-8547")]
    Nist8547,
}

impl From<PolicyArg> for PolicyProfile {
    fn from(value: PolicyArg) -> Self {
        match value {
            PolicyArg::Ncsc2028 => Self::Ncsc2028,
            PolicyArg::Dora => Self::Dora,
            PolicyArg::Nist8547 => Self::Nist8547,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum TargetDsaArg {
    #[value(name = "ml-dsa-44")]
    MlDsa44,
    #[value(name = "ml-dsa-65")]
    MlDsa65,
    #[value(name = "ml-dsa-87")]
    MlDsa87,
}

impl From<TargetDsaArg> for TargetDsa {
    fn from(value: TargetDsaArg) -> Self {
        match value {
            TargetDsaArg::MlDsa44 => Self::MlDsa44,
            TargetDsaArg::MlDsa65 => Self::MlDsa65,
            TargetDsaArg::MlDsa87 => Self::MlDsa87,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CbomSpecArg {
    #[value(name = "1.6")]
    V1_6,
    #[value(name = "1.7")]
    V1_7,
}

impl From<CbomSpecArg> for CbomSpecVersion {
    fn from(value: CbomSpecArg) -> Self {
        match value {
            CbomSpecArg::V1_6 => Self::V1_6,
            CbomSpecArg::V1_7 => Self::V1_7,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum FailOnArg {
    None,
    Low,
    Medium,
    High,
    Critical,
    Blocker,
}

impl From<FailOnArg> for FailOn {
    fn from(value: FailOnArg) -> Self {
        match value {
            FailOnArg::None => Self::None,
            FailOnArg::Low => Self::Low,
            FailOnArg::Medium => Self::Medium,
            FailOnArg::High => Self::High,
            FailOnArg::Critical => Self::Critical,
            FailOnArg::Blocker => Self::Blocker,
        }
    }
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(err) => {
            let code = if err.use_stderr() { 2 } else { 0 };
            let _ = err.print();
            return ExitCode::from(code);
        }
    };

    match run(cli) {
        Ok(exit_code) => exit_code,
        Err(err) => {
            eprintln!("lookapqc error: {err}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, CliError> {
    match cli.command {
        Commands::Init => run_init(Path::new("lookapqc.toml")).map_err(CliError::from),
        Commands::Scan {
            path,
            format,
            out_cbom,
            cbom_spec,
            out_sarif,
            out_json,
            policy,
            target_dsa,
            fail_on,
            config,
            max_file_bytes,
            timestamp,
        } => {
            validate_distinct_outputs(&[
                out_cbom.as_deref(),
                out_sarif.as_deref(),
                out_json.as_deref(),
            ])?;

            let overrides = CliOverrides {
                profile: policy.map(Into::into),
                target_dsa: target_dsa.map(Into::into),
                fail_on: fail_on.map(Into::into),
                max_file_bytes,
                cbom_spec: cbom_spec.map(Into::into),
            };

            let resolved_config =
                LookapqcConfig::load_and_merge(&path, config.as_deref(), &overrides)?;

            let ts = if timestamp {
                Some(renderers::format_utc_rfc3339(SystemTime::now()))
            } else {
                None
            };

            let report = scan_repo(&path, &resolved_config, ts)?;
            let no_color = std::env::var_os("NO_COLOR").is_some();

            if let Some(cbom_path) = out_cbom {
                let body = renderers::render(&report, OutputFormat::Cyclonedx, true)?;
                write_output_file(&cbom_path, &body)?;
            }
            if let Some(sarif_path) = out_sarif {
                let body = renderers::render(&report, OutputFormat::Sarif, true)?;
                write_output_file(&sarif_path, &body)?;
            }
            if let Some(json_path) = out_json {
                let body = renderers::render(&report, OutputFormat::AgentJson, true)?;
                write_output_file(&json_path, &body)?;
            }

            let primary_out = renderers::render(&report, format.into(), no_color)?;
            write_stdout(&primary_out)?;

            if report.exceeds_fail_on(resolved_config.policy.fail_on) {
                Ok(ExitCode::from(1))
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }
        Commands::Plan {
            path,
            format,
            out,
            policy,
            target_dsa,
            config,
            max_file_bytes,
        } => {
            let overrides = CliOverrides {
                profile: policy.map(Into::into),
                target_dsa: target_dsa.map(Into::into),
                fail_on: None,
                max_file_bytes,
                cbom_spec: None,
            };
            let resolved_config =
                LookapqcConfig::load_and_merge(&path, config.as_deref(), &overrides)?;
            let report = scan_repo(&path, &resolved_config, None)?;
            let plan = build_plan(&report, &resolved_config);
            let no_color = std::env::var_os("NO_COLOR").is_some();

            let rendered = match format {
                SubFormatArg::Terminal => render_plan_terminal(&plan, no_color),
                SubFormatArg::Json => render_plan_json(&plan)?,
            };

            if let Some(out_path) = out {
                write_output_file(&out_path, &rendered)?;
            }
            write_stdout(&rendered)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Codemod {
            path,
            dry_run: _,
            apply,
            only,
            verify_tools,
            format,
            policy,
            target_dsa,
            config,
            max_file_bytes,
        } => {
            let overrides = CliOverrides {
                profile: policy.map(Into::into),
                target_dsa: target_dsa.map(Into::into),
                fail_on: None,
                max_file_bytes,
                cbom_spec: None,
            };
            let resolved_config =
                LookapqcConfig::load_and_merge(&path, config.as_deref(), &overrides)?;
            let report = scan_repo(&path, &resolved_config, None)?;
            let opts = CodemodOptions {
                apply,
                only,
                verify_tools,
            };
            let codemod_report = run_codemod(&path, &report, &resolved_config, &opts)?;
            let no_color = std::env::var_os("NO_COLOR").is_some();

            let rendered = match format {
                SubFormatArg::Terminal => render_codemod_terminal(&codemod_report, no_color),
                SubFormatArg::Json => render_codemod_json(&codemod_report)?,
            };
            write_stdout(&rendered)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Slice {
            path,
            finding,
            all_agent_refactors: _,
            format,
            policy,
            target_dsa,
            config,
            max_file_bytes,
        } => {
            let overrides = CliOverrides {
                profile: policy.map(Into::into),
                target_dsa: target_dsa.map(Into::into),
                fail_on: None,
                max_file_bytes,
                cbom_spec: None,
            };
            let resolved_config =
                LookapqcConfig::load_and_merge(&path, config.as_deref(), &overrides)?;
            let report = scan_repo(&path, &resolved_config, None)?;
            let no_color = std::env::var_os("NO_COLOR").is_some();

            let rendered = if let Some(finding_id) = finding {
                let slice = extract_slice(&path, &report, &resolved_config, &finding_id)?;
                match format {
                    SubFormatArg::Terminal => render_slice_terminal(&[slice], no_color),
                    SubFormatArg::Json => render_slice_json(&slice)?,
                }
            } else {
                let slices = extract_all_agent_slices(&path, &report, &resolved_config)?;
                match format {
                    SubFormatArg::Terminal => render_slice_terminal(&slices, no_color),
                    SubFormatArg::Json => render_slices_json(&slices)?,
                }
            };
            write_stdout(&rendered)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Verify {
            path,
            baseline,
            changed_files,
            verify_tools,
            probe_targets,
            allow_network_probe,
            allow_probe_hosts,
            allow_loopback_probe,
            probe_timeout_ms,
            format,
            policy,
            target_dsa,
            config,
            max_file_bytes,
        } => {
            let overrides = CliOverrides {
                profile: policy.map(Into::into),
                target_dsa: target_dsa.map(Into::into),
                fail_on: None,
                max_file_bytes,
                cbom_spec: None,
            };
            let resolved_config =
                LookapqcConfig::load_and_merge(&path, config.as_deref(), &overrides)?;

            let opts = VerifyOptions {
                baseline_ref: baseline,
                baseline_report: None,
                changed_files,
                verify_tools,
                probe_targets,
                probe_policy: ProbePolicy {
                    allow_network_probe,
                    allowed_hosts: allow_probe_hosts,
                    allow_loopback_probe,
                    timeout_ms: probe_timeout_ms,
                    extra_root_certs_der: Vec::new(),
                },
            };
            let verify_report = verify_sandbox(&path, &resolved_config, &opts)?;
            let no_color = std::env::var_os("NO_COLOR").is_some();

            let rendered = match format {
                SubFormatArg::Terminal => render_verify_terminal(&verify_report, no_color),
                SubFormatArg::Json => render_verify_json(&verify_report)?,
            };
            write_stdout(&rendered)?;

            if verify_report.passed {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(1))
            }
        }
    }
}

fn write_stdout(text: &str) -> Result<(), CoreError> {
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "{text}").map_err(|source| CoreError::OutputWriteError {
        path: PathBuf::from("<stdout>"),
        source,
    })
}

fn validate_distinct_outputs(paths: &[Option<&Path>]) -> Result<(), CoreError> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut seen = HashSet::new();
    for path in paths.iter().flatten() {
        let abs = if path.is_absolute() {
            path.to_path_buf()
        } else {
            cwd.join(path)
        };
        let norm = normalize_lexical(&abs);
        if !seen.insert(norm) {
            return Err(CoreError::OutputWriteError {
                path: path.to_path_buf(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "multiple output flags cannot target the same file",
                ),
            });
        }
    }
    Ok(())
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn run_init(target: &Path) -> Result<ExitCode, CoreError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(target)
        .map_err(|source| CoreError::IoError {
            path: target.to_path_buf(),
            source,
        })?;
    file.write_all(LookapqcConfig::default_template().as_bytes())
        .map_err(|source| CoreError::OutputWriteError {
            path: target.to_path_buf(),
            source,
        })?;
    let mut stdout = std::io::stdout().lock();
    let _ = writeln!(stdout, "Created {}", target.display());
    Ok(ExitCode::SUCCESS)
}

fn write_output_file(path: &Path, content: &str) -> Result<(), CoreError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|source| CoreError::OutputWriteError {
            path: path.to_path_buf(),
            source,
        })?;
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::OutputWriteError {
                    path: path.to_path_buf(),
                    source: std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "refusing to write through symlink output path",
                    ),
                });
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(CoreError::OutputWriteError {
                path: path.to_path_buf(),
                source,
            });
        }
    }
    fs::write(path, content).map_err(|source| CoreError::OutputWriteError {
        path: path.to_path_buf(),
        source,
    })
}
