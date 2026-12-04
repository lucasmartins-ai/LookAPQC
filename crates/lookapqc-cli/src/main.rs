#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::time::SystemTime;

use clap::{Parser, Subcommand, ValueEnum};
use lookapqc_core::renderers::{self, OutputFormat};
use lookapqc_core::{
    CliOverrides, CoreError, FailOn, LookapqcConfig, PolicyProfile, TargetDsa, scan_repo,
};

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

        /// Write CycloneDX 1.7 CBOM JSON to <PATH> in the same pass
        #[arg(long, value_name = "PATH")]
        out_cbom: Option<PathBuf>,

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

fn run(cli: Cli) -> Result<ExitCode, CoreError> {
    match cli.command {
        Commands::Init => run_init(Path::new("lookapqc.toml")),
        Commands::Scan {
            path,
            format,
            out_cbom,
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
            let mut stdout = std::io::stdout().lock();
            writeln!(stdout, "{primary_out}").map_err(|source| CoreError::OutputWriteError {
                path: PathBuf::from("<stdout>"),
                source,
            })?;

            if report.exceeds_fail_on(resolved_config.policy.fail_on) {
                Ok(ExitCode::from(1))
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }
    }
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
