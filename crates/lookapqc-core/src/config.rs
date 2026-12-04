use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::model::{CbomSpecVersion, FailOn, PolicyProfile, TargetDsa};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyConfig {
    pub profile: PolicyProfile,
    pub target_dsa: TargetDsa,
    pub fail_on: FailOn,
    pub cbom_spec: CbomSpecVersion,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            profile: PolicyProfile::Ncsc2028,
            target_dsa: TargetDsa::MlDsa65,
            fail_on: FailOn::None,
            cbom_spec: CbomSpecVersion::V1_7,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkConfig {
    pub mtu: usize,
    pub default_nginx_header_limit: usize,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            mtu: 1500,
            default_nginx_header_limit: 8192,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScanConfig {
    pub max_file_bytes: usize,
    pub ignore: Vec<String>,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            max_file_bytes: 2_097_152,
            ignore: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MoscaPathRule {
    pub glob: String,
    pub data_retention_years: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MoscaConfig {
    pub data_retention_years: Option<u32>,
    pub migration_years: u32,
    pub crqc_horizon_years: u32,
    pub paths: Vec<MoscaPathRule>,
}

impl Default for MoscaConfig {
    fn default() -> Self {
        Self {
            data_retention_years: None,
            migration_years: 2,
            crqc_horizon_years: 10,
            paths: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceScopeRule {
    pub name: String,
    pub paths: Vec<String>,
}

/// `[compat]`: optional compatibility database override directory.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CompatConfig {
    /// Directory of `*.toml` files merged over the embedded database by `id` (relative paths
    /// resolve against the scanned repository root). Must be a real directory, not a symlink.
    pub db_dir: Option<String>,
    /// Pre-validated database loaded once when the config is resolved so downstream scans
    /// (including `verify` baseline snapshots and MCP tool invocations) never re-resolve
    /// `db_dir` by path.
    #[serde(skip)]
    pub(crate) resolved_db: Option<crate::compat::CompatDb>,
}

impl CompatConfig {
    /// Attaches an already-validated compatibility database loaded under caller confinement.
    pub fn set_resolved_db(&mut self, db: crate::compat::CompatDb) {
        self.resolved_db = Some(db);
    }

    /// Returns the pre-validated compatibility database, if already loaded.
    pub fn resolved_db(&self) -> Option<&crate::compat::CompatDb> {
        self.resolved_db.as_ref()
    }
}

/// Complete resolved configuration for a LookAPQC scan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LookapqcConfig {
    pub policy: PolicyConfig,
    pub network: NetworkConfig,
    pub scan: ScanConfig,
    pub mosca: MoscaConfig,
    pub services: Vec<ServiceScopeRule>,
    pub compat: CompatConfig,
}

/// Optional CLI overrides applied on top of `lookapqc.toml`.
#[derive(Debug, Default, Clone)]
pub struct CliOverrides {
    pub profile: Option<PolicyProfile>,
    pub target_dsa: Option<TargetDsa>,
    pub fail_on: Option<FailOn>,
    pub max_file_bytes: Option<usize>,
    pub cbom_spec: Option<CbomSpecVersion>,
}

impl LookapqcConfig {
    /// Loads `lookapqc.toml` (explicit path or `<root>/lookapqc.toml` if present)
    /// and applies precedence: `built-in defaults < lookapqc.toml < CLI flags`.
    /// Resolves and preloads `[compat] db_dir` when configured.
    pub fn load_and_merge(
        root: &Path,
        explicit_config: Option<&Path>,
        overrides: &CliOverrides,
    ) -> Result<Self, CoreError> {
        let mut cfg = Self::load_and_merge_without_compat(root, explicit_config, overrides)?;

        // Resolve and preload the override directory once so every scan made with this config
        // (including `verify` baseline snapshots in a temp dir) uses the exact same validated DB.
        if let Some(dir) = cfg.compat.db_dir.as_deref() {
            let canonical = crate::compat::resolve_db_dir(root, dir)?;
            let db = crate::compat::CompatDb::load_from_resolved_dir(&canonical)?;
            let utf8 = canonical
                .to_str()
                .ok_or_else(|| CoreError::CompatDbInvalid {
                    file: dir.to_string(),
                    message: "db_dir must be valid UTF-8".to_string(),
                })?;
            cfg.compat.db_dir = Some(utf8.to_string());
            cfg.compat.resolved_db = Some(db);
        }

        Ok(cfg)
    }

    /// Same as [`Self::load_and_merge`] except `[compat] db_dir` is left untouched on disk so
    /// confined callers (such as `lookapqc-mcp`) can enforce their workspace boundary BEFORE any
    /// filesystem metadata lookup on `db_dir`.
    pub fn load_and_merge_without_compat(
        root: &Path,
        explicit_config: Option<&Path>,
        overrides: &CliOverrides,
    ) -> Result<Self, CoreError> {
        let mut cfg = Self::default();

        let candidate = match explicit_config {
            Some(path) => {
                let meta = fs::symlink_metadata(path).map_err(|source| CoreError::IoError {
                    path: path.to_path_buf(),
                    source,
                })?;
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(CoreError::IoError {
                        path: path.to_path_buf(),
                        source: std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "specified config path is not a regular file",
                        ),
                    });
                }
                Some(path.to_path_buf())
            }
            None => {
                let discovered = root.join("lookapqc.toml");
                match fs::symlink_metadata(&discovered) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                            return Err(CoreError::IoError {
                                path: discovered,
                                source: std::io::Error::new(
                                    std::io::ErrorKind::InvalidInput,
                                    "discovered lookapqc.toml is not a regular file",
                                ),
                            });
                        }
                        Some(discovered)
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
                    Err(source) => {
                        return Err(CoreError::IoError {
                            path: discovered,
                            source,
                        });
                    }
                }
            }
        };

        if let Some(config_path) = candidate {
            let raw = fs::read_to_string(&config_path).map_err(|source| CoreError::IoError {
                path: config_path.clone(),
                source,
            })?;
            cfg = toml::from_str::<LookapqcConfig>(&raw).map_err(|source| {
                CoreError::ConfigParseError {
                    path: config_path,
                    source,
                }
            })?;
        }

        if let Some(profile) = overrides.profile {
            cfg.policy.profile = profile;
        }
        if let Some(target_dsa) = overrides.target_dsa {
            cfg.policy.target_dsa = target_dsa;
        }
        if let Some(fail_on) = overrides.fail_on {
            cfg.policy.fail_on = fail_on;
        }
        if let Some(max_file_bytes) = overrides.max_file_bytes {
            cfg.scan.max_file_bytes = max_file_bytes;
        }
        if let Some(cbom_spec) = overrides.cbom_spec {
            cfg.policy.cbom_spec = cbom_spec;
        }

        Ok(cfg)
    }

    /// Returns the documented default `lookapqc.toml` template generated by `lookapqc init`.
    pub fn default_template() -> &'static str {
        r#"# lookapqc.toml — optional repository configuration
[policy]
profile = "ncsc-2028"          # ncsc-2028 | dora | nist-8547
target_dsa = "ml-dsa-65"       # ml-dsa-44 | ml-dsa-65 | ml-dsa-87
fail_on = "none"               # none | low | medium | high | critical | blocker
cbom_spec = "1.7"              # 1.6 | 1.7

[network]
mtu = 1500                     # Ethernet/VPN MTU in bytes for ClientHello checks
default_nginx_header_limit = 8192

[scan]
max_file_bytes = 2097152
ignore = ["vendor/**", "dist/**", "fixtures/**"]

# Optional Mosca rule (disabled unless data_retention_years is set)
[mosca]
# data_retention_years = 7
migration_years = 2
crqc_horizon_years = 10

# [[mosca.paths]]
# glob = "payments/**"
# data_retention_years = 10

# Optional explicit service boundaries for split Dockerfile/proxy layouts
# [[services]]
# name = "gateway"
# paths = ["docker/gateway/**", "nginx/gateway/**"]

# Optional compatibility database override (entries replace or extend the embedded DB by id)
# [compat]
# db_dir = "compat-overrides"
"#
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn defaults_match_specification() {
        let cfg = LookapqcConfig::default();
        assert_eq!(cfg.policy.profile, PolicyProfile::Ncsc2028);
        assert_eq!(cfg.policy.target_dsa, TargetDsa::MlDsa65);
        assert_eq!(cfg.policy.fail_on, FailOn::None);
        assert_eq!(cfg.network.mtu, 1500);
        assert_eq!(cfg.network.default_nginx_header_limit, 8192);
        assert_eq!(cfg.scan.max_file_bytes, 2_097_152);
        assert_eq!(cfg.mosca.data_retention_years, None);
        assert_eq!(cfg.mosca.migration_years, 2);
        assert_eq!(cfg.mosca.crqc_horizon_years, 10);
    }

    #[test]
    fn default_template_parses_cleanly() {
        let parsed: LookapqcConfig =
            toml::from_str(LookapqcConfig::default_template()).expect("template must parse");
        assert_eq!(parsed.network.mtu, 1500);
        assert_eq!(
            parsed.scan.ignore,
            vec!["vendor/**", "dist/**", "fixtures/**"]
        );
    }

    #[test]
    fn precedence_merges_toml_and_cli_overrides() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("lookapqc.toml"),
            r#"
[policy]
profile = "dora"
target_dsa = "ml-dsa-44"
fail_on = "high"

[network]
mtu = 1400

[mosca]
data_retention_years = 8
"#,
        )
        .unwrap();

        let overrides = CliOverrides {
            profile: Some(PolicyProfile::Nist8547),
            target_dsa: None,
            fail_on: Some(FailOn::Blocker),
            max_file_bytes: Some(1_000_000),
            cbom_spec: None,
        };

        let merged = LookapqcConfig::load_and_merge(dir.path(), None, &overrides).unwrap();
        assert_eq!(merged.policy.profile, PolicyProfile::Nist8547);
        assert_eq!(merged.policy.target_dsa, TargetDsa::MlDsa44);
        assert_eq!(merged.policy.fail_on, FailOn::Blocker);
        assert_eq!(merged.network.mtu, 1400);
        assert_eq!(merged.scan.max_file_bytes, 1_000_000);
        assert_eq!(merged.mosca.data_retention_years, Some(8));
    }

    #[test]
    fn compat_db_dir_parses_and_defaults_to_none() {
        assert_eq!(LookapqcConfig::default().compat.db_dir, None);
        let parsed: LookapqcConfig =
            toml::from_str("[compat]\ndb_dir = \"compat-overrides\"\n").unwrap();
        assert_eq!(parsed.compat.db_dir.as_deref(), Some("compat-overrides"));
        assert!(toml::from_str::<LookapqcConfig>("[compat]\nbogus = 1\n").is_err());
    }

    #[test]
    fn load_and_merge_canonicalizes_compat_db_dir_against_root() {
        let dir = tempdir().unwrap();
        fs::create_dir(dir.path().join("overrides")).unwrap();
        fs::write(
            dir.path().join("overrides/openssl.toml"),
            "schema = 1\n\n[[entry]]\nid = \"openssl-hybrid-kex-default\"\nowner = \"openssl\"\ncompatible_from = \"3.6\"\ndefault_behavior = \"pin\"\nsource = \"https://example.org/o\"\nlast_verified = \"2026-12-04\"\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("lookapqc.toml"),
            "[compat]\ndb_dir = \"overrides\"\n",
        )
        .unwrap();
        let cfg =
            LookapqcConfig::load_and_merge(dir.path(), None, &CliOverrides::default()).unwrap();
        let expected = fs::canonicalize(dir.path().join("overrides")).unwrap();
        assert_eq!(cfg.compat.db_dir.as_deref(), expected.to_str());
        assert!(cfg.compat.resolved_db().is_some());

        fs::write(
            dir.path().join("lookapqc.toml"),
            "[compat]\ndb_dir = \"missing\"\n",
        )
        .unwrap();
        assert!(
            LookapqcConfig::load_and_merge(dir.path(), None, &CliOverrides::default()).is_err()
        );
    }

    #[test]
    fn invalid_toml_returns_config_parse_error() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("bad.toml");
        fs::write(&cfg_path, "[policy\nprofile = \"broken\"").unwrap();

        let err =
            LookapqcConfig::load_and_merge(dir.path(), Some(&cfg_path), &CliOverrides::default())
                .unwrap_err();
        assert!(matches!(err, CoreError::ConfigParseError { .. }));
    }
}
