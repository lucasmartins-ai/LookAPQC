use serde::Serialize;

use crate::error::CoreError;
use crate::model::{Report, Severity, SourceSpan};

#[derive(Serialize)]
struct SarifLog {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: Vec<SarifRun>,
}

#[derive(Serialize)]
struct SarifRun {
    tool: SarifTool,
    results: Vec<SarifResult>,
    properties: SarifRunProperties,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRunProperties {
    compat_db_version: String,
    compat_db_overridden: bool,
}

#[derive(Serialize)]
struct SarifTool {
    driver: SarifDriver,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifDriver {
    name: &'static str,
    version: &'static str,
    information_uri: &'static str,
    rules: Vec<SarifRule>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRule {
    id: &'static str,
    name: &'static str,
    short_description: SarifMessage,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult {
    rule_id: String,
    level: &'static str,
    message: SarifMessage,
    locations: Vec<SarifLocation>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    related_locations: Vec<SarifRelatedLocation>,
}

#[derive(Serialize)]
struct SarifMessage {
    text: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifLocation {
    physical_location: SarifPhysicalLocation,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRelatedLocation {
    id: usize,
    physical_location: SarifPhysicalLocation,
    message: SarifMessage,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifPhysicalLocation {
    artifact_location: SarifArtifactLocation,
    region: SarifRegion,
}

#[derive(Serialize)]
struct SarifArtifactLocation {
    uri: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRegion {
    start_line: u32,
    start_column: u32,
    end_line: u32,
    end_column: u32,
}

pub fn render(report: &Report) -> Result<String, CoreError> {
    let results = report
        .findings
        .iter()
        .map(|f| {
            let level = match f.severity {
                Severity::Critical | Severity::High => "error",
                Severity::Medium => "warning",
                Severity::Low => "note",
            };
            let related_locations = f
                .related
                .iter()
                .enumerate()
                .map(|(i, span)| SarifRelatedLocation {
                    id: i + 1,
                    physical_location: to_physical_location(span),
                    message: SarifMessage {
                        text: format!("Correlated evidence at {}", span.compact_ref()),
                    },
                })
                .collect();

            SarifResult {
                rule_id: f.rule.clone(),
                level,
                message: SarifMessage {
                    text: format!(
                        "{} ({} -> {}): {}",
                        f.readiness.as_str(),
                        f.current_alg,
                        f.target_alg,
                        f.action
                    ),
                },
                locations: vec![SarifLocation {
                    physical_location: to_physical_location(&f.primary),
                }],
                related_locations,
            }
        })
        .collect();

    let log = SarifLog {
        schema: "https://json.schemastore.org/sarif-2.1.0.json",
        version: "2.1.0",
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "lookapqc",
                    version: env!("CARGO_PKG_VERSION"),
                    information_uri: "https://github.com/lucasmartins-ai/LookAPQC",
                    rules: rule_catalog(),
                },
            },
            results,
            properties: SarifRunProperties {
                compat_db_version: report.compat_db_version.clone(),
                compat_db_overridden: report.compat_db_overridden,
            },
        }],
    };

    serde_json::to_string_pretty(&log).map_err(|err| CoreError::IoError {
        path: std::path::PathBuf::from("lookapqc.sarif"),
        source: std::io::Error::other(err.to_string()),
    })
}

fn to_physical_location(span: &SourceSpan) -> SarifPhysicalLocation {
    SarifPhysicalLocation {
        artifact_location: SarifArtifactLocation {
            uri: span.path.clone(),
        },
        region: SarifRegion {
            start_line: span.start_line.max(1),
            start_column: span.start_col.max(1),
            end_line: span.end_line.max(span.start_line.max(1)),
            end_column: span.end_col.max(1),
        },
    }
}

fn rule_catalog() -> Vec<SarifRule> {
    let entries: &[(&str, &str, &str)] = &[
        (
            "LPQC001",
            "obsolete-draft-algorithm",
            "Pre-standard NIST round-3/draft PQC algorithm identifier detected.",
        ),
        (
            "LPQC002",
            "legacy-protocol-or-weak-key",
            "Deprecated TLS < 1.2 protocol, RSA < 2048-bit key, DSA key, or SHA-1 signature.",
        ),
        (
            "LPQC003",
            "tls-kex-blocked-by-pin",
            "Explicit classical curve or TLS pin blocks PQC default on verified compatible runtime.",
        ),
        (
            "LPQC004",
            "tls-kex-blocked-by-runtime",
            "Legacy OS/OpenSSL/Go runtime blocks hybrid PQC key exchange until upgraded.",
        ),
        (
            "LPQC005",
            "ssh-kex-blocked-by-pin",
            "sshd_config pins classical KexAlgorithms overriding OpenSSH PQC default.",
        ),
        (
            "LPQC006",
            "tls-kex-unknown-runtime",
            "Classical TLS config or pin found without detectable runtime baseline.",
        ),
        (
            "LPQC007",
            "ephemeral-jwt-external-blocker",
            "Application JWT SDK lacks RFC 9964 ML-DSA support in current dependency version.",
        ),
        (
            "LPQC008",
            "long-lived-signature-classical",
            "Classical asymmetric signing or certificate material requires PKI/CA migration.",
        ),
        (
            "LPQC009",
            "client-hello-mtu-mss-overflow",
            "Advisory: projected X25519MLKEM768 ClientHello spans more than one IPv4 TCP segment or configured MTU; verify middlebox reassembly in staging.",
        ),
        (
            "LPQC010",
            "x509-chain-iw10-budget",
            "Advisory: projected PQC server first flight (certificate chain, ServerHello, CertificateVerify) approaches or exceeds TCP Initial Window 10, costing an extra round trip.",
        ),
        (
            "LPQC011",
            "http-header-jwt-buffer-budget",
            "Projected Bearer PQC JWT exceeds or approaches proxy/server HTTP header buffer limit.",
        ),
        (
            "LPQC012",
            "schema-column-size-overflow",
            "Database or ORM column max length is smaller than projected PQC artifact size.",
        ),
        (
            "LPQC013",
            "browser-cookie-jwt-overflow",
            "Projected PQC JWT Set-Cookie exceeds or approaches the 4,096 B RFC 6265 browser cookie limit.",
        ),
    ];

    entries
        .iter()
        .map(|&(id, name, desc)| SarifRule {
            id,
            name,
            short_description: SarifMessage {
                text: desc.to_string(),
            },
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::LookapqcConfig;
    use crate::engines::correlate;
    use crate::model::{
        ArtifactConfidence, ArtifactHint, ColumnStorage, CryptoFact, CryptoPurpose, FactStore,
        Language, ProxyDirective, ProxyFact, ProxySystem, RuntimeConfidence, RuntimeFact,
        RuntimeKind, SchemaFact, SchemaSource,
    };
    use crate::renderers::{OutputFormat, render as render_fmt};

    fn sample_report() -> Report {
        let mut store = FactStore::default();
        store.runtimes.push(RuntimeFact {
            kind: RuntimeKind::OsBaseImage,
            name: "alpine:3.22".into(),
            version_raw: "alpine:3.22".into(),
            confidence: RuntimeConfidence::InferredFromBaseImage,
            is_final_stage: true,
            stage_index: 1,
            span: SourceSpan::new("Dockerfile", 1, 1, 1, 16),
        });
        store.proxies.push(ProxyFact {
            system: ProxySystem::Nginx,
            scope_path: vec!["http".into()],
            directive: ProxyDirective::SslEcdhCurve,
            values: vec!["prime256v1".into()],
            effective_header_limit_bytes: None,
            span: SourceSpan::new("nginx.conf", 4, 4, 1, 25),
        });
        store.proxies.push(ProxyFact {
            system: ProxySystem::Nginx,
            scope_path: vec!["http".into()],
            directive: ProxyDirective::LargeClientHeaderBuffers,
            values: vec!["4".into(), "4k".into()],
            effective_header_limit_bytes: Some(4096),
            span: SourceSpan::new("nginx.conf", 5, 5, 1, 32),
        });
        store.cryptos.push(CryptoFact {
            language: Language::TypeScript,
            library: "jsonwebtoken".into(),
            api_symbol: "jwt.sign".into(),
            algorithm: "RS256".into(),
            purpose: CryptoPurpose::SignatureEphemeralToken,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            enclosing_symbol: None,
            span: SourceSpan::new("src/auth.ts", 14, 14, 1, 20),
        });
        store.schemas.push(SchemaFact {
            source: SchemaSource::Prisma,
            table_name: "Session".into(),
            column_name: "accessToken".into(),
            artifact_hint: ArtifactHint::Token,
            confidence: ArtifactConfidence::High,
            storage: ColumnStorage::Text,
            declared_type: "@db.VarChar(512)".into(),
            max_length: Some(512),
            span: SourceSpan::new("prisma/schema.prisma", 19, 19, 1, 30),
        });
        correlate(
            &store,
            &LookapqcConfig::default(),
            &crate::compat::CompatDb::load_embedded().unwrap(),
            None,
        )
        .unwrap()
    }

    #[test]
    fn renders_all_four_contracts_deterministically() {
        let report = sample_report();

        let cdx1 = render_fmt(&report, OutputFormat::Cyclonedx, true).unwrap();
        let cdx2 = render_fmt(&report, OutputFormat::Cyclonedx, true).unwrap();
        assert_eq!(cdx1, cdx2);
        let cdx_json: serde_json::Value = serde_json::from_str(&cdx1).unwrap();
        assert_eq!(cdx_json["bomFormat"], "CycloneDX");
        assert_eq!(cdx_json["specVersion"], "1.7");
        assert!(
            cdx_json["serialNumber"]
                .as_str()
                .unwrap()
                .starts_with("urn:uuid:")
        );
        assert!(cdx_json["metadata"].get("timestamp").is_none());

        let aj = render_fmt(&report, OutputFormat::AgentJson, true).unwrap();
        let aj_json: serde_json::Value = serde_json::from_str(&aj).unwrap();
        assert_eq!(aj_json["schema_version"], "1.1");
        assert!(!aj_json["findings"].as_array().unwrap().is_empty());

        let sarif_out = render_fmt(&report, OutputFormat::Sarif, true).unwrap();
        let sarif_json: serde_json::Value = serde_json::from_str(&sarif_out).unwrap();
        assert_eq!(sarif_json["version"], "2.1.0");
        assert_eq!(
            sarif_json["runs"][0]["tool"]["driver"]["rules"]
                .as_array()
                .unwrap()
                .len(),
            13
        );

        let term_no_color = render_fmt(&report, OutputFormat::Terminal, true).unwrap();
        assert!(!term_no_color.contains("\x1b["));
        assert!(term_no_color.contains("[1/4] Readiness Summary"));
        assert!(term_no_color.contains("[safe_to_codemod]"));
    }
}
