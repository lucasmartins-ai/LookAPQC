use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::CoreError;
use crate::model::{Finding, ReadinessStatus, Report, ThreatClass};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CycloneDxBom {
    bom_format: &'static str,
    spec_version: &'static str,
    serial_number: String,
    version: u32,
    metadata: CycloneDxMetadata,
    components: Vec<CycloneDxComponent>,
}

#[derive(Serialize)]
struct CycloneDxMetadata {
    #[serde(skip_serializing_if = "Option::is_none")]
    timestamp: Option<String>,
    tools: CycloneDxTools,
    properties: Vec<CycloneDxProperty>,
}

#[derive(Serialize)]
struct CycloneDxTools {
    components: Vec<CycloneDxToolComponent>,
}

#[derive(Serialize)]
struct CycloneDxToolComponent {
    #[serde(rename = "type")]
    kind: &'static str,
    name: &'static str,
    version: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CycloneDxComponent {
    #[serde(rename = "type")]
    kind: &'static str,
    #[serde(rename = "bom-ref")]
    bom_ref: String,
    name: String,
    crypto_properties: CryptoProperties,
    evidence: CycloneDxEvidence,
    properties: Vec<CycloneDxProperty>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CryptoProperties {
    asset_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    oid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    algorithm_properties: Option<AlgorithmProperties>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AlgorithmProperties {
    #[serde(skip_serializing_if = "Option::is_none")]
    primitive: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    parameter_set_identifier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    nist_quantum_security_level: Option<u8>,
}

#[derive(Serialize)]
struct CycloneDxEvidence {
    occurrences: Vec<CycloneDxOccurrence>,
}

#[derive(Serialize)]
struct CycloneDxOccurrence {
    location: String,
    line: u32,
}

#[derive(Serialize)]
struct CycloneDxProperty {
    name: &'static str,
    value: String,
}

pub fn render(report: &Report) -> Result<String, CoreError> {
    let mut components = Vec::new();

    for asset in &report.assets {
        let alg_props = if asset.primitive.is_some()
            || asset.parameter_set.is_some()
            || asset.nist_quantum_level.is_some()
        {
            Some(AlgorithmProperties {
                primitive: asset.primitive.clone(),
                parameter_set_identifier: asset.parameter_set.clone(),
                nist_quantum_security_level: asset.nist_quantum_level,
            })
        } else {
            None
        };

        components.push(CycloneDxComponent {
            kind: "cryptographic-asset",
            bom_ref: asset.bom_ref.clone(),
            name: asset.name.clone(),
            crypto_properties: CryptoProperties {
                asset_type: asset.asset_type.clone(),
                oid: asset.oid.clone(),
                algorithm_properties: alg_props,
            },
            evidence: CycloneDxEvidence {
                occurrences: vec![CycloneDxOccurrence {
                    location: asset.span.path.clone(),
                    line: asset.span.start_line,
                }],
            },
            properties: vec![
                CycloneDxProperty {
                    name: "lookapqc:readiness",
                    value: asset.readiness.as_str().to_string(),
                },
                CycloneDxProperty {
                    name: "lookapqc:threat_class",
                    value: asset.threat_class.as_str().to_string(),
                },
                CycloneDxProperty {
                    name: "lookapqc:policy_status",
                    value: asset.policy_status.clone(),
                },
                CycloneDxProperty {
                    name: "lookapqc:safe_to_codemod",
                    value: asset.safe_to_codemod.to_string(),
                },
            ],
        });
    }

    for f in &report.findings {
        components.push(finding_to_component(f));
    }

    let serial_number = deterministic_serial_number(report, &components)?;

    let bom = CycloneDxBom {
        bom_format: "CycloneDX",
        spec_version: report.cbom_spec.as_str(),
        serial_number,
        version: 1,
        metadata: CycloneDxMetadata {
            timestamp: report.timestamp.clone(),
            tools: CycloneDxTools {
                components: vec![CycloneDxToolComponent {
                    kind: "application",
                    name: "lookapqc",
                    version: env!("CARGO_PKG_VERSION"),
                }],
            },
            properties: vec![
                CycloneDxProperty {
                    name: "lookapqc:compat_db_version",
                    value: report.compat_db_version.clone(),
                },
                CycloneDxProperty {
                    name: "lookapqc:compat_db_overridden",
                    value: report.compat_db_overridden.to_string(),
                },
            ],
        },
        components,
    };

    serde_json::to_string_pretty(&bom).map_err(|err| CoreError::IoError {
        path: std::path::PathBuf::from("cyclonedx.json"),
        source: std::io::Error::other(err.to_string()),
    })
}

fn finding_to_component(f: &Finding) -> CycloneDxComponent {
    let (asset_type, primitive) = match f.threat_class {
        ThreatClass::HndlConfidentiality => ("algorithm", Some("key-agree")),
        ThreatClass::ForgeLaterLongLived | ThreatClass::ForgeLaterEphemeral => {
            ("algorithm", Some("signature"))
        }
        ThreatClass::HygieneObsolete => ("algorithm", Some("other")),
    };

    let policy_status = match f.readiness {
        ReadinessStatus::QuantumSafe | ReadinessStatus::ReadyByDefault => "compliant",
        _ => "non_compliant",
    };

    let mut occurrences = vec![CycloneDxOccurrence {
        location: f.primary.path.clone(),
        line: f.primary.start_line,
    }];
    for rel in &f.related {
        occurrences.push(CycloneDxOccurrence {
            location: rel.path.clone(),
            line: rel.start_line,
        });
    }

    CycloneDxComponent {
        kind: "cryptographic-asset",
        bom_ref: format!("crypto/finding/{}", f.id),
        name: f.current_alg.clone(),
        crypto_properties: CryptoProperties {
            asset_type: asset_type.to_string(),
            oid: None,
            algorithm_properties: Some(AlgorithmProperties {
                primitive: primitive.map(str::to_string),
                parameter_set_identifier: Some(f.current_alg.clone()),
                nist_quantum_security_level: Some(0),
            }),
        },
        evidence: CycloneDxEvidence { occurrences },
        properties: vec![
            CycloneDxProperty {
                name: "lookapqc:rule",
                value: f.rule.clone(),
            },
            CycloneDxProperty {
                name: "lookapqc:readiness",
                value: f.readiness.as_str().to_string(),
            },
            CycloneDxProperty {
                name: "lookapqc:threat_class",
                value: f.threat_class.as_str().to_string(),
            },
            CycloneDxProperty {
                name: "lookapqc:policy_status",
                value: policy_status.to_string(),
            },
            CycloneDxProperty {
                name: "lookapqc:safe_to_codemod",
                value: f.safe_to_codemod.to_string(),
            },
        ],
    }
}

fn deterministic_serial_number(
    report: &Report,
    components: &[CycloneDxComponent],
) -> Result<String, CoreError> {
    let canonical_payload = serde_json::to_vec(&(
        report.policy,
        report.target_dsa,
        report.cbom_spec,
        components,
    ))
    .map_err(|err| CoreError::IoError {
        path: std::path::PathBuf::from("cyclonedx.json"),
        source: std::io::Error::other(err.to_string()),
    })?;
    let digest = Sha256::digest(&canonical_payload);
    let uuid = Uuid::new_v5(&Uuid::NAMESPACE_URL, &digest);
    Ok(format!("urn:uuid:{uuid}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::LookapqcConfig;
    use crate::engines::correlate;
    use crate::model::{CbomSpecVersion, FactStore};

    #[test]
    fn emits_configurable_spec_version_with_distinct_deterministic_serial() {
        let mut cfg16 = LookapqcConfig::default();
        cfg16.policy.cbom_spec = CbomSpecVersion::V1_6;
        let rep16 = correlate(
            &FactStore::default(),
            &cfg16,
            &crate::compat::CompatDb::load_embedded().unwrap(),
            None,
        )
        .unwrap();
        let json16: serde_json::Value = serde_json::from_str(&render(&rep16).unwrap()).unwrap();

        let rep17 = correlate(
            &FactStore::default(),
            &LookapqcConfig::default(),
            &crate::compat::CompatDb::load_embedded().unwrap(),
            None,
        )
        .unwrap();
        let json17: serde_json::Value = serde_json::from_str(&render(&rep17).unwrap()).unwrap();

        assert_eq!(json16["specVersion"], "1.6");
        assert_eq!(json17["specVersion"], "1.7");
        assert_ne!(json16["serialNumber"], json17["serialNumber"]);

        let mut hndl_store = FactStore::default();
        hndl_store.proxies.push(crate::model::ProxyFact {
            system: crate::model::ProxySystem::Nginx,
            scope_path: vec!["http".into()],
            directive: crate::model::ProxyDirective::SslEcdhCurve,
            values: vec!["prime256v1".into()],
            effective_header_limit_bytes: None,
            span: crate::model::SourceSpan::new("nginx.conf", 2, 2, 1, 20),
        });
        let hndl16 = correlate(
            &hndl_store,
            &cfg16,
            &crate::compat::CompatDb::load_embedded().unwrap(),
            None,
        )
        .unwrap();
        let hndl_json: serde_json::Value = serde_json::from_str(&render(&hndl16).unwrap()).unwrap();
        assert_eq!(
            hndl_json["components"][0]["cryptoProperties"]["algorithmProperties"]["primitive"],
            "key-agree"
        );
    }
}
