use globset::Glob;

use crate::config::LookapqcConfig;
use crate::error::CoreError;
use crate::model::{
    AssetRecord, FactStore, Finding, PolicyProfile, ReadinessStatus, Report, ReportSummary,
    Severity, SizeBudgetStatus, ThreatClass,
};

pub fn finalize(
    store: &FactStore,
    mut findings: Vec<Finding>,
    assets: Vec<AssetRecord>,
    config: &LookapqcConfig,
    timestamp: Option<String>,
) -> Result<Report, CoreError> {
    let mut mosca_matchers = Vec::with_capacity(config.mosca.paths.len());
    for rule in &config.mosca.paths {
        let glob = Glob::new(&rule.glob).map_err(|source| CoreError::GlobCompileError {
            pattern: rule.glob.clone(),
            source,
        })?;
        mosca_matchers.push((glob.compile_matcher(), rule.data_retention_years));
    }

    for finding in &mut findings {
        // 1. Apply policy profile severity rules.
        match config.policy.profile {
            PolicyProfile::Ncsc2028 => {}
            PolicyProfile::Dora => {
                if matches!(
                    finding.readiness,
                    ReadinessStatus::BlockedByPin | ReadinessStatus::ExternalBlocker
                ) {
                    finding.severity = finding.severity.elevate();
                }
            }
            PolicyProfile::Nist8547 => {
                if finding.threat_class == ThreatClass::HndlConfidentiality
                    && finding.severity < Severity::High
                {
                    finding.severity = Severity::High;
                }
            }
        }

        // 2. Opt-in Mosca rule (`x + y > z`) strictly when `data_retention_years` is declared.
        if finding.threat_class == ThreatClass::HndlConfidentiality {
            let path_retention = mosca_matchers
                .iter()
                .find(|(m, _)| m.is_match(&finding.primary.path))
                .map(|(_, years)| *years);
            let effective_retention = path_retention.or(config.mosca.data_retention_years);

            if let Some(retention) = effective_retention
                && retention.saturating_add(config.mosca.migration_years)
                    > config.mosca.crqc_horizon_years
            {
                finding.mosca_urgent = true;
                finding.severity = Severity::Critical;
            }
        }
    }

    let mut report = Report {
        policy: config.policy.profile,
        target_dsa: config.policy.target_dsa,
        timestamp,
        summary: ReportSummary::default(),
        findings,
        assets,
        diagnostics: store.diagnostics.clone(),
    };

    report.sort_canonical();
    report.summary = build_summary(&report);
    Ok(report)
}

fn build_summary(report: &Report) -> ReportSummary {
    let mut summary = ReportSummary {
        diagnostics: report.diagnostics.len(),
        ..ReportSummary::default()
    };

    for asset in &report.assets {
        match asset.readiness {
            ReadinessStatus::QuantumSafe => summary.quantum_safe += 1,
            ReadinessStatus::ReadyByDefault => summary.ready_by_default += 1,
            _ => {}
        }
    }

    for finding in &report.findings {
        match finding.readiness {
            ReadinessStatus::QuantumSafe => {}
            ReadinessStatus::ReadyByDefault => {}
            ReadinessStatus::BlockedByPin => summary.blocked_by_pin += 1,
            ReadinessStatus::BlockedByRuntime => summary.blocked_by_runtime += 1,
            ReadinessStatus::ExternalBlocker => summary.external_blocker += 1,
            ReadinessStatus::ObsoleteDraft => summary.obsolete_draft += 1,
            ReadinessStatus::UnknownRuntime => summary.unknown_runtime += 1,
        }
        if finding
            .size_budget
            .as_ref()
            .is_some_and(|b| b.status == SizeBudgetStatus::SizeOverflow)
        {
            summary.size_overflows += 1;
        }
    }

    summary
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::MoscaPathRule;
    use crate::engines::correlate;
    use crate::model::{
        ArtifactHint, CertFact, CertKind, CryptoFact, CryptoPurpose, Language, ProxyDirective,
        ProxyFact, ProxySystem, RuntimeConfidence, RuntimeFact, RuntimeKind, SchemaFact,
        SchemaSource, SourceSpan,
    };

    #[test]
    fn safe_to_codemod_truth_table_respects_runtime_confirmation() {
        // 1. Alpine 3.22 + classical pin -> BlockedByPin, safe_to_codemod = true
        let mut modern_store = FactStore::default();
        modern_store.runtimes.push(RuntimeFact {
            kind: RuntimeKind::OsBaseImage,
            name: "alpine:3.22".into(),
            version_raw: "alpine:3.22".into(),
            confidence: RuntimeConfidence::InferredFromBaseImage,
            is_final_stage: true,
            span: SourceSpan::new("Dockerfile", 1, 1, 1, 16),
        });
        modern_store.proxies.push(ProxyFact {
            system: ProxySystem::Nginx,
            scope_path: vec!["http".into()],
            directive: ProxyDirective::SslEcdhCurve,
            values: vec!["prime256v1".into()],
            effective_header_limit_bytes: None,
            span: SourceSpan::new("nginx.conf", 4, 4, 1, 25),
        });

        let report = correlate(&modern_store, &LookapqcConfig::default(), None).unwrap();
        let f = report
            .findings
            .iter()
            .find(|f| f.rule == "LPQC003")
            .unwrap();
        assert_eq!(f.readiness, ReadinessStatus::BlockedByPin);
        assert!(f.safe_to_codemod);

        // 2. Bookworm + classical pin -> BlockedByRuntime, safe_to_codemod = false
        let mut legacy_store = modern_store.clone();
        legacy_store.runtimes[0].name = "debian:bookworm".into();
        let legacy_report = correlate(&legacy_store, &LookapqcConfig::default(), None).unwrap();
        let lf = legacy_report
            .findings
            .iter()
            .find(|f| f.rule == "LPQC004")
            .unwrap();
        assert_eq!(lf.readiness, ReadinessStatus::BlockedByRuntime);
        assert!(!lf.safe_to_codemod);

        // 3. No Dockerfile + classical pin -> UnknownRuntime, safe_to_codemod = false
        let unknown_store = FactStore {
            proxies: modern_store.proxies,
            ..Default::default()
        };
        let unknown_report = correlate(&unknown_store, &LookapqcConfig::default(), None).unwrap();
        let uf = unknown_report
            .findings
            .iter()
            .find(|f| f.rule == "LPQC006")
            .unwrap();
        assert_eq!(uf.readiness, ReadinessStatus::UnknownRuntime);
        assert!(!uf.safe_to_codemod);
    }

    #[test]
    fn blast_radius_computes_exact_overflows_and_tight_budgets() {
        let mut store = FactStore::default();
        store.proxies.push(ProxyFact {
            system: ProxySystem::Nginx,
            scope_path: vec!["http".into()],
            directive: ProxyDirective::LargeClientHeaderBuffers,
            values: vec!["4".into(), "4k".into()],
            effective_header_limit_bytes: Some(4096),
            span: SourceSpan::new("nginx.conf", 3, 3, 1, 30),
        });
        store.cryptos.push(CryptoFact {
            language: Language::TypeScript,
            library: "jsonwebtoken".into(),
            api_symbol: "jwt.sign".into(),
            algorithm: "RS256".into(),
            purpose: CryptoPurpose::SignatureEphemeralToken,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            span: SourceSpan::new("src/auth.ts", 10, 10, 1, 20),
        });
        store.schemas.push(SchemaFact {
            source: SchemaSource::Prisma,
            table_name: "Session".into(),
            column_name: "accessToken".into(),
            artifact_hint: ArtifactHint::Token,
            declared_type: "@db.VarChar(512)".into(),
            max_length: Some(512),
            span: SourceSpan::new("prisma/schema.prisma", 8, 8, 1, 20),
        });
        store.certs.push(CertFact {
            kind: CertKind::X509Certificate,
            subject_cn: Some("app.test".into()),
            public_key_alg: "RSA".into(),
            key_bits: Some(2048),
            signature_alg: Some("sha256WithRSAEncryption".into()),
            der_bytes: Some(900),
            chain_length: 3,
            not_after_epoch: None,
            span: SourceSpan::new("certs/bundle.pem", 1, 1, 1, 10),
        });

        let report = correlate(&store, &LookapqcConfig::default(), None).unwrap();
        let f11 = report
            .findings
            .iter()
            .find(|f| f.rule == "LPQC011")
            .unwrap();
        let b11 = f11.size_budget.as_ref().unwrap();
        assert_eq!(b11.projected_bytes, 4757);
        assert_eq!(b11.limit_bytes, 4096);
        assert_eq!(b11.status, SizeBudgetStatus::SizeOverflow);
        assert!((b11.ratio - 1.16).abs() < f64::EPSILON);

        let f12 = report
            .findings
            .iter()
            .find(|f| f.rule == "LPQC012")
            .unwrap();
        assert_eq!(
            f12.size_budget.as_ref().unwrap().status,
            SizeBudgetStatus::SizeOverflow
        );
        assert!(!f12.related.is_empty());

        let f10 = report
            .findings
            .iter()
            .find(|f| f.rule == "LPQC010")
            .unwrap();
        let b10 = f10.size_budget.as_ref().unwrap();
        assert_eq!(b10.projected_bytes, 17_400);
        assert_eq!(b10.status, SizeBudgetStatus::SizeOverflow);
    }

    #[test]
    fn opt_in_mosca_only_fires_when_data_retention_declared() {
        let mut store = FactStore::default();
        store.proxies.push(ProxyFact {
            system: ProxySystem::Nginx,
            scope_path: vec!["http".into()],
            directive: ProxyDirective::SslEcdhCurve,
            values: vec!["prime256v1".into()],
            effective_header_limit_bytes: None,
            span: SourceSpan::new("payments/nginx.conf", 2, 2, 1, 20),
        });

        let default_cfg = LookapqcConfig::default();
        let r_off = correlate(&store, &default_cfg, None).unwrap();
        assert!(!r_off.findings.iter().any(|f| f.mosca_urgent));

        let mut mosca_cfg = LookapqcConfig::default();
        mosca_cfg.mosca.paths.push(MoscaPathRule {
            glob: "payments/**".into(),
            data_retention_years: 10,
        });
        let r_on = correlate(&store, &mosca_cfg, None).unwrap();
        let f = r_on.findings.iter().find(|f| f.rule == "LPQC006").unwrap();
        assert!(f.mosca_urgent);
        assert_eq!(f.severity, Severity::Critical);
    }

    #[test]
    fn dora_elevates_external_blocker_and_pins() {
        let mut store = FactStore::default();
        store.cryptos.push(CryptoFact {
            language: Language::Python,
            library: "PyJWT".into(),
            api_symbol: "jwt.encode".into(),
            algorithm: "RS256".into(),
            purpose: CryptoPurpose::SignatureEphemeralToken,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            span: SourceSpan::new("app.py", 10, 10, 1, 20),
        });

        let mut cfg = LookapqcConfig::default();
        cfg.policy.profile = PolicyProfile::Dora;
        let report = correlate(&store, &cfg, None).unwrap();
        let f7 = report
            .findings
            .iter()
            .find(|f| f.rule == "LPQC007")
            .unwrap();
        assert_eq!(f7.severity, Severity::High);
    }
}
