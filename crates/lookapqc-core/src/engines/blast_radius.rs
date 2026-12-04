use crate::config::LookapqcConfig;
use crate::extractors::nginx::effective_nginx_header_limit;
use crate::model::{
    ArtifactHint, CryptoPurpose, FactStore, Finding, Language, ProxyDirective, ProxySystem,
    ReadinessStatus, RuntimeKind, Severity, SizeBudget, SizeBudgetKind, SizeBudgetStatus,
    SourceSpan, TargetDsa, ThreatClass,
};

pub const CLIENT_HELLO_X25519_MLKEM768_BYTES: usize = 1_620;
pub const IPV4_TCP_MSS_BYTES: usize = 1_460;
pub const TCP_IW10_BYTES: usize = 14_600;
pub const NODE_DEFAULT_HEADER_BYTES: usize = 16_384;

#[derive(Debug, Clone, Copy)]
pub struct DsaSizeProfile {
    pub sig_bytes: usize,
    pub jwt_bytes: usize,
    pub pem_pk_bytes: usize,
    pub der_bytes: usize,
}

impl DsaSizeProfile {
    pub fn for_target(target: TargetDsa) -> Self {
        match target {
            TargetDsa::MlDsa44 => Self {
                sig_bytes: 2_420,
                jwt_bytes: 3_550,
                pem_pk_bytes: 1_850,
                der_bytes: 4_200,
            },
            TargetDsa::MlDsa65 => Self {
                sig_bytes: 3_309,
                jwt_bytes: 4_750,
                pem_pk_bytes: 2_700,
                der_bytes: 5_800,
            },
            TargetDsa::MlDsa87 => Self {
                sig_bytes: 4_627,
                jwt_bytes: 6_500,
                pem_pk_bytes: 3_550,
                der_bytes: 7_800,
            },
        }
    }
}

pub fn evaluate(store: &FactStore, config: &LookapqcConfig) -> Vec<Finding> {
    let mut findings = Vec::new();
    let sizes = DsaSizeProfile::for_target(config.policy.target_dsa);

    check_client_hello_mtu_mss(store, config, &mut findings);
    check_x509_chain_iw10(store, config.policy.target_dsa, sizes, &mut findings);
    check_http_jwt_header_budget(store, config, sizes, &mut findings);
    check_schema_columns(store, config.policy.target_dsa, sizes, &mut findings);

    findings
}

fn check_client_hello_mtu_mss(
    store: &FactStore,
    config: &LookapqcConfig,
    findings: &mut Vec<Finding>,
) {
    let mut tls_spans: Vec<SourceSpan> = Vec::new();
    for p in &store.proxies {
        if p.system == ProxySystem::Nginx
            && matches!(
                p.directive,
                ProxyDirective::SslProtocols | ProxyDirective::SslEcdhCurve
            )
        {
            tls_spans.push(p.span.clone());
        }
    }
    for c in &store.cryptos {
        if !c.is_obsolete_draft && c.purpose == CryptoPurpose::KeyExchange {
            tls_spans.push(c.span.clone());
        }
    }
    tls_spans.sort();
    tls_spans.dedup();

    let Some(primary) = tls_spans.first().cloned() else {
        return;
    };
    let related = tls_spans.into_iter().skip(1).collect();

    let (kind, limit_bytes, label) = if CLIENT_HELLO_X25519_MLKEM768_BYTES > config.network.mtu {
        (
            SizeBudgetKind::TlsClientHelloMtu,
            config.network.mtu,
            format!("Ethernet/VPN MTU ({} B)", config.network.mtu),
        )
    } else {
        (
            SizeBudgetKind::TlsClientHelloMss,
            IPV4_TCP_MSS_BYTES,
            format!("IPv4 TCP MSS ({IPV4_TCP_MSS_BYTES} B)"),
        )
    };

    let budget = make_budget(kind, CLIENT_HELLO_X25519_MLKEM768_BYTES, limit_bytes);
    if budget.status != SizeBudgetStatus::SizeOk {
        findings.push(Finding {
            id: String::new(),
            rule: "LPQC009".to_string(),
            severity: Severity::Medium,
            threat_class: ThreatClass::HndlConfidentiality,
            readiness: ReadinessStatus::ReadyByDefault,
            primary,
            related,
            current_alg: "TLS ClientHello".to_string(),
            target_alg: "X25519MLKEM768".to_string(),
            size_budget: Some(budget),
            safe_to_codemod: false,
            mosca_urgent: false,
            action: format!(
                "Projected X25519MLKEM768 ClientHello ({CLIENT_HELLO_X25519_MLKEM768_BYTES} B) exceeds {label}; validate middlebox/WAF packet reassembly in staging."
            ),
        });
    }
}

fn check_x509_chain_iw10(
    store: &FactStore,
    target_dsa: TargetDsa,
    sizes: DsaSizeProfile,
    findings: &mut Vec<Finding>,
) {
    for cert in &store.certs {
        if cert.chain_length == 0 {
            continue;
        }
        let projected = (cert.chain_length as usize).saturating_mul(sizes.der_bytes);
        let budget = make_budget(SizeBudgetKind::X509ChainIw10, projected, TCP_IW10_BYTES);
        if budget.status == SizeBudgetStatus::SizeOk {
            continue;
        }
        let severity = if budget.status == SizeBudgetStatus::SizeOverflow {
            Severity::High
        } else {
            Severity::Medium
        };
        findings.push(Finding {
            id: String::new(),
            rule: "LPQC010".to_string(),
            severity,
            threat_class: ThreatClass::ForgeLaterLongLived,
            readiness: ReadinessStatus::ExternalBlocker,
            primary: cert.span.clone(),
            related: vec![],
            current_alg: format!("{}-cert chain", cert.chain_length),
            target_alg: target_dsa.as_str().to_string(),
            size_budget: Some(budget),
            safe_to_codemod: false,
            mosca_urgent: false,
            action: format!(
                "Projected {}-cert {} chain ({projected} B) approaches/exceeds TCP IW10 ({TCP_IW10_BYTES} B); minimize intermediate certs or expect extra handshake RTT.",
                cert.chain_length,
                target_dsa.as_str()
            ),
        });
    }
}

fn check_http_jwt_header_budget(
    store: &FactStore,
    config: &LookapqcConfig,
    sizes: DsaSizeProfile,
    findings: &mut Vec<Finding>,
) {
    let jwt_facts: Vec<_> = store
        .cryptos
        .iter()
        .filter(|c| c.purpose == CryptoPurpose::SignatureEphemeralToken && !c.is_obsolete_draft)
        .collect();
    if jwt_facts.is_empty() {
        return;
    }

    let nginx_limit =
        effective_nginx_header_limit(&store.proxies, config.network.default_nginx_header_limit);
    let has_node_jwt = jwt_facts
        .iter()
        .any(|c| matches!(c.language, Language::TypeScript | Language::JavaScript))
        || store
            .runtimes
            .iter()
            .any(|r| r.kind == RuntimeKind::NodeRuntime);

    let (limit_bytes, mut related_spans) = if let Some(limit) = nginx_limit {
        let proxy_spans: Vec<SourceSpan> = store
            .proxies
            .iter()
            .filter(|p| {
                p.system == ProxySystem::Nginx
                    && (p.directive == ProxyDirective::LargeClientHeaderBuffers
                        || p.directive == ProxyDirective::ClientHeaderBufferSize)
            })
            .map(|p| p.span.clone())
            .collect();
        (limit, proxy_spans)
    } else if has_node_jwt {
        (NODE_DEFAULT_HEADER_BYTES, vec![])
    } else {
        return;
    };

    let projected = 7 + sizes.jwt_bytes; // `Bearer ` + compact JWT
    let budget = make_budget(SizeBudgetKind::HttpHeader, projected, limit_bytes);
    if budget.status == SizeBudgetStatus::SizeOk {
        return;
    }

    // Link schema token overflow spans if present.
    for schema in &store.schemas {
        if matches!(
            schema.artifact_hint,
            ArtifactHint::Token | ArtifactHint::Signature
        ) {
            related_spans.push(schema.span.clone());
        }
    }

    let primary = jwt_facts[0].span.clone();
    for extra in jwt_facts.iter().skip(1) {
        related_spans.push(extra.span.clone());
    }

    let severity = if budget.status == SizeBudgetStatus::SizeOverflow {
        Severity::Critical
    } else {
        Severity::Medium
    };

    findings.push(Finding {
        id: String::new(),
        rule: "LPQC011".to_string(),
        severity,
        threat_class: ThreatClass::ForgeLaterEphemeral,
        readiness: ReadinessStatus::ExternalBlocker,
        primary,
        related: related_spans,
        current_alg: jwt_facts[0].algorithm.clone(),
        target_alg: config.policy.target_dsa.as_str().to_string(),
        size_budget: Some(budget),
        safe_to_codemod: false,
        mosca_urgent: false,
        action: format!(
            "Raise proxy/server HTTP header buffer (e.g. Nginx large_client_header_buffers above {projected} B) before adopting {} JWTs.",
            config.policy.target_dsa.as_str()
        ),
    });
}

fn check_schema_columns(
    store: &FactStore,
    target_dsa: TargetDsa,
    sizes: DsaSizeProfile,
    findings: &mut Vec<Finding>,
) {
    for schema in &store.schemas {
        let Some(limit) = schema.max_length else {
            continue;
        };

        let projected = match schema.artifact_hint {
            ArtifactHint::Token => sizes.jwt_bytes,
            ArtifactHint::Signature => sizes.sig_bytes.div_ceil(3) * 4,
            ArtifactHint::PublicKey => sizes.pem_pk_bytes,
            ArtifactHint::Certificate => sizes.der_bytes.div_ceil(3) * 4 + 64,
        };

        let budget = make_budget(SizeBudgetKind::SchemaColumn, projected, limit);
        if budget.status == SizeBudgetStatus::SizeOk {
            continue;
        }

        let mut related = Vec::new();
        match schema.artifact_hint {
            ArtifactHint::Token | ArtifactHint::Signature => {
                for c in &store.cryptos {
                    if c.purpose == CryptoPurpose::SignatureEphemeralToken {
                        related.push(c.span.clone());
                    }
                }
            }
            ArtifactHint::PublicKey | ArtifactHint::Certificate => {
                for cert in &store.certs {
                    related.push(cert.span.clone());
                }
            }
        }

        let threat_class = match schema.artifact_hint {
            ArtifactHint::Token | ArtifactHint::Signature => ThreatClass::ForgeLaterEphemeral,
            ArtifactHint::PublicKey | ArtifactHint::Certificate => ThreatClass::ForgeLaterLongLived,
        };

        let severity = if budget.status == SizeBudgetStatus::SizeOverflow {
            Severity::Critical
        } else {
            Severity::Medium
        };

        findings.push(Finding {
            id: String::new(),
            rule: "LPQC012".to_string(),
            severity,
            threat_class,
            readiness: ReadinessStatus::ExternalBlocker,
            primary: schema.span.clone(),
            related,
            current_alg: format!("{}.{} ({})", schema.table_name, schema.column_name, schema.declared_type),
            target_alg: target_dsa.as_str().to_string(),
            size_budget: Some(budget),
            safe_to_codemod: false,
            mosca_urgent: false,
            action: format!(
                "Migrate `{}.{}` from {} to TEXT/unbounded column before storing {} payloads (~{} chars).",
                schema.table_name,
                schema.column_name,
                schema.declared_type,
                target_dsa.as_str(),
                projected
            ),
        });
    }
}

pub fn make_budget(kind: SizeBudgetKind, projected_bytes: usize, limit_bytes: usize) -> SizeBudget {
    let raw_ratio = if limit_bytes == 0 {
        f64::INFINITY
    } else {
        projected_bytes as f64 / limit_bytes as f64
    };
    let ratio = if raw_ratio.is_finite() {
        (raw_ratio * 100.0).round() / 100.0
    } else {
        999.99
    };

    let status = if projected_bytes > limit_bytes {
        SizeBudgetStatus::SizeOverflow
    } else if projected_bytes.saturating_mul(10) > limit_bytes.saturating_mul(7) {
        SizeBudgetStatus::SizeTight
    } else {
        SizeBudgetStatus::SizeOk
    };

    SizeBudget {
        kind,
        projected_bytes,
        limit_bytes,
        ratio,
        status,
    }
}
