use crate::config::LookapqcConfig;
use crate::extractors::nginx::effective_nginx_header_limit;
use crate::model::{
    ArtifactConfidence, ArtifactHint, ColumnStorage, CryptoPurpose, FactStore, Finding, Language,
    ProxyDirective, ProxySystem, ReadinessStatus, RuntimeKind, Severity, SizeBudget,
    SizeBudgetKind, SizeBudgetStatus, SourceSpan, TargetDsa, ThreatClass,
};

pub const CLIENT_HELLO_X25519_MLKEM768_BYTES: usize = 1_620;
pub const IPV4_TCP_MSS_BYTES: usize = 1_460;
pub const TCP_IW10_BYTES: usize = 14_600;
/// TLS 1.3 ServerHello carrying an X25519MLKEM768 key share (1,088 B ML-KEM-768 ciphertext
/// plus 32 B X25519 share and framing).
pub const SERVER_HELLO_MLKEM768_BYTES: usize = 1_200;
/// CertificateVerify framing around the signature (handshake header, scheme, length).
pub const CERTIFICATE_VERIFY_OVERHEAD_BYTES: usize = 8;
/// Cookie name and `=` allowance on top of the JWT value (RFC 6265 §6.1 counts name + value).
pub const COOKIE_NAME_ALLOWANCE_BYTES: usize = 32;
/// Minimum per-cookie size browsers must support (RFC 6265 §6.1); larger cookies are dropped.
pub const BROWSER_COOKIE_LIMIT_BYTES: usize = 4_096;
pub const NODE_DEFAULT_HEADER_BYTES: usize = 16_384;

#[derive(Debug, Clone, Copy)]
pub struct DsaSizeProfile {
    pub sig_bytes: usize,
    pub jwt_bytes: usize,
    pub pem_pk_bytes: usize,
    /// Raw SubjectPublicKeyInfo DER (public key + 22 B ASN.1 header), for binary columns.
    pub pk_der_bytes: usize,
    pub der_bytes: usize,
}

impl DsaSizeProfile {
    pub fn for_target(target: TargetDsa) -> Self {
        match target {
            TargetDsa::MlDsa44 => Self {
                sig_bytes: 2_420,
                jwt_bytes: 3_550,
                pem_pk_bytes: 1_850,
                pk_der_bytes: 1_334,
                der_bytes: 4_200,
            },
            TargetDsa::MlDsa65 => Self {
                sig_bytes: 3_309,
                jwt_bytes: 4_750,
                pem_pk_bytes: 2_700,
                pk_der_bytes: 1_974,
                der_bytes: 5_800,
            },
            TargetDsa::MlDsa87 => Self {
                sig_bytes: 4_627,
                jwt_bytes: 6_500,
                pem_pk_bytes: 3_550,
                pk_der_bytes: 2_614,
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
        if (matches!(
            p.system,
            ProxySystem::Nginx | ProxySystem::Envoy | ProxySystem::Caddy
        ) && matches!(
            p.directive,
            ProxyDirective::SslProtocols
                | ProxyDirective::SslEcdhCurve
                | ProxyDirective::EcdhCurves
                | ProxyDirective::TlsMinVersion
                | ProxyDirective::TlsMaxVersion
        )) {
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

    // A ClientHello larger than one segment is not a protocol failure: TCP segments it, and
    // QUIC spreads it over several Initial packets (RFC 9000 sets 1,200 B as the *minimum*
    // Initial datagram size, not a ceiling). The only risk is legacy middleboxes/DPI that
    // drop a fragmented ClientHello, so this is a staging advisory, never a blocker.
    // A ClientHello that fits in one segment (even tightly) is not reported at all.
    let budget = advisory_budget(kind, CLIENT_HELLO_X25519_MLKEM768_BYTES, limit_bytes);
    if budget.status == SizeBudgetStatus::SizeAdvisory {
        findings.push(Finding {
            id: String::new(),
            rule: "LPQC009".to_string(),
            severity: Severity::Low,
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
                "Projected X25519MLKEM768 ClientHello ({CLIENT_HELLO_X25519_MLKEM768_BYTES} B) spans more than one {label} segment; TCP/QUIC handle this natively, but verify that legacy middleboxes, WAFs, and DPI reassemble a fragmented ClientHello in staging."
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
        // The server's first flight under IW10 carries the served chain (leaf + intermediates,
        // never the root), the ServerHello with the ML-KEM-768 share, and CertificateVerify.
        let served_certs = cert.chain_length.saturating_sub(cert.chain_roots).max(1) as usize;
        let chain_bytes = served_certs.saturating_mul(sizes.der_bytes);
        let cert_verify_bytes = sizes.sig_bytes + CERTIFICATE_VERIFY_OVERHEAD_BYTES;
        let projected = chain_bytes + SERVER_HELLO_MLKEM768_BYTES + cert_verify_bytes;
        // An overflow costs one extra round trip; it does not break the handshake.
        let budget = advisory_budget(SizeBudgetKind::X509ChainIw10, projected, TCP_IW10_BYTES);
        if budget.status == SizeBudgetStatus::SizeOk {
            continue;
        }
        let root_note = if cert.chain_roots > 0 {
            format!(
                " The bundle also holds {} self-signed root(s), excluded here; do not serve them.",
                cert.chain_roots
            )
        } else {
            String::new()
        };
        findings.push(Finding {
            id: String::new(),
            rule: "LPQC010".to_string(),
            severity: Severity::Low,
            threat_class: ThreatClass::ForgeLaterLongLived,
            readiness: ReadinessStatus::ExternalBlocker,
            primary: cert.span.clone(),
            related: vec![],
            current_alg: format!("{served_certs}-cert chain"),
            target_alg: target_dsa.as_str().to_string(),
            size_budget: Some(budget),
            safe_to_codemod: false,
            mosca_urgent: false,
            action: format!(
                "Projected {} server first flight: {served_certs}-cert chain ({chain_bytes} B) + ServerHello ({SERVER_HELLO_MLKEM768_BYTES} B) + CertificateVerify ({cert_verify_bytes} B) = {projected} B vs TCP IW10 ({TCP_IW10_BYTES} B); beyond it the handshake needs an extra RTT. Trim intermediates or enable TLS certificate compression (RFC 8879).{root_note}",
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

    let envoy_headers: Vec<&crate::model::ProxyFact> = store
        .proxies
        .iter()
        .filter(|p| {
            p.system == ProxySystem::Envoy && p.directive == ProxyDirective::MaxRequestHeadersKb
        })
        .collect();
    let envoy_limit = envoy_headers
        .iter()
        .filter_map(|p| p.effective_header_limit_bytes)
        .min();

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
    } else if let Some(limit) = envoy_limit {
        let proxy_spans: Vec<SourceSpan> = envoy_headers.iter().map(|p| p.span.clone()).collect();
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

    // Link schema token columns; generic names (`token`, `sig`) without corroboration
    // are left out so they do not inflate the header finding's evidence.
    for schema in &store.schemas {
        if schema.confidence == ArtifactConfidence::High
            && matches!(
                schema.artifact_hint,
                ArtifactHint::Token | ArtifactHint::Signature
            )
        {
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

        // Text columns hold the encoded form (base64url JWS, PEM); binary columns hold
        // raw bytes, roughly a quarter smaller for signatures and keys.
        let projected = match (schema.storage, schema.artifact_hint) {
            (_, ArtifactHint::Token) => sizes.jwt_bytes,
            (ColumnStorage::Text, ArtifactHint::Signature) => sizes.sig_bytes.div_ceil(3) * 4,
            (ColumnStorage::Binary, ArtifactHint::Signature) => sizes.sig_bytes,
            (ColumnStorage::Text, ArtifactHint::PublicKey) => sizes.pem_pk_bytes,
            (ColumnStorage::Binary, ArtifactHint::PublicKey) => sizes.pk_der_bytes,
            (ColumnStorage::Text, ArtifactHint::Certificate) => {
                sizes.der_bytes.div_ceil(3) * 4 + 64
            }
            (ColumnStorage::Binary, ArtifactHint::Certificate) => sizes.der_bytes,
        };

        let ambiguous = schema.confidence == ArtifactConfidence::Ambiguous;
        let mut budget = make_budget(SizeBudgetKind::SchemaColumn, projected, limit);
        if budget.status == SizeBudgetStatus::SizeOk {
            continue;
        }
        // A generic column name (`token`, `sig`, `cert`) may hold an opaque value that never
        // grows: report it, but never as a blocker.
        if ambiguous && budget.status == SizeBudgetStatus::SizeOverflow {
            budget.status = SizeBudgetStatus::SizeAdvisory;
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

        let severity = match (budget.status, ambiguous) {
            (SizeBudgetStatus::SizeOverflow, _) => Severity::Critical,
            (SizeBudgetStatus::SizeAdvisory, _) => Severity::Medium,
            (_, true) => Severity::Low,
            (_, false) => Severity::Medium,
        };
        let artifact = match schema.artifact_hint {
            ArtifactHint::Token => "signed JWT",
            ArtifactHint::Signature => "signature",
            ArtifactHint::PublicKey => "public key",
            ArtifactHint::Certificate => "certificate",
        };
        let confirm_note = if ambiguous {
            format!(
                " The column name is generic: confirm it stores a {artifact} (not an opaque random value) before migrating."
            )
        } else {
            String::new()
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
                "Migrate `{}.{}` from {} to an unbounded {} column before storing {} payloads (~{} {}).{}",
                schema.table_name,
                schema.column_name,
                schema.declared_type,
                match schema.storage {
                    ColumnStorage::Text => "TEXT",
                    ColumnStorage::Binary => "BYTEA/BLOB",
                },
                target_dsa.as_str(),
                projected,
                match schema.storage {
                    ColumnStorage::Text => "chars",
                    ColumnStorage::Binary => "bytes",
                },
                confirm_note
            ),
        });
    }
}

/// Like `make_budget`, but an exceeded limit is reported as `SizeAdvisory` instead of
/// `SizeOverflow`, for limits that degrade (fragmentation, extra RTT) rather than break.
pub fn advisory_budget(
    kind: SizeBudgetKind,
    projected_bytes: usize,
    limit_bytes: usize,
) -> SizeBudget {
    let mut budget = make_budget(kind, projected_bytes, limit_bytes);
    if budget.status == SizeBudgetStatus::SizeOverflow {
        budget.status = SizeBudgetStatus::SizeAdvisory;
    }
    budget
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
