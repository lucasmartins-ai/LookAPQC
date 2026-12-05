use crate::compat::{CompatDb, CompatOwner};
use crate::config::LookapqcConfig;
use crate::engines::scope::ServiceScopeResolver;
use crate::extractors::nginx::effective_nginx_header_limit;
use crate::model::{
    ArtifactConfidence, ArtifactHint, ColumnStorage, CryptoPurpose, FactStore, Finding, Language,
    ProxyDirective, ProxySystem, ReadinessStatus, RuntimeFact, RuntimeKind, Severity, SizeBudget,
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
/// Typical RFC 6265 attribute suffix (`; Path=/; HttpOnly; Secure; SameSite=Lax`) counted against 4 KB cap.
pub const COOKIE_ATTRS_ALLOWANCE_BYTES: usize = 48;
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

pub fn evaluate(
    store: &FactStore,
    config: &LookapqcConfig,
    scope: &ServiceScopeResolver,
    db: &CompatDb,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let sizes = DsaSizeProfile::for_target(config.policy.target_dsa);

    check_client_hello_mtu_mss(store, config, &mut findings);
    check_x509_chain_iw10(store, config.policy.target_dsa, sizes, &mut findings);
    check_http_jwt_header_budget(store, config, sizes, scope, db, &mut findings);
    check_browser_cookie_budget(store, config, sizes, scope, &mut findings);
    check_schema_columns(store, config.policy.target_dsa, sizes, scope, &mut findings);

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

/// Compat DB entry documenting the Spring Boot default `server.max-http-request-header-size`.
pub const SPRING_BOOT_HEADER_DEFAULT_ID: &str = "spring-boot-max-http-request-header-size";
/// Compat DB entry documenting the Kestrel default `MaxRequestHeadersTotalSize`.
pub const KESTREL_HEADER_DEFAULT_ID: &str = "kestrel-max-request-headers-total-size";

/// Server or proxy hop that enforces a request-header size limit in front of a JWT consumer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeaderHop {
    Nginx,
    Envoy,
    /// Spring Boot embedded server; the setting key that set the limit.
    SpringBoot(&'static str),
    Kestrel,
}

/// One hop's effective request-header limit in a service scope.
struct HeaderLimit {
    hop: HeaderHop,
    bytes: usize,
    /// Compat DB entry the limit came from when the repository does not set it.
    default_entry: Option<&'static str>,
    /// The repository sets the limit only through `${...}` placeholders, so the default is
    /// what applies wherever they are unset.
    placeholder: bool,
    related: Vec<SourceSpan>,
}

fn check_http_jwt_header_budget(
    store: &FactStore,
    config: &LookapqcConfig,
    sizes: DsaSizeProfile,
    scope: &ServiceScopeResolver,
    db: &CompatDb,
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

    // Group JWT call sites by service scope so sibling monorepo services evaluate independently
    // while subdirs of the same app (`deploy/nginx.conf`, `src/auth.ts`, `prisma/schema.prisma`) correlate.
    let mut by_scope: std::collections::BTreeMap<crate::engines::scope::ScopeKey<'_>, Vec<_>> =
        std::collections::BTreeMap::new();
    for jwt in jwt_facts {
        let key = scope.service_key(&jwt.span.path, &store.runtimes);
        by_scope.entry(key).or_default().push(jwt);
    }

    for (svc_key, scoped_jwts) in by_scope {
        let first_jwt = scoped_jwts[0];
        let scoped_proxies: Vec<crate::model::ProxyFact> = store
            .proxies
            .iter()
            .filter(|p| scope.service_key(&p.span.path, &store.runtimes) == svc_key)
            .cloned()
            .collect();
        let scoped_deps: Vec<&RuntimeFact> = store
            .runtimes
            .iter()
            .filter(|r| {
                r.kind == RuntimeKind::PackageDependency
                    && scope.service_key(&r.span.path, &store.runtimes) == svc_key
            })
            .collect();

        let has_node_jwt = scoped_jwts
            .iter()
            .any(|c| matches!(c.language, Language::TypeScript | Language::JavaScript))
            || store.runtimes.iter().any(|r| {
                r.kind == RuntimeKind::NodeRuntime
                    && scope.service_key(&r.span.path, &store.runtimes) == svc_key
            });

        // Every hop a request crosses enforces its own limit, so the smallest one binds.
        // Ties keep the first hop in this order (nginx, Envoy, Spring Boot, Kestrel).
        let mut hops: Vec<HeaderLimit> = Vec::new();
        if let Some(bytes) =
            effective_nginx_header_limit(&scoped_proxies, config.network.default_nginx_header_limit)
        {
            let related = scoped_proxies
                .iter()
                .filter(|p| {
                    p.system == ProxySystem::Nginx
                        && (p.directive == ProxyDirective::LargeClientHeaderBuffers
                            || p.directive == ProxyDirective::ClientHeaderBufferSize)
                })
                .map(|p| p.span.clone())
                .collect();
            hops.push(HeaderLimit {
                hop: HeaderHop::Nginx,
                bytes,
                default_entry: None,
                placeholder: false,
                related,
            });
        }
        let envoy_headers: Vec<&crate::model::ProxyFact> = scoped_proxies
            .iter()
            .filter(|p| {
                p.system == ProxySystem::Envoy && p.directive == ProxyDirective::MaxRequestHeadersKb
            })
            .collect();
        if let Some(bytes) = envoy_headers
            .iter()
            .filter_map(|p| p.effective_header_limit_bytes)
            .min()
        {
            hops.push(HeaderLimit {
                hop: HeaderHop::Envoy,
                bytes,
                default_entry: None,
                placeholder: false,
                related: envoy_headers.iter().map(|p| p.span.clone()).collect(),
            });
        }
        hops.extend(app_server_header_limit(
            &scoped_proxies,
            &scoped_deps,
            db,
            ProxySystem::SpringBoot,
            is_spring_boot_dependency,
            SPRING_BOOT_HEADER_DEFAULT_ID,
            CompatOwner::SpringBoot,
        ));
        hops.extend(app_server_header_limit(
            &scoped_proxies,
            &scoped_deps,
            db,
            ProxySystem::Kestrel,
            is_aspnetcore_dependency,
            KESTREL_HEADER_DEFAULT_ID,
            CompatOwner::Kestrel,
        ));

        let binding = hops.into_iter().min_by_key(|h| h.bytes);
        let (limit_bytes, mut related_spans, hop, default_entry, placeholder) = match binding {
            Some(h) => (
                h.bytes,
                h.related,
                Some(h.hop),
                h.default_entry,
                h.placeholder,
            ),
            None if has_node_jwt => (NODE_DEFAULT_HEADER_BYTES, vec![], None, None, false),
            None => continue,
        };

        let projected = 7 + sizes.jwt_bytes; // `Bearer ` + compact JWT
        let budget = make_budget(SizeBudgetKind::HttpHeader, projected, limit_bytes);
        if budget.status == SizeBudgetStatus::SizeOk {
            continue;
        }

        // Link schema token columns; generic names (`token`, `sig`) without corroboration
        // are left out so they do not inflate the header finding's evidence.
        for schema in &store.schemas {
            if schema.confidence == ArtifactConfidence::High
                && matches!(
                    schema.artifact_hint,
                    ArtifactHint::Token | ArtifactHint::Signature
                )
                && scope.service_key(&schema.span.path, &store.runtimes) == svc_key
            {
                related_spans.push(schema.span.clone());
            }
        }

        let primary = first_jwt.span.clone();
        for extra in scoped_jwts.iter().skip(1) {
            related_spans.push(extra.span.clone());
        }

        let severity = if budget.status == SizeBudgetStatus::SizeOverflow {
            Severity::Critical
        } else {
            Severity::Medium
        };
        let target = config.policy.target_dsa.as_str();
        let action = match (hop, default_entry) {
            (Some(HeaderHop::SpringBoot(key)), Some(entry)) if placeholder => format!(
                "Spring Boot `{key}` is set from a `${{...}}` placeholder whose value cannot be resolved statically; the {limit_bytes} B default (compat DB `{entry}`) applies only where the property is not configured. Make sure the resolved value, including any placeholder fallback, is above {projected} B before adopting {target} JWTs."
            ),
            (Some(HeaderHop::SpringBoot(key)), Some(entry)) => format!(
                "Spring Boot's default `{key}` is {limit_bytes} B (compat DB `{entry}`); set it above {projected} B before adopting {target} JWTs."
            ),
            (Some(HeaderHop::SpringBoot(key)), None) => format!(
                "Raise Spring Boot `{key}` above {projected} B before adopting {target} JWTs."
            ),
            (Some(HeaderHop::Kestrel), Some(entry)) => format!(
                "Kestrel's default `Limits.MaxRequestHeadersTotalSize` is {limit_bytes} B (compat DB `{entry}`); set it above {projected} B before adopting {target} JWTs."
            ),
            (Some(HeaderHop::Kestrel), None) => format!(
                "Raise Kestrel `Limits.MaxRequestHeadersTotalSize` above {projected} B before adopting {target} JWTs."
            ),
            (Some(HeaderHop::Envoy), _) => {
                let kib = projected / 1024 + 1;
                format!(
                    "Raise Envoy `max_request_headers_kb` above {projected} B (to at least {kib}) before adopting {target} JWTs."
                )
            }
            (Some(HeaderHop::Nginx), _) | (None, _) => format!(
                "Raise proxy/server HTTP header buffer (e.g. Nginx large_client_header_buffers above {projected} B) before adopting {target} JWTs."
            ),
        };

        findings.push(Finding {
            id: String::new(),
            rule: "LPQC011".to_string(),
            severity,
            threat_class: ThreatClass::ForgeLaterEphemeral,
            readiness: ReadinessStatus::ExternalBlocker,
            primary,
            related: related_spans,
            current_alg: first_jwt.algorithm.clone(),
            target_alg: target.to_string(),
            size_budget: Some(budget),
            safe_to_codemod: false,
            mosca_urgent: false,
            action,
        });
    }
}

/// Effective request-header limit of an application server (Spring Boot, Kestrel) in one scope:
/// the smallest explicit `MaxRequestHeaderBytes` fact, or else the compat DB default when the
/// framework is a scoped dependency. A limit set only through `${...}` placeholders is unknown
/// statically, so the default is still budgeted and the finding says so. A missing or
/// mismatched DB entry yields no default.
fn app_server_header_limit(
    scoped_proxies: &[crate::model::ProxyFact],
    scoped_deps: &[&RuntimeFact],
    db: &CompatDb,
    system: ProxySystem,
    is_framework_dependency: fn(&str) -> bool,
    default_entry_id: &'static str,
    default_owner: CompatOwner,
) -> Option<HeaderLimit> {
    let hop_for = |fact: Option<&crate::model::ProxyFact>| match system {
        ProxySystem::Kestrel => HeaderHop::Kestrel,
        _ => HeaderHop::SpringBoot(spring_header_key(fact)),
    };

    let configured: Vec<&crate::model::ProxyFact> = scoped_proxies
        .iter()
        .filter(|p| p.system == system && p.directive == ProxyDirective::MaxRequestHeaderBytes)
        .collect();
    let explicit: Vec<&crate::model::ProxyFact> = configured
        .iter()
        .copied()
        .filter(|p| p.effective_header_limit_bytes.is_some())
        .collect();
    let binding_explicit = explicit
        .iter()
        .copied()
        .min_by_key(|p| p.effective_header_limit_bytes);
    if let Some(fact) = binding_explicit {
        return Some(HeaderLimit {
            hop: hop_for(Some(fact)),
            bytes: fact.effective_header_limit_bytes?,
            default_entry: None,
            placeholder: false,
            related: explicit.iter().map(|p| p.span.clone()).collect(),
        });
    }

    let framework_deps: Vec<SourceSpan> = scoped_deps
        .iter()
        .filter(|r| is_framework_dependency(&r.name))
        .map(|r| r.span.clone())
        .collect();
    if framework_deps.is_empty() {
        return None;
    }
    let bytes = db
        .entry(default_entry_id)
        .filter(|e| e.owner == default_owner)
        .and_then(|e| e.default_value)
        .and_then(|v| usize::try_from(v).ok())?;
    // Only unresolved facts remain in `configured` here: they are the evidence, then the deps.
    let mut related: Vec<SourceSpan> = configured.iter().map(|p| p.span.clone()).collect();
    related.extend(framework_deps);
    Some(HeaderLimit {
        hop: hop_for(configured.first().copied()),
        bytes,
        default_entry: Some(default_entry_id),
        placeholder: !configured.is_empty(),
        related,
    })
}

/// Spring Boot properties that set the request-header limit, current name first. The extractor
/// records the canonical name it matched as the fact's `scope_path`.
const SPRING_HEADER_KEYS: [&str; 4] = [
    "server.max-http-request-header-size",
    "server.max-http-header-size",
    "server.tomcat.max-http-request-header-size",
    "server.tomcat.max-http-header-size",
];

/// The property that set an explicit Spring Boot limit, or the current name for the default.
fn spring_header_key(fact: Option<&crate::model::ProxyFact>) -> &'static str {
    let written = fact.map(|p| p.scope_path.join("."));
    SPRING_HEADER_KEYS
        .iter()
        .copied()
        .find(|key| written.as_deref() == Some(*key))
        .unwrap_or(SPRING_HEADER_KEYS[0])
}

fn is_spring_boot_dependency(name: &str) -> bool {
    name.trim()
        .to_ascii_lowercase()
        .starts_with("org.springframework.boot:")
}

fn is_aspnetcore_dependency(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower == "microsoft.aspnetcore" || lower.starts_with("microsoft.aspnetcore.")
}

fn check_browser_cookie_budget(
    store: &FactStore,
    config: &LookapqcConfig,
    sizes: DsaSizeProfile,
    scope: &ServiceScopeResolver,
    findings: &mut Vec<Finding>,
) {
    for cookie in &store.cookies {
        let scoped_jwts: Vec<&crate::model::CryptoFact> = store
            .cryptos
            .iter()
            .filter(|c| {
                c.purpose == CryptoPurpose::SignatureEphemeralToken
                    && !c.is_obsolete_draft
                    && scope.same_service(&cookie.span.path, &c.span.path, &store.runtimes)
            })
            .collect();
        if !cookie.is_explicit_jwt_cookie && scoped_jwts.is_empty() {
            continue;
        }

        let name_overhead = cookie
            .cookie_name
            .as_deref()
            .map_or(COOKIE_NAME_ALLOWANCE_BYTES, |n| {
                (n.len() + 1).max(COOKIE_NAME_ALLOWANCE_BYTES)
            });
        let projected = name_overhead + COOKIE_ATTRS_ALLOWANCE_BYTES + sizes.jwt_bytes;
        let mut budget = make_budget(
            SizeBudgetKind::HttpCookie,
            projected,
            BROWSER_COOKIE_LIMIT_BYTES,
        );
        if budget.status == SizeBudgetStatus::SizeOk {
            continue;
        }
        // Ambiguous cookies (`session`, `refresh_token`) report as non-blocking SizeAdvisory
        // so opaque session IDs cannot fail CI builds under `--fail-on blocker`.
        let ambiguous = !cookie.is_explicit_jwt_cookie;
        if ambiguous && budget.status == SizeBudgetStatus::SizeOverflow {
            budget.status = SizeBudgetStatus::SizeAdvisory;
        }

        let severity = match (budget.status, ambiguous) {
            (SizeBudgetStatus::SizeOverflow, _) => Severity::Critical,
            (SizeBudgetStatus::SizeAdvisory, _) => Severity::Medium,
            (_, _) => Severity::Medium,
        };
        let cookie_desc = cookie
            .cookie_name
            .as_deref()
            .unwrap_or(cookie.api_symbol.as_str());
        let confirm_note = if ambiguous {
            " Confirm this cookie stores a signed JWT rather than an opaque session ID."
        } else {
            ""
        };

        findings.push(Finding {
            id: String::new(),
            rule: "LPQC013".to_string(),
            severity,
            threat_class: ThreatClass::ForgeLaterEphemeral,
            readiness: ReadinessStatus::ExternalBlocker,
            primary: cookie.span.clone(),
            related: scoped_jwts.iter().map(|c| c.span.clone()).collect(),
            current_alg: format!("Set-Cookie `{cookie_desc}`"),
            target_alg: config.policy.target_dsa.as_str().to_string(),
            size_budget: Some(budget),
            safe_to_codemod: false,
            mosca_urgent: false,
            action: format!(
                "Move PQC JWT out of browser cookie `{cookie_desc}` (~{projected} B including attributes vs RFC 6265 {BROWSER_COOKIE_LIMIT_BYTES} B limit) into an opaque server-side session ID or Authorization header before adopting {}.{}",
                config.policy.target_dsa.as_str(),
                confirm_note
            ),
        });
    }
}

fn check_schema_columns(
    store: &FactStore,
    target_dsa: TargetDsa,
    sizes: DsaSizeProfile,
    scope: &ServiceScopeResolver,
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
                    if c.purpose == CryptoPurpose::SignatureEphemeralToken
                        && scope.same_service(&schema.span.path, &c.span.path, &store.runtimes)
                    {
                        related.push(c.span.clone());
                    }
                }
            }
            ArtifactHint::PublicKey | ArtifactHint::Certificate => {
                for cert in &store.certs {
                    if scope.same_service(&schema.span.path, &cert.span.path, &store.runtimes) {
                        related.push(cert.span.clone());
                    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engines::scope::ServiceScopeResolver;
    use crate::model::{CookieFact, CryptoFact, ProxyFact};

    #[test]
    fn browser_cookie_jwt_overflows_4kb_for_mldsa65_and_is_tight_for_mldsa44() {
        let mut store = FactStore::default();
        store.cookies.push(CookieFact {
            language: Language::TypeScript,
            api_symbol: "res.cookie".into(),
            cookie_name: Some("access_token".into()),
            is_explicit_jwt_cookie: true,
            span: SourceSpan::new("src/auth.ts", 14, 14, 3, 45),
        });
        // Generic `session` cookie with no JWT in scope MUST NOT trigger LPQC013.
        store.cookies.push(CookieFact {
            language: Language::Go,
            api_symbol: "http.SetCookie".into(),
            cookie_name: Some("session".into()),
            is_explicit_jwt_cookie: false,
            span: SourceSpan::new("legacy/login.go", 20, 20, 5, 60),
        });
        // Opaque `refresh_token` without JWT evidence emits zero LPQC013 when no JWT is in scope.
        store.cookies.push(CookieFact {
            language: Language::Python,
            api_symbol: "response.set_cookie".into(),
            cookie_name: Some("refresh_token".into()),
            is_explicit_jwt_cookie: false,
            span: SourceSpan::new("auth/refresh.py", 12, 12, 5, 45),
        });

        let scope = ServiceScopeResolver::new(&[]).unwrap();
        let db = embedded_db();

        let cfg65 = LookapqcConfig::default();
        let f65 = evaluate(&store, &cfg65, &scope, &db);
        assert_eq!(f65.len(), 1);
        assert_eq!(f65[0].rule, "LPQC013");
        assert_eq!(f65[0].severity, Severity::Critical);
        let b65 = f65[0].size_budget.as_ref().unwrap();
        assert_eq!(b65.kind, SizeBudgetKind::HttpCookie);
        assert_eq!(b65.limit_bytes, BROWSER_COOKIE_LIMIT_BYTES);
        assert_eq!(b65.status, SizeBudgetStatus::SizeOverflow);
        assert!(f65[0].is_blocker());

        let mut cfg44 = LookapqcConfig::default();
        cfg44.policy.target_dsa = TargetDsa::MlDsa44;
        let f44 = evaluate(&store, &cfg44, &scope, &db);
        assert_eq!(f44.len(), 1);
        assert_eq!(f44[0].severity, Severity::Medium);
        assert_eq!(
            f44[0].size_budget.as_ref().unwrap().status,
            SizeBudgetStatus::SizeTight
        );
        assert!(!f44[0].is_blocker());

        // When an asymmetric JWT IS in scope, ambiguous `session` cookie emits SizeAdvisory (non-blocker).
        store.cryptos.push(CryptoFact {
            language: Language::Go,
            library: "golang-jwt".into(),
            api_symbol: "jwt.NewWithClaims".into(),
            algorithm: "RS256".into(),
            purpose: CryptoPurpose::SignatureEphemeralToken,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            enclosing_symbol: None,
            span: SourceSpan::new("legacy/jwt.go", 10, 10, 1, 20),
        });
        let f_ambig = evaluate(&store, &cfg65, &scope, &db);
        let sess = f_ambig
            .iter()
            .find(|f| f.primary.path == "legacy/login.go")
            .unwrap();
        assert_eq!(
            sess.size_budget.as_ref().unwrap().status,
            SizeBudgetStatus::SizeAdvisory
        );
        assert!(!sess.is_blocker());
    }

    #[test]
    fn monorepo_nginx_header_limit_does_not_bleed_into_sibling_service_jwt() {
        let mut store = FactStore::default();
        store.runtimes.push(crate::model::RuntimeFact {
            kind: RuntimeKind::OsBaseImage,
            name: "alpine:3.22".into(),
            version_raw: "alpine:3.22".into(),
            confidence: crate::model::RuntimeConfidence::InferredFromBaseImage,
            is_final_stage: true,
            stage_index: 1,
            span: SourceSpan::new("services/gateway/Dockerfile", 1, 1, 1, 16),
        });
        store.runtimes.push(crate::model::RuntimeFact {
            kind: RuntimeKind::PythonRuntime,
            name: "python".into(),
            version_raw: "3.12".into(),
            confidence: crate::model::RuntimeConfidence::Exact,
            is_final_stage: true,
            stage_index: 0,
            span: SourceSpan::new("services/auth/pyproject.toml", 1, 1, 1, 16),
        });
        store.proxies.push(ProxyFact {
            system: ProxySystem::Nginx,
            scope_path: vec!["http".into()],
            directive: ProxyDirective::LargeClientHeaderBuffers,
            values: vec!["4".into(), "4k".into()],
            effective_header_limit_bytes: Some(4096),
            span: SourceSpan::new("services/gateway/nginx.conf", 3, 3, 1, 30),
        });
        store.cryptos.push(CryptoFact {
            language: Language::Python,
            library: "PyJWT".into(),
            api_symbol: "jwt.encode".into(),
            algorithm: "RS256".into(),
            purpose: CryptoPurpose::SignatureEphemeralToken,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            enclosing_symbol: None,
            span: SourceSpan::new("services/auth/app.py", 10, 10, 1, 20),
        });

        let scope = ServiceScopeResolver::new(&[]).unwrap();
        let findings = evaluate(&store, &LookapqcConfig::default(), &scope, &embedded_db());
        assert!(!findings.iter().any(|f| f.rule == "LPQC011"));
    }

    fn embedded_db() -> CompatDb {
        CompatDb::load_embedded().unwrap()
    }

    fn cfg_for(target: TargetDsa) -> LookapqcConfig {
        let mut cfg = LookapqcConfig::default();
        cfg.policy.target_dsa = target;
        cfg
    }

    fn jwt_fact(language: Language, library: &str, path: &str, line: u32) -> CryptoFact {
        CryptoFact {
            language,
            library: library.into(),
            api_symbol: "sign".into(),
            algorithm: "RS256".into(),
            purpose: CryptoPurpose::SignatureEphemeralToken,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            enclosing_symbol: None,
            span: SourceSpan::new(path, line, line, 1, 40),
        }
    }

    fn dep_fact(name: &str, path: &str, line: u32) -> crate::model::RuntimeFact {
        crate::model::RuntimeFact {
            kind: RuntimeKind::PackageDependency,
            name: name.into(),
            version_raw: "3.5.0".into(),
            confidence: crate::model::RuntimeConfidence::Exact,
            is_final_stage: true,
            stage_index: 0,
            span: SourceSpan::new(path, line, line, 1, 40),
        }
    }

    fn image_fact(path: &str, image: &str) -> crate::model::RuntimeFact {
        crate::model::RuntimeFact {
            kind: RuntimeKind::OsBaseImage,
            name: image.into(),
            version_raw: image.into(),
            confidence: crate::model::RuntimeConfidence::InferredFromBaseImage,
            is_final_stage: true,
            stage_index: 1,
            span: SourceSpan::new(path, 1, 1, 1, 30),
        }
    }

    fn header_fact(
        system: ProxySystem,
        directive: ProxyDirective,
        bytes: usize,
        path: &str,
        line: u32,
    ) -> ProxyFact {
        ProxyFact {
            system,
            scope_path: vec![],
            directive,
            values: vec![bytes.to_string()],
            effective_header_limit_bytes: Some(bytes),
            span: SourceSpan::new(path, line, line, 1, 40),
        }
    }

    fn lpqc011(findings: &[Finding]) -> Vec<&Finding> {
        findings.iter().filter(|f| f.rule == "LPQC011").collect()
    }

    #[test]
    fn lpqc011_uses_smallest_header_limit_among_nginx_envoy_spring_and_kestrel() {
        let scope = ServiceScopeResolver::new(&[]).unwrap();
        let db = embedded_db();
        let cfg = LookapqcConfig::default();
        let mut store = FactStore::default();
        store.cryptos.push(jwt_fact(
            Language::Java,
            "io.jsonwebtoken:jjwt-api",
            "src/Auth.java",
            12,
        ));
        store.proxies.push(header_fact(
            ProxySystem::Nginx,
            ProxyDirective::LargeClientHeaderBuffers,
            16_384,
            "deploy/nginx.conf",
            3,
        ));
        store.proxies.push(header_fact(
            ProxySystem::Envoy,
            ProxyDirective::MaxRequestHeadersKb,
            61_440,
            "deploy/envoy.yaml",
            9,
        ));
        store.proxies.push(header_fact(
            ProxySystem::SpringBoot,
            ProxyDirective::MaxRequestHeaderBytes,
            4_096,
            "src/main/resources/application.properties",
            1,
        ));

        // Spring Boot (4 KB) is the smallest hop: it binds, and only its span is evidence.
        let f = evaluate(&store, &cfg, &scope, &db);
        let hits = lpqc011(&f);
        assert_eq!(hits.len(), 1);
        let budget = hits[0].size_budget.as_ref().unwrap();
        assert_eq!(budget.limit_bytes, 4_096);
        assert_eq!(budget.status, SizeBudgetStatus::SizeOverflow);
        assert_eq!(hits[0].severity, Severity::Critical);
        assert_eq!(
            hits[0].related,
            vec![SourceSpan::new(
                "src/main/resources/application.properties",
                1,
                1,
                1,
                40
            )]
        );
        assert!(
            hits[0]
                .action
                .contains("Spring Boot `server.max-http-request-header-size`"),
            "{}",
            hits[0].action
        );

        // A smaller Kestrel limit in the same scope takes over.
        store.proxies.push(header_fact(
            ProxySystem::Kestrel,
            ProxyDirective::MaxRequestHeaderBytes,
            2_048,
            "appsettings.json",
            4,
        ));
        let f = evaluate(&store, &cfg, &scope, &db);
        let hits = lpqc011(&f);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].size_budget.as_ref().unwrap().limit_bytes, 2_048);
        assert_eq!(
            hits[0].related,
            vec![SourceSpan::new("appsettings.json", 4, 4, 1, 40)]
        );
        assert!(
            hits[0]
                .action
                .contains("Kestrel `Limits.MaxRequestHeadersTotalSize`"),
            "{}",
            hits[0].action
        );

        // When nginx is the smallest hop the finding is the pre-wave-1 nginx finding, byte for byte.
        store.proxies.retain(|p| p.system == ProxySystem::Nginx);
        store.proxies[0].effective_header_limit_bytes = Some(4_096);
        store.proxies.push(header_fact(
            ProxySystem::SpringBoot,
            ProxyDirective::MaxRequestHeaderBytes,
            16_384,
            "src/main/resources/application.properties",
            1,
        ));
        let f = evaluate(&store, &cfg, &scope, &db);
        let hits = lpqc011(&f);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].size_budget.as_ref().unwrap().limit_bytes, 4_096);
        assert_eq!(
            hits[0].related,
            vec![SourceSpan::new("deploy/nginx.conf", 3, 3, 1, 40)]
        );
        assert_eq!(
            hits[0].action,
            "Raise proxy/server HTTP header buffer (e.g. Nginx large_client_header_buffers above 4757 B) before adopting ML-DSA-65 JWTs."
        );
    }

    #[test]
    fn lpqc011_envoy_beats_a_larger_nginx_limit_in_the_same_scope() {
        let scope = ServiceScopeResolver::new(&[]).unwrap();
        let mut store = FactStore::default();
        store.cryptos.push(jwt_fact(
            Language::TypeScript,
            "jsonwebtoken",
            "src/auth.ts",
            5,
        ));
        store.proxies.push(header_fact(
            ProxySystem::Nginx,
            ProxyDirective::LargeClientHeaderBuffers,
            16_384,
            "deploy/nginx.conf",
            3,
        ));
        store.proxies.push(header_fact(
            ProxySystem::Envoy,
            ProxyDirective::MaxRequestHeadersKb,
            4_096,
            "deploy/envoy.yaml",
            9,
        ));
        let f = evaluate(&store, &LookapqcConfig::default(), &scope, &embedded_db());
        let hits = lpqc011(&f);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].size_budget.as_ref().unwrap().limit_bytes, 4_096);
        assert_eq!(
            hits[0].related,
            vec![SourceSpan::new("deploy/envoy.yaml", 9, 9, 1, 40)]
        );
        // The action names the hop that binds, not the nginx buffer that is already large enough.
        assert_eq!(
            hits[0].action,
            "Raise Envoy `max_request_headers_kb` above 4757 B (to at least 5) before adopting ML-DSA-65 JWTs."
        );
    }

    #[test]
    fn lpqc011_names_the_spring_key_that_set_the_limit() {
        let scope = ServiceScopeResolver::new(&[]).unwrap();
        let mut store = FactStore::default();
        store.cryptos.push(jwt_fact(
            Language::Java,
            "io.jsonwebtoken:jjwt-api",
            "src/Auth.java",
            12,
        ));
        for key in [
            "server.max-http-header-size",
            "server.tomcat.max-http-header-size",
            "server.tomcat.max-http-request-header-size",
        ] {
            let mut limit = header_fact(
                ProxySystem::SpringBoot,
                ProxyDirective::MaxRequestHeaderBytes,
                4_096,
                "src/main/resources/application.properties",
                1,
            );
            limit.scope_path = key.split('.').map(str::to_string).collect();
            store.proxies = vec![limit];
            let f = evaluate(&store, &LookapqcConfig::default(), &scope, &embedded_db());
            let hits = lpqc011(&f);
            assert_eq!(hits.len(), 1, "{key}");
            assert_eq!(
                hits[0].action,
                format!("Raise Spring Boot `{key}` above 4757 B before adopting ML-DSA-65 JWTs.")
            );
        }
    }

    #[test]
    fn lpqc011_unresolved_spring_limit_still_budgets_the_db_default_and_says_so() {
        let scope = ServiceScopeResolver::new(&[]).unwrap();
        let cfg87 = cfg_for(TargetDsa::MlDsa87);
        let mut store = FactStore::default();
        store.cryptos.push(jwt_fact(
            Language::Java,
            "io.jsonwebtoken:jjwt-api",
            "src/Auth.java",
            12,
        ));
        // `server.max-http-header-size=${HEADER_LIMIT:64KB}`, e.g. only in a dev profile: the
        // value is unknown statically, and profiles that leave it unset use the default.
        let mut unresolved = header_fact(
            ProxySystem::SpringBoot,
            ProxyDirective::MaxRequestHeaderBytes,
            0,
            "src/main/resources/application-dev.properties",
            1,
        );
        unresolved.scope_path = vec!["server".into(), "max-http-header-size".into()];
        unresolved.values = vec![];
        unresolved.effective_header_limit_bytes = None;
        store.proxies.push(unresolved);

        // Without a scoped Spring Boot dependency there is still no default to budget against.
        assert!(lpqc011(&evaluate(&store, &cfg87, &scope, &embedded_db())).is_empty());

        store.runtimes.push(dep_fact(
            "org.springframework.boot:spring-boot-starter-web",
            "pom.xml",
            30,
        ));
        let f = evaluate(&store, &cfg87, &scope, &embedded_db());
        let hits = lpqc011(&f);
        assert_eq!(hits.len(), 1);
        let budget = hits[0].size_budget.as_ref().unwrap();
        assert_eq!(budget.limit_bytes, 8_192);
        assert_eq!(budget.status, SizeBudgetStatus::SizeTight);
        assert_eq!(hits[0].severity, Severity::Medium);
        assert_eq!(
            hits[0].related,
            vec![
                SourceSpan::new("src/main/resources/application-dev.properties", 1, 1, 1, 40),
                SourceSpan::new("pom.xml", 30, 30, 1, 40),
            ]
        );
        assert_eq!(
            hits[0].action,
            "Spring Boot `server.max-http-header-size` is set from a `${...}` placeholder whose value cannot be resolved statically; the 8192 B default (compat DB `spring-boot-max-http-request-header-size`) applies only where the property is not configured. Make sure the resolved value, including any placeholder fallback, is above 6507 B before adopting ML-DSA-87 JWTs."
        );

        // A resolved limit next to it still binds.
        store.proxies.push(header_fact(
            ProxySystem::SpringBoot,
            ProxyDirective::MaxRequestHeaderBytes,
            4_096,
            "src/main/resources/application-prod.properties",
            1,
        ));
        let f = evaluate(&store, &cfg87, &scope, &embedded_db());
        let hits = lpqc011(&f);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].size_budget.as_ref().unwrap().limit_bytes, 4_096);
        assert_eq!(
            hits[0].action,
            "Raise Spring Boot `server.max-http-request-header-size` above 6507 B before adopting ML-DSA-87 JWTs."
        );
    }

    #[test]
    fn lpqc011_spring_default_comes_from_the_db_only_when_spring_boot_is_a_scoped_dependency() {
        let scope = ServiceScopeResolver::new(&[]).unwrap();
        let db = embedded_db();
        let cfg87 = cfg_for(TargetDsa::MlDsa87);
        let mut store = FactStore::default();
        store.cryptos.push(jwt_fact(
            Language::Java,
            "io.jsonwebtoken:jjwt-api",
            "src/Auth.java",
            12,
        ));

        // No server evidence: nothing to budget against.
        assert!(lpqc011(&evaluate(&store, &cfg87, &scope, &db)).is_empty());

        // A non-Spring JVM dependency is not a Spring Boot server.
        store
            .runtimes
            .push(dep_fact("com.auth0:java-jwt", "pom.xml", 20));
        assert!(lpqc011(&evaluate(&store, &cfg87, &scope, &db)).is_empty());

        store.runtimes.push(dep_fact(
            "org.springframework.boot:spring-boot-starter-web",
            "pom.xml",
            30,
        ));
        let f = evaluate(&store, &cfg87, &scope, &db);
        let hits = lpqc011(&f);
        assert_eq!(hits.len(), 1);
        let budget = hits[0].size_budget.as_ref().unwrap();
        let spring_default = db
            .entry("spring-boot-max-http-request-header-size")
            .and_then(|e| e.default_value)
            .unwrap() as usize;
        assert_eq!(budget.limit_bytes, spring_default);
        assert_eq!(budget.projected_bytes, 7 + 6_500);
        assert_eq!(budget.status, SizeBudgetStatus::SizeTight);
        assert_eq!(hits[0].severity, Severity::Medium);
        assert_eq!(
            hits[0].related,
            vec![SourceSpan::new("pom.xml", 30, 30, 1, 40)]
        );
        assert!(
            hits[0]
                .action
                .contains("spring-boot-max-http-request-header-size"),
            "{}",
            hits[0].action
        );

        // At ML-DSA-65 the default 8 KB limit is not tight (4,757 / 8,192 = 0.58).
        assert!(lpqc011(&evaluate(&store, &LookapqcConfig::default(), &scope, &db)).is_empty());

        // An explicit Spring limit replaces the default, even when it is larger.
        store.proxies.push(header_fact(
            ProxySystem::SpringBoot,
            ProxyDirective::MaxRequestHeaderBytes,
            65_536,
            "src/main/resources/application.yml",
            2,
        ));
        assert!(lpqc011(&evaluate(&store, &cfg87, &scope, &db)).is_empty());
    }

    #[test]
    fn lpqc011_kestrel_default_comes_from_the_db_and_a_missing_entry_disables_the_fallback() {
        let scope = ServiceScopeResolver::new(&[]).unwrap();
        let cfg = LookapqcConfig::default();
        let mut store = FactStore::default();
        store.cryptos.push(jwt_fact(
            Language::CSharp,
            "Microsoft.IdentityModel.Tokens",
            "src/Api/TokenService.cs",
            8,
        ));
        store.runtimes.push(dep_fact(
            "Microsoft.AspNetCore.App",
            "src/Api/Api.csproj",
            1,
        ));

        // Embedded Kestrel default (32 KB) leaves plenty of room.
        assert!(lpqc011(&evaluate(&store, &cfg, &scope, &embedded_db())).is_empty());

        // The fallback reads the DB value: a smaller documented default overflows.
        let small = CompatDb::from_files([(
            "app-servers.toml",
            r#"
schema = 1
db_version = "2026.12.04"

[[entry]]
id = "kestrel-max-request-headers-total-size"
owner = "kestrel"
component = "MaxRequestHeadersTotalSize"
default_value = 4096
default_behavior = "test"
source = "https://example.com/kestrel"
last_verified = "2026-12-04"
"#,
        )])
        .unwrap();
        let f = evaluate(&store, &cfg, &scope, &small);
        let hits = lpqc011(&f);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].size_budget.as_ref().unwrap().limit_bytes, 4_096);
        assert_eq!(
            hits[0].related,
            vec![SourceSpan::new("src/Api/Api.csproj", 1, 1, 1, 40)]
        );
        assert!(
            hits[0]
                .action
                .contains("kestrel-max-request-headers-total-size"),
            "{}",
            hits[0].action
        );

        // Any `Microsoft.AspNetCore.*` package also marks an ASP.NET Core service.
        store.runtimes[0].name = "Microsoft.AspNetCore.Authentication.JwtBearer".into();
        assert_eq!(lpqc011(&evaluate(&store, &cfg, &scope, &small)).len(), 1);

        // Without a DB entry there is no default, so no finding.
        let empty = CompatDb::from_files([(
            "app-servers.toml",
            r#"
schema = 1
db_version = "2026.12.04"
"#,
        )])
        .unwrap();
        assert!(lpqc011(&evaluate(&store, &cfg, &scope, &empty)).is_empty());
    }

    #[test]
    fn monorepo_kestrel_limit_does_not_bleed_into_sibling_java_service() {
        let scope = ServiceScopeResolver::new(&[]).unwrap();
        let cfg87 = cfg_for(TargetDsa::MlDsa87);
        let mut store = FactStore::default();
        store.runtimes.push(image_fact(
            "services/orders/Dockerfile",
            "mcr.microsoft.com/dotnet/aspnet:10.0",
        ));
        store.runtimes.push(image_fact(
            "services/billing/Dockerfile",
            "eclipse-temurin:27-jre",
        ));
        store.runtimes.push(dep_fact(
            "org.springframework.boot:spring-boot-starter-web",
            "services/billing/pom.xml",
            30,
        ));
        store.proxies.push(header_fact(
            ProxySystem::Kestrel,
            ProxyDirective::MaxRequestHeaderBytes,
            4_096,
            "services/orders/appsettings.json",
            4,
        ));
        store.cryptos.push(jwt_fact(
            Language::CSharp,
            "Microsoft.IdentityModel.Tokens",
            "services/orders/TokenService.cs",
            8,
        ));
        store.cryptos.push(jwt_fact(
            Language::Java,
            "io.jsonwebtoken:jjwt-api",
            "services/billing/src/Auth.java",
            12,
        ));

        let f = evaluate(&store, &cfg87, &scope, &embedded_db());
        let hits = lpqc011(&f);
        assert_eq!(hits.len(), 2);
        let orders = hits
            .iter()
            .find(|h| h.primary.path == "services/orders/TokenService.cs")
            .unwrap();
        assert_eq!(orders.size_budget.as_ref().unwrap().limit_bytes, 4_096);
        assert_eq!(
            orders.size_budget.as_ref().unwrap().status,
            SizeBudgetStatus::SizeOverflow
        );
        let billing = hits
            .iter()
            .find(|h| h.primary.path == "services/billing/src/Auth.java")
            .unwrap();
        assert_eq!(billing.size_budget.as_ref().unwrap().limit_bytes, 8_192);
        assert!(
            billing
                .related
                .iter()
                .all(|s| s.path.starts_with("services/billing/"))
        );
    }

    fn schema_fact(
        source: crate::model::SchemaSource,
        column: &str,
        hint: ArtifactHint,
        confidence: ArtifactConfidence,
        storage: ColumnStorage,
        max_length: usize,
        path: &str,
    ) -> crate::model::SchemaFact {
        crate::model::SchemaFact {
            source,
            table_name: "credentials".into(),
            column_name: column.into(),
            artifact_hint: hint,
            confidence,
            storage,
            declared_type: format!("String(length = {max_length})"),
            max_length: Some(max_length),
            span: SourceSpan::new(path, 10, 10, 5, 50),
        }
    }

    #[test]
    fn lpqc012_covers_jpa_and_ef_core_columns_with_ambiguous_names_as_advisory() {
        use crate::model::SchemaSource;
        let scope = ServiceScopeResolver::new(&[]).unwrap();
        let mut store = FactStore::default();
        store.schemas.push(schema_fact(
            SchemaSource::Jpa,
            "publicKey",
            ArtifactHint::PublicKey,
            ArtifactConfidence::High,
            ColumnStorage::Text,
            255,
            "src/main/java/com/acme/Credential.java",
        ));
        store.schemas.push(schema_fact(
            SchemaSource::EfCore,
            "Signature",
            ArtifactHint::Signature,
            ArtifactConfidence::Ambiguous,
            ColumnStorage::Text,
            512,
            "src/Api/Models/Document.cs",
        ));
        store.schemas.push(schema_fact(
            SchemaSource::EfCore,
            "IdToken",
            ArtifactHint::Token,
            ArtifactConfidence::High,
            ColumnStorage::Text,
            8_000,
            "src/Api/Models/Session.cs",
        ));

        let f = evaluate(&store, &LookapqcConfig::default(), &scope, &embedded_db());
        let f12: Vec<&Finding> = f.iter().filter(|f| f.rule == "LPQC012").collect();
        assert_eq!(f12.len(), 2);

        let jpa = f12
            .iter()
            .find(|f| f.primary.path.ends_with("Credential.java"))
            .unwrap();
        assert_eq!(
            jpa.size_budget.as_ref().unwrap().status,
            SizeBudgetStatus::SizeOverflow
        );
        assert_eq!(jpa.severity, Severity::Critical);
        assert_eq!(jpa.threat_class, ThreatClass::ForgeLaterLongLived);
        assert!(jpa.is_blocker());

        let ef = f12
            .iter()
            .find(|f| f.primary.path.ends_with("Document.cs"))
            .unwrap();
        assert_eq!(
            ef.size_budget.as_ref().unwrap().status,
            SizeBudgetStatus::SizeAdvisory
        );
        assert!(!ef.is_blocker());
        assert!(ef.action.contains("column name is generic"));
    }

    #[test]
    fn lpqc013_covers_jvm_and_dotnet_cookie_setters() {
        let scope = ServiceScopeResolver::new(&[]).unwrap();
        let mut store = FactStore::default();
        store.cookies.push(CookieFact {
            language: Language::Java,
            api_symbol: "ResponseCookie.from".into(),
            cookie_name: Some("access_token".into()),
            is_explicit_jwt_cookie: true,
            span: SourceSpan::new("services/billing/src/AuthController.java", 30, 30, 9, 60),
        });
        store.cookies.push(CookieFact {
            language: Language::CSharp,
            api_symbol: "Response.Cookies.Append".into(),
            cookie_name: Some("session".into()),
            is_explicit_jwt_cookie: false,
            span: SourceSpan::new("services/orders/SessionController.cs", 18, 18, 9, 60),
        });
        store.runtimes.push(image_fact(
            "services/orders/Dockerfile",
            "mcr.microsoft.com/dotnet/aspnet:10.0",
        ));
        store.runtimes.push(image_fact(
            "services/billing/Dockerfile",
            "eclipse-temurin:27-jre",
        ));

        let db = embedded_db();
        let cfg = LookapqcConfig::default();
        let f = evaluate(&store, &cfg, &scope, &db);
        let f13: Vec<&Finding> = f.iter().filter(|f| f.rule == "LPQC013").collect();
        // The generic .NET `session` cookie has no JWT in its service: no finding.
        assert_eq!(f13.len(), 1);
        assert_eq!(
            f13[0].primary.path,
            "services/billing/src/AuthController.java"
        );
        assert_eq!(f13[0].severity, Severity::Critical);
        assert!(f13[0].is_blocker());

        // A JWT in the .NET service makes the generic cookie a non-blocking advisory; the Java
        // JWT in the sibling service does not count.
        store.cryptos.push(jwt_fact(
            Language::CSharp,
            "Microsoft.IdentityModel.Tokens",
            "services/orders/TokenService.cs",
            8,
        ));
        let f = evaluate(&store, &cfg, &scope, &db);
        let session = f
            .iter()
            .find(|f| f.rule == "LPQC013" && f.primary.path.ends_with("SessionController.cs"))
            .unwrap();
        assert_eq!(
            session.size_budget.as_ref().unwrap().status,
            SizeBudgetStatus::SizeAdvisory
        );
        assert!(!session.is_blocker());
        assert_eq!(
            session.related,
            vec![SourceSpan::new(
                "services/orders/TokenService.cs",
                8,
                8,
                1,
                40
            )]
        );
    }
}
