use std::collections::BTreeMap;

use crate::compat::{CompatDb, CompatOwner, CompatVersion};
use crate::engines::scope::ServiceScopeResolver;
use crate::model::{
    AssetRecord, CertFact, CertKind, CryptoFact, CryptoPurpose, FactStore, Finding, KexOwner,
    ProxyDirective, ProxyFact, ProxySystem, ReadinessStatus, RuntimeConfidence, RuntimeFact,
    RuntimeKind, Severity, SourceSpan, TargetDsa, ThreatClass,
};

#[derive(Debug, Default)]
pub struct RuntimePinOutput {
    pub findings: Vec<Finding>,
    pub assets: Vec<AssetRecord>,
}

/// Version boundaries for one scan, resolved once from the compatibility database.
struct Boundaries<'a> {
    db: &'a CompatDb,
    openssl: Option<CompatVersion>,
    go: Option<CompatVersion>,
    openssh: Option<CompatVersion>,
    envoy: Option<CompatVersion>,
    caddy: Option<CompatVersion>,
    jsse: Option<CompatVersion>,
    bouncycastle: Option<CompatVersion>,
}

impl<'a> Boundaries<'a> {
    fn new(db: &'a CompatDb) -> Self {
        Self {
            db,
            openssl: db.boundary_version(CompatOwner::OpenSsl),
            go: db.boundary_version(CompatOwner::GoTls),
            openssh: db.boundary_version(CompatOwner::OpenSsh),
            envoy: db.boundary_version(CompatOwner::Envoy),
            caddy: db.boundary_version(CompatOwner::Caddy),
            jsse: db.boundary_version(CompatOwner::Jsse),
            bouncycastle: db.boundary_version(CompatOwner::BouncyCastle),
        }
    }
}

/// Renders a boundary for action text (`"3.5"`), or `"?"` when the database has none.
fn show(boundary: Option<CompatVersion>) -> String {
    boundary.map_or_else(|| "?".to_string(), |v| v.to_string())
}

/// Renders a JDK boundary (`"27"` when minor is zero), or `"?"` when absent.
fn show_jdk(boundary: Option<CompatVersion>) -> String {
    match boundary {
        Some(v) if v.minor == 0 => v.major.to_string(),
        Some(v) => v.to_string(),
        None => "?".to_string(),
    }
}

/// `Some(true)` when `version >= boundary`; `None` when the database declares no boundary.
fn meets(version: (u32, u32), boundary: Option<CompatVersion>) -> Option<bool> {
    boundary.map(|b| version >= b.as_tuple())
}

#[derive(Debug, Clone)]
enum RuntimeStatus {
    Compatible {
        span: SourceSpan,
        confidence: RuntimeConfidence,
    },
    Legacy(SourceSpan),
    Unknown,
}

impl RuntimeStatus {
    /// Only positively confirmed runtimes (`Exact` or `InferredFromBaseImage`) may authorize
    /// an automated codemod; `InferredFromBuildTarget` never sets `safe_to_codemod`.
    fn safe_to_codemod(&self) -> bool {
        matches!(
            self,
            Self::Compatible {
                confidence: RuntimeConfidence::Exact | RuntimeConfidence::InferredFromBaseImage,
                ..
            }
        )
    }
}

pub fn evaluate(
    store: &FactStore,
    target_dsa: TargetDsa,
    scope: &ServiceScopeResolver,
    db: &CompatDb,
) -> RuntimePinOutput {
    let mut out = RuntimePinOutput::default();
    let b = Boundaries::new(db);

    for rt in &store.runtimes {
        if rt.kind == RuntimeKind::GoDebugDisableMlKem && rt.is_final_stage {
            out.findings.push(Finding {
                id: String::new(),
                rule: "LPQC003".to_string(),
                severity: Severity::High,
                threat_class: ThreatClass::HndlConfidentiality,
                readiness: ReadinessStatus::BlockedByPin,
                primary: rt.span.clone(),
                related: vec![],
                current_alg: "GODEBUG=tlsmlkem=0".to_string(),
                target_alg: "X25519MLKEM768".to_string(),
                size_budget: None,
                safe_to_codemod: false,
                mosca_urgent: false,
                action: format!("Remove `tlsmlkem=0` from Dockerfile `ENV GODEBUG` so Go {}+ retains default X25519MLKEM768 key exchange.", show(b.go)),
            });
        }
    }

    for proxy in &store.proxies {
        let target_path = proxy.span.path.as_str();
        let openssl_runtimes = scope.scoped_runtimes(target_path, &store.runtimes, |r| {
            matches!(r.kind, RuntimeKind::OpenSslHint | RuntimeKind::OsBaseImage)
        });
        let openssl_status = resolve_openssl_status(&openssl_runtimes, &b);

        match proxy.system {
            ProxySystem::Nginx => {
                evaluate_nginx_proxy(proxy, &openssl_status, &b, &mut out);
            }
            ProxySystem::OpenSsh => {
                let ssh_runtimes = scope.scoped_runtimes(target_path, &store.runtimes, |r| {
                    r.kind == RuntimeKind::OpenSshRuntime
                });
                let openssh_status = resolve_openssh_status(&ssh_runtimes, &openssl_status, &b);
                evaluate_openssh_proxy(proxy, &openssh_status, &b, &mut out);
            }
            ProxySystem::Envoy => {
                let envoy_runtimes = scope.scoped_runtimes(target_path, &store.runtimes, |r| {
                    r.kind == RuntimeKind::EnvoyRuntime
                });
                let envoy_status = resolve_envoy_status(&envoy_runtimes, &b);
                evaluate_envoy_proxy(proxy, &envoy_status, &b, &mut out);
            }
            ProxySystem::Caddy => {
                let caddy_runtimes = scope.scoped_runtimes(target_path, &store.runtimes, |r| {
                    r.kind == RuntimeKind::CaddyRuntime
                });
                let go_runtimes = scope.scoped_runtimes(target_path, &store.runtimes, |r| {
                    r.kind == RuntimeKind::GoToolchain
                });
                let go_status = resolve_go_status(&go_runtimes, &b);
                let caddy_status = resolve_caddy_status(&caddy_runtimes, &go_status, &b);
                evaluate_caddy_proxy(proxy, &caddy_status, &b, &mut out);
            }
            ProxySystem::CloudTlsPolicy => {
                evaluate_cloud_tls_policy(proxy, &mut out);
            }
            // Application-server header limits only feed blast-radius budgets (`LPQC011`).
            ProxySystem::SpringBoot | ProxySystem::Kestrel => {}
        }
    }

    for crypto in &store.cryptos {
        let target_path = crypto.span.path.as_str();
        let (effective_owner, kex_status) =
            resolve_kex_owner_status(crypto.kex_owner(), target_path, store, scope, &b);
        let godebug_disable = if effective_owner == KexOwner::GoTls {
            scope
                .scoped_runtimes(target_path, &store.runtimes, |r| {
                    r.kind == RuntimeKind::GoDebugDisableMlKem && r.is_final_stage
                })
                .into_iter()
                .next()
        } else {
            None
        };

        evaluate_crypto_fact(
            crypto,
            store,
            scope,
            effective_owner,
            &kex_status,
            godebug_disable,
            target_dsa,
            &b,
            &mut out,
        );
    }

    for cert in &store.certs {
        evaluate_cert_fact(cert, target_dsa, &mut out);
    }

    out
}

/// Maps a parsed version against a boundary: `Compatible`/`Legacy`, or `Unknown` without one.
fn classify(
    version: (u32, u32),
    boundary: Option<CompatVersion>,
    rt: &RuntimeFact,
) -> RuntimeStatus {
    match meets(version, boundary) {
        Some(true) => RuntimeStatus::Compatible {
            span: rt.span.clone(),
            confidence: rt.confidence,
        },
        Some(false) => RuntimeStatus::Legacy(rt.span.clone()),
        None => RuntimeStatus::Unknown,
    }
}

fn is_bctls_dependency(rt: &RuntimeFact) -> bool {
    if rt.kind != RuntimeKind::PackageDependency {
        return false;
    }
    let lower = rt.name.to_ascii_lowercase();
    let artifact = lower.rsplit(':').next().unwrap_or(&lower);
    artifact == "bctls" || artifact.starts_with("bctls-") || artifact == "bcjsse"
}

fn resolve_kex_owner_status(
    owner: KexOwner,
    target_path: &str,
    store: &FactStore,
    scope: &ServiceScopeResolver,
    b: &Boundaries<'_>,
) -> (KexOwner, RuntimeStatus) {
    match owner {
        KexOwner::GoTls => {
            let go_runtimes = scope.scoped_runtimes(target_path, &store.runtimes, |r| {
                r.kind == RuntimeKind::GoToolchain
            });
            (KexOwner::GoTls, resolve_go_status(&go_runtimes, b))
        }
        KexOwner::OpenSsl | KexOwner::DotNetOs => {
            // For .NET, `<TargetFramework>` (`DotNetRuntime`) only gates API availability,
            // never TLS KEX status; KEX follows the Linux container's OpenSSL or stays Unknown.
            let openssl_runtimes = scope.scoped_runtimes(target_path, &store.runtimes, |r| {
                matches!(r.kind, RuntimeKind::OpenSslHint | RuntimeKind::OsBaseImage)
            });
            (owner, resolve_openssl_status(&openssl_runtimes, b))
        }
        KexOwner::Jsse => {
            // `bctls` in the same `ServiceScope` replaces SunJSSE and takes precedence.
            let bctls_runtimes: Vec<&RuntimeFact> = scope
                .scoped_runtimes(target_path, &store.runtimes, is_bctls_dependency)
                .into_iter()
                .filter(|r| scope.same_service(target_path, &r.span.path, &store.runtimes))
                .collect();
            if !bctls_runtimes.is_empty() {
                return (
                    KexOwner::BouncyCastle,
                    resolve_bouncycastle_status(&bctls_runtimes, b),
                );
            }
            let final_jdk_images = scope.scoped_runtimes(target_path, &store.runtimes, |r| {
                r.kind == RuntimeKind::JdkRuntime
                    && r.is_final_stage
                    && matches!(
                        r.confidence,
                        RuntimeConfidence::Exact | RuntimeConfidence::InferredFromBaseImage
                    )
            });
            let build_jdk_targets = scope.scoped_runtimes(target_path, &store.runtimes, |r| {
                r.kind == RuntimeKind::JdkRuntime
                    && r.confidence == RuntimeConfidence::InferredFromBuildTarget
            });
            (
                KexOwner::Jsse,
                resolve_jsse_status(&final_jdk_images, &build_jdk_targets, b),
            )
        }
        KexOwner::BouncyCastle => {
            let bctls_runtimes: Vec<&RuntimeFact> = scope
                .scoped_runtimes(target_path, &store.runtimes, is_bctls_dependency)
                .into_iter()
                .filter(|r| scope.same_service(target_path, &r.span.path, &store.runtimes))
                .collect();
            (
                KexOwner::BouncyCastle,
                resolve_bouncycastle_status(&bctls_runtimes, b),
            )
        }
        KexOwner::RustlsAwsLc | KexOwner::RustlsRing => (owner, RuntimeStatus::Unknown),
    }
}

fn resolve_openssl_status(runtimes: &[&RuntimeFact], b: &Boundaries<'_>) -> RuntimeStatus {
    // Only final runtime stages (or non-Docker manifests) govern OpenSSL behavior.
    // Resolve each Dockerfile independently so a descendant stage in `Dockerfile` overrides
    // its own earlier stage without letting a higher-indexed stage in `Dockerfile.dev` mask
    // a legacy OpenSSL in `Dockerfile`.
    let mut by_path: BTreeMap<&str, Vec<&RuntimeFact>> = BTreeMap::new();
    for &rt in runtimes {
        if rt.is_final_stage
            && matches!(rt.kind, RuntimeKind::OpenSslHint | RuntimeKind::OsBaseImage)
        {
            by_path.entry(rt.span.path.as_str()).or_default().push(rt);
        }
    }

    let mut first_compatible: Option<RuntimeStatus> = None;
    for facts in by_path.values() {
        let status = resolve_openssl_status_single_file(facts, b);
        match status {
            RuntimeStatus::Legacy(_) => return status,
            RuntimeStatus::Compatible { .. } => {
                if first_compatible.is_none() {
                    first_compatible = Some(status);
                }
            }
            RuntimeStatus::Unknown => {}
        }
    }

    first_compatible.unwrap_or(RuntimeStatus::Unknown)
}

fn resolve_openssl_status_single_file(
    runtimes: &[&RuntimeFact],
    b: &Boundaries<'_>,
) -> RuntimeStatus {
    let latest_hint = runtimes
        .iter()
        .copied()
        .filter(|rt| rt.kind == RuntimeKind::OpenSslHint)
        .filter_map(|rt| parse_major_minor(&rt.version_raw).map(|v| (v, rt)))
        .max_by_key(|(_, rt)| (rt.stage_index, rt.span.start_line));
    if let Some((version, rt)) = latest_hint {
        return classify(version, b.openssl, rt);
    }

    for rt in runtimes {
        if rt.kind == RuntimeKind::OsBaseImage {
            // Docker pulls digest-pinned references (`image:tag@sha256:...`) strictly by digest,
            // ignoring the tag; never confirm OpenSSL compatibility from an unverified tag.
            if rt.version_raw.contains('@') {
                continue;
            }
            let short_lower = rt.name.to_ascii_lowercase();
            let full_candidate = rt.version_raw.trim().to_ascii_lowercase();
            let full_lower = if full_candidate == short_lower
                || full_candidate.rsplit('/').next() == Some(short_lower.as_str())
            {
                full_candidate.as_str()
            } else {
                short_lower.as_str()
            };
            match b.db.openssl_image_is_modern_ref(full_lower, &short_lower) {
                Some(true) => {
                    return RuntimeStatus::Compatible {
                        span: rt.span.clone(),
                        confidence: rt.confidence,
                    };
                }
                Some(false) => return RuntimeStatus::Legacy(rt.span.clone()),
                None => {}
            }
        }
    }

    RuntimeStatus::Unknown
}

fn resolve_jsse_status(
    final_images: &[&RuntimeFact],
    build_targets: &[&RuntimeFact],
    b: &Boundaries<'_>,
) -> RuntimeStatus {
    // Precedence: final-stage image (`Exact`, then `InferredFromBaseImage`) beats any build target,
    // even when the declared final-stage image carries an unconfirmed tag like `latest` or `27-ea`.
    if !final_images.is_empty() {
        for want in [
            RuntimeConfidence::Exact,
            RuntimeConfidence::InferredFromBaseImage,
        ] {
            for rt in final_images {
                if rt.confidence == want
                    && let Some(version) = parse_jdk_version(&rt.version_raw)
                {
                    return classify(version, b.jsse, rt);
                }
            }
        }
        return RuntimeStatus::Unknown;
    }

    // Build target decides only when no final-stage image evidence exists.
    // A build target below the boundary is `Unknown` (never `Legacy`), because older bytecode may
    // run on a newer JDK. A build target at or above the boundary reports `Compatible`, with
    // `InferredFromBuildTarget` confidence so `safe_to_codemod` stays false.
    let best_target = build_targets
        .iter()
        .filter_map(|rt| parse_jdk_version(&rt.version_raw).map(|v| (v, *rt)))
        .max_by(|(va, _), (vb, _)| va.cmp(vb));
    if let Some((version, rt)) = best_target
        && meets(version, b.jsse) == Some(true)
    {
        return RuntimeStatus::Compatible {
            span: rt.span.clone(),
            confidence: RuntimeConfidence::InferredFromBuildTarget,
        };
    }

    RuntimeStatus::Unknown
}

fn resolve_bouncycastle_status(
    bctls_runtimes: &[&RuntimeFact],
    b: &Boundaries<'_>,
) -> RuntimeStatus {
    for rt in bctls_runtimes {
        if let Some(version) = parse_major_minor(&rt.version_raw) {
            return classify(version, b.bouncycastle, rt);
        }
    }
    RuntimeStatus::Unknown
}

fn resolve_go_status(runtimes: &[&RuntimeFact], b: &Boundaries<'_>) -> RuntimeStatus {
    // Prefer exact `go.mod` toolchain declarations, then fallback to builder `FROM golang:...` stage.
    for rt in runtimes {
        if rt.kind == RuntimeKind::GoToolchain
            && rt.confidence == RuntimeConfidence::Exact
            && let Some(version) = parse_major_minor(&rt.version_raw)
        {
            return classify(version, b.go, rt);
        }
    }

    let mut builder_go: Vec<&&RuntimeFact> = runtimes
        .iter()
        .filter(|r| {
            r.kind == RuntimeKind::GoToolchain
                && r.confidence == RuntimeConfidence::InferredFromBaseImage
        })
        .collect();
    builder_go.sort_by_key(|a| std::cmp::Reverse(a.stage_index));
    for rt in builder_go {
        if let Some(version) = parse_major_minor(&rt.version_raw) {
            return classify(version, b.go, rt);
        }
    }

    RuntimeStatus::Unknown
}

fn resolve_openssh_status(
    runtimes: &[&RuntimeFact],
    openssl_status: &RuntimeStatus,
    b: &Boundaries<'_>,
) -> RuntimeStatus {
    for rt in runtimes {
        if rt.kind == RuntimeKind::OpenSshRuntime
            && let Some(version) = parse_major_minor(&rt.version_raw)
        {
            return classify(version, b.openssh, rt);
        }
    }
    openssl_status.clone()
}

fn resolve_envoy_status(runtimes: &[&RuntimeFact], b: &Boundaries<'_>) -> RuntimeStatus {
    for rt in runtimes {
        if rt.kind == RuntimeKind::EnvoyRuntime && rt.is_final_stage {
            let tag = rt.version_raw.split(':').nth(1).unwrap_or(&rt.version_raw);
            if let Some(version) = parse_major_minor(tag) {
                return classify(version, b.envoy, rt);
            }
        }
    }
    RuntimeStatus::Unknown
}

fn resolve_caddy_status(
    runtimes: &[&RuntimeFact],
    go_status: &RuntimeStatus,
    b: &Boundaries<'_>,
) -> RuntimeStatus {
    for rt in runtimes {
        if rt.kind == RuntimeKind::CaddyRuntime && rt.is_final_stage {
            let tag = rt.version_raw.split(':').nth(1).unwrap_or(&rt.version_raw);
            if let Some(version) = parse_major_minor(tag) {
                return classify(version, b.caddy, rt);
            }
        }
    }
    go_status.clone()
}

/// Parses a GA JDK version (`"27"`, `"21-jre"`, `"27.0.1_4"`, `"1.8"`, `"8u412"`).
/// Rejects pre-release / early-access tags (`27-ea`, `27-rc1`, `27-beta`, `27-alpha`,
/// `27-snapshot`) so unconfirmed builds never resolve Compatible.
fn parse_jdk_version(raw: &str) -> Option<(u32, u32)> {
    let cleaned = raw
        .trim()
        .trim_start_matches(['v', '=', '>', '<', '~', '^']);
    let lower = cleaned.to_ascii_lowercase();
    if lower
        .split(['-', '_', '+', '.', ' '])
        .any(is_prerelease_jdk_segment)
    {
        return None;
    }
    let token = cleaned
        .split(['-', '_', '+', ' '])
        .next()
        .unwrap_or(cleaned);
    let mut parts = token.split('.');
    let maj_str: String = parts
        .next()?
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let maj = maj_str.parse::<u32>().ok()?;
    let min = match parts.next() {
        Some(m) => {
            let min_str: String = m.chars().take_while(|c| c.is_ascii_digit()).collect();
            if min_str.is_empty() {
                return None;
            }
            min_str.parse::<u32>().ok()?
        }
        None => 0,
    };
    Some((maj, min))
}

fn is_prerelease_jdk_segment(seg: &str) -> bool {
    if matches!(
        seg,
        "ea" | "internal"
            | "alpha"
            | "beta"
            | "rc"
            | "snapshot"
            | "nightly"
            | "dev"
            | "preview"
            | "pre"
            | "milestone"
            | "canary"
            | "experimental"
            | "early"
            | "unconfirmed"
    ) {
        return true;
    }
    let all_digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    seg.strip_prefix("ea").is_some_and(all_digits)
        || seg.strip_prefix("rc").is_some_and(all_digits)
        || seg.strip_prefix("alpha").is_some_and(all_digits)
        || seg.strip_prefix("beta").is_some_and(all_digits)
        || seg.strip_prefix("preview").is_some_and(all_digits)
        || seg.strip_prefix('m').is_some_and(all_digits)
}

fn parse_major_minor(raw: &str) -> Option<(u32, u32)> {
    let cleaned = raw
        .trim()
        .trim_start_matches(['v', '=', '>', '<', '~', '^']);
    let mut parts = cleaned.split('.');
    let maj_str: String = parts
        .next()?
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let min_str: String = parts
        .next()?
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let maj = maj_str.parse::<u32>().ok()?;
    let min = min_str.parse::<u32>().ok()?;
    Some((maj, min))
}

fn evaluate_nginx_proxy(
    proxy: &ProxyFact,
    openssl_status: &RuntimeStatus,
    b: &Boundaries<'_>,
    out: &mut RuntimePinOutput,
) {
    let openssl = show(b.openssl);
    match proxy.directive {
        ProxyDirective::SslProtocols => {
            let has_legacy_proto = proxy.values.iter().any(|v| {
                matches!(
                    v.as_str(),
                    "SSLv2" | "SSLv3" | "TLSv1" | "TLSv1.0" | "TLSv1.1"
                )
            });
            if has_legacy_proto {
                out.findings.push(Finding {
                    id: String::new(),
                    rule: "LPQC002".to_string(),
                    severity: Severity::Critical,
                    threat_class: ThreatClass::HygieneObsolete,
                    readiness: ReadinessStatus::BlockedByPin,
                    primary: proxy.span.clone(),
                    related: vec![],
                    current_alg: proxy.values.join(" "),
                    target_alg: "TLSv1.3".to_string(),
                    size_budget: None,
                    safe_to_codemod: false,
                    mosca_urgent: false,
                    action: "Remove deprecated SSL/TLS < 1.2 protocols from Nginx ssl_protocols."
                        .to_string(),
                });
            }

            let allows_tls13 = proxy.values.iter().any(|v| v == "TLSv1.3");
            if !allows_tls13 {
                emit_tls_pin_or_runtime(
                    proxy.span.clone(),
                    proxy.values.join(" "),
                    "TLSv1.3 (X25519MLKEM768)",
                    &format!("Enable TLSv1.3 so OpenSSL {openssl}+ can negotiate X25519MLKEM768."),
                    &format!(
                        "Upgrade base image to OpenSSL {openssl}+ and enable TLSv1.3 in Nginx."
                    ),
                    openssl_status,
                    b,
                    out,
                );
            } else {
                match openssl_status {
                    RuntimeStatus::Compatible { .. } => {
                        out.assets.push(make_asset(
                            "nginx-tls-1.3",
                            "Nginx TLS 1.3",
                            "protocol",
                            Some("key-agree"),
                            Some("X25519MLKEM768"),
                            None,
                            Some(3),
                            None,
                            ReadinessStatus::ReadyByDefault,
                            ThreatClass::HndlConfidentiality,
                            false,
                            proxy.span.clone(),
                        ));
                    }
                    RuntimeStatus::Legacy(rt_span) => {
                        out.findings.push(Finding {
                            id: String::new(),
                            rule: "LPQC004".to_string(),
                            severity: Severity::High,
                            threat_class: ThreatClass::HndlConfidentiality,
                            readiness: ReadinessStatus::BlockedByRuntime,
                            primary: proxy.span.clone(),
                            related: vec![rt_span.clone()],
                            current_alg: format!("TLSv1.3 (classical OpenSSL < {openssl})"),
                            target_alg: "X25519MLKEM768".to_string(),
                            size_budget: None,
                            safe_to_codemod: false,
                            mosca_urgent: false,
                            action: format!("Upgrade container base image to OpenSSL {openssl}+ (e.g., Debian Trixie or Alpine 3.22+) before enabling PQC curves."),
                        });
                    }
                    RuntimeStatus::Unknown => {}
                }
            }
        }
        ProxyDirective::SslEcdhCurve => {
            let joined = proxy.values.join(":");
            if joined.to_ascii_uppercase().contains("MLKEM") {
                out.assets.push(make_asset(
                    "nginx-ssl-ecdh-curve",
                    &joined,
                    "algorithm",
                    Some("kem"),
                    Some(&joined),
                    None,
                    Some(3),
                    None,
                    ReadinessStatus::QuantumSafe,
                    ThreatClass::HndlConfidentiality,
                    false,
                    proxy.span.clone(),
                ));
                return;
            }

            emit_tls_pin_or_runtime(
                proxy.span.clone(),
                joined,
                "X25519MLKEM768",
                &format!(
                    "Remove or update classical ssl_ecdh_curve pin so OpenSSL {openssl}+ defaults to X25519MLKEM768."
                ),
                &format!(
                    "Upgrade base image to OpenSSL {openssl}+ before updating ssl_ecdh_curve; modifying Nginx now would fail nginx -t."
                ),
                openssl_status,
                b,
                out,
            );
        }
        _ => {}
    }
}

fn evaluate_envoy_proxy(
    proxy: &ProxyFact,
    envoy_status: &RuntimeStatus,
    b: &Boundaries<'_>,
    out: &mut RuntimePinOutput,
) {
    let envoy = show(b.envoy);
    match proxy.directive {
        ProxyDirective::TlsMinVersion => {
            if proxy.values.iter().any(|v| {
                let l = v.to_ascii_lowercase();
                l == "tlsv1_0" || l == "tlsv1_1" || l == "tlsv1"
            }) {
                out.findings.push(Finding {
                    id: String::new(),
                    rule: "LPQC002".to_string(),
                    severity: Severity::Critical,
                    threat_class: ThreatClass::HygieneObsolete,
                    readiness: ReadinessStatus::BlockedByPin,
                    primary: proxy.span.clone(),
                    related: vec![],
                    current_alg: proxy.values.join(" "),
                    target_alg: "TLSv1_3".to_string(),
                    size_budget: None,
                    safe_to_codemod: false,
                    mosca_urgent: false,
                    action:
                        "Remove deprecated TLSv1_0/TLSv1_1 minimum version from Envoy tls_params."
                            .to_string(),
                });
            }
        }
        ProxyDirective::TlsMaxVersion => {
            if proxy.values.iter().any(|v| {
                matches!(
                    v.to_ascii_lowercase().as_str(),
                    "tlsv1_0" | "tlsv1_1" | "tlsv1_2"
                )
            }) {
                let before_len = out.findings.len();
                emit_tls_pin_or_runtime(
                    proxy.span.clone(),
                    proxy.values.join(" "),
                    "TLSv1_3 (X25519MLKEM768)",
                    "Raise Envoy tls_maximum_protocol_version to TLSv1_3 and configure X25519MLKEM768.",
                    &format!(
                        "Upgrade Envoy to v{envoy}+ (BoringSSL ML-KEM) before enabling TLSv1_3/X25519MLKEM768."
                    ),
                    envoy_status,
                    b,
                    out,
                );
                for f in &mut out.findings[before_len..] {
                    f.safe_to_codemod = false;
                }
            }
        }
        ProxyDirective::EcdhCurves => {
            let joined = proxy.values.join(":");
            if joined.to_ascii_uppercase().contains("MLKEM") {
                out.assets.push(make_asset(
                    "envoy-ecdh-curves",
                    &joined,
                    "algorithm",
                    Some("kem"),
                    Some(&joined),
                    None,
                    Some(3),
                    None,
                    ReadinessStatus::QuantumSafe,
                    ThreatClass::HndlConfidentiality,
                    false,
                    proxy.span.clone(),
                ));
                return;
            }
            let before_len = out.findings.len();
            emit_tls_pin_or_runtime(
                proxy.span.clone(),
                joined,
                "X25519MLKEM768",
                "Update Envoy tls_params.ecdh_curves to include X25519MLKEM768 with classical fallback.",
                &format!(
                    "Upgrade Envoy to v{envoy}+ (BoringSSL ML-KEM) before updating ecdh_curves."
                ),
                envoy_status,
                b,
                out,
            );
            for f in &mut out.findings[before_len..] {
                f.safe_to_codemod = false;
            }
        }
        _ => {}
    }
}

fn evaluate_caddy_proxy(
    proxy: &ProxyFact,
    caddy_status: &RuntimeStatus,
    b: &Boundaries<'_>,
    out: &mut RuntimePinOutput,
) {
    let (caddy, go) = (show(b.caddy), show(b.go));
    match proxy.directive {
        ProxyDirective::TlsMinVersion => {
            let has_legacy = proxy.values.iter().any(|v| {
                matches!(
                    v.to_ascii_lowercase().as_str(),
                    "ssl3" | "tls1.0" | "tls1.1"
                )
            });
            if has_legacy {
                out.findings.push(Finding {
                    id: String::new(),
                    rule: "LPQC002".to_string(),
                    severity: Severity::Critical,
                    threat_class: ThreatClass::HygieneObsolete,
                    readiness: ReadinessStatus::BlockedByPin,
                    primary: proxy.span.clone(),
                    related: vec![],
                    current_alg: proxy.values.join(" "),
                    target_alg: "tls1.3".to_string(),
                    size_budget: None,
                    safe_to_codemod: false,
                    mosca_urgent: false,
                    action: "Remove legacy tls1.0/tls1.1 protocols from Caddyfile `tls` block."
                        .to_string(),
                });
            }
            let max_capped_12 = proxy.values.len() >= 2
                && proxy
                    .values
                    .last()
                    .is_some_and(|v| v.eq_ignore_ascii_case("tls1.2"));
            if max_capped_12 {
                let before_len = out.findings.len();
                emit_tls_pin_or_runtime(
                    proxy.span.clone(),
                    proxy.values.join(" "),
                    "tls1.3 (x25519mlkem768)",
                    &format!(
                        "Allow tls1.3 in Caddyfile `tls {{ protocols ... }}` so Caddy {caddy}+ negotiates x25519mlkem768."
                    ),
                    &format!("Upgrade Caddy to {caddy}+ (Go {go}+) and allow tls1.3."),
                    caddy_status,
                    b,
                    out,
                );
                for f in &mut out.findings[before_len..] {
                    f.safe_to_codemod = false;
                }
            }
        }
        ProxyDirective::EcdhCurves => {
            let joined = proxy.values.join(" ");
            if joined.to_ascii_uppercase().contains("MLKEM") {
                out.assets.push(make_asset(
                    "caddy-tls-curves",
                    &joined,
                    "algorithm",
                    Some("kem"),
                    Some(&joined),
                    None,
                    Some(3),
                    None,
                    ReadinessStatus::QuantumSafe,
                    ThreatClass::HndlConfidentiality,
                    false,
                    proxy.span.clone(),
                ));
                return;
            }
            let before_len = out.findings.len();
            emit_tls_pin_or_runtime(
                proxy.span.clone(),
                joined,
                "x25519mlkem768",
                "Remove classical `curves` pin or include `x25519mlkem768` in Caddyfile `tls` block.",
                &format!("Upgrade Caddy to {caddy}+ (Go {go}+) before configuring PQC curves."),
                caddy_status,
                b,
                out,
            );
            for f in &mut out.findings[before_len..] {
                f.safe_to_codemod = false;
            }
        }
        _ => {}
    }
}

fn evaluate_cloud_tls_policy(proxy: &ProxyFact, out: &mut RuntimePinOutput) {
    let joined = proxy.values.join(" ");
    let upper = joined.to_ascii_uppercase();
    if upper.contains("-PQ-") || upper.contains("MLKEM") {
        out.assets.push(make_asset(
            "cloud-tls-policy",
            &joined,
            "protocol",
            Some("kem"),
            Some(&joined),
            None,
            Some(3),
            None,
            ReadinessStatus::QuantumSafe,
            ThreatClass::HndlConfidentiality,
            false,
            proxy.span.clone(),
        ));
        return;
    }

    let is_legacy = upper.contains("2016")
        || upper.contains("TLS_1_0")
        || upper.contains("TLS_1_1")
        || upper == "TLSV1"
        || upper == "1.0"
        || upper == "1.1"
        || upper.contains("TLSV1_2016");

    if is_legacy {
        out.findings.push(Finding {
            id: String::new(),
            rule: "LPQC002".to_string(),
            severity: Severity::Critical,
            threat_class: ThreatClass::HygieneObsolete,
            readiness: ReadinessStatus::BlockedByPin,
            primary: proxy.span.clone(),
            related: vec![],
            current_alg: joined,
            target_alg: "ELBSecurityPolicy-TLS13-1-2-PQ-2025-07 / TLS 1.3 PQ".to_string(),
            size_budget: None,
            safe_to_codemod: false,
            mosca_urgent: false,
            action:
                "Replace legacy TLS 1.0/1.1 cloud listener policy with a TLS 1.3 PQ-enabled policy."
                    .to_string(),
        });
    } else {
        out.findings.push(Finding {
            id: String::new(),
            rule: "LPQC003".to_string(),
            severity: Severity::High,
            threat_class: ThreatClass::HndlConfidentiality,
            readiness: ReadinessStatus::BlockedByPin,
            primary: proxy.span.clone(),
            related: vec![],
            current_alg: joined,
            target_alg: "ELBSecurityPolicy-TLS13-1-2-PQ-2025-07 / TLS 1.3 PQ".to_string(),
            size_budget: None,
            safe_to_codemod: false,
            mosca_urgent: false,
            action: "Update managed cloud TLS policy in Terraform to a PQ-enabled TLS 1.3 policy (e.g. `ELBSecurityPolicy-TLS13-1-2-PQ-2025-07`)."
                .to_string(),
        });
    }
}

fn evaluate_openssh_proxy(
    proxy: &ProxyFact,
    openssh_status: &RuntimeStatus,
    b: &Boundaries<'_>,
    out: &mut RuntimePinOutput,
) {
    let openssh = show(b.openssh);
    match proxy.directive {
        ProxyDirective::KexAlgorithms => {
            let joined = proxy.values.join(",");
            let list = KexList::parse(&proxy.values);

            match list.modifier {
                // `+list` appends to and `^list` prepends to the defaults, so the default
                // `mlkem768x25519-sha256` of a compatible OpenSSH stays offered.
                Some('+') | Some('^') => {
                    out.assets.push(kex_asset(&list, &joined, proxy));
                    return;
                }
                // `-list` removes patterns from the defaults: only a finding when a pattern
                // removes the PQC KEX.
                Some('-') => {
                    if !list.removes_mlkem() {
                        out.assets.push(kex_asset(&list, &joined, proxy));
                        return;
                    }
                }
                // Explicit list: replaces the defaults entirely.
                _ => {
                    if list.has_pqc() {
                        out.assets.push(kex_asset(&list, &joined, proxy));
                        return;
                    }
                }
            }

            let subtractive = list.modifier == Some('-');
            let (related, safe_to_codemod, readiness, rule, action) = match openssh_status {
                RuntimeStatus::Legacy(rt_span) => (
                    vec![rt_span.clone()],
                    false,
                    ReadinessStatus::BlockedByRuntime,
                    "LPQC004",
                    format!("Upgrade OpenSSH to {openssh}+ before removing or updating KexAlgorithms."),
                ),
                // The codemod only prepends to explicit lists; a `-` exclusion is a deliberate
                // operator choice that needs a human edit.
                _ if subtractive => (
                    match openssh_status {
                        RuntimeStatus::Compatible { span: rt_span, .. } => vec![rt_span.clone()],
                        _ => vec![],
                    },
                    false,
                    ReadinessStatus::BlockedByPin,
                    "LPQC005",
                    "KexAlgorithms `-` list removes mlkem768x25519-sha256 from the OpenSSH defaults; drop that pattern from the exclusion list.".to_string(),
                ),
                RuntimeStatus::Compatible { span: rt_span, .. } => (
                    vec![rt_span.clone()],
                    openssh_status.safe_to_codemod(),
                    ReadinessStatus::BlockedByPin,
                    "LPQC005",
                    format!("Remove classical KexAlgorithms pin or prepend mlkem768x25519-sha256 on OpenSSH {openssh}+."),
                ),
                RuntimeStatus::Unknown => (
                    vec![],
                    false,
                    ReadinessStatus::BlockedByPin,
                    "LPQC005",
                    format!("Verify OpenSSH >= {openssh} runtime and remove classical KexAlgorithms pin."),
                ),
            };

            out.findings.push(Finding {
                id: String::new(),
                rule: rule.to_string(),
                severity: Severity::High,
                threat_class: ThreatClass::HndlConfidentiality,
                readiness,
                primary: proxy.span.clone(),
                related,
                current_alg: joined,
                target_alg: "mlkem768x25519-sha256".to_string(),
                size_budget: None,
                safe_to_codemod,
                mosca_urgent: false,
                action,
            });
        }
        ProxyDirective::HostKeyAlgorithms => {
            out.findings.push(Finding {
                id: String::new(),
                rule: "LPQC008".to_string(),
                severity: Severity::Medium,
                threat_class: ThreatClass::ForgeLaterLongLived,
                readiness: ReadinessStatus::ExternalBlocker,
                primary: proxy.span.clone(),
                related: vec![],
                current_alg: proxy.values.join(","),
                target_alg: "ML-DSA host authentication (pending OpenSSH standard)".to_string(),
                size_budget: None,
                safe_to_codemod: false,
                mosca_urgent: false,
                action: "Track OpenSSH post-quantum host key signature standardization; session KEX remains protected separately."
                    .to_string(),
            });
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_crypto_fact(
    crypto: &CryptoFact,
    store: &FactStore,
    scope: &ServiceScopeResolver,
    effective_owner: KexOwner,
    rt_status: &RuntimeStatus,
    godebug_disable: Option<&RuntimeFact>,
    target_dsa: TargetDsa,
    b: &Boundaries<'_>,
    out: &mut RuntimePinOutput,
) {
    let (go, openssl) = (show(b.go), show(b.openssl));
    if crypto.is_obsolete_draft {
        out.findings.push(Finding {
            id: String::new(),
            rule: "LPQC001".to_string(),
            severity: Severity::Critical,
            threat_class: ThreatClass::HygieneObsolete,
            readiness: ReadinessStatus::ObsoleteDraft,
            primary: crypto.span.clone(),
            related: vec![],
            current_alg: crypto.algorithm.clone(),
            target_alg: "X25519MLKEM768 / ML-DSA-65".to_string(),
            size_budget: None,
            safe_to_codemod: false,
            mosca_urgent: false,
            action: format!(
                "Replace pre-standard draft `{}` with finalized NIST FIPS 203/204/205 identifiers.",
                crypto.algorithm
            ),
        });
        return;
    }

    match crypto.purpose {
        CryptoPurpose::ProtocolConfig => {
            let lower = crypto.algorithm.to_ascii_lowercase();
            let has_deprecated = lower.split([',', ' ', ';']).any(|raw_tok| {
                let tok = raw_tok.trim();
                matches!(
                    tok,
                    "sslv2" | "sslv2hello" | "sslv3" | "tlsv1" | "tlsv1.0" | "tlsv1.1"
                ) || tok.contains("10")
                    || tok.contains("11")
                    || tok.contains("tlsv1.0")
                    || tok.contains("tlsv1.1")
                    || tok.ends_with("tlsv1")
                    || tok.contains("tlsv1_1")
                    || tok.contains("sslv2")
                    || tok.contains("sslv3")
            });
            let allows_tls13 = lower.contains("tlsv1.3") || lower.contains("tlsv1_3");
            let is_tls12_cap_api = crypto.api_symbol.contains("Max")
                || crypto.api_symbol.contains("max")
                || matches!(
                    crypto.api_symbol.as_str(),
                    "SSLContext.getInstance"
                        | "SSLParameters.setProtocols"
                        | "SSLParameters.setEnabledProtocols"
                        | "System.setProperty(jdk.tls.client.protocols)"
                        | "EnabledSslProtocols"
                        | "SslProtocols"
                        | "ServicePointManager.SecurityProtocol"
                        | "SslStream.AuthenticateAsServer"
                        | "SslStream.AuthenticateAsClient"
                        | "SslStream.AuthenticateAsServerAsync"
                        | "SslStream.AuthenticateAsClientAsync"
                );
            if has_deprecated {
                out.findings.push(Finding {
                    id: String::new(),
                    rule: "LPQC002".to_string(),
                    severity: Severity::Critical,
                    threat_class: ThreatClass::HygieneObsolete,
                    readiness: ReadinessStatus::BlockedByPin,
                    primary: crypto.span.clone(),
                    related: vec![],
                    current_alg: crypto.algorithm.clone(),
                    target_alg: "TLS 1.3".to_string(),
                    size_budget: None,
                    safe_to_codemod: false,
                    mosca_urgent: false,
                    action: "Upgrade deprecated TLS < 1.2 protocol bound to TLS 1.3.".to_string(),
                });
            } else if !allows_tls13
                && (lower.contains("12") || lower.contains("tlsv1.2") || lower.contains("tlsv1_2"))
                && is_tls12_cap_api
            {
                emit_tls_pin_or_runtime_with_owner(
                    crypto.span.clone(),
                    crypto.algorithm.clone(),
                    "TLS 1.3 (X25519MLKEM768)",
                    "Raise maximum TLS version to TLS 1.3 so hybrid PQC key exchange can negotiate.",
                    "Upgrade runtime toolchain and raise maximum TLS version to TLS 1.3.",
                    rt_status,
                    Some(effective_owner),
                    b,
                    out,
                );
            }
        }
        CryptoPurpose::KeyExchange => {
            let upper = crypto.algorithm.to_ascii_uppercase();
            if upper.contains("MLKEM") || upper.contains("ML-KEM") {
                out.assets.push(make_asset(
                    &format!("crypto-kex-{}", crypto.span.start_line),
                    &crypto.algorithm,
                    "algorithm",
                    Some("kem"),
                    Some(&crypto.algorithm),
                    None,
                    Some(3),
                    None,
                    ReadinessStatus::QuantumSafe,
                    ThreatClass::HndlConfidentiality,
                    false,
                    crypto.span.clone(),
                ));
                return;
            }

            if !crypto.is_explicit_pin {
                if effective_owner == KexOwner::GoTls
                    && matches!(rt_status, RuntimeStatus::Compatible { .. })
                    && let Some(gd) = godebug_disable
                {
                    out.findings.push(Finding {
                        id: String::new(),
                        rule: "LPQC003".to_string(),
                        severity: Severity::High,
                        threat_class: ThreatClass::HndlConfidentiality,
                        readiness: ReadinessStatus::BlockedByPin,
                        primary: crypto.span.clone(),
                        related: vec![gd.span.clone()],
                        current_alg: "crypto/tls default (GODEBUG=tlsmlkem=0)".to_string(),
                        target_alg: "X25519MLKEM768".to_string(),
                        size_budget: None,
                        safe_to_codemod: false,
                        mosca_urgent: false,
                        action: format!("Remove `tlsmlkem=0` from container GODEBUG so Go {go}+ retains default X25519MLKEM768 key exchange."),
                    });
                    return;
                }
                match rt_status {
                    RuntimeStatus::Compatible { .. } => {
                        out.assets.push(make_asset(
                            &format!("crypto-default-kex-{}", crypto.span.start_line),
                            &format!("{} default", crypto.library),
                            "protocol",
                            Some("kem"),
                            Some("X25519MLKEM768"),
                            None,
                            Some(3),
                            None,
                            ReadinessStatus::ReadyByDefault,
                            ThreatClass::HndlConfidentiality,
                            false,
                            crypto.span.clone(),
                        ));
                    }
                    RuntimeStatus::Legacy(rt_span) => {
                        let action = match effective_owner {
                            KexOwner::GoTls | KexOwner::OpenSsl => format!(
                                "Upgrade Go (>= {go}) or OpenSSL (>= {openssl}) base runtime to enable default X25519MLKEM768."
                            ),
                            KexOwner::Jsse => format!(
                                "Upgrade final-stage JDK runtime to JDK {}+ (JEP 527) to enable default X25519MLKEM768.",
                                show_jdk(b.jsse)
                            ),
                            KexOwner::BouncyCastle => format!(
                                "Upgrade Bouncy Castle TLS (`bctls` >= {}) to enable default X25519MLKEM768.",
                                show(b.bouncycastle)
                            ),
                            KexOwner::DotNetOs => format!(
                                "Upgrade Linux container base image to OpenSSL >= {openssl} so .NET delegates TLS 1.3 to hybrid X25519MLKEM768."
                            ),
                            KexOwner::RustlsAwsLc | KexOwner::RustlsRing => {
                                "Upgrade TLS runtime to enable default X25519MLKEM768.".to_string()
                            }
                        };
                        out.findings.push(Finding {
                            id: String::new(),
                            rule: "LPQC004".to_string(),
                            severity: Severity::High,
                            threat_class: ThreatClass::HndlConfidentiality,
                            readiness: ReadinessStatus::BlockedByRuntime,
                            primary: crypto.span.clone(),
                            related: vec![rt_span.clone()],
                            current_alg: format!("{} (legacy runtime)", crypto.library),
                            target_alg: "X25519MLKEM768".to_string(),
                            size_budget: None,
                            safe_to_codemod: false,
                            mosca_urgent: false,
                            action,
                        });
                    }
                    RuntimeStatus::Unknown => {
                        let action = match effective_owner {
                            KexOwner::GoTls | KexOwner::OpenSsl => {
                                "Declare Go/OpenSSL runtime version in go.mod or Dockerfile to verify default PQC KEX."
                                    .to_string()
                            }
                            KexOwner::Jsse => format!(
                                "Declare final-stage JDK runtime image (JDK {}+) in Dockerfile to verify default PQC KEX.",
                                show_jdk(b.jsse)
                            ),
                            KexOwner::BouncyCastle => {
                                "Confirm Bouncy Castle TLS (`bctls`) version and hybrid PQC compatibility boundary before relying on default PQC KEX."
                                    .to_string()
                            }
                            KexOwner::DotNetOs => format!(
                                "Declare a Linux container image with OpenSSL >= {openssl} in Dockerfile to verify .NET default PQC KEX (Windows Schannel is not verifiable from the repo)."
                            ),
                            KexOwner::RustlsAwsLc | KexOwner::RustlsRing => {
                                "Declare TLS runtime version to verify default PQC KEX.".to_string()
                            }
                        };
                        out.findings.push(Finding {
                            id: String::new(),
                            rule: "LPQC006".to_string(),
                            severity: Severity::Medium,
                            threat_class: ThreatClass::HndlConfidentiality,
                            readiness: ReadinessStatus::UnknownRuntime,
                            primary: crypto.span.clone(),
                            related: vec![],
                            current_alg: format!("{} (unverified runtime)", crypto.library),
                            target_alg: "X25519MLKEM768".to_string(),
                            size_budget: None,
                            safe_to_codemod: false,
                            mosca_urgent: false,
                            action,
                        });
                    }
                }
                return;
            }

            let runtime_action = match effective_owner {
                KexOwner::GoTls | KexOwner::OpenSsl => format!(
                    "Upgrade runtime (Go >= {go} / OpenSSL >= {openssl}) before removing classical curve pin."
                ),
                KexOwner::Jsse => format!(
                    "Upgrade final-stage JDK runtime to JDK {}+ before removing classical named-groups pin.",
                    show_jdk(b.jsse)
                ),
                KexOwner::BouncyCastle => format!(
                    "Upgrade Bouncy Castle TLS (`bctls` >= {}) before removing classical curve pin.",
                    show(b.bouncycastle)
                ),
                KexOwner::DotNetOs => format!(
                    "Upgrade Linux container base image to OpenSSL >= {openssl} before removing classical TLS pin."
                ),
                KexOwner::RustlsAwsLc | KexOwner::RustlsRing => {
                    "Upgrade TLS runtime before removing classical curve pin.".to_string()
                }
            };
            emit_tls_pin_or_runtime_with_owner(
                crypto.span.clone(),
                crypto.algorithm.clone(),
                "X25519MLKEM768",
                "Remove classical curve pin so runtime defaults to X25519MLKEM768.",
                &runtime_action,
                rt_status,
                Some(effective_owner),
                b,
                out,
            );
        }
        CryptoPurpose::SignatureEphemeralToken => {
            if crypto.algorithm.to_ascii_uppercase().starts_with("ML-DSA") {
                out.assets.push(make_asset(
                    &format!("jwt-pqc-{}", crypto.span.start_line),
                    &crypto.algorithm,
                    "algorithm",
                    Some("signature"),
                    Some(&crypto.algorithm),
                    None,
                    pqc_sig_nist_level(&crypto.algorithm).or(Some(target_dsa.nist_quantum_level())),
                    None,
                    ReadinessStatus::QuantumSafe,
                    ThreatClass::ForgeLaterEphemeral,
                    false,
                    crypto.span.clone(),
                ));
                return;
            }

            let dep_spans: Vec<SourceSpan> = store
                .runtimes
                .iter()
                .filter(|r| {
                    r.kind == RuntimeKind::PackageDependency
                        && r.name.eq_ignore_ascii_case(&crypto.library)
                        && scope.same_service(&crypto.span.path, &r.span.path, &store.runtimes)
                })
                .map(|r| r.span.clone())
                .collect();

            out.findings.push(Finding {
                id: String::new(),
                rule: "LPQC007".to_string(),
                severity: Severity::Medium,
                threat_class: ThreatClass::ForgeLaterEphemeral,
                readiness: ReadinessStatus::ExternalBlocker,
                primary: crypto.span.clone(),
                related: dep_spans,
                current_alg: crypto.algorithm.clone(),
                target_alg: target_dsa.as_str().to_string(),
                size_budget: None,
                safe_to_codemod: false,
                mosca_urgent: false,
                action: format!(
                    "Track RFC 9964 ({}) support in `{}`; ephemeral JWT signing is Forge-Later (not HNDL).",
                    target_dsa.as_str(),
                    crypto.library
                ),
            });
        }
        CryptoPurpose::SignatureLongLived => {
            let upper_alg = crypto.algorithm.to_ascii_uppercase();
            if upper_alg.starts_with("ML-DSA")
                || upper_alg.starts_with("SLH-DSA")
                || upper_alg.starts_with("COMPOSITE-ML-DSA")
            {
                out.assets.push(make_asset(
                    &format!(
                        "sig-pqc-{}:{}:{}",
                        crypto.span.path, crypto.span.start_line, crypto.span.start_col
                    ),
                    &crypto.algorithm,
                    "algorithm",
                    Some("signature"),
                    Some(&crypto.algorithm),
                    None,
                    pqc_sig_nist_level(&crypto.algorithm),
                    None,
                    ReadinessStatus::QuantumSafe,
                    ThreatClass::ForgeLaterLongLived,
                    false,
                    crypto.span.clone(),
                ));
                return;
            }
            out.findings.push(Finding {
                id: String::new(),
                rule: "LPQC008".to_string(),
                severity: Severity::Medium,
                threat_class: ThreatClass::ForgeLaterLongLived,
                readiness: ReadinessStatus::ExternalBlocker,
                primary: crypto.span.clone(),
                related: vec![],
                current_alg: crypto.algorithm.clone(),
                target_alg: target_dsa.as_str().to_string(),
                size_budget: None,
                safe_to_codemod: false,
                mosca_urgent: false,
                action: format!(
                    "Plan migration of classical `{}` usage in `{}` to {}.",
                    crypto.algorithm,
                    crypto.library,
                    target_dsa.as_str()
                ),
            });
        }
        CryptoPurpose::DataEncryption => match classify_data_encryption(&crypto.algorithm) {
            SymmetricClass::Obsolete => {
                out.findings.push(Finding {
                    id: String::new(),
                    rule: "LPQC002".to_string(),
                    severity: Severity::Critical,
                    threat_class: ThreatClass::HygieneObsolete,
                    readiness: ReadinessStatus::BlockedByPin,
                    primary: crypto.span.clone(),
                    related: vec![],
                    current_alg: crypto.algorithm.clone(),
                    target_alg: "AES-256-GCM".to_string(),
                    size_budget: None,
                    safe_to_codemod: false,
                    mosca_urgent: false,
                    action: format!(
                        "Replace obsolete or insecure symmetric cipher `{}` in `{}` with AES-256-GCM or ChaCha20-Poly1305.",
                        crypto.algorithm, crypto.library
                    ),
                });
            }
            SymmetricClass::QuantumSafe { primitive } => {
                out.assets.push(make_asset(
                    &format!(
                        "sym-pqc-{}:{}:{}",
                        crypto.span.path, crypto.span.start_line, crypto.span.start_col
                    ),
                    &crypto.algorithm,
                    "algorithm",
                    Some(primitive),
                    Some(&crypto.algorithm),
                    None,
                    Some(5),
                    Some(256),
                    ReadinessStatus::QuantumSafe,
                    ThreatClass::HndlConfidentiality,
                    false,
                    crypto.span.clone(),
                ));
            }
            SymmetricClass::WeakKeyMargin => {
                out.findings.push(Finding {
                    id: String::new(),
                    rule: "LPQC008".to_string(),
                    severity: Severity::Medium,
                    threat_class: ThreatClass::HndlConfidentiality,
                    readiness: ReadinessStatus::ExternalBlocker,
                    primary: crypto.span.clone(),
                    related: vec![],
                    current_alg: crypto.algorithm.clone(),
                    target_alg: "AES-256-GCM".to_string(),
                    size_budget: None,
                    safe_to_codemod: false,
                    mosca_urgent: false,
                    action: format!(
                        "Upgrade symmetric cipher `{}` in `{}` to AES-256-GCM for a 128-bit post-quantum confidentiality margin.",
                        crypto.algorithm, crypto.library
                    ),
                });
            }
            SymmetricClass::ClassicalOther => {
                out.findings.push(Finding {
                    id: String::new(),
                    rule: "LPQC008".to_string(),
                    severity: Severity::Medium,
                    threat_class: ThreatClass::HndlConfidentiality,
                    readiness: ReadinessStatus::ExternalBlocker,
                    primary: crypto.span.clone(),
                    related: vec![],
                    current_alg: crypto.algorithm.clone(),
                    target_alg: "ML-KEM-768 / AES-256-GCM".to_string(),
                    size_budget: None,
                    safe_to_codemod: false,
                    mosca_urgent: false,
                    action: format!(
                        "Plan migration of classical `{}` data encryption in `{}` to ML-KEM-768 / AES-256-GCM.",
                        crypto.algorithm, crypto.library
                    ),
                });
            }
        },
    }
}

fn evaluate_cert_fact(cert: &CertFact, target_dsa: TargetDsa, out: &mut RuntimePinOutput) {
    let upper_alg = cert.public_key_alg.to_ascii_uppercase();
    if upper_alg.starts_with("ML-DSA") || upper_alg.starts_with("SLH-DSA") {
        out.assets.push(make_asset(
            &format!("cert-pqc-{}", cert.span.start_line),
            &cert.public_key_alg,
            "certificate",
            Some("signature"),
            Some(&cert.public_key_alg),
            None,
            pqc_sig_nist_level(&cert.public_key_alg).or(Some(target_dsa.nist_quantum_level())),
            cert.key_bits,
            ReadinessStatus::QuantumSafe,
            ThreatClass::ForgeLaterLongLived,
            false,
            cert.span.clone(),
        ));
        return;
    }

    let weak_rsa = upper_alg == "RSA" && cert.key_bits.is_some_and(|b| b < 2048);
    let weak_dsa = upper_alg == "DSA";
    let weak_sha1 = cert
        .signature_alg
        .as_deref()
        .is_some_and(|s| s.to_ascii_lowercase().contains("sha1"));

    if weak_rsa || weak_dsa || weak_sha1 {
        out.findings.push(Finding {
            id: String::new(),
            rule: "LPQC002".to_string(),
            severity: Severity::Critical,
            threat_class: ThreatClass::HygieneObsolete,
            readiness: ReadinessStatus::BlockedByPin,
            primary: cert.span.clone(),
            related: vec![],
            current_alg: format!(
                "{}{}",
                cert.public_key_alg,
                cert.key_bits.map(|b| format!("-{b}")).unwrap_or_default()
            ),
            target_alg: target_dsa.as_str().to_string(),
            size_budget: None,
            safe_to_codemod: false,
            mosca_urgent: false,
            action: "Replace weak RSA < 2048, DSA, or SHA-1 signed certificate immediately."
                .to_string(),
        });
        return;
    }

    let current = match (cert.kind, cert.key_bits) {
        (CertKind::PrivateKeyHeader, _) => format!("{} private key", cert.public_key_alg),
        (_, Some(b)) => format!("{}-{b}", cert.public_key_alg),
        (_, None) => cert.public_key_alg.clone(),
    };

    out.findings.push(Finding {
        id: String::new(),
        rule: "LPQC008".to_string(),
        severity: Severity::Medium,
        threat_class: ThreatClass::ForgeLaterLongLived,
        readiness: ReadinessStatus::ExternalBlocker,
        primary: cert.span.clone(),
        related: vec![],
        current_alg: current,
        target_alg: target_dsa.as_str().to_string(),
        size_budget: None,
        safe_to_codemod: false,
        mosca_urgent: false,
        action: format!(
            "Coordinate PKI/CA rotation of classical key material toward {}.",
            target_dsa.as_str()
        ),
    });
}

#[allow(clippy::too_many_arguments)]
fn emit_tls_pin_or_runtime(
    primary: SourceSpan,
    current_alg: String,
    target_alg: &str,
    pin_action: &str,
    runtime_action: &str,
    rt_status: &RuntimeStatus,
    b: &Boundaries<'_>,
    out: &mut RuntimePinOutput,
) {
    emit_tls_pin_or_runtime_with_owner(
        primary,
        current_alg,
        target_alg,
        pin_action,
        runtime_action,
        rt_status,
        None,
        b,
        out,
    );
}

#[allow(clippy::too_many_arguments)]
fn emit_tls_pin_or_runtime_with_owner(
    primary: SourceSpan,
    current_alg: String,
    target_alg: &str,
    pin_action: &str,
    runtime_action: &str,
    rt_status: &RuntimeStatus,
    owner: Option<KexOwner>,
    b: &Boundaries<'_>,
    out: &mut RuntimePinOutput,
) {
    match rt_status {
        RuntimeStatus::Compatible { span: rt_span, .. } => {
            out.findings.push(Finding {
                id: String::new(),
                rule: "LPQC003".to_string(),
                severity: Severity::High,
                threat_class: ThreatClass::HndlConfidentiality,
                readiness: ReadinessStatus::BlockedByPin,
                primary,
                related: vec![rt_span.clone()],
                current_alg,
                target_alg: target_alg.to_string(),
                size_budget: None,
                safe_to_codemod: rt_status.safe_to_codemod(),
                mosca_urgent: false,
                action: pin_action.to_string(),
            });
        }
        RuntimeStatus::Legacy(rt_span) => {
            out.findings.push(Finding {
                id: String::new(),
                rule: "LPQC004".to_string(),
                severity: Severity::High,
                threat_class: ThreatClass::HndlConfidentiality,
                readiness: ReadinessStatus::BlockedByRuntime,
                primary,
                related: vec![rt_span.clone()],
                current_alg,
                target_alg: target_alg.to_string(),
                size_budget: None,
                safe_to_codemod: false,
                mosca_urgent: false,
                action: runtime_action.to_string(),
            });
        }
        RuntimeStatus::Unknown => {
            let action = match owner {
                None | Some(KexOwner::GoTls | KexOwner::OpenSsl) => format!(
                    "Runtime version could not be confirmed; verify OpenSSL >= {} or Go >= {} before modifying pin.",
                    show(b.openssl),
                    show(b.go)
                ),
                Some(KexOwner::Jsse) => format!(
                    "Runtime JDK version could not be confirmed; verify final-stage JDK >= {} before modifying pin.",
                    show_jdk(b.jsse)
                ),
                Some(KexOwner::BouncyCastle) => {
                    "Bouncy Castle TLS (`bctls`) hybrid PQC compatibility could not be confirmed; verify bctls runtime before modifying pin."
                        .to_string()
                }
                Some(KexOwner::DotNetOs) => format!(
                    "Container OpenSSL runtime could not be confirmed; verify Linux container OpenSSL >= {} before modifying .NET TLS pin.",
                    show(b.openssl)
                ),
                Some(KexOwner::RustlsAwsLc | KexOwner::RustlsRing) => {
                    "Runtime version could not be confirmed before modifying pin.".to_string()
                }
            };
            out.findings.push(Finding {
                id: String::new(),
                rule: "LPQC006".to_string(),
                severity: Severity::Medium,
                threat_class: ThreatClass::HndlConfidentiality,
                readiness: ReadinessStatus::UnknownRuntime,
                primary,
                related: vec![],
                current_alg,
                target_alg: target_alg.to_string(),
                size_budget: None,
                safe_to_codemod: false,
                mosca_urgent: false,
                action,
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn make_asset(
    bom_ref: &str,
    name: &str,
    asset_type: &str,
    primitive: Option<&str>,
    parameter_set: Option<&str>,
    oid: Option<&str>,
    nist_quantum_level: Option<u8>,
    key_bits: Option<u32>,
    readiness: ReadinessStatus,
    threat_class: ThreatClass,
    safe_to_codemod: bool,
    span: SourceSpan,
) -> AssetRecord {
    AssetRecord {
        bom_ref: format!("crypto/{asset_type}/{bom_ref}"),
        name: name.to_string(),
        asset_type: asset_type.to_string(),
        primitive: primitive.map(str::to_string),
        parameter_set: parameter_set.map(str::to_string),
        oid: oid.map(str::to_string),
        nist_quantum_level,
        key_bits,
        readiness,
        threat_class,
        safe_to_codemod,
        policy_status: if readiness == ReadinessStatus::QuantumSafe
            || readiness == ReadinessStatus::ReadyByDefault
        {
            "compliant".to_string()
        } else {
            "action_required".to_string()
        },
        span,
    }
}

/// The ML-KEM hybrid KEX a compatible OpenSSH offers by default (see `compat/openssh.toml`).
const OPENSSH_MLKEM_KEX: &str = "mlkem768x25519-sha256";

/// A parsed `KexAlgorithms` value. OpenSSH applies a leading `+`, `-` or `^` to the whole
/// comma-separated list, so the extractor's first value carries it.
struct KexList {
    modifier: Option<char>,
    names: Vec<String>,
}

impl KexList {
    fn parse(values: &[String]) -> Self {
        let modifier = values
            .first()
            .and_then(|v| v.trim_start().chars().next())
            .filter(|c| matches!(c, '+' | '-' | '^'));
        let names = values
            .iter()
            .enumerate()
            .map(|(idx, v)| {
                let v = v.trim();
                let v = if idx == 0 && modifier.is_some() {
                    &v[1..]
                } else {
                    v
                };
                v.to_ascii_lowercase()
            })
            .filter(|v| !v.is_empty())
            .collect();
        Self { modifier, names }
    }

    fn has_pqc(&self) -> bool {
        self.names
            .iter()
            .any(|n| n.contains("mlkem768x25519") || n.contains("sntrup761x25519"))
    }

    /// For a `-` list: true when any pattern removes `mlkem768x25519-sha256`.
    fn removes_mlkem(&self) -> bool {
        self.names
            .iter()
            .any(|pattern| wildcard_match(pattern, OPENSSH_MLKEM_KEX))
    }
}

fn kex_asset(list: &KexList, joined: &str, proxy: &ProxyFact) -> AssetRecord {
    // A `-` list that keeps mlkem only leaves the runtime default in place; an explicit,
    // `+` or `^` list that names a PQC KEX offers it outright.
    if list.modifier != Some('-') && list.has_pqc() {
        make_asset(
            "openssh-kex-pqc",
            "mlkem768x25519-sha256",
            "algorithm",
            Some("kem"),
            Some("mlkem768x25519-sha256"),
            None,
            Some(3),
            None,
            ReadinessStatus::QuantumSafe,
            ThreatClass::HndlConfidentiality,
            false,
            proxy.span.clone(),
        )
    } else {
        let id = match list.modifier {
            Some('-') => "openssh-kex-subtractive",
            _ => "openssh-kex-additive",
        };
        make_asset(
            id,
            joined,
            "protocol",
            Some("kem"),
            None,
            None,
            None,
            None,
            ReadinessStatus::ReadyByDefault,
            ThreatClass::HndlConfidentiality,
            false,
            proxy.span.clone(),
        )
    }
}

/// OpenSSH pattern matching (`*` any run, `?` one character), as in `match_pattern()`.
fn wildcard_match(pattern: &str, name: &str) -> bool {
    let p = pattern.as_bytes();
    let n = name.as_bytes();
    let (mut pi, mut ni) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while ni < n.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some((pi, ni));
            pi += 1;
        } else if let Some((sp, sn)) = star {
            pi = sp + 1;
            ni = sn + 1;
            star = Some((sp, sn + 1));
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn pqc_sig_nist_level(alg: &str) -> Option<u8> {
    let upper = alg.to_ascii_uppercase();
    if upper.contains("ML-DSA-44") || upper.contains("128") {
        Some(2)
    } else if upper.contains("ML-DSA-65") || upper.contains("192") {
        Some(3)
    } else if upper.contains("ML-DSA-87") || upper.contains("256") {
        Some(5)
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SymmetricClass {
    Obsolete,
    QuantumSafe { primitive: &'static str },
    WeakKeyMargin,
    ClassicalOther,
}

fn classify_data_encryption(alg: &str) -> SymmetricClass {
    let lower = alg.trim().to_ascii_lowercase();
    let compact: String = lower.chars().filter(|c| *c != '-' && *c != '_').collect();
    let base = compact.strip_prefix("id").unwrap_or(&compact);

    // Check obsolete ciphers and ECB mode first so e.g. `aes-256-ecb` is never classified safe.
    let is_ecb = lower.ends_with("-ecb")
        || lower.ends_with("_ecb")
        || lower.contains("-ecb-")
        || base.ends_with("ecb");
    let is_broken_legacy = base == "des"
        || base.starts_with("desede")
        || base.starts_with("des3")
        || base.starts_with("3des")
        || base.starts_with("tripledes")
        || lower.starts_with("des-")
        || lower.starts_with("des_")
        || base.starts_with("rc4")
        || base.starts_with("rc2")
        || base == "bf"
        || lower.starts_with("bf-")
        || lower.starts_with("bf_")
        || base.starts_with("blowfish")
        || base == "cast"
        || lower.starts_with("cast-")
        || lower.starts_with("cast_")
        || base.starts_with("cast5")
        || base.starts_with("idea")
        || base == "seed"
        || lower.starts_with("seed-")
        || lower.starts_with("seed_");
    if is_ecb || is_broken_legacy {
        return SymmetricClass::Obsolete;
    }

    if let Some(mode) = match_cipher_mode(base, &["aes256", "camellia256", "aria256"]) {
        let primitive = if is_aead_mode(mode) {
            "ae"
        } else {
            "block-cipher"
        };
        return SymmetricClass::QuantumSafe { primitive };
    }

    if let Some(mode) = match_cipher_mode(base, &["chacha20", "xchacha20"]) {
        let primitive = if mode == "poly1305" {
            "ae"
        } else {
            "stream-cipher"
        };
        return SymmetricClass::QuantumSafe { primitive };
    }

    if match_cipher_mode(
        base,
        &[
            "aes128",
            "aes192",
            "camellia128",
            "camellia192",
            "aria128",
            "aria192",
        ],
    )
    .is_some()
    {
        return SymmetricClass::WeakKeyMargin;
    }

    SymmetricClass::ClassicalOther
}

fn match_cipher_mode<'a>(compact_base: &'a str, prefixes: &[&str]) -> Option<&'a str> {
    for prefix in prefixes {
        if let Some(rest) = compact_base.strip_prefix(prefix) {
            let valid = matches!(
                rest,
                "" | "cbc"
                    | "cfb"
                    | "cfb1"
                    | "cfb8"
                    | "ofb"
                    | "ctr"
                    | "gcm"
                    | "gcmsiv"
                    | "ccm"
                    | "ocb"
                    | "xts"
                    | "wrap"
                    | "wrappad"
                    | "poly1305"
            );
            if valid {
                return Some(rest);
            }
        }
    }
    None
}

fn is_aead_mode(mode: &str) -> bool {
    matches!(mode, "gcm" | "gcmsiv" | "ccm" | "ocb" | "poly1305")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ProxySystem, SourceSpan};

    fn sshd_kex(value: &str) -> FactStore {
        let mut store = FactStore::default();
        store.proxies.push(ProxyFact {
            system: ProxySystem::OpenSsh,
            scope_path: vec![],
            directive: ProxyDirective::KexAlgorithms,
            values: value.split(',').map(str::to_string).collect(),
            effective_header_limit_bytes: None,
            span: SourceSpan::new("etc/ssh/sshd_config", 3, 3, 1, 40),
        });
        store
    }

    fn eval(value: &str) -> RuntimePinOutput {
        let scope = ServiceScopeResolver::new(&[]).unwrap();
        evaluate(
            &sshd_kex(value),
            TargetDsa::MlDsa65,
            &scope,
            &CompatDb::load_embedded().unwrap(),
        )
    }

    #[test]
    fn additive_and_prepend_lists_keep_defaults() {
        for value in [
            "+diffie-hellman-group14-sha256,curve25519-sha256",
            "^curve25519-sha256",
        ] {
            let out = eval(value);
            assert!(out.findings.is_empty(), "{value}: {:?}", out.findings);
            assert_eq!(out.assets.len(), 1);
            assert_eq!(out.assets[0].readiness, ReadinessStatus::ReadyByDefault);
        }
        let out = eval("^mlkem768x25519-sha256,curve25519-sha256");
        assert!(out.findings.is_empty());
        assert_eq!(out.assets[0].readiness, ReadinessStatus::QuantumSafe);
    }

    #[test]
    fn subtractive_list_is_a_finding_only_when_it_removes_mlkem() {
        let out = eval("-diffie-hellman-group1-sha1,ecdh-sha2-nistp256");
        assert!(out.findings.is_empty());
        assert_eq!(out.assets[0].readiness, ReadinessStatus::ReadyByDefault);

        for value in [
            "-mlkem768x25519-sha256",
            "-*25519*",
            "-sntrup761x25519-sha512,mlkem768x25519-sha???",
        ] {
            let out = eval(value);
            assert_eq!(out.findings.len(), 1, "{value}");
            let f = &out.findings[0];
            assert_eq!(f.rule, "LPQC005");
            assert_eq!(f.readiness, ReadinessStatus::BlockedByPin);
            assert!(!f.safe_to_codemod, "{value}");
            assert!(
                out.assets.is_empty(),
                "{value} must not read as quantum-safe"
            );
        }
    }

    #[test]
    fn explicit_classical_list_still_blocks_on_pin() {
        let out = eval("curve25519-sha256,ecdh-sha2-nistp256");
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].rule, "LPQC005");
    }

    #[test]
    fn wildcard_matches_openssh_patterns() {
        assert!(wildcard_match("*", "mlkem768x25519-sha256"));
        assert!(wildcard_match("mlkem*", "mlkem768x25519-sha256"));
        assert!(wildcard_match("*25519*", "mlkem768x25519-sha256"));
        assert!(wildcard_match(
            "mlkem768x25519-sha2?6",
            "mlkem768x25519-sha256"
        ));
        assert!(!wildcard_match("sntrup*", "mlkem768x25519-sha256"));
        assert!(!wildcard_match("mlkem768x25519", "mlkem768x25519-sha256"));
    }

    fn data_encryption_store(alg: &str) -> FactStore {
        let mut store = FactStore::default();
        store.cryptos.push(CryptoFact {
            language: crate::model::Language::TypeScript,
            library: "node:crypto".to_string(),
            api_symbol: "crypto.createCipheriv".to_string(),
            algorithm: alg.to_string(),
            purpose: CryptoPurpose::DataEncryption,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            enclosing_symbol: None,
            span: SourceSpan::new("src/crypto.ts", 12, 12, 5, 42),
        });
        store
    }

    fn eval_data(alg: &str, target: TargetDsa) -> RuntimePinOutput {
        let scope = ServiceScopeResolver::new(&[]).unwrap();
        evaluate(
            &data_encryption_store(alg),
            target,
            &scope,
            &CompatDb::load_embedded().unwrap(),
        )
    }

    #[test]
    fn symmetric_256_bit_ciphers_are_quantum_safe() {
        for (alg, expected_primitive) in [
            ("aes-256-gcm", "ae"),
            ("id-aes256-GCM", "ae"),
            ("aes256", "block-cipher"),
            ("aes-256-cbc", "block-cipher"),
            ("chacha20-poly1305", "ae"),
            ("chacha20", "stream-cipher"),
        ] {
            let out = eval_data(alg, TargetDsa::MlDsa65);
            assert!(out.findings.is_empty(), "{alg}: {:?}", out.findings);
            assert_eq!(out.assets.len(), 1, "{alg}");
            assert_eq!(out.assets[0].readiness, ReadinessStatus::QuantumSafe);
            assert_eq!(out.assets[0].primitive.as_deref(), Some(expected_primitive));
            assert_eq!(out.assets[0].key_bits, Some(256));
            assert_eq!(out.assets[0].nist_quantum_level, Some(5));
        }
    }

    #[test]
    fn misspelled_cipher_is_not_marked_quantum_safe() {
        let out = eval_data("aes-256-gmc", TargetDsa::MlDsa65);
        assert!(out.assets.is_empty());
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].rule, "LPQC008");
        assert_eq!(out.findings[0].target_alg, "ML-KEM-768 / AES-256-GCM");
    }

    #[test]
    fn symmetric_128_bit_ciphers_recommend_aes_256_gcm() {
        for alg in ["aes-128-gcm", "id-aes128-GCM", "aes192"] {
            let out = eval_data(alg, TargetDsa::MlDsa65);
            assert!(out.assets.is_empty(), "{alg}");
            assert_eq!(out.findings.len(), 1, "{alg}");
            assert_eq!(out.findings[0].rule, "LPQC008");
            assert_eq!(out.findings[0].target_alg, "AES-256-GCM");
        }
    }

    #[test]
    fn obsolete_symmetric_and_ecb_emit_lpqc002() {
        for alg in ["aes-256-ecb", "des-ede3", "rc4", "bf", "cast", "bf-cbc"] {
            let out = eval_data(alg, TargetDsa::MlDsa65);
            assert!(out.assets.is_empty(), "{alg}");
            assert_eq!(out.findings.len(), 1, "{alg}");
            assert_eq!(out.findings[0].rule, "LPQC002");
            assert_eq!(out.findings[0].severity, Severity::Critical);
            assert_eq!(out.findings[0].threat_class, ThreatClass::HygieneObsolete);
            assert_eq!(out.findings[0].target_alg, "AES-256-GCM");
        }
    }

    #[test]
    fn asymmetric_data_encryption_recommends_ml_kem_not_ml_dsa() {
        let out = eval_data("rsa-oaep", TargetDsa::MlDsa65);
        assert!(out.assets.is_empty());
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].rule, "LPQC008");
        assert_eq!(out.findings[0].target_alg, "ML-KEM-768 / AES-256-GCM");
    }

    #[test]
    fn detected_ml_dsa_keeps_its_own_nist_level_instead_of_target_dsa() {
        let mut store = FactStore::default();
        store.cryptos.push(CryptoFact {
            language: crate::model::Language::Go,
            library: "crypto".to_string(),
            api_symbol: "Sign".to_string(),
            algorithm: "ML-DSA-44".to_string(),
            purpose: CryptoPurpose::SignatureLongLived,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            enclosing_symbol: None,
            span: SourceSpan::new("signer.go", 8, 8, 2, 20),
        });
        let scope = ServiceScopeResolver::new(&[]).unwrap();
        let out = evaluate(
            &store,
            TargetDsa::MlDsa87,
            &scope,
            &CompatDb::load_embedded().unwrap(),
        );
        assert!(out.findings.is_empty());
        assert_eq!(out.assets.len(), 1);
        assert_eq!(out.assets[0].nist_quantum_level, Some(2));
    }

    #[test]
    fn monorepo_services_do_not_bleed_safe_to_codemod_across_boundaries() {
        let mut store = FactStore::default();
        store.runtimes.push(RuntimeFact {
            kind: RuntimeKind::OsBaseImage,
            name: "alpine:3.22".into(),
            version_raw: "alpine:3.22".into(),
            confidence: RuntimeConfidence::InferredFromBaseImage,
            is_final_stage: true,
            stage_index: 1,
            span: SourceSpan::new("services/gateway/Dockerfile", 1, 1, 1, 16),
        });
        store.runtimes.push(RuntimeFact {
            kind: RuntimeKind::OsBaseImage,
            name: "debian:bookworm".into(),
            version_raw: "debian:bookworm".into(),
            confidence: RuntimeConfidence::InferredFromBaseImage,
            is_final_stage: true,
            stage_index: 1,
            span: SourceSpan::new("services/legacy/Dockerfile", 1, 1, 1, 18),
        });
        for path in [
            "services/gateway/nginx.conf",
            "services/legacy/nginx.conf",
            "services/other/nginx.conf",
        ] {
            store.proxies.push(ProxyFact {
                system: ProxySystem::Nginx,
                scope_path: vec!["http".into()],
                directive: ProxyDirective::SslEcdhCurve,
                values: vec!["prime256v1".into()],
                effective_header_limit_bytes: None,
                span: SourceSpan::new(path, 3, 3, 1, 25),
            });
        }

        let scope = ServiceScopeResolver::new(&[]).unwrap();
        let out = evaluate(
            &store,
            TargetDsa::MlDsa65,
            &scope,
            &CompatDb::load_embedded().unwrap(),
        );

        let gw = out
            .findings
            .iter()
            .find(|f| f.primary.path == "services/gateway/nginx.conf")
            .unwrap();
        assert_eq!(gw.rule, "LPQC003");
        assert!(gw.safe_to_codemod);

        let leg = out
            .findings
            .iter()
            .find(|f| f.primary.path == "services/legacy/nginx.conf")
            .unwrap();
        assert_eq!(leg.rule, "LPQC004");
        assert!(!leg.safe_to_codemod);

        let other = out
            .findings
            .iter()
            .find(|f| f.primary.path == "services/other/nginx.conf")
            .unwrap();
        assert_eq!(other.rule, "LPQC006");
        assert!(!other.safe_to_codemod);
    }

    #[test]
    fn multistage_builder_never_promotes_scratch_runner_and_godebug_blocks_go_tls() {
        let mut store = FactStore::default();
        store.runtimes.push(RuntimeFact {
            kind: RuntimeKind::OsBaseImage,
            name: "alpine:3.22".into(),
            version_raw: "alpine:3.22".into(),
            confidence: RuntimeConfidence::InferredFromBaseImage,
            is_final_stage: false,
            stage_index: 1,
            span: SourceSpan::new("Dockerfile", 1, 1, 1, 16),
        });
        store.runtimes.push(RuntimeFact {
            kind: RuntimeKind::GoToolchain,
            name: "go".into(),
            version_raw: "1.24".into(),
            confidence: RuntimeConfidence::InferredFromBaseImage,
            is_final_stage: false,
            stage_index: 1,
            span: SourceSpan::new("Dockerfile", 1, 1, 1, 16),
        });
        store.runtimes.push(RuntimeFact {
            kind: RuntimeKind::OsBaseImage,
            name: "scratch".into(),
            version_raw: "scratch".into(),
            confidence: RuntimeConfidence::InferredFromBaseImage,
            is_final_stage: true,
            stage_index: 2,
            span: SourceSpan::new("Dockerfile", 3, 3, 1, 12),
        });
        store.runtimes.push(RuntimeFact {
            kind: RuntimeKind::GoDebugDisableMlKem,
            name: "GODEBUG".into(),
            version_raw: "tlsmlkem=0".into(),
            confidence: RuntimeConfidence::Exact,
            is_final_stage: true,
            stage_index: 2,
            span: SourceSpan::new("Dockerfile", 4, 4, 1, 22),
        });
        store.proxies.push(ProxyFact {
            system: ProxySystem::Nginx,
            scope_path: vec!["http".into()],
            directive: ProxyDirective::SslEcdhCurve,
            values: vec!["prime256v1".into()],
            effective_header_limit_bytes: None,
            span: SourceSpan::new("nginx.conf", 2, 2, 1, 25),
        });
        store.cryptos.push(CryptoFact {
            language: crate::model::Language::Go,
            library: "crypto/tls".into(),
            api_symbol: "tls.Config".into(),
            algorithm: "default".into(),
            purpose: CryptoPurpose::KeyExchange,
            is_explicit_pin: false,
            is_obsolete_draft: false,
            enclosing_symbol: None,
            span: SourceSpan::new("main.go", 10, 10, 1, 20),
        });

        let scope = ServiceScopeResolver::new(&[]).unwrap();
        let out = evaluate(
            &store,
            TargetDsa::MlDsa65,
            &scope,
            &CompatDb::load_embedded().unwrap(),
        );

        let nginx = out
            .findings
            .iter()
            .find(|f| f.primary.path == "nginx.conf")
            .unwrap();
        assert_eq!(nginx.rule, "LPQC006");
        assert!(!nginx.safe_to_codemod);

        assert!(
            out.assets.is_empty(),
            "GODEBUG=tlsmlkem=0 must block ReadyByDefault"
        );
        let go_f = out
            .findings
            .iter()
            .find(|f| f.primary.path == "main.go")
            .unwrap();
        assert_eq!(go_f.rule, "LPQC003");
        assert!(!go_f.safe_to_codemod);
    }

    #[test]
    fn legacy_go_runtime_with_godebug_preserves_lpqc004_upgrade_finding() {
        let mut store = FactStore::default();
        store.runtimes.push(RuntimeFact {
            kind: RuntimeKind::GoToolchain,
            name: "go".into(),
            version_raw: "1.23".into(),
            confidence: RuntimeConfidence::Exact,
            is_final_stage: true,
            stage_index: 0,
            span: SourceSpan::new("go.mod", 3, 3, 1, 8),
        });
        store.runtimes.push(RuntimeFact {
            kind: RuntimeKind::GoDebugDisableMlKem,
            name: "GODEBUG".into(),
            version_raw: "tlsmlkem=0".into(),
            confidence: RuntimeConfidence::Exact,
            is_final_stage: true,
            stage_index: 1,
            span: SourceSpan::new("Dockerfile", 3, 3, 1, 20),
        });
        store.cryptos.push(CryptoFact {
            language: crate::model::Language::Go,
            library: "crypto/tls".into(),
            api_symbol: "tls.Config".into(),
            algorithm: "default".into(),
            purpose: CryptoPurpose::KeyExchange,
            is_explicit_pin: false,
            is_obsolete_draft: false,
            enclosing_symbol: None,
            span: SourceSpan::new("main.go", 10, 10, 1, 20),
        });

        let scope = ServiceScopeResolver::new(&[]).unwrap();
        let out = evaluate(
            &store,
            TargetDsa::MlDsa65,
            &scope,
            &CompatDb::load_embedded().unwrap(),
        );
        let go_f = out
            .findings
            .iter()
            .find(|f| f.primary.path == "main.go")
            .unwrap();
        assert_eq!(go_f.rule, "LPQC004");
        assert_eq!(go_f.readiness, ReadinessStatus::BlockedByRuntime);
    }

    fn nginx_pin_on_alpine_322() -> FactStore {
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
            span: SourceSpan::new("nginx.conf", 3, 3, 1, 25),
        });
        store
    }

    fn openssl_db(entry: &str, image: &str) -> CompatDb {
        let text = format!(
            "schema = 1\ndb_version = \"t\"\n{entry}\n[[image]]\nid = \"alpine\"\npatterns = [\"alpine:3.22\"]\nos_family = \"alpine\"\nopenssl = \"{image}\"\nsource = \"https://example.org\"\nlast_verified = \"2026-12-04\"\n"
        );
        CompatDb::from_files([("t.toml", text.as_str())]).unwrap()
    }

    const OPENSSL_36: &str = "[[entry]]\nid = \"o\"\nowner = \"openssl\"\ncompatible_from = \"3.6\"\ndefault_behavior = \"x\"\nsource = \"https://example.org\"\nlast_verified = \"2026-12-04\"\n";

    #[test]
    fn openssl_boundary_and_image_mapping_come_from_the_compat_db() {
        let scope = ServiceScopeResolver::new(&[]).unwrap();
        let store = nginx_pin_on_alpine_322();

        let embedded = evaluate(
            &store,
            TargetDsa::MlDsa65,
            &scope,
            &CompatDb::load_embedded().unwrap(),
        );
        assert_eq!(embedded.findings[0].rule, "LPQC003");

        // Raising the boundary above the image's OpenSSL turns the same image legacy, and the
        // action text follows the database boundary.
        let raised = evaluate(
            &store,
            TargetDsa::MlDsa65,
            &scope,
            &openssl_db(OPENSSL_36, "3.5"),
        );
        assert_eq!(raised.findings[0].rule, "LPQC004");
        assert!(raised.findings[0].action.contains("OpenSSL 3.6+"));

        // Without an OpenSSL boundary the runtime cannot be judged.
        let no_boundary = evaluate(&store, TargetDsa::MlDsa65, &scope, &openssl_db("", "3.5"));
        assert_eq!(no_boundary.findings[0].rule, "LPQC006");
        assert!(!no_boundary.findings[0].safe_to_codemod);
    }

    fn kex_fact(
        language: crate::model::Language,
        library: &str,
        path: &str,
        is_explicit_pin: bool,
    ) -> CryptoFact {
        CryptoFact {
            language,
            library: library.to_string(),
            api_symbol: if is_explicit_pin {
                "setNamedGroups".into()
            } else {
                "SSLContext.getDefault".into()
            },
            algorithm: if is_explicit_pin {
                "secp256r1".into()
            } else {
                "TLS".into()
            },
            purpose: CryptoPurpose::KeyExchange,
            is_explicit_pin,
            is_obsolete_draft: false,
            enclosing_symbol: None,
            span: SourceSpan::new(path, 10, 10, 1, 30),
        }
    }

    fn jdk_rt(
        path: &str,
        version: &str,
        confidence: RuntimeConfidence,
        is_final_stage: bool,
    ) -> RuntimeFact {
        RuntimeFact {
            kind: RuntimeKind::JdkRuntime,
            name: format!("jdk:{version}"),
            version_raw: version.to_string(),
            confidence,
            is_final_stage,
            stage_index: if is_final_stage { 1 } else { 0 },
            span: SourceSpan::new(path, 1, 1, 1, 25),
        }
    }

    #[test]
    fn jsse_table_precedence_and_build_target_rules() {
        use crate::model::Language;
        let scope = ServiceScopeResolver::new(&[]).unwrap();
        let db = CompatDb::load_embedded().unwrap();

        // Final-stage JDK 27 image -> Compatible + safe_to_codemod = true.
        let mut s = FactStore::default();
        s.runtimes
            .push(jdk_rt("Dockerfile", "27", RuntimeConfidence::Exact, true));
        s.cryptos.push(kex_fact(
            Language::Java,
            "javax.net.ssl",
            "src/A.java",
            true,
        ));
        let out = evaluate(&s, TargetDsa::MlDsa65, &scope, &db);
        assert_eq!(out.findings[0].rule, "LPQC003");
        assert!(out.findings[0].safe_to_codemod);

        // Final-stage JDK 21 image -> Legacy (LPQC004), even if build target is 27.
        let mut s = FactStore::default();
        s.runtimes
            .push(jdk_rt("Dockerfile", "21", RuntimeConfidence::Exact, true));
        s.runtimes.push(jdk_rt(
            "pom.xml",
            "27",
            RuntimeConfidence::InferredFromBuildTarget,
            true,
        ));
        s.cryptos.push(kex_fact(
            Language::Java,
            "javax.net.ssl",
            "src/A.java",
            true,
        ));
        let out = evaluate(&s, TargetDsa::MlDsa65, &scope, &db);
        assert_eq!(out.findings[0].rule, "LPQC004");
        assert!(!out.findings[0].safe_to_codemod);
        assert_eq!(out.findings[0].related[0].path, "Dockerfile");

        // Final-stage JDK 27 image beats build target 21 -> Compatible + safe_to_codemod = true.
        let mut s = FactStore::default();
        s.runtimes.push(jdk_rt(
            "Dockerfile",
            "27-jre",
            RuntimeConfidence::InferredFromBaseImage,
            true,
        ));
        s.runtimes.push(jdk_rt(
            "build.gradle.kts",
            "21",
            RuntimeConfidence::InferredFromBuildTarget,
            true,
        ));
        s.cryptos.push(kex_fact(
            Language::Kotlin,
            "javax.net.ssl",
            "src/A.kt",
            true,
        ));
        let out = evaluate(&s, TargetDsa::MlDsa65, &scope, &db);
        assert_eq!(out.findings[0].rule, "LPQC003");
        assert!(out.findings[0].safe_to_codemod);
        assert_eq!(out.findings[0].related[0].path, "Dockerfile");

        // Non-final builder stage JDK 27 is ignored when final stage is JDK 21.
        let mut s = FactStore::default();
        s.runtimes.push(jdk_rt(
            "Dockerfile",
            "27",
            RuntimeConfidence::InferredFromBaseImage,
            false,
        ));
        s.runtimes
            .push(jdk_rt("Dockerfile", "21", RuntimeConfidence::Exact, true));
        s.cryptos.push(kex_fact(
            Language::Scala,
            "javax.net.ssl",
            "src/A.scala",
            true,
        ));
        let out = evaluate(&s, TargetDsa::MlDsa65, &scope, &db);
        assert_eq!(out.findings[0].rule, "LPQC004");

        // Build target >= 27 alone -> Compatible (LPQC003 / ReadyByDefault) but safe_to_codemod = false.
        let mut s = FactStore::default();
        s.runtimes.push(jdk_rt(
            "pom.xml",
            "27",
            RuntimeConfidence::InferredFromBuildTarget,
            true,
        ));
        s.cryptos.push(kex_fact(
            Language::Java,
            "javax.net.ssl",
            "src/A.java",
            true,
        ));
        s.cryptos.push(kex_fact(
            Language::Java,
            "javax.net.ssl",
            "src/B.java",
            false,
        ));
        let out = evaluate(&s, TargetDsa::MlDsa65, &scope, &db);
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].rule, "LPQC003");
        assert!(!out.findings[0].safe_to_codemod);
        assert_eq!(out.assets.len(), 1);
        assert_eq!(out.assets[0].readiness, ReadinessStatus::ReadyByDefault);

        // Build target < 27 alone -> Unknown (LPQC006), NEVER Legacy (LPQC004).
        for is_pin in [true, false] {
            let mut s = FactStore::default();
            s.runtimes.push(jdk_rt(
                "pom.xml",
                "21",
                RuntimeConfidence::InferredFromBuildTarget,
                true,
            ));
            s.cryptos.push(kex_fact(
                Language::Java,
                "javax.net.ssl",
                "src/A.java",
                is_pin,
            ));
            let out = evaluate(&s, TargetDsa::MlDsa65, &scope, &db);
            assert_eq!(out.findings[0].rule, "LPQC006");
            assert_eq!(out.findings[0].readiness, ReadinessStatus::UnknownRuntime);
            assert!(!out.findings[0].safe_to_codemod);
        }
    }

    #[test]
    fn bouncycastle_bctls_takes_precedence_over_jsse_in_same_scope() {
        use crate::model::Language;
        let scope = ServiceScopeResolver::new(&[]).unwrap();
        let bc_db = CompatDb::from_files([(
            "t.toml",
            r#"
schema = 1
db_version = "t"

[[entry]]
id = "jdk"
owner = "jsse"
compatible_from = "27"
default_behavior = "jdk"
source = "https://openjdk.org/projects/jdk/27/"
last_verified = "2026-12-04"

[[entry]]
id = "bc"
owner = "bouncy_castle"
compatible_from = "1.87"
default_behavior = "bctls"
source = "https://example.org/bc"
last_verified = "2026-12-04"
"#,
        )])
        .unwrap();

        let bctls = |path: &str, name: &str, ver: &str| RuntimeFact {
            kind: RuntimeKind::PackageDependency,
            name: name.to_string(),
            version_raw: ver.to_string(),
            confidence: RuntimeConfidence::Exact,
            is_final_stage: true,
            stage_index: 0,
            span: SourceSpan::new(path, 5, 5, 1, 40),
        };

        // Compatible bctls beats legacy JDK 21 image.
        let mut s = FactStore::default();
        s.runtimes
            .push(jdk_rt("Dockerfile", "21", RuntimeConfidence::Exact, true));
        s.runtimes
            .push(bctls("pom.xml", "org.bouncycastle:bctls-jdk18on", "1.87"));
        s.cryptos.push(kex_fact(
            Language::Java,
            "javax.net.ssl",
            "src/A.java",
            true,
        ));
        let out = evaluate(&s, TargetDsa::MlDsa65, &scope, &bc_db);
        assert_eq!(out.findings[0].rule, "LPQC003");
        assert!(out.findings[0].safe_to_codemod);
        assert_eq!(out.findings[0].related[0].path, "pom.xml");

        // Legacy bctls beats compatible JDK 27 image.
        let mut s = FactStore::default();
        s.runtimes
            .push(jdk_rt("Dockerfile", "27", RuntimeConfidence::Exact, true));
        s.runtimes.push(bctls("pom.xml", "bctls-jdk18on", "1.78"));
        s.cryptos.push(kex_fact(
            Language::Java,
            "javax.net.ssl",
            "src/A.java",
            true,
        ));
        let out = evaluate(&s, TargetDsa::MlDsa65, &scope, &bc_db);
        assert_eq!(out.findings[0].rule, "LPQC004");
        assert!(!out.findings[0].safe_to_codemod);
        assert_eq!(out.findings[0].related[0].path, "pom.xml");

        // bcprov (non-TLS) does NOT take over JSSE ownership.
        let mut s = FactStore::default();
        s.runtimes
            .push(jdk_rt("Dockerfile", "27", RuntimeConfidence::Exact, true));
        s.runtimes
            .push(bctls("pom.xml", "org.bouncycastle:bcprov-jdk18on", "1.78"));
        s.cryptos.push(kex_fact(
            Language::Java,
            "javax.net.ssl",
            "src/A.java",
            true,
        ));
        let out = evaluate(&s, TargetDsa::MlDsa65, &scope, &bc_db);
        assert_eq!(out.findings[0].rule, "LPQC003");
        assert_eq!(out.findings[0].related[0].path, "Dockerfile");

        // Embedded DB has no confirmed BCJSSE boundary -> bctls still beats JSSE and resolves Unknown.
        let embedded = CompatDb::load_embedded().unwrap();
        let mut s = FactStore::default();
        s.runtimes
            .push(jdk_rt("Dockerfile", "27", RuntimeConfidence::Exact, true));
        s.runtimes.push(bctls("pom.xml", "bctls-jdk18on", "1.87"));
        s.cryptos.push(kex_fact(
            Language::Java,
            "javax.net.ssl",
            "src/A.java",
            true,
        ));
        let out = evaluate(&s, TargetDsa::MlDsa65, &scope, &embedded);
        assert_eq!(out.findings[0].rule, "LPQC006");
        assert!(!out.findings[0].safe_to_codemod);

        // Monorepo isolation: sibling service's bctls does not bleed into another service.
        let mut s = FactStore::default();
        s.runtimes.push(jdk_rt(
            "services/api/Dockerfile",
            "27",
            RuntimeConfidence::Exact,
            true,
        ));
        s.runtimes
            .push(bctls("services/legacy/pom.xml", "bctls-jdk18on", "1.78"));
        s.cryptos.push(kex_fact(
            Language::Java,
            "javax.net.ssl",
            "services/api/src/A.java",
            true,
        ));
        let out = evaluate(&s, TargetDsa::MlDsa65, &scope, &bc_db);
        assert_eq!(out.findings[0].rule, "LPQC003");
        assert_eq!(out.findings[0].related[0].path, "services/api/Dockerfile");
    }

    #[test]
    fn dotnet_os_resolution_requires_container_and_ignores_target_framework() {
        use crate::model::Language;
        let scope = ServiceScopeResolver::new(&[]).unwrap();
        let db = CompatDb::load_embedded().unwrap();

        let tfm = RuntimeFact {
            kind: RuntimeKind::DotNetRuntime,
            name: "dotnet".into(),
            version_raw: "10.0".into(),
            confidence: RuntimeConfidence::InferredFromBuildTarget,
            is_final_stage: true,
            stage_index: 0,
            span: SourceSpan::new("App.csproj", 4, 4, 1, 35),
        };

        // No container evidence (even with net10.0 TargetFramework) -> LPQC006.
        for is_pin in [true, false] {
            let mut s = FactStore::default();
            s.runtimes.push(tfm.clone());
            s.cryptos.push(kex_fact(
                Language::CSharp,
                "System.Net.Security",
                "Program.cs",
                is_pin,
            ));
            let out = evaluate(&s, TargetDsa::MlDsa65, &scope, &db);
            assert_eq!(out.findings[0].rule, "LPQC006");
            assert_eq!(out.findings[0].readiness, ReadinessStatus::UnknownRuntime);
            assert!(!out.findings[0].safe_to_codemod);
        }

        // Linux container mcr.microsoft.com/dotnet/aspnet:10.0 (Ubuntu 24.04 / OpenSSL 3.0) -> LPQC004.
        let mut s = FactStore::default();
        s.runtimes.push(tfm.clone());
        s.runtimes.push(RuntimeFact {
            kind: RuntimeKind::OsBaseImage,
            name: "aspnet:10.0".into(),
            version_raw: "mcr.microsoft.com/dotnet/aspnet:10.0".into(),
            confidence: RuntimeConfidence::InferredFromBaseImage,
            is_final_stage: true,
            stage_index: 1,
            span: SourceSpan::new("Dockerfile", 1, 1, 1, 42),
        });
        s.cryptos.push(kex_fact(
            Language::CSharp,
            "System.Net.Security",
            "Program.cs",
            true,
        ));
        let out = evaluate(&s, TargetDsa::MlDsa65, &scope, &db);
        assert_eq!(out.findings[0].rule, "LPQC004");
        assert!(!out.findings[0].safe_to_codemod);

        // Linux container mcr.microsoft.com/dotnet/aspnet:11.0 (Ubuntu 26.04 / OpenSSL 3.5) -> LPQC003 + ReadyByDefault.
        let mut s = FactStore::default();
        s.runtimes.push(tfm.clone());
        s.runtimes.push(RuntimeFact {
            kind: RuntimeKind::OsBaseImage,
            name: "aspnet:11.0".into(),
            version_raw: "mcr.microsoft.com/dotnet/aspnet:11.0".into(),
            confidence: RuntimeConfidence::InferredFromBaseImage,
            is_final_stage: true,
            stage_index: 1,
            span: SourceSpan::new("Dockerfile", 1, 1, 1, 42),
        });
        s.cryptos.push(kex_fact(
            Language::CSharp,
            "System.Net.Security",
            "Program.cs",
            true,
        ));
        s.cryptos.push(kex_fact(
            Language::CSharp,
            "System.Net.Http",
            "Client.cs",
            false,
        ));
        let out = evaluate(&s, TargetDsa::MlDsa65, &scope, &db);
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].rule, "LPQC003");
        assert!(out.findings[0].safe_to_codemod);
        assert_eq!(out.assets.len(), 1);
        assert_eq!(out.assets[0].readiness, ReadinessStatus::ReadyByDefault);

        // Explicit OpenSslHint >= 3.5 upgrades an aspnet:10.0 container to Compatible.
        let mut s = FactStore::default();
        s.runtimes.push(RuntimeFact {
            kind: RuntimeKind::OsBaseImage,
            name: "aspnet:10.0".into(),
            version_raw: "mcr.microsoft.com/dotnet/aspnet:10.0".into(),
            confidence: RuntimeConfidence::InferredFromBaseImage,
            is_final_stage: true,
            stage_index: 1,
            span: SourceSpan::new("Dockerfile", 1, 1, 1, 42),
        });
        s.runtimes.push(RuntimeFact {
            kind: RuntimeKind::OpenSslHint,
            name: "openssl".into(),
            version_raw: "3.5.0".into(),
            confidence: RuntimeConfidence::Exact,
            is_final_stage: true,
            stage_index: 1,
            span: SourceSpan::new("Dockerfile", 2, 2, 1, 30),
        });
        s.cryptos.push(kex_fact(
            Language::CSharp,
            "System.Net.Security",
            "Program.cs",
            true,
        ));
        let out = evaluate(&s, TargetDsa::MlDsa65, &scope, &db);
        assert_eq!(out.findings[0].rule, "LPQC003");
        assert!(out.findings[0].safe_to_codemod);
    }

    #[test]
    fn go_tls_and_openssl_owners_keep_existing_resolution() {
        use crate::model::Language;
        let scope = ServiceScopeResolver::new(&[]).unwrap();
        let db = CompatDb::load_embedded().unwrap();

        let mut go_store = FactStore::default();
        go_store.runtimes.push(RuntimeFact {
            kind: RuntimeKind::GoToolchain,
            name: "go".into(),
            version_raw: "1.24".into(),
            confidence: RuntimeConfidence::Exact,
            is_final_stage: true,
            stage_index: 0,
            span: SourceSpan::new("go.mod", 3, 3, 1, 10),
        });
        go_store
            .cryptos
            .push(kex_fact(Language::Go, "crypto/tls", "server.go", true));
        let out = evaluate(&go_store, TargetDsa::MlDsa65, &scope, &db);
        assert_eq!(out.findings[0].rule, "LPQC003");
        assert!(out.findings[0].safe_to_codemod);

        let mut py_store = FactStore::default();
        py_store.runtimes.push(RuntimeFact {
            kind: RuntimeKind::OsBaseImage,
            name: "debian:bookworm".into(),
            version_raw: "debian:bookworm".into(),
            confidence: RuntimeConfidence::InferredFromBaseImage,
            is_final_stage: true,
            stage_index: 1,
            span: SourceSpan::new("Dockerfile", 1, 1, 1, 20),
        });
        py_store
            .cryptos
            .push(kex_fact(Language::Python, "ssl", "tls.py", true));
        let out = evaluate(&py_store, TargetDsa::MlDsa65, &scope, &db);
        assert_eq!(out.findings[0].rule, "LPQC004");
        assert!(!out.findings[0].safe_to_codemod);
    }

    #[test]
    fn exact_image_rule_never_matches_different_registry_via_short_name() {
        use crate::model::Language;
        let scope = ServiceScopeResolver::new(&[]).unwrap();
        let db = CompatDb::from_files([(
            "t.toml",
            r#"
schema = 1
db_version = "t"

[[entry]]
id = "o"
owner = "openssl"
compatible_from = "3.5"
default_behavior = "openssl"
source = "https://example.org/o"
last_verified = "2026-12-04"

[[image]]
id = "short-exact"
patterns = ["aspnet:11.0"]
exact = true
os_family = "ubuntu"
openssl = "3.5"
source = "https://example.org/img"
last_verified = "2026-12-04"
"#,
        )])
        .unwrap();

        let mut s = FactStore::default();
        s.runtimes.push(RuntimeFact {
            kind: RuntimeKind::OsBaseImage,
            name: "aspnet:11.0".into(),
            version_raw: "registry.example/team/aspnet:11.0".into(),
            confidence: RuntimeConfidence::InferredFromBaseImage,
            is_final_stage: true,
            stage_index: 1,
            span: SourceSpan::new("Dockerfile", 1, 1, 1, 45),
        });
        s.cryptos.push(kex_fact(
            Language::CSharp,
            "System.Net.Security",
            "Program.cs",
            true,
        ));
        let out = evaluate(&s, TargetDsa::MlDsa65, &scope, &db);
        assert_eq!(out.findings[0].rule, "LPQC006");
        assert!(!out.findings[0].safe_to_codemod);
    }

    #[test]
    fn unconfirmed_or_prerelease_final_jdk_image_stays_unknown_and_blocks_build_target_fallback() {
        use crate::model::Language;
        let scope = ServiceScopeResolver::new(&[]).unwrap();
        let db = CompatDb::load_embedded().unwrap();

        // Final-stage `latest` + build target 27 -> Unknown (must NOT fall back to build target).
        for bad_tag in [
            "latest",
            "27-ea",
            "27-ea-jre",
            "27-internal",
            "27-rc1",
            "27-beta",
            "27-snapshot",
        ] {
            let mut s = FactStore::default();
            s.runtimes.push(jdk_rt(
                "Dockerfile",
                bad_tag,
                RuntimeConfidence::InferredFromBaseImage,
                true,
            ));
            s.runtimes.push(jdk_rt(
                "pom.xml",
                "27",
                RuntimeConfidence::InferredFromBuildTarget,
                true,
            ));
            s.cryptos.push(kex_fact(
                Language::Java,
                "javax.net.ssl",
                "src/A.java",
                true,
            ));
            let out = evaluate(&s, TargetDsa::MlDsa65, &scope, &db);
            assert_eq!(
                out.findings[0].rule, "LPQC006",
                "expected Unknown for JDK tag {bad_tag}"
            );
            assert!(!out.findings[0].safe_to_codemod);
        }

        // GA headless tags like `21-jre-headless` and `27-jre-headless` still parse normally.
        assert_eq!(parse_jdk_version("21-jre-headless"), Some((21, 0)));
        assert_eq!(parse_jdk_version("27-jre-headless"), Some((27, 0)));
    }

    #[test]
    fn root_bctls_does_not_override_isolated_subdir_service_with_own_dockerfile() {
        use crate::model::Language;
        let scope = ServiceScopeResolver::new(&[]).unwrap();
        let bc_db = CompatDb::from_files([(
            "t.toml",
            r#"
schema = 1
db_version = "t"

[[entry]]
id = "jdk"
owner = "jsse"
compatible_from = "27"
default_behavior = "jdk"
source = "https://openjdk.org/projects/jdk/27/"
last_verified = "2026-12-04"

[[entry]]
id = "bc"
owner = "bouncy_castle"
compatible_from = "1.87"
default_behavior = "bctls"
source = "https://example.org/bc"
last_verified = "2026-12-04"
"#,
        )])
        .unwrap();

        let mut s = FactStore::default();
        s.runtimes.push(RuntimeFact {
            kind: RuntimeKind::PackageDependency,
            name: "org.bouncycastle:bctls-jdk18on".into(),
            version_raw: "1.78".into(),
            confidence: RuntimeConfidence::Exact,
            is_final_stage: true,
            stage_index: 0,
            span: SourceSpan::new("pom.xml", 10, 10, 1, 40),
        });
        s.runtimes.push(jdk_rt(
            "services/api/Dockerfile",
            "27",
            RuntimeConfidence::Exact,
            true,
        ));
        s.cryptos.push(kex_fact(
            Language::Java,
            "javax.net.ssl",
            "services/api/src/Tls.java",
            true,
        ));
        let out = evaluate(&s, TargetDsa::MlDsa65, &scope, &bc_db);
        assert_eq!(out.findings[0].rule, "LPQC003");
        assert!(out.findings[0].safe_to_codemod);
        assert_eq!(out.findings[0].related[0].path, "services/api/Dockerfile");
    }

    #[test]
    fn evaluates_jvm_protocol_config_tls12_cap_deprecated_lists_and_preview_tags() {
        use crate::model::Language;
        let scope = ServiceScopeResolver::new(&[]).unwrap();
        let db = CompatDb::load_embedded().unwrap();

        let proto_fact = |api: &str, alg: &str| CryptoFact {
            language: Language::Java,
            library: "javax.net.ssl".into(),
            api_symbol: api.into(),
            algorithm: alg.into(),
            purpose: CryptoPurpose::ProtocolConfig,
            is_explicit_pin: true,
            is_obsolete_draft: false,
            enclosing_symbol: None,
            span: SourceSpan::new("src/Tls.java", 10, 10, 1, 40),
        };

        // 1. SSLContext.getInstance("TLSv1.2") on JDK 27 -> LPQC003 (BlockedByPin).
        let mut s_compat = FactStore::default();
        s_compat.runtimes.push(jdk_rt(
            "Dockerfile",
            "27",
            RuntimeConfidence::InferredFromBaseImage,
            true,
        ));
        s_compat
            .cryptos
            .push(proto_fact("SSLContext.getInstance", "TLSv1.2"));
        let out_compat = evaluate(&s_compat, TargetDsa::MlDsa65, &scope, &db);
        assert_eq!(out_compat.findings.len(), 1);
        assert_eq!(out_compat.findings[0].rule, "LPQC003");
        assert_eq!(
            out_compat.findings[0].readiness,
            ReadinessStatus::BlockedByPin
        );

        // 2. SSLParameters.setProtocols("TLSv1.2") on JDK 21 -> LPQC004 (BlockedByRuntime).
        let mut s_legacy = FactStore::default();
        s_legacy.runtimes.push(jdk_rt(
            "Dockerfile",
            "21",
            RuntimeConfidence::InferredFromBaseImage,
            true,
        ));
        s_legacy
            .cryptos
            .push(proto_fact("SSLParameters.setProtocols", "TLSv1.2"));
        let out_legacy = evaluate(&s_legacy, TargetDsa::MlDsa65, &scope, &db);
        assert_eq!(out_legacy.findings.len(), 1);
        assert_eq!(out_legacy.findings[0].rule, "LPQC004");
        assert_eq!(
            out_legacy.findings[0].readiness,
            ReadinessStatus::BlockedByRuntime
        );

        // 3. System.setProperty(jdk.tls.client.protocols) with "TLSv1,TLSv1.2" or "SSLv3" -> LPQC002.
        for bad in ["TLSv1,TLSv1.2", "SSLv3", "SSLv2"] {
            let mut s_dep = FactStore::default();
            s_dep.cryptos.push(proto_fact(
                "System.setProperty(jdk.tls.client.protocols)",
                bad,
            ));
            let out_dep = evaluate(&s_dep, TargetDsa::MlDsa65, &scope, &db);
            assert_eq!(out_dep.findings.len(), 1, "expected LPQC002 for {bad}");
            assert_eq!(out_dep.findings[0].rule, "LPQC002");
            assert_eq!(out_dep.findings[0].severity, Severity::Critical);
        }

        // 4. Expanded prerelease & unconfirmed digest JDK tags stay Unknown (LPQC006).
        for bad_tag in ["27-preview", "27-m1", "27-canary", "unconfirmed-digest"] {
            let mut s_unconf = FactStore::default();
            s_unconf.runtimes.push(jdk_rt(
                "Dockerfile",
                bad_tag,
                RuntimeConfidence::InferredFromBaseImage,
                true,
            ));
            s_unconf
                .cryptos
                .push(proto_fact("SSLContext.getInstance", "TLSv1.2"));
            let out_u = evaluate(&s_unconf, TargetDsa::MlDsa65, &scope, &db);
            assert_eq!(out_u.findings.len(), 1, "expected LPQC006 for {bad_tag}");
            assert_eq!(out_u.findings[0].rule, "LPQC006");
        }
    }

    #[test]
    fn openssl_resolution_does_not_let_dev_dockerfile_stage_mask_prod_legacy() {
        let db = CompatDb::load_embedded().unwrap();
        let scope = ServiceScopeResolver::new(&[]).unwrap();
        let mut s = FactStore::default();
        s.runtimes.push(RuntimeFact {
            kind: RuntimeKind::OpenSslHint,
            name: "openssl".into(),
            version_raw: "3.0.13".into(),
            confidence: RuntimeConfidence::Exact,
            is_final_stage: true,
            stage_index: 1,
            span: SourceSpan::new("Dockerfile", 2, 2, 1, 30),
        });
        s.runtimes.push(RuntimeFact {
            kind: RuntimeKind::OpenSslHint,
            name: "openssl".into(),
            version_raw: "3.5.0".into(),
            confidence: RuntimeConfidence::Exact,
            is_final_stage: true,
            stage_index: 4,
            span: SourceSpan::new("Dockerfile.dev", 12, 12, 1, 30),
        });
        s.cryptos.push(kex_fact(
            crate::model::Language::CSharp,
            "System.Net.Http",
            "src/Program.cs",
            false,
        ));
        let out = evaluate(&s, TargetDsa::MlDsa65, &scope, &db);
        assert!(
            out.findings.iter().any(|f| f.rule == "LPQC004"),
            "Dockerfile.dev higher stage must not mask legacy Dockerfile OpenSSL 3.0: {:?}",
            out.findings
        );
    }
}
