use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(feature = "live-tls-probe")]
use std::net::{SocketAddr, ToSocketAddrs};
#[cfg(feature = "live-tls-probe")]
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::error::VerifyError;

#[derive(Debug, Clone)]
pub struct ProbePolicy {
    pub allow_network_probe: bool,
    pub allowed_hosts: Vec<String>,
    /// Strictly CLI/test-only: `lookapqc-mcp` MUST keep this `false`.
    pub allow_loopback_probe: bool,
    pub timeout_ms: u64,
    /// Optional additional trusted DER root certificates (test staging use).
    pub extra_root_certs_der: Vec<Vec<u8>>,
}

impl Default for ProbePolicy {
    fn default() -> Self {
        Self {
            allow_network_probe: false,
            allowed_hosts: Vec::new(),
            allow_loopback_probe: false,
            timeout_ms: 5_000,
            extra_root_certs_der: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsProbeOutcome {
    HybridPqcNegotiated,
    ClassicalFallbackOnly,
    MiddleboxMtuDrop,
    EndpointUnreachable,
    TlsHandshakeError,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsProbeResult {
    pub target: String,
    pub resolved_addr: String,
    pub outcome: TlsProbeOutcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub negotiated_group: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_chain_bytes: Option<usize>,
    pub iw10_advisory: bool,
    pub latency_ms: u64,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedTarget {
    raw: String,
    host: String,
    port: u16,
}

#[cfg(feature = "live-tls-probe")]
const MAX_ADDRS_PER_TARGET: usize = 4;

pub fn run_probes(
    targets: &[String],
    policy: &ProbePolicy,
) -> Result<Vec<TlsProbeResult>, VerifyError> {
    if targets.is_empty() {
        return Ok(Vec::new());
    }
    if !policy.allow_network_probe {
        return Err(VerifyError::ProbePolicyDenied {
            target: targets[0].clone(),
            reason: "network probing requires explicit opt-in (`--allow-network-probe`)"
                .to_string(),
        });
    }
    if policy.allowed_hosts.is_empty() {
        return Err(VerifyError::ProbePolicyDenied {
            target: targets[0].clone(),
            reason: "allowlist `--allow-probe-host` is empty; refusing outbound connections"
                .to_string(),
        });
    }

    let mut parsed_targets = Vec::with_capacity(targets.len());
    for raw in targets {
        let parsed = parse_target(raw)?;
        if !host_in_allowlist(&parsed.host, &policy.allowed_hosts) {
            return Err(VerifyError::ProbePolicyDenied {
                target: raw.clone(),
                reason: format!(
                    "host `{}` is not in `--allow-probe-host` allowlist",
                    parsed.host
                ),
            });
        }
        parsed_targets.push(parsed);
    }

    #[cfg(not(feature = "live-tls-probe"))]
    {
        let _ = policy;
        Err(VerifyError::ProbeFeatureDisabled {
            target: parsed_targets[0].raw.clone(),
        })
    }

    #[cfg(feature = "live-tls-probe")]
    {
        let per_probe_timeout = Duration::from_millis(policy.timeout_ms.clamp(500, 30_000));
        let overall_deadline =
            Instant::now() + per_probe_timeout.saturating_mul((targets.len() as u32).clamp(1, 4));
        let mut validated: Vec<(ParsedTarget, Vec<SocketAddr>)> =
            Vec::with_capacity(parsed_targets.len());
        for parsed in parsed_targets {
            let remaining = overall_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(VerifyError::ProbePolicyDenied {
                    target: parsed.raw,
                    reason: "overall probe timeout exceeded during DNS resolution".to_string(),
                });
            }
            let dns_budget = remaining.min(per_probe_timeout);
            let addrs = resolve_and_validate_ssrf(&parsed, policy, dns_budget)?;
            validated.push((parsed, addrs));
        }

        run_probes_impl(&validated, policy, overall_deadline)
    }
}

#[cfg(feature = "live-tls-probe")]
fn run_probes_impl(
    validated: &[(ParsedTarget, Vec<SocketAddr>)],
    policy: &ProbePolicy,
    overall_deadline: Instant,
) -> Result<Vec<TlsProbeResult>, VerifyError> {
    let per_probe_timeout = Duration::from_millis(policy.timeout_ms.clamp(500, 30_000));
    let mut results = Vec::with_capacity(validated.len());
    for (target, addrs) in validated {
        let remaining = overall_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            results.push(TlsProbeResult {
                target: target.raw.clone(),
                resolved_addr: addrs.first().map(|a| a.to_string()).unwrap_or_default(),
                outcome: TlsProbeOutcome::EndpointUnreachable,
                negotiated_group: None,
                tls_version: None,
                cert_chain_bytes: None,
                iw10_advisory: false,
                latency_ms: 0,
                detail: "overall probe deadline exhausted".to_string(),
            });
            continue;
        }
        let budget = remaining.min(per_probe_timeout);
        results.push(live::probe_single_endpoint(
            target,
            &addrs[..addrs.len().min(MAX_ADDRS_PER_TARGET)],
            budget,
            policy,
        ));
    }
    Ok(results)
}

#[cfg(feature = "live-tls-probe")]
mod live {
    use std::io::{self, ErrorKind, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use rustls::crypto::aws_lc_rs::{self, kx_group};
    use rustls::pki_types::{CertificateDer, ServerName};
    use rustls::{
        ClientConfig, ClientConnection, NamedGroup, ProtocolVersion, RootCertStore, StreamOwned,
    };

    use super::{ParsedTarget, ProbePolicy, TlsProbeOutcome, TlsProbeResult};

    const IW10_ADVISORY_THRESHOLD_BYTES: usize = 10_240;

    enum HandshakeAttempt {
        Connected {
            group: String,
            is_mlkem_hybrid: bool,
            is_tls13: bool,
            tls_version: String,
            cert_chain_bytes: usize,
        },
        MtuSuspectTransportDrop(String),
        Unreachable(String),
        HandshakeFailed(String),
    }

    pub(super) fn probe_single_endpoint(
        target: &ParsedTarget,
        addrs: &[SocketAddr],
        timeout: Duration,
        policy: &ProbePolicy,
    ) -> TlsProbeResult {
        let start = Instant::now();
        let roots = build_root_store(&policy.extra_root_certs_der);

        let hybrid_cfg = match build_client_config(
            roots.clone(),
            vec![
                kx_group::X25519MLKEM768,
                kx_group::X25519,
                kx_group::SECP256R1,
            ],
        ) {
            Ok(c) => Arc::new(c),
            Err(detail) => {
                return TlsProbeResult {
                    target: target.raw.clone(),
                    resolved_addr: addrs.first().map(|a| a.to_string()).unwrap_or_default(),
                    outcome: TlsProbeOutcome::TlsHandshakeError,
                    negotiated_group: None,
                    tls_version: None,
                    cert_chain_bytes: None,
                    iw10_advisory: false,
                    latency_ms: start.elapsed().as_millis() as u64,
                    detail,
                };
            }
        };

        // Try each SSRF-validated address in order (handles dual-stack e.g. ::1 vs 127.0.0.1).
        let deadline = start + timeout;
        let mut selected_addr = addrs[0];
        let mut attempt = HandshakeAttempt::Unreachable("no resolved address".to_string());
        for &candidate_addr in addrs {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                attempt = HandshakeAttempt::Unreachable("probe deadline exhausted".to_string());
                break;
            }
            selected_addr = candidate_addr;
            attempt = try_handshake(
                &target.host,
                candidate_addr,
                remaining,
                Arc::clone(&hybrid_cfg),
            );
            if !matches!(attempt, HandshakeAttempt::Unreachable(_)) {
                break;
            }
        }
        let addr = selected_addr;

        match attempt {
            HandshakeAttempt::Connected {
                group,
                is_mlkem_hybrid,
                is_tls13,
                tls_version,
                cert_chain_bytes,
            } => {
                let outcome = if is_mlkem_hybrid && is_tls13 {
                    TlsProbeOutcome::HybridPqcNegotiated
                } else {
                    TlsProbeOutcome::ClassicalFallbackOnly
                };
                let iw10_advisory = cert_chain_bytes > IW10_ADVISORY_THRESHOLD_BYTES;
                let detail = match outcome {
                    TlsProbeOutcome::HybridPqcNegotiated => format!(
                        "negotiated {group} over {tls_version} (peer cert chain {cert_chain_bytes} B)"
                    ),
                    _ => format!(
                        "endpoint negotiated classical `{group}` over {tls_version} instead of X25519MLKEM768"
                    ),
                };
                TlsProbeResult {
                    target: target.raw.clone(),
                    resolved_addr: addr.to_string(),
                    outcome,
                    negotiated_group: Some(group),
                    tls_version: Some(tls_version),
                    cert_chain_bytes: Some(cert_chain_bytes),
                    iw10_advisory,
                    latency_ms: start.elapsed().as_millis() as u64,
                    detail,
                }
            }
            HandshakeAttempt::MtuSuspectTransportDrop(hybrid_err) => {
                // Probe 2: classical-only ClientHello control check to distinguish middlebox MTU drop.
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return TlsProbeResult {
                        target: target.raw.clone(),
                        resolved_addr: addr.to_string(),
                        outcome: TlsProbeOutcome::TlsHandshakeError,
                        negotiated_group: None,
                        tls_version: None,
                        cert_chain_bytes: None,
                        iw10_advisory: false,
                        latency_ms: start.elapsed().as_millis() as u64,
                        detail: format!(
                            "hybrid handshake exhausted timeout before classical control: {hybrid_err}"
                        ),
                    };
                }
                let classical_cfg =
                    match build_client_config(roots, vec![kx_group::X25519, kx_group::SECP256R1]) {
                        Ok(c) => Arc::new(c),
                        Err(detail) => {
                            return TlsProbeResult {
                                target: target.raw.clone(),
                                resolved_addr: addr.to_string(),
                                outcome: TlsProbeOutcome::TlsHandshakeError,
                                negotiated_group: None,
                                tls_version: None,
                                cert_chain_bytes: None,
                                iw10_advisory: false,
                                latency_ms: start.elapsed().as_millis() as u64,
                                detail,
                            };
                        }
                    };
                match try_handshake(&target.host, addr, remaining, classical_cfg) {
                    HandshakeAttempt::Connected {
                        group, tls_version, ..
                    } => TlsProbeResult {
                        target: target.raw.clone(),
                        resolved_addr: addr.to_string(),
                        outcome: TlsProbeOutcome::MiddleboxMtuDrop,
                        negotiated_group: None,
                        tls_version: None,
                        cert_chain_bytes: None,
                        iw10_advisory: false,
                        latency_ms: start.elapsed().as_millis() as u64,
                        detail: format!(
                            "hybrid ML-KEM ClientHello dropped/timed out ({hybrid_err}), while classical control `{group}` over {tls_version} succeeded — likely middlebox MTU/DPI fragmentation drop"
                        ),
                    },
                    HandshakeAttempt::Unreachable(e) => TlsProbeResult {
                        target: target.raw.clone(),
                        resolved_addr: addr.to_string(),
                        outcome: TlsProbeOutcome::EndpointUnreachable,
                        negotiated_group: None,
                        tls_version: None,
                        cert_chain_bytes: None,
                        iw10_advisory: false,
                        latency_ms: start.elapsed().as_millis() as u64,
                        detail: format!("endpoint became unreachable during control probe: {e}"),
                    },
                    HandshakeAttempt::MtuSuspectTransportDrop(e)
                    | HandshakeAttempt::HandshakeFailed(e) => TlsProbeResult {
                        target: target.raw.clone(),
                        resolved_addr: addr.to_string(),
                        outcome: TlsProbeOutcome::TlsHandshakeError,
                        negotiated_group: None,
                        tls_version: None,
                        cert_chain_bytes: None,
                        iw10_advisory: false,
                        latency_ms: start.elapsed().as_millis() as u64,
                        detail: format!(
                            "both hybrid ({hybrid_err}) and classical ({e}) handshakes failed"
                        ),
                    },
                }
            }
            HandshakeAttempt::Unreachable(detail) => TlsProbeResult {
                target: target.raw.clone(),
                resolved_addr: addr.to_string(),
                outcome: TlsProbeOutcome::EndpointUnreachable,
                negotiated_group: None,
                tls_version: None,
                cert_chain_bytes: None,
                iw10_advisory: false,
                latency_ms: start.elapsed().as_millis() as u64,
                detail,
            },
            HandshakeAttempt::HandshakeFailed(detail) => TlsProbeResult {
                target: target.raw.clone(),
                resolved_addr: addr.to_string(),
                outcome: TlsProbeOutcome::TlsHandshakeError,
                negotiated_group: None,
                tls_version: None,
                cert_chain_bytes: None,
                iw10_advisory: false,
                latency_ms: start.elapsed().as_millis() as u64,
                detail,
            },
        }
    }

    fn build_root_store(extra_der: &[Vec<u8>]) -> RootCertStore {
        let mut store = RootCertStore::empty();
        store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for der in extra_der {
            let _ = store.add(CertificateDer::from(der.clone()));
        }
        store
    }

    fn build_client_config(
        roots: RootCertStore,
        groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
    ) -> Result<ClientConfig, String> {
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = groups;
        ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("failed to configure TLS protocol versions: {e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth()
            .pipe(Ok)
    }

    trait Pipe: Sized {
        fn pipe<F, R>(self, f: F) -> R
        where
            F: FnOnce(Self) -> R,
        {
            f(self)
        }
    }
    impl<T> Pipe for T {}

    fn try_handshake(
        host: &str,
        addr: SocketAddr,
        timeout: Duration,
        config: Arc<ClientConfig>,
    ) -> HandshakeAttempt {
        let tcp = match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => s,
            Err(err) => {
                return HandshakeAttempt::Unreachable(format!("TCP connect failed: {err}"));
            }
        };
        let _ = tcp.set_read_timeout(Some(timeout));
        let _ = tcp.set_write_timeout(Some(timeout));

        let Ok(server_name) = ServerName::try_from(host.to_string()) else {
            return HandshakeAttempt::HandshakeFailed(format!(
                "invalid TLS SNI server name `{host}`"
            ));
        };

        let conn = match ClientConnection::new(config, server_name) {
            Ok(c) => c,
            Err(err) => {
                return HandshakeAttempt::HandshakeFailed(format!("TLS init failed: {err}"));
            }
        };

        let mut stream = StreamOwned::new(conn, tcp);
        if let Err(err) = complete_tls_handshake(&mut stream, timeout) {
            // Only classify as ClientHello/MTU drop suspect when ServerHello was NOT yet negotiated.
            let pre_server_hello = stream.conn.protocol_version().is_none()
                && stream.conn.negotiated_key_exchange_group().is_none();
            return classify_handshake_io_error(err, pre_server_hello);
        }

        let kx = stream.conn.negotiated_key_exchange_group();
        let group_name = kx
            .map(|g| format!("{:?}", g.name()))
            .unwrap_or_else(|| "unknown".to_string());
        let is_mlkem_hybrid = kx.is_some_and(|g| g.name() == NamedGroup::X25519MLKEM768);
        let proto = stream.conn.protocol_version();
        let is_tls13 = proto == Some(ProtocolVersion::TLSv1_3);
        let tls_version = match proto {
            Some(ProtocolVersion::TLSv1_3) => "TLSv1.3".to_string(),
            Some(ProtocolVersion::TLSv1_2) => "TLSv1.2".to_string(),
            Some(other) => format!("{other:?}"),
            None => "unknown".to_string(),
        };
        let cert_chain_bytes: usize = stream
            .conn
            .peer_certificates()
            .map(|certs| certs.iter().map(|c| c.as_ref().len()).sum())
            .unwrap_or(0);

        // Close cleanly best-effort without failing the probe on remote close_notify behavior.
        stream.conn.send_close_notify();
        let _ = stream.flush();

        HandshakeAttempt::Connected {
            group: group_name,
            is_mlkem_hybrid,
            is_tls13,
            tls_version,
            cert_chain_bytes,
        }
    }

    fn complete_tls_handshake(
        stream: &mut StreamOwned<ClientConnection, TcpStream>,
        timeout: Duration,
    ) -> io::Result<()> {
        let deadline = Instant::now() + timeout;
        while stream.conn.is_handshaking() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    ErrorKind::TimedOut,
                    "TLS handshake deadline exceeded",
                ));
            }
            let _ = stream.sock.set_read_timeout(Some(remaining));
            let _ = stream.sock.set_write_timeout(Some(remaining));
            stream.conn.complete_io(&mut stream.sock)?;
        }
        Ok(())
    }

    fn classify_handshake_io_error(err: io::Error, pre_server_hello: bool) -> HandshakeAttempt {
        if !pre_server_hello {
            return HandshakeAttempt::HandshakeFailed(err.to_string());
        }
        match err.kind() {
            ErrorKind::TimedOut
            | ErrorKind::WouldBlock
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::BrokenPipe
            | ErrorKind::UnexpectedEof => {
                HandshakeAttempt::MtuSuspectTransportDrop(err.to_string())
            }
            _ => HandshakeAttempt::HandshakeFailed(err.to_string()),
        }
    }
}

fn parse_target(raw: &str) -> Result<ParsedTarget, VerifyError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err(VerifyError::ProbePolicyDenied {
            target: raw.to_string(),
            reason: "target must be `host` or `host:port`, not a URL".to_string(),
        });
    }

    let (host, port) = if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((h, after)) = rest.split_once(']') else {
            return Err(VerifyError::ProbePolicyDenied {
                target: raw.to_string(),
                reason: "malformed bracketed IPv6 target".to_string(),
            });
        };
        let port = if let Some(p_str) = after.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| VerifyError::ProbePolicyDenied {
                    target: raw.to_string(),
                    reason: "invalid TCP port".to_string(),
                })?
        } else if after.is_empty() {
            443
        } else {
            return Err(VerifyError::ProbePolicyDenied {
                target: raw.to_string(),
                reason: "invalid target suffix".to_string(),
            });
        };
        (h.to_string(), port)
    } else if let Some((h, p_str)) = trimmed.rsplit_once(':') {
        if h.contains(':') {
            return Err(VerifyError::ProbePolicyDenied {
                target: raw.to_string(),
                reason: "unbracketed IPv6 literal requires `[addr]:port` syntax".to_string(),
            });
        }
        let port = p_str
            .parse::<u16>()
            .map_err(|_| VerifyError::ProbePolicyDenied {
                target: raw.to_string(),
                reason: "invalid TCP port".to_string(),
            })?;
        (h.to_string(), port)
    } else {
        (trimmed.to_string(), 443)
    };

    if host.is_empty() || port == 0 {
        return Err(VerifyError::ProbePolicyDenied {
            target: raw.to_string(),
            reason: "target requires non-empty host and non-zero port".to_string(),
        });
    }

    Ok(ParsedTarget {
        raw: trimmed.to_string(),
        host,
        port,
    })
}

fn host_in_allowlist(host: &str, allowlist: &[String]) -> bool {
    let lower_host = host.trim_end_matches('.').to_ascii_lowercase();
    for entry in allowlist {
        let pat = entry.trim().trim_end_matches('.').to_ascii_lowercase();
        if pat.is_empty() {
            continue;
        }
        if let Some(suffix) = pat.strip_prefix("*.") {
            if !suffix.is_empty()
                && lower_host.len() > suffix.len() + 1
                && lower_host.ends_with(suffix)
                && lower_host.as_bytes()[lower_host.len() - suffix.len() - 1] == b'.'
            {
                return true;
            }
        } else if lower_host == pat {
            return true;
        }
    }
    false
}

#[cfg(feature = "live-tls-probe")]
fn resolve_and_validate_ssrf(
    target: &ParsedTarget,
    policy: &ProbePolicy,
    dns_timeout: Duration,
) -> Result<Vec<SocketAddr>, VerifyError> {
    if let Ok(ip) = target.host.parse::<IpAddr>() {
        if !is_ip_allowed(ip, policy.allow_loopback_probe) {
            return Err(VerifyError::ProbePolicyDenied {
                target: target.raw.clone(),
                reason: format!("resolved IP `{ip}` is blocked by SSRF policy"),
            });
        }
        return Ok(vec![SocketAddr::new(ip, target.port)]);
    }

    // Prevent OS DNS search-domain suffix expansion (`staging` -> `staging.corp.internal`)
    // except for bare `localhost` where local `/etc/hosts` lookup expects `localhost`.
    let lookup_host =
        if !target.host.eq_ignore_ascii_case("localhost") && !target.host.ends_with('.') {
            format!("{}.", target.host)
        } else {
            target.host.clone()
        };
    let lookup = format!("{lookup_host}:{}", target.port);
    let raw_target = target.raw.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let res = lookup.to_socket_addrs().map(|it| it.collect::<Vec<_>>());
        let _ = tx.send(res);
    });

    let addrs = rx
        .recv_timeout(dns_timeout)
        .map_err(|_| VerifyError::ProbePolicyDenied {
            target: raw_target.clone(),
            reason: "DNS resolution timed out before connection".to_string(),
        })?
        .map_err(|err| VerifyError::ProbePolicyDenied {
            target: raw_target,
            reason: format!("DNS resolution failed before connection: {err}"),
        })?;

    if addrs.is_empty() {
        return Err(VerifyError::ProbePolicyDenied {
            target: target.raw.clone(),
            reason: "DNS returned zero addresses".to_string(),
        });
    }

    // Reject if ANY returned record points to an unsafe private/metadata/loopback IP.
    for addr in &addrs {
        if !is_ip_allowed(addr.ip(), policy.allow_loopback_probe) {
            return Err(VerifyError::ProbePolicyDenied {
                target: target.raw.clone(),
                reason: format!(
                    "resolved IP `{}` is private/loopback/link-local (blocked by SSRF guard)",
                    addr.ip()
                ),
            });
        }
    }

    Ok(addrs)
}

pub fn is_ip_allowed(ip: IpAddr, allow_loopback: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => is_ipv4_allowed(v4, allow_loopback),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_ipv4_allowed(mapped, allow_loopback);
            }
            if v6.is_loopback() {
                return allow_loopback;
            }
            is_ipv6_globally_routable(v6)
        }
    }
}

fn is_ipv4_allowed(v4: Ipv4Addr, allow_loopback: bool) -> bool {
    if v4.is_loopback() {
        return allow_loopback;
    }
    let oct = v4.octets();
    let is_cgnat = oct[0] == 100 && (oct[1] & 0b1100_0000) == 64; // 100.64.0.0/10
    let is_bench = oct[0] == 198 && (oct[1] == 18 || oct[1] == 19); // 198.18.0.0/15
    let is_iana_reserved = oct[0] == 192 && oct[1] == 0 && oct[2] == 0; // 192.0.0.0/24
    let is_azure_wireserver = oct == [168, 63, 129, 16];
    !(v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_documentation()
        || oct[0] == 0
        || oct[0] >= 240
        || is_cgnat
        || is_bench
        || is_iana_reserved
        || is_azure_wireserver)
}

fn is_ipv6_globally_routable(v6: Ipv6Addr) -> bool {
    let seg = v6.segments();
    let is_ula = (seg[0] & 0xfe00) == 0xfc00; // fc00::/7
    let is_link_local = (seg[0] & 0xffc0) == 0xfe80; // fe80::/10
    let is_site_local = (seg[0] & 0xffc0) == 0xfec0; // deprecated fec0::/10
    let is_local_nat64 = seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001; // 64:ff9b:1::/48
    let is_v4_compat =
        seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0;
    let is_doc = seg[0] == 0x2001 && seg[1] == 0x0db8; // 2001:db8::/32
    let is_bench = seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0; // 2001:2::/48
    !(v6.is_unspecified()
        || v6.is_multicast()
        || is_ula
        || is_link_local
        || is_site_local
        || is_local_nat64
        || is_v4_compat
        || is_doc
        || is_bench)
}
