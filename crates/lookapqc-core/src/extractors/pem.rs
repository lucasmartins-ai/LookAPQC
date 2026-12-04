use x509_parser::certificate::X509Certificate;
use x509_parser::pem::Pem;
use x509_parser::prelude::FromDer;
use x509_parser::public_key::PublicKey;

use crate::model::{CertFact, CertKind, DiagnosticKind, FactStore, ScanDiagnostic, SourceSpan};
use crate::walker::FileKind;

pub fn extract(rel_path: &str, bytes: &[u8], kind: FileKind, store: &mut FactStore) {
    match kind {
        FileKind::DerCert => extract_der_cert(rel_path, bytes, store),
        FileKind::SshPublicKey => extract_ssh_pub(rel_path, bytes, store),
        FileKind::PemOrCert => extract_pem_or_cert(rel_path, bytes, store),
        _ => {}
    }
}

fn extract_pem_or_cert(rel_path: &str, bytes: &[u8], store: &mut FactStore) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        // Fallback: might be binary DER stored with `.pem`/`.crt`.
        extract_der_cert(rel_path, bytes, store);
        return;
    };

    // SECRET-HANDLING INVARIANT:
    // Scan line-by-line for `BEGIN * PRIVATE KEY` BEFORE any base64 decoding.
    // Never decode, inspect, or retain any private-key base64 payload bytes.
    let mut cert_only_pem = String::new();
    let mut cert_start_lines: Vec<u32> = Vec::new();
    let mut in_private_key = false;
    let mut in_cert = false;

    for (idx, line) in text.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed = line.trim();

        if in_private_key {
            if trimmed.starts_with("-----END ") && trimmed.ends_with("-----") {
                in_private_key = false;
            }
            continue;
        }

        if trimmed.contains("-----BEGIN ") && trimmed.contains("PRIVATE KEY") {
            in_cert = false;
            in_private_key = true;
            let alg = classify_private_key_header(trimmed);
            store.certs.push(CertFact {
                kind: CertKind::PrivateKeyHeader,
                subject_cn: None,
                public_key_alg: alg.to_string(),
                key_bits: None,
                signature_alg: None,
                der_bytes: None,
                chain_length: 0,
                chain_roots: 0,
                not_after_epoch: None,
                span: SourceSpan::new(rel_path, line_no, line_no, 1, trimmed.len() as u32),
            });
            continue;
        }

        if let Some(label) = extract_begin_label(trimmed)
            && label == "CERTIFICATE"
        {
            in_cert = true;
            cert_start_lines.push(line_no);
            cert_only_pem.push_str(trimmed);
            cert_only_pem.push('\n');
            continue;
        }

        if in_cert {
            cert_only_pem.push_str(trimmed);
            cert_only_pem.push('\n');
            if trimmed.starts_with("-----END CERTIFICATE-----") {
                in_cert = false;
            }
        }
    }

    if cert_only_pem.is_empty() {
        if store.certs.is_empty() && !text.trim().is_empty() {
            store.diagnostics.push(ScanDiagnostic {
                path: rel_path.to_string(),
                extractor: "pem".to_string(),
                kind: DiagnosticKind::ParseError,
                message: "no valid PEM certificate or private key header found".to_string(),
            });
        }
        return;
    }

    let mut cert_facts: Vec<CertFact> = Vec::new();
    // (subject, issuer) raw DER names, aligned with `cert_facts`.
    let mut names: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let pem_bytes = cert_only_pem.as_bytes();

    for (cert_idx, pem_res) in Pem::iter_from_buffer(pem_bytes).enumerate() {
        let line_no = cert_start_lines.get(cert_idx).copied().unwrap_or(1);

        match pem_res {
            Ok(pem) => {
                if pem.label != "CERTIFICATE" {
                    continue;
                }
                let der_len = pem.contents.len();
                match X509Certificate::from_der(&pem.contents) {
                    Ok((_, cert)) => {
                        names.push((
                            cert.subject().as_raw().to_vec(),
                            cert.issuer().as_raw().to_vec(),
                        ));
                        cert_facts.push(cert_to_fact(rel_path, &cert, der_len, 0, line_no));
                    }
                    Err(err) => {
                        store.diagnostics.push(ScanDiagnostic {
                            path: rel_path.to_string(),
                            extractor: "pem".to_string(),
                            kind: DiagnosticKind::ParseError,
                            message: format!("malformed X.509 certificate in PEM: {err}"),
                        });
                    }
                }
            }
            Err(err) => {
                store.diagnostics.push(ScanDiagnostic {
                    path: rel_path.to_string(),
                    extractor: "pem".to_string(),
                    kind: DiagnosticKind::ParseError,
                    message: format!("malformed PEM certificate block: {err}"),
                });
            }
        }
    }

    let chain_len = cert_facts.len() as u32;
    // A served root is a self-signed certificate that issued the certificate before it in
    // the bundle. Unrelated self-signed certificates concatenated together are not a chain
    // link and still count as served bytes.
    let roots_after_head = names
        .windows(2)
        .filter(|pair| {
            let (prev_issuer, (subject, issuer)) = (&pair[0].1, &pair[1]);
            subject == issuer && subject == prev_issuer
        })
        .count() as u32;
    if let Some(first) = cert_facts.first_mut() {
        first.chain_length = chain_len;
        first.chain_roots = roots_after_head;
    }
    store.certs.extend(cert_facts);
}

fn extract_der_cert(rel_path: &str, bytes: &[u8], store: &mut FactStore) {
    match X509Certificate::from_der(bytes) {
        Ok((_, cert)) => {
            store
                .certs
                .push(cert_to_fact(rel_path, &cert, bytes.len(), 1, 1));
        }
        Err(err) => {
            store.diagnostics.push(ScanDiagnostic {
                path: rel_path.to_string(),
                extractor: "pem".to_string(),
                kind: DiagnosticKind::ParseError,
                message: format!("malformed DER certificate: {err}"),
            });
        }
    }
}

fn extract_ssh_pub(rel_path: &str, bytes: &[u8], store: &mut FactStore) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        store.diagnostics.push(ScanDiagnostic {
            path: rel_path.to_string(),
            extractor: "pem".to_string(),
            kind: DiagnosticKind::UnsupportedEncoding,
            message: "SSH public key is not valid UTF-8".to_string(),
        });
        return;
    };

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(key_type) = line.split_whitespace().next() else {
            continue;
        };
        let (alg, bits) = match key_type {
            "ssh-rsa" => ("RSA", None),
            "ecdsa-sha2-nistp256" => ("ECDSA-P256", Some(256)),
            "ecdsa-sha2-nistp384" => ("ECDSA-P384", Some(384)),
            "ecdsa-sha2-nistp521" => ("ECDSA-P521", Some(521)),
            "ssh-ed25519" | "sk-ssh-ed25519@openssh.com" => ("Ed25519", Some(256)),
            "ssh-dss" => ("DSA", Some(1024)),
            _ => continue,
        };
        store.certs.push(CertFact {
            kind: CertKind::SshPublicKey,
            subject_cn: None,
            public_key_alg: alg.to_string(),
            key_bits: bits,
            signature_alg: None,
            der_bytes: None,
            chain_length: 0,
            chain_roots: 0,
            not_after_epoch: None,
            span: SourceSpan::new(rel_path, line_no, line_no, 1, line.len() as u32),
        });
    }
}

fn extract_begin_label(trimmed_line: &str) -> Option<&str> {
    let rest = trimmed_line.strip_prefix("-----BEGIN ")?;
    rest.strip_suffix("-----")
}

fn classify_private_key_header(label: &str) -> &'static str {
    if label.contains("RSA") {
        "RSA"
    } else if label.contains("EC") {
        "ECDSA"
    } else if label.contains("OPENSSH") {
        "OpenSSH"
    } else if label.contains("DSA") {
        "DSA"
    } else {
        "PKCS8"
    }
}

fn cert_to_fact(
    rel_path: &str,
    cert: &X509Certificate<'_>,
    der_len: usize,
    chain_length: u32,
    line_no: u32,
) -> CertFact {
    let subject_cn = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .map(str::to_string);

    let (public_key_alg, key_bits) = extract_pubkey_info(cert);
    let sig_oid = cert.signature_algorithm.algorithm.to_id_string();
    let signature_alg = Some(map_sig_oid(&sig_oid));
    let not_after_epoch = Some(cert.validity().not_after.timestamp());

    CertFact {
        kind: CertKind::X509Certificate,
        subject_cn,
        public_key_alg,
        key_bits,
        signature_alg,
        der_bytes: Some(der_len),
        chain_length,
        chain_roots: 0,
        not_after_epoch,
        span: SourceSpan::new(rel_path, line_no, line_no, 1, 1),
    }
}

fn extract_pubkey_info(cert: &X509Certificate<'_>) -> (String, Option<u32>) {
    let spki = cert.public_key();
    if let Ok(parsed) = spki.parsed() {
        match parsed {
            PublicKey::RSA(rsa) => return ("RSA".to_string(), Some(rsa.key_size() as u32)),
            PublicKey::EC(ec) => {
                let bits = ec.key_size() as u32;
                let alg = match bits {
                    256 => "ECDSA-P256",
                    384 => "ECDSA-P384",
                    521 => "ECDSA-P521",
                    _ => "ECDSA",
                };
                return (alg.to_string(), Some(bits));
            }
            PublicKey::DSA(_) => return ("DSA".to_string(), None),
            _ => {}
        }
    }

    let alg_oid = spki.algorithm.algorithm.to_id_string();
    match alg_oid.as_str() {
        "1.3.101.112" => ("Ed25519".to_string(), Some(256)),
        "1.3.101.113" => ("Ed448".to_string(), Some(448)),
        "2.16.840.1.101.3.4.3.17" => ("ML-DSA-44".to_string(), Some(10496)),
        "2.16.840.1.101.3.4.3.18" => ("ML-DSA-65".to_string(), Some(15616)),
        "2.16.840.1.101.3.4.3.19" => ("ML-DSA-87".to_string(), Some(20736)),
        _ => ("Unknown".to_string(), None),
    }
}

fn map_sig_oid(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.5" | "1.3.14.3.2.29" => "sha1WithRSAEncryption".to_string(),
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption".to_string(),
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption".to_string(),
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption".to_string(),
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256".to_string(),
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384".to_string(),
        "1.3.101.112" => "Ed25519".to_string(),
        "2.16.840.1.101.3.4.3.17" => "ML-DSA-44".to_string(),
        "2.16.840.1.101.3.4.3.18" => "ML-DSA-65".to_string(),
        "2.16.840.1.101.3.4.3.19" => "ML-DSA-87".to_string(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn redacts_private_keys_without_decoding_or_retaining_body() {
        let pem = concat!(
            "-----BEGIN RSA PRIVATE KEY-----\n",
            "SECRET_SENTINEL_DO_NOT_LEAK_BODY_BYTES\n",
            "ANOTHER_SECRET_LINE\n",
            "-----END RSA PRIVATE KEY-----\n",
        );
        let mut store = FactStore::default();
        extract(
            "secrets/server.key",
            pem.as_bytes(),
            FileKind::PemOrCert,
            &mut store,
        );

        assert_eq!(store.certs.len(), 1);
        assert_eq!(store.certs[0].kind, CertKind::PrivateKeyHeader);
        assert_eq!(store.certs[0].public_key_alg, "RSA");
        assert!(store.diagnostics.is_empty());

        let serialized = serde_json::to_string(&store).unwrap();
        assert!(!serialized.contains("SECRET_SENTINEL"));
        assert!(!serialized.contains("ANOTHER_SECRET_LINE"));
    }

    #[test]
    fn parses_real_x509_three_cert_bundle_and_corrupt_der() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("tmp.key");
        let cert_path = dir.path().join("tmp.crt");

        let status = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-subj",
                "/CN=lookapqc.test",
                "-days",
                "30",
                "-keyout",
            ])
            .arg(&key_path)
            .arg("-out")
            .arg(&cert_path)
            .output();

        if let Ok(out) = status
            && out.status.success()
        {
            let cert_pem = std::fs::read_to_string(&cert_path).unwrap();
            let bundle = format!("{cert_pem}{cert_pem}{cert_pem}");

            let mut store = FactStore::default();
            extract(
                "certs/bundle.pem",
                bundle.as_bytes(),
                FileKind::PemOrCert,
                &mut store,
            );

            assert_eq!(store.certs.len(), 3);
            assert_eq!(store.certs[0].kind, CertKind::X509Certificate);
            assert_eq!(store.certs[0].subject_cn.as_deref(), Some("lookapqc.test"));
            assert_eq!(store.certs[0].public_key_alg, "RSA");
            assert_eq!(store.certs[0].key_bits, Some(2048));
            assert_eq!(store.certs[0].chain_length, 3);
            assert_eq!(store.certs[1].chain_length, 0);
        }

        let mut bad_store = FactStore::default();
        extract(
            "certs/bad.crt",
            b"\x30\x82\x00\x00corrupt",
            FileKind::DerCert,
            &mut bad_store,
        );
        assert_eq!(bad_store.diagnostics.len(), 1);
        assert_eq!(bad_store.diagnostics[0].kind, DiagnosticKind::ParseError);
    }

    #[test]
    fn parses_ssh_public_key() {
        let mut store = FactStore::default();
        extract(
            "keys/id_ed25519.pub",
            b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey user@host\n",
            FileKind::SshPublicKey,
            &mut store,
        );
        assert_eq!(store.certs.len(), 1);
        assert_eq!(store.certs[0].kind, CertKind::SshPublicKey);
        assert_eq!(store.certs[0].public_key_alg, "Ed25519");
        assert_eq!(store.certs[0].key_bits, Some(256));
    }

    #[test]
    fn redacts_private_key_even_after_unclosed_cert_with_trailing_header_text() {
        let pem = concat!(
            "-----BEGIN CERTIFICATE-----\n",
            "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n",
            "-----BEGIN RSA PRIVATE KEY----- trailing-comment\n",
            "SECRET_SENTINEL_AFTER_MALFORMED_CERT\n",
            "-----END RSA PRIVATE KEY-----\n",
        );
        let mut store = FactStore::default();
        extract(
            "certs/mixed.pem",
            pem.as_bytes(),
            FileKind::PemOrCert,
            &mut store,
        );

        let serialized = serde_json::to_string(&store).unwrap();
        assert!(!serialized.contains("SECRET_SENTINEL_AFTER_MALFORMED_CERT"));
        assert!(
            store
                .certs
                .iter()
                .any(|c| c.kind == CertKind::PrivateKeyHeader && c.public_key_alg == "RSA")
        );
    }

    #[test]
    fn corrupt_pem_text_emits_parse_error_diagnostic() {
        let mut store = FactStore::default();
        extract(
            "certs/broken.pem",
            b"not a pem block at all",
            FileKind::PemOrCert,
            &mut store,
        );
        assert!(store.certs.is_empty());
        assert_eq!(store.diagnostics.len(), 1);
        assert_eq!(store.diagnostics[0].kind, DiagnosticKind::ParseError);
    }
}
