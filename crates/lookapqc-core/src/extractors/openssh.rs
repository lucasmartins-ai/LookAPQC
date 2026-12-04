use std::collections::HashSet;

use crate::model::{
    DiagnosticKind, FactStore, ProxyDirective, ProxyFact, ProxySystem, ScanDiagnostic, SourceSpan,
};

pub fn extract(rel_path: &str, bytes: &[u8], store: &mut FactStore) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        store.diagnostics.push(ScanDiagnostic {
            path: rel_path.to_string(),
            extractor: "openssh".to_string(),
            kind: DiagnosticKind::UnsupportedEncoding,
            message: "sshd_config is not valid UTF-8".to_string(),
        });
        return;
    };

    let mut current_scope = "global".to_string();
    let mut seen_in_scope: HashSet<(String, ProxyDirective)> = HashSet::new();

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }

        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };

        if key.eq_ignore_ascii_case("Match") {
            let criteria = parts.collect::<Vec<_>>().join(" ");
            current_scope = if criteria.is_empty() {
                "Match".to_string()
            } else {
                format!("Match {criteria}")
            };
            continue;
        }

        let directive = match key.to_ascii_lowercase().as_str() {
            "kexalgorithms" => Some(ProxyDirective::KexAlgorithms),
            "hostkeyalgorithms" => Some(ProxyDirective::HostKeyAlgorithms),
            "pubkeyacceptedalgorithms" | "pubkeyacceptedkeytypes" => {
                Some(ProxyDirective::PubkeyAcceptedAlgorithms)
            }
            "ciphers" => Some(ProxyDirective::Ciphers),
            _ => None,
        };

        let Some(dir) = directive else {
            continue;
        };

        // OpenSSH honors the first matching directive per scope.
        if !seen_in_scope.insert((current_scope.clone(), dir)) {
            continue;
        }

        let raw_val = parts.collect::<Vec<_>>().join(" ");
        let values: Vec<String> = raw_val
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        if values.is_empty() {
            continue;
        }

        store.proxies.push(ProxyFact {
            system: ProxySystem::OpenSsh,
            scope_path: vec![current_scope.clone()],
            directive: dir,
            values,
            effective_header_limit_bytes: None,
            span: SourceSpan::new(rel_path, line_no, line_no, 1, raw_line.len() as u32),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_openssh_first_match_and_preserves_modifiers() {
        let cfg = r#"
# Primary global setting
KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256
# Second global line must be ignored per OpenSSH semantics
KexAlgorithms mlkem768x25519-sha256

HostKeyAlgorithms ssh-ed25519,rsa-sha2-512

Match User legacy-sftp
    KexAlgorithms +diffie-hellman-group14-sha256
"#;
        let mut store = FactStore::default();
        extract("etc/ssh/sshd_config", cfg.as_bytes(), &mut store);

        assert_eq!(store.proxies.len(), 3);
        assert_eq!(store.proxies[0].scope_path, vec!["global"]);
        assert_eq!(
            store.proxies[0].values,
            vec!["curve25519-sha256", "ecdh-sha2-nistp256"]
        );
        assert_eq!(
            store.proxies[1].directive,
            ProxyDirective::HostKeyAlgorithms
        );
        assert_eq!(store.proxies[2].scope_path, vec!["Match User legacy-sftp"]);
        assert_eq!(
            store.proxies[2].values,
            vec!["+diffie-hellman-group14-sha256"]
        );
    }
}
