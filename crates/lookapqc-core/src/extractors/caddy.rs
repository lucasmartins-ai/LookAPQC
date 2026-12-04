use crate::model::{
    DiagnosticKind, FactStore, ProxyDirective, ProxyFact, ProxySystem, ScanDiagnostic, SourceSpan,
};

pub fn extract(rel_path: &str, bytes: &[u8], store: &mut FactStore) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        store.diagnostics.push(ScanDiagnostic {
            path: rel_path.to_string(),
            extractor: "caddy".to_string(),
            kind: DiagnosticKind::UnsupportedEncoding,
            message: "Caddyfile is not valid UTF-8".to_string(),
        });
        return;
    };

    let mut brace_depth: isize = 0;
    let mut tls_block_depth: Option<isize> = None;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let clean = strip_hash_comment(raw_line).trim();
        if clean.is_empty() {
            continue;
        }

        let open_count = clean.bytes().filter(|&b| b == b'{').count() as isize;
        let close_count = clean.bytes().filter(|&b| b == b'}').count() as isize;

        let line_body = clean.trim_end_matches('{').trim();
        let tokens: Vec<&str> = line_body.split_whitespace().collect();

        if let Some(target_depth) = tls_block_depth {
            if !tokens.is_empty() && tokens[0] != "}" {
                match tokens[0].to_ascii_lowercase().as_str() {
                    "curves" if tokens.len() > 1 => {
                        let vals: Vec<String> =
                            tokens[1..].iter().map(|s| (*s).to_string()).collect();
                        store.proxies.push(ProxyFact {
                            system: ProxySystem::Caddy,
                            scope_path: vec!["tls".to_string()],
                            directive: ProxyDirective::EcdhCurves,
                            values: vals,
                            effective_header_limit_bytes: None,
                            span: SourceSpan::new(
                                rel_path,
                                line_no,
                                line_no,
                                1,
                                raw_line.len().max(1) as u32,
                            ),
                        });
                    }
                    "protocols" if tokens.len() > 1 => {
                        let vals: Vec<String> =
                            tokens[1..].iter().map(|s| (*s).to_string()).collect();
                        store.proxies.push(ProxyFact {
                            system: ProxySystem::Caddy,
                            scope_path: vec!["tls".to_string()],
                            directive: ProxyDirective::TlsMinVersion,
                            values: vals,
                            effective_header_limit_bytes: None,
                            span: SourceSpan::new(
                                rel_path,
                                line_no,
                                line_no,
                                1,
                                raw_line.len().max(1) as u32,
                            ),
                        });
                    }
                    _ => {}
                }
            }

            brace_depth += open_count - close_count;
            if brace_depth < 0 {
                store.diagnostics.push(ScanDiagnostic {
                    path: rel_path.to_string(),
                    extractor: "caddy".to_string(),
                    kind: DiagnosticKind::ParseError,
                    message: "unbalanced closing `}` in Caddyfile".to_string(),
                });
                return;
            }
            if brace_depth < target_depth {
                tls_block_depth = None;
            }
            continue;
        }

        brace_depth += open_count - close_count;
        if brace_depth < 0 {
            store.diagnostics.push(ScanDiagnostic {
                path: rel_path.to_string(),
                extractor: "caddy".to_string(),
                kind: DiagnosticKind::ParseError,
                message: "unbalanced closing `}` in Caddyfile".to_string(),
            });
            return;
        }

        if tokens.first().is_some_and(|t| *t == "tls") && clean.ends_with('{') {
            tls_block_depth = Some(brace_depth);
        }
    }

    if brace_depth != 0 {
        store.diagnostics.push(ScanDiagnostic {
            path: rel_path.to_string(),
            extractor: "caddy".to_string(),
            kind: DiagnosticKind::ParseError,
            message: "unclosed `{` block in Caddyfile".to_string(),
        });
    }
}

fn strip_hash_comment(line: &str) -> &str {
    let mut in_quote = false;
    let bytes = line.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'"' => in_quote = !in_quote,
            b'#' if !in_quote && (idx == 0 || bytes[idx - 1].is_ascii_whitespace()) => {
                return &line[..idx];
            }
            _ => {}
        }
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_caddy_tls_curves_and_protocols() {
        let caddyfile = r#"
example.com {
  tls {
    protocols tls1.2 tls1.3
    curves x25519 secp256r1
  }
}
"#;
        let mut store = FactStore::default();
        extract("Caddyfile", caddyfile.as_bytes(), &mut store);
        assert!(store.diagnostics.is_empty());
        assert!(store.proxies.iter().any(|p| {
            p.system == ProxySystem::Caddy
                && p.directive == ProxyDirective::EcdhCurves
                && p.values == vec!["x25519", "secp256r1"]
        }));
    }

    #[test]
    fn emits_parse_error_on_unbalanced_caddyfile() {
        let broken = "example.com {\n  tls {\n    curves x25519\n";
        let mut store = FactStore::default();
        extract("Caddyfile", broken.as_bytes(), &mut store);
        assert!(
            store
                .diagnostics
                .iter()
                .any(|d| d.kind == DiagnosticKind::ParseError)
        );
    }
}
