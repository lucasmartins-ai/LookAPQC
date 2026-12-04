use crate::model::{
    CryptoFact, CryptoPurpose, DiagnosticKind, FactStore, Language, ProxyDirective, ProxyFact,
    ProxySystem, ScanDiagnostic, SourceSpan,
};

const DRAFT_MARKERS: &[&str] = &["kyber", "dilithium", "sphincs"];

pub fn extract(rel_path: &str, bytes: &[u8], store: &mut FactStore) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        store.diagnostics.push(ScanDiagnostic {
            path: rel_path.to_string(),
            extractor: "envoy".to_string(),
            kind: DiagnosticKind::UnsupportedEncoding,
            message: "envoy configuration is not valid UTF-8".to_string(),
        });
        return;
    };

    // Guard against generic K8s / CI YAMLs living under an envoy directory.
    let has_envoy_marker = text.contains("static_resources:")
        || text.contains("tls_params:")
        || text.contains("transport_socket:")
        || text.contains("common_tls_context:");
    if !has_envoy_marker {
        return;
    }

    if has_obvious_yaml_syntax_break(text) {
        store.diagnostics.push(ScanDiagnostic {
            path: rel_path.to_string(),
            extractor: "envoy".to_string(),
            kind: DiagnosticKind::ParseError,
            message: "malformed Envoy YAML delimiters (unbalanced quotes or brackets)".to_string(),
        });
        return;
    }

    let mut stack: Vec<(usize, String)> = Vec::new();
    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0;

    while i < lines.len() {
        let raw_line = lines[i];
        let line_no = (i + 1) as u32;
        let uncommented = strip_yaml_comment(raw_line);
        let trimmed_end = uncommented.trim_end();
        let trimmed = trimmed_end.trim_start();

        if trimmed.is_empty() {
            i += 1;
            continue;
        }

        let indent = raw_line.len() - raw_line.trim_start().len();
        while let Some((prev_indent, _)) = stack.last() {
            if indent <= *prev_indent && !trimmed.starts_with('-') {
                stack.pop();
            } else {
                break;
            }
        }

        let content = trimmed
            .strip_prefix('-')
            .map(str::trim_start)
            .unwrap_or(trimmed);
        let Some((raw_key, raw_val)) = content.split_once(':') else {
            i += 1;
            continue;
        };
        let key = raw_key.trim().trim_matches(['"', '\'']);
        let val = raw_val.trim();

        if val.is_empty() {
            stack.push((indent, key.to_string()));
            i += 1;
            continue;
        }

        let in_tls_scope = stack.iter().any(|(_, k)| {
            matches!(
                k.as_str(),
                "tls_params" | "common_tls_context" | "validation_context"
            )
        });

        match key {
            "ecdh_curves" => {
                let mut curves = Vec::new();
                let mut end_line = line_no;
                if let Some(inline) = parse_yaml_inline_or_scalar(val) {
                    curves.extend(inline);
                } else {
                    // Multiline YAML list handled below when val was empty; also tolerate inline fallbacks.
                }
                if !curves.is_empty() {
                    emit_envoy_curves(
                        rel_path,
                        line_no,
                        end_line,
                        trimmed_end.len() as u32,
                        &stack,
                        curves,
                        store,
                    );
                } else if val == "|" || val == ">" {
                    i += 1;
                    continue;
                } else {
                    let item_list = collect_yaml_list(&lines, i + 1, indent, &mut end_line);
                    if !item_list.is_empty() {
                        emit_envoy_curves(
                            rel_path,
                            line_no,
                            end_line,
                            raw_line.len() as u32,
                            &stack,
                            item_list,
                            store,
                        );
                    }
                }
            }
            "tls_minimum_protocol_version" if in_tls_scope || text.contains("tls_params:") => {
                let cleaned = clean_yaml_scalar(val);
                if !cleaned.is_empty() {
                    store.proxies.push(ProxyFact {
                        system: ProxySystem::Envoy,
                        scope_path: stack.iter().map(|(_, k)| k.clone()).collect(),
                        directive: ProxyDirective::TlsMinVersion,
                        values: vec![cleaned],
                        effective_header_limit_bytes: None,
                        span: SourceSpan::new(rel_path, line_no, line_no, 1, raw_line.len() as u32),
                    });
                }
            }
            "tls_maximum_protocol_version" if in_tls_scope || text.contains("tls_params:") => {
                let cleaned = clean_yaml_scalar(val);
                if !cleaned.is_empty() {
                    store.proxies.push(ProxyFact {
                        system: ProxySystem::Envoy,
                        scope_path: stack.iter().map(|(_, k)| k.clone()).collect(),
                        directive: ProxyDirective::TlsMaxVersion,
                        values: vec![cleaned],
                        effective_header_limit_bytes: None,
                        span: SourceSpan::new(rel_path, line_no, line_no, 1, raw_line.len() as u32),
                    });
                }
            }
            "max_request_headers_kb" => {
                let cleaned = clean_yaml_scalar(val);
                if let Ok(kb) = cleaned.parse::<usize>() {
                    store.proxies.push(ProxyFact {
                        system: ProxySystem::Envoy,
                        scope_path: stack.iter().map(|(_, k)| k.clone()).collect(),
                        directive: ProxyDirective::MaxRequestHeadersKb,
                        values: vec![cleaned],
                        effective_header_limit_bytes: Some(kb.saturating_mul(1024)),
                        span: SourceSpan::new(rel_path, line_no, line_no, 1, raw_line.len() as u32),
                    });
                }
            }
            _ => {}
        }

        // Handle multiline YAML lists written under `ecdh_curves:` with empty inline value handled above:
        i += 1;
    }

    // Handle `ecdh_curves:` with newline-separated `- X25519` entries (where `val.is_empty()`).
    extract_multiline_ecdh_lists(rel_path, &lines, store);
}

fn extract_multiline_ecdh_lists(rel_path: &str, lines: &[&str], store: &mut FactStore) {
    let mut i = 0;
    while i < lines.len() {
        let uncommented = strip_yaml_comment(lines[i]);
        let trimmed = uncommented.trim();
        let indent = lines[i].len() - lines[i].trim_start().len();
        let content = trimmed
            .strip_prefix('-')
            .map(str::trim_start)
            .unwrap_or(trimmed);
        if let Some((k, v)) = content.split_once(':')
            && k.trim().trim_matches(['"', '\'']) == "ecdh_curves"
            && v.trim().is_empty()
        {
            let start_line = (i + 1) as u32;
            let mut end_line = start_line;
            let items = collect_yaml_list(lines, i + 1, indent, &mut end_line);
            if !items.is_empty() {
                emit_envoy_curves(
                    rel_path,
                    start_line,
                    end_line,
                    lines[i].len() as u32,
                    &[],
                    items,
                    store,
                );
            }
        }
        i += 1;
    }
}

fn collect_yaml_list(
    lines: &[&str],
    start_idx: usize,
    parent_indent: usize,
    end_line: &mut u32,
) -> Vec<String> {
    let mut items = Vec::new();
    let mut j = start_idx;
    while j < lines.len() {
        let raw = lines[j];
        let clean = strip_yaml_comment(raw);
        let trimmed = clean.trim();
        if trimmed.is_empty() {
            j += 1;
            continue;
        }
        let indent = raw.len() - raw.trim_start().len();
        if indent <= parent_indent {
            break;
        }
        if let Some(after_dash) = trimmed.strip_prefix('-') {
            let item = clean_yaml_scalar(after_dash);
            if !item.is_empty() {
                items.push(item);
                *end_line = (j + 1) as u32;
            }
        } else {
            break;
        }
        j += 1;
    }
    items
}

fn emit_envoy_curves(
    rel_path: &str,
    start_line: u32,
    end_line: u32,
    end_col: u32,
    stack: &[(usize, String)],
    curves: Vec<String>,
    store: &mut FactStore,
) {
    let span = SourceSpan::new(rel_path, start_line, end_line, 1, end_col.max(1));
    let mut non_draft = Vec::new();
    for curve in curves {
        let lower = curve.to_ascii_lowercase();
        if DRAFT_MARKERS.iter().any(|m| lower.contains(m)) {
            store.cryptos.push(CryptoFact {
                language: Language::TypeScript, // structural config placeholder not mapped to Go/Py rules
                library: "envoy".to_string(),
                api_symbol: "ecdh_curves".to_string(),
                algorithm: curve,
                purpose: CryptoPurpose::KeyExchange,
                is_explicit_pin: true,
                is_obsolete_draft: true,
                enclosing_symbol: None,
                span: span.clone(),
            });
        } else {
            non_draft.push(curve);
        }
    }

    if !non_draft.is_empty() {
        store.proxies.push(ProxyFact {
            system: ProxySystem::Envoy,
            scope_path: stack.iter().map(|(_, k)| k.clone()).collect(),
            directive: ProxyDirective::EcdhCurves,
            values: non_draft,
            effective_header_limit_bytes: None,
            span,
        });
    }
}

fn parse_yaml_inline_or_scalar(val: &str) -> Option<Vec<String>> {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let items: Vec<String> = inner
            .split(',')
            .map(clean_yaml_scalar)
            .filter(|s| !s.is_empty())
            .collect();
        return Some(items);
    }
    let items: Vec<String> = clean_yaml_scalar(trimmed)
        .split(':')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    Some(items)
}

fn clean_yaml_scalar(val: &str) -> String {
    val.trim().trim_matches(['"', '\'']).trim().to_string()
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let bytes = line.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single
                && !in_double
                && (idx == 0 || bytes[idx - 1].is_ascii_whitespace()) =>
            {
                return &line[..idx];
            }
            _ => {}
        }
    }
    line
}

fn has_obvious_yaml_syntax_break(text: &str) -> bool {
    let mut bracket_depth: isize = 0;
    let mut brace_depth: isize = 0;
    for raw_line in text.lines() {
        let clean = strip_yaml_comment(raw_line);
        let mut in_single = false;
        let mut in_double = false;
        for b in clean.bytes() {
            match b {
                b'\'' if !in_double => in_single = !in_single,
                b'"' if !in_single => in_double = !in_double,
                b'[' if !in_single && !in_double => bracket_depth += 1,
                b']' if !in_single && !in_double => {
                    bracket_depth -= 1;
                    if bracket_depth < 0 {
                        return true;
                    }
                }
                b'{' if !in_single && !in_double => brace_depth += 1,
                b'}' if !in_single && !in_double => {
                    brace_depth -= 1;
                    if brace_depth < 0 {
                        return true;
                    }
                }
                _ => {}
            }
        }
        if in_single || in_double {
            return true;
        }
    }
    bracket_depth != 0 || brace_depth != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_envoy_draft_classical_pin_and_header_budget() {
        let yaml = r#"
static_resources:
  listeners:
    - filter_chains:
        - transport_socket:
            typed_config:
              common_tls_context:
                tls_params:
                  tls_minimum_protocol_version: TLSv1_2
                  ecdh_curves:
                    - X25519Kyber768Draft00
                    - X25519
          http_connection_manager:
            max_request_headers_kb: 4
"#;
        let mut store = FactStore::default();
        extract("envoy.yaml", yaml.as_bytes(), &mut store);
        assert!(store.diagnostics.is_empty());
        assert!(
            store
                .cryptos
                .iter()
                .any(|c| c.is_obsolete_draft && c.algorithm == "X25519Kyber768Draft00")
        );
        assert!(store.proxies.iter().any(|p| {
            p.system == ProxySystem::Envoy
                && p.directive == ProxyDirective::EcdhCurves
                && p.values == vec!["X25519"]
        }));
        assert!(store.proxies.iter().any(|p| {
            p.system == ProxySystem::Envoy
                && p.directive == ProxyDirective::MaxRequestHeadersKb
                && p.effective_header_limit_bytes == Some(4096)
        }));
    }

    #[test]
    fn ignores_non_envoy_kubernetes_yaml() {
        let k8s = r#"
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
"#;
        let mut store = FactStore::default();
        extract("envoy/k8s-deploy.yaml", k8s.as_bytes(), &mut store);
        assert!(store.proxies.is_empty());
        assert!(store.cryptos.is_empty());
        assert!(store.diagnostics.is_empty());
    }

    #[test]
    fn emits_parse_diagnostic_for_malformed_envoy_yaml() {
        let broken = "static_resources:\n  tls_params:\n    ecdh_curves: [X25519\n";
        let mut store = FactStore::default();
        extract("envoy.yaml", broken.as_bytes(), &mut store);
        assert!(
            store
                .diagnostics
                .iter()
                .any(|d| d.kind == DiagnosticKind::ParseError)
        );
    }
}
