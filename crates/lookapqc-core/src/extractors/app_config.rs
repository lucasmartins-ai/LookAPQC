use crate::model::{
    DiagnosticKind, FactStore, ProxyDirective, ProxyFact, ProxySystem, ScanDiagnostic, SourceSpan,
};

pub fn extract(rel_path: &str, bytes: &[u8], store: &mut FactStore) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        store.diagnostics.push(ScanDiagnostic {
            path: rel_path.to_string(),
            extractor: "app_config".to_string(),
            kind: DiagnosticKind::UnsupportedEncoding,
            message: "application configuration is not valid UTF-8".to_string(),
        });
        return;
    };

    let lower = rel_path.to_ascii_lowercase();
    if lower.ends_with(".properties") {
        extract_spring_properties(rel_path, text, store);
    } else if lower.ends_with(".yml") || lower.ends_with(".yaml") {
        extract_spring_yaml(rel_path, text, store);
    }
    // `appsettings*.json` (Kestrel) lands in Phase C5.
}

fn extract_spring_properties(rel_path: &str, text: &str, store: &mut FactStore) {
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!') {
            continue;
        }
        let Some((raw_key, raw_val)) = split_property_kv(trimmed) else {
            continue;
        };
        let key = raw_key.trim();
        let val = raw_val.trim();
        if !is_spring_header_limit_key(key) {
            continue;
        }
        if let Some(bytes) = parse_spring_data_size(val) {
            let scope_path = scope_path_from_key(key);
            store.proxies.push(ProxyFact {
                system: ProxySystem::SpringBoot,
                scope_path,
                directive: ProxyDirective::MaxRequestHeaderBytes,
                values: vec![clean_scalar(val)],
                effective_header_limit_bytes: Some(bytes),
                span: SourceSpan::new(rel_path, line_no, line_no, 1, raw_line.len().max(1) as u32),
            });
        }
    }
}

fn extract_spring_yaml(rel_path: &str, text: &str, store: &mut FactStore) {
    if let Some(reason) = find_yaml_syntax_break(text) {
        store.diagnostics.push(ScanDiagnostic {
            path: rel_path.to_string(),
            extractor: "app_config".to_string(),
            kind: DiagnosticKind::ParseError,
            message: format!("malformed Spring YAML configuration ({reason})"),
        });
        return;
    }

    let mut stack: Vec<(usize, String)> = Vec::new();
    let mut block_scalar_indent: Option<usize> = None;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let uncommented = strip_yaml_comment(raw_line);
        let trimmed_end = uncommented.trim_end();
        let trimmed = trimmed_end.trim_start();

        if trimmed.is_empty() {
            continue;
        }

        let indent = raw_line.len() - raw_line.trim_start().len();

        if let Some(bs_indent) = block_scalar_indent {
            if indent > bs_indent {
                continue;
            }
            block_scalar_indent = None;
        }

        if indent == 0 && (trimmed == "---" || trimmed == "...") {
            stack.clear();
            continue;
        }

        while let Some((prev_indent, _)) = stack.last() {
            if indent <= *prev_indent {
                stack.pop();
            } else {
                break;
            }
        }

        let content = trimmed
            .strip_prefix('-')
            .filter(|rest| rest.is_empty() || rest.starts_with(' '))
            .map(str::trim_start)
            .unwrap_or(trimmed);

        let Some((raw_key, raw_val)) = split_yaml_kv(content) else {
            continue;
        };
        let key = clean_scalar(raw_key);
        let val = raw_val.trim();

        if key.is_empty() {
            continue;
        }

        if val.is_empty() {
            stack.push((indent, key));
            continue;
        }
        if matches!(val, "|" | ">" | "|-" | ">-" | "|+" | ">+") {
            block_scalar_indent = Some(indent);
            continue;
        }

        let mut parts: Vec<&str> = stack.iter().map(|(_, k)| k.as_str()).collect();
        parts.push(&key);
        let full_key = parts.join(".");

        if is_spring_header_limit_key(&full_key)
            && let Some(bytes) = parse_spring_data_size(val)
        {
            let scope_path = scope_path_from_key(&full_key);
            store.proxies.push(ProxyFact {
                system: ProxySystem::SpringBoot,
                scope_path,
                directive: ProxyDirective::MaxRequestHeaderBytes,
                values: vec![clean_scalar(val)],
                effective_header_limit_bytes: Some(bytes),
                span: SourceSpan::new(rel_path, line_no, line_no, 1, raw_line.len().max(1) as u32),
            });
        }
    }
}

fn split_property_kv(line: &str) -> Option<(&str, &str)> {
    let idx = line.find(['=', ':'])?;
    Some((&line[..idx], &line[idx + 1..]))
}

fn split_yaml_kv(content: &str) -> Option<(&str, &str)> {
    let bytes = content.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b':' if !in_single && !in_double => {
                let next_is_boundary =
                    idx + 1 == bytes.len() || bytes[idx + 1].is_ascii_whitespace();
                if next_is_boundary {
                    return Some((&content[..idx], &content[idx + 1..]));
                }
            }
            _ => {}
        }
    }
    None
}

fn is_spring_header_limit_key(dotted_key: &str) -> bool {
    let normalized: Vec<String> = dotted_key
        .split('.')
        .map(|seg| {
            seg.trim()
                .chars()
                .filter(|c| *c != '-' && *c != '_')
                .map(|c| c.to_ascii_lowercase())
                .collect()
        })
        .collect();
    let refs: Vec<&str> = normalized.iter().map(String::as_str).collect();
    matches!(
        refs.as_slice(),
        ["server", "maxhttprequestheadersize"]
            | ["server", "maxhttpheadersize"]
            | ["server", "tomcat", "maxhttprequestheadersize"]
            | ["server", "tomcat", "maxhttpheadersize"]
    )
}

fn scope_path_from_key(dotted_key: &str) -> Vec<String> {
    let mut parts: Vec<String> = dotted_key
        .split('.')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if parts.len() > 1 {
        parts.pop();
    }
    parts
}

/// Parses Spring Boot `DataSize` values (`8KB`, `16384`, `1MB`, `32KB`, `8192B`).
/// Uses binary kilobytes (1 KB = 1024 B) matching `org.springframework.util.unit.DataSize`.
pub(crate) fn parse_spring_data_size(raw: &str) -> Option<usize> {
    let cleaned = clean_scalar(raw);
    if cleaned.is_empty() {
        return None;
    }

    let digit_len = cleaned.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digit_len == 0 {
        return None;
    }

    let num = cleaned[..digit_len].parse::<usize>().ok()?;
    if num == 0 {
        return None;
    }
    let unit = cleaned[digit_len..].trim().to_ascii_lowercase();
    let mult: usize = match unit.as_str() {
        "" | "b" => 1,
        "k" | "kb" | "kib" => 1_024,
        "m" | "mb" | "mib" => 1_024 * 1_024,
        "g" | "gb" | "gib" => 1_024 * 1_024 * 1_024,
        _ => return None,
    };
    num.checked_mul(mult)
}

fn clean_scalar(val: &str) -> String {
    let t = val.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1].trim().to_string()
    } else {
        t.to_string()
    }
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

fn find_yaml_syntax_break(text: &str) -> Option<&'static str> {
    let mut bracket_depth: isize = 0;
    let mut brace_depth: isize = 0;
    let mut block_scalar_indent: Option<usize> = None;

    for raw_line in text.lines() {
        let indent = raw_line.len() - raw_line.trim_start().len();
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(bs_indent) = block_scalar_indent {
            if indent > bs_indent {
                continue;
            }
            block_scalar_indent = None;
        }
        if raw_line.as_bytes()[..indent].contains(&b'\t') {
            return Some("tab indentation is invalid in YAML");
        }

        let clean = strip_yaml_comment(raw_line);
        let mut in_single = false;
        let mut in_double = false;
        let mut escaped = false;
        for b in clean.bytes() {
            if escaped {
                escaped = false;
                continue;
            }
            match b {
                b'\\' if in_double => escaped = true,
                b'\'' if !in_double => in_single = !in_single,
                b'"' if !in_single => in_double = !in_double,
                b'[' if !in_single && !in_double => bracket_depth += 1,
                b']' if !in_single && !in_double => {
                    bracket_depth -= 1;
                    if bracket_depth < 0 {
                        return Some("unbalanced brackets");
                    }
                }
                b'{' if !in_single && !in_double => brace_depth += 1,
                b'}' if !in_single && !in_double => {
                    brace_depth -= 1;
                    if brace_depth < 0 {
                        return Some("unbalanced braces");
                    }
                }
                _ => {}
            }
        }
        if in_single || in_double {
            return Some("unterminated quoted string");
        }

        if let Some((_, val)) = split_yaml_kv(clean.trim())
            && matches!(val.trim(), "|" | ">" | "|-" | ">-" | "|+" | ">+")
        {
            block_scalar_indent = Some(indent);
        }
    }

    if bracket_depth != 0 || brace_depth != 0 {
        return Some("unbalanced brackets or braces");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{DiagnosticKind, ProxyDirective, ProxySystem};

    #[test]
    fn extracts_spring_properties_header_limits_with_units() {
        let props = r#"
# Spring Boot server properties
spring.application.name=auth-service
server.max-http-request-header-size=8KB
server.tomcat.max-http-request-header-size: 16384
"#;
        let mut store = FactStore::default();
        extract(
            "src/main/resources/application.properties",
            props.as_bytes(),
            &mut store,
        );
        assert!(store.diagnostics.is_empty(), "{:?}", store.diagnostics);
        assert_eq!(store.proxies.len(), 2, "{:?}", store.proxies);

        assert_eq!(store.proxies[0].system, ProxySystem::SpringBoot);
        assert_eq!(
            store.proxies[0].directive,
            ProxyDirective::MaxRequestHeaderBytes
        );
        assert_eq!(store.proxies[0].effective_header_limit_bytes, Some(8_192));

        assert_eq!(store.proxies[1].system, ProxySystem::SpringBoot);
        assert_eq!(store.proxies[1].effective_header_limit_bytes, Some(16_384));

        let prod = "server.max-http-request-header-size=1MB\n";
        let mut prod_store = FactStore::default();
        extract(
            "application-prod.properties",
            prod.as_bytes(),
            &mut prod_store,
        );
        assert_eq!(prod_store.proxies.len(), 1);
        assert_eq!(
            prod_store.proxies[0].effective_header_limit_bytes,
            Some(1_048_576)
        );
    }

    #[test]
    fn extracts_spring_nested_yaml_and_profile_files() {
        let yml = r#"
spring:
  application:
    name: gateway
server:
  port: 8080
  max-http-request-header-size: 8KB
  tomcat:
    max-http-request-header-size: 16KB
---
spring:
  config:
    activate:
      on-profile: prod
server:
  max-http-request-header-size: 1MB
"#;
        let mut store = FactStore::default();
        extract(
            "src/main/resources/application-prod.yml",
            yml.as_bytes(),
            &mut store,
        );
        assert!(store.diagnostics.is_empty(), "{:?}", store.diagnostics);
        let bytes: Vec<Option<usize>> = store
            .proxies
            .iter()
            .map(|p| p.effective_header_limit_bytes)
            .collect();
        assert_eq!(bytes, vec![Some(8_192), Some(16_384), Some(1_048_576)]);
        assert!(store.proxies.iter().all(|p| {
            p.system == ProxySystem::SpringBoot
                && p.directive == ProxyDirective::MaxRequestHeaderBytes
        }));
    }

    #[test]
    fn emits_diagnostic_for_invalid_yaml_and_ignores_unrelated_spring_config() {
        let broken_quotes = "server:\n  max-http-request-header-size: \"8KB\n";
        let mut bad_store = FactStore::default();
        extract("application.yml", broken_quotes.as_bytes(), &mut bad_store);
        assert!(
            bad_store
                .diagnostics
                .iter()
                .any(|d| d.kind == DiagnosticKind::ParseError),
            "{:?}",
            bad_store.diagnostics
        );

        let broken_tabs = "server:\n\tmax-http-request-header-size: 8KB\n";
        let mut tab_store = FactStore::default();
        extract("application.yaml", broken_tabs.as_bytes(), &mut tab_store);
        assert!(
            tab_store
                .diagnostics
                .iter()
                .any(|d| d.kind == DiagnosticKind::ParseError),
            "{:?}",
            tab_store.diagnostics
        );

        let unrelated = "spring:\n  datasource:\n    url: jdbc:postgresql://localhost/db\n";
        let mut ok_store = FactStore::default();
        extract("application.yml", unrelated.as_bytes(), &mut ok_store);
        assert!(ok_store.proxies.is_empty());
        assert!(ok_store.diagnostics.is_empty());
    }
}
