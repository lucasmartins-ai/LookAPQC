use std::collections::HashSet;

use crate::extractors::manifests::dotnet::strip_jsonc;
use crate::model::{
    DiagnosticKind, FactStore, ProxyDirective, ProxyFact, ProxySystem, ScanDiagnostic, SourceSpan,
};

const MAX_INLINE_MAP_DEPTH: usize = 8;
const MAX_JSON_DEPTH: usize = 32;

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
    } else if lower.ends_with(".json") {
        extract_kestrel_appsettings_json(rel_path, text, store);
    }
}

fn extract_kestrel_appsettings_json(rel_path: &str, text: &str, store: &mut FactStore) {
    let cleaned = match strip_jsonc(text) {
        Ok(s) => s,
        Err(reason) => {
            store.diagnostics.push(ScanDiagnostic {
                path: rel_path.to_string(),
                extractor: "app_config".to_string(),
                kind: DiagnosticKind::ParseError,
                message: format!("malformed appsettings JSON configuration ({reason})"),
            });
            return;
        }
    };
    let val: serde_json::Value = match serde_json::from_str(&cleaned) {
        Ok(v) => v,
        Err(err) => {
            store.diagnostics.push(ScanDiagnostic {
                path: rel_path.to_string(),
                extractor: "app_config".to_string(),
                kind: DiagnosticKind::ParseError,
                message: format!("malformed appsettings JSON configuration: {err}"),
            });
            return;
        }
    };

    if !val.is_object() {
        return;
    }

    let mut path_segments = Vec::new();
    let mut seen_leaves: HashSet<Vec<String>> = HashSet::new();
    let mut duplicate_key: Option<String> = None;
    let mut found_limits = Vec::new();
    collect_kestrel_header_limits(
        &val,
        &mut path_segments,
        0,
        &mut seen_leaves,
        &mut duplicate_key,
        &mut found_limits,
    );

    if let Some(dup) = duplicate_key {
        store.diagnostics.push(ScanDiagnostic {
            path: rel_path.to_string(),
            extractor: "app_config".to_string(),
            kind: DiagnosticKind::ParseError,
            message: format!("duplicate flattened configuration key `{dup}` in appsettings JSON"),
        });
        return;
    }

    for bytes in found_limits {
        let (line_no, end_col) = find_kestrel_limit_line(&cleaned);
        store.proxies.push(ProxyFact {
            system: ProxySystem::Kestrel,
            scope_path: vec!["Kestrel".to_string(), "Limits".to_string()],
            directive: ProxyDirective::MaxRequestHeaderBytes,
            values: vec![bytes.to_string()],
            effective_header_limit_bytes: Some(bytes),
            span: SourceSpan::new(rel_path, line_no, line_no, 1, end_col),
        });
    }
}

fn collect_kestrel_header_limits(
    val: &serde_json::Value,
    path: &mut Vec<String>,
    depth: usize,
    seen_leaves: &mut HashSet<Vec<String>>,
    duplicate_key: &mut Option<String>,
    out: &mut Vec<usize>,
) {
    if depth >= MAX_JSON_DEPTH || duplicate_key.is_some() {
        return;
    }
    match val {
        serde_json::Value::Object(obj) => {
            let mut keys: Vec<&String> = obj.keys().collect();
            keys.sort();
            for key in keys {
                let Some(child) = obj.get(key) else {
                    continue;
                };
                let pushed_len = path.len();
                // Preserve empty segments and whitespace verbatim just as .NET
                // `JsonConfigurationFileParser` does (`Kestrel::Limits:...` has an empty segment
                // and never binds to `Kestrel:Limits:...`).
                for seg in key.split(':') {
                    path.push(seg.to_ascii_lowercase());
                }
                collect_kestrel_header_limits(
                    child,
                    path,
                    depth + 1,
                    seen_leaves,
                    duplicate_key,
                    out,
                );
                path.truncate(pushed_len);
                if duplicate_key.is_some() {
                    return;
                }
            }
        }
        serde_json::Value::Array(arr) => {
            // .NET `JsonConfigurationFileParser` flattens array elements with numeric indices
            // (`Feature:0`, `Feature:1`, ...), so `"Feature": [true]` and `"feature": "enabled"`
            // produce distinct configuration keys.
            for (idx, elem) in arr.iter().enumerate() {
                let pushed_len = path.len();
                path.push(idx.to_string());
                collect_kestrel_header_limits(
                    elem,
                    path,
                    depth + 1,
                    seen_leaves,
                    duplicate_key,
                    out,
                );
                path.truncate(pushed_len);
                if duplicate_key.is_some() {
                    return;
                }
            }
        }
        scalar => {
            if !seen_leaves.insert(path.clone()) {
                *duplicate_key = Some(path.join(":"));
                return;
            }
            let refs: Vec<&str> = path.iter().map(String::as_str).collect();
            if refs.as_slice() == ["kestrel", "limits", "maxrequestheaderstotalsize"]
                && let Some(bytes) = parse_kestrel_header_limit_json_value(scalar)
            {
                out.push(bytes);
            }
        }
    }
}

fn parse_kestrel_header_limit_json_value(val: &serde_json::Value) -> Option<usize> {
    let raw_u64 = match val {
        serde_json::Value::Number(n) => n.as_u64()?,
        serde_json::Value::String(s) => s.trim().parse::<u64>().ok()?,
        _ => return None,
    };
    if raw_u64 == 0 || raw_u64 > i32::MAX as u64 {
        return None;
    }
    usize::try_from(raw_u64).ok()
}

/// Locates the exact 1-based line and length of the `Kestrel:Limits:MaxRequestHeadersTotalSize`
/// property in valid JSON without matching unrelated sections sharing the leaf key name.
fn find_kestrel_limit_line(cleaned_json: &str) -> (u32, u32) {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Container {
        Obj { expecting_key: bool, pushed: usize },
        Arr,
    }

    let bytes = cleaned_json.as_bytes();
    let mut stack: Vec<Container> = Vec::new();
    let mut path: Vec<String> = Vec::new();
    let mut line_no: u32 = 1;
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b'\n' => {
                line_no = line_no.saturating_add(1);
                i += 1;
            }
            b' ' | b'\t' | b'\r' => i += 1,
            b'{' => {
                stack.push(Container::Obj {
                    expecting_key: true,
                    pushed: 0,
                });
                i += 1;
            }
            b'[' => {
                stack.push(Container::Arr);
                i += 1;
            }
            b'}' => {
                if let Some(Container::Obj { pushed, .. }) = stack.pop() {
                    path.truncate(path.len().saturating_sub(pushed));
                }
                i += 1;
            }
            b']' => {
                stack.pop();
                i += 1;
            }
            b',' => {
                if let Some(Container::Obj {
                    expecting_key,
                    pushed,
                }) = stack.last_mut()
                {
                    path.truncate(path.len().saturating_sub(*pushed));
                    *pushed = 0;
                    *expecting_key = true;
                }
                i += 1;
            }
            b':' => {
                if let Some(Container::Obj { expecting_key, .. }) = stack.last_mut() {
                    *expecting_key = false;
                }
                i += 1;
            }
            b'"' => {
                let start_line = line_no;
                let str_start = i;
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'"' {
                        i += 1;
                        break;
                    }
                    if bytes[i] == b'\n' {
                        line_no = line_no.saturating_add(1);
                    }
                    i += 1;
                }
                let raw_json_str = &cleaned_json[str_start..i];
                if let Some(Container::Obj {
                    expecting_key,
                    pushed,
                }) = stack.last_mut()
                    && *expecting_key
                    && let Ok(key) = serde_json::from_str::<String>(raw_json_str)
                {
                    let segs: Vec<String> =
                        key.split(':').map(|s| s.to_ascii_lowercase()).collect();
                    *pushed = segs.len();
                    path.extend(segs);
                    let refs: Vec<&str> = path.iter().map(String::as_str).collect();
                    if refs.as_slice() == ["kestrel", "limits", "maxrequestheaderstotalsize"] {
                        let line_len = cleaned_json
                            .lines()
                            .nth((start_line - 1) as usize)
                            .map_or(1, |l| l.len().max(1) as u32);
                        return (start_line, line_len);
                    }
                }
            }
            _ => i += 1,
        }
    }
    (1, 1)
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
        push_spring_header_limit(
            key,
            val,
            SourceSpan::new(rel_path, line_no, line_no, 1, raw_line.len().max(1) as u32),
            store,
        );
    }
}

struct PendingBlockScalar {
    parent_indent: usize,
    is_folded: bool,
    /// When `Some`, this block scalar belongs to a tracked Spring header-limit key.
    tracked_key: Option<(String, u32, u32)>,
    captured_lines: Vec<String>,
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
    let mut pending_block: Option<PendingBlockScalar> = None;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = (idx + 1) as u32;

        if let Some(ref mut blk) = pending_block {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let indent = raw_line.len() - raw_line.trim_start().len();
            if indent > blk.parent_indent {
                if blk.tracked_key.is_some() {
                    blk.captured_lines.push(trimmed.to_string());
                }
                continue;
            }
            if let Some(finished) = pending_block.take() {
                flush_block_scalar(rel_path, finished, store);
            }
        }

        let uncommented = strip_yaml_comment(raw_line);
        let trimmed_end = uncommented.trim_end();
        let trimmed = trimmed_end.trim_start();

        if trimmed.is_empty() {
            continue;
        }

        let indent = raw_line.len() - raw_line.trim_start().len();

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

        let mut parts: Vec<&str> = stack.iter().map(|(_, k)| k.as_str()).collect();
        parts.push(&key);
        let full_key = parts.join(".");

        if val.is_empty() {
            stack.push((indent, key));
            continue;
        }
        if is_yaml_block_scalar_header(val) {
            let tracked = if spring_header_limit_key(&full_key).is_some() {
                Some((full_key, line_no, raw_line.len().max(1) as u32))
            } else {
                None
            };
            pending_block = Some(PendingBlockScalar {
                parent_indent: indent,
                is_folded: val.trim().starts_with('>'),
                tracked_key: tracked,
                captured_lines: Vec::new(),
            });
            continue;
        }
        if val.starts_with('{') && val.ends_with('}') {
            extract_inline_yaml_map(
                rel_path,
                &full_key,
                val,
                line_no,
                raw_line.len().max(1) as u32,
                0,
                store,
            );
            continue;
        }

        push_spring_header_limit(
            &full_key,
            val,
            SourceSpan::new(rel_path, line_no, line_no, 1, raw_line.len().max(1) as u32),
            store,
        );
    }

    if let Some(finished) = pending_block {
        flush_block_scalar(rel_path, finished, store);
    }
}

fn flush_block_scalar(rel_path: &str, blk: PendingBlockScalar, store: &mut FactStore) {
    let Some((full_key, line_no, end_col)) = blk.tracked_key else {
        return;
    };
    if blk.captured_lines.is_empty() {
        return;
    }
    // Validate the ENTIRE block scalar content so multi-line payloads like `8KB\nextra` are
    // rejected just as Spring's DataSize parser rejects them.
    let val = blk
        .captured_lines
        .join(if blk.is_folded { " " } else { "\n" });
    push_spring_header_limit(
        &full_key,
        &val,
        SourceSpan::new(rel_path, line_no, line_no, 1, end_col),
        store,
    );
}

fn extract_inline_yaml_map(
    rel_path: &str,
    prefix: &str,
    flow_map: &str,
    line_no: u32,
    end_col: u32,
    depth: usize,
    store: &mut FactStore,
) {
    if depth >= MAX_INLINE_MAP_DEPTH {
        return;
    }
    let Some(inner) = flow_map
        .trim()
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
    else {
        return;
    };

    for entry in split_yaml_flow_entries(inner) {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let Some((raw_k, raw_v)) = split_yaml_kv(entry) else {
            continue;
        };
        let k = clean_scalar(raw_k);
        let v = raw_v.trim();
        if k.is_empty() || v.is_empty() {
            continue;
        }
        let full_key = if prefix.is_empty() {
            k
        } else {
            format!("{prefix}.{k}")
        };
        if v.starts_with('{') && v.ends_with('}') {
            extract_inline_yaml_map(rel_path, &full_key, v, line_no, end_col, depth + 1, store);
        } else {
            push_spring_header_limit(
                &full_key,
                v,
                SourceSpan::new(rel_path, line_no, line_no, 1, end_col),
                store,
            );
        }
    }
}

fn split_yaml_flow_entries(inner: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = inner.as_bytes();
    let mut brace_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut at_scalar_start = true;
    let mut just_closed_quote = false;
    let mut start = 0usize;

    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if in_double {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
                just_closed_quote = true;
            }
            i += 1;
            continue;
        }
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
                just_closed_quote = true;
            }
            i += 1;
            continue;
        }

        match b {
            b' ' | b'\t' => {}
            b'"' if at_scalar_start => {
                in_double = true;
                at_scalar_start = false;
                just_closed_quote = false;
            }
            b'\'' if at_scalar_start => {
                in_single = true;
                at_scalar_start = false;
                just_closed_quote = false;
            }
            b'{' => {
                brace_depth += 1;
                at_scalar_start = true;
                just_closed_quote = false;
            }
            b'}' => {
                brace_depth = brace_depth.saturating_sub(1);
                at_scalar_start = false;
                just_closed_quote = false;
            }
            b'[' => {
                bracket_depth += 1;
                at_scalar_start = true;
                just_closed_quote = false;
            }
            b']' => {
                bracket_depth = bracket_depth.saturating_sub(1);
                at_scalar_start = false;
                just_closed_quote = false;
            }
            b':' if just_closed_quote
                || i + 1 == bytes.len()
                || bytes[i + 1].is_ascii_whitespace()
                || matches!(bytes[i + 1], b',' | b'}' | b']') =>
            {
                at_scalar_start = true;
                just_closed_quote = false;
            }
            b',' if brace_depth == 0 && bracket_depth == 0 => {
                out.push(&inner[start..i]);
                start = i + 1;
                at_scalar_start = true;
                just_closed_quote = false;
            }
            b',' => {
                at_scalar_start = true;
                just_closed_quote = false;
            }
            _ => {
                at_scalar_start = false;
                just_closed_quote = false;
            }
        }
        i += 1;
    }
    out.push(&inner[start..]);
    out
}

/// Splits a Java `.properties` line on `=`, `:`, or whitespace per `java.util.Properties`.
fn split_property_kv(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if b == b'=' || b == b':' {
            return Some((&line[..i], &line[i + 1..]));
        }
        if b == b' ' || b == b'\t' {
            let key = &line[..i];
            let mut rest = line[i..].trim_start();
            if let Some(after_sep) = rest.strip_prefix('=').or_else(|| rest.strip_prefix(':')) {
                rest = after_sep;
            }
            return Some((key, rest));
        }
        i += 1;
    }
    None
}

fn split_yaml_kv(content: &str) -> Option<(&str, &str)> {
    let bytes = content.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut at_scalar_start = true;
    let mut just_closed_quote = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if in_double {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
                just_closed_quote = true;
            }
            i += 1;
            continue;
        }
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
                just_closed_quote = true;
            }
            i += 1;
            continue;
        }

        match b {
            b' ' | b'\t' => {}
            b'\'' if at_scalar_start => {
                in_single = true;
                at_scalar_start = false;
                just_closed_quote = false;
            }
            b'"' if at_scalar_start => {
                in_double = true;
                at_scalar_start = false;
                just_closed_quote = false;
            }
            b':' => {
                // YAML 1.2 allows `:` immediately after a quoted key (JSON-style `"k":"v"`),
                // or followed by whitespace/EOF for plain keys.
                let next_is_boundary =
                    just_closed_quote || i + 1 == bytes.len() || bytes[i + 1].is_ascii_whitespace();
                if next_is_boundary {
                    return Some((&content[..i], &content[i + 1..]));
                }
                at_scalar_start = false;
                just_closed_quote = false;
            }
            _ => {
                at_scalar_start = false;
                just_closed_quote = false;
            }
        }
        i += 1;
    }
    None
}

fn is_yaml_block_scalar_header(val: &str) -> bool {
    let t = val.trim();
    let Some(rest) = t.strip_prefix('|').or_else(|| t.strip_prefix('>')) else {
        return false;
    };
    let mut saw_chomp = false;
    let mut saw_indent = false;
    for ch in rest.chars() {
        match ch {
            '+' | '-' if !saw_chomp => saw_chomp = true,
            '1'..='9' if !saw_indent => saw_indent = true,
            _ => return false,
        }
    }
    true
}

/// Canonical (kebab-case) name of a Spring Boot request-header limit property, under relaxed
/// binding (`maxHttpHeaderSize`, `max_http_header_size`, ...). `server.max-http-header-size`
/// and `server.tomcat.max-http-header-size` are the pre-3.0 names.
fn spring_header_limit_key(dotted_key: &str) -> Option<&'static str> {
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
    match refs.as_slice() {
        ["server", "maxhttprequestheadersize"] => Some("server.max-http-request-header-size"),
        ["server", "maxhttpheadersize"] => Some("server.max-http-header-size"),
        ["server", "tomcat", "maxhttprequestheadersize"] => {
            Some("server.tomcat.max-http-request-header-size")
        }
        ["server", "tomcat", "maxhttpheadersize"] => Some("server.tomcat.max-http-header-size"),
        _ => None,
    }
}

/// Records a Spring Boot request-header limit set by `dotted_key = raw_val`, with the canonical
/// property name as `scope_path`. A single-line scalar holding a `${...}` placeholder is
/// recorded as configured but unresolved (`effective_header_limit_bytes: None`, no value text
/// kept), so the engine does not assume the framework default for it; any other value Spring's
/// `DataSize` rejects yields no fact.
fn push_spring_header_limit(
    dotted_key: &str,
    raw_val: &str,
    span: SourceSpan,
    store: &mut FactStore,
) {
    let Some(key) = spring_header_limit_key(dotted_key) else {
        return;
    };
    let (bytes, values) = match parse_spring_data_size(raw_val) {
        Some(bytes) => (Some(bytes), vec![clean_scalar(raw_val)]),
        None if is_spring_placeholder(&clean_scalar(raw_val)) => (None, Vec::new()),
        None => return,
    };
    store.proxies.push(ProxyFact {
        system: ProxySystem::SpringBoot,
        scope_path: key.split('.').map(str::to_string).collect(),
        directive: ProxyDirective::MaxRequestHeaderBytes,
        values,
        effective_header_limit_bytes: bytes,
        span,
    });
}

/// A single-line scalar with a closed `${...}` property placeholder. Flow collections
/// (`[...]`, `{...}`) and multi-line values are not scalars Spring binds to a `DataSize`.
fn is_spring_placeholder(value: &str) -> bool {
    if value.contains('\n') || value.starts_with('[') || value.starts_with('{') {
        return false;
    }
    value
        .find("${")
        .is_some_and(|open| value[open + 2..].contains('}'))
}

/// Parses Spring Boot `DataSize` values (`8KB`, `16384`, `1MB`, `32KB`, `8192B`, `1GB`, `1TB`).
/// Matches `org.springframework.util.unit.DataSize` units (`B`, `KB`, `MB`, `GB`, `TB`, binary
/// 1024 multiples) and enforces Java signed 64-bit `long` bounds (`<= i64::MAX`).
pub(crate) fn parse_spring_data_size(raw: &str) -> Option<usize> {
    let cleaned = clean_scalar(raw);
    if cleaned.is_empty() {
        return None;
    }

    let digit_len = cleaned.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digit_len == 0 {
        return None;
    }

    let num = cleaned[..digit_len].parse::<u128>().ok()?;
    if num == 0 {
        return None;
    }
    // Spring `DataUnit.fromSuffix` is strictly case-sensitive (`B`, `KB`, `MB`, `GB`, `TB`).
    let unit = cleaned[digit_len..].trim();
    let mult: u128 = match unit {
        "" | "B" => 1,
        "KB" => 1_024,
        "MB" => 1_024 * 1_024,
        "GB" => 1_024 * 1_024 * 1_024,
        "TB" => 1_024 * 1_024 * 1_024 * 1_024,
        _ => return None,
    };
    let total = num.checked_mul(mult)?;
    if total > i64::MAX as u128 {
        return None;
    }
    usize::try_from(total).ok()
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
    let mut escaped = false;
    let mut at_scalar_start = true;
    let mut just_closed_quote = false;
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if in_double {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
                just_closed_quote = true;
            }
            i += 1;
            continue;
        }
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
                just_closed_quote = true;
            }
            i += 1;
            continue;
        }

        match b {
            b' ' | b'\t' => {}
            b'\'' if at_scalar_start => {
                in_single = true;
                at_scalar_start = false;
                just_closed_quote = false;
            }
            b'"' if at_scalar_start => {
                in_double = true;
                at_scalar_start = false;
                just_closed_quote = false;
            }
            b'#' if i == 0 || bytes[i - 1].is_ascii_whitespace() => {
                return &line[..i];
            }
            b':' if just_closed_quote
                || i + 1 == bytes.len()
                || bytes[i + 1].is_ascii_whitespace()
                || matches!(bytes[i + 1], b',' | b'}' | b']') =>
            {
                at_scalar_start = true;
                just_closed_quote = false;
            }
            b',' | b'[' | b'{' => {
                at_scalar_start = true;
                just_closed_quote = false;
            }
            b'-' if at_scalar_start
                && (i + 1 == bytes.len() || bytes[i + 1].is_ascii_whitespace()) =>
            {
                at_scalar_start = true;
                just_closed_quote = false;
            }
            _ => {
                at_scalar_start = false;
                just_closed_quote = false;
            }
        }
        i += 1;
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
        let bytes = clean.as_bytes();
        let mut in_single = false;
        let mut in_double = false;
        let mut escaped = false;
        let mut at_scalar_start = true;
        let mut just_closed_quote = false;
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            if escaped {
                escaped = false;
                i += 1;
                continue;
            }
            if in_double {
                if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_double = false;
                    just_closed_quote = true;
                }
                i += 1;
                continue;
            }
            if in_single {
                if b == b'\'' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    in_single = false;
                    just_closed_quote = true;
                }
                i += 1;
                continue;
            }

            match b {
                b' ' | b'\t' => {}
                b'\'' if at_scalar_start => {
                    in_single = true;
                    at_scalar_start = false;
                    just_closed_quote = false;
                }
                b'"' if at_scalar_start => {
                    in_double = true;
                    at_scalar_start = false;
                    just_closed_quote = false;
                }
                b'[' => {
                    bracket_depth += 1;
                    at_scalar_start = true;
                    just_closed_quote = false;
                }
                b']' => {
                    bracket_depth -= 1;
                    if bracket_depth < 0 {
                        return Some("unbalanced brackets");
                    }
                    at_scalar_start = false;
                    just_closed_quote = false;
                }
                b'{' => {
                    brace_depth += 1;
                    at_scalar_start = true;
                    just_closed_quote = false;
                }
                b'}' => {
                    brace_depth -= 1;
                    if brace_depth < 0 {
                        return Some("unbalanced braces");
                    }
                    at_scalar_start = false;
                    just_closed_quote = false;
                }
                b':' if just_closed_quote
                    || i + 1 == bytes.len()
                    || bytes[i + 1].is_ascii_whitespace()
                    || matches!(bytes[i + 1], b',' | b'}' | b']') =>
                {
                    at_scalar_start = true;
                    just_closed_quote = false;
                }
                b',' => {
                    at_scalar_start = true;
                    just_closed_quote = false;
                }
                b'-' if at_scalar_start
                    && (i + 1 == bytes.len() || bytes[i + 1].is_ascii_whitespace()) =>
                {
                    at_scalar_start = true;
                    just_closed_quote = false;
                }
                _ => {
                    at_scalar_start = false;
                    just_closed_quote = false;
                }
            }
            i += 1;
        }
        if in_single || in_double {
            return Some("unterminated quoted string");
        }

        if let Some((_, val)) = split_yaml_kv(clean.trim())
            && is_yaml_block_scalar_header(val)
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
    fn records_the_matched_spring_key_and_unresolved_placeholders() {
        let props = "server.maxHttpHeaderSize=4KB\n\
                     server.max-http-request-header-size=${HEADER_LIMIT:64KB}\n\
                     server.tomcat.max-http-header-size=8KiB\n\
                     server.tomcat.max-http-request-header-size=${UNCLOSED\n";
        let mut store = FactStore::default();
        extract("application.properties", props.as_bytes(), &mut store);
        assert!(store.diagnostics.is_empty(), "{:?}", store.diagnostics);
        let facts: Vec<(String, Option<usize>)> = store
            .proxies
            .iter()
            .map(|p| (p.scope_path.join("."), p.effective_header_limit_bytes))
            .collect();
        // The canonical key is kept; an invalid literal (`8KiB`) or an unclosed placeholder
        // still yields no fact.
        assert_eq!(
            facts,
            vec![
                ("server.max-http-header-size".to_string(), Some(4_096)),
                ("server.max-http-request-header-size".to_string(), None),
            ]
        );
        // No text of an unresolved value is kept (it could carry anything, secrets included).
        assert!(store.proxies[1].values.is_empty());

        let yml = "server:\n  tomcat:\n    max-http-header-size: ${LIMIT}\n\
                   ---\n\
                   server: {\"max-http-request-header-size\": \"${OTHER:1KB}\"}\n\
                   ---\n\
                   server:\n  max-http-request-header-size: |-\n    ${BLOCK}\n\
                   ---\n\
                   server:\n  max-http-header-size: [\"${LIST}\"]\n\
                   ---\n\
                   server:\n  max-http-header-size: |-\n    ${A}\n    extra\n";
        let mut ystore = FactStore::default();
        extract("application.yml", yml.as_bytes(), &mut ystore);
        assert!(ystore.diagnostics.is_empty(), "{:?}", ystore.diagnostics);
        let facts: Vec<(String, Option<usize>)> = ystore
            .proxies
            .iter()
            .map(|p| (p.scope_path.join("."), p.effective_header_limit_bytes))
            .collect();
        assert_eq!(
            facts,
            vec![
                ("server.tomcat.max-http-header-size".to_string(), None),
                ("server.max-http-request-header-size".to_string(), None),
                ("server.max-http-request-header-size".to_string(), None),
            ]
        );
    }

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

    #[test]
    fn handles_spring_yaml_edge_cases_properties_whitespace_and_datasize_bounds() {
        // Whitespace-separated Java properties + strict Spring DataUnit + Java long bound.
        let props = r#"
server.max-http-request-header-size 8KB
server.tomcat.max-http-request-header-size=8KiB
server.max-http-header-size=8589934592GB
"#;
        let mut pstore = FactStore::default();
        extract("application.properties", props.as_bytes(), &mut pstore);
        assert_eq!(pstore.proxies.len(), 1, "{:?}", pstore.proxies);
        assert_eq!(pstore.proxies[0].effective_header_limit_bytes, Some(8_192));

        // Escaped quotes, apostrophes and standalone `'` in plain scalars, `|2-` block scalar
        // with `[`, block-scalar header limit (single vs invalid multi-line), JSON-style flow
        // mapping, and strict case-sensitive Spring DataUnit suffixes.
        let yml = r#"
app:
  description: Don't use ' in a slug
  note: "a \" # b"
  raw: |2-
    [unbalanced inside literal block
server:
  max-http-request-header-size: |-
    8KB
  tomcat:
    max-http-request-header-size: >-
      8KB
      extra
---
server: {"max-http-request-header-size":"16KB"}
---
server:
  max-http-request-header-size: 1tb
"#;
        let mut ystore = FactStore::default();
        extract("application.yml", yml.as_bytes(), &mut ystore);
        assert!(ystore.diagnostics.is_empty(), "{:?}", ystore.diagnostics);
        let bytes: Vec<Option<usize>> = ystore
            .proxies
            .iter()
            .map(|p| p.effective_header_limit_bytes)
            .collect();
        assert_eq!(bytes, vec![Some(8_192), Some(16_384)]);
    }

    #[test]
    fn extracts_kestrel_limits_from_appsettings_json_and_reports_malformed_json() {
        let nested = r#"{
  "Kestrel": {
    "Limits": {
      "MaxRequestHeadersTotalSize": 65536
    }
  }
}"#;
        let mut store = FactStore::default();
        extract("appsettings.json", nested.as_bytes(), &mut store);
        assert!(store.diagnostics.is_empty(), "{:?}", store.diagnostics);
        assert_eq!(store.proxies.len(), 1);
        assert_eq!(store.proxies[0].system, ProxySystem::Kestrel);
        assert_eq!(
            store.proxies[0].directive,
            ProxyDirective::MaxRequestHeaderBytes
        );
        assert_eq!(store.proxies[0].effective_header_limit_bytes, Some(65_536));
        assert_eq!(store.proxies[0].span.start_line, 4);

        // Profile file with UTF-8 BOM, JSONC comments, trailing comma, case-insensitive string value.
        let profile = "\u{feff}{\n  // MaxRequestHeadersTotalSize comment must not hijack line number\n  \"kestrel\": {\n    \"limits\": {\n      \"maxrequestheaderstotalsize\": \"16384\",\n    },\n  },\n}\n";
        let mut prof_store = FactStore::default();
        extract(
            "appsettings.Production.json",
            profile.as_bytes(),
            &mut prof_store,
        );
        assert!(
            prof_store.diagnostics.is_empty(),
            "{:?}",
            prof_store.diagnostics
        );
        assert_eq!(prof_store.proxies.len(), 1);
        assert_eq!(
            prof_store.proxies[0].effective_header_limit_bytes,
            Some(16_384)
        );
        assert_eq!(prof_store.proxies[0].span.start_line, 5);

        // Flattened ASP.NET Core colon key + invalid/out-of-range values ignored.
        let flattened = r#"{
  "Kestrel:Limits:MaxRequestHeadersTotalSize": 8192
}"#;
        let mut flat_store = FactStore::default();
        extract(
            "appsettings.Staging.json",
            flattened.as_bytes(),
            &mut flat_store,
        );
        assert_eq!(flat_store.proxies.len(), 1);
        assert_eq!(
            flat_store.proxies[0].effective_header_limit_bytes,
            Some(8_192)
        );

        let invalid_vals = r#"{
  "Kestrel": { "Limits": { "MaxRequestHeadersTotalSize": 0 } }
}"#;
        let mut inv_store = FactStore::default();
        extract("appsettings.json", invalid_vals.as_bytes(), &mut inv_store);
        assert!(inv_store.proxies.is_empty());
        assert!(inv_store.diagnostics.is_empty());

        // Malformed JSON emits ParseError diagnostic without panicking.
        let mut bad_store = FactStore::default();
        extract(
            "appsettings.json",
            b"{ \"Kestrel\": { \"Limits\": ",
            &mut bad_store,
        );
        assert!(
            bad_store
                .diagnostics
                .iter()
                .any(|d| d.kind == DiagnosticKind::ParseError),
            "{:?}",
            bad_store.diagnostics
        );

        let mut bad_comment_store = FactStore::default();
        extract(
            "appsettings.json",
            b"/* unterminated comment { \"Kestrel\": {} }",
            &mut bad_comment_store,
        );
        assert!(
            bad_comment_store
                .diagnostics
                .iter()
                .any(|d| d.kind == DiagnosticKind::ParseError)
        );

        // Plain appsettings without Kestrel emits nothing.
        let mut plain_store = FactStore::default();
        extract(
            "appsettings.json",
            b"{ \"Logging\": { \"LogLevel\": { \"Default\": \"Information\" } } }",
            &mut plain_store,
        );
        assert!(plain_store.proxies.is_empty());
        assert!(plain_store.diagnostics.is_empty());

        // Regression tests for Codex findings:
        // 1. Empty colon segments (`Kestrel::Limits:...`) do not match Kestrel limits.
        let mut empty_seg_store = FactStore::default();
        extract(
            "appsettings.json",
            br#"{ "Kestrel::Limits:MaxRequestHeadersTotalSize": 8192 }"#,
            &mut empty_seg_store,
        );
        assert!(empty_seg_store.proxies.is_empty());
        assert!(empty_seg_store.diagnostics.is_empty());

        // 2. Duplicate flattened keys emit a ParseError diagnostic and no ambiguous limit.
        let dup = r#"{
  "Kestrel:Limits:MaxRequestHeadersTotalSize": 8192,
  "Kestrel": { "Limits": { "MaxRequestHeadersTotalSize": 65536 } }
}"#;
        let mut dup_store = FactStore::default();
        extract("appsettings.json", dup.as_bytes(), &mut dup_store);
        assert!(dup_store.proxies.is_empty());
        assert!(
            dup_store
                .diagnostics
                .iter()
                .any(|d| d.kind == DiagnosticKind::ParseError)
        );

        // 3. Unrelated earlier section with `MaxRequestHeadersTotalSize` does not hijack span line.
        let multi_section = r#"{
  "OtherServer": { "MaxRequestHeadersTotalSize": 1024 },
  "Kestrel": {
    "Limits": {
      "MaxRequestHeadersTotalSize": 16384
    }
  }
}"#;
        let mut ms_store = FactStore::default();
        extract("appsettings.json", multi_section.as_bytes(), &mut ms_store);
        assert_eq!(ms_store.proxies.len(), 1);
        assert_eq!(ms_store.proxies[0].span.start_line, 5);

        // 4. Token-splitting block comment `32/*c*/768` and stray comma `{,}` are rejected as ParseError.
        for bad in [
            r#"{ "Kestrel": { "Limits": { "MaxRequestHeadersTotalSize": 32/*c*/768 } } }"#,
            r#"{,}"#,
            r#"{ "Kestrel": [,] }"#,
        ] {
            let mut st = FactStore::default();
            extract("appsettings.json", bad.as_bytes(), &mut st);
            assert!(st.proxies.is_empty(), "expected no proxy for {bad}");
            assert!(
                st.diagnostics
                    .iter()
                    .any(|d| d.kind == DiagnosticKind::ParseError),
                "expected ParseError for {bad}"
            );
        }

        // 5. Array indices flatten to `Feature:0`, so `"Feature": [true]` and `"feature": "enabled"`
        //    do not collide and Kestrel limits are still extracted; `"Arr": ["a"]` vs `"arr:0": "b"`
        //    still reports a duplicate key.
        let arr_non_dup = r#"{
  "Feature": [true],
  "feature": "enabled",
  "Kestrel": { "Limits": { "MaxRequestHeadersTotalSize": 12288 } }
}"#;
        let mut arr_ok = FactStore::default();
        extract("appsettings.json", arr_non_dup.as_bytes(), &mut arr_ok);
        assert!(arr_ok.diagnostics.is_empty(), "{:?}", arr_ok.diagnostics);
        assert_eq!(arr_ok.proxies.len(), 1);
        assert_eq!(arr_ok.proxies[0].effective_header_limit_bytes, Some(12288));

        let arr_dup = r#"{
  "Arr": ["a"],
  "arr:0": "b",
  "Kestrel": { "Limits": { "MaxRequestHeadersTotalSize": 12288 } }
}"#;
        let mut arr_bad = FactStore::default();
        extract("appsettings.json", arr_dup.as_bytes(), &mut arr_bad);
        assert!(arr_bad.proxies.is_empty());
        assert!(
            arr_bad
                .diagnostics
                .iter()
                .any(|d| d.kind == DiagnosticKind::ParseError)
        );
    }
}
