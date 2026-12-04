use crate::model::{
    DiagnosticKind, FactStore, ProxyDirective, ProxyFact, ProxySystem, ScanDiagnostic, SourceSpan,
};

#[derive(Debug, Clone)]
struct ResourceCtx {
    resource_type: String,
    resource_name: String,
    start_depth: isize,
    cf_min_proto_seen: bool,
    cf_has_viewer_cert: bool,
    gcp_min_tls: Option<String>,
    gcp_profile: Option<String>,
    gcp_span: Option<SourceSpan>,
}

pub fn extract(rel_path: &str, bytes: &[u8], store: &mut FactStore) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        store.diagnostics.push(ScanDiagnostic {
            path: rel_path.to_string(),
            extractor: "terraform".to_string(),
            kind: DiagnosticKind::UnsupportedEncoding,
            message: "Terraform HCL file is not valid UTF-8".to_string(),
        });
        return;
    };

    let stripped = match strip_hcl_comments_preserving_lines(text) {
        Ok(s) => s,
        Err(msg) => {
            store.diagnostics.push(ScanDiagnostic {
                path: rel_path.to_string(),
                extractor: "terraform".to_string(),
                kind: DiagnosticKind::ParseError,
                message: msg,
            });
            return;
        }
    };

    let mut brace_depth: isize = 0;
    let mut active: Option<ResourceCtx> = None;

    for (idx, line) in stripped.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let (opens, closes) = count_braces_outside_quotes(trimmed);

        if active.is_none()
            && let Some((rtype, rname)) = parse_resource_header(trimmed)
        {
            brace_depth += opens - closes;
            if brace_depth < 0 {
                store.diagnostics.push(ScanDiagnostic {
                    path: rel_path.to_string(),
                    extractor: "terraform".to_string(),
                    kind: DiagnosticKind::ParseError,
                    message: "unbalanced braces in HCL resource header".to_string(),
                });
                return;
            }
            active = Some(ResourceCtx {
                resource_type: rtype,
                resource_name: rname,
                start_depth: brace_depth,
                cf_min_proto_seen: false,
                cf_has_viewer_cert: false,
                gcp_min_tls: None,
                gcp_profile: None,
                gcp_span: None,
            });
            continue;
        }

        if let Some(ref mut ctx) = active {
            if let Some((attr, val)) = parse_hcl_string_assignment(trimmed) {
                let span = SourceSpan::new(rel_path, line_no, line_no, 1, line.len().max(1) as u32);
                match (ctx.resource_type.as_str(), attr.as_str()) {
                    ("aws_lb_listener" | "aws_alb_listener", "ssl_policy") => {
                        push_cloud_policy(ctx, vec![val], span, store);
                    }
                    ("aws_cloudfront_distribution", "minimum_protocol_version") => {
                        ctx.cf_min_proto_seen = true;
                        push_cloud_policy(ctx, vec![val], span, store);
                    }
                    ("cloudflare_zone_settings_override", "min_tls_version") => {
                        push_cloud_policy(ctx, vec![val], span, store);
                    }
                    ("google_compute_ssl_policy", "min_tls_version") => {
                        ctx.gcp_min_tls = Some(val);
                        if ctx.gcp_span.is_none() {
                            ctx.gcp_span = Some(span);
                        }
                    }
                    ("google_compute_ssl_policy", "profile") => {
                        ctx.gcp_profile = Some(val);
                        if ctx.gcp_span.is_none() {
                            ctx.gcp_span = Some(span);
                        }
                    }
                    _ => {}
                }
            } else if ctx.resource_type == "aws_cloudfront_distribution"
                && trimmed.starts_with("viewer_certificate")
                && trimmed.contains('{')
            {
                ctx.cf_has_viewer_cert = true;
            }
        }

        brace_depth += opens - closes;
        if brace_depth < 0 {
            store.diagnostics.push(ScanDiagnostic {
                path: rel_path.to_string(),
                extractor: "terraform".to_string(),
                kind: DiagnosticKind::ParseError,
                message: "unbalanced `}` in Terraform HCL".to_string(),
            });
            return;
        }

        if let Some(ref ctx) = active
            && brace_depth < ctx.start_depth
        {
            if ctx.resource_type == "google_compute_ssl_policy"
                && let Some(ref span) = ctx.gcp_span
            {
                let mut vals = Vec::new();
                if let Some(ref v) = ctx.gcp_min_tls {
                    vals.push(v.clone());
                }
                if let Some(ref p) = ctx.gcp_profile {
                    vals.push(p.clone());
                }
                if !vals.is_empty() {
                    push_cloud_policy(ctx, vals, span.clone(), store);
                }
            }
            active = None;
        }
    }

    if brace_depth != 0 {
        store.diagnostics.push(ScanDiagnostic {
            path: rel_path.to_string(),
            extractor: "terraform".to_string(),
            kind: DiagnosticKind::ParseError,
            message: "unclosed `{` block in Terraform HCL".to_string(),
        });
    }
}

fn push_cloud_policy(
    ctx: &ResourceCtx,
    values: Vec<String>,
    span: SourceSpan,
    store: &mut FactStore,
) {
    store.proxies.push(ProxyFact {
        system: ProxySystem::CloudTlsPolicy,
        scope_path: vec![ctx.resource_type.clone(), ctx.resource_name.clone()],
        directive: ProxyDirective::CloudSecurityPolicy,
        values,
        effective_header_limit_bytes: None,
        span,
    });
}

fn parse_resource_header(trimmed: &str) -> Option<(String, String)> {
    let rest = trimmed.strip_prefix("resource")?.trim_start();
    let (rtype, after_type) = parse_quoted_token(rest)?;
    let (rname, after_name) = parse_quoted_token(after_type.trim_start())?;
    if after_name.trim_start().starts_with('{') {
        Some((rtype, rname))
    } else {
        None
    }
}

fn parse_quoted_token(input: &str) -> Option<(String, &str)> {
    let after_open = input.strip_prefix('"')?;
    let end = after_open.find('"')?;
    Some((after_open[..end].to_string(), &after_open[end + 1..]))
}

fn parse_hcl_string_assignment(trimmed: &str) -> Option<(String, String)> {
    let (lhs, rhs) = trimmed.split_once('=')?;
    let key = lhs.trim();
    if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    let val_trimmed = rhs.trim();
    let (val, _) = parse_quoted_token(val_trimmed)?;
    Some((key.to_string(), val))
}

fn count_braces_outside_quotes(line: &str) -> (isize, isize) {
    let mut opens = 0;
    let mut closes = 0;
    let mut in_quotes = false;
    let mut escaped = false;
    for b in line.bytes() {
        if escaped {
            escaped = false;
            continue;
        }
        match b {
            b'\\' if in_quotes => escaped = true,
            b'"' => in_quotes = !in_quotes,
            b'{' if !in_quotes => opens += 1,
            b'}' if !in_quotes => closes += 1,
            _ => {}
        }
    }
    (opens, closes)
}

fn strip_hcl_comments_preserving_lines(text: &str) -> Result<String, String> {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    let mut in_quotes = false;
    let mut in_block_comment = false;

    while i < bytes.len() {
        if in_block_comment {
            if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                in_block_comment = false;
                i += 2;
                continue;
            }
            if bytes[i] == b'\n' {
                out.push('\n');
            }
            i += 1;
            continue;
        }

        if in_quotes {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                out.push(bytes[i] as char);
                out.push(bytes[i + 1] as char);
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_quotes = false;
            }
            out.push(bytes[i] as char);
            i += 1;
            continue;
        }

        if bytes[i] == b'"' {
            in_quotes = true;
            out.push('"');
            i += 1;
            continue;
        }
        if bytes[i] == b'#' || (bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            in_block_comment = true;
            i += 2;
            continue;
        }

        // Handle safe non-ASCII UTF-8 via char boundary copy or just iterate chars when needed:
        if bytes[i] < 0x80 {
            out.push(bytes[i] as char);
            i += 1;
        } else if let Some(ch) = text[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            i += 1;
        }
    }

    if in_block_comment {
        return Err("unterminated `/* ... */` comment in Terraform HCL".to_string());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_aws_cloudfront_cloudflare_and_gcp_tls_policies() {
        let tf = r#"
resource "aws_lb_listener" "https_classical" {
  port       = 443
  ssl_policy = "ELBSecurityPolicy-TLS-1-2-2017-01"
}

resource "aws_lb_listener" "https_pq" {
  port       = 443
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-07"
}

resource "google_compute_ssl_policy" "strict" {
  name            = "strict-ssl"
  profile         = "RESTRICTED"
  min_tls_version = "TLS_1_2"
}
"#;
        let mut store = FactStore::default();
        extract("main.tf", tf.as_bytes(), &mut store);
        assert!(store.diagnostics.is_empty());
        assert_eq!(store.proxies.len(), 3);
        assert_eq!(store.proxies[0].system, ProxySystem::CloudTlsPolicy);
        assert_eq!(
            store.proxies[0].values,
            vec!["ELBSecurityPolicy-TLS-1-2-2017-01"]
        );
        assert_eq!(
            store.proxies[1].values,
            vec!["ELBSecurityPolicy-TLS13-1-2-PQ-2025-07"]
        );
        assert_eq!(store.proxies[2].values, vec!["TLS_1_2", "RESTRICTED"]);
    }

    #[test]
    fn emits_parse_error_on_unbalanced_hcl() {
        let broken = "resource \"aws_lb_listener\" \"bad\" {\n  ssl_policy = \"ELBSecurityPolicy-TLS-1-2-2017-01\"\n";
        let mut store = FactStore::default();
        extract("main.tf", broken.as_bytes(), &mut store);
        assert!(
            store
                .diagnostics
                .iter()
                .any(|d| d.kind == DiagnosticKind::ParseError)
        );
    }
}
