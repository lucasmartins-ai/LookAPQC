use lookapqc_core::Finding;

use crate::codemod::patch::TextEdit;

const HEADER_TIERS: &[(&str, usize)] = &[
    ("8k", 8_192),
    ("16k", 16_384),
    ("32k", 32_768),
    ("64k", 65_536),
];

/// Plans a surgical `TextEdit` for an eligible Nginx finding (`LPQC003` or `LPQC011`).
/// Returns `Ok(None)` when the finding is already compliant or handled elsewhere, or
/// `Err(reason)` when the directive requires manual review (`skipped_unsafe`).
pub fn plan_edit(
    src: &str,
    finding: &Finding,
    target_line: u32,
) -> Result<Option<TextEdit>, String> {
    match finding.rule.as_str() {
        "LPQC003" => plan_lpqc003(src, finding, target_line),
        "LPQC011" => plan_lpqc011(src, finding, target_line),
        _ => Ok(None),
    }
}

fn plan_lpqc003(
    src: &str,
    finding: &Finding,
    target_line: u32,
) -> Result<Option<TextEdit>, String> {
    if let Some((arg_start, arg_end, current_args)) =
        find_directive_arg_span(src, target_line, "ssl_ecdh_curve")
    {
        if current_args.to_ascii_uppercase().contains("MLKEM") {
            return Ok(None);
        }
        return Ok(Some(TextEdit {
            start_byte: arg_start,
            end_byte: arg_end,
            replacement: "X25519MLKEM768:X25519:prime256v1".to_string(),
            finding_id: finding.id.clone(),
            description:
                "Enable X25519MLKEM768 hybrid KEX with classical fallback in ssl_ecdh_curve"
                    .to_string(),
        }));
    }

    if let Some((_arg_start, arg_end, current_args)) =
        find_directive_arg_span(src, target_line, "ssl_protocols")
    {
        let tokens: Vec<&str> = current_args.split_whitespace().collect();
        let has_legacy_pre_tls12 = tokens
            .iter()
            .any(|t| matches!(*t, "SSLv2" | "SSLv3" | "TLSv1" | "TLSv1.0" | "TLSv1.1"));
        if has_legacy_pre_tls12 {
            return Err(
                "ssl_protocols contains deprecated protocols < TLSv1.2; remove legacy protocols manually"
                    .to_string(),
            );
        }
        if tokens.contains(&"TLSv1.3") {
            return Ok(None);
        }
        return Ok(Some(TextEdit {
            start_byte: arg_end,
            end_byte: arg_end,
            replacement: " TLSv1.3".to_string(),
            finding_id: finding.id.clone(),
            description: "Append TLSv1.3 to Nginx ssl_protocols".to_string(),
        }));
    }

    Err("could not locate ssl_ecdh_curve or ssl_protocols directive at target line".to_string())
}

fn plan_lpqc011(
    src: &str,
    finding: &Finding,
    target_line: u32,
) -> Result<Option<TextEdit>, String> {
    let Some((arg_start, arg_end, current_args)) =
        find_directive_arg_span(src, target_line, "large_client_header_buffers")
    else {
        return Err(
            "no explicit large_client_header_buffers directive found at Nginx target line"
                .to_string(),
        );
    };

    let mut parts = current_args.split_whitespace();
    let count = parts
        .next()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(4)
        .max(4);
    let projected_bytes = finding
        .size_budget
        .as_ref()
        .map(|b| b.projected_bytes)
        .unwrap_or(4_757);

    let required_limit = projected_bytes.saturating_mul(2);
    let Some(&(tier_label, _tier_bytes)) = HEADER_TIERS
        .iter()
        .find(|&&(_, bytes)| bytes >= required_limit)
        .or_else(|| HEADER_TIERS.last())
    else {
        return Err("no header buffer tier satisfies projected payload".to_string());
    };

    let replacement = format!("{count} {tier_label}");
    if current_args.trim() == replacement {
        return Ok(None);
    }

    Ok(Some(TextEdit {
        start_byte: arg_start,
        end_byte: arg_end,
        replacement,
        finding_id: finding.id.clone(),
        description: format!(
            "Raise Nginx large_client_header_buffers to {count} {tier_label} for PQC JWT headroom"
        ),
    }))
}

/// Finds the exact byte span `[arg_start..arg_end]` of the directive's argument list
/// (excluding the directive keyword and trailing `;`) starting on `target_line`.
fn find_directive_arg_span(
    src: &str,
    target_line: u32,
    directive_name: &str,
) -> Option<(usize, usize, String)> {
    let line_start = line_start_byte(src, target_line)?;
    let slice = &src[line_start..];

    // Scan up to semicolon (outside quotes and comments), aborting if a brace is hit first.
    let bytes = slice.as_bytes();
    let mut i = 0usize;
    let mut in_quote: Option<u8> = None;
    let mut semi_rel: Option<usize> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_quote = Some(b);
            i += 1;
            continue;
        }
        if b == b'{' || b == b'}' {
            break;
        }
        if b == b';' {
            semi_rel = Some(i);
            break;
        }
        i += 1;
    }

    let semi_rel = semi_rel?;
    let stmt = &slice[..semi_rel];

    // Locate directive_name token inside stmt.
    let kw_rel = find_keyword_token(stmt, directive_name)?;
    let after_kw = kw_rel + directive_name.len();

    let mut arg_start_rel = after_kw;
    while arg_start_rel < stmt.len() && stmt.as_bytes()[arg_start_rel].is_ascii_whitespace() {
        arg_start_rel += 1;
    }
    let mut arg_end_rel = stmt.len();
    while arg_end_rel > arg_start_rel && stmt.as_bytes()[arg_end_rel - 1].is_ascii_whitespace() {
        arg_end_rel -= 1;
    }

    if arg_start_rel > arg_end_rel {
        return None;
    }

    let abs_start = line_start + arg_start_rel;
    let abs_end = line_start + arg_end_rel;
    Some((abs_start, abs_end, src[abs_start..abs_end].to_string()))
}

fn find_keyword_token(stmt: &str, kw: &str) -> Option<usize> {
    let bytes = stmt.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if stmt[i..].starts_with(kw) {
            let after = i + kw.len();
            if after < bytes.len() && bytes[after].is_ascii_whitespace() {
                return Some(i);
            }
        }
        break;
    }
    None
}

fn line_start_byte(src: &str, line_1_indexed: u32) -> Option<usize> {
    if line_1_indexed <= 1 {
        return Some(0);
    }
    let mut current_line = 1u32;
    for (idx, b) in src.bytes().enumerate() {
        if b == b'\n' {
            current_line += 1;
            if current_line == line_1_indexed {
                return Some(idx + 1);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codemod::patch::apply_edits_in_memory;
    use lookapqc_core::{
        ReadinessStatus, Severity, SizeBudget, SizeBudgetKind, SizeBudgetStatus, SourceSpan,
        ThreatClass,
    };

    #[test]
    fn rewrites_ssl_ecdh_curve_and_large_client_header_buffers_preserving_comments() {
        let src = concat!(
            "http {\n",
            "    # Keep TLS 1.3 enabled\n",
            "    ssl_protocols TLSv1.3;\n",
            "    ssl_ecdh_curve prime256v1; # pin to fix\n",
            "    large_client_header_buffers 4 4k;\n",
            "}\n",
        );

        let f_curve = Finding {
            id: "f-0001".into(),
            rule: "LPQC003".into(),
            severity: Severity::High,
            threat_class: ThreatClass::HndlConfidentiality,
            readiness: ReadinessStatus::BlockedByPin,
            primary: SourceSpan::new("nginx.conf", 4, 4, 5, 30),
            related: vec![],
            current_alg: "prime256v1".into(),
            target_alg: "X25519MLKEM768".into(),
            size_budget: None,
            safe_to_codemod: true,
            mosca_urgent: false,
            action: "".into(),
        };

        let f_buf = Finding {
            id: "f-0002".into(),
            rule: "LPQC011".into(),
            severity: Severity::Critical,
            threat_class: ThreatClass::ForgeLaterEphemeral,
            readiness: ReadinessStatus::ExternalBlocker,
            primary: SourceSpan::new("src/auth.ts", 10, 10, 1, 20),
            related: vec![SourceSpan::new("nginx.conf", 5, 5, 5, 35)],
            current_alg: "RS256".into(),
            target_alg: "ML-DSA-65".into(),
            size_budget: Some(SizeBudget {
                kind: SizeBudgetKind::HttpHeader,
                projected_bytes: 4757,
                limit_bytes: 4096,
                ratio: 1.16,
                status: SizeBudgetStatus::SizeOverflow,
            }),
            safe_to_codemod: false,
            mosca_urgent: false,
            action: "".into(),
        };

        let e1 = plan_edit(src, &f_curve, 4).unwrap().unwrap();
        let e2 = plan_edit(src, &f_buf, 5).unwrap().unwrap();
        let patched = apply_edits_in_memory("nginx.conf", src, &[e1, e2]).unwrap();

        assert!(patched.contains("ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1; # pin to fix"));
        assert!(patched.contains("large_client_header_buffers 4 16k;"));
        assert!(patched.contains("# Keep TLS 1.3 enabled"));
    }

    #[test]
    fn refuses_ssl_protocols_with_deprecated_tls1_0() {
        let src = "server {\n  ssl_protocols TLSv1 TLSv1.2;\n}\n";
        let f = Finding {
            id: "f-0001".into(),
            rule: "LPQC003".into(),
            severity: Severity::High,
            threat_class: ThreatClass::HndlConfidentiality,
            readiness: ReadinessStatus::BlockedByPin,
            primary: SourceSpan::new("nginx.conf", 2, 2, 3, 30),
            related: vec![],
            current_alg: "TLSv1 TLSv1.2".into(),
            target_alg: "TLSv1.3".into(),
            size_budget: None,
            safe_to_codemod: true,
            mosca_urgent: false,
            action: "".into(),
        };
        let err = plan_edit(src, &f, 2).unwrap_err();
        assert!(err.contains("deprecated protocols"));
    }
}
