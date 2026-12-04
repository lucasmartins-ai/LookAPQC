use lookapqc_core::Finding;

use crate::codemod::patch::TextEdit;

/// Plans a surgical `TextEdit` for `LPQC005` (`KexAlgorithms`) in `sshd_config`.
/// Prepends `mlkem768x25519-sha256,` and preserves inline `#` comments.
/// Refuses lines containing explicit `-mlkem*` exclusions.
pub fn plan_edit(src: &str, finding: &Finding) -> Result<Option<TextEdit>, String> {
    if finding.rule != "LPQC005" {
        return Ok(None);
    }

    let line_no = finding.primary.start_line;
    let Some((line_start, line_end)) = line_byte_bounds(src, line_no) else {
        return Err(format!("line {line_no} out of range"));
    };
    let line = &src[line_start..line_end];
    let code_part = line.split('#').next().unwrap_or(line);

    let trimmed_start = code_part.len() - code_part.trim_start().len();
    let after_ws = &code_part[trimmed_start..];
    let kw_len = after_ws
        .split_whitespace()
        .next()
        .map(str::len)
        .unwrap_or(0);
    if kw_len == 0 {
        return Err("empty directive line".to_string());
    }
    let kw = &after_ws[..kw_len];
    if !kw.eq_ignore_ascii_case("KexAlgorithms") {
        return Err(format!("expected KexAlgorithms at line {line_no}"));
    }

    let mut val_rel = trimmed_start + kw_len;
    while val_rel < code_part.len() && code_part.as_bytes()[val_rel].is_ascii_whitespace() {
        val_rel += 1;
    }
    if val_rel >= code_part.len() {
        return Err("missing KexAlgorithms value".to_string());
    }

    let val_str = code_part[val_rel..].trim_end();
    // A leading `+`, `-` or `^` modifies the OpenSSH defaults instead of replacing them;
    // prepending a name would corrupt the operator, so these lines need a human edit.
    if let Some(op) = val_str
        .chars()
        .next()
        .filter(|c| matches!(c, '+' | '-' | '^'))
    {
        return Err(format!(
            "KexAlgorithms uses the `{op}` list modifier; refusing automatic edit of a defaults-relative list"
        ));
    }
    let lower = val_str.to_ascii_lowercase();
    if lower.contains("-mlkem") {
        return Err(
            "KexAlgorithms contains explicit negative exclusion `-mlkem*`; refusing automatic override"
                .to_string(),
        );
    }
    if lower.starts_with("mlkem768x25519-sha256") {
        return Ok(None);
    }

    let insert_at = line_start + val_rel;
    Ok(Some(TextEdit {
        start_byte: insert_at,
        end_byte: insert_at,
        replacement: "mlkem768x25519-sha256,".to_string(),
        finding_id: finding.id.clone(),
        description: "Prepend mlkem768x25519-sha256 to OpenSSH KexAlgorithms".to_string(),
    }))
}

fn line_byte_bounds(src: &str, line_1_indexed: u32) -> Option<(usize, usize)> {
    if line_1_indexed == 0 {
        return None;
    }
    let mut cur = 1u32;
    let mut start = 0usize;
    for (idx, b) in src.bytes().enumerate() {
        if cur == line_1_indexed && b == b'\n' {
            let end = if idx > start && src.as_bytes()[idx - 1] == b'\r' {
                idx - 1
            } else {
                idx
            };
            return Some((start, end));
        }
        if b == b'\n' {
            cur += 1;
            start = idx + 1;
        }
    }
    if cur == line_1_indexed && start <= src.len() {
        Some((start, src.len()))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codemod::patch::apply_edits_in_memory;
    use lookapqc_core::{ReadinessStatus, Severity, SourceSpan, ThreatClass};

    fn ssh_finding(line: u32) -> Finding {
        Finding {
            id: "f-0001".into(),
            rule: "LPQC005".into(),
            severity: Severity::High,
            threat_class: ThreatClass::HndlConfidentiality,
            readiness: ReadinessStatus::BlockedByPin,
            primary: SourceSpan::new("sshd_config", line, line, 1, 40),
            related: vec![],
            current_alg: "curve25519-sha256".into(),
            target_alg: "mlkem768x25519-sha256".into(),
            size_budget: None,
            safe_to_codemod: true,
            mosca_urgent: false,
            action: "".into(),
        }
    }

    #[test]
    fn prepends_mlkem_preserving_inline_comment() {
        let cfg = "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256 # keep comment\n";
        let edit = plan_edit(cfg, &ssh_finding(1)).unwrap().unwrap();
        let patched = apply_edits_in_memory("sshd_config", cfg, &[edit]).unwrap();
        assert_eq!(
            patched,
            "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256,ecdh-sha2-nistp256 # keep comment\n"
        );
    }

    #[test]
    fn refuses_list_modifiers() {
        for cfg in [
            "KexAlgorithms +curve25519-sha256,ecdh-sha2-nistp256\n",
            "KexAlgorithms ^curve25519-sha256\n",
            "KexAlgorithms -*25519*\n",
        ] {
            let err = plan_edit(cfg, &ssh_finding(1)).unwrap_err();
            assert!(err.contains("list modifier"), "{cfg}: {err}");
        }
    }

    #[test]
    fn refuses_explicit_negative_mlkem_exclusion() {
        let cfg = "KexAlgorithms -mlkem768x25519-sha256\n";
        let err = plan_edit(cfg, &ssh_finding(1)).unwrap_err();
        assert!(err.contains("`-` list modifier"));

        // A stray `-mlkem*` entry inside an explicit list is refused as well.
        let cfg = "KexAlgorithms curve25519-sha256,-mlkem768x25519-sha256\n";
        let err = plan_edit(cfg, &ssh_finding(1)).unwrap_err();
        assert!(err.contains("-mlkem"));
    }
}
