use std::collections::HashSet;

use tree_sitter::{Node, Parser};

use lookapqc_core::Finding;

use crate::codemod::patch::TextEdit;

/// Plans a surgical `TextEdit` for `LPQC003` (`CurvePreferences` or `MaxVersion`) in Go source.
pub fn plan_edit(src: &str, finding: &Finding) -> Result<Option<TextEdit>, String> {
    if finding.rule != "LPQC003" {
        return Ok(None);
    }

    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_go::LANGUAGE.into())
        .map_err(|e| format!("failed to initialize tree-sitter-go: {e}"))?;

    let tree = parser
        .parse(src, None)
        .ok_or_else(|| "failed to parse Go AST".to_string())?;
    if tree.root_node().has_error() {
        return Err("Go file contains syntax errors; refusing codemod".to_string());
    }

    let root = tree.root_node();
    let mut tls_aliases = HashSet::new();
    collect_go_tls_aliases(root, src, &mut tls_aliases);
    if tls_aliases.is_empty() {
        tls_aliases.insert("tls".to_string());
    }

    let target_line = finding.primary.start_line as usize;
    find_go_tls_edit(root, src, target_line, &tls_aliases, finding)
}

fn collect_go_tls_aliases(node: Node<'_>, src: &str, out: &mut HashSet<String>) {
    if node.kind() == "import_spec"
        && let Some(path_node) = node.child_by_field_name("path")
    {
        let raw = node_text(path_node, src).trim();
        let unquoted = raw.trim_matches('"').trim_matches('`');
        if unquoted == "crypto/tls" {
            let alias = node
                .child_by_field_name("name")
                .map(|n| node_text(n, src).trim().to_string())
                .unwrap_or_else(|| "tls".to_string());
            out.insert(alias);
        }
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_go_tls_aliases(child, src, out);
    }
}

fn find_go_tls_edit(
    node: Node<'_>,
    src: &str,
    target_line: usize,
    tls_aliases: &HashSet<String>,
    finding: &Finding,
) -> Result<Option<TextEdit>, String> {
    if node.kind() == "keyed_element" {
        let start_line = node.start_position().row + 1;
        let end_line = node.end_position().row + 1;
        if target_line >= start_line && target_line <= end_line {
            let mut cursor = node.walk();
            let elems: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
            if elems.len() >= 2 {
                let field_name = node_text(elems[0], src).trim();
                let val_node = elems[1];

                if field_name == "CurvePreferences" {
                    return edit_curve_preferences(val_node, src, tls_aliases, finding);
                }
                if field_name == "MaxVersion" {
                    return edit_max_version(val_node, src, finding);
                }
            }
        }
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if let Some(edit) = find_go_tls_edit(child, src, target_line, tls_aliases, finding)? {
            return Ok(Some(edit));
        }
    }
    Ok(None)
}

fn edit_curve_preferences(
    val_node: Node<'_>,
    src: &str,
    tls_aliases: &HashSet<String>,
    finding: &Finding,
) -> Result<Option<TextEdit>, String> {
    let val_txt = node_text(val_node, src);
    if val_txt.contains("X25519MLKEM768") {
        return Ok(None);
    }

    let alias = detect_used_alias(val_txt, tls_aliases)
        .or_else(|| tls_aliases.iter().min().cloned())
        .unwrap_or_else(|| "tls".to_string());

    let lit_val = find_descendant_kind(val_node, "literal_value")
        .ok_or_else(|| "CurvePreferences is not a slice literal".to_string())?;

    let mut cursor = lit_val.walk();
    let mut open_brace_end: Option<usize> = None;
    let mut first_elem_start: Option<usize> = None;

    for child in lit_val.children(&mut cursor) {
        if child.kind() == "{" {
            open_brace_end = Some(child.end_byte());
        } else if child.is_named() && first_elem_start.is_none() {
            first_elem_start = Some(child.start_byte());
            break;
        }
    }

    let insert_at = open_brace_end.ok_or_else(|| "missing `{` in CurvePreferences".to_string())?;
    let replacement = if let Some(elem_start) = first_elem_start {
        let between = &src[insert_at..elem_start];
        if between.contains('\n') {
            let indent = between.rsplit('\n').next().unwrap_or("\t");
            format!("\n{indent}{alias}.X25519MLKEM768,")
        } else {
            format!("{alias}.X25519MLKEM768, ")
        }
    } else {
        format!("{alias}.X25519MLKEM768")
    };

    Ok(Some(TextEdit {
        start_byte: insert_at,
        end_byte: insert_at,
        replacement,
        finding_id: finding.id.clone(),
        description: format!("Prepend {alias}.X25519MLKEM768 to Go CurvePreferences"),
    }))
}

fn edit_max_version(
    val_node: Node<'_>,
    src: &str,
    finding: &Finding,
) -> Result<Option<TextEdit>, String> {
    let txt = node_text(val_node, src);
    if let Some(rel_pos) = txt.find("VersionTLS12") {
        let abs_start = val_node.start_byte() + rel_pos;
        let abs_end = abs_start + "VersionTLS12".len();
        return Ok(Some(TextEdit {
            start_byte: abs_start,
            end_byte: abs_end,
            replacement: "VersionTLS13".to_string(),
            finding_id: finding.id.clone(),
            description: "Raise Go tls.Config MaxVersion from VersionTLS12 to VersionTLS13"
                .to_string(),
        }));
    }
    Ok(None)
}

fn detect_used_alias(text: &str, aliases: &HashSet<String>) -> Option<String> {
    let mut sorted: Vec<&String> = aliases.iter().collect();
    sorted.sort();
    for a in sorted {
        let pat = format!("{a}.");
        if text.contains(&pat) {
            return Some(a.clone());
        }
    }
    None
}

fn find_descendant_kind<'a>(node: Node<'a>, kind: &str) -> Option<Node<'a>> {
    if node.kind() == kind {
        return Some(node);
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if let Some(found) = find_descendant_kind(child, kind) {
            return Some(found);
        }
    }
    None
}

fn node_text<'a>(node: Node<'_>, src: &'a str) -> &'a str {
    node.utf8_text(src.as_bytes()).unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codemod::patch::apply_edits_in_memory;
    use lookapqc_core::{ReadinessStatus, Severity, SourceSpan, ThreatClass};

    #[test]
    fn prepends_x25519mlkem768_preserving_custom_alias_and_comments() {
        let go_src = r#"package main

import (
	mytls "crypto/tls"
)

func cfg() *mytls.Config {
	// Keep classical fallback
	return &mytls.Config{
		CurvePreferences: []mytls.CurveID{mytls.CurveP256},
		MaxVersion:       mytls.VersionTLS12,
	}
}
"#;
        let f_curve = Finding {
            id: "f-0001".into(),
            rule: "LPQC003".into(),
            severity: Severity::High,
            threat_class: ThreatClass::HndlConfidentiality,
            readiness: ReadinessStatus::BlockedByPin,
            primary: SourceSpan::new("server.go", 10, 10, 3, 50),
            related: vec![],
            current_alg: "CurveP256".into(),
            target_alg: "X25519MLKEM768".into(),
            size_budget: None,
            safe_to_codemod: true,
            mosca_urgent: false,
            action: "".into(),
        };
        let f_ver = Finding {
            id: "f-0002".into(),
            primary: SourceSpan::new("server.go", 11, 11, 3, 35),
            current_alg: "VersionTLS12".into(),
            ..f_curve.clone()
        };

        let e1 = plan_edit(go_src, &f_curve).unwrap().unwrap();
        let e2 = plan_edit(go_src, &f_ver).unwrap().unwrap();
        let patched = apply_edits_in_memory("server.go", go_src, &[e1, e2]).unwrap();

        assert!(patched.contains("[]mytls.CurveID{mytls.X25519MLKEM768, mytls.CurveP256}"));
        assert!(patched.contains("MaxVersion:       mytls.VersionTLS13,"));
        assert!(patched.contains("// Keep classical fallback"));
    }
}
