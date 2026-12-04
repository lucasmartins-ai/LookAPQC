use std::collections::HashMap;

use crate::model::{
    DiagnosticKind, FactStore, RuntimeConfidence, RuntimeFact, RuntimeKind, ScanDiagnostic,
    SourceSpan,
};
use crate::walker::FileKind;

pub fn extract(rel_path: &str, bytes: &[u8], kind: FileKind, store: &mut FactStore) {
    if kind != FileKind::Dockerfile {
        super::manifests::extract(rel_path, bytes, store);
        return;
    }

    let Ok(text) = std::str::from_utf8(bytes) else {
        store.diagnostics.push(ScanDiagnostic {
            path: rel_path.to_string(),
            extractor: "runtime".to_string(),
            kind: DiagnosticKind::UnsupportedEncoding,
            message: "manifest is not valid UTF-8".to_string(),
        });
        return;
    };

    parse_dockerfile(rel_path, text, store);
}

fn parse_dockerfile(rel_path: &str, text: &str, store: &mut FactStore) {
    let mut args: HashMap<String, String> = HashMap::new();
    let mut stage_facts: Vec<RuntimeFact> = Vec::new();
    let mut openssl_hints: Vec<RuntimeFact> = Vec::new();
    let mut godebug_disabled_by_stage: HashMap<u32, SourceSpan> = HashMap::new();
    let mut current_stage: u32 = 0;

    for (line_num, joined) in logical_lines_with_continuation(text) {
        let trimmed = joined.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let mut parts = trimmed.split_whitespace();
        let Some(instr) = parts.next() else {
            continue;
        };

        if instr.eq_ignore_ascii_case("ARG") {
            let rest = trimmed[instr.len()..].trim();
            if let Some((k, v)) = rest.split_once('=') {
                args.insert(
                    k.trim().to_string(),
                    v.trim().trim_matches('"').trim_matches('\'').to_string(),
                );
            }
        } else if instr.eq_ignore_ascii_case("FROM") {
            current_stage = current_stage.saturating_add(1);
            let mut image_token: Option<&str> = None;
            for tok in parts {
                if tok.starts_with("--") {
                    continue;
                }
                image_token = Some(tok);
                break;
            }
            if let Some(raw_img) = image_token {
                let resolved = substitute_args(raw_img, &args);
                let normalized = strip_registry_and_digest(&resolved);
                let span = SourceSpan::new(rel_path, line_num, line_num, 1, trimmed.len() as u32);
                if let Some((rt_kind, rt_name)) = detect_proxy_image_runtime(&normalized) {
                    stage_facts.push(RuntimeFact {
                        kind: rt_kind,
                        name: rt_name.to_string(),
                        version_raw: normalized.clone(),
                        confidence: RuntimeConfidence::InferredFromBaseImage,
                        is_final_stage: false,
                        stage_index: current_stage,
                        span: span.clone(),
                    });
                }
                if let Some(go_ver) = extract_golang_image_version(&normalized) {
                    stage_facts.push(RuntimeFact {
                        kind: RuntimeKind::GoToolchain,
                        name: "go".to_string(),
                        version_raw: go_ver.to_string(),
                        confidence: RuntimeConfidence::InferredFromBaseImage,
                        is_final_stage: false,
                        stage_index: current_stage,
                        span: span.clone(),
                    });
                }
                stage_facts.push(RuntimeFact {
                    kind: RuntimeKind::OsBaseImage,
                    name: normalized.clone(),
                    version_raw: resolved,
                    confidence: RuntimeConfidence::InferredFromBaseImage,
                    is_final_stage: false,
                    stage_index: current_stage,
                    span,
                });
            }
        } else if instr.eq_ignore_ascii_case("RUN")
            && let Some(ver) = extract_openssl_run_hint(trimmed)
        {
            openssl_hints.push(RuntimeFact {
                kind: RuntimeKind::OpenSslHint,
                name: "openssl".to_string(),
                version_raw: ver,
                confidence: RuntimeConfidence::Exact,
                is_final_stage: false,
                stage_index: current_stage,
                span: SourceSpan::new(rel_path, line_num, line_num, 1, trimmed.len() as u32),
            });
        } else if instr.eq_ignore_ascii_case("ENV")
            && current_stage > 0
            && let Some(raw_godebug) = extract_env_godebug(trimmed[instr.len()..].trim())
        {
            let resolved_godebug = substitute_args(&raw_godebug, &args);
            let span = SourceSpan::new(rel_path, line_num, line_num, 1, trimmed.len() as u32);
            let mut disabled = false;
            for setting in resolved_godebug.split(',').map(str::trim) {
                if setting.eq_ignore_ascii_case("tlsmlkem=0") {
                    disabled = true;
                } else if setting.eq_ignore_ascii_case("tlsmlkem=1") {
                    disabled = false;
                }
            }
            // In Docker, each `ENV GODEBUG=...` assignment replaces the variable cleanly.
            if disabled {
                godebug_disabled_by_stage.insert(current_stage, span);
            } else {
                godebug_disabled_by_stage.remove(&current_stage);
            }
        }
    }

    for fact in &mut stage_facts {
        fact.is_final_stage = current_stage > 0 && fact.stage_index == current_stage;
    }
    for fact in &mut openssl_hints {
        fact.is_final_stage = current_stage > 0 && fact.stage_index == current_stage;
    }

    for (stage_index, span) in godebug_disabled_by_stage {
        store.runtimes.push(RuntimeFact {
            kind: RuntimeKind::GoDebugDisableMlKem,
            name: "GODEBUG".to_string(),
            version_raw: "tlsmlkem=0".to_string(),
            confidence: RuntimeConfidence::Exact,
            is_final_stage: current_stage > 0 && stage_index == current_stage,
            stage_index,
            span,
        });
    }

    store.runtimes.extend(stage_facts);
    store.runtimes.extend(openssl_hints);
}

fn logical_lines_with_continuation(text: &str) -> Vec<(u32, String)> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut start_line: Option<u32> = None;

    for (idx, line) in text.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed_end = line.trim_end();
        if start_line.is_none() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            start_line = Some(line_no);
        }

        if let Some(without_slash) = trimmed_end.strip_suffix('\\') {
            current.push_str(without_slash);
            current.push(' ');
        } else {
            current.push_str(trimmed_end);
            if let Some(sl) = start_line.take() {
                out.push((sl, std::mem::take(&mut current)));
            }
        }
    }
    if let Some(sl) = start_line {
        out.push((sl, current));
    }
    out
}

fn substitute_args(input: &str, args: &HashMap<String, String>) -> String {
    let mut out = input.to_string();
    for (k, v) in args {
        let braced = format!("${{{k}}}");
        let plain = format!("${k}");
        out = out.replace(&braced, v).replace(&plain, v);
    }
    out
}

fn strip_registry_and_digest(image: &str) -> String {
    let without_digest = image.split('@').next().unwrap_or(image);
    let last_segment = without_digest.rsplit('/').next().unwrap_or(without_digest);
    last_segment.to_ascii_lowercase()
}

fn detect_proxy_image_runtime(normalized_image: &str) -> Option<(RuntimeKind, &'static str)> {
    let base = normalized_image
        .split(':')
        .next()
        .unwrap_or(normalized_image);
    if base == "envoy" {
        Some((RuntimeKind::EnvoyRuntime, "envoy"))
    } else if base == "caddy" {
        Some((RuntimeKind::CaddyRuntime, "caddy"))
    } else {
        None
    }
}

fn extract_golang_image_version(normalized_image: &str) -> Option<&str> {
    let (base, tag) = normalized_image.split_once(':')?;
    if base == "golang" && tag.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        Some(tag)
    } else {
        None
    }
}

fn extract_env_godebug(rest: &str) -> Option<String> {
    let tokens = split_docker_env_tokens(rest);
    if tokens.is_empty() {
        return None;
    }

    // Key=value form starts with `KEY=VALUE` in token 0 (legacy `ENV GODEBUG tlsmlkem=0` has `=` only in token 1).
    if tokens[0].contains('=') {
        for tok in tokens {
            if let Some((k, v)) = tok.split_once('=')
                && k.trim().eq_ignore_ascii_case("GODEBUG")
            {
                return Some(unquote_env_value(v));
            }
        }
        return None;
    }

    // Legacy 2-token form: `ENV GODEBUG tlsmlkem=0`
    if tokens.len() >= 2 && tokens[0].eq_ignore_ascii_case("GODEBUG") {
        return Some(unquote_env_value(&tokens[1..].join(" ")));
    }
    None
}

fn split_docker_env_tokens(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;

    for ch in input.chars() {
        match quote {
            Some(q) if ch == q => {
                quote = None;
                current.push(ch);
            }
            Some(_) => current.push(ch),
            None if ch == '"' || ch == '\'' => {
                quote = Some(ch);
                current.push(ch);
            }
            None if ch.is_ascii_whitespace() => {
                if !current.is_empty() {
                    out.push(std::mem::take(&mut current));
                }
            }
            None => current.push(ch),
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

fn unquote_env_value(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn extract_openssl_run_hint(run_line: &str) -> Option<String> {
    let lower = run_line.to_ascii_lowercase();
    for marker in ["openssl=", "libssl3="] {
        if let Some(pos) = lower.find(marker) {
            let after = &run_line[pos + marker.len()..];
            let ver: String = after
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+' | '_'))
                .collect();
            if !ver.is_empty() {
                return Some(ver);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multistage_dockerfile_and_openssl_hint() {
        let df = r#"
ARG BASE=debian:trixie-slim
FROM golang:1.24 AS builder
WORKDIR /src
RUN apt-get install -y openssl=3.0.11

FROM ${BASE} AS runtime
RUN apt-get update && apt-get install -y openssl=3.5.0-1
ENV FOO=1 GODEBUG="x509sha1=1,tlsmlkem=0"
"#;
        let mut store = FactStore::default();
        extract(
            "Dockerfile",
            df.as_bytes(),
            FileKind::Dockerfile,
            &mut store,
        );

        let go_rt = store
            .runtimes
            .iter()
            .find(|r| r.kind == RuntimeKind::GoToolchain)
            .unwrap();
        assert_eq!(go_rt.version_raw, "1.24");
        assert_eq!(go_rt.stage_index, 1);
        assert!(!go_rt.is_final_stage);

        let builder_img = store
            .runtimes
            .iter()
            .find(|r| r.kind == RuntimeKind::OsBaseImage && r.name == "golang:1.24")
            .unwrap();
        assert_eq!(builder_img.stage_index, 1);
        assert!(!builder_img.is_final_stage);

        let runner_img = store
            .runtimes
            .iter()
            .find(|r| r.kind == RuntimeKind::OsBaseImage && r.name == "debian:trixie-slim")
            .unwrap();
        assert_eq!(runner_img.stage_index, 2);
        assert!(runner_img.is_final_stage);

        let hints: Vec<_> = store
            .runtimes
            .iter()
            .filter(|r| r.kind == RuntimeKind::OpenSslHint)
            .collect();
        assert_eq!(hints.len(), 2);
        assert_eq!(hints[0].stage_index, 1);
        assert!(!hints[0].is_final_stage);
        assert_eq!(hints[1].stage_index, 2);
        assert!(hints[1].is_final_stage);

        let godebug = store
            .runtimes
            .iter()
            .find(|r| r.kind == RuntimeKind::GoDebugDisableMlKem)
            .unwrap();
        assert!(godebug.is_final_stage);
        assert_eq!(godebug.stage_index, 2);
    }

    #[test]
    fn godebug_reenable_in_same_stage_clears_disable_flag() {
        let df = r#"
FROM golang:1.24-alpine
ENV GODEBUG tlsmlkem=0
ENV GODEBUG=tlsmlkem=1
"#;
        let mut store = FactStore::default();
        extract(
            "Dockerfile",
            df.as_bytes(),
            FileKind::Dockerfile,
            &mut store,
        );
        assert!(
            !store
                .runtimes
                .iter()
                .any(|r| r.kind == RuntimeKind::GoDebugDisableMlKem)
        );
    }

    #[test]
    fn godebug_handles_legacy_syntax_arg_interpolation_and_overwrite() {
        let df_legacy = "FROM golang:1.24\nENV GODEBUG tlsmlkem=0\n";
        let mut s_legacy = FactStore::default();
        extract(
            "Dockerfile",
            df_legacy.as_bytes(),
            FileKind::Dockerfile,
            &mut s_legacy,
        );
        assert!(
            s_legacy
                .runtimes
                .iter()
                .any(|r| r.kind == RuntimeKind::GoDebugDisableMlKem && r.is_final_stage)
        );

        let df_arg = "FROM golang:1.24\nARG GO_DEBUG=tlsmlkem=0\nENV GODEBUG=${GO_DEBUG}\n";
        let mut s_arg = FactStore::default();
        extract(
            "Dockerfile",
            df_arg.as_bytes(),
            FileKind::Dockerfile,
            &mut s_arg,
        );
        assert!(
            s_arg
                .runtimes
                .iter()
                .any(|r| r.kind == RuntimeKind::GoDebugDisableMlKem && r.is_final_stage)
        );

        let df_overwrite = "FROM golang:1.24\nENV GODEBUG tlsmlkem=0\nENV GODEBUG=x509sha1=1\n";
        let mut s_over = FactStore::default();
        extract(
            "Dockerfile",
            df_overwrite.as_bytes(),
            FileKind::Dockerfile,
            &mut s_over,
        );
        assert!(
            !s_over
                .runtimes
                .iter()
                .any(|r| r.kind == RuntimeKind::GoDebugDisableMlKem)
        );
    }
}
