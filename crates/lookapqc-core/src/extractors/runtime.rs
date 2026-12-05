use std::collections::{BTreeMap, HashMap, HashSet};

use crate::extractors::ast::detect_obsolete_draft;
use crate::model::{
    CryptoFact, CryptoPurpose, DiagnosticKind, FactStore, Language, RuntimeConfidence, RuntimeFact,
    RuntimeKind, ScanDiagnostic, SourceSpan,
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
    // Global ARGs (declared before the first `FROM`) govern `FROM` lines; stage-local ARGs
    // are stored per stage and resolved along the `stage_parent` lineage without cloning.
    let mut global_args: HashMap<String, String> = HashMap::new();
    let mut stage_args_by_stage: HashMap<u32, HashMap<String, String>> = HashMap::new();
    let mut stage_aliases: HashMap<String, u32> = HashMap::new();
    let mut stage_parent: HashMap<u32, u32> = HashMap::new();
    let mut stage_facts: Vec<RuntimeFact> = Vec::new();
    let mut openssl_hints: Vec<RuntimeFact> = Vec::new();
    let mut godebug_disabled_by_stage: HashMap<u32, SourceSpan> = HashMap::new();
    let mut jvm_env_pins: BTreeMap<(u32, String), (String, SourceSpan)> = BTreeMap::new();
    let mut jvm_entrypoint_pins: BTreeMap<u32, (String, SourceSpan)> = BTreeMap::new();
    // Value: (groups, span, is_inherited_from_parent_stage)
    let mut jvm_cmd_pins: BTreeMap<u32, (String, SourceSpan, bool)> = BTreeMap::new();
    let mut entrypoint_blocks_cmd: HashMap<u32, bool> = HashMap::new();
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
                let key = k.trim().to_string();
                let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
                if current_stage == 0 {
                    global_args.insert(key, val);
                } else {
                    stage_args_by_stage
                        .entry(current_stage)
                        .or_default()
                        .insert(key, val);
                }
            } else if current_stage > 0 {
                let key = rest.trim();
                if let Some(global_val) = global_args.get(key) {
                    stage_args_by_stage
                        .entry(current_stage)
                        .or_default()
                        .insert(key.to_string(), global_val.clone());
                }
            }
        } else if instr.eq_ignore_ascii_case("FROM") {
            current_stage = current_stage.saturating_add(1);
            let mut image_token: Option<&str> = None;
            let mut stage_alias: Option<String> = None;
            let mut saw_as = false;
            for tok in parts {
                if image_token.is_none() {
                    if tok.starts_with("--") {
                        continue;
                    }
                    image_token = Some(tok);
                } else if saw_as {
                    stage_alias = Some(tok.to_ascii_lowercase());
                    break;
                } else if tok.eq_ignore_ascii_case("AS") {
                    saw_as = true;
                }
            }
            if let Some(alias) = stage_alias {
                stage_aliases.insert(alias, current_stage);
            }
            if let Some(raw_img) = image_token {
                let resolved = substitute_args(raw_img, &global_args);
                let resolved_lower = resolved.to_ascii_lowercase();
                if let Some(&parent_stage) = stage_aliases.get(&resolved_lower)
                    && parent_stage < current_stage
                {
                    // Record parent lineage without duplicating `stage_facts` or `openssl_hints`,
                    // preventing O(S^2) growth across chained derived stages.
                    stage_parent.insert(current_stage, parent_stage);

                    if let Some(gd_span) = godebug_disabled_by_stage.get(&parent_stage).cloned() {
                        godebug_disabled_by_stage.insert(current_stage, gd_span);
                    }
                    let inherited_env_pins: Vec<(String, (String, SourceSpan))> = jvm_env_pins
                        .iter()
                        .filter(|((st, _), _)| *st == parent_stage)
                        .map(|((_, var), val)| (var.clone(), val.clone()))
                        .collect();
                    for (var, val) in inherited_env_pins {
                        jvm_env_pins.insert((current_stage, var), val);
                    }
                    if let Some(ep) = jvm_entrypoint_pins.get(&parent_stage).cloned() {
                        jvm_entrypoint_pins.insert(current_stage, ep);
                    }
                    if let Some(blocks) = entrypoint_blocks_cmd.get(&parent_stage).copied() {
                        entrypoint_blocks_cmd.insert(current_stage, blocks);
                    }
                    if let Some((g, sp, _)) = jvm_cmd_pins.get(&parent_stage).cloned() {
                        jvm_cmd_pins.insert(current_stage, (g, sp, true));
                    }
                    continue;
                }

                let has_digest = resolved.contains('@');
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
                if let Some((jdk_ver, confidence)) =
                    detect_jdk_image_runtime(&normalized, has_digest)
                {
                    stage_facts.push(RuntimeFact {
                        kind: RuntimeKind::JdkRuntime,
                        name: normalized.clone(),
                        version_raw: jdk_ver,
                        confidence,
                        is_final_stage: false,
                        stage_index: current_stage,
                        span: span.clone(),
                    });
                }
                if let Some((dotnet_name, dotnet_ver, confidence)) =
                    detect_dotnet_image_runtime(&resolved, has_digest)
                {
                    stage_facts.push(RuntimeFact {
                        kind: RuntimeKind::DotNetRuntime,
                        name: dotnet_name,
                        version_raw: dotnet_ver,
                        confidence,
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
        } else if instr.eq_ignore_ascii_case("ENV") && current_stage > 0 {
            let env_rest = trimmed[instr.len()..].trim();
            let span = SourceSpan::new(rel_path, line_num, line_num, 1, trimmed.len() as u32);
            let lookup_arg = |key: &str| {
                lookup_stage_arg(key, current_stage, &stage_args_by_stage, &stage_parent)
            };
            if let Some(raw_godebug) = extract_env_godebug(env_rest) {
                let resolved_godebug = substitute_args_with(&raw_godebug, &lookup_arg);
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
                    godebug_disabled_by_stage.insert(current_stage, span.clone());
                } else {
                    godebug_disabled_by_stage.remove(&current_stage);
                }
            }
            for (k, raw_v) in extract_env_pairs(env_rest) {
                // Linux environment variable names are case-sensitive (`java_tool_options`
                // does not affect `JAVA_TOOL_OPTIONS`).
                if matches!(
                    k.as_str(),
                    "JAVA_TOOL_OPTIONS" | "JAVA_OPTS" | "JDK_JAVA_OPTIONS"
                ) {
                    let resolved = substitute_args_with(&raw_v, &lookup_arg);
                    let tokens = split_docker_env_tokens(&resolved);
                    if let Some(groups) = extract_jdk_named_groups(&tokens) {
                        jvm_env_pins.insert((current_stage, k), (groups, span.clone()));
                    } else {
                        jvm_env_pins.remove(&(current_stage, k));
                    }
                }
            }
        } else if (instr.eq_ignore_ascii_case("ENTRYPOINT") || instr.eq_ignore_ascii_case("CMD"))
            && current_stage > 0
        {
            let rest = trimmed[instr.len()..].trim();
            let lookup_arg = |key: &str| {
                lookup_stage_arg(key, current_stage, &stage_args_by_stage, &stage_parent)
            };
            let (tokens, is_exec) = parse_docker_exec_or_shell_tokens(rest, &lookup_arg);
            let span = SourceSpan::new(rel_path, line_num, line_num, 1, trimmed.len() as u32);
            let (groups, reached_app_args) = extract_jvm_cmd_named_groups(&tokens);
            if instr.eq_ignore_ascii_case("ENTRYPOINT") {
                entrypoint_blocks_cmd.insert(current_stage, !is_exec || reached_app_args);
                // Per Dockerfile semantics, `ENTRYPOINT` clears a `CMD` inherited from a parent
                // stage, while preserving a `CMD` explicitly declared in the same stage.
                if jvm_cmd_pins
                    .get(&current_stage)
                    .is_some_and(|(_, _, inherited)| *inherited)
                {
                    jvm_cmd_pins.remove(&current_stage);
                }
                if let Some(g) = groups {
                    jvm_entrypoint_pins.insert(current_stage, (g, span));
                } else {
                    jvm_entrypoint_pins.remove(&current_stage);
                }
            } else if let Some(g) = groups {
                jvm_cmd_pins.insert(current_stage, (g, span, false));
            } else {
                jvm_cmd_pins.remove(&current_stage);
            }
        }
    }

    // Compute the exact lineage of the final stage (current_stage + any `FROM <alias>` ancestors).
    let mut final_lineage: HashSet<u32> = HashSet::new();
    if current_stage > 0 {
        let mut cursor_stage = current_stage;
        while final_lineage.insert(cursor_stage) {
            if let Some(&parent) = stage_parent.get(&cursor_stage) {
                cursor_stage = parent;
            } else {
                break;
            }
        }
    }

    for fact in &mut stage_facts {
        fact.is_final_stage = final_lineage.contains(&fact.stage_index);
    }
    for fact in &mut openssl_hints {
        fact.is_final_stage = final_lineage.contains(&fact.stage_index);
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

    for ((stage_index, var_name), (groups, span)) in jvm_env_pins {
        if current_stage > 0 && stage_index == current_stage {
            push_dockerfile_jsse_kex_pin(
                &format!("ENV {var_name} (-Djdk.tls.namedGroups)"),
                groups,
                span,
                store,
            );
        }
    }
    for (stage_index, (groups, span)) in jvm_entrypoint_pins {
        if current_stage > 0 && stage_index == current_stage {
            push_dockerfile_jsse_kex_pin("ENTRYPOINT (-Djdk.tls.namedGroups)", groups, span, store);
        }
    }
    let cmd_blocked = entrypoint_blocks_cmd
        .get(&current_stage)
        .copied()
        .unwrap_or(false);
    if !cmd_blocked {
        for (stage_index, (groups, span, _)) in jvm_cmd_pins {
            if current_stage > 0 && stage_index == current_stage {
                push_dockerfile_jsse_kex_pin("CMD (-Djdk.tls.namedGroups)", groups, span, store);
            }
        }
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

fn lookup_stage_arg<'a>(
    key: &str,
    stage: u32,
    stage_args_by_stage: &'a HashMap<u32, HashMap<String, String>>,
    stage_parent: &HashMap<u32, u32>,
) -> Option<&'a str> {
    let mut cur = stage;
    let mut visited = 0usize;
    while visited <= stage_parent.len() {
        if let Some(val) = stage_args_by_stage.get(&cur).and_then(|m| m.get(key)) {
            return Some(val.as_str());
        }
        match stage_parent.get(&cur) {
            Some(&parent) if parent < cur => {
                cur = parent;
                visited += 1;
            }
            _ => break,
        }
    }
    None
}

fn substitute_args(input: &str, args: &HashMap<String, String>) -> String {
    substitute_args_with(input, &|k| args.get(k).map(String::as_str))
}

/// Single-pass Dockerfile variable substitution supporting `$VAR`, `${VAR}`, and `\$` escapes.
fn substitute_args_with<'a, F>(input: &str, lookup: &F) -> String
where
    F: Fn(&str) -> Option<&'a str>,
{
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() && bytes[i + 1] == b'$' {
            // Escaped `\$` yields a literal `$` without variable expansion.
            out.push('$');
            i += 2;
            continue;
        }
        if bytes[i] == b'$' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'{' {
                if let Some(rel_end) = input[i + 2..].find('}') {
                    let key = &input[i + 2..i + 2 + rel_end];
                    if let Some(val) = lookup(key) {
                        out.push_str(val);
                    } else {
                        out.push_str(&input[i..i + 2 + rel_end + 1]);
                    }
                    i += 2 + rel_end + 1;
                    continue;
                }
            } else if bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_' {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                let key = &input[start..end];
                if let Some(val) = lookup(key) {
                    out.push_str(val);
                } else {
                    out.push_str(&input[i..end]);
                }
                i = end;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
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

fn detect_jdk_image_runtime(
    normalized_image: &str,
    has_digest: bool,
) -> Option<(String, RuntimeConfidence)> {
    let (base, tag_opt) = match normalized_image.split_once(':') {
        Some((b, t)) => (b, Some(t)),
        None => (normalized_image, None),
    };

    if matches!(base, "eclipse-temurin" | "openjdk" | "amazoncorretto") {
        if has_digest {
            // Docker pulls by `@sha256:...` digest regardless of tag, so the tag cannot
            // positively confirm a JDK release. Emit an unconfirmed marker so `runtime_pin`
            // resolves Unknown and blocks build-target fallback.
            return Some((
                "unconfirmed-digest".to_string(),
                RuntimeConfidence::InferredFromBaseImage,
            ));
        }
        let Some(tag) = tag_opt.filter(|t| !t.is_empty()) else {
            return Some((
                "latest".to_string(),
                RuntimeConfidence::InferredFromBaseImage,
            ));
        };
        if has_prerelease_image_tag(tag) {
            return Some((tag.to_string(), RuntimeConfidence::InferredFromBaseImage));
        }
        if let Some(ver) = extract_leading_jdk_version(tag) {
            if is_recognized_ga_jdk_tag(tag) {
                return Some((ver, RuntimeConfidence::Exact));
            }
            return Some((
                format!("unconfirmed-{tag}"),
                RuntimeConfidence::InferredFromBaseImage,
            ));
        }
        return Some((tag.to_string(), RuntimeConfidence::InferredFromBaseImage));
    }

    if matches!(base, "maven" | "gradle") {
        if has_digest {
            return Some((
                "unconfirmed-digest".to_string(),
                RuntimeConfidence::InferredFromBaseImage,
            ));
        }
        let tag = tag_opt.filter(|t| !t.is_empty())?;
        if has_prerelease_image_tag(tag) {
            return Some((tag.to_string(), RuntimeConfidence::InferredFromBaseImage));
        }
        if let Some(ver) = extract_builder_jdk_version(base, tag) {
            return Some((ver, RuntimeConfidence::InferredFromBaseImage));
        }
    }

    None
}

fn split_image_repo_and_tag(without_digest: &str) -> (&str, Option<&str>) {
    let trimmed = without_digest.trim();
    match trimmed.rfind('/') {
        Some(idx) => match trimmed[idx + 1..].split_once(':') {
            Some((name, tag)) => (&trimmed[..idx + 1 + name.len()], Some(tag)),
            None => (trimmed, None),
        },
        None => match trimmed.split_once(':') {
            Some((name, tag)) => (name, Some(tag)),
            None => (trimmed, None),
        },
    }
}

fn detect_dotnet_image_runtime(
    resolved_image: &str,
    has_digest: bool,
) -> Option<(String, String, RuntimeConfidence)> {
    let without_digest = resolved_image.split('@').next().unwrap_or(resolved_image);
    let (repo_raw, tag_opt) = split_image_repo_and_tag(without_digest);
    let repo_lower = repo_raw.to_ascii_lowercase();

    let is_installed_runtime_repo = matches!(
        repo_lower.as_str(),
        "mcr.microsoft.com/dotnet/aspnet"
            | "mcr.microsoft.com/dotnet/runtime"
            | "mcr.microsoft.com/dotnet/core/aspnet"
            | "mcr.microsoft.com/dotnet/core/runtime"
    );
    // `sdk` is a builder image and `runtime-deps` ships only native OS deps (no .NET runtime),
    // so neither confirms an `Exact` installed .NET runtime version.
    let is_inferred_dotnet_repo = matches!(
        repo_lower.as_str(),
        "mcr.microsoft.com/dotnet/sdk"
            | "mcr.microsoft.com/dotnet/core/sdk"
            | "mcr.microsoft.com/dotnet/runtime-deps"
            | "mcr.microsoft.com/dotnet/core/runtime-deps"
    );
    if !is_installed_runtime_repo && !is_inferred_dotnet_repo {
        return None;
    }

    let name = without_digest.trim().to_ascii_lowercase();
    if has_digest {
        return Some((
            name,
            "unconfirmed-digest".to_string(),
            RuntimeConfidence::InferredFromBaseImage,
        ));
    }

    let Some(tag) = tag_opt.filter(|t| !t.is_empty()) else {
        return Some((
            name,
            "latest".to_string(),
            RuntimeConfidence::InferredFromBaseImage,
        ));
    };

    let tag_lower = tag.to_ascii_lowercase();
    if has_prerelease_image_tag(&tag_lower) {
        return Some((name, tag_lower, RuntimeConfidence::InferredFromBaseImage));
    }

    if let Some(ver) = extract_leading_dotnet_version(&tag_lower) {
        if is_installed_runtime_repo && is_recognized_ga_dotnet_tag(&tag_lower) {
            return Some((name, ver, RuntimeConfidence::Exact));
        }
        return Some((name, ver, RuntimeConfidence::InferredFromBaseImage));
    }

    Some((name, tag_lower, RuntimeConfidence::InferredFromBaseImage))
}

fn extract_leading_dotnet_version(tag: &str) -> Option<String> {
    let head = tag.split(['-', '_', '+']).next()?;
    let mut parts = head.split('.');
    let major = parts.next()?;
    let minor = parts.next()?;
    if major.is_empty()
        || minor.is_empty()
        || !major.bytes().all(|b| b.is_ascii_digit())
        || !minor.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    if let Some(patch) = parts.next() {
        if patch.is_empty() || !patch.bytes().all(|b| b.is_ascii_digit()) || parts.next().is_some()
        {
            return None;
        }
        return Some(format!("{major}.{minor}.{patch}"));
    }
    Some(format!("{major}.{minor}"))
}

fn is_recognized_ga_dotnet_tag(tag: &str) -> bool {
    let mut parts = tag.split('-');
    let Some(first) = parts.next() else {
        return false;
    };
    if extract_leading_dotnet_version(first).is_none() {
        return false;
    }
    for seg in parts {
        if seg.is_empty() {
            continue;
        }
        let known = matches!(
            seg,
            "noble"
                | "resolute"
                | "plucky"
                | "oracular"
                | "jammy"
                | "focal"
                | "bionic"
                | "trixie"
                | "bookworm"
                | "bullseye"
                | "buster"
                | "slim"
                | "alpine"
                | "chiseled"
                | "extra"
                | "composite"
                | "aot"
                | "icu"
                | "fips"
                | "cbl"
                | "amd64"
                | "arm64v8"
                | "arm32v7"
        ) || seg.starts_with("alpine3.")
            || seg.starts_with("azurelinux")
            || seg.starts_with("mariner")
            || seg.starts_with("nanoserver")
            || seg.starts_with("windowsservercore")
            || seg.starts_with("ltsc")
            || seg.bytes().all(|b| b.is_ascii_digit() || b == b'.');
        if !known {
            return false;
        }
    }
    true
}

fn has_prerelease_image_tag(tag: &str) -> bool {
    let lower = tag.to_ascii_lowercase();
    lower.split(['-', '_', '+', '.']).any(|seg| {
        if matches!(
            seg,
            "ea" | "internal"
                | "alpha"
                | "beta"
                | "rc"
                | "snapshot"
                | "nightly"
                | "dev"
                | "preview"
                | "pre"
                | "milestone"
                | "canary"
                | "experimental"
                | "early"
                | "loom"
                | "valhalla"
                | "panama"
                | "amber"
                | "leyden"
        ) {
            return true;
        }
        let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        seg.strip_prefix("ea").is_some_and(digits)
            || seg.strip_prefix("rc").is_some_and(digits)
            || seg.strip_prefix("alpha").is_some_and(digits)
            || seg.strip_prefix("beta").is_some_and(digits)
            || seg.strip_prefix("preview").is_some_and(digits)
            || seg.strip_prefix('m').is_some_and(digits)
    })
}

/// Requires every non-version suffix segment of a direct JDK image tag to be a known GA
/// runtime/OS qualifier so custom/preview tags like `27-preview-jdk` or `27-experimental`
/// never receive `RuntimeConfidence::Exact`.
fn is_recognized_ga_jdk_tag(tag: &str) -> bool {
    let lower = tag.to_ascii_lowercase();
    let mut parts = lower.split('-');
    let Some(first) = parts.next() else {
        return false;
    };
    let head_ok = first
        .split(['_', '+'])
        .next()
        .is_some_and(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_digit() || b == b'.'));
    if !head_ok {
        return false;
    }
    for seg in parts {
        if seg.is_empty() {
            continue;
        }
        let known = matches!(
            seg,
            "jre"
                | "jdk"
                | "headless"
                | "slim"
                | "minimal"
                | "full"
                | "alpine"
                | "jammy"
                | "noble"
                | "focal"
                | "resolute"
                | "bookworm"
                | "bullseye"
                | "trixie"
                | "buster"
                | "al2023"
                | "al2"
                | "ubi8"
                | "ubi9"
                | "ubi10"
                | "centos7"
                | "oracle"
                | "oraclelinux7"
                | "oraclelinux8"
                | "oraclelinux9"
                | "windowsservercore"
                | "nanoserver"
                | "hotspot"
                | "openj9"
                | "temurin"
                | "corretto"
                | "openjdk"
        ) || seg.starts_with("alpine3.")
            || seg.starts_with("ltsc")
            || seg.starts_with("debian")
            || seg.starts_with("ubuntu")
            || seg.bytes().all(|b| b.is_ascii_digit() || b == b'.');
        if !known {
            return false;
        }
    }
    true
}

fn extract_leading_jdk_version(tag: &str) -> Option<String> {
    let head = tag.split(['-', '_', '+']).next()?;
    if head.bytes().next().is_some_and(|b| b.is_ascii_digit())
        && head.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    {
        Some(head.to_string())
    } else {
        None
    }
}

fn extract_builder_jdk_version(base: &str, tag: &str) -> Option<String> {
    let segs: Vec<&str> = tag.split('-').collect();
    if base == "gradle" {
        for (idx, seg) in segs.iter().enumerate() {
            if let Some(rest) = seg.strip_prefix("jdk") {
                if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
                    return Some(rest.to_string());
                }
                if rest.is_empty()
                    && let Some(next) = segs.get(idx + 1)
                    && let Some(ver) = extract_leading_jdk_version(next)
                {
                    return Some(ver);
                }
            }
        }
        return None;
    }

    // Maven tags like `3-eclipse-temurin-27`, `3.9.9-amazoncorretto-21-al2023`, `3-openjdk-17`.
    for (idx, seg) in segs.iter().enumerate() {
        if matches!(
            *seg,
            "temurin" | "openjdk" | "amazoncorretto" | "corretto" | "semeru" | "sapmachine" | "jdk"
        ) && let Some(next) = segs.get(idx + 1)
            && let Some(ver) = extract_leading_jdk_version(next)
        {
            return Some(ver);
        }
        if let Some(rest) = seg.strip_prefix("jdk")
            && !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_digit())
        {
            return Some(rest.to_string());
        }
    }
    None
}

fn push_dockerfile_jsse_kex_pin(
    api_symbol: &str,
    groups: String,
    span: SourceSpan,
    store: &mut FactStore,
) {
    let is_draft = detect_obsolete_draft(&groups).is_some();
    store.cryptos.push(CryptoFact {
        language: Language::Java,
        library: "javax.net.ssl".to_string(),
        api_symbol: api_symbol.to_string(),
        algorithm: groups,
        purpose: CryptoPurpose::KeyExchange,
        is_explicit_pin: true,
        is_obsolete_draft: is_draft,
        enclosing_symbol: None,
        span,
    });
}

fn extract_env_pairs(rest: &str) -> Vec<(String, String)> {
    let tokens = split_docker_env_tokens(rest);
    if tokens.is_empty() {
        return Vec::new();
    }
    if tokens[0].contains('=') {
        tokens
            .into_iter()
            .filter_map(|tok| {
                let (k, v) = tok.split_once('=')?;
                Some((k.trim().to_string(), unquote_env_value(v)))
            })
            .collect()
    } else if tokens.len() >= 2 {
        vec![(
            tokens[0].trim().to_string(),
            unquote_env_value(&tokens[1..].join(" ")),
        )]
    } else {
        Vec::new()
    }
}

fn parse_docker_exec_or_shell_tokens<'a, F>(rest: &str, lookup_arg: &F) -> (Vec<String>, bool)
where
    F: Fn(&str) -> Option<&'a str>,
{
    let trimmed = rest.trim();
    // Exec-form JSON arrays do NOT invoke a shell and therefore do NOT expand `$ARG` variables.
    if trimmed.starts_with('[')
        && let Ok(arr) = serde_json::from_str::<Vec<String>>(trimmed)
    {
        return (arr, true);
    }
    let resolved = substitute_args_with(trimmed, lookup_arg);
    let tokens = split_docker_env_tokens(&resolved)
        .into_iter()
        .map(|t| unquote_env_value(&t))
        .collect();
    (tokens, false)
}

/// Extracts `-Djdk.tls.namedGroups=...` from `JAVA_TOOL_OPTIONS` / `JAVA_OPTS` / `JDK_JAVA_OPTIONS`.
/// An explicit empty assignment (`-Djdk.tls.namedGroups=`) clears any earlier pin in the same list.
fn extract_jdk_named_groups(tokens: &[String]) -> Option<String> {
    let mut last_groups: Option<String> = None;
    for tok in tokens {
        let cleaned = unquote_env_value(tok);
        if let Some(raw_val) = cleaned.strip_prefix("-Djdk.tls.namedGroups=") {
            let val = unquote_env_value(raw_val);
            if val.is_empty() {
                last_groups = None;
            } else {
                last_groups = Some(val);
            }
        }
    }
    last_groups
}

/// Extracts `-Djdk.tls.namedGroups=...` from `ENTRYPOINT`/`CMD` tokens while separating JVM
/// options from application arguments passed after `-jar <jar>`, `-m <mod>`, or the main class.
/// Returns `(groups, reached_app_args)`.
fn extract_jvm_cmd_named_groups(tokens: &[String]) -> (Option<String>, bool) {
    let mut last_groups: Option<String> = None;
    let mut i = 0usize;

    // Skip optional `exec` wrapper and recognize the `java` launcher token.
    if tokens.get(i).is_some_and(|t| t == "exec") {
        i += 1;
    }
    let is_java_launcher = tokens.get(i).is_some_and(|t| {
        let base = t.rsplit('/').next().unwrap_or(t);
        base == "java" || base.eq_ignore_ascii_case("java.exe")
    });
    if is_java_launcher {
        i += 1;
    }

    let mut reached_app_args = false;
    while i < tokens.len() {
        let cleaned = unquote_env_value(&tokens[i]);
        if matches!(cleaned.as_str(), "-jar" | "-m" | "--module") {
            reached_app_args = true;
            break;
        }
        if matches!(
            cleaned.as_str(),
            "-cp"
                | "-classpath"
                | "--class-path"
                | "-p"
                | "--module-path"
                | "--upgrade-module-path"
                | "--add-modules"
                | "--add-exports"
                | "--add-opens"
                | "--add-reads"
                | "--limit-modules"
                | "--patch-module"
                | "--source"
                | "-splash"
        ) {
            i += 2;
            continue;
        }
        if let Some(raw_val) = cleaned.strip_prefix("-Djdk.tls.namedGroups=") {
            let val = unquote_env_value(raw_val);
            if val.is_empty() {
                last_groups = None;
            } else {
                last_groups = Some(val);
            }
            i += 1;
            continue;
        }
        if is_java_launcher
            && !cleaned.starts_with('-')
            && !cleaned.starts_with('@')
            && !cleaned.is_empty()
        {
            // Main class reached; remaining tokens are application arguments, not JVM options.
            reached_app_args = true;
            break;
        }
        i += 1;
    }

    (last_groups, reached_app_args)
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
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match quote {
            Some(q) if ch == q => {
                quote = None;
                current.push(ch);
            }
            Some('"') if ch == '\\' => {
                if let Some(next) = chars.next() {
                    if next == '$' {
                        // Keep `\$` intact so `substitute_args_with` treats it as a literal `$`.
                        current.push('\\');
                    }
                    current.push(next);
                }
            }
            Some(_) => current.push(ch),
            None if ch == '\\' => {
                // Respect backslash-escaped spaces/chars in `ENV KEY=val\ val2`, while keeping
                // `\$` intact for `substitute_args_with`.
                if let Some(next) = chars.next() {
                    if next == '$' {
                        current.push('\\');
                    }
                    current.push(next);
                }
            }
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
    let mut rest = run_line.trim();
    if let Some(after_run) = rest.get(3..)
        && rest[..3].eq_ignore_ascii_case("RUN")
        && after_run.chars().next().is_some_and(char::is_whitespace)
    {
        rest = after_run.trim_start();
    }
    // Skip Dockerfile RUN flags (`--mount=...`, `--network=...`, `--security=...`).
    while rest.starts_with("--") {
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        rest = rest[end..].trim_start();
    }

    // Exec-form JSON array `RUN ["apt-get", "install", "-y", "openssl=3.5.0-1"]` or
    // shell-wrapped exec-form `RUN ["sh", "-c", "apt-get install -y libssl3t64=3.5.0-1"]`.
    if rest.starts_with('[')
        && let Ok(arr) = serde_json::from_str::<Vec<String>>(rest)
    {
        return extract_openssl_from_exec_or_shell_tokens(&arr, 0);
    }

    extract_openssl_from_shell_script(rest, 0)
}

fn extract_openssl_from_shell_script(script: &str, depth: usize) -> Option<String> {
    if depth >= 4 {
        return None;
    }
    let mut found = None;
    for seg in split_shell_commands(script) {
        let tokens = split_docker_env_tokens(&seg);
        if let Some(ver) = extract_openssl_from_exec_or_shell_tokens(&tokens, depth) {
            found = Some(ver);
        }
    }
    found
}

fn extract_openssl_from_exec_or_shell_tokens(tokens: &[String], depth: usize) -> Option<String> {
    if depth >= 4 {
        return None;
    }
    let mut idx = 0usize;
    while idx < tokens.len() {
        let tok = unquote_env_value(&tokens[idx]);
        let is_env_assign = tok.contains('=')
            && !tok.starts_with('-')
            && tok.split_once('=').is_some_and(|(k, _)| {
                !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            });
        if is_env_assign || matches!(tok.as_str(), "env" | "sudo" | "command" | "exec") {
            idx += 1;
            continue;
        }
        break;
    }

    let cmd = unquote_env_value(tokens.get(idx)?);
    let base_cmd = cmd.rsplit('/').next().unwrap_or(&cmd).to_ascii_lowercase();
    if matches!(
        base_cmd.as_str(),
        "sh" | "bash" | "dash" | "ash" | "zsh" | "ksh"
    ) {
        let mut arg_idx = idx + 1;
        while arg_idx < tokens.len() {
            let tok = unquote_env_value(&tokens[arg_idx]);
            if tok == "--" {
                break;
            }
            if tok == "-o" || tok == "+o" {
                arg_idx += 2;
                continue;
            }
            let is_c_flag = tok == "-c"
                || (tok.starts_with('-')
                    && !tok.starts_with("--")
                    && tok.len() > 1
                    && tok[1..].bytes().all(|b| b.is_ascii_alphabetic())
                    && tok[1..].contains('c'));
            if is_c_flag {
                if let Some(script_raw) = tokens.get(arg_idx + 1) {
                    let script = unquote_env_value(script_raw);
                    return extract_openssl_from_shell_script(&script, depth + 1);
                }
                return None;
            }
            if !tok.starts_with('-') && !tok.starts_with('+') {
                break;
            }
            arg_idx += 1;
        }
        return None;
    }

    extract_openssl_from_command_tokens(&tokens[idx..])
}

fn split_shell_commands(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match quote {
            Some(q) if ch == q => {
                quote = None;
                cur.push(ch);
            }
            Some('"') if ch == '\\' => {
                cur.push(ch);
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            Some(_) => cur.push(ch),
            None if ch == '\\' => {
                cur.push(ch);
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            None if ch == '"' || ch == '\'' => {
                quote = Some(ch);
                cur.push(ch);
            }
            None if ch == ';' || ch == '\n' => {
                if !cur.trim().is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            None if ch == '&' && chars.peek() == Some(&'&') => {
                chars.next();
                if !cur.trim().is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            None if ch == '|' => {
                if chars.peek() == Some(&'|') {
                    chars.next();
                }
                if !cur.trim().is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            None => cur.push(ch),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur);
    }
    out
}

/// Extracts an OpenSSL package version ONLY from an actual package-manager install/upgrade
/// command (`apt-get install`, `apk add`, `dnf install`, etc.), never from `echo`/`printf` or
/// dry-run/simulation invocations (`apt-get -s`, `--simulate`, `--dry-run`, `--download-only`).
fn extract_openssl_from_command_tokens(tokens: &[String]) -> Option<String> {
    let cmd = unquote_env_value(tokens.first()?);
    let base_cmd = cmd.rsplit('/').next().unwrap_or(&cmd).to_ascii_lowercase();
    let is_pkg_mgr = matches!(
        base_cmd.as_str(),
        "apt" | "apt-get" | "apk" | "dnf" | "yum" | "microdnf" | "tdnf" | "zypper" | "pacman"
    );
    if !is_pkg_mgr {
        return None;
    }

    let args = &tokens[1..];
    // Reject simulation / dry-run / download-only invocations before extracting any package pin.
    for raw in args {
        let tok = unquote_env_value(raw);
        let lower = tok.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "--simulate"
                | "--dry-run"
                | "--just-print"
                | "--recon"
                | "--no-act"
                | "--assumeno"
                | "--download-only"
                | "--downloadonly"
                | "--print-uris"
                | "--print"
        ) {
            return None;
        }
        let is_short_cluster = tok.starts_with('-')
            && !tok.starts_with("--")
            && tok.len() > 1
            && tok[1..].bytes().all(|b| b.is_ascii_alphabetic());
        if is_short_cluster {
            let flags = &tok[1..];
            let is_dry_run_short = match base_cmd.as_str() {
                "apt" | "apt-get" => flags.contains('s') || flags.contains('d'),
                "apk" => flags.contains('s'),
                "zypper" => flags.contains('D'),
                "pacman" => flags
                    .chars()
                    .any(|c| matches!(c, 's' | 'p' | 'w' | 'i' | 'l' | 'g' | 'c')),
                _ => false,
            };
            if is_dry_run_short {
                return None;
            }
        }
    }

    let mut saw_install_action = false;
    for raw in args {
        let tok = unquote_env_value(raw);
        let lower = tok.to_ascii_lowercase();
        if !saw_install_action {
            let is_install = match base_cmd.as_str() {
                "apt" | "apt-get" => matches!(
                    lower.as_str(),
                    "install" | "upgrade" | "dist-upgrade" | "full-upgrade" | "reinstall"
                ),
                "apk" => matches!(lower.as_str(), "add" | "upgrade" | "fix"),
                "dnf" | "yum" | "microdnf" | "tdnf" => matches!(
                    lower.as_str(),
                    "install" | "upgrade" | "update" | "reinstall" | "distro-sync"
                ),
                "zypper" => matches!(
                    lower.as_str(),
                    "install" | "in" | "update" | "up" | "dup" | "dist-upgrade"
                ),
                "pacman" => {
                    tok.starts_with('-')
                        && !tok.starts_with("--")
                        && (tok.contains('S') || tok.contains('U'))
                }
                _ => false,
            };
            if is_install {
                saw_install_action = true;
            }
            continue;
        }
        if lower.starts_with('-') {
            continue;
        }
        for marker in ["openssl=", "libssl3=", "libssl3t64="] {
            if let Some(after) = lower.strip_prefix(marker) {
                let raw_after = &tok[marker.len()..];
                let ver: String = raw_after
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+' | '_'))
                    .collect();
                if !ver.is_empty() && after.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
                    return Some(ver);
                }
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

    #[test]
    fn parses_multistage_jvm_dockerfile_and_arg_substitution() {
        let df = r#"
ARG JDK_TAG=21-jre
FROM maven:3-eclipse-temurin-27 AS builder
ENV JAVA_TOOL_OPTIONS="-Djdk.tls.namedGroups=secp256r1"
RUN mvn package

FROM eclipse-temurin:${JDK_TAG} AS runtime
ARG TLS_GROUPS=secp256r1,x25519
ENV JAVA_TOOL_OPTIONS="-Xmx512m -Djdk.tls.namedGroups=${TLS_GROUPS}"
ENTRYPOINT ["java", "-Djdk.tls.namedGroups=secp256r1,x25519", "-jar", "/app.jar"]
"#;
        let mut store = FactStore::default();
        extract(
            "Dockerfile",
            df.as_bytes(),
            FileKind::Dockerfile,
            &mut store,
        );

        let jdks: Vec<_> = store
            .runtimes
            .iter()
            .filter(|r| r.kind == RuntimeKind::JdkRuntime)
            .collect();
        assert_eq!(jdks.len(), 2, "{jdks:?}");

        let builder = jdks.iter().find(|r| r.stage_index == 1).unwrap();
        assert_eq!(builder.version_raw, "27");
        assert_eq!(builder.confidence, RuntimeConfidence::InferredFromBaseImage);
        assert!(!builder.is_final_stage);

        let runner = jdks.iter().find(|r| r.stage_index == 2).unwrap();
        assert_eq!(runner.version_raw, "21");
        assert_eq!(runner.confidence, RuntimeConfidence::Exact);
        assert!(runner.is_final_stage);

        // Only final-stage `-Djdk.tls.namedGroups=` pins emit JSSE KEX CryptoFacts (ENV + ENTRYPOINT).
        assert_eq!(store.cryptos.len(), 2, "{:?}", store.cryptos);
        for fact in &store.cryptos {
            assert_eq!(fact.language, crate::model::Language::Java);
            assert_eq!(fact.library, "javax.net.ssl");
            assert_eq!(fact.purpose, crate::model::CryptoPurpose::KeyExchange);
            assert!(fact.is_explicit_pin);
            assert_eq!(fact.algorithm, "secp256r1,x25519");
            assert_eq!(fact.kex_owner(), crate::model::KexOwner::Jsse);
        }
    }

    #[test]
    fn flags_dockerfile_jsse_hybrid_kyber_draft_group_pin_as_obsolete_draft() {
        let df = r#"
FROM eclipse-temurin:21-jre
ENV JAVA_TOOL_OPTIONS="-Djdk.tls.namedGroups=X25519MLKEM768,x25519"
ENTRYPOINT ["java", "-Djdk.tls.namedGroups=X25519Kyber768Draft00,x25519", "-jar", "/app.jar"]
"#;
        let mut store = FactStore::default();
        extract(
            "Dockerfile",
            df.as_bytes(),
            FileKind::Dockerfile,
            &mut store,
        );

        assert_eq!(store.cryptos.len(), 2, "{:?}", store.cryptos);
        let drafts: Vec<_> = store
            .cryptos
            .iter()
            .filter(|c| c.is_obsolete_draft)
            .collect();
        assert_eq!(drafts.len(), 1, "{drafts:?}");
        assert_eq!(drafts[0].api_symbol, "ENTRYPOINT (-Djdk.tls.namedGroups)");
        assert_eq!(drafts[0].algorithm, "X25519Kyber768Draft00,x25519");
    }

    #[test]
    fn recognizes_jvm_base_images_prerelease_tags_and_env_cmd_variants() {
        let df_gradle = r#"
FROM gradle:8.10-jdk21-alpine AS build
FROM amazoncorretto:27-al2023
ENV JAVA_OPTS="-Djdk.tls.namedGroups=secp256r1"
ENV JAVA_OPTS="-Xmx256m"
ENV JDK_JAVA_OPTIONS -Djdk.tls.namedGroups=secp384r1
CMD java -Djdk.tls.namedGroups=x25519 -jar app.jar
"#;
        let mut store = FactStore::default();
        extract(
            "Dockerfile",
            df_gradle.as_bytes(),
            FileKind::Dockerfile,
            &mut store,
        );
        let jdks: Vec<_> = store
            .runtimes
            .iter()
            .filter(|r| r.kind == RuntimeKind::JdkRuntime)
            .collect();
        assert_eq!(jdks.len(), 2);
        assert_eq!(jdks[0].version_raw, "21");
        assert!(!jdks[0].is_final_stage);
        assert_eq!(jdks[1].version_raw, "27");
        assert_eq!(jdks[1].confidence, RuntimeConfidence::Exact);
        assert!(jdks[1].is_final_stage);

        // Overwritten JAVA_OPTS cleared; JDK_JAVA_OPTIONS + CMD remain.
        let algs: Vec<&str> = store.cryptos.iter().map(|c| c.algorithm.as_str()).collect();
        assert!(algs.contains(&"secp384r1"), "{algs:?}");
        assert!(algs.contains(&"x25519"), "{algs:?}");
        assert!(!algs.contains(&"secp256r1"), "{algs:?}");

        // Pre-release and floating tags preserve their tag so runtime_pin resolves Unknown.
        let df_ea = "FROM eclipse-temurin:27-ea-jre\n";
        let mut s_ea = FactStore::default();
        extract(
            "Dockerfile",
            df_ea.as_bytes(),
            FileKind::Dockerfile,
            &mut s_ea,
        );
        let jdk_ea = s_ea
            .runtimes
            .iter()
            .find(|r| r.kind == RuntimeKind::JdkRuntime)
            .unwrap();
        assert_eq!(jdk_ea.version_raw, "27-ea-jre");

        let df_latest = "FROM openjdk:latest\n";
        let mut s_latest = FactStore::default();
        extract(
            "Dockerfile",
            df_latest.as_bytes(),
            FileKind::Dockerfile,
            &mut s_latest,
        );
        let jdk_latest = s_latest
            .runtimes
            .iter()
            .find(|r| r.kind == RuntimeKind::JdkRuntime)
            .unwrap();
        assert_eq!(jdk_latest.version_raw, "latest");
    }

    #[test]
    fn hardens_dockerfile_arg_scoping_digests_ga_tags_stage_inheritance_and_cmd_semantics() {
        // 1. Stage-local ARG must NOT override global ARG for later FROM instructions.
        let df_arg_scope = r#"
ARG JDK_TAG=21-jre
FROM maven:3-eclipse-temurin-27 AS builder
ARG JDK_TAG=27-jre
FROM eclipse-temurin:${JDK_TAG} AS runtime
"#;
        let mut s = FactStore::default();
        extract(
            "Dockerfile",
            df_arg_scope.as_bytes(),
            FileKind::Dockerfile,
            &mut s,
        );
        let final_jdk = s
            .runtimes
            .iter()
            .find(|r| r.kind == RuntimeKind::JdkRuntime && r.is_final_stage)
            .unwrap();
        assert_eq!(final_jdk.version_raw, "21");

        // 2. Digest-pinned and preview/unrecognized tags must never confirm Exact JDK 27.
        for img in [
            "eclipse-temurin:27-jre@sha256:0123456789abcdef",
            "eclipse-temurin:27-preview-jdk",
            "eclipse-temurin:27-custombuild",
        ] {
            let df = format!("FROM {img}\n");
            let mut st = FactStore::default();
            extract("Dockerfile", df.as_bytes(), FileKind::Dockerfile, &mut st);
            let jdk = st
                .runtimes
                .iter()
                .find(|r| r.kind == RuntimeKind::JdkRuntime)
                .expect(img);
            assert_ne!(jdk.confidence, RuntimeConfidence::Exact, "{img}");
            assert_ne!(jdk.version_raw, "27", "{img}");
        }

        // 3. Stage inheritance (`FROM base AS runtime`) preserves JDK and ENV pins.
        let df_inherit = r#"
FROM eclipse-temurin:21-jre AS base
ENV JAVA_TOOL_OPTIONS=-Xmx256m\ -Djdk.tls.namedGroups=secp256r1
ENV java_tool_options=-Xmx128m
FROM base AS runtime
"#;
        let mut s_inh = FactStore::default();
        extract(
            "Dockerfile",
            df_inherit.as_bytes(),
            FileKind::Dockerfile,
            &mut s_inh,
        );
        assert!(
            s_inh
                .runtimes
                .iter()
                .any(|r| r.kind == RuntimeKind::JdkRuntime
                    && r.is_final_stage
                    && r.version_raw == "21")
        );
        assert_eq!(s_inh.cryptos.len(), 1, "{:?}", s_inh.cryptos);
        assert_eq!(s_inh.cryptos[0].algorithm, "secp256r1");

        // 4. Exec-form ENTRYPOINT does not expand ARGs; args after -jar are app args;
        //    empty `-Djdk.tls.namedGroups=` clears earlier pin; shell ENTRYPOINT drops CMD.
        let df_exec = r#"
FROM eclipse-temurin:27-jre
ARG GROUPS=x25519
ENTRYPOINT ["java", "-Djdk.tls.namedGroups=$GROUPS", "-jar", "app.jar", "-Djdk.tls.namedGroups=secp256r1"]
"#;
        let mut s_exec = FactStore::default();
        extract(
            "Dockerfile",
            df_exec.as_bytes(),
            FileKind::Dockerfile,
            &mut s_exec,
        );
        assert_eq!(s_exec.cryptos.len(), 1);
        assert_eq!(s_exec.cryptos[0].algorithm, "$GROUPS");

        let df_clear = r#"
FROM eclipse-temurin:27-jre
ENV JAVA_TOOL_OPTIONS="-Djdk.tls.namedGroups=x25519 -Djdk.tls.namedGroups="
ENTRYPOINT java -jar /app.jar
CMD ["-Djdk.tls.namedGroups=secp256r1"]
"#;
        let mut s_clear = FactStore::default();
        extract(
            "Dockerfile",
            df_clear.as_bytes(),
            FileKind::Dockerfile,
            &mut s_clear,
        );
        assert!(s_clear.cryptos.is_empty(), "{:?}", s_clear.cryptos);

        // 5. Delta regressions: linear lineage (no quadratic hint copying), inherited stage ARG,
        //    same-stage CMD before ENTRYPOINT, escaped `\$VAR` in ENV, `--source`, and `@argfile`.
        let df_delta = r#"
FROM eclipse-temurin:27-jre AS s1
ARG DEBUG=tlsmlkem=0
RUN apt-get install -y openssl=3.5.0-1

FROM s1 AS s2
RUN apt-get install -y openssl=3.5.1-1

FROM s2 AS s3
ENV GODEBUG=$DEBUG
CMD ["-Djdk.tls.namedGroups=x25519", "-jar", "app.jar"]
ENTRYPOINT ["java"]
"#;
        let mut s_delta = FactStore::default();
        extract(
            "Dockerfile",
            df_delta.as_bytes(),
            FileKind::Dockerfile,
            &mut s_delta,
        );
        // Exactly 2 OpenSSL hints (1 from s1 + 1 from s2), both marked final-stage, zero duplicates.
        let ossl_hints: Vec<&RuntimeFact> = s_delta
            .runtimes
            .iter()
            .filter(|r| r.kind == RuntimeKind::OpenSslHint)
            .collect();
        assert_eq!(ossl_hints.len(), 2, "{ossl_hints:?}");
        assert!(ossl_hints.iter().all(|h| h.is_final_stage));
        // Inherited ARG DEBUG=tlsmlkem=0 propagated through s1 -> s2 -> s3.
        assert!(
            s_delta
                .runtimes
                .iter()
                .any(|r| { r.kind == RuntimeKind::GoDebugDisableMlKem && r.is_final_stage })
        );
        // Same-stage CMD before ENTRYPOINT ["java"] is preserved.
        assert_eq!(s_delta.cryptos.len(), 1, "{:?}", s_delta.cryptos);
        assert_eq!(s_delta.cryptos[0].algorithm, "x25519");

        // Escaped `\$DEBUG` stays literal (does not disable ML-KEM).
        let df_esc = r#"
FROM golang:1.24
ARG DEBUG=tlsmlkem=0
ENV GODEBUG="\$DEBUG"
"#;
        let mut s_esc = FactStore::default();
        extract(
            "Dockerfile",
            df_esc.as_bytes(),
            FileKind::Dockerfile,
            &mut s_esc,
        );
        assert!(
            !s_esc
                .runtimes
                .iter()
                .any(|r| r.kind == RuntimeKind::GoDebugDisableMlKem)
        );

        // `java --source 21` and `java @jvm.options` do not prematurely terminate JVM flag scanning.
        let df_flags = r#"
FROM eclipse-temurin:27-jre
ENTRYPOINT ["java", "--source", "21", "@jvm.options", "-Djdk.tls.namedGroups=secp256r1", "App.java"]
"#;
        let mut s_flags = FactStore::default();
        extract(
            "Dockerfile",
            df_flags.as_bytes(),
            FileKind::Dockerfile,
            &mut s_flags,
        );
        assert_eq!(s_flags.cryptos.len(), 1, "{:?}", s_flags.cryptos);
        assert_eq!(s_flags.cryptos[0].algorithm, "secp256r1");
    }

    #[test]
    fn parses_dotnet_dockerfile_stages_base_image_openssl_and_hint_override() {
        use crate::compat::CompatDb;
        use crate::engines::runtime_pin;
        use crate::engines::scope::ServiceScopeResolver;
        use crate::model::{ReadinessStatus, TargetDsa};

        let db = CompatDb::load_embedded().unwrap();
        let scope = ServiceScopeResolver::new(&[]).unwrap();

        let eval_dotnet_tls = |df: &str| {
            let mut store = FactStore::default();
            extract(
                "Dockerfile",
                df.as_bytes(),
                FileKind::Dockerfile,
                &mut store,
            );
            store.cryptos.push(CryptoFact {
                language: Language::CSharp,
                library: "System.Net.Security".to_string(),
                api_symbol: "SslStream".to_string(),
                algorithm: "default".to_string(),
                purpose: CryptoPurpose::KeyExchange,
                is_explicit_pin: false,
                is_obsolete_draft: false,
                enclosing_symbol: Some("Acme.Tls.Connect".to_string()),
                span: SourceSpan::new("Program.cs", 10, 10, 1, 20),
            });
            let out = runtime_pin::evaluate(&store, TargetDsa::MlDsa65, &scope, &db);
            (store, out)
        };

        // 1. Multi-stage with verified Ubuntu 26.04 tag (`10.0-resolute`):
        //    builder sdk is non-final, final aspnet is Exact, OpenSSL resolves 3.5 (Compatible).
        let (store_modern, out_modern) = eval_dotnet_tls(
            r#"
ARG DOTNET_TAG=10.0-resolute
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
RUN apt-get install -y openssl=3.0.11

FROM mcr.microsoft.com/dotnet/aspnet:${DOTNET_TAG} AS final
"#,
        );
        let sdk_rt = store_modern
            .runtimes
            .iter()
            .find(|r| r.kind == RuntimeKind::DotNetRuntime && r.name.contains("/sdk:"))
            .expect("builder sdk DotNetRuntime");
        assert!(!sdk_rt.is_final_stage);
        assert_eq!(sdk_rt.version_raw, "10.0");
        assert_eq!(sdk_rt.confidence, RuntimeConfidence::InferredFromBaseImage);

        let final_rt = store_modern
            .runtimes
            .iter()
            .find(|r| r.kind == RuntimeKind::DotNetRuntime && r.is_final_stage)
            .expect("final aspnet DotNetRuntime");
        assert_eq!(final_rt.version_raw, "10.0");
        assert_eq!(final_rt.confidence, RuntimeConfidence::Exact);
        assert!(out_modern.findings.is_empty(), "{:?}", out_modern.findings);
        assert!(
            out_modern
                .assets
                .iter()
                .any(|a| a.readiness == ReadinessStatus::ReadyByDefault)
        );

        // 2. Verified Ubuntu 24.04 tag (`10.0-noble`): DotNetRuntime(Exact) + Legacy OpenSSL 3.0 -> LPQC004.
        let (store_legacy, out_legacy) =
            eval_dotnet_tls("FROM mcr.microsoft.com/dotnet/aspnet:10.0-noble\n");
        let legacy_rt = store_legacy
            .runtimes
            .iter()
            .find(|r| r.kind == RuntimeKind::DotNetRuntime && r.is_final_stage)
            .expect("final aspnet 10.0-noble");
        assert_eq!(legacy_rt.version_raw, "10.0");
        assert_eq!(legacy_rt.confidence, RuntimeConfidence::Exact);
        assert!(out_legacy.findings.iter().any(|f| f.rule == "LPQC004"));

        // 3. Explicit `openssl` (or `libssl3t64`) install hint overrides base-images.toml.
        let (_, out_hint_override) = eval_dotnet_tls(
            r#"
FROM mcr.microsoft.com/dotnet/aspnet:10.0-noble
RUN apt-get update && apt-get install -y openssl=3.5.0-1
"#,
        );
        assert!(
            out_hint_override.findings.is_empty(),
            "{:?}",
            out_hint_override.findings
        );
        assert!(
            out_hint_override
                .assets
                .iter()
                .any(|a| a.readiness == ReadinessStatus::ReadyByDefault)
        );

        let (_, out_libssl_override) = eval_dotnet_tls(
            r#"
FROM mcr.microsoft.com/dotnet/aspnet:10.0-noble
RUN apt-get update && apt-get install -y libssl3t64=3.5.0-1
"#,
        );
        assert!(
            out_libssl_override.findings.is_empty(),
            "{:?}",
            out_libssl_override.findings
        );

        // 4. Unverified tags (patch tags, unmapped major, floating alpine, runtime/runtime-deps)
        //    resolve OpenSSL as Unknown -> LPQC006. `aspnet`/`runtime` GA tags are Exact, whereas
        //    `runtime-deps` only ships native OS dependencies (never Exact .NET runtime).
        for (unverified, expected_conf) in [
            (
                "FROM mcr.microsoft.com/dotnet/aspnet:10.0.1\n",
                RuntimeConfidence::Exact,
            ),
            (
                "FROM mcr.microsoft.com/dotnet/aspnet:9.0\n",
                RuntimeConfidence::Exact,
            ),
            (
                "FROM mcr.microsoft.com/dotnet/aspnet:10.0-alpine\n",
                RuntimeConfidence::Exact,
            ),
            (
                "FROM mcr.microsoft.com/dotnet/runtime:10.0\n",
                RuntimeConfidence::Exact,
            ),
            (
                "FROM mcr.microsoft.com/dotnet/runtime-deps:10.0-noble\n",
                RuntimeConfidence::InferredFromBaseImage,
            ),
        ] {
            let (st, out) = eval_dotnet_tls(unverified);
            assert!(
                st.runtimes
                    .iter()
                    .any(|r| r.kind == RuntimeKind::DotNetRuntime
                        && r.is_final_stage
                        && r.confidence == expected_conf),
                "expected {expected_conf:?} DotNetRuntime for {unverified}"
            );
            assert!(
                out.findings.iter().any(|f| f.rule == "LPQC006"),
                "expected LPQC006 (Unknown OpenSSL) for {unverified}, got {:?}",
                out.findings
            );
        }

        // 5. Digest-pinned images never confirm OpenSSL from the ignored tag (Unknown -> LPQC006),
        //    non-install `RUN echo libssl3t64=3.5.0` does not fake an OpenSslHint, and a descendant
        //    stage upgrading libssl3t64=3.5.0 overrides an ancestor stage's 3.0.x install.
        let (_, out_digest) =
            eval_dotnet_tls("FROM mcr.microsoft.com/dotnet/aspnet:11.0@sha256:abcdef0123456789\n");
        assert!(
            out_digest.findings.iter().any(|f| f.rule == "LPQC006"),
            "digest-pinned image must not trust tag for OpenSSL: {:?}",
            out_digest.findings
        );

        let (_, out_echo) = eval_dotnet_tls(
            "FROM mcr.microsoft.com/dotnet/aspnet:10.0-noble\nRUN echo libssl3t64=3.5.0-1\n",
        );
        assert!(
            out_echo.findings.iter().any(|f| f.rule == "LPQC004"),
            "RUN echo must not override base OpenSSL 3.0: {:?}",
            out_echo.findings
        );

        let (_, out_descendant) = eval_dotnet_tls(
            r#"
FROM mcr.microsoft.com/dotnet/aspnet:10.0-noble AS base
RUN apt-get install -y libssl3t64=3.0.13-1

FROM base AS final
RUN apt-get install -y libssl3t64=3.5.0-1
"#,
        );
        assert!(
            out_descendant.findings.is_empty(),
            "descendant stage OpenSSL 3.5 upgrade must beat ancestor 3.0 hint: {:?}",
            out_descendant.findings
        );

        // 5b. Simulated/dry-run `apt-get -s` / `--simulate` / `--dry-run` never confirm OpenSSL,
        //     while exec-form `RUN ["sh", "-c", "apt-get install -y libssl3t64=3.5.0-1"]` does.
        let (_, out_sim) = eval_dotnet_tls(
            r#"
FROM mcr.microsoft.com/dotnet/aspnet:10.0-noble
RUN apt-get install -y libssl3t64=3.0.13-1
RUN apt-get -s install libssl3t64=3.5.0-1
RUN apt-get --simulate install -y libssl3t64=3.5.0-1
"#,
        );
        assert!(
            out_sim.findings.iter().any(|f| f.rule == "LPQC004"),
            "simulated apt-get install must not override real 3.0 install: {:?}",
            out_sim.findings
        );

        let (_, out_sh_c) = eval_dotnet_tls(
            r#"
FROM mcr.microsoft.com/dotnet/aspnet:10.0-noble
RUN ["sh", "-c", "apt-get update && apt-get install -y libssl3t64=3.5.0-1"]
"#,
        );
        assert!(
            out_sh_c.findings.is_empty(),
            "exec-form sh -c install must confirm OpenSSL 3.5: {:?}",
            out_sh_c.findings
        );

        // 6. Digest-pinned and prerelease tags never get `RuntimeConfidence::Exact`.
        for non_exact in [
            "FROM mcr.microsoft.com/dotnet/aspnet:10.0-resolute@sha256:abcdef0123456789\n",
            "FROM mcr.microsoft.com/dotnet/aspnet:10.0-preview\n",
            "FROM mcr.microsoft.com/dotnet/aspnet:latest\n",
        ] {
            let mut st = FactStore::default();
            extract(
                "Dockerfile",
                non_exact.as_bytes(),
                FileKind::Dockerfile,
                &mut st,
            );
            let rt = st
                .runtimes
                .iter()
                .find(|r| r.kind == RuntimeKind::DotNetRuntime && r.is_final_stage)
                .expect("DotNetRuntime present");
            assert_eq!(
                rt.confidence,
                RuntimeConfidence::InferredFromBaseImage,
                "expected InferredFromBaseImage for {non_exact}"
            );
        }
    }
}
