use std::collections::HashMap;

use crate::model::{
    DiagnosticKind, FactStore, RuntimeConfidence, RuntimeFact, RuntimeKind, ScanDiagnostic,
    SourceSpan,
};
use crate::walker::FileKind;

pub fn extract(rel_path: &str, bytes: &[u8], kind: FileKind, store: &mut FactStore) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        store.diagnostics.push(ScanDiagnostic {
            path: rel_path.to_string(),
            extractor: "runtime".to_string(),
            kind: DiagnosticKind::UnsupportedEncoding,
            message: "manifest is not valid UTF-8".to_string(),
        });
        return;
    };

    if kind == FileKind::Dockerfile {
        parse_dockerfile(rel_path, text, store);
        return;
    }

    let file_name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    let lower = file_name.to_ascii_lowercase();

    match file_name {
        "go.mod" => parse_go_mod(rel_path, text, store),
        "package.json" => parse_package_json(rel_path, text, store),
        "package-lock.json" => parse_package_lock_json(rel_path, text, store),
        "pnpm-lock.yaml" => parse_pnpm_lock_yaml(rel_path, text, store),
        "pyproject.toml" => parse_pyproject_toml(rel_path, text, store),
        "Cargo.toml" => parse_cargo_toml(rel_path, text, store),
        _ if lower.starts_with("requirements") && lower.ends_with(".txt") => {
            parse_requirements_txt(rel_path, text, store)
        }
        _ => {}
    }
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

fn parse_go_mod(rel_path: &str, text: &str, store: &mut FactStore) {
    let mut in_require_block = false;
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let line = raw_line.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }

        if line == ")" {
            in_require_block = false;
            continue;
        }
        if line.starts_with("require (") || line == "require(" {
            in_require_block = true;
            continue;
        }

        if let Some(ver) = line.strip_prefix("go ") {
            let ver_trimmed = ver.trim();
            if !ver_trimmed.is_empty() {
                store.runtimes.push(RuntimeFact {
                    kind: RuntimeKind::GoToolchain,
                    name: "go".to_string(),
                    version_raw: ver_trimmed.to_string(),
                    confidence: RuntimeConfidence::Exact,
                    is_final_stage: true,
                    stage_index: 0,
                    span: SourceSpan::new(rel_path, line_no, line_no, 1, raw_line.len() as u32),
                });
            }
            continue;
        }

        let req_target = if in_require_block {
            Some(line)
        } else {
            line.strip_prefix("require ").map(str::trim)
        };

        if let Some(req) = req_target {
            let mut parts = req.split_whitespace();
            if let (Some(module_path), Some(version)) = (parts.next(), parts.next())
                && is_tracked_go_module(module_path)
            {
                let canonical_name = canonical_go_pkg_name(module_path);
                store.runtimes.push(RuntimeFact {
                    kind: RuntimeKind::PackageDependency,
                    name: canonical_name,
                    version_raw: version.to_string(),
                    confidence: RuntimeConfidence::Exact,
                    is_final_stage: true,
                    stage_index: 0,
                    span: SourceSpan::new(rel_path, line_no, line_no, 1, raw_line.len() as u32),
                });
            }
        }
    }
}

fn is_tracked_go_module(module_path: &str) -> bool {
    module_path.starts_with("github.com/golang-jwt/jwt") || module_path == "golang.org/x/crypto"
}

fn canonical_go_pkg_name(module_path: &str) -> String {
    if module_path.starts_with("github.com/golang-jwt/jwt") {
        "golang-jwt".to_string()
    } else {
        module_path.to_string()
    }
}

fn is_tracked_js_package(name: &str) -> bool {
    matches!(name, "jsonwebtoken" | "jose" | "drizzle-orm")
}

fn confidence_from_npm_specifier(spec: &str) -> RuntimeConfidence {
    let trimmed = spec.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('^')
        || trimmed.starts_with('~')
        || trimmed.starts_with('>')
        || trimmed.starts_with('<')
        || trimmed.contains('*')
        || trimmed.eq_ignore_ascii_case("latest")
    {
        RuntimeConfidence::Unknown
    } else {
        RuntimeConfidence::Exact
    }
}

fn find_line_of_needle(text: &str, needle: &str) -> u32 {
    for (idx, line) in text.lines().enumerate() {
        if line.contains(needle) {
            return (idx + 1) as u32;
        }
    }
    1
}

fn parse_package_json(rel_path: &str, text: &str, store: &mut FactStore) {
    let val: serde_json::Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(err) => {
            store.diagnostics.push(ScanDiagnostic {
                path: rel_path.to_string(),
                extractor: "runtime".to_string(),
                kind: DiagnosticKind::ParseError,
                message: format!("invalid package.json: {err}"),
            });
            return;
        }
    };

    if let Some(node_ver) = val
        .get("engines")
        .and_then(|e| e.get("node"))
        .and_then(|v| v.as_str())
    {
        let line = find_line_of_needle(text, "\"node\"");
        store.runtimes.push(RuntimeFact {
            kind: RuntimeKind::NodeRuntime,
            name: "node".to_string(),
            version_raw: node_ver.to_string(),
            confidence: confidence_from_npm_specifier(node_ver),
            is_final_stage: true,
            stage_index: 0,
            span: SourceSpan::new(rel_path, line, line, 1, 1),
        });
    }

    for section in ["dependencies", "devDependencies"] {
        if let Some(obj) = val.get(section).and_then(|v| v.as_object()) {
            for (pkg, ver_val) in obj {
                if is_tracked_js_package(pkg)
                    && let Some(ver) = ver_val.as_str()
                {
                    let needle = format!("\"{pkg}\"");
                    let line = find_line_of_needle(text, &needle);
                    store.runtimes.push(RuntimeFact {
                        kind: RuntimeKind::PackageDependency,
                        name: pkg.clone(),
                        version_raw: ver.to_string(),
                        confidence: confidence_from_npm_specifier(ver),
                        is_final_stage: true,
                        stage_index: 0,
                        span: SourceSpan::new(rel_path, line, line, 1, 1),
                    });
                }
            }
        }
    }
}

fn parse_package_lock_json(rel_path: &str, text: &str, store: &mut FactStore) {
    let val: serde_json::Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(err) => {
            store.diagnostics.push(ScanDiagnostic {
                path: rel_path.to_string(),
                extractor: "runtime".to_string(),
                kind: DiagnosticKind::ParseError,
                message: format!("invalid package-lock.json: {err}"),
            });
            return;
        }
    };

    // Lockfile v2 / v3: `packages["node_modules/<pkg>"]`
    if let Some(packages) = val.get("packages").and_then(|v| v.as_object()) {
        for (pkg_path, info) in packages {
            let pkg_name = pkg_path.strip_prefix("node_modules/").unwrap_or(pkg_path);
            if is_tracked_js_package(pkg_name)
                && let Some(ver) = info.get("version").and_then(|v| v.as_str())
            {
                let needle = format!("\"{pkg_path}\"");
                let line = find_line_of_needle(text, &needle);
                store.runtimes.push(RuntimeFact {
                    kind: RuntimeKind::PackageDependency,
                    name: pkg_name.to_string(),
                    version_raw: ver.to_string(),
                    confidence: RuntimeConfidence::Exact,
                    is_final_stage: true,
                    stage_index: 0,
                    span: SourceSpan::new(rel_path, line, line, 1, 1),
                });
            }
        }
    }

    // Lockfile v1 fallback: `dependencies["<pkg>"]`
    if store.runtimes.iter().all(|r| r.span.path != rel_path)
        && let Some(deps) = val.get("dependencies").and_then(|v| v.as_object())
    {
        for (pkg, info) in deps {
            if is_tracked_js_package(pkg)
                && let Some(ver) = info.get("version").and_then(|v| v.as_str())
            {
                let needle = format!("\"{pkg}\"");
                let line = find_line_of_needle(text, &needle);
                store.runtimes.push(RuntimeFact {
                    kind: RuntimeKind::PackageDependency,
                    name: pkg.clone(),
                    version_raw: ver.to_string(),
                    confidence: RuntimeConfidence::Exact,
                    is_final_stage: true,
                    stage_index: 0,
                    span: SourceSpan::new(rel_path, line, line, 1, 1),
                });
            }
        }
    }
}

fn parse_pnpm_lock_yaml(rel_path: &str, text: &str, store: &mut FactStore) {
    // Lightweight structured parser without deprecated YAML dependencies.
    let mut current_pkg: Option<&'static str> = None;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        // Case 1: `/jsonwebtoken@9.0.2:` or `jsonwebtoken@9.0.2:` under packages
        let key_clean = trimmed
            .trim_end_matches(':')
            .trim_matches('\'')
            .trim_matches('"')
            .trim_start_matches('/');
        if let Some((pkg_part, rest)) = key_clean.split_once('@')
            && is_tracked_js_package(pkg_part)
        {
            let ver = rest.split('(').next().unwrap_or(rest).trim();
            if !ver.is_empty() && ver.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                store.runtimes.push(RuntimeFact {
                    kind: RuntimeKind::PackageDependency,
                    name: pkg_part.to_string(),
                    version_raw: ver.to_string(),
                    confidence: RuntimeConfidence::Exact,
                    is_final_stage: true,
                    stage_index: 0,
                    span: SourceSpan::new(rel_path, line_no, line_no, 1, raw_line.len() as u32),
                });
            }
        }

        // Case 2: importers dependency entry (`jsonwebtoken:` followed by `version: 9.0.2`)
        if let Some(pkg_key) = trimmed.strip_suffix(':') {
            let unquoted = pkg_key.trim_matches('\'').trim_matches('"');
            current_pkg = match unquoted {
                "jsonwebtoken" => Some("jsonwebtoken"),
                "jose" => Some("jose"),
                "drizzle-orm" => Some("drizzle-orm"),
                _ => None,
            };
            continue;
        }

        if let Some(pkg) = current_pkg
            && let Some(ver_raw) = trimmed.strip_prefix("version:")
        {
            let ver = ver_raw
                .trim()
                .trim_matches('\'')
                .trim_matches('"')
                .split('(')
                .next()
                .unwrap_or("")
                .trim();
            if !ver.is_empty() {
                store.runtimes.push(RuntimeFact {
                    kind: RuntimeKind::PackageDependency,
                    name: pkg.to_string(),
                    version_raw: ver.to_string(),
                    confidence: RuntimeConfidence::Exact,
                    is_final_stage: true,
                    stage_index: 0,
                    span: SourceSpan::new(rel_path, line_no, line_no, 1, raw_line.len() as u32),
                });
            }
            current_pkg = None;
        }
    }
}

fn is_tracked_python_package(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    match lower.as_str() {
        "pyjwt" => Some("PyJWT"),
        "cryptography" => Some("cryptography"),
        "pycryptodome" | "pycryptodomex" => Some("pycryptodome"),
        _ => None,
    }
}

fn parse_pyproject_toml(rel_path: &str, text: &str, store: &mut FactStore) {
    let val: toml::Value = match toml::from_str(text) {
        Ok(v) => v,
        Err(err) => {
            store.diagnostics.push(ScanDiagnostic {
                path: rel_path.to_string(),
                extractor: "runtime".to_string(),
                kind: DiagnosticKind::ParseError,
                message: format!("invalid pyproject.toml: {err}"),
            });
            return;
        }
    };

    if let Some(py_req) = val
        .get("project")
        .and_then(|p| p.get("requires-python"))
        .and_then(|v| v.as_str())
    {
        let line = find_line_of_needle(text, "requires-python");
        store.runtimes.push(RuntimeFact {
            kind: RuntimeKind::PythonRuntime,
            name: "python".to_string(),
            version_raw: py_req.to_string(),
            confidence: RuntimeConfidence::Exact,
            is_final_stage: true,
            stage_index: 0,
            span: SourceSpan::new(rel_path, line, line, 1, 1),
        });
    }

    if let Some(deps) = val
        .get("project")
        .and_then(|p| p.get("dependencies"))
        .and_then(|v| v.as_array())
    {
        for dep in deps {
            if let Some(spec) = dep.as_str()
                && let Some((pkg, ver, conf)) = parse_pip_requirement_spec(spec)
            {
                let needle = spec.split(['=', '>', '<', '~', '[']).next().unwrap_or(spec);
                let line = find_line_of_needle(text, needle);
                store.runtimes.push(RuntimeFact {
                    kind: RuntimeKind::PackageDependency,
                    name: pkg.to_string(),
                    version_raw: ver,
                    confidence: conf,
                    is_final_stage: true,
                    stage_index: 0,
                    span: SourceSpan::new(rel_path, line, line, 1, 1),
                });
            }
        }
    }

    if let Some(poetry_deps) = val
        .get("tool")
        .and_then(|t| t.get("poetry"))
        .and_then(|p| p.get("dependencies"))
        .and_then(|v| v.as_table())
    {
        for (name, v) in poetry_deps {
            if let Some(canonical) = is_tracked_python_package(name) {
                let ver_raw = match v {
                    toml::Value::String(s) => s.clone(),
                    toml::Value::Table(t) => t
                        .get("version")
                        .and_then(|sv| sv.as_str())
                        .unwrap_or("*")
                        .to_string(),
                    _ => "*".to_string(),
                };
                let line = find_line_of_needle(text, name);
                store.runtimes.push(RuntimeFact {
                    kind: RuntimeKind::PackageDependency,
                    name: canonical.to_string(),
                    version_raw: ver_raw.clone(),
                    confidence: if ver_raw.starts_with('^') || ver_raw == "*" {
                        RuntimeConfidence::Unknown
                    } else {
                        RuntimeConfidence::Exact
                    },
                    is_final_stage: true,
                    stage_index: 0,
                    span: SourceSpan::new(rel_path, line, line, 1, 1),
                });
            }
        }
    }
}

fn parse_requirements_txt(rel_path: &str, text: &str, store: &mut FactStore) {
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('-') {
            continue;
        }
        if let Some((pkg, ver, conf)) = parse_pip_requirement_spec(line) {
            store.runtimes.push(RuntimeFact {
                kind: RuntimeKind::PackageDependency,
                name: pkg.to_string(),
                version_raw: ver,
                confidence: conf,
                is_final_stage: true,
                stage_index: 0,
                span: SourceSpan::new(rel_path, line_no, line_no, 1, raw_line.len() as u32),
            });
        }
    }
}

fn parse_pip_requirement_spec(spec: &str) -> Option<(&'static str, String, RuntimeConfidence)> {
    let without_marker = spec.split(';').next().unwrap_or(spec).trim();
    let op_idx = without_marker.find(['=', '>', '<', '~']);
    let (pkg_raw, ver_part) = match op_idx {
        Some(idx) => (&without_marker[..idx], without_marker[idx..].trim()),
        None => (without_marker, "*"),
    };
    let pkg_no_extras = pkg_raw.split('[').next().unwrap_or(pkg_raw).trim();
    let canonical = is_tracked_python_package(pkg_no_extras)?;
    let confidence = if let Some(pinned) = ver_part.strip_prefix("==") {
        let _ = pinned;
        RuntimeConfidence::Exact
    } else if ver_part == "*" {
        RuntimeConfidence::Unknown
    } else {
        RuntimeConfidence::Exact
    };
    let cleaned_ver = ver_part.strip_prefix("==").unwrap_or(ver_part).trim();
    Some((canonical, cleaned_ver.to_string(), confidence))
}

fn is_tracked_cargo_crate(name: &str) -> bool {
    matches!(
        name,
        "rustls" | "aws-lc-rs" | "ml-kem" | "ml-dsa" | "slh-dsa" | "jsonwebtoken"
    )
}

fn parse_cargo_toml(rel_path: &str, text: &str, store: &mut FactStore) {
    let val: toml::Value = match toml::from_str(text) {
        Ok(v) => v,
        Err(err) => {
            store.diagnostics.push(ScanDiagnostic {
                path: rel_path.to_string(),
                extractor: "runtime".to_string(),
                kind: DiagnosticKind::ParseError,
                message: format!("invalid Cargo.toml: {err}"),
            });
            return;
        }
    };

    let tables = [
        val.get("dependencies").and_then(|v| v.as_table()),
        val.get("workspace")
            .and_then(|w| w.get("dependencies"))
            .and_then(|v| v.as_table()),
    ];

    for table in tables.into_iter().flatten() {
        for (crate_name, dep_val) in table {
            if !is_tracked_cargo_crate(crate_name) {
                continue;
            }
            let ver = match dep_val {
                toml::Value::String(s) => s.clone(),
                toml::Value::Table(t) => t
                    .get("version")
                    .and_then(|v| v.as_str())
                    .unwrap_or("workspace")
                    .to_string(),
                _ => "unknown".to_string(),
            };
            let line = find_line_of_needle(text, crate_name);
            store.runtimes.push(RuntimeFact {
                kind: RuntimeKind::PackageDependency,
                name: crate_name.clone(),
                version_raw: ver,
                confidence: RuntimeConfidence::Exact,
                is_final_stage: true,
                stage_index: 0,
                span: SourceSpan::new(rel_path, line, line, 1, 1),
            });
        }
    }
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
    fn parses_go_mod_toolchain_and_jwt() {
        let gm = r#"
module example.com/app

go 1.24.1

require (
    github.com/golang-jwt/jwt/v5 v5.2.1
)
"#;
        let mut store = FactStore::default();
        extract(
            "go.mod",
            gm.as_bytes(),
            FileKind::RuntimeManifest,
            &mut store,
        );
        assert_eq!(store.runtimes.len(), 2);
        assert_eq!(store.runtimes[0].kind, RuntimeKind::GoToolchain);
        assert_eq!(store.runtimes[0].version_raw, "1.24.1");
        assert_eq!(store.runtimes[1].name, "golang-jwt");
        assert_eq!(store.runtimes[1].version_raw, "v5.2.1");
    }

    #[test]
    fn parses_package_lock_and_pnpm_lock() {
        let pkg_lock = r#"{
  "lockfileVersion": 3,
  "packages": {
    "node_modules/jsonwebtoken": { "version": "9.0.2" },
    "node_modules/jose": { "version": "6.0.10" }
  }
}"#;
        let mut store = FactStore::default();
        extract(
            "package-lock.json",
            pkg_lock.as_bytes(),
            FileKind::RuntimeManifest,
            &mut store,
        );
        assert_eq!(store.runtimes.len(), 2);
        assert_eq!(store.runtimes[0].confidence, RuntimeConfidence::Exact);

        let pnpm = r#"lockfileVersion: '9.0'
packages:
  jsonwebtoken@9.0.2:
    resolution: {integrity: sha512-abc}
  /jose@5.9.6:
    resolution: {integrity: sha512-def}
"#;
        let mut pnpm_store = FactStore::default();
        extract(
            "pnpm-lock.yaml",
            pnpm.as_bytes(),
            FileKind::RuntimeManifest,
            &mut pnpm_store,
        );
        assert_eq!(pnpm_store.runtimes.len(), 2);
        assert_eq!(pnpm_store.runtimes[0].name, "jsonwebtoken");
        assert_eq!(pnpm_store.runtimes[0].version_raw, "9.0.2");
        assert_eq!(pnpm_store.runtimes[1].name, "jose");
        assert_eq!(pnpm_store.runtimes[1].version_raw, "5.9.6");
    }

    #[test]
    fn parses_pyproject_and_requirements_txt() {
        let py = r#"
[project]
name = "svc"
requires-python = ">=3.12"
dependencies = ["PyJWT[crypto]==2.9.0", "cryptography>=43.0.0"]
"#;
        let mut store = FactStore::default();
        extract(
            "pyproject.toml",
            py.as_bytes(),
            FileKind::RuntimeManifest,
            &mut store,
        );
        assert_eq!(store.runtimes.len(), 3);
        assert_eq!(store.runtimes[1].name, "PyJWT");
        assert_eq!(store.runtimes[1].version_raw, "2.9.0");

        let req = "PyJWT==2.8.0\n# comment\ncryptography>=42.0\n";
        let mut req_store = FactStore::default();
        extract(
            "requirements.txt",
            req.as_bytes(),
            FileKind::RuntimeManifest,
            &mut req_store,
        );
        assert_eq!(req_store.runtimes.len(), 2);
    }

    #[test]
    fn malformed_json_and_toml_emit_diagnostics_without_panicking() {
        let mut store = FactStore::default();
        extract(
            "package.json",
            b"{ broken json",
            FileKind::RuntimeManifest,
            &mut store,
        );
        extract(
            "pyproject.toml",
            b"[project\nbad = ",
            FileKind::RuntimeManifest,
            &mut store,
        );
        assert_eq!(store.diagnostics.len(), 2);
        assert!(
            store
                .diagnostics
                .iter()
                .all(|d| d.kind == DiagnosticKind::ParseError)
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
