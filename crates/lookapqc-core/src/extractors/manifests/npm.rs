use crate::model::{
    DiagnosticKind, FactStore, RuntimeConfidence, RuntimeFact, RuntimeKind, ScanDiagnostic,
    SourceSpan,
};

use super::find_line_of_needle;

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

pub(crate) fn parse_package_json(rel_path: &str, text: &str, store: &mut FactStore) {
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

pub(crate) fn parse_package_lock_json(rel_path: &str, text: &str, store: &mut FactStore) {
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

pub(crate) fn parse_pnpm_lock_yaml(rel_path: &str, text: &str, store: &mut FactStore) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extractors::manifests::extract;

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
        extract("package-lock.json", pkg_lock.as_bytes(), &mut store);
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
        extract("pnpm-lock.yaml", pnpm.as_bytes(), &mut pnpm_store);
        assert_eq!(pnpm_store.runtimes.len(), 2);
        assert_eq!(pnpm_store.runtimes[0].name, "jsonwebtoken");
        assert_eq!(pnpm_store.runtimes[0].version_raw, "9.0.2");
        assert_eq!(pnpm_store.runtimes[1].name, "jose");
        assert_eq!(pnpm_store.runtimes[1].version_raw, "5.9.6");
    }
}
