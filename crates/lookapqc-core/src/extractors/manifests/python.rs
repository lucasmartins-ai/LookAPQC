use crate::model::{
    DiagnosticKind, FactStore, RuntimeConfidence, RuntimeFact, RuntimeKind, ScanDiagnostic,
    SourceSpan,
};

use super::find_line_of_needle;

fn is_tracked_python_package(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    match lower.as_str() {
        "pyjwt" => Some("PyJWT"),
        "cryptography" => Some("cryptography"),
        "pycryptodome" | "pycryptodomex" => Some("pycryptodome"),
        _ => None,
    }
}

pub(crate) fn parse_pyproject_toml(rel_path: &str, text: &str, store: &mut FactStore) {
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

pub(crate) fn parse_requirements_txt(rel_path: &str, text: &str, store: &mut FactStore) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extractors::manifests::extract;

    #[test]
    fn parses_pyproject_and_requirements_txt() {
        let py = r#"
[project]
name = "svc"
requires-python = ">=3.12"
dependencies = ["PyJWT[crypto]==2.9.0", "cryptography>=43.0.0"]
"#;
        let mut store = FactStore::default();
        extract("pyproject.toml", py.as_bytes(), &mut store);
        assert_eq!(store.runtimes.len(), 3);
        assert_eq!(store.runtimes[1].name, "PyJWT");
        assert_eq!(store.runtimes[1].version_raw, "2.9.0");

        let req = "PyJWT==2.8.0\n# comment\ncryptography>=42.0\n";
        let mut req_store = FactStore::default();
        extract("requirements.txt", req.as_bytes(), &mut req_store);
        assert_eq!(req_store.runtimes.len(), 2);
    }
}
