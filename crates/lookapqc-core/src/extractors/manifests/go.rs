use crate::model::{FactStore, RuntimeConfidence, RuntimeFact, RuntimeKind, SourceSpan};

pub(crate) fn parse_go_mod(rel_path: &str, text: &str, store: &mut FactStore) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extractors::manifests::extract;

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
        extract("go.mod", gm.as_bytes(), &mut store);
        assert_eq!(store.runtimes.len(), 2);
        assert_eq!(store.runtimes[0].kind, RuntimeKind::GoToolchain);
        assert_eq!(store.runtimes[0].version_raw, "1.24.1");
        assert_eq!(store.runtimes[1].name, "golang-jwt");
        assert_eq!(store.runtimes[1].version_raw, "v5.2.1");
    }
}
