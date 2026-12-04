pub mod cargo;
pub mod go;
pub mod npm;
pub mod python;
pub mod xml;

use crate::model::{DiagnosticKind, FactStore, ScanDiagnostic};

pub fn extract(rel_path: &str, bytes: &[u8], store: &mut FactStore) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        store.diagnostics.push(ScanDiagnostic {
            path: rel_path.to_string(),
            extractor: "runtime".to_string(),
            kind: DiagnosticKind::UnsupportedEncoding,
            message: "manifest is not valid UTF-8".to_string(),
        });
        return;
    };

    let file_name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    let lower = file_name.to_ascii_lowercase();

    match file_name {
        "go.mod" => go::parse_go_mod(rel_path, text, store),
        "package.json" => npm::parse_package_json(rel_path, text, store),
        "package-lock.json" => npm::parse_package_lock_json(rel_path, text, store),
        "pnpm-lock.yaml" => npm::parse_pnpm_lock_yaml(rel_path, text, store),
        "pyproject.toml" => python::parse_pyproject_toml(rel_path, text, store),
        "Cargo.toml" => cargo::parse_cargo_toml(rel_path, text, store),
        _ if lower.starts_with("requirements") && lower.ends_with(".txt") => {
            python::parse_requirements_txt(rel_path, text, store)
        }
        _ => {}
    }
}

pub(crate) fn find_line_of_needle(text: &str, needle: &str) -> u32 {
    for (idx, line) in text.lines().enumerate() {
        if line.contains(needle) {
            return (idx + 1) as u32;
        }
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_json_and_toml_emit_diagnostics_without_panicking() {
        let mut store = FactStore::default();
        extract("package.json", b"{ broken json", &mut store);
        extract("pyproject.toml", b"[project\nbad = ", &mut store);
        assert_eq!(store.diagnostics.len(), 2);
        assert!(
            store
                .diagnostics
                .iter()
                .all(|d| d.kind == DiagnosticKind::ParseError)
        );
    }
}
