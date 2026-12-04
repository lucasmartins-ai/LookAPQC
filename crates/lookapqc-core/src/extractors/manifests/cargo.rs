use crate::model::{
    DiagnosticKind, FactStore, RuntimeConfidence, RuntimeFact, RuntimeKind, ScanDiagnostic,
    SourceSpan,
};

use super::find_line_of_needle;

fn is_tracked_cargo_crate(name: &str) -> bool {
    matches!(
        name,
        "rustls" | "aws-lc-rs" | "ml-kem" | "ml-dsa" | "slh-dsa" | "jsonwebtoken"
    )
}

pub(crate) fn parse_cargo_toml(rel_path: &str, text: &str, store: &mut FactStore) {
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
