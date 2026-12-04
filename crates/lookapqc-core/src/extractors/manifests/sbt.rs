use std::collections::HashMap;

use crate::extractors::manifests::gradle::extract_quoted_strings;
use crate::extractors::manifests::{is_tracked_jvm_dependency, jvm_dep_version_confidence};
use crate::model::{FactStore, RuntimeConfidence, RuntimeFact, RuntimeKind, SourceSpan};

pub(crate) fn parse_build_sbt(rel_path: &str, text: &str, store: &mut FactStore) {
    let cleaned = strip_scala_comments(text);
    let vars = collect_sbt_vals(&cleaned);

    // 1. JDK target from `javacOptions` / `scalacOptions` (`--release`, `-release`, `-target`).
    if let Some((ver, line_no)) = extract_sbt_release(&cleaned) {
        store.runtimes.push(RuntimeFact {
            kind: RuntimeKind::JdkRuntime,
            name: "jdk".to_string(),
            version_raw: ver,
            confidence: RuntimeConfidence::InferredFromBuildTarget,
            is_final_stage: true,
            stage_index: 0,
            span: SourceSpan::new(rel_path, line_no, line_no, 1, 1),
        });
    }

    // 2. Dependencies (`"group" % "artifact" % "version"` or `"group" %% "artifact" % val`).
    for (idx, raw_line) in cleaned.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let line = raw_line.trim();
        if !line.contains('%') {
            continue;
        }
        if let Some((group, artifact, version)) = parse_sbt_dep_line(line, &vars)
            && is_tracked_jvm_dependency(&group, &artifact)
        {
            store.runtimes.push(RuntimeFact {
                kind: RuntimeKind::PackageDependency,
                name: format!("{group}:{artifact}"),
                version_raw: version.clone(),
                confidence: jvm_dep_version_confidence(&version),
                is_final_stage: true,
                stage_index: 0,
                span: SourceSpan::new(rel_path, line_no, line_no, 1, raw_line.len().max(1) as u32),
            });
        }
    }
}

fn collect_sbt_vals(cleaned: &str) -> HashMap<String, String> {
    let mut vars = HashMap::new();
    for raw_line in cleaned.lines() {
        let line = raw_line.trim();
        let rest = line
            .strip_prefix("val ")
            .or_else(|| line.strip_prefix("lazy val "))
            .or_else(|| line.strip_prefix("final val "));
        if let Some(assign) = rest
            && let Some((lhs, rhs)) = assign.split_once('=')
        {
            let name = lhs.split(':').next().unwrap_or(lhs).trim();
            let rhs_trim = rhs.trim();
            if !name.is_empty()
                && rhs_trim.len() >= 2
                && rhs_trim.starts_with('"')
                && rhs_trim.ends_with('"')
            {
                vars.insert(
                    name.to_string(),
                    rhs_trim[1..rhs_trim.len() - 1].to_string(),
                );
            }
        }
    }
    vars
}

fn extract_sbt_release(cleaned: &str) -> Option<(String, u32)> {
    let lines: Vec<&str> = cleaned.lines().collect();
    let mut expect_next_lit_line: Option<u32> = None;

    for (idx, raw_line) in lines.iter().enumerate() {
        let line_no = (idx + 1) as u32;
        let lits = extract_quoted_strings(raw_line);

        if let Some(flag_line) = expect_next_lit_line.take()
            && let Some(first) = lits.first()
            && let Some(v) = parse_jdk_flag_value(first)
        {
            return Some((v, flag_line));
        }

        for (i, lit) in lits.iter().enumerate() {
            let t = lit.trim();
            if let Some(after) = t
                .strip_prefix("--release=")
                .or_else(|| t.strip_prefix("-release:"))
                .or_else(|| t.strip_prefix("-release="))
                .or_else(|| t.strip_prefix("-target:jvm-"))
                .or_else(|| t.strip_prefix("-target:"))
            {
                if let Some(v) = parse_jdk_flag_value(after) {
                    return Some((v, line_no));
                }
            } else if matches!(t, "--release" | "-release" | "-target") {
                if let Some(next_lit) = lits.get(i + 1)
                    && let Some(v) = parse_jdk_flag_value(next_lit)
                {
                    return Some((v, line_no));
                }
                expect_next_lit_line = Some(line_no);
            }
        }
    }
    None
}

fn parse_jdk_flag_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim().strip_prefix("jvm-").unwrap_or(raw.trim());
    if trimmed.bytes().next().is_some_and(|b| b.is_ascii_digit())
        && trimmed.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn parse_sbt_dep_line(
    line: &str,
    vars: &HashMap<String, String>,
) -> Option<(String, String, String)> {
    // Split on `%` (handling `%%` as well by filtering empty segments).
    let parts: Vec<&str> = line
        .split('%')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if parts.len() < 3 {
        return None;
    }

    // Check optional 4th segment (scope) to skip `% Test`, `% Test exclude(...)`, `% "test,it"`, `% IntegrationTest`.
    if let Some(scope_part) = parts.get(3) {
        let scope_lower = scope_part.to_ascii_lowercase();
        if scope_lower
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|tok| matches!(tok, "test" | "integrationtest" | "it"))
        {
            return None;
        }
    }

    // Extract group (last quoted string in parts[0], in case `libraryDependencies += "group"`).
    let group = extract_quoted_strings(parts[0]).into_iter().last()?;
    let artifact = extract_quoted_strings(parts[1]).into_iter().next()?;
    let ver_part = parts[2].trim_end_matches([',', ')']).trim();
    let version = if let Some(lit) = extract_quoted_strings(ver_part).into_iter().next() {
        lit
    } else {
        let ident = ver_part
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .next()
            .unwrap_or("");
        vars.get(ident)
            .cloned()
            .unwrap_or_else(|| ver_part.to_string())
    };
    Some((group, artifact, version))
}

/// Strips `//` and `/* ... */` comments in Scala/sbt files while ignoring Scala 2 symbol
/// literals (`'test`, `'compile`) so a lone `'` never disables comment stripping.
fn strip_scala_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut i = 0;
    let mut in_double = false;
    let mut in_triple = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_triple {
            if text[i..].starts_with("\"\"\"") {
                out.push_str("\"\"\"");
                i += 3;
                in_triple = false;
                continue;
            }
            let ch = text[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if in_double {
            let ch = text[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            if b == b'\\' && i + 1 < bytes.len() {
                let next_ch = text[i + 1..].chars().next().unwrap_or('\0');
                out.push(next_ch);
                i += 1 + next_ch.len_utf8();
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            i += ch.len_utf8();
            continue;
        }

        if text[i..].starts_with("\"\"\"") {
            out.push_str("\"\"\"");
            i += 3;
            in_triple = true;
            continue;
        }
        if b == b'"' {
            in_double = true;
            out.push('"');
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    i += 2;
                    break;
                }
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }

        let ch = text[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[cfg(test)]
mod tests {
    use crate::extractors::manifests::extract;
    use crate::model::{FactStore, RuntimeConfidence, RuntimeKind};

    #[test]
    fn extracts_sbt_release_flag_and_tracked_dependencies() {
        let sbt = r#"
name := "auth-service"
scalaVersion := "3.5.2"

javacOptions ++= Seq("--release", "21")

val bcVersion = "1.81"

libraryDependencies ++= Seq(
  "org.bouncycastle" % "bctls-jdk18on" % bcVersion,
  "com.nimbusds" % "nimbus-jose-jwt" % "10.0.1",
  "io.jsonwebtoken" % "jjwt-api" % "0.12.6" % Test,
  "org.typelevel" %% "cats-core" % "2.12.0"
)
"#;
        let mut store = FactStore::default();
        extract("build.sbt", sbt.as_bytes(), &mut store);
        assert!(store.diagnostics.is_empty());

        let jdk = store
            .runtimes
            .iter()
            .find(|r| r.kind == RuntimeKind::JdkRuntime)
            .expect("expected JdkRuntime from --release");
        assert_eq!(jdk.version_raw, "21");
        assert_eq!(jdk.confidence, RuntimeConfidence::InferredFromBuildTarget);

        assert!(store.runtimes.iter().any(|r| {
            r.kind == RuntimeKind::PackageDependency
                && r.name == "org.bouncycastle:bctls-jdk18on"
                && r.version_raw == "1.81"
                && r.confidence == RuntimeConfidence::Exact
        }));
        assert!(store.runtimes.iter().any(|r| {
            r.kind == RuntimeKind::PackageDependency
                && r.name == "com.nimbusds:nimbus-jose-jwt"
                && r.version_raw == "10.0.1"
        }));
        assert!(!store.runtimes.iter().any(|r| r.name.contains("jjwt")));
        assert!(!store.runtimes.iter().any(|r| r.name.contains("cats")));
    }

    #[test]
    fn plain_sbt_emits_zero_facts() {
        let sbt = r#"
name := "plain"
scalaVersion := "3.5.0"
libraryDependencies += "org.scalatest" %% "scalatest" % "3.2.19" % Test
"#;
        let mut store = FactStore::default();
        extract("build.sbt", sbt.as_bytes(), &mut store);
        assert!(store.runtimes.is_empty());
    }

    #[test]
    fn handles_scala2_symbols_and_chained_test_scope_modifiers() {
        let sbt = r#"
val scopeSym = 'test
// "org.bouncycastle" % "bctls-jdk18on" % "1.78"
libraryDependencies ++= Seq(
  "org.bouncycastle" % "bctls-jdk18on" % "1.78" % Test exclude("org.bouncycastle", "bcprov-jdk18on"),
  "io.jsonwebtoken" % "jjwt-api" % "0.12.6" % "test,it"
)
"#;
        let mut store = FactStore::default();
        extract("build.sbt", sbt.as_bytes(), &mut store);
        assert!(store.runtimes.is_empty(), "{:?}", store.runtimes);
    }
}
