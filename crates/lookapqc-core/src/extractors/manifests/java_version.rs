use crate::model::{FactStore, RuntimeConfidence, RuntimeFact, RuntimeKind, SourceSpan};

const KNOWN_JDK_VENDOR_PREFIXES: &[&str] = &[
    "adoptopenjdk-",
    "amazoncorretto-",
    "corretto-",
    "dragonwell-",
    "graalvm-ce-",
    "graalvm-",
    "jetbrains-",
    "kona-",
    "liberica-",
    "mandrel-",
    "microsoft-",
    "openjdk-",
    "oracle-",
    "sapmachine-",
    "semeru-",
    "temurin-",
    "trava-",
    "zulu-",
];

pub(crate) fn parse_java_version_file(rel_path: &str, text: &str, store: &mut FactStore) {
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(version) = normalize_version_file_token(line) {
            store.runtimes.push(RuntimeFact {
                kind: RuntimeKind::JdkRuntime,
                name: "jdk".to_string(),
                version_raw: version,
                confidence: RuntimeConfidence::InferredFromBuildTarget,
                is_final_stage: true,
                stage_index: 0,
                span: SourceSpan::new(rel_path, line_no, line_no, 1, raw_line.len().max(1) as u32),
            });
        }
        break;
    }
}

pub(crate) fn parse_sdkmanrc(rel_path: &str, text: &str, store: &mut FactStore) {
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some((key, val)) = line.split_once('=')
            && key.trim().eq_ignore_ascii_case("java")
            && let Some(version) = normalize_version_file_token(val.trim())
        {
            store.runtimes.push(RuntimeFact {
                kind: RuntimeKind::JdkRuntime,
                name: "jdk".to_string(),
                version_raw: version,
                confidence: RuntimeConfidence::InferredFromBuildTarget,
                is_final_stage: true,
                stage_index: 0,
                span: SourceSpan::new(rel_path, line_no, line_no, 1, raw_line.len().max(1) as u32),
            });
        }
    }
}

pub(crate) fn parse_tool_versions(rel_path: &str, text: &str, store: &mut FactStore) {
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let (Some(tool), Some(raw_ver)) = (parts.next(), parts.next()) else {
            continue;
        };
        if tool.eq_ignore_ascii_case("java")
            && let Some(version) = normalize_version_file_token(raw_ver)
        {
            store.runtimes.push(RuntimeFact {
                kind: RuntimeKind::JdkRuntime,
                name: "jdk".to_string(),
                version_raw: version,
                confidence: RuntimeConfidence::InferredFromBuildTarget,
                is_final_stage: true,
                stage_index: 0,
                span: SourceSpan::new(rel_path, line_no, line_no, 1, raw_line.len().max(1) as u32),
            });
        }
    }
}

const KNOWN_JDK_VARIANT_PREFIXES: &[&str] = &[
    "jdk-", "jre-", "hotspot-", "openj9-", "ce-", "ee-", "fx-", "crac-", "full-", "lite-",
];

fn normalize_version_file_token(raw: &str) -> Option<String> {
    let token = raw
        .trim()
        .trim_matches(['"', '\''])
        .split_whitespace()
        .next()?;
    let mut cur = token;
    // Strip optional vendor prefix followed by optional variant prefix (e.g.
    // `graalvm-jdk-21.0.4+8.1`, `adoptopenjdk-hotspot-21.0.1`, `temurin-jre-21`).
    for _ in 0..3 {
        let lower = cur.to_ascii_lowercase();
        let next = KNOWN_JDK_VENDOR_PREFIXES
            .iter()
            .chain(KNOWN_JDK_VARIANT_PREFIXES.iter())
            .find_map(|prefix| lower.strip_prefix(prefix).map(|_| &cur[prefix.len()..]));
        match next {
            Some(stripped) => cur = stripped,
            None => break,
        }
    }
    if cur.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
        Some(cur.to_string())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use crate::extractors::manifests::extract;
    use crate::model::{FactStore, RuntimeConfidence, RuntimeKind};

    #[test]
    fn parses_java_version_sdkmanrc_and_tool_versions() {
        let mut s1 = FactStore::default();
        extract(".java-version", b"# project jdk\ntemurin-21.0.4\n", &mut s1);
        assert_eq!(s1.runtimes.len(), 1);
        assert_eq!(s1.runtimes[0].kind, RuntimeKind::JdkRuntime);
        assert_eq!(s1.runtimes[0].version_raw, "21.0.4");
        assert_eq!(
            s1.runtimes[0].confidence,
            RuntimeConfidence::InferredFromBuildTarget
        );

        let mut s2 = FactStore::default();
        extract(
            ".sdkmanrc",
            b"# sdkman\nkotlin=2.1.0\njava=27.0.1-tem\n",
            &mut s2,
        );
        assert_eq!(s2.runtimes.len(), 1);
        assert_eq!(s2.runtimes[0].kind, RuntimeKind::JdkRuntime);
        assert_eq!(s2.runtimes[0].version_raw, "27.0.1-tem");
        assert_eq!(
            s2.runtimes[0].confidence,
            RuntimeConfidence::InferredFromBuildTarget
        );

        let mut s3 = FactStore::default();
        extract(
            ".tool-versions",
            b"nodejs 22.11.0\njava openjdk-27\n",
            &mut s3,
        );
        assert_eq!(s3.runtimes.len(), 1);
        assert_eq!(s3.runtimes[0].kind, RuntimeKind::JdkRuntime);
        assert_eq!(s3.runtimes[0].version_raw, "27");
        assert_eq!(
            s3.runtimes[0].confidence,
            RuntimeConfidence::InferredFromBuildTarget
        );

        let mut s4 = FactStore::default();
        extract(".java-version", b"graalvm-jdk-21.0.4+8.1\n", &mut s4);
        assert_eq!(s4.runtimes.len(), 1);
        assert_eq!(s4.runtimes[0].version_raw, "21.0.4+8.1");
    }

    #[test]
    fn ignores_non_java_entries_and_empty_version_files() {
        let mut store = FactStore::default();
        extract(".java-version", b"# only a comment\n   \n", &mut store);
        extract(".sdkmanrc", b"gradle=8.10\n", &mut store);
        extract(
            ".tool-versions",
            b"python 3.12.7\nnodejs 22.0.0\n",
            &mut store,
        );
        assert!(store.runtimes.is_empty());
    }
}
