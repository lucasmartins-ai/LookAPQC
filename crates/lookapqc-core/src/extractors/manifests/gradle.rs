use std::collections::HashMap;

use crate::extractors::manifests::{is_tracked_jvm_dependency, jvm_dep_version_confidence};
use crate::model::{FactStore, RuntimeConfidence, RuntimeFact, RuntimeKind, SourceSpan};

pub(crate) fn parse_build_gradle(rel_path: &str, text: &str, store: &mut FactStore) {
    let cleaned = strip_c_style_comments(text);
    let vars = collect_gradle_string_vars(&cleaned);

    let mut jdk_toolchain: Option<(String, u32)> = None;
    let mut jdk_target: Option<(String, u32)> = None;
    let mut jdk_source: Option<(String, u32)> = None;
    let mut skip_paren_depth: usize = 0;
    let mut skip_brace_depth: usize = 0;

    for (idx, raw_line) in cleaned.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        // If inside a multiline test configuration or `exclude(...)` call/block, track
        // unquoted delimiters and skip dependency extraction until it closes.
        if skip_paren_depth > 0 || skip_brace_depth > 0 {
            let (dp, db) = unquoted_delim_delta(line);
            skip_paren_depth = skip_paren_depth.saturating_add_signed(dp);
            skip_brace_depth = skip_brace_depth.saturating_add_signed(db);
            continue;
        }

        // 1. JDK version declarations.
        if jdk_toolchain.is_none()
            && let Some(ver) = extract_java_language_version(line, &vars)
                .or_else(|| extract_jvm_toolchain(line, &vars))
        {
            jdk_toolchain = Some((ver, line_no));
        }
        if jdk_target.is_none()
            && let Some(ver) = extract_compat_assignment(line, "targetCompatibility", &vars)
        {
            jdk_target = Some((ver, line_no));
        }
        if jdk_source.is_none()
            && let Some(ver) = extract_compat_assignment(line, "sourceCompatibility", &vars)
        {
            jdk_source = Some((ver, line_no));
        }

        // 2. Spring Boot Gradle plugin declaration.
        if let Some(ver) = extract_spring_boot_plugin(line, &vars) {
            let version = ver.unwrap_or_else(|| "managed".to_string());
            store.runtimes.push(RuntimeFact {
                kind: RuntimeKind::PackageDependency,
                name: "org.springframework.boot:spring-boot".to_string(),
                version_raw: version.clone(),
                confidence: jvm_dep_version_confidence(&version),
                is_final_stage: true,
                stage_index: 0,
                span: SourceSpan::new(rel_path, line_no, line_no, 1, raw_line.len().max(1) as u32),
            });
            continue;
        }

        // 3. Skip test dependency configurations and `exclude(...)` directives (including multiline).
        if is_test_gradle_configuration(line) || is_exclude_gradle_line(line) {
            let (dp, db) = unquoted_delim_delta(line);
            if dp > 0 {
                skip_paren_depth = dp as usize;
            }
            if db > 0 {
                skip_brace_depth = db as usize;
            }
            continue;
        }

        // Ignore trailing inline `exclude(...)` clauses on dependency lines.
        let dep_line = truncate_before_unquoted_exclude(line);

        // 4. Dependency string coordinates (`"group:artifact[:version]"` or `'group:artifact[:version]'`).
        let mut found_coord = false;
        for lit in extract_quoted_strings(dep_line) {
            let resolved = interpolate_gradle_vars(&lit, &vars);
            let parts: Vec<&str> = resolved.split(':').collect();
            if parts.len() >= 2 && is_tracked_jvm_dependency(parts[0], parts[1]) {
                let group = parts[0].trim();
                let artifact = parts[1].trim();
                let version = parts
                    .get(2)
                    .map(|v| v.trim())
                    .filter(|v| !v.is_empty())
                    .unwrap_or("managed")
                    .to_string();
                store.runtimes.push(RuntimeFact {
                    kind: RuntimeKind::PackageDependency,
                    name: format!("{group}:{artifact}"),
                    version_raw: version.clone(),
                    confidence: jvm_dep_version_confidence(&version),
                    is_final_stage: true,
                    stage_index: 0,
                    span: SourceSpan::new(
                        rel_path,
                        line_no,
                        line_no,
                        1,
                        raw_line.len().max(1) as u32,
                    ),
                });
                found_coord = true;
            }
        }

        // 5. Groovy map notation (`group: '...', name: '...', version: '...'`).
        if !found_coord
            && let Some((group, artifact, version)) = extract_groovy_map_dep(dep_line, &vars)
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

    if let Some((ver, line_no)) = jdk_toolchain.or(jdk_target).or(jdk_source) {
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
}

/// Strips `//` and `/* ... */` comments outside quoted strings while preserving newlines
/// so line numbers stay exact.
pub(crate) fn strip_c_style_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut i = 0;
    let mut quote: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            let ch = text[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            if b == b'\\' && i + 1 < bytes.len() {
                let next_ch = text[i + 1..].chars().next().unwrap_or('\0');
                out.push(next_ch);
                i += 1 + next_ch.len_utf8();
                continue;
            }
            if b == q {
                quote = None;
            }
            i += ch.len_utf8();
            continue;
        }

        if b == b'"' || b == b'\'' {
            quote = Some(b);
            out.push(b as char);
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

fn collect_gradle_string_vars(cleaned: &str) -> HashMap<String, String> {
    let mut vars = HashMap::new();
    for raw_line in cleaned.lines() {
        let line = raw_line.trim();
        let rest = line
            .strip_prefix("val ")
            .or_else(|| line.strip_prefix("const val "))
            .or_else(|| line.strip_prefix("def "))
            .or_else(|| line.strip_prefix("ext."));
        if let Some(assign) = rest
            && let Some((lhs, rhs)) = assign.split_once('=')
        {
            let name = lhs.split(':').next().unwrap_or(lhs).trim();
            if is_ident(name)
                && let Some(val) = unquote_single_literal(rhs.trim())
            {
                vars.insert(name.to_string(), val);
            }
        }
    }
    vars
}

fn interpolate_gradle_vars(raw: &str, vars: &HashMap<String, String>) -> String {
    if !raw.contains('$') || vars.is_empty() {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'{' {
                if let Some(rel_end) = raw[i + 2..].find('}') {
                    let key = &raw[i + 2..i + 2 + rel_end];
                    if let Some(val) = vars.get(key.trim()) {
                        out.push_str(val);
                    } else {
                        out.push_str(&raw[i..i + 2 + rel_end + 1]);
                    }
                    i += 2 + rel_end + 1;
                    continue;
                }
            } else {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                if end > start {
                    let key = &raw[start..end];
                    if let Some(val) = vars.get(key) {
                        out.push_str(val);
                    } else {
                        out.push_str(&raw[i..end]);
                    }
                    i = end;
                    continue;
                }
            }
        }
        let ch = raw[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn find_unquoted_substring(line: &str, needle: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let needle_bytes = needle.as_bytes();
    if needle_bytes.is_empty() || needle_bytes.len() > bytes.len() {
        return None;
    }
    let mut i = 0;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            quote = Some(b);
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(needle_bytes) {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn find_unquoted_ident(line: &str, ident: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let needle = ident.as_bytes();
    if needle.is_empty() || needle.len() > bytes.len() {
        return None;
    }
    let mut i = 0;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            quote = Some(b);
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(needle) {
            let left_ok = i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_');
            let end = i + needle.len();
            let right_ok =
                end == bytes.len() || (!bytes[end].is_ascii_alphanumeric() && bytes[end] != b'_');
            if left_ok && right_ok {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn unquoted_delim_delta(line: &str) -> (isize, isize) {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut quote: Option<u8> = None;
    let mut dp: isize = 0;
    let mut db: isize = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => quote = Some(b),
            b'(' => dp += 1,
            b')' => dp -= 1,
            b'{' => db += 1,
            b'}' => db -= 1,
            _ => {}
        }
        i += 1;
    }
    (dp, db)
}

fn extract_java_language_version(line: &str, vars: &HashMap<String, String>) -> Option<String> {
    let pos = find_unquoted_substring(line, "JavaLanguageVersion.of(")?;
    let after = &line[pos + "JavaLanguageVersion.of(".len()..];
    let end = after.find(')')?;
    normalize_gradle_jdk_expr(after[..end].trim(), vars)
}

fn extract_jvm_toolchain(line: &str, vars: &HashMap<String, String>) -> Option<String> {
    let pos = find_unquoted_substring(line, "jvmToolchain(")?;
    let after = &line[pos + "jvmToolchain(".len()..];
    let end = after.find(')')?;
    normalize_gradle_jdk_expr(after[..end].trim(), vars)
}

fn extract_compat_assignment(
    line: &str,
    key: &str,
    vars: &HashMap<String, String>,
) -> Option<String> {
    let pos = find_unquoted_ident(line, key)?;
    let after = line[pos + key.len()..].trim();
    let rhs = after.strip_prefix('=').map(str::trim).unwrap_or(after);
    if rhs.is_empty() {
        return None;
    }
    normalize_gradle_jdk_expr(rhs, vars)
}

fn normalize_gradle_jdk_expr(expr: &str, vars: &HashMap<String, String>) -> Option<String> {
    let trimmed = expr.trim().trim_end_matches([';', '}']).trim();
    let unquoted = unquote_single_literal(trimmed).unwrap_or_else(|| trimmed.to_string());
    let resolved = if is_ident(&unquoted) {
        vars.get(&unquoted).cloned().unwrap_or(unquoted)
    } else {
        unquoted
    };

    if let Some(after) = resolved
        .strip_prefix("JavaVersion.VERSION_")
        .or_else(|| resolved.strip_prefix("VERSION_"))
    {
        let token = after
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .next()
            .unwrap_or("");
        let normalized = token.replace('_', ".");
        if normalized
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_digit())
            && normalized.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        {
            return Some(normalized);
        }
        return None;
    }

    let first_tok = resolved
        .split(|c: char| c.is_ascii_whitespace() || c == ',' || c == ')' || c == ';' || c == '}')
        .next()
        .unwrap_or("");
    if first_tok.bytes().next().is_some_and(|b| b.is_ascii_digit())
        && first_tok.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    {
        Some(first_tok.to_string())
    } else {
        None
    }
}

fn extract_spring_boot_plugin(
    line: &str,
    vars: &HashMap<String, String>,
) -> Option<Option<String>> {
    if !line.contains("org.springframework.boot") {
        return None;
    }
    let is_plugin = line.contains("id(") || line.contains("id ") || line.contains("id'");
    if !is_plugin {
        return None;
    }
    let lits = extract_quoted_strings(line);
    if !lits.iter().any(|s| s == "org.springframework.boot") {
        return None;
    }
    let ver = line
        .find("version")
        .and_then(|pos| extract_quoted_strings(&line[pos..]).into_iter().next())
        .map(|v| interpolate_gradle_vars(&v, vars));
    Some(ver)
}

fn is_test_gradle_configuration(line: &str) -> bool {
    let first = line
        .split(|c: char| c.is_ascii_whitespace() || c == '(')
        .next()
        .unwrap_or("");
    let cleaned = if !first.contains(':') {
        first.trim_matches('"').trim_matches('\'')
    } else {
        first
    };
    let lower = cleaned.to_ascii_lowercase();
    lower.starts_with("test")
        || lower.starts_with("androidtest")
        || lower.starts_with("functionaltest")
        || lower.starts_with("integrationtest")
        || lower.starts_with("unittest")
        || lower.ends_with("testimplementation")
        || lower.ends_with("testruntimeonly")
        || lower.ends_with("testcompileonly")
        || lower.ends_with("testapi")
        || lower.ends_with("testcompile")
        || lower.ends_with("testruntime")
}

fn is_exclude_gradle_line(line: &str) -> bool {
    let first = line
        .split(|c: char| c.is_ascii_whitespace() || c == '(')
        .next()
        .unwrap_or("");
    first == "exclude"
}

fn truncate_before_unquoted_exclude(line: &str) -> &str {
    match find_unquoted_ident(line, "exclude") {
        Some(pos) => &line[..pos],
        None => line,
    }
}

fn extract_groovy_map_dep(
    line: &str,
    vars: &HashMap<String, String>,
) -> Option<(String, String, String)> {
    let group = extract_named_map_value(line, "group", vars)?;
    let name = extract_named_map_value(line, "name", vars)?;
    let version =
        extract_named_map_value(line, "version", vars).unwrap_or_else(|| "managed".to_string());
    Some((group, name, version))
}

fn extract_named_map_value(
    line: &str,
    key: &str,
    vars: &HashMap<String, String>,
) -> Option<String> {
    let mut search_from = 0;
    while let Some(rel) = line[search_from..].find(key) {
        let pos = search_from + rel;
        let left_ok = pos == 0
            || !line.as_bytes()[pos - 1].is_ascii_alphanumeric()
                && line.as_bytes()[pos - 1] != b'_';
        let after = &line[pos + key.len()..];
        let trimmed = after.trim_start();
        if left_ok && (trimmed.starts_with(':') || trimmed.starts_with('=')) {
            let val_part = trimmed[1..].trim_start();
            if let Some(lit) = extract_leading_quoted_string(val_part) {
                return Some(interpolate_gradle_vars(&lit, vars));
            }
        }
        search_from = pos + key.len();
    }
    None
}

pub(crate) fn extract_quoted_strings(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            let start = i + 1;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == q {
                    out.push(line[start..i].to_string());
                    i += 1;
                    break;
                }
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    out
}

fn extract_leading_quoted_string(s: &str) -> Option<String> {
    let first = s.as_bytes().first().copied()?;
    if first != b'"' && first != b'\'' {
        return None;
    }
    extract_quoted_strings(s).into_iter().next()
}

fn unquote_single_literal(s: &str) -> Option<String> {
    let t = s.trim().trim_end_matches(';').trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        Some(t[1..t.len() - 1].to_string())
    } else {
        None
    }
}

fn is_ident(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !s.as_bytes()[0].is_ascii_digit()
}

#[cfg(test)]
mod tests {
    use crate::extractors::manifests::extract;
    use crate::model::{FactStore, RuntimeConfidence, RuntimeKind};

    #[test]
    fn extracts_kotlin_dsl_toolchain_plugins_and_dependencies() {
        let gradle = r#"
plugins {
    id("org.springframework.boot") version "3.4.2"
    kotlin("jvm") version "2.1.0"
}

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(21))
    }
}

val bcVersion = "1.81"

dependencies {
    implementation("org.springframework.boot:spring-boot-starter-web")
    implementation("org.bouncycastle:bctls-jdk18on:$bcVersion")
    implementation("io.jsonwebtoken:jjwt-api:0.12.6")
    runtimeOnly("com.nimbusds:nimbus-jose-jwt:10.0.1")
    // implementation("com.auth0:java-jwt:4.4.0")
    testImplementation("org.bouncycastle:bcprov-jdk18on:1.78")
    implementation("com.fasterxml.jackson.core:jackson-databind:2.18.0")
}
"#;
        let mut store = FactStore::default();
        extract("build.gradle.kts", gradle.as_bytes(), &mut store);
        assert!(store.diagnostics.is_empty());

        let jdk = store
            .runtimes
            .iter()
            .find(|r| r.kind == RuntimeKind::JdkRuntime)
            .expect("expected JdkRuntime");
        assert_eq!(jdk.version_raw, "21");
        assert_eq!(jdk.confidence, RuntimeConfidence::InferredFromBuildTarget);

        let deps: Vec<(&str, &str, RuntimeConfidence)> = store
            .runtimes
            .iter()
            .filter(|r| r.kind == RuntimeKind::PackageDependency)
            .map(|r| (r.name.as_str(), r.version_raw.as_str(), r.confidence))
            .collect();

        assert!(deps.contains(&(
            "org.springframework.boot:spring-boot",
            "3.4.2",
            RuntimeConfidence::Exact
        )));
        assert!(deps.contains(&(
            "org.springframework.boot:spring-boot-starter-web",
            "managed",
            RuntimeConfidence::Unknown
        )));
        assert!(deps.contains(&(
            "org.bouncycastle:bctls-jdk18on",
            "1.81",
            RuntimeConfidence::Exact
        )));
        assert!(deps.contains(&(
            "io.jsonwebtoken:jjwt-api",
            "0.12.6",
            RuntimeConfidence::Exact
        )));
        assert!(deps.contains(&(
            "com.nimbusds:nimbus-jose-jwt",
            "10.0.1",
            RuntimeConfidence::Exact
        )));
        assert!(!deps.iter().any(|(n, _, _)| n.contains("java-jwt")));
        assert!(!deps.iter().any(|(n, _, _)| n.contains("bcprov")));
        assert!(!deps.iter().any(|(n, _, _)| n.contains("jackson")));
    }

    #[test]
    fn extracts_groovy_dsl_source_compatibility_and_map_deps() {
        let gradle = r#"
plugins {
    id 'java'
}

sourceCompatibility = JavaVersion.VERSION_17

dependencies {
    implementation 'com.auth0:java-jwt:4.4.0'
    implementation group: 'org.bouncycastle', name: 'bcprov-jdk18on', version: '1.80'
}
"#;
        let mut store = FactStore::default();
        extract("build.gradle", gradle.as_bytes(), &mut store);
        let jdk = store
            .runtimes
            .iter()
            .find(|r| r.kind == RuntimeKind::JdkRuntime)
            .expect("expected JdkRuntime");
        assert_eq!(jdk.version_raw, "17");
        assert_eq!(jdk.confidence, RuntimeConfidence::InferredFromBuildTarget);

        assert!(store.runtimes.iter().any(|r| {
            r.kind == RuntimeKind::PackageDependency
                && r.name == "com.auth0:java-jwt"
                && r.version_raw == "4.4.0"
        }));
        assert!(store.runtimes.iter().any(|r| {
            r.kind == RuntimeKind::PackageDependency
                && r.name == "org.bouncycastle:bcprov-jdk18on"
                && r.version_raw == "1.80"
        }));
    }

    #[test]
    fn plain_gradle_file_emits_zero_facts() {
        let gradle = r#"
plugins {
    id("java-library")
}
dependencies {
    implementation("org.slf4j:slf4j-api:2.0.16")
}
"#;
        let mut store = FactStore::default();
        extract("build.gradle.kts", gradle.as_bytes(), &mut store);
        assert!(store.runtimes.is_empty());
    }

    #[test]
    fn skips_multiline_test_kmp_and_exclude_blocks_and_ignores_quoted_compat() {
        let gradle = r#"
println("targetCompatibility = 17")
java { sourceCompatibility = JavaVersion.VERSION_21; }

dependencies {
    testImplementation(
        "org.bouncycastle:bctls-jdk18on:1.78"
    )
    jvmTestImplementation("com.auth0:java-jwt:4.4.0")
    commonTestRuntimeOnly("com.nimbusds:nimbus-jose-jwt:10.0.1")
    implementation("org.springframework.boot:spring-boot-starter-web:3.4.0") {
        exclude(group = "org.bouncycastle", module = "bcprov-jdk18on")
        exclude("io.jsonwebtoken:jjwt-api")
    }
    implementation("org.springframework.security:spring-security-oauth2-jose:6.4.0") { exclude("com.auth0:java-jwt") }
}
"#;
        let mut store = FactStore::default();
        extract("build.gradle.kts", gradle.as_bytes(), &mut store);

        let jdk = store
            .runtimes
            .iter()
            .find(|r| r.kind == RuntimeKind::JdkRuntime)
            .expect("expected JdkRuntime from JavaVersion.VERSION_21");
        assert_eq!(jdk.version_raw, "21");

        let dep_names: Vec<&str> = store
            .runtimes
            .iter()
            .filter(|r| r.kind == RuntimeKind::PackageDependency)
            .map(|r| r.name.as_str())
            .collect();
        assert_eq!(
            dep_names,
            vec![
                "org.springframework.boot:spring-boot-starter-web",
                "org.springframework.security:spring-security-oauth2-jose",
            ]
        );
    }
}
