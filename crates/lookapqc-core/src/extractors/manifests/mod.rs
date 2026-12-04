pub mod cargo;
pub mod dotnet;
pub mod go;
pub mod gradle;
pub mod java_version;
pub mod maven;
pub mod npm;
pub mod python;
pub mod sbt;
pub mod xml;

use crate::model::{DiagnosticKind, FactStore, RuntimeConfidence, ScanDiagnostic};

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
        "pom.xml" => maven::parse_pom_xml(rel_path, bytes, store),
        "build.gradle" | "build.gradle.kts" => gradle::parse_build_gradle(rel_path, text, store),
        "settings.gradle" | "settings.gradle.kts" => {
            // Ignored for dependencies per specification §4.3.
        }
        "build.sbt" => sbt::parse_build_sbt(rel_path, text, store),
        ".java-version" => java_version::parse_java_version_file(rel_path, text, store),
        ".sdkmanrc" => java_version::parse_sdkmanrc(rel_path, text, store),
        ".tool-versions" => java_version::parse_tool_versions(rel_path, text, store),
        "global.json" => dotnet::parse_global_json(rel_path, text, store),
        "packages.lock.json" => dotnet::parse_packages_lock_json(rel_path, text, store),
        _ if lower == "directory.packages.props" => {
            dotnet::parse_directory_packages_props(rel_path, bytes, store)
        }
        _ if lower == "directory.build.props" => {
            dotnet::parse_directory_build_props(rel_path, bytes, store)
        }
        _ if lower.ends_with(".csproj") && lower.len() > ".csproj".len() => {
            dotnet::parse_csproj(rel_path, bytes, store)
        }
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

/// Returns true when `(group_id, artifact_id)` is a tracked JVM PQC/TLS/JWT/app-server library.
pub(crate) fn is_tracked_jvm_dependency(group_id: &str, artifact_id: &str) -> bool {
    let g = group_id.trim().to_ascii_lowercase();
    let a = artifact_id.trim().to_ascii_lowercase();
    if a.is_empty() {
        return false;
    }

    // Bouncy Castle (`bcprov*`, `bctls*`, `bcjsse`)
    if (g == "org.bouncycastle" || g.is_empty())
        && (a.starts_with("bcprov") || a.starts_with("bctls") || a == "bcjsse")
    {
        return true;
    }
    // JJWT (`io.jsonwebtoken:jjwt*`)
    if g == "io.jsonwebtoken" && (a == "jjwt" || a.starts_with("jjwt-")) {
        return true;
    }
    // Nimbus JOSE + JWT
    if g == "com.nimbusds" && a == "nimbus-jose-jwt" {
        return true;
    }
    // Auth0 java-jwt
    if g == "com.auth0" && a == "java-jwt" {
        return true;
    }
    // Spring Boot (drives the Spring Boot default HTTP request header limit in LPQC011)
    if g == "org.springframework.boot" && (a == "spring-boot" || a.starts_with("spring-boot-")) {
        return true;
    }
    // Spring Security OAuth2 JOSE (`NimbusJwtEncoder` / `JwsHeader`)
    if g == "org.springframework.security" && a == "spring-security-oauth2-jose" {
        return true;
    }

    false
}

/// Classifies whether a JVM dependency version string is concrete (`Exact`) or unresolved/dynamic (`Unknown`).
pub(crate) fn jvm_dep_version_confidence(version: &str) -> RuntimeConfidence {
    let v = version.trim();
    if v.is_empty()
        || !v.bytes().next().is_some_and(|b| b.is_ascii_digit())
        || v.contains('$')
        || v.contains('[')
        || v.contains('(')
        || v.contains('+')
        || v.contains('*')
        || v.eq_ignore_ascii_case("latest")
        || v.eq_ignore_ascii_case("release")
    {
        RuntimeConfidence::Unknown
    } else {
        RuntimeConfidence::Exact
    }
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

    #[test]
    fn settings_gradle_files_are_ignored_without_emitting_facts() {
        let mut store = FactStore::default();
        extract(
            "settings.gradle.kts",
            b"rootProject.name = \"demo\"\ninclude(\"app\")\n",
            &mut store,
        );
        extract(
            "settings.gradle",
            b"rootProject.name = 'demo'\n",
            &mut store,
        );
        assert!(store.runtimes.is_empty());
        assert!(store.diagnostics.is_empty());
    }
}
