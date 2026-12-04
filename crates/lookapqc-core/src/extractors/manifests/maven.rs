use std::collections::HashMap;

use crate::extractors::manifests::xml::{XmlElement, parse_xml};
use crate::extractors::manifests::{is_tracked_jvm_dependency, jvm_dep_version_confidence};
use crate::model::{FactStore, RuntimeConfidence, RuntimeFact, RuntimeKind, SourceSpan};

const MAX_INTERPOLATED_LEN: usize = 256;

pub(crate) fn parse_pom_xml(rel_path: &str, bytes: &[u8], store: &mut FactStore) {
    let parsed = parse_xml(rel_path, bytes);
    store.diagnostics.extend(parsed.diagnostics);

    let Some(project) = parsed
        .roots
        .iter()
        .find(|el| el.local_name() == "project")
        .or_else(|| parsed.roots.first())
    else {
        return;
    };

    let props = collect_maven_properties(project);

    // 1. Parent POM (e.g., `spring-boot-starter-parent`).
    let mut parent_spring_boot_version: Option<String> = None;
    if let Some(parent) = project.child("parent")
        && let (Some(group_raw), Some(artifact_raw)) = (
            parent.child_text("groupId"),
            parent.child_text("artifactId"),
        )
    {
        let group = interpolate_once(group_raw, &props);
        let artifact = interpolate_once(artifact_raw, &props);
        let version = parent
            .child_text("version")
            .map(|v| interpolate_once(v, &props))
            .unwrap_or_else(|| "managed".to_string());

        if group.eq_ignore_ascii_case("org.springframework.boot")
            && jvm_dep_version_confidence(&version) == RuntimeConfidence::Exact
        {
            parent_spring_boot_version = Some(version.clone());
        }

        if is_tracked_jvm_dependency(&group, &artifact) {
            let line = parent.line.max(1);
            store.runtimes.push(RuntimeFact {
                kind: RuntimeKind::PackageDependency,
                name: format!("{group}:{artifact}"),
                version_raw: version.clone(),
                confidence: jvm_dep_version_confidence(&version),
                is_final_stage: true,
                stage_index: 0,
                span: SourceSpan::new(rel_path, line, line, 1, 1),
            });
        }
    }

    // 2. JDK compile target (`maven.compiler.release|target`, compiler plugin config, `<java.version>`).
    if let Some((version, line)) = extract_maven_jdk_target(project, &props) {
        store.runtimes.push(RuntimeFact {
            kind: RuntimeKind::JdkRuntime,
            name: "jdk".to_string(),
            version_raw: version,
            confidence: RuntimeConfidence::InferredFromBuildTarget,
            is_final_stage: true,
            stage_index: 0,
            span: SourceSpan::new(rel_path, line, line, 1, 1),
        });
    }

    // 3. Managed versions from `<dependencyManagement>` (used only as version lookup for real `<dependencies>`).
    let mut managed_versions: HashMap<(String, String), String> = HashMap::new();
    if let Some(dep_mgmt) = project.child("dependencyManagement")
        && let Some(deps) = dep_mgmt.child("dependencies")
    {
        for dep in deps.children_named("dependency") {
            if let (Some(g), Some(a), Some(v)) = (
                dep.child_text("groupId"),
                dep.child_text("artifactId"),
                dep.child_text("version"),
            ) {
                let group = interpolate_once(g, &props).to_ascii_lowercase();
                let artifact = interpolate_once(a, &props).to_ascii_lowercase();
                let version = interpolate_once(v, &props);
                managed_versions.insert((group, artifact), version);
            }
        }
    }

    // 4. Direct `<dependencies>`.
    if let Some(deps) = project.child("dependencies") {
        for dep in deps.children_named("dependency") {
            if dep
                .child_text("scope")
                .is_some_and(|s| s.eq_ignore_ascii_case("test"))
            {
                continue;
            }
            let (Some(g_raw), Some(a_raw)) =
                (dep.child_text("groupId"), dep.child_text("artifactId"))
            else {
                continue;
            };
            let group = interpolate_once(g_raw, &props);
            let artifact = interpolate_once(a_raw, &props);
            if !is_tracked_jvm_dependency(&group, &artifact) {
                continue;
            }

            let key = (group.to_ascii_lowercase(), artifact.to_ascii_lowercase());
            let version = dep
                .child_text("version")
                .map(|v| interpolate_once(v, &props))
                .or_else(|| managed_versions.get(&key).cloned())
                .or_else(|| {
                    if group.eq_ignore_ascii_case("org.springframework.boot") {
                        parent_spring_boot_version.clone()
                    } else {
                        None
                    }
                })
                .unwrap_or_else(|| "managed".to_string());

            let line = dep.line.max(1);
            store.runtimes.push(RuntimeFact {
                kind: RuntimeKind::PackageDependency,
                name: format!("{group}:{artifact}"),
                version_raw: version.clone(),
                confidence: jvm_dep_version_confidence(&version),
                is_final_stage: true,
                stage_index: 0,
                span: SourceSpan::new(rel_path, line, line, 1, 1),
            });
        }
    }
}

fn collect_maven_properties(project: &XmlElement) -> HashMap<String, String> {
    let mut props = HashMap::new();
    if let Some(ver) = project.child_text("version") {
        props.insert("project.version".to_string(), ver.to_string());
    }
    if let Some(parent) = project.child("parent")
        && let Some(pver) = parent.child_text("version")
    {
        props.insert("project.parent.version".to_string(), pver.to_string());
        props
            .entry("project.version".to_string())
            .or_insert_with(|| pver.to_string());
    }
    if let Some(prop_el) = project.child("properties") {
        for child in &prop_el.children {
            let val = child.text.trim();
            if !val.is_empty() {
                props.insert(child.local_name().to_string(), val.to_string());
            }
        }
    }
    props
}

/// One-level bounded `${property}` interpolation. Never recurses into substituted values,
/// so cyclic property definitions (`${a} -> ${b} -> ${a}`) terminate in a single pass.
fn interpolate_once(raw: &str, props: &HashMap<String, String>) -> String {
    let trimmed = raw.trim();
    if !trimmed.contains("${") {
        return trimmed.to_string();
    }

    let mut out = String::with_capacity(trimmed.len().min(MAX_INTERPOLATED_LEN));
    let mut rest = trimmed;
    while let Some(start) = rest.find("${") {
        push_bounded(&mut out, rest.get(..start).unwrap_or(""));
        let after = rest.get(start + 2..).unwrap_or("");
        if let Some(end) = after.find('}') {
            let key = after.get(..end).unwrap_or("").trim();
            if let Some(val) = props.get(key) {
                push_bounded(&mut out, val);
            } else {
                push_bounded(&mut out, "${");
                push_bounded(&mut out, key);
                push_bounded(&mut out, "}");
            }
            rest = after.get(end + 1..).unwrap_or("");
        } else {
            push_bounded(&mut out, "${");
            rest = after;
        }
        if out.len() >= MAX_INTERPOLATED_LEN {
            break;
        }
    }
    if out.len() < MAX_INTERPOLATED_LEN {
        push_bounded(&mut out, rest);
    }
    out
}

fn push_bounded(out: &mut String, s: &str) {
    let remaining = MAX_INTERPOLATED_LEN.saturating_sub(out.len());
    if remaining == 0 {
        return;
    }
    if s.len() <= remaining {
        out.push_str(s);
    } else {
        for ch in s.chars() {
            if out.len() + ch.len_utf8() > MAX_INTERPOLATED_LEN {
                break;
            }
            out.push(ch);
        }
    }
}

fn extract_maven_jdk_target(
    project: &XmlElement,
    props: &HashMap<String, String>,
) -> Option<(String, u32)> {
    // Precedence: compiler plugin `<release>` > `maven.compiler.release` >
    // compiler plugin `<target>` > `maven.compiler.target` > `java.version`.
    if let Some((ver, line)) = find_compiler_plugin_setting(project, "release", props) {
        return Some((ver, line));
    }
    if let Some((ver, line)) = find_property_jdk(project, "maven.compiler.release", props) {
        return Some((ver, line));
    }
    if let Some((ver, line)) = find_compiler_plugin_setting(project, "target", props) {
        return Some((ver, line));
    }
    if let Some((ver, line)) = find_property_jdk(project, "maven.compiler.target", props) {
        return Some((ver, line));
    }
    find_property_jdk(project, "java.version", props)
}

fn find_property_jdk(
    project: &XmlElement,
    prop_name: &str,
    props: &HashMap<String, String>,
) -> Option<(String, u32)> {
    let prop_el = project.child("properties")?.child(prop_name)?;
    let resolved = interpolate_once(prop_el.text.trim(), props);
    valid_jdk_target(&resolved).map(|v| (v, prop_el.line.max(1)))
}

fn find_compiler_plugin_setting(
    project: &XmlElement,
    tag: &str,
    props: &HashMap<String, String>,
) -> Option<(String, u32)> {
    let build = project.child("build")?;
    let plugin_lists = [
        build.child("plugins"),
        build
            .child("pluginManagement")
            .and_then(|pm| pm.child("plugins")),
    ];
    for plugins in plugin_lists.into_iter().flatten() {
        for plugin in plugins.children_named("plugin") {
            let is_compiler = plugin
                .child_text("artifactId")
                .is_some_and(|a| a == "maven-compiler-plugin");
            if !is_compiler {
                continue;
            }
            if let Some(cfg) = plugin.child("configuration")
                && let Some(setting) = cfg.child(tag)
            {
                let resolved = interpolate_once(setting.text.trim(), props);
                if let Some(v) = valid_jdk_target(&resolved) {
                    return Some((v, setting.line.max(1)));
                }
            }
        }
    }
    None
}

fn valid_jdk_target(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed.bytes().next().is_some_and(|b| b.is_ascii_digit())
        || trimmed.contains('$')
        || trimmed.contains('&')
    {
        return None;
    }
    Some(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use crate::extractors::manifests::extract;
    use crate::model::{FactStore, RuntimeConfidence, RuntimeKind};

    #[test]
    fn extracts_maven_jdk_target_interpolated_props_and_tracked_deps() {
        let pom = r#"<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <parent>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-parent</artifactId>
    <version>3.4.0</version>
  </parent>
  <properties>
    <java.version>21</java.version>
    <maven.compiler.release>${java.version}</maven.compiler.release>
    <bc.version>1.81</bc.version>
    <jjwt.version>0.12.6</jjwt.version>
    <loop.a>${loop.b}</loop.a>
    <loop.b>${loop.a}</loop.b>
  </properties>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>com.auth0</groupId>
        <artifactId>java-jwt</artifactId>
        <version>4.4.0</version>
      </dependency>
      <dependency>
        <groupId>org.bouncycastle</groupId>
        <artifactId>bctls-jdk18on</artifactId>
        <version>1.78</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-web</artifactId>
    </dependency>
    <dependency>
      <groupId>org.bouncycastle</groupId>
      <artifactId>bcprov-jdk18on</artifactId>
      <version>${bc.version}</version>
    </dependency>
    <dependency>
      <groupId>io.jsonwebtoken</groupId>
      <artifactId>jjwt-api</artifactId>
      <version>${jjwt.version}</version>
    </dependency>
    <dependency>
      <groupId>com.auth0</groupId>
      <artifactId>java-jwt</artifactId>
    </dependency>
    <dependency>
      <groupId>com.nimbusds</groupId>
      <artifactId>nimbus-jose-jwt</artifactId>
      <version>${loop.a}</version>
    </dependency>
    <dependency>
      <groupId>org.bouncycastle</groupId>
      <artifactId>bctls-jdk18on</artifactId>
      <version>1.80</version>
      <scope>test</scope>
    </dependency>
    <dependency>
      <groupId>org.slf4j</groupId>
      <artifactId>slf4j-api</artifactId>
      <version>2.0.16</version>
    </dependency>
  </dependencies>
</project>
"#;
        let mut store = FactStore::default();
        extract("pom.xml", pom.as_bytes(), &mut store);
        assert!(store.diagnostics.is_empty(), "{:?}", store.diagnostics);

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
            "org.springframework.boot:spring-boot-starter-parent",
            "3.4.0",
            RuntimeConfidence::Exact
        )));
        assert!(deps.contains(&(
            "org.springframework.boot:spring-boot-starter-web",
            "3.4.0",
            RuntimeConfidence::Exact
        )));
        assert!(deps.contains(&(
            "org.bouncycastle:bcprov-jdk18on",
            "1.81",
            RuntimeConfidence::Exact
        )));
        assert!(deps.contains(&(
            "io.jsonwebtoken:jjwt-api",
            "0.12.6",
            RuntimeConfidence::Exact
        )));
        assert!(deps.contains(&("com.auth0:java-jwt", "4.4.0", RuntimeConfidence::Exact)));
        // Circular property reference stops at one level and is marked Unknown.
        assert!(deps.contains(&(
            "com.nimbusds:nimbus-jose-jwt",
            "${loop.b}",
            RuntimeConfidence::Unknown
        )));
        // Test-scoped bctls and unmanaged/unrelated slf4j must NOT be emitted.
        assert!(!deps.iter().any(|(n, _, _)| n.contains("bctls")));
        assert!(!deps.iter().any(|(n, _, _)| n.contains("slf4j")));
    }

    #[test]
    fn extracts_maven_compiler_plugin_release_and_target() {
        let pom = r#"<project>
  <build>
    <plugins>
      <plugin>
        <groupId>org.apache.maven.plugins</groupId>
        <artifactId>maven-compiler-plugin</artifactId>
        <configuration>
          <release>27</release>
        </configuration>
      </plugin>
    </plugins>
  </build>
</project>"#;
        let mut store = FactStore::default();
        extract("service/pom.xml", pom.as_bytes(), &mut store);
        let jdk = store
            .runtimes
            .iter()
            .find(|r| r.kind == RuntimeKind::JdkRuntime)
            .expect("expected JdkRuntime from compiler plugin");
        assert_eq!(jdk.version_raw, "27");
        assert_eq!(jdk.confidence, RuntimeConfidence::InferredFromBuildTarget);
    }

    #[test]
    fn pom_xml_xxe_payload_is_never_expanded() {
        let pom = r#"<?xml version="1.0"?>
<!DOCTYPE project [
  <!ENTITY secret SYSTEM "file:///etc/passwd">
  <!ENTITY bomb "&secret;&secret;&secret;">
]>
<project>
  <properties>
    <java.version>&secret;</java.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>io.jsonwebtoken</groupId>
      <artifactId>jjwt-api</artifactId>
      <version>&bomb;</version>
    </dependency>
  </dependencies>
</project>"#;
        let mut store = FactStore::default();
        extract("pom.xml", pom.as_bytes(), &mut store);
        assert!(
            !store
                .runtimes
                .iter()
                .any(|r| r.kind == RuntimeKind::JdkRuntime)
        );
        let jjwt = store
            .runtimes
            .iter()
            .find(|r| r.name == "io.jsonwebtoken:jjwt-api")
            .expect("jjwt dep still parsed");
        assert_eq!(jjwt.version_raw, "&bomb;");
        assert_eq!(jjwt.confidence, RuntimeConfidence::Unknown);
    }

    #[test]
    fn plain_maven_pom_without_java_version_or_tracked_deps_emits_zero_facts() {
        let pom = r#"<project>
  <groupId>com.acme</groupId>
  <artifactId>plain</artifactId>
  <dependencies>
    <dependency>
      <groupId>com.google.guava</groupId>
      <artifactId>guava</artifactId>
      <version>33.0.0-jre</version>
    </dependency>
  </dependencies>
</project>"#;
        let mut store = FactStore::default();
        extract("pom.xml", pom.as_bytes(), &mut store);
        assert!(store.runtimes.is_empty());
        assert!(store.diagnostics.is_empty());
    }
}
