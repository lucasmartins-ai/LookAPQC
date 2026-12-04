use globset::{Glob, GlobMatcher};

use crate::config::ServiceScopeRule;
use crate::error::CoreError;
use crate::model::RuntimeFact;

struct CompiledService {
    matchers: Vec<GlobMatcher>,
}

/// Resolves service boundaries across monorepos using optional `[[services]]` glob rules
/// from `lookapqc.toml` and nearest-ancestor directory scoping as fallback.
pub struct ServiceScopeResolver {
    services: Vec<CompiledService>,
}

impl ServiceScopeResolver {
    pub fn new(rules: &[ServiceScopeRule]) -> Result<Self, CoreError> {
        let mut services = Vec::with_capacity(rules.len());
        for rule in rules {
            let mut matchers = Vec::with_capacity(rule.paths.len());
            for pattern in &rule.paths {
                let glob = Glob::new(pattern).map_err(|source| CoreError::GlobCompileError {
                    pattern: pattern.clone(),
                    source,
                })?;
                matchers.push(glob.compile_matcher());
            }
            services.push(CompiledService { matchers });
        }
        Ok(Self { services })
    }

    /// Returns the index of the first configured `[[services]]` rule matching `path`.
    pub fn explicit_service_index(&self, path: &str) -> Option<usize> {
        self.services
            .iter()
            .position(|svc| svc.matchers.iter().any(|m| m.is_match(path)))
    }

    /// Selects items belonging to `target_path`'s service scope:
    /// - If `target_path` matches a `[[services]]` entry, returns matching items from that service only.
    /// - Otherwise, excludes items assigned to explicit services and keeps items at the deepest
    ///   ancestor directory relative to `target_path`.
    pub fn scoped_items<'a, T>(
        &self,
        target_path: &str,
        items: &'a [T],
        path_of: impl Fn(&T) -> &str,
        predicate: impl Fn(&T) -> bool,
    ) -> Vec<&'a T> {
        if let Some(svc_idx) = self.explicit_service_index(target_path) {
            return items
                .iter()
                .filter(|item| {
                    predicate(item) && self.explicit_service_index(path_of(item)) == Some(svc_idx)
                })
                .collect();
        }

        let target_dir = dir_of(target_path);
        let candidates: Vec<&T> = items
            .iter()
            .filter(|item| {
                let p = path_of(item);
                predicate(item)
                    && self.explicit_service_index(p).is_none()
                    && is_ancestor_dir(dir_of(p), target_dir)
            })
            .collect();

        let Some(max_dir_len) = candidates
            .iter()
            .map(|item| dir_of(path_of(item)).len())
            .max()
        else {
            return Vec::new();
        };

        candidates
            .into_iter()
            .filter(|item| dir_of(path_of(item)).len() == max_dir_len)
            .collect()
    }

    pub fn scoped_runtimes<'a>(
        &self,
        target_path: &str,
        runtimes: &'a [RuntimeFact],
        predicate: impl Fn(&RuntimeFact) -> bool,
    ) -> Vec<&'a RuntimeFact> {
        self.scoped_items(target_path, runtimes, |r| r.span.path.as_str(), predicate)
    }

    /// Resolves the logical service scope key for `path`:
    /// - Explicit `[[services]]` index when configured, or
    /// - Deepest ancestor directory containing a container/proxy deployment runtime (`Dockerfile`
    ///   `OsBaseImage`/`OpenSslHint`/`EnvoyRuntime`/`CaddyRuntime`/`OpenSshRuntime`), falling back
    ///   to repo root `""`. A nested `src/package.json` alone never isolates `src/` from `deploy/`.
    pub fn service_key<'a>(&self, path: &str, runtimes: &'a [RuntimeFact]) -> ScopeKey<'a> {
        if let Some(svc_idx) = self.explicit_service_index(path) {
            return ScopeKey::Explicit(svc_idx);
        }
        let target_dir = dir_of(path);
        let best = runtimes
            .iter()
            .filter(|r| {
                (matches!(
                    r.kind,
                    crate::model::RuntimeKind::OsBaseImage
                        | crate::model::RuntimeKind::OpenSslHint
                        | crate::model::RuntimeKind::EnvoyRuntime
                        | crate::model::RuntimeKind::CaddyRuntime
                        | crate::model::RuntimeKind::OpenSshRuntime
                ) || (r.kind == crate::model::RuntimeKind::JdkRuntime
                    && r.is_final_stage
                    && matches!(
                        r.confidence,
                        crate::model::RuntimeConfidence::Exact
                            | crate::model::RuntimeConfidence::InferredFromBaseImage
                    )))
                    && self.explicit_service_index(&r.span.path).is_none()
            })
            .map(|r| dir_of(&r.span.path))
            .filter(|rt_dir| is_ancestor_dir(rt_dir, target_dir))
            .max_by_key(|rt_dir| rt_dir.len())
            .unwrap_or("");
        ScopeKey::Directory(best)
    }

    /// True when two paths belong to the same explicit service or resolve to the same
    /// deepest runtime root directory (for example `deploy/nginx.conf` and `src/auth.ts` under root).
    pub fn same_service(&self, a_path: &str, b_path: &str, runtimes: &[RuntimeFact]) -> bool {
        self.service_key(a_path, runtimes) == self.service_key(b_path, runtimes)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ScopeKey<'a> {
    Explicit(usize),
    Directory(&'a str),
}

pub fn dir_of(path: &str) -> &str {
    match path.rsplit_once('/') {
        Some((dir, _)) => dir,
        None => "",
    }
}

pub fn is_ancestor_dir(ancestor: &str, target_dir: &str) -> bool {
    if ancestor.is_empty() {
        return true;
    }
    target_dir == ancestor
        || target_dir
            .strip_prefix(ancestor)
            .is_some_and(|rest| rest.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{RuntimeConfidence, RuntimeKind, SourceSpan};

    fn os_rt(path: &str, image: &str) -> RuntimeFact {
        RuntimeFact {
            kind: RuntimeKind::OsBaseImage,
            name: image.into(),
            version_raw: image.into(),
            confidence: RuntimeConfidence::InferredFromBaseImage,
            is_final_stage: true,
            stage_index: 1,
            span: SourceSpan::new(path, 1, 1, 1, 16),
        }
    }

    #[test]
    fn nearest_ancestor_isolates_monorepo_siblings_and_overrides_root() {
        let runtimes = vec![
            os_rt("Dockerfile", "debian:bookworm"),
            os_rt("services/gateway/Dockerfile", "alpine:3.22"),
        ];
        let resolver = ServiceScopeResolver::new(&[]).unwrap();

        let gw = resolver.scoped_runtimes("services/gateway/nginx/nginx.conf", &runtimes, |_| true);
        assert_eq!(gw.len(), 1);
        assert_eq!(gw[0].name, "alpine:3.22");

        let leg = resolver.scoped_runtimes("services/legacy/nginx.conf", &runtimes, |_| true);
        assert_eq!(leg.len(), 1);
        assert_eq!(leg[0].name, "debian:bookworm");

        // Ensure sibling `services/legacy-v2/nginx.conf` does NOT match prefix `services/legacy`!
        let v2_only = vec![os_rt("services/legacy/Dockerfile", "debian:bookworm")];
        let v2 = resolver.scoped_runtimes("services/legacy-v2/nginx.conf", &v2_only, |_| true);
        assert!(v2.is_empty());
    }

    #[test]
    fn explicit_services_config_maps_split_directories() {
        let rules = vec![ServiceScopeRule {
            name: "gateway".into(),
            paths: vec!["docker/gateway/**".into(), "infra/gateway/**".into()],
        }];
        let resolver = ServiceScopeResolver::new(&rules).unwrap();
        let runtimes = vec![
            os_rt("Dockerfile", "debian:bookworm"),
            os_rt("docker/gateway/Dockerfile", "alpine:3.22"),
        ];

        let gw = resolver.scoped_runtimes("infra/gateway/nginx.conf", &runtimes, |_| true);
        assert_eq!(gw.len(), 1);
        assert_eq!(gw[0].name, "alpine:3.22");

        // Root Dockerfile stays untouched for unmapped paths, and explicit service doesn't leak.
        let root_nginx = resolver.scoped_runtimes("nginx.conf", &runtimes, |_| true);
        assert_eq!(root_nginx.len(), 1);
        assert_eq!(root_nginx[0].name, "debian:bookworm");
    }

    #[test]
    fn shared_root_correlates_deploy_nginx_and_src_auth() {
        let resolver = ServiceScopeResolver::new(&[]).unwrap();
        let nested_pkg = vec![RuntimeFact {
            kind: RuntimeKind::NodeRuntime,
            name: "node".into(),
            version_raw: "22".into(),
            confidence: RuntimeConfidence::Exact,
            is_final_stage: true,
            stage_index: 0,
            span: SourceSpan::new("src/package.json", 1, 1, 1, 16),
        }];
        assert!(resolver.same_service("deploy/nginx.conf", "src/auth.ts", &nested_pkg));
        assert!(resolver.same_service("prisma/schema.prisma", "src/auth.ts", &nested_pkg));

        let mono = vec![
            os_rt("services/gateway/Dockerfile", "alpine:3.22"),
            os_rt("services/auth/Dockerfile", "debian:bookworm"),
        ];
        assert!(!resolver.same_service(
            "services/gateway/deploy/nginx.conf",
            "services/auth/src/auth.ts",
            &mono
        ));
    }
}
