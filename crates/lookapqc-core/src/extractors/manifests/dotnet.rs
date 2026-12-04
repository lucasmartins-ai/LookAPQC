use std::collections::{BTreeMap, HashMap, HashSet};

use crate::engines::scope::{dir_of, is_ancestor_dir};
use crate::extractors::manifests::find_line_of_needle;
use crate::extractors::manifests::xml::{XmlElement, parse_xml};
use crate::model::{
    DiagnosticKind, FactStore, RuntimeConfidence, RuntimeFact, RuntimeKind, ScanDiagnostic,
    SourceSpan,
};

const MAX_INTERPOLATED_LEN: usize = 256;
const MANAGED_VERSION_MARKER: &str = "managed";

/// Returns true when `name` is a tracked .NET JWT, crypto, or ASP.NET Core package.
pub(crate) fn is_tracked_dotnet_package(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    lower == "system.identitymodel.tokens.jwt"
        || lower == "microsoft.identitymodel"
        || lower.starts_with("microsoft.identitymodel.")
        || lower == "bouncycastle.cryptography"
        || lower == "portable.bouncycastle"
        || lower == "microsoft.aspnetcore"
        || lower.starts_with("microsoft.aspnetcore.")
}

/// Classifies a NuGet package version specifier into `Exact` vs `Unknown`.
pub(crate) fn dotnet_dep_version_confidence(version: &str) -> RuntimeConfidence {
    let v = version.trim();
    if v.is_empty()
        || v.eq_ignore_ascii_case(MANAGED_VERSION_MARKER)
        || v.eq_ignore_ascii_case("sdk")
        || v.contains('$')
        || v.contains('&')
        || v.contains('*')
        || v.contains(',')
        || v.contains('[')
        || v.contains(']')
        || v.contains('(')
        || v.contains(')')
        || !v.bytes().next().is_some_and(|b| b.is_ascii_digit())
    {
        RuntimeConfidence::Unknown
    } else {
        RuntimeConfidence::Exact
    }
}

/// Normalizes NuGet exact-pin notation `[8.19.0]` to `8.19.0`; leaves ranges untouched.
fn normalize_nuget_version(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let inner = inner.trim();
        if !inner.is_empty()
            && !inner.contains(',')
            && !inner.contains('*')
            && inner.bytes().next().is_some_and(|b| b.is_ascii_digit())
        {
            return inner.to_string();
        }
    }
    trimmed.to_string()
}

pub(crate) fn parse_csproj(rel_path: &str, bytes: &[u8], store: &mut FactStore) {
    parse_msbuild_project(rel_path, bytes, MsbuildKind::Csproj, store);
}

pub(crate) fn parse_directory_build_props(rel_path: &str, bytes: &[u8], store: &mut FactStore) {
    parse_msbuild_project(rel_path, bytes, MsbuildKind::DirectoryBuildProps, store);
}

pub(crate) fn parse_directory_packages_props(rel_path: &str, bytes: &[u8], store: &mut FactStore) {
    parse_msbuild_project(rel_path, bytes, MsbuildKind::DirectoryPackagesProps, store);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MsbuildKind {
    Csproj,
    DirectoryBuildProps,
    DirectoryPackagesProps,
}

fn parse_msbuild_project(rel_path: &str, bytes: &[u8], kind: MsbuildKind, store: &mut FactStore) {
    let parsed = parse_xml(rel_path, bytes);
    store.diagnostics.extend(parsed.diagnostics);

    let Some(project) = parsed
        .roots
        .iter()
        .find(|el| el.local_name().eq_ignore_ascii_case("project"))
        .or_else(|| parsed.roots.first())
    else {
        return;
    };

    let props = collect_msbuild_properties(project);

    // 1. Target frameworks (`<TargetFramework>` / `<TargetFrameworks>`).
    let mut emitted_tfms: Vec<String> = Vec::new();
    if matches!(kind, MsbuildKind::Csproj | MsbuildKind::DirectoryBuildProps) {
        let mut seen_tfms: HashSet<String> = HashSet::new();
        for pg in project
            .children
            .iter()
            .filter(|c| c.local_name().eq_ignore_ascii_case("propertygroup"))
        {
            for child in &pg.children {
                if !child.local_name().eq_ignore_ascii_case("targetframework")
                    && !child.local_name().eq_ignore_ascii_case("targetframeworks")
                {
                    continue;
                }
                let interpolated = interpolate_msbuild_once(child.text.trim(), &props);
                let line = child.line.max(1);
                for raw_tfm in interpolated.split(';') {
                    if let Some(ver) = parse_dotnet_tfm(raw_tfm)
                        && seen_tfms.insert(ver.clone())
                    {
                        emitted_tfms.push(ver.clone());
                        store.runtimes.push(RuntimeFact {
                            kind: RuntimeKind::DotNetRuntime,
                            name: "dotnet".to_string(),
                            version_raw: ver,
                            confidence: RuntimeConfidence::InferredFromBuildTarget,
                            is_final_stage: true,
                            stage_index: 0,
                            span: SourceSpan::new(rel_path, line, line, 1, 1),
                        });
                    }
                }
            }
        }
    }

    // 2. Web SDK (`<Project Sdk="Microsoft.NET.Sdk.Web">` or `<Sdk Name="Microsoft.NET.Sdk.Web" />`)
    // drives the Kestrel default HTTP header limit in LPQC011.
    let mut emitted_aspnetcore_app = false;
    if kind == MsbuildKind::Csproj
        && let Some(sdk_line) = find_web_sdk_line(project)
    {
        let (ver, conf) = match emitted_tfms.first() {
            Some(v) => (v.clone(), RuntimeConfidence::InferredFromBuildTarget),
            None => ("sdk".to_string(), RuntimeConfidence::Unknown),
        };
        store.runtimes.push(RuntimeFact {
            kind: RuntimeKind::PackageDependency,
            name: "Microsoft.AspNetCore.App".to_string(),
            version_raw: ver,
            confidence: conf,
            is_final_stage: true,
            stage_index: 0,
            span: SourceSpan::new(rel_path, sdk_line, sdk_line, 1, 1),
        });
        emitted_aspnetcore_app = true;
    }

    // 3. Central package management opt-out check for `Directory.Packages.props`.
    let cpm_disabled = kind == MsbuildKind::DirectoryPackagesProps
        && props
            .get("managepackageversionscentrally")
            .is_some_and(|v| v.eq_ignore_ascii_case("false"));

    // 4. `<ItemGroup>` package & framework references.
    for ig in project
        .children
        .iter()
        .filter(|c| c.local_name().eq_ignore_ascii_case("itemgroup"))
    {
        for item in &ig.children {
            let tag = item.local_name();
            if tag.eq_ignore_ascii_case("frameworkreference") {
                let Some(raw_inc) = item
                    .attr_ignore_ascii_case("include")
                    .or_else(|| item.attr_ignore_ascii_case("update"))
                else {
                    continue;
                };
                let interpolated = interpolate_msbuild_once(raw_inc, &props);
                for pkg_raw in interpolated.split(';') {
                    let pkg = pkg_raw.trim();
                    if !is_tracked_dotnet_package(pkg) {
                        continue;
                    }
                    if pkg.eq_ignore_ascii_case("Microsoft.AspNetCore.App")
                        && emitted_aspnetcore_app
                    {
                        continue;
                    }
                    let (ver, conf) = match emitted_tfms.first() {
                        Some(v) => (v.clone(), RuntimeConfidence::InferredFromBuildTarget),
                        None => ("sdk".to_string(), RuntimeConfidence::Unknown),
                    };
                    let line = item.line.max(1);
                    store.runtimes.push(RuntimeFact {
                        kind: RuntimeKind::PackageDependency,
                        name: pkg.to_string(),
                        version_raw: ver,
                        confidence: conf,
                        is_final_stage: true,
                        stage_index: 0,
                        span: SourceSpan::new(rel_path, line, line, 1, 1),
                    });
                    if pkg.eq_ignore_ascii_case("Microsoft.AspNetCore.App") {
                        emitted_aspnetcore_app = true;
                    }
                }
                continue;
            }

            let is_pkg_ref = tag.eq_ignore_ascii_case("packagereference")
                || tag.eq_ignore_ascii_case("globalpackagereference");
            let is_pkg_ver = kind == MsbuildKind::DirectoryPackagesProps
                && tag.eq_ignore_ascii_case("packageversion");

            if !is_pkg_ref && !(is_pkg_ver && !cpm_disabled) {
                continue;
            }

            let Some(raw_inc) = item
                .attr_ignore_ascii_case("include")
                .or_else(|| item.attr_ignore_ascii_case("update"))
            else {
                continue;
            };
            let inc_resolved = interpolate_msbuild_once(raw_inc, &props);

            let raw_ver = item
                .attr_ignore_ascii_case("versionoverride")
                .or_else(|| child_text_ignore_ascii_case(item, "versionoverride"))
                .or_else(|| item.attr_ignore_ascii_case("version"))
                .or_else(|| child_text_ignore_ascii_case(item, "version"));

            let version = match raw_ver {
                Some(v) => {
                    let interp = interpolate_msbuild_once(v, &props);
                    let norm = normalize_nuget_version(&interp);
                    if norm.is_empty() {
                        MANAGED_VERSION_MARKER.to_string()
                    } else {
                        norm
                    }
                }
                None => MANAGED_VERSION_MARKER.to_string(),
            };

            let conf = dotnet_dep_version_confidence(&version);
            let line = item.line.max(1);

            for pkg_raw in inc_resolved.split(';') {
                let pkg = pkg_raw.trim();
                if !is_tracked_dotnet_package(pkg) {
                    continue;
                }
                store.runtimes.push(RuntimeFact {
                    kind: RuntimeKind::PackageDependency,
                    name: pkg.to_string(),
                    version_raw: version.clone(),
                    confidence: conf,
                    is_final_stage: true,
                    stage_index: 0,
                    span: SourceSpan::new(rel_path, line, line, 1, 1),
                });
            }
        }
    }
}

pub(crate) fn parse_packages_lock_json(rel_path: &str, text: &str, store: &mut FactStore) {
    let cleaned = text.strip_prefix('\u{feff}').unwrap_or(text);
    let val: serde_json::Value = match serde_json::from_str(cleaned) {
        Ok(v) => v,
        Err(err) => {
            store.diagnostics.push(ScanDiagnostic {
                path: rel_path.to_string(),
                extractor: "runtime".to_string(),
                kind: DiagnosticKind::ParseError,
                message: format!("invalid packages.lock.json: {err}"),
            });
            return;
        }
    };

    let Some(deps_by_tfm) = val.get("dependencies").and_then(|v| v.as_object()) else {
        return;
    };

    // Sort TFMs and package names deterministically and deduplicate identical `(pkg, version)`
    // pairs across multi-targeted frameworks.
    let mut tfms: Vec<&String> = deps_by_tfm.keys().collect();
    tfms.sort();

    let mut seen: HashSet<(String, String)> = HashSet::new();
    for tfm in tfms {
        let Some(pkg_map) = deps_by_tfm.get(tfm).and_then(|v| v.as_object()) else {
            continue;
        };
        let mut pkg_names: Vec<&String> = pkg_map.keys().collect();
        pkg_names.sort();

        for pkg_name in pkg_names {
            if !is_tracked_dotnet_package(pkg_name) {
                continue;
            }
            let Some(info) = pkg_map.get(pkg_name).and_then(|v| v.as_object()) else {
                continue;
            };
            if info
                .get("type")
                .and_then(|v| v.as_str())
                .is_some_and(|t| t.eq_ignore_ascii_case("project"))
            {
                continue;
            }
            let Some(resolved) = info
                .get("resolved")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            if !seen.insert((pkg_name.to_ascii_lowercase(), resolved.to_string())) {
                continue;
            }
            let needle = format!("\"{pkg_name}\"");
            let line = find_line_of_needle(cleaned, &needle);
            store.runtimes.push(RuntimeFact {
                kind: RuntimeKind::PackageDependency,
                name: pkg_name.clone(),
                version_raw: resolved.to_string(),
                confidence: dotnet_dep_version_confidence(resolved),
                is_final_stage: true,
                stage_index: 0,
                span: SourceSpan::new(rel_path, line, line, 1, 1),
            });
        }
    }
}

pub(crate) fn parse_global_json(rel_path: &str, text: &str, store: &mut FactStore) {
    let cleaned = match strip_jsonc(text) {
        Ok(s) => s,
        Err(reason) => {
            store.diagnostics.push(ScanDiagnostic {
                path: rel_path.to_string(),
                extractor: "runtime".to_string(),
                kind: DiagnosticKind::ParseError,
                message: format!("invalid global.json: {reason}"),
            });
            return;
        }
    };
    let val: serde_json::Value = match serde_json::from_str(&cleaned) {
        Ok(v) => v,
        Err(err) => {
            store.diagnostics.push(ScanDiagnostic {
                path: rel_path.to_string(),
                extractor: "runtime".to_string(),
                kind: DiagnosticKind::ParseError,
                message: format!("invalid global.json: {err}"),
            });
            return;
        }
    };

    let Some(sdk_ver) = val
        .get("sdk")
        .and_then(|s| s.get("version"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.bytes().next().is_some_and(|b| b.is_ascii_digit()))
    else {
        return;
    };

    let line = find_line_of_needle(text, sdk_ver);
    store.runtimes.push(RuntimeFact {
        kind: RuntimeKind::DotNetRuntime,
        name: "dotnet".to_string(),
        version_raw: sdk_ver.to_string(),
        confidence: RuntimeConfidence::InferredFromBuildTarget,
        is_final_stage: true,
        stage_index: 0,
        span: SourceSpan::new(rel_path, line, line, 1, 1),
    });
}

/// Reconciles cross-file .NET manifest facts after parallel extraction (standalone helper
/// for unit tests without walked raw manifest bytes).
#[cfg(test)]
pub(crate) fn reconcile_dotnet_runtimes(store: &mut FactStore) {
    reconcile_dotnet_runtimes_with_files(store, &[]);
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CpmVersionEntry {
    Single(String, RuntimeConfidence),
    Conflict,
}

/// Reconciles cross-file .NET manifest facts after parallel extraction:
/// 1. Resolves versionless (`"managed"`) `<PackageReference>` items from the nearest ancestor
///    `Directory.Packages.props` (preserving empty/disabled files as MSBuild search barriers,
///    refusing conflicting conditional `<PackageVersion>` entries, and resolving root
///    `Directory.Build.props` refs via consuming `*.csproj` directories).
/// 2. Prunes `<PackageVersion>` catalog entries once any `*.csproj` (even factless) sits beneath
///    it while keeping `<GlobalPackageReference>` / `<PackageReference>` entries intact.
/// 3. Applies `packages.lock.json` exact-version precedence over same-directory `*.csproj` only
///    when the directory holds a single `*.csproj`.
/// 4. Lets a same-directory `*.csproj` `<TargetFramework(s)>` override `Directory.Build.props`.
pub(crate) fn reconcile_dotnet_runtimes_with_files(
    store: &mut FactStore,
    manifest_files: &[(&str, &[u8])],
) {
    let has_dotnet_manifest = !manifest_files.is_empty()
        || store
            .runtimes
            .iter()
            .any(|r| is_dotnet_manifest_path(&r.span.path));
    if !has_dotnet_manifest {
        return;
    }

    // Collect `Directory.Packages.props` barriers + `<PackageVersion>` catalogs, active
    // `<GlobalPackageReference>`/`<PackageReference>` entries, `Directory.Build.props` barriers,
    // and all `*.csproj` counts per dir.
    let mut cpm_by_dir: BTreeMap<String, HashMap<String, CpmVersionEntry>> = BTreeMap::new();
    let mut active_cpm_refs: HashSet<(String, u32, String, String)> = HashSet::new();
    let mut build_props_dirs: HashSet<String> = HashSet::new();
    let mut csproj_dirs: HashSet<String> = HashSet::new();
    let mut csproj_count_by_dir: HashMap<String, usize> = HashMap::new();
    let mut csproj_tfm_dirs: HashSet<String> = HashSet::new();
    let mut locked_by_dir: HashSet<(String, String)> = HashSet::new();

    // Seed project counts, `Directory.Build.props` barriers, and CPM barriers from all walked
    // manifest files (including factless `.csproj` and empty/disabled/untracked props files).
    for &(rel_path, bytes) in manifest_files {
        let dir = dir_of(rel_path).to_string();
        if is_csproj_path(rel_path) {
            csproj_dirs.insert(dir.clone());
            *csproj_count_by_dir.entry(dir).or_insert(0) += 1;
        } else if is_directory_build_props_path(rel_path) {
            build_props_dirs.insert(dir);
        } else if is_directory_packages_props_path(rel_path) {
            let catalog = cpm_by_dir.entry(dir).or_default();
            collect_cpm_file_metadata(rel_path, bytes, catalog, &mut active_cpm_refs);
        }
    }

    // Fallback metadata from `store.runtimes` (used when tests call `reconcile_dotnet_runtimes`
    // without passing `manifest_files`, plus lockfile and TFM tracking).
    let mut seen_csproj_paths: HashSet<String> = manifest_files
        .iter()
        .filter(|(p, _)| is_csproj_path(p))
        .map(|(p, _)| (*p).to_string())
        .collect();
    for rt in &store.runtimes {
        let path = rt.span.path.as_str();
        let dir = dir_of(path).to_string();
        if is_csproj_path(path) {
            csproj_dirs.insert(dir.clone());
            if seen_csproj_paths.insert(path.to_string()) {
                *csproj_count_by_dir.entry(dir.clone()).or_insert(0) += 1;
            }
            if rt.kind == RuntimeKind::DotNetRuntime {
                csproj_tfm_dirs.insert(dir);
            }
        } else if is_directory_build_props_path(path) {
            build_props_dirs.insert(dir);
        } else if manifest_files.is_empty()
            && is_directory_packages_props_path(path)
            && rt.kind == RuntimeKind::PackageDependency
        {
            let catalog = cpm_by_dir.entry(dir).or_default();
            record_cpm_entry(
                catalog,
                rt.name.to_ascii_lowercase(),
                rt.version_raw.clone(),
                rt.confidence,
            );
        } else if is_packages_lock_path(path)
            && rt.kind == RuntimeKind::PackageDependency
            && rt.confidence == RuntimeConfidence::Exact
        {
            locked_by_dir.insert((dir, rt.name.to_ascii_lowercase()));
        }
    }

    // 1. Resolve versionless (`managed`) `<PackageReference>` items.
    if !cpm_by_dir.is_empty() {
        for rt in &mut store.runtimes {
            if rt.kind != RuntimeKind::PackageDependency
                || !rt.version_raw.eq_ignore_ascii_case(MANAGED_VERSION_MARKER)
            {
                continue;
            }
            let path = rt.span.path.as_str();
            let target_dir = dir_of(path);
            let pkg_key = rt.name.to_ascii_lowercase();

            if is_csproj_path(path) {
                if let Some(CpmVersionEntry::Single(ver, conf)) =
                    lookup_nearest_cpm(&cpm_by_dir, target_dir, &pkg_key)
                {
                    rt.version_raw = ver.clone();
                    rt.confidence = *conf;
                }
            } else if is_directory_build_props_path(path) {
                // Check nearest CPM at/above `Directory.Build.props`, then fall back to consuming
                // descendant `*.csproj` projects (resolving only when all consuming projects agree).
                if let Some(CpmVersionEntry::Single(ver, conf)) =
                    lookup_nearest_cpm(&cpm_by_dir, target_dir, &pkg_key)
                {
                    rt.version_raw = ver.clone();
                    rt.confidence = *conf;
                } else {
                    let mut agreed: Option<(&String, RuntimeConfidence)> = None;
                    let mut conflict = false;
                    for cs_dir in &csproj_dirs {
                        if !is_ancestor_dir(target_dir, cs_dir) {
                            continue;
                        }
                        // MSBuild stops upward `Directory.Build.props` lookup at the nearest
                        // ancestor props file; ignore descendant projects shadowed by a closer
                        // `Directory.Build.props` that does not import `target_dir`.
                        let nearest_bp_dir = build_props_dirs
                            .iter()
                            .filter(|bp_dir| is_ancestor_dir(bp_dir, cs_dir))
                            .max_by_key(|bp_dir| bp_dir.len())
                            .map(String::as_str);
                        if nearest_bp_dir != Some(target_dir) {
                            continue;
                        }
                        match lookup_nearest_cpm(&cpm_by_dir, cs_dir, &pkg_key) {
                            Some(CpmVersionEntry::Single(v, c)) => match agreed {
                                None => agreed = Some((v, *c)),
                                Some((prev_v, prev_c)) if prev_v == v && prev_c == *c => {}
                                Some(_) => {
                                    conflict = true;
                                    break;
                                }
                            },
                            Some(CpmVersionEntry::Conflict) => {
                                conflict = true;
                                break;
                            }
                            None => {}
                        }
                    }
                    if !conflict && let Some((ver, conf)) = agreed {
                        rt.version_raw = ver.clone();
                        rt.confidence = conf;
                    }
                }
            }
        }
    }

    // 2. Prune superseded entries:
    //    - `<PackageVersion>` catalog entries once any `*.csproj` sits underneath it (preserving
    //      `<GlobalPackageReference>` / `<PackageReference>` active entries),
    //    - same-dir lockfile precedence when the directory has a single `*.csproj`,
    //    - same-dir `Directory.Build.props` TFM overridden by `*.csproj`.
    store.runtimes.retain(|rt| {
        let path = rt.span.path.as_str();
        let dir = dir_of(path);

        if is_directory_packages_props_path(path) && rt.kind == RuntimeKind::PackageDependency {
            let is_active_ref = active_cpm_refs.contains(&(
                path.to_string(),
                rt.span.start_line,
                rt.name.to_ascii_lowercase(),
                rt.version_raw.clone(),
            ));
            if !is_active_ref {
                let has_scoped_csproj = csproj_dirs
                    .iter()
                    .any(|cs_dir| is_ancestor_dir(dir, cs_dir));
                if has_scoped_csproj {
                    return false;
                }
            }
        }

        if rt.kind == RuntimeKind::PackageDependency
            && (is_csproj_path(path)
                || is_directory_build_props_path(path)
                || is_directory_packages_props_path(path))
            && csproj_count_by_dir.get(dir).copied().unwrap_or(0) <= 1
            && locked_by_dir.contains(&(dir.to_string(), rt.name.to_ascii_lowercase()))
        {
            return false;
        }

        if rt.kind == RuntimeKind::DotNetRuntime
            && is_directory_build_props_path(path)
            && csproj_tfm_dirs.contains(dir)
        {
            return false;
        }

        true
    });
}

fn lookup_nearest_cpm<'a>(
    cpm_by_dir: &'a BTreeMap<String, HashMap<String, CpmVersionEntry>>,
    target_dir: &str,
    pkg_key: &str,
) -> Option<&'a CpmVersionEntry> {
    // MSBuild stops searching upward at the nearest `Directory.Packages.props` directory,
    // even if that file is empty, disables CPM, or does not list `pkg_key`.
    let (_, nearest_catalog) = cpm_by_dir
        .iter()
        .filter(|(props_dir, _)| is_ancestor_dir(props_dir, target_dir))
        .max_by_key(|(props_dir, _)| props_dir.len())?;
    nearest_catalog.get(pkg_key)
}

fn record_cpm_entry(
    catalog: &mut HashMap<String, CpmVersionEntry>,
    pkg_key: String,
    version: String,
    confidence: RuntimeConfidence,
) {
    match catalog.get_mut(&pkg_key) {
        None => {
            catalog.insert(pkg_key, CpmVersionEntry::Single(version, confidence));
        }
        Some(CpmVersionEntry::Single(prev_v, prev_c))
            if *prev_v == version && *prev_c == confidence => {}
        Some(entry) => {
            *entry = CpmVersionEntry::Conflict;
        }
    }
}

fn collect_cpm_file_metadata(
    rel_path: &str,
    bytes: &[u8],
    catalog: &mut HashMap<String, CpmVersionEntry>,
    active_refs: &mut HashSet<(String, u32, String, String)>,
) {
    let parsed = parse_xml(rel_path, bytes);
    let Some(project) = parsed
        .roots
        .iter()
        .find(|el| el.local_name().eq_ignore_ascii_case("project"))
        .or_else(|| parsed.roots.first())
    else {
        return;
    };
    let props = collect_msbuild_properties(project);
    let cpm_disabled = props
        .get("managepackageversionscentrally")
        .is_some_and(|v| v.eq_ignore_ascii_case("false"));

    for ig in project
        .children
        .iter()
        .filter(|c| c.local_name().eq_ignore_ascii_case("itemgroup"))
    {
        for item in &ig.children {
            let tag = item.local_name();
            let is_active_ref_tag = tag.eq_ignore_ascii_case("globalpackagereference")
                || tag.eq_ignore_ascii_case("packagereference");
            let is_pkg_version_tag = !cpm_disabled && tag.eq_ignore_ascii_case("packageversion");
            if !is_active_ref_tag && !is_pkg_version_tag {
                continue;
            }
            let Some(raw_inc) = item
                .attr_ignore_ascii_case("include")
                .or_else(|| item.attr_ignore_ascii_case("update"))
            else {
                continue;
            };
            let inc_resolved = interpolate_msbuild_once(raw_inc, &props);
            let raw_ver = item
                .attr_ignore_ascii_case("versionoverride")
                .or_else(|| child_text_ignore_ascii_case(item, "versionoverride"))
                .or_else(|| item.attr_ignore_ascii_case("version"))
                .or_else(|| child_text_ignore_ascii_case(item, "version"));
            let version = match raw_ver {
                Some(v) => {
                    let interp = interpolate_msbuild_once(v, &props);
                    let norm = normalize_nuget_version(&interp);
                    if norm.is_empty() {
                        MANAGED_VERSION_MARKER.to_string()
                    } else {
                        norm
                    }
                }
                None => MANAGED_VERSION_MARKER.to_string(),
            };
            let conf = dotnet_dep_version_confidence(&version);
            for pkg_raw in inc_resolved.split(';') {
                let pkg = pkg_raw.trim();
                if is_tracked_dotnet_package(pkg) {
                    if is_active_ref_tag {
                        active_refs.insert((
                            rel_path.to_string(),
                            item.line.max(1),
                            pkg.to_ascii_lowercase(),
                            version.clone(),
                        ));
                    } else {
                        record_cpm_entry(catalog, pkg.to_ascii_lowercase(), version.clone(), conf);
                    }
                }
            }
        }
    }
}

pub(crate) fn is_dotnet_manifest_path(rel_path: &str) -> bool {
    is_csproj_path(rel_path)
        || is_directory_packages_props_path(rel_path)
        || is_directory_build_props_path(rel_path)
        || is_packages_lock_path(rel_path)
        || rel_path
            .rsplit('/')
            .next()
            .unwrap_or(rel_path)
            .eq_ignore_ascii_case("global.json")
}

fn is_csproj_path(rel_path: &str) -> bool {
    let lower = rel_path
        .rsplit('/')
        .next()
        .unwrap_or(rel_path)
        .to_ascii_lowercase();
    lower.ends_with(".csproj") && lower.len() > ".csproj".len()
}

fn is_directory_packages_props_path(rel_path: &str) -> bool {
    rel_path
        .rsplit('/')
        .next()
        .unwrap_or(rel_path)
        .eq_ignore_ascii_case("directory.packages.props")
}

fn is_directory_build_props_path(rel_path: &str) -> bool {
    rel_path
        .rsplit('/')
        .next()
        .unwrap_or(rel_path)
        .eq_ignore_ascii_case("directory.build.props")
}

fn is_packages_lock_path(rel_path: &str) -> bool {
    rel_path
        .rsplit('/')
        .next()
        .unwrap_or(rel_path)
        .eq_ignore_ascii_case("packages.lock.json")
}

fn find_web_sdk_line(project: &XmlElement) -> Option<u32> {
    if let Some(sdk_attr) = project.attr_ignore_ascii_case("sdk")
        && sdk_attr.split(';').any(is_web_sdk_name)
    {
        return Some(project.line.max(1));
    }
    for child in &project.children {
        if child.local_name().eq_ignore_ascii_case("sdk")
            && let Some(name) = child.attr_ignore_ascii_case("name")
            && is_web_sdk_name(name)
        {
            return Some(child.line.max(1));
        }
    }
    None
}

fn is_web_sdk_name(raw: &str) -> bool {
    let name = raw.trim().split('/').next().unwrap_or("").trim();
    name.eq_ignore_ascii_case("Microsoft.NET.Sdk.Web")
}

fn child_text_ignore_ascii_case<'a>(el: &'a XmlElement, local: &str) -> Option<&'a str> {
    let child = el
        .children
        .iter()
        .find(|c| c.local_name().eq_ignore_ascii_case(local))?;
    let t = child.text.trim();
    if t.is_empty() { None } else { Some(t) }
}

fn collect_msbuild_properties(project: &XmlElement) -> HashMap<String, String> {
    let mut props = HashMap::new();
    for pg in project
        .children
        .iter()
        .filter(|c| c.local_name().eq_ignore_ascii_case("propertygroup"))
    {
        for child in &pg.children {
            let val = child.text.trim();
            if !val.is_empty() {
                props.insert(child.local_name().to_ascii_lowercase(), val.to_string());
            }
        }
    }
    props
}

/// One-level bounded MSBuild `$(Property)` interpolation. Never recurses into substituted values,
/// so cyclic property definitions (`$(A) -> $(B) -> $(A)`) terminate in a single pass.
fn interpolate_msbuild_once(raw: &str, props: &HashMap<String, String>) -> String {
    let trimmed = raw.trim();
    if !trimmed.contains("$(") {
        return trimmed.to_string();
    }

    let mut out = String::with_capacity(trimmed.len().min(MAX_INTERPOLATED_LEN));
    let mut rest = trimmed;
    while let Some(start) = rest.find("$(") {
        push_bounded(&mut out, rest.get(..start).unwrap_or(""));
        let after = rest.get(start + 2..).unwrap_or("");
        if let Some(end) = after.find(')') {
            let key = after.get(..end).unwrap_or("").trim();
            if let Some(val) = props.get(&key.to_ascii_lowercase()) {
                push_bounded(&mut out, val);
            } else {
                push_bounded(&mut out, "$(");
                push_bounded(&mut out, key);
                push_bounded(&mut out, ")");
            }
            rest = after.get(end + 1..).unwrap_or("");
        } else {
            push_bounded(&mut out, "$(");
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

/// Parses a .NET Target Framework Moniker (TFM) into a `major.minor` (or `major.minor.patch`)
/// runtime version. Returns `None` for `.NET Standard` (`netstandard*`) or unrecognized/unresolved
/// expressions.
pub(crate) fn parse_dotnet_tfm(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('$') || trimmed.contains('&') {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let base = lower.split('-').next().unwrap_or(&lower);
    if base.starts_with("netstandard") {
        return None;
    }

    if let Some(rest) = base.strip_prefix("netcoreapp") {
        return validate_dotted_version(rest);
    }

    if let Some(rest) = base.strip_prefix("net") {
        if rest.contains('.') {
            return validate_dotted_version(rest);
        }
        // Classic .NET Framework TFMs (`net48`, `net472`, `net461`, `net45`, `net35`).
        if matches!(rest.len(), 2 | 3)
            && rest.bytes().all(|b| b.is_ascii_digit())
            && matches!(rest.as_bytes()[0], b'2' | b'3' | b'4')
        {
            let bytes = rest.as_bytes();
            let major = (bytes[0] - b'0') as u32;
            let minor = (bytes[1] - b'0') as u32;
            if bytes.len() == 3 {
                let patch = (bytes[2] - b'0') as u32;
                return Some(format!("{major}.{minor}.{patch}"));
            }
            return Some(format!("{major}.{minor}"));
        }
    }

    None
}

fn validate_dotted_version(raw: &str) -> Option<String> {
    let mut parts = raw.split('.');
    let major = parts.next()?;
    let minor = parts.next()?;
    if major.is_empty()
        || minor.is_empty()
        || !major.bytes().all(|b| b.is_ascii_digit())
        || !minor.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    if let Some(extra) = parts.next() {
        if extra.is_empty() || !extra.bytes().all(|b| b.is_ascii_digit()) || parts.next().is_some()
        {
            return None;
        }
        return Some(format!("{major}.{minor}.{extra}"));
    }
    Some(format!("{major}.{minor}"))
}

/// Strips optional UTF-8 BOM, JSONC comments (`//`, `/* ... */`), and trailing commas before
/// `]` or `}` without altering string literals. Returns `Err` on unterminated block comments.
pub(crate) fn strip_jsonc(input: &str) -> Result<String, &'static str> {
    let src = input.strip_prefix('\u{feff}').unwrap_or(input);
    let bytes = src.as_bytes();
    let mut no_comments = String::with_capacity(src.len());
    let mut in_string = false;
    let mut escaped = false;
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            let ch = src[i..].chars().next().unwrap_or('\0');
            no_comments.push(ch);
            i += ch.len_utf8();
            continue;
        }

        if b == b'"' {
            in_string = true;
            no_comments.push('"');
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
            let mut closed = false;
            let mut saw_newline = false;
            while i + 1 < bytes.len() {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                if bytes[i] == b'\n' {
                    no_comments.push('\n');
                    saw_newline = true;
                }
                i += 1;
            }
            if !closed {
                return Err("unterminated block comment");
            }
            // Emit whitespace so removing `/* ... */` never fuses adjacent tokens (`32/*c*/768`).
            if !saw_newline {
                no_comments.push(' ');
            }
            continue;
        }

        let ch = src[i..].chars().next().unwrap_or('\0');
        no_comments.push(ch);
        i += ch.len_utf8();
    }

    // Second pass: remove trailing commas immediately preceding `}` or `]` outside strings,
    // rejecting stray commas inside empty containers (`{,}`, `[,]`).
    let nb = no_comments.as_bytes();
    let mut out = String::with_capacity(no_comments.len());
    in_string = false;
    escaped = false;
    let mut prev_sig: Option<u8> = None;
    let mut j = 0;
    while j < nb.len() {
        let b = nb[j];
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
                prev_sig = Some(b'"');
            }
            let ch = no_comments[j..].chars().next().unwrap_or('\0');
            out.push(ch);
            j += ch.len_utf8();
            continue;
        }
        if b == b'"' {
            in_string = true;
            out.push('"');
            j += 1;
            continue;
        }
        if b == b',' {
            let mut look = j + 1;
            while look < nb.len() && nb[look].is_ascii_whitespace() {
                look += 1;
            }
            let follows_value = prev_sig.is_some_and(|p| !matches!(p, b'{' | b'[' | b',' | b':'));
            if follows_value && look < nb.len() && (nb[look] == b'}' || nb[look] == b']') {
                j += 1;
                continue;
            }
        }
        if !b.is_ascii_whitespace() {
            prev_sig = Some(b);
        }
        let ch = no_comments[j..].chars().next().unwrap_or('\0');
        out.push(ch);
        j += ch.len_utf8();
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extractors::manifests::extract;

    #[test]
    fn extracts_multitargeting_csproj_and_tracked_packages() {
        let csproj = r#"<Project Sdk="Microsoft.NET.Sdk.Web">
  <PropertyGroup>
    <TargetFrameworks>net8.0;net10.0-windows;netstandard2.0</TargetFrameworks>
    <IdentityModelVer>8.19.0</IdentityModelVer>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="System.IdentityModel.Tokens.Jwt" Version="$(IdentityModelVer)" />
    <PackageReference Include="Microsoft.IdentityModel.Tokens" Version="[8.19.0]" />
    <PackageReference Include="BouncyCastle.Cryptography" Version="2.4.0" />
    <PackageReference Include="Portable.BouncyCastle" Version="1.9.0" />
    <PackageReference Include="Microsoft.AspNetCore.Authentication.JwtBearer" Version="10.0.*" />
    <PackageReference Include="Newtonsoft.Json" Version="13.0.3" />
  </ItemGroup>
</Project>
"#;
        let mut store = FactStore::default();
        extract("src/Api/Api.csproj", csproj.as_bytes(), &mut store);
        assert!(store.diagnostics.is_empty(), "{:?}", store.diagnostics);

        let tfms: Vec<(&str, RuntimeConfidence)> = store
            .runtimes
            .iter()
            .filter(|r| r.kind == RuntimeKind::DotNetRuntime)
            .map(|r| (r.version_raw.as_str(), r.confidence))
            .collect();
        // `netstandard2.0` is an API surface and must not emit a runtime version.
        assert_eq!(
            tfms,
            vec![
                ("8.0", RuntimeConfidence::InferredFromBuildTarget),
                ("10.0", RuntimeConfidence::InferredFromBuildTarget),
            ]
        );

        let deps: Vec<(&str, &str, RuntimeConfidence)> = store
            .runtimes
            .iter()
            .filter(|r| r.kind == RuntimeKind::PackageDependency)
            .map(|r| (r.name.as_str(), r.version_raw.as_str(), r.confidence))
            .collect();

        assert!(deps.contains(&(
            "Microsoft.AspNetCore.App",
            "8.0",
            RuntimeConfidence::InferredFromBuildTarget
        )));
        assert!(deps.contains(&(
            "System.IdentityModel.Tokens.Jwt",
            "8.19.0",
            RuntimeConfidence::Exact
        )));
        assert!(deps.contains(&(
            "Microsoft.IdentityModel.Tokens",
            "8.19.0",
            RuntimeConfidence::Exact
        )));
        assert!(deps.contains(&(
            "BouncyCastle.Cryptography",
            "2.4.0",
            RuntimeConfidence::Exact
        )));
        assert!(deps.contains(&("Portable.BouncyCastle", "1.9.0", RuntimeConfidence::Exact)));
        assert!(deps.contains(&(
            "Microsoft.AspNetCore.Authentication.JwtBearer",
            "10.0.*",
            RuntimeConfidence::Unknown
        )));
        assert!(!deps.iter().any(|(n, _, _)| n.contains("Newtonsoft")));
    }

    #[test]
    fn central_package_management_resolves_managed_refs_and_respects_version_override() {
        let props = r#"<Project>
  <PropertyGroup>
    <ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally>
  </PropertyGroup>
  <ItemGroup>
    <PackageVersion Include="Microsoft.IdentityModel.Tokens" Version="8.19.0" />
    <PackageVersion Include="System.IdentityModel.Tokens.Jwt" Version="8.19.0" />
    <PackageVersion Include="BouncyCastle.Cryptography" Version="2.4.0" />
  </ItemGroup>
</Project>
"#;
        let csproj = r#"<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net10.0</TargetFramework>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Microsoft.IdentityModel.Tokens" />
    <PackageReference Include="System.IdentityModel.Tokens.Jwt" VersionOverride="8.23.0" />
  </ItemGroup>
</Project>
"#;
        let mut store = FactStore::default();
        extract("Directory.Packages.props", props.as_bytes(), &mut store);
        extract("src/Auth/Auth.csproj", csproj.as_bytes(), &mut store);
        reconcile_dotnet_runtimes(&mut store);

        let deps: Vec<(&str, &str, &str, RuntimeConfidence)> = store
            .runtimes
            .iter()
            .filter(|r| r.kind == RuntimeKind::PackageDependency)
            .map(|r| {
                (
                    r.span.path.as_str(),
                    r.name.as_str(),
                    r.version_raw.as_str(),
                    r.confidence,
                )
            })
            .collect();

        assert!(deps.contains(&(
            "src/Auth/Auth.csproj",
            "Microsoft.IdentityModel.Tokens",
            "8.19.0",
            RuntimeConfidence::Exact
        )));
        assert!(deps.contains(&(
            "src/Auth/Auth.csproj",
            "System.IdentityModel.Tokens.Jwt",
            "8.23.0",
            RuntimeConfidence::Exact
        )));
        // Unreferenced BouncyCastle from the root CPM catalog must not bleed into Auth.csproj.
        assert!(!deps.iter().any(|(_, n, _, _)| n.contains("BouncyCastle")));
    }

    #[test]
    fn packages_lock_json_takes_precedence_over_csproj_and_cpm() {
        let csproj = r#"<Project Sdk="Microsoft.NET.Sdk.Web">
  <PropertyGroup>
    <TargetFramework>net10.0</TargetFramework>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Microsoft.IdentityModel.Tokens" Version="8.0.*" />
    <PackageReference Include="BouncyCastle.Cryptography" Version="2.3.0" />
  </ItemGroup>
</Project>
"#;
        let lock = r#"{
  "version": 1,
  "dependencies": {
    "net10.0": {
      "Microsoft.IdentityModel.Tokens": {
        "type": "Direct",
        "requested": "[8.0.*, )",
        "resolved": "8.19.1"
      },
      "System.IdentityModel.Tokens.Jwt": {
        "type": "Transitive",
        "resolved": "8.19.1"
      },
      "BouncyCastle.Cryptography": {
        "type": "Direct",
        "requested": "[2.3.0, )",
        "resolved": "2.4.0"
      },
      "MySharedLib": {
        "type": "Project"
      }
    }
  }
}"#;
        let mut store = FactStore::default();
        extract("src/Api/Api.csproj", csproj.as_bytes(), &mut store);
        extract("src/Api/packages.lock.json", lock.as_bytes(), &mut store);
        reconcile_dotnet_runtimes(&mut store);

        let deps: Vec<(&str, &str, &str, RuntimeConfidence)> = store
            .runtimes
            .iter()
            .filter(|r| r.kind == RuntimeKind::PackageDependency)
            .map(|r| {
                (
                    r.span.path.as_str(),
                    r.name.as_str(),
                    r.version_raw.as_str(),
                    r.confidence,
                )
            })
            .collect();

        assert!(deps.contains(&(
            "src/Api/packages.lock.json",
            "Microsoft.IdentityModel.Tokens",
            "8.19.1",
            RuntimeConfidence::Exact
        )));
        assert!(deps.contains(&(
            "src/Api/packages.lock.json",
            "System.IdentityModel.Tokens.Jwt",
            "8.19.1",
            RuntimeConfidence::Exact
        )));
        assert!(deps.contains(&(
            "src/Api/packages.lock.json",
            "BouncyCastle.Cryptography",
            "2.4.0",
            RuntimeConfidence::Exact
        )));
        // The weaker/older csproj entries must be superseded by the lockfile.
        assert!(!deps.iter().any(|(p, n, _, _)| {
            *p == "src/Api/Api.csproj" && *n == "Microsoft.IdentityModel.Tokens"
        }));
        assert!(!deps.iter().any(|(p, n, _, _)| {
            *p == "src/Api/Api.csproj" && *n == "BouncyCastle.Cryptography"
        }));
        // The Web SDK framework dependency stays intact.
        assert!(deps.contains(&(
            "src/Api/Api.csproj",
            "Microsoft.AspNetCore.App",
            "10.0",
            RuntimeConfidence::InferredFromBuildTarget
        )));
    }

    #[test]
    fn extracts_directory_build_props_and_global_json_with_same_dir_override() {
        let build_props = r#"<Project>
  <PropertyGroup>
    <TargetFramework>net8.0</TargetFramework>
  </PropertyGroup>
  <ItemGroup>
    <FrameworkReference Include="Microsoft.AspNetCore.App" />
  </ItemGroup>
</Project>
"#;
        let csproj = r#"<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net10.0</TargetFramework>
  </PropertyGroup>
</Project>
"#;
        let global_json =
            "\u{feff}{\n  // SDK pin\n  \"sdk\": {\n    \"version\": \"10.0.100\",\n  }\n}\n";

        let mut store = FactStore::default();
        extract("Directory.Build.props", build_props.as_bytes(), &mut store);
        extract("App.csproj", csproj.as_bytes(), &mut store);
        extract("global.json", global_json.as_bytes(), &mut store);
        reconcile_dotnet_runtimes(&mut store);
        assert!(store.diagnostics.is_empty(), "{:?}", store.diagnostics);

        let runtimes: Vec<(&str, &str)> = store
            .runtimes
            .iter()
            .filter(|r| r.kind == RuntimeKind::DotNetRuntime)
            .map(|r| (r.span.path.as_str(), r.version_raw.as_str()))
            .collect();
        // Same-dir App.csproj overrides Directory.Build.props TFM; global.json stays.
        assert!(runtimes.contains(&("App.csproj", "10.0")));
        assert!(runtimes.contains(&("global.json", "10.0.100")));
        assert!(!runtimes.iter().any(|(p, _)| *p == "Directory.Build.props"));

        // FrameworkReference from Directory.Build.props is preserved.
        assert!(store.runtimes.iter().any(|r| {
            r.kind == RuntimeKind::PackageDependency && r.name == "Microsoft.AspNetCore.App"
        }));
    }

    #[test]
    fn handles_xxe_malformed_json_and_plain_csproj_safely() {
        let xxe_csproj = r#"<?xml version="1.0"?>
<!DOCTYPE Project [
  <!ENTITY secret SYSTEM "file:///etc/passwd">
]>
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>&secret;</TargetFramework>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Microsoft.IdentityModel.Tokens" Version="&secret;" />
  </ItemGroup>
</Project>"#;
        let mut store = FactStore::default();
        extract("Xxe.csproj", xxe_csproj.as_bytes(), &mut store);
        assert!(
            !store
                .runtimes
                .iter()
                .any(|r| r.kind == RuntimeKind::DotNetRuntime)
        );
        let tok = store
            .runtimes
            .iter()
            .find(|r| r.name == "Microsoft.IdentityModel.Tokens")
            .expect("tracked package still recorded");
        assert_eq!(tok.version_raw, "&secret;");
        assert_eq!(tok.confidence, RuntimeConfidence::Unknown);

        let mut bad_json = FactStore::default();
        extract("global.json", b"{ broken", &mut bad_json);
        extract("packages.lock.json", b"{ broken", &mut bad_json);
        assert_eq!(bad_json.diagnostics.len(), 2);
        assert!(
            bad_json
                .diagnostics
                .iter()
                .all(|d| d.kind == DiagnosticKind::ParseError)
        );

        let plain = r#"<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="Serilog" Version="4.0.0" />
  </ItemGroup>
</Project>"#;
        let mut plain_store = FactStore::default();
        extract("Plain.csproj", plain.as_bytes(), &mut plain_store);
        assert!(plain_store.runtimes.is_empty());
        assert!(plain_store.diagnostics.is_empty());
    }

    #[test]
    fn deduplicates_multitargeted_packages_lock_and_parses_classic_netfx_tfms() {
        assert_eq!(parse_dotnet_tfm("net10.0"), Some("10.0".to_string()));
        assert_eq!(
            parse_dotnet_tfm("net8.0-windows10.0.19041.0"),
            Some("8.0".to_string())
        );
        assert_eq!(parse_dotnet_tfm("netcoreapp3.1"), Some("3.1".to_string()));
        assert_eq!(parse_dotnet_tfm("net48"), Some("4.8".to_string()));
        assert_eq!(parse_dotnet_tfm("net472"), Some("4.7.2".to_string()));
        assert_eq!(parse_dotnet_tfm("netstandard2.0"), None);
        assert_eq!(parse_dotnet_tfm("$(CustomTfm)"), None);

        let lock = r#"{
  "version": 1,
  "dependencies": {
    "net8.0": {
      "Microsoft.IdentityModel.Tokens": { "type": "Direct", "resolved": "8.19.0" }
    },
    "net10.0": {
      "Microsoft.IdentityModel.Tokens": { "type": "Direct", "resolved": "8.19.0" }
    }
  }
}"#;
        let mut store = FactStore::default();
        extract("packages.lock.json", lock.as_bytes(), &mut store);
        assert_eq!(store.runtimes.len(), 1);
        assert_eq!(store.runtimes[0].name, "Microsoft.IdentityModel.Tokens");
        assert_eq!(store.runtimes[0].version_raw, "8.19.0");
        assert_eq!(store.runtimes[0].confidence, RuntimeConfidence::Exact);
    }

    #[test]
    fn scan_repo_reconciles_cpm_and_lockfile_end_to_end() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("Directory.Packages.props"),
            r#"<Project>
  <PropertyGroup><ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally></PropertyGroup>
  <ItemGroup>
    <PackageVersion Include="Microsoft.IdentityModel.Tokens" Version="8.19.0" />
    <PackageVersion Include="System.IdentityModel.Tokens.Jwt" Version="8.19.0" />
  </ItemGroup>
</Project>"#,
        )
        .unwrap();
        std::fs::create_dir_all(dir.path().join("src/Api")).unwrap();
        std::fs::write(
            dir.path().join("src/Api/Api.csproj"),
            r#"<Project Sdk="Microsoft.NET.Sdk.Web">
  <PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Microsoft.IdentityModel.Tokens" />
    <PackageReference Include="System.IdentityModel.Tokens.Jwt" />
  </ItemGroup>
</Project>"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("src/Api/packages.lock.json"),
            r#"{
  "version": 1,
  "dependencies": {
    "net10.0": {
      "System.IdentityModel.Tokens.Jwt": { "type": "Direct", "resolved": "8.23.0" }
    }
  }
}"#,
        )
        .unwrap();

        let report = crate::scan_repo(dir.path(), &crate::LookapqcConfig::default(), None).unwrap();
        assert!(report.diagnostics.is_empty(), "{:?}", report.diagnostics);
    }

    #[test]
    fn cpm_hardening_barriers_global_refs_factless_csproj_multi_csproj_and_conflicts() {
        // 1. Subdirectory `src/Directory.Packages.props` (even disabled/empty) acts as an
        //    MSBuild barrier so `src/App.csproj` does NOT inherit root CPM versions.
        let root_cpm = br#"<Project>
  <PropertyGroup><ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally></PropertyGroup>
  <ItemGroup>
    <PackageVersion Include="Microsoft.IdentityModel.Tokens" Version="8.19.0" />
    <GlobalPackageReference Include="BouncyCastle.Cryptography" Version="2.4.0" />
  </ItemGroup>
</Project>"#;
        let sub_cpm = br#"<Project>
  <PropertyGroup><ManagePackageVersionsCentrally>false</ManagePackageVersionsCentrally></PropertyGroup>
</Project>"#;
        let sub_csproj = br#"<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup>
  <ItemGroup><PackageReference Include="Microsoft.IdentityModel.Tokens" /></ItemGroup>
</Project>"#;
        let mut st1 = FactStore::default();
        extract("Directory.Packages.props", root_cpm, &mut st1);
        extract("src/Directory.Packages.props", sub_cpm, &mut st1);
        extract("src/App.csproj", sub_csproj, &mut st1);
        reconcile_dotnet_runtimes_with_files(
            &mut st1,
            &[
                ("Directory.Packages.props", root_cpm),
                ("src/Directory.Packages.props", sub_cpm),
                ("src/App.csproj", sub_csproj),
            ],
        );
        let tok = st1
            .runtimes
            .iter()
            .find(|r| r.span.path == "src/App.csproj" && r.name == "Microsoft.IdentityModel.Tokens")
            .expect("App.csproj managed ref present");
        assert_eq!(tok.version_raw, "managed");
        assert_eq!(tok.confidence, RuntimeConfidence::Unknown);
        // `<GlobalPackageReference>` in root `Directory.Packages.props` survives catalog pruning.
        assert!(st1.runtimes.iter().any(|r| {
            r.span.path == "Directory.Packages.props" && r.name == "BouncyCastle.Cryptography"
        }));

        // 2. Root `Directory.Build.props` managed ref resolves via consuming `src/Directory.Packages.props`,
        //    and a factless `src/Empty.csproj` still prunes unused CPM catalog entries.
        let build_props = br#"<Project>
  <PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup>
  <ItemGroup><PackageReference Include="Microsoft.IdentityModel.Tokens" /></ItemGroup>
</Project>"#;
        let src_cpm = br#"<Project>
  <ItemGroup>
    <PackageVersion Include="Microsoft.IdentityModel.Tokens" Version="8.21.0" />
    <PackageVersion Include="Portable.BouncyCastle" Version="1.9.0" />
  </ItemGroup>
</Project>"#;
        let empty_csproj = br#"<Project Sdk="Microsoft.NET.Sdk" />"#;
        let mut st2 = FactStore::default();
        extract("Directory.Build.props", build_props, &mut st2);
        extract("src/Directory.Packages.props", src_cpm, &mut st2);
        extract("src/Empty.csproj", empty_csproj, &mut st2);
        reconcile_dotnet_runtimes_with_files(
            &mut st2,
            &[
                ("Directory.Build.props", build_props),
                ("src/Directory.Packages.props", src_cpm),
                ("src/Empty.csproj", empty_csproj),
            ],
        );
        let inherited = st2
            .runtimes
            .iter()
            .find(|r| {
                r.span.path == "Directory.Build.props" && r.name == "Microsoft.IdentityModel.Tokens"
            })
            .expect("Directory.Build.props ref resolved");
        assert_eq!(inherited.version_raw, "8.21.0");
        assert_eq!(inherited.confidence, RuntimeConfidence::Exact);
        assert!(
            !st2.runtimes
                .iter()
                .any(|r| r.name == "Portable.BouncyCastle")
        );

        // 3. Two `*.csproj` files sharing one folder do not let `packages.lock.json` erase the
        //    other project's package version.
        let csproj_a = br#"<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup><PackageReference Include="Microsoft.IdentityModel.Tokens" Version="8.10.0" /></ItemGroup>
</Project>"#;
        let csproj_b = br#"<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup><PackageReference Include="Microsoft.IdentityModel.Tokens" Version="8.20.0" /></ItemGroup>
</Project>"#;
        let lock = br#"{"version":1,"dependencies":{"net10.0":{"Microsoft.IdentityModel.Tokens":{"type":"Direct","resolved":"8.10.0"}}}}"#;
        let mut st3 = FactStore::default();
        extract("shared/A.csproj", csproj_a, &mut st3);
        extract("shared/B.csproj", csproj_b, &mut st3);
        extract("shared/packages.lock.json", lock, &mut st3);
        reconcile_dotnet_runtimes_with_files(
            &mut st3,
            &[
                ("shared/A.csproj", csproj_a),
                ("shared/B.csproj", csproj_b),
                ("shared/packages.lock.json", lock),
            ],
        );
        assert!(
            st3.runtimes
                .iter()
                .any(|r| r.span.path == "shared/B.csproj" && r.version_raw == "8.20.0")
        );

        // 4. Conflicting conditional `<PackageVersion>` entries stay unresolved (`managed` / `Unknown`).
        let conflict_cpm = br#"<Project>
  <ItemGroup Condition="'$(TargetFramework)' == 'net8.0'">
    <PackageVersion Include="Microsoft.IdentityModel.Tokens" Version="8.0.0" />
  </ItemGroup>
  <ItemGroup Condition="'$(TargetFramework)' == 'net10.0'">
    <PackageVersion Include="Microsoft.IdentityModel.Tokens" Version="8.19.0" />
  </ItemGroup>
</Project>"#;
        let mut st4 = FactStore::default();
        extract("Directory.Packages.props", conflict_cpm, &mut st4);
        extract("App.csproj", sub_csproj, &mut st4);
        reconcile_dotnet_runtimes_with_files(
            &mut st4,
            &[
                ("Directory.Packages.props", conflict_cpm),
                ("App.csproj", sub_csproj),
            ],
        );
        let conflicted = st4
            .runtimes
            .iter()
            .find(|r| r.span.path == "App.csproj" && r.name == "Microsoft.IdentityModel.Tokens")
            .expect("conflicted ref present");
        assert_eq!(conflicted.version_raw, "managed");
        assert_eq!(conflicted.confidence, RuntimeConfidence::Unknown);

        // 5. Minified `Directory.Packages.props` with `<GlobalPackageReference>` and unused
        //    `<PackageVersion>` on the SAME line still prunes the unused `<PackageVersion>`.
        let minified_cpm = br#"<Project><ItemGroup><GlobalPackageReference Include="Microsoft.IdentityModel.Tokens" Version="8.19.0" /><PackageVersion Include="BouncyCastle.Cryptography" Version="2.6.0" /></ItemGroup></Project>"#;
        let mut st5 = FactStore::default();
        extract("Directory.Packages.props", minified_cpm, &mut st5);
        extract("src/Empty.csproj", empty_csproj, &mut st5);
        reconcile_dotnet_runtimes_with_files(
            &mut st5,
            &[
                ("Directory.Packages.props", minified_cpm),
                ("src/Empty.csproj", empty_csproj),
            ],
        );
        assert!(
            st5.runtimes
                .iter()
                .any(|r| r.name == "Microsoft.IdentityModel.Tokens" && r.version_raw == "8.19.0")
        );
        assert!(
            !st5.runtimes
                .iter()
                .any(|r| r.name == "BouncyCastle.Cryptography"),
            "unused PackageVersion on same line as GlobalPackageReference must be pruned: {:?}",
            st5.runtimes
        );

        // 6. Intermediate `src/Directory.Build.props` blocks root `Directory.Build.props` from
        //    inheriting `src/Directory.Packages.props` CPM versions via `src/Empty.csproj`.
        let child_bp = br#"<Project />"#;
        let mut st6 = FactStore::default();
        extract("Directory.Build.props", build_props, &mut st6);
        extract("src/Directory.Build.props", child_bp, &mut st6);
        extract("src/Directory.Packages.props", src_cpm, &mut st6);
        extract("src/Empty.csproj", empty_csproj, &mut st6);
        reconcile_dotnet_runtimes_with_files(
            &mut st6,
            &[
                ("Directory.Build.props", build_props),
                ("src/Directory.Build.props", child_bp),
                ("src/Directory.Packages.props", src_cpm),
                ("src/Empty.csproj", empty_csproj),
            ],
        );
        let root_ref = st6
            .runtimes
            .iter()
            .find(|r| {
                r.span.path == "Directory.Build.props" && r.name == "Microsoft.IdentityModel.Tokens"
            })
            .expect("root Directory.Build.props ref present");
        assert_eq!(root_ref.version_raw, "managed");
        assert_eq!(root_ref.confidence, RuntimeConfidence::Unknown);
    }
}
