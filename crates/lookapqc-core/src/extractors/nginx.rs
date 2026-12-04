use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use globset::Glob;

use crate::model::{
    DiagnosticKind, FactStore, ProxyDirective, ProxyFact, ProxySystem, ScanDiagnostic, SourceSpan,
    normalize_posix_path,
};

const MAX_INCLUDE_DEPTH: usize = 16;
const DEFAULT_NGINX_LARGE_HEADER_BYTES: usize = 8_192;

#[derive(Debug, Clone)]
struct Token {
    text: String,
    line: u32,
    col: u32,
}

#[derive(Debug, Clone)]
struct EffectiveEntry {
    scope_path: Vec<String>,
    fact: ProxyFact,
}

#[derive(Debug, Default, Clone)]
struct ScopeEnv {
    directives: BTreeMap<ProxyDirective, EffectiveEntry>,
}

pub fn extract(repo_root: &Path, rel_path: &str, bytes: &[u8], store: &mut FactStore) {
    extract_with_overrides(repo_root, rel_path, bytes, &BTreeMap::new(), store);
}

pub fn extract_with_overrides(
    repo_root: &Path,
    rel_path: &str,
    bytes: &[u8],
    overrides: &BTreeMap<String, Vec<u8>>,
    store: &mut FactStore,
) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        store.diagnostics.push(ScanDiagnostic {
            path: rel_path.to_string(),
            extractor: "nginx".to_string(),
            kind: DiagnosticKind::UnsupportedEncoding,
            message: "nginx configuration is not valid UTF-8".to_string(),
        });
        return;
    };

    let Ok(canon_root) = fs::canonicalize(repo_root) else {
        return;
    };
    let abs_file = repo_root.join(rel_path);
    let canon_file = fs::canonicalize(&abs_file).unwrap_or(abs_file);

    let mut visited = HashSet::new();
    visited.insert(canon_file);

    let mut collected: Vec<ProxyFact> = Vec::new();
    let mut env = ScopeEnv::default();
    let scope_path = Vec::new();

    parse_nginx_source(
        &canon_root,
        repo_root,
        rel_path,
        text,
        &scope_path,
        &mut env,
        &mut visited,
        0,
        overrides,
        &mut collected,
        store,
    );

    // Emit any remaining top-level / http directives not already flushed by child leaf blocks.
    for entry in env.directives.values() {
        collected.push(entry.fact.clone());
    }

    // Deduplicate identical (directive, span) pairs, preferring the deepest scope_path.
    collected.sort_by(|a, b| {
        a.directive
            .cmp(&b.directive)
            .then_with(|| a.span.cmp(&b.span))
            .then_with(|| b.scope_path.len().cmp(&a.scope_path.len()))
    });
    collected.dedup_by(|a, b| a.directive == b.directive && a.span == b.span);
    store.proxies.extend(collected);
}

#[allow(clippy::too_many_arguments)]
fn parse_nginx_source(
    canon_root: &Path,
    repo_root: &Path,
    rel_path: &str,
    text: &str,
    scope_path: &[String],
    env: &mut ScopeEnv,
    visited: &mut HashSet<PathBuf>,
    depth: usize,
    overrides: &BTreeMap<String, Vec<u8>>,
    collected: &mut Vec<ProxyFact>,
    store: &mut FactStore,
) {
    let tokens = tokenize_nginx(text);
    let mut idx = 0;

    parse_block_tokens(
        canon_root, repo_root, rel_path, &tokens, &mut idx, scope_path, env, visited, depth,
        overrides, collected, store, false,
    );
}

#[allow(clippy::too_many_arguments)]
fn parse_block_tokens(
    canon_root: &Path,
    repo_root: &Path,
    rel_path: &str,
    tokens: &[Token],
    idx: &mut usize,
    scope_path: &[String],
    env: &mut ScopeEnv,
    visited: &mut HashSet<PathBuf>,
    depth: usize,
    overrides: &BTreeMap<String, Vec<u8>>,
    collected: &mut Vec<ProxyFact>,
    store: &mut FactStore,
    stop_on_close_brace: bool,
) -> bool {
    let mut had_child_block = false;
    let mut stmt: Vec<Token> = Vec::new();

    while *idx < tokens.len() {
        let tok = &tokens[*idx];
        *idx += 1;

        if tok.text == "}" {
            if stop_on_close_brace {
                break;
            } else {
                stmt.clear();
                continue;
            }
        }

        if tok.text == "{" {
            if stmt.is_empty() {
                let mut child_env = env.clone();
                parse_block_tokens(
                    canon_root,
                    repo_root,
                    rel_path,
                    tokens,
                    idx,
                    scope_path,
                    &mut child_env,
                    visited,
                    depth,
                    overrides,
                    collected,
                    store,
                    true,
                );
                continue;
            }

            let block_label = stmt
                .iter()
                .map(|t| t.text.as_str())
                .collect::<Vec<_>>()
                .join(" ");
            stmt.clear();
            had_child_block = true;

            let mut child_scope = scope_path.to_vec();
            child_scope.push(block_label);

            let mut child_env = env.clone();
            let child_had_subblocks = parse_block_tokens(
                canon_root,
                repo_root,
                rel_path,
                tokens,
                idx,
                &child_scope,
                &mut child_env,
                visited,
                depth,
                overrides,
                collected,
                store,
                true,
            );

            if !child_had_subblocks {
                for entry in child_env.directives.values() {
                    let mut fact = entry.fact.clone();
                    if fact.scope_path.len() < entry.scope_path.len() {
                        fact.scope_path = entry.scope_path.clone();
                    }
                    collected.push(fact);
                }
            } else {
                // Ensure directives set directly inside this intermediate block are preserved if not overridden.
                for entry in child_env.directives.values() {
                    collected.push(entry.fact.clone());
                }
            }
            continue;
        }

        if tok.text == ";" {
            if !stmt.is_empty() {
                handle_statement(
                    canon_root, repo_root, rel_path, &stmt, scope_path, env, visited, depth,
                    overrides, collected, store,
                );
                stmt.clear();
            }
            continue;
        }

        stmt.push(tok.clone());
    }

    had_child_block
}

#[allow(clippy::too_many_arguments)]
fn handle_statement(
    canon_root: &Path,
    repo_root: &Path,
    rel_path: &str,
    stmt: &[Token],
    scope_path: &[String],
    env: &mut ScopeEnv,
    visited: &mut HashSet<PathBuf>,
    depth: usize,
    overrides: &BTreeMap<String, Vec<u8>>,
    collected: &mut Vec<ProxyFact>,
    store: &mut FactStore,
) {
    let Some(first) = stmt.first() else {
        return;
    };
    let name = first.text.as_str();
    let args: Vec<String> = stmt[1..].iter().map(|t| t.text.clone()).collect();
    let last = stmt.last().unwrap_or(first);
    let span = SourceSpan::new(
        rel_path,
        first.line,
        last.line,
        first.col,
        last.col + last.text.len() as u32,
    );

    if name.eq_ignore_ascii_case("include") {
        if let Some(pattern) = args.first() {
            resolve_include(
                canon_root, repo_root, rel_path, pattern, scope_path, env, visited, depth,
                overrides, collected, store,
            );
        }
        return;
    }

    let directive = match name {
        "ssl_protocols" => Some(ProxyDirective::SslProtocols),
        "ssl_ecdh_curve" => Some(ProxyDirective::SslEcdhCurve),
        "ssl_ciphers" => Some(ProxyDirective::SslCiphers),
        "large_client_header_buffers" => Some(ProxyDirective::LargeClientHeaderBuffers),
        "client_header_buffer_size" => Some(ProxyDirective::ClientHeaderBufferSize),
        _ => None,
    };

    let Some(dir) = directive else {
        return;
    };

    let effective_header_limit_bytes = match dir {
        ProxyDirective::LargeClientHeaderBuffers => args.get(1).and_then(|s| parse_nginx_size(s)),
        ProxyDirective::ClientHeaderBufferSize => args.first().and_then(|s| parse_nginx_size(s)),
        _ => None,
    };

    let fact = ProxyFact {
        system: ProxySystem::Nginx,
        scope_path: if scope_path.is_empty() {
            vec!["main".to_string()]
        } else {
            scope_path.to_vec()
        },
        directive: dir,
        values: args,
        effective_header_limit_bytes,
        span,
    };

    env.directives.insert(
        dir,
        EffectiveEntry {
            scope_path: if scope_path.is_empty() {
                vec!["main".to_string()]
            } else {
                scope_path.to_vec()
            },
            fact,
        },
    );
}

#[allow(clippy::too_many_arguments)]
fn resolve_include(
    canon_root: &Path,
    repo_root: &Path,
    current_rel_path: &str,
    pattern: &str,
    scope_path: &[String],
    env: &mut ScopeEnv,
    visited: &mut HashSet<PathBuf>,
    depth: usize,
    overrides: &BTreeMap<String, Vec<u8>>,
    collected: &mut Vec<ProxyFact>,
    store: &mut FactStore,
) {
    if depth >= MAX_INCLUDE_DEPTH {
        store.diagnostics.push(ScanDiagnostic {
            path: current_rel_path.to_string(),
            extractor: "nginx".to_string(),
            kind: DiagnosticKind::IncludeDepthExceeded,
            message: format!("nginx include depth exceeded {MAX_INCLUDE_DEPTH} at `{pattern}`"),
        });
        return;
    }

    // Ignore absolute host system includes such as `/etc/nginx/mime.types` safely.
    if Path::new(pattern).is_absolute() {
        return;
    }

    let current_dir = Path::new(current_rel_path)
        .parent()
        .unwrap_or_else(|| Path::new(""));
    let joined_rel = if current_dir.as_os_str().is_empty() {
        pattern.to_string()
    } else {
        format!(
            "{}/{}",
            current_dir.to_string_lossy().replace('\\', "/"),
            pattern
        )
    };

    // Guard against obvious parent-directory escapes before glob matching.
    if pattern.contains("..") {
        let candidate_abs = repo_root.join(&joined_rel);
        if let Ok(canon_cand) = fs::canonicalize(&candidate_abs) {
            if !canon_cand.starts_with(canon_root) {
                return;
            }
        } else {
            return;
        }
    }

    let Ok(glob) = Glob::new(&joined_rel) else {
        return;
    };
    let matcher = glob.compile_matcher();

    // Collect matching regular files under repo_root deterministically.
    let mut matches: Vec<PathBuf> = Vec::new();
    let search_dir = repo_root.join(current_dir);
    if search_dir.is_dir() {
        collect_files_recursive(&search_dir, &mut matches);
    }
    matches.sort();

    for abs_path in matches {
        let rel = normalize_posix_path(repo_root, &abs_path);
        if !matcher.is_match(&rel) {
            continue;
        }
        let Ok(canon_target) = fs::canonicalize(&abs_path) else {
            continue;
        };
        if !canon_target.starts_with(canon_root) {
            continue;
        }
        if !visited.insert(canon_target.clone()) {
            store.diagnostics.push(ScanDiagnostic {
                path: current_rel_path.to_string(),
                extractor: "nginx".to_string(),
                kind: DiagnosticKind::IncludeCycle,
                message: format!("cyclic nginx include detected: `{rel}`"),
            });
            continue;
        }

        let maybe_bytes = if let Some(ov) = overrides.get(&rel) {
            Some(ov.clone())
        } else {
            fs::read(&abs_path).ok()
        };

        if let Some(bytes) = maybe_bytes
            && let Ok(text) = std::str::from_utf8(&bytes)
        {
            parse_nginx_source(
                canon_root,
                repo_root,
                &rel,
                text,
                scope_path,
                env,
                visited,
                depth + 1,
                overrides,
                collected,
                store,
            );
        }

        visited.remove(&canon_target);
    }
}

fn collect_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            collect_files_recursive(&path, out);
        } else if ft.is_file() {
            out.push(path);
        }
    }
}

/// Parses Nginx size suffixes (`4k`, `8K`, `1m`, `4096`) into bytes.
pub fn parse_nginx_size(raw: &str) -> Option<usize> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let last = trimmed.chars().last()?;
    if let Some(num_str) = trimmed.strip_suffix(['k', 'K']) {
        num_str
            .parse::<usize>()
            .ok()
            .map(|v| v.saturating_mul(1024))
    } else if let Some(num_str) = trimmed.strip_suffix(['m', 'M']) {
        num_str
            .parse::<usize>()
            .ok()
            .map(|v| v.saturating_mul(1024 * 1024))
    } else if last.is_ascii_digit() {
        trimmed.parse::<usize>().ok()
    } else {
        None
    }
}

/// Computes the tightest effective header limit when Nginx proxies are present.
pub fn effective_nginx_header_limit(proxies: &[ProxyFact], default_limit: usize) -> Option<usize> {
    let has_nginx = proxies.iter().any(|p| p.system == ProxySystem::Nginx);
    if !has_nginx {
        return None;
    }
    let explicit_min = proxies
        .iter()
        .filter(|p| {
            p.system == ProxySystem::Nginx
                && p.directive == ProxyDirective::LargeClientHeaderBuffers
        })
        .filter_map(|p| p.effective_header_limit_bytes)
        .min();

    let fallback = if default_limit == 0 {
        DEFAULT_NGINX_LARGE_HEADER_BYTES
    } else {
        default_limit
    };
    Some(explicit_min.unwrap_or(fallback))
}

fn tokenize_nginx(input: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    let mut line: u32 = 1;
    let mut col: u32 = 1;

    while i < chars.len() {
        let c = chars[i];
        if c == '\n' {
            line += 1;
            col = 1;
            i += 1;
            continue;
        }
        if c.is_whitespace() {
            col += 1;
            i += 1;
            continue;
        }
        if c == '#' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if matches!(c, '{' | '}' | ';') {
            tokens.push(Token {
                text: c.to_string(),
                line,
                col,
            });
            col += 1;
            i += 1;
            continue;
        }
        if c == '"' || c == '\'' {
            let quote = c;
            let start_line = line;
            let start_col = col;
            i += 1;
            col += 1;
            let mut val = String::new();
            while i < chars.len() && chars[i] != quote {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    i += 1;
                    col += 1;
                }
                if chars[i] == '\n' {
                    line += 1;
                    col = 1;
                } else {
                    col += 1;
                }
                val.push(chars[i]);
                i += 1;
            }
            if i < chars.len() && chars[i] == quote {
                i += 1;
                col += 1;
            }
            tokens.push(Token {
                text: val,
                line: start_line,
                col: start_col,
            });
            continue;
        }

        let start_line = line;
        let start_col = col;
        let mut word = String::new();
        while i < chars.len()
            && !chars[i].is_whitespace()
            && !matches!(chars[i], '{' | '}' | ';' | '#')
        {
            word.push(chars[i]);
            i += 1;
            col += 1;
        }
        tokens.push(Token {
            text: word,
            line: start_line,
            col: start_col,
        });
    }

    tokens
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn resolves_nginx_inheritance_and_header_buffer_override() {
        let dir = tempdir().unwrap();
        let conf = r#"
http {
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve prime256v1;
    large_client_header_buffers 4 16k;

    server {
        listen 443 ssl;
        location /auth {
            large_client_header_buffers 4 4k;
        }
    }
}
"#;
        let path = dir.path().join("nginx.conf");
        fs::write(&path, conf).unwrap();

        let mut store = FactStore::default();
        extract(dir.path(), "nginx.conf", conf.as_bytes(), &mut store);

        let curve = store
            .proxies
            .iter()
            .find(|p| p.directive == ProxyDirective::SslEcdhCurve)
            .expect("should inherit ssl_ecdh_curve");
        assert_eq!(curve.values, vec!["prime256v1"]);

        let tight_header = store
            .proxies
            .iter()
            .find(|p| {
                p.directive == ProxyDirective::LargeClientHeaderBuffers
                    && p.effective_header_limit_bytes == Some(4096)
            })
            .expect("should parse 4 4k as 4096 bytes");
        assert_eq!(
            tight_header.scope_path,
            vec!["http", "server", "location /auth"]
        );
    }

    #[test]
    fn resolves_relative_includes_and_guards_cycles_and_depth() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("conf.d")).unwrap();
        fs::write(
            dir.path().join("nginx.conf"),
            "http {\n  include conf.d/*.conf;\n}\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("conf.d/a.conf"),
            "server {\n  ssl_ecdh_curve secp384r1;\n  include b.conf;\n}\n",
        )
        .unwrap();
        fs::write(dir.path().join("conf.d/b.conf"), "include a.conf;\n").unwrap();

        let mut store = FactStore::default();
        let root_bytes = fs::read(dir.path().join("nginx.conf")).unwrap();
        extract(dir.path(), "nginx.conf", &root_bytes, &mut store);

        assert!(
            store
                .proxies
                .iter()
                .any(|p| p.directive == ProxyDirective::SslEcdhCurve
                    && p.values == vec!["secp384r1"])
        );
        assert!(
            store
                .diagnostics
                .iter()
                .any(|d| d.kind == DiagnosticKind::IncludeCycle)
        );
    }

    #[test]
    fn guards_include_depth_over_16() {
        let dir = tempdir().unwrap();
        for i in 0..18 {
            let name = if i == 0 {
                "nginx.conf".to_string()
            } else {
                format!("inc{i}.conf")
            };
            let next = format!("include inc{}.conf;\n", i + 1);
            fs::write(dir.path().join(name), next).unwrap();
        }
        fs::write(dir.path().join("inc18.conf"), "ssl_protocols TLSv1.3;\n").unwrap();

        let mut store = FactStore::default();
        let bytes = fs::read(dir.path().join("nginx.conf")).unwrap();
        extract(dir.path(), "nginx.conf", &bytes, &mut store);

        assert!(
            store
                .diagnostics
                .iter()
                .any(|d| d.kind == DiagnosticKind::IncludeDepthExceeded)
        );
    }
}
