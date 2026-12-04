use std::path::Path;

use serde::{Deserialize, Serialize};

/// Canonical 1-indexed source location anchored to a repo-relative POSIX path.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SourceSpan {
    pub path: String,
    pub start_line: u32,
    pub end_line: u32,
    pub start_col: u32,
    pub end_col: u32,
}

impl SourceSpan {
    /// Constructs a span with explicit 1-indexed line and column bounds.
    pub fn new(
        path: impl Into<String>,
        start_line: u32,
        end_line: u32,
        start_col: u32,
        end_col: u32,
    ) -> Self {
        Self {
            path: path.into(),
            start_line,
            end_line,
            start_col,
            end_col,
        }
    }

    /// Formats `path:start_line` for compact agent JSON and terminal references.
    pub fn compact_ref(&self) -> String {
        format!("{}:{}", self.path, self.start_line)
    }
}

/// Normalizes a path relative to `root` using POSIX `/` separators.
pub fn normalize_posix_path(root: &Path, target: &Path) -> String {
    let rel = target.strip_prefix(root).unwrap_or(target);
    let mut parts: Vec<String> = Vec::new();
    for component in rel.components() {
        let s = component.as_os_str().to_string_lossy();
        if !s.is_empty() && s != "." {
            parts.push(s.replace('\\', "/"));
        }
    }
    if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_relative_posix_paths() {
        let root = Path::new("/tmp/repo");
        let target = Path::new("/tmp/repo/deploy/nginx/nginx.conf");
        assert_eq!(
            normalize_posix_path(root, target),
            "deploy/nginx/nginx.conf"
        );
    }

    #[test]
    fn source_span_orders_canonically() {
        let a = SourceSpan::new("a.ts", 10, 10, 1, 5);
        let b = SourceSpan::new("a.ts", 2, 2, 1, 5);
        let c = SourceSpan::new("b.ts", 1, 1, 1, 2);
        let mut items = vec![c.clone(), a.clone(), b.clone()];
        items.sort();
        assert_eq!(items, vec![b, a, c]);
    }
}
