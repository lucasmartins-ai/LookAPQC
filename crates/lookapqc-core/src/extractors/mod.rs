pub mod runtime;

use std::path::Path;

use crate::model::FactStore;
use crate::walker::{FileKind, WalkedFile};

/// Extracts typed facts from a single walked file into a local `FactStore`.
///
/// Parallel callers merge per-file `FactStore` instances and sort canonically afterward.
pub fn extract_file(repo_root: &Path, file: &WalkedFile) -> FactStore {
    let _ = repo_root;
    let mut store = FactStore::default();
    match file.kind {
        FileKind::RuntimeManifest | FileKind::Dockerfile => {
            runtime::extract(&file.rel_path, &file.bytes, file.kind, &mut store);
        }
        _ => {}
    }
    store
}
