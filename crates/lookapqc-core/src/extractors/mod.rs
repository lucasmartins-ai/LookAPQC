pub mod ast;
pub mod nginx;
pub mod openssh;
pub mod pem;
pub mod runtime;
pub mod schema;

use std::path::Path;

use crate::model::FactStore;
use crate::walker::{FileKind, WalkedFile};

/// Extracts typed facts from a single walked file into a local `FactStore`.
///
/// Parallel callers merge per-file `FactStore` instances and sort canonically afterward.
pub fn extract_file(repo_root: &Path, file: &WalkedFile) -> FactStore {
    let mut store = FactStore::default();
    match file.kind {
        FileKind::RuntimeManifest | FileKind::Dockerfile => {
            runtime::extract(&file.rel_path, &file.bytes, file.kind, &mut store);
        }
        FileKind::NginxConf => {
            nginx::extract(repo_root, &file.rel_path, &file.bytes, &mut store);
        }
        FileKind::SshdConfig => {
            openssh::extract(&file.rel_path, &file.bytes, &mut store);
        }
        FileKind::PemOrCert | FileKind::DerCert | FileKind::SshPublicKey => {
            pem::extract(&file.rel_path, &file.bytes, file.kind, &mut store);
        }
        FileKind::SqlSchema | FileKind::PrismaSchema => {
            schema::extract(&file.rel_path, &file.bytes, file.kind, &mut store);
        }
        FileKind::TypeScript | FileKind::JavaScript => {
            ast::ts_js::extract(&file.rel_path, &file.bytes, file.kind, &mut store);
        }
        FileKind::Go => {
            ast::go::extract(&file.rel_path, &file.bytes, &mut store);
        }
        FileKind::Python => {
            ast::python::extract(&file.rel_path, &file.bytes, &mut store);
        }
    }
    store
}
