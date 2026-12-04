pub mod app_config;
pub mod ast;
pub mod caddy;
pub mod envoy;
pub mod manifests;
pub mod nginx;
pub mod openssh;
pub mod pem;
pub mod runtime;
pub mod schema;
pub mod terraform;

use std::collections::BTreeMap;
use std::path::Path;

use crate::model::FactStore;
use crate::walker::{FileKind, WalkedFile};

/// Extracts typed facts from a single walked file into a local `FactStore`.
///
/// Parallel callers merge per-file `FactStore` instances and sort canonically afterward.
pub fn extract_file(repo_root: &Path, file: &WalkedFile) -> FactStore {
    extract_file_with_overrides(repo_root, file, &BTreeMap::new())
}

/// Extracts typed facts from a single walked file, consulting `overrides` (keyed by
/// repo-relative POSIX path) before reading file or included contents from disk.
pub fn extract_file_with_overrides(
    repo_root: &Path,
    file: &WalkedFile,
    overrides: &BTreeMap<String, Vec<u8>>,
) -> FactStore {
    let mut store = FactStore::default();
    let has_literal_backslash = file
        .abs_path
        .strip_prefix(repo_root)
        .unwrap_or(&file.abs_path)
        .components()
        .any(|c| c.as_os_str().to_string_lossy().contains('\\'));
    let bytes = if has_literal_backslash {
        &file.bytes
    } else {
        overrides
            .get(&file.rel_path)
            .map(Vec::as_slice)
            .unwrap_or(&file.bytes)
    };

    match file.kind {
        FileKind::Dockerfile => {
            runtime::extract(&file.rel_path, bytes, file.kind, &mut store);
        }
        FileKind::RuntimeManifest => {
            manifests::extract(&file.rel_path, bytes, &mut store);
        }
        FileKind::NginxConf => {
            nginx::extract_with_overrides(repo_root, &file.rel_path, bytes, overrides, &mut store);
        }
        FileKind::SshdConfig => {
            openssh::extract(&file.rel_path, bytes, &mut store);
        }
        FileKind::EnvoyConf => {
            envoy::extract(&file.rel_path, bytes, &mut store);
        }
        FileKind::Caddyfile => {
            caddy::extract(&file.rel_path, bytes, &mut store);
        }
        FileKind::TerraformHcl => {
            terraform::extract(&file.rel_path, bytes, &mut store);
        }
        FileKind::PemOrCert | FileKind::DerCert | FileKind::SshPublicKey => {
            pem::extract(&file.rel_path, bytes, file.kind, &mut store);
        }
        FileKind::SqlSchema | FileKind::PrismaSchema => {
            schema::extract(&file.rel_path, bytes, file.kind, &mut store);
        }
        FileKind::TypeScript | FileKind::JavaScript => {
            ast::ts_js::extract(&file.rel_path, bytes, file.kind, &mut store);
        }
        FileKind::Go => {
            ast::go::extract(&file.rel_path, bytes, &mut store);
        }
        FileKind::Python => {
            ast::python::extract(&file.rel_path, bytes, &mut store);
        }
        FileKind::Java => {
            ast::jvm::java::extract(&file.rel_path, bytes, &mut store);
        }
        FileKind::Kotlin => {
            ast::jvm::kotlin::extract(&file.rel_path, bytes, &mut store);
        }
        FileKind::Scala => {
            ast::jvm::scala::extract(&file.rel_path, bytes, &mut store);
        }
        FileKind::AppConfig => {
            app_config::extract(&file.rel_path, bytes, &mut store);
        }
        FileKind::CSharp => {
            ast::csharp::extract(&file.rel_path, bytes, &mut store);
        }
    }
    store
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn csharp_file_kind_dispatches_to_csharp_extractor() {
        let root = Path::new(".");
        let file = WalkedFile {
            rel_path: "Auth.cs".to_string(),
            abs_path: PathBuf::from("Auth.cs"),
            kind: FileKind::CSharp,
            bytes: b"using System.Security.Cryptography;\nclass Auth { void F() { RSA.Create(2048); } }\n"
                .to_vec(),
        };
        let store = extract_file(root, &file);
        assert_eq!(store.cryptos.len(), 1);
        assert_eq!(store.cryptos[0].api_symbol, "RSA.Create");
    }
}
