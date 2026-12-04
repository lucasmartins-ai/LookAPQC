//! Versioned compatibility database (`compat/*.toml`).
//!
//! The database holds every version boundary and base-image mapping the correlation engines
//! use to decide whether a runtime negotiates hybrid PQC key exchange by default. It is
//! embedded at compile time and validated on load; every entry must carry a primary `source`
//! URL and a `last_verified` date.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;

use crate::config::CompatConfig;
use crate::error::CoreError;

/// Embedded database files, in a fixed order so loading is deterministic.
const EMBEDDED_FILES: &[(&str, &str)] = &[
    (
        "app-servers.toml",
        include_str!("../../../../compat/app-servers.toml"),
    ),
    (
        "base-images.toml",
        include_str!("../../../../compat/base-images.toml"),
    ),
    (
        "bouncycastle.toml",
        include_str!("../../../../compat/bouncycastle.toml"),
    ),
    ("caddy.toml", include_str!("../../../../compat/caddy.toml")),
    (
        "dotnet.toml",
        include_str!("../../../../compat/dotnet.toml"),
    ),
    ("envoy.toml", include_str!("../../../../compat/envoy.toml")),
    (
        "golang.toml",
        include_str!("../../../../compat/golang.toml"),
    ),
    ("jdk.toml", include_str!("../../../../compat/jdk.toml")),
    (
        "jwt-libraries.toml",
        include_str!("../../../../compat/jwt-libraries.toml"),
    ),
    (
        "openssh.toml",
        include_str!("../../../../compat/openssh.toml"),
    ),
    (
        "openssl.toml",
        include_str!("../../../../compat/openssl.toml"),
    ),
    (
        "orm-defaults.toml",
        include_str!("../../../../compat/orm-defaults.toml"),
    ),
];

const SUPPORTED_SCHEMA: u32 = 1;

/// Largest override file accepted; the embedded files are a few KB each.
const MAX_OVERRIDE_FILE_BYTES: u64 = 1_048_576;

/// Resolves `[compat] db_dir` against `root` and canonicalizes it. Refuses any symlink
/// (final or intermediate) and anything that is not a directory.
pub fn resolve_db_dir(root: &Path, db_dir: &str) -> Result<PathBuf, CoreError> {
    let raw = db_dir.trim();
    if raw.is_empty() || raw.contains('\0') {
        return Err(invalid(db_dir, "db_dir must be a non-empty path"));
    }
    let candidate = Path::new(raw);
    let mut cur = if candidate.is_absolute() {
        PathBuf::new()
    } else {
        let root_meta = fs::symlink_metadata(root).map_err(|source| CoreError::IoError {
            path: root.to_path_buf(),
            source,
        })?;
        if root_meta.file_type().is_symlink() {
            return Err(invalid(raw, "scan root must not be a symlink"));
        }
        fs::canonicalize(root).map_err(|source| CoreError::IoError {
            path: root.to_path_buf(),
            source,
        })?
    };

    for comp in candidate.components() {
        match comp {
            Component::Prefix(prefix) => cur.push(prefix.as_os_str()),
            Component::RootDir => cur.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                cur.pop();
            }
            Component::Normal(part) => {
                cur.push(part);
                let meta = fs::symlink_metadata(&cur).map_err(|source| CoreError::IoError {
                    path: cur.clone(),
                    source,
                })?;
                if meta.file_type().is_symlink() {
                    if let Some(expanded) = expand_macos_system_root_alias(&cur) {
                        cur = expanded;
                    } else {
                        return Err(invalid(raw, "db_dir must not be or traverse a symlink"));
                    }
                }
            }
        }
    }

    let meta = fs::symlink_metadata(&cur).map_err(|source| CoreError::IoError {
        path: cur.clone(),
        source,
    })?;
    if meta.file_type().is_symlink() {
        return Err(invalid(raw, "db_dir must not be a symlink"));
    }
    if !meta.is_dir() {
        return Err(invalid(raw, "db_dir must be a directory"));
    }
    fs::canonicalize(&cur).map_err(|source| CoreError::IoError { path: cur, source })
}

/// On macOS, `/var`, `/tmp` and `/etc` are OS-managed symlinks into `/private/*`. Expanding
/// only those top-level aliases in place lets `tempdir()` absolute paths work and keeps
/// subsequent `..` traversal aligned with the real filesystem while still rejecting every
/// user-created symlink below them.
fn expand_macos_system_root_alias(path: &Path) -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        match path.to_str() {
            Some("/var") => Some(PathBuf::from("/private/var")),
            Some("/tmp") => Some(PathBuf::from("/private/tmp")),
            Some("/etc") => Some(PathBuf::from("/private/etc")),
            _ => None,
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        None
    }
}

/// Opens an override `.toml` file without following symlinks (enforced via `O_NOFOLLOW` where
/// supported and post-open metadata/inode identity checks) and reads at most
/// `MAX_OVERRIDE_FILE_BYTES` bytes.
fn read_override_file_bounded(path: &Path, label: &str) -> Result<Vec<u8>, CoreError> {
    let io_err = |source| CoreError::IoError {
        path: path.to_path_buf(),
        source,
    };
    let pre_meta = fs::symlink_metadata(path).map_err(io_err)?;
    if pre_meta.file_type().is_symlink() || !pre_meta.is_file() {
        return Err(invalid(
            label,
            "override file must be a regular file, not a symlink",
        ));
    }
    if pre_meta.len() > MAX_OVERRIDE_FILE_BYTES {
        return Err(invalid(
            label,
            format!("override file exceeds {MAX_OVERRIDE_FILE_BYTES} bytes"),
        ));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if let Some(flag) = o_nofollow_flag() {
            opts.custom_flags(flag);
        }
    }

    let file = opts.open(path).map_err(|err| {
        if is_eloop(&err) {
            invalid(label, "override file must be a regular file, not a symlink")
        } else {
            io_err(err)
        }
    })?;

    let fd_meta = file.metadata().map_err(io_err)?;
    if !fd_meta.is_file() {
        return Err(invalid(
            label,
            "override file must be a regular file, not a symlink",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fd_meta.dev() != pre_meta.dev() || fd_meta.ino() != pre_meta.ino() {
            return Err(invalid(
                label,
                "override file changed while opening (possible symlink race)",
            ));
        }
    }

    let mut buf = Vec::new();
    let limit = MAX_OVERRIDE_FILE_BYTES.saturating_add(1);
    file.take(limit).read_to_end(&mut buf).map_err(io_err)?;
    if buf.len() as u64 > MAX_OVERRIDE_FILE_BYTES {
        return Err(invalid(
            label,
            format!("override file exceeds {MAX_OVERRIDE_FILE_BYTES} bytes"),
        ));
    }
    Ok(buf)
}

#[cfg(unix)]
fn o_nofollow_flag() -> Option<i32> {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        Some(0x0100)
    }
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
    ))]
    {
        Some(0x20000)
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        Some(0x10000)
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "aarch64",
                target_arch = "arm"
            )
        )
    )))]
    {
        None
    }
}

fn is_eloop(err: &std::io::Error) -> bool {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        err.raw_os_error() == Some(62)
    }
    #[cfg(target_os = "linux")]
    {
        err.raw_os_error() == Some(40)
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "linux"
    )))]
    {
        let _ = err;
        false
    }
}

/// True when the final path segment of an image pattern carries a non-empty `:tag`
/// (rejecting registry `host:port/repo` without a tag and `@digest` refs that are stripped
/// before matching).
fn has_explicit_image_tag(pattern: &str) -> bool {
    if pattern.contains('@') {
        return false;
    }
    let last = pattern.rsplit('/').next().unwrap_or(pattern);
    matches!(last.split_once(':'), Some((name, tag)) if !name.is_empty() && !tag.is_empty())
}

/// Component whose behavior a database entry describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
pub enum CompatOwner {
    #[serde(rename = "go_tls")]
    GoTls,
    #[serde(rename = "openssl")]
    OpenSsl,
    #[serde(rename = "jsse")]
    Jsse,
    #[serde(rename = "bouncy_castle")]
    BouncyCastle,
    #[serde(rename = "dotnet_os")]
    DotNetOs,
    #[serde(rename = "rustls_aws_lc")]
    RustlsAwsLc,
    #[serde(rename = "rustls_ring")]
    RustlsRing,
    #[serde(rename = "openssh")]
    OpenSsh,
    #[serde(rename = "envoy")]
    Envoy,
    #[serde(rename = "caddy")]
    Caddy,
    #[serde(rename = "dotnet_runtime")]
    DotNetRuntime,
    #[serde(rename = "spring_boot")]
    SpringBoot,
    #[serde(rename = "tomcat")]
    Tomcat,
    #[serde(rename = "kestrel")]
    Kestrel,
    #[serde(rename = "jpa")]
    Jpa,
    #[serde(rename = "ef_core")]
    EfCore,
    #[serde(rename = "jwt_library")]
    JwtLibrary,
}

/// What a base image ships besides its OS (used to recognize runtime images).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
pub enum ImageProvides {
    #[serde(rename = "jdk")]
    Jdk,
    #[serde(rename = "dotnet")]
    DotNet,
}

/// `major.minor` version boundary (`"27"` parses as `27.0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CompatVersion {
    pub major: u32,
    pub minor: u32,
}

impl CompatVersion {
    pub fn as_tuple(self) -> (u32, u32) {
        (self.major, self.minor)
    }

    fn parse(raw: &str) -> Option<Self> {
        let mut parts = raw.split('.');
        let major = parse_number(parts.next()?)?;
        let minor = match parts.next() {
            Some(m) => parse_number(m)?,
            None => 0,
        };
        if parts.next().is_some() {
            return None;
        }
        Some(Self { major, minor })
    }
}

impl std::fmt::Display for CompatVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

fn parse_number(raw: &str) -> Option<u32> {
    if raw.is_empty() || raw.len() > 6 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse().ok()
}

/// A validated version-boundary or behavior entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompatEntry {
    pub id: String,
    pub owner: CompatOwner,
    /// Library, package or setting the entry is about when an owner has several
    /// (`io.jsonwebtoken:jjwt-api`, `server.max-http-request-header-size`).
    pub component: Option<String>,
    pub compatible_from: Option<CompatVersion>,
    /// Numeric default the entry documents (bytes for header limits, characters for columns).
    pub default_value: Option<u64>,
    pub default_behavior: String,
    pub exceptions: Vec<String>,
    pub source: String,
    pub last_verified: String,
}

/// A validated container base-image mapping (substring patterns → OS family and OpenSSL).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseImageEntry {
    pub id: String,
    pub patterns: Vec<String>,
    /// When true, a pattern must equal the full lowercase image reference (registry, path and
    /// tag) instead of being a substring of it; used for floating vendor tags.
    pub exact: bool,
    pub os_family: String,
    pub openssl: Option<CompatVersion>,
    pub provides: Option<ImageProvides>,
    pub exceptions: Vec<String>,
    pub source: String,
    pub last_verified: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    schema: u32,
    db_version: Option<String>,
    #[serde(default)]
    entry: Vec<RawEntry>,
    #[serde(default)]
    image: Vec<RawImage>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntry {
    id: String,
    owner: CompatOwner,
    component: Option<String>,
    compatible_from: Option<String>,
    default_value: Option<u64>,
    default_behavior: String,
    #[serde(default)]
    exceptions: Vec<String>,
    source: String,
    last_verified: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawImage {
    id: String,
    patterns: Vec<String>,
    #[serde(default)]
    exact: bool,
    os_family: String,
    openssl: Option<String>,
    provides: Option<ImageProvides>,
    #[serde(default)]
    exceptions: Vec<String>,
    source: String,
    last_verified: String,
}

/// Parsed, validated compatibility database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompatDb {
    db_version: String,
    overridden: bool,
    entries: BTreeMap<String, CompatEntry>,
    /// Base images in file order; earlier entries win on overlapping patterns.
    images: Vec<BaseImageEntry>,
}

/// One parsed file before it is merged into a `CompatDb`.
#[derive(Debug)]
struct ParsedFile {
    db_version: Option<String>,
    entries: Vec<CompatEntry>,
    images: Vec<BaseImageEntry>,
}

fn invalid(file: &str, message: impl Into<String>) -> CoreError {
    CoreError::CompatDbInvalid {
        file: file.to_string(),
        message: message.into(),
    }
}

fn parse_file(file: &str, text: &str) -> Result<ParsedFile, CoreError> {
    let raw: RawFile = toml::from_str(text).map_err(|err| invalid(file, err.to_string()))?;
    if raw.schema != SUPPORTED_SCHEMA {
        return Err(invalid(
            file,
            format!(
                "unsupported schema {} (expected {SUPPORTED_SCHEMA})",
                raw.schema
            ),
        ));
    }

    let mut entries = Vec::with_capacity(raw.entry.len());
    for e in raw.entry {
        check_common(file, &e.id, &e.source, &e.last_verified)?;
        if e.default_behavior.trim().is_empty() {
            return Err(invalid(
                file,
                format!("entry `{}` has empty default_behavior", e.id),
            ));
        }
        let compatible_from = match e.compatible_from.as_deref() {
            Some(raw_version) => Some(CompatVersion::parse(raw_version).ok_or_else(|| {
                invalid(
                    file,
                    format!("entry `{}` has malformed version `{raw_version}`", e.id),
                )
            })?),
            None => None,
        };
        if e.component.as_deref().is_some_and(|c| c.trim().is_empty()) {
            return Err(invalid(
                file,
                format!("entry `{}` has empty component", e.id),
            ));
        }
        entries.push(CompatEntry {
            id: e.id,
            owner: e.owner,
            component: e.component,
            compatible_from,
            default_value: e.default_value,
            default_behavior: e.default_behavior,
            exceptions: e.exceptions,
            source: e.source,
            last_verified: e.last_verified,
        });
    }

    let mut images = Vec::with_capacity(raw.image.len());
    for i in raw.image {
        check_common(file, &i.id, &i.source, &i.last_verified)?;
        if i.patterns.is_empty() || i.patterns.iter().any(|p| p.trim().is_empty()) {
            return Err(invalid(
                file,
                format!("image `{}` needs non-empty patterns", i.id),
            ));
        }
        if i.patterns
            .iter()
            .any(|p| p.bytes().any(|b| b.is_ascii_uppercase()))
        {
            return Err(invalid(
                file,
                format!("image `{}` patterns must be lowercase", i.id),
            ));
        }
        if i.exact && i.patterns.iter().any(|p| !has_explicit_image_tag(p)) {
            return Err(invalid(
                file,
                format!("image `{}` exact patterns must include a tag", i.id),
            ));
        }
        if i.openssl.is_none() && i.provides.is_none() {
            return Err(invalid(
                file,
                format!("image `{}` needs openssl or provides", i.id),
            ));
        }
        let openssl = match i.openssl.as_deref() {
            Some(raw_version) => Some(CompatVersion::parse(raw_version).ok_or_else(|| {
                invalid(
                    file,
                    format!("image `{}` has malformed version `{raw_version}`", i.id),
                )
            })?),
            None => None,
        };
        images.push(BaseImageEntry {
            id: i.id,
            patterns: i.patterns,
            exact: i.exact,
            os_family: i.os_family,
            openssl,
            provides: i.provides,
            exceptions: i.exceptions,
            source: i.source,
            last_verified: i.last_verified,
        });
    }

    Ok(ParsedFile {
        db_version: raw.db_version,
        entries,
        images,
    })
}

fn check_common(file: &str, id: &str, source: &str, last_verified: &str) -> Result<(), CoreError> {
    if id.trim().is_empty()
        || !id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        return Err(invalid(
            file,
            format!("id `{id}` must be non-empty lowercase kebab-case"),
        ));
    }
    if !(source.starts_with("https://") && source.len() > "https://".len()) {
        return Err(invalid(file, format!("`{id}` needs an https source URL")));
    }
    if !is_iso_date(last_verified) {
        return Err(invalid(
            file,
            format!("`{id}` has invalid last_verified `{last_verified}` (expected YYYY-MM-DD)"),
        ));
    }
    Ok(())
}

fn is_iso_date(raw: &str) -> bool {
    let b = raw.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let digits = |r: std::ops::Range<usize>| -> Option<u32> {
        raw.get(r)
            .filter(|s| s.bytes().all(|c| c.is_ascii_digit()))?
            .parse()
            .ok()
    };
    matches!(
        (digits(0..4), digits(5..7), digits(8..10)),
        (Some(y), Some(m), Some(d)) if y >= 2000 && (1..=12).contains(&m) && (1..=31).contains(&d)
    )
}

impl CompatDb {
    /// Loads the embedded database and applies the `[compat] db_dir` override, if configured.
    /// Returns the preloaded database directly when config loading already resolved and
    /// validated it (e.g. under MCP workspace confinement).
    pub fn load(root: &Path, config: &CompatConfig) -> Result<Self, CoreError> {
        if let Some(ref preloaded) = config.resolved_db {
            return Ok(preloaded.clone());
        }
        let mut db = Self::load_embedded()?;
        if let Some(dir) = config.db_dir.as_deref() {
            let dir = resolve_db_dir(root, dir)?;
            db.apply_override_dir(&dir)?;
        }
        Ok(db)
    }

    /// Loads the embedded database and merges an already-resolved, canonicalized override
    /// directory. Used by config loaders and MCP confinement so the directory is validated
    /// and read in one step without later path re-resolution.
    pub fn load_from_resolved_dir(dir: &Path) -> Result<Self, CoreError> {
        let mut db = Self::load_embedded()?;
        db.apply_override_dir(dir)?;
        Ok(db)
    }

    /// Merges every `*.toml` file of `dir` (sorted by name, non-recursive) by `id`: an override
    /// entry replaces the embedded entry with the same `id` or adds a new one.
    fn apply_override_dir(&mut self, dir: &Path) -> Result<(), CoreError> {
        let io_err = |path: &Path, source| CoreError::IoError {
            path: path.to_path_buf(),
            source,
        };
        let dir_meta = fs::symlink_metadata(dir).map_err(|e| io_err(dir, e))?;
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return Err(invalid(
                &dir.display().to_string(),
                "db_dir must be a regular directory, not a symlink",
            ));
        }
        let mut files = Vec::new();
        for item in fs::read_dir(dir).map_err(|e| io_err(dir, e))? {
            let item = item.map_err(|e| io_err(dir, e))?;
            let path = item.path();
            if path.extension().and_then(|e| e.to_str()) != Some("toml") {
                continue;
            }
            files.push(path);
        }
        files.sort();
        if files.is_empty() {
            return Err(invalid(
                &dir.display().to_string(),
                "override directory contains no .toml files",
            ));
        }

        let mut override_ids = BTreeSet::new();
        for path in files {
            let label = path.display().to_string();
            let bytes = read_override_file_bounded(&path, &label)?;
            let text = String::from_utf8(bytes)
                .map_err(|_| invalid(&label, "override file is not valid UTF-8"))?;
            let parsed = parse_file(&label, &text)?;

            for entry in parsed.entries {
                if !override_ids.insert(entry.id.clone()) {
                    return Err(invalid(
                        &label,
                        format!("duplicate override id `{}`", entry.id),
                    ));
                }
                if self.images.iter().any(|i| i.id == entry.id) {
                    return Err(invalid(
                        &label,
                        format!("id `{}` is an image, not an entry", entry.id),
                    ));
                }
                self.entries.insert(entry.id.clone(), entry);
            }
            for image in parsed.images {
                if !override_ids.insert(image.id.clone()) {
                    return Err(invalid(
                        &label,
                        format!("duplicate override id `{}`", image.id),
                    ));
                }
                if self.entries.contains_key(&image.id) {
                    return Err(invalid(
                        &label,
                        format!("id `{}` is an entry, not an image", image.id),
                    ));
                }
                match self.images.iter_mut().find(|i| i.id == image.id) {
                    Some(existing) => *existing = image,
                    None => self.images.push(image),
                }
            }
        }

        self.overridden = true;
        self.check_unique_boundaries()
    }

    /// Loads and validates the database embedded in the binary.
    pub fn load_embedded() -> Result<Self, CoreError> {
        Self::from_files(EMBEDDED_FILES.iter().copied())
    }

    pub(crate) fn from_files<'a>(
        files: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<Self, CoreError> {
        let mut db_version: Option<String> = None;
        let mut seen = BTreeSet::new();
        let mut entries = BTreeMap::new();
        let mut images = Vec::new();

        for (file, text) in files {
            let parsed = parse_file(file, text)?;
            let version = parsed
                .db_version
                .ok_or_else(|| invalid(file, "missing db_version"))?;
            match &db_version {
                None => db_version = Some(version),
                Some(existing) if *existing != version => {
                    return Err(invalid(
                        file,
                        format!("db_version `{version}` differs from `{existing}`"),
                    ));
                }
                Some(_) => {}
            }
            for entry in parsed.entries {
                if !seen.insert(entry.id.clone()) {
                    return Err(invalid(file, format!("duplicate id `{}`", entry.id)));
                }
                entries.insert(entry.id.clone(), entry);
            }
            for image in parsed.images {
                if !seen.insert(image.id.clone()) {
                    return Err(invalid(file, format!("duplicate id `{}`", image.id)));
                }
                images.push(image);
            }
        }

        let db = Self {
            db_version: db_version.ok_or_else(|| invalid("<embedded>", "no database files"))?,
            overridden: false,
            entries,
            images,
        };
        db.check_unique_boundaries()?;
        Ok(db)
    }

    /// Guarantees unambiguous lookups:
    /// - Each owner may declare at most one owner-wide (`component = None`) version boundary.
    /// - Each `(owner, component)` pair may appear at most once, even without `compatible_from`,
    ///   so `component_entry()` never depends on `id` sort order.
    fn check_unique_boundaries(&self) -> Result<(), CoreError> {
        let mut owner_boundaries = BTreeMap::new();
        let mut components = BTreeMap::new();
        for entry in self.entries.values() {
            if let Some(ref comp) = entry.component {
                if let Some(previous) =
                    components.insert((entry.owner, comp.clone()), entry.id.clone())
                {
                    return Err(invalid(
                        "<merged>",
                        format!(
                            "owner {:?} component `{comp}` has two entries (`{previous}`, `{}`)",
                            entry.owner, entry.id
                        ),
                    ));
                }
            } else if entry.compatible_from.is_some()
                && let Some(previous) = owner_boundaries.insert(entry.owner, entry.id.clone())
            {
                return Err(invalid(
                    "<merged>",
                    format!(
                        "owner {:?} has two version boundaries (`{previous}`, `{}`)",
                        entry.owner, entry.id
                    ),
                ));
            }
        }
        Ok(())
    }

    pub fn db_version(&self) -> &str {
        &self.db_version
    }

    pub fn is_overridden(&self) -> bool {
        self.overridden
    }

    pub fn entry(&self, id: &str) -> Option<&CompatEntry> {
        self.entries.get(id)
    }

    pub fn entries(&self) -> impl Iterator<Item = &CompatEntry> {
        self.entries.values()
    }

    pub fn images(&self) -> &[BaseImageEntry] {
        &self.images
    }

    /// Inclusive `major.minor` boundary from which `owner` enables hybrid PQC by default.
    pub fn boundary(&self, owner: CompatOwner) -> Option<(u32, u32)> {
        self.boundary_version(owner).map(CompatVersion::as_tuple)
    }

    /// Owner-wide boundary (an entry without `component`).
    pub fn boundary_version(&self, owner: CompatOwner) -> Option<CompatVersion> {
        self.entries
            .values()
            .find(|e| e.owner == owner && e.component.is_none() && e.compatible_from.is_some())
            .and_then(|e| e.compatible_from)
    }

    /// The entry of `owner` for one `component` (for example one JWT library).
    pub fn component_entry(&self, owner: CompatOwner, component: &str) -> Option<&CompatEntry> {
        self.entries
            .values()
            .find(|e| e.owner == owner && e.component.as_deref() == Some(component))
    }

    /// Classifies a lowercase container image reference by its OpenSSL version against the
    /// OpenSSL boundary: `Some(true)` modern, `Some(false)` legacy, `None` unknown.
    /// Modern mappings are checked before legacy ones, so an image matching both is modern.
    pub fn openssl_image_is_modern(&self, image_lower: &str) -> Option<bool> {
        self.openssl_image_is_modern_ref(image_lower, image_lower)
    }

    /// Classifies a container image using `full_ref_lower` (registry + repo + tag, digest
    /// stripped) for `exact` entries and either `full_ref_lower` or `short_name_lower` for
    /// substring entries. Keeping `exact` pinned to `full_ref_lower` prevents an `exact` rule for
    /// `aspnet:11.0` from matching `registry.example/team/aspnet:11.0`, while non-exact patterns
    /// with a registry or namespace (`registry.corp/base:`) still match the full reference.
    pub fn openssl_image_is_modern_ref(
        &self,
        full_ref_lower: &str,
        short_name_lower: &str,
    ) -> Option<bool> {
        let boundary = self.boundary_version(CompatOwner::OpenSsl)?;
        let matches = |entry: &&BaseImageEntry| {
            entry.patterns.iter().any(|p| {
                if entry.exact {
                    full_ref_lower == p
                } else {
                    full_ref_lower.contains(p.as_str()) || short_name_lower.contains(p.as_str())
                }
            })
        };
        let with_openssl = || {
            self.images
                .iter()
                .filter(|i| i.openssl.is_some())
                .filter(matches)
        };
        if with_openssl().any(|i| i.openssl.is_some_and(|v| v >= boundary)) {
            return Some(true);
        }
        if with_openssl().any(|i| i.openssl.is_some_and(|v| v < boundary)) {
            return Some(false);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_ENTRY: &str = r#"
schema = 1
db_version = "2026.12.04"

[[entry]]
id = "openssl-hybrid-kex-default"
owner = "openssl"
compatible_from = "3.5"
default_behavior = "hybrid by default"
source = "https://openssl-library.org/news/openssl-3.5-notes/"
last_verified = "2026-12-04"
"#;

    fn err_message(result: Result<CompatDb, CoreError>) -> String {
        match result {
            Err(err) => err.to_string(),
            Ok(_) => panic!("expected validation error"),
        }
    }

    #[test]
    fn embedded_db_loads_and_validates() {
        let db = CompatDb::load_embedded().expect("embedded compat DB must be valid");
        assert_eq!(db.db_version(), "2026.12.04");
        assert!(!db.is_overridden());
        for entry in db.entries() {
            assert!(entry.source.starts_with("https://"), "{}", entry.id);
            assert!(is_iso_date(&entry.last_verified), "{}", entry.id);
        }
        for image in db.images() {
            assert!(image.source.starts_with("https://"), "{}", image.id);
        }
    }

    #[test]
    fn embedded_boundaries_mirror_previous_hardcoded_thresholds() {
        let db = CompatDb::load_embedded().unwrap();
        assert_eq!(db.boundary(CompatOwner::OpenSsl), Some((3, 5)));
        assert_eq!(db.boundary(CompatOwner::GoTls), Some((1, 24)));
        assert_eq!(db.boundary(CompatOwner::OpenSsh), Some((9, 9)));
        assert_eq!(db.boundary(CompatOwner::Envoy), Some((1, 33)));
        assert_eq!(db.boundary(CompatOwner::Caddy), Some((2, 10)));
    }

    /// The 0.2.0 hardcoded lists, entry for entry.
    const PREVIOUS_MODERN: &[&str] = &[
        "trixie",
        "debian:13",
        "debian:sid",
        "ubuntu:25.",
        "ubuntu:26.",
        "alpine:3.22",
        "alpine:3.23",
        "alpine:3.24",
        "alpine3.22",
        "alpine3.23",
        "alpine3.24",
    ];
    const PREVIOUS_LEGACY: &[&str] = &[
        "bookworm",
        "bullseye",
        "buster",
        "debian:12",
        "debian:11",
        "debian:10",
        "ubuntu:20.04",
        "ubuntu:22.04",
        "ubuntu:24.04",
        "alpine:3.18",
        "alpine:3.19",
        "alpine:3.20",
        "alpine:3.21",
        "alpine3.18",
        "alpine3.19",
        "alpine3.20",
        "alpine3.21",
    ];

    #[test]
    fn embedded_base_images_match_previous_lists_entry_for_entry() {
        let db = CompatDb::load_embedded().unwrap();
        for pattern in PREVIOUS_MODERN {
            assert_eq!(db.openssl_image_is_modern(pattern), Some(true), "{pattern}");
        }
        for pattern in PREVIOUS_LEGACY {
            assert_eq!(
                db.openssl_image_is_modern(pattern),
                Some(false),
                "{pattern}"
            );
        }

        let mut db_patterns: Vec<&str> = db
            .images()
            .iter()
            .filter(|i| i.openssl.is_some() && !i.exact)
            .flat_map(|i| i.patterns.iter().map(String::as_str))
            .collect();
        db_patterns.sort_unstable();
        let mut previous: Vec<&str> = PREVIOUS_MODERN
            .iter()
            .chain(PREVIOUS_LEGACY)
            .copied()
            .collect();
        previous.sort_unstable();
        assert_eq!(db_patterns, previous);

        assert_eq!(db.openssl_image_is_modern("scratch"), None);
        assert_eq!(db.openssl_image_is_modern("node:22-alpine3.22"), Some(true));
    }

    #[test]
    fn wave1_entries_resolve_from_the_embedded_db() {
        let db = CompatDb::load_embedded().unwrap();
        assert_eq!(db.boundary(CompatOwner::Jsse), Some((27, 0)));
        // No primary source confirms the first BCJSSE release with X25519MLKEM768 by default.
        assert_eq!(db.boundary(CompatOwner::BouncyCastle), None);
        assert_eq!(db.boundary(CompatOwner::DotNetRuntime), Some((10, 0)));
        let value = |owner, component: &str| {
            db.component_entry(owner, component)
                .and_then(|e| e.default_value)
        };
        assert_eq!(
            value(
                CompatOwner::SpringBoot,
                "server.max-http-request-header-size"
            ),
            Some(8192)
        );
        assert_eq!(
            value(CompatOwner::Tomcat, "maxHttpRequestHeaderSize"),
            Some(8192)
        );
        assert_eq!(
            value(CompatOwner::Kestrel, "MaxRequestHeadersTotalSize"),
            Some(32_768)
        );
        assert_eq!(value(CompatOwner::Jpa, "Column.length"), Some(255));
        assert!(
            db.component_entry(CompatOwner::EfCore, "string max length")
                .is_some()
        );
        assert_eq!(value(CompatOwner::EfCore, "string max length"), None);
        let jwt = |component: &str| {
            db.component_entry(CompatOwner::JwtLibrary, component)
                .map(|e| e.compatible_from.map(CompatVersion::as_tuple))
        };
        assert_eq!(jwt("Microsoft.IdentityModel.Tokens"), Some(Some((8, 19))));
        assert_eq!(jwt("io.jsonwebtoken:jjwt-api"), Some(None));
        assert_eq!(jwt("com.auth0:java-jwt"), Some(None));
        // Its changelog could not be confirmed for current releases: omitted, resolves Unknown.
        assert_eq!(jwt("com.nimbusds:nimbus-jose-jwt"), None);

        for entry in db.entries() {
            assert_eq!(entry.last_verified, "2026-12-04", "{}", entry.id);
        }
    }

    #[test]
    fn exact_mcr_rows_match_only_full_references() {
        let db = CompatDb::load_embedded().unwrap();
        assert_eq!(
            db.openssl_image_is_modern("mcr.microsoft.com/dotnet/aspnet:10.0"),
            Some(false)
        );
        assert_eq!(
            db.openssl_image_is_modern("mcr.microsoft.com/dotnet/aspnet:11.0"),
            Some(true)
        );
        // Unverified variants and the registry-stripped name used by today's engine stay unknown.
        assert_eq!(
            db.openssl_image_is_modern("mcr.microsoft.com/dotnet/aspnet:10.0-alpine"),
            None
        );
        assert_eq!(db.openssl_image_is_modern("aspnet:10.0"), None);
        assert!(
            db.images()
                .iter()
                .any(|i| i.provides == Some(ImageProvides::Jdk) && i.openssl.is_none())
        );
    }

    #[test]
    fn rejects_image_without_openssl_or_provides_and_untagged_exact_patterns() {
        let base = "schema = 1\ndb_version = \"t\"\n[[image]]\nid = \"x\"\nos_family = \"debian\"\nsource = \"https://example.org\"\nlast_verified = \"2026-12-04\"\n";
        let none = format!("{base}patterns = [\"x\"]\n");
        assert!(
            err_message(CompatDb::from_files([("t.toml", none.as_str())]))
                .contains("openssl or provides")
        );
        let untagged = format!("{base}patterns = [\"x\"]\nexact = true\nopenssl = \"3.0\"\n");
        assert!(
            err_message(CompatDb::from_files([("t.toml", untagged.as_str())]))
                .contains("include a tag")
        );
    }

    #[test]
    fn rejects_missing_source() {
        let text = VALID_ENTRY.replace(
            "source = \"https://openssl-library.org/news/openssl-3.5-notes/\"\n",
            "",
        );
        assert!(err_message(CompatDb::from_files([("t.toml", text.as_str())])).contains("source"));
    }

    #[test]
    fn rejects_missing_last_verified() {
        let text = VALID_ENTRY.replace("last_verified = \"2026-12-04\"\n", "");
        assert!(
            err_message(CompatDb::from_files([("t.toml", text.as_str())]))
                .contains("last_verified")
        );
    }

    #[test]
    fn rejects_unknown_owner() {
        let text = VALID_ENTRY.replace("owner = \"openssl\"", "owner = \"schannel\"");
        assert!(
            err_message(CompatDb::from_files([("t.toml", text.as_str())])).contains("schannel")
        );
    }

    #[test]
    fn rejects_malformed_versions() {
        for bad in ["3.x", "", "3.5.1", "v3.5", "3..5", "3.5-beta"] {
            let text = VALID_ENTRY.replace("\"3.5\"", &format!("\"{bad}\""));
            assert!(
                err_message(CompatDb::from_files([("t.toml", text.as_str())]))
                    .contains("malformed version"),
                "{bad}"
            );
        }
    }

    #[test]
    fn rejects_duplicate_ids_across_files() {
        let second = VALID_ENTRY.replace("owner = \"openssl\"", "owner = \"openssh\"");
        let msg = err_message(CompatDb::from_files([
            ("a.toml", VALID_ENTRY),
            ("b.toml", second.as_str()),
        ]));
        assert!(msg.contains("duplicate id"), "{msg}");
    }

    #[test]
    fn rejects_bad_dates_sources_and_schema() {
        let bad_date = VALID_ENTRY.replace("2026-12-04\"\n", "2026-13-01\"\n");
        assert!(
            err_message(CompatDb::from_files([("t.toml", bad_date.as_str())]))
                .contains("last_verified")
        );
        let http = VALID_ENTRY.replace("https://openssl", "http://openssl");
        assert!(err_message(CompatDb::from_files([("t.toml", http.as_str())])).contains("https"));
        let schema = VALID_ENTRY.replace("schema = 1", "schema = 2");
        assert!(
            err_message(CompatDb::from_files([("t.toml", schema.as_str())])).contains("schema")
        );
    }

    #[test]
    fn rejects_two_boundaries_for_one_owner_and_mixed_db_versions() {
        let second = VALID_ENTRY.replace("openssl-hybrid-kex-default", "openssl-other");
        let msg = err_message(CompatDb::from_files([
            ("a.toml", VALID_ENTRY),
            ("b.toml", second.as_str()),
        ]));
        assert!(msg.contains("two version boundaries"), "{msg}");

        let other_version = VALID_ENTRY
            .replace("2026.12.04", "2027.01.01")
            .replace("owner = \"openssl\"", "owner = \"openssh\"")
            .replace("openssl-hybrid-kex-default", "openssh-x");
        let msg = err_message(CompatDb::from_files([
            ("a.toml", VALID_ENTRY),
            ("b.toml", other_version.as_str()),
        ]));
        assert!(msg.contains("db_version"), "{msg}");
    }

    fn override_dir(files: &[(&str, &str)]) -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("compat-overrides")).unwrap();
        for (name, text) in files {
            fs::write(root.path().join("compat-overrides").join(name), text).unwrap();
        }
        root
    }

    fn cfg(dir: &str) -> CompatConfig {
        CompatConfig {
            db_dir: Some(dir.to_string()),
            resolved_db: None,
        }
    }

    #[test]
    fn no_override_matches_embedded() {
        let root = tempfile::tempdir().unwrap();
        let db = CompatDb::load(root.path(), &CompatConfig::default()).unwrap();
        assert_eq!(db, CompatDb::load_embedded().unwrap());
        assert!(!db.is_overridden());
    }

    #[test]
    fn override_replaces_by_id_and_adds_new_entries() {
        let text = r#"
schema = 1

[[entry]]
id = "openssl-hybrid-kex-default"
owner = "openssl"
compatible_from = "3.6"
default_behavior = "pinned higher by the operator"
source = "https://example.org/internal-openssl-policy"
last_verified = "2026-12-04"

[[image]]
id = "corp-base"
patterns = ["registry.corp/base:"]
os_family = "debian"
openssl = "3.6"
source = "https://example.org/corp-base"
last_verified = "2026-12-04"

[[image]]
id = "alpine-3.22"
patterns = ["alpine:3.22", "alpine3.22"]
os_family = "alpine"
openssl = "3.4"
source = "https://example.org/alpine"
last_verified = "2026-12-04"
"#;
        let root = override_dir(&[("10-corp.toml", text), ("README.md", "ignored")]);
        let db = CompatDb::load(root.path(), &cfg("compat-overrides")).unwrap();
        let embedded = CompatDb::load_embedded().unwrap();

        assert!(db.is_overridden());
        assert_eq!(db.db_version(), embedded.db_version());
        assert_eq!(db.boundary(CompatOwner::OpenSsl), Some((3, 6)));
        assert_eq!(db.boundary(CompatOwner::GoTls), Some((1, 24)));
        assert_eq!(db.entries().count(), embedded.entries().count());
        assert_eq!(db.images().len(), embedded.images().len() + 1);
        assert_eq!(
            db.openssl_image_is_modern("registry.corp/base:1"),
            Some(true)
        );
        assert_eq!(db.openssl_image_is_modern("alpine:3.22"), Some(false));
        // Replacement keeps the original position.
        let pos = |d: &CompatDb| d.images().iter().position(|i| i.id == "alpine-3.22");
        assert_eq!(pos(&db), pos(&embedded));
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_db_dir_and_files_are_refused() {
        let root = override_dir(&[("a.toml", VALID_ENTRY)]);
        std::os::unix::fs::symlink(
            root.path().join("compat-overrides"),
            root.path().join("linked"),
        )
        .unwrap();
        let msg = err_message(CompatDb::load(root.path(), &cfg("linked")));
        assert!(msg.contains("symlink"), "{msg}");

        let other = tempfile::tempdir().unwrap();
        fs::write(other.path().join("x.toml"), VALID_ENTRY).unwrap();
        let root2 = override_dir(&[]);
        std::os::unix::fs::symlink(
            other.path().join("x.toml"),
            root2.path().join("compat-overrides/x.toml"),
        )
        .unwrap();
        let msg = err_message(CompatDb::load(root2.path(), &cfg("compat-overrides")));
        assert!(msg.contains("symlink"), "{msg}");

        // Intermediate symlink in db_dir must also be refused.
        let outside = tempfile::tempdir().unwrap();
        fs::create_dir(outside.path().join("nested")).unwrap();
        fs::write(outside.path().join("nested/a.toml"), VALID_ENTRY).unwrap();
        let root3 = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), root3.path().join("via")).unwrap();
        let msg = err_message(CompatDb::load(root3.path(), &cfg("via/nested")));
        assert!(msg.contains("symlink"), "{msg}");
    }

    #[test]
    fn override_refusals_are_errors_never_silent() {
        let root = override_dir(&[]);
        let msg = err_message(CompatDb::load(root.path(), &cfg("compat-overrides")));
        assert!(msg.contains("no .toml files"), "{msg}");

        let missing = tempfile::tempdir().unwrap();
        assert!(CompatDb::load(missing.path(), &cfg("nope")).is_err());

        let root = override_dir(&[("a.toml", "schema = 1\n[[entry]\nid=")]);
        assert!(CompatDb::load(root.path(), &cfg("compat-overrides")).is_err());

        let root = override_dir(&[("a.toml", VALID_ENTRY), ("b.toml", VALID_ENTRY)]);
        let msg = err_message(CompatDb::load(root.path(), &cfg("compat-overrides")));
        assert!(msg.contains("duplicate override id"), "{msg}");

        let second_boundary = VALID_ENTRY.replace("openssl-hybrid-kex-default", "corp-openssl");
        let root = override_dir(&[("a.toml", second_boundary.as_str())]);
        let msg = err_message(CompatDb::load(root.path(), &cfg("compat-overrides")));
        assert!(msg.contains("two version boundaries"), "{msg}");

        let file_root = tempfile::tempdir().unwrap();
        fs::write(file_root.path().join("f"), "").unwrap();
        let msg = err_message(CompatDb::load(file_root.path(), &cfg("f")));
        assert!(msg.contains("directory"), "{msg}");

        // Duplicate (owner, component) with a new id and no compatible_from must be rejected.
        let dup_comp = r#"
schema = 1

[[entry]]
id = "corp-jjwt-override"
owner = "jwt_library"
component = "io.jsonwebtoken:jjwt-api"
default_behavior = "custom note"
source = "https://example.org/jjwt"
last_verified = "2026-12-04"
"#;
        let root = override_dir(&[("dup.toml", dup_comp)]);
        let msg = err_message(CompatDb::load(root.path(), &cfg("compat-overrides")));
        assert!(msg.contains("has two entries"), "{msg}");

        // Registry host:port without an image tag must fail exact tag validation.
        let port_no_tag = r#"
schema = 1

[[image]]
id = "corp-port"
patterns = ["registry.example:5000/team/aspnet"]
exact = true
os_family = "ubuntu"
openssl = "3.5"
source = "https://example.org/img"
last_verified = "2026-12-04"
"#;
        let root = override_dir(&[("port.toml", port_no_tag)]);
        let msg = err_message(CompatDb::load(root.path(), &cfg("compat-overrides")));
        assert!(msg.contains("include a tag"), "{msg}");

        // Digest-only refs (`@sha256:...`) must also be rejected for exact patterns.
        let digest_no_tag = port_no_tag.replace(
            "registry.example:5000/team/aspnet",
            "registry.example/team/aspnet@sha256:deadbeef",
        );
        let root = override_dir(&[("digest.toml", digest_no_tag.as_str())]);
        let msg = err_message(CompatDb::load(root.path(), &cfg("compat-overrides")));
        assert!(msg.contains("include a tag"), "{msg}");

        // Non-exact pattern with a registry prefix still matches via openssl_image_is_modern_ref.
        let non_exact = r#"
schema = 1

[[image]]
id = "corp-ns"
patterns = ["registry.example/team/pqc-base:"]
os_family = "ubuntu"
openssl = "3.5"
source = "https://example.org/img"
last_verified = "2026-12-04"
"#;
        let root = override_dir(&[("ns.toml", non_exact)]);
        let db = CompatDb::load(root.path(), &cfg("compat-overrides")).unwrap();
        assert_eq!(
            db.openssl_image_is_modern_ref("registry.example/team/pqc-base:1", "pqc-base:1"),
            Some(true)
        );

        // Oversized override file is rejected.
        let big = "a".repeat((MAX_OVERRIDE_FILE_BYTES as usize) + 16);
        let root = override_dir(&[("big.toml", big.as_str())]);
        let msg = err_message(CompatDb::load(root.path(), &cfg("compat-overrides")));
        assert!(msg.contains("exceeds"), "{msg}");
    }

    #[test]
    fn version_parsing_accepts_major_only() {
        assert_eq!(
            CompatVersion::parse("27"),
            Some(CompatVersion {
                major: 27,
                minor: 0
            })
        );
        assert_eq!(
            CompatVersion::parse("1.24").map(CompatVersion::as_tuple),
            Some((1, 24))
        );
    }
}
