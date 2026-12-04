//! Versioned compatibility database (`compat/*.toml`).
//!
//! The database holds every version boundary and base-image mapping the correlation engines
//! use to decide whether a runtime negotiates hybrid PQC key exchange by default. It is
//! embedded at compile time and validated on load; every entry must carry a primary `source`
//! URL and a `last_verified` date.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;

use crate::error::CoreError;

/// Embedded database files, in a fixed order so loading is deterministic.
const EMBEDDED_FILES: &[(&str, &str)] = &[
    (
        "base-images.toml",
        include_str!("../../../../compat/base-images.toml"),
    ),
    ("caddy.toml", include_str!("../../../../compat/caddy.toml")),
    ("envoy.toml", include_str!("../../../../compat/envoy.toml")),
    (
        "golang.toml",
        include_str!("../../../../compat/golang.toml"),
    ),
    (
        "openssh.toml",
        include_str!("../../../../compat/openssh.toml"),
    ),
    (
        "openssl.toml",
        include_str!("../../../../compat/openssl.toml"),
    ),
];

const SUPPORTED_SCHEMA: u32 = 1;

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
    pub compatible_from: Option<CompatVersion>,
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
    pub os_family: String,
    pub openssl: Option<CompatVersion>,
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
    compatible_from: Option<String>,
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
    os_family: String,
    openssl: Option<String>,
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
        entries.push(CompatEntry {
            id: e.id,
            owner: e.owner,
            compatible_from,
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
            os_family: i.os_family,
            openssl,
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

    /// Each owner may declare at most one version boundary, so `boundary()` is unambiguous.
    fn check_unique_boundaries(&self) -> Result<(), CoreError> {
        let mut owners = BTreeMap::new();
        for entry in self.entries.values() {
            if entry.compatible_from.is_some()
                && let Some(previous) = owners.insert(entry.owner, entry.id.clone())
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

    pub fn boundary_version(&self, owner: CompatOwner) -> Option<CompatVersion> {
        self.entries
            .values()
            .find(|e| e.owner == owner)
            .and_then(|e| e.compatible_from)
    }

    /// Classifies a lowercase container image reference by its OpenSSL version against the
    /// OpenSSL boundary: `Some(true)` modern, `Some(false)` legacy, `None` unknown.
    /// Modern mappings are checked before legacy ones, so an image matching both is modern.
    pub fn openssl_image_is_modern(&self, image_lower: &str) -> Option<bool> {
        let boundary = self.boundary_version(CompatOwner::OpenSsl)?;
        let matches = |entry: &&BaseImageEntry| {
            entry
                .patterns
                .iter()
                .any(|p| image_lower.contains(p.as_str()))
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
            .filter(|i| i.openssl.is_some())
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
