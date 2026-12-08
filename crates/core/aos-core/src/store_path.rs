//! Canonical Nix store paths, store hashes, and safe name splitting.
//!
//! A canonical Nix store object path has the form:
//!
//! ```text
//! /nix/store/<32-char-nixbase32-hash>-<name>[/<relative-subpath>]
//! ```
//!
//! All parsing in this module is pure, UTF-8 safe, performs no filesystem I/O,
//! and compiles cleanly on both native and WebAssembly targets.

use std::fmt;
use std::str::FromStr;

use thiserror::Error;

use crate::nix_base32::is_nix_base32_byte;

/// Canonical default Nix store root directory (without a trailing slash).
pub const DEFAULT_STORE_DIR: &str = "/nix/store";

/// Exact byte length of a canonical Nix store hash.
pub const STORE_HASH_LENGTH: usize = 32;

/// Maximum byte length of a Nix store object name (matching upstream Nix).
pub const MAX_STORE_NAME_LENGTH: usize = 211;

/// Identifies a Nix store path by its canonical 32-character Nix base32 hash.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct StoreHash(String);

impl StoreHash {
    /// Parses the hash prefix from a store path or store-path basename.
    ///
    /// # Errors
    ///
    /// Returns [`StorePathError`] if the input has no basename, lacks a
    /// package-name separator or name, or has a non-canonical hash prefix.
    pub fn from_store_path(path: &str) -> Result<Self, StorePathError> {
        let base = path
            .rsplit('/')
            .next()
            .filter(|base| !base.is_empty())
            .ok_or(StorePathError::MissingPathName)?;
        let (hash, name) = base
            .split_once('-')
            .ok_or(StorePathError::MissingPathName)?;

        if name.is_empty() {
            return Err(StorePathError::MissingPathName);
        }

        hash.parse()
    }

    /// Returns the canonical 32-character hash text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for StoreHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for StoreHash {
    type Err = StorePathError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        validate_store_hash_str(value)?;
        Ok(Self(value.to_owned()))
    }
}

/// Describes why a Nix store path or store hash is not canonical.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum StorePathError {
    /// The hash has a length other than 32 bytes.
    #[error("store hash has length {actual}; expected {STORE_HASH_LENGTH}")]
    Length {
        /// Observed byte length.
        actual: usize,
    },

    /// The hash contains a byte outside the Nix base32 alphabet.
    #[error("store hash contains invalid byte 0x{character:02x}")]
    Character {
        /// First invalid byte.
        character: u8,
    },

    /// A store path has no nonempty package name after its hash.
    #[error("store path must contain a hash and package name")]
    MissingPathName,

    /// The path does not start with an admissible normalized store directory.
    #[error("store path does not start with a valid store directory")]
    InvalidStoreDir,

    /// The object name after `<hash>-` violates Nix's store-name rules.
    #[error("store path name is not a valid Nix store object name")]
    InvalidName,

    /// The relative path beneath the store object root is non-canonical.
    #[error("store path contains a non-canonical relative subpath")]
    InvalidSubpath,

    /// A derivation path (`.drv`) was required, but an output path was given.
    #[error("derivation path must end in .drv")]
    ExpectedDerivation,

    /// An output store path was required, but a derivation path (`.drv`) was given.
    #[error("output store path must not end in .drv")]
    UnexpectedDerivation,
}

/// Borrowed view of a parsed canonical Nix store path.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct StorePathRef<'a> {
    /// Store root directory without a trailing slash (e.g. `"/nix/store"`).
    pub store_dir: &'a str,
    /// Exact 32-character Nix base32 store hash.
    pub hash: &'a str,
    /// Validated Nix store object name after `<hash>-`.
    pub name: &'a str,
    /// Optional canonical relative subpath beneath the store object root.
    pub subpath: Option<&'a str>,
}

impl<'a> StorePathRef<'a> {
    /// Parses a canonical `/nix/store/<hash>-<name>` store object root.
    ///
    /// # Errors
    ///
    /// Returns [`StorePathError`] if `path` is not directly under `/nix/store`,
    /// carries a subpath or trailing slash, or has an invalid hash or name.
    pub fn parse_root(path: &'a str) -> Result<Self, StorePathError> {
        Self::parse_in_dir(path, DEFAULT_STORE_DIR)
    }

    /// Parses a canonical `/nix/store/<hash>-<name>` root or
    /// `/nix/store/<hash>-<name>/<relative-subpath>` entry.
    ///
    /// # Errors
    ///
    /// Returns [`StorePathError`] if `path` is outside `/nix/store`, has an
    /// invalid store hash or object name, or contains empty, `.`, `..`, or NUL
    /// subpath segments.
    pub fn parse_root_or_subpath(path: &'a str) -> Result<Self, StorePathError> {
        if path.contains('\0') {
            return Err(StorePathError::InvalidStoreDir);
        }
        let rest = path
            .strip_prefix("/nix/store/")
            .ok_or(StorePathError::InvalidStoreDir)?;
        let store_dir = &path[..DEFAULT_STORE_DIR.len()];

        match rest.split_once('/') {
            None => {
                let (hash, name) = parse_entry(rest)?;
                Ok(Self {
                    store_dir,
                    hash,
                    name,
                    subpath: None,
                })
            }
            Some((entry, subpath)) => {
                let (hash, name) = parse_entry(entry)?;
                validate_subpath(subpath)?;
                Ok(Self {
                    store_dir,
                    hash,
                    name,
                    subpath: Some(subpath),
                })
            }
        }
    }

    /// Parses a canonical `<store_dir>/<hash>-<name>` store object root under an
    /// explicit normalized absolute `store_dir`.
    ///
    /// A single trailing slash on `store_dir` is tolerated during matching;
    /// `path` itself must not end with `/` or contain a subpath.
    ///
    /// # Errors
    ///
    /// Returns [`StorePathError`] if `store_dir` is not a normalized absolute
    /// directory, `path` is not a direct child of `store_dir`, or the store
    /// hash or object name is invalid.
    pub fn parse_in_dir(path: &'a str, store_dir: &str) -> Result<Self, StorePathError> {
        let dir = normalize_store_dir(store_dir)?;
        if path.contains('\0') || path.ends_with('/') {
            return Err(StorePathError::InvalidStoreDir);
        }

        let after_dir = path
            .strip_prefix(dir)
            .and_then(|rest| rest.strip_prefix('/'))
            .ok_or(StorePathError::InvalidStoreDir)?;
        if after_dir.contains('/') {
            return Err(StorePathError::InvalidSubpath);
        }

        let (hash, name) = parse_entry(after_dir)?;
        Ok(Self {
            store_dir: &path[..dir.len()],
            hash,
            name,
            subpath: None,
        })
    }

    /// Parses a canonical `<store_dir>/<hash>-<name>` store object root in any
    /// normalized absolute store directory (for example `/nix/store` or
    /// `/var/lib/aos/store`).
    ///
    /// # Errors
    ///
    /// Returns [`StorePathError`] if `path` is relative, non-normalized, has a
    /// trailing slash or empty parent directory, or carries an invalid store
    /// hash or name.
    pub fn parse_any_dir(path: &'a str) -> Result<Self, StorePathError> {
        if path.contains('\0') || !path.starts_with('/') || path.ends_with('/') {
            return Err(StorePathError::InvalidStoreDir);
        }

        let (dir, entry) = path
            .rsplit_once('/')
            .ok_or(StorePathError::InvalidStoreDir)?;
        normalize_store_dir(dir)?;

        let (hash, name) = parse_entry(entry)?;
        Ok(Self {
            store_dir: dir,
            hash,
            name,
            subpath: None,
        })
    }

    /// Reports whether this store path names a Nix derivation (`.drv`).
    #[must_use]
    pub fn is_derivation(&self) -> bool {
        self.name.ends_with(".drv")
    }

    /// Validates that the store path's `.drv` suffix matches `expect_derivation`.
    ///
    /// # Errors
    ///
    /// Returns [`StorePathError::ExpectedDerivation`] when `expect_derivation`
    /// is `true` and `self.name` does not end with `.drv`, or
    /// [`StorePathError::UnexpectedDerivation`] when `expect_derivation` is
    /// `false` and `self.name` ends with `.drv`.
    pub fn require_derivation(&self, expect_derivation: bool) -> Result<(), StorePathError> {
        if self.is_derivation() == expect_derivation {
            Ok(())
        } else if expect_derivation {
            Err(StorePathError::ExpectedDerivation)
        } else {
            Err(StorePathError::UnexpectedDerivation)
        }
    }

    /// Splits `self.name` into `(package_name, Some(version))` at the first `-`
    /// followed by an ASCII digit, or `(self.name, None)` when no version is
    /// present.
    #[must_use]
    pub fn split_name_version(&self) -> (&'a str, Option<&'a str>) {
        split_name_version(self.name)
    }
}

/// Reports whether `name` is a valid Nix store object name (matching upstream
/// Nix's `checkName()`).
///
/// Rejects empty names, names longer than [`MAX_STORE_NAME_LENGTH`] bytes,
/// `.`, `..`, names starting with `.-` or `..-`, and bytes outside
/// `[0-9A-Za-z+\-._?=]`.
#[must_use]
pub fn is_valid_store_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_STORE_NAME_LENGTH
        && !matches!(name, "." | "..")
        && !name.starts_with(".-")
        && !name.starts_with("..-")
        && name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.' | b'_' | b'?' | b'=')
        })
}

/// Splits a Nix store object name into `(package_name, Some(version))` at the
/// first `-` followed by an ASCII digit, or `(name, None)` when no version
/// segment exists.
///
/// UTF-8 safe for arbitrary strings; never slices inside a multi-byte
/// codepoint.
#[must_use]
pub fn split_name_version(name: &str) -> (&str, Option<&str>) {
    let bytes = name.as_bytes();
    for (index, &byte) in bytes.iter().enumerate() {
        if byte == b'-' && index > 0 && bytes.get(index + 1).is_some_and(u8::is_ascii_digit) {
            // `index` points to ASCII `-`, so `index` and `index + 1` are
            // guaranteed UTF-8 character boundaries.
            return (&name[..index], Some(&name[index + 1..]));
        }
    }
    (name, None)
}

/// Extracts the basename (last `/`-separated component) from a store path,
/// returning `path` unchanged when it contains no `/`.
#[must_use]
pub fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Extracts the unvalidated hash prefix before the first `-` of the basename.
///
/// Intended for legacy display and indexing paths that may encounter synthetic
/// or non-canonical store paths. Use [`StorePathRef`] or [`StoreHash`] for
/// trust-bearing validation.
#[must_use]
pub fn extract_store_hash_unvalidated(path: &str) -> &str {
    let base = basename(path);
    base.split('-').next().unwrap_or(base)
}

/// Splits a store path's basename into `(hash, name)` when it begins with a
/// 32-byte prefix followed by `-` and a non-empty name, without validating the
/// hash alphabet.
///
/// Safe for arbitrary UTF-8 input; never panics on multi-byte boundaries.
#[must_use]
pub fn split_entry_unvalidated(path: &str) -> Option<(&str, &str)> {
    let base = basename(path);
    let (hash, rest) = base.split_at_checked(STORE_HASH_LENGTH)?;
    let name = rest.strip_prefix('-')?;
    (!name.is_empty()).then_some((hash, name))
}

fn validate_store_hash_str(value: &str) -> Result<(), StorePathError> {
    if value.len() != STORE_HASH_LENGTH {
        return Err(StorePathError::Length {
            actual: value.len(),
        });
    }
    if let Some(character) = value
        .bytes()
        .find(|&character| !is_nix_base32_byte(character))
    {
        return Err(StorePathError::Character { character });
    }
    Ok(())
}

fn parse_entry(entry: &str) -> Result<(&str, &str), StorePathError> {
    let (hash, name) = entry
        .split_once('-')
        .ok_or(StorePathError::MissingPathName)?;
    validate_store_hash_str(hash)?;
    if name.is_empty() {
        return Err(StorePathError::MissingPathName);
    }
    if !is_valid_store_name(name) {
        return Err(StorePathError::InvalidName);
    }
    Ok((hash, name))
}

fn validate_subpath(subpath: &str) -> Result<(), StorePathError> {
    if subpath.is_empty()
        || subpath.contains('\0')
        || !subpath
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
    {
        return Err(StorePathError::InvalidSubpath);
    }
    Ok(())
}

fn normalize_store_dir(store_dir: &str) -> Result<&str, StorePathError> {
    if store_dir.contains('\0') {
        return Err(StorePathError::InvalidStoreDir);
    }
    let trimmed = store_dir.strip_suffix('/').unwrap_or(store_dir);
    let Some(rest) = trimmed.strip_prefix('/') else {
        return Err(StorePathError::InvalidStoreDir);
    };
    if rest.is_empty()
        || !rest
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
    {
        return Err(StorePathError::InvalidStoreDir);
    }
    Ok(trimmed)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const VALID_HASH: &str = "0123456789abcdfghijklmnpqrsvwxyz";

    #[test]
    fn store_hash_accepts_canonical_and_rejects_invalid() {
        assert_eq!(
            VALID_HASH.parse::<StoreHash>().unwrap().as_str(),
            VALID_HASH
        );
        assert_eq!(
            StoreHash::from_store_path(&format!("/nix/store/{VALID_HASH}-demo-1.0"))
                .unwrap()
                .as_str(),
            VALID_HASH
        );
        for hash in [
            "short",
            "0123456789abcdefghijklmnopqrstuv",
            "0123456789ABCDFGHIJKLMNPQRSVWXYZ",
            "../0123456789abcdfghijklmnpqrsv",
        ] {
            assert!(hash.parse::<StoreHash>().is_err(), "accepted {hash:?}");
        }
        assert!(StoreHash::from_store_path(VALID_HASH).is_err());
        assert!(StoreHash::from_store_path(&format!("{VALID_HASH}-")).is_err());
    }

    #[test]
    fn valid_store_name_rejects_dot_prefixes() {
        assert!(is_valid_store_name("hello-2.12"));
        assert!(is_valid_store_name(".hidden"));
        assert!(is_valid_store_name("foo-1.2+bar_baz=qux?a"));

        for invalid in ["", ".", "..", ".-foo", "..-foo", "bad name", "a/b"] {
            assert!(
                !is_valid_store_name(invalid),
                "store name should be rejected: {invalid:?}"
            );
        }
        assert!(!is_valid_store_name(&"a".repeat(212)));
        assert!(is_valid_store_name(&"a".repeat(211)));
    }

    #[test]
    fn parse_root_and_subpath_cover_canonical_forms() {
        let root_path = format!("/nix/store/{VALID_HASH}-curl-8.5.0");
        let parsed = StorePathRef::parse_root(&root_path).unwrap();
        assert_eq!(parsed.store_dir, "/nix/store");
        assert_eq!(parsed.hash, VALID_HASH);
        assert_eq!(parsed.name, "curl-8.5.0");
        assert_eq!(parsed.subpath, None);
        assert!(!parsed.is_derivation());
        assert!(parsed.require_derivation(false).is_ok());
        assert_eq!(
            parsed.require_derivation(true),
            Err(StorePathError::ExpectedDerivation)
        );
        assert_eq!(parsed.split_name_version(), ("curl", Some("8.5.0")));

        let drv_path = format!("/nix/store/{VALID_HASH}-curl-8.5.0.drv");
        let drv = StorePathRef::parse_root(&drv_path).unwrap();
        assert!(drv.is_derivation());
        assert!(drv.require_derivation(true).is_ok());
        assert_eq!(
            drv.require_derivation(false),
            Err(StorePathError::UnexpectedDerivation)
        );

        let sub_path = format!("/nix/store/{VALID_HASH}-curl-8.5.0/bin/curl");
        assert!(StorePathRef::parse_root(&sub_path).is_err());
        let sub = StorePathRef::parse_root_or_subpath(&sub_path).unwrap();
        assert_eq!(sub.subpath, Some("bin/curl"));

        assert!(
            StorePathRef::parse_root_or_subpath(&format!(
                "/nix/store/{VALID_HASH}-curl/bin/../etc"
            ))
            .is_err()
        );
        assert!(
            StorePathRef::parse_root_or_subpath(&format!("/nix/store/{VALID_HASH}-.-bad")).is_err()
        );
    }

    #[test]
    fn parse_in_dir_and_parse_any_dir_support_alternate_roots() {
        let custom = format!("/var/lib/aos/store/{VALID_HASH}-pkg-1.0");
        let parsed = StorePathRef::parse_in_dir(&custom, "/var/lib/aos/store/").unwrap();
        assert_eq!(parsed.store_dir, "/var/lib/aos/store");
        assert_eq!(parsed.hash, VALID_HASH);
        assert_eq!(parsed.name, "pkg-1.0");

        let any = StorePathRef::parse_any_dir(&custom).unwrap();
        assert_eq!(any, parsed);

        assert!(StorePathRef::parse_any_dir(&format!("/{VALID_HASH}-pkg")).is_err());
        assert!(StorePathRef::parse_any_dir(&format!("relative/store/{VALID_HASH}-pkg")).is_err());
        assert!(StorePathRef::parse_any_dir(&format!("/var/../store/{VALID_HASH}-pkg")).is_err());
        assert!(StorePathRef::parse_in_dir(&custom, "/nix/store").is_err());
    }

    #[test]
    fn unvalidated_helpers_are_utf8_safe() {
        assert_eq!(
            extract_store_hash_unvalidated("/nix/store/abc123-foo-1.0"),
            "abc123"
        );
        assert_eq!(extract_store_hash_unvalidated("abc123-foo-1.0"), "abc123");

        // Multi-byte UTF-8 spanning byte 32 must never panic.
        let multibyte = format!("/nix/store/{}-foo-1.0", "é".repeat(20));
        assert_eq!(split_entry_unvalidated(&multibyte), None);

        let mock = "/nix/store/k7j3m8abc123def456ghijklmnopqrst-my-cool-pkg-1.2.3";
        assert_eq!(
            split_entry_unvalidated(mock),
            Some(("k7j3m8abc123def456ghijklmnopqrst", "my-cool-pkg-1.2.3"))
        );
        assert_eq!(
            split_name_version("my-cool-pkg-1.2.3"),
            ("my-cool-pkg", Some("1.2.3"))
        );
        assert_eq!(split_name_version("café-1.0"), ("café", Some("1.0")));
        assert_eq!(split_name_version("just-name"), ("just-name", None));
        assert_eq!(split_name_version("-1.0"), ("-1.0", None));
    }
}
