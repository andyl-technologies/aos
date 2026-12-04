//! Validated Nix store paths (`Terrane.Nix.StorePath`).
//!
//! A Nix store path has the form `<store_dir>/<hash>-<name>`, where:
//!
//! - `<hash>` is 32 characters from the Nix base-32 alphabet ([`crate::base32`]).
//! - `<name>` is 1 to 211 bytes drawn from `[A-Za-z0-9+\-._?=]`, and is not `.`,
//!   `..`, or prefixed with `.-` or `..-`.
//!
//! Every valid base name (`<hash>-<name>`) and hash part (`<hash>`) is also a
//! valid Terrane tree entry name (`terrane_core::base::valid_name`).

use crate::base32;

/// Exact character length of a Nix store path hash part.
pub const HASH_LENGTH: usize = 32;

/// Maximum byte length of the name component of a Nix store path.
pub const MAX_NAME_LEN: usize = 211;

/// Default Nix store directory (`/nix/store`).
pub const DEFAULT_STORE_DIR: &[u8] = b"/nix/store";

/// A validated Nix store path split into its 32-char hash part and name
/// (`Terrane.Nix.StorePath`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorePath {
    /// The 32-character Nix base-32 hash part.
    pub hash: Vec<u8>,
    /// The name following `<hash>-` (1 to 211 bytes).
    pub name: Vec<u8>,
}

/// Returns whether `c` is allowed in a Nix store path name
/// (`Terrane.Nix.StorePath.nameChar`).
#[must_use]
pub const fn is_name_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.' | b'_' | b'?' | b'=')
}

/// Returns whether `name` is one of the forbidden dotted forms (`.`, `..`,
/// `.-...`, or `..-...`) (`Terrane.Nix.StorePath.dotted`).
#[must_use]
pub fn is_dotted(name: &[u8]) -> bool {
    matches!(
        name,
        [b'.'] | [b'.', b'-', ..] | [b'.', b'.'] | [b'.', b'.', b'-', ..]
    )
}

/// Returns whether `name` satisfies the Nix store path name grammar
/// (`Terrane.Nix.StorePath.validPathName`).
#[must_use]
pub fn valid_path_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name.iter().copied().all(is_name_char)
        && !is_dotted(name)
}

impl StorePath {
    /// Returns whether `self` has a valid 32-char base-32 hash part and valid
    /// store path name (`Terrane.Nix.StorePath.valid`).
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.hash.len() == HASH_LENGTH
            && self.hash.iter().copied().all(base32::is_char)
            && valid_path_name(&self.name)
    }

    /// Formats the base name `<hash>-<name>` (`Terrane.Nix.StorePath.base`).
    #[must_use]
    pub fn base(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.hash.len() + 1 + self.name.len());
        out.extend_from_slice(&self.hash);
        out.push(b'-');
        out.extend_from_slice(&self.name);
        out
    }

    /// Formats the full path `<store_dir>/<hash>-<name>`
    /// (`Terrane.Nix.StorePath.full`).
    #[must_use]
    pub fn full(&self, store_dir: &[u8]) -> Vec<u8> {
        let base = self.base();
        let mut out = Vec::with_capacity(store_dir.len() + 1 + base.len());
        out.extend_from_slice(store_dir);
        out.push(b'/');
        out.extend_from_slice(&base);
        out
    }

    /// Parses a store path base name `<hash>-<name>`
    /// (`Terrane.Nix.StorePath.parse`).
    #[must_use]
    pub fn parse(text: &[u8]) -> Option<Self> {
        if text.len() <= HASH_LENGTH + 1 || text[HASH_LENGTH] != b'-' {
            return None;
        }
        let path = Self {
            hash: text[..HASH_LENGTH].to_vec(),
            name: text[HASH_LENGTH + 1..].to_vec(),
        };
        if path.is_valid() { Some(path) } else { None }
    }

    /// Parses a full store path `<store_dir>/<hash>-<name>`
    /// (`Terrane.Nix.StorePath.parseFull`).
    ///
    /// Performs exact byte-for-byte prefix matching against `store_dir` plus
    /// `/`, refusing paths under other directories or subpaths below the base
    /// name.
    #[must_use]
    pub fn parse_full(store_dir: &[u8], text: &[u8]) -> Option<Self> {
        let rest = text.strip_prefix(store_dir)?;
        let base = rest.strip_prefix(b"/")?;
        Self::parse(base)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_valid_and_invalid_store_paths() {
        let full = b"/nix/store/7rjj86a15146cq1d3qy068lml7n7ykzm-hello-2.12.1";
        let Some(parsed) = StorePath::parse_full(DEFAULT_STORE_DIR, full) else {
            panic!("valid store path must parse");
        };
        assert_eq!(parsed.hash, b"7rjj86a15146cq1d3qy068lml7n7ykzm");
        assert_eq!(parsed.name, b"hello-2.12.1");
        assert_eq!(parsed.full(DEFAULT_STORE_DIR), full);

        assert!(StorePath::parse(b"7rjj86a15146cq1d3qy068lml7n7ykzm-.foo").is_some());
        assert!(StorePath::parse(b"7rjj86a15146cq1d3qy068lml7n7ykzm-.").is_none());
        assert!(StorePath::parse(b"7rjj86a15146cq1d3qy068lml7n7ykzm-..").is_none());
        assert!(StorePath::parse(b"7rjj86a15146cq1d3qy068lml7n7ykzm-.-x").is_none());
        assert!(StorePath::parse(b"7rjj86a15146cq1d3qy068lml7n7ykzm-..-x").is_none());
    }
}
