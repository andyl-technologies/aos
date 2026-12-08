//! Fundamental types shared across Terrane modules (`Terrane.Base`).
//!
//! Defines 32-byte [`Digest`] values, [`Kind`] discriminants for domain
//! separation, [`ContentRef`] inline/chunked file references, validated
//! [`EntryName`] and [`Utf8Name`] path components, and [`Path`].

use std::fmt;
use std::str::FromStr;

use thiserror::Error;

use crate::ident::{IdentError, format_digest, parse_digest};

/// Maximum permitted length in bytes of a single Terrane entry or protocol name.
pub const MAX_NAME_LEN: usize = 255;

/// A 32-byte content digest.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest(pub [u8; 32]);

impl Digest {
    /// The all-zero 32-byte digest.
    pub const ZERO: Self = Self([0u8; 32]);

    /// Constructs a digest from a 32-byte array.
    #[must_use]
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the raw 32-byte digest array.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Consumes the digest and returns its 32-byte array.
    #[must_use]
    pub const fn into_bytes(self) -> [u8; 32] {
        self.0
    }
}

impl From<[u8; 32]> for Digest {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl From<Digest> for [u8; 32] {
    fn from(digest: Digest) -> Self {
        digest.0
    }
}

impl AsRef<[u8]> for Digest {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl TryFrom<&[u8]> for Digest {
    type Error = IdentError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let array: [u8; 32] = bytes
            .try_into()
            .map_err(|_| IdentError::InvalidDigestLength { len: bytes.len() })?;
        Ok(Self(array))
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&format_digest(self))
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest({})", format_digest(self))
    }
}

impl FromStr for Digest {
    type Err = IdentError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_digest(s)
    }
}

/// The object kind hashed into every Terrane object identifier.
///
/// Distinct kinds use distinct domain prefixes so objects of different kinds
/// cannot collide even when their serialized bytes are identical.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// A run of file bytes cut by the chunker.
    Chunk,
    /// The ordered chunk list of one file.
    Manifest,
    /// One node of a directory's Prolly search tree.
    Node,
    /// A signed commit record.
    Commit,
    /// A pack bundling many object bodies.
    Pack,
    /// An authorization token identifier.
    Token,
}

impl Kind {
    /// Returns the ASCII domain string for this kind (without the trailing NUL).
    #[must_use]
    pub const fn domain_str(self) -> &'static str {
        match self {
            Self::Chunk => "terrane-chunk-v1",
            Self::Manifest => "terrane-manifest-v1",
            Self::Node => "terrane-node-v1",
            Self::Commit => "terrane-commit-v1",
            Self::Pack => "terrane-pack-v1",
            Self::Token => "terrane-token-v1",
        }
    }

    /// Returns the raw domain bytes for this kind (without the trailing NUL).
    #[must_use]
    pub const fn domain_bytes(self) -> &'static [u8] {
        self.domain_str().as_bytes()
    }
}

/// How a regular file's bytes are referenced.
///
/// Files no larger than the chunker's `min` are stored as one [`Self::Inline`]
/// chunk; larger files are stored via a [`Self::Chunked`] manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ContentRef<D = Digest> {
    /// The file consists of this single chunk object.
    Inline(D),
    /// The file consists of the chunks listed by this manifest object.
    Chunked(D),
}

/// Error returned when constructing an [`EntryName`] or [`Utf8Name`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NameError {
    /// The byte string violates [`valid_name`] (empty, > 255 bytes, contains
    /// `/` or NUL, or equals `.` or `..`).
    #[error("invalid Terrane entry name")]
    InvalidEntryName,

    /// The byte string violates [`valid_utf8_name`] (invalid entry name,
    /// invalid UTF-8, or contains an ASCII control byte `< 0x20` or `0x7F`).
    #[error("invalid Terrane UTF-8 protocol name")]
    InvalidUtf8Name,
}

/// Returns whether `name` is a valid filesystem entry name.
///
/// A valid entry name is 1 to 255 bytes long, contains neither `/` (`0x2F`)
/// nor NUL (`0x00`), and is neither `.` nor `..`.
#[must_use]
pub fn valid_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && !name.contains(&b'/')
        && !name.contains(&0x00)
        && name != b"."
        && name != b".."
}

/// Returns whether `bytes` is valid UTF-8.
#[must_use]
pub fn valid_utf8(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_ok()
}

/// Returns whether `name` is a valid protocol-level UTF-8 name component.
///
/// Requires [`valid_name`], [`valid_utf8`], and no ASCII control characters
/// (`< 0x20` or `0x7F`).
#[must_use]
pub fn valid_utf8_name(name: &[u8]) -> bool {
    valid_name(name) && valid_utf8(name) && name.iter().all(|&b| b >= 0x20 && b != 0x7F)
}

/// A validated filesystem tree entry name (arbitrary POSIX bytes obeying [`valid_name`]).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntryName(Vec<u8>);

impl EntryName {
    /// Validates and wraps a raw entry name.
    ///
    /// # Errors
    ///
    /// Returns [`NameError::InvalidEntryName`] if `bytes` fails [`valid_name`].
    pub fn new(bytes: impl Into<Vec<u8>>) -> Result<Self, NameError> {
        let bytes = bytes.into();
        if valid_name(&bytes) {
            Ok(Self(bytes))
        } else {
            Err(NameError::InvalidEntryName)
        }
    }

    /// Returns the entry name bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Consumes the entry name and returns its underlying bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

impl AsRef<[u8]> for EntryName {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<Utf8Name> for EntryName {
    fn from(name: Utf8Name) -> Self {
        Self(name.0.into_bytes())
    }
}

/// A validated protocol-level UTF-8 path component obeying [`valid_utf8_name`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Utf8Name(String);

impl Utf8Name {
    /// Validates and wraps a UTF-8 protocol name from a string slice.
    ///
    /// # Errors
    ///
    /// Returns [`NameError::InvalidUtf8Name`] if the bytes fail [`valid_utf8_name`].
    pub fn new(text: impl Into<String>) -> Result<Self, NameError> {
        let text = text.into();
        if valid_utf8_name(text.as_bytes()) {
            Ok(Self(text))
        } else {
            Err(NameError::InvalidUtf8Name)
        }
    }

    /// Validates and wraps a UTF-8 protocol name from raw bytes.
    ///
    /// # Errors
    ///
    /// Returns [`NameError::InvalidUtf8Name`] if `bytes` fails [`valid_utf8_name`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, NameError> {
        if !valid_utf8_name(bytes) {
            return Err(NameError::InvalidUtf8Name);
        }
        let text = std::str::from_utf8(bytes)
            .map_err(|_| NameError::InvalidUtf8Name)?
            .to_owned();
        Ok(Self(text))
    }

    /// Returns the name as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the name's UTF-8 bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// Consumes the name and returns its underlying string.
    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }
}

impl AsRef<[u8]> for Utf8Name {
    fn as_ref(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl AsRef<str> for Utf8Name {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Utf8Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A validated tree path: entry names from the root downward. An empty `Vec` names the root.
pub type Path = Vec<EntryName>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_name_rules() {
        assert!(!valid_name(b""));
        assert!(!valid_name(b"."));
        assert!(!valid_name(b".."));
        assert!(!valid_name(b"a/b"));
        assert!(!valid_name(b"a\0b"));
        assert!(!valid_name(&[b'a'; 256]));
        assert!(valid_name(&[b'a'; 255]));
        assert!(valid_name(b"..."));
        assert!(valid_name(&[0xFF, 0xFE]));
    }

    #[test]
    fn valid_utf8_name_rules() {
        assert!(valid_utf8_name("café".as_bytes()));
        assert!(valid_utf8_name(b"v1.0-rc1"));
        assert!(!valid_utf8_name(b"bad\x1fname"));
        assert!(!valid_utf8_name(b"bad\x7fname"));
        assert!(!valid_utf8_name(&[0xFF, 0xFE]));
        assert!(!valid_utf8_name(b"."));
        assert!(!valid_utf8_name(b".."));
    }
}
