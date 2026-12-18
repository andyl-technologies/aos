//! Validated content-addressed identifiers, [`ObjectKind`], [`CatalogId`],
//! and opaque [`BlobId`] references.
//!
//! All 32-byte digest identifiers parse and format strictly as canonical
//! lowercase `blake3:<64-hex>` text:
//!
//! ```text
//! blake3:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
//! ```
//!
//! [`BlobId`] renders with an explicit representation tag (`inline:blake3:...`
//! or `chunked:blake3:...`) while keeping its internal layout opaque.

use std::fmt;
use std::str::FromStr;

use terrane_core::base::{ContentRef, Digest, Kind};
use terrane_core::ident::{format_digest, hex_decode, hex_encode, object_id, parse_digest};

use crate::error::{Error, Result};

/// Object kind hashed into every Terrane domain-separated object identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[non_exhaustive]
pub enum ObjectKind {
    /// A run of file bytes produced by the FastCDC chunker.
    Chunk,
    /// An ordered chunk manifest describing a chunked blob.
    Manifest,
    /// One Prolly-tree directory node.
    Node,
    /// A signed commit object.
    Commit,
    /// A sealed `TRNPACK` bundle of object frames.
    Pack,
    /// A capability token identifier.
    Token,
}

impl ObjectKind {
    /// Returns the canonical ASCII domain prefix string for this kind.
    #[must_use]
    pub const fn domain_str(self) -> &'static str {
        self.to_core().domain_str()
    }

    /// Computes the canonical domain-separated [`ObjectDigest`] for `payload`.
    #[must_use]
    pub fn digest_of(self, payload: &[u8]) -> ObjectDigest {
        ObjectDigest::from_core(object_id(self.to_core(), payload))
    }

    pub(crate) const fn to_core(self) -> Kind {
        match self {
            Self::Chunk => Kind::Chunk,
            Self::Manifest => Kind::Manifest,
            Self::Node => Kind::Node,
            Self::Commit => Kind::Commit,
            Self::Pack => Kind::Pack,
            Self::Token => Kind::Token,
        }
    }
}

impl fmt::Display for ObjectKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Chunk => "chunk",
            Self::Manifest => "manifest",
            Self::Node => "node",
            Self::Commit => "commit",
            Self::Pack => "pack",
            Self::Token => "token",
        };
        f.write_str(name)
    }
}

macro_rules! define_digest_newtype {
    (
        $(#[$meta:meta])*
        pub struct $name:ident;
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name {
            inner: Digest,
        }

        impl $name {
            /// The all-zero 32-byte digest.
            pub const ZERO: Self = Self {
                inner: Digest::ZERO,
            };

            /// Constructs an identifier from a raw 32-byte BLAKE3 digest.
            #[must_use]
            pub const fn from_bytes(bytes: [u8; 32]) -> Self {
                Self {
                    inner: Digest::new(bytes),
                }
            }

            /// Validates and constructs an identifier from a 32-byte slice.
            ///
            /// # Errors
            ///
            /// Returns [`crate::ErrorKind::InvalidInput`] if `bytes.len() != 32`.
            pub fn from_slice(bytes: &[u8]) -> Result<Self> {
                let raw: [u8; 32] = bytes.try_into().map_err(|_| {
                    Error::invalid_input(format!(
                        "expected 32-byte digest for {}, got {} bytes",
                        stringify!($name),
                        bytes.len()
                    ))
                })?;
                Ok(Self::from_bytes(raw))
            }

            /// Parses a canonical lowercase `blake3:<64-hex>` identifier.
            ///
            /// # Errors
            ///
            /// Returns [`crate::ErrorKind::InvalidInput`] if the scheme prefix,
            /// hex case, or length is invalid.
            pub fn parse(text: &str) -> Result<Self> {
                let inner = parse_digest(text).map_err(|err| {
                    Error::invalid_input(format!("invalid {}: {err}", stringify!($name)))
                })?;
                Ok(Self { inner })
            }

            /// Returns the underlying 32-byte array.
            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; 32] {
                self.inner.as_bytes()
            }

            /// Consumes the identifier and returns the raw 32-byte array.
            #[must_use]
            pub const fn into_bytes(self) -> [u8; 32] {
                self.inner.into_bytes()
            }

            #[allow(dead_code)]
            pub(crate) const fn from_core(inner: Digest) -> Self {
                Self { inner }
            }

            #[allow(dead_code)]
            pub(crate) const fn to_core(self) -> Digest {
                self.inner
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&format_digest(&self.inner))
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), format_digest(&self.inner))
            }
        }

        impl FromStr for $name {
            type Err = Error;

            fn from_str(s: &str) -> Result<Self> {
                Self::parse(s)
            }
        }

        impl AsRef<[u8]> for $name {
            fn as_ref(&self) -> &[u8] {
                self.inner.as_bytes()
            }
        }

        #[cfg(feature = "serde")]
        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(
                &self,
                serializer: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.to_string())
            }
        }

        #[cfg(feature = "serde")]
        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(
                deserializer: D,
            ) -> std::result::Result<Self, D::Error> {
                let text = String::deserialize(deserializer)?;
                Self::parse(&text).map_err(serde::de::Error::custom)
            }
        }
    };
}

define_digest_newtype! {
    /// Generic domain-separated 32-byte Terrane object digest (`blake3:<64-hex>`).
    pub struct ObjectDigest;
}

define_digest_newtype! {
    /// Content-addressed identifier of a signed Terrane commit (`blake3:<64-hex>`).
    pub struct CommitId;
}

define_digest_newtype! {
    /// Content-addressed identifier of a Terrane directory tree root (`blake3:<64-hex>`).
    pub struct TreeId;
}

define_digest_newtype! {
    /// Domain-separated sealed-file content digest (`blake3:<64-hex>`).
    pub struct FileId;
}

define_digest_newtype! {
    /// Content-addressed identifier of an immutable `TRNPACK` pack (`blake3:<64-hex>`).
    pub struct PackId;
}

/// 16-byte logical catalog identity stored in a Terrane store's `STORE` record.
///
/// Formatted and parsed strictly as 32 lowercase hexadecimal characters.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CatalogId {
    bytes: [u8; 16],
}

impl CatalogId {
    /// Constructs a [`CatalogId`] from its raw 16-byte array.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self { bytes }
    }

    /// Validates and constructs a [`CatalogId`] from a 16-byte slice.
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] if `bytes.len() != 16`.
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        let raw: [u8; 16] = bytes.try_into().map_err(|_| {
            Error::invalid_input(format!(
                "expected 16-byte catalog ID, got {} bytes",
                bytes.len()
            ))
        })?;
        Ok(Self { bytes: raw })
    }

    /// Parses a canonical 32-character lowercase hexadecimal [`CatalogId`].
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] if `text` is not 32 lowercase
    /// hexadecimal characters.
    pub fn parse(text: &str) -> Result<Self> {
        let decoded = hex_decode(text)
            .map_err(|err| Error::invalid_input(format!("invalid catalog ID hex: {err}")))?;
        Self::from_slice(&decoded)
    }

    /// Returns the raw 16-byte catalog identifier.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.bytes
    }

    /// Consumes the identifier and returns its raw 16-byte array.
    #[must_use]
    pub const fn into_bytes(self) -> [u8; 16] {
        self.bytes
    }
}

impl fmt::Display for CatalogId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex_encode(&self.bytes))
    }
}

impl fmt::Debug for CatalogId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CatalogId({})", hex_encode(&self.bytes))
    }
}

impl FromStr for CatalogId {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl AsRef<[u8]> for CatalogId {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for CatalogId {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for CatalogId {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum BlobIdInner {
    Inline(Digest),
    Chunked(Digest),
}

/// Opaque reference to a stored Terrane blob (either a single inline chunk or a
/// FastCDC chunked file manifest).
///
/// The internal inline/chunked representation is private so callers pass
/// [`BlobId`] uniformly to streaming read APIs without coupling to chunker
/// thresholds.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlobId {
    inner: BlobIdInner,
}

impl BlobId {
    /// Constructs an inline blob reference pointing at a single chunk digest.
    #[must_use]
    pub const fn inline(chunk_digest: ObjectDigest) -> Self {
        Self {
            inner: BlobIdInner::Inline(chunk_digest.to_core()),
        }
    }

    /// Constructs a chunked blob reference pointing at a file manifest digest.
    #[must_use]
    pub const fn chunked(manifest_digest: ObjectDigest) -> Self {
        Self {
            inner: BlobIdInner::Chunked(manifest_digest.to_core()),
        }
    }

    /// Parses a canonical [`BlobId`] string (`inline:blake3:<64-hex>` or
    /// `chunked:blake3:<64-hex>`).
    ///
    /// # Errors
    ///
    /// Returns [`crate::ErrorKind::InvalidInput`] if the tag prefix or inner
    /// BLAKE3 digest is malformed.
    pub fn parse(text: &str) -> Result<Self> {
        if let Some(rest) = text.strip_prefix("inline:") {
            let digest = ObjectDigest::parse(rest)?;
            Ok(Self::inline(digest))
        } else if let Some(rest) = text.strip_prefix("chunked:") {
            let digest = ObjectDigest::parse(rest)?;
            Ok(Self::chunked(digest))
        } else {
            Err(Error::invalid_input(
                "invalid BlobId: expected `inline:blake3:...` or `chunked:blake3:...`",
            ))
        }
    }

    /// Returns `true` when this blob is stored as a single inline chunk object.
    #[must_use]
    pub const fn is_inline(&self) -> bool {
        matches!(self.inner, BlobIdInner::Inline(_))
    }

    /// Returns `true` when this blob is stored via a chunked file manifest.
    #[must_use]
    pub const fn is_chunked(&self) -> bool {
        matches!(self.inner, BlobIdInner::Chunked(_))
    }

    /// Returns the underlying root object digest (chunk digest for inline blobs,
    /// manifest digest for chunked blobs).
    #[must_use]
    pub const fn digest(&self) -> ObjectDigest {
        match self.inner {
            BlobIdInner::Inline(d) | BlobIdInner::Chunked(d) => ObjectDigest::from_core(d),
        }
    }

    /// Returns the [`ObjectKind`] of the root object addressed by this blob ID.
    #[must_use]
    pub const fn root_kind(&self) -> ObjectKind {
        match self.inner {
            BlobIdInner::Inline(_) => ObjectKind::Chunk,
            BlobIdInner::Chunked(_) => ObjectKind::Manifest,
        }
    }

    #[allow(dead_code)]
    pub(crate) const fn from_core(content_ref: ContentRef) -> Self {
        match content_ref {
            ContentRef::Inline(d) => Self {
                inner: BlobIdInner::Inline(d),
            },
            ContentRef::Chunked(d) => Self {
                inner: BlobIdInner::Chunked(d),
            },
        }
    }

    #[allow(dead_code)]
    pub(crate) const fn to_core(self) -> ContentRef {
        match self.inner {
            BlobIdInner::Inline(d) => ContentRef::Inline(d),
            BlobIdInner::Chunked(d) => ContentRef::Chunked(d),
        }
    }
}

impl fmt::Display for BlobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.inner {
            BlobIdInner::Inline(d) => write!(f, "inline:{}", format_digest(&d)),
            BlobIdInner::Chunked(d) => write!(f, "chunked:{}", format_digest(&d)),
        }
    }
}

impl fmt::Debug for BlobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BlobId({self})")
    }
}

impl FromStr for BlobId {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for BlobId {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for BlobId {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_and_blob_id_parsing_enforces_strict_lowercase_blake3() {
        let digest = ObjectKind::Chunk.digest_of(b"hello terrane");
        let rendered = digest.to_string();
        assert!(rendered.starts_with("blake3:"));
        assert_eq!(rendered.len(), 7 + 64);
        assert_eq!(ObjectDigest::parse(&rendered).ok(), Some(digest));

        // Reject uppercase hex and wrong scheme.
        let upper = format!("blake3:{}", rendered[7..].to_ascii_uppercase());
        assert!(ObjectDigest::parse(&upper).is_err());
        assert!(ObjectDigest::parse(&format!("sha256:{}", &rendered[7..])).is_err());

        let inline = BlobId::inline(digest);
        let chunked = BlobId::chunked(digest);
        assert!(inline.is_inline());
        assert!(chunked.is_chunked());
        assert_eq!(BlobId::parse(&inline.to_string()).ok(), Some(inline));
        assert_eq!(BlobId::parse(&chunked.to_string()).ok(), Some(chunked));
        assert!(BlobId::parse(&rendered).is_err());

        let cid = CatalogId::from_bytes([0xAB; 16]);
        assert_eq!(CatalogId::parse(&cid.to_string()).ok(), Some(cid));
        assert!(CatalogId::parse(&"AB".repeat(16)).is_err());
    }
}
