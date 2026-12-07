//! Typed SHA-256 identities and signature-domain separation.

use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use std::str::FromStr;

use anyhow::Result;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

use crate::json;

/// Reports why a canonical `sha256:<lower-hex>` digest string was rejected.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum DigestError {
    /// The digest did not start with the exact lowercase `sha256:` prefix.
    #[error("digest must start with sha256:")]
    MissingPrefix,
    /// The encoded hexadecimal portion did not contain exactly 64 bytes.
    #[error("SHA-256 digest must contain exactly 64 lowercase hexadecimal digits, got {actual}")]
    InvalidLength {
        /// Actual byte length after the `sha256:` prefix.
        actual: usize,
    },
    /// The encoded hexadecimal portion contained a non-lowercase-hex byte.
    #[error("SHA-256 digest must contain only lowercase hexadecimal digits")]
    InvalidHex,
}

/// An exact SHA-256 content identity serialized as `sha256:<lower-hex>`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Sha256Digest([u8; 32]);

impl Sha256Digest {
    /// Constructs an identity from an already computed SHA-256 value.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Computes the identity of exact bytes.
    #[must_use]
    pub fn of_bytes(bytes: impl AsRef<[u8]>) -> Self {
        Self(Sha256::digest(bytes.as_ref()).into())
    }

    /// Streams all bytes from `reader` and returns `(byte_count, digest)`.
    ///
    /// # Errors
    ///
    /// Returns any I/O error raised while reading from `reader`.
    pub fn from_reader_counted(reader: &mut impl Read) -> io::Result<(u64, Self)> {
        let mut hasher = Sha256::new();
        let mut buffer = [0_u8; 64 * 1024];
        let mut total = 0_u64;
        loop {
            let count = reader.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            total = total.saturating_add(count as u64);
            hasher.update(&buffer[..count]);
        }
        Ok((total, Self(hasher.finalize().into())))
    }

    /// Streams all bytes from `reader` and computes their SHA-256 identity.
    ///
    /// # Errors
    ///
    /// Returns any I/O error raised while reading from `reader`.
    pub fn from_reader(reader: &mut impl Read) -> io::Result<Self> {
        Self::from_reader_counted(reader).map(|(_, digest)| digest)
    }

    /// Streams `path` from disk and computes its SHA-256 identity.
    ///
    /// # Errors
    ///
    /// Returns any I/O error raised while opening or reading `path`.
    pub fn of_file(path: &Path) -> io::Result<Self> {
        let mut file = File::open(path)?;
        Self::from_reader(&mut file)
    }

    /// Streams `path` from disk and returns `(byte_count, digest)`.
    ///
    /// # Errors
    ///
    /// Returns any I/O error raised while opening or reading `path`.
    pub fn of_file_counted(path: &Path) -> io::Result<(u64, Self)> {
        let mut file = File::open(path)?;
        Self::from_reader_counted(&mut file)
    }

    /// Computes a domain-separated identity over exact bytes.
    #[must_use]
    pub fn separated(domain: &str, bytes: impl AsRef<[u8]>) -> Self {
        let mut digest = Sha256::new();
        digest.update(domain.as_bytes());
        digest.update([0]);
        digest.update(bytes.as_ref());
        Self(digest.finalize().into())
    }

    /// Computes a domain-separated identity over canonical JSON.
    ///
    /// # Errors
    ///
    /// Returns an error when the value cannot be encoded in the canonical AOS
    /// JSON dialect.
    pub fn of_canonical<T>(domain: &str, value: &T) -> Result<Self>
    where
        T: Serialize,
    {
        Ok(Self::separated(domain, json::to_vec(value)?))
    }

    /// Parses the exact external representation with a typed [`DigestError`].
    ///
    /// # Errors
    ///
    /// Returns [`DigestError::MissingPrefix`], [`DigestError::InvalidLength`],
    /// or [`DigestError::InvalidHex`] unless `value` is `sha256:` followed by
    /// exactly 64 lowercase hexadecimal digits.
    pub fn parse_strict(value: &str) -> std::result::Result<Self, DigestError> {
        let encoded = value
            .strip_prefix("sha256:")
            .ok_or(DigestError::MissingPrefix)?;
        if encoded.len() != 64 {
            return Err(DigestError::InvalidLength {
                actual: encoded.len(),
            });
        }

        let mut bytes = [0_u8; 32];
        for (index, chunk) in encoded.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let high = decode_lower_hex_nibble(chunk[0]).ok_or(DigestError::InvalidHex)?;
            let low = decode_lower_hex_nibble(chunk[1]).ok_or(DigestError::InvalidHex)?;
            bytes[index] = (high << 4) | low;
        }
        Ok(Self(bytes))
    }

    /// Parses the exact external representation.
    ///
    /// # Errors
    ///
    /// Returns an error unless `value` is `sha256:` followed by exactly 64
    /// lowercase hexadecimal digits.
    pub fn parse(value: &str) -> Result<Self> {
        Self::parse_strict(value).map_err(Into::into)
    }

    /// Returns the raw 32-byte digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Returns lowercase hexadecimal without the algorithm prefix.
    #[must_use]
    pub fn hex(&self) -> String {
        encode_hex(&self.0)
    }
}

impl FromStr for Sha256Digest {
    type Err = DigestError;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        Self::parse_strict(value)
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "sha256:{}", encode_hex(&self.0))
    }
}

impl Serialize for Sha256Digest {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Sha256Digest {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::parse_strict(&value).map_err(serde::de::Error::custom)
    }
}

/// Encodes arbitrary bytes as lowercase hexadecimal.
#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(char::from(DIGITS[usize::from(*byte >> 4)]));
        output.push(char::from(DIGITS[usize::from(*byte & 0x0f)]));
    }
    output
}

const fn decode_lower_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(10 + (byte - b'a')),
        _ => None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn digest_round_trips_strictly() {
        let digest = Sha256Digest::of_bytes("release");
        assert!(matches!(
            Sha256Digest::parse(&digest.to_string()),
            Ok(parsed) if parsed == digest
        ));
        assert_eq!(
            Sha256Digest::parse_strict(&digest.to_string()),
            Ok(digest)
        );
        assert_eq!(
            Sha256Digest::parse_strict(&digest.to_string().to_uppercase()),
            Err(DigestError::MissingPrefix)
        );
        assert_eq!(
            Sha256Digest::parse_strict(&format!("sha256:{}", "A".repeat(64))),
            Err(DigestError::InvalidHex)
        );
        assert_eq!(
            Sha256Digest::parse_strict(&format!("sha256:{}", "a".repeat(63))),
            Err(DigestError::InvalidLength { actual: 63 })
        );
        assert!(Sha256Digest::parse(&digest.hex()).is_err());
    }

    #[test]
    fn from_reader_matches_of_bytes() {
        let payload = vec![0x5a_u8; 200_000];
        let mut cursor = std::io::Cursor::new(&payload);
        let streamed = Sha256Digest::from_reader(&mut cursor).unwrap();
        assert_eq!(streamed, Sha256Digest::of_bytes(&payload));
    }

    #[test]
    fn encode_hex_formats_lowercase() {
        assert_eq!(encode_hex(&[0x00, 0x0a, 0xfe, 0xff]), "000afeff");
    }
}
