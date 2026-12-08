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

use crate::encoding::{self, EncodingError};
use crate::json;
use crate::nix_base32::{self, SHA256_NIX32_LENGTH};

/// Reports why a canonical `sha256:<lower-hex>` digest string was rejected.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum DigestError {
    /// The digest did not start with the exact lowercase `sha256:` prefix.
    #[error("digest must start with sha256:")]
    MissingPrefix,
    /// The encoded hexadecimal portion did not have the required byte length.
    #[error("SHA-256 digest must contain the expected lowercase hexadecimal length, got {actual}")]
    InvalidLength {
        /// Actual byte length of the hexadecimal payload.
        actual: usize,
    },
    /// The encoded hexadecimal portion contained a non-lowercase-hex byte.
    #[error("SHA-256 digest must contain only lowercase hexadecimal digits")]
    InvalidHex,
}

/// Reports why a multi-format Nix SHA-256 hash string was rejected.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum NixHashError {
    /// The hash did not start with `sha256:` or `sha256-`.
    #[error("SHA-256 hash must start with sha256: or sha256-")]
    MissingPrefix,
    /// The hexadecimal payload was not valid 64-character hex.
    #[error("invalid hexadecimal SHA-256 digest")]
    InvalidHex,
    /// The SRI payload was not canonical padded standard base64.
    #[error("invalid SRI SHA-256 digest")]
    InvalidSri,
    /// The Nix base32 payload was not a valid 52-character nixbase32 SHA-256 digest.
    #[error("invalid nixbase32 SHA-256 digest")]
    InvalidNixBase32,
    /// The decoded digest did not contain the expected number of bytes.
    #[error("expected {expected} bytes for SHA-256 digest, got {actual}")]
    InvalidLength {
        /// Required byte length.
        expected: usize,
        /// Observed byte length.
        actual: usize,
    },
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

    /// Computes the lowercase 64-character hexadecimal SHA-256 digest of `bytes`.
    #[must_use]
    pub fn digest_hex(bytes: impl AsRef<[u8]>) -> String {
        Self::of_bytes(bytes).hex()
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
        Self::parse_hex_strict(encoded)
    }

    /// Parses a bare 64-character lowercase hexadecimal SHA-256 digest.
    ///
    /// # Errors
    ///
    /// Returns [`DigestError::InvalidLength`] or [`DigestError::InvalidHex`]
    /// unless `value` contains exactly 64 lowercase hexadecimal digits.
    pub fn parse_hex_strict(value: &str) -> std::result::Result<Self, DigestError> {
        decode_lower_hex_array::<32>(value).map(Self)
    }

    /// Parses a canonical Nix SRI SHA-256 hash (`sha256-<base64>`).
    ///
    /// # Errors
    ///
    /// Returns [`NixHashError::MissingPrefix`] when `value` does not start with
    /// `sha256-`, [`NixHashError::InvalidSri`] when the payload is not
    /// canonical padded standard base64, or [`NixHashError::InvalidLength`]
    /// when the decoded digest is not 32 bytes.
    pub fn parse_sri(value: &str) -> std::result::Result<Self, NixHashError> {
        let encoded = value
            .strip_prefix("sha256-")
            .ok_or(NixHashError::MissingPrefix)?;
        let bytes =
            encoding::decode_base64_canonical_exact::<32>(encoded).map_err(
                |error| match error {
                    EncodingError::InvalidLength { expected, actual } => {
                        NixHashError::InvalidLength { expected, actual }
                    }
                    EncodingError::InvalidBase64 | EncodingError::NonCanonicalBase64 => {
                        NixHashError::InvalidSri
                    }
                },
            )?;
        Ok(Self(bytes))
    }

    /// Parses a bare 52-character Nix base32 SHA-256 digest.
    ///
    /// # Errors
    ///
    /// Returns [`NixHashError::InvalidNixBase32`] unless `value` is a valid
    /// 52-character Nix base32 encoding of 32 bytes with zero spare bits.
    pub fn parse_nix32(value: &str) -> std::result::Result<Self, NixHashError> {
        if value.len() != SHA256_NIX32_LENGTH {
            return Err(NixHashError::InvalidNixBase32);
        }
        let decoded = nix_base32::decode_nix_base32(value).ok_or(NixHashError::InvalidNixBase32)?;
        let bytes: [u8; 32] = decoded
            .try_into()
            .map_err(|_| NixHashError::InvalidNixBase32)?;
        Ok(Self(bytes))
    }

    /// Parses any supported Nix SHA-256 hash spelling:
    ///
    /// - SRI: `sha256-<44-char canonical base64>`
    /// - Hexadecimal: `sha256:<64 ASCII hex digits>` (case-insensitive)
    /// - Nix base32: `sha256:<52-char nixbase32>`
    ///
    /// # Errors
    ///
    /// Returns [`NixHashError`] if `value` does not start with `sha256-` or
    /// `sha256:`, or if its encoded digest is malformed.
    pub fn parse_nix_hash(value: &str) -> std::result::Result<Self, NixHashError> {
        if value.starts_with("sha256-") {
            return Self::parse_sri(value);
        }

        let encoded = value
            .strip_prefix("sha256:")
            .ok_or(NixHashError::MissingPrefix)?;
        match encoded.len() {
            64 => decode_ascii_hex_array::<32>(encoded)
                .map(Self)
                .ok_or(NixHashError::InvalidHex),
            SHA256_NIX32_LENGTH => Self::parse_nix32(encoded),
            _ => Err(NixHashError::InvalidHex),
        }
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

    /// Formats the digest as Nix SRI (`sha256-<canonical-base64>`).
    #[must_use]
    pub fn to_sri(&self) -> String {
        format!("sha256-{}", encoding::encode_base64(&self.0))
    }

    /// Formats the digest as a bare 52-character Nix base32 string.
    #[must_use]
    pub fn to_nix32(&self) -> String {
        nix_base32::encode_nix_base32(&self.0)
    }

    /// Formats the digest as `sha256:<52-char-nixbase32>`.
    #[must_use]
    pub fn to_nix32_prefixed(&self) -> String {
        format!("sha256:{}", self.to_nix32())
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

/// Computes the lowercase 64-character hexadecimal SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: impl AsRef<[u8]>) -> String {
    Sha256Digest::digest_hex(bytes)
}

/// Reports whether `byte` is a lowercase ASCII hexadecimal digit (`0-9`, `a-f`).
#[must_use]
pub const fn is_lower_hex_byte(byte: u8) -> bool {
    byte.is_ascii_digit() || (byte >= b'a' && byte <= b'f')
}

/// Reports whether every byte in `value` is a lowercase ASCII hexadecimal digit.
#[must_use]
pub fn is_lower_hex(value: &str) -> bool {
    value.bytes().all(is_lower_hex_byte)
}

/// Reports whether `value` has exact byte length `expected_len` and contains
/// only lowercase ASCII hexadecimal digits.
#[must_use]
pub fn is_lower_hex_len(value: &str, expected_len: usize) -> bool {
    value.len() == expected_len && is_lower_hex(value)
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

/// Decodes an even-length lowercase hexadecimal string into raw bytes.
///
/// # Errors
///
/// Returns [`DigestError::InvalidLength`] if `value.len()` is odd, or
/// [`DigestError::InvalidHex`] if any byte is not in `0-9` or `a-f`.
pub fn decode_lower_hex(value: &str) -> std::result::Result<Vec<u8>, DigestError> {
    if !value.len().is_multiple_of(2) {
        return Err(DigestError::InvalidLength {
            actual: value.len(),
        });
    }

    let mut bytes = Vec::with_capacity(value.len() / 2);
    for chunk in value.as_bytes().as_chunks::<2>().0 {
        let high = decode_lower_hex_nibble(chunk[0]).ok_or(DigestError::InvalidHex)?;
        let low = decode_lower_hex_nibble(chunk[1]).ok_or(DigestError::InvalidHex)?;
        bytes.push((high << 4) | low);
    }
    Ok(bytes)
}

/// Decodes an exact `2 * N`-character lowercase hexadecimal string into `[u8; N]`.
///
/// # Errors
///
/// Returns [`DigestError::InvalidLength`] if `value.len() != N * 2`, or
/// [`DigestError::InvalidHex`] if any byte is not in `0-9` or `a-f`.
pub fn decode_lower_hex_array<const N: usize>(
    value: &str,
) -> std::result::Result<[u8; N], DigestError> {
    if value.len() != N * 2 {
        return Err(DigestError::InvalidLength {
            actual: value.len(),
        });
    }

    let mut bytes = [0_u8; N];
    for (index, chunk) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let high = decode_lower_hex_nibble(chunk[0]).ok_or(DigestError::InvalidHex)?;
        let low = decode_lower_hex_nibble(chunk[1]).ok_or(DigestError::InvalidHex)?;
        bytes[index] = (high << 4) | low;
    }
    Ok(bytes)
}

fn decode_ascii_hex_array<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N * 2 {
        return None;
    }

    let mut bytes = [0_u8; N];
    for (index, chunk) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let high = decode_ascii_hex_nibble(chunk[0])?;
        let low = decode_ascii_hex_nibble(chunk[1])?;
        bytes[index] = (high << 4) | low;
    }
    Some(bytes)
}

const fn decode_lower_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(10 + (byte - b'a')),
        _ => None,
    }
}

const fn decode_ascii_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(10 + (byte - b'a')),
        b'A'..=b'F' => Some(10 + (byte - b'A')),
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
        assert_eq!(Sha256Digest::parse_strict(&digest.to_string()), Ok(digest));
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

    #[test]
    fn lower_hex_predicates_and_decoders_enforce_strict_lowercase() {
        assert!(is_lower_hex_byte(b'0'));
        assert!(is_lower_hex_byte(b'f'));
        assert!(!is_lower_hex_byte(b'A'));
        assert!(is_lower_hex("0123456789abcdef"));
        assert!(!is_lower_hex("0123456789ABCDEF"));
        assert!(is_lower_hex_len("deadbeef", 8));
        assert!(!is_lower_hex_len("deadbeef", 6));

        assert_eq!(
            decode_lower_hex("000afeff"),
            Ok(vec![0x00, 0x0a, 0xfe, 0xff])
        );
        assert_eq!(
            decode_lower_hex("abc"),
            Err(DigestError::InvalidLength { actual: 3 })
        );
        assert_eq!(decode_lower_hex("0A"), Err(DigestError::InvalidHex));
        assert_eq!(
            decode_lower_hex_array::<4>("000afeff"),
            Ok([0x00, 0x0a, 0xfe, 0xff])
        );
        assert_eq!(
            decode_lower_hex_array::<4>("000a"),
            Err(DigestError::InvalidLength { actual: 4 })
        );
    }

    #[test]
    fn multi_format_nix_hashes_round_trip() {
        let digest = Sha256Digest::of_bytes(b"nix-store-object");
        let hex_bare = digest.hex();
        let hex_prefixed = digest.to_string();
        let sri = digest.to_sri();
        let nix32 = digest.to_nix32();
        let nix32_prefixed = digest.to_nix32_prefixed();

        assert_eq!(sha256_hex(b"nix-store-object"), hex_bare);
        assert_eq!(Sha256Digest::digest_hex(b"nix-store-object"), hex_bare);
        assert_eq!(Sha256Digest::parse_hex_strict(&hex_bare), Ok(digest));
        assert_eq!(Sha256Digest::parse_sri(&sri), Ok(digest));
        assert_eq!(Sha256Digest::parse_nix32(&nix32), Ok(digest));

        assert_eq!(Sha256Digest::parse_nix_hash(&sri), Ok(digest));
        assert_eq!(Sha256Digest::parse_nix_hash(&hex_prefixed), Ok(digest));
        assert_eq!(
            Sha256Digest::parse_nix_hash(&format!("sha256:{}", hex_bare.to_uppercase())),
            Ok(digest)
        );
        assert_eq!(Sha256Digest::parse_nix_hash(&nix32_prefixed), Ok(digest));

        assert_eq!(
            Sha256Digest::parse_nix_hash(&hex_bare),
            Err(NixHashError::MissingPrefix)
        );
        assert!(Sha256Digest::parse_sri("sha256-not-base64").is_err());
        assert!(Sha256Digest::parse_nix32("short").is_err());
    }
}
