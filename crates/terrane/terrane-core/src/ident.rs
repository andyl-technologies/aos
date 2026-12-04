//! Domain-separated object identifiers, cryptographic hashes, and strict text formatting.
//!
//! Matches `Terrane.Blake3`, `Terrane.Sha256`, and `Terrane.Ident`:
//!
//! ```text
//! object_id(kind, bytes) = BLAKE3-256(domain(kind) || 0x00 || bytes)
//! file_id(bytes)         = BLAKE3-256("terrane-file-v1" || 0x00 || bytes)
//! digest text form       = "blake3:" || 64 lowercase hexadecimal digits
//! ```

use sha2::{Digest as Sha2Digest, Sha256};
use thiserror::Error;

use crate::base::{Digest, Kind};

/// Domain string for sealed-file identifiers (`Terrane.Ident.fileDomain`).
pub const FILE_DOMAIN: &str = "terrane-file-v1";

/// Text scheme prefix for Terrane digests (`Terrane.Ident.scheme`).
pub const DIGEST_SCHEME: &str = "blake3:";

/// Error returned when parsing hexadecimal bytes or digest text.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IdentError {
    /// Input was not valid lowercase hexadecimal (odd length, uppercase, or non-hex byte).
    #[error("invalid lowercase hexadecimal string")]
    InvalidHex,

    /// Digest text did not begin with the required `blake3:` scheme prefix.
    #[error("missing or unsupported digest scheme (expected `blake3:`)")]
    InvalidScheme,

    /// Decoded digest byte length was not 32.
    #[error("invalid digest byte length {len} (expected 32)")]
    InvalidDigestLength {
        /// The observed byte count.
        len: usize,
    },
}

/// Computes the 32-byte unkeyed BLAKE3-256 digest of `input`.
#[must_use]
pub fn blake3_hash(input: &[u8]) -> [u8; 32] {
    *blake3::hash(input).as_bytes()
}

/// Computes `out_len` bytes of unkeyed BLAKE3 extended output (XOF) for `input`.
#[must_use]
pub fn blake3_xof(input: &[u8], out_len: usize) -> Vec<u8> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(input);
    let mut output = vec![0u8; out_len];
    hasher.finalize_xof().fill(&mut output);
    output
}

/// Computes the 32-byte SHA-256 digest of `input` (for foreign formats such as NAR, REAPI, and OCI).
#[must_use]
pub fn sha256_hash(input: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(input);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Computes the domain-separated Terrane object identifier for `bytes` of `kind`.
///
/// Computes `BLAKE3-256(kind.domain_bytes() || 0x00 || bytes)`.
#[must_use]
pub fn object_id(kind: Kind, bytes: &[u8]) -> Digest {
    let mut hasher = blake3::Hasher::new();
    hasher.update(kind.domain_bytes());
    hasher.update(&[0x00]);
    hasher.update(bytes);
    Digest::new(*hasher.finalize().as_bytes())
}

/// Computes the sealed-file identifier for `bytes`.
///
/// Computes `BLAKE3-256("terrane-file-v1" || 0x00 || bytes)`.
#[must_use]
pub fn file_id(bytes: &[u8]) -> Digest {
    let mut hasher = blake3::Hasher::new();
    hasher.update(FILE_DOMAIN.as_bytes());
    hasher.update(&[0x00]);
    hasher.update(bytes);
    Digest::new(*hasher.finalize().as_bytes())
}

/// Encodes `bytes` as lowercase hexadecimal text (two digits per byte).
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

/// Decodes strict lowercase hexadecimal text into raw bytes.
///
/// Rejects odd lengths, uppercase hex digits (`A`-`F`), and any non-hex bytes.
///
/// # Errors
///
/// Returns [`IdentError::InvalidHex`] if `input` is not strictly lowercase hex.
pub fn hex_decode(input: &str) -> Result<Vec<u8>, IdentError> {
    if !input.len().is_multiple_of(2)
        || !input
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(IdentError::InvalidHex);
    }

    hex::decode(input).map_err(|_| IdentError::InvalidHex)
}

/// Formats `digest` in canonical text form (`blake3:<64-lowercase-hex>`).
#[must_use]
pub fn format_digest(digest: &Digest) -> String {
    let mut out = String::with_capacity(DIGEST_SCHEME.len() + 64);
    out.push_str(DIGEST_SCHEME);
    out.push_str(&hex_encode(digest.as_bytes()));
    out
}

/// Parses a canonical Terrane digest string (`blake3:<64-lowercase-hex>`).
///
/// # Errors
///
/// Returns [`IdentError::InvalidScheme`] if the prefix is not `blake3:`,
/// [`IdentError::InvalidHex`] if the suffix contains non-lowercase-hex
/// characters or an odd length, or [`IdentError::InvalidDigestLength`] if it
/// does not decode to exactly 32 bytes.
pub fn parse_digest(input: &str) -> Result<Digest, IdentError> {
    let hex_part = input
        .strip_prefix(DIGEST_SCHEME)
        .ok_or(IdentError::InvalidScheme)?;
    let bytes = hex_decode(hex_part)?;
    Digest::try_from(bytes.as_slice())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_and_digest_strict_lowercase() {
        let empty = object_id(Kind::Chunk, b"");
        let text = format_digest(&empty);
        assert!(text.starts_with("blake3:"));
        assert_eq!(text.len(), 7 + 64);
        assert_eq!(parse_digest(&text), Ok(empty));

        let upper = format!("blake3:{}", text[7..].to_ascii_uppercase());
        assert_eq!(parse_digest(&upper), Err(IdentError::InvalidHex));
        assert_eq!(
            parse_digest(&format!("sha256:{}", &text[7..])),
            Err(IdentError::InvalidScheme)
        );
        assert_eq!(
            parse_digest("blake3:0011"),
            Err(IdentError::InvalidDigestLength { len: 2 })
        );
    }

    #[test]
    fn file_id_is_distinct_from_chunk_id() {
        assert_ne!(file_id(b"abc"), object_id(Kind::Chunk, b"abc"));
    }
}
