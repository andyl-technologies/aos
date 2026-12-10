//! Canonical standard base64 and unpadded base64url codecs.
//!
//! Trust-bearing formats (signatures, OIDC browser bindings, JWK components,
//! multipart checksums, and ingress assertions) require canonical round-trip
//! equivalence so two distinct text strings can never decode to the same raw
//! byte sequence. Every decoder in this module rejects non-canonical padding,
//! trailing bits, and alternate encodings.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use thiserror::Error;

/// Reports why a canonical base64 or base64url value was rejected.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum EncodingError {
    /// The input could not be decoded with the requested base64 alphabet.
    #[error("invalid base64 encoding")]
    InvalidBase64,

    /// The input decoded but did not round-trip to its exact canonical spelling.
    #[error("base64 value is not canonically encoded")]
    NonCanonicalBase64,

    /// The decoded byte slice did not match the caller's exact required length.
    #[error("expected {expected} decoded bytes, got {actual}")]
    InvalidLength {
        /// Required decoded byte length.
        expected: usize,
        /// Observed decoded byte length.
        actual: usize,
    },
}

/// Encodes `bytes` as canonical padded standard base64 (`RFC 4648`).
#[must_use]
pub fn encode_base64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// Decodes canonical padded standard base64 (`RFC 4648`).
///
/// # Errors
///
/// Returns [`EncodingError::InvalidBase64`] if `value` is not valid standard
/// base64 or [`EncodingError::NonCanonicalBase64`] if re-encoding the decoded
/// bytes does not reproduce `value` byte for byte.
pub fn decode_base64_canonical(value: &str) -> Result<Vec<u8>, EncodingError> {
    let decoded = STANDARD
        .decode(value.as_bytes())
        .map_err(|_| EncodingError::InvalidBase64)?;
    if STANDARD.encode(&decoded) != value {
        return Err(EncodingError::NonCanonicalBase64);
    }
    Ok(decoded)
}

/// Decodes canonical padded standard base64 into an exact `N`-byte array.
///
/// # Errors
///
/// Returns [`EncodingError::InvalidBase64`] or
/// [`EncodingError::NonCanonicalBase64`] when `value` is not canonical padded
/// standard base64, or [`EncodingError::InvalidLength`] when the decoded byte
/// count is not `N`.
pub fn decode_base64_canonical_exact<const N: usize>(
    value: &str,
) -> Result<[u8; N], EncodingError> {
    let decoded = decode_base64_canonical(value)?;
    let actual = decoded.len();
    decoded
        .try_into()
        .map_err(|_| EncodingError::InvalidLength {
            expected: N,
            actual,
        })
}

/// Encodes `bytes` as canonical unpadded base64url (`RFC 4648` Section 5).
#[must_use]
pub fn encode_base64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes canonical unpadded base64url (`RFC 4648` Section 5).
///
/// # Errors
///
/// Returns [`EncodingError::InvalidBase64`] if `value` is not valid unpadded
/// base64url or [`EncodingError::NonCanonicalBase64`] if re-encoding the
/// decoded bytes does not reproduce `value` byte for byte.
pub fn decode_base64url_canonical(value: &str) -> Result<Vec<u8>, EncodingError> {
    let decoded = URL_SAFE_NO_PAD
        .decode(value.as_bytes())
        .map_err(|_| EncodingError::InvalidBase64)?;
    if URL_SAFE_NO_PAD.encode(&decoded) != value {
        return Err(EncodingError::NonCanonicalBase64);
    }
    Ok(decoded)
}

/// Decodes canonical unpadded base64url into an exact `N`-byte array.
///
/// # Errors
///
/// Returns [`EncodingError::InvalidBase64`] or
/// [`EncodingError::NonCanonicalBase64`] when `value` is not canonical unpadded
/// base64url, or [`EncodingError::InvalidLength`] when the decoded byte count
/// is not `N`.
pub fn decode_base64url_canonical_exact<const N: usize>(
    value: &str,
) -> Result<[u8; N], EncodingError> {
    let decoded = decode_base64url_canonical(value)?;
    let actual = decoded.len();
    decoded
        .try_into()
        .map_err(|_| EncodingError::InvalidLength {
            expected: N,
            actual,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_base64_round_trips_and_rejects_noncanonical() {
        let bytes = [0x00_u8, 0xfb, 0xff, 0x10, 0x20];
        let encoded = encode_base64(&bytes);
        assert_eq!(decode_base64_canonical(&encoded), Ok(bytes.to_vec()));
        assert_eq!(decode_base64_canonical_exact::<5>(&encoded), Ok(bytes));

        // Unpadded, whitespace-padded, wrong alphabet, or non-zero trailing bits fail.
        assert!(decode_base64_canonical(encoded.trim_end_matches('=')).is_err());
        assert!(decode_base64_canonical(&format!(" {encoded}")).is_err());
        assert!(decode_base64_canonical("AB==").is_err());
        assert_eq!(
            decode_base64_canonical_exact::<4>(&encoded),
            Err(EncodingError::InvalidLength {
                expected: 4,
                actual: 5,
            })
        );
    }

    #[test]
    fn base64url_round_trips_and_rejects_padding_or_standard_chars() {
        let bytes = [0xff_u8; 32];
        let encoded = encode_base64url(&bytes);
        assert!(!encoded.contains('='));
        assert!(!encoded.contains('+'));
        assert!(!encoded.contains('/'));
        assert_eq!(decode_base64url_canonical(&encoded), Ok(bytes.to_vec()));
        assert_eq!(decode_base64url_canonical_exact::<32>(&encoded), Ok(bytes));

        // Padded or standard base64 variants must be rejected.
        assert!(decode_base64url_canonical(&format!("{encoded}=")).is_err());
        assert!(decode_base64url_canonical(&encode_base64(&bytes)).is_err());
        assert_eq!(
            decode_base64url_canonical_exact::<16>(&encoded),
            Err(EncodingError::InvalidLength {
                expected: 16,
                actual: 32,
            })
        );
    }
}
