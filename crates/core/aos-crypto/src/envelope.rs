//! Constant-time HMAC-SHA256 primitives and compact authenticated envelopes.
//!
//! Compact envelopes follow the two-segment unpadded base64url wire format:
//!
//! ```text
//! <base64url_nopad(payload)>.<base64url_nopad(HMAC-SHA256(key, [domain ||] base64url_nopad(payload)))>
//! ```
//!
//! Both segments are decoded canonically through [`aos_core::encoding`], so
//! padded base64, standard `+`/`/` alphabets, non-zero trailing bits, or extra
//! `.` separators are rejected before cryptographic comparison. MAC verification
//! always delegates to [`hmac::Mac::verify_slice`] for constant-time comparison.

use aos_core::encoding::{
    EncodingError, decode_base64url_canonical, decode_base64url_canonical_exact, encode_base64url,
};
use hmac::{Hmac, Mac as _};
use sha2::Sha256;
use thiserror::Error;

/// Byte length of an HMAC-SHA256 authentication tag.
pub const HMAC_SHA256_LEN: usize = 32;

type HmacSha256 = Hmac<Sha256>;

/// Errors returned while signing, decoding, or verifying HMAC-SHA256 envelopes.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum EnvelopeError {
    /// The compact envelope did not have exact `<payload>.<mac>` framing.
    #[error("malformed compact envelope format")]
    InvalidFormat,

    /// A compact envelope segment was not canonical unpadded base64url.
    #[error("invalid or non-canonical base64url encoding in envelope")]
    InvalidEncoding,

    /// The authentication tag did not have the exact 32-byte HMAC-SHA256 length.
    #[error("HMAC-SHA256 tag must be {HMAC_SHA256_LEN} bytes, got {actual}")]
    InvalidMacLength {
        /// Observed tag byte length.
        actual: usize,
    },

    /// Constant-time HMAC verification rejected the tag.
    #[error("envelope HMAC verification failed")]
    InvalidSignature,

    /// HMAC key initialization failed.
    #[error("invalid HMAC key")]
    InvalidKey,

    /// The encoded envelope or decoded payload exceeded the caller's byte bound.
    #[error("envelope exceeds maximum allowed size of {max_bytes} bytes")]
    PayloadTooLarge {
        /// Configured byte limit.
        max_bytes: usize,
    },
}

/// Decoded but unauthenticated segments of a compact envelope token.
///
/// Returned by [`decode_compact_unverified`] for inspection-only callers that
/// explicitly do not verify a MAC. Callers that authenticate requests or grants
/// MUST use one of the `verify_hmac_sha256_compact*` functions instead.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompactEnvelopeParts<'a> {
    /// Exact canonical base64url payload slice covered by the envelope MAC.
    pub payload_encoded: &'a str,
    /// Decoded raw payload bytes.
    pub payload: Vec<u8>,
    /// Decoded 32-byte HMAC-SHA256 tag.
    pub mac: [u8; HMAC_SHA256_LEN],
}

/// Computes the 32-byte HMAC-SHA256 tag over `data`.
///
/// # Errors
///
/// Returns [`EnvelopeError::InvalidKey`] if the HMAC state cannot be initialized.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; HMAC_SHA256_LEN], EnvelopeError> {
    hmac_sha256_parts(key, &[data])
}

/// Computes the 32-byte HMAC-SHA256 tag over the concatenation of `parts`.
///
/// Useful for domain-separated authentication tags without allocating a joined
/// intermediate buffer.
///
/// # Errors
///
/// Returns [`EnvelopeError::InvalidKey`] if the HMAC state cannot be initialized.
pub fn hmac_sha256_parts(
    key: &[u8],
    parts: &[&[u8]],
) -> Result<[u8; HMAC_SHA256_LEN], EnvelopeError> {
    let mut mac = HmacSha256::new_from_slice(key).map_err(|_| EnvelopeError::InvalidKey)?;
    for part in parts {
        mac.update(part);
    }
    Ok(mac.finalize().into_bytes().into())
}

/// Verifies `expected_mac` against HMAC-SHA256 over `data` in constant time.
///
/// # Errors
///
/// Returns [`EnvelopeError::InvalidMacLength`] if `expected_mac` is not 32
/// bytes, [`EnvelopeError::InvalidKey`] if HMAC initialization fails, or
/// [`EnvelopeError::InvalidSignature`] if the tag does not match.
pub fn verify_hmac_sha256(
    key: &[u8],
    data: &[u8],
    expected_mac: &[u8],
) -> Result<(), EnvelopeError> {
    verify_hmac_sha256_parts(key, &[data], expected_mac)
}

/// Verifies `expected_mac` against HMAC-SHA256 over the concatenation of
/// `parts` in constant time.
///
/// # Errors
///
/// Returns [`EnvelopeError::InvalidMacLength`] if `expected_mac` is not 32
/// bytes, [`EnvelopeError::InvalidKey`] if HMAC initialization fails, or
/// [`EnvelopeError::InvalidSignature`] if the tag does not match.
pub fn verify_hmac_sha256_parts(
    key: &[u8],
    parts: &[&[u8]],
    expected_mac: &[u8],
) -> Result<(), EnvelopeError> {
    if expected_mac.len() != HMAC_SHA256_LEN {
        return Err(EnvelopeError::InvalidMacLength {
            actual: expected_mac.len(),
        });
    }
    let mut mac = HmacSha256::new_from_slice(key).map_err(|_| EnvelopeError::InvalidKey)?;
    for part in parts {
        mac.update(part);
    }
    mac.verify_slice(expected_mac)
        .map_err(|_| EnvelopeError::InvalidSignature)
}

/// Decodes compact envelope framing without verifying its authentication tag.
///
/// Enforces single-dot `<payload>.<mac>` structure, optional `max_token_bytes`
/// cap, canonical unpadded base64url encoding on both segments, and an exact
/// 32-byte decoded MAC length.
///
/// # Errors
///
/// Returns [`EnvelopeError::PayloadTooLarge`], [`EnvelopeError::InvalidFormat`],
/// [`EnvelopeError::InvalidEncoding`], or [`EnvelopeError::InvalidMacLength`].
pub fn decode_compact_unverified(
    token: &str,
    max_token_bytes: Option<usize>,
) -> Result<CompactEnvelopeParts<'_>, EnvelopeError> {
    if let Some(max_bytes) = max_token_bytes
        && token.len() > max_bytes
    {
        return Err(EnvelopeError::PayloadTooLarge { max_bytes });
    }

    let (payload_encoded, mac_encoded) = token
        .split_once('.')
        .filter(|(_, mac_part)| !mac_part.contains('.'))
        .ok_or(EnvelopeError::InvalidFormat)?;

    let payload =
        decode_base64url_canonical(payload_encoded).map_err(|_| EnvelopeError::InvalidEncoding)?;
    let mac =
        decode_base64url_canonical_exact::<HMAC_SHA256_LEN>(mac_encoded).map_err(
            |err| match err {
                EncodingError::InvalidLength { actual, .. } => {
                    EnvelopeError::InvalidMacLength { actual }
                }
                EncodingError::InvalidBase64 | EncodingError::NonCanonicalBase64 => {
                    EnvelopeError::InvalidEncoding
                }
            },
        )?;

    Ok(CompactEnvelopeParts {
        payload_encoded,
        payload,
        mac,
    })
}

/// Signs `payload` into a compact `<b64url(payload)>.<b64url(mac)>` envelope.
///
/// The HMAC-SHA256 tag covers the canonical base64url-encoded payload bytes.
///
/// # Errors
///
/// Returns [`EnvelopeError::InvalidKey`] if HMAC initialization fails.
pub fn sign_hmac_sha256_compact(key: &[u8], payload: &[u8]) -> Result<String, EnvelopeError> {
    sign_hmac_sha256_compact_domain(key, b"", payload)
}

/// Signs `payload` into a domain-separated compact envelope.
///
/// The HMAC-SHA256 tag covers `domain || b64url(payload)`. Passing an empty
/// `domain` (`b""`) is identical to [`sign_hmac_sha256_compact`].
///
/// # Errors
///
/// Returns [`EnvelopeError::InvalidKey`] if HMAC initialization fails.
pub fn sign_hmac_sha256_compact_domain(
    key: &[u8],
    domain: &[u8],
    payload: &[u8],
) -> Result<String, EnvelopeError> {
    let payload_encoded = encode_base64url(payload);
    let mac = hmac_sha256_parts(key, &[domain, payload_encoded.as_bytes()])?;
    let mac_encoded = encode_base64url(&mac);
    Ok(format!("{payload_encoded}.{mac_encoded}"))
}

/// Verifies a compact `<b64url(payload)>.<b64url(mac)>` envelope and returns
/// its decoded payload bytes.
///
/// # Errors
///
/// Returns [`EnvelopeError`] if framing, canonical base64url encoding, MAC
/// length, key initialization, or constant-time MAC verification fails.
pub fn verify_hmac_sha256_compact(key: &[u8], token: &str) -> Result<Vec<u8>, EnvelopeError> {
    verify_hmac_sha256_compact_domain_bounded(key, b"", token, None, None)
}

/// Verifies a compact envelope while enforcing an upper bound on encoded token
/// length before decoding.
///
/// # Errors
///
/// Returns [`EnvelopeError::PayloadTooLarge`] if `token.len() > max_token_bytes`,
/// or another [`EnvelopeError`] variant if framing or MAC verification fails.
pub fn verify_hmac_sha256_compact_bounded(
    key: &[u8],
    token: &str,
    max_token_bytes: usize,
) -> Result<Vec<u8>, EnvelopeError> {
    verify_hmac_sha256_compact_domain_bounded(key, b"", token, Some(max_token_bytes), None)
}

/// Verifies a domain-separated compact envelope with optional bounds on both
/// the encoded token length and the decoded payload length.
///
/// Both length bounds are checked before cryptographic verification so
/// oversized inputs fail early with [`EnvelopeError::PayloadTooLarge`].
///
/// # Errors
///
/// Returns [`EnvelopeError`] if bounds, framing, canonical base64url encoding,
/// MAC length, key initialization, or constant-time MAC verification fails.
pub fn verify_hmac_sha256_compact_domain_bounded(
    key: &[u8],
    domain: &[u8],
    token: &str,
    max_token_bytes: Option<usize>,
    max_payload_bytes: Option<usize>,
) -> Result<Vec<u8>, EnvelopeError> {
    let parts = decode_compact_unverified(token, max_token_bytes)?;
    if let Some(max_bytes) = max_payload_bytes
        && parts.payload.len() > max_bytes
    {
        return Err(EnvelopeError::PayloadTooLarge { max_bytes });
    }

    verify_hmac_sha256_parts(key, &[domain, parts.payload_encoded.as_bytes()], &parts.mac)?;
    Ok(parts.payload)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn compact_envelope_round_trips_and_rejects_tampering() {
        let key = [0x42_u8; 32];
        let payload = br#"{"version":1,"request_id":"req-1"}"#;

        let token = sign_hmac_sha256_compact(&key, payload).unwrap();
        let verified = verify_hmac_sha256_compact(&key, &token).unwrap();
        assert_eq!(verified, payload);

        let wrong_key = [0x99_u8; 32];
        assert_eq!(
            verify_hmac_sha256_compact(&wrong_key, &token),
            Err(EnvelopeError::InvalidSignature)
        );

        let (head, tail) = token.split_once('.').unwrap();
        let mut tampered_tail = tail.as_bytes().to_vec();
        tampered_tail[0] = if tampered_tail[0] == b'A' { b'B' } else { b'A' };
        let tampered = format!("{head}.{}", String::from_utf8(tampered_tail).unwrap());
        assert_eq!(
            verify_hmac_sha256_compact(&key, &tampered),
            Err(EnvelopeError::InvalidSignature)
        );
    }

    #[test]
    fn compact_envelope_rejects_noncanonical_and_malformed_framing() {
        let key = [0x11_u8; 32];
        let token = sign_hmac_sha256_compact(&key, b"hello").unwrap();

        assert_eq!(
            verify_hmac_sha256_compact(&key, "no-dot"),
            Err(EnvelopeError::InvalidFormat)
        );
        assert_eq!(
            verify_hmac_sha256_compact(&key, &format!("{token}.extra")),
            Err(EnvelopeError::InvalidFormat)
        );

        // Padded base64url must be rejected.
        let (head, tail) = token.split_once('.').unwrap();
        assert_eq!(
            verify_hmac_sha256_compact(&key, &format!("{head}=.{tail}")),
            Err(EnvelopeError::InvalidEncoding)
        );

        // Truncated MAC (16 bytes instead of 32) must report InvalidMacLength.
        let short_mac = encode_base64url(&[0_u8; 16]);
        assert_eq!(
            verify_hmac_sha256_compact(&key, &format!("{head}.{short_mac}")),
            Err(EnvelopeError::InvalidMacLength { actual: 16 })
        );
    }

    #[test]
    fn domain_separation_and_bounds_are_enforced() {
        let key = [0x22_u8; 32];
        let payload = b"delivery-grant-payload";
        let domain = b"aos-hybrid-delivery-v1\0";

        let token = sign_hmac_sha256_compact_domain(&key, domain, payload).unwrap();

        // Cross-domain verification fails.
        assert_eq!(
            verify_hmac_sha256_compact(&key, &token),
            Err(EnvelopeError::InvalidSignature)
        );
        assert_eq!(
            verify_hmac_sha256_compact_domain_bounded(&key, b"other\0", &token, None, None),
            Err(EnvelopeError::InvalidSignature)
        );

        // Bounds reject oversized token or payload before MAC check.
        assert_eq!(
            verify_hmac_sha256_compact_domain_bounded(&key, domain, &token, Some(10), None),
            Err(EnvelopeError::PayloadTooLarge { max_bytes: 10 })
        );
        assert_eq!(
            verify_hmac_sha256_compact_domain_bounded(&key, domain, &token, None, Some(4)),
            Err(EnvelopeError::PayloadTooLarge { max_bytes: 4 })
        );

        // Within bounds succeeds.
        assert_eq!(
            verify_hmac_sha256_compact_domain_bounded(&key, domain, &token, Some(256), Some(64))
                .unwrap(),
            payload
        );
    }

    #[test]
    fn raw_hmac_parts_matches_concatenated_bytes() {
        let key = b"super-secret-key";
        let tag_parts = hmac_sha256_parts(key, &[b"domain\0", b"body"]).unwrap();
        let tag_flat = hmac_sha256(key, b"domain\0body").unwrap();
        assert_eq!(tag_parts, tag_flat);
        assert!(verify_hmac_sha256_parts(key, &[b"domain\0", b"body"], &tag_flat).is_ok());
        assert_eq!(
            verify_hmac_sha256(key, b"domain\0body", &[0_u8; 31]),
            Err(EnvelopeError::InvalidMacLength { actual: 31 })
        );
    }
}
