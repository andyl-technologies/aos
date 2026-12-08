//! Strict Ed25519 verifying-key and signature parsing with malleable-proof
//! verification.
//!
//! Supported public-key wire encodings:
//!
//! ```text
//! Raw bytes:       32 bytes
//! Lowercase hex:   64 lowercase ASCII hex digits (32 bytes)
//! Standard base64: 44-character canonical padded base64 (RFC 4648)
//! Unpadded base64: 43-character canonical unpadded standard base64
//! SPKI PEM:        -----BEGIN PUBLIC KEY-----\n<base64(RFC 8410 SPKI DER)>\n-----END PUBLIC KEY-----
//! OpenSSH line:    ssh-ed25519 <base64(string "ssh-ed25519" || string key(32))>[ comment]
//! ```
//!
//! All verification helpers use [`ed25519_dalek::VerifyingKey::verify_strict`]
//! so malleable or small-order Ed25519 signatures are always rejected.

use aos_core::digest::decode_lower_hex_array;
use aos_core::encoding::{
    EncodingError, decode_base64_canonical, decode_base64_canonical_exact,
    decode_base64url_canonical_exact,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use ed25519_dalek::{Signature, VerifyingKey};
use thiserror::Error;

/// Exact byte length of a raw Ed25519 public key.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// Exact byte length of a raw Ed25519 signature.
pub const ED25519_SIGNATURE_LEN: usize = 64;

const PEM_PUBLIC_KEY_BEGIN: &str = "-----BEGIN PUBLIC KEY-----";
const PEM_PUBLIC_KEY_END: &str = "-----END PUBLIC KEY-----";

// RFC 8410 SubjectPublicKeyInfo prefix for OID 1.3.101.112 (id-Ed25519)
// followed by a 32-byte BIT STRING with zero unused bits.
const ED25519_SPKI_DER_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

// OpenSSH wire prefix: uint32(11) || "ssh-ed25519" || uint32(32).
const OPENSSH_ED25519_WIRE_PREFIX: [u8; 19] = [
    0x00, 0x00, 0x00, 0x0b, b's', b's', b'h', b'-', b'e', b'd', b'2', b'5', b'5', b'1', b'9', 0x00,
    0x00, 0x00, 0x20,
];

/// Errors returned while parsing or strictly verifying Ed25519 material.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum Ed25519Error {
    /// Raw byte length did not match the exact required Ed25519 size.
    #[error("Ed25519 {kind} must be {expected} bytes, got {actual}")]
    InvalidLength {
        /// Label describing the expected material (`"public key"` or `"signature"`).
        kind: &'static str,
        /// Required exact byte length.
        expected: usize,
        /// Observed byte length.
        actual: usize,
    },

    /// Encoded text input was not valid UTF-8.
    #[error("Ed25519 {kind} is not valid UTF-8")]
    InvalidUtf8 {
        /// Label describing the material being parsed.
        kind: &'static str,
    },

    /// Hexadecimal encoding had wrong length or invalid digits/case.
    #[error("invalid hexadecimal Ed25519 {kind}")]
    InvalidHex {
        /// Label describing the material being parsed.
        kind: &'static str,
    },

    /// Base64 encoding was invalid or non-canonical.
    #[error("invalid or non-canonical base64 Ed25519 {kind}")]
    InvalidBase64 {
        /// Label describing the material being parsed.
        kind: &'static str,
    },

    /// SPKI PEM armor or DER prefix was malformed.
    #[error("malformed Ed25519 PEM public key: {reason}")]
    MalformedPem {
        /// Specific PEM or SPKI DER violation.
        reason: &'static str,
    },

    /// OpenSSH public-key line or wire blob was malformed.
    #[error("malformed OpenSSH Ed25519 public key: {reason}")]
    MalformedOpenSsh {
        /// Specific OpenSSH format violation.
        reason: &'static str,
    },

    /// The 32-byte value did not decompress to a valid Ed25519 curve point.
    #[error("invalid Ed25519 public key")]
    InvalidPublicKey,

    /// Strict Ed25519 signature verification failed.
    #[error("Ed25519 signature verification failed")]
    VerificationFailed,
}

/// Parses and validates a raw 32-byte Ed25519 public key.
///
/// # Errors
///
/// Returns [`Ed25519Error::InvalidLength`] if `bytes.len() != 32` or
/// [`Ed25519Error::InvalidPublicKey`] if the bytes are not a valid curve point.
pub fn parse_verifying_key_bytes(bytes: &[u8]) -> Result<VerifyingKey, Ed25519Error> {
    let raw: [u8; ED25519_PUBLIC_KEY_LEN] =
        bytes.try_into().map_err(|_| Ed25519Error::InvalidLength {
            kind: "public key",
            expected: ED25519_PUBLIC_KEY_LEN,
            actual: bytes.len(),
        })?;
    VerifyingKey::from_bytes(&raw).map_err(|_| Ed25519Error::InvalidPublicKey)
}

/// Parses a strict 64-character lowercase hexadecimal Ed25519 public key.
///
/// # Errors
///
/// Returns [`Ed25519Error::InvalidHex`] for wrong length, uppercase digits, or
/// non-hex bytes, or [`Ed25519Error::InvalidPublicKey`] for an invalid curve
/// point.
pub fn parse_verifying_key_hex(raw: &str) -> Result<VerifyingKey, Ed25519Error> {
    let bytes = decode_lower_hex_array::<ED25519_PUBLIC_KEY_LEN>(raw)
        .map_err(|_| Ed25519Error::InvalidHex { kind: "public key" })?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| Ed25519Error::InvalidPublicKey)
}

/// Parses a 64-character ASCII hexadecimal Ed25519 public key (accepting both
/// uppercase and lowercase hex digits).
///
/// Prefer [`parse_verifying_key_hex`] for AOS-owned canonical formats. Use this
/// helper only for external/upstream key inputs that permit uppercase hex.
///
/// # Errors
///
/// Returns [`Ed25519Error::InvalidHex`] or [`Ed25519Error::InvalidPublicKey`].
pub fn parse_verifying_key_hex_ascii(raw: &str) -> Result<VerifyingKey, Ed25519Error> {
    let bytes = decode_ascii_hex_array::<ED25519_PUBLIC_KEY_LEN>(raw)
        .ok_or(Ed25519Error::InvalidHex { kind: "public key" })?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| Ed25519Error::InvalidPublicKey)
}

/// Parses a canonical padded standard-base64 32-byte Ed25519 public key.
///
/// # Errors
///
/// Returns [`Ed25519Error::InvalidBase64`], [`Ed25519Error::InvalidLength`], or
/// [`Ed25519Error::InvalidPublicKey`].
pub fn parse_verifying_key_base64(raw: &str) -> Result<VerifyingKey, Ed25519Error> {
    let bytes = decode_base64_canonical_exact::<ED25519_PUBLIC_KEY_LEN>(raw)
        .map_err(|err| map_base64_error(err, "public key", ED25519_PUBLIC_KEY_LEN))?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| Ed25519Error::InvalidPublicKey)
}

/// Parses a canonical unpadded standard-base64 32-byte Ed25519 public key.
///
/// Used by Hub signing-key records and Nix key material that pin unpadded
/// standard base64 representations.
///
/// # Errors
///
/// Returns [`Ed25519Error::InvalidBase64`], [`Ed25519Error::InvalidLength`], or
/// [`Ed25519Error::InvalidPublicKey`].
pub fn parse_verifying_key_base64_unpadded(raw: &str) -> Result<VerifyingKey, Ed25519Error> {
    let decoded = STANDARD_NO_PAD
        .decode(raw.as_bytes())
        .map_err(|_| Ed25519Error::InvalidBase64 { kind: "public key" })?;
    if STANDARD_NO_PAD.encode(&decoded) != raw {
        return Err(Ed25519Error::InvalidBase64 { kind: "public key" });
    }
    parse_verifying_key_bytes(&decoded)
}

/// Parses a canonical unpadded base64url 32-byte Ed25519 public key.
///
/// # Errors
///
/// Returns [`Ed25519Error::InvalidBase64`], [`Ed25519Error::InvalidLength`], or
/// [`Ed25519Error::InvalidPublicKey`].
pub fn parse_verifying_key_base64url(raw: &str) -> Result<VerifyingKey, Ed25519Error> {
    let bytes = decode_base64url_canonical_exact::<ED25519_PUBLIC_KEY_LEN>(raw)
        .map_err(|err| map_base64_error(err, "public key", ED25519_PUBLIC_KEY_LEN))?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| Ed25519Error::InvalidPublicKey)
}

/// Parses a strict RFC 8410 SPKI PEM Ed25519 public key.
///
/// Enforces exact `-----BEGIN PUBLIC KEY-----` and `-----END PUBLIC KEY-----`
/// delimiters with no leading or trailing non-whitespace text, canonical
/// standard base64 inside the body, and the exact 12-byte Ed25519 SPKI DER
/// prefix followed by 32 raw key bytes.
///
/// # Errors
///
/// Returns [`Ed25519Error::MalformedPem`], [`Ed25519Error::InvalidBase64`], or
/// [`Ed25519Error::InvalidPublicKey`].
pub fn parse_verifying_key_pem(pem: &str) -> Result<VerifyingKey, Ed25519Error> {
    let body = extract_strict_pem_body(pem)?;
    let der = decode_base64_canonical(&body)
        .map_err(|_| Ed25519Error::InvalidBase64 { kind: "public key" })?;
    if der.len() != ED25519_SPKI_DER_PREFIX.len() + ED25519_PUBLIC_KEY_LEN
        || der[..ED25519_SPKI_DER_PREFIX.len()] != ED25519_SPKI_DER_PREFIX
    {
        return Err(Ed25519Error::MalformedPem {
            reason: "DER payload is not an RFC 8410 Ed25519 SubjectPublicKeyInfo",
        });
    }
    parse_verifying_key_bytes(&der[ED25519_SPKI_DER_PREFIX.len()..])
}

/// Parses an OpenSSH `ssh-ed25519 <base64>[ comment]` public-key line.
///
/// Enforces the `ssh-ed25519 ` prefix, canonical standard base64 decoding of
/// the key field, and the exact 51-byte SSH wire blob (`string "ssh-ed25519"
/// || string key(32)`) with zero trailing bytes.
///
/// # Errors
///
/// Returns [`Ed25519Error::MalformedOpenSsh`], [`Ed25519Error::InvalidBase64`],
/// or [`Ed25519Error::InvalidPublicKey`].
pub fn parse_verifying_key_openssh(line: &str) -> Result<VerifyingKey, Ed25519Error> {
    let trimmed = line.trim();
    let rest = trimmed
        .strip_prefix("ssh-ed25519 ")
        .ok_or(Ed25519Error::MalformedOpenSsh {
            reason: "expected 'ssh-ed25519 <base64>'",
        })?;
    let encoded = rest
        .split_whitespace()
        .next()
        .filter(|value| !value.is_empty())
        .ok_or(Ed25519Error::MalformedOpenSsh {
            reason: "missing base64 public-key material",
        })?;
    let wire_blob = decode_base64_canonical(encoded)
        .map_err(|_| Ed25519Error::InvalidBase64 { kind: "public key" })?;
    if wire_blob.len() != OPENSSH_ED25519_WIRE_PREFIX.len() + ED25519_PUBLIC_KEY_LEN
        || wire_blob[..OPENSSH_ED25519_WIRE_PREFIX.len()] != OPENSSH_ED25519_WIRE_PREFIX
    {
        return Err(Ed25519Error::MalformedOpenSsh {
            reason: "SSH wire blob is not a canonical 32-byte ssh-ed25519 key",
        });
    }
    parse_verifying_key_bytes(&wire_blob[OPENSSH_ED25519_WIRE_PREFIX.len()..])
}

/// Parses an Ed25519 public key from raw 32 bytes, SPKI PEM, OpenSSH line,
/// lowercase hex, or canonical standard base64.
///
/// # Errors
///
/// Returns [`Ed25519Error`] if the input does not match any supported encoding
/// or does not represent a valid Ed25519 curve point.
pub fn parse_verifying_key_auto(encoded: &[u8]) -> Result<VerifyingKey, Ed25519Error> {
    if encoded.len() == ED25519_PUBLIC_KEY_LEN {
        return parse_verifying_key_bytes(encoded);
    }

    let text = std::str::from_utf8(encoded)
        .map_err(|_| Ed25519Error::InvalidUtf8 { kind: "public key" })?
        .trim();

    if text.starts_with(PEM_PUBLIC_KEY_BEGIN) {
        return parse_verifying_key_pem(text);
    }
    if text.starts_with("ssh-ed25519 ") {
        return parse_verifying_key_openssh(text);
    }
    if aos_core::digest::is_lower_hex_len(text, ED25519_PUBLIC_KEY_LEN * 2) {
        return parse_verifying_key_hex(text);
    }

    parse_verifying_key_base64(text)
}

/// Parses a raw 64-byte Ed25519 signature.
///
/// # Errors
///
/// Returns [`Ed25519Error::InvalidLength`] if `bytes.len() != 64`.
pub fn parse_signature_bytes(bytes: &[u8]) -> Result<Signature, Ed25519Error> {
    let raw: [u8; ED25519_SIGNATURE_LEN] =
        bytes.try_into().map_err(|_| Ed25519Error::InvalidLength {
            kind: "signature",
            expected: ED25519_SIGNATURE_LEN,
            actual: bytes.len(),
        })?;
    Ok(Signature::from_bytes(&raw))
}

/// Parses a strict 128-character lowercase hexadecimal Ed25519 signature.
///
/// # Errors
///
/// Returns [`Ed25519Error::InvalidHex`] if `raw` is not 128 lowercase hex chars.
pub fn parse_signature_hex(raw: &str) -> Result<Signature, Ed25519Error> {
    let bytes = decode_lower_hex_array::<ED25519_SIGNATURE_LEN>(raw)
        .map_err(|_| Ed25519Error::InvalidHex { kind: "signature" })?;
    Ok(Signature::from_bytes(&bytes))
}

/// Parses a 128-character ASCII hexadecimal Ed25519 signature (accepting both
/// uppercase and lowercase hex digits).
///
/// Prefer [`parse_signature_hex`] for AOS-owned canonical formats.
///
/// # Errors
///
/// Returns [`Ed25519Error::InvalidHex`] if `raw` is not 128 ASCII hex chars.
pub fn parse_signature_hex_ascii(raw: &str) -> Result<Signature, Ed25519Error> {
    let bytes = decode_ascii_hex_array::<ED25519_SIGNATURE_LEN>(raw)
        .ok_or(Ed25519Error::InvalidHex { kind: "signature" })?;
    Ok(Signature::from_bytes(&bytes))
}

/// Parses a canonical padded standard-base64 64-byte Ed25519 signature.
///
/// # Errors
///
/// Returns [`Ed25519Error::InvalidBase64`] or [`Ed25519Error::InvalidLength`].
pub fn parse_signature_base64(raw: &str) -> Result<Signature, Ed25519Error> {
    let bytes = decode_base64_canonical_exact::<ED25519_SIGNATURE_LEN>(raw)
        .map_err(|err| map_base64_error(err, "signature", ED25519_SIGNATURE_LEN))?;
    Ok(Signature::from_bytes(&bytes))
}

/// Parses a canonical unpadded base64url 64-byte Ed25519 signature.
///
/// # Errors
///
/// Returns [`Ed25519Error::InvalidBase64`] or [`Ed25519Error::InvalidLength`].
pub fn parse_signature_base64url(raw: &str) -> Result<Signature, Ed25519Error> {
    let bytes = decode_base64url_canonical_exact::<ED25519_SIGNATURE_LEN>(raw)
        .map_err(|err| map_base64_error(err, "signature", ED25519_SIGNATURE_LEN))?;
    Ok(Signature::from_bytes(&bytes))
}

/// Strictly verifies an Ed25519 `signature` over `message` using `key`.
///
/// Always calls [`VerifyingKey::verify_strict`] to reject malleable signatures
/// and small-order public-key/commitment components.
///
/// # Errors
///
/// Returns [`Ed25519Error::VerificationFailed`] when strict verification fails.
pub fn verify_strict(
    key: &VerifyingKey,
    message: &[u8],
    signature: &Signature,
) -> Result<(), Ed25519Error> {
    key.verify_strict(message, signature)
        .map_err(|_| Ed25519Error::VerificationFailed)
}

/// Parses strict lowercase-hex public key and signature strings and performs
/// [`verify_strict`] over `message`.
///
/// # Errors
///
/// Returns [`Ed25519Error::InvalidHex`], [`Ed25519Error::InvalidPublicKey`], or
/// [`Ed25519Error::VerificationFailed`].
pub fn verify_strict_hex(
    public_key_hex: &str,
    message: &[u8],
    signature_hex: &str,
) -> Result<(), Ed25519Error> {
    let key = parse_verifying_key_hex(public_key_hex)?;
    let signature = parse_signature_hex(signature_hex)?;
    verify_strict(&key, message, &signature)
}

fn map_base64_error(err: EncodingError, kind: &'static str, expected: usize) -> Ed25519Error {
    match err {
        EncodingError::InvalidLength { actual, .. } => Ed25519Error::InvalidLength {
            kind,
            expected,
            actual,
        },
        EncodingError::InvalidBase64 | EncodingError::NonCanonicalBase64 => {
            Ed25519Error::InvalidBase64 { kind }
        }
    }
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

const fn decode_ascii_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(10 + (byte - b'a')),
        b'A'..=b'F' => Some(10 + (byte - b'A')),
        _ => None,
    }
}

fn extract_strict_pem_body(pem: &str) -> Result<String, Ed25519Error> {
    let mut lines = pem.lines().map(str::trim);

    let mut saw_begin = false;
    for line in lines.by_ref() {
        if line.is_empty() {
            continue;
        }
        if line == PEM_PUBLIC_KEY_BEGIN {
            saw_begin = true;
            break;
        }
        return Err(Ed25519Error::MalformedPem {
            reason: "unexpected content before BEGIN PUBLIC KEY",
        });
    }
    if !saw_begin {
        return Err(Ed25519Error::MalformedPem {
            reason: "missing BEGIN PUBLIC KEY delimiter",
        });
    }

    let mut body = String::new();
    let mut saw_end = false;
    for line in lines.by_ref() {
        if line == PEM_PUBLIC_KEY_END {
            saw_end = true;
            break;
        }
        if line == PEM_PUBLIC_KEY_BEGIN {
            return Err(Ed25519Error::MalformedPem {
                reason: "duplicate BEGIN PUBLIC KEY delimiter",
            });
        }
        if line.is_empty() {
            return Err(Ed25519Error::MalformedPem {
                reason: "blank line inside PEM public-key body",
            });
        }
        body.push_str(line);
    }

    if !saw_end {
        return Err(Ed25519Error::MalformedPem {
            reason: "missing END PUBLIC KEY delimiter",
        });
    }
    if body.is_empty() {
        return Err(Ed25519Error::MalformedPem {
            reason: "empty PEM public-key body",
        });
    }

    for trailing in lines {
        if !trailing.is_empty() {
            return Err(Ed25519Error::MalformedPem {
                reason: "unexpected trailing content after END PUBLIC KEY",
            });
        }
    }

    Ok(body)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use aos_core::digest::encode_hex;
    use aos_core::encoding::encode_base64;
    use ed25519_dalek::{Signer as _, SigningKey};

    use super::*;

    fn test_signing_key() -> SigningKey {
        SigningKey::from_bytes(&[0x37_u8; 32])
    }

    #[test]
    fn parses_all_key_encodings_and_verifies_strictly() {
        let signing = test_signing_key();
        let expected = signing.verifying_key();
        let raw = expected.to_bytes();

        // Raw bytes
        assert_eq!(parse_verifying_key_bytes(&raw).unwrap(), expected);
        assert_eq!(parse_verifying_key_auto(&raw).unwrap(), expected);

        // Lowercase and uppercase hex
        let hex_lower = encode_hex(&raw);
        let hex_upper = hex_lower.to_uppercase();
        assert_eq!(parse_verifying_key_hex(&hex_lower).unwrap(), expected);
        assert_eq!(
            parse_verifying_key_hex(&hex_upper),
            Err(Ed25519Error::InvalidHex { kind: "public key" })
        );
        assert_eq!(parse_verifying_key_hex_ascii(&hex_upper).unwrap(), expected);
        assert_eq!(
            parse_verifying_key_auto(hex_lower.as_bytes()).unwrap(),
            expected
        );

        // Padded and unpadded standard base64
        let b64_padded = encode_base64(&raw);
        let b64_unpadded = STANDARD_NO_PAD.encode(raw);
        assert_eq!(parse_verifying_key_base64(&b64_padded).unwrap(), expected);
        assert_eq!(
            parse_verifying_key_base64(&b64_unpadded),
            Err(Ed25519Error::InvalidBase64 { kind: "public key" })
        );
        assert_eq!(
            parse_verifying_key_base64_unpadded(&b64_unpadded).unwrap(),
            expected
        );
        assert_eq!(
            parse_verifying_key_base64_unpadded(&b64_padded),
            Err(Ed25519Error::InvalidBase64 { kind: "public key" })
        );
        assert_eq!(
            parse_verifying_key_auto(b64_padded.as_bytes()).unwrap(),
            expected
        );

        // SPKI PEM
        let mut spki_der = Vec::with_capacity(44);
        spki_der.extend_from_slice(&ED25519_SPKI_DER_PREFIX);
        spki_der.extend_from_slice(&raw);
        let pem = format!(
            "{PEM_PUBLIC_KEY_BEGIN}\n{}\n{PEM_PUBLIC_KEY_END}\n",
            encode_base64(&spki_der)
        );
        assert_eq!(parse_verifying_key_pem(&pem).unwrap(), expected);
        assert_eq!(parse_verifying_key_auto(pem.as_bytes()).unwrap(), expected);

        // OpenSSH line
        let mut ssh_blob = Vec::with_capacity(51);
        ssh_blob.extend_from_slice(&OPENSSH_ED25519_WIRE_PREFIX);
        ssh_blob.extend_from_slice(&raw);
        let openssh = format!("ssh-ed25519 {} release@aos", encode_base64(&ssh_blob));
        assert_eq!(parse_verifying_key_openssh(&openssh).unwrap(), expected);
        assert_eq!(
            parse_verifying_key_auto(openssh.as_bytes()).unwrap(),
            expected
        );

        // Strict signature verification in hex and base64
        let message = b"aos-crypto-strict-verification";
        let sig = signing.sign(message);
        let sig_hex = encode_hex(&sig.to_bytes());
        let sig_b64 = encode_base64(&sig.to_bytes());

        assert!(verify_strict(&expected, message, &sig).is_ok());
        assert!(verify_strict_hex(&hex_lower, message, &sig_hex).is_ok());
        assert_eq!(parse_signature_base64(&sig_b64).unwrap(), sig);
        assert_eq!(
            verify_strict_hex(&hex_lower, b"tampered", &sig_hex),
            Err(Ed25519Error::VerificationFailed)
        );
    }

    #[test]
    fn rejects_malformed_pem_and_openssh_and_small_order_keys() {
        assert!(matches!(
            parse_verifying_key_pem("-----BEGIN PUBLIC KEY-----\nAAAA"),
            Err(Ed25519Error::MalformedPem { .. })
        ));
        assert!(matches!(
            parse_verifying_key_pem(
                "junk\n-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----"
            ),
            Err(Ed25519Error::MalformedPem { .. })
        ));
        assert!(matches!(
            parse_verifying_key_openssh("ssh-rsa AAAA"),
            Err(Ed25519Error::MalformedOpenSsh { .. })
        ));

        // OpenSSH blob with trailing byte must be rejected.
        let signing = test_signing_key();
        let mut blob = OPENSSH_ED25519_WIRE_PREFIX.to_vec();
        blob.extend_from_slice(signing.verifying_key().as_bytes());
        blob.push(0x00);
        let bad_openssh = format!("ssh-ed25519 {}", encode_base64(&blob));
        assert!(matches!(
            parse_verifying_key_openssh(&bad_openssh),
            Err(Ed25519Error::MalformedOpenSsh { .. })
        ));
    }
}
