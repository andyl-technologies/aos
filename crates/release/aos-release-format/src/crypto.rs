//! Shared Ed25519 key parsing and signature verification primitives.
//!
//! Unifies Ed25519 public-key decoding (raw 32-byte, lowercase hex, standard
//! base64, PKCS#8 PEM) and detached signature verification across signing
//! responses, signed receipts, multi-party threshold shares, and TUF roles.

use anyhow::{Context as _, Result, anyhow};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::pkcs8::DecodePublicKey as _;
use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};

use crate::digest::Sha256Digest;
use crate::signing::TrustedEd25519Key;

/// Parses a 32-byte Ed25519 public key from raw bytes, PKCS#8 PEM, lowercase hex, or base64.
///
/// # Errors
///
/// Returns an error for unsupported encoding, wrong byte length, malformed DER,
/// or bytes that are not a valid Ed25519 public key.
pub(crate) fn parse_ed25519_public_key(encoded: &[u8]) -> Result<[u8; 32]> {
    if encoded.len() == 32 {
        let bytes: [u8; 32] = encoded
            .try_into()
            .map_err(|_| anyhow!("Ed25519 public key must contain 32 bytes"))?;
        validate_ed25519_public_key(&bytes, "Ed25519 public key")?;
        return Ok(bytes);
    }

    let text = std::str::from_utf8(encoded)
        .context("Ed25519 public key is neither raw bytes nor UTF-8")?
        .trim();

    if text.starts_with("-----BEGIN PUBLIC KEY-----") {
        let body: String = text
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .map(str::trim)
            .collect();
        let der = STANDARD
            .decode(body)
            .context("decoding Ed25519 public-key PEM")?;
        let key =
            VerifyingKey::from_public_key_der(&der).context("parsing Ed25519 public-key PEM")?;
        return Ok(key.to_bytes());
    }

    if text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        let mut bytes = [0_u8; 32];
        for (index, chunk) in text.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let pair = std::str::from_utf8(chunk).context("decoding public-key hex")?;
            bytes[index] = u8::from_str_radix(pair, 16).context("decoding public-key hex")?;
        }
        validate_ed25519_public_key(&bytes, "Ed25519 public key")?;
        return Ok(bytes);
    }

    let decoded = STANDARD
        .decode(text)
        .context("decoding Ed25519 public-key base64")?;
    let bytes: [u8; 32] = decoded
        .try_into()
        .map_err(|_| anyhow!("Ed25519 public key must contain 32 bytes"))?;
    validate_ed25519_public_key(&bytes, "Ed25519 public key")?;
    Ok(bytes)
}

/// Validates raw 32-byte Ed25519 public-key material and returns its verifying key.
///
/// # Errors
///
/// Returns an error when `bytes` do not represent a valid Ed25519 public key.
pub(crate) fn validate_ed25519_public_key(bytes: &[u8; 32], label: &str) -> Result<VerifyingKey> {
    VerifyingKey::from_bytes(bytes).with_context(|| format!("parsing {label}"))
}

/// Decodes a standard-base64 Ed25519 signature.
///
/// # Errors
///
/// Returns an error for invalid base64 or a byte length other than 64.
pub(crate) fn decode_ed25519_signature_base64(
    signature_base64: &str,
    label: &str,
) -> Result<Signature> {
    let bytes = STANDARD
        .decode(signature_base64)
        .with_context(|| format!("decoding {label} signature"))?;
    Signature::from_slice(&bytes).with_context(|| format!("parsing {label} signature"))
}

/// Verifies a standard-base64 Ed25519 signature over `message`.
///
/// # Errors
///
/// Returns an error when the public key, base64 encoding, signature bytes, or
/// cryptographic signature verification fails.
pub(crate) fn verify_ed25519_base64(
    public_key: &[u8; 32],
    message: &[u8],
    signature_base64: &str,
    label: &str,
) -> Result<()> {
    let key = validate_ed25519_public_key(public_key, &format!("{label} public key"))?;
    let signature = decode_ed25519_signature_base64(signature_base64, label)?;
    key.verify(message, &signature)
        .with_context(|| format!("verifying {label} signature"))
}

/// Verifies a standard-base64 Ed25519 signature over a domain-separated SHA-256 digest.
///
/// # Errors
///
/// Returns an error when key parsing, signature decoding, or signature
/// verification fails.
pub(crate) fn verify_domain_ed25519_base64(
    public_key: &[u8; 32],
    domain: &str,
    payload: &[u8],
    signature_base64: &str,
    label: &str,
) -> Result<()> {
    let digest = Sha256Digest::separated(domain, payload);
    verify_ed25519_base64(public_key, digest.as_bytes(), signature_base64, label)
}

/// Decodes a base64-encoded Ed25519 public key into a [`TrustedEd25519Key`].
///
/// # Errors
///
/// Returns an error for invalid key id, invalid base64, or invalid key material.
pub(crate) fn decode_trusted_ed25519_key_base64(
    key_id: impl Into<String>,
    public_key_base64: &str,
    label: &str,
) -> Result<TrustedEd25519Key> {
    let bytes = STANDARD
        .decode(public_key_base64)
        .with_context(|| format!("decoding {label}"))?;
    TrustedEd25519Key::from_encoded(key_id, &bytes)
}
