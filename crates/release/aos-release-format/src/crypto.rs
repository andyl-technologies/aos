//! Shared Ed25519 key parsing and signature verification primitives.
//!
//! Delegates Ed25519 public-key decoding (raw 32-byte, lowercase hex, standard
//! base64, SPKI PEM, OpenSSH) and strict detached signature verification to
//! [`aos_crypto::ed25519`].

use anyhow::{Context as _, Result};
use ed25519_dalek::{Signature, VerifyingKey};

use crate::digest::Sha256Digest;
use crate::signing::TrustedEd25519Key;

/// Parses a 32-byte Ed25519 public key from raw bytes, PKCS#8 PEM, OpenSSH, lowercase hex, or base64.
///
/// # Errors
///
/// Returns an error for unsupported encoding, wrong byte length, malformed DER,
/// or bytes that are not a valid Ed25519 public key.
pub(crate) fn parse_ed25519_public_key(encoded: &[u8]) -> Result<[u8; 32]> {
    aos_crypto::ed25519::parse_verifying_key_auto(encoded)
        .map(|key| key.to_bytes())
        .context("parsing Ed25519 public key")
}

/// Validates raw 32-byte Ed25519 public-key material and returns its verifying key.
///
/// # Errors
///
/// Returns an error when `bytes` do not represent a valid Ed25519 public key.
pub(crate) fn validate_ed25519_public_key(bytes: &[u8; 32], label: &str) -> Result<VerifyingKey> {
    aos_crypto::ed25519::parse_verifying_key_bytes(bytes).with_context(|| format!("parsing {label}"))
}

/// Decodes a canonical standard-base64 Ed25519 signature.
///
/// # Errors
///
/// Returns an error for invalid base64 or a byte length other than 64.
pub(crate) fn decode_ed25519_signature_base64(
    signature_base64: &str,
    label: &str,
) -> Result<Signature> {
    aos_crypto::ed25519::parse_signature_base64(signature_base64)
        .with_context(|| format!("decoding {label} signature"))
}

/// Strictly verifies a standard-base64 Ed25519 signature over `message`.
///
/// # Errors
///
/// Returns an error when the public key, base64 encoding, signature bytes, or
/// strict cryptographic signature verification fails.
pub(crate) fn verify_ed25519_base64(
    public_key: &[u8; 32],
    message: &[u8],
    signature_base64: &str,
    label: &str,
) -> Result<()> {
    let key = validate_ed25519_public_key(public_key, &format!("{label} public key"))?;
    let signature = decode_ed25519_signature_base64(signature_base64, label)?;
    aos_crypto::ed25519::verify_strict(&key, message, &signature)
        .with_context(|| format!("verifying {label} signature"))
}

/// Strictly verifies a standard-base64 Ed25519 signature over a domain-separated SHA-256 digest.
///
/// # Errors
///
/// Returns an error when key parsing, signature decoding, or strict signature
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

/// Decodes a canonical base64-encoded Ed25519 public key into a [`TrustedEd25519Key`].
///
/// # Errors
///
/// Returns an error for invalid key id, invalid base64, or invalid key material.
pub(crate) fn decode_trusted_ed25519_key_base64(
    key_id: impl Into<String>,
    public_key_base64: &str,
    label: &str,
) -> Result<TrustedEd25519Key> {
    let key = aos_crypto::ed25519::parse_verifying_key_base64(public_key_base64)
        .with_context(|| format!("decoding {label}"))?;
    TrustedEd25519Key::from_encoded(key_id, key.as_bytes())
}
