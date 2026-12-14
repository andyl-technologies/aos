//! Security primitives: TOFU key management, commit signature verification,
//! and downgrade checking.
//!
//! This module organizes registry trust primitives into two submodules:
//!
//! - `keystore`: layered `trusted-keys.d` lookup, TOFU persistence, roster
//!   synchronization, and `# revoked:` anchor masking.
//! - `verify`: SSHSIG verification for git commits, annotated tags, and
//!   detached payloads, plus git downgrade detection.

#[cfg(test)]
use std::fs;
#[cfg(test)]
use std::path::{Path, PathBuf};

use anyhow::{Result, bail};

mod keystore;
mod verify;

#[cfg(test)]
mod tests;

pub use keystore::{KeySource, KeyStore, KeySyncReport, TrustedKey};
#[cfg(test)]
pub(crate) use verify::sign_payload_signature;
pub use verify::{
    DowngradeStatus, check_downgrade, verify_commit_signature, verify_payload_signature,
    verify_tag_signature,
};

/// Parse a signing key string in `registry:algorithm:base64key` format.
///
/// Returns `(registry, algorithm, public_key)`.
/// Rejects any algorithm other than `"Ed25519"`.
///
/// # Errors
///
/// Returns an error when the string does not have three colon-separated
/// fields, the registry or key field is empty, or the algorithm is not
/// `"Ed25519"`.
pub fn parse_signing_key(key_str: &str) -> Result<(String, String, String)> {
    let parts: Vec<&str> = key_str.splitn(3, ':').collect();
    if parts.len() != 3 {
        bail!("malformed signing key: expected 'registry:algorithm:base64key', got '{key_str}'");
    }

    let registry = parts[0].to_string();
    let algorithm = parts[1].to_string();
    let public_key = parts[2].to_string();

    if registry.is_empty() {
        bail!("malformed signing key: registry name is empty");
    }
    if public_key.is_empty() {
        bail!("malformed signing key: public key is empty");
    }
    if algorithm != "Ed25519" {
        bail!("unsupported signing algorithm '{algorithm}': only Ed25519 is supported");
    }

    Ok((registry, algorithm, public_key))
}

/// Compute a short fingerprint from a base64-encoded public key.
///
/// Returns the first 8 hexadecimal characters of the SHA-256 hash of
/// the decoded key bytes.  If the key cannot be decoded, the hash is
/// computed over the raw base64 string instead.
pub fn key_fingerprint(public_key: &str) -> String {
    let bytes = aos_core::encoding::decode_base64_canonical(public_key)
        .unwrap_or_else(|_| public_key.as_bytes().to_vec());

    let full_hex = aos_core::digest::sha256_hex(&bytes);
    full_hex[..8].to_string()
}
