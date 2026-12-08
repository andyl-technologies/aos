//! Signing seed and token holder key loading for `terrane`.
//!
//! Disambiguates Ed25519 public keys from private signing seeds using explicit
//! text prefixes first (`ed25519-pub:<64-hex>`, `pub:<64-hex>`,
//! `ed25519:<64-hex>` vs `ed25519-seed:<64-hex>`, `seed:<64-hex>`,
//! `priv:<64-hex>`) and filename extensions (`.pub`, `.pk`) second.

use std::fs;

use ed25519_dalek::{SigningKey, VerifyingKey};
use terrane_core::ident::hex_decode;

use super::CliError;
use crate::parser::Failure;

/// Reads an Ed25519 signing seed from `path`, accepting 32 raw bytes or
/// lowercase hex (optionally prefixed with `ed25519-seed:`, `seed:`, or
/// `priv:`).
pub(super) fn read_key_seed(path: &str) -> Result<[u8; 32], CliError> {
    let raw = fs::read(path).map_err(|err| {
        CliError::new(Failure::NotFound, format!("cannot read key {path}: {err}"))
    })?;
    if raw.len() == 32 {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&raw);
        return Ok(seed);
    }
    if let Ok(text) = std::str::from_utf8(&raw) {
        let trimmed = text.trim();
        let hex_part = trimmed
            .strip_prefix("ed25519-seed:")
            .or_else(|| trimmed.strip_prefix("seed:"))
            .or_else(|| trimmed.strip_prefix("priv:"))
            .unwrap_or(trimmed);
        if let Ok(decoded) = hex_decode(hex_part)
            && decoded.len() == 32
        {
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&decoded);
            return Ok(seed);
        }
    }
    Err(CliError::new(
        Failure::Corrupt,
        format!(
            "key file {path} must contain 32 raw bytes or 64 lowercase hex characters \
             (optionally prefixed with `ed25519-seed:`, `seed:`, or `priv:`)"
        ),
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum HolderKeyInput {
    PrivateSeed([u8; 32]),
    PublicKey([u8; 32]),
}

impl HolderKeyInput {
    pub(super) fn public_bytes(&self) -> Vec<u8> {
        match self {
            Self::PrivateSeed(seed) => SigningKey::from_bytes(seed)
                .verifying_key()
                .to_bytes()
                .to_vec(),
            Self::PublicKey(pk) => pk.to_vec(),
        }
    }

    pub(super) fn seed_or_zero(&self) -> [u8; 32] {
        match self {
            Self::PrivateSeed(seed) => *seed,
            Self::PublicKey(_) => [0u8; 32],
        }
    }
}

fn decode_32_byte_hex(hex_str: &str, label: &str, path: &str) -> Result<[u8; 32], CliError> {
    let decoded = hex_decode(hex_str)
        .map_err(|_| CliError::new(Failure::Corrupt, format!("invalid {label} hex in {path}")))?;
    decoded.try_into().map_err(|_| {
        CliError::new(
            Failure::Corrupt,
            format!("{label} in {path} must be 32 bytes"),
        )
    })
}

fn validate_ed25519_pubkey(bytes: [u8; 32], path: &str) -> Result<HolderKeyInput, CliError> {
    let _ = VerifyingKey::from_bytes(&bytes).map_err(|_| {
        CliError::new(
            Failure::Corrupt,
            format!("invalid Ed25519 public key in {path}"),
        )
    })?;
    Ok(HolderKeyInput::PublicKey(bytes))
}

/// Reads a token holder key file, disambiguating public keys from private
/// signing seeds using explicit prefixes first and filename extensions second.
///
/// # Supported formats and disambiguation rules
///
/// 1. **Explicit prefixed UTF-8 text (recommended; unambiguous regardless of
///    filename extension)**:
///    - Public key: `ed25519-pub:<64-hex>`, `pub:<64-hex>`, or
///      `ed25519:<64-hex>` (validated with [`VerifyingKey::from_bytes`]).
///    - Private seed: `ed25519-seed:<64-hex>`, `seed:<64-hex>`, or
///      `priv:<64-hex>`.
/// 2. **Unprefixed 64-byte raw or 128-char lowercase hex `[seed || pubkey]`
///    keypair**: interpreted as a private seed using the leading 32 bytes.
/// 3. **Unprefixed 32-byte raw or 64-char lowercase hex**:
///    - When `path` ends with `.pub` or `.pk`, treated as an Ed25519 **public
///      key** (validated with [`VerifyingKey::from_bytes`]).
///    - Otherwise treated as a 32-byte Ed25519 **private signing seed**.
///
/// Prefer the explicit `ed25519-pub:<64-hex>` and `ed25519-seed:<64-hex>`
/// text prefixes whenever callers can control the file format so public keys
/// and seeds are never misclassified by filename extension.
pub(super) fn read_holder_key(path: &str) -> Result<HolderKeyInput, CliError> {
    let raw = fs::read(path).map_err(|err| {
        CliError::new(
            Failure::NotFound,
            format!("cannot read holder key {path}: {err}"),
        )
    })?;
    let looks_like_pub_ext = path.ends_with(".pub") || path.ends_with(".pk");

    if let Ok(text) = std::str::from_utf8(&raw) {
        let trimmed = text.trim();
        if let Some(hex_pk) = trimmed
            .strip_prefix("ed25519-pub:")
            .or_else(|| trimmed.strip_prefix("pub:"))
            .or_else(|| trimmed.strip_prefix("ed25519:"))
        {
            let bytes = decode_32_byte_hex(hex_pk, "public key", path)?;
            return validate_ed25519_pubkey(bytes, path);
        }
        if let Some(hex_seed) = trimmed
            .strip_prefix("ed25519-seed:")
            .or_else(|| trimmed.strip_prefix("seed:"))
            .or_else(|| trimmed.strip_prefix("priv:"))
        {
            let bytes = decode_32_byte_hex(hex_seed, "private seed", path)?;
            return Ok(HolderKeyInput::PrivateSeed(bytes));
        }
        if let Ok(decoded) = hex_decode(trimmed) {
            if decoded.len() == 64 {
                let mut seed = [0u8; 32];
                seed.copy_from_slice(&decoded[..32]);
                return Ok(HolderKeyInput::PrivateSeed(seed));
            }
            if decoded.len() == 32 {
                let mut bytes = [0u8; 32];
                bytes.copy_from_slice(&decoded);
                return if looks_like_pub_ext {
                    validate_ed25519_pubkey(bytes, path)
                } else {
                    Ok(HolderKeyInput::PrivateSeed(bytes))
                };
            }
        }
    }

    if raw.len() == 64 {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&raw[..32]);
        return Ok(HolderKeyInput::PrivateSeed(seed));
    }
    if raw.len() == 32 {
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&raw);
        return if looks_like_pub_ext {
            validate_ed25519_pubkey(bytes, path)
        } else {
            Ok(HolderKeyInput::PrivateSeed(bytes))
        };
    }

    Err(CliError::new(
        Failure::Corrupt,
        format!(
            "holder key {path} could not be parsed: use explicit prefixed text \
             (`ed25519-pub:<64-hex>` / `pub:<64-hex>` for a public key, \
             `ed25519-seed:<64-hex>` / `seed:<64-hex>` for a private seed), \
             raw/hex 32-byte key material (`.pub`/`.pk` extension selects public key; \
             other extensions select private seed), or a 64-byte `[seed || pubkey]` keypair"
        ),
    ))
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;
    use terrane_core::ident::hex_encode;

    use super::*;

    #[test]
    fn read_holder_key_disambiguates_prefixed_and_extension_formats() {
        let Ok(tmp) = TempDir::new() else {
            panic!("tempdir");
        };
        let seed = [0x42u8; 32];
        let sk = SigningKey::from_bytes(&seed);
        let pk_bytes = sk.verifying_key().to_bytes();
        let pk_hex = hex_encode(&pk_bytes);
        let seed_hex = hex_encode(&seed);

        // Explicit `ed25519-pub:` works regardless of filename extension.
        let p_ep = tmp.path().join("holder.key");
        assert!(fs::write(&p_ep, format!("ed25519-pub:{pk_hex}\n")).is_ok());
        assert_eq!(
            read_holder_key(&p_ep.display().to_string()),
            Ok(HolderKeyInput::PublicKey(pk_bytes))
        );

        // Explicit `ed25519-seed:` wins even on a `.pub` filename.
        let p_es = tmp.path().join("explicit-seed.pub");
        assert!(fs::write(&p_es, format!("ed25519-seed:{seed_hex}\n")).is_ok());
        assert_eq!(
            read_holder_key(&p_es.display().to_string()),
            Ok(HolderKeyInput::PrivateSeed(seed))
        );

        // Unprefixed `.pub` / `.pk` raw 32 bytes -> PublicKey.
        let p_raw_pub = tmp.path().join("raw.pk");
        assert!(fs::write(&p_raw_pub, pk_bytes).is_ok());
        assert_eq!(
            read_holder_key(&p_raw_pub.display().to_string()),
            Ok(HolderKeyInput::PublicKey(pk_bytes))
        );

        // Unprefixed `.key` raw 32 bytes -> PrivateSeed.
        let p_raw_seed = tmp.path().join("raw.key");
        assert!(fs::write(&p_raw_seed, seed).is_ok());
        assert_eq!(
            read_holder_key(&p_raw_seed.display().to_string()),
            Ok(HolderKeyInput::PrivateSeed(seed))
        );

        // Malformed input yields Corrupt with clear guidance mentioning explicit prefixes.
        let p_bad = tmp.path().join("bad.txt");
        assert!(fs::write(&p_bad, "not-a-key").is_ok());
        let err = read_holder_key(&p_bad.display().to_string());
        assert!(matches!(
            err,
            Err(CliError {
                failure: Failure::Corrupt,
                ..
            })
        ));
        if let Err(cli_err) = err {
            assert!(cli_err.message.contains("ed25519-pub:"));
            assert!(cli_err.message.contains("ed25519-seed:"));
        }
    }
}
