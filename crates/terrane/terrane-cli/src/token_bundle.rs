//! On-disk token and holder-key bundle codec (`Terrane.Cli` token bundle).
//!
//! # On-disk wire format
//!
//! ```text
//! bundle = [token_cbor_bytes, holder_privkey_32B]
//! ```
//!
//! Token bundle files are created with mode `0600` (owner read/write only), and
//! [`read_token_bundle`] refuses any bundle whose group or other permission
//! bits (`mode & 0o077`) are non-zero.

use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

use rustix::fs::{CWD, Mode, OFlags, fchmod, fstat, openat};
use terrane_authz::{Token, decode_token_within_limits, encode_token};
use terrane_cbor::{CborError, CborValue, decode as cbor_decode, encode as cbor_encode};
use thiserror::Error;

/// Exact byte length of an Ed25519 private signing seed (`32` bytes).
pub const HOLDER_PRIVKEY_LEN: usize = 32;

/// Required file mode for on-disk token bundle files (`0600`).
pub const TOKEN_BUNDLE_MODE: u32 = 0o600;

/// Error returned while encoding, decoding, reading, or writing a token bundle.
#[derive(Debug, Error)]
pub enum BundleError {
    /// Canonical CBOR encoding or decoding failed.
    #[error("CBOR error: {0}")]
    Cbor(#[from] CborError),

    /// Inner Terrane capability token failed validation or encoding.
    #[error("token error: {0}")]
    Token(#[from] terrane_authz::AuthzError),

    /// Bundle array shape or key length was invalid.
    #[error("invalid token bundle layout: {0}")]
    InvalidLayout(&'static str),

    /// On-disk bundle file had group or other permission bits set.
    #[error("refusing token bundle with insecure permissions {mode:04o} (expected 0600)")]
    InsecurePermissions {
        /// Observed POSIX permission bits (`mode & 0o777`).
        mode: u32,
    },

    /// Filesystem I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Pair of a capability [`Token`] and its 32-byte Ed25519 holder private seed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenBundle {
    /// Decoded capability token.
    pub token: Token,
    /// 32-byte Ed25519 holder private key seed.
    pub holder_privkey: [u8; HOLDER_PRIVKEY_LEN],
}

/// Encodes a [`TokenBundle`] as canonical CBOR `[token_cbor_bytes, holder_privkey_32B]`.
///
/// # Errors
///
/// Returns [`BundleError::Token`] or [`BundleError::Cbor`] if encoding fails.
pub fn encode_token_bundle(bundle: &TokenBundle) -> Result<Vec<u8>, BundleError> {
    let token_bytes = encode_token(&bundle.token)?;
    let value = CborValue::Array(vec![
        CborValue::Bytes(token_bytes),
        CborValue::Bytes(bundle.holder_privkey.to_vec()),
    ]);
    Ok(cbor_encode(&value)?)
}

/// Decodes a [`TokenBundle`] from canonical CBOR bytes.
///
/// # Errors
///
/// Returns [`BundleError`] on malformed CBOR, wrong array length, invalid
/// inner token, or holder private key not equal to 32 bytes.
pub fn decode_token_bundle(bytes: &[u8]) -> Result<TokenBundle, BundleError> {
    let value = cbor_decode(bytes)?;
    let items = value
        .as_array()
        .ok_or(BundleError::InvalidLayout("expected 2-element CBOR array"))?;
    if items.len() != 2 {
        return Err(BundleError::InvalidLayout("expected 2-element CBOR array"));
    }

    let token_bytes = items[0].as_bytes().ok_or(BundleError::InvalidLayout(
        "token element must be CBOR bytes",
    ))?;
    let key_bytes = items[1].as_bytes().ok_or(BundleError::InvalidLayout(
        "holder private key must be CBOR bytes",
    ))?;
    let holder_privkey: [u8; HOLDER_PRIVKEY_LEN] = key_bytes
        .try_into()
        .map_err(|_| BundleError::InvalidLayout("holder private key must be 32 bytes"))?;
    let token = decode_token_within_limits(token_bytes)?;

    Ok(TokenBundle {
        token,
        holder_privkey,
    })
}

/// Writes `bundle` to `path` with strict mode `0600` (owner read/write only).
///
/// # Errors
///
/// Returns [`BundleError`] on encoding or filesystem failure.
pub fn write_token_bundle(path: &Path, bundle: &TokenBundle) -> Result<(), BundleError> {
    let encoded = encode_token_bundle(bundle)?;
    let fd = openat(
        CWD,
        path,
        OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(TOKEN_BUNDLE_MODE),
    )
    .map_err(|err| std::io::Error::from_raw_os_error(err.raw_os_error()))?;
    fchmod(&fd, Mode::from_raw_mode(TOKEN_BUNDLE_MODE))
        .map_err(|err| std::io::Error::from_raw_os_error(err.raw_os_error()))?;
    let mut file = File::from(fd);
    file.write_all(&encoded)?;
    Ok(())
}

/// Reads and decodes a [`TokenBundle`] from `path`, refusing any file with
/// group or other permission bits set (`mode & 0o077 != 0`).
///
/// # Errors
///
/// Returns [`BundleError::InsecurePermissions`] when group/other bits are set,
/// or [`BundleError`] on I/O or decode failure.
pub fn read_token_bundle(path: &Path) -> Result<TokenBundle, BundleError> {
    let fd = openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| std::io::Error::from_raw_os_error(err.raw_os_error()))?;
    let stat = fstat(&fd).map_err(|err| std::io::Error::from_raw_os_error(err.raw_os_error()))?;
    let mode = stat.st_mode & 0o777;
    if (mode & 0o077) != 0 {
        return Err(BundleError::InsecurePermissions { mode });
    }
    let mut file = File::from(fd);
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    decode_token_bundle(&bytes)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use ed25519_dalek::SigningKey;
    use tempfile::TempDir;
    use terrane_authz::{Grant, Pattern, RootBlock, Verb, issue_token_ed25519};
    use terrane_format::domain::Domain;

    use super::*;

    #[test]
    fn token_bundle_round_trip_and_mode_0600_enforcement() {
        let issuer = SigningKey::from_bytes(&[0x11; 32]);
        let holder = SigningKey::from_bytes(&[0x22; 32]);
        let Some(pattern) = Pattern::parse(b"heads/*") else {
            panic!("pattern");
        };
        let root = RootBlock {
            subject: b"cli-test".to_vec(),
            grants: vec![Grant {
                domain: Domain::Public,
                pattern,
                verbs: vec![Verb::Read],
            }],
            expiry: 2_000_000_000,
            holder: holder.verifying_key().to_bytes().to_vec(),
        };
        let Ok(token) = issue_token_ed25519(&issuer, root) else {
            panic!("issue");
        };
        let bundle = TokenBundle {
            token,
            holder_privkey: holder.to_bytes(),
        };

        let Ok(tmp) = TempDir::new() else {
            panic!("tempdir");
        };
        let path = tmp.path().join("client.token");
        assert!(write_token_bundle(&path, &bundle).is_ok());

        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            panic!("meta");
        };
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);

        let Ok(read_back) = read_token_bundle(&path) else {
            panic!("read back");
        };
        assert_eq!(read_back, bundle);

        // Relaxing permissions to 0640 must cause read_token_bundle to refuse.
        assert!(std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).is_ok());
        assert!(matches!(
            read_token_bundle(&path),
            Err(BundleError::InsecurePermissions { mode: 0o640 })
        ));
    }
}
