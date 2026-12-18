//! Signing seed and token holder key loading for `terrane`.
//!
//! Disambiguates Ed25519 public keys from private signing seeds using explicit
//! text prefixes first (`ed25519-pub:<64-hex>`, `pub:<64-hex>`,
//! `ed25519:<64-hex>` vs `ed25519-seed:<64-hex>`, `seed:<64-hex>`,
//! `priv:<64-hex>`) and filename extensions (`.pub`, `.pk`) second.

use std::fmt;
use std::fs::File;
use std::io::Read as _;
use std::path::Path;

use ed25519_dalek::{SigningKey, VerifyingKey};
use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};
use terrane_config::secret::{SecretError, SecretSeed};
use terrane_core::ident::hex_decode;
use terrane_sdk::{ErrorKind, SigningKey as SdkSigningKey, SigningKeyFile};
use zeroize::Zeroize;

use super::CliError;
use crate::parser::Failure;

/// Loads an Ed25519 [`SdkSigningKey`] via [`SigningKeyFile::load`] for
/// SDK-backed signing operations (such as `terrane endorse`).
pub(super) fn read_signing_key(path: &str) -> Result<SdkSigningKey, CliError> {
    SigningKeyFile::load(path).map_err(|err| match err.kind() {
        ErrorKind::InvalidInput => CliError::new(
            Failure::Corrupt,
            format!(
                "key file {path} must contain 32 raw bytes or 64 lowercase hex characters \
                 (optionally prefixed with `ed25519-seed:`, `seed:`, or `priv:`)"
            ),
        ),
        ErrorKind::NotFound => {
            CliError::new(Failure::NotFound, format!("cannot read key {path}: {err}"))
        }
        _ => CliError::new(Failure::Usage, format!("cannot read key {path}: {err}")),
    })
}

/// Reads an Ed25519 signing seed from `path`, enforcing `O_NOFOLLOW | O_CLOEXEC`,
/// regular file type, and mode `0600` (`(mode & 0o077) == 0`), accepting 32 raw
/// bytes or lowercase hex (optionally prefixed with `ed25519-seed:`, `seed:`,
/// or `priv:`).
pub(super) fn read_key_seed(path: &str) -> Result<[u8; 32], CliError> {
    let seed = SecretSeed::load_ed25519_file(Path::new(path)).map_err(|err| match err {
        SecretError::InvalidSeedFormat => CliError::new(
            Failure::Corrupt,
            format!(
                "key file {path} must contain 32 raw bytes or 64 lowercase hex characters \
                 (optionally prefixed with `ed25519-seed:`, `seed:`, or `priv:`)"
            ),
        ),
        SecretError::InsecurePermissions { mode } => CliError::new(
            Failure::Usage,
            format!(
                "refusing key file {path} with insecure permissions {mode:04o} (expected 0600)"
            ),
        ),
        SecretError::NotRegularFile => CliError::new(
            Failure::Usage,
            format!("refusing non-regular key file {path}"),
        ),
        SecretError::Io(io_err) if io_err.kind() == std::io::ErrorKind::NotFound => CliError::new(
            Failure::NotFound,
            format!("cannot read key {path}: {io_err}"),
        ),
        other => CliError::new(Failure::Usage, format!("cannot read key {path}: {other}")),
    })?;
    Ok(*seed.as_bytes())
}

#[derive(Clone, PartialEq, Eq)]
pub(super) enum HolderKeyInput {
    PrivateSeed([u8; 32]),
    PublicKey([u8; 32]),
}

impl fmt::Debug for HolderKeyInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PrivateSeed(_) => f.write_str("HolderKeyInput::PrivateSeed([REDACTED])"),
            Self::PublicKey(pk) => f
                .debug_tuple("HolderKeyInput::PublicKey")
                .field(pk)
                .finish(),
        }
    }
}

impl Drop for HolderKeyInput {
    fn drop(&mut self) {
        if let Self::PrivateSeed(seed) = self {
            seed.zeroize();
        }
    }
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
fn require_private_key_mode(mode: u32, path: &str) -> Result<(), CliError> {
    if (mode & 0o077) != 0 {
        return Err(CliError::new(
            Failure::Usage,
            format!(
                "refusing private holder key {path} with insecure permissions {mode:04o} (expected 0600)"
            ),
        ));
    }
    Ok(())
}

pub(super) fn read_holder_key(path: &str) -> Result<HolderKeyInput, CliError> {
    let fd = openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| {
        let io_err = std::io::Error::from_raw_os_error(err.raw_os_error());
        let failure = if io_err.kind() == std::io::ErrorKind::NotFound {
            Failure::NotFound
        } else {
            Failure::Usage
        };
        CliError::new(failure, format!("cannot read holder key {path}: {io_err}"))
    })?;
    let st = fstat(&fd).map_err(|err| {
        CliError::new(
            Failure::Usage,
            format!(
                "cannot stat holder key {path}: {}",
                std::io::Error::from_raw_os_error(err.raw_os_error())
            ),
        )
    })?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(CliError::new(
            Failure::Usage,
            format!("refusing non-regular holder key file {path}"),
        ));
    }
    let mode = st.st_mode & 0o777;
    let mut raw = Vec::new();
    File::from(fd).read_to_end(&mut raw).map_err(|err| {
        CliError::new(
            Failure::Usage,
            format!("cannot read holder key {path}: {err}"),
        )
    })?;
    let looks_like_pub_ext = path.ends_with(".pub") || path.ends_with(".pk");

    let parsed = if let Ok(text) = std::str::from_utf8(&raw) {
        let trimmed = text.trim();
        if let Some(hex_pk) = trimmed
            .strip_prefix("ed25519-pub:")
            .or_else(|| trimmed.strip_prefix("pub:"))
            .or_else(|| trimmed.strip_prefix("ed25519:"))
        {
            let bytes = decode_32_byte_hex(hex_pk, "public key", path)?;
            Some(validate_ed25519_pubkey(bytes, path)?)
        } else if let Some(hex_seed) = trimmed
            .strip_prefix("ed25519-seed:")
            .or_else(|| trimmed.strip_prefix("seed:"))
            .or_else(|| trimmed.strip_prefix("priv:"))
        {
            require_private_key_mode(mode, path)?;
            let bytes = decode_32_byte_hex(hex_seed, "private seed", path)?;
            Some(HolderKeyInput::PrivateSeed(bytes))
        } else if let Ok(decoded) = hex_decode(trimmed) {
            if decoded.len() == 64 {
                require_private_key_mode(mode, path)?;
                let mut seed = [0u8; 32];
                seed.copy_from_slice(&decoded[..32]);
                Some(HolderKeyInput::PrivateSeed(seed))
            } else if decoded.len() == 32 {
                let mut bytes = [0u8; 32];
                bytes.copy_from_slice(&decoded);
                if looks_like_pub_ext {
                    Some(validate_ed25519_pubkey(bytes, path)?)
                } else {
                    require_private_key_mode(mode, path)?;
                    Some(HolderKeyInput::PrivateSeed(bytes))
                }
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    if let Some(result) = parsed {
        raw.zeroize();
        return Ok(result);
    }

    if raw.len() == 64 {
        require_private_key_mode(mode, path)?;
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&raw[..32]);
        raw.zeroize();
        return Ok(HolderKeyInput::PrivateSeed(seed));
    }
    if raw.len() == 32 {
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&raw);
        raw.zeroize();
        return if looks_like_pub_ext {
            validate_ed25519_pubkey(bytes, path)
        } else {
            require_private_key_mode(mode, path)?;
            Ok(HolderKeyInput::PrivateSeed(bytes))
        };
    }

    raw.zeroize();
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
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    use tempfile::TempDir;
    use terrane_config::secret::write_secret_file_atomic;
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

        // Explicit `ed25519-seed:` wins even on a `.pub` filename (mode 0600 required).
        let p_es = tmp.path().join("explicit-seed.pub");
        assert!(
            write_secret_file_atomic(&p_es, format!("ed25519-seed:{seed_hex}\n").as_bytes())
                .is_ok()
        );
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

        // Unprefixed `.key` raw 32 bytes -> PrivateSeed (mode 0600 required).
        let p_raw_seed = tmp.path().join("raw.key");
        assert!(write_secret_file_atomic(&p_raw_seed, &seed).is_ok());
        assert_eq!(
            read_holder_key(&p_raw_seed.display().to_string()),
            Ok(HolderKeyInput::PrivateSeed(seed))
        );

        // Insecure 0644 private seed file must be refused!
        assert!(fs::set_permissions(&p_raw_seed, fs::Permissions::from_mode(0o644)).is_ok());
        assert!(matches!(
            read_holder_key(&p_raw_seed.display().to_string()),
            Err(CliError {
                failure: Failure::Usage,
                ..
            })
        ));
        assert!(matches!(
            read_key_seed(&p_raw_seed.display().to_string()),
            Err(CliError {
                failure: Failure::Usage,
                ..
            })
        ));

        // HolderKeyInput::PrivateSeed Debug output is redacted.
        let dbg = format!("{:?}", HolderKeyInput::PrivateSeed(seed));
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("66"));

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
