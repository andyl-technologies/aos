//! Signing credentials and strict mode-`0600` token bundle loading for
//! `terrane-job`.
//!
//! Loads either a canonical CBOR `[token_cbor_bytes, holder_privkey_32B]` token
//! bundle (opened with `O_NOFOLLOW | O_CLOEXEC` on Linux and rejecting any
//! group/other permission bits on Unix) or a raw/hex 32-byte Ed25519 seed file.

use std::fmt;
use std::path::Path;

use terrane_authz::{Token, decode_token_within_limits};
use terrane_cbor::decode as cbor_decode;
use terrane_config::secret::{SecretError, SecretSeed, load_secret_file};
use terrane_core::base::Digest;
use terrane_store::clock::{NonceSource, OsNonceSource};
use zeroize::Zeroize;

use crate::runner::RunnerError;

/// Signing credentials used to sign shard progress and fold commits.
#[derive(Clone)]
pub struct JobCredentials {
    /// Capability token (required for `https://` gateways; optional for direct stores).
    pub token: Option<Token>,
    /// Token digest embedded in signed commits (`Digest::ZERO` when signing with a bare key).
    pub token_id: Digest,
    /// Ed25519 signing seed.
    pub signing_seed: [u8; 32],
}

impl fmt::Debug for JobCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JobCredentials")
            .field("has_token", &self.token.is_some())
            .field("token_id", &self.token_id)
            .field("signing_seed", &"[REDACTED]")
            .finish()
    }
}

impl Drop for JobCredentials {
    fn drop(&mut self) {
        self.signing_seed.zeroize();
    }
}

fn map_secret_error(label: &str, path: &str, err: SecretError) -> RunnerError {
    match err {
        SecretError::InsecurePermissions { mode } => RunnerError::Usage(format!(
            "refusing {label} {path} with insecure permissions {mode:04o} (expected 0600)"
        )),
        SecretError::NotRegularFile => {
            RunnerError::Usage(format!("refusing non-regular {label} file {path}"))
        }
        SecretError::InvalidSeedFormat => RunnerError::Corrupt(format!(
            "key file {path} must contain 32 raw bytes or 64 lowercase hex characters"
        )),
        SecretError::Io(io_err) if io_err.kind() == std::io::ErrorKind::NotFound => {
            RunnerError::NotFound(format!("read {label} {path}: {io_err}"))
        }
        SecretError::Io(io_err) => RunnerError::NotFound(format!("read {label} {path}: {io_err}")),
        other => RunnerError::Unavailable(format!("read {label} {path}: {other}")),
    }
}

fn read_secure_token_bundle(
    path: &str,
) -> Result<terrane_config::secret::SecretBytes, RunnerError> {
    load_secret_file(Path::new(path)).map_err(|err| map_secret_error("token bundle", path, err))
}

fn read_seed_file(path: &str) -> Result<[u8; 32], RunnerError> {
    let seed = SecretSeed::load_ed25519_file(Path::new(path))
        .map_err(|err| map_secret_error("key", path, err))?;
    Ok(*seed.as_bytes())
}

impl JobCredentials {
    /// Loads credentials from either a `--token` bundle file or a `--key-file`
    /// 32-byte raw/hex Ed25519 seed, or generates an ephemeral key when neither
    /// is supplied for local direct-store runs.
    ///
    /// # Errors
    ///
    /// Returns [`RunnerError`] if reading fails, the token bundle is a symlink,
    /// non-regular file, or has group/other permission bits set, or decoding
    /// the bundle/key fails.
    pub fn load(token_path: Option<&str>, key_path: Option<&str>) -> Result<Self, RunnerError> {
        if let Some(path) = token_path {
            let raw = read_secure_token_bundle(path)?;
            let val = cbor_decode(raw.as_slice()).map_err(|err| {
                RunnerError::Corrupt(format!("decode token bundle {path}: {err}"))
            })?;
            let arr = val.as_array().ok_or_else(|| {
                RunnerError::Corrupt("token bundle must be a 2-element array".to_owned())
            })?;
            if arr.len() != 2 {
                return Err(RunnerError::Corrupt(
                    "token bundle must be a 2-element array".to_owned(),
                ));
            }

            let tok_bytes = arr[0]
                .as_bytes()
                .ok_or_else(|| RunnerError::Corrupt("invalid token bytes in bundle".to_owned()))?;
            let key_bytes = arr[1]
                .as_bytes()
                .ok_or_else(|| RunnerError::Corrupt("invalid holder key in bundle".to_owned()))?;
            let token = decode_token_within_limits(tok_bytes)
                .map_err(|err| RunnerError::Corrupt(format!("invalid token: {err}")))?;
            let token_id = token
                .id()
                .map_err(|err| RunnerError::Corrupt(format!("token id: {err}")))?;
            let signing_seed: [u8; 32] = key_bytes
                .try_into()
                .map_err(|_| RunnerError::Corrupt("holder key must be 32 bytes".to_owned()))?;

            return Ok(Self {
                token: Some(token),
                token_id,
                signing_seed,
            });
        }

        if let Some(path) = key_path {
            let seed = read_seed_file(path)?;
            return Ok(Self {
                token: None,
                token_id: Digest::ZERO,
                signing_seed: seed,
            });
        }

        // Ephemeral signing key when no key/token was explicitly supplied on a local store.
        let n1 = OsNonceSource
            .next_nonce()
            .map_err(|err| RunnerError::Unavailable(err.to_string()))?;
        let n2 = OsNonceSource
            .next_nonce()
            .map_err(|err| RunnerError::Unavailable(err.to_string()))?;
        let mut seed = [0u8; 32];
        seed[..16].copy_from_slice(&n1);
        seed[16..].copy_from_slice(&n2);

        Ok(Self {
            token: None,
            token_id: Digest::ZERO,
            signing_seed: seed,
        })
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    #[cfg(unix)]
    use tempfile::TempDir;

    #[cfg(unix)]
    use super::*;

    #[cfg(unix)]
    #[test]
    fn job_credentials_rejects_insecure_permissions_and_symlinks() {
        let Ok(tmp) = TempDir::new() else {
            panic!("tempdir");
        };

        let tok_path = tmp.path().join("bad-mode.tok");
        assert!(fs::write(&tok_path, b"dummy").is_ok());
        assert!(fs::set_permissions(&tok_path, fs::Permissions::from_mode(0o644)).is_ok());
        let res = JobCredentials::load(Some(&tok_path.display().to_string()), None);
        assert!(
            matches!(res, Err(RunnerError::Usage(_))),
            "expected Usage error for mode 0644 token bundle, got: {res:?}"
        );

        let good_path = tmp.path().join("good-mode.tok");
        assert!(fs::write(&good_path, b"dummy").is_ok());
        assert!(fs::set_permissions(&good_path, fs::Permissions::from_mode(0o600)).is_ok());
        let link_path = tmp.path().join("link.tok");
        assert!(symlink(&good_path, &link_path).is_ok());
        let link_res = JobCredentials::load(Some(&link_path.display().to_string()), None);
        assert!(
            link_res.is_err(),
            "expected symlink token bundle to be refused"
        );
    }
}
