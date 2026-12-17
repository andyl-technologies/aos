//! Signing credentials and hardened mode-`0600` token bundle / key loading
//! for `terrane-job`, delegating POSIX secret validation and CBOR decoding to
//! `terrane-sdk`.

use std::fmt;

use terrane_sdk::{Credentials, Domain, ErrorKind, SigningKey, SigningKeyFile, WriterId};

use crate::runner::RunnerError;

/// Signing credentials used to authenticate and sign shard progress and fold
/// commits.
#[derive(Clone)]
pub enum JobCredentials {
    /// Validated capability token paired with its Ed25519 holder signing key
    /// (required for `https://` and `http://` gateways; optional for direct stores).
    Token(Credentials),
    /// Bare Ed25519 signing key loaded from `--key-file` or generated
    /// ephemerally for local direct-store execution.
    DirectKey(Box<SigningKey>),
}

impl fmt::Debug for JobCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Token(creds) => f.debug_tuple("JobCredentials::Token").field(creds).finish(),
            Self::DirectKey(_) => f
                .debug_tuple("JobCredentials::DirectKey")
                .field(&"[REDACTED]")
                .finish(),
        }
    }
}

fn map_credential_error(err: terrane_sdk::Error) -> RunnerError {
    match err.kind() {
        ErrorKind::NotFound => RunnerError::NotFound(err.to_string()),
        ErrorKind::Unauthorized => {
            if err.operation() == Some("token_bundle_decode") {
                RunnerError::Corrupt(err.to_string())
            } else {
                RunnerError::Usage(err.to_string())
            }
        }
        ErrorKind::InvalidInput => RunnerError::Corrupt(err.to_string()),
        ErrorKind::InvalidConfig => RunnerError::Usage(err.to_string()),
        _ => RunnerError::Unavailable(err.to_string()),
    }
}

impl JobCredentials {
    /// Loads credentials from either a `--token` bundle file or a `--key-file`
    /// 32-byte raw/hex Ed25519 seed, or generates an ephemeral key when neither
    /// is supplied for local direct-store runs.
    ///
    /// # Errors
    ///
    /// Returns [`RunnerError`] if reading fails, the token bundle or key file
    /// is a symlink, non-regular file, or has group/other permission bits set,
    /// or decoding the bundle/key fails.
    pub fn load(token_path: Option<&str>, key_path: Option<&str>) -> Result<Self, RunnerError> {
        if let Some(path) = token_path {
            let creds = Credentials::load_bundle_file(path).map_err(map_credential_error)?;
            return Ok(Self::Token(creds));
        }

        if let Some(path) = key_path {
            let key = SigningKeyFile::load(path).map_err(map_credential_error)?;
            return Ok(Self::DirectKey(Box::new(key)));
        }

        let key =
            SigningKey::generate().map_err(|err| RunnerError::Unavailable(err.to_string()))?;
        Ok(Self::DirectKey(Box::new(key)))
    }

    /// Wraps already-validated [`terrane_sdk::Credentials`].
    #[must_use]
    pub const fn from_sdk_credentials(credentials: Credentials) -> Self {
        Self::Token(credentials)
    }

    /// Constructs token-backed [`JobCredentials`] from canonical CBOR token
    /// bytes and its matching 32-byte Ed25519 holder seed.
    ///
    /// # Errors
    ///
    /// Returns [`RunnerError::Corrupt`] if CBOR decoding, token limits, or
    /// holder-key binding validation fails.
    pub fn from_token_cbor_and_seed(
        token_cbor: &[u8],
        signing_seed: [u8; 32],
    ) -> Result<Self, RunnerError> {
        let holder = SigningKey::from_bytes(signing_seed);
        let creds = Credentials::from_cbor_token_and_key(token_cbor, holder)
            .map_err(|err| RunnerError::Corrupt(err.to_string()))?;
        Ok(Self::Token(creds))
    }

    /// Constructs direct-store [`JobCredentials`] from a 32-byte Ed25519
    /// signing seed without an external capability token.
    #[must_use]
    pub fn from_signing_seed(signing_seed: [u8; 32]) -> Self {
        Self::DirectKey(Box::new(SigningKey::from_bytes(signing_seed)))
    }

    /// Returns the underlying SDK [`Credentials`] when backed by a capability
    /// token bundle.
    #[must_use]
    pub const fn token_credentials(&self) -> Option<&Credentials> {
        match self {
            Self::Token(creds) => Some(creds),
            Self::DirectKey(_) => None,
        }
    }

    /// Resolves SDK [`Credentials`] and effective WAL [`WriterId`] for writing
    /// into `domain` on direct or gateway stores.
    pub(crate) fn resolve_write_credentials(
        &self,
        domain: &Domain,
        default_writer: &WriterId,
    ) -> Result<(Credentials, WriterId), RunnerError> {
        match self {
            Self::Token(creds) => {
                let writer = creds.writer_id().unwrap_or_else(|| default_writer.clone());
                Ok((creds.clone(), writer))
            }
            Self::DirectKey(key) => {
                let creds =
                    Credentials::self_signed_for_direct((**key).clone(), domain, default_writer)
                        .map_err(|err| RunnerError::Corrupt(err.to_string()))?;
                Ok((creds, default_writer.clone()))
            }
        }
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
