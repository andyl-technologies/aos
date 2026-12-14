//! Encryption key-generation identity, keyring capability, and pinned key state.
//!
//! Secret 256-bit keys live exclusively in [`StoreEncryptionKey`] and
//! [`StoreGraphKeyring`] outside graph configuration. Each encrypted directory
//! leaf pins one key generation inside `.inventory-admin/encryption-key-v1`
//! before admitting any read, write, or inventory scan:
//!
//! ```text
//! "CRUCK001" || key_id_binding[32] || keyed_verifier[32] || checksum[32]
//! ```

use std::collections::{BTreeMap, btree_map::Entry};
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;

use rustix::fs::{Mode, OFlags, open};
use zeroize::Zeroizing;

use super::EncryptedDirectoryBlobBackend;
use super::format::{constant_time_equal_32, read_exact_at};
use crate::content_store::StoreError;
use crate::content_store::directory::create_dir_all_durable;

const ENCRYPTION_KEY_STATE_MAGIC: &[u8; 8] = b"CRUCK001";
const ENCRYPTION_KEY_STATE_BYTES: u64 = 104;
const ENCRYPTION_KEY_STATE_FILE: &str = "encryption-key-v1";
const KEY_ID_BINDING_DOMAIN: &[u8] = b"crucible.content-store.encryption-key-id.v1";
const KEY_STATE_VERIFIER_DOMAIN: &[u8] = b"crucible.content-store.encryption-key-verifier.v1";
const KEY_STATE_CHECKSUM_DOMAIN: &[u8] = b"crucible.content-store.encryption-key-state.v1";

/// Non-secret operational identifier for one encryption-key generation.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoreEncryptionKeyId(String);

impl StoreEncryptionKeyId {
    /// Validates one bounded ASCII key identifier.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidComposition`] when the identifier is empty,
    /// exceeds 64 bytes, or contains characters outside letters, digits, `.`,
    /// `_`, and `-`.
    pub fn new(value: impl Into<String>) -> Result<Self, StoreError> {
        let value = value.into();
        if value.is_empty()
            || value.len() > 64
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return Err(StoreError::InvalidComposition {
                reason: "encrypted store key identifier is invalid",
            });
        }
        Ok(Self(value))
    }

    /// Returns the validated non-secret spelling.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Zeroizing 256-bit AES key held outside graph configuration.
pub struct StoreEncryptionKey(Zeroizing<[u8; 32]>);

impl StoreEncryptionKey {
    /// Wraps one nonzero 256-bit encryption key.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidComposition`] for an all-zero key, which is
    /// treated as an unprovisioned operator secret rather than a usable key.
    pub fn new(bytes: [u8; 32]) -> Result<Self, StoreError> {
        if bytes == [0; 32] {
            return Err(StoreError::InvalidComposition {
                reason: "encrypted store key is not provisioned",
            });
        }
        Ok(Self(Zeroizing::new(bytes)))
    }

    pub(super) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// External secret capability used while constructing encrypted graph leaves.
#[derive(Default)]
pub struct StoreGraphKeyring {
    keys: BTreeMap<StoreEncryptionKeyId, Arc<StoreEncryptionKey>>,
}

impl StoreGraphKeyring {
    /// Creates an empty key capability.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            keys: BTreeMap::new(),
        }
    }

    /// Inserts one exact key generation.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidComposition`] when the identifier already
    /// names a key in this capability.
    pub fn insert(
        &mut self,
        id: StoreEncryptionKeyId,
        key: StoreEncryptionKey,
    ) -> Result<(), StoreError> {
        match self.keys.entry(id) {
            Entry::Vacant(entry) => {
                entry.insert(Arc::new(key));
                Ok(())
            }
            Entry::Occupied(_) => Err(StoreError::InvalidComposition {
                reason: "encrypted store key capability contains a duplicate identifier",
            }),
        }
    }

    pub(in crate::content_store) fn resolve(
        &self,
        id: &StoreEncryptionKeyId,
    ) -> Result<Arc<StoreEncryptionKey>, StoreError> {
        self.keys.get(id).cloned().ok_or(StoreError::Unauthorized)
    }
}

impl EncryptedDirectoryBlobBackend {
    pub(super) fn validate_or_create_key_state_locked(&self) -> Result<(), StoreError> {
        let directory = self.root().join(".inventory-admin");
        create_dir_all_durable(&directory)?;
        let path = directory.join(ENCRYPTION_KEY_STATE_FILE);
        match read_key_state(&path, self.key_id_binding, self.key.bytes()) {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(error) => return Err(error),
        }

        let bytes = encryption_key_state(self.key_id_binding, self.key.bytes());
        let (staging_path, mut staging) = self.directory.create_staging(&directory)?;
        let publish_result = (|| {
            staging
                .write_all(&bytes)
                .and_then(|()| staging.sync_all())
                .map_err(|source| StoreError::Io {
                    operation: "write-encryption-key-state-staging",
                    path: staging_path.clone(),
                    source,
                })?;
            match fs::hard_link(&staging_path, &path) {
                Ok(()) => aos_fs::sync_directory(&directory).map_err(|error| {
                    StoreError::from_fs_error("sync-directory", &directory, error)
                }),
                Err(source) if source.kind() == std::io::ErrorKind::AlreadyExists => {
                    if read_key_state(&path, self.key_id_binding, self.key.bytes())? {
                        Ok(())
                    } else {
                        Err(StoreError::InvalidComposition {
                            reason: "encrypted directory key state disappeared during publication",
                        })
                    }
                }
                Err(source) => Err(StoreError::Io {
                    operation: "publish-encryption-key-state",
                    path: path.clone(),
                    source,
                }),
            }
        })();
        let remove_result = fs::remove_file(&staging_path);
        if let Err(source) = remove_result
            && source.kind() != std::io::ErrorKind::NotFound
            && publish_result.is_ok()
        {
            return Err(StoreError::Io {
                operation: "remove-encryption-key-state-staging",
                path: staging_path,
                source,
            });
        }
        publish_result
    }
}

pub(super) fn key_id_binding(id: &StoreEncryptionKeyId) -> Result<[u8; 32], StoreError> {
    let length = u64::try_from(id.as_str().len()).map_err(|_| StoreError::Quota)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(KEY_ID_BINDING_DOMAIN);
    hasher.update(&length.to_be_bytes());
    hasher.update(id.as_str().as_bytes());
    Ok(*hasher.finalize().as_bytes())
}

fn encryption_key_state(key_id_binding: [u8; 32], key: &[u8; 32]) -> [u8; 104] {
    let mut bytes = [0_u8; 104];
    bytes[..8].copy_from_slice(ENCRYPTION_KEY_STATE_MAGIC);
    bytes[8..40].copy_from_slice(&key_id_binding);
    let mut verifier = blake3::Hasher::new_keyed(key);
    verifier.update(KEY_STATE_VERIFIER_DOMAIN);
    verifier.update(&key_id_binding);
    bytes[40..72].copy_from_slice(verifier.finalize().as_bytes());
    let mut checksum = blake3::Hasher::new();
    checksum.update(KEY_STATE_CHECKSUM_DOMAIN);
    checksum.update(&bytes[..72]);
    bytes[72..].copy_from_slice(checksum.finalize().as_bytes());
    bytes
}

fn read_key_state(
    path: &Path,
    expected_key_id_binding: [u8; 32],
    key: &[u8; 32],
) -> Result<bool, StoreError> {
    let descriptor = match open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    ) {
        Ok(descriptor) => descriptor,
        Err(source) if source == rustix::io::Errno::NOENT => return Ok(false),
        Err(source) => {
            return Err(StoreError::Io {
                operation: "open-encryption-key-state",
                path: path.to_path_buf(),
                source: std::io::Error::from_raw_os_error(source.raw_os_error()),
            });
        }
    };
    let file = File::from(descriptor);
    let metadata = file.metadata().map_err(|source| StoreError::Io {
        operation: "inspect-encryption-key-state",
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.file_type().is_file() || metadata.len() != ENCRYPTION_KEY_STATE_BYTES {
        return Err(StoreError::InvalidComposition {
            reason: "encrypted directory key state is malformed",
        });
    }
    let mut bytes = [0_u8; 104];
    read_exact_at(&file, &mut bytes, 0).map_err(|_| StoreError::InvalidComposition {
        reason: "encrypted directory key state is malformed",
    })?;
    if bytes[..8] != *ENCRYPTION_KEY_STATE_MAGIC {
        return Err(StoreError::InvalidComposition {
            reason: "encrypted directory key state is corrupt or belongs to another generation",
        });
    }
    let mut checksum = blake3::Hasher::new();
    checksum.update(KEY_STATE_CHECKSUM_DOMAIN);
    checksum.update(&bytes[..72]);
    if bytes[72..] != *checksum.finalize().as_bytes() || bytes[8..40] != expected_key_id_binding {
        return Err(StoreError::InvalidComposition {
            reason: "encrypted directory key state is corrupt or belongs to another generation",
        });
    }
    let mut verifier = blake3::Hasher::new_keyed(key);
    verifier.update(KEY_STATE_VERIFIER_DOMAIN);
    verifier.update(&expected_key_id_binding);
    let observed_verifier: [u8; 32] =
        bytes[40..72]
            .try_into()
            .map_err(|_| StoreError::InvalidComposition {
                reason: "encrypted directory key state is malformed",
            })?;
    if !constant_time_equal_32(verifier.finalize().as_bytes(), &observed_verifier) {
        return Err(StoreError::Unauthorized);
    }
    Ok(true)
}
