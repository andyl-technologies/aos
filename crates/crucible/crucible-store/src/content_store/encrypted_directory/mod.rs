//! Authenticated encrypted directory storage below plaintext content identity.
//!
//! The leaf encrypts fixed-size plaintext chunks independently with
//! AES-256-GCM. Per-chunk nonces are derived from the secret key, exact
//! [`ContentId`], and chunk ordinal; associated data additionally binds the
//! physical schema, logical length, key identifier, final-chunk marker, and
//! plaintext chunk length. Reads authenticate every chunk and the complete
//! plaintext digest, including when returning only a range.
//!
//! Secret key bytes are supplied through [`StoreGraphKeyring`] and never enter
//! graph introspection, placement receipts, or the physical record. The
//! non-secret key identifier enters graph configuration identity and its hash
//! binding enters each physical record and chunk authentication basis.
//!
//! ```text
//! "CRUCE001" || logical_length:u64be || chunk_bytes:u32be
//! || key_id_binding[32]
//! || repeated AES-256-GCM(plaintext_chunk, derived_nonce, bound_aad)
//! ```
//!
//! [`EncryptedDirectoryBlobBackend::new_compressed`] instead streams one fixed
//! Zstandard frame into a separately domain-separated encryption chunker:
//!
//! ```text
//! "CRUCC001" || logical_length:u64be || compressed_length:u64be
//! || chunk_bytes:u32be || key_id_binding[32] || keyed_header_authenticator[32]
//! || repeated AES-256-GCM(compressed_chunk, derived_nonce, bound_aad)
//! ```
//!
//! The inventory administration directory also pins one key generation before
//! any object access can proceed:
//!
//! ```text
//! "CRUCK001" || key_id_binding[32] || keyed_verifier[32] || checksum[32]
//! ```

use std::fmt;
use std::fs::{self, File};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use zeroize::Zeroizing;

mod compressed;
mod format;
mod inventory;
mod key_state;
mod reader;

use compressed::compress_and_encrypt_source;
use format::{
    ENCRYPTED_CHUNK_BYTES, EncryptedObjectEncoding, EncryptedObjectHeader,
    MAXIMUM_DECOMPRESSION_WINDOW_LOG, chunk_aad, chunk_nonce, derived_aes_key, encrypt_source,
    invalid_encrypted_data, open_encrypted_object, write_encrypted_header,
};
use inventory::EncryptedDirectoryInventoryFence;
use key_state::key_id_binding;
pub use key_state::{StoreEncryptionKey, StoreEncryptionKeyId, StoreGraphKeyring};
use reader::EncryptedDirectoryBlobSource;

use super::directory::{
    DirectoryBlobBackend, DirectoryInventoryState, create_dir_all_durable, directory_receipt,
};
use super::*;

pub(in crate::content_store) const MAXIMUM_ENCRYPTED_LOGICAL_OBJECT_BYTES: u64 = 64 * 1024 * 1024;

/// Durable loose-object leaf using bounded authenticated encryption.
#[derive(Clone)]
pub struct EncryptedDirectoryBlobBackend {
    directory: DirectoryBlobBackend,
    maximum_logical_object_bytes: u64,
    key_id: StoreEncryptionKeyId,
    key_id_binding: [u8; 32],
    key: Arc<StoreEncryptionKey>,
    encoding: EncryptedObjectEncoding,
}

impl fmt::Debug for EncryptedDirectoryBlobBackend {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EncryptedDirectoryBlobBackend")
            .field("directory", &self.directory)
            .field(
                "maximum_logical_object_bytes",
                &self.maximum_logical_object_bytes,
            )
            .field("key_id", &self.key_id)
            .field(
                "compressed",
                &(self.encoding == EncryptedObjectEncoding::Zstandard),
            )
            .finish_non_exhaustive()
    }
}

impl EncryptedDirectoryBlobBackend {
    /// Opens one encrypted directory leaf from an external secret capability.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidComposition`] when the per-object limit is
    /// zero or exceeds 64 MiB.
    pub fn new(
        name: impl Into<String>,
        root: impl Into<PathBuf>,
        maximum_logical_object_bytes: u64,
        key_id: StoreEncryptionKeyId,
        key: StoreEncryptionKey,
    ) -> Result<Self, StoreError> {
        Self::open(
            name,
            root.into(),
            maximum_logical_object_bytes,
            key_id,
            Arc::new(key),
        )
    }

    /// Opens one compression-before-encryption directory leaf.
    ///
    /// The fixed Zstandard transform is applied before fixed-size authenticated
    /// encryption. Plaintext identity, range authentication, and the external
    /// key capability remain identical to [`Self::new`], while the physical
    /// grammar and nonce domain are distinct.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidComposition`] when the per-object limit is
    /// zero or exceeds 64 MiB.
    pub fn new_compressed(
        name: impl Into<String>,
        root: impl Into<PathBuf>,
        maximum_logical_object_bytes: u64,
        key_id: StoreEncryptionKeyId,
        key: StoreEncryptionKey,
    ) -> Result<Self, StoreError> {
        Self::open_with_encoding(
            name,
            root.into(),
            maximum_logical_object_bytes,
            key_id,
            Arc::new(key),
            EncryptedObjectEncoding::Zstandard,
        )
    }

    pub(in crate::content_store) fn open(
        name: impl Into<String>,
        root: PathBuf,
        maximum_logical_object_bytes: u64,
        key_id: StoreEncryptionKeyId,
        key: Arc<StoreEncryptionKey>,
    ) -> Result<Self, StoreError> {
        Self::open_with_encoding(
            name,
            root,
            maximum_logical_object_bytes,
            key_id,
            key,
            EncryptedObjectEncoding::Plaintext,
        )
    }

    pub(in crate::content_store) fn open_compressed(
        name: impl Into<String>,
        root: PathBuf,
        maximum_logical_object_bytes: u64,
        key_id: StoreEncryptionKeyId,
        key: Arc<StoreEncryptionKey>,
    ) -> Result<Self, StoreError> {
        Self::open_with_encoding(
            name,
            root,
            maximum_logical_object_bytes,
            key_id,
            key,
            EncryptedObjectEncoding::Zstandard,
        )
    }

    fn open_with_encoding(
        name: impl Into<String>,
        root: PathBuf,
        maximum_logical_object_bytes: u64,
        key_id: StoreEncryptionKeyId,
        key: Arc<StoreEncryptionKey>,
        encoding: EncryptedObjectEncoding,
    ) -> Result<Self, StoreError> {
        if maximum_logical_object_bytes == 0
            || maximum_logical_object_bytes > MAXIMUM_ENCRYPTED_LOGICAL_OBJECT_BYTES
        {
            return Err(StoreError::InvalidComposition {
                reason: "encrypted directory has an invalid logical-object byte limit",
            });
        }
        let key_id_binding = key_id_binding(&key_id)?;
        Ok(Self {
            directory: DirectoryBlobBackend::new(name, root),
            maximum_logical_object_bytes,
            key_id,
            key_id_binding,
            key,
            encoding,
        })
    }

    /// Returns the physical encrypted-object root.
    #[must_use]
    pub fn root(&self) -> &Path {
        self.directory.root()
    }

    /// Returns the hard plaintext limit for one object.
    #[must_use]
    pub const fn maximum_logical_object_bytes(&self) -> u64 {
        self.maximum_logical_object_bytes
    }

    /// Returns the non-secret key-generation identifier.
    #[must_use]
    pub const fn key_id(&self) -> &StoreEncryptionKeyId {
        &self.key_id
    }

    fn read_handle(
        &self,
        id: ContentId,
        range: Option<ByteRange>,
    ) -> Result<BlobHandle, StoreError> {
        let _inventory_lock = self.directory.acquire_inventory_lock()?;
        self.validate_or_create_key_state_locked()?;
        self.read_handle_with_key_state(id, range)
    }

    fn read_handle_with_key_state(
        &self,
        id: ContentId,
        range: Option<ByteRange>,
    ) -> Result<BlobHandle, StoreError> {
        let path = self.directory.object_path(id);
        let (file, header) = open_encrypted_object(
            &path,
            id,
            self.maximum_logical_object_bytes,
            self.key_id_binding,
            self.encoding,
            self.key.bytes(),
        )?;
        let range = range.unwrap_or(ByteRange {
            offset: 0,
            length: header.logical_length,
        });
        validate_range(header.logical_length, range)?;
        let source: Arc<dyn BlobSource> = Arc::new(EncryptedDirectoryBlobSource::new(
            file,
            id,
            header,
            range,
            Arc::clone(&self.key),
        ));
        if range.offset == 0 && range.length == header.logical_length {
            Ok(BlobHandle::authenticated(id, source))
        } else {
            Ok(BlobHandle::integrity_checked(id, source))
        }
    }

    fn contains_with_key_state(&self, id: ContentId) -> Result<bool, StoreError> {
        match self.read_handle_with_key_state(id, None) {
            Ok(handle) => {
                validate_source(id, &handle)?;
                Ok(true)
            }
            Err(StoreError::NotFound { .. }) => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn put_if_absent_fenced(
        &self,
        id: ContentId,
        source: &BlobHandle,
        inventory_state: &mut DirectoryInventoryState,
    ) -> Result<PutReceipt, StoreError> {
        if source.logical_length() > self.maximum_logical_object_bytes {
            return Err(StoreError::Quota);
        }
        self.validate_or_create_key_state_locked()?;
        self.directory.advance_inventory_state(inventory_state)?;

        let path = self.directory.object_path(id);
        let directory = path.parent().ok_or(StoreError::InvalidComposition {
            reason: "encrypted object path has no containing directory",
        })?;
        create_dir_all_durable(directory)?;
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_file() => {
                source.verified_as(id)?;
                if !self.contains_with_key_state(id)? {
                    return Err(StoreError::NotFound { id });
                }
                aos_fs::sync_directory(directory).map_err(|error| {
                    StoreError::from_fs_error("sync-directory", directory, error)
                })?;
                return Ok(directory_receipt(self.name(), id, source.logical_length()));
            }
            Ok(_) => {
                return Err(StoreError::InvalidComposition {
                    reason: "encrypted object placement is not a regular file",
                });
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(StoreError::Io {
                    operation: "inspect-encrypted-object",
                    path,
                    source,
                });
            }
        }

        let (staging_path, mut staging) = self.directory.create_staging(directory)?;
        let publish_result = (|| {
            let header = EncryptedObjectHeader {
                logical_length: source.logical_length(),
                payload_length: match self.encoding {
                    EncryptedObjectEncoding::Plaintext => source.logical_length(),
                    EncryptedObjectEncoding::Zstandard => 0,
                },
                key_id_binding: self.key_id_binding,
                encoding: self.encoding,
            };
            write_encrypted_header(&mut staging, id, header, self.key.bytes())?;
            match self.encoding {
                EncryptedObjectEncoding::Plaintext => {
                    encrypt_source(id, source, header, self.key.bytes(), &mut staging)?;
                }
                EncryptedObjectEncoding::Zstandard => {
                    let payload_length = compress_and_encrypt_source(
                        id,
                        source,
                        header,
                        self.key.bytes(),
                        &mut staging,
                    )?;
                    write_encrypted_header(
                        &mut staging,
                        id,
                        EncryptedObjectHeader {
                            payload_length,
                            ..header
                        },
                        self.key.bytes(),
                    )?;
                    staging
                        .seek(SeekFrom::End(0))
                        .map_err(|source| StoreError::StreamIo {
                            operation: "seek-compressed-encrypted-object-end",
                            source,
                        })?;
                }
            }
            staging.sync_all().map_err(|source| StoreError::Io {
                operation: "sync-encrypted-object-staging",
                path: staging_path.clone(),
                source,
            })?;
            match fs::hard_link(&staging_path, &path) {
                Ok(()) => {}
                Err(source) if source.kind() == std::io::ErrorKind::AlreadyExists => {
                    if !self.contains_with_key_state(id)? {
                        return Err(StoreError::NotFound { id });
                    }
                }
                Err(source) => {
                    return Err(StoreError::Io {
                        operation: "publish-encrypted-object",
                        path: path.clone(),
                        source,
                    });
                }
            }
            aos_fs::sync_directory(directory)
                .map_err(|error| StoreError::from_fs_error("sync-directory", directory, error))
        })();

        let remove_result = fs::remove_file(&staging_path);
        if let Err(source) = remove_result
            && source.kind() != std::io::ErrorKind::NotFound
            && publish_result.is_ok()
        {
            return Err(StoreError::Io {
                operation: "remove-encrypted-object-staging",
                path: staging_path,
                source,
            });
        }
        publish_result?;
        Ok(directory_receipt(self.name(), id, source.logical_length()))
    }
}

impl ImmutableBlobBackend for EncryptedDirectoryBlobBackend {
    fn name(&self) -> &str {
        self.directory.name()
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            durable: true,
            deferred_write: false,
            range_read: true,
            streaming_read: true,
            conditional_create: true,
            streaming_put: true,
            repair_inventory: false,
            planned_delete: false,
        }
    }

    fn contains(&self, id: ContentId) -> Result<bool, StoreError> {
        let _inventory_lock = self.directory.acquire_inventory_lock()?;
        self.validate_or_create_key_state_locked()?;
        self.contains_with_key_state(id)
    }

    fn read(&self, id: ContentId, range: Option<ByteRange>) -> Result<BlobHandle, StoreError> {
        self.read_handle(id, range)
    }

    fn put_if_absent(&self, id: ContentId, source: &BlobHandle) -> Result<PutReceipt, StoreError> {
        let _inventory_lock = self.directory.acquire_inventory_lock()?;
        let mut inventory_state = self.directory.load_or_create_inventory_state()?;
        self.put_if_absent_fenced(id, source, &mut inventory_state)
    }
}

impl BlobStoreAdmin for EncryptedDirectoryBlobBackend {
    fn acquire_inventory_fence(&self) -> Result<Box<dyn BlobInventoryFence + '_>, StoreError> {
        let lock = self.directory.acquire_inventory_lock()?;
        self.validate_or_create_key_state_locked()?;
        let state = self.directory.load_or_create_inventory_state()?;
        Ok(Box::new(EncryptedDirectoryInventoryFence::new(
            self, lock, state,
        )))
    }
}
