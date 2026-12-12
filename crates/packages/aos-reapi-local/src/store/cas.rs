//! Content-addressable blob storage, streaming I/O, and directory-tree traversal.

use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use prost::Message;
use sha2::{Digest as _, Sha256};
use tempfile::NamedTempFile;

use crate::proto::{Digest, Directory};

use super::{DigestPin, LocalStore, StoreError, is_empty_blob, remove_file_logged};

/// Maximum size in bytes for a CAS blob read fully into memory via
/// [`LocalStore::get_blob`]. Larger blobs must stream through
/// [`LocalStore::open_blob`] (`ByteStream/Read`).
const MAX_IN_MEMORY_BLOB_BYTES: usize = 64 * 1024 * 1024;

/// Chunk size used when streaming files into CAS via
/// [`LocalStore::put_blob_from_file`].
pub(super) const STREAM_COPY_CHUNK_BYTES: usize = 64 * 1024;

/// Streaming CAS blob writer backed by a temporary file under `<root>/tmp/`.
///
/// Enforces `written <= expected.size_bytes` on every chunk and verifies the
/// full SHA-256 digest before atomically persisting into CAS.
pub struct StreamingBlobWriter {
    store: LocalStore,
    expected: Digest,
    expected_len: u64,
    written: u64,
    hasher: Sha256,
    temp: NamedTempFile,
    _pin: DigestPin,
}

impl StreamingBlobWriter {
    /// Writes a chunk to the staging file, failing immediately if total bytes
    /// would exceed `expected.size_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::DigestMismatch`] if the chunk overflows the
    /// expected blob size, or [`StoreError::Io`] on filesystem write failure.
    pub fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), StoreError> {
        let next_written = self
            .written
            .checked_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX))
            .ok_or_else(|| StoreError::DigestMismatch {
                expected_hash: self.expected.hash.clone(),
                expected_size: self.expected.size_bytes,
                actual_hash: "<overflow>".to_owned(),
                actual_size: i64::MAX,
            })?;
        if next_written > self.expected_len {
            return Err(StoreError::DigestMismatch {
                expected_hash: self.expected.hash.clone(),
                expected_size: self.expected.size_bytes,
                actual_hash: "<exceeded-size>".to_owned(),
                actual_size: i64::try_from(next_written).unwrap_or(i64::MAX),
            });
        }
        self.temp.write_all(chunk)?;
        self.hasher.update(chunk);
        self.written = next_written;
        Ok(())
    }

    /// Returns the number of bytes written to the staging file so far.
    #[must_use]
    pub fn written(&self) -> u64 {
        self.written
    }

    /// Verifies final length and SHA-256 digest and atomically persists the blob.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::DigestMismatch`] if size or hash does not match
    /// `expected`, or [`StoreError::Io`] on sync/persist failure.
    pub fn finish(self) -> Result<(), StoreError> {
        let actual_hash = hex::encode(self.hasher.finalize());
        let actual_size = i64::try_from(self.written).unwrap_or(i64::MAX);
        if self.written != self.expected_len || actual_hash != self.expected.hash {
            return Err(StoreError::DigestMismatch {
                expected_hash: self.expected.hash,
                expected_size: self.expected.size_bytes,
                actual_hash,
                actual_size,
            });
        }
        if is_empty_blob(&self.expected) || self.store.has_blob(&self.expected)? {
            return Ok(());
        }
        let dest = self.store.cas_path(&self.expected.hash);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        self.temp.as_file().sync_data()?;
        self.temp.persist(&dest).map_err(|err| err.error)?;
        Ok(())
    }
}

/// Handle to a CAS blob opened for chunked streaming reads.
pub struct OpenedBlob {
    /// Underlying file (`None` only for the canonical 0-byte empty blob).
    pub file: Option<fs::File>,
    /// Verified blob length in bytes.
    pub size_bytes: u64,
    /// Path on disk (for removing corrupt entries if streaming verification fails).
    pub path: Option<PathBuf>,
    _pin: DigestPin,
}

impl LocalStore {
    /// Begins a streaming CAS write backed by a temporary file in `<root>/tmp/`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Proto`] if `expected` is invalid, or
    /// [`StoreError::Io`] if the staging file cannot be created.
    pub fn begin_blob_write(&self, expected: &Digest) -> Result<StreamingBlobWriter, StoreError> {
        let expected_len = expected.validate()?;
        let pin = self.pin_digest(&expected.hash);
        let temp = NamedTempFile::new_in(self.root.join("tmp"))?;
        Ok(StreamingBlobWriter {
            store: self.clone(),
            expected: expected.clone(),
            expected_len,
            written: 0,
            hasher: Sha256::new(),
            temp,
            _pin: pin,
        })
    }

    /// Opens a CAS blob for chunked streaming reads without buffering the full
    /// blob in memory.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Proto`] if `expected` is malformed,
    /// [`StoreError::DigestMismatch`] if the on-disk file length mismatches
    /// `expected.size_bytes`, or [`StoreError::Io`] on filesystem failure.
    pub fn open_blob(&self, expected: &Digest) -> Result<Option<OpenedBlob>, StoreError> {
        let expected_len = expected.validate()?;
        let pin = self.pin_digest(&expected.hash);
        if is_empty_blob(expected) {
            return Ok(Some(OpenedBlob {
                file: None,
                size_bytes: 0,
                path: None,
                _pin: pin,
            }));
        }
        let path = self.cas_path(&expected.hash);
        let file = match fs::File::open(&path) {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(StoreError::Io(err)),
        };
        let meta = file.metadata()?;
        if !meta.is_file() || meta.len() != expected_len {
            remove_file_logged(&path, "size-mismatched CAS blob");
            return Err(StoreError::DigestMismatch {
                expected_hash: expected.hash.clone(),
                expected_size: expected.size_bytes,
                actual_hash: "<size-mismatch>".to_owned(),
                actual_size: i64::try_from(meta.len()).unwrap_or(i64::MAX),
            });
        }
        Ok(Some(OpenedBlob {
            file: Some(file),
            size_bytes: expected_len,
            path: Some(path),
            _pin: pin,
        }))
    }

    /// Returns `true` if a blob with the exact `digest` exists on disk with matching length.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Proto`] if `digest` is malformed.
    pub fn has_blob(&self, digest: &Digest) -> Result<bool, StoreError> {
        let expected_len = digest.validate()?;
        if is_empty_blob(digest) {
            return Ok(true);
        }
        let path = self.cas_path(&digest.hash);
        match fs::metadata(&path) {
            Ok(meta) => Ok(meta.is_file() && meta.len() == expected_len),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(StoreError::Io(err)),
        }
    }

    /// Stores `bytes` in CAS and returns its verified [`Digest`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Io`] on write failures.
    pub fn put_blob_unverified(&self, bytes: &[u8]) -> Result<Digest, StoreError> {
        let digest = Digest::of_bytes(bytes);
        let path = self.cas_path(&digest.hash);
        if !self.has_blob(&digest)? {
            self.atomic_write(&path, bytes)?;
        }
        Ok(digest)
    }

    /// Verifies `bytes` against `expected` and persists it atomically in CAS.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Proto`] if `expected` is invalid,
    /// [`StoreError::DigestMismatch`] if `bytes` does not hash to `expected`,
    /// or [`StoreError::Io`] on filesystem failure.
    pub fn put_blob(&self, expected: &Digest, bytes: &[u8]) -> Result<(), StoreError> {
        expected.validate()?;
        let actual = Digest::of_bytes(bytes);
        if actual != *expected {
            return Err(StoreError::DigestMismatch {
                expected_hash: expected.hash.clone(),
                expected_size: expected.size_bytes,
                actual_hash: actual.hash,
                actual_size: actual.size_bytes,
            });
        }
        let path = self.cas_path(&expected.hash);
        if !self.has_blob(expected)? {
            self.atomic_write(&path, bytes)?;
        }
        Ok(())
    }

    /// Streams a regular file on disk into CAS without buffering its full
    /// contents in memory, returning its verified [`Digest`].
    ///
    /// Opens `path` without following symlinks, computes its SHA-256 digest in
    /// bounded chunks, and skips copying when the blob is empty or already
    /// present in CAS. Otherwise streams the file into an
    /// [`aos_fs::StagedFile`] under `<root>/tmp/`, re-verifying the digest to
    /// guard against concurrent mutation before atomically publishing into CAS.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::DigestMismatch`] if the file changes while being
    /// staged, or [`StoreError::Io`] on filesystem failure (including non-regular
    /// files or symlink rejection).
    pub fn put_blob_from_file(&self, path: &Path) -> Result<Digest, StoreError> {
        let mut source = aos_fs::open_regular(path, aos_fs::OpenRegularOptions::nofollow())
            .map_err(Self::map_fs_error)?;
        let mut buf = vec![0u8; STREAM_COPY_CHUNK_BYTES];

        let mut hasher = Sha256::new();
        let mut total_bytes: u64 = 0;
        loop {
            let read_len = source.read(&mut buf)?;
            if read_len == 0 {
                break;
            }
            hasher.update(&buf[..read_len]);
            total_bytes = total_bytes.checked_add(read_len as u64).ok_or_else(|| {
                StoreError::Io(std::io::Error::other("blob length overflowed u64"))
            })?;
        }

        let size_bytes = i64::try_from(total_bytes)
            .map_err(|_| StoreError::Io(std::io::Error::other("blob length exceeds i64::MAX")))?;
        let digest = Digest {
            hash: hex::encode(hasher.finalize()),
            size_bytes,
        };

        let _pin = self.pin_digest(&digest.hash);
        if is_empty_blob(&digest) || self.has_blob(&digest)? {
            return Ok(digest);
        }

        source.seek(SeekFrom::Start(0))?;
        let dest = self.cas_path(&digest.hash);
        let mut staged = aos_fs::StagedFile::new_in(
            &self.root.join("tmp"),
            &dest,
            aos_fs::AtomicWriteOptions::new()
                .mode(0o644)
                .create_parents(true),
        )
        .map_err(Self::map_fs_error)?;

        let mut verify_hasher = Sha256::new();
        let mut copied_bytes: u64 = 0;
        loop {
            let read_len = source.read(&mut buf)?;
            if read_len == 0 {
                break;
            }
            staged
                .write_all(&buf[..read_len])
                .map_err(Self::map_fs_error)?;
            verify_hasher.update(&buf[..read_len]);
            copied_bytes = copied_bytes.checked_add(read_len as u64).ok_or_else(|| {
                StoreError::Io(std::io::Error::other("copied blob length overflowed u64"))
            })?;
        }

        let actual_hash = hex::encode(verify_hasher.finalize());
        if copied_bytes != total_bytes || actual_hash != digest.hash {
            return Err(StoreError::DigestMismatch {
                expected_hash: digest.hash,
                expected_size: digest.size_bytes,
                actual_hash,
                actual_size: i64::try_from(copied_bytes).unwrap_or(i64::MAX),
            });
        }

        staged
            .persist(aos_fs::OverwritePolicy::Replace, aos_fs::Durability::Full)
            .map_err(Self::map_fs_error)?;
        Ok(digest)
    }

    /// Reads and verifies a blob from CAS. Returns `Ok(None)` when absent.
    ///
    /// Bounded to `MAX_IN_MEMORY_BLOB_BYTES` (64 MiB) to prevent unbounded memory
    /// growth on in-memory RPC paths; large blobs should stream through
    /// [`Self::open_blob`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Proto`] if `expected` is malformed,
    /// [`StoreError::DigestMismatch`] if the on-disk blob fails verification
    /// (in which case the corrupted entry is removed), or [`StoreError::Io`]
    /// if reading fails or the blob exceeds 64 MiB.
    pub fn get_blob(&self, expected: &Digest) -> Result<Option<Vec<u8>>, StoreError> {
        expected.validate()?;
        if is_empty_blob(expected) {
            return Ok(Some(Vec::new()));
        }
        let path = self.cas_path(&expected.hash);
        let Some(bytes) = aos_fs::read_regular_optional(
            &path,
            aos_fs::RegularReadOptions::nofollow(MAX_IN_MEMORY_BLOB_BYTES),
        )
        .map_err(Self::map_fs_error)?
        else {
            return Ok(None);
        };
        let actual = Digest::of_bytes(&bytes);
        if actual != *expected {
            remove_file_logged(&path, "corrupted CAS blob");
            return Err(StoreError::DigestMismatch {
                expected_hash: expected.hash.clone(),
                expected_size: expected.size_bytes,
                actual_hash: actual.hash,
                actual_size: actual.size_bytes,
            });
        }
        Ok(Some(bytes))
    }

    /// Reads and decodes a protobuf message stored at `digest` in CAS.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on digest validation, I/O, or decode failure.
    pub fn get_message<M: Message + Default>(
        &self,
        digest: &Digest,
    ) -> Result<Option<M>, StoreError> {
        match self.get_blob(digest)? {
            Some(bytes) => Ok(Some(M::decode(bytes.as_slice())?)),
            None => Ok(None),
        }
    }

    /// Encodes `message` and stores it in CAS, returning its [`Digest`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if writing to CAS fails.
    pub fn put_message<M: Message>(&self, message: &M) -> Result<Digest, StoreError> {
        let bytes = message.encode_to_vec();
        self.put_blob_unverified(&bytes)
    }

    /// Traverses a `Directory` tree rooted at `root_digest`, returning every directory in BFS order.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if any directory digest is invalid or fails verification.
    pub fn collect_tree_directories(
        &self,
        root_digest: &Digest,
    ) -> Result<Option<Vec<Directory>>, StoreError> {
        let mut queue = vec![root_digest.clone()];
        let mut visited = BTreeSet::new();
        let mut directories = Vec::new();
        while let Some(digest) = queue.pop() {
            digest.validate()?;
            if !visited.insert(digest.hash.clone()) {
                continue;
            }
            let Some(dir) = self.get_message::<Directory>(&digest)? else {
                return Ok(None);
            };
            for child in &dir.directories {
                if let Some(child_digest) = &child.digest {
                    queue.push(child_digest.clone());
                }
            }
            directories.push(dir);
        }
        Ok(Some(directories))
    }
}
