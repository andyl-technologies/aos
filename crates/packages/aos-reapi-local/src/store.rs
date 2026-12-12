//! Content-addressable blob storage and ActionCache persistence.
//!
//! Blobs live under `<root>/cas/<hh>/<hash>` (matching Bazel's disk-cache CAS
//! layout) and ActionCache records under `<root>/ac/<hh>/<hash>`. Every write
//! hashes content into a temporary file under `<root>/tmp/` and atomically
//! renames it into place. Reads re-verify SHA-256 digests so corrupted cache
//! entries fail closed instead of propagating bad build artifacts.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use prost::Message;
use sha2::{Digest as _, Sha256};
use tempfile::NamedTempFile;
use thiserror::Error;

use crate::proto::{ActionResult, Digest, Directory, ProtoError, Tree};

/// Minimum interval between background cache pruning sweeps.
const PRUNE_MIN_INTERVAL: Duration = Duration::from_secs(5);

/// Maximum size in bytes for a CAS blob read fully into memory via
/// [`LocalStore::get_blob`]. Larger blobs must stream through
/// [`LocalStore::open_blob`] (`ByteStream/Read`).
const MAX_IN_MEMORY_BLOB_BYTES: usize = 64 * 1024 * 1024;

/// Maximum size in bytes for an on-disk `ActionResult` protobuf payload read
/// via [`LocalStore::get_action_result`].
const MAX_ACTION_RESULT_BYTES: usize = 16 * 1024 * 1024;

/// Chunk size used when streaming files into CAS via
/// [`LocalStore::put_blob_from_file`].
const STREAM_COPY_CHUNK_BYTES: usize = 64 * 1024;

/// SHA-256 hex digest of the 0-byte empty blob.
///
/// Per REAPI v2, clients may omit uploading the empty blob to CAS while still
/// referencing it in `ActionResult.stdout_digest`, `stderr_digest`, or empty
/// output files.
const EMPTY_BLOB_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn is_empty_blob(digest: &Digest) -> bool {
    digest.size_bytes == 0 && digest.hash == EMPTY_BLOB_SHA256
}

/// Errors produced by CAS and ActionCache storage operations.
#[derive(Debug, Error)]
pub enum StoreError {
    /// Requested digest or protobuf payload is invalid.
    #[error(transparent)]
    Proto(#[from] ProtoError),
    /// Blob content did not match the requested SHA-256 digest or length.
    #[error(
        "digest mismatch: expected {expected_hash}/{expected_size}, got {actual_hash}/{actual_size}"
    )]
    DigestMismatch {
        /// Expected SHA-256 hash.
        expected_hash: String,
        /// Expected byte length.
        expected_size: i64,
        /// Computed SHA-256 hash.
        actual_hash: String,
        /// Computed byte length.
        actual_size: i64,
    },
    /// Underlying filesystem error.
    #[error("store I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Protobuf decoding failure on a stored or submitted message.
    #[error("protobuf decode error: {0}")]
    Decode(#[from] prost::DecodeError),
}

#[derive(Debug, Default)]
struct StoreRuntimeState {
    prune_running: AtomicBool,
    last_prune: Mutex<Option<Instant>>,
    active_digests: Mutex<BTreeMap<String, usize>>,
}

/// RAII guard that pins a digest hash against background pruning while active.
#[derive(Debug)]
pub struct DigestPin {
    state: Arc<StoreRuntimeState>,
    hash: String,
}

impl Drop for DigestPin {
    fn drop(&mut self) {
        if let Ok(mut active) = self.state.active_digests.lock()
            && let Some(count) = active.get_mut(&self.hash)
        {
            if *count <= 1 {
                active.remove(&self.hash);
            } else {
                *count -= 1;
            }
        }
    }
}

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

/// On-disk content-addressable store and action cache.
#[derive(Debug, Clone)]
pub struct LocalStore {
    root: PathBuf,
    max_size_bytes: Option<u64>,
    state: Arc<StoreRuntimeState>,
}

impl LocalStore {
    /// Opens or initializes a local CAS/AC store at `root`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Io`] if required subdirectories cannot be created.
    pub fn open(root: PathBuf, max_size_bytes: Option<u64>) -> Result<Self, StoreError> {
        fs::create_dir_all(root.join("cas"))?;
        fs::create_dir_all(root.join("ac"))?;
        fs::create_dir_all(root.join("tmp"))?;
        Ok(Self {
            root,
            max_size_bytes,
            state: Arc::new(StoreRuntimeState::default()),
        })
    }

    /// Pins `hash` so background pruning will not remove it until the guard drops.
    #[must_use]
    pub fn pin_digest(&self, hash: &str) -> DigestPin {
        if let Ok(mut active) = self.state.active_digests.lock() {
            *active.entry(hash.to_owned()).or_insert(0) += 1;
        }
        DigestPin {
            state: Arc::clone(&self.state),
            hash: hash.to_owned(),
        }
    }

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
            let _ = fs::remove_file(&path);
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

    /// Returns the filesystem root directory of this store.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn cas_path(&self, hash: &str) -> PathBuf {
        self.root.join("cas").join(&hash[..2]).join(hash)
    }

    fn ac_path(&self, hash: &str) -> PathBuf {
        self.root.join("ac").join(&hash[..2]).join(hash)
    }

    fn map_fs_error(err: aos_fs::FsError) -> StoreError {
        match err {
            aos_fs::FsError::Io { source, .. } => StoreError::Io(source),
            other => StoreError::Io(std::io::Error::other(other.to_string())),
        }
    }

    fn atomic_write(&self, destination: &Path, bytes: &[u8]) -> Result<(), StoreError> {
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent)?;
        }
        aos_fs::write_atomic(
            destination,
            bytes,
            aos_fs::AtomicWriteOptions::new().mode(0o644),
        )
        .map_err(Self::map_fs_error)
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
    /// Bounded to [`MAX_IN_MEMORY_BLOB_BYTES`] to prevent unbounded memory
    /// growth on in-memory RPC paths; large blobs should stream through
    /// [`Self::open_blob`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Proto`] if `expected` is malformed,
    /// [`StoreError::DigestMismatch`] if the on-disk blob fails verification
    /// (in which case the corrupted entry is removed), or [`StoreError::Io`]
    /// if reading fails or the blob exceeds [`MAX_IN_MEMORY_BLOB_BYTES`].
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
            let _ = fs::remove_file(&path);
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

    /// Stores an [`ActionResult`] in the ActionCache keyed by `action_digest`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if `action_digest` is invalid or persistence fails.
    pub fn put_action_result(
        &self,
        action_digest: &Digest,
        result: &ActionResult,
    ) -> Result<(), StoreError> {
        action_digest.validate()?;
        let bytes = result.encode_to_vec();
        let path = self.ac_path(&action_digest.hash);
        self.atomic_write(&path, &bytes)?;
        if let Some(limit) = self.max_size_bytes {
            self.schedule_prune_if_over_limit(limit);
        }
        Ok(())
    }

    fn schedule_prune_if_over_limit(&self, limit: u64) {
        // Local daemon cache-prune throttle; not part of Crucible deterministic state.
        #[allow(clippy::disallowed_methods)]
        let now = Instant::now();
        {
            let Ok(last) = self.state.last_prune.lock() else {
                return;
            };
            if let Some(prev) = *last
                && now.duration_since(prev) < PRUNE_MIN_INTERVAL
            {
                return;
            }
        }
        if self
            .state
            .prune_running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        if let Ok(mut last) = self.state.last_prune.lock() {
            *last = Some(now);
        }

        let store = self.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn_blocking(move || {
                if let Err(err) = store.prune_if_over_limit(limit) {
                    eprintln!("aos-reapi-local: warning: failed to prune CAS store: {err}");
                }
                store.state.prune_running.store(false, Ordering::Release);
            });
        } else {
            if let Err(err) = store.prune_if_over_limit(limit) {
                eprintln!("aos-reapi-local: warning: failed to prune CAS store: {err}");
            }
            store.state.prune_running.store(false, Ordering::Release);
        }
    }

    /// Retrieves an [`ActionResult`] only if all referenced CAS blobs still exist.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] on malformed digests or I/O errors. Missing or
    /// incomplete entries return `Ok(None)`.
    pub fn get_action_result(
        &self,
        action_digest: &Digest,
    ) -> Result<Option<ActionResult>, StoreError> {
        action_digest.validate()?;
        let path = self.ac_path(&action_digest.hash);
        let Some(bytes) = aos_fs::read_regular_optional(
            &path,
            aos_fs::RegularReadOptions::nofollow(MAX_ACTION_RESULT_BYTES),
        )
        .map_err(Self::map_fs_error)?
        else {
            return Ok(None);
        };
        let Ok(result) = ActionResult::decode(bytes.as_slice()) else {
            let _ = fs::remove_file(&path);
            return Ok(None);
        };
        if !self.verify_action_result_blobs(&result)? {
            let _ = fs::remove_file(&path);
            return Ok(None);
        }
        Ok(Some(result))
    }

    /// Checks that every blob referenced by `result` (including output trees) exists in CAS.
    fn verify_action_result_blobs(&self, result: &ActionResult) -> Result<bool, StoreError> {
        if let Some(digest) = &result.stdout_digest
            && !self.has_blob(digest)?
        {
            return Ok(false);
        }
        if let Some(digest) = &result.stderr_digest
            && !self.has_blob(digest)?
        {
            return Ok(false);
        }
        for file in &result.output_files {
            if let Some(digest) = &file.digest
                && !self.has_blob(digest)?
            {
                return Ok(false);
            }
        }
        for dir in &result.output_directories {
            if let Some(tree_digest) = &dir.tree_digest {
                let Some(tree) = self.get_message::<Tree>(tree_digest)? else {
                    return Ok(false);
                };
                if let Some(root) = &tree.root
                    && !self.verify_directory_files(root)?
                {
                    return Ok(false);
                }
                for child in &tree.children {
                    if !self.verify_directory_files(child)? {
                        return Ok(false);
                    }
                }
            }
            if let Some(root_digest) = &dir.root_directory_digest
                && !self.has_blob(root_digest)?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn verify_directory_files(&self, dir: &Directory) -> Result<bool, StoreError> {
        for file in &dir.files {
            if let Some(digest) = &file.digest
                && !self.has_blob(digest)?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn prune_if_over_limit(&self, limit: u64) -> Result<(), StoreError> {
        let mut entries = Vec::new();
        let mut total_bytes: u64 = 0;
        for bucket in ["cas", "ac"] {
            let bucket_dir = self.root.join(bucket);
            let Ok(shards) = fs::read_dir(&bucket_dir) else {
                continue;
            };
            for shard in shards.flatten() {
                let Ok(files) = fs::read_dir(shard.path()) else {
                    continue;
                };
                for file in files.flatten() {
                    let Ok(meta) = file.metadata() else {
                        continue;
                    };
                    if !meta.is_file() {
                        continue;
                    }
                    let size = meta.len();
                    let modified = meta.modified().ok();
                    total_bytes = total_bytes.saturating_add(size);
                    entries.push((modified, size, file.path()));
                }
            }
        }
        if total_bytes <= limit {
            return Ok(());
        }
        entries.sort_by_key(|a| a.0);
        for (_, size, path) in entries {
            if total_bytes <= limit {
                break;
            }
            if let Some(name) = path.file_name().and_then(|n| n.to_str())
                && self
                    .state
                    .active_digests
                    .lock()
                    .is_ok_and(|active| active.contains_key(name))
            {
                continue;
            }
            if fs::remove_file(&path).is_ok() {
                total_bytes = total_bytes.saturating_sub(size);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streaming_blob_writer_enforces_size_limit_and_verifies_digest() {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalStore::open(dir.path().to_path_buf(), None).unwrap();
        let payload = b"streamed-blob-payload";
        let digest = Digest::of_bytes(payload);

        let mut writer = store.begin_blob_write(&digest).unwrap();
        writer.write_chunk(&payload[..8]).unwrap();
        writer.write_chunk(&payload[8..]).unwrap();
        // Extra byte must fail immediately.
        assert!(matches!(
            writer.write_chunk(b"!"),
            Err(StoreError::DigestMismatch { .. })
        ));
        writer.finish().unwrap();

        assert_eq!(store.get_blob(&digest).unwrap().unwrap(), payload);
    }

    #[test]
    fn prune_skips_pinned_active_digests() {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalStore::open(dir.path().to_path_buf(), Some(1)).unwrap();
        let d1 = store.put_blob_unverified(b"first-blob-data").unwrap();
        let d2 = store.put_blob_unverified(b"second-blob-data").unwrap();

        let _pin = store.pin_digest(&d1.hash);
        store.prune_if_over_limit(1).unwrap();

        assert!(
            store.has_blob(&d1).unwrap(),
            "pinned digest must survive prune"
        );
        assert!(
            !store.has_blob(&d2).unwrap(),
            "unpinned digest should be pruned"
        );
    }

    #[test]
    fn put_blob_from_file_streams_and_verifies_contents() {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalStore::open(dir.path().join("store"), None).unwrap();

        let payload = vec![0x5au8; STREAM_COPY_CHUNK_BYTES * 2 + 17];
        let src = dir.path().join("artifact.bin");
        fs::write(&src, &payload).unwrap();

        let digest = store.put_blob_from_file(&src).unwrap();
        assert_eq!(digest, Digest::of_bytes(&payload));
        assert_eq!(store.get_blob(&digest).unwrap().unwrap(), payload);

        // Second call hits existing blob without error.
        let again = store.put_blob_from_file(&src).unwrap();
        assert_eq!(again, digest);

        // Empty file returns canonical empty digest.
        let empty = dir.path().join("empty.bin");
        fs::write(&empty, b"").unwrap();
        let empty_digest = store.put_blob_from_file(&empty).unwrap();
        assert_eq!(empty_digest, Digest::of_bytes(b""));
    }
}
