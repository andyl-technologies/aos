//! Content-addressable blob storage and ActionCache persistence.
//!
//! Blobs live under `<root>/cas/<hh>/<hash>` (matching Bazel's disk-cache CAS
//! layout) and ActionCache records under `<root>/ac/<hh>/<hash>`. Every write
//! hashes content into a temporary file under `<root>/tmp/` and atomically
//! renames it into place. Reads re-verify SHA-256 digests so corrupted cache
//! entries fail closed instead of propagating bad build artifacts.
//!
//! Submodules:
//! - `cas`: content-addressable blob reads, writes, streaming, and tree walks.
//! - `action_cache`: ActionCache persistence, blob verification, and cache pruning.

mod action_cache;
mod cas;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use thiserror::Error;

use crate::proto::{Digest, ProtoError};

pub use cas::{OpenedBlob, StreamingBlobWriter};

/// SHA-256 hex digest of the 0-byte empty blob.
///
/// Per REAPI v2, clients may omit uploading the empty blob to CAS while still
/// referencing it in `ActionResult.stdout_digest`, `stderr_digest`, or empty
/// output files.
const EMPTY_BLOB_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

pub(super) fn is_empty_blob(digest: &Digest) -> bool {
    digest.size_bytes == 0 && digest.hash == EMPTY_BLOB_SHA256
}

/// Removes `path`, logging any failure other than `NotFound` to stderr.
///
/// Returns `true` when the file was removed by this call.
pub(super) fn remove_file_logged(path: &Path, reason: &str) -> bool {
    match fs::remove_file(path) {
        Ok(()) => true,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => {
            eprintln!(
                "aos-reapi-local: warning: failed to remove {reason} {}: {err}",
                path.display()
            );
            false
        }
    }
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
pub(super) struct StoreRuntimeState {
    pub(super) prune_running: AtomicBool,
    pub(super) last_prune: Mutex<Option<Instant>>,
    pub(super) active_digests: Mutex<BTreeMap<String, usize>>,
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

/// On-disk content-addressable store and action cache.
#[derive(Debug, Clone)]
pub struct LocalStore {
    pub(super) root: PathBuf,
    pub(super) max_size_bytes: Option<u64>,
    pub(super) state: Arc<StoreRuntimeState>,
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

    /// Returns the filesystem root directory of this store.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    pub(super) fn cas_path(&self, hash: &str) -> PathBuf {
        self.root.join("cas").join(&hash[..2]).join(hash)
    }

    pub(super) fn ac_path(&self, hash: &str) -> PathBuf {
        self.root.join("ac").join(&hash[..2]).join(hash)
    }

    pub(super) fn map_fs_error(err: aos_fs::FsError) -> StoreError {
        match err {
            aos_fs::FsError::Io { source, .. } => StoreError::Io(source),
            other => StoreError::Io(std::io::Error::other(other.to_string())),
        }
    }

    pub(super) fn atomic_write(&self, destination: &Path, bytes: &[u8]) -> Result<(), StoreError> {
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
}

#[cfg(test)]
mod tests {
    use super::cas::STREAM_COPY_CHUNK_BYTES;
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
