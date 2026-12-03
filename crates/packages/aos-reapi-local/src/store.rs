//! Content-addressable blob storage and ActionCache persistence.
//!
//! Blobs live under `<root>/cas/<hh>/<hash>` (matching Bazel's disk-cache CAS
//! layout) and ActionCache records under `<root>/ac/<hh>/<hash>`. Every write
//! hashes content into a temporary file under `<root>/tmp/` and atomically
//! renames it into place. Reads re-verify SHA-256 digests so corrupted cache
//! entries fail closed instead of propagating bad build artifacts.

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use prost::Message;
use tempfile::NamedTempFile;
use thiserror::Error;

use crate::proto::{ActionResult, Digest, Directory, ProtoError, Tree};

/// SHA-256 hex digest of the 0-byte empty blob.
///
/// Per REAPI v2, clients may omit uploading the empty blob to CAS while still
/// referencing it in `ActionResult.stdout_digest`, `stderr_digest`, or empty
/// output files.
const EMPTY_BLOB_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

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
    #[error("digest mismatch: expected {expected_hash}/{expected_size}, got {actual_hash}/{actual_size}")]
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

/// On-disk content-addressable store and action cache.
#[derive(Debug, Clone)]
pub struct LocalStore {
    root: PathBuf,
    max_size_bytes: Option<u64>,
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
        })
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

    fn atomic_write(&self, destination: &Path, bytes: &[u8]) -> Result<(), StoreError> {
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut temp = NamedTempFile::new_in(self.root.join("tmp"))?;
        temp.write_all(bytes)?;
        temp.as_file().sync_data()?;
        temp.persist(destination).map_err(|err| err.error)?;
        Ok(())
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

    /// Reads and verifies a blob from CAS. Returns `Ok(None)` when absent.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Proto`] if `expected` is malformed,
    /// [`StoreError::DigestMismatch`] if the on-disk blob fails verification
    /// (in which case the corrupted entry is removed), or [`StoreError::Io`].
    pub fn get_blob(&self, expected: &Digest) -> Result<Option<Vec<u8>>, StoreError> {
        expected.validate()?;
        if is_empty_blob(expected) {
            return Ok(Some(Vec::new()));
        }
        let path = self.cas_path(&expected.hash);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(StoreError::Io(err)),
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
    pub fn get_message<M: Message + Default>(&self, digest: &Digest) -> Result<Option<M>, StoreError> {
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
    pub fn collect_tree_directories(&self, root_digest: &Digest) -> Result<Option<Vec<Directory>>, StoreError> {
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
            let _ = self.prune_if_over_limit(limit);
        }
        Ok(())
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
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(StoreError::Io(err)),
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
            if fs::remove_file(&path).is_ok() {
                total_bytes = total_bytes.saturating_sub(size);
            }
        }
        Ok(())
    }
}
