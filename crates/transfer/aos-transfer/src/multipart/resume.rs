//! Durable identity-bound checkpoints for multipart transfers.
//!
//! Journals retain provider upload ids and accepted part receipts under the
//! user's cache directory. A changed destination, key, size, or SHA-256 creates
//! a different checkpoint; revision changes reuse only identical objects.
//! The format is private client state:
//!
//! ```json
//! {"upload_id":"provider-id","part_size":8388608,"parts":[[1,"etag"]]}
//! ```

use std::path::PathBuf;

use anyhow::{Context as _, Result};
use aos_fs::{
    AtomicWriteOptions, FileLock, RegularReadOptions, read_regular_optional, write_atomic,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::MultipartSource;

/// Maximum serialized checkpoint file size accepted when reading a durable
/// resume journal (4 MiB).
///
/// Accommodates up to 10,000 multipart part receipts with generous headroom
/// while preventing corrupted or hostile checkpoint files from exhausting RAM.
pub const MAX_CHECKPOINT_BYTES: usize = 4 * 1024 * 1024;

/// Durable multipart session checkpoint persisted between upload attempts.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    /// Provider-assigned multipart upload identifier.
    pub upload_id: String,
    /// Negotiated fixed part size in bytes.
    pub part_size: u64,
    /// Contiguous accepted `(part_number, etag)` receipts.
    pub parts: Vec<(u32, String)>,
}

/// Exclusive, identity-bound checkpoint journal for a single multipart upload.
///
/// Holds an OS advisory lock until this transfer finishes or its process exits.
pub struct ResumeJournal {
    path: PathBuf,
    _lock: FileLock,
}

impl ResumeJournal {
    /// Opens a resume journal under `$XDG_CACHE_HOME/<subdir>` (or
    /// `$HOME/.cache/<subdir>`), taking a non-blocking exclusive advisory lock
    /// bound to `(namespace, path, size, sha256)`.
    ///
    /// # Errors
    ///
    /// Returns an error if neither `XDG_CACHE_HOME` nor `HOME` is set, if the
    /// journal directory or lock file cannot be created, or if another process
    /// already holds the exclusive lock for this exact transfer identity.
    pub fn open_in_cache_subdir(
        subdir: &str,
        namespace: &str,
        path: &str,
        size: u64,
        sha256: &str,
    ) -> Result<Self> {
        let root = std::env::var_os("XDG_CACHE_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".cache")))
            .context("durable uploads require XDG_CACHE_HOME or HOME")?
            .join(subdir);
        Self::open_at(root, namespace, path, size, sha256)
    }

    /// Opens a resume journal rooted at `root`, taking a non-blocking exclusive
    /// advisory lock bound to `(namespace, path, size, sha256)`.
    ///
    /// # Errors
    ///
    /// Returns an error if `root` cannot be created or restricted to mode
    /// `0o700`, if the lock file cannot be opened, or if another process
    /// already holds the exclusive lock for this exact transfer identity.
    pub fn open_at(
        root: PathBuf,
        namespace: &str,
        path: &str,
        size: u64,
        sha256: &str,
    ) -> Result<Self> {
        create_private_dir(&root)?;

        let identity = serde_json::to_vec(&(namespace, path, size, sha256))?;
        let key = aos_core::digest::sha256_hex(&identity);

        let mut lock_options = std::fs::OpenOptions::new();
        lock_options
            .create(true)
            .truncate(false)
            .read(true)
            .write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            lock_options.mode(0o600);
        }
        let lock_file = lock_options
            .open(root.join(format!("{key}.lock")))
            .context("opening durable upload journal lock")?;
        let lock = FileLock::try_lock_exclusive(lock_file)
            .context("another process is transferring this exact object")?;

        Ok(Self {
            path: root.join(format!("{key}.json")),
            _lock: lock,
        })
    }

    /// Reads and decodes the persisted checkpoint, returning `Ok(None)` when no
    /// checkpoint file exists yet.
    ///
    /// Rejects symlinks, non-regular files, and files exceeding
    /// [`MAX_CHECKPOINT_BYTES`].
    ///
    /// # Errors
    ///
    /// Returns an error if reading the checkpoint fails, if it exceeds
    /// [`MAX_CHECKPOINT_BYTES`], or if the JSON payload is malformed.
    pub fn read(&self) -> Result<Option<Checkpoint>> {
        let Some(bytes) = read_regular_optional(
            &self.path,
            RegularReadOptions::nofollow(MAX_CHECKPOINT_BYTES),
        )
        .context("reading durable multipart checkpoint")?
        else {
            return Ok(None);
        };
        let checkpoint =
            serde_json::from_slice(&bytes).context("decoding durable multipart checkpoint")?;
        Ok(Some(checkpoint))
    }

    /// Atomically persists `checkpoint` with private `0o600` permissions.
    ///
    /// # Errors
    ///
    /// Returns an error if JSON serialization or atomic replacement fails.
    pub fn write(&self, checkpoint: &Checkpoint) -> Result<()> {
        let bytes = serde_json::to_vec(checkpoint)?;
        write_atomic(&self.path, &bytes, AtomicWriteOptions::new().mode(0o600))
            .context("replacing durable multipart checkpoint")?;
        Ok(())
    }

    /// Removes the persisted checkpoint file if it exists.
    ///
    /// # Errors
    ///
    /// Returns an error if removing the file fails for any reason other than
    /// `NotFound`.
    pub fn clear(&self) -> Result<()> {
        match std::fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error).context("removing completed multipart checkpoint"),
        }
    }
}

/// Creates `root` recursively with owner-only `0o700` permissions on Unix.
fn create_private_dir(root: &std::path::Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(root)
            .context("creating durable upload journal directory")?;
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700))
            .context("setting permissions on durable upload journal directory")?;
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(root).context("creating durable upload journal directory")?;
    }
    Ok(())
}

/// Computes the exact byte length and lowercase hex SHA-256 of a rewindable
/// [`MultipartSource`] without advancing a Unix file handle's cursor.
///
/// # Errors
///
/// Returns an error if opening, cloning, reading, or seeking the source fails,
/// or if the source length overflows `u64`.
pub fn source_identity(source: &MultipartSource) -> Result<(u64, String)> {
    let mut hasher = Sha256::new();
    let mut size = 0_u64;
    let file = match source {
        MultipartSource::Bytes(bytes) => {
            return Ok((
                u64::try_from(bytes.len())?,
                aos_core::digest::sha256_hex(bytes),
            ));
        }
        MultipartSource::File(path) => std::fs::File::open(path)?,
        MultipartSource::FileHandle(file) => file.try_clone()?,
    };
    // A cloned descriptor shares its cursor, so read_at leaves the pinned source
    // cursor untouched and makes identity inspection independent of prior reads.
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt as _;
        let mut buffer = [0_u8; 128 * 1024];
        loop {
            let count = file.read_at(&mut buffer, size)?;
            if count == 0 {
                break;
            }
            hasher.update(&buffer[..count]);
            size = size
                .checked_add(u64::try_from(count)?)
                .context("upload size overflow")?;
        }
    }
    #[cfg(not(unix))]
    {
        use std::io::{Read as _, Seek as _, SeekFrom};
        let mut file = file;
        file.seek(SeekFrom::Start(0))?;
        let mut buffer = [0_u8; 128 * 1024];
        loop {
            let count = file.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            hasher.update(&buffer[..count]);
            size = size
                .checked_add(u64::try_from(count)?)
                .context("upload size overflow")?;
        }
    }
    Ok((size, aos_core::digest::encode_hex(&hasher.finalize())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_checkpoint_read_write_clear() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("nested/journals");
        let journal = ResumeJournal::open_at(root.clone(), "ns", "nar/obj", 1024, "deadbeef")?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&root)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }

        assert!(journal.read()?.is_none());

        let checkpoint = Checkpoint {
            upload_id: "upload-1".to_string(),
            part_size: 8 * 1024 * 1024,
            parts: vec![(1, "etag-1".to_string()), (2, "etag-2".to_string())],
        };
        journal.write(&checkpoint)?;

        let loaded = journal.read()?.context("expected persisted checkpoint")?;
        assert_eq!(loaded.upload_id, "upload-1");
        assert_eq!(loaded.part_size, 8 * 1024 * 1024);
        assert_eq!(loaded.parts, checkpoint.parts);

        journal.clear()?;
        assert!(journal.read()?.is_none());
        journal.clear()?;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn resume_journal_releases_lock_despite_a_retained_descriptor() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let journal = ResumeJournal::open_at(dir.path().to_path_buf(), "ns", "obj.nar", 42, "abc")?;
        let inherited = journal._lock.file().try_clone()?;

        assert!(
            ResumeJournal::open_at(dir.path().to_path_buf(), "ns", "obj.nar", 42, "abc").is_err()
        );
        drop(journal);

        let next = ResumeJournal::open_at(dir.path().to_path_buf(), "ns", "obj.nar", 42, "abc")?;
        assert!(
            ResumeJournal::open_at(dir.path().to_path_buf(), "ns", "obj.nar", 42, "abc").is_err()
        );
        drop(next);
        drop(inherited);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn resume_journal_rejects_symlink_checkpoint() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let target = dir.path().join("target.json");
        std::fs::write(&target, br#"{"upload_id":"x","part_size":1,"parts":[]}"#)?;

        let journal = ResumeJournal::open_at(dir.path().to_path_buf(), "ns", "sym.nar", 1, "abc")?;
        std::os::unix::fs::symlink(&target, &journal.path)?;

        assert!(journal.read().is_err());
        Ok(())
    }

    #[test]
    fn source_identity_matches_across_bytes_file_and_handle() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("payload.bin");
        let payload = b"multipart source identity payload".to_vec();
        std::fs::write(&path, &payload)?;

        let from_bytes = source_identity(&MultipartSource::bytes(payload.clone()))?;
        let from_file = source_identity(&MultipartSource::File(path.clone()))?;
        let handle = std::fs::File::open(&path)?;
        let from_handle = source_identity(&MultipartSource::file(handle))?;

        assert_eq!(from_bytes.0, payload.len() as u64);
        assert_eq!(from_bytes, from_file);
        assert_eq!(from_file, from_handle);
        Ok(())
    }
}
