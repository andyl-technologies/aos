//! Local POSIX filesystem [`ObjectStore`] backend (`FsStore`).
//!
//! # On-disk layout
//!
//! ```text
//! <root>/
//!   objects/   logical keys encoded with `d_<dir>/.../f_<leaf>.<ext>`
//!              and 24-byte metadata sidecars `m_<leaf>.<ext>`
//!   locks/     bounded 256-shard `flock` table (`00.lock` .. `ff.lock`)
//!   tmp/       staging files for atomic `linkat` / `rename`
//! ```
//!
//! Prefixing every intermediate directory segment with `d_` and every leaf file
//! with `f_<leaf>.<ext>` (using `.ref` for refs, `.log` for ref logs, and
//! `.obj` for all other keys) guarantees a collision-free bijection on POSIX
//! filesystems: `public/refs/heads/a` and `public/refs/heads/a/b` (or even
//! `public/refs/heads/a.ref` and `public/refs/heads/a.ref/b`) never collide as
//! file versus directory.
//!
//! # Atomicity and durability
//!
//! - `create`: exclusive shard `flock` -> create & `fsync` every newly created
//!   ancestor directory -> write staging file -> `fsync(tmp)` ->
//!   `linkat(tmp, target)` (atomic `EEXIST` -> [`CreateOutcome::Taken`], never
//!   overwriting) -> unlink staging file -> atomically write metadata sidecar
//!   `(gen=1, created, modified)` -> `fsync(parent_dir)` -> release lock.
//! - `swap`: exclusive shard `flock` -> stream-verify current ETag ->
//!   write staging file -> `fsync(tmp)` -> atomic `rename(tmp, target)` ->
//!   atomically update metadata sidecar `(gen+1, created, modified)` ->
//!   `fsync(parent_dir)` -> release lock.
//! - `delete`: exclusive shard `flock` -> `remove_file` data + sidecar
//!   (idempotent on `NotFound`) -> `fsync(parent_dir)` -> release lock.
//! - `get` / `head`: shared shard `flock` -> `open` + `fstat` on the same open
//!   file descriptor (`head` streams with a fixed 64 KiB buffer without loading
//!   multi-GiB packs into heap RAM).

use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use async_trait::async_trait;
use bytes::Bytes;
use rustix::fs::{AtFlags, CWD, FlockOperation, Mode, OFlags, flock, fsync, linkat, openat};
use rustix::io::Errno;

use crate::backend::ObjectStore;
use crate::clock::{Clock, NonceSource, OsNonceSource, SystemClock};
use crate::error::StoreError;
use crate::model::{CreateOutcome, GetResult, HeadResult, ListEntry, SwapOutcome};

/// Fixed streaming buffer size (64 KiB) used by [`FsStore::head`] and [`FsStore::swap`].
const STREAM_BUF_SIZE: usize = 64 * 1024;

/// Fixed byte length of a metadata sidecar (`gen: u64`, `created: u64`, `modified: u64`).
const META_LEN: usize = 24;

/// Local POSIX filesystem implementation of [`ObjectStore`].
#[derive(Clone)]
pub struct FsStore {
    root: PathBuf,
    clock: Arc<dyn Clock>,
    nonces: Arc<dyn NonceSource>,
}

impl std::fmt::Debug for FsStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FsStore").field("root", &self.root).finish()
    }
}

impl FsStore {
    /// Opens or initializes a local filesystem object store at `root` using
    /// [`SystemClock`] and [`OsNonceSource`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Io`] if the required directories cannot be created.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, StoreError> {
        Self::with_clock_and_nonces(
            root,
            Arc::new(SystemClock::new()),
            Arc::new(OsNonceSource::new()),
        )
    }

    /// Opens or initializes a local filesystem object store at `root` with
    /// explicit [`Clock`] and [`NonceSource`] implementations.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Io`] if the required directories cannot be created.
    pub fn with_clock_and_nonces(
        root: impl Into<PathBuf>,
        clock: Arc<dyn Clock>,
        nonces: Arc<dyn NonceSource>,
    ) -> Result<Self, StoreError> {
        let root = root.into();
        fs::create_dir_all(root.join("objects"))?;
        fs::create_dir_all(root.join("locks"))?;
        fs::create_dir_all(root.join("tmp"))?;
        Ok(Self {
            root,
            clock,
            nonces,
        })
    }

    /// Returns the root directory of this filesystem store.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn objects_dir(&self) -> PathBuf {
        self.root.join("objects")
    }

    fn tmp_dir(&self) -> PathBuf {
        self.root.join("tmp")
    }

    /// Maps `key` onto a bounded 256-entry shard lockfile (`locks/00.lock`..`ff.lock`)
    /// so transient keys such as `PROBE/<nonce>` never leak lockfiles.
    fn lock_path(&self, key: &str) -> PathBuf {
        let shard = blake3::hash(key.as_bytes()).as_bytes()[0];
        self.root.join("locks").join(format!("{shard:02x}.lock"))
    }
}

/// RAII guard for a shard `flock` file descriptor.
struct ShardLock {
    file: Option<File>,
}

impl ShardLock {
    fn acquire(lock_path: &Path, op: FlockOperation) -> Result<Self, StoreError> {
        let file = match op {
            FlockOperation::LockShared => match OpenOptions::new().read(true).open(lock_path) {
                Ok(f) => f,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    match OpenOptions::new()
                        .read(true)
                        .write(true)
                        .create(true)
                        .truncate(false)
                        .open(lock_path)
                    {
                        Ok(f) => f,
                        Err(create_err)
                            if matches!(
                                create_err.kind(),
                                std::io::ErrorKind::PermissionDenied
                                    | std::io::ErrorKind::ReadOnlyFilesystem
                            ) =>
                        {
                            // Read-only reader on a shard with no lockfile yet: atomic
                            // `linkat`/`rename` makes unlocked reads crash-consistent.
                            return Ok(Self { file: None });
                        }
                        Err(create_err) => return Err(create_err.into()),
                    }
                }
                Err(err) => return Err(err.into()),
            },
            _ => OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(lock_path)?,
        };
        let op_name = match op {
            FlockOperation::LockShared => "flock(LOCK_SH)",
            FlockOperation::LockExclusive => "flock(LOCK_EX)",
            _ => "flock",
        };
        flock(&file, op).map_err(|errno| StoreError::from_errno(op_name, errno))?;
        Ok(Self { file: Some(file) })
    }
}

impl Drop for ShardLock {
    fn drop(&mut self) {
        if let Some(ref file) = self.file {
            let _ = flock(file, FlockOperation::Unlock);
        }
    }
}

/// Per-object metadata stored in `m_<leaf>.<ext>` alongside `f_<leaf>.<ext>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ObjectMeta {
    generation: u64,
    created: u64,
    modified: u64,
}

impl ObjectMeta {
    fn encode(self) -> [u8; META_LEN] {
        let mut buf = [0u8; META_LEN];
        buf[0..8].copy_from_slice(&self.generation.to_le_bytes());
        buf[8..16].copy_from_slice(&self.created.to_le_bytes());
        buf[16..24].copy_from_slice(&self.modified.to_le_bytes());
        buf
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != META_LEN {
            return None;
        }
        let generation = u64::from_le_bytes(bytes[0..8].try_into().ok()?);
        let created = u64::from_le_bytes(bytes[8..16].try_into().ok()?);
        let modified = u64::from_le_bytes(bytes[16..24].try_into().ok()?);
        Some(Self {
            generation,
            created,
            modified,
        })
    }
}

fn leaf_extension(parts: &[&str]) -> &'static str {
    let area = match parts {
        ["public", area, ..] => Some(*area),
        ["private", _, area, ..] => Some(*area),
        _ => None,
    };
    match area {
        Some("refs") => "ref",
        Some("logs") => "log",
        _ => "obj",
    }
}

fn encode_key_paths(objects_dir: &Path, key: &str) -> Result<(PathBuf, PathBuf), StoreError> {
    if key.is_empty() || key.starts_with('/') || key.ends_with('/') {
        return Err(StoreError::InvalidBackendKey {
            key: key.to_owned(),
            reason: "key must be non-empty without leading or trailing slash",
        });
    }
    let parts: Vec<&str> = key.split('/').collect();
    for &part in &parts {
        if part.is_empty()
            || part == "."
            || part == ".."
            || part.contains('\0')
            || part.contains('\\')
        {
            return Err(StoreError::InvalidBackendKey {
                key: key.to_owned(),
                reason: "invalid path component in key",
            });
        }
    }

    let ext = leaf_extension(&parts);
    let mut dir_path = objects_dir.to_path_buf();
    let Some((&leaf, dirs)) = parts.split_last() else {
        return Err(StoreError::InvalidBackendKey {
            key: key.to_owned(),
            reason: "empty key components",
        });
    };
    for dir in dirs {
        dir_path.push(format!("d_{dir}"));
    }
    let data_path = dir_path.join(format!("f_{leaf}.{ext}"));
    let meta_path = dir_path.join(format!("m_{leaf}.{ext}"));
    Ok((data_path, meta_path))
}

fn decode_leaf_name(name: &str) -> Option<(&str, &str)> {
    let rest = name.strip_prefix("f_")?;
    for ext in ["ref", "log", "obj"] {
        if let Some(leaf) = rest.strip_suffix(&format!(".{ext}")) {
            return Some((leaf, ext));
        }
    }
    None
}

fn format_etag(hash: &blake3::Hash, generation: u64) -> String {
    format!("{}-{generation}", hash.to_hex())
}

fn compute_etag(bytes: &[u8], generation: u64) -> String {
    format_etag(&blake3::hash(bytes), generation)
}

fn stream_hash_file(file: &mut File) -> Result<blake3::Hash, StoreError> {
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; STREAM_BUF_SIZE];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize())
}

fn system_time_to_secs(time: std::time::SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |dur| dur.as_secs())
}

fn read_sidecar_meta(meta_path: &Path) -> Option<ObjectMeta> {
    let bytes = fs::read(meta_path).ok()?;
    ObjectMeta::decode(&bytes)
}

fn resolve_meta(meta_path: &Path, fs_meta: &fs::Metadata) -> ObjectMeta {
    if let Some(sidecar) = read_sidecar_meta(meta_path) {
        return sidecar;
    }
    let modified = fs_meta.modified().map(system_time_to_secs).unwrap_or(0);
    let created = fs_meta
        .created()
        .map(system_time_to_secs)
        .unwrap_or(modified);
    ObjectMeta {
        generation: 0,
        created,
        modified,
    }
}

fn fsync_dir(dir: &Path) -> Result<(), StoreError> {
    let fd = openat(
        CWD,
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| StoreError::from_errno("openat(dir)", errno))?;
    fsync(&fd).map_err(|errno| StoreError::from_errno("fsync(dir)", errno))
}

/// Creates `target_parent` under `objects_dir` and calls `fsync` on every newly
/// created directory as well as the existing ancestor that received the new
/// directory entry.
fn create_dir_all_and_fsync(objects_dir: &Path, target_parent: &Path) -> Result<(), StoreError> {
    let mut missing = Vec::new();
    let mut cursor = target_parent.to_path_buf();

    while cursor != objects_dir && !cursor.exists() {
        missing.push(cursor.clone());
        let Some(parent) = cursor.parent() else {
            break;
        };
        cursor = parent.to_path_buf();
    }

    if missing.is_empty() {
        return Ok(());
    }

    let existing_ancestor = cursor;
    missing.reverse();

    for dir in &missing {
        match fs::create_dir(dir) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(StoreError::Io(err)),
        }
    }

    fsync_dir(&existing_ancestor)?;
    for dir in &missing {
        fsync_dir(dir)?;
    }

    Ok(())
}

fn write_and_sync_temp(
    tmp_dir: &Path,
    nonces: &dyn NonceSource,
    value: &[u8],
) -> Result<PathBuf, StoreError> {
    let nonce = nonces.next_nonce()?;
    let tmp_path = tmp_dir.join(format!("{}.tmp", hex::encode(nonce)));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)?;

    let write_res = (|| -> Result<(), StoreError> {
        file.write_all(value)?;
        fsync(&file).map_err(|errno| StoreError::from_errno("fsync(tmp)", errno))?;
        Ok(())
    })();

    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(tmp_path)
}

fn write_sidecar_meta(
    tmp_dir: &Path,
    nonces: &dyn NonceSource,
    meta_path: &Path,
    meta: ObjectMeta,
) -> Result<(), StoreError> {
    let encoded = meta.encode();
    let tmp_path = write_and_sync_temp(tmp_dir, nonces, &encoded)?;
    if let Err(err) = fs::rename(&tmp_path, meta_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(StoreError::Io(err));
    }
    Ok(())
}

/// Returns whether a logical directory prefix (e.g. `"public/refs"`) could
/// contain any key starting with `prefix`.
fn dir_could_match_prefix(dir_prefix: &str, prefix: &str) -> bool {
    if prefix.is_empty() || dir_prefix.starts_with(prefix) || prefix == dir_prefix {
        return true;
    }
    prefix
        .strip_prefix(dir_prefix)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn collect_entries(
    dir: &Path,
    logical_parts: &mut Vec<String>,
    prefix: &str,
    out: &mut Vec<ListEntry>,
) -> Result<(), StoreError> {
    let read_dir = match fs::read_dir(dir) {
        Ok(iter) => iter,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(StoreError::Io(err)),
    };

    for item in read_dir {
        let entry = match item {
            Ok(e) => e,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(StoreError::Io(err)),
        };
        let file_type = match entry.file_type() {
            Ok(ft) => ft,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(StoreError::Io(err)),
        };
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };

        if file_type.is_dir() {
            if let Some(segment) = name_str.strip_prefix("d_") {
                logical_parts.push(segment.to_owned());
                let dir_prefix = logical_parts.join("/");
                if dir_could_match_prefix(&dir_prefix, prefix) {
                    collect_entries(&entry.path(), logical_parts, prefix, out)?;
                }
                logical_parts.pop();
            }
        } else if file_type.is_file()
            && let Some((leaf, ext)) = decode_leaf_name(name_str)
        {
            logical_parts.push(leaf.to_owned());
            let full_key = logical_parts.join("/");
            logical_parts.pop();

            if full_key.starts_with(prefix) {
                let meta = match entry.metadata() {
                    Ok(m) => m,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(err) => return Err(StoreError::Io(err)),
                };
                let sidecar_path = dir.join(format!("m_{leaf}.{ext}"));
                let modified = read_sidecar_meta(&sidecar_path)
                    .map(|m| m.modified)
                    .unwrap_or_else(|| meta.modified().map(system_time_to_secs).unwrap_or(0));
                out.push(ListEntry {
                    key: full_key,
                    size: meta.len(),
                    modified,
                });
            }
        }
    }
    Ok(())
}

#[async_trait]
impl ObjectStore for FsStore {
    async fn get(&self, key: &str) -> Result<Option<GetResult>, StoreError> {
        let objects_dir = self.objects_dir();
        let (target, meta_path) = encode_key_paths(&objects_dir, key)?;
        let lock_path = self.lock_path(key);
        let clock = Arc::clone(&self.clock);

        tokio::task::spawn_blocking(move || {
            let _lock = ShardLock::acquire(&lock_path, FlockOperation::LockShared)?;
            let mut file = match File::open(&target) {
                Ok(f) => f,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(err) => return Err(StoreError::Io(err)),
            };
            // `fstat` on the open fd eliminates open-vs-stat TOCTOU races.
            let fs_meta = file.metadata()?;
            let mut bytes = Vec::with_capacity(usize::try_from(fs_meta.len()).unwrap_or(0));
            file.read_to_end(&mut bytes)?;
            let obj_meta = resolve_meta(&meta_path, &fs_meta);
            let etag = compute_etag(&bytes, obj_meta.generation);
            let store_now = clock.realtime_secs();
            Ok(Some(GetResult {
                value: Bytes::from(bytes),
                etag,
                created: obj_meta.created,
                modified: obj_meta.modified,
                store_now,
            }))
        })
        .await
        .map_err(|err| StoreError::InvalidResponse {
            message: format!("blocking get task failed: {err}"),
        })?
    }

    async fn head(&self, key: &str) -> Result<Option<HeadResult>, StoreError> {
        let objects_dir = self.objects_dir();
        let (target, meta_path) = encode_key_paths(&objects_dir, key)?;
        let lock_path = self.lock_path(key);
        let clock = Arc::clone(&self.clock);

        tokio::task::spawn_blocking(move || {
            let _lock = ShardLock::acquire(&lock_path, FlockOperation::LockShared)?;
            let mut file = match File::open(&target) {
                Ok(f) => f,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(err) => return Err(StoreError::Io(err)),
            };
            let fs_meta = file.metadata()?;
            let hash = stream_hash_file(&mut file)?;
            let obj_meta = resolve_meta(&meta_path, &fs_meta);
            let etag = format_etag(&hash, obj_meta.generation);
            let store_now = clock.realtime_secs();
            Ok(Some(HeadResult {
                size: fs_meta.len(),
                etag,
                created: obj_meta.created,
                modified: obj_meta.modified,
                store_now,
            }))
        })
        .await
        .map_err(|err| StoreError::InvalidResponse {
            message: format!("blocking head task failed: {err}"),
        })?
    }

    async fn create(&self, key: &str, value: Bytes) -> Result<CreateOutcome, StoreError> {
        let objects_dir = self.objects_dir();
        let (target, meta_path) = encode_key_paths(&objects_dir, key)?;
        let tmp_dir = self.tmp_dir();
        let lock_path = self.lock_path(key);
        let clock = Arc::clone(&self.clock);
        let nonces = Arc::clone(&self.nonces);

        tokio::task::spawn_blocking(move || {
            let _lock = ShardLock::acquire(&lock_path, FlockOperation::LockExclusive)?;
            let parent = target.parent().ok_or_else(|| StoreError::InvalidResponse {
                message: "encoded target path has no parent directory".to_owned(),
            })?;
            create_dir_all_and_fsync(&objects_dir, parent)?;

            let tmp_path = write_and_sync_temp(&tmp_dir, nonces.as_ref(), &value)?;
            let link_result = linkat(CWD, &tmp_path, CWD, &target, AtFlags::empty());
            let _ = fs::remove_file(&tmp_path);

            match link_result {
                Ok(()) => {
                    let store_now = clock.realtime_secs();
                    let obj_meta = ObjectMeta {
                        generation: 1,
                        created: store_now,
                        modified: store_now,
                    };
                    write_sidecar_meta(&tmp_dir, nonces.as_ref(), &meta_path, obj_meta)?;
                    fsync_dir(parent)?;
                    let etag = compute_etag(&value, obj_meta.generation);
                    Ok(CreateOutcome::Created { etag, store_now })
                }
                Err(Errno::EXIST) => Ok(CreateOutcome::Taken),
                Err(errno) => Err(StoreError::from_errno("linkat", errno)),
            }
        })
        .await
        .map_err(|err| StoreError::InvalidResponse {
            message: format!("blocking create task failed: {err}"),
        })?
    }

    async fn swap(
        &self,
        key: &str,
        expected_etag: &str,
        value: Bytes,
    ) -> Result<SwapOutcome, StoreError> {
        let objects_dir = self.objects_dir();
        let (target, meta_path) = encode_key_paths(&objects_dir, key)?;
        let tmp_dir = self.tmp_dir();
        let lock_path = self.lock_path(key);
        let expected_etag = expected_etag.to_owned();
        let clock = Arc::clone(&self.clock);
        let nonces = Arc::clone(&self.nonces);

        tokio::task::spawn_blocking(move || {
            let _lock = ShardLock::acquire(&lock_path, FlockOperation::LockExclusive)?;

            let mut current_file = match File::open(&target) {
                Ok(f) => f,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(SwapOutcome::Mismatch);
                }
                Err(err) => return Err(StoreError::Io(err)),
            };
            let fs_meta = current_file.metadata()?;
            let current_hash = stream_hash_file(&mut current_file)?;
            drop(current_file);

            let current_meta = resolve_meta(&meta_path, &fs_meta);
            let current_etag = format_etag(&current_hash, current_meta.generation);
            if current_etag != expected_etag {
                return Ok(SwapOutcome::Mismatch);
            }

            let parent = target.parent().ok_or_else(|| StoreError::InvalidResponse {
                message: "encoded target path has no parent directory".to_owned(),
            })?;
            let tmp_path = write_and_sync_temp(&tmp_dir, nonces.as_ref(), &value)?;
            if let Err(err) = fs::rename(&tmp_path, &target) {
                let _ = fs::remove_file(&tmp_path);
                return Err(StoreError::Io(err));
            }

            let store_now = clock.realtime_secs();
            let next_generation = current_meta.generation.wrapping_add(1);
            let next_meta = ObjectMeta {
                generation: next_generation,
                created: current_meta.created,
                modified: store_now,
            };
            write_sidecar_meta(&tmp_dir, nonces.as_ref(), &meta_path, next_meta)?;
            fsync_dir(parent)?;

            let etag = compute_etag(&value, next_generation);
            Ok(SwapOutcome::Swapped { etag, store_now })
        })
        .await
        .map_err(|err| StoreError::InvalidResponse {
            message: format!("blocking swap task failed: {err}"),
        })?
    }

    async fn delete(&self, key: &str) -> Result<u64, StoreError> {
        let objects_dir = self.objects_dir();
        let (target, meta_path) = encode_key_paths(&objects_dir, key)?;
        let lock_path = self.lock_path(key);
        let clock = Arc::clone(&self.clock);

        tokio::task::spawn_blocking(move || {
            let _lock = ShardLock::acquire(&lock_path, FlockOperation::LockExclusive)?;
            let mut removed_any = false;
            match fs::remove_file(&target) {
                Ok(()) => {
                    removed_any = true;
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(StoreError::Io(err)),
            }
            match fs::remove_file(&meta_path) {
                Ok(()) => {
                    removed_any = true;
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(StoreError::Io(err)),
            }
            if removed_any && let Some(parent) = target.parent() {
                fsync_dir(parent)?;
            }
            Ok(clock.realtime_secs())
        })
        .await
        .map_err(|err| StoreError::InvalidResponse {
            message: format!("blocking delete task failed: {err}"),
        })?
    }

    async fn list_prefix(&self, prefix: &str) -> Result<Vec<ListEntry>, StoreError> {
        let objects_dir = self.objects_dir();
        let prefix = prefix.to_owned();

        tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            let mut logical_parts = Vec::new();
            collect_entries(&objects_dir, &mut logical_parts, &prefix, &mut out)?;
            out.sort();
            Ok(out)
        })
        .await
        .map_err(|err| StoreError::InvalidResponse {
            message: format!("blocking list_prefix task failed: {err}"),
        })?
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::clock::{CounterNonceSource, ManualClock};
    use crate::model::OpenMode;
    use crate::probe::probe_store;

    #[tokio::test]
    async fn fs_store_passes_probe_and_avoids_prefix_collisions() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        let Ok(store) = FsStore::open(dir.path()) else {
            panic!("open fs store");
        };

        let Ok(mode) = probe_store(&store, [0x42; 16]).await else {
            panic!("probe");
        };
        assert_eq!(mode, OpenMode::ReadWrite);

        // `heads/a`, `heads/a/b`, `heads/a.ref`, and `heads/a.ref/b` must coexist cleanly!
        let keys = [
            "public/refs/heads/a",
            "public/refs/heads/a/b",
            "public/refs/heads/a.ref",
            "public/refs/heads/a.ref/b",
            "public/logs/heads/a/00000000000000000001",
            "public/logs/heads/a/b/00000000000000000001",
        ];
        for key in keys {
            let Ok(outcome) = store
                .create(key, Bytes::from(key.as_bytes().to_vec()))
                .await
            else {
                panic!("create {key}");
            };
            assert!(matches!(outcome, CreateOutcome::Created { .. }));
        }

        let Ok(listed) = store.list_prefix("public/refs/heads/a").await else {
            panic!("list");
        };
        let listed_keys: Vec<String> = listed.into_iter().map(|e| e.key).collect();
        assert_eq!(
            listed_keys,
            vec![
                "public/refs/heads/a",
                "public/refs/heads/a.ref",
                "public/refs/heads/a.ref/b",
                "public/refs/heads/a/b",
            ]
        );
    }

    #[tokio::test]
    async fn fs_store_streaming_head_identical_byte_swap_manual_clock_and_bounded_locks() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        let clock = Arc::new(ManualClock::new(100, 1_000));
        let nonces = Arc::new(CounterNonceSource::default());
        let Ok(store) = FsStore::with_clock_and_nonces(
            dir.path(),
            Arc::clone(&clock) as Arc<dyn Clock>,
            nonces,
        ) else {
            panic!("open fs store");
        };

        // Payload spanning multiple 64 KiB streaming buffers.
        let big_payload = Bytes::from(vec![0x5Au8; STREAM_BUF_SIZE * 3 + 123]);
        let key = "public/packs/00/large.pack";
        let Ok(CreateOutcome::Created {
            etag: tag1,
            store_now: now1,
        }) = store.create(key, big_payload.clone()).await
        else {
            panic!("create big payload");
        };
        assert_eq!(now1, 1_000);

        let Ok(Some(head)) = store.head(key).await else {
            panic!("head big payload");
        };
        let Ok(Some(got)) = store.get(key).await else {
            panic!("get big payload");
        };
        assert_eq!(head.size, big_payload.len() as u64);
        assert_eq!(head.etag, tag1);
        assert_eq!(got.etag, tag1);
        assert_eq!(head.created, 1_000);
        assert_eq!(head.modified, 1_000);

        // Swapping identical bytes MUST produce a strictly different ETag (`u != t`)
        // and preserve `created` while advancing `modified` according to `ManualClock`.
        clock.advance(250);
        let Ok(SwapOutcome::Swapped {
            etag: tag2,
            store_now: now2,
        }) = store.swap(key, &tag1, big_payload.clone()).await
        else {
            panic!("identical-byte swap");
        };
        assert_ne!(tag2, tag1);
        assert_eq!(now2, 1_250);

        let Ok(Some(after_head)) = store.head(key).await else {
            panic!("head after swap");
        };
        assert_eq!(after_head.etag, tag2);
        assert_eq!(after_head.created, 1_000);
        assert_eq!(after_head.modified, 1_250);

        // Listing must report the sidecar `modified` timestamp from `ManualClock`.
        let Ok(entries) = store.list_prefix("public/packs/").await else {
            panic!("list");
        };
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].modified, 1_250);

        // Running 300 distinct probes MUST keep the lockfile directory bounded <= 256.
        for i in 0..300u32 {
            let mut nonce = [0u8; 16];
            nonce[..4].copy_from_slice(&i.to_be_bytes());
            let Ok(mode) = probe_store(&store, nonce).await else {
                panic!("probe {i}");
            };
            assert_eq!(mode, OpenMode::ReadWrite);
        }
        let Ok(lock_entries) = fs::read_dir(dir.path().join("locks")) else {
            panic!("read locks dir");
        };
        let lock_count = lock_entries.count();
        assert!(
            lock_count <= 256,
            "lock table must remain bounded at <= 256 shards, got {lock_count}"
        );
    }

    #[tokio::test]
    async fn fs_store_concurrent_list_prefix_tolerates_concurrent_deletes() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        let Ok(store) = FsStore::open(dir.path()) else {
            panic!("open fs store");
        };
        let store = Arc::new(store);

        let mut writer_handles = Vec::new();
        for w in 0..4u32 {
            let store = Arc::clone(&store);
            writer_handles.push(tokio::spawn(async move {
                for i in 0..25u32 {
                    let key = format!("public/refs/heads/churn/{w}/{i}");
                    let _ = store.create(&key, Bytes::from_static(b"payload")).await;
                    let _ = store.delete(&key).await;
                }
            }));
        }

        let mut reader_handles = Vec::new();
        for _ in 0..4 {
            let store = Arc::clone(&store);
            reader_handles.push(tokio::spawn(async move {
                for _ in 0..30 {
                    let res = store.list_prefix("public/refs/").await;
                    assert!(
                        res.is_ok(),
                        "list_prefix must tolerate concurrent deletes: {res:?}"
                    );
                }
            }));
        }

        for h in writer_handles {
            let Ok(()) = h.await else {
                panic!("writer join");
            };
        }
        for h in reader_handles {
            let Ok(()) = h.await else {
                panic!("reader join");
            };
        }
    }

    #[tokio::test]
    async fn fs_store_concurrent_swaps_strictly_serialize() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        let Ok(store) = FsStore::open(dir.path()) else {
            panic!("open fs store");
        };
        let store = Arc::new(store);

        let key = "public/refs/heads/race";
        let Ok(CreateOutcome::Created { etag: initial, .. }) =
            store.create(key, Bytes::from_static(b"0")).await
        else {
            panic!("create initial");
        };

        // Round 1: 16 concurrent tasks race to CAS from the exact same initial ETag;
        // strictly ONE must succeed and 15 must see Mismatch.
        let winners = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for worker in 0..16u32 {
            let store = Arc::clone(&store);
            let initial = initial.clone();
            let winners = Arc::clone(&winners);
            handles.push(tokio::spawn(async move {
                let payload = Bytes::from(format!("worker-{worker}"));
                let Ok(outcome) = store.swap(key, &initial, payload).await else {
                    panic!("swap failed");
                };
                if matches!(outcome, SwapOutcome::Swapped { .. }) {
                    winners.fetch_add(1, Ordering::SeqCst);
                }
            }));
        }
        for handle in handles {
            let Ok(()) = handle.await else {
                panic!("join");
            };
        }
        assert_eq!(winners.load(Ordering::SeqCst), 1);

        // Round 2: 8 concurrent tasks each perform 5 CAS-loop increments; final counter must equal 40.
        let Ok(Some(cur)) = store.get(key).await else {
            panic!("get");
        };
        let Ok(SwapOutcome::Swapped { .. }) = store.swap(key, &cur.etag, Bytes::from("0")).await
        else {
            panic!("reset to 0");
        };

        let mut loop_handles = Vec::new();
        for _ in 0..8 {
            let store = Arc::clone(&store);
            loop_handles.push(tokio::spawn(async move {
                for _ in 0..5 {
                    loop {
                        let Ok(Some(got)) = store.get(key).await else {
                            panic!("get in loop");
                        };
                        let Ok(text) = std::str::from_utf8(&got.value) else {
                            panic!("utf8");
                        };
                        let Ok(val) = text.parse::<u64>() else {
                            panic!("parse");
                        };
                        let next = Bytes::from((val + 1).to_string());
                        let Ok(outcome) = store.swap(key, &got.etag, next).await else {
                            panic!("swap in loop");
                        };
                        if matches!(outcome, SwapOutcome::Swapped { .. }) {
                            break;
                        }
                    }
                }
            }));
        }
        for handle in loop_handles {
            let Ok(()) = handle.await else {
                panic!("join loop");
            };
        }
        let Ok(Some(final_val)) = store.get(key).await else {
            panic!("final get");
        };
        assert_eq!(final_val.value, Bytes::from("40"));
    }
}
