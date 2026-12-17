//! Local POSIX filesystem [`ObjectStore`] backend (`FsStore`).
//!
//! # On-disk layout
//!
//! ```text
//! <root>/
//!   objects/   logical keys encoded with `d_<dir>/.../f_<leaf>.obj`
//!              and 24-byte metadata sidecars `m_<leaf>.obj`
//!   locks/     bounded 256-shard `flock` table (`00.lock` .. `ff.lock`)
//!   tmp/       staging files for atomic `linkat` / `rename`
//! ```
//!
//! Prefixing every intermediate directory segment with `d_` and every leaf file
//! with `f_<leaf>.obj` guarantees a collision-free bijection on POSIX
//! filesystems: a key and a nested key sharing it as a prefix never collide as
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

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::UNIX_EPOCH;

use async_trait::async_trait;
use bytes::Bytes;
use futures_util::{StreamExt as _, TryStreamExt as _};
use rustix::fs::{
    AtFlags, CWD, FileType, FlockOperation, Mode, OFlags, RawDir, flock, fsync, linkat, mkdirat,
    openat, renameat, statat, unlinkat,
};
use rustix::io::Errno;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio_util::io::ReaderStream;

use crate::backend::{ByteStream, ObjectStore};
use crate::clock::{Clock, NonceSource, OsNonceSource, SystemClock};
use crate::error::StoreError;
use crate::model::{CreateOutcome, GetResult, HeadResult, ListEntry, SwapOutcome};

/// Fixed streaming buffer size (64 KiB) used by [`FsStore`] streaming reads and writes.
const STREAM_BUF_SIZE: usize = 64 * 1024;

/// Legacy 24-byte metadata sidecar (`gen: u64`, `created: u64`, `modified: u64`).
const META_LEN_V1: usize = 24;

/// Current 56-byte metadata sidecar (`gen: u64`, `created: u64`, `modified: u64`,
/// `blake3_hash: [u8; 32]`), enabling O(1) `head` without reading or hashing the
/// object body.
const META_LEN_V2: usize = 56;

/// Upper bound on cached directory paths in `known_dirs` so memory cannot grow
/// without bound across stores with millions of unique key prefixes.
const MAX_KNOWN_DIRS: usize = 16_384;

/// Buffer size for `getdents64` directory scans via [`RawDir`].
const DIR_READ_BUF_LEN: usize = 8 * 1024;

/// Local POSIX filesystem implementation of [`ObjectStore`].
#[derive(Clone)]
pub struct FsStore {
    root: PathBuf,
    clock: Arc<dyn Clock>,
    nonces: Arc<dyn NonceSource>,
    /// Set of relative directory paths under `objects/` already created and
    /// `fsync`ed, avoiding redundant `mkdirat` + ancestor `fsync` syscalls on
    /// repeated `create` calls into the same directory subtree.
    known_dirs: Arc<RwLock<BTreeSet<PathBuf>>>,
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

    /// Opens an existing local filesystem object store at `root` in strict
    /// read-only mode without creating subdirectories, calling `fsync`, or
    /// sweeping `tmp/`.
    ///
    /// Intended for read-only consumers (such as `terrane-cached` running under
    /// systemd `ReadOnlyPaths`) that must never attempt filesystem mutations on
    /// the store root.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Io`] if `root` does not exist, is a symlink, or
    /// is not a directory.
    pub fn open_read_only(root: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let root = root.into();
        let _ = open_dir_nofollow(CWD, &root)?;
        let mut initial_dirs = BTreeSet::new();
        initial_dirs.insert(PathBuf::new());

        Ok(Self {
            root,
            clock: Arc::new(SystemClock::new()),
            nonces: Arc::new(OsNonceSource::new()),
            known_dirs: Arc::new(RwLock::new(initial_dirs)),
        })
    }

    /// Opens or initializes a local filesystem object store at `root` with
    /// explicit [`Clock`] and [`NonceSource`] implementations.
    ///
    /// Sweeps any orphaned `tmp/*.tmp` files left by prior crashes when no
    /// concurrent writer holds a shared lock on `tmp/`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Io`] if the required directories cannot be created
    /// or are symlinks.
    pub fn with_clock_and_nonces(
        root: impl Into<PathBuf>,
        clock: Arc<dyn Clock>,
        nonces: Arc<dyn NonceSource>,
    ) -> Result<Self, StoreError> {
        let root = root.into();
        let objects_dir = root.join("objects");
        let locks_dir = root.join("locks");
        let tmp_dir = root.join("tmp");

        fs::create_dir_all(&objects_dir)?;
        fs::create_dir_all(&locks_dir)?;
        fs::create_dir_all(&tmp_dir)?;

        // Verify store subdirectories are real directories rather than symlinks
        // and durably sync `objects/` once on open so repeated creates can skip
        // redundant ancestor fsyncs for already-known directory paths.
        let objects_fd = open_dir_nofollow(CWD, &objects_dir)?;
        fsync(&objects_fd).map_err(|errno| StoreError::from_errno("fsync(objects)", errno))?;
        drop(objects_fd);
        let _ = open_dir_nofollow(CWD, &locks_dir)?;
        sweep_orphaned_tmp_files(&tmp_dir)?;

        let mut initial_dirs = BTreeSet::new();
        initial_dirs.insert(PathBuf::new());

        Ok(Self {
            root,
            clock,
            nonces,
            known_dirs: Arc::new(RwLock::new(initial_dirs)),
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

    fn locks_dir(&self) -> PathBuf {
        self.root.join("locks")
    }

    fn tmp_dir(&self) -> PathBuf {
        self.root.join("tmp")
    }

    /// Maps `key` onto a bounded 256-entry shard lockfile name (`00.lock`..`ff.lock`)
    /// so transient keys such as `PROBE/<nonce>` never leak lockfiles.
    fn lock_shard_name(key: &str) -> String {
        let shard = blake3::hash(key.as_bytes()).as_bytes()[0];
        format!("{shard:02x}.lock")
    }
}

fn open_dir_nofollow(base: BorrowedFd<'_>, path: &Path) -> Result<OwnedFd, StoreError> {
    openat(
        base,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| StoreError::Io(std::io::Error::from(errno)))
}

fn open_file_nofollow_readonly(dir_fd: BorrowedFd<'_>, name: &str) -> std::io::Result<File> {
    let fd = openat(
        dir_fd,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(std::io::Error::from)?;
    Ok(File::from(fd))
}

fn flock_retry_intr(fd: BorrowedFd<'_>, op: FlockOperation) -> Result<(), Errno> {
    loop {
        match flock(fd, op) {
            Ok(()) => return Ok(()),
            Err(Errno::INTR) => continue,
            Err(errno) => return Err(errno),
        }
    }
}

/// RAII guard for a shard `flock` file descriptor.
struct ShardLock {
    file: Option<File>,
}

impl ShardLock {
    fn acquire(locks_dir: &Path, shard_name: &str, op: FlockOperation) -> Result<Self, StoreError> {
        let locks_fd = match open_dir_nofollow(CWD, locks_dir) {
            Ok(fd) => fd,
            Err(StoreError::Io(ref err))
                if op == FlockOperation::LockShared
                    && matches!(
                        err.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
                    ) =>
            {
                return Ok(Self { file: None });
            }
            Err(err) => return Err(err),
        };
        let fd = match op {
            FlockOperation::LockShared => match openat(
                locks_fd.as_fd(),
                shard_name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => fd,
                Err(Errno::NOENT) => match openat(
                    locks_fd.as_fd(),
                    shard_name,
                    OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::from_raw_mode(0o666),
                ) {
                    Ok(fd) => fd,
                    Err(Errno::ACCESS | Errno::ROFS) => {
                        // Read-only reader on a shard with no lockfile yet: atomic
                        // `linkat`/`rename` makes unlocked reads crash-consistent.
                        return Ok(Self { file: None });
                    }
                    Err(errno) => return Err(StoreError::Io(std::io::Error::from(errno))),
                },
                Err(errno) => return Err(StoreError::Io(std::io::Error::from(errno))),
            },
            _ => openat(
                locks_fd.as_fd(),
                shard_name,
                OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o666),
            )
            .map_err(|errno| StoreError::Io(std::io::Error::from(errno)))?,
        };
        let file = File::from(fd);

        let op_name = match op {
            FlockOperation::LockShared => "flock(LOCK_SH)",
            FlockOperation::LockExclusive => "flock(LOCK_EX)",
            _ => "flock",
        };
        flock_retry_intr(file.as_fd(), op)
            .map_err(|errno| StoreError::from_errno(op_name, errno))?;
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

/// RAII guard unlocking an `flock`ed directory descriptor on drop.
struct DirFlockGuard {
    fd: OwnedFd,
}

impl Drop for DirFlockGuard {
    fn drop(&mut self) {
        let _ = flock(&self.fd, FlockOperation::Unlock);
    }
}

/// Sweeps orphaned `*.tmp` regular files left in `tmp/` by prior crashes.
///
/// Writers hold a shared `flock(LOCK_SH)` on `tmp/` for the entire lifetime of
/// any in-flight staging file. Acquiring `flock(LOCK_EX | LOCK_NB)` guarantees
/// zero active writers exist before unlinking; if a concurrent writer is active
/// (`EWOULDBLOCK`) or the store is read-only, the sweep exits cleanly without
/// disturbing live staging files.
fn sweep_orphaned_tmp_files(tmp_dir: &Path) -> Result<(), StoreError> {
    let tmp_dir_fd = open_dir_nofollow(CWD, tmp_dir)?;
    match flock(&tmp_dir_fd, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => {}
        Err(Errno::WOULDBLOCK | Errno::ROFS | Errno::ACCESS | Errno::PERM) => return Ok(()),
        Err(errno) => return Err(StoreError::from_errno("flock(tmp_dir)", errno)),
    }
    let guard = DirFlockGuard { fd: tmp_dir_fd };

    let iter_fd = openat(
        guard.fd.as_fd(),
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| StoreError::Io(std::io::Error::from(errno)))?;

    let mut buf = [MaybeUninit::<u8>::uninit(); DIR_READ_BUF_LEN];
    let mut raw_dir = RawDir::new(&iter_fd, &mut buf);
    let mut candidates: Vec<Vec<u8>> = Vec::new();
    while let Some(entry_res) = raw_dir.next() {
        let entry = entry_res.map_err(|errno| StoreError::Io(std::io::Error::from(errno)))?;
        let name = entry.file_name().to_bytes();
        if name == b"." || name == b".." || !name.ends_with(b".tmp") {
            continue;
        }
        candidates.push(name.to_vec());
    }

    let mut removed_any = false;
    for raw_name in candidates {
        let name = OsStr::from_bytes(&raw_name);
        let st = match statat(guard.fd.as_fd(), name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(Errno::NOENT) => continue,
            Err(_) => continue,
        };
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            continue;
        }
        match unlinkat(guard.fd.as_fd(), name, AtFlags::empty()) {
            Ok(()) => {
                removed_any = true;
            }
            Err(Errno::NOENT | Errno::ROFS | Errno::ACCESS | Errno::PERM) => {}
            Err(errno) => {
                tracing::warn!(
                    name = %String::from_utf8_lossy(&raw_name),
                    errno = errno.raw_os_error(),
                    "failed to unlink orphaned FsStore temp file"
                );
            }
        }
    }

    if removed_any {
        let _ = fsync(&guard.fd);
    }

    Ok(())
}

/// Per-object metadata stored in `m_<leaf>.<ext>` alongside `f_<leaf>.<ext>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ObjectMeta {
    generation: u64,
    created: u64,
    modified: u64,
    content_hash: Option<[u8; 32]>,
}

impl ObjectMeta {
    fn encode_v2(self, content_hash: [u8; 32]) -> [u8; META_LEN_V2] {
        let mut buf = [0u8; META_LEN_V2];
        buf[0..8].copy_from_slice(&self.generation.to_le_bytes());
        buf[8..16].copy_from_slice(&self.created.to_le_bytes());
        buf[16..24].copy_from_slice(&self.modified.to_le_bytes());
        buf[24..56].copy_from_slice(&content_hash);
        buf
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != META_LEN_V1 && bytes.len() != META_LEN_V2 {
            return None;
        }
        let generation = u64::from_le_bytes(bytes[0..8].try_into().ok()?);
        let created = u64::from_le_bytes(bytes[8..16].try_into().ok()?);
        let modified = u64::from_le_bytes(bytes[16..24].try_into().ok()?);
        let content_hash = if bytes.len() == META_LEN_V2 {
            let mut h = [0u8; 32];
            h.copy_from_slice(&bytes[24..56]);
            Some(h)
        } else {
            None
        };
        Some(Self {
            generation,
            created,
            modified,
            content_hash,
        })
    }

    fn etag_from_sidecar(&self) -> Option<String> {
        self.content_hash
            .map(|h| format_etag(&blake3::Hash::from(h), self.generation))
    }
}

fn leaf_extension(_parts: &[&str]) -> &'static str {
    "obj"
}

/// Validated, collision-free on-disk components for one logical store key.
struct EncodedKey {
    dir_segments: Vec<String>,
    data_name: String,
    meta_name: String,
}

fn encode_key(key: &str) -> Result<EncodedKey, StoreError> {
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
    let Some((&leaf, dirs)) = parts.split_last() else {
        return Err(StoreError::InvalidBackendKey {
            key: key.to_owned(),
            reason: "empty key components",
        });
    };
    let dir_segments = dirs.iter().map(|dir| format!("d_{dir}")).collect();
    Ok(EncodedKey {
        dir_segments,
        data_name: format!("f_{leaf}.{ext}"),
        meta_name: format!("m_{leaf}.{ext}"),
    })
}

fn decode_leaf_name(name: &str) -> Option<(&str, &str)> {
    let rest = name.strip_prefix("f_")?;
    let leaf = rest.strip_suffix(".obj")?;
    Some((leaf, "obj"))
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

fn read_sidecar_meta(
    dir_fd: BorrowedFd<'_>,
    meta_name: &str,
) -> Result<Option<ObjectMeta>, StoreError> {
    let mut file = match open_file_nofollow_readonly(dir_fd, meta_name) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(StoreError::Io(err)),
    };
    let mut buf = [0u8; META_LEN_V2 + 1];
    let mut len = 0usize;
    while len < buf.len() {
        match file.read(&mut buf[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(StoreError::Io(err)),
        }
    }
    Ok(ObjectMeta::decode(&buf[..len]))
}

fn resolve_meta(
    dir_fd: BorrowedFd<'_>,
    meta_name: &str,
    fs_meta: &fs::Metadata,
) -> Result<ObjectMeta, StoreError> {
    if let Some(sidecar) = read_sidecar_meta(dir_fd, meta_name)? {
        return Ok(sidecar);
    }
    let modified = fs_meta.modified().map(system_time_to_secs).unwrap_or(0);
    let created = fs_meta
        .created()
        .map(system_time_to_secs)
        .unwrap_or(modified);
    Ok(ObjectMeta {
        generation: 0,
        created,
        modified,
        content_hash: None,
    })
}

/// Walks `dir_segments` under `objects_dir` with `O_DIRECTORY | O_NOFOLLOW`,
/// returning `Ok(None)` if any segment does not exist and failing closed on
/// symlinks (`ELOOP`) or non-directories.
fn open_parent_dir_nofollow(
    objects_dir: &Path,
    dir_segments: &[String],
) -> Result<Option<OwnedFd>, StoreError> {
    let mut cur = match openat(
        CWD,
        objects_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(errno) => return Err(StoreError::Io(std::io::Error::from(errno))),
    };

    for seg in dir_segments {
        cur = match openat(
            cur.as_fd(),
            seg.as_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(errno) => return Err(StoreError::Io(std::io::Error::from(errno))),
        };
    }

    Ok(Some(cur))
}

/// Ensures `dir_segments` exist under `objects_dir` using `O_NOFOLLOW`
/// directory traversal, skipping `mkdirat` and ancestor `fsync`s when
/// `known_dirs` already records the leaf parent as durably created.
///
/// Whenever a directory is newly observed (or was removed externally), creates
/// any missing segments, `fsync`s the immediate parent of the first uncached
/// directory plus every uncached ancestor through the leaf parent, and caches
/// those relative paths in `known_dirs`. The caller still `fsync`s the leaf
/// parent after linking the object and writing its metadata sidecar.
fn ensure_parent_dir_cached(
    objects_dir: &Path,
    dir_segments: &[String],
    known_dirs: &RwLock<BTreeSet<PathBuf>>,
) -> Result<OwnedFd, StoreError> {
    let mut leaf_rel = PathBuf::new();
    for seg in dir_segments {
        leaf_rel.push(seg);
    }

    let is_cached = known_dirs
        .read()
        .ok()
        .is_some_and(|guard| guard.contains(&leaf_rel));
    if is_cached {
        if let Some(fd) = open_parent_dir_nofollow(objects_dir, dir_segments)? {
            return Ok(fd);
        }
        // Directory disappeared externally; invalidate cached entry and recreate.
        if let Ok(mut guard) = known_dirs.write() {
            guard.remove(&leaf_rel);
        }
    }

    let mut ancestors: Vec<(PathBuf, OwnedFd)> = Vec::with_capacity(dir_segments.len() + 1);
    ancestors.push((PathBuf::new(), open_dir_nofollow(CWD, objects_dir)?));

    let dir_mode = Mode::from_raw_mode(0o777);
    let mut cur_rel = PathBuf::new();
    for seg in dir_segments {
        let (_, parent_fd) = ancestors
            .last()
            .ok_or_else(|| StoreError::InvalidResponse {
                message: "empty ancestor stack while creating directories".to_owned(),
            })?;
        match mkdirat(parent_fd.as_fd(), seg.as_str(), dir_mode) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(errno) => return Err(StoreError::Io(std::io::Error::from(errno))),
        }
        let child_fd = open_dir_nofollow(parent_fd.as_fd(), Path::new(seg.as_str()))?;
        cur_rel.push(seg);
        ancestors.push((cur_rel.clone(), child_fd));
    }

    // Determine the shallowest uncached ancestor and fsync from its immediate
    // parent down through the leaf directory so every newly created directory
    // entry is durable before any file is linked into the leaf.
    let first_uncached = known_dirs.read().ok().map_or(0, |guard| {
        ancestors
            .iter()
            .position(|(rel, _)| !guard.contains(rel))
            .unwrap_or(ancestors.len())
    });

    if first_uncached < ancestors.len() {
        let sync_start = first_uncached.saturating_sub(1);
        for (_, dir_fd) in &ancestors[sync_start..] {
            fsync(dir_fd).map_err(|errno| StoreError::from_errno("fsync(dir)", errno))?;
        }
        if let Ok(mut guard) = known_dirs.write() {
            if guard.len() >= MAX_KNOWN_DIRS {
                guard.clear();
                guard.insert(PathBuf::new());
            }
            for (rel, _) in &ancestors[first_uncached..] {
                if guard.len() >= MAX_KNOWN_DIRS {
                    break;
                }
                guard.insert(rel.clone());
            }
        }
    }

    ancestors
        .pop()
        .map(|(_, fd)| fd)
        .ok_or_else(|| StoreError::InvalidResponse {
            message: "empty ancestor stack after directory creation".to_owned(),
        })
}

/// RAII handle for a staged `tmp/*.tmp` file holding `flock(LOCK_SH)` on `tmp/`
/// so concurrent startup orphan sweeps never delete an in-flight staging file.
struct StagedTempFile {
    guard: DirFlockGuard,
    name: String,
    committed: bool,
}

impl StagedTempFile {
    fn link_into(&mut self, dest_dir: BorrowedFd<'_>, dest_name: &str) -> Result<(), Errno> {
        let res = linkat(
            self.guard.fd.as_fd(),
            self.name.as_str(),
            dest_dir,
            dest_name,
            AtFlags::empty(),
        );
        let _ = unlinkat(self.guard.fd.as_fd(), self.name.as_str(), AtFlags::empty());
        self.committed = true;
        res
    }

    fn rename_into(&mut self, dest_dir: BorrowedFd<'_>, dest_name: &str) -> Result<(), StoreError> {
        renameat(
            self.guard.fd.as_fd(),
            self.name.as_str(),
            dest_dir,
            dest_name,
        )
        .map_err(|errno| StoreError::Io(std::io::Error::from(errno)))?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for StagedTempFile {
    fn drop(&mut self) {
        if !self.committed {
            let _ = unlinkat(self.guard.fd.as_fd(), self.name.as_str(), AtFlags::empty());
        }
    }
}

fn write_and_sync_temp(
    tmp_dir: &Path,
    nonces: &dyn NonceSource,
    value: &[u8],
) -> Result<StagedTempFile, StoreError> {
    let tmp_dir_fd = open_dir_nofollow(CWD, tmp_dir)?;
    flock_retry_intr(tmp_dir_fd.as_fd(), FlockOperation::LockShared)
        .map_err(|errno| StoreError::from_errno("flock(tmp_dir)", errno))?;
    let guard = DirFlockGuard { fd: tmp_dir_fd };

    let nonce = nonces.next_nonce()?;
    let name = format!("{}.tmp", hex::encode(nonce));
    let fd = openat(
        guard.fd.as_fd(),
        name.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o666),
    )
    .map_err(|errno| StoreError::Io(std::io::Error::from(errno)))?;
    let mut file = File::from(fd);

    let write_res = (|| -> Result<(), StoreError> {
        file.write_all(value)?;
        fsync(&file).map_err(|errno| StoreError::from_errno("fsync(tmp)", errno))?;
        Ok(())
    })();

    drop(file);
    if let Err(err) = write_res {
        let _ = unlinkat(guard.fd.as_fd(), name.as_str(), AtFlags::empty());
        return Err(err);
    }

    Ok(StagedTempFile {
        guard,
        name,
        committed: false,
    })
}

fn write_sidecar_meta(
    tmp_dir: &Path,
    nonces: &dyn NonceSource,
    parent_fd: BorrowedFd<'_>,
    meta_name: &str,
    meta: ObjectMeta,
    content_hash: [u8; 32],
) -> Result<(), StoreError> {
    let encoded = meta.encode_v2(content_hash);
    let mut staged = write_and_sync_temp(tmp_dir, nonces, &encoded)?;
    staged.rename_into(parent_fd, meta_name)
}

fn create_staging_temp_file(
    tmp_dir: &Path,
    nonces: &dyn NonceSource,
) -> Result<(StagedTempFile, File), StoreError> {
    let tmp_dir_fd = open_dir_nofollow(CWD, tmp_dir)?;
    flock_retry_intr(tmp_dir_fd.as_fd(), FlockOperation::LockShared)
        .map_err(|errno| StoreError::from_errno("flock(tmp_dir)", errno))?;
    let guard = DirFlockGuard { fd: tmp_dir_fd };

    let nonce = nonces.next_nonce()?;
    let name = format!("{}.tmp", hex::encode(nonce));
    let fd = openat(
        guard.fd.as_fd(),
        name.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o666),
    )
    .map_err(|errno| StoreError::Io(std::io::Error::from(errno)))?;
    let file = File::from(fd);

    Ok((
        StagedTempFile {
            guard,
            name,
            committed: false,
        },
        file,
    ))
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
    dir_fd: BorrowedFd<'_>,
    locks_dir: &Path,
    logical_parts: &mut Vec<String>,
    prefix: &str,
    out: &mut Vec<ListEntry>,
) -> Result<(), StoreError> {
    let iter_fd = match openat(
        dir_fd,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(()),
        Err(errno) => return Err(StoreError::Io(std::io::Error::from(errno))),
    };

    let mut raw_entries: Vec<(Vec<u8>, FileType)> = Vec::new();
    {
        let mut buf = [MaybeUninit::<u8>::uninit(); DIR_READ_BUF_LEN];
        let mut raw_dir = RawDir::new(&iter_fd, &mut buf);
        while let Some(entry_res) = raw_dir.next() {
            let entry = match entry_res {
                Ok(e) => e,
                Err(Errno::NOENT) => continue,
                Err(errno) => return Err(StoreError::Io(std::io::Error::from(errno))),
            };
            let name = entry.file_name().to_bytes();
            if name == b"." || name == b".." {
                continue;
            }
            raw_entries.push((name.to_vec(), entry.file_type()));
        }
    }

    for (raw_name, d_type) in raw_entries {
        let Ok(name_str) = std::str::from_utf8(&raw_name) else {
            continue;
        };
        let file_type = if d_type == FileType::Unknown {
            match statat(dir_fd, name_str, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => FileType::from_raw_mode(st.st_mode),
                Err(Errno::NOENT) => continue,
                Err(errno) => return Err(StoreError::Io(std::io::Error::from(errno))),
            }
        } else {
            d_type
        };

        if file_type == FileType::Directory {
            if let Some(segment) = name_str.strip_prefix("d_") {
                logical_parts.push(segment.to_owned());
                let dir_prefix = logical_parts.join("/");
                if dir_could_match_prefix(&dir_prefix, prefix) {
                    match openat(
                        dir_fd,
                        name_str,
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    ) {
                        Ok(child_fd) => {
                            collect_entries(
                                child_fd.as_fd(),
                                locks_dir,
                                logical_parts,
                                prefix,
                                out,
                            )?;
                        }
                        Err(Errno::NOENT) => {}
                        Err(errno) => return Err(StoreError::Io(std::io::Error::from(errno))),
                    }
                }
                logical_parts.pop();
            }
        } else if file_type == FileType::RegularFile
            && let Some((leaf, ext)) = decode_leaf_name(name_str)
        {
            logical_parts.push(leaf.to_owned());
            let full_key = logical_parts.join("/");
            logical_parts.pop();

            if full_key.starts_with(prefix) {
                let shard_name = FsStore::lock_shard_name(&full_key);
                let _lock = ShardLock::acquire(locks_dir, &shard_name, FlockOperation::LockShared)?;
                let st = match statat(dir_fd, name_str, AtFlags::SYMLINK_NOFOLLOW) {
                    Ok(st) => st,
                    Err(Errno::NOENT) => continue,
                    Err(errno) => return Err(StoreError::Io(std::io::Error::from(errno))),
                };
                if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                    continue;
                }
                let sidecar_name = format!("m_{leaf}.{ext}");
                let fallback_mtime = u64::try_from(st.st_mtime).unwrap_or(0);
                let modified = read_sidecar_meta(dir_fd, &sidecar_name)?
                    .map(|m| m.modified)
                    .unwrap_or(fallback_mtime);
                out.push(ListEntry {
                    key: full_key,
                    size: u64::try_from(st.st_size).unwrap_or(0),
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
        let encoded = encode_key(key)?;
        let locks_dir = self.locks_dir();
        let shard_name = Self::lock_shard_name(key);
        let clock = Arc::clone(&self.clock);

        tokio::task::spawn_blocking(move || {
            let _lock = ShardLock::acquire(&locks_dir, &shard_name, FlockOperation::LockShared)?;
            let Some(parent_fd) = open_parent_dir_nofollow(&objects_dir, &encoded.dir_segments)?
            else {
                return Ok(None);
            };
            let mut file = match open_file_nofollow_readonly(parent_fd.as_fd(), &encoded.data_name)
            {
                Ok(f) => f,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(err) => return Err(StoreError::Io(err)),
            };
            // `fstat` on the open fd eliminates open-vs-stat TOCTOU races.
            let fs_meta = file.metadata()?;
            let mut bytes = Vec::with_capacity(usize::try_from(fs_meta.len()).unwrap_or(0));
            file.read_to_end(&mut bytes)?;
            let obj_meta = resolve_meta(parent_fd.as_fd(), &encoded.meta_name, &fs_meta)?;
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

    async fn get_range(
        &self,
        key: &str,
        offset: u64,
        len: u64,
    ) -> Result<Option<Bytes>, StoreError> {
        use std::os::unix::fs::FileExt as _;

        let objects_dir = self.objects_dir();
        let encoded = encode_key(key)?;
        let locks_dir = self.locks_dir();
        let shard_name = Self::lock_shard_name(key);

        tokio::task::spawn_blocking(move || {
            let _lock = ShardLock::acquire(&locks_dir, &shard_name, FlockOperation::LockShared)?;
            let Some(parent_fd) = open_parent_dir_nofollow(&objects_dir, &encoded.dir_segments)?
            else {
                return Ok(None);
            };
            let file = match open_file_nofollow_readonly(parent_fd.as_fd(), &encoded.data_name) {
                Ok(f) => f,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(err) => return Err(StoreError::Io(err)),
            };
            if len == 0 {
                return Ok(Some(Bytes::new()));
            }
            let file_len = file.metadata()?.len();
            if offset >= file_len {
                return Ok(None);
            }
            let available = file_len.saturating_sub(offset);
            let to_read =
                usize::try_from(len.min(available)).map_err(|_| StoreError::InvalidResponse {
                    message: "requested range exceeds platform usize".to_owned(),
                })?;
            let mut buf = vec![0u8; to_read];
            file.read_exact_at(&mut buf, offset)?;
            Ok(Some(Bytes::from(buf)))
        })
        .await
        .map_err(|err| StoreError::InvalidResponse {
            message: format!("blocking get_range task failed: {err}"),
        })?
    }

    async fn get_stream(&self, key: &str) -> Result<Option<(HeadResult, ByteStream)>, StoreError> {
        let objects_dir = self.objects_dir();
        let encoded = encode_key(key)?;
        let locks_dir = self.locks_dir();
        let shard_name = Self::lock_shard_name(key);
        let clock = Arc::clone(&self.clock);

        let opened = tokio::task::spawn_blocking(move || {
            let _lock = ShardLock::acquire(&locks_dir, &shard_name, FlockOperation::LockShared)?;
            let Some(parent_fd) = open_parent_dir_nofollow(&objects_dir, &encoded.dir_segments)?
            else {
                return Ok(None);
            };
            let mut file = match open_file_nofollow_readonly(parent_fd.as_fd(), &encoded.data_name)
            {
                Ok(f) => f,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(err) => return Err(StoreError::Io(err)),
            };
            let fs_meta = file.metadata()?;
            let obj_meta = resolve_meta(parent_fd.as_fd(), &encoded.meta_name, &fs_meta)?;
            let etag = match obj_meta.etag_from_sidecar() {
                Some(tag) => tag,
                None => {
                    let hash = stream_hash_file(&mut file)?;
                    file.seek(SeekFrom::Start(0))?;
                    format_etag(&hash, obj_meta.generation)
                }
            };
            let store_now = clock.realtime_secs();
            let head = HeadResult {
                size: fs_meta.len(),
                etag,
                created: obj_meta.created,
                modified: obj_meta.modified,
                store_now,
            };
            Ok(Some((head, file)))
        })
        .await
        .map_err(|err| StoreError::InvalidResponse {
            message: format!("blocking get_stream task failed: {err}"),
        })??;

        let Some((head, file)) = opened else {
            return Ok(None);
        };
        let async_file = tokio::fs::File::from_std(file);
        let stream =
            ReaderStream::with_capacity(async_file, STREAM_BUF_SIZE).map_err(StoreError::Io);
        Ok(Some((head, Box::pin(stream))))
    }

    async fn get_range_stream(
        &self,
        key: &str,
        offset: u64,
        len: u64,
    ) -> Result<Option<ByteStream>, StoreError> {
        let objects_dir = self.objects_dir();
        let encoded = encode_key(key)?;
        let locks_dir = self.locks_dir();
        let shard_name = Self::lock_shard_name(key);

        let opened = tokio::task::spawn_blocking(move || {
            let _lock = ShardLock::acquire(&locks_dir, &shard_name, FlockOperation::LockShared)?;
            let Some(parent_fd) = open_parent_dir_nofollow(&objects_dir, &encoded.dir_segments)?
            else {
                return Ok(None);
            };
            let mut file = match open_file_nofollow_readonly(parent_fd.as_fd(), &encoded.data_name)
            {
                Ok(f) => f,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(err) => return Err(StoreError::Io(err)),
            };
            if len == 0 {
                return Ok(Some((file, 0u64)));
            }
            let file_len = file.metadata()?.len();
            if offset >= file_len {
                return Ok(None);
            }
            file.seek(SeekFrom::Start(offset))?;
            let available = file_len.saturating_sub(offset).min(len);
            Ok(Some((file, available)))
        })
        .await
        .map_err(|err| StoreError::InvalidResponse {
            message: format!("blocking get_range_stream task failed: {err}"),
        })??;

        let Some((file, take_len)) = opened else {
            return Ok(None);
        };
        let async_file = tokio::fs::File::from_std(file).take(take_len);
        let stream =
            ReaderStream::with_capacity(async_file, STREAM_BUF_SIZE).map_err(StoreError::Io);
        Ok(Some(Box::pin(stream)))
    }

    async fn head(&self, key: &str) -> Result<Option<HeadResult>, StoreError> {
        let objects_dir = self.objects_dir();
        let encoded = encode_key(key)?;
        let locks_dir = self.locks_dir();
        let shard_name = Self::lock_shard_name(key);
        let clock = Arc::clone(&self.clock);

        tokio::task::spawn_blocking(move || {
            let _lock = ShardLock::acquire(&locks_dir, &shard_name, FlockOperation::LockShared)?;
            let Some(parent_fd) = open_parent_dir_nofollow(&objects_dir, &encoded.dir_segments)?
            else {
                return Ok(None);
            };
            let mut file = match open_file_nofollow_readonly(parent_fd.as_fd(), &encoded.data_name)
            {
                Ok(f) => f,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(err) => return Err(StoreError::Io(err)),
            };
            let fs_meta = file.metadata()?;
            let obj_meta = resolve_meta(parent_fd.as_fd(), &encoded.meta_name, &fs_meta)?;
            // Fast path: read the BLAKE3 hash directly from the V2 sidecar
            // without touching the object body; fall back to streaming hash
            // only for legacy V1 or missing sidecars.
            let etag = match obj_meta.etag_from_sidecar() {
                Some(tag) => tag,
                None => {
                    let hash = stream_hash_file(&mut file)?;
                    format_etag(&hash, obj_meta.generation)
                }
            };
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
        let encoded = encode_key(key)?;
        let tmp_dir = self.tmp_dir();
        let locks_dir = self.locks_dir();
        let shard_name = Self::lock_shard_name(key);
        let clock = Arc::clone(&self.clock);
        let nonces = Arc::clone(&self.nonces);
        let known_dirs = Arc::clone(&self.known_dirs);

        tokio::task::spawn_blocking(move || {
            let _lock = ShardLock::acquire(&locks_dir, &shard_name, FlockOperation::LockExclusive)?;
            let parent_fd =
                ensure_parent_dir_cached(&objects_dir, &encoded.dir_segments, &known_dirs)?;

            let hash = blake3::hash(&value);
            let mut staged = write_and_sync_temp(&tmp_dir, nonces.as_ref(), &value)?;
            let link_result = staged.link_into(parent_fd.as_fd(), &encoded.data_name);
            drop(staged);

            match link_result {
                Ok(()) => {
                    let store_now = clock.realtime_secs();
                    let obj_meta = ObjectMeta {
                        generation: 1,
                        created: store_now,
                        modified: store_now,
                        content_hash: Some(*hash.as_bytes()),
                    };
                    write_sidecar_meta(
                        &tmp_dir,
                        nonces.as_ref(),
                        parent_fd.as_fd(),
                        &encoded.meta_name,
                        obj_meta,
                        *hash.as_bytes(),
                    )?;
                    fsync(&parent_fd)
                        .map_err(|errno| StoreError::from_errno("fsync(dir)", errno))?;
                    let etag = format_etag(&hash, obj_meta.generation);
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

    async fn create_stream(
        &self,
        key: &str,
        content_len: u64,
        mut body: ByteStream,
    ) -> Result<CreateOutcome, StoreError> {
        let objects_dir = self.objects_dir();
        let encoded = encode_key(key)?;
        let tmp_dir = self.tmp_dir();
        let locks_dir = self.locks_dir();
        let shard_name = Self::lock_shard_name(key);
        let clock = Arc::clone(&self.clock);
        let nonces = Arc::clone(&self.nonces);
        let known_dirs = Arc::clone(&self.known_dirs);

        // Stage and hash the incoming stream directly into `tmp/*.tmp` without
        // buffering the entire payload in heap RAM.
        let tmp_dir_for_stage = tmp_dir.clone();
        let nonces_for_stage = Arc::clone(&nonces);
        let (mut staged, std_file) = tokio::task::spawn_blocking(move || {
            create_staging_temp_file(&tmp_dir_for_stage, nonces_for_stage.as_ref())
        })
        .await
        .map_err(|err| StoreError::InvalidResponse {
            message: format!("blocking create_stream staging task failed: {err}"),
        })??;

        let mut async_file = tokio::fs::File::from_std(std_file);
        let mut hasher = blake3::Hasher::new();
        let mut written = 0u64;
        while let Some(chunk) = body.next().await {
            let chunk = chunk?;
            written = written.checked_add(chunk.len() as u64).ok_or_else(|| {
                StoreError::InvalidResponse {
                    message: "create_stream byte count overflow".to_owned(),
                }
            })?;
            if written > content_len {
                return Err(StoreError::InvalidResponse {
                    message: format!(
                        "create_stream body exceeded declared content_len ({content_len})"
                    ),
                });
            }
            hasher.update(&chunk);
            async_file.write_all(&chunk).await?;
        }
        if written != content_len {
            return Err(StoreError::InvalidResponse {
                message: format!(
                    "create_stream body length {written} did not match declared content_len {content_len}"
                ),
            });
        }
        async_file.sync_all().await?;
        drop(async_file);
        let hash = hasher.finalize();

        tokio::task::spawn_blocking(move || {
            let _lock = ShardLock::acquire(&locks_dir, &shard_name, FlockOperation::LockExclusive)?;
            let parent_fd =
                ensure_parent_dir_cached(&objects_dir, &encoded.dir_segments, &known_dirs)?;
            let link_result = staged.link_into(parent_fd.as_fd(), &encoded.data_name);
            drop(staged);

            match link_result {
                Ok(()) => {
                    let store_now = clock.realtime_secs();
                    let obj_meta = ObjectMeta {
                        generation: 1,
                        created: store_now,
                        modified: store_now,
                        content_hash: Some(*hash.as_bytes()),
                    };
                    write_sidecar_meta(
                        &tmp_dir,
                        nonces.as_ref(),
                        parent_fd.as_fd(),
                        &encoded.meta_name,
                        obj_meta,
                        *hash.as_bytes(),
                    )?;
                    fsync(&parent_fd)
                        .map_err(|errno| StoreError::from_errno("fsync(dir)", errno))?;
                    let etag = format_etag(&hash, obj_meta.generation);
                    Ok(CreateOutcome::Created { etag, store_now })
                }
                Err(Errno::EXIST) => Ok(CreateOutcome::Taken),
                Err(errno) => Err(StoreError::from_errno("linkat", errno)),
            }
        })
        .await
        .map_err(|err| StoreError::InvalidResponse {
            message: format!("blocking create_stream commit task failed: {err}"),
        })?
    }

    async fn swap(
        &self,
        key: &str,
        expected_etag: &str,
        value: Bytes,
    ) -> Result<SwapOutcome, StoreError> {
        let objects_dir = self.objects_dir();
        let encoded = encode_key(key)?;
        let tmp_dir = self.tmp_dir();
        let locks_dir = self.locks_dir();
        let shard_name = Self::lock_shard_name(key);
        let expected_etag = expected_etag.to_owned();
        let clock = Arc::clone(&self.clock);
        let nonces = Arc::clone(&self.nonces);

        tokio::task::spawn_blocking(move || {
            let _lock = ShardLock::acquire(&locks_dir, &shard_name, FlockOperation::LockExclusive)?;

            let Some(parent_fd) = open_parent_dir_nofollow(&objects_dir, &encoded.dir_segments)?
            else {
                return Ok(SwapOutcome::Mismatch);
            };
            let mut current_file =
                match open_file_nofollow_readonly(parent_fd.as_fd(), &encoded.data_name) {
                    Ok(f) => f,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        return Ok(SwapOutcome::Mismatch);
                    }
                    Err(err) => return Err(StoreError::Io(err)),
                };
            let fs_meta = current_file.metadata()?;
            let current_meta = resolve_meta(parent_fd.as_fd(), &encoded.meta_name, &fs_meta)?;
            let current_etag = match current_meta.etag_from_sidecar() {
                Some(tag) => tag,
                None => {
                    let current_hash = stream_hash_file(&mut current_file)?;
                    format_etag(&current_hash, current_meta.generation)
                }
            };
            drop(current_file);

            if current_etag != expected_etag {
                return Ok(SwapOutcome::Mismatch);
            }

            let new_hash = blake3::hash(&value);
            let mut staged = write_and_sync_temp(&tmp_dir, nonces.as_ref(), &value)?;
            staged.rename_into(parent_fd.as_fd(), &encoded.data_name)?;
            drop(staged);

            let store_now = clock.realtime_secs();
            let next_generation = current_meta.generation.wrapping_add(1);
            let next_meta = ObjectMeta {
                generation: next_generation,
                created: current_meta.created,
                modified: store_now,
                content_hash: Some(*new_hash.as_bytes()),
            };
            write_sidecar_meta(
                &tmp_dir,
                nonces.as_ref(),
                parent_fd.as_fd(),
                &encoded.meta_name,
                next_meta,
                *new_hash.as_bytes(),
            )?;
            fsync(&parent_fd).map_err(|errno| StoreError::from_errno("fsync(dir)", errno))?;

            let etag = format_etag(&new_hash, next_generation);
            Ok(SwapOutcome::Swapped { etag, store_now })
        })
        .await
        .map_err(|err| StoreError::InvalidResponse {
            message: format!("blocking swap task failed: {err}"),
        })?
    }

    async fn delete(&self, key: &str) -> Result<u64, StoreError> {
        let objects_dir = self.objects_dir();
        let encoded = encode_key(key)?;
        let locks_dir = self.locks_dir();
        let shard_name = Self::lock_shard_name(key);
        let clock = Arc::clone(&self.clock);

        tokio::task::spawn_blocking(move || {
            let _lock = ShardLock::acquire(&locks_dir, &shard_name, FlockOperation::LockExclusive)?;
            let Some(parent_fd) = open_parent_dir_nofollow(&objects_dir, &encoded.dir_segments)?
            else {
                return Ok(clock.realtime_secs());
            };
            let mut removed_any = false;
            // Unlink the metadata sidecar BEFORE the data file so a concurrent
            // reader never observes a stale sidecar paired with a recreated object.
            match unlinkat(
                parent_fd.as_fd(),
                encoded.meta_name.as_str(),
                AtFlags::empty(),
            ) {
                Ok(()) => {
                    removed_any = true;
                }
                Err(Errno::NOENT) => {}
                Err(errno) => return Err(StoreError::Io(std::io::Error::from(errno))),
            }
            match unlinkat(
                parent_fd.as_fd(),
                encoded.data_name.as_str(),
                AtFlags::empty(),
            ) {
                Ok(()) => {
                    removed_any = true;
                }
                Err(Errno::NOENT) => {}
                Err(errno) => return Err(StoreError::Io(std::io::Error::from(errno))),
            }
            if removed_any {
                fsync(&parent_fd).map_err(|errno| StoreError::from_errno("fsync(dir)", errno))?;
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
        let locks_dir = self.locks_dir();
        let prefix = prefix.to_owned();

        tokio::task::spawn_blocking(move || {
            let objects_fd = match openat(
                CWD,
                &objects_dir,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => fd,
                Err(Errno::NOENT) => return Ok(Vec::new()),
                Err(errno) => return Err(StoreError::Io(std::io::Error::from(errno))),
            };
            let mut out = Vec::new();
            let mut logical_parts = Vec::new();
            collect_entries(
                objects_fd.as_fd(),
                &locks_dir,
                &mut logical_parts,
                &prefix,
                &mut out,
            )?;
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

    #[tokio::test]
    async fn fs_store_rejects_symlinks_with_o_nofollow() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        let store_root = dir.path().join("store");
        let outside = dir.path().join("outside-secret");
        let Ok(()) = fs::write(&outside, b"top-secret-outside-bytes") else {
            panic!("write outside secret");
        };

        let Ok(store) = FsStore::open(&store_root) else {
            panic!("open fs store");
        };

        // 1. Symlink planted at an object data path must fail closed on get/head/swap.
        let key = "public/packs/00/planted.pack";
        let Ok(CreateOutcome::Created { etag, .. }) =
            store.create(key, Bytes::from_static(b"real")).await
        else {
            panic!("create key");
        };
        let obj_dir = store_root
            .join("objects")
            .join("d_public")
            .join("d_packs")
            .join("d_00");
        let data_path = obj_dir.join("f_planted.pack.obj");
        let meta_path = obj_dir.join("m_planted.pack.obj");

        let Ok(()) = fs::remove_file(&data_path) else {
            panic!("remove data");
        };
        let Ok(()) = std::os::unix::fs::symlink(&outside, &data_path) else {
            panic!("symlink data");
        };
        assert!(store.get(key).await.is_err());
        assert!(store.head(key).await.is_err());
        assert!(
            store
                .swap(key, &etag, Bytes::from_static(b"new"))
                .await
                .is_err()
        );

        // 2. Restore regular data file and plant a symlink at the metadata sidecar.
        let Ok(()) = fs::remove_file(&data_path) else {
            panic!("remove data symlink");
        };
        let Ok(()) = fs::write(&data_path, b"real") else {
            panic!("restore data");
        };
        let Ok(()) = fs::remove_file(&meta_path) else {
            panic!("remove sidecar");
        };
        let Ok(()) = std::os::unix::fs::symlink(&outside, &meta_path) else {
            panic!("symlink sidecar");
        };
        assert!(store.get(key).await.is_err());
        assert!(store.head(key).await.is_err());

        // 3. Symlink planted at an intermediate directory must fail closed.
        let outside_dir = dir.path().join("outside-dir");
        let Ok(()) = fs::create_dir(&outside_dir) else {
            panic!("create outside dir");
        };
        let evil_dir = store_root.join("objects").join("d_evil");
        let Ok(()) = std::os::unix::fs::symlink(&outside_dir, &evil_dir) else {
            panic!("symlink dir");
        };
        assert!(store.get("evil/escape").await.is_err());
        assert!(
            store
                .create("evil/escape", Bytes::from_static(b"x"))
                .await
                .is_err()
        );

        // 4. Symlink planted at a shard lockfile must fail closed.
        let lock_key = "public/refs/heads/lock-target";
        let lock_file = store_root
            .join("locks")
            .join(FsStore::lock_shard_name(lock_key));
        let _ = fs::remove_file(&lock_file);
        let Ok(()) = std::os::unix::fs::symlink(&outside, &lock_file) else {
            panic!("symlink lock");
        };
        assert!(store.get(lock_key).await.is_err());
    }

    #[tokio::test]
    async fn fs_store_sweeps_orphaned_tmp_files_safely() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        let store_root = dir.path().join("store");
        let outside = dir.path().join("outside.txt");
        let Ok(()) = fs::write(&outside, b"do-not-touch") else {
            panic!("write outside");
        };

        // Initialize once so tmp/ exists, then plant an orphaned .tmp file,
        // a non-.tmp file, and a symlink named *.tmp pointing outside the store.
        let Ok(_initial) = FsStore::open(&store_root) else {
            panic!("initial open");
        };
        let tmp_dir = store_root.join("tmp");
        let orphan_path = tmp_dir.join("dead-crash.tmp");
        let unrelated_path = tmp_dir.join("keep.txt");
        let symlink_tmp = tmp_dir.join("evil-link.tmp");

        let Ok(()) = fs::write(&orphan_path, b"partial-bytes") else {
            panic!("write orphan");
        };
        let Ok(()) = fs::write(&unrelated_path, b"keep-me") else {
            panic!("write unrelated");
        };
        let Ok(()) = std::os::unix::fs::symlink(&outside, &symlink_tmp) else {
            panic!("symlink tmp");
        };

        // Re-opening when idle sweeps only regular `*.tmp` files without
        // following or touching symlink targets.
        let Ok(_reopened) = FsStore::open(&store_root) else {
            panic!("reopen store");
        };
        assert!(!orphan_path.exists(), "orphaned .tmp file must be swept");
        assert!(unrelated_path.exists(), "non-.tmp file must be preserved");
        assert!(
            fs::symlink_metadata(&symlink_tmp).is_ok(),
            "symlink in tmp/ must not be followed or removed as regular file"
        );
        assert_eq!(
            fs::read(&outside).ok().as_deref(),
            Some(b"do-not-touch".as_slice())
        );

        // While an active writer holds `LOCK_SH` on `tmp/`, a concurrent
        // `FsStore::open` must NOT delete its in-flight `.tmp` file.
        let nonces = CounterNonceSource::default();
        let active_staged = match write_and_sync_temp(&tmp_dir, &nonces, b"in-flight") {
            Ok(staged) => staged,
            Err(err) => panic!("stage active temp file: {err}"),
        };
        let active_path = tmp_dir.join(&active_staged.name);
        assert!(active_path.exists());

        let Ok(_concurrent_open) = FsStore::open(&store_root) else {
            panic!("concurrent open during active write");
        };
        assert!(
            active_path.exists(),
            "concurrent FsStore::open must not delete an active writer's in-flight .tmp file"
        );
        drop(active_staged);
        assert!(
            !active_path.exists(),
            "dropped uncommitted StagedTempFile cleans up"
        );
    }

    #[tokio::test]
    async fn fs_store_v2_sidecar_etag_streaming_io_and_legacy_v1_fallback() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        let Ok(store) = FsStore::open(dir.path()) else {
            panic!("open fs store");
        };

        // 1. Streaming create + streaming get + streaming range read + V2 sidecar ETag.
        let payload = vec![0x7Du8; 200_000];
        let chunks: Vec<Result<Bytes, StoreError>> = payload
            .chunks(16_384)
            .map(|c| Ok(Bytes::copy_from_slice(c)))
            .collect();
        let body: ByteStream = Box::pin(futures_util::stream::iter(chunks));
        let Ok(CreateOutcome::Created { etag, .. }) = store
            .create_stream("public/packs/00/stream-obj", payload.len() as u64, body)
            .await
        else {
            panic!("create_stream");
        };

        // Duplicate create_stream returns Taken.
        let dup_body: ByteStream = Box::pin(futures_util::stream::once(async {
            Ok(Bytes::from_static(b"dup"))
        }));
        assert!(matches!(
            store
                .create_stream("public/packs/00/stream-obj", 3, dup_body)
                .await,
            Ok(CreateOutcome::Taken)
        ));

        // Verify the sidecar on disk is 56 bytes (V2) and `head` returns the exact ETag.
        let meta_path = dir
            .path()
            .join("objects/d_public/d_packs/d_00/m_stream-obj.obj");
        let Ok(meta_bytes) = fs::read(&meta_path) else {
            panic!("read sidecar");
        };
        assert_eq!(meta_bytes.len(), META_LEN_V2);

        let Ok(Some(head)) = store.head("public/packs/00/stream-obj").await else {
            panic!("head");
        };
        assert_eq!(head.etag, etag);
        assert_eq!(head.size, payload.len() as u64);

        // `get_stream` yields full payload.
        let Ok(Some((stream_head, mut stream))) =
            store.get_stream("public/packs/00/stream-obj").await
        else {
            panic!("get_stream");
        };
        assert_eq!(stream_head.etag, etag);
        let mut collected = Vec::new();
        while let Some(part) = stream.next().await {
            let Ok(chunk) = part else {
                panic!("stream chunk");
            };
            collected.extend_from_slice(&chunk);
        }
        assert_eq!(collected, payload);

        // `get_range_stream` yields exact slice.
        let Ok(Some(mut rstream)) = store
            .get_range_stream("public/packs/00/stream-obj", 100, 1024)
            .await
        else {
            panic!("get_range_stream");
        };
        let mut ranged = Vec::new();
        while let Some(part) = rstream.next().await {
            let Ok(chunk) = part else {
                panic!("range chunk");
            };
            ranged.extend_from_slice(&chunk);
        }
        assert_eq!(ranged, payload[100..1124]);

        // Truncating sidecar back to V1 (24 bytes) still computes the identical ETag via fallback!
        assert!(fs::write(&meta_path, &meta_bytes[..META_LEN_V1]).is_ok());
        let Ok(Some(legacy_head)) = store.head("public/packs/00/stream-obj").await else {
            panic!("legacy head");
        };
        assert_eq!(legacy_head.etag, etag);
    }
}
