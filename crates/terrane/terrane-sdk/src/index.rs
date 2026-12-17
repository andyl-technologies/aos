//! Validated binary structural index (`TRNINDEX`) compilation, loading,
//! optional kernel fs-verity enforcement, atomic persistence, and zero-copy
//! metadata inspection.
//!
//! A structural index serializes one canonical [`TreeNode`] into a flat,
//! naturally aligned little-endian table so local FUSE mounts can answer
//! `LOOKUP`, `GETATTR`, `READLINK`, and `READDIR` completely in memory without
//! touching the object store.
//!
//! # Layout
//!
//! ```text
//! header   40 bytes   magic "TRNINDEX", then four u64 LE:
//!                     entry_count, entries_offset (40), arena_offset, arena_len
//! entries  104 bytes  each, `entry_count` rows in depth-first directory-run order
//! arena    variable   names and symlink targets in entry order, tightly packed
//! padding  0..7 bytes zero bytes aligning total length to a multiple of 8
//! ```

use std::collections::BTreeSet;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{Read as _, Write as _};
use std::ops::Range;
use std::os::fd::AsFd as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use aos_linux_fsverity::is_verity_enabled;
use terrane_core::base::{ContentRef, Digest};
use terrane_index::{
    FileKind as InnerFileKind, IndexBuilder as InnerIndexBuilder, IndexError,
    IndexView as InnerIndexView, MountAttr as InnerMountAttr, file_id as inner_file_id,
    index_id as inner_index_id,
};

use crate::error::{Error, ErrorKind, Result};
use crate::types::ids::{BlobId, FileId, ObjectDigest};
use crate::types::tree::TreeNode;

static ATOMIC_TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// File type reported by structural index entries and Terrane mounts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[non_exhaustive]
pub enum FileKind {
    /// Regular file (`S_IFREG`).
    Regular,
    /// Symbolic link (`S_IFLNK`).
    Symlink,
    /// Directory (`S_IFDIR`).
    Directory,
}

impl FileKind {
    /// Returns the canonical lowercase string identifier (`"regular"`, `"symlink"`, `"directory"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Regular => "regular",
            Self::Symlink => "symlink",
            Self::Directory => "directory",
        }
    }

    /// Returns the POSIX `S_IFMT` file-type bits for `st_mode`.
    #[must_use]
    pub const fn mode_type_bits(self) -> u32 {
        match self {
            Self::Regular => 0o100_000,
            Self::Symlink => 0o120_000,
            Self::Directory => 0o040_000,
        }
    }

    /// Returns the POSIX `d_type` (`DT_*`) directory-entry constant.
    #[must_use]
    pub const fn dirent_type(self) -> u32 {
        match self {
            Self::Regular => 8,
            Self::Symlink => 10,
            Self::Directory => 4,
        }
    }

    const fn from_inner(kind: InnerFileKind) -> Self {
        match kind {
            InnerFileKind::Regular => Self::Regular,
            InnerFileKind::Symlink => Self::Symlink,
            InnerFileKind::Directory => Self::Directory,
        }
    }
}

/// Deterministic POSIX `stat` attributes derived from a structural index entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct MountAttr {
    /// File type (`Regular`, `Symlink`, or `Directory`).
    pub kind: FileKind,
    /// Permission bits (`0o444`, `0o555`, or `0o777`).
    pub mode: u32,
    /// Owner UID (`0` in canonical mounts before ID mapping).
    pub uid: u32,
    /// Group GID (`0` in canonical mounts before ID mapping).
    pub gid: u32,
    /// Link count (`1` for files/links, `2 + subdirectories` for directories).
    pub nlink: u32,
    /// Logical byte size (`0` for directories, target length for symlinks).
    pub size: u64,
    /// Allocated 512-byte block count (`size.div_ceil(512)` for regular files).
    pub blocks: u64,
    /// Deterministic timestamp seconds (`atime`/`mtime`/`ctime`, always `1`).
    pub time: u64,
}

impl MountAttr {
    /// Constructs deterministic attributes for a regular file.
    #[must_use]
    pub const fn regular(executable: bool, size: u64) -> Self {
        Self {
            kind: FileKind::Regular,
            mode: if executable { 0o555 } else { 0o444 },
            uid: 0,
            gid: 0,
            nlink: 1,
            size,
            blocks: size.div_ceil(512),
            time: 1,
        }
    }

    /// Constructs deterministic attributes for a symbolic link.
    #[must_use]
    pub const fn symlink(target_len: u64) -> Self {
        Self {
            kind: FileKind::Symlink,
            mode: 0o777,
            uid: 0,
            gid: 0,
            nlink: 1,
            size: target_len,
            blocks: 0,
            time: 1,
        }
    }

    /// Constructs deterministic attributes for a directory with link count `nlink`.
    #[must_use]
    pub const fn directory(nlink: u32) -> Self {
        Self {
            kind: FileKind::Directory,
            mode: 0o555,
            uid: 0,
            gid: 0,
            nlink,
            size: 0,
            blocks: 0,
            time: 1,
        }
    }

    /// Returns the combined POSIX `st_mode` (`S_IFMT | mode`).
    #[must_use]
    pub const fn st_mode(self) -> u32 {
        self.kind.mode_type_bits() | self.mode
    }

    const fn from_inner(attr: InnerMountAttr) -> Self {
        Self {
            kind: FileKind::from_inner(attr.kind),
            mode: attr.mode,
            uid: attr.uid,
            gid: attr.gid,
            nlink: attr.nlink,
            size: attr.size,
            blocks: attr.blocks,
            time: attr.time,
        }
    }
}

/// Decoded metadata summary for one entry inside a validated [`IndexView`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct IndexEntry {
    /// Zero-based entry index within the structural index table (`0` is the root).
    pub index: usize,
    /// Entry file type.
    pub kind: FileKind,
    /// Entry name bytes (empty for the root entry `0`).
    pub name: Vec<u8>,
    /// Deterministic POSIX attributes for this entry.
    pub attr: MountAttr,
    /// Sealed file digest when `kind == FileKind::Regular`.
    pub sealed_id: Option<FileId>,
    /// Content blob reference when `kind == FileKind::Regular`.
    pub content: Option<BlobId>,
    /// Raw symlink target bytes when `kind == FileKind::Symlink`.
    pub symlink_target: Option<Vec<u8>>,
    /// Contiguous child entry index range when `kind == FileKind::Directory`.
    pub children: Option<Range<usize>>,
}

/// Zero-copy validated view over a `TRNINDEX` binary structural index buffer.
///
/// Every reader method is total and returns `None` for out-of-bounds indices or
/// mismatched entry kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexView<'a> {
    inner: InnerIndexView<'a>,
}

impl<'a> IndexView<'a> {
    /// Single-pass validates `bytes` as a `TRNINDEX` structural index.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::IntegrityViolation`] if the header, entry table,
    /// arena bounds, or directory ordering fails validation.
    pub fn validate(bytes: &'a [u8]) -> Result<Self> {
        let inner = InnerIndexView::validate(bytes).map_err(map_index_error)?;
        Ok(Self { inner })
    }

    /// Single-pass validates `bytes` as a mountable `TRNINDEX` structural index
    /// (requiring entry `0` to be a directory root).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::IntegrityViolation`] if validation fails or the root
    /// entry is not a directory.
    pub fn validate_mount(bytes: &'a [u8]) -> Result<Self> {
        let inner = InnerIndexView::validate_mount(bytes).map_err(map_index_error)?;
        Ok(Self { inner })
    }

    /// Returns the total number of entries in this structural index.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` when the index contains zero entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Returns `true` when entry `0` is a directory.
    #[must_use]
    pub fn is_dir_root(&self) -> bool {
        self.inner.is_dir_root()
    }

    /// Returns the underlying validated `TRNINDEX` byte slice.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.inner.as_bytes()
    }

    /// Returns a full decoded [`IndexEntry`] summary for `entry`, if in bounds.
    #[must_use]
    pub fn entry(&self, entry: usize) -> Option<IndexEntry> {
        let (name_bytes, kind) = self.entry_name_and_kind(entry)?;
        let attr = self.attr_of(entry)?;
        Some(IndexEntry {
            index: entry,
            kind,
            name: name_bytes.to_vec(),
            attr,
            sealed_id: self.sealed_of(entry),
            content: self.content_of(entry),
            symlink_target: self.readlink(entry).map(<[u8]>::to_vec),
            children: self.dir_children(entry),
        })
    }

    /// Returns the deterministic [`MountAttr`] for `entry`, if in bounds.
    #[must_use]
    pub fn attr_of(&self, entry: usize) -> Option<MountAttr> {
        self.inner.attr_of(entry).map(MountAttr::from_inner)
    }

    /// Returns the raw symlink target bytes for `entry` when it is a symlink.
    #[must_use]
    pub fn readlink(&self, entry: usize) -> Option<&'a [u8]> {
        self.inner.readlink(entry)
    }

    /// Returns the sealed [`FileId`] for `entry` when it is a regular file.
    #[must_use]
    pub fn sealed_of(&self, entry: usize) -> Option<FileId> {
        self.inner.sealed_of(entry).map(FileId::from_core)
    }

    /// Returns the opaque [`BlobId`] content reference for `entry` when it is a regular file.
    #[must_use]
    pub fn content_of(&self, entry: usize) -> Option<BlobId> {
        self.inner.content_of(entry).map(BlobId::from_core)
    }

    /// Lists `(name, kind)` pairs for all immediate children of directory `entry`.
    #[must_use]
    pub fn readdir(&self, entry: usize) -> Option<Vec<(&'a [u8], FileKind)>> {
        self.inner.readdir(entry).map(|rows| {
            rows.into_iter()
                .map(|(name, kind)| (name, FileKind::from_inner(kind)))
                .collect()
        })
    }

    /// Returns the contiguous range of child entry indices for directory `entry`.
    #[must_use]
    pub fn dir_children(&self, entry: usize) -> Option<Range<usize>> {
        self.inner.dir_children(entry)
    }

    /// Returns `(name_bytes, kind)` for `entry` without heap allocation.
    #[must_use]
    pub fn entry_name_and_kind(&self, entry: usize) -> Option<(&'a [u8], FileKind)> {
        self.inner
            .entry_name_and_kind(entry)
            .map(|(name, kind)| (name, FileKind::from_inner(kind)))
    }

    /// Binary-searches directory `entry` for an immediate child named `name`.
    #[must_use]
    pub fn lookup_child(&self, entry: usize, name: &[u8]) -> Option<usize> {
        self.inner.lookup_child(entry, name)
    }

    /// Walks `path` components from the root entry `0` and returns the matching
    /// entry index, if present.
    #[must_use]
    pub fn locate<S: AsRef<[u8]>>(&self, path: &[S]) -> Option<usize> {
        self.inner.locate(path)
    }

    /// Reconstructs the canonical [`TreeNode`] represented by this index.
    #[must_use]
    pub fn rebuild_tree(&self) -> Option<TreeNode> {
        self.inner.try_rebuild_tree().map(TreeNode::from_core)
    }
}

/// Metadata stamp captured via `fstat` on an opened structural index file,
/// eliminating stat-to-open TOCTOU races when watching for index replacements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct IndexStamp {
    /// Backing filesystem device ID (`st_dev`).
    pub dev: u64,
    /// Inode number (`st_ino`).
    pub ino: u64,
    /// File length in bytes (`st_size`).
    pub len: u64,
    /// Modification timestamp seconds (`st_mtime`).
    pub mtime_secs: i64,
    /// Modification timestamp nanoseconds (`st_mtime_nsec`).
    pub mtime_nsec: i64,
    /// Status-change timestamp seconds (`st_ctime`).
    pub ctime_secs: i64,
    /// Status-change timestamp nanoseconds (`st_ctime_nsec`).
    pub ctime_nsec: i64,
}

impl IndexStamp {
    /// Captures an [`IndexStamp`] from [`std::fs::Metadata`].
    #[must_use]
    pub fn from_metadata(meta: &Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            len: meta.len(),
            mtime_secs: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime_secs: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        }
    }
}

/// Owned, validated `TRNINDEX` structural index buffer safe from external
/// file truncation, `SIGBUS`, and TOCTOU mutation.
///
/// Validation runs once at load or build time; subsequent calls to
/// [`Self::view`] reconstruct an [`IndexView`] in `O(1)` time from cached
/// header offsets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedIndex {
    bytes: Vec<u8>,
    entry_count: usize,
    arena_offset: usize,
    arena_len: usize,
}

impl LoadedIndex {
    /// Validates an owned `TRNINDEX` byte buffer with
    /// [`IndexView::validate_mount`] (requiring entry `0` to be a directory).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::IntegrityViolation`] if validation fails or the root
    /// is not a directory.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self> {
        let view = InnerIndexView::validate_mount(&bytes).map_err(map_index_error)?;
        let entry_count = view.len();
        let arena_offset = view.arena_offset();
        let arena_len = view.arena_len();
        Ok(Self {
            bytes,
            entry_count,
            arena_offset,
            arena_len,
        })
    }

    /// Opens `path`, captures its [`IndexStamp`] via `fstat` on the opened
    /// descriptor, optionally enforces kernel fs-verity (`require_verity`),
    /// reads all bytes into an owned buffer, and validates the index.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::NotFound`] / [`ErrorKind::Io`] on filesystem errors,
    /// [`ErrorKind::IntegrityViolation`] if `require_verity` is enabled and
    /// kernel fs-verity is absent or unreadable, or if structural validation
    /// fails.
    pub fn load_file_with_stamp(path: &Path, require_verity: bool) -> Result<(Self, IndexStamp)> {
        let mut file = File::open(path)
            .map_err(|err| Error::from_io("load_index", Some(path.display().to_string()), err))?;
        let meta = file
            .metadata()
            .map_err(|err| Error::from_io("fstat_index", Some(path.display().to_string()), err))?;
        let stamp = IndexStamp::from_metadata(&meta);

        if require_verity {
            let enabled = is_verity_enabled(file.as_fd()).map_err(|err| {
                Error::new(
                    ErrorKind::IntegrityViolation,
                    format!("fs-verity check failed for structural index: {err}"),
                )
                .with_operation("load_index")
                .with_subject(path.display().to_string())
            })?;
            if !enabled {
                return Err(Error::new(
                    ErrorKind::IntegrityViolation,
                    "structural index file does not have kernel fs-verity enabled",
                )
                .with_operation("load_index")
                .with_subject(path.display().to_string()));
            }
        }

        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|err| Error::from_io("read_index", Some(path.display().to_string()), err))?;

        let index = Self::from_bytes(bytes)?;
        Ok((index, stamp))
    }

    /// Opens `path`, optionally enforces kernel fs-verity (`require_verity`),
    /// reads into an owned buffer, and validates as a mountable structural index.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on I/O, missing fs-verity, or structural validation failure.
    pub fn load_file(path: &Path, require_verity: bool) -> Result<Self> {
        Self::load_file_with_stamp(path, require_verity).map(|(index, _)| index)
    }

    /// Returns a zero-copy validated [`IndexView`] over the owned buffer in
    /// `O(1)` time without re-validating every row.
    #[must_use]
    pub fn view(&self) -> IndexView<'_> {
        match InnerIndexView::from_validated_header(
            &self.bytes,
            self.entry_count,
            self.arena_offset,
            self.arena_len,
        ) {
            Ok(inner) => IndexView { inner },
            Err(_) => unreachable!("LoadedIndex bytes are immutable and validated at construction"),
        }
    }

    /// Borrows the raw validated `TRNINDEX` bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consumes this loaded index and returns its owned `TRNINDEX` bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// Computes the canonical domain-separated [`ObjectDigest`] (`index_id`) of
    /// this structural index.
    #[must_use]
    pub fn index_id(&self) -> ObjectDigest {
        compute_index_id(&self.bytes)
    }

    /// Collects every distinct sealed file digest and content-reference root
    /// digest referenced by regular files in this index, sorted deterministically
    /// for host-cache lease acquisition.
    #[must_use]
    pub fn collect_lease_keys(&self) -> Vec<ObjectDigest> {
        let view = self.view();
        let mut keys = BTreeSet::new();
        for idx in 0..view.len() {
            if let Some(sealed_id) = view.sealed_of(idx) {
                keys.insert(ObjectDigest::from_bytes(sealed_id.into_bytes()));
            }
            if let Some(blob_id) = view.content_of(idx) {
                keys.insert(blob_id.digest());
            }
        }
        keys.into_iter().collect()
    }

    /// Atomically persists this validated structural index to `path` with mode
    /// `0o644` using a unique sibling temporary file, `sync_all`, and atomic
    /// `rename`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Io`] if directory creation, temp-file creation,
    /// writing, syncing, chmod, or atomic rename fails.
    pub fn write_atomic(&self, path: &Path) -> Result<()> {
        write_atomic_index_bytes(path, &self.bytes)
    }
}

/// Atomically writes `index_bytes` to `path` (mode `0o644`) via a unique sibling
/// temporary file (`O_CREAT | O_EXCL | O_NOFOLLOW`), `sync_all`, and `rename`.
///
/// Validates `index_bytes` with [`IndexView::validate_mount`] before touching
/// the filesystem so corrupt buffers can never replace a live index.
///
/// # Errors
///
/// Returns [`ErrorKind::IntegrityViolation`] if `index_bytes` is not a valid
/// mountable `TRNINDEX`, or [`ErrorKind::Io`] on filesystem failure.
pub fn write_atomic_index_bytes(path: &Path, index_bytes: &[u8]) -> Result<()> {
    let _ = IndexView::validate_mount(index_bytes)?;

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| {
            Error::from_io(
                "write_index_atomic",
                Some(parent.display().to_string()),
                err,
            )
        })?;
    }

    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("index.trnindex");
    let seq = ATOMIC_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".{base_name}.{}.{seq}.tmp", std::process::id());
    let tmp_path = path.with_file_name(tmp_name);

    let mut tmp_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(&tmp_path)
        .map_err(|err| {
            Error::from_io(
                "write_index_atomic",
                Some(tmp_path.display().to_string()),
                err,
            )
        })?;

    if let Err(err) = tmp_file
        .write_all(index_bytes)
        .and_then(|()| tmp_file.sync_all())
    {
        drop(tmp_file);
        let _ = fs::remove_file(&tmp_path);
        return Err(Error::from_io(
            "write_index_atomic",
            Some(tmp_path.display().to_string()),
            err,
        ));
    }
    drop(tmp_file);

    if let Err(err) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o644)) {
        let _ = fs::remove_file(&tmp_path);
        return Err(Error::from_io(
            "write_index_atomic",
            Some(tmp_path.display().to_string()),
            err,
        ));
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(Error::from_io(
            "write_index_atomic",
            Some(path.display().to_string()),
            err,
        ));
    }

    Ok(())
}

/// Compiler turning canonical [`TreeNode`] directories into validated binary
/// `TRNINDEX` structural indexes.
#[derive(Debug, Default, Clone, Copy)]
pub struct IndexBuilder;

impl IndexBuilder {
    /// Checks that `tree` satisfies `TRNINDEX` entry-count and arena-size bounds
    /// without allocating the output buffer.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::TooLarge`] or [`ErrorKind::InvalidInput`] if `tree`
    /// exceeds structural index limits or is non-canonical.
    pub fn check_bounds(tree: &TreeNode) -> Result<()> {
        let core = tree.to_core();
        InnerIndexBuilder::check_bounds(&core)
            .map(|_| ())
            .map_err(map_index_error)
    }

    /// Compiles `tree` into raw `TRNINDEX` bytes, calling `sealing_fn` to map
    /// each regular file's [`BlobId`] to its sealed [`FileId`].
    ///
    /// # Errors
    ///
    /// Returns [`Error`] if `tree` is non-canonical, exceeds structural index
    /// limits, or fails compilation.
    pub fn compile_bytes<F>(tree: &TreeNode, sealing_fn: F) -> Result<Vec<u8>>
    where
        F: Fn(BlobId) -> FileId,
    {
        let core = tree.to_core();
        let _ = InnerIndexBuilder::check_bounds(&core).map_err(map_index_error)?;
        InnerIndexBuilder::compile(&core, |cref: &ContentRef| -> Digest {
            sealing_fn(BlobId::from_core(*cref)).to_core()
        })
        .map_err(map_index_error)
    }

    /// Compiles `tree` and validates it as a mountable [`LoadedIndex`].
    ///
    /// # Errors
    ///
    /// Returns [`Error`] if compilation fails or the root of `tree` is not a directory.
    pub fn compile<F>(tree: &TreeNode, sealing_fn: F) -> Result<LoadedIndex>
    where
        F: Fn(BlobId) -> FileId,
    {
        let bytes = Self::compile_bytes(tree, sealing_fn)?;
        LoadedIndex::from_bytes(bytes)
    }
}

/// Computes the canonical domain-separated sealed [`FileId`]
/// (`BLAKE3("terrane-file-v1\0" || bytes)`) for complete regular-file bytes.
#[must_use]
pub fn compute_file_id(bytes: &[u8]) -> FileId {
    FileId::from_core(inner_file_id(bytes))
}

/// Computes the canonical domain-separated structural index [`ObjectDigest`]
/// (`BLAKE3("terrane-index-v1\0" || index_bytes)`).
#[must_use]
pub fn compute_index_id(index_bytes: &[u8]) -> ObjectDigest {
    ObjectDigest::from_core(inner_index_id(index_bytes))
}

fn map_index_error(err: IndexError) -> Error {
    let kind = match &err {
        IndexError::TooLarge => ErrorKind::TooLarge,
        IndexError::NotCanonical => ErrorKind::InvalidInput,
        IndexError::RootNotDirectory
        | IndexError::Unreadable { .. }
        | IndexError::NoTree { .. }
        | IndexError::NotExact { .. } => ErrorKind::IntegrityViolation,
    };
    Error::new(kind, err.to_string())
        .with_operation("index")
        .with_source(err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ids::ObjectKind;
    use crate::types::tree::TreeEntry;

    #[test]
    fn index_builder_round_trip_atomic_write_and_lease_keys() {
        let payload = b"hello structural index";
        let chunk = ObjectKind::Chunk.digest_of(payload);
        let blob = BlobId::inline(chunk);
        let fid = compute_file_id(payload);

        let sub = TreeNode::dir(vec![
            TreeEntry::new(
                b"data.txt",
                TreeNode::file(false, payload.len() as u64, blob),
            )
            .unwrap_or_else(|e| panic!("{e}")),
            TreeEntry::new(
                b"link",
                TreeNode::symlink(b"data.txt").unwrap_or_else(|e| panic!("{e}")),
            )
            .unwrap_or_else(|e| panic!("{e}")),
        ])
        .unwrap_or_else(|e| panic!("{e}"));
        let root = TreeNode::dir(vec![
            TreeEntry::new(b"sub", sub).unwrap_or_else(|e| panic!("{e}")),
        ])
        .unwrap_or_else(|e| panic!("{e}"));

        let loaded = IndexBuilder::compile(&root, |_| fid).unwrap_or_else(|e| panic!("{e}"));
        let view = loaded.view();
        assert!(view.is_dir_root());
        assert_eq!(view.len(), 4);

        let data_idx = view.locate(&["sub", "data.txt"]);
        assert!(data_idx.is_some());
        let entry = data_idx.and_then(|idx| view.entry(idx));
        assert!(matches!(
            entry,
            Some(ref e) if e.kind == FileKind::Regular
                && e.sealed_id == Some(fid)
                && e.content == Some(blob)
        ));

        let lease_keys = loaded.collect_lease_keys();
        assert!(lease_keys.contains(&chunk));
        assert!(lease_keys.contains(&ObjectDigest::from_bytes(fid.into_bytes())));

        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let idx_path = tmp.path().join("nested/tree.trnindex");
        loaded
            .write_atomic(&idx_path)
            .unwrap_or_else(|e| panic!("{e}"));

        let (reloaded, stamp) =
            LoadedIndex::load_file_with_stamp(&idx_path, false).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(reloaded.index_id(), loaded.index_id());
        assert_eq!(stamp.len, loaded.as_bytes().len() as u64);
        assert_eq!(reloaded.view().rebuild_tree(), Some(root));
    }
}
