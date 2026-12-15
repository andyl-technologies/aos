//! Pure read-only FUSE state machine matching `Terrane.Fuse` and
//! `Terrane.Fuse.Theorems`.
//!
//! Tracks connection-local inode numbering (`MountConn`), per-inode `nlookup`
//! counts, open handles (including [`Handle::EmptyFile`] requiring no host
//! cache descriptor), per-inode refcounted passthrough [`Backing`] entries
//! (`0 -> 1` open, `n -> n + 1` reuse avoiding `-EBUSY`, `1 -> 0` close), and
//! graceful `FUSE_DESTROY` drain.

use std::collections::BTreeMap;

use terrane_core::base::Digest;
use terrane_index::IndexView;
use terrane_mount::mount::{
    FIRST_INO, FileKind, MountAttr, MountConn, ROOT_INO, UNKNOWN_INO, next_ino,
};
use terrane_mount::surface::ReaderMode;
use terrane_wire::Errno;

/// `max_stack_depth` negotiated in `FUSE_INIT` for passthrough
/// (`Terrane.Fuse.maxStackDepth`).
///
/// Must be `1` (not larger) because Linux's `FILESYSTEM_MAX_STACK_DEPTH` is `2`,
/// allowing a passthrough FUSE mount to serve beneath a writable overlayfs layer.
pub const MAX_STACK_DEPTH: u32 = 1;

/// Seconds value for [`Timeout::Unlimited`] (`2^32`, ~136 years), avoiding
/// `u64::MAX` which wraps to `-1` in Linux signed `time64_t`.
pub const TIMEOUT_UNLIMITED_SECS: u64 = 1u64 << 32;

/// Kernel cache timeout for entry and attribute replies (`Terrane.Fuse.Timeout`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Timeout {
    /// Cache for the lifetime of the mount (`2^32` seconds on the wire).
    Unlimited,
}

impl Timeout {
    /// Returns the timeout seconds value (`Terrane.Fuse.Timeout.seconds`).
    #[must_use]
    pub const fn seconds(self) -> u64 {
        match self {
            Self::Unlimited => TIMEOUT_UNLIMITED_SECS,
        }
    }

    /// Returns the canonical lowercase name used in conformance vectors.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unlimited => "unlimited",
        }
    }
}

/// Returns the entry and attribute cache timeout for `mode`
/// (`Terrane.Fuse.timeout`).
///
/// Both [`ReaderMode::Pinned`] and [`ReaderMode::Following`] return
/// [`Timeout::Unlimited`], because each FUSE mount serves one immutable tree
/// and following ref advances replace the entire mount via `MOVE_MOUNT_BENEATH`.
#[must_use]
pub const fn timeout(mode: ReaderMode) -> Timeout {
    match mode {
        ReaderMode::Pinned | ReaderMode::Following => Timeout::Unlimited,
    }
}

/// Immutable per-mount configuration (`Terrane.Fuse.Config`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseConfig {
    /// Whether this exposure is pinned or following a ref.
    pub mode: ReaderMode,
    /// Host-cache lease id pinning sealed files opened by this mount.
    pub lease: u64,
    /// Whether non-empty file opens attach a passthrough backing file.
    pub passthrough: bool,
    /// Owner UID presented when `for_writable_lower` is `true`; ignored when `false`.
    pub uid: u32,
    /// Owner GID presented when `for_writable_lower` is `true`; ignored when `false`.
    pub gid: u32,
    /// Whether this FUSE mount serves as the read-only lower layer beneath a
    /// writable overlayfs mount (`Terrane.Fuse.Config.forWritableLower`).
    ///
    /// When `false`, attributes are standalone read-only `Mount.attr`
    /// (`uid = 0, gid = 0, 0444/0555`). When `true`, attributes carry
    /// `(uid, gid)` and owner-write bits (`0o200`) on regular files and
    /// directories.
    pub for_writable_lower: bool,
}

/// Transforms index-read read-only attributes into the attributes presented by
/// `terrane-fuse` under `config` (`Terrane.Fuse.applyConfigAttr`).
#[must_use]
pub fn apply_config_attr(config: &FuseConfig, mut attr: MountAttr) -> MountAttr {
    if !config.for_writable_lower {
        return attr;
    }
    match attr.kind {
        FileKind::Regular | FileKind::Directory => {
            attr.mode |= 0o200;
            attr.uid = config.uid;
            attr.gid = config.gid;
        }
        FileKind::Symlink => {
            attr.uid = config.uid;
            attr.gid = config.gid;
        }
    }
    attr
}

/// Host sealed-file environment queried by [`step`] (`Terrane.Fuse.Env`).
pub trait FuseEnv {
    /// Requests a sealed-file descriptor handle for `sealed_id` under `lease`.
    ///
    /// Returns `None` if the cache cannot provide the sealed file.
    fn obtain(&mut self, lease: u64, sealed_id: &Digest) -> Option<u64>;

    /// Reads up to `size` bytes starting at `offset` from `descriptor`.
    fn read(&mut self, descriptor: u64, offset: u64, size: usize) -> Vec<u8>;
}

/// An open FUSE file or directory handle (`Terrane.Fuse.Handle`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Handle {
    /// Open directory handle on `ino`.
    Dir {
        /// Directory inode number.
        ino: u64,
    },
    /// Open handle for an empty regular file (`size == 0`).
    ///
    /// Holds no host-cache descriptor and no passthrough backing reference;
    /// reads always return empty bytes.
    EmptyFile {
        /// Regular-file inode number.
        ino: u64,
    },
    /// Open handle for a non-empty regular file backed by a sealed file.
    File {
        /// Regular-file inode number.
        ino: u64,
        /// Sealed-file descriptor identifier returned by [`FuseEnv::obtain`].
        descriptor: u64,
        /// Whether this open holds a refcount on `State.backings[ino]`.
        passthrough: bool,
    },
}

/// One active per-inode passthrough backing registration
/// (`Terrane.Fuse.Backing`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Backing {
    /// Sealed-file descriptor registered with `FUSE_DEV_IOC_BACKING_OPEN`.
    pub descriptor: u64,
    /// Backing id carried in `fuse_open_out.backing_id`.
    pub backing_id: u64,
    /// Number of open passthrough handles referencing this backing (always `>= 1`).
    pub opens: u64,
}

/// Mutable state of one FUSE connection (`Terrane.Fuse.State`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuseState {
    conn: MountConn,
    ino_to_path: BTreeMap<u64, Vec<Vec<u8>>>,
    counts: BTreeMap<u64, u64>,
    next_entry_ino: u64,
    entry_to_ino: BTreeMap<usize, u64>,
    /// Slot-indexed `(entry_index, nlookup_count)` for non-root inodes assigned
    /// via [`Self::enter_entry`], giving $O(1)$ lookup without cloning paths.
    ino_entries: Vec<(usize, u64)>,
    root_count: u64,
    handles: BTreeMap<u64, Handle>,
    next_handle: u64,
    backings: BTreeMap<u64, Backing>,
    cached_opens: BTreeMap<u64, u64>,
    next_backing_id: u64,
    destroyed: bool,
}

impl Default for FuseState {
    fn default() -> Self {
        Self::start()
    }
}

fn entry_slot(ino: u64) -> Option<usize> {
    if ino < FIRST_INO || ino == UNKNOWN_INO {
        return None;
    }
    let raw = if ino < UNKNOWN_INO {
        ino - FIRST_INO
    } else {
        ino - FIRST_INO - 1
    };
    usize::try_from(raw).ok()
}

impl FuseState {
    /// Creates a fresh FUSE connection state (`Terrane.Fuse.State.start`).
    #[must_use]
    pub fn start() -> Self {
        Self {
            conn: MountConn::open(),
            ino_to_path: BTreeMap::new(),
            counts: BTreeMap::new(),
            next_entry_ino: FIRST_INO,
            entry_to_ino: BTreeMap::new(),
            ino_entries: Vec::new(),
            root_count: 0,
            handles: BTreeMap::new(),
            next_handle: 1,
            backings: BTreeMap::new(),
            cached_opens: BTreeMap::new(),
            next_backing_id: 1,
            destroyed: false,
        }
    }

    /// Returns whether `FUSE_DESTROY` has been processed.
    #[must_use]
    pub const fn is_destroyed(&self) -> bool {
        self.destroyed
    }

    /// Returns the lookup count currently held by the kernel for `ino`.
    #[must_use]
    pub fn lookup_count(&self, ino: u64) -> u64 {
        if ino == ROOT_INO {
            return self
                .root_count
                .max(self.counts.get(&ino).copied().unwrap_or(0));
        }
        if let Some(slot) = entry_slot(ino)
            && let Some(&(_, count)) = self.ino_entries.get(slot)
        {
            return count;
        }
        self.counts.get(&ino).copied().unwrap_or(0)
    }

    /// Returns the `IndexView` entry index currently named by `ino`, or `None`
    /// if `ino` is forgotten or was never issued.
    ///
    /// Root inode (`1`) is never forgotten and always maps to entry `0`.
    #[must_use]
    pub fn entry(&self, ino: u64) -> Option<usize> {
        if ino == ROOT_INO {
            return Some(0);
        }
        let slot = entry_slot(ino)?;
        let &(entry_idx, count) = self.ino_entries.get(slot)?;
        (count > 0).then_some(entry_idx)
    }

    /// Assigns or retrieves `entry`'s inode number and increments its `nlookup`
    /// count by 1 in $O(1)$ / $O(\log n)$ without allocating path vectors.
    pub fn enter_entry(&mut self, entry: usize) -> u64 {
        if entry == 0 {
            self.root_count = self.root_count.saturating_add(1);
            return ROOT_INO;
        }
        if let Some(&ino) = self.entry_to_ino.get(&entry) {
            if let Some(slot) = entry_slot(ino)
                && let Some((_, count)) = self.ino_entries.get_mut(slot)
            {
                *count = count.saturating_add(1);
            }
            return ino;
        }
        let ino = if self.next_entry_ino == UNKNOWN_INO {
            self.next_entry_ino + 1
        } else {
            self.next_entry_ino
        };
        self.next_entry_ino = next_ino(ino);
        self.entry_to_ino.insert(entry, ino);
        self.ino_entries.push((entry, 1));
        ino
    }

    /// Returns the path currently named by `ino`, or `None` if `ino` is
    /// forgotten or was never issued (`Terrane.Fuse.State.path`).
    ///
    /// Root inode (`1`) is never forgotten and always maps to `&[]`.
    #[must_use]
    pub fn path(&self, ino: u64) -> Option<Vec<Vec<u8>>> {
        if ino == ROOT_INO {
            Some(Vec::new())
        } else if self.lookup_count(ino) > 0 {
            self.ino_to_path.get(&ino).cloned()
        } else {
            None
        }
    }

    /// Returns an open handle by id.
    #[must_use]
    pub fn handle(&self, handle_id: u64) -> Option<Handle> {
        self.handles.get(&handle_id).copied()
    }

    /// Returns the active passthrough [`Backing`] for `ino`, if any.
    #[must_use]
    pub fn backing(&self, ino: u64) -> Option<Backing> {
        self.backings.get(&ino).copied()
    }

    /// Returns all currently active backing registrations.
    #[must_use]
    pub fn active_backings(&self) -> Vec<(u64, Backing)> {
        self.backings.iter().map(|(&ino, &b)| (ino, b)).collect()
    }

    /// Returns all currently open handles.
    #[must_use]
    pub fn open_handles(&self) -> Vec<(u64, Handle)> {
        self.handles.iter().map(|(&id, &h)| (id, h)).collect()
    }

    /// Looks up the sealed-file descriptor registered under `backing_id`
    /// (`Terrane.Fuse.State.backingDescriptor`).
    #[must_use]
    pub fn backing_descriptor(&self, backing_id: u64) -> Option<u64> {
        self.backings
            .values()
            .find_map(|b| (b.backing_id == backing_id).then_some(b.descriptor))
    }

    /// Assigns or retrieves `path`'s inode number and increments its `nlookup`
    /// count by 1 (`Terrane.Fuse.enter`).
    pub fn enter(&mut self, path: &[Vec<u8>]) -> u64 {
        let ino = self.conn.lookup(path);
        if ino != ROOT_INO {
            self.ino_to_path.entry(ino).or_insert_with(|| path.to_vec());
        }
        let entry = self.counts.entry(ino).or_insert(0);
        *entry = entry.saturating_add(1);
        ino
    }

    /// Subtracts `count` from `ino`'s lookup count with saturation at zero.
    pub fn forget(&mut self, ino: u64, count: u64) {
        if ino == ROOT_INO {
            self.root_count = self.root_count.saturating_sub(count);
        } else if let Some(slot) = entry_slot(ino)
            && let Some((_, current)) = self.ino_entries.get_mut(slot)
        {
            *current = current.saturating_sub(count);
        }
        if let Some(current) = self.counts.get_mut(&ino) {
            *current = current.saturating_sub(count);
        }
    }

    /// Returns the number of active non-passthrough (cached) file opens on `ino`.
    #[must_use]
    pub fn cached_open_count(&self, ino: u64) -> u64 {
        self.cached_opens.get(&ino).copied().unwrap_or(0)
    }

    /// Returns whether `ino` currently has any open non-passthrough (cached)
    /// file handles.
    ///
    /// Linux FUSE forbids mixing cached and passthrough opens on the same inode
    /// (`-EBUSY`), so callers must stay on the non-passthrough read path while
    /// this returns `true`.
    #[must_use]
    pub fn has_cached_opens(&self, ino: u64) -> bool {
        self.cached_open_count(ino) > 0
    }

    /// Allocates a fresh handle identifier for `handle` (`Terrane.Fuse.State.allocate`).
    pub fn allocate(&mut self, handle: Handle) -> u64 {
        let id = self.next_handle;
        self.next_handle = self.next_handle.saturating_add(1);
        if let Handle::File {
            ino,
            passthrough: false,
            ..
        } = handle
        {
            let count = self.cached_opens.entry(ino).or_insert(0);
            *count = count.saturating_add(1);
        }
        self.handles.insert(id, handle);
        id
    }

    /// Removes handle `id` if present (`Terrane.Fuse.State.close`).
    pub fn close(&mut self, id: u64) -> Option<Handle> {
        let removed = self.handles.remove(&id);
        if let Some(Handle::File {
            ino,
            passthrough: false,
            ..
        }) = removed
        {
            let remove_key = match self.cached_opens.get_mut(&ino) {
                Some(count) if *count <= 1 => true,
                Some(count) => {
                    *count -= 1;
                    false
                }
                None => false,
            };
            if remove_key {
                self.cached_opens.remove(&ino);
            }
        }
        removed
    }

    /// Acquires a refcounted passthrough backing for `ino` using the sequential
    /// model backing-id counter (`Terrane.Fuse.State.acquireBacking`).
    ///
    /// On `0 -> 1`, inserts a new [`Backing`] with `opens = 1` and returns its
    /// fresh `backing_id`. On `n -> n + 1`, increments `opens` and returns the
    /// existing `backing_id` without issuing a second registration.
    pub fn acquire_backing(&mut self, ino: u64, descriptor: u64) -> u64 {
        if let Some(existing) = self.backings.get_mut(&ino) {
            existing.opens = existing.opens.saturating_add(1);
            return existing.backing_id;
        }
        let backing_id = self.next_backing_id;
        self.next_backing_id = self.next_backing_id.saturating_add(1);
        self.backings.insert(
            ino,
            Backing {
                descriptor,
                backing_id,
                opens: 1,
            },
        );
        backing_id
    }

    /// Increments an existing passthrough backing refcount on `ino`, returning
    /// its `backing_id`, or `None` if `ino` currently has no active backing.
    pub fn reuse_backing(&mut self, ino: u64) -> Option<u64> {
        let existing = self.backings.get_mut(&ino)?;
        existing.opens = existing.opens.saturating_add(1);
        Some(existing.backing_id)
    }

    /// Inserts a newly kernel-registered passthrough backing on `ino` (for the
    /// live `/dev/fuse` server after `FUSE_DEV_IOC_BACKING_OPEN` succeeds).
    pub fn register_backing(&mut self, ino: u64, descriptor: u64, kernel_backing_id: u64) {
        self.backings.insert(
            ino,
            Backing {
                descriptor,
                backing_id: kernel_backing_id,
                opens: 1,
            },
        );
    }

    /// Releases one passthrough backing reference on `ino`
    /// (`Terrane.Fuse.State.releaseBacking`).
    ///
    /// Returns `Some(backing)` when the refcount transitions `1 -> 0` and the
    /// caller should execute `FUSE_DEV_IOC_BACKING_CLOSE`; returns `None` when
    /// remaining opens keep the backing alive.
    pub fn release_backing(&mut self, ino: u64) -> Option<Backing> {
        let should_remove = match self.backings.get_mut(&ino) {
            Some(existing) if existing.opens <= 1 => true,
            Some(existing) => {
                existing.opens -= 1;
                false
            }
            None => false,
        };
        if should_remove {
            self.backings.remove(&ino)
        } else {
            None
        }
    }

    /// Drains all open handles and active passthrough backings and marks the
    /// connection destroyed (`FUSE_DESTROY`), returning the drained resources.
    pub fn destroy(&mut self) -> DrainedState {
        let handles = std::mem::take(&mut self.handles).into_iter().collect();
        let backings = std::mem::take(&mut self.backings).into_iter().collect();
        self.cached_opens.clear();
        self.destroyed = true;
        DrainedState { handles, backings }
    }
}

/// Resources drained when `FUSE_DESTROY` tears down a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrainedState {
    /// Previously open handles `(handle_id, handle)`.
    pub handles: Vec<(u64, Handle)>,
    /// Previously active passthrough backings `(ino, backing)`.
    pub backings: Vec<(u64, Backing)>,
}

/// One directory entry in a `READDIR` or `READDIRPLUS` reply (`Terrane.Fuse.Dirent`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dirent {
    /// Entry inode number (`UNKNOWN_INO` for `READDIR` and for `.`/`..` in `READDIRPLUS`).
    pub ino: u64,
    /// Offset of the entry following this one.
    pub next: u64,
    /// Entry file type.
    pub kind: FileKind,
    /// Entry name bytes.
    pub name: Vec<u8>,
}

/// Byte cost of one `READDIR` entry in the kernel reply buffer: 24-byte
/// `fuse_dirent` header plus name padded to 8 bytes (`Terrane.Fuse.direntCost`).
#[must_use]
pub fn dirent_cost(name: &[u8]) -> usize {
    24 + name.len().div_ceil(8) * 8
}

/// Byte cost of one `READDIRPLUS` entry: 128-byte `fuse_entry_out` plus
/// [`dirent_cost`] (`Terrane.Fuse.direntPlusCost`).
#[must_use]
pub fn dirent_plus_cost(name: &[u8]) -> usize {
    128 + dirent_cost(name)
}

/// Write-class FUSE opcodes unconditionally refused with `EROFS`
/// (`Terrane.Fuse.WriteOp`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WriteOp {
    /// `FUSE_SETATTR`
    Setattr,
    /// `FUSE_MKNOD`
    Mknod,
    /// `FUSE_MKDIR`
    Mkdir,
    /// `FUSE_UNLINK`
    Unlink,
    /// `FUSE_RMDIR`
    Rmdir,
    /// `FUSE_SYMLINK`
    Symlink,
    /// `FUSE_RENAME` / `FUSE_RENAME2`
    Rename,
    /// `FUSE_LINK`
    Link,
    /// `FUSE_WRITE`
    Write,
    /// `FUSE_CREATE`
    Create,
    /// `FUSE_SETXATTR`
    Setxattr,
    /// `FUSE_REMOVEXATTR`
    Removexattr,
    /// `FUSE_FALLOCATE`
    Fallocate,
    /// `FUSE_COPY_FILE_RANGE`
    CopyFileRange,
}

/// Abstract FUSE request handled by [`step`] (`Terrane.Fuse.Request`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// `FUSE_LOOKUP` of `name` inside directory `parent`.
    Lookup {
        /// Parent directory inode number.
        parent: u64,
        /// Child entry name bytes.
        name: Vec<u8>,
    },
    /// `FUSE_FORGET` releasing `count` lookups on `ino`.
    Forget {
        /// Target inode number.
        ino: u64,
        /// Number of lookups dropped by the kernel.
        count: u64,
    },
    /// `FUSE_GETATTR` for `ino`.
    Getattr {
        /// Target inode number.
        ino: u64,
    },
    /// `FUSE_READLINK` for `ino`.
    Readlink {
        /// Target symlink inode number.
        ino: u64,
    },
    /// `FUSE_OPENDIR` for `ino`.
    Opendir {
        /// Target directory inode number.
        ino: u64,
    },
    /// `FUSE_READDIR` reading directory entries from `offset` into `size` bytes.
    Readdir {
        /// Directory inode number.
        ino: u64,
        /// Directory handle from `Opendir`.
        handle: u64,
        /// Listing index to resume from.
        offset: u64,
        /// Maximum reply buffer size in bytes.
        size: usize,
    },
    /// `FUSE_READDIRPLUS` reading entries with attributes from `offset` into `size` bytes.
    Readdirplus {
        /// Directory inode number.
        ino: u64,
        /// Directory handle from `Opendir`.
        handle: u64,
        /// Listing index to resume from.
        offset: u64,
        /// Maximum reply buffer size in bytes.
        size: usize,
    },
    /// `FUSE_RELEASEDIR` closing directory `handle`.
    Releasedir {
        /// Directory inode number.
        ino: u64,
        /// Directory handle to close.
        handle: u64,
    },
    /// `FUSE_OPEN` of regular file `ino`.
    OpenFile {
        /// Target file inode number.
        ino: u64,
        /// Whether open flags request write access (`O_WRONLY` / `O_RDWR` / `O_TRUNC`).
        writing: bool,
    },
    /// `FUSE_READ` of `size` bytes at `offset` from open file `handle`.
    Read {
        /// File inode number.
        ino: u64,
        /// File handle from `OpenFile`.
        handle: u64,
        /// Byte offset within file.
        offset: u64,
        /// Maximum byte count to read.
        size: usize,
    },
    /// `FUSE_RELEASE` closing file `handle`.
    Release {
        /// File inode number.
        ino: u64,
        /// File handle to close.
        handle: u64,
    },
    /// `FUSE_STATFS`.
    Statfs,
    /// `FUSE_DESTROY`: drains handles/backings and releases the mount's lease.
    Destroy,
    /// Any write-class request (answered `EROFS`).
    Write {
        /// Specific write opcode.
        op: WriteOp,
        /// Target inode number.
        ino: u64,
    },
    /// Any unsupported opcode (answered `ENOSYS`).
    Other,
}

/// Filesystem statistics returned for `FUSE_STATFS` (`Terrane.Fuse.Statfs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Statfs {
    /// Preferred transfer block size (`4096`).
    pub block_size: u64,
    /// Total/free/available blocks (`0`).
    pub blocks: u64,
    /// Total file entries (`index.len()`).
    pub files: u64,
    /// Free file slots (`0`).
    pub files_free: u64,
    /// Maximum entry name length (`255`).
    pub name_max: u64,
}

/// Abstract FUSE reply returned by [`step`] (`Terrane.Fuse.Reply`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// No wire reply is sent (`FUSE_FORGET`).
    Silent,
    /// Negative Linux errno reply.
    Error(Errno),
    /// `FUSE_LOOKUP` entry reply (`generation = 0`).
    Entry {
        /// Assigned inode number.
        ino: u64,
        /// Entry attributes.
        attr: MountAttr,
        /// Entry and attribute cache timeout.
        valid: Timeout,
    },
    /// `FUSE_GETATTR` attribute reply.
    Attr {
        /// Target inode number.
        ino: u64,
        /// Node attributes.
        attr: MountAttr,
        /// Attribute cache timeout.
        valid: Timeout,
    },
    /// `FUSE_READLINK` target bytes.
    Link(Vec<u8>),
    /// `FUSE_OPEN` / `FUSE_OPENDIR` reply.
    Opened {
        /// Allocated handle id.
        handle: u64,
        /// Kernel passthrough `backing_id`, if attached.
        backing: Option<u64>,
    },
    /// `FUSE_READ` byte payload.
    Data(Vec<u8>),
    /// `FUSE_READDIR` directory entries.
    Entries(Vec<Dirent>),
    /// `FUSE_READDIRPLUS` entries paired with optional attributes (`None` for
    /// `.` and `..`, encoding `fuse_entry_out.nodeid = 0` and
    /// `fuse_dirent.ino = UNKNOWN_INO`).
    EntriesPlus {
        /// Entries and optional child attributes.
        entries: Vec<(Dirent, Option<MountAttr>)>,
        /// Entry and attribute cache timeout.
        valid: Timeout,
    },
    /// `FUSE_STATFS` statistics.
    Statfs(Statfs),
    /// Empty success reply.
    Ok,
}

fn attr_for_entry(config: &FuseConfig, index: &IndexView<'_>, entry: usize) -> Option<MountAttr> {
    index
        .attr_of(entry)
        .map(|attr| apply_config_attr(config, attr))
}

fn is_dir_entry(index: &IndexView<'_>, entry: usize) -> bool {
    index
        .attr_of(entry)
        .is_some_and(|attr| attr.kind == FileKind::Directory)
}

/// Returns the `(optional_child_entry, name, kind)` at listing position `pos`
/// inside a directory whose children span `children` (`0 => "."`, `1 => ".."`,
/// `2 + i => children.start + i`).
fn dir_listing_item<'a>(
    index: &IndexView<'a>,
    children: &std::ops::Range<usize>,
    pos: usize,
) -> Option<(Option<usize>, &'a [u8], FileKind)> {
    match pos {
        0 => Some((None, b".".as_slice(), FileKind::Directory)),
        1 => Some((None, b"..".as_slice(), FileKind::Directory)),
        n => {
            let child_idx = children.start.checked_add(n - 2)?;
            if child_idx >= children.end {
                return None;
            }
            let (name, kind) = index.entry_name_and_kind(child_idx)?;
            Some((Some(child_idx), name, kind))
        }
    }
}

/// Executes one pure FUSE state transition matching `Terrane.Fuse.step`.
///
/// Once `FUSE_DESTROY` has drained the connection (`state.is_destroyed()`),
/// every request other than [`Request::Forget`] and [`Request::Destroy`] is
/// rejected with [`Errno::Io`] without mutating state or calling
/// [`FuseEnv::obtain`].
pub fn step(
    index: &IndexView<'_>,
    config: &FuseConfig,
    env: &mut dyn FuseEnv,
    state: &mut FuseState,
    request: Request,
) -> Reply {
    match request {
        Request::Forget { ino, count } => {
            state.forget(ino, count);
            Reply::Silent
        }
        Request::Destroy => {
            state.destroy();
            Reply::Ok
        }
        other => {
            if state.is_destroyed() {
                return Reply::Error(Errno::Io);
            }
            step_live(index, config, env, state, other)
        }
    }
}

fn step_live(
    index: &IndexView<'_>,
    config: &FuseConfig,
    env: &mut dyn FuseEnv,
    state: &mut FuseState,
    request: Request,
) -> Reply {
    match request {
        Request::Lookup { parent, name } => {
            let Some(parent_entry) = state.entry(parent) else {
                return Reply::Error(Errno::Stale);
            };
            if !is_dir_entry(index, parent_entry) {
                return Reply::Error(Errno::NotDirectory);
            }
            let Some(child_entry) = index.lookup_child(parent_entry, &name) else {
                return Reply::Error(Errno::Absent);
            };
            let Some(attr) = attr_for_entry(config, index, child_entry) else {
                return Reply::Error(Errno::Absent);
            };
            let ino = state.enter_entry(child_entry);
            Reply::Entry {
                ino,
                attr,
                valid: timeout(config.mode),
            }
        }

        Request::Getattr { ino } => {
            let Some(entry) = state.entry(ino) else {
                return Reply::Error(Errno::Stale);
            };
            let Some(attr) = attr_for_entry(config, index, entry) else {
                return Reply::Error(Errno::Io);
            };
            Reply::Attr {
                ino,
                attr,
                valid: timeout(config.mode),
            }
        }

        Request::Readlink { ino } => {
            let Some(entry) = state.entry(ino) else {
                return Reply::Error(Errno::Stale);
            };
            let Some(target) = index.readlink(entry) else {
                return Reply::Error(Errno::Invalid);
            };
            Reply::Link(target.to_vec())
        }

        Request::Opendir { ino } => {
            let Some(entry) = state.entry(ino) else {
                return Reply::Error(Errno::Stale);
            };
            if !is_dir_entry(index, entry) {
                return Reply::Error(Errno::NotDirectory);
            }
            let handle = state.allocate(Handle::Dir { ino });
            Reply::Opened {
                handle,
                backing: None,
            }
        }

        Request::Readdir {
            ino,
            handle,
            offset,
            size,
        } => {
            let Some(dir_entry) = state.entry(ino) else {
                return Reply::Error(Errno::Stale);
            };
            if state.handle(handle) != Some(Handle::Dir { ino }) {
                return Reply::Error(Errno::BadHandle);
            }
            let Some(children) = index.dir_children(dir_entry) else {
                return Reply::Error(Errno::NotDirectory);
            };
            let total = children.len().saturating_add(2);
            let offset_usize = usize::try_from(offset).unwrap_or(usize::MAX);
            let mut remaining = size;
            let mut entries = Vec::new();
            let mut pos = offset_usize;
            while pos < total {
                let Some((_, name, kind)) = dir_listing_item(index, &children, pos) else {
                    return Reply::Error(Errno::NotDirectory);
                };
                let needed = dirent_cost(name);
                if needed > remaining {
                    break;
                }
                remaining -= needed;
                let idx = pos - offset_usize;
                entries.push(Dirent {
                    ino: UNKNOWN_INO,
                    next: offset.saturating_add(idx as u64).saturating_add(1),
                    kind,
                    name: name.to_vec(),
                });
                pos += 1;
            }
            if entries.is_empty() && offset_usize < total {
                return Reply::Error(Errno::Invalid);
            }
            Reply::Entries(entries)
        }

        Request::Readdirplus {
            ino,
            handle,
            offset,
            size,
        } => {
            let Some(dir_entry) = state.entry(ino) else {
                return Reply::Error(Errno::Stale);
            };
            if state.handle(handle) != Some(Handle::Dir { ino }) {
                return Reply::Error(Errno::BadHandle);
            }
            let Some(children) = index.dir_children(dir_entry) else {
                return Reply::Error(Errno::NotDirectory);
            };
            let total = children.len().saturating_add(2);
            let offset_usize = usize::try_from(offset).unwrap_or(usize::MAX);
            let mut remaining = size;
            let mut entries = Vec::new();
            let mut pos = offset_usize;
            while pos < total {
                let Some((child_entry_opt, name, kind)) = dir_listing_item(index, &children, pos)
                else {
                    return Reply::Error(Errno::NotDirectory);
                };
                let needed = dirent_plus_cost(name);
                if needed > remaining {
                    break;
                }
                remaining -= needed;
                let idx = pos - offset_usize;
                let next = offset.saturating_add(idx as u64).saturating_add(1);
                if let Some(child_entry) = child_entry_opt
                    && let Some(attr) = attr_for_entry(config, index, child_entry)
                {
                    let child_ino = state.enter_entry(child_entry);
                    entries.push((
                        Dirent {
                            ino: child_ino,
                            next,
                            kind,
                            name: name.to_vec(),
                        },
                        Some(attr),
                    ));
                } else {
                    entries.push((
                        Dirent {
                            ino: UNKNOWN_INO,
                            next,
                            kind,
                            name: name.to_vec(),
                        },
                        None,
                    ));
                }
                pos += 1;
            }
            if entries.is_empty() && offset_usize < total {
                return Reply::Error(Errno::Invalid);
            }

            Reply::EntriesPlus {
                entries,
                valid: timeout(config.mode),
            }
        }

        Request::Releasedir { ino, handle } => {
            if state.handle(handle) == Some(Handle::Dir { ino }) {
                state.close(handle);
                Reply::Ok
            } else {
                Reply::Error(Errno::BadHandle)
            }
        }

        Request::OpenFile { ino, writing } => {
            let Some(entry) = state.entry(ino) else {
                return Reply::Error(Errno::Stale);
            };
            if writing {
                return Reply::Error(Errno::ReadOnly);
            }
            match (index.attr_of(entry), index.sealed_of(entry)) {
                (Some(attr), Some(sealed_id)) => {
                    if attr.size == 0 {
                        let handle = state.allocate(Handle::EmptyFile { ino });
                        Reply::Opened {
                            handle,
                            backing: None,
                        }
                    } else if config.passthrough && !state.has_cached_opens(ino) {
                        if let Some(existing) = state.backing(ino) {
                            let backing_id = state.acquire_backing(ino, existing.descriptor);
                            let handle = state.allocate(Handle::File {
                                ino,
                                descriptor: existing.descriptor,
                                passthrough: true,
                            });
                            Reply::Opened {
                                handle,
                                backing: Some(backing_id),
                            }
                        } else {
                            let Some(descriptor) = env.obtain(config.lease, &sealed_id) else {
                                return Reply::Error(Errno::Io);
                            };
                            let backing_id = state.acquire_backing(ino, descriptor);
                            let handle = state.allocate(Handle::File {
                                ino,
                                descriptor,
                                passthrough: true,
                            });
                            Reply::Opened {
                                handle,
                                backing: Some(backing_id),
                            }
                        }
                    } else {
                        let Some(descriptor) = env.obtain(config.lease, &sealed_id) else {
                            return Reply::Error(Errno::Io);
                        };
                        let handle = state.allocate(Handle::File {
                            ino,
                            descriptor,
                            passthrough: false,
                        });
                        Reply::Opened {
                            handle,
                            backing: None,
                        }
                    }
                }
                _ => {
                    if is_dir_entry(index, entry) {
                        Reply::Error(Errno::IsDirectory)
                    } else {
                        Reply::Error(Errno::Loop)
                    }
                }
            }
        }

        Request::Read {
            ino,
            handle,
            offset,
            size,
        } => {
            if state.entry(ino).is_none() {
                return Reply::Error(Errno::Stale);
            }
            match state.handle(handle) {
                Some(Handle::File {
                    ino: owner,
                    descriptor,
                    ..
                }) if owner == ino => Reply::Data(env.read(descriptor, offset, size)),
                Some(Handle::EmptyFile { ino: owner }) if owner == ino => Reply::Data(Vec::new()),
                _ => Reply::Error(Errno::BadHandle),
            }
        }

        Request::Release { ino, handle } => match state.handle(handle) {
            Some(Handle::File {
                ino: owner,
                passthrough,
                ..
            }) if owner == ino => {
                state.close(handle);
                if passthrough {
                    state.release_backing(ino);
                }
                Reply::Ok
            }
            Some(Handle::EmptyFile { ino: owner }) if owner == ino => {
                state.close(handle);
                Reply::Ok
            }
            _ => Reply::Error(Errno::BadHandle),
        },

        Request::Statfs => Reply::Statfs(Statfs {
            block_size: 4096,
            blocks: 0,
            files: index.len() as u64,
            files_free: 0,
            name_max: 255,
        }),

        Request::Write { .. } => Reply::Error(Errno::ReadOnly),
        Request::Other => Reply::Error(Errno::NotImplemented),
        Request::Forget { .. } | Request::Destroy => Reply::Error(Errno::Io),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use terrane_core::base::ContentRef;
    use terrane_core::tree::Node;
    use terrane_index::{IndexBuilder, file_id};

    struct MockEnv {
        files: BTreeMap<Digest, (u64, Vec<u8>)>,
        obtain_calls: usize,
    }

    impl FuseEnv for MockEnv {
        fn obtain(&mut self, _lease: u64, sealed_id: &Digest) -> Option<u64> {
            self.obtain_calls += 1;
            self.files.get(sealed_id).map(|(fd, _)| *fd)
        }

        fn read(&mut self, descriptor: u64, offset: u64, size: usize) -> Vec<u8> {
            let Some((_, bytes)) = self.files.values().find(|(fd, _)| *fd == descriptor) else {
                return Vec::new();
            };
            let start = usize::try_from(offset)
                .unwrap_or(bytes.len())
                .min(bytes.len());
            let end = start.saturating_add(size).min(bytes.len());
            bytes[start..end].to_vec()
        }
    }

    #[test]
    fn empty_file_skips_obtain_and_passthrough_refcounts_concurrent_opens()
    -> Result<(), Box<dyn std::error::Error>> {
        let hello_id = file_id(b"hello");
        let empty_id = file_id(b"");
        let tree = Node::Dir(vec![
            (
                b"empty".to_vec(),
                Node::File {
                    executable: false,
                    size: 0,
                    content: ContentRef::Inline(Digest::new([1; 32])),
                },
            ),
            (
                b"hello".to_vec(),
                Node::File {
                    executable: false,
                    size: 5,
                    content: ContentRef::Inline(Digest::new([2; 32])),
                },
            ),
        ]);
        let bytes = IndexBuilder::compile(&tree, |c| match c {
            ContentRef::Inline(d) if d == &Digest::new([1; 32]) => empty_id,
            _ => hello_id,
        })?;
        let view = IndexView::validate_mount(&bytes)?;
        let cfg = FuseConfig {
            mode: ReaderMode::Following,
            lease: 1,
            passthrough: true,
            uid: 0,
            gid: 0,
            for_writable_lower: false,
        };
        let mut files = BTreeMap::new();
        files.insert(hello_id, (100, b"hello".to_vec()));
        let mut env = MockEnv {
            files,
            obtain_calls: 0,
        };
        let mut state = FuseState::start();

        // Lookup empty + hello
        let Reply::Entry {
            ino: empty_ino,
            valid,
            ..
        } = step(
            &view,
            &cfg,
            &mut env,
            &mut state,
            Request::Lookup {
                parent: 1,
                name: b"empty".to_vec(),
            },
        )
        else {
            panic!("expected entry");
        };
        assert_eq!(valid, Timeout::Unlimited);

        // Open empty file -> no obtain, no backing
        let Reply::Opened {
            handle: empty_fh,
            backing,
        } = step(
            &view,
            &cfg,
            &mut env,
            &mut state,
            Request::OpenFile {
                ino: empty_ino,
                writing: false,
            },
        )
        else {
            panic!("expected opened");
        };
        assert_eq!(backing, None);
        assert_eq!(env.obtain_calls, 0);
        assert_eq!(
            step(
                &view,
                &cfg,
                &mut env,
                &mut state,
                Request::Read {
                    ino: empty_ino,
                    handle: empty_fh,
                    offset: 0,
                    size: 16,
                }
            ),
            Reply::Data(Vec::new())
        );

        // Lookup + open hello twice concurrently -> single backing id 1, opens=2
        let Reply::Entry { ino: hello_ino, .. } = step(
            &view,
            &cfg,
            &mut env,
            &mut state,
            Request::Lookup {
                parent: 1,
                name: b"hello".to_vec(),
            },
        ) else {
            panic!("expected entry");
        };
        let Reply::Opened {
            handle: fh1,
            backing: b1,
        } = step(
            &view,
            &cfg,
            &mut env,
            &mut state,
            Request::OpenFile {
                ino: hello_ino,
                writing: false,
            },
        )
        else {
            panic!("expected opened");
        };
        let Reply::Opened {
            handle: fh2,
            backing: b2,
        } = step(
            &view,
            &cfg,
            &mut env,
            &mut state,
            Request::OpenFile {
                ino: hello_ino,
                writing: false,
            },
        )
        else {
            panic!("expected opened");
        };
        assert_eq!(b1, Some(1));
        assert_eq!(b2, Some(1));
        assert_eq!(env.obtain_calls, 1);
        assert_eq!(state.backing(hello_ino).map(|b| b.opens), Some(2));

        // Release first handle -> backing kept with opens=1
        assert_eq!(
            step(
                &view,
                &cfg,
                &mut env,
                &mut state,
                Request::Release {
                    ino: hello_ino,
                    handle: fh1,
                }
            ),
            Reply::Ok
        );
        assert_eq!(state.backing(hello_ino).map(|b| b.opens), Some(1));

        // Release second handle -> backing removed (1 -> 0)
        assert_eq!(
            step(
                &view,
                &cfg,
                &mut env,
                &mut state,
                Request::Release {
                    ino: hello_ino,
                    handle: fh2,
                }
            ),
            Reply::Ok
        );
        assert_eq!(state.backing(hello_ino), None);

        // Destroy drains remaining handles and sets destroyed flag
        assert_eq!(
            step(&view, &cfg, &mut env, &mut state, Request::Destroy),
            Reply::Ok
        );
        assert!(state.is_destroyed());
        assert!(state.open_handles().is_empty());
        assert!(state.active_backings().is_empty());
        assert_eq!(state.cached_open_count(hello_ino), 0);

        // Post-destroy requests other than Forget/Destroy fail with EIO.
        assert_eq!(
            step(
                &view,
                &cfg,
                &mut env,
                &mut state,
                Request::Getattr { ino: 1 }
            ),
            Reply::Error(Errno::Io)
        );
        assert_eq!(
            step(
                &view,
                &cfg,
                &mut env,
                &mut state,
                Request::OpenFile {
                    ino: hello_ino,
                    writing: false,
                }
            ),
            Reply::Error(Errno::Io)
        );
        assert_eq!(env.obtain_calls, 1);
        assert_eq!(
            step(
                &view,
                &cfg,
                &mut env,
                &mut state,
                Request::Forget {
                    ino: hello_ino,
                    count: 1,
                }
            ),
            Reply::Silent
        );
        assert_eq!(
            step(&view, &cfg, &mut env, &mut state, Request::Destroy),
            Reply::Ok
        );
        Ok(())
    }

    #[test]
    fn cached_open_prevents_mixing_passthrough_until_closed() {
        let mut state = FuseState::start();
        let ino = 16;
        assert!(!state.has_cached_opens(ino));

        let fh1 = state.allocate(Handle::File {
            ino,
            descriptor: 10,
            passthrough: false,
        });
        assert_eq!(state.cached_open_count(ino), 1);
        assert!(state.has_cached_opens(ino));

        let fh2 = state.allocate(Handle::File {
            ino,
            descriptor: 11,
            passthrough: false,
        });
        assert_eq!(state.cached_open_count(ino), 2);

        state.close(fh1);
        assert_eq!(state.cached_open_count(ino), 1);
        assert!(state.has_cached_opens(ino));

        state.close(fh2);
        assert_eq!(state.cached_open_count(ino), 0);
        assert!(!state.has_cached_opens(ino));
    }
}
