//! Recursive directory-tree synchronization, bounded copying, deterministic
//! file walking, and atomic directory-tree publication.
//!
//! Every helper in this module operates without following symlinks by default
//! (failing closed on unexpected symlinks, FIFOs, sockets, and device nodes),
//! enforces optional resource bounds against TOCTOU growth, and uses
//! descriptor-relative operations where possible.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{
    AtFlags, CWD, Dir, FileType, Mode, OFlags, fchmod, fstat, fsync, mkdirat, openat, readlinkat,
    statat, unlinkat,
};

use crate::atomic::{
    Durability, FsError, io_err, publish_dir_noreplace_at,
};

static TREE_TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);
const MAX_TEMP_ATTEMPTS: usize = 1024;

/// Policy governing how symlinks encountered during tree operations are handled.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SymlinkPolicy {
    /// Fail closed with [`FsError::UnsupportedEntry`] if a symlink is encountered.
    #[default]
    Reject,
    /// Preserve symlinks without following them: [`copy_tree`] recreates the
    /// link target verbatim, [`walk_files`] emits the symlink path as a leaf
    /// entry without recursing, and [`sync_directory_tree_with`] skips it
    /// without following its target.
    Preserve,
    /// Ignore symlinks silently without following them.
    Skip,
}

/// Policy governing POSIX permission bits applied to files copied by [`copy_tree`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum FileModePolicy {
    /// Preserve source file and directory POSIX mode bits.
    ///
    /// Directory modes are applied in post-order after populating children so
    /// read-only source directories (for example `0o555` store paths) copy cleanly.
    #[default]
    Preserve,
    /// Apply a fixed POSIX mode (for example `0o600`) to every copied regular
    /// file, leaving created directories at `0o700` when the fixed mode has no
    /// group/other bits or `0o755` otherwise.
    Fixed(u32),
    /// Leave default OS/umask permissions unchanged.
    Default,
}

/// Options controlling recursive copying via [`copy_tree`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CopyTreeOptions {
    /// Optional maximum directory nesting depth (`0` allows direct children of
    /// `src`, disallowing subdirectories).
    pub max_depth: Option<usize>,
    /// Optional maximum total count of copied regular files and preserved symlinks.
    pub max_files: Option<usize>,
    /// Optional maximum aggregate byte count across all copied regular files.
    pub max_bytes: Option<u64>,
    /// Optional maximum byte size for any single copied regular file.
    pub max_file_bytes: Option<u64>,
    /// How symlinks in `src` are handled (default [`SymlinkPolicy::Reject`]).
    pub symlinks: SymlinkPolicy,
    /// Permission policy for copied files and directories (default
    /// [`FileModePolicy::Preserve`]).
    pub file_mode: FileModePolicy,
    /// Synchronization policy for copied files and directories (default
    /// [`Durability::Full`]).
    pub durability: Durability,
}

impl Default for CopyTreeOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl CopyTreeOptions {
    /// Creates default copy options (no numeric caps, reject symlinks, preserve
    /// modes, full durability).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_depth: None,
            max_files: None,
            max_bytes: None,
            max_file_bytes: None,
            symlinks: SymlinkPolicy::Reject,
            file_mode: FileModePolicy::Preserve,
            durability: Durability::Full,
        }
    }

    /// Sets the maximum directory nesting depth.
    #[must_use]
    pub const fn max_depth(mut self, depth: usize) -> Self {
        self.max_depth = Some(depth);
        self
    }

    /// Sets the maximum number of copied leaf entries (files and preserved symlinks).
    #[must_use]
    pub const fn max_files(mut self, files: usize) -> Self {
        self.max_files = Some(files);
        self
    }

    /// Sets the maximum aggregate bytes copied across all regular files.
    #[must_use]
    pub const fn max_bytes(mut self, bytes: u64) -> Self {
        self.max_bytes = Some(bytes);
        self
    }

    /// Sets the maximum byte length permitted for any single regular file.
    #[must_use]
    pub const fn max_file_bytes(mut self, bytes: u64) -> Self {
        self.max_file_bytes = Some(bytes);
        self
    }

    /// Sets how symlinks encountered under `src` are handled.
    #[must_use]
    pub const fn symlinks(mut self, policy: SymlinkPolicy) -> Self {
        self.symlinks = policy;
        self
    }

    /// Sets the permission policy for copied files and directories.
    #[must_use]
    pub const fn file_mode(mut self, policy: FileModePolicy) -> Self {
        self.file_mode = policy;
        self
    }

    /// Sets the durability policy for copied files and directories.
    #[must_use]
    pub const fn durability(mut self, durability: Durability) -> Self {
        self.durability = durability;
        self
    }
}

/// Summary statistics returned by [`copy_tree`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CopyTreeStats {
    /// Number of regular files copied.
    pub files: usize,
    /// Number of subdirectories created or traversed beneath the root.
    pub directories: usize,
    /// Number of symlinks preserved.
    pub symlinks: usize,
    /// Aggregate number of regular-file bytes copied.
    pub bytes: u64,
}

/// Options controlling recursive file enumeration via [`walk_files`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WalkOptions {
    /// Optional maximum directory nesting depth (`0` lists only direct children
    /// of `root`).
    pub max_depth: Option<usize>,
    /// How symlinks encountered beneath `root` are handled (default
    /// [`SymlinkPolicy::Reject`]).
    pub symlinks: SymlinkPolicy,
}

impl WalkOptions {
    /// Creates default walk options (unbounded depth, reject symlinks).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_depth: None,
            symlinks: SymlinkPolicy::Reject,
        }
    }

    /// Sets the maximum directory nesting depth.
    #[must_use]
    pub const fn max_depth(mut self, depth: usize) -> Self {
        self.max_depth = Some(depth);
        self
    }

    /// Sets how symlinks are handled during traversal.
    #[must_use]
    pub const fn symlinks(mut self, policy: SymlinkPolicy) -> Self {
        self.symlinks = policy;
        self
    }
}

/// Options controlling recursive directory-tree synchronization via
/// [`sync_directory_tree_options`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SyncTreeOptions {
    /// When `true`, `fsync` every regular file before syncing its containing
    /// directory.
    pub sync_files: bool,
    /// Policy governing how symlinks encountered beneath `root` are handled
    /// (default [`SymlinkPolicy::Reject`]).
    pub symlinks: SymlinkPolicy,
    /// When `true`, skip overlayfs character-device `0:0` whiteout entries
    /// without failing closed (default `false`). All other device nodes,
    /// FIFOs, and sockets remain rejected.
    pub allow_overlay_whiteouts: bool,
}

impl SyncTreeOptions {
    /// Creates default synchronization options (reject symlinks and all device
    /// nodes).
    #[must_use]
    pub const fn new(sync_files: bool) -> Self {
        Self {
            sync_files,
            symlinks: SymlinkPolicy::Reject,
            allow_overlay_whiteouts: false,
        }
    }

    /// Sets how symlinks encountered during tree synchronization are handled.
    #[must_use]
    pub const fn symlinks(mut self, policy: SymlinkPolicy) -> Self {
        self.symlinks = policy;
        self
    }

    /// Controls whether overlayfs `0:0` character-device whiteouts are skipped.
    #[must_use]
    pub const fn allow_overlay_whiteouts(mut self, allow: bool) -> Self {
        self.allow_overlay_whiteouts = allow;
        self
    }
}

/// Durably synchronizes a directory tree in post-order DFS, rejecting symlinks
/// and non-regular special files.
///
/// Opens `root` and every subdirectory with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`.
/// When `sync_files` is `true`, also `fsync`s every regular file before syncing
/// its containing directory.
///
/// # Errors
///
/// Returns [`FsError::UnsupportedEntry`] if `root` or any descendant is a
/// symlink or special file (FIFO, socket, device), or [`FsError::Io`] on OS
/// errors.
pub fn sync_directory_tree(root: &Path, sync_files: bool) -> Result<(), FsError> {
    sync_directory_tree_with(root, sync_files, SymlinkPolicy::Reject)
}

/// Durably synchronizes a directory tree in post-order DFS using the caller's
/// [`SymlinkPolicy`].
///
/// Under [`SymlinkPolicy::Reject`], symlinks fail closed with
/// [`FsError::UnsupportedEntry`]. Under [`SymlinkPolicy::Preserve`] or
/// [`SymlinkPolicy::Skip`], symlinks inside the tree are skipped without
/// following their targets. FIFOs, sockets, and device nodes are always
/// rejected.
///
/// # Errors
///
/// Returns [`FsError::UnsupportedEntry`] or [`FsError::Io`] on failure.
pub fn sync_directory_tree_with(
    root: &Path,
    sync_files: bool,
    symlinks: SymlinkPolicy,
) -> Result<(), FsError> {
    sync_directory_tree_options(root, SyncTreeOptions::new(sync_files).symlinks(symlinks))
}

/// Durably synchronizes a directory tree in post-order DFS according to
/// `options`.
///
/// # Errors
///
/// Returns [`FsError::UnsupportedEntry`] if `root` or any descendant violates
/// `options`, or [`FsError::Io`] on OS errors.
pub fn sync_directory_tree_options(root: &Path, options: SyncTreeOptions) -> Result<(), FsError> {
    let root_fd = open_dir_nofollow(&CWD, root.as_os_str(), root)?;
    sync_dir_fd(&root_fd, root, options)
}

fn sync_dir_fd(
    dir_fd: &OwnedFd,
    display_path: &Path,
    options: SyncTreeOptions,
) -> Result<(), FsError> {
    let names = sorted_dir_entries(dir_fd)?;
    for name in names {
        let child_display = display_path.join(&name);
        match openat(
            dir_fd,
            &name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(child_fd) => {
                let stat =
                    fstat(&child_fd).map_err(|error| io_err("statting tree entry", error))?;
                match FileType::from_raw_mode(stat.st_mode) {
                    FileType::Directory => {
                        sync_dir_fd(&child_fd, &child_display, options)?;
                    }
                    FileType::RegularFile => {
                        if options.sync_files {
                            fsync(&child_fd)
                                .map_err(|error| io_err("syncing regular file in tree", error))?;
                        }
                    }
                    FileType::CharacterDevice
                        if options.allow_overlay_whiteouts && stat.st_rdev == 0 => {}
                    other => {
                        return Err(FsError::UnsupportedEntry {
                            path: child_display.display().to_string(),
                            kind: file_type_label(other),
                        });
                    }
                }
            }
            Err(rustix::io::Errno::LOOP) => match options.symlinks {
                SymlinkPolicy::Reject => {
                    return Err(FsError::UnsupportedEntry {
                        path: child_display.display().to_string(),
                        kind: "symlink",
                    });
                }
                SymlinkPolicy::Preserve | SymlinkPolicy::Skip => {}
            },
            Err(error @ (rustix::io::Errno::NXIO | rustix::io::Errno::NODEV))
                if options.allow_overlay_whiteouts =>
            {
                let stat = statat(dir_fd, &name, AtFlags::SYMLINK_NOFOLLOW)
                    .map_err(|_| io_err("opening entry in directory tree", error))?;
                if !(FileType::from_raw_mode(stat.st_mode) == FileType::CharacterDevice
                    && stat.st_rdev == 0)
                {
                    return Err(FsError::UnsupportedEntry {
                        path: child_display.display().to_string(),
                        kind: file_type_label(FileType::from_raw_mode(stat.st_mode)),
                    });
                }
            }
            Err(error) => return Err(io_err("opening entry in directory tree", error)),
        }
    }

    fsync(dir_fd).map_err(|error| io_err("syncing directory in tree", error))
}

/// Recursively copies `src` into `dst` according to `options`.
///
/// When `src` is a directory, creates `dst` if absent (or populates an existing
/// directory), walks `src` in deterministic sorted entry order without
/// following symlinks, enforces configured depth/count/byte limits, and applies
/// permissions and optional `fsync` durability. When `src` is a single regular
/// file or (under [`SymlinkPolicy::Preserve`]) a symlink, copies that single
/// object directly to `dst`.
///
/// # Errors
///
/// Returns [`FsError::UnsupportedEntry`] for rejected symlinks or special files,
/// [`FsError::TreeLimitExceeded`] when a resource bound is exceeded, or
/// [`FsError::Io`] on underlying OS errors.
pub fn copy_tree(
    src: &Path,
    dst: &Path,
    options: CopyTreeOptions,
) -> Result<CopyTreeStats, FsError> {
    let meta = fs::symlink_metadata(src).map_err(|source| FsError::Io {
        operation: "statting copy source",
        source,
    })?;
    let mut stats = CopyTreeStats::default();

    if meta.file_type().is_symlink() {
        match options.symlinks {
            SymlinkPolicy::Reject => {
                return Err(FsError::UnsupportedEntry {
                    path: src.display().to_string(),
                    kind: "symlink",
                });
            }
            SymlinkPolicy::Skip => return Ok(stats),
            SymlinkPolicy::Preserve => {
                check_file_count_limit(&stats, options)?;
                let target = fs::read_link(src).map_err(|source| FsError::Io {
                    operation: "reading source symlink",
                    source,
                })?;
                symlink(&target, dst).map_err(|source| FsError::Io {
                    operation: "creating destination symlink",
                    source,
                })?;
                stats.symlinks += 1;
                return Ok(stats);
            }
        }
    }

    if meta.is_file() {
        let fd = openat(
            CWD,
            src,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|error| io_err("opening source file", error))?;
        copy_single_file(fd, meta.mode() & 0o7777, dst, options, &mut stats)?;
        return Ok(stats);
    }

    if !meta.is_dir() {
        return Err(FsError::UnsupportedEntry {
            path: src.display().to_string(),
            kind: "non-regular object",
        });
    }

    let src_fd = open_dir_nofollow(&CWD, src.as_os_str(), src)?;
    ensure_dir_exists(dst, options.file_mode)?;
    copy_dir_fd(&src_fd, src, dst, 0, options, &mut stats)?;

    match options.file_mode {
        FileModePolicy::Preserve => {
            fs::set_permissions(dst, fs::Permissions::from_mode(meta.mode() & 0o7777)).map_err(
                |source| FsError::Io {
                    operation: "preserving destination directory permissions",
                    source,
                },
            )?;
        }
        FileModePolicy::Fixed(mode) => {
            fs::set_permissions(dst, fs::Permissions::from_mode(fixed_dir_mode(mode))).map_err(
                |source| FsError::Io {
                    operation: "setting destination directory permissions",
                    source,
                },
            )?;
        }
        FileModePolicy::Default => {}
    }

    if options.durability == Durability::Full {
        crate::atomic::sync_directory(dst)?;
    }

    Ok(stats)
}

fn copy_dir_fd(
    src_fd: &OwnedFd,
    src_display: &Path,
    dst_dir: &Path,
    depth: usize,
    options: CopyTreeOptions,
    stats: &mut CopyTreeStats,
) -> Result<(), FsError> {
    if let Some(max_depth) = options.max_depth
        && depth > max_depth
    {
        return Err(FsError::TreeLimitExceeded {
            limit: "max_depth",
            max: max_depth as u64,
        });
    }

    let names = sorted_dir_entries(src_fd)?;
    for name in names {
        let child_src_display = src_display.join(&name);
        let child_dst = dst_dir.join(&name);

        match openat(
            src_fd,
            &name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(child_fd) => {
                let stat =
                    fstat(&child_fd).map_err(|error| io_err("statting copy entry", error))?;
                match FileType::from_raw_mode(stat.st_mode) {
                    FileType::Directory => {
                        if let Some(max_depth) = options.max_depth
                            && depth + 1 > max_depth
                        {
                            return Err(FsError::TreeLimitExceeded {
                                limit: "max_depth",
                                max: max_depth as u64,
                            });
                        }
                        ensure_dir_exists(&child_dst, options.file_mode)?;
                        stats.directories += 1;
                        copy_dir_fd(
                            &child_fd,
                            &child_src_display,
                            &child_dst,
                            depth + 1,
                            options,
                            stats,
                        )?;
                        match options.file_mode {
                            FileModePolicy::Preserve => {
                                fs::set_permissions(
                                    &child_dst,
                                    fs::Permissions::from_mode(stat.st_mode & 0o7777),
                                )
                                .map_err(|source| FsError::Io {
                                    operation: "preserving subdirectory permissions",
                                    source,
                                })?;
                            }
                            FileModePolicy::Fixed(mode) => {
                                fs::set_permissions(
                                    &child_dst,
                                    fs::Permissions::from_mode(fixed_dir_mode(mode)),
                                )
                                .map_err(|source| FsError::Io {
                                    operation: "setting subdirectory permissions",
                                    source,
                                })?;
                            }
                            FileModePolicy::Default => {}
                        }
                        if options.durability == Durability::Full {
                            crate::atomic::sync_directory(&child_dst)?;
                        }
                    }
                    FileType::RegularFile => {
                        copy_single_file(
                            child_fd,
                            stat.st_mode & 0o7777,
                            &child_dst,
                            options,
                            stats,
                        )?;
                    }
                    other => {
                        return Err(FsError::UnsupportedEntry {
                            path: child_src_display.display().to_string(),
                            kind: file_type_label(other),
                        });
                    }
                }
            }
            Err(rustix::io::Errno::LOOP) => match options.symlinks {
                SymlinkPolicy::Reject => {
                    return Err(FsError::UnsupportedEntry {
                        path: child_src_display.display().to_string(),
                        kind: "symlink",
                    });
                }
                SymlinkPolicy::Skip => {}
                SymlinkPolicy::Preserve => {
                    check_file_count_limit(stats, options)?;
                    let target = readlinkat(src_fd, &name, Vec::new())
                        .map_err(|error| io_err("reading symlink target", error))?;
                    let target_path = Path::new(OsStr::from_bytes(target.as_bytes()));
                    symlink(target_path, &child_dst).map_err(|source| FsError::Io {
                        operation: "creating copied symlink",
                        source,
                    })?;
                    stats.symlinks += 1;
                }
            },
            Err(error) => return Err(io_err("opening source entry for copy", error)),
        }
    }

    Ok(())
}

fn copy_single_file(
    src_fd: OwnedFd,
    src_mode: u32,
    dst: &Path,
    options: CopyTreeOptions,
    stats: &mut CopyTreeStats,
) -> Result<(), FsError> {
    check_file_count_limit(stats, options)?;

    let mut reader = File::from(src_fd);
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(dst)
        .map_err(|source| FsError::Io {
            operation: "creating destination file",
            source,
        })?;

    let per_file_cap = options.max_file_bytes;
    let remaining_total = options
        .max_bytes
        .map(|limit| limit.saturating_sub(stats.bytes));
    let effective_cap = match (per_file_cap, remaining_total) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    let copied = if let Some(cap) = effective_cap {
        let mut limited = io::Read::by_ref(&mut reader).take(cap.saturating_add(1));
        let count = io::copy(&mut limited, &mut output).map_err(|source| FsError::Io {
            operation: "copying file contents",
            source,
        })?;
        if count > cap {
            drop(output);
            let _ = fs::remove_file(dst);
            if let Some(max_file) = per_file_cap
                && count > max_file
            {
                return Err(FsError::TreeLimitExceeded {
                    limit: "max_file_bytes",
                    max: max_file,
                });
            }
            return Err(FsError::TreeLimitExceeded {
                limit: "max_bytes",
                max: options.max_bytes.unwrap_or(cap),
            });
        }
        count
    } else {
        io::copy(&mut reader, &mut output).map_err(|source| FsError::Io {
            operation: "copying file contents",
            source,
        })?
    };

    match options.file_mode {
        FileModePolicy::Preserve => {
            fchmod(&output, Mode::from_raw_mode(src_mode))
                .map_err(|error| io_err("preserving copied file permissions", error))?;
        }
        FileModePolicy::Fixed(mode) => {
            fchmod(&output, Mode::from_raw_mode(mode))
                .map_err(|error| io_err("setting copied file permissions", error))?;
        }
        FileModePolicy::Default => {}
    }

    if options.durability == Durability::Full {
        output.sync_all().map_err(|source| FsError::Io {
            operation: "syncing copied file",
            source,
        })?;
    }

    stats.files += 1;
    stats.bytes = stats.bytes.saturating_add(copied);
    Ok(())
}

fn check_file_count_limit(stats: &CopyTreeStats, options: CopyTreeOptions) -> Result<(), FsError> {
    if let Some(max_files) = options.max_files
        && stats.files.saturating_add(stats.symlinks) >= max_files
    {
        return Err(FsError::TreeLimitExceeded {
            limit: "max_files",
            max: max_files as u64,
        });
    }
    Ok(())
}

fn ensure_dir_exists(path: &Path, file_mode: FileModePolicy) -> Result<(), FsError> {
    match fs::create_dir(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(path).map_err(|source| FsError::Io {
                operation: "statting existing destination directory",
                source,
            })?;
            if !meta.is_dir() {
                return Err(FsError::UnsupportedEntry {
                    path: path.display().to_string(),
                    kind: "non-directory destination",
                });
            }
            if let FileModePolicy::Fixed(mode) = file_mode {
                fs::set_permissions(path, fs::Permissions::from_mode(fixed_dir_mode(mode)))
                    .map_err(|source| FsError::Io {
                        operation: "setting existing destination directory permissions",
                        source,
                    })?;
            }
            Ok(())
        }
        Err(source) => Err(FsError::Io {
            operation: "creating destination directory",
            source,
        }),
    }
}

const fn fixed_dir_mode(file_mode: u32) -> u32 {
    if file_mode & 0o077 == 0 {
        0o700
    } else {
        0o755
    }
}

/// Recursively walks `root` and returns sorted file paths relative to `root`.
///
/// Opens `root` and every subdirectory with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`.
/// Symlinks are handled according to [`WalkOptions::symlinks`]; FIFOs, sockets,
/// and device nodes fail closed with [`FsError::UnsupportedEntry`].
///
/// # Errors
///
/// Returns [`FsError::UnsupportedEntry`], [`FsError::TreeLimitExceeded`], or
/// [`FsError::Io`] on failure.
pub fn walk_files(root: &Path, options: WalkOptions) -> Result<Vec<PathBuf>, FsError> {
    let root_fd = open_dir_nofollow(&CWD, root.as_os_str(), root)?;
    let mut results = Vec::new();
    walk_dir_fd(&root_fd, root, Path::new(""), 0, options, &mut results)?;
    results.sort();
    Ok(results)
}

fn walk_dir_fd(
    dir_fd: &OwnedFd,
    display_dir: &Path,
    relative_dir: &Path,
    depth: usize,
    options: WalkOptions,
    out: &mut Vec<PathBuf>,
) -> Result<(), FsError> {
    if let Some(max_depth) = options.max_depth
        && depth > max_depth
    {
        return Err(FsError::TreeLimitExceeded {
            limit: "max_depth",
            max: max_depth as u64,
        });
    }

    let names = sorted_dir_entries(dir_fd)?;
    for name in names {
        let child_rel = relative_dir.join(&name);
        let child_display = display_dir.join(&name);
        match openat(
            dir_fd,
            &name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(child_fd) => {
                let stat =
                    fstat(&child_fd).map_err(|error| io_err("statting walked entry", error))?;
                match FileType::from_raw_mode(stat.st_mode) {
                    FileType::Directory => {
                        walk_dir_fd(
                            &child_fd,
                            &child_display,
                            &child_rel,
                            depth + 1,
                            options,
                            out,
                        )?;
                    }
                    FileType::RegularFile => out.push(child_rel),
                    other => {
                        return Err(FsError::UnsupportedEntry {
                            path: child_display.display().to_string(),
                            kind: file_type_label(other),
                        });
                    }
                }
            }
            Err(rustix::io::Errno::LOOP) => match options.symlinks {
                SymlinkPolicy::Reject => {
                    return Err(FsError::UnsupportedEntry {
                        path: child_display.display().to_string(),
                        kind: "symlink",
                    });
                }
                SymlinkPolicy::Preserve => out.push(child_rel),
                SymlinkPolicy::Skip => {}
            },
            Err(error) => return Err(io_err("opening walked entry", error)),
        }
    }

    Ok(())
}

/// Atomically publishes a new directory at `destination` containing exactly `files`.
///
/// Each `(relative_path, bytes)` pair must name a clean, unique relative path
/// (no leading `/`, empty segments, `.`, `..`, or NUL bytes). The tree is
/// staged inside a sibling temporary directory in `destination`'s parent,
/// synced when `durability` is [`Durability::Full`], and atomically published
/// with [`crate::publish_dir_noreplace`] so an existing destination is never
/// overwritten. Missing parent directories of `destination` are created if
/// needed.
///
/// # Errors
///
/// Returns [`FsError::InvalidRelativePath`], [`FsError::NoParent`],
/// [`FsError::MissingFileName`], [`FsError::TempNameExhausted`], or
/// [`FsError::Io`] (including `AlreadyExists` when `destination` already
/// exists).
pub fn persist_tree(
    destination: &Path,
    files: &[(&str, &[u8])],
    durability: Durability,
) -> Result<(), FsError> {
    let parent = destination.parent().ok_or_else(|| FsError::NoParent {
        path: destination.display().to_string(),
    })?;
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let name = destination
        .file_name()
        .ok_or_else(|| FsError::MissingFileName {
            path: destination.display().to_string(),
        })?;

    fs::create_dir_all(parent).map_err(|source| FsError::Io {
        operation: "creating parent directories for tree publication",
        source,
    })?;
    let parent_fd = openat(
        CWD,
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| io_err("opening parent directory for tree publication", error))?;

    persist_tree_at(&parent_fd, name, files, 0o755, 0o644, durability)
}

/// Atomically publishes a new directory named `name` inside the open directory
/// `parent` with explicit `dir_mode` and `file_mode` permissions.
///
/// Stages the tree inside a uniquely named sibling directory within `parent`,
/// writes and optionally syncs every file, syncs all staged subdirectories in
/// post-order, and publishes via [`publish_dir_noreplace_at`]. Any staged
/// temporary directory is cleaned up recursively if staging or publication fails.
///
/// # Errors
///
/// Returns [`FsError::InvalidRelativePath`], [`FsError::TempNameExhausted`], or
/// [`FsError::Io`] on failure.
pub fn persist_tree_at(
    parent: &impl AsFd,
    name: &OsStr,
    files: &[(&str, &[u8])],
    dir_mode: u32,
    file_mode: u32,
    durability: Durability,
) -> Result<(), FsError> {
    let mut seen_paths = BTreeSet::new();
    let mut parsed_entries = Vec::with_capacity(files.len());
    for &(relative, bytes) in files {
        let segments = parse_clean_relative_path(relative)?;
        if !seen_paths.insert(relative) {
            return Err(FsError::InvalidRelativePath {
                path: relative.to_owned(),
            });
        }
        parsed_entries.push((segments, bytes));
    }

    let (staged_name, staged_fd) = create_unique_temp_dir(parent, name, dir_mode)?;

    let result = (|| -> Result<(), FsError> {
        for (segments, bytes) in parsed_entries {
            write_nested_staged_file(&staged_fd, &segments, bytes, dir_mode, file_mode, durability)?;
        }

        if durability == Durability::Full {
            sync_dir_fd(&staged_fd, Path::new(&staged_name), SyncTreeOptions::new(false))?;
        }

        drop(staged_fd);
        publish_dir_noreplace_at(parent, &staged_name, name, durability)
    })();

    if result.is_err() {
        let _ = remove_dir_recursive_at(parent, &staged_name);
    }

    result
}

fn parse_clean_relative_path(path: &str) -> Result<Vec<&str>, FsError> {
    if path.is_empty()
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\0')
        || path.contains('\\')
    {
        return Err(FsError::InvalidRelativePath {
            path: path.to_owned(),
        });
    }

    let mut segments = Vec::new();
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(FsError::InvalidRelativePath {
                path: path.to_owned(),
            });
        }
        segments.push(segment);
    }
    Ok(segments)
}

fn write_nested_staged_file(
    root_fd: &OwnedFd,
    segments: &[&str],
    bytes: &[u8],
    dir_mode: u32,
    file_mode: u32,
    durability: Durability,
) -> Result<(), FsError> {
    let Some((file_name, parent_segments)) = segments.split_last() else {
        return Err(FsError::InvalidRelativePath {
            path: String::new(),
        });
    };

    let mut current: Option<OwnedFd> = None;
    for segment in parent_segments {
        let parent_ref: &OwnedFd = current.as_ref().unwrap_or(root_fd);
        match mkdirat(parent_ref, *segment, Mode::from_raw_mode(dir_mode)) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
            Err(error) => return Err(io_err("creating staged subdirectory", error)),
        }
        let next = openat(
            parent_ref,
            *segment,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| io_err("opening staged subdirectory", error))?;
        fchmod(&next, Mode::from_raw_mode(dir_mode))
            .map_err(|error| io_err("setting staged subdirectory permissions", error))?;
        current = Some(next);
    }

    let leaf_dir: &OwnedFd = current.as_ref().unwrap_or(root_fd);
    let fd = openat(
        leaf_dir,
        *file_name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(file_mode),
    )
    .map_err(|error| io_err("creating staged file in tree", error))?;
    let mut file = File::from(fd);
    fchmod(&file, Mode::from_raw_mode(file_mode))
        .map_err(|error| io_err("setting staged file permissions", error))?;
    file.write_all(bytes).map_err(|source| FsError::Io {
        operation: "writing staged file in tree",
        source,
    })?;
    if durability == Durability::Full {
        file.sync_all().map_err(|source| FsError::Io {
            operation: "syncing staged file in tree",
            source,
        })?;
    }
    Ok(())
}

fn create_unique_temp_dir(
    parent: &impl AsFd,
    target_name: &OsStr,
    dir_mode: u32,
) -> Result<(OsString, OwnedFd), FsError> {
    let pid = std::process::id();
    let hint = target_name
        .to_str()
        .filter(|value| !value.is_empty() && value.len() <= 48 && !value.contains('/'))
        .unwrap_or("tree");

    for _ in 0..MAX_TEMP_ATTEMPTS {
        let seq = TREE_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let candidate = OsString::from(format!(".{hint}.{pid}.{seq}.tmp"));
        match mkdirat(parent, &candidate, Mode::from_raw_mode(dir_mode)) {
            Ok(()) => {
                let fd = openat(
                    parent,
                    &candidate,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|error| io_err("opening staged directory", error))?;
                fchmod(&fd, Mode::from_raw_mode(dir_mode))
                    .map_err(|error| io_err("setting staged directory permissions", error))?;
                return Ok((candidate, fd));
            }
            Err(rustix::io::Errno::EXIST) => continue,
            Err(error) => return Err(io_err("creating temporary staging directory", error)),
        }
    }

    Err(FsError::TempNameExhausted)
}

fn remove_dir_recursive_at(parent: &impl AsFd, name: &OsStr) -> Result<(), FsError> {
    let dir_fd = openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| io_err("opening staged directory for cleanup", error))?;
    let entries = sorted_dir_entries(&dir_fd)?;
    for entry in entries {
        if let Err(rustix::io::Errno::ISDIR) = unlinkat(&dir_fd, &entry, AtFlags::empty()) {
            remove_dir_recursive_at(&dir_fd, &entry)?;
        }
    }
    drop(dir_fd);
    unlinkat(parent, name, AtFlags::REMOVEDIR)
        .map_err(|error| io_err("removing staged directory", error))
}

fn open_dir_nofollow(
    base: &impl AsFd,
    name: &OsStr,
    display: &Path,
) -> Result<OwnedFd, FsError> {
    match openat(
        base,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => Ok(fd),
        Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
            Err(FsError::UnsupportedEntry {
                path: display.display().to_string(),
                kind: "symlink or non-directory",
            })
        }
        Err(error) => Err(io_err("opening directory without following symlinks", error)),
    }
}

fn sorted_dir_entries(dir_fd: &OwnedFd) -> Result<Vec<OsString>, FsError> {
    let cloned = openat(
        dir_fd,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| io_err("reopening directory stream", error))?;
    let dir = Dir::new(cloned).map_err(|error| io_err("reading directory entries", error))?;
    let mut names = Vec::new();
    for entry in dir {
        let entry = entry.map_err(|error| io_err("iterating directory entry", error))?;
        let raw = entry.file_name().to_bytes();
        if matches!(raw, b"." | b"..") {
            continue;
        }
        names.push(OsStr::from_bytes(raw).to_os_string());
    }
    names.sort();
    Ok(names)
}

const fn file_type_label(kind: FileType) -> &'static str {
    match kind {
        FileType::Symlink => "symlink",
        FileType::Fifo => "fifo",
        FileType::Socket => "socket",
        FileType::CharacterDevice => "character device",
        FileType::BlockDevice => "block device",
        FileType::RegularFile => "regular file",
        FileType::Directory => "directory",
        FileType::Unknown => "unknown object",
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn sync_directory_tree_syncs_nested_dirs_and_rejects_symlinks() {
        let dir = TempDir::new().unwrap();
        fs::create_dir_all(dir.path().join("a/b")).unwrap();
        fs::write(dir.path().join("a/b/file.txt"), b"data").unwrap();

        sync_directory_tree(dir.path(), true).unwrap();
        sync_directory_tree(dir.path(), false).unwrap();

        symlink("file.txt", dir.path().join("a/b/link.txt")).unwrap();
        let err = sync_directory_tree(dir.path(), true).unwrap_err();
        assert!(matches!(err, FsError::UnsupportedEntry { kind: "symlink", .. }));

        sync_directory_tree_with(dir.path(), true, SymlinkPolicy::Skip).unwrap();
    }

    #[test]
    fn copy_tree_respects_limits_modes_and_symlinks() {
        let src = TempDir::new().unwrap();
        let dst = TempDir::new().unwrap();

        fs::create_dir_all(src.path().join("sub")).unwrap();
        fs::write(src.path().join("a.txt"), b"hello").unwrap();
        fs::write(src.path().join("sub/b.txt"), b"world!").unwrap();
        fs::set_permissions(src.path().join("a.txt"), fs::Permissions::from_mode(0o640)).unwrap();

        let stats = copy_tree(
            src.path(),
            &dst.path().join("out"),
            CopyTreeOptions::new()
                .max_depth(2)
                .max_files(4)
                .max_bytes(32)
                .file_mode(FileModePolicy::Preserve),
        )
        .unwrap();
        assert_eq!(stats.files, 2);
        assert_eq!(stats.directories, 1);
        assert_eq!(stats.bytes, 11);
        assert_eq!(
            fs::symlink_metadata(dst.path().join("out/a.txt"))
                .unwrap()
                .mode()
                & 0o7777,
            0o640
        );

        // Exceed max_bytes fails closed.
        let bytes_err = copy_tree(
            src.path(),
            &dst.path().join("too-big"),
            CopyTreeOptions::new().max_bytes(8),
        )
        .unwrap_err();
        assert!(matches!(
            bytes_err,
            FsError::TreeLimitExceeded {
                limit: "max_bytes",
                ..
            }
        ));

        // Exceed max_files fails closed.
        let files_err = copy_tree(
            src.path(),
            &dst.path().join("too-many"),
            CopyTreeOptions::new().max_files(1),
        )
        .unwrap_err();
        assert!(matches!(
            files_err,
            FsError::TreeLimitExceeded {
                limit: "max_files",
                ..
            }
        ));

        // Exceed max_depth fails closed.
        let depth_err = copy_tree(
            src.path(),
            &dst.path().join("too-deep"),
            CopyTreeOptions::new().max_depth(0),
        )
        .unwrap_err();
        assert!(matches!(
            depth_err,
            FsError::TreeLimitExceeded {
                limit: "max_depth",
                ..
            }
        ));

        // Symlink policy enforcement.
        symlink("a.txt", src.path().join("alias.txt")).unwrap();
        let sym_err = copy_tree(
            src.path(),
            &dst.path().join("reject-sym"),
            CopyTreeOptions::new().symlinks(SymlinkPolicy::Reject),
        )
        .unwrap_err();
        assert!(matches!(
            sym_err,
            FsError::UnsupportedEntry {
                kind: "symlink",
                ..
            }
        ));

        let preserved = copy_tree(
            src.path(),
            &dst.path().join("preserve-sym"),
            CopyTreeOptions::new().symlinks(SymlinkPolicy::Preserve),
        )
        .unwrap();
        assert_eq!(preserved.symlinks, 1);
        assert_eq!(
            fs::read_link(dst.path().join("preserve-sym/alias.txt")).unwrap(),
            Path::new("a.txt")
        );
    }

    #[test]
    fn copy_tree_preserves_readonly_directory_modes_in_post_order() {
        let src = TempDir::new().unwrap();
        let dst = TempDir::new().unwrap();
        let readonly_sub = src.path().join("ro");
        fs::create_dir(&readonly_sub).unwrap();
        fs::write(readonly_sub.join("payload"), b"immutable").unwrap();
        fs::set_permissions(
            readonly_sub.join("payload"),
            fs::Permissions::from_mode(0o444),
        )
        .unwrap();
        fs::set_permissions(&readonly_sub, fs::Permissions::from_mode(0o555)).unwrap();

        let target = dst.path().join("copied");
        copy_tree(
            src.path(),
            &target,
            CopyTreeOptions::new().file_mode(FileModePolicy::Preserve),
        )
        .unwrap();

        assert_eq!(fs::read(target.join("ro/payload")).unwrap(), b"immutable");
        assert_eq!(
            fs::symlink_metadata(target.join("ro")).unwrap().mode() & 0o7777,
            0o555
        );

        // Restore writable mode so TempDir cleanup succeeds cleanly.
        fs::set_permissions(&readonly_sub, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(target.join("ro"), fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn walk_files_is_sorted_and_symlink_aware() {
        let dir = TempDir::new().unwrap();
        fs::create_dir_all(dir.path().join("bin")).unwrap();
        fs::create_dir_all(dir.path().join("share")).unwrap();
        fs::write(dir.path().join("share/z.txt"), b"z").unwrap();
        fs::write(dir.path().join("bin/a"), b"a").unwrap();
        symlink("a", dir.path().join("bin/link")).unwrap();
        symlink(".", dir.path().join("share/self")).unwrap();

        assert!(walk_files(dir.path(), WalkOptions::new()).is_err());

        let preserved = walk_files(
            dir.path(),
            WalkOptions::new().symlinks(SymlinkPolicy::Preserve),
        )
        .unwrap();
        assert_eq!(
            preserved,
            vec![
                PathBuf::from("bin/a"),
                PathBuf::from("bin/link"),
                PathBuf::from("share/self"),
                PathBuf::from("share/z.txt"),
            ]
        );

        let skipped = walk_files(dir.path(), WalkOptions::new().symlinks(SymlinkPolicy::Skip))
            .unwrap();
        assert_eq!(
            skipped,
            vec![PathBuf::from("bin/a"), PathBuf::from("share/z.txt")]
        );
    }

    #[test]
    fn persist_tree_publishes_atomically_and_rejects_invalid_or_existing() {
        let dir = TempDir::new().unwrap();
        let output = dir.path().join("evidence");

        persist_tree(
            &output,
            &[
                ("receipt.json", b"{}"),
                ("nested/log.txt", b"line1\n"),
            ],
            Durability::Full,
        )
        .unwrap();
        assert_eq!(fs::read(output.join("receipt.json")).unwrap(), b"{}");
        assert_eq!(fs::read(output.join("nested/log.txt")).unwrap(), b"line1\n");

        // Second publication to same destination fails without overwriting or leaking temp dirs.
        let err = persist_tree(&output, &[("receipt.json", b"other")], Durability::Full)
            .unwrap_err();
        assert!(matches!(
            err,
            FsError::Io { ref source, .. } if source.kind() == io::ErrorKind::AlreadyExists
        ));
        assert_eq!(fs::read(output.join("receipt.json")).unwrap(), b"{}");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);

        // Invalid relative paths and duplicates are rejected cleanly.
        for bad in ["", "/abs", "../escape", "a/../b", "a//b", "a/"] {
            let bad_err =
                persist_tree(&dir.path().join("bad"), &[(bad, b"x")], Durability::None)
                    .unwrap_err();
            assert!(matches!(bad_err, FsError::InvalidRelativePath { .. }));
        }
        let dup_err = persist_tree(
            &dir.path().join("dup"),
            &[("same.txt", b"1"), ("same.txt", b"2")],
            Durability::None,
        )
        .unwrap_err();
        assert!(matches!(dup_err, FsError::InvalidRelativePath { .. }));
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
