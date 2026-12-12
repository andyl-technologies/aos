//! Post-order DFS directory-tree durability synchronization.

use std::os::fd::OwnedFd;
use std::path::Path;

use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, fstat, fsync, openat, statat};

use crate::atomic::{FsError, io_err};

use super::{SymlinkPolicy, file_type_label, open_dir_nofollow, sorted_dir_entries};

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

pub(super) fn sync_dir_fd(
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
