//! Recursive directory-tree synchronization, bounded copying, deterministic
//! file walking, and atomic directory-tree publication.
//!
//! Every helper in this module operates without following symlinks by default
//! (failing closed on unexpected symlinks, FIFOs, sockets, and device nodes),
//! enforces optional resource bounds against TOCTOU growth, and uses
//! descriptor-relative operations where possible.

mod copy;
mod persist;
mod sync;
mod walk;

#[cfg(test)]
mod tests;

use std::ffi::{OsStr, OsString};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use rustix::fs::{Dir, FileType, Mode, OFlags, openat};

use crate::atomic::{FsError, io_err};

pub use copy::{CopyTreeOptions, CopyTreeStats, FileModePolicy, copy_tree};
pub use persist::{persist_tree, persist_tree_at};
pub use sync::{
    SyncTreeOptions, sync_directory_tree, sync_directory_tree_options, sync_directory_tree_with,
};
pub use walk::{WalkOptions, walk_files};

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

pub(super) fn open_dir_nofollow(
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
        Err(error) => Err(io_err(
            "opening directory without following symlinks",
            error,
        )),
    }
}

pub(super) fn sorted_dir_entries(dir_fd: &OwnedFd) -> Result<Vec<OsString>, FsError> {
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

pub(super) const fn file_type_label(kind: FileType) -> &'static str {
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
