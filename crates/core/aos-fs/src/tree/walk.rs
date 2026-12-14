//! Deterministic sorted file enumeration over directory trees.

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};

use crate::atomic::{FsError, io_err};

use super::{SymlinkPolicy, file_type_label, open_dir_nofollow, sorted_dir_entries};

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
