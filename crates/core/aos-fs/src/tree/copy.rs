//! Bounded, symlink-aware recursive directory-tree copying.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Read as _};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::Path;

use rustix::fs::{CWD, FileType, Mode, OFlags, fchmod, fstat, openat, readlinkat};

use crate::atomic::{Durability, FsError, io_err};
use crate::platform;

use super::{SymlinkPolicy, file_type_label, open_dir_nofollow, sorted_dir_entries};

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
                                    fs::Permissions::from_mode(platform::permission_bits(&stat)),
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
                            platform::permission_bits(&stat),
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
            fchmod(&output, platform::mode(src_mode))
                .map_err(|error| io_err("preserving copied file permissions", error))?;
        }
        FileModePolicy::Fixed(mode) => {
            fchmod(&output, platform::mode(mode))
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
