//! Bounded, non-blocking regular-file opening and reading primitives.
//!
//! All helpers open files with `O_CLOEXEC | O_NONBLOCK` (plus `O_NOFOLLOW`
//! unless [`OpenRegularOptions::follow_symlinks`] is explicitly enabled) so
//! named pipes (FIFOs) fail closed immediately instead of blocking, and
//! [`RegularReadOptions`] enforces strict byte bounds against TOCTOU file
//! growth.

use std::ffi::OsStr;
use std::fs::File;
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use rustix::fs::{AtFlags, CWD, Mode, OFlags, openat, statat};

use crate::atomic::{FsError, io_err, read_bounded};
use crate::platform;
use crate::private::verify_private_regular_metadata;

/// Options controlling how [`open_regular`] and [`open_regular_at`] open and
/// validate a regular file descriptor.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenRegularOptions {
    /// Whether to follow a final symlink component when opening (default
    /// `false`, which passes `O_NOFOLLOW`).
    pub follow_symlinks: bool,
    /// Whether to require `st_nlink == 1` on the opened file (default `false`).
    pub require_single_link: bool,
    /// Whether to verify owner-private custody (owned by current effective UID
    /// or root, with no group, other, or special mode bits) on the opened
    /// descriptor (default `false`).
    pub require_private: bool,
}

impl OpenRegularOptions {
    /// Creates options that refuse a final symlink (`O_NOFOLLOW`).
    #[must_use]
    pub const fn nofollow() -> Self {
        Self {
            follow_symlinks: false,
            require_single_link: false,
            require_private: false,
        }
    }

    /// Creates options that follow a final symlink while still enforcing
    /// regular-file and `O_NONBLOCK` checks.
    #[must_use]
    pub const fn follow() -> Self {
        Self {
            follow_symlinks: true,
            require_single_link: false,
            require_private: false,
        }
    }

    /// Enables following a final symlink on open.
    #[must_use]
    pub const fn follow_symlinks(mut self) -> Self {
        self.follow_symlinks = true;
        self
    }

    /// Requires the opened file to have a hard-link count of exactly 1.
    #[must_use]
    pub const fn require_single_link(mut self) -> Self {
        self.require_single_link = true;
        self
    }

    /// Requires the opened file to satisfy owner-private regular-file custody.
    #[must_use]
    pub const fn require_private(mut self) -> Self {
        self.require_private = true;
        self
    }
}

/// Options controlling bounded regular-file reads through [`read_regular`],
/// [`read_regular_at`], [`read_regular_optional`], and
/// [`read_regular_to_string`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegularReadOptions {
    /// Maximum number of bytes accepted from the file.
    pub max_bytes: usize,
    /// Whether to follow a final symlink component when opening (default
    /// `false`).
    pub follow_symlinks: bool,
    /// Whether to require `st_nlink == 1` on the opened file (default `false`).
    pub require_single_link: bool,
    /// Whether to verify that size, modification timestamp, and directory entry
    /// identity (`st_dev`, `st_ino`) did not change while reading (default
    /// `false`).
    pub require_unchanged: bool,
    /// Whether to verify owner-private custody on the opened descriptor
    /// (default `false`).
    pub require_private: bool,
}

impl RegularReadOptions {
    /// Creates bounded read options that refuse a final symlink (`O_NOFOLLOW`).
    #[must_use]
    pub const fn nofollow(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            follow_symlinks: false,
            require_single_link: false,
            require_unchanged: false,
            require_private: false,
        }
    }

    /// Creates bounded read options that follow a final symlink while still
    /// verifying regular-file type and enforcing `max_bytes`.
    #[must_use]
    pub const fn follow(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            follow_symlinks: true,
            require_single_link: false,
            require_unchanged: false,
            require_private: false,
        }
    }

    /// Enables following a final symlink on open.
    #[must_use]
    pub const fn follow_symlinks(mut self) -> Self {
        self.follow_symlinks = true;
        self
    }

    /// Requires the opened file to have a hard-link count of exactly 1.
    #[must_use]
    pub const fn require_single_link(mut self) -> Self {
        self.require_single_link = true;
        self
    }

    /// Verifies that file size, modification timestamp, and directory entry
    /// identity did not change while reading.
    #[must_use]
    pub const fn require_unchanged(mut self) -> Self {
        self.require_unchanged = true;
        self
    }

    /// Requires the opened file to satisfy owner-private regular-file custody.
    #[must_use]
    pub const fn require_private(mut self) -> Self {
        self.require_private = true;
        self
    }

    /// Extracts the underlying [`OpenRegularOptions`] for this read request.
    #[must_use]
    pub const fn open_options(&self) -> OpenRegularOptions {
        OpenRegularOptions {
            follow_symlinks: self.follow_symlinks,
            require_single_link: self.require_single_link,
            require_private: self.require_private,
        }
    }
}

/// Opens `path` as a regular file with `O_CLOEXEC | O_NONBLOCK` according to
/// `options`.
///
/// # Errors
///
/// Returns [`FsError::NotRegularFile`], [`FsError::MultipleHardLinks`],
/// [`FsError::UnsafeCustody`], or [`FsError::Io`] on failure.
pub fn open_regular(path: &Path, options: OpenRegularOptions) -> Result<File, FsError> {
    open_regular_at(&CWD, path.as_os_str(), options)
}

/// Opens `name` inside `dir` as a regular file with `O_CLOEXEC | O_NONBLOCK`
/// according to `options`.
///
/// Always passes `O_NONBLOCK` so opening a FIFO fails closed immediately as
/// [`FsError::NotRegularFile`] instead of blocking. Passes `O_NOFOLLOW` unless
/// [`OpenRegularOptions::follow_symlinks`] is `true`.
///
/// # Errors
///
/// Returns [`FsError::NotRegularFile`], [`FsError::MultipleHardLinks`],
/// [`FsError::UnsafeCustody`], or [`FsError::Io`] on failure.
pub fn open_regular_at(
    dir: &impl AsFd,
    name: &OsStr,
    options: OpenRegularOptions,
) -> Result<File, FsError> {
    let mut flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK;
    if !options.follow_symlinks {
        flags |= OFlags::NOFOLLOW;
    }

    let operation = if options.follow_symlinks {
        "opening regular file"
    } else {
        "opening regular file without following symlinks"
    };
    let fd = openat(dir, name, flags, Mode::empty()).map_err(|error| io_err(operation, error))?;
    let file = File::from(fd);

    let metadata = file.metadata().map_err(|source| FsError::Io {
        operation: "statting opened file",
        source,
    })?;
    if !metadata.is_file() {
        return Err(FsError::NotRegularFile);
    }

    if options.require_single_link && metadata.nlink() != 1 {
        return Err(FsError::MultipleHardLinks {
            links: metadata.nlink(),
        });
    }

    if options.require_private {
        verify_private_regular_metadata(
            &metadata,
            &name.to_string_lossy(),
            options.require_single_link,
        )?;
    }

    Ok(file)
}

/// Opens and reads `path` into memory while enforcing `options`.
///
/// # Errors
///
/// Returns [`FsError::NotRegularFile`], [`FsError::MultipleHardLinks`],
/// [`FsError::UnsafeCustody`], [`FsError::ExceedsLimit`],
/// [`FsError::ChangedDuringRead`], or [`FsError::Io`] on failure.
pub fn read_regular(path: &Path, options: RegularReadOptions) -> Result<Vec<u8>, FsError> {
    read_regular_at(&CWD, path.as_os_str(), options)
}

/// Opens and reads `name` inside `dir` into memory while enforcing `options`.
///
/// Performs a pre-read `fstat` size check before allocating, streams at most
/// `options.max_bytes + 1` bytes via [`read_bounded`], and when
/// [`RegularReadOptions::require_unchanged`] is enabled confirms that size,
/// mtime, and directory entry identity did not change during the read.
///
/// # Errors
///
/// Returns [`FsError::NotRegularFile`], [`FsError::MultipleHardLinks`],
/// [`FsError::UnsafeCustody`], [`FsError::ExceedsLimit`],
/// [`FsError::ChangedDuringRead`], or [`FsError::Io`] on failure.
pub fn read_regular_at(
    dir: &impl AsFd,
    name: &OsStr,
    options: RegularReadOptions,
) -> Result<Vec<u8>, FsError> {
    let mut file = open_regular_at(dir, name, options.open_options())?;
    let before = file.metadata().map_err(|source| FsError::Io {
        operation: "statting opened regular file",
        source,
    })?;

    if before.len() > options.max_bytes as u64 {
        return Err(FsError::ExceedsLimit {
            max_bytes: options.max_bytes,
        });
    }

    let bytes = read_bounded(&mut file, options.max_bytes)?;

    if options.require_unchanged {
        let after = file.metadata().map_err(|source| FsError::Io {
            operation: "re-statting regular file after read",
            source,
        })?;
        let stat_flags = if options.follow_symlinks {
            AtFlags::empty()
        } else {
            AtFlags::SYMLINK_NOFOLLOW
        };
        let current = statat(dir, name, stat_flags).map_err(|_| FsError::ChangedDuringRead {
            path: name.to_string_lossy().into_owned(),
        })?;

        let unchanged = bytes.len() as u64 == before.len()
            && before.len() == after.len()
            && before.dev() == after.dev()
            && before.ino() == after.ino()
            && before.mtime() == after.mtime()
            && before.mtime_nsec() == after.mtime_nsec()
            && before.dev() == platform::device(&current)
            && before.ino() == current.st_ino;
        if !unchanged {
            return Err(FsError::ChangedDuringRead {
                path: name.to_string_lossy().into_owned(),
            });
        }
    }

    Ok(bytes)
}

/// Opens and reads `path` into memory, returning `Ok(None)` when `path` does
/// not exist (`ENOENT`).
///
/// All other errors — including symlink refusal, FIFO rejection, size-limit
/// violations, custody failures, and permission errors — are returned as `Err`.
///
/// # Errors
///
/// Returns [`FsError`] for any failure other than `NotFound`.
pub fn read_regular_optional(
    path: &Path,
    options: RegularReadOptions,
) -> Result<Option<Vec<u8>>, FsError> {
    match read_regular(path, options) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.is_not_found() => Ok(None),
        Err(error) => Err(error),
    }
}

/// Opens and reads `path` as a UTF-8 string while enforcing `options`.
///
/// # Errors
///
/// Returns [`FsError::InvalidUtf8`] if the file contains invalid UTF-8, or any
/// [`FsError`] returned by [`read_regular`].
pub fn read_regular_to_string(
    path: &Path,
    options: RegularReadOptions,
) -> Result<String, FsError> {
    let bytes = read_regular(path, options)?;
    String::from_utf8(bytes).map_err(|source| FsError::InvalidUtf8 {
        path: path.display().to_string(),
        source,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    use rustix::fs::FileType;
    use tempfile::TempDir;

    use super::*;

    // rustix offers no `mknodat` on macOS, so the FIFO cannot be created there.
    #[cfg(not(target_vendor = "apple"))]
    #[test]
    fn read_regular_rejects_fifo_without_blocking() {
        let dir = TempDir::new().unwrap();
        let fifo = dir.path().join("events.fifo");
        rustix::fs::mknodat(
            CWD,
            &fifo,
            FileType::Fifo,
            Mode::RUSR | Mode::WUSR,
            0,
        )
        .unwrap();

        let err = read_regular(&fifo, RegularReadOptions::nofollow(64)).unwrap_err();
        assert!(matches!(err, FsError::NotRegularFile));

        let err_follow = read_regular(&fifo, RegularReadOptions::follow(64)).unwrap_err();
        assert!(matches!(err_follow, FsError::NotRegularFile));
    }

    #[test]
    fn read_regular_respects_symlink_policy() {
        let dir = TempDir::new().unwrap();
        let real = dir.path().join("real.txt");
        let link = dir.path().join("link.txt");
        fs::write(&real, b"payload").unwrap();
        symlink(&real, &link).unwrap();

        assert!(read_regular(&link, RegularReadOptions::nofollow(64)).is_err());
        assert_eq!(
            read_regular(&link, RegularReadOptions::nofollow(64).follow_symlinks()).unwrap(),
            b"payload"
        );
    }

    #[test]
    fn read_regular_enforces_hardlink_and_size_caps() {
        let dir = TempDir::new().unwrap();
        let real = dir.path().join("doc.txt");
        let hard = dir.path().join("hard.txt");
        fs::write(&real, b"12345").unwrap();

        assert_eq!(
            read_regular(
                &real,
                RegularReadOptions::nofollow(5)
                    .require_single_link()
                    .require_unchanged()
            )
            .unwrap(),
            b"12345"
        );
        assert!(matches!(
            read_regular(&real, RegularReadOptions::nofollow(4)),
            Err(FsError::ExceedsLimit { max_bytes: 4 })
        ));

        fs::hard_link(&real, &hard).unwrap();
        assert!(matches!(
            read_regular(
                &real,
                RegularReadOptions::nofollow(16).require_single_link()
            ),
            Err(FsError::MultipleHardLinks { links: 2 })
        ));
    }

    #[test]
    fn read_regular_optional_maps_not_found_to_none_only() {
        let dir = TempDir::new().unwrap();
        let missing = dir.path().join("missing.json");
        assert_eq!(
            read_regular_optional(&missing, RegularReadOptions::nofollow(64)).unwrap(),
            None
        );

        let subdir = dir.path().join("dir");
        fs::create_dir(&subdir).unwrap();
        let err = read_regular_optional(&subdir, RegularReadOptions::nofollow(64)).unwrap_err();
        assert!(matches!(err, FsError::NotRegularFile));
    }

    #[test]
    fn read_regular_enforces_private_mode() {
        let dir = TempDir::new().unwrap();
        let secret = dir.path().join("secret.key");
        fs::write(&secret, b"top-secret").unwrap();

        fs::set_permissions(&secret, fs::Permissions::from_mode(0o644)).unwrap();
        let err = read_regular(&secret, RegularReadOptions::nofollow(64).require_private())
            .unwrap_err();
        assert!(matches!(err, FsError::UnsafeCustody { .. }));

        fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).unwrap();
        let text = read_regular_to_string(
            &secret,
            RegularReadOptions::nofollow(64)
                .require_private()
                .require_single_link(),
        )
        .unwrap();
        assert_eq!(text, "top-secret");
    }

    #[test]
    fn read_regular_to_string_rejects_invalid_utf8() {
        let dir = TempDir::new().unwrap();
        let binary = dir.path().join("bad.bin");
        fs::write(&binary, [0xff, 0xfe]).unwrap();

        let err = read_regular_to_string(&binary, RegularReadOptions::nofollow(16)).unwrap_err();
        assert!(matches!(err, FsError::InvalidUtf8 { .. }));
    }
}
