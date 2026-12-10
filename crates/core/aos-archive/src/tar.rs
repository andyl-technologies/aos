//! Deterministic tar archive creation and hardened tar extraction.
//!
//! [`DeterministicTarBuilder`] normalizes GNU tar headers (`uid = 0`,
//! `gid = 0`, `mtime = 1` by default, empty user/group names) so identical
//! inputs always produce identical tar byte streams. When constructed via
//! [`DeterministicTarBuilder::create_staged`], the archive is staged through
//! [`aos_fs::StagedFile`] and published atomically, removing the temporary file
//! automatically if any step fails.
//!
//! [`extract_tar_safe`] unpacks untrusted tar archives strictly inside a
//! destination directory, admitting only regular files and directories while
//! rejecting symlinks, hard links, devices, FIFOs, duplicate paths, path
//! traversal, NUL bytes, and entry/size limit violations.

use std::collections::BTreeSet;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use aos_fs::{AtomicWriteOptions, Durability, FsError, OverwritePolicy, StagedFile};
use tar::{Builder, EntryType, Header, HeaderMode};

use crate::codec::ArchiveError;

/// Default normalized modification timestamp written into deterministic tar
/// headers (`1970-01-01T00:00:01Z`).
pub const DEFAULT_TAR_MTIME: u64 = 1;

/// Builder for byte-for-byte deterministic GNU tar archives.
///
/// Every entry header has `uid = 0`, `gid = 0`, empty `username` and
/// `groupname`, and a fixed `mtime` (defaulting to [`DEFAULT_TAR_MTIME`]).
pub struct DeterministicTarBuilder<W: Write> {
    builder: Builder<W>,
    mtime: u64,
}

impl<W: Write> DeterministicTarBuilder<W> {
    /// Creates a deterministic tar builder writing into `writer`.
    #[must_use]
    pub fn new(writer: W) -> Self {
        let mut builder = Builder::new(writer);
        builder.mode(HeaderMode::Deterministic);
        Self {
            builder,
            mtime: DEFAULT_TAR_MTIME,
        }
    }

    /// Overrides the normalized modification timestamp written to subsequent
    /// headers.
    #[must_use]
    pub const fn with_mtime(mut self, mtime: u64) -> Self {
        self.mtime = mtime;
        self
    }

    /// Appends a normalized directory entry at `path` with POSIX `mode` bits
    /// (for example `0o755`).
    ///
    /// # Errors
    ///
    /// Returns [`ArchiveError::Io`] if building the header or writing to the
    /// underlying sink fails.
    pub fn append_directory(&mut self, path: &Path, mode: u32) -> Result<(), ArchiveError> {
        let mut header = self.normalized_header(0, mode, EntryType::Directory)?;
        self.builder.append_data(&mut header, path, io::empty())?;
        Ok(())
    }

    /// Appends a normalized regular file at `path` containing `bytes` with
    /// POSIX `mode` bits (for example `0o644`).
    ///
    /// # Errors
    ///
    /// Returns [`ArchiveError::Io`] if building the header or writing fails.
    pub fn append_bytes(
        &mut self,
        path: &Path,
        bytes: &[u8],
        mode: u32,
    ) -> Result<(), ArchiveError> {
        let size = u64::try_from(bytes.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "entry size exceeds u64"))?;
        self.append_reader(path, &mut &bytes[..], size, mode)
    }

    /// Appends a normalized regular file at `path` reading `size` bytes from
    /// `reader` with POSIX `mode` bits.
    ///
    /// # Errors
    ///
    /// Returns [`ArchiveError::Io`] if building the header, reading from
    /// `reader`, or writing to the archive fails.
    pub fn append_reader<R: Read>(
        &mut self,
        path: &Path,
        reader: &mut R,
        size: u64,
        mode: u32,
    ) -> Result<(), ArchiveError> {
        let mut header = self.normalized_header(size, mode, EntryType::Regular)?;
        self.builder.append_data(&mut header, path, reader)?;
        Ok(())
    }

    /// Writes the tar end-of-archive trailer, flushes, and returns the
    /// underlying writer.
    ///
    /// # Errors
    ///
    /// Returns [`ArchiveError::Io`] if finalizing or flushing the archive fails.
    pub fn finish(self) -> Result<W, ArchiveError> {
        Ok(self.builder.into_inner()?)
    }

    fn normalized_header(
        &self,
        size: u64,
        mode: u32,
        entry_type: EntryType,
    ) -> Result<Header, ArchiveError> {
        let mut header = Header::new_gnu();
        header.set_size(size);
        header.set_mode(mode);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(self.mtime);
        header.set_entry_type(entry_type);
        header.set_username("")?;
        header.set_groupname("")?;
        header.set_cksum();
        Ok(header)
    }
}

impl DeterministicTarBuilder<StagedFile> {
    /// Creates a deterministic tar builder writing into a same-directory
    /// [`StagedFile`] for atomic publication at `dest`.
    ///
    /// If the builder is dropped before [`Self::finish_atomic`] succeeds, the
    /// staged temporary file is unlinked automatically.
    ///
    /// # Errors
    ///
    /// Returns [`ArchiveError::Io`] if `dest`'s parent directory does not exist
    /// or the temporary file cannot be created or chmodded to `mode`.
    pub fn create_staged(dest: &Path, mode: u32) -> Result<Self, ArchiveError> {
        let staged =
            StagedFile::new(dest, AtomicWriteOptions::new().mode(mode)).map_err(fs_error_to_io)?;
        Ok(Self::new(staged))
    }

    /// Finalizes the tar archive and atomically publishes the staged file at
    /// its destination.
    ///
    /// # Errors
    ///
    /// Returns [`ArchiveError::Io`] if finalizing, syncing, or renaming fails
    /// (including [`io::ErrorKind::AlreadyExists`] under
    /// [`OverwritePolicy::FailIfExists`]).
    pub fn finish_atomic(
        self,
        overwrite: OverwritePolicy,
        durability: Durability,
    ) -> Result<(), ArchiveError> {
        let staged = self.finish()?;
        staged
            .persist(overwrite, durability)
            .map_err(fs_error_to_io)?;
        Ok(())
    }
}

/// Resource limits enforced by [`extract_tar_safe`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SafeTarOptions {
    /// Maximum number of entries permitted in the archive.
    pub max_entries: usize,
    /// Maximum cumulative regular-file bytes extracted across the archive.
    pub max_total_bytes: u64,
    /// Maximum byte length permitted for any single regular-file entry.
    pub max_entry_bytes: u64,
}

impl SafeTarOptions {
    /// Creates safe tar extraction limits.
    #[must_use]
    pub const fn new(max_entries: usize, max_total_bytes: u64, max_entry_bytes: u64) -> Self {
        Self {
            max_entries,
            max_total_bytes,
            max_entry_bytes,
        }
    }
}

/// Summary statistics returned by [`extract_tar_safe`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExtractStats {
    /// Number of entries unpacked (directories and regular files).
    pub entries: usize,
    /// Total regular-file bytes unpacked.
    pub total_bytes: u64,
}

/// Validates that an archive entry path is a clean, non-empty relative path
/// composed strictly of normal path components with no NUL bytes.
///
/// # Errors
///
/// Returns [`ArchiveError::InvalidPath`] when `path` is empty, contains a NUL
/// byte, is absolute, or includes root, prefix, `.`, or `..` components.
pub fn validate_relative_path(path: &Path) -> Result<(), ArchiveError> {
    let display = path.display().to_string();
    if path.as_os_str().is_empty() {
        return Err(ArchiveError::InvalidPath {
            path: display,
            reason: "path is empty",
        });
    }
    if path.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(ArchiveError::InvalidPath {
            path: display,
            reason: "path contains a NUL byte",
        });
    }
    if path.is_absolute() {
        return Err(ArchiveError::InvalidPath {
            path: display,
            reason: "path is absolute",
        });
    }

    let mut has_normal = false;
    for component in path.components() {
        match component {
            Component::Normal(_) => has_normal = true,
            _ => {
                return Err(ArchiveError::InvalidPath {
                    path: display,
                    reason: "path contains parent, root, or dot components",
                });
            }
        }
    }
    if !has_normal {
        return Err(ArchiveError::InvalidPath {
            path: display,
            reason: "path has no normal components",
        });
    }
    Ok(())
}

/// Safely extracts a tar stream into `dest_dir` under `options`.
///
/// Enforces the following invariants before unpacking each entry:
///
/// - Only regular files and directories are accepted; symlinks, hard links,
///   FIFOs, devices, sparse entries, and other special types fail with
///   [`ArchiveError::DisallowedEntryType`].
/// - Every entry path passes [`validate_relative_path`]; absolute paths, `..`,
///   `.`, empty paths, and NUL bytes fail with [`ArchiveError::InvalidPath`].
/// - Normalized entry paths must be unique across the archive; duplicates fail
///   with [`ArchiveError::DuplicateEntry`].
/// - Entry counts, per-entry sizes, and cumulative extracted bytes are bounded
///   by `options`.
/// - Permissions, ownership, timestamps, and extended attributes from untrusted
///   headers are not preserved.
///
/// # Errors
///
/// Returns [`ArchiveError::TooManyEntries`],
/// [`ArchiveError::DisallowedEntryType`], [`ArchiveError::InvalidPath`],
/// [`ArchiveError::DuplicateEntry`], [`ArchiveError::ExceedsOutputLimit`], or
/// [`ArchiveError::Io`] on policy violations or malformed tar streams.
pub fn extract_tar_safe<R: Read>(
    reader: R,
    dest_dir: &Path,
    options: SafeTarOptions,
) -> Result<ExtractStats, ArchiveError> {
    let mut archive = tar::Archive::new(reader);
    archive.set_preserve_permissions(false);
    archive.set_preserve_ownerships(false);
    archive.set_preserve_mtime(false);
    archive.set_unpack_xattrs(false);

    let mut seen_paths = BTreeSet::<PathBuf>::new();
    let mut entry_count = 0_usize;
    let mut total_bytes = 0_u64;

    for entry in archive.entries()? {
        let mut entry = entry?;
        entry_count = entry_count
            .checked_add(1)
            .ok_or(ArchiveError::TooManyEntries {
                limit: options.max_entries,
            })?;
        if entry_count > options.max_entries {
            return Err(ArchiveError::TooManyEntries {
                limit: options.max_entries,
            });
        }

        let entry_type = entry.header().entry_type();
        let path = entry.path()?.into_owned();
        if !matches!(entry_type, EntryType::Regular | EntryType::Directory) {
            return Err(ArchiveError::DisallowedEntryType {
                path: path.display().to_string(),
                kind: entry_type_label(entry_type).to_owned(),
            });
        }

        validate_relative_path(&path)?;
        let normalized: PathBuf = path.components().collect();
        if !seen_paths.insert(normalized.clone()) {
            return Err(ArchiveError::DuplicateEntry {
                path: normalized.display().to_string(),
            });
        }

        if entry_type == EntryType::Regular {
            let size = entry.size();
            if size > options.max_entry_bytes {
                return Err(ArchiveError::ExceedsOutputLimit {
                    limit: options.max_entry_bytes,
                });
            }
            let next_total =
                total_bytes
                    .checked_add(size)
                    .ok_or(ArchiveError::ExceedsOutputLimit {
                        limit: options.max_total_bytes,
                    })?;
            if next_total > options.max_total_bytes {
                return Err(ArchiveError::ExceedsOutputLimit {
                    limit: options.max_total_bytes,
                });
            }
            total_bytes = next_total;
        }

        if !entry.unpack_in(dest_dir)? {
            return Err(ArchiveError::InvalidPath {
                path: normalized.display().to_string(),
                reason: "entry escaped extraction root",
            });
        }
    }

    Ok(ExtractStats {
        entries: entry_count,
        total_bytes,
    })
}

fn entry_type_label(entry_type: EntryType) -> &'static str {
    match entry_type {
        EntryType::Symlink => "symlink",
        EntryType::Link => "hardlink",
        EntryType::Char => "char-device",
        EntryType::Block => "block-device",
        EntryType::Fifo => "fifo",
        EntryType::Continuous => "continuous",
        EntryType::GNUSparse => "gnu-sparse",
        EntryType::Regular => "regular",
        EntryType::Directory => "directory",
        _ => "special",
    }
}

fn fs_error_to_io(error: FsError) -> io::Error {
    match error {
        FsError::Io { operation, source } => {
            io::Error::new(source.kind(), format!("{operation}: {source}"))
        }
        other => io::Error::other(other),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::fs;

    use super::*;

    fn build_tar_bytes(
        populate: impl FnOnce(&mut DeterministicTarBuilder<&mut Vec<u8>>),
    ) -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut builder = DeterministicTarBuilder::new(&mut bytes);
        populate(&mut builder);
        builder.finish().unwrap();
        bytes
    }

    #[test]
    fn deterministic_tar_normalizes_headers_and_is_reproducible() {
        let make = || {
            build_tar_bytes(|builder| {
                builder.append_directory(Path::new("dir"), 0o755).unwrap();
                builder
                    .append_bytes(Path::new("dir/hello.txt"), b"hello", 0o644)
                    .unwrap();
            })
        };

        let first = make();
        let second = make();
        assert_eq!(first, second);

        let mut archive = tar::Archive::new(first.as_slice());
        for entry in archive.entries().unwrap() {
            let entry = entry.unwrap();
            let header = entry.header();
            assert_eq!(header.uid().unwrap(), 0);
            assert_eq!(header.gid().unwrap(), 0);
            assert_eq!(header.mtime().unwrap(), DEFAULT_TAR_MTIME);
            assert_eq!(header.username().unwrap(), Some(""));
            assert_eq!(header.groupname().unwrap(), Some(""));
        }
    }

    #[test]
    fn staged_tar_publishes_atomically_and_cleans_up_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("archive.tar");

        // Dropped before finish_atomic -> no file left behind.
        {
            let mut builder = DeterministicTarBuilder::create_staged(&dest, 0o644).unwrap();
            builder
                .append_bytes(Path::new("file.txt"), b"partial", 0o644)
                .unwrap();
        }
        assert!(!dest.exists());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);

        // Finished atomically -> published and FailIfExists blocks overwrite.
        let mut builder = DeterministicTarBuilder::create_staged(&dest, 0o644).unwrap();
        builder
            .append_bytes(Path::new("file.txt"), b"complete", 0o644)
            .unwrap();
        builder
            .finish_atomic(OverwritePolicy::FailIfExists, Durability::Full)
            .unwrap();
        assert!(dest.is_file());

        let mut duplicate = DeterministicTarBuilder::create_staged(&dest, 0o644).unwrap();
        duplicate
            .append_bytes(Path::new("file.txt"), b"second", 0o644)
            .unwrap();
        let err = duplicate
            .finish_atomic(OverwritePolicy::FailIfExists, Durability::Full)
            .unwrap_err();
        assert!(matches!(
            err,
            ArchiveError::Io(ref io_err) if io_err.kind() == io::ErrorKind::AlreadyExists
        ));
    }

    #[test]
    fn validate_relative_path_rejects_escape_shapes() {
        assert!(validate_relative_path(Path::new("a/b/c")).is_ok());
        for bad in [
            "",
            ".",
            "./a",
            "..",
            "../escape",
            "a/../escape",
            "/etc/passwd",
            "a/\0b",
        ] {
            assert!(
                matches!(
                    validate_relative_path(Path::new(bad)),
                    Err(ArchiveError::InvalidPath { .. })
                ),
                "expected InvalidPath for {bad:?}"
            );
        }
    }

    #[test]
    fn extract_tar_safe_unpacks_valid_archive() {
        let archive_bytes = build_tar_bytes(|builder| {
            builder.append_directory(Path::new("sub"), 0o755).unwrap();
            builder
                .append_bytes(Path::new("sub/data.txt"), b"payload", 0o644)
                .unwrap();
        });

        let dest = tempfile::tempdir().unwrap();
        let stats = extract_tar_safe(
            archive_bytes.as_slice(),
            dest.path(),
            SafeTarOptions::new(10, 1024, 512),
        )
        .unwrap();
        assert_eq!(stats.entries, 2);
        assert_eq!(stats.total_bytes, 7);
        assert_eq!(
            fs::read(dest.path().join("sub/data.txt")).unwrap(),
            b"payload"
        );
    }

    #[test]
    fn extract_tar_safe_rejects_symlinks_and_hardlinks() {
        for entry_type in [EntryType::Symlink, EntryType::Link] {
            let mut bytes = Vec::new();
            {
                let mut builder = tar::Builder::new(&mut bytes);
                let mut header = Header::new_gnu();
                header.set_entry_type(entry_type);
                header.set_size(0);
                header.set_mode(0o777);
                header.set_cksum();
                builder
                    .append_link(&mut header, "evil", "/etc/passwd")
                    .unwrap();
                builder.finish().unwrap();
            }

            let dest = tempfile::tempdir().unwrap();
            let err = extract_tar_safe(
                bytes.as_slice(),
                dest.path(),
                SafeTarOptions::new(10, 1024, 512),
            )
            .unwrap_err();
            assert!(matches!(err, ArchiveError::DisallowedEntryType { .. }));
        }
    }

    #[test]
    fn extract_tar_safe_rejects_traversal_and_absolute_paths() {
        for raw_name in [b"../escape.txt".as_slice(), b"/etc/evil".as_slice()] {
            // Craft a raw 512-byte tar header with the forbidden path directly,
            // since tar::Builder refuses to write `..` or `/` paths itself.
            let mut header = Header::new_gnu();
            header.set_entry_type(EntryType::Regular);
            header.set_size(0);
            header.set_mode(0o644);
            let raw = header.as_mut_bytes();
            raw[..raw_name.len()].copy_from_slice(raw_name);
            header.set_cksum();

            let mut archive = Vec::with_capacity(1536);
            archive.extend_from_slice(header.as_bytes());
            archive.extend_from_slice(&[0_u8; 1024]);

            let dest = tempfile::tempdir().unwrap();
            let err = extract_tar_safe(
                archive.as_slice(),
                dest.path(),
                SafeTarOptions::new(10, 1024, 512),
            )
            .unwrap_err();
            assert!(matches!(err, ArchiveError::InvalidPath { .. }));
        }
    }

    #[test]
    fn extract_tar_safe_rejects_duplicates_and_size_and_entry_caps() {
        let dup = build_tar_bytes(|builder| {
            builder
                .append_bytes(Path::new("same.txt"), b"one", 0o644)
                .unwrap();
            builder
                .append_bytes(Path::new("same.txt"), b"two", 0o644)
                .unwrap();
        });
        let dest = tempfile::tempdir().unwrap();
        let err = extract_tar_safe(
            dup.as_slice(),
            dest.path(),
            SafeTarOptions::new(10, 1024, 512),
        )
        .unwrap_err();
        assert!(matches!(err, ArchiveError::DuplicateEntry { .. }));

        let sized = build_tar_bytes(|builder| {
            builder
                .append_bytes(Path::new("a.txt"), b"12345", 0o644)
                .unwrap();
            builder
                .append_bytes(Path::new("b.txt"), b"67890", 0o644)
                .unwrap();
        });

        // Entry count cap
        let dest2 = tempfile::tempdir().unwrap();
        let err = extract_tar_safe(
            sized.as_slice(),
            dest2.path(),
            SafeTarOptions::new(1, 1024, 512),
        )
        .unwrap_err();
        assert!(matches!(err, ArchiveError::TooManyEntries { limit: 1 }));

        // Per-entry byte cap
        let dest3 = tempfile::tempdir().unwrap();
        let err = extract_tar_safe(
            sized.as_slice(),
            dest3.path(),
            SafeTarOptions::new(10, 1024, 4),
        )
        .unwrap_err();
        assert!(matches!(err, ArchiveError::ExceedsOutputLimit { limit: 4 }));

        // Total byte cap
        let dest4 = tempfile::tempdir().unwrap();
        let err = extract_tar_safe(
            sized.as_slice(),
            dest4.path(),
            SafeTarOptions::new(10, 9, 5),
        )
        .unwrap_err();
        assert!(matches!(err, ArchiveError::ExceedsOutputLimit { limit: 9 }));
    }
}
