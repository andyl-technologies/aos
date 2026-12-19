//! Safe Linux descriptor-relative checkout executor and directory scanner
//! using `rustix::fs` without `unsafe` code.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path as FsPath, PathBuf};

use rustix::fs::{
    AtFlags, CWD, Dir, FileType, Mode, OFlags, fchmod, fstat, mkdirat, openat, readlinkat, statat,
    symlinkat, unlinkat,
};
use terrane_core::base::ContentRef;
use terrane_core::chunker::ChunkerProfile;
use terrane_core::content::{
    CborManifestCodec, ContentError, ContentObject, ProductionHash, store_stream,
};
use terrane_core::tree::Node;
use thiserror::Error;

use crate::model::{CheckoutOp, DIR_MODE, Found, Refusal, Target, plan};

/// Maximum byte size of a single regular file accepted by [`scan_directory`]
/// (256 MiB), preventing unbounded heap allocation when scanning hostile trees.
pub const MAX_SCAN_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// Upper bound on simultaneously open directory descriptors retained across
/// ancestor stacks during deep checkout and directory scans, keeping open FD
/// counts well below `RLIMIT_NOFILE`.
const MAX_OPEN_DIR_FDS: usize = 64;

/// Error returned while probing, executing a checkout, or scanning a directory.
#[derive(Debug, Error)]
pub enum CheckoutError {
    /// Target or tree failed checkout preconditions before any write.
    #[error("checkout refused: {}", .0.as_str())]
    Refused(Refusal),

    /// Input tree was not canonical.
    #[error("tree is not canonical")]
    NotCanonical,

    /// Content reader returned a different byte length than the tree declared.
    #[error("content size mismatch: expected {expected} bytes, got {actual}")]
    SizeMismatch {
        /// Byte count declared in the tree entry.
        expected: u64,
        /// Byte count supplied by the content reader.
        actual: u64,
    },

    /// Content reader or writer failed.
    #[error("content error: {0}")]
    Content(String),

    /// Underlying OS syscall or I/O error.
    #[error("filesystem error at {path}: {source}")]
    Io {
        /// Path context for the failure.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },
}

#[allow(clippy::cast_possible_truncation)]
fn mode_from_u32(mode: u32) -> Mode {
    Mode::from_raw_mode((mode & 0o7777) as rustix::fs::RawMode)
}

fn errno_to_io(path: PathBuf, err: rustix::io::Errno) -> CheckoutError {
    CheckoutError::Io {
        path,
        source: std::io::Error::from_raw_os_error(err.raw_os_error()),
    }
}

fn display_rel(root: &FsPath, rel: &[Vec<u8>]) -> PathBuf {
    let mut out = root.to_path_buf();
    for component in rel {
        out.push(OsStr::from_bytes(component));
    }
    out
}

/// Opens `target_path` once without following symlinks and classifies it as
/// [`Target::Absent`], [`Target::Empty`], or [`Target::Occupied`], returning
/// the open directory descriptor when [`Target::Empty`] so callers avoid a
/// second path-based open (eliminating TOCTOU races).
fn probe_target_open(target_path: &FsPath) -> Result<(Target, Option<OwnedFd>), CheckoutError> {
    let dir_fd = match openat(
        CWD,
        target_path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok((Target::Absent, None)),
        Err(rustix::io::Errno::NOTDIR | rustix::io::Errno::LOOP) => {
            return Ok((Target::Occupied, None));
        }
        Err(err) => return Err(errno_to_io(target_path.to_path_buf(), err)),
    };

    let mut dir =
        Dir::read_from(&dir_fd).map_err(|err| errno_to_io(target_path.to_path_buf(), err))?;
    for entry in &mut dir {
        let entry = entry.map_err(|err| errno_to_io(target_path.to_path_buf(), err))?;
        let name = entry.file_name().to_bytes();
        if name != b"." && name != b".." {
            return Ok((Target::Occupied, None));
        }
    }

    Ok((Target::Empty, Some(dir_fd)))
}

/// Probes `target_path` by opening it once with `O_DIRECTORY | O_NOFOLLOW` to
/// classify it as [`Target::Absent`], [`Target::Empty`], or [`Target::Occupied`].
///
/// Symbolic links are never followed — even a symlink pointing to an empty
/// directory is classified as [`Target::Occupied`].
///
/// # Errors
///
/// Returns [`CheckoutError::Io`] on unexpected OS errors (other than `ENOENT`,
/// `ENOTDIR`, or `ELOOP`).
pub fn probe_target(target_path: &FsPath) -> Result<Target, CheckoutError> {
    probe_target_open(target_path).map(|(target, _)| target)
}

fn open_subdir_nofollow(
    parent_fd: BorrowedFd<'_>,
    name: &[u8],
    display_path: &FsPath,
) -> Result<OwnedFd, CheckoutError> {
    openat(
        parent_fd,
        OsStr::from_bytes(name),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| errno_to_io(display_path.to_path_buf(), err))
}

fn reopen_dir_chain(
    root_fd: BorrowedFd<'_>,
    components: &[Vec<u8>],
    target_path: &FsPath,
) -> Result<OwnedFd, CheckoutError> {
    let mut cur = openat(
        root_fd,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| errno_to_io(target_path.to_path_buf(), err))?;

    for (idx, comp) in components.iter().enumerate() {
        let partial = display_rel(target_path, &components[..=idx]);
        cur = open_subdir_nofollow(cur.as_fd(), comp, &partial)?;
    }

    Ok(cur)
}

/// Pops completed directory subtrees from `dir_stack` until its components match
/// `parent_path`, reopening the deepest parent FD safely with `O_NOFOLLOW` if
/// it was previously closed to enforce [`MAX_OPEN_DIR_FDS`].
fn resolve_parent_fd<'a>(
    root_fd: &'a Option<OwnedFd>,
    dir_stack: &'a mut Vec<(Vec<u8>, Option<OwnedFd>)>,
    parent_path: &[Vec<u8>],
    target_path: &FsPath,
    full_path: &[Vec<u8>],
) -> Result<&'a OwnedFd, CheckoutError> {
    let common = dir_stack
        .iter()
        .zip(parent_path.iter())
        .take_while(|((stack_comp, _), parent_comp)| stack_comp == *parent_comp)
        .count();
    dir_stack.truncate(common);

    if dir_stack.len() != parent_path.len() {
        return Err(CheckoutError::Content(format!(
            "missing parent directory descriptor for {}",
            display_rel(target_path, full_path).display()
        )));
    }

    if parent_path.is_empty() {
        return root_fd.as_ref().ok_or_else(|| {
            CheckoutError::Content(format!(
                "missing root directory descriptor for {}",
                display_rel(target_path, full_path).display()
            ))
        });
    }

    if dir_stack.last().is_some_and(|(_, fd)| fd.is_none()) {
        // Walk forward from the deepest still-open ancestor (or `root_fd`) with
        // `O_NOFOLLOW | O_DIRECTORY` so symlinks are never followed.
        let anchor_idx = dir_stack.iter().rposition(|(_, fd)| fd.is_some());
        let (base_fd, start_idx) = match anchor_idx {
            Some(idx) => {
                let Some(fd) = dir_stack[idx].1.as_ref() else {
                    return Err(CheckoutError::Content(format!(
                        "missing anchor directory descriptor for {}",
                        display_rel(target_path, full_path).display()
                    )));
                };
                (fd.as_fd(), idx + 1)
            }
            None => {
                let Some(root) = root_fd.as_ref() else {
                    return Err(CheckoutError::Content(format!(
                        "missing root directory descriptor for {}",
                        display_rel(target_path, full_path).display()
                    )));
                };
                (root.as_fd(), 0)
            }
        };

        let reopened = reopen_dir_chain(base_fd, &parent_path[start_idx..], target_path)?;
        if let Some((_, slot)) = dir_stack.last_mut() {
            *slot = Some(reopened);
        }
    }

    dir_stack
        .last()
        .and_then(|(_, fd)| fd.as_ref())
        .ok_or_else(|| {
            CheckoutError::Content(format!(
                "missing parent directory descriptor for {}",
                display_rel(target_path, full_path).display()
            ))
        })
}

/// Executes a canonical tree checkout under `target_path` using descriptor-relative
/// `mkdirat`/`openat(O_CREAT | O_EXCL | O_NOFOLLOW)`/`symlinkat`/`fchmod`,
/// streaming file bytes directly into each created file descriptor via
/// `write_content` so multi-chunk files never need to be materialized in a
/// single heap buffer.
///
/// Keeps a bounded ancestor stack of open directory descriptors, popping
/// completed directories immediately and closing older ancestor FDs on very
/// deep trees so neither wide nor deeply nested trees exhaust `RLIMIT_NOFILE`.
///
/// `write_content` receives the entry's [`ContentRef`] and the newly created
/// writable [`File`] and must return the exact number of bytes written. If
/// `write_content` fails or returns a byte count other than the tree entry's
/// declared size, the partial file is unlinked before returning the error.
///
/// # Errors
///
/// Returns [`CheckoutError::NotCanonical`] if `tree` is not canonical,
/// [`CheckoutError::Refused`] if checkout preconditions fail,
/// [`CheckoutError::SizeMismatch`] if the written byte count differs from the
/// tree entry size, or [`CheckoutError::Content`] / [`CheckoutError::Io`] on
/// content or filesystem failure.
pub fn execute_checkout_streaming<W>(
    target_path: &FsPath,
    tree: &Node,
    mut write_content: W,
) -> Result<Vec<CheckoutOp>, CheckoutError>
where
    W: FnMut(&ContentRef, &mut File) -> Result<u64, CheckoutError>,
{
    if !tree.is_canonical() {
        return Err(CheckoutError::NotCanonical);
    }

    let (target, mut root_fd) = probe_target_open(target_path)?;
    let ops = plan(target, tree).map_err(CheckoutError::Refused)?;

    let mut dir_stack: Vec<(Vec<u8>, Option<OwnedFd>)> = Vec::new();

    for op in &ops {
        match op {
            CheckoutOp::Mkdir { path } => {
                if path.is_empty() {
                    mkdirat(CWD, target_path, mode_from_u32(DIR_MODE))
                        .map_err(|err| errno_to_io(target_path.to_path_buf(), err))?;
                    let fd = openat(
                        CWD,
                        target_path,
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    )
                    .map_err(|err| errno_to_io(target_path.to_path_buf(), err))?;
                    fchmod(&fd, mode_from_u32(DIR_MODE))
                        .map_err(|err| errno_to_io(target_path.to_path_buf(), err))?;
                    root_fd = Some(fd);
                } else {
                    let (leaf, parent_path) = split_parent(path, target_path)?;
                    let leaf_os = OsStr::from_bytes(leaf);
                    let child_fd = {
                        let parent_fd = resolve_parent_fd(
                            &root_fd,
                            &mut dir_stack,
                            parent_path,
                            target_path,
                            path,
                        )?;
                        mkdirat(parent_fd, leaf_os, mode_from_u32(DIR_MODE))
                            .map_err(|err| errno_to_io(display_rel(target_path, path), err))?;
                        let fd = openat(
                            parent_fd,
                            leaf_os,
                            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                            Mode::empty(),
                        )
                        .map_err(|err| errno_to_io(display_rel(target_path, path), err))?;
                        fchmod(&fd, mode_from_u32(DIR_MODE))
                            .map_err(|err| errno_to_io(display_rel(target_path, path), err))?;
                        fd
                    };
                    dir_stack.push((leaf.to_vec(), Some(child_fd)));
                    let open_count = dir_stack.iter().filter(|(_, fd)| fd.is_some()).count();
                    if open_count > MAX_OPEN_DIR_FDS
                        && let Some((_, oldest)) = dir_stack.iter_mut().find(|(_, fd)| fd.is_some())
                    {
                        *oldest = None;
                    }
                }
            }
            CheckoutOp::WriteFile {
                path,
                mode,
                size,
                content,
            } => {
                let (leaf, parent_path) = split_parent(path, target_path)?;
                let parent_fd =
                    resolve_parent_fd(&root_fd, &mut dir_stack, parent_path, target_path, path)?;
                let leaf_os = OsStr::from_bytes(leaf);
                let fd = openat(
                    parent_fd,
                    leaf_os,
                    OFlags::WRONLY
                        | OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::NOFOLLOW
                        | OFlags::CLOEXEC,
                    Mode::from_raw_mode(0o600),
                )
                .map_err(|err| errno_to_io(display_rel(target_path, path), err))?;
                let mut file = File::from(fd);
                let actual = match write_content(content, &mut file) {
                    Ok(written) => written,
                    Err(err) => {
                        drop(file);
                        let _ = unlinkat(parent_fd, leaf_os, AtFlags::empty());
                        return Err(err);
                    }
                };
                if actual != *size {
                    drop(file);
                    let _ = unlinkat(parent_fd, leaf_os, AtFlags::empty());
                    return Err(CheckoutError::SizeMismatch {
                        expected: *size,
                        actual,
                    });
                }
                fchmod(&file, mode_from_u32(*mode))
                    .map_err(|err| errno_to_io(display_rel(target_path, path), err))?;
            }
            CheckoutOp::Symlink { path, target } => {
                let (leaf, parent_path) = split_parent(path, target_path)?;
                let parent_fd =
                    resolve_parent_fd(&root_fd, &mut dir_stack, parent_path, target_path, path)?;
                symlinkat(
                    OsStr::from_bytes(target),
                    parent_fd,
                    OsStr::from_bytes(leaf),
                )
                .map_err(|err| errno_to_io(display_rel(target_path, path), err))?;
            }
        }
    }

    Ok(ops)
}

/// Executes a checkout of canonical `tree` into `target_path` using strictly
/// parent-descriptor-relative operations (`mkdirat`, `openat(O_CREAT | O_EXCL | O_NOFOLLOW)`,
/// `symlinkat`, and `fchmod` after writing file bytes).
///
/// Thin wrapper over [`execute_checkout_streaming`] for callers that supply
/// complete file byte buffers.
///
/// # Errors
///
/// Returns [`CheckoutError::NotCanonical`] if `tree` is not canonical,
/// [`CheckoutError::Refused`] if `target_path` is occupied or `tree` is not a
/// directory, [`CheckoutError::SizeMismatch`] if `read_content` returns the
/// wrong byte length, or [`CheckoutError::Io`] on the first failed syscall.
pub fn execute_checkout<R>(
    target_path: &FsPath,
    tree: &Node,
    mut read_content: R,
) -> Result<Vec<CheckoutOp>, CheckoutError>
where
    R: FnMut(&ContentRef) -> Result<Vec<u8>, CheckoutError>,
{
    execute_checkout_streaming(target_path, tree, |content, file| {
        let bytes = read_content(content)?;
        file.write_all(&bytes).map_err(|source| CheckoutError::Io {
            path: target_path.to_path_buf(),
            source,
        })?;
        Ok(bytes.len() as u64)
    })
}

fn split_parent<'a>(
    path: &'a [Vec<u8>],
    target_path: &FsPath,
) -> Result<(&'a [u8], &'a [Vec<u8>]), CheckoutError> {
    let Some((leaf, parent)) = path.split_last() else {
        return Err(CheckoutError::Content(format!(
            "unexpected empty relative path under {}",
            target_path.display()
        )));
    };
    Ok((leaf.as_slice(), parent))
}

fn read_regular_file_bounded(
    fd: OwnedFd,
    path: &FsPath,
    max_bytes: u64,
) -> Result<Option<(u32, Vec<u8>)>, CheckoutError> {
    let fd_stat = fstat(&fd).map_err(|err| errno_to_io(path.to_path_buf(), err))?;
    if FileType::from_raw_mode(fd_stat.st_mode) != FileType::RegularFile {
        return Ok(None);
    }

    let declared_size = u64::try_from(fd_stat.st_size).map_err(|_| {
        CheckoutError::Content(format!(
            "negative regular file size {} at {}",
            fd_stat.st_size,
            path.display()
        ))
    })?;
    if declared_size > max_bytes {
        return Err(CheckoutError::Content(format!(
            "file {} size {declared_size} exceeds maximum scan limit of {max_bytes} bytes",
            path.display()
        )));
    }

    let mut bytes = Vec::new();
    let mut limited = File::from(fd).take(max_bytes.saturating_add(1));
    limited
        .read_to_end(&mut bytes)
        .map_err(|source| CheckoutError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if (bytes.len() as u64) > max_bytes {
        return Err(CheckoutError::Content(format!(
            "file {} grew past maximum scan limit of {max_bytes} bytes",
            path.display()
        )));
    }

    Ok(Some((u32::from(fd_stat.st_mode) & 0o7777, bytes)))
}

fn list_dir_names(
    dir_fd: BorrowedFd<'_>,
    display_path: &FsPath,
) -> Result<Vec<Vec<u8>>, CheckoutError> {
    let mut dir =
        Dir::read_from(dir_fd).map_err(|err| errno_to_io(display_path.to_path_buf(), err))?;
    let mut names = Vec::new();
    for entry in &mut dir {
        let entry = entry.map_err(|err| errno_to_io(display_path.to_path_buf(), err))?;
        let name = entry.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        names.push(name.to_vec());
    }
    Ok(names)
}

fn stream_regular_file<W>(
    fd: OwnedFd,
    path: &FsPath,
    profile: &ChunkerProfile,
    on_object: &mut W,
) -> Result<Found, CheckoutError>
where
    W: FnMut(ContentObject) -> Result<(), CheckoutError>,
{
    let fd_stat = fstat(&fd).map_err(|err| errno_to_io(path.to_path_buf(), err))?;
    if FileType::from_raw_mode(fd_stat.st_mode) != FileType::RegularFile {
        return Ok(Found::Other);
    }

    let mode = u32::from(fd_stat.st_mode) & 0o7777;
    let file = File::from(fd);
    let mut callback_err: Option<CheckoutError> = None;

    let res = store_stream(profile, &ProductionHash, &CborManifestCodec, file, |obj| {
        if let Err(err) = on_object(obj) {
            let msg = err.to_string();
            callback_err = Some(err);
            return Err(ContentError::Io(msg));
        }
        Ok(())
    });

    if let Some(err) = callback_err {
        return Err(err);
    }

    let (content, size) = res.map_err(|err| CheckoutError::Content(err.to_string()))?;
    Ok(Found::File {
        mode,
        size,
        content,
    })
}

/// Scans `root_path` using `lstat` (`AtFlags::SYMLINK_NOFOLLOW`) and
/// descriptor-relative `openat`/`readlinkat`, returning a [`Found`] tree suitable
/// for [`crate::model::ingest_root`].
///
/// Traverses directories iteratively using an explicit heap stack, closes every
/// `Dir` iterator before descending, bounds simultaneously open directory FDs,
/// and enforces [`MAX_SCAN_FILE_BYTES`] per regular file. For arbitrarily large
/// files without a 256 MiB heap buffer, use [`scan_directory_streaming`].
///
/// # Errors
///
/// Returns [`CheckoutError::Io`] or [`CheckoutError::Content`] if reading
/// metadata, file bytes, or symlink targets fails, or if a file exceeds
/// [`MAX_SCAN_FILE_BYTES`].
pub fn scan_directory<W>(root_path: &FsPath, mut store_content: W) -> Result<Found, CheckoutError>
where
    W: FnMut(&[u8]) -> Result<ContentRef, CheckoutError>,
{
    scan_root_with(root_path, &mut |fd, path| match read_regular_file_bounded(
        fd,
        path,
        MAX_SCAN_FILE_BYTES,
    )? {
        Some((mode, bytes)) => {
            let content = store_content(&bytes)?;
            Ok(Found::File {
                mode,
                size: bytes.len() as u64,
                content,
            })
        }
        None => Ok(Found::Other),
    })
}

/// Streaming variant of [`scan_directory`] that feeds every regular file
/// directly through [`terrane_core::chunker::StreamingChunker`] (via
/// [`store_stream`]) into `on_object` without buffering entire files in heap
/// memory or enforcing [`MAX_SCAN_FILE_BYTES`].
///
/// # Errors
///
/// Returns [`CheckoutError::Io`] or [`CheckoutError::Content`] if reading
/// metadata, streaming file bytes, reading symlink targets, or invoking
/// `on_object` fails.
pub fn scan_directory_streaming<W>(
    root_path: &FsPath,
    profile: &ChunkerProfile,
    mut on_object: W,
) -> Result<Found, CheckoutError>
where
    W: FnMut(ContentObject) -> Result<(), CheckoutError>,
{
    scan_root_with(root_path, &mut |fd, path| {
        stream_regular_file(fd, path, profile, &mut on_object)
    })
}

fn scan_root_with<F>(root_path: &FsPath, ingest_file: &mut F) -> Result<Found, CheckoutError>
where
    F: FnMut(OwnedFd, &FsPath) -> Result<Found, CheckoutError>,
{
    let stat = statat(CWD, root_path, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|err| errno_to_io(root_path.to_path_buf(), err))?;

    match FileType::from_raw_mode(stat.st_mode) {
        FileType::Directory => {
            let dir_fd = openat(
                CWD,
                root_path,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|err| errno_to_io(root_path.to_path_buf(), err))?;
            scan_dir_fd(dir_fd, root_path, ingest_file)
        }
        FileType::RegularFile => {
            let fd = openat(
                CWD,
                root_path,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|err| errno_to_io(root_path.to_path_buf(), err))?;
            ingest_file(fd, root_path)
        }
        FileType::Symlink => {
            let target = readlinkat(CWD, root_path, Vec::new())
                .map_err(|err| errno_to_io(root_path.to_path_buf(), err))?;
            Ok(Found::Symlink {
                target: target.into_bytes(),
            })
        }
        _ => Ok(Found::Other),
    }
}

fn scan_dir_fd<F>(
    root_dir_fd: OwnedFd,
    root_display: &FsPath,
    ingest_file: &mut F,
) -> Result<Found, CheckoutError>
where
    F: FnMut(OwnedFd, &FsPath) -> Result<Found, CheckoutError>,
{
    struct ScanFrame {
        dir_fd: Option<OwnedFd>,
        rel_path: Vec<Vec<u8>>,
        display_path: PathBuf,
        pending_names: Vec<Vec<u8>>,
        cursor: usize,
        entries: Vec<(Vec<u8>, Found)>,
        name_in_parent: Option<Vec<u8>>,
    }

    // Keep an open anchor FD to `root_dir_fd` so any parent frame whose FD was
    // released to stay within `MAX_OPEN_DIR_FDS` can be safely reopened via
    // `O_NOFOLLOW | O_DIRECTORY` without path-based symlink traversal.
    let anchor_root_fd = openat(
        root_dir_fd.as_fd(),
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| errno_to_io(root_display.to_path_buf(), err))?;

    let initial_names = list_dir_names(root_dir_fd.as_fd(), root_display)?;
    let mut stack = vec![ScanFrame {
        dir_fd: Some(root_dir_fd),
        rel_path: Vec::new(),
        display_path: root_display.to_path_buf(),
        pending_names: initial_names,
        cursor: 0,
        entries: Vec::new(),
        name_in_parent: None,
    }];
    let mut open_fds = 1usize;

    while let Some(mut frame) = stack.pop() {
        if frame.cursor >= frame.pending_names.len() {
            if frame.dir_fd.take().is_some() {
                open_fds = open_fds.saturating_sub(1);
            }
            let finished = Found::Dir {
                entries: frame.entries,
            };
            if let Some(name) = frame.name_in_parent {
                if let Some(parent) = stack.last_mut() {
                    parent.entries.push((name, finished));
                }
            } else {
                return Ok(finished);
            }
            continue;
        }

        if frame.dir_fd.is_none() {
            // Reopen from the deepest still-open ancestor (or `anchor_root_fd`)
            // using strictly `O_NOFOLLOW | O_DIRECTORY`.
            let anchor_idx = stack.iter().rposition(|ancestor| ancestor.dir_fd.is_some());
            let reopened = match anchor_idx {
                Some(idx) => {
                    let start = stack[idx].rel_path.len();
                    let Some(base_fd) = stack[idx].dir_fd.as_ref() else {
                        return Err(CheckoutError::Content(format!(
                            "missing open ancestor descriptor for {}",
                            frame.display_path.display()
                        )));
                    };
                    reopen_dir_chain(base_fd.as_fd(), &frame.rel_path[start..], root_display)?
                }
                None => reopen_dir_chain(anchor_root_fd.as_fd(), &frame.rel_path, root_display)?,
            };
            frame.dir_fd = Some(reopened);
            open_fds += 1;
        }

        let name = frame.pending_names[frame.cursor].clone();
        frame.cursor += 1;
        let child_display = frame.display_path.join(OsStr::from_bytes(&name));
        let name_os = OsStr::from_bytes(&name);

        let Some(cur_dir_fd) = frame.dir_fd.as_ref() else {
            return Err(CheckoutError::Content(format!(
                "missing directory descriptor for {}",
                frame.display_path.display()
            )));
        };

        let stat = statat(cur_dir_fd.as_fd(), name_os, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|err| errno_to_io(child_display.clone(), err))?;

        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => {
                let child_fd = open_subdir_nofollow(cur_dir_fd.as_fd(), &name, &child_display)?;
                let child_names = list_dir_names(child_fd.as_fd(), &child_display)?;

                // Drop parent FD immediately if this was its last entry OR if
                // we have reached the open FD cap, bounding simultaneous FDs.
                if (frame.cursor >= frame.pending_names.len() || open_fds >= MAX_OPEN_DIR_FDS)
                    && frame.dir_fd.take().is_some()
                {
                    open_fds = open_fds.saturating_sub(1);
                }

                let mut child_rel = Vec::with_capacity(frame.rel_path.len() + 1);
                child_rel.extend_from_slice(&frame.rel_path);
                child_rel.push(name.clone());

                stack.push(frame);
                stack.push(ScanFrame {
                    dir_fd: Some(child_fd),
                    rel_path: child_rel,
                    display_path: child_display,
                    pending_names: child_names,
                    cursor: 0,
                    entries: Vec::new(),
                    name_in_parent: Some(name),
                });
                open_fds += 1;
            }
            FileType::RegularFile => {
                let fd = openat(
                    cur_dir_fd.as_fd(),
                    name_os,
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|err| errno_to_io(child_display.clone(), err))?;
                let child = ingest_file(fd, &child_display)?;
                frame.entries.push((name, child));
                stack.push(frame);
            }
            FileType::Symlink => {
                let target = readlinkat(cur_dir_fd.as_fd(), name_os, Vec::new())
                    .map_err(|err| errno_to_io(child_display.clone(), err))?;
                frame.entries.push((
                    name,
                    Found::Symlink {
                        target: target.into_bytes(),
                    },
                ));
                stack.push(frame);
            }
            _ => {
                frame.entries.push((name, Found::Other));
                stack.push(frame);
            }
        }
    }

    Ok(Found::Dir {
        entries: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt;

    use tempfile::TempDir;
    use terrane_core::base::{ContentRef, Digest, Kind};
    use terrane_core::ident::object_id;

    use super::*;
    use crate::model::{EXEC_MODE, FILE_MODE, ingest_root};

    #[test]
    fn checkout_and_scan_round_trip_on_linux_fs() {
        let Ok(tmp) = TempDir::new() else {
            panic!("tempdir");
        };
        let target = tmp.path().join("worktree");

        let readme = b"hello terrane\n".to_vec();
        let script = b"#!/bin/sh\necho ok\n".to_vec();
        let readme_id = object_id(Kind::Chunk, &readme);
        let script_id = object_id(Kind::Chunk, &script);

        let mut blobs: BTreeMap<Digest, Vec<u8>> = BTreeMap::new();
        blobs.insert(readme_id, readme.clone());
        blobs.insert(script_id, script.clone());

        let tree = Node::Dir(vec![
            (
                b"README.md".to_vec(),
                Node::File {
                    executable: false,
                    size: readme.len() as u64,
                    content: ContentRef::Inline(readme_id),
                },
            ),
            (
                b"bin".to_vec(),
                Node::Dir(vec![
                    (b"latest".to_vec(), Node::Symlink(b"run.sh".to_vec())),
                    (
                        b"run.sh".to_vec(),
                        Node::File {
                            executable: true,
                            size: script.len() as u64,
                            content: ContentRef::Inline(script_id),
                        },
                    ),
                ]),
            ),
        ]);
        assert!(tree.is_canonical());

        let result = execute_checkout(&target, &tree, |content| match content {
            ContentRef::Inline(id) | ContentRef::Chunked(id) => blobs
                .get(id)
                .cloned()
                .ok_or_else(|| CheckoutError::Content("missing blob".to_owned())),
        });
        assert!(result.is_ok());

        // Verify modes explicitly.
        let Ok(readme_meta) = std::fs::symlink_metadata(target.join("README.md")) else {
            panic!("readme metadata");
        };
        assert_eq!(readme_meta.permissions().mode() & 0o777, FILE_MODE);

        let Ok(script_meta) = std::fs::symlink_metadata(target.join("bin/run.sh")) else {
            panic!("script metadata");
        };
        assert_eq!(script_meta.permissions().mode() & 0o777, EXEC_MODE);

        // Second checkout into now-occupied directory must be refused.
        let occupied = execute_checkout(&target, &tree, |_| Ok(Vec::new()));
        assert!(matches!(
            occupied,
            Err(CheckoutError::Refused(Refusal::TargetNotEmpty))
        ));

        // Scan and ingest back must reproduce the exact canonical tree.
        let Ok(found) = scan_directory(&target, |bytes| {
            let id = object_id(Kind::Chunk, bytes);
            Ok(ContentRef::Inline(id))
        }) else {
            panic!("scan_directory failed");
        };
        let Ok(round_tripped) = ingest_root(&found) else {
            panic!("ingest_root failed");
        };
        assert_eq!(round_tripped, tree);

        // Non-directory root must be refused by ingest_root.
        let Ok(file_found) = scan_directory(&target.join("README.md"), |bytes| {
            Ok(ContentRef::Inline(object_id(Kind::Chunk, bytes)))
        }) else {
            panic!("scan file failed");
        };
        assert_eq!(ingest_root(&file_found), Err(Vec::new()));
    }

    #[test]
    fn checkout_refuses_symlink_target_even_pointing_to_empty_dir() {
        let Ok(tmp) = TempDir::new() else {
            panic!("tempdir");
        };
        let empty = tmp.path().join("empty");
        assert!(std::fs::create_dir(&empty).is_ok());
        let link = tmp.path().join("link");
        assert!(std::os::unix::fs::symlink(&empty, &link).is_ok());

        assert_eq!(probe_target(&empty).ok(), Some(Target::Empty));
        assert_eq!(probe_target(&link).ok(), Some(Target::Occupied));
    }

    #[test]
    fn checkout_1200_directories_does_not_exhaust_fds() {
        let Ok(tmp) = TempDir::new() else {
            panic!("tempdir");
        };
        let target = tmp.path().join("many_dirs");

        let payload = b"ok".to_vec();
        let id = object_id(Kind::Chunk, &payload);
        let entries: Vec<(Vec<u8>, Node)> = (0..1200usize)
            .map(|i| {
                let name = format!("dir_{i:04}").into_bytes();
                let child = Node::Dir(vec![(
                    b"f".to_vec(),
                    Node::File {
                        executable: false,
                        size: payload.len() as u64,
                        content: ContentRef::Inline(id),
                    },
                )]);
                (name, child)
            })
            .collect();
        let tree = Node::Dir(entries);
        assert!(tree.is_canonical());

        let result = execute_checkout(&target, &tree, |_| Ok(payload.clone()));
        assert!(result.is_ok(), "1200-dir checkout failed: {result:?}");
        assert!(target.join("dir_0000/f").is_file());
        assert!(target.join("dir_1199/f").is_file());
    }

    #[test]
    fn deep_nested_checkout_scan_and_ingest_roundtrip_exceeds_fd_cap() {
        let Ok(tmp) = TempDir::new() else {
            panic!("tempdir");
        };
        let target = tmp.path().join("deep");
        let payload = b"leaf".to_vec();
        let id = object_id(Kind::Chunk, &payload);

        // Depth 100 exceeds `MAX_OPEN_DIR_FDS` (64), exercising FD eviction and
        // `O_NOFOLLOW` reopening on sibling files when unwinding back up.
        let mut tree = Node::Dir(vec![(
            b"f".to_vec(),
            Node::File {
                executable: false,
                size: payload.len() as u64,
                content: ContentRef::Inline(id),
            },
        )]);
        for level in 0..100usize {
            let mut entries = vec![(b"d".to_vec(), tree)];
            if level % 25 == 0 {
                entries.push((
                    b"z".to_vec(),
                    Node::File {
                        executable: false,
                        size: payload.len() as u64,
                        content: ContentRef::Inline(id),
                    },
                ));
            }
            tree = Node::Dir(entries);
        }

        let exec_res = execute_checkout(&target, &tree, |_| Ok(payload.clone()));
        assert!(exec_res.is_ok(), "deep checkout failed: {exec_res:?}");

        let found = match scan_directory(&target, |bytes| {
            Ok(ContentRef::Inline(object_id(Kind::Chunk, bytes)))
        }) {
            Ok(found) => found,
            Err(err) => panic!("deep scan_directory failed: {err}"),
        };
        let round_tripped = match ingest_root(&found) {
            Ok(node) => node,
            Err(err) => panic!("deep ingest_root failed at {err:?}"),
        };
        assert_eq!(round_tripped, tree);
    }

    #[test]
    fn read_regular_file_bounded_rejects_oversized_file() {
        let Ok(tmp) = TempDir::new() else {
            panic!("tempdir");
        };
        let path = tmp.path().join("big.bin");
        assert!(std::fs::write(&path, vec![0xABu8; 64]).is_ok());

        let Ok(fd) = openat(
            CWD,
            &path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            panic!("openat");
        };
        let err = read_regular_file_bounded(fd, &path, 32);
        assert!(matches!(err, Err(CheckoutError::Content(_))));
    }

    #[test]
    fn scan_directory_streaming_chunks_files_without_full_file_buffering() {
        use terrane_core::chunker::production_gear_table;
        use terrane_core::content::read as content_read;

        let Ok(tmp) = TempDir::new() else {
            panic!("tempdir");
        };
        let small = b"inline-small".to_vec();
        let big: Vec<u8> = (0..4096usize)
            .map(|i| ((i * 17 + 3) & 0xff) as u8)
            .collect();
        assert!(std::fs::write(tmp.path().join("small.txt"), &small).is_ok());
        assert!(std::fs::write(tmp.path().join("big.bin"), &big).is_ok());

        let Ok(profile) = ChunkerProfile::new(
            64,
            128,
            256,
            0x0000_0000_0003_0000,
            0x0000_0000_0001_0000,
            production_gear_table(),
        ) else {
            panic!("profile");
        };

        let mut objects: BTreeMap<Digest, Vec<u8>> = BTreeMap::new();
        let Ok(found) = scan_directory_streaming(tmp.path(), &profile, |obj| {
            objects.insert(obj.id, obj.body);
            Ok(())
        }) else {
            panic!("scan_directory_streaming");
        };
        let Ok(tree) = ingest_root(&found) else {
            panic!("ingest_root");
        };

        let Some(Node::File {
            size: small_size,
            content: small_ref,
            ..
        }) = tree.lookup(&[b"small.txt"])
        else {
            panic!("missing small.txt");
        };
        assert_eq!(*small_size, small.len() as u64);
        assert!(matches!(small_ref, ContentRef::Inline(_)));

        let Some(Node::File {
            size: big_size,
            content: big_ref,
            ..
        }) = tree.lookup(&[b"big.bin"])
        else {
            panic!("missing big.bin");
        };
        assert_eq!(*big_size, big.len() as u64);
        assert!(matches!(big_ref, ContentRef::Chunked(_)));

        let read_back = content_read(
            &profile,
            &ProductionHash,
            &CborManifestCodec,
            |id| objects.get(id).cloned(),
            big_ref,
        );
        assert_eq!(read_back, Ok(big));
    }
}
