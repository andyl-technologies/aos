//! Safe Linux descriptor-relative checkout executor and directory scanner
//! using `rustix::fs` without `unsafe` code.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path as FsPath, PathBuf};

use rustix::fs::{
    AtFlags, CWD, Dir, FileType, Mode, OFlags, fchmod, fstat, mkdirat, openat, readlinkat, statat,
    symlinkat,
};
use terrane_core::base::ContentRef;
use terrane_core::tree::Node;
use thiserror::Error;

use crate::model::{CheckoutOp, DIR_MODE, Found, Refusal, Target, plan};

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

/// Pops completed directory subtrees from `dir_stack` until its components match
/// `parent_path`, then returns a reference to the parent directory's open FD.
fn resolve_parent_fd<'a>(
    root_fd: &'a Option<OwnedFd>,
    dir_stack: &'a mut Vec<(Vec<u8>, OwnedFd)>,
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
        root_fd.as_ref().ok_or_else(|| {
            CheckoutError::Content(format!(
                "missing root directory descriptor for {}",
                display_rel(target_path, full_path).display()
            ))
        })
    } else {
        dir_stack.last().map(|(_, fd)| fd).ok_or_else(|| {
            CheckoutError::Content(format!(
                "missing parent directory descriptor for {}",
                display_rel(target_path, full_path).display()
            ))
        })
    }
}

/// Executes a checkout of canonical `tree` into `target_path` using strictly
/// parent-descriptor-relative operations (`mkdirat`, `openat(O_CREAT | O_EXCL | O_NOFOLLOW)`,
/// `symlinkat`, and `fchmod` after writing file bytes).
///
/// Keeps only an `O(depth)` ancestor stack of open directory descriptors,
/// popping and closing directories immediately when pre-order traversal leaves
/// them so wide trees with thousands of directories never exhaust `RLIMIT_NOFILE`.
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
    if !tree.is_canonical() {
        return Err(CheckoutError::NotCanonical);
    }

    let (target, mut root_fd) = probe_target_open(target_path)?;
    let ops = plan(target, tree).map_err(CheckoutError::Refused)?;

    let mut dir_stack: Vec<(Vec<u8>, OwnedFd)> = Vec::new();

    for op in &ops {
        match op {
            CheckoutOp::Mkdir { path } => {
                if path.is_empty() {
                    mkdirat(CWD, target_path, Mode::from_raw_mode(DIR_MODE))
                        .map_err(|err| errno_to_io(target_path.to_path_buf(), err))?;
                    let fd = openat(
                        CWD,
                        target_path,
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    )
                    .map_err(|err| errno_to_io(target_path.to_path_buf(), err))?;
                    fchmod(&fd, Mode::from_raw_mode(DIR_MODE))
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
                        mkdirat(parent_fd, leaf_os, Mode::from_raw_mode(DIR_MODE))
                            .map_err(|err| errno_to_io(display_rel(target_path, path), err))?;
                        let fd = openat(
                            parent_fd,
                            leaf_os,
                            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                            Mode::empty(),
                        )
                        .map_err(|err| errno_to_io(display_rel(target_path, path), err))?;
                        fchmod(&fd, Mode::from_raw_mode(DIR_MODE))
                            .map_err(|err| errno_to_io(display_rel(target_path, path), err))?;
                        fd
                    };
                    dir_stack.push((leaf.to_vec(), child_fd));
                }
            }
            CheckoutOp::WriteFile {
                path,
                mode,
                size,
                content,
            } => {
                let bytes = read_content(content)?;
                let actual = bytes.len() as u64;
                if actual != *size {
                    return Err(CheckoutError::SizeMismatch {
                        expected: *size,
                        actual,
                    });
                }
                let (leaf, parent_path) = split_parent(path, target_path)?;
                let parent_fd =
                    resolve_parent_fd(&root_fd, &mut dir_stack, parent_path, target_path, path)?;
                let fd = openat(
                    parent_fd,
                    OsStr::from_bytes(leaf),
                    OFlags::WRONLY
                        | OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::NOFOLLOW
                        | OFlags::CLOEXEC,
                    Mode::from_raw_mode(0o600),
                )
                .map_err(|err| errno_to_io(display_rel(target_path, path), err))?;
                let mut file = File::from(fd);
                file.write_all(&bytes).map_err(|source| CheckoutError::Io {
                    path: display_rel(target_path, path),
                    source,
                })?;
                fchmod(&file, Mode::from_raw_mode(*mode))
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

/// Scans `root_path` using `lstat` (`AtFlags::SYMLINK_NOFOLLOW`) and
/// descriptor-relative `openat`/`readlinkat`, returning a [`Found`] tree suitable
/// for [`crate::model::ingest_root`].
///
/// # Errors
///
/// Returns [`CheckoutError::Io`] or [`CheckoutError::Content`] if reading
/// metadata, file bytes, or symlink targets fails.
pub fn scan_directory<W>(root_path: &FsPath, mut store_content: W) -> Result<Found, CheckoutError>
where
    W: FnMut(&[u8]) -> Result<ContentRef, CheckoutError>,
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
            scan_dir_fd(&dir_fd, root_path, &mut store_content)
        }
        FileType::RegularFile => {
            let fd = openat(
                CWD,
                root_path,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|err| errno_to_io(root_path.to_path_buf(), err))?;
            let fd_stat = fstat(&fd).map_err(|err| errno_to_io(root_path.to_path_buf(), err))?;
            if FileType::from_raw_mode(fd_stat.st_mode) != FileType::RegularFile {
                return Ok(Found::Other);
            }
            let mut file = File::from(fd);
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)
                .map_err(|source| CheckoutError::Io {
                    path: root_path.to_path_buf(),
                    source,
                })?;
            let content = store_content(&bytes)?;
            Ok(Found::File {
                mode: fd_stat.st_mode & 0o7777,
                size: bytes.len() as u64,
                content,
            })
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

fn scan_dir_fd<W>(
    dir_fd: &OwnedFd,
    display_path: &FsPath,
    store_content: &mut W,
) -> Result<Found, CheckoutError>
where
    W: FnMut(&[u8]) -> Result<ContentRef, CheckoutError>,
{
    let mut dir =
        Dir::read_from(dir_fd).map_err(|err| errno_to_io(display_path.to_path_buf(), err))?;
    let mut entries = Vec::new();

    for entry in &mut dir {
        let entry = entry.map_err(|err| errno_to_io(display_path.to_path_buf(), err))?;
        let name = entry.file_name().to_bytes().to_vec();
        if name == b"." || name == b".." {
            continue;
        }
        let child_display = display_path.join(OsStr::from_bytes(&name));
        let name_os = OsStr::from_bytes(&name);
        let stat = statat(dir_fd, name_os, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|err| errno_to_io(child_display.clone(), err))?;

        let child = match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => {
                let child_fd = openat(
                    dir_fd,
                    name_os,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|err| errno_to_io(child_display.clone(), err))?;
                scan_dir_fd(&child_fd, &child_display, store_content)?
            }
            FileType::RegularFile => {
                let fd = openat(
                    dir_fd,
                    name_os,
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|err| errno_to_io(child_display.clone(), err))?;
                let fd_stat = fstat(&fd).map_err(|err| errno_to_io(child_display.clone(), err))?;
                if FileType::from_raw_mode(fd_stat.st_mode) != FileType::RegularFile {
                    Found::Other
                } else {
                    let mut file = File::from(fd);
                    let mut bytes = Vec::new();
                    file.read_to_end(&mut bytes)
                        .map_err(|source| CheckoutError::Io {
                            path: child_display.clone(),
                            source,
                        })?;
                    let content = store_content(&bytes)?;
                    Found::File {
                        mode: fd_stat.st_mode & 0o7777,
                        size: bytes.len() as u64,
                        content,
                    }
                }
            }
            FileType::Symlink => {
                let target = readlinkat(dir_fd, name_os, Vec::new())
                    .map_err(|err| errno_to_io(child_display.clone(), err))?;
                Found::Symlink {
                    target: target.into_bytes(),
                }
            }
            _ => Found::Other,
        };
        entries.push((name, child));
    }

    Ok(Found::Dir { entries })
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
}
