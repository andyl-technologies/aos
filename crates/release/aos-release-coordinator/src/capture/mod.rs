//! Descriptor-relative, no-follow capture of immutable bundle snapshots and payload trees.
//!
//! Submodules:
//!
//! - [`pool`] provides the bounded [`std::thread::scope`] worker pool used to
//!   parallelize per-file SHA-256 streaming without exceeding file-descriptor
//!   limits.
//! - [`tree`] stages and copies no-follow payload and surface trees, hardlinking
//!   read-only immutable artifacts when the filesystem permits it.

mod pool;
#[cfg(test)]
mod tests;
mod tree;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use anyhow::{Context as _, Result, anyhow, bail};
use aos_release_format::artifact::BundlePath;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::verify::CapturedFile;
use rustix::fs::{Dir, Mode, OFlags, open, openat};

pub use self::pool::{default_worker_count, parallel_try_map, parallel_try_map_with_workers};
pub(crate) use self::tree::stage_ephemeral_surface_tree_with_workers;
pub use self::tree::{
    copy_ephemeral_surface_tree, copy_payload_file, copy_surface_tree, link_or_copy,
    link_or_copy_payload_file, stage_ephemeral_surface_tree, stage_payload_tree,
    stage_surface_tree,
};

const MAX_DEPTH: usize = 32;
const MAX_ENTRIES: usize = 65_536;
const MAX_CONTROL_FILE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Identity {
    device: u64,
    inode: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FileSnapshot {
    identity: Identity,
    size: u64,
    mode: u32,
    links: u64,
    modified_seconds: i64,
    modified_nanoseconds: i64,
    changed_seconds: i64,
    changed_nanoseconds: i64,
}

impl FileSnapshot {
    fn of(file: &File) -> Result<Self> {
        let metadata = file.metadata().context("reading captured file metadata")?;
        Ok(Self {
            identity: Identity {
                device: metadata.dev(),
                inode: metadata.ino(),
            },
            size: metadata.len(),
            mode: metadata.mode(),
            links: metadata.nlink(),
            modified_seconds: metadata.mtime(),
            modified_nanoseconds: metadata.mtime_nsec(),
            changed_seconds: metadata.ctime(),
            changed_nanoseconds: metadata.ctime_nsec(),
        })
    }
}

/// Immutable identities and bounded control bytes captured from one bundle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapturedBundle {
    /// Exact bounded release-plan document bytes.
    pub plan_bytes: Vec<u8>,
    /// Exact bounded signed release-manifest envelope bytes.
    pub manifest_bytes: Vec<u8>,
    /// Verified identities of all payload members, excluding control documents,
    /// sorted deterministically by canonical relative bundle path.
    pub files: Vec<CapturedFile>,
}

/// Captures a release tree without following links or loading large artifacts.
///
/// Regular-file SHA-256 streaming runs across a bounded worker pool while
/// directory traversal, link/alias validation, and stability checks remain
/// strictly fail-closed. Returned payload identities are sorted by canonical
/// relative path.
///
/// # Errors
///
/// Returns an error for unsafe or unstable filesystem entries, excessive tree
/// depth or size, missing control documents, or a failed filesystem read.
pub fn bundle(path: &Path) -> Result<CapturedBundle> {
    bundle_with_workers(path, pool::default_worker_count())
}

fn bundle_with_workers(path: &Path, workers: usize) -> Result<CapturedBundle> {
    let root = open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening release bundle {}", path.display()))?;

    let mut walk = WalkState::default();
    let captured_items = pool::run_bounded_pool(
        workers,
        |sender| {
            let _ = capture_directory(&root, "", 0, &mut walk, sender)?;
            Ok(())
        },
        hash_bundle_regular,
    )?;

    let mut control_files = BTreeMap::new();
    let mut files = Vec::with_capacity(captured_items.len());
    for (captured_file, control) in captured_items {
        if let Some((name, bytes)) = control {
            control_files.insert(name, bytes);
        }
        if captured_file.path.as_str() != "release-manifest.json" {
            files.push(captured_file);
        }
    }

    let plan_bytes = control_files
        .remove("release-plan.json")
        .ok_or_else(|| anyhow!("release bundle lacks release-plan.json"))?;
    let manifest_bytes = control_files
        .remove("release-manifest.json")
        .ok_or_else(|| anyhow!("release bundle lacks release-manifest.json"))?;
    if !control_files.is_empty() {
        bail!("unexpected internal control-file capture state");
    }

    files.sort_by(|left, right| left.path.as_str().cmp(right.path.as_str()));
    Ok(CapturedBundle {
        plan_bytes,
        manifest_bytes,
        files,
    })
}

/// Reads one no-follow regular control file with a strict byte bound.
///
/// Read-only hardlinked immutable files (such as signed `.narinfo` metadata)
/// are accepted; writable multi-link aliases, symlinks, nonregular files, and
/// oversized inputs are rejected.
///
/// # Errors
///
/// Returns an error for a link, writable alias, nonregular file, oversized
/// input, or a failed filesystem read.
pub fn control_file(path: &Path, label: &str) -> Result<Vec<u8>> {
    let handle = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening {label} {}", path.display()))?;
    let mut file = File::from(handle);
    let metadata = file.metadata()?;
    if !metadata.is_file() || (metadata.nlink() != 1 && !is_read_only(metadata.mode())) {
        bail!("{label} must be a single-link or read-only regular file");
    }
    let bytes =
        read_bounded_control_bytes(&mut file, metadata.len(), MAX_CONTROL_FILE_BYTES, label)?;
    if u64::try_from(bytes.len())? != metadata.len() {
        bail!("{label} changed during capture");
    }
    Ok(bytes)
}

fn read_bounded_control_bytes<R: std::io::Read>(
    reader: R,
    expected_size: u64,
    max_bytes: u64,
    label: &str,
) -> Result<Vec<u8>> {
    if expected_size > max_bytes {
        bail!("{label} exceeds {max_bytes} bytes");
    }
    let mut bytes = Vec::with_capacity(usize::try_from(expected_size)?);
    reader
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len())? > max_bytes {
        bail!("{label} exceeds {max_bytes} bytes");
    }
    Ok(bytes)
}

fn is_read_only(mode: u32) -> bool {
    mode & 0o222 == 0
}

#[derive(Default)]
struct WalkState {
    entries: usize,
    identities: BTreeSet<Identity>,
}

struct BundleFileTask {
    file: File,
    relative: String,
    bundle_path: BundlePath,
    size: u64,
    is_control: bool,
}

type BundleFileOutput = (CapturedFile, Option<(String, Vec<u8>)>);

fn capture_directory(
    directory: &OwnedFd,
    relative: &str,
    depth: usize,
    walk: &mut WalkState,
    sender: &pool::TaskSender<'_, BundleFileTask, BundleFileOutput>,
) -> Result<bool> {
    if depth > MAX_DEPTH {
        bail!("release bundle exceeds maximum depth of {MAX_DEPTH}");
    }
    let names = directory_entries(directory)?;
    for name in &names {
        walk.entries = walk
            .entries
            .checked_add(1)
            .ok_or_else(|| anyhow!("release bundle entry count overflow"))?;
        if walk.entries > MAX_ENTRIES {
            bail!("release bundle exceeds maximum entry count of {MAX_ENTRIES}");
        }
        let child = openat(
            directory,
            name.as_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| format!("opening bundle member {name}"))?;
        let child_file = File::from(child.try_clone()?);
        let metadata = child_file.metadata()?;
        let child_path = if relative.is_empty() {
            name.clone()
        } else {
            format!("{relative}/{name}")
        };
        if metadata.is_dir() {
            if !capture_directory(&child, &child_path, depth + 1, walk, sender)? {
                return Ok(false);
            }
        } else if metadata.is_file() {
            let task = prepare_bundle_regular(child, &child_path, walk)?;
            if sender.push(task)? == pool::PushOutcome::Aborted {
                return Ok(false);
            }
        } else {
            bail!("bundle contains a symlink or special file: {child_path}");
        }
    }
    Ok(true)
}

fn prepare_bundle_regular(
    handle: OwnedFd,
    relative: &str,
    walk: &mut WalkState,
) -> Result<BundleFileTask> {
    let file = File::from(handle);
    let metadata = file.metadata()?;
    let is_control = matches!(relative, "release-plan.json" | "release-manifest.json");
    if metadata.nlink() != 1 && (is_control || !is_read_only(metadata.mode())) {
        bail!("bundle regular file must have one link: {relative}");
    }
    let identity = Identity {
        device: metadata.dev(),
        inode: metadata.ino(),
    };
    if !walk.identities.insert(identity) {
        bail!("bundle aliases one file through multiple paths: {relative}");
    }
    let size = metadata.len();
    if is_control && size > MAX_CONTROL_FILE_BYTES {
        bail!("release control file exceeds {MAX_CONTROL_FILE_BYTES} bytes");
    }
    let bundle_path = BundlePath::parse(relative)?;
    Ok(BundleFileTask {
        file,
        relative: relative.to_owned(),
        bundle_path,
        size,
        is_control,
    })
}

fn hash_bundle_regular(mut task: BundleFileTask, buffer: &mut [u8]) -> Result<BundleFileOutput> {
    if task.is_control {
        let bytes = read_bounded_control_bytes(
            &mut task.file,
            task.size,
            MAX_CONTROL_FILE_BYTES,
            "release control file",
        )?;
        if u64::try_from(bytes.len())? != task.size {
            bail!(
                "release control file changed during capture: {}",
                task.relative
            );
        }
        let sha256 = Sha256Digest::of_bytes(&bytes);
        return Ok((
            CapturedFile {
                path: task.bundle_path,
                size_bytes: task.size,
                sha256,
            },
            Some((task.relative, bytes)),
        ));
    }

    let mut hasher = aos_core::io::Sha256Writer::sink();
    let copied = pool::copy_buffered(&mut task.file, &mut hasher, buffer)?;
    if copied != task.size {
        bail!("bundle file changed during capture: {}", task.relative);
    }
    let sha256 = hasher.finalize_digest();
    Ok((
        CapturedFile {
            path: task.bundle_path,
            size_bytes: task.size,
            sha256,
        },
        None,
    ))
}

/// Validates a no-follow directory tree's paths and byte sizes without hashing file contents.
///
/// Used when a bundle has already been cryptographically verified in this process
/// and only needs link-hygiene and exact path/size checks before hardlinking into
/// a derived surface layout.
pub(crate) fn verify_tree_structure(
    path: &Path,
    expected_sizes: &BTreeMap<&str, u64>,
) -> Result<()> {
    let root = open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening release bundle {}", path.display()))?;
    let mut walk = WalkState::default();
    let mut seen = BTreeSet::new();
    verify_tree_directory(&root, "", 0, &mut walk, expected_sizes, &mut seen)?;
    if seen.len() != expected_sizes.len() {
        bail!("release bundle file set changed between verification and materialization");
    }
    Ok(())
}

fn verify_tree_directory(
    directory: &OwnedFd,
    relative: &str,
    depth: usize,
    walk: &mut WalkState,
    expected_sizes: &BTreeMap<&str, u64>,
    seen: &mut BTreeSet<String>,
) -> Result<()> {
    if depth > MAX_DEPTH {
        bail!("release bundle exceeds maximum depth of {MAX_DEPTH}");
    }
    for name in directory_entries(directory)? {
        walk.entries = walk
            .entries
            .checked_add(1)
            .ok_or_else(|| anyhow!("release bundle entry count overflow"))?;
        if walk.entries > MAX_ENTRIES {
            bail!("release bundle exceeds maximum entry count of {MAX_ENTRIES}");
        }
        let child = openat(
            directory,
            name.as_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| format!("opening bundle member {name}"))?;
        let child_file = File::from(child.try_clone()?);
        let metadata = child_file.metadata()?;
        let child_path = if relative.is_empty() {
            name
        } else {
            format!("{relative}/{name}")
        };
        if metadata.is_dir() {
            verify_tree_directory(&child, &child_path, depth + 1, walk, expected_sizes, seen)?;
        } else if metadata.is_file() {
            let identity = Identity {
                device: metadata.dev(),
                inode: metadata.ino(),
            };
            if !walk.identities.insert(identity) {
                bail!("bundle aliases one file through multiple paths: {child_path}");
            }
            if child_path == "release-manifest.json" {
                continue;
            }
            let Some(&expected_size) = expected_sizes.get(child_path.as_str()) else {
                bail!("release bundle gained unexpected file {child_path}");
            };
            if metadata.len() != expected_size {
                bail!("release bundle file size changed: {child_path}");
            }
            seen.insert(child_path);
        } else {
            bail!("bundle contains a symlink or special file: {child_path}");
        }
    }
    Ok(())
}

fn directory_entries(directory: &OwnedFd) -> Result<Vec<String>> {
    let fresh = openat(
        directory,
        c".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let mut names = Vec::new();
    for entry in Dir::read_from(&fresh)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .to_str()
            .map_err(|_| anyhow!("bundle path is not UTF-8"))?;
        if name != "." && name != ".." {
            names.push(name.to_owned());
        }
    }
    names.sort();
    Ok(names)
}
