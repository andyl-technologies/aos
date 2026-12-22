//! No-follow directory-tree staging, hardlinking, and payload-file copying.

use std::fs::{self, File};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow, bail};
use aos_release_format::artifact::BundlePath;
use aos_release_format::verify::CapturedFile;
use rustix::fs::{Mode, OFlags, open, openat};

use super::pool::{
    HASH_BUFFER_BYTES, PushOutcome, TaskSender, copy_buffered, default_worker_count,
    run_bounded_pool,
};
use super::{
    FileSnapshot, Identity, MAX_DEPTH, MAX_ENTRIES, WalkState, assert_directory_entries,
    directory_entries, is_read_only,
};

/// Stages a no-follow payload tree into a new private destination, hardlinking
/// read-only immutable artifacts when the filesystem permits it.
///
/// Writable control files remain single-link copies so strict control-file
/// readers continue to observe `nlink == 1`. Read-only immutable artifacts are
/// hashed, checked for stability, and staged with [`link_or_copy`] across a
/// bounded worker pool to avoid duplicating multi-gigabyte release payloads
/// across work directories. Returned identities are sorted by canonical
/// relative path.
///
/// # Errors
///
/// Returns an error for symlinks, writable multi-link files, intra-tree
/// aliases, special files, unstable input, reserved control paths, excessive
/// depth/count, or destination collisions.
pub fn stage_payload_tree(source: &Path, destination: &Path) -> Result<Vec<CapturedFile>> {
    copy_tree(
        source,
        destination,
        true,
        true,
        TreeStageMode::LinkReadOnlyImmutable,
    )
}

/// Hardlinks an immutable regular file into `destination`, falling back to a
/// synced copy when cross-device links or filesystem limits prevent linking.
///
/// The source is stripped of write permission bits before linking so shared
/// inodes remain immutable. Never follows symlinks or replaces an existing
/// destination.
///
/// # Errors
///
/// Returns an error when `source` is not a regular file, `destination` already
/// exists, or linking, copying, or marking the copied destination read-only
/// fails.
pub fn link_or_copy(source: &Path, destination: &Path) -> Result<()> {
    let source_meta = fs::symlink_metadata(source)
        .with_context(|| format!("inspecting immutable artifact {}", source.display()))?;
    if !source_meta.file_type().is_file() {
        bail!(
            "immutable artifact source is not a regular file: {}",
            source.display()
        );
    }
    if destination.symlink_metadata().is_ok() {
        bail!(
            "immutable artifact destination already exists: {}",
            destination.display()
        );
    }

    let mut can_hard_link = true;
    let mode = source_meta.mode();
    if !is_read_only(mode) {
        let readonly_mode = (mode & 0o7777) & !0o222;
        if fs::set_permissions(source, fs::Permissions::from_mode(readonly_mode)).is_err() {
            // Do not share a writable inode if we cannot strip write bits.
            can_hard_link = false;
        }
    }

    if can_hard_link {
        match fs::hard_link(source, destination) {
            Ok(()) => return Ok(()),
            Err(error) if is_link_fallback_error(&error) => {}
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "hardlinking {} to {}",
                        source.display(),
                        destination.display()
                    )
                });
            }
        }
    }

    let handle = open(
        source,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening immutable artifact {}", source.display()))?;
    let mut reader = File::from(handle);
    let mut writer = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)
        .with_context(|| format!("creating immutable artifact {}", destination.display()))?;
    let mut buffer = vec![0_u8; HASH_BUFFER_BYTES];
    copy_buffered(&mut reader, &mut writer, &mut buffer)
        .with_context(|| format!("copying {} to {}", source.display(), destination.display()))?;
    writer.sync_all()?;
    let readonly_mode = (mode & 0o7777) & !0o222;
    writer
        .set_permissions(fs::Permissions::from_mode(readonly_mode))
        .with_context(|| {
            format!(
                "marking copied immutable artifact read-only: {}",
                destination.display()
            )
        })?;
    Ok(())
}

/// Stages one no-follow immutable payload file into `destination`, hardlinking
/// when possible and falling back to a synced copy on `EXDEV` or unsupported
/// filesystems.
///
/// The source is held open while hashed and checked for stability before
/// staging, and read-only permissions are enforced on shared inodes.
///
/// # Errors
///
/// Returns an error for a symlink, writable multi-link file, special or
/// unstable source file, existing destination, invalid bundle path, or
/// filesystem failure.
pub fn link_or_copy_payload_file(
    source: &Path,
    destination: &Path,
    relative: &str,
) -> Result<CapturedFile> {
    let mut file = aos_fs::open_regular_nofollow(source, false)
        .with_context(|| format!("opening release payload file {}", source.display()))?;
    let snapshot = FileSnapshot::of(&file)?;
    if snapshot.links != 1 && !is_read_only(snapshot.mode) {
        bail!("release payload contains a writable linked file: {relative}");
    }

    let mut buffer = vec![0_u8; HASH_BUFFER_BYTES];
    let mut hasher = aos_core::io::Sha256Writer::sink();
    let copied = copy_buffered(&mut file, &mut hasher, &mut buffer)?;
    if copied != snapshot.size || FileSnapshot::of(&file)? != snapshot {
        bail!("release payload file changed during capture: {relative}");
    }
    let sha256 = hasher.finalize_digest();

    link_or_copy(source, destination)?;

    let after = FileSnapshot::of(&file)?;
    if after.identity != snapshot.identity
        || after.size != snapshot.size
        || after.modified_seconds != snapshot.modified_seconds
        || after.modified_nanoseconds != snapshot.modified_nanoseconds
    {
        bail!("release payload file changed during staging: {relative}");
    }

    Ok(CapturedFile {
        path: BundlePath::parse(relative)?,
        size_bytes: snapshot.size,
        sha256,
    })
}

/// Copies one no-follow, single-link payload file into a new destination.
///
/// The source remains open while its bytes and metadata are checked. The
/// caller supplies the final bundle-relative path so the returned identity can
/// be inserted directly into a manifest record.
///
/// # Errors
///
/// Returns an error for a link, special or unstable source file, an existing
/// destination, an invalid bundle path, or a copy or synchronization failure.
pub fn copy_payload_file(
    source: &Path,
    destination: &Path,
    relative: &str,
) -> Result<CapturedFile> {
    let handle = open(
        source,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening release payload file {}", source.display()))?;
    let file = File::from(handle);
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        bail!(
            "release payload source is not a regular file: {}",
            source.display()
        );
    }

    let snapshot = FileSnapshot::of(&file)?;
    if snapshot.links != 1 && !is_read_only(snapshot.mode) {
        bail!("release payload contains a linked or aliased file: {relative}");
    }
    let bundle_path = BundlePath::parse(relative)?;
    let mut buffer = vec![0_u8; HASH_BUFFER_BYTES];
    copy_payload_regular_file(
        file,
        snapshot,
        bundle_path,
        relative,
        destination,
        true,
        &mut buffer,
    )
}

/// Copies a publication surface without following links or accepting aliases.
///
/// # Errors
///
/// Returns an error for links, aliases, special files, unstable input,
/// excessive depth/count, or destination collisions.
pub fn copy_surface_tree(source: &Path, destination: &Path) -> Result<Vec<CapturedFile>> {
    copy_tree(source, destination, false, true, TreeStageMode::CopyAll)
}

/// Stages a publication surface into a new destination, hardlinking read-only
/// immutable binary artifacts while keeping mutable/control files single-link copies.
///
/// # Errors
///
/// Returns an error for symlinks, writable multi-link files, intra-tree
/// aliases, special files, unstable input, excessive depth/count, or
/// destination collisions.
pub fn stage_surface_tree(source: &Path, destination: &Path) -> Result<Vec<CapturedFile>> {
    copy_tree(
        source,
        destination,
        false,
        true,
        TreeStageMode::LinkSurfaceImmutable,
    )
}

/// Copies a publication surface into a process-lifetime snapshot.
///
/// Temporary staging snapshots are consumed before this process returns, so
/// forcing every object to stable storage adds no crash-recovery guarantee.
/// The copy still hashes and revalidates every open source file.
///
/// # Errors
///
/// Returns an error for links, aliases, special files, unstable input,
/// excessive depth/count, or destination collisions.
pub fn copy_ephemeral_surface_tree(source: &Path, destination: &Path) -> Result<Vec<CapturedFile>> {
    copy_tree(source, destination, false, false, TreeStageMode::CopyAll)
}

/// Stages a publication surface into a process-lifetime snapshot, hardlinking
/// read-only immutable artifacts when on the same filesystem while copying
/// mutable/control files without fsync.
///
/// Every file is still hashed and revalidated from its pinned open descriptor
/// before staging, so source mutation during capture fails closed.
///
/// # Errors
///
/// Returns an error for symlinks, writable multi-link files, intra-tree
/// aliases, special files, unstable input, excessive depth/count, or
/// destination collisions.
pub fn stage_ephemeral_surface_tree(
    source: &Path,
    destination: &Path,
) -> Result<Vec<CapturedFile>> {
    stage_ephemeral_surface_tree_with_workers(source, destination, default_worker_count())
}

pub(crate) fn stage_ephemeral_surface_tree_with_workers(
    source: &Path,
    destination: &Path,
    workers: usize,
) -> Result<Vec<CapturedFile>> {
    copy_tree_with_workers(
        source,
        destination,
        false,
        false,
        TreeStageMode::LinkSurfaceImmutable,
        workers,
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TreeStageMode {
    CopyAll,
    LinkReadOnlyImmutable,
    LinkSurfaceImmutable,
}

fn is_link_fallback_error(error: &std::io::Error) -> bool {
    use std::io::ErrorKind;

    if matches!(
        error.kind(),
        ErrorKind::CrossesDevices | ErrorKind::PermissionDenied | ErrorKind::Unsupported
    ) {
        return true;
    }
    matches!(
        error.raw_os_error(),
        Some(code)
            if code == rustix::io::Errno::XDEV.raw_os_error()
                || code == rustix::io::Errno::PERM.raw_os_error()
                || code == rustix::io::Errno::ACCESS.raw_os_error()
                || code == rustix::io::Errno::NOSYS.raw_os_error()
                || code == rustix::io::Errno::OPNOTSUPP.raw_os_error()
                || code == rustix::io::Errno::MLINK.raw_os_error()
                || code == rustix::io::Errno::ROFS.raw_os_error()
    )
}

fn is_immutable_surface_path(relative: &str) -> bool {
    if relative.starts_with("tuf/")
        || matches!(
            relative,
            "HEAD" | "info/refs" | "nix-cache-info" | ".aos-surface"
        )
        || relative.ends_with(".narinfo")
        || relative.ends_with(".json")
    {
        return false;
    }
    true
}

struct TreeCopyConfig<'a> {
    source_root: &'a Path,
    destination: &'a Path,
    reserve_release_controls: bool,
    durable: bool,
    stage_mode: TreeStageMode,
}

enum TreeFileTask {
    StageImmutable {
        source: File,
        source_path: PathBuf,
        bundle_path: BundlePath,
        relative: String,
        target: PathBuf,
        snapshot: FileSnapshot,
    },
    CopyRegular {
        source: File,
        bundle_path: BundlePath,
        relative: String,
        target: PathBuf,
        snapshot: FileSnapshot,
        durable: bool,
    },
}

fn copy_tree(
    source: &Path,
    destination: &Path,
    reserve_release_controls: bool,
    durable: bool,
    stage_mode: TreeStageMode,
) -> Result<Vec<CapturedFile>> {
    copy_tree_with_workers(
        source,
        destination,
        reserve_release_controls,
        durable,
        stage_mode,
        default_worker_count(),
    )
}

#[cfg(test)]
pub(super) fn stage_payload_tree_with_workers(
    source: &Path,
    destination: &Path,
    workers: usize,
) -> Result<Vec<CapturedFile>> {
    copy_tree_with_workers(
        source,
        destination,
        true,
        true,
        TreeStageMode::LinkReadOnlyImmutable,
        workers,
    )
}

fn copy_tree_with_workers(
    source: &Path,
    destination: &Path,
    reserve_release_controls: bool,
    durable: bool,
    stage_mode: TreeStageMode,
    workers: usize,
) -> Result<Vec<CapturedFile>> {
    let root = open(
        source,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening release payload tree {}", source.display()))?;
    let root_identity = Identity::of(&File::from(root.try_clone()?))?;
    fs::create_dir(destination).with_context(|| {
        format!(
            "creating release payload destination {}",
            destination.display()
        )
    })?;

    let config = TreeCopyConfig {
        source_root: source,
        destination,
        reserve_release_controls,
        durable,
        stage_mode,
    };
    let mut walk = WalkState::default();
    let mut files = run_bounded_pool(
        workers,
        |sender| {
            let _ = copy_payload_directory(&config, &root, "", 0, &mut walk, sender)?;
            Ok(())
        },
        process_tree_file,
    )?;

    let reopened = open(
        source,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    if Identity::of(&File::from(reopened))? != root_identity {
        bail!("release payload root changed during capture");
    }
    files.sort_by(|left, right| left.path.as_str().cmp(right.path.as_str()));
    Ok(files)
}

fn copy_payload_directory(
    config: &TreeCopyConfig<'_>,
    directory: &OwnedFd,
    relative: &str,
    depth: usize,
    walk: &mut WalkState,
    sender: &TaskSender<'_, TreeFileTask, CapturedFile>,
) -> Result<bool> {
    if depth > MAX_DEPTH {
        bail!("release payload exceeds maximum depth of {MAX_DEPTH}");
    }
    let names = directory_entries(directory)?;
    for name in &names {
        walk.entries = walk
            .entries
            .checked_add(1)
            .ok_or_else(|| anyhow!("release payload entry count overflow"))?;
        if walk.entries > MAX_ENTRIES {
            bail!("release payload exceeds maximum entry count of {MAX_ENTRIES}");
        }
        let child = openat(
            directory,
            name.as_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let child_file = File::from(child.try_clone()?);
        let metadata = child_file.metadata()?;
        let identity = Identity::of(&child_file)?;
        let child_path = if relative.is_empty() {
            name.clone()
        } else {
            format!("{relative}/{name}")
        };
        if config.reserve_release_controls
            && matches!(
                child_path.as_str(),
                "release-plan.json" | "release-manifest.json"
            )
        {
            bail!("release payload uses reserved control path {child_path}");
        }
        let target = config.destination.join(&child_path);
        if metadata.is_dir() {
            fs::create_dir(&target)?;
            if !copy_payload_directory(config, &child, &child_path, depth + 1, walk, sender)? {
                return Ok(false);
            }
        } else if metadata.is_file() {
            let task = prepare_tree_file(config, child, &child_path, target, walk)?;
            if sender.push(task)? == PushOutcome::Aborted {
                return Ok(false);
            }
        } else {
            bail!("release payload contains a symlink or special file: {child_path}");
        }
        let reopened = openat(
            directory,
            name.as_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        if Identity::of(&File::from(reopened))? != identity {
            bail!("release payload member changed during capture: {child_path}");
        }
    }
    assert_directory_entries(directory, &names)?;
    Ok(true)
}

fn prepare_tree_file(
    config: &TreeCopyConfig<'_>,
    handle: OwnedFd,
    relative: &str,
    target: PathBuf,
    walk: &mut WalkState,
) -> Result<TreeFileTask> {
    let source = File::from(handle);
    let snapshot = FileSnapshot::of(&source)?;
    let should_link = match config.stage_mode {
        TreeStageMode::CopyAll => false,
        TreeStageMode::LinkReadOnlyImmutable => is_read_only(snapshot.mode),
        TreeStageMode::LinkSurfaceImmutable => {
            is_read_only(snapshot.mode) && is_immutable_surface_path(relative)
        }
    };
    let bundle_path = BundlePath::parse(relative)?;

    if should_link {
        if !is_read_only(snapshot.mode) || !walk.identities.insert(snapshot.identity) {
            bail!("release payload contains a writable or aliased file: {relative}");
        }
        Ok(TreeFileTask::StageImmutable {
            source,
            source_path: config.source_root.join(relative),
            bundle_path,
            relative: relative.to_owned(),
            target,
            snapshot,
        })
    } else {
        if (snapshot.links != 1 && !is_read_only(snapshot.mode))
            || !walk.identities.insert(snapshot.identity)
        {
            bail!("release payload contains a linked or aliased file: {relative}");
        }
        Ok(TreeFileTask::CopyRegular {
            source,
            bundle_path,
            relative: relative.to_owned(),
            target,
            snapshot,
            durable: config.durable,
        })
    }
}

fn process_tree_file(task: TreeFileTask, buffer: &mut [u8]) -> Result<CapturedFile> {
    match task {
        TreeFileTask::StageImmutable {
            mut source,
            source_path,
            bundle_path,
            relative,
            target,
            snapshot,
        } => {
            let mut hasher = aos_core::io::Sha256Writer::sink();
            let copied = copy_buffered(&mut source, &mut hasher, buffer)?;
            if copied != snapshot.size || FileSnapshot::of(&source)? != snapshot {
                bail!("release payload file changed during staging: {relative}");
            }
            let sha256 = hasher.finalize_digest();
            link_or_copy(&source_path, &target)?;

            let after = FileSnapshot::of(&source)?;
            if after.identity != snapshot.identity
                || after.size != snapshot.size
                || after.modified_seconds != snapshot.modified_seconds
                || after.modified_nanoseconds != snapshot.modified_nanoseconds
            {
                bail!("release payload file changed during hardlink staging: {relative}");
            }
            Ok(CapturedFile {
                path: bundle_path,
                size_bytes: snapshot.size,
                sha256,
            })
        }
        TreeFileTask::CopyRegular {
            source,
            bundle_path,
            relative,
            target,
            snapshot,
            durable,
        } => copy_payload_regular_file(
            source,
            snapshot,
            bundle_path,
            &relative,
            &target,
            durable,
            buffer,
        ),
    }
}

fn copy_payload_regular_file(
    mut source: File,
    snapshot: FileSnapshot,
    bundle_path: BundlePath,
    relative: &str,
    target: &Path,
    durable: bool,
    buffer: &mut [u8],
) -> Result<CapturedFile> {
    let mut destination = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(target)?;
    let mut hasher = aos_core::io::Sha256Writer::new(&mut destination);
    let copied = copy_buffered(&mut source, &mut hasher, buffer)?;
    let sha256 = hasher.finalize_digest();
    if durable {
        destination.sync_all()?;
    }
    if copied != snapshot.size || FileSnapshot::of(&source)? != snapshot {
        bail!("release payload file changed during copy: {relative}");
    }
    Ok(CapturedFile {
        path: bundle_path,
        size_bytes: snapshot.size,
        sha256,
    })
}
