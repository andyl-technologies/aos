//! Descriptor-relative, no-follow capture of an immutable bundle snapshot.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;

use anyhow::{Context as _, Result, anyhow, bail};
use aos_release_format::artifact::BundlePath;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::verify::CapturedFile;
use rustix::fs::{Dir, Mode, OFlags, open, openat};

const MAX_DEPTH: usize = 32;
const MAX_ENTRIES: usize = 65_536;
const MAX_CONTROL_FILE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Identity {
    device: u64,
    inode: u64,
}

impl Identity {
    fn of(file: &File) -> Result<Self> {
        let metadata = file.metadata().context("reading captured file metadata")?;
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }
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
pub struct CapturedBundle {
    /// Exact bounded release-plan document bytes.
    pub plan_bytes: Vec<u8>,
    /// Exact bounded signed release-manifest envelope bytes.
    pub manifest_bytes: Vec<u8>,
    /// Verified identities of all payload members, excluding control documents.
    pub files: Vec<CapturedFile>,
}

/// Captures a release tree without following links or loading large artifacts.
///
/// # Errors
///
/// Returns an error for unsafe or unstable filesystem entries, excessive tree
/// depth or size, missing control documents, or a failed filesystem read.
pub fn bundle(path: &Path) -> Result<CapturedBundle> {
    let root = open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening release bundle {}", path.display()))?;
    let root_file = File::from(root.try_clone()?);
    let root_identity = Identity::of(&root_file)?;

    let mut state = CaptureState::default();
    capture_directory(&root, "", 0, &mut state)?;
    assert_directory_entries(&root, &state.root_entries)?;

    let reopened = open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .context("reopening release bundle root")?;
    if Identity::of(&File::from(reopened))? != root_identity {
        bail!("release bundle root changed during capture");
    }

    let plan_bytes = state
        .control_files
        .remove("release-plan.json")
        .ok_or_else(|| anyhow!("release bundle lacks release-plan.json"))?;
    let manifest_bytes = state
        .control_files
        .remove("release-manifest.json")
        .ok_or_else(|| anyhow!("release bundle lacks release-manifest.json"))?;
    if !state.control_files.is_empty() {
        bail!("unexpected internal control-file capture state");
    }
    state
        .files
        .retain(|file| file.path.as_str() != "release-manifest.json");
    Ok(CapturedBundle {
        plan_bytes,
        manifest_bytes,
        files: state.files,
    })
}

/// Reads one no-follow, single-link regular control file with a strict bound.
///
/// # Errors
///
/// Returns an error for a link, alias, nonregular file, oversized or unstable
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
    if !metadata.is_file() || metadata.nlink() != 1 {
        bail!("{label} must be a single-link regular file");
    }
    let snapshot = FileSnapshot::of(&file)?;
    let bytes =
        read_bounded_control_bytes(&mut file, metadata.len(), MAX_CONTROL_FILE_BYTES, label)?;
    if u64::try_from(bytes.len())? != metadata.len() || FileSnapshot::of(&file)? != snapshot {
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

/// Stages a no-follow payload tree into a new private destination, hardlinking
/// read-only immutable artifacts when the filesystem permits it.
///
/// Writable control files remain single-link copies so strict control-file
/// readers continue to observe `nlink == 1`. Read-only immutable artifacts are
/// hashed, checked for stability, and staged with [`link_or_copy`] to avoid
/// duplicating multi-gigabyte release payloads across work directories.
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
/// exists, or both linking and copying fail.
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
    std::io::copy(&mut reader, &mut writer)
        .with_context(|| format!("copying {} to {}", source.display(), destination.display()))?;
    writer.sync_all()?;
    let readonly_mode = (mode & 0o7777) & !0o222;
    let _ = fs::set_permissions(destination, fs::Permissions::from_mode(readonly_mode));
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

    let (copied, core_digest) = aos_core::Sha256Digest::from_reader_counted(&mut file)?;
    if copied != snapshot.size || FileSnapshot::of(&file)? != snapshot {
        bail!("release payload file changed during capture: {relative}");
    }
    let sha256 = Sha256Digest::parse(&core_digest.to_string())?;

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
    let metadata = File::from(handle.try_clone()?).metadata()?;
    if !metadata.is_file() {
        bail!(
            "release payload source is not a regular file: {}",
            source.display()
        );
    }

    let mut state = CaptureState::default();
    copy_payload_regular(handle, relative, destination, &mut state, true)?;
    state
        .files
        .pop()
        .ok_or_else(|| anyhow!("release payload file capture produced no identity"))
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TreeStageMode {
    CopyAll,
    LinkReadOnlyImmutable,
    LinkSurfaceImmutable,
}

fn is_read_only(mode: u32) -> bool {
    mode & 0o222 == 0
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

fn copy_tree(
    source: &Path,
    destination: &Path,
    reserve_release_controls: bool,
    durable: bool,
    stage_mode: TreeStageMode,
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
    let mut state = CaptureState::default();
    copy_payload_directory(&config, &root, "", 0, &mut state)?;
    let reopened = open(
        source,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    if Identity::of(&File::from(reopened))? != root_identity {
        bail!("release payload root changed during capture");
    }
    Ok(state.files)
}

fn copy_payload_directory(
    config: &TreeCopyConfig<'_>,
    directory: &OwnedFd,
    relative: &str,
    depth: usize,
    state: &mut CaptureState,
) -> Result<()> {
    if depth > MAX_DEPTH {
        bail!("release payload exceeds maximum depth of {MAX_DEPTH}");
    }
    let names = directory_entries(directory)?;
    for name in &names {
        state.entries = state
            .entries
            .checked_add(1)
            .ok_or_else(|| anyhow!("release payload entry count overflow"))?;
        if state.entries > MAX_ENTRIES {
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
            copy_payload_directory(config, &child, &child_path, depth + 1, state)?;
        } else if metadata.is_file() {
            let should_link = match config.stage_mode {
                TreeStageMode::CopyAll => false,
                TreeStageMode::LinkReadOnlyImmutable => is_read_only(metadata.mode()),
                TreeStageMode::LinkSurfaceImmutable => {
                    is_read_only(metadata.mode()) && is_immutable_surface_path(&child_path)
                }
            };
            if should_link {
                stage_immutable_regular(
                    child,
                    &config.source_root.join(&child_path),
                    &child_path,
                    &target,
                    state,
                )?;
            } else {
                copy_payload_regular(child, &child_path, &target, state, config.durable)?;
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
    assert_directory_entries(directory, &names)
}

fn stage_immutable_regular(
    handle: OwnedFd,
    source_path: &Path,
    relative: &str,
    target: &Path,
    state: &mut CaptureState,
) -> Result<()> {
    let mut source = File::from(handle);
    let snapshot = FileSnapshot::of(&source)?;
    if !is_read_only(snapshot.mode) || !state.identities.insert(snapshot.identity) {
        bail!("release payload contains a writable or aliased file: {relative}");
    }
    let mut hasher = aos_core::io::Sha256Writer::sink();
    let copied = std::io::copy(&mut source, &mut hasher)?;
    if copied != snapshot.size || FileSnapshot::of(&source)? != snapshot {
        bail!("release payload file changed during staging: {relative}");
    }
    let sha256 = hasher.finalize_digest();
    link_or_copy(source_path, target)?;

    let after = FileSnapshot::of(&source)?;
    if after.identity != snapshot.identity
        || after.size != snapshot.size
        || after.modified_seconds != snapshot.modified_seconds
        || after.modified_nanoseconds != snapshot.modified_nanoseconds
    {
        bail!("release payload file changed during hardlink staging: {relative}");
    }
    state.files.push(CapturedFile {
        path: BundlePath::parse(relative)?,
        size_bytes: snapshot.size,
        sha256,
    });
    Ok(())
}

fn copy_payload_regular(
    handle: OwnedFd,
    relative: &str,
    target: &Path,
    state: &mut CaptureState,
    durable: bool,
) -> Result<()> {
    let mut source = File::from(handle);
    let snapshot = FileSnapshot::of(&source)?;
    if (snapshot.links != 1 && !is_read_only(snapshot.mode))
        || !state.identities.insert(snapshot.identity)
    {
        bail!("release payload contains a linked or aliased file: {relative}");
    }
    let mut destination = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(target)?;
    let mut hasher = aos_core::io::Sha256Writer::new(&mut destination);
    let copied = std::io::copy(&mut source, &mut hasher)?;
    let sha256 = hasher.finalize_digest();
    if durable {
        destination.sync_all()?;
    }
    if copied != snapshot.size || FileSnapshot::of(&source)? != snapshot {
        bail!("release payload file changed during copy: {relative}");
    }
    state.files.push(CapturedFile {
        path: BundlePath::parse(relative)?,
        size_bytes: snapshot.size,
        sha256,
    });
    Ok(())
}

#[derive(Default)]
struct CaptureState {
    entries: usize,
    identities: BTreeSet<Identity>,
    files: Vec<CapturedFile>,
    control_files: BTreeMap<String, Vec<u8>>,
    root_entries: Vec<String>,
}

fn capture_directory(
    directory: &OwnedFd,
    relative: &str,
    depth: usize,
    state: &mut CaptureState,
) -> Result<()> {
    if depth > MAX_DEPTH {
        bail!("release bundle exceeds maximum depth of {MAX_DEPTH}");
    }
    let names = directory_entries(directory)?;
    if relative.is_empty() {
        state.root_entries.clone_from(&names);
    }
    for name in &names {
        state.entries = state
            .entries
            .checked_add(1)
            .ok_or_else(|| anyhow!("release bundle entry count overflow"))?;
        if state.entries > MAX_ENTRIES {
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
        let child_identity = Identity::of(&child_file)?;
        let child_path = if relative.is_empty() {
            name.clone()
        } else {
            format!("{relative}/{name}")
        };
        if metadata.is_dir() {
            capture_directory(&child, &child_path, depth + 1, state)?;
        } else if metadata.is_file() {
            capture_regular(child, &child_path, state)?;
        } else {
            bail!("bundle contains a symlink or special file: {child_path}");
        }
        let reopened = openat(
            directory,
            name.as_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| format!("reopening bundle member {child_path}"))?;
        if Identity::of(&File::from(reopened))? != child_identity {
            bail!("bundle member changed during capture: {child_path}");
        }
    }
    assert_directory_entries(directory, &names)
}

fn capture_regular(handle: OwnedFd, relative: &str, state: &mut CaptureState) -> Result<()> {
    let mut file = File::from(handle);
    let metadata = file.metadata()?;
    let is_control = matches!(relative, "release-plan.json" | "release-manifest.json");
    if metadata.nlink() != 1 && (is_control || !is_read_only(metadata.mode())) {
        bail!("bundle regular file must have one link: {relative}");
    }
    let snapshot = FileSnapshot::of(&file)?;
    if !state.identities.insert(snapshot.identity) {
        bail!("bundle aliases one file through multiple paths: {relative}");
    }
    if is_control && snapshot.size > MAX_CONTROL_FILE_BYTES {
        bail!("release control file exceeds {MAX_CONTROL_FILE_BYTES} bytes");
    }

    let mut hasher = aos_core::io::Sha256Writer::sink();
    let copied = std::io::copy(&mut file, &mut hasher)?;
    if copied != snapshot.size || FileSnapshot::of(&file)? != snapshot {
        bail!("bundle file changed during capture: {relative}");
    }
    let sha256 = hasher.finalize_digest();
    if is_control {
        let mut control = file.try_clone()?;
        use std::io::Seek as _;
        control.rewind()?;
        let bytes = read_bounded_control_bytes(
            &mut control,
            snapshot.size,
            MAX_CONTROL_FILE_BYTES,
            "release control file",
        )?;
        if u64::try_from(bytes.len())? != snapshot.size || FileSnapshot::of(&control)? != snapshot {
            bail!("release control file changed during capture: {relative}");
        }
        if Sha256Digest::of_bytes(&bytes) != sha256 {
            bail!("release control file bytes changed during capture: {relative}");
        }
        state.control_files.insert(relative.to_owned(), bytes);
    }
    state.files.push(CapturedFile {
        path: BundlePath::parse(relative)?,
        size_bytes: snapshot.size,
        sha256,
    });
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

fn assert_directory_entries(directory: &OwnedFd, expected: &[String]) -> Result<()> {
    if directory_entries(directory)? != expected {
        bail!("release bundle directory changed during capture");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;

    use tempfile::tempdir;

    use super::{bundle, copy_surface_tree, stage_payload_tree};

    fn control_files(root: &Path) -> Result<()> {
        fs::write(root.join("release-plan.json"), b"{}")?;
        fs::write(root.join("release-manifest.json"), b"{}")?;
        Ok(())
    }

    use std::path::Path;

    use anyhow::Result;

    #[test]
    fn capture_streams_payload_identities_and_control_bytes() -> Result<()> {
        let temporary = tempdir()?;
        control_files(temporary.path())?;
        fs::create_dir(temporary.path().join("packages"))?;
        fs::write(temporary.path().join("packages/example.nar"), b"nar")?;

        let captured = bundle(temporary.path())?;
        assert_eq!(captured.plan_bytes, b"{}");
        assert_eq!(captured.manifest_bytes, b"{}");
        assert_eq!(captured.files.len(), 2);
        assert!(
            captured
                .files
                .iter()
                .all(|file| file.path.as_str() != "release-manifest.json")
        );
        Ok(())
    }

    #[test]
    fn capture_rejects_links() -> Result<()> {
        let temporary = tempdir()?;
        control_files(temporary.path())?;
        symlink("release-plan.json", temporary.path().join("alias"))?;
        assert!(bundle(temporary.path()).is_err());

        fs::remove_file(temporary.path().join("alias"))?;
        fs::hard_link(
            temporary.path().join("release-plan.json"),
            temporary.path().join("alias"),
        )?;
        assert!(bundle(temporary.path()).is_err());
        Ok(())
    }

    #[test]
    fn payload_copy_recreates_exact_regular_file_closure() -> Result<()> {
        let source = tempdir()?;
        let parent = tempdir()?;
        fs::create_dir(source.path().join("nested"))?;
        fs::write(source.path().join("nested/artifact"), b"payload")?;

        let destination = parent.path().join("bundle");
        let files = stage_payload_tree(source.path(), &destination)?;

        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path.as_str(), "nested/artifact");
        assert_eq!(fs::read(destination.join("nested/artifact"))?, b"payload");
        Ok(())
    }

    #[test]
    fn payload_copy_rejects_reserved_controls_and_links() -> Result<()> {
        let source = tempdir()?;
        let parent = tempdir()?;
        fs::write(source.path().join("release-manifest.json"), b"{}")?;
        assert!(stage_payload_tree(source.path(), &parent.path().join("reserved")).is_err());

        fs::remove_file(source.path().join("release-manifest.json"))?;
        fs::write(source.path().join("artifact"), b"payload")?;
        symlink("artifact", source.path().join("alias"))?;
        assert!(stage_payload_tree(source.path(), &parent.path().join("linked")).is_err());
        Ok(())
    }

    #[test]
    fn surface_copy_accepts_controls_but_still_rejects_links() -> Result<()> {
        let source = tempdir()?;
        let parent = tempdir()?;
        fs::write(source.path().join("release-manifest.json"), b"{}")?;

        let copied = parent.path().join("copied");
        copy_surface_tree(source.path(), &copied)?;
        assert_eq!(fs::read(copied.join("release-manifest.json"))?, b"{}");

        fs::write(source.path().join("artifact"), b"payload")?;
        symlink("artifact", source.path().join("alias"))?;
        assert!(copy_surface_tree(source.path(), &parent.path().join("linked")).is_err());
        Ok(())
    }

    #[test]
    fn link_or_copy_shares_read_only_inodes_and_never_clobbers() -> Result<()> {
        use std::os::unix::fs::MetadataExt as _;

        let root = tempdir()?;
        let source = root.path().join("artifact.nar.zst");
        fs::write(&source, b"immutable-payload")?;
        let dest = root.path().join("staged.nar.zst");

        super::link_or_copy(&source, &dest)?;
        let src_meta = fs::metadata(&source)?;
        let dst_meta = fs::metadata(&dest)?;
        assert_eq!(src_meta.ino(), dst_meta.ino());
        assert_eq!(src_meta.dev(), dst_meta.dev());
        assert_eq!(src_meta.nlink(), 2);
        assert!(super::is_read_only(dst_meta.mode()));

        // Existing destination is never overwritten.
        assert!(super::link_or_copy(&source, &dest).is_err());
        Ok(())
    }

    #[test]
    fn stage_payload_tree_hardlinks_read_only_artifacts_and_copies_controls() -> Result<()> {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let root = tempdir()?;
        let source = root.path().join("payload");
        fs::create_dir_all(source.join("packages"))?;
        fs::create_dir_all(source.join("evidence"))?;
        let nar = source.join("packages/pkg.nar.zst");
        fs::write(&nar, b"nar-bytes")?;
        fs::set_permissions(&nar, fs::Permissions::from_mode(0o444))?;
        let evidence = source.join("evidence/build-report.json");
        fs::write(&evidence, b"{\"ok\":true}")?;

        let bundle_dir = root.path().join("bundle");
        let staged = super::stage_payload_tree(&source, &bundle_dir)?;
        assert_eq!(staged.len(), 2);

        // Read-only NAR shares the same inode across payload and bundle.
        assert_eq!(
            fs::metadata(&nar)?.ino(),
            fs::metadata(bundle_dir.join("packages/pkg.nar.zst"))?.ino()
        );
        // Writable control JSON remains a single-link copy so control_file accepts it.
        assert_eq!(
            fs::metadata(bundle_dir.join("evidence/build-report.json"))?.nlink(),
            1
        );
        assert!(
            super::control_file(&bundle_dir.join("evidence/build-report.json"), "evidence").is_ok()
        );

        // Adding bundle controls makes capture::bundle accept the read-only hardlinked NAR.
        control_files(&bundle_dir)?;
        let captured = bundle(&bundle_dir)?;
        assert_eq!(captured.files.len(), 3);

        // An intra-tree alias to the same read-only NAR is still rejected.
        fs::hard_link(
            bundle_dir.join("packages/pkg.nar.zst"),
            bundle_dir.join("packages/dup.nar.zst"),
        )?;
        assert!(bundle(&bundle_dir).is_err());
        Ok(())
    }

    #[test]
    fn capture_rejects_oversized_control_file() -> Result<()> {
        let temporary = tempdir()?;
        control_files(temporary.path())?;
        let oversized_plan = fs::OpenOptions::new()
            .write(true)
            .open(temporary.path().join("release-plan.json"))?;
        oversized_plan.set_len(super::MAX_CONTROL_FILE_BYTES + 1)?;

        let err = bundle(temporary.path())
            .err()
            .ok_or_else(|| anyhow::anyhow!("expected oversized control file error"))?;
        assert!(
            err.to_string().contains("exceeds"),
            "unexpected error for oversized control file: {err:#}"
        );

        let err = super::control_file(&temporary.path().join("release-plan.json"), "plan")
            .err()
            .ok_or_else(|| anyhow::anyhow!("expected control_file to reject oversized file"))?;
        assert!(
            err.to_string().contains("exceeds"),
            "unexpected error from control_file: {err:#}"
        );

        // Even when metadata reports a size within limit, a reader that yields
        // more than max_bytes is capped and rejected cleanly.
        let mut growing = std::io::Cursor::new(vec![b'x'; 17]);
        let err = super::read_bounded_control_bytes(&mut growing, 8, 16, "control")
            .err()
            .ok_or_else(|| anyhow::anyhow!("expected bounded reader overflow error"))?;
        assert!(
            err.to_string().contains("exceeds 16 bytes"),
            "unexpected error from bounded reader: {err:#}"
        );

        let mut exact = std::io::Cursor::new(vec![b'y'; 16]);
        let bytes = super::read_bounded_control_bytes(&mut exact, 16, 16, "control")?;
        assert_eq!(bytes.len(), 16);
        Ok(())
    }
}
