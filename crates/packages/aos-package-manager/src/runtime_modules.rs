//! Secure discovery and immutable snapshotting of runtime operator modules.
//!
//! Mutable files are traversed descriptor-relatively and opened with
//! `O_NOFOLLOW`; bytes are copied from the validated descriptors into a
//! private staging directory before the tree is admitted to the Nix store.

use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use aos_platform_metadata::bundle::{
    BUNDLE_FILE, MAX_BUNDLE_BYTES, SOURCE_DIR as BUNDLE_SOURCE_DIR,
};
use rustix::fs::{self, Dir, FileType, Mode, OFlags};

pub(crate) const MAX_DEPTH: usize = 16;
pub(crate) const MAX_FILES: usize = 256;
pub(crate) const MAX_FILE_BYTES: u64 = 1024 * 1024;
pub(crate) const MAX_TOTAL_BYTES: u64 = 8 * 1024 * 1024;

// Materialized `aos.config-bundle/v1` trees place bundle sources under top-level
// `source/`, adding one directory level above the bundle format's own 32-component
// path limit and 1024-file / 8 MiB decoded-source caps.
const BUNDLE_HOST_ENTRYPOINT: &str = "host.nix";
const BUNDLE_MAX_DEPTH: usize = 33;
const BUNDLE_MAX_FILES: usize = 1024;
const BUNDLE_MAX_SOURCE_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CopyMode {
    Regular,
    BundleRoot,
    BundleSource,
}

/// One immutable snapshot ready to be passed to both evaluator projections.
#[derive(Debug, Clone)]
pub struct RuntimeModuleSnapshot {
    /// Recursive source-tree store path.
    pub store_path: PathBuf,
    /// Canonical NAR hash of [`Self::store_path`].
    pub nar_hash: String,
    /// Sorted direct entrypoint paths beneath [`Self::store_path`].
    pub entrypoints: Vec<PathBuf>,
    _temporary_roots: std::sync::Arc<aos_deployment::store::temp_roots::TemporaryRoots>,
}

impl PartialEq for RuntimeModuleSnapshot {
    fn eq(&self, other: &Self) -> bool {
        self.store_path == other.store_path
            && self.nar_hash == other.nar_hash
            && self.entrypoints == other.entrypoints
    }
}

impl Eq for RuntimeModuleSnapshot {}

/// Lists discoverable Dendritic entrypoints in a mutable worktree.
///
/// Materialized `aos.config-bundle/v1` trees retain `config-bundle.json`,
/// `host.nix`, and `source/**`, while exposing only `host.nix` (plus any valid
/// non-underscore `.nix` siblings outside `source/`) as top-level entrypoints.
///
/// This is an operator-status helper only. [`snapshot`] repeats discovery from
/// opened descriptors and is the sole authority used for evaluation.
///
/// # Errors
///
/// Returns an error when the tree cannot be read, contains a symlink, special
/// object, unsafe name, or disallowed non-Nix regular file, or contains an
/// invalid or mismatched configuration bundle.
pub fn list_entrypoints(source: &Path) -> Result<Vec<PathBuf>> {
    let has_bundle = has_top_level_bundle_file(source)?;
    let mode = if has_bundle {
        CopyMode::BundleRoot
    } else {
        CopyMode::Regular
    };
    let mut result = Vec::new();
    list_directory(source, Path::new(""), 0, mode, &mut result)?;
    if has_bundle {
        verify_materialized_bundle(source)?;
    }
    result.sort();
    Ok(result)
}

/// Returns copy bounds matching `source` for private worktree staging.
pub(crate) fn copy_tree_options(source: &Path) -> aos_fs::tree::CopyTreeOptions {
    let has_bundle = matches!(has_top_level_bundle_file(source), Ok(true));
    if has_bundle {
        aos_fs::tree::CopyTreeOptions::new()
            .max_depth(BUNDLE_MAX_DEPTH)
            .max_files(BUNDLE_MAX_FILES + MAX_FILES + 2)
            .max_bytes(MAX_BUNDLE_BYTES + BUNDLE_MAX_SOURCE_BYTES + MAX_TOTAL_BYTES)
            .max_file_bytes(MAX_BUNDLE_BYTES)
    } else {
        aos_fs::tree::CopyTreeOptions::new()
            .max_depth(MAX_DEPTH)
            .max_files(MAX_FILES)
            .max_bytes(MAX_TOTAL_BYTES)
            .max_file_bytes(MAX_FILE_BYTES)
    }
}

fn has_top_level_bundle_file(source: &Path) -> Result<bool> {
    let path = source.join(BUNDLE_FILE);
    match std::fs::symlink_metadata(&path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                bail!("runtime module tree contains symlink {BUNDLE_FILE}");
            }
            if !metadata.file_type().is_file() {
                bail!("materialized configuration bundle {BUNDLE_FILE} must be a regular file");
            }
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => {
            Err(error).with_context(|| format!("inspecting runtime module file {}", path.display()))
        }
    }
}

fn list_directory(
    source: &Path,
    relative: &Path,
    depth: usize,
    mode: CopyMode,
    result: &mut Vec<PathBuf>,
) -> Result<()> {
    let max_depth = if mode == CopyMode::BundleSource {
        BUNDLE_MAX_DEPTH
    } else {
        MAX_DEPTH
    };
    if depth > max_depth {
        bail!("runtime module tree exceeds maximum depth {max_depth}");
    }
    let mut entries = std::fs::read_dir(source)
        .with_context(|| format!("reading runtime module directory {}", source.display()))?
        .collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let name = entry.file_name();
        let name_text = name.to_str().context("runtime module name is not UTF-8")?;
        if !valid_component_name(name_text) {
            bail!("invalid runtime module path component {name_text:?}");
        }
        let file_type = entry.file_type()?;
        let child_relative = relative.join(&name);
        if file_type.is_symlink() {
            bail!(
                "runtime module tree contains symlink {}",
                child_relative.display()
            );
        }
        if file_type.is_dir() {
            if mode == CopyMode::BundleRoot && name_text == BUNDLE_FILE {
                bail!("materialized configuration bundle {BUNDLE_FILE} must be a regular file");
            }
            let child_mode = match mode {
                CopyMode::BundleRoot if name_text == BUNDLE_SOURCE_DIR => CopyMode::BundleSource,
                CopyMode::BundleSource => CopyMode::BundleSource,
                _ => CopyMode::Regular,
            };
            list_directory(
                &entry.path(),
                &child_relative,
                depth + 1,
                child_mode,
                result,
            )?;
        } else if file_type.is_file() {
            if mode == CopyMode::BundleRoot && name_text == BUNDLE_SOURCE_DIR {
                bail!("materialized configuration bundle {BUNDLE_SOURCE_DIR} must be a directory");
            }
            let is_bundle_manifest = mode == CopyMode::BundleRoot && name_text == BUNDLE_FILE;
            let in_bundle_source = mode == CopyMode::BundleSource;
            if is_bundle_manifest || in_bundle_source {
                continue;
            }
            if !name_text.ends_with(".nix") {
                bail!(
                    "runtime module source contains non-Nix file {}",
                    child_relative.display()
                );
            }
            if !child_relative
                .components()
                .any(|component| component.as_os_str().as_bytes().starts_with(b"_"))
            {
                result.push(child_relative);
            }
        } else {
            bail!(
                "runtime module source contains unsupported object {}",
                child_relative.display()
            );
        }
    }
    Ok(())
}

#[derive(Debug, Default)]
struct Limits {
    files: usize,
    bytes: u64,
    bundle_files: usize,
    bundle_bytes: u64,
}

/// Snapshots a runtime module worktree without following mutable path aliases.
///
/// When `require_root_owner` is true the source root must be owned by UID 0 and
/// neither group nor other writable. Tests and off-host preflight may disable
/// that ownership check while retaining no-follow traversal and all limits.
///
/// # Errors
///
/// Returns an error for unsafe ownership or modes, links, special objects,
/// hard links, unsafe or non-UTF-8 names, non-Nix regular files,
/// resource-limit excess, or a failed content-addressed store import.
pub fn snapshot(
    source: &Path,
    staging_parent: &Path,
    require_root_owner: bool,
) -> Result<RuntimeModuleSnapshot> {
    let root = fs::openat(
        fs::CWD,
        source,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("opening runtime module worktree {}", source.display()))?;
    let stat = fs::fstat(&root).context("statting runtime module worktree descriptor")?;
    if require_root_owner && stat.st_uid != 0 {
        bail!("runtime module worktree must be owned by root");
    }
    if stat.st_mode & 0o022 != 0 {
        bail!("runtime module worktree must not be writable by group or other");
    }

    std::fs::create_dir_all(staging_parent).with_context(|| {
        format!(
            "creating snapshot staging parent {}",
            staging_parent.display()
        )
    })?;
    let staging_parent_dir = tempfile::Builder::new()
        .prefix("runtime-module-snapshot-")
        .tempdir_in(staging_parent)
        .context("creating private runtime module snapshot")?;
    let staging = staging_parent_dir.path().join("runtime-modules");
    std::fs::create_dir(&staging)?;
    std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o700))?;

    let mut context = CopyContext::new(require_root_owner);
    let has_bundle = context.copy_root(&root, &staging)?;
    // Verify materialized bundles against the sealed private staging copy so
    // the checked bytes are the exact bytes imported into the Nix store.
    if has_bundle {
        verify_materialized_bundle(&staging)?;
    }
    let mut entrypoints = context.entrypoints;
    entrypoints.sort();
    sync_directory_tree(&staging)?;

    let executable = PathBuf::from(
        std::env::var_os("AOS_NIX_STORE")
            .context("runtime snapshots require their packaged Nix store")?,
    );
    let cancellation = aos_activation::adapter::CancellationToken::default();
    // Staging is a sealed private filesystem tree, not an imported store object.
    // Its initial NAR intentionally uses the filesystem serializer; realized
    // store identities below use Nix's selected-store accessor instead.
    let mut source_command =
        aos_deployment::store::verification::live_store_command(Some(&executable))?;
    source_command.arg("--dump").arg(&staging);
    let expected_hash = aos_nix::identity::hash_nar_command(
        source_command,
        std::time::Duration::from_secs(10 * 60),
    )?
    .0;
    let expected_path = aos_deployment::store::temp_roots::fixed_path(
        &executable,
        expected_hash,
        "runtime-modules",
        true,
        &cancellation,
    )?;
    let mut temporary_roots =
        aos_deployment::store::temp_roots::TemporaryRoots::open(&executable, &cancellation)?;
    temporary_roots.retain(
        [expected_path
            .to_str()
            .context("runtime root is not UTF-8")?
            .to_owned()],
        &cancellation,
    )?;

    let mut command = aos_deployment::store::verification::live_store_command(Some(&executable))?;
    command
        .args(["--add-fixed", "--recursive", "sha256"])
        .arg(&staging);
    let environment = command
        .get_envs()
        .filter_map(|(key, value)| value.map(|value| (key.to_owned(), value.to_owned())))
        .collect::<Vec<_>>();
    let output = aos_deployment::process::run_bounded(
        &mut command,
        None,
        64 * 1024,
        &aos_activation::adapter::FixedRuntimeControl::new(60_000),
        &environment,
    )
    .context("adding runtime module snapshot to the store")?;
    if !output.status.success() {
        bail!(
            "adding runtime module snapshot to the store failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let store_path = PathBuf::from(
        String::from_utf8(output.stdout)
            .context("nix-store returned a non-UTF-8 runtime module path")?
            .trim(),
    );
    if store_path != expected_path {
        bail!(
            "nix-store returned invalid runtime module path {}",
            store_path.display()
        );
    }
    let executable = PathBuf::from(
        std::env::var_os("AOS_NIX_STORE")
            .context("runtime snapshots require their packaged Nix store")?,
    );
    let nar_hash = aos_deployment::store::verification::dump_store_path_identity_in(
        store_path
            .to_str()
            .context("runtime snapshot path is not UTF-8")?,
        Some(&executable),
    )?
    .0
    .to_string();
    let entrypoints = entrypoints
        .into_iter()
        .map(|relative| store_path.join(relative))
        .collect();
    Ok(RuntimeModuleSnapshot {
        store_path,
        nar_hash,
        entrypoints,
        _temporary_roots: std::sync::Arc::new(temporary_roots),
    })
}

struct CopyContext {
    require_root_owner: bool,
    limits: Limits,
    entrypoints: Vec<PathBuf>,
}

impl CopyContext {
    fn new(require_root_owner: bool) -> Self {
        Self {
            require_root_owner,
            limits: Limits::default(),
            entrypoints: Vec::new(),
        }
    }

    fn copy_root(&mut self, source: &OwnedFd, destination: &Path) -> Result<bool> {
        let entries = read_sorted_entries(source)?;
        let has_bundle = entries
            .iter()
            .any(|entry| entry.file_name().to_bytes() == BUNDLE_FILE.as_bytes());
        let mode = if has_bundle {
            CopyMode::BundleRoot
        } else {
            CopyMode::Regular
        };
        self.copy_entries(source, &entries, destination, Path::new(""), 0, mode)?;
        Ok(has_bundle)
    }

    fn copy_directory(
        &mut self,
        source: &OwnedFd,
        destination: &Path,
        relative: &Path,
        depth: usize,
        mode: CopyMode,
    ) -> Result<()> {
        let max_depth = if mode == CopyMode::BundleSource {
            BUNDLE_MAX_DEPTH
        } else {
            MAX_DEPTH
        };
        if depth > max_depth {
            bail!("runtime module tree exceeds maximum depth {max_depth}");
        }
        let entries = read_sorted_entries(source)?;
        self.copy_entries(source, &entries, destination, relative, depth, mode)
    }

    fn copy_entries(
        &mut self,
        source: &OwnedFd,
        entries: &[rustix::fs::DirEntry],
        destination: &Path,
        relative: &Path,
        depth: usize,
        mode: CopyMode,
    ) -> Result<()> {
        for entry in entries {
            let bytes = entry.file_name().to_bytes();
            if matches!(bytes, b"." | b"..") {
                continue;
            }
            let name = std::str::from_utf8(bytes).context("runtime module name is not UTF-8")?;
            if !valid_component_name(name) {
                bail!("invalid runtime module path component {name:?}");
            }
            let child = fs::openat(
                source,
                OsStr::from_bytes(bytes),
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .with_context(|| format!("opening runtime module component {name:?}"))?;
            let stat =
                fs::fstat(&child).with_context(|| format!("statting runtime module {name:?}"))?;
            let child_relative = relative.join(name);
            if self.require_root_owner && (stat.st_uid != 0 || stat.st_mode & 0o022 != 0) {
                bail!(
                    "runtime module object {} must be root-owned and not writable by group or other",
                    child_relative.display()
                );
            }
            let child_destination = destination.join(name);
            match FileType::from_raw_mode(stat.st_mode) {
                FileType::Directory => {
                    if mode == CopyMode::BundleRoot && name == BUNDLE_FILE {
                        bail!(
                            "materialized configuration bundle {BUNDLE_FILE} must be a regular file"
                        );
                    }
                    let child_mode = match mode {
                        CopyMode::BundleRoot if name == BUNDLE_SOURCE_DIR => CopyMode::BundleSource,
                        CopyMode::BundleSource => CopyMode::BundleSource,
                        _ => CopyMode::Regular,
                    };
                    std::fs::create_dir(&child_destination).with_context(|| {
                        format!(
                            "creating snapshot directory {}",
                            child_destination.display()
                        )
                    })?;
                    std::fs::set_permissions(
                        &child_destination,
                        std::fs::Permissions::from_mode(0o700),
                    )?;
                    self.copy_directory(
                        &child,
                        &child_destination,
                        &child_relative,
                        depth + 1,
                        child_mode,
                    )?;
                }
                FileType::RegularFile => {
                    if stat.st_nlink != 1 {
                        bail!(
                            "runtime module file {} is hard-linked",
                            child_relative.display()
                        );
                    }
                    if mode == CopyMode::BundleRoot && name == BUNDLE_SOURCE_DIR {
                        bail!(
                            "materialized configuration bundle {BUNDLE_SOURCE_DIR} must be a directory"
                        );
                    }
                    let is_bundle_manifest = mode == CopyMode::BundleRoot && name == BUNDLE_FILE;
                    let in_bundle_source = mode == CopyMode::BundleSource;
                    if !is_bundle_manifest && !in_bundle_source && !name.ends_with(".nix") {
                        bail!(
                            "runtime module source contains non-Nix file {}",
                            child_relative.display()
                        );
                    }
                    let size =
                        u64::try_from(stat.st_size).context("runtime module has negative size")?;
                    let max_file_bytes = if is_bundle_manifest {
                        MAX_BUNDLE_BYTES
                    } else if in_bundle_source {
                        BUNDLE_MAX_SOURCE_BYTES
                    } else {
                        MAX_FILE_BYTES
                    };
                    if size > max_file_bytes {
                        bail!(
                            "runtime module {} exceeds {} bytes",
                            child_relative.display(),
                            max_file_bytes
                        );
                    }
                    if in_bundle_source {
                        self.limits.bundle_files += 1;
                        self.limits.bundle_bytes = self.limits.bundle_bytes.saturating_add(size);
                        if self.limits.bundle_files > BUNDLE_MAX_FILES
                            || self.limits.bundle_bytes > BUNDLE_MAX_SOURCE_BYTES
                        {
                            bail!("materialized bundle source exceeds file-count or byte limit");
                        }
                    } else if !is_bundle_manifest {
                        self.limits.files += 1;
                        self.limits.bytes = self.limits.bytes.saturating_add(size);
                        if self.limits.files > MAX_FILES || self.limits.bytes > MAX_TOTAL_BYTES {
                            bail!("runtime module set exceeds file-count or aggregate-byte limit");
                        }
                    }
                    copy_regular_file(child, &child_destination, size, max_file_bytes)?;
                    if !is_bundle_manifest
                        && !in_bundle_source
                        && !child_relative
                            .components()
                            .any(|component| component.as_os_str().as_bytes().starts_with(b"_"))
                    {
                        self.entrypoints.push(child_relative);
                    }
                }
                _ => bail!(
                    "runtime module source contains unsupported object {}",
                    child_relative.display()
                ),
            }
        }
        Ok(())
    }
}

fn read_sorted_entries(source: &OwnedFd) -> Result<Vec<rustix::fs::DirEntry>> {
    let mut entries = Dir::read_from(source)
        .context("opening descriptor-relative runtime module directory stream")?
        .map(|entry| entry.context("reading runtime module directory entry"))
        .collect::<Result<Vec<_>>>()?;
    entries.sort_by(|left, right| {
        left.file_name()
            .to_bytes()
            .cmp(right.file_name().to_bytes())
    });
    Ok(entries)
}

fn verify_materialized_bundle(root: &Path) -> Result<()> {
    let max_bundle_bytes =
        usize::try_from(MAX_BUNDLE_BYTES).context("bundle size limit overflow")?;
    let bundle_path = root.join(BUNDLE_FILE);
    let bundle_bytes = aos_fs::read_regular(
        &bundle_path,
        aos_fs::RegularReadOptions::nofollow(max_bundle_bytes),
    )
    .with_context(|| format!("reading configuration bundle {}", bundle_path.display()))?;
    let Some(bundle) = aos_platform_metadata::bundle::parse(&bundle_bytes)? else {
        bail!("runtime module source contains non-Nix file {BUNDLE_FILE}");
    };

    let host_path = root.join(BUNDLE_HOST_ENTRYPOINT);
    let max_host_bytes = usize::try_from(MAX_FILE_BYTES)?;
    let host_bytes = aos_fs::read_regular(
        &host_path,
        aos_fs::RegularReadOptions::nofollow(max_host_bytes),
    )
    .with_context(|| {
        format!(
            "materialized configuration bundle requires {BUNDLE_HOST_ENTRYPOINT} at {}",
            host_path.display()
        )
    })?;
    ensure!(
        host_bytes == bundle.host_module(&bundle_bytes).as_bytes(),
        "materialized configuration bundle {BUNDLE_HOST_ENTRYPOINT} differs from {BUNDLE_FILE}"
    );

    let source_dir = root.join(BUNDLE_SOURCE_DIR);
    let metadata = std::fs::symlink_metadata(&source_dir).with_context(|| {
        format!(
            "materialized configuration bundle requires {BUNDLE_SOURCE_DIR}/ at {}",
            source_dir.display()
        )
    })?;
    ensure!(
        metadata.file_type().is_dir(),
        "materialized configuration bundle {BUNDLE_SOURCE_DIR} must be a directory"
    );
    bundle.verify_tree(&source_dir)?;
    Ok(())
}

fn valid_component_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
}

fn copy_regular_file(
    source: OwnedFd,
    destination: &Path,
    expected_size: u64,
    max_file_bytes: u64,
) -> Result<()> {
    let max_bytes = usize::try_from(max_file_bytes)?;
    let bytes =
        aos_core::io::read_bounded(File::from(source), max_bytes).map_err(|error| match error {
            aos_core::io::BoundedReadError::ExceedsLimit { .. } => {
                anyhow::anyhow!("runtime module changed size while its descriptor was being read")
            }
            aos_core::io::BoundedReadError::Io(source) => source.into(),
        })?;
    if u64::try_from(bytes.len())? != expected_size {
        bail!("runtime module changed size while its descriptor was being read");
    }
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(destination)
        .with_context(|| format!("creating snapshot file {}", destination.display()))?;
    output.write_all(&bytes)?;
    output.sync_all()?;
    Ok(())
}

fn sync_directory_tree(root: &Path) -> Result<()> {
    aos_fs::tree::sync_directory_tree(root, false)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_is_sorted_and_excludes_private_helpers() {
        let source = tempfile::tempdir().unwrap();
        std::fs::create_dir(source.path().join("nested")).unwrap();
        std::fs::create_dir(source.path().join("_helpers")).unwrap();
        std::fs::write(source.path().join("z.nix"), b"{}").unwrap();
        std::fs::write(source.path().join("nested/a.nix"), b"{}").unwrap();
        std::fs::write(source.path().join("_helpers/types.nix"), b"{}").unwrap();

        assert_eq!(
            list_entrypoints(source.path()).unwrap(),
            [PathBuf::from("nested/a.nix"), PathBuf::from("z.nix")]
        );
    }

    #[test]
    fn discovery_rejects_symlinks_and_non_nix_files() {
        let source = tempfile::tempdir().unwrap();
        std::fs::write(source.path().join("module.nix"), b"{}").unwrap();
        std::os::unix::fs::symlink("module.nix", source.path().join("alias.nix")).unwrap();
        assert!(
            list_entrypoints(source.path())
                .unwrap_err()
                .to_string()
                .contains("symlink")
        );

        std::fs::remove_file(source.path().join("alias.nix")).unwrap();
        std::fs::write(source.path().join("notes.txt"), b"not an input").unwrap();
        assert!(
            list_entrypoints(source.path())
                .unwrap_err()
                .to_string()
                .contains("non-Nix")
        );
    }

    #[test]
    fn descriptor_copy_rejects_hard_links() {
        let source = tempfile::tempdir().unwrap();
        let destination = tempfile::tempdir().unwrap();
        std::fs::write(source.path().join("module.nix"), b"{}").unwrap();
        std::fs::hard_link(
            source.path().join("module.nix"),
            source.path().join("copy.nix"),
        )
        .unwrap();
        let root = fs::openat(
            fs::CWD,
            source.path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let error = CopyContext::new(false)
            .copy_root(&root, destination.path())
            .unwrap_err();
        assert!(error.to_string().contains("hard-linked"));
    }

    #[test]
    fn descriptor_copy_enforces_per_file_limit() {
        let source = tempfile::tempdir().unwrap();
        let destination = tempfile::tempdir().unwrap();
        std::fs::write(
            source.path().join("large.nix"),
            vec![b'x'; usize::try_from(MAX_FILE_BYTES + 1).unwrap()],
        )
        .unwrap();
        let root = fs::openat(
            fs::CWD,
            source.path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let error = CopyContext::new(false)
            .copy_root(&root, destination.path())
            .unwrap_err();
        assert!(error.to_string().contains("exceeds"));
    }

    #[test]
    fn descriptor_copy_rejects_writable_objects_for_root_authority() {
        let source = tempfile::tempdir().unwrap();
        let destination = tempfile::tempdir().unwrap();
        let module = source.path().join("module.nix");
        std::fs::write(&module, b"{}").unwrap();
        std::fs::set_permissions(&module, std::fs::Permissions::from_mode(0o666)).unwrap();
        let root = fs::openat(
            fs::CWD,
            source.path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let error = CopyContext::new(true)
            .copy_root(&root, destination.path())
            .unwrap_err();
        assert!(error.to_string().contains("root-owned"));
    }

    #[test]
    fn materialized_single_file_bundle_lists_only_host_entrypoint_and_retains_bundle_tree() {
        let worktree = tempfile::tempdir().unwrap();
        let staging = tempfile::tempdir().unwrap();
        let payload = r#"{"schema":"aos.config-bundle/v1","entrypoint":"host.nix","files":{"host.nix":"e30K"}}"#;
        crate::config_eval::provisioning_sources::materialize_authorized_host_source(
            payload,
            worktree.path(),
        )
        .unwrap();

        assert_eq!(
            list_entrypoints(worktree.path()).unwrap(),
            [PathBuf::from("host.nix")]
        );

        let root = fs::openat(
            fs::CWD,
            worktree.path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let mut context = CopyContext::new(false);
        let has_bundle = context.copy_root(&root, staging.path()).unwrap();
        assert!(has_bundle);
        verify_materialized_bundle(staging.path()).unwrap();
        assert_eq!(context.entrypoints, [PathBuf::from("host.nix")]);
        assert_eq!(
            std::fs::read_to_string(staging.path().join("config-bundle.json")).unwrap(),
            payload
        );
        assert_eq!(
            std::fs::read_to_string(staging.path().join("source/host.nix")).unwrap(),
            "{}\n"
        );
    }

    #[test]
    fn materialized_multi_file_bundle_retains_helpers_and_data_without_listing_source_files() {
        let worktree = tempfile::tempdir().unwrap();
        let staging = tempfile::tempdir().unwrap();
        let files = std::collections::BTreeMap::from([
            (
                "entry.nix".to_owned(),
                aos_core::encoding::encode_base64(
                    b"{ imports = [ ./lib/helper.nix ]; data = builtins.fromJSON (builtins.readFile ./data/settings.json); }\n",
                ),
            ),
            (
                "lib/helper.nix".to_owned(),
                aos_core::encoding::encode_base64(b"{ aos.host.hostname = \"bundle-node\"; }\n"),
            ),
            (
                "data/settings.json".to_owned(),
                aos_core::encoding::encode_base64(b"{\"tier\":\"edge\"}\n"),
            ),
            (
                "data/settings.toml".to_owned(),
                aos_core::encoding::encode_base64(b"enabled = true\n"),
            ),
        ]);
        let bundle = aos_platform_metadata::bundle::ConfigBundle {
            schema: aos_platform_metadata::bundle::BUNDLE_SCHEMA.to_owned(),
            entrypoint: "entry.nix".to_owned(),
            files,
        };
        let payload = serde_json::to_string(&bundle).unwrap();
        crate::config_eval::provisioning_sources::materialize_authorized_host_source(
            &payload,
            worktree.path(),
        )
        .unwrap();

        assert_eq!(
            list_entrypoints(worktree.path()).unwrap(),
            [PathBuf::from("host.nix")]
        );

        let root = fs::openat(
            fs::CWD,
            worktree.path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let mut context = CopyContext::new(false);
        let has_bundle = context.copy_root(&root, staging.path()).unwrap();
        assert!(has_bundle);
        verify_materialized_bundle(staging.path()).unwrap();
        assert_eq!(context.entrypoints, [PathBuf::from("host.nix")]);
        assert_eq!(
            std::fs::read_to_string(staging.path().join("host.nix")).unwrap(),
            bundle.host_module(payload.as_bytes())
        );
        assert_eq!(
            std::fs::read_to_string(staging.path().join("source/lib/helper.nix")).unwrap(),
            "{ aos.host.hostname = \"bundle-node\"; }\n"
        );
        assert_eq!(
            std::fs::read_to_string(staging.path().join("source/data/settings.json")).unwrap(),
            "{\"tier\":\"edge\"}\n"
        );
        assert_eq!(
            std::fs::read_to_string(staging.path().join("source/data/settings.toml")).unwrap(),
            "enabled = true\n"
        );
    }

    #[test]
    fn bundle_validation_rejects_forged_tampered_and_non_bundle_non_nix_trees() {
        // Regular non-bundle tree with a `source/` directory still rejects non-Nix files.
        let regular = tempfile::tempdir().unwrap();
        std::fs::create_dir(regular.path().join("source")).unwrap();
        std::fs::write(regular.path().join("host.nix"), b"{}\n").unwrap();
        std::fs::write(regular.path().join("source/settings.json"), b"{}\n").unwrap();
        assert!(
            list_entrypoints(regular.path())
                .unwrap_err()
                .to_string()
                .contains("non-Nix")
        );

        // Forged config-bundle.json that is not a valid bundle schema is rejected.
        let forged = tempfile::tempdir().unwrap();
        std::fs::write(forged.path().join("config-bundle.json"), b"{}\n").unwrap();
        std::fs::write(forged.path().join("host.nix"), b"{}\n").unwrap();
        assert!(list_entrypoints(forged.path()).is_err());

        // Tampered host.nix wrapper is rejected.
        let payload = r#"{"schema":"aos.config-bundle/v1","entrypoint":"host.nix","files":{"host.nix":"e30K","data/settings.json":"e30K"}}"#;
        let tampered_host = tempfile::tempdir().unwrap();
        crate::config_eval::provisioning_sources::materialize_authorized_host_source(
            payload,
            tampered_host.path(),
        )
        .unwrap();
        std::fs::write(tampered_host.path().join("host.nix"), b"{}\n").unwrap();
        assert!(list_entrypoints(tampered_host.path()).is_err());

        // Tampered or extra file under source/ is rejected.
        let tampered_source = tempfile::tempdir().unwrap();
        crate::config_eval::provisioning_sources::materialize_authorized_host_source(
            payload,
            tampered_source.path(),
        )
        .unwrap();
        std::fs::write(
            tampered_source.path().join("source/data/settings.json"),
            b"{\"tampered\":true}\n",
        )
        .unwrap();
        assert!(list_entrypoints(tampered_source.path()).is_err());

        // Extra non-Nix file outside source/ alongside a valid bundle is rejected.
        let extra_non_nix = tempfile::tempdir().unwrap();
        crate::config_eval::provisioning_sources::materialize_authorized_host_source(
            payload,
            extra_non_nix.path(),
        )
        .unwrap();
        std::fs::write(extra_non_nix.path().join("extra.txt"), b"nope\n").unwrap();
        assert!(
            list_entrypoints(extra_non_nix.path())
                .unwrap_err()
                .to_string()
                .contains("non-Nix")
        );

        // Hard link inside source/ is rejected by descriptor-relative copy.
        let hardlinked = tempfile::tempdir().unwrap();
        let staging = tempfile::tempdir().unwrap();
        crate::config_eval::provisioning_sources::materialize_authorized_host_source(
            payload,
            hardlinked.path(),
        )
        .unwrap();
        std::fs::hard_link(
            hardlinked.path().join("source/host.nix"),
            hardlinked.path().join("source/link.nix"),
        )
        .unwrap();
        let root = fs::openat(
            fs::CWD,
            hardlinked.path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        assert!(
            CopyContext::new(false)
                .copy_root(&root, staging.path())
                .unwrap_err()
                .to_string()
                .contains("hard-linked")
        );

        // Symlink inside source/ is rejected.
        let symlinked = tempfile::tempdir().unwrap();
        crate::config_eval::provisioning_sources::materialize_authorized_host_source(
            payload,
            symlinked.path(),
        )
        .unwrap();
        std::os::unix::fs::symlink("host.nix", symlinked.path().join("source/alias.nix")).unwrap();
        assert!(
            list_entrypoints(symlinked.path())
                .unwrap_err()
                .to_string()
                .contains("symlink")
        );
    }
}
