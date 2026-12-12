//! Initializes mutable operator authoring from the authenticated committed source tree.
//!
//! A missing worktree inherits the current runtime role once. An existing tree,
//! including an empty one, is an explicit operator choice and is never reseeded.
//! Baseline configuration and evaluated values are not copied into authoring.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, ensure};

use crate::profile::Profile;
use aos_activation::adapter::FixedRuntimeControl;
use aos_deployment::retention::ArtifactAdmission as _;
use aos_deployment::source_views::SourceViews;

/// Keeps a fully copied authoring tree private until publication or snapshotting.
pub(crate) struct StagedRuntime {
    _directory: tempfile::TempDir,
    pub(crate) path: PathBuf,
}

/// Initializes an absent worktree while its caller holds the authoring lock.
///
/// # Errors
/// Returns an error for an unsafe destination, unauthenticated or ambiguous
/// retained sources, failed copying, or failed atomic publication.
pub(crate) fn initialize(worktree: &Path) -> Result<()> {
    initialize_with(worktree, stage_current)
}

fn initialize_with(
    worktree: &Path,
    load: impl FnOnce(&Path) -> Result<StagedRuntime>,
) -> Result<()> {
    if exists(worktree)? {
        return Ok(());
    }
    let parent = worktree
        .parent()
        .context("authoring worktree has no parent")?;
    let staged = load(parent)?;
    publish(&staged.path, worktree)?;
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

fn exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            ensure!(
                metadata.is_dir(),
                "authoring worktree must be a real directory"
            );
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Restores authoring from committed sources, preserving the old tree as a backup.
///
/// # Errors
/// Returns an error for unsafe or unauthenticated sources, a conflicting backup,
/// failed copying, or failed publication. A moved old tree remains recoverable.
pub(crate) fn restore(worktree: &Path) -> Result<Option<PathBuf>> {
    let parent = worktree
        .parent()
        .context("authoring worktree has no parent")?;
    let profile = Profile::open_readonly(crate::runtime_boundary::configuration_scope());
    let generation = crate::profile::deployment::current_committed_generation(&profile.path)?
        .context("no active native profile generation")?;
    let staged = stage_generation(parent, &profile, Some(generation))?;
    let backup = if exists(worktree)? {
        let backup = move_to_unique_backup(worktree, parent)?;
        fs::File::open(parent)?.sync_all()?;
        Some(backup)
    } else {
        None
    };
    publish(&staged.path, worktree)?;
    fs::File::open(parent)?.sync_all()?;
    Ok(backup)
}

fn move_to_unique_backup(worktree: &Path, parent: &Path) -> Result<PathBuf> {
    const MAX_BACKUP_ATTEMPTS: usize = 1024;
    let pid = std::process::id();
    for attempt in 0..MAX_BACKUP_ATTEMPTS {
        let suffix = rand::random::<u64>();
        let backup = parent.join(format!("modules.backup.{pid}.{suffix:016x}"));
        match rustix::fs::renameat_with(
            rustix::fs::CWD,
            worktree,
            rustix::fs::CWD,
            &backup,
            rustix::fs::RenameFlags::NOREPLACE,
        ) {
            Ok(()) => return Ok(backup),
            Err(rustix::io::Errno::EXIST) if attempt + 1 < MAX_BACKUP_ATTEMPTS => continue,
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("publishing authoring backup {}", backup.display()));
            }
        }
    }
    anyhow::bail!("exhausted backup names while restoring authoring worktree")
}

fn publish(source: &Path, destination: &Path) -> Result<()> {
    rustix::fs::renameat_with(
        rustix::fs::CWD,
        source,
        rustix::fs::CWD,
        destination,
        rustix::fs::RenameFlags::NOREPLACE,
    )
    .with_context(|| format!("publishing authoring worktree {}", destination.display()))
}

/// Copies the complete committed runtime tree into private staging.
///
/// # Errors
/// Returns an error for invalid publication or source admission, multiple source
/// roots, unsafe source objects, exceeded snapshot bounds, or transport failure.
pub(crate) fn stage_current(parent: &Path) -> Result<StagedRuntime> {
    let profile = Profile::open_readonly(crate::runtime_boundary::configuration_scope());
    let generation = crate::profile::deployment::current_committed_generation(&profile.path)?;
    stage_generation(parent, &profile, generation)
}

fn stage_generation(
    parent: &Path,
    profile: &Profile,
    generation: Option<u32>,
) -> Result<StagedRuntime> {
    let directory = tempfile::Builder::new()
        .prefix(".runtime-authoring-")
        .tempdir_in(parent)?;
    let destination = directory.path().join("tree");
    if let Some(generation) = generation {
        let committed = crate::profile::deployment::committed_generation_during_recovery(
            &profile.path,
            generation,
        )?;
        let nix_store = crate::install::native::packaged_path("AOS_NIX_STORE")?;
        let cancellation = Default::default();
        let (identity, descriptor) = crate::native_deployment::read_retained_evaluation_in(
            &profile
                .path
                .join(format!("gen-{generation}/evaluation.json")),
            &committed.deployment,
            &nix_store,
            &cancellation,
        )?;
        let mut admission = crate::native_registry::VerifiedRegistryRoots::new(
            nix_store.clone(),
            &profile.path.join("deployment/registry-admissions"),
        )?;
        let (descriptor_root, _) = aos_deployment::nix::store_root_and_suffix(&identity)?;
        admission.admit(
            descriptor_root
                .to_str()
                .context("descriptor root is not UTF-8")?,
        )?;
        if let Some(root) = retained_root(
            &descriptor.runtime_configuration,
            committed.deployment.inputs(),
        )? {
            let mut temporary_roots =
                aos_deployment::store::temp_roots::TemporaryRoots::open(&nix_store, &cancellation)?;
            temporary_roots.retain(
                [root
                    .to_str()
                    .context("runtime root is not UTF-8")?
                    .to_owned()],
                &cancellation,
            )?;
            let evidence =
                admission.input_identity(root.to_str().context("runtime root is not UTF-8")?)?;
            let views = SourceViews::prepare(
                &nix_store,
                [root.as_path()],
                directory.path(),
                &FixedRuntimeControl::new(60_000).with_cancellation(&cancellation),
            )?;
            ensure!(
                views.nar_hash(&root)? == evidence.nar_hash.to_string(),
                "exported runtime source differs from authenticated admission"
            );
            let source = views.read_path(&root)?;
            validate_entrypoints(&source, &root, &descriptor.runtime_configuration)?;
            copy_tree(&source, &destination)?;
        } else {
            empty_tree(&destination)?;
        }
    } else {
        empty_tree(&destination)?;
    }
    Ok(StagedRuntime {
        _directory: directory,
        path: destination,
    })
}

fn retained_root(entrypoints: &[PathBuf], inputs: &[String]) -> Result<Option<PathBuf>> {
    let roots = entrypoints
        .iter()
        .map(|path| {
            let (root, suffix) = aos_deployment::nix::store_root_and_suffix(path)?;
            ensure!(
                !suffix.as_os_str().is_empty(),
                "runtime authoring requires a directory source tree"
            );
            ensure!(
                inputs.iter().any(|input| Path::new(input) == root),
                "committed deployment does not retain its runtime source"
            );
            Ok(root)
        })
        .collect::<Result<BTreeSet<_>>>()?;
    ensure!(
        roots.len() <= 1,
        "runtime authoring cannot restore multiple distinct source roots into one worktree; choose an explicit combined authoring tree"
    );
    Ok(roots.into_iter().next())
}

fn empty_tree(destination: &Path) -> Result<()> {
    fs::create_dir(destination)?;
    fs::set_permissions(destination, fs::Permissions::from_mode(0o700))?;
    fs::File::open(destination)?.sync_all()?;
    Ok(())
}

fn validate_entrypoints(source: &Path, root: &Path, entrypoints: &[PathBuf]) -> Result<()> {
    let wanted = entrypoints
        .iter()
        .map(|path| {
            path.strip_prefix(root)
                .map(Path::to_path_buf)
                .context("runtime entrypoint is outside its source root")
        })
        .collect::<Result<BTreeSet<_>>>()?;
    let discovered = crate::runtime_modules::list_entrypoints(source)?
        .into_iter()
        .collect::<BTreeSet<_>>();
    ensure!(
        wanted == discovered,
        "retained runtime entrypoints do not describe the complete authoring tree"
    );
    Ok(())
}

fn copy_tree(source: &Path, destination: &Path) -> Result<()> {
    // The private restored tree cannot change underneath this copy. Discovery
    // checks the same names/object kinds used by the normal snapshot boundary.
    crate::runtime_modules::list_entrypoints(source)?;
    empty_tree(destination)?;
    aos_fs::tree::copy_tree(
        source,
        destination,
        aos_fs::tree::CopyTreeOptions::new()
            .max_depth(crate::runtime_modules::MAX_DEPTH)
            .max_files(crate::runtime_modules::MAX_FILES)
            .max_bytes(crate::runtime_modules::MAX_TOTAL_BYTES)
            .max_file_bytes(crate::runtime_modules::MAX_FILE_BYTES)
            .symlinks(aos_fs::tree::SymlinkPolicy::Reject)
            .file_mode(aos_fs::tree::FileModePolicy::Fixed(0o600))
            .durability(aos_fs::Durability::Full),
    )
    .context("copying runtime authoring tree")?;
    Ok(())
}

#[cfg(test)]
mod tests;
