//! Per-generation package and image GC root symlink management.
//!
//! Package generations root installed store paths (`usr/`), source derivations
//! (`src/`), and authenticated native artifacts (`native/`). Image generations
//! root the five immutable inputs required for activation and recovery.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use aos_registry_format::consumer::PackageMeta;

use crate::registry::store_path_hash;

/// Create GC roots for installed packages in a profile generation directory.
///
/// For each package:
///   `gen_dir/usr/{hash}` -> `{store_path}`
///
/// For packages with a non-empty `source_drv`:
///   `gen_dir/src/{drv_hash}` -> `{source_drv}`
///
/// For authenticated native deployment and reference artifacts:
///   `gen_dir/native/{artifact_hash}` -> `{artifact_store_path}`
///
/// Uses atomic temporary symlink creation and rename.
///
/// # Errors
///
/// Returns an error if a root directory cannot be created or a symlink cannot
/// be created or renamed into place.
pub fn create_gc_roots(gen_dir: &Path, packages: &[PackageMeta]) -> Result<()> {
    let usr_dir = gen_dir.join("usr");
    let src_dir = gen_dir.join("src");
    let native_dir = gen_dir.join("native");

    std::fs::create_dir_all(&usr_dir).with_context(|| format!("creating {}", usr_dir.display()))?;
    std::fs::create_dir_all(&src_dir).with_context(|| format!("creating {}", src_dir.display()))?;
    std::fs::create_dir_all(&native_dir)
        .with_context(|| format!("creating {}", native_dir.display()))?;

    for meta in packages {
        // Create usr/{hash} -> store_path
        let hash = store_path_hash(&meta.store_path);
        let usr_link = usr_dir.join(hash);
        atomic_symlink(&meta.store_path, &usr_link).with_context(|| {
            format!(
                "creating GC root {} -> {}",
                usr_link.display(),
                meta.store_path
            )
        })?;

        // Create src/{drv_hash} -> source_drv (if source_drv is non-empty)
        if !meta.source_drv.is_empty() {
            let drv_hash = store_path_hash(&meta.source_drv);
            let src_link = src_dir.join(drv_hash);
            atomic_symlink(&meta.source_drv, &src_link).with_context(|| {
                format!(
                    "creating GC root {} -> {}",
                    src_link.display(),
                    meta.source_drv
                )
            })?;
        }

        for artifact in [meta.deployment.as_ref(), meta.module_documentation.as_ref()]
            .into_iter()
            .flatten()
        {
            let artifact_link = native_dir.join(store_path_hash(&artifact.store_path));
            atomic_symlink(&artifact.store_path, &artifact_link).with_context(|| {
                format!(
                    "creating native artifact GC root {}",
                    artifact_link.display()
                )
            })?;
        }
    }

    Ok(())
}

/// Creates roots for every immutable input needed by one retained image.
///
/// The native library, input descriptor, boot contract, system payload, and
/// executor remain independently rooted even when another image is active.
///
/// # Errors
///
/// Returns an error when a root cannot be created or replaced atomically.
pub fn create_image_gc_roots(
    image_gen_dir: &Path,
    image: &crate::types::ImageGeneration,
) -> Result<()> {
    std::fs::create_dir_all(image_gen_dir)?;
    for (name, path) in image_roots(image) {
        atomic_symlink(path, &image_gen_dir.join(name))?;
    }
    crate::sysroot_info::sync_directory(image_gen_dir)
}

pub(super) fn image_roots(image: &crate::types::ImageGeneration) -> [(&str, &str); 5] {
    [
        ("module-library", &image.module_library.store_path),
        ("evaluation-descriptor", &image.evaluation_descriptor),
        ("boot-artifact-contract", &image.boot_artifact_contract),
        ("toplevel", &image.toplevel),
        ("native-executor", &image.native_executor_ref),
    ]
}

/// Keeps exact generations referenced by retained native deployment inputs.
pub(super) fn retained_image_generations(
    images: &crate::types::ImageGenerationState,
    retained_inputs: &BTreeSet<String>,
) -> BTreeSet<u32> {
    let mut keep = BTreeSet::from([images.running]);
    keep.extend(images.pending);
    if let Some(rollout) = &images.active_rollout {
        keep.extend([rollout.prior, rollout.candidate]);
    }
    for image in &images.generations {
        // Native deployment roots already preserve shared libraries and executors.
        // Only an image-specific locator retains that image's remaining payload.
        if [
            image.evaluation_descriptor.as_str(),
            image.toplevel.as_str(),
            image.boot_artifact_contract.as_str(),
        ]
        .iter()
        .any(|path| {
            retained_inputs.iter().any(|root| {
                *path == root
                    || path
                        .strip_prefix(root.as_str())
                        .is_some_and(|suffix| suffix.starts_with('/'))
            })
        }) {
            keep.insert(image.number);
        }
    }

    // Keep the latest earlier image with a distinct native library as the
    // recovery floor. Content identity replaces a manually incremented ABI.
    if let Some(running) = images.running_generation()
        && let Some(previous) = images
            .generations
            .iter()
            .filter(|image| {
                image.number < running.number && image.module_library != running.module_library
            })
            .max_by_key(|image| image.number)
    {
        keep.insert(previous.number);
    }
    keep
}

/// Reconciles image roots with running, pending, recovery, and retained inputs.
///
/// Referenced native generation inputs and one earlier distinct module library
/// remain available. No artifact is downloaded by this operation.
///
/// # Errors
///
/// Returns an error when required artifacts are unavailable or durable root
/// creation or removal fails.
pub fn reconcile_image_gc_roots(
    image_profile: &Path,
    images: &crate::types::ImageGenerationState,
    retained_inputs: &BTreeSet<String>,
) -> Result<()> {
    images
        .running_generation()
        .context("image state has no running generation")?;
    let keep = retained_image_generations(images, retained_inputs);
    for image in &images.generations {
        let directory = image_profile.join(format!("image-gen-{}", image.number));
        if keep.contains(&image.number) {
            for (name, path) in image_roots(image) {
                ensure!(
                    Path::new(path).exists(),
                    "retained image generation {} {name} is unavailable: {path}",
                    image.number
                );
            }
            create_image_gc_roots(&directory, image)?;
        } else {
            for (name, _) in image_roots(image) {
                let root = directory.join(name);
                match std::fs::remove_file(&root) {
                    Ok(()) => crate::sysroot_info::sync_directory(&directory)?,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => {
                        return Err(error).with_context(|| {
                            format!("removing obsolete image root {}", root.display())
                        });
                    }
                }
            }
        }
    }
    Ok(())
}

/// Create a symlink atomically by writing to a temp name and renaming.
///
/// On Unix, `std::os::unix::fs::symlink` itself is atomic, but if the link
/// already exists we need to replace it. We create a temporary symlink next
/// to the target and rename over.
pub(super) fn atomic_symlink(target: &str, link_path: &Path) -> Result<()> {
    // If the symlink already points to the correct target, nothing to do.
    if let Ok(existing) = std::fs::read_link(link_path)
        && existing.to_string_lossy() == target
    {
        return Ok(());
    }

    aos_fs::atomic_symlink(
        Path::new(target),
        link_path,
        aos_fs::OverwritePolicy::Replace,
        aos_fs::Durability::Full,
    )
    .with_context(|| format!("atomically linking {} -> {target}", link_path.display()))
}
