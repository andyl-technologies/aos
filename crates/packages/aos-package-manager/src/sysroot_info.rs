//! Read-only immutable image-generation identity and durable file helpers.
//!
//! Core package operations (`query`, `install`, `clean`) inspect the running
//! image generation and its sysroot closure without pulling in the A/B rollout
//! controller or boot-configuration adoption stack in `aos-image-rollout`.

use std::collections::HashSet;
use std::io::Read as _;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use aos_cli_ui::format_size;
use aos_cli_ui::output::Printer;
use aos_registry_client::config::ApmConfig;
use aos_registry_client::registry::{RegistrySet, store_path_hash};
use aos_registry_format::consumer::PackageMeta;

use crate::types::{ImageGeneration, ImageGenerationState, ModuleLibraryIdentity};

/// File name of the generation-state JSON inside the image profile directory.
pub const IMAGE_STATE_FILE: &str = "state.json";

/// Canonical host path for the image profile directory.
pub const IMAGE_PROFILE_DIR: &str = "/var/lib/profiles/image";

/// Canonical symlink pointing to the running immutable image toplevel.
pub const RUNNING_TOPLEVEL_LINK: &str = "/usr/lib/aos/toplevel";

const MAX_IMAGE_METADATA_BYTES: u64 = 64 * 1024;

/// Resolves the booted image generation from immutable image identity.
///
/// The `/var` image index is accepted only after its running record agrees
/// with the baked `/usr/lib/aos/toplevel` pointer, native module-library NAR
/// identity, evaluation descriptor, executor, and package metadata.
///
/// # Errors
///
/// Returns an error if any identity input is absent, malformed, or disagrees.
pub fn running_image_generation() -> Result<ImageGeneration> {
    load_running_image_generation_from(
        Path::new(IMAGE_PROFILE_DIR),
        Path::new(RUNNING_TOPLEVEL_LINK),
        Path::new("/"),
    )
}

/// Loads and validates `state.json` from an image profile directory.
///
/// # Errors
///
/// Returns an error if reading, parsing, or validating the state file fails.
pub fn load_image_generation_state_pub(profile: &Path) -> Result<ImageGenerationState> {
    let path = profile.join(IMAGE_STATE_FILE);
    let bytes = std::fs::read(&path)
        .with_context(|| format!("reading image generation state {}", path.display()))?;
    let state: ImageGenerationState = serde_json::from_slice(&bytes)
        .with_context(|| format!("parsing image generation state {}", path.display()))?;
    state
        .validate()
        .with_context(|| format!("validating image generation state {}", path.display()))?;
    Ok(state)
}

/// Resolves the booted image generation from explicit paths (used by tests and rollout code).
///
/// # Errors
///
/// Returns an error if the image state, toplevel link, or immutable metadata
/// is absent, malformed, or inconsistent.
pub fn load_running_image_generation_from(
    image_profile: &Path,
    toplevel_link: &Path,
    immutable_root: &Path,
) -> Result<ImageGeneration> {
    let state_path = image_profile.join(IMAGE_STATE_FILE);
    let state_bytes = std::fs::read(&state_path)
        .with_context(|| format!("reading image generation state {}", state_path.display()))?;
    let state: ImageGenerationState = serde_json::from_slice(&state_bytes)
        .with_context(|| format!("parsing image generation state {}", state_path.display()))?;
    state
        .validate()
        .with_context(|| format!("validating image generation state {}", state_path.display()))?;
    let running = state.running_generation().cloned().with_context(|| {
        format!(
            "image generation state names missing running generation {}",
            state.running
        )
    })?;
    let baked_toplevel = std::fs::read_link(toplevel_link)
        .with_context(|| format!("reading running image pointer {}", toplevel_link.display()))?;
    let baked_toplevel_text = baked_toplevel
        .to_str()
        .context("running image pointer target is not UTF-8")?;
    let (root, suffix) = aos_deployment::nix::store_root_and_suffix(&baked_toplevel)?;
    ensure!(
        suffix.as_os_str().is_empty()
            && root == baked_toplevel
            && !baked_toplevel_text.contains("//"),
        "running image pointer is not a canonical store root"
    );
    if baked_toplevel != Path::new(&running.toplevel) {
        bail!(
            "running image pointer {} disagrees with image generation {} toplevel {}",
            baked_toplevel.display(),
            running.number,
            running.toplevel
        );
    }
    let read_meta = |name: &str| read_immutable_metadata(immutable_root, &baked_toplevel, name);
    let library: ModuleLibraryIdentity = serde_json::from_str(&read_meta("module-library.json")?)
        .context("reading immutable native module-library identity")?;
    let descriptor = read_meta("evaluation-descriptor")?;
    let immutable_package = read_meta("package-name")?;
    let immutable_version = read_meta("version")?;
    let immutable_state = read_meta("state-version")?;
    let immutable_executor = read_meta("native-executor-ref")?;
    ensure!(
        library == running.module_library
            && descriptor == running.evaluation_descriptor
            && immutable_package == running.package_name
            && immutable_version == running.version
            && immutable_state == running.state_version
            && immutable_executor == running.native_executor_ref,
        "running immutable toplevel metadata disagrees with image generation {}",
        running.number,
    );
    Ok(running)
}

/// Reads a bounded regular metadata file under `<root>/<toplevel>/meta/<name>`
/// without following symlinks.
///
/// # Errors
///
/// Returns an error if any path component traverses a symlink, the file is not
/// regular, exceeds the metadata size limit, or is not valid UTF-8.
pub fn read_immutable_metadata(root: &Path, toplevel: &Path, name: &str) -> Result<String> {
    use rustix::fs::{Mode, OFlags, openat};

    let relative = toplevel
        .strip_prefix("/")
        .context("image toplevel is not absolute")?
        .join("meta")
        .join(name);
    let components = relative
        .components()
        .map(|component| match component {
            std::path::Component::Normal(value) => Ok(value),
            _ => bail!("image metadata path is not normalized"),
        })
        .collect::<Result<Vec<_>>>()?;
    let (filename, parents) = components
        .split_last()
        .context("image metadata path is empty")?;
    let directory_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut directory = openat(rustix::fs::CWD, root, directory_flags, Mode::empty())
        .with_context(|| format!("opening immutable image root {}", root.display()))?;
    for component in parents {
        directory = openat(&directory, *component, directory_flags, Mode::empty())
            .context("image metadata has a symlink or non-directory parent")?;
    }
    let descriptor = openat(
        &directory,
        *filename,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .context("opening immutable image metadata")?;
    let file = std::fs::File::from(descriptor);
    ensure!(
        file.metadata()?.is_file(),
        "image metadata is not a regular file"
    );
    let mut bytes = Vec::new();
    file.take(MAX_IMAGE_METADATA_BYTES + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_IMAGE_METADATA_BYTES,
        "image metadata exceeds its byte limit"
    );
    Ok(std::str::from_utf8(&bytes)
        .context("image metadata is not UTF-8")?
        .trim()
        .to_owned())
}

/// Reads an immutable metadata file from `<toplevel>/meta/<name>` on the host root.
///
/// # Errors
///
/// Propagates validation or I/O errors from [`read_immutable_metadata`].
pub fn read_toplevel_meta(toplevel: &Path, name: &str) -> Result<String> {
    read_immutable_metadata(Path::new("/"), toplevel, name)
}

/// Checks whether a package and all of its references are already contained in
/// the running immutable image closure.
///
/// Returns the image name and version only when the package root itself and
/// every dependency are in that image's recorded closure. Missing image
/// authority or registry metadata conservatively returns `None`.
#[must_use]
pub fn check_sysroot_containment(
    package: &PackageMeta,
    config: &ApmConfig,
) -> Option<(String, String)> {
    let current = running_image_generation().ok()?;
    let registries: RegistrySet = crate::install::load_registries(config).ok()?;
    let image_hash = store_path_hash(&current.toplevel);
    let package_hash = store_path_hash(&package.store_path);

    for registry in registries.registries() {
        // A registry's latest image can differ from the image actually running.
        let Some(image) = registry.get_by_hash(image_hash) else {
            continue;
        };
        if !image.sysroot {
            continue;
        }

        let mut image_refs: HashSet<&str> = image.references.iter().map(String::as_str).collect();
        image_refs.insert(image_hash);
        if package_closure_is_contained(package_hash, &package.references, &image_refs) {
            return Some((current.package_name.clone(), current.version.clone()));
        }
    }

    None
}

/// Returns whether both `package_hash` and all `references` appear in `image_refs`.
#[must_use]
pub fn package_closure_is_contained(
    package_hash: &str,
    references: &[String],
    image_refs: &HashSet<&str>,
) -> bool {
    image_refs.contains(package_hash)
        && references
            .iter()
            .all(|reference| image_refs.contains(reference.as_str()))
}

/// Shows sysroot-specific information for `apm show <pkg>`.
///
/// Prints the sysroot flag, previous-version chain link, closure size, and
/// any pre-compiled image formats. No-op for non-sysroot packages.
pub fn show_sysroot_info(meta: &PackageMeta, printer: &Printer) {
    if !meta.sysroot {
        return;
    }

    printer.kv("Sysroot", "yes");

    if let Some(ref prev) = meta.previous {
        printer.kv("Previous version", prev);
    }

    printer.kv("Closure packages", &format!("{}", meta.references.len()));

    if !meta.images.is_empty() {
        let formats: Vec<&str> = meta.images.iter().map(|i| i.format.as_str()).collect();
        printer.kv("Image formats", &formats.join(", "));
        for img in &meta.images {
            printer.kv(
                &format!("  {} image", img.format),
                &format!("{} ({})", img.store_path, format_size(img.nar_size)),
            );
        }
    }
}

/// Removes `path` if present and durably syncs its parent directory.
///
/// # Errors
///
/// Returns an error if `path` has no parent, removal fails with an error other
/// than `NotFound`, or syncing the parent directory fails.
pub fn remove_file_durable(path: &Path) -> Result<()> {
    let parent = path.parent().context("durable file path has no parent")?;
    match std::fs::remove_file(path) {
        Ok(()) => sync_directory(parent),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("removing {}", path.display())),
    }
}

/// Atomically writes `contents` to `path` with `0600` permissions and parent sync.
///
/// # Errors
///
/// Returns an error if creating parent directories or atomic publication fails.
pub fn write_atomic_durable(path: &Path, contents: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .with_context(|| format!("{} has no parent directory", path.display()))?;
    std::fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    aos_fs::write_atomic(path, contents, aos_fs::AtomicWriteOptions::new().mode(0o600))
        .with_context(|| format!("publishing {}", path.display()))
}

/// Durably syncs a directory descriptor.
///
/// # Errors
///
/// Returns an error if opening or syncing `path` fails.
pub fn sync_directory(path: &Path) -> Result<()> {
    aos_fs::sync_directory(path).with_context(|| format!("syncing directory {}", path.display()))
}
