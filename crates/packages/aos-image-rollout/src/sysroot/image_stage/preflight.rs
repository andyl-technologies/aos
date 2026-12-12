//! Staging input validation, candidate identity checks, preflight, and retirement.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use aos_cli_ui::output::Printer;
use aos_package_manager::download::resolve_mirror_chain;
use aos_package_manager::resolve::ResolvedClosure;
use aos_package_manager::types::{
    BootProviderState, ImageGeneration, ImageGenerationState, ModuleLibraryIdentity,
};
use aos_registry_client::config::ApmConfig;
use aos_registry_client::registry::RegistrySet;
use aos_registry_format::consumer::PackageMeta;

use crate::sysroot::{
    load_image_generation_state_pub, read_toplevel_meta, running_image_generation,
};

use super::receipt::native_image_identity;
use super::stage::run_stage;
use super::types::{
    MAX_CONTRACT_BYTES, RunningStageConfig, StageContext, StagePreflight, StageRequest,
    ValidatedStageInputs,
};

pub(super) fn validate_staging_inputs<'a>(
    config: &ApmConfig,
    registries: &RegistrySet,
    closure: &'a ResolvedClosure,
) -> Result<ValidatedStageInputs<'a>> {
    let package = &closure.root;
    ensure!(package.sysroot, "candidate package is not a sysroot");
    let raw = package
        .images
        .iter()
        .find(|image| image.format == "raw")
        .context("candidate package has no authenticated raw delivery")?;
    raw.delivery
        .validate("raw", &package.version, &package.platform)?;
    ensure!(
        raw.delivery.is_store_backed(),
        "image staging requires a signed store-backed delivery"
    );
    let registry = registries
        .get_registry(&closure.registry_name)
        .context("candidate registry is unavailable")?;
    ensure!(
        registry.release_trust().is_some() && registry.store_map().is_present(),
        "image staging requires an authenticated release graph"
    );
    let registry_config = config
        .registries
        .iter()
        .find(|(entry, _)| entry.name == closure.registry_name)
        .map(|(entry, _)| entry)
        .context("candidate registry has no configured mirror")?;
    let mirror = resolve_mirror_chain(&config.scope.registries_path(), registry_config);
    let document = &raw.delivery.artifact_contract.document;
    let artifacts = raw
        .delivery
        .artifact_contract
        .artifacts
        .as_ref()
        .context("candidate delivery has no retained artifact set")?;

    Ok(ValidatedStageInputs {
        raw,
        document,
        artifacts,
        mirror,
    })
}

pub(super) fn prepare_candidate_generation(
    package: &PackageMeta,
    registry_name: &str,
    created_at: &str,
    qualified: bool,
    running: &ImageGeneration,
    state: &ImageGenerationState,
) -> Result<ImageGeneration> {
    let number = state
        .generations
        .iter()
        .map(|image| image.number)
        .max()
        .unwrap_or(0)
        .checked_add(1)
        .context("image generation number overflow")?;
    let candidate = candidate_identity(package, registry_name, number, created_at)?;
    ensure!(
        candidate.state_version == running.state_version && !candidate.state_version.is_empty(),
        "candidate and running image have incompatible state formats"
    );
    ensure!(
        candidate.toplevel != running.toplevel,
        "candidate is already the running image"
    );
    let mut validation = state.clone();
    validation.generations.push(candidate.clone());
    validation.validate()?;

    let (library_hash, library_size) =
        aos_deployment::store::verification::dump_store_path_identity(
            &candidate.module_library.store_path,
        )?;
    ensure!(
        library_hash.hex()
            == aos_nar::verify::sha256_digest_hex(&candidate.module_library.nar_hash)?
            && library_size == candidate.module_library.nar_size,
        "candidate realized native module library differs from its immutable NAR identity"
    );
    if qualified {
        let contract_bytes = aos_fs::read_regular(
            &Path::new(&candidate.boot_artifact_contract).join("contract.json"),
            aos_fs::RegularReadOptions::follow(MAX_CONTRACT_BYTES),
        )
        .context("reading candidate boot artifact contract")?;
        let contract: serde_json::Value = serde_json::from_slice(&contract_bytes)?;
        ensure!(
            contract
                .get("health-executable")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|path| !path.is_empty()),
            "qualified reboot requires explicit candidate site health before staging"
        );
    }
    Ok(candidate)
}

pub(super) fn read_running_stage_config(running: &ImageGeneration) -> Result<RunningStageConfig> {
    let running_root = Path::new(&running.toplevel);
    let executable = read_toplevel_meta(running_root, "image-stage-executable")?;
    validate_executable(&executable)?;

    let initrd_state_directory =
        PathBuf::from(read_toplevel_meta(running_root, "initrd-state-directory")?);
    ensure!(
        initrd_state_directory.is_absolute(),
        "running image initrd state directory must be absolute"
    );
    let initrd_storage_root =
        PathBuf::from(read_toplevel_meta(running_root, "initrd-storage-root")?);
    ensure!(
        initrd_storage_root.is_absolute(),
        "running image initrd storage root must be absolute"
    );

    Ok(RunningStageConfig {
        executable,
        initrd_state_directory,
        initrd_storage_root,
    })
}

pub(super) fn run_preflight_and_retirement(
    config: &ApmConfig,
    lock: aos_fs::FileLock,
    state: &mut ImageGenerationState,
    candidate: &ImageGeneration,
    context: &StageContext<'_>,
    printer: &Printer,
) -> Result<aos_fs::FileLock> {
    let preflight: StagePreflight = run_stage(
        &context.running_config.executable,
        &StageRequest {
            schema: "aos.image-candidate-stage",
            action: "preflight",
            generation: candidate.number,
            source: context.artifacts.source,
            metadata: context.artifacts.metadata,
            artifacts: context.artifacts.artifacts,
            delivery: context.artifacts.delivery,
            candidate,
            running: context.running,
            retained_generations: &state.generations,
            retained_store_roots: &[],
            initrd_state_directory: &context.running_config.initrd_state_directory,
            initrd_storage_root: &context.running_config.initrd_storage_root,
            retained_initrd_store_roots: &[],
        },
        context.cancellation,
    )?;
    ensure!(
        preflight.schema == "aos.image-candidate-stage-preflight"
            && preflight.generation == candidate.number,
        "staging preflight names another candidate"
    );

    if !preflight.retirement_required {
        return Ok(lock);
    }

    // The admitted retirement handler takes the same lock. Revalidate all
    // staging authority after it returns, before publishing a write intent.
    let lock_file = lock.unlock()?;
    ensure!(
        crate::sysroot::image_rollout::retire_expired_image_lease(config, printer)?,
        "occupied inactive slot has no authenticated lease eligible for retirement"
    );
    let relocked = aos_fs::FileLock::try_lock_exclusive(lock_file)
        .context("another image operation started during admitted retirement")?;
    let refreshed = load_image_generation_state_pub(context.profile)?;
    validate_refreshed_authority(context.running, state, &refreshed, candidate.number)?;
    let actual_running = running_image_generation()?;
    ensure!(
        native_image_identity(&actual_running)? == native_image_identity(context.running)?
            && actual_running.number == context.running.number,
        "running immutable image changed during retirement"
    );
    *state = refreshed;
    Ok(relocked)
}

pub(super) fn validate_refreshed_authority(
    running: &ImageGeneration,
    original: &ImageGenerationState,
    refreshed: &ImageGenerationState,
    number: u32,
) -> Result<()> {
    let actual = refreshed
        .running_generation()
        .context("retirement lost the running image")?;
    ensure!(
        refreshed.running == original.running
            && actual.number == running.number
            && serde_json::to_value(actual)? == serde_json::to_value(running)?
            && refreshed.pending.is_none()
            && refreshed.active_rollout.is_none(),
        "image selection or running authority changed during retirement"
    );
    ensure!(
        refreshed
            .generations
            .iter()
            .map(|image| image.number)
            .max()
            .and_then(|number| number.checked_add(1))
            == Some(number),
        "another candidate was indexed during retirement"
    );
    Ok(())
}

pub(super) fn candidate_identity(
    package: &PackageMeta,
    registry: &str,
    number: u32,
    created_at: &str,
) -> Result<ImageGeneration> {
    let root = Path::new(&package.store_path);
    let meta = |name| read_toplevel_meta(root, name);
    ensure!(
        meta("package-name")? == package.name && meta("version")? == package.version,
        "candidate immutable package identity disagrees with signed catalog"
    );
    let library: ModuleLibraryIdentity = serde_json::from_str(&meta("module-library.json")?)?;
    Ok(ImageGeneration {
        number,
        boot_artifact_contract: meta("boot-artifact-contract")?,
        boot_provider_state: BootProviderState {
            schema: "aos.image-candidate/unselected".into(),
            evidence: serde_json::json!({}),
        },
        toplevel: package.store_path.clone(),
        package_name: package.name.clone(),
        version: package.version.clone(),
        state_version: meta("state-version")?,
        native_executor_ref: meta("native-executor-ref")?,
        registry: registry.into(),
        kernel_path: resolve_kernel_path(root)?,
        module_library: library,
        evaluation_descriptor: meta("evaluation-descriptor")?,
        created_at: created_at.into(),
    })
}

// Seeding records the literal link target, not its canonicalized filesystem
// destination. Preserve that same immutable identity in a staged generation.
pub(super) fn resolve_kernel_path(toplevel: &Path) -> Result<Option<String>> {
    let path = toplevel.join("kernel");
    let metadata = match std::fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("inspecting immutable kernel identity"),
    };
    let kernel = if metadata.file_type().is_symlink() {
        std::fs::read_link(&path).context("reading immutable kernel link")?
    } else {
        ensure!(
            metadata.is_file(),
            "immutable kernel entry is neither a symlink nor a regular file"
        );
        path
    };
    Ok(Some(kernel.into_os_string().into_string().map_err(
        |_| anyhow::anyhow!("immutable kernel identity is not UTF-8"),
    )?))
}

fn validate_executable(value: &str) -> Result<()> {
    let path = Path::new(value);
    let (root, suffix) = aos_deployment::nix::store_root_and_suffix(path)?;
    ensure!(
        !suffix.as_os_str().is_empty()
            && root.join(suffix) == path
            && !value.contains("//")
            && !value.split('/').any(|part| matches!(part, "." | "..")),
        "image staging executable is not a canonical retained store member"
    );
    Ok(())
}

/// Rejects staging while any native image transition still owns the pair.
///
/// # Errors
/// Returns an error for a pending selection or an active rollout.
pub(crate) fn ensure_staging_available(state: &ImageGenerationState) -> Result<()> {
    ensure!(
        state.pending.is_none() && state.active_rollout.is_none(),
        "cannot overwrite a slot while an image transition is pending"
    );
    Ok(())
}
