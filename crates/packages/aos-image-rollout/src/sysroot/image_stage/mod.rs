//! Authenticates and stages an immutable image without changing boot selection.
//!
//! The signed registry supplies exact NAR and delivery identities. The running
//! image selects the physical staging executable; its receipt is admitted into
//! the retained image index only after the candidate metadata agrees.

use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use aos_activation::adapter::{CancellationToken, FixedRuntimeControl};
use aos_cli_ui::output::Printer;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use aos_package_manager::download::{
    DownloadRequest, default_engine, download_nars, fetch_narinfo_closure_for_trust,
    resolve_mirror_chain, split_mirror_chain,
};
use aos_package_manager::resolve::ResolvedClosure;
use aos_package_manager::types::{
    BootProviderState, ImageGeneration, ImageGenerationState, ModuleLibraryIdentity,
};
use aos_registry_client::config::ApmConfig;
use aos_registry_client::registry::{RegistrySet, store_path_hash};
use aos_registry_format::consumer::{
    ImageArtifactContractDocumentReference, ImageDelivery, ImageStoreReference, PackageMeta,
    SysrootImageEntry,
};

use super::{
    IMAGE_PROFILE_DIR, IMAGE_STATE_FILE, load_image_generation_state_pub, read_toplevel_meta,
    running_image_generation, sync_directory, write_atomic_durable,
};

const MAX_RECEIPT_BYTES: u64 = 64 * 1024;
const MAX_CONTRACT_BYTES: usize = 1024 * 1024;
const STAGE_TIMEOUT_MS: u64 = 60 * 60 * 1000;

#[derive(Serialize)]
struct StageRequest<'a> {
    schema: &'static str,
    action: &'static str,
    generation: u32,
    source: &'a Path,
    metadata: &'a Path,
    artifacts: &'a Path,
    delivery: &'a ImageDelivery,
    candidate: &'a ImageGeneration,
    running: &'a ImageGeneration,
    retained_generations: &'a [ImageGeneration],
    retained_store_roots: &'a [String],
    initrd_state_directory: &'a Path,
    initrd_storage_root: &'a Path,
    retained_initrd_store_roots: &'a [String],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StagePreflight {
    schema: String,
    generation: u32,
    retirement_required: bool,
}

#[derive(Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct StageIntent {
    schema: String,
    generation: u32,
    toplevel: String,
    source_sha256: String,
    stage_executable: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StageReceipt {
    schema: String,
    generation: u32,
    toplevel: String,
    boot_artifact_contract: String,
    boot_provider_state: BootProviderState,
}

struct ValidatedStageInputs<'a> {
    raw: &'a SysrootImageEntry,
    document: &'a ImageArtifactContractDocumentReference,
    artifacts: &'a ImageStoreReference,
    mirror: Vec<String>,
}

struct BlockingStageRequest {
    config: ApmConfig,
    package: PackageMeta,
    registry_name: String,
    raw: SysrootImageEntry,
    document: ImageArtifactContractDocumentReference,
    artifacts_store_path: String,
    created_at: String,
    qualified: bool,
    cancellation: CancellationToken,
    printer: Printer,
}

struct RunningStageConfig {
    executable: String,
    initrd_state_directory: PathBuf,
    initrd_storage_root: PathBuf,
}

struct StageArtifacts<'a> {
    source: &'a Path,
    metadata: &'a Path,
    artifacts: &'a Path,
    delivery: &'a ImageDelivery,
}

struct StageContext<'a> {
    profile: &'a Path,
    running: &'a ImageGeneration,
    running_config: &'a RunningStageConfig,
    artifacts: &'a StageArtifacts<'a>,
    cancellation: &'a CancellationToken,
}

/// Authenticates, physically stages, and durably indexes a candidate image.
///
/// Boot selection and rollout admission remain separate operations. An
/// outstanding rollout or selection rejects staging before any slot write.
///
/// # Errors
///
/// Returns an error for unsigned release graphs, content drift, incompatible
/// state formats, busy image state, physical staging failure, or an invalid
/// receipt, cancellation at the staging boundary, or a physical helper budget
/// exhaustion. A failed index write leaves physical bytes unselected.
/// Immutable imports finish before cooperative cancellation is honored;
/// physical helpers are cancelled as a process group and fully reaped.
pub(crate) async fn stage_candidate(
    config: &ApmConfig,
    registries: &RegistrySet,
    closure: &ResolvedClosure,
    created_at: &str,
    qualified: bool,
    cancellation: &CancellationToken,
    printer: &Printer,
) -> Result<ImageGeneration> {
    ensure!(!cancellation.is_cancelled(), "image preparation cancelled");
    let inputs = validate_staging_inputs(config, registries, closure)?;
    import_candidate_artifacts(config, registries, closure, &inputs, printer).await?;

    // Imports finish before cancellation is honored: their shared downloader
    // owns spawned transfers and store children. Dropping that outer future
    // would detach them. No physical write occurs past this checkpoint.
    ensure!(
        !cancellation.is_cancelled(),
        "image preparation cancelled after immutable imports"
    );

    let request = BlockingStageRequest {
        config: config.clone(),
        package: closure.root.clone(),
        registry_name: closure.registry_name.clone(),
        raw: inputs.raw.clone(),
        document: inputs.document.clone(),
        artifacts_store_path: inputs.artifacts.store_path.clone(),
        created_at: created_at.to_owned(),
        qualified,
        cancellation: cancellation.clone(),
        printer: printer.clone(),
    };
    tokio::task::spawn_blocking(move || stage_candidate_blocking(request))
        .await
        .context("candidate staging worker panicked")?
}

fn validate_staging_inputs<'a>(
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

async fn import_candidate_artifacts(
    config: &ApmConfig,
    registries: &RegistrySet,
    closure: &ResolvedClosure,
    inputs: &ValidatedStageInputs<'_>,
    printer: &Printer,
) -> Result<()> {
    import_toplevel(config, registries, closure, &inputs.mirror, printer).await?;
    let exact_artifacts = [
        ExactImportArtifact {
            store_path: &inputs.raw.store_path,
            nar_hash: &inputs.raw.nar_hash,
            nar_size: inputs.raw.nar_size,
        },
        ExactImportArtifact {
            store_path: &inputs.document.store_path,
            nar_hash: &inputs.document.nar_hash,
            nar_size: inputs.document.nar_size,
        },
        ExactImportArtifact {
            store_path: &inputs.artifacts.store_path,
            nar_hash: &inputs.artifacts.nar_hash,
            nar_size: inputs.artifacts.nar_size,
        },
    ];
    for artifact in exact_artifacts {
        import_exact(
            config,
            registries,
            &closure.registry_name,
            &inputs.mirror,
            artifact,
            printer,
        )
        .await?;
    }
    Ok(())
}

fn stage_candidate_blocking(request: BlockingStageRequest) -> Result<ImageGeneration> {
    let source = exact_file(&request.raw.store_path, &request.raw.delivery.filename)?;
    verify_file(
        &source,
        request.raw.delivery.byte_size,
        &request.raw.delivery.sha256,
    )?;
    let metadata = exact_file(&request.document.store_path, &request.document.filename)?;
    verify_file(
        &metadata,
        request.document.byte_size,
        &request.document.sha256,
    )?;

    let profile = Path::new(IMAGE_PROFILE_DIR);
    let lock = acquire_staging_lock(profile)?;
    let running = running_image_generation()?;
    let mut state = load_image_generation_state_pub(profile)?;
    ensure_staging_available(&state)?;

    let candidate = prepare_candidate_generation(
        &request.package,
        &request.registry_name,
        &request.created_at,
        request.qualified,
        &running,
        &state,
    )?;
    let running_config = read_running_stage_config(&running)?;

    let intent_path = profile.join("candidate-stage.json");
    let intent = StageIntent {
        schema: "aos.image-candidate-stage-intent".into(),
        generation: candidate.number,
        toplevel: candidate.toplevel.clone(),
        source_sha256: request.raw.delivery.sha256.clone(),
        stage_executable: running_config.executable.clone(),
    };
    if let Some(existing) =
        check_existing_intent_or_reusable(&state, &candidate, &intent_path, &intent)?
    {
        return Ok(existing);
    }

    let stage_artifacts = StageArtifacts {
        source: &source,
        metadata: &metadata,
        artifacts: Path::new(&request.artifacts_store_path),
        delivery: &request.raw.delivery,
    };
    let context = StageContext {
        profile,
        running: &running,
        running_config: &running_config,
        artifacts: &stage_artifacts,
        cancellation: &request.cancellation,
    };
    let _lock = run_preflight_and_retirement(
        &request.config,
        lock,
        &mut state,
        &candidate,
        &context,
        &request.printer,
    )?;
    publish_or_verify_intent(&intent_path, &intent)?;

    execute_physical_stage_and_admit(&mut state, candidate, &context, &intent_path)
}

fn acquire_staging_lock(profile: &Path) -> Result<aos_fs::FileLock> {
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(profile.join("candidate-stage.lock"))?;
    aos_fs::FileLock::try_lock_exclusive(lock_file)
        .context("another candidate staging operation is active")
}

fn prepare_candidate_generation(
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

fn read_running_stage_config(running: &ImageGeneration) -> Result<RunningStageConfig> {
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

fn check_existing_intent_or_reusable(
    state: &ImageGenerationState,
    candidate: &ImageGeneration,
    intent_path: &Path,
    intent: &StageIntent,
) -> Result<Option<ImageGeneration>> {
    match aos_fs::read_regular_optional(
        intent_path,
        aos_fs::RegularReadOptions::nofollow(MAX_RECEIPT_BYTES as usize),
    )? {
        Some(bytes) => {
            let pending: StageIntent = serde_json::from_slice(&bytes)?;
            if let Some(committed) = recover_committed(state, candidate, &pending, intent)? {
                super::remove_file_durable(intent_path)?;
                return Ok(Some(committed));
            }
            ensure!(
                pending == *intent,
                "an interrupted staging intent names another image; reconcile it before staging"
            );
            Ok(None)
        }
        None => reusable_candidate(state, candidate),
    }
}

fn run_preflight_and_retirement(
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
        super::image_rollout::retire_expired_image_lease(config, printer)?,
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

fn publish_or_verify_intent(intent_path: &Path, intent: &StageIntent) -> Result<()> {
    match aos_fs::read_regular_optional(
        intent_path,
        aos_fs::RegularReadOptions::nofollow(MAX_RECEIPT_BYTES as usize),
    )? {
        Some(bytes) => ensure!(
            serde_json::from_slice::<StageIntent>(&bytes)? == *intent,
            "another candidate acquired staging authority during retirement"
        ),
        None => write_atomic_durable(intent_path, &serde_json::to_vec(intent)?)?,
    }
    Ok(())
}

fn execute_physical_stage_and_admit(
    state: &mut ImageGenerationState,
    mut candidate: ImageGeneration,
    context: &StageContext<'_>,
    intent_path: &Path,
) -> Result<ImageGeneration> {
    // Keep native generation authority locked until the physical backend has
    // preserved every retained input and orphan handler before slot replacement.
    let nix_store = aos_package_manager::install::native::packaged_path("AOS_NIX_STORE")?;
    let retained = aos_package_manager::deployment::retained::RetainedStoreRoots::open(
        &aos_registry_client::types::ProfileScope::System.profile_path(),
        &nix_store,
    )?;
    let retained_initrd =
        aos_package_manager::deployment::retained::RetainedStoreRoots::open_deployment(
            &context.running_config.initrd_state_directory,
            &nix_store,
        )?;
    let request = StageRequest {
        schema: "aos.image-candidate-stage",
        action: "stage",
        generation: candidate.number,
        source: context.artifacts.source,
        metadata: context.artifacts.metadata,
        artifacts: context.artifacts.artifacts,
        delivery: context.artifacts.delivery,
        candidate: &candidate,
        running: context.running,
        retained_generations: &state.generations,
        retained_store_roots: retained.roots(),
        initrd_state_directory: &context.running_config.initrd_state_directory,
        initrd_storage_root: &context.running_config.initrd_storage_root,
        retained_initrd_store_roots: retained_initrd.roots(),
    };
    let receipt = run_stage(
        &context.running_config.executable,
        &request,
        context.cancellation,
    )?;
    candidate = admit_receipt(context.profile, state, candidate, receipt)?;
    super::remove_file_durable(intent_path)?;
    Ok(candidate)
}

fn validate_refreshed_authority(
    running: &ImageGeneration,
    original: &aos_package_manager::types::ImageGenerationState,
    refreshed: &aos_package_manager::types::ImageGenerationState,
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

fn recover_committed(
    state: &aos_package_manager::types::ImageGenerationState,
    candidate: &ImageGeneration,
    pending: &StageIntent,
    expected: &StageIntent,
) -> Result<Option<ImageGeneration>> {
    ensure!(
        pending.schema == expected.schema
            && pending.toplevel == expected.toplevel
            && pending.source_sha256 == expected.source_sha256
            && pending.stage_executable == expected.stage_executable,
        "interrupted stage names another authenticated candidate or executor"
    );
    let Some(committed) = state
        .generations
        .iter()
        .find(|image| image.number == pending.generation)
    else {
        return Ok(None);
    };
    ensure!(
        native_image_identity(committed)? == native_image_identity(candidate)?,
        "committed stage metadata differs from authenticated candidate"
    );
    Ok(Some(committed.clone()))
}

fn native_image_identity(image: &ImageGeneration) -> Result<serde_json::Value> {
    let mut value = serde_json::to_value(image)?;
    let object = value
        .as_object_mut()
        .context("image identity is not an object")?;
    for field in ["number", "created_at", "boot_provider_state"] {
        object.remove(field);
    }
    Ok(value)
}

fn reusable_candidate(
    state: &aos_package_manager::types::ImageGenerationState,
    candidate: &ImageGeneration,
) -> Result<Option<ImageGeneration>> {
    let mut matching = Vec::new();
    for indexed in &state.generations {
        if indexed.number != state.running && indexed.toplevel == candidate.toplevel {
            ensure!(
                native_image_identity(indexed)? == native_image_identity(candidate)?,
                "indexed candidate metadata differs from its authenticated package"
            );
            matching.push(indexed.clone());
        }
    }
    ensure!(
        matching.len() <= 1,
        "candidate has ambiguous retained generation identities"
    );
    // The selected rollout handler authenticates its own physical receipt and
    // retirement status; the frontend does not interpret provider evidence.
    Ok(matching.pop())
}

fn admit_receipt(
    profile: &Path,
    state: &mut aos_package_manager::types::ImageGenerationState,
    mut candidate: ImageGeneration,
    receipt: StageReceipt,
) -> Result<ImageGeneration> {
    ensure!(
        receipt.schema == "aos.image-candidate-staged"
            && receipt.generation == candidate.number
            && receipt.toplevel == candidate.toplevel
            && receipt.boot_artifact_contract == candidate.boot_artifact_contract,
        "physical staging receipt names another candidate"
    );
    candidate.boot_provider_state = receipt.boot_provider_state;
    let mut prepared = state.clone();
    prepared.generations.push(candidate.clone());
    prepared.validate()?;
    let roots = profile.join(format!("image-gen-{}", candidate.number));
    aos_package_manager::store::create_image_gc_roots(&roots, &candidate)?;
    sync_directory(profile)?;
    write_atomic_durable(
        &profile.join(IMAGE_STATE_FILE),
        &serde_json::to_vec_pretty(&prepared)?,
    )?;
    *state = prepared;
    Ok(candidate)
}

fn candidate_identity(
    package: &aos_registry_format::consumer::PackageMeta,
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
fn resolve_kernel_path(toplevel: &Path) -> Result<Option<String>> {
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

async fn import_toplevel(
    config: &ApmConfig,
    registries: &RegistrySet,
    closure: &ResolvedClosure,
    mirror: &[String],
    printer: &Printer,
) -> Result<()> {
    let roots = [(
        closure.registry_name.as_str(),
        store_path_hash(&closure.root.store_path),
    )];
    let trust = registries.trust_context_for_roots(&roots);
    trust.enforce_totality()?;
    let requests = [request(&closure.root.store_path, mirror)];
    let resolved = fetch_narinfo_closure_for_trust(
        Arc::new(default_engine()),
        &requests,
        config.settings.parallel_downloads,
        printer,
        &trust,
    )
    .await?;
    let results = download_nars(
        &resolved,
        &config.nar_cache_path(),
        config.settings.parallel_downloads,
        printer,
    )
    .await?;
    aos_package_manager::verify::verify_downloads(&results, &trust, printer)?;
    let root = results
        .iter()
        .find(|result| result.store_path == closure.root.store_path)
        .context("candidate toplevel download is missing")?;
    aos_package_manager::verify::verify_nar_identity_with_compression(
        &root.local_path,
        &closure.root.nar_hash,
        closure.root.nar_size,
        &root.compression,
    )?;
    for result in results {
        aos_package_manager::store::import_nar(&result.local_path, &result.narinfo).await?;
    }
    Ok(())
}

struct ExactImportArtifact<'a> {
    store_path: &'a str,
    nar_hash: &'a str,
    nar_size: u64,
}

async fn import_exact(
    config: &ApmConfig,
    registries: &RegistrySet,
    registry_name: &str,
    mirror: &[String],
    artifact: ExactImportArtifact<'_>,
    printer: &Printer,
) -> Result<()> {
    let roots = [(registry_name, store_path_hash(artifact.store_path))];
    let trust = registries.trust_context_for_roots(&roots);
    trust.enforce_totality()?;
    let resolved = fetch_narinfo_closure_for_trust(
        Arc::new(default_engine()),
        &[request(artifact.store_path, mirror)],
        config.settings.parallel_downloads,
        printer,
        &trust,
    )
    .await?;
    let results = download_nars(
        &resolved,
        &config.nar_cache_path(),
        config.settings.parallel_downloads,
        printer,
    )
    .await?;
    for result in &results {
        ensure!(
            result.store_path == artifact.store_path
                || trust.enforced(store_path_hash(&result.store_path)),
            "image artifact dependency is absent from its authenticated release graph"
        );
    }
    aos_package_manager::verify::verify_downloads(&results, &trust, printer)?;
    let root_index = results
        .iter()
        .position(|result| result.store_path == artifact.store_path)
        .context("image artifact root download is missing")?;
    let result = &results[root_index];
    aos_package_manager::verify::verify_download_hash(&result.local_path, &result.download_hash)?;
    aos_package_manager::verify::verify_nar_identity_with_compression(
        &result.local_path,
        artifact.nar_hash,
        artifact.nar_size,
        &result.compression,
    )?;
    for result in results {
        aos_package_manager::store::import_nar(&result.local_path, &result.narinfo).await?;
    }
    Ok(())
}

fn request(store_path: &str, mirror: &[String]) -> DownloadRequest {
    let (mirror_url, fallback_mirrors) = split_mirror_chain(mirror);
    DownloadRequest {
        store_path: store_path.into(),
        mirror_url,
        fallback_mirrors,
    }
}

fn exact_file(store_path: &str, filename: &str) -> Result<PathBuf> {
    ensure!(
        Path::new(filename).components().count() == 1 && !matches!(filename, "." | ".."),
        "image artifact filename is not a leaf"
    );
    let root = Path::new(store_path);
    if root.is_file() {
        return Ok(root.into());
    }
    let named = root.join(filename);
    if named.is_file() {
        return Ok(named);
    }
    // Delivery names are download names; an independently signed single-file
    // NAR may preserve the finalizer's original filename instead.
    let mut files = Vec::new();
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        ensure!(
            entry.file_type()?.is_file(),
            "image artifact output is not a single regular file"
        );
        files.push(entry.path());
    }
    ensure!(
        files.len() == 1,
        "image artifact output is missing or ambiguous"
    );
    files.pop().context("image artifact output is empty")
}

fn verify_file(path: &Path, size: u64, digest: &str) -> Result<()> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    ensure!(
        file.metadata()?.is_file() && file.metadata()?.len() == size,
        "image artifact length differs from signed identity"
    );
    let mut hash = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let length = file.read(&mut buffer)?;
        if length == 0 {
            break;
        }
        hash.update(&buffer[..length]);
    }
    ensure!(
        hex::encode(hash.finalize()) == digest,
        "image artifact differs from signed digest"
    );
    Ok(())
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
pub(super) fn ensure_staging_available(
    state: &aos_package_manager::types::ImageGenerationState,
) -> Result<()> {
    ensure!(
        state.pending.is_none() && state.active_rollout.is_none(),
        "cannot overwrite a slot while an image transition is pending"
    );
    Ok(())
}

fn run_stage<T: serde::de::DeserializeOwned>(
    executable: &str,
    request: &StageRequest<'_>,
    cancellation: &CancellationToken,
) -> Result<T> {
    let output = aos_deployment::process::run_bounded_with_input_limit(
        &mut Command::new(executable),
        Some(&serde_json::to_vec(request)?),
        1024 * 1024,
        MAX_RECEIPT_BYTES as usize,
        &FixedRuntimeControl::new(STAGE_TIMEOUT_MS).with_cancellation(cancellation),
        &[],
    )
    .context("running cancellable physical image preparation")?;
    ensure!(
        output.status.success(),
        "physical image staging failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).context("decoding physical staging receipt")
}

#[cfg(test)]
mod tests;
