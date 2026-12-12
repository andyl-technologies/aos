//! Artifact import, verification, lock acquisition, and physical staging execution.

use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use aos_activation::adapter::{CancellationToken, FixedRuntimeControl};
use aos_cli_ui::output::Printer;
use aos_package_manager::download::{
    DownloadRequest, default_engine, download_nars, fetch_narinfo_closure_for_trust,
    split_mirror_chain,
};
use aos_package_manager::resolve::ResolvedClosure;
use aos_package_manager::types::{ImageGeneration, ImageGenerationState};
use aos_registry_client::config::ApmConfig;
use aos_registry_client::registry::{RegistrySet, store_path_hash};
use sha2::{Digest, Sha256};

use crate::sysroot::{
    IMAGE_PROFILE_DIR, load_image_generation_state_pub, remove_file_durable,
    running_image_generation,
};

use super::preflight::{
    ensure_staging_available, prepare_candidate_generation, read_running_stage_config,
    run_preflight_and_retirement, validate_staging_inputs,
};
use super::receipt::{admit_receipt, check_existing_intent_or_reusable, publish_or_verify_intent};
use super::types::{
    BlockingStageRequest, ExactImportArtifact, MAX_RECEIPT_BYTES, STAGE_TIMEOUT_MS, StageArtifacts,
    StageContext, StageIntent, StageRequest, ValidatedStageInputs,
};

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
    remove_file_durable(intent_path)?;
    Ok(candidate)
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

pub(super) fn verify_file(path: &Path, size: u64, digest: &str) -> Result<()> {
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

pub(super) fn run_stage<T: serde::de::DeserializeOwned>(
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
