//! Unit tests for candidate image staging.

use super::*;
use aos_package_manager::types::ImageGenerationState;

fn image(number: u32) -> ImageGeneration {
    let root = format!("/nix/store/{}-image-{number}", "0".repeat(32));
    ImageGeneration {
        number,
        boot_artifact_contract: format!("/nix/store/{}-boot-contract", "1".repeat(32)),
        boot_provider_state: BootProviderState {
            schema: "aos.test/boot-generation".into(),
            evidence: serde_json::json!({"slot":if number == 1 {"A"} else {"B"}}),
        },
        toplevel: root.clone(),
        package_name: "server".into(),
        version: number.to_string(),
        state_version: "state-format".into(),
        native_executor_ref: format!("/nix/store/{}-executor", "2".repeat(32)),
        registry: "release".into(),
        kernel_path: None,
        module_library: ModuleLibraryIdentity {
            store_path: format!("/nix/store/{}-library", "3".repeat(32)),
            nar_hash: format!("sha256:{}", "0".repeat(64)),
            nar_size: 1,
        },
        evaluation_descriptor: format!("{root}/evaluation.json"),
        created_at: "2026-09-29T00:00:00Z".into(),
    }
}

fn state() -> ImageGenerationState {
    let running = image(1);
    ImageGenerationState {
        schema: "aos.image-generation-state/v1".into(),
        running: 1,
        pending: None,
        boot_provider_state: running.boot_provider_state.clone(),
        active_rollout: None,
        last_rollout: None,
        generations: vec![running],
    }
}

fn receipt(candidate: &ImageGeneration) -> StageReceipt {
    StageReceipt {
        schema: "aos.image-candidate-staged".into(),
        generation: candidate.number,
        toplevel: candidate.toplevel.clone(),
        boot_artifact_contract: candidate.boot_artifact_contract.clone(),
        boot_provider_state: candidate.boot_provider_state.clone(),
    }
}

#[test]
fn candidate_metadata_preserves_literal_kernel_identity() {
    let toplevel = tempfile::tempdir().unwrap();
    let meta = toplevel.path().join("meta");
    std::fs::create_dir(&meta).unwrap();
    let template = image(2);
    for (name, value) in [
        ("package-name", template.package_name.clone()),
        ("version", template.version.clone()),
        (
            "boot-artifact-contract",
            template.boot_artifact_contract.clone(),
        ),
        ("state-version", template.state_version.clone()),
        ("native-executor-ref", template.native_executor_ref.clone()),
        (
            "evaluation-descriptor",
            template.evaluation_descriptor.clone(),
        ),
        (
            "module-library.json",
            serde_json::to_string(&template.module_library).unwrap(),
        ),
    ] {
        std::fs::write(meta.join(name), value).unwrap();
    }
    let kernel = "/nix/store/00000000000000000000000000000000-kernel/bzImage";
    std::os::unix::fs::symlink(kernel, toplevel.path().join("kernel")).unwrap();
    let package: aos_registry_format::consumer::PackageMeta =
        serde_json::from_value(serde_json::json!({
            "name": template.package_name,
            "version": template.version,
            "description": "image fixture",
            "license": "test",
            "maintainer": "test",
            "platform": "x86_64-linux",
            "store_path": toplevel.path(),
            "nar_hash": format!("sha256:{}", "0".repeat(64)),
            "nar_size": 1,
            "references": [],
            "source_drv": "fixture",
            "source_nar_hash": "fixture",
            "closure_size": 1
        }))
        .unwrap();

    let candidate = candidate_identity(&package, "release", 2, &template.created_at).unwrap();

    assert_eq!(candidate.kernel_path.as_deref(), Some(kernel));
    assert_eq!(candidate.module_library, template.module_library);
    assert_eq!(
        serde_json::to_value(&candidate).unwrap()["kernel_path"],
        kernel
    );
}

#[test]
fn kernel_identity_handles_regular_missing_and_nonregular_entries() {
    let toplevel = tempfile::tempdir().unwrap();
    assert_eq!(resolve_kernel_path(toplevel.path()).unwrap(), None);
    let kernel = toplevel.path().join("kernel");
    std::fs::write(&kernel, b"kernel bytes").unwrap();
    assert_eq!(
        resolve_kernel_path(toplevel.path()).unwrap(),
        Some(kernel.to_str().unwrap().into())
    );
    std::fs::remove_file(&kernel).unwrap();
    std::fs::create_dir(&kernel).unwrap();
    assert!(resolve_kernel_path(toplevel.path()).is_err());
    std::fs::remove_dir(&kernel).unwrap();
    // A dangling link still owns its literal immutable target.
    std::os::unix::fs::symlink("relative/missing-kernel", &kernel).unwrap();
    assert_eq!(
        resolve_kernel_path(toplevel.path()).unwrap(),
        Some("relative/missing-kernel".into())
    );
    let non_directory = toplevel.path().join("not-a-toplevel");
    std::fs::write(&non_directory, b"file").unwrap();
    assert!(resolve_kernel_path(&non_directory).is_err());
}

#[test]
fn preparation_busy_guard_rejects_pending_and_active_transitions() {
    let mut images = state();
    ensure_staging_available(&images).unwrap();
    images.generations.push(image(2));
    images.pending = Some(2);
    assert!(ensure_staging_available(&images).is_err());
    images.pending = None;
    images.active_rollout = Some(aos_package_manager::types::ImageRollout {
        schema: "aos.image-rollout/v1".into(),
        candidate: 2,
        prior: 1,
        state_version: "state-format".into(),
        status: aos_package_manager::types::ImageRolloutStatus::Staged,
    });
    assert!(ensure_staging_available(&images).is_err());
}

#[test]
fn cancellation_prevents_starting_a_physical_preparation_child() {
    let token = CancellationToken::default();
    token.cancel();
    let error = aos_deployment::process::run_bounded(
        &mut Command::new("/nonexistent-cancelled-stage-program"),
        None,
        1024,
        &FixedRuntimeControl::new(STAGE_TIMEOUT_MS).with_cancellation(&token),
        &[],
    )
    .err()
    .unwrap();
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
}

#[test]
fn authenticated_receipt_indexes_candidate_without_selecting_it() {
    let profile = tempfile::tempdir().unwrap();
    let mut initial = state();
    let mut candidate = image(2);
    candidate.kernel_path =
        Some("/nix/store/00000000000000000000000000000000-kernel/bzImage".into());
    admit_receipt(
        profile.path(),
        &mut initial,
        candidate.clone(),
        receipt(&candidate),
    )
    .unwrap();

    let retained = load_image_generation_state_pub(profile.path()).unwrap();
    assert_eq!(retained.running, 1);
    assert!(retained.pending.is_none());
    assert!(retained.active_rollout.is_none());
    assert_eq!(retained.generations.len(), 2);
    assert_eq!(retained.generations[1].toplevel, candidate.toplevel);
    assert_eq!(retained.generations[1].kernel_path, candidate.kernel_path);
    let published: serde_json::Value =
        serde_json::from_slice(&std::fs::read(profile.path().join(IMAGE_STATE_FILE)).unwrap())
            .unwrap();
    assert_eq!(
        published["generations"][1]["kernel_path"],
        serde_json::to_value(&candidate.kernel_path).unwrap()
    );
    assert_eq!(
        std::fs::read_link(profile.path().join("image-gen-2/toplevel")).unwrap(),
        Path::new(&candidate.toplevel)
    );
}

#[test]
fn foreign_receipt_cannot_publish_roots_or_mutate_index() {
    let profile = tempfile::tempdir().unwrap();
    let mut initial = state();
    let candidate = image(2);
    let mut foreign = receipt(&candidate);
    foreign.generation = 3;

    assert!(admit_receipt(profile.path(), &mut initial, candidate, foreign).is_err());
    assert_eq!(initial.generations.len(), 1);
    assert!(!profile.path().join(IMAGE_STATE_FILE).exists());
    assert!(!profile.path().join("image-gen-2").exists());
}

#[test]
fn committed_staging_recovers_after_index_write_before_intent_cleanup() {
    let mut indexed = state();
    let committed = image(2);
    indexed.generations.push(committed.clone());
    let mut retry = committed.clone();
    retry.number = 3;
    retry.created_at = "2026-09-30T00:00:00Z".into();
    let pending = StageIntent {
        schema: "aos.image-candidate-stage-intent".into(),
        generation: 2,
        toplevel: committed.toplevel.clone(),
        source_sha256: "0".repeat(64),
        stage_executable: format!("/nix/store/{}-stage/bin/stage", "4".repeat(32)),
    };
    let expected = StageIntent {
        generation: 3,
        ..StageIntent {
            schema: pending.schema.clone(),
            generation: pending.generation,
            toplevel: pending.toplevel.clone(),
            source_sha256: pending.source_sha256.clone(),
            stage_executable: pending.stage_executable.clone(),
        }
    };

    let recovered = recover_committed(&indexed, &retry, &pending, &expected)
        .unwrap()
        .unwrap();
    assert_eq!(recovered.number, 2);
    assert_eq!(indexed.generations.len(), 2);
    retry.native_executor_ref = format!("/nix/store/{}-changed-executor", "5".repeat(32));
    assert!(recover_committed(&indexed, &retry, &pending, &expected).is_err());
}

#[test]
fn completed_stage_can_resume_selection_without_claiming_its_slot_again() {
    let mut indexed = state();
    let committed = image(2);
    indexed.generations.push(committed.clone());
    let mut retry = committed;
    retry.number = 3;
    let recovered = reusable_candidate(&indexed, &retry).unwrap().unwrap();
    assert_eq!(recovered.number, 2);
    assert_eq!(indexed.generations.len(), 2);
    retry.state_version = "another-format".into();
    assert!(reusable_candidate(&indexed, &retry).is_err());
}

#[test]
fn retirement_revalidation_fences_concurrent_selection_and_staging() {
    let mut original = state();
    original.generations.push(image(2));
    original.running = 2;
    let running = original.generations[1].clone();
    original.boot_provider_state = running.boot_provider_state.clone();
    original.validate().unwrap();
    let mut retired = original.clone();
    retired.generations[0].boot_provider_state.evidence["retired"] = serde_json::json!(true);

    validate_refreshed_authority(&running, &original, &retired, 3).unwrap();

    let mut selected = retired.clone();
    selected.running = 1;
    assert!(validate_refreshed_authority(&running, &original, &selected, 3).is_err());

    let mut pending = retired.clone();
    pending.pending = Some(1);
    assert!(validate_refreshed_authority(&running, &original, &pending, 3).is_err());

    let mut indexed = retired.clone();
    indexed.generations.push(image(3));
    assert!(validate_refreshed_authority(&running, &original, &indexed, 3).is_err());

    retired.generations[1].native_executor_ref =
        format!("/nix/store/{}-foreign-executor", "5".repeat(32));
    assert!(validate_refreshed_authority(&running, &original, &retired, 3).is_err());
}

#[test]
fn delivery_bytes_must_match_both_signed_length_and_digest() {
    let temp = tempfile::tempdir().unwrap();
    let file = temp.path().join("delivery");
    std::fs::write(&file, b"authenticated bytes").unwrap();
    let digest = hex::encode(Sha256::digest(b"authenticated bytes"));
    verify_file(&file, 19, &digest).unwrap();
    assert!(verify_file(&file, 18, &digest).is_err());
    assert!(verify_file(&file, 19, &hex::encode(Sha256::digest(b"other bytes"))).is_err());
}
