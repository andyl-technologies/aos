//! Unit tests for the native image rollout ability backend.

use std::os::unix::fs::PermissionsExt as _;

use tempfile::TempDir;

use super::*;
use aos_package_manager::types::ImageRollout;

fn image(number: u32, seed: u8) -> ImageGeneration {
    ImageGeneration {
        number,
        boot_artifact_contract: format!(
            "/nix/store/{}-boot-contract",
            char::from(b'f' + seed).to_string().repeat(32)
        ),
        boot_provider_state: aos_package_manager::types::BootProviderState {
            schema: "aos.test.boot-generation-state/v1".into(),
            evidence: serde_json::json!({"installed-entry": format!("installed-entry-{number}")}),
        },
        toplevel: format!(
            "/nix/store/{}-top",
            char::from(b'a' + seed).to_string().repeat(32)
        ),
        package_name: "aos".into(),
        version: number.to_string(),
        state_version: "7".into(),
        native_executor_ref: format!(
            "/nix/store/{}-executor",
            char::from(b'k' + seed).to_string().repeat(32)
        ),
        registry: "test".into(),
        kernel_path: None,
        module_library: aos_package_manager::types::ModuleLibraryIdentity {
            store_path: "/nix/store/11111111111111111111111111111111-module-library".into(),
            nar_hash: format!("sha256:{}", "0".repeat(64)),
            nar_size: 1,
        },
        evaluation_descriptor:
            "/nix/store/22222222222222222222222222222222-evaluation/evaluation.json".into(),
        created_at: "2026-09-10T00:00:00Z".into(),
    }
}

struct Fixture {
    _tmp: TempDir,
    backend: NativeImageRolloutBackend,
    request: ImageRolloutRequest,
}

impl Fixture {
    fn new() -> Self {
        let tmp = TempDir::new().unwrap();
        let predecessor = image(1, 0);
        let candidate = image(2, 1);
        let state = ImageGenerationState {
            schema: "aos.image-generation-state/v1".into(),
            running: 1,
            pending: None,
            boot_provider_state: aos_package_manager::types::BootProviderState {
                schema: "aos.test.boot-state/v1".into(),
                evidence: serde_json::json!({}),
            },
            active_rollout: None,
            last_rollout: None,
            generations: vec![predecessor.clone(), candidate.clone()],
        };
        fs::create_dir_all(tmp.path()).unwrap();
        fs::write(
            tmp.path().join(crate::sysroot::IMAGE_STATE_FILE),
            serde_json::to_vec_pretty(&state).unwrap(),
        )
        .unwrap();
        for generation in [&predecessor, &candidate] {
            aos_package_manager::store::create_image_gc_roots(
                &tmp.path().join(format!("image-gen-{}", generation.number)),
                generation,
            )
            .unwrap();
        }
        let identity = |generation: &ImageGeneration| RolloutImageIdentity {
            toplevel: generation.toplevel.clone(),
            boot_artifact_contract: generation.boot_artifact_contract.clone(),
            executor: generation.native_executor_ref.clone(),
            state_format: generation.state_version.clone(),
        };
        let request = ImageRolloutRequest {
            predecessor: identity(&predecessor),
            candidate: identity(&candidate),
            retention_expires_at_millis: 2_000,
        };
        let image_profile = tmp.path().to_path_buf();
        Self {
            _tmp: tmp,
            backend: NativeImageRolloutBackend::new(image_profile),
            request,
        }
    }

    fn images(&self) -> ImageGenerationState {
        load_image_generation_state_pub(&self.backend.image_profile).unwrap()
    }

    fn write_images(&self, images: &ImageGenerationState) {
        fs::write(
            self.backend
                .image_profile
                .join(crate::sysroot::IMAGE_STATE_FILE),
            serde_json::to_vec_pretty(images).unwrap(),
        )
        .unwrap();
    }
}

fn complete_terminal_rollout(
    fixture: &Fixture,
    running: u32,
    status: ImageRolloutStatus,
) -> AbilityRolloutState {
    fixture.backend.retain(&fixture.request).unwrap();
    fixture.backend.prepare(&fixture.request).unwrap();
    fixture.backend.drain(&fixture.request).unwrap();
    fixture
        .backend
        .select(&fixture.request, "installed-entry-2")
        .unwrap();

    let mut images = fixture.images();
    images.running = 2;
    images.active_rollout.as_mut().unwrap().status = ImageRolloutStatus::CandidateBooted;
    fixture.write_images(&images);
    fixture.backend.reconcile(&fixture.request).unwrap();
    fixture
        .backend
        .record_health(&fixture.request, status == ImageRolloutStatus::Succeeded)
        .unwrap();
    let provider_state = if status == ImageRolloutStatus::Succeeded {
        fixture.backend.hold(&fixture.request).unwrap()
    } else {
        fixture.backend.withdraw(&fixture.request).unwrap();
        images = fixture.images();
        images.running = 1;
        fixture.write_images(&images);
        fixture.backend.withdraw(&fixture.request).unwrap()
    };

    images = fixture.images();
    images.running = running;
    images.pending = None;
    images.active_rollout = None;
    images.last_rollout = Some(ImageRollout {
        schema: super::super::IMAGE_ROLLOUT_SCHEMA.into(),
        candidate: 2,
        prior: 1,
        state_version: "7".into(),
        status,
    });
    fixture.write_images(&images);
    provider_state
}

fn publish_retention_prefix(fixture: &Fixture, publications: usize) {
    if publications == 0 {
        return;
    }
    let directory = fixture
        .backend
        .execution_directory(&fixture.request)
        .unwrap();
    ensure_private_directory(
        directory
            .parent()
            .expect("execution directory has a parent"),
    )
    .unwrap();
    ensure_private_directory(&directory).unwrap();
    let roots = [
        (
            "predecessor-toplevel",
            fixture.request.predecessor.toplevel.as_str(),
        ),
        (
            "predecessor-executor",
            fixture.request.predecessor.executor.as_str(),
        ),
        (
            "candidate-toplevel",
            fixture.request.candidate.toplevel.as_str(),
        ),
        (
            "candidate-executor",
            fixture.request.candidate.executor.as_str(),
        ),
    ];
    for (index, (name, target)) in roots.into_iter().enumerate() {
        if publications > index {
            install_exact_root(&directory.join(name), target).unwrap();
        }
    }
    if publications > 4 {
        fixture.backend.retain(&fixture.request).unwrap();
    }
}

#[test]
fn exhausted_boot_fallback_never_records_candidate_health() {
    let fixture = Fixture::new();
    fixture.backend.retain(&fixture.request).unwrap();
    fixture.backend.prepare(&fixture.request).unwrap();
    fixture.backend.drain(&fixture.request).unwrap();
    fixture
        .backend
        .select(&fixture.request, "installed-entry-2")
        .unwrap();
    fixture
        .backend
        .record_boot_failure(&fixture.request)
        .unwrap();

    let images = fixture.images();
    assert_eq!(images.running, 1);
    assert_eq!(
        images.active_rollout.as_ref().unwrap().status,
        ImageRolloutStatus::BootFailed
    );
    let state = fixture.backend.require_state(&fixture.request).unwrap();
    assert_eq!(state.phase, AbilityRolloutPhase::FallbackRetained);
    assert_eq!(
        state.outcome,
        Some(AbilityRolloutOutcome::PredecessorFallback)
    );
    assert_eq!(
        fixture.backend.observe(&fixture.request).unwrap(),
        PhysicalRolloutObservation::FallbackPendingCommit
    );
    fixture
        .backend
        .verify_boot_commit(&fixture.request, 1)
        .unwrap();
    fixture.backend.hold(&fixture.request).unwrap();
    assert!(
        fixture
            .backend
            .record_health(&fixture.request, false)
            .is_err()
    );
}

#[test]
fn exhausted_boot_cannot_replace_a_running_candidate_health_branch() {
    let fixture = Fixture::new();
    fixture.backend.retain(&fixture.request).unwrap();
    fixture.backend.prepare(&fixture.request).unwrap();
    fixture.backend.drain(&fixture.request).unwrap();
    fixture
        .backend
        .select(&fixture.request, "installed-entry-2")
        .unwrap();
    let mut images = fixture.images();
    images.running = 2;
    images.active_rollout.as_mut().unwrap().status = ImageRolloutStatus::CandidateBooted;
    fixture.write_images(&images);

    assert!(
        fixture
            .backend
            .record_boot_failure(&fixture.request)
            .is_err()
    );
    assert_eq!(
        fixture.images().active_rollout.unwrap().status,
        ImageRolloutStatus::CandidateBooted
    );
}

#[test]
fn retention_precedes_prepare_drain_and_selection() {
    let fixture = Fixture::new();
    assert!(fixture.backend.prepare(&fixture.request).is_err());
    fixture.backend.retain(&fixture.request).unwrap();
    fixture.backend.prepare(&fixture.request).unwrap();
    fixture.backend.drain(&fixture.request).unwrap();
    fixture
        .backend
        .select(&fixture.request, "installed-entry-2")
        .unwrap();

    let images = fixture.images();
    assert_eq!(images.pending, Some(2));
    assert_eq!(images.active_rollout.as_ref().unwrap().candidate, 2);
    assert_eq!(
        fixture.backend.observe(&fixture.request).unwrap(),
        PhysicalRolloutObservation::AwaitingBoot
    );
}

#[test]
fn retention_retry_completes_after_every_durable_publication_prefix() {
    for publications in 0..=5 {
        let fixture = Fixture::new();
        publish_retention_prefix(&fixture, publications);

        let state = fixture.backend.retain(&fixture.request).unwrap();
        assert_eq!(state.phase, AbilityRolloutPhase::Retained);
        fixture
            .backend
            .observe_operation(&fixture.request, "retain")
            .unwrap();
    }
}

#[test]
fn recovery_observes_partial_health_and_terminal_branches() {
    let fixture = Fixture::new();
    fixture.backend.retain(&fixture.request).unwrap();
    fixture.backend.prepare(&fixture.request).unwrap();
    fixture.backend.drain(&fixture.request).unwrap();
    fixture
        .backend
        .select(&fixture.request, "installed-entry-2")
        .unwrap();
    let mut images = fixture.images();
    images.running = 2;
    images.active_rollout.as_mut().unwrap().status = ImageRolloutStatus::CandidateBooted;
    fixture.write_images(&images);
    assert_eq!(
        fixture.backend.reconcile(&fixture.request).unwrap().phase,
        AbilityRolloutPhase::CandidateBooted
    );
    assert_eq!(
        fixture
            .backend
            .record_health(&fixture.request, true)
            .unwrap()
            .phase,
        AbilityRolloutPhase::CandidateBooted
    );
    assert_eq!(
        fixture
            .backend
            .require_state(&fixture.request)
            .unwrap()
            .phase,
        AbilityRolloutPhase::CandidateBooted
    );
    assert_eq!(
        fixture.backend.hold(&fixture.request).unwrap().phase,
        AbilityRolloutPhase::HealthyRetained
    );
    assert_eq!(
        fixture
            .backend
            .observe_operation(&fixture.request, "hold")
            .unwrap()
            .phase,
        AbilityRolloutPhase::HealthyRetained
    );
    fixture
        .backend
        .verify_boot_commit(&fixture.request, 2)
        .unwrap();

    // Boot commit runs after structured activation and turns the checked
    // health decision into the firmware and image-state terminal record.
    images.active_rollout = None;
    images.last_rollout = Some(ImageRollout {
        schema: super::super::IMAGE_ROLLOUT_SCHEMA.into(),
        candidate: 2,
        prior: 1,
        state_version: "7".into(),
        status: ImageRolloutStatus::Succeeded,
    });
    fixture.write_images(&images);
    assert_eq!(
        fixture
            .backend
            .observe_operation(&fixture.request, "hold")
            .unwrap()
            .phase,
        AbilityRolloutPhase::HealthyRetained
    );
}

#[test]
fn unhealthy_assessment_withdraws_before_fallback_can_commit() {
    let fixture = Fixture::new();
    fixture.backend.retain(&fixture.request).unwrap();
    fixture.backend.prepare(&fixture.request).unwrap();
    fixture.backend.drain(&fixture.request).unwrap();
    fixture
        .backend
        .select(&fixture.request, "installed-entry-2")
        .unwrap();

    let mut images = fixture.images();
    images.running = 2;
    images.active_rollout.as_mut().unwrap().status = ImageRolloutStatus::CandidateBooted;
    fixture.write_images(&images);
    fixture.backend.reconcile(&fixture.request).unwrap();
    let assessed = fixture
        .backend
        .record_health(&fixture.request, false)
        .unwrap();
    assert_eq!(assessed.phase, AbilityRolloutPhase::CandidateBooted);
    assert_eq!(
        assessed.outcome,
        Some(AbilityRolloutOutcome::CandidateUnhealthy)
    );
    assert!(fixture.backend.hold(&fixture.request).is_err());
    assert!(
        fixture
            .backend
            .verify_boot_commit(&fixture.request, 2)
            .is_err()
    );

    let withdrawing = fixture.backend.withdraw(&fixture.request).unwrap();
    assert_eq!(withdrawing.phase, AbilityRolloutPhase::CandidateBooted);
    assert_eq!(
        fixture.images().active_rollout.as_ref().unwrap().status,
        ImageRolloutStatus::HealthFailed
    );

    images = fixture.images();
    images.running = 1;
    fixture.write_images(&images);
    assert_eq!(
        fixture.backend.observe(&fixture.request).unwrap(),
        PhysicalRolloutObservation::FallbackPendingCommit
    );
    let withdrawn = fixture.backend.withdraw(&fixture.request).unwrap();
    assert_eq!(withdrawn.phase, AbilityRolloutPhase::FallbackRetained);
    assert_eq!(
        withdrawn.outcome,
        Some(AbilityRolloutOutcome::PredecessorFallback)
    );
    fixture.backend.hold(&fixture.request).unwrap();
    assert!(
        fixture
            .backend
            .observe_terminal_outcome(&fixture.request)
            .is_err(),
        "pending fallback must not authorize a retained no-op"
    );
    assert!(
        fixture.backend.retire(&fixture.request, 2_000).is_err(),
        "pending fallback must not authorize rollout-root retirement"
    );
    assert!(
        fixture
            .backend
            .preflight_operation(&fixture.request, "retire", 2_000)
            .is_err(),
        "pending fallback must reject retirement before effect acquisition"
    );
    assert_eq!(
        fixture
            .backend
            .require_state(&fixture.request)
            .unwrap()
            .phase,
        AbilityRolloutPhase::FallbackRetained
    );
    fixture
        .backend
        .verify_boot_commit(&fixture.request, 1)
        .unwrap();
}

#[test]
fn terminal_status_cannot_complete_before_the_matching_image_is_active() {
    let fixture = Fixture::new();
    fixture.backend.retain(&fixture.request).unwrap();
    fixture.backend.prepare(&fixture.request).unwrap();
    fixture.backend.drain(&fixture.request).unwrap();
    fixture
        .backend
        .select(&fixture.request, "installed-entry-2")
        .unwrap();

    let mut images = fixture.images();
    images.running = 2;
    images.active_rollout.as_mut().unwrap().status = ImageRolloutStatus::HealthFailed;
    fixture.write_images(&images);
    assert_eq!(
        fixture.backend.observe(&fixture.request).unwrap(),
        PhysicalRolloutObservation::CandidateBooted
    );
    assert!(fixture.backend.withdraw(&fixture.request).is_err());
    assert!(
        fixture
            .backend
            .record_health(&fixture.request, true)
            .is_err()
    );

    let terminal = images.active_rollout.take().unwrap();
    images.last_rollout = Some(ImageRollout {
        status: ImageRolloutStatus::Succeeded,
        ..terminal.clone()
    });
    images.running = 1;
    fixture.write_images(&images);
    assert!(fixture.backend.observe(&fixture.request).is_err());

    images.last_rollout = Some(ImageRollout {
        status: ImageRolloutStatus::HealthFailed,
        ..terminal
    });
    images.running = 2;
    fixture.write_images(&images);
    assert!(fixture.backend.observe(&fixture.request).is_err());
}

#[test]
fn stale_identity_and_early_retirement_fail_without_effects() {
    let fixture = Fixture::new();
    let mut stale = fixture.request.clone();
    stale.candidate.executor.push_str("-forged");
    assert!(fixture.backend.retain(&stale).is_err());
    assert!(
        !fixture
            .backend
            .image_profile
            .join(EXECUTION_DIRECTORY)
            .exists()
    );

    fixture.backend.retain(&fixture.request).unwrap();
    fixture.backend.prepare(&fixture.request).unwrap();
    assert!(fixture.backend.retire(&fixture.request, 1_999).is_err());
}

#[test]
fn preflight_rejects_stale_or_unbounded_fresh_rollouts() {
    let fixture = Fixture::new();
    fixture
        .backend
        .preflight_operation(&fixture.request, "retain", 1_000)
        .unwrap();
    assert!(
        fixture
            .backend
            .preflight_operation(&fixture.request, "retain", 2_000)
            .is_err()
    );
    let mut unbounded = fixture.request.clone();
    unbounded.retention_expires_at_millis = 1_000 + MAX_RETENTION_MILLIS + 1;
    assert!(
        fixture
            .backend
            .preflight_operation(&unbounded, "retain", 1_000)
            .is_err()
    );

    let mut images = fixture.images();
    images.running = 2;
    fixture.write_images(&images);
    assert!(
        fixture
            .backend
            .preflight_operation(&fixture.request, "retain", 1_000)
            .is_err()
    );
}

#[test]
fn retention_directories_are_private_and_roots_reject_regular_occupants() {
    let fixture = Fixture::new();
    let execution = fixture
        .backend
        .execution_directory(&fixture.request)
        .unwrap();
    ensure_private_directory(
        execution
            .parent()
            .expect("execution directory has a parent"),
    )
    .unwrap();
    ensure_private_directory(&execution).unwrap();
    let occupied = execution.join("predecessor-toplevel");
    fs::write(&occupied, "foreign").unwrap();

    assert!(fixture.backend.retain(&fixture.request).is_err());
    assert!(fs::symlink_metadata(&occupied).unwrap().is_file());
    assert_eq!(fs::read_to_string(&occupied).unwrap(), "foreign");
    assert_eq!(
        fs::symlink_metadata(&execution)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
}

#[test]
fn terminal_hold_recovery_rejects_tampered_retention_roots() {
    let tampered = Fixture::new();
    complete_terminal_rollout(&tampered, 1, ImageRolloutStatus::HealthFailed);
    let root = tampered
        .backend
        .execution_directory(&tampered.request)
        .unwrap()
        .join("predecessor-toplevel");
    fs::remove_file(&root).unwrap();
    symlink(&tampered.request.candidate.toplevel, &root).unwrap();
    let restarted = NativeImageRolloutBackend::new(tampered.backend.image_profile.clone());
    assert!(restarted.withdraw(&tampered.request).is_err());
    assert!(
        restarted
            .observe_operation(&tampered.request, "withdraw")
            .is_err()
    );
}

#[test]
fn read_only_postcondition_observation_never_updates_provider_state() {
    let fixture = Fixture::new();
    fixture.backend.retain(&fixture.request).unwrap();
    fixture.backend.prepare(&fixture.request).unwrap();
    let state_path = fixture
        .backend
        .execution_directory(&fixture.request)
        .unwrap()
        .join("state.json");
    let before = fs::read(&state_path).unwrap();

    let observed = fixture
        .backend
        .observe_operation(&fixture.request, "prepare")
        .unwrap();
    assert_eq!(observed.phase, AbilityRolloutPhase::Prepared);
    assert_eq!(fs::read(&state_path).unwrap(), before);
    assert!(
        fixture
            .backend
            .observe_operation(&fixture.request, "drain")
            .is_err()
    );
    assert_eq!(fs::read(&state_path).unwrap(), before);
}

#[test]
fn historical_retirement_remains_observable_after_a_later_image_boots() {
    let fixture = Fixture::new();
    complete_terminal_rollout(&fixture, 2, ImageRolloutStatus::Succeeded);
    fixture.backend.retire(&fixture.request, 2_000).unwrap();
    let mut images = fixture.images();
    let mut third = images.generations[1].clone();
    third.number = 3;
    third.toplevel = "/nix/store/33333333333333333333333333333333-third-image".into();
    aos_package_manager::store::create_image_gc_roots(
        &fixture.backend.image_profile.join("image-gen-3"),
        &third,
    )
    .unwrap();
    images.generations.push(third);
    images.running = 3;
    fixture.write_images(&images);

    let observed = fixture
        .backend
        .observe_operation(&fixture.request, "retire")
        .unwrap();
    assert_eq!(observed.phase, AbilityRolloutPhase::Retired);
    assert_eq!(
        observed.outcome,
        Some(AbilityRolloutOutcome::CandidateHealthy)
    );
    assert!(
        fixture
            .backend
            .preflight_operation(&fixture.request, "select", 2_000)
            .is_err()
    );
}

#[test]
fn ordinary_retirement_requires_actual_boot_and_expired_retention() {
    let mut fixture = Fixture::new();
    fixture.request.candidate.executor = fixture.request.predecessor.executor.clone();
    let mut images = fixture.images();
    images.generations[1].native_executor_ref = fixture.request.candidate.executor.clone();
    fixture.write_images(&images);
    let executor_root = fixture
        .backend
        .image_profile
        .join("image-gen-2/native-executor");
    fs::remove_file(&executor_root).unwrap();
    std::os::unix::fs::symlink(&fixture.request.candidate.executor, &executor_root).unwrap();

    fixture.backend.retain(&fixture.request).unwrap();
    fixture.backend.prepare(&fixture.request).unwrap();
    fixture
        .backend
        .select_unqualified(&fixture.request)
        .unwrap();
    assert!(
        fixture
            .backend
            .preflight_operation(&fixture.request, "retire", 2_000)
            .is_err()
    );
    images = fixture.images();
    images.running = 2;
    images.pending = None;
    fixture.write_images(&images);
    assert!(fixture.backend.retire(&fixture.request, 1_999).is_err());

    let retired = fixture.backend.retire(&fixture.request, 2_000).unwrap();
    assert_eq!(retired.phase, AbilityRolloutPhase::Retired);
    assert_eq!(retired.outcome, None);
    fixture
        .backend
        .observe_operation(&fixture.request, "retire")
        .unwrap();
    assert_eq!(
        fs::read_link(fixture.backend.image_profile.join("image-gen-2/toplevel")).unwrap(),
        Path::new(&fixture.request.candidate.toplevel)
    );
}

#[test]
fn retirement_removes_rollout_roots_without_hiding_the_active_generation() {
    let fixture = Fixture::new();
    let terminal = complete_terminal_rollout(&fixture, 2, ImageRolloutStatus::Succeeded);
    assert_eq!(
        terminal.outcome,
        Some(AbilityRolloutOutcome::CandidateHealthy)
    );

    fixture.backend.retire(&fixture.request, 2_000).unwrap();
    fixture
        .backend
        .preflight_operation(&fixture.request, "retire", 2_000)
        .unwrap();

    let execution = fixture
        .backend
        .execution_directory(&fixture.request)
        .unwrap();
    assert!(
        execution
            .join("predecessor-toplevel")
            .symlink_metadata()
            .is_err()
    );
    for identity in ["candidate", "predecessor"] {
        for suffix in ["toplevel", "executor"] {
            assert!(
                execution
                    .join(format!("{identity}-{suffix}"))
                    .symlink_metadata()
                    .is_err()
            );
        }
    }
    assert_eq!(
        fs::read_link(fixture.backend.image_profile.join("image-gen-2/toplevel")).unwrap(),
        Path::new(&fixture.request.candidate.toplevel)
    );

    let restarted = NativeImageRolloutBackend::new(fixture.backend.image_profile.clone());
    let recovered = restarted
        .observe_operation(&fixture.request, "retire")
        .unwrap();
    assert_eq!(recovered.phase, AbilityRolloutPhase::Retired);
    assert_eq!(
        recovered.outcome,
        Some(AbilityRolloutOutcome::CandidateHealthy)
    );
}

#[test]
fn retirement_resumes_after_partial_rollout_root_cleanup() {
    let fixture = Fixture::new();
    let mut terminal = complete_terminal_rollout(&fixture, 2, ImageRolloutStatus::Succeeded);
    terminal.phase = AbilityRolloutPhase::Retiring;
    fixture.backend.write_state(&terminal).unwrap();

    let execution = fixture
        .backend
        .execution_directory(&fixture.request)
        .unwrap();
    remove_file_durable(&execution.join("candidate-toplevel")).unwrap();
    let retired = fixture.backend.retire(&fixture.request, 2_000).unwrap();
    assert_eq!(retired.phase, AbilityRolloutPhase::Retired);
    fixture
        .backend
        .observe_operation(&fixture.request, "retire")
        .unwrap();
}

#[test]
fn fallback_retirement_preserves_the_predecessor_outcome_after_restart() {
    let fixture = Fixture::new();
    let terminal = complete_terminal_rollout(&fixture, 1, ImageRolloutStatus::HealthFailed);
    assert_eq!(
        terminal.outcome,
        Some(AbilityRolloutOutcome::PredecessorFallback)
    );

    fixture.backend.retire(&fixture.request, 2_000).unwrap();
    let restarted = NativeImageRolloutBackend::new(fixture.backend.image_profile.clone());
    let recovered = restarted
        .observe_operation(&fixture.request, "retire")
        .unwrap();
    assert_eq!(recovered.phase, AbilityRolloutPhase::Retired);
    assert_eq!(
        recovered.outcome,
        Some(AbilityRolloutOutcome::PredecessorFallback)
    );

    let execution = fixture
        .backend
        .execution_directory(&fixture.request)
        .unwrap();
    for identity in ["candidate", "predecessor"] {
        for suffix in ["toplevel", "executor"] {
            assert!(
                execution
                    .join(format!("{identity}-{suffix}"))
                    .symlink_metadata()
                    .is_err()
            );
        }
    }
    assert_eq!(
        fs::read_link(fixture.backend.image_profile.join("image-gen-1/toplevel")).unwrap(),
        Path::new(&fixture.request.predecessor.toplevel)
    );
}
