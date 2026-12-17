//! Checkpoint and network-outcome tests for fault execution.

mod cross_domain_campaign;
mod future_overrides;
mod replay;
pub(super) mod support;

use super::*;
use support::*;

#[test]
fn production_preview_treats_a_future_partition_pulse_as_inactive() {
    let plan = future_pulse_plan();
    let owner = OwnedFaultExecutionRuntime::new(
        plan,
        Arc::new(NoArtifacts),
        SignalBoundarySnapshot::default(),
        ContentHash::from_bytes(b"future-partition-pulse-preview"),
        manifests(),
    )
    .unwrap_or_else(|error| panic!("future pulse owner: {error}"));
    let initial_checkpoint = owner
        .checkpoint()
        .content_id()
        .unwrap_or_else(|error| panic!("initial checkpoint: {error}"));

    let before_start = owner
        .preview_boundary(
            FaultCoordinate {
                virtual_ticks: 0,
                retired_instructions: None,
            },
            0,
        )
        .unwrap_or_else(|error| panic!("zero-time production preview: {error}"));
    assert!(before_start.actions.is_empty());
    assert_eq!(
        owner
            .checkpoint()
            .content_id()
            .unwrap_or_else(|error| panic!("checkpoint after preview: {error}")),
        initial_checkpoint
    );

    let at_start = owner
        .preview_boundary(
            FaultCoordinate {
                virtual_ticks: 8_000_000_000,
                retired_instructions: None,
            },
            0,
        )
        .unwrap_or_else(|error| panic!("active production preview: {error}"));
    assert_eq!(at_start.actions.len(), 1);
}

#[test]
fn execution_checkpoint_restores_the_same_adapter_contributions() {
    let plan = test_plan();
    let seed = ContentHash::from_bytes(b"scenario-seed");
    let mut runtime = FaultExecutionRuntime::new(
        &plan,
        &NoArtifacts,
        SignalBoundarySnapshot::default(),
        seed,
        manifests(),
    )
    .unwrap_or_else(|error| panic!("execution runtime: {error}"));
    let evaluation = runtime
        .evaluate_boundary(
            FaultCoordinate {
                virtual_ticks: 0,
                retired_instructions: None,
            },
            0,
        )
        .unwrap_or_else(|error| panic!("boundary: {error}"));
    assert_eq!(evaluation.actions.len(), 1);
    let checkpoint = runtime
        .checkpoint()
        .unwrap_or_else(|error| panic!("checkpoint: {error}"));
    let restored =
        FaultExecutionRuntime::restore(&plan, &NoArtifacts, seed, manifests(), &checkpoint)
            .unwrap_or_else(|error| panic!("restore: {error}"));
    assert_eq!(
        restored.adapter(FaultAdapter::Network).composition_groups(),
        runtime.adapter(FaultAdapter::Network).composition_groups()
    );
}

#[test]
fn recorded_effects_execute_in_every_network_replay_mode() {
    let plan = test_plan();
    let seed = ContentHash::from_bytes(b"replay-seed");
    let coordinate = FaultCoordinate {
        virtual_ticks: 0,
        retired_instructions: None,
    };
    let mut recorder = FaultExecutionRuntime::new(
        &plan,
        &NoArtifacts,
        SignalBoundarySnapshot::default(),
        seed,
        manifests(),
    )
    .unwrap_or_else(|error| panic!("recording runtime: {error}"));
    recorder
        .evaluate_boundary(coordinate, 0)
        .unwrap_or_else(|error| panic!("recording boundary: {error}"));

    for mode in [
        FaultReplayMode::RecomputedCause,
        FaultReplayMode::LockedEffect,
    ] {
        let trace = recorder
            .recorded_trace(mode)
            .unwrap_or_else(|error| panic!("recorded trace: {error}"));
        let expected_work_items = trace.work_items.clone();
        let mut replay = FaultExecutionRuntime::new(
            &plan,
            &NoArtifacts,
            SignalBoundarySnapshot::default(),
            seed,
            manifests(),
        )
        .unwrap_or_else(|error| panic!("replay runtime: {error}"));
        replay
            .install_replay(trace)
            .unwrap_or_else(|error| panic!("install replay: {error}"));
        let evaluation = replay
            .evaluate_boundary(coordinate, 0)
            .unwrap_or_else(|error| panic!("replay boundary: {error}"));
        assert_eq!(evaluation.actions.len(), 1);
        replay
            .verify_replay_exhausted()
            .unwrap_or_else(|error| panic!("replay exhaustion: {error}"));
        assert_eq!(
            replay
                .recorded_trace(mode)
                .unwrap_or_else(|error| panic!("replay recording: {error}"))
                .work_items,
            expected_work_items,
        );
        replay
            .checkpoint()
            .unwrap_or_else(|error| panic!("replay checkpoint: {error}"));
    }
}

#[test]
fn outcome_replay_aligns_a_frame_without_rederiving_its_model() {
    let plan = network_outcome_plan();
    let seed = ContentHash::from_bytes(b"network-outcome-replay");
    let coordinate = FaultCoordinate {
        virtual_ticks: 10,
        retired_instructions: None,
    };
    let opportunity = frame_opportunity(coordinate, 7);
    let mut recorder = FaultExecutionRuntime::new(
        &plan,
        &NoArtifacts,
        SignalBoundarySnapshot::default(),
        seed,
        manifests(),
    )
    .unwrap_or_else(|error| panic!("recording runtime: {error}"));
    recorder
        .evaluate_boundary(coordinate, 0)
        .unwrap_or_else(|error| panic!("recording boundary: {error}"));
    let pass = frame_opportunity_with_operation(coordinate, 6, FaultOperation::NetworkReceive);
    let passed = recorder
        .evaluate_opportunity(&pass, 1)
        .unwrap_or_else(|error| panic!("recording pass opportunity: {error}"));
    assert!(passed.actions.is_empty());
    let recorded = recorder
        .evaluate_opportunity(&opportunity, 2)
        .unwrap_or_else(|error| panic!("recording opportunity: {error}"));
    assert_eq!(recorded.actions.len(), 1);
    for alignment in [
        NetworkOutcomeAlignment::ExactFrameKey,
        NetworkOutcomeAlignment::ProducerDirectionSequence,
        NetworkOutcomeAlignment::ExactEventCoordinate,
        NetworkOutcomeAlignment::OrderedTimeBucket { width_nanos: 100 },
    ] {
        let trace = recorder
            .recorded_trace(FaultReplayMode::OutcomeOnlyNetwork(alignment))
            .unwrap_or_else(|error| panic!("outcome trace: {error}"));
        assert_eq!(trace.work_items.len(), 2);
        assert!(trace.work_items[0].records.is_empty());
        let replay_coordinate = if alignment == NetworkOutcomeAlignment::ExactEventCoordinate {
            coordinate
        } else {
            FaultCoordinate {
                virtual_ticks: 20,
                retired_instructions: None,
            }
        };
        let replay_opportunity = frame_opportunity(replay_coordinate, 7);
        let mut replay = FaultExecutionRuntime::new(
            &plan,
            &NoArtifacts,
            SignalBoundarySnapshot::default(),
            seed,
            manifests(),
        )
        .unwrap_or_else(|error| panic!("replay runtime: {error}"));
        replay
            .install_replay(trace)
            .unwrap_or_else(|error| panic!("install replay: {error}"));
        replay
            .evaluate_boundary(replay_coordinate, 0)
            .unwrap_or_else(|error| panic!("replay boundary: {error}"));
        let replay_pass =
            frame_opportunity_with_operation(replay_coordinate, 6, FaultOperation::NetworkReceive);
        let passed = replay
            .evaluate_opportunity(&replay_pass, 1)
            .unwrap_or_else(|error| panic!("replay pass opportunity: {error}"));
        assert!(passed.actions.is_empty());
        let outcome = replay
            .evaluate_opportunity(&replay_opportunity, 2)
            .unwrap_or_else(|error| panic!("replay opportunity: {error}"));
        assert_eq!(outcome.actions.len(), 1);
        assert_eq!(outcome.actions[0].effect, recorded.actions[0].effect);
        assert_eq!(
            outcome.actions[0].mapping_output,
            recorded.actions[0].mapping_output
        );
        assert_eq!(outcome.actions[0].coordinate, replay_coordinate);
        replay
            .verify_replay_exhausted()
            .unwrap_or_else(|error| panic!("replay exhaustion: {error}"));
    }
}

#[test]
fn owned_live_state_matches_reference_runtime_and_tracks_exact_checkpoint_bytes() {
    let plan = future_pulse_plan();
    let seed = ContentHash::from_bytes(b"owned-live-equivalence-and-cbor-size");
    let limits = plan.resource_limits();

    let mut owner = OwnedFaultExecutionRuntime::new(
        plan.clone(),
        Arc::new(NoArtifacts),
        SignalBoundarySnapshot::default(),
        seed,
        manifests(),
    )
    .unwrap_or_else(|error| panic!("owned runtime: {error}"));
    let mut reference = FaultExecutionRuntime::new(
        &plan,
        &NoArtifacts,
        SignalBoundarySnapshot::default(),
        seed,
        manifests(),
    )
    .unwrap_or_else(|error| panic!("reference runtime: {error}"));

    let mut owner_backend = HostFaultActionSink::new(limits);
    let mut reference_backend = HostFaultActionSink::new(limits);

    let assert_exact_match = |owner: &OwnedFaultExecutionRuntime,
                              reference: &FaultExecutionRuntime<'_>,
                              step: usize| {
        let owner_checkpoint = owner.checkpoint();
        let owner_bytes = owner_checkpoint
            .canonical_bytes()
            .unwrap_or_else(|error| panic!("owner canonical bytes at step {step}: {error}"));
        let tracked = owner
            .tracked_checkpoint_bytes()
            .unwrap_or_else(|error| panic!("tracked checkpoint bytes at step {step}: {error}"));
        assert_eq!(
            tracked,
            u64::try_from(owner_bytes.len())
                .unwrap_or_else(|error| panic!("byte length conversion: {error}")),
            "incremental CBOR length drifted at step {step}"
        );

        let reference_checkpoint = reference
            .checkpoint()
            .unwrap_or_else(|error| panic!("reference checkpoint at step {step}: {error}"));
        let reference_bytes = reference_checkpoint
            .canonical_bytes()
            .unwrap_or_else(|error| panic!("reference canonical bytes at step {step}: {error}"));
        assert_eq!(
            owner_bytes, reference_bytes,
            "checkpoint bytes diverged at step {step}"
        );
        assert_eq!(
            owner_checkpoint
                .content_id()
                .unwrap_or_else(|error| panic!("owner content id at step {step}: {error}")),
            reference_checkpoint
                .content_id()
                .unwrap_or_else(|error| panic!("reference content id at step {step}: {error}")),
            "checkpoint content id diverged at step {step}"
        );
    };

    assert_exact_match(&owner, &reference, 0);

    // Cross the CBOR 1-byte -> 2-byte array header threshold (23 -> 24 work items),
    // exercise pulse activation & deactivation, and mutate telemetry snapshots.
    let mut telemetry_snapshot = SignalBoundarySnapshot::default();
    telemetry_snapshot.telemetry.insert(
        SignalTelemetryKey {
            adapter: signal_id("network"),
            target: signal_id("segment-a"),
            field: signal_id("queue-depth"),
        },
        SignalValue::I64(42),
    );

    for step in 1..=28_u64 {
        if step == 5 {
            owner
                .set_boundary_snapshot(telemetry_snapshot.clone())
                .unwrap_or_else(|error| panic!("owner snapshot: {error}"));
            reference
                .set_boundary_snapshot(telemetry_snapshot.clone())
                .unwrap_or_else(|error| panic!("reference snapshot: {error}"));
            assert_exact_match(&owner, &reference, usize::try_from(step).unwrap_or(0));
        } else if step == 18 {
            owner
                .set_boundary_snapshot(SignalBoundarySnapshot::default())
                .unwrap_or_else(|error| panic!("owner clear snapshot: {error}"));
            reference
                .set_boundary_snapshot(SignalBoundarySnapshot::default())
                .unwrap_or_else(|error| panic!("reference clear snapshot: {error}"));
            assert_exact_match(&owner, &reference, usize::try_from(step).unwrap_or(0));
        }

        // Step ticks span before, during, and after the [8s, 10s) pulse window.
        let coordinate = FaultCoordinate {
            virtual_ticks: step * 500_000_000,
            retired_instructions: None,
        };
        let owner_eval = owner
            .evaluate_boundary_with_backend(coordinate, 0, &mut owner_backend)
            .unwrap_or_else(|error| panic!("owner boundary {step}: {error}"));
        let reference_eval = reference
            .evaluate_boundary_with_backend(coordinate, 0, &mut reference_backend)
            .unwrap_or_else(|error| panic!("reference boundary {step}: {error}"));
        assert_eq!(owner_eval, reference_eval);
        assert_exact_match(&owner, &reference, usize::try_from(step).unwrap_or(0));
    }

    assert_eq!(owner.recorded_effect_count(), 2);

    // Clone independence: advancing a clone must not mutate the original.
    let original_id = owner
        .checkpoint()
        .content_id()
        .unwrap_or_else(|error| panic!("original content id: {error}"));
    let mut forked = owner.clone();
    let mut forked_backend = owner_backend.clone();
    forked
        .evaluate_boundary_with_backend(
            FaultCoordinate {
                virtual_ticks: 30 * 500_000_000,
                retired_instructions: None,
            },
            0,
            &mut forked_backend,
        )
        .unwrap_or_else(|error| panic!("forked boundary: {error}"));
    assert_eq!(
        owner
            .checkpoint()
            .content_id()
            .unwrap_or_else(|error| panic!("original after fork mutation: {error}")),
        original_id
    );
    assert_ne!(
        forked
            .checkpoint()
            .content_id()
            .unwrap_or_else(|error| panic!("forked content id: {error}")),
        original_id
    );
    assert_eq!(
        forked
            .tracked_checkpoint_bytes()
            .unwrap_or_else(|error| panic!("forked tracked bytes: {error}")),
        u64::try_from(
            forked
                .checkpoint()
                .canonical_bytes()
                .unwrap_or_else(|error| panic!("forked bytes: {error}"))
                .len()
        )
        .unwrap_or_else(|error| panic!("forked length: {error}"))
    );

    // Restore from the checkpoint and continue advancing cleanly.
    let mut restored = OwnedFaultExecutionRuntime::restore(
        plan,
        Arc::new(NoArtifacts),
        seed,
        manifests(),
        owner.checkpoint().clone(),
    )
    .unwrap_or_else(|error| panic!("restore owned runtime: {error}"));
    assert_eq!(
        restored
            .checkpoint()
            .content_id()
            .unwrap_or_else(|error| panic!("restored content id: {error}")),
        original_id
    );
    assert_eq!(
        restored.recorded_effect_count(),
        owner.recorded_effect_count()
    );
    restored
        .evaluate_boundary_with_backend(
            FaultCoordinate {
                virtual_ticks: 30 * 500_000_000,
                retired_instructions: None,
            },
            0,
            &mut owner_backend,
        )
        .unwrap_or_else(|error| panic!("restored step: {error}"));
    assert_eq!(
        restored
            .checkpoint()
            .content_id()
            .unwrap_or_else(|error| panic!("restored advanced content id: {error}")),
        forked
            .checkpoint()
            .content_id()
            .unwrap_or_else(|error| panic!("forked content id: {error}"))
    );
}
