//! Replay authentication and checkpoint-capacity tests for fault execution.

use super::test_support::*;
use super::*;

#[test]
fn resolved_effect_trace_public_decode_round_trips_nonempty_and_applies_authored_limits() {
    let plan = test_plan();
    let seed = ContentHash::from_bytes(b"resolved-trace-public-decode");
    let mut recorder = FaultExecutionRuntime::new(
        &plan,
        &NoArtifacts,
        SignalBoundarySnapshot::default(),
        seed,
        manifests(),
    )
    .unwrap_or_else(|error| panic!("recorder: {error}"));
    recorder
        .evaluate_boundary(
            FaultCoordinate {
                virtual_ticks: 0,
                retired_instructions: None,
            },
            0,
        )
        .unwrap_or_else(|error| panic!("recording boundary: {error}"));
    let item = recorder
        .recorded_work_items
        .first()
        .cloned()
        .unwrap_or_else(|| panic!("recording must produce one work item"));
    assert_eq!(item.records.len(), 1);

    let trace = ResolvedEffectTrace {
        mode: FaultReplayMode::LockedEffect,
        work_items: vec![item.clone()],
        cursor: 0,
    };
    let bytes = trace
        .canonical_bytes()
        .unwrap_or_else(|error| panic!("nonempty trace should encode: {error}"));
    assert_eq!(
        ResolvedEffectTrace::from_canonical_bytes(&bytes, FaultResourceLimits::default()),
        Ok(trace)
    );

    let oversized = ResolvedEffectTrace {
        mode: FaultReplayMode::LockedEffect,
        work_items: vec![item.clone(), item],
        cursor: 0,
    };
    let oversized_bytes = oversized
        .canonical_bytes()
        .unwrap_or_else(|error| panic!("oversized trace fixture should encode: {error}"));
    let limits = FaultResourceLimits {
        thin_replay_events: 2,
        resolved_effect_records: 1,
        ..FaultResourceLimits::default()
    };
    assert!(matches!(
        ResolvedEffectTrace::from_canonical_bytes(&oversized_bytes, limits),
        Err(FaultRuntimeError::ResourceLimit(
            FaultResourceLimitError::Exceeded {
                field: "resolved_effect_records",
                current: 1,
                requested: 1,
                configured: 1,
                ..
            }
        ))
    ));
}

#[test]
fn signal_preflight_charges_campaign_records_against_one_authored_limit() {
    let base = test_plan();
    let limits = FaultResourceLimits {
        resolved_effect_records: 2,
        ..FaultResourceLimits::default()
    };
    let plan = FaultSignalPlan::new(base.programs().to_vec(), base.bindings().to_vec(), limits)
        .unwrap_or_else(|error| panic!("limited plan: {error}"));
    let mut owner = OwnedFaultExecutionRuntime::new(
        plan,
        Arc::new(NoArtifacts),
        SignalBoundarySnapshot::default(),
        ContentHash::from_bytes(b"shared-effect-budget"),
        manifests(),
    )
    .unwrap_or_else(|error| panic!("owner: {error}"));
    let mut backend = HostFaultActionSink::new(limits);
    owner.set_external_effect_count(2);
    assert!(matches!(
        owner.evaluate_boundary_with_backend(
            FaultCoordinate {
                virtual_ticks: 0,
                retired_instructions: None,
            },
            0,
            &mut backend,
        ),
        Err(FaultExecutionError::Runtime(
            FaultRuntimeError::ResourceLimit(FaultResourceLimitError::Exceeded {
                field: "resolved_effect_records",
                current: 2,
                requested: 1,
                configured: 2,
                ..
            })
        ))
    ));
    assert_eq!(owner.recorded_effect_count(), 0);
    assert!(backend.state().is_empty());

    owner.set_external_effect_count(1);
    owner
        .evaluate_boundary_with_backend(
            FaultCoordinate {
                virtual_ticks: 0,
                retired_instructions: None,
            },
            0,
            &mut backend,
        )
        .unwrap_or_else(|error| panic!("one remaining record should admit: {error}"));
    assert_eq!(owner.recorded_effect_count(), 1);
}

#[test]
fn recomputed_replay_rejects_a_derivation_continuation_mismatch() {
    let plan = test_plan();
    let seed = ContentHash::from_bytes(b"recomputed-derivation-mismatch");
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
    .unwrap_or_else(|error| panic!("recorder: {error}"));
    recorder
        .evaluate_boundary(coordinate, 0)
        .unwrap_or_else(|error| panic!("recording boundary: {error}"));
    let mut trace = recorder
        .recorded_trace(FaultReplayMode::RecomputedCause)
        .unwrap_or_else(|error| panic!("trace: {error}"));
    let tampered = ContentHash::from_bytes(b"tampered");
    trace.work_items[0].derivation_fingerprint = tampered;
    for record in &mut trace.work_items[0].records {
        record.derivation_fingerprint = tampered;
    }
    let mut replay = FaultExecutionRuntime::new(
        &plan,
        &NoArtifacts,
        SignalBoundarySnapshot::default(),
        seed,
        manifests(),
    )
    .unwrap_or_else(|error| panic!("replay: {error}"));
    replay
        .install_replay(trace)
        .unwrap_or_else(|error| panic!("install: {error}"));
    assert!(matches!(
        replay.evaluate_boundary(coordinate, 0),
        Err(FaultExecutionError::Binding(BindingRuntimeError::Runtime(
            FaultRuntimeError::ReplayMismatch { .. }
        )))
    ));
    assert_eq!(replay.replay.as_ref().map(|trace| trace.cursor), Some(0));
}

#[test]
fn recomputed_replay_authenticates_a_zero_action_work_item() {
    let plan = network_outcome_plan();
    let seed = ContentHash::from_bytes(b"zero-action-recomputed-replay");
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
    .unwrap_or_else(|error| panic!("recorder: {error}"));
    let evaluation = recorder
        .evaluate_boundary(coordinate, 0)
        .unwrap_or_else(|error| panic!("zero-action boundary: {error}"));
    assert!(evaluation.actions.is_empty());
    let mut trace = recorder
        .recorded_trace(FaultReplayMode::RecomputedCause)
        .unwrap_or_else(|error| panic!("trace: {error}"));
    assert_eq!(trace.work_items.len(), 1);
    assert!(trace.work_items[0].records.is_empty());
    trace.work_items[0].derivation_fingerprint = ContentHash::from_bytes(b"tampered");

    let mut replay = FaultExecutionRuntime::new(
        &plan,
        &NoArtifacts,
        SignalBoundarySnapshot::default(),
        seed,
        manifests(),
    )
    .unwrap_or_else(|error| panic!("replay: {error}"));
    replay
        .install_replay(trace)
        .unwrap_or_else(|error| panic!("install: {error}"));
    assert!(matches!(
        replay.evaluate_boundary(coordinate, 0),
        Err(FaultExecutionError::Binding(BindingRuntimeError::Runtime(
            FaultRuntimeError::ReplayMismatch { .. }
        )))
    ));
}

#[test]
fn complete_checkpoint_identity_and_aggregate_limit_cover_nested_state() {
    let plan = test_plan();
    let seed = ContentHash::from_bytes(b"checkpoint-identity-seed");
    let mut runtime = FaultExecutionRuntime::new(
        &plan,
        &NoArtifacts,
        SignalBoundarySnapshot::default(),
        seed,
        manifests(),
    )
    .unwrap_or_else(|error| panic!("runtime: {error}"));
    runtime
        .evaluate_boundary(
            FaultCoordinate {
                virtual_ticks: 0,
                retired_instructions: None,
            },
            0,
        )
        .unwrap_or_else(|error| panic!("boundary: {error}"));
    let checkpoint = runtime
        .checkpoint()
        .unwrap_or_else(|error| panic!("checkpoint: {error}"));
    let identity = checkpoint
        .content_id()
        .unwrap_or_else(|error| panic!("identity: {error}"));
    let bytes = checkpoint
        .canonical_bytes()
        .unwrap_or_else(|error| panic!("checkpoint bytes: {error}"));
    let restored = FaultRuntimeCheckpoint::from_canonical_bytes(&bytes, &plan, seed)
        .unwrap_or_else(|error| panic!("checkpoint decode: {error}"));
    assert_eq!(restored, checkpoint);
    assert_eq!(
        restored
            .canonical_bytes()
            .unwrap_or_else(|error| panic!("restored bytes: {error}")),
        bytes
    );

    let mut noncurrent = checkpoint.clone();
    noncurrent.semantic_version = 0;
    noncurrent.binding_runtime.semantic_version = 0;
    let noncurrent_bytes = noncurrent
        .canonical_bytes()
        .unwrap_or_else(|error| panic!("noncurrent checkpoint fixture: {error}"));
    assert_eq!(
        FaultRuntimeCheckpoint::from_canonical_bytes(&noncurrent_bytes, &plan, seed),
        Err(FaultRuntimeError::VersionOrIdentityMismatch)
    );

    let mut trailing = bytes;
    trailing.push(0);
    assert!(FaultRuntimeCheckpoint::from_canonical_bytes(&trailing, &plan, seed).is_err());

    let limited_bytes = checkpoint
        .canonical_bytes()
        .unwrap_or_else(|error| panic!("limited checkpoint fixture: {error}"));
    let configured = u64::try_from(limited_bytes.len() - 1)
        .unwrap_or_else(|error| panic!("limited checkpoint length: {error}"));
    let limited_plan = FaultSignalPlan::new(
        plan.programs().to_vec(),
        plan.bindings().to_vec(),
        FaultResourceLimits {
            fat_checkpoint_bytes: configured,
            ..plan.resource_limits()
        },
    )
    .unwrap_or_else(|error| panic!("limited checkpoint plan: {error}"));
    assert_eq!(
        FaultRuntimeCheckpoint::from_canonical_bytes(&limited_bytes, &limited_plan, seed),
        Err(FaultRuntimeError::ResourceLimit(
            FaultResourceLimitError::Exceeded {
                field: "fat_checkpoint_bytes",
                current: 0,
                requested: configured + 1,
                configured,
                hard: FaultResourceLimits::compiled_maximum().fat_checkpoint_bytes,
            }
        ))
    );

    let mut mutated = checkpoint.clone();
    mutated.poisoned = true;
    assert_ne!(
        mutated
            .content_id()
            .unwrap_or_else(|error| panic!("mutated identity: {error}")),
        identity
    );
    let mut mutated = checkpoint.clone();
    mutated.binding_runtime.scheduler_cursor = Some(FaultSchedulerCursor {
        virtual_ticks: 1,
        same_coordinate_sequence: 0,
    });
    assert_ne!(
        mutated
            .content_id()
            .unwrap_or_else(|error| panic!("mutated identity: {error}")),
        identity
    );
    let mut mutated = checkpoint.clone();
    mutated.recorded_work_items[0].records[0].evidence_digest = ContentHash::from_bytes(b"changed");
    assert_ne!(
        mutated
            .content_id()
            .unwrap_or_else(|error| panic!("mutated identity: {error}")),
        identity
    );
    let mut mutated = checkpoint;
    mutated.resource_limits.fat_checkpoint_bytes = 1;
    assert!(matches!(
        mutated.canonical_bytes(),
        Err(FaultRuntimeError::ResourceLimit(_))
    ));
}

#[test]
fn fault_runtime_checkpoint_preflights_authored_record_count_before_decode() {
    let base = test_plan();
    let limits = FaultResourceLimits {
        thin_replay_events: 2,
        resolved_effect_records: 1,
        ..base.resource_limits()
    };
    let plan = FaultSignalPlan::new(base.programs().to_vec(), base.bindings().to_vec(), limits)
        .unwrap_or_else(|error| panic!("limited plan: {error}"));
    let seed = ContentHash::from_bytes(b"durable-checkpoint-record-preflight");
    let mut runtime = FaultExecutionRuntime::new(
        &plan,
        &NoArtifacts,
        SignalBoundarySnapshot::default(),
        seed,
        manifests(),
    )
    .unwrap_or_else(|error| panic!("runtime: {error}"));
    runtime
        .evaluate_boundary(
            FaultCoordinate {
                virtual_ticks: 0,
                retired_instructions: None,
            },
            0,
        )
        .unwrap_or_else(|error| panic!("boundary: {error}"));
    let mut checkpoint = runtime
        .checkpoint()
        .unwrap_or_else(|error| panic!("checkpoint: {error}"));
    let item = checkpoint
        .recorded_work_items
        .first()
        .cloned()
        .unwrap_or_else(|| panic!("recording must produce one work item"));
    assert_eq!(item.records.len(), 1);
    checkpoint.recorded_work_items.push(item);

    let mut hostile = Vec::new();
    ciborium::ser::into_writer(&checkpoint, &mut hostile)
        .unwrap_or_else(|error| panic!("hostile checkpoint fixture: {error}"));
    assert!(matches!(
        FaultRuntimeCheckpoint::from_canonical_bytes(&hostile, &plan, seed),
        Err(FaultRuntimeError::ResourceLimit(
            FaultResourceLimitError::Exceeded {
                field: "resolved_effect_records",
                current: 1,
                requested: 1,
                configured: 1,
                ..
            }
        ))
    ));
}

#[test]
fn failed_replay_installation_leaves_the_owned_continuation_unchanged() {
    let base = test_plan();
    let seed = ContentHash::from_bytes(b"atomic-replay-install");
    let initial = OwnedFaultExecutionRuntime::new(
        base.clone(),
        Arc::new(NoArtifacts),
        SignalBoundarySnapshot::default(),
        seed,
        manifests(),
    )
    .unwrap_or_else(|error| panic!("initial owner: {error}"));
    let initial_size = initial
        .checkpoint()
        .canonical_bytes()
        .unwrap_or_else(|error| panic!("initial bytes: {error}"))
        .len();
    let limits = FaultResourceLimits {
        fat_checkpoint_bytes: u64::try_from(initial_size + 256)
            .unwrap_or_else(|error| panic!("test checkpoint size: {error}")),
        ..FaultResourceLimits::default()
    };
    let plan = FaultSignalPlan::new(base.programs().to_vec(), base.bindings().to_vec(), limits)
        .unwrap_or_else(|error| panic!("limited plan: {error}"));
    let mut owner = OwnedFaultExecutionRuntime::new(
        plan,
        Arc::new(NoArtifacts),
        SignalBoundarySnapshot::default(),
        seed,
        manifests(),
    )
    .unwrap_or_else(|error| panic!("limited owner: {error}"));
    let before = owner
        .checkpoint()
        .content_id()
        .unwrap_or_else(|error| panic!("before identity: {error}"));
    let mut recorder = FaultExecutionRuntime::new(
        &base,
        &NoArtifacts,
        SignalBoundarySnapshot::default(),
        seed,
        manifests(),
    )
    .unwrap_or_else(|error| panic!("recorder: {error}"));
    recorder
        .evaluate_boundary(
            FaultCoordinate {
                virtual_ticks: 0,
                retired_instructions: None,
            },
            0,
        )
        .unwrap_or_else(|error| panic!("recording boundary: {error}"));
    let work_item = recorder
        .recorded_work_items
        .first()
        .cloned()
        .unwrap_or_else(|| panic!("recording must contain one action"));
    let trace = ResolvedEffectTrace {
        mode: FaultReplayMode::LockedEffect,
        work_items: vec![work_item; 8],
        cursor: 0,
    };
    assert!(owner.install_replay(trace).is_err());
    assert!(owner.checkpoint().replay.is_none());
    assert_eq!(
        owner
            .checkpoint()
            .content_id()
            .unwrap_or_else(|error| panic!("after identity: {error}")),
        before
    );
}

#[test]
fn checkpoint_growth_is_rejected_before_the_live_backend_commits() {
    let base = test_plan();
    let seed = ContentHash::from_bytes(b"precommit-checkpoint-capacity");
    let initial = OwnedFaultExecutionRuntime::new(
        base.clone(),
        Arc::new(NoArtifacts),
        SignalBoundarySnapshot::default(),
        seed,
        manifests(),
    )
    .unwrap_or_else(|error| panic!("initial owner: {error}"));
    let initial_size = initial
        .checkpoint()
        .canonical_bytes()
        .unwrap_or_else(|error| panic!("initial bytes: {error}"))
        .len();
    let limits = FaultResourceLimits {
        fat_checkpoint_bytes: u64::try_from(initial_size + 64)
            .unwrap_or_else(|error| panic!("test checkpoint size: {error}")),
        ..FaultResourceLimits::default()
    };
    let plan = FaultSignalPlan::new(base.programs().to_vec(), base.bindings().to_vec(), limits)
        .unwrap_or_else(|error| panic!("limited plan: {error}"));
    let mut owner = OwnedFaultExecutionRuntime::new(
        plan,
        Arc::new(NoArtifacts),
        SignalBoundarySnapshot::default(),
        seed,
        manifests(),
    )
    .unwrap_or_else(|error| panic!("limited owner: {error}"));
    let before = owner
        .checkpoint()
        .content_id()
        .unwrap_or_else(|error| panic!("before identity: {error}"));
    let mut backend = HostFaultActionSink::new(limits);
    assert!(
        owner
            .evaluate_boundary_with_backend(
                FaultCoordinate {
                    virtual_ticks: 0,
                    retired_instructions: None,
                },
                0,
                &mut backend,
            )
            .is_err()
    );
    assert!(backend.state().is_empty());
    assert_eq!(
        owner
            .checkpoint()
            .content_id()
            .unwrap_or_else(|error| panic!("after identity: {error}")),
        before
    );
}

struct FailingActionSink {
    mode: FailingSinkMode,
    prepared: Option<ContentHash>,
}

enum FailingSinkMode {
    RejectPrepare,
    RejectCommit,
    FatalCommit,
}

impl FailingActionSink {
    const fn new(mode: FailingSinkMode) -> Self {
        Self {
            mode,
            prepared: None,
        }
    }
}

impl FaultActionSink for FailingActionSink {
    fn prepare_batch(
        &mut self,
        actions: &[ResolvedBindingAction],
    ) -> Result<PreparedActionBatch, Box<RejectedActionBatch>> {
        if matches!(self.mode, FailingSinkMode::RejectPrepare) {
            return Err(Box::new(RejectedActionBatch {
                error: FaultRuntimeError::AdapterActionMismatch,
                observations: Vec::new(),
                rejected_action: actions.first().map(ResolvedBindingAction::id),
            }));
        }
        let transaction = ContentHash::from_bytes(b"failing-sink-prepared-tx");
        self.prepared = Some(transaction);
        let results = actions
            .iter()
            .map(|action| PreparedActionResult {
                action: action.id(),
                precondition: Some(ContentHash::from_bytes(b"failing-sink-before")),
                observation: FaultObservation {
                    semantic_version: FAULT_RUNTIME_STATE_VERSION,
                    kind: FaultObservationKind::BindingActivation,
                    coordinate: action.coordinate,
                    binding: Some(action.binding.clone()),
                    target: Some(action.target.clone()),
                    opportunity: action.opportunity,
                    evidence: ContentHash::from_bytes(b"failing-sink-after"),
                },
            })
            .collect();
        Ok(PreparedActionBatch {
            transaction,
            results,
        })
    }

    fn abort_batch(&mut self, transaction: ContentHash) -> Result<(), FaultRuntimeError> {
        if self.prepared == Some(transaction) {
            self.prepared = None;
            Ok(())
        } else {
            Err(FaultRuntimeError::UnknownAdapterTransaction)
        }
    }

    fn commit_batch(
        &mut self,
        transaction: ContentHash,
    ) -> Result<PreparedActionBatch, FaultActionCommitError> {
        if self.prepared.take() != Some(transaction) {
            return Err(FaultActionCommitError::Fatal(
                FaultRuntimeError::UnknownAdapterTransaction,
            ));
        }
        match self.mode {
            FailingSinkMode::RejectCommit => Err(FaultActionCommitError::Rejected(Box::new(
                RejectedActionBatch {
                    error: FaultRuntimeError::AdapterActionMismatch,
                    observations: Vec::new(),
                    rejected_action: None,
                },
            ))),
            FailingSinkMode::FatalCommit => Err(FaultActionCommitError::Fatal(
                FaultRuntimeError::AdapterTransactionRollback,
            )),
            FailingSinkMode::RejectPrepare => Err(FaultActionCommitError::Fatal(
                FaultRuntimeError::UnknownAdapterTransaction,
            )),
        }
    }
}

#[test]
fn owned_live_replay_tracks_exact_checkpoint_bytes_across_cursor_threshold() {
    let plan = future_pulse_plan();
    let seed = ContentHash::from_bytes(b"owned-live-replay-cursor-cbor-threshold");
    let limits = plan.resource_limits();

    let mut recorder = OwnedFaultExecutionRuntime::new(
        plan.clone(),
        Arc::new(NoArtifacts),
        SignalBoundarySnapshot::default(),
        seed,
        manifests(),
    )
    .unwrap_or_else(|error| panic!("recorder: {error}"));
    let mut record_backend = HostFaultActionSink::new(limits);

    // 26 steps cross the CBOR 1-byte -> 2-byte threshold at 23 -> 24 for both
    // `recorded_work_items.len()` and `replay.cursor`.
    for step in 0..26_u64 {
        recorder
            .evaluate_boundary_with_backend(
                FaultCoordinate {
                    virtual_ticks: step * 500_000_000,
                    retired_instructions: None,
                },
                0,
                &mut record_backend,
            )
            .unwrap_or_else(|error| panic!("record step {step}: {error}"));
    }

    for mode in [
        FaultReplayMode::RecomputedCause,
        FaultReplayMode::LockedEffect,
    ] {
        let trace = recorder
            .recorded_trace(mode)
            .unwrap_or_else(|error| panic!("recorded trace: {error}"));
        let mut replay = OwnedFaultExecutionRuntime::new(
            plan.clone(),
            Arc::new(NoArtifacts),
            SignalBoundarySnapshot::default(),
            seed,
            manifests(),
        )
        .unwrap_or_else(|error| panic!("replay owner: {error}"));
        replay
            .install_replay(trace)
            .unwrap_or_else(|error| panic!("install replay: {error}"));

        let assert_size_exact = |owner: &OwnedFaultExecutionRuntime, label: &str| {
            let actual = u64::try_from(
                owner
                    .checkpoint()
                    .canonical_bytes()
                    .unwrap_or_else(|error| panic!("canonical bytes ({label}): {error}"))
                    .len(),
            )
            .unwrap_or_else(|error| panic!("length conversion ({label}): {error}"));
            let tracked = owner
                .tracked_checkpoint_bytes()
                .unwrap_or_else(|error| panic!("tracked bytes ({label}): {error}"));
            assert_eq!(tracked, actual, "CBOR size drift at {label}");
        };

        assert_size_exact(&replay, "after install_replay");
        let mut replay_backend = HostFaultActionSink::new(limits);
        for step in 0..26_u64 {
            replay
                .evaluate_boundary_with_backend(
                    FaultCoordinate {
                        virtual_ticks: step * 500_000_000,
                        retired_instructions: None,
                    },
                    0,
                    &mut replay_backend,
                )
                .unwrap_or_else(|error| panic!("replay step {step}: {error}"));
            assert_size_exact(&replay, &format!("{mode:?} step {step}"));
        }
        replay
            .verify_replay_exhausted()
            .unwrap_or_else(|error| panic!("replay exhaustion: {error}"));
    }
}

#[test]
fn failed_mutations_roll_back_live_owned_runtime_bit_for_bit() {
    let plan = network_outcome_plan();
    let seed = ContentHash::from_bytes(b"owned-live-transactional-rollback");
    let limits = plan.resource_limits();

    let mut owner = OwnedFaultExecutionRuntime::new(
        plan.clone(),
        Arc::new(NoArtifacts),
        SignalBoundarySnapshot::default(),
        seed,
        manifests(),
    )
    .unwrap_or_else(|error| panic!("owner: {error}"));
    let mut healthy_backend = HostFaultActionSink::new(limits);

    // Advance one boundary and one opportunity so live history, binding state,
    // and adapters are all non-empty before injecting failures.
    let first_coord = FaultCoordinate {
        virtual_ticks: 100,
        retired_instructions: None,
    };
    owner
        .evaluate_boundary_with_backend(first_coord, 0, &mut healthy_backend)
        .unwrap_or_else(|error| panic!("initial boundary: {error}"));
    let first_opp = frame_opportunity(first_coord, 1);
    let first_eval = owner
        .evaluate_opportunity_with_backend(&first_opp, 1, &mut healthy_backend)
        .unwrap_or_else(|error| panic!("initial opportunity: {error}"));
    assert_eq!(first_eval.actions.len(), 1);
    assert_eq!(owner.recorded_effect_count(), 1);
    let _ = healthy_backend.state_mut().drain_impulses();

    let baseline_checkpoint = owner.checkpoint().clone();
    let baseline_bytes = baseline_checkpoint
        .canonical_bytes()
        .unwrap_or_else(|error| panic!("baseline bytes: {error}"));
    let baseline_id = baseline_checkpoint
        .content_id()
        .unwrap_or_else(|error| panic!("baseline content id: {error}"));
    let baseline_tracked = owner
        .tracked_checkpoint_bytes()
        .unwrap_or_else(|error| panic!("baseline tracked bytes: {error}"));

    let assert_unchanged = |owner: &OwnedFaultExecutionRuntime, context: &str| {
        assert!(!owner.is_poisoned(), "unexpected poison after {context}");
        assert_eq!(
            owner.recorded_effect_count(),
            1,
            "recorded_effect_count drifted after {context}"
        );
        assert_eq!(
            owner
                .tracked_checkpoint_bytes()
                .unwrap_or_else(|error| panic!("tracked bytes after {context}: {error}")),
            baseline_tracked,
            "tracked checkpoint bytes drifted after {context}"
        );
        let after = owner.checkpoint();
        assert_eq!(
            after, &baseline_checkpoint,
            "checkpoint struct mutated after {context}"
        );
        assert_eq!(
            after
                .canonical_bytes()
                .unwrap_or_else(|error| panic!("bytes after {context}: {error}")),
            baseline_bytes,
            "checkpoint bytes mutated after {context}"
        );
        assert_eq!(
            after
                .content_id()
                .unwrap_or_else(|error| panic!("id after {context}: {error}")),
            baseline_id,
            "checkpoint digest mutated after {context}"
        );
    };

    // 1. Non-monotone boundary must fail cleanly without mutating live state.
    assert!(
        owner
            .evaluate_boundary_with_backend(
                FaultCoordinate {
                    virtual_ticks: 50,
                    retired_instructions: None,
                },
                0,
                &mut healthy_backend,
            )
            .is_err()
    );
    assert_unchanged(&owner, "non-monotone boundary");

    // 2. Opportunity with backend prepare_batch rejection must roll back cleanly.
    let next_opp = frame_opportunity(
        FaultCoordinate {
            virtual_ticks: 100,
            retired_instructions: None,
        },
        2,
    );
    let mut reject_prepare = FailingActionSink::new(FailingSinkMode::RejectPrepare);
    assert!(
        owner
            .evaluate_opportunity_with_backend(&next_opp, 2, &mut reject_prepare)
            .is_err()
    );
    assert_unchanged(&owner, "backend prepare_batch rejection");

    // 3. Opportunity with backend commit_batch Rejected must roll back cleanly.
    let mut reject_commit = FailingActionSink::new(FailingSinkMode::RejectCommit);
    assert!(
        owner
            .evaluate_opportunity_with_backend(&next_opp, 2, &mut reject_commit)
            .is_err()
    );
    assert_unchanged(&owner, "backend commit_batch rejection");

    // 4. Opportunity before a future boundary (non-monotone seq / invalid opp) fails cleanly.
    let earlier_opp = frame_opportunity(
        FaultCoordinate {
            virtual_ticks: 50,
            retired_instructions: None,
        },
        3,
    );
    assert!(
        owner
            .evaluate_opportunity_with_backend(&earlier_opp, 0, &mut healthy_backend)
            .is_err()
    );
    assert_unchanged(&owner, "non-monotone opportunity");

    // 5. After all non-terminal failures, a valid step still commits normally.
    let mut recovery_clone = owner.clone();
    let mut recovery_backend = healthy_backend.clone();
    let recovered = recovery_clone
        .evaluate_opportunity_with_backend(&next_opp, 2, &mut recovery_backend)
        .unwrap_or_else(|error| panic!("post-rollback recovery step: {error}"));
    assert_eq!(recovered.actions.len(), 1);
    assert_eq!(recovery_clone.recorded_effect_count(), 2);

    // 6. Fatal backend commit must poison the runtime while preserving the exact
    // pre-call checkpoint fields (only `poisoned` flips from `false` to `true`).
    let mut fatal_commit = FailingActionSink::new(FailingSinkMode::FatalCommit);
    assert!(
        owner
            .evaluate_opportunity_with_backend(&next_opp, 2, &mut fatal_commit)
            .is_err()
    );
    assert!(owner.is_poisoned());
    assert_eq!(owner.recorded_effect_count(), 1);
    let mut expected_poisoned = baseline_checkpoint;
    expected_poisoned.poisoned = true;
    assert_eq!(owner.checkpoint(), &expected_poisoned);
    assert!(matches!(
        owner.preview_boundary(
            FaultCoordinate {
                virtual_ticks: 200,
                retired_instructions: None,
            },
            0,
        ),
        Err(FaultExecutionError::Poisoned)
    ));
    assert!(matches!(
        owner.set_boundary_snapshot(SignalBoundarySnapshot::default()),
        Err(FaultExecutionError::Poisoned)
    ));
    assert!(matches!(
        owner.verify_search_overrides_consumed(),
        Err(FaultExecutionError::Poisoned)
    ));

    // Restoring from the poisoned checkpoint preserves poisoned state faithfully.
    let restored_poisoned = OwnedFaultExecutionRuntime::restore(
        plan,
        Arc::new(NoArtifacts),
        seed,
        manifests(),
        owner.checkpoint().clone(),
    )
    .unwrap_or_else(|error| panic!("restore poisoned checkpoint: {error}"));
    assert!(restored_poisoned.is_poisoned());
    assert_eq!(restored_poisoned.checkpoint(), &expected_poisoned);
}

#[test]
fn failed_boundary_snapshot_exceeding_checkpoint_limit_leaves_live_runtime_unchanged() {
    let base = test_plan();
    let seed = ContentHash::from_bytes(b"snapshot-limit-rollback");
    let initial = OwnedFaultExecutionRuntime::new(
        base.clone(),
        Arc::new(NoArtifacts),
        SignalBoundarySnapshot::default(),
        seed,
        manifests(),
    )
    .unwrap_or_else(|error| panic!("initial owner: {error}"));
    let initial_size = initial
        .checkpoint()
        .canonical_bytes()
        .unwrap_or_else(|error| panic!("initial bytes: {error}"))
        .len();
    let limits = FaultResourceLimits {
        fat_checkpoint_bytes: u64::try_from(initial_size + 16)
            .unwrap_or_else(|error| panic!("limit conversion: {error}")),
        ..FaultResourceLimits::default()
    };
    let plan = FaultSignalPlan::new(base.programs().to_vec(), base.bindings().to_vec(), limits)
        .unwrap_or_else(|error| panic!("limited plan: {error}"));
    let mut owner = OwnedFaultExecutionRuntime::new(
        plan,
        Arc::new(NoArtifacts),
        SignalBoundarySnapshot::default(),
        seed,
        manifests(),
    )
    .unwrap_or_else(|error| panic!("limited owner: {error}"));
    let before = owner
        .checkpoint()
        .content_id()
        .unwrap_or_else(|error| panic!("before id: {error}"));
    let before_tracked = owner
        .tracked_checkpoint_bytes()
        .unwrap_or_else(|error| panic!("before tracked: {error}"));

    let mut oversized_snapshot = SignalBoundarySnapshot::default();
    for index in 0..8_u32 {
        oversized_snapshot.telemetry.insert(
            SignalTelemetryKey {
                adapter: signal_id("network"),
                target: signal_id("segment-a"),
                field: signal_id(&format!("metric-{index}")),
            },
            SignalValue::I64(i64::from(index)),
        );
    }
    assert!(matches!(
        owner.set_boundary_snapshot(oversized_snapshot),
        Err(FaultExecutionError::Runtime(
            FaultRuntimeError::ResourceLimit(FaultResourceLimitError::Exceeded {
                field: "fat_checkpoint_bytes",
                ..
            })
        ))
    ));
    assert!(!owner.is_poisoned());
    assert_eq!(
        owner
            .checkpoint()
            .content_id()
            .unwrap_or_else(|error| panic!("after id: {error}")),
        before
    );
    assert_eq!(
        owner
            .tracked_checkpoint_bytes()
            .unwrap_or_else(|error| panic!("after tracked: {error}")),
        before_tracked
    );
}

#[test]
fn post_commit_replay_cursor_growth_rolls_back_history_and_poisons_runtime() {
    let base = future_pulse_plan();
    let seed = ContentHash::from_bytes(b"post-commit-cursor-limit-rollback");

    // Record 25 zero-action boundaries (all before the 8s pulse start).
    let mut recorder = OwnedFaultExecutionRuntime::new(
        base.clone(),
        Arc::new(NoArtifacts),
        SignalBoundarySnapshot::default(),
        seed,
        manifests(),
    )
    .unwrap_or_else(|error| panic!("recorder: {error}"));
    let mut record_backend = HostFaultActionSink::new(base.resource_limits());
    for step in 0..25_u64 {
        recorder
            .evaluate_boundary_with_backend(
                FaultCoordinate {
                    virtual_ticks: step * 1_000_000,
                    retired_instructions: None,
                },
                0,
                &mut record_backend,
            )
            .unwrap_or_else(|error| panic!("record step {step}: {error}"));
    }
    let trace = recorder
        .recorded_trace(FaultReplayMode::LockedEffect)
        .unwrap_or_else(|error| panic!("trace: {error}"));

    // Measure the exact checkpoint size right after step 23 (24 work items, cursor == 24)
    // using a 3-byte CBOR u16 limit (65_535) so changing `fat_checkpoint_bytes` to
    // `size_at_cursor_24 - 1` keeps the serialized `resource_limits` field identical in width.
    let probe_limits = FaultResourceLimits {
        fat_checkpoint_bytes: 65_535,
        ..FaultResourceLimits::default()
    };
    let probe_plan = FaultSignalPlan::new(
        base.programs().to_vec(),
        base.bindings().to_vec(),
        probe_limits,
    )
    .unwrap_or_else(|error| panic!("probe plan: {error}"));
    let mut probe = OwnedFaultExecutionRuntime::new(
        probe_plan,
        Arc::new(NoArtifacts),
        SignalBoundarySnapshot::default(),
        seed,
        manifests(),
    )
    .unwrap_or_else(|error| panic!("probe: {error}"));
    probe
        .install_replay(trace.clone())
        .unwrap_or_else(|error| panic!("probe install: {error}"));
    let mut probe_backend = HostFaultActionSink::new(probe_limits);
    for step in 0..24_u64 {
        probe
            .evaluate_boundary_with_backend(
                FaultCoordinate {
                    virtual_ticks: step * 1_000_000,
                    retired_instructions: None,
                },
                0,
                &mut probe_backend,
            )
            .unwrap_or_else(|error| panic!("probe step {step}: {error}"));
    }
    let size_at_cursor_24 = probe
        .checkpoint()
        .canonical_bytes()
        .unwrap_or_else(|error| panic!("probe bytes: {error}"))
        .len();

    // `ContentHash` serializes `[u8; 32]` as CBOR integers whose byte width depends
    // on how many hash bytes are `< 24`. Scan a narrow window around `size_at_cursor_24`
    // to find an exact limit `L` where preflight at `cursor == 23` fits (`<= L`) while
    // post-commit at `cursor == 24` exceeds `L`.
    let mut verified_post_commit_rollback = false;
    for candidate_limit in
        (size_at_cursor_24.saturating_sub(24))..=(size_at_cursor_24.saturating_add(24))
    {
        let limits = FaultResourceLimits {
            fat_checkpoint_bytes: u64::try_from(candidate_limit)
                .unwrap_or_else(|error| panic!("limit conversion: {error}")),
            ..FaultResourceLimits::default()
        };
        let limited_plan =
            FaultSignalPlan::new(base.programs().to_vec(), base.bindings().to_vec(), limits)
                .unwrap_or_else(|error| panic!("limited plan: {error}"));
        let mut limited = OwnedFaultExecutionRuntime::new(
            limited_plan,
            Arc::new(NoArtifacts),
            SignalBoundarySnapshot::default(),
            seed,
            manifests(),
        )
        .unwrap_or_else(|error| panic!("limited owner: {error}"));
        limited
            .install_replay(trace.clone())
            .unwrap_or_else(|error| panic!("limited install: {error}"));
        let mut limited_backend = HostFaultActionSink::new(limits);
        for step in 0..23_u64 {
            limited
                .evaluate_boundary_with_backend(
                    FaultCoordinate {
                        virtual_ticks: step * 1_000_000,
                        retired_instructions: None,
                    },
                    0,
                    &mut limited_backend,
                )
                .unwrap_or_else(|error| panic!("limited step {step}: {error}"));
        }

        let before = limited.checkpoint().clone();
        assert_eq!(before.recorded_work_items.len(), 23);
        assert_eq!(before.replay.as_ref().map(|item| item.cursor), Some(23));

        let result = limited.evaluate_boundary_with_backend(
            FaultCoordinate {
                virtual_ticks: 23 * 1_000_000,
                retired_instructions: None,
            },
            0,
            &mut limited_backend,
        );
        if limited.is_poisoned() {
            assert!(matches!(
                result,
                Err(FaultExecutionError::Runtime(
                    FaultRuntimeError::ResourceLimit(FaultResourceLimitError::Exceeded {
                        field: "fat_checkpoint_bytes",
                        ..
                    })
                ))
            ));
            let mut expected = before;
            expected.poisoned = true;
            assert_eq!(limited.checkpoint(), &expected);
            verified_post_commit_rollback = true;
            break;
        }
    }
    assert!(
        verified_post_commit_rollback,
        "expected an exact limit where cursor 23->24 growth triggers post-commit rollback and poison"
    );
}
