//! Atomic adapter rollback and terminal ambiguity regressions.

use super::*;

#[derive(Default)]
struct MismatchedActions {
    prepared: bool,
    aborted: bool,
    committed: bool,
    abort_fails: bool,
}

struct RollbackRejectActions;

struct CommitRollbackRejectActions {
    action: Option<ResolvedBindingAction>,
    malformed: bool,
}

impl FaultActionSink for MismatchedActions {
    fn prepare_batch(
        &mut self,
        _actions: &[ResolvedBindingAction],
    ) -> Result<PreparedActionBatch, Box<RejectedActionBatch>> {
        self.prepared = true;
        Ok(PreparedActionBatch {
            transaction: ContentHash::from_bytes(b"malformed-transaction"),
            results: Vec::new(),
        })
    }

    fn commit_batch(
        &mut self,
        transaction: ContentHash,
    ) -> Result<PreparedActionBatch, FaultActionCommitError> {
        self.committed = true;
        self.prepared = false;
        Ok(PreparedActionBatch {
            transaction,
            results: Vec::new(),
        })
    }

    fn abort_batch(&mut self, _transaction: ContentHash) -> Result<(), FaultRuntimeError> {
        self.prepared = false;
        self.aborted = true;
        if self.abort_fails {
            Err(FaultRuntimeError::AdapterTransactionRollback)
        } else {
            Ok(())
        }
    }
}

impl FaultActionSink for RollbackRejectActions {
    fn prepare_batch(
        &mut self,
        _actions: &[ResolvedBindingAction],
    ) -> Result<PreparedActionBatch, Box<RejectedActionBatch>> {
        Err(Box::new(RejectedActionBatch {
            error: FaultRuntimeError::AdapterTransactionRollback,
            observations: Vec::new(),
            rejected_action: None,
        }))
    }

    fn commit_batch(
        &mut self,
        _transaction: ContentHash,
    ) -> Result<PreparedActionBatch, FaultActionCommitError> {
        Err(FaultActionCommitError::Fatal(
            FaultRuntimeError::AdapterTransactionRollback,
        ))
    }

    fn abort_batch(&mut self, _transaction: ContentHash) -> Result<(), FaultRuntimeError> {
        Err(FaultRuntimeError::AdapterTransactionRollback)
    }
}

impl FaultActionSink for CommitRollbackRejectActions {
    fn prepare_batch(
        &mut self,
        actions: &[ResolvedBindingAction],
    ) -> Result<PreparedActionBatch, Box<RejectedActionBatch>> {
        let action = actions
            .first()
            .cloned()
            .unwrap_or_else(|| panic!("rollback test requires one action"));
        self.action = Some(action.clone());
        Ok(PreparedActionBatch {
            transaction: ContentHash::from_bytes(b"commit-rollback-transaction"),
            results: vec![PreparedActionResult {
                action: action.id(),
                precondition: None,
                observation: FaultObservation {
                    semantic_version: FAULT_RUNTIME_STATE_VERSION,
                    kind: FaultObservationKind::EffectCommitted,
                    coordinate: action.coordinate,
                    binding: Some(action.binding.clone()),
                    target: Some(action.target.clone()),
                    opportunity: action.opportunity,
                    evidence: ContentHash::from_bytes(b"commit-rollback-preview"),
                },
            }],
        })
    }

    fn commit_batch(
        &mut self,
        _transaction: ContentHash,
    ) -> Result<PreparedActionBatch, FaultActionCommitError> {
        let action = self
            .action
            .take()
            .unwrap_or_else(|| panic!("commit must follow prepare"));
        let observation = FaultObservation {
            semantic_version: FAULT_RUNTIME_STATE_VERSION,
            kind: FaultObservationKind::EffectRejected,
            coordinate: action.coordinate,
            binding: Some(action.binding.clone()),
            target: Some(action.target.clone()),
            opportunity: action.opportunity,
            evidence: ContentHash::from_bytes(b"commit-rollback-evidence"),
        };
        Err(FaultActionCommitError::Rejected(Box::new(
            RejectedActionBatch {
                error: FaultRuntimeError::AdapterTransactionRollback,
                observations: (!self.malformed)
                    .then_some(observation)
                    .into_iter()
                    .collect(),
                rejected_action: (!self.malformed).then_some(action.id()),
            },
        )))
    }

    fn abort_batch(&mut self, _transaction: ContentHash) -> Result<(), FaultRuntimeError> {
        Err(FaultRuntimeError::AdapterTransactionRollback)
    }
}

#[test]
fn malformed_adapter_success_rolls_back_the_entire_boundary() {
    let program = constant_program(
        SignalValue::Bool(true),
        SignalShape::new(SignalValueType::Bool, SignalUnit::Dimensionless, 0)
            .unwrap_or_else(|error| panic!("invalid test shape: {error}")),
    );
    let binding = FaultBinding::new(
        object_id("binding-result-mismatch"),
        vec![signal_id("output")],
        BindingSampling::AtBoundary,
        BindingMapping::ActiveWhenTrue { invert: false },
        TargetSelector::Exact(target_set()),
        [FaultPhase::Admit].into_iter().collect(),
        availability_effect(),
        None,
        BindingSearchPolicy::Fixed,
        observability(),
        &program,
    )
    .unwrap_or_else(|error| panic!("invalid test binding: {error}"));
    let mut runtime = FaultBindingRuntime::new(
        &program,
        vec![binding.clone()],
        &NoArtifacts,
        SignalBoundarySnapshot::default(),
        ContentHash::from_bytes(b"seed"),
        FaultResourceLimits::default(),
    )
    .unwrap_or_else(|error| panic!("invalid test runtime: {error}"));

    let mut sink = MismatchedActions::default();
    let result = runtime.evaluate_boundary(coordinate(0), 0, &mut sink);
    assert!(sink.aborted);
    assert!(!sink.committed);
    assert!(matches!(result, Err(BindingRuntimeError::AdapterResult)));
    assert!(!sink.prepared);
    assert!(runtime.active().entries().is_empty());
    assert!(runtime.states().values().all(|state| !state.active));
    assert!(
        runtime
            .evaluate_boundary(coordinate(1), 0, &mut AcceptActions::default())
            .is_ok()
    );

    let mut abort_failure_runtime = FaultBindingRuntime::new(
        &program,
        vec![binding.clone()],
        &NoArtifacts,
        SignalBoundarySnapshot::default(),
        ContentHash::from_bytes(b"abort-failure-seed"),
        FaultResourceLimits::default(),
    )
    .unwrap_or_else(|error| panic!("abort failure runtime: {error}"));
    let mut abort_failure = MismatchedActions {
        abort_fails: true,
        ..MismatchedActions::default()
    };
    assert!(matches!(
        abort_failure_runtime.evaluate_boundary(coordinate(0), 0, &mut abort_failure),
        Err(BindingRuntimeError::AdapterAbort(
            FaultRuntimeError::AdapterTransactionRollback
        ))
    ));
    assert!(matches!(
        abort_failure_runtime.evaluate_boundary(coordinate(1), 0, &mut AcceptActions::default()),
        Err(BindingRuntimeError::Poisoned)
    ));

    let mut sink_reported_runtime = FaultBindingRuntime::new(
        &program,
        vec![binding],
        &NoArtifacts,
        SignalBoundarySnapshot::default(),
        ContentHash::from_bytes(b"sink-reported-rollback-seed"),
        FaultResourceLimits::default(),
    )
    .unwrap_or_else(|error| panic!("sink-reported rollback runtime: {error}"));
    assert!(matches!(
        sink_reported_runtime.evaluate_boundary(coordinate(0), 0, &mut RollbackRejectActions),
        Err(BindingRuntimeError::AdapterAbort(
            FaultRuntimeError::AdapterTransactionRollback
        ))
    ));
    assert!(matches!(
        sink_reported_runtime.evaluate_boundary(coordinate(1), 0, &mut AcceptActions::default()),
        Err(BindingRuntimeError::Poisoned)
    ));
}

#[test]
fn commit_reported_rollback_ambiguity_is_terminal_even_with_valid_rejection_evidence() {
    for malformed in [false, true] {
        let program = constant_program(
            SignalValue::Bool(true),
            SignalShape::new(SignalValueType::Bool, SignalUnit::Dimensionless, 0)
                .unwrap_or_else(|error| panic!("invalid test shape: {error}")),
        );
        let binding = FaultBinding::new(
            object_id(if malformed {
                "binding-malformed-commit-rollback"
            } else {
                "binding-valid-commit-rollback"
            }),
            vec![signal_id("output")],
            BindingSampling::AtBoundary,
            BindingMapping::ActiveWhenTrue { invert: false },
            TargetSelector::Exact(target_set()),
            [FaultPhase::Admit].into_iter().collect(),
            availability_effect(),
            None,
            BindingSearchPolicy::Fixed,
            observability(),
            &program,
        )
        .unwrap_or_else(|error| panic!("invalid test binding: {error}"));
        let mut runtime = FaultBindingRuntime::new(
            &program,
            vec![binding],
            &NoArtifacts,
            SignalBoundarySnapshot::default(),
            ContentHash::from_bytes(b"commit-reported-rollback-seed"),
            FaultResourceLimits::default(),
        )
        .unwrap_or_else(|error| panic!("commit rollback runtime: {error}"));
        let mut sink = CommitRollbackRejectActions {
            action: None,
            malformed,
        };

        assert!(matches!(
            runtime.evaluate_boundary(coordinate(0), 0, &mut sink),
            Err(BindingRuntimeError::AdapterCommit(
                FaultRuntimeError::AdapterTransactionRollback
            ))
        ));
        assert!(matches!(
            runtime.evaluate_boundary(coordinate(1), 0, &mut AcceptActions::default()),
            Err(BindingRuntimeError::Poisoned)
        ));
    }
}

struct PanickingFaultSignalSink;

impl crate::formal_trace::FormalEventSink for PanickingFaultSignalSink {
    fn channel_mask(&self) -> crate::formal_trace::TraceChannelMask {
        crate::formal_trace::TraceChannel::FAULT_SIGNAL.mask()
    }

    fn record(&self, _event: crate::formal_trace::FormalTraceEvent) {
        panic!("observer panic must never perturb fault binding 2PC transitions");
    }
}

#[test]
fn fault_binding_2pc_formal_sink_is_zero_perturbation_across_commit_rollback_and_poison() {
    use crate::formal_trace::{
        FormalEventSink, FormalTraceEvent, NoopFormalEventSink, TraceChannel, VecFormalEventSink,
    };

    let program = constant_program(
        SignalValue::Bool(true),
        SignalShape::new(SignalValueType::Bool, SignalUnit::Dimensionless, 0)
            .unwrap_or_else(|error| panic!("invalid test shape: {error}")),
    );
    let binding = FaultBinding::new(
        object_id("binding-formal-2pc"),
        vec![signal_id("output")],
        BindingSampling::AtBoundary,
        BindingMapping::ActiveWhenTrue { invert: false },
        TargetSelector::Exact(target_set()),
        [FaultPhase::Admit].into_iter().collect(),
        availability_effect(),
        None,
        BindingSearchPolicy::Fixed,
        observability(),
        &program,
    )
    .unwrap_or_else(|error| panic!("invalid test binding: {error}"));

    let make_runtime = |formal_sink: Arc<dyn FormalEventSink>| {
        FaultBindingRuntime::new(
            &program,
            vec![binding.clone()],
            &NoArtifacts,
            SignalBoundarySnapshot::default(),
            ContentHash::from_bytes(b"formal-2pc-seed"),
            FaultResourceLimits::default(),
        )
        .unwrap_or_else(|error| panic!("formal 2pc runtime: {error}"))
        .with_formal_sink(formal_sink)
    };

    // 1. Successful 2PC apply: prepare -> commit (poisoned = false).
    let commit_sink = Arc::new(VecFormalEventSink::new(TraceChannel::FAULT_SIGNAL.mask()));
    let mut base_commit = make_runtime(Arc::new(NoopFormalEventSink));
    let mut obs_commit = make_runtime(Arc::clone(&commit_sink) as Arc<dyn FormalEventSink>);
    let mut panic_commit = make_runtime(Arc::new(PanickingFaultSignalSink));

    let base_eval = base_commit
        .evaluate_boundary(coordinate(0), 0, &mut AcceptActions::default())
        .unwrap_or_else(|error| panic!("baseline commit: {error}"));
    let obs_eval = obs_commit
        .evaluate_boundary(coordinate(0), 0, &mut AcceptActions::default())
        .unwrap_or_else(|error| panic!("observed commit: {error}"));
    let panic_eval = panic_commit
        .evaluate_boundary(coordinate(0), 0, &mut AcceptActions::default())
        .unwrap_or_else(|error| panic!("panicking commit: {error}"));

    assert_eq!(base_eval, obs_eval);
    assert_eq!(base_eval, panic_eval);
    assert_eq!(base_commit.active(), obs_commit.active());
    assert_eq!(base_commit.active(), panic_commit.active());
    assert_eq!(base_commit.checkpoint().ok(), obs_commit.checkpoint().ok());
    assert_eq!(
        commit_sink.snapshot(),
        vec![
            FormalTraceEvent::FaultBinding2pcTransition {
                binding_id: String::from("binding-formal-2pc"),
                phase: String::from("prepare"),
                effect_count: 1,
                poisoned: false,
            },
            FormalTraceEvent::FaultBinding2pcTransition {
                binding_id: String::from("binding-formal-2pc"),
                phase: String::from("commit"),
                effect_count: 1,
                poisoned: false,
            },
        ]
    );

    // 2. Clean rollback on prepare rejection (poisoned = false).
    let rollback_sink = Arc::new(VecFormalEventSink::new(TraceChannel::FAULT_SIGNAL.mask()));
    let mut base_rb = make_runtime(Arc::new(NoopFormalEventSink));
    let mut obs_rb = make_runtime(Arc::clone(&rollback_sink) as Arc<dyn FormalEventSink>);
    let mut panic_rb = make_runtime(Arc::new(PanickingFaultSignalSink));

    let base_rb_err = base_rb
        .evaluate_boundary(coordinate(0), 0, &mut MismatchedActions::default())
        .expect_err("baseline rollback must fail");
    let obs_rb_err = obs_rb
        .evaluate_boundary(coordinate(0), 0, &mut MismatchedActions::default())
        .expect_err("observed rollback must fail");
    let panic_rb_err = panic_rb
        .evaluate_boundary(coordinate(0), 0, &mut MismatchedActions::default())
        .expect_err("panicking rollback must fail");

    assert_eq!(format!("{base_rb_err:?}"), format!("{obs_rb_err:?}"));
    assert_eq!(format!("{base_rb_err:?}"), format!("{panic_rb_err:?}"));
    assert_eq!(base_rb.active(), obs_rb.active());
    assert_eq!(base_rb.active(), panic_rb.active());
    assert_eq!(
        rollback_sink.snapshot(),
        vec![FormalTraceEvent::FaultBinding2pcTransition {
            binding_id: String::from("binding-formal-2pc"),
            phase: String::from("rollback"),
            effect_count: 1,
            poisoned: false,
        }]
    );

    // 3. Terminal poison on commit rollback ambiguity (prepare -> poison, poisoned = true).
    let poison_sink = Arc::new(VecFormalEventSink::new(TraceChannel::FAULT_SIGNAL.mask()));
    let mut base_poison = make_runtime(Arc::new(NoopFormalEventSink));
    let mut obs_poison = make_runtime(Arc::clone(&poison_sink) as Arc<dyn FormalEventSink>);
    let mut panic_poison = make_runtime(Arc::new(PanickingFaultSignalSink));

    for runtime in [&mut base_poison, &mut obs_poison, &mut panic_poison] {
        let mut bad_commit = CommitRollbackRejectActions {
            action: None,
            malformed: false,
        };
        assert!(matches!(
            runtime.evaluate_boundary(coordinate(0), 0, &mut bad_commit),
            Err(BindingRuntimeError::AdapterCommit(
                FaultRuntimeError::AdapterTransactionRollback
            ))
        ));
        assert!(matches!(
            runtime.evaluate_boundary(coordinate(1), 0, &mut AcceptActions::default()),
            Err(BindingRuntimeError::Poisoned)
        ));
    }

    assert_eq!(
        poison_sink.snapshot(),
        vec![
            FormalTraceEvent::FaultBinding2pcTransition {
                binding_id: String::from("binding-formal-2pc"),
                phase: String::from("prepare"),
                effect_count: 1,
                poisoned: false,
            },
            FormalTraceEvent::FaultBinding2pcTransition {
                binding_id: String::from("binding-formal-2pc"),
                phase: String::from("poison"),
                effect_count: 1,
                poisoned: true,
            },
        ]
    );

    let ndjson = poison_sink
        .to_ndjson()
        .unwrap_or_else(|error| panic!("2pc formal trace should encode as ndjson: {error}"));
    for line in ndjson.lines() {
        let value: serde_json::Value = serde_json::from_str(line)
            .unwrap_or_else(|error| panic!("ndjson line should parse as json: {error}"));
        assert_eq!(value["kind"], "fault_binding_2pc_transition");
        let decoded: FormalTraceEvent = serde_json::from_str(line)
            .unwrap_or_else(|error| panic!("ndjson line should deserialize: {error}"));
        assert_eq!(decoded.channel(), TraceChannel::FAULT_SIGNAL);
    }
}
