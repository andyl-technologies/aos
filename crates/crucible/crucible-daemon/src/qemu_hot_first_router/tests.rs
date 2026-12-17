//! Unit tests for QEMU hot-first execution routing and fallback behavior.

use std::convert::Infallible;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use crucible_campaign::{
    Attempt, AttemptId, AttemptResourceLimits, AttemptRetentionPolicyDisposition, AttemptStart,
    AttemptStartMode, BranchPath, CampaignLineage, CampaignLineageId, ExactCheckpointId,
    ExecutionId, ExecutionRetentionIntent, StopCondition,
};
use crucible_engine::{
    CheckpointTerminalCause, Configuration, ContentHash, ExecutionFingerprint, FingerprintSample,
    NodeId, QuantumOutcome, QuantumRequest, QuantumTerminalVerdict, SchedulerError,
    SchedulerEventLogEntry, SchedulerQuiescence, SelectionDecision, VirtualTime,
};
use crucible_qemu_host::QemuNodeSelectablePendingRequest;
use crucible_qemu_protocol::SelectionReply;
use crucible_store::content_store::{ContentId, ObjectKind};

use super::*;
use crate::qemu_hot_fork_world_factory::{
    QemuHotForkWorldLifecycleOwner, QemuHotForkWorldLifecycleStart,
};
use crate::{
    AttemptExecutionKey, AttemptExecutionProduct, AttemptExecutionRuntimeBasis,
    CapturedAttemptCheckpoint, CrucibleMaterializationTier, CrucibleResolvedAttemptStart,
    ExecutionCancellation, ExecutionCheckpointRequest, PreparedSemanticAttemptResult,
    ProductionFaultEvidenceSnapshot, ProductionVmNodeReplayLaunchProfile,
    QemuFreshAttemptLifecycle, QemuFreshAttemptLifecycleOwner, QemuFreshDriveOutcome,
    QemuFreshStartMaterialization, encode_crucible_configuration_artifact,
    encode_crucible_scenario_artifact,
};

fn test_checkpoint(byte: u8) -> ExactCheckpointId {
    ExactCheckpointId::try_from(ContentId::for_bytes(
        ObjectKind::ExactManifest,
        5,
        &[byte; 16],
    ))
    .expect("checkpoint id")
}

fn test_execution_input() -> (CrucibleAttemptExecution, PreparedSemanticAttemptResult) {
    let scenario = crucible_engine::crash_restart_scenario()
        .expect("built-in scenario")
        .scenario;
    let scenario_artifact =
        encode_crucible_scenario_artifact(&scenario).expect("encode scenario artifact");
    let configuration = Configuration::genesis(scenario.scenario_def());
    let config_artifact =
        encode_crucible_configuration_artifact(&scenario_artifact, &configuration.schedule)
            .expect("encode configuration artifact");
    let lineage = CampaignLineage::new(
        scenario_artifact.scenario(),
        scenario_artifact.id().expect("scenario artifact id"),
        config_artifact.configuration(),
        config_artifact.id().expect("config artifact id"),
        "crucible-test",
        "qemu-test",
        std::collections::BTreeMap::from([(String::from("control"), 1)]),
        scenario_artifact.payload_schema(),
        1,
    )
    .expect("lineage");
    let path = BranchPath::new(Vec::new()).expect("empty branch path");
    let attempt = Attempt::new(
        AttemptStart::Discover {
            configuration: config_artifact.id().expect("config artifact id"),
        },
        path.id().expect("path id"),
        StopCondition::Terminal,
    )
    .expect("attempt");
    let publication = crate::evaluate_crucible_measurement_publication(
        scenario_artifact.scenario(),
        config_artifact.configuration(),
        scenario.measurements(),
        Vec::new(),
        crucible_engine::model::MeasurementTerminalState {
            scenario_ready_at: None,
            at: VirtualTime { ticks: 0 },
            node_icounts: std::collections::BTreeMap::new(),
            scheduler_quiescent: true,
        },
        crate::MAX_CRUCIBLE_MEASUREMENT_REPLAY_EVIDENCE_BYTES,
    )
    .expect("evaluate measurement evidence");
    let (measurement_evidence, _, measurements) = publication.into_parts();
    let properties = crucible_campaign::PropertyVerdictSet::new(std::collections::BTreeMap::new())
        .expect("properties");
    let coverage = crucible_campaign::CoverageProjection::new(
        std::collections::BTreeSet::new(),
        std::collections::BTreeSet::new(),
    )
    .expect("coverage");
    let observation = crucible_campaign::Observation::new(
        attempt.id().expect("attempt id"),
        crucible_campaign::Observation::outcome(
            config_artifact.configuration(),
            config_artifact.id().expect("config artifact id"),
            attempt.path(),
            crucible_campaign::StopOutcome::TerminalSuccess,
            measurements.id().expect("measurements id"),
            properties.id().expect("properties id"),
            coverage.id().expect("coverage id"),
        ),
        std::collections::BTreeSet::new(),
    )
    .expect("observation");
    let candidate = crucible_campaign::ObservationCandidate::new(
        config_artifact,
        measurements,
        properties,
        coverage,
        Vec::new(),
        observation,
    )
    .expect("observation candidate");
    let result = PreparedSemanticAttemptResult::new(candidate, vec![measurement_evidence], None)
        .expect("prepared semantic result");
    let input = CrucibleAttemptExecution::from_test_parts(
        lineage,
        scenario,
        attempt,
        path,
        CrucibleResolvedAttemptStart::Discover { configuration },
    );
    (input, result)
}

fn test_context(input: &CrucibleAttemptExecution, byte: u8) -> AttemptExecutionContext {
    let lineage: CampaignLineageId = input.lineage().id().expect("lineage id");
    let attempt: AttemptId = input.attempt().id().expect("attempt id");
    let execution = ExecutionId::from_bytes([byte; 16]).expect("execution id");
    let basis =
        AttemptExecutionRuntimeBasis::new(AttemptExecutionKey::new(lineage, attempt), execution);
    AttemptExecutionContext::new(
        AttemptResourceLimits::new(2, 256 << 20, 256 << 20, 64).expect("resources"),
        ExecutionRetentionIntent::Discard,
        ExecutionCancellation::default(),
        ExecutionCheckpointRequest::default(),
        AttemptRetentionPolicyDisposition::Disabled,
    )
    .with_runtime_basis(basis)
}

struct StubHotForkLifecycle {
    runtime_basis: AttemptExecutionRuntimeBasis,
    configuration: Configuration,
    reconciliations: Arc<AtomicUsize>,
}

impl QemuFreshAttemptLifecycleOwner for StubHotForkLifecycle {
    fn enable_signal_fault_campaign_promotion(&mut self) {}
    fn set_attempt_stop_frontier(&mut self, _: Option<VirtualTime>) -> Result<(), SchedulerError> {
        Ok(())
    }
    fn drive_quantum(&mut self, _: QuantumRequest) -> Result<QuantumOutcome, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("unused in router unit test"),
        })
    }
    fn completed_quanta(&self) -> u64 {
        0
    }
    fn terminal_verdict_for_stop(&mut self) -> Option<QuantumTerminalVerdict> {
        None
    }
    fn prepare_terminal_checkpoint(
        &mut self,
        _: CheckpointTerminalCause,
    ) -> Result<(), SchedulerError> {
        Ok(())
    }
    fn exact_checkpoint_ready(&mut self) -> Result<bool, SchedulerError> {
        Ok(false)
    }
    fn drain_pending_selectable_requests(
        &mut self,
    ) -> Result<Vec<QemuNodeSelectablePendingRequest>, SchedulerError> {
        Ok(Vec::new())
    }
    fn apply_selectable_reply(
        &mut self,
        _: &Configuration,
        _: SelectionDecision,
        _: &Configuration,
        _: &QemuNodeSelectablePendingRequest,
        _: &SelectionReply,
    ) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError> {
        Ok(Vec::new())
    }
    fn capture_attempt_checkpoint(
        &mut self,
        _: &AttemptExecutionContext,
    ) -> Result<CapturedAttemptCheckpoint, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("unused"),
        })
    }
    fn replay_launch_profiles(
        &self,
    ) -> Result<Vec<ProductionVmNodeReplayLaunchProfile>, SchedulerError> {
        Ok(Vec::new())
    }
    fn fault_evidence_snapshot(&self) -> Result<ProductionFaultEvidenceSnapshot, SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("unused"),
        })
    }
    fn pending_network_output_count(&self) -> usize {
        0
    }
    fn prepare_terminal_fingerprints(&mut self) -> Result<(), SchedulerError> {
        Ok(())
    }
    fn sample_fingerprint(&mut self, node: NodeId) -> Result<FingerprintSample, SchedulerError> {
        Ok(FingerprintSample {
            at: VirtualTime { ticks: 1 },
            fingerprint: ExecutionFingerprint {
                hash: ContentHash::from_bytes(node.name.as_bytes()),
            },
            node,
        })
    }
    fn resolved_effect_trace(&self) -> Result<Option<Vec<u8>>, SchedulerError> {
        Ok(None)
    }
    fn shutdown(&mut self) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError> {
        Ok(Vec::new())
    }
}

impl QemuHotForkWorldLifecycleOwner for StubHotForkLifecycle {
    fn runtime_basis(&self) -> AttemptExecutionRuntimeBasis {
        self.runtime_basis
    }
    fn start_materialization(&self) -> Result<QemuFreshStartMaterialization, SchedulerError> {
        Ok(QemuFreshStartMaterialization::from_resume_parts(
            self.configuration.clone(),
            Vec::new(),
            0,
            0,
            VirtualTime::default(),
            SchedulerQuiescence::default(),
            None,
        ))
    }
    fn reconcile_execution_disposition(
        &mut self,
        _: AttemptExecutionDisposition,
    ) -> Result<AttemptExecutionReconciliationStep, crucible_control_api::LifecycleApiError> {
        self.reconciliations.fetch_add(1, Ordering::SeqCst);
        Ok(AttemptExecutionReconciliationStep::Complete)
    }
}

struct StubHotForkFactory {
    eligible_checkpoint: Option<ExactCheckpointId>,
    seen_checkpoints: Arc<Mutex<Vec<Option<ExactCheckpointId>>>>,
    reconciliations: Arc<AtomicUsize>,
    recoveries: Arc<AtomicUsize>,
}

impl QemuHotForkWorldLifecycleFactory for StubHotForkFactory {
    type Lifecycle = StubHotForkLifecycle;
    type Error = Infallible;

    fn try_start(
        &mut self,
        input: &CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
    ) -> Result<QemuHotForkWorldLifecycleStart<Self::Lifecycle>, AttemptWorkerFailure<Self::Error>>
    {
        self.seen_checkpoints
            .lock()
            .expect("seen checkpoints")
            .push(context.resume_checkpoint());
        if self.eligible_checkpoint.is_some()
            && context.resume_checkpoint() == self.eligible_checkpoint
        {
            Ok(QemuHotForkWorldLifecycleStart::Started(
                StubHotForkLifecycle {
                    runtime_basis: context.runtime_basis().expect("runtime basis"),
                    configuration: input.start().configuration().clone(),
                    reconciliations: Arc::clone(&self.reconciliations),
                },
            ))
        } else {
            Ok(QemuHotForkWorldLifecycleStart::Declined)
        }
    }

    fn recover(&mut self, _lifecycle: Self::Lifecycle) -> Result<(), Self::Lifecycle> {
        self.recoveries.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn quarantine(&mut self, _lifecycle: Self::Lifecycle) {}
}

struct StubDriver {
    result: PreparedSemanticAttemptResult,
}

impl QemuFreshAttemptDriver for StubDriver {
    type Pending = AttemptExecutionProduct;
    type Error = Infallible;

    fn drive(
        &mut self,
        _: &mut QemuFreshAttemptLifecycle<'_>,
        _: &CrucibleAttemptExecution,
        _: &AttemptExecutionContext,
        _: QemuFreshStartMaterialization,
    ) -> Result<QemuFreshDriveOutcome<Self::Pending>, AttemptWorkerFailure<Self::Error>> {
        Ok(QemuFreshDriveOutcome::Observation(
            AttemptExecutionProduct::prepared_semantic(self.result.clone()),
        ))
    }

    fn seal(
        &mut self,
        pending: Self::Pending,
        _: Vec<SchedulerEventLogEntry>,
    ) -> Result<AttemptExecutionProduct, AttemptWorkerFailure<Self::Error>> {
        Ok(pending)
    }
}

struct StubFallbackRunner {
    result: PreparedSemanticAttemptResult,
    calls: Arc<AtomicUsize>,
    reconciliations: Arc<AtomicUsize>,
}

impl CrucibleExecutionRunner for StubFallbackRunner {
    type Error = Infallible;

    fn execute(
        &mut self,
        _: &CrucibleAttemptExecution,
        _: &AttemptExecutionContext,
    ) -> Result<CrucibleExecutionOutcome, AttemptWorkerFailure<Self::Error>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(CrucibleExecutionOutcome::new(
            AttemptExecutionProduct::prepared_semantic(self.result.clone()),
            CrucibleMaterializationTier::ExactRestore,
        ))
    }

    fn reconcile_execution(
        &mut self,
        _: AttemptExecutionDisposition,
    ) -> Result<AttemptExecutionReconciliationStep, AttemptWorkerFailure<Self::Error>> {
        self.reconciliations.fetch_add(1, Ordering::SeqCst);
        Ok(AttemptExecutionReconciliationStep::Complete)
    }
}

#[test]
fn exact_checkpoint_demand_routes_to_eligible_hot_fork_source_without_fallback() {
    let (input, result) = test_execution_input();
    let demanded = test_checkpoint(0x71);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let hot_reconciliations = Arc::new(AtomicUsize::new(0));
    let recoveries = Arc::new(AtomicUsize::new(0));
    let fallback_calls = Arc::new(AtomicUsize::new(0));
    let fallback_reconciliations = Arc::new(AtomicUsize::new(0));

    let hot_fork = QemuHotForkWorldExecutionRunner::new(
        StubHotForkFactory {
            eligible_checkpoint: Some(demanded),
            seen_checkpoints: Arc::clone(&seen),
            reconciliations: Arc::clone(&hot_reconciliations),
            recoveries: Arc::clone(&recoveries),
        },
        StubDriver {
            result: result.clone(),
        },
    );
    let fallback = StubFallbackRunner {
        result,
        calls: Arc::clone(&fallback_calls),
        reconciliations: Arc::clone(&fallback_reconciliations),
    };
    let mut router = QemuHotFirstExecutionRouter::new(hot_fork, fallback);

    let context = test_context(&input, 0x71).with_resume_checkpoint(Some(demanded));
    let outcome = router
        .execute(&input, &context)
        .expect("demanded exact checkpoint reaches hot-fork source");
    assert_eq!(
        outcome.materialization(),
        CrucibleMaterializationTier::HotFork
    );
    assert_eq!(*seen.lock().expect("seen"), vec![Some(demanded)]);
    assert_eq!(fallback_calls.load(Ordering::SeqCst), 0);

    assert_eq!(
        router
            .reconcile_execution(AttemptExecutionDisposition::Canceled)
            .expect("reconcile hot-fork route"),
        AttemptExecutionReconciliationStep::Complete
    );
    assert_eq!(hot_reconciliations.load(Ordering::SeqCst), 1);
    assert_eq!(recoveries.load(Ordering::SeqCst), 1);
    assert_eq!(fallback_reconciliations.load(Ordering::SeqCst), 0);
}

#[test]
fn exact_checkpoint_demand_declined_by_hot_fork_falls_back_cleanly() {
    let (input, result) = test_execution_input();
    let demanded = test_checkpoint(0x72);
    let other = test_checkpoint(0x73);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let fallback_calls = Arc::new(AtomicUsize::new(0));
    let fallback_reconciliations = Arc::new(AtomicUsize::new(0));

    let hot_fork = QemuHotForkWorldExecutionRunner::new(
        StubHotForkFactory {
            eligible_checkpoint: Some(other),
            seen_checkpoints: Arc::clone(&seen),
            reconciliations: Arc::new(AtomicUsize::new(0)),
            recoveries: Arc::new(AtomicUsize::new(0)),
        },
        StubDriver {
            result: result.clone(),
        },
    );
    let fallback = StubFallbackRunner {
        result,
        calls: Arc::clone(&fallback_calls),
        reconciliations: Arc::clone(&fallback_reconciliations),
    };
    let mut router = QemuHotFirstExecutionRouter::new(hot_fork, fallback);

    let context = test_context(&input, 0x72).with_resume_checkpoint(Some(demanded));
    let outcome = router
        .execute(&input, &context)
        .expect("declined exact demand falls back cleanly");
    assert_eq!(
        outcome.materialization(),
        CrucibleMaterializationTier::ExactRestore
    );
    assert_eq!(*seen.lock().expect("seen"), vec![Some(demanded)]);
    assert_eq!(fallback_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        router
            .reconcile_execution(AttemptExecutionDisposition::Canceled)
            .expect("reconcile fallback route"),
        AttemptExecutionReconciliationStep::Complete
    );
    assert_eq!(fallback_reconciliations.load(Ordering::SeqCst), 1);

    // Non-Execute start modes still bypass hot fork directly.
    let AttemptStart::Discover { configuration } = input.attempt().start() else {
        panic!("expected discover start");
    };
    let capture_context = test_context(&input, 0x74)
        .with_start_mode(AttemptStartMode::CaptureMaterializedStart { configuration });
    let _ = router
        .execute(&input, &capture_context)
        .expect("capture bypasses hot fork");
    assert_eq!(seen.lock().expect("seen").len(), 1);
    assert_eq!(fallback_calls.load(Ordering::SeqCst), 2);
}

#[test]
fn router_selects_deepest_anchor_for_eligible_execute_attempts() {
    let (input, result) = test_execution_input();
    let lineage = input.lineage().id().expect("lineage id");
    let node_ids = input
        .scenario()
        .world()
        .vm_nodes()
        .iter()
        .map(|vm| vm.id.clone())
        .collect::<Vec<_>>();
    let mut catalog = HotForkAnchorCatalog::new();
    let anchor = crate::qemu_hot_fork_world::HotForkAnchorRoot::new(
        lineage,
        input.start().configuration().clone(),
        crate::qemu_hot_fork_world_factory::QemuHotForkSourceWorldBoundary::CanonicalGenesis,
        crate::vm_lifecycle::StateRootV0::from_hash(ContentHash::from_bytes(b"router-anchor")),
        node_ids,
    )
    .expect("anchor root");
    catalog.register(anchor);

    let hot_fork = QemuHotForkWorldExecutionRunner::new(
        StubHotForkFactory {
            eligible_checkpoint: None,
            seen_checkpoints: Arc::new(Mutex::new(Vec::new())),
            reconciliations: Arc::new(AtomicUsize::new(0)),
            recoveries: Arc::new(AtomicUsize::new(0)),
        },
        StubDriver {
            result: result.clone(),
        },
    );
    let fallback = StubFallbackRunner {
        result,
        calls: Arc::new(AtomicUsize::new(0)),
        reconciliations: Arc::new(AtomicUsize::new(0)),
    };
    let router = QemuHotFirstExecutionRouter::new(hot_fork, fallback)
        .with_anchor_catalog(Arc::new(Mutex::new(catalog)));

    let exec_context = test_context(&input, 0x75);
    let selection = router
        .select_deepest_anchor(&input, &exec_context)
        .expect("eligible Execute attempt selects registered genesis anchor");
    assert!(selection.is_exact_match());
    assert_eq!(selection.matched_prefix_len(), 0);

    let AttemptStart::Discover { configuration } = input.attempt().start() else {
        panic!("expected discover start");
    };
    let capture_context = test_context(&input, 0x76)
        .with_start_mode(AttemptStartMode::CaptureMaterializedStart { configuration });
    assert!(
        router
            .select_deepest_anchor(&input, &capture_context)
            .is_none()
    );
}

#[test]
fn router_executes_using_selected_exact_anchor_and_shares_catalog_across_workers() {
    let (input, result) = test_execution_input();
    let lineage = input.lineage().id().expect("lineage id");
    let node_ids = input
        .scenario()
        .world()
        .vm_nodes()
        .iter()
        .map(|vm| vm.id.clone())
        .collect::<Vec<_>>();
    let retained_cp = test_checkpoint(0x81);
    let shared_catalog = Arc::new(Mutex::new(HotForkAnchorCatalog::new()));

    let seen_a = Arc::new(Mutex::new(Vec::new()));
    let fallback_calls_a = Arc::new(AtomicUsize::new(0));
    let mut worker_a = QemuHotFirstExecutionRouter::new(
        QemuHotForkWorldExecutionRunner::new(
            StubHotForkFactory {
                eligible_checkpoint: Some(retained_cp),
                seen_checkpoints: Arc::clone(&seen_a),
                reconciliations: Arc::new(AtomicUsize::new(0)),
                recoveries: Arc::new(AtomicUsize::new(0)),
            },
            StubDriver {
                result: result.clone(),
            },
        ),
        StubFallbackRunner {
            result: result.clone(),
            calls: Arc::clone(&fallback_calls_a),
            reconciliations: Arc::new(AtomicUsize::new(0)),
        },
    )
    .with_anchor_catalog(Arc::clone(&shared_catalog));

    let seen_b = Arc::new(Mutex::new(Vec::new()));
    let fallback_calls_b = Arc::new(AtomicUsize::new(0));
    let mut worker_b = QemuHotFirstExecutionRouter::new(
        QemuHotForkWorldExecutionRunner::new(
            StubHotForkFactory {
                eligible_checkpoint: Some(retained_cp),
                seen_checkpoints: Arc::clone(&seen_b),
                reconciliations: Arc::new(AtomicUsize::new(0)),
                recoveries: Arc::new(AtomicUsize::new(0)),
            },
            StubDriver {
                result: result.clone(),
            },
        ),
        StubFallbackRunner {
            result,
            calls: Arc::clone(&fallback_calls_b),
            reconciliations: Arc::new(AtomicUsize::new(0)),
        },
    )
    .with_anchor_catalog(Arc::clone(&shared_catalog));

    // Before any anchor is registered, worker A sees None and falls back.
    let ctx_a = test_context(&input, 0x81);
    let outcome_a = worker_a
        .execute(&input, &ctx_a)
        .expect("empty catalog falls back cleanly");
    assert_eq!(
        outcome_a.materialization(),
        CrucibleMaterializationTier::ExactRestore
    );
    assert_eq!(*seen_a.lock().expect("seen_a"), vec![None]);
    assert_eq!(fallback_calls_a.load(Ordering::SeqCst), 1);
    assert_eq!(
        worker_a
            .reconcile_execution(AttemptExecutionDisposition::Canceled)
            .expect("reconcile worker_a"),
        AttemptExecutionReconciliationStep::Complete
    );

    // Register an exact anchor in the shared catalog (as another worker/attempt would).
    let anchor = crate::qemu_hot_fork_world::HotForkAnchorRoot::new(
        lineage,
        input.start().configuration().clone(),
        crate::qemu_hot_fork_world_factory::QemuHotForkSourceWorldBoundary::ExactCheckpoint(
            retained_cp,
        ),
        crate::vm_lifecycle::StateRootV0::from_hash(ContentHash::from_bytes(b"shared-anchor")),
        node_ids,
    )
    .expect("anchor root");
    shared_catalog
        .lock()
        .expect("catalog lock")
        .register(anchor);

    // Worker B with an unpinned context immediately selects and routes through `retained_cp`.
    let ctx_b = test_context(&input, 0x82);
    let outcome_b = worker_b
        .execute(&input, &ctx_b)
        .expect("shared exact anchor executes via hot fork");
    assert_eq!(
        outcome_b.materialization(),
        CrucibleMaterializationTier::HotFork
    );
    assert_eq!(*seen_b.lock().expect("seen_b"), vec![Some(retained_cp)]);
    assert_eq!(fallback_calls_b.load(Ordering::SeqCst), 0);
    assert_eq!(
        worker_b
            .reconcile_execution(AttemptExecutionDisposition::Canceled)
            .expect("reconcile worker_b"),
        AttemptExecutionReconciliationStep::Complete
    );
}

#[test]
fn router_prunes_stale_anchor_on_decline_and_falls_back_cleanly() {
    let (input, result) = test_execution_input();
    let lineage = input.lineage().id().expect("lineage id");
    let node_ids = input
        .scenario()
        .world()
        .vm_nodes()
        .iter()
        .map(|vm| vm.id.clone())
        .collect::<Vec<_>>();
    let stale_cp = test_checkpoint(0x83);
    let other_cp = test_checkpoint(0x84);
    let catalog = Arc::new(Mutex::new(HotForkAnchorCatalog::new()));
    catalog.lock().expect("catalog").register(
        crate::qemu_hot_fork_world::HotForkAnchorRoot::new(
            lineage,
            input.start().configuration().clone(),
            crate::qemu_hot_fork_world_factory::QemuHotForkSourceWorldBoundary::ExactCheckpoint(
                stale_cp,
            ),
            crate::vm_lifecycle::StateRootV0::from_hash(ContentHash::from_bytes(b"stale")),
            node_ids,
        )
        .expect("stale anchor"),
    );

    let seen = Arc::new(Mutex::new(Vec::new()));
    let fallback_calls = Arc::new(AtomicUsize::new(0));
    let mut router = QemuHotFirstExecutionRouter::new(
        QemuHotForkWorldExecutionRunner::new(
            StubHotForkFactory {
                eligible_checkpoint: Some(other_cp),
                seen_checkpoints: Arc::clone(&seen),
                reconciliations: Arc::new(AtomicUsize::new(0)),
                recoveries: Arc::new(AtomicUsize::new(0)),
            },
            StubDriver {
                result: result.clone(),
            },
        ),
        StubFallbackRunner {
            result,
            calls: Arc::clone(&fallback_calls),
            reconciliations: Arc::new(AtomicUsize::new(0)),
        },
    )
    .with_anchor_catalog(Arc::clone(&catalog));

    // First attempt probes stale_cp, prunes it on decline, probes None, and falls back.
    let ctx_first = test_context(&input, 0x85);
    let outcome = router
        .execute(&input, &ctx_first)
        .expect("stale anchor falls back cleanly");
    assert_eq!(
        outcome.materialization(),
        CrucibleMaterializationTier::ExactRestore
    );
    assert_eq!(*seen.lock().expect("seen"), vec![Some(stale_cp), None]);
    assert!(catalog.lock().expect("catalog").is_empty());
    assert_eq!(fallback_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        router
            .reconcile_execution(AttemptExecutionDisposition::Canceled)
            .expect("reconcile first"),
        AttemptExecutionReconciliationStep::Complete
    );

    // Second attempt no longer probes the pruned stale checkpoint.
    let ctx_second = test_context(&input, 0x86);
    let _ = router
        .execute(&input, &ctx_second)
        .expect("second attempt falls back directly");
    assert_eq!(
        *seen.lock().expect("seen"),
        vec![Some(stale_cp), None, None]
    );
    assert_eq!(fallback_calls.load(Ordering::SeqCst), 2);
}

#[test]
fn router_never_overrides_pinned_resume_checkpoint_with_catalog_anchor() {
    let (input, result) = test_execution_input();
    let lineage = input.lineage().id().expect("lineage id");
    let node_ids = input
        .scenario()
        .world()
        .vm_nodes()
        .iter()
        .map(|vm| vm.id.clone())
        .collect::<Vec<_>>();
    let catalog_cp = test_checkpoint(0x87);
    let demanded_cp = test_checkpoint(0x88);
    let catalog = Arc::new(Mutex::new(HotForkAnchorCatalog::new()));
    catalog.lock().expect("catalog").register(
        crate::qemu_hot_fork_world::HotForkAnchorRoot::new(
            lineage,
            input.start().configuration().clone(),
            crate::qemu_hot_fork_world_factory::QemuHotForkSourceWorldBoundary::ExactCheckpoint(
                catalog_cp,
            ),
            crate::vm_lifecycle::StateRootV0::from_hash(ContentHash::from_bytes(b"catalog")),
            node_ids,
        )
        .expect("catalog anchor"),
    );

    let seen = Arc::new(Mutex::new(Vec::new()));
    let fallback_calls = Arc::new(AtomicUsize::new(0));
    let mut router = QemuHotFirstExecutionRouter::new(
        QemuHotForkWorldExecutionRunner::new(
            StubHotForkFactory {
                eligible_checkpoint: Some(catalog_cp),
                seen_checkpoints: Arc::clone(&seen),
                reconciliations: Arc::new(AtomicUsize::new(0)),
                recoveries: Arc::new(AtomicUsize::new(0)),
            },
            StubDriver {
                result: result.clone(),
            },
        ),
        StubFallbackRunner {
            result,
            calls: Arc::clone(&fallback_calls),
            reconciliations: Arc::new(AtomicUsize::new(0)),
        },
    )
    .with_anchor_catalog(Arc::clone(&catalog));

    // Demanded checkpoint differs from catalog_cp; router must honor demanded_cp fail-closed.
    let pinned_ctx = test_context(&input, 0x89).with_resume_checkpoint(Some(demanded_cp));
    let outcome = router
        .execute(&input, &pinned_ctx)
        .expect("pinned demand falls back rather than substituting another anchor");
    assert_eq!(
        outcome.materialization(),
        CrucibleMaterializationTier::ExactRestore
    );
    assert_eq!(*seen.lock().expect("seen"), vec![Some(demanded_cp)]);
    assert_eq!(fallback_calls.load(Ordering::SeqCst), 1);
    // The valid catalog_cp entry remains intact in the catalog.
    assert_eq!(catalog.lock().expect("catalog").len(), 1);
}

#[test]
fn router_selects_parent_anchor_for_branch_even_when_selected_anchor_exists() {
    let (base_input, result) = test_execution_input();
    let lineage = base_input.lineage().id().expect("lineage id");
    let node_ids = base_input
        .scenario()
        .world()
        .vm_nodes()
        .iter()
        .map(|vm| vm.id.clone())
        .collect::<Vec<_>>();
    let parent = base_input.start().configuration().clone();
    let branch_decision =
        crucible_engine::Decision::RngDraw(crucible_engine::RngDecision::ordinal(
            crucible_engine::RngStreamId::from_name("router-branch"),
            0,
            1,
        ));
    let selected = crucible_engine::Configuration {
        def: parent.def.clone(),
        schedule: crucible_engine::Schedule::from_decisions(vec![branch_decision]),
    };

    let domain = crucible_campaign::ChoiceDomain::Boolean(
        crucible_campaign::BooleanDomain::new(1).expect("boolean domain"),
    );
    let declaration = crucible_campaign::SelectableDeclaration::new(
        "router-branch",
        crucible_campaign::ChoiceSource::Scheduler {
            producer: String::from("router-test"),
        },
        domain.clone(),
        crucible_campaign::ChoiceValue::Boolean(false),
        crucible_campaign::ChoiceClassContext::new(std::collections::BTreeSet::new())
            .expect("choice class"),
        std::collections::BTreeSet::new(),
        true,
    )
    .expect("declaration");
    let repository = crucible_campaign::CampaignRepository::new(
        Arc::new(crucible_store::content_store::MemoryBlobBackend::new(
            "router-branch-test",
            4 * 1024 * 1024,
        )),
        Arc::new(crucible_store::content_store::MemoryRefBackend::new()),
    );
    repository
        .publish_choice_domain(&domain)
        .expect("publish domain");
    repository
        .publish_selectable(&declaration)
        .expect("publish selectable");
    let opportunity = crucible_campaign::ChoiceOpportunity::new(
        base_input.lineage().scenario(),
        &declaration,
        &domain,
        crucible_campaign::ChoiceCoordinate {
            scheduler: crucible_campaign::CampaignHash::derive("router-sched", b"b"),
            producer: crucible_campaign::CampaignHash::derive("router-prod", b"b"),
        },
        "router-branch",
        None,
    )
    .expect("opportunity");
    repository
        .publish_choice_opportunity(&opportunity)
        .expect("publish opportunity");
    let parent_id = crucible_campaign::ConfigurationId::from_hash(
        crucible_campaign::CampaignHash::from_bytes(parent.id().bytes),
    );
    let branch_point = opportunity.branch_point_id(parent_id);
    let selection = crucible_campaign::Selection::new_campaign_branch(
        &opportunity,
        &domain,
        crucible_campaign::ChoiceValue::Boolean(true),
        branch_point,
    )
    .expect("selection");
    repository
        .publish_selection(&selection)
        .expect("publish selection");
    let resolved = repository
        .resolve_selection(selection.id().expect("selection id"))
        .expect("resolved selection");
    let branch_input = CrucibleAttemptExecution::from_test_parts(
        base_input.lineage().clone(),
        base_input.scenario().clone(),
        base_input.attempt().clone(),
        base_input.path().clone(),
        CrucibleResolvedAttemptStart::Branch {
            parent: parent.clone(),
            selection: Box::new(resolved),
            selected: selected.clone(),
        },
    );

    let cp_parent = test_checkpoint(0x91);
    let cp_selected = test_checkpoint(0x92);
    let catalog = Arc::new(Mutex::new(HotForkAnchorCatalog::new()));
    {
        let mut guard = catalog.lock().expect("catalog");
        guard.register(
            crate::qemu_hot_fork_world::HotForkAnchorRoot::new(
                lineage,
                parent,
                crate::qemu_hot_fork_world_factory::QemuHotForkSourceWorldBoundary::ExactCheckpoint(
                    cp_parent,
                ),
                crate::vm_lifecycle::StateRootV0::from_hash(ContentHash::from_bytes(b"parent")),
                node_ids.clone(),
            )
            .expect("parent anchor"),
        );
        guard.register(
            crate::qemu_hot_fork_world::HotForkAnchorRoot::new(
                lineage,
                selected,
                crate::qemu_hot_fork_world_factory::QemuHotForkSourceWorldBoundary::ExactCheckpoint(
                    cp_selected,
                ),
                crate::vm_lifecycle::StateRootV0::from_hash(ContentHash::from_bytes(b"selected")),
                node_ids,
            )
            .expect("selected anchor"),
        );
    }

    let seen = Arc::new(Mutex::new(Vec::new()));
    let mut router = QemuHotFirstExecutionRouter::new(
        QemuHotForkWorldExecutionRunner::new(
            StubHotForkFactory {
                eligible_checkpoint: None,
                seen_checkpoints: Arc::clone(&seen),
                reconciliations: Arc::new(AtomicUsize::new(0)),
                recoveries: Arc::new(AtomicUsize::new(0)),
            },
            StubDriver {
                result: result.clone(),
            },
        ),
        StubFallbackRunner {
            result,
            calls: Arc::new(AtomicUsize::new(0)),
            reconciliations: Arc::new(AtomicUsize::new(0)),
        },
    )
    .with_anchor_catalog(Arc::clone(&catalog));

    let ctx = test_context(&branch_input, 0x93);
    let deepest = router
        .select_deepest_anchor(&branch_input, &ctx)
        .expect("deepest anchor finds selected");
    assert_eq!(deepest.matched_prefix_len(), 1);
    assert_eq!(
        deepest.anchor().boundary(),
        crate::qemu_hot_fork_world_factory::QemuHotForkSourceWorldBoundary::ExactCheckpoint(
            cp_selected
        )
    );

    let source_anchor = router
        .select_source_anchor(&branch_input, &ctx)
        .expect("source anchor resolves parent");
    assert_eq!(
        source_anchor.anchor().boundary(),
        crate::qemu_hot_fork_world_factory::QemuHotForkSourceWorldBoundary::ExactCheckpoint(
            cp_parent
        )
    );

    let _ = router
        .execute(&branch_input, &ctx)
        .expect("branch probes parent anchor checkpoint");
    assert_eq!(*seen.lock().expect("seen"), vec![Some(cp_parent), None]);
}

#[test]
fn router_selects_strict_ancestor_anchor_and_passes_source_configuration_override() {
    let (base_input, result) = test_execution_input();
    let lineage = base_input.lineage().id().expect("lineage id");
    let node_ids = base_input
        .scenario()
        .world()
        .vm_nodes()
        .iter()
        .map(|vm| vm.id.clone())
        .collect::<Vec<_>>();
    let post_boot_ancestor = base_input.start().configuration().clone();
    let first_decision = crucible_engine::Decision::RngDraw(crucible_engine::RngDecision::ordinal(
        crucible_engine::RngStreamId::from_name("router-strict-ancestor"),
        0,
        1,
    ));
    let second_decision =
        crucible_engine::Decision::RngDraw(crucible_engine::RngDecision::ordinal(
            crucible_engine::RngStreamId::from_name("router-strict-ancestor"),
            1,
            2,
        ));
    let parent = crucible_engine::Configuration {
        def: post_boot_ancestor.def.clone(),
        schedule: crucible_engine::Schedule::from_decisions(vec![first_decision.clone()]),
    };
    let selected = crucible_engine::Configuration {
        def: post_boot_ancestor.def.clone(),
        schedule: crucible_engine::Schedule::from_decisions(vec![first_decision, second_decision]),
    };

    let domain = crucible_campaign::ChoiceDomain::Boolean(
        crucible_campaign::BooleanDomain::new(1).expect("boolean domain"),
    );
    let declaration = crucible_campaign::SelectableDeclaration::new(
        "router-strict-ancestor",
        crucible_campaign::ChoiceSource::Scheduler {
            producer: String::from("router-test"),
        },
        domain.clone(),
        crucible_campaign::ChoiceValue::Boolean(false),
        crucible_campaign::ChoiceClassContext::new(std::collections::BTreeSet::new())
            .expect("choice class"),
        std::collections::BTreeSet::new(),
        true,
    )
    .expect("declaration");
    let repository = crucible_campaign::CampaignRepository::new(
        Arc::new(crucible_store::content_store::MemoryBlobBackend::new(
            "router-strict-ancestor-test",
            4 * 1024 * 1024,
        )),
        Arc::new(crucible_store::content_store::MemoryRefBackend::new()),
    );
    repository
        .publish_choice_domain(&domain)
        .expect("publish domain");
    repository
        .publish_selectable(&declaration)
        .expect("publish selectable");
    let opportunity = crucible_campaign::ChoiceOpportunity::new(
        base_input.lineage().scenario(),
        &declaration,
        &domain,
        crucible_campaign::ChoiceCoordinate {
            scheduler: crucible_campaign::CampaignHash::derive("router-sched", b"s"),
            producer: crucible_campaign::CampaignHash::derive("router-prod", b"s"),
        },
        "router-strict-ancestor",
        None,
    )
    .expect("opportunity");
    repository
        .publish_choice_opportunity(&opportunity)
        .expect("publish opportunity");
    let parent_id = crucible_campaign::ConfigurationId::from_hash(
        crucible_campaign::CampaignHash::from_bytes(parent.id().bytes),
    );
    let selection = crucible_campaign::Selection::new_campaign_branch(
        &opportunity,
        &domain,
        crucible_campaign::ChoiceValue::Boolean(true),
        opportunity.branch_point_id(parent_id),
    )
    .expect("selection");
    repository
        .publish_selection(&selection)
        .expect("publish selection");
    let resolved = repository
        .resolve_selection(selection.id().expect("selection id"))
        .expect("resolved selection");
    let branch_input = CrucibleAttemptExecution::from_test_parts(
        base_input.lineage().clone(),
        base_input.scenario().clone(),
        base_input.attempt().clone(),
        base_input.path().clone(),
        CrucibleResolvedAttemptStart::Branch {
            parent: parent.clone(),
            selection: Box::new(resolved),
            selected: selected.clone(),
        },
    );

    // Register ONLY the strict ancestor (e.g. post-boot template), not `parent`.
    let cp_ancestor = test_checkpoint(0x95);
    let catalog = Arc::new(Mutex::new(HotForkAnchorCatalog::new()));
    catalog.lock().expect("catalog").register(
        crate::qemu_hot_fork_world::HotForkAnchorRoot::new(
            lineage,
            post_boot_ancestor.clone(),
            crate::qemu_hot_fork_world_factory::QemuHotForkSourceWorldBoundary::ExactCheckpoint(
                cp_ancestor,
            ),
            crate::vm_lifecycle::StateRootV0::from_hash(ContentHash::from_bytes(b"post-boot")),
            node_ids,
        )
        .expect("ancestor anchor"),
    );

    struct RecordingStrictAncestorFactory {
        expected_cp: ExactCheckpointId,
        expected_source: ContentHash,
        started_config: crucible_engine::Configuration,
        seen: Arc<Mutex<Vec<(Option<ExactCheckpointId>, Option<ContentHash>)>>>,
        reconciliations: Arc<AtomicUsize>,
    }

    impl QemuHotForkWorldLifecycleFactory for RecordingStrictAncestorFactory {
        type Lifecycle = StubHotForkLifecycle;
        type Error = Infallible;

        fn try_start(
            &mut self,
            _input: &CrucibleAttemptExecution,
            context: &AttemptExecutionContext,
        ) -> Result<
            QemuHotForkWorldLifecycleStart<Self::Lifecycle>,
            AttemptWorkerFailure<Self::Error>,
        > {
            self.seen.lock().expect("seen").push((
                context.resume_checkpoint(),
                context.hot_fork_source_configuration(),
            ));
            if context.resume_checkpoint() == Some(self.expected_cp)
                && context.hot_fork_source_configuration() == Some(self.expected_source)
            {
                Ok(QemuHotForkWorldLifecycleStart::Started(
                    StubHotForkLifecycle {
                        runtime_basis: context.runtime_basis().expect("runtime basis"),
                        configuration: self.started_config.clone(),
                        reconciliations: Arc::clone(&self.reconciliations),
                    },
                ))
            } else {
                Ok(QemuHotForkWorldLifecycleStart::Declined)
            }
        }

        fn recover(&mut self, _lifecycle: Self::Lifecycle) -> Result<(), Self::Lifecycle> {
            Ok(())
        }

        fn quarantine(&mut self, _lifecycle: Self::Lifecycle) {}
    }

    let seen = Arc::new(Mutex::new(Vec::new()));
    let fallback_calls = Arc::new(AtomicUsize::new(0));
    let mut router = QemuHotFirstExecutionRouter::new(
        QemuHotForkWorldExecutionRunner::new(
            RecordingStrictAncestorFactory {
                expected_cp: cp_ancestor,
                expected_source: post_boot_ancestor.id(),
                started_config: selected,
                seen: Arc::clone(&seen),
                reconciliations: Arc::new(AtomicUsize::new(0)),
            },
            StubDriver {
                result: result.clone(),
            },
        ),
        StubFallbackRunner {
            result,
            calls: Arc::clone(&fallback_calls),
            reconciliations: Arc::new(AtomicUsize::new(0)),
        },
    )
    .with_anchor_catalog(Arc::clone(&catalog));

    let ctx = test_context(&branch_input, 0x96);
    let outcome = router
        .execute(&branch_input, &ctx)
        .expect("branch hot-forks from strict ancestor");
    assert_eq!(
        outcome.materialization(),
        CrucibleMaterializationTier::HotFork
    );
    assert_eq!(
        *seen.lock().expect("seen"),
        vec![(Some(cp_ancestor), Some(post_boot_ancestor.id()))]
    );
    assert_eq!(fallback_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn router_reprobes_catalog_when_demand_provider_registers_strict_ancestor_anchor() {
    let (base_input, result) = test_execution_input();
    let lineage = base_input.lineage().id().expect("lineage id");
    let node_ids = base_input
        .scenario()
        .world()
        .vm_nodes()
        .iter()
        .map(|vm| vm.id.clone())
        .collect::<Vec<_>>();
    let post_boot_ancestor = base_input.start().configuration().clone();
    let parent_decision =
        crucible_engine::Decision::RngDraw(crucible_engine::RngDecision::ordinal(
            crucible_engine::RngStreamId::from_name("router-demand-reprobe"),
            0,
            1,
        ));
    let parent = crucible_engine::Configuration {
        def: post_boot_ancestor.def.clone(),
        schedule: crucible_engine::Schedule::from_decisions(vec![parent_decision]),
    };
    let discover_input = CrucibleAttemptExecution::from_test_parts(
        base_input.lineage().clone(),
        base_input.scenario().clone(),
        base_input.attempt().clone(),
        base_input.path().clone(),
        CrucibleResolvedAttemptStart::Discover {
            configuration: parent.clone(),
        },
    );

    let cp_post_boot = test_checkpoint(0x97);
    let catalog = Arc::new(Mutex::new(HotForkAnchorCatalog::new()));

    struct DemandPostBootFactory {
        lineage: crucible_campaign::CampaignLineageId,
        post_boot_config: crucible_engine::Configuration,
        post_boot_cp: ExactCheckpointId,
        started_config: crucible_engine::Configuration,
        node_ids: Vec<crucible_engine::NodeId>,
        catalog: Arc<Mutex<HotForkAnchorCatalog>>,
        seen: Arc<Mutex<Vec<(Option<ExactCheckpointId>, Option<ContentHash>)>>>,
        reconciliations: Arc<AtomicUsize>,
    }

    impl QemuHotForkWorldLifecycleFactory for DemandPostBootFactory {
        type Lifecycle = StubHotForkLifecycle;
        type Error = Infallible;

        fn try_start(
            &mut self,
            _input: &CrucibleAttemptExecution,
            context: &AttemptExecutionContext,
        ) -> Result<
            QemuHotForkWorldLifecycleStart<Self::Lifecycle>,
            AttemptWorkerFailure<Self::Error>,
        > {
            self.seen.lock().expect("seen").push((
                context.resume_checkpoint(),
                context.hot_fork_source_configuration(),
            ));
            if context.resume_checkpoint().is_none() {
                // Simulate one-shot post-boot capture registering a strict-ancestor anchor.
                self.catalog.lock().expect("catalog").register(
                    crate::qemu_hot_fork_world::HotForkAnchorRoot::new(
                        self.lineage,
                        self.post_boot_config.clone(),
                        crate::qemu_hot_fork_world_factory::QemuHotForkSourceWorldBoundary::ExactCheckpoint(
                            self.post_boot_cp,
                        ),
                        crate::vm_lifecycle::StateRootV0::from_hash(ContentHash::from_bytes(
                            b"demand-post-boot",
                        )),
                        self.node_ids.clone(),
                    )
                    .expect("post-boot anchor"),
                );
                return Ok(QemuHotForkWorldLifecycleStart::Declined);
            }
            if context.resume_checkpoint() == Some(self.post_boot_cp)
                && context.hot_fork_source_configuration() == Some(self.post_boot_config.id())
            {
                return Ok(QemuHotForkWorldLifecycleStart::Started(
                    StubHotForkLifecycle {
                        runtime_basis: context.runtime_basis().expect("runtime basis"),
                        configuration: self.started_config.clone(),
                        reconciliations: Arc::clone(&self.reconciliations),
                    },
                ));
            }
            Ok(QemuHotForkWorldLifecycleStart::Declined)
        }

        fn recover(&mut self, _lifecycle: Self::Lifecycle) -> Result<(), Self::Lifecycle> {
            Ok(())
        }

        fn quarantine(&mut self, _lifecycle: Self::Lifecycle) {}
    }

    let seen = Arc::new(Mutex::new(Vec::new()));
    let fallback_calls = Arc::new(AtomicUsize::new(0));
    let mut router = QemuHotFirstExecutionRouter::new(
        QemuHotForkWorldExecutionRunner::new(
            DemandPostBootFactory {
                lineage,
                post_boot_config: post_boot_ancestor.clone(),
                post_boot_cp: cp_post_boot,
                started_config: parent,
                node_ids,
                catalog: Arc::clone(&catalog),
                seen: Arc::clone(&seen),
                reconciliations: Arc::new(AtomicUsize::new(0)),
            },
            StubDriver {
                result: result.clone(),
            },
        ),
        StubFallbackRunner {
            result,
            calls: Arc::clone(&fallback_calls),
            reconciliations: Arc::new(AtomicUsize::new(0)),
        },
    )
    .with_anchor_catalog(Arc::clone(&catalog));

    let ctx = test_context(&discover_input, 0x98);
    let outcome = router
        .execute(&discover_input, &ctx)
        .expect("reprobe hits freshly registered post-boot anchor");
    assert_eq!(
        outcome.materialization(),
        CrucibleMaterializationTier::HotFork
    );
    assert_eq!(
        *seen.lock().expect("seen"),
        vec![
            (None, None),
            (Some(cp_post_boot), Some(post_boot_ancestor.id())),
        ]
    );
    assert_eq!(fallback_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn router_skips_retroactive_signal_fault_anchor_and_selects_earlier_ancestor() {
    use crucible_engine::model::{
        BindingSearchCandidateSemantics, BindingSearchChoice, FaultObjectId, SearchChoiceId,
    };
    use crucible_engine::{SignalFaultCampaignReplayPlan, SignalFaultSelectable};

    let (base_input, result) = test_execution_input();
    let scenario = base_input.scenario().clone();
    let lineage_obj = base_input.lineage().clone();
    let lineage = lineage_obj.id().expect("lineage id");
    let genesis = base_input.start().configuration().clone();
    let node_ids: Vec<NodeId> = scenario
        .world()
        .vm_nodes()
        .iter()
        .map(|node| node.id.clone())
        .collect();

    // Build a 1-step ancestor (post-boot at t = 20) and a deeper 2-step parent
    // at t = 100 where a signal-fault choice at t = 100 is about to be branched.
    let step_1 = crucible_engine::Decision::RngDraw(crucible_engine::RngDecision::ordinal(
        crucible_engine::RngStreamId::from_name("router-signal-step-1"),
        0,
        1,
    ));
    let step_2 = crucible_engine::Decision::RngDraw(crucible_engine::RngDecision::ordinal(
        crucible_engine::RngStreamId::from_name("router-signal-step-2"),
        0,
        2,
    ));
    let post_boot = Configuration {
        def: genesis.def.clone(),
        schedule: crucible_engine::Schedule::from_decisions(vec![step_1.clone()]),
    };
    let at_choice_parent = Configuration {
        def: genesis.def,
        schedule: crucible_engine::Schedule::from_decisions(vec![step_1, step_2]),
    };

    let choice_id = SearchChoiceId::new(
        ContentHash::from_bytes(b"router-signal-prog"),
        &FaultObjectId::parse("router-binding").expect("binding id"),
        None,
        ContentHash::from_bytes(b"router-sample"),
        ContentHash::from_bytes(b"router-cands"),
    );
    let binding_choice = BindingSearchChoice {
        id: choice_id,
        candidates_digest: ContentHash::from_bytes(b"router-cands"),
        candidate_count: 2,
        candidate_semantics: BindingSearchCandidateSemantics::Outcome,
        selected_index: Some(0),
        overridden: false,
    };
    let selectable = SignalFaultSelectable::from_binding_choice(
        &at_choice_parent,
        VirtualTime { ticks: 100 },
        &binding_choice,
    )
    .expect("signal selectable");
    let selected = selectable
        .branch_selection(&at_choice_parent, 1)
        .expect("branch selection");
    let branch = selectable
        .resolve_branch(&selected)
        .expect("resolve branch");
    let target = branch.selected().clone();
    let replay = SignalFaultCampaignReplayPlan::new(target.clone(), vec![branch])
        .expect("signal replay plan");

    let cp_post_boot = test_checkpoint(0xB1);
    let cp_at_choice = test_checkpoint(0xB2);
    let catalog = Arc::new(Mutex::new(HotForkAnchorCatalog::new()));
    catalog.lock().expect("catalog").register(
        crate::qemu_hot_fork_world::HotForkAnchorRoot::new(
            lineage,
            post_boot.clone(),
            crate::qemu_hot_fork_world_factory::QemuHotForkSourceWorldBoundary::ExactCheckpoint(
                cp_post_boot,
            ),
            crate::vm_lifecycle::StateRootV0::from_hash(ContentHash::from_bytes(b"boot-20")),
            node_ids.clone(),
        )
        .expect("post-boot anchor")
        .with_frontier(VirtualTime { ticks: 20 }),
    );
    // Deeper anchor captured at t = 100 (same tick as the future override):
    // MUST be skipped because t = 100 is retroactive for the future branch at t = 100.
    catalog.lock().expect("catalog").register(
        crate::qemu_hot_fork_world::HotForkAnchorRoot::new(
            lineage,
            at_choice_parent,
            crate::qemu_hot_fork_world_factory::QemuHotForkSourceWorldBoundary::ExactCheckpoint(
                cp_at_choice,
            ),
            crate::vm_lifecycle::StateRootV0::from_hash(ContentHash::from_bytes(b"choice-100")),
            node_ids,
        )
        .expect("at-choice anchor")
        .with_frontier(VirtualTime { ticks: 100 }),
    );

    let branch_input = CrucibleAttemptExecution::from_test_parts(
        lineage_obj,
        scenario,
        base_input.attempt().clone(),
        base_input.path().clone(),
        CrucibleResolvedAttemptStart::Discover {
            configuration: target.clone(),
        },
    )
    .with_test_signal_fault_replay(replay);

    let seen = Arc::new(Mutex::new(Vec::new()));
    let fallback_calls = Arc::new(AtomicUsize::new(0));
    struct CaptureSelectedAnchorFactory {
        started_config: Configuration,
        seen: Arc<Mutex<Vec<(Option<ExactCheckpointId>, Option<ContentHash>)>>>,
        reconciliations: Arc<AtomicUsize>,
    }
    impl QemuHotForkWorldLifecycleFactory for CaptureSelectedAnchorFactory {
        type Lifecycle = StubHotForkLifecycle;
        type Error = Infallible;

        fn try_start(
            &mut self,
            _input: &CrucibleAttemptExecution,
            context: &AttemptExecutionContext,
        ) -> Result<
            QemuHotForkWorldLifecycleStart<Self::Lifecycle>,
            AttemptWorkerFailure<Self::Error>,
        > {
            self.seen.lock().expect("seen").push((
                context.resume_checkpoint(),
                context.hot_fork_source_configuration(),
            ));
            Ok(QemuHotForkWorldLifecycleStart::Started(
                StubHotForkLifecycle {
                    runtime_basis: context.runtime_basis().expect("runtime basis"),
                    configuration: self.started_config.clone(),
                    reconciliations: Arc::clone(&self.reconciliations),
                },
            ))
        }

        fn recover(&mut self, _lifecycle: Self::Lifecycle) -> Result<(), Self::Lifecycle> {
            Ok(())
        }

        fn quarantine(&mut self, _lifecycle: Self::Lifecycle) {}
    }

    let mut router = QemuHotFirstExecutionRouter::new(
        QemuHotForkWorldExecutionRunner::new(
            CaptureSelectedAnchorFactory {
                started_config: target,
                seen: Arc::clone(&seen),
                reconciliations: Arc::new(AtomicUsize::new(0)),
            },
            StubDriver {
                result: result.clone(),
            },
        ),
        StubFallbackRunner {
            result,
            calls: Arc::clone(&fallback_calls),
            reconciliations: Arc::new(AtomicUsize::new(0)),
        },
    )
    .with_anchor_catalog(catalog);

    let ctx = test_context(&branch_input, 0xB3);
    let outcome = router
        .execute(&branch_input, &ctx)
        .expect("router selects earlier non-retroactive anchor");
    assert_eq!(
        outcome.materialization(),
        CrucibleMaterializationTier::HotFork
    );
    assert_eq!(
        *seen.lock().expect("seen"),
        vec![(Some(cp_post_boot), Some(post_boot.id()))]
    );
    assert_eq!(fallback_calls.load(Ordering::SeqCst), 0);
}
