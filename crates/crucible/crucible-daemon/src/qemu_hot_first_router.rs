//! Hot-first execution routing with exact-origin fallback.
//!
//! Eligible `Execute` attempts — both initial starts and demanded
//! `ExactCheckpoint` resumes — attempt a whole-world retained source before
//! delegating an explicit decline to the configured lower-tier runner.
//! Non-`Execute` start modes, continuation-input replays, and `AfterAttempt`
//! starts bypass hot fork, and the selected route retains exclusive semantic
//! reconciliation ownership until completion.

use std::sync::{Arc, Mutex};

use crucible_campaign::AttemptStartMode;

use crate::qemu_hot_fork_world::{HotForkAnchorCatalog, HotForkAnchorSelection};
use crate::qemu_hot_fork_world_factory::AttemptWorkerFailureExt;
use crate::{
    AttemptExecutionContext, AttemptExecutionDisposition, AttemptExecutionReconciliationStep,
    AttemptWorkerFailure, CrucibleAttemptExecution, CrucibleExecutionOutcome,
    CrucibleExecutionRunner, QemuFreshAttemptDriver, QemuHotForkWorldExecutionAttempt,
    QemuHotForkWorldExecutionRunner, QemuHotForkWorldExecutionRunnerError,
    QemuHotForkWorldLifecycleFactory,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QemuHotFirstPendingRoute {
    HotFork,
    Fallback,
}

/// Hot-first execution router with an exact-origin fallback runner.
///
/// Eligible `Execute` attempts try one retained source world — at either
/// canonical genesis (`resume_checkpoint == None`) or a demanded
/// `ExactCheckpoint` (`resume_checkpoint == Some(_)`) — and use `fallback`
/// only when the hot-fork factory explicitly declines or the attempt is
/// outside the hot-fork domain (such as `CaptureMaterializedStart`,
/// `SavepointCapture`, `AfterAttempt`, or continuation-input replay).
pub(crate) struct QemuHotFirstExecutionRouter<F, D, R>
where
    F: QemuHotForkWorldLifecycleFactory,
{
    hot_fork: QemuHotForkWorldExecutionRunner<F, D>,
    fallback: R,
    anchors: Option<Arc<Mutex<HotForkAnchorCatalog>>>,
    pending: Option<QemuHotFirstPendingRoute>,
}

impl<F, D, R> QemuHotFirstExecutionRouter<F, D, R>
where
    F: QemuHotForkWorldLifecycleFactory,
{
    /// Creates a router from a whole-world hot-fork runner and exact-origin fallback.
    #[must_use]
    pub(crate) const fn new(hot_fork: QemuHotForkWorldExecutionRunner<F, D>, fallback: R) -> Self {
        Self {
            hot_fork,
            fallback,
            anchors: None,
            pending: None,
        }
    }

    /// Attaches a retained hot-fork anchor catalog for deepest-ancestor routing.
    #[must_use]
    pub(crate) fn with_anchor_catalog(mut self, anchors: Arc<Mutex<HotForkAnchorCatalog>>) -> Self {
        self.anchors = Some(anchors);
        self
    }

    /// Selects the deepest retained hot-fork anchor matching `input`'s start configuration.
    #[must_use]
    pub(crate) fn select_deepest_anchor(
        &self,
        input: &CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
    ) -> Option<HotForkAnchorSelection> {
        if !Self::hot_fork_eligible(input, context) {
            return None;
        }
        let lineage = input.lineage().id().ok()?;
        let anchors = self.anchors.as_ref()?.lock().ok()?;
        let target = input.start().configuration();
        anchors.select_deepest_ancestor(lineage, target)
    }

    /// Reports whether `input` and `context` may be routed to the hot-fork runner.
    ///
    /// Both canonical-genesis starts and demanded `ExactCheckpoint` resumes are
    /// eligible when executing normally without continuation-input or
    /// `AfterAttempt` replay overrides.
    #[must_use]
    pub(crate) fn hot_fork_eligible(
        input: &CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
    ) -> bool {
        context.start_mode() == AttemptStartMode::Execute
            && input.attempt().continuation_input().is_none()
            && !matches!(
                input.start(),
                crate::CrucibleResolvedAttemptStart::AfterAttempt { .. }
            )
    }
}

/// Failure from hot-first materialization routing or its selected runner.
#[derive(Debug, thiserror::Error)]
pub(crate) enum QemuHotFirstExecutionRouterError<H, R> {
    /// A previous successful result still owns post-publication authority.
    #[error("hot-first QEMU router still awaits prior semantic reconciliation")]
    PriorReconciliationPending,
    /// Whole-world hot-fork execution failed after exact source selection.
    #[error("whole-world hot-fork execution failed")]
    HotFork(#[source] H),
    /// Exact-origin fallback execution failed.
    #[error("fallback QEMU execution failed")]
    Fallback(#[source] R),
    /// Reconciliation arrived before any successful routed execution.
    #[error("hot-first QEMU router has no pending reconciliation")]
    NoPendingReconciliation,
}

impl<F, D, R> CrucibleExecutionRunner for QemuHotFirstExecutionRouter<F, D, R>
where
    F: QemuHotForkWorldLifecycleFactory,
    D: QemuFreshAttemptDriver,
    R: CrucibleExecutionRunner,
{
    type Error = QemuHotFirstExecutionRouterError<
        QemuHotForkWorldExecutionRunnerError<F::Error, D::Error>,
        R::Error,
    >;

    fn execute(
        &mut self,
        input: &CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
    ) -> Result<CrucibleExecutionOutcome, AttemptWorkerFailure<Self::Error>> {
        if self.pending.is_some() {
            return Err(AttemptWorkerFailure::Terminal(
                QemuHotFirstExecutionRouterError::PriorReconciliationPending,
            ));
        }

        if Self::hot_fork_eligible(input, context) {
            let _selected_anchor = self.select_deepest_anchor(input, context);
            match self
                .hot_fork
                .try_execute(input, context)
                .map_err(|failure| failure.map(QemuHotFirstExecutionRouterError::HotFork))?
            {
                QemuHotForkWorldExecutionAttempt::Declined => {}
                QemuHotForkWorldExecutionAttempt::Executed(outcome) => {
                    self.pending = Some(QemuHotFirstPendingRoute::HotFork);
                    return Ok(outcome);
                }
            }
        }

        let outcome = self
            .fallback
            .execute(input, context)
            .map_err(|failure| failure.map(QemuHotFirstExecutionRouterError::Fallback))?;
        self.pending = Some(QemuHotFirstPendingRoute::Fallback);
        Ok(outcome)
    }

    fn reconcile_execution(
        &mut self,
        disposition: AttemptExecutionDisposition,
    ) -> Result<AttemptExecutionReconciliationStep, AttemptWorkerFailure<Self::Error>> {
        let route = self.pending.ok_or_else(|| {
            AttemptWorkerFailure::Terminal(
                QemuHotFirstExecutionRouterError::NoPendingReconciliation,
            )
        })?;
        let reconciled = match route {
            QemuHotFirstPendingRoute::HotFork => self
                .hot_fork
                .reconcile_execution(disposition)
                .map_err(|failure| failure.map(QemuHotFirstExecutionRouterError::HotFork)),
            QemuHotFirstPendingRoute::Fallback => self
                .fallback
                .reconcile_execution(disposition)
                .map_err(|failure| failure.map(QemuHotFirstExecutionRouterError::Fallback)),
        };
        match reconciled {
            Ok(AttemptExecutionReconciliationStep::Complete) => {
                self.pending = None;
                Ok(AttemptExecutionReconciliationStep::Complete)
            }
            Ok(AttemptExecutionReconciliationStep::Progressed) => {
                Ok(AttemptExecutionReconciliationStep::Progressed)
            }
            Err(failure @ AttemptWorkerFailure::Retryable(_)) => Err(failure),
            Err(
                failure @ (AttemptWorkerFailure::Canceled(_) | AttemptWorkerFailure::Terminal(_)),
            ) => {
                self.pending = None;
                Err(failure)
            }
        }
    }

    fn quarantine_pending_execution(&mut self) {
        let Some(route) = self.pending.take() else {
            return;
        };
        match route {
            QemuHotFirstPendingRoute::HotFork => {
                self.hot_fork.quarantine_pending_execution();
            }
            QemuHotFirstPendingRoute::Fallback => {
                self.fallback.quarantine_pending_execution();
            }
        }
    }
}

impl<F, D, R> crate::QemuSelectedOriginVerifier for QemuHotFirstExecutionRouter<F, D, R>
where
    F: QemuHotForkWorldLifecycleFactory,
    D: QemuFreshAttemptDriver,
    R: crate::QemuSelectedOriginVerifier,
{
    fn verify_selected_origin(
        &mut self,
        input: &CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
        target: &crate::qemu_campaign_driver::QemuSelectedResumeBoundary,
    ) -> Result<crate::QemuSavepointReplayProof, AttemptWorkerFailure<Self::Error>> {
        if self.pending.is_some() {
            return Err(AttemptWorkerFailure::Terminal(
                QemuHotFirstExecutionRouterError::PriorReconciliationPending,
            ));
        }
        self.fallback
            .verify_selected_origin(input, context, target)
            .map_err(|failure| failure.map(QemuHotFirstExecutionRouterError::Fallback))
    }
}

impl<F, D, R> crate::QemuAttemptStartVerifier for QemuHotFirstExecutionRouter<F, D, R>
where
    F: QemuHotForkWorldLifecycleFactory,
    D: QemuFreshAttemptDriver,
    R: crate::QemuAttemptStartVerifier,
{
    fn verify_attempt_start(
        &mut self,
        input: &CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
    ) -> Result<crate::QemuAttemptStartReplayProof, AttemptWorkerFailure<Self::Error>> {
        if self.pending.is_some() {
            return Err(AttemptWorkerFailure::Terminal(
                QemuHotFirstExecutionRouterError::PriorReconciliationPending,
            ));
        }
        self.fallback
            .verify_attempt_start(input, context)
            .map_err(|failure| failure.map(QemuHotFirstExecutionRouterError::Fallback))
    }
}

#[cfg(test)]
// crucible-lint: allow panic-shortcut -- unit tests use expect for failure localization.
#[allow(clippy::expect_used)]
mod tests {
    use std::convert::Infallible;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use crucible_campaign::{
        Attempt, AttemptId, AttemptResourceLimits, AttemptRetentionPolicyDisposition, AttemptStart,
        AttemptStartMode, BranchPath, CampaignLineage, CampaignLineageId, ExactCheckpointId,
        ExecutionId, ExecutionRetentionIntent, StopCondition,
    };
    use crucible_engine::{
        CheckpointTerminalCause, Configuration, ContentHash, ExecutionFingerprint,
        FingerprintSample, NodeId, QuantumOutcome, QuantumRequest, QuantumTerminalVerdict,
        SchedulerError, SchedulerEventLogEntry, SchedulerQuiescence, SelectionDecision,
        VirtualTime,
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
        let properties =
            crucible_campaign::PropertyVerdictSet::new(std::collections::BTreeMap::new())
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
        let result =
            PreparedSemanticAttemptResult::new(candidate, vec![measurement_evidence], None)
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
        let basis = AttemptExecutionRuntimeBasis::new(
            AttemptExecutionKey::new(lineage, attempt),
            execution,
        );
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
        fn set_attempt_stop_frontier(
            &mut self,
            _: Option<VirtualTime>,
        ) -> Result<(), SchedulerError> {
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
        fn fault_evidence_snapshot(
            &self,
        ) -> Result<ProductionFaultEvidenceSnapshot, SchedulerError> {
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
        fn sample_fingerprint(
            &mut self,
            node: NodeId,
        ) -> Result<FingerprintSample, SchedulerError> {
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
        ) -> Result<AttemptExecutionReconciliationStep, crucible_control_api::LifecycleApiError>
        {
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
        ) -> Result<
            QemuHotForkWorldLifecycleStart<Self::Lifecycle>,
            AttemptWorkerFailure<Self::Error>,
        > {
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
        ) -> Result<QemuFreshDriveOutcome<Self::Pending>, AttemptWorkerFailure<Self::Error>>
        {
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
}
