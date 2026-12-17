//! Bounded process-local evidence capture for QEMU attempts.
//!
//! This observer decorates a resource-owned lifecycle without acquiring any
//! launch or shutdown authority of its own. It retains exact event,
//! fingerprint, frontier, and resolved-effect material for replay
//! callers that need to build a reproduction artifact after the campaign
//! repository accepts the observation.
//!
//! Packaged fresh, exact-resume, and hot-fork factories share one evidence
//! handle for each worker. Their terminal execution wrapper consumes the
//! completed capture and attaches its terminal fingerprints to the prepared
//! semantic result before publication.

use crucible_engine::{
    Configuration, FingerprintSample, NodeId, SchedulerError, SchedulerEventLogEntry,
    SchedulerOperationalFailureClass, SelectionDecision,
};

// crucible-lint: allow host-nondeterminism-state -- the observer forwards scheduler-owned quantum requests and records successful outcomes without selecting modeled state.
use crucible_engine::{QuantumOutcome, QuantumRequest};
use crucible_qemu_host::QemuNodeSelectablePendingRequest;
use crucible_qemu_protocol::SelectionReply;
use thiserror::Error;

use super::{
    AttemptExecutionContext, AttemptExecutionProduct, AttemptWorkerFailure,
    CrucibleExecutionOutcome, CrucibleExecutionRunner, MAX_QEMU_ATTEMPT_GENERATION_NODES,
    MAX_QEMU_CAMPAIGN_EVENT_LOG_BYTES, MAX_QEMU_CAMPAIGN_EVENT_LOG_ENTRIES,
    QemuAttemptContinuation, QemuFreshAttemptLifecycleFactory, QemuFreshAttemptLifecycleOwner,
};
use crate::{AttemptExecutionDisposition, AttemptExecutionReconciliationStep};

const MAX_EXECUTION_FINGERPRINT_SAMPLES: usize = MAX_QEMU_ATTEMPT_GENERATION_NODES * 2;
const MAX_TERMINAL_FINGERPRINT_SAMPLES: usize = MAX_QEMU_ATTEMPT_GENERATION_NODES;

/// Lifecycle wrapper that records exact process-local execution evidence.
///
/// Resource enforcement remains wholly owned by the wrapped lifecycle. This
/// observer records only successfully completed scheduler operations and never
/// substitutes for the attempt's process or storage guard.
pub struct QemuObservedFreshAttemptLifecycle<L> {
    lifecycle: L,
    initial_fingerprints_recorded: bool,
    post_first_quantum_fingerprints_recorded: bool,
    fingerprint_nodes: Vec<NodeId>,
    staged_terminal_fingerprints: Option<Vec<FingerprintSample>>,
    selected_preselection_event_count: Option<usize>,
    evidence: QemuAttemptExecutionEvidence,
}

impl<L> QemuObservedFreshAttemptLifecycle<L> {
    pub(crate) fn new(
        lifecycle: L,
        fingerprint_nodes: Vec<NodeId>,
        evidence: QemuAttemptExecutionEvidence,
    ) -> Self {
        Self {
            lifecycle,
            initial_fingerprints_recorded: false,
            post_first_quantum_fingerprints_recorded: false,
            fingerprint_nodes,
            staged_terminal_fingerprints: None,
            selected_preselection_event_count: None,
            evidence,
        }
    }

    pub(crate) fn lifecycle(&self) -> &L {
        &self.lifecycle
    }

    pub(crate) fn lifecycle_mut(&mut self) -> &mut L {
        &mut self.lifecycle
    }

    pub(crate) fn into_recovery_parts(self) -> (L, Vec<NodeId>, QemuAttemptExecutionEvidence) {
        (self.lifecycle, self.fingerprint_nodes, self.evidence)
    }

    pub(crate) fn take_staged_terminal_fingerprints(&mut self) -> Option<Vec<FingerprintSample>> {
        self.staged_terminal_fingerprints.take()
    }

    pub(crate) fn restore_staged_terminal_fingerprints(
        &mut self,
        samples: Option<Vec<FingerprintSample>>,
    ) {
        self.staged_terminal_fingerprints = samples;
    }

    /// Completes retained evidence when a settled lifecycle is promoted into a
    /// hot-fork source world instead of calling [`QemuFreshAttemptLifecycleOwner::shutdown`].
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] if recording the completed evidence snapshot fails.
    pub(crate) fn complete_evidence_for_promotion(
        evidence: &QemuAttemptExecutionEvidence,
        resolved_effect_trace: Option<Vec<u8>>,
        terminal_fingerprints: Option<Vec<FingerprintSample>>,
    ) -> Result<(), SchedulerError> {
        evidence.complete(&[], resolved_effect_trace, terminal_fingerprints)
    }
}

impl<L> QemuFreshAttemptLifecycleOwner for QemuObservedFreshAttemptLifecycle<L>
where
    L: QemuFreshAttemptLifecycleOwner,
{
    super::forward_qemu_lifecycle_status_methods!(lifecycle);

    fn select_live_network_preselection(
        &mut self,
        selection: SelectionDecision,
    ) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError> {
        let entries = self.lifecycle.select_live_network_preselection(selection)?;
        let selected_prefix_end = self
            .evidence
            .record_selected_preselection_selection(&entries)?;
        self.selected_preselection_event_count = Some(selected_prefix_end);
        Ok(entries)
    }

    fn settle_live_network_preselection(&mut self) -> Result<QuantumOutcome, SchedulerError> {
        let outcome = self.lifecycle.settle_live_network_preselection()?;
        if let Some(selected_prefix_end) = self.selected_preselection_event_count {
            self.evidence.record_selected_preselection_suffix(
                &outcome.event_log_entries,
                selected_prefix_end,
            )?;
        } else {
            self.evidence
                .record_preselection_settlement(&outcome.event_log_entries)?;
        }
        self.selected_preselection_event_count = None;
        Ok(outcome)
    }

    fn settle_live_storage_preselection(&mut self) -> Result<QuantumOutcome, SchedulerError> {
        let prior_quanta = self.lifecycle.completed_quanta();
        let outcome = self.lifecycle.settle_live_storage_preselection()?;
        let completed_quanta = self.lifecycle.completed_quanta();
        if completed_quanta < prior_quanta {
            return Err(SchedulerError::BoundaryViolation {
                message: format!(
                    "observed scheduler quantum coordinate regressed from {prior_quanta} to {completed_quanta}"
                ),
            });
        }
        self.evidence.record(
            completed_quanta,
            outcome.frontier,
            &outcome.event_log_entries,
        )?;
        Ok(outcome)
    }

    // crucible-lint: allow host-nondeterminism-state -- quantum authority remains with the wrapped scheduler lifecycle; this wrapper retains its successful result.
    fn drive_quantum(&mut self, request: QuantumRequest) -> Result<QuantumOutcome, SchedulerError> {
        if !self.initial_fingerprints_recorded {
            self.record_fingerprints()?;
            self.initial_fingerprints_recorded = true;
        }

        let prior_quanta = self.lifecycle.completed_quanta();
        // crucible-lint: allow host-nondeterminism-state -- the wrapped lifecycle remains the sole quantum driver.
        let outcome = self.lifecycle.drive_quantum(request)?;
        let completed_quanta = self.lifecycle.completed_quanta();
        if completed_quanta < prior_quanta {
            return Err(SchedulerError::BoundaryViolation {
                message: format!(
                    "observed scheduler quantum coordinate regressed from {prior_quanta} to {completed_quanta}"
                ),
            });
        }
        self.evidence.record(
            completed_quanta,
            outcome.frontier,
            &outcome.event_log_entries,
        )?;
        if completed_quanta > prior_quanta && !self.post_first_quantum_fingerprints_recorded {
            self.record_fingerprints()?;
            self.post_first_quantum_fingerprints_recorded = true;
        }
        Ok(outcome)
    }

    fn apply_selectable_reply(
        &mut self,
        parent: &Configuration,
        decision: SelectionDecision,
        selected: &Configuration,
        pending: &QemuNodeSelectablePendingRequest,
        reply: &SelectionReply,
    ) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError> {
        let entries = self
            .lifecycle
            .apply_selectable_reply(parent, decision, selected, pending, reply)?;

        // Selectable replies append scheduler entries after the quantum result
        // has been recorded. They belong to the same exact evidence prefix.
        self.evidence.record_appended_entries(&entries)?;
        Ok(entries)
    }

    fn apply_network_fault_selection(
        &mut self,
        parent: &Configuration,
        decision: SelectionDecision,
        selected: &Configuration,
    ) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError> {
        let entries = self
            .lifecycle
            .apply_network_fault_selection(parent, decision, selected)?;
        self.evidence.record_appended_entries(&entries)?;
        Ok(entries)
    }

    fn apply_default_network_fault_branch(
        &mut self,
        branch: &crucible_engine::NetworkFaultCampaignBranch,
        nodes: &std::collections::BTreeSet<NodeId>,
    ) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError> {
        let entries = self
            .lifecycle
            .apply_default_network_fault_branch(branch, nodes)?;
        self.evidence.record_appended_entries(&entries)?;
        Ok(entries)
    }

    fn prepare_terminal_fingerprints(&mut self) -> Result<(), SchedulerError> {
        self.lifecycle.prepare_terminal_fingerprints()?;
        if self.staged_terminal_fingerprints.is_some() {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from("terminal fingerprints were already prepared"),
            });
        }

        let samples = self.sample_fingerprints()?;
        self.evidence.record_semantic_stop()?;
        self.staged_terminal_fingerprints = Some(samples);
        Ok(())
    }

    fn shutdown(&mut self) -> Result<Vec<SchedulerEventLogEntry>, SchedulerError> {
        let resolved_effect_trace = self.lifecycle.resolved_effect_trace();
        let final_events = self.lifecycle.shutdown()?;
        let terminal_fingerprints = self.staged_terminal_fingerprints.take();
        self.evidence
            .complete(&final_events, resolved_effect_trace?, terminal_fingerprints)?;
        Ok(final_events)
    }
}

impl<L> QemuObservedFreshAttemptLifecycle<L>
where
    L: QemuFreshAttemptLifecycleOwner,
{
    fn record_fingerprints(&mut self) -> Result<(), SchedulerError> {
        let samples = self.sample_fingerprints()?;
        self.evidence.record_fingerprints(samples)
    }

    fn sample_fingerprints(&mut self) -> Result<Vec<FingerprintSample>, SchedulerError> {
        let mut samples = Vec::new();
        samples
            .try_reserve(self.fingerprint_nodes.len())
            .map_err(|_| SchedulerError::BoundaryViolation {
                message: String::from("reserve execution fingerprint samples: allocation failed"),
            })?;
        for expected in &self.fingerprint_nodes {
            let sample = self.lifecycle.sample_fingerprint(expected.clone())?;
            if sample.node != *expected {
                return Err(SchedulerError::BoundaryViolation {
                    message: format!(
                        "execution fingerprint sample named node `{}` while `{}` was requested",
                        sample.node.name, expected.name
                    ),
                });
            }
            samples.push(sample);
        }
        Ok(samples)
    }
}

mod store;
pub use store::{QemuAttemptExecutionEvidence, QemuAttemptExecutionEvidenceSnapshot};

/// Adds bounded process-local evidence capture to a QEMU lifecycle factory.
pub struct QemuObservedFreshAttemptLifecycleFactory<F> {
    inner: F,
    evidence: QemuAttemptExecutionEvidence,
}

impl<F> QemuObservedFreshAttemptLifecycleFactory<F> {
    /// Wraps a fresh factory and returns its read-only evidence handle.
    #[must_use]
    pub fn with_evidence(inner: F) -> (Self, QemuAttemptExecutionEvidence) {
        let evidence = QemuAttemptExecutionEvidence::default();
        (
            Self {
                inner,
                evidence: evidence.clone(),
            },
            evidence,
        )
    }

    /// Wraps a lifecycle factory with an existing per-worker evidence owner.
    pub(crate) fn with_shared_evidence(inner: F, evidence: QemuAttemptExecutionEvidence) -> Self {
        Self { inner, evidence }
    }

    /// Returns the wrapped factory for tier-specific forwarding.
    pub(crate) fn inner_mut(&mut self) -> &mut F {
        &mut self.inner
    }

    /// Returns the shared process-local evidence owner for prefix seeding.
    pub(crate) const fn evidence(&self) -> &QemuAttemptExecutionEvidence {
        &self.evidence
    }

    /// Resets the worker evidence and derives the canonical VM-node sample set.
    ///
    /// # Errors
    ///
    /// Returns a classified scheduler failure when the evidence owner cannot be
    /// reset or the authenticated world exceeds or violates the node bound.
    pub(crate) fn prepare_observation(
        &self,
        source: &crucible_engine::ScenarioDefForm,
    ) -> Result<Vec<NodeId>, AttemptWorkerFailure<SchedulerError>> {
        self.evidence
            .reset()
            .map_err(AttemptWorkerFailure::Retryable)?;
        let vm_nodes = source.world().vm_nodes();
        if vm_nodes.len() > MAX_TERMINAL_FINGERPRINT_SAMPLES {
            return Err(AttemptWorkerFailure::Terminal(store::evidence_limit(
                "qemu-terminal-fingerprint-node-count",
                0,
                vm_nodes.len() as u64,
                MAX_TERMINAL_FINGERPRINT_SAMPLES as u64,
            )));
        }
        let mut fingerprint_nodes = vm_nodes
            .iter()
            .map(|node| node.id.clone())
            .collect::<Vec<_>>();
        fingerprint_nodes.sort_by(|left, right| left.name.cmp(&right.name));
        if let Some(duplicate) = fingerprint_nodes
            .windows(2)
            .find(|pair| pair[0] == pair[1])
            .map(|pair| pair[0].name.clone())
        {
            return Err(AttemptWorkerFailure::Terminal(
                SchedulerError::BoundaryViolation {
                    message: format!(
                        "authenticated World contains duplicate VM node `{duplicate}` for fingerprint capture"
                    ),
                },
            ));
        }
        Ok(fingerprint_nodes)
    }

    /// Wraps one started lifecycle with the prepared sample set.
    pub(crate) fn observe<L>(
        &self,
        lifecycle: L,
        fingerprint_nodes: Vec<NodeId>,
    ) -> QemuObservedFreshAttemptLifecycle<L> {
        QemuObservedFreshAttemptLifecycle::new(lifecycle, fingerprint_nodes, self.evidence.clone())
    }
}

/// Attaches a completed lifecycle's terminal samples to its semantic result.
pub(crate) struct QemuTerminalEvidenceExecutionRunner<R> {
    inner: R,
    evidence: QemuAttemptExecutionEvidence,
}

impl<R> QemuTerminalEvidenceExecutionRunner<R> {
    /// Binds an execution router to its retained per-worker evidence owner.
    pub(crate) const fn new(inner: R, evidence: QemuAttemptExecutionEvidence) -> Self {
        Self { inner, evidence }
    }

    /// Consumes the wrapper into its runner and evidence owner.
    #[cfg(test)]
    pub(crate) fn into_parts(self) -> (R, QemuAttemptExecutionEvidence) {
        (self.inner, self.evidence)
    }
}

/// Failure to execute or attach one QEMU terminal evidence set.
#[derive(Debug, Error)]
pub(crate) enum QemuTerminalEvidenceExecutionRunnerError<E> {
    /// The routed QEMU attempt failed before it produced a semantic result.
    #[error("QEMU execution failed before terminal evidence publication")]
    Inner(#[source] E),
    /// The completed lifecycle evidence could not be read.
    #[error("read completed QEMU terminal evidence: {0}")]
    Evidence(#[source] SchedulerError),
    /// The routed attempt succeeded without publishing a terminal set.
    #[error("successful QEMU observation has no completed terminal fingerprints")]
    MissingTerminalFingerprints,
    /// The terminal set could not be bound to the prepared result.
    #[error("attach QEMU terminal evidence to the prepared semantic result: {0}")]
    Prepared(#[source] crate::PreparedSemanticResultCodecError),
}

impl<R> CrucibleExecutionRunner for QemuTerminalEvidenceExecutionRunner<R>
where
    R: CrucibleExecutionRunner,
{
    type Error = QemuTerminalEvidenceExecutionRunnerError<R::Error>;

    fn execute(
        &mut self,
        input: &crate::CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
    ) -> Result<CrucibleExecutionOutcome, AttemptWorkerFailure<Self::Error>> {
        let outcome = self
            .inner
            .execute(input, context)
            .map_err(map_terminal_evidence_inner_failure)?;
        let (product, materialization) = outcome.into_parts();
        let product = match product {
            AttemptExecutionProduct::PreparedSemantic(result) => {
                let attached = self
                    .evidence
                    .snapshot()
                    .map_err(map_terminal_evidence_snapshot_failure)
                    .and_then(|snapshot| {
                        snapshot
                            .terminal_fingerprints()
                            .ok_or_else(|| {
                                AttemptWorkerFailure::Terminal(
                                    QemuTerminalEvidenceExecutionRunnerError::MissingTerminalFingerprints,
                                )
                            })
                            .map(<[FingerprintSample]>::to_vec)
                    })
                    .and_then(|terminal_fingerprints| {
                        result.with_terminal_fingerprints(terminal_fingerprints).map_err(|error| {
                            AttemptWorkerFailure::Terminal(
                                QemuTerminalEvidenceExecutionRunnerError::Prepared(error),
                            )
                        })
                    });
                match attached {
                    Ok(result) => AttemptExecutionProduct::PreparedSemantic(Box::new(result)),
                    Err(failure) => {
                        self.inner.quarantine_pending_execution();
                        return Err(failure);
                    }
                }
            }
            product => product,
        };

        Ok(CrucibleExecutionOutcome::new(product, materialization))
    }

    fn reconcile_execution(
        &mut self,
        disposition: AttemptExecutionDisposition,
    ) -> Result<AttemptExecutionReconciliationStep, AttemptWorkerFailure<Self::Error>> {
        self.inner
            .reconcile_execution(disposition)
            .map_err(map_terminal_evidence_inner_failure)
    }

    fn quarantine_pending_execution(&mut self) {
        self.inner.quarantine_pending_execution();
    }
}

/// Failure to construct an evidence-observed QEMU lifecycle.
#[derive(Debug, Error)]
pub enum QemuObservedFreshAttemptLifecycleFactoryError<E> {
    /// The wrapped guarded lifecycle factory rejected construction.
    #[error("construct guarded QEMU lifecycle: {0}")]
    Inner(#[source] E),
    /// The process-local evidence recorder could not be reset.
    #[error("reset QEMU attempt execution evidence: {0}")]
    Evidence(#[source] SchedulerError),
}

impl<F> QemuFreshAttemptLifecycleFactory for QemuObservedFreshAttemptLifecycleFactory<F>
where
    F: QemuFreshAttemptLifecycleFactory,
{
    type Lifecycle = QemuObservedFreshAttemptLifecycle<F::Lifecycle>;
    type Error = QemuObservedFreshAttemptLifecycleFactoryError<F::Error>;

    fn configure_attempt_continuation(
        &mut self,
        continuation: Option<QemuAttemptContinuation<'_>>,
    ) -> bool {
        self.inner.configure_attempt_continuation(continuation)
    }

    fn start_fresh_lifecycle(
        &mut self,
        // crucible-lint: allow host-nondeterminism-state -- the authenticated scenario is forwarded unchanged to the guarded lifecycle factory.
        scenario: &crucible_engine::ScenarioDef,
        source: &crucible_engine::ScenarioDefForm,
        // crucible-lint: allow host-nondeterminism-state -- the authenticated start configuration is forwarded unchanged to the guarded lifecycle factory.
        start: &crucible_engine::Configuration,
        signal_fault_replay: &crucible_engine::SignalFaultCampaignReplayPlan,
        context: &AttemptExecutionContext,
    ) -> Result<Self::Lifecycle, AttemptWorkerFailure<Self::Error>> {
        let fingerprint_nodes = self
            .prepare_observation(source)
            .map_err(map_observed_evidence_failure::<F::Error>)?;
        let lifecycle = self
            .inner
            .start_fresh_lifecycle(scenario, source, start, signal_fault_replay, context)
            .map_err(map_observed_inner_failure)?;
        Ok(self.observe(lifecycle, fingerprint_nodes))
    }

    fn try_promote_decision_point(
        &mut self,
        mut lifecycle: Self::Lifecycle,
        input: &crate::CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
        configuration: &Configuration,
    ) -> Result<super::QemuDecisionPointPromotion<Self::Lifecycle>, SchedulerError> {
        let resolved_effect_trace = lifecycle.lifecycle().resolved_effect_trace()?;
        let terminal_fingerprints = lifecycle.take_staged_terminal_fingerprints();
        let (inner, fingerprint_nodes, evidence) = lifecycle.into_recovery_parts();
        match self
            .inner
            .try_promote_decision_point(inner, input, context, configuration)?
        {
            super::QemuDecisionPointPromotion::Promoted => {
                QemuObservedFreshAttemptLifecycle::<F::Lifecycle>::complete_evidence_for_promotion(
                    &evidence,
                    resolved_effect_trace,
                    terminal_fingerprints,
                )?;
                Ok(super::QemuDecisionPointPromotion::Promoted)
            }
            super::QemuDecisionPointPromotion::Declined(inner) => {
                let mut observed =
                    QemuObservedFreshAttemptLifecycle::new(inner, fingerprint_nodes, evidence);
                observed.restore_staged_terminal_fingerprints(terminal_fingerprints);
                Ok(super::QemuDecisionPointPromotion::Declined(observed))
            }
        }
    }

    fn reconcile_promoted_decision_point(&mut self, disposition: AttemptExecutionDisposition) {
        self.inner.reconcile_promoted_decision_point(disposition);
    }

    fn quarantine_promoted_decision_point(&mut self) {
        self.inner.quarantine_promoted_decision_point();
    }
}

pub(crate) fn map_observed_inner_failure<E>(
    failure: AttemptWorkerFailure<E>,
) -> AttemptWorkerFailure<QemuObservedFreshAttemptLifecycleFactoryError<E>> {
    match failure {
        AttemptWorkerFailure::Retryable(error) => AttemptWorkerFailure::Retryable(
            QemuObservedFreshAttemptLifecycleFactoryError::Inner(error),
        ),
        AttemptWorkerFailure::Canceled(error) => AttemptWorkerFailure::Canceled(
            QemuObservedFreshAttemptLifecycleFactoryError::Inner(error),
        ),
        AttemptWorkerFailure::Terminal(error) => AttemptWorkerFailure::Terminal(
            QemuObservedFreshAttemptLifecycleFactoryError::Inner(error),
        ),
    }
}

pub(crate) fn map_observed_evidence_failure<E>(
    failure: AttemptWorkerFailure<SchedulerError>,
) -> AttemptWorkerFailure<QemuObservedFreshAttemptLifecycleFactoryError<E>> {
    match failure {
        AttemptWorkerFailure::Retryable(error) => AttemptWorkerFailure::Retryable(
            QemuObservedFreshAttemptLifecycleFactoryError::Evidence(error),
        ),
        AttemptWorkerFailure::Canceled(error) => AttemptWorkerFailure::Canceled(
            QemuObservedFreshAttemptLifecycleFactoryError::Evidence(error),
        ),
        AttemptWorkerFailure::Terminal(error) => AttemptWorkerFailure::Terminal(
            QemuObservedFreshAttemptLifecycleFactoryError::Evidence(error),
        ),
    }
}

fn map_terminal_evidence_inner_failure<E>(
    failure: AttemptWorkerFailure<E>,
) -> AttemptWorkerFailure<QemuTerminalEvidenceExecutionRunnerError<E>> {
    match failure {
        AttemptWorkerFailure::Retryable(error) => {
            AttemptWorkerFailure::Retryable(QemuTerminalEvidenceExecutionRunnerError::Inner(error))
        }
        AttemptWorkerFailure::Canceled(error) => {
            AttemptWorkerFailure::Canceled(QemuTerminalEvidenceExecutionRunnerError::Inner(error))
        }
        AttemptWorkerFailure::Terminal(error) => {
            AttemptWorkerFailure::Terminal(QemuTerminalEvidenceExecutionRunnerError::Inner(error))
        }
    }
}

fn map_terminal_evidence_snapshot_failure<E>(
    error: SchedulerError,
) -> AttemptWorkerFailure<QemuTerminalEvidenceExecutionRunnerError<E>> {
    let class = match &error {
        SchedulerError::OperationalBoundary { class, .. } => Some(*class),
        SchedulerError::Backend(_)
        | SchedulerError::BoundaryViolation { .. }
        | SchedulerError::ResourceLimit { .. }
        | SchedulerError::TimeConversion(_)
        | SchedulerError::TopologyActivationInPast { .. } => None,
    };
    let error = QemuTerminalEvidenceExecutionRunnerError::Evidence(error);
    match class {
        Some(SchedulerOperationalFailureClass::Retryable) => AttemptWorkerFailure::Retryable(error),
        Some(SchedulerOperationalFailureClass::Canceled) => AttemptWorkerFailure::Canceled(error),
        Some(SchedulerOperationalFailureClass::Terminal) | None => {
            AttemptWorkerFailure::Terminal(error)
        }
    }
}
