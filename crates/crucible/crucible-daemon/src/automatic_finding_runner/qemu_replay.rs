//! QEMU fresh-runner private finding replay, determinism probing, and capture materialization.

use std::sync::Arc;

use crucible_campaign::{ConfigurationArtifact, FindingKind, FindingSignature};
use crucible_engine::{ContentHash, FailureClusterReportFailure, FindingReproductionArtifact};

use crate::{
    AttemptExecutionContext, AttemptWorkerFailure, AutomaticFindingReplayOutcome,
    CrucibleAttemptExecution, FindingReplayIncompatibility, QemuFreshExecutionRunner,
};

use super::finding_signature::{
    QemuReplaySignatureCheckError, bind_qemu_triage_evidence,
    qemu_replay_reproduces_target_signature,
};
use super::{AutomaticFindingDeterminismProbe, PrivateFindingReplayRunner, private};

/// Owns immutable deployment inputs and process-local evidence for private replay capture.
pub(crate) struct QemuFindingReplayCaptureProducer {
    lifecycle: crate::ProductionVmLifecycleConfig,
    evidence: crate::qemu_campaign_lifecycle::QemuAttemptExecutionEvidence,
    static_byte_limit: u64,
    shared_context: OneEntryCache<
        QemuFindingReplaySharedContextScope,
        crate::FindingProductionReplayCaptureOutcome<
            Arc<crate::FindingProductionReplaySharedContext>,
        >,
    >,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct QemuFindingReplaySharedContextScope {
    scenario: ContentHash,
    max_lifecycle_objects: usize,
    max_lifecycle_bytes: u64,
    max_guest_asset_bytes: u64,
    static_byte_limit: u64,
}

impl QemuFindingReplaySharedContextScope {
    fn new(
        finding: &FindingReproductionArtifact,
        limits: crate::FindingProductionReplayCaptureLimits,
        static_byte_limit: u64,
    ) -> Self {
        Self {
            scenario: finding.artifact.scenario_def().id(),
            max_lifecycle_objects: limits.max_lifecycle_objects,
            max_lifecycle_bytes: limits.max_lifecycle_bytes,
            max_guest_asset_bytes: limits.max_guest_asset_bytes,
            static_byte_limit,
        }
    }
}

struct OneEntryCache<K, V> {
    entry: Option<(K, V)>,
}

impl<K, V> OneEntryCache<K, V> {
    const fn new() -> Self {
        Self { entry: None }
    }
}

impl<K: PartialEq, V: Clone> OneEntryCache<K, V> {
    fn get_or_try_replace<E>(
        &mut self,
        key: K,
        capture: impl FnOnce() -> Result<V, E>,
    ) -> Result<V, E> {
        if let Some((cached_key, value)) = &self.entry
            && cached_key == &key
        {
            return Ok(value.clone());
        }

        let value = capture()?;
        self.entry = Some((key, value.clone()));
        Ok(value)
    }
}

impl QemuFindingReplayCaptureProducer {
    /// Creates a capture owner before the production replay runner takes lifecycle authority.
    pub(crate) const fn new(
        lifecycle: crate::ProductionVmLifecycleConfig,
        evidence: crate::qemu_campaign_lifecycle::QemuAttemptExecutionEvidence,
        static_byte_limit: u64,
    ) -> Self {
        Self {
            lifecycle,
            evidence,
            static_byte_limit,
            shared_context: OneEntryCache::new(),
        }
    }

    /// Captures immutable replay inputs once per scenario-and-limits scope.
    ///
    /// Candidate executions in the same scope share one retained context. A
    /// worker moving to another scenario replaces that single cached entry.
    ///
    /// # Errors
    ///
    /// Returns [`crate::FindingProductionReplayCaptureError`] when marker
    /// authentication, lifecycle projection, or bounded content capture fails.
    pub(crate) fn shared_context(
        &mut self,
        finding: &FindingReproductionArtifact,
    ) -> Result<
        crate::FindingProductionReplayCaptureOutcome<
            Arc<crate::FindingProductionReplaySharedContext>,
        >,
        crate::FindingProductionReplayCaptureError,
    > {
        let limits = crate::FindingProductionReplayCaptureLimits::for_finding(finding);
        let scope =
            QemuFindingReplaySharedContextScope::new(finding, limits, self.static_byte_limit);
        self.shared_context.get_or_try_replace(scope, || {
            crate::capture_finding_replay_shared_context(
                finding,
                &self.lifecycle,
                self.static_byte_limit,
                limits,
            )
        })
    }

    /// Reads the evidence completed by the most recent private lifecycle.
    ///
    /// # Errors
    ///
    /// Returns [`crucible_engine::SchedulerError`] when the process-local evidence lock is poisoned.
    pub(crate) fn execution_snapshot(
        &self,
    ) -> Result<
        crate::qemu_campaign_lifecycle::QemuAttemptExecutionEvidenceSnapshot,
        crucible_engine::SchedulerError,
    > {
        self.evidence.snapshot()
    }
}

impl<F, D> private::Sealed for QemuFreshExecutionRunner<F, D> where
    D: crate::qemu_campaign_driver::QemuFindingReplayDriver
{
}

impl<F, D> PrivateFindingReplayRunner for QemuFreshExecutionRunner<F, D>
where
    F: crate::QemuFreshAttemptLifecycleFactory,
    D: crate::qemu_campaign_driver::QemuFindingReplayDriver,
{
    fn probe_finding_candidate_determinism(
        &mut self,
        input: &CrucibleAttemptExecution,
        candidate: &ConfigurationArtifact,
        context: &AttemptExecutionContext,
    ) -> Result<AutomaticFindingDeterminismProbe, AttemptWorkerFailure<Self::Error>> {
        if !context.has_remaining_execution_quanta() {
            return Ok(AutomaticFindingDeterminismProbe::Incomplete);
        }
        let first = match QemuFreshExecutionRunner::replay_finding_candidate_boundary(
            self, input, candidate, None, context,
        ) {
            Ok(first) => first,
            Err(failure) if probe_exhausted_physical_work(&failure) => {
                return Ok(AutomaticFindingDeterminismProbe::Incomplete);
            }
            Err(failure) => return Err(*failure),
        };
        let crate::qemu_campaign_lifecycle::QemuFindingCandidateReplayOutcome::Observed(first) =
            first
        else {
            return Ok(AutomaticFindingDeterminismProbe::Incomplete);
        };
        if first.has_higher_priority_failure_source() {
            return Ok(AutomaticFindingDeterminismProbe::HigherPriorityFailure);
        }
        if !context.has_remaining_execution_quanta() {
            return Ok(AutomaticFindingDeterminismProbe::Incomplete);
        }

        let second = match QemuFreshExecutionRunner::replay_finding_candidate_boundary(
            self,
            input,
            candidate,
            Some(&first),
            context,
        ) {
            Ok(second) => second,
            Err(failure) if probe_exhausted_physical_work(&failure) => {
                return Ok(AutomaticFindingDeterminismProbe::Incomplete);
            }
            Err(failure) => return Err(*failure),
        };
        let crate::qemu_campaign_lifecycle::QemuFindingCandidateReplayOutcome::Observed(second) =
            second
        else {
            return Ok(AutomaticFindingDeterminismProbe::Incomplete);
        };
        if second.has_higher_priority_failure_source() {
            return Ok(AutomaticFindingDeterminismProbe::HigherPriorityFailure);
        }

        let reproduced_coverage = second.paired_reproduced_coverage().cloned();
        let (_, _, _, triage) = second.into_parts();
        let (failures, _, _, _, paired_logs) = triage.into_parts();
        let Some((_, _)) = paired_logs else {
            return Ok(AutomaticFindingDeterminismProbe::Stable);
        };
        let Some(reproduced_coverage) = reproduced_coverage else {
            return Ok(AutomaticFindingDeterminismProbe::Incomplete);
        };
        let [FailureClusterReportFailure::Divergence(divergence)] = failures.as_slice() else {
            return Ok(AutomaticFindingDeterminismProbe::Incomplete);
        };
        Ok(AutomaticFindingDeterminismProbe::Diverged {
            divergence: Box::new(divergence.clone()),
            reproduced_coverage,
        })
    }

    fn is_incomplete_physical_work_failure(
        &self,
        failure: &AttemptWorkerFailure<Self::Error>,
    ) -> bool {
        probe_exhausted_physical_work(failure)
    }

    fn replay_finding_candidate_boundary(
        &mut self,
        input: &CrucibleAttemptExecution,
        candidate: &ConfigurationArtifact,
        finding: &FindingReproductionArtifact,
        replay_closure: &crate::qemu_campaign_lifecycle::GuardedCampaignReplayClosure,
        target_signature: &FindingSignature,
        context: &AttemptExecutionContext,
    ) -> Result<AutomaticFindingReplayOutcome, AttemptWorkerFailure<Self::Error>> {
        let shared_context = self
            .finding_replay_capture_mut()
            .map(|producer| producer.shared_context(finding))
            .transpose()
            .map_err(crate::QemuFreshExecutionRunnerError::FindingReplayCapture)
            .map_err(AttemptWorkerFailure::Terminal)?;
        let first = QemuFreshExecutionRunner::replay_finding_candidate_boundary(
            self, input, candidate, None, context,
        )
        .map_err(|failure| *failure)?;
        let first_snapshot = qemu_finding_replay_snapshot(self)
            .map_err(crate::QemuFreshExecutionRunnerError::FindingReplayEvidence)
            .map_err(AttemptWorkerFailure::Terminal)?;
        let (outcome, snapshots) = if target_signature.kind() == FindingKind::Divergence {
            match first {
                crate::qemu_campaign_lifecycle::QemuFindingCandidateReplayOutcome::Observed(
                    evidence,
                ) => {
                    if evidence.has_higher_priority_failure_source() {
                        return finish_qemu_finding_replay(
                            *evidence,
                            candidate,
                            finding,
                            target_signature,
                            None,
                        )
                        .map_err(|failure| *failure);
                    }
                    if !context.has_remaining_execution_quanta() {
                        return Err(AttemptWorkerFailure::Terminal(
                            crate::QemuFreshExecutionRunnerError::StartReplay(
                                crate::QemuFreshStartReplayError::QuantumLimit,
                            ),
                        ));
                    }
                    let second = QemuFreshExecutionRunner::replay_finding_candidate_boundary(
                        self,
                        input,
                        candidate,
                        Some(&evidence),
                        context,
                    )
                    .map_err(|failure| *failure)?;
                    let second_snapshot = qemu_finding_replay_snapshot(self)
                        .map_err(crate::QemuFreshExecutionRunnerError::FindingReplayEvidence)
                        .map_err(AttemptWorkerFailure::Terminal)?;
                    (second, Some((first_snapshot, second_snapshot)))
                }
                incompatible => (incompatible, None),
            }
        } else {
            (first, Some((first_snapshot, None)))
        };
        match outcome {
            crate::qemu_campaign_lifecycle::QemuFindingCandidateReplayOutcome::Observed(
                evidence,
            ) => {
                let production_replay = capture_qemu_finding_replay_for_observed(
                    input,
                    &evidence,
                    snapshots,
                    shared_context,
                    finding,
                    target_signature,
                    replay_closure,
                )
                .map_err(|failure| *failure)?;
                finish_qemu_finding_replay(
                    *evidence,
                    candidate,
                    finding,
                    target_signature,
                    production_replay,
                )
                .map_err(|failure| *failure)
            }
            crate::qemu_campaign_lifecycle::QemuFindingCandidateReplayOutcome::DeterministicallyIncompatible(
                reason,
            ) => Ok(AutomaticFindingReplayOutcome::DeterministicallyIncompatible {
                configuration: candidate.clone(),
                reason: match reason {
                    crate::qemu_campaign_lifecycle::QemuFindingCandidateIncompatibility::PrefixDiverged => FindingReplayIncompatibility::PrefixDiverged,
                    crate::qemu_campaign_lifecycle::QemuFindingCandidateIncompatibility::PrefixTerminated => FindingReplayIncompatibility::PrefixTerminated,
                    crate::qemu_campaign_lifecycle::QemuFindingCandidateIncompatibility::SelectionMismatch => FindingReplayIncompatibility::SelectionMismatch,
                },
            }),
        }
    }
}

type QemuFindingReplaySnapshots = Option<(
    Option<crate::qemu_campaign_lifecycle::QemuAttemptExecutionEvidenceSnapshot>,
    Option<crate::qemu_campaign_lifecycle::QemuAttemptExecutionEvidenceSnapshot>,
)>;

fn qemu_finding_replay_snapshot<F, D>(
    runner: &mut QemuFreshExecutionRunner<F, D>,
) -> Result<
    Option<crate::qemu_campaign_lifecycle::QemuAttemptExecutionEvidenceSnapshot>,
    crucible_engine::SchedulerError,
> {
    runner
        .finding_replay_capture_mut()
        .map(|producer| producer.execution_snapshot())
        .transpose()
}

/// Captures production-replay material only when the candidate reproduces `target_signature`.
///
/// Reduced minimization candidates that do not preserve `target_signature` are
/// rejected by the minimizer and their production-replay captures are
/// discarded; skipping capture avoids assuming the target terminal outcome for
/// non-reproducing stops (such as `NextChoice`, early passes, or unrelated
/// timeouts).
pub(super) fn capture_qemu_finding_replay_for_observed<F>(
    input: &CrucibleAttemptExecution,
    evidence: &crate::qemu_campaign_driver::QemuFindingCandidateBoundaryEvidence,
    snapshots: QemuFindingReplaySnapshots,
    shared_context: Option<
        crate::FindingProductionReplayCaptureOutcome<
            Arc<crate::FindingProductionReplaySharedContext>,
        >,
    >,
    finding: &FindingReproductionArtifact,
    target_signature: &FindingSignature,
    replay_closure: &crate::qemu_campaign_lifecycle::GuardedCampaignReplayClosure,
) -> Result<
    Option<crate::FindingProductionReplayMaterialOutcome>,
    Box<
        AttemptWorkerFailure<
            crate::QemuFreshExecutionRunnerError<F, crate::QemuFreshModeledDriverError>,
        >,
    >,
> {
    let reproduces_target =
        qemu_replay_reproduces_target_signature(input, evidence, target_signature).map_err(
            |error| {
                let driver_error = match error {
                    QemuReplaySignatureCheckError::Triage(error) => {
                        crate::QemuFreshModeledDriverError::Triage(Box::new(error))
                    }
                    QemuReplaySignatureCheckError::Campaign(error) => {
                        crate::QemuFreshModeledDriverError::Campaign(error)
                    }
                };
                Box::new(AttemptWorkerFailure::Terminal(
                    crate::QemuFreshExecutionRunnerError::Driver(driver_error),
                ))
            },
        )?;
    if !reproduces_target {
        return Ok(None);
    }

    capture_qemu_finding_replay_material(
        evidence,
        snapshots,
        shared_context,
        finding,
        target_signature.kind(),
        replay_closure,
    )
    .map_err(crate::QemuFreshExecutionRunnerError::FindingReplayCapture)
    .map_err(AttemptWorkerFailure::Terminal)
    .map_err(Box::new)
}

fn capture_qemu_finding_replay_material(
    evidence: &crate::qemu_campaign_driver::QemuFindingCandidateBoundaryEvidence,
    snapshots: QemuFindingReplaySnapshots,
    shared_context: Option<
        crate::FindingProductionReplayCaptureOutcome<
            Arc<crate::FindingProductionReplaySharedContext>,
        >,
    >,
    finding: &FindingReproductionArtifact,
    finding_kind: FindingKind,
    replay_closure: &crate::qemu_campaign_lifecycle::GuardedCampaignReplayClosure,
) -> Result<
    Option<crate::FindingProductionReplayMaterialOutcome>,
    crate::FindingProductionReplayCaptureError,
> {
    let Some(shared_context) = shared_context else {
        return Ok(None);
    };
    let shared_context = match shared_context {
        crate::FindingProductionReplayCaptureOutcome::Complete(shared_context) => shared_context,
        crate::FindingProductionReplayCaptureOutcome::Incomplete(reason) => {
            return Ok(Some(
                crate::FindingProductionReplayCaptureOutcome::Incomplete(reason),
            ));
        }
    };
    let Some((first, second)) = snapshots else {
        return Ok(None);
    };
    let Some(first) = first.as_ref() else {
        return Ok(None);
    };
    let limits = crate::FindingProductionReplayCaptureLimits::for_finding(finding);
    let run_ceiling_ticks = Some(shared_context.recipe().run_ceiling_ticks);
    let mut sides = Vec::with_capacity(2);
    match finding_kind {
        FindingKind::PropertyViolation | FindingKind::Timeout | FindingKind::GuestCrash => {
            let terminal = if finding_kind == FindingKind::Timeout {
                crate::FindingProductionReplayTerminalOutcome::Timeout
            } else {
                crate::FindingProductionReplayTerminalOutcome::Failed
            };
            let side = capture_qemu_finding_replay_side(
                terminal,
                evidence.causal_entries(),
                first,
                evidence.timeout_record(),
                evidence.policy_timeout(),
                run_ceiling_ticks,
                limits,
            )?;
            match side {
                crate::FindingProductionReplayCaptureOutcome::Complete(side) => sides.push(side),
                crate::FindingProductionReplayCaptureOutcome::Incomplete(reason) => {
                    return Ok(Some(
                        crate::FindingProductionReplayCaptureOutcome::Incomplete(reason),
                    ));
                }
            }
        }
        FindingKind::Divergence => {
            let (Some(second), Some((expected_log, reproduced_log))) =
                (second.as_ref(), evidence.paired_divergence_logs())
            else {
                return Ok(None);
            };
            for (log, snapshot) in [(expected_log, first), (reproduced_log, second)] {
                match capture_qemu_finding_replay_side(
                    crate::FindingProductionReplayTerminalOutcome::Passed,
                    log,
                    snapshot,
                    None,
                    None,
                    run_ceiling_ticks,
                    limits,
                )? {
                    crate::FindingProductionReplayCaptureOutcome::Complete(side) => {
                        sides.push(side);
                    }
                    crate::FindingProductionReplayCaptureOutcome::Incomplete(reason) => {
                        return Ok(Some(
                            crate::FindingProductionReplayCaptureOutcome::Incomplete(reason),
                        ));
                    }
                }
            }
        }
    }
    let material = crate::FindingProductionReplayCaptureMaterial::from_shared_context(
        finding,
        finding_kind,
        shared_context,
        sides,
        replay_closure,
        limits,
    )?;
    Ok(Some(
        crate::FindingProductionReplayCaptureOutcome::Complete(Arc::new(material)),
    ))
}

pub(super) fn capture_qemu_finding_replay_side(
    outcome: crate::FindingProductionReplayTerminalOutcome,
    complete_log: &[crucible_engine::SchedulerEventLogEntry],
    snapshot: &crate::qemu_campaign_lifecycle::QemuAttemptExecutionEvidenceSnapshot,
    timeout_record: Option<&crucible_engine::FailureTimeoutRecord>,
    policy_timeout: Option<&(
        crucible_campaign::StopCondition,
        crucible_campaign::PolicyTimeoutKind,
        crucible_campaign::BoundedStopProof,
    )>,
    run_ceiling_ticks: Option<u64>,
    limits: crate::FindingProductionReplayCaptureLimits,
) -> Result<
    crate::FindingProductionReplayCaptureOutcome<crate::FindingProductionReplayExecutionSide>,
    crate::FindingProductionReplayCaptureError,
> {
    // Property failures take precedence over a modeled timeout reached at the
    // same boundary, so a `Failed` side may carry an authenticated timeout
    // record and trailing host `execution_budget_exhausted` marker.
    let allows_timeout_evidence = outcome == crate::FindingProductionReplayTerminalOutcome::Timeout
        || (outcome == crate::FindingProductionReplayTerminalOutcome::Failed
            && (timeout_record.is_some() || policy_timeout.is_some()));

    let suffix = snapshot.event_log_entries();
    let prefix_len = suffix.first().map_or_else(
        || {
            let has_trailing_host_marker = allows_timeout_evidence
                && complete_log.last().is_some_and(|entry| {
                    entry.event_payload().kind() == "execution_budget_exhausted"
                });
            complete_log
                .len()
                .saturating_sub(usize::from(has_trailing_host_marker))
        },
        |entry| usize::try_from(entry.sequence()).unwrap_or(usize::MAX),
    );
    let Some(native_end) = prefix_len.checked_add(suffix.len()) else {
        return Err(crate::FindingProductionReplayCaptureError::InvalidEventLog);
    };
    if complete_log.get(prefix_len..native_end) != Some(suffix) {
        return Err(crate::FindingProductionReplayCaptureError::InvalidEventLog);
    }
    let trailing = complete_log
        .get(native_end..)
        .ok_or(crate::FindingProductionReplayCaptureError::InvalidEventLog)?;
    let terminal_entry = match trailing {
        [] => None,
        [marker] if allows_timeout_evidence => Some(marker),
        _ => return Err(crate::FindingProductionReplayCaptureError::InvalidEventLog),
    };
    if allows_timeout_evidence {
        authenticate_timeout_capture(
            complete_log,
            snapshot,
            timeout_record,
            policy_timeout,
            terminal_entry,
        )?;
    } else if timeout_record.is_some() || policy_timeout.is_some() {
        return Err(crate::FindingProductionReplayCaptureError::InvalidEventLog);
    }
    crate::FindingProductionReplayExecutionSide::from_snapshot_with_terminal_entry(
        outcome,
        &complete_log[..prefix_len],
        snapshot,
        terminal_entry,
        run_ceiling_ticks,
        limits,
    )
}

fn authenticate_timeout_capture(
    complete_log: &[crucible_engine::SchedulerEventLogEntry],
    snapshot: &crate::qemu_campaign_lifecycle::QemuAttemptExecutionEvidenceSnapshot,
    timeout_record: Option<&crucible_engine::FailureTimeoutRecord>,
    policy_timeout: Option<&(
        crucible_campaign::StopCondition,
        crucible_campaign::PolicyTimeoutKind,
        crucible_campaign::BoundedStopProof,
    )>,
    terminal_entry: Option<&crucible_engine::SchedulerEventLogEntry>,
) -> Result<(), crate::FindingProductionReplayCaptureError> {
    use crate::FindingProductionReplayCaptureError::InvalidEventLog;

    let record = timeout_record.ok_or(InvalidEventLog)?;
    let budget_kind = match record.budget_kind {
        crucible_engine::FailureTimeoutBudgetKind::VirtualTime => "virtual-time",
        crucible_engine::FailureTimeoutBudgetKind::ExecutionQuanta => "execution-quanta",
    };
    let marker = complete_log.last().ok_or(InvalidEventLog)?;
    let is_multi_vm = snapshot
        .terminal_fingerprints()
        .is_some_and(|fingerprints| fingerprints.len() > 1);
    let expected_marker_at = if is_multi_vm && terminal_entry.is_some() {
        // When a host budget marker follows a leading sibling's native event,
        // `retain_modeled_timeout` clamps its timestamp to `max(frontier, last.at())`.
        complete_log
            .len()
            .checked_sub(2)
            .and_then(|index| complete_log.get(index))
            .map_or(snapshot.frontier(), |previous| {
                snapshot.frontier().max(previous.at())
            })
    } else {
        snapshot.frontier()
    };
    if record.event_kind != "execution_budget_exhausted"
        || marker.event_payload().kind() != "execution_budget_exhausted"
        || marker.event_payload().string("budget_kind") != Some(budget_kind)
        || marker.at() != record.at_virtual_time
        || marker.at() != expected_marker_at
        || record.observed_quanta != snapshot.quanta()
        || marker.time().stamp.node != record.node
        || record
            .at_icount
            .is_some_and(|icount| marker.time().stamp.retired != Some(icount))
    {
        return Err(InvalidEventLog);
    }
    if let Some(terminal_entry) = terminal_entry {
        // Only the deterministic host budget marker may follow native QEMU evidence.
        let expected = crucible_engine::SchedulerEventLogEntry::execution_budget_exhausted(
            terminal_entry.sequence(),
            expected_marker_at,
            budget_kind,
        );
        if *terminal_entry != expected {
            return Err(InvalidEventLog);
        }
    }
    if let Some((stop, kind, proof)) = policy_timeout {
        let expected_kind = match kind {
            crucible_campaign::PolicyTimeoutKind::VirtualTime => {
                crucible_engine::FailureTimeoutBudgetKind::VirtualTime
            }
            crucible_campaign::PolicyTimeoutKind::ExecutionQuanta => {
                crucible_engine::FailureTimeoutBudgetKind::ExecutionQuanta
            }
        };
        let expected_limit = stop
            .bounded_deadlines()
            .and_then(|(virtual_time, quanta)| match kind {
                crucible_campaign::PolicyTimeoutKind::VirtualTime => virtual_time,
                crucible_campaign::PolicyTimeoutKind::ExecutionQuanta => quanta,
            })
            .ok_or(InvalidEventLog)?;
        if record.budget_kind != expected_kind
            || record.configured_limit != Some(expected_limit)
            || proof.frontier_picoseconds() != snapshot.frontier().ticks
            || proof.completed_quanta() != snapshot.quanta()
            || match kind {
                crucible_campaign::PolicyTimeoutKind::VirtualTime => {
                    proof.frontier_picoseconds() < expected_limit
                }
                crucible_campaign::PolicyTimeoutKind::ExecutionQuanta => {
                    proof.completed_quanta() < expected_limit
                }
            }
            || (*kind == crucible_campaign::PolicyTimeoutKind::ExecutionQuanta
                && stop.bounded_deadlines().is_some_and(|(virtual_time, _)| {
                    virtual_time.is_some_and(|limit| proof.frontier_picoseconds() >= limit)
                }))
        {
            return Err(InvalidEventLog);
        }
    }
    Ok(())
}

fn probe_exhausted_physical_work<F>(
    failure: &AttemptWorkerFailure<
        crate::QemuFreshExecutionRunnerError<F, crate::QemuFreshModeledDriverError>,
    >,
) -> bool {
    matches!(
        failure,
        AttemptWorkerFailure::Terminal(crate::QemuFreshExecutionRunnerError::StartReplay(
            crate::qemu_campaign_lifecycle::QemuFreshStartReplayError::QuantumLimit
                | crate::qemu_campaign_lifecycle::QemuFreshStartReplayError::ResourceRefusal(_)
        )) | AttemptWorkerFailure::Terminal(crate::QemuFreshExecutionRunnerError::Driver(
            crate::QemuFreshModeledDriverError::ResourceRefusal(_)
        ))
    )
}

fn finish_qemu_finding_replay<F>(
    evidence: crate::qemu_campaign_driver::QemuFindingCandidateBoundaryEvidence,
    _candidate: &ConfigurationArtifact,
    finding: &FindingReproductionArtifact,
    target_signature: &FindingSignature,
    production_replay: Option<crate::FindingProductionReplayMaterialOutcome>,
) -> Result<
    AutomaticFindingReplayOutcome,
    Box<
        AttemptWorkerFailure<
            crate::QemuFreshExecutionRunnerError<F, crate::QemuFreshModeledDriverError>,
        >,
    >,
> {
    let (replay, measurement_replay_evidence, _final_events, triage) = evidence.into_parts();
    let triage = bind_qemu_triage_evidence(
        finding,
        target_signature.kind(),
        target_signature.property(),
        triage,
    )
    .map_err(|error| {
        Box::new(AttemptWorkerFailure::Terminal(
            crate::QemuFreshExecutionRunnerError::Driver(
                crate::QemuFreshModeledDriverError::Triage(Box::new(error)),
            ),
        ))
    })?;
    let outcome = match triage {
        Some(triage) => AutomaticFindingReplayOutcome::observed_with_triage(
            replay,
            measurement_replay_evidence,
            triage,
        ),
        None => AutomaticFindingReplayOutcome::observed(replay, measurement_replay_evidence),
    };
    Ok(match production_replay {
        Some(production_replay) => outcome.with_production_replay(production_replay),
        None => outcome,
    })
}
