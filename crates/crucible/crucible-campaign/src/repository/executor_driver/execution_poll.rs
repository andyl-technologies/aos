//! Active execution polling, pause/resume, cancellation, and observation incorporation.

#[cfg(feature = "destructive-recovery-faults")]
use super::fault_injection::{DestructiveRecoveryFault, terminate_if_requested};
use super::savepoint_capture::capture_step_as_checkpoint;
use super::*;

#[derive(Clone)]
pub(super) struct ActiveExecutionPoll {
    pub(super) reservation: AttemptReservation,
    pub(super) request: SubmitAttemptRequest,
    pub(super) execution: ExecutionId,
}

impl<S> CampaignExecutorDriver<S> {
    pub(super) fn incorporate_completed_observation(
        &self,
        campaign: &str,
        observation: ObservationId,
        finding_candidate: Option<FindingCandidateBundleId>,
        completion_context_digest: CampaignHash,
    ) -> Result<CampaignCompletionResult, CampaignRepositoryError> {
        self.repository
            .validate_executor_finding_candidate(observation, finding_candidate)?;
        let observation_record = self.repository.load_observation(observation)?;
        let expected = self.repository.head(campaign)?.snapshot_id();
        #[cfg(feature = "destructive-recovery-faults")]
        terminate_if_requested(DestructiveRecoveryFault::CoordinatorBeforeObservationCommit);
        let observation =
            self.repository
                .publish_observation(campaign, expected, &observation_record)?;

        let finding = if let Some(candidate) = finding_candidate {
            let expected = self.repository.head(campaign)?.snapshot_id();
            Some(
                self.repository
                    .incorporate_checked_executor_finding_candidate_bundle(
                        campaign,
                        expected,
                        candidate,
                        observation.observation,
                        completion_context_digest,
                    )?,
            )
        } else {
            None
        };

        Ok(CampaignCompletionResult {
            observation,
            finding,
        })
    }

    /// Releases or requests cancellation of at most one held reservation.
    ///
    /// Accepted executions are selected by lowest worker-slot identity;
    /// otherwise the lowest unaccepted reservation is released without an
    /// executor call. A transport or response-validation failure retains the
    /// exact reservation and execution basis for retry. Durable cancellation
    /// releases only the coordinator's volatile lease; the executor remains
    /// responsible for charging physical resources until its worker
    /// acknowledges exit.
    /// Completion that won the race is independently authenticated and
    /// incorporated through the ordinary observation owner transaction.
    ///
    /// # Errors
    ///
    /// Returns a checked executor-client, repository, or reservation error. The
    /// active poll remains owned unless the returned outcome explicitly
    /// canceled, resolved, or incorporated it.
    pub fn cancel_one(
        &mut self,
        campaign: &str,
    ) -> Result<CampaignExecutorCancelOutcome, CampaignExecutorDriverError<S::Error>>
    where
        S: ExecutorControlService,
    {
        let semantic_active = self
            .active_executions
            .iter()
            .next()
            .map(|(worker_slot, active)| (*worker_slot, active.clone()));
        let capture_active = self
            .active_captures
            .first_key_value()
            .map(|(worker_slot, active)| (*worker_slot, active.clone()));
        if capture_active.as_ref().is_some_and(|(capture_slot, _)| {
            semantic_active
                .as_ref()
                .is_none_or(|(semantic_slot, _)| capture_slot < semantic_slot)
        }) {
            let (_, active) = capture_active.ok_or(AttemptQueueError::ReservationMismatch)?;
            return self.cancel_savepoint_capture(campaign, active);
        }
        let Some((worker_slot, active)) = semantic_active else {
            let semantic_reservation = self.queue.first_reservation();
            let capture_reservation = self
                .capture_by_slot
                .first_key_value()
                .and_then(|(worker_slot, _)| self.capture_reservation_for_slot(*worker_slot));
            if capture_reservation.as_ref().is_some_and(|capture| {
                semantic_reservation
                    .is_none_or(|semantic| capture.worker_slot < semantic.worker_slot())
            }) {
                let reservation =
                    capture_reservation.ok_or(AttemptQueueError::ReservationMismatch)?;
                self.release_savepoint_capture(&reservation)?;
                self.reset_capture_scan();
                return Ok(CampaignExecutorCancelOutcome::CaptureReleased {
                    request: reservation.request,
                    attempt: reservation.capture.attempt,
                });
            }
            if let Some(reservation) = semantic_reservation {
                self.queue.release(reservation)?;
                self.reset_scan();
                return Ok(CampaignExecutorCancelOutcome::Released {
                    attempt: reservation.attempt(),
                });
            }
            return Ok(CampaignExecutorCancelOutcome::Idle);
        };
        let request = CancelAttemptExecutionRequest::new(&active.request, active.execution)?;
        let response = self
            .executor
            .cancel_attempt_execution(&request)
            .map_err(CampaignExecutorDriverError::Executor)?;
        match response.disposition() {
            CancelAttemptExecutionDisposition::Canceled
            | CancelAttemptExecutionDisposition::AlreadyCanceled => {
                let already_canceled = matches!(
                    response.disposition(),
                    CancelAttemptExecutionDisposition::AlreadyCanceled
                );
                self.queue.release(active.reservation)?;
                self.active_executions.remove(&worker_slot);
                self.reset_scan();
                Ok(CampaignExecutorCancelOutcome::Canceled {
                    attempt: active.reservation.attempt(),
                    execution: active.execution,
                    already_canceled,
                })
            }
            CancelAttemptExecutionDisposition::AlreadyCompleted { observation } => {
                let result = self.incorporate_completed_observation(
                    campaign,
                    observation,
                    response.finding_candidate(),
                    checked_executor_completion_digest(
                        &request.canonical_bytes(),
                        &response.canonical_bytes(),
                    ),
                )?;
                self.queue.release(active.reservation)?;
                self.active_executions.remove(&worker_slot);
                self.reset_scan();
                Ok(CampaignExecutorCancelOutcome::Incorporated(result))
            }
            CancelAttemptExecutionDisposition::NotCurrent => {
                self.queue.release(active.reservation)?;
                self.active_executions.remove(&worker_slot);
                self.reset_scan();
                Ok(CampaignExecutorCancelOutcome::AssignmentRenewed {
                    attempt: active.reservation.attempt(),
                })
            }
        }
    }

    /// Requests an exact checkpoint for at most one held execution.
    ///
    /// The lowest active worker slot is selected deterministically. A held
    /// reservation that has not reached the executor is released because it
    /// owns no guest state to preserve. Active reservations remain held through
    /// request, publication, and paused outcomes so the semantic attempt cannot
    /// be reassigned before its checkpoint is incorporated by the owner.
    ///
    /// # Errors
    ///
    /// Returns a checked executor-client, repository, or reservation error.
    pub fn checkpoint_one(
        &mut self,
        campaign: &str,
    ) -> Result<CampaignExecutorCheckpointOutcome, CampaignExecutorDriverError<S::Error>>
    where
        S: ExecutorControlService,
    {
        let semantic_active = self
            .active_executions
            .iter()
            .next()
            .map(|(worker_slot, active)| (*worker_slot, active.clone()));
        let capture_active = self
            .active_captures
            .first_key_value()
            .map(|(worker_slot, active)| (*worker_slot, active.clone()));
        if capture_active.as_ref().is_some_and(|(capture_slot, _)| {
            semantic_active
                .as_ref()
                .is_none_or(|(semantic_slot, _)| capture_slot < semantic_slot)
        }) {
            let (_, active) = capture_active.ok_or(AttemptQueueError::ReservationMismatch)?;
            let outcome = self.poll_savepoint_capture(campaign, active)?;
            return capture_step_as_checkpoint(outcome).map_err(Into::into);
        }
        let Some((worker_slot, active)) = semantic_active else {
            let semantic_reservation = self.queue.first_reservation();
            let capture_reservation = self
                .capture_by_slot
                .first_key_value()
                .and_then(|(worker_slot, _)| self.capture_reservation_for_slot(*worker_slot));
            if capture_reservation.as_ref().is_some_and(|capture| {
                semantic_reservation
                    .is_none_or(|semantic| capture.worker_slot < semantic.worker_slot())
            }) {
                let reservation =
                    capture_reservation.ok_or(AttemptQueueError::ReservationMismatch)?;
                self.release_savepoint_capture(&reservation)?;
                self.reset_capture_scan();
                return Ok(CampaignExecutorCheckpointOutcome::CaptureReleased {
                    request: reservation.request,
                    attempt: reservation.capture.attempt,
                });
            }
            if let Some(reservation) = semantic_reservation {
                self.queue.release(reservation)?;
                self.reset_scan();
                return Ok(CampaignExecutorCheckpointOutcome::Released {
                    attempt: reservation.attempt(),
                });
            }
            return Ok(CampaignExecutorCheckpointOutcome::Idle);
        };
        let request = CheckpointAttemptExecutionRequest::new(&active.request, active.execution)?;
        let response = self
            .executor
            .checkpoint_attempt_execution(&request)
            .map_err(CampaignExecutorDriverError::Executor)?;
        match response.disposition() {
            CheckpointAttemptExecutionDisposition::Requested
            | CheckpointAttemptExecutionDisposition::AlreadyRequested => {
                Ok(CampaignExecutorCheckpointOutcome::Requested {
                    attempt: active.reservation.attempt(),
                    execution: active.execution,
                    already_requested: matches!(
                        response.disposition(),
                        CheckpointAttemptExecutionDisposition::AlreadyRequested
                    ),
                })
            }
            CheckpointAttemptExecutionDisposition::Publishing { checkpoint } => {
                Ok(CampaignExecutorCheckpointOutcome::Publishing {
                    attempt: active.reservation.attempt(),
                    execution: active.execution,
                    checkpoint,
                })
            }
            CheckpointAttemptExecutionDisposition::Paused { checkpoint } => {
                Ok(CampaignExecutorCheckpointOutcome::Paused {
                    attempt: active.reservation.attempt(),
                    execution: active.execution,
                    checkpoint,
                })
            }
            CheckpointAttemptExecutionDisposition::AlreadyCompleted { observation } => {
                let result = self.incorporate_completed_observation(
                    campaign,
                    observation,
                    response.finding_candidate(),
                    checked_executor_completion_digest(
                        &request.canonical_bytes(),
                        &response.canonical_bytes(),
                    ),
                )?;
                self.queue.release(active.reservation)?;
                self.active_executions.remove(&worker_slot);
                self.reset_scan();
                Ok(CampaignExecutorCheckpointOutcome::Incorporated(result))
            }
            CheckpointAttemptExecutionDisposition::AlreadyCanceled
            | CheckpointAttemptExecutionDisposition::NotCurrent => {
                self.queue.release(active.reservation)?;
                self.active_executions.remove(&worker_slot);
                self.reset_scan();
                Ok(CampaignExecutorCheckpointOutcome::AssignmentRenewed {
                    attempt: active.reservation.attempt(),
                })
            }
        }
    }

    pub(super) fn request_for(
        &self,
        reservation: AttemptReservation,
        lineage: CampaignLineageId,
        snapshot: CampaignSnapshotId,
    ) -> Result<SubmitAttemptRequest, CampaignRepositoryError> {
        let assignment =
            assignment_for_reservation(reservation, lineage, self.resources, self.retention)?;
        let retention_policy_basis = self
            .repository
            .attempt_retention_policy_basis_at(snapshot, reservation.attempt())?;
        let source = self
            .repository
            .savepoint_continuation_source_at(snapshot, reservation.attempt())?;
        let request = match source {
            Some(source) => SubmitAttemptRequest::new(
                assignment,
                reservation.daemon_epoch(),
                lineage,
                reservation.attempt(),
                self.resources,
                self.retention,
                crate::AttemptRetentionPolicyDisposition::Required(retention_policy_basis),
            )
            .and_then(|assignment| {
                SubmitAttemptRequest::new_selected_savepoint(
                    assignment,
                    source.snapshot(),
                    source.selection(),
                    source.provenance().request,
                )
            })
            .map_err(CampaignRepositoryError::from),
            None => SubmitAttemptRequest::new(
                assignment,
                reservation.daemon_epoch(),
                lineage,
                reservation.attempt(),
                self.resources,
                self.retention,
                crate::AttemptRetentionPolicyDisposition::Required(retention_policy_basis),
            )
            .map_err(CampaignRepositoryError::from),
        }?;
        Ok(request)
    }

    pub(super) fn poll_execution(
        &mut self,
        campaign: &str,
        worker_slot: WorkerSlotId,
        active: ActiveExecutionPoll,
        resume_allowed: bool,
    ) -> Result<CampaignExecutorStepOutcome, CampaignExecutorDriverError<S::Error>>
    where
        S: ExecutorResumeService,
    {
        let query = GetAttemptExecutionRequest::new(&active.request, active.execution)?;
        let response = self
            .executor
            .get_attempt_execution(&query)
            .map_err(CampaignExecutorDriverError::Executor)?;
        match response.disposition() {
            GetAttemptExecutionDisposition::Running
            | GetAttemptExecutionDisposition::CheckpointRequested
            | GetAttemptExecutionDisposition::CheckpointPublishing { .. } => {
                Ok(CampaignExecutorStepOutcome::Running {
                    attempt: active.reservation.attempt(),
                    execution: active.execution,
                    newly_accepted: false,
                })
            }
            GetAttemptExecutionDisposition::Paused { checkpoint } => {
                if resume_allowed {
                    return self.resume_paused(
                        campaign,
                        worker_slot,
                        active.reservation,
                        active.request,
                        active.execution,
                        checkpoint,
                    );
                }
                Ok(CampaignExecutorStepOutcome::Checkpointed {
                    attempt: active.reservation.attempt(),
                    execution: active.execution,
                    checkpoint,
                })
            }
            GetAttemptExecutionDisposition::Completed { observation } => {
                let result = self.incorporate_completed_observation(
                    campaign,
                    observation,
                    response.finding_candidate(),
                    checked_executor_completion_digest(
                        &query.canonical_bytes(),
                        &response.canonical_bytes(),
                    ),
                )?;
                self.queue.release(active.reservation)?;
                self.active_executions.remove(&worker_slot);
                self.reset_scan();
                Ok(CampaignExecutorStepOutcome::Incorporated(result))
            }
            GetAttemptExecutionDisposition::TerminalFailure => {
                let expected = self.repository.head(campaign)?.snapshot_id();
                let result = self.repository.close_attempt_non_modeled(
                    campaign,
                    expected,
                    active.reservation.attempt(),
                    NonModeledAttemptDisposition::TerminalWorkerFailure,
                )?;
                self.queue.release(active.reservation)?;
                self.active_executions.remove(&worker_slot);
                self.reset_scan();
                Ok(CampaignExecutorStepOutcome::Closed(result))
            }
            GetAttemptExecutionDisposition::Canceled
            | GetAttemptExecutionDisposition::NotCurrent => {
                self.queue.release(active.reservation)?;
                self.active_executions.remove(&worker_slot);
                self.reset_scan();
                Ok(CampaignExecutorStepOutcome::AssignmentRenewed {
                    attempt: active.reservation.attempt(),
                })
            }
        }
    }

    pub(super) fn resume_paused(
        &mut self,
        campaign: &str,
        worker_slot: WorkerSlotId,
        reservation: AttemptReservation,
        prior_request: SubmitAttemptRequest,
        prior_execution: ExecutionId,
        checkpoint: ExactCheckpointId,
    ) -> Result<CampaignExecutorStepOutcome, CampaignExecutorDriverError<S::Error>>
    where
        S: ExecutorResumeService,
    {
        let assignment = resume_assignment_for_reservation(
            reservation,
            prior_request.lineage(),
            self.resources,
            self.retention,
            prior_execution,
            checkpoint,
        )?;
        let resumed_assignment = SubmitAttemptRequest::new(
            assignment,
            reservation.daemon_epoch(),
            prior_request.lineage(),
            reservation.attempt(),
            self.resources,
            self.retention,
            prior_request.retention_policy(),
        )?;
        let request =
            ResumeAttemptExecutionRequest::new(&resumed_assignment, prior_execution, checkpoint)?;
        let response = self
            .executor
            .resume_attempt_execution(&request)
            .map_err(CampaignExecutorDriverError::Executor)?;
        match response.disposition() {
            ResumeAttemptExecutionDisposition::Accepted { execution }
            | ResumeAttemptExecutionDisposition::AlreadyRunning { execution } => {
                let newly_accepted = matches!(
                    response.disposition(),
                    ResumeAttemptExecutionDisposition::Accepted { .. }
                );
                self.active_executions.insert(
                    worker_slot,
                    ActiveExecutionPoll {
                        reservation,
                        request: resumed_assignment,
                        execution,
                    },
                );
                Ok(CampaignExecutorStepOutcome::Running {
                    attempt: reservation.attempt(),
                    execution,
                    newly_accepted,
                })
            }
            ResumeAttemptExecutionDisposition::AlreadyCompleted { observation } => {
                let result = self.incorporate_completed_observation(
                    campaign,
                    observation,
                    response.finding_candidate(),
                    checked_executor_completion_digest(
                        &request.canonical_bytes(),
                        &response.canonical_bytes(),
                    ),
                )?;
                self.queue.release(reservation)?;
                self.active_executions.remove(&worker_slot);
                self.reset_scan();
                Ok(CampaignExecutorStepOutcome::Incorporated(result))
            }
            ResumeAttemptExecutionDisposition::NotCurrentPromotionPending => {
                self.queue.release(reservation)?;
                self.active_executions.remove(&worker_slot);
                self.reset_scan();
                Ok(CampaignExecutorStepOutcome::RetryScheduled {
                    attempt: reservation.attempt(),
                    reason: ExecutorRejection::UnavailableInput,
                })
            }
            ResumeAttemptExecutionDisposition::AlreadyCanceled
            | ResumeAttemptExecutionDisposition::NotCurrent => {
                self.queue.release(reservation)?;
                self.active_executions.remove(&worker_slot);
                self.reset_scan();
                Ok(CampaignExecutorStepOutcome::AssignmentRenewed {
                    attempt: reservation.attempt(),
                })
            }
            ResumeAttemptExecutionDisposition::Rejected {
                reason:
                    reason @ (ExecutorRejection::Backpressure | ExecutorRejection::UnavailableInput),
            } => {
                self.queue.release(reservation)?;
                self.active_executions.remove(&worker_slot);
                self.reset_scan();
                Ok(CampaignExecutorStepOutcome::RetryScheduled {
                    attempt: reservation.attempt(),
                    reason,
                })
            }
            ResumeAttemptExecutionDisposition::Rejected {
                reason: ExecutorRejection::ConflictingAssignment,
            } => {
                self.queue.release(reservation)?;
                self.active_executions.remove(&worker_slot);
                self.reset_scan();
                Ok(CampaignExecutorStepOutcome::AssignmentRenewed {
                    attempt: reservation.attempt(),
                })
            }
            ResumeAttemptExecutionDisposition::Rejected {
                reason: ExecutorRejection::Unauthorized,
            } => Ok(CampaignExecutorStepOutcome::Blocked {
                attempt: reservation.attempt(),
                reason: ExecutorRejection::Unauthorized,
            }),
            ResumeAttemptExecutionDisposition::Rejected {
                reason: ExecutorRejection::TerminalFailure,
            } => {
                let expected = self.repository.head(campaign)?.snapshot_id();
                let result = self.repository.close_attempt_non_modeled(
                    campaign,
                    expected,
                    reservation.attempt(),
                    NonModeledAttemptDisposition::TerminalWorkerFailure,
                )?;
                self.queue.release(reservation)?;
                self.active_executions.remove(&worker_slot);
                self.reset_scan();
                Ok(CampaignExecutorStepOutcome::Closed(result))
            }
            ResumeAttemptExecutionDisposition::Rejected { reason } => {
                if reason != ExecutorRejection::Incompatible {
                    return Ok(CampaignExecutorStepOutcome::Blocked {
                        attempt: reservation.attempt(),
                        reason,
                    });
                }
                let expected = self.repository.head(campaign)?.snapshot_id();
                let result = self.repository.close_attempt_non_modeled(
                    campaign,
                    expected,
                    reservation.attempt(),
                    NonModeledAttemptDisposition::PermanentlyIncompatible,
                )?;
                self.queue.release(reservation)?;
                self.active_executions.remove(&worker_slot);
                self.reset_scan();
                Ok(CampaignExecutorStepOutcome::Closed(result))
            }
        }
    }
}

pub(super) fn checked_executor_completion_digest(request: &[u8], response: &[u8]) -> CampaignHash {
    let mut material = Vec::with_capacity(request.len().saturating_add(response.len() + 16));
    material.extend_from_slice(&(request.len() as u64).to_be_bytes());
    material.extend_from_slice(request);
    material.extend_from_slice(&(response.len() as u64).to_be_bytes());
    material.extend_from_slice(response);
    CampaignHash::derive(
        "crucible.campaign.checked-executor-completion-authorization.v1",
        &material,
    )
}

fn assignment_for_reservation(
    reservation: AttemptReservation,
    lineage: CampaignLineageId,
    resources: AttemptResourceLimits,
    retention: ExecutionRetentionIntent,
) -> Result<AssignmentId, CampaignCodecError> {
    let mut basis = Vec::new();
    basis.extend_from_slice(&reservation.daemon_epoch().as_bytes());
    basis.extend_from_slice(lineage.content_id().encode().as_bytes());
    basis.extend_from_slice(reservation.attempt().content_id().encode().as_bytes());
    basis.extend_from_slice(&reservation.worker_slot().get().to_be_bytes());
    basis.extend_from_slice(&reservation.generation().to_be_bytes());
    basis.extend_from_slice(&resources.maximum_vcpus().to_be_bytes());
    basis.extend_from_slice(&resources.maximum_resident_bytes().to_be_bytes());
    basis.extend_from_slice(&resources.maximum_disk_bytes().to_be_bytes());
    basis.extend_from_slice(&resources.maximum_execution_quanta().to_be_bytes());
    basis.push(match retention {
        ExecutionRetentionIntent::Discard => 0,
        ExecutionRetentionIntent::RetainOnFailure => 1,
        ExecutionRetentionIntent::RetainAlways => 2,
    });
    let digest =
        CampaignHash::derive("crucible.campaign.local-attempt-assignment.v1", &basis).as_bytes();
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[0] |= 0x80;
    AssignmentId::from_bytes(bytes)
}

fn resume_assignment_for_reservation(
    reservation: AttemptReservation,
    lineage: CampaignLineageId,
    resources: AttemptResourceLimits,
    retention: ExecutionRetentionIntent,
    prior_execution: ExecutionId,
    checkpoint: ExactCheckpointId,
) -> Result<AssignmentId, CampaignCodecError> {
    let initial = assignment_for_reservation(reservation, lineage, resources, retention)?;
    let mut basis = Vec::new();
    basis.extend_from_slice(&initial.as_bytes());
    basis.extend_from_slice(&prior_execution.as_bytes());
    basis.extend_from_slice(checkpoint.content_id().encode().as_bytes());
    let digest = CampaignHash::derive(
        "crucible.campaign.local-attempt-resume-assignment.v1",
        &basis,
    )
    .as_bytes();
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[0] |= 0x80;
    AssignmentId::from_bytes(bytes)
}
