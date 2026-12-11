//! Savepoint-capture reservation, polling, resolution, and cancellation logic.

use super::*;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SavepointCaptureReservation {
    pub(super) request: CampaignFactId,
    pub(super) capture: SavepointCaptureRequest,
    pub(super) scan_after: SavepointCaptureCursor,
    pub(super) daemon_epoch: DaemonEpoch,
    pub(super) worker_slot: WorkerSlotId,
    pub(super) generation: u64,
}

#[derive(Clone)]
pub(super) struct ActiveSavepointCapturePoll {
    pub(super) reservation: SavepointCaptureReservation,
    pub(super) assignment: SubmitAttemptRequest,
    pub(super) execution: ExecutionId,
    pub(super) cancellation_requested: bool,
}

impl<S> CampaignExecutorDriver<S> {
    pub(super) fn capture_reservation_for_slot(
        &self,
        worker_slot: WorkerSlotId,
    ) -> Option<SavepointCaptureReservation> {
        self.capture_by_slot
            .get(&worker_slot)
            .and_then(|request| self.capture_by_request.get(request))
            .cloned()
    }

    pub(super) fn reserve_savepoint_capture_from_page(
        &mut self,
        page: &PendingSavepointCapturePage,
        worker_slot: WorkerSlotId,
    ) -> Result<Option<SavepointCaptureReservation>, AttemptQueueError> {
        if let Some(reservation) = self.capture_reservation_for_slot(worker_slot) {
            return Ok(Some(reservation));
        }
        let Some(pending) = page.captures().iter().find(|pending| {
            !self.capture_by_request.contains_key(&pending.request())
                && !self.deferred_capture_requests.contains(&pending.request())
        }) else {
            return Ok(None);
        };
        if self.reservation_count() >= self.maximum_reservations() {
            return Err(AttemptQueueError::CapacityExhausted);
        }
        let generation = self.capture_next_generation;
        self.capture_next_generation = generation
            .checked_add(1)
            .ok_or(AttemptQueueError::GenerationExhausted)?;
        let reservation = SavepointCaptureReservation {
            request: pending.request(),
            capture: pending.capture().clone(),
            scan_after: SavepointCaptureCursor::after_request(page.snapshot(), pending.request()),
            daemon_epoch: self.queue.daemon_epoch(),
            worker_slot,
            generation,
        };
        self.capture_by_request
            .insert(reservation.request, reservation.clone());
        self.capture_by_slot
            .insert(worker_slot, reservation.request);
        Ok(Some(reservation))
    }

    pub(super) fn release_savepoint_capture(
        &mut self,
        reservation: &SavepointCaptureReservation,
    ) -> Result<(), AttemptQueueError> {
        if reservation.daemon_epoch != self.queue.daemon_epoch()
            || self.capture_by_request.get(&reservation.request) != Some(reservation)
            || self.capture_by_slot.get(&reservation.worker_slot) != Some(&reservation.request)
        {
            return Err(AttemptQueueError::ReservationMismatch);
        }
        self.capture_by_request.remove(&reservation.request);
        self.capture_by_slot.remove(&reservation.worker_slot);
        self.active_captures.remove(&reservation.worker_slot);
        Ok(())
    }

    pub(super) fn step_savepoint_capture(
        &mut self,
        campaign: &str,
        reservation: SavepointCaptureReservation,
    ) -> Result<CampaignExecutorStepOutcome, CampaignExecutorDriverError<S::Error>>
    where
        S: ExecutorResumeService,
    {
        let head = self.repository.head(campaign)?;
        if self
            .repository
            .savepoint_capture_resolution_at(head.snapshot_id(), reservation.request)?
            .is_some()
        {
            self.release_savepoint_capture(&reservation)?;
            self.reset_capture_scan();
            return Ok(CampaignExecutorStepOutcome::CaptureAlreadyResolved {
                request: reservation.request,
                snapshot: head.snapshot_id(),
            });
        }

        if let Some(active) = self
            .active_captures
            .get(&reservation.worker_slot)
            .filter(|active| active.reservation == reservation)
            .cloned()
        {
            return self.poll_savepoint_capture(campaign, active);
        }
        self.active_captures.remove(&reservation.worker_slot);

        let assignment = self.capture_request_for(&reservation, head.snapshot().lineage())?;
        let response = self
            .executor
            .submit_attempt(&assignment)
            .map_err(CampaignExecutorDriverError::Executor)?;
        self.repository
            .validate_executor_response(&assignment, &response)?;

        match response.disposition() {
            SubmitAttemptDisposition::Accepted { execution }
            | SubmitAttemptDisposition::AlreadyRunning { execution }
            | SubmitAttemptDisposition::AlreadyPaused { execution, .. } => {
                let newly_accepted = matches!(
                    response.disposition(),
                    SubmitAttemptDisposition::Accepted { .. }
                );
                self.active_captures.insert(
                    reservation.worker_slot,
                    ActiveSavepointCapturePoll {
                        reservation: reservation.clone(),
                        assignment,
                        execution,
                        cancellation_requested: false,
                    },
                );
                Ok(CampaignExecutorStepOutcome::CaptureRunning {
                    request: reservation.request,
                    attempt: reservation.capture.attempt,
                    execution,
                    newly_accepted,
                })
            }
            SubmitAttemptDisposition::NotCurrentPromotionPending => {
                self.release_savepoint_capture(&reservation)?;
                self.defer_savepoint_capture(reservation.request, reservation.scan_after);
                Ok(CampaignExecutorStepOutcome::CaptureRetryScheduled {
                    request: reservation.request,
                    attempt: reservation.capture.attempt,
                    reason: ExecutorRejection::UnavailableInput,
                })
            }
            SubmitAttemptDisposition::Rejected {
                reason:
                    reason @ (ExecutorRejection::Backpressure | ExecutorRejection::UnavailableInput),
            }
            | SubmitAttemptDisposition::Rejected {
                reason: reason @ ExecutorRejection::ConflictingAssignment,
            } => {
                self.release_savepoint_capture(&reservation)?;
                self.defer_savepoint_capture(reservation.request, reservation.scan_after);
                Ok(CampaignExecutorStepOutcome::CaptureRetryScheduled {
                    request: reservation.request,
                    attempt: reservation.capture.attempt,
                    reason,
                })
            }
            SubmitAttemptDisposition::Rejected { reason } => {
                Ok(CampaignExecutorStepOutcome::CaptureBlocked {
                    request: reservation.request,
                    attempt: reservation.capture.attempt,
                    reason,
                })
            }
            SubmitAttemptDisposition::AlreadyCompleted { observation } => {
                Ok(CampaignExecutorStepOutcome::CaptureUnexpectedCompletion {
                    request: reservation.request,
                    attempt: reservation.capture.attempt,
                    observation,
                })
            }
        }
    }

    pub(super) fn poll_savepoint_capture(
        &mut self,
        campaign: &str,
        active: ActiveSavepointCapturePoll,
    ) -> Result<CampaignExecutorStepOutcome, CampaignExecutorDriverError<S::Error>>
    where
        S: ExecutorStatusService,
    {
        let query = GetAttemptExecutionRequest::new(&active.assignment, active.execution)?;
        let status = self
            .executor
            .get_attempt_execution(&query)
            .map_err(CampaignExecutorDriverError::Executor)?;
        match status.disposition() {
            GetAttemptExecutionDisposition::Running
            | GetAttemptExecutionDisposition::CheckpointRequested
            | GetAttemptExecutionDisposition::CheckpointPublishing { .. } => {
                Ok(CampaignExecutorStepOutcome::CaptureRunning {
                    request: active.reservation.request,
                    attempt: active.reservation.capture.attempt,
                    execution: active.execution,
                    newly_accepted: false,
                })
            }
            GetAttemptExecutionDisposition::Paused { checkpoint } => self
                .resolve_savepoint_capture(
                    campaign,
                    active,
                    status,
                    SavepointCaptureOutcome::Ready,
                    Some(checkpoint),
                ),
            GetAttemptExecutionDisposition::Canceled => self.resolve_savepoint_capture(
                campaign,
                active,
                status,
                SavepointCaptureOutcome::Canceled,
                None,
            ),
            GetAttemptExecutionDisposition::TerminalFailure => self.resolve_savepoint_capture(
                campaign,
                active,
                status,
                SavepointCaptureOutcome::Failed,
                None,
            ),
            GetAttemptExecutionDisposition::NotCurrent => {
                self.release_savepoint_capture(&active.reservation)?;
                self.defer_savepoint_capture(
                    active.reservation.request,
                    active.reservation.scan_after,
                );
                Ok(CampaignExecutorStepOutcome::CaptureAssignmentRenewed {
                    request: active.reservation.request,
                    attempt: active.reservation.capture.attempt,
                })
            }
            GetAttemptExecutionDisposition::Completed { observation } => {
                Ok(CampaignExecutorStepOutcome::CaptureUnexpectedCompletion {
                    request: active.reservation.request,
                    attempt: active.reservation.capture.attempt,
                    observation,
                })
            }
        }
    }

    fn resolve_savepoint_capture(
        &mut self,
        campaign: &str,
        active: ActiveSavepointCapturePoll,
        status: GetAttemptExecutionResponse,
        outcome: SavepointCaptureOutcome,
        checkpoint: Option<ExactCheckpointId>,
    ) -> Result<CampaignExecutorStepOutcome, CampaignExecutorDriverError<S::Error>>
    where
        S: ExecutorStatusService,
    {
        let head = self.repository.head(campaign)?;
        let command = savepoint_resolution_command(
            active.reservation.request,
            active.execution,
            outcome,
            head.snapshot_id(),
        );
        let resolution = SavepointCaptureResolution {
            command,
            expected_snapshot: head.snapshot_id(),
            request: active.reservation.request,
            outcome,
        };
        let result = self.repository.resolve_savepoint_capture(
            campaign,
            &resolution,
            &active.assignment,
            &status,
        )?;
        self.release_savepoint_capture(&active.reservation)?;
        self.reset_scan();
        self.reset_capture_scan();
        Ok(CampaignExecutorStepOutcome::CaptureResolved {
            result,
            attempt: active.reservation.capture.attempt,
            execution: active.execution,
            checkpoint,
        })
    }

    fn capture_request_for(
        &self,
        reservation: &SavepointCaptureReservation,
        lineage: CampaignLineageId,
    ) -> Result<SubmitAttemptRequest, CampaignRepositoryError> {
        let retention = ExecutionRetentionIntent::RetainAlways;
        let assignment =
            assignment_for_savepoint_capture(reservation, lineage, self.resources, retention)?;
        SubmitAttemptRequest::new(
            assignment,
            reservation.daemon_epoch,
            lineage,
            reservation.capture.attempt,
            self.resources,
            retention,
            crate::AttemptRetentionPolicyDisposition::Disabled,
        )
        .and_then(|assignment| {
            SubmitAttemptRequest::new_savepoint_capture(
                assignment,
                reservation.request,
                reservation.capture.configuration,
            )
        })
        .map_err(Into::into)
    }

    pub(super) fn reset_capture_scan(&mut self) {
        self.capture_cursor = None;
        self.capture_settled_snapshot = None;
        self.capture_scan_requires_full_pass = false;
    }

    fn defer_savepoint_capture(
        &mut self,
        request: CampaignFactId,
        scan_after: SavepointCaptureCursor,
    ) {
        if self.deferred_capture_requests.len() == self.scan_limit {
            self.deferred_capture_requests.clear();
        }
        self.deferred_capture_requests.insert(request);
        self.prefer_capture_new_work = false;
        self.capture_cursor = Some(scan_after);
        self.capture_settled_snapshot = None;
    }

    pub(super) fn cancel_savepoint_capture(
        &mut self,
        campaign: &str,
        active: ActiveSavepointCapturePoll,
    ) -> Result<CampaignExecutorCancelOutcome, CampaignExecutorDriverError<S::Error>>
    where
        S: ExecutorControlService,
    {
        if active.cancellation_requested {
            let outcome = self.poll_savepoint_capture(campaign, active)?;
            return capture_step_as_cancel(outcome).map_err(Into::into);
        }
        let request = CancelAttemptExecutionRequest::new(&active.assignment, active.execution)?;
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
                let Some(held) = self
                    .active_captures
                    .get_mut(&active.reservation.worker_slot)
                else {
                    return Err(AttemptQueueError::ReservationMismatch.into());
                };
                held.cancellation_requested = true;
                Ok(
                    CampaignExecutorCancelOutcome::CaptureCancellationRequested {
                        request: active.reservation.request,
                        attempt: active.reservation.capture.attempt,
                        execution: active.execution,
                        already_canceled,
                    },
                )
            }
            CancelAttemptExecutionDisposition::AlreadyCompleted { observation } => {
                Ok(CampaignExecutorCancelOutcome::CaptureUnexpectedCompletion {
                    request: active.reservation.request,
                    attempt: active.reservation.capture.attempt,
                    observation,
                })
            }
            CancelAttemptExecutionDisposition::NotCurrent => {
                self.release_savepoint_capture(&active.reservation)?;
                self.defer_savepoint_capture(
                    active.reservation.request,
                    active.reservation.scan_after,
                );
                Ok(CampaignExecutorCancelOutcome::CaptureAssignmentRenewed {
                    request: active.reservation.request,
                    attempt: active.reservation.capture.attempt,
                })
            }
        }
    }
}

fn capture_step_as_cancel(
    outcome: CampaignExecutorStepOutcome,
) -> Result<CampaignExecutorCancelOutcome, CampaignRepositoryError> {
    match outcome {
        CampaignExecutorStepOutcome::CaptureRunning {
            request,
            attempt,
            execution,
            ..
        } => Ok(CampaignExecutorCancelOutcome::CaptureCancellationPending {
            request,
            attempt,
            execution,
        }),
        CampaignExecutorStepOutcome::CaptureResolved {
            result,
            attempt,
            execution,
            ..
        } => Ok(CampaignExecutorCancelOutcome::CaptureResolved {
            result,
            attempt,
            execution,
        }),
        CampaignExecutorStepOutcome::CaptureAssignmentRenewed { request, attempt } => {
            Ok(CampaignExecutorCancelOutcome::CaptureAssignmentRenewed { request, attempt })
        }
        CampaignExecutorStepOutcome::CaptureUnexpectedCompletion {
            request,
            attempt,
            observation,
        } => Ok(CampaignExecutorCancelOutcome::CaptureUnexpectedCompletion {
            request,
            attempt,
            observation,
        }),
        CampaignExecutorStepOutcome::CaptureAlreadyResolved { .. }
        | CampaignExecutorStepOutcome::CaptureBlocked { .. }
        | CampaignExecutorStepOutcome::CaptureRetryScheduled { .. }
        | CampaignExecutorStepOutcome::CaptureScanPending { .. }
        | CampaignExecutorStepOutcome::Inactive { .. }
        | CampaignExecutorStepOutcome::ScanPending { .. }
        | CampaignExecutorStepOutcome::ScanRestarted { .. }
        | CampaignExecutorStepOutcome::Idle { .. }
        | CampaignExecutorStepOutcome::Running { .. }
        | CampaignExecutorStepOutcome::Checkpointed { .. }
        | CampaignExecutorStepOutcome::RetryScheduled { .. }
        | CampaignExecutorStepOutcome::Blocked { .. }
        | CampaignExecutorStepOutcome::AssignmentRenewed { .. }
        | CampaignExecutorStepOutcome::AlreadyResolved { .. }
        | CampaignExecutorStepOutcome::Incorporated(_)
        | CampaignExecutorStepOutcome::Closed(_) => Err(CampaignRepositoryError::InvalidRequest {
            reason: "savepoint-capture-cancellation-produced-invalid-driver-outcome",
        }),
    }
}

pub(super) fn capture_step_as_checkpoint(
    outcome: CampaignExecutorStepOutcome,
) -> Result<CampaignExecutorCheckpointOutcome, CampaignRepositoryError> {
    match outcome {
        CampaignExecutorStepOutcome::CaptureRunning {
            request,
            attempt,
            execution,
            ..
        } => Ok(CampaignExecutorCheckpointOutcome::CaptureInProgress {
            request,
            attempt,
            execution,
        }),
        CampaignExecutorStepOutcome::CaptureResolved {
            result,
            attempt,
            execution,
            checkpoint,
        } => Ok(CampaignExecutorCheckpointOutcome::CaptureResolved {
            result,
            attempt,
            execution,
            checkpoint,
        }),
        CampaignExecutorStepOutcome::CaptureAssignmentRenewed { request, attempt } => {
            Ok(CampaignExecutorCheckpointOutcome::CaptureAssignmentRenewed { request, attempt })
        }
        CampaignExecutorStepOutcome::CaptureUnexpectedCompletion {
            request,
            attempt,
            observation,
        } => Ok(
            CampaignExecutorCheckpointOutcome::CaptureUnexpectedCompletion {
                request,
                attempt,
                observation,
            },
        ),
        CampaignExecutorStepOutcome::CaptureAlreadyResolved { .. }
        | CampaignExecutorStepOutcome::CaptureBlocked { .. }
        | CampaignExecutorStepOutcome::CaptureRetryScheduled { .. }
        | CampaignExecutorStepOutcome::CaptureScanPending { .. }
        | CampaignExecutorStepOutcome::Inactive { .. }
        | CampaignExecutorStepOutcome::ScanPending { .. }
        | CampaignExecutorStepOutcome::ScanRestarted { .. }
        | CampaignExecutorStepOutcome::Idle { .. }
        | CampaignExecutorStepOutcome::Running { .. }
        | CampaignExecutorStepOutcome::Checkpointed { .. }
        | CampaignExecutorStepOutcome::RetryScheduled { .. }
        | CampaignExecutorStepOutcome::Blocked { .. }
        | CampaignExecutorStepOutcome::AssignmentRenewed { .. }
        | CampaignExecutorStepOutcome::AlreadyResolved { .. }
        | CampaignExecutorStepOutcome::Incorporated(_)
        | CampaignExecutorStepOutcome::Closed(_) => Err(CampaignRepositoryError::InvalidRequest {
            reason: "savepoint-capture-checkpoint-produced-invalid-driver-outcome",
        }),
    }
}

fn assignment_for_savepoint_capture(
    reservation: &SavepointCaptureReservation,
    lineage: CampaignLineageId,
    resources: AttemptResourceLimits,
    retention: ExecutionRetentionIntent,
) -> Result<AssignmentId, CampaignCodecError> {
    let mut basis = Vec::new();
    basis.extend_from_slice(&reservation.daemon_epoch.as_bytes());
    basis.extend_from_slice(lineage.content_id().encode().as_bytes());
    basis.extend_from_slice(reservation.request.content_id().encode().as_bytes());
    basis.extend_from_slice(reservation.capture.attempt.content_id().encode().as_bytes());
    basis.extend_from_slice(
        reservation
            .capture
            .configuration
            .content_id()
            .encode()
            .as_bytes(),
    );
    basis.extend_from_slice(&reservation.worker_slot.get().to_be_bytes());
    basis.extend_from_slice(&reservation.generation.to_be_bytes());
    basis.extend_from_slice(&resources.maximum_vcpus().to_be_bytes());
    basis.extend_from_slice(&resources.maximum_resident_bytes().to_be_bytes());
    basis.extend_from_slice(&resources.maximum_disk_bytes().to_be_bytes());
    basis.extend_from_slice(&resources.maximum_execution_quanta().to_be_bytes());
    basis.push(match retention {
        ExecutionRetentionIntent::Discard => 0,
        ExecutionRetentionIntent::RetainOnFailure => 1,
        ExecutionRetentionIntent::RetainAlways => 2,
    });
    let digest = CampaignHash::derive(
        "crucible.campaign.local-savepoint-capture-assignment.v1",
        &basis,
    )
    .as_bytes();
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[0] |= 0x80;
    AssignmentId::from_bytes(bytes)
}

fn savepoint_resolution_command(
    request: CampaignFactId,
    execution: ExecutionId,
    outcome: SavepointCaptureOutcome,
    snapshot: CampaignSnapshotId,
) -> CampaignCommandId {
    let mut basis = Vec::new();
    basis.extend_from_slice(request.content_id().encode().as_bytes());
    basis.extend_from_slice(&execution.as_bytes());
    basis.push(match outcome {
        SavepointCaptureOutcome::Ready => 0,
        SavepointCaptureOutcome::Canceled => 1,
        SavepointCaptureOutcome::Failed => 2,
    });
    basis.extend_from_slice(snapshot.content_id().encode().as_bytes());
    CampaignCommandId::from_hash(CampaignHash::derive(
        "crucible.campaign.local-savepoint-capture-resolution-command.v1",
        &basis,
    ))
}
