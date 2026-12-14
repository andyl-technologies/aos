//! Bounded coordinator handoff from claimable attempts to one local executor.
//!
//! The driver owns only volatile reservations and scan continuation. Campaign
//! attempts, completions, and non-modeled terminal dispositions remain
//! authoritative repository records, so restart discards this object and
//! rebuilds safely from the current snapshot.

use std::{collections::BTreeSet, sync::Arc};

use super::*;
use crate::execution::CancelAttemptExecutionRequest;
use crate::{
    AssignmentId, AttemptResourceLimits, CampaignCommandId, CancelAttemptExecutionDisposition,
    CheckpointAttemptExecutionDisposition, CheckpointAttemptExecutionRequest, ExactCheckpointId,
    ExecutionId, ExecutionRetentionIntent, ExecutorClient, ExecutorClientError,
    ExecutorControlService, ExecutorRejection, ExecutorResumeService, ExecutorStatusService,
    GetAttemptExecutionDisposition, GetAttemptExecutionRequest, GetAttemptExecutionResponse,
    ResumeAttemptExecutionDisposition, ResumeAttemptExecutionRequest, SavepointCaptureOutcome,
    SavepointCaptureRequest, SavepointCaptureResolution,
};

mod execution_poll;
mod outcomes;
mod savepoint_capture;

use execution_poll::{ActiveExecutionPoll, checked_executor_completion_digest};
pub use outcomes::{
    CampaignCompletionResult, CampaignExecutorCancelOutcome, CampaignExecutorCheckpointOutcome,
    CampaignExecutorDriverConfigError, CampaignExecutorDriverError, CampaignExecutorStepOutcome,
};
use savepoint_capture::{ActiveSavepointCapturePoll, SavepointCaptureReservation};

/// Coordinator-owned bounded driver for one local executor component.
pub struct CampaignExecutorDriver<S> {
    repository: Arc<CampaignRepository>,
    executor: ExecutorClient<S>,
    queue: AttemptQueue,
    resources: AttemptResourceLimits,
    retention: ExecutionRetentionIntent,
    scan_limit: usize,
    private_target_attempt: Option<AttemptId>,
    cursor: Option<AttemptQueueCursor>,
    settled_snapshot: Option<CampaignSnapshotId>,
    active_executions: BTreeMap<WorkerSlotId, ActiveExecutionPoll>,
    capture_cursor: Option<SavepointCaptureCursor>,
    capture_settled_snapshot: Option<CampaignSnapshotId>,
    capture_scan_requires_full_pass: bool,
    capture_next_generation: u64,
    prefer_capture_new_work: bool,
    deferred_capture_requests: BTreeSet<CampaignFactId>,
    capture_by_request: BTreeMap<CampaignFactId, SavepointCaptureReservation>,
    capture_by_slot: BTreeMap<WorkerSlotId, CampaignFactId>,
    active_captures: BTreeMap<WorkerSlotId, ActiveSavepointCapturePoll>,
}

impl<S> CampaignExecutorDriver<S> {
    /// Builds an empty restart-rebuildable assignment driver.
    ///
    /// # Errors
    ///
    /// Returns an error when reservation capacity is zero or the accounting
    /// scan bound is outside `1..=10,000`.
    pub fn new(
        repository: Arc<CampaignRepository>,
        executor: ExecutorClient<S>,
        daemon_epoch: DaemonEpoch,
        maximum_reservations: usize,
        resources: AttemptResourceLimits,
        retention: ExecutionRetentionIntent,
        scan_limit: usize,
    ) -> Result<Self, CampaignExecutorDriverConfigError> {
        if scan_limit == 0 || scan_limit > MAX_ATTEMPT_QUEUE_SCAN_PAGE_ITEMS {
            return Err(CampaignExecutorDriverConfigError::InvalidScanLimit);
        }
        Ok(Self {
            repository,
            executor,
            queue: AttemptQueue::new(daemon_epoch, maximum_reservations)?,
            resources,
            retention,
            scan_limit,
            private_target_attempt: None,
            cursor: None,
            settled_snapshot: None,
            active_executions: BTreeMap::new(),
            capture_cursor: None,
            capture_settled_snapshot: None,
            capture_scan_requires_full_pass: false,
            capture_next_generation: 1,
            prefer_capture_new_work: true,
            deferred_capture_requests: BTreeSet::new(),
            capture_by_request: BTreeMap::new(),
            capture_by_slot: BTreeMap::new(),
            active_captures: BTreeMap::new(),
        })
    }

    /// Restricts a private finding-branch executor to one admitted attempt.
    #[must_use]
    pub fn for_private_target_attempt(mut self, target: AttemptId) -> Self {
        self.private_target_attempt = Some(target);
        self
    }

    /// Advances one worker slot by at most one scan page and one executor call.
    ///
    /// New work is reserved only while the campaign is running. A reservation
    /// already handed to the executor is still polled while paused so drain
    /// policy can complete. The executor call occurs without repository
    /// mutation ownership; a concurrent head advance therefore produces an
    /// ordinary stale incorporation retry rather than blocking the owner.
    ///
    /// Transient backpressure and unavailable input release the lease so the
    /// next scan obtains the fresh assignment identity required by the executor
    /// protocol. A checked `Accepted` or `AlreadyRunning` response installs one
    /// bounded read-only status poll; later calls do not create assignment
    /// records. A transport or validation error retains the exact execution
    /// query for commit-indeterminate replay. Stable incompatibility closes
    /// through an explicit non-modeled owner fact.
    /// Authorization denial retains the lease but creates no semantic fact;
    /// replacing the locally misconfigured driver discards that volatile
    /// lease. Executor completion is independently authenticated before
    /// snapshot incorporation.
    ///
    /// # Errors
    ///
    /// Returns a repository, reservation, canonical request, or checked
    /// executor-client error. The exact reservation remains held unless the
    /// returned outcome explicitly incorporated, closed, resolved, or
    /// scheduled it under a fresh assignment.
    pub fn step(
        &mut self,
        campaign: &str,
        worker_slot: WorkerSlotId,
    ) -> Result<CampaignExecutorStepOutcome, CampaignExecutorDriverError<S::Error>>
    where
        S: ExecutorResumeService,
    {
        let (head, state) = self.repository.head_with_state(campaign)?;

        // An already-owned semantic attempt keeps polling priority. A capture
        // reservation also stays with its slot until it resolves. New capture
        // and semantic admissions alternate after transient capture failures.
        if self.private_target_attempt.is_none()
            && self.queue.reservation_for_slot(worker_slot).is_none()
        {
            if let Some(reservation) = self.capture_reservation_for_slot(worker_slot) {
                return self.step_savepoint_capture(campaign, reservation);
            }
            if state == CampaignState::Running
                && self.prefer_capture_new_work
                && self.capture_settled_snapshot != Some(head.snapshot_id())
            {
                if self
                    .capture_cursor
                    .is_some_and(|cursor| cursor.snapshot() != head.snapshot_id())
                {
                    self.capture_cursor = self
                        .capture_cursor
                        .map(|cursor| cursor.rebase(head.snapshot_id()));
                    self.capture_scan_requires_full_pass = true;
                }
                let page = self.repository.project_pending_savepoint_captures(
                    campaign,
                    self.capture_cursor,
                    self.scan_limit,
                )?;
                if page.snapshot() != head.snapshot_id() {
                    self.reset_capture_scan();
                    return Ok(CampaignExecutorStepOutcome::ScanRestarted {
                        snapshot: page.snapshot(),
                    });
                }
                if let Some(reservation) =
                    self.reserve_savepoint_capture_from_page(&page, worker_slot)?
                {
                    return self.step_savepoint_capture(campaign, reservation);
                }
                self.capture_cursor = page.next();
                if self.capture_cursor.is_none() {
                    if self.capture_scan_requires_full_pass {
                        // A head advance can insert a lower-key request behind
                        // the retained cursor. Finish the old suffix, then make
                        // one fresh pass before declaring the new head settled.
                        self.capture_scan_requires_full_pass = false;
                        self.deferred_capture_requests.clear();
                        self.prefer_capture_new_work = false;
                    } else if self.deferred_capture_requests.is_empty() {
                        self.capture_settled_snapshot = Some(page.snapshot());
                    } else {
                        // Every transient request gets skipped once before the
                        // scan cycles. Give semantic work a turn between cycles.
                        self.deferred_capture_requests.clear();
                        self.prefer_capture_new_work = false;
                    }
                } else {
                    self.prefer_capture_new_work = false;
                    return Ok(CampaignExecutorStepOutcome::CaptureScanPending {
                        snapshot: page.snapshot(),
                    });
                }
            }
        }

        let reservation = match self.queue.reservation_for_slot(worker_slot) {
            Some(reservation) => reservation,
            None => {
                self.prefer_capture_new_work = true;
                if state != CampaignState::Running {
                    return Ok(CampaignExecutorStepOutcome::Inactive {
                        snapshot: head.snapshot_id(),
                        state,
                    });
                }
                if self.settled_snapshot == Some(head.snapshot_id()) {
                    return Ok(CampaignExecutorStepOutcome::Idle {
                        snapshot: head.snapshot_id(),
                    });
                }
                if self
                    .cursor
                    .is_some_and(|cursor| cursor.snapshot() != head.snapshot_id())
                {
                    self.cursor = None;
                }
                let page = match self.private_target_attempt {
                    Some(target) => self
                        .repository
                        .project_target_claimable_attempt(campaign, target)?,
                    None => self.repository.project_claimable_attempts(
                        campaign,
                        self.cursor,
                        self.scan_limit,
                    )?,
                };
                if page.snapshot() != head.snapshot_id() {
                    self.cursor = None;
                    self.settled_snapshot = None;
                    return Ok(CampaignExecutorStepOutcome::ScanRestarted {
                        snapshot: page.snapshot(),
                    });
                }
                if self.reservation_count() >= self.maximum_reservations() {
                    return Err(AttemptQueueError::CapacityExhausted.into());
                }
                match self.queue.reserve_from_page(&page, worker_slot)? {
                    Some(reservation) => reservation,
                    None => {
                        self.cursor = page.next();
                        if self.cursor.is_none() {
                            self.settled_snapshot = Some(page.snapshot());
                            return Ok(CampaignExecutorStepOutcome::Idle {
                                snapshot: page.snapshot(),
                            });
                        }
                        return Ok(CampaignExecutorStepOutcome::ScanPending {
                            snapshot: page.snapshot(),
                        });
                    }
                }
            }
        };

        let roots = head.snapshot().roots();
        let already_observed = self
            .repository
            .merkle
            .get(
                roots.observations,
                map_key_content("observations.attempt", reservation.attempt().content_id()),
            )
            .map_err(CampaignRepositoryError::from)?;
        let already_closed = self
            .repository
            .merkle
            .get(
                roots.accounting,
                non_modeled_attempt_key(reservation.attempt()),
            )
            .map_err(CampaignRepositoryError::from)?;
        if already_observed.is_some() || already_closed.is_some() {
            self.queue.release(reservation)?;
            self.active_executions.remove(&worker_slot);
            self.reset_scan();
            return Ok(CampaignExecutorStepOutcome::AlreadyResolved {
                attempt: reservation.attempt(),
                snapshot: head.snapshot_id(),
            });
        }

        if let Some(active) = self
            .active_executions
            .get(&worker_slot)
            .filter(|active| active.reservation == reservation)
            .cloned()
        {
            return self.poll_execution(
                campaign,
                worker_slot,
                active,
                state == CampaignState::Running,
            );
        }
        self.active_executions.remove(&worker_slot);

        let request =
            self.request_for(reservation, head.snapshot().lineage(), head.snapshot_id())?;
        let response = self
            .executor
            .submit_attempt(&request)
            .map_err(CampaignExecutorDriverError::Executor)?;
        self.repository
            .validate_executor_response(&request, &response)?;

        match response.disposition() {
            SubmitAttemptDisposition::Accepted { execution } => {
                self.active_executions.insert(
                    worker_slot,
                    ActiveExecutionPoll {
                        reservation,
                        request,
                        execution,
                    },
                );
                Ok(CampaignExecutorStepOutcome::Running {
                    attempt: reservation.attempt(),
                    execution,
                    newly_accepted: true,
                })
            }
            SubmitAttemptDisposition::AlreadyRunning { execution } => {
                self.active_executions.insert(
                    worker_slot,
                    ActiveExecutionPoll {
                        reservation,
                        request,
                        execution,
                    },
                );
                Ok(CampaignExecutorStepOutcome::Running {
                    attempt: reservation.attempt(),
                    execution,
                    newly_accepted: false,
                })
            }
            SubmitAttemptDisposition::AlreadyCompleted { observation } => {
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
            SubmitAttemptDisposition::AlreadyPaused {
                execution,
                checkpoint,
            } => {
                if state == CampaignState::Running {
                    return self.resume_paused(
                        campaign,
                        worker_slot,
                        reservation,
                        request,
                        execution,
                        checkpoint,
                    );
                }
                self.active_executions.insert(
                    worker_slot,
                    ActiveExecutionPoll {
                        reservation,
                        request,
                        execution,
                    },
                );
                Ok(CampaignExecutorStepOutcome::Checkpointed {
                    attempt: reservation.attempt(),
                    execution,
                    checkpoint,
                })
            }
            SubmitAttemptDisposition::NotCurrentPromotionPending => {
                self.queue.release(reservation)?;
                self.active_executions.remove(&worker_slot);
                self.reset_scan();
                Ok(CampaignExecutorStepOutcome::RetryScheduled {
                    attempt: reservation.attempt(),
                    reason: ExecutorRejection::UnavailableInput,
                })
            }
            SubmitAttemptDisposition::Rejected {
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
            SubmitAttemptDisposition::Rejected {
                reason: ExecutorRejection::ConflictingAssignment,
            } => {
                self.queue.release(reservation)?;
                self.active_executions.remove(&worker_slot);
                self.reset_scan();
                Ok(CampaignExecutorStepOutcome::AssignmentRenewed {
                    attempt: reservation.attempt(),
                })
            }
            SubmitAttemptDisposition::Rejected {
                reason: ExecutorRejection::Unauthorized,
            } => Ok(CampaignExecutorStepOutcome::Blocked {
                attempt: reservation.attempt(),
                reason: ExecutorRejection::Unauthorized,
            }),
            SubmitAttemptDisposition::Rejected {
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
            SubmitAttemptDisposition::Rejected { reason } => {
                let disposition = NonModeledAttemptDisposition::PermanentlyIncompatible;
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
                    disposition,
                )?;
                self.queue.release(reservation)?;
                self.active_executions.remove(&worker_slot);
                self.reset_scan();
                Ok(CampaignExecutorStepOutcome::Closed(result))
            }
        }
    }

    /// Returns the number of process-local attempt reservations currently held.
    #[must_use]
    pub fn reservation_count(&self) -> usize {
        self.queue.reservation_count() + self.capture_by_request.len()
    }

    /// Returns the fixed reservation ceiling configured for this driver.
    #[must_use]
    pub const fn maximum_reservations(&self) -> usize {
        self.queue.maximum_reservations()
    }

    /// Returns the number of exact executor incarnations being polled.
    #[must_use]
    pub fn active_execution_count(&self) -> usize {
        self.active_executions.len() + self.active_captures.len()
    }

    pub(super) fn first_drain_worker_slot(&self) -> Option<WorkerSlotId> {
        [
            self.active_executions
                .first_key_value()
                .map(|(worker_slot, _)| *worker_slot),
            self.active_captures
                .first_key_value()
                .map(|(worker_slot, _)| *worker_slot),
            self.queue
                .first_reservation()
                .map(AttemptReservation::worker_slot),
            self.capture_by_slot
                .first_key_value()
                .map(|(worker_slot, _)| *worker_slot),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Returns the checked executor client when coordinator ownership ends.
    #[must_use]
    pub fn into_executor(self) -> ExecutorClient<S> {
        self.executor
    }

    pub(super) fn repository(&self) -> &Arc<CampaignRepository> {
        &self.repository
    }

    fn reset_scan(&mut self) {
        self.cursor = None;
        self.settled_snapshot = None;
    }
}
