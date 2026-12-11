//! Shared actor state, checkpoint handoff, and atomic counters for the executor pool.

use super::*;

pub(super) struct SharedExecutor<L, V> {
    pub(super) executor: Mutex<LocalExecutorCapabilityService<L, V>>,
    pub(super) validator: Arc<V>,
    pub(super) checkpoints: Arc<ExactCheckpointStore>,
    pub(super) ready: Condvar,
    pub(super) promotions: PromotionQueue,
    pub(super) state: AtomicU8,
    pub(super) ownership_revision: AtomicU64,
    pub(super) worker_count: usize,
    pub(super) promotion_worker_count: usize,
    pub(super) checkpoint_observer: Option<Arc<dyn PausedCheckpointObserver>>,
    pub(super) prepared_results: Option<PreparedResultJournalConfig>,
    pub(super) completion: Arc<PoolCompletionState>,
    pub(super) attempt_completion_wake: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    pub(super) counters: PoolCounters,
    pub(super) last_promotion_activity:
        Mutex<Option<(AttemptExecutionKey, LocalExecutorPromotionPhase)>>,
    pub(super) last_promotion_failure: Mutex<Option<LocalExecutorPromotionFailure>>,
}

impl<L, V> SharedExecutor<L, V> {
    pub(super) fn new(
        executor: LocalExecutorCapabilityService<L, V>,
        checkpoints: Arc<ExactCheckpointStore>,
        worker_count: usize,
        promotion_worker_count: usize,
        restart_work: Vec<crate::CheckpointPromotionRestartWork>,
        checkpoint_observer: Option<Arc<dyn PausedCheckpointObserver>>,
        prepared_results: Option<PreparedResultJournalConfig>,
    ) -> Self {
        let validator = executor.supervisor().admission_validator();
        Self {
            executor: Mutex::new(executor),
            validator,
            checkpoints,
            ready: Condvar::new(),
            promotions: PromotionQueue::from_restart_work(restart_work),
            state: AtomicU8::new(POOL_RUNNING),
            ownership_revision: AtomicU64::new(0),
            worker_count,
            promotion_worker_count,
            checkpoint_observer,
            prepared_results,
            completion: Arc::new(PoolCompletionState::new(
                worker_count.saturating_add(promotion_worker_count),
            )),
            attempt_completion_wake: Mutex::new(None),
            counters: PoolCounters::default(),
            last_promotion_activity: Mutex::new(None),
            last_promotion_failure: Mutex::new(None),
        }
    }

    pub(super) fn set_attempt_completion_wake(&self, wake: Option<Arc<dyn Fn() + Send + Sync>>) {
        let mut slot = match self.attempt_completion_wake.lock() {
            Ok(slot) => slot,
            Err(poisoned) => poisoned.into_inner(),
        };
        *slot = wake;
    }

    /// Invokes the installed attempt-completion wake hook if present.
    ///
    /// Callers MUST release `self.executor` before invoking this method so
    /// external runtime wakeups never execute under the supervisor actor lock.
    pub(super) fn notify_attempt_completed(&self) {
        let hook = match self.attempt_completion_wake.lock() {
            Ok(slot) => slot.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        };
        if let Some(wake) = hook {
            wake();
        }
    }

    pub(super) fn require_running<E>(&self) -> Result<(), LocalExecutorPoolServiceError<E>> {
        match self.state.load(Ordering::Acquire) {
            POOL_RUNNING => Ok(()),
            POOL_DRAINING => Err(LocalExecutorPoolServiceError::Draining),
            POOL_SHUTTING_DOWN => Err(LocalExecutorPoolServiceError::ShuttingDown),
            POOL_POISONED => Err(LocalExecutorPoolServiceError::WorkerPanicked),
            _ => Err(LocalExecutorPoolServiceError::WorkerPanicked),
        }
    }

    pub(super) fn require_readable<E>(&self) -> Result<(), LocalExecutorPoolServiceError<E>> {
        match self.state.load(Ordering::Acquire) {
            POOL_RUNNING | POOL_DRAINING => Ok(()),
            POOL_SHUTTING_DOWN => Err(LocalExecutorPoolServiceError::ShuttingDown),
            POOL_POISONED => Err(LocalExecutorPoolServiceError::WorkerPanicked),
            _ => Err(LocalExecutorPoolServiceError::WorkerPanicked),
        }
    }

    pub(super) fn lock_executor(
        &self,
    ) -> Result<
        MutexGuard<'_, LocalExecutorCapabilityService<L, V>>,
        LocalExecutorPoolServiceError<L::Error>,
    >
    where
        L: AssignmentLedger,
    {
        match self.executor.lock() {
            Ok(executor) => {
                self.bump_ownership_revision();
                Ok(executor)
            }
            Err(poisoned) => {
                drop(poisoned.into_inner());
                self.fail_closed();
                Err(LocalExecutorPoolServiceError::SupervisorPoisoned)
            }
        }
    }

    pub(super) fn lock_executor_read_only(
        &self,
    ) -> Result<
        MutexGuard<'_, LocalExecutorCapabilityService<L, V>>,
        LocalExecutorPoolServiceError<L::Error>,
    >
    where
        L: AssignmentLedger,
    {
        match self.executor.lock() {
            Ok(executor) => Ok(executor),
            Err(poisoned) => {
                drop(poisoned.into_inner());
                self.fail_closed();
                Err(LocalExecutorPoolServiceError::SupervisorPoisoned)
            }
        }
    }

    pub(super) fn bump_ownership_revision(&self) {
        let _ =
            self.ownership_revision
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |revision| {
                    revision.checked_add(1)
                });
    }

    pub(super) fn begin_drain(&self) -> Result<usize, LocalExecutorPoolShutdownError>
    where
        L: AssignmentLedger,
        V: AttemptAdmissionValidator,
    {
        let _ = self.state.compare_exchange(
            POOL_RUNNING,
            POOL_DRAINING,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        self.ready.notify_all();

        let requested = {
            let mut executor = self
                .executor
                .lock()
                .map_err(|_| LocalExecutorPoolShutdownError::SupervisorPoisoned)?;
            self.bump_ownership_revision();
            match executor
                .supervisor_mut()
                .request_checkpoint_for_all_active()
            {
                Ok(outcomes) => outcomes
                    .into_iter()
                    .filter(|(_, _, outcome)| {
                        matches!(
                            outcome,
                            crate::CheckpointRequestOutcome::Requested
                                | crate::CheckpointRequestOutcome::AlreadyRequested
                                | crate::CheckpointRequestOutcome::Publishing { .. }
                        )
                    })
                    .count(),
                Err(_) => 0,
            }
        };
        self.counters
            .drain_checkpoint_requests
            .fetch_max(requested as u64, Ordering::AcqRel);
        self.completion.signal_draining();
        Ok(requested)
    }

    pub(super) fn request_shutdown(&self) {
        let _ = self
            .state
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                matches!(current, POOL_RUNNING | POOL_DRAINING).then_some(POOL_SHUTTING_DOWN)
            });
        self.completion.signal_stopping();
        match self.executor.lock() {
            Ok(executor) => {
                self.bump_ownership_revision();
                executor.supervisor().signal_all_active_cancellation();
            }
            Err(poisoned) => poisoned
                .into_inner()
                .supervisor()
                .signal_all_active_cancellation(),
        }
        self.ready.notify_all();
        self.promotions.shutdown();
    }

    pub(super) fn poison(&self) {
        increment(&self.counters.worker_panics);
        self.fail_closed();
    }

    pub(super) fn fail_closed(&self) {
        self.state.store(POOL_POISONED, Ordering::Release);
        self.completion.signal_stopping();
        match self.executor.lock() {
            Ok(executor) => {
                self.bump_ownership_revision();
                executor.supervisor().signal_all_active_cancellation();
            }
            Err(poisoned) => poisoned
                .into_inner()
                .supervisor()
                .signal_all_active_cancellation(),
        }
        self.ready.notify_all();
        self.promotions.shutdown();
    }

    pub(super) fn report(
        &self,
        supervisor: &LocalExecutorSupervisor<L, V>,
    ) -> LocalExecutorPoolReport {
        let last_promotion_activity = match self.last_promotion_activity.lock() {
            Ok(activity) => *activity,
            Err(poisoned) => *poisoned.into_inner(),
        };
        let last_promotion_failure = match self.last_promotion_failure.lock() {
            Ok(failure) => *failure,
            Err(poisoned) => *poisoned.into_inner(),
        };
        LocalExecutorPoolReport {
            workers: self.worker_count,
            promotion_workers: self.promotion_worker_count,
            active: supervisor.active_count(),
            queued: supervisor.queued_count(),
            promotions_active: self.promotions.active_count(),
            promotions_queued: self.promotions.pending_count(),
            executions: self.counters.executions.load(Ordering::Relaxed),
            retry_requeues: self.counters.retry_requeues.load(Ordering::Relaxed),
            publication_retries: self.counters.publication_retries.load(Ordering::Relaxed),
            reconciled: self.counters.reconciled.load(Ordering::Relaxed),
            discarded: self.counters.discarded.load(Ordering::Relaxed),
            checkpoints_paused: self.counters.checkpoints_paused.load(Ordering::Relaxed),
            checkpoints_discarded: self.counters.checkpoints_discarded.load(Ordering::Relaxed),
            promotion_retries: self.counters.promotion_retries.load(Ordering::Relaxed),
            promotions_reconciled: self.counters.promotions_reconciled.load(Ordering::Relaxed),
            promotions_discarded: self.counters.promotions_discarded.load(Ordering::Relaxed),
            promotion_failures: self.counters.promotion_failures.load(Ordering::Relaxed),
            promotion_failure_phases: LocalExecutorPromotionFailureReport {
                preparation_terminal: self
                    .counters
                    .promotion_preparation_terminal
                    .load(Ordering::Relaxed),
                publication_terminal_reverted: self
                    .counters
                    .promotion_publication_terminal_reverted
                    .load(Ordering::Relaxed),
            },
            last_promotion_activity,
            last_promotion_failure,
            terminal_stops: self.counters.terminal_stops.load(Ordering::Relaxed),
            worker_panics: self.counters.worker_panics.load(Ordering::Relaxed),
        }
    }

    pub(super) fn record_promotion_phase(
        &self,
        key: AttemptExecutionKey,
        phase: LocalExecutorPromotionPhase,
    ) {
        match self.last_promotion_activity.lock() {
            Ok(mut last) => *last = Some((key, phase)),
            Err(poisoned) => *poisoned.into_inner() = Some((key, phase)),
        }
    }

    pub(super) fn record_promotion_failure(
        &self,
        key: AttemptExecutionKey,
        phase: LocalExecutorPromotionPhase,
        error: &impl fmt::Debug,
    ) {
        let mut detail = BoundedPromotionFailureDetail::new();
        let _ = write!(detail, "{error:?}");
        let failure = LocalExecutorPromotionFailure { key, phase, detail };
        match self.last_promotion_failure.lock() {
            Ok(mut last) => *last = Some(failure),
            Err(poisoned) => *poisoned.into_inner() = Some(failure),
        }
    }
}

pub(super) struct PoolCheckpointHandoff<L, V> {
    pub(super) shared: Weak<SharedExecutor<L, V>>,
    pub(super) queued: QueuedAttempt,
}

impl<L, V> std::fmt::Debug for PoolCheckpointHandoff<L, V> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PoolCheckpointHandoff")
            .field("execution", &self.queued.execution())
            .field("attempt", &self.queued.request().attempt())
            .finish_non_exhaustive()
    }
}

impl<L, V> AttemptCheckpointHandoff for PoolCheckpointHandoff<L, V>
where
    L: AssignmentLedger + Send + 'static,
    V: AttemptAdmissionValidator + Send + Sync + 'static,
{
    fn prepare_and_stage(
        &self,
        capture: &CapturedAttemptCheckpoint,
    ) -> Result<PreparedAttemptCheckpoint, CheckpointHandoffFailure> {
        let Some(shared) = self.shared.upgrade() else {
            return Err(CheckpointHandoffFailure::Terminal);
        };
        let prepared = loop {
            if self.queued.cancellation().is_canceled() {
                return Err(CheckpointHandoffFailure::Canceled);
            }
            match shared
                .checkpoints
                .prepare_attempt_checkpoint_with_cancellation(capture, self.queued.cancellation())
            {
                Ok(prepared) => break prepared,
                Err(crate::ExactCheckpointStoreError::Canceled) => {
                    return Err(CheckpointHandoffFailure::Canceled);
                }
                Err(source) if source.is_retryable() => {
                    increment(&shared.counters.publication_retries);
                    thread::sleep(WORKER_RETRY_INTERVAL);
                }
                Err(_) => return Err(CheckpointHandoffFailure::Terminal),
            }
        };

        loop {
            if self.queued.cancellation().is_canceled() {
                return Err(CheckpointHandoffFailure::Canceled);
            }
            let root = prepared.root();
            let mut executor = match shared.executor.lock() {
                Ok(executor) => executor,
                Err(poisoned) => {
                    drop(poisoned.into_inner());
                    shared.fail_closed();
                    return Err(CheckpointHandoffFailure::Terminal);
                }
            };
            shared.bump_ownership_revision();
            match executor
                .supervisor_mut()
                .stage_checkpoint_publication_before_teardown(&self.queued, root)
            {
                Ok(CheckpointPublicationOutcome::Staged)
                | Ok(CheckpointPublicationOutcome::AlreadyStaged)
                | Ok(CheckpointPublicationOutcome::AlreadyPaused) => return Ok(prepared),
                Ok(CheckpointPublicationOutcome::NotCurrent)
                    if self.queued.cancellation().is_canceled() =>
                {
                    return Err(CheckpointHandoffFailure::Canceled);
                }
                Ok(CheckpointPublicationOutcome::NotCurrent) => {
                    return Err(CheckpointHandoffFailure::Terminal);
                }
                Err(source) if supervisor_error_is_retryable(&source) => {
                    increment(&shared.counters.publication_retries);
                    drop(executor);
                    thread::sleep(WORKER_RETRY_INTERVAL);
                }
                Err(_) => return Err(CheckpointHandoffFailure::Terminal),
            }
        }
    }
}

#[derive(Default)]
pub(super) struct PoolCounters {
    pub(super) executions: AtomicU64,
    pub(super) retry_requeues: AtomicU64,
    pub(super) publication_retries: AtomicU64,
    pub(super) reconciled: AtomicU64,
    pub(super) discarded: AtomicU64,
    pub(super) checkpoints_paused: AtomicU64,
    pub(super) checkpoints_discarded: AtomicU64,
    pub(super) promotion_retries: AtomicU64,
    pub(super) promotions_reconciled: AtomicU64,
    pub(super) promotions_discarded: AtomicU64,
    pub(super) promotion_failures: AtomicU64,
    pub(super) promotion_preparation_terminal: AtomicU64,
    pub(super) promotion_publication_terminal_reverted: AtomicU64,
    pub(super) terminal_stops: AtomicU64,
    pub(super) worker_panics: AtomicU64,
    pub(super) drain_checkpoint_requests: AtomicU64,
}
