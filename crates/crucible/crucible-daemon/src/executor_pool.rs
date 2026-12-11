//! Fixed local attempt workers around the sole-writer executor supervisor.
//!
//! The pool shares only the short operational supervisor actor. Each linear
//! [`QueuedAttempt`] moves to exactly one worker thread; guest execution,
//! repository preflight, and immutable publication all happen after the actor
//! lock is released. Publication and ledger failures retain their phase token
//! and retry that phase without re-running modeled execution.

use std::fmt::{self, Write};
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::executor_supervisor::{
    AttemptCheckpointHandoff, ExecutionCheckpointHandoff, LocalExecutionActivity,
};
use crate::{
    AssignmentLedger, AttemptAdmissionValidator, AttemptExecutionDisposition, AttemptExecutionKey,
    AttemptExecutionReconciliationStep, AttemptResultPreparationError,
    AttemptResultRecoveryFailure, AttemptResultStageOutcome, AttemptRuntimeState,
    AttemptWorkerFailure, AttemptWorkerReconcileError, CapturedAttemptCheckpoint,
    CheckpointHandoffFailure, CheckpointPublicationOutcome, CheckpointResultAbortToken,
    CheckpointResultStageOutcome, CompletionValidationFailure, DirectoryPreparedResultJournal,
    ExactCheckpointStore, FindingReplayCaptureStore, LocalAttemptWorker,
    LocalExecutorCapabilityService, LocalExecutorError, LocalExecutorSupervisor,
    PreparedAttemptCheckpoint, PreparedAttemptRecoveryOutcome, PreparedAttemptResult,
    PreparedAttemptWorkResult, PreparedCheckpointResult, PreparedResultJournalError,
    PreparedResultJournalNamespace, ProductionExactCheckpointRetirement, PublishedAttemptResult,
    QueuedAttempt, StagedAttemptResult, abort_checkpoint_result, abort_prepared_attempt_result,
    abort_published_attempt_result, abort_staged_attempt_result, journal_prepared_attempt_result,
    prepare_attempt_result, publish_prepared_attempt_result, publish_staged_checkpoint_result,
    reconcile_attempt_failure, reconcile_published_attempt_result,
    reconcile_published_checkpoint_result, recover_prepared_attempt_result,
    retire_production_exact_checkpoint_catalog, retry_pending_attempt_result,
    retry_pending_checkpoint_result, stage_prepared_attempt_result,
    stage_prepared_attempt_result_journal, stage_prepared_checkpoint_result,
};
use crucible_campaign::{
    AttemptExecutionScope, CampaignExecutorStore, CampaignRepositoryGcExclusionGuard,
    CancelAttemptExecutionRequest, CancelAttemptExecutionResponse,
    CheckpointAttemptExecutionRequest, CheckpointAttemptExecutionResponse, ExactCheckpointId,
    ExecutorCapabilityService, ExecutorCapacityReport, ExecutorControlService, ExecutorDescription,
    ExecutorRejection, ExecutorResumeService, ExecutorService, ExecutorStatusService,
    GetAttemptExecutionRequest, GetAttemptExecutionResponse, ResumeAttemptExecutionRequest,
    ResumeAttemptExecutionResponse, SubmitAttemptRequest, SubmitAttemptResponse,
    WatchExecutorCapacityRequest,
};

mod checkpoint_reconcile;
mod completion;
mod diagnostics;
mod drain;
mod promotion;
mod publish_reconcile;
mod report;
mod shared;
mod worker_loop;

use checkpoint_reconcile::*;
pub use completion::LocalExecutorPoolCompletion;
use completion::{PoolCompletionState, PoolStopOrDrain, WorkerCompletion};
use diagnostics::{record_phase, record_queued_phase, record_retained_publication};
pub use drain::{
    DEFAULT_EXECUTOR_DRAIN_CHECKPOINT_TIMEOUT, ExecutorDrainPolicy, LocalExecutorDrainReport,
};
use promotion::{DisabledCheckpointPromotionWorker, PromotionQueue, promotion_worker_loop};
pub(crate) use promotion::{LocalCheckpointPromotionWorker, ProductionCheckpointPromotionWorker};
pub use promotion::{MAX_LOCAL_CHECKPOINT_PROMOTION_QUEUE, MAX_LOCAL_CHECKPOINT_PROMOTION_WORKERS};
use publish_reconcile::*;
use report::BoundedPromotionFailureDetail;
pub use report::{
    LocalExecutorPoolConfigError, LocalExecutorPoolReport, LocalExecutorPoolServiceError,
    LocalExecutorPoolShutdownError, LocalExecutorPromotionFailure,
    LocalExecutorPromotionFailureReport, LocalExecutorPromotionPhase,
};
use shared::*;
pub(crate) use worker_loop::reconcile_stable_prepared_result_journals;
use worker_loop::*;

/// Maximum execution threads accepted by one local executor pool.
pub const MAX_LOCAL_EXECUTOR_WORKERS: usize = 256;
const WORKER_RETRY_INTERVAL: Duration = Duration::from_millis(10);
const WORKER_RETRY_MAX_INTERVAL: Duration = Duration::from_millis(500);
const WORKER_RETRY_CANCEL_POLL: Duration = Duration::from_millis(25);
const WORKER_RETRY_MAX_ATTEMPTS: u32 = 16;
pub(crate) const WORKER_SHUTDOWN_WAIT: Duration = Duration::from_secs(30);
const POOL_RUNNING: u8 = 0;
const POOL_SHUTTING_DOWN: u8 = 1;
const POOL_POISONED: u8 = 2;
const POOL_DRAINING: u8 = 3;

/// Bounded exponential backoff for transient executor-pool reconciliation retries.
///
/// Caps both the per-attempt sleep duration and total retry count so persistent
/// storage or ledger faults fail closed instead of pinning worker threads
/// indefinitely.
pub(super) struct RetryBackoff {
    attempts: u32,
    max_attempts: u32,
    initial_delay: Duration,
    next_delay: Duration,
    max_delay: Duration,
}

impl RetryBackoff {
    pub(super) const fn new() -> Self {
        Self::with_limits(
            WORKER_RETRY_MAX_ATTEMPTS,
            WORKER_RETRY_INTERVAL,
            WORKER_RETRY_MAX_INTERVAL,
        )
    }

    pub(super) const fn with_limits(
        max_attempts: u32,
        initial_delay: Duration,
        max_delay: Duration,
    ) -> Self {
        Self {
            attempts: 0,
            max_attempts,
            initial_delay,
            next_delay: initial_delay,
            max_delay,
        }
    }

    pub(super) fn next_delay(&mut self) -> Option<Duration> {
        if self.attempts >= self.max_attempts {
            return None;
        }
        let delay = self.next_delay;
        self.attempts += 1;
        self.next_delay = self.next_delay.saturating_mul(2).min(self.max_delay);
        Some(delay)
    }

    /// Sleeps for the next backoff interval, returning `false` when the retry
    /// budget has been exhausted.
    pub(super) fn sleep_or_exhaust(&mut self) -> bool {
        match self.next_delay() {
            Some(delay) => {
                thread::sleep(delay);
                true
            }
            None => false,
        }
    }

    /// Sleeps for the next backoff interval while polling `cancellation` at
    /// short intervals, returning `false` when the retry budget is exhausted.
    pub(super) fn sleep_or_exhaust_cancellable(
        &mut self,
        cancellation: &crate::ExecutionCancellation,
    ) -> bool {
        let Some(mut remaining) = self.next_delay() else {
            return false;
        };
        while !remaining.is_zero() {
            if cancellation.is_canceled() {
                return true;
            }
            let step = remaining.min(WORKER_RETRY_CANCEL_POLL);
            thread::sleep(step);
            remaining = remaining.saturating_sub(step);
        }
        true
    }

    pub(super) const fn reset(&mut self) {
        self.attempts = 0;
        self.next_delay = self.initial_delay;
    }
}

/// Durable prepared-result location used by production semantic workers.
#[derive(Clone, Debug)]
pub(crate) struct PreparedResultJournalConfig {
    namespace: PreparedResultJournalNamespace,
    maximum_payload_bytes: usize,
}

impl PreparedResultJournalConfig {
    pub(crate) fn new(
        namespace: PreparedResultJournalNamespace,
        maximum_payload_bytes: usize,
    ) -> Self {
        Self {
            namespace,
            maximum_payload_bytes,
        }
    }
}

/// Receives exact roots only after the durable supervisor state is paused.
///
/// Implementations must provide bounded backpressure. Returning an error
/// poisons the pool because an exact checkpoint would otherwise become
/// invisible to its operational retention owner.
pub(crate) trait PausedCheckpointObserver: Send + Sync {
    fn checkpoint_paused(&self, checkpoint: ExactCheckpointId) -> Result<(), ()>;

    fn checkpoint_promoted(
        &self,
        _source: ExactCheckpointId,
        promoted: ExactCheckpointId,
    ) -> Result<(), ()> {
        self.checkpoint_paused(promoted)
    }
}

/// Cloneable checked component service backed by one fixed worker pool.
pub struct LocalExecutorPoolService<L, V> {
    shared: Arc<SharedExecutor<L, V>>,
}

/// Bounded process-owned executor activity captured under the actor mutex.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LocalExecutorOperationalSnapshot {
    pub(crate) revision: u64,
    pub(crate) daemon_epoch: crucible_campaign::DaemonEpoch,
    pub(crate) activities: Vec<LocalExecutionActivity>,
}

impl<L, V> Clone for LocalExecutorPoolService<L, V> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<L, V> LocalExecutorPoolService<L, V>
where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator + Send + Sync,
{
    /// Durably requests cancellation of one exact local execution.
    ///
    /// Capacity remains charged while its worker is physically in flight. The
    /// worker thread performs the matching exit acknowledgement.
    ///
    /// # Errors
    ///
    /// Returns an error when the pool is poisoned, the supervisor lock is
    /// unavailable, or durable cancellation fails.
    pub fn cancel_execution(
        &self,
        key: AttemptExecutionKey,
        execution: crucible_campaign::ExecutionId,
    ) -> Result<crate::CancellationOutcome, LocalExecutorPoolServiceError<L::Error>> {
        let mut executor = self.shared.lock_executor()?;
        executor
            .supervisor_mut()
            .cancel_execution(key, execution)
            .map_err(LocalExecutorPoolServiceError::Supervisor)
    }

    /// Returns a fixed-size operational report without repository traversal.
    ///
    /// # Errors
    ///
    /// Returns an error when supervisor ownership is poisoned.
    pub fn report(
        &self,
    ) -> Result<LocalExecutorPoolReport, LocalExecutorPoolServiceError<L::Error>> {
        let executor = self.shared.lock_executor_read_only()?;
        Ok(self.shared.report(executor.supervisor()))
    }

    /// Copies process-owned execution activity under one short actor lock.
    pub(crate) fn operational_snapshot(
        &self,
    ) -> Result<LocalExecutorOperationalSnapshot, LocalExecutorPoolServiceError<L::Error>> {
        self.shared.require_running()?;
        let executor = self.shared.lock_executor_read_only()?;
        let revision = self.shared.ownership_revision.load(Ordering::Acquire);
        if revision == u64::MAX {
            return Err(LocalExecutorPoolServiceError::ObservationRevisionExhausted);
        }
        let supervisor = executor.supervisor();
        Ok(LocalExecutorOperationalSnapshot {
            revision,
            daemon_epoch: supervisor.daemon_epoch(),
            activities: supervisor.operational_activity_snapshot(),
        })
    }
}

impl<L, V> ExecutorService for LocalExecutorPoolService<L, V>
where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator + Send + Sync,
{
    type Error = LocalExecutorPoolServiceError<L::Error>;

    fn submit_attempt(
        &mut self,
        request: &SubmitAttemptRequest,
    ) -> Result<SubmitAttemptResponse, Self::Error> {
        self.shared.require_running()?;
        let preflight = {
            let mut executor = self.shared.lock_executor()?;
            executor
                .supervisor_mut()
                .preflight_submit(request)
                .map_err(LocalExecutorPoolServiceError::Supervisor)?
        };
        if let crate::executor_supervisor::SubmitPreflight::Resolved(response) = preflight {
            return Ok(response);
        }

        let validation = match catch_unwind(AssertUnwindSafe(|| {
            crate::executor_supervisor::ValidatedSubmitAdmission::validate(
                self.shared.validator.as_ref(),
                request,
            )
        })) {
            Ok(validation) => validation,
            Err(_) => {
                self.shared.poison();
                return Err(LocalExecutorPoolServiceError::WorkerPanicked);
            }
        };
        self.shared.require_running()?;
        let mut executor = self.shared.lock_executor()?;
        let response = executor
            .supervisor_mut()
            .submit_after_validation(request, validation)
            .map_err(LocalExecutorPoolServiceError::Supervisor)?;
        if executor.supervisor().queued_count() != 0 {
            self.shared.ready.notify_one();
        }
        Ok(response)
    }
}

impl<L, V> ExecutorCapabilityService for LocalExecutorPoolService<L, V>
where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator + Send + Sync,
{
    fn describe_executor(&mut self) -> Result<ExecutorDescription, Self::Error> {
        self.shared.require_running()?;
        self.shared
            .lock_executor_read_only()?
            .describe_executor()
            .map_err(LocalExecutorPoolServiceError::Supervisor)
    }

    fn watch_capacity(
        &mut self,
        request: &WatchExecutorCapacityRequest,
    ) -> Result<ExecutorCapacityReport, Self::Error> {
        self.shared.require_running()?;
        self.shared
            .lock_executor()?
            .watch_capacity(request)
            .map_err(LocalExecutorPoolServiceError::Supervisor)
    }
}

impl<L, V> ExecutorStatusService for LocalExecutorPoolService<L, V>
where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator + Send + Sync,
{
    fn get_attempt_execution(
        &mut self,
        request: &GetAttemptExecutionRequest,
    ) -> Result<GetAttemptExecutionResponse, Self::Error> {
        self.shared.require_readable()?;
        self.shared
            .lock_executor_read_only()?
            .get_attempt_execution(request)
            .map_err(LocalExecutorPoolServiceError::Supervisor)
    }
}

impl<L, V> ExecutorControlService for LocalExecutorPoolService<L, V>
where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator + Send + Sync,
{
    fn checkpoint_attempt_execution(
        &mut self,
        request: &CheckpointAttemptExecutionRequest,
    ) -> Result<CheckpointAttemptExecutionResponse, Self::Error> {
        self.shared.require_running()?;
        self.shared
            .lock_executor()?
            .checkpoint_attempt_execution(request)
            .map_err(LocalExecutorPoolServiceError::Supervisor)
    }

    fn cancel_attempt_execution(
        &mut self,
        request: &CancelAttemptExecutionRequest,
    ) -> Result<CancelAttemptExecutionResponse, Self::Error> {
        self.shared.require_running()?;
        self.shared
            .lock_executor()?
            .cancel_attempt_execution(request)
            .map_err(LocalExecutorPoolServiceError::Supervisor)
    }
}

impl<L, V> ExecutorResumeService for LocalExecutorPoolService<L, V>
where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator + Send + Sync,
{
    fn resume_attempt_execution(
        &mut self,
        request: &ResumeAttemptExecutionRequest,
    ) -> Result<ResumeAttemptExecutionResponse, Self::Error> {
        self.shared.require_running()?;
        let assignment = request
            .assignment_request()
            .map_err(LocalExecutorError::from)
            .map_err(LocalExecutorPoolServiceError::Supervisor)?;
        let validation = match catch_unwind(AssertUnwindSafe(|| {
            self.shared
                .validator
                .validate(&assignment)
                .and_then(|()| self.shared.validator.validate_execution_scope(&assignment))
        })) {
            Ok(validation) => validation,
            Err(_) => {
                self.shared.poison();
                return Err(LocalExecutorPoolServiceError::WorkerPanicked);
            }
        };
        self.shared.require_running()?;
        let mut executor = self.shared.lock_executor()?;
        let response = executor
            .supervisor_mut()
            .resume_after_validation(request, validation)
            .map_err(LocalExecutorPoolServiceError::Supervisor)?;
        if executor.supervisor().queued_count() != 0 {
            self.shared.ready.notify_one();
        }
        Ok(response)
    }
}

/// Fixed owner of local execution threads and their shared supervisor actor.
pub struct LocalExecutorWorkerPool<L, V> {
    service: LocalExecutorPoolService<L, V>,
    workers: Vec<JoinHandle<()>>,
}

impl<L, V> LocalExecutorWorkerPool<L, V>
where
    L: AssignmentLedger + Send + 'static,
    V: AttemptAdmissionValidator + Send + Sync + 'static,
{
    /// Starts one fixed thread for every supplied worker implementation.
    ///
    /// The worker count is additionally bounded by the supervisor's configured
    /// execution-slot capacity. Exact captures are prepared and published
    /// through `checkpoints` after their worker session has reaped QEMU. No
    /// thread is created after the constructor returns.
    ///
    /// # Errors
    ///
    /// Returns an error for zero workers, more than 256 workers, more workers
    /// than execution slots, or an operating-system thread-spawn failure.
    pub fn start<W>(
        executor: LocalExecutorCapabilityService<L, V>,
        store: CampaignExecutorStore,
        checkpoints: Arc<ExactCheckpointStore>,
        workers: Vec<W>,
    ) -> Result<Self, LocalExecutorPoolConfigError>
    where
        W: LocalAttemptWorker + Send + 'static,
    {
        Self::start_inner(
            executor,
            store,
            checkpoints,
            workers,
            Vec::<DisabledCheckpointPromotionWorker>::new(),
            None,
            None,
        )
    }

    /// Starts fixed semantic workers with one durable paused-root owner.
    pub(crate) fn start_with_checkpoint_observer<W>(
        executor: LocalExecutorCapabilityService<L, V>,
        store: CampaignExecutorStore,
        checkpoints: Arc<ExactCheckpointStore>,
        workers: Vec<W>,
        checkpoint_observer: Arc<dyn PausedCheckpointObserver>,
        prepared_results: Option<PreparedResultJournalConfig>,
    ) -> Result<Self, LocalExecutorPoolConfigError>
    where
        W: LocalAttemptWorker + Send + 'static,
    {
        Self::start_inner(
            executor,
            store,
            checkpoints,
            workers,
            Vec::<DisabledCheckpointPromotionWorker>::new(),
            Some(checkpoint_observer),
            prepared_results,
        )
    }

    /// Starts fixed semantic and promotion workers with one paused-root owner.
    pub(crate) fn start_with_checkpoint_promotions_and_observer<W, P>(
        executor: LocalExecutorCapabilityService<L, V>,
        store: CampaignExecutorStore,
        checkpoints: Arc<ExactCheckpointStore>,
        workers: Vec<W>,
        promotion_workers: Vec<P>,
        checkpoint_observer: Arc<dyn PausedCheckpointObserver>,
        prepared_results: Option<PreparedResultJournalConfig>,
    ) -> Result<Self, LocalExecutorPoolConfigError>
    where
        W: LocalAttemptWorker + Send + 'static,
        P: LocalCheckpointPromotionWorker + Send + 'static,
    {
        if promotion_workers.is_empty() {
            return Err(LocalExecutorPoolConfigError::ZeroPromotionWorkers);
        }
        Self::start_inner(
            executor,
            store,
            checkpoints,
            workers,
            promotion_workers,
            Some(checkpoint_observer),
            prepared_results,
        )
    }

    fn start_inner<W, P>(
        executor: LocalExecutorCapabilityService<L, V>,
        store: CampaignExecutorStore,
        checkpoints: Arc<ExactCheckpointStore>,
        workers: Vec<W>,
        promotion_workers: Vec<P>,
        checkpoint_observer: Option<Arc<dyn PausedCheckpointObserver>>,
        prepared_results: Option<PreparedResultJournalConfig>,
    ) -> Result<Self, LocalExecutorPoolConfigError>
    where
        W: LocalAttemptWorker + Send + 'static,
        P: LocalCheckpointPromotionWorker + Send + 'static,
    {
        let worker_count = workers.len();
        if worker_count == 0 {
            return Err(LocalExecutorPoolConfigError::ZeroWorkers);
        }
        if worker_count > MAX_LOCAL_EXECUTOR_WORKERS {
            return Err(LocalExecutorPoolConfigError::TooManyWorkers);
        }
        let maximum_slots = usize::try_from(
            executor
                .supervisor()
                .capacity()
                .maximum_concurrent_executions(),
        )
        .map_err(|_| LocalExecutorPoolConfigError::WorkerCountExceedsSlots)?;
        if worker_count > maximum_slots {
            return Err(LocalExecutorPoolConfigError::WorkerCountExceedsSlots);
        }

        let promotion_worker_count = promotion_workers.len();
        if promotion_worker_count > MAX_LOCAL_CHECKPOINT_PROMOTION_WORKERS {
            return Err(LocalExecutorPoolConfigError::TooManyPromotionWorkers);
        }
        if promotion_worker_count > maximum_slots {
            return Err(LocalExecutorPoolConfigError::PromotionWorkerCountExceedsSlots);
        }

        let mut restart_work = Vec::new();
        let mut restart_overflow = false;
        if promotion_worker_count != 0 {
            executor
                .supervisor()
                .visit_checkpoint_promotion_restart_work(&mut |work| {
                    if restart_work.len() < MAX_LOCAL_CHECKPOINT_PROMOTION_QUEUE {
                        restart_work.push(work);
                    } else {
                        restart_overflow = true;
                    }
                })
                .map_err(|_| LocalExecutorPoolConfigError::PromotionRestartInventory)?;
            if restart_overflow {
                return Err(LocalExecutorPoolConfigError::TooManyPromotionRestarts);
            }
        }

        let shared = Arc::new(SharedExecutor::new(
            executor,
            checkpoints,
            worker_count,
            promotion_worker_count,
            restart_work,
            checkpoint_observer,
            prepared_results,
        ));
        let total_workers = worker_count
            .checked_add(promotion_worker_count)
            .ok_or(LocalExecutorPoolConfigError::TooManyPromotionWorkers)?;
        let mut joins: Vec<JoinHandle<()>> = Vec::with_capacity(total_workers);
        for (slot, worker) in workers.into_iter().enumerate() {
            let worker_shared = Arc::clone(&shared);
            let worker_store = store.clone();
            let join = match thread::Builder::new()
                .name(format!("crucible-executor-{slot}"))
                .stack_size(16 * 1024 * 1024)
                .spawn(move || {
                    let _completion = WorkerCompletion::new(&worker_shared.completion);
                    worker_loop(worker_shared, worker_store, worker);
                }) {
                Ok(join) => join,
                Err(source) => {
                    shared.request_shutdown();
                    // Already-started workers own their exact state. A spawn
                    // failure must not wait forever on their reconciliation.
                    drop(joins);
                    return Err(LocalExecutorPoolConfigError::Spawn { source });
                }
            };
            joins.push(join);
        }
        for (slot, worker) in promotion_workers.into_iter().enumerate() {
            let worker_shared = Arc::clone(&shared);
            let join = match thread::Builder::new()
                .name(format!("crucible-checkpoint-promotion-{slot}"))
                .stack_size(16 * 1024 * 1024)
                .spawn(move || {
                    let _completion = WorkerCompletion::new(&worker_shared.completion);
                    promotion_worker_loop(worker_shared, worker);
                }) {
                Ok(join) => join,
                Err(source) => {
                    shared.request_shutdown();
                    drop(joins);
                    return Err(LocalExecutorPoolConfigError::Spawn { source });
                }
            };
            joins.push(join);
        }

        Ok(Self {
            service: LocalExecutorPoolService { shared },
            workers: joins,
        })
    }

    /// Returns a cloneable direct/RPC-compatible executor component service.
    #[must_use]
    pub fn service(&self) -> LocalExecutorPoolService<L, V> {
        self.service.clone()
    }

    /// Returns a cloneable sticky shutdown authority for this pool incarnation.
    #[must_use]
    pub fn shutdown_handle(&self) -> LocalExecutorPoolShutdown<L, V> {
        LocalExecutorPoolShutdown {
            shared: Arc::clone(&self.service.shared),
        }
    }

    /// Returns a cloneable signal that completes after every worker exits.
    #[must_use]
    pub fn completion_handle(&self) -> LocalExecutorPoolCompletion {
        LocalExecutorPoolCompletion {
            state: Arc::clone(&self.service.shared.completion),
        }
    }

    /// Signals all active executions and prevents new assignment admission.
    pub fn request_shutdown(&self) {
        self.service.shared.request_shutdown();
    }

    /// Installs or clears an operational wake hook invoked after attempt completion.
    #[cfg(test)]
    pub(crate) fn set_attempt_completion_wake(&self, wake: Option<Arc<dyn Fn() + Send + Sync>>) {
        self.service.shared.set_attempt_completion_wake(wake);
    }

    pub(crate) fn is_draining(&self) -> bool {
        self.service.shared.state.load(Ordering::Acquire) == POOL_DRAINING
    }

    pub(crate) fn is_stopping_or_poisoned(&self) -> bool {
        matches!(
            self.service.shared.state.load(Ordering::Acquire),
            POOL_SHUTTING_DOWN | POOL_POISONED
        )
    }

    /// Requests shutdown and waits up to thirty seconds for worker cleanup.
    ///
    /// A conforming execution model observes cancellation during every bounded
    /// operational quantum. Unfinished workers retain their supervisor, store,
    /// and exact reconciliation tokens after the wait expires. No reservation
    /// is released merely because the caller stopped waiting.
    ///
    /// # Errors
    ///
    /// Returns an error when a worker thread escaped the pool's panic boundary
    /// or a caught worker panic poisoned this executor incarnation. Returns
    /// [`LocalExecutorPoolShutdownError::CleanupPending`] when cleanup remains
    /// in flight or a worker has entered fail-closed quarantine.
    pub fn shutdown_and_join(
        self,
    ) -> Result<LocalExecutorPoolReport, LocalExecutorPoolShutdownError> {
        self.shutdown_and_join_with_timeout(WORKER_SHUTDOWN_WAIT)
    }

    pub(crate) fn shutdown_and_join_with_timeout(
        mut self,
        timeout: Duration,
    ) -> Result<LocalExecutorPoolReport, LocalExecutorPoolShutdownError> {
        self.request_shutdown();
        if !self.service.shared.completion.wait_for_cleanup(timeout) {
            return Err(LocalExecutorPoolShutdownError::CleanupPending);
        }
        let mut outer_panic = false;
        for worker in self.workers.drain(..) {
            if worker.join().is_err() {
                outer_panic = true;
            }
        }
        if outer_panic {
            return Err(LocalExecutorPoolShutdownError::ThreadPanicked);
        }
        let state = self.service.shared.state.load(Ordering::Acquire);
        if state == POOL_POISONED {
            return Err(LocalExecutorPoolShutdownError::WorkerPanicked);
        }
        let executor = self
            .service
            .shared
            .executor
            .lock()
            .map_err(|_| LocalExecutorPoolShutdownError::SupervisorPoisoned)?;
        Ok(self.service.shared.report(executor.supervisor()))
    }
}

/// Cloneable sticky shutdown authority for one local executor worker pool.
pub struct LocalExecutorPoolShutdown<L, V> {
    shared: Arc<SharedExecutor<L, V>>,
}

impl<L, V> Clone for LocalExecutorPoolShutdown<L, V> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<L, V> LocalExecutorPoolShutdown<L, V> {
    /// Signals every active execution and prevents new assignment admission.
    pub fn shutdown(&self) {
        self.shared.request_shutdown();
    }

    /// Installs or clears an operational wake hook invoked after attempt completion.
    pub(crate) fn set_attempt_completion_wake(&self, wake: Option<Arc<dyn Fn() + Send + Sync>>) {
        self.shared.set_attempt_completion_wake(wake);
    }

    /// Transitions the pool into graceful draining mode and requests checkpoints on active runs.
    ///
    /// New submissions and resumes are rejected immediately with
    /// [`LocalExecutorPoolServiceError::Draining`], while active in-flight runs
    /// receive durable `CheckpointRequested` transitions so they settle to
    /// `Paused(Raw)`.
    ///
    /// # Errors
    ///
    /// Returns [`LocalExecutorPoolShutdownError::SupervisorPoisoned`] when
    /// shared supervisor ownership is poisoned.
    pub fn begin_drain(&self) -> Result<usize, LocalExecutorPoolShutdownError>
    where
        L: AssignmentLedger,
        V: AttemptAdmissionValidator,
    {
        self.shared.begin_drain()
    }

    /// Returns whether this pool is actively draining in-flight runs to `Paused(Raw)`.
    #[must_use]
    pub fn is_draining(&self) -> bool {
        self.shared.state.load(Ordering::Acquire) == POOL_DRAINING
    }

    /// Returns whether this pool has entered a terminal lifecycle state.
    #[must_use]
    pub fn is_shutdown(&self) -> bool {
        matches!(
            self.shared.state.load(Ordering::Acquire),
            POOL_SHUTTING_DOWN | POOL_POISONED
        )
    }

    // crucible-lint: allow clippy-disallowed-method -- operational drain deadline never enters modeled simulation state.
    #[allow(clippy::disallowed_methods)]
    pub(crate) fn wait_until_stopping_or_drained(&self, checkpoint_timeout: Duration)
    where
        L: AssignmentLedger,
        V: AttemptAdmissionValidator,
    {
        loop {
            match self.shared.completion.wait_until_stopping_or_draining() {
                PoolStopOrDrain::Stopping => return,
                PoolStopOrDrain::Draining => {
                    let deadline = self
                        .shared
                        .completion
                        .drain_started_at()
                        .and_then(|started| started.checked_add(checkpoint_timeout));
                    loop {
                        if self.shared.completion.is_stopping_or_finished() {
                            return;
                        }
                        let active_in_flight = match self.shared.executor.lock() {
                            Ok(executor) => {
                                let supervisor = executor.supervisor();
                                supervisor
                                    .active_count()
                                    .saturating_sub(supervisor.queued_count())
                            }
                            Err(_) => return,
                        };
                        if active_in_flight == 0 {
                            return;
                        }
                        if deadline.is_some_and(|limit| Instant::now() >= limit) {
                            return;
                        }
                        let remaining = deadline
                            .and_then(|limit| limit.checked_duration_since(Instant::now()))
                            .unwrap_or(WORKER_RETRY_INTERVAL)
                            .min(WORKER_RETRY_INTERVAL);
                        self.shared.completion.wait_for_stopping_timeout(remaining);
                    }
                }
            }
        }
    }
}

impl<L, V> Drop for LocalExecutorWorkerPool<L, V> {
    fn drop(&mut self) {
        self.service.shared.request_shutdown();
        // Dropping a JoinHandle detaches without dropping the shared supervisor.
        // Each thread retains the Arc and exact reconciliation token until its
        // cancellation-aware worker exits.
        self.workers.clear();
    }
}

#[cfg(test)]
mod tests;
