//! Error, report, and promotion-failure types for the local executor pool.

use super::*;

/// Invalid fixed worker-pool construction.
#[derive(Debug, thiserror::Error)]
pub enum LocalExecutorPoolConfigError {
    /// No execution can make progress without a worker.
    #[error("local executor worker count must be nonzero")]
    ZeroWorkers,
    /// The fixed process-wide safety bound was exceeded.
    #[error("local executor worker count exceeds 256")]
    TooManyWorkers,
    /// More workers were supplied than the supervisor can admit.
    #[error("local executor worker count exceeds configured execution slots")]
    WorkerCountExceedsSlots,
    /// An explicit promotion-enabled pool supplied no promotion worker.
    #[error("local executor checkpoint-promotion worker count is zero")]
    ZeroPromotionWorkers,
    /// The fixed process-wide promotion-thread safety bound was exceeded.
    #[error("local executor checkpoint-promotion worker count exceeds 256")]
    TooManyPromotionWorkers,
    /// More promotion workers were supplied than execution slots.
    #[error("local executor checkpoint-promotion worker count exceeds configured execution slots")]
    PromotionWorkerCountExceedsSlots,
    /// Durable attempt-state enumeration failed during promotion startup.
    #[error("local executor checkpoint-promotion restart inventory is unavailable")]
    PromotionRestartInventory,
    /// Compact durable restart work exceeded the fixed process-local queue bound.
    #[error("local executor checkpoint-promotion restart inventory exceeds 65536 items")]
    TooManyPromotionRestarts,
    /// Durable attempt-state enumeration failed during prepared-result cleanup.
    #[error("local executor prepared-result restart inventory is unavailable")]
    PreparedResultRestartInventory,
    /// A stable prepared-result journal could not be authenticated or removed.
    #[error("local executor stable prepared-result cleanup failed")]
    PreparedResultCleanup {
        /// Exact durable journal failure.
        #[source]
        source: PreparedResultJournalError,
    },
    /// A completed ledger result does not match its prepared-result journal.
    #[error("local executor completed result differs from its prepared-result journal")]
    PreparedResultCompletionMismatch,
    /// A completed immutable closure could not be authenticated before journal removal.
    #[error(
        "local executor completed result is unavailable or incompatible during journal cleanup"
    )]
    PreparedResultCompletionValidation {
        /// Stable repository-backed validation reason.
        reason: CompletionValidationFailure,
    },
    /// The operating system refused to create one fixed worker.
    #[error("local executor worker thread could not be created")]
    Spawn {
        /// Operating-system thread creation failure.
        source: io::Error,
    },
}

/// Checked component-service failure from a local worker pool.
#[derive(Debug, thiserror::Error)]
pub enum LocalExecutorPoolServiceError<E> {
    /// The pool is gracefully draining active runs to `Paused(Raw)` before shutdown.
    #[error("local executor worker pool is draining")]
    Draining,
    /// The pool has begun terminal shutdown.
    #[error("local executor worker pool is shutting down")]
    ShuttingDown,
    /// A worker invariant panic poisoned this executor incarnation.
    #[error("local executor worker panicked")]
    WorkerPanicked,
    /// Shared supervisor ownership was poisoned.
    #[error("local executor supervisor lock was poisoned")]
    SupervisorPoisoned,
    /// The monotone status-observation revision can no longer advance.
    #[error("local executor status observation revision is exhausted")]
    ObservationRevisionExhausted,
    /// The sole-writer supervisor rejected or could not persist the operation.
    #[error("local executor supervisor operation failed")]
    Supervisor(LocalExecutorError<E>),
}

/// Terminal failure while joining a fixed worker pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LocalExecutorPoolShutdownError {
    /// Workers retain unresolved resources after the bounded cleanup wait.
    #[error(
        "local executor cleanup is pending; worker resources and endpoint ownership remain retained"
    )]
    CleanupPending,
    /// A worker panicked outside the pool's guarded model call.
    #[error("local executor worker thread panicked")]
    ThreadPanicked,
    /// A caught model/worker panic poisoned the executor incarnation.
    #[error("local executor worker panicked")]
    WorkerPanicked,
    /// Shared supervisor ownership was poisoned.
    #[error("local executor supervisor lock was poisoned")]
    SupervisorPoisoned,
}

/// Bounded operational counters for one local executor pool incarnation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalExecutorPoolReport {
    pub(super) workers: usize,
    pub(super) promotion_workers: usize,
    pub(super) active: usize,
    pub(super) queued: usize,
    pub(super) promotions_active: usize,
    pub(super) promotions_queued: usize,
    pub(super) executions: u64,
    pub(super) retry_requeues: u64,
    pub(super) publication_retries: u64,
    pub(super) reconciled: u64,
    pub(super) discarded: u64,
    pub(super) checkpoints_paused: u64,
    pub(super) checkpoints_discarded: u64,
    pub(super) promotion_retries: u64,
    pub(super) promotions_reconciled: u64,
    pub(super) promotions_discarded: u64,
    pub(super) promotion_failures: u64,
    pub(super) promotion_failure_phases: LocalExecutorPromotionFailureReport,
    pub(super) last_promotion_activity: Option<(AttemptExecutionKey, LocalExecutorPromotionPhase)>,
    pub(super) last_promotion_failure: Option<LocalExecutorPromotionFailure>,
    pub(super) terminal_stops: u64,
    pub(super) worker_panics: u64,
}

const MAX_PROMOTION_FAILURE_DETAIL_BYTES: usize = 1024;

/// Processing phase of one checkpoint promotion in this pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalExecutorPromotionPhase {
    /// The durable ledger state could not be checked before preparation.
    Preflight,
    /// Repository resolution or replay preparation failed.
    Preparation,
    /// The prepared replacement could not be staged in the ledger.
    Stage,
    /// Immutable replacement publication failed and staging was reverted.
    Publication,
    /// The published replacement could not be reconciled in the ledger.
    Reconcile,
    /// A recovered staged replacement could not return to its raw pause.
    Revert,
}

/// Bounded diagnostic for the last failed promotion, retained through shutdown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalExecutorPromotionFailure {
    pub(super) key: AttemptExecutionKey,
    pub(super) phase: LocalExecutorPromotionPhase,
    pub(super) detail: BoundedPromotionFailureDetail,
}

impl LocalExecutorPromotionFailure {
    /// Returns the exact lineage, attempt, and scope of the failed work.
    #[must_use]
    pub const fn key(self) -> AttemptExecutionKey {
        self.key
    }

    /// Returns the processing phase that rejected the work.
    #[must_use]
    pub const fn phase(self) -> LocalExecutorPromotionPhase {
        self.phase
    }

    /// Returns a bounded Debug rendering of the typed failure.
    #[must_use]
    pub fn detail(&self) -> &str {
        self.detail.as_str()
    }

    /// Returns whether the failure rendering exceeded its fixed byte limit.
    #[must_use]
    pub const fn detail_truncated(self) -> bool {
        self.detail.truncated
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct BoundedPromotionFailureDetail {
    bytes: [u8; MAX_PROMOTION_FAILURE_DETAIL_BYTES],
    len: usize,
    truncated: bool,
}

impl BoundedPromotionFailureDetail {
    pub(super) fn new() -> Self {
        Self {
            bytes: [0; MAX_PROMOTION_FAILURE_DETAIL_BYTES],
            len: 0,
            truncated: false,
        }
    }

    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.bytes[..self.len]).unwrap_or("<invalid promotion detail>")
    }
}

impl Write for BoundedPromotionFailureDetail {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        for character in value.chars() {
            let mut encoded = [0; 4];
            let bytes = character.encode_utf8(&mut encoded).as_bytes();
            if self.len + bytes.len() > self.bytes.len() {
                self.truncated = true;
                break;
            }
            self.bytes[self.len..self.len + bytes.len()].copy_from_slice(bytes);
            self.len += bytes.len();
        }
        Ok(())
    }
}

/// Terminal checkpoint-promotion failures grouped by the phase that rejected work.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LocalExecutorPromotionFailureReport {
    pub(super) preparation_terminal: u64,
    pub(super) publication_terminal_reverted: u64,
}

impl LocalExecutorPromotionFailureReport {
    /// Returns raw or recovered promotion preparations rejected as terminal.
    #[must_use]
    pub const fn preparation_terminal(self) -> u64 {
        self.preparation_terminal
    }

    /// Returns stable publication failures whose staged ledger state was reverted.
    #[must_use]
    pub const fn publication_terminal_reverted(self) -> u64 {
        self.publication_terminal_reverted
    }
}

impl LocalExecutorPoolReport {
    /// Returns the fixed number of worker threads created at startup.
    #[must_use]
    pub const fn workers(self) -> usize {
        self.workers
    }

    /// Returns the fixed number of checkpoint-promotion threads.
    #[must_use]
    pub const fn promotion_workers(self) -> usize {
        self.promotion_workers
    }

    /// Returns exact currently charged supervisor reservations.
    #[must_use]
    pub const fn active(self) -> usize {
        self.active
    }

    /// Returns accepted executions not yet taken by a worker.
    #[must_use]
    pub const fn queued(self) -> usize {
        self.queued
    }

    /// Returns replay-oracle comparisons currently owned by promotion workers.
    #[must_use]
    pub const fn promotions_active(self) -> usize {
        self.promotions_active
    }

    /// Returns compact raw/staged promotion phases awaiting a fixed worker.
    #[must_use]
    pub const fn promotions_queued(self) -> usize {
        self.promotions_queued
    }

    /// Returns worker executions begun by this pool incarnation.
    #[must_use]
    pub const fn executions(self) -> u64 {
        self.executions
    }

    /// Returns retryable worker failures requeued without capacity growth.
    #[must_use]
    pub const fn retry_requeues(self) -> u64 {
        self.retry_requeues
    }

    /// Returns storage or ledger phase retries that did not rerun the guest.
    #[must_use]
    pub const fn publication_retries(self) -> u64 {
        self.publication_retries
    }

    /// Returns published candidates reconciled as durable completions.
    #[must_use]
    pub const fn reconciled(self) -> u64 {
        self.reconciled
    }

    /// Returns candidates discarded because cancellation or staleness won.
    #[must_use]
    pub const fn discarded(self) -> u64 {
        self.discarded
    }

    /// Returns exact checkpoints reconciled as durable paused executions.
    #[must_use]
    pub const fn checkpoints_paused(self) -> u64 {
        self.checkpoints_paused
    }

    /// Returns captured checkpoints discarded because another outcome won.
    #[must_use]
    pub const fn checkpoints_discarded(self) -> u64 {
        self.checkpoints_discarded
    }

    /// Returns transient promotion phase retries that did not rerun an attempt.
    #[must_use]
    pub const fn promotion_retries(self) -> u64 {
        self.promotion_retries
    }

    /// Returns promoted paused roots committed by fixed promotion workers.
    #[must_use]
    pub const fn promotions_reconciled(self) -> u64 {
        self.promotions_reconciled
    }

    /// Returns stale or deliberately reverted promotion phases.
    #[must_use]
    pub const fn promotions_discarded(self) -> u64 {
        self.promotions_discarded
    }

    /// Returns stable promotion preparation, publication, or ledger failures.
    #[must_use]
    pub const fn promotion_failures(self) -> u64 {
        self.promotion_failures
    }

    /// Returns terminal promotion failures grouped by their exact processing phase.
    #[must_use]
    pub const fn promotion_failure_phases(self) -> LocalExecutorPromotionFailureReport {
        self.promotion_failure_phases
    }

    /// Returns the last failed promotion's phase, exact key, and bounded cause.
    #[must_use]
    pub const fn last_promotion_failure(self) -> Option<LocalExecutorPromotionFailure> {
        self.last_promotion_failure
    }

    /// Returns the last phase entered by a promotion worker, even after cancellation.
    #[must_use]
    pub const fn last_promotion_activity(
        self,
    ) -> Option<(AttemptExecutionKey, LocalExecutorPromotionPhase)> {
        self.last_promotion_activity
    }

    /// Returns canceled or terminal worker results durably stopped.
    #[must_use]
    pub const fn terminal_stops(self) -> u64 {
        self.terminal_stops
    }

    /// Returns caught worker invariant panics.
    #[must_use]
    pub const fn worker_panics(self) -> u64 {
        self.worker_panics
    }
}
