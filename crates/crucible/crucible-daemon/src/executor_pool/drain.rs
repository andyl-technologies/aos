//! Graceful daemon draining that checkpoints active runs to `Paused(Raw)`.
//!
//! Entering draining mode stops admitting new submissions or resumes, prevents
//! idle workers from starting queued attempts, durably requests checkpoints on
//! every active in-flight run, waits up to [`ExecutorDrainPolicy::checkpoint_timeout`]
//! for active runs to settle and commit `Paused(Raw)`, demotes retained hot-fork
//! sources at published boundaries, and finally shuts down and joins workers.

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use crate::{AssignmentLedger, AttemptAdmissionValidator, CheckpointRequestOutcome};

use super::{
    LocalExecutorPoolReport, LocalExecutorPoolShutdownError, LocalExecutorWorkerPool,
    POOL_DRAINING, POOL_RUNNING, WORKER_RETRY_INTERVAL, WORKER_SHUTDOWN_WAIT,
};

/// Default budget to wait for active runs to checkpoint-drain to `Paused(Raw)`.
pub const DEFAULT_EXECUTOR_DRAIN_CHECKPOINT_TIMEOUT: Duration = Duration::from_secs(30);

/// Policy controlling graceful daemon draining before executor shutdown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecutorDrainPolicy {
    /// Maximum time to wait for active runs to finish checkpointing to `Paused(Raw)`.
    pub checkpoint_timeout: Duration,
    /// Whether to cancel straggler active runs if `checkpoint_timeout` expires.
    pub fallback_cancel_after_timeout: bool,
    /// Maximum time to wait for worker threads to join after shutdown is signaled.
    pub shutdown_timeout: Duration,
}

impl Default for ExecutorDrainPolicy {
    fn default() -> Self {
        Self {
            checkpoint_timeout: DEFAULT_EXECUTOR_DRAIN_CHECKPOINT_TIMEOUT,
            fallback_cancel_after_timeout: true,
            shutdown_timeout: WORKER_SHUTDOWN_WAIT,
        }
    }
}

impl ExecutorDrainPolicy {
    /// Creates a drain policy with an explicit checkpoint wait budget.
    #[must_use]
    pub const fn with_checkpoint_timeout(checkpoint_timeout: Duration) -> Self {
        Self {
            checkpoint_timeout,
            fallback_cancel_after_timeout: true,
            shutdown_timeout: WORKER_SHUTDOWN_WAIT,
        }
    }
}

/// Summary returned by [`LocalExecutorWorkerPool::drain_active_runs_to_paused_raw`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalExecutorDrainReport {
    /// Active in-flight runs signaled to checkpoint to `Paused(Raw)`.
    pub checkpoint_requested: usize,
    /// Whether every active in-flight run finished draining before `checkpoint_timeout`.
    pub drained_within_timeout: bool,
    /// Number of retained hot-fork source worlds demoted at published boundaries.
    pub hot_sources_demoted: usize,
    /// Final executor pool operational report captured after workers joined.
    pub pool_report: LocalExecutorPoolReport,
}

impl<L, V> LocalExecutorWorkerPool<L, V>
where
    L: AssignmentLedger + Send + 'static,
    V: AttemptAdmissionValidator + Send + Sync + 'static,
{
    /// Gracefully drains active runs to `Paused(Raw)` and joins worker threads.
    ///
    /// New submissions and resumes are rejected immediately, idle workers do
    /// not dequeue new attempts, and every active in-flight run receives a
    /// durable `CheckpointRequested` transition so it settles to `Paused(Raw)`.
    ///
    /// # Errors
    ///
    /// Returns [`LocalExecutorPoolShutdownError`] if the supervisor lock is
    /// poisoned, a worker panicked, or worker cleanup exceeded `policy.shutdown_timeout`.
    pub fn drain_active_runs_to_paused_raw(
        self,
        policy: ExecutorDrainPolicy,
    ) -> Result<LocalExecutorDrainReport, LocalExecutorPoolShutdownError> {
        self.drain_active_runs_to_paused_raw_with_hot_demotion(policy, || Ok::<usize, ()>(0))
    }

    /// Gracefully drains active runs to `Paused(Raw)` and demotes published hot-fork sources.
    ///
    /// `demote_hot_sources` runs once active in-flight runs have drained (or
    /// the checkpoint wait budget has elapsed), allowing a caller-owned
    /// `SharedManagedQemuHotForkSourceWorldPool` to demote idle sources
    /// at published boundaries before final pool shutdown.
    ///
    /// # Errors
    ///
    /// Returns [`LocalExecutorPoolShutdownError`] when supervisor locking,
    /// worker teardown, or worker panic isolation fails.
    // crucible-lint: allow clippy-disallowed-method -- operational drain deadline never enters modeled simulation state.
    #[allow(clippy::disallowed_methods)]
    pub fn drain_active_runs_to_paused_raw_with_hot_demotion<F, E>(
        self,
        policy: ExecutorDrainPolicy,
        demote_hot_sources: F,
    ) -> Result<LocalExecutorDrainReport, LocalExecutorPoolShutdownError>
    where
        F: FnOnce() -> Result<usize, E>,
    {
        let _ = self.service.shared.state.compare_exchange(
            POOL_RUNNING,
            POOL_DRAINING,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        self.service.shared.ready.notify_all();

        let checkpoint_requested = {
            let mut executor = self
                .service
                .shared
                .executor
                .lock()
                .map_err(|_| LocalExecutorPoolShutdownError::SupervisorPoisoned)?;
            self.service.shared.bump_ownership_revision();
            match executor
                .supervisor_mut()
                .request_checkpoint_for_all_active()
            {
                Ok(outcomes) => outcomes
                    .into_iter()
                    .filter(|(_, _, outcome)| {
                        matches!(
                            outcome,
                            CheckpointRequestOutcome::Requested
                                | CheckpointRequestOutcome::AlreadyRequested
                                | CheckpointRequestOutcome::Publishing { .. }
                        )
                    })
                    .count(),
                Err(_) => 0,
            }
        };

        let deadline = Instant::now().checked_add(policy.checkpoint_timeout);
        let mut drained_within_timeout = false;
        loop {
            let active_in_flight = {
                let executor = self
                    .service
                    .shared
                    .executor
                    .lock()
                    .map_err(|_| LocalExecutorPoolShutdownError::SupervisorPoisoned)?;
                let supervisor = executor.supervisor();
                // Wait until every active worker has finished publishing Paused(Raw)
                // (active_count minus queued_count equals workers currently in flight).
                supervisor
                    .active_count()
                    .saturating_sub(supervisor.queued_count())
            };
            if active_in_flight == 0 {
                drained_within_timeout = true;
                break;
            }
            if deadline.is_some_and(|limit| Instant::now() >= limit) {
                break;
            }
            let remaining = deadline
                .and_then(|limit| limit.checked_duration_since(Instant::now()))
                .unwrap_or(WORKER_RETRY_INTERVAL)
                .min(WORKER_RETRY_INTERVAL);
            std::thread::sleep(remaining);
        }

        let hot_sources_demoted = demote_hot_sources().unwrap_or(0);

        if !drained_within_timeout && !policy.fallback_cancel_after_timeout {
            return Err(LocalExecutorPoolShutdownError::CleanupPending);
        }

        let pool_report = self.shutdown_and_join_with_timeout(policy.shutdown_timeout)?;
        Ok(LocalExecutorDrainReport {
            checkpoint_requested,
            drained_within_timeout,
            hot_sources_demoted,
            pool_report,
        })
    }
}
