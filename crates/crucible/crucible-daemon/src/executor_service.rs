//! Coupled ownership for one bounded local executor service.
//!
//! The executor listener and semantic worker pool have different concurrency
//! domains but one daemon lifecycle. This module binds those owners so listener
//! termination cancels modeled work and waits for bounded cleanup, while
//! terminal pool state closes the listener. Unfinished workers retain endpoint
//! ownership along with their exact resources. The execution-model and QEMU
//! factory remain constructor inputs owned by [`LocalExecutorWorkerPool`].

use std::io;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::campaign_endpoint::LocalEndpointGuard;
use crate::{
    AssignmentLedger, AttemptAdmissionValidator, ExecutorDrainPolicy,
    ExecutorLoopbackListenerError, ExecutorLoopbackServer, ExecutorLoopbackServerConfig,
    ExecutorLoopbackServerReport, ExecutorLoopbackServerShutdown, LocalExecutorDrainReport,
    LocalExecutorPoolReport, LocalExecutorPoolService, LocalExecutorPoolShutdown,
    LocalExecutorPoolShutdownError, LocalExecutorWorkerPool, ManagedExecutorLoopbackListener,
    UnixPeerExecutorIdentity,
};

/// Exclusive owner of one listener and its exact semantic worker pool.
///
/// Dropping an unserved owner closes the listener and requests worker cleanup.
/// Cleanup waits at most thirty seconds; unfinished workers retain the endpoint
/// namespace and their exact resources. Normal daemon control calls [`Self::serve`]
/// or [`Self::serve_draining`] and uses [`Self::shutdown_handle`] for explicit
/// termination or graceful draining.
#[must_use = "the local executor service must be served or explicitly dropped"]
pub struct ExecutorLocalService<L, V>
where
    L: AssignmentLedger + Send + 'static,
    V: AttemptAdmissionValidator + Send + Sync + 'static,
{
    inner: Option<ExecutorLocalServiceInner<L, V>>,
    shutdown: ExecutorLocalServiceShutdown<L, V>,
    drain_policy: Option<ExecutorDrainPolicy>,
}

struct ExecutorLocalServiceInner<L, V> {
    server: ExecutorLoopbackServer<LocalExecutorPoolService<L, V>>,
    pool: LocalExecutorWorkerPool<L, V>,
    endpoint_guard: Arc<LocalEndpointGuard>,
}

impl<L, V> ExecutorLocalService<L, V>
where
    L: AssignmentLedger + Send + 'static,
    V: AttemptAdmissionValidator + Send + Sync + 'static,
{
    /// Couples a managed endpoint to the exact supplied semantic worker pool.
    ///
    /// The constructor obtains the listener service only from `pool`; callers
    /// cannot accidentally pair the endpoint with another supervisor
    /// incarnation. The managed endpoint guard remains held until listener and
    /// semantic workers have both joined.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutorLoopbackListenerError::Io`] when the managed listener
    /// cannot enter bounded nonblocking acceptance.
    pub fn from_managed_listener(
        listener: ManagedExecutorLoopbackListener,
        pool: LocalExecutorWorkerPool<L, V>,
        peer: UnixPeerExecutorIdentity,
        config: ExecutorLoopbackServerConfig,
    ) -> Result<Self, ExecutorLoopbackListenerError> {
        let (listener, endpoint_guard) = listener.into_parts();
        let endpoint_guard = Arc::new(endpoint_guard);
        pool.completion_handle()
            .retain_endpoint(Arc::clone(&endpoint_guard));
        let server = ExecutorLoopbackServer::new(listener, pool.service(), peer, config)?;
        let shutdown = ExecutorLocalServiceShutdown {
            listener: server.shutdown_handle(),
            pool: pool.shutdown_handle(),
        };
        Ok(Self {
            inner: Some(ExecutorLocalServiceInner {
                server,
                pool,
                endpoint_guard,
            }),
            shutdown,
            drain_policy: None,
        })
    }

    /// Configures graceful draining to `Paused(Raw)` when this service stops cleanly.
    ///
    /// Explicit immediate cancellation via [`ExecutorLocalServiceShutdown::shutdown`]
    /// continues to cancel active attempts without waiting for checkpoints. When
    /// [`ExecutorLocalServiceShutdown::begin_drain`] is called or the listener
    /// exits cleanly, active in-flight attempts checkpoint to `Paused(Raw)` under
    /// `policy` before worker threads exit.
    pub const fn with_drain_policy(mut self, policy: ExecutorDrainPolicy) -> Self {
        self.drain_policy = Some(policy);
        self
    }

    /// Returns one sticky authority that stops or gracefully drains listener and semantic work.
    #[must_use]
    pub fn shutdown_handle(&self) -> ExecutorLocalServiceShutdown<L, V> {
        self.shutdown.clone()
    }

    /// Serves authenticated requests and waits for owned worker cleanup on exit.
    ///
    /// A fixed monitor closes the listener when the semantic pool stops admission
    /// or finishes draining active runs. Listener termination either drains
    /// active runs to `Paused(Raw)` (when graceful drain was triggered or
    /// configured via [`Self::with_drain_policy`]) or requests immediate pool
    /// cancellation and waits up to thirty seconds for cleanup. Unfinished
    /// workers retain endpoint ownership and all unreconciled resources. Pool
    /// failure takes precedence so a poisoned executor is never reported as an
    /// ordinary listener stop.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutorLocalServiceError`] for listener failure, semantic
    /// worker failure, or failure of the single lifecycle-monitor thread.
    pub fn serve(self) -> Result<ExecutorLocalServiceReport, ExecutorLocalServiceError> {
        let timeout = self
            .drain_policy
            .map_or(crate::executor_pool::WORKER_SHUTDOWN_WAIT, |policy| {
                policy.shutdown_timeout
            });
        self.serve_with_shutdown_timeout(timeout)
    }

    /// Serves authenticated requests and gracefully drains active runs to `Paused(Raw)` on exit.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutorLocalServiceError`] for listener failure, semantic
    /// worker drain or shutdown failure, or failure of the lifecycle-monitor thread.
    pub fn serve_draining(
        self,
        policy: ExecutorDrainPolicy,
    ) -> Result<ExecutorLocalServiceDrainReport, ExecutorLocalServiceError> {
        self.serve_draining_with_hot_demotion(policy, || Ok::<usize, ()>(0))
    }

    /// Serves authenticated requests, drains active runs to `Paused(Raw)`, and demotes hot sources.
    ///
    /// `demote_hot_sources` runs once active in-flight runs have drained (or
    /// `policy.checkpoint_timeout` elapses), allowing a caller-owned hot-fork
    /// source pool to demote retained sources at published boundaries before
    /// final worker shutdown.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutorLocalServiceError`] for listener failure, semantic
    /// worker drain or shutdown failure, or failure of the lifecycle-monitor thread.
    pub fn serve_draining_with_hot_demotion<F, E>(
        mut self,
        policy: ExecutorDrainPolicy,
        demote_hot_sources: F,
    ) -> Result<ExecutorLocalServiceDrainReport, ExecutorLocalServiceError>
    where
        F: FnOnce() -> Result<usize, E>,
    {
        self.drain_policy = Some(policy);
        let (listener, drain) = self.serve_inner(policy.shutdown_timeout, demote_hot_sources)?;
        Ok(ExecutorLocalServiceDrainReport { listener, drain })
    }

    pub(crate) fn serve_with_shutdown_timeout(
        self,
        timeout: Duration,
    ) -> Result<ExecutorLocalServiceReport, ExecutorLocalServiceError> {
        let (listener, drain) = self.serve_inner(timeout, || Ok::<usize, ()>(0))?;
        Ok(ExecutorLocalServiceReport {
            listener,
            pool: drain.pool_report,
        })
    }

    fn serve_inner<F, E>(
        mut self,
        shutdown_timeout: Duration,
        demote_hot_sources: F,
    ) -> Result<(ExecutorLoopbackServerReport, LocalExecutorDrainReport), ExecutorLocalServiceError>
    where
        F: FnOnce() -> Result<usize, E>,
    {
        let Some(ExecutorLocalServiceInner {
            server,
            pool,
            endpoint_guard,
        }) = self.inner.take()
        else {
            return Err(ExecutorLocalServiceError::OwnerUnavailable);
        };
        let drain_policy = self.drain_policy;
        let monitor_checkpoint_timeout = drain_policy
            .map_or(crate::DEFAULT_EXECUTOR_DRAIN_CHECKPOINT_TIMEOUT, |policy| {
                policy.checkpoint_timeout
            });
        let monitor = spawn_pool_monitor(
            pool.shutdown_handle(),
            server.shutdown_handle(),
            monitor_checkpoint_timeout,
        );
        let monitor = match monitor {
            Ok(monitor) => monitor,
            Err(source) => {
                let pool_result = pool.shutdown_and_join_with_timeout(shutdown_timeout);
                drop(server);
                drop(endpoint_guard);
                pool_result.map_err(ExecutorLocalServiceError::Pool)?;
                return Err(ExecutorLocalServiceError::MonitorSpawn { source });
            }
        };

        let listener_result = server.serve().map_err(ExecutorLocalServiceError::Listener);
        let should_drain =
            pool.is_draining() || (drain_policy.is_some() && !pool.is_stopping_or_poisoned());
        let pool_result = if should_drain {
            let mut effective_policy = drain_policy.unwrap_or_default();
            effective_policy.shutdown_timeout = shutdown_timeout;
            pool.drain_active_runs_to_paused_raw_with_hot_demotion(
                effective_policy,
                demote_hot_sources,
            )
            .map_err(ExecutorLocalServiceError::Pool)
        } else {
            pool.shutdown_and_join_with_timeout(shutdown_timeout)
                .map(|pool_report| LocalExecutorDrainReport {
                    checkpoint_requested: 0,
                    drained_within_timeout: true,
                    hot_sources_demoted: 0,
                    pool_report,
                })
                .map_err(ExecutorLocalServiceError::Pool)
        };
        let monitor_result = monitor
            .join()
            .map_err(|_| ExecutorLocalServiceError::MonitorPanicked);

        let drain_report = pool_result?;
        monitor_result?;
        let listener_report = listener_result?;
        drop(endpoint_guard);
        Ok((listener_report, drain_report))
    }
}

impl<L, V> Drop for ExecutorLocalService<L, V>
where
    L: AssignmentLedger + Send + 'static,
    V: AttemptAdmissionValidator + Send + Sync + 'static,
{
    fn drop(&mut self) {
        self.shutdown.shutdown();
        let Some(ExecutorLocalServiceInner {
            server,
            pool,
            endpoint_guard,
        }) = self.inner.take()
        else {
            return;
        };
        drop(server);
        let _ = pool.shutdown_and_join();
        drop(endpoint_guard);
    }
}

fn spawn_pool_monitor<L, V>(
    pool: LocalExecutorPoolShutdown<L, V>,
    listener: ExecutorLoopbackServerShutdown,
    checkpoint_timeout: Duration,
) -> io::Result<JoinHandle<()>>
where
    L: AssignmentLedger + Send + 'static,
    V: AttemptAdmissionValidator + Send + Sync + 'static,
{
    thread::Builder::new()
        .name(String::from("crucible-executor-pool-monitor"))
        .spawn(move || {
            pool.wait_until_stopping_or_drained(checkpoint_timeout);
            listener.shutdown();
        })
}

/// Cloneable sticky shutdown authority for one complete local executor service.
pub struct ExecutorLocalServiceShutdown<L, V> {
    listener: ExecutorLoopbackServerShutdown,
    pool: LocalExecutorPoolShutdown<L, V>,
}

impl<L, V> Clone for ExecutorLocalServiceShutdown<L, V> {
    fn clone(&self) -> Self {
        Self {
            listener: self.listener.clone(),
            pool: self.pool.clone(),
        }
    }
}

impl<L, V> ExecutorLocalServiceShutdown<L, V> {
    /// Prevents new work, cancels active attempts, and interrupts socket work.
    pub fn shutdown(&self) {
        self.pool.shutdown();
        self.listener.shutdown();
    }

    /// Installs or clears an operational wake hook invoked after attempt completion.
    pub(crate) fn set_attempt_completion_wake(&self, wake: Option<Arc<dyn Fn() + Send + Sync>>) {
        self.pool.set_attempt_completion_wake(wake);
    }

    /// Transitions the service into graceful draining mode.
    ///
    /// New submissions and resumes are rejected immediately with
    /// [`crate::LocalExecutorPoolServiceError::Draining`], status reads remain
    /// available while active attempts checkpoint to `Paused(Raw)`, and the
    /// listener closes automatically once in-flight attempts settle or the drain
    /// checkpoint timeout elapses.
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
        self.pool.begin_drain()
    }

    /// Returns whether this service is currently draining active runs to `Paused(Raw)`.
    #[must_use]
    pub fn is_draining(&self) -> bool {
        self.pool.is_draining()
    }

    /// Returns whether both owned concurrency domains received shutdown.
    #[must_use]
    pub fn is_shutdown(&self) -> bool {
        self.pool.is_shutdown() && self.listener.is_shutdown()
    }
}

/// Final operational reports from one complete local executor incarnation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecutorLocalServiceReport {
    listener: ExecutorLoopbackServerReport,
    pool: LocalExecutorPoolReport,
}

impl ExecutorLocalServiceReport {
    /// Returns bounded listener and connection counters.
    #[must_use]
    pub const fn listener(self) -> ExecutorLoopbackServerReport {
        self.listener
    }

    /// Returns bounded semantic worker and supervisor counters.
    #[must_use]
    pub const fn pool(self) -> LocalExecutorPoolReport {
        self.pool
    }
}

/// Final operational and drain reports from a gracefully drained local executor service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutorLocalServiceDrainReport {
    listener: ExecutorLoopbackServerReport,
    drain: LocalExecutorDrainReport,
}

impl ExecutorLocalServiceDrainReport {
    /// Returns bounded listener and connection counters.
    #[must_use]
    pub const fn listener(&self) -> ExecutorLoopbackServerReport {
        self.listener
    }

    /// Returns graceful drain checkpoint and hot-source demotion details.
    #[must_use]
    pub const fn drain(&self) -> &LocalExecutorDrainReport {
        &self.drain
    }

    /// Returns bounded semantic worker and supervisor counters.
    #[must_use]
    pub const fn pool(&self) -> LocalExecutorPoolReport {
        self.drain.pool_report
    }
}

/// Terminal failure from a coupled local executor service.
#[derive(Debug, thiserror::Error)]
pub enum ExecutorLocalServiceError {
    /// The service's linear listener/pool owner was already consumed.
    #[error("local executor lifecycle owner is unavailable")]
    OwnerUnavailable,
    /// The single pool-completion monitor could not be created.
    #[error("local executor lifecycle monitor could not be created")]
    MonitorSpawn {
        /// Underlying operating-system thread creation failure.
        source: io::Error,
    },
    /// The pool-completion monitor escaped through an invariant panic.
    #[error("local executor lifecycle monitor panicked")]
    MonitorPanicked,
    /// The authenticated listener failed while accepting or serving requests.
    #[error(transparent)]
    Listener(#[from] ExecutorLoopbackListenerError),
    /// A semantic worker or its supervisor failed during terminal join.
    #[error(transparent)]
    Pool(#[from] LocalExecutorPoolShutdownError),
}
