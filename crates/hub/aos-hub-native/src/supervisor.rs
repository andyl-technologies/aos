//! Lightweight background task supervision and graceful process shutdown.
//!
//! Native `aos-hub` runs several periodic controllers (registry indexing,
//! mirror syncing, domain/route probes, cache/OCI GC, webhook delivery, and
//! retention pruning). [`TaskSupervisor`] wraps each loop so that:
//!
//! - periodic tickers use [`tokio::time::MissedTickBehavior::Delay`] to avoid
//!   burst catch-up storms after slow I/O passes;
//! - panics inside a task body are logged and restarted with bounded
//!   exponential backoff rather than silently killing the controller;
//! - every task records a monotonic Unix-second heartbeat inspected by
//!   `/healthz` / `/-/health`; and
//! - a shared [`CancellationToken`] coordinates orderly shutdown on `SIGTERM`
//!   or `SIGINT`.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aos_hub_model::clock::now_unix_secs;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// Initial restart delay after a supervised task panics.
const INITIAL_PANIC_BACKOFF: Duration = Duration::from_secs(1);

/// Maximum restart delay after repeated consecutive panics.
const MAX_PANIC_BACKOFF: Duration = Duration::from_secs(30);

/// Minimum grace window (seconds) before a silent task is considered stalled.
const MIN_STALL_GRACE_SECS: i64 = 300;

/// Multiplier applied to a task's nominal interval when computing its stall
/// threshold.
const STALL_INTERVAL_MULTIPLIER: u64 = 5;

/// Snapshot of one supervised task's health state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskStatus {
    /// Nominal cadence or maximum expected interval between heartbeats, in seconds.
    pub interval_secs: u64,
    /// Unix timestamp (seconds) of the most recent heartbeat or task start.
    pub last_heartbeat_unix: i64,
    /// Number of times this task has been restarted after a panic.
    pub restarts: u64,
    /// Whether the supervisor loop for this task is still active.
    pub running: bool,
}

/// Aggregated liveness report for `/healthz` and `/-/health`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupervisorHealth {
    /// `true` when every registered task is running and within its heartbeat bound.
    pub healthy: bool,
    /// `true` when the periodic schema-lineage monitor detected drift (`LIFE-4`).
    pub schema_drifted: bool,
    /// Total number of registered background tasks.
    pub total_tasks: usize,
    /// Names of tasks that have stalled or exited unexpectedly.
    pub unhealthy_tasks: Vec<String>,
}

/// Handle passed to custom supervised loops so they can record liveness
/// heartbeats and observe cancellation.
#[derive(Clone)]
pub struct TaskContext {
    name: String,
    token: CancellationToken,
    statuses: Arc<Mutex<BTreeMap<String, TaskStatus>>>,
}

impl TaskContext {
    /// Records a fresh liveness heartbeat for this task.
    pub fn heartbeat(&self) {
        record_heartbeat(&self.statuses, &self.name);
    }

    /// Returns the shared shutdown cancellation token.
    #[must_use]
    pub fn token(&self) -> &CancellationToken {
        &self.token
    }

    /// Returns `true` once shutdown has been requested.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.token.is_cancelled()
    }

    /// Sleeps for `duration` or returns early when shutdown is requested.
    ///
    /// Returns `true` if the full duration elapsed, or `false` if cancelled.
    pub async fn sleep(&self, duration: Duration) -> bool {
        tokio::select! {
            () = self.token.cancelled() => false,
            () = tokio::time::sleep(duration) => true,
        }
    }
}

/// Coordinates lifecycle, panic-restarts, heartbeats, and orderly shutdown for
/// background tasks in `aos-hub`.
#[derive(Clone)]
pub struct TaskSupervisor {
    token: CancellationToken,
    statuses: Arc<Mutex<BTreeMap<String, TaskStatus>>>,
    handles: Arc<Mutex<Vec<JoinHandle<()>>>>,
    schema_drift: Arc<Mutex<Option<String>>>,
}

impl Default for TaskSupervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl TaskSupervisor {
    /// Creates an empty supervisor with a fresh [`CancellationToken`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            token: CancellationToken::new(),
            statuses: Arc::new(Mutex::new(BTreeMap::new())),
            handles: Arc::new(Mutex::new(Vec::new())),
            schema_drift: Arc::new(Mutex::new(None)),
        }
    }

    /// Returns `true` if the periodic schema-lineage drift monitor recorded a
    /// serving-window violation (`LIFE-4`).
    #[must_use]
    pub fn is_schema_drifted(&self) -> bool {
        self.schema_drift
            .lock()
            .map(|guard| guard.is_some())
            .unwrap_or(true)
    }

    /// Returns the supervisor's shared [`CancellationToken`].
    #[must_use]
    pub fn token(&self) -> CancellationToken {
        self.token.clone()
    }

    /// Spawns a periodic schema-lineage drift monitor (`LIFE-4`).
    ///
    /// Every `interval`, calls [`aos_hub_db::db::Database::require_schema_identity`].
    /// If the database schema lineage drifts outside this binary's
    /// `ServingVersionWindow`, records replica-visible drift status, logs a
    /// fatal error, and cancels the supervisor's [`CancellationToken`] so the
    /// process fails closed and stops serving.
    pub fn spawn_schema_drift_check(&self, db: Arc<aos_hub_db::db::Database>, interval: Duration) {
        let token = self.token.clone();
        let schema_drift = Arc::clone(&self.schema_drift);
        self.spawn_periodic("schema-lineage-drift-check", interval, true, move || {
            let db = Arc::clone(&db);
            let token = token.clone();
            let schema_drift = Arc::clone(&schema_drift);
            async move {
                if let Err(error) = db.require_schema_identity().await {
                    let detail = format!("{error:#}");
                    if let Ok(mut guard) = schema_drift.lock() {
                        *guard = Some(detail.clone());
                    }
                    tracing::error!(
                        error = %detail,
                        "fatal: database schema identity drifted outside binary ServingVersionWindow; failing closed"
                    );
                    token.cancel();
                }
            }
        });
    }

    /// Spawns a periodic background task whose iteration body is invoked on
    /// every `interval` tick using [`tokio::time::MissedTickBehavior::Delay`].
    ///
    /// If `run_immediately` is `false`, the first tick is delayed by one full
    /// `interval`. Panics inside `iteration` are caught and the loop restarts
    /// with bounded exponential backoff until shutdown is requested.
    pub fn spawn_periodic<F, Fut>(
        &self,
        name: impl Into<String>,
        interval: Duration,
        run_immediately: bool,
        iteration: F,
    ) where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let interval = interval.max(Duration::from_millis(10));
        let interval_secs = interval.as_secs().max(1);
        let iteration = Arc::new(iteration);
        self.spawn_supervised(name, interval_secs, move |ctx| {
            let iteration = Arc::clone(&iteration);
            async move {
                let mut ticker = tokio::time::interval(interval);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                if !run_immediately {
                    // Consume the immediate first tick without running yet.
                    ticker.tick().await;
                }
                loop {
                    tokio::select! {
                        () = ctx.token().cancelled() => break,
                        _ = ticker.tick() => {
                            ctx.heartbeat();
                            // Keep heartbeating while long-running maintenance or
                            // GC passes execute so /healthz never falsely reports
                            // 503 during a healthy >5 minute work iteration.
                            let heartbeat_period = interval.min(Duration::from_secs(60));
                            let mut keepalive = tokio::time::interval(heartbeat_period);
                            keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                            // Consume the immediate initial tick.
                            keepalive.tick().await;
                            let mut run = std::pin::pin!(iteration());
                            loop {
                                tokio::select! {
                                    () = &mut run => break,
                                    _ = keepalive.tick() => {
                                        ctx.heartbeat();
                                    }
                                }
                            }
                            ctx.heartbeat();
                        }
                    }
                }
            }
        });
    }

    /// Spawns a custom long-running background task supervised for panics,
    /// heartbeats, and graceful cancellation.
    pub fn spawn_supervised<F, Fut>(
        &self,
        name: impl Into<String>,
        max_heartbeat_interval_secs: u64,
        factory: F,
    ) where
        F: Fn(TaskContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let name = name.into();
        let now = now_unix_secs();
        if let Ok(mut guard) = self.statuses.lock() {
            guard.insert(
                name.clone(),
                TaskStatus {
                    interval_secs: max_heartbeat_interval_secs.max(1),
                    last_heartbeat_unix: now,
                    restarts: 0,
                    running: true,
                },
            );
        }

        let token = self.token.clone();
        let statuses = Arc::clone(&self.statuses);
        let factory = Arc::new(factory);
        let task_name = name.clone();

        let handle = tokio::spawn(async move {
            let backoff_schedule =
                aos_core::retry::ExponentialBackoff::new(INITIAL_PANIC_BACKOFF, MAX_PANIC_BACKOFF);
            let mut restart_attempt: u32 = 0;
            loop {
                if token.is_cancelled() {
                    break;
                }
                record_heartbeat(&statuses, &task_name);
                let ctx = TaskContext {
                    name: task_name.clone(),
                    token: token.clone(),
                    statuses: Arc::clone(&statuses),
                };
                let fut = factory(ctx);
                let outcome = tokio::spawn(fut).await;
                let backoff = backoff_schedule.delay_for_attempt(restart_attempt);
                match outcome {
                    Ok(()) => {
                        if token.is_cancelled() {
                            break;
                        }
                        tracing::warn!(
                            task = %task_name,
                            backoff_secs = backoff.as_secs(),
                            "supervised background task exited unexpectedly; restarting"
                        );
                    }
                    Err(join_err) if join_err.is_panic() => {
                        tracing::error!(
                            task = %task_name,
                            backoff_secs = backoff.as_secs(),
                            "supervised background task panicked; restarting after backoff"
                        );
                    }
                    Err(_) => {
                        // Task was cancelled externally.
                        break;
                    }
                }

                if let Ok(mut guard) = statuses.lock()
                    && let Some(entry) = guard.get_mut(&task_name)
                {
                    entry.restarts = entry.restarts.saturating_add(1);
                    entry.last_heartbeat_unix = now_unix_secs();
                }

                tokio::select! {
                    () = token.cancelled() => break,
                    () = tokio::time::sleep(backoff) => {}
                }
                restart_attempt = restart_attempt.saturating_add(1);
            }

            if let Ok(mut guard) = statuses.lock()
                && let Some(entry) = guard.get_mut(&task_name)
            {
                entry.running = false;
            }
        });

        if let Ok(mut guard) = self.handles.lock() {
            guard.push(handle);
        }
    }

    /// Evaluates whether every registered background task is running and has
    /// reported a heartbeat within its allowed stall window.
    #[must_use]
    pub fn health(&self, now_unix: i64) -> SupervisorHealth {
        let schema_drifted = self.is_schema_drifted();
        let guard = match self.statuses.lock() {
            Ok(guard) => guard,
            Err(_) => {
                return SupervisorHealth {
                    healthy: false,
                    schema_drifted,
                    total_tasks: 0,
                    unhealthy_tasks: vec!["supervisor_lock_poisoned".to_string()],
                };
            }
        };
        let mut unhealthy = Vec::new();
        for (name, status) in guard.iter() {
            let max_age = i64::try_from(
                status
                    .interval_secs
                    .saturating_mul(STALL_INTERVAL_MULTIPLIER),
            )
            .unwrap_or(i64::MAX)
            .max(MIN_STALL_GRACE_SECS);
            let age = now_unix.saturating_sub(status.last_heartbeat_unix);
            if !status.running || age > max_age {
                unhealthy.push(name.clone());
            }
        }
        if schema_drifted
            && !unhealthy
                .iter()
                .any(|name| name == "schema-lineage-drift-check")
        {
            unhealthy.push("schema-lineage-drift-check".to_string());
        }
        SupervisorHealth {
            healthy: !schema_drifted && unhealthy.is_empty(),
            schema_drifted,
            total_tasks: guard.len(),
            unhealthy_tasks: unhealthy,
        }
    }

    /// Cancels all supervised tasks and awaits their completion up to `timeout`.
    pub async fn shutdown(&self, timeout: Duration) {
        self.token.cancel();
        let handles = match self.handles.lock() {
            Ok(mut guard) => std::mem::take(&mut *guard),
            Err(_) => return,
        };
        let drain = async move {
            for handle in handles {
                let _ = handle.await;
            }
        };
        let _ = tokio::time::timeout(timeout, drain).await;
    }
}

fn record_heartbeat(statuses: &Arc<Mutex<BTreeMap<String, TaskStatus>>>, name: &str) {
    if let Ok(mut guard) = statuses.lock()
        && let Some(entry) = guard.get_mut(name)
    {
        entry.last_heartbeat_unix = now_unix_secs();
    }
}

/// Resolves when the process receives `SIGINT` (`Ctrl-C`) or `SIGTERM`.
///
/// Used by both `aos-hub serve` and `aos-hub-authority serve` to trigger
/// orderly HTTP draining and background task cancellation.
pub async fn shutdown_signal() {
    match aos_proc::signal::wait_for_shutdown_signal().await {
        Ok(signal) => {
            tracing::info!("received {signal}; beginning graceful shutdown");
        }
        Err(error) => {
            tracing::warn!(error = %error, "failed installing shutdown signal handler");
            std::future::pending::<()>().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[tokio::test]
    async fn supervisor_restarts_panicking_task_and_shuts_down_cleanly() {
        let supervisor = TaskSupervisor::new();
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_clone = Arc::clone(&attempts);

        supervisor.spawn_supervised("flaky-worker", 5, move |ctx| {
            let attempts = Arc::clone(&attempts_clone);
            async move {
                let n = attempts.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    panic!("simulated transient panic");
                }
                ctx.heartbeat();
                ctx.token().cancelled().await;
            }
        });

        // Wait for the panic restart (1s initial backoff + scheduling margin).
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while attempts.load(Ordering::SeqCst) < 2 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(attempts.load(Ordering::SeqCst) >= 2);

        let health = supervisor.health(now_unix_secs());
        assert!(health.healthy);
        assert_eq!(health.total_tasks, 1);

        // Stalled timestamp in the future triggers unhealthy detection.
        let stalled = supervisor.health(now_unix_secs() + 10_000);
        assert!(!stalled.healthy);
        assert_eq!(stalled.unhealthy_tasks, vec!["flaky-worker"]);

        supervisor.shutdown(Duration::from_secs(5)).await;
        let post_shutdown = supervisor.health(now_unix_secs());
        assert!(!post_shutdown.healthy);
    }

    #[tokio::test]
    async fn periodic_task_records_heartbeats_and_cancels() {
        let supervisor = TaskSupervisor::new();
        let runs = Arc::new(AtomicUsize::new(0));
        let runs_clone = Arc::clone(&runs);

        supervisor.spawn_periodic("ticker", Duration::from_millis(25), true, move || {
            let runs = Arc::clone(&runs_clone);
            async move {
                runs.fetch_add(1, Ordering::SeqCst);
            }
        });

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while runs.load(Ordering::SeqCst) < 2 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(runs.load(Ordering::SeqCst) >= 2);
        assert!(supervisor.health(now_unix_secs()).healthy);
        supervisor.shutdown(Duration::from_secs(2)).await;
    }

    #[tokio::test]
    async fn schema_drift_check_cancels_supervisor_when_identity_drifts() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("hub.sqlite");
        let db = Arc::new(aos_hub_db::db::Database::open(&db_path).await.unwrap());
        let supervisor = TaskSupervisor::new();
        let token = supervisor.token();

        supervisor.spawn_schema_drift_check(Arc::clone(&db), Duration::from_millis(25));
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            !token.is_cancelled(),
            "matching schema identity must stay healthy"
        );

        // Drift hub_schema_identity outside this binary's ServingVersionWindow.
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE hub_schema_identity SET identity = 'aos-hub/canonical-serving/999999'",
            [],
        )
        .unwrap();
        drop(conn);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !token.is_cancelled() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            token.is_cancelled(),
            "schema drift outside ServingVersionWindow must fail closed"
        );
        assert!(
            supervisor.is_schema_drifted(),
            "supervisor must expose replica-visible schema drift status"
        );
        let drifted_health = supervisor.health(now_unix_secs());
        assert!(!drifted_health.healthy);
        assert!(drifted_health.schema_drifted);
        assert!(
            drifted_health
                .unhealthy_tasks
                .iter()
                .any(|name| name == "schema-lineage-drift-check")
        );
        supervisor.shutdown(Duration::from_secs(2)).await;
    }

    #[tokio::test]
    async fn periodic_task_keeps_heartbeating_during_slow_iteration() {
        let supervisor = TaskSupervisor::new();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let done_rx = Arc::new(tokio::sync::Mutex::new(Some(done_rx)));

        supervisor.spawn_periodic(
            "slow-gc",
            Duration::from_millis(20),
            true,
            move || {
                let done_rx = Arc::clone(&done_rx);
                async move {
                    if let Some(rx) = done_rx.lock().await.take() {
                        let _ = rx.await;
                    }
                }
            },
        );

        // Sleep longer than 2x the periodic interval while the first iteration
        // is still running; keepalive heartbeats must keep `/healthz` healthy.
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(supervisor.health(now_unix_secs()).healthy);
        let _ = done_tx.send(());
        supervisor.shutdown(Duration::from_secs(2)).await;
    }
}
