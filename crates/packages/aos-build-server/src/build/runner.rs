//! End-to-end execution of a single `nix-store --realise` build task.
//!
//! Coordinates per-view concurrency permits, daemon-unavailable retries, live
//! stderr streaming, output/closure queries, GC root creation, and RAII cleanup
//! of crash-recovery state and drain counters.

use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use tokio::process::Command;

use aos_nix::aos_nix_env;

use crate::drain::BuildState;
use crate::routes::AppState;

use super::events::{BuildEventKind, LogTail, stream_build_stderr};
use super::manager::{BuildHandle, BuildManager};

/// RAII guard guaranteeing build-state removal, active-count decrement,
/// drain completion signalling, waiter notification, and delayed handle
/// removal on every return path (including cancellation or panic).
struct BuildLifecycleGuard<'a> {
    build_state: BuildState,
    root: PathBuf,
    mgr: &'a Arc<BuildManager>,
    state: &'a Arc<AppState>,
    handle: &'a Arc<BuildHandle>,
    drv_path: &'a str,
    final_status: &'static str,
}

impl<'a> BuildLifecycleGuard<'a> {
    fn enter(
        mgr: &'a Arc<BuildManager>,
        state: &'a Arc<AppState>,
        handle: &'a Arc<BuildHandle>,
        view: &str,
        drv_path: &'a str,
    ) -> Self {
        let root = state.views.root().to_path_buf();
        let build_state = BuildState::new(drv_path, view);
        if let Err(error) = build_state.save(&root) {
            tracing::warn!(
                drv = %drv_path,
                view = %view,
                %error,
                "failed to persist initial build recovery state"
            );
        }
        mgr.active_count.fetch_add(1, Ordering::Relaxed);

        Self {
            build_state,
            root,
            mgr,
            state,
            handle,
            drv_path,
            final_status: "failed",
        }
    }

    fn mark_building(&mut self) {
        self.build_state.status = "building".to_string();
        if let Err(error) = self.build_state.save(&self.root) {
            tracing::warn!(
                drv = %self.drv_path,
                %error,
                "failed to persist building recovery state"
            );
        }
    }

    fn mark_complete(&mut self) {
        self.final_status = "complete";
    }
}

impl Drop for BuildLifecycleGuard<'_> {
    fn drop(&mut self) {
        self.build_state.status = self.final_status.to_string();
        self.build_state.remove(&self.root);
        let remaining = self.mgr.active_count.fetch_sub(1, Ordering::Relaxed) - 1;
        if self.state.drain.is_draining() && remaining == 0 {
            self.state.drain.signal_complete();
        }
        self.handle.done.notify_waiters();
        schedule_cleanup(self.mgr, self.drv_path);
    }
}

/// Returns a `nix-store` command pre-populated with the AOS Nix
/// environment (store root, daemon socket, etc.).
fn nix_store_command() -> Command {
    let mut command = Command::new("nix-store");
    command.envs(aos_nix_env());
    command
}

const MAX_DAEMON_RETRIES: u32 = 3;

/// Terminal build failure details emitted to subscribers as a
/// [`BuildEventKind::Error`] event.
struct BuildFailure {
    exit_code: Option<i32>,
    log_tail: String,
}

impl BuildFailure {
    fn internal(message: impl Into<String>) -> Self {
        Self {
            exit_code: None,
            log_tail: message.into(),
        }
    }
}

/// Executes a build end to end: acquires the per-view semaphore, runs
/// `nix-store --realise` (with daemon-unavailable retries), streams stderr
/// as log events, and on success roots the output closure in the view.
///
/// Always finishes by emitting a terminal event, persistently clearing the
/// crash-recovery [`BuildState`], notifying `handle.done`, and scheduling
/// removal of the handle via [`BuildLifecycleGuard`]. If the server is
/// draining and this was the last in-flight build, drain completion is
/// signalled.
pub(super) async fn run_build(
    mgr: &Arc<BuildManager>,
    state: &Arc<AppState>,
    view: &str,
    drv_path: &str,
    handle: &Arc<BuildHandle>,
) {
    let view_config = state.views.get_view(view);
    let max_concurrent = view_config.map(|v| v.max_concurrent_builds).unwrap_or(4);
    let sem = mgr.view_semaphore(view, max_concurrent);

    handle.emit(BuildEventKind::Status {
        phase: "queued".to_string(),
        drv: drv_path.to_string(),
    });

    let mut guard = BuildLifecycleGuard::enter(mgr, state, handle, view, drv_path);

    let _permit = match sem.acquire().await {
        Ok(permit) => permit,
        Err(_) => {
            tracing::error!(view = %view, drv = %drv_path, "build semaphore closed");
            emit_build_error(
                handle,
                drv_path,
                BuildFailure::internal("build semaphore closed"),
            );
            return;
        }
    };

    tracing::info!(view = %view, drv = %drv_path, "build started");

    handle.emit(BuildEventKind::Status {
        phase: "building".to_string(),
        drv: drv_path.to_string(),
    });
    guard.mark_building();

    let start = Instant::now();
    if let Err(failure) = realise_with_retries(view, drv_path, handle, start).await {
        emit_build_error(handle, drv_path, failure);
        return;
    }

    let duration_secs = start.elapsed().as_secs();
    match finalize_build_outputs(state, drv_path, handle).await {
        Ok(outputs) => {
            tracing::info!(
                view = %view,
                drv = %drv_path,
                duration_secs,
                outputs = ?outputs,
                "build completed"
            );
            handle.emit(BuildEventKind::Complete {
                success: true,
                outputs,
                duration_secs,
            });
            guard.mark_complete();
        }
        Err(failure) => emit_build_error(handle, drv_path, failure),
    }
}

fn emit_build_error(handle: &Arc<BuildHandle>, drv_path: &str, failure: BuildFailure) {
    handle.emit(BuildEventKind::Error {
        drv: drv_path.to_string(),
        exit_code: failure.exit_code,
        log_tail: failure.log_tail,
    });
}

/// Runs `nix-store --realise` with exponential backoff on daemon-connection
/// errors and returns `Ok(())` when the derivation realises cleanly.
async fn realise_with_retries(
    view: &str,
    drv_path: &str,
    handle: &Arc<BuildHandle>,
    start: Instant,
) -> Result<(), BuildFailure> {
    let mut log_tail = LogTail::default();
    let mut attempt = 1;

    let status = loop {
        let child = match spawn_realise_child(drv_path) {
            Ok(child) => child,
            Err(error) if attempt < MAX_DAEMON_RETRIES => {
                tracing::warn!(
                    view = %view,
                    drv = %drv_path,
                    attempt,
                    max_attempts = MAX_DAEMON_RETRIES,
                    error = %error,
                    "daemon unavailable, retrying"
                );
                handle.emit(BuildEventKind::DaemonUnavailable {
                    attempt,
                    max_attempts: MAX_DAEMON_RETRIES,
                    message: format!("failed to spawn nix-store: {error}"),
                });
                sleep_retry_backoff(attempt).await;
                attempt += 1;
                continue;
            }
            Err(error) => {
                tracing::error!(
                    view = %view,
                    drv = %drv_path,
                    error = %error,
                    "build failed after all daemon retries"
                );
                return Err(BuildFailure::internal(format!(
                    "failed to spawn nix-store after {MAX_DAEMON_RETRIES} attempts: {error}"
                )));
            }
        };

        let exit = stream_and_wait_realise(view, drv_path, handle, child, &mut log_tail).await?;

        // Check for daemon connection errors (exit code 1 + stderr mentions connection).
        if !exit.success() && log_tail.is_daemon_error() && attempt < MAX_DAEMON_RETRIES {
            let backoff_secs = 2u64.pow(attempt);
            tracing::warn!(
                view = %view,
                drv = %drv_path,
                attempt,
                "daemon connection error, retrying"
            );
            handle.emit(BuildEventKind::DaemonUnavailable {
                attempt,
                max_attempts: MAX_DAEMON_RETRIES,
                message: format!("daemon unavailable, retrying in {backoff_secs}s"),
            });
            sleep_retry_backoff(attempt).await;
            attempt += 1;
            continue;
        }

        break exit;
    };

    if !status.success() {
        let duration_secs = start.elapsed().as_secs();
        tracing::error!(
            view = %view,
            drv = %drv_path,
            exit_code = ?status.code(),
            duration_secs,
            "build failed"
        );
        return Err(BuildFailure {
            exit_code: status.code(),
            log_tail: log_tail.render(),
        });
    }

    Ok(())
}

fn spawn_realise_child(drv_path: &str) -> std::io::Result<tokio::process::Child> {
    nix_store_command()
        .args(["--realise", drv_path])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
}

async fn sleep_retry_backoff(attempt: u32) {
    tokio::time::sleep(std::time::Duration::from_secs(2u64.pow(attempt))).await;
}

/// Streams child stderr as log events while concurrently draining stdout so
/// large output lists cannot fill the 64 KiB OS pipe buffer and deadlock.
async fn stream_and_wait_realise(
    view: &str,
    drv_path: &str,
    handle: &Arc<BuildHandle>,
    mut child: tokio::process::Child,
    log_tail: &mut LogTail,
) -> Result<std::process::ExitStatus, BuildFailure> {
    let Some(stderr) = child.stderr.take() else {
        tracing::error!(view = %view, drv = %drv_path, "failed to capture stderr from nix-store");
        return Err(BuildFailure::internal(
            "failed to capture stderr from nix-store",
        ));
    };
    let stdout = child.stdout.take();
    log_tail.clear();

    let drain_stdout = async {
        if let Some(mut stdout) = stdout {
            let _ = tokio::io::copy(&mut stdout, &mut tokio::io::sink()).await?;
        }
        Ok::<(), std::io::Error>(())
    };

    if let Err(error) =
        tokio::try_join!(stream_build_stderr(stderr, handle, log_tail), drain_stdout)
    {
        tracing::error!(
            view = %view,
            drv = %drv_path,
            error = %error,
            "failed reading nix-store output"
        );
        return Err(BuildFailure::internal(format!(
            "reading nix-store output: {error}"
        )));
    }

    child
        .wait()
        .await
        .map_err(|error| BuildFailure::internal(format!("waiting for nix-store: {error}")))
}

/// Queries the realised outputs and runtime closure, then creates GC roots for
/// every view awaiting this derivation.
async fn finalize_build_outputs(
    state: &Arc<AppState>,
    drv_path: &str,
    handle: &Arc<BuildHandle>,
) -> Result<Vec<String>, BuildFailure> {
    let outputs = query_outputs(drv_path)
        .await
        .map_err(|error| BuildFailure::internal(format!("querying outputs: {error}")))?;
    let closure = collect_closure(&outputs)
        .await
        .map_err(|error| BuildFailure::internal(format!("querying closure: {error}")))?;

    let requesting_views = handle.finish_and_take_views(closure.clone());
    tracing::debug!(
        views = ?requesting_views,
        drv = %drv_path,
        closure_size = closure.len(),
        "creating GC roots"
    );

    for target_view in &requesting_views {
        if let Err(error) = root_closure_for_view(state, target_view, drv_path, &closure) {
            tracing::error!(
                view = %target_view,
                drv = %drv_path,
                error = %error,
                "failed to create GC roots"
            );
            return Err(BuildFailure::internal(format!(
                "creating GC roots for view '{target_view}': {error}"
            )));
        }
    }

    Ok(outputs)
}

async fn collect_closure(outputs: &[String]) -> Result<Vec<String>, String> {
    let mut closure = Vec::new();
    for out in outputs {
        closure.extend(query_closure(out).await?);
    }
    closure.sort();
    closure.dedup();
    Ok(closure)
}

/// Roots a completed build's closure in `view`, cleans up temporary roots, and
/// mirrors source inputs when configured for `view`.
pub(super) fn root_closure_for_view(
    state: &Arc<AppState>,
    view: &str,
    drv_path: &str,
    closure: &[String],
) -> anyhow::Result<()> {
    state.views.create_roots_for_closure(view, "bin", closure)?;

    if let Err(e) = state.views.remove_tmp_roots(view) {
        tracing::warn!(view = %view, drv = %drv_path, error = %e, "failed to clean up tmp GC roots");
    }

    let view_config = state.views.get_view(view);
    if view_config.is_none_or(|v| v.source_mirror) {
        let source_ttl = view_config.and_then(|v| v.source_ttl);
        if let Err(e) = state.views.create_source_roots(view, drv_path, source_ttl) {
            tracing::warn!(view = %view, drv = %drv_path, error = %e, "failed to create source roots");
        }
    }

    Ok(())
}

/// Schedules removal of a build handle after a 5-minute delay, giving
/// late reconnectors a window to replay the finished build's events.
fn schedule_cleanup(mgr: &Arc<BuildManager>, drv_path: &str) {
    let mgr = Arc::clone(mgr);
    let drv = drv_path.to_string();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(300)).await;
        mgr.remove_build(&drv);
    });
}

/// Queries the output paths of a derivation via `nix-store -q --outputs`.
async fn query_outputs(drv_path: &str) -> Result<Vec<String>, String> {
    run_nix_store_query(&["-q", "--outputs", drv_path], "nix-store -q --outputs").await
}

/// Queries the runtime closure of a store path via `nix-store -qR`.
async fn query_closure(store_path: &str) -> Result<Vec<String>, String> {
    run_nix_store_query(&["-qR", store_path], "nix-store -qR").await
}

async fn run_nix_store_query(args: &[&str], label: &str) -> Result<Vec<String>, String> {
    let mut command = nix_store_command();
    command.args(args);
    let limits = aos_proc::CommandLimits::new().stdout_policy(aos_proc::CapturePolicy::Reject);
    let output = aos_proc::run_bounded_async(command, &limits)
        .await
        .map_err(|e| format!("spawning {label}: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("{label} failed: {stderr}"));
    }

    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect())
}
