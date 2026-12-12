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

    // Emit queued status.
    handle.emit(BuildEventKind::Status {
        phase: "queued".to_string(),
        drv: drv_path.to_string(),
    });

    let mut guard = BuildLifecycleGuard::enter(mgr, state, handle, view, drv_path);

    // Acquire the per-view semaphore.
    let _permit = match sem.acquire().await {
        Ok(permit) => permit,
        Err(_) => {
            tracing::error!(view = %view, drv = %drv_path, "build semaphore closed");
            handle.emit(BuildEventKind::Error {
                drv: drv_path.to_string(),
                exit_code: None,
                log_tail: "build semaphore closed".to_string(),
            });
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

    // Spawn nix-store --realise with retry on daemon connection errors.
    const MAX_DAEMON_RETRIES: u32 = 3;
    let mut log_tail = LogTail::default();

    let mut attempt = 1;
    let status = loop {
        let mut child = match nix_store_command()
            .args(["--realise", drv_path])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(e) if attempt < MAX_DAEMON_RETRIES => {
                tracing::warn!(view = %view, drv = %drv_path, attempt, max_attempts = MAX_DAEMON_RETRIES, error = %e, "daemon unavailable, retrying");
                handle.emit(BuildEventKind::DaemonUnavailable {
                    attempt,
                    max_attempts: MAX_DAEMON_RETRIES,
                    message: format!("failed to spawn nix-store: {e}"),
                });
                tokio::time::sleep(std::time::Duration::from_secs(2u64.pow(attempt))).await;
                attempt += 1;
                continue;
            }
            Err(e) => {
                tracing::error!(view = %view, drv = %drv_path, error = %e, "build failed after all daemon retries");
                handle.emit(BuildEventKind::Error {
                    drv: drv_path.to_string(),
                    exit_code: None,
                    log_tail: format!(
                        "failed to spawn nix-store after {MAX_DAEMON_RETRIES} attempts: {e}"
                    ),
                });
                return;
            }
        };

        // Stream stderr as log events while draining stdout concurrently so
        // large output lists cannot fill the 64 KiB OS pipe buffer and deadlock.
        let Some(stderr) = child.stderr.take() else {
            tracing::error!(view = %view, drv = %drv_path, "failed to capture stderr from nix-store");
            handle.emit(BuildEventKind::Error {
                drv: drv_path.to_string(),
                exit_code: None,
                log_tail: "failed to capture stderr from nix-store".to_string(),
            });
            return;
        };
        let stdout = child.stdout.take();
        log_tail.clear();

        let drain_stdout = async {
            if let Some(mut stdout) = stdout {
                let _ = tokio::io::copy(&mut stdout, &mut tokio::io::sink()).await?;
            }
            Ok::<(), std::io::Error>(())
        };

        if let Err(e) = tokio::try_join!(
            stream_build_stderr(stderr, handle, &mut log_tail),
            drain_stdout
        ) {
            tracing::error!(view = %view, drv = %drv_path, error = %e, "failed reading nix-store output");
            handle.emit(BuildEventKind::Error {
                drv: drv_path.to_string(),
                exit_code: None,
                log_tail: format!("reading nix-store output: {e}"),
            });
            return;
        }

        let exit = match child.wait().await {
            Ok(s) => s,
            Err(e) => {
                handle.emit(BuildEventKind::Error {
                    drv: drv_path.to_string(),
                    exit_code: None,
                    log_tail: format!("waiting for nix-store: {e}"),
                });
                return;
            }
        };

        // Check for daemon connection errors (exit code 1 + stderr mentions connection).
        if !exit.success() && log_tail.is_daemon_error() && attempt < MAX_DAEMON_RETRIES {
            tracing::warn!(view = %view, drv = %drv_path, attempt, "daemon connection error, retrying");
            handle.emit(BuildEventKind::DaemonUnavailable {
                attempt,
                max_attempts: MAX_DAEMON_RETRIES,
                message: format!("daemon unavailable, retrying in {}s", 2u64.pow(attempt)),
            });
            tokio::time::sleep(std::time::Duration::from_secs(2u64.pow(attempt))).await;
            attempt += 1;
            continue;
        }

        break exit;
    };

    let duration_secs = start.elapsed().as_secs();

    if !status.success() {
        tracing::error!(view = %view, drv = %drv_path, exit_code = ?status.code(), duration_secs, "build failed");

        handle.emit(BuildEventKind::Error {
            drv: drv_path.to_string(),
            exit_code: status.code(),
            log_tail: log_tail.render(),
        });
        return;
    }

    // Query outputs separately.
    let outputs = match query_outputs(drv_path).await {
        Ok(paths) => paths,
        Err(e) => {
            handle.emit(BuildEventKind::Error {
                drv: drv_path.to_string(),
                exit_code: None,
                log_tail: format!("querying outputs: {e}"),
            });
            return;
        }
    };

    // Query runtime closure and create GC roots.
    let mut closure = Vec::new();
    for out in &outputs {
        match query_closure(out).await {
            Ok(paths) => closure.extend(paths),
            Err(e) => {
                handle.emit(BuildEventKind::Error {
                    drv: drv_path.to_string(),
                    exit_code: None,
                    log_tail: format!("querying closure: {e}"),
                });
                return;
            }
        }
    }

    closure.sort();
    closure.dedup();

    let requesting_views = handle.finish_and_take_views(closure.clone());
    tracing::debug!(views = ?requesting_views, drv = %drv_path, closure_size = closure.len(), "creating GC roots");

    for target_view in &requesting_views {
        if let Err(e) = root_closure_for_view(state, target_view, drv_path, &closure) {
            tracing::error!(view = %target_view, drv = %drv_path, error = %e, "failed to create GC roots");
            handle.emit(BuildEventKind::Error {
                drv: drv_path.to_string(),
                exit_code: None,
                log_tail: format!("creating GC roots for view '{target_view}': {e}"),
            });
            return;
        }
    }

    tracing::info!(view = %view, drv = %drv_path, duration_secs, outputs = ?outputs, "build completed");

    handle.emit(BuildEventKind::Complete {
        success: true,
        outputs,
        duration_secs,
    });
    guard.mark_complete();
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
    let output = nix_store_command()
        .args(["-q", "--outputs", drv_path])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|e| format!("spawning nix-store -q --outputs: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("nix-store -q --outputs failed: {stderr}"));
    }

    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect())
}

/// Queries the runtime closure of a store path via `nix-store -qR`.
async fn query_closure(store_path: &str) -> Result<Vec<String>, String> {
    let output = nix_store_command()
        .args(["-qR", store_path])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|e| format!("spawning nix-store -qR: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("nix-store -qR failed: {stderr}"));
    }

    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect())
}
