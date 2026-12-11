//! Build handle registry, request deduplication, and per-view concurrency control.

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use tokio::sync::{Notify, Semaphore, broadcast};

use crate::routes::AppState;

use super::events::{BuildEvent, BuildEventKind, LogBuffer};
use super::runner::{root_closure_for_view, run_build};

/// Tracks views that requested a deduplicated build and, once complete, the
/// closure paths to root for late-joining views.
struct ViewRootState {
    views: BTreeSet<String>,
    rooted_closure: Option<Vec<String>>,
}

/// Handle to an active or recently-completed build.
///
/// Observers subscribe to `tx` for live events and read `log_buffer` for
/// history; the combination gives gap-free replay (see
/// [`LogBuffer::events_from`]).
pub struct BuildHandle {
    /// Derivation this handle's build realises.
    pub drv_path: String,
    /// Broadcast channel carrying live build events.
    pub tx: broadcast::Sender<BuildEvent>,
    /// Replay buffer of all events emitted so far (bounded).
    pub log_buffer: Arc<LogBuffer>,
    /// Notified once when the build reaches a terminal state.
    pub done: Arc<Notify>,
    next_id: AtomicU64,
    view_roots: Mutex<ViewRootState>,
}

impl BuildHandle {
    /// Creates a handle with a fresh broadcast channel and empty buffer.
    pub(super) fn new(drv_path: String, initial_view: &str) -> Self {
        let (tx, _) = broadcast::channel(4096);
        let mut views = BTreeSet::new();
        views.insert(initial_view.to_string());
        Self {
            drv_path,
            tx,
            log_buffer: Arc::new(LogBuffer::new()),
            done: Arc::new(Notify::new()),
            next_id: AtomicU64::new(0),
            view_roots: Mutex::new(ViewRootState {
                views,
                rooted_closure: None,
            }),
        }
    }

    /// Registers `view` as a requester of this build. If the build has already
    /// computed and rooted its output closure, returns a clone of that closure
    /// so the caller can immediately create GC roots for `view`.
    pub(super) fn register_view(&self, view: &str) -> Option<Vec<String>> {
        let Ok(mut state) = self.view_roots.lock() else {
            return None;
        };
        let inserted = state.views.insert(view.to_string());
        if inserted {
            state.rooted_closure.clone()
        } else {
            None
        }
    }

    /// Records the completed output closure and returns all requesting views
    /// that need GC roots created.
    pub(super) fn finish_and_take_views(&self, closure: Vec<String>) -> Vec<String> {
        let Ok(mut state) = self.view_roots.lock() else {
            return Vec::new();
        };
        state.rooted_closure = Some(closure);
        state.views.iter().cloned().collect()
    }

    /// Allocates the next per-build event sequence number.
    fn next_event_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Records an event in the replay buffer and broadcasts it to live
    /// subscribers (a send failure just means nobody is listening).
    pub(super) fn emit(&self, kind: BuildEventKind) {
        let event = BuildEvent {
            id: self.next_event_id(),
            kind,
        };
        self.log_buffer.append(event.clone());
        let _ = self.tx.send(event);
    }
}

/// Manages active builds with deduplication and per-view concurrency
/// limits.
///
/// One instance is shared across the whole server (in
/// [`crate::routes::AppState`]). See the [module docs](super) for the
/// overall lifecycle.
pub struct BuildManager {
    /// drv_path -> active build handle.
    builds: RwLock<HashMap<String, Arc<BuildHandle>>>,
    /// Per-view build concurrency semaphore.
    semaphores: RwLock<HashMap<String, Arc<Semaphore>>>,
    /// Number of in-flight builds (for drain coordination).
    pub(super) active_count: AtomicU64,
}

impl Default for BuildManager {
    fn default() -> Self {
        Self::new()
    }
}

impl BuildManager {
    /// Creates an empty manager with no active builds.
    pub fn new() -> Self {
        Self {
            builds: RwLock::new(HashMap::new()),
            semaphores: RwLock::new(HashMap::new()),
            active_count: AtomicU64::new(0),
        }
    }

    /// Returns the semaphore for a view, creating it with `max` permits on
    /// first use. The permit count is fixed at creation; later config
    /// changes do not resize an existing semaphore.
    pub(super) fn view_semaphore(&self, view: &str, max: u32) -> Arc<Semaphore> {
        {
            let Ok(sems) = self.semaphores.read() else {
                tracing::warn!("semaphore lock poisoned, creating ephemeral semaphore");
                return Arc::new(Semaphore::new(max as usize));
            };
            if let Some(s) = sems.get(view) {
                return Arc::clone(s);
            }
        }
        let Ok(mut sems) = self.semaphores.write() else {
            tracing::warn!("semaphore lock poisoned, creating ephemeral semaphore");
            return Arc::new(Semaphore::new(max as usize));
        };
        Arc::clone(
            sems.entry(view.to_string())
                .or_insert_with(|| Arc::new(Semaphore::new(max as usize))),
        )
    }

    /// Returns an existing build handle for this drv, or starts a new
    /// build.
    ///
    /// If a build for `drv_path` is already running (or recently finished
    /// and not yet cleaned up), its handle is returned and no new process
    /// is spawned — concurrent requests for the same derivation share one
    /// build. Otherwise the build task is spawned in the background and a
    /// fresh handle returned. The caller subscribes to the handle's
    /// broadcast channel and replays from its log buffer.
    pub fn get_or_start(
        self: &Arc<Self>,
        state: &Arc<AppState>,
        view: &str,
        drv_path: &str,
    ) -> Arc<BuildHandle> {
        // Check for existing build.
        {
            let Ok(builds) = self.builds.read() else {
                tracing::warn!("builds lock poisoned, starting fresh build handle");
                return Arc::new(BuildHandle::new(drv_path.to_string(), view));
            };
            if let Some(handle) = builds.get(drv_path) {
                tracing::debug!(view = %view, drv = %drv_path, "build deduplicated, joining existing");
                let existing = Arc::clone(handle);
                drop(builds);
                if let Some(closure) = existing.register_view(view)
                    && let Err(err) = root_closure_for_view(state, view, drv_path, &closure)
                {
                    tracing::error!(view = %view, drv = %drv_path, error = %err, "failed to create GC roots for late-joining view");
                }
                return existing;
            }
        }

        // Create a new build handle.
        let handle = Arc::new(BuildHandle::new(drv_path.to_string(), view));
        {
            let Ok(mut builds) = self.builds.write() else {
                tracing::warn!("builds lock poisoned, starting fresh build handle");
                return handle;
            };
            // Double-check after acquiring write lock.
            if let Some(existing) = builds.get(drv_path) {
                tracing::debug!(view = %view, drv = %drv_path, "build deduplicated, joining existing");
                let existing = Arc::clone(existing);
                drop(builds);
                if let Some(closure) = existing.register_view(view)
                    && let Err(err) = root_closure_for_view(state, view, drv_path, &closure)
                {
                    tracing::error!(view = %view, drv = %drv_path, error = %err, "failed to create GC roots for late-joining view");
                }
                return existing;
            }
            builds.insert(drv_path.to_string(), Arc::clone(&handle));
        }

        // Spawn the build task.
        let mgr = Arc::clone(self);
        let state = Arc::clone(state);
        let view = view.to_string();
        let drv = drv_path.to_string();
        let handle_clone = Arc::clone(&handle);

        tokio::spawn(async move {
            run_build(&mgr, &state, &view, &drv, &handle_clone).await;
        });

        handle
    }

    /// Removes a completed build from the map (scheduled by
    /// `schedule_cleanup` after a delay so late joiners can still attach).
    pub(super) fn remove_build(&self, drv_path: &str) {
        let Ok(mut builds) = self.builds.write() else {
            tracing::warn!("builds lock poisoned, cannot remove completed build");
            return;
        };
        builds.remove(drv_path);
    }

    /// Broadcasts a [`BuildEventKind::Drain`] event to all active builds,
    /// telling connected clients the server is shutting down.
    pub fn broadcast_drain(&self) {
        let Ok(builds) = self.builds.read() else {
            tracing::warn!("builds lock poisoned, cannot broadcast drain");
            return;
        };
        for handle in builds.values() {
            handle.emit(BuildEventKind::Drain {
                message: "server shutting down".to_string(),
            });
        }
    }
}
