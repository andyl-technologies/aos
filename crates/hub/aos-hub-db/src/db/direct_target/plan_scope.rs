//! Reuses bounded derived SQL fences while retaining transactional verification.
//!
//! Building a pointer's provenance plan validates every immutable dependency.
//! New Native control requests can reuse two publications' plans for five
//! minutes after plan construction completes. In-flight requests retain their
//! selected plan, while every transaction still executes the exact source,
//! receipt, copy and cardinality fences. No authentication decision or
//! successful mutation is cached. A failed direct transaction discards the
//! shared plan.
//!
//! On native builds, plan construction runs on a detached Tokio task bounded by
//! a safety timeout (`BUILD_TIMEOUT`) so dropping a caller future at a request
//! deadline does not discard in-flight progress: the detached task finishes
//! populating the shared cell for the next retry while concurrent callers
//! coalesce on the single build. Failed or timed-out builds are never cached,
//! and explicit invalidation aborts and discards any superseded build.

use std::future::Future;
use std::sync::Arc;

use anyhow::Result;

use super::super::Database;
use crate::backend::CheckedStatement;

#[cfg(not(target_arch = "wasm32"))]
use std::{cell::RefCell, sync::Mutex, time::Duration};

#[cfg(not(target_arch = "wasm32"))]
const PLAN_TTL: Duration = Duration::from_secs(300);

/// Safety timeout for a detached provenance plan build so a wedged backend
/// cannot leak a background task indefinitely.
#[cfg(not(target_arch = "wasm32"))]
const BUILD_TIMEOUT: Duration = Duration::from_secs(120);

#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone)]
struct BuiltPlan {
    completed: tokio::time::Instant,
    statements: Arc<[CheckedStatement]>,
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone)]
enum BuildOutcome {
    Ready(BuiltPlan),
    Failed(String),
}

#[cfg(not(target_arch = "wasm32"))]
enum PlanState {
    Idle,
    Building {
        rx: tokio::sync::watch::Receiver<Option<BuildOutcome>>,
        abort: tokio::task::AbortHandle,
    },
    Ready(BuiltPlan),
    Invalidated,
}

#[cfg(not(target_arch = "wasm32"))]
struct PlanCellInner {
    state: Mutex<PlanState>,
}

#[cfg(not(target_arch = "wasm32"))]
type PlanCell = Arc<PlanCellInner>;

#[cfg(not(target_arch = "wasm32"))]
impl PlanCellInner {
    fn new() -> PlanCell {
        Arc::new(Self {
            state: Mutex::new(PlanState::Idle),
        })
    }

    fn is_invalidated(&self) -> bool {
        self.state
            .lock()
            .map(|guard| matches!(*guard, PlanState::Invalidated))
            .unwrap_or(true)
    }

    fn invalidate(&self) {
        let Ok(mut guard) = self.state.lock() else {
            return;
        };
        if let PlanState::Building { abort, .. } =
            std::mem::replace(&mut *guard, PlanState::Invalidated)
        {
            abort.abort();
        }
    }
}

/// Ensures that an aborted or panicking detached build never leaves its cell
/// wedged in [`PlanState::Building`].
#[cfg(not(target_arch = "wasm32"))]
struct BuildCleanupGuard {
    cell: PlanCell,
    cache_slots: Arc<Mutex<Vec<CachedPlan>>>,
    disarmed: bool,
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for BuildCleanupGuard {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        if let Ok(mut guard) = self.cell.state.lock()
            && matches!(*guard, PlanState::Building { .. })
        {
            *guard = PlanState::Invalidated;
        }
        if let Ok(mut selected) = self.cache_slots.lock() {
            selected.retain(|entry| !Arc::ptr_eq(&entry.statements, &self.cell));
        }
    }
}

/// Retains two bounded derived SQL plans, never a permission or mutation result.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Default)]
pub(in crate::db) struct PublicationPlanCache {
    selected: Arc<Mutex<Vec<CachedPlan>>>,
}

#[cfg(not(target_arch = "wasm32"))]
struct CachedPlan {
    publication: String,
    started: tokio::time::Instant,
    statements: PlanCell,
}

#[cfg(not(target_arch = "wasm32"))]
impl CachedPlan {
    /// Completed plans expire `PLAN_TTL` after `build()` finishes so slow plan
    /// construction never consumes the reuse window. Uninitialized cells keep
    /// a safety bound from selection so in-flight builds coalesce without
    /// retaining abandoned failed slots indefinitely.
    fn is_fresh(&self) -> bool {
        let Ok(guard) = self.statements.state.lock() else {
            return false;
        };
        match &*guard {
            PlanState::Ready(built) => built.completed.elapsed() < PLAN_TTL,
            PlanState::Idle | PlanState::Building { .. } => self.started.elapsed() < PLAN_TTL,
            PlanState::Invalidated => false,
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl PublicationPlanCache {
    fn select(&self, publication: &str) -> PlanCell {
        let Ok(mut selected) = self.selected.lock() else {
            return PlanCellInner::new();
        };
        selected.retain(CachedPlan::is_fresh);
        if let Some(index) = selected
            .iter()
            .position(|plan| plan.publication == publication)
        {
            let plan = selected.remove(index);
            let statements = Arc::clone(&plan.statements);
            selected.push(plan);
            return statements;
        }

        // Concurrent publications must not evict one another on every request.
        // A third publication replaces the least recently selected plan.
        if selected.len() == 2 {
            selected.remove(0);
        }
        let statements = PlanCellInner::new();
        selected.push(CachedPlan {
            publication: publication.to_owned(),
            started: tokio::time::Instant::now(),
            statements: Arc::clone(&statements),
        });
        statements
    }

    fn invalidate(&self) {
        let Ok(mut selected) = self.selected.lock() else {
            return;
        };
        for entry in selected.drain(..) {
            entry.statements.invalidate();
        }
    }

    fn invalidate_publication(&self, publication: &str) {
        let Ok(mut selected) = self.selected.lock() else {
            return;
        };
        let mut retained = Vec::with_capacity(selected.len());
        for entry in selected.drain(..) {
            if entry.publication == publication {
                entry.statements.invalidate();
            } else {
                retained.push(entry);
            }
        }
        *selected = retained;
    }
}

#[cfg(not(target_arch = "wasm32"))]
struct PublicationPlan {
    database: usize,
    publication: String,
    statements: PlanCell,
}

#[cfg(not(target_arch = "wasm32"))]
tokio::task_local! {
    static PLAN: RefCell<Option<PublicationPlan>>;
}

impl Database {
    /// Discards derived SQL after a failed transaction without replaying effects.
    pub(crate) fn invalidate_direct_dependency_plan(&self) {
        #[cfg(not(target_arch = "wasm32"))]
        self.direct_dependency_plans.invalidate();
    }

    /// Discards derived SQL for one specific publication without disturbing
    /// unrelated concurrent publications.
    pub(crate) fn invalidate_direct_dependency_plan_for(&self, publication: &str) {
        #[cfg(not(target_arch = "wasm32"))]
        self.direct_dependency_plans
            .invalidate_publication(publication);
        #[cfg(target_arch = "wasm32")]
        let _ = publication;
    }

    /// Shares one bounded derived publication dependency plan during a request.
    ///
    /// The scope retains at most one publication and database identity. Other
    /// publications use ordinary uncached reads. Native requests may reuse the
    /// database handle's two most recent plans for five minutes after
    /// construction completes. This only avoids reloading immutable terminal
    /// originals: every transaction still locks and checks the exact source,
    /// receipt, copy and cardinality pins. Errors pass through unchanged.
    /// Spawned tasks do not inherit the scope. Wasm keeps its ordinary database
    /// path.
    pub async fn with_direct_dependency_plan_scope<F: Future>(request: F) -> F::Output {
        #[cfg(not(target_arch = "wasm32"))]
        {
            PLAN.scope(RefCell::new(None), request).await
        }

        #[cfg(target_arch = "wasm32")]
        request.await
    }
}

#[cfg(not(target_arch = "wasm32"))]
async fn wait_for_outcome(
    mut rx: tokio::sync::watch::Receiver<Option<BuildOutcome>>,
) -> Result<Arc<[CheckedStatement]>> {
    loop {
        if let Some(outcome) = rx.borrow_and_update().clone() {
            return match outcome {
                BuildOutcome::Ready(built) => Ok(built.statements),
                BuildOutcome::Failed(message) => Err(anyhow::anyhow!("{message}")),
            };
        }
        if rx.changed().await.is_err() {
            anyhow::bail!("direct provenance plan build cancelled");
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
enum CellAcquisition {
    Ready(Arc<[CheckedStatement]>),
    Wait(tokio::sync::watch::Receiver<Option<BuildOutcome>>),
    Invalidated,
}

#[cfg(not(target_arch = "wasm32"))]
fn acquire_plan_cell<F, B>(
    cell: &PlanCell,
    cache_slots: &Arc<Mutex<Vec<CachedPlan>>>,
    build: &mut Option<B>,
) -> Result<CellAcquisition>
where
    F: Future<Output = Result<Vec<CheckedStatement>>> + Send + 'static,
    B: FnOnce() -> F,
{
    let mut guard = cell
        .state
        .lock()
        .map_err(|_| anyhow::anyhow!("direct provenance plan cache lock poisoned"))?;
    match &*guard {
        PlanState::Ready(built) => Ok(CellAcquisition::Ready(Arc::clone(&built.statements))),
        PlanState::Building { rx, .. } => Ok(CellAcquisition::Wait(rx.clone())),
        PlanState::Invalidated => Ok(CellAcquisition::Invalidated),
        PlanState::Idle => {
            let build = build
                .take()
                .ok_or_else(|| anyhow::anyhow!("direct provenance plan builder exhausted"))?;
            let (tx, rx) = tokio::sync::watch::channel::<Option<BuildOutcome>>(None);
            let future = build();
            let cell_ref = Arc::clone(cell);
            let slots_ref = Arc::clone(cache_slots);
            let handle = tokio::spawn(async move {
                let mut cleanup = BuildCleanupGuard {
                    cell: Arc::clone(&cell_ref),
                    cache_slots: Arc::clone(&slots_ref),
                    disarmed: false,
                };
                let outcome = match tokio::time::timeout(BUILD_TIMEOUT, future).await {
                    Ok(Ok(statements)) => BuildOutcome::Ready(BuiltPlan {
                        completed: tokio::time::Instant::now(),
                        statements: Arc::from(statements),
                    }),
                    Ok(Err(error)) => BuildOutcome::Failed(format!("{error:#}")),
                    Err(_) => BuildOutcome::Failed(
                        "direct provenance plan build exceeded safety timeout".to_owned(),
                    ),
                };

                match &outcome {
                    BuildOutcome::Ready(built) => {
                        let mut kept = false;
                        if let Ok(mut state) = cell_ref.state.lock()
                            && matches!(*state, PlanState::Building { .. })
                        {
                            *state = PlanState::Ready(built.clone());
                            kept = true;
                        }
                        cleanup.disarmed = true;
                        let published = if kept {
                            outcome
                        } else {
                            BuildOutcome::Failed(
                                "direct provenance plan invalidated during build".to_owned(),
                            )
                        };
                        let _ = tx.send(Some(published));
                    }
                    BuildOutcome::Failed(_) => {
                        if let Ok(mut state) = cell_ref.state.lock()
                            && matches!(*state, PlanState::Building { .. })
                        {
                            *state = PlanState::Invalidated;
                        }
                        if let Ok(mut selected) = slots_ref.lock() {
                            selected.retain(|entry| !Arc::ptr_eq(&entry.statements, &cell_ref));
                        }
                        cleanup.disarmed = true;
                        let _ = tx.send(Some(outcome));
                    }
                }
            });
            let abort = handle.abort_handle();
            *guard = PlanState::Building {
                rx: rx.clone(),
                abort,
            };
            Ok(CellAcquisition::Wait(rx))
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn select_scoped_cell(database: &Database, identity: usize, publication: &str) -> Option<PlanCell> {
    PLAN.try_with(|scope| {
        let mut selected = scope.try_borrow_mut().ok()?;
        let plan = selected.get_or_insert_with(|| PublicationPlan {
            database: identity,
            publication: publication.to_owned(),
            statements: database.direct_dependency_plans.select(publication),
        });
        if plan.database == identity && plan.publication == publication {
            if plan.statements.is_invalidated() {
                plan.statements = database.direct_dependency_plans.select(publication);
            }
            Some(Arc::clone(&plan.statements))
        } else {
            None
        }
    })
    .ok()
    .flatten()
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) async fn publication_plan<F, B>(
    database: &Database,
    publication: &str,
    build: B,
) -> Result<Arc<[CheckedStatement]>>
where
    F: Future<Output = Result<Vec<CheckedStatement>>> + Send + 'static,
    B: FnOnce() -> F,
{
    const MAX_RESELECT_ATTEMPTS: usize = 4;

    // The address distinguishes handles only inside this request. It never
    // crosses a process boundary or substitutes for a SQL identity fence.
    let identity = std::ptr::from_ref(database) as usize;
    let mut build = Some(build);

    for _ in 0..MAX_RESELECT_ATTEMPTS {
        let Some(cell) = select_scoped_cell(database, identity, publication) else {
            let build = build
                .take()
                .ok_or_else(|| anyhow::anyhow!("direct provenance plan builder exhausted"))?;
            return Ok(Arc::from(build().await?));
        };

        match acquire_plan_cell(
            &cell,
            &database.direct_dependency_plans.selected,
            &mut build,
        )? {
            CellAcquisition::Ready(statements) => return Ok(statements),
            CellAcquisition::Wait(rx) => return wait_for_outcome(rx).await,
            CellAcquisition::Invalidated => continue,
        }
    }

    anyhow::bail!("direct provenance plan invalidated")
}

#[cfg(target_arch = "wasm32")]
pub(super) async fn publication_plan<F, B>(
    _database: &Database,
    _publication: &str,
    build: B,
) -> Result<Arc<[CheckedStatement]>>
where
    F: Future<Output = Result<Vec<CheckedStatement>>>,
    B: FnOnce() -> F,
{
    Ok(Arc::from(build().await?))
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
