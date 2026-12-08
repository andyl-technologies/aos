//! Process-neutral production-world continuation for QEMU hot fork.
//!
//! A hot-fork child inherits guest memory from each paused source QEMU, but it
//! does not inherit the host scheduler, network, trigger, assertion, selectable,
//! or fault owners. This module captures that complete host continuation at one
//! exact world boundary. The opaque token is the semantic half of a future
//! atomic world-fork transaction; it grants no process launch, child admission,
//! mutable run-directory, or source-template recovery authority.

use super::*;

pub(super) mod disk_basis;
mod native_disk_seal;
mod resource_usage;
use disk_basis::{FileStatFingerprint, ProductionVmHotForkDiskBasis};
use native_disk_seal::ProductionVmHotForkDiskCustody;
pub use resource_usage::ProductionVmHotForkSourceWorldResourceUsage;

const MAXIMUM_HOT_FORK_RING_IMAGE_BYTES: usize = 64 * 1024 * 1024;
const MAXIMUM_HOT_FORK_ROLLBACK_POLLS_PER_NODE: usize = 100;
const HOT_FORK_ROLLBACK_POLL_INTERVAL: Duration = Duration::from_millis(10);

struct HotForkRollbackTarget {
    node: NodeId,
    template_generation: Option<u64>,
}

struct HotForkRollbackReport {
    nodes: Vec<NodeId>,
    diagnostics: BTreeMap<NodeId, String>,
}

/// Prepared, stopped production source world at one exact scheduler boundary.
///
/// The capability owns the complete lifecycle while every retained source is
/// prepared at the same captured scheduler boundary. QEMU nodes, generation
/// leases, run directories, the enclosing run lock, resource guards, and the
/// host continuation cannot be detached from one another through this API.
#[must_use = "install the complete source world or recover every prepared QEMU source"]
pub struct ProductionVmHotForkSourceWorld {
    lifecycle: Option<Box<ProductionVmLifecycleLoop>>,
    continuation: ProductionVmHotForkWorldContinuation,
    prepared: Vec<QemuNodeSetPreparedHotForkTemplate>,
    disk_custody: BTreeMap<NodeId, Arc<ProductionVmHotForkDiskCustody>>,
    frozen_mutable_stats: BTreeMap<NodeId, (FileStatFingerprint, FileStatFingerprint)>,
    source_graph_authenticated: bool,
    poisoned: bool,
}

impl ProductionVmHotForkSourceWorld {
    /// Marks this source world poisoned so its destructor skips rollback
    /// teardown while still freeing owned memory and closing handles cleanly.
    pub(crate) fn poison(&mut self) {
        self.poisoned = true;
    }

    /// Returns the captured process-neutral world continuation.
    pub const fn continuation(&self) -> &ProductionVmHotForkWorldContinuation {
        &self.continuation
    }

    /// Replaces one immutable-root identity for construction-failure tests.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError`] when `node` is absent from the captured
    /// world continuation.
    #[cfg(any(test, feature = "test-support"))]
    pub fn replace_immutable_root_for_test(
        &mut self,
        node: &NodeId,
        root: ContentHash,
    ) -> Result<(), LifecycleApiError> {
        let retained = self
            .continuation
            .hot_attachment_mut()
            .ok_or_else(|| {
                loop_factory_error("hot-fork continuation lost its hot tier attachment")
            })?
            .immutable_root_images
            .get_mut(node)
            .ok_or_else(|| loop_factory_error("test immutable-root node is absent"))?;
        *retained = root;
        Ok(())
    }

    /// Marks the source as having crossed its canonical initial boundary.
    ///
    /// This simulates a later pause with the same decision schedule so
    /// cross-crate admission tests can prove that configuration identity alone
    /// does not authorize source reuse.
    #[cfg(any(test, feature = "test-support"))]
    pub fn mark_reuse_boundary_advanced_for_test(&mut self) {
        self.continuation
            .frozen
            .frozen_arena
            .initial_lifecycle_observations_pending = false;
    }

    /// Replaces the captured scheduler for cross-crate boundary-refusal tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn replace_scheduler_for_test(&mut self, scheduler: SingleSchedulerCheckpoint) {
        self.continuation.frozen.frozen_arena.scheduler = Arc::new(scheduler);
        if let Some(hot) = self.continuation.hot_attachment_mut() {
            hot.hot_fork_scheduler = None;
        }
    }

    /// Mints a process-neutral continuation for one child world.
    ///
    /// The retained sources and their enclosing production lifecycle remain
    /// owned by this source-world capability. The returned continuation has no
    /// process, descriptor, run-directory, lease, or resource-guard authority.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when any retained source no longer matches
    /// its process incarnation or exact prepared transaction generation, or
    /// when the copied continuation fails its complete-state validation.
    pub fn fork_continuation(
        &mut self,
    ) -> Result<ProductionVmHotForkWorldContinuation, SchedulerError> {
        self.validate_source_ownership()?;

        let continuation = self.continuation.try_clone_for_branch()?;
        continuation.validate_complete_internal_state()?;
        Ok(continuation)
    }

    /// Borrows one retained source through a narrow operational capability.
    ///
    /// The source stays installed in the complete lifecycle. The loan exposes
    /// only fork and ordered source-side child reconciliation operations, and
    /// every QMP exchange revalidates the source process and transaction
    /// generation bound during preparation.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when `node` was not prepared, the lifecycle
    /// owner is unavailable, or the exact source identity cannot be validated.
    pub fn prepared_source(
        &mut self,
        node: &NodeId,
    ) -> Result<QemuNodeSetPreparedHotForkSource<'_>, SchedulerError> {
        self.validate_source_ownership()?;
        let prepared = self
            .prepared
            .iter()
            .find(|prepared| prepared.node() == node)
            .ok_or_else(|| {
                hot_fork_boundary_error(format!(
                    "production hot-fork source world has no prepared node `{}`",
                    node.name
                ))
            })?;
        let lifecycle = self.lifecycle.as_deref_mut().ok_or_else(|| {
            hot_fork_boundary_error("production hot-fork source world lost its lifecycle owner")
        })?;
        lifecycle
            .authority
            .inner
            .backend_mut()
            .prepared_hot_fork_source(prepared)
            .map_err(|error| {
                hot_fork_boundary_error(format!(
                    "authenticate retained hot-fork source `{}`: {error}",
                    node.name
                ))
            })
    }

    /// Runs one operation for every prepared source on concurrent host workers.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the lifecycle owner is unavailable, an
    /// operation does not name the exact prepared roster, source validation
    /// fails, or a worker panics.
    pub fn map_prepared_sources_concurrent<D, T, O>(
        &mut self,
        operations: Vec<(NodeId, D)>,
        operation: O,
    ) -> Result<Vec<(NodeId, T)>, SchedulerError>
    where
        D: Send,
        T: Send,
        O: for<'a> Fn(QemuNodeSetPreparedHotForkSource<'a>, D) -> T + Send + Sync,
    {
        self.validate_source_ownership()?;
        let lifecycle = self.lifecycle.as_deref_mut().ok_or_else(|| {
            hot_fork_boundary_error("production hot-fork source world lost its lifecycle owner")
        })?;
        lifecycle
            .authority
            .inner
            .backend_mut()
            .map_prepared_hot_fork_sources_concurrent(&self.prepared, operations, operation)
            .map_err(|error| {
                hot_fork_boundary_error(format!(
                    "launch prepared hot-fork sources concurrently: {error}"
                ))
            })
    }

    /// Returns the launch resource profile bound to one prepared source.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when `node` is absent from the prepared
    /// source-world roster.
    pub fn prepared_launch_resources(
        &self,
        node: &NodeId,
    ) -> Result<QemuLaunchResourceRequirements, SchedulerError> {
        self.prepared
            .iter()
            .find(|prepared| prepared.node() == node)
            .map(QemuNodeSetPreparedHotForkTemplate::launch_resources)
            .ok_or_else(|| {
                hot_fork_boundary_error(format!(
                    "production hot-fork source world has no prepared node `{}`",
                    node.name
                ))
            })
    }

    /// Borrows one source during ordered child reconciliation.
    ///
    /// The loan authenticates the same source process and active transaction
    /// generation captured at preparation while permitting branch-private
    /// resources to have entered their ordered release sequence.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when `node` was not prepared, the lifecycle
    /// owner is unavailable, or the retained transaction identity changed.
    pub fn retained_source(
        &mut self,
        node: &NodeId,
    ) -> Result<QemuNodeSetPreparedHotForkSource<'_>, SchedulerError> {
        let prepared = self
            .prepared
            .iter()
            .find(|prepared| prepared.node() == node)
            .ok_or_else(|| {
                hot_fork_boundary_error(format!(
                    "production hot-fork source world has no retained node `{}`",
                    node.name
                ))
            })?;
        let lifecycle = self.lifecycle.as_deref_mut().ok_or_else(|| {
            hot_fork_boundary_error("production hot-fork source world lost its lifecycle owner")
        })?;
        lifecycle
            .authority
            .inner
            .backend_mut()
            .retained_hot_fork_source(prepared)
            .map_err(|error| {
                hot_fork_boundary_error(format!(
                    "authenticate reconciling hot-fork source `{}`: {error}",
                    node.name
                ))
            })
    }

    /// Returns a fully prepared reusable source world.
    ///
    /// A world that still owns its complete prepared transaction is returned
    /// unchanged. A reconciled child transaction is first rolled back to its
    /// stopped lifecycle and then prepared again, minting fresh exact tokens
    /// and branch-resource generations for the next fork.
    ///
    /// # Errors
    ///
    /// Returns [`ProductionVmHotForkSourceWorldPreparationFailure`] retaining
    /// the source lifecycle when rollback or renewed preparation fails.
    pub fn into_reusable(
        mut self,
    ) -> Result<Self, ProductionVmHotForkSourceWorldPreparationFailure> {
        if self.validate_source_ownership().is_ok() {
            return Ok(self);
        }

        // Template rollback does not undo the sealed block graph. Keep the
        // original file authority and revalidate its actual native receipt
        // before preparing another transaction on this same stopped source.
        let disk_custody = std::mem::take(&mut self.disk_custody);
        self.recover()?
            .prepare_hot_fork_source_world_with_disk_custody(disk_custody)
    }

    /// Aborts every retained-template transaction and recovers the lifecycle.
    ///
    /// # Errors
    ///
    /// Returns [`ProductionVmHotForkSourceWorldPreparationFailure`] retaining
    /// the complete world when any source rollback cannot be authenticated as
    /// complete within the finite rollback bound.
    pub fn recover(
        self,
    ) -> Result<ProductionVmLifecycleLoop, ProductionVmHotForkSourceWorldPreparationFailure> {
        self.recover_inner(true)
    }

    fn recover_inner(
        mut self,
        restore_ram_paging: bool,
    ) -> Result<ProductionVmLifecycleLoop, ProductionVmHotForkSourceWorldPreparationFailure> {
        let Some(mut lifecycle) = self.lifecycle.take() else {
            return Err(
                ProductionVmHotForkSourceWorldPreparationFailure::new_without_lifecycle(
                    "prepared source world lost its lifecycle owner",
                ),
            );
        };
        let targets = self
            .prepared
            .iter()
            .map(|prepared| HotForkRollbackTarget {
                node: prepared.node().clone(),
                template_generation: Some(prepared.template_generation()),
            })
            .collect::<Vec<_>>();
        let rollback = rollback_hot_fork_sources(&mut lifecycle, &targets);
        if rollback.nodes.is_empty() {
            self.prepared.clear();
            if restore_ram_paging && let Some(paging) = lifecycle.authority.ram_paging.as_mut() {
                for target in &targets {
                    if let Err(error) = paging.restore_node_before_resume(
                        &target.node,
                        &mut lifecycle.caches.ram_paging_stats,
                    ) {
                        return Err(ProductionVmHotForkSourceWorldPreparationFailure::new(
                            *lifecycle,
                            format!(
                                "restore paged host RAM for recovered source `{}`: {error}",
                                target.node.name
                            ),
                            vec![target.node.clone()],
                        ));
                    }
                }
            }
            return Ok(*lifecycle);
        }
        self.prepared.clear();
        Err(
            ProductionVmHotForkSourceWorldPreparationFailure::with_rollback(
                *lifecycle,
                "one or more prepared sources did not complete rollback",
                rollback,
            ),
        )
    }

    /// Reaps every retained source and releases the complete production world.
    ///
    /// This is the irreversible hot-to-exact/thin demotion boundary. Prepared
    /// transactions are first rolled back, then the ordinary production
    /// lifecycle shutdown attests process reap, lease release, launcher
    /// release, and clean run-state persistence. A lifecycle whose shutdown
    /// cannot be attested is retained for the daemon process lifetime.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError`] when source rollback or production
    /// lifecycle shutdown cannot be authenticated as complete.
    pub fn retire(self) -> Result<(), LifecycleApiError> {
        let mut lifecycle = self
            .recover_inner(false)
            .map_err(|failure| loop_factory_error(failure.to_string()))?;
        if let Err(error) = lifecycle.shutdown() {
            // Best-effort shutdown already ran; drop the lifecycle cleanly so
            // owned handles and Rust heap memory are reclaimed without leaking.
            drop(lifecycle);
            return Err(loop_factory_error(format!(
                "retire production hot-fork source world: {error}"
            )));
        }
        Ok(())
    }

    fn validate_source_ownership(&mut self) -> Result<(), SchedulerError> {
        let lifecycle = self.lifecycle.as_deref_mut().ok_or_else(|| {
            hot_fork_boundary_error("prepared source world lost its lifecycle owner")
        })?;
        for prepared in &self.prepared {
            let node = prepared.node();
            let generation = lifecycle
                .authority
                .node_generations
                .get(node)
                .copied()
                .ok_or_else(|| {
                    hot_fork_boundary_error(format!(
                        "prepared source `{}` has no process generation",
                        node.name
                    ))
                })?;
            let expected = ProductionVmNodeGeneration::new(node.clone(), generation)
                .map_err(|error| hot_fork_boundary_error(error.to_string()))?;
            let lease = lifecycle.authority.node_leases.get(node).ok_or_else(|| {
                hot_fork_boundary_error(format!(
                    "prepared source `{}` has no retained lease",
                    node.name
                ))
            })?;
            if lease.identity() != &expected {
                return Err(hot_fork_boundary_error(format!(
                    "prepared source `{}` lease names another generation",
                    node.name
                )));
            }
            if !lifecycle.authority.node_run_directories.contains_key(node) {
                return Err(hot_fork_boundary_error(format!(
                    "prepared source `{}` has no retained run directory",
                    node.name
                )));
            }
            if !lifecycle.authority.inner.backend().contains(node) {
                return Err(hot_fork_boundary_error(format!(
                    "prepared source `{}` disappeared from the authoritative backend set",
                    node.name
                )));
            }
            let expected_resources = lifecycle
                .caches
                .launch_configs
                .get(node)
                .map(QemuLiveNodeStepGateConfig::resource_requirements)
                .ok_or_else(|| {
                    hot_fork_boundary_error(format!(
                        "prepared source `{}` has no exact launch profile",
                        node.name
                    ))
                })?;
            if prepared.configuration() != self.continuation.configuration().id()
                || prepared.event_log().offset() != self.continuation.event_log_offset()
                || prepared.launch_resources() != expected_resources
            {
                return Err(hot_fork_boundary_error(format!(
                    "prepared source `{}` semantic token differs from the captured world",
                    node.name
                )));
            }
            lifecycle
                .authority
                .inner
                .backend_mut()
                .validate_retained_hot_fork_template(prepared)
                .map_err(|error| {
                    hot_fork_boundary_error(format!(
                        "revalidate prepared source `{}`: {error}",
                        node.name
                    ))
                })?;
            let disk_bases = self
                .continuation
                .hot_attachment()
                .map(|hot| &hot.disk_bases);
            if let Some(custody) = self.disk_custody.get(node) {
                if disk_bases.and_then(|bases| bases.get(node)) != Some(custody.basis())
                    || !custody.current()?
                {
                    return Err(hot_fork_boundary_error(format!(
                        "prepared source `{}` lost its pinned disk basis",
                        node.name
                    )));
                }
                let mutable_unchanged = match self.frozen_mutable_stats.get(node).copied() {
                    Some(stats) => custody.mutable_file_stats_match(stats)?,
                    None => false,
                };
                if self.source_graph_authenticated && mutable_unchanged {
                    // The frozen native source graph was already authenticated
                    // against QEMU after PREPARE, and every immutable and
                    // mutable file's pinned metadata fingerprint is unchanged.
                    custody.validate_source_identity(lifecycle, node)?;
                } else {
                    // PREPARE freezes the writable seal into the retained source.
                    // Its complete frozen graph now authenticates current custody.
                    custody.authenticate_source_graph(
                        lifecycle,
                        node,
                        prepared.template_generation(),
                    )?;
                    self.frozen_mutable_stats
                        .insert(node.clone(), custody.mutable_file_stats()?);
                }
            } else if disk_bases.is_some_and(|bases| bases.contains_key(node)) {
                return Err(hot_fork_boundary_error(format!(
                    "prepared source `{}` lost its disk file custody",
                    node.name
                )));
            }
        }
        self.source_graph_authenticated = true;
        Ok(())
    }
}

impl Drop for ProductionVmHotForkSourceWorld {
    fn drop(&mut self) {
        let Some(mut lifecycle) = self.lifecycle.take() else {
            return;
        };
        if !self.poisoned {
            let targets = self
                .prepared
                .iter()
                .map(|prepared| HotForkRollbackTarget {
                    node: prepared.node().clone(),
                    template_generation: Some(prepared.template_generation()),
                })
                .collect::<Vec<_>>();
            let rollback = rollback_hot_fork_sources(&mut lifecycle, &targets);
            if !rollback.nodes.is_empty() {
                self.poisoned = true;
            }
        }
        // Release source-held template leases and pinned backing-file handles
        // before shutting down so aggregate project-quota cleanup does not see
        // unlinked open inodes, then synchronously reap remaining source
        // processes and release attempt storage before dropping the lifecycle
        // so process exit cannot race a detached quarantine thread.
        self.prepared.clear();
        self.disk_custody.clear();
        lifecycle.shutdown_for_source_drop();
        drop(lifecycle);
    }
}

/// Failed source-world preparation retaining all process and guard authority.
#[must_use = "recover the lifecycle or retain it for fail-closed cleanup"]
pub struct ProductionVmHotForkSourceWorldPreparationFailure {
    lifecycle: Option<Box<ProductionVmLifecycleLoop>>,
    message: String,
    unreconciled_nodes: Vec<NodeId>,
    rollback_diagnostics: BTreeMap<NodeId, String>,
    poisoned: bool,
}

impl ProductionVmHotForkSourceWorldPreparationFailure {
    /// Marks this failure poisoned so its destructor drops retained resources
    /// without attempting duplicate teardown.
    pub(crate) fn poison(&mut self) {
        self.poisoned = true;
    }

    fn new(
        lifecycle: ProductionVmLifecycleLoop,
        message: impl Into<String>,
        unreconciled_nodes: Vec<NodeId>,
    ) -> Self {
        Self {
            lifecycle: Some(Box::new(lifecycle)),
            message: message.into(),
            unreconciled_nodes,
            rollback_diagnostics: BTreeMap::new(),
            poisoned: false,
        }
    }

    fn new_without_lifecycle(message: impl Into<String>) -> Self {
        Self {
            lifecycle: None,
            message: message.into(),
            unreconciled_nodes: Vec::new(),
            rollback_diagnostics: BTreeMap::new(),
            poisoned: false,
        }
    }

    fn with_rollback(
        lifecycle: ProductionVmLifecycleLoop,
        message: impl Into<String>,
        rollback: HotForkRollbackReport,
    ) -> Self {
        Self {
            lifecycle: Some(Box::new(lifecycle)),
            message: message.into(),
            unreconciled_nodes: rollback.nodes,
            rollback_diagnostics: rollback.diagnostics,
            poisoned: false,
        }
    }

    /// Returns sources whose rollback could not be authenticated as complete.
    #[must_use]
    pub fn unreconciled_nodes(&self) -> &[NodeId] {
        &self.unreconciled_nodes
    }

    /// Returns the bounded cleanup diagnostic for each unresolved source.
    #[must_use]
    pub const fn rollback_diagnostics(&self) -> &BTreeMap<NodeId, String> {
        &self.rollback_diagnostics
    }

    /// Recovers the lifecycle only after every prepared source rolled back.
    ///
    /// # Errors
    ///
    /// Returns the unchanged failure while any source still owns unresolved
    /// retained-template state.
    pub fn into_recovered_lifecycle(mut self) -> Result<ProductionVmLifecycleLoop, Self> {
        if self.unreconciled_nodes.is_empty() {
            match self.lifecycle.take() {
                Some(lifecycle) => Ok(*lifecycle),
                None => Err(self),
            }
        } else {
            Err(self)
        }
    }
}

impl std::fmt::Debug for ProductionVmHotForkSourceWorldPreparationFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProductionVmHotForkSourceWorldPreparationFailure")
            .field("message", &self.message)
            .field("unreconciled_nodes", &self.unreconciled_nodes)
            .field("rollback_diagnostics", &self.rollback_diagnostics)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Display for ProductionVmHotForkSourceWorldPreparationFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "prepare production hot-fork source world: {}",
            self.message
        )
    }
}

impl std::error::Error for ProductionVmHotForkSourceWorldPreparationFailure {}

impl Drop for ProductionVmHotForkSourceWorldPreparationFailure {
    fn drop(&mut self) {
        if self.poisoned || self.unreconciled_nodes.is_empty() {
            return;
        }
        self.poisoned = true;
        // Synchronously reap remaining processes and release attempt storage so
        // process exit cannot race detached quarantine cleanup.
        if let Some(mut lifecycle) = self.lifecycle.take() {
            lifecycle.shutdown_for_source_drop();
            drop(lifecycle);
        }
    }
}

mod boundary;

pub use boundary::{
    ProductionVmExactHotForkSourceBoundary, ProductionVmHotForkIoNodeBoundary,
    ProductionVmHotForkIoNodeKind, ProductionVmHotForkNodeBoundary,
    ProductionVmHotForkNodeServiceState,
};

/// Complete process-neutral host continuation captured for one world hot fork.
///
/// Backed by the unified `FrozenRun` carrier (`FrozenRunTierAttachment::Hot`),
/// retaining the exact same `FrozenRunArena` and `JournalPosition` used by the
/// durable exact-checkpoint path. It is process-local and opaque: only the
/// production lifecycle implementation may consume its private state when all
/// node children have been authenticated atomically.
#[must_use = "install the continuation into an atomic child world or discard it before forking"]
pub struct ProductionVmHotForkWorldContinuation {
    frozen: FrozenRun,
}

impl ProductionVmHotForkWorldContinuation {
    pub(super) fn arena(&self) -> &FrozenRunArena {
        &self.frozen.frozen_arena
    }

    pub(super) fn hot_attachment(&self) -> Option<&HotTierAttachment> {
        self.frozen.hot_attachment()
    }

    pub(super) fn hot_attachment_mut(&mut self) -> Option<&mut HotTierAttachment> {
        self.frozen.hot_attachment_mut()
    }

    #[cfg(test)]
    pub(super) fn arena_mut(&mut self) -> &mut FrozenRunArena {
        &mut self.frozen.frozen_arena
    }

    #[cfg(test)]
    pub(super) fn hot_ref(&self) -> &HotTierAttachment {
        self.hot_attachment()
            .unwrap_or_else(|| panic!("hot-fork continuation should hold Hot attachment"))
    }

    #[cfg(test)]
    pub(super) fn hot_mut(&mut self) -> &mut HotTierAttachment {
        self.hot_attachment_mut()
            .unwrap_or_else(|| panic!("hot-fork continuation should hold Hot attachment"))
    }

    /// Returns the non-gating StateRoot v0 verification digest for this continuation.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError::BoundaryViolation`] if canonical encoding fails.
    pub fn state_root_v0(&self) -> Result<StateRootV0, SchedulerError> {
        self.frozen.state_root_v0()
    }

    /// Returns the Run Journal position captured at this hot-fork boundary.
    #[must_use]
    pub const fn journal_position(
        &self,
    ) -> &crucible_engine::scheduler::run_journal::JournalPosition {
        &self.frozen.journal_position
    }

    fn try_clone_for_branch(&self) -> Result<Self, SchedulerError> {
        let hot = self.hot_attachment().ok_or_else(|| {
            hot_fork_boundary_error("hot-fork continuation lost its hot tier attachment")
        })?;
        let frozen_arena = self.frozen.frozen_arena.try_clone_for_branch()?;
        Ok(Self {
            frozen: FrozenRun {
                frozen_arena,
                journal_position: self.frozen.journal_position.clone(),
                tier_attachment: FrozenRunTierAttachment::Hot(Box::new(hot.clone_for_branch())),
            },
        })
    }

    /// Returns the exact modeled configuration inherited by every child.
    #[must_use]
    pub const fn configuration(&self) -> &Configuration {
        &self.frozen.frozen_arena.configuration
    }

    /// Returns the canonical scheduler continuation at the fork boundary.
    #[must_use]
    pub fn scheduler(&self) -> &SingleSchedulerCheckpoint {
        &self.frozen.frozen_arena.scheduler
    }

    /// Returns the exact unified event-log offset at the fork boundary.
    #[must_use]
    pub fn event_log_offset(&self) -> EventLogOffset {
        self.frozen.frozen_arena.scheduler.event_log_offset()
    }

    /// Returns the ordered complete World node boundary set.
    #[must_use]
    pub fn nodes(&self) -> &[ProductionVmHotForkNodeBoundary] {
        self.hot_attachment()
            .map_or(&[], |hot| hot.nodes.as_slice())
    }

    /// Returns the ordered complete World I/O-node continuation inventory.
    #[must_use]
    pub fn io_nodes(&self) -> &[ProductionVmHotForkIoNodeBoundary] {
        self.hot_attachment()
            .map_or(&[], |hot| hot.io_nodes.as_slice())
    }

    /// Returns the fault/network continuation identity paired with the scheduler.
    #[must_use]
    pub fn fault_checkpoint_identity(&self) -> ContentHash {
        self.frozen.frozen_arena.fault_checkpoint.as_ref().map_or(
            ContentHash::from_bytes(b""),
            ProductionFaultRuntimeCheckpoint::id,
        )
    }

    /// Returns the number of authenticated event-log dependency objects.
    #[must_use]
    pub fn event_log_object_count(&self) -> usize {
        self.frozen.frozen_arena.event_log_objects.len()
    }

    /// Returns the number of retained signal-artifact dependency objects.
    #[must_use]
    pub fn signal_artifact_object_count(&self) -> usize {
        self.frozen.frozen_arena.signal_artifact_objects.len()
    }

    /// Returns whether initial lifecycle observations remain to be emitted.
    #[must_use]
    pub const fn initial_lifecycle_observations_pending(&self) -> bool {
        self.frozen
            .frozen_arena
            .initial_lifecycle_observations_pending
    }

    /// Returns the number of node-local selectable continuations.
    #[must_use]
    pub fn selectable_catalog_count(&self) -> usize {
        self.frozen.frozen_arena.selectable_catalog_plans.len()
    }

    /// Returns whether the captured lifecycle already has a terminal verdict.
    #[must_use]
    pub const fn terminal_verdict(&self) -> Option<&QuantumTerminalVerdict> {
        self.frozen.frozen_arena.terminal_verdict.as_ref()
    }

    pub(super) fn validate_complete_internal_state(&self) -> Result<(), SchedulerError> {
        let arena = self.arena();
        let hot = self.hot_attachment().ok_or_else(|| {
            hot_fork_boundary_error("hot-fork continuation lost its hot tier attachment")
        })?;
        if arena.fault_checkpoint.is_none() {
            return Err(hot_fork_boundary_error(
                "hot-fork continuation has no fault runtime checkpoint",
            ));
        }
        if arena
            .scheduler
            .configuration_for(&arena.configuration.def)
            .map_err(|error| SchedulerError::BoundaryViolation {
                message: format!("validate hot-fork scheduler continuation: {error}"),
            })?
            != arena.configuration
        {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "hot-fork scheduler continuation names another configuration",
                ),
            });
        }
        let node_ids = hot
            .nodes
            .iter()
            .map(|boundary| boundary.node.clone())
            .collect::<BTreeSet<_>>();
        if node_ids.len() != hot.nodes.len()
            || arena.node_generations.keys().ne(node_ids.iter())
            || arena.node_service_states.keys().ne(node_ids.iter())
            || hot.immutable_root_images.keys().ne(node_ids.iter())
            || hot.disk_bases.keys().any(|node| !node_ids.contains(node))
            || hot
                .block_bindings
                .keys()
                .any(|node| !node_ids.contains(node))
            || hot
                .ninep_bindings
                .keys()
                .any(|node| !node_ids.contains(node))
        {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from("hot-fork node continuation is incomplete"),
            });
        }
        let active_nodes = arena
            .node_service_states
            .iter()
            .filter_map(|(node, state)| {
                (*state != ProductionNodeServiceState::PermanentlyFailed).then_some(node)
            })
            .collect::<BTreeSet<_>>();
        let failed_nodes = arena
            .node_service_states
            .iter()
            .filter_map(|(node, state)| {
                (*state == ProductionNodeServiceState::PermanentlyFailed).then_some(node)
            })
            .collect::<BTreeSet<_>>();
        if hot.active_host_io.keys().collect::<BTreeSet<_>>() != active_nodes
            || arena.failed_host_io.keys().collect::<BTreeSet<_>>() != failed_nodes
            || arena
                .failed_host_io
                .iter()
                .any(|(node, failed)| failed.fingerprint.node != *node)
        {
            return Err(hot_fork_boundary_error(
                "hot-fork host-I/O owner partition is incomplete",
            ));
        }
        let mut io_nodes = BTreeSet::new();
        for boundary in &hot.io_nodes {
            let service_state = arena
                .node_service_states
                .get(&boundary.owner)
                .copied()
                .ok_or_else(|| hot_fork_boundary_error("hot-fork I/O owner is unknown"))?;
            let checkpoint = match service_state {
                ProductionNodeServiceState::Running | ProductionNodeServiceState::PoweredOff => {
                    hot.active_host_io.get(&boundary.owner)
                }
                ProductionNodeServiceState::PermanentlyFailed => arena
                    .failed_host_io
                    .get(&boundary.owner)
                    .map(|failed| &failed.host_io),
            }
            .ok_or_else(|| hot_fork_boundary_error("hot-fork I/O owner checkpoint disappeared"))?;
            let identity = checkpoint.canonical_identity().map_err(|error| {
                hot_fork_boundary_error(format!("authenticate hot-fork host I/O: {error}"))
            })?;
            if !io_nodes.insert(&boundary.node)
                || boundary.owner_service_state
                    != ProductionVmHotForkNodeServiceState::from(service_state)
                || boundary.owner_checkpoint_binding != checkpoint.execution_binding()
                || boundary.owner_checkpoint_identity != identity
            {
                return Err(hot_fork_boundary_error(
                    "hot-fork I/O boundary disagrees with its owner checkpoint",
                ));
            }
        }
        for boundary in &hot.nodes {
            let generation = arena
                .node_generations
                .get(&boundary.node)
                .copied()
                .ok_or_else(|| hot_fork_boundary_error("hot-fork node generation disappeared"))?;
            let service_state = arena
                .node_service_states
                .get(&boundary.node)
                .copied()
                .ok_or_else(|| hot_fork_boundary_error("hot-fork node state disappeared"))?;
            let retained =
                boundary.service_state != ProductionVmHotForkNodeServiceState::PermanentlyFailed;
            if generation != boundary.generation
                || ProductionVmHotForkNodeServiceState::from(service_state)
                    != boundary.service_state
                || boundary.physical_time.is_some() != retained
                || boundary.process.is_some() != retained
            {
                return Err(SchedulerError::BoundaryViolation {
                    message: format!(
                        "hot-fork node boundary for `{}` disagrees with its retained world state",
                        boundary.node.name
                    ),
                });
            }
        }
        if arena
            .scheduler
            .event_log_segment_dependencies()
            .iter()
            .any(|identity| !arena.event_log_objects.contains_key(identity))
        {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from("hot-fork event-log dependency closure is incomplete"),
            });
        }
        let _retained_semantic_state = (
            &arena.trigger_state,
            &arena.assertion_state,
            &arena.terminal_cause,
            &arena.branch,
            &arena.recorded_controls,
        );
        Ok(())
    }

    pub(super) fn validate_world_io(&self, world: &World) -> Result<(), SchedulerError> {
        let arena = self.arena();
        let hot = self.hot_attachment().ok_or_else(|| {
            hot_fork_boundary_error("hot-fork continuation lost its hot tier attachment")
        })?;
        let expected = hot_fork_io_node_boundaries(
            world,
            &arena.node_service_states,
            &hot.active_host_io,
            &arena.failed_host_io,
        )?;
        if expected != hot.io_nodes {
            return Err(hot_fork_boundary_error(
                "hot-fork I/O-node inventory differs from the scenario World",
            ));
        }
        Ok(())
    }

    pub(super) fn into_restore_parts(
        self,
        node_generations: BTreeMap<NodeId, u64>,
        run_state_root: impl Into<PathBuf>,
    ) -> Result<ProductionVmHotForkRestoreParts, LifecycleApiError> {
        let FrozenRun {
            frozen_arena: arena,
            journal_position,
            tier_attachment,
        } = self.frozen;
        let FrozenRunTierAttachment::Hot(hot) = tier_attachment else {
            return Err(loop_factory_error(
                "hot-fork continuation lost its hot tier attachment",
            ));
        };
        let hot = *hot;
        let config = hot.config.with_run_state_root(run_state_root);
        let checkpoint = ProductionVmExactCheckpointSet {
            identity: arena.configuration.id(),
            configuration: arena.configuration,
            scheduler: arena.scheduler,
            event_log_objects: arena.event_log_objects,
            signal_artifact_objects: arena.signal_artifact_objects,
            trigger_state: arena.trigger_state,
            assertion_state: arena.assertion_state,
            terminal_verdict: arena.terminal_verdict,
            terminal_cause: arena.terminal_cause,
            initial_lifecycle_observations_pending: arena.initial_lifecycle_observations_pending,
            branch: arena.branch,
            recorded_controls: (*arena.recorded_controls).clone(),
            selectable_catalog_plans: arena.selectable_catalog_plans,
            fault_checkpoint: arena.fault_checkpoint,
            targets: BTreeMap::new(),
            failed_host_io: arena.failed_host_io,
            node_generations,
            node_service_states: arena.node_service_states,
            repository_restore: None,
        };
        Ok(ProductionVmHotForkRestoreParts {
            config,
            checkpoint,
            immutable_root_images: hot.immutable_root_images,
            disk_bases: hot.disk_bases,
            block_bindings: hot.block_bindings,
            ninep_bindings: hot.ninep_bindings,
            active_host_io: hot.active_host_io,
            scheduler_identity: hot.scheduler_identity,
            hot_fork_scheduler: hot.hot_fork_scheduler,
            journal_position: Some(journal_position),
            inherited_exact_ram_rebase: hot.inherited_exact_ram_rebase,
        })
    }
}

fn scheduler_checkpoint_identity(
    scheduler: &SingleSchedulerCheckpoint,
) -> Result<ContentHash, SchedulerError> {
    scheduler
        .canonical_bytes()
        .map(|bytes| ContentHash::from_bytes(&bytes))
        .map_err(|error| {
            hot_fork_boundary_error(format!(
                "encode hot-fork scheduler continuation identity: {error}"
            ))
        })
}

fn hot_fork_io_node_boundaries(
    world: &World,
    node_service_states: &BTreeMap<NodeId, ProductionNodeServiceState>,
    active_host_io: &BTreeMap<NodeId, QemuHostIoCheckpoint>,
    failed_host_io: &BTreeMap<NodeId, ProductionFailedNodeState>,
) -> Result<Vec<ProductionVmHotForkIoNodeBoundary>, SchedulerError> {
    let mut boundaries = Vec::new();
    boundaries
        .try_reserve_exact(world.io_nodes().count())
        .map_err(|_| hot_fork_boundary_error("reserve hot-fork I/O-node inventory"))?;

    for (owner, service_state) in node_service_states {
        let checkpoint = match service_state {
            ProductionNodeServiceState::Running | ProductionNodeServiceState::PoweredOff => {
                active_host_io.get(owner)
            }
            ProductionNodeServiceState::PermanentlyFailed => {
                failed_host_io.get(owner).map(|failed| &failed.host_io)
            }
        }
        .ok_or_else(|| {
            hot_fork_boundary_error(format!(
                "hot-fork host-I/O owner `{}` has no checkpoint",
                owner.name
            ))
        })?;
        let expected_block = world
            .io_nodes()
            .any(|node| node.owner == *owner && matches!(node.kind, WorldIoNodeKind::Block { .. }));
        let expected_ninep = world
            .io_nodes()
            .any(|node| node.owner == *owner && matches!(node.kind, WorldIoNodeKind::NineP { .. }));
        if checkpoint.block().is_some() != expected_block
            || checkpoint.ninep().is_some() != expected_ninep
        {
            return Err(hot_fork_boundary_error(format!(
                "hot-fork host-I/O topology differs for `{}`",
                owner.name
            )));
        }
    }

    for node in world.io_nodes() {
        let service_state = node_service_states
            .get(&node.owner)
            .copied()
            .ok_or_else(|| {
                hot_fork_boundary_error(format!(
                    "hot-fork I/O node `{}` has no owner service state",
                    node.id.name
                ))
            })?;
        let checkpoint = match service_state {
            ProductionNodeServiceState::Running | ProductionNodeServiceState::PoweredOff => {
                active_host_io.get(&node.owner)
            }
            ProductionNodeServiceState::PermanentlyFailed => failed_host_io
                .get(&node.owner)
                .map(|failed| &failed.host_io),
        }
        .ok_or_else(|| hot_fork_boundary_error("hot-fork I/O owner checkpoint disappeared"))?;
        let (kind, immutable_artifact) = match &node.kind {
            WorldIoNodeKind::Block {
                base_image,
                base_length,
                ..
            } => {
                let block = checkpoint.block().ok_or_else(|| {
                    hot_fork_boundary_error(format!(
                        "hot-fork block node `{}` has no block continuation",
                        node.id.name
                    ))
                })?;
                if block.base_image() != base_image.hash() || block.device_length() != *base_length
                {
                    return Err(hot_fork_boundary_error(format!(
                        "hot-fork block continuation differs for `{}`",
                        node.id.name
                    )));
                }
                (ProductionVmHotForkIoNodeKind::Block, base_image.hash())
            }
            WorldIoNodeKind::NineP { tree, .. } => {
                let ninep = checkpoint.ninep().ok_or_else(|| {
                    hot_fork_boundary_error(format!(
                        "hot-fork 9p node `{}` has no 9p continuation",
                        node.id.name
                    ))
                })?;
                if ninep.tree() != tree.hash() {
                    return Err(hot_fork_boundary_error(format!(
                        "hot-fork 9p continuation differs for `{}`",
                        node.id.name
                    )));
                }
                (ProductionVmHotForkIoNodeKind::NineP, tree.hash())
            }
        };
        let owner_checkpoint_identity = checkpoint.canonical_identity().map_err(|error| {
            hot_fork_boundary_error(format!(
                "authenticate host-I/O checkpoint for `{}`: {error}",
                node.owner.name
            ))
        })?;
        boundaries.push(ProductionVmHotForkIoNodeBoundary {
            node: node.id.clone(),
            owner: node.owner.clone(),
            kind,
            immutable_artifact,
            owner_service_state: service_state.into(),
            owner_checkpoint_binding: checkpoint.execution_binding(),
            owner_checkpoint_identity,
        });
    }
    Ok(boundaries)
}

impl ProductionVmLifecycleLoop {
    /// Releases reaped child-world process loans before source-world recovery.
    ///
    /// This operation is valid after complete lifecycle shutdown and final
    /// child reconciliation. It drops the modeled node channels that retain
    /// non-owning source-process references; lifecycle metadata and generation
    /// leases remain available for failure containment.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError`] when shutdown is incomplete or any modeled
    /// child has not reached terminal reap.
    pub fn release_reaped_hot_fork_process_loans(&mut self) -> Result<(), LifecycleApiError> {
        if !self.authority.run_manifest.clean_shutdown {
            return Err(loop_factory_error(
                "cannot release hot-fork process loans before lifecycle shutdown",
            ));
        }
        self.authority
            .inner
            .backend_mut()
            .release_reaped_nodes()
            .map_err(|error| {
                loop_factory_error(format!("release reaped hot-fork process loans: {error}"))
            })
    }

    /// Prepares every retained QEMU source as one failure-atomic source world.
    ///
    /// The lifecycle is consumed before preparation begins. Each per-node
    /// preparation token binds the captured configuration, event-log prefix,
    /// resource profile, and exact source process incarnation. No QEMU node or
    /// generation lease is extracted from the lifecycle in this phase.
    ///
    /// # Errors
    ///
    /// Returns [`ProductionVmHotForkSourceWorldPreparationFailure`] retaining
    /// the lifecycle and every process/resource authority when continuation
    /// capture, ownership validation, source preparation, or rollback fails.
    pub fn prepare_hot_fork_source_world(
        self,
    ) -> Result<ProductionVmHotForkSourceWorld, ProductionVmHotForkSourceWorldPreparationFailure>
    {
        self.prepare_hot_fork_source_world_with_disk_custody(BTreeMap::new())
    }

    fn prepare_hot_fork_source_world_with_disk_custody(
        mut self,
        retained_disk_custody: BTreeMap<NodeId, Arc<ProductionVmHotForkDiskCustody>>,
    ) -> Result<ProductionVmHotForkSourceWorld, ProductionVmHotForkSourceWorldPreparationFailure>
    {
        let continuation = match self.capture_hot_fork_world_continuation() {
            Ok(continuation) => continuation,
            Err(error) => {
                return Err(ProductionVmHotForkSourceWorldPreparationFailure::new(
                    self,
                    error.to_string(),
                    Vec::new(),
                ));
            }
        };
        self.prepare_hot_fork_source_world_from_continuation(continuation, retained_disk_custody)
    }

    /// Re-adopts a reconstructed child world and prepares it as a descendant template.
    ///
    /// The method captures the immutable host continuation before mutating any
    /// QEMU lifecycle identity. Every live child must then authenticate and
    /// consume its inherited reconstruction plan. Only after all nodes retain
    /// the same process and boundary identities does ordinary template
    /// preparation re-run the complete barrier and resource validation.
    ///
    /// # Errors
    ///
    /// Returns [`ProductionVmHotForkSourceWorldPreparationFailure`] with the
    /// lifecycle when continuation capture, child re-adoption, boundary
    /// revalidation, template preparation, or rollback fails.
    pub fn promote_hot_fork_child_source_world(
        mut self,
    ) -> Result<ProductionVmHotForkSourceWorld, ProductionVmHotForkSourceWorldPreparationFailure>
    {
        let continuation = match self.capture_hot_fork_world_continuation() {
            Ok(continuation) => continuation,
            Err(error) => {
                return Err(ProductionVmHotForkSourceWorldPreparationFailure::new(
                    self,
                    error.to_string(),
                    Vec::new(),
                ));
            }
        };
        let retained_nodes = continuation
            .nodes()
            .iter()
            .filter(|boundary| {
                boundary.service_state() != ProductionVmHotForkNodeServiceState::PermanentlyFailed
            })
            .map(|boundary| boundary.node().clone())
            .collect::<Vec<_>>();
        if let Err(error) = validate_retained_source_ownership(&self, &retained_nodes) {
            return Err(ProductionVmHotForkSourceWorldPreparationFailure::new(
                self,
                error.to_string(),
                Vec::new(),
            ));
        }
        for node in &retained_nodes {
            let working_directory = match self
                .authority
                .node_leases
                .get_mut(node)
                .ok_or_else(|| {
                    hot_fork_boundary_error(format!(
                        "retained hot-fork child `{}` has no generation lease",
                        node.name
                    ))
                })
                .and_then(|lease| {
                    lease
                        .open_hot_fork_adoption_directory()
                        .map_err(|error| hot_fork_boundary_error(error.to_string()))
                }) {
                Ok(directory) => directory,
                Err(error) => {
                    return Err(ProductionVmHotForkSourceWorldPreparationFailure::new(
                        self,
                        format!(
                            "open adoption working directory for child `{}`: {error}",
                            node.name
                        ),
                        retained_nodes.clone(),
                    ));
                }
            };
            if let Err(error) = self
                .authority
                .inner
                .backend_mut()
                .adopt_hot_fork_child_as_template_source(node, working_directory)
            {
                return Err(ProductionVmHotForkSourceWorldPreparationFailure::new(
                    self,
                    format!("re-adopt reconstructed child `{}`: {error}", node.name),
                    retained_nodes.clone(),
                ));
            }
        }
        let after = self.hot_fork_node_boundaries();
        if after.as_deref() != Ok(continuation.nodes()) {
            let message = after.map_or_else(
                |error| format!("revalidate re-adopted child world: {error}"),
                |_boundaries| String::from("child world changed during re-adoption"),
            );
            return Err(ProductionVmHotForkSourceWorldPreparationFailure::new(
                self,
                message,
                retained_nodes,
            ));
        }

        self.prepare_hot_fork_source_world_from_continuation(continuation, BTreeMap::new())
    }

    fn prepare_hot_fork_source_world_from_continuation(
        mut self,
        mut continuation: ProductionVmHotForkWorldContinuation,
        mut retained_disk_custody: BTreeMap<NodeId, Arc<ProductionVmHotForkDiskCustody>>,
    ) -> Result<ProductionVmHotForkSourceWorld, ProductionVmHotForkSourceWorldPreparationFailure>
    {
        let retained_nodes = continuation
            .nodes()
            .iter()
            .filter(|boundary| {
                boundary.service_state() != ProductionVmHotForkNodeServiceState::PermanentlyFailed
            })
            .map(|boundary| boundary.node().clone())
            .collect::<Vec<_>>();
        if let Err(error) = validate_retained_source_ownership(&self, &retained_nodes) {
            return Err(ProductionVmHotForkSourceWorldPreparationFailure::new(
                self,
                error.to_string(),
                Vec::new(),
            ));
        }

        if retained_disk_custody
            .keys()
            .any(|node| !retained_nodes.contains(node))
        {
            let unreconciled = retained_disk_custody.keys().cloned().collect();
            return Err(ProductionVmHotForkSourceWorldPreparationFailure::new(
                self,
                "retained disk custody names a source outside the current world",
                unreconciled,
            ));
        }

        let mut prepared: Vec<QemuNodeSetPreparedHotForkTemplate> = Vec::new();
        if prepared.try_reserve_exact(retained_nodes.len()).is_err() {
            return Err(ProductionVmHotForkSourceWorldPreparationFailure::new(
                self,
                "reserve retained source preparation tokens",
                Vec::new(),
            ));
        }
        let configuration = continuation.configuration().id();
        let event_log = self.authority.inner.loop_impl().event_log().clone();
        let mut disk_custody = BTreeMap::new();
        for node in &retained_nodes {
            let launch_resources = match self.caches.launch_configs.get(node) {
                Some(config) => config.resource_requirements(),
                None => {
                    let rollback = rollback_hot_fork_sources(
                        &mut self,
                        &prepared
                            .iter()
                            .map(|token| HotForkRollbackTarget {
                                node: token.node().clone(),
                                template_generation: Some(token.template_generation()),
                            })
                            .collect::<Vec<_>>(),
                    );
                    return Err(
                        ProductionVmHotForkSourceWorldPreparationFailure::with_rollback(
                            self,
                            format!("retained source `{}` has no launch profile", node.name),
                            rollback,
                        ),
                    );
                }
            };
            let disk_preparation = match retained_disk_custody.remove(node) {
                Some(custody) => self
                    .reacquire_sealed_hot_fork_disk(node, &custody)
                    .map(|(custody, binding)| Some((Arc::new(custody), binding))),
                None => self
                    .prepare_sealed_hot_fork_disk(node)
                    .map(|disk| disk.map(|(custody, binding)| (Arc::new(custody), binding))),
            };
            let disk = match disk_preparation {
                Ok(disk) => disk,
                Err(error) => {
                    let mut rollback_targets = prepared
                        .iter()
                        .map(|token| HotForkRollbackTarget {
                            node: token.node().clone(),
                            template_generation: Some(token.template_generation()),
                        })
                        .collect::<Vec<_>>();
                    rollback_targets.push(HotForkRollbackTarget {
                        node: node.clone(),
                        template_generation: None,
                    });
                    let mut rollback = rollback_hot_fork_sources(&mut self, &rollback_targets);
                    // A native graph exchange can fail after committing. Even
                    // a successful template abort cannot prove its detached
                    // file and graph effects were fully unwound.
                    if !rollback.nodes.contains(node) {
                        rollback.nodes.push(node.clone());
                    }
                    rollback.diagnostics.insert(node.clone(), error.to_string());
                    return Err(
                        ProductionVmHotForkSourceWorldPreparationFailure::with_rollback(
                            self,
                            format!("seal retained source disk `{}`: {error}", node.name),
                            rollback,
                        ),
                    );
                }
            };
            let bindings = disk
                .as_ref()
                .map(|(custody, binding)| (custody.basis().clone(), binding.clone()));
            if let Some((basis, _binding)) = &bindings
                && let Some(hot) = continuation.hot_attachment_mut()
            {
                hot.disk_bases.insert(node.clone(), basis.clone());
            }
            let binding_storage = bindings.map(|(_basis, binding)| binding);
            let binding_slice = binding_storage.as_slice();
            let preparation = self
                .authority
                .inner
                .backend_mut()
                .prepare_retained_hot_fork_template(
                    node,
                    configuration,
                    event_log.clone(),
                    launch_resources,
                    binding_slice,
                    MAXIMUM_HOT_FORK_RING_IMAGE_BYTES,
                );
            let preparation = preparation.and_then(|token| {
                if let Some((custody, _)) = &disk {
                    custody
                        .authenticate_source_graph(&mut self, node, token.template_generation())
                        .map_err(|error| crucible_engine::BackendError::Rejected {
                            message: error.to_string(),
                        })?;
                }
                Ok(token)
            });
            match preparation {
                Ok(token) => {
                    if let Some((custody, _binding)) = disk {
                        self.authority
                            .retained_hot_fork_disk_owners
                            .push(Box::new(Arc::clone(&custody)));
                        disk_custody.insert(node.clone(), custody);
                    }
                    prepared.push(token);
                }
                Err(error) => {
                    let had_disk = disk.is_some();
                    if let Some((custody, _binding)) = disk {
                        // Keep the original open inodes with the unresolved
                        // lifecycle; rollback of PREPARE cannot discharge a
                        // prior block graph mutation.
                        self.authority
                            .retained_hot_fork_disk_owners
                            .push(Box::new(custody));
                    }
                    let mut rollback_targets = prepared
                        .iter()
                        .map(|token| HotForkRollbackTarget {
                            node: token.node().clone(),
                            template_generation: Some(token.template_generation()),
                        })
                        .collect::<Vec<_>>();
                    // Preparation can fail after QEMU acquired barriers or
                    // transferred descriptors, so the failing node participates
                    // in the same explicit rollback transaction.
                    rollback_targets.push(HotForkRollbackTarget {
                        node: node.clone(),
                        template_generation: None,
                    });
                    let mut rollback = rollback_hot_fork_sources(&mut self, &rollback_targets);
                    if had_disk && !rollback.nodes.contains(node) {
                        // PREPARE can refuse after the native disk graph has
                        // changed. Template rollback alone does not discharge
                        // the seal or detached-overlay obligation.
                        rollback.nodes.push(node.clone());
                    }
                    return Err(
                        ProductionVmHotForkSourceWorldPreparationFailure::with_rollback(
                            self,
                            format!("prepare retained source `{}`: {error}", node.name),
                            rollback,
                        ),
                    );
                }
            }
        }

        let after = self.hot_fork_node_boundaries();
        if after.as_deref() != Ok(continuation.nodes()) {
            let rollback_targets = prepared
                .iter()
                .map(|token| HotForkRollbackTarget {
                    node: token.node().clone(),
                    template_generation: Some(token.template_generation()),
                })
                .collect::<Vec<_>>();
            let rollback = rollback_hot_fork_sources(&mut self, &rollback_targets);
            let message = after.map_or_else(
                |error| format!("revalidate prepared source world: {error}"),
                |_boundaries| String::from("prepared source world changed after capture"),
            );
            return Err(
                ProductionVmHotForkSourceWorldPreparationFailure::with_rollback(
                    self, message, rollback,
                ),
            );
        }

        let mut world = ProductionVmHotForkSourceWorld {
            lifecycle: Some(Box::new(self)),
            continuation,
            prepared,
            disk_custody,
            frozen_mutable_stats: BTreeMap::new(),
            source_graph_authenticated: false,
            poisoned: false,
        };
        if let Err(error) = world.validate_source_ownership() {
            let message = error.to_string();
            let targets = world
                .prepared
                .iter()
                .map(|token| HotForkRollbackTarget {
                    node: token.node().clone(),
                    template_generation: Some(token.template_generation()),
                })
                .collect::<Vec<_>>();
            let Some(mut lifecycle) = world.lifecycle.take() else {
                return Err(
                    ProductionVmHotForkSourceWorldPreparationFailure::new_without_lifecycle(
                        message,
                    ),
                );
            };
            let rollback = rollback_hot_fork_sources(&mut lifecycle, &targets);
            world.prepared.clear();
            return Err(
                ProductionVmHotForkSourceWorldPreparationFailure::with_rollback(
                    *lifecycle, message, rollback,
                ),
            );
        }

        // All retained source VMs are now paused and validated. Evict cold RAM
        // pages/permits when policy allows so idle pool sources release host
        // MemoryBudget back to active worlds.
        if let Some(lifecycle) = world.lifecycle.as_deref_mut()
            && let Some(paging) = lifecycle.authority.ram_paging.as_mut()
        {
            for token in &world.prepared {
                if let Err(error) =
                    paging.evict_paused_node(token.node(), &mut lifecycle.caches.ram_paging_stats)
                {
                    let message = format!(
                        "evict cold RAM at hot-fork freeze boundary for `{}`: {error}",
                        token.node().name
                    );
                    let targets = world
                        .prepared
                        .iter()
                        .map(|prepared| HotForkRollbackTarget {
                            node: prepared.node().clone(),
                            template_generation: Some(prepared.template_generation()),
                        })
                        .collect::<Vec<_>>();
                    let Some(mut lifecycle) = world.lifecycle.take() else {
                        return Err(
                            ProductionVmHotForkSourceWorldPreparationFailure::new_without_lifecycle(
                                message,
                            ),
                        );
                    };
                    let rollback = rollback_hot_fork_sources(&mut lifecycle, &targets);
                    if let Some(paging) = lifecycle.authority.ram_paging.as_mut() {
                        for target in &targets {
                            let _ = paging.restore_node_before_resume(
                                &target.node,
                                &mut lifecycle.caches.ram_paging_stats,
                            );
                        }
                    }
                    world.prepared.clear();
                    return Err(
                        ProductionVmHotForkSourceWorldPreparationFailure::with_rollback(
                            *lifecycle, message, rollback,
                        ),
                    );
                }
            }
        }
        Ok(world)
    }

    /// Captures the complete process-neutral half of one atomic world hot fork.
    ///
    /// The lifecycle must already own every source QEMU at an exact global
    /// checkpoint boundary. This method performs no process fork and exposes no
    /// child world. It sandwiches scheduler/fault capture between two identical
    /// source-process and time inventories so an unexpected exit or boundary
    /// change fails before any caller can issue a QEMU fork command.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the world is not exactly quiescent,
    /// mutable debug/checkpoint work is active, network output is unsettled, a
    /// source process changes during capture, or any canonical host continuation
    /// cannot be captured completely.
    pub fn capture_hot_fork_world_continuation(
        &mut self,
    ) -> Result<ProductionVmHotForkWorldContinuation, SchedulerError> {
        self.settle(SettlePurpose::HotFork)?;

        let before = self.hot_fork_node_boundaries()?;
        let configuration = self.authority.inner.loop_impl().configuration().clone();
        let checkpoint_virtual_time = self.authority.inner.loop_impl().frontier();
        let network_committed_frontier = self.authority.inner.committed_frontier();
        let fault_checkpoint = {
            let (scheduler, backend, interceptor, pending_outputs) =
                self.authority.inner.network_transaction_parts_mut();
            interceptor
                .checkpoint(
                    scheduler,
                    network_committed_frontier,
                    pending_outputs,
                    backend,
                )
                .map_err(|error| hot_fork_capture_error("fault/network continuation", error))?
        };
        let scheduler = self
            .authority
            .inner
            .loop_impl()
            .checkpoint()
            .map_err(|error| {
                hot_fork_boundary_error(format!("capture scheduler continuation: {error}"))
            })?;
        let scheduler_identity = scheduler_checkpoint_identity(&scheduler)?;
        let mut active_host_io = BTreeMap::new();
        for (node, service_state) in &self.arena.node_service_states {
            if *service_state == ProductionNodeServiceState::PermanentlyFailed {
                continue;
            }
            let checkpoint = self
                .authority
                .inner
                .backend_mut()
                .checkpoint_host_io_projection(node, scheduler_identity)
                .map_err(|error| {
                    hot_fork_boundary_error(format!(
                        "capture host-I/O projection for `{}`: {error}",
                        node.name
                    ))
                })?;
            active_host_io.insert(node.clone(), checkpoint);
        }
        let io_nodes = hot_fork_io_node_boundaries(
            self.inputs.source.world(),
            &self.arena.node_service_states,
            &active_host_io,
            &self.arena.failed_host_io,
        )?;
        let event_log_objects = self
            .authority
            .inner
            .loop_impl()
            .event_log_dependency_objects()
            .map_err(|error| {
                hot_fork_boundary_error(format!("capture event-log closure: {error}"))
            })?
            .into_iter()
            .collect();
        let selectable_catalog_plans = self.authority.inner.backend().selectable_catalog_plans();
        let mut inherited_exact_ram_rebase = BTreeMap::new();
        if let Some(rebase) = &self.caches.repository_exact_ram_rebase {
            for (node, identity) in &rebase.targets {
                if self.arena.node_service_states.get(node)
                    != Some(&ProductionNodeServiceState::PermanentlyFailed)
                {
                    inherited_exact_ram_rebase.insert(node.clone(), *identity);
                }
            }
        } else if let Some(parent) = self.caches.exact_ram_parents.values().next() {
            for (node, checkpoint) in &parent.targets {
                if self.arena.node_service_states.get(node)
                    != Some(&ProductionNodeServiceState::PermanentlyFailed)
                {
                    inherited_exact_ram_rebase.insert(node.clone(), checkpoint.identity.into());
                }
            }
        }
        let after = self.hot_fork_node_boundaries()?;
        if before != after || scheduler.frontier() != checkpoint_virtual_time {
            return Err(hot_fork_boundary_error(
                "production source world changed during continuation capture",
            ));
        }

        let hot_fork_scheduler = Arc::new(
            self.authority
                .inner
                .loop_impl()
                .hot_fork_snapshot()
                .map_err(|error| {
                    hot_fork_boundary_error(format!("capture hot-fork scheduler snapshot: {error}"))
                })?,
        );
        let journal_position = self
            .authority
            .inner
            .loop_impl()
            .event_log()
            .journal_position();
        let continuation = ProductionVmHotForkWorldContinuation {
            frozen: FrozenRun {
                frozen_arena: FrozenRunArena {
                    configuration,
                    scheduler: Arc::new(scheduler),
                    event_log_objects: Arc::new(event_log_objects),
                    signal_artifact_objects: Arc::clone(&self.inputs.signal_artifact_objects),
                    trigger_state: self.arena.trigger_state.clone(),
                    assertion_state: self.arena.assertion_evaluator.checkpoint(),
                    terminal_verdict: self.arena.terminal_verdict.clone(),
                    terminal_cause: self.arena.checkpoint_terminal_cause.clone(),
                    initial_lifecycle_observations_pending: self
                        .arena
                        .initial_lifecycle_observations_pending,
                    branch: self.arena.branch.clone(),
                    recorded_controls: Arc::clone(&self.arena.recorded_controls),
                    selectable_catalog_plans,
                    fault_checkpoint: Some(fault_checkpoint),
                    failed_host_io: self.arena.failed_host_io.clone(),
                    node_generations: self.authority.node_generations.clone(),
                    node_service_states: self.arena.node_service_states.clone(),
                },
                journal_position,
                tier_attachment: FrozenRunTierAttachment::Hot(Box::new(HotTierAttachment {
                    config: self.inputs.config.clone(),
                    immutable_root_images: self.inputs.immutable_root_images.clone(),
                    disk_bases: BTreeMap::new(),
                    block_bindings: self.inputs.block_bindings.clone(),
                    ninep_bindings: self.inputs.ninep_bindings.clone(),
                    active_host_io,
                    scheduler_identity,
                    hot_fork_scheduler: Some(hot_fork_scheduler),
                    inherited_exact_ram_rebase,
                    nodes: before,
                    io_nodes,
                })),
            },
        };
        continuation.validate_complete_internal_state()?;
        Ok(continuation)
    }

    fn hot_fork_node_boundaries(
        &self,
    ) -> Result<Vec<ProductionVmHotForkNodeBoundary>, SchedulerError> {
        let mut boundaries = Vec::new();
        boundaries
            .try_reserve_exact(self.inputs.source.world().vm_nodes().len())
            .map_err(|_error| hot_fork_boundary_error("reserve hot-fork node inventory"))?;
        for vm in self.inputs.source.world().vm_nodes() {
            let generation = self
                .authority
                .node_generations
                .get(&vm.id)
                .copied()
                .ok_or_else(|| {
                    hot_fork_boundary_error(format!(
                        "hot-fork world has no process generation for `{}`",
                        vm.id.name
                    ))
                })?;
            if generation == 0 {
                return Err(hot_fork_boundary_error(format!(
                    "hot-fork world has a zero process generation for `{}`",
                    vm.id.name
                )));
            }
            let service_state = self
                .arena
                .node_service_states
                .get(&vm.id)
                .copied()
                .ok_or_else(|| {
                    hot_fork_boundary_error(format!(
                        "hot-fork world has no service state for `{}`",
                        vm.id.name
                    ))
                })?;
            let scheduler_time = self
                .authority
                .inner
                .loop_impl()
                .scheduler_time_for_node(&vm.id)?;
            let (physical_time, process) = match service_state {
                ProductionNodeServiceState::Running | ProductionNodeServiceState::PoweredOff => (
                    Some(self.authority.inner.backend().node_now(&vm.id)?),
                    Some(self.authority.inner.backend().process_identity(&vm.id)?),
                ),
                ProductionNodeServiceState::PermanentlyFailed => (None, None),
            };
            boundaries.push(ProductionVmHotForkNodeBoundary {
                node: vm.id.clone(),
                generation,
                service_state: service_state.into(),
                scheduler_time,
                physical_time,
                process,
            });
        }
        Ok(boundaries)
    }
}

fn validate_retained_source_ownership(
    lifecycle: &ProductionVmLifecycleLoop,
    retained_nodes: &[NodeId],
) -> Result<(), SchedulerError> {
    for node in retained_nodes {
        let generation = lifecycle
            .authority
            .node_generations
            .get(node)
            .copied()
            .ok_or_else(|| {
                hot_fork_boundary_error(format!(
                    "retained source `{}` has no process generation",
                    node.name
                ))
            })?;
        let expected = ProductionVmNodeGeneration::new(node.clone(), generation)
            .map_err(|error| hot_fork_boundary_error(error.to_string()))?;
        let lease = lifecycle.authority.node_leases.get(node).ok_or_else(|| {
            hot_fork_boundary_error(format!(
                "retained source `{}` has no generation lease",
                node.name
            ))
        })?;
        if lease.identity() != &expected {
            return Err(hot_fork_boundary_error(format!(
                "retained source `{}` lease names another generation",
                node.name
            )));
        }
        if !lifecycle.authority.node_run_directories.contains_key(node) {
            return Err(hot_fork_boundary_error(format!(
                "retained source `{}` has no owned run directory",
                node.name
            )));
        }
        if !lifecycle.caches.launch_configs.contains_key(node) {
            return Err(hot_fork_boundary_error(format!(
                "retained source `{}` has no exact launch profile",
                node.name
            )));
        }
        if !lifecycle.authority.inner.backend().contains(node) {
            return Err(hot_fork_boundary_error(format!(
                "retained source `{}` has no authoritative QEMU node",
                node.name
            )));
        }
    }
    Ok(())
}

fn rollback_hot_fork_sources(
    lifecycle: &mut ProductionVmLifecycleLoop,
    targets: &[HotForkRollbackTarget],
) -> HotForkRollbackReport {
    let mut diagnostics = BTreeMap::new();
    for target in targets.iter().rev() {
        let mut complete = false;
        let mut diagnostic = None;
        for poll in 0..MAXIMUM_HOT_FORK_ROLLBACK_POLLS_PER_NODE {
            match lifecycle
                .authority
                .inner
                .backend_mut()
                .abort_retained_hot_fork_template(&target.node, target.template_generation)
            {
                Ok(true) => {
                    complete = true;
                    break;
                }
                Ok(false) => {
                    if poll + 1 < MAXIMUM_HOT_FORK_ROLLBACK_POLLS_PER_NODE {
                        std::thread::sleep(HOT_FORK_ROLLBACK_POLL_INTERVAL);
                    }
                }
                Err(error) => {
                    diagnostic = Some(error.to_string());
                    break;
                }
            }
        }
        if !complete {
            diagnostics.insert(
                target.node.clone(),
                diagnostic.unwrap_or_else(|| {
                    format!(
                        "retained-template rollback exceeded {} bounded exchanges",
                        MAXIMUM_HOT_FORK_ROLLBACK_POLLS_PER_NODE
                    )
                }),
            );
        }
    }
    HotForkRollbackReport {
        nodes: diagnostics.keys().cloned().collect(),
        diagnostics,
    }
}

fn hot_fork_capture_error(role: &str, error: SchedulerError) -> SchedulerError {
    hot_fork_boundary_error(format!("capture hot-fork {role}: {error}"))
}

fn hot_fork_boundary_error(message: impl Into<String>) -> SchedulerError {
    SchedulerError::BoundaryViolation {
        message: message.into(),
    }
}

#[cfg(any(test, feature = "test-support"))]
mod test_support;
#[cfg(any(test, feature = "test-support"))]
pub(super) use test_support::record_hot_fork_adoption_for_test;
#[cfg(any(test, feature = "test-support"))]
pub use test_support::{
    hot_fork_adoption_count_for_test, prepared_hot_fork_source_world_for_test,
    prepared_multi_node_hot_fork_source_world_for_scenario_for_test,
    prepared_multi_node_hot_fork_source_world_for_test,
    prepared_multi_node_hot_fork_source_world_with_powered_off_for_scenario_for_test,
    prepared_multi_node_hot_fork_source_world_with_time_limit_for_scenario_for_test,
    production_permanently_failed_loop_for_scenario_for_test,
    production_permanently_failed_loop_for_test, reset_hot_fork_adoption_count_for_test,
};

#[cfg(test)]
#[path = "hot_fork/tests.rs"]
mod tests;
