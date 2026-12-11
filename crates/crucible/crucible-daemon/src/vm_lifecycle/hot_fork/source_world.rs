//! Prepared hot-fork source-world ownership, validation, recovery, and retirement.

use super::capture::{
    HotForkRollbackReport, HotForkRollbackTarget, hot_fork_boundary_error,
    rollback_hot_fork_sources,
};
use super::continuation::ProductionVmHotForkWorldContinuation;
use super::disk_basis::FileStatFingerprint;
use super::native_disk_seal::ProductionVmHotForkDiskCustody;
use super::*;

/// Prepared, stopped production source world at one exact scheduler boundary.
///
/// The capability owns the complete lifecycle while every retained source is
/// prepared at the same captured scheduler boundary. QEMU nodes, generation
/// leases, run directories, the enclosing run lock, resource guards, and the
/// host continuation cannot be detached from one another through this API.
#[must_use = "install the complete source world or recover every prepared QEMU source"]
pub struct ProductionVmHotForkSourceWorld {
    pub(super) lifecycle: Option<Box<ProductionVmLifecycleLoop>>,
    pub(super) continuation: ProductionVmHotForkWorldContinuation,
    pub(super) prepared: Vec<QemuNodeSetPreparedHotForkTemplate>,
    pub(super) disk_custody: BTreeMap<NodeId, Arc<ProductionVmHotForkDiskCustody>>,
    pub(super) frozen_mutable_stats: BTreeMap<NodeId, (FileStatFingerprint, FileStatFingerprint)>,
    pub(super) source_graph_authenticated: bool,
    pub(super) poisoned: bool,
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

    pub(super) fn validate_source_ownership(&mut self) -> Result<(), SchedulerError> {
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

    pub(super) fn new(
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

    pub(super) fn new_without_lifecycle(message: impl Into<String>) -> Self {
        Self {
            lifecycle: None,
            message: message.into(),
            unreconciled_nodes: Vec::new(),
            rollback_diagnostics: BTreeMap::new(),
            poisoned: false,
        }
    }

    pub(super) fn with_rollback(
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
