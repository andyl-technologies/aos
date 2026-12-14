//! Lifecycle hot-fork capture, template preparation, promotion, and rollback.

use super::boundary::{ProductionVmHotForkNodeBoundary, ProductionVmHotForkNodeServiceState};
use super::continuation::{
    ProductionVmHotForkWorldContinuation, hot_fork_io_node_boundaries,
    scheduler_checkpoint_identity,
};
use super::native_disk_seal::ProductionVmHotForkDiskCustody;
use super::source_world::{
    ProductionVmHotForkSourceWorld, ProductionVmHotForkSourceWorldPreparationFailure,
};
use super::*;

const MAXIMUM_HOT_FORK_RING_IMAGE_BYTES: usize = 64 * 1024 * 1024;
const MAXIMUM_HOT_FORK_ROLLBACK_POLLS_PER_NODE: usize = 100;
const HOT_FORK_ROLLBACK_POLL_INTERVAL: Duration = Duration::from_millis(10);

pub(super) struct HotForkRollbackTarget {
    pub(super) node: NodeId,
    pub(super) template_generation: Option<u64>,
}

pub(super) struct HotForkRollbackReport {
    pub(super) nodes: Vec<NodeId>,
    pub(super) diagnostics: BTreeMap<NodeId, String>,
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

    pub(super) fn prepare_hot_fork_source_world_with_disk_custody(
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

    pub(super) fn hot_fork_node_boundaries(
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

pub(super) fn rollback_hot_fork_sources(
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

pub(super) fn hot_fork_boundary_error(message: impl Into<String>) -> SchedulerError {
    SchedulerError::BoundaryViolation {
        message: message.into(),
    }
}
