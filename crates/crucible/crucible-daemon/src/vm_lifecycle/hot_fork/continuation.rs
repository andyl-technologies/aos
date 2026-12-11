//! Process-neutral host continuation carrier and validation for hot-fork branches.

use super::boundary::{
    ProductionVmHotForkIoNodeBoundary, ProductionVmHotForkIoNodeKind,
    ProductionVmHotForkNodeBoundary, ProductionVmHotForkNodeServiceState,
};
use super::capture::hot_fork_boundary_error;
use super::*;

/// Complete process-neutral host continuation captured for one world hot fork.
///
/// Backed by the unified `FrozenRun` carrier (`FrozenRunTierAttachment::Hot`),
/// retaining the exact same `FrozenRunArena` and `JournalPosition` used by the
/// durable exact-checkpoint path. It is process-local and opaque: only the
/// production lifecycle implementation may consume its private state when all
/// node children have been authenticated atomically.
#[must_use = "install the continuation into an atomic child world or discard it before forking"]
pub struct ProductionVmHotForkWorldContinuation {
    pub(super) frozen: FrozenRun,
}

impl ProductionVmHotForkWorldContinuation {
    pub(in crate::vm_lifecycle) fn arena(&self) -> &FrozenRunArena {
        &self.frozen.frozen_arena
    }

    pub(in crate::vm_lifecycle) fn hot_attachment(&self) -> Option<&HotTierAttachment> {
        self.frozen.hot_attachment()
    }

    pub(in crate::vm_lifecycle) fn hot_attachment_mut(&mut self) -> Option<&mut HotTierAttachment> {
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

    pub(super) fn try_clone_for_branch(&self) -> Result<Self, SchedulerError> {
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

    pub(in crate::vm_lifecycle) fn validate_complete_internal_state(
        &self,
    ) -> Result<(), SchedulerError> {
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

    pub(in crate::vm_lifecycle) fn validate_world_io(
        &self,
        world: &World,
    ) -> Result<(), SchedulerError> {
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

    pub(in crate::vm_lifecycle) fn into_restore_parts(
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

pub(super) fn scheduler_checkpoint_identity(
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

pub(super) fn hot_fork_io_node_boundaries(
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
