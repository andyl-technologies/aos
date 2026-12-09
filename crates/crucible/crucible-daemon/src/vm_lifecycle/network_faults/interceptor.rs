//! Production network fault interceptor lifecycle, restore, and checkpoint capture.

use super::*;

mod boundary_eval;

/// Owns the production signal continuation at the pre-routing network seam.
#[derive(Clone)]
pub(in crate::vm_lifecycle) struct ProductionFaultNetworkInterceptor {
    pub(super) runtime: Arc<Mutex<ProductionFaultRuntime>>,
    pub(super) cursor: SharedProductionFaultEvaluationCursor,
    pub(super) observations: super::storage_faults::ProductionStorageObservations,
    pub(super) resource_limits: FaultResourceLimits,
    pub(super) topology: crucible_engine::model::WorldFaultTopology,
    pub(super) links: Vec<crucible_engine::LinkDef>,
    pub(super) effect_state: Arc<NetworkEffectRuntimeState>,
    pub(super) campaign_replay: Option<crucible_engine::NetworkFaultCampaignReplayPlan>,
    pub(super) campaign_records: Vec<ResolvedEffectRecord>,
    pub(super) campaign_replay_identity: Option<ContentHash>,
    pub(super) campaign_marker_releases: Vec<CampaignMarkerReleaseRecord>,
    pub(super) campaign_effect_replay: Option<Vec<ResolvedEffectRecord>>,
    pub(super) campaign_effect_replay_cursor: usize,
}

impl ProductionFaultNetworkInterceptor {
    /// Returns the restored runtime shared by non-network fault coordinators.
    pub(in crate::vm_lifecycle) fn shared_runtime(&self) -> Arc<Mutex<ProductionFaultRuntime>> {
        Arc::clone(&self.runtime)
    }

    /// Returns the restored evaluation cursor shared by device coordinators.
    pub(in crate::vm_lifecycle) fn shared_cursor(&self) -> SharedProductionFaultEvaluationCursor {
        Arc::clone(&self.cursor)
    }

    #[cfg(test)]
    pub(super) fn new(
        runtime: ProductionFaultRuntime,
        topology: crucible_engine::model::WorldFaultTopology,
        links: Vec<crucible_engine::LinkDef>,
    ) -> Self {
        let resource_limits = runtime.resource_limits();
        Self::with_shared_runtime(
            Arc::new(Mutex::new(runtime)),
            Arc::new(Mutex::new(ProductionFaultEvaluationCursor::default())),
            Arc::new(Mutex::new(
                super::storage_faults::ProductionFaultObservationJournal::default(),
            )),
            resource_limits,
            topology,
            links,
        )
    }

    /// Creates an interceptor sharing one continuation with device coordinators.
    pub(in crate::vm_lifecycle) fn with_shared_runtime(
        runtime: Arc<Mutex<ProductionFaultRuntime>>,
        cursor: SharedProductionFaultEvaluationCursor,
        observations: super::storage_faults::ProductionStorageObservations,
        resource_limits: FaultResourceLimits,
        topology: crucible_engine::model::WorldFaultTopology,
        links: Vec<crucible_engine::LinkDef>,
    ) -> Self {
        Self {
            runtime,
            cursor,
            observations,
            resource_limits,
            topology,
            links,
            effect_state: Arc::new(NetworkEffectRuntimeState::default()),
            campaign_replay: None,
            campaign_records: Vec::new(),
            campaign_replay_identity: None,
            campaign_marker_releases: Vec::new(),
            campaign_effect_replay: None,
            campaign_effect_replay_cursor: 0,
        }
    }

    /// Restores an authenticated adapter, scheduler, and pending-frame continuation.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the runtime has no paired network state,
    /// its schema/bounds are invalid, scheduler restoration fails, or the
    /// independently recomputed continuation identity differs.
    // crucible-lint: allow rust-allow -- restore authenticates and atomically stages each independent runtime owner.
    #[allow(
        clippy::too_many_arguments,
        reason = "restore authenticates and atomically stages each independent runtime owner"
    )]
    // crucible-lint: allow rust-allow -- restore binds every authenticated subsystem in one call.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::vm_lifecycle) fn restore(
        plan: crucible_engine::model::FaultSignalPlan,
        artifacts: Option<Arc<dyn SignalArtifactProvider>>,
        scenario_seed: ContentHash,
        checkpoint: ProductionFaultRuntimeCheckpoint,
        host_manifests: crucible_engine::model::HostFaultAdapterManifests,
        nodes: &mut QemuNodeSet,
        topology: crucible_engine::model::WorldFaultTopology,
        links: Vec<crucible_engine::LinkDef>,
        scheduler: &mut SingleScheduler,
        pending_outputs: &mut Vec<crucible_engine::BackendNetworkOutput>,
        observations: super::storage_faults::ProductionStorageObservations,
    ) -> Result<(Self, VirtualTime), SchedulerError> {
        Self::restore_inner(
            plan,
            artifacts,
            scenario_seed,
            checkpoint,
            host_manifests,
            nodes,
            topology,
            links,
            scheduler,
            pending_outputs,
            observations,
            false,
        )
    }

    // crucible-lint: allow rust-allow -- hot-fork restore binds every authenticated subsystem in one call.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::vm_lifecycle) fn restore_hot_fork(
        plan: crucible_engine::model::FaultSignalPlan,
        artifacts: Option<Arc<dyn SignalArtifactProvider>>,
        scenario_seed: ContentHash,
        checkpoint: ProductionFaultRuntimeCheckpoint,
        host_manifests: crucible_engine::model::HostFaultAdapterManifests,
        nodes: &mut QemuNodeSet,
        topology: crucible_engine::model::WorldFaultTopology,
        links: Vec<crucible_engine::LinkDef>,
        scheduler: &mut SingleScheduler,
        pending_outputs: &mut Vec<crucible_engine::BackendNetworkOutput>,
        observations: super::storage_faults::ProductionStorageObservations,
    ) -> Result<(Self, VirtualTime), SchedulerError> {
        Self::restore_inner(
            plan,
            artifacts,
            scenario_seed,
            checkpoint,
            host_manifests,
            nodes,
            topology,
            links,
            scheduler,
            pending_outputs,
            observations,
            true,
        )
    }

    // crucible-lint: allow rust-allow -- shared restore helper keeps hot-fork fingerprint mode explicit.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn restore_inner(
        plan: crucible_engine::model::FaultSignalPlan,
        artifacts: Option<Arc<dyn SignalArtifactProvider>>,
        scenario_seed: ContentHash,
        checkpoint: ProductionFaultRuntimeCheckpoint,
        host_manifests: crucible_engine::model::HostFaultAdapterManifests,
        nodes: &mut QemuNodeSet,
        topology: crucible_engine::model::WorldFaultTopology,
        links: Vec<crucible_engine::LinkDef>,
        scheduler: &mut SingleScheduler,
        pending_outputs: &mut Vec<crucible_engine::BackendNetworkOutput>,
        observations: super::storage_faults::ProductionStorageObservations,
        hot_fork_inherited_fingerprints: bool,
    ) -> Result<(Self, VirtualTime), SchedulerError> {
        let resource_limits = plan.resource_limits();
        let staged = stage_network_restore(&checkpoint, scheduler, resource_limits)?;
        staged
            .adapter
            .effect_state
            .boundary
            .validate_topology(&topology)?;
        validate_custody_contact_topology(
            &staged.adapter.effect_state,
            &staged.pending_outputs,
            &topology,
        )?;
        let mut runtime = if hot_fork_inherited_fingerprints {
            ProductionFaultRuntime::restore_hot_fork(
                plan,
                artifacts,
                scenario_seed,
                checkpoint,
                host_manifests,
                nodes,
            )
        } else {
            ProductionFaultRuntime::restore(
                plan,
                artifacts,
                scenario_seed,
                checkpoint,
                host_manifests,
                nodes,
            )
        }
        .map_err(|error| SchedulerError::BoundaryViolation {
            message: format!("restore production signal fault continuation: {error}"),
        })?;
        let authenticated = runtime.take_restored_network_state().ok_or_else(|| {
            SchedulerError::BoundaryViolation {
                message: String::from(
                    "authenticated production fault runtime lost its network continuation",
                ),
            }
        })?;
        if authenticated.id() != staged.identity {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "production fault and staged network continuation identities differ",
                ),
            });
        }
        *observations
            .lock()
            .map_err(|_| SchedulerError::BoundaryViolation {
                message: String::from("production fault observation journal lock is poisoned"),
            })? = staged.adapter.observations.clone();
        let restored = Self {
            runtime: Arc::new(Mutex::new(runtime)),
            cursor: Arc::new(Mutex::new(ProductionFaultEvaluationCursor {
                last_coordinate: staged.adapter.coordinate,
                per_coordinate_sequence: Arc::new(staged.adapter.per_coordinate_sequence),
                journal_sequence: staged.adapter.journal_sequence,
            })),
            observations,
            resource_limits,
            topology,
            links,
            effect_state: Arc::new(staged.adapter.effect_state),
            campaign_replay: None,
            campaign_records: staged.adapter.campaign_records,
            campaign_replay_identity: staged.adapter.campaign_replay_identity,
            campaign_marker_releases: staged.adapter.campaign_marker_releases,
            campaign_effect_replay: None,
            campaign_effect_replay_cursor: 0,
        };
        *pending_outputs = staged.pending_outputs;
        Ok((restored, staged.committed_frontier))
    }

    /// Captures the fault runtime together with all network adapter state.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] if the scheduler/pending state cannot be
    /// encoded or a live QEMU node cannot supply checkpoint evidence.
    pub(in crate::vm_lifecycle) fn checkpoint(
        &self,
        scheduler: &SingleScheduler,
        committed_frontier: VirtualTime,
        pending_outputs: &[crucible_engine::BackendNetworkOutput],
        backend: &mut QemuNodeSet,
    ) -> Result<ProductionFaultRuntimeCheckpoint, SchedulerError> {
        self.checkpoint_for_lifecycle_work(
            scheduler,
            committed_frontier,
            pending_outputs,
            backend,
            None,
        )
    }

    pub(in crate::vm_lifecycle) fn checkpoint_for_lifecycle_work(
        &self,
        scheduler: &SingleScheduler,
        committed_frontier: VirtualTime,
        pending_outputs: &[crucible_engine::BackendNetworkOutput],
        backend: &mut QemuNodeSet,
        lifecycle_work: Option<&crucible_qemu_host::QemuNodeLifecycleWork>,
    ) -> Result<ProductionFaultRuntimeCheckpoint, SchedulerError> {
        let cursor_guard = self
            .cursor
            .lock()
            .map_err(|_| SchedulerError::BoundaryViolation {
                message: String::from("production fault evaluation cursor lock is poisoned"),
            })?;
        let mut runtime = self
            .runtime
            .lock()
            .map_err(|_| SchedulerError::BoundaryViolation {
                message: String::from("production fault runtime lock is poisoned"),
            })?;
        let observations =
            self.observations
                .lock()
                .map_err(|_| SchedulerError::BoundaryViolation {
                    message: String::from("production fault observation journal lock is poisoned"),
                })?;
        if !observations.validate(cursor_guard.journal_sequence) {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from("production fault observation journal is inconsistent"),
            });
        }
        let cursor = cursor_guard.clone();
        let coordinate = cursor.last_coordinate();
        let coordinate_sequence = cursor.last_coordinate_sequence();
        let effect_state = checkpoint_network_effect_state(
            &self.effect_state,
            pending_outputs,
            coordinate.unwrap_or(0),
        );
        let network_state = network_state_digest_from_parts(NetworkStateDigestView {
            scheduler,
            committed_frontier,
            pending_outputs,
            coordinate,
            coordinate_sequence,
            per_coordinate_sequence: &cursor.per_coordinate_sequence,
            journal_sequence: cursor.journal_sequence,
            observations: &observations,
            effect_state: &effect_state,
            campaign_records: &self.campaign_records,
            campaign_replay_identity: self.campaign_replay_identity,
            campaign_marker_releases: &self.campaign_marker_releases,
        })?;
        let adapter_state = serde_json::to_vec(&NetworkAdapterCheckpoint {
            semantic_version: NETWORK_ADAPTER_CHECKPOINT_VERSION,
            coordinate,
            coordinate_sequence,
            per_coordinate_sequence: (*cursor.per_coordinate_sequence).clone(),
            journal_sequence: cursor.journal_sequence,
            observations: observations.clone(),
            effect_state,
            campaign_records: self.campaign_records.clone(),
            campaign_replay_identity: self.campaign_replay_identity,
            campaign_marker_releases: self.campaign_marker_releases.clone(),
        })
        .map_err(|error| SchedulerError::BoundaryViolation {
            message: format!("encode production network adapter checkpoint: {error}"),
        })?;
        let network_checkpoint = ProductionNetworkStateCheckpoint::new(
            network_state,
            scheduler.network_checkpoint(),
            committed_frontier,
            pending_outputs.to_vec(),
            adapter_state,
        );
        if lifecycle_work.is_none() {
            let frontier_ticks = scheduler.frontier().ticks;
            for node in scheduler.world_scheduling_nodes() {
                if node.kind != crucible_engine::SchedulingNodeKind::Vm {
                    continue;
                }
                super::quantum_loop::sync_node_fault_time_offset(
                    scheduler,
                    backend,
                    &node.node,
                    frontier_ticks,
                );
            }
            runtime
                .drain_pending_qemu_observations_for_checkpoint(
                    backend,
                    crucible_engine::model::FaultCoordinate {
                        virtual_ticks: frontier_ticks,
                        retired_instructions: None,
                    },
                )
                .map_err(|error| SchedulerError::BoundaryViolation {
                    message: format!(
                        "drain pending QEMU fault observations for checkpoint: {error}"
                    ),
                })?;
        }
        let checkpoint = match lifecycle_work {
            Some(work) => runtime.checkpoint_with_network_state_for_lifecycle_work(
                backend,
                network_checkpoint,
                work,
            ),
            None => runtime.checkpoint_with_network_state(backend, network_checkpoint),
        };
        checkpoint.map_err(|error| SchedulerError::BoundaryViolation {
            message: format!("capture production fault continuation: {error}"),
        })
    }
}
