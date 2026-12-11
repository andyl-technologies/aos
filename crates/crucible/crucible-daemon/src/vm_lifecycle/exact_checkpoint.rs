//! Exact checkpoint targets, RAM layer manifests, restore authority, and atomic restore admission.

use super::*;

#[derive(Debug)]
pub(super) struct ProductionVmExactCheckpointTarget {
    pub(super) configuration: Arc<Configuration>,
    pub(super) immutable_backing: ContentHash,
    pub(super) counter: u64,
    pub(super) scheduler_time: VirtualTime,
    pub(super) snapshot: ExactSnapshotHandle,
    pub(super) materialization: ProductionVmExactCheckpointMaterialization,
}

#[derive(Debug)]
pub(super) enum ProductionVmExactCheckpointMaterialization {
    Native {
        overlay_artifact: ProductionCheckpointArtifact,
        exact_ram: Box<ProductionExactRamCheckpoint>,
        manifest_identity: ContentHash,
    },
    Repository,
}

#[derive(Clone, Debug)]
pub(super) struct ProductionExactRamPublishedParent {
    pub(super) closure: ContentHash,
    pub(super) targets: BTreeMap<NodeId, ProductionExactRamCheckpoint>,
}

#[derive(Clone, Debug)]
pub(super) struct ProductionRepositoryExactRamRebase {
    pub(super) targets: BTreeMap<NodeId, QmpCheckpointIdentity>,
}

impl ProductionVmExactCheckpointTarget {
    pub(super) fn native_materialization(
        &self,
    ) -> Option<(
        &ProductionCheckpointArtifact,
        &ProductionExactRamCheckpoint,
        ContentHash,
    )> {
        let ProductionVmExactCheckpointMaterialization::Native {
            overlay_artifact,
            exact_ram,
            manifest_identity,
        } = &self.materialization
        else {
            return None;
        };
        Some((overlay_artifact, exact_ram, *manifest_identity))
    }

    pub(super) fn native_exact_ram(&self) -> Option<&ProductionExactRamCheckpoint> {
        self.native_materialization()
            .map(|(_, exact_ram, _)| exact_ram)
    }

    pub(super) fn machine_state_artifacts(
        &self,
    ) -> impl Iterator<Item = &ProductionCheckpointArtifact> {
        self.native_materialization()
            .into_iter()
            .flat_map(|(_, exact_ram, _)| {
                std::iter::once(&exact_ram.device_artifact)
                    .chain(exact_ram.layers.iter().map(|layer| &layer.artifact))
            })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ProductionExactRamKind {
    Direct,
    Delta,
}

impl From<QmpCheckpointRamKind> for ProductionExactRamKind {
    fn from(kind: QmpCheckpointRamKind) -> Self {
        match kind {
            QmpCheckpointRamKind::Direct => Self::Direct,
            QmpCheckpointRamKind::Delta => Self::Delta,
        }
    }
}

impl From<ProductionExactRamKind> for QmpCheckpointRamKind {
    fn from(kind: ProductionExactRamKind) -> Self {
        match kind {
            ProductionExactRamKind::Direct => Self::Direct,
            ProductionExactRamKind::Delta => Self::Delta,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProductionExactCheckpointIdentity {
    pub(super) checkpoint: ContentHash,
    pub(super) target: ContentHash,
    pub(super) frontier: ContentHash,
}

impl From<QmpCheckpointIdentity> for ProductionExactCheckpointIdentity {
    fn from(identity: QmpCheckpointIdentity) -> Self {
        Self {
            checkpoint: identity.checkpoint(),
            target: identity.target(),
            frontier: identity.frontier(),
        }
    }
}

impl From<ProductionExactCheckpointIdentity> for QmpCheckpointIdentity {
    fn from(identity: ProductionExactCheckpointIdentity) -> Self {
        Self::new(identity.checkpoint, identity.target, identity.frontier)
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ProductionExactRamLayer {
    pub(super) kind: ProductionExactRamKind,
    pub(super) identity: ProductionExactCheckpointIdentity,
    pub(super) parent: Option<ProductionExactCheckpointIdentity>,
    pub(super) topology: ContentHash,
    pub(super) ram_regions: u64,
    pub(super) ram_records: u64,
    pub(super) content_sha256: ContentHash,
    pub(super) artifact: ProductionCheckpointArtifact,
}

impl ProductionExactRamLayer {
    pub(crate) fn from_capture(
        capture: &QemuExactCheckpointCaptureResult,
        content_sha256: ContentHash,
        artifact: ProductionCheckpointArtifact,
    ) -> Result<Self, SchedulerError> {
        if artifact.length != capture.ram_bytes() {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "exact RAM artifact length differs from QEMU's capture report",
                ),
            });
        }

        Ok(Self {
            kind: capture.ram_kind().into(),
            identity: capture.identity().into(),
            parent: capture.parent().map(Into::into),
            topology: capture.topology(),
            ram_regions: capture.ram_regions(),
            ram_records: capture.ram_records(),
            content_sha256,
            artifact,
        })
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ProductionExactRamCheckpoint {
    pub(super) parent_closure: Option<ContentHash>,
    pub(super) identity: ProductionExactCheckpointIdentity,
    pub(super) device_content_sha256: ContentHash,
    pub(super) device_artifact: ProductionCheckpointArtifact,
    pub(super) layers: Vec<ProductionExactRamLayer>,
}

impl ProductionExactRamCheckpoint {
    pub(crate) fn new(
        parent_closure: Option<ContentHash>,
        device_content_sha256: ContentHash,
        device_artifact: ProductionCheckpointArtifact,
        layers: Vec<ProductionExactRamLayer>,
    ) -> Result<Self, SchedulerError> {
        let identity = layers.last().map(|layer| layer.identity).ok_or_else(|| {
            SchedulerError::BoundaryViolation {
                message: String::from("exact RAM checkpoint has no direct base"),
            }
        })?;
        let checkpoint = Self {
            parent_closure,
            identity,
            device_content_sha256,
            device_artifact,
            layers,
        };
        checkpoint.validate()?;

        Ok(checkpoint)
    }

    pub(crate) fn validate(&self) -> Result<(), SchedulerError> {
        if self.layers.is_empty()
            || self.layers.len()
                > crucible_engine::exact_checkpoint::MAX_EXACT_CHECKPOINT_RAM_LAYERS
        {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from("exact RAM checkpoint has an invalid layer count"),
            });
        }
        let Some(first) = self.layers.first() else {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from("exact RAM checkpoint has no direct base"),
            });
        };
        if first.kind != ProductionExactRamKind::Direct || first.parent.is_some() {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "exact RAM checkpoint chain does not start with a direct layer",
                ),
            });
        }
        if (self.layers.len() > 1) != self.parent_closure.is_some() {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "exact RAM parent-closure provenance differs from the retained chain",
                ),
            });
        }
        let topology = first.topology;
        for pair in self.layers.windows(2) {
            let [parent, child] = pair else {
                continue;
            };
            if child.kind != ProductionExactRamKind::Delta
                || child.parent != Some(parent.identity)
                || child.topology != topology
            {
                return Err(SchedulerError::BoundaryViolation {
                    message: String::from("exact RAM checkpoint delta chain is not contiguous"),
                });
            }
        }
        if self.layers.iter().any(|layer| {
            layer.ram_regions == 0 || layer.artifact.length == 0 || layer.artifact.sparse
        }) || self.device_artifact.length == 0
            || self.device_artifact.sparse
        {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from("exact RAM checkpoint contains empty QEMU artifacts"),
            });
        }
        Ok(())
    }

    pub(crate) const fn requires_direct_compaction(&self) -> bool {
        self.layers.len() >= crucible_engine::exact_checkpoint::MAX_EXACT_CHECKPOINT_RAM_LAYERS
    }

    /// Builds the retained chain for one admitted direct or delta capture.
    ///
    /// A direct capture rebases the chain and deliberately drops all parent
    /// provenance. A delta capture appends to the authenticated parent chain.
    ///
    /// # Errors
    ///
    /// Returns an error when a delta has no retained parent, allocation fails,
    /// or the resulting direct-then-delta chain is invalid.
    pub(crate) fn from_captured_layer(
        parent_closure: Option<ContentHash>,
        parent: Option<Self>,
        capture_kind: ProductionExactRamKind,
        device_content_sha256: ContentHash,
        device_artifact: ProductionCheckpointArtifact,
        layer: ProductionExactRamLayer,
    ) -> Result<Self, SchedulerError> {
        if capture_kind == ProductionExactRamKind::Direct {
            // A direct capture is a complete replacement. The published parent
            // owner remains live until durable publication, but it must not be
            // reachable from the replacement manifest.
            return Self::new(None, device_content_sha256, device_artifact, vec![layer]);
        }

        let mut layers = parent
            .ok_or_else(|| SchedulerError::BoundaryViolation {
                message: String::from("delta exact checkpoint lost its authenticated parent chain"),
            })?
            .layers;
        layers
            .try_reserve_exact(1)
            .map_err(|error| SchedulerError::BoundaryViolation {
                message: format!("extend exact RAM checkpoint layers: {error}"),
            })?;
        layers.push(layer);

        Self::new(
            parent_closure,
            device_content_sha256,
            device_artifact,
            layers,
        )
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ProductionCheckpointArtifact {
    pub(super) source: ProductionCheckpointArtifactSource,
    pub(super) identity: ContentHash,
    pub(super) length: u64,
    pub(super) chunks: Vec<ContentHash>,
    pub(super) sparse: bool,
    pub(super) extents: Vec<checkpoint_store::ArtifactExtent>,
}

#[derive(Clone, Debug)]
pub(super) enum ProductionCheckpointArtifactSource {
    #[cfg(any(test, feature = "test-support"))]
    File(PathBuf),
    /// Private capture staging whose bytes have not crossed durable publication.
    ChunkStore(PathBuf),
    /// Shared CAS storage guarded by authenticated inode metadata.
    RetainedChunkStore(Arc<RetainedChunkStoreLease>),
}

#[derive(Debug)]
pub(super) struct RetainedChunkStoreLease {
    pub(super) directory: PathBuf,
    pub(super) objects: BTreeMap<ContentHash, RetainedCheckpointObject>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RetainedCheckpointObject {
    pub(super) device: u64,
    pub(super) inode: u64,
    pub(super) length: u64,
    pub(super) modified_seconds: i64,
    pub(super) modified_nanoseconds: i64,
    pub(super) changed_seconds: i64,
    pub(super) changed_nanoseconds: i64,
}

#[derive(Debug)]
pub(super) struct ProductionVmExactCheckpointSet {
    pub(super) identity: ContentHash,
    pub(super) configuration: Configuration,
    pub(super) scheduler: Arc<SingleSchedulerCheckpoint>,
    pub(super) event_log_objects: Arc<BTreeMap<ContentHash, Vec<u8>>>,
    pub(super) signal_artifact_objects: Arc<BTreeMap<ContentHash, Vec<u8>>>,
    pub(super) trigger_state: EventGraphState,
    pub(super) assertion_state: HostAssertionEvaluatorCheckpoint,
    pub(super) terminal_verdict: Option<QuantumTerminalVerdict>,
    pub(super) terminal_cause: Option<CheckpointTerminalCause>,
    pub(super) initial_lifecycle_observations_pending: bool,
    pub(super) branch: Option<ProductionVmBranchConfig>,
    pub(super) recorded_controls: Vec<ProductionVmRecordedControl>,
    pub(super) selectable_catalog_plans:
        BTreeMap<NodeId, crucible_qemu_protocol::selectable_catalog_plan::SelectableCatalogPlan>,
    pub(super) fault_checkpoint: Option<ProductionFaultRuntimeCheckpoint>,
    pub(super) targets: BTreeMap<NodeId, ProductionVmExactCheckpointTarget>,
    pub(super) failed_host_io: BTreeMap<NodeId, ProductionFailedNodeState>,
    pub(super) node_generations: BTreeMap<NodeId, u64>,
    pub(super) node_service_states: BTreeMap<NodeId, ProductionNodeServiceState>,
    pub(super) repository_restore: Option<RepositoryExactRestoreAuthority>,
}

impl ProductionVmExactCheckpointSet {
    /// Converts this exact checkpoint into the unified [`FrozenRun`] carrier.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError::BoundaryViolation`] if the scheduler checkpoint
    /// cannot reconstruct its deterministic [`JournalPosition`].
    pub(crate) fn into_frozen_run(self) -> Result<FrozenRun, SchedulerError> {
        let journal_position = self.scheduler.journal_position().map_err(|error| {
            SchedulerError::BoundaryViolation {
                message: format!("reconstruct journal position for frozen exact run: {error}"),
            }
        })?;
        Ok(FrozenRun {
            frozen_arena: FrozenRunArena {
                configuration: self.configuration,
                scheduler: self.scheduler,
                event_log_objects: self.event_log_objects,
                signal_artifact_objects: self.signal_artifact_objects,
                trigger_state: self.trigger_state,
                assertion_state: self.assertion_state,
                terminal_verdict: self.terminal_verdict,
                terminal_cause: self.terminal_cause,
                initial_lifecycle_observations_pending: self.initial_lifecycle_observations_pending,
                branch: self.branch,
                recorded_controls: Arc::new(self.recorded_controls),
                selectable_catalog_plans: self.selectable_catalog_plans,
                fault_checkpoint: self.fault_checkpoint,
                failed_host_io: self.failed_host_io,
                node_generations: self.node_generations,
                node_service_states: self.node_service_states,
            },
            journal_position,
            tier_attachment: FrozenRunTierAttachment::Exact(Box::new(ExactTierAttachment {
                identity: self.identity,
                targets: self.targets,
                repository_restore: self.repository_restore,
            })),
        })
    }

    /// Reconstructs an exact checkpoint set from a unified [`FrozenRun`].
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError::BoundaryViolation`] if the frozen run does not
    /// carry an `Exact` tier attachment.
    pub(crate) fn from_frozen_run(frozen: FrozenRun) -> Result<Self, SchedulerError> {
        let FrozenRunTierAttachment::Exact(exact) = frozen.tier_attachment else {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "expected Exact tier attachment when restoring exact checkpoint from FrozenRun",
                ),
            });
        };
        let arena = frozen.frozen_arena;
        Ok(Self {
            identity: exact.identity,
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
            targets: exact.targets,
            failed_host_io: arena.failed_host_io,
            node_generations: arena.node_generations,
            node_service_states: arena.node_service_states,
            repository_restore: exact.repository_restore,
        })
    }

    /// Computes the non-gating StateRoot v0 verification digest for this exact checkpoint.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError::BoundaryViolation`] if canonical encoding fails.
    // crucible-lint: allow rust-allow -- non-gating StateRoot v0 verification digest accessor retained for diagnostics.
    #[allow(dead_code)]
    pub fn state_root_v0(&self) -> Result<StateRootV0, SchedulerError> {
        let journal_position = self.scheduler.journal_position().map_err(|error| {
            SchedulerError::BoundaryViolation {
                message: format!("reconstruct journal position for state-root v0: {error}"),
            }
        })?;
        compute_state_root_v0(&StateRootV0Inputs {
            configuration: &self.configuration,
            scheduler: &self.scheduler,
            journal_position: &journal_position,
            trigger_state: &self.trigger_state,
            assertion_state: &self.assertion_state,
            terminal_verdict: self.terminal_verdict.as_ref(),
            terminal_cause: self.terminal_cause.as_ref(),
            initial_lifecycle_observations_pending: self.initial_lifecycle_observations_pending,
            node_service_states: &self.node_service_states,
            failed_host_io: &self.failed_host_io,
            selectable_catalog_plans: &self.selectable_catalog_plans,
            fault_checkpoint_id: self
                .fault_checkpoint
                .as_ref()
                .map(ProductionFaultRuntimeCheckpoint::id),
            recorded_controls: &self.recorded_controls,
        })
    }
}

pub(super) struct RepositoryExactRestoreAuthority {
    pub(super) targets: crucible_engine::exact_checkpoint::ExactCheckpointTraversedClosureBinding,
    pub(super) configuration: Arc<Configuration>,
    pub(super) scheduler: Arc<SingleSchedulerCheckpoint>,
    pub(super) open:
        Arc<dyn Fn(ContentHash) -> std::io::Result<Box<dyn std::io::Read + Send>> + Send + Sync>,
}

impl std::fmt::Debug for RepositoryExactRestoreAuthority {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RepositoryExactRestoreAuthority")
            .field("targets", &self.targets)
            .finish_non_exhaustive()
    }
}

impl RepositoryExactRestoreAuthority {
    pub(super) fn take_node_admission(
        &mut self,
        node: &NodeId,
        snapshot: ExactSnapshotHandle,
        paused: bool,
    ) -> Result<ProductionVmExactNodeRestoreAdmission, LifecycleApiError> {
        let target = self.targets.take_target(node).map_err(|error| {
            loop_factory_error(format!("claim authenticated exact target: {error}"))
        })?;
        Ok(ProductionVmExactNodeRestoreAdmission {
            basis: ProductionVmExactNodeRestoreBasis {
                target,
                node: node.clone(),
                configuration: Arc::clone(&self.configuration),
                scheduler: Arc::clone(&self.scheduler),
                snapshot,
                paused,
                open: Arc::clone(&self.open),
            },
        })
    }

    pub(super) fn take_replay_node_admission(
        &mut self,
        node: &NodeId,
        snapshot: ExactSnapshotHandle,
        paused: bool,
        process_generation: u64,
        selectable_catalog_plan: Option<
            crucible_qemu_protocol::selectable_catalog_plan::SelectableCatalogPlan,
        >,
    ) -> Result<ProductionVmReplayExactNodeRestoreAdmission, LifecycleApiError> {
        let target = self.targets.take_target(node).map_err(|error| {
            loop_factory_error(format!("claim authenticated exact replay target: {error}"))
        })?;
        Ok(ProductionVmReplayExactNodeRestoreAdmission {
            basis: ProductionVmExactNodeRestoreBasis {
                target,
                node: node.clone(),
                configuration: Arc::clone(&self.configuration),
                scheduler: Arc::clone(&self.scheduler),
                snapshot,
                paused,
                open: Arc::clone(&self.open),
            },
            process_generation,
            selectable_catalog_plan,
        })
    }
}

/// Process-free authority retained after a node commits permanent failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ProductionFailedNodeState {
    pub(super) host_io: QemuHostIoCheckpoint,
    pub(super) fingerprint: FingerprintSample,
}

impl ProductionFailedNodeState {
    pub(super) fn new(
        node: &NodeId,
        host_io: QemuHostIoCheckpoint,
        fingerprint: FingerprintSample,
    ) -> Result<Self, SchedulerError> {
        if fingerprint.node != *node {
            return Err(SchedulerError::BoundaryViolation {
                message: format!(
                    "failed-node fingerprint for `{}` names `{}`",
                    node.name, fingerprint.node.name
                ),
            });
        }

        Ok(Self {
            host_io,
            fingerprint,
        })
    }
}

pub(super) struct ProductionVmHotForkRestore {
    pub(super) expected_times: BTreeMap<NodeId, VirtualTime>,
    pub(super) adoptions: BTreeMap<NodeId, ProductionVmHotForkNodeAdoption>,
    pub(super) immutable_root_images: BTreeMap<NodeId, ContentHash>,
    pub(super) disk_bases: BTreeMap<NodeId, hot_fork::disk_basis::ProductionVmHotForkDiskBasis>,
    pub(super) block_bindings: BTreeMap<NodeId, storage_faults::ProductionBlockBinding>,
    pub(super) ninep_bindings: BTreeMap<NodeId, storage_faults::ProductionNinepBinding>,
    pub(super) active_host_io: BTreeMap<NodeId, QemuHostIoCheckpoint>,
    pub(super) scheduler_identity: ContentHash,
    pub(super) hot_fork_scheduler: Option<Arc<SingleScheduler>>,
    pub(super) journal_position: Option<crucible_engine::scheduler::run_journal::JournalPosition>,
    pub(super) inherited_exact_ram_rebase: BTreeMap<NodeId, QmpCheckpointIdentity>,
}

pub(super) struct ProductionVmHotForkRestoreParts {
    pub(super) config: ProductionVmLifecycleConfig,
    pub(super) checkpoint: ProductionVmExactCheckpointSet,
    pub(super) immutable_root_images: BTreeMap<NodeId, ContentHash>,
    pub(super) disk_bases: BTreeMap<NodeId, hot_fork::disk_basis::ProductionVmHotForkDiskBasis>,
    pub(super) block_bindings: BTreeMap<NodeId, storage_faults::ProductionBlockBinding>,
    pub(super) ninep_bindings: BTreeMap<NodeId, storage_faults::ProductionNinepBinding>,
    pub(super) active_host_io: BTreeMap<NodeId, QemuHostIoCheckpoint>,
    pub(super) scheduler_identity: ContentHash,
    pub(super) hot_fork_scheduler: Option<Arc<SingleScheduler>>,
    pub(super) journal_position: Option<crucible_engine::scheduler::run_journal::JournalPosition>,
    pub(super) inherited_exact_ram_rebase: BTreeMap<NodeId, QmpCheckpointIdentity>,
}

pub(super) struct HotForkAdoptionInventory {
    pub(super) expected_times: BTreeMap<NodeId, VirtualTime>,
    pub(super) node_generations: BTreeMap<NodeId, u64>,
}

pub(super) fn validate_failed_host_io_topology(
    source: &ScenarioDefForm,
    service_states: &BTreeMap<NodeId, ProductionNodeServiceState>,
    failed_host_io: &BTreeMap<NodeId, ProductionFailedNodeState>,
) -> Result<(), LifecycleApiError> {
    let expected_failed = service_states
        .iter()
        .filter_map(|(node, state)| {
            (*state == ProductionNodeServiceState::PermanentlyFailed).then_some(node)
        })
        .collect::<BTreeSet<_>>();
    if failed_host_io.keys().collect::<BTreeSet<_>>() != expected_failed {
        return Err(loop_factory_error(
            "failed-node host-I/O owner partition is incomplete",
        ));
    }

    for (owner, failed) in failed_host_io {
        if failed.fingerprint.node != *owner {
            return Err(loop_factory_error(format!(
                "failed-node fingerprint for `{}` names `{}`",
                owner.name, failed.fingerprint.node.name
            )));
        }
        let checkpoint = &failed.host_io;
        let block_node = source.world().io_nodes().find(|node| {
            node.owner == *owner && matches!(node.kind, WorldIoNodeKind::Block { .. })
        });
        let ninep_node = source.world().io_nodes().find(|node| {
            node.owner == *owner && matches!(node.kind, WorldIoNodeKind::NineP { .. })
        });
        if checkpoint.block().is_some() != block_node.is_some()
            || checkpoint.ninep().is_some() != ninep_node.is_some()
        {
            return Err(loop_factory_error(format!(
                "failed-node host-I/O topology differs for `{}`",
                owner.name
            )));
        }
        if let (Some(block), Some(node)) = (checkpoint.block(), block_node) {
            let WorldIoNodeKind::Block {
                base_image,
                base_length,
                ..
            } = &node.kind
            else {
                return Err(loop_factory_error("failed block node changed kind"));
            };
            if block.base_image() != base_image.hash() || block.device_length() != *base_length {
                return Err(loop_factory_error(format!(
                    "failed block continuation differs for `{}`",
                    node.id.name
                )));
            }
        }
        if let (Some(ninep), Some(node)) = (checkpoint.ninep(), ninep_node) {
            let WorldIoNodeKind::NineP { tree, .. } = &node.kind else {
                return Err(loop_factory_error("failed 9p node changed kind"));
            };
            if ninep.tree() != tree.hash() {
                return Err(loop_factory_error(format!(
                    "failed 9p continuation differs for `{}`",
                    node.id.name
                )));
            }
        }
    }
    Ok(())
}

pub(super) fn validate_exact_checkpoint_artifact(
    artifact: &ProductionCheckpointArtifact,
    role: &str,
) -> Result<(), LifecycleApiError> {
    let observed = match &artifact.source {
        #[cfg(any(test, feature = "test-support"))]
        ProductionCheckpointArtifactSource::File(path) => hash_file(path).map_err(|error| {
            loop_factory_error(format!(
                "read exact checkpoint {role} artifact {}: {error}",
                path.display()
            ))
        })?,
        ProductionCheckpointArtifactSource::ChunkStore(directory) => {
            checkpoint_store::validate_chunked_artifact(directory, artifact)?
        }
        ProductionCheckpointArtifactSource::RetainedChunkStore(lease) => {
            let _ = lease;
            checkpoint_store::validate_retained_chunked_artifact_with_boundary(
                artifact,
                &mut || Ok(()),
            )?
        }
    };
    if observed != artifact.identity {
        return Err(loop_factory_error(format!(
            "exact checkpoint {role} artifact failed content authentication"
        )));
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub(super) struct ProductionVmRecordedControl {
    pub(super) configuration: Configuration,
    pub(super) node_times: BTreeMap<NodeId, VirtualTime>,
    pub(super) control: Vec<ControlOperation>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ProductionNodeServiceState {
    Running,
    PoweredOff,
    PermanentlyFailed,
}

pub(super) fn restored_node_paused(
    state: ProductionNodeServiceState,
) -> Result<bool, LifecycleApiError> {
    match state {
        ProductionNodeServiceState::Running => Ok(false),
        ProductionNodeServiceState::PoweredOff => Ok(true),
        ProductionNodeServiceState::PermanentlyFailed => Err(loop_factory_error(
            "permanently failed node cannot carry an exact restore target",
        )),
    }
}

/// One-shot exact-node restore admitted by complete API semantic validation.
#[must_use = "an authenticated node restore must be consumed by the guarded launcher"]
pub struct ProductionVmExactNodeRestoreAdmission {
    pub(super) basis: ProductionVmExactNodeRestoreBasis,
}

pub(super) struct ProductionVmExactNodeRestoreBasis {
    pub(super) target: crucible_engine::exact_checkpoint::ExactCheckpointStructuralTargetClaim,
    pub(super) node: NodeId,
    pub(super) configuration: Arc<Configuration>,
    pub(super) scheduler: Arc<SingleSchedulerCheckpoint>,
    pub(super) snapshot: ExactSnapshotHandle,
    pub(super) paused: bool,
    pub(super) open:
        Arc<dyn Fn(ContentHash) -> std::io::Result<Box<dyn std::io::Read + Send>> + Send + Sync>,
}

impl std::fmt::Debug for ProductionVmExactNodeRestoreAdmission {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProductionVmExactNodeRestoreAdmission")
            .field("target", &self.basis.target)
            .field("snapshot", &self.basis.snapshot)
            .field("paused", &self.basis.paused)
            .finish_non_exhaustive()
    }
}

/// One-shot exact-node restore admitted only for replay validation.
#[must_use = "an authenticated replay restore must be consumed by the replay coordinator"]
pub struct ProductionVmReplayExactNodeRestoreAdmission {
    pub(super) basis: ProductionVmExactNodeRestoreBasis,
    pub(super) process_generation: u64,
    pub(super) selectable_catalog_plan:
        Option<crucible_qemu_protocol::selectable_catalog_plan::SelectableCatalogPlan>,
}

impl std::fmt::Debug for ProductionVmReplayExactNodeRestoreAdmission {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProductionVmReplayExactNodeRestoreAdmission")
            .field("target", &self.basis.target)
            .field("snapshot", &self.basis.snapshot)
            .finish_non_exhaustive()
    }
}

/// Atomic exact restore whose final run state comes from authenticated lifecycle state.
#[must_use = "an authenticated exact restore must be launched or discarded"]
pub struct ProductionVmAtomicExactRestore {
    pub(super) request: crucible_qemu_host::QemuProductionExactRestoreRequest,
    pub(super) paused: bool,
}

impl ProductionVmAtomicExactRestore {
    /// Materializes and restores the exact node at its persisted service disposition.
    ///
    /// # Errors
    ///
    /// Returns [`crucible_qemu_host::QemuLiveNodeStepGateError`] when authenticated
    /// materialization, QEMU restore, or the persisted running transition fails.
    pub fn launch(
        self,
    ) -> Result<(QemuNode, QemuPreparedRunDirectory), crucible_qemu_host::QemuLiveNodeStepGateError>
    {
        let launched = self.request.launch()?;
        if self.paused {
            Ok(launched.into_node_and_run_directory())
        } else {
            launched.into_running_node_and_run_directory()
        }
    }
}

impl ProductionVmExactNodeRestoreAdmission {
    /// Returns the repository root that must seal this generation's process contract.
    #[must_use]
    pub fn repository_root(&self) -> ContentHash {
        ContentHash {
            bytes: self.basis.target.repository_root().content_id().digest(),
        }
    }

    /// Authenticates the concrete node continuation and launches its atomic restore.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError`] when the structural target differs from
    /// the decoded continuation, an authenticated object cannot be opened, or
    /// QEMU rejects materialization, sealing, restore, or disposition.
    pub fn into_atomic_restore(
        self,
        request: ProductionVmNodeLaunchRequest<'_>,
        run_directory: QemuPreparedRunDirectory,
        process_contract: &crucible_qemu_host::QemuChildProcessContract,
    ) -> Result<ProductionVmAtomicExactRestore, LifecycleApiError> {
        let paused = self.basis.paused;
        let launch = request
            .launch()
            .clone()
            .with_run_directory(run_directory.path());
        let request = admit_atomic_exact_restore(
            self.basis,
            launch,
            run_directory,
            process_contract,
            request.node().clone(),
            request.router_name(),
            request.crash_detector(),
        )?;
        Ok(ProductionVmAtomicExactRestore { request, paused })
    }
}

impl ProductionVmReplayExactNodeRestoreAdmission {
    /// Returns the repository-authenticated QEMU lifecycle generation.
    #[must_use]
    pub const fn process_generation(&self) -> u64 {
        self.process_generation
    }

    /// Returns the authenticated World node identity used to select baked genesis.
    #[must_use]
    pub fn node(&self) -> &NodeId {
        &self.basis.node
    }

    /// Returns the authenticated modeled snapshot used by replay comparison.
    #[must_use]
    pub const fn snapshot(&self) -> &ExactSnapshotHandle {
        &self.basis.snapshot
    }

    /// Returns the authenticated modeled configuration identity.
    #[must_use]
    pub fn configuration_id(&self) -> ContentHash {
        self.basis.configuration.id()
    }

    /// Returns the checkpoint-restored selectable catalog plan for this node, when declared.
    #[must_use]
    pub const fn selectable_catalog_plan(
        &self,
    ) -> Option<&crucible_qemu_protocol::selectable_catalog_plan::SelectableCatalogPlan> {
        self.selectable_catalog_plan.as_ref()
    }

    /// Converts the admitted repository claim into a process-free replay match for tests.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn into_replay_oracle_match_for_test(
        self,
        runtime_hash: ContentHash,
    ) -> QemuReplayOracleMatch {
        let node = self.basis.node;
        let source = self.basis.target.into_verified_node_for_test();
        QemuReplayOracleMatch::from_authenticated_source_for_test(node, source, runtime_hash)
    }

    /// Consumes this admission into one replay-owned atomic exact restore.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError`] when structural execution authentication
    /// or atomic QEMU restore admission fails.
    pub fn into_replay_admission(
        self,
        launch: QemuLiveNodeStepGateConfig,
        run_directory: QemuPreparedRunDirectory,
        process_contract: &crucible_qemu_host::QemuChildProcessContract,
        crash_detector: impl Into<String>,
    ) -> Result<crucible_qemu_host::QemuReplayValidationExactAdmission, LifecycleApiError> {
        let node = self.basis.node.clone();
        let snapshot = self.basis.snapshot.clone();
        let request = admit_atomic_exact_restore(
            self.basis,
            launch.clone(),
            run_directory,
            process_contract,
            node.clone(),
            "crucible-router",
            crash_detector,
        )?;
        crucible_qemu_host::QemuReplayValidationExactAdmission::admit_atomic(
            launch, request, &snapshot, node,
        )
        .map_err(|error| loop_factory_error(format!("admit exact replay executor: {error}")))
    }
}

pub(super) fn admit_atomic_exact_restore(
    admission: ProductionVmExactNodeRestoreBasis,
    launch: QemuLiveNodeStepGateConfig,
    run_directory: QemuPreparedRunDirectory,
    process_contract: &crucible_qemu_host::QemuChildProcessContract,
    node: impl Into<NodeId>,
    router: impl Into<String>,
    crash_detector: impl Into<String>,
) -> Result<crucible_qemu_host::QemuProductionExactRestoreRequest, LifecycleApiError> {
    let snapshot = admission.snapshot;
    let (target, streams) = admission
        .target
        .authenticate_execution_and_open_streams(
            &admission.configuration,
            snapshot.checkpoint(),
            &admission.scheduler,
            move |identity| (admission.open)(identity),
        )
        .map_err(|error| loop_factory_error(format!("authenticate exact node: {error}")))?;
    crucible_qemu_host::QemuProductionExactRestoreRequest::new(
        crucible_qemu_host::QemuProductionExactRestoreProfile {
            config: launch,
            run_directory,
            snapshot,
            node: node.into(),
            router: router.into(),
            crash_detector: crash_detector.into(),
        },
        process_contract,
        target,
        streams,
    )
    .map_err(|error| loop_factory_error(format!("admit atomic exact restore: {error}")))
}
