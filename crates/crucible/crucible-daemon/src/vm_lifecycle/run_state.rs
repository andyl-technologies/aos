//! Five-class state separation, unified `FrozenRun`, settlement, and StateRoot v0 probe.
//!
//! [`ProductionVmLifecycleLoop`] partitions every field into five disjoint
//! architectural classes so modeled state, immutable inputs, live OS handles,
//! reconstructible caches, and unsettled per-quantum transients cannot mix:
//!
//! 1. [`RunArena`] — modeled simulation state defining deterministic run identity.
//! 2. [`RunInputs`] — immutable scenario, configuration, and authored artifacts.
//! 3. [`RunAuthority`] — non-`Clone` live OS handles (QEMU processes, leases,
//!    run directories, sockets, cgroups, and disk pins).
//! 4. [`RunCaches`] — reconstructible lookup tables, lowered graphs, and caches.
//! 5. [`RunTransients`] — per-quantum scratch and unsettled host continuations.
//!
//! Capturing an exact checkpoint or hot-fork source world produces a unified
//! [`FrozenRun`] pairing a process-neutral [`FrozenRunArena`], a
//! [`JournalPosition`], and a tier-specific [`FrozenRunTierAttachment`].

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

use crucible_control_server::debug_gateway::DebugGatewayProcess;
use crucible_engine::scheduler::run_journal::JournalPosition;
use crucible_engine::{
    BackendQuantumLoop, BlackBoxHostOracle, CheckpointTerminalCause, Configuration, ContentHash,
    EventGraph, EventGraphState, GdbAttachInfo, HostAssertionEvaluator,
    HostAssertionEvaluatorCheckpoint, NodeId, QuantumTerminalVerdict, ScenarioDef, ScenarioDefForm,
    SchedulerError, SingleScheduler, SingleSchedulerCheckpoint, World,
};
use crucible_qemu_host::{
    ProductionFaultRuntime, ProductionFaultRuntimeCheckpoint, QemuHostIoCheckpoint,
    QemuLiveNodeStepGateConfig, QemuNodeSet,
};

use super::network_faults::ProductionFaultNetworkInterceptor;
use super::quantum_loop::{
    ExactCheckpointPublicationState, LifecycleStatePersistence, PendingHeldHostOutcomes,
    PendingLiveNetworkPrefix,
};
use super::ram_paging;
use super::runtime::ProductionExactCheckpointNotReady;
use super::runtime::progress::RuntimeProgress;
use super::{
    ProductionExactRamPublishedParent, ProductionFailedNodeState, ProductionLifecycleJournal,
    ProductionNodeServiceState, ProductionRepositoryExactRamRebase, ProductionRunDirectory,
    ProductionRunManifest, ProductionVmBranchConfig, ProductionVmDebugRuntimeEvidence,
    ProductionVmExactCheckpointTarget, ProductionVmLifecycleConfig, ProductionVmLifecycleLoop,
    ProductionVmNodeLauncher, ProductionVmNodeLease, ProductionVmRecordedControl,
    RepositoryExactRestoreAuthority, hot_fork, storage_faults,
};

/// Domain separator for the non-gating StateRoot v0 verification digest.
const STATE_ROOT_V0_DOMAIN: &[u8] = b"crucible.state-root.v0\0";

/// Class 1: modeled host-side simulation state that evolves with the run.
///
/// Every value here contributes to deterministic run behavior and is captured
/// into [`FrozenRunArena`] across exact checkpoints and hot forks. No live OS
/// process handles, file descriptors, host paths, or cgroup leases live here.
pub(crate) struct RunArena {
    pub(super) trigger_state: EventGraphState,
    pub(super) assertion_evaluator: HostAssertionEvaluator,
    pub(super) terminal_verdict: Option<QuantumTerminalVerdict>,
    pub(super) checkpoint_terminal_cause: Option<CheckpointTerminalCause>,
    pub(super) initial_lifecycle_observations_pending: bool,
    pub(super) branch: Option<ProductionVmBranchConfig>,
    pub(super) continuation_branches: VecDeque<ProductionVmBranchConfig>,
    pub(super) signal_fault_branches: VecDeque<crucible_engine::SignalFaultCampaignBranch>,
    pub(super) promote_signal_fault_campaign_choices: bool,
    pub(super) failed_host_io: BTreeMap<NodeId, ProductionFailedNodeState>,
    pub(super) fault_runtime: Arc<std::sync::Mutex<ProductionFaultRuntime>>,
    pub(super) fault_replay_installed: bool,
    pub(super) fault_search_overrides_installed: bool,
    pub(super) node_service_states: BTreeMap<NodeId, ProductionNodeServiceState>,
    /// Copy-on-write recorded control history shared cheaply across captures.
    pub(super) recorded_controls: Arc<Vec<ProductionVmRecordedControl>>,
}

/// Class 2: immutable construction inputs, scenario definition, and authored artifacts.
pub(crate) struct RunInputs {
    pub(super) scenario: ScenarioDef,
    pub(super) source: ScenarioDefForm,
    pub(super) config: ProductionVmLifecycleConfig,
    pub(super) trigger_world: World,
    pub(super) block_bindings: BTreeMap<NodeId, storage_faults::ProductionBlockBinding>,
    pub(super) ninep_bindings: BTreeMap<NodeId, storage_faults::ProductionNinepBinding>,
    pub(super) immutable_root_images: BTreeMap<NodeId, ContentHash>,
    pub(super) signal_artifact_objects: Arc<BTreeMap<ContentHash, Vec<u8>>>,
}

/// Class 3: non-`Clone` live operating-system handles and containment authority.
///
/// Declaration order is load-bearing for fail-closed drop semantics:
/// `inner` (owning QEMU nodes) drops before `node_leases` and `node_launcher`,
/// which drop before `_run_directory`, `retained_hot_fork_disk_owners`, and
/// `retained_resource_owners` (aggregate quota release).
pub(crate) struct RunAuthority {
    pub(super) inner:
        BackendQuantumLoop<SingleScheduler, QemuNodeSet, ProductionFaultNetworkInterceptor>,
    pub(super) block_devices: storage_faults::ProductionBlockDevices,
    pub(super) node_run_directories: BTreeMap<NodeId, PathBuf>,
    pub(super) node_generations: BTreeMap<NodeId, u64>,
    pub(super) node_leases: BTreeMap<NodeId, Box<dyn ProductionVmNodeLease>>,
    pub(super) node_lease_cleanup_failed: bool,
    pub(super) lifecycle_journal: ProductionLifecycleJournal,
    pub(super) lifecycle_persistence: LifecycleStatePersistence,
    pub(super) run_manifest: ProductionRunManifest,
    pub(super) debug_backend_paths: BTreeMap<NodeId, PathBuf>,
    pub(super) debug_gateway: Option<DebugGatewayProcess>,
    pub(super) debug_attach: Option<GdbAttachInfo>,
    pub(super) debug_gateway_teardown_required: bool,
    pub(super) indeterminate_debug_candidate: Option<Box<ProductionVmLifecycleLoop>>,
    pub(super) node_launcher: Box<dyn ProductionVmNodeLauncher>,
    // Declared after `inner` (QEMU processes) and before `_run_directory` so
    // QEMU processes stop before page permits/backing files release, and
    // backing files close before the temporary run directory is removed.
    pub(super) ram_paging: Option<ram_paging::ProductionVmRamPagingAuthority>,
    pub(super) _run_directory: ProductionRunDirectory,
    // Disk pins close after authenticated reap, before aggregate quota release.
    pub(super) retained_hot_fork_disk_owners: Vec<Box<dyn Send>>,
    pub(super) retained_resource_owners: Vec<Box<dyn Send>>,
    pub(super) hot_fork_backing_files:
        BTreeMap<NodeId, Vec<hot_fork::disk_basis::ImmutableHotForkBackingFile>>,
}

/// Non-canonical cache key for skipping redundant pre-RUN
/// [`ProductionVmLifecycleLoop::settle_trigger_graph`] evaluations.
///
/// Stored strictly in [`RunCaches`] (never in [`RunArena`]). Equality requires
/// exact agreement across every scheduler and arena input that affects trigger
/// evaluation, assertion observation, or derived scheduler wakeup caps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SettledTriggerGraphKey {
    pub(super) frontier: crucible_engine::VirtualTime,
    pub(super) event_log_offset: crucible_engine::EventLogOffset,
    pub(super) armed_timers: BTreeMap<crucible_engine::TimerId, crucible_engine::VirtualTime>,
    pub(super) quiescence: crucible_engine::SchedulerQuiescence,
    pub(super) terminal_verdict_present: bool,
    pub(super) trigger_wakeup: Option<crucible_engine::SimInstant>,
}

/// Class 4: reconstructible derived graphs, lookup tables, and run-local catalogs.
pub(crate) struct RunCaches {
    pub(super) trigger_graph: EventGraph,
    pub(super) assertion_oracle: BlackBoxHostOracle,
    pub(super) launch_configs: BTreeMap<NodeId, QemuLiveNodeStepGateConfig>,
    pub(super) node_indexes: BTreeMap<NodeId, usize>,
    pub(super) checkpoint_targets: BTreeMap<ContentHash, ExactCheckpointPublicationState>,
    pub(super) exact_ram_parents: BTreeMap<ContentHash, ProductionExactRamPublishedParent>,
    pub(super) repository_exact_ram_rebase: Option<ProductionRepositoryExactRamRebase>,
    pub(super) debug_runtime_evidence: Vec<ProductionVmDebugRuntimeEvidence>,
    pub(super) ram_snapshot_manifests: BTreeMap<NodeId, crucible_store::ram::PersistedRamSnapshot>,
    pub(super) ram_paging_stats: ram_paging::ProductionVmRamPagingStats,
    pub(super) last_settled_trigger_key: Option<SettledTriggerGraphKey>,
    #[cfg(test)]
    pub(super) trigger_settle_evaluations: u64,
}

/// Class 5: per-quantum scratch state and unsettled host continuations.
///
/// Must be settled before capturing a [`FrozenRun`] for exact checkpointing,
/// hot fork, or graceful drain pause.
pub(crate) struct RunTransients {
    pub(super) runtime_progress: RuntimeProgress,
    pub(super) pending_live_network_prefix: Option<PendingLiveNetworkPrefix>,
    pub(super) pending_held_host_outcomes: Option<PendingHeldHostOutcomes>,
    pub(super) storage_fault_observations: storage_faults::ProductionStorageObservations,
}

/// Process-neutral frozen modeled state shared across exact and hot tiers.
#[derive(Debug)]
pub(crate) struct FrozenRunArena {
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
    pub(super) recorded_controls: Arc<Vec<ProductionVmRecordedControl>>,
    pub(super) selectable_catalog_plans:
        BTreeMap<NodeId, crucible_qemu_protocol::selectable_catalog_plan::SelectableCatalogPlan>,
    pub(super) fault_checkpoint: Option<ProductionFaultRuntimeCheckpoint>,
    pub(super) failed_host_io: BTreeMap<NodeId, ProductionFailedNodeState>,
    pub(super) node_generations: BTreeMap<NodeId, u64>,
    pub(super) node_service_states: BTreeMap<NodeId, ProductionNodeServiceState>,
}

impl FrozenRunArena {
    /// Clones this frozen arena for branching without deep-copying shared `Arc` closures.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError::BoundaryViolation`] if cloning the embedded
    /// fault checkpoint fails.
    pub(super) fn try_clone_for_branch(&self) -> Result<Self, SchedulerError> {
        let fault_checkpoint =
            match &self.fault_checkpoint {
                Some(checkpoint) => Some(checkpoint.try_clone().map_err(|error| {
                    SchedulerError::BoundaryViolation {
                        message: format!("clone production fault continuation: {error}"),
                    }
                })?),
                None => None,
            };
        Ok(Self {
            configuration: self.configuration.clone(),
            scheduler: Arc::clone(&self.scheduler),
            event_log_objects: Arc::clone(&self.event_log_objects),
            signal_artifact_objects: Arc::clone(&self.signal_artifact_objects),
            trigger_state: self.trigger_state.clone(),
            assertion_state: self.assertion_state.clone(),
            terminal_verdict: self.terminal_verdict.clone(),
            terminal_cause: self.terminal_cause.clone(),
            initial_lifecycle_observations_pending: self.initial_lifecycle_observations_pending,
            branch: self.branch.clone(),
            recorded_controls: Arc::clone(&self.recorded_controls),
            selectable_catalog_plans: self.selectable_catalog_plans.clone(),
            fault_checkpoint,
            failed_host_io: self.failed_host_io.clone(),
            node_generations: self.node_generations.clone(),
            node_service_states: self.node_service_states.clone(),
        })
    }
}

/// Exact-checkpoint tier attachment stored in a [`FrozenRun`].
#[derive(Debug)]
pub(crate) struct ExactTierAttachment {
    pub(super) identity: ContentHash,
    pub(super) targets: BTreeMap<NodeId, ProductionVmExactCheckpointTarget>,
    pub(super) repository_restore: Option<RepositoryExactRestoreAuthority>,
}

/// Process-neutral hot-fork tier attachment stored in a [`FrozenRun`].
#[cfg(target_os = "linux")]
pub(crate) struct HotTierAttachment {
    pub(super) config: ProductionVmLifecycleConfig,
    pub(super) immutable_root_images: BTreeMap<NodeId, ContentHash>,
    pub(super) disk_bases: BTreeMap<NodeId, hot_fork::disk_basis::ProductionVmHotForkDiskBasis>,
    pub(super) block_bindings: BTreeMap<NodeId, storage_faults::ProductionBlockBinding>,
    pub(super) ninep_bindings: BTreeMap<NodeId, storage_faults::ProductionNinepBinding>,
    pub(super) active_host_io: BTreeMap<NodeId, QemuHostIoCheckpoint>,
    pub(super) scheduler_identity: ContentHash,
    pub(super) hot_fork_scheduler: Option<Arc<SingleScheduler>>,
    pub(super) inherited_exact_ram_rebase:
        BTreeMap<NodeId, crucible_qemu_host::QmpCheckpointIdentity>,
    pub(super) nodes: Vec<hot_fork::ProductionVmHotForkNodeBoundary>,
    pub(super) io_nodes: Vec<hot_fork::ProductionVmHotForkIoNodeBoundary>,
}

#[cfg(target_os = "linux")]
impl HotTierAttachment {
    pub(super) fn clone_for_branch(&self) -> Self {
        Self {
            config: self.config.clone(),
            immutable_root_images: self.immutable_root_images.clone(),
            disk_bases: self.disk_bases.clone(),
            block_bindings: self.block_bindings.clone(),
            ninep_bindings: self.ninep_bindings.clone(),
            active_host_io: self.active_host_io.clone(),
            scheduler_identity: self.scheduler_identity,
            hot_fork_scheduler: self.hot_fork_scheduler.as_ref().map(Arc::clone),
            inherited_exact_ram_rebase: self.inherited_exact_ram_rebase.clone(),
            nodes: self.nodes.clone(),
            io_nodes: self.io_nodes.clone(),
        }
    }
}

/// Tier-specific attachment carried alongside [`FrozenRunArena`] in a [`FrozenRun`].
pub(crate) enum FrozenRunTierAttachment {
    /// Durable exact-checkpoint target set and optional repository restore authority.
    Exact(Box<ExactTierAttachment>),
    /// Process-neutral hot-fork continuation attachments for live QEMU templates.
    #[cfg(target_os = "linux")]
    Hot(Box<HotTierAttachment>),
}

impl fmt::Debug for FrozenRunTierAttachment {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exact(exact) => formatter
                .debug_struct("Exact")
                .field("identity", &exact.identity)
                .field("target_count", &exact.targets.len())
                .field("repository_restore", &exact.repository_restore.is_some())
                .finish(),
            #[cfg(target_os = "linux")]
            Self::Hot(hot) => formatter
                .debug_struct("Hot")
                .field("node_count", &hot.nodes.len())
                .field("io_node_count", &hot.io_nodes.len())
                .field("active_host_io_count", &hot.active_host_io.len())
                .finish(),
        }
    }
}

/// Unified frozen continuation carrier for exact checkpoints and hot-fork worlds.
#[derive(Debug)]
pub(crate) struct FrozenRun {
    /// Modeled host-side arena state captured at the settled boundary.
    pub(crate) frozen_arena: FrozenRunArena,
    /// Exact Run Journal position (sealed segments + open tail by value).
    pub(crate) journal_position: JournalPosition,
    /// Tier-specific attachment (`Exact` or `Hot`).
    pub(crate) tier_attachment: FrozenRunTierAttachment,
}

impl FrozenRun {
    /// Returns the `Hot` tier attachment when this frozen run belongs to the hot tier.
    #[cfg(target_os = "linux")]
    pub(crate) fn hot_attachment(&self) -> Option<&HotTierAttachment> {
        match &self.tier_attachment {
            FrozenRunTierAttachment::Hot(hot) => Some(hot),
            FrozenRunTierAttachment::Exact(_) => None,
        }
    }

    /// Returns a mutable reference to the `Hot` tier attachment when present.
    #[cfg(target_os = "linux")]
    pub(crate) fn hot_attachment_mut(&mut self) -> Option<&mut HotTierAttachment> {
        match &mut self.tier_attachment {
            FrozenRunTierAttachment::Hot(hot) => Some(hot),
            FrozenRunTierAttachment::Exact(_) => None,
        }
    }

    /// Computes the non-gating StateRoot v0 verification digest for this frozen run.
    ///
    /// The digest covers only modeled `FrozenRunArena` state and `JournalPosition`,
    /// excluding process generations, host paths, file descriptors, and tier
    /// attachments so thin, exact, and hot realizations at the same boundary
    /// produce the identical digest.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError::BoundaryViolation`] if canonical encoding of
    /// scheduler, assertion, or host-I/O continuation bytes fails.
    pub(crate) fn state_root_v0(&self) -> Result<StateRootV0, SchedulerError> {
        compute_state_root_v0_from_arena(&self.frozen_arena, &self.journal_position)
    }
}

/// Purpose for which a production lifecycle boundary must be settled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettlePurpose {
    /// Durable exact checkpoint capture (savepoint or pause).
    ExactCheckpoint,
    /// Process-neutral hot-fork source world capture.
    HotFork,
    /// Graceful daemon drain pause (`Paused(Raw)`).
    DrainPause,
    /// Non-gating StateRoot v0 diagnostic probe.
    StateRootProbe,
}

impl SettlePurpose {
    /// Returns the stable kebab-case label for diagnostics.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::ExactCheckpoint => "exact-checkpoint",
            Self::HotFork => "hot-fork",
            Self::DrainPause => "drain-pause",
            Self::StateRootProbe => "state-root-probe",
        }
    }
}

/// Unified refusal naming why a lifecycle boundary is unsettled for a [`SettlePurpose`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnsettledBoundary {
    /// Standard exact-checkpoint readiness blocker.
    CheckpointNotReady(ProductionExactCheckpointNotReady),
    /// Unapplied cold-replay branch generations remain queued.
    UnappliedContinuationBranches,
    /// Active debug gateway, attachment, or unpublished checkpoint ownership remains.
    MutableDebugOrCheckpointOwnership,
    /// Live lifecycle journal entries or staged process replacements remain unfinished.
    UnsettledLifecycleJournal,
}

impl UnsettledBoundary {
    /// Projects this refusal to [`ProductionExactCheckpointNotReady`] when applicable.
    #[must_use]
    pub fn into_exact_checkpoint_not_ready(self) -> Option<ProductionExactCheckpointNotReady> {
        match self {
            Self::CheckpointNotReady(reason) => Some(reason),
            Self::UnappliedContinuationBranches
            | Self::MutableDebugOrCheckpointOwnership
            | Self::UnsettledLifecycleJournal => None,
        }
    }
}

impl fmt::Display for UnsettledBoundary {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CheckpointNotReady(reason) => reason.fmt(formatter),
            Self::UnappliedContinuationBranches => {
                formatter.write_str("unapplied cold-replay branch generations remain queued")
            }
            Self::MutableDebugOrCheckpointOwnership => {
                formatter.write_str("mutable debug or checkpoint ownership is active")
            }
            Self::UnsettledLifecycleJournal => {
                formatter.write_str("unresolved process-lifecycle ownership is active")
            }
        }
    }
}

/// Non-gating canonical BLAKE3 digest of `RunArena` + `JournalPosition` at a settled boundary.
///
/// Designed for cross-tier verification and diagnostics: equivalent thin,
/// exact-restored, and hot-forked runs at the same logical boundary produce
/// identical `StateRootV0` values regardless of host paths, PIDs, or process
/// generations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StateRootV0 {
    digest: ContentHash,
}

impl StateRootV0 {
    /// Wraps a canonical BLAKE3 digest.
    #[must_use]
    pub const fn from_hash(digest: ContentHash) -> Self {
        Self { digest }
    }

    /// Returns the underlying BLAKE3 [`ContentHash`].
    #[must_use]
    pub const fn as_hash(&self) -> ContentHash {
        self.digest
    }

    /// Returns the raw 32-byte digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.digest.bytes
    }

    /// Formats the digest as lowercase hexadecimal.
    #[must_use]
    pub fn to_hex(&self) -> String {
        self.digest.to_hex()
    }
}

impl fmt::Display for StateRootV0 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.digest.to_hex())
    }
}

fn update_len_prefixed(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

/// Inputs required to compute the non-gating StateRoot v0 verification digest.
pub(super) struct StateRootV0Inputs<'a> {
    pub(super) configuration: &'a Configuration,
    pub(super) scheduler: &'a SingleSchedulerCheckpoint,
    pub(super) journal_position: &'a JournalPosition,
    pub(super) trigger_state: &'a EventGraphState,
    pub(super) assertion_state: &'a HostAssertionEvaluatorCheckpoint,
    pub(super) terminal_verdict: Option<&'a QuantumTerminalVerdict>,
    pub(super) terminal_cause: Option<&'a CheckpointTerminalCause>,
    pub(super) initial_lifecycle_observations_pending: bool,
    pub(super) node_service_states: &'a BTreeMap<NodeId, ProductionNodeServiceState>,
    pub(super) failed_host_io: &'a BTreeMap<NodeId, ProductionFailedNodeState>,
    pub(super) selectable_catalog_plans: &'a BTreeMap<
        NodeId,
        crucible_qemu_protocol::selectable_catalog_plan::SelectableCatalogPlan,
    >,
    pub(super) fault_checkpoint_id: Option<ContentHash>,
    pub(super) recorded_controls: &'a [ProductionVmRecordedControl],
}

/// Computes the canonical BLAKE3 [`StateRootV0`] from modeled arena state and journal position.
///
/// # Errors
///
/// Returns [`SchedulerError::BoundaryViolation`] if any canonical component
/// encoding (scheduler, assertions, host I/O, or control records) fails.
pub(super) fn compute_state_root_v0(
    inputs: &StateRootV0Inputs<'_>,
) -> Result<StateRootV0, SchedulerError> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(STATE_ROOT_V0_DOMAIN);

    // 1. Modeled configuration identity.
    hasher.update(&inputs.configuration.id().bytes);

    // 2. Canonical scheduler continuation bytes.
    let scheduler_bytes =
        inputs
            .scheduler
            .canonical_bytes()
            .map_err(|error| SchedulerError::BoundaryViolation {
                message: format!("state-root v0 scheduler encoding failed: {error}"),
            })?;
    update_len_prefixed(&mut hasher, &scheduler_bytes);

    // 3. Run Journal position (digests + sealed segment identities + open-tail hashes).
    let jp = inputs.journal_position;
    hasher.update(&jp.base_sequence.to_be_bytes());
    hasher.update(&jp.entry_prefix.entry_count().to_be_bytes());
    hasher.update(&jp.entry_prefix.digest().bytes);
    hasher.update(&jp.causal_prefix.causal_count().to_be_bytes());
    hasher.update(&jp.causal_prefix.digest().bytes);
    hasher.update(&jp.segment_chain.digest().bytes);
    hasher.update(&jp.offset.events.to_be_bytes());
    hasher.update(&jp.offset.bytes.to_be_bytes());
    hasher.update(&jp.offset.prefix.bytes);
    hasher.update(&(jp.sealed_segments.len() as u64).to_be_bytes());
    for segment in &jp.sealed_segments {
        hasher.update(&segment.id.digest());
        hasher.update(&segment.first_sequence.to_be_bytes());
        hasher.update(&segment.entry_count.to_be_bytes());
        hasher.update(&segment.encoded_bytes.to_be_bytes());
    }
    hasher.update(&(jp.open_tail.len() as u64).to_be_bytes());
    for entry in &jp.open_tail {
        hasher.update(&entry.sequence().to_be_bytes());
        hasher.update(&entry.content_hash().bytes);
    }

    // 4. Trigger and assertion evaluator folds.
    update_len_prefixed(&mut hasher, &inputs.trigger_state.to_compact_binary());
    let assertion_bytes = inputs.assertion_state.canonical_bytes().map_err(|error| {
        SchedulerError::BoundaryViolation {
            message: format!("state-root v0 assertion encoding failed: {error}"),
        }
    })?;
    update_len_prefixed(&mut hasher, &assertion_bytes);

    // 5. Terminal verdict and cause.
    match inputs.terminal_verdict {
        None => {
            hasher.update(&[0]);
        }
        Some(QuantumTerminalVerdict::Passed) => {
            hasher.update(&[1]);
        }
        Some(QuantumTerminalVerdict::Failed(reasons)) => {
            hasher.update(&[2]);
            hasher.update(&(reasons.len() as u64).to_be_bytes());
            for reason in reasons {
                update_len_prefixed(&mut hasher, reason.as_bytes());
            }
        }
    }
    match inputs.terminal_cause {
        None => {
            hasher.update(&[0]);
        }
        Some(CheckpointTerminalCause::Passed) => {
            hasher.update(&[1]);
        }
        Some(CheckpointTerminalCause::Failed(reasons)) => {
            hasher.update(&[2]);
            hasher.update(&(reasons.len() as u64).to_be_bytes());
            for reason in reasons {
                update_len_prefixed(&mut hasher, reason.as_bytes());
            }
        }
        Some(CheckpointTerminalCause::BudgetExhausted) => {
            hasher.update(&[3]);
        }
        Some(CheckpointTerminalCause::BackendCrash(detail)) => {
            hasher.update(&[4]);
            update_len_prefixed(&mut hasher, detail.as_bytes());
        }
        Some(CheckpointTerminalCause::OperatorStop) => {
            hasher.update(&[5]);
        }
    }
    hasher.update(&[u8::from(inputs.initial_lifecycle_observations_pending)]);

    // 6. Node service states (process generations are explicitly excluded).
    hasher.update(&(inputs.node_service_states.len() as u64).to_be_bytes());
    for (node, state) in inputs.node_service_states {
        update_len_prefixed(&mut hasher, node.name.as_bytes());
        let tag: u8 = match state {
            ProductionNodeServiceState::Running => 1,
            ProductionNodeServiceState::PoweredOff => 2,
            ProductionNodeServiceState::PermanentlyFailed => 3,
        };
        hasher.update(&[tag]);
    }

    // 7. Failed host-I/O continuations (canonical identity + fingerprint).
    hasher.update(&(inputs.failed_host_io.len() as u64).to_be_bytes());
    for (node, failed) in inputs.failed_host_io {
        update_len_prefixed(&mut hasher, node.name.as_bytes());
        let io_id = failed.host_io.canonical_identity().map_err(|error| {
            SchedulerError::BoundaryViolation {
                message: format!("state-root v0 failed host-I/O encoding failed: {error}"),
            }
        })?;
        hasher.update(&io_id.bytes);
        hasher.update(&failed.fingerprint.at.ticks.to_be_bytes());
        hasher.update(&failed.fingerprint.fingerprint.hash.bytes);
    }

    // 8. Selectable catalog plans.
    hasher.update(&(inputs.selectable_catalog_plans.len() as u64).to_be_bytes());
    for (node, plan) in inputs.selectable_catalog_plans {
        update_len_prefixed(&mut hasher, node.name.as_bytes());
        let plan_bytes = plan
            .encode()
            .map_err(|error| SchedulerError::BoundaryViolation {
                message: format!("state-root v0 selectable catalog encoding failed: {error}"),
            })?;
        update_len_prefixed(&mut hasher, &plan_bytes);
    }

    // 9. Modeled fault runtime checkpoint identity.
    match inputs.fault_checkpoint_id {
        Some(id) => {
            hasher.update(&[1]);
            hasher.update(&id.bytes);
        }
        None => {
            hasher.update(&[0]);
        }
    }

    // 10. Recorded boundary controls.
    hasher.update(&(inputs.recorded_controls.len() as u64).to_be_bytes());
    for record in inputs.recorded_controls {
        hasher.update(&record.configuration.id().bytes);
        hasher.update(&(record.node_times.len() as u64).to_be_bytes());
        for (node, at) in &record.node_times {
            update_len_prefixed(&mut hasher, node.name.as_bytes());
            hasher.update(&at.ticks.to_be_bytes());
        }
        let control_bytes = serde_json::to_vec(&record.control).map_err(|error| {
            SchedulerError::BoundaryViolation {
                message: format!("state-root v0 recorded control encoding failed: {error}"),
            }
        })?;
        update_len_prefixed(&mut hasher, &control_bytes);
    }

    Ok(StateRootV0::from_hash(ContentHash {
        bytes: *hasher.finalize().as_bytes(),
    }))
}

pub(crate) fn compute_state_root_v0_from_arena(
    arena: &FrozenRunArena,
    journal_position: &JournalPosition,
) -> Result<StateRootV0, SchedulerError> {
    compute_state_root_v0(&StateRootV0Inputs {
        configuration: &arena.configuration,
        scheduler: &arena.scheduler,
        journal_position,
        trigger_state: &arena.trigger_state,
        assertion_state: &arena.assertion_state,
        terminal_verdict: arena.terminal_verdict.as_ref(),
        terminal_cause: arena.terminal_cause.as_ref(),
        initial_lifecycle_observations_pending: arena.initial_lifecycle_observations_pending,
        node_service_states: &arena.node_service_states,
        failed_host_io: &arena.failed_host_io,
        selectable_catalog_plans: &arena.selectable_catalog_plans,
        fault_checkpoint_id: arena
            .fault_checkpoint
            .as_ref()
            .map(ProductionFaultRuntimeCheckpoint::id),
        recorded_controls: &arena.recorded_controls,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Compile-time exhaustive destructure proving every field of
    /// `ProductionVmLifecycleLoop` belongs to one of the five explicit state classes.
    #[test]
    fn production_vm_lifecycle_loop_has_exactly_five_state_classes() {
        fn assert_five_classes(lifecycle: &ProductionVmLifecycleLoop) {
            let ProductionVmLifecycleLoop {
                arena:
                    RunArena {
                        trigger_state,
                        assertion_evaluator,
                        terminal_verdict,
                        checkpoint_terminal_cause,
                        initial_lifecycle_observations_pending,
                        branch,
                        continuation_branches,
                        signal_fault_branches,
                        promote_signal_fault_campaign_choices,
                        failed_host_io,
                        fault_runtime,
                        fault_replay_installed,
                        fault_search_overrides_installed,
                        node_service_states,
                        recorded_controls,
                    },
                inputs:
                    RunInputs {
                        scenario,
                        source,
                        config,
                        trigger_world,
                        block_bindings,
                        ninep_bindings,
                        immutable_root_images,
                        signal_artifact_objects,
                    },
                authority:
                    RunAuthority {
                        inner,
                        block_devices,
                        node_run_directories,
                        node_generations,
                        node_leases,
                        node_lease_cleanup_failed,
                        lifecycle_journal,
                        lifecycle_persistence,
                        run_manifest,
                        debug_backend_paths,
                        debug_gateway,
                        debug_attach,
                        debug_gateway_teardown_required,
                        indeterminate_debug_candidate,
                        node_launcher,
                        ram_paging,
                        _run_directory,
                        retained_hot_fork_disk_owners,
                        retained_resource_owners,
                        hot_fork_backing_files,
                    },
                caches:
                    RunCaches {
                        trigger_graph,
                        assertion_oracle,
                        launch_configs,
                        node_indexes,
                        checkpoint_targets,
                        exact_ram_parents,
                        repository_exact_ram_rebase,
                        debug_runtime_evidence,
                        ram_snapshot_manifests,
                        ram_paging_stats,
                        last_settled_trigger_key,
                        trigger_settle_evaluations,
                    },
                transients:
                    RunTransients {
                        runtime_progress,
                        pending_live_network_prefix,
                        pending_held_host_outcomes,
                        storage_fault_observations,
                    },
            } = lifecycle;
            let _ = (
                trigger_state,
                assertion_evaluator,
                terminal_verdict,
                checkpoint_terminal_cause,
                initial_lifecycle_observations_pending,
                branch,
                continuation_branches,
                signal_fault_branches,
                promote_signal_fault_campaign_choices,
                failed_host_io,
                fault_runtime,
                fault_replay_installed,
                fault_search_overrides_installed,
                node_service_states,
                recorded_controls,
                scenario,
                source,
                config,
                trigger_world,
                block_bindings,
                ninep_bindings,
                immutable_root_images,
                signal_artifact_objects,
                inner,
                block_devices,
                node_run_directories,
                node_generations,
                node_leases,
                node_lease_cleanup_failed,
                lifecycle_journal,
                lifecycle_persistence,
                run_manifest,
                debug_backend_paths,
                debug_gateway,
                debug_attach,
                debug_gateway_teardown_required,
                indeterminate_debug_candidate,
                node_launcher,
                ram_paging,
                _run_directory,
                retained_hot_fork_disk_owners,
                retained_resource_owners,
                hot_fork_backing_files,
                trigger_graph,
                assertion_oracle,
                launch_configs,
                node_indexes,
                checkpoint_targets,
                exact_ram_parents,
                repository_exact_ram_rebase,
                debug_runtime_evidence,
                ram_snapshot_manifests,
                ram_paging_stats,
                last_settled_trigger_key,
                trigger_settle_evaluations,
                runtime_progress,
                pending_live_network_prefix,
                pending_held_host_outcomes,
                storage_fault_observations,
            );
        }
        let _ = assert_five_classes as fn(&ProductionVmLifecycleLoop);
    }
}
