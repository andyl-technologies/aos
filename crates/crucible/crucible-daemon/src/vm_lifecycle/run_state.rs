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
    SchedulerError, SingleScheduler, SingleSchedulerCheckpoint, VirtualTime, World,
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
pub const STATE_ROOT_V0_DOMAIN: &[u8] = b"crucible.state-root.v0\0";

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
    pub(super) storage_choice_pause: storage_faults::SharedLiveStorageChoicePause,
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

trait PreimageSink {
    fn update(&mut self, bytes: &[u8]);
}

impl PreimageSink for blake3::Hasher {
    fn update(&mut self, bytes: &[u8]) {
        blake3::Hasher::update(self, bytes);
    }
}

impl PreimageSink for Vec<u8> {
    fn update(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
}

fn update_len_prefixed(sink: &mut impl PreimageSink, bytes: &[u8]) {
    sink.update(&(bytes.len() as u64).to_be_bytes());
    sink.update(bytes);
}

/// One sealed Run Journal segment reference contributing to Part 3 of [`StateRootV0`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StateRootV0SealedSegment {
    /// Raw 32-byte digest of the sealed segment identifier.
    pub id_digest: [u8; 32],
    /// First dense sequence number covered by the sealed segment.
    pub first_sequence: u64,
    /// Number of dense entries recorded in the sealed segment.
    pub entry_count: u64,
    /// Exact encoded byte length of the sealed segment payload.
    pub encoded_bytes: u64,
}

/// One unsealed open-tail entry contributing to Part 3 of [`StateRootV0`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StateRootV0OpenTailEntry {
    /// Dense event-log sequence number of the open-tail entry.
    pub sequence: u64,
    /// Canonical 32-byte content hash of the open-tail entry.
    pub content_hash: ContentHash,
}

/// Pre-encoded Run Journal position contributing to Part 3 of [`StateRootV0`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StateRootV0JournalPosition {
    /// First dense sequence number retained in this journal position.
    pub base_sequence: u64,
    /// Total dense entry count covered by `entry_prefix_digest`.
    pub entry_count: u64,
    /// Rolling O(1) `EntryPrefixDigest` over all dense entries.
    pub entry_prefix_digest: ContentHash,
    /// Total causal entry count covered by `causal_prefix_digest`.
    pub causal_count: u64,
    /// Rolling O(1) `CausalPrefixDigest` over causal entries.
    pub causal_prefix_digest: ContentHash,
    /// Rolling `SegmentChainDigest` across sealed segments.
    pub segment_chain_digest: ContentHash,
    /// Total event count recorded in the `EventLogOffset`.
    pub offset_events: u64,
    /// Total encoded byte length recorded in the `EventLogOffset`.
    pub offset_bytes: u64,
    /// Rolling `EventLogOffset` prefix digest.
    pub offset_prefix: ContentHash,
    /// Ordered sealed segment references.
    pub sealed_segments: Vec<StateRootV0SealedSegment>,
    /// Ordered unsealed open-tail entries.
    pub open_tail: Vec<StateRootV0OpenTailEntry>,
}

impl StateRootV0JournalPosition {
    /// Projects a live [`JournalPosition`] into its canonical [`StateRootV0`] representation.
    #[must_use]
    pub fn from_journal_position(jp: &JournalPosition) -> Self {
        Self {
            base_sequence: jp.base_sequence,
            entry_count: jp.entry_prefix.entry_count(),
            entry_prefix_digest: jp.entry_prefix.digest(),
            causal_count: jp.causal_prefix.causal_count(),
            causal_prefix_digest: jp.causal_prefix.digest(),
            segment_chain_digest: jp.segment_chain.digest(),
            offset_events: jp.offset.events,
            offset_bytes: jp.offset.bytes,
            offset_prefix: jp.offset.prefix,
            sealed_segments: jp
                .sealed_segments
                .iter()
                .map(|segment| StateRootV0SealedSegment {
                    id_digest: segment.id.digest(),
                    first_sequence: segment.first_sequence,
                    entry_count: segment.entry_count,
                    encoded_bytes: segment.encoded_bytes,
                })
                .collect(),
            open_tail: jp
                .open_tail
                .iter()
                .map(|entry| StateRootV0OpenTailEntry {
                    sequence: entry.sequence(),
                    content_hash: entry.content_hash(),
                })
                .collect(),
        }
    }
}

/// Modeled node service state contributing to Part 6 of [`StateRootV0`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StateRootV0NodeServiceState {
    /// Node is running (wire tag `1`).
    Running,
    /// Node is powered off (wire tag `2`).
    PoweredOff,
    /// Node has permanently failed (wire tag `3`).
    PermanentlyFailed,
}

impl StateRootV0NodeServiceState {
    /// Returns the canonical 1-byte wire tag hashed into [`StateRootV0`].
    #[must_use]
    pub const fn wire_tag(self) -> u8 {
        match self {
            Self::Running => 1,
            Self::PoweredOff => 2,
            Self::PermanentlyFailed => 3,
        }
    }
}

impl From<ProductionNodeServiceState> for StateRootV0NodeServiceState {
    fn from(state: ProductionNodeServiceState) -> Self {
        match state {
            ProductionNodeServiceState::Running => Self::Running,
            ProductionNodeServiceState::PoweredOff => Self::PoweredOff,
            ProductionNodeServiceState::PermanentlyFailed => Self::PermanentlyFailed,
        }
    }
}

/// Pre-encoded failed host-I/O continuation contributing to Part 7 of [`StateRootV0`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StateRootV0FailedHostIo {
    /// Canonical 32-byte host-I/O continuation identity.
    pub host_io_canonical_id: ContentHash,
    /// Virtual-time tick at which the failed-node fingerprint was captured.
    pub fingerprint_at_ticks: u64,
    /// Canonical 32-byte execution fingerprint hash.
    pub fingerprint_hash: ContentHash,
}

/// Pre-encoded recorded boundary control contributing to Part 10 of [`StateRootV0`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StateRootV0RecordedControl {
    /// Canonical 32-byte configuration identity at the boundary.
    pub configuration_id: ContentHash,
    /// Per-node virtual times in canonical `BTreeMap` order.
    pub node_times: BTreeMap<NodeId, VirtualTime>,
    /// Canonical JSON encoding of the boundary control batch.
    pub control_json_bytes: Vec<u8>,
}

/// Pre-encoded 10-part canonical inputs for [`compute_state_root_v0_from_encoded`].
///
/// Mirrors the exact 10-section BLAKE3 preimage layout verified by the formal
/// Lean 4 model (`Crucible.Engine.StateRootV0`).
#[derive(Clone, Debug)]
pub struct StateRootV0EncodedInputs<'a> {
    /// Part 1: modeled configuration identity (`configuration.id()`).
    pub configuration_id: ContentHash,
    /// Part 2: canonical scheduler continuation bytes (`scheduler.canonical_bytes()`).
    pub scheduler_bytes: &'a [u8],
    /// Part 3: exact Run Journal position.
    pub journal_position: &'a StateRootV0JournalPosition,
    /// Part 4a: compact binary trigger state (`trigger_state.to_compact_binary()`).
    pub trigger_state_bytes: &'a [u8],
    /// Part 4b: canonical assertion evaluator bytes (`assertion_state.canonical_bytes()`).
    pub assertion_bytes: &'a [u8],
    /// Part 5a: optional terminal scenario verdict.
    pub terminal_verdict: Option<&'a QuantumTerminalVerdict>,
    /// Part 5b: optional engine-owned terminal cause.
    pub terminal_cause: Option<&'a CheckpointTerminalCause>,
    /// Part 5c: whether initial lifecycle observations are still pending.
    pub initial_lifecycle_observations_pending: bool,
    /// Part 6: modeled node service states in canonical [`NodeId`] order.
    pub node_service_states: &'a BTreeMap<NodeId, StateRootV0NodeServiceState>,
    /// Part 7: failed host-I/O continuations in canonical [`NodeId`] order.
    pub failed_host_io: &'a BTreeMap<NodeId, StateRootV0FailedHostIo>,
    /// Part 8: encoded selectable catalog plans in canonical [`NodeId`] order.
    pub selectable_catalog_plans: &'a BTreeMap<NodeId, Vec<u8>>,
    /// Part 9: optional modeled fault runtime checkpoint identity.
    pub fault_checkpoint_id: Option<ContentHash>,
    /// Part 10: ordered recorded boundary controls.
    pub recorded_controls: &'a [StateRootV0RecordedControl],
}

fn encode_state_root_v0_preimage_into(
    inputs: &StateRootV0EncodedInputs<'_>,
    sink: &mut impl PreimageSink,
) {
    sink.update(STATE_ROOT_V0_DOMAIN);

    // 1. Modeled configuration identity.
    sink.update(&inputs.configuration_id.bytes);

    // 2. Canonical scheduler continuation bytes.
    update_len_prefixed(sink, inputs.scheduler_bytes);

    // 3. Run Journal position (digests + sealed segment identities + open-tail hashes).
    let jp = inputs.journal_position;
    sink.update(&jp.base_sequence.to_be_bytes());
    sink.update(&jp.entry_count.to_be_bytes());
    sink.update(&jp.entry_prefix_digest.bytes);
    sink.update(&jp.causal_count.to_be_bytes());
    sink.update(&jp.causal_prefix_digest.bytes);
    sink.update(&jp.segment_chain_digest.bytes);
    sink.update(&jp.offset_events.to_be_bytes());
    sink.update(&jp.offset_bytes.to_be_bytes());
    sink.update(&jp.offset_prefix.bytes);
    sink.update(&(jp.sealed_segments.len() as u64).to_be_bytes());
    for segment in &jp.sealed_segments {
        sink.update(&segment.id_digest);
        sink.update(&segment.first_sequence.to_be_bytes());
        sink.update(&segment.entry_count.to_be_bytes());
        sink.update(&segment.encoded_bytes.to_be_bytes());
    }
    sink.update(&(jp.open_tail.len() as u64).to_be_bytes());
    for entry in &jp.open_tail {
        sink.update(&entry.sequence.to_be_bytes());
        sink.update(&entry.content_hash.bytes);
    }

    // 4. Trigger and assertion evaluator folds.
    update_len_prefixed(sink, inputs.trigger_state_bytes);
    update_len_prefixed(sink, inputs.assertion_bytes);

    // 5. Terminal verdict and cause.
    match inputs.terminal_verdict {
        None => {
            sink.update(&[0]);
        }
        Some(QuantumTerminalVerdict::Passed) => {
            sink.update(&[1]);
        }
        Some(QuantumTerminalVerdict::Failed(reasons)) => {
            sink.update(&[2]);
            sink.update(&(reasons.len() as u64).to_be_bytes());
            for reason in reasons {
                update_len_prefixed(sink, reason.as_bytes());
            }
        }
    }
    match inputs.terminal_cause {
        None => {
            sink.update(&[0]);
        }
        Some(CheckpointTerminalCause::Passed) => {
            sink.update(&[1]);
        }
        Some(CheckpointTerminalCause::Failed(reasons)) => {
            sink.update(&[2]);
            sink.update(&(reasons.len() as u64).to_be_bytes());
            for reason in reasons {
                update_len_prefixed(sink, reason.as_bytes());
            }
        }
        Some(CheckpointTerminalCause::BudgetExhausted) => {
            sink.update(&[3]);
        }
        Some(CheckpointTerminalCause::BackendCrash(detail)) => {
            sink.update(&[4]);
            update_len_prefixed(sink, detail.as_bytes());
        }
        Some(CheckpointTerminalCause::OperatorStop) => {
            sink.update(&[5]);
        }
    }
    sink.update(&[u8::from(inputs.initial_lifecycle_observations_pending)]);

    // 6. Node service states (process generations are explicitly excluded).
    sink.update(&(inputs.node_service_states.len() as u64).to_be_bytes());
    for (node, state) in inputs.node_service_states {
        update_len_prefixed(sink, node.name.as_bytes());
        sink.update(&[state.wire_tag()]);
    }

    // 7. Failed host-I/O continuations (canonical identity + fingerprint).
    sink.update(&(inputs.failed_host_io.len() as u64).to_be_bytes());
    for (node, failed) in inputs.failed_host_io {
        update_len_prefixed(sink, node.name.as_bytes());
        sink.update(&failed.host_io_canonical_id.bytes);
        sink.update(&failed.fingerprint_at_ticks.to_be_bytes());
        sink.update(&failed.fingerprint_hash.bytes);
    }

    // 8. Selectable catalog plans.
    sink.update(&(inputs.selectable_catalog_plans.len() as u64).to_be_bytes());
    for (node, plan_bytes) in inputs.selectable_catalog_plans {
        update_len_prefixed(sink, node.name.as_bytes());
        update_len_prefixed(sink, plan_bytes);
    }

    // 9. Modeled fault runtime checkpoint identity.
    match inputs.fault_checkpoint_id {
        Some(id) => {
            sink.update(&[1]);
            sink.update(&id.bytes);
        }
        None => {
            sink.update(&[0]);
        }
    }

    // 10. Recorded boundary controls.
    sink.update(&(inputs.recorded_controls.len() as u64).to_be_bytes());
    for record in inputs.recorded_controls {
        sink.update(&record.configuration_id.bytes);
        sink.update(&(record.node_times.len() as u64).to_be_bytes());
        for (node, at) in &record.node_times {
            update_len_prefixed(sink, node.name.as_bytes());
            sink.update(&at.ticks.to_be_bytes());
        }
        update_len_prefixed(sink, &record.control_json_bytes);
    }
}

/// Assembles the exact canonical BLAKE3 preimage bytes for [`StateRootV0`].
#[must_use]
pub fn state_root_v0_preimage_from_encoded(inputs: &StateRootV0EncodedInputs<'_>) -> Vec<u8> {
    let mut preimage = Vec::new();
    encode_state_root_v0_preimage_into(inputs, &mut preimage);
    preimage
}

/// Computes the canonical 32-byte BLAKE3 [`StateRootV0`] from pre-encoded 10-part inputs.
#[must_use]
pub fn compute_state_root_v0_from_encoded(inputs: &StateRootV0EncodedInputs<'_>) -> StateRootV0 {
    let mut hasher = blake3::Hasher::new();
    encode_state_root_v0_preimage_into(inputs, &mut hasher);
    StateRootV0::from_hash(ContentHash {
        bytes: *hasher.finalize().as_bytes(),
    })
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
    let scheduler_bytes =
        inputs
            .scheduler
            .canonical_bytes()
            .map_err(|error| SchedulerError::BoundaryViolation {
                message: format!("state-root v0 scheduler encoding failed: {error}"),
            })?;
    let journal_position =
        StateRootV0JournalPosition::from_journal_position(inputs.journal_position);
    let trigger_state_bytes = inputs.trigger_state.to_compact_binary();
    let assertion_bytes = inputs.assertion_state.canonical_bytes().map_err(|error| {
        SchedulerError::BoundaryViolation {
            message: format!("state-root v0 assertion encoding failed: {error}"),
        }
    })?;
    let node_service_states = inputs
        .node_service_states
        .iter()
        .map(|(node, state)| (node.clone(), StateRootV0NodeServiceState::from(*state)))
        .collect::<BTreeMap<_, _>>();
    let mut failed_host_io = BTreeMap::new();
    for (node, failed) in inputs.failed_host_io {
        let host_io_canonical_id = failed.host_io.canonical_identity().map_err(|error| {
            SchedulerError::BoundaryViolation {
                message: format!("state-root v0 failed host-I/O encoding failed: {error}"),
            }
        })?;
        failed_host_io.insert(
            node.clone(),
            StateRootV0FailedHostIo {
                host_io_canonical_id,
                fingerprint_at_ticks: failed.fingerprint.at.ticks,
                fingerprint_hash: failed.fingerprint.fingerprint.hash,
            },
        );
    }
    let mut selectable_catalog_plans = BTreeMap::new();
    for (node, plan) in inputs.selectable_catalog_plans {
        let plan_bytes = plan
            .encode()
            .map_err(|error| SchedulerError::BoundaryViolation {
                message: format!("state-root v0 selectable catalog encoding failed: {error}"),
            })?;
        selectable_catalog_plans.insert(node.clone(), plan_bytes);
    }
    let mut recorded_controls = Vec::with_capacity(inputs.recorded_controls.len());
    for record in inputs.recorded_controls {
        let control_json_bytes = serde_json::to_vec(&record.control).map_err(|error| {
            SchedulerError::BoundaryViolation {
                message: format!("state-root v0 recorded control encoding failed: {error}"),
            }
        })?;
        recorded_controls.push(StateRootV0RecordedControl {
            configuration_id: record.configuration.id(),
            node_times: record.node_times.clone(),
            control_json_bytes,
        });
    }

    Ok(compute_state_root_v0_from_encoded(
        &StateRootV0EncodedInputs {
            configuration_id: inputs.configuration.id(),
            scheduler_bytes: &scheduler_bytes,
            journal_position: &journal_position,
            trigger_state_bytes: &trigger_state_bytes,
            assertion_bytes: &assertion_bytes,
            terminal_verdict: inputs.terminal_verdict,
            terminal_cause: inputs.terminal_cause,
            initial_lifecycle_observations_pending: inputs.initial_lifecycle_observations_pending,
            node_service_states: &node_service_states,
            failed_host_io: &failed_host_io,
            selectable_catalog_plans: &selectable_catalog_plans,
            fault_checkpoint_id: inputs.fault_checkpoint_id,
            recorded_controls: &recorded_controls,
        },
    ))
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
                        storage_choice_pause,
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
                storage_choice_pause,
            );
        }
        let _ = assert_five_classes as fn(&ProductionVmLifecycleLoop);
    }
}
