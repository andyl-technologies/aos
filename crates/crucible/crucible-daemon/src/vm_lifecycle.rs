//! Production local-VM lifecycle loop construction.
//!
//! This module composes a submitted [`ScenarioDefForm`] into the authoritative
//! [`SingleScheduler`], one live QEMU node per World VM, and the node-addressed
//! backend loop consumed by [`LifecycleControlPlane`](crucible_control_server::LifecycleControlPlane).

use crucible_control_api::LifecycleApiError;
use crucible_control_server::debug_gateway::DebugGatewayProcess;
use crucible_engine::model::{
    FaultCoordinate, FaultResourceLimits, HostFaultAdapterManifests,
    OwnedDagSignalArtifactProvider, ResolvedEffectTrace, SignalArtifactProvider,
    SignalBoundarySnapshot,
};
use crucible_engine::{
    Action, AssertionPhase, BackendQuantumLoop, BlackBoxHostOracle, Checkpoint, CheckpointKind,
    CheckpointTerminalCause, ConditionEvaluationPass, ConditionLeaf, Configuration, ContentHash,
    ControlOperation, DagStore, DebugGdbEndpoint, DebugRetiredWorldCleanup,
    DebugRuntimeRepositionReport, DebugRuntimeRepositionRequest, Decision, EventFirings,
    EventGraph, EventGraphState, EventLogOffset, ExecutionFingerprint, FingerprintSample,
    GdbAttachInfo, GdbListen, HostAssertionEvaluator, HostAssertionEvaluatorCheckpoint,
    HostAssertionOutcome, HostAssertionOutcomeKind, Icount, NodeId, NodeLifecycle, ObservableEvent,
    QuantumLoop, QuantumOutcome, QuantumRequest, QuantumTerminalVerdict, RuntimeState, ScenarioDef,
    ScenarioDefForm, Schedule, SchedulerError, SchedulerEventLogAppend, SchedulerEventLogEntry,
    SchedulerLivenessScenario, SchedulerNodeActivity, SchedulerQuiescence, SchedulerState,
    SearchFrontierChoices, Seed, SelectionDecision, SignalFaultCampaignReplayPlan, SimDuration,
    SimInstant, SimulationBackend, SingleScheduler, SingleSchedulerCheckpoint, VirtualTime,
    VmArchitecture, World, WorldIoNodeKind,
};
pub use crucible_engine::{GuestTapeRecorder, GuestTapeSink};
pub use crucible_qemu_host::QemuRootImageFormat;
pub use crucible_qemu_host::{
    BoundedSchedulerPreemptionEvidence, BoundedSchedulerPreemptionEvidenceSnapshot,
};
use crucible_qemu_host::{
    DEFAULT_ROOT_OVERLAY_FILE_NAME, LivePluginGuestArchitecture, QemuGdbstubChannelConfig,
    QemuLaunchAppRandomConfig, QemuLaunchPluginSwitch, QemuLiveNodeStepGateConfig, QemuNodeSet,
};
use crucible_qemu_host::{
    ProductionFaultRuntime, ProductionFaultRuntimeCheckpoint, ProductionNetworkStateCheckpoint,
    QemuExactCheckpointCaptureResult, QemuHostIoCheckpoint, QemuLaunchResourceRequirements,
    QemuNode, QemuNodeLifecycleDecision, QemuNodeLifecycleIntent as LifecycleMutationIntent,
    QemuPreparedRunDirectory, QemuProcessIdentity, QemuReplayOracleMatch, QemuSharedBlockDevice,
    QemuVmSnapshot as ExactSnapshotHandle, QmpCheckpointIdentity, QmpCheckpointRamKind,
    linux_process_identity, quarantine_orphaned_qemu_process,
};
#[cfg(target_os = "linux")]
use crucible_qemu_host::{
    QemuExactCheckpointCaptureAdmission, QemuNodeSetPreparedHotForkSource,
    QemuNodeSetPreparedHotForkTemplate,
};
use quantum_loop::{
    DurableRunStateError, LifecycleStatePersistence, PRODUCTION_RUN_STATE_FILE,
    decode_prior_run_state_with_max_bytes, decode_run_json_bounded, persist_run_state_atomic,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::net::SocketAddr;
#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

mod assets;
#[cfg(test)]
use assets::production_kernel_cmdline_prefix;
#[cfg(any(test, feature = "test-support"))]
use assets::resolve_guest_assets_for_vm;
#[cfg(target_os = "linux")]
use assets::validate_hot_fork_guest_assets_with_authenticated_boot;
use assets::{
    ProductionVmGuestAssets, ResolvedVmGuestAssets,
    resolve_guest_assets_for_vm_with_authenticated_root, validate_guest_assets_and_hash_root,
    validate_node_guest_asset_keys,
};
pub use assets::{
    ProductionVmNodeAssetOverrides, ProductionVmPortableReplayAssetPaths,
    ProductionVmPortableReplayGuestAssetPaths, ProductionVmPortableReplayNodeAssetPaths,
};
mod checkpoint_store;
mod guest_tape_blocks;
use checkpoint_store::load_exact_checkpoint_set;
#[cfg(any(test, feature = "test-support"))]
pub use checkpoint_store::{
    AuthenticatedProductionCheckpointCodecFixture, AuthenticatedProductionExactRamCodecFixture,
    build_authenticated_production_checkpoint_codec_fixture,
    build_exact_ram_production_checkpoint_codec_fixture,
    build_streaming_production_checkpoint_codec_fixture,
};
pub use checkpoint_store::{
    DecodedProductionExactCheckpoint, PreparedProductionReplayOraclePromotion,
    ProductionBakedSnapshotCatalog, ProductionBakedSnapshotSet, ProductionExactCheckpointClosure,
    ProductionExactCheckpointObject, ProductionExactCheckpointRetirement,
    ProductionExactCheckpointRetirementError, ProductionExactCheckpointRetirementReport,
    ProductionVmExactNodeRestoreAdmissions, decode_authenticated_production_exact_checkpoint,
    open_exact_checkpoint_closure, retire_production_exact_checkpoint_catalog,
};
mod checkpoint_dependencies;
pub use checkpoint_dependencies::{
    collect_signal_artifact_objects, collect_signal_artifact_objects_bounded,
    collect_signal_artifact_objects_with_budget,
};
mod fault_implementation;
pub use fault_implementation::{
    network_effect_implementation_registry, storage_effect_implementation_registry,
};
#[cfg(target_os = "linux")]
mod hot_fork;
#[cfg(target_os = "linux")]
pub use hot_fork::{
    ProductionVmExactHotForkSourceBoundary, ProductionVmHotForkIoNodeBoundary,
    ProductionVmHotForkIoNodeKind, ProductionVmHotForkNodeBoundary,
    ProductionVmHotForkNodeServiceState, ProductionVmHotForkSourceWorld,
    ProductionVmHotForkSourceWorldPreparationFailure, ProductionVmHotForkSourceWorldResourceUsage,
    ProductionVmHotForkWorldContinuation,
};
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub use hot_fork::{
    hot_fork_adoption_count_for_test, prepared_hot_fork_source_world_for_test,
    prepared_multi_node_hot_fork_source_world_for_scenario_for_test,
    prepared_multi_node_hot_fork_source_world_for_test,
    prepared_multi_node_hot_fork_source_world_with_powered_off_for_scenario_for_test,
    prepared_multi_node_hot_fork_source_world_with_time_limit_for_scenario_for_test,
    production_permanently_failed_loop_for_scenario_for_test,
    production_permanently_failed_loop_for_test, reset_hot_fork_adoption_count_for_test,
};

/// Default final logical tick available to one production lifecycle session.
const DEFAULT_RUN_CEILING_TICKS: u64 = 16_000_000;
/// Default scheduler quantum budget for one production CLI lifecycle session.
const DEFAULT_QUANTUM_BUDGET: u64 = 4_096;
/// Default wall-clock ceiling for one production QEMU lifecycle operation.
pub const DEFAULT_COMPLETION_TIMEOUT: Duration = Duration::from_secs(240);
/// Default per-direction shared-memory frame capacity for production VM nodes.
pub const DEFAULT_PRODUCTION_QUEUE_CAPACITY: u32 = 1_024;
/// Default maximum number of trigger batches admitted at one scheduler boundary.
pub const DEFAULT_MAX_TRIGGER_SETTLE_BATCHES: usize = 1_024;
/// Default maximum durable `run-state.json` size read during lifecycle recovery.
pub const DEFAULT_MAX_RUN_STATE_BYTES: u64 = 64 * 1024 * 1024;

// Packaged execution captures baked genesis before its first modeled quantum,
// while the guest catalog is still exactly cold. Both lifecycle and event-log
// state bind that one boundary; configuration can remain genesis later. Any
// partial or later registration would make a fresh plugin repeat guest setup.
fn selectable_catalog_checkpoint_ready(
    configuration: &Configuration,
    initial_lifecycle_observations_pending: bool,
    event_log_events: u64,
    plan: &crucible_qemu_protocol::selectable_catalog_plan::SelectableCatalogPlan,
) -> bool {
    use crucible_qemu_protocol::selectable_catalog_plan::{
        SelectablePlanContinuation, SelectablePlanPhase,
    };

    match plan.continuation().phase() {
        SelectablePlanPhase::Frozen => true,
        SelectablePlanPhase::Registering => {
            initial_lifecycle_observations_pending
                && event_log_events == 0
                && configuration == &Configuration::genesis(configuration.def.clone())
                && plan.continuation() == &SelectablePlanContinuation::cold()
        }
    }
}

#[cfg(test)]
mod test_support;

/// Immutable artifacts and bounds for local production QEMU execution.
#[derive(Clone)]
pub struct ProductionVmLifecycleConfig {
    executable: PathBuf,
    plugin: PathBuf,
    native_guest_architecture: VmArchitecture,
    guest_assets: BTreeMap<VmArchitecture, ProductionVmGuestAssets>,
    node_guest_assets: BTreeMap<NodeId, ProductionVmNodeAssetOverrides>,
    initrd: Option<PathBuf>,
    kernel_cmdline_prefix: Option<String>,
    root_image_format: QemuRootImageFormat,
    run_state_root: PathBuf,
    run_ceiling_ticks: u64,
    quantum_budget: u64,
    maximum_host_workers: usize,
    queue_capacity: u32,
    max_trigger_settle_batches: usize,
    max_run_state_bytes: u64,
    max_console_observation_bytes: usize,
    qmp: crucible_qemu_host::QmpClientConfig,
    qmp_override: bool,
    rendezvous_interval_ticks: Option<u64>,
    max_quantum_ticks: Option<u64>,
    completion_timeout: Duration,
    unbounded_advance_completion: bool,
    coverage: QemuLaunchPluginSwitch,
    rr_control_boundary_trace: bool,
    debug_gateway_executable: Option<PathBuf>,
    debug: Option<ProductionVmDebugConfig>,
    branch: Option<ProductionVmBranchConfig>,
    continuation_branches: Vec<ProductionVmBranchConfig>,
    signal_fault_replay: Option<SignalFaultCampaignReplayPlan>,
    branch_network_choices: Vec<crucible_engine::SelectionDecision>,
    app_random_branch_selections: BTreeMap<ContentHash, crucible_engine::SelectionDecision>,
    app_random_branch_plans:
        BTreeMap<NodeId, crucible_qemu_protocol::app_random_branch_plan::AppRandomBranchPlan>,
    signal_artifacts: Option<Arc<dyn DagStore>>,
    fault_replay: Option<ResolvedEffectTrace>,
    world_artifacts: Option<Arc<dyn DagStore>>,
    bounded_scheduler_preemption: Option<BoundedSchedulerPreemptionFlights>,
    checkpoint_stride: Option<u64>,
    ram_policy: Option<crucible_qemu_host::RamPolicy>,
    memory_budget: Option<crucible_qemu_host::MemoryBudget>,
    ram_page_store: Option<Arc<dyn crucible_store::content_store::ImmutableBlobBackend>>,
    formal_sink: Option<Arc<dyn crucible_engine::FormalEventSink>>,
    guest_tape_sink: Option<Arc<dyn crucible_engine::GuestTapeSink>>,
}

#[derive(Clone)]
struct BoundedSchedulerPreemptionFlights {
    pending: Arc<Mutex<VecDeque<crucible_qemu_host::BoundedSchedulerPreemptionEvidence>>>,
}

#[derive(Debug, thiserror::Error)]
enum BoundedSchedulerPreemptionFlightError {
    #[error("bounded preemption flight queue was poisoned")]
    QueuePoisoned,
    #[error("bounded preemption flight queue was exhausted")]
    QueueExhausted,
    #[error("claim bounded preemption flight: {0}")]
    Evidence(#[from] crucible_qemu_host::BoundedSchedulerPreemptionEvidenceError),
}

impl BoundedSchedulerPreemptionFlights {
    fn new(evidence: Vec<crucible_qemu_host::BoundedSchedulerPreemptionEvidence>) -> Self {
        Self {
            pending: Arc::new(Mutex::new(evidence.into())),
        }
    }

    fn claim_next(
        &self,
    ) -> Result<
        crucible_qemu_host::BoundedSchedulerPreemptionEvidenceClaim,
        BoundedSchedulerPreemptionFlightError,
    > {
        let evidence = self
            .pending
            .lock()
            .map_err(|_poisoned| BoundedSchedulerPreemptionFlightError::QueuePoisoned)?
            .pop_front()
            .ok_or(BoundedSchedulerPreemptionFlightError::QueueExhausted)?;
        evidence.claim().map_err(Into::into)
    }
}

impl std::fmt::Debug for ProductionVmLifecycleConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProductionVmLifecycleConfig")
            .field("executable", &self.executable)
            .field("plugin", &self.plugin)
            .field("native_guest_architecture", &self.native_guest_architecture)
            .field("guest_assets", &self.guest_assets)
            .field("node_guest_assets", &self.node_guest_assets)
            .field("initrd", &self.initrd)
            .field("root_image_format", &self.root_image_format)
            .field("run_state_root", &self.run_state_root)
            .field("run_ceiling_ticks", &self.run_ceiling_ticks)
            .field("quantum_budget", &self.quantum_budget)
            .field("maximum_host_workers", &self.maximum_host_workers)
            .field("queue_capacity", &self.queue_capacity)
            .field(
                "max_trigger_settle_batches",
                &self.max_trigger_settle_batches,
            )
            .field("max_run_state_bytes", &self.max_run_state_bytes)
            .field(
                "max_console_observation_bytes",
                &self.max_console_observation_bytes,
            )
            .field("qmp", &self.qmp)
            .field("max_quantum_ticks", &self.max_quantum_ticks)
            .field("completion_timeout", &self.completion_timeout)
            .field("coverage", &self.coverage)
            .field("rr_control_boundary_trace", &self.rr_control_boundary_trace)
            .field("debug", &self.debug)
            .field("branch", &self.branch)
            .field(
                "signal_fault_replay_branch_count",
                &self
                    .signal_fault_replay
                    .as_ref()
                    .map_or(0, |plan| plan.branches().len()),
            )
            .field("branch_network_choices", &self.branch_network_choices)
            .field(
                "app_random_branch_selection_count",
                &self.app_random_branch_selections.len(),
            )
            .field(
                "app_random_branch_plan_node_count",
                &self.app_random_branch_plans.len(),
            )
            .field(
                "signal_artifacts_configured",
                &self.signal_artifacts.is_some(),
            )
            .field("fault_replay_configured", &self.fault_replay.is_some())
            .field(
                "world_artifacts_configured",
                &self.world_artifacts.is_some(),
            )
            .field(
                "bounded_scheduler_preemption_configured",
                &self.bounded_scheduler_preemption.is_some(),
            )
            .field("checkpoint_stride", &self.checkpoint_stride)
            .field("ram_policy", &self.ram_policy)
            .field("memory_budget_configured", &self.memory_budget.is_some())
            .field("ram_page_store_configured", &self.ram_page_store.is_some())
            .field("formal_sink_configured", &self.formal_sink.is_some())
            .field(
                "guest_tape_sink_configured",
                &self.guest_tape_sink.is_some(),
            )
            .finish()
    }
}

/// Debugger channel requested for one production QEMU lifecycle node.
#[derive(Clone, Debug)]
struct ProductionVmDebugConfig {
    node: Option<String>,
    operator_listen: String,
    all_nodes: bool,
    allow_requested_loopback_listen: bool,
}

#[derive(Clone, Debug)]
struct ProductionVmBranchConfig {
    base: Configuration,
    frontier: VirtualTime,
    seed: Option<Seed>,
}

fn production_fault_search_overrides_for_branches(
    branches: &[crucible_engine::SignalFaultCampaignBranch],
) -> Result<
    BTreeMap<crucible_engine::model::SearchChoiceId, crucible_engine::model::SearchOverride>,
    LifecycleApiError,
> {
    let mut overrides = BTreeMap::new();
    for branch in branches {
        let parent = branch.parent();
        for decision in branch.decisions() {
            let Decision::Override(decision) = decision else {
                continue;
            };
            if !decision.point.key.starts_with("signal-fault/") {
                continue;
            }
            let (id, search_override) =
                crucible_engine::model::SearchOverride::from_override_decision(decision)
                    .ok_or_else(|| loop_factory_error("malformed signal-fault branch override"))?;
            if search_override.parent_branch != Some(parent.id()) {
                return Err(loop_factory_error(
                    "signal-fault branch override names a different parent configuration",
                ));
            }
            if overrides.insert(id, search_override).is_some() {
                return Err(loop_factory_error(
                    "signal-fault branch repeats one search-choice identity",
                ));
            }
        }
    }
    Ok(overrides)
}

fn production_fault_search_overrides(
    signal_fault_replay: Option<&SignalFaultCampaignReplayPlan>,
) -> Result<
    BTreeMap<crucible_engine::model::SearchChoiceId, crucible_engine::model::SearchOverride>,
    LifecycleApiError,
> {
    match signal_fault_replay {
        Some(replay) => production_fault_search_overrides_for_branches(replay.branches()),
        None => Ok(BTreeMap::new()),
    }
}

mod evidence;
mod exact_checkpoint;
mod node_generation;
mod run_directory;

use evidence::ProductionVmDebugRuntimeEvidence;
pub use evidence::{
    ProductionBlockFaultEvidence, ProductionFaultEvidenceSnapshot, ProductionNetworkOutageEvidence,
    ProductionNetworkQueueEvidence, ProductionNodeFaultEvidence,
};
use exact_checkpoint::*;
pub(super) use exact_checkpoint::{
    ProductionCheckpointArtifact, ProductionExactCheckpointIdentity, ProductionExactRamCheckpoint,
    ProductionExactRamKind, ProductionExactRamLayer,
};
pub use exact_checkpoint::{
    ProductionVmExactNodeRestoreAdmission, ProductionVmReplayExactNodeRestoreAdmission,
};
use node_generation::*;
pub use node_generation::{
    ProductionVmHotForkNodeAdoption, ProductionVmNodeGeneration, ProductionVmNodeLaunch,
    ProductionVmNodeLaunchRequest, ProductionVmNodeLauncher, ProductionVmNodeLease,
    ProductionVmNodeReplayLaunchProfile,
};
pub(crate) use node_generation::{ProductionVmNodeLaunchKind, ProductionVmNodePreparationKind};
pub use run_directory::ProductionVmLifecycleResumeState;
use run_directory::*;

/// Lifecycle loop backed by an authoritative scheduler and live QEMU node set.
///
/// Every field belongs to one of five disjoint state classes:
/// - `arena`: modeled host simulation state (`RunArena`)
/// - `inputs`: immutable scenario, config, and authored artifacts (`RunInputs`)
/// - `authority`: non-`Clone` live OS handles and containment leases (`RunAuthority`)
/// - `caches`: reconstructible lookup indexes, graphs, and caches (`RunCaches`)
/// - `transients`: per-quantum scratch and unsettled continuations (`RunTransients`)
pub struct ProductionVmLifecycleLoop {
    arena: RunArena,
    inputs: RunInputs,
    authority: RunAuthority,
    caches: RunCaches,
    transients: RunTransients,
}

mod checkpoint_recovery;
use checkpoint_recovery::durable_run_state_api_error;
mod config;
mod construction;
use construction::build_production_vm_lifecycle_loop_with_restore;
mod helpers;
mod network_faults;
mod process_owners;
use process_owners::{
    ProductionLifecycleCompletedExit, ProductionLifecycleJournal, ProductionLifecycleJournalNode,
    ProductionLifecycleJournalPhase, ProductionRunManifest,
};
mod quantum_loop;
mod ram_paging;
pub use ram_paging::{ProductionVmRamPagingError, ProductionVmRamPagingStats};
mod run_state;
#[cfg(target_os = "linux")]
pub(crate) use run_state::HotTierAttachment;
use run_state::{
    ExactTierAttachment, FrozenRun, FrozenRunArena, FrozenRunTierAttachment, RunArena,
    RunAuthority, RunCaches, RunInputs, RunTransients, StateRootV0Inputs, compute_state_root_v0,
};
pub use run_state::{
    STATE_ROOT_V0_DOMAIN, SettlePurpose, StateRootV0, StateRootV0EncodedInputs,
    StateRootV0FailedHostIo, StateRootV0JournalPosition, StateRootV0NodeServiceState,
    StateRootV0OpenTailEntry, StateRootV0RecordedControl, StateRootV0SealedSegment,
    UnsettledBoundary, compute_state_root_v0_from_encoded, state_root_v0_preimage_from_encoded,
};
mod runtime;
pub use runtime::ProductionExactCheckpointNotReady;
mod search;
mod storage_faults;
use helpers::*;
use network_faults::{
    ProductionFaultEvaluationCursor, ProductionFaultNetworkInterceptor,
    SharedProductionFaultEvaluationCursor,
};
pub use search::production_vm_search_frontier;
use storage_faults::{ProductionBlockFaultCoordinator, block_binding_for_vm, ninep_binding_for_vm};

/// Builds one exact-resume lifecycle from an authenticated repository admission.
///
/// # Errors
///
/// Returns [`LifecycleApiError`] when launcher construction or restored
/// lifecycle validation fails.
pub fn build_production_vm_exact_resume_lifecycle<L>(
    scenario: &ScenarioDef,
    source: &ScenarioDefForm,
    config: &ProductionVmLifecycleConfig,
    decoded: DecodedProductionExactCheckpoint,
    launcher: L,
) -> Result<ProductionVmLifecycleLoop, LifecycleApiError>
where
    L: ProductionVmNodeLauncher + 'static,
{
    if source.scenario_def() != *scenario {
        return Err(loop_factory_error(
            "repository checkpoint source does not reconstruct the requested scenario",
        ));
    }
    build_production_vm_lifecycle_loop_with_restore(
        scenario,
        source,
        config,
        Some(decoded.into_checkpoint()),
        Box::new(launcher),
        None,
    )
}

/// Authenticates the exact scheduler and device boundary used by hot-fork capture.
///
/// The native closure is loaded and validated independently of the lifecycle
/// that will restore it. The returned opaque value can then verify that source
/// preparation preserved the closure's scheduler, evidence, fault, node, and
/// host-I/O continuation.
///
/// # Errors
///
/// Returns [`LifecycleApiError::LoopFactory`] when the closure is unavailable,
/// corrupt, belongs to another scenario, or cannot produce a complete source
/// boundary.
#[cfg(target_os = "linux")]
pub fn authenticate_production_vm_exact_hot_fork_source_boundary(
    run_state_root: &Path,
    scenario: &ScenarioDef,
    source: &ScenarioDefForm,
    closure: ContentHash,
) -> Result<ProductionVmExactHotForkSourceBoundary, LifecycleApiError> {
    let checkpoint = load_exact_checkpoint_set(run_state_root, scenario, source, closure)?;
    ProductionVmExactHotForkSourceBoundary::from_exact_checkpoint(&checkpoint)
        .map_err(|error| loop_factory_error(format!("authenticate hot-fork boundary: {error}")))
}

/// Adopts one completely assembled hot-fork child World as a lifecycle.
///
/// This boundary accepts no partial node set. Every running or powered-off
/// node in the opaque host continuation must have exactly one authenticated
/// child and linear containment lease. Permanently failed nodes have none.
/// A powered-off child retains its paused process for a later modeled Boot.
/// The complete semantic and child inventories are validated before
/// the production run directory is created. Each retained process incarnation
/// is then reauthenticated before the lifecycle is published.
///
/// The continuation retains the exact source lifecycle configuration and
/// authenticated immutable/storage bindings. Only its durable run-state root
/// is replaced. The supplied launcher remains responsible for later modeled
/// process generations and must share the same aggregate attempt authority as
/// the adopted node leases.
///
/// # Errors
///
/// Returns [`LifecycleApiError::LoopFactory`] when the scenario, continuation,
/// node set, service-state policy, physical boundary, process incarnation,
/// lease, durable run-state root, or lifecycle construction differs from the
/// assembled World.
#[cfg(target_os = "linux")]
pub fn build_production_vm_lifecycle_loop_from_hot_fork_with_launcher<L>(
    scenario: &ScenarioDef,
    source: &ScenarioDefForm,
    continuation: ProductionVmHotForkWorldContinuation,
    adoptions: Vec<ProductionVmHotForkNodeAdoption>,
    run_state_root: impl Into<PathBuf>,
    launcher: L,
) -> Result<ProductionVmLifecycleLoop, LifecycleApiError>
where
    L: ProductionVmNodeLauncher + 'static,
{
    build_production_vm_lifecycle_loop_from_hot_fork_with_launcher_and_replay(
        scenario,
        source,
        continuation,
        adoptions,
        run_state_root,
        launcher,
        None,
    )
}

/// Builds a hot-forked production lifecycle loop and splices an optional child
/// signal-fault campaign replay plan whose past prefix matches the hot-fork anchor.
///
/// # Errors
///
/// Returns [`LifecycleApiError::LoopFactory`] under the same conditions as
/// [`build_production_vm_lifecycle_loop_from_hot_fork_with_launcher`], or when
/// `signal_fault_replay` contradicts the anchor's consumed override prefix or
/// targets a retroactive frontier.
#[cfg(target_os = "linux")]
pub(crate) fn build_production_vm_lifecycle_loop_from_hot_fork_with_launcher_and_replay<L>(
    scenario: &ScenarioDef,
    source: &ScenarioDefForm,
    continuation: ProductionVmHotForkWorldContinuation,
    adoptions: Vec<ProductionVmHotForkNodeAdoption>,
    run_state_root: impl Into<PathBuf>,
    launcher: L,
    signal_fault_replay: Option<&SignalFaultCampaignReplayPlan>,
) -> Result<ProductionVmLifecycleLoop, LifecycleApiError>
where
    L: ProductionVmNodeLauncher + 'static,
{
    if source.scenario_def() != *scenario || continuation.configuration().def.id() != scenario.id()
    {
        return Err(loop_factory_error(
            "hot-fork continuation does not reconstruct the requested scenario",
        ));
    }
    continuation
        .validate_complete_internal_state()
        .map_err(|error| loop_factory_error(format!("validate hot-fork continuation: {error}")))?;
    continuation
        .validate_world_io(source.world())
        .map_err(|error| loop_factory_error(format!("validate hot-fork World I/O: {error}")))?;

    let source_nodes = source
        .world()
        .vm_nodes()
        .iter()
        .map(|node| node.id.clone())
        .collect::<BTreeSet<_>>();
    let continuation_nodes = continuation
        .nodes()
        .iter()
        .map(|boundary| boundary.node().clone())
        .collect::<BTreeSet<_>>();
    if source_nodes != continuation_nodes {
        return Err(loop_factory_error(
            "hot-fork continuation node set differs from the scenario World",
        ));
    }

    if adoptions.len() > source_nodes.len() {
        return Err(loop_factory_error(
            "hot-fork adopted child count exceeds the scenario World",
        ));
    }
    let mut adoptions_by_node = BTreeMap::new();
    for adoption in adoptions {
        let node = adoption.identity().node().clone();
        if adoptions_by_node.insert(node.clone(), adoption).is_some() {
            return Err(loop_factory_error(format!(
                "hot-fork World contains duplicate child `{}`",
                node.name
            )));
        }
    }
    let adoption_generations = adoptions_by_node
        .iter()
        .map(|(node, adoption)| (node.clone(), adoption.identity().generation()))
        .collect::<BTreeMap<_, _>>();
    let HotForkAdoptionInventory {
        expected_times,
        node_generations,
    } = validate_hot_fork_adoption_inventory(&continuation, &adoption_generations)?;

    let ProductionVmHotForkRestoreParts {
        config,
        checkpoint,
        immutable_root_images,
        disk_bases,
        block_bindings,
        ninep_bindings,
        active_host_io,
        scheduler_identity,
        hot_fork_scheduler,
        journal_position,
        inherited_exact_ram_rebase,
    } = continuation.into_restore_parts(node_generations, run_state_root)?;
    let config = if let Some(replay) = signal_fault_replay {
        config.with_signal_fault_campaign_replay(replay.clone())
    } else {
        config
    };
    build_production_vm_lifecycle_loop_with_restore(
        scenario,
        source,
        &config,
        Some(checkpoint),
        Box::new(launcher),
        Some(ProductionVmHotForkRestore {
            expected_times,
            adoptions: adoptions_by_node,
            immutable_root_images,
            disk_bases,
            block_bindings,
            ninep_bindings,
            active_host_io,
            scheduler_identity,
            hot_fork_scheduler,
            journal_position,
            inherited_exact_ram_rebase,
        }),
    )
}

fn validate_hot_fork_adoption_inventory(
    continuation: &ProductionVmHotForkWorldContinuation,
    adoption_generations: &BTreeMap<NodeId, u64>,
) -> Result<HotForkAdoptionInventory, LifecycleApiError> {
    let mut expected_times = BTreeMap::new();
    let mut node_generations = BTreeMap::new();
    for boundary in continuation.nodes() {
        match boundary.service_state() {
            ProductionVmHotForkNodeServiceState::Running
            | ProductionVmHotForkNodeServiceState::PoweredOff => {
                let generation = adoption_generations
                    .get(boundary.node())
                    .copied()
                    .ok_or_else(|| {
                        loop_factory_error(format!(
                            "hot-fork World has no adopted child for retained node `{}`",
                            boundary.node().name
                        ))
                    })?;
                let expected_generation =
                    boundary.generation().checked_add(1).ok_or_else(|| {
                        loop_factory_error(format!(
                            "hot-fork source generation for `{}` cannot advance",
                            boundary.node().name
                        ))
                    })?;
                if generation != expected_generation {
                    return Err(loop_factory_error(format!(
                        "hot-fork child generation for `{}` is {generation}, expected {expected_generation}",
                        boundary.node().name
                    )));
                }
                let physical_time = boundary.physical_time().ok_or_else(|| {
                    loop_factory_error("retained hot-fork node lost its physical boundary")
                })?;
                expected_times.insert(boundary.node().clone(), physical_time);
                node_generations.insert(boundary.node().clone(), generation);
            }
            ProductionVmHotForkNodeServiceState::PermanentlyFailed => {
                if adoption_generations.contains_key(boundary.node()) {
                    return Err(loop_factory_error(format!(
                        "permanently failed hot-fork node `{}` unexpectedly has a child",
                        boundary.node().name
                    )));
                }
                node_generations.insert(boundary.node().clone(), boundary.generation());
            }
        }
    }
    let expected_retained = expected_times.keys().cloned().collect::<BTreeSet<_>>();
    if adoption_generations
        .keys()
        .cloned()
        .collect::<BTreeSet<_>>()
        != expected_retained
    {
        return Err(loop_factory_error(
            "hot-fork adopted child set differs from the retained-node set",
        ));
    }
    Ok(HotForkAdoptionInventory {
        expected_times,
        node_generations,
    })
}

/// Builds a fresh production lifecycle under one retained launch authority.
///
/// The authority is invoked for every initial node and every later modeled
/// process replacement. This keeps an attempt-scoped containment policy on the
/// authoritative scheduler path for the lifecycle's complete process lifetime.
///
/// # Errors
///
/// Returns [`LifecycleApiError::LoopFactory`] when scenario validation,
/// run-directory preparation, launch admission, QEMU startup, or scheduler
/// construction fails.
pub fn build_production_vm_lifecycle_loop_with_launcher<L>(
    scenario: &ScenarioDef,
    source: &ScenarioDefForm,
    config: &ProductionVmLifecycleConfig,
    launcher: L,
) -> Result<ProductionVmLifecycleLoop, LifecycleApiError>
where
    L: ProductionVmNodeLauncher + 'static,
{
    build_production_vm_lifecycle_loop_with_restore(
        scenario,
        source,
        config,
        None,
        Box::new(launcher),
        None,
    )
}

fn validate_app_random_branch_replay_config(
    nodes: crucible_engine::WorldVmNodes<'_>,
    config: &ProductionVmLifecycleConfig,
) -> Result<(), LifecycleApiError> {
    let mut planned_selection_ids = BTreeMap::<[u8; 32], usize>::new();
    let mut planned_count = 0_usize;
    for (node, plan) in &config.app_random_branch_plans {
        if !nodes
            .iter()
            .any(|vm| vm.id == *node && vm.white_box == crucible_engine::WhiteBoxPolicy::Enabled)
        {
            return Err(loop_factory_error(format!(
                "app-random branch plan names missing or white-box-disabled node `{}`",
                node.name
            )));
        }
        for entry in plan.entries() {
            if !crucible_qemu_protocol::app_random_transport::app_random_stream_name_belongs_to_node(
                entry.stream_name(),
                &node.name,
            ) {
                return Err(loop_factory_error(format!(
                    "app-random branch plan for `{}` contains a foreign stream",
                    node.name
                )));
            }
            planned_count = planned_count
                .checked_add(1)
                .ok_or_else(|| loop_factory_error("app-random branch plan entry count overflow"))?;
            if planned_count
                > crucible_qemu_protocol::app_random_branch_plan::MAX_APP_RANDOM_BRANCH_PLAN_ENTRIES
            {
                return Err(loop_factory_error(
                    "app-random branch replay exceeds the aggregate selection bound",
                ));
            }
            let count = planned_selection_ids
                .entry(entry.selection_id())
                .or_default();
            *count = count.checked_add(1).ok_or_else(|| {
                loop_factory_error("app-random branch selection multiplicity overflow")
            })?;
        }
    }

    if planned_count != config.app_random_branch_selections.len() {
        return Err(loop_factory_error(
            "app-random scheduler selections and plugin plan entries differ in count",
        ));
    }
    for decision in config.app_random_branch_selections.values() {
        let selection = decision.selection().map_err(|error| {
            loop_factory_error(format!(
                "decode configured app-random branch selection: {error}"
            ))
        })?;
        let selection_id = selection
            .id()
            .map_err(|error| {
                loop_factory_error(format!(
                    "derive configured app-random branch selection identity: {error}"
                ))
            })?
            .content_id()
            .digest();
        let Some(count) = planned_selection_ids.get_mut(&selection_id) else {
            return Err(loop_factory_error(
                "app-random scheduler selection is absent from the plugin plans",
            ));
        };
        *count -= 1;
        if *count == 0 {
            planned_selection_ids.remove(&selection_id);
        }
    }
    if !planned_selection_ids.is_empty() {
        return Err(loop_factory_error(
            "app-random plugin plan contains an uninstalled scheduler selection",
        ));
    }
    Ok(())
}

/// Builds a [`crucible_engine::GuestTapeHeader`] describing `source`'s world
/// topology and seed for live QEMU differential verification.
#[must_use]
pub fn guest_tape_header_for_scenario(
    scenario_name: impl Into<String>,
    source: &ScenarioDefForm,
) -> crucible_engine::GuestTapeHeader {
    let ticks_per_instruction = crucible_engine::SIM_TICKS_PER_INSTRUCTION;
    let mut nodes: Vec<_> = source
        .world()
        .vm_nodes()
        .iter()
        .map(|node| {
            let white_box_policy = match node.white_box {
                crucible_engine::WhiteBoxPolicy::Enabled => "enabled",
                crucible_engine::WhiteBoxPolicy::Disabled => "disabled",
            };
            crucible_engine::GuestTapeNodeInit {
                node_id: node.id.name.clone(),
                initial_icount: 0,
                ticks_per_instruction,
                activity: Some(String::from("runnable")),
                local_deadline_ticks: None,
                white_box_policy: Some(String::from(white_box_policy)),
            }
        })
        .collect();
    nodes.sort_by(|lhs, rhs| lhs.node_id.cmp(&rhs.node_id));

    let mut edges = Vec::new();
    let mut links = Vec::new();
    for link in source.world().links() {
        let (left, right) = link.endpoints();
        let latency_ticks = link.latency().ticks;
        let canonical_id = crucible_engine::LinkId::for_endpoints(left, right);
        edges.push(crucible_engine::GuestTapeEdgeInit {
            from_node: left.name.clone(),
            to_node: right.name.clone(),
            min_latency_ticks: latency_ticks,
        });
        edges.push(crucible_engine::GuestTapeEdgeInit {
            from_node: right.name.clone(),
            to_node: left.name.clone(),
            min_latency_ticks: latency_ticks,
        });
        links.push(crucible_engine::GuestTapeLinkInit {
            link_id: canonical_id.name,
            src_node: left.name.clone(),
            dst_node: right.name.clone(),
            base_latency_ticks: latency_ticks,
            floor_ticks: Some(latency_ticks.max(1)),
            faults: None,
        });
    }

    crucible_engine::GuestTapeHeader {
        scenario_name: scenario_name.into(),
        root_seed: u64::from_le_bytes({
            let bytes = source.seed().bytes();
            [
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]
        }),
        nodes,
        edges,
        links,
        time_limit_ticks: None,
        seal_target_bytes: None,
        blocks: Vec::new(),
        nineps: Vec::new(),
        event_graph: Vec::new(),
        assertions: Vec::new(),
        signal_program: None,
    }
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_hex_bytes(hex: &str, field: &str) -> Result<Vec<u8>, SchedulerError> {
    let raw = hex.as_bytes();
    if !raw.len().is_multiple_of(2) {
        return Err(SchedulerError::BoundaryViolation {
            message: format!("invalid odd-length hex in `{field}`"),
        });
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    for pair in raw.chunks_exact(2) {
        let (Some(hi), Some(lo)) = (decode_hex_nibble(pair[0]), decode_hex_nibble(pair[1])) else {
            return Err(SchedulerError::BoundaryViolation {
                message: format!("invalid hex byte in `{field}`"),
            });
        };
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn decode_hex_digest(hex: &str, field: &str) -> Result<ContentHash, SchedulerError> {
    let bytes = decode_hex_bytes(hex, field)?;
    let array: [u8; 32] = bytes
        .try_into()
        .map_err(|_| SchedulerError::BoundaryViolation {
            message: format!("expected 32-byte hex digest in `{field}`"),
        })?;
    Ok(ContentHash { bytes: array })
}

fn node_service_state_for_activity(
    activity: Option<&str>,
) -> crucible_engine::GuestTapeNodeServiceStateKind {
    match activity {
        Some("halted" | "done") => crucible_engine::GuestTapeNodeServiceStateKind::PoweredOff,
        _ => crucible_engine::GuestTapeNodeServiceStateKind::Running,
    }
}

fn state_root_node_service_state(
    kind: crucible_engine::GuestTapeNodeServiceStateKind,
) -> StateRootV0NodeServiceState {
    match kind {
        crucible_engine::GuestTapeNodeServiceStateKind::Running => {
            StateRootV0NodeServiceState::Running
        }
        crucible_engine::GuestTapeNodeServiceStateKind::PoweredOff => {
            StateRootV0NodeServiceState::PoweredOff
        }
        crucible_engine::GuestTapeNodeServiceStateKind::PermanentlyFailed => {
            StateRootV0NodeServiceState::PermanentlyFailed
        }
    }
}

fn compute_live_tape_state_root_v0(
    cfg: &crucible_engine::GuestTapeStateRootConfig,
    quanta: u64,
    frontier_ticks: u64,
    current_nodes: &[crucible_engine::GuestTapeNodeInit],
    block_commitments: &[crucible_engine::GuestTapeBlockOverlayCommitment],
    step_scheduler_bytes_hex: Option<&str>,
    event_log: &crucible_engine::EventLog,
    trigger_state_bytes: &[u8],
    assertion_bytes: &[u8],
) -> Result<StateRootV0, SchedulerError> {
    let configuration_id = match cfg.configuration_id_hex.as_deref() {
        Some(hex) => decode_hex_digest(hex, "state_root_config.configuration_id_hex")?,
        None => ContentHash { bytes: [0; 32] },
    };

    let scheduler_bytes = match step_scheduler_bytes_hex {
        Some(hex) => decode_hex_bytes(hex, "scheduler_bytes_hex")?,
        None => match cfg.scheduler_bytes_hex.as_deref() {
            Some(hex) => decode_hex_bytes(hex, "state_root_config.scheduler_bytes_hex")?,
            None => crucible_engine::canonical_world_scheduler_bytes_for_tape_with_blocks(
                quanta,
                frontier_ticks,
                current_nodes,
                block_commitments,
            ),
        },
    };

    let mut journal_position =
        StateRootV0JournalPosition::from_journal_position(&event_log.journal_position());
    journal_position.base_sequence = cfg.base_sequence;

    let terminal_verdict = cfg.terminal_verdict.as_ref().map(|verdict| match verdict {
        crucible_engine::GuestTapeTerminalVerdict::Passed => QuantumTerminalVerdict::Passed,
        crucible_engine::GuestTapeTerminalVerdict::Failed { reasons } => {
            QuantumTerminalVerdict::Failed(reasons.clone())
        }
    });
    let terminal_cause = cfg.terminal_cause.as_ref().map(|cause| match cause {
        crucible_engine::GuestTapeTerminalCause::Passed => CheckpointTerminalCause::Passed,
        crucible_engine::GuestTapeTerminalCause::Failed { reasons } => {
            CheckpointTerminalCause::Failed(reasons.clone())
        }
        crucible_engine::GuestTapeTerminalCause::BudgetExhausted => {
            CheckpointTerminalCause::BudgetExhausted
        }
        crucible_engine::GuestTapeTerminalCause::BackendCrash { detail } => {
            CheckpointTerminalCause::BackendCrash(detail.clone())
        }
        crucible_engine::GuestTapeTerminalCause::OperatorStop => {
            CheckpointTerminalCause::OperatorStop
        }
    });

    let mut node_service_states = BTreeMap::new();
    if cfg.node_service_states.is_empty() {
        for node in current_nodes {
            node_service_states.insert(
                NodeId {
                    name: node.node_id.clone(),
                },
                state_root_node_service_state(node_service_state_for_activity(
                    node.activity.as_deref(),
                )),
            );
        }
    } else {
        for entry in &cfg.node_service_states {
            node_service_states.insert(
                NodeId {
                    name: entry.node.clone(),
                },
                state_root_node_service_state(entry.state),
            );
        }
    }

    let mut failed_host_io = BTreeMap::new();
    for entry in &cfg.failed_host_io {
        failed_host_io.insert(
            NodeId {
                name: entry.node.clone(),
            },
            StateRootV0FailedHostIo {
                host_io_canonical_id: decode_hex_digest(
                    &entry.host_io_canonical_id_hex,
                    "failed_host_io.host_io_canonical_id_hex",
                )?,
                fingerprint_at_ticks: entry.fingerprint_at_ticks,
                fingerprint_hash: decode_hex_digest(
                    &entry.fingerprint_hash_hex,
                    "failed_host_io.fingerprint_hash_hex",
                )?,
            },
        );
    }

    let mut selectable_catalog_plans = BTreeMap::new();
    for plan in &cfg.selectable_catalog_plans {
        selectable_catalog_plans.insert(
            NodeId {
                name: plan.node.clone(),
            },
            decode_hex_bytes(
                &plan.encoded_bytes_hex,
                "selectable_catalog_plans.encoded_bytes_hex",
            )?,
        );
    }

    let fault_checkpoint_id = match cfg.fault_checkpoint_id_hex.as_deref() {
        Some(hex) => Some(decode_hex_digest(
            hex,
            "state_root_config.fault_checkpoint_id_hex",
        )?),
        None => None,
    };

    let mut recorded_controls = Vec::with_capacity(cfg.recorded_controls.len());
    for control in &cfg.recorded_controls {
        let mut node_times = BTreeMap::new();
        for entry in &control.node_times {
            node_times.insert(
                NodeId {
                    name: entry.node.clone(),
                },
                VirtualTime { ticks: entry.ticks },
            );
        }
        let control_json_bytes = match control.control_json_hex.as_deref() {
            Some(hex) => decode_hex_bytes(hex, "recorded_controls.control_json_hex")?,
            None => control
                .control_json_utf8
                .as_deref()
                .map(|utf8| utf8.as_bytes().to_vec())
                .unwrap_or_default(),
        };
        recorded_controls.push(StateRootV0RecordedControl {
            configuration_id: decode_hex_digest(
                &control.configuration_id_hex,
                "recorded_controls.configuration_id_hex",
            )?,
            node_times,
            control_json_bytes,
        });
    }

    Ok(compute_state_root_v0_from_encoded(
        &StateRootV0EncodedInputs {
            configuration_id,
            scheduler_bytes: &scheduler_bytes,
            journal_position: &journal_position,
            trigger_state_bytes,
            assertion_bytes,
            terminal_verdict: terminal_verdict.as_ref(),
            terminal_cause: terminal_cause.as_ref(),
            initial_lifecycle_observations_pending: cfg.initial_lifecycle_observations_pending,
            node_service_states: &node_service_states,
            failed_host_io: &failed_host_io,
            selectable_catalog_plans: &selectable_catalog_plans,
            fault_checkpoint_id,
            recorded_controls: &recorded_controls,
        },
    ))
}

/// Seals a contiguous prefix of live QEMU [`crucible_engine::GuestTapeStepRecord`]s
/// into a complete `crucible.guest-tape.v1` [`crucible_engine::GuestTape`] whose
/// per-quantum and final cryptographic `EventLog`, `RunJournal`, and 10-part
/// `StateRootV0` digests are computed entirely in Rust by
/// [`crucible_engine::EventLog`] and [`compute_state_root_v0_from_encoded`].
///
/// Each retained step preserves its live QEMU `node_id`, `run_seq`,
/// `before_icount`, `published_ceiling_icount`, `reached_icount`,
/// `physical_stop`, `tx_frames`, `block_ops`, `ninep_ops`, non-boundary
/// `events` (diagnostics, observables, and node-state transitions),
/// `fault_effects`, `console_hex`, `console_utf8`, `scheduler_bytes_hex`, and
/// `state_root_override`, and pairs them with fresh Rust-computed
/// `EventLogOffset`, `EntryPrefixDigest`, `CausalPrefixDigest`,
/// `CRUCIBLE-ELOGSEG` v6 bytes, `SegmentChainDigest`, and `StateRootV0` values
/// so external Lean `crucible-model diff-run` checks compare Rust against Lean
/// across every quantum boundary rather than Lean against itself.
///
/// # Errors
///
/// Returns [`SchedulerError::BoundaryViolation`] if `recorded_steps` is empty,
/// `max_steps` is zero, `header.event_graph` or `header.assertions` is
/// non-empty, a step references an unknown node, an encoded hex field or
/// recorded event is malformed, or Rust `EventLog` / assertion continuation
/// encoding rejects a boundary entry.
pub fn seal_live_guest_tape(
    mut header: crucible_engine::GuestTapeHeader,
    recorded_steps: &[crucible_engine::GuestTapeStepRecord],
    max_steps: usize,
) -> Result<crucible_engine::GuestTape, SchedulerError> {
    if max_steps == 0 || recorded_steps.is_empty() {
        return Err(SchedulerError::BoundaryViolation {
            message: String::from("live guest tape requires at least one recorded QEMU quantum"),
        });
    }
    if !header.event_graph.is_empty() || !header.assertions.is_empty() {
        return Err(SchedulerError::BoundaryViolation {
            message: String::from(
                "live guest tape sealing cannot accept non-empty header.event_graph or header.assertions: \
                 live sealing currently seals scheduler, console, diagnostic, observable, and device \
                 boundaries without reconstructing compiled Properties or EventGraph from raw JSON",
            ),
        });
    }

    let prefix_len = recorded_steps.len().min(max_steps);
    let prefix = &recorded_steps[..prefix_len];

    // Align each node's initial counter to the first live step observed for that
    // node so slices starting at a primed or resumed boundary remain exact.
    let mut first_before_by_node: BTreeMap<&str, u64> = BTreeMap::new();
    for step in prefix {
        first_before_by_node
            .entry(step.node_id.as_str())
            .or_insert(step.before_icount);
    }

    let mut node_index_by_id: BTreeMap<String, usize> = BTreeMap::new();
    let mut state_root_node_states = Vec::with_capacity(header.nodes.len());
    for (node_idx, node) in header.nodes.iter_mut().enumerate() {
        if let Some(&first_before) = first_before_by_node.get(node.node_id.as_str()) {
            node.initial_icount = first_before;
        }
        let ticks_per_insn = if node.ticks_per_instruction == 0 {
            crucible_engine::SIM_TICKS_PER_INSTRUCTION
        } else {
            node.ticks_per_instruction
        };
        node.ticks_per_instruction = ticks_per_insn;
        node_index_by_id.insert(node.node_id.clone(), node_idx);
        state_root_node_states.push(crucible_engine::GuestTapeNodeServiceState {
            node: node.node_id.clone(),
            state: node_service_state_for_activity(node.activity.as_deref()),
        });
    }
    state_root_node_states.sort_by(|lhs, rhs| lhs.node.cmp(&rhs.node));

    let base_state_root_config = crucible_engine::GuestTapeStateRootConfig {
        configuration_id_hex: None,
        scheduler_bytes_hex: None,
        base_sequence: 0,
        terminal_verdict: None,
        terminal_cause: None,
        initial_lifecycle_observations_pending: false,
        node_service_states: state_root_node_states,
        failed_host_io: Vec::new(),
        selectable_catalog_plans: Vec::new(),
        fault_checkpoint_id_hex: None,
        recorded_controls: Vec::new(),
    };
    let mut active_state_root_config = base_state_root_config.clone();

    let mut current_nodes = header.nodes.clone();
    let mut live_blocks =
        guest_tape_blocks::LiveGuestTapeBlockState::from_header_blocks(&header.blocks)?;
    let mut event_log = crucible_engine::EventLog::new();
    let trigger_state_bytes = EventGraphState::default().to_compact_binary();
    let mut assertion_evaluator =
        HostAssertionEvaluator::new(&crucible_engine::Properties::default());
    let mut assertion_oracle = BlackBoxHostOracle;
    let mut frontier_ticks = 0_u64;
    let mut last_state_root_hex = None;
    let mut sealed_steps = Vec::with_capacity(prefix.len());

    for (idx, recorded) in prefix.iter().enumerate() {
        let Some(&node_idx) = node_index_by_id.get(&recorded.node_id) else {
            return Err(SchedulerError::BoundaryViolation {
                message: format!(
                    "live guest tape step {idx} references unknown node `{}`",
                    recorded.node_id
                ),
            });
        };
        let current_counter = current_nodes[node_idx].initial_icount;
        let ticks_per_insn = current_nodes[node_idx].ticks_per_instruction;
        if recorded.before_icount != current_counter {
            return Err(SchedulerError::BoundaryViolation {
                message: format!(
                    "live guest tape step {idx} counter mismatch for `{}`: expected {current_counter}, observed {}",
                    recorded.node_id, recorded.before_icount
                ),
            });
        }
        if recorded.reached_icount < recorded.before_icount
            || recorded.reached_icount > recorded.published_ceiling_icount
        {
            return Err(SchedulerError::BoundaryViolation {
                message: format!(
                    "live guest tape step {idx} icount window out of bounds for `{}`: before={} reached={} ceiling={}",
                    recorded.node_id,
                    recorded.before_icount,
                    recorded.reached_icount,
                    recorded.published_ceiling_icount
                ),
            });
        }

        let after_ticks = recorded.reached_icount.saturating_mul(ticks_per_insn);
        let at_ticks = frontier_ticks.max(after_ticks);

        // Mirror `Reference/DiffRun.lean` and `WorldReducer.applyGuestStep`:
        // non-boundary live `recorded.events` (diagnostics, observables,
        // node-state transitions) are replayed first, followed by any
        // `console_utf8`/`console_hex` observation (`console_utf8` takes
        // precedence over `console_hex`), and finally the quantum boundary
        // entry in the same atomic `CRUCIBLE-ELOGSEG` v6 segment.
        let console_bytes = match recorded.console_utf8.as_deref() {
            Some(utf8) => Some(utf8.as_bytes().to_vec()),
            None => match recorded.console_hex.as_deref() {
                Some(hex) => Some(decode_hex_bytes(hex, "console_hex")?),
                None => None,
            },
        };
        let preserved_events: Vec<crucible_engine::GuestTapeEventRecord> = recorded
            .events
            .iter()
            .filter(|event| {
                if event.is_recorded_quantum_boundary() {
                    return false;
                }
                if console_bytes.is_some()
                    && (event.kind == "console_output"
                        || event.body_kind == "observable_console_output")
                {
                    return false;
                }
                true
            })
            .cloned()
            .collect();
        let console_observations = console_bytes.into_iter().map(|bytes| {
            ObservableEvent::console_output(
                VirtualTime { ticks: at_ticks },
                NodeId {
                    name: recorded.node_id.clone(),
                },
                bytes,
            )
        });
        let (append, proposed_count) = event_log.append_proposed_and_observations_at_boundary(
            &preserved_events,
            console_observations,
            VirtualTime { ticks: at_ticks },
            crucible_engine::SchedulerEvaluationBoundaryKind::Quantum,
        )?;

        let _ =
            assertion_evaluator.observe_prefix(event_log.condition_prefix(), &mut assertion_oracle);
        let assertion_bytes =
            assertion_evaluator
                .checkpoint()
                .canonical_bytes()
                .map_err(|error| SchedulerError::BoundaryViolation {
                    message: format!(
                        "encode assertion continuation for live guest tape step {idx}: {error}"
                    ),
                })?;

        current_nodes[node_idx].initial_icount = recorded.reached_icount;
        if let Some(min_logical_time) = current_nodes
            .iter()
            .filter(|node| matches!(node.activity.as_deref(), None | Some("runnable")))
            .map(|node| {
                node.initial_icount
                    .saturating_mul(node.ticks_per_instruction)
            })
            .min()
        {
            frontier_ticks = frontier_ticks.max(min_logical_time);
        }

        if !live_blocks.is_empty() {
            live_blocks.apply_ops(&recorded.node_id, at_ticks, &recorded.block_ops)?;
        }
        let block_commitments = if live_blocks.is_empty() {
            Vec::new()
        } else {
            live_blocks.commitments()
        };

        if let Some(override_cfg) = &recorded.state_root_override {
            active_state_root_config = override_cfg.clone();
        }
        let quanta = u64::try_from(idx.saturating_add(1)).unwrap_or(u64::MAX);
        let state_root = compute_live_tape_state_root_v0(
            &active_state_root_config,
            quanta,
            frontier_ticks,
            &current_nodes,
            &block_commitments,
            recorded.scheduler_bytes_hex.as_deref(),
            &event_log,
            &trigger_state_bytes,
            &assertion_bytes,
        )?;
        let state_root_hex = state_root.to_hex();
        last_state_root_hex = Some(state_root_hex.clone());

        // Preserve all replayed non-boundary live events alongside the trailing
        // quantum evaluation-boundary entry; any `console_output` synthesized
        // from `console_hex`/`console_utf8` is omitted here because
        // `WorldReducer.applyGuestStep` synthesizes it deterministically.
        let mut events = append
            .entries
            .iter()
            .take(proposed_count)
            .map(crucible_engine::GuestTapeEventRecord::from_scheduler_entry)
            .collect::<Vec<_>>();
        if let Some(boundary_entry) = append.entries.last() {
            events.push(crucible_engine::GuestTapeEventRecord::from_scheduler_entry(
                boundary_entry,
            ));
        }
        let offset = event_log.offset();
        let entry_prefix = event_log.entry_prefix_digest();
        let causal_prefix = event_log.causal_prefix_digest();
        let expected_checkpoint = crucible_engine::GuestTapeExpectedCheckpoint {
            frontier_ticks: Some(frontier_ticks),
            offset_prefix_hex: event_log.offset_prefix().to_hex(),
            offset_bytes: Some(offset.bytes),
            offset_events: Some(offset.events),
            entry_prefix_digest_hex: entry_prefix.digest().to_hex(),
            entry_prefix_count: Some(entry_prefix.entry_count()),
            causal_prefix_digest_hex: causal_prefix.digest().to_hex(),
            causal_prefix_count: Some(causal_prefix.causal_count()),
            elogseg_hex: (!append.segment_bytes.is_empty())
                .then(|| encode_lower_hex(&append.segment_bytes)),
            segment_chain_digest_hex: Some(event_log.segment_chain_digest().digest().to_hex()),
            state_root_v0_hex: Some(state_root_hex),
        };

        sealed_steps.push(crucible_engine::GuestTapeStepRecord {
            quantum_index: u64::try_from(idx).unwrap_or(u64::MAX),
            node_id: recorded.node_id.clone(),
            run_seq: recorded.run_seq,
            before_icount: recorded.before_icount,
            published_ceiling_icount: recorded.published_ceiling_icount,
            reached_icount: recorded.reached_icount,
            physical_stop: recorded.physical_stop,
            tx_frames: recorded.tx_frames.clone(),
            block_ops: recorded.block_ops.clone(),
            ninep_ops: recorded.ninep_ops.clone(),
            events,
            fault_effects: recorded.fault_effects.clone(),
            console_hex: recorded.console_hex.clone(),
            console_utf8: recorded.console_utf8.clone(),
            scheduler_bytes_hex: recorded.scheduler_bytes_hex.clone(),
            state_root_override: recorded.state_root_override.clone(),
            expected_checkpoint: Some(expected_checkpoint),
        });
    }

    let final_offset = event_log.offset();
    let final_entry_prefix = event_log.entry_prefix_digest();
    let final_causal_prefix = event_log.causal_prefix_digest();
    let expected_final = crucible_engine::GuestTapeExpectedCheckpoint {
        frontier_ticks: Some(frontier_ticks),
        offset_prefix_hex: event_log.offset_prefix().to_hex(),
        offset_bytes: Some(final_offset.bytes),
        offset_events: Some(final_offset.events),
        entry_prefix_digest_hex: final_entry_prefix.digest().to_hex(),
        entry_prefix_count: Some(final_entry_prefix.entry_count()),
        causal_prefix_digest_hex: final_causal_prefix.digest().to_hex(),
        causal_prefix_count: Some(final_causal_prefix.causal_count()),
        elogseg_hex: None,
        segment_chain_digest_hex: Some(event_log.segment_chain_digest().digest().to_hex()),
        state_root_v0_hex: last_state_root_hex,
    };

    Ok(
        crucible_engine::GuestTape::new(header, sealed_steps, Some(expected_final))
            .with_state_root_config(base_state_root_config),
    )
}

/// Computes canonical 4 KiB BLAKE3-256 RAM Merkle page digests via
/// [`crucible_ram::PageDigest::hash`] for attachment to a
/// [`crucible_engine::ClosedWorldTapeStep`].
///
/// Each entry in `pages` pairs a zero-based logical 4 KiB page index with its
/// exact 4,096-byte page slice. Returns digests sorted in input order with
/// 64-character lowercase hexadecimal commitments matching Lean's
/// `Crucible.Ram.MerkleExec.PageDigest`.
///
/// # Errors
///
/// Returns [`SchedulerError::BoundaryViolation`] if any page slice is not
/// exactly [`crucible_ram::LOGICAL_PAGE_SIZE`] (`4096`) bytes, if duplicate
/// page indices are supplied, or if [`crucible_ram::PageDigest::hash`] rejects
/// the page length.
pub fn compute_ram_merkle_page_digests(
    pages: &[(u64, &[u8])],
) -> Result<Vec<crucible_engine::ClosedWorldRamMerkleDigest>, SchedulerError> {
    let expected_len = crucible_ram::LOGICAL_PAGE_SIZE as usize;
    let mut seen_pages = BTreeSet::new();
    let mut digests = Vec::with_capacity(pages.len());

    for &(page, bytes) in pages {
        if !seen_pages.insert(page) {
            return Err(SchedulerError::BoundaryViolation {
                message: format!("duplicate RAM Merkle page index {page}"),
            });
        }
        if bytes.len() != expected_len {
            return Err(SchedulerError::BoundaryViolation {
                message: format!(
                    "RAM Merkle page {page} must be exactly {expected_len} bytes, got {}",
                    bytes.len()
                ),
            });
        }
        let digest = crucible_ram::PageDigest::hash(bytes).map_err(|err| {
            SchedulerError::BoundaryViolation {
                message: format!("failed to compute PageDigest for RAM page {page}: {err}"),
            }
        })?;
        digests.push(crucible_engine::ClosedWorldRamMerkleDigest {
            page,
            digest_hex: digest.to_string(),
        });
    }

    Ok(digests)
}

/// Seals a contiguous prefix of live [`crucible_engine::GuestTapeStepRecord`]s,
/// per-quantum captured [`crucible_engine::FormalTraceEvent`] slices, and
/// optional per-quantum 4 KiB RAM page slices into a ready-to-verify
/// `crucible.closed-world-tape.v1` [`crucible_engine::ClosedWorldTape`].
///
/// Delegates base quantum replay, `EventLog`, `RunJournal`, and 10-part
/// `StateRootV0` digest sealing to [`seal_live_guest_tape`], projects each
/// quantum's captured formal trace events deterministically across all
/// submachines via [`crucible_engine::ClosedWorldTraceProjector`], and
/// attaches 4 KiB [`crucible_ram::PageDigest`] Merkle commitments whenever
/// `per_step_ram_pages` provides page slices for that quantum.
///
/// Either `per_step_formal_events` or `per_step_ram_pages` may be empty
/// (`&[]`) to omit formal events or RAM Merkle checks for all steps; when
/// non-empty, each slice must provide at least as many entries as the sealed
/// prefix length.
///
/// # Errors
///
/// Returns [`SchedulerError::BoundaryViolation`] if [`seal_live_guest_tape`]
/// fails, `submachines.vcpu_count == 0` or `submachines.rr_switch_quantum == 0`,
/// a non-empty per-step auxiliary slice is shorter than the sealed prefix,
/// projecting any [`crucible_engine::FormalTraceEvent`] fails closed, or
/// [`compute_ram_merkle_page_digests`] rejects a RAM page slice.
pub fn seal_live_closed_world_tape(
    header: crucible_engine::GuestTapeHeader,
    recorded_steps: &[crucible_engine::GuestTapeStepRecord],
    max_steps: usize,
    submachines: crucible_engine::ClosedWorldSubmachinesConfig,
    per_step_formal_events: &[&[crucible_engine::FormalTraceEvent]],
    per_step_ram_pages: &[&[(u64, &[u8])]],
) -> Result<crucible_engine::ClosedWorldTape, SchedulerError> {
    if submachines.vcpu_count == 0 {
        return Err(SchedulerError::BoundaryViolation {
            message: String::from("closed-world tape submachines.vcpu_count must be > 0"),
        });
    }
    if submachines.rr_switch_quantum == 0 {
        return Err(SchedulerError::BoundaryViolation {
            message: String::from("closed-world tape submachines.rr_switch_quantum must be > 0"),
        });
    }

    let base_tape = seal_live_guest_tape(header, recorded_steps, max_steps)?;
    let step_count = base_tape.steps.len();

    if !per_step_formal_events.is_empty() && per_step_formal_events.len() < step_count {
        return Err(SchedulerError::BoundaryViolation {
            message: format!(
                "per_step_formal_events has {} slices for {step_count} sealed steps",
                per_step_formal_events.len()
            ),
        });
    }
    if !per_step_ram_pages.is_empty() && per_step_ram_pages.len() < step_count {
        return Err(SchedulerError::BoundaryViolation {
            message: format!(
                "per_step_ram_pages has {} slices for {step_count} sealed steps",
                per_step_ram_pages.len()
            ),
        });
    }

    let mut projector = crucible_engine::ClosedWorldTraceProjector::default();
    let mut closed_steps = Vec::with_capacity(step_count);

    for (idx, base_step) in base_tape.steps.into_iter().enumerate() {
        let step_events = per_step_formal_events.get(idx).copied().unwrap_or(&[]);
        let projected = projector
            .project_step(step_events, &base_step.node_id)
            .map_err(|err| SchedulerError::BoundaryViolation {
                message: format!(
                    "failed to project formal trace events for closed-world step {idx} (`{}`): {err}",
                    base_step.node_id
                ),
            })?;

        let step_ram_pages = per_step_ram_pages.get(idx).copied().unwrap_or(&[]);
        let expected_ram_merkle_digests = if step_ram_pages.is_empty() {
            None
        } else {
            Some(compute_ram_merkle_page_digests(step_ram_pages)?)
        };

        closed_steps.push(crucible_engine::ClosedWorldTapeStep::from_parts(
            base_step,
            projected,
            expected_ram_merkle_digests,
        ));
    }

    let mut tape = crucible_engine::ClosedWorldTape::new(
        base_tape.header,
        submachines,
        closed_steps,
        base_tape.expected_final,
    );
    if let Some(cfg) = base_tape.state_root_config {
        tape = tape.with_state_root_config(cfg);
    }
    Ok(tape)
}
