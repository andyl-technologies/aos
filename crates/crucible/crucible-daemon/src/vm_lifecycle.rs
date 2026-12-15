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
    decode_prior_run_state, decode_run_json_bounded, persist_run_state_atomic,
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
#[cfg(target_os = "linux")]
use assets::validate_hot_fork_guest_assets_with_authenticated_boot;
use assets::{
    ProductionVmGuestAssets, ResolvedVmGuestAssets, resolve_guest_assets_for_vm,
    resolve_guest_assets_for_vm_with_authenticated_root, validate_guest_assets_and_hash_root,
    validate_node_guest_asset_keys,
};
pub use assets::{
    ProductionVmNodeAssetOverrides, ProductionVmPortableReplayAssetPaths,
    ProductionVmPortableReplayGuestAssetPaths, ProductionVmPortableReplayNodeAssetPaths,
};
mod checkpoint_store;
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
/// Per-direction shared-memory frame capacity for production VM nodes.
const PRODUCTION_QUEUE_CAPACITY: u32 = 1_024;
/// Maximum number of trigger batches admitted at one scheduler boundary.
const MAX_TRIGGER_SETTLE_BATCHES: usize = 1_024;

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
    rendezvous_interval_ticks: Option<u64>,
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

fn production_fault_search_overrides(
    signal_fault_replay: Option<&SignalFaultCampaignReplayPlan>,
) -> Result<
    BTreeMap<crucible_engine::model::SearchChoiceId, crucible_engine::model::SearchOverride>,
    LifecycleApiError,
> {
    let mut overrides = BTreeMap::new();
    let mut insert_decisions = |parent: &Configuration,
                                decisions: &[Decision]|
     -> Result<(), LifecycleApiError> {
        for decision in decisions {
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
        Ok(())
    };
    if let Some(replay) = signal_fault_replay {
        for branch in replay.branches() {
            insert_decisions(branch.parent(), branch.decisions())?;
        }
    }
    Ok(overrides)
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
        .map(|node| crucible_engine::GuestTapeNodeInit {
            node_id: node.id.name.clone(),
            initial_icount: 0,
            ticks_per_instruction,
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

/// Seals a contiguous prefix of live QEMU [`crucible_engine::GuestTapeStepRecord`]s
/// into a complete `crucible.guest-tape.v1` [`crucible_engine::GuestTape`] whose
/// per-quantum and final cryptographic `EventLog` / `RunJournal` digests are
/// computed entirely in Rust by [`crucible_engine::EventLog`].
///
/// Each retained step preserves its live QEMU `node_id`, `run_seq`,
/// `before_icount`, `published_ceiling_icount`, `reached_icount`, and
/// `physical_stop`, and pairs them with fresh Rust-computed `EventLogOffset`,
/// `EntryPrefixDigest`, `CausalPrefixDigest`, `CRUCIBLE-ELOGSEG` v6 bytes, and
/// `SegmentChainDigest` values so external Lean `crucible-model diff-run` checks
/// compare Rust against Lean rather than Lean against itself.
///
/// # Errors
///
/// Returns [`SchedulerError::BoundaryViolation`] if `recorded_steps` is empty,
/// `max_steps` is zero, a step references an unknown node, or Rust `EventLog`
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

    let mut node_state: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for node in &mut header.nodes {
        if let Some(&first_before) = first_before_by_node.get(node.node_id.as_str()) {
            node.initial_icount = first_before;
        }
        let ticks_per_insn = if node.ticks_per_instruction == 0 {
            crucible_engine::SIM_TICKS_PER_INSTRUCTION
        } else {
            node.ticks_per_instruction
        };
        node.ticks_per_instruction = ticks_per_insn;
        node_state.insert(node.node_id.clone(), (node.initial_icount, ticks_per_insn));
    }

    let mut event_log = crucible_engine::EventLog::new();
    let mut frontier_ticks = 0_u64;
    let mut sealed_steps = Vec::with_capacity(prefix.len());

    for (idx, recorded) in prefix.iter().enumerate() {
        let Some(&(current_counter, ticks_per_insn)) = node_state.get(&recorded.node_id) else {
            return Err(SchedulerError::BoundaryViolation {
                message: format!(
                    "live guest tape step {idx} references unknown node `{}`",
                    recorded.node_id
                ),
            });
        };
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
        let append = event_log.append_evaluation_boundary(
            VirtualTime { ticks: at_ticks },
            crucible_engine::SchedulerEvaluationBoundaryKind::Quantum,
        )?;

        if let Some(entry) = node_state.get_mut(&recorded.node_id) {
            entry.0 = recorded.reached_icount;
        }
        if let Some(min_logical_time) = node_state
            .values()
            .map(|&(counter, tpi)| counter.saturating_mul(tpi))
            .min()
        {
            frontier_ticks = frontier_ticks.max(min_logical_time);
        }

        let events = append
            .entries
            .iter()
            .map(crucible_engine::GuestTapeEventRecord::from_scheduler_entry)
            .collect();
        let expected_checkpoint = crucible_engine::GuestTapeExpectedCheckpoint {
            offset_prefix_hex: event_log.offset_prefix().to_hex(),
            entry_prefix_digest_hex: event_log.entry_prefix_digest().digest().to_hex(),
            causal_prefix_digest_hex: event_log.causal_prefix_digest().digest().to_hex(),
            elogseg_hex: (!append.segment_bytes.is_empty())
                .then(|| encode_lower_hex(&append.segment_bytes)),
            segment_chain_digest_hex: None,
            state_root_v0_hex: None,
        };

        sealed_steps.push(crucible_engine::GuestTapeStepRecord {
            quantum_index: u64::try_from(idx).unwrap_or(u64::MAX),
            node_id: recorded.node_id.clone(),
            run_seq: recorded.run_seq,
            before_icount: recorded.before_icount,
            published_ceiling_icount: recorded.published_ceiling_icount,
            reached_icount: recorded.reached_icount,
            physical_stop: recorded.physical_stop,
            tx_frames: Vec::new(),
            events,
            expected_checkpoint: Some(expected_checkpoint),
        });
    }

    let expected_final = crucible_engine::GuestTapeExpectedCheckpoint {
        offset_prefix_hex: event_log.offset_prefix().to_hex(),
        entry_prefix_digest_hex: event_log.entry_prefix_digest().digest().to_hex(),
        causal_prefix_digest_hex: event_log.causal_prefix_digest().digest().to_hex(),
        elogseg_hex: None,
        segment_chain_digest_hex: Some(event_log.segment_chain_digest().digest().to_hex()),
        state_root_v0_hex: None,
    };

    Ok(crucible_engine::GuestTape::new(
        header,
        sealed_steps,
        Some(expected_final),
    ))
}
