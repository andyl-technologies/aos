//! `crucible` owns the pure engine type spine.
//!
//! This L3 crate defines the execution-model vocabulary shared by the
//! scheduler, temporal graph, checkpoint cache, fault engine, assertions, event
//! log, uniform I/O sub-node lifecycle, block overlay model, and VM backend
//! adapters. The crate remains a safe reduction island: it declares the backend
//! trait and core model signatures, while concrete VM drivers and
//! driver-specific details live outside the engine crate.
//!
//! Module map: [`model`] owns the content-addressed execution vocabulary,
//! [`decision`] owns seeded decision recording, [`device`] bridges the
//! `crucible-device` I/O sub-nodes into the determinism RNG and the device half
//! of `MaterializedState`, [`device_subnode`] holds the L1 I/O devices as
//! scheduling sub-nodes that drive the scheduler horizon and RESOLVE delivery,
//! [`example_corpus`] owns the built-in worked-example scenario corpus,
//! [`formal_trace`] owns pure formal-trace channels, capability negotiation,
//! and zero-perturbation observer sinks,
//! [`guest_tape`] owns pure, panic-isolated `crucible.guest-tape.v1` and
//! `crucible.closed-world-tape.v1` recording and trace projection for
//! differential formal verification,
//! [`autonomous_export`] owns the typed Rust scenario to
//! `crucible-model run-autonomous` JSON exporter,
//! [`node_time`] owns backend-counter to scheduler-time rebasing,
//! [`backend`] owns the VM backend boundary, [`event_catalog`] owns the versioned
//! event-kind catalog, [`scheduler`] owns the quantum-loop boundary, [`trigger`]
//! owns event-graph control flow, [`tracing_bridge`] owns opt-in host diagnostic
//! mirroring to `tracing`, `local_backend` provides the production local
//! backend, and `sim_backend` provides the feature-gated in-process QEMU test
//! double.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod autonomous_export;
pub mod backend;
pub(crate) mod chunked_vec;
pub mod decision;
pub mod device;
pub mod device_subnode;
pub mod event_catalog;
pub mod exact_checkpoint;
pub mod example_corpus;
pub mod formal_seed_compiler;
pub mod formal_trace;
pub mod guest_tape;
mod local_backend;
pub mod model;
pub mod node_contract;
pub mod node_time;
pub mod scheduler;
#[cfg(feature = "test-double")]
mod sim_backend;
pub mod tracing_bridge;
pub mod trigger;

/// Portable canonical campaign vocabulary owned by `crucible-campaign`.
pub use crucible_campaign as campaign;

pub use autonomous_export::{
    AutonomousBindingTrigger, AutonomousEffectSubsystem, AutonomousExportError,
    AutonomousFaultBindingAction, AutonomousFaultBindingExport, AutonomousGuestProgramExport,
    AutonomousGuestRuleExport, AutonomousGuestTrigger, AutonomousScenarioExport,
    export_autonomous_world_scenario, route_effect_kind_subsystem,
};
pub use backend::{
    AdvanceOutcome, Backend, BackendDispatchContract, BackendEffect, BackendError, BackendInput,
    BackendIoComputedReply, BackendIoInventory, BackendIoInventoryAuthority, BackendIoNativeCap,
    BackendIoNativeCaps, BackendIoQueueSnapshot, BackendNetworkCompletedFaultPhase,
    BackendNetworkFaultContinuation, BackendNetworkFaultCursor, BackendNetworkFaultCursorError,
    BackendNetworkOutput, BackendNetworkOutputCodecError, BackendNetworkPreservedAvailability,
    BackendNetworkRoute, BackendPhysicalStop, BackendSnapshot, ExecutionFingerprint,
    ExecutionHorizon, FingerprintSample, GdbAttachInfo, GdbListen, SimulationBackend,
    StepObservation, deterministic_node_mac, deterministic_node_mac_string,
};
#[cfg(any(test, feature = "test-double"))]
pub use backend::{MockSimulationBackend, MockSimulationBackendState};
pub use crucible_device::{ResolvedNetworkFrameEffects, ResolvedNetworkFrameEffectsError};
pub use decision::{
    AppRandomSelectable, AppRandomSelectableError, DecisionRecordError, DecisionRecorder,
    MAX_SIGNAL_FAULT_CAMPAIGN_BRANCHES, MAX_SIGNAL_FAULT_CAMPAIGN_CANDIDATES,
    NETWORK_FAULT_CAMPAIGN_ADAPTER, NetworkFaultCampaignBranch, NetworkFaultCampaignReplayPlan,
    NetworkFaultPhase, NetworkFaultSelectable, NetworkFaultSelectableError,
    SIGNAL_FAULT_CAMPAIGN_ADAPTER, SignalFaultCampaignBranch, SignalFaultCampaignReplayPlan,
    SignalFaultSelectable, SignalFaultSelectableError, app_random_stream_belongs_to_node,
    validate_app_random_model_selection,
};
pub use device::{
    LinkEmitDecisionRecord, LinkFrameDrawSite, NetworkLinkDirection, device_overlay,
    device_stream_id,
};
pub use device_subnode::{
    DEFAULT_WORLD_IO_INBOX_CAPACITY, DEFAULT_WORLD_IO_OUTBOX_CAPACITY, DeviceDelivery,
    DeviceSchedulingSubNode, DeviceSchedulingSubNodeCheckpoint,
    DeviceSchedulingSubNodeCheckpointError, DeviceSubNodeBindingError, WorldIoInstantiationError,
    WorldIoInstantiationLayout, WorldIoLayoutError, WorldIoLayoutPolicy, WorldIoRuntimeLayout,
    instantiate_world_io_sub_nodes,
};
pub use event_catalog::{
    EVENT_KIND_CATALOG_VERSION, EventKindCatalogDependency, EventKindCatalogEntry,
    event_kind_catalog, event_kind_catalog_canonical_bytes, event_kind_catalog_canonical_material,
    event_kind_catalog_class, event_kind_catalog_dependency_map, event_kind_catalog_entry,
};
pub use example_corpus::{
    BUILT_IN_EXAMPLE_CORPUS_VERSION, CRASH_RESTART_SCENARIO_NAME,
    EXAMPLE_CORPUS_REQUIRES_GUEST_COMPONENTS, EXAMPLE_CORPUS_WHITE_BOX_REQUIRED,
    ExampleCorpusError, ExampleScenarioFixture, ExampleScenarioRunOutcome,
    ExampleScenarioRunReport, ExampleScenarioVerifyReport, FAULT_CAMPAIGN_FAMILY_NAME,
    FaultCampaignExampleReport, HAPPY_PATH_SCENARIO_NAME, PARTITION_RECOVERY_SCENARIO_NAME,
    built_in_example_corpus, crash_restart_scenario, fault_campaign_family, happy_path_scenario,
    partition_recovery_scenario, run_example_scenario, run_fault_campaign_example,
    run_fault_campaign_example_default, verify_crash_restart_default_runs,
    verify_example_scenario_runs, verify_happy_path_default_runs,
    verify_partition_recovery_default_runs,
};
pub use formal_seed_compiler::{
    CompiledAdversarialSeed, FormalSeedCompileError, MAX_ADVERSARIAL_SEED_EVENTS,
    compile_adversarial_seed, compile_adversarial_seeds,
};
pub use formal_trace::{
    AbstractDedupMode, AdversarialSeed, ChannelRequirement, ChoiceCandidate,
    DEFAULT_DISK_OP_PAYLOAD_PREFIX_BYTES, DEFAULT_DISK_PAYLOAD_PREFIX_BYTES,
    DEFAULT_NET_FRAME_PAYLOAD_PREFIX_BYTES, DEFAULT_NET_PAYLOAD_PREFIX_BYTES,
    DEFAULT_STREAM_TAP_MAX_DETAIL_BYTES, DEFAULT_STREAM_TAP_MAX_FLOWS,
    DEFAULT_STREAM_TAP_MAX_OOO_SEGMENTS, DEFAULT_STREAM_TAP_MAX_REASSEMBLY_BYTES,
    FORMAL_ORACLE_PROTOCOL_V1, FORMAL_ORACLE_PROTOCOL_V2, FORMAL_ORACLE_SCHEMA_VERSION,
    FULL_DEBUG_PAYLOAD_PREFIX_BYTES, FlowKey, ForkInterest, FormalEventSink,
    FormalOracleLineagePin, FormalSinkSlot, FormalTraceCapabilityError, FormalTraceEvent,
    LengthPrefixConfig, LengthPrefixEndianness, NoopFormalEventSink, OracleEncoding,
    OracleGuidance, OracleHelloCapabilities, OracleProtocolVersion, ParseTraceNameError,
    PassiveStreamTap, StreamTapCheckpoint, StreamTapConfig, StreamTapStats, SuggestedChoice,
    TraceChannel, TraceChannelMask, TraceConfig, TraceProfile, VecFormalEventSink,
    encode_bounded_hex_prefix,
};
pub use guest_tape::{
    CLOSED_WORLD_TAPE_SCHEMA, ClosedWorldRamMerkleDigest, ClosedWorldSignalInput,
    ClosedWorldStepSubmachineEvents, ClosedWorldSubmachinesConfig, ClosedWorldTape,
    ClosedWorldTapeStep, ClosedWorldTraceProjector, DEFAULT_CLOSED_WORLD_RESOLUTION,
    GUEST_TAPE_SCHEMA_VERSION, GuestTape, GuestTapeBlockInit, GuestTapeBlockOp,
    GuestTapeBlockOverlayCommitment, GuestTapeEdgeInit, GuestTapeError, GuestTapeEventRecord,
    GuestTapeExpectedCheckpoint, GuestTapeFailedHostIo, GuestTapeFaultEffect, GuestTapeHeader,
    GuestTapeLinkInit, GuestTapeNinepInit, GuestTapeNinepOp, GuestTapeNodeInit,
    GuestTapeNodeServiceState, GuestTapeNodeServiceStateKind, GuestTapePhysicalStop,
    GuestTapeRecordedControl, GuestTapeRecordedControlNodeTime, GuestTapeRecorder,
    GuestTapeSelectableCatalogPlan, GuestTapeSink, GuestTapeSlot, GuestTapeStateRootConfig,
    GuestTapeStepRecord, GuestTapeTerminalCause, GuestTapeTerminalVerdict, GuestTapeTxFrame,
    NoopGuestTapeSink, VecGuestTapeSink, WORLD_BLOCKS_SUMMARY_DOMAIN,
    canonical_world_scheduler_bytes_for_tape, canonical_world_scheduler_bytes_for_tape_with_blocks,
    encode_lower_hex, encode_world_block_overlay_summary, project_formal_trace_events_for_step,
};
pub use local_backend::{SimBackend, SimBackendState};
pub use model::FAILURE_TRIAGE_REPLAY_EVIDENCE_SCHEMA_VERSION;
pub use model::{
    APPLICATION_TRAFFIC_ORIGINATES_IN_GUEST, AppRandomBranchConfig, AppRandomBranchError,
    AppRandomBranchRun, AppRandomDrawSite, AppRandomSampleBudget, AssertionDef, AssertionId,
    AssertionPhase, AssertionProximityGuidanceSignal, BackendRngEvidence, Checkpoint,
    CheckpointKind, CheckpointMeta, ChoiceTag, CodePoint, Configuration, ContentAddressedBlobRef,
    ContentHash, CoverageGuidanceSignal, CoverageGuidedCorpus, CoverageGuidedCorpusAdmission,
    CoverageGuidedCorpusAdmissionDecision, CoverageGuidedCorpusConfig, CoverageGuidedCorpusEntry,
    CoverageGuidedCorpusEntryOrigin, CoverageGuidedCorpusError, CoverageGuidedCorpusRun,
    CoverageGuidedFuzzConfig, CoverageGuidedFuzzIteration, CoverageGuidedFuzzRun,
    CoverageGuidedFuzzThroughputReport, CoverageGuidedFuzzThroughputTarget,
    CoverageGuidedFuzzingEvidence, CowDeltaKind, CowDeltaRef, CowSharingStats,
    DEFAULT_APP_RANDOM_DRAW_CAP, DEFAULT_COVERAGE_GUIDED_FUZZ_THROUGHPUT_TARGET, DagStore,
    DagStoreError, DagStoreReproductionArtifact, DebugAttachChannelKind, DebugAttachChannelSet,
    DebugAttachReport, DebugAttachRequest, DebugBreakpointClientKind, DebugBreakpointMechanism,
    DebugBreakpointReport, DebugBreakpointRequest, DebugBreakpointTarget,
    DebugCheckpointCadenceReport, DebugCheckpointCadenceRequest, DebugCheckpointStride,
    DebugCliSurfaceContract, DebugCoordinate, DebugDivergenceCoordinate, DebugGdbEndpoint,
    DebugGdbstubChannel, DebugGotoReport, DebugGotoRequest, DebugGuestEdit, DebugGuestEditKind,
    DebugMultiVcpuPolicy, DebugNonCanonicalBranch, DebugNonCanonicalBranchAction,
    DebugNonCanonicalBranchReport, DebugNonCanonicalBranchRequest, DebugNonCanonicalBranchTrigger,
    DebugNonCanonicalForkMarker, DebugNonCanonicalLiveStatus, DebugOperatorControlKind,
    DebugPerNodeGotoReport, DebugPerNodeTimeTravelReport, DebugPerNodeTimeTravelRequest,
    DebugReadMutationBoundaryPolicy, DebugReadOnlyCheckpointFootprint,
    DebugReadOnlyInspectionFootprint, DebugReadOnlyInspectionKind, DebugReadOnlyInspectionReport,
    DebugReadOnlyInspectionRequest, DebugReplayOracleBisectionRequest, DebugRetiredWorldCleanup,
    DebugReverseContinueMatch, DebugReverseContinueReport, DebugReverseContinueRequest,
    DebugReverseLatencyPolicy, DebugReverseStepGrain, DebugReverseStepReport,
    DebugReverseStepRequest, DebugRuntimeRepositionReport, DebugRuntimeRepositionRequest,
    DebugSymbolResolutionPolicy, DebugTargetResolverReport, DebugTargetResolverRequest,
    DebugTargetSelector, Decision, DecisionRngState, DecisionTraceSpan, DeliveryOrderDecision,
    DeviceId, DeviceOverlayDelta, DeviceRngState, EngineError, EventId, EventKey, EventLogOffset,
    EventSequenceKey, EventSequenceState, FailureCausalCone, FailureCluster, FailureClusterFinding,
    FailureClusterMember, FailureClusterReport, FailureClusterReportCausalStep,
    FailureClusterReportDivergence, FailureClusterReportFailure, FailureClusterReportFormat,
    FailureClusterReportReproduction, FailureClusterReportSet, FailureClusteringResult,
    FailureCoverageClass, FailureFindingsLedger, FailureFirstFailingPoint, FailureGuestCrashRecord,
    FailureKind, FailureMinimizationDisposition, FailurePropertyKey,
    FailurePropertyViolationRecord, FailureRecordedEventLog, FailureSignature, FailureSignatureKey,
    FailureSignatureNormalization, FailureSignaturePreservingMinimizationResult,
    FailureSignaturePreservingMinimizationRun, FailureSymmetryCanonicalizer,
    FailureTimeoutBudgetKind, FailureTimeoutRecord, FailureTriageChangedCluster,
    FailureTriageReplayEvidence, FailureTriageResult, FailureTriageResultDiff,
    FailureTriageResultIdentity, FailureTriageSignatureCheckRecord, FailureTriageSignatureMismatch,
    FailureTriageSignatureSelfCheck, FailureTriageSignatureSelfCheckInput,
    FailureTriageStoredArtifact, FamilyParams, FamilySpace, FaultSignalPlan, FindingDiscoveryPath,
    FindingReproductionArtifact, FindingReproductionArtifactError, FramePredicate, FrontierChild,
    FrontierCoveredChild, FrontierReductionPolicy, FrontierReductionReason,
    FrontierReductionReport, GenesisCheckpoint, GuestWorkloadBinary,
    GuestWorkloadConfigTreeDelivery, GuestWorkloadConfigTreeRef, GuestWorkloadLoadPatternFixture,
    GuestWorkloadParameterKey, GuestWorkloadPattern, GuestWorkloadScalarParameter,
    GuestWorkloadSeed, GuestWorkloadSpikeMode, GuestWorkloadTimeSource,
    GuidanceDeterminismLintReport, GuidanceObservation, GuidanceRarityTable, GuidanceScore,
    GuidanceSearchConfig, GuidanceSearchState, GuidanceSignal, GuidanceSignalComposition,
    GuidanceSignalInput, GuidanceSignalKind, GuidanceSignalWeight, Icount,
    InterestingScheduleWindow, InterestingScheduleWindowBasis, IoEventKind, IrqVector,
    LeanWorkloadViolation, LinkDef, LinkId, LinkLossProbability, LocalDagStore,
    MAX_APP_RANDOM_SAMPLES_PER_DRAW, MAX_AUTOMATIC_INTERESTING_WINDOW_DECISIONS,
    MAX_FAILURE_TRIAGE_REPLAY_EVIDENCE_BYTES, MAX_MINIMIZATION_CANDIDATE_WORK_BYTES,
    MAX_MINIMIZATION_CANDIDATES, MIN_LINK_LATENCY, MarkerId, MaterializationPolicy,
    MaterializationTrigger, MaterializedSearchMutation, MaterializedSearchPlan, MaterializedState,
    MemPlace, MemoryCmp, MemoryDagStore, MemoryWidth, MinimizationAttempt, MinimizationConfig,
    MinimizationRun, NetworkLinkPendingFrame, NetworkLinkRuntimeCursor, NodeBlobRef, NodeCounter,
    NodeId, NodeLifecycle, NodeTemplate, NoveltyRarityGuidanceSignal, OverrideDecision,
    PROPERTY_QUANTIFIER_COUNT, PROPERTY_SCHEMA_DOMAIN, PROPERTY_SCHEMA_VERSION,
    PartialOrderIndependenceProof, PartialOrderReductionKey, PartialOrderReductionPolicy,
    PendingFrame, PinnedConfiguration, PinnedScenario, Plan, Predicate, PreemptionBranchConfig,
    PreemptionBranchRun, PreemptionDecision, PreemptionKind, Properties, Property, PropertyKind,
    QuantumDecisionTraceIndex, ReachabilityExpectation, ReachableDisposition, ReadyPoint,
    RegexProgram, ReplayOracleCheck, ReproductionArtifact, ReproductionEventLogArtifact,
    ReproductionEventLogReplay, ReproductionReplay, ResolvedFaultTarget, RngDecision,
    RngDrawAddress, RngStreamId, RngStreamPosition, RuntimeState, SIM_TICKS_PER_INSTRUCTION,
    SIM_TICKS_PER_NS, ScenarioBuilder, ScenarioDef, ScenarioDefForm, ScenarioFamily,
    ScenarioSelectableLimits, ScenarioSelectables, Schedule, ScheduleError, SchedulerNodeId,
    SchedulerState, SchedulingNodeKind, SchedulingPoint, SearchAssertionFinding, SearchBudget,
    SearchDiscoveredFailure, SearchExpansion, SearchFailureOracle, SearchFrontierChoice,
    SearchFrontierChoices, SearchReplayOracleBisectionRequest, SearchReplayOracleSamplingConfig,
    SearchReplayOracleSamplingReport, SearchRetainedLogAssertionEvidence,
    SearchRetainedLogPredicateResolutions, SearchRuntimeFrontier, SearchStrategy, Seed, SeedSpace,
    SeededRngStream, SelectionDecision, SignaturePolicy, SignaturePolicyLevel, SimDuration,
    SimInstant, SimOffset, SimTick, State, StateSpaceSearchEvidence, SymmetryClassId,
    SymmetryReductionClasses, SymmetryReductionKey, TargetSelector, TemporalGraph,
    TemporalGraphFork, TemporalGraphGcReport, TemporalGraphGcRoots, TemporalGraphReferenceCounts,
    TemporalGraphReplayEvidence, TemporalGraphResumeEvidence, TemporalGraphRuntime,
    TemporalGraphSampledSearchRun, TemporalGraphSave, TemporalGraphSaveEvidence,
    TemporalGraphSearch, TemporalGraphSearchRun, TemporalGraphStoreError, TemporalGraphStoreKeys,
    TimeConversionError, TimerId, TimerRegistry, TimerState, TopologyShape, TopologySizeRange,
    UnifiedGraphOperationEvidence, UnifiedGraphOperationKind, UnifiedGraphOperationReport, VcpuId,
    VirtualInstant, VirtualTime, VmArchitecture, VmSnapshotRef,
    WORKLOAD_CONFIG_TREE_DETERMINISTIC_QIDS, WORKLOAD_CONFIG_TREE_SCENARIO_PARAMETER,
    WORKLOAD_CONFIG_TREE_SORTED_ENUMERATION, WORKLOAD_CONFIG_TREES_ARE_READ_ONLY,
    WORKLOAD_ENGINE_ROLE, WORKLOAD_HOST_WALL_CLOCK_LOAD_SHAPES_ALLOWED,
    WORKLOAD_LOAD_PATTERN_BLACK_BOX_CONFIG_SUFFICES, WORKLOAD_LOAD_PATTERN_REQUIRES_WHITE_BOX,
    WORKLOAD_LOAD_PATTERN_SCENARIO_PARAMETER, WORKLOAD_PARAMETER_HOST_RUNTIME_POKES_ALLOWED,
    WORKLOAD_PARAMETERS_ARE_SCENARIO_CONFIG, WORKLOAD_SCENARIO_PARAMETER,
    WORKLOAD_SEED_BLACK_BOX_CONFIG_SUFFICES, WORKLOAD_SEED_REQUIRES_WHITE_BOX,
    WORKLOAD_SEED_SCENARIO_PARAMETER, WORKLOAD_SPIKE_MODE_SCENARIO_PARAMETER,
    WORKLOAD_TIME_SOURCE_SCENARIO_PARAMETER, WORKLOAD_TIME_VARIATION_REQUIRES_VIRTUAL_TIME,
    WhiteBoxPolicy, WorkloadEngineRole, World, WorldBlockLatency, WorldDeviceKind,
    WorldIoCoreConfig, WorldIoNode, WorldIoNodeKind, WorldLookaheadEdge, WorldNinePLatency,
    WorldNode, WorldNodeDef, WorldStaticTopology, WorldVmNodes, WorldWorkloadConfigTree,
    app_random_branch_decisions, bake, instantiate, lint_guidance_determinism_source,
    materialize_search_plans, order_drop_candidates_by_causal_relevance, preemption_branch_choices,
    reduce, try_step, validate_preemption_branch_schedule,
};
pub use node_contract::{
    BarrierState, NodeCapabilities, NodeCheckpoint, NodeContractError, NodeStepOutcome,
    SimulationNode, WorldActivationBarrier, WorldActivationFailure, WorldActivationReceipt,
    WorldTimingSummary,
};
pub use node_time::NodeTimeMapping;
#[cfg(feature = "test-double")]
pub use scheduler::SchedulerRunCeilingHandoffError;
pub use scheduler::format_resolved_fault_target;
/// Shared-memory ABI version used by Crucible backends and artifacts.
pub const SHMEM_ABI_VERSION: u32 = include!("../../crucible-qemu-shmem/src/abi_version.in");
pub use scheduler::{
    AssertionRunVerdict, AssertionVerdictFailure, BackendDeviceGroupObservation,
    BackendDeviceGroupOwner, BackendFixedInputResult, BackendFixedInputState,
    BackendNetworkAdmission, BackendNetworkOutputInterceptor, BackendNetworkSettlement,
    BackendQuantumLoop, BackendRunCapBoundary, BackendRunDispatchBoundary, BackendRunInputBoundary,
    BackendRunResult, CheckpointTerminalCause, ComposedRunVerdict, ComposedRunVerdictFailure,
    ConcurrentBackendRun, ConcurrentBackendRunOutcome, ConcurrentBackendRunResult,
    ConcurrentQuantumLoop, ConcurrentSimulationBackend, ConservativeAdvanceAuthorization,
    ControlOperation, ControlOperationKind, DeviceGroupSelectionPublication, EventAttributeValue,
    EventDiagnosticPayload, EventLevel, EventLog, EventLogAssertionProximityProjection,
    EventLogAssertionProximityProjectionEntry, EventLogCausalDivergencePoint,
    EventLogCausalProjection, EventLogCausalProjectionEntry, EventLogCoverageFeedback,
    EventLogCoverageFeedbackConsumer, EventLogCoverageObservation, EventLogCoverageProjection,
    EventLogCoverageProjectionEntry, EventLogDeterminismComparison, EventLogDeterminismMismatch,
    EventLogTickStamp, EventLogTime, EventPayload, EventSource, ExactLocalEvent,
    FailedCapNegotiation, FailedDispatchResolution, FailedInputResolution, HeldHostStopKind,
    HeldHostStopWitness, IoCompletion, LiveNetworkPreselection, LiveStoragePreselection,
    MAX_SINGLE_SCHEDULER_CHECKPOINT_BYTES, NetworkDroppedFrameEvidence,
    NetworkInFlightDropEvidence, NetworkLookahead, NetworkMessageDrop, NodeTimelineProjection,
    NoopBackendNetworkOutputInterceptor, PreparedDeviceGroupSelection, PreparedHostFixedInput,
    PreparedRunAdmission, PreparedRunInputInventory, QuantumLoop, QuantumOutcome, QuantumRequest,
    QuantumTerminalVerdict, SCHEDULER_CONTROL_RESPONSE_BOUND_QUANTA, ScheduledEvent,
    ScheduledEventKey, ScheduledEventPayload, ScheduledEventResolveClass, SchedulerActor,
    SchedulerActorError, SchedulerActorHandle, SchedulerActorReply, SchedulerActorStateSnapshot,
    SchedulerConcurrentQuantumOutcome, SchedulerConcurrentRunCandidate, SchedulerConcurrentRunSet,
    SchedulerControlApplication, SchedulerEffectiveClock, SchedulerEffectiveClockSource,
    SchedulerError, SchedulerEvaluationBoundaryKind, SchedulerEventLogAppend,
    SchedulerEventLogClass, SchedulerEventLogEntry, SchedulerEventLogPayload, SchedulerHorizon,
    SchedulerHorizonLimit, SchedulerHorizonSource, SchedulerLivenessError, SchedulerLivenessReport,
    SchedulerLivenessScenario, SchedulerLookaheadEdge, SchedulerLookaheadEdgeEndpoint,
    SchedulerLookaheadGraph, SchedulerNetworkCheckpoint, SchedulerNetworkCheckpointCodecError,
    SchedulerNetworkLinkCheckpoint, SchedulerNodeActivity, SchedulerNodeCheckpoint,
    SchedulerNodeVcpuIdleSnapshot, SchedulerOperationalFailureClass,
    SchedulerPreemptionApplication, SchedulerQuiescence, SchedulerQuiescenceBlocker,
    SchedulerRendezvous, SchedulerRendezvousNode, SchedulerRendezvousPurpose,
    SchedulerRendezvousRecord, SchedulerRunCeilingPublication, SchedulerRunSubdivisionPolicy,
    SchedulerRunSubdivisionRecord, SchedulerRunSubdivisionSlice, SchedulerScenarioNode,
    SchedulerSendAuthorization, SchedulerSendAuthorizer, SchedulerTerminal,
    SchedulerTopologyChange, SchedulerTopologyChangeApplication, SchedulerTopologyChangeEffect,
    SchedulerTopologyChangeTrigger, SchedulerTopologyLookaheadUpdate, SchedulerVcpuIdleState,
    SchedulerWorldInstantiationError, SharedTimeline, SharedTimelineKey, SingleScheduler,
    SingleSchedulerCheckpoint, SingleSchedulerCheckpointError, TriggerActionApplication,
    TriggerActionState, TriggerDiagnosticRecord, TriggerLabelRecord, TriggerVerdict,
    UnresolvedCrossNodeDependency, WorldNetworkLinkRuntime,
    assertion_proximity_fingerprint_from_event_log, authorize_conservative_advance,
    check_scheduler_liveness, compare_event_log_determinism, coverage_fingerprint_from_event_log,
    event_log_assertion_proximity_projection, event_log_causal_projection,
    event_log_coverage_projection, exact_local_event_from_io_completion,
    exact_local_event_from_scheduled_event, exact_local_event_from_timer_deadline_ns,
    horizon_from_exact_local_event, horizon_from_network_lookahead,
    is_live_world_network_selection, lookahead_for_node, network_horizon_from_lookahead,
    next_exact_local_event, next_scheduled_event_key, ordered_scheduled_events,
    ordered_timeline_keys, rendezvous_cap_for, resolve_due_scheduled_events,
    scheduled_event_delivery_time, scheduled_event_resolve_class, scheduler_rr_run_subdivision,
    unresolved_cross_node_dependencies,
};
#[cfg(feature = "test-double")]
pub use sim_backend::{
    SimDeliveredFrame, SimDouble, SimDoubleConfig, SimDoubleControlEvent, SimDoubleError,
    SimDoubleHostScheduleEvent, SimInstructionScript, SimInstructionStep, SimOutboundFrame,
    sim_double_host_schedule_canonical_bytes,
};
pub use tracing_bridge::{TracingBridge, TracingBridgeConfig};
pub use trigger::{
    Action, AssertionQuantifierKind, AssertionViolationArtifactReplay,
    AssertionViolationBisectionRequest, AssertionViolationDivergence,
    AssertionViolationReplayError, AssertionViolationReplayReport, BLACK_BOX_OBSERVATION_CONTRACTS,
    BLACK_BOX_OBSERVATION_KIND_COUNT, BLACK_BOX_OBSERVATION_KINDS, BasicBlockCoverageConfig,
    BasicBlockCoverageConsumer, BasicBlockCoverageError, BasicBlockCoverageMode,
    BasicBlockCoverageRegistrationPlan, BlackBoxHostOracle, BlackBoxObservationContract,
    BlackBoxObservationKind, BlackBoxObservationSource, CRASH_CLASS_KERNEL_BUG,
    CRASH_CLASS_KERNEL_OOPS, CRASH_CLASS_KERNEL_PANIC, CRASH_CLASS_KERNEL_SOFTLOCKUP,
    CRASH_CLASS_OOM_KILL, CRASH_CLASS_RUNTIME_ASAN, CRASH_CLASS_RUNTIME_C_ASSERT,
    CRASH_CLASS_RUNTIME_GO_FATAL, CRASH_CLASS_RUNTIME_RUST_PANIC, CRASH_CLASS_RUNTIME_UBSAN,
    CRASH_CLASS_SIGNAL_SIGSEGV, Condition, ConditionEvaluation, ConditionEvaluationError,
    ConditionEvaluationPass, ConditionEvaluator, ConditionEventLogPrefix, ConditionLeaf,
    ConditionLeafOracle, ConsoleCrashDetection, ConsoleCrashMatcher, ConsumedBasicBlockCoverage,
    DEFAULT_BASIC_BLOCK_COVERAGE_MAP_ENTRIES, Event, EventEvaluationKind, EventEvaluationPoint,
    EventFiring, EventFirings, EventGraph, EventGraphBuilder, EventGraphError,
    EventGraphEventBuilder, EventGraphState, ExternalFormalTraceExport,
    ExternalFormalTraceExporter, FirePolicy, GuestAssertionDetail, GuestAssertionKind,
    GuestAssertionMarker, GuestMeasurementEvent, GuestMeasurementRational, GuestMeasurementValue,
    GuestSemanticMarkerDetail, HANG_CLASS_IDLE_DEADLOCK, HANG_CLASS_LIVELOCK_SPIN,
    HostAssertionCheckpointError, HostAssertionEvaluator, HostAssertionEvaluatorCheckpoint,
    HostAssertionHarnessLint, HostAssertionHarnessLintError, HostAssertionHarnessLintViolation,
    HostAssertionLifecycle, HostAssertionOracle, HostAssertionOutcome, HostAssertionOutcomeKind,
    HostAssertionPredicate, HostAssertionProximity, HostAssertionReport, HostAssertionViolation,
    KernelConsoleCrashDetector, KernelConsoleCrashDetectorConfig, LintedHostAssertionOracle,
    LogLevel, LoweredPlanEventGraph, MAX_POST_BOOT_READINESS_ALL_OF_CHILDREN,
    MAX_POST_BOOT_READINESS_MATCH_COUNT, MAX_POST_BOOT_READINESS_NESTING_DEPTH,
    MAX_POST_BOOT_READINESS_PATTERN_BYTES, MAX_POST_BOOT_READINESS_TOTAL_NODES,
    NodeModuleLoadBases, ObservableEvent, ObservableEventPayload, ObservedOrderingFact,
    ObservedState, OfflineAssertionCheckError, OfflineAssertionChecker, PostBootReadinessEvaluator,
    PostBootReadinessTrigger, PostBootReadinessTriggerError, PropertyLifecycleState,
    ReadinessTransportProto, ReadyPointResolution, ReadyPointResolutionError,
    ReadyPointResolutionKind, RecordedAssertionLog, ResolvedCodePoint, ResolvedMemPlace,
    ResolvedScenarioSymbols, SearchScheduleNamedPredicateKey, SearchScheduleNamedPredicateTruths,
    TcgExecBasicBlock, VirtualTimeHangDetection, VirtualTimeHangDetector,
    VirtualTimeHangDetectorConfig, basic_block_coverage_map_index,
    check_assertion_violation_reproduction, check_assertion_violation_reproduction_with_oracles,
    lint_host_assertion_harness_source, observable_event_from_whitebox_marker_payload,
    resolve_condition_symbols, resolve_ready_point, resolve_scenario_symbols,
};

#[cfg(any(debug_assertions, feature = "test-support"))]
#[doc(hidden)]
pub mod test_support {
    //! Debug-build helpers for integration tests.

    use crate::{
        ConditionEvaluationError, ConditionEventLogPrefix, ContentHash, EventPayload,
        HostAssertionPredicate, Icount, LintedHostAssertionOracle, NodeId, ObservableEvent,
        SchedulerEvaluationBoundaryKind, SchedulerEventLogClass, SchedulerEventLogEntry,
        SchedulerEventLogPayload, VirtualTime,
    };

    /// Wraps a host assertion predicate for tests that inspect evaluator behavior.
    ///
    /// This helper is debug-only and intentionally bypasses production harness
    /// linting so integration tests can record evaluator call order.
    #[must_use]
    pub fn unchecked_host_assertion_oracle_for_test<O>(oracle: O) -> LintedHostAssertionOracle<O>
    where
        O: HostAssertionPredicate,
    {
        crate::trigger::unchecked_host_assertion_oracle_for_test(oracle)
    }

    /// Builds a scheduler observable event-log entry for integration tests.
    #[must_use]
    pub fn condition_observation_entry_for_test(
        sequence: u64,
        event: &ObservableEvent,
    ) -> SchedulerEventLogEntry {
        SchedulerEventLogEntry::observable(sequence, event.at(), event.payload().clone())
    }

    /// Builds a scheduler evaluation-boundary entry for integration tests.
    #[must_use]
    pub fn condition_boundary_entry_for_test(
        sequence: u64,
        at: VirtualTime,
        kind: SchedulerEvaluationBoundaryKind,
    ) -> SchedulerEventLogEntry {
        SchedulerEventLogEntry::evaluation_boundary(sequence, at, kind)
    }

    /// Builds a scheduler event-log entry carrying a typed payload for integration tests.
    #[must_use]
    pub fn condition_payload_entry_for_test(
        sequence: u64,
        at: VirtualTime,
        payload: SchedulerEventLogPayload,
    ) -> SchedulerEventLogEntry {
        SchedulerEventLogEntry::with_payload_for_test(sequence, at, payload)
    }

    /// Builds a scheduler event-log entry with a caller-supplied open payload for tests.
    #[must_use]
    pub fn condition_open_payload_entry_for_test(
        sequence: u64,
        at: VirtualTime,
        class: SchedulerEventLogClass,
        event_payload: EventPayload,
        payload: SchedulerEventLogPayload,
    ) -> SchedulerEventLogEntry {
        SchedulerEventLogEntry::with_open_payload_for_test(
            sequence,
            at,
            class,
            event_payload,
            payload,
        )
    }

    /// Returns a test entry with an intentionally replaced content hash.
    #[must_use]
    pub fn condition_entry_with_content_hash_for_test(
        entry: SchedulerEventLogEntry,
        content_hash: ContentHash,
    ) -> SchedulerEventLogEntry {
        entry.with_content_hash_for_test(content_hash)
    }

    /// Builds one synthetic typed scheduler selection for graph-search tests.
    ///
    /// The label derives every semantic identity, so identical labels produce
    /// identical decisions and distinct labels produce distinct opportunities.
    ///
    /// # Errors
    ///
    /// Returns [`crate::EngineError`] if the typed campaign choice cannot be
    /// constructed under the current protocol.
    pub fn typed_search_decision_for_test(
        label: &str,
    ) -> Result<crate::Decision, crate::EngineError> {
        let choice_error = |error: crucible_campaign::CampaignCodecError| {
            crate::EngineError::ScenarioSerialization {
                reason: format!("test search choice protocol rejected `{label}`: {error}"),
            }
        };
        let identity =
            ContentHash::from_canonical_material("crucible.test.typed-search-choice.v1", label);
        let domain = crucible_campaign::ChoiceDomain::Boolean(
            crucible_campaign::BooleanDomain::new(1).map_err(choice_error)?,
        );
        let declaration = crucible_campaign::SelectableDeclaration::new(
            "test-search-choice",
            crucible_campaign::ChoiceSource::Scheduler {
                producer: String::from("crucible.test.typed-search-choice.v1"),
            },
            domain.clone(),
            crucible_campaign::ChoiceValue::Boolean(false),
            crucible_campaign::ChoiceClassContext::new(std::collections::BTreeSet::new())
                .map_err(choice_error)?,
            std::collections::BTreeSet::new(),
            false,
        )
        .map_err(choice_error)?;
        let campaign_identity = crucible_campaign::CampaignHash::from_bytes(identity.bytes);
        let opportunity = crucible_campaign::ChoiceOpportunity::new(
            crucible_campaign::ScenarioDefId::from_hash(campaign_identity),
            &declaration,
            &domain,
            crucible_campaign::ChoiceCoordinate {
                scheduler: campaign_identity,
                producer: campaign_identity,
            },
            format!("choice-{}", identity.to_hex()),
            None,
        )
        .map_err(choice_error)?;
        let branch_point = opportunity.branch_point_id(
            crucible_campaign::ConfigurationId::from_hash(campaign_identity),
        );
        let selection = crucible_campaign::Selection::new_campaign_branch(
            &opportunity,
            &domain,
            crucible_campaign::ChoiceValue::Boolean(true),
            branch_point,
        )
        .map_err(choice_error)?;

        Ok(crate::Decision::Selection(crate::SelectionDecision::new(
            &selection,
        )))
    }

    /// Adds an observed raw retirement to an entry while preserving its exact tick.
    #[must_use]
    pub fn condition_entry_with_retirement_witness_for_test(
        entry: SchedulerEventLogEntry,
        node: Option<NodeId>,
        icount: Icount,
    ) -> SchedulerEventLogEntry {
        let mut time = entry.time().clone();
        time.stamp = crate::scheduler::EventLogTickStamp {
            node,
            tick: crate::SimInstant {
                ticks: time.virtual_time.ticks,
            },
            retired: Some(icount),
        };
        entry.with_time_for_test(time)
    }

    /// Builds a checked condition prefix from scheduler entries for integration tests.
    ///
    /// # Errors
    ///
    /// Returns [`ConditionEvaluationError`] when the supplied entries do not form
    /// a checked scheduler prefix.
    pub fn condition_prefix_from_scheduler_entries_for_test(
        entries: Vec<SchedulerEventLogEntry>,
    ) -> Result<ConditionEventLogPrefix, ConditionEvaluationError> {
        ConditionEventLogPrefix::from_scheduler_event_log_entries(entries)
    }

    /// Builds a checked quantum-boundary condition prefix for integration tests.
    ///
    /// # Panics
    ///
    /// Panics when the synthetic scheduler boundary entry does not form a valid
    /// prefix.
    #[must_use]
    pub fn condition_prefix_at_quantum_boundary_for_test(ticks: u64) -> ConditionEventLogPrefix {
        let at = VirtualTime { ticks };
        match ConditionEventLogPrefix::from_scheduler_event_log_entries(vec![
            condition_boundary_entry_for_test(0, at, SchedulerEvaluationBoundaryKind::Quantum),
        ]) {
            Ok(prefix) => prefix,
            Err(error) => {
                panic!("test scheduler boundary entry should form a checked prefix: {error}")
            }
        }
    }

    /// Builds a checked condition prefix from observable events for integration tests.
    ///
    /// # Errors
    ///
    /// Returns [`ConditionEvaluationError`] when the generated entries do not
    /// form a checked scheduler prefix.
    pub fn condition_prefix_from_observable_events_for_test(
        ticks: u64,
        events: Vec<ObservableEvent>,
    ) -> Result<ConditionEventLogPrefix, ConditionEvaluationError> {
        let mut indexed_events = events.iter().enumerate().collect::<Vec<_>>();
        indexed_events.sort_by_key(|(index, event)| (event.at().ticks, *index));
        let mut entries = indexed_events
            .iter()
            .enumerate()
            .map(|(sequence, (_, event))| {
                condition_observation_entry_for_test(
                    u64::try_from(sequence).unwrap_or(u64::MAX),
                    event,
                )
            })
            .collect::<Vec<_>>();
        entries.push(condition_boundary_entry_for_test(
            u64::try_from(entries.len()).unwrap_or(u64::MAX),
            VirtualTime { ticks },
            SchedulerEvaluationBoundaryKind::Quantum,
        ));
        ConditionEventLogPrefix::from_scheduler_event_log_entries(entries)
    }

    /// Builds a scheduler event-log entry with explicit time, source, level, class, and payload.
    #[must_use]
    pub fn scheduler_event_log_entry_with_material_for_test(
        sequence: u64,
        at: crate::EventLogTime,
        source: crate::EventSource,
        level: crate::EventLevel,
        class: SchedulerEventLogClass,
        event_payload: EventPayload,
        payload: SchedulerEventLogPayload,
    ) -> SchedulerEventLogEntry {
        crate::scheduler::scheduler_event_log_entry_with_material(
            sequence,
            at,
            source,
            level,
            class,
            event_payload,
            payload,
        )
    }

    /// Returns the canonical empty `EventLogOffset` rolling prefix hash.
    #[must_use]
    pub fn scheduler_event_log_empty_prefix_for_test() -> ContentHash {
        crate::scheduler::scheduler_event_log_empty_prefix()
    }

    /// Computes the rolling `EventLogOffset` prefix hash after applying `offset`.
    #[must_use]
    pub fn scheduler_event_log_prefix_for_resume_for_test(
        offset: crate::EventLogOffset,
    ) -> ContentHash {
        crate::scheduler::scheduler_event_log_prefix_for_resume(offset)
    }

    /// Decodes a `CRUCIBLE-ELOGSEG` v6 binary segment through the real Rust codec.
    ///
    /// # Errors
    ///
    /// Returns a canonical decode-error tag string when the segment fails
    /// validation (invalid magic, unsupported version, unknown event kind,
    /// class/catalog mismatch, truncation, or trailing bytes).
    pub fn decode_scheduler_event_log_segment_for_test(
        bytes: &[u8],
    ) -> Result<
        (
            ContentHash,
            Vec<(u64, String, SchedulerEventLogClass, ContentHash)>,
        ),
        String,
    > {
        crate::scheduler::decode_scheduler_event_log_segment_summary_for_test(bytes)
    }

    /// Computes proximity distance to satisfaction for `condition` using the real Rust evaluator.
    pub fn condition_distance_to_satisfaction_for_test<O>(
        pass: &mut crate::ConditionEvaluationPass<O>,
        condition: &crate::Condition,
    ) -> u128
    where
        O: crate::ConditionLeafOracle,
    {
        pass.distance_to_satisfaction(condition)
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
