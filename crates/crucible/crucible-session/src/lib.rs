//! `crucible-session` owns the live session actor.
//!
//! This L4 crate will drive one live runtime state, accept control requests at quantum boundaries, and expose the session control semantics. It contains no raw QEMU or shared-memory access.
//!
//! Module map: the crate root owns [`SessionDriver`], [`Engine`], and [`SessionActor`]; [`validation`] owns replay and validation DAG adapters.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

/// Engine vocabulary exposed through the session boundary for control-plane clients.
///
/// This includes the typed effect and event evidence consumed by campaign
/// inspection, so clients do not need a direct engine dependency.
pub mod engine {
    pub use crucible_engine::model::{
        Aggregation, BoundarySelector, CohortPolicy, EffectSpecification, FaultCoordinate,
        FaultDirection, FaultOperation, FaultReplayMode, FaultResourceLimits,
        MeasurementDefinition, MeasurementDefinitions, MeasurementId, MeasurementInstanceKey,
        MetricDefinition, MetricId, MetricSource, MetricValueType, ModeledMeasurementTimeout,
        NetworkEffectSpecification, ResolvedEffectTrace, SignalCoordinate, SignalId,
        SignalNodeKind, SignalSourceSpecification, UnitId, WorldFaultDomain, WorldFaultTargetRef,
        WorldFaultTopology, WorldNetworkInterface, WorldNetworkPath, WorldNetworkPathHop,
        WorldNetworkSegment, WorldNetworkSegmentKind, WorldNetworkTechnology, reduce,
    };
    pub use crucible_engine::{
        AbstractDedupMode, Action, AdversarialSeed, AssertionDef, AssertionId, AssertionPhase,
        AssertionQuantifierKind, BlackBoxHostOracle, CRASH_RESTART_SCENARIO_NAME,
        ChannelRequirement, Checkpoint, CheckpointKind, CheckpointTerminalCause, ChoiceCandidate,
        ChoiceTag, CodePoint, ConditionEventLogPrefix, Configuration, ContentAddressedBlobRef,
        ContentHash, CoverageGuidedCorpusConfig, CoverageGuidedCorpusRun, CoverageGuidedFuzzConfig,
        CoverageGuidedFuzzRun, DagStore, DagStoreError, DebugCheckpointStride,
        DebugCliSurfaceContract, DebugCoordinate, DebugGdbEndpoint, DebugReverseStepGrain,
        Decision, DecisionTraceSpan, DeliveryOrderDecision, EngineError, EventAttributeValue,
        EventDiagnosticPayload, EventGraph, EventId, EventKey, EventLevel, EventLog,
        EventLogCoverageFeedback, EventLogCoverageObservation, EventLogOffset, EventLogTickStamp,
        EventLogTime, EventPayload, EventSource, ExampleCorpusError, ExampleScenarioVerifyReport,
        ExecutionFingerprint, FAILURE_TRIAGE_REPLAY_EVIDENCE_SCHEMA_VERSION,
        FAULT_CAMPAIGN_FAMILY_NAME, FailureCluster, FailureClusterFinding, FailureClusterReport,
        FailureClusterReportFailure, FailureClusterReportFormat, FailureClusterReportSet,
        FailureClusteringResult, FailureFindingsLedger, FailureGuestCrashRecord, FailureKind,
        FailureMinimizationDisposition, FailurePropertyViolationRecord, FailureRecordedEventLog,
        FailureSignature, FailureSignatureNormalization,
        FailureSignaturePreservingMinimizationResult, FailureSignaturePreservingMinimizationRun,
        FailureTimeoutBudgetKind, FailureTimeoutRecord, FailureTriageReplayEvidence,
        FailureTriageResult, FailureTriageSignatureSelfCheck, FailureTriageSignatureSelfCheckInput,
        FailureTriageStoredArtifact, FamilySpace, FaultSignalPlan, FindingDiscoveryPath,
        FindingReproductionArtifact, FingerprintSample, ForkInterest, FormalEventSink,
        FormalOracleLineagePin, FormalSinkSlot, FormalTraceCapabilityError, FormalTraceEvent,
        FramePredicate, GenesisCheckpoint, GuestMeasurementEvent, GuestMeasurementValue,
        GuestSemanticMarkerDetail, HAPPY_PATH_SCENARIO_NAME, HostAssertionEvaluator,
        HostAssertionOutcomeKind, HostAssertionViolation, Icount, IrqVector, LeanWorkloadViolation,
        LinkDef, LinkLossProbability, LocalDagStore, LogLevel, MarkerId, MaterializationPolicy,
        MaterializationTrigger, MaterializedSearchMutation, MaterializedSearchPlan,
        MaterializedState, MemPlace, MemoryCmp, MemoryDagStore, MemoryWidth, MinimizationConfig,
        MinimizationRun, NetworkFaultSelectable, NetworkLinkDirection, NodeId, NodeTemplate,
        ObservableEvent, ObservableEventPayload, OfflineAssertionChecker, OracleEncoding,
        OracleGuidance, OracleHelloCapabilities, OracleProtocolVersion, OverrideDecision,
        PARTITION_RECOVERY_SCENARIO_NAME, Plan, Predicate, PreemptionDecision, PreemptionKind,
        Properties, Property, QuantumDecisionTraceIndex, QuantumLoop, QuantumOutcome,
        QuantumRequest, ReadyPoint, RecordedAssertionLog, ReplayOracleCheck, ReproductionArtifact,
        ResolvedCodePoint, ResolvedFaultTarget, ResolvedMemPlace, RngDecision, RngDrawAddress,
        RngStreamId, SHMEM_ABI_VERSION, SIM_TICKS_PER_NS, ScenarioDef, ScenarioDefForm,
        ScenarioFamily, ScenarioSelectableLimits, ScenarioSelectables, Schedule, SchedulerError,
        SchedulerEvaluationBoundaryKind, SchedulerEventLogClass, SchedulerEventLogEntry,
        SchedulerEventLogPayload, SchedulerNodeId, SchedulerQuiescence, SchedulingNodeKind,
        SchedulingPoint, SearchAssertionFinding, SearchBudget, SearchDiscoveredFailure,
        SearchExpansion, SearchFailureOracle, SearchFrontierChoices,
        SearchReplayOracleSamplingConfig, SearchReplayOracleSamplingReport,
        SearchRetainedLogAssertionEvidence, SearchRuntimeFrontier, SearchScheduleNamedPredicateKey,
        SearchScheduleNamedPredicateTruths, SearchStrategy, Seed, SeedSpace, SelectionDecision,
        SignaturePolicy, SignaturePolicyLevel, SimBackend, SimDuration, SimulationBackend,
        SuggestedChoice, TemporalGraph, TemporalGraphReplayEvidence, TemporalGraphSampledSearchRun,
        TemporalGraphSearchRun, TemporalGraphStoreError, TimerId, TopologyShape, TopologySizeRange,
        TraceChannel, TraceChannelMask, TraceConfig, TraceProfile, UnifiedGraphOperationEvidence,
        UnifiedGraphOperationKind, UnifiedGraphOperationReport, VcpuId, VecFormalEventSink,
        VirtualInstant, VirtualTime, VmArchitecture, WhiteBoxPolicy, World, WorldBlockLatency,
        WorldIoCoreConfig, WorldIoNode, WorldIoNodeKind, WorldNinePLatency, WorldNode,
        WorldNodeDef, bake, built_in_example_corpus, crash_restart_scenario, fault_campaign_family,
        happy_path_scenario, is_live_world_network_selection, materialize_search_plans,
        order_drop_candidates_by_causal_relevance, partition_recovery_scenario,
        run_fault_campaign_example, try_step, verify_example_scenario_runs,
    };
}

/// External `crucible.formal-oracle.v1` sidecar client, hook trait, and trace buffer.
pub mod formal_oracle;
/// Session-owned replay and validation DAG adapters.
pub mod validation;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crucible_engine::{
    Action, BackendError, Checkpoint, CodePoint, Condition, ConditionEvaluationError,
    ConditionEvaluationPass, ConditionEventLogPrefix, ConditionLeaf, ConditionLeafOracle,
    Configuration, ContentHash, ControlOperation, ControlOperationKind, DebugAttachReport,
    DebugAttachRequest, DebugCoordinate, DebugGdbEndpoint, DebugGotoReport, DebugGotoRequest,
    DebugNonCanonicalBranchAction, DebugNonCanonicalBranchReport, DebugNonCanonicalBranchRequest,
    DebugReverseContinueReport, DebugReverseContinueRequest, DebugReverseStepGrain,
    DebugReverseStepReport, DebugReverseStepRequest, DebugRuntimeRepositionRequest, Decision,
    EngineError, FingerprintSample, GdbListen, MemPlace, NodeId, ObservableEventPayload,
    QuantumLoop, QuantumOutcome, QuantumRequest, QuantumTerminalVerdict, ResolvedCodePoint,
    ResolvedMemPlace, RuntimeState, Schedule, ScheduledEventPayload, SchedulerError,
    SchedulerEvaluationBoundaryKind, SchedulerEventLogClass, SchedulerEventLogEntry,
    SchedulerEventLogPayload, SchedulerQuiescence, SimDuration, TemporalGraph, VirtualTime,
    WhiteBoxPolicy, World,
};
use crucible_qemu_protocol::guest_introspection::{
    GUEST_INTROSPECTION_FEATURE_CHANNEL_ID, GuestIntrospectionFailureCode,
    GuestIntrospectionFeatures, GuestIntrospectionMessage, GuestIntrospectionRecord,
};
use thiserror::Error;
use tokio::sync::broadcast;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TryRecvError;
use tokio::sync::oneshot;

#[path = "session/actor.rs"]
mod session_actor;
#[path = "session/breakpoint_metadata.rs"]
mod session_breakpoint_metadata;
#[path = "session/commands.rs"]
mod session_commands;
#[path = "session/core.rs"]
mod session_core;
#[path = "session/debug_coordinator.rs"]
mod session_debug_coordinator;
#[path = "session/engine.rs"]
mod session_engine;
#[path = "session/exploration.rs"]
mod session_exploration;
#[path = "session/exploration/support.rs"]
mod session_exploration_support;
#[path = "session/streams.rs"]
mod session_streams;

pub use formal_oracle::*;
pub use session_actor::*;
pub use session_breakpoint_metadata::*;
pub use session_commands::*;
pub use session_core::*;
pub use session_debug_coordinator::*;
pub use session_engine::*;
pub use session_exploration::*;
use session_exploration_support::*;
pub use session_streams::*;

#[cfg(test)]
// crucible-lint: allow panic-shortcut -- test assertions use panic shortcuts for fixture setup and failure localization.
#[allow(clippy::expect_used)]
mod tests;
