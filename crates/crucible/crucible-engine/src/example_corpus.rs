//! Built-in worked-example scenario corpus.
//!
//! This module owns the shipped example artifacts that double as
//! determinism fixtures. Each fixture is a regular content-addressed
//! [`ScenarioDefForm`] plus a deterministic
//! double-backed run script that proves the scenario can pass and reproduce.
//! Guest-controlled application verdicts use structured guest assertions;
//! host-owned lifecycle, fault, timer, and quiescence facts remain host-side.

use std::error::Error;
use std::fmt;

use crucible_qemu_protocol::{
    WhiteboxAssertionMarkerBody, WhiteboxAssertionMarkerFlavor, WhiteboxDoorbellFrame,
    WhiteboxMarkerDetail, WhiteboxMarkerPayload, decode_whitebox_marker_payload,
    encode_whitebox_marker_frame,
};

use crate::model::{
    AssertionDef, AssertionId, AssertionPhase, Checkpoint, CheckpointKind, ChoiceTag, CodePoint,
    Configuration, ContentAddressedBlobRef, ContentHash, CoverageGuidedFuzzConfig,
    CoverageGuidedFuzzIteration, CoverageGuidedFuzzRun, CoverageGuidedFuzzingEvidence, Decision,
    EngineError, EventId, FamilySpace, FindingDiscoveryPath, FindingReproductionArtifact,
    GenesisCheckpoint, GuestWorkloadBinary, GuestWorkloadParameterKey,
    GuestWorkloadScalarParameter, Icount, IoEventKind, LinkLossProbability, MarkerId,
    MemoryDagStore, NodeCounter, NodeId, NodeLifecycle, NodeTemplate, OverrideDecision, Plan,
    Predicate, Properties, Property, ReadyPoint, RegexProgram, ReproductionArtifact,
    ScenarioDefForm, ScenarioFamily, Schedule, SchedulerNodeId, SchedulingNodeKind,
    SchedulingPoint, Seed, SimDuration, SimInstant, TemporalGraph, TemporalGraphFork,
    TemporalGraphResumeEvidence, TemporalGraphRuntime, TemporalGraphSave,
    TemporalGraphSaveEvidence, TemporalGraphStoreError, TimerId, TopologyShape, TopologySizeRange,
    UnifiedGraphOperationEvidence, UnifiedGraphOperationReport, VirtualTime, VmArchitecture,
    WhiteBoxPolicy, World, WorldNode, bake, try_step,
};
use crate::scheduler::{
    EventLog, EventLogCoverageFeedback, EventLogCoverageFeedbackConsumer, ExactLocalEvent,
    NetworkLookahead, SchedulerError, SchedulerEvaluationBoundaryKind, SchedulerLivenessScenario,
    SchedulerLookaheadEdge, SchedulerNodeActivity, SchedulerScenarioNode,
    SchedulerTopologyChangeApplication, SingleScheduler, TriggerActionApplication,
};
use crate::trigger::{
    Action, AssertionViolationArtifactReplay, AssertionViolationReplayError,
    AssertionViolationReplayReport, BlackBoxHostOracle, ConditionEvaluationPass, ConditionLeaf,
    ConditionLeafOracle, EventFirings, EventGraph, EventGraphState, GuestAssertionDetail,
    GuestAssertionKind, GuestAssertionMarker, HostAssertionEvaluator, HostAssertionOutcome,
    HostAssertionOutcomeKind, HostAssertionReport, LogLevel, ObservableEvent,
    ObservableEventPayload, OfflineAssertionCheckError, RecordedAssertionLog,
    check_assertion_violation_reproduction, guest_assertion_marker_from_whitebox_body,
};

mod codec;
mod replay;
mod scenarios;
mod types;

use codec::*;
use replay::*;
pub use replay::{
    run_example_scenario, run_fault_campaign_example, run_fault_campaign_example_default,
    verify_crash_restart_default_runs, verify_example_scenario_runs,
    verify_happy_path_default_runs, verify_partition_recovery_default_runs,
};
use scenarios::*;
pub use scenarios::{
    built_in_example_corpus, crash_restart_scenario, fault_campaign_family, happy_path_scenario,
    partition_recovery_scenario,
};
use types::*;
pub use types::{
    BUILT_IN_EXAMPLE_CORPUS_VERSION, CRASH_RESTART_SCENARIO_NAME,
    EXAMPLE_CORPUS_REQUIRES_GUEST_COMPONENTS, EXAMPLE_CORPUS_WHITE_BOX_REQUIRED,
    ExampleCorpusError, ExampleScenarioFixture, ExampleScenarioRunOutcome,
    ExampleScenarioRunReport, ExampleScenarioVerifyReport, FAULT_CAMPAIGN_FAMILY_NAME,
    FaultCampaignExampleReport, HAPPY_PATH_SCENARIO_NAME, PARTITION_RECOVERY_SCENARIO_NAME,
};
