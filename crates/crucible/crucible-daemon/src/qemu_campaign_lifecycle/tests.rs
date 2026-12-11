//! QEMU campaign lifecycle restart, promotion, and recovery tests.

// crucible-lint: allow panic-shortcut -- test fixtures use panic shortcuts.
#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::convert::Infallible;
use std::error::Error;
use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use crucible_engine::model::{BindingSearchChoice, SearchChoiceId};
use crucible_engine::test_support::{
    condition_observation_entry_for_test, condition_open_payload_entry_for_test,
};
use crucible_engine::{
    AppRandomSelectable, AssertionDef, AssertionId, AssertionPhase, BackendRngEvidence, ChoiceTag,
    Configuration, Decision, EventAttributeValue, EventDiagnosticPayload, EventLevel, EventLog,
    EventPayload, FindingDiscoveryPath, FindingReproductionArtifact, Icount, MarkerId, NodeId,
    NodeTemplate, ObservableEvent, OverrideDecision, Plan, Predicate, Properties, Property,
    ReadyPoint, RngDecision, RngStreamId, ScenarioDef, ScenarioDefForm, ScenarioSelectableLimits,
    ScenarioSelectables, SchedulerEvaluationBoundaryKind, SchedulerEventLogClass,
    SchedulerEventLogEntry, SchedulerEventLogPayload, SchedulingPoint,
    SearchScheduleNamedPredicateKey, SearchScheduleNamedPredicateTruths, Seed, SelectionDecision,
    SignalFaultSelectable, VirtualTime, WhiteBoxPolicy, World, WorldNode, try_step,
};

use crate::vm_lifecycle::production_permanently_failed_loop_for_test;
use crate::{
    ProductionFaultEvidenceSnapshot, ProductionVmLifecycleConfig, ProductionVmNodeLauncher,
};
use crucible_campaign::{
    Attempt, AttemptContinuationInput, AttemptResourceLimits, AttemptStart, BooleanDomain,
    BranchPath, BranchPathSegment, BudgetGrant, CampaignCommandId, CampaignControlAction,
    CampaignExecutorStore, CampaignFactId, CampaignHash, CampaignLineage, CampaignMode,
    CampaignPolicy, CampaignRepository, CampaignSeed, ChoiceClassContext, ChoiceDiscovery,
    ChoiceDomain, ChoiceSource, ChoiceValue, ConfigurationArtifact, ConfigurationId,
    ControlRequest, CoverageProjection, DiscoveryRequest, ExecutionId, ExecutionRetentionIntent,
    ExplorerPolicy, FairnessPolicy, FindingExactPins, MeasurementSet, Observation,
    ObservationCandidate, ObservationCondition, ObservationEventLogProof,
    ObservationQuantumBoundary, ObservationStopProof, ObservationStopSatisfaction,
    PropertyEvidence, PropertyVerdict, PropertyVerdictSet, RetentionPolicy, ScenarioArtifact,
    ScenarioDefId, SelectableDeclaration, Selection, SelectionOrigin, SelectionReplayMismatchKind,
    StopCondition, StopOutcome,
};
use crucible_control_api::LifecycleApiError;
use crucible_qemu_host::{
    QemuChildProcessContract, QemuLaunchResourceRequirements, QemuNodeChild,
    QemuPreparedRunDirectory, QemuVmRealizationError,
};
use crucible_qemu_protocol::SelectionRequest;
use crucible_qemu_protocol::selectable_catalog_plan::SelectablePlanPendingRequest;
use crucible_store::content_store::{
    ContentId, DirectoryBlobBackend, MemoryBlobBackend, MemoryRefBackend, ObjectKind,
};

use super::*;
use crate::crucible_execution::{CrucibleAttemptOrigin, CrucibleAttemptOrigins};
use crate::qemu_campaign_driver::QemuFreshSupplementalModeledDriver;
use crate::{
    AttemptExecutionDisposition, AttemptExecutionOrigin, AttemptExecutionProduct,
    AttemptExecutionReconciliationStep, AutomaticFindingReplayOutcome, CapturedAttemptCheckpoint,
    CrucibleAttemptExecution, CrucibleExecutionOutcome, CrucibleExecutionRunner,
    CrucibleFindingReplayTranscript, CrucibleMaterializationTier, CrucibleResolvedAttemptStart,
    ExecutionCancellation, ExecutionCheckpointRequest, PreparedSemanticAttemptResult,
    QemuAttemptExecutionRouter, QemuAttemptExecutionRouterError, QemuAttemptOperationalBoundary,
    QemuAttemptResourceGuard, QemuFreshModeledDriver, QemuSavepointReplayProof,
    QemuSelectedOriginResumeRunner, install_attempt_production_exact_checkpoint,
    prepare_attempt_production_replay_oracle_promotion,
};

mod admission_and_guards;
mod continuation_admission;
mod finding_replay;
mod fixtures;
mod fresh_execution;
#[cfg(target_os = "linux")]
mod host_parallel_native;
mod paired_replay;
mod router_and_fresh_runner;
mod support_guards;
mod support_lifecycles;
mod terminal_retention;

use finding_replay::finding_candidate_artifact;
use fixtures::*;
use support_guards::*;
use support_lifecycles::*;
