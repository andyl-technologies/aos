//! Conformance tests for fixed local executor worker ownership.

// crucible-lint: allow panic-shortcut -- test fixtures use panic shortcuts for exact failure localization.
#![allow(clippy::expect_used)]
// crucible-lint: allow clippy-disallowed-method -- the bounded host operation is operational only and cannot enter modeled state.
#![allow(clippy::disallowed_methods)]

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

use super::*;
use crate::executor_supervisor::AllowAllAttemptAdmission;
use crate::executor_worker::publish_prepared_semantic_attempt_result;
use crate::{
    AttemptAdmissionValidator, AttemptExecutionContext, AttemptExecutionDisposition,
    AttemptExecutionInput, AttemptExecutionKey, AttemptExecutionModel, AttemptExecutionOrigin,
    AttemptExecutionProduct, AttemptExecutionReconciliationStep, AttemptExecutionRuntimeBasis,
    AttemptRuntimeState, AttemptStateCas, AttemptWorkResult, AttemptWorkerFailure,
    CheckpointPromotionExecutionBasis, CheckpointPromotionRestartWork, CompletedFindingCandidate,
    DirectoryAssignmentLedger, ExactCheckpointStore, ExecutionCancellation, ExecutorCapacity,
    ExecutorLocalService, ExecutorLocalServiceError, ExecutorLoopbackEndpointConfig,
    ExecutorLoopbackServerConfig, LoopbackExecutorService, MemoryAssignmentLedger,
    PausedCheckpointPromotionRecoveryResolutionError, PreparedPausedCheckpointPromotion,
    PreparedPausedCheckpointPromotionRestart, PreparedSemanticAttemptResult,
    ProductionPausedCheckpointReplayFactory, ProductionPausedCheckpointReplaySession,
    RepositoryAttemptAdmission, RepositoryAttemptWorker, RepositoryAttemptWorkerError,
    UnixPeerExecutorIdentity, encode_crucible_configuration_artifact,
    encode_crucible_scenario_artifact, evaluate_crucible_measurement_publication,
    prepare_production_paused_checkpoint_promotion_restart, publish_next_objective_evaluation,
    resolve_production_paused_checkpoint_promotion_recovery,
};
use crate::{
    AuthenticatedProductionCheckpointCodecFixture,
    build_authenticated_production_checkpoint_codec_fixture,
};
use crucible_campaign::{
    ActiveAttemptPolicy, ApplyCampaignCommandRequest, AssignmentId, Attempt, AttemptId,
    AttemptResourceLimits, AttemptStart, BooleanDomain, BranchBudget, BranchPath,
    BranchPathSegment, BranchRequest, BranchRequestCause, CampaignAuthorizationError,
    CampaignClient, CampaignCommandId, CampaignControlAction, CampaignExecutorDriver,
    CampaignExecutorStepOutcome, CampaignExecutorStore, CampaignHash, CampaignLineage,
    CampaignLineageId, CampaignMode, CampaignName, CampaignPolicy, CampaignPrincipal,
    CampaignPrincipalAuthorizer, CampaignRepository, CampaignSeed, CampaignServiceOperation,
    CancelAttemptExecutionRequest, CancelAttemptExecutionResponse, CandidateSource,
    CanonicalBeamPlanner, CheckpointAttemptExecutionRequest, CheckpointAttemptExecutionResponse,
    ChoiceClassContext, ChoiceCoordinate, ChoiceDomain, ChoiceOpportunity, ChoiceSource,
    ChoiceValue, ConfigurationArtifact, ConfigurationArtifactId, ConfigurationId, ControlRequest,
    CoverageProjection, DaemonEpoch, ExactCheckpointId, ExactRational, ExecutionId,
    ExecutionRetentionIntent, ExecutorCapabilitySet, ExecutorClient, ExecutorCompatibilityProfile,
    ExecutorControlService, ExecutorDescription, ExecutorMaterializationCapability,
    ExecutorRejection, ExecutorResumeService, ExecutorService, ExecutorStatusService,
    ExplorerPolicy, FairnessPolicy, GetAttemptExecutionDisposition, GetAttemptExecutionRequest,
    GetAttemptExecutionResponse, GetCampaignStatusRequest, InterventionLearningPolicy,
    MeasurementSet, Objective, ObjectiveGoal, Observation, ObservationCandidate, ObservationId,
    PinCampaignRequest, PinChange, PinRequest, PinRetention, PlannerProposalDisposition,
    PlanningBudget, PlanningScanPosition, ProgressiveWideningPolicy, PropertyVerdictSet, Proposal,
    PuctPolicy, PurePlannerEngine, RepositoryCampaignService, ResumeAttemptExecutionRequest,
    ResumeAttemptExecutionResponse, RetentionPolicy, SelectableDeclaration, Selection,
    SelectionOrigin, StopCondition, StopOutcome, SubmitAttemptDisposition, SubmitAttemptRequest,
    SubmitAttemptResponse, WorkerSlotId,
};
use crucible_engine::model::{
    Aggregation, BoundarySelector, CohortPolicy, MeasurementDefinition, MeasurementDefinitions,
    MeasurementId, MeasurementTerminalState, MetricDefinition, MetricId, MetricSource,
    MetricValueType, UnitId,
};
use crucible_engine::{
    Configuration, Icount, Plan, Properties, ScenarioDefForm, Seed, VirtualTime, World,
};
use crucible_store::content_store::{
    BackendCapabilities, BlobHandle, ByteRange, ContentId, ImmutableBlobBackend, MemoryBlobBackend,
    MemoryRefBackend, ObjectKind, PlacementReceipt, PutReceipt, StoreError,
};

mod campaign_integration;
mod fixtures;
mod journal_recovery;
mod lifecycle_and_promotion;
mod restart_and_drain;
mod support;

use fixtures::*;
use support::*;
