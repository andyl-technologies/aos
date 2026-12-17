//! Attempt-guarded construction of the production QEMU lifecycle.
//!
//! This module is the daemon-side join between an admitted campaign execution
//! context and the production lifecycle scheduler. It installs one exact
//! process/resource guard before lifecycle construction, validates the guard's
//! resource and cancellation incarnation, and transfers that authority into
//! `QemuAttemptProductionVmNodeLauncher`. `QemuFreshExecutionRunner` keeps
//! final drain and teardown outside the modeled driver and seals a result only
//! after those final events are available. Exact roots normally retain their
//! physical resume path; newly selected continuation control cold executes
//! because a checkpoint captured before selection cannot contain that input.

use crate::{
    ProductionFaultEvidenceSnapshot, ProductionVmExactHotForkSourceBoundary,
    ProductionVmLifecycleConfig, ProductionVmLifecycleLoop, ProductionVmNodeReplayLaunchProfile,
    build_production_vm_exact_resume_lifecycle, build_production_vm_lifecycle_loop_with_launcher,
};
use crucible_campaign::{
    AttemptContinuationInput, AttemptStartMode, CampaignHash, ChoiceDiscovery, ChoiceOpportunityId,
    ChoiceSource, ConfigurationArtifact, ConfigurationId, ExactCheckpointId,
    MAX_OBSERVATION_CHOICE_DISCOVERIES, MAX_OBSERVATION_CHOICE_DISCOVERY_BYTES, SelectionOrigin,
    StopCondition,
};
use crucible_control_api::LifecycleApiError;
use crucible_engine::{
    CheckpointTerminalCause, Configuration, ContentHash, Decision, FingerprintSample, NodeId,
    QuantumLoop, QuantumOutcome, QuantumRequest, QuantumTerminalVerdict, ScenarioDef,
    ScenarioDefForm, Schedule, SchedulerError, SchedulerEventLogEntry,
    SchedulerOperationalFailureClass, SchedulerQuiescence, Seed, SelectionDecision, VirtualTime,
};
use crucible_qemu_host::{
    QemuNodeSelectablePendingRequest, QemuParkedCampaignMarker, QemuVmRealizationError,
};
use crucible_qemu_protocol::SelectionReply;
use crucible_store::content_store::StoreError;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use thiserror::Error;

use crate::crucible_execution::CrucibleAttemptOrigin;
use crate::guest_selectable::{
    GuestSelectableBoundaryDiagnosticStage, GuestSelectableError, GuestSelectableReplayAttemptRole,
    GuestSelectableReplayCorrelation, GuestSelectableReplayMismatch,
    GuestSelectableReplayOpportunityContext, GuestSelectableReplayPhase,
    record_guest_selectable_boundary_diagnostic, resolve_guest_selectable, selected_guest_reply,
};
use crate::{
    AttemptCheckpointResult, AttemptExecutionContext, AttemptExecutionProduct,
    AttemptWorkerFailure, CapturedAttemptCheckpoint, CheckpointHandoffFailure,
    CrucibleAttemptExecution, CrucibleExecutionOutcome, CrucibleExecutionRunner,
    CrucibleMaterializationTier, CrucibleResolvedAttemptStart, ExactCheckpointStore,
    ExactCheckpointStoreError, MAX_QEMU_ATTEMPT_GENERATION_NODES,
    MAX_QEMU_CAMPAIGN_EVENT_LOG_BYTES, MAX_QEMU_CAMPAIGN_EVENT_LOG_ENTRIES,
    ProductionAttemptCheckpointRestoreError, QemuAttemptGenerationResourceOwner,
    QemuAttemptOperationalBoundary, QemuAttemptProcessResourceGuard,
    QemuAttemptProductionVmNodeLauncher, QemuAttemptResourceGuard, QemuAttemptResourceGuardFactory,
    QemuAttemptStartReplayProof, QemuAttemptStartVerifier, QemuExactResumeBasis,
    QemuSavepointReplayProof, QemuSelectedOriginVerifier,
    authenticate_attempt_production_resume_boundary, encode_crucible_configuration_artifact,
    encode_crucible_scenario_artifact, install_attempt_production_resume_checkpoint,
};

mod app_random_branch_replay;
pub(crate) use app_random_branch_replay::app_random_branch_replay;

mod checkpoint_refusal;
pub use checkpoint_refusal::QemuExactCheckpointRefusal;
pub(crate) use checkpoint_refusal::forward_qemu_lifecycle_status_methods;

#[path = "qemu_campaign_lifecycle/continuation.rs"]
mod continuation;
use continuation::*;

mod factory;
use factory::OwnedQemuAttemptContinuation;
pub(crate) use factory::QemuAttemptProductionVmLifecycleFactory;
#[cfg(test)]
pub(crate) use factory::config_for_assignment_host_watchdog;

mod failure_classification;
pub(crate) use failure_classification::{
    classify_production_lifecycle_failure, production_lifecycle_failure_class,
};
use failure_classification::{
    cleanup_after_fresh_runner_failure, map_checkpoint_capture_failure,
    map_checkpoint_handoff_failure, map_fresh_driver_failure, map_fresh_lifecycle_failure,
    map_start_replay_scheduler_failure, map_terminal_fingerprint_capture_failure,
    start_replay_limit_failure,
};

mod genesis;
pub(crate) use genesis::capture_fresh_genesis_checkpoint_candidate;
use genesis::{
    GuestSelectableReplayContext, replay_decision_detail, replay_decision_divergence_reason,
};
pub use genesis::{
    QemuFreshGenesisCheckpointCandidate, QemuFreshGenesisCheckpointCaptureFailure,
    QemuFreshGenesisCheckpointError, QemuFreshStartMaterialization, QemuFreshStartReplayError,
};

mod interactive_session;
pub use interactive_session::{
    InteractiveQemuSessionError, build_guarded_interactive_qemu_session,
    build_guarded_resumed_qemu_session,
};

mod owner;
pub use owner::{
    QemuAttemptContinuation, QemuFreshAttemptLifecycle, QemuFreshAttemptLifecycleOwner,
};
pub(crate) use owner::{QemuDecisionPointPromotion, QemuFreshAttemptLifecycleFactory};

mod remote_observation_resume;
pub use remote_observation_resume::RemoteObservationResumeFactory;

mod resource_admission;
pub use resource_admission::{
    QemuFreshScenarioResourceError, validate_fresh_qemu_scenario_resources,
};

mod resume_admission;
use resume_admission::validate_exact_resume_request;

mod runner;
#[cfg(test)]
use runner::finding_candidate_incompatibility;
pub use runner::{
    QemuCheckpointChoiceProvenance, QemuFreshAttemptDriver, QemuFreshDriveOutcome,
    QemuFreshExecutionRunnerError,
};
pub(crate) use runner::{
    QemuFindingCandidateIncompatibility, QemuFindingCandidateReplayOutcome,
    QemuFreshExecutionRunner,
};
use runner::{QemuFreshRunnerResult, bounded_driver_failure};

mod start_materialization;
#[cfg(test)]
use start_materialization::apply_replayed_guest_selectables;
use start_materialization::{authenticated_live_network_start_selection, materialize_fresh_start};
pub(crate) use start_materialization::{
    materialize_start_from, scenario_has_searchable_storage_signal_bindings,
    scenario_uses_live_network_choice_pause,
};

/// Failure to bind an admitted attempt to a fresh production VM lifecycle.
#[derive(Debug, Error)]
pub enum QemuAttemptProductionVmLifecycleError {
    /// The fresh lifecycle path was asked to resume an exact checkpoint.
    #[error("fresh production VM lifecycle cannot resume exact checkpoint `{0}`")]
    ResumeCheckpointUnsupported(ExactCheckpointId),
    /// The serialized scenario form did not reconstruct the supplied identity.
    #[error("production VM lifecycle scenario form does not match the supplied scenario")]
    ScenarioIdentityMismatch,
    /// The scenario's QEMU-node count is outside the attempt-owner bound.
    #[error(
        "production VM lifecycle node count {0} is outside 1..={MAX_QEMU_ATTEMPT_GENERATION_NODES}"
    )]
    InvalidNodeCount(usize),
    /// No physical execution quantum remains before process installation.
    #[error("refuse production VM resources: {0}")]
    ResourceRefusal(#[source] crate::executor_worker::ExecutionQuantumBudgetError),
    /// The assignment's policy-keyed host safety deadline expired before launch.
    #[error("production VM assignment host watchdog expired before lifecycle construction")]
    HostWatchdogExpired,
    /// The authenticated checkpoint did not expose a complete dense replay boundary.
    #[error("production VM checkpoint has no complete replay boundary")]
    InvalidResumeBoundary,
    /// Installing the attempt resource guard failed.
    #[error("install production VM attempt resources: {0}")]
    ResourceInstallation(#[source] QemuVmRealizationError),
    /// The installed guard did not echo the exact admitted attempt contract.
    #[error(
        "production VM resource guard did not install the exact admitted limits and cancellation signal"
    )]
    ResourceContractMismatch,
    /// Releasing a mismatched resource guard failed.
    #[error("release mismatched production VM attempt resources: {0}")]
    ResourceContractCleanup(#[source] QemuVmRealizationError),
    /// The production lifecycle rejected construction under the installed guard.
    #[error("build guarded production VM lifecycle: {0}")]
    Lifecycle(#[source] LifecycleApiError),
    /// The durable version-nine root failed exact attempt resume admission.
    #[error("install production VM attempt checkpoint: {0}")]
    CheckpointRestore(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// The resolved start configuration does not form an executable branch plan.
    #[error("derive exact app-random branch replay: {0}")]
    InvalidAppRandomBranchReplay(String),
    /// The authenticated live-network branch selection could not be decoded.
    #[error("derive exact live-network branch replay: {0}")]
    InvalidNetworkBranchReplay(String),
    /// The authenticated promoted signal-fault plan names a different start.
    #[error("derive exact signal-fault branch replay: {0}")]
    InvalidSignalFaultBranchReplay(String),
    /// The modeled continuation control is malformed for the authenticated scenario.
    #[error("derive modeled continuation control")]
    InvalidContinuationInput,
}

mod evidence;
#[cfg(test)]
pub(crate) use evidence::QemuTerminalEvidenceExecutionRunnerError;
pub use evidence::{
    QemuAttemptExecutionEvidence, QemuAttemptExecutionEvidenceSnapshot,
    QemuObservedFreshAttemptLifecycleFactory, QemuObservedFreshAttemptLifecycleFactoryError,
};
pub(crate) use evidence::{
    QemuObservedFreshAttemptLifecycle, QemuTerminalEvidenceExecutionRunner,
    map_observed_evidence_failure, map_observed_inner_failure,
};

pub(crate) mod campaign_run;
pub(crate) use campaign_run::GuardedCampaignReplaySelection;
#[cfg(any(test, feature = "test-support"))]
pub use campaign_run::test_support::{
    GuardedDefaultCampaignTestTrace, run_guarded_default_campaign_test_fixture,
    run_guarded_default_campaign_test_fixture_with_choice_offer,
    run_guarded_default_campaign_test_fixture_with_trace,
    run_guarded_default_campaign_test_fixture_with_trace_and_choice_offer,
};
pub use campaign_run::{
    AnchorFormalTraceCache, AnchorTraceEvaluation, FormalTraceCacheBackend,
    GuardedCampaignBranchAcceptance, GuardedCampaignExploration,
    GuardedCampaignExplorationCompletion, GuardedCampaignExplorationStrategy,
    GuardedCampaignFindingExport, GuardedCampaignFindingObjectProof,
    GuardedCampaignFindingOccurrenceObjectProof, GuardedCampaignFindingOccurrenceProof,
    GuardedCampaignFindingOracle, GuardedCampaignFindingOracleError,
    GuardedCampaignFindingOracleEvaluation, GuardedCampaignFindingOracleSource,
    GuardedCampaignFindingOracleSourceLoadError, GuardedCampaignFindingProof,
    GuardedCampaignFindingQueryProof, GuardedCampaignFindingTriageReplayProof,
    GuardedCampaignFindingTriageReplaySegmentProof, GuardedCampaignFindingTriageReplaySet,
    GuardedCampaignFormalOracleError, GuardedCampaignFormalOracleEvaluator,
    GuardedCampaignFormalOracleOutcome, GuardedCampaignReplayClosure,
    GuardedCampaignReplayClosureError, GuardedCampaignRunLimits,
    GuardedCampaignSupplementalFinding, GuardedCampaignTimeoutEvidence,
    GuardedDefaultCampaignInvariantError, GuardedDefaultCampaignObservation,
    GuardedDefaultCampaignObservationSource, GuardedDefaultCampaignProductionRunnerError,
    GuardedDefaultCampaignResumeProof, GuardedDefaultCampaignRun, GuardedDefaultCampaignRunError,
    GuardedDefaultCampaignRunRequest, GuardedDefaultCampaignSavepoint,
    GuardedDefaultCampaignSupervisorError, GuardedDefaultCampaignWatchFrame, HotForkPoolPolicy,
    PostBootReadinessTrigger, PostBootReadinessTriggerError, ReadinessTransportProto,
    configure_lifecycle_for_schedule_replay, run_guarded_default_campaign,
    validate_remote_resume_replay_closure,
};

#[cfg(test)]
mod tests;
