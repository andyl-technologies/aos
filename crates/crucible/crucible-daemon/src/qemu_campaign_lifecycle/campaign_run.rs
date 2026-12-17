//! Shared ownership for one guarded, scenario-default campaign run.
//!
//! This owner translates a single guarded campaign run request into the same
//! authenticated repository, planner, executor, and observation flow used
//! by long-lived campaigns. The caller supplies explicit immutable inputs and
//! guarded host capabilities; the returned record contains only bounded,
//! accepted campaign results and scheduler-authored evidence.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::sync::Arc;

use crate::ProductionVmLifecycleConfig;
use crucible_campaign::{
    ApplyCampaignCommandRequest, Attempt, AttemptResourceLimits, AttemptStart, BranchBudget,
    BranchRequest, BranchRequestCause, BudgetGrant, CampaignAuthorizationError, CampaignClient,
    CampaignClientError, CampaignCodecError, CampaignCommandId, CampaignControlAction,
    CampaignExecutorDriver, CampaignExecutorDriverConfigError, CampaignExecutorStepOutcome,
    CampaignExecutorStore, CampaignFact, CampaignFactId, CampaignHash, CampaignLineage,
    CampaignName, CampaignPlannerDriverConfigError, CampaignPlannerStepOutcome, CampaignPrincipal,
    CampaignPrincipalAuthorizer, CampaignRepository, CampaignRepositoryError,
    CampaignServiceOperation, CampaignSnapshotId, CampaignState, CampaignSupervisor,
    CampaignSupervisorConfigError, CampaignSupervisorError, CampaignSupervisorStepOutcome,
    CandidateSource, CreateCampaignRequest, DaemonEpoch, DiscoveryRequest, ExactCheckpointId,
    ExecutionRetentionIntent, ExecutorCompatibilityProfile, Observation, ObservationId,
    ObservationStopProof, PlannerDisposition, PropertyVerdict, RepositoryCampaignService,
    SavepointCaptureOutcome, SavepointCaptureRequest, SavepointContinuationSelection,
    ScenarioDefId, StopCondition, StopOutcome, SubmitCampaignBranchRequest,
    SubmitCampaignDiscoveryRequest,
};
use crucible_engine::{Checkpoint, CheckpointKind, Configuration};
use crucible_engine::{ScenarioDefForm, Schedule, Seed, VirtualTime};
use crucible_store::content_store::{
    ContentId, DirectoryBlobBackend, MemoryBlobBackend, MemoryRefBackend, ObjectKind,
};
#[cfg(any(test, feature = "test-support"))]
use crucible_store::content_store::{ImmutableBlobBackend, MutableRefBackend};
use thiserror::Error;

use super::{
    QemuAttemptExecutionEvidence, QemuAttemptExecutionEvidenceSnapshot,
    QemuAttemptProductionVmLifecycleError, QemuAttemptProductionVmLifecycleFactory,
    QemuFreshExecutionRunner, QemuFreshExecutionRunnerError, QemuFreshScenarioResourceError,
    QemuObservedFreshAttemptLifecycleFactory, QemuObservedFreshAttemptLifecycleFactoryError,
    validate_fresh_qemu_scenario_resources,
};
#[cfg(test)]
use crate::LinuxQemuAttemptHostConfig;
use crate::automatic_finding_runner::CampaignRunFindingExactRetentionSource;
use crate::qemu_campaign_driver::QemuFreshSupplementalModeledDriver;
use crate::qemu_resource_guard::QemuAttemptSelectedHostResourceFactory;
use crate::{
    AttemptHostResourceFactory, AutomaticFindingExecutionRunner,
    AutomaticFindingExecutionRunnerError, ComposedQemuAttemptResourceGuardFactory,
    CrucibleArtifactError, CrucibleCampaignArtifactStore, CrucibleExecutionModel,
    CrucibleExecutionModelError, CrucibleExecutionRunner, CrucibleMeasurementError,
    CrucibleMeasurementReplayEvidence, ExactCheckpointStore, ExactCheckpointStoreError,
    ExecutionCancellation, ExecutorCapacityError, MAX_CRUCIBLE_MEASUREMENT_REPLAY_EVIDENCE_BYTES,
    QemuAttemptHostConfig, QemuAttemptHostResourceFactory, QemuFreshModeledDriverError,
    RepositoryAttemptAdmission, SharedQemuAttemptHostResourceFactory,
    decode_crucible_configuration_artifact_with_selections,
};

mod bootstrap;
mod driver_loop;
mod executor;
mod exploration;
mod finding_export;
mod formal_guidance;
mod formal_trace_cache;
pub mod formal_trace_emitters;
mod hot_fork;
mod oracle;
mod replay_closure;
mod request;
#[path = "campaign_run/result.rs"]
mod result;
mod resume;
mod run_types;

use bootstrap::apply_campaign_control;
pub use bootstrap::run_guarded_default_campaign;
pub(super) use bootstrap::run_guarded_default_campaign_with_host;
#[cfg(any(test, feature = "test-support"))]
use bootstrap::run_guarded_default_campaign_with_runner;
#[cfg(test)]
use bootstrap::{
    campaign_run_exact_checkpoint_store, run_guarded_default_campaign_with_repository,
    run_guarded_default_campaign_with_store, validate_initial_replay,
};
pub use crucible_engine::{
    PostBootReadinessTrigger, PostBootReadinessTriggerError, ReadinessTransportProto,
};
use driver_loop::*;
use executor::{SynchronousCampaignExecutor, SynchronousCampaignExecutorError};
use exploration::{
    ExplorationBranchDecision, LocalCampaignPlannerService, LocalCampaignPlannerServiceError,
    exploration_branch_request, local_campaign_planner, local_campaign_policy,
    observation_has_finding, publish_all_candidates_generator,
};
pub use exploration::{
    GuardedCampaignBranchAcceptance, GuardedCampaignExploration,
    GuardedCampaignExplorationCompletion, GuardedCampaignExplorationStrategy,
};
use finding_export::capture_final_finding_export_with_limits;
pub use finding_export::{
    GuardedCampaignFindingExport, GuardedCampaignFindingObjectProof,
    GuardedCampaignFindingOccurrenceObjectProof, GuardedCampaignFindingOccurrenceProof,
    GuardedCampaignFindingProof, GuardedCampaignFindingQueryProof,
    GuardedCampaignFindingTriageReplayProof, GuardedCampaignFindingTriageReplaySegmentProof,
    GuardedCampaignFindingTriageReplaySet,
};
use formal_guidance::SharedFormalGuidedPlanner;
pub use formal_guidance::{
    GuardedCampaignFormalOracleError, GuardedCampaignFormalOracleEvaluator,
    GuardedCampaignFormalOracleOutcome,
};
pub use formal_trace_cache::{
    AnchorFormalTraceCache, AnchorTraceEvaluation, FormalTraceCacheBackend,
};
pub use hot_fork::HotForkPoolPolicy;
use oracle::SUPPLEMENTAL_FINDING_SOURCE_SCHEMA;
pub use oracle::{
    GuardedCampaignFindingOracle, GuardedCampaignFindingOracleError,
    GuardedCampaignFindingOracleEvaluation, GuardedCampaignFindingOracleSource,
    GuardedCampaignFindingOracleSourceLoadError, GuardedCampaignSupplementalFinding,
    GuardedDefaultCampaignWatchFrame,
};
pub(crate) use replay_closure::GuardedCampaignReplaySelection;
pub use replay_closure::{
    GuardedCampaignReplayClosure, GuardedCampaignReplayClosureError,
    configure_lifecycle_for_schedule_replay, validate_remote_resume_replay_closure,
};
pub use request::{
    GuardedCampaignRunLimits, GuardedCampaignTimeoutEvidence, GuardedDefaultCampaignObservation,
    GuardedDefaultCampaignObservationSource, GuardedDefaultCampaignRunRequest,
};
use result::*;
pub use resume::GuardedDefaultCampaignResumeProof;
use resume::{
    DefaultRunResumeProgress, DefaultRunResumeProof, GuardedDefaultCampaignResumeSource,
    ResumeProofMaterialization, materialize_resume_proof, validate_resume_source,
};
pub use run_types::{
    GuardedDefaultCampaignInvariantError, GuardedDefaultCampaignRun,
    GuardedDefaultCampaignRunError, GuardedDefaultCampaignSavepoint,
};

#[cfg(test)]
mod tests;

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

const DEFAULT_RUN_MAX_CHOICES: u64 = 65_536;
const DEFAULT_RUN_REPOSITORY_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const DEFAULT_RUN_EXECUTOR_SCAN: usize = 1_024;
const DEFAULT_RUN_PLANNER_SCAN: u32 = 1_024;
const DEFAULT_RUN_MAX_SUPERVISOR_STEPS: usize = 1_000_000;
const DEFAULT_RUN_RECONCILIATION_STEPS: usize = 64;

type DefaultPlannerService = LocalCampaignPlannerService;
type DefaultPlannerServiceError = LocalCampaignPlannerServiceError;
type DefaultExecutorService<R> = SynchronousCampaignExecutor<CrucibleExecutionModel<R>>;
type DefaultExecutorServiceError<E> =
    SynchronousCampaignExecutorError<CrucibleExecutionModelError<E>>;
type DefaultSupervisorError<E> =
    CampaignSupervisorError<DefaultPlannerServiceError, DefaultExecutorServiceError<E>>;

pub use hot_fork::GuardedDefaultCampaignMainRunnerError;
type GuardedDefaultCampaignReplayRunnerError = QemuFreshExecutionRunnerError<
    QemuObservedFreshAttemptLifecycleFactoryError<QemuAttemptProductionVmLifecycleError>,
    QemuFreshModeledDriverError,
>;

/// Concrete production-runner failure used by the guarded CLI campaign owner.
pub type GuardedDefaultCampaignProductionRunnerError = AutomaticFindingExecutionRunnerError<
    GuardedDefaultCampaignMainRunnerError,
    GuardedDefaultCampaignReplayRunnerError,
>;

/// Typed shared-owner failure while advancing one guarded campaign.
#[derive(Debug)]
pub struct GuardedDefaultCampaignSupervisorError<E = GuardedDefaultCampaignProductionRunnerError>(
    Box<DefaultSupervisorError<E>>,
);

impl<E> fmt::Display for GuardedDefaultCampaignSupervisorError<E>
where
    E: Error + 'static,
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl<E> Error for GuardedDefaultCampaignSupervisorError<E>
where
    E: Error + 'static,
{
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.0.as_ref())
    }
}

#[derive(Clone)]
struct LocalRunAuthorizer {
    principal: CampaignPrincipal,
    campaign: CampaignName,
}

impl CampaignPrincipalAuthorizer for LocalRunAuthorizer {
    fn authorize(
        &self,
        principal: &CampaignPrincipal,
        _operation: CampaignServiceOperation,
        campaign: &CampaignName,
        _request_digest: CampaignHash,
    ) -> Result<(), CampaignAuthorizationError> {
        if principal == &self.principal && campaign == &self.campaign {
            Ok(())
        } else {
            Err(CampaignAuthorizationError::Unauthorized)
        }
    }
}
