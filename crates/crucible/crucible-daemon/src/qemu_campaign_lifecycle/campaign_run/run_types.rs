//! Completed guarded default campaign run, savepoint, and error types.

use super::*;

/// Bounded immutable result of one completed guarded default campaign.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardedDefaultCampaignRun {
    pub(super) campaign: CampaignName,
    pub(super) final_snapshot: CampaignSnapshotId,
    pub(super) finding_export: GuardedCampaignFindingExport,
    pub(super) observations: Vec<GuardedDefaultCampaignObservation>,
    pub(super) terminal: GuardedDefaultCampaignObservation,
    pub(super) terminal_configuration: Configuration,
    pub(super) branch_request_count: usize,
    pub(super) branch_acceptances: Vec<GuardedCampaignBranchAcceptance>,
    pub(super) exploration_completion: Option<GuardedCampaignExplorationCompletion>,
    pub(super) state_updates: Vec<CampaignState>,
    pub(super) watch_frames: Vec<GuardedDefaultCampaignWatchFrame>,
    pub(super) evidence: QemuAttemptExecutionEvidenceSnapshot,
    pub(super) replay_closure: GuardedCampaignReplayClosure,
    pub(super) savepoint: Option<GuardedDefaultCampaignSavepoint>,
    pub(super) resume: Option<GuardedDefaultCampaignResumeProof>,
}

/// Authenticated physical savepoint captured for the terminal observation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardedDefaultCampaignSavepoint {
    pub(super) request: CampaignFactId,
    pub(super) attempt: crucible_campaign::AttemptId,
    pub(super) checkpoint: ExactCheckpointId,
    pub(super) configuration: crucible_campaign::ConfigurationId,
    pub(super) stop: StopCondition,
    pub(super) evidence: QemuAttemptExecutionEvidenceSnapshot,
}

impl GuardedDefaultCampaignSavepoint {
    /// Returns the immutable campaign fact that owns the capture scope.
    #[must_use]
    pub const fn request(&self) -> CampaignFactId {
        self.request
    }

    /// Returns the semantic attempt replayed for exact capture.
    #[must_use]
    pub const fn attempt(&self) -> crucible_campaign::AttemptId {
        self.attempt
    }

    /// Returns the authenticated physical checkpoint root.
    #[must_use]
    pub const fn checkpoint(&self) -> ExactCheckpointId {
        self.checkpoint
    }

    /// Returns the modeled configuration materialized by the checkpoint.
    #[must_use]
    pub const fn configuration(&self) -> crucible_campaign::ConfigurationId {
        self.configuration
    }

    /// Returns the exact stop condition replayed for capture.
    #[must_use]
    pub const fn stop(&self) -> &StopCondition {
        &self.stop
    }

    /// Returns the scheduler evidence recorded by the exact-capture replay.
    #[must_use]
    pub const fn evidence(&self) -> &QemuAttemptExecutionEvidenceSnapshot {
        &self.evidence
    }
}

impl GuardedDefaultCampaignRun {
    /// Returns the ephemeral campaign name used for authenticated operations.
    #[must_use]
    pub const fn campaign(&self) -> &CampaignName {
        &self.campaign
    }

    /// Returns the final completed campaign snapshot.
    #[must_use]
    pub const fn final_snapshot(&self) -> CampaignSnapshotId {
        self.final_snapshot
    }

    /// Returns immutable, request-bound proof material for every final finding.
    #[must_use]
    pub const fn finding_export(&self) -> &GuardedCampaignFindingExport {
        &self.finding_export
    }

    /// Returns every incorporated observation in acceptance order.
    #[must_use]
    pub fn observations(&self) -> &[GuardedDefaultCampaignObservation] {
        &self.observations
    }

    /// Returns the terminal incorporated observation.
    #[must_use]
    pub const fn terminal(&self) -> &GuardedDefaultCampaignObservation {
        &self.terminal
    }

    /// Returns the decoded configuration bound by the terminal observation.
    #[must_use]
    pub const fn terminal_configuration(&self) -> &Configuration {
        &self.terminal_configuration
    }

    /// Returns the number of scenario-default branch requests accepted.
    #[must_use]
    pub const fn branch_request_count(&self) -> usize {
        self.branch_request_count
    }

    /// Returns each repository-accepted exploration request in acceptance order.
    #[must_use]
    pub fn branch_acceptances(&self) -> &[GuardedCampaignBranchAcceptance] {
        &self.branch_acceptances
    }

    /// Returns the bounded exploration completion reason for a search run.
    #[must_use]
    pub const fn exploration_completion(&self) -> Option<GuardedCampaignExplorationCompletion> {
        self.exploration_completion
    }

    /// Returns authenticated campaign lifecycle states in observation order.
    #[must_use]
    pub fn state_updates(&self) -> &[CampaignState] {
        &self.state_updates
    }

    /// Returns authenticated campaign heads and their captured execution boundaries.
    #[must_use]
    pub fn watch_frames(&self) -> &[GuardedDefaultCampaignWatchFrame] {
        &self.watch_frames
    }

    /// Returns the bounded scheduler-authored evidence from the terminal attempt.
    #[must_use]
    pub const fn evidence(&self) -> &QemuAttemptExecutionEvidenceSnapshot {
        &self.evidence
    }

    /// Returns the exact choice-record closure needed to replay the terminal schedule.
    #[must_use]
    pub const fn replay_closure(&self) -> &GuardedCampaignReplayClosure {
        &self.replay_closure
    }

    /// Returns the authenticated physical savepoint when capture was requested.
    #[must_use]
    pub const fn savepoint(&self) -> Option<&GuardedDefaultCampaignSavepoint> {
        self.savepoint.as_ref()
    }

    /// Returns the authenticated guarded-campaign-resume admission, when requested.
    #[must_use]
    pub const fn resume(&self) -> Option<&GuardedDefaultCampaignResumeProof> {
        self.resume.as_ref()
    }
}

/// Failure while owning one guarded default campaign run.
#[derive(Debug, Error)]
pub enum GuardedDefaultCampaignRunError<E = GuardedDefaultCampaignProductionRunnerError>
where
    E: Error + 'static,
{
    /// A canonical campaign request or artifact record was invalid.
    #[error("guarded default campaign record is invalid: {0}")]
    Codec(#[source] CampaignCodecError),
    /// Crucible artifact encoding or decoding failed authentication.
    #[error("guarded default campaign artifact failed: {0}")]
    Artifact(#[source] CrucibleArtifactError),
    /// The campaign repository rejected a durable operation.
    #[error("guarded default campaign repository failed: {0}")]
    Repository(#[source] CampaignRepositoryError),
    /// Objective evidence replay or publication failed.
    #[error("guarded default campaign objective evaluation failed: {0}")]
    Objective(#[source] crate::ObjectiveEvaluationDriverError),
    /// Reserving bounded result storage failed.
    #[error("guarded default campaign result allocation failed: {0}")]
    Allocation(#[source] std::collections::TryReserveError),
    /// The checked campaign client rejected a service exchange.
    #[error("guarded default campaign service failed: {0}")]
    Service(#[source] CampaignClientError),
    /// Opening the configured cgroup or project-quota owner failed.
    #[error("guarded default campaign host resources failed: {0}")]
    Host(#[source] crucible_qemu_host::QemuVmRealizationError),
    /// The requested scenario cannot fit the admitted process/storage limits.
    #[error("guarded default campaign resource admission failed: {0}")]
    Resource(#[source] QemuFreshScenarioResourceError),
    /// Static planner-driver configuration was invalid.
    #[error("guarded default campaign planner configuration failed: {0}")]
    PlannerConfiguration(#[source] CampaignPlannerDriverConfigError),
    /// Static executor-driver configuration was invalid.
    #[error("guarded default campaign executor configuration failed: {0}")]
    ExecutorConfiguration(#[source] CampaignExecutorDriverConfigError),
    /// Local exact-capture capacity was invalid.
    #[error("guarded default campaign capture capacity failed: {0}")]
    ExecutorCapacity(#[source] ExecutorCapacityError),
    /// Static supervisor composition was invalid.
    #[error("guarded default campaign supervisor configuration failed: {0}")]
    SupervisorConfiguration(#[source] CampaignSupervisorConfigError),
    /// The shared campaign planner or executor supervisor failed.
    #[error("guarded default campaign supervisor failed: {0}")]
    Supervisor(#[source] GuardedDefaultCampaignSupervisorError<E>),
    /// Reading the bounded terminal-attempt evidence failed.
    #[error("guarded default campaign evidence failed: {0}")]
    Evidence(#[source] crucible_engine::SchedulerError),
    /// Decoding or authenticating retained measurement evidence failed.
    #[error("guarded default campaign measurement evidence failed: {0}")]
    Measurement(#[source] CrucibleMeasurementError),
    /// A selected replay schedule did not have an exact authenticated choice closure.
    #[error("guarded default campaign replay closure failed: {0}")]
    ReplayClosure(#[source] GuardedCampaignReplayClosureError),
    /// A published physical checkpoint closure failed authentication.
    #[error("guarded default campaign exact checkpoint failed: {0}")]
    ExactCheckpoint(#[source] ExactCheckpointStoreError),
    /// An authenticated supplemental search oracle could not evaluate an observation.
    #[error("guarded default campaign supplemental finding evaluation failed: {0}")]
    SupplementalFinding(#[source] GuardedCampaignFindingOracleError),
    /// An attached formal oracle failed closed during reset or attempt evaluation.
    #[error("guarded default campaign formal oracle failed: {0}")]
    FormalOracle(#[source] GuardedCampaignFormalOracleError),
    /// A recorded logical resume checkpoint could not be reconstructed exactly.
    #[error("guarded default campaign resume checkpoint failed: {0}")]
    ResumeCheckpoint(#[source] crucible_engine::EngineError),
    /// A fixed default-run invariant was violated.
    #[error("guarded default campaign invariant failed: {0}")]
    Invariant(#[source] GuardedDefaultCampaignInvariantError),
}

/// Invalid state reached by the bounded scenario-default campaign owner.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum GuardedDefaultCampaignInvariantError {
    /// Final finding proof export was canceled before a transfer or return.
    #[error("final finding proof export was canceled")]
    FindingExportCanceled,
    /// Final finding proof export exceeded its fixed operation or byte bound.
    #[error("final finding proof export exceeded its fixed bound")]
    FindingExportLimit,
    /// Final finding proof export exceeded its finite wall-clock deadline.
    #[error("final finding proof export exceeded its finite deadline")]
    FindingExportDeadline,
    /// The campaign exceeded its fixed supervisor reconciliation bound.
    #[error("supervisor step count exceeded its fixed bound")]
    SupervisorStepLimit,
    /// More reached choices were accepted than the fixed admission bound.
    #[error("scenario-default choice count exceeded its fixed bound")]
    ChoiceLimit,
    /// A nonterminal observation contained no choice to continue.
    #[error("a nonterminal observation contained no authenticated choice")]
    MissingChoice,
    /// The completed campaign did not retain a terminal observation.
    #[error("the completed campaign retained no terminal observation")]
    MissingTerminalObservation,
    /// A decoded child configuration did not match its accepted observation.
    #[error("an accepted observation names a different decoded configuration")]
    ObservationConfigurationMismatch,
    /// A modeled timeout did not match its accepted compound stop and scheduler evidence.
    #[error("an accepted modeled timeout has inconsistent attempt or scheduler evidence")]
    TimeoutEvidenceMismatch,
    /// A supplemental result was not retained by the accepted property evidence.
    #[error("an accepted supplemental finding lacks its exact retained source evidence")]
    SupplementalFindingEvidenceMismatch,
    /// A bounded control-command ordinal overflowed.
    #[error("the campaign control-command ordinal overflowed")]
    CommandOrdinalOverflow,
    /// A requested savepoint stop was not reached exactly.
    #[error("the savepoint attempt ended before reaching its requested stop")]
    SavepointStopNotReached,
    /// A savepoint capture was requested more than once for one run.
    #[error("the default run attempted to request more than one savepoint capture")]
    DuplicateSavepointCapture,
    /// The executor resolved a different or unsuccessful capture.
    #[error("the executor resolved an incompatible savepoint capture")]
    SavepointCaptureMismatch,
    /// The completed campaign lost its authenticated capture facts.
    #[error("the completed campaign did not retain its savepoint capture proof")]
    MissingSavepointCapture,
    /// The physical checkpoint names a different scenario or configuration.
    #[error("the physical checkpoint differs from the captured semantic boundary")]
    SavepointCheckpointMismatch,
    /// The capture replay produced different scheduler evidence at the same boundary.
    #[error("the savepoint replay evidence differs from the accepted semantic attempt")]
    SavepointEvidenceMismatch,
    /// Save and resume capture modes were requested together.
    #[error("savepoint capture and guarded campaign resume cannot share one default run")]
    ConflictingCheckpointModes,
    /// Exploration was combined with a single-path checkpoint adapter.
    #[error("local exploration cannot share a campaign with savepoint capture or resume")]
    ConflictingExplorationMode,
    /// The guarded campaign resume requested an unsupported stop.
    #[error(
        "the guarded campaign resume final stop is not supported by the default campaign owner"
    )]
    UnsupportedResumeStop,
    /// The logical source checkpoint did not equal its reconstructed record.
    #[error("the guarded campaign resume source checkpoint failed exact reconstruction")]
    ResumeSourceCheckpointMismatch,
    /// The source replay produced another configuration or campaign artifact.
    #[error(
        "the guarded campaign resume source observation differs from its checkpoint configuration"
    )]
    ResumeSourceObservationMismatch,
    /// The source replay stopped at a different scheduler frontier.
    #[error("the guarded campaign resume source replay differs from its checkpoint frontier")]
    ResumeSourceBoundaryMismatch,
    /// The source replay produced different raw observation evidence.
    #[error(
        "the guarded campaign resume source replay differs from its retained observation evidence"
    )]
    ResumeSourceEvidenceMismatch,
    /// The source attempt ended at an unrelated nonterminal boundary.
    #[error("the guarded campaign resume source attempt ended before its checkpoint boundary")]
    ResumeSourceStopNotReached,
    /// The selected continuation did not retain the exact capture provenance.
    #[error(
        "the guarded campaign resume continuation differs from its authenticated source capture"
    )]
    ResumeContinuationMismatch,
    /// The completed run lost its authenticated guarded-campaign-resume proof.
    #[error("the completed campaign did not retain its guarded-campaign-resume proof")]
    MissingResumeProof,
}
