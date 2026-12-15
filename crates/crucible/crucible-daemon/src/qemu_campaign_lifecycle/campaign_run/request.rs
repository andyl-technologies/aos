//! Request, observation, and timeout-evidence value types for guarded campaign runs.

use super::*;

/// Groups a portable observation proof with its retained raw source evidence.
///
/// The pair remains a caller-supplied claim until campaign execution validates
/// its internal bindings and independently reproduces both records from
/// scenario genesis.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardedDefaultCampaignObservationSource {
    proof: ObservationStopProof,
    evidence: CrucibleMeasurementReplayEvidence,
}

impl GuardedDefaultCampaignObservationSource {
    /// Creates a pending source claim for campaign-owned replay authentication.
    #[must_use]
    pub const fn new(
        proof: ObservationStopProof,
        evidence: CrucibleMeasurementReplayEvidence,
    ) -> Self {
        Self { proof, evidence }
    }
}

/// Immutable inputs and resource authority for one guarded default campaign.
pub struct GuardedDefaultCampaignRunRequest {
    pub(super) scenario: ScenarioDefForm,
    pub(super) seed: Seed,
    pub(super) engine_build_id: String,
    pub(super) qemu_build_id: String,
    pub(super) lifecycle: ProductionVmLifecycleConfig,
    pub(super) host: QemuAttemptHostConfig,
    pub(super) resources: AttemptResourceLimits,
    pub(super) cancellation: ExecutionCancellation,
    pub(super) initial_schedule: Schedule,
    pub(super) initial_replay_closure: Option<GuardedCampaignReplayClosure>,
    pub(super) discovery_stop: StopCondition,
    pub(super) verify_determinism_findings: bool,
    pub(super) skip_finding_minimization: bool,
    pub(super) collect_watch_frames: bool,
    pub(super) capture_reached_stop: Option<Arc<ExactCheckpointStore>>,
    pub(super) resume_source: Option<GuardedDefaultCampaignResumeSource>,
    pub(super) exploration: Option<GuardedCampaignExploration>,
    pub(super) supplemental_finding_oracle: Option<Arc<dyn GuardedCampaignFindingOracle>>,
    pub(super) formal_oracle: Option<Arc<dyn GuardedCampaignFormalOracleEvaluator>>,
}

impl GuardedDefaultCampaignRunRequest {
    /// Creates one request from explicit modeled identity and guarded host inputs.
    #[must_use]
    pub fn new(
        scenario: ScenarioDefForm,
        seed: Seed,
        engine_build_id: impl Into<String>,
        qemu_build_id: impl Into<String>,
        lifecycle: ProductionVmLifecycleConfig,
        host: impl Into<QemuAttemptHostConfig>,
        resources: AttemptResourceLimits,
    ) -> Self {
        Self {
            scenario,
            seed,
            engine_build_id: engine_build_id.into(),
            qemu_build_id: qemu_build_id.into(),
            lifecycle,
            host: host.into(),
            resources,
            cancellation: ExecutionCancellation::default(),
            initial_schedule: Schedule::empty(),
            initial_replay_closure: None,
            discovery_stop: StopCondition::NextChoice,
            verify_determinism_findings: false,
            skip_finding_minimization: false,
            collect_watch_frames: false,
            capture_reached_stop: None,
            resume_source: None,
            exploration: None,
            supplemental_finding_oracle: None,
            formal_oracle: None,
        }
    }

    /// Uses one caller-owned cancellation signal for every campaign attempt.
    #[must_use]
    pub fn with_execution_cancellation(mut self, cancellation: ExecutionCancellation) -> Self {
        self.cancellation = cancellation;
        self
    }

    /// Starts discovery from an authenticated recorded schedule and choice closure.
    ///
    /// This is the campaign replay adapter: the executor re-materializes the
    /// supplied configuration before publishing any observation. The schedule
    /// remains modeled input and does not weaken host resource ownership.
    #[must_use]
    pub fn with_initial_replay(
        mut self,
        schedule: Schedule,
        closure: Option<GuardedCampaignReplayClosure>,
    ) -> Self {
        self.initial_schedule = schedule;
        self.initial_replay_closure = closure;
        self
    }

    /// Uses an explicit semantic stop for the initial campaign discovery.
    ///
    /// The request is admitted through [`crucible_campaign::CampaignService`]
    /// after the campaign is funded and running, before its supervisor can
    /// perform automatic discovery.
    #[must_use]
    pub fn with_discovery_stop(mut self, stop: StopCondition) -> Self {
        self.discovery_stop = stop;
        self
    }

    /// Enables bounded paired replay when an ordinary attempt has no finding.
    #[must_use]
    pub const fn with_determinism_finding_verification(mut self) -> Self {
        self.verify_determinism_findings = true;
        self
    }

    /// Skips automatic finding minimization during standalone finding replay verification.
    #[must_use]
    pub const fn without_automatic_finding_minimization(mut self) -> Self {
        self.skip_finding_minimization = true;
        self
    }

    /// Returns whether ordinary attempts receive bounded paired replay.
    #[must_use]
    pub const fn verifies_determinism_findings(&self) -> bool {
        self.verify_determinism_findings
    }

    /// Retains bounded authenticated campaign progress frames for CLI watch output.
    #[must_use]
    pub const fn with_watch_frames(mut self) -> Self {
        self.collect_watch_frames = true;
        self
    }

    /// Explores typed choices through the shared campaign planner and executor.
    ///
    /// Exploration starts with `NextChoice` discovery and retains every
    /// accepted observation and branch-request identity. It cannot be combined
    /// with the single-run savepoint or resume adapters.
    #[must_use]
    pub fn with_exploration(mut self, exploration: GuardedCampaignExploration) -> Self {
        self.discovery_stop = exploration.attempt_stop();
        self.exploration = Some(exploration);
        self
    }

    /// Evaluates an immutable supplemental search oracle inside owner progression.
    ///
    /// The oracle source identity is bound into the authenticated campaign
    /// policy. Every accepted observation is evaluated before the owner admits
    /// another branch, so `stop_on_finding` retains its exact meaning.
    #[must_use]
    pub fn with_supplemental_finding_oracle(
        mut self,
        oracle: Box<dyn GuardedCampaignFindingOracle>,
    ) -> Self {
        self.supplemental_finding_oracle = Some(Arc::from(oracle));
        self
    }

    /// Attaches a per-attempt Lean formal oracle evaluator for guided frontier
    /// ranking, semantic abstract-state deduplication, and safety violation
    /// reporting during local campaign exploration.
    #[must_use]
    pub fn with_formal_oracle_evaluator(
        mut self,
        evaluator: Arc<dyn GuardedCampaignFormalOracleEvaluator>,
    ) -> Self {
        self.formal_oracle = Some(evaluator);
        self
    }

    /// Captures the initial discovery attempt after it reaches its declared stop.
    ///
    /// The exact store receives a physical checkpoint closure before the
    /// campaign is completed. A terminal outcome reached before the requested
    /// stop fails closed without reporting a savepoint. The caller owns the
    /// store's lifetime and retention policy; the returned checkpoint ID does
    /// not retain this ephemeral campaign repository or its physical closure.
    #[must_use]
    pub fn with_reached_stop_savepoint_capture(
        mut self,
        checkpoints: Arc<ExactCheckpointStore>,
    ) -> Self {
        self.capture_reached_stop = Some(checkpoints);
        self
    }

    /// Resumes an authenticated recorded checkpoint through one campaign.
    ///
    /// The source schedule is first replayed to the exact logical checkpoint
    /// frontier. Only after the accepted configuration and scheduler frontier
    /// equal `checkpoint` does the owner capture an exact physical savepoint and
    /// admit an [`AttemptStart::AfterAttempt`] continuation to `final_stop`.
    /// `closure` must authenticate every typed selection in `schedule` and is
    /// published into the campaign repository before source replay begins.
    #[must_use]
    pub fn with_resume_source(
        mut self,
        schedule: Schedule,
        closure: GuardedCampaignReplayClosure,
        checkpoint: Checkpoint,
        final_stop: StopCondition,
        checkpoints: Arc<ExactCheckpointStore>,
    ) -> Self {
        self.initial_schedule = schedule;
        self.initial_replay_closure = Some(closure);
        self.discovery_stop = StopCondition::VirtualTimePicoseconds(checkpoint.virtual_time.ticks);
        self.resume_source = Some(GuardedDefaultCampaignResumeSource {
            checkpoint,
            final_stop,
            checkpoints,
            source_observation_proof: None,
            source_observation_evidence: None,
            capture_only: false,
        });
        self
    }

    /// Resumes a portable observation savepoint through an exact source replay.
    ///
    /// The source attempt uses the proof's observation condition instead of a
    /// coordinate stop. Campaign ingestion authenticates the newly produced
    /// proof from retained scheduler evidence, and the owner requires it to
    /// equal the source claim before capturing the physical continuation point.
    #[must_use]
    pub fn with_observation_resume_source(
        mut self,
        schedule: Schedule,
        closure: GuardedCampaignReplayClosure,
        checkpoint: Checkpoint,
        source_observation: GuardedDefaultCampaignObservationSource,
        final_stop: StopCondition,
        checkpoints: Arc<ExactCheckpointStore>,
    ) -> Self {
        self.initial_schedule = schedule;
        self.initial_replay_closure = Some(closure);
        self.discovery_stop =
            StopCondition::Observation(source_observation.proof.condition().clone());
        self.resume_source = Some(GuardedDefaultCampaignResumeSource {
            checkpoint,
            final_stop,
            checkpoints,
            source_observation_proof: Some(source_observation.proof),
            source_observation_evidence: Some(source_observation.evidence),
            capture_only: false,
        });
        self
    }

    /// Authenticates and captures a recorded checkpoint source without continuing it.
    ///
    /// Used when an interactive resume falls back to genesis replay because no
    /// durable exact checkpoint was present in the local checkpoint store.
    #[must_use]
    pub fn with_resume_source_capture_only(
        mut self,
        schedule: Schedule,
        closure: GuardedCampaignReplayClosure,
        checkpoint: Checkpoint,
        checkpoints: Arc<ExactCheckpointStore>,
    ) -> Self {
        let stop = StopCondition::VirtualTimePicoseconds(checkpoint.virtual_time.ticks);
        self.initial_schedule = schedule;
        self.initial_replay_closure = Some(closure);
        self.discovery_stop = stop.clone();
        self.resume_source = Some(GuardedDefaultCampaignResumeSource {
            checkpoint,
            final_stop: stop,
            checkpoints,
            source_observation_proof: None,
            source_observation_evidence: None,
            capture_only: true,
        });
        self
    }

    /// Authenticates and captures a portable observation source without continuing it.
    ///
    /// The campaign stops after exact source replay and physical checkpoint
    /// publication. This mode is used by remote session construction so the
    /// returned ordinary session owns every later control and quantum.
    #[must_use]
    pub fn with_observation_resume_source_capture_only(
        mut self,
        schedule: Schedule,
        closure: GuardedCampaignReplayClosure,
        checkpoint: Checkpoint,
        source_observation: GuardedDefaultCampaignObservationSource,
        checkpoints: Arc<ExactCheckpointStore>,
    ) -> Self {
        self.initial_schedule = schedule;
        self.initial_replay_closure = Some(closure);
        self.discovery_stop =
            StopCondition::Observation(source_observation.proof.condition().clone());
        self.resume_source = Some(GuardedDefaultCampaignResumeSource {
            checkpoint,
            final_stop: self.discovery_stop.clone(),
            checkpoints,
            source_observation_proof: Some(source_observation.proof),
            source_observation_evidence: Some(source_observation.evidence),
            capture_only: true,
        });
        self
    }
}

/// One authenticated observation and bounded child metadata used by the CLI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardedDefaultCampaignObservation {
    pub(super) id: ObservationId,
    pub(super) observation: Observation,
    pub(super) virtual_time_ticks: u64,
    pub(super) configuration: Configuration,
    pub(super) properties: crucible_campaign::PropertyVerdictSet,
    pub(super) coverage: crucible_campaign::CoverageProjection,
    pub(super) evidence: QemuAttemptExecutionEvidenceSnapshot,
    pub(super) observation_evidence: Option<CrucibleMeasurementReplayEvidence>,
    pub(super) replay_closure: GuardedCampaignReplayClosure,
    pub(super) supplemental_finding: Option<GuardedCampaignSupplementalFinding>,
    pub(super) formal_guidance: Option<crucible_campaign::OracleGuidance>,
    pub(super) formal_oracle_violations: Vec<crucible_session::FormalOracleViolation>,
    pub(super) timeout: Option<GuardedCampaignTimeoutEvidence>,
}

impl GuardedDefaultCampaignObservation {
    /// Returns the content identity of the accepted observation.
    #[must_use]
    pub const fn id(&self) -> ObservationId {
        self.id
    }

    /// Returns the authenticated modeled observation.
    #[must_use]
    pub const fn observation(&self) -> &Observation {
        &self.observation
    }

    /// Returns the child schedule's recorded virtual-time frontier in ticks.
    #[must_use]
    pub const fn virtual_time_ticks(&self) -> u64 {
        self.virtual_time_ticks
    }

    /// Returns the decoded child configuration authenticated by the observation.
    #[must_use]
    pub const fn configuration(&self) -> &Configuration {
        &self.configuration
    }

    /// Returns the authenticated property verdict set for this observation.
    #[must_use]
    pub const fn properties(&self) -> &crucible_campaign::PropertyVerdictSet {
        &self.properties
    }

    /// Returns the authenticated coverage projection for this observation.
    #[must_use]
    pub const fn coverage(&self) -> &crucible_campaign::CoverageProjection {
        &self.coverage
    }

    /// Returns bounded scheduler evidence captured for this exact attempt.
    #[must_use]
    pub const fn evidence(&self) -> &QemuAttemptExecutionEvidenceSnapshot {
        &self.evidence
    }

    /// Returns the raw replay evidence for an authenticated observation stop.
    #[must_use]
    pub const fn observation_evidence(&self) -> Option<&CrucibleMeasurementReplayEvidence> {
        self.observation_evidence.as_ref()
    }

    /// Returns the exact choice-record closure for this accepted configuration.
    #[must_use]
    pub const fn replay_closure(&self) -> &GuardedCampaignReplayClosure {
        &self.replay_closure
    }

    /// Returns the owner-evaluated supplemental finding, when present.
    #[must_use]
    pub const fn supplemental_finding(&self) -> Option<&GuardedCampaignSupplementalFinding> {
        self.supplemental_finding.as_ref()
    }

    /// Returns the latest formal-oracle search guidance snapshot captured for
    /// this observation, when a guidance-capable formal oracle was attached.
    #[must_use]
    pub const fn formal_guidance(&self) -> Option<&crucible_campaign::OracleGuidance> {
        self.formal_guidance.as_ref()
    }

    /// Returns all structured formal-oracle safety invariant violations
    /// reported for this observation.
    #[must_use]
    pub fn formal_oracle_violations(&self) -> &[crucible_session::FormalOracleViolation] {
        &self.formal_oracle_violations
    }

    /// Returns the timeout bound and reached scheduler coordinate, when present.
    #[must_use]
    pub const fn timeout(&self) -> Option<GuardedCampaignTimeoutEvidence> {
        self.timeout
    }
}

/// Authenticated modeled-timeout evidence reconstructed from an accepted attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuardedCampaignTimeoutEvidence {
    pub(super) observation: ObservationId,
    pub(super) budget_kind: crucible_engine::FailureTimeoutBudgetKind,
    pub(super) budget_limit: u64,
    pub(super) observed_execution_quanta: u64,
    pub(super) frontier: crucible_engine::VirtualTime,
}

impl GuardedCampaignTimeoutEvidence {
    /// Returns the observation that durably owns the modeled timeout.
    #[must_use]
    pub const fn observation(self) -> ObservationId {
        self.observation
    }

    /// Returns the deterministic budget domain that stopped the attempt.
    #[must_use]
    pub const fn budget_kind(self) -> crucible_engine::FailureTimeoutBudgetKind {
        self.budget_kind
    }

    /// Returns the configured limit in the timeout's budget domain.
    #[must_use]
    pub const fn budget_limit(self) -> u64 {
        self.budget_limit
    }

    /// Returns the absolute scheduler-quantum timeout when this is an execution-quanta timeout.
    #[must_use]
    pub const fn execution_quanta_limit(self) -> Option<u64> {
        match self.budget_kind {
            crucible_engine::FailureTimeoutBudgetKind::ExecutionQuanta => Some(self.budget_limit),
            crucible_engine::FailureTimeoutBudgetKind::VirtualTime => None,
        }
    }

    /// Returns the configured virtual-time ceiling in ticks when this is a virtual-time timeout.
    #[must_use]
    pub const fn virtual_time_limit(self) -> Option<u64> {
        match self.budget_kind {
            crucible_engine::FailureTimeoutBudgetKind::VirtualTime => Some(self.budget_limit),
            crucible_engine::FailureTimeoutBudgetKind::ExecutionQuanta => None,
        }
    }

    /// Returns the scheduler quanta observed when the attempt stopped.
    #[must_use]
    pub const fn observed_execution_quanta(self) -> u64 {
        self.observed_execution_quanta
    }

    /// Returns the modeled virtual-time frontier at the timeout boundary.
    #[must_use]
    pub const fn frontier(self) -> crucible_engine::VirtualTime {
        self.frontier
    }
}
