//! Shared campaign, attempt, observation, and planner builders for repository tests.

use super::*;
use crate::{CampaignCommandId, Objective, ObjectiveGoal, PinChange, PinRetention, StopOutcome};

/// Fluent test builder for deriving a `CampaignPolicy` from a fixture base and
/// optionally creating a campaign in a repository.
pub(super) struct TestCampaignBuilder<'a> {
    repository: Option<&'a CampaignRepository>,
    lineage: Option<&'a CampaignLineage>,
    name: Option<&'a str>,
    scenario: ScenarioDefId,
    campaign_seed: CampaignSeed,
    mode: CampaignMode,
    explorer: ExplorerPolicy,
    choice_policies: BTreeMap<String, ChoicePolicy>,
    objectives: BTreeMap<String, Objective>,
    guidance: BTreeMap<String, GuidanceWeight>,
    stop_conditions: BTreeSet<String>,
    fairness: FairnessPolicy,
    retention: RetentionPolicy,
    admits_scenario_defaults: bool,
    intervention_learning: Option<InterventionLearningPolicy>,
}

impl<'a> TestCampaignBuilder<'a> {
    /// Starts a policy-only builder cloned from `base`.
    pub(super) fn from_policy(base: &CampaignPolicy) -> Self {
        Self {
            repository: None,
            lineage: None,
            name: None,
            scenario: base.scenario(),
            campaign_seed: base.campaign_seed(),
            mode: base.mode(),
            explorer: base.explorer().clone(),
            choice_policies: base.choice_policies().clone(),
            objectives: base.objectives().clone(),
            guidance: base.guidance().clone(),
            stop_conditions: base.stop_conditions().clone(),
            fairness: base.fairness(),
            retention: base.retention(),
            admits_scenario_defaults: base.admits_scenario_defaults(),
            intervention_learning: None,
        }
    }

    /// Starts a builder bound to a repository, lineage, and campaign name.
    pub(super) fn new(
        repository: &'a CampaignRepository,
        lineage: &'a CampaignLineage,
        base: &CampaignPolicy,
        name: &'a str,
    ) -> Self {
        let mut builder = Self::from_policy(base);
        builder.repository = Some(repository);
        builder.lineage = Some(lineage);
        builder.name = Some(name);
        builder
    }

    pub(super) fn mode(mut self, mode: CampaignMode) -> Self {
        self.mode = mode;
        self
    }

    pub(super) fn explorer(mut self, explorer: ExplorerPolicy) -> Self {
        self.explorer = explorer;
        self
    }

    pub(super) fn beam(self, width: u64, novelty_reserve: u64) -> Self {
        self.explorer(ExplorerPolicy::Beam {
            width,
            novelty_reserve,
        })
    }

    pub(super) fn exhaustive(self, maximum_cardinality: u64) -> Self {
        self.explorer(ExplorerPolicy::Exhaustive {
            maximum_cardinality,
        })
    }

    pub(super) fn minimize_objective(mut self, name: &str, weight: u64) -> Self {
        self.objectives.insert(
            name.to_owned(),
            Objective::new(name, ObjectiveGoal::Minimize, weight).expect("test objective"),
        );
        self
    }

    pub(super) fn intervention_learning(mut self, policy: InterventionLearningPolicy) -> Self {
        self.intervention_learning = Some(policy);
        self
    }

    pub(super) fn build_policy(self) -> CampaignPolicy {
        let policy = CampaignPolicy::new(
            CampaignPolicy::identity(self.scenario, self.campaign_seed, self.mode, self.explorer),
            CampaignPolicy::rules(
                self.choice_policies,
                self.objectives,
                self.guidance,
                self.stop_conditions,
                self.fairness,
                self.retention,
                self.admits_scenario_defaults,
            ),
        )
        .expect("build test campaign policy");
        match self.intervention_learning {
            Some(InterventionLearningPolicy::IncludeInGuidance) => policy
                .with_intervention_learning_policy(InterventionLearningPolicy::IncludeInGuidance)
                .expect("intervention-learning test campaign policy"),
            Some(InterventionLearningPolicy::Exclude) | None => policy,
        }
    }

    pub(super) fn create_funded(self) -> (CampaignPolicy, CampaignHead) {
        let repository = self.repository.expect("repository required");
        let lineage = self.lineage.expect("lineage required");
        let name = self.name.expect("campaign name required");
        let policy = self.build_policy();
        let head = repository
            .create_funded(name, lineage, &policy, &BTreeMap::new())
            .expect("create funded test campaign");
        (policy, head)
    }
}

/// Artifacts returned by admitting a single finite proposal for a branch request.
pub(super) struct AdmittedAttemptFixture {
    pub(super) path: BranchPath,
    pub(super) admission: AttemptAdmissionResult,
}

/// Issues a finite proposal for `request` and immediately admits its attempt.
pub(super) fn issue_and_admit_finite_proposal(
    repository: &CampaignRepository,
    name: &str,
    expected_snapshot: CampaignSnapshotId,
    request: &BranchRequest,
    policy: &CampaignPolicy,
    value: ChoiceValue,
    ordinal: u64,
) -> AdmittedAttemptFixture {
    let head = repository.head(name).expect("proposal head");
    let proposal = finite_proposal(request, policy, &head, value, ordinal);
    let issued = repository
        .issue_proposal(name, expected_snapshot, &proposal)
        .expect("issue proposal");
    let (selection, path, attempt) = branch_attempt(repository, request, &proposal);
    let admission = repository
        .admit_proposal(
            name,
            issued.new_snapshot,
            issued.proposal,
            &selection,
            &path,
            &attempt,
        )
        .expect("admit proposal");
    AdmittedAttemptFixture { path, admission }
}

/// Submits a known branch request and immediately issues and admits one finite attempt.
pub(super) fn submit_and_admit_attempt(
    repository: &CampaignRepository,
    name: &str,
    expected_snapshot: CampaignSnapshotId,
    request: &BranchRequest,
    policy: &CampaignPolicy,
    value: ChoiceValue,
    ordinal: u64,
) -> (BranchRequestResult, AdmittedAttemptFixture) {
    let requested = repository
        .submit_known_branch_request(name, expected_snapshot, request)
        .expect("submit known branch request");
    let admitted = issue_and_admit_finite_proposal(
        repository,
        name,
        requested.new_snapshot,
        request,
        policy,
        value,
        ordinal,
    );
    (requested, admitted)
}

/// Publishes a child configuration artifact and returns its ID and artifact ID.
pub(super) fn publish_child_configuration(
    repository: &CampaignRepository,
    lineage: &CampaignLineage,
    domain: &str,
    id_material: &[u8],
    payload: Vec<u8>,
) -> (ConfigurationId, ConfigurationArtifactId) {
    let configuration = ConfigurationId::from_hash(CampaignHash::derive(domain, id_material));
    let content = repository
        .publish_configuration_artifact(
            lineage.scenario(),
            lineage.scenario_content(),
            configuration,
            1,
            payload,
        )
        .expect("publish child configuration");
    (configuration, content)
}

/// Publishes a child configuration and constructs a continuation branch request on it.
pub(super) fn make_child_continuation(
    repository: &CampaignRepository,
    lineage: &CampaignLineage,
    domain: &str,
    id_material: &[u8],
    payload: Vec<u8>,
    continuation_command: &str,
) -> (ConfigurationId, ConfigurationArtifactId, BranchRequest) {
    let (configuration, content) =
        publish_child_configuration(repository, lineage, domain, id_material, payload);
    let continuation = branch_request(
        repository,
        lineage,
        content,
        configuration,
        continuation_command,
    );
    (configuration, content, continuation)
}

/// Empty measurement, property, and coverage artifacts published for test observations.
pub(super) struct EmptyObservationArtifacts {
    pub(super) measurements: MeasurementSetId,
    pub(super) properties: PropertyVerdictSet,
    pub(super) properties_id: PropertyVerdictSetId,
    pub(super) coverage: CoverageProjectionId,
}

/// Publishes empty measurement, property verdict, and coverage artifacts.
pub(super) fn publish_empty_observation_artifacts(
    repository: &CampaignRepository,
) -> EmptyObservationArtifacts {
    let measurements = repository
        .publish_measurement_set(
            &MeasurementSet::test_evaluation(b"empty", BTreeSet::new()).expect("measurements"),
        )
        .expect("publish measurements");
    let properties = PropertyVerdictSet::new(BTreeMap::new()).expect("properties");
    let properties_id = repository
        .publish_property_verdict_set(&properties)
        .expect("publish properties");
    let coverage = repository
        .publish_coverage_projection(
            &CoverageProjection::new(BTreeSet::new(), BTreeSet::new()).expect("coverage"),
        )
        .expect("publish coverage");
    EmptyObservationArtifacts {
        measurements,
        properties,
        properties_id,
        coverage,
    }
}

/// Builds a standard `StopCondition::NextChoice` observation for a test attempt.
pub(super) fn build_next_choice_observation(
    attempt: AttemptId,
    child: (ConfigurationId, ConfigurationArtifactId),
    path: &BranchPath,
    measurements: MeasurementSetId,
    artifacts: &EmptyObservationArtifacts,
    discovered_opportunity: ChoiceOpportunityId,
) -> Observation {
    Observation::new(
        attempt,
        Observation::outcome(
            child.0,
            child.1,
            path.id().expect("path id"),
            StopOutcome::Reached(StopCondition::NextChoice),
            measurements,
            artifacts.properties_id,
            artifacts.coverage,
        ),
        BTreeSet::from([discovered_opportunity]),
    )
    .expect("test observation")
}

/// Constructs the test `closed-rust` planner engine.
pub(super) fn closed_rust_engine() -> PlannerEngine {
    PlannerEngine::new("closed-rust", 1, 1, BTreeSet::new()).expect("closed-rust planner engine")
}

/// Constructs a single-byte test state for the `closed-rust` planner engine.
pub(super) fn closed_rust_state(engine: &PlannerEngine, tag: u8) -> PlannerState {
    PlannerState::new(
        engine.id().expect("engine id"),
        "closed-rust-state",
        1,
        vec![tag],
    )
    .expect("closed-rust planner state")
}

/// Builds `PlanningUsage` using the served scan page counts from `invocation`.
pub(super) fn planning_usage_for_page(
    invocation: &PlannerInvocation,
    branch_requests: u64,
    proposals: u64,
    fuel: u64,
) -> PlanningUsage {
    PlanningUsage {
        branch_requests,
        proposals,
        input_objects: invocation.scan_page().input_objects(),
        input_bytes: invocation.scan_page().input_bytes(),
        fuel,
    }
}

/// Constructs a planner-issued `Proposal` bound to `invocation`.
pub(super) fn planner_proposal_for_invocation(
    request: &BranchRequest,
    policy: &CampaignPolicy,
    invocation: &PlannerInvocation,
    value: ChoiceValue,
    ordinal: u64,
) -> Proposal {
    Proposal::new(
        request.branch_point(),
        request.id().expect("request id"),
        request.domain(),
        value,
        policy.id().expect("policy id"),
        Some(invocation.id().expect("invocation id")),
        ordinal,
        invocation.input_view(),
    )
    .expect("planner proposal")
}

/// Constructs a `PlannerStepProposal` with an `Issue` disposition.
pub(super) fn planner_issue_step(
    invocation: &PlannerInvocation,
    next_state: PlannerState,
    usage: PlanningUsage,
    evidence: BTreeMap<String, i64>,
    selected: PlanningScanPosition,
    branch_requests: Vec<BranchRequest>,
    proposals: Vec<Proposal>,
) -> PlannerStepProposal {
    PlannerStepProposal::new(
        invocation.id().expect("invocation id"),
        next_state,
        usage,
        GuidanceEvidence::new(evidence).expect("planner evidence"),
        PlannerProposalDisposition::Issue {
            selected,
            branch_requests,
            proposals,
        },
    )
    .expect("planner issue step proposal")
}

/// Rebuilds `request` with a replacement set of bundle objects for tampering tests.
pub(super) fn rebuild_planner_request(
    request: &PlannerRequest,
    objects: Vec<ObjectEnvelope>,
) -> Result<PlannerRequest, CampaignCodecError> {
    PlannerRequest::new(
        request.expected_snapshot(),
        request.invocation().clone(),
        request.engine().clone(),
        request.policy_artifact().clone(),
        request.policy().clone(),
        request.planner_state().clone(),
        *request.input_view(),
        CampaignPlanningBundle::new(objects).expect("planner bundle"),
    )
}

/// Applies a `Resume` control command on `name`.
pub(super) fn resume_campaign(
    repository: &CampaignRepository,
    name: &str,
    expected_snapshot: CampaignSnapshotId,
    command_label: &str,
) -> CampaignCommandResult {
    repository
        .apply_control(
            name,
            &command(
                command_label,
                expected_snapshot,
                CampaignControlAction::Resume,
            ),
        )
        .expect("resume campaign")
}

/// Constructs a `PinRequest` with a derived test command ID.
pub(super) fn test_pin_request(
    command_label: &[u8],
    expected_snapshot: CampaignSnapshotId,
    configuration: ConfigurationId,
    retention: Option<PinRetention>,
    reason: &str,
) -> PinRequest {
    PinRequest {
        command: CampaignCommandId::from_hash(CampaignHash::derive("test", command_label)),
        expected_snapshot,
        change: PinChange::new(configuration, retention, reason).expect("pin change"),
    }
}

/// Stores a forged successor snapshot and returns its `ContentId`.
pub(super) fn put_forged_successor(
    repository: &CampaignRepository,
    parent: CampaignSnapshotId,
    lineage: CampaignLineageId,
    policy: CampaignPolicyId,
    roots: crate::CampaignRoots,
    transition: CampaignFactId,
    budget_ledger: crate::CampaignBudgetLedgerId,
) -> ContentId {
    let forged =
        CampaignSnapshot::successor(parent, lineage, policy, roots, transition, budget_ledger)
            .expect("forged successor snapshot");
    repository
        .put_snapshot(&forged)
        .expect("put forged successor snapshot")
}

/// Installs a forged snapshot directly onto a campaign ref via CAS.
pub(super) fn install_forged_ref(
    repository: &CampaignRepository,
    name: &str,
    expected: Option<ContentId>,
    forged_content: ContentId,
) {
    let target_ref = campaign_ref(name).expect("campaign ref");
    repository
        .refs
        .compare_exchange(&target_ref, expected, forged_content)
        .expect("install forged ref");
}

/// Shared builder for generated integer or discrete branch requests.
pub(super) fn generated_branch_request(
    repository: &CampaignRepository,
    lineage: &CampaignLineage,
    kind_tags: (&str, &str, &[u8]),
    domain: ChoiceDomain,
    default: ChoiceValue,
    generator: CandidateGeneratorSpecId,
    label: &str,
    budget: u64,
) -> (ChoiceDomain, BranchRequest) {
    let (selectable_prefix, producer, producer_hash_tag) = kind_tags;
    let declaration = SelectableDeclaration::new(
        format!("{selectable_prefix}.{label}"),
        ChoiceSource::Workload {
            producer: producer.to_owned(),
        },
        domain.clone(),
        default,
        ChoiceClassContext::new(BTreeSet::new()).expect("choice class"),
        BTreeSet::new(),
        true,
    )
    .expect("declaration");
    repository
        .publish_choice_domain(&domain)
        .expect("publish domain");
    repository
        .publish_selectable(&declaration)
        .expect("publish declaration");
    let opportunity = ChoiceOpportunity::new(
        lineage.scenario(),
        &declaration,
        &domain,
        ChoiceCoordinate {
            scheduler: CampaignHash::derive("test", label.as_bytes()),
            producer: CampaignHash::derive("test", producer_hash_tag),
        },
        label,
        None,
    )
    .expect("opportunity");
    repository
        .publish_choice_opportunity(&opportunity)
        .expect("publish opportunity");
    let request = BranchRequest::new(
        BranchRequest::identity(
            opportunity.branch_point_id(lineage.genesis()),
            lineage.genesis_content(),
            opportunity.id().expect("opportunity id"),
            domain.id().expect("domain id"),
        ),
        CandidateSource::generated(generator),
        BranchRequestCause::Operator(CampaignCommandId::from_hash(CampaignHash::derive(
            "test",
            format!("{label}-request").as_bytes(),
        ))),
        BranchBudget::new(budget, budget).expect("budget"),
        StopCondition::NextChoice,
    )
    .expect("request");
    (domain, request)
}
