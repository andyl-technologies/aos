//! Shared campaign, repository, supervisor, and pool fixture builders.

use super::*;

pub(super) fn memory_repository(name: &str) -> Arc<CampaignRepository> {
    Arc::new(CampaignRepository::new(
        Arc::new(MemoryBlobBackend::new(name, 64 * 1024 * 1024)),
        Arc::new(MemoryRefBackend::new()),
    ))
}

pub(super) fn capture_start_request(
    epoch_byte: u8,
    assignment_byte: u8,
    lineage: &CampaignLineage,
    attempt: AttemptId,
    configuration: ConfigurationArtifactId,
) -> SubmitAttemptRequest {
    let epoch = DaemonEpoch::from_bytes([epoch_byte; 16]).expect("daemon epoch");
    SubmitAttemptRequest::new(
        AssignmentId::from_bytes([assignment_byte; 16]).expect("assignment"),
        epoch,
        lineage.id().expect("lineage id"),
        attempt,
        AttemptResourceLimits::new(1, 64 * 1024 * 1024, 0, 1_000).expect("resources"),
        ExecutionRetentionIntent::RetainOnFailure,
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    )
    .and_then(|assignment| {
        SubmitAttemptRequest::new_capture_materialized_start(assignment, configuration)
    })
    .expect("capture submit request")
}

fn discovery_attempt_fixture(
    repository: &CampaignRepository,
    name: &str,
    scenario: &ScenarioDefForm,
    schedule: &crucible_engine::Schedule,
    explorer: ExplorerPolicy,
    max_attempts: u32,
    command_prefix: &str,
) -> (CampaignLineage, AttemptId, ConfigurationArtifactId) {
    let scenario_artifact = encode_crucible_scenario_artifact(scenario).expect("scenario artifact");
    let scenario_content = repository
        .publish_scenario_artifact(
            scenario_artifact.scenario(),
            scenario_artifact.payload_schema(),
            scenario_artifact.payload().to_vec(),
        )
        .expect("publish scenario artifact");
    let configuration_artifact =
        encode_crucible_configuration_artifact(&scenario_artifact, schedule)
            .expect("configuration artifact");
    let configuration_content = repository
        .publish_configuration_artifact(
            configuration_artifact.scenario(),
            scenario_content,
            configuration_artifact.configuration(),
            configuration_artifact.payload_schema(),
            configuration_artifact.payload().to_vec(),
        )
        .expect("publish configuration artifact");
    let lineage = CampaignLineage::new(
        scenario_artifact.scenario(),
        scenario_content,
        configuration_artifact.configuration(),
        configuration_content,
        "crucible-test",
        "qemu-test",
        BTreeMap::from([(String::from("control"), 1)]),
        scenario_artifact.payload_schema(),
        max_attempts,
    )
    .expect("lineage");
    let policy = CampaignPolicy::new(
        CampaignPolicy::identity(
            scenario_artifact.scenario(),
            CampaignSeed::from_bytes([7; 32]),
            CampaignMode::Strict,
            explorer,
        ),
        CampaignPolicy::rules(
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeSet::new(),
            FairnessPolicy::new(0, 0).expect("fairness"),
            RetentionPolicy::new(true, 1, true, true),
            true,
        ),
    )
    .expect("policy");
    let created = repository
        .create(name, &lineage, &policy, &BTreeMap::new())
        .expect("create campaign");
    let granted = repository
        .apply_control(
            name,
            &ControlRequest {
                command: CampaignCommandId::from_hash(CampaignHash::derive(
                    &format!("{command_prefix}-budget.v1"),
                    name.as_bytes(),
                )),
                expected_snapshot: created.snapshot_id(),
                action: CampaignControlAction::GrantBudget(
                    crucible_campaign::BudgetGrant::new(0, 1).expect("attempt grant"),
                ),
            },
        )
        .expect("grant campaign budget");
    repository
        .apply_control(
            name,
            &ControlRequest {
                command: CampaignCommandId::from_hash(CampaignHash::derive(
                    &format!("{command_prefix}-resume.v1"),
                    name.as_bytes(),
                )),
                expected_snapshot: granted.new_snapshot,
                action: CampaignControlAction::Resume,
            },
        )
        .expect("resume campaign");
    let attempt = repository
        .admit_initial_discovery_if_ready(name)
        .expect("initial discovery admission")
        .expect("initial discovery attempt");

    (lineage, attempt, configuration_content)
}

pub(super) fn crucible_discovery_attempt_fixture(
    repository: &CampaignRepository,
    name: &str,
) -> (CampaignLineage, AttemptId, ConfigurationArtifactId) {
    let world = World::from_nodes_and_links(Vec::new(), Vec::new()).expect("empty world");
    let scenario = ScenarioDefForm::from_components(
        &world,
        &Plan::empty(),
        &Properties::empty(),
        Seed::from_u64(7),
    )
    .expect("minimal scenario");
    let configuration = Configuration::genesis(scenario.scenario_def());
    let widening = ProgressiveWideningPolicy::new(
        ExactRational::new(1, 1).expect("rational"),
        ExactRational::new(1, 2).expect("rational"),
        1,
        100,
        1,
    )
    .expect("widening");
    discovery_attempt_fixture(
        repository,
        name,
        &scenario,
        &configuration.schedule,
        ExplorerPolicy::TreeSearch {
            widening: Some(widening),
            puct: PuctPolicy::new(1_000_000, 1, 0),
        },
        1,
        "crucible.test.capture-promotion",
    )
}

pub(super) fn production_discovery_attempt_fixture(
    repository: &CampaignRepository,
    name: &str,
    production: &AuthenticatedProductionCheckpointCodecFixture,
) -> (CampaignLineage, AttemptId) {
    let (lineage, attempt, _) = discovery_attempt_fixture(
        repository,
        name,
        production.source(),
        &production.configuration().schedule,
        ExplorerPolicy::Exhaustive {
            maximum_cardinality: 1,
        },
        4,
        "crucible.test.production-promotion",
    );
    (lineage, attempt)
}

pub(super) fn paused_recovery_for_checkpoint(
    request: &SubmitAttemptRequest,
    execution: ExecutionId,
    checkpoint: ExactCheckpointId,
) -> crate::PausedCheckpointPromotionRecovery {
    let key = AttemptExecutionKey::new(request.lineage(), request.attempt());
    let state = AttemptRuntimeState::Paused {
        execution_basis: request.execution_basis_digest(),
        origin: crate::AttemptExecutionOrigin::Initial,
        daemon_epoch: request.daemon_epoch(),
        execution,
        checkpoint,
        phase: crate::PausedCheckpointPhase::Raw,
        promotion_basis: Some(CheckpointPromotionExecutionBasis::new_for_start_mode(
            request.resources(),
            request.retention(),
            request.start_mode(),
            request.retention_policy(),
        )),
    };
    let mut ledger = MemoryAssignmentLedger::default();
    assert_eq!(
        ledger
            .compare_exchange_attempt(key, None, Some(state))
            .expect("seed paused promotion"),
        AttemptStateCas::Advanced
    );
    let supervisor = LocalExecutorSupervisor::new(
        ledger,
        AllowAllAttemptAdmission,
        request.daemon_epoch(),
        ExecutorCapacity::new(1, 1, 1024 * 1024 * 1024, 2 * 1024 * 1024 * 1024, 10_000)
            .expect("capacity"),
    );
    supervisor
        .paused_checkpoint_promotion_recovery(key)
        .expect("load paused recovery")
        .expect("paused recovery")
}

pub(super) fn raw_pause_recovery_for_request(
    request: &SubmitAttemptRequest,
    identity_byte: u8,
) -> crate::PausedCheckpointPromotionRecovery {
    let execution = ExecutionId::from_bytes([identity_byte; 16]).expect("execution");
    let checkpoint = ExactCheckpointId::parse(&format!(
        "crucible.executor.exact-checkpoint-root@exact-manifest.5.{}",
        format!("{identity_byte:02x}").repeat(32)
    ))
    .expect("checkpoint");
    paused_recovery_for_checkpoint(request, execution, checkpoint)
}

pub(super) fn campaign_attempt_fixture(
    repository: &CampaignRepository,
    name: &str,
) -> (
    CampaignLineage,
    CampaignPolicy,
    BranchRequest,
    crucible_campaign::AttemptAdmissionResult,
    ObservationCandidate,
) {
    let scenario_form = minimal_campaign_scenario();
    let widening = ProgressiveWideningPolicy::new(
        ExactRational::new(1, 1).expect("rational"),
        ExactRational::new(1, 2).expect("rational"),
        1,
        100,
        1,
    )
    .expect("widening");

    campaign_attempt_fixture_with_policy(
        repository,
        name,
        scenario_form,
        ExplorerPolicy::TreeSearch {
            widening: Some(widening),
            puct: PuctPolicy::new(1_000_000, 1, 0),
        },
        BTreeMap::new(),
        InterventionLearningPolicy::Exclude,
        BranchBudget::new(2, 2).expect("branch budget"),
    )
}

pub(super) fn campaign_attempt_fixture_with_policy(
    repository: &CampaignRepository,
    name: &str,
    scenario_form: ScenarioDefForm,
    explorer: ExplorerPolicy,
    objectives: BTreeMap<String, Objective>,
    intervention_learning: InterventionLearningPolicy,
    branch_budget: BranchBudget,
) -> (
    CampaignLineage,
    CampaignPolicy,
    BranchRequest,
    crucible_campaign::AttemptAdmissionResult,
    ObservationCandidate,
) {
    let scenario_artifact =
        encode_crucible_scenario_artifact(&scenario_form).expect("scenario artifact");
    let scenario = scenario_artifact.scenario();
    let scenario_content = repository
        .publish_scenario_artifact(
            scenario,
            scenario_artifact.payload_schema(),
            scenario_artifact.payload().to_vec(),
        )
        .expect("scenario artifact");
    let genesis_configuration = Configuration::genesis(scenario_form.scenario_def());
    let genesis_artifact =
        encode_crucible_configuration_artifact(&scenario_artifact, &genesis_configuration.schedule)
            .expect("genesis configuration artifact");
    let genesis = genesis_artifact.configuration();
    let genesis_content = repository
        .publish_configuration_artifact(
            scenario,
            scenario_content,
            genesis,
            genesis_artifact.payload_schema(),
            genesis_artifact.payload().to_vec(),
        )
        .expect("genesis artifact");
    let lineage = CampaignLineage::new(
        scenario,
        scenario_content,
        genesis,
        genesis_content,
        "crucible-v1",
        "qemu-build-v1",
        BTreeMap::from([(String::from("control"), 1)]),
        scenario_artifact.payload_schema(),
        1,
    )
    .expect("lineage");
    let policy = CampaignPolicy::new(
        CampaignPolicy::identity(
            scenario,
            CampaignSeed::from_bytes([7; 32]),
            CampaignMode::Strict,
            explorer,
        ),
        CampaignPolicy::rules(
            BTreeMap::new(),
            objectives,
            BTreeMap::new(),
            BTreeSet::new(),
            FairnessPolicy::new(0, 0).expect("fairness"),
            RetentionPolicy::new(true, 1, true, true),
            true,
        ),
    )
    .expect("policy");
    let policy = match intervention_learning {
        InterventionLearningPolicy::Exclude => policy,
        InterventionLearningPolicy::IncludeInGuidance => policy
            .with_intervention_learning_policy(intervention_learning)
            .expect("intervention-guided fixture policy"),
    };
    let created = repository
        .create(name, &lineage, &policy, &BTreeMap::new())
        .expect("create campaign");
    repository
        .apply_control(
            name,
            &crucible_campaign::ControlRequest {
                command: CampaignCommandId::from_hash(CampaignHash::derive(
                    "crucible.test.executor-flight.budget.v1",
                    name.as_bytes(),
                )),
                expected_snapshot: created.snapshot_id(),
                action: CampaignControlAction::GrantBudget(
                    crucible_campaign::BudgetGrant::new(2, 2).expect("campaign allowance"),
                ),
            },
        )
        .expect("fund campaign");
    let created = repository.head(name).expect("funded head");

    let domain = ChoiceDomain::Boolean(BooleanDomain::new(1).expect("boolean domain"));
    let declaration = SelectableDeclaration::new(
        "product.executor-flight",
        ChoiceSource::Workload {
            producer: String::from("executor-flight"),
        },
        domain.clone(),
        ChoiceValue::Boolean(false),
        ChoiceClassContext::new(BTreeSet::from([String::from("executor-flight")]))
            .expect("choice class"),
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
        scenario,
        &declaration,
        &domain,
        ChoiceCoordinate {
            scheduler: CampaignHash::derive("crucible.test.executor-flight.scheduler.v1", b"s"),
            producer: CampaignHash::derive("crucible.test.executor-flight.producer.v1", b"p"),
        },
        "executor-flight",
        None,
    )
    .expect("opportunity");
    repository
        .publish_choice_opportunity(&opportunity)
        .expect("publish opportunity");
    let discovered = repository
        .discover_operator_choice_opportunity(
            name,
            created.snapshot_id(),
            genesis_content,
            opportunity.id().expect("opportunity id"),
        )
        .expect("discover opportunity");
    let request = BranchRequest::new(
        BranchRequest::identity(
            opportunity.branch_point_id(genesis),
            genesis_content,
            opportunity.id().expect("opportunity id"),
            domain.id().expect("domain id"),
        ),
        CandidateSource::finite(BTreeSet::from([
            ChoiceValue::Boolean(false),
            ChoiceValue::Boolean(true),
        ]))
        .expect("finite source"),
        BranchRequestCause::Operator(CampaignCommandId::from_hash(CampaignHash::derive(
            "crucible.test.executor-flight.branch.v1",
            b"branch",
        ))),
        branch_budget,
        StopCondition::NextChoice,
    )
    .expect("branch request");
    let requested = repository
        .submit_operator_branch_request(name, discovered.new_snapshot, &request)
        .expect("submit branch request");
    let request_head = repository.head(name).expect("request head");
    let proposal = Proposal::new(
        request.branch_point(),
        request.id().expect("request id"),
        request.domain(),
        ChoiceValue::Boolean(false),
        policy.id().expect("policy id"),
        None,
        1,
        request_head
            .snapshot()
            .planning_view()
            .id()
            .expect("planning view"),
    )
    .expect("proposal");
    let proposed = repository
        .issue_proposal(name, requested.new_snapshot, &proposal)
        .expect("issue proposal");
    let selection = Selection::new_campaign_branch(
        &opportunity,
        &domain,
        proposal.value().clone(),
        request.branch_point(),
    )
    .expect("selection");
    let SelectionOrigin::CampaignBranch { edge, .. } = selection.origin() else {
        panic!("campaign branch selection")
    };
    let path = BranchPath::new(vec![BranchPathSegment::new(request.branch_point(), edge)])
        .expect("branch path");
    let attempt = Attempt::new(
        AttemptStart::Branch {
            edge,
            parent: request.parent(),
            selection: selection.id().expect("selection id"),
        },
        path.id().expect("path id"),
        request.stop().clone(),
    )
    .expect("attempt");
    let admitted = repository
        .admit_proposal(
            name,
            proposed.new_snapshot,
            proposed.proposal,
            &selection,
            &path,
            &attempt,
        )
        .expect("admit proposal");

    let child = ConfigurationId::from_hash(CampaignHash::derive(
        "crucible.test.executor-flight.child.v1",
        name.as_bytes(),
    ));
    let child_artifact =
        ConfigurationArtifact::new(scenario, scenario_content, child, 1, b"child".to_vec())
            .expect("child artifact");
    let measurements = MeasurementSet::from_evaluation(
        CampaignHash::derive(
            "crucible.test.measurement-definitions.v1",
            b"executor flight",
        ),
        1,
        CampaignHash::derive(
            "crucible.test.measurement-evaluation.v1",
            b"executor flight",
        ),
        b"executor flight".to_vec(),
        BTreeSet::new(),
    )
    .expect("measurements");
    let properties = PropertyVerdictSet::new(BTreeMap::new()).expect("properties");
    let coverage = CoverageProjection::new(BTreeSet::new(), BTreeSet::new()).expect("coverage");
    let observation = Observation::new(
        admitted.attempt,
        Observation::outcome(
            child,
            child_artifact.id().expect("child artifact id"),
            path.id().expect("path id"),
            StopOutcome::Reached(StopCondition::NextChoice),
            measurements.id().expect("measurement id"),
            properties.id().expect("properties id"),
            coverage.id().expect("coverage id"),
        ),
        BTreeSet::from([opportunity.id().expect("opportunity id")]),
    )
    .expect("observation");
    let candidate = ObservationCandidate::new(
        child_artifact,
        measurements,
        properties,
        coverage,
        vec![
            crucible_campaign::ChoiceDiscovery::new(declaration, domain, opportunity)
                .expect("choice discovery"),
        ],
        observation,
    )
    .expect("observation candidate");
    (lineage, policy, request, admitted, candidate)
}

pub(super) fn minimal_campaign_scenario() -> ScenarioDefForm {
    let world = World::from_nodes_and_links(Vec::new(), Vec::new()).expect("empty world");
    ScenarioDefForm::from_components(
        &world,
        &Plan::empty(),
        &Properties::empty(),
        Seed::from_u64(9),
    )
    .expect("minimal scenario")
}

pub(super) fn beam_objective_scenario() -> ScenarioDefForm {
    let base = crucible_engine::happy_path_scenario()
        .expect("happy-path scenario")
        .scenario;
    let node = base
        .world()
        .vm_nodes()
        .first()
        .expect("happy-path VM")
        .id
        .clone();
    let measurements = MeasurementDefinitions::new(
        base.world(),
        base.plan(),
        base.properties(),
        vec![MeasurementDefinition {
            id: MeasurementId::parse("beam-window").expect("measurement ID"),
            begin: BoundarySelector::ScenarioGenesis,
            end: BoundarySelector::SchedulerQuiescence,
            timeout: None,
            cohort: CohortPolicy::All(vec![node]),
            metrics: vec![MetricDefinition {
                id: MetricId::parse("scheduler-events").expect("metric ID"),
                value_type: MetricValueType::UnsignedInteger,
                unit: UnitId::parse("events").expect("unit ID"),
                source: MetricSource::SchedulerEventCount,
                aggregation: Aggregation::Count,
            }],
        }],
    )
    .expect("Beam measurement definitions");

    ScenarioDefForm::from_components_with_measurements_and_app_random_draw_cap(
        base.world(),
        base.plan(),
        base.properties(),
        &measurements,
        base.seed(),
        base.app_random_draw_cap(),
    )
    .expect("Beam objective scenario")
}

pub(super) fn pool<W>(
    epoch: DaemonEpoch,
    workers: Vec<W>,
) -> LocalExecutorWorkerPool<MemoryAssignmentLedger, AllowAllAttemptAdmission>
where
    W: LocalAttemptWorker + Send + 'static,
{
    LocalExecutorWorkerPool::start(capability(epoch), store(), checkpoint_store(), workers)
        .expect("worker pool")
}

pub(super) fn managed_executor_endpoint(
    label: &str,
) -> (
    tempfile::TempDir,
    std::path::PathBuf,
    crate::ManagedExecutorLoopbackListener,
    UnixPeerExecutorIdentity,
) {
    let directory = tempfile::tempdir().expect("endpoint directory");
    let socket = directory.path().join(format!("{label}.sock"));
    let user_id = rustix::process::geteuid().as_raw();
    let group_id = rustix::process::getegid().as_raw();
    let listener = ExecutorLoopbackEndpointConfig::new(&socket, user_id, group_id, 0o600)
        .expect("endpoint configuration")
        .bind()
        .expect("managed endpoint");
    (
        directory,
        socket,
        listener,
        UnixPeerExecutorIdentity::new(user_id, group_id),
    )
}

pub(super) fn wait_for_delayed_worker(
    state: &SharedDelayedCancellationState,
    predicate: impl Fn(&DelayedCancellationState) -> bool,
) {
    let (state, changed) = state.as_ref();
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut state = state.lock().expect("delayed worker state");
    while !predicate(&state) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(!remaining.is_zero(), "delayed worker timed out");
        let (next, timeout) = changed
            .wait_timeout(state, remaining)
            .expect("delayed worker wake");
        state = next;
        assert!(
            !timeout.timed_out() || predicate(&state),
            "delayed worker timed out"
        );
    }
}

pub(super) fn checkpoint_store() -> Arc<ExactCheckpointStore> {
    Arc::new(
        ExactCheckpointStore::new(Arc::new(TestDurableBackend::new()), 1024 * 1024)
            .expect("durable exact-checkpoint store"),
    )
}

pub(super) fn promotion_process_fixture(
    checkpoints: Arc<ExactCheckpointStore>,
) -> (
    SharedExecutor<MemoryAssignmentLedger, AllowAllAttemptAdmission>,
    CheckpointPromotionRestartWork,
    PreparedPausedCheckpointPromotion,
    ExactCheckpointId,
) {
    let fixture = crate::prepare_repository_promotion_fixture(&checkpoints);
    let crate::RepositoryPromotionFixture {
        prepared,
        key,
        state,
        daemon_epoch,
        capacity,
        ..
    } = fixture;
    let raw = prepared.source();
    let mut ledger = MemoryAssignmentLedger::default();
    assert_eq!(
        ledger
            .compare_exchange_attempt(key, None, Some(state))
            .expect("seed promotion process fixture"),
        AttemptStateCas::Advanced
    );
    let supervisor =
        LocalExecutorSupervisor::new(ledger, AllowAllAttemptAdmission, daemon_epoch, capacity);
    let recovery = supervisor
        .paused_checkpoint_promotion_recovery(key)
        .expect("load promotion process fixture")
        .expect("raw promotion process fixture");
    let resources = AttemptResourceLimits::new(1, 64 * 1024 * 1024, 0, 1_000)
        .expect("promotion fixture resource ceiling");
    let executor = LocalExecutorCapabilityService::new(
        supervisor,
        description_with_limits(daemon_epoch, 1, resources),
    )
    .expect("promotion fixture capability");
    let shared = SharedExecutor::new(executor, checkpoints, 1, 1, Vec::new(), None, None);

    (
        shared,
        CheckpointPromotionRestartWork::Paused(recovery),
        prepared,
        raw,
    )
}

pub(super) fn capability(
    epoch: DaemonEpoch,
) -> LocalExecutorCapabilityService<MemoryAssignmentLedger, AllowAllAttemptAdmission> {
    let supervisor = LocalExecutorSupervisor::new(
        MemoryAssignmentLedger::default(),
        AllowAllAttemptAdmission,
        epoch,
        capacity(),
    );
    LocalExecutorCapabilityService::new(supervisor, description(epoch))
        .expect("matching capability service")
}

pub(super) fn store() -> CampaignExecutorStore {
    CampaignExecutorStore::new(Arc::new(CampaignRepository::new(
        Arc::new(MemoryBlobBackend::new("executor-pool", u64::MAX)),
        Arc::new(MemoryRefBackend::new()),
    )))
}

pub(super) fn capacity() -> ExecutorCapacity {
    ExecutorCapacity::new(1, 2, 4096, 8192, 64).expect("capacity")
}

pub(super) fn description(epoch: DaemonEpoch) -> ExecutorDescription {
    description_with_slots(epoch, 1)
}

pub(super) fn description_with_slots(
    epoch: DaemonEpoch,
    maximum_slots: u32,
) -> ExecutorDescription {
    description_with_limits(
        epoch,
        maximum_slots,
        AttemptResourceLimits::new(2, 4096, 8192, 64).expect("resource ceiling"),
    )
}

pub(super) fn description_with_limits(
    epoch: DaemonEpoch,
    maximum_slots: u32,
    resource_ceiling: AttemptResourceLimits,
) -> ExecutorDescription {
    let compatibility = ExecutorCompatibilityProfile::new(
        "crucible-v1",
        "qemu-build-v1",
        BTreeMap::from([(String::from("control"), 1)]),
        1,
        1,
    )
    .expect("compatibility");
    let capabilities = ExecutorCapabilitySet::new(
        compatibility,
        "x86_64",
        BTreeSet::from([String::from("deterministic-tcg-v1")]),
        BTreeSet::from([ExecutorMaterializationCapability::ThinReplay]),
        maximum_slots,
        resource_ceiling,
        BTreeSet::from([CampaignHash::derive(
            "crucible.test.executor-pool-namespace.v1",
            b"local",
        )]),
    )
    .expect("capabilities");
    ExecutorDescription::new(epoch, capabilities).expect("description")
}

pub(super) fn request(epoch: DaemonEpoch, byte: u8) -> SubmitAttemptRequest {
    SubmitAttemptRequest::new(
        AssignmentId::from_bytes([byte; 16]).expect("assignment"),
        epoch,
        CampaignLineageId::parse(&typed_id(
            "crucible.campaign.lineage",
            "campaign-fact",
            crucible_campaign::CampaignRecordKind::Lineage.schema_version(),
            0x51,
        ))
        .expect("lineage"),
        AttemptId::parse(&typed_id(
            "crucible.campaign.attempt",
            "campaign-fact",
            crucible_campaign::CampaignRecordKind::Attempt.schema_version(),
            byte,
        ))
        .expect("attempt"),
        AttemptResourceLimits::new(1, 1024, 2048, 32).expect("resources"),
        ExecutionRetentionIntent::Discard,
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    )
    .expect("request")
}

pub(super) fn typed_id(tag: &str, kind: &str, schema_version: u32, byte: u8) -> String {
    format!(
        "{tag}@{kind}.{schema_version}.{}",
        format!("{byte:02x}").repeat(32)
    )
}

pub(super) fn wait_until(timeout: Duration, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !condition() {
        assert!(Instant::now() < deadline, "condition timed out");
        thread::sleep(Duration::from_millis(1));
    }
}
