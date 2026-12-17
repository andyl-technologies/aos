//! Automatic finding replay wrapper, candidate replay verdicts, and cleanup tests.

use super::*;

pub(super) fn finding_candidate_artifact(
    input: &CrucibleAttemptExecution,
) -> ConfigurationArtifact {
    let scenario = crate::encode_crucible_scenario_artifact(input.scenario())
        .expect("candidate scenario artifact");
    crate::encode_crucible_configuration_artifact(
        &scenario,
        &input.start().configuration().schedule,
    )
    .expect("candidate configuration artifact")
}

pub(super) fn finding_candidate_input_with_configuration(
    base: &CrucibleAttemptExecution,
    configuration: Configuration,
) -> CrucibleAttemptExecution {
    finding_candidate_input_with_configuration_and_stop(
        base,
        configuration,
        StopCondition::ExecutionQuanta(1),
    )
}

pub(super) fn finding_candidate_input_with_configuration_and_stop(
    base: &CrucibleAttemptExecution,
    configuration: Configuration,
    stop: StopCondition,
) -> CrucibleAttemptExecution {
    let scenario = crate::encode_crucible_scenario_artifact(base.scenario())
        .expect("candidate scenario artifact");
    let configuration_artifact =
        crate::encode_crucible_configuration_artifact(&scenario, &configuration.schedule)
            .expect("candidate configuration artifact");
    let attempt = Attempt::new(
        AttemptStart::Discover {
            configuration: configuration_artifact
                .id()
                .expect("candidate configuration ID"),
        },
        base.path().id().expect("candidate path ID"),
        stop,
    )
    .expect("candidate attempt");
    CrucibleAttemptExecution::from_test_parts(
        base.lineage().clone(),
        base.scenario().clone(),
        attempt,
        base.path().clone(),
        CrucibleResolvedAttemptStart::Discover { configuration },
    )
}

pub(super) fn owned_finding_candidate(
    input: &CrucibleAttemptExecution,
    discovery: ChoiceDiscovery,
    selection: Selection,
    property: &str,
) -> ObservationCandidate {
    let child = finding_candidate_artifact(input);
    let measurements = MeasurementSet::from_evaluation(
        CampaignHash::derive("crucible.test.measurement-definitions.v1", b"owned finding"),
        1,
        CampaignHash::derive("crucible.test.measurement-evaluation.v1", b"owned finding"),
        b"owned finding".to_vec(),
        BTreeSet::new(),
    )
    .expect("owned measurements");
    let properties = PropertyVerdictSet::new(BTreeMap::from([(
        property.to_owned(),
        PropertyEvidence::new(PropertyVerdict::Failed, BTreeSet::new())
            .expect("owned failed property"),
    )]))
    .expect("owned properties");
    let coverage =
        CoverageProjection::new(BTreeSet::new(), BTreeSet::new()).expect("owned coverage");
    let opportunity = discovery.opportunity().id().expect("opportunity ID");
    let observation = Observation::new(
        input.attempt().id().expect("candidate attempt ID"),
        Observation::outcome(
            child.configuration(),
            child.id().expect("candidate child ID"),
            input.path().id().expect("candidate path ID"),
            StopOutcome::AssertionFailure(property.to_owned()),
            measurements.id().expect("owned measurement ID"),
            properties.id().expect("owned property ID"),
            coverage.id().expect("owned coverage ID"),
        ),
        BTreeSet::from([opportunity]),
    )
    .expect("owned observation");
    ObservationCandidate::new(
        child,
        measurements,
        properties,
        coverage,
        vec![discovery],
        observation,
    )
    .expect("owned observation candidate")
    .with_produced_selections(vec![selection])
    .expect("owned produced selection")
}

fn assert_composed_candidate_replay_retains_choice_and_measurement(
    input: CrucibleAttemptExecution,
    discovery: ChoiceDiscovery,
    selection: Selection,
    assertion: &AssertionId,
) {
    let provisional_candidate = FindingReproductionArtifact::capture(
        FindingDiscoveryPath::StateSpaceSearch,
        crucible_engine::ContentHash::from_bytes(b"composed-exact-candidate"),
        input.scenario(),
        input.start().configuration(),
    )
    .expect("candidate reproduction");
    let owned = owned_finding_candidate(
        &input,
        discovery.clone(),
        selection.clone(),
        assertion.name.as_str(),
    );
    let store = CampaignExecutorStore::new(Arc::new(CampaignRepository::new(
        Arc::new(MemoryBlobBackend::new("composed-exact-candidate", u64::MAX)),
        Arc::new(MemoryRefBackend::new()),
    )));
    let final_event = SchedulerEventLogEntry::assertion_state_observation(
        1,
        VirtualTime { ticks: 1 },
        assertion.clone(),
        AssertionPhase::Violated,
    );
    let decisions = input
        .start()
        .configuration()
        .schedule
        .decisions()
        .iter()
        .cloned()
        .collect();
    let mut runner = QemuFreshExecutionRunner::new(
        BoundaryCaptureLifecycleFactory {
            captured: Arc::new(Mutex::new(Vec::new())),
            final_events: vec![final_event],
            replay_decisions: decisions,
            terminal_failure: false,
            terminal_marker: None,
        },
        QemuFreshModeledDriver::new(),
    );
    // Initial reproduction and two original-plus-candidate minimization passes
    // each consume one quantum at their declared stop.
    let context = context(resources(5), ExecutionCancellation::default());
    let target_signature =
        crate::automatic_finding_runner::automatic_finding_signature(&input, &owned)
            .expect("candidate target signature")
            .expect("failed-property target signature");

    let outcome = crate::automatic_finding_runner::replay_candidate(
        &store,
        &mut runner,
        &input,
        &provisional_candidate,
        &owned,
        &target_signature,
        &context,
    )
    .expect("composed exact candidate replay");
    let AutomaticFindingReplayOutcome::Observed {
        evidence,
        measurement_replay_evidence,
        ..
    } = &outcome
    else {
        panic!("exact candidate must reach its semantic boundary")
    };
    assert!(evidence.signature().is_some());
    assert_eq!(evidence.opportunities(), &[discovery.opportunity().clone()]);
    assert_eq!(evidence.selections(), &[selection]);
    assert_eq!(measurement_replay_evidence.len(), 1);
    assert_eq!(
        measurement_replay_evidence[0].configuration(),
        evidence.configuration().configuration()
    );
    let triage = outcome
        .triage_evidence()
        .expect("exact property replay must retain full triage evidence");
    assert_eq!(triage.finding(), &provisional_candidate);
    assert!(matches!(
        triage.failure(),
        crucible_engine::FailureClusterReportFailure::Property(_)
    ));
    assert!(!triage.causal_entries().is_empty());
    assert!(triage.recorded_event_frames().is_empty());

    let signature = outcome
        .signature()
        .expect("exact property replay signature")
        .clone();
    let candidate = FindingReproductionArtifact::capture(
        FindingDiscoveryPath::StateSpaceSearch,
        crucible_engine::ContentHash {
            bytes: signature.fingerprint().as_bytes(),
        },
        input.scenario(),
        input.start().configuration(),
    )
    .expect("signature-bound candidate reproduction");

    let mut transcript = CrucibleFindingReplayTranscript::new();
    transcript
        .record_minimization_outcome(&provisional_candidate, outcome.clone())
        .expect("journal composed minimization replay");
    transcript
        .record_verification_outcome_with_acceptance(&provisional_candidate, outcome, true)
        .expect("journal composed verification replay");

    let minimization_target = signature.clone();
    let prepared =
        crate::crucible_artifact::prepare_automatic_signature_preserving_finding_with_outcomes(
            PreparedSemanticAttemptResult::new(owned.clone(), Vec::new(), None)
                .expect("prepared composed observation"),
            crate::crucible_artifact::AutomaticFindingPreparation {
                signature,
                finding: &candidate,
                exact_pins: FindingExactPins::default(),
                exact_retention: crate::crucible_artifact::test_disabled_finding_exact_retention()
                    .expect("test disabled finding retention"),
                seed: Seed::from_bytes([0x75; 32]),
            },
            |replay_candidate| {
                let decisions = replay_candidate
                    .artifact
                    .schedule()
                    .decisions()
                    .iter()
                    .cloned()
                    .collect::<VecDeque<_>>();
                let final_event = SchedulerEventLogEntry::assertion_state_observation(
                    1,
                    VirtualTime { ticks: 1 },
                    assertion.clone(),
                    AssertionPhase::Violated,
                );
                let mut replay_runner = QemuFreshExecutionRunner::new(
                    BoundaryCaptureLifecycleFactory {
                        captured: Arc::new(Mutex::new(Vec::new())),
                        final_events: vec![final_event],
                        replay_decisions: decisions,
                        terminal_failure: false,
                        terminal_marker: None,
                    },
                    QemuFreshModeledDriver::new(),
                );
                Ok(crate::automatic_finding_runner::replay_candidate(
                    &store,
                    &mut replay_runner,
                    &input,
                    replay_candidate,
                    &owned,
                    &minimization_target,
                    &context,
                )
                .expect("production candidate replay during automatic minimization"))
            },
        )
        .expect("prepare production rich finding closure");
    assert_eq!(context.consumed_execution_quanta(), 5);
    let durable_bytes = prepared
        .canonical_bytes()
        .expect("encode rich prepared result");
    let decoded = PreparedSemanticAttemptResult::from_canonical_bytes(&durable_bytes)
        .expect("decode rich prepared result after restart");
    let finding = decoded.finding().expect("decoded rich finding");
    let triage_ids = finding
        .bundle()
        .triage_evidence()
        .expect("candidate bundle v2 triage evidence");
    assert_eq!(finding.bundle().schema_version(), 7);
    assert_eq!(
        triage_ids.minimization_original(),
        triage_ids.verification_original(),
        "independent original replays must retain identical native evidence",
    );
    assert_eq!(
        triage_ids.minimization_selected(),
        triage_ids.verification_selected(),
        "independent selected replays must retain identical native evidence",
    );
}

#[test]
fn automatic_wrapper_retains_supplemental_violation_when_offline_source_also_fails() {
    const PROPERTY: &str = "supplemental-collision";
    const NAMED_PREDICATE: &str = "supplemental-truth";

    let world = World::from_nodes_and_links(Vec::new(), Vec::new()).expect("empty World");
    let properties = Properties::from_assertions_for_world(
        &world,
        vec![AssertionDef {
            id: AssertionId::from_name(PROPERTY),
            message: String::from("supplemental collision failed"),
            property: Property::Always {
                predicate: Predicate::named(NAMED_PREDICATE),
            },
        }],
    )
    .expect("supplemental collision properties");
    let scenario = ScenarioDefForm::from_components(
        &world,
        &Plan::empty(),
        &properties,
        Seed::from_u64(0x005a_771e),
    )
    .expect("supplemental collision scenario");
    let input = modeled_fresh_runner_input_for_scenario(
        scenario.clone(),
        StopCondition::ExecutionQuanta(1),
    );
    let decision = Decision::RngDraw(RngDecision::ordinal(
        RngStreamId::from_name("supplemental-collision"),
        0,
        1,
    ));
    let finding_configuration = accepted_step(input.start().configuration(), decision.clone());
    let source = GuardedCampaignFindingOracleSource::new(
        ScenarioDefId::from_hash(CampaignHash::from_bytes(scenario.id().bytes)),
        "application/vnd.crucible.test-named-truth+binary",
        b"supplemental-truth=false".to_vec(),
    )
    .expect("supplemental source");
    let source_id = source.content_id();
    let oracle = Arc::new(NamedSupplementalFindingOracle {
        scenario: scenario.clone(),
        source,
        truths: SearchScheduleNamedPredicateTruths::new().with_truth(
            SearchScheduleNamedPredicateKey::new(NAMED_PREDICATE, Vec::new()),
            false,
        ),
    });
    let expected_finding = oracle
        .evaluate(&finding_configuration)
        .expect("evaluate supplemental collision")
        .expect("supplemental collision must fail");
    let oracle: Arc<dyn GuardedCampaignFindingOracle> = oracle;

    let repository = Arc::new(CampaignRepository::new(
        Arc::new(MemoryBlobBackend::new("supplemental-wrapper", u64::MAX)),
        Arc::new(MemoryRefBackend::new()),
    ));
    let artifacts = crate::CrucibleCampaignArtifactStore::new(Arc::clone(&repository));
    artifacts
        .import_scenario(&scenario)
        .expect("publish supplemental scenario");
    let store = CampaignExecutorStore::new(Arc::clone(&repository));
    store
        .publish_executor_trace_leaf(source_id, 1, oracle.source().canonical_bytes().as_slice())
        .expect("publish supplemental source");
    let configuration = artifacts
        .import_configuration(&scenario, &input.start().configuration().schedule)
        .expect("publish supplemental start configuration");
    let policy = CampaignPolicy::new(
        CampaignPolicy::identity(
            input.lineage().scenario(),
            CampaignSeed::from_bytes([0x5a; 32]),
            CampaignMode::Strict,
            ExplorerPolicy::Exhaustive {
                maximum_cardinality: 1,
            },
        ),
        CampaignPolicy::rules(
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeSet::new(),
            FairnessPolicy::new(0, 0).expect("supplemental fairness policy"),
            RetentionPolicy::new(true, 1, true, true),
            true,
        ),
    )
    .expect("supplemental campaign policy");
    let created = repository
        .create(
            "supplemental-wrapper",
            input.lineage(),
            &policy,
            &BTreeMap::new(),
        )
        .expect("create supplemental campaign");
    let resumed = repository
        .apply_control(
            "supplemental-wrapper",
            &ControlRequest {
                command: CampaignCommandId::from_hash(CampaignHash::derive(
                    "test",
                    b"resume-supplemental-wrapper",
                )),
                expected_snapshot: created.snapshot_id(),
                action: CampaignControlAction::Resume,
            },
        )
        .expect("resume supplemental campaign");
    let funded = repository
        .apply_control(
            "supplemental-wrapper",
            &ControlRequest {
                command: CampaignCommandId::from_hash(CampaignHash::derive(
                    "test",
                    b"fund-supplemental-wrapper",
                )),
                expected_snapshot: resumed.new_snapshot,
                action: CampaignControlAction::GrantBudget(
                    BudgetGrant::new(0, 1).expect("supplemental attempt grant"),
                ),
            },
        )
        .expect("fund supplemental campaign");
    let admitted = repository
        .submit_discovery_request(
            "supplemental-wrapper",
            &DiscoveryRequest::new(
                CampaignCommandId::from_hash(CampaignHash::derive(
                    "test",
                    b"discover-supplemental-wrapper",
                )),
                funded.new_snapshot,
                configuration,
                StopCondition::ExecutionQuanta(1),
            )
            .expect("supplemental discovery request"),
        )
        .expect("admit supplemental discovery");
    assert_eq!(
        admitted.attempt,
        input.attempt().id().expect("supplemental input attempt ID")
    );
    let retention_policy = repository
        .attempt_retention_policy_basis_at(admitted.new_snapshot, admitted.attempt)
        .expect("supplemental attempt retention policy basis");

    let replay_decisions = VecDeque::from([decision]);
    let main = QemuFreshExecutionRunner::new(
        BoundaryCaptureLifecycleFactory {
            captured: Arc::new(Mutex::new(Vec::new())),
            final_events: vec![SchedulerEventLogEntry::assertion_state_observation(
                1,
                VirtualTime { ticks: 1 },
                AssertionId::from_name(PROPERTY),
                AssertionPhase::Violated,
            )],
            replay_decisions: replay_decisions.clone(),
            terminal_failure: false,
            terminal_marker: None,
        },
        QemuFreshSupplementalModeledDriver::new(Some(Arc::clone(&oracle))),
    );
    // Each pass reaches its declared one-quantum stop before final assertion
    // drain, including the empty selected schedule.
    let replay_final_events = [1; 4]
        .into_iter()
        .map(|sequence| {
            vec![SchedulerEventLogEntry::assertion_state_observation(
                sequence,
                VirtualTime { ticks: sequence },
                AssertionId::from_name(PROPERTY),
                AssertionPhase::Violated,
            )]
        })
        .collect::<VecDeque<_>>();
    let replay = QemuFreshExecutionRunner::new(
        SequencedBoundaryCaptureLifecycleFactory {
            captured: Arc::new(Mutex::new(Vec::new())),
            final_events: replay_final_events,
            replay_decisions,
        },
        QemuFreshSupplementalModeledDriver::new(Some(oracle)),
    );
    let mut runner = crate::AutomaticFindingExecutionRunner::new(
        store.clone(),
        crate::automatic_finding_runner::test_finding_exact_retention_source(),
        main,
        replay,
    );

    let execution_context = AttemptExecutionContext::new(
        resources(64),
        ExecutionRetentionIntent::Discard,
        ExecutionCancellation::default(),
        ExecutionCheckpointRequest::default(),
        crucible_campaign::AttemptRetentionPolicyDisposition::Required(retention_policy),
    );
    let outcome = runner
        .execute(&input, &execution_context)
        .expect("automatic supplemental finding wrapper");
    let AttemptExecutionProduct::PreparedSemantic(result) = outcome.product() else {
        panic!("supplemental finding must produce a prepared semantic result")
    };
    let property = result
        .observation()
        .properties()
        .properties()
        .get(PROPERTY)
        .expect("supplemental property verdict");
    assert_eq!(property.verdict(), PropertyVerdict::Failed);
    assert_eq!(property.evidence(), &BTreeSet::from([source_id]));

    let finding = result
        .finding()
        .expect("supplemental finding must survive private minimization");
    assert_eq!(finding.bundle().schema_version(), 7);
    crate::executor_worker::publish_prepared_semantic_attempt_result(
        &store,
        crate::automatic_finding_runner::test_finding_exact_retention_source().as_ref(),
        result,
    )
    .expect("publish supplemental prepared result");
    let triage = finding
        .bundle()
        .triage_evidence()
        .expect("supplemental finding triage set");
    let retained = repository
        .load_finding_triage_replay_evidence(triage.minimization_original())
        .expect("load supplemental triage evidence");
    let reproduction = finding.original();
    let artifact =
        crucible_engine::ReproductionArtifact::from_compact_binary(reproduction.payload())
            .expect("decode supplemental reproduction");
    let native_finding = FindingReproductionArtifact {
        discovery_path: FindingDiscoveryPath::StateSpaceSearch,
        finding_fingerprint: crucible_engine::ContentHash {
            bytes: reproduction.finding_fingerprint().as_bytes(),
        },
        configuration: crucible_engine::ContentHash {
            bytes: reproduction.configuration().as_hash().as_bytes(),
        },
        replay: artifact.replay().expect("replay supplemental reproduction"),
        artifact,
    };
    let replay = crucible_engine::FailureTriageReplayEvidence::from_compact_binary(
        native_finding,
        retained.payload(),
    )
    .expect("decode supplemental triage payload");
    let crucible_engine::FailureClusterReportFailure::Property(actual) = replay.failure() else {
        panic!("supplemental replay must retain a property violation")
    };
    let mut expected = expected_finding.violation().clone();
    expected.reproduction_artifact = replay.finding().artifact.id();
    assert_eq!(actual.violation, expected);
}

#[test]
fn finding_candidate_replay_evaluates_the_declared_stop_after_materialization() {
    let input = modeled_fresh_runner_input_for_stop(StopCondition::ExecutionQuanta(4));
    let candidate = finding_candidate_artifact(&input);
    let context = fresh_runner_context();
    let mut runner = QemuFreshExecutionRunner::new(
        BoundaryCaptureLifecycleFactory {
            captured: Arc::new(Mutex::new(Vec::new())),
            final_events: Vec::new(),
            replay_decisions: VecDeque::new(),
            terminal_failure: false,
            terminal_marker: None,
        },
        QemuFreshModeledDriver::new(),
    );

    let outcome = runner
        .replay_finding_candidate_boundary(&input, &candidate, None, &context)
        .expect("candidate boundary replay");
    let QemuFindingCandidateReplayOutcome::Observed(evidence) = outcome else {
        panic!("genesis candidate must be observable")
    };

    let (replay, measurements, final_events, _) = (*evidence).into_parts();
    assert_eq!(replay.configuration(), &candidate);
    assert_eq!(measurements.len(), 1);
    assert!(final_events.is_empty());
    assert_eq!(context.consumed_execution_quanta(), 4);
}

#[test]
fn finding_candidate_replay_continues_after_reaching_a_nonempty_schedule() {
    let input = modeled_non_genesis_fresh_runner_input_for_stop(StopCondition::ExecutionQuanta(2));
    let candidate = finding_candidate_artifact(&input);
    let context = fresh_runner_context();
    let mut runner = QemuFreshExecutionRunner::new(
        BoundaryCaptureLifecycleFactory {
            captured: Arc::new(Mutex::new(Vec::new())),
            final_events: Vec::new(),
            replay_decisions: VecDeque::from([Decision::RngDraw(RngDecision::ordinal(
                RngStreamId::from_name("fresh-runner-non-genesis"),
                0,
                7,
            ))]),
            terminal_failure: false,
            terminal_marker: None,
        },
        QemuFreshModeledDriver::new(),
    );

    let outcome = runner
        .replay_finding_candidate_boundary(&input, &candidate, None, &context)
        .expect("nonempty candidate replay");
    let QemuFindingCandidateReplayOutcome::Observed(evidence) = outcome else {
        panic!("matching nonempty candidate must be observable")
    };

    let (replay, _, _, _) = (*evidence).into_parts();
    assert_eq!(replay.configuration(), &candidate);
    assert_eq!(
        context.consumed_execution_quanta(),
        2,
        "candidate evaluation must reach the declared stop after reconstructing the schedule"
    );
}

#[test]
fn finding_candidate_replay_retains_authenticated_execution_quanta_timeout() {
    let input = modeled_non_genesis_fresh_runner_input_for_stop(StopCondition::Observation(
        ObservationCondition::SchedulerQuiescentOrExecutionQuanta {
            execution_quanta: 1,
        },
    ));
    let candidate = finding_candidate_artifact(&input);
    let mut runner = QemuFreshExecutionRunner::new(
        BoundaryCaptureLifecycleFactory {
            captured: Arc::new(Mutex::new(Vec::new())),
            final_events: Vec::new(),
            replay_decisions: VecDeque::from([Decision::RngDraw(RngDecision::ordinal(
                RngStreamId::from_name("fresh-runner-non-genesis"),
                0,
                7,
            ))]),
            terminal_failure: false,
            terminal_marker: None,
        },
        QemuFreshModeledDriver::new(),
    );

    let outcome = runner
        .replay_finding_candidate_boundary(&input, &candidate, None, &fresh_runner_context())
        .expect("execution-bound candidate replay");
    let QemuFindingCandidateReplayOutcome::Observed(evidence) = outcome else {
        panic!("execution-bound candidate must be observable")
    };
    let (_, _, _, triage) = evidence.into_parts();
    let (failures, causal_entries, _, _, _) = triage.into_parts();
    let mut timeouts = failures.iter().filter_map(|failure| match failure {
        crucible_engine::FailureClusterReportFailure::Timeout(timeout) => Some(timeout),
        crucible_engine::FailureClusterReportFailure::Property(_)
        | crucible_engine::FailureClusterReportFailure::Divergence(_)
        | crucible_engine::FailureClusterReportFailure::GuestCrash(_) => None,
    });
    let timeout = timeouts
        .next()
        .expect("execution-bound replay must retain its timeout source");
    assert!(
        timeouts.next().is_none(),
        "execution-bound replay must retain one timeout source"
    );

    assert_eq!(
        timeout.budget_kind,
        crucible_engine::FailureTimeoutBudgetKind::ExecutionQuanta
    );
    assert_eq!(timeout.configured_limit, Some(1));
    // One quantum reconstructs the candidate, then the declared one-quantum
    // attempt budget expires at the next absolute quantum.
    assert_eq!(timeout.observed_quanta, 2);
    assert!(causal_entries.iter().any(|entry| {
        entry.event_payload().kind() == "execution_budget_exhausted"
            && entry.event_payload().string("budget_kind") == Some("execution-quanta")
    }));
}

#[test]
fn property_failure_precedes_a_coincident_execution_quanta_timeout() {
    let assertion = AssertionId::from_name("coincident-timeout-safety");
    let base = modeled_assertion_candidate_input(assertion.clone(), 2);
    let decision = Decision::RngDraw(RngDecision::ordinal(
        RngStreamId::from_name("fresh-runner-non-genesis"),
        0,
        7,
    ));
    let configuration = accepted_step(base.start().configuration(), decision.clone());
    let input = finding_candidate_input_with_configuration_and_stop(
        &base,
        configuration,
        StopCondition::ExecutionQuanta(1),
    );
    let candidate = finding_candidate_artifact(&input);
    let final_event = SchedulerEventLogEntry::assertion_state_observation(
        1,
        VirtualTime { ticks: 1 },
        assertion,
        AssertionPhase::Violated,
    );
    let mut runner = QemuFreshExecutionRunner::new(
        BoundaryCaptureLifecycleFactory {
            captured: Arc::new(Mutex::new(Vec::new())),
            final_events: vec![final_event],
            replay_decisions: VecDeque::from([decision]),
            terminal_failure: false,
            terminal_marker: None,
        },
        QemuFreshModeledDriver::new(),
    );

    let outcome = runner
        .replay_finding_candidate_boundary(&input, &candidate, None, &fresh_runner_context())
        .expect("coincident property and timeout candidate replay");
    let QemuFindingCandidateReplayOutcome::Observed(evidence) = outcome else {
        panic!("coincident property and timeout candidate must be observable")
    };
    let (_, _, _, triage) = evidence.into_parts();
    let (failures, _, _, _, _) = triage.into_parts();

    assert!(
        matches!(
            failures.as_slice(),
            [
                crucible_engine::FailureClusterReportFailure::Property(_),
                crucible_engine::FailureClusterReportFailure::Timeout(_)
            ]
        ),
        "unexpected coincident failure order: {failures:?}"
    );
}

#[test]
fn composed_candidate_replay_retains_app_random_choice_and_measurement_leaf() {
    let assertion = AssertionId::from_name("app-random-candidate-safety");
    let base = modeled_assertion_candidate_input(assertion.clone(), 2);
    let selectable = AppRandomSelectable::new(
        &base.scenario().scenario_def(),
        NodeId {
            name: String::from("node-a"),
        },
        RngStreamId::for_node("finding-replay-app-random"),
        11,
        16,
    )
    .expect("app-random selectable");
    let selection = selectable
        .sampled_selection(0x1234_5678_9abc_def0)
        .expect("app-random sampled selection");
    let discovery = selectable.into_discovery().expect("app-random discovery");
    let configuration = Configuration {
        def: base.scenario().scenario_def(),
        schedule: Schedule::empty()
            .appended(Decision::Selection(SelectionDecision::new(&selection))),
    };
    let input = finding_candidate_input_with_configuration(&base, configuration);

    assert_composed_candidate_replay_retains_choice_and_measurement(
        input, discovery, selection, &assertion,
    );
}

#[test]
fn composed_candidate_replay_retains_signal_fault_choice_and_measurement_leaf() {
    let assertion = AssertionId::from_name("signal-fault-candidate-safety");
    let base = modeled_assertion_candidate_input(assertion.clone(), 2);
    let parent = Configuration::genesis(base.scenario().scenario_def());
    let choice = BindingSearchChoice {
        id: SearchChoiceId::from_content_hash(crucible_engine::ContentHash::from_bytes(
            b"finding-replay-signal-choice",
        )),
        candidates_digest: crucible_engine::ContentHash::from_bytes(
            b"finding-replay-signal-candidates",
        ),
        candidate_count: 2,
        candidate_semantics: crucible_engine::model::BindingSearchCandidateSemantics::Outcome,
        selected_index: None,
        overridden: false,
    };
    let frontier =
        SignalFaultSelectable::runtime_frontier(&parent, VirtualTime { ticks: 17 }, &choice)
            .expect("typed signal-fault frontier");
    let selectable =
        SignalFaultSelectable::from_frontier(&frontier).expect("signal-fault selectable");
    let selection = selectable
        .branch_selection(&parent, 0)
        .expect("signal-fault selection");
    let discovery = selectable.discovery().expect("signal-fault discovery");
    let configuration = selectable
        .resolve_branch(&selection)
        .expect("signal-fault branch")
        .selected()
        .clone();
    let input = finding_candidate_input_with_configuration(&base, configuration);

    assert_composed_candidate_replay_retains_choice_and_measurement(
        input, discovery, selection, &assertion,
    );
}

#[test]
fn finding_candidate_replay_reports_preserving_and_nonpreserving_verdicts() {
    let assertion = AssertionId::from_name("candidate-safety");

    for (predicate_at, expected) in [(1, PropertyVerdict::Passed), (2, PropertyVerdict::Failed)] {
        let input = modeled_assertion_candidate_input(assertion.clone(), predicate_at);
        let candidate = finding_candidate_artifact(&input);
        let final_event = SchedulerEventLogEntry::assertion_state_observation(
            1,
            VirtualTime { ticks: 1 },
            assertion.clone(),
            AssertionPhase::Satisfied,
        );
        let mut runner = QemuFreshExecutionRunner::new(
            BoundaryCaptureLifecycleFactory {
                captured: Arc::new(Mutex::new(Vec::new())),
                final_events: vec![final_event],
                replay_decisions: VecDeque::new(),
                terminal_failure: false,
                terminal_marker: None,
            },
            QemuFreshModeledDriver::new(),
        );

        let outcome = runner
            .replay_finding_candidate_boundary(&input, &candidate, None, &fresh_runner_context())
            .expect("candidate assertion replay");
        let QemuFindingCandidateReplayOutcome::Observed(evidence) = outcome else {
            panic!("materializable candidate must produce semantic evidence")
        };
        let (replay, _, final_events, _) = (*evidence).into_parts();
        let actual = replay
            .properties()
            .properties()
            .get(assertion.name.as_str())
            .expect("candidate assertion verdict")
            .verdict();

        assert_eq!(actual, expected);
        assert_eq!(final_events.len(), 1);
    }
}

#[test]
fn finding_candidate_replay_reports_prefix_divergence_after_cleanup() {
    let order = Arc::new(Mutex::new(Vec::new()));
    let input = non_genesis_fresh_runner_input_with_decision(Decision::RngDraw(
        RngDecision::ordinal(RngStreamId::from_name("fresh-runner-non-genesis"), 0, 8),
    ));
    let candidate = finding_candidate_artifact(&input);
    let mut runner = QemuFreshExecutionRunner::new(
        FakeFreshLifecycleFactory {
            order: Arc::clone(&order),
            cleanup_error: false,
            terminal_after_replay: false,
            checkpoint_ready: true,
        },
        QemuFreshModeledDriver::new(),
    );

    let outcome = runner
        .replay_finding_candidate_boundary(&input, &candidate, None, &fresh_runner_context())
        .expect("incompatible replay is a modeled outcome");

    assert_eq!(
        outcome,
        QemuFindingCandidateReplayOutcome::DeterministicallyIncompatible(
            QemuFindingCandidateIncompatibility::PrefixDiverged,
        )
    );
    assert_eq!(
        order.lock().expect("fresh lifecycle order").as_slice(),
        ["begin", "replay", "shutdown"]
    );
}

#[test]
fn finding_candidate_replay_reports_terminal_prefix_after_cleanup() {
    let order = Arc::new(Mutex::new(Vec::new()));
    let decision = Decision::RngDraw(RngDecision::ordinal(
        RngStreamId::from_name("fresh-runner-non-genesis"),
        0,
        7,
    ));
    let input = non_genesis_fresh_runner_input_with_decisions(vec![decision.clone(), decision]);
    let candidate = finding_candidate_artifact(&input);
    let mut runner = QemuFreshExecutionRunner::new(
        FakeFreshLifecycleFactory {
            order: Arc::clone(&order),
            cleanup_error: false,
            terminal_after_replay: true,
            checkpoint_ready: true,
        },
        QemuFreshModeledDriver::new(),
    );

    let outcome = runner
        .replay_finding_candidate_boundary(&input, &candidate, None, &fresh_runner_context())
        .expect("terminal prefix is a modeled incompatibility");

    assert_eq!(
        outcome,
        QemuFindingCandidateReplayOutcome::DeterministicallyIncompatible(
            QemuFindingCandidateIncompatibility::PrefixTerminated,
        )
    );
    assert_eq!(
        order.lock().expect("fresh lifecycle order").as_slice(),
        ["begin", "replay", "shutdown"]
    );
}

#[test]
fn finding_candidate_replay_preserves_cleanup_failure_over_incompatibility() {
    let order = Arc::new(Mutex::new(Vec::new()));
    let input = non_genesis_fresh_runner_input_with_decision(Decision::RngDraw(
        RngDecision::ordinal(RngStreamId::from_name("fresh-runner-non-genesis"), 0, 8),
    ));
    let candidate = finding_candidate_artifact(&input);
    let mut runner = QemuFreshExecutionRunner::new(
        FakeFreshLifecycleFactory {
            order: Arc::clone(&order),
            cleanup_error: true,
            terminal_after_replay: false,
            checkpoint_ready: true,
        },
        QemuFreshModeledDriver::new(),
    );

    let error = runner
        .replay_finding_candidate_boundary(&input, &candidate, None, &fresh_runner_context())
        .expect_err("cleanup failure overrides deterministic incompatibility");

    assert!(matches!(
        *error,
        AttemptWorkerFailure::Terminal(QemuFreshExecutionRunnerError::CleanupAfterRunner { .. })
    ));
    assert_eq!(
        order.lock().expect("fresh lifecycle order").as_slice(),
        ["begin", "replay", "shutdown"]
    );
}

#[test]
fn finding_candidate_replay_shares_cancellation_and_still_cleans_up() {
    let order = Arc::new(Mutex::new(Vec::new()));
    let input = non_genesis_fresh_runner_input();
    let candidate = finding_candidate_artifact(&input);
    let cancellation = ExecutionCancellation::default();
    cancellation.cancel_for_test();
    let mut runner = QemuFreshExecutionRunner::new(
        FakeFreshLifecycleFactory {
            order: Arc::clone(&order),
            cleanup_error: false,
            terminal_after_replay: false,
            checkpoint_ready: true,
        },
        QemuFreshModeledDriver::new(),
    );

    let error = runner
        .replay_finding_candidate_boundary(
            &input,
            &candidate,
            None,
            &context(resources(4), cancellation),
        )
        .expect_err("canceled candidate replay remains operational failure");

    assert!(matches!(
        *error,
        AttemptWorkerFailure::Canceled(QemuFreshExecutionRunnerError::StartReplay(
            QemuFreshStartReplayError::Canceled
        ))
    ));
    assert_eq!(
        order.lock().expect("fresh lifecycle order").as_slice(),
        ["begin", "shutdown"]
    );
}
