//! Shared attempt-execution, continuation, and checkpoint fixtures for lifecycle tests.

use super::*;

pub(super) fn fresh_runner_input() -> CrucibleAttemptExecution {
    fresh_runner_input_for_stop(StopCondition::Terminal)
}

fn build_discovery_execution(
    scenario: ScenarioDefForm,
    scenario_id: ScenarioDefId,
    scenario_content: crucible_campaign::ScenarioArtifactId,
    configuration: Configuration,
    configuration_id: ConfigurationId,
    configuration_content: crucible_campaign::ConfigurationArtifactId,
    payload_schema: u32,
    stop: StopCondition,
) -> CrucibleAttemptExecution {
    let lineage = CampaignLineage::new(
        scenario_id,
        scenario_content,
        configuration_id,
        configuration_content,
        "crucible-test",
        "qemu-test",
        BTreeMap::from([(String::from("control"), 1)]),
        payload_schema,
        1,
    )
    .expect("campaign lineage");
    let path = BranchPath::new(Vec::new()).expect("genesis branch path");
    let attempt = Attempt::new(
        AttemptStart::Discover {
            configuration: configuration_content,
        },
        path.id().expect("branch path id"),
        stop,
    )
    .expect("discovery attempt");

    CrucibleAttemptExecution::from_test_parts(
        lineage,
        scenario,
        attempt,
        path,
        CrucibleResolvedAttemptStart::Discover { configuration },
    )
}

pub(super) fn fresh_runner_input_for_stop(stop: StopCondition) -> CrucibleAttemptExecution {
    let scenario = crucible_engine::crash_restart_scenario()
        .expect("built-in scenario")
        .scenario;
    let definition = scenario.scenario_def();
    let scenario_id = ScenarioDefId::from_hash(CampaignHash::from_bytes(definition.id().bytes));
    let scenario_content = ScenarioArtifact::new(scenario_id, 1, b"scenario".to_vec())
        .expect("scenario artifact")
        .id()
        .expect("scenario artifact id");
    let configuration = Configuration::genesis(definition);
    let configuration_id =
        ConfigurationId::from_hash(CampaignHash::from_bytes(configuration.id().bytes));
    let configuration_content = ConfigurationArtifact::new(
        scenario_id,
        scenario_content,
        configuration_id,
        1,
        b"configuration".to_vec(),
    )
    .expect("configuration artifact")
    .id()
    .expect("configuration artifact id");

    build_discovery_execution(
        scenario,
        scenario_id,
        scenario_content,
        configuration,
        configuration_id,
        configuration_content,
        1,
        stop,
    )
}

pub(super) fn modeled_fresh_runner_input_for_stop(stop: StopCondition) -> CrucibleAttemptExecution {
    let scenario = crucible_engine::crash_restart_scenario()
        .expect("built-in scenario")
        .scenario;
    modeled_fresh_runner_input_for_scenario(scenario, stop)
}

pub(super) fn modeled_assertion_candidate_input(
    assertion: AssertionId,
    predicate_at: u64,
) -> CrucibleAttemptExecution {
    let world = World::from_nodes_and_links(Vec::new(), Vec::new()).expect("empty World");
    let properties = Properties::from_assertions_for_world(
        &world,
        vec![AssertionDef {
            id: assertion,
            message: String::from("candidate safety failed"),
            property: Property::Always {
                predicate: Predicate::At {
                    at: VirtualTime {
                        ticks: predicate_at,
                    },
                },
            },
        }],
    )
    .expect("candidate properties");
    let scenario = ScenarioDefForm::from_components(
        &world,
        &Plan::empty(),
        &properties,
        Seed::from_u64(0x51a7_5afe),
    )
    .expect("candidate assertion scenario");
    modeled_fresh_runner_input_for_scenario(scenario, StopCondition::ExecutionQuanta(1))
}

pub(super) fn modeled_fresh_runner_input_for_scenario(
    scenario: ScenarioDefForm,
    stop: StopCondition,
) -> CrucibleAttemptExecution {
    let definition = scenario.scenario_def();
    let scenario_artifact =
        crate::encode_crucible_scenario_artifact(&scenario).expect("encoded scenario artifact");
    let scenario_content = scenario_artifact.id().expect("scenario artifact id");
    let configuration = Configuration::genesis(definition);
    let configuration_artifact =
        crate::encode_crucible_configuration_artifact(&scenario_artifact, &configuration.schedule)
            .expect("encoded configuration artifact");
    let configuration_content = configuration_artifact
        .id()
        .expect("configuration artifact id");

    build_discovery_execution(
        scenario,
        scenario_artifact.scenario(),
        scenario_content,
        configuration,
        configuration_artifact.configuration(),
        configuration_content,
        scenario_artifact.payload_schema(),
        stop,
    )
}

pub(super) fn selected_after_genesis_input() -> (
    CrucibleAttemptExecution,
    crucible_campaign::AttemptId,
    ExactCheckpointId,
) {
    selected_after_genesis_input_with_continuation(None)
}

pub(super) fn selected_after_genesis_input_with_continuation(
    continuation_input: Option<AttemptContinuationInput>,
) -> (
    CrucibleAttemptExecution,
    crucible_campaign::AttemptId,
    ExactCheckpointId,
) {
    let source_stop = continuation_input
        .as_ref()
        .map(|input| StopCondition::VirtualTimePicoseconds(input.source_frontier_ticks()))
        .unwrap_or(StopCondition::ExecutionQuanta(1));
    selected_after_genesis_input_with_optional_continuation_source_stop(
        continuation_input,
        source_stop.clone(),
        StopOutcome::Reached(source_stop),
    )
}

pub(super) fn selected_after_genesis_input_with_continuation_source_stop(
    continuation_input: AttemptContinuationInput,
    source_stop: StopCondition,
) -> (
    CrucibleAttemptExecution,
    crucible_campaign::AttemptId,
    ExactCheckpointId,
) {
    selected_after_genesis_input_with_continuation_source_evidence(
        continuation_input,
        source_stop.clone(),
        StopOutcome::Reached(source_stop),
    )
}

pub(super) fn selected_after_genesis_input_with_continuation_source_evidence(
    continuation_input: AttemptContinuationInput,
    source_stop: StopCondition,
    source_outcome: StopOutcome,
) -> (
    CrucibleAttemptExecution,
    crucible_campaign::AttemptId,
    ExactCheckpointId,
) {
    selected_after_genesis_input_with_optional_continuation_source_stop(
        Some(continuation_input),
        source_stop,
        source_outcome,
    )
}

pub(super) fn selected_after_genesis_input_with_optional_continuation_source_stop(
    continuation_input: Option<AttemptContinuationInput>,
    source_stop: StopCondition,
    source_outcome: StopOutcome,
) -> (
    CrucibleAttemptExecution,
    crucible_campaign::AttemptId,
    ExactCheckpointId,
) {
    let base = fresh_runner_input();
    let configuration = base.start().configuration().clone();
    let reached = accepted_step(
        &configuration,
        Decision::RngDraw(RngDecision::ordinal(
            RngStreamId::from_name("fresh-runner-non-genesis"),
            0,
            7,
        )),
    );
    let AttemptStart::Discover {
        configuration: configuration_artifact,
    } = base.attempt().start()
    else {
        panic!("fresh fixture must discover from genesis");
    };
    let origin = Attempt::new(
        AttemptStart::Discover {
            configuration: configuration_artifact,
        },
        base.attempt().path(),
        source_stop.clone(),
    )
    .expect("selected origin attempt");
    let source_attempt = origin.id().expect("selected origin attempt ID");
    let reached_id = ConfigurationId::from_hash(CampaignHash::from_bytes(reached.id().bytes));
    let reached_artifact = ConfigurationArtifact::new(
        base.lineage().scenario(),
        base.lineage().scenario_content(),
        reached_id,
        1,
        b"selected-origin-reached".to_vec(),
    )
    .expect("selected reached configuration artifact")
    .id()
    .expect("selected reached configuration artifact ID");
    let continuation_start = AttemptStart::AfterAttempt {
        origin: source_attempt,
        reached: reached_artifact,
    };
    let continuation = match continuation_input {
        Some(input) => Attempt::new_with_continuation_input(
            continuation_start,
            base.attempt().path(),
            StopCondition::Terminal,
            input,
        ),
        None => Attempt::new(
            continuation_start,
            base.attempt().path(),
            StopCondition::Terminal,
        ),
    }
    .expect("selected continuation attempt");
    let base_replay = crucible_engine::SignalFaultCampaignReplayPlan::empty(configuration.clone());
    let reached_replay = crucible_engine::SignalFaultCampaignReplayPlan::empty(reached.clone());
    let origins = CrucibleAttemptOrigins::new(
        CrucibleAttemptOrigin::new_with_source_stop(
            origin,
            reached,
            reached_replay,
            source_outcome,
        ),
        Vec::new(),
    );
    let input = CrucibleAttemptExecution::from_test_parts(
        base.lineage().clone(),
        base.scenario().clone(),
        continuation,
        base.path().clone(),
        CrucibleResolvedAttemptStart::AfterAttempt {
            base: Box::new(CrucibleResolvedAttemptStart::Discover {
                configuration: configuration.clone(),
            }),
            base_signal_fault_replay: base_replay,
            origins: Box::new(origins),
        },
    );
    let source_checkpoint = ExactCheckpointId::try_from(ContentId::for_bytes(
        ObjectKind::ExactManifest,
        5,
        b"absent-selected-source-checkpoint",
    ))
    .expect("selected source checkpoint");

    (input, source_attempt, source_checkpoint)
}

pub(super) fn selected_after_two_controlled_generations() -> (
    CrucibleAttemptExecution,
    crucible_campaign::AttemptId,
    ExactCheckpointId,
    [(u64, crucible_engine::ContentHash); 2],
) {
    let base = fresh_runner_input();
    let configuration = base.start().configuration().clone();
    let reached_first = accepted_step(
        &configuration,
        Decision::RngDraw(RngDecision::ordinal(
            RngStreamId::from_name("fresh-runner-non-genesis"),
            0,
            7,
        )),
    );
    let reached_second = accepted_step(
        &reached_first,
        Decision::RngDraw(RngDecision::ordinal(
            RngStreamId::from_name("fresh-runner-non-genesis"),
            0,
            7,
        )),
    );
    let AttemptStart::Discover {
        configuration: configuration_artifact,
    } = base.attempt().start()
    else {
        panic!("fresh fixture must discover from genesis");
    };
    let first = Attempt::new(
        AttemptStart::Discover {
            configuration: configuration_artifact,
        },
        base.attempt().path(),
        StopCondition::VirtualTimePicoseconds(1),
    )
    .expect("first source attempt");
    let first_id = first.id().expect("first source attempt ID");
    let reached_first_artifact =
        test_reached_configuration_artifact(&base, &reached_first, b"two-control-first-reached");
    let second = Attempt::new_with_continuation_input(
        AttemptStart::AfterAttempt {
            origin: first_id,
            reached: reached_first_artifact,
        },
        base.attempt().path(),
        StopCondition::VirtualTimePicoseconds(2),
        AttemptContinuationInput::scheduler_reseed(
            test_continuation_source_observation_for(b"two-control-first-observation"),
            1,
            [0x29; 32],
        ),
    )
    .expect("first controlled continuation");
    let second_id = second.id().expect("first controlled continuation ID");
    let reached_second_artifact =
        test_reached_configuration_artifact(&base, &reached_second, b"two-control-second-reached");
    let current = Attempt::new_with_continuation_input(
        AttemptStart::AfterAttempt {
            origin: second_id,
            reached: reached_second_artifact,
        },
        base.attempt().path(),
        StopCondition::Terminal,
        AttemptContinuationInput::scheduler_reseed(
            test_continuation_source_observation_for(b"two-control-second-observation"),
            2,
            [0x47; 32],
        ),
    )
    .expect("second controlled continuation");
    let first_origin = CrucibleAttemptOrigin::new_with_source_stop(
        first,
        reached_first.clone(),
        crucible_engine::SignalFaultCampaignReplayPlan::empty(reached_first.clone()),
        crucible_campaign::StopOutcome::Reached(StopCondition::VirtualTimePicoseconds(1)),
    );
    let second_origin = CrucibleAttemptOrigin::new_with_source_stop(
        second,
        reached_second.clone(),
        crucible_engine::SignalFaultCampaignReplayPlan::empty(reached_second.clone()),
        crucible_campaign::StopOutcome::Reached(StopCondition::VirtualTimePicoseconds(2)),
    );
    let expected_controls = [(1, reached_first.id()), (2, reached_second.id())];
    let input = CrucibleAttemptExecution::from_test_parts(
        base.lineage().clone(),
        base.scenario().clone(),
        current,
        base.path().clone(),
        CrucibleResolvedAttemptStart::AfterAttempt {
            base: Box::new(CrucibleResolvedAttemptStart::Discover {
                configuration: configuration.clone(),
            }),
            base_signal_fault_replay: crucible_engine::SignalFaultCampaignReplayPlan::empty(
                configuration,
            ),
            origins: Box::new(CrucibleAttemptOrigins::new(
                first_origin,
                vec![second_origin],
            )),
        },
    );
    let source_checkpoint = ExactCheckpointId::try_from(ContentId::for_bytes(
        ObjectKind::ExactManifest,
        5,
        b"two-control-selected-source-checkpoint",
    ))
    .expect("selected source checkpoint");

    (input, second_id, source_checkpoint, expected_controls)
}

pub(super) fn test_reached_configuration_artifact(
    base: &CrucibleAttemptExecution,
    reached: &Configuration,
    bytes: &[u8],
) -> crucible_campaign::ConfigurationArtifactId {
    let reached_id = ConfigurationId::from_hash(CampaignHash::from_bytes(reached.id().bytes));
    ConfigurationArtifact::new(
        base.lineage().scenario(),
        base.lineage().scenario_content(),
        reached_id,
        1,
        bytes.to_vec(),
    )
    .expect("selected reached configuration artifact")
    .id()
    .expect("selected reached configuration artifact ID")
}

pub(super) fn campaign_fact_id(byte: u8) -> CampaignFactId {
    let content = ContentId::for_bytes(
        ObjectKind::CampaignFact,
        crucible_campaign::CampaignRecordKind::Fact.schema_version(),
        &[byte; 32],
    );
    CampaignFactId::parse(&format!("crucible.campaign.fact@{}", content.encode()))
        .expect("campaign fact")
}

pub(super) fn test_continuation_source_observation() -> crucible_campaign::ObservationId {
    test_continuation_source_observation_for(b"controlled-continuation-source-observation")
}

pub(super) fn test_continuation_source_observation_for(
    bytes: &[u8],
) -> crucible_campaign::ObservationId {
    let content = ContentId::for_bytes(
        ObjectKind::Observation,
        crucible_campaign::CampaignRecordKind::Observation.schema_version(),
        bytes,
    );
    crucible_campaign::ObservationId::parse(&format!(
        "crucible.campaign.observation@{}",
        content.encode()
    ))
    .expect("controlled continuation source observation")
}

pub(super) fn non_genesis_fresh_runner_input() -> CrucibleAttemptExecution {
    non_genesis_fresh_runner_input_with_decision(Decision::RngDraw(RngDecision::ordinal(
        RngStreamId::from_name("fresh-runner-non-genesis"),
        0,
        7,
    )))
}

pub(super) fn modeled_non_genesis_fresh_runner_input_for_stop(
    stop: StopCondition,
) -> CrucibleAttemptExecution {
    let base = modeled_fresh_runner_input_for_stop(StopCondition::Terminal);
    let scenario = base.scenario().clone();
    let configuration = accepted_step(
        &Configuration::genesis(scenario.scenario_def()),
        Decision::RngDraw(RngDecision::ordinal(
            RngStreamId::from_name("fresh-runner-non-genesis"),
            0,
            7,
        )),
    );
    let scenario_artifact =
        crate::encode_crucible_scenario_artifact(&scenario).expect("modeled scenario artifact");
    let configuration_artifact =
        crate::encode_crucible_configuration_artifact(&scenario_artifact, &configuration.schedule)
            .expect("modeled non-genesis configuration artifact");
    let path = BranchPath::new(Vec::new()).expect("genesis branch path");
    let attempt = Attempt::new(
        AttemptStart::Discover {
            configuration: configuration_artifact
                .id()
                .expect("modeled non-genesis artifact ID"),
        },
        path.id().expect("branch path ID"),
        stop,
    )
    .expect("modeled non-genesis attempt");

    CrucibleAttemptExecution::from_test_parts(
        base.lineage().clone(),
        scenario,
        attempt,
        path,
        CrucibleResolvedAttemptStart::Discover { configuration },
    )
}

pub(super) fn non_genesis_fresh_runner_input_with_decision(
    decision: Decision,
) -> CrucibleAttemptExecution {
    non_genesis_fresh_runner_input_with_decisions(vec![decision])
}

pub(super) fn non_genesis_fresh_runner_input_with_decisions(
    decisions: Vec<Decision>,
) -> CrucibleAttemptExecution {
    non_genesis_fresh_runner_input_with_decisions_for_stop(decisions, StopCondition::Terminal)
}

pub(super) fn non_genesis_fresh_runner_input_with_decisions_for_stop(
    decisions: Vec<Decision>,
    stop: StopCondition,
) -> CrucibleAttemptExecution {
    let input = fresh_runner_input();
    let scenario = input.scenario().clone();
    let definition = scenario.scenario_def();
    let configuration = decisions.into_iter().fold(
        Configuration::genesis(definition.clone()),
        |parent, decision| accepted_step(&parent, decision),
    );
    let scenario_id = input.lineage().scenario();
    let scenario_content = input.lineage().scenario_content();
    let configuration_id =
        ConfigurationId::from_hash(CampaignHash::from_bytes(configuration.id().bytes));
    let configuration_artifact = ConfigurationArtifact::new(
        scenario_id,
        scenario_content,
        configuration_id,
        1,
        b"non-genesis-configuration".to_vec(),
    )
    .expect("non-genesis configuration artifact");
    let configuration_content = configuration_artifact
        .id()
        .expect("non-genesis configuration artifact id");
    let path = BranchPath::new(Vec::new()).expect("genesis branch path");
    let attempt = Attempt::new(
        AttemptStart::Discover {
            configuration: configuration_content,
        },
        path.id().expect("branch path id"),
        stop,
    )
    .expect("non-genesis discovery attempt");

    CrucibleAttemptExecution::from_test_parts(
        input.lineage().clone(),
        scenario,
        attempt,
        path,
        CrucibleResolvedAttemptStart::Discover { configuration },
    )
}

pub(super) fn fresh_runner_context() -> AttemptExecutionContext {
    context(resources(4), ExecutionCancellation::default())
}

pub(super) fn test_checkpoint_capture() -> CapturedAttemptCheckpoint {
    let directory = tempfile::tempdir()
        .expect("fresh runner production checkpoint directory")
        .keep();
    let fixture = crate::build_exact_ram_production_checkpoint_codec_fixture(&directory)
        .expect("build fresh runner production checkpoint");

    CapturedAttemptCheckpoint::from_production_closure(fixture.closure().clone())
}

pub(super) fn test_checkpoint_product() -> AttemptExecutionProduct {
    AttemptExecutionProduct::exact_checkpoint(test_checkpoint_capture())
}
