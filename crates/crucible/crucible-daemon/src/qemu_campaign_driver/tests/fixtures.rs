//! Shared scenario, configuration, discovery, and outcome builders for driver tests.

use super::*;

pub(super) fn input(stop: StopCondition) -> CrucibleAttemptExecution {
    let world = World::from_nodes_and_links(Vec::new(), Vec::new()).expect("empty world");
    let scenario = ScenarioDefForm::from_components(
        &world,
        &Plan::empty(),
        &Properties::empty(),
        Seed::from_u64(7),
    )
    .expect("minimal scenario");
    input_for_scenario(scenario, stop)
}

pub(super) fn input_with_assertions(
    stop: StopCondition,
    assertions: impl IntoIterator<Item = &'static str>,
) -> CrucibleAttemptExecution {
    let world = World::from_nodes_and_links(Vec::new(), Vec::new()).expect("empty world");
    let assertions = assertions
        .into_iter()
        .map(|name| AssertionDef {
            id: AssertionId::from_name(name),
            message: format!("{name} failed"),
            property: Property::Always {
                predicate: Predicate::named(format!("{name}-predicate")),
            },
        })
        .collect();
    let properties =
        Properties::from_assertions_for_world(&world, assertions).expect("test properties");
    let scenario =
        ScenarioDefForm::from_components(&world, &Plan::empty(), &properties, Seed::from_u64(7))
            .expect("scenario with assertions");
    input_for_scenario(scenario, stop)
}

pub(super) fn input_with_guest_selectable(
    stop: StopCondition,
) -> (CrucibleAttemptExecution, NodeId) {
    let node = NodeId {
        name: String::from("router-a"),
    };
    let world = World::from_nodes(vec![WorldNode {
        id: node.clone(),
        arch: NodeTemplate::DEFAULT_ARCH,
        memory_mib: NodeTemplate::DEFAULT_MEMORY_MIB,
        cmdline: String::from("guest-selectable-driver-test"),
        ready_point: ReadyPoint::FixedIcount {
            icount: Icount { retired: 1 },
        },
        white_box: WhiteBoxPolicy::Enabled,
        smp_vcpus: NodeTemplate::DEFAULT_SMP_VCPUS,
        kernel: None,
        root_image: None,
        initrd: None,
    }])
    .expect("guest selectable World");
    let declaration = SelectableDeclaration::new(
        "product.recovery",
        ChoiceSource::Guest {
            node: node.name.clone(),
            protocol_version: u32::from(crucible_qemu_protocol::SELECTABLE_PROTOCOL_VERSION),
        },
        ChoiceDomain::Boolean(BooleanDomain::new(1).expect("Boolean domain")),
        ChoiceValue::Boolean(false),
        ChoiceClassContext::new(BTreeSet::new()).expect("choice class"),
        BTreeSet::from([String::from("recovery")]),
        true,
    )
    .expect("guest selectable declaration");
    let selectables = ScenarioSelectables::new(
        &world,
        ScenarioSelectableLimits::new(4, 8, 16, 32).expect("selectable limits"),
        vec![declaration],
    )
    .expect("scenario selectables");
    let scenario = ScenarioDefForm::from_components(
        &world,
        &Plan::empty(),
        &Properties::empty(),
        Seed::from_u64(7),
    )
    .expect("guest selectable scenario")
    .with_selectables(selectables)
    .expect("attach guest selectables");
    (input_for_scenario(scenario, stop), node)
}

pub(super) fn pending_guest_request(
    node: NodeId,
    narrowed: Option<Vec<u8>>,
) -> crucible_qemu_host::QemuNodeSelectablePendingRequest {
    let request = SelectionRequest::new(9, "product.recovery", "routing-epoch-7", narrowed, 256)
        .expect("guest selection request");
    crucible_qemu_host::QemuNodeSelectablePendingRequest::from_test_parts(
        node,
        SelectablePlanPendingRequest::new(request, 41, (41) * 50, 0, 0x1000),
    )
}

pub(super) fn input_for_scenario(
    scenario: ScenarioDefForm,
    stop: StopCondition,
) -> CrucibleAttemptExecution {
    let configuration = Configuration::genesis(scenario.scenario_def());
    input_for_configuration(scenario, configuration, stop)
}

pub(super) fn input_for_configuration(
    scenario: ScenarioDefForm,
    configuration: Configuration,
    stop: StopCondition,
) -> CrucibleAttemptExecution {
    let scenario_artifact =
        encode_crucible_scenario_artifact(&scenario).expect("scenario artifact");
    let scenario_id = ScenarioDefId::from_hash(CampaignHash::from_bytes(scenario.id().bytes));
    let scenario_content = scenario_artifact.id().expect("scenario artifact id");
    let configuration_artifact =
        encode_crucible_configuration_artifact(&scenario_artifact, &configuration.schedule)
            .expect("configuration artifact");
    let configuration_content = configuration_artifact
        .id()
        .expect("configuration artifact id");
    let path = BranchPath::new(Vec::new()).expect("genesis path");
    let attempt = Attempt::new(
        AttemptStart::Discover {
            configuration: configuration_content,
        },
        path.id().expect("path id"),
        stop,
    )
    .expect("attempt");
    let lineage = CampaignLineage::new(
        scenario_id,
        scenario_content,
        configuration_artifact.configuration(),
        configuration_content,
        "crucible-test",
        "qemu-test",
        BTreeMap::from([(String::from("control"), 1)]),
        1,
        1,
    )
    .expect("lineage");
    CrucibleAttemptExecution::from_test_parts(
        lineage,
        scenario,
        attempt,
        path,
        CrucibleResolvedAttemptStart::Discover { configuration },
    )
}

pub(super) fn measured_scenario(base: &ScenarioDefForm) -> ScenarioDefForm {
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
            id: MeasurementId::parse("driver-window").expect("measurement id"),
            begin: BoundarySelector::ScenarioGenesis,
            end: BoundarySelector::SchedulerQuiescence,
            timeout: None,
            cohort: CohortPolicy::All(vec![node]),
            metrics: vec![MetricDefinition {
                id: MetricId::parse("scheduler-events").expect("metric id"),
                value_type: MetricValueType::UnsignedInteger,
                unit: UnitId::parse("events").expect("unit id"),
                source: MetricSource::SchedulerEventCount,
                aggregation: Aggregation::Count,
            }],
        }],
    )
    .expect("measurement definitions");
    ScenarioDefForm::from_components_with_measurements_and_app_random_draw_cap(
        base.world(),
        base.plan(),
        base.properties(),
        &measurements,
        base.seed(),
        base.app_random_draw_cap(),
    )
    .expect("measured scenario")
}

pub(super) fn guest_measurement_definitions(base: &ScenarioDefForm) -> MeasurementDefinitions {
    let world = white_box_world(base);
    let node = world.vm_nodes().first().expect("happy-path VM").id.clone();
    MeasurementDefinitions::new(
        &world,
        base.plan(),
        base.properties(),
        vec![MeasurementDefinition {
            id: MeasurementId::parse("driver-window").expect("measurement id"),
            begin: BoundarySelector::ScenarioGenesis,
            end: BoundarySelector::GuestMarker {
                marker: MarkerId::from_name("routing-converged"),
                instance: Some(
                    crucible_engine::model::MeasurementInstanceKey::parse("epoch-7")
                        .expect("measurement instance"),
                ),
            },
            timeout: None,
            cohort: CohortPolicy::All(vec![node]),
            metrics: vec![
                MetricDefinition {
                    id: MetricId::parse("healthy-peers").expect("metric id"),
                    value_type: MetricValueType::UnsignedInteger,
                    unit: UnitId::parse("samples").expect("unit id"),
                    source: MetricSource::Guest,
                    aggregation: Aggregation::Sum,
                },
                MetricDefinition {
                    id: MetricId::parse("scheduler-events").expect("metric id"),
                    value_type: MetricValueType::UnsignedInteger,
                    unit: UnitId::parse("events").expect("unit id"),
                    source: MetricSource::SchedulerEventCount,
                    aggregation: Aggregation::Count,
                },
            ],
        }],
    )
    .expect("guest measurement definitions")
}

pub(super) fn guest_measured_scenario(base: &ScenarioDefForm) -> ScenarioDefForm {
    let world = white_box_world(base);
    let measurements = guest_measurement_definitions(base);
    ScenarioDefForm::from_components_with_measurements_and_app_random_draw_cap(
        &world,
        base.plan(),
        base.properties(),
        &measurements,
        base.seed(),
        base.app_random_draw_cap(),
    )
    .expect("guest-measured scenario")
}

pub(super) fn white_box_world(base: &ScenarioDefForm) -> World {
    let nodes = base
        .world()
        .vm_nodes()
        .iter()
        .cloned()
        .map(|mut node| {
            node.white_box = WhiteBoxPolicy::Enabled;
            node
        })
        .collect();
    World::from_nodes_and_links(nodes, base.world().links().to_vec()).expect("white-box test world")
}

pub(super) fn choice_discovery(scenario: ScenarioDefId) -> ChoiceDiscovery {
    choice_discovery_named(scenario, "fresh-driver-choice")
}

pub(super) fn choice_discovery_named(scenario: ScenarioDefId, instance: &str) -> ChoiceDiscovery {
    let domain = ChoiceDomain::Boolean(BooleanDomain::new(1).expect("Boolean domain"));
    let declaration = SelectableDeclaration::new(
        "product.test.fresh-driver",
        ChoiceSource::Scheduler {
            producer: String::from("fresh-driver-test"),
        },
        domain.clone(),
        ChoiceValue::Boolean(false),
        ChoiceClassContext::new(BTreeSet::new()).expect("choice class"),
        BTreeSet::new(),
        true,
    )
    .expect("choice declaration");
    let opportunity = ChoiceOpportunity::new(
        scenario,
        &declaration,
        &domain,
        ChoiceCoordinate {
            scheduler: CampaignHash::derive("fresh-driver-test", b"scheduler"),
            producer: CampaignHash::derive("fresh-driver-test", b"producer"),
        },
        instance,
        None,
    )
    .expect("choice opportunity");
    ChoiceDiscovery::new(declaration, domain, opportunity).expect("choice discovery")
}

pub(super) fn signal_fault_choice_discovery(parent: &Configuration, ticks: u64) -> ChoiceDiscovery {
    let choice = crucible_engine::model::BindingSearchChoice {
        id: crucible_engine::model::SearchChoiceId::from_content_hash(
            crucible_engine::ContentHash::from_bytes(b"fresh-driver-signal-choice"),
        ),
        candidates_digest: crucible_engine::ContentHash::from_bytes(
            b"fresh-driver-signal-candidates",
        ),
        candidate_count: 2,
        candidate_semantics: crucible_engine::model::BindingSearchCandidateSemantics::Outcome,
        selected_index: None,
        overridden: false,
    };
    let frontier = crucible_engine::SignalFaultSelectable::runtime_frontier(
        parent,
        VirtualTime { ticks },
        &choice,
    )
    .expect("typed signal-fault frontier");
    crucible_engine::SignalFaultSelectable::from_frontier(&frontier)
        .and_then(|selectable| selectable.discovery())
        .expect("signal-fault discovery")
}

pub(super) fn starting_configuration(input: &CrucibleAttemptExecution) -> Configuration {
    let CrucibleResolvedAttemptStart::Discover { configuration } = input.start() else {
        panic!("fresh driver fixture must be discovery")
    };
    configuration.clone()
}

pub(super) fn configuration_id(configuration: &Configuration) -> ConfigurationId {
    ConfigurationId::from_hash(CampaignHash::from_bytes(configuration.id().bytes))
}

pub(super) fn node(name: &str) -> NodeId {
    NodeId {
        name: name.to_owned(),
    }
}

pub(super) fn context() -> AttemptExecutionContext {
    AttemptExecutionContext::new(
        AttemptResourceLimits::new(1, 1024 * 1024, 0, 8).expect("resource limits"),
        ExecutionRetentionIntent::Discard,
        ExecutionCancellation::default(),
        ExecutionCheckpointRequest::default(),
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    )
}

pub(super) fn outcome(
    configuration: Configuration,
    event_log_entries: Vec<SchedulerEventLogEntry>,
    event_log_offset: EventLogOffset,
    ticks: u64,
) -> QuantumOutcome {
    QuantumOutcome {
        configuration,
        frontier: VirtualTime { ticks },
        advanced_node: None,
        resolved_events: Vec::new(),
        decisions: Vec::new(),
        discovered_choices: Vec::new(),
        event_log_entries,
        event_log_segment_bytes: Vec::new(),
        event_log_segment_text: String::new(),
        event_log_segment_hash: None,
        event_log_offset,
        scheduler_quiescence: None,
    }
}
