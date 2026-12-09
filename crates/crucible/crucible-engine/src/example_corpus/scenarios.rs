//! Built-in worked-example scenario and family definitions.

use super::*;

/// Returns the built-in worked-example scenario corpus.
///
/// # Errors
///
/// Returns [`ExampleCorpusError::Engine`] if a shipped scenario fixture no
/// longer validates or serializes.
pub fn built_in_example_corpus() -> Result<Vec<ExampleScenarioFixture>, ExampleCorpusError> {
    Ok(vec![
        happy_path_scenario()?,
        partition_recovery_scenario()?,
        crash_restart_scenario()?,
    ])
}

/// Builds the happy-path client/server scenario fixture.
///
/// # Errors
///
/// Returns [`ExampleCorpusError::Engine`] if the scenario's world, event graph,
/// properties, or canonical form fail validation.
pub fn happy_path_scenario() -> Result<ExampleScenarioFixture, ExampleCorpusError> {
    let kernel = example_blob("happy-path-any-kernel");
    let server_root = example_blob("happy-path-unmodified-httpd-root-image");
    let client_root = example_blob("happy-path-unmodified-client-loop-root-image");
    let target =
        GuestWorkloadScalarParameter::new(GuestWorkloadParameterKey::Target, "server:8080")?;
    let count = GuestWorkloadScalarParameter::new(GuestWorkloadParameterKey::Count, "100")?;

    let server_cmdline =
        GuestWorkloadBinary::Httpd.selected_cmdline("console=ttyS0 quiet port=8080");
    let client_cmdline = count.selected_cmdline(&target.selected_cmdline(
        &GuestWorkloadBinary::ClientLoop.selected_cmdline("console=ttyS0 quiet"),
    ));

    let world = crate::model::World::from_nodes_and_links(
        vec![
            WorldNode {
                id: node("server"),
                arch: VmArchitecture::X86_64,
                memory_mib: 256,
                cmdline: server_cmdline,
                ready_point: ReadyPoint::ConsoleMarker {
                    marker: String::from("listening on 0.0.0.0:8080"),
                },
                white_box: WhiteBoxPolicy::Disabled,
                smp_vcpus: NodeTemplate::DEFAULT_SMP_VCPUS,
                kernel: Some(kernel),
                root_image: Some(server_root),
                initrd: None,
            },
            WorldNode {
                id: node("client"),
                arch: VmArchitecture::X86_64,
                memory_mib: 256,
                cmdline: client_cmdline,
                ready_point: ReadyPoint::ConsoleMarker {
                    marker: String::from("client ready"),
                },
                white_box: WhiteBoxPolicy::Disabled,
                smp_vcpus: NodeTemplate::DEFAULT_SMP_VCPUS,
                kernel: Some(kernel),
                root_image: Some(client_root),
                initrd: None,
            },
        ],
        vec![crate::model::LinkDef::with_transport(
            node("client"),
            node("server"),
            SimDuration { ticks: 5_000_000 },
            SimDuration { ticks: 1_000_000 },
            LinkLossProbability::ZERO,
            None,
        )?],
    )?;
    let properties = happy_path_properties(&world)?;
    let plan = happy_path_plan(&world, &properties)?;
    let scenario = ScenarioDefForm::from_components_with_app_random_draw_cap(
        &world,
        &plan,
        &properties,
        Seed::from_u64(42),
        10,
    )?;

    let observations = happy_path_observations();
    let steps = happy_path_replay_steps(&observations);
    Ok(ExampleScenarioFixture {
        name: HAPPY_PATH_SCENARIO_NAME.to_owned(),
        scenario,
        zero_guest_components: true,
        requires_white_box: false,
        observations,
        steps,
    })
}

/// Builds the three-node partition-recovery scenario fixture.
///
/// # Errors
///
/// Returns [`ExampleCorpusError::Engine`] if the scenario's world, event graph,
/// properties, or canonical form fail validation.
pub fn partition_recovery_scenario() -> Result<ExampleScenarioFixture, ExampleCorpusError> {
    let kernel = example_blob("partition-recovery-any-kernel");
    let root = example_blob("partition-recovery-unmodified-store-root-image");
    let world = World::from_nodes_and_links(
        vec![
            partition_node("db-0", kernel, root),
            partition_node("db-1", kernel, root),
            partition_node("db-2", kernel, root),
        ],
        vec![
            partition_link("db-0", "db-1")?,
            partition_link("db-1", "db-2")?,
            partition_link("db-0", "db-2")?,
        ],
    )?;
    let properties = partition_recovery_properties(&world)?;
    let plan = partition_recovery_plan(&world, &properties)?;
    let scenario = ScenarioDefForm::from_components_with_app_random_draw_cap(
        &world,
        &plan,
        &properties,
        Seed::from_u64(99),
        10,
    )?;
    let steps = partition_recovery_replay_steps();

    Ok(ExampleScenarioFixture {
        name: PARTITION_RECOVERY_SCENARIO_NAME.to_owned(),
        scenario,
        zero_guest_components: false,
        requires_white_box: true,
        observations: flatten_observations(&steps),
        steps,
    })
}

/// Builds the node crash+restart scenario fixture.
///
/// # Errors
///
/// Returns [`ExampleCorpusError::Engine`] if the scenario's world, event graph,
/// properties, or canonical form fail validation.
pub fn crash_restart_scenario() -> Result<ExampleScenarioFixture, ExampleCorpusError> {
    let kernel = example_blob("crash-restart-any-kernel");
    let root = example_blob("crash-restart-unmodified-store-root-image");
    let world = World::from_nodes_and_links(
        vec![
            crash_restart_node("db-0", kernel, root),
            crash_restart_node("db-1", kernel, root),
            crash_restart_node("db-2", kernel, root),
        ],
        vec![
            partition_link("db-0", "db-1")?,
            partition_link("db-1", "db-2")?,
            partition_link("db-0", "db-2")?,
        ],
    )?;
    let properties = crash_restart_properties(&world)?;
    let plan = crash_restart_plan(&world, &properties)?;
    let scenario = ScenarioDefForm::from_components_with_app_random_draw_cap(
        &world,
        &plan,
        &properties,
        Seed::from_u64(7),
        10,
    )?;
    let steps = crash_restart_replay_steps();

    Ok(ExampleScenarioFixture {
        name: CRASH_RESTART_SCENARIO_NAME.to_owned(),
        scenario,
        zero_guest_components: false,
        requires_white_box: true,
        observations: flatten_observations(&steps),
        steps,
    })
}

/// Builds the fault-campaign scenario family.
///
/// # Errors
///
/// Returns [`ExampleCorpusError::Engine`] if the family space or shared
/// black-box property is invalid.
pub fn fault_campaign_family() -> Result<ScenarioFamily, ExampleCorpusError> {
    let space = FamilySpace::new(
        crate::model::SeedSpace::generated(Seed::from_u64(0x33_a4), 8)?,
        TopologySizeRange::new(3, 5)?,
        vec![TopologyShape::Ring, TopologyShape::Mesh],
    )?;
    let template = NodeTemplate::fixed_icount(Icount { retired: 100 })
        .white_box(WhiteBoxPolicy::Enabled)
        .cmdline("console=ttyS0 quiet store.role=replica cluster=crucible-a4");
    Ok(
        ScenarioFamily::new(space, template).property(AssertionDef::guest_unreachable(
            AssertionId::from_name("no-split-brain"),
            "the store must not publish split-brain evidence",
        )),
    )
}

/// Runs the fault-campaign proof with the default fuzz budget.
///

pub(super) fn partition_node(
    name: &str,
    kernel: ContentAddressedBlobRef,
    root_image: ContentAddressedBlobRef,
) -> WorldNode {
    WorldNode {
        id: node(name),
        arch: VmArchitecture::X86_64,
        memory_mib: 512,
        cmdline: String::from("console=ttyS0 quiet store.role=replica cluster=crucible-a2"),
        ready_point: ReadyPoint::ConsoleMarker {
            marker: String::from("ready to accept connections"),
        },
        white_box: WhiteBoxPolicy::Enabled,
        smp_vcpus: NodeTemplate::DEFAULT_SMP_VCPUS,
        kernel: Some(kernel),
        root_image: Some(root_image),
        initrd: None,
    }
}

pub(super) fn crash_restart_node(
    name: &str,
    kernel: ContentAddressedBlobRef,
    root_image: ContentAddressedBlobRef,
) -> WorldNode {
    WorldNode {
        id: node(name),
        arch: VmArchitecture::X86_64,
        memory_mib: 512,
        cmdline: String::from("console=ttyS0 quiet store.role=replica cluster=crucible-a3"),
        ready_point: ReadyPoint::ConsoleMarker {
            marker: String::from("ready to accept connections"),
        },
        white_box: WhiteBoxPolicy::Enabled,
        smp_vcpus: NodeTemplate::DEFAULT_SMP_VCPUS,
        kernel: Some(kernel),
        root_image: Some(root_image),
        initrd: None,
    }
}

pub(super) fn partition_link(from: &str, to: &str) -> Result<crate::model::LinkDef, EngineError> {
    crate::model::LinkDef::with_transport(
        node(from),
        node(to),
        SimDuration { ticks: 5_000_000 },
        SimDuration { ticks: 1_000_000 },
        LinkLossProbability::ZERO,
        None,
    )
}

pub(super) fn crash_restart_properties(world: &World) -> Result<Properties, EngineError> {
    let crash_trigger = Predicate::node_state(node("db-1"), NodeLifecycle::Crashed);
    Properties::from_assertions_for_world(
        world,
        vec![
            AssertionDef::guest_unreachable(
                AssertionId::from_name("data-not-lost"),
                "the committed write must survive db-1 crash and restart",
            ),
            AssertionDef::guest_sometimes(
                AssertionId::from_name("committed-write-survived"),
                "a replica confirms that the committed write survived",
            ),
            AssertionDef::guest_sometimes(
                AssertionId::from_name("replicas-reconciled"),
                "replicas report matching logs after db-1 restarts",
            ),
            AssertionDef {
                id: AssertionId::from_name("reconverges"),
                message: String::from("replicas must reconcile after db-1 restarts"),
                property: Property::Eventually {
                    trigger: crash_trigger,
                    property: Predicate::assertion_state(
                        AssertionId::from_name("replicas-reconciled"),
                        AssertionPhase::Satisfied,
                    ),
                    deadline: VirtualTime {
                        ticks: CRASH_RESTART_DEADLINE_TICKS,
                    },
                },
            },
        ],
    )
}

pub(super) fn crash_restart_plan(
    world: &World,
    properties: &Properties,
) -> Result<Plan, EngineError> {
    let graph = EventGraph::builder()
        .event("crash-after-commit")
        .when(Predicate::all_of(vec![
            Predicate::node_state(node("db-1"), NodeLifecycle::Started),
            Predicate::once(Predicate::io_pattern(node("db-1"), IoEventKind::BlockWrite)),
        ]))
        .action(Action::stop_node(node("db-1")))
        .event("restart")
        .when(Predicate::after(
            SimDuration {
                ticks: CRASH_RESTART_DELAY_TICKS,
            },
            EventId::from_name("crash-after-commit"),
        ))
        .action(Action::start_node(node("db-1")))
        .event("pass-on-reconverge")
        .when(Predicate::all_of(vec![
            Predicate::once(Predicate::node_state(node("db-1"), NodeLifecycle::Started)),
            Predicate::once(Predicate::assertion_state(
                AssertionId::from_name("committed-write-survived"),
                AssertionPhase::Satisfied,
            )),
            Predicate::once(Predicate::assertion_state(
                AssertionId::from_name("replicas-reconciled"),
                AssertionPhase::Satisfied,
            )),
            Predicate::quiescent(),
        ]))
        .action(Action::pass())
        .build_with_assertions_for_world(
            properties
                .assertions()
                .iter()
                .map(|assertion| assertion.id.clone()),
            world,
        )
        .map_err(|source| EngineError::ScenarioSerialization {
            reason: source.to_string(),
        })?;
    Plan::from_event_graph_with_assertions_for_world(
        world,
        properties
            .assertions()
            .iter()
            .map(|assertion| assertion.id.clone()),
        graph,
    )
}

pub(super) fn partition_recovery_properties(world: &World) -> Result<Properties, EngineError> {
    Properties::from_assertions_for_world(
        world,
        vec![
            AssertionDef::guest_unreachable(
                AssertionId::from_name("no-split-brain"),
                "the store must not publish split-brain evidence",
            ),
            AssertionDef::guest_sometimes(
                AssertionId::from_name("replicas-reconciled"),
                "replicas report matching logs after the partition heals",
            ),
            AssertionDef {
                id: AssertionId::from_name("converges-after-heal"),
                message: String::from("replicas must reconcile after the healed partition"),
                property: Property::Eventually {
                    trigger: Predicate::node_state(node("db-0"), NodeLifecycle::Started),
                    property: Predicate::assertion_state(
                        AssertionId::from_name("replicas-reconciled"),
                        AssertionPhase::Satisfied,
                    ),
                    deadline: VirtualTime {
                        ticks: PARTITION_CONVERGENCE_DEADLINE_TICKS,
                    },
                },
            },
        ],
    )
}

pub(super) fn partition_recovery_plan(
    world: &World,
    properties: &Properties,
) -> Result<Plan, EngineError> {
    let heal_timer = partition_heal_timer();
    let graph = EventGraph::builder()
        .event("wait-ready")
        .when(Predicate::all_of(vec![
            Predicate::console_match(
                node("db-0"),
                RegexProgram::from_pattern("ready to accept connections"),
            ),
            Predicate::console_match(
                node("db-1"),
                RegexProgram::from_pattern("ready to accept connections"),
            ),
            Predicate::console_match(
                node("db-2"),
                RegexProgram::from_pattern("ready to accept connections"),
            ),
            Predicate::once(Predicate::coverage_point(
                node("db-0"),
                CodePoint::guest_address(0x4010),
            )),
        ]))
        .action(Action::arm_timer(
            heal_timer.clone(),
            SimDuration {
                ticks: PARTITION_HEAL_DELAY_TICKS,
            },
        ))
        .event("heal")
        .when(Predicate::timer(heal_timer))
        .action(Action::log(
            LogLevel::Info,
            "partition recovery interval ended",
        ))
        .event("pass-on-converge")
        .when(Predicate::all_of(vec![
            Predicate::once(Predicate::assertion_state(
                AssertionId::from_name("replicas-reconciled"),
                AssertionPhase::Satisfied,
            )),
            Predicate::quiescent(),
        ]))
        .action(Action::pass())
        .build_with_assertions_for_world(
            properties
                .assertions()
                .iter()
                .map(|assertion| assertion.id.clone()),
            world,
        )
        .map_err(|source| EngineError::ScenarioSerialization {
            reason: source.to_string(),
        })?;
    Plan::from_event_graph_with_assertions_for_world(
        world,
        properties
            .assertions()
            .iter()
            .map(|assertion| assertion.id.clone()),
        graph,
    )
}

pub(super) fn happy_path_properties(world: &World) -> Result<Properties, EngineError> {
    Properties::from_assertions_for_world(
        world,
        vec![
            AssertionDef {
                id: AssertionId::from_name("no-crashes"),
                message: String::from("client and server must not crash"),
                property: Property::Always {
                    predicate: Predicate::not(Predicate::any_of(vec![
                        Predicate::node_state(node("client"), NodeLifecycle::Crashed),
                        Predicate::node_state(node("server"), NodeLifecycle::Crashed),
                    ])),
                },
            },
            AssertionDef {
                id: AssertionId::from_name("all-requests-succeed"),
                message: String::from("client observes 100 successful HTTP responses"),
                property: Property::Eventually {
                    trigger: Predicate::once(Predicate::console_match(
                        node("client"),
                        RegexProgram::from_pattern("(^|\\n)CLIENT_STARTED(\\r?\\n|$)"),
                    )),
                    property: Predicate::all_of(vec![
                        Predicate::console_match(
                            node("client"),
                            RegexProgram::from_pattern(
                                "(^|\\n)CLIENT_RESULT requests=100 successful=100 failed=0(\\r?\\n|$)",
                            ),
                        ),
                        Predicate::node_state(node("client"), NodeLifecycle::Exited),
                    ]),
                    deadline: VirtualTime {
                        ticks: HAPPY_PATH_DEADLINE_TICKS,
                    },
                },
            },
        ],
    )
}

pub(super) fn happy_path_plan(world: &World, properties: &Properties) -> Result<Plan, EngineError> {
    let graph = EventGraph::builder()
        .event("pass-on-quiescence")
        .when(Predicate::all_of(vec![
            Predicate::once(Predicate::assertion_state(
                AssertionId::from_name("all-requests-succeed"),
                AssertionPhase::Satisfied,
            )),
            Predicate::quiescent(),
        ]))
        .action(Action::pass())
        .build_with_assertions_for_world(
            properties
                .assertions()
                .iter()
                .map(|assertion| assertion.id.clone()),
            world,
        )
        .map_err(|source| EngineError::ScenarioSerialization {
            reason: source.to_string(),
        })?;
    Plan::from_event_graph_with_assertions_for_world(
        world,
        properties
            .assertions()
            .iter()
            .map(|assertion| assertion.id.clone()),
        graph,
    )
}

pub(super) fn happy_path_observations() -> Vec<ObservableEvent> {
    vec![
        ObservableEvent::console_output(
            VirtualTime { ticks: 10 },
            node("server"),
            b"boot complete\nlistening on 0.0.0.0:8080\n".to_vec(),
        ),
        ObservableEvent::console_output(
            VirtualTime { ticks: 12 },
            node("client"),
            b"client ready\nCLIENT_STARTED\n".to_vec(),
        ),
        ObservableEvent::console_output(
            VirtualTime {
                ticks: HAPPY_PATH_TERMINAL_TICKS,
            },
            node("client"),
            b"CLIENT_RESULT requests=100 successful=100 failed=0\n".to_vec(),
        ),
        ObservableEvent::node_state(
            VirtualTime {
                ticks: HAPPY_PATH_TERMINAL_TICKS,
            },
            node("client"),
            NodeLifecycle::Exited,
        ),
    ]
}

pub(super) fn happy_path_replay_steps(observations: &[ObservableEvent]) -> Vec<ExampleReplayStep> {
    observations
        .iter()
        .cloned()
        .map(|observation| ExampleReplayStep::Observations(vec![observation]))
        .chain(std::iter::once(ExampleReplayStep::QuantumBoundary(
            HAPPY_PATH_TERMINAL_TICKS,
        )))
        .collect()
}

pub(super) fn partition_recovery_replay_steps() -> Vec<ExampleReplayStep> {
    vec![
        ExampleReplayStep::Observations(vec![
            ObservableEvent::console_output(
                VirtualTime { ticks: 10 },
                node("db-0"),
                b"db-0 ready to accept connections\n".to_vec(),
            ),
            ObservableEvent::console_output(
                VirtualTime { ticks: 10 },
                node("db-1"),
                b"db-1 ready to accept connections\n".to_vec(),
            ),
            ObservableEvent::console_output(
                VirtualTime { ticks: 10 },
                node("db-2"),
                b"db-2 ready to accept connections\n".to_vec(),
            ),
            ObservableEvent::coverage_block(Icount { retired: 10 }, node("db-0"), 0x4000, 0x20),
        ]),
        ExampleReplayStep::QuantumBoundary(10 + PARTITION_HEAL_DELAY_TICKS),
        ExampleReplayStep::Observations(vec![guest_assertion_observation(
            20 + PARTITION_HEAL_DELAY_TICKS,
            "db-0",
            "replicas-reconciled",
            "replicas report matching logs after the partition heals",
            GuestAssertionKind::Sometimes,
            true,
            true,
        )]),
    ]
}

pub(super) fn crash_restart_replay_steps() -> Vec<ExampleReplayStep> {
    let restart_ticks = CRASH_RESTART_COMMIT_TICKS + CRASH_RESTART_DELAY_TICKS;
    vec![
        ExampleReplayStep::Observations(vec![
            ObservableEvent::node_state(
                VirtualTime {
                    ticks: CRASH_RESTART_COMMIT_TICKS,
                },
                node("db-1"),
                NodeLifecycle::Started,
            ),
            ObservableEvent::io_completion(
                VirtualTime {
                    ticks: CRASH_RESTART_COMMIT_TICKS,
                },
                node("db-1"),
                IoEventKind::BlockWrite,
                b"region=wal commit_index=42 durable=true".to_vec(),
            ),
        ]),
        ExampleReplayStep::QuantumBoundary(restart_ticks),
        ExampleReplayStep::Observations(vec![
            guest_assertion_observation(
                restart_ticks + 10,
                "db-0",
                "committed-write-survived",
                "a replica confirms that the committed write survived",
                GuestAssertionKind::Sometimes,
                true,
                true,
            ),
            guest_assertion_observation(
                restart_ticks + 10,
                "db-0",
                "replicas-reconciled",
                "replicas report matching logs after db-1 restarts",
                GuestAssertionKind::Sometimes,
                true,
                true,
            ),
        ]),
    ]
}

pub(super) fn fault_campaign_coverage_feedback()
-> Result<Vec<EventLogCoverageFeedback>, SchedulerError> {
    let mut first = EventLog::new();
    let first_append = first.append_observable_events(vec![
        ObservableEvent::coverage_block(Icount { retired: 10 }, node("node-0"), 0x4010, 0x20),
        ObservableEvent::coverage_marker(
            Icount { retired: 11 },
            node("node-1"),
            MarkerId::from_name("a4-election-window"),
        ),
    ])?;
    let mut second = EventLog::new();
    let second_append = second.append_observable_events(vec![
        ObservableEvent::coverage_block(Icount { retired: 12 }, node("node-2"), 0x5020, 0x20),
        ObservableEvent::coverage_marker(
            Icount { retired: 13 },
            node("node-0"),
            MarkerId::from_name("a4-split-brain-probe"),
        ),
    ])?;
    Ok(vec![
        EventLogCoverageFeedback::from_event_log(&first_append.entries),
        EventLogCoverageFeedback::from_event_log(&second_append.entries),
    ])
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct FaultCampaignViolationEvidence {
    pub(super) observations: Vec<ObservableEvent>,
    pub(super) event_log: Vec<u8>,
    pub(super) recorded_log: RecordedAssertionLog,
    pub(super) report: HostAssertionReport,
}

pub(super) fn fault_campaign_violation_evidence(
    scenario: &ScenarioDefForm,
) -> Result<FaultCampaignViolationEvidence, ExampleCorpusError> {
    let observations = vec![guest_assertion_observation(
        30,
        "node-0",
        "no-split-brain",
        "the store must not publish split-brain evidence",
        GuestAssertionKind::Unreachable,
        true,
        false,
    )];
    let mut event_log = EventLog::new();
    let append = event_log.append_observable_events(observations.clone())?;
    let recorded_log = RecordedAssertionLog::from_segments(vec![append.entries.clone()])
        .map_err(ExampleCorpusError::FaultCampaignViolationLog)?;
    let mut oracle = BlackBoxHostOracle;
    let mut evaluator = HostAssertionEvaluator::new(scenario.properties())
        .with_world_white_box_policies(scenario.world());
    let report = evaluator.finalize_prefix(event_log.condition_prefix(), &mut oracle);
    let no_split_brain_violated = report.outcomes().iter().any(|outcome| {
        outcome.assertion.name == "no-split-brain"
            && outcome.kind == HostAssertionOutcomeKind::Violated
    });
    if !report.verdict().is_failed() || !no_split_brain_violated {
        return Err(ExampleCorpusError::FaultCampaignViolationMissing);
    }
    Ok(FaultCampaignViolationEvidence {
        observations,
        event_log: append.segment_bytes,
        recorded_log,
        report,
    })
}

pub(super) fn fault_campaign_violation_decision(
    observations: &[ObservableEvent],
) -> Result<Decision, ExampleCorpusError> {
    Ok(Decision::Override(OverrideDecision {
        point: SchedulingPoint {
            key: String::from(FAULT_CAMPAIGN_VIOLATION_POINT),
        },
        choice: ChoiceTag {
            name: encode_replay_step(
                FAULT_CAMPAIGN_FAMILY_NAME,
                &ExampleReplayStep::Observations(observations.to_vec()),
            )?,
        },
    }))
}

pub(super) fn fault_campaign_replayed_violation_log_from_artifact(
    artifact: &ReproductionArtifact,
) -> Result<RecordedAssertionLog, ExampleCorpusError> {
    artifact.replay()?;
    let observations = fault_campaign_violation_observations_from_artifact(artifact)?;
    let mut event_log = EventLog::new();
    let append = event_log.append_observable_events(observations)?;
    RecordedAssertionLog::from_segments(vec![append.entries])
        .map_err(ExampleCorpusError::FaultCampaignViolationLog)
}

pub(super) fn fault_campaign_violation_observations_from_artifact(
    artifact: &ReproductionArtifact,
) -> Result<Vec<ObservableEvent>, ExampleCorpusError> {
    let mut decoded = None;
    for decision in artifact.schedule().decisions() {
        let Decision::Override(override_decision) = decision else {
            continue;
        };
        if override_decision.point.key != FAULT_CAMPAIGN_VIOLATION_POINT {
            continue;
        }
        if decoded.is_some() {
            return Err(invalid_replay_schedule(
                FAULT_CAMPAIGN_FAMILY_NAME,
                "fault-campaign artifact contains multiple violation observations",
            ));
        }
        let ExampleReplayStep::Observations(observations) =
            decode_replay_step(FAULT_CAMPAIGN_FAMILY_NAME, &override_decision.choice.name)?
        else {
            return Err(invalid_replay_schedule(
                FAULT_CAMPAIGN_FAMILY_NAME,
                "fault-campaign artifact violation entry must encode observations",
            ));
        };
        decoded = Some(observations);
    }
    decoded.ok_or_else(|| {
        invalid_replay_schedule(
            FAULT_CAMPAIGN_FAMILY_NAME,
            "fault-campaign artifact is missing the violation observation",
        )
    })
}

pub(super) fn fault_campaign_finding_fingerprint(
    iteration: &CoverageGuidedFuzzIteration,
    violation_report: &HostAssertionReport,
) -> ContentHash {
    let params = iteration.params;
    let violation_material = violation_report
        .violations()
        .iter()
        .map(|violation| {
            format!(
                "assertion={} kind={:?} at={} detail={}",
                violation.assertion.name,
                violation.quantifier,
                violation.at_virtual_time.ticks,
                violation.detail
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    ContentHash::from_canonical_material(
        "crucible.example-corpus.fault-campaign.finding.v1",
        &format!(
            "property=no-split-brain\nsequence={}\nsample_index={}\nseed={}\ntopology_size={}\ntopology_shape={:?}\nconfiguration={}\nviolation_count={}\n{}",
            iteration.sequence,
            iteration.sample_index,
            params.seed.to_hex(),
            params.topology_size,
            params.topology_shape,
            iteration.configuration_id().to_hex(),
            violation_report.violations().len(),
            violation_material
        ),
    )
}

pub(super) fn fault_campaign_alternate_decision(config: CoverageGuidedFuzzConfig) -> Decision {
    Decision::Override(OverrideDecision {
        point: SchedulingPoint {
            key: format!("fault-campaign-neighborhood/{}", config.meta_seed.to_hex()),
        },
        choice: ChoiceTag {
            name: String::from("deliver-delayed-vote-first"),
        },
    })
}

pub(super) fn baked_genesis_for_scenario(
    scenario: &ScenarioDefForm,
) -> Result<GenesisCheckpoint, EngineError> {
    let baked = bake(scenario.world())?;
    let genesis = Configuration::genesis(scenario.scenario_def());
    let checkpoint = Checkpoint::from_recorded_configuration(
        &genesis,
        None,
        VirtualTime::default(),
        baked.checkpoint.node_icounts,
        CheckpointKind::Fat,
        baked.checkpoint.node_blobs,
    )?;
    Ok(GenesisCheckpoint { checkpoint })
}

pub(super) fn flatten_observations(steps: &[ExampleReplayStep]) -> Vec<ObservableEvent> {
    steps
        .iter()
        .flat_map(|step| match step {
            ExampleReplayStep::Observations(observations) => observations.clone(),
            ExampleReplayStep::QuantumBoundary(_) => Vec::new(),
        })
        .collect()
}

pub(super) fn guest_assertion_observation(
    retired: u64,
    node_name: &str,
    assertion: &str,
    message: &str,
    kind: GuestAssertionKind,
    condition: bool,
    must_hit: bool,
) -> ObservableEvent {
    ObservableEvent::guest_assertion_marker(
        Icount { retired },
        node(node_name),
        GuestAssertionMarker::new(
            AssertionId::from_name(assertion),
            message,
            kind,
            condition,
            must_hit,
            vec![GuestAssertionDetail::new("scenario", assertion)],
            format!("example-corpus/{assertion}"),
        ),
    )
}

pub(super) fn partition_heal_timer() -> TimerId {
    TimerId {
        name: String::from("heal-after"),
    }
}

pub(super) fn example_blob(name: &str) -> ContentAddressedBlobRef {
    ContentAddressedBlobRef::from_hash(ContentHash::from_canonical_material(
        "crucible.example-corpus.asset.v1",
        name,
    ))
}

pub(super) fn node(name: &str) -> NodeId {
    NodeId {
        name: name.to_owned(),
    }
}
