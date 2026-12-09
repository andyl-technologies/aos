//! Deterministic execution, verification, and replay drivers for the example corpus.

use super::*;

/// # Errors
///
/// Returns the errors documented by [`run_fault_campaign_example`].
pub fn run_fault_campaign_example_default() -> Result<FaultCampaignExampleReport, ExampleCorpusError>
{
    run_fault_campaign_example(CoverageGuidedFuzzConfig::new(
        Seed::from_u64(0x33a4_f00d),
        FAULT_CAMPAIGN_DEFAULT_RUNS,
    ))
}

/// Runs the fault-campaign proof.
///
/// # Errors
///
/// Returns [`ExampleCorpusError::Engine`] if family sampling, reproduction,
/// replay, resume, fork, or unified-graph validation fails;
/// [`ExampleCorpusError::Scheduler`] if the coverage feedback event log cannot
/// be built; [`ExampleCorpusError::TemporalGraphStore`] if the savepoint closure
/// cannot be persisted; or [`ExampleCorpusError::FaultCampaignNoIterations`] if
/// `config` requests no fuzz iterations.
pub fn run_fault_campaign_example(
    config: CoverageGuidedFuzzConfig,
) -> Result<FaultCampaignExampleReport, ExampleCorpusError> {
    let family = fault_campaign_family()?;
    let coverage_feedback = fault_campaign_coverage_feedback()?;
    let coverage_fingerprints = coverage_feedback
        .iter()
        .map(|feedback| {
            feedback.fingerprint_for(EventLogCoverageFeedbackConsumer::CoverageGuidedFuzzing)
        })
        .collect::<Vec<_>>();
    let fuzz_run = family.fuzz_coverage_guided(config, &coverage_feedback)?;
    let discovered_iteration = fuzz_run
        .iterations
        .iter()
        .find(|iteration| iteration.new_coverage)
        .or_else(|| fuzz_run.iterations.first())
        .cloned()
        .ok_or(ExampleCorpusError::FaultCampaignNoIterations)?;
    let violation = fault_campaign_violation_evidence(discovered_iteration.scenario.form())?;
    let finding_fingerprint =
        fault_campaign_finding_fingerprint(&discovered_iteration, &violation.report);
    let violation_configuration = try_step(
        &discovered_iteration.configuration,
        fault_campaign_violation_decision(&violation.observations)?,
    )?;
    let finding = FindingReproductionArtifact::capture(
        FindingDiscoveryPath::CoverageGuidedFuzzing,
        finding_fingerprint,
        discovered_iteration.scenario.form(),
        &violation_configuration,
    )?;
    let reproduced_log = fault_campaign_replayed_violation_log_from_artifact(&finding.artifact)?;
    let replayed_violation =
        AssertionViolationArtifactReplay::from_artifact(&finding.artifact, reproduced_log)?;
    let violation_replay = check_assertion_violation_reproduction(
        &finding.artifact,
        &violation.recorded_log,
        &replayed_violation,
    )
    .map_err(|error| ExampleCorpusError::FaultCampaignViolationReplay(Box::new(error)))?;

    let pre_failure = discovered_iteration
        .scenario
        .genesis_configuration()
        .configuration()
        .clone();
    let mut graph = TemporalGraph::new(ContentHash::from_canonical_material(
        "crucible.example-corpus.fault-campaign.graph.v1",
        &format!(
            "family={FAULT_CAMPAIGN_FAMILY_NAME}\nconfig={:?}\nfinding={}",
            config,
            finding_fingerprint.to_hex()
        ),
    ))
    .with_baked_genesis(
        &discovered_iteration.configuration.def,
        baked_genesis_for_scenario(discovered_iteration.scenario.form())?,
    )?;

    let fuzz_report =
        graph.validate_unified_operation(&UnifiedGraphOperationEvidence::CoverageGuidedFuzzing(
            Box::new(CoverageGuidedFuzzingEvidence {
                family: family.clone(),
                run: fuzz_run.clone(),
                feedback_fingerprints: coverage_fingerprints.clone(),
                iteration: discovered_iteration.clone(),
            }),
        ))?;
    let reproduction_report = graph.validate_unified_operation(
        &UnifiedGraphOperationEvidence::ReproductionArtifact(Box::new(finding.clone())),
    )?;

    let store = MemoryDagStore::new();
    let save = graph.save(&store, &pre_failure)?;
    let save_report = graph.validate_unified_operation(&UnifiedGraphOperationEvidence::Save(
        Box::new(TemporalGraphSaveEvidence {
            configuration: pre_failure.clone(),
            save: save.clone(),
        }),
    ))?;
    let resume = graph.resume_checkpoint(save.checkpoint)?;
    let resume_report = graph.validate_unified_operation(
        &UnifiedGraphOperationEvidence::Resume(Box::new(TemporalGraphResumeEvidence {
            configuration: pre_failure.clone(),
            runtime: resume.clone(),
        })),
    )?;
    let fork = graph.fork(
        &pre_failure,
        vec![fault_campaign_alternate_decision(config)],
    )?;
    let fork_report = graph
        .validate_unified_operation(&UnifiedGraphOperationEvidence::Fork(Box::new(fork.clone())))?;

    Ok(FaultCampaignExampleReport {
        family_name: FAULT_CAMPAIGN_FAMILY_NAME.to_owned(),
        config,
        coverage_fingerprints,
        fuzz_run,
        discovered_iteration,
        violation_observations: violation.observations,
        violation_event_log: violation.event_log,
        violation_report: violation_replay.reproduced.clone(),
        violation_replay,
        finding,
        fuzz_report,
        reproduction_report,
        save,
        save_report,
        resume,
        resume_report,
        fork,
        fork_report,
    })
}

/// Runs a built-in example fixture through the deterministic local proof path.
///
/// # Errors
///
/// Returns [`ExampleCorpusError::Scheduler`] if the checked event-log path
/// rejects the fixture observations, [`ExampleCorpusError::AssertionsFailed`]
/// if the fixture's host-side assertions fail,
/// [`ExampleCorpusError::ReplayDiverged`] if the captured reproduction artifact
/// does not re-derive the same checked bytes,
/// [`ExampleCorpusError::ReplayScheduleInvalid`] if the captured artifact does
/// not carry a valid replay schedule script, or
/// [`ExampleCorpusError::DidNotPass`] if the fixture's event graph does not fire
/// a pass action.
pub fn run_example_scenario(
    fixture: &ExampleScenarioFixture,
) -> Result<ExampleScenarioRunReport, ExampleCorpusError> {
    let primary = run_example_scenario_material(&fixture.name, &fixture.scenario, &fixture.steps)?;
    let schedule = if fixture.name == HAPPY_PATH_SCENARIO_NAME {
        happy_path_schedule(&fixture.observations)?
    } else {
        example_schedule(&fixture.name, &fixture.steps)?
    };
    let reproduction = ReproductionArtifact::capture(&fixture.scenario, &schedule)?;
    let replayed = replay_example_scenario_artifact(&fixture.name, &reproduction)?;
    if replayed.canonical_event_log != primary.canonical_event_log
        || replayed.fingerprint_stream != primary.fingerprint_stream
        || replayed.assertion_report != primary.assertion_report
        || replayed.firings != primary.firings
        || replayed.scheduler_topology_change_applications
            != primary.scheduler_topology_change_applications
    {
        return Err(ExampleCorpusError::ReplayDiverged {
            scenario: fixture.name.clone(),
        });
    }

    Ok(ExampleScenarioRunReport {
        scenario_name: fixture.name.clone(),
        outcome: ExampleScenarioRunOutcome::Passed,
        canonical_event_log: primary.canonical_event_log,
        fingerprint_stream: primary.fingerprint_stream,
        assertion_report: primary.assertion_report,
        reproduction,
        replayed_canonical_event_log: replayed.canonical_event_log,
        replayed_fingerprint_stream: replayed.fingerprint_stream,
        firings: primary.firings,
        scheduler_topology_change_applications: primary.scheduler_topology_change_applications,
    })
}

/// Verifies that `runs` independent local reductions are byte-identical.
///
/// # Errors
///
/// Returns [`ExampleCorpusError::VerifyRunsZero`] when `runs` is zero,
/// [`ExampleCorpusError::VerifyDiverged`] when any run differs from the first
/// run, or the errors returned by [`run_example_scenario`].
pub fn verify_example_scenario_runs(
    fixture: &ExampleScenarioFixture,
    runs: usize,
) -> Result<ExampleScenarioVerifyReport, ExampleCorpusError> {
    if runs == 0 {
        return Err(ExampleCorpusError::VerifyRunsZero {
            scenario: fixture.name.clone(),
        });
    }
    let reference = run_example_scenario(fixture)?;
    for run_index in 1..runs {
        let candidate = run_example_scenario(fixture)?;
        if candidate.canonical_event_log != reference.canonical_event_log
            || candidate.fingerprint_stream != reference.fingerprint_stream
            || candidate.assertion_report != reference.assertion_report
            || candidate.replayed_canonical_event_log != reference.replayed_canonical_event_log
            || candidate.replayed_fingerprint_stream != reference.replayed_fingerprint_stream
            || candidate.reproduction.scenario_form().id()
                != reference.reproduction.scenario_form().id()
        {
            return Err(ExampleCorpusError::VerifyDiverged {
                scenario: fixture.name.clone(),
                reference_run: 0,
                differing_run: run_index,
            });
        }
    }
    Ok(ExampleScenarioVerifyReport {
        scenario_name: fixture.name.clone(),
        runs,
        canonical_event_log: reference.canonical_event_log,
        fingerprint_stream: reference.fingerprint_stream,
    })
}

/// Verifies the happy-path example with the example's default run count.
///
/// # Errors
///
/// Returns the errors documented by [`happy_path_scenario`] and
/// [`verify_example_scenario_runs`].
pub fn verify_happy_path_default_runs() -> Result<ExampleScenarioVerifyReport, ExampleCorpusError> {
    let fixture = happy_path_scenario()?;
    verify_example_scenario_runs(&fixture, HAPPY_PATH_RUNS)
}

/// Verifies the partition-recovery example with the default run count.
///
/// # Errors
///
/// Returns the errors documented by [`partition_recovery_scenario`] and
/// [`verify_example_scenario_runs`].
pub fn verify_partition_recovery_default_runs()
-> Result<ExampleScenarioVerifyReport, ExampleCorpusError> {
    let fixture = partition_recovery_scenario()?;
    verify_example_scenario_runs(&fixture, HAPPY_PATH_RUNS)
}

/// Verifies the crash+restart example with the default run count.
///
/// # Errors
///
/// Returns the errors documented by [`crash_restart_scenario`] and
/// [`verify_example_scenario_runs`].
pub fn verify_crash_restart_default_runs() -> Result<ExampleScenarioVerifyReport, ExampleCorpusError>
{
    let fixture = crash_restart_scenario()?;
    verify_example_scenario_runs(&fixture, HAPPY_PATH_RUNS)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ExampleScenarioRunCore {
    canonical_event_log: Vec<u8>,
    fingerprint_stream: Vec<u8>,
    assertion_report: HostAssertionReport,
    firings: EventFirings,
    scheduler_topology_change_applications: Vec<SchedulerTopologyChangeApplication>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ExampleReplayStep {
    Observations(Vec<ObservableEvent>),
    QuantumBoundary(u64),
}

pub(super) fn run_example_scenario_material(
    scenario_name: &str,
    scenario: &ScenarioDefForm,
    steps: &[ExampleReplayStep],
) -> Result<ExampleScenarioRunCore, ExampleCorpusError> {
    let graph = scenario.plan().event_graph();
    let scheduler_nodes = example_scheduler_nodes(scenario.world());
    let scheduler_edges = example_scheduler_edges(scenario.world());
    let mut scheduler = SingleScheduler::new(
        SchedulerLivenessScenario::from_canonical_material(
            scenario_name,
            16,
            SimInstant {
                ticks: scenario_run_time_limit(steps),
            },
            scheduler_nodes,
            Vec::new(),
        )
        .with_trigger_world(scenario.world())
        .with_effective_topology_edges(scheduler_edges),
    )?;
    let mut canonical_event_log = Vec::new();
    let mut assertion_oracle = BlackBoxHostOracle;
    let mut assertion_evaluator = HostAssertionEvaluator::new(scenario.properties())
        .with_world_white_box_policies(scenario.world());
    let mut state = EventGraphState::new();
    let mut observed_trigger_actions = 0;
    let mut pass_firings = None;

    for step in steps {
        let append = match step {
            ExampleReplayStep::Observations(observations) => {
                scheduler.append_observable_events(observations.clone())?
            }
            ExampleReplayStep::QuantumBoundary(ticks) => scheduler.append_evaluation_boundary(
                VirtualTime { ticks: *ticks },
                SchedulerEvaluationBoundaryKind::Quantum,
            )?,
        };
        canonical_event_log.extend_from_slice(&append.segment_bytes);
        if let Some(firings) = settle_example_step(
            &mut scheduler,
            graph,
            &mut state,
            scenario.world(),
            &mut assertion_evaluator,
            &mut assertion_oracle,
            &mut canonical_event_log,
            &mut observed_trigger_actions,
        )? {
            pass_firings = Some(firings);
        }
    }

    let Some(firings) = pass_firings else {
        return Err(ExampleCorpusError::DidNotPass {
            scenario: scenario_name.to_owned(),
        });
    };
    let assertion_report = assertion_evaluator.finalize_prefix(
        scheduler.condition_event_log_prefix(),
        &mut assertion_oracle,
    );
    if assertion_report.verdict().is_failed() {
        return Err(ExampleCorpusError::AssertionsFailed {
            scenario: scenario_name.to_owned(),
            failures: assertion_report.verdict().failures().len(),
        });
    }

    let fingerprint_stream =
        example_fingerprint_stream(scenario_name, scenario, &canonical_event_log);
    Ok(ExampleScenarioRunCore {
        canonical_event_log,
        fingerprint_stream,
        assertion_report,
        firings,
        scheduler_topology_change_applications: scheduler.topology_change_applications().to_vec(),
    })
}

// crucible-lint: allow rust-allow -- local exception is documented at the allow site.
#[allow(clippy::too_many_arguments)]
pub(super) fn settle_example_step(
    scheduler: &mut SingleScheduler,
    graph: &EventGraph,
    state: &mut EventGraphState,
    world: &World,
    assertion_evaluator: &mut HostAssertionEvaluator,
    assertion_oracle: &mut BlackBoxHostOracle,
    canonical_event_log: &mut Vec<u8>,
    observed_trigger_actions: &mut usize,
) -> Result<Option<EventFirings>, ExampleCorpusError> {
    let mut pass_firings = None;
    loop {
        observe_assertions_and_append_state_events(
            scheduler,
            canonical_event_log,
            assertion_evaluator,
            assertion_oracle,
        )?;
        let firings = evaluate_example_graph(scheduler, graph, state, world)?;
        if firings.is_empty() {
            break;
        }
        if firings.iter().any(|firing| action_passes(firing.action())) {
            pass_firings = Some(firings.clone());
        }
        let action_append = scheduler.apply_trigger_firings(&firings)?;
        canonical_event_log.extend_from_slice(&action_append.segment_bytes);
        scheduler.apply_queued_topology_changes_at_boundary()?;
        append_trigger_lifecycle_events(scheduler, canonical_event_log, observed_trigger_actions)?;
    }
    Ok(pass_firings)
}

pub(super) fn append_trigger_lifecycle_events(
    scheduler: &mut SingleScheduler,
    canonical_event_log: &mut Vec<u8>,
    observed_trigger_actions: &mut usize,
) -> Result<(), ExampleCorpusError> {
    let applications = scheduler.trigger_actions().applications.clone();
    let events = applications
        .iter()
        .skip(*observed_trigger_actions)
        .filter_map(trigger_lifecycle_event)
        .collect::<Vec<_>>();
    *observed_trigger_actions = applications.len();
    if events.is_empty() {
        return Ok(());
    }
    let append = scheduler.append_observable_events(events)?;
    canonical_event_log.extend_from_slice(&append.segment_bytes);
    Ok(())
}

pub(super) fn trigger_lifecycle_event(
    application: &TriggerActionApplication,
) -> Option<ObservableEvent> {
    match &application.action {
        Action::StopNode { node } => Some(ObservableEvent::node_state(
            application.at,
            node.clone(),
            NodeLifecycle::Crashed,
        )),
        Action::StartNode { node } => Some(ObservableEvent::node_state(
            application.at,
            node.clone(),
            NodeLifecycle::Started,
        )),
        Action::Group(_)
        | Action::ArmTimer { .. }
        | Action::CancelTimer { .. }
        | Action::CreateSavepoint { .. }
        | Action::Fork { .. }
        | Action::Pass
        | Action::Fail { .. }
        | Action::Log { .. } => None,
    }
}

pub(super) fn observe_assertions_and_append_state_events(
    scheduler: &mut SingleScheduler,
    canonical_event_log: &mut Vec<u8>,
    assertion_evaluator: &mut HostAssertionEvaluator,
    assertion_oracle: &mut BlackBoxHostOracle,
) -> Result<(), ExampleCorpusError> {
    let outcomes = assertion_evaluator
        .observe_prefix(scheduler.condition_event_log_prefix(), assertion_oracle);
    let events = outcomes
        .iter()
        .filter_map(assertion_state_event_from_outcome)
        .collect::<Vec<_>>();
    if events.is_empty() {
        return Ok(());
    }
    let append = scheduler.append_observable_events(events)?;
    canonical_event_log.extend_from_slice(&append.segment_bytes);
    assertion_evaluator.observe_prefix(scheduler.condition_event_log_prefix(), assertion_oracle);
    Ok(())
}

pub(super) fn assertion_state_event_from_outcome(
    outcome: &HostAssertionOutcome,
) -> Option<ObservableEvent> {
    let state = match outcome.kind {
        HostAssertionOutcomeKind::Satisfied => AssertionPhase::Satisfied,
        HostAssertionOutcomeKind::Violated => AssertionPhase::Violated,
        HostAssertionOutcomeKind::Passed
        | HostAssertionOutcomeKind::Warning
        | HostAssertionOutcomeKind::NeverEvaluated
        | HostAssertionOutcomeKind::NeverTriggered
        | HostAssertionOutcomeKind::NeverReachedWarn
        | HostAssertionOutcomeKind::NeverReachedFail => return None,
    };
    Some(ObservableEvent::assertion_state_changed(
        outcome.at,
        outcome.assertion.clone(),
        state,
    ))
}

pub(super) fn evaluate_example_graph(
    scheduler: &SingleScheduler,
    graph: &EventGraph,
    state: &mut EventGraphState,
    world: &World,
) -> Result<EventFirings, ExampleCorpusError> {
    let mut pass = ConditionEvaluationPass::from_log_prefix_ref(
        scheduler.condition_event_log_prefix(),
        NoNamedLeaves,
    )
    .with_timer_fires(scheduler.trigger_actions().armed_timers.clone())
    .with_scheduler_quiescence(scheduler.quiescence()?)
    .with_world_white_box_policies(world);
    Ok(pass.evaluate_event_graph(graph, state))
}

pub(super) fn scenario_run_time_limit(steps: &[ExampleReplayStep]) -> u64 {
    steps
        .iter()
        .map(|step| match step {
            ExampleReplayStep::Observations(observations) => observations
                .iter()
                .map(|observation| observation.at().ticks)
                .max()
                .unwrap_or(0),
            ExampleReplayStep::QuantumBoundary(ticks) => *ticks,
        })
        .max()
        .unwrap_or(0)
        .saturating_add(1)
}

pub(super) fn example_scheduler_nodes(world: &World) -> Vec<SchedulerScenarioNode> {
    world
        .vm_nodes()
        .iter()
        .map(|node| SchedulerScenarioNode {
            id: example_scheduler_node(&node.id),
            counter: NodeCounter { ticks: 0 },
            activity: SchedulerNodeActivity::Idle,
            network_lookahead: NetworkLookahead::Infinite,
            exact_local_event: ExactLocalEvent::NoArmedTimer,
        })
        .collect()
}

pub(super) fn example_scheduler_edges(world: &World) -> Vec<SchedulerLookaheadEdge> {
    world
        .links()
        .iter()
        .flat_map(|link| {
            let (left, right) = link.endpoints();
            let left = example_scheduler_node(left);
            let right = example_scheduler_node(right);
            [
                SchedulerLookaheadEdge::new(left.clone(), right.clone(), link.latency()),
                SchedulerLookaheadEdge::new(right, left, link.latency()),
            ]
        })
        .collect()
}

pub(super) fn example_scheduler_node(node: &NodeId) -> SchedulerNodeId {
    SchedulerNodeId {
        node: node.clone(),
        kind: SchedulingNodeKind::Vm,
    }
}

pub(super) fn replay_example_scenario_artifact(
    scenario_name: &str,
    reproduction: &ReproductionArtifact,
) -> Result<ExampleScenarioRunCore, ExampleCorpusError> {
    let replay = reproduction.replay()?;
    if replay.scenario != reproduction.scenario_form().id() {
        return Err(ExampleCorpusError::ReplayDiverged {
            scenario: scenario_name.to_owned(),
        });
    }
    let replay_steps = example_script_from_schedule(scenario_name, reproduction.schedule())?;
    run_example_scenario_material(scenario_name, reproduction.scenario_form(), &replay_steps)
}

pub(super) fn action_passes(action: &Action) -> bool {
    match action {
        Action::Pass => true,
        Action::Group(actions) => actions.iter().any(action_passes),
        Action::ArmTimer { .. }
        | Action::CancelTimer { .. }
        | Action::StartNode { .. }
        | Action::StopNode { .. }
        | Action::CreateSavepoint { .. }
        | Action::Fork { .. }
        | Action::Fail { .. }
        | Action::Log { .. } => false,
    }
}

pub(super) fn example_fingerprint_stream(
    scenario_name: &str,
    scenario: &ScenarioDefForm,
    canonical_event_log: &[u8],
) -> Vec<u8> {
    let log_hash = ContentHash::from_bytes(canonical_event_log);
    let material = format!(
        "corpus_version={BUILT_IN_EXAMPLE_CORPUS_VERSION}\nscenario={}\nscenario_id={}\nlog={}\n",
        scenario_name,
        scenario.id().to_hex(),
        log_hash.to_hex()
    );
    ContentHash::from_canonical_material("crucible.example-corpus.fingerprint.v1", &material)
        .to_hex()
        .into_bytes()
}

#[derive(Clone, Copy, Debug)]
pub(super) struct NoNamedLeaves;

impl ConditionLeafOracle for NoNamedLeaves {
    fn leaf_is_true(&mut self, leaf: ConditionLeaf<'_>) -> bool {
        match leaf {
            ConditionLeaf::Named { .. } | ConditionLeaf::GuestMarker { .. } => false,
        }
    }
}
