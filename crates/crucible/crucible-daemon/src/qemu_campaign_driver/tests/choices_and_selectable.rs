//! Next-choice discovery, signal-fault frontier, pending guest selectable, and held-host-stop tests.

use super::*;

#[test]
fn next_choice_retains_the_complete_discovery_bundle() {
    let input = input(StopCondition::NextChoice);
    let configuration = starting_configuration(&input);
    let discovery = choice_discovery(input.lineage().scenario());
    let opportunity = discovery.opportunity().id().expect("opportunity id");
    let mut quantum = outcome(configuration, Vec::new(), EventLogOffset::default(), 1);
    quantum.discovered_choices.push(discovery);
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([Ok(quantum)]),
        terminal: None,
        initial_quanta: 0,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);
    let mut driver = QemuFreshModeledDriver::new();

    let pending = expect_observation(
        driver
            .drive(
                &mut lifecycle,
                &input,
                &context(),
                QemuFreshStartMaterialization::genesis(),
            )
            .expect("next-choice stop"),
    );
    let product = driver.seal(pending, Vec::new()).expect("choice candidate");
    let candidate = prepared_semantic_observation(product);

    assert_eq!(
        candidate.observation().stop(),
        &StopOutcome::Reached(StopCondition::NextChoice)
    );
    assert_eq!(
        candidate.observation().discovered_choices(),
        &BTreeSet::from([opportunity])
    );
    assert_eq!(candidate.discovered_choices().len(), 1);
}

#[test]
fn next_choice_does_not_republish_a_selection_in_its_authenticated_start() {
    let genesis_input = input(StopCondition::NextChoice);
    let genesis = starting_configuration(&genesis_input);
    let selected_choice = choice_discovery_named(genesis_input.lineage().scenario(), "selected");
    let selection = Selection::new(
        selected_choice.opportunity(),
        selected_choice.domain(),
        ChoiceValue::Boolean(false),
        SelectionOrigin::Default,
    )
    .expect("selected starting choice");
    let selected = accepted_step(
        &genesis,
        Decision::Selection(SelectionDecision::new(&selection)),
    );
    let scenario_artifact =
        encode_crucible_scenario_artifact(genesis_input.scenario()).expect("scenario artifact");
    let selected_artifact =
        encode_crucible_configuration_artifact(&scenario_artifact, &selected.schedule)
            .expect("selected configuration artifact");
    let path = genesis_input.path().clone();
    let attempt = Attempt::new(
        AttemptStart::Discover {
            configuration: selected_artifact.id().expect("selected artifact id"),
        },
        path.id().expect("start path id"),
        StopCondition::NextChoice,
    )
    .expect("selected start attempt");
    let input = CrucibleAttemptExecution::from_test_parts(
        genesis_input.lineage().clone(),
        genesis_input.scenario().clone(),
        attempt,
        path,
        CrucibleResolvedAttemptStart::Discover {
            configuration: selected.clone(),
        },
    );
    let next_choice = choice_discovery_named(input.lineage().scenario(), "next");
    let mut quantum = outcome(selected.clone(), Vec::new(), EventLogOffset::default(), 1);
    quantum.discovered_choices = vec![selected_choice, next_choice.clone()];
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([Ok(quantum)]),
        terminal: None,
        initial_quanta: 0,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);
    let mut driver = QemuFreshModeledDriver::new();

    let pending = expect_observation(
        driver
            .drive(
                &mut lifecycle,
                &input,
                &context(),
                QemuFreshStartMaterialization::genesis(),
            )
            .expect("next choice after selected start"),
    );
    let candidate = prepared_semantic_observation(
        driver
            .seal(pending, Vec::new())
            .expect("next-choice candidate must not republish prior selection"),
    );

    assert_eq!(
        candidate.child().configuration(),
        configuration_id(&selected)
    );
    assert_eq!(
        candidate.observation().stop(),
        &StopOutcome::Reached(StopCondition::NextChoice)
    );
    assert!(candidate.produced_selections().is_empty());
    assert_eq!(candidate.discovered_choices().len(), 2);
    assert!(
        candidate
            .observation()
            .discovered_choices()
            .contains(&next_choice.opportunity().id().expect("next choice id"))
    );
}

#[test]
fn next_choice_preserves_settled_defaults_before_the_unresolved_choice() {
    let input = input(StopCondition::NextChoice);
    let genesis = starting_configuration(&input);
    let settled_choice = choice_discovery_named(input.lineage().scenario(), "settled");
    let settled_selection = Selection::new(
        settled_choice.opportunity(),
        settled_choice.domain(),
        ChoiceValue::Boolean(false),
        SelectionOrigin::Default,
    )
    .expect("same-boundary default selection");
    let selected = accepted_step(
        &genesis,
        Decision::Selection(SelectionDecision::new(&settled_selection)),
    );
    let unresolved_choice = choice_discovery_named(input.lineage().scenario(), "unresolved");
    let unresolved_opportunity = unresolved_choice
        .opportunity()
        .id()
        .expect("unresolved opportunity");
    let mut quantum = outcome(selected.clone(), Vec::new(), EventLogOffset::default(), 1);
    quantum.discovered_choices = vec![settled_choice, unresolved_choice];
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([Ok(quantum)]),
        terminal: None,
        initial_quanta: 0,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);
    let mut driver = QemuFreshModeledDriver::new();

    let pending = expect_observation(
        driver
            .drive(
                &mut lifecycle,
                &input,
                &context(),
                QemuFreshStartMaterialization::genesis(),
            )
            .expect("same-boundary selection before next choice"),
    );
    let candidate = prepared_semantic_observation(
        driver
            .seal(pending, Vec::new())
            .expect("next choice with settled default"),
    );

    assert_eq!(
        candidate.child().configuration(),
        configuration_id(&selected)
    );
    assert_eq!(candidate.produced_selections(), &[settled_selection]);
    assert!(
        candidate
            .produced_selections()
            .iter()
            .all(|selection| selection.opportunity() != unresolved_opportunity)
    );
    assert!(
        candidate
            .observation()
            .discovered_choices()
            .contains(&unresolved_opportunity)
    );
}

#[test]
fn produced_selections_are_scoped_to_the_start_schedule_suffix() {
    let input = input(StopCondition::Terminal);
    let genesis = starting_configuration(&input);
    let discovery = choice_discovery(input.lineage().scenario());
    let selection = Selection::new(
        discovery.opportunity(),
        discovery.domain(),
        ChoiceValue::Boolean(false),
        SelectionOrigin::Default,
    )
    .expect("default selection");
    let selected = accepted_step(
        &genesis,
        Decision::Selection(SelectionDecision::new(&selection)),
    );
    let discovered_ids = BTreeSet::from([discovery.opportunity().id().expect("discovery id")]);

    assert_eq!(
        produced_selections_after_start(&genesis, &selected, &discovered_ids)
            .expect("new default selection"),
        vec![selection]
    );

    let parent = ConfigurationId::from_hash(CampaignHash::from_bytes(genesis.id().bytes));
    let branch = Selection::new_campaign_branch(
        discovery.opportunity(),
        discovery.domain(),
        ChoiceValue::Boolean(true),
        discovery.opportunity().branch_point_id(parent),
    )
    .expect("campaign branch selection");
    let selected_branch = accepted_step(
        &genesis,
        Decision::Selection(SelectionDecision::new(&branch)),
    );
    assert!(
        produced_selections_after_start(&genesis, &selected_branch, &discovered_ids)
            .expect("repository-owned campaign branch")
            .is_empty()
    );

    assert!(
        produced_selections_after_start(&selected, &selected, &discovered_ids)
            .expect("already selected start")
            .is_empty()
    );
    assert!(matches!(
        produced_selections_after_start(&selected, &genesis, &discovered_ids),
        Err(QemuFreshModeledDriverError::StartSchedulePrefixMismatch)
    ));
}

#[test]
fn next_choice_publishes_the_live_signal_fault_frontier_at_its_exact_parent() {
    let input = input(StopCondition::NextChoice);
    let configuration = starting_configuration(&input);
    let discovery = signal_fault_choice_discovery(&configuration, 1);
    let opportunity = discovery.opportunity().id().expect("opportunity id");
    let mut quantum = outcome(
        configuration.clone(),
        Vec::new(),
        EventLogOffset::default(),
        1,
    );
    quantum.discovered_choices.push(discovery);
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([Ok(quantum)]),
        terminal: None,
        initial_quanta: 0,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);
    let mut driver = QemuFreshModeledDriver::new();

    let pending = expect_observation(
        driver
            .drive(
                &mut lifecycle,
                &input,
                &context(),
                QemuFreshStartMaterialization::genesis(),
            )
            .expect("live signal-fault choice stop"),
    );
    let product = driver
        .seal(pending, Vec::new())
        .expect("live signal-fault candidate");
    let candidate = prepared_semantic_observation(product);

    assert_eq!(
        candidate.child().configuration(),
        configuration_id(&configuration)
    );
    assert_eq!(
        candidate.observation().stop(),
        &StopOutcome::Reached(StopCondition::NextChoice)
    );
    assert_eq!(
        candidate.observation().discovered_choices(),
        &BTreeSet::from([opportunity])
    );
    let [discovery] = candidate.discovered_choices() else {
        panic!("exactly one signal-fault choice must be published")
    };
    assert!(matches!(
        discovery.opportunity().source(),
        ChoiceSource::Environment { adapter, .. }
            if adapter == crucible_engine::SIGNAL_FAULT_CAMPAIGN_ADAPTER
    ));
}

#[test]
fn signal_fault_frontier_is_not_published_after_execution_passes_it() {
    let input = input(StopCondition::NamedBoundary(String::from("target")));
    let configuration = starting_configuration(&input);
    let mut first = outcome(
        configuration.clone(),
        Vec::new(),
        EventLogOffset::default(),
        1,
    );
    first
        .discovered_choices
        .push(signal_fault_choice_discovery(&configuration, 1));
    let mut log = EventLog::new();
    let target = log
        .append_observable_events([ObservableEvent::guest_marker(
            Icount { retired: 2 },
            node("node-a"),
            MarkerId::from_name("target"),
        )])
        .expect("target marker segment");
    let second = outcome(configuration, target.entries, target.offset, 2);
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([Ok(first), Ok(second)]),
        terminal: None,
        initial_quanta: 0,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);
    let mut driver = QemuFreshModeledDriver::new();

    let pending = expect_observation(
        driver
            .drive(
                &mut lifecycle,
                &input,
                &context(),
                QemuFreshStartMaterialization::genesis(),
            )
            .expect("later named boundary"),
    );
    let product = driver
        .seal(pending, Vec::new())
        .expect("non-retrospective candidate");
    let candidate = prepared_semantic_observation(product);

    assert_eq!(owner.drives, 2);
    assert!(candidate.discovered_choices().is_empty());
    assert!(candidate.observation().discovered_choices().is_empty());
}

#[test]
fn pending_guest_choice_diagnostic_sampling_failure_is_nonsemantic() {
    let (input, node) = input_with_guest_selectable(StopCondition::NextChoice);
    let configuration = starting_configuration(&input);
    let diagnostic_config = crate::GuestSelectableBoundaryDiagnosticConfig::new(2)
        .expect("guest-selectable diagnostic policy");
    let (diagnostics, diagnostic_lines) =
        crate::guest_selectable::GuestSelectableBoundaryDiagnosticRecorder::capture(
            diagnostic_config,
        );
    let context = context().with_guest_selectable_boundary_diagnostics(diagnostics);
    let mut owner = PendingSelectableLifecycle {
        frontier: configuration,
        outcomes: VecDeque::new(),
        completed_coordinates: VecDeque::new(),
        pending: VecDeque::new(),
        active_pending: vec![pending_guest_request(node, None)],
        reply_entries: VecDeque::new(),
        replies: Vec::new(),
        completed_quanta: 0,
        drives: 0,
    };

    let pending = {
        let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);
        expect_observation(
            QemuFreshModeledDriver::new()
                .drive(
                    &mut lifecycle,
                    &input,
                    &context,
                    QemuFreshStartMaterialization::genesis(),
                )
                .expect("choice already pending at continuation start"),
        )
    };

    assert_eq!(owner.drives, 0);
    assert!(owner.replies.is_empty());
    assert_eq!(pending.discoveries.len(), 1);
    assert!(matches!(
        pending.stop,
        ModeledStop::Reached(StopCondition::NextChoice)
    ));
    let diagnostic_lines = diagnostic_lines.lock().expect("boundary diagnostics");
    assert_eq!(diagnostic_lines.len(), 1);
    assert!(diagnostic_lines[0].contains("stage=source-discovery"));
    assert!(diagnostic_lines[0].contains("attempt=crucible.campaign.attempt@"));
    assert!(diagnostic_lines[0].contains("decision_index=0"));
    assert!(diagnostic_lines[0].contains("trap_icount=41 stopped_icount=42 vcpu=0"));
    assert!(diagnostic_lines[0].contains("fingerprint_node=none"));
    assert!(diagnostic_lines[0].contains("fingerprint_at=none fingerprint=none"));
}

#[test]
fn named_boundary_reached_with_checkpoint_request_returns_the_semantic_stop() {
    let boundary = "checkpoint-coincident-boundary";
    let input = input(StopCondition::NamedBoundary(String::from(boundary)));
    let configuration = starting_configuration(&input);
    let mut event_log = EventLog::new();
    let event = event_log
        .append_observable_events([ObservableEvent::guest_marker(
            Icount { retired: 1 },
            node("node-a"),
            MarkerId::from_name(boundary),
        )])
        .expect("named-boundary event");
    let mut owner = PendingSelectableLifecycle {
        frontier: configuration.clone(),
        outcomes: VecDeque::from([outcome(configuration, event.entries, event.offset, 1)]),
        completed_coordinates: VecDeque::from([1]),
        pending: VecDeque::new(),
        active_pending: Vec::new(),
        reply_entries: VecDeque::new(),
        replies: Vec::new(),
        completed_quanta: 0,
        drives: 0,
    };
    let context = context();
    context.checkpoint_request().request_for_test();

    let pending = {
        let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);
        expect_observation(
            QemuFreshModeledDriver::new()
                .drive(
                    &mut lifecycle,
                    &input,
                    &context,
                    QemuFreshStartMaterialization::genesis(),
                )
                .expect("semantic stop must win over a coincident checkpoint"),
        )
    };

    assert_eq!(owner.drives, 1);
    assert!(matches!(
        pending.stop,
        ModeledStop::Reached(StopCondition::NamedBoundary(name)) if name == boundary
    ));
}

#[test]
fn pending_default_reply_at_start_reaches_event_count_without_an_extra_quantum() {
    let (input, node) = input_with_guest_selectable(StopCondition::EventCount(1));
    let configuration = starting_configuration(&input);
    let mut event_log = EventLog::new();
    let reply_event = event_log
        .append_observable_events([ObservableEvent::guest_marker(
            Icount { retired: 0 },
            node.clone(),
            MarkerId::from_name("selection-reply"),
        )])
        .expect("reply event");
    let mut owner = PendingSelectableLifecycle {
        frontier: configuration,
        outcomes: VecDeque::new(),
        completed_coordinates: VecDeque::new(),
        pending: VecDeque::new(),
        active_pending: vec![pending_guest_request(node.clone(), None)],
        reply_entries: VecDeque::from([reply_event.entries.clone()]),
        replies: Vec::new(),
        completed_quanta: 0,
        drives: 0,
    };

    let pending = {
        let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);
        expect_observation(
            QemuFreshModeledDriver::new()
                .drive(
                    &mut lifecycle,
                    &input,
                    &context(),
                    QemuFreshStartMaterialization::genesis(),
                )
                .expect("pending default reaches the event-count stop"),
        )
    };

    assert_eq!(owner.drives, 0);
    assert_eq!(owner.replies.len(), 1);
    assert_eq!(pending.event_log.len(), 1);
    assert!(matches!(
        pending.stop,
        ModeledStop::Reached(StopCondition::EventCount(1))
    ));

    let target_proof = QemuSavepointReplayProof::from_reached_boundary(
        &pending.configuration,
        pending.completed_quanta,
        pending.terminal_at,
        &pending.event_log,
    )
    .expect("selected guest boundary proof");
    let target = QemuSelectedResumeBoundary::new(pending.configuration.clone(), target_proof);
    let mut replay_owner = PendingSelectableLifecycle {
        frontier: starting_configuration(&input),
        outcomes: VecDeque::new(),
        completed_coordinates: VecDeque::new(),
        pending: VecDeque::new(),
        active_pending: vec![pending_guest_request(node, None)],
        reply_entries: VecDeque::from([reply_event.entries]),
        replies: Vec::new(),
        completed_quanta: 0,
        drives: 0,
    };
    let replayed = {
        let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut replay_owner);
        expect_observation(
            replay_modeled_attempt_to_boundary(
                &mut lifecycle,
                &input,
                &context(),
                QemuFreshStartMaterialization::genesis(),
                &target,
            )
            .expect("guest selection must reproduce the exact private boundary"),
        )
    };
    let replay_proof =
        QemuSavepointReplayProof::from_checkpoint_replay_boundary(replayed, reply_event.offset)
            .expect("selected guest replay has the same segmented offset");

    assert_eq!(
        replay_proof,
        target_proof
            .with_event_log_offset(reply_event.offset)
            .expect("source segmented offset")
    );
    assert_eq!(replay_owner.drives, 0);
    assert_eq!(replay_owner.replies.len(), 1);
}

#[test]
fn checkpoint_replay_matches_the_pre_choice_pending_boundary() {
    let (input, node) = input_with_guest_selectable(StopCondition::ExecutionQuanta(5));
    let configuration = starting_configuration(&input);
    let target = QemuSelectedResumeBoundary::new(
        configuration.clone(),
        QemuSavepointReplayProof::from_reached_boundary(
            &configuration,
            1,
            VirtualTime { ticks: 1 },
            &[],
        )
        .expect("target proof"),
    );
    let mut owner = PendingSelectableLifecycle {
        frontier: configuration.clone(),
        outcomes: VecDeque::from([outcome(
            configuration,
            Vec::new(),
            EventLogOffset::default(),
            1,
        )]),
        completed_coordinates: VecDeque::from([1]),
        pending: VecDeque::from([vec![pending_guest_request(node, None)]]),
        active_pending: Vec::new(),
        reply_entries: VecDeque::new(),
        replies: Vec::new(),
        completed_quanta: 0,
        drives: 0,
    };

    let pending = {
        let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);
        expect_observation(
            replay_modeled_attempt_to_boundary(
                &mut lifecycle,
                &input,
                &context(),
                QemuFreshStartMaterialization::genesis(),
                &target,
            )
            .expect("replay must stop before applying the pending default"),
        )
    };

    assert_eq!(owner.drives, 1);
    assert!(owner.replies.is_empty());
    assert_eq!(owner.active_pending.len(), 1);
    assert!(matches!(pending.stop, ModeledStop::ReplayBoundary));
}

#[test]
fn pending_guest_choice_stops_without_reply_and_retains_scenario_discovery() {
    let (input, node) = input_with_guest_selectable(StopCondition::NextChoice);
    let configuration = starting_configuration(&input);
    let mut owner = PendingSelectableLifecycle {
        frontier: configuration.clone(),
        outcomes: VecDeque::from([outcome(
            configuration.clone(),
            Vec::new(),
            EventLogOffset::default(),
            2_100,
        )]),
        completed_coordinates: VecDeque::from([0]),
        pending: VecDeque::from([vec![pending_guest_request(node, None)]]),
        active_pending: Vec::new(),
        reply_entries: VecDeque::new(),
        replies: Vec::new(),
        completed_quanta: 0,
        drives: 0,
    };
    let pending = {
        let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);
        expect_observation(
            QemuFreshModeledDriver::new()
                .drive(
                    &mut lifecycle,
                    &input,
                    &context(),
                    QemuFreshStartMaterialization::genesis(),
                )
                .expect("guest choice discovery"),
        )
    };

    assert_eq!(pending.configuration, configuration);
    assert_eq!(pending.discoveries.len(), 1);
    assert!(owner.replies.is_empty());
}

#[test]
fn pending_guest_choice_waits_for_the_global_frontier() {
    let (input, node) = input_with_guest_selectable(StopCondition::NextChoice);
    let mut configuration = starting_configuration(&input);
    let mut discoveries = RetainedChoiceDiscoveries::default();
    let mut owner = PendingSelectableLifecycle {
        frontier: configuration.clone(),
        outcomes: VecDeque::new(),
        completed_coordinates: VecDeque::new(),
        pending: VecDeque::new(),
        active_pending: vec![pending_guest_request(node, None)],
        reply_entries: VecDeque::new(),
        replies: Vec::new(),
        completed_quanta: 0,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);

    let early = resolve_pending_guest_choices_at_configuration(
        &mut lifecycle,
        &input,
        &context(),
        &mut configuration,
        &mut discoveries,
        Some(VirtualTime { ticks: 2_050 }),
    )
    .expect("future choice remains parked");
    assert!(early.is_empty());
    assert!(discoveries.discoveries.is_empty());

    let ready = resolve_pending_guest_choices_at_configuration(
        &mut lifecycle,
        &input,
        &context(),
        &mut configuration,
        &mut discoveries,
        Some(VirtualTime { ticks: 2_100 }),
    )
    .expect("choice becomes visible at its stopped boundary");
    assert!(ready.is_empty());
    assert_eq!(discoveries.discoveries.len(), 1);
    assert_eq!(owner.active_pending.len(), 1);
    assert!(owner.replies.is_empty());
}

#[test]
fn pending_guest_choice_applies_and_replies_with_exact_default() {
    let (input, node) = input_with_guest_selectable(StopCondition::EventCount(1));
    let configuration = starting_configuration(&input);
    let mut event_log = EventLog::new();
    let event = event_log
        .append_observable_events([ObservableEvent::guest_marker(
            Icount { retired: 41 },
            node.clone(),
            MarkerId::from_name("after-choice"),
        )])
        .expect("choice event");
    let mut owner = PendingSelectableLifecycle {
        frontier: configuration.clone(),
        outcomes: VecDeque::from([outcome(configuration, event.entries, event.offset, 2_100)]),
        completed_coordinates: VecDeque::from([0]),
        pending: VecDeque::from([vec![pending_guest_request(node, None)]]),
        active_pending: Vec::new(),
        reply_entries: VecDeque::new(),
        replies: Vec::new(),
        completed_quanta: 0,
        drives: 0,
    };
    let pending = {
        let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);
        expect_observation(
            QemuFreshModeledDriver::new()
                .drive(
                    &mut lifecycle,
                    &input,
                    &context(),
                    QemuFreshStartMaterialization::genesis(),
                )
                .expect("guest default selection"),
        )
    };

    let decision = pending
        .configuration
        .schedule
        .decisions()
        .last()
        .expect("default selection decision");
    let Decision::Selection(decision) = decision else {
        panic!("guest default must append one typed selection")
    };
    let selection = decision.selection().expect("canonical guest selection");
    assert_eq!(selection.origin(), SelectionOrigin::Default);
    assert_eq!(selection.value(), &ChoiceValue::Boolean(false));
    assert_eq!(pending.discoveries.len(), 1);
    assert_eq!(owner.replies.len(), 1);
    assert_eq!(
        owner.replies[0].status(),
        crucible_qemu_protocol::SelectionReplyStatus::Selected
    );
    assert_eq!(
        owner.replies[0].selected_value(),
        Some(ChoiceValue::Boolean(false).canonical_bytes().as_slice())
    );

    let scenario = encode_crucible_scenario_artifact(input.scenario())
        .expect("guest selectable scenario artifact");
    let candidate =
        encode_crucible_configuration_artifact(&scenario, &input.start().configuration().schedule)
            .expect("candidate before the default guest choice");
    let discovery = pending
        .discoveries
        .values()
        .next()
        .expect("retained guest discovery");
    let locked_selection = Selection::new(
        discovery.opportunity(),
        discovery.domain(),
        selection.value().clone(),
        SelectionOrigin::LockedReplay,
    )
    .expect("same choice with a non-default origin");
    let nondefault_configuration = accepted_step(
        input.start().configuration(),
        Decision::Selection(SelectionDecision::new(&locked_selection)),
    );
    let nondefault = QemuFreshPendingObservation {
        input: pending.input.clone(),
        configuration: nondefault_configuration,
        stop: ModeledStop::Reached(input.attempt().stop().clone()),
        event_log: pending.event_log.clone(),
        event_log_bytes: pending.event_log_bytes,
        discoveries: pending.discoveries.clone(),
        preselection: None,
        terminal_quiescence: pending.terminal_quiescence.clone(),
        terminal_at: pending.terminal_at,
        completed_quanta: pending.completed_quanta,
        attempt_event_count: pending.attempt_event_count,
    };
    let error = build_finding_candidate_boundary_evidence(pending, &candidate, Vec::new(), None)
        .expect_err("a default guest continuation must reject this candidate");
    assert!(matches!(
        error,
        QemuFreshModeledDriverError::FindingCandidateSelectionContinued
    ));

    let error = build_finding_candidate_boundary_evidence(nondefault, &candidate, Vec::new(), None)
        .expect_err("a non-default selection must remain a strict artifact error");
    assert!(matches!(error, QemuFreshModeledDriverError::Artifact(_)));
}

#[test]
fn zero_progress_choice_discovery_does_not_consume_execution_quanta() {
    let (input, node) = input_with_guest_selectable(StopCondition::ExecutionQuanta(1));
    let configuration = starting_configuration(&input);
    let mut owner = PendingSelectableLifecycle {
        frontier: configuration.clone(),
        outcomes: VecDeque::from([
            outcome(
                configuration.clone(),
                Vec::new(),
                EventLogOffset::default(),
                0,
            ),
            outcome(configuration, Vec::new(), EventLogOffset::default(), 2_100),
        ]),
        completed_coordinates: VecDeque::from([0, 1]),
        pending: VecDeque::from([vec![pending_guest_request(node, None)], Vec::new()]),
        active_pending: Vec::new(),
        reply_entries: VecDeque::new(),
        replies: Vec::new(),
        completed_quanta: 0,
        drives: 0,
    };

    let pending = {
        let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);
        expect_observation(
            QemuFreshModeledDriver::new()
                .drive(
                    &mut lifecycle,
                    &input,
                    &context(),
                    QemuFreshStartMaterialization::genesis(),
                )
                .expect("execution-quanta stop after a zero-progress choice"),
        )
    };

    assert_eq!(owner.drives, 2);
    assert_eq!(owner.completed_quanta, 1);
    assert_eq!(owner.replies.len(), 1);
    assert!(matches!(
        pending.stop,
        ModeledStop::Reached(StopCondition::ExecutionQuanta(1))
    ));
    assert_eq!(pending.configuration.schedule.len(), 1);
}

#[test]
fn held_host_stop_resolves_guest_selectable_ahead_of_held_peer_frontier() {
    // Reproduces the 2-node host-concurrent pause where choice-node commits a
    // GuestSelectable at 553_226_779_750 while choice-peer's caught-up RUN is
    // held at 553_000_000_000, leaving outcome.frontier < boundary.
    let request = SelectionRequest::new(9, "product.recovery", "routing-epoch-7", None, 256)
        .expect("guest selection request");
    let pause_tick = 553_226_779_750_u64;
    let peer_frontier = 553_000_000_000_u64;
    let trap_tick = pause_tick
        - crucible_qemu_protocol::selectable_catalog_plan::SELECTABLE_NATIVE_HANDOFF_TICKS_PS;

    // 1. NextChoice must discover the choice at that boundary instead of
    //    deferring it and calling drive_quantum() while held.
    let (next_choice_input, node) = input_with_guest_selectable(StopCondition::NextChoice);
    let next_choice_config = starting_configuration(&next_choice_input);
    let pending_req = crucible_qemu_host::QemuNodeSelectablePendingRequest::from_test_parts(
        node.clone(),
        SelectablePlanPendingRequest::new(request.clone(), 1, trap_tick, 0, 0x1000),
    );
    let mut next_choice_owner = HeldHostStopSelectableLifecycle {
        frontier: next_choice_config.clone(),
        outcomes: VecDeque::from([outcome(
            next_choice_config,
            Vec::new(),
            EventLogOffset::default(),
            peer_frontier,
        )]),
        completed_coordinates: VecDeque::from([8849]),
        pending: VecDeque::from([vec![pending_req.clone()]]),
        active_pending: Vec::new(),
        held_host_stop: false,
        replies: Vec::new(),
        completed_quanta: 0,
        drives: 0,
    };
    let discovered = {
        let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut next_choice_owner);
        expect_observation(
            QemuFreshModeledDriver::new()
                .drive(
                    &mut lifecycle,
                    &next_choice_input,
                    &context(),
                    QemuFreshStartMaterialization::genesis(),
                )
                .expect("held host stop must surface NextChoice instead of stalling"),
        )
    };
    assert_eq!(next_choice_owner.drives, 1);
    assert_eq!(discovered.discoveries.len(), 1);
    assert!(matches!(
        discovered.stop,
        ModeledStop::Reached(StopCondition::NextChoice)
    ));

    // 2. Non-choice-stopping attempts must reply immediately, settling the held
    //    host stop before the subsequent drive_quantum().
    let (quanta_input, _) = input_with_guest_selectable(StopCondition::ExecutionQuanta(2));
    let quanta_config = starting_configuration(&quanta_input);
    let mut quanta_owner = HeldHostStopSelectableLifecycle {
        frontier: quanta_config.clone(),
        outcomes: VecDeque::from([
            outcome(
                quanta_config.clone(),
                Vec::new(),
                EventLogOffset::default(),
                peer_frontier,
            ),
            outcome(
                quanta_config,
                Vec::new(),
                EventLogOffset::default(),
                pause_tick,
            ),
        ]),
        completed_coordinates: VecDeque::from([1, 2]),
        pending: VecDeque::from([vec![pending_req], Vec::new()]),
        active_pending: Vec::new(),
        held_host_stop: false,
        replies: Vec::new(),
        completed_quanta: 0,
        drives: 0,
    };
    let finished = {
        let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut quanta_owner);
        expect_observation(
            QemuFreshModeledDriver::new()
                .drive(
                    &mut lifecycle,
                    &quanta_input,
                    &context(),
                    QemuFreshStartMaterialization::genesis(),
                )
                .expect("held host stop must settle via default reply before next quantum"),
        )
    };
    assert_eq!(quanta_owner.drives, 2);
    assert_eq!(quanta_owner.replies.len(), 1);
    assert!(!quanta_owner.held_host_stop);
    assert_eq!(finished.configuration.schedule.len(), 1);
    assert!(matches!(
        finished.stop,
        ModeledStop::Reached(StopCondition::ExecutionQuanta(2))
    ));
}
