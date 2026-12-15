//! Virtual-time bounds, policy timeouts, intrinsic choice fallbacks, and resume accounting tests.

use super::*;

#[test]
fn virtual_time_boundary_caps_a_quantum_before_a_later_terminal() {
    let deadline = 2_000_000;
    let attempt = input(StopCondition::VirtualTimePicoseconds(deadline));
    let configuration = starting_configuration(&attempt);
    let mut lifecycle = TerminalCrossingLifecycle {
        configuration,
        attempt_stop_frontier: None,
        completed_quanta: 0,
        terminal: false,
    };

    let pending = expect_observation(
        drive_modeled_attempt(
            &mut lifecycle,
            &attempt,
            &context(),
            QemuFreshStartMaterialization::genesis(),
        )
        .expect("virtual-time boundary"),
    );

    assert_eq!(
        lifecycle.attempt_stop_frontier,
        Some(VirtualTime { ticks: deadline })
    );
    assert_eq!(lifecycle.completed_quanta, 1);
    assert!(!lifecycle.terminal);
    assert!(matches!(
        pending.stop,
        ModeledStop::Reached(StopCondition::VirtualTimePicoseconds(value)) if value == deadline
    ));
    assert_eq!(pending.terminal_at.ticks, deadline);

    let continuation = input(StopCondition::ExecutionQuanta(1));
    expect_observation(
        drive_modeled_attempt(
            &mut lifecycle,
            &continuation,
            &context(),
            QemuFreshStartMaterialization::at_quanta(1),
        )
        .expect("non-time continuation"),
    );
    assert_eq!(lifecycle.attempt_stop_frontier, None);
}

#[test]
fn combined_stop_uses_the_first_absolute_bound() {
    let stop = StopCondition::VirtualTimeOrExecutionQuanta {
        virtual_time_picoseconds: 10,
        execution_quanta: 2,
    };
    let input = input(stop.clone());
    let configuration = starting_configuration(&input);
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([
            Ok(outcome(
                configuration.clone(),
                Vec::new(),
                EventLogOffset::default(),
                4,
            )),
            Ok(outcome(
                configuration,
                Vec::new(),
                EventLogOffset::default(),
                8,
            )),
        ]),
        terminal: None,
        initial_quanta: 0,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);

    let pending = expect_observation(
        QemuFreshModeledDriver::new()
            .drive(
                &mut lifecycle,
                &input,
                &context(),
                QemuFreshStartMaterialization::genesis(),
            )
            .expect("combined absolute stop"),
    );

    assert_eq!(owner.drives, 2);
    assert!(matches!(pending.stop, ModeledStop::Reached(reached) if reached == stop));
    assert_eq!(pending.terminal_at.ticks, 8);
}

#[test]
fn policy_timeout_prefers_virtual_time_at_a_shared_completed_quantum() {
    let stop = StopCondition::Bounded {
        primary: Box::new(StopCondition::NamedBoundary(String::from("later"))),
        virtual_time_picoseconds: Some(10),
        execution_quanta: Some(2),
    };
    let input = input(StopCondition::Terminal);
    let configuration = starting_configuration(&input);
    let outcome = outcome(configuration, Vec::new(), EventLogOffset::default(), 10);
    let discoveries = BTreeMap::new();
    let evidence = QuantumStopEvidence {
        properties: input.scenario().properties(),
        outcome: &outcome,
        observed_event_count: 0,
        quantum_start_completed_quanta: 1,
        completed_quanta: 2,
        discoveries: &discoveries,
        prior_entries: &[],
    };

    assert!(matches!(
        reached_requested_stop(&stop, &evidence).expect("policy stop"),
        Some(ModeledStop::PolicyTimeout {
            kind: PolicyTimeoutKind::VirtualTime,
            proof,
            ..
        }) if proof.frontier_picoseconds() == 10 && proof.completed_quanta() == 2
    ));
}

#[test]
fn policy_virtual_timeout_seals_a_typed_stop_with_retained_causal_marker() {
    let stop = StopCondition::Bounded {
        primary: Box::new(StopCondition::Terminal),
        virtual_time_picoseconds: Some(1),
        execution_quanta: Some(2),
    };
    let input = input(stop.clone());
    let configuration = starting_configuration(&input);
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([Ok(outcome(
            configuration,
            Vec::new(),
            EventLogOffset::default(),
            1,
        ))]),
        terminal: None,
        initial_quanta: 0,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);
    let mut pending = expect_observation(
        drive_modeled_attempt(
            &mut lifecycle,
            &input,
            &context(),
            QemuFreshStartMaterialization::genesis(),
        )
        .expect("policy timeout"),
    );

    let timeout = retain_modeled_timeout(&mut pending)
        .expect("retained modeled timeout")
        .expect("virtual timeout record");
    assert_eq!(timeout.budget_kind, FailureTimeoutBudgetKind::VirtualTime);
    assert_eq!(timeout.configured_limit, Some(1));
    assert_eq!(timeout.at_virtual_time.ticks, 1);
    assert!(pending.event_log.iter().any(|entry| {
        entry.event_payload().kind() == "execution_budget_exhausted"
            && entry.event_payload().string("budget_kind") == Some("virtual-time")
    }));

    let candidate = prepared_semantic_observation(
        QemuFreshModeledDriver::new()
            .seal(pending, Vec::new())
            .expect("typed timeout candidate"),
    );
    assert!(matches!(
        candidate.observation().stop(),
        StopOutcome::PolicyTimeout {
            stop: reached,
            kind: PolicyTimeoutKind::VirtualTime,
            proof,
        } if *reached == stop && proof.frontier_picoseconds() == 1 && proof.completed_quanta() == 1
    ));
}

#[test]
fn bounded_primary_retains_its_exact_predeadline_coordinate() {
    let stop = StopCondition::Bounded {
        primary: Box::new(StopCondition::VirtualTimePicoseconds(4)),
        virtual_time_picoseconds: Some(10),
        execution_quanta: Some(2),
    };
    let input = input(StopCondition::Terminal);
    let configuration = starting_configuration(&input);
    let outcome = outcome(configuration, Vec::new(), EventLogOffset::default(), 4);
    let discoveries = BTreeMap::new();
    let evidence = QuantumStopEvidence {
        properties: input.scenario().properties(),
        outcome: &outcome,
        observed_event_count: 0,
        quantum_start_completed_quanta: 0,
        completed_quanta: 1,
        discoveries: &discoveries,
        prior_entries: &[],
    };

    assert!(matches!(
        reached_requested_stop(&stop, &evidence).expect("primary stop"),
        Some(ModeledStop::BoundedPrimaryReached { proof, .. })
            if proof.frontier_picoseconds() == 4 && proof.completed_quanta() == 1
    ));
}

#[test]
fn bounded_next_choice_intrinsic_fallback_is_not_a_choice() {
    let stop = StopCondition::Bounded {
        primary: Box::new(StopCondition::NextChoiceOrExecutionQuanta {
            execution_quanta: 1,
        }),
        virtual_time_picoseconds: Some(10),
        execution_quanta: Some(2),
    };
    let input = input(stop.clone());
    let configuration = starting_configuration(&input);
    let outcome = outcome(configuration, Vec::new(), EventLogOffset::default(), 4);
    let discoveries = BTreeMap::new();
    let evidence = QuantumStopEvidence {
        properties: input.scenario().properties(),
        outcome: &outcome,
        observed_event_count: 0,
        quantum_start_completed_quanta: 0,
        completed_quanta: 1,
        discoveries: &discoveries,
        prior_entries: &[],
    };

    assert!(matches!(
        reached_requested_stop(&stop, &evidence).expect("intrinsic fallback"),
        Some(ModeledStop::BoundedPrimaryTimeout { proof, .. })
            if proof.frontier_picoseconds() == 4 && proof.completed_quanta() == 1
    ));
}

#[test]
fn bounded_next_choice_reaches_an_actual_choice_before_intrinsic_fallback() {
    let stop = StopCondition::Bounded {
        primary: Box::new(StopCondition::NextChoiceOrExecutionQuanta {
            execution_quanta: 2,
        }),
        virtual_time_picoseconds: Some(10),
        execution_quanta: Some(3),
    };
    let input = input(stop.clone());
    let configuration = starting_configuration(&input);
    let mut outcome = outcome(configuration, Vec::new(), EventLogOffset::default(), 4);
    outcome
        .discovered_choices
        .push(choice_discovery(input.lineage().scenario()));
    let discoveries = BTreeMap::new();
    let evidence = QuantumStopEvidence {
        properties: input.scenario().properties(),
        outcome: &outcome,
        observed_event_count: 0,
        quantum_start_completed_quanta: 0,
        completed_quanta: 1,
        discoveries: &discoveries,
        prior_entries: &[],
    };

    assert!(matches!(
        reached_requested_stop(&stop, &evidence).expect("actual choice"),
        Some(ModeledStop::BoundedPrimaryReached { proof, .. })
            if proof.frontier_picoseconds() == 4 && proof.completed_quanta() == 1
    ));
}

#[test]
fn bounded_next_choice_reached_accepts_a_live_preselection_handoff() {
    let stop = StopCondition::Bounded {
        primary: Box::new(StopCondition::NextChoice),
        virtual_time_picoseconds: Some(10),
        execution_quanta: Some(3),
    };
    let reached = ModeledStop::BoundedPrimaryReached {
        stop,
        proof: BoundedStopProof::new(4, 1),
    };

    assert!(is_next_choice_stop(&reached));
}

#[test]
fn bounded_next_choice_intrinsic_fallback_wins_a_same_quantum_choice() {
    let stop = StopCondition::Bounded {
        primary: Box::new(StopCondition::NextChoiceOrExecutionQuanta {
            execution_quanta: 2,
        }),
        virtual_time_picoseconds: Some(10),
        execution_quanta: Some(3),
    };
    let input = input(stop.clone());
    let configuration = starting_configuration(&input);
    let mut outcome = outcome(configuration, Vec::new(), EventLogOffset::default(), 4);
    outcome
        .discovered_choices
        .push(choice_discovery(input.lineage().scenario()));
    let discoveries = BTreeMap::new();
    let evidence = QuantumStopEvidence {
        properties: input.scenario().properties(),
        outcome: &outcome,
        observed_event_count: 0,
        quantum_start_completed_quanta: 1,
        completed_quanta: 2,
        discoveries: &discoveries,
        prior_entries: &[],
    };

    assert!(matches!(
        reached_requested_stop(&stop, &evidence).expect("same-quantum fallback"),
        Some(ModeledStop::BoundedPrimaryTimeout { proof, .. })
            if proof.frontier_picoseconds() == 4 && proof.completed_quanta() == 2
    ));
}

#[test]
fn next_choice_ignores_a_discovery_defaulted_in_the_same_quantum() {
    let stop = StopCondition::NextChoice;
    let input = input(stop.clone());
    let parent = starting_configuration(&input);
    let discovery = choice_discovery(input.lineage().scenario());
    let selection = Selection::new(
        discovery.opportunity(),
        discovery.domain(),
        discovery.opportunity().default().clone(),
        SelectionOrigin::Default,
    )
    .expect("default selection");
    let selected = try_step(
        &parent,
        Decision::Selection(SelectionDecision::new(&selection)),
    )
    .expect("selected child");
    let mut outcome = outcome(selected, Vec::new(), EventLogOffset::default(), 4);
    outcome.discovered_choices.push(discovery);
    let discoveries = BTreeMap::new();
    let evidence = QuantumStopEvidence {
        properties: input.scenario().properties(),
        outcome: &outcome,
        observed_event_count: 0,
        quantum_start_completed_quanta: 0,
        completed_quanta: 1,
        discoveries: &discoveries,
        prior_entries: &[],
    };

    assert!(
        reached_requested_stop(&stop, &evidence)
            .expect("defaulted discovery is well formed")
            .is_none()
    );
}

#[test]
fn absolute_stop_at_resume_boundary_does_not_drive_another_quantum() {
    let stop = StopCondition::ExecutionQuanta(3);
    let input = input(stop.clone());
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::new(),
        terminal: None,
        initial_quanta: 3,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);

    let pending = expect_observation(
        QemuFreshModeledDriver::new()
            .drive(
                &mut lifecycle,
                &input,
                &context(),
                QemuFreshStartMaterialization::at_quanta(3),
            )
            .expect("absolute stop at restored boundary"),
    );

    assert_eq!(owner.drives, 0);
    assert!(matches!(pending.stop, ModeledStop::Reached(reached) if reached == stop));
}

#[test]
fn restored_start_at_intrinsic_choice_fallback_seals_exact_timeout() {
    let stop = StopCondition::Bounded {
        primary: Box::new(StopCondition::NextChoiceOrExecutionQuanta {
            execution_quanta: 7,
        }),
        virtual_time_picoseconds: None,
        execution_quanta: Some(12),
    };
    let input = input(stop);
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::new(),
        terminal: None,
        initial_quanta: 7,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);

    let pending = expect_observation(
        QemuFreshModeledDriver::new()
            .drive(
                &mut lifecycle,
                &input,
                &context(),
                QemuFreshStartMaterialization::from_resume_parts(
                    input.start().configuration().clone(),
                    Vec::new(),
                    0,
                    7,
                    VirtualTime::default(),
                    SchedulerQuiescence::default(),
                    None,
                ),
            )
            .expect("exact intrinsic fallback at restored start"),
    );

    assert_eq!(owner.drives, 0);
    assert!(matches!(
        pending.stop,
        ModeledStop::BoundedPrimaryTimeout { proof, .. }
            if proof.completed_quanta() == 7
    ));
}

fn assert_past_intrinsic_choice_fallback_fails(
    materialization: impl FnOnce(&CrucibleAttemptExecution) -> QemuFreshStartMaterialization,
) {
    let stop = StopCondition::Bounded {
        primary: Box::new(StopCondition::NextChoiceOrExecutionQuanta {
            execution_quanta: 7,
        }),
        virtual_time_picoseconds: None,
        execution_quanta: Some(12),
    };
    let input = input(stop);
    let mut owner = FakeLifecycle::idle(10);
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);

    let result = QemuFreshModeledDriver::new().drive(
        &mut lifecycle,
        &input,
        &context(),
        materialization(&input),
    );

    assert!(matches!(
        result,
        Err(AttemptWorkerFailure::Terminal(
            QemuFreshModeledDriverError::SelectedResumeBeyondAttemptStop
        ))
    ));
    assert_eq!(owner.drives, 0);
}

#[test]
fn restored_start_past_intrinsic_choice_fallback_fails_before_sealing() {
    assert_past_intrinsic_choice_fallback_fails(|input| {
        QemuFreshStartMaterialization::from_resume_parts(
            input.start().configuration().clone(),
            Vec::new(),
            0,
            10,
            VirtualTime::default(),
            SchedulerQuiescence::default(),
            None,
        )
    });
}

#[test]
fn continued_origin_past_intrinsic_choice_fallback_fails_before_sealing() {
    assert_past_intrinsic_choice_fallback_fails(|_| {
        QemuFreshStartMaterialization::from_origin_parts(
            Vec::new(),
            0,
            10,
            VirtualTime::default(),
            Some(SchedulerQuiescence::default()),
        )
    });
}

#[test]
fn reached_policy_deadline_wins_over_overdue_intrinsic_fallback_at_start() {
    let stop = StopCondition::Bounded {
        primary: Box::new(StopCondition::NextChoiceOrExecutionQuanta {
            execution_quanta: 7,
        }),
        virtual_time_picoseconds: None,
        execution_quanta: Some(5),
    };
    let input = input(stop.clone());
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::new(),
        terminal: None,
        initial_quanta: 10,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);

    let pending = expect_observation(
        QemuFreshModeledDriver::new()
            .drive(
                &mut lifecycle,
                &input,
                &context(),
                QemuFreshStartMaterialization::from_resume_parts(
                    input.start().configuration().clone(),
                    Vec::new(),
                    0,
                    10,
                    VirtualTime::default(),
                    SchedulerQuiescence::default(),
                    None,
                ),
            )
            .expect("policy deadline reached at restored start"),
    );

    assert!(matches!(
        pending.stop,
        ModeledStop::PolicyTimeout {
            stop: reached,
            kind: PolicyTimeoutKind::ExecutionQuanta,
            proof,
        } if reached == stop && proof.completed_quanta() == 10
    ));
    assert_eq!(owner.drives, 0);
}

#[test]
fn restored_terminal_verdict_wins_past_intrinsic_choice_fallback() {
    let stop = StopCondition::Bounded {
        primary: Box::new(StopCondition::NextChoiceOrExecutionQuanta {
            execution_quanta: 7,
        }),
        virtual_time_picoseconds: None,
        execution_quanta: Some(12),
    };
    let input = input(stop);
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::new(),
        terminal: Some(QuantumTerminalVerdict::Passed),
        initial_quanta: 10,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);

    let pending = expect_observation(
        QemuFreshModeledDriver::new()
            .drive(
                &mut lifecycle,
                &input,
                &context(),
                QemuFreshStartMaterialization::from_resume_parts(
                    input.start().configuration().clone(),
                    Vec::new(),
                    0,
                    10,
                    VirtualTime::default(),
                    SchedulerQuiescence::default(),
                    Some(QuantumTerminalVerdict::Passed),
                ),
            )
            .expect("restored terminal verdict wins"),
    );

    assert!(matches!(pending.stop, ModeledStop::TerminalPassed));
    assert_eq!(owner.drives, 0);
}

#[test]
fn restored_virtual_time_uses_the_scheduler_frontier_when_the_log_tail_is_earlier() {
    let deadline = 8;
    let input = input(StopCondition::VirtualTimePicoseconds(deadline));
    let mut source_log = EventLog::new();
    let prefix = source_log
        .append_observable_events([ObservableEvent::guest_marker(
            Icount { retired: 2 },
            node("node-a"),
            MarkerId::from_name("earlier-than-restored-frontier"),
        )])
        .expect("restored event prefix");
    let prefix_bytes = prefix
        .entries
        .iter()
        .map(SchedulerEventLogEntry::canonical_material_len)
        .sum();
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::new(),
        terminal: None,
        initial_quanta: 3,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);

    let pending = expect_observation(
        QemuFreshModeledDriver::new()
            .drive(
                &mut lifecycle,
                &input,
                &context(),
                QemuFreshStartMaterialization::from_resume_parts(
                    input.start().configuration().clone(),
                    prefix.entries.clone(),
                    prefix_bytes,
                    3,
                    VirtualTime { ticks: 9 },
                    SchedulerQuiescence::default(),
                    None,
                ),
            )
            .expect("restored virtual-time stop"),
    );

    assert_eq!(owner.drives, 0);
    assert_eq!(pending.event_log, prefix.entries);
    assert_eq!(pending.terminal_at, VirtualTime { ticks: 9 });
    assert!(matches!(
        pending.stop,
        ModeledStop::Reached(StopCondition::VirtualTimePicoseconds(value))
            if value == deadline
    ));
}

#[test]
fn resumed_driver_starts_from_the_actual_restored_configuration() {
    let input = input(StopCondition::ExecutionQuanta(2));
    let original = input.start().configuration().clone();
    let prior_decision = crucible_engine::Decision::RngDraw(crucible_engine::RngDecision::ordinal(
        crucible_engine::RngStreamId::from_name("prior-resumed-decision"),
        0,
        11,
    ));
    let next_decision = crucible_engine::Decision::RngDraw(crucible_engine::RngDecision::ordinal(
        crucible_engine::RngStreamId::from_name("next-resumed-decision"),
        0,
        12,
    ));
    let restored = accepted_step(&original, prior_decision);
    let continued = accepted_step(&restored, next_decision.clone());
    let mut lifecycle = RestoredFrontierLifecycle {
        expected_first: restored.clone(),
        next: Some(QuantumOutcome {
            configuration: continued.clone(),
            frontier: VirtualTime { ticks: 2 },
            advanced_node: None,
            resolved_events: Vec::new(),
            decisions: vec![next_decision],
            discovered_choices: Vec::new(),
            event_log_entries: Vec::new(),
            event_log_segment_bytes: Vec::new(),
            event_log_segment_text: String::new(),
            event_log_segment_hash: None,
            event_log_offset: EventLogOffset::default(),
            scheduler_quiescence: None,
        }),
        completed_quanta: 1,
        observed_first: None,
    };

    let pending = expect_observation(
        drive_modeled_attempt(
            &mut lifecycle,
            &input,
            &context(),
            QemuFreshStartMaterialization::from_resume_parts(
                restored.clone(),
                Vec::new(),
                0,
                1,
                VirtualTime { ticks: 1 },
                SchedulerQuiescence::default(),
                None,
            ),
        )
        .expect("resume from progressed configuration"),
    );

    assert_eq!(lifecycle.observed_first, Some(restored));
    assert_eq!(pending.configuration, continued);
    assert_eq!(pending.configuration.schedule.len(), 2);
}

#[test]
fn modeled_driver_rejects_a_materialized_quantum_coordinate_mismatch() {
    let input = input(StopCondition::ExecutionQuanta(3));
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::new(),
        terminal: None,
        initial_quanta: 4,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);

    let failure = QemuFreshModeledDriver::new()
        .drive(
            &mut lifecycle,
            &input,
            &context(),
            QemuFreshStartMaterialization::at_quanta(3),
        )
        .expect_err("mismatched scheduler coordinate must fail closed");

    assert!(matches!(
        failure,
        AttemptWorkerFailure::Terminal(
            QemuFreshModeledDriverError::StartQuantumCoordinateMismatch {
                materialized: 3,
                authoritative: 4,
            }
        )
    ));
    assert_eq!(owner.drives, 0);
}

#[test]
fn terminal_verdict_precedes_a_coincident_execution_quanta_stop() {
    let input = input(StopCondition::ExecutionQuanta(1));
    let configuration = starting_configuration(&input);
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([Ok(outcome(
            configuration,
            Vec::new(),
            EventLogOffset::default(),
            1,
        ))]),
        terminal: Some(QuantumTerminalVerdict::Passed),
        initial_quanta: 0,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);

    let pending = expect_observation(
        QemuFreshModeledDriver::new()
            .drive(
                &mut lifecycle,
                &input,
                &context(),
                QemuFreshStartMaterialization::genesis(),
            )
            .expect("terminal verdict at execution-quanta boundary"),
    );

    assert_eq!(owner.drives, 1);
    assert!(matches!(pending.stop, ModeledStop::TerminalPassed));
}

#[test]
fn execution_quanta_resume_charges_only_the_suffix_and_matches_uninterrupted_evidence() {
    let checkpoint_quanta = 2;
    let stop_quanta = 4;
    let input = input(StopCondition::ExecutionQuanta(stop_quanta));
    let configuration = starting_configuration(&input);
    let mut log = EventLog::new();
    let segments = (1..=stop_quanta)
        .map(|quantum| {
            log.append_observable_events([ObservableEvent::guest_marker(
                Icount { retired: quantum },
                node("node-a"),
                MarkerId::from_name(format!("quantum-{quantum}")),
            )])
            .expect("quantum event-log segment")
        })
        .collect::<Vec<_>>();
    let make_outcome = |index: usize| {
        outcome(
            configuration.clone(),
            segments[index].entries.clone(),
            segments[index].offset,
            u64::try_from(index + 1).expect("quantum frontier"),
        )
    };

    let mut uninterrupted_owner = FakeLifecycle {
        outcomes: (0..usize::try_from(stop_quanta).expect("stop coordinate"))
            .map(|index| Ok(make_outcome(index)))
            .collect(),
        terminal: None,
        initial_quanta: 0,
        drives: 0,
    };
    let uninterrupted = {
        let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut uninterrupted_owner);
        let mut driver = QemuFreshModeledDriver::new();
        let pending = expect_observation(
            driver
                .drive(
                    &mut lifecycle,
                    &input,
                    &context(),
                    QemuFreshStartMaterialization::genesis(),
                )
                .expect("uninterrupted execution-quanta stop"),
        );
        driver
            .seal(pending, Vec::new())
            .expect("uninterrupted evidence")
    };

    let prefix = segments
        .iter()
        .take(usize::try_from(checkpoint_quanta).expect("checkpoint coordinate"))
        .flat_map(|segment| segment.entries.iter().cloned())
        .collect::<Vec<_>>();
    let prefix_bytes = prefix
        .iter()
        .map(SchedulerEventLogEntry::canonical_material_len)
        .sum();
    let mut resumed_owner = FakeLifecycle {
        outcomes: (usize::try_from(checkpoint_quanta).expect("checkpoint coordinate")
            ..usize::try_from(stop_quanta).expect("stop coordinate"))
            .map(|index| Ok(make_outcome(index)))
            .collect(),
        terminal: None,
        initial_quanta: checkpoint_quanta,
        drives: 0,
    };
    let resumed = {
        let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut resumed_owner);
        let mut driver = QemuFreshModeledDriver::new();
        let pending = expect_observation(
            driver
                .drive(
                    &mut lifecycle,
                    &input,
                    &context(),
                    QemuFreshStartMaterialization::from_resume_parts(
                        input.start().configuration().clone(),
                        prefix,
                        prefix_bytes,
                        checkpoint_quanta,
                        VirtualTime {
                            ticks: checkpoint_quanta,
                        },
                        SchedulerQuiescence::default(),
                        None,
                    ),
                )
                .expect("resumed execution-quanta stop"),
        );
        driver.seal(pending, Vec::new()).expect("resumed evidence")
    };

    let uninterrupted = prepared_semantic_observation(uninterrupted);
    let resumed = prepared_semantic_observation(resumed);
    assert_eq!(uninterrupted_owner.drives, stop_quanta);
    assert_eq!(resumed_owner.drives, stop_quanta - checkpoint_quanta);
    assert_eq!(
        uninterrupted.child().canonical_bytes(),
        resumed.child().canonical_bytes()
    );
    assert_eq!(
        uninterrupted.measurements().canonical_bytes(),
        resumed.measurements().canonical_bytes()
    );
    assert_eq!(
        uninterrupted.properties().canonical_bytes(),
        resumed.properties().canonical_bytes()
    );
    assert_eq!(
        uninterrupted.coverage().canonical_bytes(),
        resumed.coverage().canonical_bytes()
    );
    assert_eq!(
        uninterrupted.observation().canonical_bytes(),
        resumed.observation().canonical_bytes()
    );
}

#[test]
fn event_count_resume_excludes_origin_events_and_counts_the_same_attempt_prefix() {
    let origin_quanta = 2_u64;
    let checkpoint_attempt_events = 2_usize;
    let stop_events = 4_usize;
    let input = input(StopCondition::EventCount(
        u64::try_from(stop_events).expect("event stop"),
    ));
    let configuration = starting_configuration(&input);
    let mut log = EventLog::new();
    let segments = (0..origin_quanta as usize + stop_events)
        .map(|index| {
            log.append_observable_events([ObservableEvent::guest_marker(
                Icount {
                    retired: u64::try_from(index + 1).expect("event frontier"),
                },
                node("node-a"),
                MarkerId::from_name(format!("event-{index}")),
            )])
            .expect("event-log segment")
        })
        .collect::<Vec<_>>();
    let origin_entries = segments[..origin_quanta as usize]
        .iter()
        .flat_map(|segment| segment.entries.iter().cloned())
        .collect::<Vec<_>>();
    let origin_bytes = origin_entries
        .iter()
        .map(SchedulerEventLogEntry::canonical_material_len)
        .sum();
    let attempt_outcome = |attempt_index: usize| {
        let segment = &segments[origin_quanta as usize + attempt_index];
        outcome(
            configuration.clone(),
            segment.entries.clone(),
            segment.offset,
            origin_quanta + u64::try_from(attempt_index + 1).expect("attempt frontier"),
        )
    };

    let mut uninterrupted_owner = FakeLifecycle {
        outcomes: (0..stop_events)
            .map(|index| Ok(attempt_outcome(index)))
            .collect(),
        terminal: None,
        initial_quanta: origin_quanta,
        drives: 0,
    };
    let uninterrupted = {
        let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut uninterrupted_owner);
        let mut driver = QemuFreshModeledDriver::new();
        let pending = expect_observation(
            driver
                .drive(
                    &mut lifecycle,
                    &input,
                    &context(),
                    QemuFreshStartMaterialization::from_origin_parts(
                        origin_entries.clone(),
                        origin_bytes,
                        origin_quanta,
                        VirtualTime {
                            ticks: origin_quanta,
                        },
                        None,
                    ),
                )
                .expect("uninterrupted event-count stop"),
        );
        driver
            .seal(pending, Vec::new())
            .expect("uninterrupted evidence")
    };

    let attempt_prefix = segments
        [origin_quanta as usize..origin_quanta as usize + checkpoint_attempt_events]
        .iter()
        .flat_map(|segment| segment.entries.iter().cloned());
    let resumed_entries = origin_entries
        .into_iter()
        .chain(attempt_prefix)
        .collect::<Vec<_>>();
    let resumed_bytes = resumed_entries
        .iter()
        .map(SchedulerEventLogEntry::canonical_material_len)
        .sum();
    let resumed_quanta =
        origin_quanta + u64::try_from(checkpoint_attempt_events).expect("checkpoint event count");
    let mut resumed_owner = FakeLifecycle {
        outcomes: (checkpoint_attempt_events..stop_events)
            .map(|index| Ok(attempt_outcome(index)))
            .collect(),
        terminal: None,
        initial_quanta: resumed_quanta,
        drives: 0,
    };
    let resumed = {
        let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut resumed_owner);
        let mut driver = QemuFreshModeledDriver::new();
        let pending = expect_observation(
            driver
                .drive(
                    &mut lifecycle,
                    &input,
                    &context(),
                    QemuFreshStartMaterialization::from_resume_parts(
                        configuration,
                        resumed_entries,
                        resumed_bytes,
                        resumed_quanta,
                        VirtualTime {
                            ticks: resumed_quanta,
                        },
                        SchedulerQuiescence::default(),
                        None,
                    )
                    .with_attempt_event_count(checkpoint_attempt_events),
                )
                .expect("resumed event-count stop"),
        );
        driver.seal(pending, Vec::new()).expect("resumed evidence")
    };

    assert_eq!(uninterrupted_owner.drives, stop_events as u64);
    assert_eq!(
        resumed_owner.drives,
        (stop_events - checkpoint_attempt_events) as u64
    );
    assert_eq!(
        prepared_semantic_observation(uninterrupted)
            .observation()
            .canonical_bytes(),
        prepared_semantic_observation(resumed)
            .observation()
            .canonical_bytes()
    );
}

#[test]
fn scheduler_operational_class_survives_the_concrete_driver() {
    let input = input(StopCondition::Terminal);
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([Err(SchedulerError::OperationalBoundary {
            class: SchedulerOperationalFailureClass::Retryable,
            message: String::from("temporary host pressure"),
        })]),
        terminal: None,
        initial_quanta: 0,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);

    let error = QemuFreshModeledDriver::new()
        .drive(
            &mut lifecycle,
            &input,
            &context(),
            QemuFreshStartMaterialization::genesis(),
        )
        .expect_err("retryable scheduler boundary");

    assert!(matches!(
        error,
        AttemptWorkerFailure::Retryable(QemuFreshModeledDriverError::Scheduler(
            SchedulerError::OperationalBoundary {
                class: SchedulerOperationalFailureClass::Retryable,
                ..
            }
        ))
    ));
}

#[test]
fn time_limit_no_progress_quantum_stops_immediately_instead_of_spinning() {
    let input = input(StopCondition::Terminal);
    let configuration = starting_configuration(&input);
    let mut lifecycle = TimeLimitQuiescentLifecycle {
        configuration,
        limit_ticks: 16_000,
        frontier_ticks: 0,
        completed_quanta: 0,
        drives: 0,
    };
    let large_budget_context = AttemptExecutionContext::new(
        AttemptResourceLimits::new(1, 1024 * 1024, 0, 10_000).expect("resource limits"),
        ExecutionRetentionIntent::Discard,
        ExecutionCancellation::default(),
        ExecutionCheckpointRequest::default(),
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    );

    let pending = expect_observation(
        drive_modeled_attempt(
            &mut lifecycle,
            &input,
            &large_budget_context,
            QemuFreshStartMaterialization::genesis(),
        )
        .expect("time-limit quiescence should stop cleanly without exhausting quantum budget"),
    );

    // Drive 1 advances to `limit_ticks`; drive 2 observes no progress at `time_limit` and stops.
    assert_eq!(lifecycle.drives, 2);
    assert_eq!(pending.completed_quanta, 1);
    assert_eq!(pending.terminal_at.ticks, 16_000);
    assert!(matches!(pending.stop, ModeledStop::TerminalPassed));
}

#[test]
fn time_limit_no_progress_under_non_terminal_execute_seals_modeled_timeout() {
    let input = input(StopCondition::NextChoice);
    let configuration = starting_configuration(&input);
    let mut lifecycle = TimeLimitQuiescentLifecycle {
        configuration,
        limit_ticks: 16_000,
        frontier_ticks: 0,
        completed_quanta: 0,
        drives: 0,
    };
    let large_budget_context = AttemptExecutionContext::new(
        AttemptResourceLimits::new(1, 1024 * 1024, 0, 10_000).expect("resource limits"),
        ExecutionRetentionIntent::Discard,
        ExecutionCancellation::default(),
        ExecutionCheckpointRequest::default(),
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    );

    let pending = expect_observation(
        drive_modeled_attempt(
            &mut lifecycle,
            &input,
            &large_budget_context,
            QemuFreshStartMaterialization::genesis(),
        )
        .expect("non-terminal execute should seal a modeled virtual-time timeout"),
    );

    assert_eq!(lifecycle.drives, 2);
    assert_eq!(pending.completed_quanta, 1);
    assert_eq!(pending.terminal_at.ticks, 16_000);
    assert!(matches!(
        pending.stop,
        ModeledStop::ModeledTimeout(ref reason) if reason == "virtual-time"
    ));

    let candidate = prepared_semantic_observation(
        QemuFreshModeledDriver::new()
            .seal(pending, Vec::new())
            .expect("seal virtual-time modeled timeout"),
    );
    assert_eq!(
        candidate.observation().stop(),
        &StopOutcome::ModeledTimeout(String::from("virtual-time"))
    );
}

#[test]
fn time_limit_no_progress_during_savepoint_capture_fails_closed() {
    let input = input(StopCondition::NamedBoundary(String::from("never-reached")));
    let configuration = starting_configuration(&input);
    let mut lifecycle = TimeLimitQuiescentLifecycle {
        configuration,
        limit_ticks: 16_000,
        frontier_ticks: 0,
        completed_quanta: 0,
        drives: 0,
    };
    let savepoint_context = AttemptExecutionContext::new(
        AttemptResourceLimits::new(1, 1024 * 1024, 0, 10_000).expect("resource limits"),
        ExecutionRetentionIntent::RetainAlways,
        ExecutionCancellation::default(),
        ExecutionCheckpointRequest::default(),
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    )
    .with_start_mode(AttemptStartMode::SavepointCapture {
        request: CampaignFactId::parse(&format!(
            "crucible.campaign.fact@{}",
            ContentId::for_bytes(
                ObjectKind::CampaignFact,
                crucible_campaign::CampaignRecordKind::Fact.schema_version(),
                b"time-limit-capture-request",
            )
        ))
        .expect("capture request ID"),
        configuration: ConfigurationArtifactId::parse(&format!(
            "crucible.campaign.configuration-artifact@{}",
            ContentId::for_bytes(
                ObjectKind::Configuration,
                1,
                b"time-limit-capture-configuration",
            )
        ))
        .expect("configuration artifact ID"),
    });

    let error = drive_modeled_attempt(
        &mut lifecycle,
        &input,
        &savepoint_context,
        QemuFreshStartMaterialization::genesis(),
    )
    .expect_err("savepoint capture reaching time limit must fail closed");

    assert!(matches!(
        error,
        AttemptWorkerFailure::Terminal(QemuFreshModeledDriverError::Scheduler(
            SchedulerError::BoundaryViolation { ref message }
        )) if message.contains("scheduler reached virtual time limit")
    ));
}
