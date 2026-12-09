//! Envoy boot, savepoint capture/replay, scheduler metrics, and guest measurement tests.

use super::*;

#[test]
fn envoy_boot_arms_only_from_the_authenticated_west_semantic_marker() {
    let payload = crucible_qemu_protocol::WhiteboxMarkerPayload::SemanticMarker(
        crucible_qemu_protocol::WhiteboxSemanticMarkerBody {
            marker: String::from("network.converged"),
            instance: String::from("instance-1"),
            details: Vec::new(),
        },
    );
    let event = crucible_engine::observable_event_from_whitebox_marker_payload(
        Icount { retired: 41 },
        node("traffic-west"),
        &payload,
    )
    .expect("guest semantic marker must project to an observation");
    let marker = crucible_engine::test_support::condition_observation_entry_for_test(0, &event);
    assert!(super::envoy_boot::west_convergence_marker_seen(&[marker]));

    let other_node = SchedulerEventLogEntry::guest_semantic_marker_observation(
        0,
        Icount { retired: 41 },
        node("router-a"),
        String::from("network.converged"),
        String::from("instance-1"),
        Vec::new(),
    );
    assert!(!super::envoy_boot::west_convergence_marker_seen(&[
        other_node
    ]));
}

#[test]
fn sticky_checkpoint_request_stops_at_a_safe_boundary_without_driving() {
    let input = input(StopCondition::Terminal);
    let checkpoint_request = ExecutionCheckpointRequest::default();
    checkpoint_request.request_for_test();
    let context = AttemptExecutionContext::new(
        AttemptResourceLimits::new(1, 1, 0, 1).expect("checkpoint resources"),
        ExecutionRetentionIntent::Discard,
        ExecutionCancellation::default(),
        checkpoint_request,
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    );
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::new(),
        terminal: None,
        initial_quanta: 0,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);
    let mut driver = QemuFreshModeledDriver::new();

    let outcome = driver
        .drive(
            &mut lifecycle,
            &input,
            &context,
            QemuFreshStartMaterialization::genesis(),
        )
        .expect("checkpoint request should reach runner ownership");

    assert!(matches!(
        outcome,
        QemuFreshDriveOutcome::CheckpointRequested(_)
    ));
    assert_eq!(owner.drives, 0);
}

#[test]
fn savepoint_capture_ignores_prelatched_checkpoint_until_attempt_stop() {
    let input = input(StopCondition::ExecutionQuanta(2));
    let configuration = starting_configuration(&input);
    let checkpoint_request = ExecutionCheckpointRequest::default();
    checkpoint_request.request_for_test();
    let context = AttemptExecutionContext::new(
        AttemptResourceLimits::new(1, 1, 0, 2).expect("capture resources"),
        ExecutionRetentionIntent::RetainAlways,
        ExecutionCancellation::default(),
        checkpoint_request,
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    )
    .with_start_mode(AttemptStartMode::SavepointCapture {
        request: CampaignFactId::parse(&format!(
            "crucible.campaign.fact@{}",
            ContentId::for_bytes(
                ObjectKind::CampaignFact,
                crucible_campaign::CampaignRecordKind::Fact.schema_version(),
                b"capture-at-stop-request",
            )
        ))
        .expect("capture request ID"),
        configuration: ConfigurationArtifactId::parse(&format!(
            "crucible.campaign.configuration-artifact@{}",
            ContentId::for_bytes(
                ObjectKind::Configuration,
                1,
                b"capture-at-stop-configuration"
            )
        ))
        .expect("configuration artifact ID"),
    });
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([
            Ok(outcome(
                configuration.clone(),
                Vec::new(),
                EventLogOffset::default(),
                1,
            )),
            Ok(outcome(
                configuration,
                Vec::new(),
                EventLogOffset::default(),
                2,
            )),
        ]),
        terminal: None,
        initial_quanta: 0,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);

    let result = QemuFreshModeledDriver::new()
        .drive(
            &mut lifecycle,
            &input,
            &context,
            QemuFreshStartMaterialization::genesis(),
        )
        .expect("capture reaches its modeled stop");

    assert!(matches!(
        result,
        QemuFreshDriveOutcome::CheckpointRequested(_)
    ));
    assert_eq!(owner.drives, 2);
}

#[test]
fn savepoint_replay_probe_records_the_reached_boundary_before_shutdown() {
    let input = input(StopCondition::ExecutionQuanta(2));
    let configuration = starting_configuration(&input);
    let expected_configuration = configuration.id();
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([
            Ok(outcome(
                configuration.clone(),
                Vec::new(),
                EventLogOffset::default(),
                1,
            )),
            Ok(outcome(
                configuration,
                Vec::new(),
                EventLogOffset::default(),
                2,
            )),
        ]),
        terminal: None,
        initial_quanta: 0,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);
    let (mut probe, receipt) = QemuSavepointReplayProbe::new();

    let outcome = probe
        .drive(
            &mut lifecycle,
            &input,
            &context(),
            QemuFreshStartMaterialization::genesis(),
        )
        .expect("independent replay reaches the attempt stop");
    let proof = receipt.take().expect("replay proof");

    assert!(matches!(outcome, QemuFreshDriveOutcome::Observation(_)));
    assert_eq!(owner.drives, 2);
    assert_eq!(proof.configuration, expected_configuration);
    assert_eq!(proof.completed_quanta, 2);
    assert_eq!(proof.frontier, VirtualTime { ticks: 2 });
    assert_eq!(proof.event_count, 0);
}

#[test]
fn savepoint_replay_proof_rejects_quiet_progress_at_another_coordinate() {
    let configuration = starting_configuration(&input(StopCondition::ExecutionQuanta(200)));
    let earlier = QemuSavepointReplayProof::from_reached_boundary(
        &configuration,
        100,
        VirtualTime { ticks: 100 },
        &[],
    )
    .expect("quiet q100 proof");
    let later = QemuSavepointReplayProof::from_reached_boundary(
        &configuration,
        200,
        VirtualTime { ticks: 200 },
        &[],
    )
    .expect("quiet q200 proof");
    let earlier_frontier = VirtualTime { ticks: 100 };
    let later_frontier = VirtualTime { ticks: 200 };

    assert_ne!(earlier, later);
    assert!(!earlier.matches_boundary(&configuration, 200, earlier_frontier, 0, &[]));
    assert!(!earlier.matches_boundary(&configuration, 100, later_frontier, 0, &[]));
    assert!(later.matches_boundary(&configuration, 200, later_frontier, 0, &[]));
}

#[test]
fn terminal_verdict_wins_over_a_coincident_checkpoint_request() {
    let input = input(StopCondition::Terminal);
    let checkpoint_request = ExecutionCheckpointRequest::default();
    checkpoint_request.request_for_test();
    let context = AttemptExecutionContext::new(
        AttemptResourceLimits::new(1, 1, 0, 1).expect("checkpoint resources"),
        ExecutionRetentionIntent::Discard,
        ExecutionCancellation::default(),
        checkpoint_request,
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    );
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::new(),
        terminal: Some(QuantumTerminalVerdict::Passed),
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
                &context,
                QemuFreshStartMaterialization::from_test_parts(
                    Vec::new(),
                    VirtualTime::default(),
                    None,
                    Some(QuantumTerminalVerdict::Passed),
                ),
            )
            .expect("terminal verdict should remain authoritative"),
    );

    assert!(matches!(pending.stop, ModeledStop::TerminalPassed));
    assert_eq!(owner.drives, 0);
}

#[test]
fn event_count_seals_final_drain_coverage_into_exact_candidate() {
    let input = input(StopCondition::EventCount(1));
    let configuration = starting_configuration(&input);
    let node = node("node-a");
    let mut log = EventLog::new();
    let prefix = log
        .append_observable_events([ObservableEvent::coverage_marker(
            Icount { retired: 0 },
            node.clone(),
            MarkerId::from_name("prefix-covered"),
        )])
        .expect("replayed prefix event-log segment");
    let first = log
        .append_observable_events([ObservableEvent::guest_marker(
            Icount { retired: 1 },
            node.clone(),
            MarkerId::from_name("first"),
        )])
        .expect("first event-log segment");
    let final_append = log
        .append_observable_events([ObservableEvent::coverage_marker(
            Icount { retired: 2 },
            node,
            MarkerId::from_name("covered"),
        )])
        .expect("final event-log segment");
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([Ok(outcome(
            configuration.clone(),
            first.entries,
            first.offset,
            1,
        ))]),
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
                QemuFreshStartMaterialization::from_test_parts(
                    prefix.entries.clone(),
                    VirtualTime::default(),
                    None,
                    None,
                ),
            )
            .expect("event-count stop"),
    );
    let product = driver
        .seal(pending, final_append.entries.clone())
        .expect("final coverage projection");
    let candidate = prepared_semantic_observation(product);

    assert_eq!(
        candidate.child().configuration(),
        configuration_id(&configuration)
    );
    assert_eq!(
        candidate.observation().stop(),
        &StopOutcome::Reached(StopCondition::EventCount(1))
    );
    let expected = prefix
        .entries
        .iter()
        .chain(&final_append.entries)
        .flat_map(|entry| {
            crucible_engine::event_log_coverage_projection(std::slice::from_ref(entry))
                .entries()
                .to_vec()
        })
        .map(|entry| CampaignHash::from_bytes(entry.observation.content_hash().bytes))
        .collect::<BTreeSet<_>>();
    assert_eq!(candidate.coverage().identities(), &expected);
    assert_eq!(candidate.measurements().schema_version(), 2);
    assert_eq!(candidate.measurements().schema_version(), 2);
    assert!(candidate.properties().properties().is_empty());
    assert_eq!(owner.drives, 1);
}

#[test]
fn modeled_scheduler_metrics_are_derived_from_the_canonical_log() {
    let fixture = crucible_engine::happy_path_scenario().expect("happy-path fixture");
    let scenario = measured_scenario(&fixture.scenario);
    let input = input_for_scenario(scenario, StopCondition::Terminal);
    let configuration = starting_configuration(&input);
    let mut log = EventLog::new();
    let append = log
        .append_observable_events(fixture.observations().iter().cloned())
        .expect("happy-path event log");
    let mut quantum = outcome(configuration, append.entries, append.offset, 38);
    quantum.scheduler_quiescence = Some(SchedulerQuiescence::default());
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([Ok(quantum)]),
        terminal: Some(QuantumTerminalVerdict::Passed),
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
            .expect("terminal modeled stop"),
    );
    let product = driver
        .seal(pending, Vec::new())
        .expect("model-owned measurement projection");
    let candidate = prepared_semantic_observation(product);
    let retained = candidate.measurements().evaluation();
    let payload = std::str::from_utf8(retained.payload()).expect("canonical measurement JSON");
    assert!(payload.contains("\"scheduler-events\""));
    assert!(payload.contains(&format!(
        "\"aggregate\":{{\"kind\":\"unsigned\",\"value\":{}}}",
        fixture.observations().len()
    )));
}

#[test]
fn guest_measurement_messages_normalize_against_the_exact_scenario_contract() {
    let fixture = crucible_engine::happy_path_scenario().expect("happy-path fixture");
    let definitions = guest_measurement_definitions(&fixture.scenario);
    let node = fixture
        .scenario
        .world()
        .vm_nodes()
        .first()
        .expect("happy-path VM")
        .id
        .clone();
    let entries = vec![
        SchedulerEventLogEntry::guest_measurement_observation(
            0,
            Icount { retired: 1 },
            node.clone(),
            GuestMeasurementEvent::Begin {
                measurement: String::from("driver-window"),
                instance: String::from("epoch-7"),
            },
        ),
        SchedulerEventLogEntry::guest_measurement_observation(
            1,
            Icount { retired: 2 },
            node.clone(),
            GuestMeasurementEvent::Sample {
                measurement: String::from("driver-window"),
                instance: String::from("epoch-7"),
                metric: String::from("healthy-peers"),
                value: GuestMeasurementValue::Unsigned(3),
            },
        ),
        SchedulerEventLogEntry::guest_semantic_marker_observation(
            2,
            Icount { retired: 3 },
            node.clone(),
            String::from("routing-converged"),
            String::from("epoch-7"),
            Vec::new(),
        ),
        SchedulerEventLogEntry::guest_measurement_observation(
            3,
            Icount { retired: 4 },
            node,
            GuestMeasurementEvent::End {
                measurement: String::from("driver-window"),
                instance: String::from("epoch-7"),
            },
        ),
    ];

    let publication = evaluate_test_measurements(&definitions, entries)
        .expect("declared guest measurement publication");
    let evaluation = publication.measurement_set().evaluation();
    let payload = std::str::from_utf8(evaluation.payload()).expect("canonical evaluation JSON");

    assert!(payload.contains("\"driver-window\""));
    assert!(payload.contains("\"healthy-peers\""));
    assert!(payload.contains("\"sequence\":1"));
    assert!(payload.contains("\"value\":3"));
}

#[test]
fn fresh_driver_retains_verified_guest_measurement_evaluation() {
    let fixture = crucible_engine::happy_path_scenario().expect("happy-path fixture");
    let scenario = guest_measured_scenario(&fixture.scenario);
    let input = input_for_scenario(scenario, StopCondition::Terminal);
    let configuration = starting_configuration(&input);
    let node = input
        .scenario()
        .world()
        .vm_nodes()
        .first()
        .expect("happy-path VM")
        .id
        .clone();
    let mut observations = fixture.observations().to_vec();
    observations.extend([
        ObservableEvent::guest_measurement(
            Icount { retired: 40 },
            node.clone(),
            GuestMeasurementEvent::Begin {
                measurement: String::from("driver-window"),
                instance: String::from("epoch-7"),
            },
        ),
        ObservableEvent::guest_measurement(
            Icount { retired: 41 },
            node.clone(),
            GuestMeasurementEvent::Sample {
                measurement: String::from("driver-window"),
                instance: String::from("epoch-7"),
                metric: String::from("healthy-peers"),
                value: GuestMeasurementValue::Unsigned(3),
            },
        ),
        ObservableEvent::guest_semantic_marker(
            Icount { retired: 42 },
            node.clone(),
            String::from("routing-converged"),
            String::from("epoch-7"),
            Vec::new(),
        ),
        ObservableEvent::guest_measurement(
            Icount { retired: 43 },
            node,
            GuestMeasurementEvent::End {
                measurement: String::from("driver-window"),
                instance: String::from("epoch-7"),
            },
        ),
    ]);
    let mut log = EventLog::new();
    let append = log
        .append_observable_events(observations)
        .expect("guest measurement event log");
    let mut quantum = outcome(configuration, append.entries, append.offset, 43);
    quantum.scheduler_quiescence = Some(SchedulerQuiescence::default());
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([Ok(quantum)]),
        terminal: Some(QuantumTerminalVerdict::Passed),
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
            .expect("terminal guest-measured stop"),
    );
    let product = driver
        .seal(pending, Vec::new())
        .expect("verified guest measurement projection");
    let candidate = prepared_semantic_observation(product);
    let evaluation = candidate.measurements().evaluation();
    let payload = std::str::from_utf8(evaluation.payload()).expect("canonical evaluation JSON");

    assert!(payload.contains("\"driver-window\""));
    assert!(payload.contains("\"healthy-peers\""));
    assert!(payload.contains("\"scheduler-events\""));
    assert!(payload.contains("\"value\":3"));
}

#[test]
fn guest_measurement_messages_fail_closed_on_type_and_lifecycle_mismatch() {
    let fixture = crucible_engine::happy_path_scenario().expect("happy-path fixture");
    let definitions = guest_measurement_definitions(&fixture.scenario);
    let node = fixture
        .scenario
        .world()
        .vm_nodes()
        .first()
        .expect("happy-path VM")
        .id
        .clone();
    let begin = SchedulerEventLogEntry::guest_measurement_observation(
        0,
        Icount { retired: 1 },
        node.clone(),
        GuestMeasurementEvent::Begin {
            measurement: String::from("driver-window"),
            instance: String::from("epoch-7"),
        },
    );
    let wrong_instance = SchedulerEventLogEntry::guest_measurement_observation(
        0,
        Icount { retired: 1 },
        node.clone(),
        GuestMeasurementEvent::Begin {
            measurement: String::from("driver-window"),
            instance: String::from("other-epoch"),
        },
    );
    let wrong_type = SchedulerEventLogEntry::guest_measurement_observation(
        1,
        Icount { retired: 2 },
        node,
        GuestMeasurementEvent::Sample {
            measurement: String::from("driver-window"),
            instance: String::from("epoch-7"),
            metric: String::from("healthy-peers"),
            value: GuestMeasurementValue::Boolean(true),
        },
    );
    let wrong_cohort_marker = SchedulerEventLogEntry::guest_semantic_marker_observation(
        0,
        Icount { retired: 1 },
        fixture
            .scenario
            .world()
            .vm_nodes()
            .get(1)
            .expect("measurement fixture second VM")
            .id
            .clone(),
        String::from("routing-converged"),
        String::from("epoch-7"),
        Vec::new(),
    );

    let error = evaluate_test_measurements(&definitions, vec![begin.clone(), wrong_type])
        .expect_err("declared unsigned metric must reject a boolean");
    assert!(matches!(
        error,
        CrucibleMeasurementError::GuestMeasurementProtocol { sequence: 1, .. }
    ));

    let error = evaluate_test_measurements(&definitions, vec![wrong_instance])
        .expect_err("a guest message must bind the declared exact instance");
    assert!(matches!(
        error,
        CrucibleMeasurementError::GuestMeasurementProtocol { sequence: 0, .. }
    ));

    let error = evaluate_test_measurements(&definitions, vec![wrong_cohort_marker])
        .expect_err("a semantic marker must come from the declared cohort");
    assert!(matches!(
        error,
        CrucibleMeasurementError::GuestMeasurementProtocol { sequence: 0, .. }
    ));

    // Early stops (assertion violations, next-choice boundaries, timeouts) may
    // leave an in-progress guest measurement window open rather than failing
    // measurement projection.
    let open_result = evaluate_test_measurements(&definitions, vec![begin])
        .expect("an open measurement instance should remain representable on early stop");
    let open_payload = std::str::from_utf8(open_result.measurement_set().evaluation().payload())
        .expect("canonical open-window evaluation JSON");
    assert!(open_payload.contains("\"driver-window\""));
}

#[test]
fn named_boundary_requires_the_exact_guest_marker() {
    let input = input(StopCondition::NamedBoundary(String::from("target")));
    let configuration = starting_configuration(&input);
    let node = node("node-a");
    let mut log = EventLog::new();
    let wrong = log
        .append_observable_events([ObservableEvent::guest_marker(
            Icount { retired: 1 },
            node.clone(),
            MarkerId::from_name("other"),
        )])
        .expect("wrong marker segment");
    let target = log
        .append_observable_events([ObservableEvent::guest_marker(
            Icount { retired: 2 },
            node,
            MarkerId::from_name("target"),
        )])
        .expect("target marker segment");
    let mut owner = FakeLifecycle {
        outcomes: VecDeque::from([
            Ok(outcome(
                configuration.clone(),
                wrong.entries,
                wrong.offset,
                1,
            )),
            Ok(outcome(configuration, target.entries, target.offset, 2)),
        ]),
        terminal: None,
        initial_quanta: 0,
        drives: 0,
    };
    let mut lifecycle = QemuFreshAttemptLifecycle::new(&mut owner);

    QemuFreshModeledDriver::new()
        .drive(
            &mut lifecycle,
            &input,
            &context(),
            QemuFreshStartMaterialization::genesis(),
        )
        .expect("exact named boundary");

    assert_eq!(owner.drives, 2);
}
