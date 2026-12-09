//! Attempt execution router, continuation cold-replay, live signal promotion, and shutdown tests.

use super::*;

#[test]
fn router_cold_executes_an_initial_selected_origin_when_its_source_is_absent() {
    let order = Arc::new(Mutex::new(Vec::new()));
    let authentications = Arc::new(AtomicUsize::new(0));
    let fresh = QemuFreshExecutionRunner::new(
        FakeFreshLifecycleFactory {
            order: Arc::clone(&order),
            cleanup_error: false,
            terminal_after_replay: false,
            checkpoint_ready: true,
        },
        FakeFreshDriver {
            order: Arc::clone(&order),
            failure: None,
        },
    );
    let mut router = QemuAttemptExecutionRouter::new(
        fresh,
        AbsentSelectedSourceResume {
            authentications: Arc::clone(&authentications),
            authentication_failure: None,
        },
    );
    let (input, source_attempt, source_checkpoint) = selected_after_genesis_input();
    let origin = AttemptExecutionOrigin::SelectedSavepoint {
        certificate: campaign_fact_id(0xa1),
        request: campaign_fact_id(0xa2),
        source_attempt,
        source_execution: crucible_campaign::ExecutionId::from_bytes([0xa3; 16])
            .expect("source execution"),
        source_checkpoint,
        resume: None,
    };
    let context = fresh_runner_context().with_execution_origin(origin);

    let outcome = router
        .execute(&input, &context)
        .expect("absent initial selected source should cold execute");

    assert!(matches!(
        outcome.product(),
        AttemptExecutionProduct::ExactCheckpoint(_)
    ));
    assert_eq!(authentications.load(Ordering::SeqCst), 1);
    assert_eq!(
        order.lock().expect("fresh lifecycle order").as_slice(),
        ["begin", "replay", "drive", "shutdown", "seal"]
    );
    assert_eq!(
        router
            .reconcile_execution(AttemptExecutionDisposition::Failed)
            .expect("reconcile the initial selected cold route"),
        AttemptExecutionReconciliationStep::Complete
    );
    assert!(matches!(
        router.reconcile_execution(AttemptExecutionDisposition::Failed),
        Err(AttemptWorkerFailure::Terminal(
            QemuAttemptExecutionRouterError::NoPendingReconciliation
        ))
    ));
}

#[test]
fn router_cold_executes_continuation_control_after_authenticating_exact_source() {
    let order = Arc::new(Mutex::new(Vec::new()));
    let continuations = Arc::new(Mutex::new(Vec::new()));
    let authentications = Arc::new(AtomicUsize::new(0));
    let fresh = QemuFreshExecutionRunner::new(
        ContinuationAcceptingFreshLifecycleFactory {
            inner: FakeFreshLifecycleFactory {
                order: Arc::clone(&order),
                cleanup_error: false,
                terminal_after_replay: false,
                checkpoint_ready: true,
            },
            continuations: Arc::clone(&continuations),
        },
        FakeFreshDriver {
            order: Arc::clone(&order),
            failure: None,
        },
    );
    let mut router = QemuAttemptExecutionRouter::new(
        fresh,
        AbsentSelectedSourceResume {
            authentications: Arc::clone(&authentications),
            authentication_failure: None,
        },
    );
    let continuation = AttemptContinuationInput::scheduler_reseed(
        test_continuation_source_observation(),
        1,
        [0x5a; 32],
    );
    let (input, source_attempt, source_checkpoint) =
        selected_after_genesis_input_with_continuation(Some(continuation));
    let source = input.start().configuration().id();
    let origin = AttemptExecutionOrigin::SelectedSavepoint {
        certificate: campaign_fact_id(0xa1),
        request: campaign_fact_id(0xa2),
        source_attempt,
        source_execution: crucible_campaign::ExecutionId::from_bytes([0xa3; 16])
            .expect("source execution"),
        source_checkpoint,
        resume: None,
    };
    let context = fresh_runner_context().with_execution_origin(origin);

    let outcome = router
        .execute(&input, &context)
        .expect("controlled continuation should cold execute");

    assert!(matches!(
        outcome.product(),
        AttemptExecutionProduct::ExactCheckpoint(_)
    ));
    assert_eq!(authentications.load(Ordering::SeqCst), 1);
    assert_eq!(
        continuations
            .lock()
            .expect("accepted continuation trace")
            .as_slice(),
        [(1, source)]
    );
    assert_eq!(
        router
            .reconcile_execution(AttemptExecutionDisposition::Failed)
            .expect("reconcile the controlled cold route"),
        AttemptExecutionReconciliationStep::Complete
    );
    assert_eq!(
        order.lock().expect("fresh lifecycle order").as_slice(),
        ["begin", "replay", "drive", "shutdown", "seal"]
    );
}

#[test]
fn router_cold_replays_each_control_in_a_two_generation_continuation_chain() {
    let order = Arc::new(Mutex::new(Vec::new()));
    let continuations = Arc::new(Mutex::new(Vec::new()));
    let authentications = Arc::new(AtomicUsize::new(0));
    let fresh = QemuFreshExecutionRunner::new(
        ContinuationAcceptingFreshLifecycleFactory {
            inner: FakeFreshLifecycleFactory {
                order: Arc::clone(&order),
                cleanup_error: false,
                terminal_after_replay: false,
                checkpoint_ready: true,
            },
            continuations: Arc::clone(&continuations),
        },
        FakeFreshDriver {
            order: Arc::clone(&order),
            failure: None,
        },
    );
    let mut router = QemuAttemptExecutionRouter::new(
        fresh,
        AbsentSelectedSourceResume {
            authentications: Arc::clone(&authentications),
            authentication_failure: None,
        },
    );
    let (input, source_attempt, source_checkpoint, expected_controls) =
        selected_after_two_controlled_generations();
    let origin = AttemptExecutionOrigin::SelectedSavepoint {
        certificate: campaign_fact_id(0xb1),
        request: campaign_fact_id(0xb2),
        source_attempt,
        source_execution: crucible_campaign::ExecutionId::from_bytes([0xb3; 16])
            .expect("source execution"),
        source_checkpoint,
        resume: None,
    };
    let context = fresh_runner_context().with_execution_origin(origin);

    let outcome = router
        .execute(&input, &context)
        .expect("two controlled generations should cold replay in order");

    assert!(matches!(
        outcome.product(),
        AttemptExecutionProduct::ExactCheckpoint(_)
    ));
    assert_eq!(authentications.load(Ordering::SeqCst), 1);
    assert_eq!(
        continuations
            .lock()
            .expect("accepted continuation trace")
            .as_slice(),
        expected_controls
    );
    assert_eq!(
        order.lock().expect("fresh lifecycle order").as_slice(),
        ["begin", "replay", "replay", "drive", "shutdown", "seal"]
    );
}

#[test]
fn private_fresh_replay_can_preserve_descendant_continuation_controls() {
    let (source, _, _, expected_controls) = selected_after_two_controlled_generations();
    let candidate = source.start().configuration().clone();
    let candidate_artifact =
        test_reached_configuration_artifact(&source, &candidate, b"finding-replay-candidate");
    let replay = source
        .for_finding_replay(
            source.scenario().clone(),
            candidate_artifact,
            candidate.clone(),
            crucible_engine::SignalFaultCampaignReplayPlan::empty(candidate),
        )
        .unwrap_or_else(|error| panic!("private finding candidate should replay: {error}"));

    let controls = validated_attempt_continuations(&replay)
        .unwrap_or_else(|()| panic!("private replay continuation controls should validate"));
    let actual = controls
        .iter()
        .map(|control| {
            (
                control.input().source_frontier_ticks(),
                control.source().id(),
            )
        })
        .collect::<Vec<_>>();

    assert_eq!(actual, expected_controls);
}

#[test]
fn private_fresh_replay_rejects_a_candidate_shorter_than_its_descendant_controls() {
    let (source, _, _, _) = selected_after_two_controlled_generations();
    let full = source.start().configuration();
    let shortened = Configuration {
        def: full.def.clone(),
        schedule: full
            .schedule
            .prefix(1)
            .unwrap_or_else(|error| panic!("first controlled prefix should exist: {error}")),
    };
    let candidate_artifact =
        test_reached_configuration_artifact(&source, &shortened, b"short-finding-replay-candidate");
    let replay = source.for_finding_replay(
        source.scenario().clone(),
        candidate_artifact,
        shortened.clone(),
        crucible_engine::SignalFaultCampaignReplayPlan::empty(shortened),
    );

    assert!(matches!(
        replay,
        Err(crucible_campaign::CampaignCodecError::InvalidValue {
            reason: "finding replay candidate ends before a controlled source boundary"
        })
    ));
}

#[test]
fn router_rejects_invalid_exact_source_before_cold_continuation_allocation() {
    let order = Arc::new(Mutex::new(Vec::new()));
    let authentications = Arc::new(AtomicUsize::new(0));
    let fresh = QemuFreshExecutionRunner::new(
        ContinuationAcceptingFreshLifecycleFactory {
            inner: FakeFreshLifecycleFactory {
                order: Arc::clone(&order),
                cleanup_error: false,
                terminal_after_replay: false,
                checkpoint_ready: true,
            },
            continuations: Arc::new(Mutex::new(Vec::new())),
        },
        FakeFreshDriver {
            order: Arc::clone(&order),
            failure: None,
        },
    );
    let mut router = QemuAttemptExecutionRouter::new(
        fresh,
        AbsentSelectedSourceResume {
            authentications: Arc::clone(&authentications),
            authentication_failure: Some("invalid exact continuation source"),
        },
    );
    let continuation = AttemptContinuationInput::scheduler_reseed(
        test_continuation_source_observation(),
        1,
        [0x5a; 32],
    );
    let (input, source_attempt, source_checkpoint) =
        selected_after_genesis_input_with_continuation(Some(continuation));
    let origin = AttemptExecutionOrigin::SelectedSavepoint {
        certificate: campaign_fact_id(0xa1),
        request: campaign_fact_id(0xa2),
        source_attempt,
        source_execution: crucible_campaign::ExecutionId::from_bytes([0xa3; 16])
            .expect("source execution"),
        source_checkpoint,
        resume: None,
    };
    let context = fresh_runner_context().with_execution_origin(origin);

    let error = router
        .execute(&input, &context)
        .expect_err("invalid exact source must reject cold continuation");

    assert!(matches!(
        error,
        AttemptWorkerFailure::Terminal(QemuAttemptExecutionRouterError::Resume(
            "invalid exact continuation source"
        ))
    ));
    assert_eq!(authentications.load(Ordering::SeqCst), 1);
    assert!(order.lock().expect("fresh lifecycle order").is_empty());
}

#[test]
fn fresh_runner_opts_only_next_choice_attempts_into_live_signal_promotion() {
    for (stop, expected) in [
        (StopCondition::Terminal, false),
        (StopCondition::NextChoice, true),
    ] {
        let order = Arc::new(Mutex::new(Vec::new()));
        let observed = Arc::new(Mutex::new(Vec::new()));
        let mut runner = QemuFreshExecutionRunner::new(
            PromotionRecordingFreshLifecycleFactory {
                order: Arc::clone(&order),
                observed: Arc::clone(&observed),
            },
            FakeFreshDriver {
                order,
                failure: None,
            },
        );

        runner
            .execute(&fresh_runner_input_for_stop(stop), &fresh_runner_context())
            .expect("fresh runner promotion admission");

        let observed = observed.lock().expect("promotion observations");
        if expected {
            assert_eq!(observed.as_slice(), [true]);
        } else {
            assert!(observed.is_empty());
        }
    }
}

#[test]
fn fresh_runner_enables_live_signal_promotion_after_start_materialization() {
    let order = Arc::new(Mutex::new(Vec::new()));
    let observed = Arc::new(Mutex::new(Vec::new()));
    let mut runner = QemuFreshExecutionRunner::new(
        PromotionRecordingFreshLifecycleFactory {
            order: Arc::clone(&order),
            observed: Arc::clone(&observed),
        },
        FakeFreshDriver {
            order: Arc::clone(&order),
            failure: None,
        },
    );
    let input = non_genesis_fresh_runner_input_with_decisions_for_stop(
        vec![Decision::RngDraw(RngDecision::ordinal(
            RngStreamId::from_name("fresh-runner-non-genesis"),
            0,
            7,
        ))],
        StopCondition::NextChoice,
    );

    runner
        .execute(&input, &fresh_runner_context())
        .expect("fresh runner should activate promotion after replay");

    assert_eq!(
        order.lock().expect("fresh lifecycle order").as_slice(),
        ["begin", "replay", "promotion", "drive", "shutdown", "seal"]
    );
    assert_eq!(
        observed.lock().expect("promotion observations").as_slice(),
        [true]
    );
}

#[test]
fn private_checkpoint_replay_reconstructs_a_selected_origin_and_reaps_on_failure() {
    let (input, _, _) = selected_after_genesis_input();
    let selected = input.start().configuration().clone();
    let proof = QemuSavepointReplayProof::from_reached_boundary(
        &selected,
        1,
        VirtualTime { ticks: 1 },
        &[],
    )
    .expect("selected-origin checkpoint target");
    let target = crate::qemu_campaign_driver::QemuSelectedResumeBoundary::new(selected, proof);

    for cleanup_error in [false, true] {
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut runner = QemuFreshExecutionRunner::new(
            FakeFreshLifecycleFactory {
                order: Arc::clone(&order),
                cleanup_error,
                terminal_after_replay: false,
                checkpoint_ready: true,
            },
            QemuFreshModeledDriver::new(),
        );
        let result = runner.replay_checkpoint_boundary(&input, &fresh_runner_context(), &target);

        if cleanup_error {
            assert!(matches!(
                result,
                Err(failure) if matches!(*failure, AttemptWorkerFailure::Terminal(
                    QemuFreshExecutionRunnerError::Cleanup(_)
                ))
            ));
        } else {
            assert_eq!(
                result.expect("selected-origin replay proof"),
                proof
                    .with_event_log_offset(crucible_engine::EventLogOffset::default())
                    .expect("empty offset")
            );
        }
        assert_eq!(
            order.lock().expect("private replay order").as_slice(),
            ["begin", "replay", "shutdown"]
        );
    }
}

#[test]
fn fresh_runner_rejects_an_unsolicited_checkpoint_before_capture() {
    let order = Arc::new(Mutex::new(Vec::new()));
    let mut runner = QemuFreshExecutionRunner::new(
        FakeFreshLifecycleFactory {
            order: Arc::clone(&order),
            cleanup_error: false,
            terminal_after_replay: false,
            checkpoint_ready: true,
        },
        UnsolicitedCheckpointDriver,
    );

    let error = runner
        .execute(&fresh_runner_input(), &fresh_runner_context())
        .expect_err("unsolicited checkpoint capture must fail closed");

    assert!(matches!(
        error,
        AttemptWorkerFailure::Terminal(QemuFreshExecutionRunnerError::UnsolicitedCheckpoint)
    ));
    assert_eq!(
        order.lock().expect("fresh lifecycle order").as_slice(),
        ["begin", "shutdown"]
    );
}

#[test]
fn fresh_runner_seals_only_after_runner_owned_shutdown() {
    let order = Arc::new(Mutex::new(Vec::new()));
    let mut runner = QemuFreshExecutionRunner::new(
        FakeFreshLifecycleFactory {
            order: Arc::clone(&order),
            cleanup_error: false,
            terminal_after_replay: false,
            checkpoint_ready: true,
        },
        FakeFreshDriver {
            order: Arc::clone(&order),
            failure: None,
        },
    );

    let outcome = runner
        .execute(&fresh_runner_input(), &fresh_runner_context())
        .expect("fresh execution should seal after cleanup");

    assert_eq!(
        order.lock().expect("fresh lifecycle order").as_slice(),
        ["begin", "drive", "shutdown", "seal"]
    );
    assert_eq!(
        outcome.materialization(),
        CrucibleMaterializationTier::ThinReplay
    );
    assert!(matches!(
        outcome.product(),
        AttemptExecutionProduct::ExactCheckpoint(_)
    ));
}

#[test]
fn terminal_evidence_runner_attaches_the_fresh_terminal_world_set_after_shutdown() {
    let input = modeled_fresh_runner_input_for_stop(StopCondition::ExecutionQuanta(1));
    let factory = BoundaryCaptureLifecycleFactory {
        captured: Arc::new(Mutex::new(Vec::new())),
        final_events: Vec::new(),
        replay_decisions: VecDeque::new(),
        terminal_failure: false,
        terminal_marker: None,
    };
    let (factory, evidence) = QemuObservedFreshAttemptLifecycleFactory::with_evidence(factory);
    let runner = QemuFreshExecutionRunner::new(factory, QemuFreshModeledDriver::new());
    let mut runner = QemuTerminalEvidenceExecutionRunner::new(runner, evidence);

    let outcome = runner
        .execute(&input, &fresh_runner_context())
        .expect("fresh modeled execution with terminal evidence");
    let AttemptExecutionProduct::PreparedSemantic(result) = outcome.product() else {
        panic!("fresh absolute stop must produce a prepared semantic result")
    };
    let terminal = result
        .terminal_fingerprints()
        .expect("prepared fresh terminal fingerprints");
    let expected_nodes = input
        .scenario()
        .world()
        .vm_nodes()
        .iter()
        .map(|node| node.id.clone())
        .collect::<BTreeSet<_>>();
    let retained_nodes = terminal
        .iter()
        .map(|sample| sample.node.clone())
        .collect::<BTreeSet<_>>();

    assert!(!terminal.is_empty());
    assert_eq!(retained_nodes, expected_nodes);
    assert!(terminal.iter().all(|sample| sample.at.ticks == 1));
    result
        .verify_terminal_fingerprints(input.scenario())
        .expect("fresh terminal set must match the authenticated World");
    assert_eq!(
        outcome.materialization(),
        CrucibleMaterializationTier::ThinReplay
    );
}
