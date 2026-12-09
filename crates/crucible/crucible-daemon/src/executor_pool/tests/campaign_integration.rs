//! Campaign control responsiveness, admission concurrency, driver flight, and beam objective tests.

use super::*;

#[test]
fn campaign_controls_remain_responsive_while_every_executor_slot_is_busy() {
    #[derive(Default)]
    struct BusyWorkerState {
        entered: usize,
        executions: Vec<ExecutionId>,
        cancellations_observed: usize,
        release: bool,
    }

    struct CountingBlockingWorker {
        state: Arc<(Mutex<BusyWorkerState>, Condvar)>,
    }

    impl LocalAttemptWorker for CountingBlockingWorker {
        type Error = &'static str;

        fn execute(&mut self, queued: QueuedAttempt) -> AttemptWorkResult<Self::Error> {
            let cancellation_observer = queued
                .cancellation()
                .observer_for_test()
                .expect("install busy-worker cancellation observer");
            {
                let (state, changed) = self.state.as_ref();
                let mut state = state.lock().expect("busy worker state");
                state.entered += 1;
                state.executions.push(queued.execution());
                changed.notify_all();
            }
            assert!(
                cancellation_observer.wait_for_cancellation(Duration::from_secs(2)),
                "worker did not observe shutdown cancellation"
            );

            let (state, changed) = self.state.as_ref();
            let mut state = state.lock().expect("busy worker state");
            state.cancellations_observed += 1;
            changed.notify_all();
            let (state, timeout) = changed
                .wait_timeout_while(state, Duration::from_secs(2), |state| !state.release)
                .expect("busy worker release notification");
            assert!(!timeout.timed_out(), "worker release was not acknowledged");
            drop(state);

            AttemptWorkResult::new(
                queued,
                Err(AttemptWorkerFailure::Canceled("control-path shutdown")),
            )
        }
    }

    const CONTROL_BOUND: Duration = Duration::from_millis(250);

    let blobs = Arc::new(MemoryBlobBackend::new(
        "busy-campaign-control",
        64 * 1024 * 1024,
    ));
    let repository = Arc::new(CampaignRepository::new(
        blobs,
        Arc::new(MemoryRefBackend::new()),
    ));
    let campaign = "busy-campaign-control";
    let (lineage, _, _, admitted, _) = campaign_attempt_fixture(&repository, campaign);
    let running = repository
        .apply_control(
            campaign,
            &ControlRequest {
                command: CampaignCommandId::from_hash(CampaignHash::derive(
                    "crucible.test.busy-control.resume.v1",
                    b"resume",
                )),
                expected_snapshot: admitted.new_snapshot,
                action: CampaignControlAction::Resume,
            },
        )
        .expect("resume busy-control campaign");

    let epoch = DaemonEpoch::from_bytes([0xa0; 16]).expect("daemon epoch");
    let supervisor = LocalExecutorSupervisor::new(
        MemoryAssignmentLedger::default(),
        AllowAllAttemptAdmission,
        epoch,
        ExecutorCapacity::new(3, 3, 3072, 6144, 96).expect("three-slot capacity"),
    );
    let capability = LocalExecutorCapabilityService::new(
        supervisor,
        description_with_limits(
            epoch,
            3,
            AttemptResourceLimits::new(3, 3072, 6144, 96).expect("three-slot resource ceiling"),
        ),
    )
    .expect("three-slot capability");
    let worker_state = Arc::new((Mutex::new(BusyWorkerState::default()), Condvar::new()));
    let pool = LocalExecutorWorkerPool::start(
        capability,
        CampaignExecutorStore::new(Arc::clone(&repository)),
        checkpoint_store(),
        (0..2)
            .map(|_| CountingBlockingWorker {
                state: Arc::clone(&worker_state),
            })
            .collect(),
    )
    .expect("two-worker pool");
    let mut executor = pool.service();
    for byte in [0xa1, 0xa2, 0xa3] {
        assert!(matches!(
            executor
                .submit_attempt(&request(epoch, byte))
                .expect("submit blocking attempt")
                .disposition(),
            SubmitAttemptDisposition::Accepted { .. }
        ));
    }
    let (state, changed) = worker_state.as_ref();
    let state = changed
        .wait_timeout_while(
            state.lock().expect("busy worker state"),
            Duration::from_secs(2),
            |state| state.entered != 2,
        )
        .expect("worker entry notification")
        .0;
    assert_eq!(state.entered, 2, "both worker slots must be occupied");
    drop(state);
    let saturated = executor.report().expect("saturated pool report");
    assert_eq!(saturated.active(), 3);
    assert_eq!(saturated.queued(), 1);

    let principal = CampaignPrincipal::new("operator:lazy-frontier").expect("principal");
    let name = CampaignName::new(campaign).expect("campaign name");
    let client = CampaignClient::new(RepositoryCampaignService::new(
        repository.as_ref(),
        AllowCampaignControl,
    ));
    let pause_started = Instant::now();
    let paused = client
        .apply_campaign_command(
            &ApplyCampaignCommandRequest::new(
                principal.clone(),
                name.clone(),
                ControlRequest {
                    command: CampaignCommandId::from_hash(CampaignHash::derive(
                        "crucible.test.busy-control.pause.v1",
                        b"pause",
                    )),
                    expected_snapshot: running.new_snapshot,
                    action: CampaignControlAction::Pause(ActiveAttemptPolicy::Drain),
                },
            )
            .expect("pause request"),
        )
        .expect("pause while every executor slot is busy");
    assert!(
        pause_started.elapsed() < CONTROL_BOUND,
        "pause exceeded the bounded control path"
    );

    let status_started = Instant::now();
    let status = client
        .get_campaign_status(
            &GetCampaignStatusRequest::new(principal.clone(), name.clone(), paused.new_snapshot())
                .expect("status request"),
        )
        .expect("status while every executor slot is busy");
    assert_eq!(status.snapshot(), paused.new_snapshot());
    assert!(
        status_started.elapsed() < CONTROL_BOUND,
        "status exceeded the bounded control path"
    );

    let pin_started = Instant::now();
    let pinned = client
        .pin_campaign(
            &PinCampaignRequest::new(
                principal,
                name,
                PinRequest {
                    command: CampaignCommandId::from_hash(CampaignHash::derive(
                        "crucible.test.busy-control.pin.v1",
                        b"pin",
                    )),
                    expected_snapshot: paused.new_snapshot(),
                    change: PinChange::new(
                        lineage.genesis(),
                        Some(PinRetention::Thin),
                        "retain busy-control genesis",
                    )
                    .expect("pin change"),
                },
            )
            .expect("pin request"),
        )
        .expect("pin while every executor slot is busy");
    assert_ne!(pinned.new_snapshot(), paused.new_snapshot());
    assert!(
        pin_started.elapsed() < CONTROL_BOUND,
        "pin exceeded the bounded control path"
    );
    assert_eq!(
        executor
            .report()
            .expect("post-control pool report")
            .active(),
        3
    );

    let shutdown_started = Instant::now();
    pool.request_shutdown();
    assert!(
        shutdown_started.elapsed() < CONTROL_BOUND,
        "shutdown acknowledgement exceeded the bounded control path"
    );

    let rejected_started = Instant::now();
    assert!(matches!(
        executor.submit_attempt(&request(epoch, 0xa4)),
        Err(LocalExecutorPoolServiceError::ShuttingDown)
    ));
    assert!(
        rejected_started.elapsed() < CONTROL_BOUND,
        "post-shutdown admission rejection exceeded the bounded control path"
    );

    let (state, changed) = worker_state.as_ref();
    let mut state = changed
        .wait_timeout_while(
            state.lock().expect("busy worker state"),
            CONTROL_BOUND,
            |state| state.cancellations_observed != 2,
        )
        .expect("worker cancellation notification")
        .0;
    assert_eq!(
        state.cancellations_observed, 2,
        "shutdown must signal every executing worker"
    );
    let activity_during_exit = executor
        .shared
        .executor
        .lock()
        .expect("executor supervisor")
        .supervisor()
        .operational_activity_snapshot();
    for execution in &state.executions {
        let activity = activity_during_exit
            .iter()
            .find(|activity| activity.execution == *execution)
            .expect("executing reservation retained until worker exit");
        assert!(activity.worker_in_flight);
        assert!(activity.cancellation_requested);
    }
    state.release = true;
    changed.notify_all();
    drop(state);

    let (joined_tx, joined_rx) = mpsc::sync_channel(1);
    let joiner = thread::spawn(move || {
        joined_tx
            .send(pool.shutdown_and_join_with_timeout(CONTROL_BOUND))
            .expect("publish busy pool shutdown result");
    });
    let remaining = CONTROL_BOUND.saturating_sub(shutdown_started.elapsed());
    let report = joined_rx
        .recv_timeout(remaining)
        .expect("busy pool cleanup and joining exceeded the bounded shutdown path")
        .expect("bounded busy pool shutdown");
    joiner.join().expect("shutdown waiter");
    assert!(
        shutdown_started.elapsed() < CONTROL_BOUND,
        "worker cleanup and joining exceeded the bounded shutdown path"
    );
    assert_eq!(report.active(), 0);
    assert_eq!(report.queued(), 0);
    assert_eq!(report.executions(), 2, "queued work must not execute");
    assert_eq!(report.terminal_stops(), 3);
}

#[test]
fn repository_admission_does_not_hold_supervisor_actor_ownership() {
    let epoch = DaemonEpoch::from_bytes([0x35; 16]).expect("epoch");
    let state = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let supervisor = LocalExecutorSupervisor::new(
        MemoryAssignmentLedger::default(),
        BlockingAdmission {
            state: Arc::clone(&state),
        },
        epoch,
        capacity(),
    );
    let capability =
        LocalExecutorCapabilityService::new(supervisor, description(epoch)).expect("capability");
    let pool = LocalExecutorWorkerPool::start(
        capability,
        store(),
        checkpoint_store(),
        vec![SequencedFailureWorker {
            calls: Arc::new(AtomicUsize::new(0)),
        }],
    )
    .expect("worker pool");
    let mut submitting = pool.service();
    let submit = thread::spawn(move || submitting.submit_attempt(&request(epoch, 0x46)));

    let (admission_state, changed) = state.as_ref();
    let mut admission_state = admission_state.lock().expect("admission state");
    while !admission_state.0 {
        admission_state = changed.wait(admission_state).expect("admission wake");
    }
    let started = Instant::now();
    assert_eq!(
        pool.service().report().expect("responsive report").active(),
        0
    );
    pool.request_shutdown();
    assert!(started.elapsed() < Duration::from_millis(250));
    admission_state.1 = true;
    changed.notify_all();
    drop(admission_state);

    assert!(matches!(
        submit.join().expect("submit thread"),
        Err(LocalExecutorPoolServiceError::ShuttingDown)
    ));
    let report = pool.shutdown_and_join().expect("clean shutdown");
    assert_eq!(report.active(), 0);
    assert_eq!(report.executions(), 0);
}

#[test]
fn campaign_driver_pool_flight_incorporates_one_execution_without_submit_polling() {
    let blobs = Arc::new(MemoryBlobBackend::new("executor-flight", 64 * 1024 * 1024));
    let refs = Arc::new(MemoryRefBackend::new());
    let repository = Arc::new(CampaignRepository::new(blobs.clone(), refs.clone()));
    let (lineage, _policy, request, admitted, candidate) =
        campaign_attempt_fixture(&repository, "executor-flight");
    let resume = ControlRequest {
        command: CampaignCommandId::from_hash(CampaignHash::derive(
            "crucible.test.executor-flight.resume.v1",
            b"resume",
        )),
        expected_snapshot: admitted.new_snapshot,
        action: CampaignControlAction::Resume,
    };
    repository
        .apply_control("executor-flight", &resume)
        .expect("resume campaign");

    let epoch = DaemonEpoch::from_bytes([0x81; 16]).expect("daemon epoch");
    let resources = AttemptResourceLimits::new(2, 512 * 1024 * 1024, 0, 50_000).expect("resources");
    let profile = ExecutorCompatibilityProfile::from_lineage(&lineage);
    let supervisor = LocalExecutorSupervisor::new(
        MemoryAssignmentLedger::default(),
        RepositoryAttemptAdmission::new(Arc::clone(&repository), profile.clone()),
        epoch,
        ExecutorCapacity::new(1, 2, 512 * 1024 * 1024, 0, 50_000).expect("capacity"),
    );
    let capabilities = ExecutorCapabilitySet::new(
        profile,
        "x86_64",
        BTreeSet::from([String::from("deterministic-tcg-v1")]),
        BTreeSet::from([ExecutorMaterializationCapability::ThinReplay]),
        1,
        resources,
        BTreeSet::from([CampaignHash::derive(
            "crucible.test.executor-flight.namespace.v1",
            b"local",
        )]),
    )
    .expect("capabilities");
    let description = ExecutorDescription::new(epoch, capabilities).expect("description");
    let capability =
        LocalExecutorCapabilityService::new(supervisor, description).expect("capability service");
    let calls = Arc::new(AtomicUsize::new(0));
    let runtime_bases = Arc::new(Mutex::new(Vec::new()));
    let reconciliations = Arc::new(Mutex::new(Vec::new()));
    let pool = LocalExecutorWorkerPool::start(
        capability,
        CampaignExecutorStore::new(Arc::clone(&repository)),
        checkpoint_store(),
        vec![RepositoryAttemptWorker::new(
            CampaignExecutorStore::new(Arc::clone(&repository)),
            CandidateModel {
                candidate: candidate.clone(),
                calls: Arc::clone(&calls),
                runtime_bases: Arc::clone(&runtime_bases),
                reconciliations: Arc::clone(&reconciliations),
            },
        )],
    )
    .expect("worker pool");
    let submits = Arc::new(AtomicUsize::new(0));
    let status_reads = Arc::new(AtomicUsize::new(0));
    let mut driver = CampaignExecutorDriver::new(
        Arc::clone(&repository),
        ExecutorClient::new(CountingExecutorService {
            inner: pool.service(),
            submits: Arc::clone(&submits),
            status_reads: Arc::clone(&status_reads),
        }),
        epoch,
        1,
        resources,
        ExecutionRetentionIntent::RetainOnFailure,
        10_000,
    )
    .expect("campaign executor driver");

    let first = driver
        .step("executor-flight", WorkerSlotId::new(0))
        .expect("submit attempt");
    let CampaignExecutorStepOutcome::Running {
        attempt,
        execution,
        newly_accepted: true,
    } = first
    else {
        panic!("first driver step did not admit the attempt")
    };
    assert_eq!(attempt, admitted.attempt);
    let deadline = Instant::now() + Duration::from_secs(2);
    let incorporated = loop {
        match driver
            .step("executor-flight", WorkerSlotId::new(0))
            .expect("poll execution")
        {
            CampaignExecutorStepOutcome::Running {
                newly_accepted: false,
                ..
            } => {
                assert!(Instant::now() < deadline, "execution did not complete");
                thread::sleep(Duration::from_millis(1));
            }
            CampaignExecutorStepOutcome::Incorporated(result) => break result,
            outcome => panic!("unexpected flight outcome: {outcome:?}"),
        }
    };
    assert_eq!(
        incorporated.observation_result().observation,
        candidate.observation().id().expect("observation id")
    );
    wait_until(Duration::from_secs(2), || {
        reconciliations
            .lock()
            .is_ok_and(|reconciliations| reconciliations.len() == 2)
    });
    assert_eq!(calls.load(Ordering::Acquire), 1);
    assert_eq!(
        runtime_bases.lock().expect("runtime bases").as_slice(),
        [AttemptExecutionRuntimeBasis::new(
            AttemptExecutionKey::new(lineage.id().expect("lineage id"), admitted.attempt),
            execution,
        )]
    );
    assert_eq!(
        reconciliations.lock().expect("reconciliations").as_slice(),
        [
            AttemptExecutionDisposition::Observation(incorporated.observation_result().observation,),
            AttemptExecutionDisposition::Observation(incorporated.observation_result().observation,),
        ]
    );
    assert_eq!(submits.load(Ordering::Acquire), 1);
    assert!(status_reads.load(Ordering::Acquire) >= 1);
    assert_eq!(driver.reservation_count(), 0);
    assert_eq!(
        repository
            .project_claimable_attempts("executor-flight", None, 10_000)
            .expect("post-flight projection")
            .attempts(),
        &[]
    );
    drop(driver);
    let report = pool.shutdown_and_join().expect("clean pool shutdown");
    assert_eq!(report.executions(), 1);
    assert_eq!(report.reconciled(), 1);
    assert_eq!(report.active(), 0);

    let restarted = CampaignRepository::new(blobs, refs);
    let head = restarted.head("executor-flight").expect("restart head");
    assert_eq!(head.snapshot_id(), incorporated.final_snapshot());
    assert_eq!(request.stop(), &StopCondition::NextChoice);
}

#[test]
fn retained_measurement_trace_publishes_the_named_beam_objective() {
    let blobs = Arc::new(TransientExecutorReadBackend::new(
        "beam-objective-publication",
        64 * 1024 * 1024,
    ));
    let repository = Arc::new(CampaignRepository::new(
        blobs.clone(),
        Arc::new(MemoryRefBackend::new()),
    ));
    let scenario = beam_objective_scenario();
    let metric = "beam-window.scheduler-events";
    let (lineage, policy, _request, _admitted, candidate) = campaign_attempt_fixture_with_policy(
        &repository,
        "beam-objective-publication",
        scenario.clone(),
        ExplorerPolicy::Beam {
            width: 1,
            novelty_reserve: 0,
        },
        BTreeMap::from([(
            metric.to_owned(),
            Objective::new(metric, ObjectiveGoal::Minimize, 1_000_000).expect("Beam objective"),
        )]),
        InterventionLearningPolicy::IncludeInGuidance,
        BranchBudget::new(1, 1).expect("single Beam candidate"),
    );
    let node = scenario
        .world()
        .vm_nodes()
        .first()
        .expect("Beam objective VM")
        .id
        .clone();
    let publication = evaluate_crucible_measurement_publication(
        lineage.scenario(),
        candidate.child().configuration(),
        scenario.measurements(),
        Vec::new(),
        MeasurementTerminalState {
            scenario_ready_at: None,
            at: VirtualTime { ticks: 4 },
            node_icounts: BTreeMap::from([(node, Icount { retired: 4 })]),
            scheduler_quiescent: true,
        },
        crate::MAX_CRUCIBLE_MEASUREMENT_REPLAY_EVIDENCE_BYTES,
    )
    .expect("production measurement publication");
    let (evidence, _evidence_bytes, measurements) = publication.into_parts();
    let evaluation = evidence
        .replay(
            lineage.scenario(),
            candidate.child().configuration(),
            scenario.measurements(),
        )
        .expect("replay retained measurement evidence");
    let retained = candidate.observation();
    let observation = Observation::new(
        retained.attempt(),
        Observation::outcome(
            retained.child(),
            retained.child_content(),
            retained.path(),
            retained.stop().clone(),
            measurements.id().expect("measurement ID"),
            retained.properties(),
            retained.coverage(),
        ),
        retained.discovered_choices().clone(),
    )
    .expect("observation with retained measurement trace");
    let expected = crate::evaluate_crucible_objectives(
        &measurements,
        &evaluation,
        &policy,
        &observation,
        candidate.properties(),
    )
    .expect("expected named objective");
    let evidence_id = evidence.id().expect("measurement evidence ID");
    assert_eq!(
        expected.components()[metric].value(),
        Some(&crucible_campaign::ObjectiveValue::Unsigned(0))
    );
    let observation = ObservationCandidate::new(
        candidate.child().clone(),
        measurements,
        candidate.properties().clone(),
        candidate.coverage().clone(),
        candidate.discovered_choices().to_vec(),
        observation,
    )
    .expect("candidate with retained measurement trace");
    let result = PreparedSemanticAttemptResult::new(observation.clone(), vec![evidence], None)
        .expect("prepared semantic observation");
    let store = CampaignExecutorStore::new(Arc::clone(&repository));
    publish_prepared_semantic_attempt_result(
        &store,
        crate::automatic_finding_runner::test_finding_exact_retention_source().as_ref(),
        &result,
    )
    .expect("publish producer-owned measurement closure");
    let head = repository
        .head("beam-objective-publication")
        .expect("pre-observation head");
    repository
        .publish_observation(
            "beam-objective-publication",
            head.snapshot_id(),
            observation.observation(),
        )
        .expect("incorporate produced observation");

    let mut cursor = None;
    blobs.fail_next_read_of(evidence_id);
    assert!(matches!(
        publish_next_objective_evaluation(&repository, "beam-objective-publication", &mut cursor,),
        Err(crate::ObjectiveEvaluationDriverError::Repository(
            crucible_campaign::CampaignRepositoryError::Store(StoreError::Unavailable)
        ))
    ));
    assert_eq!(
        blobs.injected_failures.load(Ordering::Acquire),
        1,
        "the exact retained trace leaf must fail inside objective evaluation"
    );
    assert!(cursor.is_none());
    assert!(
        publish_next_objective_evaluation(&repository, "beam-objective-publication", &mut cursor,)
            .expect("publish objective from retained trace")
    );
    let stored = repository
        .load_objective_evaluation(expected.id().expect("expected objective ID"))
        .expect("load driver-published objective");
    assert_eq!(stored, expected);

    let discovery = observation
        .discovered_choices()
        .first()
        .expect("produced deeper choice");
    let parent = observation.child();
    let deeper_request = BranchRequest::new(
        BranchRequest::identity(
            discovery
                .opportunity()
                .branch_point_id(parent.configuration()),
            parent.id().expect("produced child artifact ID"),
            discovery.opportunity().id().expect("deeper opportunity ID"),
            discovery.domain().id().expect("deeper domain ID"),
        ),
        CandidateSource::finite(BTreeSet::from([ChoiceValue::Boolean(false)]))
            .expect("deeper finite source"),
        BranchRequestCause::Operator(CampaignCommandId::from_hash(CampaignHash::derive(
            "crucible.test.beam-objective-publication.deeper.v1",
            b"deeper",
        ))),
        BranchBudget::new(1, 1).expect("deeper request budget"),
        StopCondition::NextChoice,
    )
    .expect("deeper request from retained observation");
    let head = repository
        .head("beam-objective-publication")
        .expect("evaluated Beam head");
    let requested = repository
        .submit_operator_branch_request(
            "beam-objective-publication",
            head.snapshot_id(),
            &deeper_request,
        )
        .expect("submit retained observation's deeper frontier");
    let basis = repository
        .publish_canonical_beam_planner_basis()
        .expect("publish canonical Beam basis");
    let invocation = repository
        .prepare_planner_invocation(
            "beam-objective-publication",
            requested.new_snapshot,
            basis.engine(),
            basis.artifact(),
            basis.initial_state(),
            None,
            100,
            PlanningBudget::new(2, 2, 100, 4 * 1024 * 1024, 10_000).expect("Beam planning budget"),
        )
        .expect("prepare objective-backed Beam invocation");
    let planner_request = repository
        .build_planner_request(
            requested.new_snapshot,
            invocation.id().expect("Beam invocation ID"),
        )
        .expect("build objective-backed Beam request");
    let output = CanonicalBeamPlanner
        .plan(&planner_request)
        .expect("rank retained objective with canonical Beam planner");
    let PlannerProposalDisposition::Issue {
        selected,
        proposals,
        ..
    } = output.proposal().disposition()
    else {
        panic!("retained objective must select its deeper frontier")
    };
    assert_eq!(
        *selected,
        PlanningScanPosition::new(
            deeper_request.branch_point(),
            deeper_request.id().expect("deeper request ID"),
        )
    );
    assert_eq!(proposals.len(), 1);
    assert_eq!(
        proposals[0].request(),
        deeper_request.id().expect("deeper request ID")
    );
}
