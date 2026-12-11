//! Raw-pause restart recovery, production promotion dispatch, graceful drain, and wake tests.

use super::*;

#[test]
fn repository_worker_rejects_branch_capture_before_model_execution() {
    let repository = Arc::new(CampaignRepository::new(
        Arc::new(MemoryBlobBackend::new(
            "branch-materialized-start-capture",
            64 * 1024 * 1024,
        )),
        Arc::new(MemoryRefBackend::new()),
    ));
    let (lineage, _policy, branch, admitted, candidate) =
        campaign_attempt_fixture(&repository, "branch-materialized-start-capture");
    let epoch = DaemonEpoch::from_bytes([0x93; 16]).expect("daemon epoch");
    let request = SubmitAttemptRequest::new(
        AssignmentId::from_bytes([0x94; 16]).expect("assignment"),
        epoch,
        lineage.id().expect("lineage id"),
        admitted.attempt,
        AttemptResourceLimits::new(1, 64 * 1024 * 1024, 0, 1_000).expect("resources"),
        ExecutionRetentionIntent::RetainOnFailure,
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    )
    .and_then(|assignment| {
        SubmitAttemptRequest::new_capture_materialized_start(assignment, branch.parent())
    })
    .expect("capture submit request");
    let mut supervisor = LocalExecutorSupervisor::new(
        MemoryAssignmentLedger::default(),
        AllowAllAttemptAdmission,
        epoch,
        ExecutorCapacity::new(1, 1, 64 * 1024 * 1024, 0, 1_000).expect("capacity"),
    );
    supervisor
        .submit_attempt(&request)
        .expect("accept capture execution");
    let queued = supervisor.next_queued().expect("queued capture execution");
    assert!(queued.checkpoint_request().is_requested());
    let calls = Arc::new(AtomicUsize::new(0));
    let mut worker = RepositoryAttemptWorker::new(
        CampaignExecutorStore::new(repository),
        CandidateModel {
            candidate,
            calls: Arc::clone(&calls),
            runtime_bases: Arc::new(Mutex::new(Vec::new())),
            reconciliations: Arc::new(Mutex::new(Vec::new())),
        },
    );

    let (_queued, result) = worker.execute(queued).into_parts();

    assert!(matches!(
        result,
        Err(AttemptWorkerFailure::Terminal(
            RepositoryAttemptWorkerError::IncompatibleResult {
                reason: "materialized-start capture requires a discovery attempt",
            }
        ))
    ));
    assert_eq!(calls.load(Ordering::Acquire), 0);
}

#[test]
fn raw_pause_restart_resolves_exact_materialized_start_capture() {
    let repository = memory_repository("capture-promotion-recovery");
    let (lineage, attempt, configuration) =
        crucible_discovery_attempt_fixture(&repository, "capture-promotion-recovery");
    let request = capture_start_request(0x95, 0x96, &lineage, attempt, configuration);
    let recovery = raw_pause_recovery_for_request(&request, 0x97);

    let resolved = resolve_production_paused_checkpoint_promotion_recovery(
        &CampaignExecutorStore::new(repository),
        &recovery,
        ExecutionCancellation::default(),
    )
    .expect("resolve exact materialized-start capture");

    assert!(resolved.matches_recovery(&recovery));
}

#[test]
fn raw_pause_restart_rejects_capture_for_another_configuration() {
    let repository = memory_repository("capture-promotion-wrong-configuration");
    let (lineage, attempt, _configuration) =
        crucible_discovery_attempt_fixture(&repository, "capture-promotion-wrong-configuration");
    let wrong_configuration = ConfigurationArtifact::new(
        lineage.scenario(),
        lineage.scenario_content(),
        ConfigurationId::from_hash(CampaignHash::derive(
            "crucible.test.capture-promotion-wrong-configuration.v1",
            b"wrong",
        )),
        1,
        b"wrong".to_vec(),
    )
    .and_then(|artifact| artifact.id())
    .expect("wrong configuration artifact id");
    let request = capture_start_request(0x98, 0x99, &lineage, attempt, wrong_configuration);
    let recovery = raw_pause_recovery_for_request(&request, 0x9a);

    assert!(matches!(
        resolve_production_paused_checkpoint_promotion_recovery(
            &CampaignExecutorStore::new(repository),
            &recovery,
            ExecutionCancellation::default(),
        ),
        Err(PausedCheckpointPromotionRecoveryResolutionError::CaptureStartMismatch)
    ));
}

#[test]
fn raw_pause_restart_rejects_capture_for_a_branch_attempt() {
    let repository = memory_repository("capture-promotion-branch");
    let (lineage, _policy, branch, admitted, _candidate) =
        campaign_attempt_fixture(&repository, "capture-promotion-branch");
    let request = capture_start_request(0x9b, 0x9c, &lineage, admitted.attempt, branch.parent());
    let recovery = raw_pause_recovery_for_request(&request, 0x9d);

    assert!(matches!(
        resolve_production_paused_checkpoint_promotion_recovery(
            &CampaignExecutorStore::new(repository),
            &recovery,
            ExecutionCancellation::default(),
        ),
        Err(PausedCheckpointPromotionRecoveryResolutionError::CaptureStartMismatch)
    ));
}

#[test]
fn raw_pause_restart_rejects_an_inconsistent_execution_basis_before_repository_reads() {
    let repository = Arc::new(CampaignRepository::new(
        Arc::new(MemoryBlobBackend::new(
            "raw-pause-recovery",
            64 * 1024 * 1024,
        )),
        Arc::new(MemoryRefBackend::new()),
    ));
    let (lineage, _policy, _branch, admitted, _candidate) =
        campaign_attempt_fixture(&repository, "raw-pause-recovery");
    let epoch = DaemonEpoch::from_bytes([0xa1; 16]).expect("daemon epoch");
    let resources = AttemptResourceLimits::new(1, 64 * 1024 * 1024, 0, 1_000).expect("resources");
    let retention = ExecutionRetentionIntent::RetainOnFailure;
    let request = SubmitAttemptRequest::new(
        AssignmentId::from_bytes([0xa2; 16]).expect("assignment"),
        epoch,
        lineage.id().expect("lineage id"),
        admitted.attempt,
        resources,
        retention,
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    )
    .expect("submit request");
    let key = AttemptExecutionKey::new(request.lineage(), request.attempt());
    let execution = ExecutionId::from_bytes([0xa3; 16]).expect("execution");
    let checkpoint = ExactCheckpointId::parse(&format!(
        "crucible.executor.exact-checkpoint-root@exact-manifest.5.{}",
        "a4".repeat(32)
    ))
    .expect("checkpoint");
    let state = AttemptRuntimeState::Paused {
        execution_basis: CampaignHash::derive(
            "crucible.test.inconsistent-promotion-basis.v1",
            b"different",
        ),
        origin: crate::AttemptExecutionOrigin::Initial,
        daemon_epoch: epoch,
        execution,
        checkpoint,
        phase: crate::PausedCheckpointPhase::Raw,
        promotion_basis: Some(CheckpointPromotionExecutionBasis::new(
            resources,
            retention,
            request.retention_policy(),
        )),
    };
    let mut ledger = MemoryAssignmentLedger::default();
    assert_eq!(
        ledger
            .compare_exchange_attempt(key, None, Some(state))
            .expect("seed raw pause"),
        AttemptStateCas::Advanced
    );
    let supervisor = LocalExecutorSupervisor::new(
        ledger,
        AllowAllAttemptAdmission,
        epoch,
        ExecutorCapacity::new(1, 1, 64 * 1024 * 1024, 0, 1_000).expect("capacity"),
    );
    let mut work = Vec::new();
    supervisor
        .visit_checkpoint_promotion_restart_work(&mut |item| work.push(item))
        .expect("discover raw pause");
    let [CheckpointPromotionRestartWork::Paused(recovery)] = work.as_slice() else {
        panic!("expected one raw-pause recovery")
    };

    let store = CampaignExecutorStore::new(repository);
    assert!(matches!(
        resolve_production_paused_checkpoint_promotion_recovery(
            &store,
            recovery,
            ExecutionCancellation::default(),
        ),
        Err(PausedCheckpointPromotionRecoveryResolutionError::ExecutionBasisMismatch)
    ));
}

#[test]
fn production_restart_dispatch_replays_raw_roots_and_rejects_invalid_sources() {
    let temporary = tempfile::tempdir().expect("production promotion fixture root");
    let run_state_root = temporary.path().join("native-checkpoint");
    let raw_fixture = build_authenticated_production_checkpoint_codec_fixture(&run_state_root)
        .expect("build raw production fixture");
    let repository = Arc::new(CampaignRepository::new(
        Arc::new(MemoryBlobBackend::new(
            "production-restart-dispatch",
            128 * 1024 * 1024,
        )),
        Arc::new(MemoryRefBackend::new()),
    ));
    let (lineage, attempt) = production_discovery_attempt_fixture(
        &repository,
        "production-restart-dispatch",
        &raw_fixture,
    );
    let epoch = DaemonEpoch::from_bytes([0xc1; 16]).expect("daemon epoch");
    let request = SubmitAttemptRequest::new(
        AssignmentId::from_bytes([0xc2; 16]).expect("assignment"),
        epoch,
        lineage.id().expect("lineage id"),
        attempt,
        AttemptResourceLimits::new(1, 1024 * 1024 * 1024, 2 * 1024 * 1024 * 1024, 10_000)
            .expect("resources"),
        ExecutionRetentionIntent::RetainOnFailure,
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    )
    .expect("submit request");
    let checkpoints = checkpoint_store();
    let prepared = checkpoints
        .prepare_production_closure(raw_fixture.closure().clone())
        .expect("prepare raw production checkpoint");
    let raw = checkpoints
        .publish_production_closure(&prepared)
        .expect("publish raw production checkpoint")
        .root();
    prepared
        .retire_native_source()
        .expect("retire redundant native checkpoint source");
    let store = CampaignExecutorStore::new(repository);
    let calls = Arc::new(AtomicUsize::new(0));
    let mut factory = CountingProductionReplayFactory {
        calls: Arc::clone(&calls),
    };
    let raw_recovery = paused_recovery_for_checkpoint(
        &request,
        ExecutionId::from_bytes([0xc3; 16]).expect("raw execution"),
        raw,
    );
    let mut raw_work = CheckpointPromotionRestartWork::Paused(raw_recovery);
    let error = prepare_production_paused_checkpoint_promotion_restart(
        &store,
        &checkpoints,
        &mut raw_work,
        &run_state_root,
        ExecutionCancellation::default(),
        &mut factory,
    )
    .expect_err("counted full-world replay must reject launch");
    assert!(
        matches!(
            &error,
            crate::PausedCheckpointPromotionRestartPreparationError::Preparation(error)
                if matches!(
                    error.as_ref(),
                    crate::PausedCheckpointPromotionPreparationError::Realization(
                        crucible_qemu_host::QemuVmRealizationError::Executor {
                            operation: "enter counted production checkpoint replay",
                            ..
                        }
                    )
                )
        ),
        "unexpected production restart error: {error:?}"
    );
    assert_eq!(calls.load(Ordering::Acquire), 1);

    let missing = ExactCheckpointId::parse(&format!(
        "crucible.executor.exact-checkpoint-root@exact-manifest.5.{}",
        "c5".repeat(32)
    ))
    .expect("missing checkpoint");
    let missing_recovery = paused_recovery_for_checkpoint(
        &request,
        ExecutionId::from_bytes([0xc6; 16]).expect("missing execution"),
        missing,
    );
    let mut missing_work = CheckpointPromotionRestartWork::Paused(missing_recovery);
    assert!(
        prepare_production_paused_checkpoint_promotion_restart(
            &store,
            &checkpoints,
            &mut missing_work,
            &run_state_root,
            ExecutionCancellation::default(),
            &mut factory,
        )
        .is_err()
    );
    assert_eq!(calls.load(Ordering::Acquire), 1);

    let foreign_repository = Arc::new(CampaignRepository::new(
        Arc::new(MemoryBlobBackend::new(
            "foreign-production-restart",
            64 * 1024 * 1024,
        )),
        Arc::new(MemoryRefBackend::new()),
    ));
    let (foreign_lineage, foreign_attempt, _) =
        crucible_discovery_attempt_fixture(&foreign_repository, "foreign-production-restart");
    let foreign_request = SubmitAttemptRequest::new(
        AssignmentId::from_bytes([0xc7; 16]).expect("foreign assignment"),
        epoch,
        foreign_lineage.id().expect("foreign lineage"),
        foreign_attempt,
        request.resources(),
        request.retention(),
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    )
    .expect("foreign request");
    let foreign_recovery = paused_recovery_for_checkpoint(
        &foreign_request,
        ExecutionId::from_bytes([0xc8; 16]).expect("foreign execution"),
        raw,
    );
    let mut foreign_work = CheckpointPromotionRestartWork::Paused(foreign_recovery);
    assert!(
        prepare_production_paused_checkpoint_promotion_restart(
            &CampaignExecutorStore::new(foreign_repository),
            &checkpoints,
            &mut foreign_work,
            &run_state_root,
            ExecutionCancellation::default(),
            &mut factory,
        )
        .is_err()
    );
    assert_eq!(calls.load(Ordering::Acquire), 1);
}

#[test]
fn graceful_drain_checkpoints_active_runs_to_paused_raw_and_demotes_hot_sources() {
    struct DrainCheckpointWorker {
        started: Arc<AtomicBool>,
        allow_publish: Arc<AtomicBool>,
        closure: crate::ProductionExactCheckpointClosure,
    }

    impl LocalAttemptWorker for DrainCheckpointWorker {
        type Error = &'static str;

        fn execute(&mut self, queued: QueuedAttempt) -> AttemptWorkResult<Self::Error> {
            self.started.store(true, Ordering::Release);
            let deadline = Instant::now() + Duration::from_secs(5);
            while !queued.checkpoint_request().is_requested() {
                if queued.cancellation().is_canceled() || Instant::now() >= deadline {
                    return AttemptWorkResult::new(
                        queued,
                        Err(AttemptWorkerFailure::Canceled(
                            "canceled before drain checkpoint",
                        )),
                    );
                }
                thread::sleep(Duration::from_millis(1));
            }
            while !self.allow_publish.load(Ordering::Acquire) && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(1));
            }
            let captured = CapturedAttemptCheckpoint::from_production_closure(self.closure.clone());
            AttemptWorkResult::new(
                queued,
                Ok(AttemptExecutionProduct::exact_checkpoint(captured)),
            )
        }
    }

    let temporary = tempfile::tempdir().expect("drain fixture dir");
    let fixture = build_authenticated_production_checkpoint_codec_fixture(
        &temporary.path().join("native-drain"),
    )
    .expect("build authenticated production checkpoint fixture");
    let epoch = DaemonEpoch::from_bytes([0xb1; 16]).expect("daemon epoch");
    let started = Arc::new(AtomicBool::new(false));
    let allow_publish = Arc::new(AtomicBool::new(false));
    let observer = Arc::new(RecordingPausedCheckpointObserver::default());
    let pool = LocalExecutorWorkerPool::start_with_checkpoint_observer(
        capability(epoch),
        store(),
        checkpoint_store(),
        vec![DrainCheckpointWorker {
            started: Arc::clone(&started),
            allow_publish: Arc::clone(&allow_publish),
            closure: fixture.closure().clone(),
        }],
        Arc::clone(&observer) as Arc<dyn PausedCheckpointObserver>,
        None,
    )
    .expect("drain worker pool");
    let mut service = pool.service();
    let req = request(epoch, 0xb2);
    let accepted = service.submit_attempt(&req).expect("submit active run");
    let SubmitAttemptDisposition::Accepted { execution } = accepted.disposition() else {
        panic!("expected accepted execution");
    };
    wait_until(Duration::from_secs(2), || started.load(Ordering::Acquire));

    let demotion_called = Arc::new(AtomicBool::new(false));
    let demotion_flag = Arc::clone(&demotion_called);
    let drain_handle = thread::spawn(move || {
        pool.drain_active_runs_to_paused_raw_with_hot_demotion(
            ExecutorDrainPolicy::with_checkpoint_timeout(Duration::from_secs(5)),
            move || {
                demotion_flag.store(true, Ordering::Release);
                Ok::<usize, ()>(2)
            },
        )
    });

    // While draining, new submissions must be rejected with `Draining`, while
    // status reads remain served.
    wait_until(Duration::from_secs(2), || {
        matches!(
            service.submit_attempt(&request(epoch, 0xb3)),
            Err(LocalExecutorPoolServiceError::Draining)
        )
    });
    let status_req = GetAttemptExecutionRequest::new(&req, execution).expect("status request");
    let during_drain = service
        .get_attempt_execution(&status_req)
        .expect("status read remains available during drain");
    assert_eq!(
        during_drain.disposition(),
        GetAttemptExecutionDisposition::CheckpointRequested
    );

    // Release the worker to finish publishing its Paused(Raw) checkpoint.
    allow_publish.store(true, Ordering::Release);
    let drain_report = drain_handle
        .join()
        .expect("drain thread should join")
        .expect("graceful drain should succeed");
    assert_eq!(drain_report.checkpoint_requested, 1);
    assert!(drain_report.drained_within_timeout);
    assert_eq!(drain_report.hot_sources_demoted, 2);
    assert!(demotion_called.load(Ordering::Acquire));
    assert_eq!(drain_report.pool_report.checkpoints_paused(), 1);
    assert_eq!(
        observer
            .checkpoints
            .lock()
            .expect("paused checkpoints")
            .len(),
        1
    );
}

#[test]
fn graceful_drain_cancels_straggler_after_checkpoint_timeout() {
    struct StragglerWorker {
        started: Arc<AtomicBool>,
        observed_cancel: Arc<AtomicBool>,
    }

    impl LocalAttemptWorker for StragglerWorker {
        type Error = &'static str;

        fn execute(&mut self, queued: QueuedAttempt) -> AttemptWorkResult<Self::Error> {
            self.started.store(true, Ordering::Release);
            let deadline = Instant::now() + Duration::from_secs(5);
            while !queued.cancellation().is_canceled() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(1));
            }
            self.observed_cancel
                .store(queued.cancellation().is_canceled(), Ordering::Release);
            AttemptWorkResult::new(
                queued,
                Err(AttemptWorkerFailure::Canceled(
                    "straggler canceled after drain timeout",
                )),
            )
        }
    }

    let epoch = DaemonEpoch::from_bytes([0xb4; 16]).expect("daemon epoch");
    let started = Arc::new(AtomicBool::new(false));
    let observed_cancel = Arc::new(AtomicBool::new(false));
    let pool = pool(
        epoch,
        vec![StragglerWorker {
            started: Arc::clone(&started),
            observed_cancel: Arc::clone(&observed_cancel),
        }],
    );
    let mut service = pool.service();
    let req = request(epoch, 0xb5);
    let _ = service.submit_attempt(&req).expect("submit straggler");
    wait_until(Duration::from_secs(2), || started.load(Ordering::Acquire));

    let drain_report = pool
        .drain_active_runs_to_paused_raw(ExecutorDrainPolicy {
            checkpoint_timeout: Duration::from_millis(40),
            fallback_cancel_after_timeout: true,
            shutdown_timeout: Duration::from_secs(5),
        })
        .expect("drain fallback cancel should join cleanly");
    assert_eq!(drain_report.checkpoint_requested, 1);
    assert!(!drain_report.drained_within_timeout);
    assert!(observed_cancel.load(Ordering::Acquire));
}

#[test]
fn coupled_service_graceful_drain_rejects_submissions_checkpoints_paused_raw_and_demotes_hot_sources()
 {
    struct ServiceDrainCheckpointWorker {
        started: Arc<AtomicBool>,
        allow_publish: Arc<AtomicBool>,
        closure: crate::ProductionExactCheckpointClosure,
    }

    impl LocalAttemptWorker for ServiceDrainCheckpointWorker {
        type Error = &'static str;

        fn execute(&mut self, queued: QueuedAttempt) -> AttemptWorkResult<Self::Error> {
            self.started.store(true, Ordering::Release);
            let deadline = Instant::now() + Duration::from_secs(5);
            while !queued.checkpoint_request().is_requested() {
                if queued.cancellation().is_canceled() || Instant::now() >= deadline {
                    return AttemptWorkResult::new(
                        queued,
                        Err(AttemptWorkerFailure::Canceled(
                            "canceled before service drain checkpoint",
                        )),
                    );
                }
                thread::sleep(Duration::from_millis(1));
            }
            while !self.allow_publish.load(Ordering::Acquire) && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(1));
            }
            let captured = CapturedAttemptCheckpoint::from_production_closure(self.closure.clone());
            AttemptWorkResult::new(
                queued,
                Ok(AttemptExecutionProduct::exact_checkpoint(captured)),
            )
        }
    }

    let temporary = tempfile::tempdir().expect("service drain fixture dir");
    let fixture = build_authenticated_production_checkpoint_codec_fixture(
        &temporary.path().join("native-service-drain"),
    )
    .expect("build authenticated production checkpoint fixture");
    let epoch = DaemonEpoch::from_bytes([0xb6; 16]).expect("daemon epoch");
    let started = Arc::new(AtomicBool::new(false));
    let allow_publish = Arc::new(AtomicBool::new(false));
    let observer = Arc::new(RecordingPausedCheckpointObserver::default());
    let pool = LocalExecutorWorkerPool::start_with_checkpoint_observer(
        capability(epoch),
        store(),
        checkpoint_store(),
        vec![ServiceDrainCheckpointWorker {
            started: Arc::clone(&started),
            allow_publish: Arc::clone(&allow_publish),
            closure: fixture.closure().clone(),
        }],
        Arc::clone(&observer) as Arc<dyn PausedCheckpointObserver>,
        None,
    )
    .expect("service drain worker pool");
    let mut direct = pool.service();
    let (directory, socket, listener, peer) = managed_executor_endpoint("coupled-drain");
    let service = ExecutorLocalService::from_managed_listener(
        listener,
        pool,
        peer,
        ExecutorLoopbackServerConfig::default(),
    )
    .expect("coupled local executor");
    let shutdown = service.shutdown_handle();
    let demotion_called = Arc::new(AtomicBool::new(false));
    let demotion_flag = Arc::clone(&demotion_called);
    let serving = thread::spawn(move || {
        service.serve_draining_with_hot_demotion(
            ExecutorDrainPolicy::with_checkpoint_timeout(Duration::from_secs(5)),
            move || {
                demotion_flag.store(true, Ordering::Release);
                Ok::<usize, ()>(3)
            },
        )
    });

    let stream = UnixStream::connect(&socket).expect("connect executor client");
    let mut client = LoopbackExecutorService::new(stream).expect("executor client");
    let active_req = request(epoch, 0xb7);
    let SubmitAttemptDisposition::Accepted { execution } = client
        .submit_attempt(&active_req)
        .expect("submit active execution")
        .disposition()
    else {
        panic!("expected accepted execution");
    };
    wait_until(Duration::from_secs(2), || started.load(Ordering::Acquire));

    let requested = shutdown.begin_drain().expect("begin graceful drain");
    assert_eq!(requested, 1);
    assert!(shutdown.is_draining());
    assert!(!shutdown.is_shutdown());

    // Direct submission is rejected immediately with `Draining`.
    assert!(matches!(
        direct.submit_attempt(&request(epoch, 0xb8)),
        Err(LocalExecutorPoolServiceError::Draining)
    ));
    // Listener remains open while active runs settle: status reads still succeed
    // and report CheckpointRequested while new loopback submissions are rejected.
    let status_req = GetAttemptExecutionRequest::new(&active_req, execution).expect("status req");
    let status = client
        .get_attempt_execution(&status_req)
        .expect("status read over loopback while draining");
    assert_eq!(
        status.disposition(),
        GetAttemptExecutionDisposition::CheckpointRequested
    );
    let reject_stream = UnixStream::connect(&socket).expect("connect rejecting client");
    let mut reject_client = LoopbackExecutorService::new(reject_stream).expect("reject client");
    assert!(
        reject_client.submit_attempt(&request(epoch, 0xb9)).is_err(),
        "loopback submission must be rejected while draining"
    );

    // Allow the active worker to commit Paused(Raw); the service should then
    // close the listener, demote hot-fork sources, and join cleanly.
    allow_publish.store(true, Ordering::Release);
    let report = serving
        .join()
        .expect("service thread should join")
        .expect("graceful service drain should succeed");
    assert!(shutdown.is_shutdown());
    assert!(!shutdown.is_draining());
    assert_eq!(report.drain().checkpoint_requested, 1);
    assert!(report.drain().drained_within_timeout);
    assert_eq!(report.drain().hot_sources_demoted, 3);
    assert!(demotion_called.load(Ordering::Acquire));
    assert_eq!(report.pool().checkpoints_paused(), 1);
    assert_eq!(report.pool().active(), 0);
    assert!(report.listener().service_failures() >= 1);
    assert!(!socket.exists());
    assert_eq!(
        observer
            .checkpoints
            .lock()
            .expect("paused checkpoints")
            .len(),
        1
    );
    drop(directory);
}

#[test]
fn coupled_service_graceful_drain_exits_fast_when_idle() {
    let epoch = DaemonEpoch::from_bytes([0xba; 16]).expect("daemon epoch");
    let worker_state = Arc::new((
        Mutex::new(DelayedCancellationState::default()),
        Condvar::new(),
    ));
    let pool = pool(
        epoch,
        vec![DelayedCancellationWorker {
            state: Arc::clone(&worker_state),
        }],
    );
    let (directory, socket, listener, peer) = managed_executor_endpoint("coupled-drain-idle");
    let service = ExecutorLocalService::from_managed_listener(
        listener,
        pool,
        peer,
        ExecutorLoopbackServerConfig::default(),
    )
    .expect("coupled local executor");
    let shutdown = service.shutdown_handle();
    let serving = thread::spawn(move || {
        service.serve_draining(ExecutorDrainPolicy::with_checkpoint_timeout(
            Duration::from_secs(30),
        ))
    });

    let started = Instant::now();
    let requested = shutdown.begin_drain().expect("begin idle drain");
    assert_eq!(requested, 0);
    let report = serving
        .join()
        .expect("idle drain thread should join")
        .expect("idle graceful drain should succeed");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "idle drain must exit immediately without waiting for checkpoint_timeout"
    );
    assert_eq!(report.drain().checkpoint_requested, 0);
    assert!(report.drain().drained_within_timeout);
    assert_eq!(report.pool().active(), 0);
    assert!(!socket.exists());
    drop(directory);
}

#[test]
fn attempt_completion_wake_fires_outside_executor_lock() {
    let epoch = DaemonEpoch::from_bytes([0x93; 16]).expect("epoch");
    let calls = Arc::new(AtomicUsize::new(0));
    let pool = pool(
        epoch,
        vec![SequencedFailureWorker {
            calls: Arc::clone(&calls),
        }],
    );
    let wake_count = Arc::new(AtomicUsize::new(0));
    let service_for_wake = pool.service();
    let wake_count_clone = Arc::clone(&wake_count);
    pool.set_attempt_completion_wake(Some(Arc::new(move || {
        // Re-acquiring `SharedExecutor.executor` via `report()` proves the
        // wake hook runs strictly after releasing the supervisor actor mutex.
        let report = service_for_wake
            .report()
            .expect("executor lock must not be held during wake");
        let _ = report.terminal_stops();
        wake_count_clone.fetch_add(1, Ordering::AcqRel);
    })));

    let mut service = pool.service();
    assert!(matches!(
        service
            .submit_attempt(&request(epoch, 0x94))
            .expect("submit failing attempt")
            .disposition(),
        SubmitAttemptDisposition::Accepted { .. }
    ));

    wait_until(Duration::from_secs(2), || {
        wake_count.load(Ordering::Acquire) >= 1
    });
    assert!(wake_count.load(Ordering::Acquire) >= 1);
    let report = pool.shutdown_and_join().expect("clean shutdown");
    assert_eq!(report.terminal_stops(), 1);
}

#[test]
fn retry_backoff_scales_exponentially_caps_delay_and_exhausts_cleanly() {
    let mut backoff =
        RetryBackoff::with_limits(5, Duration::from_millis(10), Duration::from_millis(50));
    assert_eq!(backoff.next_delay(), Some(Duration::from_millis(10)));
    assert_eq!(backoff.next_delay(), Some(Duration::from_millis(20)));
    assert_eq!(backoff.next_delay(), Some(Duration::from_millis(40)));
    assert_eq!(backoff.next_delay(), Some(Duration::from_millis(50)));
    assert_eq!(backoff.next_delay(), Some(Duration::from_millis(50)));
    assert_eq!(backoff.next_delay(), None);
    assert!(!backoff.sleep_or_exhaust());

    backoff.reset();
    assert_eq!(backoff.next_delay(), Some(Duration::from_millis(10)));

    let cancellation = crate::ExecutionCancellation::default();
    cancellation.cancel();
    let mut cancel_backoff =
        RetryBackoff::with_limits(1, Duration::from_secs(30), Duration::from_secs(30));
    assert!(cancel_backoff.sleep_or_exhaust_cancellable(&cancellation));
    assert!(!cancel_backoff.sleep_or_exhaust_cancellable(&cancellation));
}
