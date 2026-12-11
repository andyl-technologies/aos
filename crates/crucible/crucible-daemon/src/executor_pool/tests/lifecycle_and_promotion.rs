//! Worker pool lifecycle, shutdown, panic isolation, and promotion report tests.

use super::*;

#[test]
fn fixed_pool_requeues_once_then_stops_without_capacity_growth() {
    let epoch = DaemonEpoch::from_bytes([0x31; 16]).expect("epoch");
    let calls = Arc::new(AtomicUsize::new(0));
    let pool = pool(
        epoch,
        vec![SequencedFailureWorker {
            calls: Arc::clone(&calls),
        }],
    );
    let mut client = ExecutorClient::new(pool.service());
    assert!(matches!(
        client
            .submit_attempt(&request(epoch, 0x41))
            .expect("accepted request")
            .disposition(),
        SubmitAttemptDisposition::Accepted { .. }
    ));
    wait_until(Duration::from_secs(2), || {
        pool.service()
            .report()
            .is_ok_and(|report| report.active() == 0)
    });
    let report = pool.service().report().expect("pool report");
    assert_eq!(calls.load(Ordering::Acquire), 2);
    assert_eq!(report.executions(), 2);
    assert_eq!(report.retry_requeues(), 1);
    assert_eq!(report.terminal_stops(), 1);
    assert_eq!(report.active(), 0);
    assert_eq!(pool.shutdown_and_join().expect("clean shutdown"), report);
}

#[test]
fn operational_snapshots_are_read_only_and_revision_overflow_is_unavailable() {
    let epoch = DaemonEpoch::from_bytes([0x30; 16]).expect("epoch");
    let pool = pool(
        epoch,
        vec![SequencedFailureWorker {
            calls: Arc::new(AtomicUsize::new(0)),
        }],
    );
    let service = pool.service();

    let before = service.operational_snapshot().expect("first snapshot");
    thread::sleep(WORKER_RETRY_INTERVAL.saturating_mul(3));
    let after = service.operational_snapshot().expect("second snapshot");
    assert_eq!(after, before);

    service
        .shared
        .ownership_revision
        .store(u64::MAX, Ordering::Release);
    assert!(matches!(
        service.operational_snapshot(),
        Err(LocalExecutorPoolServiceError::ObservationRevisionExhausted)
    ));
    assert!(service.report().is_ok());

    pool.shutdown_and_join().expect("clean shutdown");
}

#[test]
fn promotion_report_records_terminal_preparation_from_real_process_path() {
    let checkpoints = checkpoint_store();
    let (shared, mut work, prepared, _) = promotion_process_fixture(Arc::clone(&checkpoints));
    let mut worker = TerminalPromotionWorker;

    promotion::process_promotion_work(
        &shared,
        &mut worker,
        &mut work,
        ExecutionCancellation::default(),
    );
    drop(prepared);

    let executor = shared.executor.lock().expect("executor report lock");
    let report = shared.report(executor.supervisor());
    assert_eq!(report.promotion_failures(), 1);
    assert_eq!(report.promotion_failure_phases().preparation_terminal(), 1);
    assert_eq!(
        report
            .promotion_failure_phases()
            .publication_terminal_reverted(),
        0
    );
    let failure = report
        .last_promotion_failure()
        .expect("terminal preparation retains its typed failure");
    assert_eq!(failure.phase(), LocalExecutorPromotionPhase::Preparation);
    assert_eq!(failure.detail(), "\"terminal preparation\"");
    assert!(!failure.detail_truncated());
    assert_eq!(
        report.last_promotion_activity().map(|(_, phase)| phase),
        Some(LocalExecutorPromotionPhase::Preparation)
    );
}

#[test]
fn stale_raw_promotion_is_discarded_before_worker_preparation() {
    let checkpoints = checkpoint_store();
    let fixture = crate::prepare_repository_promotion_fixture(&checkpoints);
    let crate::RepositoryPromotionFixture {
        prepared,
        key,
        state,
        daemon_epoch,
        capacity,
        ..
    } = fixture;
    let mut recovery_ledger = MemoryAssignmentLedger::default();
    assert_eq!(
        recovery_ledger
            .compare_exchange_attempt(key, None, Some(state))
            .expect("seed raw promotion recovery"),
        AttemptStateCas::Advanced
    );
    let recovery_supervisor = LocalExecutorSupervisor::new(
        recovery_ledger,
        AllowAllAttemptAdmission,
        daemon_epoch,
        capacity,
    );
    let recovery = recovery_supervisor
        .paused_checkpoint_promotion_recovery(key)
        .expect("load raw promotion recovery")
        .expect("raw promotion recovery");

    let stale_state = AttemptRuntimeState::Canceled {
        execution_basis: state.execution_basis(),
        origin: state.origin(),
        daemon_epoch: state.daemon_epoch(),
        execution: state.execution(),
    };
    let mut ledger = MemoryAssignmentLedger::default();
    assert_eq!(
        ledger
            .compare_exchange_attempt(key, None, Some(stale_state))
            .expect("seed superseding terminal state"),
        AttemptStateCas::Advanced
    );
    let supervisor =
        LocalExecutorSupervisor::new(ledger, AllowAllAttemptAdmission, daemon_epoch, capacity);
    let resources = AttemptResourceLimits::new(1, 64 * 1024 * 1024, 0, 1_000)
        .expect("promotion fixture resource ceiling");
    let executor = LocalExecutorCapabilityService::new(
        supervisor,
        description_with_limits(daemon_epoch, 1, resources),
    )
    .expect("promotion fixture capability");
    let shared = SharedExecutor::new(executor, checkpoints, 1, 1, Vec::new(), None, None);
    let calls = Arc::new(AtomicUsize::new(0));
    let mut worker = CountingTerminalPromotionWorker {
        calls: Arc::clone(&calls),
    };
    let mut work = CheckpointPromotionRestartWork::Paused(recovery);

    promotion::process_promotion_work(
        &shared,
        &mut worker,
        &mut work,
        ExecutionCancellation::default(),
    );
    drop(prepared);

    assert_eq!(calls.load(Ordering::Acquire), 0);
    let executor = shared.executor.lock().expect("executor report lock");
    let report = shared.report(executor.supervisor());
    assert_eq!(report.promotions_discarded(), 1);
    assert_eq!(report.promotion_failures(), 0);
    assert_eq!(report.promotion_failure_phases().preparation_terminal(), 0);
    assert!(report.last_promotion_failure().is_none());
    assert_eq!(
        report.last_promotion_activity().map(|(_, phase)| phase),
        Some(LocalExecutorPromotionPhase::Preflight)
    );
}

#[test]
fn promotion_report_records_terminal_publication_and_raw_reversion() {
    let backend = Arc::new(RejectingPromotionBackend::new());
    let checkpoints = Arc::new(
        ExactCheckpointStore::new(backend.clone(), 64 * 1024 * 1024)
            .expect("promotion checkpoint store"),
    );
    let (shared, mut work, prepared, raw) = promotion_process_fixture(Arc::clone(&checkpoints));
    backend.reject_publication();
    let mut worker = PreparedPromotionWorker {
        prepared: Some(prepared),
    };

    promotion::process_promotion_work(
        &shared,
        &mut worker,
        &mut work,
        ExecutionCancellation::default(),
    );

    let executor = shared.executor.lock().expect("executor report lock");
    let report = shared.report(executor.supervisor());
    assert_eq!(report.promotion_failures(), 1);
    assert_eq!(report.promotions_discarded(), 1);
    assert_eq!(report.promotion_failure_phases().preparation_terminal(), 0);
    assert_eq!(
        report
            .promotion_failure_phases()
            .publication_terminal_reverted(),
        1
    );
    let key = match work {
        CheckpointPromotionRestartWork::Paused(recovery) => recovery.key(),
        CheckpointPromotionRestartWork::Staged(_) => panic!("fixture began as a raw pause"),
    };
    let failure = report
        .last_promotion_failure()
        .expect("terminal publication retains its typed failure");
    assert_eq!(failure.key(), key);
    assert_eq!(failure.phase(), LocalExecutorPromotionPhase::Publication);
    assert!(!failure.detail().is_empty());
    assert_eq!(
        report.last_promotion_activity(),
        Some((key, LocalExecutorPromotionPhase::Publication))
    );
    assert_eq!(
        executor
            .supervisor()
            .paused_checkpoint_promotion_recovery(key)
            .expect("load reverted promotion")
            .expect("raw promotion remains eligible")
            .source(),
        raw
    );
}

#[test]
fn completed_promotion_worker_reclaims_its_live_claim() {
    let checkpoints = Arc::new(
        ExactCheckpointStore::new(Arc::new(TestDurableBackend::new()), 64 * 1024 * 1024)
            .expect("promotion checkpoint store"),
    );
    let (shared, mut work, prepared, _) = promotion_process_fixture(checkpoints);
    assert_eq!(
        promotion::reclaim_inactive_promotion_claims(&shared, &work),
        None,
        "a raw paused execution can still stage its promotion"
    );

    let mut worker = PreparedPromotionWorker {
        prepared: Some(prepared),
    };
    promotion::process_promotion_work(
        &shared,
        &mut worker,
        &mut work,
        ExecutionCancellation::default(),
    );
    let executor = shared.executor.lock().expect("completed promotion ledger");
    let report = shared.report(executor.supervisor());
    assert_eq!(report.promotions_reconciled(), 1);
    drop(executor);

    assert_eq!(
        promotion::reclaim_inactive_promotion_claims(&shared, &work),
        Some(1),
        "completed promotion releases its process-local claim"
    );
    assert_eq!(
        promotion::reclaim_inactive_promotion_claims(&shared, &work),
        Some(0),
        "reclamation is idempotent"
    );
}

#[test]
fn blocking_worker_does_not_block_service_and_shutdown_cancels_it() {
    let epoch = DaemonEpoch::from_bytes([0x32; 16]).expect("epoch");
    let entered = Arc::new(AtomicUsize::new(0));
    let pool = pool(
        epoch,
        vec![BlockingWorker {
            entered: Arc::clone(&entered),
        }],
    );
    let mut service = pool.service();
    let accepted = service
        .submit_attempt(&request(epoch, 0x42))
        .expect("accepted request");
    let SubmitAttemptDisposition::Accepted { .. } = accepted.disposition() else {
        panic!("request should be accepted")
    };
    wait_until(Duration::from_secs(2), || {
        entered.load(Ordering::Acquire) == 1
    });

    let started = Instant::now();
    let second = service
        .submit_attempt(&request(epoch, 0x43))
        .expect("bounded capacity response");
    assert!(matches!(
        second.disposition(),
        SubmitAttemptDisposition::Rejected { .. }
    ));
    assert!(started.elapsed() < Duration::from_millis(250));

    pool.request_shutdown();
    let report = pool.shutdown_and_join().expect("shutdown joins worker");
    assert_eq!(report.active(), 0);
    assert_eq!(report.terminal_stops(), 1);
}

#[test]
fn shutdown_drains_accepted_work_that_never_started() {
    let epoch = DaemonEpoch::from_bytes([0x36; 16]).expect("epoch");
    let entered = Arc::new(AtomicUsize::new(0));
    let supervisor = LocalExecutorSupervisor::new(
        MemoryAssignmentLedger::default(),
        AllowAllAttemptAdmission,
        epoch,
        ExecutorCapacity::new(2, 2, 4096, 8192, 64).expect("two-slot capacity"),
    );
    let capability =
        LocalExecutorCapabilityService::new(supervisor, description_with_slots(epoch, 2))
            .expect("two-slot capability");
    let pool = LocalExecutorWorkerPool::start(
        capability,
        store(),
        checkpoint_store(),
        vec![BlockingWorker {
            entered: Arc::clone(&entered),
        }],
    )
    .expect("one worker with two admitted slots");
    let mut service = pool.service();
    service
        .submit_attempt(&request(epoch, 0x47))
        .expect("first request");
    wait_until(Duration::from_secs(2), || {
        entered.load(Ordering::Acquire) == 1
    });
    assert!(matches!(
        service
            .submit_attempt(&request(epoch, 0x48))
            .expect("second queued request")
            .disposition(),
        SubmitAttemptDisposition::Accepted { .. }
    ));
    let before = service.report().expect("pre-shutdown report");
    assert_eq!(before.active(), 2);
    assert_eq!(before.queued(), 1);

    let report = pool.shutdown_and_join().expect("drained shutdown");
    assert_eq!(report.active(), 0);
    assert_eq!(report.queued(), 0);
    assert_eq!(report.executions(), 1);
    assert_eq!(report.terminal_stops(), 2);
}

#[test]
fn worker_panic_fails_closed_and_releases_exact_reservation() {
    let epoch = DaemonEpoch::from_bytes([0x33; 16]).expect("epoch");
    let pool = pool(epoch, vec![PanickingWorker]);
    let mut service = pool.service();
    service
        .submit_attempt(&request(epoch, 0x44))
        .expect("accepted request");
    wait_until(Duration::from_secs(2), || {
        matches!(
            service.submit_attempt(&request(epoch, 0x45)),
            Err(LocalExecutorPoolServiceError::WorkerPanicked)
        )
    });
    wait_until(Duration::from_secs(2), || {
        pool.service
            .shared
            .executor
            .lock()
            .is_ok_and(|executor| executor.supervisor().active_count() == 0)
    });
    assert!(matches!(
        pool.shutdown_and_join(),
        Err(LocalExecutorPoolShutdownError::WorkerPanicked)
    ));
}

#[test]
fn coupled_service_shutdown_interrupts_listener_and_joins_semantic_worker() {
    let epoch = DaemonEpoch::from_bytes([0x73; 16]).expect("epoch");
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
    let (directory, socket, listener, peer) = managed_executor_endpoint("coupled-shutdown");
    let service = ExecutorLocalService::from_managed_listener(
        listener,
        pool,
        peer,
        ExecutorLoopbackServerConfig::default(),
    )
    .expect("coupled local executor");
    let shutdown = service.shutdown_handle();
    let serving = thread::spawn(move || service.serve());

    let stream = UnixStream::connect(&socket).expect("connect executor client");
    let mut client = LoopbackExecutorService::new(stream).expect("executor client");
    assert!(matches!(
        client
            .submit_attempt(&request(epoch, 0x74))
            .expect("submit blocked execution")
            .disposition(),
        SubmitAttemptDisposition::Accepted { .. }
    ));
    wait_for_delayed_worker(&worker_state, |state| state.entered);

    shutdown.shutdown();
    wait_for_delayed_worker(&worker_state, |state| state.canceled);
    assert!(socket.exists());
    {
        let (state, changed) = worker_state.as_ref();
        let mut state = state.lock().expect("delayed worker state");
        state.release = true;
        changed.notify_all();
    }
    let report = serving
        .join()
        .expect("service thread")
        .expect("clean coupled shutdown");
    assert!(shutdown.is_shutdown());
    assert_eq!(report.listener().accepted_connections(), 1);
    assert_eq!(report.pool().executions(), 1);
    assert_eq!(report.pool().terminal_stops(), 1);
    assert_eq!(report.pool().active(), 0);
    assert!(!socket.exists());
    drop(directory);
}

#[test]
fn dropping_unserved_coupled_owner_retains_endpoint_until_semantic_join() {
    let epoch = DaemonEpoch::from_bytes([0x77; 16]).expect("epoch");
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
    let mut direct = pool.service();
    direct
        .submit_attempt(&request(epoch, 0x78))
        .expect("submit direct execution before binding");
    wait_for_delayed_worker(&worker_state, |state| state.entered);

    let (directory, socket, listener, peer) = managed_executor_endpoint("coupled-drop");
    let service = ExecutorLocalService::from_managed_listener(
        listener,
        pool,
        peer,
        ExecutorLoopbackServerConfig::default(),
    )
    .expect("coupled local executor");
    let dropping = thread::spawn(move || drop(service));

    wait_for_delayed_worker(&worker_state, |state| state.canceled);
    assert!(socket.exists());
    {
        let (state, changed) = worker_state.as_ref();
        let mut state = state.lock().expect("delayed worker state");
        state.release = true;
        changed.notify_all();
    }
    dropping.join().expect("coupled owner drop");
    assert!(!socket.exists());
    drop(directory);
}

#[test]
fn pending_service_cleanup_retains_endpoint_and_reservation_until_worker_exit() {
    for retained in [false, true] {
        let epoch = DaemonEpoch::from_bytes([0x79; 16]).expect("epoch");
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
        let mut direct = pool.service();
        direct
            .submit_attempt(&request(epoch, 0x7a))
            .expect("accepted attempt");
        wait_for_delayed_worker(&worker_state, |state| state.entered);
        let completion = pool.completion_handle();
        if retained {
            // Exercise the notification issued immediately before a worker
            // parks in quarantine without leaving a permanent test thread.
            pool.service.shared.fail_closed();
            pool.service.shared.completion.signal_retained();
        }
        let (directory, socket, listener, peer) = managed_executor_endpoint("pending-cleanup");
        let service = ExecutorLocalService::from_managed_listener(
            listener,
            pool,
            peer,
            ExecutorLoopbackServerConfig::default(),
        )
        .expect("service");
        let shutdown = service.shutdown_handle();
        let serving =
            thread::spawn(move || service.serve_with_shutdown_timeout(Duration::from_millis(25)));
        shutdown.shutdown();
        wait_for_delayed_worker(&worker_state, |state| state.canceled);
        let result = serving.join().expect("service thread");
        assert!(matches!(
            result,
            Err(ExecutorLocalServiceError::Pool(
                LocalExecutorPoolShutdownError::CleanupPending
            ))
        ));
        assert!(!completion.is_finished());
        assert_eq!(direct.report().expect("retained report").active(), 1);
        assert!(socket.exists());
        let endpoint = ExecutorLoopbackEndpointConfig::new(
            &socket,
            rustix::process::geteuid().as_raw(),
            rustix::process::getegid().as_raw(),
            0o600,
        )
        .expect("endpoint");
        assert!(
            endpoint.bind().is_err(),
            "unfinished incarnation still owns endpoint"
        );
        {
            let (state, changed) = worker_state.as_ref();
            state.lock().expect("state").release = true;
            changed.notify_all();
        }
        wait_until(Duration::from_secs(2), || {
            completion.is_finished() && !socket.exists()
        });
        assert_eq!(direct.report().expect("reconciled report").active(), 0);
        drop(endpoint.bind().expect("endpoint reusable after cleanup"));
        drop(directory);
    }
}

#[test]
fn worker_completion_is_not_announced_before_model_drop_finishes() {
    struct DropBlockedWorker(SharedDelayedCancellationState);

    impl LocalAttemptWorker for DropBlockedWorker {
        type Error = ();

        fn execute(&mut self, queued: QueuedAttempt) -> AttemptWorkResult<Self::Error> {
            AttemptWorkResult::new(queued, Err(AttemptWorkerFailure::Canceled(())))
        }
    }

    impl Drop for DropBlockedWorker {
        fn drop(&mut self) {
            let (state, changed) = self.0.as_ref();
            let mut state = state.lock().expect("drop state");
            state.entered = true;
            changed.notify_all();
            while !state.release {
                state = changed.wait(state).expect("drop release");
            }
        }
    }

    let state = Arc::new((
        Mutex::new(DelayedCancellationState::default()),
        Condvar::new(),
    ));
    let epoch = DaemonEpoch::from_bytes([0x7b; 16]).expect("epoch");
    let pool = pool(epoch, vec![DropBlockedWorker(Arc::clone(&state))]);
    let completion = pool.completion_handle();
    pool.request_shutdown();
    wait_for_delayed_worker(&state, |state| state.entered);
    assert!(!completion.is_finished());
    assert!(matches!(
        pool.shutdown_and_join_with_timeout(Duration::ZERO),
        Err(LocalExecutorPoolShutdownError::CleanupPending)
    ));
    {
        let (state, changed) = state.as_ref();
        state.lock().expect("state").release = true;
        changed.notify_all();
    }
    wait_until(Duration::from_secs(2), || completion.is_finished());
}

#[test]
fn terminal_worker_failure_closes_listener_and_precedes_listener_result() {
    let epoch = DaemonEpoch::from_bytes([0x75; 16]).expect("epoch");
    let (release_worker, worker_gate) = mpsc::channel();
    let pool = pool(epoch, vec![AcceptedThenPanickingWorker(worker_gate)]);
    let (directory, socket, listener, peer) = managed_executor_endpoint("coupled-panic");
    let service = ExecutorLocalService::from_managed_listener(
        listener,
        pool,
        peer,
        ExecutorLoopbackServerConfig::default(),
    )
    .expect("coupled local executor");
    let shutdown = service.shutdown_handle();
    let serving = thread::spawn(move || service.serve());

    let stream = UnixStream::connect(&socket).expect("connect executor client");
    let mut client = LoopbackExecutorService::new(stream).expect("executor client");
    assert!(matches!(
        client
            .submit_attempt(&request(epoch, 0x76))
            .expect("accept panicking execution")
            .disposition(),
        SubmitAttemptDisposition::Accepted { .. }
    ));
    release_worker.send(()).expect("release accepted worker");
    wait_until(Duration::from_secs(2), || shutdown.is_shutdown());

    assert!(matches!(
        serving.join().expect("service thread"),
        Err(ExecutorLocalServiceError::Pool(
            LocalExecutorPoolShutdownError::WorkerPanicked
        ))
    ));
    assert!(!socket.exists());
    drop(directory);
}

#[test]
fn worker_count_is_bounded_by_static_and_supervisor_capacity() {
    let epoch = DaemonEpoch::from_bytes([0x34; 16]).expect("epoch");
    let store = store();
    assert!(matches!(
        LocalExecutorWorkerPool::<MemoryAssignmentLedger, AllowAllAttemptAdmission>::start::<
            SequencedFailureWorker,
        >(
            capability(epoch),
            store.clone(),
            checkpoint_store(),
            Vec::new(),
        ),
        Err(LocalExecutorPoolConfigError::ZeroWorkers)
    ));
    let workers = (0..2)
        .map(|_| SequencedFailureWorker {
            calls: Arc::new(AtomicUsize::new(0)),
        })
        .collect();
    assert!(matches!(
        LocalExecutorWorkerPool::start(capability(epoch), store, checkpoint_store(), workers),
        Err(LocalExecutorPoolConfigError::WorkerCountExceedsSlots)
    ));
}
