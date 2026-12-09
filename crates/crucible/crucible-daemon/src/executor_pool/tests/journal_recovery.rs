//! Prepared-result journal recovery, validation, and terminal failure tests.

use super::*;

#[test]
fn complete_prepared_journal_recovers_without_rerunning_guest_work() {
    for prepublish_trace_leaf in [false, true] {
        recover_complete_prepared_journal(prepublish_trace_leaf, false, false);
    }
}

#[test]
fn transient_recovery_input_unavailability_retries_without_guest_work() {
    recover_complete_prepared_journal(false, true, false);
}

#[test]
fn hidden_journal_recovery_commits_only_the_ledger_authorized_publication() {
    recover_complete_prepared_journal(false, false, true);
}

fn recover_complete_prepared_journal(
    prepublish_trace_leaf: bool,
    transient_recovery_input: bool,
    seed_hidden_journal: bool,
) {
    let blobs = Arc::new(TransientExecutorReadBackend::new(
        "prepared-recovery",
        64 * 1024 * 1024,
    ));
    let refs = Arc::new(MemoryRefBackend::new());
    let repository = Arc::new(CampaignRepository::new(blobs.clone(), refs));
    let (lineage, _, _, admitted, candidate) =
        campaign_attempt_fixture(&repository, "prepared-recovery");
    let scenario = minimal_campaign_scenario();
    let publication = evaluate_crucible_measurement_publication(
        candidate.child().scenario(),
        candidate.child().configuration(),
        scenario.measurements(),
        Vec::new(),
        MeasurementTerminalState {
            scenario_ready_at: None,
            at: VirtualTime { ticks: 0 },
            node_icounts: BTreeMap::new(),
            scheduler_quiescent: true,
        },
        crate::MAX_CRUCIBLE_MEASUREMENT_REPLAY_EVIDENCE_BYTES,
    )
    .expect("measurement publication");
    let (evidence, _, measurements) = publication.into_parts();
    let observation = candidate.observation();
    let observation = Observation::new(
        observation.attempt(),
        Observation::outcome(
            observation.child(),
            observation.child_content(),
            observation.path(),
            observation.stop().clone(),
            measurements.id().expect("measurement ID"),
            observation.properties(),
            observation.coverage(),
        ),
        observation.discovered_choices().clone(),
    )
    .expect("observation with raw measurement evidence");
    let candidate = ObservationCandidate::new(
        candidate.child().clone(),
        measurements,
        candidate.properties().clone(),
        candidate.coverage().clone(),
        candidate.discovered_choices().to_vec(),
        observation,
    )
    .expect("candidate with raw measurement evidence");
    let prepared = PreparedSemanticAttemptResult::new(candidate, vec![evidence.clone()], None)
        .expect("prepared semantic result");
    let expected_observation = prepared
        .observation()
        .observation()
        .id()
        .expect("observation ID");

    let epoch = DaemonEpoch::from_bytes([0x82; 16]).expect("daemon epoch");
    let request = SubmitAttemptRequest::new(
        AssignmentId::from_bytes([0x83; 16]).expect("assignment"),
        epoch,
        lineage.id().expect("lineage ID"),
        admitted.attempt,
        AttemptResourceLimits::new(1, 1024, 2048, 32).expect("resources"),
        ExecutionRetentionIntent::Discard,
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    )
    .expect("submit request");
    let key = AttemptExecutionKey::for_request(&request);
    let producer_execution = ExecutionId::from_bytes([0x84; 16]).expect("producer execution");
    let ledger_root = TempDir::new().expect("assignment ledger");
    let mut ledger = DirectoryAssignmentLedger::open(ledger_root.path()).expect("open ledger");
    assert_eq!(
        ledger
            .compare_exchange_attempt(
                key,
                None,
                Some(AttemptRuntimeState::Publishing {
                    execution_basis: request.execution_basis_digest(),
                    origin: AttemptExecutionOrigin::Initial,
                    daemon_epoch: DaemonEpoch::from_bytes([0x80; 16]).expect("producer epoch"),
                    execution: producer_execution,
                    observation: expected_observation,
                    finding_candidate: None,
                }),
            )
            .expect("stage producer publication"),
        AttemptStateCas::Advanced
    );
    drop(ledger);
    let journals = TempDir::new().expect("prepared-result journals");
    let journal_namespace = crate::PreparedResultJournalNamespace::open(journals.path())
        .expect("open prepared-result journal namespace");
    let (journal, _) = if seed_hidden_journal {
        crate::DirectoryPreparedResultJournal::prepare_staged(
            &journal_namespace,
            key,
            producer_execution,
            crate::MAX_PREPARED_SEMANTIC_RESULT_BYTES,
            prepared,
        )
        .expect("seed hidden prepared result")
    } else {
        crate::DirectoryPreparedResultJournal::create(
            &journal_namespace,
            key,
            producer_execution,
            crate::MAX_PREPARED_SEMANTIC_RESULT_BYTES,
            prepared,
        )
        .expect("seed complete prepared result")
    };
    let journal_root = journal.root().to_path_buf();
    drop(journal);

    let store = CampaignExecutorStore::new(Arc::clone(&repository));
    let evidence_id = evidence.id().expect("evidence ID");
    if prepublish_trace_leaf {
        store
            .publish_executor_trace_leaf(
                evidence_id,
                crate::CRUCIBLE_MEASUREMENT_REPLAY_EVIDENCE_SCHEMA_V2,
                &evidence.canonical_bytes().expect("evidence bytes"),
            )
            .expect("prepublish trace leaf");
    }
    let observer: Arc<dyn PausedCheckpointObserver> =
        Arc::new(RecordingPausedCheckpointObserver::default());
    let profile = ExecutorCompatibilityProfile::from_lineage(&lineage);
    let supervisor = LocalExecutorSupervisor::new(
        DirectoryAssignmentLedger::open(ledger_root.path()).expect("reopen ledger"),
        RepositoryAttemptAdmission::new(Arc::clone(&repository), profile.clone()),
        epoch,
        capacity(),
    );
    let capabilities = ExecutorCapabilitySet::new(
        profile,
        "x86_64",
        BTreeSet::from([String::from("deterministic-tcg-v1")]),
        BTreeSet::from([ExecutorMaterializationCapability::ThinReplay]),
        1,
        AttemptResourceLimits::new(2, 4096, 8192, 64).expect("resource ceiling"),
        BTreeSet::from([CampaignHash::derive(
            "crucible.test.prepared-recovery-namespace.v1",
            b"local",
        )]),
    )
    .expect("capabilities");
    let description = ExecutorDescription::new(epoch, capabilities).expect("description");
    let capability =
        LocalExecutorCapabilityService::new(supervisor, description).expect("capability service");
    let pool = LocalExecutorWorkerPool::start_with_checkpoint_observer(
        capability,
        store,
        checkpoint_store(),
        vec![PanickingWorker],
        observer,
        Some(PreparedResultJournalConfig::new(
            journal_namespace,
            crate::MAX_PREPARED_SEMANTIC_RESULT_BYTES,
        )),
    )
    .expect("prepared-result recovery pool");
    let mut service = pool.service();
    if transient_recovery_input {
        blobs.fail_next_executor_read();
    }
    let accepted = service.submit_attempt(&request).expect("submit recovery");
    let SubmitAttemptDisposition::Accepted { execution } = accepted.disposition() else {
        panic!("recovery should receive a fresh supervisor execution")
    };
    assert_ne!(execution, producer_execution);
    let status_request = GetAttemptExecutionRequest::new(&request, execution).expect("status");
    wait_until(Duration::from_secs(2), || {
        let completed = service
            .get_attempt_execution(&status_request)
            .is_ok_and(|status| {
                matches!(
                    status.disposition(),
                    GetAttemptExecutionDisposition::Completed { observation }
                        if observation == expected_observation
                )
            });
        completed
            && service
                .report()
                .is_ok_and(|report| report.reconciled() == 1)
    });
    assert!(blobs.contains(evidence_id).expect("trace leaf presence"));
    assert!(!journal_root.exists());

    let report = service.report().expect("recovery report");
    assert_eq!(report.executions(), 0);
    assert_eq!(report.reconciled(), 1);
    assert_eq!(
        blobs.injected_failures.load(Ordering::Acquire),
        usize::from(transient_recovery_input)
    );
    if transient_recovery_input {
        assert!(report.publication_retries() >= 1);
    }
    pool.request_shutdown();
    assert_eq!(pool.shutdown_and_join().expect("clean shutdown"), report);
}

#[test]
fn stable_completed_journal_requires_matching_authenticated_roots_before_cleanup() {
    let repository = Arc::new(CampaignRepository::new(
        Arc::new(MemoryBlobBackend::new(
            "completed-prepared-cleanup",
            64 * 1024 * 1024,
        )),
        Arc::new(MemoryRefBackend::new()),
    ));
    let (lineage, _, _, admitted, candidate) =
        campaign_attempt_fixture(&repository, "completed-prepared-cleanup");
    let exact_observation = candidate.observation().id().expect("exact observation ID");
    let prepared = PreparedSemanticAttemptResult::new(candidate.clone(), Vec::new(), None)
        .expect("prepared result");
    let key = AttemptExecutionKey::new(lineage.id().expect("lineage ID"), admitted.attempt);
    let execution = ExecutionId::from_bytes([0xa1; 16]).expect("execution");
    let journals = TempDir::new().expect("prepared journals");
    let journal_namespace = crate::PreparedResultJournalNamespace::open(journals.path())
        .expect("open prepared-result journal namespace");
    let (journal, _) = crate::DirectoryPreparedResultJournal::create(
        &journal_namespace,
        key,
        execution,
        crate::MAX_PREPARED_SEMANTIC_RESULT_BYTES,
        prepared,
    )
    .expect("seed prepared journal");
    let journal_root = journal.root().to_path_buf();
    drop(journal);

    let wrong_content = ContentId::for_bytes(
        ObjectKind::Observation,
        crucible_campaign::CampaignRecordKind::Observation.schema_version(),
        b"wrong completion",
    );
    let wrong_observation =
        ObservationId::parse(&format!("crucible.campaign.observation@{wrong_content}"))
            .expect("wrong observation ID");
    let completed = |observation| AttemptRuntimeState::Completed {
        execution_basis: CampaignHash::derive("test", b"completed-cleanup-basis"),
        origin: AttemptExecutionOrigin::Initial,
        daemon_epoch: DaemonEpoch::from_bytes([0xa2; 16]).expect("daemon epoch"),
        execution,
        observation,
        finding_candidate: CompletedFindingCandidate::pending(None),
    };
    let mut ledger = MemoryAssignmentLedger::default();
    let mismatched = completed(wrong_observation);
    assert_eq!(
        ledger
            .compare_exchange_attempt(key, None, Some(mismatched))
            .expect("seed completed ledger state"),
        AttemptStateCas::Advanced
    );
    let profile = ExecutorCompatibilityProfile::from_lineage(&lineage);
    let validator = RepositoryAttemptAdmission::new(Arc::clone(&repository), profile);
    let config = PreparedResultJournalConfig::new(
        journal_namespace,
        crate::MAX_PREPARED_SEMANTIC_RESULT_BYTES,
    );
    let gc_exclusion = repository
        .acquire_gc_exclusion_guard()
        .expect("exclude repository GC");

    assert!(matches!(
        reconcile_stable_prepared_result_journals(&ledger, &validator, &config, &gc_exclusion,),
        Err(LocalExecutorPoolConfigError::PreparedResultCompletionMismatch)
    ));
    assert!(journal_root.exists());

    let exact = completed(exact_observation);
    assert_eq!(
        ledger
            .compare_exchange_attempt(key, Some(mismatched), Some(exact))
            .expect("repair completed ledger ID"),
        AttemptStateCas::Advanced
    );
    assert!(matches!(
        reconcile_stable_prepared_result_journals(&ledger, &validator, &config, &gc_exclusion,),
        Err(
            LocalExecutorPoolConfigError::PreparedResultCompletionValidation {
                reason: CompletionValidationFailure::UnavailableInput,
            }
        )
    ));
    assert!(journal_root.exists());

    CampaignExecutorStore::new(Arc::clone(&repository))
        .publish_observation_candidate(&candidate)
        .expect("publish exact completed closure");
    reconcile_stable_prepared_result_journals(&ledger, &validator, &config, &gc_exclusion)
        .expect("clean authenticated completed journal");
    assert!(!journal_root.exists());
}

#[test]
fn incomplete_prepared_journal_fails_closed_without_guest_execution() {
    let repository = Arc::new(CampaignRepository::new(
        Arc::new(MemoryBlobBackend::new(
            "incomplete-prepared-recovery",
            64 * 1024 * 1024,
        )),
        Arc::new(MemoryRefBackend::new()),
    ));
    let (lineage, _, _, admitted, candidate) =
        campaign_attempt_fixture(&repository, "incomplete-prepared-recovery");
    let prepared =
        PreparedSemanticAttemptResult::new(candidate, Vec::new(), None).expect("prepared result");
    let epoch = DaemonEpoch::from_bytes([0x85; 16]).expect("daemon epoch");
    let request = SubmitAttemptRequest::new(
        AssignmentId::from_bytes([0x86; 16]).expect("assignment"),
        epoch,
        lineage.id().expect("lineage ID"),
        admitted.attempt,
        AttemptResourceLimits::new(1, 1024, 2048, 32).expect("resources"),
        ExecutionRetentionIntent::Discard,
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    )
    .expect("submit request");
    let journals = TempDir::new().expect("prepared-result journals");
    let journal_namespace = crate::PreparedResultJournalNamespace::open(journals.path())
        .expect("open prepared-result journal namespace");
    let (journal, _) = crate::DirectoryPreparedResultJournal::create(
        &journal_namespace,
        AttemptExecutionKey::for_request(&request),
        ExecutionId::from_bytes([0x87; 16]).expect("producer execution"),
        crate::MAX_PREPARED_SEMANTIC_RESULT_BYTES,
        prepared,
    )
    .expect("seed complete prepared result");
    let journal_root = journal.root().to_path_buf();
    drop(journal);
    let staged_root = journals.path().join(format!(
        ".staged-{}",
        journal_root
            .file_name()
            .and_then(|name| name.to_str())
            .expect("journal directory name")
    ));
    std::fs::rename(&journal_root, &staged_root).expect("interrupt journal publication");
    std::fs::remove_file(staged_root.join("state-v2")).expect("leave partial staged journal");

    let observer: Arc<dyn PausedCheckpointObserver> =
        Arc::new(RecordingPausedCheckpointObserver::default());
    let pool = LocalExecutorWorkerPool::start_with_checkpoint_observer(
        capability(epoch),
        CampaignExecutorStore::new(repository),
        checkpoint_store(),
        vec![PanickingWorker],
        observer,
        Some(PreparedResultJournalConfig::new(
            journal_namespace,
            crate::MAX_PREPARED_SEMANTIC_RESULT_BYTES,
        )),
    )
    .expect("prepared-result recovery pool");
    let mut service = pool.service();
    let accepted = service.submit_attempt(&request).expect("submit recovery");
    let SubmitAttemptDisposition::Accepted { execution } = accepted.disposition() else {
        panic!("recovery should receive a fresh supervisor execution")
    };
    let status_request = GetAttemptExecutionRequest::new(&request, execution).expect("status");
    wait_until(Duration::from_secs(2), || {
        service
            .get_attempt_execution(&status_request)
            .is_ok_and(|status| {
                status.disposition() == GetAttemptExecutionDisposition::TerminalFailure
            })
    });
    assert!(staged_root.exists());

    let report = service.report().expect("recovery report");
    assert_eq!(report.executions(), 0);
    assert_eq!(report.terminal_stops(), 1);
    assert_eq!(report.worker_panics(), 0);
    pool.request_shutdown();
    assert_eq!(pool.shutdown_and_join().expect("clean shutdown"), report);
}

#[test]
fn stable_journal_creation_failure_is_terminal_not_canceled() {
    let repository = Arc::new(CampaignRepository::new(
        Arc::new(MemoryBlobBackend::new(
            "stable-prepared-journal-failure",
            64 * 1024 * 1024,
        )),
        Arc::new(MemoryRefBackend::new()),
    ));
    let (lineage, _, _, admitted, candidate) =
        campaign_attempt_fixture(&repository, "stable-prepared-journal-failure");
    let epoch = DaemonEpoch::from_bytes([0xa3; 16]).expect("daemon epoch");
    let request = SubmitAttemptRequest::new(
        AssignmentId::from_bytes([0xa4; 16]).expect("assignment"),
        epoch,
        lineage.id().expect("lineage ID"),
        admitted.attempt,
        AttemptResourceLimits::new(1, 1024, 2048, 32).expect("resources"),
        ExecutionRetentionIntent::Discard,
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    )
    .expect("submit request");
    let profile = ExecutorCompatibilityProfile::from_lineage(&lineage);
    let supervisor = LocalExecutorSupervisor::new(
        MemoryAssignmentLedger::default(),
        RepositoryAttemptAdmission::new(Arc::clone(&repository), profile.clone()),
        epoch,
        capacity(),
    );
    let capabilities = ExecutorCapabilitySet::new(
        profile,
        "x86_64",
        BTreeSet::from([String::from("deterministic-tcg-v1")]),
        BTreeSet::from([ExecutorMaterializationCapability::ThinReplay]),
        1,
        AttemptResourceLimits::new(2, 4096, 8192, 64).expect("resource ceiling"),
        BTreeSet::from([CampaignHash::derive(
            "crucible.test.stable-journal-failure-namespace.v1",
            b"local",
        )]),
    )
    .expect("capabilities");
    let description = ExecutorDescription::new(epoch, capabilities).expect("description");
    let capability =
        LocalExecutorCapabilityService::new(supervisor, description).expect("capability service");
    let store = CampaignExecutorStore::new(Arc::clone(&repository));
    let calls = Arc::new(AtomicUsize::new(0));
    let reconciliations = Arc::new(Mutex::new(Vec::new()));
    let observer: Arc<dyn PausedCheckpointObserver> =
        Arc::new(RecordingPausedCheckpointObserver::default());
    let journals = TempDir::new().expect("prepared journals");
    let journal_namespace = crate::PreparedResultJournalNamespace::open(journals.path())
        .expect("open prepared-result journal namespace");
    let pool = LocalExecutorWorkerPool::start_with_checkpoint_observer(
        capability,
        store.clone(),
        checkpoint_store(),
        vec![RepositoryAttemptWorker::new(
            store,
            CandidateModel {
                candidate,
                calls: Arc::clone(&calls),
                runtime_bases: Arc::new(Mutex::new(Vec::new())),
                reconciliations: Arc::clone(&reconciliations),
            },
        )],
        observer,
        Some(PreparedResultJournalConfig::new(journal_namespace, 1)),
    )
    .expect("prepared-result pool");
    let mut service = pool.service();
    let accepted = service.submit_attempt(&request).expect("submit attempt");
    let SubmitAttemptDisposition::Accepted { execution } = accepted.disposition() else {
        panic!("attempt should be accepted")
    };
    let status_request = GetAttemptExecutionRequest::new(&request, execution).expect("status");
    wait_until(Duration::from_secs(2), || {
        service
            .get_attempt_execution(&status_request)
            .is_ok_and(|status| {
                status.disposition() == GetAttemptExecutionDisposition::TerminalFailure
            })
    });
    wait_until(Duration::from_secs(2), || {
        reconciliations
            .lock()
            .is_ok_and(|reconciliations| reconciliations.len() == 2)
    });

    assert_eq!(calls.load(Ordering::Acquire), 1);
    assert_eq!(
        reconciliations.lock().expect("reconciliations").as_slice(),
        [
            AttemptExecutionDisposition::Failed,
            AttemptExecutionDisposition::Failed,
        ]
    );
    let report = service.report().expect("pool report");
    assert_eq!(report.executions(), 1);
    assert_eq!(report.terminal_stops(), 1);
    pool.request_shutdown();
    assert_eq!(pool.shutdown_and_join().expect("clean shutdown"), report);
}

#[test]
fn non_retryable_publish_staged_failure_is_terminal_not_canceled() {
    let backend = Arc::new(RejectingPromotionBackend::new());
    let repository = Arc::new(CampaignRepository::new(
        Arc::clone(&backend) as Arc<dyn ImmutableBlobBackend>,
        Arc::new(MemoryRefBackend::new()),
    ));
    let (lineage, _, _, admitted, candidate) =
        campaign_attempt_fixture(&repository, "non-retryable-publish-staged");
    let epoch = DaemonEpoch::from_bytes([0xa5; 16]).expect("daemon epoch");
    let request = SubmitAttemptRequest::new(
        AssignmentId::from_bytes([0xa6; 16]).expect("assignment"),
        epoch,
        lineage.id().expect("lineage ID"),
        admitted.attempt,
        AttemptResourceLimits::new(1, 1024, 2048, 32).expect("resources"),
        ExecutionRetentionIntent::Discard,
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    )
    .expect("submit request");
    let profile = ExecutorCompatibilityProfile::from_lineage(&lineage);
    let supervisor = LocalExecutorSupervisor::new(
        MemoryAssignmentLedger::default(),
        RepositoryAttemptAdmission::new(Arc::clone(&repository), profile.clone()),
        epoch,
        capacity(),
    );
    let capabilities = ExecutorCapabilitySet::new(
        profile,
        "x86_64",
        BTreeSet::from([String::from("deterministic-tcg-v1")]),
        BTreeSet::from([ExecutorMaterializationCapability::ThinReplay]),
        1,
        AttemptResourceLimits::new(2, 4096, 8192, 64).expect("resource ceiling"),
        BTreeSet::from([CampaignHash::derive(
            "crucible.test.non-retryable-publish-staged.v1",
            b"local",
        )]),
    )
    .expect("capabilities");
    let description = ExecutorDescription::new(epoch, capabilities).expect("description");
    let capability =
        LocalExecutorCapabilityService::new(supervisor, description).expect("capability service");
    let store = CampaignExecutorStore::new(Arc::clone(&repository));
    let calls = Arc::new(AtomicUsize::new(0));
    let reconciliations = Arc::new(Mutex::new(Vec::new()));
    let observer: Arc<dyn PausedCheckpointObserver> =
        Arc::new(RecordingPausedCheckpointObserver::default());

    // Reject immutable blob writes during publish_staged with StoreError::Unauthorized
    // (non-retryable) after the campaign fixture has been populated.
    backend.reject_publication();

    let pool = LocalExecutorWorkerPool::start_with_checkpoint_observer(
        capability,
        store.clone(),
        checkpoint_store(),
        vec![RepositoryAttemptWorker::new(
            store,
            CandidateModel {
                candidate,
                calls: Arc::clone(&calls),
                runtime_bases: Arc::new(Mutex::new(Vec::new())),
                reconciliations: Arc::clone(&reconciliations),
            },
        )],
        observer,
        None,
    )
    .expect("non-retryable publication pool");
    let mut service = pool.service();
    let accepted = service.submit_attempt(&request).expect("submit attempt");
    let SubmitAttemptDisposition::Accepted { execution } = accepted.disposition() else {
        panic!("attempt should be accepted")
    };
    let status_request = GetAttemptExecutionRequest::new(&request, execution).expect("status");
    wait_until(Duration::from_secs(2), || {
        service
            .get_attempt_execution(&status_request)
            .is_ok_and(|status| {
                status.disposition() == GetAttemptExecutionDisposition::TerminalFailure
            })
    });
    wait_until(Duration::from_secs(2), || {
        reconciliations
            .lock()
            .is_ok_and(|reconciliations| reconciliations.len() == 2)
    });

    assert_eq!(calls.load(Ordering::Acquire), 1);
    assert_eq!(
        reconciliations.lock().expect("reconciliations").as_slice(),
        [
            AttemptExecutionDisposition::Failed,
            AttemptExecutionDisposition::Failed,
        ]
    );
    let report = service.report().expect("pool report");
    assert_eq!(report.executions(), 1);
    assert_eq!(report.terminal_stops(), 1);
    pool.request_shutdown();
    assert_eq!(pool.shutdown_and_join().expect("clean shutdown"), report);
}
