//! Pending-finding retention, incorporation release, and lock-ordering tests.

use super::*;

#[test]
fn pending_finding_candidate_closure_survives_gc_and_ledger_restart() {
    let blobs = Arc::new(MemoryBlobBackend::new(
        "pending-finding-gc",
        8 * 1024 * 1024,
    ));
    let fixture_repository =
        CampaignRepository::new(blobs.clone(), Arc::new(MemoryRefBackend::new()));
    let (lineage, attempt, observation, candidate) =
        publish_pending_finding_fixture(&fixture_repository);

    // The executor ledger is the only root owner in this flight. Campaign
    // construction records not referenced by the handoff remain collectible.
    let refs = Arc::new(MemoryRefBackend::new());
    let repository = CampaignRepository::new(blobs.clone(), refs.clone());
    let expected_closure = repository
        .authenticated_closure_ids([candidate.content_id(), observation.content_id()])
        .expect("authenticate pending finding closure");

    let orphan_bytes = b"unreachable pending-finding neighbor".to_vec();
    let orphan = ContentId::for_bytes(ObjectKind::Trace, 1, &orphan_bytes);
    blobs
        .put_if_absent(orphan, &BlobHandle::from_bytes(orphan_bytes))
        .expect("store orphan");

    let ledger_root = tempfile::tempdir().expect("assignment ledger directory");
    let request = pending_finding_request(lineage, attempt);
    let key = AttemptExecutionKey::new(request.lineage(), request.attempt());
    let completed = AttemptRuntimeState::Completed {
        execution_basis: request.execution_basis_digest(),
        origin: AttemptExecutionOrigin::Initial,
        daemon_epoch: request.daemon_epoch(),
        execution: ExecutionId::from_bytes([0x64; 16]).expect("execution"),
        observation,
        finding_candidate: CompletedFindingCandidate::Pending(candidate),
    };
    {
        let mut ledger =
            DirectoryAssignmentLedger::open(ledger_root.path()).expect("open assignment ledger");
        assert_eq!(
            ledger
                .compare_exchange_attempt(key, None, Some(completed))
                .expect("retain pending finding"),
            AttemptStateCas::Advanced
        );
    }

    let mut ledger =
        DirectoryAssignmentLedger::open(ledger_root.path()).expect("reopen assignment ledger");
    assert_eq!(
        ledger.load_attempt(key).expect("reload pending finding"),
        Some(completed)
    );
    let graph = hash("crucible.test.pending-finding-gc-graph.v1", 0x75);
    let physical = CampaignGcRawPhysicalStore::new("pending-finding-gc", blobs.as_ref())
        .expect("physical store");
    let prepared = plan_single_host_campaign_gc(
        &repository,
        refs.as_ref(),
        &mut ledger,
        None,
        None,
        graph,
        &[physical],
    )
    .expect("plan pending finding GC");
    let retained = prepared.roots().iter().collect::<BTreeSet<_>>();
    assert_eq!(
        retained,
        BTreeSet::from([observation.content_id(), candidate.content_id()])
    );
    assert_eq!(
        prepared.reachable_objects(),
        u64::try_from(expected_closure.len()).expect("pending finding closure count")
    );
    assert!(
        prepared
            .candidates()
            .iter()
            .any(|candidate| candidate.id() == orphan)
    );

    let journal_root = tempfile::tempdir().expect("GC journal directory");
    let (mut journal, _) =
        DirectoryCampaignGcJournal::create(journal_root.path().join("journal"), &prepared)
            .expect("create pending finding GC journal");
    let report = apply_single_host_campaign_gc(
        &mut journal,
        CampaignGcApplySources::new(&repository, refs.as_ref(), &mut ledger, None, None),
        graph,
        &[physical],
    )
    .expect("apply pending finding GC");
    assert_eq!(report.status(), CampaignGcApplyStatus::Applied);
    assert!(!blobs.contains(orphan).expect("orphan deleted"));
    for object in &expected_closure {
        assert!(
            blobs
                .contains(*object)
                .expect("pending finding object retained")
        );
    }

    drop(ledger);
    let mut restarted_ledger = DirectoryAssignmentLedger::open(ledger_root.path())
        .expect("restart assignment ledger after GC");
    let restarted_repository = CampaignRepository::new(blobs.clone(), refs.clone());
    restarted_repository
        .load_finding_candidate_bundle(candidate)
        .expect("load retained finding candidate after restart");
    let restarted = plan_single_host_campaign_gc(
        &restarted_repository,
        refs.as_ref(),
        &mut restarted_ledger,
        None,
        None,
        graph,
        &[physical],
    )
    .expect("plan after pending finding restart");
    assert_eq!(
        restarted.reachable_objects(),
        u64::try_from(expected_closure.len()).expect("restarted pending finding closure count")
    );
    assert!(restarted.candidates().is_empty());
}

#[test]
fn incorporated_finding_releases_exact_candidate_root_across_restart() {
    const CAMPAIGN: &str = "pending-finding-gc-fixture";

    let storage = tempfile::tempdir().expect("durable handoff storage");
    let blob_root = storage.path().join("blobs");
    let ref_root = storage.path().join("refs");
    let ledger_root = storage.path().join("ledger");
    let campaign = CampaignName::new(CAMPAIGN).expect("campaign name");
    let (key, execution, observation, candidate, expected_snapshot, completed, publication) = {
        let blobs = Arc::new(DirectoryBlobBackend::new(
            "incorporated-finding-gc",
            &blob_root,
        ));
        let refs = Arc::new(DirectoryRefBackend::new(&ref_root));
        let repository = CampaignRepository::new(blobs, refs);
        let (lineage, attempt, observation, candidate) =
            publish_pending_finding_fixture(&repository);
        let expected_snapshot = repository
            .head(CAMPAIGN)
            .expect("observation-owning head")
            .snapshot_id();
        let request = pending_finding_request(lineage, attempt);
        let key = AttemptExecutionKey::new(lineage, attempt);
        let execution = ExecutionId::from_bytes([0x65; 16]).expect("execution");
        let completed = AttemptRuntimeState::Completed {
            execution_basis: request.execution_basis_digest(),
            origin: AttemptExecutionOrigin::Initial,
            daemon_epoch: request.daemon_epoch(),
            execution,
            observation,
            finding_candidate: CompletedFindingCandidate::Pending(candidate),
        };
        let mut ledger =
            DirectoryAssignmentLedger::open(&ledger_root).expect("open assignment ledger");
        assert_eq!(
            ledger
                .compare_exchange_attempt(key, None, Some(completed))
                .expect("retain pending candidate"),
            AttemptStateCas::Advanced
        );

        let publication = repository
            .incorporate_finding_candidate_bundle(CAMPAIGN, expected_snapshot, candidate)
            .expect("incorporate candidate before simulated crash");

        (
            key,
            execution,
            observation,
            candidate,
            expected_snapshot,
            completed,
            publication,
        )
    };

    let blobs = Arc::new(DirectoryBlobBackend::new(
        "incorporated-finding-gc",
        &blob_root,
    ));
    let refs = Arc::new(DirectoryRefBackend::new(&ref_root));
    let repository = CampaignRepository::new(blobs.clone(), refs.clone());
    let mut restarted =
        DirectoryAssignmentLedger::open(&ledger_root).expect("restart before acknowledgement");
    assert_eq!(
        restarted
            .load_attempt(key)
            .expect("candidate remains after crash"),
        Some(completed)
    );
    let released = acknowledge_incorporated_finding_candidate(
        &repository,
        &mut restarted,
        &campaign,
        key,
        execution,
        observation,
        publication.finding,
        candidate,
    )
    .expect("reauthenticate and release after restart");
    let FindingCandidateRetentionOutcome::Released(acknowledgement) = released else {
        panic!("expected exact candidate release");
    };
    assert_eq!(acknowledgement.bundle(), candidate);
    assert_eq!(acknowledgement.finding(), publication.finding);
    assert_eq!(acknowledgement.snapshot(), publication.new_snapshot);
    assert!(matches!(
        restarted
            .load_attempt(key)
            .expect("load released completion"),
        Some(AttemptRuntimeState::Completed {
            finding_candidate: CompletedFindingCandidate::Acknowledged(retained_candidate),
            ..
        }) if retained_candidate == candidate
    ));
    let wrong_candidate_content = ContentId::for_bytes(
        ObjectKind::Finding,
        CampaignRecordKind::FindingCandidateBundle.schema_version(),
        b"wrong acknowledged candidate",
    );
    let wrong_candidate = FindingCandidateBundleId::parse(&format!(
        "crucible.campaign.finding-candidate-bundle@{wrong_candidate_content}"
    ))
    .expect("wrong candidate identity");
    assert_eq!(
        acknowledge_incorporated_finding_candidate(
            &repository,
            &mut restarted,
            &campaign,
            key,
            execution,
            observation,
            publication.finding,
            wrong_candidate,
        )
        .expect("wrong candidate is a stable non-current result"),
        FindingCandidateRetentionOutcome::NotCurrent
    );

    drop(restarted);
    drop(repository);
    drop(refs);
    drop(blobs);

    let blobs = Arc::new(DirectoryBlobBackend::new(
        "incorporated-finding-gc",
        &blob_root,
    ));
    let refs = Arc::new(DirectoryRefBackend::new(&ref_root));
    let repository = CampaignRepository::new(blobs.clone(), refs.clone());
    let mut replayed_ledger =
        DirectoryAssignmentLedger::open(&ledger_root).expect("restart after release");
    let replayed = incorporate_and_acknowledge_finding_candidate(
        &repository,
        &mut replayed_ledger,
        &campaign,
        expected_snapshot,
        key,
        execution,
        observation,
        candidate,
    )
    .expect("replay incorporated and acknowledged candidate");
    assert!(replayed.publication().replayed);
    assert!(matches!(
        replayed.acknowledgement(),
        FindingCandidateRetentionOutcome::AlreadyReleased(_)
    ));

    let expected_candidate_closure = repository
        .authenticated_closure_ids([candidate.content_id()])
        .expect("authenticate candidate closure");
    let orphan_bytes = b"unreachable incorporated-finding neighbor".to_vec();
    let orphan = ContentId::for_bytes(ObjectKind::Trace, 1, &orphan_bytes);
    blobs
        .put_if_absent(orphan, &BlobHandle::from_bytes(orphan_bytes))
        .expect("store orphan");
    let graph = hash("crucible.test.incorporated-finding-gc-graph.v1", 0x76);
    let physical = CampaignGcRawPhysicalStore::new("incorporated-finding-gc", blobs.as_ref())
        .expect("physical store");
    let prepared = plan_single_host_campaign_gc(
        &repository,
        refs.as_ref(),
        &mut replayed_ledger,
        None,
        None,
        graph,
        &[physical],
    )
    .expect("plan after candidate acknowledgement");
    assert!(
        !prepared
            .roots()
            .iter()
            .any(|root| root == candidate.content_id())
    );
    let journal_root = tempfile::tempdir().expect("GC journal directory");
    let (mut journal, _) =
        DirectoryCampaignGcJournal::create(journal_root.path().join("journal"), &prepared)
            .expect("create post-acknowledgement GC journal");
    apply_single_host_campaign_gc(
        &mut journal,
        CampaignGcApplySources::new(&repository, refs.as_ref(), &mut replayed_ledger, None, None),
        graph,
        &[physical],
    )
    .expect("apply post-acknowledgement GC");
    assert!(!blobs.contains(orphan).expect("orphan deleted"));
    for object in expected_candidate_closure {
        assert!(
            blobs
                .contains(object)
                .expect("incorporated candidate closure retained")
        );
    }
}

#[test]
fn pending_finding_restart_publishes_observation_before_finding_and_release() {
    const CAMPAIGN: &str = "pending-finding-gc-fixture";

    let repository = CampaignRepository::new(
        Arc::new(MemoryBlobBackend::new(
            "pending-finding-restart",
            64 * 1024 * 1024,
        )),
        Arc::new(MemoryRefBackend::new()),
    );
    let (lineage, attempt, observation, candidate) =
        publish_pending_finding_fixture_with_observation(&repository, false);
    let request = pending_finding_request(lineage, attempt);
    let key = AttemptExecutionKey::new(lineage, attempt);
    let execution = ExecutionId::from_bytes([0x66; 16]).expect("execution");
    let completed = AttemptRuntimeState::Completed {
        execution_basis: request.execution_basis_digest(),
        origin: AttemptExecutionOrigin::Initial,
        daemon_epoch: request.daemon_epoch(),
        execution,
        observation,
        finding_candidate: CompletedFindingCandidate::Pending(candidate),
    };
    let mut ledger = MemoryAssignmentLedger::default();
    assert_eq!(
        ledger
            .compare_exchange_attempt(key, None, Some(completed))
            .expect("retain pending restart candidate"),
        AttemptStateCas::Advanced
    );

    let campaign = CampaignName::new(CAMPAIGN).expect("campaign name");
    let summary = reconcile_pending_finding_candidates(&repository, &mut ledger, &campaign)
        .expect("restart publishes the complete observation and finding handoff");
    assert_eq!(summary.pending(), 1);
    assert_eq!(summary.remaining(), 0);
    assert_eq!(summary.released(), 1);
    assert_eq!(summary.replayed_publications(), 0);
    assert_eq!(summary.not_current(), 0);
    assert!(matches!(
        ledger
            .load_attempt(key)
            .expect("load reconciled restart completion"),
        Some(AttemptRuntimeState::Completed {
            finding_candidate: CompletedFindingCandidate::Acknowledged(retained),
            ..
        }) if retained == candidate
    ));

    let current = repository
        .head(CAMPAIGN)
        .expect("reconciled campaign head")
        .snapshot_id();
    let replayed = repository
        .incorporate_finding_candidate_bundle(CAMPAIGN, current, candidate)
        .expect("replay restart-incorporated finding");
    assert!(replayed.replayed);
    repository
        .authenticate_current_finding_candidate_incorporation(
            &campaign,
            replayed.finding,
            candidate,
        )
        .expect("finding and candidate are retained by the current head");
}

#[test]
fn finding_acknowledgement_and_gc_follow_directory_ref_before_ledger_lock_order() {
    const CAMPAIGN: &str = "pending-finding-gc-fixture";

    let storage = tempfile::tempdir().expect("lock-order storage");
    let blobs = Arc::new(DirectoryBlobBackend::new(
        "finding-lock-order",
        storage.path().join("blobs"),
    ));
    let refs = Arc::new(LockOrderDirectoryRefs::new(storage.path().join("refs")));
    let repository = Arc::new(CampaignRepository::new(blobs.clone(), refs.clone()));
    let (lineage, attempt, observation, candidate) = publish_pending_finding_fixture(&repository);
    let expected_snapshot = repository
        .head(CAMPAIGN)
        .expect("observation-owning head")
        .snapshot_id();
    let publication = repository
        .incorporate_finding_candidate_bundle(CAMPAIGN, expected_snapshot, candidate)
        .expect("incorporate lock-order candidate");
    let campaign = CampaignName::new(CAMPAIGN).expect("campaign name");
    let request = pending_finding_request(lineage, attempt);
    let key = AttemptExecutionKey::new(lineage, attempt);
    let execution = ExecutionId::from_bytes([0x66; 16]).expect("execution");
    let completed = AttemptRuntimeState::Completed {
        execution_basis: request.execution_basis_digest(),
        origin: AttemptExecutionOrigin::Initial,
        daemon_epoch: request.daemon_epoch(),
        execution,
        observation,
        finding_candidate: CompletedFindingCandidate::Pending(candidate),
    };
    let mut directory_ledger =
        DirectoryAssignmentLedger::open(storage.path().join("ledger")).expect("directory ledger");
    assert_eq!(
        directory_ledger
            .compare_exchange_attempt(key, None, Some(completed))
            .expect("retain lock-order candidate"),
        AttemptStateCas::Advanced
    );

    let (ledger_requested_tx, ledger_requested_rx) = mpsc::channel();
    let shared_ledger = LockOrderDirectoryLedger {
        inner: Arc::new(Mutex::new(directory_ledger)),
        gate: Arc::new(Mutex::new(())),
        acquisition_requested: ledger_requested_tx,
    };
    let gate = shared_ledger.gate.clone();
    let blocker = gate.lock().expect("block ledger acquisition");
    let (publication_requested_tx, publication_requested_rx) = mpsc::channel();
    let (inventory_acquired_tx, inventory_acquired_rx) = mpsc::channel();
    refs.arm(publication_requested_tx, inventory_acquired_tx);

    let (gc_done_tx, gc_done_rx) = mpsc::channel();
    let gc_repository = repository.clone();
    let gc_refs = refs.clone();
    let gc_blobs = blobs.clone();
    let mut gc_ledger = shared_ledger.clone();
    let gc_thread = thread::spawn(move || {
        let physical = CampaignGcRawPhysicalStore::new("finding-lock-order", gc_blobs.as_ref())
            .expect("lock-order physical store");
        plan_single_host_campaign_gc(
            &gc_repository,
            gc_refs.as_ref(),
            &mut gc_ledger,
            None,
            None,
            hash("crucible.test.finding-lock-order.v1", 0x77),
            &[physical],
        )
        .expect("plan lock-order GC");
        gc_done_tx.send(()).expect("signal GC completion");
    });
    inventory_acquired_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("GC acquires directory ref inventory first");
    ledger_requested_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("GC requests ledger after ref inventory");

    let (ack_done_tx, ack_done_rx) = mpsc::channel();
    let ack_repository = repository.clone();
    let mut ack_ledger = shared_ledger;
    let ack_thread = thread::spawn(move || {
        let outcome = acknowledge_incorporated_finding_candidate(
            &ack_repository,
            &mut ack_ledger,
            &campaign,
            key,
            execution,
            observation,
            publication.finding,
            candidate,
        )
        .expect("acknowledge after concurrent GC");
        assert!(matches!(
            outcome,
            FindingCandidateRetentionOutcome::Released(_)
        ));
        ack_done_tx
            .send(())
            .expect("signal acknowledgement completion");
    });
    publication_requested_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("acknowledgement requests publication guard");
    assert_eq!(ledger_requested_rx.try_recv(), Err(TryRecvError::Empty));

    drop(blocker);
    gc_done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("GC completes after ledger release");
    ack_done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("acknowledgement completes after GC releases refs");
    gc_thread.join().expect("join GC thread");
    ack_thread.join().expect("join acknowledgement thread");
}

#[test]
fn completed_status_and_control_fail_closed_on_missing_candidate_descendant() {
    let storage = tempfile::tempdir().expect("missing candidate storage");
    let blobs = Arc::new(DirectoryBlobBackend::new(
        "missing-candidate-descendant",
        storage.path().join("blobs"),
    ));
    let refs = Arc::new(DirectoryRefBackend::new(storage.path().join("refs")));
    let repository = Arc::new(CampaignRepository::new(blobs.clone(), refs));
    let (lineage, attempt, observation, candidate) = publish_pending_finding_fixture(&repository);
    let request = pending_finding_request(lineage, attempt);
    let execution = ExecutionId::from_bytes([0x67; 16]).expect("execution");
    let completed = AttemptRuntimeState::Completed {
        execution_basis: request.execution_basis_digest(),
        origin: AttemptExecutionOrigin::Initial,
        daemon_epoch: request.daemon_epoch(),
        execution,
        observation,
        finding_candidate: CompletedFindingCandidate::Pending(candidate),
    };
    let mut ledger = MemoryAssignmentLedger::default();
    assert_eq!(
        ledger
            .compare_exchange_attempt(
                AttemptExecutionKey::new(lineage, attempt),
                None,
                Some(completed),
            )
            .expect("retain missing candidate fixture"),
        AttemptStateCas::Advanced
    );

    let lineage_record = repository
        .load_lineage(lineage)
        .expect("load candidate lineage");
    let admission = RepositoryAttemptAdmission::new(
        Arc::clone(&repository),
        ExecutorCompatibilityProfile::from_lineage(&lineage_record),
    );
    let mut supervisor = LocalExecutorSupervisor::new(
        ledger,
        admission,
        request.daemon_epoch(),
        ExecutorCapacity::new(1, 1, 4096, 8192, 64).expect("executor capacity"),
    );
    let status = GetAttemptExecutionRequest::new(&request, execution).expect("status request");
    let completed_status = ExecutorStatusService::get_attempt_execution(&mut supervisor, &status)
        .expect("complete candidate status");
    assert_eq!(
        completed_status.disposition(),
        GetAttemptExecutionDisposition::Completed { observation }
    );
    assert_eq!(completed_status.finding_candidate(), Some(candidate));
    let checkpoint =
        CheckpointAttemptExecutionRequest::new(&request, execution).expect("checkpoint request");
    let completed_checkpoint =
        ExecutorControlService::checkpoint_attempt_execution(&mut supervisor, &checkpoint)
            .expect("complete candidate checkpoint response");
    assert_eq!(
        completed_checkpoint.disposition(),
        CheckpointAttemptExecutionDisposition::AlreadyCompleted { observation }
    );
    assert_eq!(completed_checkpoint.finding_candidate(), Some(candidate));
    let cancel = CancelAttemptExecutionRequest::new(&request, execution).expect("cancel request");
    let completed_cancel =
        ExecutorControlService::cancel_attempt_execution(&mut supervisor, &cancel)
            .expect("complete candidate cancel response");
    assert_eq!(
        completed_cancel.disposition(),
        CancelAttemptExecutionDisposition::AlreadyCompleted { observation }
    );
    assert_eq!(completed_cancel.finding_candidate(), Some(candidate));

    let bundle = repository
        .load_finding_candidate_bundle(candidate)
        .expect("load complete candidate before fault");
    let mut inventory = blobs
        .acquire_inventory_fence()
        .expect("acquire candidate fault inventory");
    assert_eq!(
        inventory
            .delete_candidate(bundle.minimized().content_id())
            .expect("delete one candidate descendant"),
        PlannedDeleteDisposition::Deleted
    );
    drop(inventory);

    assert!(matches!(
        ExecutorStatusService::get_attempt_execution(&mut supervisor, &status),
        Err(LocalExecutorError::CompletionValidation {
            reason: CompletionValidationFailure::UnavailableInput,
        })
    ));
    assert!(matches!(
        ExecutorControlService::checkpoint_attempt_execution(&mut supervisor, &checkpoint),
        Err(LocalExecutorError::CompletionValidation {
            reason: CompletionValidationFailure::UnavailableInput,
        })
    ));
    assert!(matches!(
        ExecutorControlService::cancel_attempt_execution(&mut supervisor, &cancel),
        Err(LocalExecutorError::CompletionValidation {
            reason: CompletionValidationFailure::UnavailableInput,
        })
    ));
}
