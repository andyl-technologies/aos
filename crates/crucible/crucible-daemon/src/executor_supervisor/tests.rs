//! Conformance tests for bounded local executor supervision.

// crucible-lint: allow panic-shortcut -- test fixtures use panic shortcuts for exact failure localization.
#![allow(clippy::expect_used)]

use std::cell::Cell;
use std::sync::{Arc, Barrier, mpsc};
use std::thread;
use std::time::Duration;

use crucible_campaign::{
    AssignmentId, AttemptId, AttemptResourceLimits, CampaignFactId, CampaignLineageId,
    CampaignSnapshotId, ConfigurationArtifactId, ExecutionRetentionIntent, ExecutorClient,
    FindingCandidateBundleId, SubmitAttemptDisposition,
};

use super::*;
use crate::{
    AssignmentRetentionAdmin, AssignmentRetentionRoot, DirectoryAssignmentLedger,
    MemoryAssignmentLedger,
};

#[test]
fn execution_cancellation_wakes_blocked_guards_and_times_out_cleanly() {
    let cancellation = ExecutionCancellation::default();
    let observer = cancellation
        .observer_for_test()
        .expect("install cancellation observer");
    assert!(!observer.wait_for_cancellation(Duration::ZERO));

    let started = Arc::new(Barrier::new(2));
    let waiter_started = Arc::clone(&started);
    let waiter = thread::spawn(move || {
        waiter_started.wait();
        let observed = observer.wait_for_cancellation(Duration::MAX);
        (observed, observer)
    });
    started.wait();
    cancellation.cancel_for_test();

    let (observed, observer) = waiter.join().expect("cancellation waiter");
    assert!(observed);
    assert!(observer.wait_for_cancellation(Duration::ZERO));
}

#[test]
fn execution_cancellation_publishes_before_notifying_the_test_observer() {
    let cancellation = ExecutionCancellation::default();
    let observer = cancellation
        .observer_for_test()
        .expect("install cancellation observer");
    let observation = observer.hold_observation_for_test();
    let canceling = cancellation.clone();
    let (finished_sender, finished_receiver) = mpsc::sync_channel(1);
    let canceler = thread::spawn(move || {
        canceling.cancel_for_test();
        finished_sender.send(()).expect("report cancellation");
    });

    assert!(
        finished_receiver
            .recv_timeout(Duration::from_millis(25))
            .is_err()
    );
    assert!(cancellation.is_canceled());
    drop(observation);

    finished_receiver
        .recv_timeout(Duration::from_secs(1))
        .expect("cancellation completed after observer notification");
    assert!(observer.wait_for_cancellation(Duration::ZERO));
    canceler.join().expect("canceler thread");
}

#[test]
fn execution_cancellation_wait_fails_closed_after_poison() {
    let cancellation = ExecutionCancellation::default();
    let observer = Arc::new(
        cancellation
            .observer_for_test()
            .expect("install cancellation observer"),
    );
    let poison_observer = Arc::clone(&observer);
    let poison = thread::spawn(move || {
        poison_observer.poison_observation_for_test();
    });
    assert!(poison.join().is_err());

    assert!(observer.wait_for_cancellation(Duration::ZERO));
    assert!(!cancellation.is_canceled());
}

#[test]
fn derived_child_cancellations_keep_independent_hooks_and_cascade_from_parent() {
    let parent = ExecutionCancellation::default();
    let first = parent.derive_child();
    let second = parent.derive_child();

    assert!(!parent.same_incarnation(&first));
    assert!(!first.same_incarnation(&second));

    let first_observer = first
        .observer_for_test()
        .expect("install first child observer");
    let second_observer = second
        .observer_for_test()
        .expect("install second child observer");

    first.cancel_for_test();
    assert!(first_observer.wait_for_cancellation(Duration::ZERO));
    assert!(!second.is_canceled());
    assert!(!parent.is_canceled());

    parent.cancel_for_test();
    assert!(second.is_canceled());
    assert!(second_observer.wait_for_cancellation(Duration::ZERO));

    let late_child = parent.derive_child();
    assert!(late_child.is_canceled());
}

#[test]
fn exact_replay_running_dedup_and_capacity_are_bounded() {
    let epoch = daemon_epoch(0x21);
    let capacity = ExecutorCapacity::new(1, 2, 4096, 8192, 64).expect("capacity");
    let supervisor = LocalExecutorSupervisor::new(
        MemoryAssignmentLedger::default(),
        AllowAllAttemptAdmission,
        epoch,
        capacity,
    );
    let mut client = ExecutorClient::new(supervisor);
    let first = request(0x11, 0x31, epoch, resources(1, 2048, 4096));
    let accepted = client
        .submit_attempt(&first)
        .expect("accept first assignment");
    let execution = accepted_execution(&accepted);
    assert_eq!(
        client
            .submit_attempt(&first)
            .expect("exact assignment replay"),
        accepted
    );

    let changed = SubmitAttemptRequest::new(
        first.assignment(),
        epoch,
        first.lineage(),
        first.attempt(),
        resources(2, 2048, 4096),
        first.retention(),
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    )
    .expect("changed request");
    assert_eq!(
        client
            .submit_attempt(&changed)
            .expect("assignment conflict")
            .disposition(),
        SubmitAttemptDisposition::Rejected {
            reason: ExecutorRejection::ConflictingAssignment
        }
    );

    let duplicate_attempt = request(0x12, 0x31, epoch, resources(1, 2048, 4096));
    assert_eq!(
        client
            .submit_attempt(&duplicate_attempt)
            .expect("running attempt dedup")
            .disposition(),
        SubmitAttemptDisposition::AlreadyRunning { execution }
    );
    let blocked = request(0x13, 0x32, epoch, resources(1, 2048, 4096));
    assert_eq!(
        client
            .submit_attempt(&blocked)
            .expect("bounded backpressure")
            .disposition(),
        SubmitAttemptDisposition::Rejected {
            reason: ExecutorRejection::Backpressure
        }
    );

    let mut supervisor = client.into_inner();
    assert_eq!(supervisor.active_count(), 1);
    assert_eq!(supervisor.queued_count(), 1);
    let queued = supervisor.next_queued().expect("one queued execution");
    assert_eq!(queued.execution(), execution);
    assert_eq!(queued.request(), &first);
    assert!(supervisor.next_queued().is_none());
    let completed_observation = observation(0x71);
    assert_eq!(
        supervisor
            .stage_observation_publication(&queued, completed_observation, None)
            .expect("stage observation publication"),
        ObservationPublicationOutcome::Staged
    );
    assert_eq!(
        supervisor
            .complete_execution(execution_key(&first), execution, completed_observation)
            .expect("complete execution"),
        CompletionOutcome::Completed
    );
    assert_eq!(supervisor.active_count(), 0);

    let retry_after_capacity = request(0x14, 0x32, epoch, resources(1, 2048, 4096));
    assert!(matches!(
        supervisor
            .submit_attempt(&retry_after_capacity)
            .expect("capacity released")
            .disposition(),
        SubmitAttemptDisposition::Accepted { .. }
    ));
}

#[test]
fn unauthenticated_savepoint_scope_is_stably_rejected_without_reserving_capacity() {
    let epoch = daemon_epoch(0x22);
    let capacity = ExecutorCapacity::new(1, 2, 4096, 8192, 64).expect("capacity");
    let supervisor = LocalExecutorSupervisor::new(
        MemoryAssignmentLedger::default(),
        AllowAllAttemptAdmission,
        epoch,
        capacity,
    );
    let mut client = ExecutorClient::new(supervisor);
    let capture = savepoint_capture_request(
        0x15,
        0x35,
        epoch,
        resources(1, 2048, 4096),
        campaign_fact(0x55),
        configuration(0x56),
    );

    let rejected = client
        .submit_attempt(&capture)
        .expect("reject unauthenticated capture");
    assert_eq!(
        rejected.disposition(),
        SubmitAttemptDisposition::Rejected {
            reason: ExecutorRejection::Incompatible,
        }
    );
    assert_eq!(
        client
            .submit_attempt(&capture)
            .expect("replay exact rejection"),
        rejected
    );

    let mut supervisor = client.into_inner();
    assert_eq!(supervisor.active_count(), 0);
    assert_eq!(supervisor.queued_count(), 0);

    let semantic = request(0x16, 0x35, epoch, resources(1, 2048, 4096));
    assert!(matches!(
        supervisor
            .submit_attempt(&semantic)
            .expect("same semantic attempt remains admissible")
            .disposition(),
        SubmitAttemptDisposition::Accepted { .. }
    ));
}

#[test]
fn execution_status_is_read_only_and_requires_the_exact_runtime_basis() {
    let epoch = daemon_epoch(0x24);
    let mut supervisor = LocalExecutorSupervisor::new(
        MemoryAssignmentLedger::default(),
        AllowAllAttemptAdmission,
        epoch,
        ExecutorCapacity::new(1, 2, 4096, 8192, 64).expect("capacity"),
    );
    let request = request(0x15, 0x34, epoch, resources(1, 2048, 4096));
    let execution = accepted_execution(
        &supervisor
            .submit_attempt(&request)
            .expect("accept assignment"),
    );
    let query = GetAttemptExecutionRequest::new(&request, execution).expect("status query");
    assert_eq!(
        supervisor
            .get_attempt_execution(&query)
            .expect("running status")
            .disposition(),
        GetAttemptExecutionDisposition::Running
    );

    let foreign = GetAttemptExecutionRequest::new(
        &request,
        ExecutionId::from_bytes([0x72; 16]).expect("foreign execution"),
    )
    .expect("foreign query");
    assert_eq!(
        supervisor
            .get_attempt_execution(&foreign)
            .expect("foreign status")
            .disposition(),
        GetAttemptExecutionDisposition::NotCurrent
    );

    let queued = supervisor.next_queued().expect("queued execution");
    let completed = observation(0x73);
    supervisor
        .stage_observation_publication(&queued, completed, None)
        .expect("stage completion");
    supervisor
        .complete_execution(execution_key(&request), execution, completed)
        .expect("complete execution");
    assert_eq!(
        supervisor
            .get_attempt_execution(&query)
            .expect("completed status")
            .disposition(),
        GetAttemptExecutionDisposition::Completed {
            observation: completed
        }
    );
}

#[test]
fn checkpoint_request_stages_a_gc_root_and_releases_only_after_pause() {
    let epoch = daemon_epoch(0x25);
    let mut supervisor = LocalExecutorSupervisor::new(
        MemoryAssignmentLedger::default(),
        AllowAllAttemptAdmission,
        epoch,
        ExecutorCapacity::new(1, 2, 4096, 8192, 64).expect("capacity"),
    );
    let assignment = request(0x16, 0x35, epoch, resources(1, 2048, 4096));
    let execution = accepted_execution(
        &supervisor
            .submit_attempt(&assignment)
            .expect("accept execution"),
    );
    let queued = supervisor.next_queued().expect("take execution");
    assert!(!queued.checkpoint_request().is_requested());

    let checkpoint_request =
        CheckpointAttemptExecutionRequest::new(&assignment, execution).expect("checkpoint request");
    assert_eq!(
        supervisor
            .checkpoint_attempt_execution(&checkpoint_request)
            .expect("request checkpoint")
            .disposition(),
        CheckpointAttemptExecutionDisposition::Requested
    );
    assert!(queued.checkpoint_request().is_requested());
    assert_eq!(supervisor.active_count(), 1);
    assert!(matches!(
        supervisor
            .ledger()
            .load_attempt(execution_key(&assignment))
            .expect("load requested state"),
        Some(AttemptRuntimeState::CheckpointRequested { .. })
    ));

    let root = checkpoint(0x75);
    assert_eq!(
        supervisor
            .stage_checkpoint_publication(&queued, root)
            .expect("stage checkpoint"),
        CheckpointPublicationOutcome::Staged
    );
    assert_eq!(supervisor.active_count(), 1);
    let mut roots = Vec::new();
    supervisor
        .ledger()
        .visit_checkpoint_roots(&mut |checkpoint| roots.push(checkpoint))
        .expect("visit checkpoint roots");
    assert_eq!(roots, vec![root]);

    let status = GetAttemptExecutionRequest::new(&assignment, execution).expect("status request");
    assert_eq!(
        supervisor
            .get_attempt_execution(&status)
            .expect("checkpoint status")
            .disposition(),
        GetAttemptExecutionDisposition::CheckpointPublishing { checkpoint: root }
    );
    assert_eq!(
        supervisor
            .complete_checkpoint(&queued, root)
            .expect("complete checkpoint"),
        CheckpointCompletionOutcome::Paused
    );
    assert_eq!(supervisor.active_count(), 0);
    assert_eq!(
        supervisor
            .get_attempt_execution(&status)
            .expect("paused status")
            .disposition(),
        GetAttemptExecutionDisposition::Paused { checkpoint: root }
    );

    let raw_replay = request(0x18, 0x35, epoch, resources(1, 2048, 4096));
    assert_eq!(
        supervisor
            .submit_attempt(&raw_replay)
            .expect("raw paused attempt waits for promotion")
            .disposition(),
        SubmitAttemptDisposition::NotCurrentPromotionPending
    );
    promote_paused(
        &mut supervisor,
        execution_key(&assignment),
        execution,
        root,
        root,
    );

    let replay = request(0x17, 0x35, epoch, resources(1, 2048, 4096));
    assert_eq!(
        supervisor
            .submit_attempt(&replay)
            .expect("replay promoted paused attempt")
            .disposition(),
        SubmitAttemptDisposition::AlreadyPaused {
            execution,
            checkpoint: root,
        }
    );
}

#[test]
fn materialized_start_capture_is_durable_and_prelatched_before_dispatch() {
    let first_epoch = daemon_epoch(0x61);
    let capacity = ExecutorCapacity::new(1, 2, 4096, 8192, 64).expect("capacity");
    let mut first = LocalExecutorSupervisor::new(
        MemoryAssignmentLedger::default(),
        AllowAllAttemptAdmission,
        first_epoch,
        capacity,
    );
    let start_configuration = configuration(0x91);
    let first_request = capture_request(
        0x61,
        0x71,
        first_epoch,
        resources(1, 2048, 4096),
        start_configuration,
    );
    let first_execution = accepted_execution(
        &first
            .submit_attempt(&first_request)
            .expect("admit materialized-start capture"),
    );

    assert!(matches!(
        first
            .ledger()
            .load_attempt(execution_key(&first_request))
            .expect("load durable capture request"),
        Some(AttemptRuntimeState::CheckpointRequested { .. })
    ));
    let first_queued = first
        .next_queued()
        .expect("capture queued for materialization");
    assert_eq!(first_queued.execution(), first_execution);
    assert!(first_queued.checkpoint_request().is_requested());

    let second_epoch = daemon_epoch(0x62);
    let mut second = LocalExecutorSupervisor::new(
        first.into_ledger(),
        AllowAllAttemptAdmission,
        second_epoch,
        capacity,
    );
    let recovery_request = capture_request(
        0x62,
        0x71,
        second_epoch,
        resources(1, 2048, 4096),
        start_configuration,
    );
    let recovery_execution = accepted_execution(
        &second
            .submit_attempt(&recovery_request)
            .expect("recover materialized-start capture"),
    );
    let recovery_queued = second
        .next_queued()
        .expect("recovered capture queued for materialization");
    assert_eq!(recovery_queued.execution(), recovery_execution);
    assert!(recovery_queued.checkpoint_request().is_requested());

    let mismatched_configuration = capture_request(
        0x63,
        0x71,
        second_epoch,
        resources(1, 2048, 4096),
        configuration(0x92),
    );
    assert_eq!(
        second
            .submit_attempt(&mismatched_configuration)
            .expect("reject changed authenticated start")
            .disposition(),
        SubmitAttemptDisposition::Rejected {
            reason: ExecutorRejection::Incompatible,
        }
    );

    let root = checkpoint(0x93);
    assert_eq!(
        second
            .stage_checkpoint_publication(&recovery_queued, root)
            .expect("stage captured start"),
        CheckpointPublicationOutcome::Staged
    );
    assert_eq!(
        second
            .complete_checkpoint(&recovery_queued, root)
            .expect("complete captured start"),
        CheckpointCompletionOutcome::Paused
    );
    promote_paused(
        &mut second,
        execution_key(&recovery_request),
        recovery_execution,
        root,
        root,
    );

    let resumed_assignment = request(0x64, 0x71, second_epoch, resources(1, 2048, 4096));
    let ordinary_resume =
        ResumeAttemptExecutionRequest::new(&resumed_assignment, recovery_execution, root)
            .expect("ordinary resume request");
    assert_eq!(
        second
            .resume_attempt_execution(&ordinary_resume)
            .expect("ordinary resume response")
            .disposition(),
        ResumeAttemptExecutionDisposition::NotCurrent
    );

    let resume = ResumeAttemptExecutionRequest::new_from_materialized_start(
        &resumed_assignment,
        recovery_execution,
        root,
        start_configuration,
    )
    .expect("capture-aware resume request");
    let resumed_execution = match second
        .resume_attempt_execution(&resume)
        .expect("resume captured start")
        .disposition()
    {
        ResumeAttemptExecutionDisposition::Accepted { execution } => execution,
        other => panic!("unexpected capture resume disposition: {other:?}"),
    };
    let resumed = second.next_queued().expect("resumed capture token");
    assert_eq!(resumed.execution(), resumed_execution);
    assert_eq!(resumed.origin().checkpoint(), Some(root));
    assert_eq!(
        resumed.request().start_mode(),
        crucible_campaign::AttemptStartMode::Execute
    );
}

#[test]
fn checkpoint_publication_restart_preserves_the_expected_root() {
    let first_epoch = daemon_epoch(0x26);
    let capacity = ExecutorCapacity::new(1, 2, 4096, 8192, 64).expect("capacity");
    let mut first = LocalExecutorSupervisor::new(
        MemoryAssignmentLedger::default(),
        AllowAllAttemptAdmission,
        first_epoch,
        capacity,
    );
    let first_request = request(0x18, 0x36, first_epoch, resources(1, 2048, 4096));
    let first_execution = accepted_execution(
        &first
            .submit_attempt(&first_request)
            .expect("accept first execution"),
    );
    let first_queued = first.next_queued().expect("take first execution");
    let checkpoint_request =
        CheckpointAttemptExecutionRequest::new(&first_request, first_execution)
            .expect("checkpoint request");
    first
        .checkpoint_attempt_execution(&checkpoint_request)
        .expect("request checkpoint");
    let expected = checkpoint(0x76);
    first
        .stage_checkpoint_publication(&first_queued, expected)
        .expect("stage expected root");

    let ledger = first.into_ledger();
    let second_epoch = daemon_epoch(0x27);
    let mut second =
        LocalExecutorSupervisor::new(ledger, AllowAllAttemptAdmission, second_epoch, capacity);
    let recovery = request_in_lineage(
        0x19,
        0x36,
        0x11,
        second_epoch,
        resources(1, 2048, 4096),
        first_request.retention(),
    );
    let recovery_execution = accepted_execution(
        &second
            .submit_attempt(&recovery)
            .expect("admit checkpoint recovery"),
    );
    let recovery_queued = second.next_queued().expect("take recovery");
    assert_eq!(recovery_queued.execution(), recovery_execution);
    assert!(recovery_queued.checkpoint_request().is_requested());
    assert!(matches!(
        second.stage_checkpoint_publication(&recovery_queued, checkpoint(0x77)),
        Err(LocalExecutorError::ConflictingCheckpoint)
    ));
    assert_eq!(
        second
            .stage_checkpoint_publication(&recovery_queued, expected)
            .expect("replay expected root"),
        CheckpointPublicationOutcome::AlreadyStaged
    );
}

#[test]
fn paused_execution_resumes_from_the_exact_root_and_survives_restart() {
    let first_epoch = daemon_epoch(0x2d);
    let capacity = ExecutorCapacity::new(1, 2, 4096, 8192, 64).expect("capacity");
    let mut first = LocalExecutorSupervisor::new(
        MemoryAssignmentLedger::default(),
        AllowAllAttemptAdmission,
        first_epoch,
        capacity,
    );
    let initial = request(0x1d, 0x3d, first_epoch, resources(1, 2048, 4096));
    let prior_execution = accepted_execution(
        &first
            .submit_attempt(&initial)
            .expect("accept initial execution"),
    );
    let queued = first.next_queued().expect("initial execution token");
    first
        .checkpoint_attempt_execution(
            &CheckpointAttemptExecutionRequest::new(&initial, prior_execution)
                .expect("checkpoint request"),
        )
        .expect("request checkpoint");
    let root = checkpoint(0x79);
    assert_eq!(
        first
            .stage_checkpoint_publication(&queued, root)
            .expect("stage exact root"),
        CheckpointPublicationOutcome::Staged
    );
    assert_eq!(
        first
            .complete_checkpoint(&queued, root)
            .expect("complete exact root"),
        CheckpointCompletionOutcome::Paused
    );
    promote_paused(
        &mut first,
        execution_key(&initial),
        prior_execution,
        root,
        root,
    );

    let resumed_assignment = request(0x1e, 0x3d, first_epoch, resources(1, 2048, 4096));
    let resume = ResumeAttemptExecutionRequest::new(&resumed_assignment, prior_execution, root)
        .expect("resume request");
    let resumed_execution = match first
        .resume_attempt_execution(&resume)
        .expect("resume exact root")
        .disposition()
    {
        ResumeAttemptExecutionDisposition::Accepted { execution } => execution,
        other => panic!("unexpected resume disposition: {other:?}"),
    };
    let resumed = first.next_queued().expect("resumed execution token");
    assert_eq!(resumed.execution(), resumed_execution);
    assert_eq!(resumed.origin().checkpoint(), Some(root));

    let ledger = first.into_ledger();
    let second_epoch = daemon_epoch(0x2e);
    let mut second =
        LocalExecutorSupervisor::new(ledger, AllowAllAttemptAdmission, second_epoch, capacity);
    let restart_submit = request(0x1f, 0x3d, second_epoch, resources(1, 2048, 4096));
    assert_eq!(
        second
            .submit_attempt(&restart_submit)
            .expect("restart discovers paused origin")
            .disposition(),
        SubmitAttemptDisposition::AlreadyPaused {
            execution: prior_execution,
            checkpoint: root,
        }
    );

    let restarted_assignment = request(0x20, 0x3d, second_epoch, resources(1, 2048, 4096));
    let restarted_resume =
        ResumeAttemptExecutionRequest::new(&restarted_assignment, prior_execution, root)
            .expect("restart resume request");
    assert!(matches!(
        second
            .resume_attempt_execution(&restarted_resume)
            .expect("restart resumes the same root")
            .disposition(),
        ResumeAttemptExecutionDisposition::Accepted { .. }
    ));
    let restarted = second.next_queued().expect("restart execution token");
    assert_eq!(restarted.origin().checkpoint(), Some(root));

    assert_eq!(
        second
            .stage_and_reconcile_terminal_failure(&restarted)
            .expect("quarantine resumed execution"),
        TerminalFailureOutcome::Failed
    );
    let third_epoch = daemon_epoch(0x2f);
    let mut third = LocalExecutorSupervisor::new(
        second.into_ledger(),
        AllowAllAttemptAdmission,
        third_epoch,
        capacity,
    );
    let terminal_submit = request(0x21, 0x3d, third_epoch, resources(1, 2048, 4096));
    assert_eq!(
        third
            .submit_attempt(&terminal_submit)
            .expect("terminal submit response")
            .disposition(),
        SubmitAttemptDisposition::Rejected {
            reason: ExecutorRejection::TerminalFailure,
        }
    );
    let terminal_resume_assignment = request(0x22, 0x3d, third_epoch, resources(1, 2048, 4096));
    let terminal_resume =
        ResumeAttemptExecutionRequest::new(&terminal_resume_assignment, prior_execution, root)
            .expect("terminal resume request");
    assert_eq!(
        third
            .resume_attempt_execution(&terminal_resume)
            .expect("terminal resume response")
            .disposition(),
        ResumeAttemptExecutionDisposition::Rejected {
            reason: ExecutorRejection::TerminalFailure,
        }
    );
    assert_eq!(third.active_count(), 0);
    assert_eq!(third.queued_count(), 0);
}

#[test]
fn selected_savepoint_origin_survives_source_discard_resume_and_restart() {
    let first_epoch = daemon_epoch(0x81);
    let capacity = ExecutorCapacity::new(2, 2, 4096, 8192, 64).expect("capacity");
    let capture_fact = campaign_fact(0x81);
    let source = savepoint_capture_request(
        0x81,
        0x82,
        first_epoch,
        resources(1, 1024, 2048),
        capture_fact,
        configuration(0x81),
    );
    let source_attempt = source.attempt();
    let source_key = execution_key(&source);
    let source_checkpoint = checkpoint(0x81);
    let mut first = LocalExecutorSupervisor::new(
        MemoryAssignmentLedger::default(),
        SelectedSavepointAdmission { source_attempt },
        first_epoch,
        capacity,
    );
    let source_execution = accepted_execution(
        &first
            .submit_attempt(&source)
            .expect("admit savepoint capture"),
    );
    let source_token = first.next_queued().expect("capture token");
    assert_eq!(
        first
            .stage_checkpoint_publication(&source_token, source_checkpoint)
            .expect("stage source checkpoint"),
        CheckpointPublicationOutcome::Staged
    );
    assert_eq!(
        first
            .complete_checkpoint(&source_token, source_checkpoint)
            .expect("pause source capture"),
        CheckpointCompletionOutcome::Paused
    );
    promote_paused(
        &mut first,
        source_key,
        source_execution,
        source_checkpoint,
        source_checkpoint,
    );

    let selection = campaign_fact(0x82);
    let selected = selected_savepoint_request(
        0x82,
        0x83,
        first_epoch,
        resources(1, 1024, 2048),
        0x82,
        selection,
        capture_fact,
    );
    let selected_execution = accepted_execution(
        &first
            .submit_attempt(&selected)
            .expect("admit selected continuation"),
    );
    let selected_token = first.next_queued().expect("selected continuation token");
    assert_eq!(selected_token.execution(), selected_execution);
    assert_eq!(
        selected_token.origin(),
        AttemptExecutionOrigin::SelectedSavepoint {
            certificate: selection,
            request: capture_fact,
            source_attempt,
            source_execution,
            source_checkpoint,
            resume: None,
        }
    );

    first
        .checkpoint_attempt_execution(
            &CheckpointAttemptExecutionRequest::new(&selected, selected_execution)
                .expect("selected checkpoint request"),
        )
        .expect("request selected checkpoint");
    let continuation_checkpoint = checkpoint(0x82);
    first
        .stage_checkpoint_publication(&selected_token, continuation_checkpoint)
        .expect("stage selected continuation checkpoint");
    first
        .complete_checkpoint(&selected_token, continuation_checkpoint)
        .expect("pause selected continuation");
    promote_paused(
        &mut first,
        execution_key(&selected),
        selected_execution,
        continuation_checkpoint,
        continuation_checkpoint,
    );

    let mut ledger = first.into_ledger();
    let source_state = ledger
        .load_attempt(source_key)
        .expect("load source state")
        .expect("source state");
    assert_eq!(
        ledger
            .compare_exchange_attempt(source_key, Some(source_state), None)
            .expect("discard source capture state"),
        AttemptStateCas::Advanced
    );

    let resumed_assignment = selected_savepoint_request(
        0x83,
        0x83,
        first_epoch,
        resources(1, 1024, 2048),
        0x82,
        selection,
        capture_fact,
    );
    let mut resumed = LocalExecutorSupervisor::new(
        ledger,
        SelectedSavepointAdmission { source_attempt },
        first_epoch,
        capacity,
    );
    let resume = ResumeAttemptExecutionRequest::new(
        &resumed_assignment,
        selected_execution,
        continuation_checkpoint,
    )
    .expect("resume selected continuation");
    let resumed_execution = match resumed
        .resume_attempt_execution(&resume)
        .expect("resume after source discard")
        .disposition()
    {
        ResumeAttemptExecutionDisposition::Accepted { execution } => execution,
        other => panic!("unexpected resume disposition: {other:?}"),
    };
    let resumed_token = resumed.next_queued().expect("resumed continuation token");
    let expected_resume = ExactCheckpointResumeBasis {
        assignment: resumed_assignment.assignment(),
        request_digest: resume.request_digest(),
        prior_execution: selected_execution,
        checkpoint: continuation_checkpoint,
    };
    assert_eq!(
        resumed_token.origin(),
        AttemptExecutionOrigin::SelectedSavepoint {
            certificate: selection,
            request: capture_fact,
            source_attempt,
            source_execution,
            source_checkpoint,
            resume: Some(expected_resume),
        }
    );

    let restart_epoch = daemon_epoch(0x84);
    let restart_assignment = selected_savepoint_request(
        0x84,
        0x83,
        restart_epoch,
        resources(1, 1024, 2048),
        0x82,
        selection,
        capture_fact,
    );
    let mut restarted = LocalExecutorSupervisor::new(
        resumed.into_ledger(),
        SelectedSavepointAdmission { source_attempt },
        restart_epoch,
        capacity,
    );
    assert_eq!(
        restarted
            .submit_attempt(&restart_assignment)
            .expect("rediscover selected continuation after source discard")
            .disposition(),
        SubmitAttemptDisposition::AlreadyPaused {
            execution: selected_execution,
            checkpoint: continuation_checkpoint,
        }
    );
    let restart_resume = ResumeAttemptExecutionRequest::new(
        &restart_assignment,
        selected_execution,
        continuation_checkpoint,
    )
    .expect("restart selected continuation resume");
    let restarted_execution = match restarted
        .resume_attempt_execution(&restart_resume)
        .expect("restart selected continuation after source discard")
        .disposition()
    {
        ResumeAttemptExecutionDisposition::Accepted { execution } => execution,
        other => panic!("unexpected restart resume disposition: {other:?}"),
    };
    let restarted_token = restarted
        .next_queued()
        .expect("restarted continuation token");
    assert_eq!(
        restarted_token.origin(),
        AttemptExecutionOrigin::SelectedSavepoint {
            certificate: selection,
            request: capture_fact,
            source_attempt,
            source_execution,
            source_checkpoint,
            resume: Some(ExactCheckpointResumeBasis {
                assignment: restart_assignment.assignment(),
                request_digest: restart_resume.request_digest(),
                prior_execution: selected_execution,
                checkpoint: continuation_checkpoint,
            }),
        }
    );
    assert_eq!(restarted_token.execution(), restarted_execution);
    assert_ne!(restarted_execution, resumed_execution);
}

#[test]
fn selected_savepoint_origin_without_own_checkpoint_survives_stale_epoch_recovery() {
    let first_epoch = daemon_epoch(0x91);
    let capacity = ExecutorCapacity::new(2, 2, 4096, 8192, 64).expect("capacity");
    let capture_fact = campaign_fact(0x91);
    let source = savepoint_capture_request(
        0x91,
        0x92,
        first_epoch,
        resources(1, 1024, 2048),
        capture_fact,
        configuration(0x91),
    );
    let source_attempt = source.attempt();
    let source_key = execution_key(&source);
    let source_checkpoint = checkpoint(0x91);
    let mut first = LocalExecutorSupervisor::new(
        MemoryAssignmentLedger::default(),
        SelectedSavepointAdmission { source_attempt },
        first_epoch,
        capacity,
    );
    let source_execution = accepted_execution(
        &first
            .submit_attempt(&source)
            .expect("admit savepoint capture"),
    );
    let source_token = first.next_queued().expect("capture token");
    first
        .stage_checkpoint_publication(&source_token, source_checkpoint)
        .expect("stage source checkpoint");
    first
        .complete_checkpoint(&source_token, source_checkpoint)
        .expect("pause source capture");
    promote_paused(
        &mut first,
        source_key,
        source_execution,
        source_checkpoint,
        source_checkpoint,
    );

    let selection = campaign_fact(0x92);
    let selected = selected_savepoint_request(
        0x92,
        0x93,
        first_epoch,
        resources(1, 1024, 2048),
        0x92,
        selection,
        capture_fact,
    );
    let first_execution = accepted_execution(
        &first
            .submit_attempt(&selected)
            .expect("admit selected continuation"),
    );
    let first_token = first.next_queued().expect("selected continuation token");
    let expected_origin = AttemptExecutionOrigin::SelectedSavepoint {
        certificate: selection,
        request: capture_fact,
        source_attempt,
        source_execution,
        source_checkpoint,
        resume: None,
    };
    assert_eq!(first_token.origin(), expected_origin);

    let mut ledger = first.into_ledger();
    let source_state = ledger
        .load_attempt(source_key)
        .expect("load source state")
        .expect("source state");
    assert_eq!(
        ledger
            .compare_exchange_attempt(source_key, Some(source_state), None)
            .expect("discard source capture state"),
        AttemptStateCas::Advanced
    );

    let restart_epoch = daemon_epoch(0x93);
    let restarted_assignment = selected_savepoint_request(
        0x93,
        0x93,
        restart_epoch,
        resources(1, 1024, 2048),
        0x92,
        selection,
        capture_fact,
    );
    let mut restarted = LocalExecutorSupervisor::new(
        ledger,
        SelectedSavepointAdmission { source_attempt },
        restart_epoch,
        capacity,
    );
    let restarted_execution = accepted_execution(
        &restarted
            .submit_attempt(&restarted_assignment)
            .expect("recover selected continuation without source state"),
    );
    let restarted_token = restarted
        .next_queued()
        .expect("recovered selected continuation token");

    assert_eq!(restarted_token.origin(), expected_origin);
    assert_eq!(restarted_token.origin().resume_basis(), None);
    assert_ne!(restarted_execution, first_execution);
}

#[test]
fn cancellation_requires_the_exact_runtime_basis_before_signaling() {
    let epoch = daemon_epoch(0x25);
    let mut supervisor = LocalExecutorSupervisor::new(
        MemoryAssignmentLedger::default(),
        AllowAllAttemptAdmission,
        epoch,
        ExecutorCapacity::new(1, 2, 4096, 8192, 64).expect("capacity"),
    );
    let request = request(0x16, 0x35, epoch, resources(1, 2048, 4096));
    let execution = accepted_execution(
        &supervisor
            .submit_attempt(&request)
            .expect("accept assignment"),
    );
    let queued = supervisor.next_queued().expect("queued execution");
    assert!(!queued.cancellation().is_canceled());

    let changed_basis = SubmitAttemptRequest::new(
        AssignmentId::from_bytes([0x17; 16]).expect("assignment"),
        epoch,
        request.lineage(),
        request.attempt(),
        resources(2, 2048, 4096),
        request.retention(),
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    )
    .expect("changed execution basis");
    let foreign = CancelAttemptExecutionRequest::new(&changed_basis, execution)
        .expect("foreign cancellation request");
    assert_eq!(
        supervisor
            .cancel_attempt_execution(&foreign)
            .expect("foreign cancellation response")
            .disposition(),
        CancelAttemptExecutionDisposition::NotCurrent
    );
    assert!(!queued.cancellation().is_canceled());

    let exact = CancelAttemptExecutionRequest::new(&request, execution)
        .expect("exact cancellation request");
    assert_eq!(
        supervisor
            .cancel_attempt_execution(&exact)
            .expect("exact cancellation response")
            .disposition(),
        CancelAttemptExecutionDisposition::Canceled
    );
    assert!(queued.cancellation().is_canceled());
    assert_eq!(supervisor.active_count(), 1);
    assert_eq!(
        supervisor
            .stage_and_reconcile_cancellation(&queued)
            .expect("worker exit acknowledgment"),
        CancellationOutcome::AlreadyCanceled
    );
    assert_eq!(supervisor.active_count(), 0);
}

#[test]
fn runtime_dedup_is_lineage_scoped_and_requires_an_exact_execution_basis() {
    let epoch = daemon_epoch(0x28);
    let mut supervisor = LocalExecutorSupervisor::new(
        MemoryAssignmentLedger::default(),
        AllowAllAttemptAdmission,
        epoch,
        ExecutorCapacity::new(4, 8, 16_384, 32_768, 64).expect("capacity"),
    );
    let first = request_in_lineage(
        0x15,
        0x35,
        0x11,
        epoch,
        resources(1, 2048, 4096),
        ExecutionRetentionIntent::RetainOnFailure,
    );
    let first_execution = accepted_execution(
        &supervisor
            .submit_attempt(&first)
            .expect("accept first lineage"),
    );

    let other_lineage = request_in_lineage(
        0x16,
        0x35,
        0x12,
        epoch,
        first.resources(),
        first.retention(),
    );
    let other_execution = accepted_execution(
        &supervisor
            .submit_attempt(&other_lineage)
            .expect("same attempt is independent in another lineage"),
    );
    assert_ne!(other_execution, first_execution);

    let changed_resources = request_in_lineage(
        0x17,
        0x35,
        0x11,
        epoch,
        resources(2, 2048, 4096),
        first.retention(),
    );
    assert_eq!(
        supervisor
            .submit_attempt(&changed_resources)
            .expect("changed resources are a stable incompatibility")
            .disposition(),
        SubmitAttemptDisposition::Rejected {
            reason: ExecutorRejection::Incompatible
        }
    );

    let changed_retention = request_in_lineage(
        0x18,
        0x35,
        0x11,
        epoch,
        first.resources(),
        ExecutionRetentionIntent::RetainAlways,
    );
    assert_eq!(
        supervisor
            .submit_attempt(&changed_retention)
            .expect("changed retention is a stable incompatibility")
            .disposition(),
        SubmitAttemptDisposition::Rejected {
            reason: ExecutorRejection::Incompatible
        }
    );
}

#[test]
fn execution_quanta_are_enforced_as_a_per_execution_capability() {
    let epoch = daemon_epoch(0x29);
    let mut supervisor = LocalExecutorSupervisor::new(
        MemoryAssignmentLedger::default(),
        AllowAllAttemptAdmission,
        epoch,
        ExecutorCapacity::new(1, 2, 4096, 8192, 31).expect("capacity"),
    );
    let request = SubmitAttemptRequest::new(
        AssignmentId::from_bytes([0x19; 16]).expect("assignment"),
        epoch,
        lineage(0x11),
        attempt(0x39),
        AttemptResourceLimits::new(1, 1024, 2048, 32).expect("resources"),
        ExecutionRetentionIntent::RetainOnFailure,
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    )
    .expect("request");
    assert_eq!(
        supervisor
            .submit_attempt(&request)
            .expect("quanta rejection")
            .disposition(),
        SubmitAttemptDisposition::Rejected {
            reason: ExecutorRejection::Incompatible
        }
    );
    assert_eq!(supervisor.active_count(), 0);
}

#[test]
fn completion_and_cancellation_races_are_idempotent() {
    let epoch = daemon_epoch(0x22);
    let capacity = ExecutorCapacity::new(2, 4, 8192, 16384, 64).expect("capacity");
    let mut supervisor = LocalExecutorSupervisor::new(
        MemoryAssignmentLedger::default(),
        AllowAllAttemptAdmission,
        epoch,
        capacity,
    );
    let completed_request = request(0x21, 0x41, epoch, resources(1, 2048, 4096));
    let completed_response = supervisor
        .submit_attempt(&completed_request)
        .expect("accepted completion fixture");
    let completed_execution = accepted_execution(&completed_response);
    let completed_observation = observation(0x72);
    let completed_queued = supervisor.next_queued().expect("queued completion fixture");
    assert_eq!(
        supervisor
            .stage_observation_publication(&completed_queued, completed_observation, None)
            .expect("stage completion fixture"),
        ObservationPublicationOutcome::Staged
    );
    assert_eq!(
        supervisor
            .complete_execution(
                execution_key(&completed_request),
                completed_execution,
                completed_observation,
            )
            .expect("first completion"),
        CompletionOutcome::Completed
    );
    assert_eq!(
        supervisor
            .complete_execution(
                execution_key(&completed_request),
                completed_execution,
                completed_observation,
            )
            .expect("completion replay"),
        CompletionOutcome::AlreadyCompleted
    );
    assert!(matches!(
        supervisor.complete_execution(
            execution_key(&completed_request),
            completed_execution,
            observation(0x73),
        ),
        Err(LocalExecutorError::ConflictingCompletion)
    ));
    assert_eq!(
        supervisor
            .cancel_execution(execution_key(&completed_request), completed_execution)
            .expect("cancel completed execution"),
        CancellationOutcome::AlreadyCompleted {
            observation: completed_observation
        }
    );
    let completed_retry = request(0x22, 0x41, epoch, resources(1, 2048, 4096));
    assert_eq!(
        supervisor
            .submit_attempt(&completed_retry)
            .expect("completed attempt replay")
            .disposition(),
        SubmitAttemptDisposition::AlreadyCompleted {
            observation: completed_observation
        }
    );

    let canceled_request = request(0x23, 0x42, epoch, resources(1, 2048, 4096));
    let canceled_response = supervisor
        .submit_attempt(&canceled_request)
        .expect("accepted cancellation fixture");
    let canceled_execution = accepted_execution(&canceled_response);
    assert_eq!(
        supervisor
            .cancel_execution(execution_key(&canceled_request), canceled_execution)
            .expect("cancel execution"),
        CancellationOutcome::Canceled
    );
    assert_eq!(supervisor.queued_count(), 0);
    assert_eq!(
        supervisor
            .cancel_execution(execution_key(&canceled_request), canceled_execution)
            .expect("cancel replay"),
        CancellationOutcome::AlreadyCanceled
    );
    assert_eq!(
        supervisor
            .complete_execution(
                execution_key(&canceled_request),
                canceled_execution,
                observation(0x74),
            )
            .expect("late completion"),
        CompletionOutcome::Canceled
    );
    let replacement = request(0x24, 0x42, epoch, resources(1, 2048, 4096));
    assert!(matches!(
        supervisor
            .submit_attempt(&replacement)
            .expect("replacement after cancellation")
            .disposition(),
        SubmitAttemptDisposition::Accepted { .. }
    ));
}

#[test]
fn finding_candidate_root_is_staged_atomically_and_preserved_by_completion() {
    let epoch = daemon_epoch(0x2d);
    let request = request(0x4d, 0x6d, epoch, resources(1, 1024, 2048));
    let mut supervisor = LocalExecutorSupervisor::new(
        MemoryAssignmentLedger::default(),
        AllowAllAttemptAdmission,
        epoch,
        ExecutorCapacity::new(1, 1, 2048, 4096, 64).expect("capacity"),
    );
    let execution = accepted_execution(
        &supervisor
            .submit_attempt(&request)
            .expect("finding attempt accepted"),
    );
    let queued = supervisor.next_queued().expect("finding attempt queued");
    let observation = observation(0x8d);
    let candidate = finding_candidate(0x9d);

    assert_eq!(
        supervisor
            .stage_observation_publication(&queued, observation, Some(candidate))
            .expect("stage observation and finding candidate"),
        ObservationPublicationOutcome::Staged
    );
    assert_eq!(
        supervisor
            .stage_observation_publication(&queued, observation, None)
            .expect("weaker observation staging preserves stronger root"),
        ObservationPublicationOutcome::AlreadyStaged
    );
    assert_eq!(
        supervisor
            .complete_execution(execution_key(&request), execution, observation)
            .expect("complete finding attempt"),
        CompletionOutcome::Completed
    );

    let status_request =
        GetAttemptExecutionRequest::new(&request, execution).expect("finding status request");
    let status = supervisor
        .get_attempt_execution(&status_request)
        .expect("completed finding status");
    assert_eq!(
        status.disposition(),
        GetAttemptExecutionDisposition::Completed { observation }
    );
    assert_eq!(status.finding_candidate(), Some(candidate));

    let checkpoint_request = CheckpointAttemptExecutionRequest::new(&request, execution)
        .expect("completed finding checkpoint request");
    assert_eq!(
        supervisor
            .checkpoint_attempt_execution(&checkpoint_request)
            .expect("completed finding checkpoint response")
            .finding_candidate(),
        Some(candidate)
    );

    let cancel_request = CancelAttemptExecutionRequest::new(&request, execution)
        .expect("completed finding cancellation request");
    assert_eq!(
        supervisor
            .cancel_attempt_execution(&cancel_request)
            .expect("completed finding cancellation response")
            .finding_candidate(),
        Some(candidate)
    );

    let mut ledger = supervisor.into_ledger();
    assert!(matches!(
        ledger
            .load_attempt(execution_key(&request))
            .expect("load completed finding state"),
        Some(AttemptRuntimeState::Completed {
            observation: retained_observation,
            finding_candidate: CompletedFindingCandidate::Pending(retained_candidate),
            ..
        }) if retained_observation == observation && retained_candidate == candidate
    ));
    let mut roots = Vec::new();
    let summary = ledger
        .acquire_retention_fence()
        .expect("acquire finding retention fence")
        .visit_roots(&mut |root| {
            roots.push(root);
            Ok(())
        })
        .expect("visit completed finding roots");
    assert_eq!(summary.finding_candidate_roots(), 1);
    assert!(roots.contains(&AssignmentRetentionRoot::FindingCandidate(candidate)));
}

#[test]
fn rejection_preflight_is_stable_and_does_not_consume_capacity() {
    let epoch = daemon_epoch(0x23);
    let calls = Cell::new(0_u32);
    let validator = |_: &SubmitAttemptRequest| {
        calls.set(calls.get() + 1);
        Err(ExecutorRejection::UnavailableInput)
    };
    let mut supervisor = LocalExecutorSupervisor::new(
        MemoryAssignmentLedger::default(),
        validator,
        epoch,
        ExecutorCapacity::new(1, 1, 2048, 0, 64).expect("capacity"),
    );
    let unavailable = request(0x31, 0x51, epoch, resources(1, 1024, 0));
    let first = supervisor
        .submit_attempt(&unavailable)
        .expect("unavailable response");
    assert_eq!(
        first.disposition(),
        SubmitAttemptDisposition::Rejected {
            reason: ExecutorRejection::UnavailableInput
        }
    );
    assert_eq!(
        supervisor
            .submit_attempt(&unavailable)
            .expect("stable unavailable replay"),
        first
    );
    assert_eq!(calls.get(), 1);
    assert_eq!(supervisor.active_count(), 0);

    let wrong_epoch = request(0x32, 0x52, daemon_epoch(0x24), resources(1, 1024, 0));
    assert_eq!(
        supervisor
            .submit_attempt(&wrong_epoch)
            .expect("wrong epoch response")
            .disposition(),
        SubmitAttemptDisposition::Rejected {
            reason: ExecutorRejection::Unauthorized
        }
    );
    assert_eq!(calls.get(), 1);
}

#[test]
fn response_publication_failure_never_abandons_prepared_work() {
    for failure in [PublishFailure::BeforeStore, PublishFailure::AfterStore] {
        let epoch = daemon_epoch(match failure {
            PublishFailure::BeforeStore => 0x25,
            PublishFailure::AfterStore => 0x26,
        });
        let ledger = FailingPublishLedger {
            inner: MemoryAssignmentLedger::default(),
            failure: Some(failure),
        };
        let mut supervisor = LocalExecutorSupervisor::new(
            ledger,
            AllowAllAttemptAdmission,
            epoch,
            ExecutorCapacity::new(1, 1, 2048, 4096, 64).expect("capacity"),
        );
        let request = request(0x35, 0x55, epoch, resources(1, 1024, 2048));
        assert!(matches!(
            supervisor.submit_attempt(&request),
            Err(LocalExecutorError::Ledger(InjectedFailure))
        ));
        assert_eq!(supervisor.active_count(), 1);
        let queued = supervisor
            .next_queued()
            .expect("prepared work remains queued");
        assert_eq!(queued.request(), &request);

        let retry = supervisor
            .submit_attempt(&request)
            .expect("retry observes durable or running state");
        match failure {
            PublishFailure::BeforeStore => assert_eq!(
                retry.disposition(),
                SubmitAttemptDisposition::AlreadyRunning {
                    execution: queued.execution()
                }
            ),
            PublishFailure::AfterStore => assert_eq!(
                retry.disposition(),
                SubmitAttemptDisposition::Accepted {
                    execution: queued.execution()
                }
            ),
        }
        assert_eq!(supervisor.active_count(), 1);
        assert!(supervisor.next_queued().is_none());
    }
}

#[test]
fn compare_exchange_failures_reconcile_running_completion_and_cancellation() {
    for failure in [CasFailure::BeforeStore, CasFailure::AfterStore] {
        let epoch = daemon_epoch(match failure {
            CasFailure::BeforeStore => 0x40,
            CasFailure::AfterStore => 0x41,
        });
        let ledger = FailingCasLedger::new(failure, 1);
        let mut supervisor = LocalExecutorSupervisor::new(
            ledger,
            AllowAllAttemptAdmission,
            epoch,
            ExecutorCapacity::new(1, 1, 2048, 4096, 64).expect("capacity"),
        );
        let request = request(0x60, 0x70, epoch, resources(1, 1024, 2048));
        assert!(matches!(
            supervisor.submit_attempt(&request),
            Err(LocalExecutorError::Ledger(InjectedFailure))
        ));
        assert_eq!(
            supervisor.active_count(),
            usize::from(matches!(failure, CasFailure::AfterStore))
        );
        let retry = supervisor
            .submit_attempt(&request)
            .expect("running transition retry");
        match failure {
            CasFailure::BeforeStore => {
                assert!(matches!(
                    retry.disposition(),
                    SubmitAttemptDisposition::Accepted { .. }
                ));
            }
            CasFailure::AfterStore => {
                assert!(matches!(
                    retry.disposition(),
                    SubmitAttemptDisposition::AlreadyRunning { .. }
                ));
            }
        }
        assert_eq!(supervisor.active_count(), 1);
    }

    for failure in [CasFailure::BeforeStore, CasFailure::AfterStore] {
        let epoch = daemon_epoch(match failure {
            CasFailure::BeforeStore => 0x42,
            CasFailure::AfterStore => 0x43,
        });
        let ledger = FailingCasLedger::new(failure, 3);
        let mut supervisor = LocalExecutorSupervisor::new(
            ledger,
            AllowAllAttemptAdmission,
            epoch,
            ExecutorCapacity::new(1, 1, 2048, 4096, 64).expect("capacity"),
        );
        let request = request(0x61, 0x71, epoch, resources(1, 1024, 2048));
        let execution = accepted_execution(
            &supervisor
                .submit_attempt(&request)
                .expect("completion fixture accepted"),
        );
        let observation = observation(0x78);
        let queued = supervisor.next_queued().expect("queued completion fixture");
        assert_eq!(
            supervisor
                .stage_observation_publication(&queued, observation, None)
                .expect("stage completion fixture"),
            ObservationPublicationOutcome::Staged
        );
        assert!(matches!(
            supervisor.complete_execution(execution_key(&request), execution, observation),
            Err(LocalExecutorError::Ledger(InjectedFailure))
        ));
        assert_eq!(
            supervisor.active_count(),
            usize::from(matches!(failure, CasFailure::BeforeStore))
        );
        assert_eq!(
            supervisor
                .complete_execution(execution_key(&request), execution, observation)
                .expect("completion transition retry"),
            if matches!(failure, CasFailure::BeforeStore) {
                CompletionOutcome::Completed
            } else {
                CompletionOutcome::AlreadyCompleted
            }
        );
        assert_eq!(supervisor.active_count(), 0);
    }

    for failure in [CasFailure::BeforeStore, CasFailure::AfterStore] {
        let epoch = daemon_epoch(match failure {
            CasFailure::BeforeStore => 0x44,
            CasFailure::AfterStore => 0x45,
        });
        let ledger = FailingCasLedger::new(failure, 2);
        let mut supervisor = LocalExecutorSupervisor::new(
            ledger,
            AllowAllAttemptAdmission,
            epoch,
            ExecutorCapacity::new(1, 1, 2048, 4096, 64).expect("capacity"),
        );
        let request = request(0x62, 0x72, epoch, resources(1, 1024, 2048));
        let execution = accepted_execution(
            &supervisor
                .submit_attempt(&request)
                .expect("cancellation fixture accepted"),
        );
        assert!(matches!(
            supervisor.cancel_execution(execution_key(&request), execution),
            Err(LocalExecutorError::Ledger(InjectedFailure))
        ));
        assert_eq!(
            supervisor.active_count(),
            usize::from(matches!(failure, CasFailure::BeforeStore))
        );
        assert_eq!(
            supervisor
                .cancel_execution(execution_key(&request), execution)
                .expect("cancellation transition retry"),
            if matches!(failure, CasFailure::BeforeStore) {
                CancellationOutcome::Canceled
            } else {
                CancellationOutcome::AlreadyCanceled
            }
        );
        assert_eq!(supervisor.active_count(), 0);
    }

    for failure in [CasFailure::BeforeStore, CasFailure::AfterStore] {
        let epoch = daemon_epoch(match failure {
            CasFailure::BeforeStore => 0x46,
            CasFailure::AfterStore => 0x47,
        });
        let ledger = FailingCasLedger::new(failure, 2);
        let mut supervisor = LocalExecutorSupervisor::new(
            ledger,
            AllowAllAttemptAdmission,
            epoch,
            ExecutorCapacity::new(1, 1, 2048, 4096, 64).expect("capacity"),
        );
        let request = request(0x63, 0x73, epoch, resources(1, 1024, 2048));
        supervisor
            .submit_attempt(&request)
            .expect("terminal fixture accepted");
        let queued = supervisor.next_queued().expect("queued terminal fixture");

        assert!(matches!(
            supervisor.stage_and_reconcile_terminal_failure(&queued),
            Err(LocalExecutorError::Ledger(InjectedFailure))
        ));
        assert_eq!(
            supervisor.active_count(),
            usize::from(matches!(failure, CasFailure::BeforeStore))
        );
        assert_eq!(
            supervisor
                .stage_and_reconcile_terminal_failure(&queued)
                .expect("terminal transition retry"),
            if matches!(failure, CasFailure::BeforeStore) {
                TerminalFailureOutcome::Failed
            } else {
                TerminalFailureOutcome::AlreadyFailed
            }
        );
        assert_eq!(supervisor.active_count(), 0);
        assert_eq!(supervisor.queued_count(), 0);
    }
}

#[test]
fn completion_validation_is_fail_closed_by_default() {
    let epoch = daemon_epoch(0x27);
    let validator = |_: &SubmitAttemptRequest| Ok(());
    let mut supervisor = LocalExecutorSupervisor::new(
        MemoryAssignmentLedger::default(),
        validator,
        epoch,
        ExecutorCapacity::new(1, 1, 2048, 4096, 64).expect("capacity"),
    );
    let request = request(0x36, 0x56, epoch, resources(1, 1024, 2048));
    let response = supervisor
        .submit_attempt(&request)
        .expect("accepted execution");
    let execution = accepted_execution(&response);
    let queued = supervisor.next_queued().expect("queued execution");
    assert_eq!(
        supervisor
            .stage_observation_publication(&queued, observation(0x76), None)
            .expect("stage invalid completion"),
        ObservationPublicationOutcome::Staged
    );
    assert!(matches!(
        supervisor.complete_execution(execution_key(&request), execution, observation(0x76)),
        Err(LocalExecutorError::CompletionValidation {
            reason: CompletionValidationFailure::Incompatible
        })
    ));
    assert_eq!(supervisor.active_count(), 1);
    assert!(matches!(
        supervisor
            .ledger()
            .load_attempt(execution_key(&request))
            .expect("publishing state"),
        Some(AttemptRuntimeState::Publishing { .. })
    ));
}

#[test]
fn durable_completions_are_reauthenticated_or_discarded_before_reuse() {
    let first_epoch = daemon_epoch(0x2a);
    let completed_request = request(0x37, 0x57, first_epoch, resources(1, 1024, 2048));
    let completed_observation = observation(0x77);
    let completed_ledger = |assignment_byte: u8| {
        let request = request(assignment_byte, 0x57, first_epoch, resources(1, 1024, 2048));
        let mut supervisor = LocalExecutorSupervisor::new(
            MemoryAssignmentLedger::default(),
            AllowAllAttemptAdmission,
            first_epoch,
            ExecutorCapacity::new(1, 1, 2048, 4096, 64).expect("capacity"),
        );
        let execution = accepted_execution(
            &supervisor
                .submit_attempt(&request)
                .expect("completion fixture accepted"),
        );
        let queued = supervisor.next_queued().expect("queued completion fixture");
        assert_eq!(
            supervisor
                .stage_observation_publication(&queued, completed_observation, None)
                .expect("stage completion fixture"),
            ObservationPublicationOutcome::Staged
        );
        assert_eq!(
            supervisor
                .complete_execution(execution_key(&request), execution, completed_observation)
                .expect("completion fixture published"),
            CompletionOutcome::Completed
        );
        supervisor.into_ledger()
    };

    let second_epoch = daemon_epoch(0x2b);
    let unavailable_request = SubmitAttemptRequest::new(
        AssignmentId::from_bytes([0x38; 16]).expect("assignment"),
        second_epoch,
        completed_request.lineage(),
        completed_request.attempt(),
        completed_request.resources(),
        completed_request.retention(),
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    )
    .expect("unavailable request");
    let mut unavailable = LocalExecutorSupervisor::new(
        completed_ledger(0x37),
        CompletionValidator(Err(CompletionValidationFailure::UnavailableInput)),
        second_epoch,
        ExecutorCapacity::new(1, 1, 2048, 4096, 64).expect("capacity"),
    );
    assert_eq!(
        unavailable
            .submit_attempt(&unavailable_request)
            .expect("unavailable completion rejection")
            .disposition(),
        SubmitAttemptDisposition::Rejected {
            reason: ExecutorRejection::UnavailableInput
        }
    );
    assert!(matches!(
        unavailable
            .ledger()
            .load_attempt(execution_key(&unavailable_request))
            .expect("completed acceleration remains"),
        Some(AttemptRuntimeState::Completed { .. })
    ));

    let unauthorized_request = SubmitAttemptRequest::new(
        AssignmentId::from_bytes([0x3b; 16]).expect("assignment"),
        second_epoch,
        completed_request.lineage(),
        completed_request.attempt(),
        completed_request.resources(),
        completed_request.retention(),
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    )
    .expect("unauthorized request");
    let mut unauthorized = LocalExecutorSupervisor::new(
        completed_ledger(0x3c),
        CompletionValidator(Err(CompletionValidationFailure::Unauthorized)),
        second_epoch,
        ExecutorCapacity::new(1, 1, 2048, 4096, 64).expect("capacity"),
    );
    assert_eq!(
        unauthorized
            .submit_attempt(&unauthorized_request)
            .expect("unauthorized completion rejection")
            .disposition(),
        SubmitAttemptDisposition::Rejected {
            reason: ExecutorRejection::Unauthorized
        }
    );
    assert!(matches!(
        unauthorized
            .ledger()
            .load_attempt(execution_key(&unauthorized_request))
            .expect("unauthorized completion remains"),
        Some(AttemptRuntimeState::Completed { .. })
    ));

    let incompatible_request = SubmitAttemptRequest::new(
        AssignmentId::from_bytes([0x39; 16]).expect("assignment"),
        second_epoch,
        completed_request.lineage(),
        completed_request.attempt(),
        completed_request.resources(),
        completed_request.retention(),
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    )
    .expect("incompatible request");
    let mut incompatible = LocalExecutorSupervisor::new(
        completed_ledger(0x3a),
        CompletionValidator(Err(CompletionValidationFailure::Incompatible)),
        second_epoch,
        ExecutorCapacity::new(1, 1, 2048, 4096, 64).expect("capacity"),
    );
    assert!(matches!(
        incompatible
            .submit_attempt(&incompatible_request)
            .expect("invalid acceleration is replaced")
            .disposition(),
        SubmitAttemptDisposition::Accepted { .. }
    ));
    assert_eq!(incompatible.active_count(), 1);
    assert!(matches!(
        incompatible
            .ledger()
            .load_attempt(execution_key(&incompatible_request))
            .expect("replacement running state"),
        Some(AttemptRuntimeState::Running { .. })
    ));
}

#[test]
fn durable_restart_replaces_stale_running_and_preserves_completion() {
    let directory = tempfile::tempdir().expect("ledger tempdir");
    let first_epoch = daemon_epoch(0x31);
    let capacity = ExecutorCapacity::new(1, 2, 4096, 8192, 64).expect("capacity");
    let attempt_request = request(0x41, 0x61, first_epoch, resources(1, 2048, 4096));
    let first_response = {
        let ledger = DirectoryAssignmentLedger::open(directory.path()).expect("open first ledger");
        let mut supervisor =
            LocalExecutorSupervisor::new(ledger, AllowAllAttemptAdmission, first_epoch, capacity);
        supervisor
            .submit_attempt(&attempt_request)
            .expect("first accepted execution")
    };
    let first_execution = accepted_execution(&first_response);

    let second_epoch = daemon_epoch(0x32);
    let replacement_request = request(0x42, 0x61, second_epoch, resources(1, 2048, 4096));
    let completed_observation = observation(0x75);
    {
        let ledger =
            DirectoryAssignmentLedger::open(directory.path()).expect("open restarted ledger");
        let mut supervisor =
            LocalExecutorSupervisor::new(ledger, AllowAllAttemptAdmission, second_epoch, capacity);
        assert_eq!(
            supervisor
                .submit_attempt(&attempt_request)
                .expect("old exact assignment replay"),
            first_response
        );
        let replacement_response = supervisor
            .submit_attempt(&replacement_request)
            .expect("replace stale running execution");
        let replacement_execution = accepted_execution(&replacement_response);
        assert_ne!(replacement_execution, first_execution);
        let replacement_queued = supervisor.next_queued().expect("queued replacement");
        assert_eq!(
            supervisor
                .stage_observation_publication(&replacement_queued, completed_observation, None)
                .expect("stage durable completion"),
            ObservationPublicationOutcome::Staged
        );
        assert_eq!(
            supervisor
                .complete_execution(
                    execution_key(&replacement_request),
                    replacement_execution,
                    completed_observation,
                )
                .expect("durable completion"),
            CompletionOutcome::Completed
        );
    }

    let third_epoch = daemon_epoch(0x33);
    let completed_request = request(0x43, 0x61, third_epoch, resources(1, 2048, 4096));
    let ledger = DirectoryAssignmentLedger::open(directory.path()).expect("open completed ledger");
    let mut supervisor =
        LocalExecutorSupervisor::new(ledger, AllowAllAttemptAdmission, third_epoch, capacity);
    assert_eq!(
        supervisor
            .submit_attempt(&completed_request)
            .expect("completed restart replay")
            .disposition(),
        SubmitAttemptDisposition::AlreadyCompleted {
            observation: completed_observation
        }
    );
    assert_eq!(supervisor.active_count(), 0);
}

#[test]
fn restart_recovers_publishing_without_losing_the_expected_observation() {
    let first_epoch = daemon_epoch(0x34);
    let capacity = ExecutorCapacity::new(1, 1, 2048, 4096, 64).expect("capacity");
    let first_request = request(0x44, 0x62, first_epoch, resources(1, 1024, 2048));
    let expected_observation = observation(0x79);
    let ledger = {
        let mut supervisor = LocalExecutorSupervisor::new(
            MemoryAssignmentLedger::default(),
            AllowAllAttemptAdmission,
            first_epoch,
            capacity,
        );
        let execution = accepted_execution(
            &supervisor
                .submit_attempt(&first_request)
                .expect("accept first incarnation"),
        );
        let queued = supervisor.next_queued().expect("queued first incarnation");
        assert_eq!(queued.execution(), execution);
        assert_eq!(
            supervisor
                .stage_observation_publication(&queued, expected_observation, None)
                .expect("persist publication root"),
            ObservationPublicationOutcome::Staged
        );
        supervisor.into_ledger()
    };

    let second_epoch = daemon_epoch(0x35);
    let completed_request = request(0x45, 0x62, second_epoch, resources(1, 1024, 2048));
    let mut completed =
        LocalExecutorSupervisor::new(ledger, AllowAllAttemptAdmission, second_epoch, capacity);
    assert_eq!(
        completed
            .submit_attempt(&completed_request)
            .expect("promote complete publication")
            .disposition(),
        SubmitAttemptDisposition::AlreadyCompleted {
            observation: expected_observation
        }
    );
    assert_eq!(completed.active_count(), 0);

    let recovery_epoch = daemon_epoch(0x36);
    let recovery_request = request(0x46, 0x63, recovery_epoch, resources(1, 1024, 2048));
    let recovery_ledger = {
        let mut supervisor = LocalExecutorSupervisor::new(
            MemoryAssignmentLedger::default(),
            AllowAllAttemptAdmission,
            first_epoch,
            capacity,
        );
        supervisor
            .submit_attempt(&request(0x47, 0x63, first_epoch, resources(1, 1024, 2048)))
            .expect("accept recovery fixture");
        let queued = supervisor.next_queued().expect("queued recovery fixture");
        supervisor
            .stage_observation_publication(&queued, expected_observation, None)
            .expect("persist incomplete publication root");
        supervisor.into_ledger()
    };
    let mut recovery = LocalExecutorSupervisor::new(
        recovery_ledger,
        CompletionValidator(Err(CompletionValidationFailure::UnavailableInput)),
        recovery_epoch,
        capacity,
    );
    assert!(matches!(
        recovery
            .submit_attempt(&recovery_request)
            .expect("admit exact recovery")
            .disposition(),
        SubmitAttemptDisposition::Accepted { .. }
    ));
    let queued = recovery.next_queued().expect("queued recovery incarnation");
    assert!(matches!(
        recovery.stage_observation_publication(&queued, observation(0x7a), None),
        Err(LocalExecutorError::ConflictingCompletion)
    ));
    assert!(matches!(
        recovery
            .ledger()
            .load_attempt(execution_key(&recovery_request))
            .expect("retained publication root"),
        Some(AttemptRuntimeState::Publishing {
            observation,
            ..
        }) if observation == expected_observation
    ));
}

#[test]
fn capacity_configuration_rejects_unusable_limits() {
    assert_eq!(
        ExecutorCapacity::new(0, 1, 1, 0, 1),
        Err(ExecutorCapacityError::ZeroConcurrentExecutions)
    );
    assert_eq!(
        ExecutorCapacity::new(1, 0, 1, 0, 1),
        Err(ExecutorCapacityError::ZeroVcpus)
    );
    assert_eq!(
        ExecutorCapacity::new(1, 1, 0, 0, 1),
        Err(ExecutorCapacityError::ZeroResidentBytes)
    );
    assert_eq!(
        ExecutorCapacity::new(1, 1, 1, 0, 0),
        Err(ExecutorCapacityError::ZeroExecutionQuanta)
    );
}

#[derive(Clone, Copy, Debug)]
enum PublishFailure {
    BeforeStore,
    AfterStore,
}

struct CompletionValidator(Result<(), CompletionValidationFailure>);

impl AttemptAdmissionValidator for CompletionValidator {
    fn validate(&self, _request: &SubmitAttemptRequest) -> Result<(), ExecutorRejection> {
        Ok(())
    }

    fn validate_completion(
        &self,
        _request: &SubmitAttemptRequest,
        _observation: ObservationId,
    ) -> Result<(), CompletionValidationFailure> {
        self.0
    }

    fn validate_completion_artifacts(
        &self,
        _request: &SubmitAttemptRequest,
        _observation: ObservationId,
        _finding_candidate: Option<FindingCandidateBundleId>,
    ) -> Result<(), CompletionValidationFailure> {
        self.0
    }

    fn validate_retained_completion(
        &self,
        _lineage: CampaignLineageId,
        _attempt: AttemptId,
        _observation: ObservationId,
        _finding_candidate: Option<FindingCandidateBundleId>,
    ) -> Result<(), CompletionValidationFailure> {
        self.0
    }
}

#[derive(Clone, Copy)]
struct SelectedSavepointAdmission {
    source_attempt: AttemptId,
}

impl AttemptAdmissionValidator for SelectedSavepointAdmission {
    fn validate(&self, _request: &SubmitAttemptRequest) -> Result<(), ExecutorRejection> {
        Ok(())
    }

    fn validate_execution_scope(
        &self,
        _request: &SubmitAttemptRequest,
    ) -> Result<(), ExecutorRejection> {
        Ok(())
    }

    fn selected_savepoint_source_attempt(
        &self,
        request: &SubmitAttemptRequest,
    ) -> Result<Option<AttemptId>, ExecutorRejection> {
        Ok(matches!(
            request.start_mode(),
            AttemptStartMode::SelectedSavepoint { .. }
        )
        .then_some(self.source_attempt))
    }
}

#[derive(Debug)]
struct InjectedFailure;

#[derive(Clone, Copy, Debug)]
enum CasFailure {
    BeforeStore,
    AfterStore,
}

struct FailingCasLedger {
    inner: MemoryAssignmentLedger,
    failure: CasFailure,
    fail_on_call: u32,
    calls: u32,
}

impl FailingCasLedger {
    fn new(failure: CasFailure, fail_on_call: u32) -> Self {
        Self {
            inner: MemoryAssignmentLedger::default(),
            failure,
            fail_on_call,
            calls: 0,
        }
    }
}

impl AssignmentLedger for FailingCasLedger {
    type Error = InjectedFailure;

    fn load_assignment(
        &self,
        assignment: AssignmentId,
    ) -> Result<Option<AssignmentRecord>, Self::Error> {
        match self.inner.load_assignment(assignment) {
            Ok(record) => Ok(record),
            Err(never) => match never {},
        }
    }

    fn publish_assignment(
        &mut self,
        record: &AssignmentRecord,
    ) -> Result<AssignmentPublish, Self::Error> {
        match self.inner.publish_assignment(record) {
            Ok(outcome) => Ok(outcome),
            Err(never) => match never {},
        }
    }

    fn load_attempt(
        &self,
        key: AttemptExecutionKey,
    ) -> Result<Option<AttemptRuntimeState>, Self::Error> {
        match self.inner.load_attempt(key) {
            Ok(state) => Ok(state),
            Err(never) => match never {},
        }
    }

    fn compare_exchange_attempt(
        &mut self,
        key: AttemptExecutionKey,
        expected: Option<AttemptRuntimeState>,
        next: Option<AttemptRuntimeState>,
    ) -> Result<AttemptStateCas, Self::Error> {
        self.calls += 1;
        if self.calls == self.fail_on_call {
            if matches!(self.failure, CasFailure::AfterStore) {
                match self.inner.compare_exchange_attempt(key, expected, next) {
                    Ok(_) => {}
                    Err(never) => match never {},
                }
            }
            return Err(InjectedFailure);
        }
        match self.inner.compare_exchange_attempt(key, expected, next) {
            Ok(outcome) => Ok(outcome),
            Err(never) => match never {},
        }
    }

    fn visit_attempt_states(
        &self,
        visitor: &mut dyn FnMut(AttemptExecutionKey, AttemptRuntimeState),
    ) -> Result<(), Self::Error> {
        match self.inner.visit_attempt_states(visitor) {
            Ok(()) => Ok(()),
            Err(never) => match never {},
        }
    }

    fn visit_observation_roots(
        &self,
        visitor: &mut dyn FnMut(ObservationId),
    ) -> Result<(), Self::Error> {
        match self.inner.visit_observation_roots(visitor) {
            Ok(()) => Ok(()),
            Err(never) => match never {},
        }
    }

    fn visit_checkpoint_roots(
        &self,
        visitor: &mut dyn FnMut(ExactCheckpointId),
    ) -> Result<(), Self::Error> {
        match self.inner.visit_checkpoint_roots(visitor) {
            Ok(()) => Ok(()),
            Err(never) => match never {},
        }
    }
}

struct FailingPublishLedger {
    inner: MemoryAssignmentLedger,
    failure: Option<PublishFailure>,
}

impl AssignmentLedger for FailingPublishLedger {
    type Error = InjectedFailure;

    fn load_assignment(
        &self,
        assignment: AssignmentId,
    ) -> Result<Option<AssignmentRecord>, Self::Error> {
        match self.inner.load_assignment(assignment) {
            Ok(record) => Ok(record),
            Err(never) => match never {},
        }
    }

    fn publish_assignment(
        &mut self,
        record: &AssignmentRecord,
    ) -> Result<AssignmentPublish, Self::Error> {
        match self.failure.take() {
            Some(PublishFailure::BeforeStore) => Err(InjectedFailure),
            Some(PublishFailure::AfterStore) => {
                match self.inner.publish_assignment(record) {
                    Ok(_) => {}
                    Err(never) => match never {},
                }
                Err(InjectedFailure)
            }
            None => match self.inner.publish_assignment(record) {
                Ok(outcome) => Ok(outcome),
                Err(never) => match never {},
            },
        }
    }

    fn load_attempt(
        &self,
        key: AttemptExecutionKey,
    ) -> Result<Option<AttemptRuntimeState>, Self::Error> {
        match self.inner.load_attempt(key) {
            Ok(state) => Ok(state),
            Err(never) => match never {},
        }
    }

    fn compare_exchange_attempt(
        &mut self,
        key: AttemptExecutionKey,
        expected: Option<AttemptRuntimeState>,
        next: Option<AttemptRuntimeState>,
    ) -> Result<AttemptStateCas, Self::Error> {
        match self.inner.compare_exchange_attempt(key, expected, next) {
            Ok(outcome) => Ok(outcome),
            Err(never) => match never {},
        }
    }

    fn visit_attempt_states(
        &self,
        visitor: &mut dyn FnMut(AttemptExecutionKey, AttemptRuntimeState),
    ) -> Result<(), Self::Error> {
        match self.inner.visit_attempt_states(visitor) {
            Ok(()) => Ok(()),
            Err(never) => match never {},
        }
    }

    fn visit_observation_roots(
        &self,
        visitor: &mut dyn FnMut(ObservationId),
    ) -> Result<(), Self::Error> {
        match self.inner.visit_observation_roots(visitor) {
            Ok(()) => Ok(()),
            Err(never) => match never {},
        }
    }

    fn visit_checkpoint_roots(
        &self,
        visitor: &mut dyn FnMut(ExactCheckpointId),
    ) -> Result<(), Self::Error> {
        match self.inner.visit_checkpoint_roots(visitor) {
            Ok(()) => Ok(()),
            Err(never) => match never {},
        }
    }
}

fn accepted_execution(response: &SubmitAttemptResponse) -> ExecutionId {
    match response.disposition() {
        SubmitAttemptDisposition::Accepted { execution } => execution,
        other => panic!("expected accepted execution, got {other:?}"),
    }
}

fn execution_key(request: &SubmitAttemptRequest) -> AttemptExecutionKey {
    AttemptExecutionKey::for_request(request)
}

fn request(
    assignment_byte: u8,
    attempt_byte: u8,
    epoch: DaemonEpoch,
    resources: AttemptResourceLimits,
) -> SubmitAttemptRequest {
    request_in_lineage(
        assignment_byte,
        attempt_byte,
        0x11,
        epoch,
        resources,
        ExecutionRetentionIntent::RetainOnFailure,
    )
}

fn request_in_lineage(
    assignment_byte: u8,
    attempt_byte: u8,
    lineage_byte: u8,
    epoch: DaemonEpoch,
    resources: AttemptResourceLimits,
    retention: ExecutionRetentionIntent,
) -> SubmitAttemptRequest {
    SubmitAttemptRequest::new(
        AssignmentId::from_bytes([assignment_byte; 16]).expect("assignment"),
        epoch,
        lineage(lineage_byte),
        attempt(attempt_byte),
        resources,
        retention,
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    )
    .expect("request")
}

fn capture_request(
    assignment_byte: u8,
    attempt_byte: u8,
    epoch: DaemonEpoch,
    resources: AttemptResourceLimits,
    configuration: ConfigurationArtifactId,
) -> SubmitAttemptRequest {
    SubmitAttemptRequest::new(
        AssignmentId::from_bytes([assignment_byte; 16]).expect("assignment"),
        epoch,
        lineage(0x11),
        attempt(attempt_byte),
        resources,
        ExecutionRetentionIntent::RetainOnFailure,
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    )
    .and_then(|assignment| {
        SubmitAttemptRequest::new_capture_materialized_start(assignment, configuration)
    })
    .expect("capture request")
}

fn savepoint_capture_request(
    assignment_byte: u8,
    attempt_byte: u8,
    epoch: DaemonEpoch,
    resources: AttemptResourceLimits,
    request: CampaignFactId,
    configuration: ConfigurationArtifactId,
) -> SubmitAttemptRequest {
    SubmitAttemptRequest::new(
        AssignmentId::from_bytes([assignment_byte; 16]).expect("assignment"),
        epoch,
        lineage(0x11),
        attempt(attempt_byte),
        resources,
        ExecutionRetentionIntent::RetainOnFailure,
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    )
    .and_then(|assignment| {
        SubmitAttemptRequest::new_savepoint_capture(assignment, request, configuration)
    })
    .expect("savepoint capture request")
}

// crucible-lint: allow rust-allow -- the fixture exposes every selected-savepoint identity independently.
#[allow(clippy::too_many_arguments)]
fn selected_savepoint_request(
    assignment_byte: u8,
    attempt_byte: u8,
    epoch: DaemonEpoch,
    resources: AttemptResourceLimits,
    snapshot_byte: u8,
    selection: CampaignFactId,
    request: CampaignFactId,
) -> SubmitAttemptRequest {
    let snapshot = CampaignSnapshotId::parse(&format!(
        "crucible.campaign.snapshot@campaign-snapshot.3.{}",
        encode_hex(&[snapshot_byte; 32])
    ))
    .expect("campaign snapshot");
    SubmitAttemptRequest::new(
        AssignmentId::from_bytes([assignment_byte; 16]).expect("assignment"),
        epoch,
        lineage(0x11),
        attempt(attempt_byte),
        resources,
        ExecutionRetentionIntent::RetainOnFailure,
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    )
    .and_then(|assignment| {
        SubmitAttemptRequest::new_selected_savepoint(assignment, snapshot, selection, request)
    })
    .expect("selected savepoint request")
}

fn lineage(byte: u8) -> CampaignLineageId {
    CampaignLineageId::parse(&typed_content_id(
        "crucible.campaign.lineage",
        "campaign-fact",
        1,
        byte,
    ))
    .expect("lineage")
}

fn attempt(byte: u8) -> AttemptId {
    AttemptId::parse(&typed_content_id(
        "crucible.campaign.attempt",
        "campaign-fact",
        9,
        byte,
    ))
    .expect("attempt")
}

fn configuration(byte: u8) -> ConfigurationArtifactId {
    ConfigurationArtifactId::parse(&typed_content_id(
        "crucible.campaign.configuration-artifact",
        "configuration",
        1,
        byte,
    ))
    .expect("configuration")
}

fn campaign_fact(byte: u8) -> CampaignFactId {
    CampaignFactId::parse(&format!(
        "crucible.campaign.fact@campaign-fact.{}.{}",
        crucible_campaign::CampaignRecordKind::Fact.schema_version(),
        encode_hex(&[byte; 32])
    ))
    .expect("campaign fact")
}

fn resources(vcpus: u32, resident: u64, disk: u64) -> AttemptResourceLimits {
    AttemptResourceLimits::new(vcpus, resident, disk, 32).expect("resources")
}

fn daemon_epoch(byte: u8) -> DaemonEpoch {
    DaemonEpoch::from_bytes([byte; 16]).expect("daemon epoch")
}

fn observation(byte: u8) -> ObservationId {
    ObservationId::parse(&typed_content_id(
        "crucible.campaign.observation",
        "observation",
        crucible_campaign::CampaignRecordKind::Observation.schema_version(),
        byte,
    ))
    .expect("observation")
}

fn finding_candidate(byte: u8) -> FindingCandidateBundleId {
    FindingCandidateBundleId::parse(&format!(
        "crucible.campaign.finding-candidate-bundle@finding.7.{}",
        encode_hex(&[byte; 32])
    ))
    .expect("finding candidate")
}

fn checkpoint(byte: u8) -> ExactCheckpointId {
    ExactCheckpointId::parse(&format!(
        "crucible.executor.exact-checkpoint-root@exact-manifest.5.{}",
        encode_hex(&[byte; 32])
    ))
    .expect("checkpoint")
}

fn typed_content_id(tag: &str, kind: &str, schema_version: u32, byte: u8) -> String {
    format!("{tag}@{kind}.{schema_version}.{}", encode_hex(&[byte; 32]))
}

fn promote_paused<L, V>(
    supervisor: &mut LocalExecutorSupervisor<L, V>,
    key: AttemptExecutionKey,
    execution: ExecutionId,
    raw: ExactCheckpointId,
    promoted: ExactCheckpointId,
) where
    L: AssignmentLedger,
    L::Error: std::fmt::Debug,
    V: AttemptAdmissionValidator,
{
    assert_eq!(
        supervisor
            .stage_checkpoint_promotion(key, execution, raw, promoted)
            .expect("stage paused checkpoint promotion"),
        CheckpointPromotionStageOutcome::Staged
    );
    assert_eq!(
        supervisor
            .complete_checkpoint_promotion(key, execution, raw, promoted)
            .expect("complete paused checkpoint promotion"),
        CheckpointPromotionCompletionOutcome::Promoted
    );
}

#[test]
fn raw_paused_and_promoting_reject_submit_and_resume_until_promoted() {
    let epoch = daemon_epoch(0xaa);
    let capacity = ExecutorCapacity::new(1, 2, 4096, 8192, 64).expect("capacity");
    let mut supervisor = LocalExecutorSupervisor::new(
        MemoryAssignmentLedger::default(),
        AllowAllAttemptAdmission,
        epoch,
        capacity,
    );
    let initial = request(0xaa, 0xbb, epoch, resources(1, 2048, 4096));
    let key = execution_key(&initial);
    let prior_execution = accepted_execution(
        &supervisor
            .submit_attempt(&initial)
            .expect("accept initial execution"),
    );
    let queued = supervisor.next_queued().expect("queued execution");
    supervisor
        .checkpoint_attempt_execution(
            &CheckpointAttemptExecutionRequest::new(&initial, prior_execution)
                .expect("checkpoint request"),
        )
        .expect("request checkpoint");
    let raw_root = checkpoint(0xc1);
    let promoted_root = checkpoint(0xc2);
    assert_eq!(
        supervisor
            .stage_checkpoint_publication(&queued, raw_root)
            .expect("stage raw root"),
        CheckpointPublicationOutcome::Staged
    );
    assert_eq!(
        supervisor
            .complete_checkpoint(&queued, raw_root)
            .expect("complete raw pause"),
        CheckpointCompletionOutcome::Paused
    );

    // Raw paused record rejects submit and resume with retryable NotCurrentPromotionPending
    // without modifying the durable record or losing its promotion basis.
    let raw_submit = request(0xab, 0xbb, epoch, resources(1, 2048, 4096));
    assert_eq!(
        supervisor
            .submit_attempt(&raw_submit)
            .expect("submit during raw pause")
            .disposition(),
        SubmitAttemptDisposition::NotCurrentPromotionPending
    );
    let raw_resume_assignment = request(0xac, 0xbb, epoch, resources(1, 2048, 4096));
    let raw_resume =
        ResumeAttemptExecutionRequest::new(&raw_resume_assignment, prior_execution, raw_root)
            .expect("raw resume request");
    assert_eq!(
        supervisor
            .resume_attempt_execution(&raw_resume)
            .expect("resume during raw pause")
            .disposition(),
        ResumeAttemptExecutionDisposition::NotCurrentPromotionPending
    );
    assert!(matches!(
        supervisor.ledger().load_attempt(key).expect("load raw pause"),
        Some(AttemptRuntimeState::Paused {
            checkpoint,
            phase: PausedCheckpointPhase::Raw,
            promotion_basis: Some(_),
            ..
        }) if checkpoint == raw_root
    ));

    // Staged CheckpointPromoting also rejects submit and resume with NotCurrentPromotionPending.
    assert_eq!(
        supervisor
            .stage_checkpoint_promotion(key, prior_execution, raw_root, promoted_root)
            .expect("stage promotion"),
        CheckpointPromotionStageOutcome::Staged
    );
    let promoting_submit = request(0xad, 0xbb, epoch, resources(1, 2048, 4096));
    assert_eq!(
        supervisor
            .submit_attempt(&promoting_submit)
            .expect("submit during promotion")
            .disposition(),
        SubmitAttemptDisposition::NotCurrentPromotionPending
    );
    let promoting_resume_assignment = request(0xae, 0xbb, epoch, resources(1, 2048, 4096));
    let promoting_resume =
        ResumeAttemptExecutionRequest::new(&promoting_resume_assignment, prior_execution, raw_root)
            .expect("promoting resume request");
    assert_eq!(
        supervisor
            .resume_attempt_execution(&promoting_resume)
            .expect("resume during promotion")
            .disposition(),
        ResumeAttemptExecutionDisposition::NotCurrentPromotionPending
    );

    // Completing promotion transitions to Paused(Promoted) and unlocks AlreadyPaused + Accepted.
    assert_eq!(
        supervisor
            .complete_checkpoint_promotion(key, prior_execution, raw_root, promoted_root)
            .expect("complete promotion"),
        CheckpointPromotionCompletionOutcome::Promoted
    );
    assert!(matches!(
        supervisor
            .ledger()
            .load_attempt(key)
            .expect("load promoted pause"),
        Some(AttemptRuntimeState::Paused {
            checkpoint,
            phase: PausedCheckpointPhase::Promoted,
            promotion_basis: None,
            ..
        }) if checkpoint == promoted_root
    ));
    let promoted_submit = request(0xaf, 0xbb, epoch, resources(1, 2048, 4096));
    assert_eq!(
        supervisor
            .submit_attempt(&promoted_submit)
            .expect("submit after promotion")
            .disposition(),
        SubmitAttemptDisposition::AlreadyPaused {
            execution: prior_execution,
            checkpoint: promoted_root,
        }
    );
    let promoted_resume_assignment = request(0xb0, 0xbb, epoch, resources(1, 2048, 4096));
    let promoted_resume = ResumeAttemptExecutionRequest::new(
        &promoted_resume_assignment,
        prior_execution,
        promoted_root,
    )
    .expect("promoted resume request");
    assert!(matches!(
        supervisor
            .resume_attempt_execution(&promoted_resume)
            .expect("resume promoted root")
            .disposition(),
        ResumeAttemptExecutionDisposition::Accepted { .. }
    ));
}

fn encode_hex(bytes: &[u8]) -> String {
    aos_core::digest::encode_hex(bytes)
}
