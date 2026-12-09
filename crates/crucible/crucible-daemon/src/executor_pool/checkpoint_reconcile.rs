//! Work-result dispatch, finding capture staging, and checkpoint publication reconciliation.

use super::*;

pub(super) fn reconcile_work_result<L, V, W>(
    shared: &SharedExecutor<L, V>,
    store: &CampaignExecutorStore,
    work: crate::AttemptWorkResult<W>,
) -> Option<AttemptExecutionDisposition>
where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator,
{
    let (queued, result) = work.into_parts();
    let cancellation = queued.cancellation().clone();
    let execution = queued.execution();
    let work = crate::AttemptWorkResult::new(queued, result);
    record_phase("preflight-begin", execution, &cancellation);
    let preflight = prepare_attempt_result(store, &shared.checkpoints, work);
    crate::crucible_execution::record_execution_phase_diagnostic(
        "preflight-return",
        format_args!(
            "execution={execution:?} canceled={} ok={}",
            cancellation.is_canceled(),
            preflight.is_ok()
        ),
    );
    let prepared = match preflight {
        Ok(prepared) => prepared,
        Err(AttemptResultPreparationError::Worker { queued, failure }) => {
            reconcile_worker_failure(shared, *queued, failure);
            return None;
        }
        Err(AttemptResultPreparationError::Candidate {
            mut pending,
            mut source,
        }) => {
            let mut backoff = RetryBackoff::new();
            loop {
                if pending.queued().cancellation().is_canceled() {
                    let (queued, _) = pending.into_parts();
                    reconcile_worker_failure(shared, queued, AttemptWorkerFailure::Canceled(()));
                    return Some(AttemptExecutionDisposition::Canceled);
                }
                if source.executor_rejection() != ExecutorRejection::UnavailableInput {
                    let (queued, _) = pending.into_parts();
                    reconcile_worker_failure(
                        shared,
                        queued,
                        AttemptWorkerFailure::Terminal(source),
                    );
                    return Some(AttemptExecutionDisposition::Failed);
                }
                if !backoff.sleep_or_exhaust_cancellable(pending.queued().cancellation()) {
                    let (queued, _) = pending.into_parts();
                    reconcile_worker_failure(
                        shared,
                        queued,
                        AttemptWorkerFailure::Terminal(source),
                    );
                    return Some(AttemptExecutionDisposition::Failed);
                }
                increment(&shared.counters.publication_retries);
                record_retained_publication(
                    shared,
                    "preflight-unavailable-input",
                    pending.queued().cancellation(),
                );
                match retry_pending_attempt_result::<W>(store, *pending) {
                    Ok(prepared) => {
                        break PreparedAttemptWorkResult::Observation(Box::new(prepared));
                    }
                    Err(AttemptResultPreparationError::Candidate {
                        pending: next,
                        source: next_source,
                    }) => {
                        pending = next;
                        source = next_source;
                    }
                    Err(AttemptResultPreparationError::Worker { queued, failure }) => {
                        reconcile_worker_failure(shared, *queued, failure);
                        return None;
                    }
                    Err(AttemptResultPreparationError::Checkpoint { pending, source }) => {
                        let (queued, _) = pending.into_parts();
                        reconcile_worker_failure(
                            shared,
                            queued,
                            AttemptWorkerFailure::Terminal(source),
                        );
                        return Some(AttemptExecutionDisposition::Failed);
                    }
                }
            }
        }
        Err(AttemptResultPreparationError::Checkpoint {
            mut pending,
            mut source,
        }) => {
            let mut backoff = RetryBackoff::new();
            loop {
                if pending.queued().cancellation().is_canceled() {
                    let (queued, _) = pending.into_parts();
                    reconcile_worker_failure(shared, queued, AttemptWorkerFailure::Canceled(()));
                    return Some(AttemptExecutionDisposition::Canceled);
                }
                if !source.is_retryable()
                    || !backoff.sleep_or_exhaust_cancellable(pending.queued().cancellation())
                {
                    let (queued, _) = pending.into_parts();
                    reconcile_worker_failure(
                        shared,
                        queued,
                        AttemptWorkerFailure::Terminal(source),
                    );
                    return Some(AttemptExecutionDisposition::Failed);
                }
                increment(&shared.counters.publication_retries);
                match retry_pending_checkpoint_result::<W>(&shared.checkpoints, *pending) {
                    Ok(prepared) => {
                        break PreparedAttemptWorkResult::ExactCheckpoint(Box::new(prepared));
                    }
                    Err(AttemptResultPreparationError::Checkpoint {
                        pending: next,
                        source: next_source,
                    }) => {
                        pending = next;
                        source = next_source;
                    }
                    Err(AttemptResultPreparationError::Worker { queued, failure }) => {
                        reconcile_worker_failure(shared, *queued, failure);
                        return None;
                    }
                    Err(AttemptResultPreparationError::Candidate { pending, source }) => {
                        let (queued, _) = pending.into_parts();
                        reconcile_worker_failure(
                            shared,
                            queued,
                            AttemptWorkerFailure::Terminal(source),
                        );
                        return Some(AttemptExecutionDisposition::Failed);
                    }
                }
            }
        }
    };

    let prepared = match prepared {
        PreparedAttemptWorkResult::Observation(prepared) => *prepared,
        PreparedAttemptWorkResult::ExactCheckpoint(prepared) => {
            return Some(reconcile_checkpoint_result(shared, *prepared));
        }
    };

    let (prepared, journaled) =
        match stage_finding_replay_captures_before_journal(shared, store, prepared) {
            CaptureRootDisposition::Prepared {
                prepared,
                journaled,
            } => (*prepared, journaled),
            CaptureRootDisposition::Finished(disposition) => return Some(disposition),
        };

    let prepared = if journaled {
        prepared
    } else {
        match journal_before_stage(shared, prepared) {
            Some(prepared) => prepared,
            None => return Some(AttemptExecutionDisposition::Failed),
        }
    };

    Some(reconcile_prepared_result(shared, store, prepared))
}

enum CaptureRootDisposition {
    Prepared {
        prepared: Box<PreparedAttemptResult>,
        journaled: bool,
    },
    Finished(AttemptExecutionDisposition),
}

fn stage_finding_replay_captures_before_journal<L, V>(
    shared: &SharedExecutor<L, V>,
    store: &CampaignExecutorStore,
    mut prepared: PreparedAttemptResult,
) -> CaptureRootDisposition
where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator,
{
    let capture_inputs = match prepared.production_replay_capture_inputs() {
        Ok(inputs) => inputs,
        Err(source) => return stop_capture_handoff(shared, prepared, source),
    };
    let captures = match capture_inputs.map(FindingReplayCaptureStore::prepare_set) {
        Some(Ok(captures)) => Some(captures),
        Some(Err(source)) => return stop_capture_handoff(shared, prepared, source),
        None => None,
    };
    let Some(config) = &shared.prepared_results else {
        if captures.is_none() {
            return CaptureRootDisposition::Prepared {
                prepared: Box::new(prepared),
                journaled: false,
            };
        }
        return stop_capture_handoff(
            shared,
            prepared,
            crate::PreparedSemanticResultCodecError::Inconsistent {
                component: "finding replay capture requires prepared-result journal",
            },
        );
    };

    let guard = if captures.is_some() {
        let mut backoff = RetryBackoff::new();
        Some(loop {
            if prepared.queued().cancellation().is_canceled() {
                abort_prepared(shared, prepared);
                return CaptureRootDisposition::Finished(AttemptExecutionDisposition::Canceled);
            }
            match store.acquire_finding_replay_publication_guard() {
                Ok(guard) => break guard,
                Err(source)
                    if source.executor_rejection() == ExecutorRejection::UnavailableInput
                        && backoff
                            .sleep_or_exhaust_cancellable(prepared.queued().cancellation()) =>
                {
                    increment(&shared.counters.publication_retries);
                }
                Err(source) => return stop_capture_handoff(shared, prepared, source),
            }
        })
    } else {
        None
    };

    if let (Some(guard), Some(captures)) = (&guard, &captures) {
        let mut backoff = RetryBackoff::new();
        loop {
            if prepared.queued().cancellation().is_canceled() {
                abort_prepared(shared, prepared);
                return CaptureRootDisposition::Finished(AttemptExecutionDisposition::Canceled);
            }
            match FindingReplayCaptureStore::publish_set(guard, captures) {
                Ok(()) => break,
                Err(source)
                    if source.is_retryable()
                        && backoff
                            .sleep_or_exhaust_cancellable(prepared.queued().cancellation()) =>
                {
                    increment(&shared.counters.publication_retries);
                }
                Err(source) => {
                    return stop_capture_handoff(shared, prepared, source);
                }
            }
        }
    }

    if let Some(captures) = &captures
        && let Err(source) = prepared.bind_production_replay_captures(captures.references())
    {
        drop(guard);
        return stop_capture_handoff(shared, prepared, source);
    }

    let mut stage_journal_backoff = RetryBackoff::new();
    let mut prepared = loop {
        if prepared.queued().cancellation().is_canceled() {
            drop(guard);
            abort_prepared(shared, prepared);
            return CaptureRootDisposition::Finished(AttemptExecutionDisposition::Canceled);
        }
        match stage_prepared_attempt_result_journal(
            &config.namespace,
            config.maximum_payload_bytes,
            prepared,
        ) {
            Ok((journaled, _)) => break journaled,
            Err(error)
                if matches!(error.source.as_ref(), PreparedResultJournalError::Io { .. })
                    && stage_journal_backoff
                        .sleep_or_exhaust_cancellable(error.prepared.queued().cancellation()) =>
            {
                prepared = *error.prepared;
                increment(&shared.counters.publication_retries);
                record_retained_publication(shared, "journal-io", prepared.queued().cancellation());
            }
            Err(error) => {
                drop(guard);
                match (*error.prepared).into_queued_without_journal() {
                    Ok(queued) => reconcile_worker_failure(
                        shared,
                        queued,
                        AttemptWorkerFailure::Terminal(*error.source),
                    ),
                    Err(prepared) => retain_forever(shared, prepared),
                }
                return CaptureRootDisposition::Finished(AttemptExecutionDisposition::Failed);
            }
        }
    };

    let mut stage_ledger_backoff = RetryBackoff::new();
    loop {
        if prepared.queued().cancellation().is_canceled() {
            drop(guard);
            abort_prepared(shared, prepared);
            return CaptureRootDisposition::Finished(AttemptExecutionDisposition::Canceled);
        }
        record_queued_phase("journal-stage-begin", prepared.queued());
        let mut executor = lock_or_retain(shared, &prepared);
        match stage_prepared_attempt_result(executor.supervisor_mut(), prepared) {
            Ok(AttemptResultStageOutcome::Publish(staged)) => {
                drop(executor);
                prepared = (*staged).into_prepared();
                record_queued_phase("journal-stage-return", prepared.queued());
                break;
            }
            Ok(AttemptResultStageOutcome::Finished { prepared, outcome }) => {
                drop(executor);
                drop(guard);
                cleanup_prepared_journal(shared, *prepared);
                record_outcome(shared, outcome);
                shared.notify_attempt_completed();
                return CaptureRootDisposition::Finished(worker_reconcile_disposition(outcome));
            }
            Err(error) if supervisor_error_is_retryable(&error.source) => {
                prepared = *error.prepared;
                drop(executor);
                if !stage_ledger_backoff
                    .sleep_or_exhaust_cancellable(prepared.queued().cancellation())
                {
                    drop(guard);
                    abort_prepared(shared, prepared);
                    return CaptureRootDisposition::Finished(AttemptExecutionDisposition::Failed);
                }
                increment(&shared.counters.publication_retries);
                record_retained_publication(
                    shared,
                    "journal-stage-ledger",
                    prepared.queued().cancellation(),
                );
            }
            Err(error) => {
                prepared = *error.prepared;
                let execution = prepared.queued().execution();
                log_terminal_publication_failure(execution, "journal staging", &error.source);
                drop(executor);
                drop(guard);
                fail_prepared(shared, prepared);
                return CaptureRootDisposition::Finished(AttemptExecutionDisposition::Failed);
            }
        }
    }

    record_queued_phase("journal-commit-begin", prepared.queued());
    let mut commit_backoff = RetryBackoff::new();
    loop {
        match prepared.commit_staged_journal() {
            Ok(journaled) => {
                drop(guard);
                record_queued_phase("journal-commit-return", journaled.queued());
                return CaptureRootDisposition::Prepared {
                    prepared: Box::new(journaled),
                    journaled: true,
                };
            }
            Err(error)
                if matches!(error.source.as_ref(), PreparedResultJournalError::Io { .. })
                    && commit_backoff.sleep_or_exhaust() =>
            {
                prepared = *error.prepared;
                increment(&shared.counters.publication_retries);
                record_retained_publication(shared, "journal-io", prepared.queued().cancellation());
            }
            Err(error) => retain_forever(shared, (error.prepared, guard)),
        }
    }
}

fn stop_capture_handoff<L, V, E>(
    shared: &SharedExecutor<L, V>,
    prepared: PreparedAttemptResult,
    source: E,
) -> CaptureRootDisposition
where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator,
{
    match prepared.into_queued_without_journal() {
        Ok(queued) => {
            reconcile_worker_failure(shared, queued, AttemptWorkerFailure::Terminal(source));
        }
        Err(prepared) => retain_forever(shared, prepared),
    }
    CaptureRootDisposition::Finished(AttemptExecutionDisposition::Failed)
}

fn journal_before_stage<L, V>(
    shared: &SharedExecutor<L, V>,
    mut prepared: PreparedAttemptResult,
) -> Option<PreparedAttemptResult>
where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator,
{
    let Some(config) = &shared.prepared_results else {
        return Some(prepared);
    };
    let mut backoff = RetryBackoff::new();
    loop {
        if prepared.queued().cancellation().is_canceled() {
            abort_prepared(shared, prepared);
            return None;
        }
        match journal_prepared_attempt_result(
            &config.namespace,
            config.maximum_payload_bytes,
            prepared,
        ) {
            Ok((journaled, _)) => return Some(journaled),
            Err(error) => {
                if matches!(error.source.as_ref(), PreparedResultJournalError::Io { .. })
                    && backoff.sleep_or_exhaust_cancellable(error.prepared.queued().cancellation())
                {
                    prepared = *error.prepared;
                    increment(&shared.counters.publication_retries);
                    continue;
                }
                match (*error.prepared).into_queued_without_journal() {
                    Ok(queued) => {
                        reconcile_worker_failure(
                            shared,
                            queued,
                            AttemptWorkerFailure::Terminal(*error.source),
                        );
                    }
                    Err(prepared) => retain_forever(shared, prepared),
                }
                return None;
            }
        }
    }
}

pub(super) fn reconcile_prepared_result<L, V>(
    shared: &SharedExecutor<L, V>,
    store: &CampaignExecutorStore,
    prepared: PreparedAttemptResult,
) -> AttemptExecutionDisposition
where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator,
{
    let execution = prepared.queued().execution();
    let cancellation = prepared.queued().cancellation().clone();
    record_phase("stage-begin", execution, &cancellation);
    let staged = match stage_prepared(shared, prepared) {
        StageDisposition::Publish(staged) => staged,
        StageDisposition::Finished(disposition) => return disposition,
    };
    record_phase("stage-return-publish-begin", execution, &cancellation);
    let published = match publish_staged(shared, store, staged) {
        PublishDisposition::Published(published) => *published,
        PublishDisposition::Finished(disposition) => return disposition,
    };
    record_phase("publish-return-append-begin", execution, &cancellation);
    let disposition = reconcile_published(shared, published);
    crate::crucible_execution::record_execution_phase_diagnostic(
        "append-return",
        format_args!(
            "execution={execution:?} canceled={} disposition={disposition:?}",
            cancellation.is_canceled()
        ),
    );
    disposition
}

fn reconcile_checkpoint_result<L, V>(
    shared: &SharedExecutor<L, V>,
    mut prepared: PreparedCheckpointResult,
) -> AttemptExecutionDisposition
where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator,
{
    let mut stage_backoff = RetryBackoff::new();
    let mut staged = loop {
        if prepared.queued().cancellation().is_canceled() {
            abort_checkpoint(
                shared,
                CheckpointResultAbortToken::Prepared(Box::new(prepared)),
            );
            return AttemptExecutionDisposition::Canceled;
        }
        let mut executor = lock_or_retain(shared, &prepared);
        match stage_prepared_checkpoint_result(executor.supervisor_mut(), prepared) {
            Ok(CheckpointResultStageOutcome::Publish(staged)) => break staged,
            Ok(CheckpointResultStageOutcome::Finished {
                prepared,
                checkpoint,
                outcome,
            }) => {
                drop(executor);
                retire_native_checkpoint_source(shared, prepared.native_retirement());
                record_checkpoint_stage_outcome(shared, checkpoint, outcome);
                shared.notify_attempt_completed();
                return checkpoint_stage_disposition(checkpoint, outcome);
            }
            Err(error) if supervisor_error_is_retryable(&error.source) => {
                prepared = *error.prepared;
                drop(executor);
                if !stage_backoff.sleep_or_exhaust_cancellable(prepared.queued().cancellation()) {
                    abort_checkpoint(
                        shared,
                        CheckpointResultAbortToken::Prepared(Box::new(prepared)),
                    );
                    return AttemptExecutionDisposition::Failed;
                }
                increment(&shared.counters.publication_retries);
            }
            Err(error) => {
                drop(executor);
                abort_checkpoint(shared, CheckpointResultAbortToken::Prepared(error.prepared));
                return AttemptExecutionDisposition::Failed;
            }
        }
    };

    let mut publish_backoff = RetryBackoff::new();
    let mut published = loop {
        if staged.queued().cancellation().is_canceled() {
            abort_checkpoint(shared, CheckpointResultAbortToken::Staged(staged));
            return AttemptExecutionDisposition::Canceled;
        }
        match publish_staged_checkpoint_result(&shared.checkpoints, *staged) {
            Ok(published) => break Box::new(published),
            Err(error)
                if error.source.is_retryable()
                    && publish_backoff
                        .sleep_or_exhaust_cancellable(error.staged.queued().cancellation()) =>
            {
                staged = error.staged;
                increment(&shared.counters.publication_retries);
            }
            Err(error) => {
                abort_checkpoint(shared, CheckpointResultAbortToken::Staged(error.staged));
                return AttemptExecutionDisposition::Failed;
            }
        }
    };

    let mut reconcile_backoff = RetryBackoff::new();
    loop {
        if published.queued().cancellation().is_canceled() {
            abort_checkpoint(shared, CheckpointResultAbortToken::Published(published));
            return AttemptExecutionDisposition::Canceled;
        }
        let key = AttemptExecutionKey::for_request(published.queued().request());
        let checkpoint = published.root();
        let mut executor = lock_or_retain(shared, &published);
        match reconcile_published_checkpoint_result(executor.supervisor_mut(), *published) {
            Ok(crate::CheckpointCompletionOutcome::Paused)
            | Ok(crate::CheckpointCompletionOutcome::AlreadyPaused) => {
                increment(&shared.counters.checkpoints_paused);
                drop(executor);
                if !observe_paused_checkpoint(shared, checkpoint) {
                    shared.notify_attempt_completed();
                    return AttemptExecutionDisposition::ExactCheckpoint(checkpoint);
                }
                enqueue_paused_checkpoint_promotion(shared, key);
                shared.notify_attempt_completed();
                return AttemptExecutionDisposition::ExactCheckpoint(checkpoint);
            }
            Ok(crate::CheckpointCompletionOutcome::NotCurrent) => {
                drop(executor);
                increment(&shared.counters.checkpoints_discarded);
                shared.notify_attempt_completed();
                return AttemptExecutionDisposition::Failed;
            }
            Err(error) if supervisor_error_is_retryable(&error.source) => {
                published = error.published;
                drop(executor);
                if !reconcile_backoff
                    .sleep_or_exhaust_cancellable(published.queued().cancellation())
                {
                    abort_checkpoint(shared, CheckpointResultAbortToken::Published(published));
                    return AttemptExecutionDisposition::Failed;
                }
                increment(&shared.counters.publication_retries);
            }
            Err(error) => {
                drop(executor);
                abort_checkpoint(
                    shared,
                    CheckpointResultAbortToken::Published(error.published),
                );
                return AttemptExecutionDisposition::Failed;
            }
        }
    }
}

fn checkpoint_stage_disposition(
    checkpoint: ExactCheckpointId,
    outcome: CheckpointPublicationOutcome,
) -> AttemptExecutionDisposition {
    match outcome {
        CheckpointPublicationOutcome::AlreadyPaused => {
            AttemptExecutionDisposition::ExactCheckpoint(checkpoint)
        }
        CheckpointPublicationOutcome::NotCurrent
        | CheckpointPublicationOutcome::Staged
        | CheckpointPublicationOutcome::AlreadyStaged => AttemptExecutionDisposition::Failed,
    }
}

fn enqueue_paused_checkpoint_promotion<L, V>(
    shared: &SharedExecutor<L, V>,
    key: AttemptExecutionKey,
) where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator,
{
    if shared.promotion_worker_count == 0 {
        return;
    }
    let mut backoff = RetryBackoff::new();
    loop {
        if shared.state.load(Ordering::Acquire) != POOL_RUNNING {
            return;
        }
        let executor = match shared.executor.lock() {
            Ok(executor) => executor,
            Err(poisoned) => {
                drop(poisoned.into_inner());
                shared.fail_closed();
                return;
            }
        };
        shared.bump_ownership_revision();
        match executor
            .supervisor()
            .paused_checkpoint_promotion_recovery(key)
        {
            Ok(Some(recovery)) => {
                drop(executor);
                shared.promotions.enqueue(
                    shared,
                    crate::CheckpointPromotionRestartWork::Paused(recovery),
                );
                return;
            }
            Ok(None) => return,
            Err(error) if supervisor_error_is_retryable(&error) => {
                drop(executor);
                if !backoff.sleep_or_exhaust() {
                    increment(&shared.counters.promotion_failures);
                    return;
                }
                increment(&shared.counters.promotion_retries);
            }
            Err(_) => {
                increment(&shared.counters.promotion_failures);
                return;
            }
        }
    }
}

fn abort_checkpoint<L, V>(shared: &SharedExecutor<L, V>, mut token: CheckpointResultAbortToken)
where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator,
{
    let native_retirement = token.native_retirement();
    let mut backoff = RetryBackoff::new();
    loop {
        let mut executor = lock_or_retain(shared, &token);
        match abort_checkpoint_result(executor.supervisor_mut(), token) {
            Ok(_) => {
                drop(executor);
                retire_native_checkpoint_source(shared, native_retirement);
                increment(&shared.counters.checkpoints_discarded);
                increment(&shared.counters.terminal_stops);
                shared.notify_attempt_completed();
                return;
            }
            Err(error) if supervisor_error_is_retryable(&error.source) => {
                token = error.token;
                drop(executor);
                if !backoff.sleep_or_exhaust() {
                    retain_forever(shared, token);
                }
                increment(&shared.counters.publication_retries);
            }
            Err(error) => {
                drop(executor);
                retain_forever(shared, error.token);
            }
        }
    }
}

pub(super) fn retire_native_checkpoint_source<L, V>(
    shared: &SharedExecutor<L, V>,
    retirement: Option<ProductionExactCheckpointRetirement>,
) where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator,
{
    let Some(retirement) = retirement else {
        return;
    };
    let mut backoff = RetryBackoff::new();
    loop {
        match retire_production_exact_checkpoint_catalog(&retirement) {
            Ok(_) => return,
            Err(error) if error.is_retryable() && backoff.sleep_or_exhaust() => {
                increment(&shared.counters.publication_retries);
            }
            Err(_) => retain_forever(shared, retirement),
        }
    }
}

fn record_checkpoint_stage_outcome<L, V>(
    shared: &SharedExecutor<L, V>,
    checkpoint: ExactCheckpointId,
    outcome: crate::CheckpointPublicationOutcome,
) {
    match outcome {
        crate::CheckpointPublicationOutcome::AlreadyPaused => {
            increment(&shared.counters.checkpoints_paused);
            let _ = observe_paused_checkpoint(shared, checkpoint);
        }
        crate::CheckpointPublicationOutcome::NotCurrent => {
            increment(&shared.counters.checkpoints_discarded);
        }
        crate::CheckpointPublicationOutcome::Staged
        | crate::CheckpointPublicationOutcome::AlreadyStaged => {
            shared.poison();
        }
    }
}

fn observe_paused_checkpoint<L, V>(
    shared: &SharedExecutor<L, V>,
    checkpoint: ExactCheckpointId,
) -> bool {
    let Some(observer) = shared.checkpoint_observer.as_ref() else {
        return true;
    };
    if observer.checkpoint_paused(checkpoint).is_err() {
        shared.poison();
        return false;
    }
    true
}

pub(super) fn observe_promoted_checkpoint<L, V>(
    shared: &SharedExecutor<L, V>,
    source: ExactCheckpointId,
    promoted: ExactCheckpointId,
) -> bool {
    let Some(observer) = shared.checkpoint_observer.as_ref() else {
        return true;
    };
    if observer.checkpoint_promoted(source, promoted).is_err() {
        shared.poison();
        return false;
    }
    true
}
