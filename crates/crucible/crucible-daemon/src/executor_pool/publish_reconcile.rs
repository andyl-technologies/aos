//! Staged/published attempt reconciliation, abort cleanup, and worker panic handling.

use super::*;

pub(super) enum StageDisposition {
    Publish(Box<StagedAttemptResult>),
    Finished(AttemptExecutionDisposition),
}

pub(super) enum PublishDisposition {
    Published(Box<PublishedAttemptResult>),
    Finished(AttemptExecutionDisposition),
}

pub(super) fn stage_prepared<L, V>(
    shared: &SharedExecutor<L, V>,
    mut prepared: PreparedAttemptResult,
) -> StageDisposition
where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator,
{
    let mut backoff = RetryBackoff::new();
    loop {
        if prepared.queued().cancellation().is_canceled() {
            abort_prepared(shared, prepared);
            return StageDisposition::Finished(AttemptExecutionDisposition::Canceled);
        }
        let mut executor = lock_or_retain(shared, &prepared);
        match stage_prepared_attempt_result(executor.supervisor_mut(), prepared) {
            Ok(AttemptResultStageOutcome::Publish(staged)) => {
                return StageDisposition::Publish(staged);
            }
            Ok(AttemptResultStageOutcome::Finished { prepared, outcome }) => {
                drop(executor);
                cleanup_prepared_journal(shared, *prepared);
                record_outcome(shared, outcome);
                shared.notify_attempt_completed();
                return StageDisposition::Finished(worker_reconcile_disposition(outcome));
            }
            Err(error) if supervisor_error_is_retryable(&error.source) => {
                prepared = *error.prepared;
                drop(executor);
                if !backoff.sleep_or_exhaust_cancellable(prepared.queued().cancellation()) {
                    abort_prepared(shared, prepared);
                    return StageDisposition::Finished(AttemptExecutionDisposition::Failed);
                }
                increment(&shared.counters.publication_retries);
                record_retained_publication(
                    shared,
                    "stage-ledger",
                    prepared.queued().cancellation(),
                );
            }
            Err(error) => {
                prepared = *error.prepared;
                let execution = prepared.queued().execution();
                log_terminal_publication_failure(execution, "staging", &error.source);
                drop(executor);
                fail_prepared(shared, prepared);
                return StageDisposition::Finished(AttemptExecutionDisposition::Failed);
            }
        }
    }
}

pub(super) fn publish_staged<L, V>(
    shared: &SharedExecutor<L, V>,
    store: &CampaignExecutorStore,
    mut staged: Box<StagedAttemptResult>,
) -> PublishDisposition
where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator,
{
    let mut backoff = RetryBackoff::new();
    loop {
        if staged.queued().cancellation().is_canceled() {
            abort_staged(shared, staged);
            return PublishDisposition::Finished(AttemptExecutionDisposition::Canceled);
        }
        let exact_authenticator =
            crate::exact_checkpoint_store::ExactFindingCheckpointAuthenticator::new(
                store,
                &shared.checkpoints,
            );
        match publish_prepared_attempt_result(store, &exact_authenticator, staged) {
            Ok(published) => return PublishDisposition::Published(Box::new(published)),
            Err(error)
                if error.source.executor_rejection() == ExecutorRejection::UnavailableInput =>
            {
                staged = error.staged;
                if !backoff.sleep_or_exhaust_cancellable(staged.queued().cancellation()) {
                    abort_staged(shared, staged);
                    return PublishDisposition::Finished(AttemptExecutionDisposition::Failed);
                }
                increment(&shared.counters.publication_retries);
                record_retained_publication(
                    shared,
                    "publish-unavailable-input",
                    staged.queued().cancellation(),
                );
            }
            Err(error) => {
                let execution = error.staged.queued().execution();
                let diagnostic = crate::packaged_qemu_executor::packaged_attempt_failure_diagnostic(
                    execution,
                    &error.source,
                );
                let _ =
                    io::Write::write_fmt(&mut io::stderr().lock(), format_args!("{diagnostic}\n"));
                fail_attempt_result(shared, error.staged);
                return PublishDisposition::Finished(AttemptExecutionDisposition::Failed);
            }
        }
    }
}

pub(super) fn reconcile_published<L, V>(
    shared: &SharedExecutor<L, V>,
    mut published: PublishedAttemptResult,
) -> AttemptExecutionDisposition
where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator,
{
    let mut backoff = RetryBackoff::new();
    loop {
        if published.queued().cancellation().is_canceled() {
            abort_published(shared, published);
            return AttemptExecutionDisposition::Canceled;
        }
        let mut executor = lock_or_retain(shared, &published);
        match reconcile_published_attempt_result::<L, V, ()>(executor.supervisor_mut(), published) {
            Ok(outcome) => {
                drop(executor);
                record_outcome(shared, outcome);
                shared.notify_attempt_completed();
                return worker_reconcile_disposition(outcome);
            }
            Err(AttemptWorkerReconcileError::CompletionPending {
                published: next,
                source,
            }) if supervisor_error_is_retryable(&source) => {
                published = *next;
                drop(executor);
                if !backoff.sleep_or_exhaust_cancellable(published.queued().cancellation()) {
                    abort_published(shared, published);
                    return AttemptExecutionDisposition::Failed;
                }
                increment(&shared.counters.publication_retries);
                record_retained_publication(
                    shared,
                    "append-ledger",
                    published.queued().cancellation(),
                );
            }
            Err(AttemptWorkerReconcileError::CompletionPending {
                published: next,
                source,
            }) => {
                published = *next;
                let execution = published.queued().execution();
                log_terminal_publication_failure(execution, "completion reconciliation", &source);
                drop(executor);
                fail_attempt_result(shared, published);
                return AttemptExecutionDisposition::Failed;
            }
            Err(AttemptWorkerReconcileError::JournalCleanupPending {
                published: next,
                source,
            }) if matches!(source.as_ref(), PreparedResultJournalError::Io { .. }) => {
                published = *next;
                drop(executor);
                if !backoff.sleep_or_exhaust_cancellable(published.queued().cancellation()) {
                    retain_forever(shared, published);
                }
                increment(&shared.counters.publication_retries);
                record_retained_publication(
                    shared,
                    "append-ledger",
                    published.queued().cancellation(),
                );
            }
            Err(AttemptWorkerReconcileError::JournalCleanupPending {
                published: next, ..
            }) => {
                drop(executor);
                retain_forever(shared, next);
            }
            Err(_) => {
                drop(executor);
                shared.poison();
                shared.notify_attempt_completed();
                return AttemptExecutionDisposition::Failed;
            }
        }
    }
}

pub(super) fn reconcile_worker_failure<L, V, W>(
    shared: &SharedExecutor<L, V>,
    mut queued: QueuedAttempt,
    mut failure: AttemptWorkerFailure<W>,
) where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator,
{
    let mut backoff = RetryBackoff::new();
    loop {
        let mut executor = lock_or_retain(shared, &queued);
        match reconcile_attempt_failure(executor.supervisor_mut(), queued, failure) {
            Err(AttemptWorkerReconcileError::Worker(_)) => {
                increment(&shared.counters.retry_requeues);
                shared.ready.notify_one();
                return;
            }
            Err(
                AttemptWorkerReconcileError::Stopped { .. }
                | AttemptWorkerReconcileError::TerminalStopped { .. },
            )
            | Ok(()) => {
                drop(executor);
                increment(&shared.counters.terminal_stops);
                shared.notify_attempt_completed();
                return;
            }
            Err(AttemptWorkerReconcileError::FailurePending {
                queued: next,
                failure: next_failure,
                source,
            }) if supervisor_error_is_retryable(&source) => {
                queued = *next;
                failure = next_failure;
                drop(executor);
                if !backoff.sleep_or_exhaust() {
                    retain_forever(shared, (queued, failure));
                }
                increment(&shared.counters.publication_retries);
            }
            Err(AttemptWorkerReconcileError::FailurePending {
                queued: next,
                failure: next_failure,
                ..
            }) => {
                drop(executor);
                retain_forever(shared, (*next, next_failure));
            }
            Err(
                AttemptWorkerReconcileError::CompletionPending { published, .. }
                | AttemptWorkerReconcileError::JournalCleanupPending { published, .. },
            ) => {
                drop(executor);
                retain_forever(shared, published);
            }
        }
    }
}

pub(super) fn abort_prepared<L, V>(
    shared: &SharedExecutor<L, V>,
    mut prepared: PreparedAttemptResult,
) where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator,
{
    let mut backoff = RetryBackoff::new();
    loop {
        let mut executor = lock_or_retain(shared, &prepared);
        match abort_prepared_attempt_result(executor.supervisor_mut(), prepared) {
            Ok((_, completed)) => {
                drop(executor);
                cleanup_prepared_journal(shared, completed);
                increment(&shared.counters.terminal_stops);
                shared.notify_attempt_completed();
                return;
            }
            Err(error) if supervisor_error_is_retryable(&error.source) => {
                prepared = *error.prepared;
                drop(executor);
                if !backoff.sleep_or_exhaust() {
                    retain_forever(shared, prepared);
                }
                increment(&shared.counters.publication_retries);
            }
            Err(error) => {
                drop(executor);
                retain_forever(shared, error.prepared);
            }
        }
    }
}

fn abort_staged<L, V>(shared: &SharedExecutor<L, V>, mut staged: Box<StagedAttemptResult>)
where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator,
{
    let mut backoff = RetryBackoff::new();
    loop {
        let mut executor = lock_or_retain(shared, &staged);
        match abort_staged_attempt_result(executor.supervisor_mut(), staged) {
            Ok((_, completed)) => {
                drop(executor);
                cleanup_staged_journal(shared, completed);
                increment(&shared.counters.terminal_stops);
                shared.notify_attempt_completed();
                return;
            }
            Err(error) if supervisor_error_is_retryable(&error.source) => {
                staged = error.staged;
                drop(executor);
                if !backoff.sleep_or_exhaust() {
                    retain_forever(shared, staged);
                }
                increment(&shared.counters.publication_retries);
            }
            Err(error) => {
                drop(executor);
                retain_forever(shared, error.staged);
            }
        }
    }
}

fn abort_published<L, V>(shared: &SharedExecutor<L, V>, mut published: PublishedAttemptResult)
where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator,
{
    let mut backoff = RetryBackoff::new();
    loop {
        let mut executor = lock_or_retain(shared, &published);
        match abort_published_attempt_result(executor.supervisor_mut(), published) {
            Ok((_, completed)) => {
                drop(executor);
                cleanup_published_journal(shared, completed);
                increment(&shared.counters.terminal_stops);
                shared.notify_attempt_completed();
                return;
            }
            Err(error) if supervisor_error_is_retryable(&error.source) => {
                published = *error.published;
                drop(executor);
                if !backoff.sleep_or_exhaust() {
                    retain_forever(shared, published);
                }
                increment(&shared.counters.publication_retries);
            }
            Err(error) => {
                drop(executor);
                retain_forever(shared, error.published);
            }
        }
    }
}

pub(super) fn fail_prepared<L, V>(shared: &SharedExecutor<L, V>, prepared: PreparedAttemptResult)
where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator,
{
    fail_attempt_result(shared, prepared);
}

fn fail_attempt_result<L, V, T>(shared: &SharedExecutor<L, V>, token: T)
where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator,
    T: PreparedJournalCleanup,
{
    loop {
        let mut executor = lock_or_retain(shared, &token);
        match executor
            .supervisor_mut()
            .stage_and_reconcile_terminal_failure(token.queued())
        {
            Ok(_) => {
                drop(executor);
                cleanup_journal(shared, token);
                increment(&shared.counters.terminal_stops);
                shared.notify_attempt_completed();
                return;
            }
            Err(error) if supervisor_error_is_retryable(&error) => {
                increment(&shared.counters.publication_retries);
                drop(executor);
                thread::sleep(WORKER_RETRY_INTERVAL);
            }
            Err(_) => {
                drop(executor);
                retain_forever(shared, token);
            }
        }
    }
}

pub(super) fn log_terminal_publication_failure(
    execution: crucible_campaign::ExecutionId,
    phase: &str,
    detail: &dyn fmt::Display,
) {
    let mut stderr = io::stderr().lock();
    let _ = io::Write::write_fmt(&mut stderr, format_args!("executor execution "));
    for byte in execution.as_bytes() {
        let _ = io::Write::write_fmt(&mut stderr, format_args!("{byte:02x}"));
    }
    let _ = io::Write::write_fmt(
        &mut stderr,
        format_args!(" {phase} failed terminally: {detail}\n"),
    );
}

trait PreparedJournalCleanup {
    fn queued(&self) -> &QueuedAttempt;
    fn remove_prepared_journal(&self) -> Result<(), PreparedResultJournalError>;
}

impl PreparedJournalCleanup for PreparedAttemptResult {
    fn queued(&self) -> &QueuedAttempt {
        PreparedAttemptResult::queued(self)
    }

    fn remove_prepared_journal(&self) -> Result<(), PreparedResultJournalError> {
        self.remove_journal()
    }
}

impl PreparedJournalCleanup for Box<StagedAttemptResult> {
    fn queued(&self) -> &QueuedAttempt {
        StagedAttemptResult::queued(self)
    }

    fn remove_prepared_journal(&self) -> Result<(), PreparedResultJournalError> {
        self.remove_journal()
    }
}

impl PreparedJournalCleanup for PublishedAttemptResult {
    fn queued(&self) -> &QueuedAttempt {
        PublishedAttemptResult::queued(self)
    }

    fn remove_prepared_journal(&self) -> Result<(), PreparedResultJournalError> {
        self.remove_journal()
    }
}

pub(super) fn cleanup_prepared_journal<L, V>(
    shared: &SharedExecutor<L, V>,
    prepared: PreparedAttemptResult,
) where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator,
{
    cleanup_journal(shared, prepared);
}

fn cleanup_staged_journal<L, V>(shared: &SharedExecutor<L, V>, staged: Box<StagedAttemptResult>)
where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator,
{
    cleanup_journal(shared, staged);
}

fn cleanup_published_journal<L, V>(shared: &SharedExecutor<L, V>, published: PublishedAttemptResult)
where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator,
{
    cleanup_journal(shared, published);
}

fn cleanup_journal<L, V, T>(shared: &SharedExecutor<L, V>, token: T)
where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator,
    T: PreparedJournalCleanup,
{
    let mut backoff = RetryBackoff::new();
    loop {
        match token.remove_prepared_journal() {
            Ok(()) => return,
            Err(PreparedResultJournalError::Io { .. }) if backoff.sleep_or_exhaust() => {
                increment(&shared.counters.publication_retries);
            }
            Err(_) => retain_forever(shared, token),
        }
    }
}

pub(super) fn reconcile_panicked_worker<L, V>(
    shared: &SharedExecutor<L, V>,
    key: AttemptExecutionKey,
    execution: crucible_campaign::ExecutionId,
) where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator,
{
    let mut backoff = RetryBackoff::new();
    loop {
        let mut executor = match shared.executor.lock() {
            Ok(executor) => executor,
            Err(poisoned) => {
                drop(poisoned.into_inner());
                retain_forever(shared, (key, execution));
            }
        };
        shared.bump_ownership_revision();
        match executor
            .supervisor_mut()
            .reconcile_panicked_worker(key, execution)
        {
            Ok(_) => {
                drop(executor);
                shared.notify_attempt_completed();
                return;
            }
            Err(error) if supervisor_error_is_retryable(&error) => {
                drop(executor);
                if !backoff.sleep_or_exhaust() {
                    retain_forever(shared, (key, execution));
                }
            }
            Err(_) => {
                drop(executor);
                retain_forever(shared, (key, execution));
            }
        }
    }
}

pub(super) fn lock_or_retain<'a, L, V, T>(
    shared: &'a SharedExecutor<L, V>,
    token: &T,
) -> MutexGuard<'a, LocalExecutorCapabilityService<L, V>> {
    match shared.executor.lock() {
        Ok(executor) => {
            shared.bump_ownership_revision();
            executor
        }
        Err(poisoned) => {
            drop(poisoned.into_inner());
            retain_forever(shared, token);
        }
    }
}

pub(super) fn retain_forever<L, V, T>(shared: &SharedExecutor<L, V>, token: T) -> ! {
    shared.fail_closed();
    shared.completion.signal_retained();
    let _retained = token;
    loop {
        thread::park();
    }
}

pub(super) fn supervisor_error_is_retryable<E>(error: &LocalExecutorError<E>) -> bool {
    matches!(
        error,
        LocalExecutorError::Ledger(_)
            | LocalExecutorError::CompletionValidation {
                reason: CompletionValidationFailure::UnavailableInput,
            }
    )
}

pub(super) fn reconcile_worker_execution<L, V, W>(
    shared: &SharedExecutor<L, V>,
    worker: &mut W,
    disposition: AttemptExecutionDisposition,
) where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator,
    W: LocalAttemptWorker,
{
    let mut backoff = RetryBackoff::new();
    loop {
        match worker.reconcile_execution(disposition) {
            Ok(AttemptExecutionReconciliationStep::Complete) => return,
            Ok(AttemptExecutionReconciliationStep::Progressed) => {
                backoff.reset();
                thread::yield_now();
            }
            Err(AttemptWorkerFailure::Retryable(_)) => {
                if !backoff.sleep_or_exhaust() {
                    shared.poison();
                    return;
                }
                increment(&shared.counters.publication_retries);
            }
            Err(AttemptWorkerFailure::Canceled(_) | AttemptWorkerFailure::Terminal(_)) => {
                shared.poison();
                return;
            }
        }
    }
}

pub(super) fn worker_reconcile_disposition(
    outcome: crate::AttemptWorkerReconcileOutcome,
) -> AttemptExecutionDisposition {
    match outcome {
        crate::AttemptWorkerReconcileOutcome::Reconciled {
            observation,
            completion:
                crate::CompletionOutcome::Completed | crate::CompletionOutcome::AlreadyCompleted,
        } => AttemptExecutionDisposition::Observation(observation),
        crate::AttemptWorkerReconcileOutcome::Discarded {
            completion: crate::CompletionOutcome::Canceled,
            ..
        } => AttemptExecutionDisposition::Canceled,
        crate::AttemptWorkerReconcileOutcome::Discarded {
            completion: crate::CompletionOutcome::NotCurrent,
            ..
        }
        | crate::AttemptWorkerReconcileOutcome::Reconciled { .. }
        | crate::AttemptWorkerReconcileOutcome::Discarded { .. } => {
            AttemptExecutionDisposition::Failed
        }
    }
}

pub(super) fn record_outcome<L, V>(
    shared: &SharedExecutor<L, V>,
    outcome: crate::AttemptWorkerReconcileOutcome,
) {
    match outcome {
        crate::AttemptWorkerReconcileOutcome::Reconciled { .. } => {
            increment(&shared.counters.reconciled);
        }
        crate::AttemptWorkerReconcileOutcome::Discarded { .. } => {
            increment(&shared.counters.discarded);
        }
    }
}

pub(super) fn increment(counter: &AtomicU64) {
    let _ = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
        Some(value.saturating_add(1))
    });
}
