//! Worker thread entry point, startup journal reconciliation, and queue claiming.

use super::*;

/// Removes restart journals whose durable ledger state is already terminal.
///
/// The caller supplies the repository GC guard acquired before the ledger's
/// lifetime writer fence. Packaged startup invokes this before any worker or
/// maintenance thread exists, so the order is repository GC exclusion, ledger
/// exclusion, then this module's nonblocking per-key journal lock.
pub(crate) fn reconcile_stable_prepared_result_journals<L, V>(
    ledger: &L,
    validator: &V,
    config: &PreparedResultJournalConfig,
    _gc_exclusion: &CampaignRepositoryGcExclusionGuard<'_>,
) -> Result<(), LocalExecutorPoolConfigError>
where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator,
{
    let mut cleanup_failure = None;
    ledger
        .visit_attempt_states(&mut |key, state| {
            if cleanup_failure.is_some()
                || key.scope() != AttemptExecutionScope::Semantic
                || !matches!(
                    state,
                    AttemptRuntimeState::Completed { .. }
                        | AttemptRuntimeState::Canceled { .. }
                        | AttemptRuntimeState::TerminalFailure { .. }
                )
            {
                return;
            }

            let present = DirectoryPreparedResultJournal::artifacts_present(&config.namespace, key);
            match present {
                Ok(false) => return,
                Ok(true) => {}
                Err(source) => {
                    cleanup_failure =
                        Some(LocalExecutorPoolConfigError::PreparedResultCleanup { source });
                    return;
                }
            }
            cleanup_failure =
                reconcile_one_stable_prepared_result(validator, config, key, state).err();
        })
        .map_err(|_| LocalExecutorPoolConfigError::PreparedResultRestartInventory)?;

    cleanup_failure.map_or(Ok(()), Err)
}

fn reconcile_one_stable_prepared_result<V>(
    validator: &V,
    config: &PreparedResultJournalConfig,
    key: AttemptExecutionKey,
    state: AttemptRuntimeState,
) -> Result<(), LocalExecutorPoolConfigError>
where
    V: AttemptAdmissionValidator,
{
    match DirectoryPreparedResultJournal::open_for_recovery(
        &config.namespace,
        key,
        config.maximum_payload_bytes,
    ) {
        Ok(Some(journal)) => {
            validate_completed_journal(validator, key, state, &journal)?;
            journal
                .remove()
                .map_err(|source| LocalExecutorPoolConfigError::PreparedResultCleanup { source })
        }
        Ok(None) => Ok(()),
        Err(PreparedResultJournalError::RecoveryRequired) => {
            validate_completed_ledger_result(validator, key, state)?;
            DirectoryPreparedResultJournal::cleanup_orphans_after_ledger_check(
                &config.namespace,
                key,
            )
            .map(|_| ())
            .map_err(|source| LocalExecutorPoolConfigError::PreparedResultCleanup { source })
        }
        Err(source) => Err(LocalExecutorPoolConfigError::PreparedResultCleanup { source }),
    }
}

fn validate_completed_journal<V>(
    validator: &V,
    key: AttemptExecutionKey,
    state: AttemptRuntimeState,
    journal: &DirectoryPreparedResultJournal,
) -> Result<(), LocalExecutorPoolConfigError>
where
    V: AttemptAdmissionValidator,
{
    let AttemptRuntimeState::Completed {
        observation,
        finding_candidate,
        ..
    } = state
    else {
        return Ok(());
    };
    let journal_observation = journal
        .result()
        .observation()
        .observation()
        .id()
        .map_err(|_| LocalExecutorPoolConfigError::PreparedResultCompletionMismatch)?;
    let journal_finding = journal
        .result()
        .finding()
        .map(crate::PreparedCrucibleFindingCandidate::id)
        .transpose()
        .map_err(|_| LocalExecutorPoolConfigError::PreparedResultCompletionMismatch)?;
    let completed_finding = finding_candidate.candidate();
    if journal_observation != observation || journal_finding != completed_finding {
        return Err(LocalExecutorPoolConfigError::PreparedResultCompletionMismatch);
    }

    validate_completed_ledger_result(validator, key, state)
}

fn validate_completed_ledger_result<V>(
    validator: &V,
    key: AttemptExecutionKey,
    state: AttemptRuntimeState,
) -> Result<(), LocalExecutorPoolConfigError>
where
    V: AttemptAdmissionValidator,
{
    let AttemptRuntimeState::Completed {
        observation,
        finding_candidate,
        ..
    } = state
    else {
        return Ok(());
    };
    validator
        .validate_retained_completion(
            key.lineage(),
            key.attempt(),
            observation,
            finding_candidate.candidate(),
        )
        .map_err(
            |reason| LocalExecutorPoolConfigError::PreparedResultCompletionValidation { reason },
        )
}

pub(super) fn worker_loop<L, V, W>(
    shared: Arc<SharedExecutor<L, V>>,
    store: CampaignExecutorStore,
    mut worker: W,
) where
    L: AssignmentLedger + Send + 'static,
    V: AttemptAdmissionValidator + Send + Sync + 'static,
    W: LocalAttemptWorker,
{
    loop {
        let Some(queued) = take_next_queued(&shared) else {
            return;
        };
        let queued = match recover_before_execution(&shared, &store, queued) {
            RecoveryDisposition::Runnable(queued) => *queued,
            RecoveryDisposition::Prepared(prepared) => {
                let _ = reconcile_prepared_result(&shared, &store, *prepared);
                continue;
            }
            RecoveryDisposition::Stopped => continue,
        };
        if queued.cancellation().is_canceled() {
            reconcile_worker_failure(&shared, queued, AttemptWorkerFailure::Canceled(()));
            continue;
        }
        increment(&shared.counters.executions);
        let execution = queued.execution();
        let key = AttemptExecutionKey::for_request(queued.request());
        let cancellation = queued.cancellation().clone();
        let returned = catch_unwind(AssertUnwindSafe(|| worker.execute(queued)));
        crate::crucible_execution::record_execution_phase_diagnostic(
            "worker-return",
            format_args!(
                "execution={execution:?} canceled={} panicked={}",
                cancellation.is_canceled(),
                returned.is_err()
            ),
        );
        match returned {
            Ok(work) if cancellation.is_canceled() => {
                let (queued, result) = work.into_parts();
                let produced_result = result.is_ok();
                reconcile_worker_failure(&shared, queued, AttemptWorkerFailure::Canceled(()));
                if produced_result {
                    reconcile_worker_execution(
                        &shared,
                        &mut worker,
                        AttemptExecutionDisposition::Canceled,
                    );
                }
            }
            Ok(work) => {
                if let Some(disposition) = reconcile_work_result(&shared, &store, work) {
                    reconcile_worker_execution(&shared, &mut worker, disposition);
                }
            }
            Err(_) => {
                shared.poison();
                reconcile_panicked_worker(&shared, key, execution);
            }
        }
    }
}

enum RecoveryDisposition {
    Runnable(Box<QueuedAttempt>),
    Prepared(Box<PreparedAttemptResult>),
    Stopped,
}

fn recover_before_execution<L, V>(
    shared: &SharedExecutor<L, V>,
    store: &CampaignExecutorStore,
    mut queued: QueuedAttempt,
) -> RecoveryDisposition
where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator,
{
    if queued.request().execution_scope() != AttemptExecutionScope::Semantic {
        return RecoveryDisposition::Runnable(Box::new(queued));
    }
    let Some(config) = &shared.prepared_results else {
        return RecoveryDisposition::Runnable(Box::new(queued));
    };
    let mut backoff = super::RetryBackoff::new();
    loop {
        if queued.cancellation().is_canceled()
            || shared.state.load(Ordering::Acquire) != POOL_RUNNING
        {
            reconcile_worker_failure(shared, queued, AttemptWorkerFailure::Canceled(()));
            return RecoveryDisposition::Stopped;
        }
        match recover_or_remove_staged_journal(shared, config, &queued) {
            Ok(StagedJournalRecovery::Ready) => {}
            Ok(StagedJournalRecovery::Canceled) => {
                reconcile_worker_failure(shared, queued, AttemptWorkerFailure::Canceled(()));
                return RecoveryDisposition::Stopped;
            }
            Ok(StagedJournalRecovery::Poisoned) => return RecoveryDisposition::Stopped,
            Err(source) => {
                reconcile_worker_failure(shared, queued, AttemptWorkerFailure::Terminal(source));
                return RecoveryDisposition::Stopped;
            }
        }
        match recover_prepared_attempt_result(
            store,
            &config.namespace,
            config.maximum_payload_bytes,
            queued,
        ) {
            Ok(PreparedAttemptRecoveryOutcome::Missing(queued)) => {
                return RecoveryDisposition::Runnable(queued);
            }
            Ok(PreparedAttemptRecoveryOutcome::Prepared(prepared)) => {
                return RecoveryDisposition::Prepared(prepared);
            }
            Err(error) if recovery_failure_is_retryable(&error.source) => {
                queued = *error.queued;
                increment(&shared.counters.publication_retries);
                if !backoff.sleep_or_exhaust_cancellable(queued.cancellation()) {
                    reconcile_worker_failure(
                        shared,
                        queued,
                        AttemptWorkerFailure::Terminal(error.source),
                    );
                    return RecoveryDisposition::Stopped;
                }
            }
            Err(error) => {
                reconcile_worker_failure(
                    shared,
                    *error.queued,
                    AttemptWorkerFailure::Terminal(error.source),
                );
                return RecoveryDisposition::Stopped;
            }
        }
    }
}

enum StagedJournalRecovery {
    Ready,
    Canceled,
    Poisoned,
}

fn recover_or_remove_staged_journal<L, V>(
    shared: &SharedExecutor<L, V>,
    config: &PreparedResultJournalConfig,
    queued: &QueuedAttempt,
) -> Result<StagedJournalRecovery, PreparedResultJournalError>
where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator,
{
    let key = AttemptExecutionKey::for_request(queued.request());
    let mut backoff = super::RetryBackoff::new();
    loop {
        if queued.cancellation().is_canceled()
            || shared.state.load(Ordering::Acquire) != POOL_RUNNING
        {
            return Ok(StagedJournalRecovery::Canceled);
        }
        let state = {
            let executor = match shared.executor.lock() {
                Ok(executor) => executor,
                Err(poisoned) => {
                    drop(poisoned.into_inner());
                    shared.poison();
                    return Ok(StagedJournalRecovery::Poisoned);
                }
            };
            match executor.supervisor().ledger().load_attempt(key) {
                Ok(state) => state,
                Err(_) => {
                    increment(&shared.counters.publication_retries);
                    drop(executor);
                    if !backoff.sleep_or_exhaust_cancellable(queued.cancellation()) {
                        shared.poison();
                        return Ok(StagedJournalRecovery::Poisoned);
                    }
                    continue;
                }
            }
        };
        let staged = match DirectoryPreparedResultJournal::open_staged_for_recovery(
            &config.namespace,
            key,
            config.maximum_payload_bytes,
        ) {
            Ok(staged) => staged,
            Err(source @ PreparedResultJournalError::Io { .. }) => {
                increment(&shared.counters.publication_retries);
                if !backoff.sleep_or_exhaust_cancellable(queued.cancellation()) {
                    return Err(source);
                }
                continue;
            }
            Err(source) => return Err(source),
        };
        let Some(mut staged) = staged else {
            return Ok(StagedJournalRecovery::Ready);
        };

        let Some(AttemptRuntimeState::Publishing {
            observation,
            finding_candidate,
            ..
        }) = state
        else {
            drop(staged);
            match DirectoryPreparedResultJournal::cleanup_orphans_after_ledger_check(
                &config.namespace,
                key,
            ) {
                Ok(_) => return Ok(StagedJournalRecovery::Ready),
                Err(source @ PreparedResultJournalError::Io { .. }) => {
                    increment(&shared.counters.publication_retries);
                    if !backoff.sleep_or_exhaust_cancellable(queued.cancellation()) {
                        return Err(source);
                    }
                    continue;
                }
                Err(source) => return Err(source),
            }
        };
        let journal_observation = staged.result().observation().observation().id();
        let journal_candidate = staged
            .result()
            .finding()
            .map(crate::PreparedCrucibleFindingCandidate::id)
            .transpose();
        if journal_observation != Ok(observation) || journal_candidate != Ok(finding_candidate) {
            shared.poison();
            return Ok(StagedJournalRecovery::Poisoned);
        }
        match staged.commit_staged() {
            Ok(()) => return Ok(StagedJournalRecovery::Ready),
            Err(source @ PreparedResultJournalError::Io { .. }) => {
                increment(&shared.counters.publication_retries);
                if !backoff.sleep_or_exhaust_cancellable(queued.cancellation()) {
                    return Err(source);
                }
            }
            Err(source) => return Err(source),
        }
    }
}

fn recovery_failure_is_retryable(source: &AttemptResultRecoveryFailure) -> bool {
    match source {
        AttemptResultRecoveryFailure::Journal(PreparedResultJournalError::Io { .. }) => true,
        AttemptResultRecoveryFailure::Preparation(source) => {
            source.executor_rejection() == ExecutorRejection::UnavailableInput
        }
        AttemptResultRecoveryFailure::CaptureStore(source) => source.is_retryable(),
        AttemptResultRecoveryFailure::Journal(_)
        | AttemptResultRecoveryFailure::ProductionReplay(_) => false,
    }
}

fn take_next_queued<L, V>(shared: &Arc<SharedExecutor<L, V>>) -> Option<QueuedAttempt>
where
    L: AssignmentLedger + Send + 'static,
    V: AttemptAdmissionValidator + Send + Sync + 'static,
{
    let mut executor = match shared.executor.lock() {
        Ok(executor) => executor,
        Err(poisoned) => {
            drop(poisoned.into_inner());
            shared.fail_closed();
            return None;
        }
    };
    loop {
        let state = shared.state.load(Ordering::Acquire);
        if state == POOL_DRAINING {
            executor = match shared.ready.wait_timeout(executor, WORKER_RETRY_INTERVAL) {
                Ok((executor, _)) => executor,
                Err(poisoned) => {
                    drop(poisoned.into_inner().0);
                    shared.fail_closed();
                    return None;
                }
            };
            continue;
        }
        if executor.supervisor().queued_count() != 0 {
            // `next_queued` transfers actor ownership to a worker and may also
            // discard stale queue entries. Stamp every post-wake mutation.
            shared.bump_ownership_revision();
        }
        if let Some(mut queued) = executor.supervisor_mut().next_queued() {
            let handoff = PoolCheckpointHandoff {
                shared: Arc::downgrade(shared),
                queued: queued.reconciliation_copy(),
            };
            queued.install_checkpoint_handoff(ExecutionCheckpointHandoff::new(Arc::new(handoff)));
            return Some(queued);
        }
        if state != POOL_RUNNING {
            return None;
        }
        executor = match shared.ready.wait_timeout(executor, WORKER_RETRY_INTERVAL) {
            Ok((executor, _)) => executor,
            Err(poisoned) => {
                drop(poisoned.into_inner().0);
                shared.fail_closed();
                return None;
            }
        };
    }
}
