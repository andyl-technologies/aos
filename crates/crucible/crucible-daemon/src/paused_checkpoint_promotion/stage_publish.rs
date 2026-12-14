//! Guarded replay-oracle preparation, staging, immutable publication, reconciliation, and revert.

use std::collections::BTreeMap;
use std::path::Path;

use crucible_campaign::{AttemptResourceLimits, AttemptStartMode};
use crucible_control_api::LifecycleApiError;
use crucible_engine::Configuration;
use crucible_qemu_host::QemuVmRealizationError;

use crate::exact_checkpoint_restore::{
    GuardedReplayAdmission, QemuGuardedReplayOracleSession, replay_quarantine_with_cause,
    validate_materialized_start_configuration,
};
use crate::{
    AssignmentLedger, AttemptAdmissionValidator, CheckpointPromotionCompletionOutcome,
    CheckpointPromotionRecovery, CheckpointPromotionStageOutcome, CrucibleAttemptExecution,
    ExactCheckpointStore, ExactCheckpointStoreError, ExecutionCancellation, LocalExecutorError,
    LocalExecutorSupervisor, ProductionAttemptCheckpointRestoreError,
    QemuAttemptOperationalBoundary, QemuAttemptProcessResourceGuard, QemuAttemptResourceGuard,
    install_attempt_production_exact_checkpoint,
    prepare_attempt_production_replay_oracle_promotion,
};

use super::types::{
    PausedCheckpointPromotionPreparationError, PausedCheckpointPromotionPublicationError,
    PausedCheckpointPromotionReconcileError, PausedCheckpointPromotionStageOutcome,
    PausedCheckpointPromotionStagingError, PreparedPausedCheckpointPromotion,
    ProductionPausedCheckpointPromotionTarget, ProductionPausedCheckpointReplayFactory,
    PublishedPausedCheckpointPromotion, StagedPausedCheckpointPromotion,
};

/// Validates every live node in one raw production root and prepares promotion.
///
/// The raw root first passes complete attempt-prefix installation. Its live
/// snapshot bodies are then streamed one at a time through a node-specific
/// guarded replay oracle. Each target's process authority is reaped or
/// quarantined before the next target is opened, and only compact source-bound
/// checks survive to prepare the replacement. This function changes neither
/// immutable campaign storage nor operational ledger state.
///
/// # Errors
///
/// Returns [`PausedCheckpointPromotionPreparationError`] when installation or
/// target streaming fails, cancellation wins, any node's fat/thin realization
/// differs or fails, mandatory cleanup cannot attest reap, or the no-write
/// replacement does not derive exactly from the raw root.
pub(crate) fn validate_and_prepare_production_paused_checkpoint_promotion<F>(
    checkpoints: &ExactCheckpointStore,
    target: ProductionPausedCheckpointPromotionTarget<'_>,
    factory: &mut F,
) -> Result<PreparedPausedCheckpointPromotion, PausedCheckpointPromotionPreparationError>
where
    F: ProductionPausedCheckpointReplayFactory,
{
    let mut installed = install_attempt_production_exact_checkpoint(
        checkpoints,
        target.raw,
        target.source,
        target.initial,
        target.post_selection,
        target.cancellation,
    )?;
    let owned_choices =
        crate::qemu_campaign_lifecycle::GuardedCampaignReplayClosure::from_canonical_bytes(
            installed.loaded().choice_closure(),
        )?;
    let choices = match target.replay_store {
        Some(store) => owned_choices.complete_from_repository(
            store,
            target.source,
            &installed.configuration().schedule,
        )?,
        None => {
            owned_choices
                .validate_for_schedule(target.source, &installed.configuration().schedule)?;
            owned_choices
        }
    };
    match target.start_mode {
        AttemptStartMode::CaptureMaterializedStart { .. } => {
            validate_materialized_start_configuration(
                target.raw,
                target.initial,
                installed.configuration().id(),
            )?;
        }
        AttemptStartMode::SavepointCapture { .. } => {
            let replay = factory.replay_savepoint_capture(
                target.attempt,
                target.run_state_root,
                target.cancellation,
                target.resources,
            )?;
            validate_savepoint_replay_boundary(
                replay,
                installed.configuration(),
                installed.scheduler(),
            )?;
        }
        AttemptStartMode::Execute => {
            let replay = replay_checkpoint_causal_boundary(
                factory,
                target.attempt,
                target.run_state_root,
                target.cancellation,
                target.resources,
                installed.configuration(),
                installed.scheduler(),
            )?;
            validate_savepoint_replay_boundary(
                replay,
                installed.configuration(),
                installed.scheduler(),
            )?;
        }
        AttemptStartMode::SelectedSavepoint { .. } => {}
    }
    let mut targets = installed.take_node_restore_admissions().ok_or_else(|| {
        PausedCheckpointPromotionPreparationError::ProductionClosure(
            LifecycleApiError::LoopFactory {
                message: String::from(
                    "production replay-oracle checkpoint has no authenticated target admissions",
                ),
            },
        )
    })?;

    let selected_checkpoint = target.selected_checkpoint.take().ok_or_else(|| {
        QemuVmRealizationError::InvalidCheckpoint {
            role: "production replay exact root",
            message: String::from("durable paused-root selection authority was already consumed"),
        }
    })?;
    let mut guard =
        match factory.begin_replay(selected_checkpoint, target.cancellation, target.resources) {
            Ok(guard) => guard,
            Err(failure) => {
                let (error, selected_checkpoint) = failure.into_parts();
                *target.selected_checkpoint = selected_checkpoint;
                return Err(PausedCheckpointPromotionPreparationError::Realization(
                    error,
                ));
            }
        };
    if guard.resource_limits() != target.resources
        || !guard.cancellation().same_incarnation(target.cancellation)
    {
        let error = QemuVmRealizationError::Executor {
            operation: "admit production replay-oracle aggregate",
            message: String::from("resource guard does not match the requested aggregate basis"),
        };
        return Err(PausedCheckpointPromotionPreparationError::Realization(
            finish_replay_guard(&mut guard).unwrap_or(error),
        ));
    }

    // Targets remain sequential under the single-owner aggregate attempt guard:
    // `QemuAttemptProcessResourceGuard` is neither `Send`/`Sync` nor splittable
    // across threads without breaking public trait signatures (its
    // `child_process_contract(&self)` returns a reference to a non-`Clone`
    // `OwnedFd`-backed contract, and each target shares one aggregate project
    // quota and cgroup whose pinned launch files are released before admitting
    // the next target).
    let mut matches = BTreeMap::new();
    loop {
        let next = match targets.take_next() {
            Ok(next) => next,
            Err(error) => {
                let error = map_production_target_error(error, target.cancellation);
                let cleanup = finish_replay_guard(&mut guard);
                return cleanup.map_or(Err(error), |cleanup| Err(cleanup.into()));
            }
        };
        let Some(next) = next else {
            break;
        };
        let node = next.node().clone();
        let process_generation = next.process_generation();
        let snapshot = next.snapshot().clone();
        let session = factory.begin_target(
            target.source.world(),
            installed.configuration(),
            next,
            &mut guard,
        );
        let (mut realization_store, mut executor) = match session {
            Ok(session) => session.into_parts(),
            Err(error) => {
                return Err(PausedCheckpointPromotionPreparationError::Realization(
                    finish_replay_guard(&mut guard).unwrap_or(error),
                ));
            }
        };
        if executor.node() != &node {
            let error = QemuVmRealizationError::Executor {
                operation: "admit production replay-oracle target",
                message: String::from("node executor does not match the requested target"),
            };
            drop(executor);
            drop(realization_store);
            return Err(finish_replay_guard(&mut guard).unwrap_or(error).into());
        }
        let baked = match realization_store
            .baked_genesis(target.source.world(), &installed.configuration().def)
        {
            Ok(baked) => baked,
            Err(error) => {
                drop(executor);
                drop(realization_store);
                return Err(finish_replay_guard(&mut guard).unwrap_or(error).into());
            }
        };
        let mut session = QemuGuardedReplayOracleSession::new(&mut executor, &mut guard);
        let comparison = session.check_snapshot_replay_oracle(
            target.source.world(),
            target.source,
            GuardedReplayAdmission {
                choices: &choices,
                scheduler: installed.scheduler(),
                process_generation,
            },
            installed.configuration(),
            &snapshot,
            &baked,
        );
        let cleanup = session.finish();
        // The executor retains pinned launch files after its node is reaped.
        // Close them before the aggregate guard releases the project quota.
        drop(baked);
        drop(executor);
        drop(realization_store);
        let matched = match (comparison, cleanup) {
            (Err(comparison), Err(cleanup)) => {
                return Err(PausedCheckpointPromotionPreparationError::Realization(
                    replay_quarantine_with_cause(comparison, cleanup),
                ));
            }
            (Ok(_), Err(cleanup)) => {
                return Err(PausedCheckpointPromotionPreparationError::Realization(
                    cleanup,
                ));
            }
            (Err(comparison), Ok(())) => {
                let error = match finish_replay_guard(&mut guard) {
                    Some(cleanup) => replay_quarantine_with_cause(comparison, cleanup),
                    None => comparison,
                };
                return Err(PausedCheckpointPromotionPreparationError::Realization(
                    error,
                ));
            }
            (Ok(check), Ok(())) => check,
        };
        if matches.insert(node, matched).is_some() {
            let error = PausedCheckpointPromotionPreparationError::ProductionClosure(
                LifecycleApiError::LoopFactory {
                    message: String::from(
                        "production replay-oracle target set contains a duplicate node",
                    ),
                },
            );
            return match finish_replay_guard(&mut guard) {
                Some(cleanup) => Err(PausedCheckpointPromotionPreparationError::Realization(
                    cleanup,
                )),
                None => Err(error),
            };
        }
    }

    guard.finish()?;
    let mut boundary = || {
        if target.cancellation.is_canceled() {
            Err(LifecycleApiError::AttemptOperational {
                class: crucible_engine::SchedulerOperationalFailureClass::Canceled,
                message: String::from("production replay-oracle promotion was canceled"),
            })
        } else {
            Ok(())
        }
    };
    let evidence = targets
        .prepare_replay_oracle_promotion_with_boundary(target.raw, matches, &mut boundary)
        .map_err(|error| map_production_target_error(error, target.cancellation))?;
    let promotion = prepare_attempt_production_replay_oracle_promotion(
        checkpoints,
        target.raw,
        &installed,
        evidence,
        target.cancellation,
    )?;
    Ok(PreparedPausedCheckpointPromotion::new(
        target.key,
        target.execution,
        promotion,
    ))
}

fn finish_replay_guard(
    guard: &mut impl QemuAttemptProcessResourceGuard,
) -> Option<QemuVmRealizationError> {
    guard.finish().err()
}

pub(super) fn validate_savepoint_replay_boundary(
    replay: crate::QemuSavepointReplayProof,
    configuration: &Configuration,
    scheduler: &crucible_engine::SingleSchedulerCheckpoint,
) -> Result<(), PausedCheckpointPromotionPreparationError> {
    if replay.matches_checkpoint(configuration, scheduler) {
        Ok(())
    } else {
        Err(PausedCheckpointPromotionPreparationError::SavepointReplayMismatch)
    }
}

pub(super) fn replay_checkpoint_causal_boundary<F: ProductionPausedCheckpointReplayFactory>(
    factory: &mut F,
    attempt: &CrucibleAttemptExecution,
    run_state_root: &Path,
    cancellation: &ExecutionCancellation,
    resources: AttemptResourceLimits,
    configuration: &Configuration,
    scheduler: &crucible_engine::SingleSchedulerCheckpoint,
) -> Result<crate::QemuSavepointReplayProof, PausedCheckpointPromotionPreparationError> {
    let source = crate::QemuSavepointReplayProof::from_reached_boundary(
        configuration,
        scheduler.quanta(),
        scheduler.frontier(),
        scheduler.retained_event_log_entries(),
    )
    .map_err(|_| PausedCheckpointPromotionPreparationError::SavepointReplayMismatch)?;
    if !source.matches_checkpoint(configuration, scheduler) {
        return Err(PausedCheckpointPromotionPreparationError::SavepointReplayMismatch);
    }
    let target =
        crate::qemu_campaign_driver::QemuSelectedResumeBoundary::new(configuration.clone(), source);
    factory
        .replay_checkpoint_boundary(attempt, run_state_root, cancellation, resources, &target)
        .map_err(Into::into)
}

fn map_production_target_error(
    error: LifecycleApiError,
    cancellation: &ExecutionCancellation,
) -> PausedCheckpointPromotionPreparationError {
    if cancellation.is_canceled() {
        PausedCheckpointPromotionPreparationError::ProductionRestore(
            ProductionAttemptCheckpointRestoreError::Canceled,
        )
    } else {
        PausedCheckpointPromotionPreparationError::ProductionClosure(error)
    }
}

/// Installs both promotion roots with one short supervisor CAS.
///
/// # Errors
///
/// Returns [`PausedCheckpointPromotionStagingError`] with the complete token
/// when the ledger cannot safely establish the retained root pair.
pub(crate) fn stage_prepared_paused_checkpoint_promotion<L, V>(
    supervisor: &mut LocalExecutorSupervisor<L, V>,
    prepared: PreparedPausedCheckpointPromotion,
) -> Result<
    PausedCheckpointPromotionStageOutcome,
    PausedCheckpointPromotionStagingError<LocalExecutorError<L::Error>>,
>
where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator,
{
    let stage = match supervisor.stage_checkpoint_promotion(
        prepared.key,
        prepared.execution,
        prepared.source(),
        prepared.promoted(),
    ) {
        Ok(stage) => stage,
        Err(source) => {
            return Err(PausedCheckpointPromotionStagingError {
                prepared: Box::new(prepared),
                source,
            });
        }
    };
    match stage {
        CheckpointPromotionStageOutcome::Staged
        | CheckpointPromotionStageOutcome::AlreadyStaged => {
            Ok(PausedCheckpointPromotionStageOutcome::Publish(Box::new(
                StagedPausedCheckpointPromotion { prepared },
            )))
        }
        CheckpointPromotionStageOutcome::AlreadyPromoted
        | CheckpointPromotionStageOutcome::NotCurrent => {
            Ok(PausedCheckpointPromotionStageOutcome::Finished {
                prepared: Box::new(prepared),
                outcome: stage,
            })
        }
    }
}

/// Publishes a staged replacement outside supervisor ownership.
///
/// # Errors
///
/// Returns [`PausedCheckpointPromotionPublicationError`] with the staged token
/// when any durable immutable placement fails.
pub(crate) fn publish_staged_paused_checkpoint_promotion(
    checkpoints: &ExactCheckpointStore,
    staged: StagedPausedCheckpointPromotion,
) -> Result<PublishedPausedCheckpointPromotion, PausedCheckpointPromotionPublicationError> {
    let Some(evidence) = staged
        .prepared
        .promotion
        .replacement()
        .promotion_evidence_id()
    else {
        return Err(PausedCheckpointPromotionPublicationError {
            staged: Box::new(staged),
            source: ExactCheckpointStoreError::InvalidRoot {
                reason: "replay promotion has no matching evidence identity",
            },
        });
    };
    if let Err(source) =
        checkpoints.publish_production_closure(staged.prepared.promotion.replacement())
    {
        return Err(PausedCheckpointPromotionPublicationError {
            staged: Box::new(staged),
            source,
        });
    }
    // The authority belongs to this staged execution, even when a later
    // pause produces identical immutable bytes and reuses the same root.
    if let Err(source) = checkpoints.retain_live_replay_promotion(
        staged.prepared.key,
        staged.prepared.execution,
        staged.prepared.promoted(),
        evidence,
    ) {
        return Err(PausedCheckpointPromotionPublicationError {
            staged: Box::new(staged),
            source,
        });
    }
    if let Err(source) = staged
        .prepared
        .promotion
        .replacement()
        .retire_native_source()
    {
        return Err(PausedCheckpointPromotionPublicationError {
            staged: Box::new(staged),
            source,
        });
    }
    Ok(PublishedPausedCheckpointPromotion {
        key: staged.prepared.key,
        execution: staged.prepared.execution,
        source: staged.prepared.source(),
        promoted: staged.prepared.promoted(),
        evidence,
    })
}

/// Commits one complete replacement as the paused resume root.
///
/// # Errors
///
/// Returns [`PausedCheckpointPromotionReconcileError`] with the published token
/// when the final ledger CAS cannot be reconciled safely.
pub(crate) fn reconcile_published_paused_checkpoint_promotion<L, V>(
    checkpoints: &ExactCheckpointStore,
    supervisor: &mut LocalExecutorSupervisor<L, V>,
    published: PublishedPausedCheckpointPromotion,
) -> Result<
    CheckpointPromotionCompletionOutcome,
    PausedCheckpointPromotionReconcileError<LocalExecutorError<L::Error>>,
>
where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator,
{
    let claim = match checkpoints.acquire_live_replay_promotion(
        published.key,
        published.execution,
        published.promoted,
        published.evidence,
    ) {
        Ok(Some(claim)) => claim,
        Ok(None) | Err(_) => {
            return Err(PausedCheckpointPromotionReconcileError {
                published: Box::new(published),
                source: LocalExecutorError::LedgerInvariant {
                    reason: "replay promotion live authority is unavailable",
                },
            });
        }
    };
    let outcome = supervisor.complete_checkpoint_promotion(
        published.key,
        published.execution,
        published.source,
        published.promoted,
    );
    match outcome {
        Ok(
            outcome @ (CheckpointPromotionCompletionOutcome::Promoted
            | CheckpointPromotionCompletionOutcome::AlreadyPromoted),
        ) => {
            claim
                .commit()
                .map(|()| outcome)
                .map_err(|_| PausedCheckpointPromotionReconcileError {
                    published: Box::new(published),
                    source: LocalExecutorError::LedgerInvariant {
                        reason: "replay promotion live authority could not be consumed",
                    },
                })
        }
        Ok(outcome) => Ok(outcome),
        Err(source) => Err(PausedCheckpointPromotionReconcileError {
            published: Box::new(published),
            source,
        }),
    }
}

/// Reverts an incomplete staged replacement to its retained raw source.
///
/// This operation is intended for stable publication failures. Retryable store
/// failures should retain and retry the staged token instead.
///
/// # Errors
///
/// Returns a supervisor error if the exact source/replacement pair cannot be
/// safely reconciled.
pub(crate) fn revert_staged_paused_checkpoint_promotion<L, V>(
    supervisor: &mut LocalExecutorSupervisor<L, V>,
    staged: &StagedPausedCheckpointPromotion,
) -> Result<CheckpointPromotionCompletionOutcome, LocalExecutorError<L::Error>>
where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator,
{
    supervisor.revert_checkpoint_promotion(
        staged.prepared.key,
        staged.prepared.execution,
        staged.prepared.source(),
        staged.prepared.promoted(),
    )
}

/// Reverts an incomplete promotion discovered after restart.
///
/// Callers should use this only after classifying the promoted closure failure
/// as stable or authoritatively absent. Temporary store unavailability must
/// retain the staged pair for retry instead.
///
/// # Errors
///
/// Returns a supervisor error if the exact recovered pair cannot be safely
/// reconciled.
pub(crate) fn revert_recovered_paused_checkpoint_promotion<L, V>(
    supervisor: &mut LocalExecutorSupervisor<L, V>,
    recovery: CheckpointPromotionRecovery,
) -> Result<CheckpointPromotionCompletionOutcome, LocalExecutorError<L::Error>>
where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator,
{
    supervisor.revert_checkpoint_promotion(
        recovery.key(),
        recovery.execution(),
        recovery.source(),
        recovery.promoted(),
    )
}
