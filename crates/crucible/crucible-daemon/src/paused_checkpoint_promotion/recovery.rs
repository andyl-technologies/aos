//! Restart recovery resolution and staged-pair authentication for paused checkpoint promotion.

use std::path::Path;

use crucible_campaign::{
    AttemptStart, AttemptStartMode, CampaignExecutorStore,
    attempt_execution_basis_digest_for_start_mode,
};
use crucible_engine::{Configuration, ScenarioDefForm};

use crate::exact_checkpoint_restore::validate_materialized_start_configuration;
use crate::{
    AttemptExecutionKey, CheckpointPromotionRecovery, CheckpointPromotionRestartWork,
    CrucibleAttemptExecution, CrucibleResolvedAttemptStart, ExactCheckpointStore,
    ExactCheckpointStoreError, ExecutionCancellation, PausedCheckpointPromotionRecovery,
    ProductionAttemptCheckpointRestoreError,
    authenticate_production_exact_checkpoint_replay_oracle_promotion,
    decode_crucible_attempt_execution, install_attempt_production_exact_checkpoint,
    resolve_attempt_execution_input,
};

use super::stage_publish::{
    replay_checkpoint_causal_boundary, validate_and_prepare_production_paused_checkpoint_promotion,
    validate_savepoint_replay_boundary,
};
use super::types::{
    PausedCheckpointPromotionPreparationError, PausedCheckpointPromotionRecoveryResolutionError,
    PausedCheckpointPromotionRestartPreparationError, PreparedPausedCheckpointPromotionRestart,
    ProductionPausedCheckpointReplayFactory, PublishedPausedCheckpointPromotion,
    ResolvedProductionPausedCheckpointPromotionRecovery,
};

/// Resolves a durable raw pause into owned production-comparison input.
///
/// Repository and artifact authentication happen without supervisor ownership
/// and without writes. The caller supplies the fresh cancellation incarnation
/// that every guarded replay session must share during this recovery attempt.
///
/// # Errors
///
/// Returns [`PausedCheckpointPromotionRecoveryResolutionError`] when the
/// durable execution basis is inconsistent or any immutable semantic input
/// cannot be authenticated and strictly decoded.
pub(crate) fn resolve_production_paused_checkpoint_promotion_recovery(
    store: &CampaignExecutorStore,
    recovery: &PausedCheckpointPromotionRecovery,
    cancellation: ExecutionCancellation,
) -> Result<
    ResolvedProductionPausedCheckpointPromotionRecovery,
    PausedCheckpointPromotionRecoveryResolutionError,
> {
    let basis = recovery.promotion_basis();
    validate_promotion_execution_basis(recovery.key(), recovery.execution_basis(), basis)?;
    store.validate_execution_scope(
        recovery.key().lineage(),
        recovery.key().attempt(),
        basis.start_mode(),
    )?;
    let input = crate::resolve_attempt_execution_input_with_resources(
        store,
        recovery.key(),
        basis.resources(),
    )?;
    validate_capture_attempt_start(&input, basis.start_mode())?;
    let execution =
        crate::decode_crucible_attempt_execution_with_resources(store, &input, basis.resources())?;
    Ok(ResolvedProductionPausedCheckpointPromotionRecovery {
        key: recovery.key(),
        execution_id: recovery.execution(),
        raw: recovery.source(),
        promotion_basis: recovery.promotion_basis(),
        attempt: execution,
        cancellation,
    })
}

fn validate_promotion_execution_basis(
    key: AttemptExecutionKey,
    execution_basis: crucible_campaign::CampaignHash,
    basis: crate::CheckpointPromotionExecutionBasis,
) -> Result<(), PausedCheckpointPromotionRecoveryResolutionError> {
    if attempt_execution_basis_digest_for_start_mode(
        key.lineage(),
        key.attempt(),
        basis.resources(),
        basis.retention(),
        basis.start_mode(),
        basis.retention_policy(),
    ) != execution_basis
    {
        return Err(PausedCheckpointPromotionRecoveryResolutionError::ExecutionBasisMismatch);
    }

    Ok(())
}

fn validate_capture_attempt_start(
    input: &crate::AttemptExecutionInput,
    start_mode: AttemptStartMode,
) -> Result<(), PausedCheckpointPromotionRecoveryResolutionError> {
    let configuration = match start_mode {
        AttemptStartMode::Execute => return Ok(()),
        AttemptStartMode::CaptureMaterializedStart { configuration } => {
            let AttemptStart::Discover {
                configuration: resolved,
            } = input.attempt().start()
            else {
                return Err(PausedCheckpointPromotionRecoveryResolutionError::CaptureStartMismatch);
            };
            (resolved == configuration).then_some(configuration)
        }
        AttemptStartMode::SavepointCapture { configuration, .. } => {
            let resolved = match input.attempt().start() {
                AttemptStart::Discover { configuration } => configuration,
                AttemptStart::Branch { parent, .. } => parent,
                AttemptStart::AfterAttempt { reached, .. } => reached,
            };
            (resolved == configuration).then_some(configuration)
        }
        AttemptStartMode::SelectedSavepoint { .. } => {
            let AttemptStart::AfterAttempt { reached, .. } = input.attempt().start() else {
                return Err(PausedCheckpointPromotionRecoveryResolutionError::CaptureStartMismatch);
            };
            Some(reached)
        }
    };
    if configuration.is_none() {
        return Err(PausedCheckpointPromotionRecoveryResolutionError::CaptureStartMismatch);
    }

    Ok(())
}

/// Prepares one durable paused-root restart phase without supervisor ownership.
///
/// Raw pauses resolve their exact repository input and run the complete guarded
/// multi-node comparison. Staged pairs fully authenticate the published
/// source/replacement relationship and repeat the independent savepoint-boundary
/// replay when that start mode requires it. No path writes immutable objects or
/// operational ledger state.
///
/// # Errors
///
/// Returns [`PausedCheckpointPromotionRestartPreparationError`] when semantic
/// input, guarded comparison, or the staged production pair fails closed.
pub(crate) fn prepare_production_paused_checkpoint_promotion_restart<F>(
    store: &CampaignExecutorStore,
    checkpoints: &ExactCheckpointStore,
    work: &mut CheckpointPromotionRestartWork,
    run_state_root: &Path,
    cancellation: ExecutionCancellation,
    factory: &mut F,
) -> Result<
    PreparedPausedCheckpointPromotionRestart,
    PausedCheckpointPromotionRestartPreparationError,
>
where
    F: ProductionPausedCheckpointReplayFactory,
{
    match work {
        CheckpointPromotionRestartWork::Paused(recovery) => {
            let resolved = resolve_production_paused_checkpoint_promotion_recovery(
                store,
                recovery,
                cancellation,
            )?;
            let target = resolved.target(store, run_state_root, recovery.selected_checkpoint());
            let prepared = validate_and_prepare_production_paused_checkpoint_promotion(
                checkpoints,
                target,
                factory,
            )
            .map_err(Box::new)?;
            Ok(PreparedPausedCheckpointPromotionRestart::Stage(Box::new(
                prepared,
            )))
        }
        CheckpointPromotionRestartWork::Staged(recovery) => {
            let recovery = *recovery;
            let promotion_basis = recovery.promotion_basis();
            if let Some(basis) = promotion_basis {
                validate_promotion_execution_basis(
                    recovery.key(),
                    recovery.execution_basis(),
                    basis,
                )?;
                store.validate_execution_scope(
                    recovery.key().lineage(),
                    recovery.key().attempt(),
                    basis.start_mode(),
                )?;
            }
            let input = match promotion_basis {
                Some(basis) => crate::resolve_attempt_execution_input_with_resources(
                    store,
                    recovery.key(),
                    basis.resources(),
                )?,
                None => resolve_attempt_execution_input(store, recovery.key())?,
            };
            if let Some(basis) = promotion_basis {
                validate_capture_attempt_start(&input, basis.start_mode())?;
            }
            let execution = match promotion_basis {
                Some(basis) => crate::decode_crucible_attempt_execution_with_resources(
                    store,
                    &input,
                    basis.resources(),
                )?,
                None => decode_crucible_attempt_execution(store, &input)?,
            };
            if matches!(
                promotion_basis.map(|basis| basis.start_mode()),
                Some(AttemptStartMode::SavepointCapture { .. } | AttemptStartMode::Execute)
            ) {
                let (initial, post_selection) = execution_start_parts(&execution);
                let installed = install_attempt_production_exact_checkpoint(
                    checkpoints,
                    recovery.source(),
                    execution.scenario(),
                    initial,
                    post_selection,
                    &cancellation,
                )
                .map_err(PausedCheckpointPromotionPreparationError::from)
                .map_err(Box::new)?;
                let basis = promotion_basis.ok_or(
                    PausedCheckpointPromotionRecoveryResolutionError::ExecutionBasisMismatch,
                )?;
                let replay = match basis.start_mode() {
                    AttemptStartMode::SavepointCapture { .. } => factory
                        .replay_savepoint_capture(
                            &execution,
                            run_state_root,
                            &cancellation,
                            basis.resources(),
                        )
                        .map_err(PausedCheckpointPromotionPreparationError::from),
                    AttemptStartMode::Execute => replay_checkpoint_causal_boundary(
                        factory,
                        &execution,
                        run_state_root,
                        &cancellation,
                        basis.resources(),
                        installed.configuration(),
                        installed.scheduler(),
                    ),
                    _ => Err(PausedCheckpointPromotionPreparationError::SavepointReplayMismatch),
                }
                .map_err(Box::new)?;
                validate_savepoint_replay_boundary(
                    replay,
                    installed.configuration(),
                    installed.scheduler(),
                )
                .map_err(Box::new)?;
            }
            let materialized_start = match promotion_basis.map(|basis| basis.start_mode()) {
                Some(AttemptStartMode::CaptureMaterializedStart { .. }) => {
                    let CrucibleResolvedAttemptStart::Discover { configuration } =
                        execution.start()
                    else {
                        return Err(
                            PausedCheckpointPromotionRecoveryResolutionError::CaptureStartMismatch
                                .into(),
                        );
                    };
                    Some(configuration)
                }
                Some(AttemptStartMode::SavepointCapture { .. } | AttemptStartMode::Execute)
                | Some(AttemptStartMode::SelectedSavepoint { .. })
                | None => None,
            };
            let published = recover_published_production_paused_checkpoint_promotion(
                checkpoints,
                execution.scenario(),
                &cancellation,
                recovery,
                materialized_start,
            )?;
            Ok(PreparedPausedCheckpointPromotionRestart::Reconcile(
                Box::new(published),
            ))
        }
    }
}

fn execution_start_parts(
    execution: &CrucibleAttemptExecution,
) -> (&Configuration, Option<&Configuration>) {
    match execution.start() {
        CrucibleResolvedAttemptStart::Discover { configuration } => (configuration, None),
        CrucibleResolvedAttemptStart::Branch {
            parent, selected, ..
        } => (parent, Some(selected)),
        CrucibleResolvedAttemptStart::AfterAttempt { .. } => {
            (execution.start().configuration(), None)
        }
    }
}

/// Reconstructs a published production token from one durable staged pair.
///
/// Both version-five roots and their source-bound replay evidence are checked
/// without writes. Only a pair retained by the staged supervisor ledger can
/// reconstitute the process-local reconciliation claim before the final CAS.
///
/// # Errors
///
/// Returns [`ProductionAttemptCheckpointRestoreError`] when cancellation wins,
/// either root is unavailable or invalid, the scenario differs, or any modeled,
/// artifact, lifecycle, or replay-oracle field changed unexpectedly.
pub(crate) fn recover_published_production_paused_checkpoint_promotion(
    checkpoints: &ExactCheckpointStore,
    source: &ScenarioDefForm,
    cancellation: &ExecutionCancellation,
    recovery: CheckpointPromotionRecovery,
    materialized_start: Option<&Configuration>,
) -> Result<PublishedPausedCheckpointPromotion, ProductionAttemptCheckpointRestoreError> {
    let evidence = authenticate_production_exact_checkpoint_replay_oracle_promotion(
        checkpoints,
        recovery.source(),
        recovery.promoted(),
        source,
        cancellation,
    )?;
    if let Some(materialized_start) = materialized_start {
        let raw = checkpoints
            .load_production_closure_with_cancellation(recovery.source(), cancellation)
            .map_err(map_staged_checkpoint_store_error)?;
        validate_materialized_start_configuration(
            recovery.source(),
            materialized_start,
            raw.configuration(),
        )?;
    }
    if cancellation.is_canceled() {
        return Err(ProductionAttemptCheckpointRestoreError::Canceled);
    }
    // Only the staged ledger pair may restore the ephemeral reconcile claim.
    // Its complete published relationship was authenticated above.
    checkpoints
        .retain_live_replay_promotion(
            recovery.key(),
            recovery.execution(),
            recovery.promoted(),
            evidence,
        )
        .map_err(map_staged_checkpoint_store_error)?;
    Ok(PublishedPausedCheckpointPromotion {
        key: recovery.key(),
        execution: recovery.execution(),
        source: recovery.source(),
        promoted: recovery.promoted(),
        evidence,
    })
}

fn map_staged_checkpoint_store_error(
    error: ExactCheckpointStoreError,
) -> ProductionAttemptCheckpointRestoreError {
    match error {
        ExactCheckpointStoreError::Canceled => ProductionAttemptCheckpointRestoreError::Canceled,
        error => ProductionAttemptCheckpointRestoreError::Checkpoint(error),
    }
}
