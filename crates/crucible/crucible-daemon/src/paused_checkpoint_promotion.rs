//! Crash-safe replay-oracle promotion of paused attempt checkpoints.
//!
//! A freshly captured paused root deliberately carries `NotRun` replay-oracle
//! evidence and is not eligible for production resume. This module keeps QEMU
//! comparison and immutable-store work outside the local supervisor actor,
//! then uses linear phase tokens to establish the promoted root as a durable GC
//! root before its first write.

#[cfg(test)]
use std::collections::BTreeMap;
#[cfg(test)]
use std::path::Path;

#[cfg(test)]
use crate::{
    AssignmentLedger, AttemptExecutionKey, CheckpointPromotionCompletionOutcome,
    CheckpointPromotionRestartWork, CheckpointPromotionStageOutcome, CrucibleAttemptExecution,
    ExactCheckpointStore, ExecutionCancellation, LocalExecutorSupervisor,
    PausedCheckpointPromotionRecovery, ProductionAttemptCheckpointRestoreError,
    install_attempt_production_exact_checkpoint,
    prepare_attempt_production_replay_oracle_promotion,
};
#[cfg(test)]
use crucible_campaign::{
    AttemptResourceLimits, ExactCheckpointId, ExecutionId,
    attempt_execution_basis_digest_for_start_mode,
};
#[cfg(test)]
use crucible_engine::ScenarioDefForm;

mod recovery;
mod stage_publish;
#[cfg(test)]
mod tests;
mod types;

pub(crate) use recovery::prepare_production_paused_checkpoint_promotion_restart;
#[cfg(test)]
pub(crate) use recovery::{
    recover_published_production_paused_checkpoint_promotion,
    resolve_production_paused_checkpoint_promotion_recovery,
};
#[cfg(test)]
pub(crate) use stage_publish::validate_and_prepare_production_paused_checkpoint_promotion;
#[cfg(test)]
use stage_publish::validate_savepoint_replay_boundary;
pub(crate) use stage_publish::{
    publish_staged_paused_checkpoint_promotion, reconcile_published_paused_checkpoint_promotion,
    revert_recovered_paused_checkpoint_promotion, revert_staged_paused_checkpoint_promotion,
    stage_prepared_paused_checkpoint_promotion,
};
#[cfg(test)]
pub(crate) use tests::{
    RepositoryPromotionFixture, prepare_repository_promotion_fixture,
    promote_test_checkpoint_for_resume,
};
#[cfg(test)]
pub(crate) use types::ProductionPausedCheckpointPromotionTarget;
pub(crate) use types::{
    PausedCheckpointPromotionPreparationError, PausedCheckpointPromotionRecoveryResolutionError,
    PausedCheckpointPromotionRestartPreparationError, PausedCheckpointPromotionStageOutcome,
    PreparedPausedCheckpointPromotion, PreparedPausedCheckpointPromotionRestart,
    ProductionPausedCheckpointReplayFactory, ProductionPausedCheckpointReplaySession,
    PublishedPausedCheckpointPromotion, StagedPausedCheckpointPromotion,
};
