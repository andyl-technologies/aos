//! Linear phase tokens, replay factory contracts, and error types for paused checkpoint promotion.

use std::path::Path;

use crucible_campaign::{
    AttemptResourceLimits, AttemptStartMode, CampaignExecutorStore, CampaignRepositoryError,
    ExactCheckpointId, ExecutionId,
};
use crucible_control_api::LifecycleApiError;
use crucible_engine::{Configuration, ScenarioDefForm, World};
use crucible_qemu_host::{QemuReplayValidationExecutor, QemuVmRealizationError};
use crucible_store::content_store::ContentId;
use thiserror::Error;

#[cfg(test)]
use crate::PausedCheckpointPromotionRecovery;
use crate::ProductionVmReplayExactNodeRestoreAdmission;
use crate::executor_supervisor::SelectedExactCheckpointRoot;
use crate::{
    AttemptExecutionKey, CheckpointPromotionStageOutcome, CrucibleArtifactError,
    CrucibleAttemptExecution, CrucibleResolvedAttemptStart, ExactCheckpointStoreError,
    ExecutionCancellation, PreparedProductionAttemptReplayOraclePromotion,
    ProductionAttemptCheckpointRestoreError, ProductionBakedGenesisReplayStore,
    QemuAttemptProcessResourceGuard,
};

/// Replay-validated replacement bound to one paused attempt execution.
#[derive(Debug)]
pub(crate) struct PreparedPausedCheckpointPromotion {
    pub(super) key: AttemptExecutionKey,
    pub(super) execution: ExecutionId,
    pub(super) promotion: Box<PreparedProductionAttemptReplayOraclePromotion>,
}

/// Complete semantic and operational basis for one production-root comparison.
pub(crate) struct ProductionPausedCheckpointPromotionTarget<'a> {
    pub(super) key: AttemptExecutionKey,
    pub(super) execution: ExecutionId,
    pub(super) raw: ExactCheckpointId,
    pub(super) source: &'a ScenarioDefForm,
    pub(super) initial: &'a Configuration,
    pub(super) post_selection: Option<&'a Configuration>,
    pub(super) run_state_root: &'a Path,
    pub(super) cancellation: &'a ExecutionCancellation,
    pub(super) resources: AttemptResourceLimits,
    pub(super) start_mode: AttemptStartMode,
    pub(super) attempt: &'a CrucibleAttemptExecution,
    pub(super) replay_store: Option<&'a CampaignExecutorStore>,
    pub(super) selected_checkpoint: &'a mut Option<SelectedExactCheckpointRoot>,
}

/// Owned semantic input for restarting one raw paused-root comparison.
pub(crate) struct ResolvedProductionPausedCheckpointPromotionRecovery {
    pub(super) key: AttemptExecutionKey,
    pub(super) execution_id: ExecutionId,
    pub(super) raw: ExactCheckpointId,
    pub(super) promotion_basis: crate::CheckpointPromotionExecutionBasis,
    pub(super) attempt: CrucibleAttemptExecution,
    pub(super) cancellation: ExecutionCancellation,
}

impl ResolvedProductionPausedCheckpointPromotionRecovery {
    #[cfg(test)]
    pub(crate) fn matches_recovery(&self, recovery: &PausedCheckpointPromotionRecovery) -> bool {
        self.key == recovery.key()
            && self.execution_id == recovery.execution()
            && self.raw == recovery.source()
            && self.promotion_basis == recovery.promotion_basis()
    }

    /// Borrows the complete target for one guarded production comparison.
    #[must_use]
    pub(crate) fn target<'a>(
        &'a self,
        replay_store: &'a CampaignExecutorStore,
        run_state_root: &'a Path,
        selected_checkpoint: &'a mut Option<SelectedExactCheckpointRoot>,
    ) -> ProductionPausedCheckpointPromotionTarget<'a> {
        let (initial, post_selection) = match self.attempt.start() {
            CrucibleResolvedAttemptStart::Discover { configuration } => (configuration, None),
            CrucibleResolvedAttemptStart::Branch {
                parent, selected, ..
            } => (parent, Some(selected)),
            CrucibleResolvedAttemptStart::AfterAttempt { .. } => {
                (self.attempt.start().configuration(), None)
            }
        };
        ProductionPausedCheckpointPromotionTarget {
            key: self.key,
            execution: self.execution_id,
            raw: self.raw,
            source: self.attempt.scenario(),
            initial,
            post_selection,
            run_state_root,
            cancellation: &self.cancellation,
            resources: self.promotion_basis.resources(),
            start_mode: self.promotion_basis.start_mode(),
            attempt: &self.attempt,
            replay_store: Some(replay_store),
            selected_checkpoint,
        }
    }
}

/// Factory for node-specific guarded production replay-oracle sessions.
///
/// The factory installs one aggregate attempt guard for the complete root
/// comparison, then constructs each node's executor and realization store under
/// that retained guard. The caller verifies every executor node, runs both
/// realization paths, and structurally finishes the aggregate guard once.
pub(crate) trait ProductionPausedCheckpointReplayFactory {
    /// Attempt resource owner retained until comparison cleanup.
    type Guard: QemuAttemptProcessResourceGuard;

    /// Installs the single aggregate guard for one complete root comparison.
    ///
    /// # Errors
    ///
    /// Returns a failure that retains the selected root when no resource owner
    /// escaped and consumes it when cleanup required quarantine.
    fn begin_replay(
        &mut self,
        selected_checkpoint: SelectedExactCheckpointRoot,
        cancellation: &ExecutionCancellation,
        resources: AttemptResourceLimits,
    ) -> Result<Self::Guard, crate::crucible_qemu_session::QemuAttemptResourceGuardBeginFailure>;

    /// Prepares one node-specific replay executor under the aggregate guard.
    ///
    /// # Errors
    ///
    /// Returns [`QemuVmRealizationError`] when the baked semantic source or
    /// either replay leg cannot be admitted under the retained guard.
    fn begin_target(
        &mut self,
        world: &World,
        configuration: &Configuration,
        target: ProductionVmReplayExactNodeRestoreAdmission,
        guard: &mut Self::Guard,
    ) -> Result<ProductionPausedCheckpointReplaySession, QemuVmRealizationError>;

    /// Reexecutes one savepoint attempt and returns its reached modeled boundary.
    ///
    /// # Errors
    ///
    /// Returns [`QemuVmRealizationError`] when the attempt cannot be replayed
    /// under the supplied resource and cancellation authority or its exact
    /// reached boundary cannot be collected.
    fn replay_savepoint_capture(
        &mut self,
        attempt: &CrucibleAttemptExecution,
        run_state_root: &Path,
        cancellation: &ExecutionCancellation,
        resources: AttemptResourceLimits,
    ) -> Result<crate::QemuSavepointReplayProof, QemuVmRealizationError>;

    /// Replays an ordinary attempt to a source checkpoint's exact boundary.
    ///
    /// # Errors
    ///
    /// Returns [`QemuVmRealizationError`] when independent full-world replay
    /// cannot reproduce the target boundary or cleanly reap its QEMU children.
    fn replay_checkpoint_boundary(
        &mut self,
        attempt: &CrucibleAttemptExecution,
        run_state_root: &Path,
        cancellation: &ExecutionCancellation,
        resources: AttemptResourceLimits,
        target: &crate::qemu_campaign_driver::QemuSelectedResumeBoundary,
    ) -> Result<crate::QemuSavepointReplayProof, QemuVmRealizationError>;
}

/// Newly admitted node-specific replay session before either QEMU path starts.
///
/// The value keeps the realization store and fixed-node executor linear while
/// the caller retains the one aggregate attempt guard.
pub(crate) struct ProductionPausedCheckpointReplaySession {
    realization_store: ProductionBakedGenesisReplayStore,
    executor: QemuReplayValidationExecutor,
}

impl ProductionPausedCheckpointReplaySession {
    /// Binds one unopened fixed-node executor to its realization store.
    #[must_use]
    pub(crate) const fn new(
        realization_store: ProductionBakedGenesisReplayStore,
        executor: QemuReplayValidationExecutor,
    ) -> Self {
        Self {
            realization_store,
            executor,
        }
    }

    /// Consumes the admission into its linear realization capabilities.
    #[must_use]
    pub(crate) fn into_parts(
        self,
    ) -> (
        ProductionBakedGenesisReplayStore,
        QemuReplayValidationExecutor,
    ) {
        (self.realization_store, self.executor)
    }
}

impl PreparedPausedCheckpointPromotion {
    /// Binds one complete multi-node production replacement to its owner.
    ///
    /// The production token already proves that the installed raw root and
    /// every source-bound live-node replay result derive this exact no-write
    /// campaign replacement.
    #[must_use]
    pub(crate) fn new(
        key: AttemptExecutionKey,
        execution: ExecutionId,
        promotion: PreparedProductionAttemptReplayOraclePromotion,
    ) -> Self {
        Self {
            key,
            execution,
            promotion: Box::new(promotion),
        }
    }

    /// Returns the raw exact root compared by the replay oracle.
    #[must_use]
    pub(crate) const fn source(&self) -> ExactCheckpointId {
        self.promotion.source()
    }

    /// Returns the expected replacement root containing matching evidence.
    #[must_use]
    pub(crate) const fn promoted(&self) -> ExactCheckpointId {
        self.promotion.promoted()
    }

    pub(crate) fn retire_native_source(&self) -> Result<(), ExactCheckpointStoreError> {
        self.promotion.replacement().retire_native_source()
    }
}

/// Linear proof that both source and replacement are durable retention roots.
#[derive(Debug)]
pub(crate) struct StagedPausedCheckpointPromotion {
    pub(super) prepared: PreparedPausedCheckpointPromotion,
}

impl StagedPausedCheckpointPromotion {
    pub(crate) fn retire_native_source(&self) -> Result<(), ExactCheckpointStoreError> {
        self.prepared.retire_native_source()
    }
}

/// Complete durable replacement awaiting the final paused-state CAS.
#[derive(Debug)]
pub(crate) struct PublishedPausedCheckpointPromotion {
    pub(super) key: AttemptExecutionKey,
    pub(super) execution: ExecutionId,
    pub(super) source: ExactCheckpointId,
    pub(super) promoted: ExactCheckpointId,
    pub(super) evidence: ContentId,
}

impl PublishedPausedCheckpointPromotion {
    /// Returns the raw durable root replaced by this publication.
    #[must_use]
    pub(crate) const fn source(&self) -> ExactCheckpointId {
        self.source
    }

    /// Returns the replay-validated replacement root.
    #[must_use]
    pub(crate) const fn promoted(&self) -> ExactCheckpointId {
        self.promoted
    }
}

/// Result of the short supervisor staging phase.
#[derive(Debug)]
pub(crate) enum PausedCheckpointPromotionStageOutcome {
    /// Immutable publication may proceed outside the supervisor actor.
    Publish(Box<StagedPausedCheckpointPromotion>),
    /// Another idempotent or stale state won without further writes.
    Finished {
        /// Prepared token retained so redundant native state can be retired.
        prepared: Box<PreparedPausedCheckpointPromotion>,
        /// Durable staging disposition.
        outcome: CheckpointPromotionStageOutcome,
    },
}

/// QEMU comparison or no-write promotion preparation failure.
#[derive(Debug, Error)]
pub(crate) enum PausedCheckpointPromotionPreparationError {
    /// Production-root installation or no-write replacement preparation failed.
    #[error(transparent)]
    ProductionRestore(#[from] ProductionAttemptCheckpointRestoreError),
    /// The portable production closure could not stream one raw live target.
    #[error(transparent)]
    ProductionClosure(#[from] LifecycleApiError),
    /// Root-bound and repository choice records do not authenticate the schedule.
    #[error(transparent)]
    ReplayChoices(#[from] crate::qemu_campaign_lifecycle::GuardedCampaignReplayClosureError),
    /// Fat/thin realization, comparison, or mandatory cleanup failed.
    #[error(transparent)]
    Realization(#[from] QemuVmRealizationError),
    /// Independent execution did not reproduce the captured checkpoint boundary.
    #[error("checkpoint does not match an independent full-world replay")]
    SavepointReplayMismatch,
}

/// Failure to resolve one durable raw pause into guarded comparison input.
#[derive(Debug, Error)]
pub(crate) enum PausedCheckpointPromotionRecoveryResolutionError {
    /// Immutable campaign input was unavailable or failed authentication.
    #[error(transparent)]
    Repository(#[from] CampaignRepositoryError),
    /// Nested Crucible scenario or configuration bytes failed strict decoding.
    #[error(transparent)]
    Artifact(#[from] CrucibleArtifactError),
    /// The durable resource/retention basis does not match the attempt key.
    #[error("paused checkpoint promotion execution basis is inconsistent")]
    ExecutionBasisMismatch,
    /// A capture basis does not name this discovery attempt's exact start artifact.
    #[error("paused checkpoint promotion capture start is inconsistent")]
    CaptureStartMismatch,
}

/// No-write restart result ready for a short supervisor or publication phase.
#[derive(Debug)]
pub(crate) enum PreparedPausedCheckpointPromotionRestart {
    /// A raw pause passed semantic resolution and guarded replay comparison.
    Stage(Box<PreparedPausedCheckpointPromotion>),
    /// A staged replacement was already complete and reauthenticated.
    Reconcile(Box<PublishedPausedCheckpointPromotion>),
}

/// Failure to prepare one durable promotion phase after restart.
#[derive(Debug, Error)]
pub(crate) enum PausedCheckpointPromotionRestartPreparationError {
    /// Raw-pause semantic input or its execution basis was invalid.
    #[error(transparent)]
    Resolution(#[from] PausedCheckpointPromotionRecoveryResolutionError),
    /// A staged pair's immutable attempt input was unavailable or invalid.
    #[error(transparent)]
    Repository(#[from] CampaignRepositoryError),
    /// A staged pair's nested Crucible input failed strict decoding.
    #[error(transparent)]
    Artifact(#[from] CrucibleArtifactError),
    /// Guarded raw-root comparison or no-write replacement preparation failed.
    #[error(transparent)]
    Preparation(#[from] Box<PausedCheckpointPromotionPreparationError>),
    /// A staged production source/replacement pair failed full authentication.
    #[error(transparent)]
    Staged(#[from] ProductionAttemptCheckpointRestoreError),
}

/// Staging failure retaining the sole prepared promotion token.
#[derive(Debug, Error)]
#[error("paused exact-checkpoint promotion staging failed")]
pub(crate) struct PausedCheckpointPromotionStagingError<E> {
    /// Prepared promotion retained for exact actor retry or abandonment.
    pub prepared: Box<PreparedPausedCheckpointPromotion>,
    /// Supervisor or operational-ledger failure.
    pub source: E,
}

/// Immutable publication failure retaining the staged promotion token.
#[derive(Debug, Error)]
#[error("paused exact-checkpoint promotion publication failed")]
pub(crate) struct PausedCheckpointPromotionPublicationError {
    /// Staged promotion retained for exact publication retry or abandonment.
    pub staged: Box<StagedPausedCheckpointPromotion>,
    /// Immutable checkpoint-store failure.
    pub source: ExactCheckpointStoreError,
}

/// Final reconciliation failure retaining the complete published root token.
#[derive(Debug, Error)]
#[error("paused exact-checkpoint promotion reconciliation failed")]
pub(crate) struct PausedCheckpointPromotionReconcileError<E> {
    /// Published promotion retained for exact actor retry.
    pub published: Box<PublishedPausedCheckpointPromotion>,
    /// Supervisor or operational-ledger failure.
    pub source: E,
}
