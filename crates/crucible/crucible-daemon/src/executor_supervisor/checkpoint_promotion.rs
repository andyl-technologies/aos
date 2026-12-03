//! Durable supervisor phases for paused-root replay-oracle promotion.

use crucible_campaign::{CampaignHash, ExactCheckpointId, ExecutionId};

use super::{
    AttemptAdvance, LocalExecutorError, LocalExecutorSupervisor, SelectedExactCheckpointRoot,
};
use crate::{
    AssignmentLedger, AttemptAdmissionValidator, AttemptExecutionKey, AttemptRuntimeState,
    CheckpointPromotionExecutionBasis, PausedCheckpointPhase,
};

/// Durable outcome of reserving a replay-validated paused-root replacement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckpointPromotionStageOutcome {
    /// The paused source advanced to a retained source/replacement pair.
    Staged,
    /// The exact source/replacement pair was already staged.
    AlreadyStaged,
    /// The replacement was already the complete paused root.
    AlreadyPromoted,
    /// The supplied execution or source root is no longer current.
    NotCurrent,
}

/// Idempotent result of completing or abandoning paused-root promotion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckpointPromotionCompletionOutcome {
    /// The complete replacement became the paused resume root.
    Promoted,
    /// The replacement was already the complete paused resume root.
    AlreadyPromoted,
    /// A staged replacement was abandoned and the raw source restored.
    Reverted,
    /// The supplied execution or root pair is no longer current.
    NotCurrent,
}

/// Restart-recoverable identity of one staged paused-root promotion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckpointPromotionRecovery {
    key: AttemptExecutionKey,
    execution_basis: CampaignHash,
    execution: ExecutionId,
    source: ExactCheckpointId,
    promoted: ExactCheckpointId,
    promotion_basis: Option<CheckpointPromotionExecutionBasis>,
}

impl CheckpointPromotionRecovery {
    /// Returns the exact lineage-qualified attempt key.
    #[must_use]
    pub const fn key(self) -> AttemptExecutionKey {
        self.key
    }

    /// Returns the assignment-neutral execution-contract digest.
    #[must_use]
    pub const fn execution_basis(self) -> CampaignHash {
        self.execution_basis
    }

    /// Returns the execution that produced the paused source.
    #[must_use]
    pub const fn execution(self) -> ExecutionId {
        self.execution
    }

    /// Returns the retained raw source root.
    #[must_use]
    pub const fn source(self) -> ExactCheckpointId {
        self.source
    }

    /// Returns the retained expected replacement root.
    #[must_use]
    pub const fn promoted(self) -> ExactCheckpointId {
        self.promoted
    }

    /// Returns the execution contract retained for regeneration after restart.
    #[must_use]
    pub const fn promotion_basis(self) -> Option<CheckpointPromotionExecutionBasis> {
        self.promotion_basis
    }
}

/// Restart-recoverable identity of one raw paused root awaiting validation.
#[derive(Debug)]
pub struct PausedCheckpointPromotionRecovery {
    key: AttemptExecutionKey,
    execution_basis: CampaignHash,
    execution: ExecutionId,
    source: ExactCheckpointId,
    promotion_basis: CheckpointPromotionExecutionBasis,
    selected_checkpoint: Option<SelectedExactCheckpointRoot>,
}

impl PausedCheckpointPromotionRecovery {
    /// Returns the exact lineage-qualified attempt key.
    #[must_use]
    pub const fn key(&self) -> AttemptExecutionKey {
        self.key
    }

    /// Returns the assignment-neutral execution-contract digest.
    #[must_use]
    pub const fn execution_basis(&self) -> CampaignHash {
        self.execution_basis
    }

    /// Returns the execution that produced the raw paused root.
    #[must_use]
    pub const fn execution(&self) -> ExecutionId {
        self.execution
    }

    /// Returns the complete raw root awaiting replay-oracle validation.
    #[must_use]
    pub const fn source(&self) -> ExactCheckpointId {
        self.source
    }

    /// Returns the exact resource and retention basis of the paused execution.
    #[must_use]
    pub const fn promotion_basis(&self) -> CheckpointPromotionExecutionBasis {
        self.promotion_basis
    }

    pub(crate) fn selected_checkpoint(&mut self) -> &mut Option<SelectedExactCheckpointRoot> {
        &mut self.selected_checkpoint
    }
}

/// One durable paused-root recovery phase discovered during executor startup.
#[derive(Debug)]
pub enum CheckpointPromotionRestartWork {
    /// A raw paused root still needs replay-oracle comparison and publication.
    Paused(PausedCheckpointPromotionRecovery),
    /// A source/replacement pair was already durably staged.
    Staged(CheckpointPromotionRecovery),
}

impl<L, V> LocalExecutorSupervisor<L, V>
where
    L: AssignmentLedger,
    V: AttemptAdmissionValidator,
{
    /// Checks whether queued promotion work still names the exact durable phase.
    ///
    /// This short ledger read lets a worker discard superseded queue entries
    /// before opening immutable input or launching QEMU. The staging and
    /// completion operations still repeat their compare-and-swap checks, so a
    /// state change after this preflight remains fail closed.
    ///
    /// # Errors
    ///
    /// Returns [`LocalExecutorError::Ledger`] when the durable record cannot be
    /// read safely.
    pub(crate) fn checkpoint_promotion_work_is_current(
        &self,
        work: &CheckpointPromotionRestartWork,
    ) -> Result<bool, LocalExecutorError<L::Error>> {
        let key = match work {
            CheckpointPromotionRestartWork::Paused(recovery) => recovery.key,
            CheckpointPromotionRestartWork::Staged(recovery) => recovery.key,
        };
        let state = self
            .ledger
            .load_attempt(key)
            .map_err(LocalExecutorError::Ledger)?;

        Ok(match (work, state) {
            (
                CheckpointPromotionRestartWork::Paused(recovery),
                Some(AttemptRuntimeState::Paused {
                    execution_basis,
                    execution,
                    checkpoint,
                    phase: PausedCheckpointPhase::Raw,
                    promotion_basis: Some(promotion_basis),
                    ..
                }),
            ) => {
                execution_basis == recovery.execution_basis
                    && execution == recovery.execution
                    && checkpoint == recovery.source
                    && promotion_basis == recovery.promotion_basis
            }
            (
                CheckpointPromotionRestartWork::Staged(recovery),
                Some(AttemptRuntimeState::CheckpointPromoting {
                    execution_basis,
                    execution,
                    source_checkpoint,
                    promoted_checkpoint,
                    promotion_basis,
                    ..
                }),
            ) => {
                execution_basis == recovery.execution_basis
                    && execution == recovery.execution
                    && source_checkpoint == recovery.source
                    && promoted_checkpoint == recovery.promoted
                    && promotion_basis == recovery.promotion_basis
            }
            _ => false,
        })
    }

    /// Checks whether a finished worker's execution can still stage or retry promotion.
    ///
    /// # Errors
    ///
    /// Returns a ledger error when the attempt state cannot be read safely.
    pub(crate) fn replay_promotion_execution_is_inactive(
        &self,
        key: AttemptExecutionKey,
        execution: ExecutionId,
    ) -> Result<bool, LocalExecutorError<L::Error>> {
        let state = self
            .ledger
            .load_attempt(key)
            .map_err(LocalExecutorError::Ledger)?;
        Ok(match state {
            Some(AttemptRuntimeState::Paused {
                execution: current,
                phase: PausedCheckpointPhase::Promoted,
                ..
            }) if current == execution => true,
            Some(current) => current.execution() != execution,
            None => true,
        })
    }

    /// Loads one raw paused root ready for replay-oracle promotion.
    ///
    /// This is a short operational-ledger read used after checkpoint
    /// reconciliation and after reverting an incomplete staged replacement.
    /// Immutable checkpoint authentication and QEMU work must happen only after
    /// the caller releases actor ownership.
    ///
    /// # Errors
    ///
    /// Returns [`LocalExecutorError::Ledger`] when the durable record cannot be
    /// read safely.
    pub fn paused_checkpoint_promotion_recovery(
        &self,
        key: AttemptExecutionKey,
    ) -> Result<Option<PausedCheckpointPromotionRecovery>, LocalExecutorError<L::Error>> {
        let state = self
            .ledger
            .load_attempt(key)
            .map_err(LocalExecutorError::Ledger)?;
        Ok(match state {
            Some(AttemptRuntimeState::Paused {
                execution_basis,
                execution,
                checkpoint,
                phase: PausedCheckpointPhase::Raw,
                promotion_basis: Some(promotion_basis),
                ..
            }) => Some(PausedCheckpointPromotionRecovery {
                key,
                execution_basis,
                execution,
                source: checkpoint,
                promotion_basis,
                selected_checkpoint: Some(SelectedExactCheckpointRoot::after_durable_checkpoint(
                    checkpoint,
                )),
            }),
            Some(_) | None => None,
        })
    }

    /// Streams restartable staged paused-root promotion phases.
    ///
    /// Each reported source pair retains the resource and retention basis
    /// required to authenticate the replacement without launching QEMU.
    /// Immutable checkpoint authentication and replay work must happen only
    /// after the caller releases supervisor ownership.
    ///
    /// # Errors
    ///
    /// Returns [`LocalExecutorError::Ledger`] when durable enumeration is
    /// incomplete or any attempt record is corrupt.
    pub fn visit_checkpoint_promotion_restart_work(
        &self,
        visitor: &mut dyn FnMut(CheckpointPromotionRestartWork),
    ) -> Result<(), LocalExecutorError<L::Error>> {
        self.ledger
            .visit_attempt_states(&mut |key, state| match state {
                AttemptRuntimeState::Paused {
                    execution_basis,
                    execution,
                    checkpoint,
                    phase: PausedCheckpointPhase::Raw,
                    promotion_basis: Some(promotion_basis),
                    ..
                } => visitor(CheckpointPromotionRestartWork::Paused(
                    PausedCheckpointPromotionRecovery {
                        key,
                        execution_basis,
                        execution,
                        source: checkpoint,
                        promotion_basis,
                        selected_checkpoint: Some(
                            SelectedExactCheckpointRoot::after_durable_checkpoint(checkpoint),
                        ),
                    },
                )),
                AttemptRuntimeState::CheckpointPromoting {
                    execution_basis,
                    execution,
                    source_checkpoint,
                    promoted_checkpoint,
                    promotion_basis,
                    ..
                } => visitor(CheckpointPromotionRestartWork::Staged(
                    CheckpointPromotionRecovery {
                        key,
                        execution_basis,
                        execution,
                        source: source_checkpoint,
                        promoted: promoted_checkpoint,
                        promotion_basis,
                    },
                )),
                AttemptRuntimeState::Running { .. }
                | AttemptRuntimeState::CheckpointRequested { .. }
                | AttemptRuntimeState::CheckpointPublishing { .. }
                | AttemptRuntimeState::Paused { .. }
                | AttemptRuntimeState::Publishing { .. }
                | AttemptRuntimeState::Completed { .. }
                | AttemptRuntimeState::Canceled { .. }
                | AttemptRuntimeState::TerminalFailure { .. } => {}
            })
            .map_err(LocalExecutorError::Ledger)
    }

    /// Retains a replay-validated paused-root replacement before publication.
    ///
    /// The source must still be the exact complete paused root produced by
    /// `execution`. Both source and replacement become GC roots in the same
    /// durable CAS. No active execution reservation is created or released.
    pub(crate) fn stage_checkpoint_promotion(
        &mut self,
        key: AttemptExecutionKey,
        execution: ExecutionId,
        source_checkpoint: ExactCheckpointId,
        promoted_checkpoint: ExactCheckpointId,
    ) -> Result<CheckpointPromotionStageOutcome, LocalExecutorError<L::Error>> {
        let current = self
            .ledger
            .load_attempt(key)
            .map_err(LocalExecutorError::Ledger)?;
        let Some(current) = current else {
            return Ok(CheckpointPromotionStageOutcome::NotCurrent);
        };
        match current {
            AttemptRuntimeState::Paused {
                execution_basis,
                origin,
                daemon_epoch,
                execution: current_execution,
                checkpoint,
                phase: PausedCheckpointPhase::Raw,
                promotion_basis,
            } if current_execution == execution && checkpoint == source_checkpoint => {
                let next = AttemptRuntimeState::CheckpointPromoting {
                    execution_basis,
                    origin,
                    daemon_epoch,
                    execution,
                    source_checkpoint,
                    promoted_checkpoint,
                    promotion_basis,
                };
                let advance = self.advance_attempt(key, current, Some(next))?;
                if let AttemptAdvance::CommittedAfterError(error) = advance {
                    return Err(LocalExecutorError::Ledger(error));
                }
                Ok(CheckpointPromotionStageOutcome::Staged)
            }
            AttemptRuntimeState::CheckpointPromoting {
                execution: current_execution,
                source_checkpoint: current_source,
                promoted_checkpoint: current_promoted,
                ..
            } if current_execution == execution
                && current_source == source_checkpoint
                && current_promoted == promoted_checkpoint =>
            {
                Ok(CheckpointPromotionStageOutcome::AlreadyStaged)
            }
            AttemptRuntimeState::CheckpointPromoting {
                execution: current_execution,
                ..
            } if current_execution == execution => Err(LocalExecutorError::ConflictingCheckpoint),
            AttemptRuntimeState::Paused {
                execution: current_execution,
                checkpoint,
                phase: PausedCheckpointPhase::Promoted,
                ..
            } if current_execution == execution && checkpoint == promoted_checkpoint => {
                Ok(CheckpointPromotionStageOutcome::AlreadyPromoted)
            }
            AttemptRuntimeState::Running { .. }
            | AttemptRuntimeState::CheckpointRequested { .. }
            | AttemptRuntimeState::CheckpointPublishing { .. }
            | AttemptRuntimeState::Paused { .. }
            | AttemptRuntimeState::CheckpointPromoting { .. }
            | AttemptRuntimeState::Publishing { .. }
            | AttemptRuntimeState::Completed { .. }
            | AttemptRuntimeState::Canceled { .. }
            | AttemptRuntimeState::TerminalFailure { .. } => {
                Ok(CheckpointPromotionStageOutcome::NotCurrent)
            }
        }
    }

    /// Replaces one staged raw paused root with its complete promoted root.
    pub(crate) fn complete_checkpoint_promotion(
        &mut self,
        key: AttemptExecutionKey,
        execution: ExecutionId,
        source_checkpoint: ExactCheckpointId,
        promoted_checkpoint: ExactCheckpointId,
    ) -> Result<CheckpointPromotionCompletionOutcome, LocalExecutorError<L::Error>> {
        let current = self
            .ledger
            .load_attempt(key)
            .map_err(LocalExecutorError::Ledger)?;
        let Some(current) = current else {
            return Ok(CheckpointPromotionCompletionOutcome::NotCurrent);
        };
        match current {
            AttemptRuntimeState::CheckpointPromoting {
                execution_basis,
                origin,
                daemon_epoch,
                execution: current_execution,
                source_checkpoint: current_source,
                promoted_checkpoint: current_promoted,
                promotion_basis: _,
            } if current_execution == execution
                && current_source == source_checkpoint
                && current_promoted == promoted_checkpoint =>
            {
                let next = AttemptRuntimeState::Paused {
                    execution_basis,
                    origin,
                    daemon_epoch,
                    execution,
                    checkpoint: promoted_checkpoint,
                    phase: PausedCheckpointPhase::Promoted,
                    // A replay-validated replacement is already safe to
                    // resume. Retaining the raw-promotion basis would enqueue
                    // the completed comparison again after every daemon
                    // restart and contend with the resumed execution for the
                    // same bounded host-resource slots.
                    promotion_basis: None,
                };
                let advance = self.advance_attempt(key, current, Some(next))?;
                if let AttemptAdvance::CommittedAfterError(error) = advance {
                    return Err(LocalExecutorError::Ledger(error));
                }
                Ok(CheckpointPromotionCompletionOutcome::Promoted)
            }
            AttemptRuntimeState::Paused {
                execution: current_execution,
                checkpoint,
                phase: PausedCheckpointPhase::Promoted,
                ..
            } if current_execution == execution && checkpoint == promoted_checkpoint => {
                Ok(CheckpointPromotionCompletionOutcome::AlreadyPromoted)
            }
            AttemptRuntimeState::CheckpointPromoting {
                execution: current_execution,
                ..
            } if current_execution == execution => Err(LocalExecutorError::ConflictingCheckpoint),
            AttemptRuntimeState::Running { .. }
            | AttemptRuntimeState::CheckpointRequested { .. }
            | AttemptRuntimeState::CheckpointPublishing { .. }
            | AttemptRuntimeState::Paused { .. }
            | AttemptRuntimeState::CheckpointPromoting { .. }
            | AttemptRuntimeState::Publishing { .. }
            | AttemptRuntimeState::Completed { .. }
            | AttemptRuntimeState::Canceled { .. }
            | AttemptRuntimeState::TerminalFailure { .. } => {
                Ok(CheckpointPromotionCompletionOutcome::NotCurrent)
            }
        }
    }

    /// Abandons an incomplete promotion while retaining the authenticated source.
    pub(crate) fn revert_checkpoint_promotion(
        &mut self,
        key: AttemptExecutionKey,
        execution: ExecutionId,
        source_checkpoint: ExactCheckpointId,
        promoted_checkpoint: ExactCheckpointId,
    ) -> Result<CheckpointPromotionCompletionOutcome, LocalExecutorError<L::Error>> {
        let current = self
            .ledger
            .load_attempt(key)
            .map_err(LocalExecutorError::Ledger)?;
        let Some(current) = current else {
            return Ok(CheckpointPromotionCompletionOutcome::NotCurrent);
        };
        match current {
            AttemptRuntimeState::CheckpointPromoting {
                execution_basis,
                origin,
                daemon_epoch,
                execution: current_execution,
                source_checkpoint: current_source,
                promoted_checkpoint: current_promoted,
                promotion_basis,
            } if current_execution == execution
                && current_source == source_checkpoint
                && current_promoted == promoted_checkpoint =>
            {
                let next = AttemptRuntimeState::Paused {
                    execution_basis,
                    origin,
                    daemon_epoch,
                    execution,
                    checkpoint: source_checkpoint,
                    phase: PausedCheckpointPhase::Raw,
                    promotion_basis,
                };
                let advance = self.advance_attempt(key, current, Some(next))?;
                if let AttemptAdvance::CommittedAfterError(error) = advance {
                    return Err(LocalExecutorError::Ledger(error));
                }
                Ok(CheckpointPromotionCompletionOutcome::Reverted)
            }
            AttemptRuntimeState::Paused {
                execution: current_execution,
                checkpoint,
                phase: PausedCheckpointPhase::Raw,
                ..
            } if current_execution == execution && checkpoint == source_checkpoint => {
                Ok(CheckpointPromotionCompletionOutcome::Reverted)
            }
            AttemptRuntimeState::CheckpointPromoting {
                execution: current_execution,
                ..
            } if current_execution == execution => Err(LocalExecutorError::ConflictingCheckpoint),
            AttemptRuntimeState::Running { .. }
            | AttemptRuntimeState::CheckpointRequested { .. }
            | AttemptRuntimeState::CheckpointPublishing { .. }
            | AttemptRuntimeState::Paused { .. }
            | AttemptRuntimeState::CheckpointPromoting { .. }
            | AttemptRuntimeState::Publishing { .. }
            | AttemptRuntimeState::Completed { .. }
            | AttemptRuntimeState::Canceled { .. }
            | AttemptRuntimeState::TerminalFailure { .. } => {
                Ok(CheckpointPromotionCompletionOutcome::NotCurrent)
            }
        }
    }
}
