//! Repository-backed local attempt execution and canonical completion handoff.
//!
//! The worker resolves opaque campaign records into one authenticated execution
//! input, delegates guest execution to an injected execution-model adapter, and
//! publishes the returned immutable observation bundle before asking the
//! supervisor to complete its operational execution record. QEMU/session types
//! remain behind [`AttemptExecutionModel`]; campaign storage stays language and
//! runtime neutral.

#[cfg(test)]
use std::sync::{Arc, Mutex, atomic::Ordering};
#[cfg(test)]
use std::time::Duration;

use crucible_campaign::{
    CampaignExecutorStore, CampaignLineage, CampaignRepositoryError, ExecutorRejection,
    FindingExactCheckpointAuthenticator, ObservationCandidate, ObservationId,
};

use crate::exact_checkpoint_store::AttemptCheckpointResultState;
#[cfg(test)]
use crate::supervision::AssignmentHostWatchdogGuard;
use crate::{
    AssignmentLedger, AttemptAdmissionValidator, AttemptCheckpointResult, CancellationOutcome,
    CheckpointCompletionOutcome, CheckpointPublicationOutcome, CompletionOutcome,
    DirectoryPreparedResultJournal, ExactCheckpointStore, ExactCheckpointStoreError,
    LocalExecutorError, LocalExecutorSupervisor, PreparedAttemptCheckpoint,
    PreparedCrucibleFindingCandidate, PreparedResultJournalCreateDisposition,
    PreparedResultJournalError, PreparedResultJournalNamespace, PreparedSemanticAttemptResult,
    PreparedSemanticResultCodecError, ProductionExactCheckpointPublication, QueuedAttempt,
    TerminalFailureOutcome,
};
#[cfg(test)]
use crate::{ExecutionCancellation, ExecutionCheckpointRequest};

mod execution_context;
mod origin_resolution;
mod result;
#[cfg(test)]
mod tests;
mod worker;

pub use execution_context::{AttemptExecutionContext, ExecutionQuantumBudgetError};
pub use origin_resolution::{
    AttemptExecutionInput, AttemptExecutionRuntimeBasis, ResolvedAttemptOrigin,
    ResolvedAttemptOrigins, ResolvedAttemptStart, resolve_attempt_execution_input,
    resolve_attempt_execution_input_with_resources,
};
pub use result::*;
pub use worker::{
    AttemptExecutionDisposition, AttemptExecutionModel, AttemptExecutionProduct,
    AttemptExecutionReconciliationStep, AttemptWorkResult, AttemptWorkerFailure,
    LocalAttemptWorker, RepositoryAttemptWorker, RepositoryAttemptWorkerError,
};
#[cfg(test)]
use worker::{capture_start_validation_reason, complete_host_watchdog};
