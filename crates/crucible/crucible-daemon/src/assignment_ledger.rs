//! Crash-safe operational assignment records for the local executor.
//!
//! The ledger separates immutable assignment replies from mutable per-attempt
//! runtime state. Directory records are addressed directly by assignment or
//! attempt identity, so restart recovery does not materialize daemon history in
//! memory. Every file is bounded, checksummed, strictly decoded, and published
//! through an fsynced staging file followed by an atomic link or rename.
//! Startup accepts only a bounded inventory of exact v16 attempt records; stale
//! staging names and every noncurrent record shape fail closed.
//! Retention administration is a separate mutable capability whose fence binds
//! one combined operational-root scan to a persistent generation.
//!
//! The directory layout is:
//!
//! ```text
//! <ledger>/
//!   writer.lock
//!   retention-state-v1
//!   assignments/<two-hex>/<assignment-id-hex>
//!   attempts/<two-hex>/<attempt-key-hash>
//! ```

use std::fs::File;
use std::path::Path;
use std::sync::atomic::AtomicU64;

use crucible_campaign::{
    AssignmentId, AttemptAdmissionId, AttemptExecutionScope, AttemptId, AttemptResourceLimits,
    AttemptRetentionPolicyBasis, AttemptRetentionPolicyDisposition, AttemptStartMode,
    CampaignCodecError, CampaignFactId, CampaignHash, CampaignLineageId, CampaignPolicyId,
    CampaignSnapshotId, ConfigurationArtifactId, DaemonEpoch, ExactCheckpointId, ExecutionId,
    ExecutionRetentionIntent, FindingCandidateBundleId, ObservationId, SubmitAttemptRequest,
    SubmitAttemptResponse, attempt_execution_basis_digest_for_start_mode,
};

mod directory;
mod memory;
mod model;
mod record_codec;

pub(crate) use directory::directory_assignment_retention_generation;
pub use directory::{
    AssignmentLedgerError, DirectoryAssignmentLedger, visit_directory_attempt_states_bounded,
};
use directory::{corrupt, encode_hex, io_error, read_optional_with_limit, replace_mutable};
pub use memory::MemoryAssignmentLedger;
pub use model::{
    AssignmentPublish, AssignmentRecord, AttemptExecutionKey, AttemptExecutionOrigin,
    AttemptRuntimeState, AttemptStateCas, CheckpointPromotionExecutionBasis,
    CompletedFindingCandidate, ExactCheckpointResumeBasis, PausedCheckpointPhase,
    emit_attempt_cas_event,
};
use record_codec::*;

const ASSIGNMENT_MAGIC: &[u8] = b"crucible.executor.assignment-record.v1\0";
const ATTEMPT_STATE_MAGIC: &[u8] = b"crucible.executor.attempt-state-record.v16\0";
const ASSIGNMENT_CHECKSUM_DOMAIN: &str = "crucible.executor.assignment-record.v1";
const ATTEMPT_STATE_CHECKSUM_DOMAIN: &str = "crucible.executor.attempt-state-record.v16";
const RETENTION_STATE_MAGIC: &[u8] = b"crucible.executor.assignment-retention-state.v1\0";
const RETENTION_STATE_CHECKSUM_DOMAIN: &str = "crucible.executor.assignment-retention-state.v1";
const RETENTION_GENERATION_DOMAIN: &str = "crucible.executor.assignment-retention-generation.v1";
const RETENTION_STATE_FILE: &str = "retention-state-v1";
const MAX_LEDGER_RECORD_BYTES: u64 = 16 * 1024;
const MAX_RETENTION_STATE_BYTES: u64 = 256;
const MAX_TYPED_ID_BYTES: usize = 256;
const MAX_RUNTIME_ATTEMPT_RECORDS: usize = 1_000_000;
const MAX_RUNTIME_ATTEMPT_SHARDS: usize = 256;

static STAGING_COUNTER: AtomicU64 = AtomicU64::new(0);
static MEMORY_LEDGER_INSTANCE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Exact digest of one stable operational retention-root inventory.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AssignmentRetentionGeneration([u8; 32]);

impl AssignmentRetentionGeneration {
    /// Builds a backend-defined generation from exactly 32 canonical bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the raw generation digest.
    #[must_use]
    pub const fn as_bytes(self) -> [u8; 32] {
        self.0
    }

    /// Renders the generation as canonical lowercase hexadecimal text.
    #[must_use]
    pub fn to_hex(self) -> String {
        encode_hex(&self.0)
    }
}

/// One durable operational root observed under an assignment-ledger fence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssignmentRetentionRoot {
    /// One in-progress or completed observation publication.
    Observation(ObservationId),
    /// One in-progress or paused exact-checkpoint publication.
    ExactCheckpoint(ExactCheckpointId),
    /// One executor-produced finding candidate awaiting incorporation acknowledgement.
    FindingCandidate(FindingCandidateBundleId),
}

/// Terminal evidence that one fenced assignment-ledger inventory completed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssignmentRetentionSummary {
    generation: AssignmentRetentionGeneration,
    attempt_records: u64,
    observation_roots: u64,
    checkpoint_roots: u64,
    finding_candidate_roots: u64,
}

impl AssignmentRetentionSummary {
    /// Builds terminal counters for one completed backend inventory.
    #[must_use]
    pub const fn new(
        generation: AssignmentRetentionGeneration,
        attempt_records: u64,
        observation_roots: u64,
        checkpoint_roots: u64,
        finding_candidate_roots: u64,
    ) -> Self {
        Self {
            generation,
            attempt_records,
            observation_roots,
            checkpoint_roots,
            finding_candidate_roots,
        }
    }

    /// Returns the exact operational-ledger generation.
    #[must_use]
    pub const fn generation(self) -> AssignmentRetentionGeneration {
        self.generation
    }

    /// Returns the number of authenticated attempt records visited.
    #[must_use]
    pub const fn attempt_records(self) -> u64 {
        self.attempt_records
    }

    /// Returns the number of observation roots emitted.
    #[must_use]
    pub const fn observation_roots(self) -> u64 {
        self.observation_roots
    }

    /// Returns the number of exact-checkpoint roots emitted.
    #[must_use]
    pub const fn checkpoint_roots(self) -> u64 {
        self.checkpoint_roots
    }

    /// Returns the number of pending finding-candidate roots emitted.
    #[must_use]
    pub const fn finding_candidate_roots(self) -> u64 {
        self.finding_candidate_roots
    }

    fn visit(
        &mut self,
        state: AttemptRuntimeState,
        visitor: &mut dyn FnMut(
            AssignmentRetentionRoot,
        ) -> Result<(), AssignmentRetentionVisitorError>,
    ) -> Result<(), AssignmentRetentionVisitorError> {
        self.attempt_records = self
            .attempt_records
            .checked_add(1)
            .ok_or(AssignmentRetentionVisitorError::LimitExceeded)?;
        if let Some(observation) = state.observation() {
            self.observation_roots = self
                .observation_roots
                .checked_add(1)
                .ok_or(AssignmentRetentionVisitorError::LimitExceeded)?;
            visitor(AssignmentRetentionRoot::Observation(observation))?;
        }
        if let Some(candidate) = state.pending_finding_candidate() {
            self.finding_candidate_roots = self
                .finding_candidate_roots
                .checked_add(1)
                .ok_or(AssignmentRetentionVisitorError::LimitExceeded)?;
            visitor(AssignmentRetentionRoot::FindingCandidate(candidate))?;
        }
        for checkpoint in state.retained_checkpoint_roots().into_iter().flatten() {
            self.checkpoint_roots = self
                .checkpoint_roots
                .checked_add(1)
                .ok_or(AssignmentRetentionVisitorError::LimitExceeded)?;
            visitor(AssignmentRetentionRoot::ExactCheckpoint(checkpoint))?;
        }
        Ok(())
    }
}

/// Stable reason a retention-inventory consumer stopped a fenced scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AssignmentRetentionVisitorError {
    /// The consumer's checked work or output bound was exhausted.
    #[error("assignment retention inventory limit exceeded")]
    LimitExceeded,
}

/// Failure to complete one fenced assignment-ledger inventory.
#[derive(Debug, thiserror::Error)]
pub enum AssignmentRetentionInventoryError<E> {
    /// The ledger could not authenticate or enumerate its complete state.
    #[error("assignment retention inventory backend failed")]
    Backend(#[source] E),
    /// The inventory consumer rejected a tentative record prefix.
    #[error(transparent)]
    Visitor(#[from] AssignmentRetentionVisitorError),
}

/// Exclusive authority over one operational assignment-ledger root inventory.
///
/// Visitor output is tentative until terminal success. The visitor must not
/// reenter the fenced ledger.
pub trait AssignmentRetentionFence {
    /// Backend-specific persistence or authentication failure.
    type BackendError;

    /// Streams every durable observation, exact-checkpoint, and finding-candidate root once.
    ///
    /// # Errors
    ///
    /// Returns [`AssignmentRetentionInventoryError::Backend`] when the ledger
    /// cannot authenticate or completely enumerate its state, or
    /// [`AssignmentRetentionInventoryError::Visitor`] when the consumer stops
    /// the scan.
    fn visit_roots(
        &mut self,
        visitor: &mut dyn FnMut(
            AssignmentRetentionRoot,
        ) -> Result<(), AssignmentRetentionVisitorError>,
    ) -> Result<AssignmentRetentionSummary, AssignmentRetentionInventoryError<Self::BackendError>>;

    /// Loads one attempt while retaining exclusive root-inventory authority.
    ///
    /// This method lets a coordinator reauthenticate an incorporated finding
    /// against the current campaign head and then release the matching
    /// operational root without recursively acquiring the ledger fence.
    ///
    /// # Errors
    ///
    /// Returns the backend error when the current record cannot be read and
    /// authenticated.
    fn load_attempt(
        &mut self,
        key: AttemptExecutionKey,
    ) -> Result<Option<AttemptRuntimeState>, Self::BackendError>;

    /// Replaces one exact attempt state while retaining the same fence.
    ///
    /// # Errors
    ///
    /// Returns the backend error when the compare-and-swap cannot be made
    /// durable or its outcome cannot be determined safely.
    fn compare_exchange_attempt(
        &mut self,
        key: AttemptExecutionKey,
        expected: Option<AttemptRuntimeState>,
        next: Option<AttemptRuntimeState>,
    ) -> Result<AttemptStateCas, Self::BackendError>;
}

/// Separate maintenance capability for operational assignment-ledger roots.
pub trait AssignmentRetentionAdmin {
    /// Backend-specific fence-acquisition and inventory failure.
    type Error;

    /// Acquires exclusive root-inventory authority for this ledger.
    ///
    /// # Errors
    ///
    /// Returns the backend error when the ledger cannot establish a complete,
    /// stable root inventory or load its persistent generation.
    fn acquire_retention_fence(
        &mut self,
    ) -> Result<Box<dyn AssignmentRetentionFence<BackendError = Self::Error> + '_>, Self::Error>;
}

/// Pluggable operational ledger used by the single-host executor supervisor.
pub trait AssignmentLedger {
    /// Backend-specific persistence failure.
    type Error;

    /// Loads an immutable assignment response by exact assignment identity.
    ///
    /// A successful existing-record result also reestablishes durable parent
    /// directory metadata after a prior commit-indeterminate publication.
    ///
    /// # Errors
    ///
    /// Returns the backend error when absence cannot be distinguished safely or
    /// when an existing record is malformed, corrupt, or inconsistent.
    fn load_assignment(
        &self,
        assignment: AssignmentId,
    ) -> Result<Option<AssignmentRecord>, Self::Error>;

    /// Conditionally publishes one immutable assignment response.
    ///
    /// # Errors
    ///
    /// Returns the backend error when durable publication or validation fails.
    fn publish_assignment(
        &mut self,
        record: &AssignmentRecord,
    ) -> Result<AssignmentPublish, Self::Error>;

    /// Loads durable runtime state for one lineage-qualified semantic attempt.
    ///
    /// A successful result, including absence, also reestablishes durable
    /// parent-directory metadata when the directory exists. A caller may
    /// therefore use the result to reconcile a prior compare-exchange error.
    ///
    /// # Errors
    ///
    /// Returns the backend error when absence cannot be distinguished safely or
    /// when an existing record is malformed, corrupt, or inconsistent.
    fn load_attempt(
        &self,
        key: AttemptExecutionKey,
    ) -> Result<Option<AttemptRuntimeState>, Self::Error>;

    /// Conditionally replaces one attempt runtime state.
    ///
    /// # Errors
    ///
    /// Returns the backend error when durable publication or validation fails.
    fn compare_exchange_attempt(
        &mut self,
        key: AttemptExecutionKey,
        expected: Option<AttemptRuntimeState>,
        next: Option<AttemptRuntimeState>,
    ) -> Result<AttemptStateCas, Self::Error>;

    /// Streams every durable lineage-qualified attempt runtime record.
    ///
    /// This unfenced operation supports bounded executor restart discovery and
    /// diagnostics. Implementations must validate each record's encoded key
    /// against its storage identity and must not materialize the complete
    /// ledger in memory. It is not a generation-bound input to destructive GC;
    /// maintenance code must use [`AssignmentRetentionAdmin`].
    ///
    /// # Errors
    ///
    /// Returns the backend error when enumeration is incomplete or any durable
    /// record is malformed, corrupt, or stored under the wrong identity.
    fn visit_attempt_states(
        &self,
        visitor: &mut dyn FnMut(AttemptExecutionKey, AttemptRuntimeState),
    ) -> Result<(), Self::Error>;

    /// Streams durable in-progress and completed observation retention roots.
    ///
    /// This unfenced operation supports executor recovery and diagnostics. It
    /// is not a generation-bound input to destructive GC; maintenance code
    /// must use [`AssignmentRetentionAdmin`]. The visitor is invoked once per
    /// runtime record that names an observation, and implementations must not
    /// materialize the complete ledger in memory.
    ///
    /// # Errors
    ///
    /// Returns the backend error when the root set cannot be enumerated
    /// completely or any durable runtime record is corrupt.
    fn visit_observation_roots(
        &self,
        visitor: &mut dyn FnMut(ObservationId),
    ) -> Result<(), Self::Error>;

    /// Streams durable in-progress and paused exact-checkpoint roots.
    ///
    /// This unfenced operation supports executor recovery and diagnostics. It
    /// is not a generation-bound input to destructive GC; maintenance code
    /// must use [`AssignmentRetentionAdmin`]. Implementations invoke the
    /// visitor once per runtime record naming a checkpoint and stream without
    /// materializing the complete ledger.
    ///
    /// # Errors
    ///
    /// Returns the backend error when enumeration is incomplete or corrupt.
    fn visit_checkpoint_roots(
        &self,
        visitor: &mut dyn FnMut(ExactCheckpointId),
    ) -> Result<(), Self::Error>;
}

#[derive(Clone, Copy)]
struct AssignmentRetentionState {
    instance: [u8; 32],
    generation: u64,
}

impl AssignmentRetentionState {
    fn advance(&mut self) -> Result<(), AssignmentLedgerError> {
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or(AssignmentLedgerError::GenerationExhausted)?;
        Ok(())
    }

    fn digest(self) -> AssignmentRetentionGeneration {
        let mut material = [0_u8; 40];
        material[..32].copy_from_slice(&self.instance);
        material[32..].copy_from_slice(&self.generation.to_le_bytes());
        AssignmentRetentionGeneration(
            CampaignHash::derive(RETENTION_GENERATION_DOMAIN, &material).as_bytes(),
        )
    }
}

#[cfg(test)]
mod tests;
