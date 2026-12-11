//! Domain value types and state transitions for executor assignment records.

use super::*;

use crucible_campaign::{
    AssignmentId, AttemptExecutionScope, AttemptId, AttemptResourceLimits,
    AttemptRetentionPolicyDisposition, AttemptStartMode, CampaignCodecError, CampaignFactId,
    CampaignHash, CampaignLineageId, DaemonEpoch, ExactCheckpointId, ExecutionId,
    ExecutionRetentionIntent, FindingCandidateBundleId, ObservationId, SubmitAttemptRequest,
    SubmitAttemptResponse,
};

/// One immutable exact request and its first durable protocol response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssignmentRecord {
    pub(super) request: SubmitAttemptRequest,
    pub(super) response: SubmitAttemptResponse,
}

impl AssignmentRecord {
    /// Builds an assignment record whose response authenticates the request.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the response belongs to any other
    /// canonical request basis.
    pub fn new(
        request: SubmitAttemptRequest,
        response: SubmitAttemptResponse,
    ) -> Result<Self, CampaignCodecError> {
        response.validate_for(&request)?;
        Ok(Self { request, response })
    }

    /// Returns the exact request retained for idempotency.
    #[must_use]
    pub const fn request(&self) -> &SubmitAttemptRequest {
        &self.request
    }

    /// Returns the first durable response retained for exact replay.
    #[must_use]
    pub const fn response(&self) -> &SubmitAttemptResponse {
        &self.response
    }
}

/// Exact lineage, attempt, and scope key for operational execution state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct AttemptExecutionKey {
    pub(super) lineage: CampaignLineageId,
    pub(super) attempt: AttemptId,
    pub(super) scope: AttemptExecutionScope,
}

/// Exact resume request bound to one later checkpoint of an execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExactCheckpointResumeBasis {
    /// Idempotent assignment identity for the resume operation.
    pub assignment: AssignmentId,
    /// Digest of every canonical resume-request field.
    pub request_digest: CampaignHash,
    /// Execution incarnation that produced the paused root.
    pub prior_execution: ExecutionId,
    /// Exact checkpoint from which execution must resume.
    pub checkpoint: ExactCheckpointId,
}

/// Durable operational origin of one local execution incarnation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttemptExecutionOrigin {
    /// Execution begins from the immutable attempt's starting configuration.
    Initial,
    /// Execution resumes from one exact durable paused root.
    ExactCheckpoint {
        /// Idempotent assignment identity for the resume operation.
        assignment: AssignmentId,
        /// Digest of every canonical resume-request field.
        request_digest: CampaignHash,
        /// Execution incarnation that produced the paused root.
        prior_execution: ExecutionId,
        /// Exact checkpoint from which execution must resume.
        checkpoint: ExactCheckpointId,
    },
    /// Execution adopts the first authenticated source of a semantic continuation.
    SelectedSavepoint {
        /// Immutable continuation-selection fact that certifies this source.
        certificate: CampaignFactId,
        /// Capture request whose operational scope first owned the source.
        request: CampaignFactId,
        /// Immutable attempt executed by the source capture.
        source_attempt: AttemptId,
        /// Execution incarnation that published the source checkpoint.
        source_execution: ExecutionId,
        /// First physical source fixed by the immutable certificate.
        source_checkpoint: ExactCheckpointId,
        /// Later checkpoint of this semantic execution, when resuming after a pause.
        resume: Option<ExactCheckpointResumeBasis>,
    },
}

impl AttemptExecutionOrigin {
    /// Returns the exact resume checkpoint, when this is a resumed execution.
    #[must_use]
    pub const fn checkpoint(self) -> Option<ExactCheckpointId> {
        match self {
            Self::Initial => None,
            Self::ExactCheckpoint { checkpoint, .. } => Some(checkpoint),
            Self::SelectedSavepoint {
                source_checkpoint,
                resume,
                ..
            } => Some(match resume {
                Some(resume) => resume.checkpoint,
                None => source_checkpoint,
            }),
        }
    }

    /// Returns the immutable selected-source root retained by the certificate.
    #[must_use]
    pub const fn certificate_source_checkpoint(self) -> Option<ExactCheckpointId> {
        match self {
            Self::SelectedSavepoint {
                source_checkpoint, ..
            } => Some(source_checkpoint),
            Self::Initial | Self::ExactCheckpoint { .. } => None,
        }
    }

    /// Returns the later own-checkpoint resume basis, when one is present.
    #[must_use]
    pub const fn resume_basis(self) -> Option<ExactCheckpointResumeBasis> {
        match self {
            Self::ExactCheckpoint {
                assignment,
                request_digest,
                prior_execution,
                checkpoint,
            } => Some(ExactCheckpointResumeBasis {
                assignment,
                request_digest,
                prior_execution,
                checkpoint,
            }),
            Self::SelectedSavepoint { resume, .. } => resume,
            Self::Initial => None,
        }
    }

    /// Preserves a selected certificate while replacing its later resume input.
    #[must_use]
    pub const fn with_resume_basis(self, resume: ExactCheckpointResumeBasis) -> Self {
        match self {
            Self::SelectedSavepoint {
                certificate,
                request,
                source_attempt,
                source_execution,
                source_checkpoint,
                ..
            } => Self::SelectedSavepoint {
                certificate,
                request,
                source_attempt,
                source_execution,
                source_checkpoint,
                resume: Some(resume),
            },
            Self::Initial | Self::ExactCheckpoint { .. } => Self::ExactCheckpoint {
                assignment: resume.assignment,
                request_digest: resume.request_digest,
                prior_execution: resume.prior_execution,
                checkpoint: resume.checkpoint,
            },
        }
    }
}

/// Durable retention disposition for a completed finding candidate.
///
/// The candidate identity remains available after acknowledgement so retries
/// can distinguish an exact released handoff from an observation-only
/// completion. Only the pending variant contributes an operational GC root.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CompletedFindingCandidate {
    /// The completed observation has no finding candidate.
    #[default]
    None,
    /// The executor retains the candidate until coordinator acknowledgement.
    Pending(FindingCandidateBundleId),
    /// The coordinator acknowledged this exact incorporated candidate.
    Acknowledged(FindingCandidateBundleId),
}

impl CompletedFindingCandidate {
    /// Builds the completion disposition for an optional newly published candidate.
    #[must_use]
    pub const fn pending(candidate: Option<FindingCandidateBundleId>) -> Self {
        match candidate {
            Some(candidate) => Self::Pending(candidate),
            None => Self::None,
        }
    }

    /// Returns the candidate identity retained for status and replay.
    #[must_use]
    pub const fn candidate(self) -> Option<FindingCandidateBundleId> {
        match self {
            Self::None => None,
            Self::Pending(candidate) | Self::Acknowledged(candidate) => Some(candidate),
        }
    }

    /// Reports whether the exact candidate was acknowledged as incorporated.
    #[must_use]
    pub const fn is_acknowledged(self) -> bool {
        matches!(self, Self::Acknowledged(_))
    }
}

/// Durable operational contract required to validate a paused root after restart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckpointPromotionExecutionBasis {
    resources: AttemptResourceLimits,
    retention: ExecutionRetentionIntent,
    start_mode: AttemptStartMode,
    retention_policy: AttemptRetentionPolicyDisposition,
}

impl CheckpointPromotionExecutionBasis {
    /// Captures the resource and retention contract for standard execution.
    #[must_use]
    pub const fn new(
        resources: AttemptResourceLimits,
        retention: ExecutionRetentionIntent,
        retention_policy: AttemptRetentionPolicyDisposition,
    ) -> Self {
        Self {
            resources,
            retention,
            start_mode: AttemptStartMode::Execute,
            retention_policy,
        }
    }

    /// Captures the resource, retention, and explicit start contract.
    #[must_use]
    pub const fn new_for_start_mode(
        resources: AttemptResourceLimits,
        retention: ExecutionRetentionIntent,
        start_mode: AttemptStartMode,
        retention_policy: AttemptRetentionPolicyDisposition,
    ) -> Self {
        Self {
            resources,
            retention,
            start_mode,
            retention_policy,
        }
    }

    /// Returns the exact hard ceilings admitted for the paused execution.
    #[must_use]
    pub const fn resources(self) -> AttemptResourceLimits {
        self.resources
    }

    /// Returns the exact retention intent bound into the execution digest.
    #[must_use]
    pub const fn retention(self) -> ExecutionRetentionIntent {
        self.retention
    }

    /// Returns the execution behavior authenticated at initial materialization.
    #[must_use]
    pub const fn start_mode(self) -> AttemptStartMode {
        self.start_mode
    }

    /// Returns the exact automatic-finding retention policy disposition.
    #[must_use]
    pub const fn retention_policy(self) -> AttemptRetentionPolicyDisposition {
        self.retention_policy
    }
}

impl AttemptExecutionKey {
    /// Builds the runtime key for one exact lineage and semantic attempt.
    #[must_use]
    pub const fn new(lineage: CampaignLineageId, attempt: AttemptId) -> Self {
        Self {
            lineage,
            attempt,
            scope: AttemptExecutionScope::Semantic,
        }
    }

    /// Builds a runtime key in one explicit durable execution namespace.
    #[must_use]
    pub const fn new_scoped(
        lineage: CampaignLineageId,
        attempt: AttemptId,
        scope: AttemptExecutionScope,
    ) -> Self {
        Self {
            lineage,
            attempt,
            scope,
        }
    }

    /// Builds the exact runtime key explicitly carried by an assignment.
    #[must_use]
    pub const fn for_request(request: &SubmitAttemptRequest) -> Self {
        Self::new_scoped(
            request.lineage(),
            request.attempt(),
            request.execution_scope(),
        )
    }

    /// Returns the exact campaign lineage.
    #[must_use]
    pub const fn lineage(self) -> CampaignLineageId {
        self.lineage
    }

    /// Returns the immutable semantic attempt.
    #[must_use]
    pub const fn attempt(self) -> AttemptId {
        self.attempt
    }

    /// Returns the exact durable operational namespace.
    #[must_use]
    pub const fn scope(self) -> AttemptExecutionScope {
        self.scope
    }

    /// Returns the stable digest used for ledger and journal storage paths.
    ///
    /// Every key binds its canonical scope bytes under the sole current domain,
    /// so semantic and capture execution state cannot alias.
    #[must_use]
    pub fn storage_digest(self) -> CampaignHash {
        let mut material = Vec::with_capacity(256);
        push_bytes(&mut material, self.lineage.to_text().as_bytes());
        push_bytes(&mut material, self.attempt.to_text().as_bytes());
        push_bytes(&mut material, &self.scope.canonical_bytes());
        CampaignHash::derive("crucible.executor.attempt-execution-key.v2", &material)
    }
}

/// Explicit replay-promotion phase of a durable paused checkpoint record.
///
/// Resume admission accepts only [`Self::Promoted`]. A [`Self::Raw`] record
/// awaits replay-oracle validation and returns a retryable
/// `not-current(promotion-pending)` disposition on submit and resume without
/// losing its promotion work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PausedCheckpointPhase {
    /// Raw captured checkpoint awaiting replay-oracle validation and promotion.
    Raw,
    /// Replay-validated checkpoint eligible for resume admission.
    Promoted,
}

/// Durable operational state for one scoped attempt execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttemptRuntimeState {
    /// One execution is currently owned by a daemon incarnation.
    Running {
        /// Digest of lineage, attempt, resources, and retention.
        execution_basis: CampaignHash,
        /// Initial-start or exact-checkpoint execution origin.
        origin: AttemptExecutionOrigin,
        /// Daemon incarnation that admitted the execution.
        daemon_epoch: DaemonEpoch,
        /// Process-local execution identity.
        execution: ExecutionId,
    },
    /// One execution has durably latched an exact-checkpoint request.
    CheckpointRequested {
        /// Digest of lineage, attempt, resources, and retention.
        execution_basis: CampaignHash,
        /// Initial-start or exact-checkpoint execution origin.
        origin: AttemptExecutionOrigin,
        /// Daemon incarnation that admitted the execution.
        daemon_epoch: DaemonEpoch,
        /// Process-local execution identity.
        execution: ExecutionId,
    },
    /// One execution has durably reserved an exact-checkpoint publication root.
    CheckpointPublishing {
        /// Digest of lineage, attempt, resources, and retention.
        execution_basis: CampaignHash,
        /// Initial-start or exact-checkpoint execution origin.
        origin: AttemptExecutionOrigin,
        /// Daemon incarnation that admitted the execution.
        daemon_epoch: DaemonEpoch,
        /// Process-local execution identity.
        execution: ExecutionId,
        /// Expected exact root, whether or not all immutable bytes are present.
        checkpoint: ExactCheckpointId,
    },
    /// One execution stopped at a complete durable exact checkpoint.
    Paused {
        /// Digest of lineage, attempt, resources, and retention.
        execution_basis: CampaignHash,
        /// Initial-start or exact-checkpoint execution origin.
        origin: AttemptExecutionOrigin,
        /// Daemon incarnation that admitted the paused execution.
        daemon_epoch: DaemonEpoch,
        /// Process-local execution identity.
        execution: ExecutionId,
        /// Complete durable exact-checkpoint root.
        checkpoint: ExactCheckpointId,
        /// Explicit promotion phase distinguishing raw captures from resumable promoted roots.
        phase: PausedCheckpointPhase,
        /// Resource/retention basis needed for automatic promotion recovery.
        promotion_basis: Option<CheckpointPromotionExecutionBasis>,
    },
    /// One paused raw root has durably reserved its replay-validated replacement.
    CheckpointPromoting {
        /// Digest of lineage, attempt, resources, and retention.
        execution_basis: CampaignHash,
        /// Initial-start or exact-checkpoint execution origin.
        origin: AttemptExecutionOrigin,
        /// Daemon incarnation that produced the paused execution.
        daemon_epoch: DaemonEpoch,
        /// Process-local execution identity that produced the paused root.
        execution: ExecutionId,
        /// Raw exact root compared by the replay oracle.
        source_checkpoint: ExactCheckpointId,
        /// Expected replacement root containing matching oracle evidence.
        promoted_checkpoint: ExactCheckpointId,
        /// Resource/retention basis retained across promotion restart.
        promotion_basis: Option<CheckpointPromotionExecutionBasis>,
    },
    /// One execution has durably reserved an observation publication root.
    Publishing {
        /// Digest of lineage, attempt, resources, and retention.
        execution_basis: CampaignHash,
        /// Initial-start or exact-checkpoint execution origin.
        origin: AttemptExecutionOrigin,
        /// Daemon incarnation that admitted the execution.
        daemon_epoch: DaemonEpoch,
        /// Process-local execution identity.
        execution: ExecutionId,
        /// Expected immutable observation, whether or not all bytes are present yet.
        observation: ObservationId,
        /// Expected finding candidate retained before immutable publication.
        finding_candidate: Option<FindingCandidateBundleId>,
    },
    /// One execution published an immutable observation.
    Completed {
        /// Digest of lineage, attempt, resources, and retention.
        execution_basis: CampaignHash,
        /// Initial-start or exact-checkpoint execution origin.
        origin: AttemptExecutionOrigin,
        /// Daemon incarnation that admitted the completed execution.
        daemon_epoch: DaemonEpoch,
        /// Process-local execution identity.
        execution: ExecutionId,
        /// Immutable completed observation.
        observation: ObservationId,
        /// Candidate identity and operational-retention disposition.
        finding_candidate: CompletedFindingCandidate,
    },
    /// The daemon accepted cancellation before canonical completion.
    Canceled {
        /// Digest of lineage, attempt, resources, and retention.
        execution_basis: CampaignHash,
        /// Initial-start or exact-checkpoint execution origin.
        origin: AttemptExecutionOrigin,
        /// Daemon incarnation that admitted the canceled execution.
        daemon_epoch: DaemonEpoch,
        /// Process-local execution identity.
        execution: ExecutionId,
    },
    /// A non-retryable worker failure stopped this execution.
    TerminalFailure {
        /// Digest of lineage, attempt, resources, and retention.
        execution_basis: CampaignHash,
        /// Initial-start or exact-checkpoint execution origin.
        origin: AttemptExecutionOrigin,
        /// Daemon incarnation that admitted the failed execution.
        daemon_epoch: DaemonEpoch,
        /// Process-local execution identity.
        execution: ExecutionId,
    },
}

impl AttemptRuntimeState {
    /// Returns the exact operational execution-contract digest.
    #[must_use]
    pub const fn execution_basis(self) -> CampaignHash {
        match self {
            Self::Running {
                execution_basis, ..
            }
            | Self::CheckpointRequested {
                execution_basis, ..
            }
            | Self::CheckpointPublishing {
                execution_basis, ..
            }
            | Self::Paused {
                execution_basis, ..
            }
            | Self::CheckpointPromoting {
                execution_basis, ..
            }
            | Self::Publishing {
                execution_basis, ..
            }
            | Self::Completed {
                execution_basis, ..
            }
            | Self::Canceled {
                execution_basis, ..
            }
            | Self::TerminalFailure {
                execution_basis, ..
            } => execution_basis,
        }
    }

    /// Returns the durable origin of this execution incarnation.
    #[must_use]
    pub const fn origin(self) -> AttemptExecutionOrigin {
        match self {
            Self::Running { origin, .. }
            | Self::CheckpointRequested { origin, .. }
            | Self::CheckpointPublishing { origin, .. }
            | Self::Paused { origin, .. }
            | Self::CheckpointPromoting { origin, .. }
            | Self::Publishing { origin, .. }
            | Self::Completed { origin, .. }
            | Self::Canceled { origin, .. }
            | Self::TerminalFailure { origin, .. } => origin,
        }
    }

    /// Returns the daemon incarnation that admitted this runtime state.
    #[must_use]
    pub const fn daemon_epoch(self) -> DaemonEpoch {
        match self {
            Self::Running { daemon_epoch, .. }
            | Self::CheckpointRequested { daemon_epoch, .. }
            | Self::CheckpointPublishing { daemon_epoch, .. }
            | Self::Paused { daemon_epoch, .. }
            | Self::CheckpointPromoting { daemon_epoch, .. }
            | Self::Publishing { daemon_epoch, .. }
            | Self::Completed { daemon_epoch, .. }
            | Self::Canceled { daemon_epoch, .. }
            | Self::TerminalFailure { daemon_epoch, .. } => daemon_epoch,
        }
    }

    /// Returns the local execution named by this runtime state.
    #[must_use]
    pub const fn execution(self) -> ExecutionId {
        match self {
            Self::Running { execution, .. }
            | Self::CheckpointRequested { execution, .. }
            | Self::CheckpointPublishing { execution, .. }
            | Self::Paused { execution, .. }
            | Self::CheckpointPromoting { execution, .. }
            | Self::Publishing { execution, .. }
            | Self::Completed { execution, .. }
            | Self::Canceled { execution, .. }
            | Self::TerminalFailure { execution, .. } => execution,
        }
    }

    /// Returns the completed observation, when one was durably published.
    #[must_use]
    pub const fn observation(self) -> Option<ObservationId> {
        match self {
            Self::Publishing { observation, .. } | Self::Completed { observation, .. } => {
                Some(observation)
            }
            Self::Running { .. }
            | Self::CheckpointRequested { .. }
            | Self::CheckpointPublishing { .. }
            | Self::Paused { .. }
            | Self::CheckpointPromoting { .. }
            | Self::Canceled { .. }
            | Self::TerminalFailure { .. } => None,
        }
    }

    /// Returns the finding candidate reported with completion, when present.
    #[must_use]
    pub const fn finding_candidate(self) -> Option<FindingCandidateBundleId> {
        match self {
            Self::Publishing {
                finding_candidate, ..
            } => finding_candidate,
            Self::Completed {
                finding_candidate, ..
            } => finding_candidate.candidate(),
            Self::Running { .. }
            | Self::CheckpointRequested { .. }
            | Self::CheckpointPublishing { .. }
            | Self::Paused { .. }
            | Self::CheckpointPromoting { .. }
            | Self::Canceled { .. }
            | Self::TerminalFailure { .. } => None,
        }
    }

    /// Returns the candidate that remains an operational retention root.
    #[must_use]
    pub(super) const fn pending_finding_candidate(self) -> Option<FindingCandidateBundleId> {
        match self {
            Self::Publishing {
                finding_candidate, ..
            } => finding_candidate,
            Self::Completed {
                finding_candidate: CompletedFindingCandidate::Pending(finding_candidate),
                ..
            } => Some(finding_candidate),
            Self::Completed { .. }
            | Self::Running { .. }
            | Self::CheckpointRequested { .. }
            | Self::CheckpointPublishing { .. }
            | Self::Paused { .. }
            | Self::CheckpointPromoting { .. }
            | Self::Canceled { .. }
            | Self::TerminalFailure { .. } => None,
        }
    }

    /// Returns an exact-checkpoint retention root, when one is durable.
    #[must_use]
    pub const fn checkpoint(self) -> Option<ExactCheckpointId> {
        match self {
            Self::CheckpointPublishing { checkpoint, .. } | Self::Paused { checkpoint, .. } => {
                Some(checkpoint)
            }
            Self::CheckpointPromoting {
                promoted_checkpoint,
                ..
            } => Some(promoted_checkpoint),
            Self::Running { .. }
            | Self::CheckpointRequested { .. }
            | Self::Publishing { .. }
            | Self::Completed { .. }
            | Self::Canceled { .. }
            | Self::TerminalFailure { .. } => None,
        }
    }

    /// Returns the retained input root of a resumed execution, when present.
    #[must_use]
    pub const fn origin_checkpoint(self) -> Option<ExactCheckpointId> {
        self.origin().checkpoint()
    }

    /// Returns the retained raw source while replay-oracle promotion is staged.
    #[must_use]
    pub const fn promotion_source_checkpoint(self) -> Option<ExactCheckpointId> {
        match self {
            Self::CheckpointPromoting {
                source_checkpoint, ..
            } => Some(source_checkpoint),
            Self::Running { .. }
            | Self::CheckpointRequested { .. }
            | Self::CheckpointPublishing { .. }
            | Self::Paused { .. }
            | Self::Publishing { .. }
            | Self::Completed { .. }
            | Self::Canceled { .. }
            | Self::TerminalFailure { .. } => None,
        }
    }

    pub(crate) fn retained_checkpoint_roots(self) -> [Option<ExactCheckpointId>; 4] {
        let current = self.checkpoint();
        let promotion_source = self
            .promotion_source_checkpoint()
            .filter(|checkpoint| Some(*checkpoint) != current);
        let resume_input = self.origin_checkpoint().filter(|checkpoint| {
            Some(*checkpoint) != current && Some(*checkpoint) != promotion_source
        });
        let certificate_source =
            self.origin()
                .certificate_source_checkpoint()
                .filter(|checkpoint| {
                    Some(*checkpoint) != current
                        && Some(*checkpoint) != promotion_source
                        && Some(*checkpoint) != resume_input
                });
        [current, promotion_source, resume_input, certificate_source]
    }

    /// Returns complete checkpoint roots known to be materialized in this state.
    pub(crate) fn materialized_checkpoint_roots(self) -> [Option<ExactCheckpointId>; 4] {
        let current = match self {
            Self::Paused { checkpoint, .. } => Some(checkpoint),
            Self::Running { .. }
            | Self::CheckpointRequested { .. }
            | Self::CheckpointPublishing { .. }
            | Self::CheckpointPromoting { .. }
            | Self::Publishing { .. }
            | Self::Completed { .. }
            | Self::Canceled { .. }
            | Self::TerminalFailure { .. } => None,
        };
        let promotion_source = self.promotion_source_checkpoint();
        let resume_input = self.origin_checkpoint().filter(|checkpoint| {
            Some(*checkpoint) != current && Some(*checkpoint) != promotion_source
        });
        let certificate_source =
            self.origin()
                .certificate_source_checkpoint()
                .filter(|checkpoint| {
                    Some(*checkpoint) != current
                        && Some(*checkpoint) != promotion_source
                        && Some(*checkpoint) != resume_input
                });
        [current, promotion_source, resume_input, certificate_source]
    }

    pub(super) fn validates_for_key(self, key: AttemptExecutionKey) -> bool {
        let scoped_capture = matches!(key.scope(), AttemptExecutionScope::SavepointCapture { .. });
        if scoped_capture
            && (self.origin() != AttemptExecutionOrigin::Initial
                || matches!(
                    self,
                    Self::Running { .. } | Self::Publishing { .. } | Self::Completed { .. }
                ))
        {
            return false;
        }

        if matches!(
            self,
            Self::Paused {
                phase: PausedCheckpointPhase::Promoted,
                promotion_basis: Some(_),
                ..
            }
        ) {
            return false;
        }
        let promotion_basis = match self {
            Self::Paused {
                promotion_basis, ..
            }
            | Self::CheckpointPromoting {
                promotion_basis, ..
            } => promotion_basis,
            _ => None,
        };
        if scoped_capture
            && matches!(
                self,
                Self::Paused {
                    phase: PausedCheckpointPhase::Raw,
                    promotion_basis: None,
                    ..
                } | Self::CheckpointPromoting {
                    promotion_basis: None,
                    ..
                }
            )
        {
            return false;
        }
        promotion_basis.is_none_or(|basis| basis.start_mode().execution_scope() == key.scope())
    }

    /// Returns the canonical `snake_case` formal-trace label for this attempt state.
    #[must_use]
    pub const fn formal_state_label(self) -> &'static str {
        match self {
            Self::Running { .. } => "running",
            Self::CheckpointRequested { .. } => "checkpoint_requested",
            Self::CheckpointPublishing { .. } => "checkpoint_publishing",
            Self::Paused {
                phase: PausedCheckpointPhase::Raw,
                ..
            } => "paused_raw",
            Self::Paused {
                phase: PausedCheckpointPhase::Promoted,
                ..
            } => "paused_promoted",
            Self::CheckpointPromoting { .. } => "checkpoint_promoting",
            Self::Publishing { .. } => "publishing",
            Self::Completed { .. } => "completed",
            Self::Canceled { .. } => "canceled",
            Self::TerminalFailure { .. } => "terminal_failure",
        }
    }
}

/// Emits one [`crucible_engine::FormalTraceEvent::AuthorityAttemptCas`] event
/// when `formal_sink` enables [`crucible_engine::TraceChannel::LIFECYCLE`].
///
/// This helper is strictly observation-only: when no sink is attached or the
/// `LIFECYCLE` channel is disabled, it performs zero allocations, and any
/// panic inside the sink is isolated by [`crucible_engine::FormalSinkSlot`].
pub fn emit_attempt_cas_event(
    formal_sink: &crucible_engine::FormalSinkSlot,
    key: AttemptExecutionKey,
    expected: Option<AttemptRuntimeState>,
    next: Option<AttemptRuntimeState>,
    accepted: bool,
) {
    formal_sink.emit(crucible_engine::TraceChannel::LIFECYCLE, || {
        crucible_engine::FormalTraceEvent::AuthorityAttemptCas {
            run_id: key.lineage().to_text(),
            attempt_id: key.attempt().to_text(),
            expected_state: expected
                .map_or("absent", AttemptRuntimeState::formal_state_label)
                .to_owned(),
            next_state: next
                .map_or("absent", AttemptRuntimeState::formal_state_label)
                .to_owned(),
            accepted,
        }
    });
}

/// Result of conditionally publishing one immutable assignment record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssignmentPublish {
    /// The record became durable in this call.
    Stored,
    /// The exact record was already durable.
    Existing,
    /// The assignment identity already named different canonical bytes.
    Conflict,
}

/// Result of conditionally replacing one attempt runtime state.
// The conflict value deliberately remains inline and `Copy`: this bounded
// operational result crosses every ledger backend, and allocating merely to
// shrink the successful discriminant would add a new failure mode to CAS
// reconciliation. AttemptRuntimeState has a fixed 16 KiB encoded ceiling.
// crucible-lint: allow rust-allow -- this narrowly scoped exception preserves the surrounding typed boundary.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttemptStateCas {
    /// The requested state became durable.
    Advanced,
    /// The expected state did not match the current durable state.
    Conflict {
        /// Current state observed during the failed comparison.
        current: Option<AttemptRuntimeState>,
    },
}
