//! Language-neutral planner and debugger submission messages.
//!
//! These control messages are operational component-boundary contracts, not
//! canonical campaign facts. Their strict binary form is:
//!
//! ```text
//! planner  = version | expected-snapshot | proposal | measured-usage
//! debugger = version | expected-snapshot | debug-session | request
//! ```
//!
//! Large campaign objects remain referenced by their canonical IDs inside the
//! bounded proposal/request records.

use crate::codec::{self, Canonical, Decoder, Encoder};
use crate::{
    BranchRequest, BranchRequestCause, CampaignCodecError, CampaignSnapshotId, DebugSessionId,
    PlannerStepProposal, PlanningUsage,
};

const SUBMISSION_SCHEMA_VERSION: u32 = 1;
const MAX_SUBMISSION_BYTES: usize = 64 * 1024 * 1024;

/// Bounded pure-planner result submitted to the coordinator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannerSubmission {
    schema_version: u32,
    expected_snapshot: CampaignSnapshotId,
    proposal: PlannerStepProposal,
    measured_usage: PlanningUsage,
}

impl PlannerSubmission {
    /// Builds one bounded pure-planner submission.
    ///
    /// # Errors
    ///
    /// Returns an error if the resulting message exceeds its wire bound.
    pub fn new(
        expected_snapshot: CampaignSnapshotId,
        proposal: PlannerStepProposal,
        measured_usage: PlanningUsage,
    ) -> Result<Self, CampaignCodecError> {
        let submission = Self {
            schema_version: SUBMISSION_SCHEMA_VERSION,
            expected_snapshot,
            proposal,
            measured_usage,
        };
        codec::ensure_encoded_size(
            &submission,
            MAX_SUBMISSION_BYTES,
            "planner-submission-encoded-bytes",
        )?;
        Ok(submission)
    }

    /// Returns the snapshot precondition bound by the planner adapter.
    #[must_use]
    pub const fn expected_snapshot(&self) -> CampaignSnapshotId {
        self.expected_snapshot
    }

    /// Returns the exact pure planner output.
    #[must_use]
    pub const fn proposal(&self) -> &PlannerStepProposal {
        &self.proposal
    }

    /// Returns coordinator-measurable usage supplied by the adapter.
    #[must_use]
    pub const fn measured_usage(&self) -> PlanningUsage {
        self.measured_usage
    }

    /// Returns strict canonical component-message bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        codec::encode(self)
    }

    /// Decodes strict canonical component-message bytes.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed, noncanonical, or oversized input.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CampaignCodecError> {
        if bytes.len() > MAX_SUBMISSION_BYTES {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "planner-submission-encoded-bytes",
            });
        }
        codec::decode(bytes)
    }
}

impl Canonical for PlannerSubmission {
    fn encode(&self, encoder: &mut Encoder) {
        self.schema_version.encode(encoder);
        self.expected_snapshot.encode(encoder);
        self.proposal.encode(encoder);
        self.measured_usage.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        require_submission_version(u32::decode(decoder)?)?;
        Ok(Self {
            schema_version: SUBMISSION_SCHEMA_VERSION,
            expected_snapshot: CampaignSnapshotId::decode(decoder)?,
            proposal: PlannerStepProposal::decode(decoder)?,
            measured_usage: PlanningUsage::decode(decoder)?,
        })
    }
}

/// Bounded debugger branch request submitted to the coordinator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DebuggerSubmission {
    schema_version: u32,
    expected_snapshot: CampaignSnapshotId,
    session: DebugSessionId,
    request: BranchRequest,
}

impl DebuggerSubmission {
    /// Builds one declared-choice debugger branch submission.
    ///
    /// # Errors
    ///
    /// Returns an error when the request does not name the supplied debugger
    /// session or when the message exceeds its wire bound.
    pub fn new(
        expected_snapshot: CampaignSnapshotId,
        session: DebugSessionId,
        request: BranchRequest,
    ) -> Result<Self, CampaignCodecError> {
        if request.cause() != BranchRequestCause::Debugger(session) {
            return Err(CampaignCodecError::InvalidValue {
                reason: "debugger submission session does not match request cause",
            });
        }
        let submission = Self {
            schema_version: SUBMISSION_SCHEMA_VERSION,
            expected_snapshot,
            session,
            request,
        };
        codec::ensure_encoded_size(
            &submission,
            MAX_SUBMISSION_BYTES,
            "debugger-submission-encoded-bytes",
        )?;
        Ok(submission)
    }

    /// Returns the snapshot precondition bound by the debugger submission.
    #[must_use]
    pub const fn expected_snapshot(&self) -> CampaignSnapshotId {
        self.expected_snapshot
    }

    /// Returns the debug-session identity.
    #[must_use]
    pub const fn session(&self) -> DebugSessionId {
        self.session
    }

    /// Returns the exact debugger-caused branch request.
    #[must_use]
    pub const fn request(&self) -> &BranchRequest {
        &self.request
    }

    /// Returns strict canonical component-message bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        codec::encode(self)
    }

    /// Decodes strict canonical component-message bytes.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed, noncanonical, invalid, or oversized
    /// input.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CampaignCodecError> {
        if bytes.len() > MAX_SUBMISSION_BYTES {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "debugger-submission-encoded-bytes",
            });
        }
        codec::decode(bytes)
    }
}

impl Canonical for DebuggerSubmission {
    fn encode(&self, encoder: &mut Encoder) {
        self.schema_version.encode(encoder);
        self.expected_snapshot.encode(encoder);
        self.session.encode(encoder);
        self.request.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        require_submission_version(u32::decode(decoder)?)?;
        let expected_snapshot = CampaignSnapshotId::decode(decoder)?;
        let session = DebugSessionId::decode(decoder)?;
        let request = BranchRequest::decode(decoder)?;
        if request.cause() != BranchRequestCause::Debugger(session) {
            return Err(CampaignCodecError::InvalidValue {
                reason: "debugger submission session does not match request cause",
            });
        }
        Ok(Self {
            schema_version: SUBMISSION_SCHEMA_VERSION,
            expected_snapshot,
            session,
            request,
        })
    }
}

const fn require_submission_version(version: u32) -> Result<(), CampaignCodecError> {
    if version == SUBMISSION_SCHEMA_VERSION {
        Ok(())
    } else {
        Err(CampaignCodecError::InvalidValue {
            reason: "unsupported component-submission schema version",
        })
    }
}
