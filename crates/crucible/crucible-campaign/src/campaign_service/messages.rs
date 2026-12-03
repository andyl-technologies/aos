//! Core campaign retrieval, control command, and branch submission messages.

use super::*;

/// Strict request for the current authenticated campaign description.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetCampaignRequest {
    schema_version: u32,
    principal: CampaignPrincipal,
    campaign: CampaignName,
}

impl GetCampaignRequest {
    /// Builds a bounded request for one named campaign.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] if the encoded message exceeds the
    /// campaign-service bound.
    pub fn new(
        principal: CampaignPrincipal,
        campaign: CampaignName,
    ) -> Result<Self, CampaignCodecError> {
        let request = Self {
            schema_version: CAMPAIGN_SERVICE_SCHEMA_VERSION,
            principal,
            campaign,
        };
        ensure_message_size(&request, "get-campaign-request-encoded-bytes")?;
        Ok(request)
    }

    /// Returns the authenticated operational principal.
    #[must_use]
    pub const fn principal(&self) -> &CampaignPrincipal {
        &self.principal
    }

    /// Returns the canonical campaign name.
    #[must_use]
    pub const fn campaign(&self) -> &CampaignName {
        &self.campaign
    }

    /// Returns the digest of every canonical request byte.
    #[must_use]
    pub fn request_digest(&self) -> CampaignHash {
        service_request_digest("get-campaign", self)
    }

    /// Returns strict canonical component-message bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        codec::encode(self)
    }

    /// Decodes one strict bounded request.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for malformed, noncanonical, unsupported,
    /// or oversized input.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CampaignCodecError> {
        decode_message(bytes, "get-campaign-request-encoded-bytes")
    }
}

impl Canonical for GetCampaignRequest {
    fn encode(&self, encoder: &mut Encoder) {
        self.schema_version.encode(encoder);
        self.principal.encode(encoder);
        self.campaign.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        require_service_version(u32::decode(decoder)?)?;
        Self::new(
            CampaignPrincipal::decode(decoder)?,
            CampaignName::decode(decoder)?,
        )
    }
}

/// Request-bound current campaign description.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetCampaignResponse {
    schema_version: u32,
    request_digest: CampaignHash,
    snapshot: CampaignSnapshotId,
    lineage: CampaignLineageId,
    policy: CampaignPolicyId,
    policy_body: CampaignPolicy,
    state: CampaignState,
}

impl GetCampaignResponse {
    /// Builds a response bound to one exact request.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] if the encoded response exceeds the
    /// campaign-service bound.
    pub fn new(
        request: &GetCampaignRequest,
        snapshot: CampaignSnapshotId,
        lineage: CampaignLineageId,
        policy: CampaignPolicyId,
        policy_body: CampaignPolicy,
        state: CampaignState,
    ) -> Result<Self, CampaignCodecError> {
        if policy_body.id()? != policy {
            return Err(CampaignCodecError::InvalidValue {
                reason: "campaign head policy body disagrees with policy ID",
            });
        }
        let response = Self {
            schema_version: GET_CAMPAIGN_RESPONSE_SCHEMA_VERSION,
            request_digest: request.request_digest(),
            snapshot,
            lineage,
            policy,
            policy_body,
            state,
        };
        ensure_message_size(&response, "get-campaign-response-encoded-bytes")?;
        Ok(response)
    }

    /// Returns the authoritative current snapshot.
    #[must_use]
    pub const fn snapshot(&self) -> CampaignSnapshotId {
        self.snapshot
    }

    /// Returns the current snapshot's immutable lineage.
    #[must_use]
    pub const fn lineage(&self) -> CampaignLineageId {
        self.lineage
    }

    /// Returns the policy active for future work.
    #[must_use]
    pub const fn policy(&self) -> CampaignPolicyId {
        self.policy
    }

    /// Returns the exact active policy body authenticated by the head policy ID.
    #[must_use]
    pub const fn policy_body(&self) -> &CampaignPolicy {
        &self.policy_body
    }

    /// Returns the projected durable lifecycle state.
    #[must_use]
    pub const fn state(&self) -> CampaignState {
        self.state
    }

    /// Validates exact request binding.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the response belongs to another
    /// canonical request.
    pub fn validate_for(&self, request: &GetCampaignRequest) -> Result<(), CampaignCodecError> {
        validate_request_digest(self.request_digest, request.request_digest())?;
        if self.policy_body.id()? != self.policy {
            return Err(CampaignCodecError::InvalidValue {
                reason: "campaign head policy body disagrees with policy ID",
            });
        }
        Ok(())
    }

    /// Returns strict canonical component-message bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        codec::encode(self)
    }

    /// Decodes one strict bounded response.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for malformed, noncanonical, unsupported,
    /// or oversized input. Exact request validation remains required.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CampaignCodecError> {
        decode_message(bytes, "get-campaign-response-encoded-bytes")
    }
}

impl Canonical for GetCampaignResponse {
    fn encode(&self, encoder: &mut Encoder) {
        self.schema_version.encode(encoder);
        self.request_digest.encode(encoder);
        self.snapshot.encode(encoder);
        self.lineage.encode(encoder);
        self.policy.encode(encoder);
        self.policy_body.encode(encoder);
        self.state.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        if u32::decode(decoder)? != GET_CAMPAIGN_RESPONSE_SCHEMA_VERSION {
            return Err(CampaignCodecError::InvalidValue {
                reason: "unsupported get-campaign response schema version",
            });
        }
        let response = Self {
            schema_version: GET_CAMPAIGN_RESPONSE_SCHEMA_VERSION,
            request_digest: CampaignHash::decode(decoder)?,
            snapshot: CampaignSnapshotId::decode(decoder)?,
            lineage: CampaignLineageId::decode(decoder)?,
            policy: CampaignPolicyId::decode(decoder)?,
            policy_body: CampaignPolicy::decode(decoder)?,
            state: CampaignState::decode(decoder)?,
        };
        if response.policy_body.id()? != response.policy {
            return Err(CampaignCodecError::InvalidValue {
                reason: "campaign head policy body disagrees with policy ID",
            });
        }
        ensure_message_size(&response, "get-campaign-response-encoded-bytes")?;
        Ok(response)
    }
}

/// Strict request for one idempotent campaign control transition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplyCampaignCommandRequest {
    schema_version: u32,
    principal: CampaignPrincipal,
    campaign: CampaignName,
    command: ControlRequest,
}

impl ApplyCampaignCommandRequest {
    /// Builds one principal-bound control request.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] if the encoded request exceeds the
    /// campaign-service bound.
    pub fn new(
        principal: CampaignPrincipal,
        campaign: CampaignName,
        command: ControlRequest,
    ) -> Result<Self, CampaignCodecError> {
        let request = Self {
            schema_version: CAMPAIGN_SERVICE_SCHEMA_VERSION,
            principal,
            campaign,
            command,
        };
        ensure_message_size(&request, "apply-campaign-command-request-encoded-bytes")?;
        Ok(request)
    }

    /// Returns the authenticated operational principal.
    #[must_use]
    pub const fn principal(&self) -> &CampaignPrincipal {
        &self.principal
    }

    /// Returns the canonical campaign name.
    #[must_use]
    pub const fn campaign(&self) -> &CampaignName {
        &self.campaign
    }

    /// Returns the exact semantic command envelope.
    #[must_use]
    pub const fn command(&self) -> &ControlRequest {
        &self.command
    }

    /// Returns the digest of every canonical request byte.
    #[must_use]
    pub fn request_digest(&self) -> CampaignHash {
        service_request_digest("apply-campaign-command", self)
    }

    /// Returns strict canonical component-message bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        codec::encode(self)
    }

    /// Decodes one strict bounded request.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for malformed, noncanonical, unsupported,
    /// or oversized input.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CampaignCodecError> {
        decode_message(bytes, "apply-campaign-command-request-encoded-bytes")
    }
}

impl Canonical for ApplyCampaignCommandRequest {
    fn encode(&self, encoder: &mut Encoder) {
        self.schema_version.encode(encoder);
        self.principal.encode(encoder);
        self.campaign.encode(encoder);
        self.command.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        require_service_version(u32::decode(decoder)?)?;
        Self::new(
            CampaignPrincipal::decode(decoder)?,
            CampaignName::decode(decoder)?,
            ControlRequest::decode(decoder)?,
        )
    }
}

/// Strict request for one additive operator or exhaustive-policy branch source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmitCampaignBranchRequest {
    schema_version: u32,
    principal: CampaignPrincipal,
    campaign: CampaignName,
    expected_snapshot: CampaignSnapshotId,
    request: BranchRequest,
}

impl SubmitCampaignBranchRequest {
    /// Builds one principal-bound branch submission.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] if the encoded request exceeds the
    /// campaign-service bound.
    pub fn new(
        principal: CampaignPrincipal,
        campaign: CampaignName,
        expected_snapshot: CampaignSnapshotId,
        request: BranchRequest,
    ) -> Result<Self, CampaignCodecError> {
        let submission = Self {
            schema_version: CAMPAIGN_SERVICE_SCHEMA_VERSION,
            principal,
            campaign,
            expected_snapshot,
            request,
        };
        ensure_message_size(&submission, "submit-campaign-branch-request-encoded-bytes")?;
        Ok(submission)
    }

    /// Returns the authenticated operational principal.
    #[must_use]
    pub const fn principal(&self) -> &CampaignPrincipal {
        &self.principal
    }

    /// Returns the canonical campaign name.
    #[must_use]
    pub const fn campaign(&self) -> &CampaignName {
        &self.campaign
    }

    /// Returns the exact snapshot precondition.
    #[must_use]
    pub const fn expected_snapshot(&self) -> CampaignSnapshotId {
        self.expected_snapshot
    }

    /// Returns the immutable additive branch request.
    #[must_use]
    pub const fn request(&self) -> &BranchRequest {
        &self.request
    }

    /// Returns the digest of every canonical request byte.
    #[must_use]
    pub fn request_digest(&self) -> CampaignHash {
        service_request_digest("submit-branch-request", self)
    }

    /// Returns strict canonical component-message bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        codec::encode(self)
    }

    /// Decodes one strict bounded request.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for malformed, noncanonical, unsupported,
    /// or oversized input.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CampaignCodecError> {
        decode_message(bytes, "submit-campaign-branch-request-encoded-bytes")
    }
}

impl Canonical for SubmitCampaignBranchRequest {
    fn encode(&self, encoder: &mut Encoder) {
        self.schema_version.encode(encoder);
        self.principal.encode(encoder);
        self.campaign.encode(encoder);
        self.expected_snapshot.encode(encoder);
        self.request.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        require_service_version(u32::decode(decoder)?)?;
        Self::new(
            CampaignPrincipal::decode(decoder)?,
            CampaignName::decode(decoder)?,
            CampaignSnapshotId::decode(decoder)?,
            BranchRequest::decode(decoder)?,
        )
    }
}

/// Request-bound result of one accepted campaign control command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplyCampaignCommandResponse {
    schema_version: u32,
    request_digest: CampaignHash,
    pub(super) prior_snapshot: CampaignSnapshotId,
    new_snapshot: CampaignSnapshotId,
    replayed: bool,
}

impl ApplyCampaignCommandResponse {
    /// Builds a response from the semantic repository result.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] if the result's prior snapshot differs
    /// from the command precondition or the encoded response exceeds the
    /// campaign-service bound.
    pub fn new(
        request: &ApplyCampaignCommandRequest,
        result: CampaignCommandResult,
    ) -> Result<Self, CampaignCodecError> {
        if result.prior_snapshot != request.command.expected_snapshot {
            return Err(CampaignCodecError::InvalidValue {
                reason: "campaign command response prior snapshot mismatch",
            });
        }
        let response = Self {
            schema_version: CAMPAIGN_SERVICE_SCHEMA_VERSION,
            request_digest: request.request_digest(),
            prior_snapshot: result.prior_snapshot,
            new_snapshot: result.new_snapshot,
            replayed: result.replayed,
        };
        ensure_message_size(&response, "apply-campaign-command-response-encoded-bytes")?;
        Ok(response)
    }

    /// Returns the snapshot named by the command precondition.
    #[must_use]
    pub const fn prior_snapshot(&self) -> CampaignSnapshotId {
        self.prior_snapshot
    }

    /// Returns the snapshot first produced by the command.
    #[must_use]
    pub const fn new_snapshot(&self) -> CampaignSnapshotId {
        self.new_snapshot
    }

    /// Returns whether the service observed an idempotent replay.
    #[must_use]
    pub const fn replayed(&self) -> bool {
        self.replayed
    }

    /// Validates exact request binding.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the response belongs to another
    /// canonical request.
    pub fn validate_for(
        &self,
        request: &ApplyCampaignCommandRequest,
    ) -> Result<(), CampaignCodecError> {
        validate_request_digest(self.request_digest, request.request_digest())?;
        if self.prior_snapshot == request.command.expected_snapshot {
            Ok(())
        } else {
            Err(CampaignCodecError::InvalidValue {
                reason: "campaign command response prior snapshot mismatch",
            })
        }
    }

    /// Returns strict canonical component-message bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        codec::encode(self)
    }

    /// Decodes one strict bounded response.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for malformed, noncanonical, unsupported,
    /// or oversized input. Exact request validation remains required.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CampaignCodecError> {
        decode_message(bytes, "apply-campaign-command-response-encoded-bytes")
    }
}

impl Canonical for ApplyCampaignCommandResponse {
    fn encode(&self, encoder: &mut Encoder) {
        self.schema_version.encode(encoder);
        self.request_digest.encode(encoder);
        self.prior_snapshot.encode(encoder);
        self.new_snapshot.encode(encoder);
        self.replayed.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        require_service_version(u32::decode(decoder)?)?;
        let response = Self {
            schema_version: CAMPAIGN_SERVICE_SCHEMA_VERSION,
            request_digest: CampaignHash::decode(decoder)?,
            prior_snapshot: CampaignSnapshotId::decode(decoder)?,
            new_snapshot: CampaignSnapshotId::decode(decoder)?,
            replayed: bool::decode(decoder)?,
        };
        ensure_message_size(&response, "apply-campaign-command-response-encoded-bytes")?;
        Ok(response)
    }
}

/// Request-bound result of one accepted operator branch request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmitCampaignBranchResponse {
    schema_version: u32,
    request_digest: CampaignHash,
    pub(super) prior_snapshot: CampaignSnapshotId,
    new_snapshot: CampaignSnapshotId,
    pub(super) request: crate::BranchRequestId,
    pub(super) summary: crate::BranchAcceptanceSummary,
    snapshot: CampaignSnapshot,
    pub(super) acceptance_fact: CampaignFact,
    replayed: bool,
}

impl SubmitCampaignBranchResponse {
    /// Builds a response from the semantic repository result.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] if the repository result does not name
    /// the submitted request or the encoded response exceeds its bound.
    pub fn new(
        request: &SubmitCampaignBranchRequest,
        result: BranchRequestResult,
    ) -> Result<Self, CampaignCodecError> {
        if result.request != request.request.id()? {
            return Err(CampaignCodecError::InvalidValue {
                reason: "campaign branch response names another request",
            });
        }
        let response = Self {
            schema_version: SUBMIT_CAMPAIGN_BRANCH_RESPONSE_SCHEMA_VERSION,
            request_digest: request.request_digest(),
            prior_snapshot: result.prior_snapshot,
            new_snapshot: result.new_snapshot,
            request: result.request,
            summary: result.summary,
            snapshot: result.snapshot,
            acceptance_fact: result.acceptance_fact,
            replayed: result.replayed,
        };
        response.validate_for(request)?;
        ensure_message_size(&response, "submit-campaign-branch-response-encoded-bytes")?;
        Ok(response)
    }

    /// Returns the snapshot that first accepted the immutable request.
    #[must_use]
    pub const fn prior_snapshot(&self) -> CampaignSnapshotId {
        self.prior_snapshot
    }

    /// Returns the snapshot first produced by accepting the request.
    #[must_use]
    pub const fn new_snapshot(&self) -> CampaignSnapshotId {
        self.new_snapshot
    }

    /// Returns the exact immutable branch request identity.
    #[must_use]
    pub const fn request(&self) -> crate::BranchRequestId {
        self.request
    }

    /// Returns the immutable candidate and budget summary at acceptance.
    #[must_use]
    pub const fn summary(&self) -> crate::BranchAcceptanceSummary {
        self.summary
    }

    /// Returns whether the service observed an idempotent replay.
    #[must_use]
    pub const fn replayed(&self) -> bool {
        self.replayed
    }

    /// Validates exact request binding and request identity.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the response belongs to another
    /// canonical request.
    pub fn validate_for(
        &self,
        request: &SubmitCampaignBranchRequest,
    ) -> Result<(), CampaignCodecError> {
        validate_request_digest(self.request_digest, request.request_digest())?;
        if self.request != request.request.id()? {
            Err(CampaignCodecError::InvalidValue {
                reason: "campaign branch response names another request",
            })
        } else if !self.replayed && self.prior_snapshot != request.expected_snapshot {
            Err(CampaignCodecError::InvalidValue {
                reason: "new campaign branch response has the wrong prior snapshot",
            })
        } else if self.summary.maximum_proposals() != request.request.budget().maximum_proposals()
            || self.summary.maximum_attempts() != request.request.budget().maximum_attempts()
        {
            Err(CampaignCodecError::InvalidValue {
                reason: "campaign branch response has the wrong request budget",
            })
        } else {
            self.validate_acceptance_binding()
        }
    }

    fn validate_acceptance_binding(&self) -> Result<(), CampaignCodecError> {
        if self.snapshot.id()? != self.new_snapshot
            || self.snapshot.parent() != Some(self.prior_snapshot)
            || self.snapshot.transition() != Some(self.acceptance_fact.id()?)
            || self.acceptance_fact
                != (CampaignFact::BranchRequestAccepted {
                    request: self.request,
                    summary: self.summary,
                })
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "campaign branch summary is not bound to its accepting transition",
            });
        }
        Ok(())
    }

    /// Returns strict canonical component-message bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        codec::encode(self)
    }

    /// Decodes one strict bounded response.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for malformed, noncanonical, unsupported,
    /// or oversized input. Exact request validation remains required.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CampaignCodecError> {
        decode_message(bytes, "submit-campaign-branch-response-encoded-bytes")
    }
}

impl Canonical for SubmitCampaignBranchResponse {
    fn encode(&self, encoder: &mut Encoder) {
        self.schema_version.encode(encoder);
        self.request_digest.encode(encoder);
        self.prior_snapshot.encode(encoder);
        self.new_snapshot.encode(encoder);
        self.request.encode(encoder);
        self.summary.encode(encoder);
        self.snapshot.encode(encoder);
        self.acceptance_fact.encode(encoder);
        true.encode(encoder);
        self.replayed.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        if u32::decode(decoder)? != SUBMIT_CAMPAIGN_BRANCH_RESPONSE_SCHEMA_VERSION {
            return Err(CampaignCodecError::InvalidValue {
                reason: "unsupported campaign branch response schema version",
            });
        }
        let request_digest = CampaignHash::decode(decoder)?;
        let prior_snapshot = CampaignSnapshotId::decode(decoder)?;
        let new_snapshot = CampaignSnapshotId::decode(decoder)?;
        let request = crate::BranchRequestId::decode(decoder)?;
        let summary = crate::BranchAcceptanceSummary::decode(decoder)?;
        let snapshot = CampaignSnapshot::decode(decoder)?;
        let acceptance_fact = CampaignFact::decode(decoder)?;
        if !bool::decode(decoder)? {
            return Err(CampaignCodecError::InvalidValue {
                reason: "campaign branch response requires a recorded summary",
            });
        }
        let response = Self {
            schema_version: SUBMIT_CAMPAIGN_BRANCH_RESPONSE_SCHEMA_VERSION,
            request_digest,
            prior_snapshot,
            new_snapshot,
            request,
            summary,
            snapshot,
            acceptance_fact,
            replayed: bool::decode(decoder)?,
        };
        ensure_message_size(&response, "submit-campaign-branch-response-encoded-bytes")?;
        Ok(response)
    }
}
