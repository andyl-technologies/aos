//! Snapshot-bound attempt provenance and execution-basis explanation queries.

use super::*;

const EXPLAIN_CAMPAIGN_ATTEMPT_RESPONSE_SCHEMA_VERSION: u32 = 3;

/// Strict request for one authenticated attempt and its execution provenance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExplainCampaignAttemptRequest {
    schema_version: u32,
    principal: CampaignPrincipal,
    campaign: CampaignName,
    snapshot: CampaignSnapshotId,
    attempt: AttemptId,
}

impl ExplainCampaignAttemptRequest {
    /// Builds one snapshot-bound attempt-explanation request.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the encoded request exceeds the
    /// service message bound.
    pub fn new(
        principal: CampaignPrincipal,
        campaign: CampaignName,
        snapshot: CampaignSnapshotId,
        attempt: AttemptId,
    ) -> Result<Self, CampaignCodecError> {
        let request = Self {
            schema_version: CAMPAIGN_SERVICE_SCHEMA_VERSION,
            principal,
            campaign,
            snapshot,
            attempt,
        };
        ensure_message_size(&request, "explain-campaign-attempt-request-encoded-bytes")?;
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

    /// Returns the exact current snapshot that anchors the request.
    #[must_use]
    pub const fn snapshot(&self) -> CampaignSnapshotId {
        self.snapshot
    }

    /// Returns the exact semantic attempt to explain.
    #[must_use]
    pub const fn attempt(&self) -> AttemptId {
        self.attempt
    }

    /// Returns the digest of every canonical request byte.
    #[must_use]
    pub fn request_digest(&self) -> CampaignHash {
        service_request_digest("explain-campaign-attempt", self)
    }

    /// Returns strict canonical component-message bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        codec::encode(self)
    }

    /// Decodes one strict bounded attempt-explanation request.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for malformed, noncanonical,
    /// unsupported, or oversized input.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CampaignCodecError> {
        decode_message(bytes, "explain-campaign-attempt-request-encoded-bytes")
    }
}

impl Canonical for ExplainCampaignAttemptRequest {
    fn encode(&self, encoder: &mut Encoder) {
        self.schema_version.encode(encoder);
        self.principal.encode(encoder);
        self.campaign.encode(encoder);
        self.snapshot.encode(encoder);
        self.attempt.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        require_service_version(u32::decode(decoder)?)?;
        Self::new(
            CampaignPrincipal::decode(decoder)?,
            CampaignName::decode(decoder)?,
            CampaignSnapshotId::decode(decoder)?,
            AttemptId::decode(decoder)?,
        )
    }
}

/// Request-bound attempt, execution basis, proposal, and completion proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExplainCampaignAttemptResponse {
    schema_version: u32,
    request_digest: CampaignHash,
    snapshot_body: CampaignSnapshot,
    attempt: Attempt,
    admission: AttemptAdmission,
    path: BranchPath,
    selection: Option<Selection>,
    pub(super) proposal: Option<Proposal>,
    pub(super) planner_step: Option<PlannerStep>,
    observation: Option<Observation>,
    runtime: Option<CampaignAttemptRuntime>,
}

impl ExplainCampaignAttemptResponse {
    /// Builds one attempt-explanation response.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when any snapshot, accounting,
    /// exploration, coordination, path, selection, proposal, planner-step,
    /// completion, or encoded-size invariant is invalid.
    // crucible-lint: allow rust-allow -- this narrowly scoped exception preserves the surrounding typed boundary.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        request: &ExplainCampaignAttemptRequest,
        snapshot_body: CampaignSnapshot,
        attempt: Attempt,
        admission: AttemptAdmission,
        path: BranchPath,
        selection: Option<Selection>,
        proposal: Option<Proposal>,
        planner_step: Option<PlannerStep>,
        observation: Option<Observation>,
    ) -> Result<Self, CampaignCodecError> {
        let response = Self {
            schema_version: EXPLAIN_CAMPAIGN_ATTEMPT_RESPONSE_SCHEMA_VERSION,
            request_digest: request.request_digest(),
            snapshot_body,
            attempt,
            admission,
            path,
            selection,
            proposal,
            planner_step,
            observation,
            runtime: None,
        };
        response.validate_body_for(request)?;
        ensure_message_size(&response, "explain-campaign-attempt-response-encoded-bytes")?;
        Ok(response)
    }

    /// Returns the authenticated snapshot body, including every root ID.
    #[must_use]
    pub const fn snapshot_body(&self) -> &CampaignSnapshot {
        &self.snapshot_body
    }

    /// Returns the exact authenticated semantic attempt.
    #[must_use]
    pub const fn attempt(&self) -> &Attempt {
        &self.attempt
    }

    /// Returns the unique authenticated execution-basis admission.
    #[must_use]
    pub const fn admission(&self) -> AttemptAdmission {
        self.admission
    }

    /// Returns the authenticated root-to-leaf branch path.
    #[must_use]
    pub const fn path(&self) -> &BranchPath {
        &self.path
    }

    /// Returns the exact branch selection, absent for discovery attempts.
    #[must_use]
    pub const fn selection(&self) -> Option<&Selection> {
        self.selection.as_ref()
    }

    /// Returns the execution-basis proposal, absent for discovery attempts.
    #[must_use]
    pub const fn proposal(&self) -> Option<&Proposal> {
        self.proposal.as_ref()
    }

    /// Returns the coordinator-accepted planner step that selected the proposal.
    ///
    /// Operator and exhaustive proposals have no planner step.
    #[must_use]
    pub const fn planner_step(&self) -> Option<&PlannerStep> {
        self.planner_step.as_ref()
    }

    /// Returns the canonical completion, or `None` when the proof authenticates absence.
    #[must_use]
    pub const fn observation(&self) -> Option<&Observation> {
        self.observation.as_ref()
    }

    /// Returns daemon-local provenance for the authenticated attempt, when available.
    #[must_use]
    pub const fn runtime(&self) -> Option<CampaignAttemptRuntime> {
        self.runtime
    }

    /// Adds the bounded runtime projection after validating immutable proofs.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] if the resulting response is oversized.
    pub fn with_runtime(
        mut self,
        runtime: Option<CampaignAttemptRuntime>,
    ) -> Result<Self, CampaignCodecError> {
        self.runtime = runtime;
        ensure_message_size(&self, "explain-campaign-attempt-response-encoded-bytes")?;
        Ok(self)
    }

    /// Validates exact request, snapshot, attempt, provenance, and completion binding.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the response belongs to another
    /// request or any proof, typed identity, or cross-record basis disagrees.
    pub fn validate_for(
        &self,
        request: &ExplainCampaignAttemptRequest,
    ) -> Result<(), CampaignCodecError> {
        validate_request_digest(self.request_digest, request.request_digest())?;
        self.validate_body_for(request)
    }

    /// Returns strict canonical component-message bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        codec::encode(self)
    }

    /// Decodes one strict bounded attempt-explanation response.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for malformed, noncanonical,
    /// unsupported, or oversized input. Use [`Self::validate_for`] before use.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CampaignCodecError> {
        decode_message(bytes, "explain-campaign-attempt-response-encoded-bytes")
    }

    fn validate_body_for(
        &self,
        request: &ExplainCampaignAttemptRequest,
    ) -> Result<(), CampaignCodecError> {
        if self.snapshot_body.id()? != request.snapshot()
            || self.attempt.id()? != request.attempt()
            || self.path.id()? != self.attempt.path()
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "campaign attempt explanation basis mismatch",
            });
        }

        self.admission.id()?;
        let AttemptAdmissionRole::ExecutionBasis { proposal, .. } = self.admission.role() else {
            return Err(CampaignCodecError::InvalidValue {
                reason: "campaign attempt explanation admission is not an execution basis",
            });
        };
        if self.admission.attempt() != request.attempt() {
            return Err(CampaignCodecError::InvalidValue {
                reason: "campaign attempt explanation admission names another attempt",
            });
        }

        self.validate_start_and_proposal(proposal)?;
        self.validate_planner_evidence()?;

        if let Some(observation) = &self.observation {
            observation.id()?;
            if observation.attempt() != request.attempt()
                || observation.path() != self.attempt.path()
                || !observation
                    .stop()
                    .authenticates_requested_stop(self.attempt.stop())
            {
                return Err(CampaignCodecError::InvalidValue {
                    reason: "campaign attempt explanation observation basis mismatch",
                });
            }
        }
        Ok(())
    }

    fn validate_start_and_proposal(
        &self,
        admission_proposal: Option<crate::ProposalId>,
    ) -> Result<(), CampaignCodecError> {
        match self.attempt.start() {
            AttemptStart::Discover { .. } => {
                if admission_proposal.is_some()
                    || self.selection.is_some()
                    || self.proposal.is_some()
                {
                    return Err(CampaignCodecError::InvalidValue {
                        reason: "campaign discovery explanation carries branch provenance",
                    });
                }
                Ok(())
            }
            AttemptStart::AfterAttempt { .. } => {
                if admission_proposal.is_some()
                    || self.selection.is_some()
                    || self.proposal.is_some()
                {
                    return Err(CampaignCodecError::InvalidValue {
                        reason: "campaign continuation explanation carries branch provenance",
                    });
                }
                Ok(())
            }
            AttemptStart::Branch {
                edge,
                selection: selection_id,
                ..
            } => {
                let selection =
                    self.selection
                        .as_ref()
                        .ok_or(CampaignCodecError::InvalidValue {
                            reason: "campaign branch explanation is missing its selection",
                        })?;
                let proposal = self
                    .proposal
                    .as_ref()
                    .ok_or(CampaignCodecError::InvalidValue {
                        reason: "campaign branch explanation is missing its proposal",
                    })?;
                let proposal_id = proposal.id()?;
                if selection.id()? != selection_id
                    || admission_proposal != Some(proposal_id)
                    || selection.domain() != proposal.domain()
                    || selection.value() != proposal.value()
                {
                    return Err(CampaignCodecError::InvalidValue {
                        reason: "campaign branch explanation selection and proposal disagree",
                    });
                }
                let SelectionOrigin::CampaignBranch {
                    branch_point,
                    edge: selection_edge,
                } = selection.origin()
                else {
                    return Err(CampaignCodecError::InvalidValue {
                        reason: "campaign branch explanation selection has another origin",
                    });
                };
                if branch_point != proposal.branch_point() || selection_edge != edge {
                    return Err(CampaignCodecError::InvalidValue {
                        reason: "campaign branch explanation edge provenance disagrees",
                    });
                }
                Ok(())
            }
        }
    }

    fn validate_planner_evidence(&self) -> Result<(), CampaignCodecError> {
        let invocation = self
            .proposal
            .as_ref()
            .and_then(Proposal::planner_invocation);
        match (invocation, &self.planner_step) {
            (None, None) => Ok(()),
            (Some(invocation), Some(step)) => {
                let proposal = self
                    .proposal
                    .as_ref()
                    .ok_or(CampaignCodecError::InvalidValue {
                        reason: "campaign planner evidence has no proposal",
                    })?;
                let proposal_id = proposal.id()?;
                step.id()?;
                if step.invocation() != invocation
                    || step.policy() != proposal.policy()
                    || step.input_view() != proposal.guidance_basis()
                    || step.selected_branch_point() != Some(proposal.branch_point())
                    || step.selected_source() != Some(proposal.request())
                    || !step.issued_proposals().contains(&proposal_id)
                {
                    return Err(CampaignCodecError::InvalidValue {
                        reason: "campaign planner evidence disagrees with selected proposal",
                    });
                }
                Ok(())
            }
            _ => Err(CampaignCodecError::InvalidValue {
                reason: "campaign planner evidence presence disagrees with proposal authority",
            }),
        }
    }
}

impl Canonical for ExplainCampaignAttemptResponse {
    fn encode(&self, encoder: &mut Encoder) {
        self.schema_version.encode(encoder);
        self.request_digest.encode(encoder);
        self.snapshot_body.encode(encoder);
        self.attempt.encode(encoder);
        self.admission.encode(encoder);
        self.path.encode(encoder);
        self.selection.encode(encoder);
        self.proposal.encode(encoder);
        self.planner_step.encode(encoder);
        self.observation.encode(encoder);
        self.runtime.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        let schema_version = u32::decode(decoder)?;
        if schema_version != EXPLAIN_CAMPAIGN_ATTEMPT_RESPONSE_SCHEMA_VERSION {
            return Err(CampaignCodecError::InvalidValue {
                reason: "unsupported campaign attempt explanation response version",
            });
        }
        let response = Self {
            schema_version,
            request_digest: CampaignHash::decode(decoder)?,
            snapshot_body: CampaignSnapshot::decode(decoder)?,
            attempt: Attempt::decode(decoder)?,
            admission: AttemptAdmission::decode(decoder)?,
            path: BranchPath::decode(decoder)?,
            selection: Option::decode(decoder)?,
            proposal: Option::decode(decoder)?,
            planner_step: Option::decode(decoder)?,
            observation: Option::decode(decoder)?,
            runtime: Option::decode(decoder)?,
        };
        ensure_message_size(&response, "explain-campaign-attempt-response-encoded-bytes")?;
        Ok(response)
    }
}
