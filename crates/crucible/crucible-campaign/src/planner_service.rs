//! Pure planner component request, service, and checked-client contracts.
//!
//! The component request carries the exact immutable invocation basis by value
//! plus a bounded, content-addressed interpretation bundle. The pure engine
//! receives no store, clock, executor, campaign-ref, or host-placement
//! capability. Its output is authenticated by a supervised adapter before the
//! coordinator independently validates and admits it.

use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
};

use crucible_store::content_store::ContentId;

use crate::codec::{self, Canonical, Decoder, Encoder};
use crate::{
    BranchRequest, CampaignCodecError, CampaignHash, CampaignPlanningView, CampaignPolicy,
    CampaignSnapshotId, ChoiceDomain, ChoiceOpportunity, ConfigurationArtifactId, ConfigurationId,
    ContinuationProjection, ContinuationState, ObjectEnvelope, PlannerEngine, PlannerInvocation,
    PlannerProposalDisposition, PlannerState, PlannerStepProposal, PlannerSubmission,
    PlanningScanPosition, PlanningUsage, PolicyArtifact, Proposal, RetainedPlannerRequestId,
    StatisticalGenerationId, StatisticalParticleSlot,
};

mod beam;
mod bundle;
mod candidates;
pub use beam::*;
pub use bundle::CampaignPlanningBundle;
#[cfg(test)]
use bundle::insert_planning_bundle_object;
pub(crate) use candidates::{PlannerCandidateInput, compare_puct_selection_basis};
pub use candidates::{
    PlannerCandidateRanking, PlannerSearchCandidate, SmcRequestBasis, StatisticalRequestBasis,
};
mod closed;
pub use closed::*;
mod search;
pub use search::*;

const PLANNER_REQUEST_SCHEMA_VERSION: u32 = 3;
const PLANNER_RESPONSE_SCHEMA_VERSION: u32 = 1;
/// Maximum canonical request or response size at the planner wire boundary.
pub const MAX_PLANNER_COMPONENT_MESSAGE_BYTES: usize = 64 * 1024 * 1024;
/// Maximum canonical request body retained by the initial coordinator store.
///
/// This narrower admission bound leaves deterministic room for content-envelope
/// framing within the current component wire contract.
pub const MAX_RETAINED_PLANNER_REQUEST_BYTES: usize = 32 * 1024 * 1024;
const MAX_PLANNING_BUNDLE_OBJECTS: usize = 65_536;
const RETAINED_PLANNER_REQUEST_FIXED_CHILDREN: usize = 7;
/// Planner-engine capability for exact continuation and candidate offers.
pub const CANONICAL_FRONTIER_OFFERS_CAPABILITY: &str = "canonical-frontier-offers-v1";
/// Planner-engine capability for owner-built fixed-point candidate guidance.
pub const CANONICAL_FRONTIER_PUCT_CAPABILITY: &str = "canonical-frontier-puct-v1";
/// Planner-engine capability for owner-replayed measurement-barrier survival.
pub const CANONICAL_BEAM_SURVIVORS_CAPABILITY: &str = "canonical-beam-survivors-v1";
/// Planner-engine capability for all Ready offers and exact campaign-budget eligibility.
pub const CANONICAL_FRONTIER_BUDGET_CAPABILITY: &str = "canonical-frontier-budget-v1";
/// Planner-engine capability for exact request-local attempt-cap eligibility.
pub const CANONICAL_FRONTIER_REQUEST_BUDGET_CAPABILITY: &str =
    "canonical-frontier-request-budget-v1";
/// Planner-engine capability for owner-built graph-search depth and tie order.
pub const CANONICAL_FRONTIER_SEARCH_ORDER_CAPABILITY: &str = "canonical-frontier-search-order-v1";
/// Maximum bundle-object count accepted by the initial coordinator store.
pub const MAX_RETAINED_PLANNER_REQUEST_BUNDLE_OBJECTS: usize =
    MAX_PLANNING_BUNDLE_OBJECTS - RETAINED_PLANNER_REQUEST_FIXED_CHILDREN;
const _: () = assert!(MAX_RETAINED_PLANNER_REQUEST_BYTES < MAX_PLANNER_COMPONENT_MESSAGE_BYTES);

/// Complete bounded input to one pure planner transition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannerRequest {
    expected_snapshot: CampaignSnapshotId,
    invocation: PlannerInvocation,
    engine: PlannerEngine,
    policy_artifact: PolicyArtifact,
    policy: CampaignPolicy,
    planner_state: PlannerState,
    input_view: CampaignPlanningView,
    statistical_request_basis: Option<StatisticalRequestBasis>,
    smc_request_basis: Option<SmcRequestBasis>,
    input_bundle: CampaignPlanningBundle,
}

impl PlannerRequest {
    /// Builds and cross-validates one complete pure-planner input.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when a by-value object's derived identity
    /// disagrees with the invocation, the served page and input bundle differ,
    /// or the total request exceeds 64 MiB.
    // crucible-lint: allow rust-allow -- this narrowly scoped exception preserves the surrounding typed boundary.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        expected_snapshot: CampaignSnapshotId,
        invocation: PlannerInvocation,
        engine: PlannerEngine,
        policy_artifact: PolicyArtifact,
        policy: CampaignPolicy,
        planner_state: PlannerState,
        input_view: CampaignPlanningView,
        input_bundle: CampaignPlanningBundle,
    ) -> Result<Self, CampaignCodecError> {
        Self::new_validated(
            expected_snapshot,
            invocation,
            engine,
            policy_artifact,
            policy,
            planner_state,
            input_view,
            None,
            None,
            input_bundle,
        )
    }

    // crucible-lint: allow rust-allow -- this constructor preserves the complete finite statistical planning basis.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_with_statistical_request_basis(
        expected_snapshot: CampaignSnapshotId,
        invocation: PlannerInvocation,
        engine: PlannerEngine,
        policy_artifact: PolicyArtifact,
        policy: CampaignPolicy,
        planner_state: PlannerState,
        input_view: CampaignPlanningView,
        statistical_request_basis: Option<StatisticalRequestBasis>,
        input_bundle: CampaignPlanningBundle,
    ) -> Result<Self, CampaignCodecError> {
        Self::new_validated(
            expected_snapshot,
            invocation,
            engine,
            policy_artifact,
            policy,
            planner_state,
            input_view,
            statistical_request_basis,
            None,
            input_bundle,
        )
    }

    // crucible-lint: allow rust-allow -- this constructor preserves the complete SMC planning basis.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_with_smc_request_basis(
        expected_snapshot: CampaignSnapshotId,
        invocation: PlannerInvocation,
        engine: PlannerEngine,
        policy_artifact: PolicyArtifact,
        policy: CampaignPolicy,
        planner_state: PlannerState,
        input_view: CampaignPlanningView,
        smc_request_basis: Option<SmcRequestBasis>,
        input_bundle: CampaignPlanningBundle,
    ) -> Result<Self, CampaignCodecError> {
        Self::new_validated(
            expected_snapshot,
            invocation,
            engine,
            policy_artifact,
            policy,
            planner_state,
            input_view,
            None,
            smc_request_basis,
            input_bundle,
        )
    }

    // crucible-lint: allow rust-allow -- one constructor validates every planner-request field.
    #[allow(clippy::too_many_arguments)]
    fn new_validated(
        expected_snapshot: CampaignSnapshotId,
        invocation: PlannerInvocation,
        engine: PlannerEngine,
        policy_artifact: PolicyArtifact,
        policy: CampaignPolicy,
        planner_state: PlannerState,
        input_view: CampaignPlanningView,
        statistical_request_basis: Option<StatisticalRequestBasis>,
        smc_request_basis: Option<SmcRequestBasis>,
        input_bundle: CampaignPlanningBundle,
    ) -> Result<Self, CampaignCodecError> {
        if (statistical_request_basis.is_some() && smc_request_basis.is_some())
            || (smc_request_basis.is_some() && engine.implementation_version() < 9)
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "planner request schema disagrees with statistical basis",
            });
        }
        if engine.id()? != invocation.engine()
            || policy_artifact.id()? != invocation.policy_artifact()
            || policy.id()? != invocation.policy()
            || planner_state.id()? != invocation.planner_state()
            || input_view.id()? != invocation.input_view()
            || policy_artifact.engine() != invocation.engine()
            || planner_state.engine() != invocation.engine()
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "planner request by-value basis disagrees with invocation identities",
            });
        }
        let request = Self {
            expected_snapshot,
            invocation,
            engine,
            policy_artifact,
            policy,
            planner_state,
            input_view,
            statistical_request_basis,
            smc_request_basis,
            input_bundle,
        };
        request.input_bundle.validate_for(&request)?;
        codec::ensure_encoded_size(
            &request,
            MAX_PLANNER_COMPONENT_MESSAGE_BYTES,
            "planner-request-encoded-bytes",
        )?;
        Ok(request)
    }

    /// Returns the coordinator snapshot precondition.
    #[must_use]
    pub const fn expected_snapshot(&self) -> CampaignSnapshotId {
        self.expected_snapshot
    }

    /// Returns the exact content-derived invocation identity.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] if envelope construction unexpectedly
    /// fails for the already validated invocation.
    pub fn invocation_id(&self) -> Result<crate::PlannerInvocationId, CampaignCodecError> {
        self.invocation.id()
    }

    /// Returns the immutable invocation basis.
    #[must_use]
    pub const fn invocation(&self) -> &PlannerInvocation {
        &self.invocation
    }

    /// Returns the exact planner engine descriptor.
    #[must_use]
    pub const fn engine(&self) -> &PlannerEngine {
        &self.engine
    }

    /// Returns the reproducible policy artifact descriptor.
    #[must_use]
    pub const fn policy_artifact(&self) -> &PolicyArtifact {
        &self.policy_artifact
    }

    /// Returns the active campaign policy revision.
    #[must_use]
    pub const fn policy(&self) -> &CampaignPolicy {
        &self.policy
    }

    /// Returns the portable pre-invocation planner state.
    #[must_use]
    pub const fn planner_state(&self) -> &PlannerState {
        &self.planner_state
    }

    /// Returns the complete immutable semantic planning view.
    #[must_use]
    pub const fn input_view(&self) -> &CampaignPlanningView {
        &self.input_view
    }

    /// Returns the owner-derived parent basis for the next statistical draw.
    #[must_use]
    pub const fn statistical_request_basis(&self) -> Option<StatisticalRequestBasis> {
        self.statistical_request_basis
    }

    /// Returns the owner-derived basis for the next SMC particle transition.
    #[must_use]
    pub const fn smc_request_basis(&self) -> Option<&SmcRequestBasis> {
        self.smc_request_basis.as_ref()
    }

    /// Returns served request objects and their interpretation dependencies.
    #[must_use]
    pub const fn input_bundle(&self) -> &CampaignPlanningBundle {
        &self.input_bundle
    }

    /// Recomputes this request's PUCT candidates in deterministic best-first order.
    ///
    /// The projection covers the eligible Ready candidates served in this one bounded
    /// request. A multi-page invocation can aggregate the projections by
    /// following its authenticated planner-step/request chain. Ties use the
    /// exact built-in planner rule: smaller semantic edge and then smaller scan
    /// position win after equal total scores.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the request does not declare the
    /// canonical PUCT capability or when an offer, guidance record, active
    /// policy, fixed-point statistic, or derived score disagrees.
    pub fn ranked_candidates(&self) -> Result<Vec<PlannerCandidateRanking>, CampaignCodecError> {
        if !self
            .engine
            .capabilities()
            .contains(CANONICAL_FRONTIER_PUCT_CAPABILITY)
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "planner request has no canonical PUCT guidance",
            });
        }

        let input_view = self.invocation.input_view();
        let mut rankings = self
            .input_bundle
            .candidate_inputs(self)?
            .into_values()
            .filter(|input| {
                input
                    .budget
                    .as_ref()
                    .is_none_or(crate::PlannerCandidateBudget::can_issue)
            })
            .filter_map(|input| input.offer.zip(input.guidance))
            .map(|(proposal, guidance)| {
                let score = guidance.validate_for(&proposal, &self.policy, input_view)?;
                Ok(PlannerCandidateRanking {
                    proposal,
                    guidance,
                    score,
                })
            })
            .collect::<Result<Vec<_>, CampaignCodecError>>()?;
        rankings.sort_by(|left, right| right.selection_cmp(left));
        Ok(rankings)
    }

    /// Recomputes this request's eligible PUCT candidates and ranks them
    /// deterministically through [`crate::GuidedBranchRanker`] using formal
    /// oracle guidance, semantic coverage, and adversarial seeds.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the request does not declare the
    /// canonical PUCT capability or when any candidate offer or guidance record
    /// fails validation.
    pub fn ranked_candidates_with_formal_guidance(
        &self,
        ranker: &crate::GuidedBranchRanker,
        tracker: &crate::SemanticCoverageTracker,
        guidance_by_edge: &BTreeMap<crate::BranchEdgeId, crate::OracleGuidance>,
        adversarial_seeds: &[crate::AdversarialSeed],
    ) -> Result<crate::GuidedRankingReport, CampaignCodecError> {
        let base_rankings = self.ranked_candidates()?;
        let candidates: Vec<crate::GuidedBranchCandidate> = base_rankings
            .iter()
            .map(|ranking| {
                let oracle_guidance = guidance_by_edge.get(&ranking.guidance().edge());
                ranking.to_guided_candidate(oracle_guidance, tracker, None)
            })
            .collect();
        Ok(ranker.rank(self.input_view, &candidates, adversarial_seeds))
    }

    /// Returns the domain-separated digest of every canonical request byte.
    #[must_use]
    pub fn request_digest(&self) -> CampaignHash {
        planner_request_digest(self)
    }

    /// Returns the exact content-derived retained-request identity.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] if content-envelope construction fails.
    pub fn id(&self) -> Result<RetainedPlannerRequestId, CampaignCodecError> {
        let bytes = self.canonical_bytes();
        ensure_retained_planner_request_shape(self.input_bundle.len(), bytes.len())?;
        RetainedPlannerRequestId::from_content_id(
            ObjectEnvelope::for_record(
                crate::CampaignRecordKind::RetainedPlannerRequest,
                crate::object::content_children(self.content_children()?)?,
                bytes,
            )?
            .content_id(),
        )
    }

    pub(crate) fn content_children(&self) -> Result<Vec<(String, ContentId)>, CampaignCodecError> {
        let mut children = vec![
            (
                "expected-snapshot".to_owned(),
                self.expected_snapshot.content_id(),
            ),
            ("invocation".to_owned(), self.invocation.id()?.content_id()),
            ("engine".to_owned(), self.invocation.engine().content_id()),
            (
                "policy-artifact".to_owned(),
                self.invocation.policy_artifact().content_id(),
            ),
            ("policy".to_owned(), self.invocation.policy().content_id()),
            (
                "planner-state".to_owned(),
                self.invocation.planner_state().content_id(),
            ),
            (
                "input-view".to_owned(),
                self.invocation.input_view().content_id(),
            ),
        ];
        children.extend(
            self.input_bundle
                .object_ids()
                .enumerate()
                .map(|(index, id)| (format!("input-bundle.{index:04x}"), id)),
        );
        if let Some(basis) = self.statistical_request_basis {
            children.push(("statistical-parent".to_owned(), basis.parent().content_id()));
        }
        if let Some(basis) = &self.smc_request_basis {
            children.push(("SMC-parent".to_owned(), basis.parent().content_id()));
            children.push((
                "SMC-opportunity".to_owned(),
                basis.opportunity().id()?.content_id(),
            ));
            children.push(("SMC-domain".to_owned(), basis.domain().id()?.content_id()));
        }
        Ok(children)
    }

    /// Returns strict canonical component-message bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        codec::encode(self)
    }

    /// Decodes a strict bounded planner request.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for malformed, noncanonical,
    /// cross-object-inconsistent, or oversized input.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CampaignCodecError> {
        if bytes.len() > MAX_PLANNER_COMPONENT_MESSAGE_BYTES {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "planner-request-encoded-bytes",
            });
        }
        codec::decode(bytes)
    }

    /// Validates a submission's snapshot, invocation, page, and usage basis.
    ///
    /// This structural check verifies that the submission matches the exact
    /// request snapshot and invocation limits.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the submission answers another
    /// request or exceeds the exact invocation contract.
    pub fn validate_submission_basis(
        &self,
        submission: &PlannerSubmission,
    ) -> Result<(), CampaignCodecError> {
        if submission.expected_snapshot() != self.expected_snapshot {
            return Err(CampaignCodecError::InvalidValue {
                reason: "planner response snapshot basis mismatch",
            });
        }
        validate_planner_output(self, submission.proposal(), submission.measured_usage())
    }
}

impl Canonical for PlannerRequest {
    fn encode(&self, encoder: &mut Encoder) {
        PLANNER_REQUEST_SCHEMA_VERSION.encode(encoder);
        self.expected_snapshot.encode(encoder);
        self.invocation.encode(encoder);
        self.engine.encode(encoder);
        self.policy_artifact.encode(encoder);
        self.policy.encode(encoder);
        self.planner_state.encode(encoder);
        self.input_view.encode(encoder);
        self.statistical_request_basis.encode(encoder);
        self.smc_request_basis.encode(encoder);
        self.input_bundle.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        if u32::decode(decoder)? != PLANNER_REQUEST_SCHEMA_VERSION {
            return Err(CampaignCodecError::InvalidValue {
                reason: "unsupported planner request schema version",
            });
        }
        Self::new_validated(
            CampaignSnapshotId::decode(decoder)?,
            PlannerInvocation::decode(decoder)?,
            PlannerEngine::decode(decoder)?,
            PolicyArtifact::decode(decoder)?,
            CampaignPolicy::decode(decoder)?,
            PlannerState::decode(decoder)?,
            CampaignPlanningView::decode(decoder)?,
            Option::decode(decoder)?,
            Option::decode(decoder)?,
            CampaignPlanningBundle::decode(decoder)?,
        )
    }
}

/// Pure semantic engine output before supervised metering and authentication.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannerEngineOutput {
    proposal: PlannerStepProposal,
}

impl PlannerEngineOutput {
    /// Builds one pure semantic engine output.
    #[must_use]
    pub const fn new(proposal: PlannerStepProposal) -> Self {
        Self { proposal }
    }

    /// Returns the proposed semantic planner transition.
    #[must_use]
    pub const fn proposal(&self) -> &PlannerStepProposal {
        &self.proposal
    }
}

/// Request-bound output from one planner component evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannerResponse {
    schema_version: u32,
    request_digest: CampaignHash,
    submission: PlannerSubmission,
}

impl PlannerResponse {
    /// Binds a planner submission to every canonical request byte.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the submission does not match the
    /// request basis or the response exceeds 64 MiB.
    pub fn new(
        request: &PlannerRequest,
        submission: PlannerSubmission,
    ) -> Result<Self, CampaignCodecError> {
        request.validate_submission_basis(&submission)?;
        let request_digest = planner_request_digest(request);
        let response = Self {
            schema_version: PLANNER_RESPONSE_SCHEMA_VERSION,
            request_digest,
            submission,
        };
        codec::ensure_encoded_size(
            &response,
            MAX_PLANNER_COMPONENT_MESSAGE_BYTES,
            "planner-response-encoded-bytes",
        )?;
        Ok(response)
    }

    /// Returns the domain-separated digest of the complete canonical request.
    #[must_use]
    pub const fn request_digest(&self) -> CampaignHash {
        self.request_digest
    }

    /// Returns the planner submission.
    #[must_use]
    pub const fn submission(&self) -> &PlannerSubmission {
        &self.submission
    }

    /// Validates exact request binding and the structural submission basis.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when this response belongs to another
    /// request or its submission does not match the request basis.
    pub fn validate_for(&self, request: &PlannerRequest) -> Result<(), CampaignCodecError> {
        if self.request_digest != planner_request_digest(request) {
            return Err(CampaignCodecError::InvalidValue {
                reason: "planner response request digest mismatch",
            });
        }
        request.validate_submission_basis(&self.submission)
    }

    /// Returns strict canonical component-message bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        codec::encode(self)
    }

    /// Decodes a strict bounded request-bound planner response.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for malformed, noncanonical, or
    /// oversized input. Exact request validation remains required.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CampaignCodecError> {
        if bytes.len() > MAX_PLANNER_COMPONENT_MESSAGE_BYTES {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "planner-response-encoded-bytes",
            });
        }
        codec::decode(bytes)
    }
}

impl Canonical for PlannerResponse {
    fn encode(&self, encoder: &mut Encoder) {
        self.schema_version.encode(encoder);
        self.request_digest.encode(encoder);
        self.submission.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        if u32::decode(decoder)? != PLANNER_RESPONSE_SCHEMA_VERSION {
            return Err(CampaignCodecError::InvalidValue {
                reason: "unsupported planner response schema version",
            });
        }
        let response = Self {
            schema_version: PLANNER_RESPONSE_SCHEMA_VERSION,
            request_digest: CampaignHash::decode(decoder)?,
            submission: PlannerSubmission::decode(decoder)?,
        };
        codec::ensure_encoded_size(
            &response,
            MAX_PLANNER_COMPONENT_MESSAGE_BYTES,
            "planner-response-encoded-bytes",
        )?;
        Ok(response)
    }
}

mod service;
#[cfg(test)]
use service::measured_planning_usage;
pub use service::{
    AuthorizedPlannerService, AuthorizedPlannerServiceError, PlannerClient, PlannerClientError,
    PlannerExecutionSupervisor, PlannerService, PurePlannerEngine, SupervisedPlannerExecution,
};
use service::{
    ensure_retained_planner_request_shape, planner_request_digest, validate_planner_output,
};
#[cfg(test)]
mod tests;
