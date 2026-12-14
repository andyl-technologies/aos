//! Canonical frontier-ordered deterministic planner and portable scan state.

use std::collections::{BTreeMap, BTreeSet};

use crate::planner_service::*;
use crate::{
    CampaignViewId, ChoiceDomainId, ChoiceValue, GuidanceEvidence, PlannerEngineId,
    StatisticalProposalEvidence,
};

use super::statistical::canonical_statistical_request;
use super::{ENGINE_NAME, ENGINE_PROTOCOL_VERSION, POLICY_ARTIFACT_ABI_VERSION};

const ENGINE_IMPLEMENTATION_VERSION: u32 = 9;
const STATE_FORMAT: &str = "canonical-frontier-planner";
const STATE_FORMAT_VERSION: u32 = 4;
const STATE_SCHEMA_VERSION: u32 = 4;
const POLICY_DEPENDENCY_LOCK_BYTES: &[u8] = b"crucible-canonical-frontier-planner.v9";
const MAX_FINITE_ISSUE_PROPOSALS: usize = 16;
const MAX_CARRIED_FINITE_VALUE_BYTES: usize = 64 * 1024;

/// Complete deterministic repository basis for the built-in planner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalFrontierPlannerBasis {
    engine: PlannerEngine,
    artifact: PolicyArtifact,
    initial_state: PlannerState,
}

impl CanonicalFrontierPlannerBasis {
    /// Returns the exact built-in engine descriptor.
    #[must_use]
    pub const fn engine(&self) -> &PlannerEngine {
        &self.engine
    }

    /// Returns the exact built-in policy-artifact descriptor.
    #[must_use]
    pub const fn artifact(&self) -> &PolicyArtifact {
        &self.artifact
    }

    /// Returns the empty portable state for the built-in engine.
    #[must_use]
    pub const fn initial_state(&self) -> &PlannerState {
        &self.initial_state
    }

    /// Consumes the basis into its driver-owned values.
    #[must_use]
    pub fn into_parts(self) -> (PlannerEngine, PolicyArtifact, PlannerState) {
        (self.engine, self.artifact, self.initial_state)
    }
}

/// Closed deterministic planner for coordinator-authenticated candidate offers.
#[derive(Clone, Copy, Debug, Default)]
pub struct CanonicalFrontierPlanner;

impl CanonicalFrontierPlanner {
    /// Builds the exact engine descriptor accepted by this implementation.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] if the closed descriptor unexpectedly
    /// violates the canonical planner-engine grammar.
    pub fn descriptor() -> Result<PlannerEngine, CampaignCodecError> {
        PlannerEngine::new(
            ENGINE_NAME,
            ENGINE_IMPLEMENTATION_VERSION,
            ENGINE_PROTOCOL_VERSION,
            BTreeSet::from([
                CANONICAL_FRONTIER_OFFERS_CAPABILITY.to_owned(),
                CANONICAL_FRONTIER_BUDGET_CAPABILITY.to_owned(),
                CANONICAL_FRONTIER_REQUEST_BUDGET_CAPABILITY.to_owned(),
            ]),
        )
    }

    /// Returns whether this implementation can replay the exact engine descriptor.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] if a closed descriptor cannot be constructed.
    pub fn supports_descriptor(engine: &PlannerEngine) -> Result<bool, CampaignCodecError> {
        Ok(engine == &Self::descriptor()?)
    }

    /// Builds an empty portable state for this exact engine descriptor.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] if descriptor identity or state encoding
    /// unexpectedly violates a canonical bound.
    pub fn initial_state() -> Result<PlannerState, CampaignCodecError> {
        Self::initial_state_for_engine(&Self::descriptor()?)
    }

    pub(crate) fn initial_state_for_engine(
        engine: &PlannerEngine,
    ) -> Result<PlannerState, CampaignCodecError> {
        if !Self::supports_descriptor(engine)? {
            return Err(CampaignCodecError::InvalidValue {
                reason: "unsupported canonical frontier planner engine",
            });
        }
        Self::encode_state(engine.id()?, &CanonicalFrontierPlannerState::empty())
    }

    /// Builds the exact repository basis for the packaged built-in planner.
    ///
    /// The dependency lock is a fixed opaque content identity for this closed
    /// implementation. Repository publication places that leaf before the
    /// child-bearing artifact descriptor becomes reachable.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] if a descriptor, identity, or initial
    /// state unexpectedly violates its canonical contract.
    pub fn basis() -> Result<CanonicalFrontierPlannerBasis, CampaignCodecError> {
        let engine = Self::descriptor()?;
        let engine_id = engine.id()?;
        let artifact = PolicyArtifact::new(
            engine_id,
            POLICY_ARTIFACT_ABI_VERSION,
            Self::dependency_lock_id(),
            BTreeSet::new(),
            BTreeMap::new(),
        )?;
        let initial_state = Self::initial_state()?;
        Ok(CanonicalFrontierPlannerBasis {
            engine,
            artifact,
            initial_state,
        })
    }

    pub(crate) fn dependency_lock_id() -> ContentId {
        ContentId::for_bytes(
            crucible_store::content_store::ObjectKind::Trace,
            1,
            POLICY_DEPENDENCY_LOCK_BYTES,
        )
    }

    pub(crate) const fn dependency_lock_bytes() -> &'static [u8] {
        POLICY_DEPENDENCY_LOCK_BYTES
    }

    fn encode_state(
        engine: PlannerEngineId,
        state: &CanonicalFrontierPlannerState,
    ) -> Result<PlannerState, CampaignCodecError> {
        PlannerState::new(
            engine,
            STATE_FORMAT,
            state.schema_version,
            codec::encode(state),
        )
    }

    fn decode_state(
        request: &PlannerRequest,
    ) -> Result<CanonicalFrontierPlannerState, CampaignCodecError> {
        let state = request.planner_state();
        let expected_format = STATE_FORMAT_VERSION;
        if state.state_format() != STATE_FORMAT || state.state_format_version() != expected_format {
            return Err(CampaignCodecError::InvalidValue {
                reason: "canonical frontier planner state format mismatch",
            });
        }
        let decoded: CanonicalFrontierPlannerState = codec::decode(state.bytes())?;
        if decoded.schema_version != expected_format {
            return Err(CampaignCodecError::InvalidValue {
                reason: "canonical frontier state schema disagrees with its engine",
            });
        }
        Ok(decoded)
    }
}

impl PurePlannerEngine for CanonicalFrontierPlanner {
    type Error = CampaignCodecError;

    fn plan(&mut self, request: &PlannerRequest) -> Result<PlannerEngineOutput, Self::Error> {
        let expected_engine_id = request.engine().id()?;
        if !Self::supports_descriptor(request.engine())?
            || request.invocation().engine() != expected_engine_id
            || request.planner_state().engine() != expected_engine_id
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "canonical frontier planner engine basis mismatch",
            });
        }

        let view = request.invocation().input_view();
        let page = request.invocation().scan_page();
        let prior = Self::decode_state(request)?;
        let mut budget_blocked = prior.input_view == Some(view) && prior.budget_blocked;
        let mut best = if prior.input_view == Some(view) {
            if prior.best.as_ref().is_some_and(|candidate| {
                page.after().is_none_or(|after| candidate.position > after)
            }) {
                return Err(CampaignCodecError::InvalidValue {
                    reason: "canonical frontier planner state exceeds the scan cursor",
                });
            }
            prior.best
        } else {
            None
        };

        let inputs = request.input_bundle().candidate_inputs(request)?;
        let mut offered_on_page = 0_u64;
        for (position, input) in inputs {
            if input
                .budget
                .as_ref()
                .is_some_and(|budget| !budget.request_can_issue())
            {
                // A spent request cap is not repaired by an aggregate grant.
                // A later semantic basis may still enable a convergent cause.
                continue;
            }
            if input
                .budget
                .as_ref()
                .is_some_and(|budget| !budget.can_issue())
            {
                budget_blocked = true;
                continue;
            }
            let Some(offer) = input.offer else {
                continue;
            };
            offered_on_page =
                offered_on_page
                    .checked_add(1)
                    .ok_or(CampaignCodecError::LimitExceeded {
                        limit: "canonical-frontier-planner-eligible-count",
                    })?;
            let candidate = CarriedCandidate::from_offer(
                position,
                &offer,
                input.branch_request.as_ref(),
                input.budget.as_ref(),
                request.invocation().budget().proposals(),
            )?;
            if best
                .as_ref()
                .is_none_or(|current| candidate.position < current.position)
            {
                best = Some(candidate);
            }
        }

        let input_objects = page.input_objects();
        let input_bytes = page.input_bytes();
        let invocation = request.invocation_id()?;
        let statistical_request = if page.complete() {
            canonical_statistical_request(request, invocation)?
        } else {
            None
        };
        let (next_best, branch_request_count, proposal_count, disposition) = if page.complete() {
            match statistical_request {
                Some((selected, branch_request)) => (
                    best,
                    1,
                    0,
                    PlannerProposalDisposition::Issue {
                        selected,
                        branch_requests: vec![branch_request],
                        proposals: Vec::new(),
                    },
                ),
                None => match best {
                    Some(candidate) => {
                        let position_count =
                            u64::try_from(page.positions().len()).map_err(|_| {
                                CampaignCodecError::LimitExceeded {
                                    limit: "canonical-frontier-planner-fuel",
                                }
                            })?;
                        let affordable = request
                            .invocation()
                            .budget()
                            .fuel()
                            .saturating_sub(position_count)
                            .min(u64::from(request.invocation().budget().proposals()))
                            .min(MAX_FINITE_ISSUE_PROPOSALS as u64);
                        let proposals = candidate.to_proposals(request, invocation, affordable)?;
                        let selected = candidate.position;
                        let proposal_count = u64::try_from(proposals.len()).map_err(|_| {
                            CampaignCodecError::LimitExceeded {
                                limit: "canonical-frontier-planner-proposal-count",
                            }
                        })?;
                        (
                            Some(candidate),
                            0,
                            proposal_count,
                            PlannerProposalDisposition::Issue {
                                selected,
                                branch_requests: Vec::new(),
                                proposals,
                            },
                        )
                    }
                    None => (None, 0, 0, PlannerProposalDisposition::NoWork),
                },
            }
        } else {
            (
                best,
                0,
                0,
                PlannerProposalDisposition::ContinueScan {
                    cursor: crate::PlanningScanCursor::new(view, page.last()),
                },
            )
        };
        let fuel = u64::try_from(page.positions().len())
            .ok()
            .and_then(|positions| positions.checked_add(proposal_count.max(1)))
            .ok_or(CampaignCodecError::LimitExceeded {
                limit: "canonical-frontier-planner-fuel",
            })?;
        if fuel > request.invocation().budget().fuel() {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "canonical-frontier-planner-fuel",
            });
        }
        let next_state = Self::encode_state(
            expected_engine_id,
            &CanonicalFrontierPlannerState {
                schema_version: STATE_SCHEMA_VERSION,
                input_view: Some(view),
                best: next_best.clone(),
                budget_blocked,
            },
        )?;
        let mut terms = BTreeMap::from([
            (
                "offered-on-page".to_owned(),
                i64::try_from(offered_on_page).map_err(|_| CampaignCodecError::LimitExceeded {
                    limit: "canonical-frontier-planner-evidence",
                })?,
            ),
            ("selected".to_owned(), i64::from(next_best.is_some())),
        ]);
        terms.insert("budget-blocked".to_owned(), i64::from(budget_blocked));
        if branch_request_count != 0 {
            terms.insert("statistical-request".to_owned(), 1);
        }
        let explanation = GuidanceEvidence::new(terms)?;
        let usage = PlanningUsage {
            branch_requests: branch_request_count,
            proposals: proposal_count,
            input_objects,
            input_bytes,
            fuel,
        };
        Ok(PlannerEngineOutput::new(PlannerStepProposal::new(
            invocation,
            next_state,
            usage,
            explanation,
            disposition,
        )?))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CanonicalFrontierPlannerState {
    schema_version: u32,
    input_view: Option<CampaignViewId>,
    best: Option<CarriedCandidate>,
    budget_blocked: bool,
}

impl CanonicalFrontierPlannerState {
    const fn empty() -> Self {
        Self {
            schema_version: STATE_SCHEMA_VERSION,
            input_view: None,
            best: None,
            budget_blocked: false,
        }
    }
}

impl Canonical for CanonicalFrontierPlannerState {
    fn encode(&self, encoder: &mut Encoder) {
        self.schema_version.encode(encoder);
        self.input_view.encode(encoder);
        self.best.encode(encoder);
        self.budget_blocked.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        let schema_version = u32::decode(decoder)?;
        if schema_version != STATE_SCHEMA_VERSION {
            return Err(CampaignCodecError::InvalidValue {
                reason: "unsupported canonical frontier planner state version",
            });
        }
        Ok(Self {
            schema_version,
            input_view: Option::decode(decoder)?,
            best: Option::decode(decoder)?,
            budget_blocked: bool::decode(decoder)?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CarriedCandidate {
    position: PlanningScanPosition,
    domain: ChoiceDomainId,
    value: ChoiceValue,
    ordinal: u64,
    statistical_evidence: Option<StatisticalProposalEvidence>,
    additional_finite_values: Vec<ChoiceValue>,
}

impl CarriedCandidate {
    fn from_offer(
        position: PlanningScanPosition,
        offer: &Proposal,
        branch_request: Option<&BranchRequest>,
        budget: Option<&crate::PlannerCandidateBudget>,
        proposal_limit: u32,
    ) -> Result<Self, CampaignCodecError> {
        let branch_request = branch_request.ok_or(CampaignCodecError::InvalidValue {
            reason: "canonical frontier offer has no branch request",
        })?;
        let budget = budget.ok_or(CampaignCodecError::InvalidValue {
            reason: "canonical frontier offer has no budget projection",
        })?;
        let mut additional_finite_values = Vec::new();

        // Only explicit finite sources have history-independent consecutive
        // values. A deduplicated first offer cannot prove later attempt costs.
        if matches!(branch_request.source(), crate::CandidateSource::Finite(_))
            && budget.requires_new_attempt()
        {
            let remaining_request_proposals = branch_request
                .budget()
                .maximum_proposals()
                .saturating_sub(offer.ordinal())
                .saturating_add(1);
            let limit = u128::from(proposal_limit)
                .min(MAX_FINITE_ISSUE_PROPOSALS as u128)
                .min(u128::from(remaining_request_proposals))
                .min(budget.remaining_proposals())
                .min(budget.remaining_attempts())
                .min(u128::from(budget.remaining_request_attempts()));
            let values = branch_request.source().finite_values().ok_or(
                CampaignCodecError::InvalidValue {
                    reason: "finite frontier source has no values",
                },
            )?;
            let index = usize::try_from(offer.ordinal().saturating_sub(1)).map_err(|_| {
                CampaignCodecError::LimitExceeded {
                    limit: "canonical-frontier-planner-finite-ordinal",
                }
            })?;
            let mut ordered = values.iter().skip(index).take(limit as usize);
            if ordered.next() != Some(offer.value()) {
                return Err(CampaignCodecError::InvalidValue {
                    reason: "canonical frontier finite offer disagrees with its source",
                });
            }
            let mut carried_bytes = 0_usize;
            for value in ordered {
                carried_bytes = carried_bytes.saturating_add(codec::encode(value).len());
                if carried_bytes > MAX_CARRIED_FINITE_VALUE_BYTES {
                    break;
                }
                additional_finite_values.push(value.clone());
            }
        }

        Ok(Self {
            position,
            domain: offer.domain(),
            value: offer.value().clone(),
            ordinal: offer.ordinal(),
            statistical_evidence: offer.statistical_evidence(),
            additional_finite_values,
        })
    }

    fn to_proposals(
        &self,
        request: &PlannerRequest,
        invocation: crate::PlannerInvocationId,
        output_limit: u64,
    ) -> Result<Vec<Proposal>, CampaignCodecError> {
        if output_limit == 0 {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "canonical-frontier-planner-fuel",
            });
        }
        let first = match self.statistical_evidence {
            Some(evidence) => Proposal::new_with_statistical_evidence(
                self.position.branch_point(),
                self.position.source(),
                self.domain,
                self.value.clone(),
                request.invocation().policy(),
                Some(invocation),
                self.ordinal,
                request.invocation().input_view(),
                evidence,
            ),
            None => Proposal::new(
                self.position.branch_point(),
                self.position.source(),
                self.domain,
                self.value.clone(),
                request.invocation().policy(),
                Some(invocation),
                self.ordinal,
                request.invocation().input_view(),
            ),
        }?;
        let remaining =
            usize::try_from(output_limit - 1).map_err(|_| CampaignCodecError::LimitExceeded {
                limit: "canonical-frontier-planner-proposal-count",
            })?;
        let mut proposals =
            Vec::with_capacity(self.additional_finite_values.len().min(remaining) + 1);
        proposals.push(first);
        for (index, value) in self
            .additional_finite_values
            .iter()
            .take(remaining)
            .enumerate()
        {
            let ordinal = self
                .ordinal
                .checked_add(u64::try_from(index + 1).map_err(|_| {
                    CampaignCodecError::LimitExceeded {
                        limit: "canonical-frontier-planner-finite-ordinal",
                    }
                })?)
                .ok_or(CampaignCodecError::LimitExceeded {
                    limit: "canonical-frontier-planner-finite-ordinal",
                })?;
            proposals.push(Proposal::new(
                self.position.branch_point(),
                self.position.source(),
                self.domain,
                value.clone(),
                request.invocation().policy(),
                Some(invocation),
                ordinal,
                request.invocation().input_view(),
            )?);
        }
        Ok(proposals)
    }
}

impl Canonical for CarriedCandidate {
    fn encode(&self, encoder: &mut Encoder) {
        self.position.encode(encoder);
        self.domain.encode(encoder);
        self.value.encode(encoder);
        self.ordinal.encode(encoder);
        self.statistical_evidence.encode(encoder);
        self.additional_finite_values.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        let candidate = Self {
            position: PlanningScanPosition::decode(decoder)?,
            domain: ChoiceDomainId::decode(decoder)?,
            value: ChoiceValue::decode(decoder)?,
            ordinal: u64::decode(decoder)?,
            statistical_evidence: Option::decode(decoder)?,
            additional_finite_values: Vec::decode(decoder)?,
        };
        if candidate.ordinal == 0
            || candidate.additional_finite_values.len() >= MAX_FINITE_ISSUE_PROPOSALS
            || (candidate.statistical_evidence.is_some()
                && !candidate.additional_finite_values.is_empty())
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "canonical frontier planner candidate is invalid",
            });
        }
        Ok(candidate)
    }
}
