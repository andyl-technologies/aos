//! Fixed-point PUCT-ranked deterministic planner and portable scan state.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use crate::planner_service::*;
use crate::{
    AdversarialSeed, BranchEdgeId, BranchPointId, CampaignLineage, CampaignPolicyId,
    CampaignViewId, GuidanceEvidence, GuidedBranchCandidate, GuidedBranchRanker,
    GuidedRankingConfig, OracleGuidance, PlannerEngineId, SemanticCoverageObservation,
    SemanticCoverageTracker, SemanticDedupDecision,
};

use super::{ENGINE_NAME, ENGINE_PROTOCOL_VERSION, POLICY_ARTIFACT_ABI_VERSION};

const PUCT_ENGINE_IMPLEMENTATION_VERSION: u32 = 6;
const PUCT_STATE_FORMAT: &str = "canonical-frontier-puct-planner";
const PUCT_STATE_FORMAT_VERSION: u32 = 2;
const PUCT_STATE_SCHEMA_VERSION: u32 = 2;
const PUCT_POLICY_DEPENDENCY_LOCK_BYTES: &[u8] = b"crucible-canonical-frontier-planner.v6";

const FORMAL_GUIDED_PUCT_ENGINE_NAME: &str = "crucible-formal-guided-puct";
const FORMAL_GUIDED_PUCT_IMPLEMENTATION_VERSION: u32 = 1;
const FORMAL_GUIDED_PUCT_DEPENDENCY_LOCK_BYTES: &[u8] = b"crucible-formal-guided-puct-planner.v1";

/// Complete deterministic repository basis for the PUCT-ranked planner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalPuctPlannerBasis {
    engine: PlannerEngine,
    artifact: PolicyArtifact,
    initial_state: PlannerState,
}

impl CanonicalPuctPlannerBasis {
    /// Returns the exact budget-aware engine descriptor.
    #[must_use]
    pub const fn engine(&self) -> &PlannerEngine {
        &self.engine
    }

    /// Returns the exact budget-aware policy-artifact descriptor.
    #[must_use]
    pub const fn artifact(&self) -> &PolicyArtifact {
        &self.artifact
    }

    /// Returns the empty portable budget-aware planner state.
    #[must_use]
    pub const fn initial_state(&self) -> &PlannerState {
        &self.initial_state
    }

    /// Consumes the basis into repository-driver values.
    #[must_use]
    pub fn into_parts(self) -> (PlannerEngine, PolicyArtifact, PlannerState) {
        (self.engine, self.artifact, self.initial_state)
    }
}

/// Closed deterministic planner ranked by owner-built fixed-point PUCT input.
#[derive(Clone, Copy, Debug, Default)]
pub struct CanonicalPuctPlanner;

impl CanonicalPuctPlanner {
    /// Builds the exact budget-aware engine descriptor.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] if the closed descriptor unexpectedly
    /// violates the planner-engine grammar.
    pub fn descriptor() -> Result<PlannerEngine, CampaignCodecError> {
        PlannerEngine::new(
            ENGINE_NAME,
            PUCT_ENGINE_IMPLEMENTATION_VERSION,
            ENGINE_PROTOCOL_VERSION,
            BTreeSet::from([
                CANONICAL_FRONTIER_OFFERS_CAPABILITY.to_owned(),
                CANONICAL_FRONTIER_PUCT_CAPABILITY.to_owned(),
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

    /// Builds the empty portable state for this exact engine.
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
                reason: "unsupported canonical PUCT planner engine",
            });
        }
        Self::encode_state(engine.id()?, &CanonicalPuctPlannerState::empty())
    }

    /// Builds the exact repository basis for the packaged PUCT planner.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] if a descriptor, artifact, or initial
    /// state unexpectedly violates its canonical contract.
    pub fn basis() -> Result<CanonicalPuctPlannerBasis, CampaignCodecError> {
        let engine = Self::descriptor()?;
        let engine_id = engine.id()?;
        let artifact = PolicyArtifact::new(
            engine_id,
            POLICY_ARTIFACT_ABI_VERSION,
            Self::dependency_lock_id(),
            BTreeSet::new(),
            BTreeMap::new(),
        )?;
        Ok(CanonicalPuctPlannerBasis {
            engine,
            artifact,
            initial_state: Self::initial_state()?,
        })
    }

    pub(crate) fn dependency_lock_id() -> ContentId {
        ContentId::for_bytes(
            crucible_store::content_store::ObjectKind::Trace,
            1,
            PUCT_POLICY_DEPENDENCY_LOCK_BYTES,
        )
    }

    pub(crate) const fn dependency_lock_bytes() -> &'static [u8] {
        PUCT_POLICY_DEPENDENCY_LOCK_BYTES
    }

    fn encode_state(
        engine: PlannerEngineId,
        state: &CanonicalPuctPlannerState,
    ) -> Result<PlannerState, CampaignCodecError> {
        PlannerState::new(
            engine,
            PUCT_STATE_FORMAT,
            PUCT_STATE_FORMAT_VERSION,
            codec::encode(state),
        )
    }

    fn decode_state(
        request: &PlannerRequest,
    ) -> Result<CanonicalPuctPlannerState, CampaignCodecError> {
        let state = request.planner_state();
        let expected_format = PUCT_STATE_FORMAT_VERSION;
        if state.state_format() != PUCT_STATE_FORMAT
            || state.state_format_version() != expected_format
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "canonical PUCT planner state format mismatch",
            });
        }
        let decoded: CanonicalPuctPlannerState = codec::decode(state.bytes())?;
        if decoded.schema_version != PUCT_STATE_SCHEMA_VERSION {
            return Err(CampaignCodecError::InvalidValue {
                reason: "canonical PUCT state schema disagrees with its engine",
            });
        }
        Ok(decoded)
    }
}

impl PurePlannerEngine for CanonicalPuctPlanner {
    type Error = CampaignCodecError;

    fn plan(&mut self, request: &PlannerRequest) -> Result<PlannerEngineOutput, Self::Error> {
        let expected_engine_id = request.engine().id()?;
        if !Self::supports_descriptor(request.engine())?
            || request.invocation().engine() != expected_engine_id
            || request.planner_state().engine() != expected_engine_id
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "canonical PUCT planner engine basis mismatch",
            });
        }

        let view = request.invocation().input_view();
        let policy_id = request.invocation().policy();
        let page = request.invocation().scan_page();
        let prior = Self::decode_state(request)?;
        let mut budget_blocked = prior.input_view == Some(view)
            && prior.policy == Some(policy_id)
            && prior.budget_blocked;
        let mut best = if prior.input_view == Some(view) && prior.policy == Some(policy_id) {
            if prior.best.as_ref().is_some_and(|candidate| {
                page.after()
                    .is_none_or(|after| candidate.guidance.position() > after)
            }) {
                return Err(CampaignCodecError::InvalidValue {
                    reason: "canonical PUCT planner state exceeds the scan cursor",
                });
            }
            if let Some(candidate) = &prior.best {
                candidate
                    .guidance
                    .score_for_policy(request.policy(), view)?;
            }
            prior.best
        } else {
            None
        };

        let inputs = request.input_bundle().candidate_inputs(request)?;
        let mut offered_on_page = 0_u64;
        for input in inputs.into_values() {
            if input
                .budget
                .as_ref()
                .is_some_and(|budget| !budget.request_can_issue())
            {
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
            let (Some(_offer), Some(guidance)) = (input.offer, input.guidance) else {
                continue;
            };
            offered_on_page =
                offered_on_page
                    .checked_add(1)
                    .ok_or(CampaignCodecError::LimitExceeded {
                        limit: "canonical-puct-planner-eligible-count",
                    })?;
            let candidate = PuctCarriedCandidate { guidance };
            let replace = match &best {
                Some(current) => {
                    candidate.cmp(current, request.policy(), view)? == Ordering::Greater
                }
                None => true,
            };
            if replace {
                best = Some(candidate);
            }
        }

        let fuel = u64::try_from(page.positions().len())
            .ok()
            .and_then(|positions| positions.checked_add(1))
            .ok_or(CampaignCodecError::LimitExceeded {
                limit: "canonical-puct-planner-fuel",
            })?;
        if fuel > request.invocation().budget().fuel() {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "canonical-puct-planner-fuel",
            });
        }
        let invocation = request.invocation_id()?;
        let (next_best, proposal_count, disposition) = if page.complete() {
            match best {
                Some(candidate) => {
                    let proposal = candidate.to_proposal(request, invocation)?;
                    let selected = candidate.guidance.position();
                    (
                        Some(candidate),
                        1,
                        PlannerProposalDisposition::Issue {
                            selected,
                            branch_requests: Vec::new(),
                            proposals: vec![proposal],
                        },
                    )
                }
                None => (None, 0, PlannerProposalDisposition::NoWork),
            }
        } else {
            (
                best,
                0,
                PlannerProposalDisposition::ContinueScan {
                    cursor: crate::PlanningScanCursor::new(view, page.last()),
                },
            )
        };
        let next_state = Self::encode_state(
            expected_engine_id,
            &CanonicalPuctPlannerState {
                schema_version: PUCT_STATE_SCHEMA_VERSION,
                input_view: Some(view),
                policy: Some(policy_id),
                best: next_best.clone(),
                budget_blocked,
            },
        )?;
        let explanation =
            puct_explanation(offered_on_page, next_best.as_ref(), request.policy(), view)?;
        let mut terms = explanation.terms_micros().clone();
        terms.insert("budget-blocked".to_owned(), i64::from(budget_blocked));
        let explanation = GuidanceEvidence::new(terms)?;
        Ok(PlannerEngineOutput::new(PlannerStepProposal::new(
            invocation,
            next_state,
            PlanningUsage {
                branch_requests: 0,
                proposals: proposal_count,
                input_objects: page.input_objects(),
                input_bytes: page.input_bytes(),
                fuel,
            },
            explanation,
            disposition,
        )?))
    }
}

fn puct_explanation(
    offered_on_page: u64,
    selected: Option<&PuctCarriedCandidate>,
    policy: &CampaignPolicy,
    view: CampaignViewId,
) -> Result<GuidanceEvidence, CampaignCodecError> {
    let mut terms = BTreeMap::from([
        ("offered-on-page".to_owned(), guidance_i64(offered_on_page)?),
        ("selected".to_owned(), i64::from(selected.is_some())),
    ]);
    if matches!(
        policy.intervention_learning_policy(),
        crate::InterventionLearningPolicy::IncludeInGuidance
    ) {
        terms.insert("intervention-guidance-opt-in".to_owned(), 1);
    }
    if let Some(selected) = selected {
        let statistics = selected.guidance.statistics();
        let score = selected.guidance.score_for_policy(policy, view)?;
        for (name, value) in [
            ("selected-edge-visits", statistics.edge_visits()),
            ("selected-parent-visits", statistics.parent_visits()),
            ("selected-prior-micros", statistics.prior_micros()),
            (
                "selected-novelty-events",
                selected.guidance.novelty_events(),
            ),
            (
                "selected-finding-events",
                selected
                    .guidance
                    .finding_events()
                    .values()
                    .try_fold(0_u64, |total, count| total.checked_add(*count))
                    .ok_or(CampaignCodecError::LimitExceeded {
                        limit: "canonical-puct-planner-evidence",
                    })?,
            ),
        ] {
            terms.insert(name.to_owned(), guidance_i64(value)?);
        }
        terms.insert(
            "selected-rarity-mass".to_owned(),
            guidance_i64(statistics.rarity_mass())?,
        );
        terms.insert(
            "selected-reward-sum-micros".to_owned(),
            statistics.reward_sum_micros(),
        );
        terms.insert(
            "selected-mean-reward-micros".to_owned(),
            score.mean_reward_micros(),
        );
        terms.insert(
            "selected-exploration-micros".to_owned(),
            guidance_i64(score.exploration_bonus_micros())?,
        );
        terms.insert(
            "selected-novelty-micros".to_owned(),
            guidance_i64(score.novelty_bonus_micros())?,
        );
        terms.insert(
            "selected-rarity-micros".to_owned(),
            guidance_i64(score.rarity_bonus_micros())?,
        );
        terms.insert(
            "selected-fairness-micros".to_owned(),
            guidance_i64(score.fairness_bonus_micros())?,
        );
        terms.insert("selected-total-micros".to_owned(), score.total_micros());
        if breadth_first_fairness_active(policy.fairness(), view) {
            terms.insert("fairness-breadth-first-active".to_owned(), 1);
        }
        if candidate_in_novelty_reserve(policy.fairness(), &selected.guidance) {
            terms.insert("fairness-novelty-reserve-active".to_owned(), 1);
        }
    }
    GuidanceEvidence::new(terms)
}

fn breadth_first_fairness_active(fairness: crate::FairnessPolicy, view: CampaignViewId) -> bool {
    let percent = fairness.breadth_first_percent();
    if percent == 0 {
        return false;
    }
    if percent >= 100 {
        return true;
    }
    let bytes = view.content_id().digest();
    let slot = u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]) % 100;
    slot < u64::from(percent)
}

const fn candidate_in_novelty_reserve(
    fairness: crate::FairnessPolicy,
    guidance: &crate::PlannerCandidateGuidance,
) -> bool {
    let reserve = fairness.novelty_reserve();
    reserve > 0 && guidance.novelty_events() > 0 && guidance.statistics().edge_visits() < reserve
}

fn guidance_i64(value: u64) -> Result<i64, CampaignCodecError> {
    i64::try_from(value).map_err(|_| CampaignCodecError::LimitExceeded {
        limit: "canonical-puct-planner-evidence",
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CanonicalPuctPlannerState {
    schema_version: u32,
    input_view: Option<CampaignViewId>,
    policy: Option<CampaignPolicyId>,
    best: Option<PuctCarriedCandidate>,
    budget_blocked: bool,
}

impl CanonicalPuctPlannerState {
    const fn empty() -> Self {
        Self {
            schema_version: PUCT_STATE_SCHEMA_VERSION,
            input_view: None,
            policy: None,
            best: None,
            budget_blocked: false,
        }
    }
}

impl Canonical for CanonicalPuctPlannerState {
    fn encode(&self, encoder: &mut Encoder) {
        self.schema_version.encode(encoder);
        self.input_view.encode(encoder);
        self.policy.encode(encoder);
        self.best.encode(encoder);
        self.budget_blocked.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        let schema_version = u32::decode(decoder)?;
        if schema_version != PUCT_STATE_SCHEMA_VERSION {
            return Err(CampaignCodecError::InvalidValue {
                reason: "unsupported canonical PUCT planner state version",
            });
        }
        let input_view = Option::decode(decoder)?;
        let policy = Option::decode(decoder)?;
        let best = Option::decode(decoder)?;
        if input_view.is_some() != policy.is_some() || (best.is_some() && input_view.is_none()) {
            return Err(CampaignCodecError::InvalidValue {
                reason: "canonical PUCT planner state basis is partial",
            });
        }
        Ok(Self {
            schema_version,
            input_view,
            policy,
            best,
            budget_blocked: bool::decode(decoder)?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PuctCarriedCandidate {
    guidance: crate::PlannerCandidateGuidance,
}

impl PuctCarriedCandidate {
    fn cmp(
        &self,
        other: &Self,
        policy: &CampaignPolicy,
        view: CampaignViewId,
    ) -> Result<Ordering, CampaignCodecError> {
        let score = self.guidance.score_for_policy(policy, view)?;
        let other_score = other.guidance.score_for_policy(policy, view)?;
        let fairness = policy.fairness();
        let breadth_first_order = if breadth_first_fairness_active(fairness, view) {
            other
                .guidance
                .statistics()
                .edge_visits()
                .cmp(&self.guidance.statistics().edge_visits())
        } else {
            Ordering::Equal
        };
        let novelty_reserve_order = candidate_in_novelty_reserve(fairness, &self.guidance)
            .cmp(&candidate_in_novelty_reserve(fairness, &other.guidance));
        Ok(breadth_first_order
            .then_with(|| novelty_reserve_order)
            .then_with(|| {
                compare_puct_selection_basis(
                    score,
                    self.guidance.edge(),
                    self.guidance.position(),
                    other_score,
                    other.guidance.edge(),
                    other.guidance.position(),
                )
            }))
    }

    fn to_proposal(
        &self,
        request: &PlannerRequest,
        invocation: crate::PlannerInvocationId,
    ) -> Result<Proposal, CampaignCodecError> {
        Proposal::new(
            self.guidance.position().branch_point(),
            self.guidance.position().source(),
            self.guidance.domain(),
            self.guidance.value().clone(),
            request.invocation().policy(),
            Some(invocation),
            self.guidance.ordinal(),
            request.invocation().input_view(),
        )
    }
}

impl Canonical for PuctCarriedCandidate {
    fn encode(&self, encoder: &mut Encoder) {
        self.guidance.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        Ok(Self {
            guidance: crate::PlannerCandidateGuidance::decode(decoder)?,
        })
    }
}

/// Formal-oracle guidance recorded at a parent observation before its child
/// branch edges are expanded.
///
/// Capturing `prior_abstract_visits` and `is_novel_semantic_transition` at the
/// moment the parent observation completes ensures that the first visit to a
/// novel cliff state is not penalized as a revisit when its own children are
/// ranked, while subsequent observations collapsing to the same
/// `abstract_state_key` carry a strictly positive revisit count.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BranchPointGuidance {
    /// Latest [`OracleGuidance`] snapshot emitted for the parent observation.
    pub guidance: OracleGuidance,
    /// Number of prior visits to `guidance.abstract_state_key` recorded before
    /// the parent observation was added to [`SemanticCoverageTracker`].
    pub prior_abstract_visits: u64,
    /// Whether `(guidance.abstract_state_key, guidance.transition_kind)` was
    /// novel when the parent observation was recorded.
    pub is_novel_semantic_transition: bool,
}

/// Complete deterministic repository basis for [`FormalGuidedPuctPlanner`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormalGuidedPuctPlannerBasis {
    engine: PlannerEngine,
    artifact: PolicyArtifact,
    initial_state: PlannerState,
}

impl FormalGuidedPuctPlannerBasis {
    /// Returns the formal-guided PUCT engine descriptor.
    #[must_use]
    pub const fn engine(&self) -> &PlannerEngine {
        &self.engine
    }

    /// Returns the formal-guided PUCT policy-artifact descriptor.
    #[must_use]
    pub const fn artifact(&self) -> &PolicyArtifact {
        &self.artifact
    }

    /// Returns the empty portable planner state bound to this engine.
    #[must_use]
    pub const fn initial_state(&self) -> &PlannerState {
        &self.initial_state
    }
}

/// Pure PUCT planner augmented with deterministic Lean formal-oracle guidance,
/// semantic coverage tracking, soft/hard abstract deduplication, and
/// adversarial seed prioritization.
///
/// When operating with the [`CanonicalPuctPlanner`] descriptor and no oracle
/// guidance or adversarial seeds are registered, [`PurePlannerEngine::plan`]
/// delegates directly to [`CanonicalPuctPlanner`] so unguided runs remain
/// bit-identical.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FormalGuidedPuctPlanner {
    ranker: GuidedBranchRanker,
    coverage: SemanticCoverageTracker,
    guidance_by_edge: BTreeMap<BranchEdgeId, OracleGuidance>,
    guidance_by_branch_point: BTreeMap<BranchPointId, BranchPointGuidance>,
    action_prior_by_edge: BTreeMap<BranchEdgeId, u64>,
    scored_choices_by_branch_point: BTreeMap<BranchPointId, Vec<crate::SuggestedChoice>>,
    explicit_seed_by_edge: BTreeMap<BranchEdgeId, String>,
    seed_choice_chains: Vec<crate::SeedChoiceChain>,
    adversarial_seeds: Vec<AdversarialSeed>,
}

impl FormalGuidedPuctPlanner {
    /// Builds the formal-guided PUCT engine descriptor.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] if the descriptor unexpectedly violates
    /// the planner-engine grammar.
    pub fn descriptor() -> Result<PlannerEngine, CampaignCodecError> {
        PlannerEngine::new(
            FORMAL_GUIDED_PUCT_ENGINE_NAME,
            FORMAL_GUIDED_PUCT_IMPLEMENTATION_VERSION,
            ENGINE_PROTOCOL_VERSION,
            BTreeSet::from([
                CANONICAL_FRONTIER_OFFERS_CAPABILITY.to_owned(),
                CANONICAL_FRONTIER_PUCT_CAPABILITY.to_owned(),
                CANONICAL_FRONTIER_BUDGET_CAPABILITY.to_owned(),
                CANONICAL_FRONTIER_REQUEST_BUDGET_CAPABILITY.to_owned(),
            ]),
        )
    }

    /// Returns whether `engine` matches the formal-guided PUCT descriptor.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] if the fixed descriptor cannot be built.
    pub fn supports_descriptor(engine: &PlannerEngine) -> Result<bool, CampaignCodecError> {
        Ok(engine == &Self::descriptor()?)
    }

    /// Builds the empty portable state for [`Self::descriptor`].
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] if descriptor identity or state encoding
    /// fails.
    pub fn initial_state() -> Result<PlannerState, CampaignCodecError> {
        let engine = Self::descriptor()?;
        CanonicalPuctPlanner::encode_state(engine.id()?, &CanonicalPuctPlannerState::empty())
    }

    /// Builds the repository basis for [`FormalGuidedPuctPlanner`].
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] if the descriptor, artifact, or initial
    /// state violates its canonical contract.
    pub fn basis() -> Result<FormalGuidedPuctPlannerBasis, CampaignCodecError> {
        let engine = Self::descriptor()?;
        let engine_id = engine.id()?;
        let artifact = PolicyArtifact::new(
            engine_id,
            POLICY_ARTIFACT_ABI_VERSION,
            Self::dependency_lock_id(),
            BTreeSet::new(),
            BTreeMap::new(),
        )?;
        Ok(FormalGuidedPuctPlannerBasis {
            engine,
            artifact,
            initial_state: Self::initial_state()?,
        })
    }

    pub(crate) fn dependency_lock_id() -> ContentId {
        ContentId::for_bytes(
            crucible_store::content_store::ObjectKind::Trace,
            1,
            FORMAL_GUIDED_PUCT_DEPENDENCY_LOCK_BYTES,
        )
    }

    pub(crate) const fn dependency_lock_bytes() -> &'static [u8] {
        FORMAL_GUIDED_PUCT_DEPENDENCY_LOCK_BYTES
    }

    /// Creates a guided PUCT planner with the supplied integer ranking and
    /// deduplication configuration.
    #[must_use]
    pub fn new(config: GuidedRankingConfig) -> Self {
        Self {
            ranker: GuidedBranchRanker::new(config),
            coverage: SemanticCoverageTracker::new(),
            guidance_by_edge: BTreeMap::new(),
            guidance_by_branch_point: BTreeMap::new(),
            action_prior_by_edge: BTreeMap::new(),
            scored_choices_by_branch_point: BTreeMap::new(),
            explicit_seed_by_edge: BTreeMap::new(),
            seed_choice_chains: Vec::new(),
            adversarial_seeds: Vec::new(),
        }
    }

    /// Creates a guided PUCT planner configured from `lineage`'s pinned formal
    /// oracle deduplication policy (defaulting to soft deduplication when
    /// `lineage` has no formal-oracle pin).
    #[must_use]
    pub fn from_lineage(lineage: &CampaignLineage) -> Self {
        let config = GuidedRankingConfig::from_lineage(lineage).unwrap_or_default();
        Self::new(config)
    }

    /// Attaches oracle-exported adversarial seeds to this planner.
    #[must_use]
    pub fn with_adversarial_seeds(mut self, seeds: Vec<AdversarialSeed>) -> Self {
        self.adversarial_seeds = seeds;
        self
    }

    /// Replaces the planner's active adversarial seeds.
    pub fn set_adversarial_seeds(&mut self, seeds: Vec<AdversarialSeed>) {
        self.adversarial_seeds = seeds;
    }

    /// Records an observed [`OracleGuidance`] transition for `edge` into the
    /// planner's [`SemanticCoverageTracker`] and associates that guidance with
    /// `edge` for subsequent candidate ranking.
    pub fn observe_guidance(
        &mut self,
        edge: BranchEdgeId,
        guidance: OracleGuidance,
    ) -> SemanticCoverageObservation {
        let observation = self.coverage.observe(&guidance);
        self.guidance_by_edge.insert(edge, guidance);
        observation
    }

    /// Associates candidate [`OracleGuidance`] with `edge` without recording a
    /// completed visit in [`SemanticCoverageTracker`].
    ///
    /// Use this when frontier candidates carry guidance derived before their
    /// branch is expanded so prior visit counts reflect only explored states.
    pub fn register_edge_guidance(&mut self, edge: BranchEdgeId, guidance: OracleGuidance) {
        self.guidance_by_edge.insert(edge, guidance);
    }

    /// Records `guidance` from one completed observation into
    /// [`SemanticCoverageTracker`] and returns both the snapshot-frozen
    /// [`BranchPointGuidance`] for its child branch points and the active
    /// [`SemanticDedupDecision`].
    pub fn record_observation_guidance(
        &mut self,
        guidance: &OracleGuidance,
    ) -> (BranchPointGuidance, SemanticDedupDecision) {
        let prior_abstract_visits = self.coverage.state_visits(&guidance.abstract_state_key);
        let is_novel_semantic_transition = self.coverage.is_novel_transition(guidance);
        let decision = self
            .ranker
            .config()
            .dedup
            .evaluate(&guidance.abstract_state_key, prior_abstract_visits);
        let _ = self.coverage.observe(guidance);
        let snapshot = BranchPointGuidance {
            guidance: guidance.clone(),
            prior_abstract_visits,
            is_novel_semantic_transition,
        };
        (snapshot, decision)
    }

    /// Associates parent-observation [`BranchPointGuidance`] with `branch_point`
    /// so child offers expanded from that parent inherit its margin urgency,
    /// fork interest, and deduplication revisit count.
    pub fn register_branch_point_guidance(
        &mut self,
        branch_point: BranchPointId,
        guidance: BranchPointGuidance,
    ) {
        self.guidance_by_branch_point.insert(branch_point, guidance);
    }

    /// Associates an explicit action-conditioned prior in millionths with `edge`.
    pub fn register_edge_action_prior(&mut self, edge: BranchEdgeId, prior_micros: u64) {
        self.action_prior_by_edge.insert(edge, prior_micros);
    }

    /// Associates action-conditioned [`crate::SuggestedChoice`] scores (for example
    /// from `crucible.formal-oracle.v2` `score_choices`) with `branch_point`.
    pub fn register_scored_choices(
        &mut self,
        branch_point: BranchPointId,
        choices: Vec<crate::SuggestedChoice>,
    ) {
        self.scored_choices_by_branch_point
            .insert(branch_point, choices);
    }

    /// Associates an explicit [`AdversarialSeed`] identifier with `edge`.
    pub fn register_edge_explicit_seed(&mut self, edge: BranchEdgeId, seed_id: impl Into<String>) {
        self.explicit_seed_by_edge.insert(edge, seed_id.into());
    }

    /// Attaches compiled [`crate::SeedChoiceChain`] matchers to populate
    /// [`GuidedBranchCandidate::explicit_seed_id`] automatically.
    #[must_use]
    pub fn with_seed_choice_chains(mut self, chains: Vec<crate::SeedChoiceChain>) -> Self {
        self.seed_choice_chains = chains;
        self
    }

    /// Replaces the planner's compiled [`crate::SeedChoiceChain`] matchers.
    pub fn set_seed_choice_chains(&mut self, chains: Vec<crate::SeedChoiceChain>) {
        self.seed_choice_chains = chains;
    }

    /// Returns the active compiled [`crate::SeedChoiceChain`] slice.
    #[must_use]
    pub fn seed_choice_chains(&self) -> &[crate::SeedChoiceChain] {
        &self.seed_choice_chains
    }

    /// Returns the active deterministic [`GuidedBranchRanker`].
    #[must_use]
    pub const fn ranker(&self) -> &GuidedBranchRanker {
        &self.ranker
    }

    /// Returns the grow-only [`SemanticCoverageTracker`].
    #[must_use]
    pub const fn coverage(&self) -> &SemanticCoverageTracker {
        &self.coverage
    }

    /// Returns the per-edge [`OracleGuidance`] table.
    #[must_use]
    pub const fn guidance_by_edge(&self) -> &BTreeMap<BranchEdgeId, OracleGuidance> {
        &self.guidance_by_edge
    }

    /// Returns the per-branch-point [`BranchPointGuidance`] table.
    #[must_use]
    pub const fn guidance_by_branch_point(&self) -> &BTreeMap<BranchPointId, BranchPointGuidance> {
        &self.guidance_by_branch_point
    }

    /// Returns the active oracle-exported [`AdversarialSeed`] slice.
    #[must_use]
    pub fn adversarial_seeds(&self) -> &[AdversarialSeed] {
        &self.adversarial_seeds
    }

    fn resolve_action_prior_micros(
        &self,
        guidance: &crate::PlannerCandidateGuidance,
        branch_label: &str,
        oracle_guidance: Option<&OracleGuidance>,
    ) -> u64 {
        let edge_prior = self
            .action_prior_by_edge
            .get(&guidance.edge())
            .copied()
            .unwrap_or(0);
        let scored_prior = self
            .scored_choices_by_branch_point
            .get(&guidance.position().branch_point())
            .map_or(0, |scores| {
                crate::match_suggested_choice_prior(scores, guidance.value(), branch_label)
            });
        let suggested_prior = oracle_guidance.map_or(0, |og| {
            crate::match_suggested_choice_prior(
                &og.suggested_choices,
                guidance.value(),
                branch_label,
            )
        });
        edge_prior.max(scored_prior).max(suggested_prior)
    }

    fn resolve_explicit_seed_id(
        &self,
        guidance: &crate::PlannerCandidateGuidance,
        branch_label: &str,
    ) -> Option<String> {
        self.explicit_seed_by_edge
            .get(&guidance.edge())
            .cloned()
            .or_else(|| {
                crate::SeedChoiceChain::match_first_seed_id(
                    &self.seed_choice_chains,
                    None,
                    guidance.value(),
                    branch_label,
                )
            })
    }

    fn build_guided_candidate(
        &self,
        guidance: &crate::PlannerCandidateGuidance,
        score: crate::PuctScore,
    ) -> GuidedBranchCandidate {
        let branch_label = candidates::guided_candidate_label(guidance);
        let explicit_seed_id = self.resolve_explicit_seed_id(guidance, &branch_label);
        if let Some(edge_guidance) = self.guidance_by_edge.get(&guidance.edge()) {
            let prior_abstract_visits = self
                .coverage
                .state_visits(&edge_guidance.abstract_state_key);
            let is_novel_semantic_transition = self.coverage.is_novel_transition(edge_guidance);
            let action_prior_micros =
                self.resolve_action_prior_micros(guidance, &branch_label, Some(edge_guidance));
            return GuidedBranchCandidate {
                configuration_id: ConfigurationId::from_hash(guidance.edge().as_hash()),
                branch_label,
                puct: score,
                guidance: Some(edge_guidance.clone()),
                prior_abstract_visits,
                is_novel_semantic_transition,
                action_prior_micros,
                explicit_seed_id,
            };
        }
        if let Some(branch_point_guidance) = self
            .guidance_by_branch_point
            .get(&guidance.position().branch_point())
        {
            let action_prior_micros = self.resolve_action_prior_micros(
                guidance,
                &branch_label,
                Some(&branch_point_guidance.guidance),
            );
            return GuidedBranchCandidate {
                configuration_id: ConfigurationId::from_hash(guidance.edge().as_hash()),
                branch_label,
                puct: score,
                guidance: Some(branch_point_guidance.guidance.clone()),
                prior_abstract_visits: branch_point_guidance.prior_abstract_visits,
                is_novel_semantic_transition: branch_point_guidance.is_novel_semantic_transition,
                action_prior_micros,
                explicit_seed_id,
            };
        }
        let action_prior_micros = self.resolve_action_prior_micros(guidance, &branch_label, None);
        GuidedBranchCandidate {
            configuration_id: ConfigurationId::from_hash(guidance.edge().as_hash()),
            branch_label,
            puct: score,
            guidance: None,
            prior_abstract_visits: 0,
            is_novel_semantic_transition: false,
            action_prior_micros,
            explicit_seed_id,
        }
    }
}

impl PurePlannerEngine for FormalGuidedPuctPlanner {
    type Error = CampaignCodecError;

    fn plan(&mut self, request: &PlannerRequest) -> Result<PlannerEngineOutput, Self::Error> {
        let is_canonical_descriptor = CanonicalPuctPlanner::supports_descriptor(request.engine())?;
        let is_guided_descriptor = Self::supports_descriptor(request.engine())?;
        if is_canonical_descriptor
            && self.guidance_by_edge.is_empty()
            && self.guidance_by_branch_point.is_empty()
            && self.action_prior_by_edge.is_empty()
            && self.scored_choices_by_branch_point.is_empty()
            && self.explicit_seed_by_edge.is_empty()
            && self.seed_choice_chains.is_empty()
            && self.adversarial_seeds.is_empty()
        {
            return CanonicalPuctPlanner.plan(request);
        }

        let expected_engine_id = request.engine().id()?;
        if (!is_canonical_descriptor && !is_guided_descriptor)
            || request.invocation().engine() != expected_engine_id
            || request.planner_state().engine() != expected_engine_id
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "canonical PUCT planner engine basis mismatch",
            });
        }

        let view = request.invocation().input_view();
        let policy_id = request.invocation().policy();
        let page = request.invocation().scan_page();
        let prior = CanonicalPuctPlanner::decode_state(request)?;
        let mut budget_blocked = prior.input_view == Some(view)
            && prior.policy == Some(policy_id)
            && prior.budget_blocked;
        let prior_best = if prior.input_view == Some(view) && prior.policy == Some(policy_id) {
            if prior.best.as_ref().is_some_and(|candidate| {
                page.after()
                    .is_none_or(|after| candidate.guidance.position() > after)
            }) {
                return Err(CampaignCodecError::InvalidValue {
                    reason: "canonical PUCT planner state exceeds the scan cursor",
                });
            }
            if let Some(candidate) = &prior.best {
                candidate
                    .guidance
                    .score_for_policy(request.policy(), view)?;
            }
            prior.best
        } else {
            None
        };

        let mut candidates_by_label: BTreeMap<String, PuctCarriedCandidate> = BTreeMap::new();
        let mut guided_candidates = Vec::new();
        if let Some(carried) = prior_best {
            let score = carried.guidance.score_for_policy(request.policy(), view)?;
            let guided = self.build_guided_candidate(&carried.guidance, score);
            candidates_by_label.insert(guided.branch_label.clone(), carried);
            guided_candidates.push(guided);
        }

        let inputs = request.input_bundle().candidate_inputs(request)?;
        let mut offered_on_page = 0_u64;
        for input in inputs.into_values() {
            if input
                .budget
                .as_ref()
                .is_some_and(|budget| !budget.request_can_issue())
            {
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
            let (Some(offer), Some(guidance)) = (input.offer, input.guidance) else {
                continue;
            };
            offered_on_page =
                offered_on_page
                    .checked_add(1)
                    .ok_or(CampaignCodecError::LimitExceeded {
                        limit: "canonical-puct-planner-eligible-count",
                    })?;
            let score = guidance.validate_for(&offer, request.policy(), view)?;
            let guided = self.build_guided_candidate(&guidance, score);
            candidates_by_label.insert(
                guided.branch_label.clone(),
                PuctCarriedCandidate { guidance },
            );
            guided_candidates.push(guided);
        }

        let fairness = request.policy().fairness();
        if breadth_first_fairness_active(fairness, view)
            && let Some(min_visits) = guided_candidates
                .iter()
                .filter_map(|candidate| {
                    candidates_by_label
                        .get(&candidate.branch_label)
                        .map(|carried| carried.guidance.statistics().edge_visits())
                })
                .min()
        {
            guided_candidates.retain(|candidate| {
                candidates_by_label
                    .get(&candidate.branch_label)
                    .is_some_and(|carried| {
                        carried.guidance.statistics().edge_visits() == min_visits
                    })
            });
        }
        if fairness.novelty_reserve() > 0
            && guided_candidates.iter().any(|candidate| {
                candidates_by_label
                    .get(&candidate.branch_label)
                    .is_some_and(|carried| {
                        candidate_in_novelty_reserve(fairness, &carried.guidance)
                    })
            })
        {
            guided_candidates.retain(|candidate| {
                candidates_by_label
                    .get(&candidate.branch_label)
                    .is_some_and(|carried| {
                        candidate_in_novelty_reserve(fairness, &carried.guidance)
                    })
            });
        }

        let report = self.ranker.rank(
            *request.input_view(),
            &guided_candidates,
            &self.adversarial_seeds,
        );
        let winning_branch = report.ranked.first();
        let best = winning_branch
            .and_then(|winner| candidates_by_label.get(&winner.branch_label))
            .cloned();

        let fuel = u64::try_from(page.positions().len())
            .ok()
            .and_then(|positions| positions.checked_add(1))
            .ok_or(CampaignCodecError::LimitExceeded {
                limit: "canonical-puct-planner-fuel",
            })?;
        if fuel > request.invocation().budget().fuel() {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "canonical-puct-planner-fuel",
            });
        }
        let invocation = request.invocation_id()?;
        let (next_best, proposal_count, disposition) = if page.complete() {
            match best {
                Some(candidate) => {
                    let proposal = candidate.to_proposal(request, invocation)?;
                    let selected = candidate.guidance.position();
                    (
                        Some(candidate),
                        1,
                        PlannerProposalDisposition::Issue {
                            selected,
                            branch_requests: Vec::new(),
                            proposals: vec![proposal],
                        },
                    )
                }
                None => (None, 0, PlannerProposalDisposition::NoWork),
            }
        } else {
            (
                best,
                0,
                PlannerProposalDisposition::ContinueScan {
                    cursor: crate::PlanningScanCursor::new(view, page.last()),
                },
            )
        };
        let next_state = CanonicalPuctPlanner::encode_state(
            expected_engine_id,
            &CanonicalPuctPlannerState {
                schema_version: PUCT_STATE_SCHEMA_VERSION,
                input_view: Some(view),
                policy: Some(policy_id),
                best: next_best.clone(),
                budget_blocked,
            },
        )?;
        let explanation =
            puct_explanation(offered_on_page, next_best.as_ref(), request.policy(), view)?;
        let mut terms = explanation.terms_micros().clone();
        terms.insert("budget-blocked".to_owned(), i64::from(budget_blocked));
        if let Some(winner) = winning_branch {
            terms.insert(
                "formal-guided-total-micros".to_owned(),
                winner.total_score_micros,
            );
            terms.insert(
                "formal-semantic-novelty-micros".to_owned(),
                guidance_i64(winner.semantic_novelty_bonus_micros)?,
            );
            terms.insert(
                "formal-margin-urgency-micros".to_owned(),
                guidance_i64(winner.margin_urgency_bonus_micros)?,
            );
            terms.insert(
                "formal-dedup-penalty-micros".to_owned(),
                guidance_i64(winner.dedup_penalty_micros)?,
            );
            terms.insert(
                "formal-action-prior-micros".to_owned(),
                guidance_i64(winner.action_prior_bonus_micros)?,
            );
            terms.insert(
                "formal-anchor-priority".to_owned(),
                i64::from(winner.anchor_score.to_anchor_priority()),
            );
        }
        let explanation = GuidanceEvidence::new(terms)?;
        Ok(PlannerEngineOutput::new(PlannerStepProposal::new(
            invocation,
            next_state,
            PlanningUsage {
                branch_requests: 0,
                proposals: proposal_count,
                input_objects: page.input_objects(),
                input_bytes: page.input_bytes(),
                fuel,
            },
            explanation,
            disposition,
        )?))
    }
}
