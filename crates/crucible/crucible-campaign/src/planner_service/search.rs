//! Closed deterministic planners for breadth-first, depth-first, and seeded-priority search.
//!
//! The coordinator supplies every Ready offer with an authenticated prospective
//! branch path. The pure engine ranks only those projections, carries the best
//! candidate across bounded scan pages, and issues after reaching EOF.

use std::cmp::Ordering;

use super::*;
use crate::{
    AdversarialSeed, BranchPointId, GuidanceEvidence, GuidedBranchCandidate, GuidedBranchRanker,
    GuidedRankingConfig, OracleGuidance, PlannerEngineId, PuctScore, SemanticCoverageTracker,
    SemanticDedupDecision,
};

const ENGINE_NAME: &str = "crucible-canonical-search-order";
const ENGINE_IMPLEMENTATION_VERSION: u32 = 1;
const ENGINE_PROTOCOL_VERSION: u32 = 1;
const STATE_FORMAT: &str = "canonical-search-order-planner";
const STATE_FORMAT_VERSION: u32 = 1;
const POLICY_ARTIFACT_ABI_VERSION: u32 = 1;
const POLICY_DEPENDENCY_LOCK_BYTES: &[u8] = b"crucible-canonical-search-order-planner.v1";
const FORMAL_GUIDED_SEARCH_ENGINE_NAME: &str = "crucible-formal-guided-search-order";
const FORMAL_GUIDED_SEARCH_DEPENDENCY_LOCK_BYTES: &[u8] =
    b"crucible-formal-guided-search-order-planner.v1";
const PRIORITY_SCORE_DOMAIN: &[u8] = b"crucible.search.strategy.priority.v1";
const FNV_OFFSET_BASIS: u64 = 0xcbf29ce484222325;
const FNV_PRIME: u64 = 0x100000001b3;

/// Authenticated graph-search ordering selected by the local campaign owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CanonicalSearchStrategy {
    /// Selects the shallowest prospective child first.
    BreadthFirst,
    /// Selects the deepest prospective child first.
    DepthFirst,
    /// Selects by the seeded depth-and-path score under an exact 32-byte seed.
    Priority {
        /// Exact strategy-local seed used by the priority score.
        seed: [u8; 32],
    },
}

impl CanonicalSearchStrategy {
    fn artifact_arguments(self) -> BTreeMap<String, String> {
        match self {
            Self::BreadthFirst => {
                BTreeMap::from([("strategy".to_owned(), "breadth-first".to_owned())])
            }
            Self::DepthFirst => BTreeMap::from([("strategy".to_owned(), "depth-first".to_owned())]),
            Self::Priority { seed } => BTreeMap::from([
                ("strategy".to_owned(), "priority".to_owned()),
                ("seed".to_owned(), encode_hex(seed)),
            ]),
        }
    }

    fn compare_order(
        self,
        left: &CarriedSearchCandidate,
        right: &CarriedSearchCandidate,
    ) -> Ordering {
        match self {
            Self::BreadthFirst => left.depth.cmp(&right.depth),
            Self::DepthFirst => right.depth.cmp(&left.depth),
            Self::Priority { seed } => priority_score(seed, left.depth, left.path)
                .cmp(&priority_score(seed, right.depth, right.path)),
        }
    }

    fn compare(self, left: &CarriedSearchCandidate, right: &CarriedSearchCandidate) -> Ordering {
        self.compare_order(left, right)
            .then_with(|| left.path.cmp(&right.path))
    }
}

/// Complete deterministic repository basis for one canonical search strategy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalSearchPlannerBasis {
    engine: PlannerEngine,
    artifact: PolicyArtifact,
    initial_state: PlannerState,
}

impl CanonicalSearchPlannerBasis {
    /// Returns the exact built-in engine descriptor.
    #[must_use]
    pub const fn engine(&self) -> &PlannerEngine {
        &self.engine
    }

    /// Returns the strategy-bound policy artifact.
    #[must_use]
    pub const fn artifact(&self) -> &PolicyArtifact {
        &self.artifact
    }

    /// Returns the empty portable planner state.
    #[must_use]
    pub const fn initial_state(&self) -> &PlannerState {
        &self.initial_state
    }
}

/// Pure planner for one fixed authenticated graph-search ordering.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CanonicalSearchPlanner {
    strategy: CanonicalSearchStrategy,
}

impl CanonicalSearchPlanner {
    /// Builds the pure planner for one fixed strategy.
    #[must_use]
    pub const fn new(strategy: CanonicalSearchStrategy) -> Self {
        Self { strategy }
    }

    /// Builds the closed engine descriptor.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] if the fixed descriptor is invalid.
    pub fn descriptor() -> Result<PlannerEngine, CampaignCodecError> {
        PlannerEngine::new(
            ENGINE_NAME,
            ENGINE_IMPLEMENTATION_VERSION,
            ENGINE_PROTOCOL_VERSION,
            BTreeSet::from([
                CANONICAL_FRONTIER_OFFERS_CAPABILITY.to_owned(),
                CANONICAL_FRONTIER_BUDGET_CAPABILITY.to_owned(),
                CANONICAL_FRONTIER_REQUEST_BUDGET_CAPABILITY.to_owned(),
                CANONICAL_FRONTIER_SEARCH_ORDER_CAPABILITY.to_owned(),
            ]),
        )
    }

    /// Returns whether this implementation can replay the exact descriptor.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] if the closed descriptor cannot be built.
    pub fn supports_descriptor(engine: &PlannerEngine) -> Result<bool, CampaignCodecError> {
        Ok(engine == &Self::descriptor()?)
    }

    pub(crate) fn from_request(
        request: &PlannerRequest,
    ) -> Result<Option<Self>, CampaignCodecError> {
        if !Self::supports_descriptor(request.engine())? {
            return Ok(None);
        }

        let arguments = request.policy_artifact().arguments();
        let strategy = match arguments.get("strategy").map(String::as_str) {
            Some("breadth-first") if arguments.len() == 1 => CanonicalSearchStrategy::BreadthFirst,
            Some("depth-first") if arguments.len() == 1 => CanonicalSearchStrategy::DepthFirst,
            Some("priority") if arguments.len() == 2 => {
                let seed = arguments
                    .get("seed")
                    .ok_or(CampaignCodecError::InvalidValue {
                        reason: "canonical search priority artifact omits its seed",
                    })?;
                CanonicalSearchStrategy::Priority {
                    seed: decode_hex_seed(seed)?,
                }
            }
            _ => {
                return Err(CampaignCodecError::InvalidValue {
                    reason: "canonical search planner artifact arguments are invalid",
                });
            }
        };
        Ok(Some(Self::new(strategy)))
    }

    pub(crate) fn initial_state_for_engine(
        engine: &PlannerEngine,
    ) -> Result<PlannerState, CampaignCodecError> {
        Self::encode_state(
            engine.id()?,
            &CanonicalSearchPlannerState {
                input_view: None,
                best: None,
                budget_blocked: false,
            },
        )
    }

    /// Builds the exact strategy-bound repository basis.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] if a closed descriptor is invalid.
    pub fn basis(
        strategy: CanonicalSearchStrategy,
    ) -> Result<CanonicalSearchPlannerBasis, CampaignCodecError> {
        let engine = Self::descriptor()?;
        let engine_id = engine.id()?;
        let artifact = PolicyArtifact::new(
            engine_id,
            POLICY_ARTIFACT_ABI_VERSION,
            Self::dependency_lock_id(),
            BTreeSet::new(),
            strategy.artifact_arguments(),
        )?;
        let initial_state = Self::initial_state_for_engine(&engine)?;
        Ok(CanonicalSearchPlannerBasis {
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
        state: &CanonicalSearchPlannerState,
    ) -> Result<PlannerState, CampaignCodecError> {
        PlannerState::new(
            engine,
            STATE_FORMAT,
            STATE_FORMAT_VERSION,
            codec::encode(state),
        )
    }

    fn decode_state(
        request: &PlannerRequest,
    ) -> Result<CanonicalSearchPlannerState, CampaignCodecError> {
        let state = request.planner_state();
        if state.state_format() != STATE_FORMAT
            || state.state_format_version() != STATE_FORMAT_VERSION
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "canonical search planner state format mismatch",
            });
        }
        codec::decode(state.bytes())
    }
}

impl PurePlannerEngine for CanonicalSearchPlanner {
    type Error = CampaignCodecError;

    fn plan(&mut self, request: &PlannerRequest) -> Result<PlannerEngineOutput, Self::Error> {
        let expected_basis = Self::basis(self.strategy)?;
        let expected_engine = expected_basis.engine().id()?;
        if request.engine() != expected_basis.engine()
            || request.policy_artifact() != expected_basis.artifact()
            || request.invocation().engine() != expected_engine
            || request.planner_state().engine() != expected_engine
            || !matches!(
                request.policy().explorer(),
                crate::ExplorerPolicy::Exhaustive { .. }
            )
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "canonical search planner engine or strategy basis mismatch",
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
                    reason: "canonical search planner state exceeds the scan cursor",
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
            let (Some(offer), Some(search)) = (input.offer, input.search) else {
                continue;
            };
            offered_on_page =
                offered_on_page
                    .checked_add(1)
                    .ok_or(CampaignCodecError::LimitExceeded {
                        limit: "canonical-search-planner-eligible-count",
                    })?;
            let candidate = CarriedSearchCandidate::from_offer(position, &offer, &search);
            if best
                .as_ref()
                .is_none_or(|current| self.strategy.compare(&candidate, current).is_lt())
            {
                best = Some(candidate);
            }
        }

        let fuel = u64::try_from(page.positions().len())
            .ok()
            .and_then(|positions| positions.checked_add(1))
            .ok_or(CampaignCodecError::LimitExceeded {
                limit: "canonical-search-planner-fuel",
            })?;
        if fuel > request.invocation().budget().fuel() {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "canonical-search-planner-fuel",
            });
        }

        let invocation = request.invocation_id()?;
        let (next_best, proposal_count, disposition) = if page.complete() {
            match best {
                Some(candidate) => {
                    let proposal = candidate.to_proposal(request, invocation)?;
                    let selected = candidate.position;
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
            expected_engine,
            &CanonicalSearchPlannerState {
                input_view: Some(view),
                best: next_best.clone(),
                budget_blocked,
            },
        )?;
        let explanation = GuidanceEvidence::new(BTreeMap::from([
            (
                "offered-on-page".to_owned(),
                i64::try_from(offered_on_page).map_err(|_| CampaignCodecError::LimitExceeded {
                    limit: "canonical-search-planner-evidence",
                })?,
            ),
            ("selected".to_owned(), i64::from(next_best.is_some())),
            ("budget-blocked".to_owned(), i64::from(budget_blocked)),
        ]))?;
        let usage = PlanningUsage {
            branch_requests: 0,
            proposals: proposal_count,
            input_objects: page.input_objects(),
            input_bytes: page.input_bytes(),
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
struct CanonicalSearchPlannerState {
    input_view: Option<crate::CampaignViewId>,
    best: Option<CarriedSearchCandidate>,
    budget_blocked: bool,
}

impl Canonical for CanonicalSearchPlannerState {
    fn encode(&self, encoder: &mut Encoder) {
        1_u32.encode(encoder);
        self.input_view.encode(encoder);
        self.best.encode(encoder);
        self.budget_blocked.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        if u32::decode(decoder)? != 1 {
            return Err(CampaignCodecError::InvalidValue {
                reason: "unsupported canonical search planner state version",
            });
        }
        Ok(Self {
            input_view: Option::decode(decoder)?,
            best: Option::decode(decoder)?,
            budget_blocked: bool::decode(decoder)?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CarriedSearchCandidate {
    position: PlanningScanPosition,
    domain: crate::ChoiceDomainId,
    value: crate::ChoiceValue,
    ordinal: u64,
    statistical_evidence: Option<crate::StatisticalProposalEvidence>,
    path: crate::BranchPathId,
    depth: u64,
}

impl CarriedSearchCandidate {
    fn from_offer(
        position: PlanningScanPosition,
        offer: &Proposal,
        search: &PlannerSearchCandidate,
    ) -> Self {
        Self {
            position,
            domain: offer.domain(),
            value: offer.value().clone(),
            ordinal: offer.ordinal(),
            statistical_evidence: offer.statistical_evidence(),
            path: search.path(),
            depth: search.depth(),
        }
    }

    fn to_proposal(
        &self,
        request: &PlannerRequest,
        invocation: crate::PlannerInvocationId,
    ) -> Result<Proposal, CampaignCodecError> {
        match self.statistical_evidence {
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
        }
    }
}

impl Canonical for CarriedSearchCandidate {
    fn encode(&self, encoder: &mut Encoder) {
        self.position.encode(encoder);
        self.domain.encode(encoder);
        self.value.encode(encoder);
        self.ordinal.encode(encoder);
        self.statistical_evidence.encode(encoder);
        self.path.encode(encoder);
        self.depth.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        let value = Self {
            position: PlanningScanPosition::decode(decoder)?,
            domain: crate::ChoiceDomainId::decode(decoder)?,
            value: crate::ChoiceValue::decode(decoder)?,
            ordinal: u64::decode(decoder)?,
            statistical_evidence: Option::decode(decoder)?,
            path: crate::BranchPathId::decode(decoder)?,
            depth: u64::decode(decoder)?,
        };
        if value.ordinal == 0 || value.depth == 0 {
            return Err(CampaignCodecError::InvalidValue {
                reason: "canonical search planner candidate has zero ordinal or depth",
            });
        }
        Ok(value)
    }
}

fn priority_score(seed: [u8; 32], depth: u64, path: crate::BranchPathId) -> u64 {
    let hash = fold_fnv_bytes(FNV_OFFSET_BASIS, PRIORITY_SCORE_DOMAIN);
    let hash = fold_fnv_bytes(hash, &seed);
    let hash = fold_fnv_bytes(hash, &depth.to_le_bytes());
    fold_fnv_bytes(hash, &path.content_id().digest())
}

fn fold_fnv_bytes(mut hash: u64, bytes: &[u8]) -> u64 {
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

fn encode_hex(bytes: [u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(64);
    for byte in bytes {
        encoded.push(char::from(HEX[(byte >> 4) as usize]));
        encoded.push(char::from(HEX[(byte & 0x0f) as usize]));
    }
    encoded
}

fn decode_hex_seed(encoded: &str) -> Result<[u8; 32], CampaignCodecError> {
    if encoded.len() != 64 || !encoded.is_ascii() {
        return Err(CampaignCodecError::InvalidValue {
            reason: "canonical search priority seed is not 32-byte hexadecimal",
        });
    }
    let mut seed = [0_u8; 32];
    for (index, pair) in encoded.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let high = decode_hex_nibble(pair[0])?;
        let low = decode_hex_nibble(pair[1])?;
        seed[index] = (high << 4) | low;
    }
    Ok(seed)
}

fn decode_hex_nibble(byte: u8) -> Result<u8, CampaignCodecError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(CampaignCodecError::InvalidValue {
            reason: "canonical search priority seed contains non-lowercase hexadecimal",
        }),
    }
}

/// Complete deterministic repository basis for [`FormalGuidedSearchPlanner`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormalGuidedSearchPlannerBasis {
    engine: PlannerEngine,
    artifact: PolicyArtifact,
    initial_state: PlannerState,
}

impl FormalGuidedSearchPlannerBasis {
    /// Returns the formal-guided search engine descriptor.
    #[must_use]
    pub const fn engine(&self) -> &PlannerEngine {
        &self.engine
    }

    /// Returns the strategy-bound policy artifact.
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

/// Frontier ordering discipline for [`FormalGuidedSearchPlanner`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum FormalGuidedSearchOrder {
    /// Preserves the base [`CanonicalSearchStrategy`] order first (depth for
    /// BFS/DFS, seeded score for Priority) and uses formal guidance to rank
    /// ties within that order.
    #[default]
    StrategyPrimary,
    /// Guidance-primary `"best-first"` ordering: ranks candidates by descending
    /// [`crate::RankedGuidedBranch::total_score_micros`] (including
    /// `action_prior_micros`, invariant-margin urgency, semantic novelty,
    /// adversarial seed bonus, and soft-dedup penalty) before falling back to
    /// `anchor_score`, strategy order, and canonical path tie-breaking.
    BestFirst,
}

impl FormalGuidedSearchOrder {
    /// Returns the canonical wire label for this search order.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StrategyPrimary => "strategy-primary",
            Self::BestFirst => "best-first",
        }
    }

    /// Parses a search-order wire label (`"strategy-primary"` or `"best-first"`).
    #[must_use]
    pub fn parse_name(name: &str) -> Option<Self> {
        match name {
            "strategy-primary" | "strategy_primary" => Some(Self::StrategyPrimary),
            "best-first" | "best_first" => Some(Self::BestFirst),
            _ => None,
        }
    }
}

/// Deterministic BFS/DFS/priority graph-search planner augmented with
/// formal-oracle margin urgency, fork interest, semantic novelty,
/// action-conditioned choice priors, compiled adversarial seed matchers, and
/// soft/hard abstract-state deduplication.
///
/// Under [`FormalGuidedSearchOrder::StrategyPrimary`] (the default), candidates
/// are ordered first by the configured [`CanonicalSearchStrategy`] order (depth
/// for BFS/DFS, seeded depth-and-path score for Priority), then by descending
/// [`GuidedBranchRanker`] priority (`total_score_micros`, `anchor_score`), and
/// finally by canonical [`crate::BranchPathId`]. Under
/// [`FormalGuidedSearchOrder::BestFirst`], candidates are ordered first by
/// descending `total_score_micros` and `anchor_score`, then strategy order and
/// canonical path. Under [`crate::AbstractDedupMode::Hard`], pruned candidates
/// are skipped from frontier selection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormalGuidedSearchPlanner {
    strategy: CanonicalSearchStrategy,
    order: FormalGuidedSearchOrder,
    ranker: GuidedBranchRanker,
    coverage: SemanticCoverageTracker,
    guidance_by_branch_point: BTreeMap<BranchPointId, BranchPointGuidance>,
    scored_choices_by_branch_point: BTreeMap<BranchPointId, Vec<crate::SuggestedChoice>>,
    seed_choice_chains: Vec<crate::SeedChoiceChain>,
    adversarial_seeds: Vec<AdversarialSeed>,
}

impl FormalGuidedSearchPlanner {
    /// Builds a formal-guided graph-search planner for `strategy` and `config`.
    #[must_use]
    pub fn new(strategy: CanonicalSearchStrategy, config: GuidedRankingConfig) -> Self {
        Self {
            strategy,
            order: FormalGuidedSearchOrder::StrategyPrimary,
            ranker: GuidedBranchRanker::new(config),
            coverage: SemanticCoverageTracker::new(),
            guidance_by_branch_point: BTreeMap::new(),
            scored_choices_by_branch_point: BTreeMap::new(),
            seed_choice_chains: Vec::new(),
            adversarial_seeds: Vec::new(),
        }
    }

    /// Selects the frontier ordering discipline (`StrategyPrimary` or `BestFirst`).
    #[must_use]
    pub const fn with_search_order(mut self, order: FormalGuidedSearchOrder) -> Self {
        self.order = order;
        self
    }

    /// Switches this planner into guidance-primary `"best-first"` ordering.
    #[must_use]
    pub const fn with_best_first(self) -> Self {
        self.with_search_order(FormalGuidedSearchOrder::BestFirst)
    }

    /// Returns the active [`FormalGuidedSearchOrder`].
    #[must_use]
    pub const fn search_order(&self) -> FormalGuidedSearchOrder {
        self.order
    }

    /// Attaches oracle-exported adversarial seeds to this planner.
    #[must_use]
    pub fn with_adversarial_seeds(mut self, seeds: Vec<AdversarialSeed>) -> Self {
        self.adversarial_seeds = seeds;
        self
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

    /// Builds the formal-guided search engine descriptor.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] if the fixed descriptor is invalid.
    pub fn descriptor() -> Result<PlannerEngine, CampaignCodecError> {
        PlannerEngine::new(
            FORMAL_GUIDED_SEARCH_ENGINE_NAME,
            ENGINE_IMPLEMENTATION_VERSION,
            ENGINE_PROTOCOL_VERSION,
            BTreeSet::from([
                CANONICAL_FRONTIER_OFFERS_CAPABILITY.to_owned(),
                CANONICAL_FRONTIER_BUDGET_CAPABILITY.to_owned(),
                CANONICAL_FRONTIER_REQUEST_BUDGET_CAPABILITY.to_owned(),
                CANONICAL_FRONTIER_SEARCH_ORDER_CAPABILITY.to_owned(),
            ]),
        )
    }

    /// Returns whether `engine` matches the formal-guided search descriptor.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] if the fixed descriptor cannot be built.
    pub fn supports_descriptor(engine: &PlannerEngine) -> Result<bool, CampaignCodecError> {
        Ok(engine == &Self::descriptor()?)
    }

    /// Builds the exact strategy-bound repository basis for this planner.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] if the descriptor, artifact, or initial
    /// state violates its canonical contract.
    pub fn basis(
        strategy: CanonicalSearchStrategy,
    ) -> Result<FormalGuidedSearchPlannerBasis, CampaignCodecError> {
        let engine = Self::descriptor()?;
        let engine_id = engine.id()?;
        let artifact = PolicyArtifact::new(
            engine_id,
            POLICY_ARTIFACT_ABI_VERSION,
            Self::dependency_lock_id(),
            BTreeSet::new(),
            strategy.artifact_arguments(),
        )?;
        let initial_state = CanonicalSearchPlanner::initial_state_for_engine(&engine)?;
        Ok(FormalGuidedSearchPlannerBasis {
            engine,
            artifact,
            initial_state,
        })
    }

    pub(crate) fn dependency_lock_id() -> ContentId {
        ContentId::for_bytes(
            crucible_store::content_store::ObjectKind::Trace,
            1,
            FORMAL_GUIDED_SEARCH_DEPENDENCY_LOCK_BYTES,
        )
    }

    pub(crate) const fn dependency_lock_bytes() -> &'static [u8] {
        FORMAL_GUIDED_SEARCH_DEPENDENCY_LOCK_BYTES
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

    /// Associates parent-observation [`BranchPointGuidance`] with `branch_point`.
    pub fn register_branch_point_guidance(
        &mut self,
        branch_point: BranchPointId,
        guidance: BranchPointGuidance,
    ) {
        self.guidance_by_branch_point.insert(branch_point, guidance);
    }

    /// Returns the grow-only [`SemanticCoverageTracker`].
    #[must_use]
    pub const fn coverage(&self) -> &SemanticCoverageTracker {
        &self.coverage
    }

    fn build_guided_candidate(&self, candidate: &CarriedSearchCandidate) -> GuidedBranchCandidate {
        let label = format!(
            "{}:{}:{}",
            candidate.position.branch_point().as_hash().to_hex(),
            candidate.position.source().content_id().encode(),
            candidate.ordinal,
        );
        let config_id = ConfigurationId::from_hash(CampaignHash::from_bytes(
            candidate.path.content_id().digest(),
        ));
        let explicit_seed_id = crate::SeedChoiceChain::match_first_seed_id(
            &self.seed_choice_chains,
            Some(candidate.depth),
            &candidate.value,
            &label,
        );
        let scored_prior = self
            .scored_choices_by_branch_point
            .get(&candidate.position.branch_point())
            .map_or(0, |scores| {
                crate::match_suggested_choice_prior(scores, &candidate.value, &label)
            });
        if let Some(branch_point_guidance) = self
            .guidance_by_branch_point
            .get(&candidate.position.branch_point())
        {
            let suggested_prior = crate::match_suggested_choice_prior(
                &branch_point_guidance.guidance.suggested_choices,
                &candidate.value,
                &label,
            );
            return GuidedBranchCandidate {
                configuration_id: config_id,
                branch_label: label,
                puct: PuctScore::zero(),
                guidance: Some(branch_point_guidance.guidance.clone()),
                prior_abstract_visits: branch_point_guidance.prior_abstract_visits,
                is_novel_semantic_transition: branch_point_guidance.is_novel_semantic_transition,
                action_prior_micros: scored_prior.max(suggested_prior),
                explicit_seed_id,
            };
        }
        GuidedBranchCandidate {
            configuration_id: config_id,
            branch_label: label,
            puct: PuctScore::zero(),
            guidance: None,
            prior_abstract_visits: 0,
            is_novel_semantic_transition: false,
            action_prior_micros: scored_prior,
            explicit_seed_id,
        }
    }
}

impl PurePlannerEngine for FormalGuidedSearchPlanner {
    type Error = CampaignCodecError;

    fn plan(&mut self, request: &PlannerRequest) -> Result<PlannerEngineOutput, Self::Error> {
        let expected_basis = Self::basis(self.strategy)?;
        let expected_engine = expected_basis.engine().id()?;
        if request.engine() != expected_basis.engine()
            || request.policy_artifact() != expected_basis.artifact()
            || request.invocation().engine() != expected_engine
            || request.planner_state().engine() != expected_engine
            || !matches!(
                request.policy().explorer(),
                crate::ExplorerPolicy::Exhaustive { .. }
            )
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "formal-guided search planner engine or strategy basis mismatch",
            });
        }

        let view = request.invocation().input_view();
        let page = request.invocation().scan_page();
        let prior = CanonicalSearchPlanner::decode_state(request)?;
        let mut budget_blocked = prior.input_view == Some(view) && prior.budget_blocked;
        let prior_best = if prior.input_view == Some(view) {
            if prior.best.as_ref().is_some_and(|candidate| {
                page.after().is_none_or(|after| candidate.position > after)
            }) {
                return Err(CampaignCodecError::InvalidValue {
                    reason: "formal-guided search planner state exceeds the scan cursor",
                });
            }
            prior.best
        } else {
            None
        };

        let mut candidates_by_label: BTreeMap<String, CarriedSearchCandidate> = BTreeMap::new();
        let mut guided_candidates = Vec::new();
        if let Some(carried) = prior_best {
            let guided = self.build_guided_candidate(&carried);
            candidates_by_label.insert(guided.branch_label.clone(), carried);
            guided_candidates.push(guided);
        }

        let inputs = request.input_bundle().candidate_inputs(request)?;
        let mut offered_on_page = 0_u64;
        for (position, input) in inputs {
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
            let (Some(offer), Some(search)) = (input.offer, input.search) else {
                continue;
            };
            offered_on_page =
                offered_on_page
                    .checked_add(1)
                    .ok_or(CampaignCodecError::LimitExceeded {
                        limit: "formal-guided-search-planner-eligible-count",
                    })?;
            let candidate = CarriedSearchCandidate::from_offer(position, &offer, &search);
            let guided = self.build_guided_candidate(&candidate);
            candidates_by_label.insert(guided.branch_label.clone(), candidate);
            guided_candidates.push(guided);
        }

        let report = self.ranker.rank(
            *request.input_view(),
            &guided_candidates,
            &self.adversarial_seeds,
        );
        let mut best_pair: Option<(&crate::RankedGuidedBranch, &CarriedSearchCandidate)> = None;
        for ranked in &report.ranked {
            let Some(carried) = candidates_by_label.get(&ranked.branch_label) else {
                continue;
            };
            let better = match best_pair {
                None => true,
                Some((cur_ranked, cur_carried)) => match self.order {
                    FormalGuidedSearchOrder::StrategyPrimary => self
                        .strategy
                        .compare_order(carried, cur_carried)
                        .then_with(|| {
                            cur_ranked
                                .total_score_micros
                                .cmp(&ranked.total_score_micros)
                        })
                        .then_with(|| cur_ranked.anchor_score.cmp(&ranked.anchor_score))
                        .then_with(|| carried.path.cmp(&cur_carried.path))
                        .is_lt(),
                    FormalGuidedSearchOrder::BestFirst => cur_ranked
                        .total_score_micros
                        .cmp(&ranked.total_score_micros)
                        .then_with(|| cur_ranked.anchor_score.cmp(&ranked.anchor_score))
                        .then_with(|| self.strategy.compare_order(carried, cur_carried))
                        .then_with(|| carried.path.cmp(&cur_carried.path))
                        .is_lt(),
                },
            };
            if better {
                best_pair = Some((ranked, carried));
            }
        }

        let winning_branch = best_pair.map(|(ranked, _)| ranked);
        let best = best_pair.map(|(_, carried)| carried.clone());

        let fuel = u64::try_from(page.positions().len())
            .ok()
            .and_then(|positions| positions.checked_add(1))
            .ok_or(CampaignCodecError::LimitExceeded {
                limit: "formal-guided-search-planner-fuel",
            })?;
        if fuel > request.invocation().budget().fuel() {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "formal-guided-search-planner-fuel",
            });
        }

        let invocation = request.invocation_id()?;
        let (next_best, proposal_count, disposition) = if page.complete() {
            match best {
                Some(candidate) => {
                    let proposal = candidate.to_proposal(request, invocation)?;
                    let selected = candidate.position;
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
        let next_state = CanonicalSearchPlanner::encode_state(
            expected_engine,
            &CanonicalSearchPlannerState {
                input_view: Some(view),
                best: next_best.clone(),
                budget_blocked,
            },
        )?;
        let mut terms = BTreeMap::from([
            (
                "offered-on-page".to_owned(),
                i64::try_from(offered_on_page).map_err(|_| CampaignCodecError::LimitExceeded {
                    limit: "formal-guided-search-planner-evidence",
                })?,
            ),
            ("selected".to_owned(), i64::from(next_best.is_some())),
            ("budget-blocked".to_owned(), i64::from(budget_blocked)),
        ]);
        if let Some(winner) = winning_branch {
            terms.insert(
                "formal-guided-total-micros".to_owned(),
                winner.total_score_micros,
            );
            terms.insert(
                "formal-margin-urgency-micros".to_owned(),
                i64::try_from(winner.margin_urgency_bonus_micros).map_err(|_| {
                    CampaignCodecError::LimitExceeded {
                        limit: "formal-guided-search-planner-evidence",
                    }
                })?,
            );
            terms.insert(
                "formal-dedup-penalty-micros".to_owned(),
                i64::try_from(winner.dedup_penalty_micros).map_err(|_| {
                    CampaignCodecError::LimitExceeded {
                        limit: "formal-guided-search-planner-evidence",
                    }
                })?,
            );
            terms.insert(
                "formal-action-prior-micros".to_owned(),
                i64::try_from(winner.action_prior_bonus_micros).map_err(|_| {
                    CampaignCodecError::LimitExceeded {
                        limit: "formal-guided-search-planner-evidence",
                    }
                })?,
            );
            terms.insert(
                "formal-anchor-priority".to_owned(),
                i64::from(winner.anchor_score.to_anchor_priority()),
            );
        }
        let explanation = GuidanceEvidence::new(terms)?;
        let usage = PlanningUsage {
            branch_requests: 0,
            proposals: proposal_count,
            input_objects: page.input_objects(),
            input_bytes: page.input_bytes(),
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

#[cfg(test)]
mod tests {
    // crucible-lint: allow panic-shortcut -- exact fixture failures localize canonical search regressions.
    #![allow(clippy::expect_used)]

    use super::*;
    use crate::{
        BooleanDomain, BranchBudget, BranchRequestCause, CampaignMode, CampaignSeed,
        CandidateSource, ChoiceDomain, FairnessPolicy, RetentionPolicy, StopCondition,
    };

    fn candidate(label: &'static [u8], depth: u64) -> CarriedSearchCandidate {
        CarriedSearchCandidate {
            position: PlanningScanPosition::new(
                crate::BranchPointId::from_hash(CampaignHash::derive(
                    "test.canonical-search.branch-point",
                    label,
                )),
                crate::BranchRequestId::from_content_id(ContentId::for_bytes(
                    crucible_store::content_store::ObjectKind::CampaignFact,
                    10,
                    label,
                ))
                .expect("request id"),
            ),
            domain: crate::ChoiceDomainId::from_content_id(ContentId::for_bytes(
                crucible_store::content_store::ObjectKind::CampaignFact,
                2,
                label,
            ))
            .expect("domain id"),
            value: crate::ChoiceValue::Boolean(false),
            ordinal: 1,
            statistical_evidence: None,
            path: crate::BranchPathId::from_content_id(ContentId::for_bytes(
                crucible_store::content_store::ObjectKind::CampaignFact,
                2,
                label,
            ))
            .expect("path id"),
            depth,
        }
    }

    #[test]
    fn graph_search_strategies_use_depth_and_authenticated_path_ties() {
        let shallow = candidate(b"shallow", 1);
        let deep = candidate(b"deep", 3);

        assert!(
            CanonicalSearchStrategy::BreadthFirst
                .compare(&shallow, &deep)
                .is_lt()
        );
        assert!(
            CanonicalSearchStrategy::DepthFirst
                .compare(&deep, &shallow)
                .is_lt()
        );

        let same_depth_left = candidate(b"same-depth-left", 2);
        let same_depth_right = candidate(b"same-depth-right", 2);
        assert_eq!(
            CanonicalSearchStrategy::BreadthFirst.compare(&same_depth_left, &same_depth_right),
            same_depth_left.path.cmp(&same_depth_right.path)
        );
    }

    #[test]
    fn seeded_priority_score_depends_on_seed_depth_and_path() {
        let seed_a = [0_u8; 32];
        let left = candidate(b"sibling-left", 2);
        let right = candidate(b"sibling-right", 2);
        let deeper_left = candidate(b"sibling-left", 3);

        // Deterministic score for identical inputs.
        assert_eq!(
            priority_score(seed_a, left.depth, left.path),
            priority_score(seed_a, left.depth, left.path)
        );
        // Same depth with distinct sibling paths must not collide on depth alone.
        assert_ne!(
            priority_score(seed_a, left.depth, left.path),
            priority_score(seed_a, right.depth, right.path),
        );
        // Same path at different depths produces distinct scores.
        assert_ne!(
            priority_score(seed_a, left.depth, left.path),
            priority_score(seed_a, deeper_left.depth, deeper_left.path),
        );

        // Different seeds must be able to reverse the ordering of same-depth siblings.
        let mut saw_left_first = false;
        let mut saw_right_first = false;
        for byte in 0_u8..=255 {
            let strategy = CanonicalSearchStrategy::Priority { seed: [byte; 32] };
            match strategy.compare(&left, &right) {
                Ordering::Less => saw_left_first = true,
                Ordering::Greater => saw_right_first = true,
                Ordering::Equal => {}
            }
            if saw_left_first && saw_right_first {
                break;
            }
        }
        assert!(
            saw_left_first && saw_right_first,
            "priority strategy must randomize same-depth sibling order by seed"
        );
    }

    #[test]
    fn priority_planner_randomizes_same_depth_siblings_across_seeds() {
        let mut selected_first = false;
        let mut selected_second = false;
        for byte in 0_u8..=255 {
            let selection = selected_across_pages_at_depths(
                CanonicalSearchStrategy::Priority { seed: [byte; 32] },
                2,
                2,
            );
            if selection.selected == selection.first {
                selected_first = true;
            } else if selection.selected == selection.second {
                selected_second = true;
            }
            if selected_first && selected_second {
                break;
            }
        }
        assert!(
            selected_first && selected_second,
            "paged priority planner must select different same-depth siblings across seeds"
        );
    }

    #[test]
    fn graph_search_strategies_carry_their_winner_across_restart_pages() {
        let breadth = selected_across_pages(CanonicalSearchStrategy::BreadthFirst);
        assert_eq!(breadth.selected, breadth.first);

        let depth = selected_across_pages(CanonicalSearchStrategy::DepthFirst);
        assert_eq!(depth.selected, depth.second);

        let seed = [0; 32];
        let priority = selected_across_pages(CanonicalSearchStrategy::Priority { seed });
        let expected = if priority_score(seed, 1, priority.first_path)
            <= priority_score(seed, 3, priority.second_path)
        {
            priority.first
        } else {
            priority.second
        };
        assert_eq!(priority.selected, expected);
    }

    struct SearchSelection {
        first: PlanningScanPosition,
        second: PlanningScanPosition,
        first_path: crate::BranchPathId,
        second_path: crate::BranchPathId,
        selected: PlanningScanPosition,
    }

    fn selected_across_pages(strategy: CanonicalSearchStrategy) -> SearchSelection {
        selected_across_pages_at_depths(strategy, 1, 3)
    }

    fn selected_across_pages_at_depths(
        strategy: CanonicalSearchStrategy,
        first_depth: u64,
        second_depth: u64,
    ) -> SearchSelection {
        let basis = CanonicalSearchPlanner::basis(strategy).expect("search basis");
        let policy = search_policy();
        let view = search_view();
        let domain = ChoiceDomain::Boolean(BooleanDomain::new(1).expect("boolean domain"));
        let domain_id = domain.id().expect("domain id");
        let mut branches = [
            search_branch_request(b"first", domain_id),
            search_branch_request(b"second", domain_id),
        ];
        branches.sort_by_key(|branch| {
            PlanningScanPosition::new(
                branch.branch_point(),
                branch.id().expect("branch request id"),
            )
        });
        let first_position = PlanningScanPosition::new(
            branches[0].branch_point(),
            branches[0].id().expect("first request id"),
        );
        let second_position = PlanningScanPosition::new(
            branches[1].branch_point(),
            branches[1].id().expect("second request id"),
        );

        let (first_request, first_path) = search_page_request(
            basis.engine(),
            basis.artifact(),
            basis.initial_state(),
            &policy,
            view,
            None,
            false,
            &branches[0],
            &domain,
            first_depth,
        );
        let mut planner = CanonicalSearchPlanner::new(strategy);
        let first_output = planner
            .plan(&first_request)
            .expect("plan first search page");
        let PlannerProposalDisposition::ContinueScan { cursor } =
            first_output.proposal().disposition()
        else {
            panic!("first search page must continue")
        };
        assert_eq!(cursor.after(), Some(first_position));

        // Canonical state bytes are the only state carried into a restarted engine.
        let restarted_state =
            codec::decode::<PlannerState>(&codec::encode(first_output.proposal().next_state()))
                .expect("reopen search planner state");
        let (final_request, second_path) = search_page_request(
            basis.engine(),
            basis.artifact(),
            &restarted_state,
            &policy,
            view,
            cursor.after(),
            true,
            &branches[1],
            &domain,
            second_depth,
        );
        let final_output = CanonicalSearchPlanner::new(strategy)
            .plan(&final_request)
            .expect("plan final search page after restart");
        let PlannerProposalDisposition::Issue { selected, .. } =
            final_output.proposal().disposition()
        else {
            panic!("final search page must issue")
        };
        SearchSelection {
            first: first_position,
            second: second_position,
            first_path,
            second_path,
            selected: *selected,
        }
    }

    // crucible-lint: allow rust-allow -- the fixture keeps canonical request components explicit at each paged-search boundary.
    #[allow(clippy::too_many_arguments)]
    fn search_page_request(
        engine: &PlannerEngine,
        artifact: &PolicyArtifact,
        state: &PlannerState,
        policy: &CampaignPolicy,
        view: CampaignPlanningView,
        after: Option<PlanningScanPosition>,
        complete: bool,
        branch: &BranchRequest,
        domain: &ChoiceDomain,
        depth: u64,
    ) -> (PlannerRequest, crate::BranchPathId) {
        let position = PlanningScanPosition::new(
            branch.branch_point(),
            branch.id().expect("branch request id"),
        );
        let input_bytes = u64::try_from(branch.canonical_bytes().len()).expect("request bytes");
        let page = crate::PlanningScanPage::new(after, 1, vec![position], complete, input_bytes)
            .expect("search scan page");
        let invocation = PlannerInvocation::new(
            engine.id().expect("engine id"),
            artifact.id().expect("artifact id"),
            policy.id().expect("policy id"),
            state.id().expect("state id"),
            view.id().expect("view id"),
            page,
            crate::PlanningBudget::new(1, 1, 16, 1_048_576, 100).expect("planning budget"),
        )
        .expect("planner invocation");
        let invocation_id = invocation.id().expect("invocation id");
        let offer = Proposal::new(
            branch.branch_point(),
            branch.id().expect("branch request id"),
            domain.id().expect("domain id"),
            crate::ChoiceValue::Boolean(false),
            policy.id().expect("policy id"),
            Some(invocation_id),
            1,
            view.id().expect("view id"),
        )
        .expect("candidate offer");
        let budget =
            crate::PlannerCandidateBudget::new(&offer, 1, 1, true, 1).expect("candidate budget");
        let continuation = ContinuationProjection::new(
            branch.id().expect("branch request id"),
            branch.branch_point(),
            ContinuationState::Ready,
        );
        let parent_segments = (0..depth.saturating_sub(1))
            .map(|index| {
                crate::BranchPathSegment::new(
                    crate::BranchPointId::from_hash(CampaignHash::derive(
                        "test.canonical-search.parent-point",
                        &index.to_le_bytes(),
                    )),
                    crate::BranchEdgeId::from_hash(CampaignHash::derive(
                        "test.canonical-search.parent-edge",
                        &index.to_le_bytes(),
                    )),
                )
            })
            .collect::<Vec<_>>();
        let parent_path = crate::BranchPath::new(parent_segments.clone()).expect("parent path");
        let edge = crate::Selection::campaign_edge_id(
            branch.branch_point(),
            domain.semantic_id(),
            offer.value(),
        );
        let mut child_segments = parent_segments;
        child_segments.push(crate::BranchPathSegment::new(branch.branch_point(), edge));
        let path = crate::BranchPath::new(child_segments).expect("child path");
        let path_id = path.id().expect("child path id");
        let search = PlannerSearchCandidate::new(
            view.id().expect("view id"),
            policy.id().expect("policy id"),
            position,
            domain.id().expect("domain id"),
            domain.semantic_id(),
            offer.value().clone(),
            offer.ordinal(),
            edge,
            parent_path.id().expect("parent path id"),
            path_id,
            depth,
        )
        .expect("search candidate");
        let objects = vec![
            ObjectEnvelope::for_record_versioned(
                crate::CampaignRecordKind::BranchRequest,
                branch.schema_version(),
                crate::object::content_children(branch.content_children())
                    .expect("branch children"),
                branch.canonical_bytes(),
            )
            .expect("branch envelope"),
            ObjectEnvelope::for_record(
                crate::CampaignRecordKind::ChoiceDomain,
                BTreeSet::new(),
                domain.canonical_bytes(),
            )
            .expect("domain envelope"),
            ObjectEnvelope::for_record(
                crate::CampaignRecordKind::ContinuationProjection,
                crate::object::content_children(continuation.content_children())
                    .expect("continuation children"),
                continuation.canonical_bytes(),
            )
            .expect("continuation envelope"),
            ObjectEnvelope::for_record_versioned(
                crate::CampaignRecordKind::Proposal,
                offer.schema_version(),
                crate::object::content_children(offer.content_children()).expect("offer children"),
                offer.canonical_bytes(),
            )
            .expect("offer envelope"),
            ObjectEnvelope::for_candidate_budget(&budget).expect("budget envelope"),
            ObjectEnvelope::for_branch_path(&parent_path).expect("parent path envelope"),
            ObjectEnvelope::for_branch_path(&path).expect("child path envelope"),
            ObjectEnvelope::for_record(
                crate::CampaignRecordKind::PlannerSearchCandidate,
                crate::object::content_children(search.content_children())
                    .expect("search children"),
                search.canonical_bytes(),
            )
            .expect("search envelope"),
        ];
        let request = PlannerRequest::new(
            crate::CampaignSnapshotId::from_content_id(ContentId::for_bytes(
                crucible_store::content_store::ObjectKind::CampaignSnapshot,
                3,
                b"canonical search snapshot",
            ))
            .expect("snapshot id"),
            invocation,
            engine.clone(),
            artifact.clone(),
            policy.clone(),
            state.clone(),
            view,
            CampaignPlanningBundle::new(objects).expect("search bundle"),
        )
        .expect("search planner request");
        (request, path_id)
    }

    fn search_branch_request(label: &[u8], domain: crate::ChoiceDomainId) -> BranchRequest {
        let branch_point = crate::BranchPointId::from_hash(CampaignHash::derive(
            "test.canonical-search.branch-point",
            label,
        ));
        BranchRequest::new(
            BranchRequest::identity(
                branch_point,
                crate::ConfigurationArtifactId::from_content_id(ContentId::for_bytes(
                    crucible_store::content_store::ObjectKind::Configuration,
                    1,
                    label,
                ))
                .expect("parent configuration"),
                crate::ChoiceOpportunityId::from_content_id(ContentId::for_bytes(
                    crucible_store::content_store::ObjectKind::CampaignFact,
                    1,
                    &[label, b" opportunity"].concat(),
                ))
                .expect("opportunity id"),
                domain,
            ),
            CandidateSource::finite(BTreeSet::from([crate::ChoiceValue::Boolean(false)]))
                .expect("finite source"),
            BranchRequestCause::Operator(crate::CampaignCommandId::from_hash(
                CampaignHash::derive("test.canonical-search.command", label),
            )),
            BranchBudget::new(1, 1).expect("branch budget"),
            StopCondition::NextChoice,
        )
        .expect("branch request")
    }

    fn search_policy() -> CampaignPolicy {
        CampaignPolicy::new(
            CampaignPolicy::identity(
                crate::ScenarioDefId::from_hash(CampaignHash::derive(
                    "test.canonical-search.scenario",
                    b"scenario",
                )),
                CampaignSeed::from_bytes([0x44; 32]),
                CampaignMode::Strict,
                crate::ExplorerPolicy::Exhaustive {
                    maximum_cardinality: u64::MAX,
                },
            ),
            CampaignPolicy::rules(
                BTreeMap::new(),
                BTreeMap::new(),
                BTreeMap::new(),
                BTreeSet::new(),
                FairnessPolicy::new(0, 0).expect("fairness"),
                RetentionPolicy::new(true, 1, true, true),
                true,
            ),
        )
        .expect("search policy")
    }

    fn search_view() -> CampaignPlanningView {
        let root = |label: u8| {
            ContentId::for_bytes(
                crucible_store::content_store::ObjectKind::MerkleNode,
                1,
                &[label],
            )
        };
        CampaignPlanningView::new(
            root(1),
            root(2),
            root(3),
            root(4),
            root(5),
            root(6),
            root(7),
        )
        .expect("planning view")
    }

    #[test]
    fn formal_guided_search_best_first_ranks_high_prior_deep_branch_ahead_of_shallow_idle() {
        let basis = FormalGuidedSearchPlanner::basis(CanonicalSearchStrategy::BreadthFirst)
            .expect("guided bfs basis");
        let policy = search_policy();
        let view = search_view();
        let domain = ChoiceDomain::Boolean(BooleanDomain::new(1).expect("boolean domain"));
        let domain_id = domain.id().expect("domain id");

        let mut branches = vec![
            search_branch_request(b"shallow-idle", domain_id),
            search_branch_request(b"deep-cliff", domain_id),
        ];
        branches.sort_by_key(|branch| {
            PlanningScanPosition::new(branch.branch_point(), branch.id().expect("branch id"))
        });
        let shallow_branch = branches[0].clone();
        let deep_branch = branches[1].clone();
        let shallow_pos = PlanningScanPosition::new(
            shallow_branch.branch_point(),
            shallow_branch.id().expect("shallow id"),
        );
        let deep_pos = PlanningScanPosition::new(
            deep_branch.branch_point(),
            deep_branch.id().expect("deep id"),
        );

        let shallow_guidance = BranchPointGuidance {
            guidance: OracleGuidance {
                abstract_state_key: String::from("state=idle"),
                transition_kind: String::from("idle"),
                margins: BTreeMap::from([(String::from("bdp_headroom"), 4_000)]),
                fork_interest: crate::ForkInterest {
                    priority: 50,
                    tags: Vec::new(),
                    recommended_anchor: false,
                },
                causally_relevant_seqs: Vec::new(),
                suggested_choices: Vec::new(),
            },
            prior_abstract_visits: 0,
            is_novel_semantic_transition: false,
        };
        let deep_guidance = BranchPointGuidance {
            guidance: OracleGuidance {
                abstract_state_key: String::from("state=cliff"),
                transition_kind: String::from("handoff"),
                margins: BTreeMap::from([(String::from("bdp_headroom"), 5)]),
                fork_interest: crate::ForkInterest {
                    priority: 950,
                    tags: vec![String::from("near_bdp_cliff")],
                    recommended_anchor: true,
                },
                causally_relevant_seqs: vec![1, 2],
                suggested_choices: vec![crate::SuggestedChoice {
                    decision_kind: String::from("fault_injection"),
                    binding_or_node: String::new(),
                    candidate_value: String::from("false"),
                    prior_micros: 800_000,
                    reason: String::from("near_cliff"),
                }],
            },
            prior_abstract_visits: 0,
            is_novel_semantic_transition: true,
        };

        let run_two_pages = |planner: &mut FormalGuidedSearchPlanner| {
            let (page1, _) = search_page_request(
                basis.engine(),
                basis.artifact(),
                basis.initial_state(),
                &policy,
                view,
                None,
                false,
                &shallow_branch,
                &domain,
                1,
            );
            let out1 = planner.plan(&page1).expect("page 1");
            let PlannerProposalDisposition::ContinueScan { cursor } = out1.proposal().disposition()
            else {
                panic!("expected ContinueScan on page 1");
            };
            let (page2, _) = search_page_request(
                basis.engine(),
                basis.artifact(),
                out1.proposal().next_state(),
                &policy,
                view,
                cursor.after(),
                true,
                &deep_branch,
                &domain,
                3,
            );
            planner.plan(&page2).expect("page 2")
        };

        // 1. Default `StrategyPrimary` preserves BFS depth ordering (shallow depth 1 wins).
        let mut strategy_primary = FormalGuidedSearchPlanner::new(
            CanonicalSearchStrategy::BreadthFirst,
            GuidedRankingConfig::default(),
        );
        assert_eq!(
            strategy_primary.search_order(),
            FormalGuidedSearchOrder::StrategyPrimary
        );
        strategy_primary.register_branch_point_guidance(
            shallow_branch.branch_point(),
            shallow_guidance.clone(),
        );
        strategy_primary
            .register_branch_point_guidance(deep_branch.branch_point(), deep_guidance.clone());
        let primary_out = run_two_pages(&mut strategy_primary);
        let PlannerProposalDisposition::Issue { selected, .. } =
            primary_out.proposal().disposition()
        else {
            panic!("expected Issue");
        };
        assert_eq!(*selected, shallow_pos);

        // 2. Guidance-primary `"best-first"` ranks the high-urgency, high-action-prior
        // deeper branch ahead of the shallow idle branch.
        let mut best_first = FormalGuidedSearchPlanner::new(
            CanonicalSearchStrategy::BreadthFirst,
            GuidedRankingConfig::default(),
        )
        .with_best_first();
        assert_eq!(
            best_first.search_order(),
            FormalGuidedSearchOrder::BestFirst
        );
        assert_eq!(best_first.search_order().as_str(), "best-first");
        assert_eq!(
            FormalGuidedSearchOrder::parse_name("best-first"),
            Some(FormalGuidedSearchOrder::BestFirst)
        );
        best_first.register_branch_point_guidance(shallow_branch.branch_point(), shallow_guidance);
        best_first.register_branch_point_guidance(deep_branch.branch_point(), deep_guidance);
        let best_out = run_two_pages(&mut best_first);
        let PlannerProposalDisposition::Issue { selected, .. } = best_out.proposal().disposition()
        else {
            panic!("expected Issue");
        };
        assert_eq!(*selected, deep_pos);
        assert_eq!(
            best_out
                .proposal()
                .explanation()
                .terms_micros()
                .get("formal-action-prior-micros"),
            Some(&800_000)
        );
    }
}
