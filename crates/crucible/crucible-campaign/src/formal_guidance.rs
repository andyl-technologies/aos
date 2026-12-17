//! Lean-guided state-space exploration, semantic coverage, soft-by-default
//! abstract deduplication, directed invariant-margin scoring, smart hot-fork
//! anchor scoring, and deterministic branch ranking.
//!
//! Every scoring and ranking routine in this module is strictly integer
//! fixed-point arithmetic (zero floating-point operations, zero wall-clock
//! reads, zero OS randomness) and depends only on
//! [`CampaignPlanningView`] plus canonical guidance facts. As a result,
//! branch rankings are guaranteed bit-identical regardless of executor worker
//! count or observation arrival order.

mod wire;

pub use wire::{
    AbstractDedupMode, AdversarialSeed, ChannelRequirement, ChoiceCandidate, ForkInterest,
    FormalOracleLineageMismatch, FormalOracleLineagePin, OracleGuidance, ParseTraceNameError,
    SuggestedChoice, TraceChannel, TraceChannelMask,
};

use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BTreeSet};

use crate::codec::{Canonical, Encoder};
use crate::{
    CampaignCodecError, CampaignHash, CampaignLineage, CampaignPlanningView, ChoiceValue,
    ConfigurationId, CoverageProjection, GUIDANCE_MICROS_PER_UNIT, IntegerValue, ObjectiveValue,
    PuctScore,
};

/// Domain separator for protocol-level semantic coverage hashes.
const SEMANTIC_COVERAGE_DOMAIN: &str = "crucible.campaign.semantic-coverage.v1";

/// Domain separator for deterministic guided-ranking decision digests.
const GUIDED_RANKING_DOMAIN: &str = "crucible.campaign.formal-guided-ranking.v1";

/// Basis points denominator (`10_000 bps == 100%`).
pub const DEDUP_PENALTY_BPS_SCALE: u32 = 10_000;

/// Default base soft-dedup penalty applied per revisit (`1_500 bps == 15%`).
pub const DEFAULT_SOFT_DEDUP_BASE_PENALTY_BPS: u32 = 1_500;

/// Default maximum soft-dedup penalty (`7_500 bps == 75%`).
pub const DEFAULT_SOFT_DEDUP_MAX_PENALTY_BPS: u32 = 7_500;

/// Maximum primary urgency score in millionths for a zero-margin invariant cliff.
pub const MARGIN_URGENCY_UNIT_MICROS: u64 = GUIDANCE_MICROS_PER_UNIT;

/// Reference headroom scale used for hyperbolic integer margin decay.
///
/// At `margin == 0`, urgency equals `1_000_000`; at `margin == 100`, urgency
/// equals `500_000`; at `margin == 4_000`, urgency equals `24_390`.
const MARGIN_URGENCY_HALF_POINT: u128 = 100;

/// Maximum extra urgency bonus awarded for negative (already-breached) margins.
const MARGIN_URGENCY_BREACH_CAP_MICROS: u64 = 500_000;

/// Computes the canonical 256-bit [`CampaignHash`] identity for one
/// `(abstract_state_key, transition_kind)` semantic coverage transition.
///
/// This identity can be inserted directly into [`CoverageProjection`] alongside
/// basic-block coverage hashes.
#[must_use]
pub fn semantic_coverage_identity(abstract_state_key: &str, transition_kind: &str) -> CampaignHash {
    let mut encoder = Encoder::new();
    abstract_state_key.to_owned().encode(&mut encoder);
    transition_kind.to_owned().encode(&mut encoder);
    CampaignHash::derive(SEMANTIC_COVERAGE_DOMAIN, &encoder.finish())
}

/// Computes the deterministic 64-bit semantic coverage key for one
/// `(abstract_state_key, transition_kind)` pair.
#[must_use]
pub fn semantic_coverage_key(abstract_state_key: &str, transition_kind: &str) -> u64 {
    let bytes = semantic_coverage_identity(abstract_state_key, transition_kind).as_bytes();
    u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ])
}

/// Result of recording one [`OracleGuidance`] observation in
/// [`SemanticCoverageTracker`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SemanticCoverageObservation {
    /// Deterministic 64-bit hash of `(abstract_state_key, transition_kind)`.
    pub key: u64,
    /// Domain-separated 256-bit identity suitable for [`CoverageProjection`].
    pub identity: CampaignHash,
    /// `true` if this `(abstract_state_key, transition_kind)` was previously unseen.
    pub is_novel_transition: bool,
    /// `true` if `abstract_state_key` was previously unseen.
    pub is_novel_state: bool,
    /// Total visits to `abstract_state_key` after recording this observation.
    pub state_visit_count: u64,
    /// Total hits to `(abstract_state_key, transition_kind)` after recording.
    pub transition_visit_count: u64,
}

/// Grow-only tracker of protocol-level semantic coverage keys and abstract-state
/// visit counts derived from [`OracleGuidance`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SemanticCoverageTracker {
    transition_hits: BTreeMap<u64, u64>,
    identities: BTreeSet<CampaignHash>,
    state_visits: BTreeMap<String, u64>,
}

impl SemanticCoverageTracker {
    /// Creates an empty semantic coverage tracker.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records one guidance observation and reports whether it uncovered a new
    /// abstract state or `(abstract_state_key, transition_kind)` transition.
    pub fn observe(&mut self, guidance: &OracleGuidance) -> SemanticCoverageObservation {
        let identity =
            semantic_coverage_identity(&guidance.abstract_state_key, &guidance.transition_kind);
        let bytes = identity.as_bytes();
        let key = u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);

        let transition_entry = self.transition_hits.entry(key).or_insert(0);
        let is_novel_transition = *transition_entry == 0;
        *transition_entry = transition_entry.saturating_add(1);
        let transition_visit_count = *transition_entry;
        self.identities.insert(identity);

        let (is_novel_state, state_visit_count) = if guidance.abstract_state_key.is_empty() {
            (false, 0)
        } else {
            let state_entry = self
                .state_visits
                .entry(guidance.abstract_state_key.clone())
                .or_insert(0);
            let novel = *state_entry == 0;
            *state_entry = state_entry.saturating_add(1);
            (novel, *state_entry)
        };

        SemanticCoverageObservation {
            key,
            identity,
            is_novel_transition,
            is_novel_state,
            state_visit_count,
            transition_visit_count,
        }
    }

    /// Reports whether `(abstract_state_key, transition_kind)` has not been seen yet.
    #[must_use]
    pub fn is_novel_transition(&self, guidance: &OracleGuidance) -> bool {
        let key = semantic_coverage_key(&guidance.abstract_state_key, &guidance.transition_kind);
        !self.transition_hits.contains_key(&key)
    }

    /// Returns the number of prior visits recorded for `abstract_state_key`.
    #[must_use]
    pub fn state_visits(&self, abstract_state_key: &str) -> u64 {
        self.state_visits
            .get(abstract_state_key)
            .copied()
            .unwrap_or(0)
    }

    /// Returns the number of distinct semantic coverage keys observed so far.
    #[must_use]
    pub fn distinct_transition_count(&self) -> usize {
        self.transition_hits.len()
    }

    /// Returns the number of distinct non-empty abstract states observed so far.
    #[must_use]
    pub fn distinct_state_count(&self) -> usize {
        self.state_visits.len()
    }

    /// Returns all observed 64-bit semantic coverage keys in ascending order.
    #[must_use]
    pub fn keys(&self) -> BTreeSet<u64> {
        self.transition_hits.keys().copied().collect()
    }

    /// Returns all observed 256-bit semantic coverage identities.
    #[must_use]
    pub const fn identities(&self) -> &BTreeSet<CampaignHash> {
        &self.identities
    }

    /// Merges observed semantic coverage identities into a [`CoverageProjection`]
    /// alongside existing basic-block coverage identities.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] if the combined coverage projection
    /// exceeds the static identity or byte limits of [`CoverageProjection`].
    pub fn merge_into_coverage_projection(
        &self,
        base: &CoverageProjection,
    ) -> Result<CoverageProjection, CampaignCodecError> {
        let mut combined = base.identities().clone();
        combined.extend(self.identities.iter().copied());
        CoverageProjection::new(combined, base.evidence().clone())
    }
}

/// Decision produced by semantic abstract-state deduplication.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SemanticDedupDecision {
    /// First visit to this abstract state key: explore without penalty.
    Explore,
    /// Revisited abstract state key under [`AbstractDedupMode::Soft`]: never
    /// prune, and apply a deterministic fixed-point PUCT penalty in basis points.
    Deprioritize {
        /// Number of prior visits to the same `abstract_state_key`.
        revisit_count: u64,
        /// Deterministic penalty in basis points (`0..=10_000`).
        puct_penalty_bps: u32,
    },
    /// Revisited abstract state key under [`AbstractDedupMode::Hard`]: prune
    /// this branch from frontier expansion.
    Prune,
}

impl SemanticDedupDecision {
    /// Returns `true` only when the candidate branch is pruned (only reachable
    /// under [`AbstractDedupMode::Hard`]).
    #[must_use]
    pub const fn is_pruned(self) -> bool {
        matches!(self, Self::Prune)
    }

    /// Returns the exact integer PUCT penalty in millionths scaled against
    /// `penalty_scale_micros`.
    #[must_use]
    pub const fn puct_penalty_micros(self, penalty_scale_micros: u64) -> u64 {
        match self {
            Self::Explore | Self::Prune => 0,
            Self::Deprioritize {
                puct_penalty_bps, ..
            } => {
                let scaled = (penalty_scale_micros as u128) * (puct_penalty_bps as u128)
                    / (DEDUP_PENALTY_BPS_SCALE as u128);
                if scaled > u64::MAX as u128 {
                    u64::MAX
                } else {
                    scaled as u64
                }
            }
        }
    }
}

/// Deterministic policy governing soft vs hard abstract-state deduplication.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SemanticDedupPolicy {
    /// Deduplication mode (`Soft` by default).
    pub mode: AbstractDedupMode,
    /// Penalty added per revisit under `Soft` mode, in basis points.
    pub base_penalty_bps: u32,
    /// Upper bound on total `Soft`-mode penalty, in basis points (`<= 10_000`).
    pub max_penalty_bps: u32,
}

impl Default for SemanticDedupPolicy {
    fn default() -> Self {
        Self {
            mode: AbstractDedupMode::Soft,
            base_penalty_bps: DEFAULT_SOFT_DEDUP_BASE_PENALTY_BPS,
            max_penalty_bps: DEFAULT_SOFT_DEDUP_MAX_PENALTY_BPS,
        }
    }
}

impl SemanticDedupPolicy {
    /// Builds a deduplication policy for `mode` using the default penalty bounds.
    #[must_use]
    pub const fn for_mode(mode: AbstractDedupMode) -> Self {
        Self {
            mode,
            base_penalty_bps: DEFAULT_SOFT_DEDUP_BASE_PENALTY_BPS,
            max_penalty_bps: DEFAULT_SOFT_DEDUP_MAX_PENALTY_BPS,
        }
    }

    /// Evaluates the deduplication decision for an abstract state key that has
    /// already been visited `prior_visits` times.
    ///
    /// Empty abstract state keys always evaluate to [`SemanticDedupDecision::Explore`].
    /// Under [`AbstractDedupMode::Soft`], this function never returns
    /// [`SemanticDedupDecision::Prune`].
    #[must_use]
    pub fn evaluate(self, abstract_state_key: &str, prior_visits: u64) -> SemanticDedupDecision {
        if abstract_state_key.is_empty() || prior_visits == 0 {
            return SemanticDedupDecision::Explore;
        }
        match self.mode {
            AbstractDedupMode::Soft => {
                let cap = self.max_penalty_bps.min(DEDUP_PENALTY_BPS_SCALE);
                let raw =
                    u128::from(self.base_penalty_bps).saturating_mul(u128::from(prior_visits));
                let puct_penalty_bps = raw.min(u128::from(cap)) as u32;
                SemanticDedupDecision::Deprioritize {
                    revisit_count: prior_visits,
                    puct_penalty_bps,
                }
            }
            AbstractDedupMode::Hard => SemanticDedupDecision::Prune,
        }
    }
}

/// Computes the deterministic fixed-point urgency score for a single signed
/// invariant headroom margin using strictly integer arithmetic.
///
/// Smaller headroom yields strictly higher urgency toward the invariant cliff:
/// - `margin <= 0` (at or beyond the cliff) yields `[1_000_000, 1_500_000]`.
/// - `margin > 0` decays hyperbolically via `1_000_000 * 100 / (100 + margin)`.
#[must_use]
pub const fn single_margin_urgency(margin: i64) -> u64 {
    if margin <= 0 {
        let breach = margin.unsigned_abs();
        let bonus = if breach > MARGIN_URGENCY_BREACH_CAP_MICROS {
            MARGIN_URGENCY_BREACH_CAP_MICROS
        } else {
            breach
        };
        MARGIN_URGENCY_UNIT_MICROS + bonus
    } else {
        let denom = MARGIN_URGENCY_HALF_POINT + (margin as u128);
        let numerator = (MARGIN_URGENCY_UNIT_MICROS as u128) * MARGIN_URGENCY_HALF_POINT;
        (numerator / denom) as u64
    }
}

/// Maps a map of signed invariant headroom margins into a single deterministic
/// fixed-point urgency score (in millionths) for directed search and
/// `ObjectiveEvaluationPublished`.
///
/// Uses strictly integer arithmetic with zero floating-point operations:
/// - Empty maps return `0`.
/// - The tightest (minimum) margin supplies the primary urgency score.
/// - A bounded secondary term (`mean_urgency / 4`) breaks ties in favor of
///   states approaching multiple invariant cliffs simultaneously.
#[must_use]
pub fn margin_urgency_score(margins: &BTreeMap<String, i64>) -> u64 {
    if margins.is_empty() {
        return 0;
    }

    let mut min_margin = i64::MAX;
    let mut sum_urgency = 0_u128;
    for &margin in margins.values() {
        if margin < min_margin {
            min_margin = margin;
        }
        sum_urgency += u128::from(single_margin_urgency(margin));
    }

    let primary = single_margin_urgency(min_margin);
    let mean = (sum_urgency / (margins.len() as u128)) as u64;
    primary.saturating_add(mean / 4)
}

/// Projects [`margin_urgency_score`] into an exact [`ObjectiveValue`] suitable
/// for campaign objective evaluation and `ObjectiveEvaluationPublished` facts.
#[must_use]
pub fn margin_urgency_objective_value(margins: &BTreeMap<String, i64>) -> ObjectiveValue {
    ObjectiveValue::Unsigned(margin_urgency_score(margins))
}

/// Deterministic hot-fork anchor priority score derived from [`OracleGuidance`].
///
/// Higher scores promote high-leverage protocol transition states (for example
/// `beam_handoff` and `near_bdp_cliff`) for retention in bounded hot-fork
/// source-world pools over idle states.
///
/// # Ordering
///
/// [`Ord`] compares all fields in descending importance order so that
/// `a.cmp(&b) == Ordering::Equal` holds if and only if `a == b`:
/// `priority`, `recommended_anchor`, `margin_urgency_micros`,
/// `fork_interest_priority`, `is_novel_abstract_state`, and finally
/// `min_margin` (where `Some(_)` outranks `None` and tighter/more-negative
/// headroom margins outrank larger margins).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HotForkAnchorScore {
    /// Combined deterministic retention priority (`0..=u32::MAX`) suitable for
    /// hot-fork pool tie-breaking (`HotCheckpointHotnessSignals::with_anchor_priority`).
    pub priority: u32,
    /// Raw fork-interest priority reported by the formal oracle.
    pub fork_interest_priority: u32,
    /// Whether the oracle explicitly recommended this state as a fork anchor.
    pub recommended_anchor: bool,
    /// Minimum signed invariant headroom margin at this state, if any.
    pub min_margin: Option<i64>,
    /// Fixed-point invariant-margin urgency score in millionths.
    pub margin_urgency_micros: u64,
    /// Whether this state reached a previously unseen abstract state key.
    pub is_novel_abstract_state: bool,
}

impl HotForkAnchorScore {
    /// Anchor bonus awarded when the oracle sets `recommended_anchor = true`.
    pub const RECOMMENDED_ANCHOR_BONUS: u64 = 100_000;
    /// Scale multiplier applied to `fork_interest.priority`.
    pub const FORK_INTEREST_WEIGHT: u64 = 1_000;
    /// Divisor converting `margin_urgency_micros` into anchor priority units.
    pub const MARGIN_URGENCY_DIVISOR: u64 = 10;
    /// Bonus awarded when the anchor captures a novel abstract state key.
    pub const NOVEL_ABSTRACT_STATE_BONUS: u64 = 25_000;

    /// Computes a deterministic [`HotForkAnchorScore`] from `guidance` and
    /// abstract-state novelty using integer arithmetic only.
    #[must_use]
    pub fn from_guidance(guidance: &OracleGuidance, is_novel_abstract_state: bool) -> Self {
        let min_margin = guidance.margins.values().copied().min();
        let margin_urgency_micros = margin_urgency_score(&guidance.margins);
        let fork_interest_priority = guidance.fork_interest.priority;
        let recommended_anchor = guidance.fork_interest.recommended_anchor;

        let mut total =
            u64::from(fork_interest_priority).saturating_mul(Self::FORK_INTEREST_WEIGHT);
        if recommended_anchor {
            total = total.saturating_add(Self::RECOMMENDED_ANCHOR_BONUS);
        }
        total = total.saturating_add(margin_urgency_micros / Self::MARGIN_URGENCY_DIVISOR);
        if is_novel_abstract_state {
            total = total.saturating_add(Self::NOVEL_ABSTRACT_STATE_BONUS);
        }

        let priority = u32::try_from(total).unwrap_or(u32::MAX);
        Self {
            priority,
            fork_interest_priority,
            recommended_anchor,
            min_margin,
            margin_urgency_micros,
            is_novel_abstract_state,
        }
    }

    /// Returns the bounded `u32` retention priority for hot-fork pools.
    #[must_use]
    pub const fn to_anchor_priority(self) -> u32 {
        self.priority
    }
}

impl Ord for HotForkAnchorScore {
    fn cmp(&self, other: &Self) -> Ordering {
        self.priority
            .cmp(&other.priority)
            .then_with(|| self.recommended_anchor.cmp(&other.recommended_anchor))
            .then_with(|| self.margin_urgency_micros.cmp(&other.margin_urgency_micros))
            .then_with(|| {
                self.fork_interest_priority
                    .cmp(&other.fork_interest_priority)
            })
            .then_with(|| {
                self.is_novel_abstract_state
                    .cmp(&other.is_novel_abstract_state)
            })
            .then_with(|| {
                // `Some(_)` outranks `None`; among present margins, smaller
                // (tighter / more deeply breached) margins rank strictly higher.
                self.min_margin
                    .map(Reverse)
                    .cmp(&other.min_margin.map(Reverse))
            })
    }
}

impl PartialOrd for HotForkAnchorScore {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Fixed-point integer weights and deduplication policy for [`GuidedBranchRanker`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GuidedRankingConfig {
    /// Semantic abstract-state deduplication policy (`Soft` by default).
    pub dedup: SemanticDedupPolicy,
    /// Bonus in millionths awarded to candidates that uncover a novel
    /// `(abstract_state_key, transition_kind)` semantic transition.
    pub semantic_novelty_bonus_micros: u64,
    /// Weight multiplier applied to [`margin_urgency_score`] (in basis points;
    /// `10_000` == 1.0x).
    pub margin_urgency_weight_bps: u32,
    /// Multiplier converting `fork_interest.priority` into millionths.
    pub fork_interest_weight_micros: u64,
    /// Bonus in millionths awarded when a candidate matches an oracle-exported
    /// [`AdversarialSeed`].
    pub adversarial_seed_bonus_micros: u64,
    /// Weight multiplier applied to per-edge action-conditioned priors
    /// (`action_prior_micros`, in basis points; `10_000` == 1.0x).
    pub action_prior_weight_bps: u32,
    /// Scale in millionths against which [`SemanticDedupDecision::Deprioritize`]
    /// basis-point penalties are converted into integer micro-penalties.
    pub dedup_penalty_scale_micros: u64,
}

impl Default for GuidedRankingConfig {
    fn default() -> Self {
        Self {
            dedup: SemanticDedupPolicy::default(),
            semantic_novelty_bonus_micros: 350_000,
            margin_urgency_weight_bps: 10_000,
            fork_interest_weight_micros: 500,
            adversarial_seed_bonus_micros: 500_000,
            action_prior_weight_bps: 10_000,
            dedup_penalty_scale_micros: 600_000,
        }
    }
}

impl GuidedRankingConfig {
    /// Builds a default ranking configuration using `mode` for semantic deduplication.
    #[must_use]
    pub const fn for_dedup_mode(mode: AbstractDedupMode) -> Self {
        Self {
            dedup: SemanticDedupPolicy::for_mode(mode),
            semantic_novelty_bonus_micros: 350_000,
            margin_urgency_weight_bps: 10_000,
            fork_interest_weight_micros: 500,
            adversarial_seed_bonus_micros: 500_000,
            action_prior_weight_bps: 10_000,
            dedup_penalty_scale_micros: 600_000,
        }
    }

    /// Derives a guided ranking configuration from `lineage`'s pinned formal
    /// oracle metadata, or returns `None` when the lineage is unguided.
    #[must_use]
    pub fn from_lineage(lineage: &CampaignLineage) -> Option<Self> {
        let pin = lineage.formal_oracle()?;
        Some(Self::for_dedup_mode(pin.dedup_mode))
    }
}

/// One candidate frontier branch evaluated by [`GuidedBranchRanker`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuidedBranchCandidate {
    /// Canonical configuration identity for deterministic total tie-breaking.
    pub configuration_id: ConfigurationId,
    /// Human-readable deterministic branch label.
    pub branch_label: String,
    /// Owner-authenticated fixed-point [`PuctScore`] for this edge.
    pub puct: PuctScore,
    /// Optional formal-oracle guidance attached to this candidate's state.
    pub guidance: Option<OracleGuidance>,
    /// Snapshot-derived prior visit count for `guidance.abstract_state_key`.
    pub prior_abstract_visits: u64,
    /// Snapshot-derived flag indicating whether this candidate exercises a
    /// previously unseen `(abstract_state_key, transition_kind)` pair.
    pub is_novel_semantic_transition: bool,
    /// Action-conditioned prior in millionths derived from
    /// [`OracleGuidance::suggested_choices`] or `crucible.formal-oracle.v2`
    /// `score_choices`.
    pub action_prior_micros: u64,
    /// Optional explicit adversarial seed ID targeting this branch.
    pub explicit_seed_id: Option<String>,
}

/// Scored and classified candidate emitted by [`GuidedBranchRanker::rank`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RankedGuidedBranch {
    /// Canonical configuration identity of this branch.
    pub configuration_id: ConfigurationId,
    /// Deterministic branch label.
    pub branch_label: String,
    /// Underlying fixed-point [`PuctScore`].
    pub puct: PuctScore,
    /// Semantic deduplication decision (`Explore`, `Deprioritize`, or `Prune`).
    pub dedup_decision: SemanticDedupDecision,
    /// Semantic coverage key when guidance was present.
    pub semantic_coverage_key: Option<u64>,
    /// Applied semantic novelty bonus in millionths.
    pub semantic_novelty_bonus_micros: u64,
    /// Applied weighted invariant-margin urgency bonus in millionths.
    pub margin_urgency_bonus_micros: u64,
    /// Applied fork-interest bonus in millionths.
    pub fork_interest_bonus_micros: u64,
    /// Applied adversarial-seed bonus in millionths.
    pub adversarial_seed_bonus_micros: u64,
    /// Applied weighted action-conditioned choice prior bonus in millionths.
    pub action_prior_bonus_micros: u64,
    /// Applied soft-dedup penalty in millionths (`0` for `Explore` / `Prune`).
    pub dedup_penalty_micros: u64,
    /// Saturated total guided priority score in millionths.
    pub total_score_micros: i64,
    /// Smart hot-fork anchor score derived from guidance (`default()` if unguided).
    pub anchor_score: HotForkAnchorScore,
    /// Canonical identifier of the first matched [`AdversarialSeed`], if any.
    pub matched_seed_id: Option<String>,
}

/// Deterministic output of [`GuidedBranchRanker::rank`] bound to one
/// [`CampaignPlanningView`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuidedRankingReport {
    /// Exact semantic planning view observed by the ranker.
    pub planning_view: CampaignPlanningView,
    /// Active deduplication mode used to produce this ranking.
    pub dedup_mode: AbstractDedupMode,
    /// Admitted frontier branches ordered highest-priority first.
    pub ranked: Vec<RankedGuidedBranch>,
    /// Branches pruned under [`AbstractDedupMode::Hard`] (always empty under `Soft`).
    pub pruned: Vec<RankedGuidedBranch>,
    /// Domain-separated content hash of `(planning_view, dedup_mode, ranked, pruned)`.
    pub decision_digest: CampaignHash,
}

/// Pure, deterministic guided branch ranker combining [`PuctScore`], semantic
/// coverage novelty, soft/hard abstract deduplication, directed invariant-margin
/// urgency, hot-fork anchor interest, and oracle-exported [`AdversarialSeed`]s.
///
/// Ranking is a pure function of [`CampaignPlanningView`] plus canonical
/// candidate and seed data, so permuting input slices (as happens across
/// 1-worker vs N-worker fleets) produces bit-identical [`GuidedRankingReport`]s.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GuidedBranchRanker {
    config: GuidedRankingConfig,
}

impl GuidedBranchRanker {
    /// Creates a guided branch ranker with the given integer weights and dedup policy.
    #[must_use]
    pub const fn new(config: GuidedRankingConfig) -> Self {
        Self { config }
    }

    /// Returns the active ranking configuration.
    #[must_use]
    pub const fn config(self) -> GuidedRankingConfig {
        self.config
    }

    /// Deterministically ranks `candidates` against `planning_view` and
    /// `adversarial_seeds`.
    ///
    /// Input order of both `candidates` and `adversarial_seeds` has zero effect
    /// on the returned ordering or `decision_digest`.
    #[must_use]
    pub fn rank(
        &self,
        planning_view: CampaignPlanningView,
        candidates: &[GuidedBranchCandidate],
        adversarial_seeds: &[AdversarialSeed],
    ) -> GuidedRankingReport {
        // Canonicalize adversarial seeds in ascending `seed_id` order so matching
        // is completely independent of slice arrival order.
        let mut seeds_by_id: BTreeMap<&str, &AdversarialSeed> = BTreeMap::new();
        for seed in adversarial_seeds {
            seeds_by_id.entry(seed.seed_id.as_str()).or_insert(seed);
        }

        let mut ranked = Vec::with_capacity(candidates.len());
        let mut pruned = Vec::new();

        for candidate in candidates {
            let scored = self.score_candidate(candidate, &seeds_by_id);
            if scored.dedup_decision.is_pruned() {
                pruned.push(scored);
            } else {
                ranked.push(scored);
            }
        }

        ranked.sort_by(compare_ranked_branches);
        pruned.sort_by(compare_ranked_branches);

        let decision_digest =
            compute_ranking_digest(planning_view, self.config.dedup.mode, &ranked, &pruned);

        GuidedRankingReport {
            planning_view,
            dedup_mode: self.config.dedup.mode,
            ranked,
            pruned,
            decision_digest,
        }
    }

    fn score_candidate(
        &self,
        candidate: &GuidedBranchCandidate,
        seeds_by_id: &BTreeMap<&str, &AdversarialSeed>,
    ) -> RankedGuidedBranch {
        let weighted_action_prior = (u128::from(candidate.action_prior_micros)
            * u128::from(self.config.action_prior_weight_bps))
            / u128::from(DEDUP_PENALTY_BPS_SCALE);
        let action_prior_bonus_micros = weighted_action_prior.min(u128::from(u64::MAX)) as u64;

        let Some(guidance) = candidate.guidance.as_ref() else {
            let matched_seed_id = candidate
                .explicit_seed_id
                .as_deref()
                .filter(|id| seeds_by_id.contains_key(*id))
                .map(str::to_owned);
            let adversarial_seed_bonus_micros = if matched_seed_id.is_some() {
                self.config.adversarial_seed_bonus_micros
            } else {
                0
            };
            let total = i128::from(candidate.puct.total_micros())
                + i128::from(adversarial_seed_bonus_micros)
                + i128::from(action_prior_bonus_micros);
            let total_score_micros = total.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
            return RankedGuidedBranch {
                configuration_id: candidate.configuration_id,
                branch_label: candidate.branch_label.clone(),
                puct: candidate.puct,
                dedup_decision: SemanticDedupDecision::Explore,
                semantic_coverage_key: None,
                semantic_novelty_bonus_micros: 0,
                margin_urgency_bonus_micros: 0,
                fork_interest_bonus_micros: 0,
                adversarial_seed_bonus_micros,
                action_prior_bonus_micros,
                dedup_penalty_micros: 0,
                total_score_micros,
                anchor_score: HotForkAnchorScore::default(),
                matched_seed_id,
            };
        };

        let coverage_key =
            semantic_coverage_key(&guidance.abstract_state_key, &guidance.transition_kind);
        let dedup_decision = self.config.dedup.evaluate(
            &guidance.abstract_state_key,
            candidate.prior_abstract_visits,
        );
        let is_novel_abstract_state =
            !guidance.abstract_state_key.is_empty() && candidate.prior_abstract_visits == 0;
        let anchor_score = HotForkAnchorScore::from_guidance(guidance, is_novel_abstract_state);

        let semantic_novelty_bonus_micros = if candidate.is_novel_semantic_transition {
            self.config.semantic_novelty_bonus_micros
        } else {
            0
        };

        let raw_margin_urgency = margin_urgency_score(&guidance.margins);
        let weighted_margin = (u128::from(raw_margin_urgency)
            * u128::from(self.config.margin_urgency_weight_bps))
            / u128::from(DEDUP_PENALTY_BPS_SCALE);
        let margin_urgency_bonus_micros = weighted_margin.min(u128::from(u64::MAX)) as u64;

        let fork_interest_bonus_micros = u64::from(guidance.fork_interest.priority)
            .saturating_mul(self.config.fork_interest_weight_micros);

        let matched_seed_id =
            match_adversarial_seed(candidate.explicit_seed_id.as_deref(), guidance, seeds_by_id);
        let adversarial_seed_bonus_micros = if matched_seed_id.is_some() {
            self.config.adversarial_seed_bonus_micros
        } else {
            0
        };

        let dedup_penalty_micros =
            dedup_decision.puct_penalty_micros(self.config.dedup_penalty_scale_micros);

        let total = i128::from(candidate.puct.total_micros())
            + i128::from(semantic_novelty_bonus_micros)
            + i128::from(margin_urgency_bonus_micros)
            + i128::from(fork_interest_bonus_micros)
            + i128::from(adversarial_seed_bonus_micros)
            + i128::from(action_prior_bonus_micros)
            - i128::from(dedup_penalty_micros);
        let total_score_micros = total.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;

        RankedGuidedBranch {
            configuration_id: candidate.configuration_id,
            branch_label: candidate.branch_label.clone(),
            puct: candidate.puct,
            dedup_decision,
            semantic_coverage_key: Some(coverage_key),
            semantic_novelty_bonus_micros,
            margin_urgency_bonus_micros,
            fork_interest_bonus_micros,
            adversarial_seed_bonus_micros,
            action_prior_bonus_micros,
            dedup_penalty_micros,
            total_score_micros,
            anchor_score,
            matched_seed_id,
        }
    }
}

fn match_adversarial_seed(
    explicit_seed_id: Option<&str>,
    guidance: &OracleGuidance,
    seeds_by_id: &BTreeMap<&str, &AdversarialSeed>,
) -> Option<String> {
    if let Some(explicit) = explicit_seed_id
        && seeds_by_id.contains_key(explicit)
    {
        return Some(explicit.to_owned());
    }

    for (seed_id, seed) in seeds_by_id {
        let tag_overlap = seed.tags.iter().any(|seed_tag| {
            guidance
                .fork_interest
                .tags
                .iter()
                .any(|tag| tag == seed_tag)
        });
        let invariant_overlap = guidance.margins.contains_key(&seed.target_invariant)
            || guidance.transition_kind == seed.target_invariant;
        if tag_overlap || invariant_overlap {
            return Some((*seed_id).to_owned());
        }
    }
    None
}

fn compare_ranked_branches(left: &RankedGuidedBranch, right: &RankedGuidedBranch) -> Ordering {
    right
        .total_score_micros
        .cmp(&left.total_score_micros)
        .then_with(|| right.anchor_score.cmp(&left.anchor_score))
        .then_with(|| left.configuration_id.cmp(&right.configuration_id))
        .then_with(|| left.branch_label.cmp(&right.branch_label))
}

fn compute_ranking_digest(
    planning_view: CampaignPlanningView,
    dedup_mode: AbstractDedupMode,
    ranked: &[RankedGuidedBranch],
    pruned: &[RankedGuidedBranch],
) -> CampaignHash {
    let mut encoder = Encoder::new();
    planning_view.encode(&mut encoder);
    dedup_mode.encode(&mut encoder);
    encode_branch_slice(ranked, &mut encoder);
    encode_branch_slice(pruned, &mut encoder);
    CampaignHash::derive(GUIDED_RANKING_DOMAIN, &encoder.finish())
}

/// Formats a campaign [`ChoiceValue`] into its deterministic wire label used
/// when matching [`SuggestedChoice::candidate_value`] and [`SeedChoiceStep::candidate_value`].
#[must_use]
pub fn choice_value_wire_label(value: &ChoiceValue) -> String {
    match value {
        ChoiceValue::Boolean(true) => String::from("true"),
        ChoiceValue::Boolean(false) => String::from("false"),
        ChoiceValue::Integer(IntegerValue::Signed(v)) => v.to_string(),
        ChoiceValue::Integer(IntegerValue::Unsigned(v)) => v.to_string(),
        ChoiceValue::Discrete(id) => id.as_hash().to_hex(),
        ChoiceValue::Group(_) => CampaignHash::derive(
            "crucible.campaign.choice-value-wire-label.v1",
            &value.canonical_bytes(),
        )
        .to_hex(),
    }
}

/// Reports whether a textual `candidate_value` token from a formal oracle
/// (`suggested_choices`, `score_choices`, or compiled [`AdversarialSeed`] steps)
/// matches `value` or `branch_label`.
#[must_use]
pub fn candidate_value_matches(
    expected_value: &str,
    value: &ChoiceValue,
    branch_label: &str,
) -> bool {
    let expected = expected_value.trim();
    if expected.is_empty() {
        return false;
    }
    if expected == branch_label {
        return true;
    }
    let wire = choice_value_wire_label(value);
    if expected == wire {
        return true;
    }
    match value {
        ChoiceValue::Boolean(true) => matches!(
            expected.to_ascii_lowercase().as_str(),
            "true" | "1" | "fire" | "inject" | "enable" | "active" | "emit" | "drop" | "loss"
        ),
        ChoiceValue::Boolean(false) => matches!(
            expected.to_ascii_lowercase().as_str(),
            "false" | "0" | "suppress" | "skip" | "disable" | "inactive" | "pass" | "deliver"
        ),
        ChoiceValue::Discrete(id) => {
            let derived =
                CampaignHash::derive("crucible.choice.alternative.v1", expected.as_bytes());
            id.as_hash() == derived || id.as_hash().to_hex() == expected
        }
        ChoiceValue::Integer(_) | ChoiceValue::Group(_) => false,
    }
}

/// Matches a candidate branch value against action-conditioned
/// [`SuggestedChoice`] entries (from [`OracleGuidance::suggested_choices`] or
/// `crucible.formal-oracle.v2` `score_choices`) and returns the highest
/// matching deterministic prior in millionths (`0` when no entry matches).
#[must_use]
pub fn match_suggested_choice_prior(
    suggested_choices: &[SuggestedChoice],
    value: &ChoiceValue,
    branch_label: &str,
) -> u64 {
    let mut best_targeted: Option<u64> = None;
    let mut best_generic: Option<u64> = None;
    for choice in suggested_choices {
        if !candidate_value_matches(&choice.candidate_value, value, branch_label) {
            continue;
        }
        if !choice.binding_or_node.is_empty() && branch_label.contains(&choice.binding_or_node) {
            best_targeted =
                Some(best_targeted.map_or(choice.prior_micros, |cur| cur.max(choice.prior_micros)));
        } else if choice.binding_or_node.is_empty() || !branch_label.is_empty() {
            best_generic =
                Some(best_generic.map_or(choice.prior_micros, |cur| cur.max(choice.prior_micros)));
        }
    }
    best_targeted.or(best_generic).unwrap_or(0)
}

/// One deterministic branch-matching step compiled from an [`AdversarialSeed`]
/// event prefix.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct SeedChoiceStep {
    /// Optional one-based campaign search depth at which this step applies
    /// (`None` matches any depth).
    #[serde(default)]
    pub depth: Option<u64>,
    /// Decision family (for example `"fault_injection"`, `"link_state"`,
    /// `"storage_op"`, `"net_frame"`, or `"guest_marker"`).
    pub decision_kind: String,
    /// Target fault binding, link, or node identifier.
    #[serde(default)]
    pub binding_or_node: String,
    /// Expected candidate value label matched against offered [`ChoiceValue`]s.
    pub candidate_value: String,
    /// Optional source virtual-time coordinate in ticks.
    #[serde(default)]
    pub virtual_time_ticks: Option<u64>,
}

/// Ordered branch-matching sequence compiled from one [`AdversarialSeed`].
///
/// Planners evaluate [`SeedChoiceChain::match_first_seed_id`] against offered
/// branch selectables to populate [`GuidedBranchCandidate::explicit_seed_id`]
/// deterministically without depending on input slice order.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct SeedChoiceChain {
    /// Stable identifier matching [`AdversarialSeed::seed_id`].
    pub seed_id: String,
    /// Safety invariant targeted by the originating seed.
    pub target_invariant: String,
    /// Ordered branch-matching steps along the seed's steering prefix.
    #[serde(default)]
    pub steps: Vec<SeedChoiceStep>,
}

impl SeedChoiceChain {
    /// Reports whether any step in this chain matches `(depth, value, branch_label)`.
    #[must_use]
    pub fn matches_candidate(
        &self,
        depth: Option<u64>,
        value: &ChoiceValue,
        branch_label: &str,
    ) -> bool {
        self.steps.iter().any(|step| {
            let depth_ok = match (step.depth, depth) {
                (Some(expected), Some(actual)) => expected == actual,
                (None, _) | (_, None) => true,
            };
            if !depth_ok {
                return false;
            }
            candidate_value_matches(&step.candidate_value, value, branch_label)
        })
    }

    /// Returns the lexicographically smallest matching `seed_id` across `chains`
    /// so seed matching is strictly independent of slice arrival order.
    #[must_use]
    pub fn match_first_seed_id(
        chains: &[Self],
        depth: Option<u64>,
        value: &ChoiceValue,
        branch_label: &str,
    ) -> Option<String> {
        let mut matched: Option<&str> = None;
        for chain in chains {
            if chain.matches_candidate(depth, value, branch_label) {
                matched = Some(match matched {
                    Some(existing) if existing <= chain.seed_id.as_str() => existing,
                    _ => chain.seed_id.as_str(),
                });
            }
        }
        matched.map(str::to_owned)
    }
}

fn encode_branch_slice(branches: &[RankedGuidedBranch], encoder: &mut Encoder) {
    encoder.u64(branches.len() as u64);
    for branch in branches {
        branch.configuration_id.encode(encoder);
        branch.branch_label.encode(encoder);
        branch.total_score_micros.encode(encoder);
        branch.anchor_score.priority.encode(encoder);
        branch.semantic_coverage_key.encode(encoder);
        branch.action_prior_bonus_micros.encode(encoder);
        branch.dedup_penalty_micros.encode(encoder);
        branch.matched_seed_id.encode(encoder);
    }
}

#[cfg(test)]
mod tests;
