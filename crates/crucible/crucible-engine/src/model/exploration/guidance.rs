//! Deterministic guidance signals, adaptive strategy policy, and fleet evidence.

use super::*;

/// Built-in deterministic guidance signal identities.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GuidanceSignalKind {
    /// Coverage projection feedback from the unified event log.
    Coverage,
    /// Inverse-frequency novelty over a deterministic rarity table.
    NoveltyRarity,
    /// Assertion-proximity progress from observational event-log entries.
    AssertionProximity,
}

/// Input material read by guidance signals.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct GuidanceSignalInput {
    /// Coverage projection fingerprint for the candidate checkpoint.
    pub coverage_fingerprint: ContentHash,
    /// Total distinct coverage identities retained in the candidate projection.
    pub coverage_cardinality: u64,
    /// Count of coverage identities newly discovered by this candidate.
    pub novel_coverage_delta: u64,
    /// Number of times the candidate's novelty key has already appeared.
    pub rarity_count: u64,
    /// Best remaining assertion-proximity distance, if known.
    pub assertion_proximity_distance: Option<u64>,
}

/// A deterministic fixed-point guidance score.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GuidanceScore {
    /// Integer micro-units; guidance never uses floating-point scores.
    pub micros: u64,
}

/// Read-only scoring signal for guided exploration.
pub trait GuidanceSignal {
    /// Returns the stable built-in signal identity.
    fn kind(&self) -> GuidanceSignalKind;

    /// Returns the deterministic fixed-point score for `input`.
    fn score(&self, input: GuidanceSignalInput) -> GuidanceScore;
}

/// Coverage-only guidance signal.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CoverageGuidanceSignal;

impl GuidanceSignal for CoverageGuidanceSignal {
    fn kind(&self) -> GuidanceSignalKind {
        GuidanceSignalKind::Coverage
    }

    fn score(&self, input: GuidanceSignalInput) -> GuidanceScore {
        if input.coverage_fingerprint == ContentHash::default()
            && input.coverage_cardinality == 0
            && input.novel_coverage_delta == 0
        {
            return GuidanceScore { micros: 0 };
        }

        let delta_term = input
            .novel_coverage_delta
            .saturating_mul(GUIDANCE_SCORE_ONE_MICRO);
        let cardinality_term = input
            .coverage_cardinality
            .saturating_mul(GUIDANCE_SCORE_ONE_MICRO / 10);
        let combined = delta_term.saturating_add(cardinality_term);
        GuidanceScore {
            micros: if combined > 0 {
                combined
            } else {
                GUIDANCE_SCORE_ONE_MICRO
            },
        }
    }
}

impl CoverageGuidanceSignal {
    /// Returns the exact ordering key used by existing coverage-guided search.
    #[must_use]
    pub fn search_order_key(&self, input: GuidanceSignalInput) -> (u8, ContentHash) {
        let unknown_coverage = u8::from(input.coverage_fingerprint == ContentHash::default());
        (unknown_coverage, input.coverage_fingerprint)
    }
}

/// Novelty/rarity guidance signal.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct NoveltyRarityGuidanceSignal;

impl GuidanceSignal for NoveltyRarityGuidanceSignal {
    fn kind(&self) -> GuidanceSignalKind {
        GuidanceSignalKind::NoveltyRarity
    }

    fn score(&self, input: GuidanceSignalInput) -> GuidanceScore {
        GuidanceScore {
            micros: GUIDANCE_SCORE_ONE_MICRO / input.rarity_count.saturating_add(1),
        }
    }
}

/// Assertion-proximity guidance signal.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AssertionProximityGuidanceSignal;

impl GuidanceSignal for AssertionProximityGuidanceSignal {
    fn kind(&self) -> GuidanceSignalKind {
        GuidanceSignalKind::AssertionProximity
    }

    fn score(&self, input: GuidanceSignalInput) -> GuidanceScore {
        let Some(distance) = input.assertion_proximity_distance else {
            return GuidanceScore { micros: 0 };
        };
        GuidanceScore {
            micros: GUIDANCE_SCORE_ONE_MICRO / distance.saturating_add(1),
        }
    }
}

/// Fixed-point weight for one built-in guidance signal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GuidanceSignalWeight {
    /// Signal receiving this weight.
    pub signal: GuidanceSignalKind,
    /// Integer micro-weight used in deterministic weighted sums.
    pub weight_micros: u64,
}

/// Deterministic fixed-order guidance signal composition.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct GuidanceSignalComposition {
    pub(super) weights: Vec<GuidanceSignalWeight>,
}

impl GuidanceSignalComposition {
    /// Builds the default coverage-only guidance composition.
    #[must_use]
    pub fn coverage_only() -> Self {
        Self {
            weights: vec![GuidanceSignalWeight {
                signal: GuidanceSignalKind::Coverage,
                weight_micros: GUIDANCE_SCORE_ONE_MICRO,
            }],
        }
    }

    /// Builds a deterministic composition from `weights`.
    ///
    /// Weights are sorted by signal identity so authoring order cannot change the
    /// fixed-point accumulation order.
    #[must_use]
    pub fn new(weights: Vec<GuidanceSignalWeight>) -> Self {
        let mut weights = weights;
        weights.sort();
        Self { weights }
    }

    /// Returns the fixed ordered weights.
    #[must_use]
    pub fn weights(&self) -> &[GuidanceSignalWeight] {
        &self.weights
    }

    /// Scores `input` with a deterministic fixed-point weighted sum.
    #[must_use]
    pub fn score(&self, input: GuidanceSignalInput) -> GuidanceScore {
        let mut total = 0u128;
        for weight in &self.weights {
            let score = guidance_signal_score(weight.signal, input);
            total = total.saturating_add(
                u128::from(score.micros).saturating_mul(u128::from(weight.weight_micros)),
            );
        }
        GuidanceScore {
            micros: (total / u128::from(GUIDANCE_SCORE_ONE_MICRO)).min(u128::from(u64::MAX)) as u64,
        }
    }
}

/// Configuration for preemption branch generation.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreemptionBranchConfig {
    /// Node whose vCPU is preempted.
    pub node: NodeId,
    /// First eligible exact logical tick.
    pub deadline: SimInstant,
    /// Last eligible exact logical tick.
    pub horizon: SimInstant,
    /// Positive exact-tick stride between branches.
    pub step: u64,
    /// vCPU currently running before a switch branch.
    pub switch_from_vcpu: VcpuId,
    /// vCPU selected by a switch branch.
    pub switch_to_vcpu: VcpuId,
    /// Target vCPU for the interrupt.
    pub target_vcpu: VcpuId,
    /// Interrupt vector to deliver.
    pub irq: IrqVector,
}

impl PreemptionBranchConfig {
    pub(crate) fn has_bounded_domain(&self) -> bool {
        // Each exact tick yields a switch and an interrupt alternative.
        const MAX_PREEMPTION_BRANCH_SLOTS: u64 = 2_048;

        if self.step == 0 {
            return false;
        }
        self.horizon
            .ticks
            .checked_sub(self.deadline.ticks)
            .and_then(|span| (span / self.step).checked_add(1))
            .is_some_and(|slots| slots <= MAX_PREEMPTION_BRANCH_SLOTS)
    }
}

/// Result of preemption branch expansion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreemptionBranchRun {
    /// Typed scheduler opportunity that owns these alternatives.
    pub discovery: crucible_campaign::ChoiceDiscovery,
    /// Decisions considered for branching.
    pub decisions: Vec<Decision>,
    /// Reduced frontier report for the generated children.
    pub report: FrontierReductionReport,
    /// Replay-oracle-validated checkpoints for explored children and covered representatives.
    pub materialized: Vec<Checkpoint>,
}

/// Result of the guidance determinism source lint.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct GuidanceDeterminismLintReport {
    /// Forbidden floating-point ordering tokens found in the inspected source.
    pub forbidden_hits: Vec<String>,
}

impl GuidanceDeterminismLintReport {
    /// Returns whether the lint found no forbidden tokens.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.forbidden_hits.is_empty()
    }
}

/// One frontier expansion in a strategy-driven graph search.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SearchExpansion {
    /// Zero-based deterministic expansion sequence number.
    pub sequence: u64,
    /// Checkpoint expanded at this sequence number.
    pub frontier: ContentHash,
    /// Number of recorded decisions in `frontier`.
    pub depth: usize,
    /// Single-frontier search result produced for `frontier`.
    pub search: TemporalGraphSearch,
}

/// A failure discovered by a strategy-driven graph search.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SearchDiscoveredFailure {
    /// Configuration where the failure was observed.
    pub configuration: ContentHash,
    /// Stable failure fingerprint used for deterministic deduplication.
    pub fingerprint: ContentHash,
    /// Self-contained artifact captured when search discovered the failure.
    pub reproduction_artifact: FindingReproductionArtifact,
}

impl SearchDiscoveredFailure {
    /// Returns the self-contained artifact emitted by the search path.
    #[must_use]
    pub fn reproduction_artifact(&self) -> &FindingReproductionArtifact {
        &self.reproduction_artifact
    }
}
