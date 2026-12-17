//! Internal projection types, caches, candidate source profiles, and gap orderings.

use std::cmp::Ordering;

use num_bigint::BigUint;

use super::*;

pub(super) const PROJECTION_SCAN_PAGE_ITEMS: usize = 10_000;
pub(super) const MAX_STATIC_GENERATOR_CANDIDATES: usize = 512;
pub(super) const MAX_WEIGHTED_CATEGORICAL_REJECTION_DRAWS: u64 = 256;

pub(super) struct FiniteExpansionInputs {
    pub(super) requests: ContentId,
    pub(super) proposals: ContentId,
    pub(super) admissions: ContentId,
    pub(super) admitted_children: u64,
    pub(super) completed_visits: u64,
}

pub(super) struct BranchCreditedObservation {
    pub(super) observation: ObservationId,
    pub(super) edge: crate::BranchEdgeId,
    pub(super) coverage: crate::CoverageProjectionId,
    pub(super) properties: crate::PropertyVerdictSetId,
}

pub(super) struct BranchEdgeVisitEvidence {
    pub(super) statistics: crate::BranchEdgeVisitStatistics,
    pub(super) prior_weights: BTreeMap<crate::BranchEdgeId, u64>,
    pub(super) observations: Vec<BranchCreditedObservation>,
}

#[derive(Default)]
pub(super) struct BranchCoverageGuidance {
    pub(super) novelty_events: BTreeMap<crate::BranchEdgeId, u64>,
    pub(super) rarity_weights: BTreeMap<crate::BranchEdgeId, u64>,
}

#[derive(Clone, Copy)]
pub(super) struct AttemptProposalPrior {
    pub(super) admission_ordinal: AdmissionOrdinal,
    pub(super) raw_weight: u64,
    pub(super) cause: BranchRequestCause,
}

#[derive(Default)]
pub(in crate::repository) struct PlannerCandidateProjectionCache {
    pub(super) requests: BTreeMap<BranchRequestId, Arc<BranchRequest>>,
    pub(super) domains: BTreeMap<crate::ChoiceDomainId, Arc<ChoiceDomain>>,
    pub(super) domain_bytes: usize,
    pub(super) prospective_priors:
        BTreeMap<(crate::BranchPointId, u64), crate::exploration::BranchProspectivePriorBasis>,
    pub(super) prior_normalization_visits: usize,
}

#[derive(Default)]
pub(super) struct BranchEdgeProjectionWork {
    pub(super) total_credits: u64,
    pub(super) evidence_bytes: usize,
    pub(super) prior_cache: BTreeMap<AttemptId, AttemptProposalPrior>,
    pub(super) prior_request_cache: BTreeMap<BranchRequestId, Arc<BranchRequest>>,
    pub(super) charged_prior_records: BTreeSet<ContentId>,
}

pub(super) fn execution_basis_is_guidance_eligible(
    policy: &crate::CampaignPolicy,
    cause: BranchRequestCause,
) -> bool {
    !matches!(
        cause,
        BranchRequestCause::Operator(_) | BranchRequestCause::Debugger(_)
    ) || matches!(
        policy.intervention_learning_policy(),
        crate::InterventionLearningPolicy::IncludeInGuidance
    )
}

pub(super) type BranchFindingEvents =
    BTreeMap<crate::BranchEdgeId, BTreeMap<crate::FindingKind, u64>>;
pub(super) type BranchPointFindingEvents = BTreeMap<crate::BranchPointId, BranchFindingEvents>;
pub(super) type BranchObjectiveRewards =
    BTreeMap<crate::BranchPointId, BTreeMap<crate::BranchEdgeId, i64>>;

pub(super) struct MixtureComponentState {
    pub(super) values: Vec<ChoiceValue>,
    pub(super) cursor: usize,
    pub(super) weight: u64,
}

pub(in crate::repository) struct ContinuationProgress {
    pub(super) profile: CandidateSourceProfile,
    pub(super) proposed: u64,
    pub(super) pending: bool,
    pub(super) next_candidate: Option<ChoiceValue>,
}

/// One exact active-policy binding for feedback-sensitive candidate selection.
#[derive(Clone, Copy)]
pub(in crate::repository) struct CandidateFeedbackProjection<'a> {
    pub(super) policy: crate::CampaignPolicyId,
    pub(super) projection: &'a crate::BranchPuctProjection,
}

impl<'a> CandidateFeedbackProjection<'a> {
    /// Binds an owner-built projection to the policy of its source snapshot.
    pub(in crate::repository) const fn new(
        policy: crate::CampaignPolicyId,
        projection: &'a crate::BranchPuctProjection,
    ) -> Self {
        Self { policy, projection }
    }
}

/// Snapshot roots and optional feedback needed to reproduce one candidate.
pub(in crate::repository) struct CandidateEnumerationBasis<'a> {
    pub(super) view: CandidateViewRoots,
    pub(super) completed_visits: u64,
    pub(super) additional_previous: &'a [Proposal],
    pub(super) feedback_projection: Option<CandidateFeedbackProjection<'a>>,
}

impl<'a> CandidateEnumerationBasis<'a> {
    /// Builds one enumeration basis without an in-flight proposal overlay.
    pub(in crate::repository) const fn new(
        view: CandidateViewRoots,
        completed_visits: u64,
    ) -> Self {
        Self {
            view,
            completed_visits,
            additional_previous: &[],
            feedback_projection: None,
        }
    }

    /// Adds proposals already validated in the same atomic owner transition.
    pub(in crate::repository) const fn with_additional_previous(
        mut self,
        additional_previous: &'a [Proposal],
    ) -> Self {
        self.additional_previous = additional_previous;
        self
    }

    /// Adds the exact active-policy projection used by progressive implementation 16.
    pub(in crate::repository) const fn with_feedback(
        mut self,
        feedback_projection: Option<CandidateFeedbackProjection<'a>>,
    ) -> Self {
        self.feedback_projection = feedback_projection;
        self
    }
}

#[derive(Clone, Copy)]
pub(in crate::repository) struct CandidateViewRoots {
    pub(super) exploration: ContentId,
    pub(super) observations: ContentId,
    pub(super) corpus: ContentId,
    pub(super) accounting: ContentId,
    pub(super) progress_basis: ContinuationProgressBasis,
}

#[derive(Clone, Copy)]
pub(in crate::repository) enum ContinuationProgressBasis {
    Unavailable,
    Indexed(ContentId),
    UnpublishedAccounting,
}

impl CandidateViewRoots {
    pub(in crate::repository) const fn from_roots(roots: crate::CampaignRoots) -> Self {
        Self {
            exploration: roots.exploration,
            observations: roots.observations,
            corpus: roots.corpus,
            accounting: roots.accounting,
            progress_basis: ContinuationProgressBasis::Unavailable,
        }
    }

    pub(in crate::repository) const fn new(
        exploration: ContentId,
        observations: ContentId,
        corpus: ContentId,
        accounting: ContentId,
    ) -> Self {
        Self {
            exploration,
            observations,
            corpus,
            accounting,
            progress_basis: ContinuationProgressBasis::Unavailable,
        }
    }

    pub(in crate::repository) const fn with_request_admissions(mut self, root: ContentId) -> Self {
        self.progress_basis = ContinuationProgressBasis::Indexed(root);
        self
    }

    pub(in crate::repository) const fn with_unpublished_accounting(mut self) -> Self {
        self.progress_basis = ContinuationProgressBasis::UnpublishedAccounting;
        self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::repository) enum CandidateSourceProfile {
    Static {
        count: u64,
        exhausts_domain: bool,
    },
    ProgressiveInteger {
        count: u64,
        initial_count: u64,
        feedback_interval: u64,
        exhausts_domain: bool,
    },
    CorpusMutation,
}

impl CandidateSourceProfile {
    pub(in crate::repository) const fn count(self) -> Option<u64> {
        match self {
            Self::Static { count, .. } | Self::ProgressiveInteger { count, .. } => Some(count),
            Self::CorpusMutation => None,
        }
    }

    pub(super) fn available_count(
        self,
        completed_visits: u64,
    ) -> Result<u64, CampaignRepositoryError> {
        match self {
            Self::Static { count, .. } => Ok(count),
            Self::ProgressiveInteger {
                count,
                initial_count,
                feedback_interval,
                ..
            } => initial_count
                .checked_add(completed_visits / feedback_interval)
                .map(|available| available.min(count))
                .ok_or_else(|| integrity("progressive-generator-availability-overflow")),
            Self::CorpusMutation => Err(integrity(
                "corpus-mutation-availability-requires-candidate-view",
            )),
        }
    }

    pub(super) fn required_visits(
        self,
        proposed: u64,
    ) -> Result<Option<u64>, CampaignRepositoryError> {
        let Self::ProgressiveInteger {
            initial_count,
            feedback_interval,
            ..
        } = self
        else {
            return Ok(None);
        };
        if proposed < initial_count {
            return Ok(None);
        }
        proposed
            .checked_sub(initial_count)
            .and_then(|refinements| refinements.checked_add(1))
            .and_then(|refinements| refinements.checked_mul(feedback_interval))
            .map(Some)
            .ok_or_else(|| integrity("progressive-generator-feedback-threshold-overflow"))
    }

    pub(super) const fn exhausts_at_count(self) -> bool {
        match self {
            Self::Static {
                exhausts_domain, ..
            } => exhausts_domain,
            Self::ProgressiveInteger {
                exhausts_domain, ..
            } => exhausts_domain,
            Self::CorpusMutation => false,
        }
    }

    pub(in crate::repository) const fn requires_feedback_index(self) -> bool {
        matches!(self, Self::ProgressiveInteger { .. } | Self::CorpusMutation)
    }

    pub(in crate::repository) const fn scores_intervals(self) -> bool {
        matches!(self, Self::ProgressiveInteger { .. })
    }

    pub(in crate::repository) const fn scores_interval_at(self, ordinal: u64) -> bool {
        matches!(
            self,
            Self::ProgressiveInteger {
                initial_count,
                ..
            } if ordinal > initial_count
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RefinementGap {
    pub(super) lower: u128,
    pub(super) upper: u128,
}

impl RefinementGap {
    pub(super) const fn len(self) -> u128 {
        self.upper - self.lower + 1
    }
}

impl Ord for RefinementGap {
    fn cmp(&self, other: &Self) -> Ordering {
        self.len()
            .cmp(&other.len())
            .then_with(|| other.lower.cmp(&self.lower))
    }
}

impl PartialOrd for RefinementGap {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Retains one endpoint-mean difference as an unreduced exact rational.
pub(super) struct ExactMeanDiscontinuity {
    pub(super) numerator: u128,
    pub(super) denominator: u128,
}

#[derive(Clone, Copy)]
pub(super) struct FeedbackEndpoint {
    pub(super) edge: Option<crate::BranchEdgeId>,
    pub(super) score_micros: i64,
}

impl Ord for ExactMeanDiscontinuity {
    fn cmp(&self, other: &Self) -> Ordering {
        // The projection bounds keep every operand small, while `BigUint`
        // keeps cross multiplication exact without adding a hidden overflow
        // condition to the language-neutral interval order.
        (BigUint::from(self.numerator) * BigUint::from(other.denominator))
            .cmp(&(BigUint::from(other.numerator) * BigUint::from(self.denominator)))
    }
}

impl PartialOrd for ExactMeanDiscontinuity {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct FeedbackRefinementGap {
    pub(super) gap: RefinementGap,
    pub(super) rarity_discontinuity: ExactMeanDiscontinuity,
    pub(super) finding_discontinuity: ExactMeanDiscontinuity,
    pub(super) novelty_discontinuity: ExactMeanDiscontinuity,
    pub(super) objective_discontinuity: ExactMeanDiscontinuity,
    pub(super) producer_landmarks: usize,
    pub(super) endpoint_score_delta: u64,
}

impl Ord for FeedbackRefinementGap {
    fn cmp(&self, other: &Self) -> Ordering {
        self.rarity_discontinuity
            .cmp(&other.rarity_discontinuity)
            .then_with(|| self.finding_discontinuity.cmp(&other.finding_discontinuity))
            .then_with(|| self.novelty_discontinuity.cmp(&other.novelty_discontinuity))
            .then_with(|| {
                self.objective_discontinuity
                    .cmp(&other.objective_discontinuity)
            })
            .then_with(|| self.producer_landmarks.cmp(&other.producer_landmarks))
            .then_with(|| self.endpoint_score_delta.cmp(&other.endpoint_score_delta))
            .then_with(|| self.gap.len().cmp(&other.gap.len()))
            .then_with(|| other.gap.lower.cmp(&self.gap.lower))
    }
}

impl PartialOrd for FeedbackRefinementGap {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
