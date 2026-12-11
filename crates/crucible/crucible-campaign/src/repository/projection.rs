//! Owner-recomputed, snapshot-bound campaign projection pages.

use std::collections::BinaryHeap;

use super::*;
use crate::{ChoiceValue, IntegerDomain, IntegerRepresentation, IntegerValue};

mod beam;
mod branch;
mod candidate_generation;
mod feedback;
mod frontier_view;
mod types;

pub(super) use beam::BeamProjectionCacheEntry;
pub(super) use candidate_generation::*;
use types::*;
pub(super) use types::{
    CandidateEnumerationBasis, CandidateFeedbackProjection, CandidateSourceProfile,
    CandidateViewRoots, ContinuationProgress, ContinuationProgressBasis,
    PlannerCandidateProjectionCache,
};

impl CampaignRepository {
    #[cfg(test)]
    pub(super) fn initial_continuation_state(
        &self,
        request: &BranchRequest,
    ) -> Result<crate::ContinuationState, CampaignRepositoryError> {
        let domain = self.read_choice_domain(request.domain().content_id())?;
        Ok(match self.candidate_source_profile(request, &domain)? {
            Some(CandidateSourceProfile::CorpusMutation) | None => crate::ContinuationState::Open,
            Some(_) => crate::ContinuationState::Ready,
        })
    }

    pub(super) fn initial_continuation_state_at(
        &self,
        request: &BranchRequest,
        view: CandidateViewRoots,
    ) -> Result<crate::ContinuationState, CampaignRepositoryError> {
        let domain = self.read_choice_domain(request.domain().content_id())?;
        let Some(profile) = self.candidate_source_profile(request, &domain)? else {
            return Ok(crate::ContinuationState::Open);
        };
        if profile != CandidateSourceProfile::CorpusMutation {
            return Ok(crate::ContinuationState::Ready);
        }
        let completed_visits =
            self.branch_completed_visits(view.observations, request.branch_point())?;
        continuation_state_after_progress(
            profile,
            0,
            false,
            self.corpus_mutation_next_candidate(request, &domain, view, 1)?
                .is_some(),
            request.budget().maximum_proposals(),
            completed_visits,
        )
    }

    pub(super) fn candidate_source_profile(
        &self,
        request: &BranchRequest,
        domain: &ChoiceDomain,
    ) -> Result<Option<CandidateSourceProfile>, CampaignRepositoryError> {
        if let Some(count) = self.static_candidate_count(request, domain)? {
            let proposal_budget_covers_domain =
                domain.cardinality() <= u128::from(request.budget().maximum_proposals());
            let modeled_source = matches!(request.source(), CandidateSource::ModeledGenerated(_));
            let budget_bounded_generator = if let Some(generator) = request.source().generator() {
                let spec = self.read_generator(generator.content_id())?;
                matches!(
                    (domain, spec.algorithm(), spec.implementation_version()),
                    (
                        ChoiceDomain::Integer(_),
                        CandidateGeneratorAlgorithm::All,
                        crate::STATIC_ALL_GENERATOR_IMPLEMENTATION_VERSION
                    ) | (
                        ChoiceDomain::Group(_),
                        CandidateGeneratorAlgorithm::GroupProgressive { .. },
                        crate::GROUP_PROGRESSIVE_GENERATOR_IMPLEMENTATION_VERSION
                    )
                )
            } else {
                false
            };
            let exhausts_domain =
                if matches!(domain, ChoiceDomain::Group(_)) && budget_bounded_generator {
                    false
                } else {
                    (!modeled_source && !budget_bounded_generator) || proposal_budget_covers_domain
                };
            return Ok(Some(CandidateSourceProfile::Static {
                count,
                exhausts_domain,
            }));
        }
        let Some(generator) = request.source().generator() else {
            return Ok(None);
        };
        let spec = self.read_generator(generator.content_id())?;
        if let (
            CandidateGeneratorAlgorithm::MutateNearCorpus { maximum_distance },
            crate::CORPUS_MUTATION_GENERATOR_IMPLEMENTATION_VERSION,
            ChoiceDomain::Integer(_),
        ) = (spec.algorithm(), spec.implementation_version(), domain)
        {
            if *maximum_distance > crate::CORPUS_MUTATION_GENERATOR_MAX_DISTANCE {
                return Err(integrity("corpus-mutation-generator-distance-limit"));
            }
            if request.budget().maximum_proposals() > crate::CORPUS_MUTATION_GENERATOR_MAX_PROPOSALS
            {
                return Err(integrity("corpus-mutation-generator-proposal-limit"));
            }
            return Ok(Some(CandidateSourceProfile::CorpusMutation));
        }
        if matches!(
            (spec.algorithm(), spec.implementation_version(), domain),
            (
                CandidateGeneratorAlgorithm::MutateNearCorpus { .. },
                crate::CORPUS_MUTATION_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Boolean(_) | ChoiceDomain::Discrete(_),
            )
        ) {
            return Err(integrity("candidate-generator-domain-family-mismatch"));
        }

        let (
            CandidateGeneratorAlgorithm::ProgressiveInteger {
                initial_strata,
                feedback_interval,
            },
            crate::PROGRESSIVE_INTEGER_GENERATOR_IMPLEMENTATION_VERSION,
            ChoiceDomain::Integer(integer),
        ) = (spec.algorithm(), spec.implementation_version(), domain)
        else {
            return Ok(None);
        };
        if *initial_strata > crate::PROGRESSIVE_INTEGER_GENERATOR_MAX_INITIAL_STRATA {
            return Err(integrity("progressive-generator-initial-strata-limit"));
        }
        if request.budget().maximum_proposals() > crate::PROGRESSIVE_INTEGER_GENERATOR_MAX_PROPOSALS
        {
            return Err(integrity("progressive-generator-proposal-limit"));
        }

        let budget = request.budget().maximum_proposals();
        let cardinality = integer.cardinality();
        let count = u64::try_from(cardinality.min(u128::from(budget)))
            .map_err(|_| integrity("candidate-source-cardinality-overflow"))?;
        let initial_count = count.min(u64::from(*initial_strata));
        count
            .checked_sub(initial_count)
            .and_then(|refinements| refinements.checked_mul(*feedback_interval))
            .ok_or_else(|| integrity("progressive-generator-feedback-threshold-overflow"))?;
        Ok(Some(CandidateSourceProfile::ProgressiveInteger {
            count,
            initial_count,
            feedback_interval: *feedback_interval,
            exhausts_domain: cardinality <= u128::from(budget),
        }))
    }

    /// Resolves the exact cardinality of a history-independent source.
    ///
    /// `None` means that the source requires a generator owner with cursor or
    /// feedback semantics that this repository checkpoint does not implement.
    pub(super) fn static_candidate_count(
        &self,
        request: &BranchRequest,
        domain: &ChoiceDomain,
    ) -> Result<Option<u64>, CampaignRepositoryError> {
        if matches!(
            request.source(),
            CandidateSource::StatisticalFinite(_) | CandidateSource::StatisticalSmc(_)
        ) {
            return Ok(Some(1));
        }
        if let Some(values) = request.source().finite_values() {
            return u64::try_from(values.len())
                .map(Some)
                .map_err(|_| integrity("candidate-source-cardinality-overflow"));
        }

        let generator = request
            .source()
            .generator()
            .ok_or_else(|| integrity("candidate-source-kind-is-invalid"))?;
        let spec = self.read_generator(generator.content_id())?;
        match (spec.algorithm(), spec.implementation_version(), domain) {
            (
                CandidateGeneratorAlgorithm::All,
                crate::STATIC_ALL_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Boolean(_),
            ) => Ok(Some(2)),
            (
                CandidateGeneratorAlgorithm::All,
                crate::STATIC_ALL_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Discrete(discrete),
            ) => u64::try_from(discrete.alternatives().len())
                .map(Some)
                .map_err(|_| integrity("candidate-source-cardinality-overflow")),
            (
                CandidateGeneratorAlgorithm::All,
                crate::STATIC_ALL_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Group(group),
            ) => match group.domain() {
                crate::ChoiceGroupDomain::Finite { tuples, .. } => u64::try_from(tuples.len())
                    .map(Some)
                    .map_err(|_| integrity("candidate-source-cardinality-overflow")),
                crate::ChoiceGroupDomain::Cartesian { .. } => Err(integrity(
                    "Cartesian group requires a bounded group generator",
                )),
            },
            (
                CandidateGeneratorAlgorithm::GroupProgressive { maximum_proposals },
                crate::GROUP_PROGRESSIVE_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Group(group),
            ) if group.supports_progressive_generation(*maximum_proposals) => Ok(Some(
                u64::from(*maximum_proposals).min(request.budget().maximum_proposals()),
            )),
            (
                CandidateGeneratorAlgorithm::WeightedCategorical { weights },
                crate::WEIGHTED_CATEGORICAL_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Discrete(discrete),
            ) => u64::try_from(
                self.weighted_categorical_candidates(request, discrete, weights)?
                    .len(),
            )
            .map(Some)
            .map_err(|_| integrity("candidate-source-cardinality-overflow")),
            (
                CandidateGeneratorAlgorithm::OrderedMixture { components },
                crate::ORDERED_MIXTURE_GENERATOR_IMPLEMENTATION_VERSION,
                _,
            ) => self
                .ordered_mixture_candidates(request, domain, components)?
                .map(|candidates| {
                    u64::try_from(candidates.len())
                        .map_err(|_| integrity("candidate-source-cardinality-overflow"))
                })
                .transpose(),
            (
                CandidateGeneratorAlgorithm::All,
                crate::STATIC_ALL_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Integer(integer),
            ) => u64::try_from(
                integer
                    .cardinality()
                    .min(u128::from(request.budget().maximum_proposals())),
            )
            .map(Some)
            .map_err(|_| integrity("candidate-source-cardinality-overflow")),
            (
                CandidateGeneratorAlgorithm::WeightedCategorical { .. },
                crate::WEIGHTED_CATEGORICAL_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Boolean(_) | ChoiceDomain::Integer(_),
            )
            | (
                CandidateGeneratorAlgorithm::BoundaryInteger,
                crate::BOUNDARY_INTEGER_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Boolean(_) | ChoiceDomain::Discrete(_),
            )
            | (
                CandidateGeneratorAlgorithm::StratifiedInteger { .. },
                crate::STRATIFIED_INTEGER_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Boolean(_) | ChoiceDomain::Discrete(_),
            )
            | (
                CandidateGeneratorAlgorithm::LogInteger { .. },
                crate::LOG_INTEGER_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Boolean(_) | ChoiceDomain::Discrete(_),
            )
            | (
                CandidateGeneratorAlgorithm::PermutedInteger,
                crate::PERMUTED_INTEGER_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Boolean(_) | ChoiceDomain::Discrete(_),
            ) => Err(integrity("candidate-generator-domain-family-mismatch")),
            (
                CandidateGeneratorAlgorithm::BoundaryInteger,
                crate::BOUNDARY_INTEGER_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Integer(integer),
            ) => u64::try_from(self.boundary_integer_candidates(request, integer)?.len())
                .map(Some)
                .map_err(|_| integrity("candidate-source-cardinality-overflow")),
            (
                CandidateGeneratorAlgorithm::StratifiedInteger { strata },
                crate::STRATIFIED_INTEGER_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Integer(integer),
            ) => stratified_integer_candidate_count(*strata, integer).map(Some),
            (
                CandidateGeneratorAlgorithm::LogInteger { base },
                crate::LOG_INTEGER_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Integer(integer),
            ) => u64::try_from(log_integer_candidates(*base, integer)?.len())
                .map(Some)
                .map_err(|_| integrity("candidate-source-cardinality-overflow")),
            (
                CandidateGeneratorAlgorithm::PermutedInteger,
                crate::PERMUTED_INTEGER_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Integer(integer),
            ) if matches!(request.source(), CandidateSource::ModeledGenerated(_)) => {
                modeled_uniform_integer_candidate_count(request, integer).map(Some)
            }
            _ => Ok(None),
        }
    }

    /// Resolves one one-based candidate ordinal from a history-independent source.
    pub(super) fn static_candidate_at(
        &self,
        request: &BranchRequest,
        domain: &ChoiceDomain,
        ordinal: u64,
    ) -> Result<Option<ChoiceValue>, CampaignRepositoryError> {
        if ordinal == 0 {
            return Err(integrity("proposal-ordinal-is-not-canonical"));
        }
        if let CandidateSource::StatisticalFinite(source) = request.source() {
            if ordinal != 1 {
                return Err(integrity("proposal-ordinal-exceeds-source-cardinality"));
            }
            let BranchRequestCause::Planner(invocation_id) = request.cause() else {
                return Err(integrity("statistical-request-cause-is-not-planner"));
            };
            let invocation = self.load_planner_invocation(invocation_id)?;
            let policy = self.read_policy(invocation.policy().content_id())?;
            let design = policy
                .statistical_sampling_design()
                .ok_or_else(|| integrity("statistical-policy-lacks-sampling-design"))?;
            let draw_plan = design
                .draw(source.coordinate())
                .ok_or_else(|| integrity("statistical-request-coordinate-is-not-planned"))?;
            let distribution = design
                .distributions()
                .get(&draw_plan.model())
                .ok_or_else(|| integrity("statistical-request-model-is-not-planned"))?;
            if source.model() != draw_plan.model()
                || source.target_masses() != distribution.target_masses()
                || source.proposal_masses() != distribution.proposal_masses()
            {
                return Err(integrity("statistical-request-distribution-mismatch"));
            }
            let draw = weighted_categorical_draw(
                invocation.policy().content_id().digest(),
                source.coordinate(),
                u128::from(source.proposal_total()),
            )?;
            let mut cumulative = 0_u128;
            for (value, mass) in source.proposal_masses() {
                cumulative = cumulative
                    .checked_add(u128::from(*mass))
                    .ok_or_else(|| integrity("statistical-proposal-mass-sum-overflow"))?;
                if draw < cumulative {
                    return Ok(Some(value.clone()));
                }
            }
            return Err(integrity("statistical-proposal-draw-is-out-of-range"));
        }
        if let CandidateSource::StatisticalSmc(source) = request.source() {
            if ordinal != 1 {
                return Err(integrity("proposal-ordinal-exceeds-source-cardinality"));
            }
            let BranchRequestCause::Planner(invocation_id) = request.cause() else {
                return Err(integrity("SMC request cause is not a planner"));
            };
            let invocation = self.load_planner_invocation(invocation_id)?;
            let policy = self.read_policy(invocation.policy().content_id())?;
            let design = policy
                .sequential_monte_carlo_design()
                .ok_or_else(|| integrity("SMC policy lacks a design"))?;
            let stage = design
                .stage(source.stage())
                .ok_or_else(|| integrity("SMC request stage is not planned"))?;
            let distribution = design
                .distributions()
                .get(&stage.selector().model())
                .ok_or_else(|| integrity("SMC request model is not planned"))?;
            if source.model() != stage.selector().model()
                || source.target_masses() != distribution.target_masses()
                || source.proposal_masses() != distribution.proposal_masses()
            {
                return Err(integrity("SMC request distribution mismatch"));
            }
            let draw = smc_weighted_categorical_draw(
                invocation.policy().content_id().digest(),
                source.stage(),
                source.slot(),
                u128::from(source.proposal_total()),
            )?;
            let mut cumulative = 0_u128;
            for (value, mass) in source.proposal_masses() {
                cumulative = cumulative
                    .checked_add(u128::from(*mass))
                    .ok_or_else(|| integrity("SMC proposal mass sum overflow"))?;
                if draw < cumulative {
                    return Ok(Some(value.clone()));
                }
            }
            return Err(integrity("SMC proposal draw is out of range"));
        }
        if let Some(values) = request.source().finite_values() {
            return values
                .iter()
                .nth(candidate_index(ordinal)?)
                .cloned()
                .map(Some)
                .ok_or_else(|| integrity("proposal-ordinal-exceeds-source-cardinality"));
        }

        let generator = request
            .source()
            .generator()
            .ok_or_else(|| integrity("candidate-source-kind-is-invalid"))?;
        let spec = self.read_generator(generator.content_id())?;
        match (spec.algorithm(), spec.implementation_version(), domain) {
            (
                CandidateGeneratorAlgorithm::All,
                crate::STATIC_ALL_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Boolean(_),
            ) => match ordinal {
                1 => Ok(Some(ChoiceValue::Boolean(false))),
                2 => Ok(Some(ChoiceValue::Boolean(true))),
                _ => Err(integrity("proposal-ordinal-exceeds-source-cardinality")),
            },
            (
                CandidateGeneratorAlgorithm::All,
                crate::STATIC_ALL_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Discrete(discrete),
            ) => discrete
                .alternatives()
                .keys()
                .nth(candidate_index(ordinal)?)
                .copied()
                .map(ChoiceValue::Discrete)
                .map(Some)
                .ok_or_else(|| integrity("proposal-ordinal-exceeds-source-cardinality")),
            (
                CandidateGeneratorAlgorithm::All,
                crate::STATIC_ALL_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Group(group),
            ) => match group.domain() {
                crate::ChoiceGroupDomain::Finite { tuples, .. } => tuples
                    .iter()
                    .nth(candidate_index(ordinal)?)
                    .cloned()
                    .map(|tuple| group.select(tuple).map(ChoiceValue::Group))
                    .transpose()?
                    .map(Some)
                    .ok_or_else(|| integrity("proposal-ordinal-exceeds-source-cardinality")),
                crate::ChoiceGroupDomain::Cartesian { .. } => Err(integrity(
                    "Cartesian group requires a bounded group generator",
                )),
            },
            (
                CandidateGeneratorAlgorithm::GroupProgressive { maximum_proposals },
                crate::GROUP_PROGRESSIVE_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Group(group),
            ) => group
                .progressive_candidate(ordinal, *maximum_proposals)
                .map(ChoiceValue::Group)
                .map(Some)
                .map_err(Into::into),
            (
                CandidateGeneratorAlgorithm::All,
                crate::STATIC_ALL_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Integer(integer),
            ) => integer_candidate_at_offset(integer, u128::from(ordinal - 1))
                .map(ChoiceValue::Integer)
                .map(Some),
            (
                CandidateGeneratorAlgorithm::WeightedCategorical { weights },
                crate::WEIGHTED_CATEGORICAL_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Discrete(discrete),
            ) => self
                .weighted_categorical_candidates(request, discrete, weights)?
                .get(candidate_index(ordinal)?)
                .copied()
                .map(ChoiceValue::Discrete)
                .map(Some)
                .ok_or_else(|| integrity("proposal-ordinal-exceeds-source-cardinality")),
            (
                CandidateGeneratorAlgorithm::OrderedMixture { components },
                crate::ORDERED_MIXTURE_GENERATOR_IMPLEMENTATION_VERSION,
                _,
            ) => self
                .ordered_mixture_candidates(request, domain, components)?
                .ok_or_else(|| integrity("generated-proposal-owner-is-not-implemented"))?
                .get(candidate_index(ordinal)?)
                .cloned()
                .map(Some)
                .ok_or_else(|| integrity("proposal-ordinal-exceeds-source-cardinality")),
            (
                CandidateGeneratorAlgorithm::WeightedCategorical { .. },
                crate::WEIGHTED_CATEGORICAL_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Boolean(_) | ChoiceDomain::Integer(_),
            )
            | (
                CandidateGeneratorAlgorithm::BoundaryInteger,
                crate::BOUNDARY_INTEGER_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Boolean(_) | ChoiceDomain::Discrete(_),
            )
            | (
                CandidateGeneratorAlgorithm::StratifiedInteger { .. },
                crate::STRATIFIED_INTEGER_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Boolean(_) | ChoiceDomain::Discrete(_),
            )
            | (
                CandidateGeneratorAlgorithm::LogInteger { .. },
                crate::LOG_INTEGER_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Boolean(_) | ChoiceDomain::Discrete(_),
            )
            | (
                CandidateGeneratorAlgorithm::PermutedInteger,
                crate::PERMUTED_INTEGER_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Boolean(_) | ChoiceDomain::Discrete(_),
            ) => Err(integrity("candidate-generator-domain-family-mismatch")),
            (
                CandidateGeneratorAlgorithm::BoundaryInteger,
                crate::BOUNDARY_INTEGER_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Integer(integer),
            ) => self
                .boundary_integer_candidates(request, integer)?
                .get(candidate_index(ordinal)?)
                .copied()
                .map(ChoiceValue::Integer)
                .map(Some)
                .ok_or_else(|| integrity("proposal-ordinal-exceeds-source-cardinality")),
            (
                CandidateGeneratorAlgorithm::StratifiedInteger { strata },
                crate::STRATIFIED_INTEGER_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Integer(integer),
            ) => stratified_integer_candidate(*strata, integer, ordinal)
                .map(ChoiceValue::Integer)
                .map(Some),
            (
                CandidateGeneratorAlgorithm::LogInteger { base },
                crate::LOG_INTEGER_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Integer(integer),
            ) => log_integer_candidates(*base, integer)?
                .get(candidate_index(ordinal)?)
                .copied()
                .map(ChoiceValue::Integer)
                .map(Some)
                .ok_or_else(|| integrity("proposal-ordinal-exceeds-source-cardinality")),
            (
                CandidateGeneratorAlgorithm::PermutedInteger,
                crate::PERMUTED_INTEGER_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Integer(integer),
            ) if matches!(request.source(), CandidateSource::ModeledGenerated(_)) => {
                modeled_uniform_integer_candidate(request, integer, ordinal)
                    .map(ChoiceValue::Integer)
                    .map(Some)
            }
            _ => Ok(None),
        }
    }

    /// Resolves one bounded prefix without repeating source traversal or generation.
    pub(super) fn static_candidate_prefix(
        &self,
        request: &BranchRequest,
        domain: &ChoiceDomain,
        limit: u64,
    ) -> Result<Vec<ChoiceValue>, CampaignRepositoryError> {
        let limit = usize::try_from(limit)
            .map_err(|_| integrity("static-candidate-prefix-limit-overflow"))?;
        if matches!(
            request.source(),
            CandidateSource::StatisticalFinite(_) | CandidateSource::StatisticalSmc(_)
        ) {
            return if limit == 0 {
                Ok(Vec::new())
            } else {
                self.static_candidate_at(request, domain, 1)?
                    .map(|value| vec![value])
                    .ok_or_else(|| integrity("statistical-proposal-draw-is-missing"))
            };
        }
        if let Some(values) = request.source().finite_values() {
            return Ok(values.iter().take(limit).cloned().collect());
        }

        let generator = request
            .source()
            .generator()
            .ok_or_else(|| integrity("candidate-source-kind-is-invalid"))?;
        let spec = self.read_generator(generator.content_id())?;
        let ordinals = || {
            u64::try_from(limit)
                .map(|limit| 1..=limit)
                .map_err(|_| integrity("static-candidate-prefix-limit-overflow"))
        };
        let candidates = match (spec.algorithm(), spec.implementation_version(), domain) {
            (
                CandidateGeneratorAlgorithm::All,
                crate::STATIC_ALL_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Boolean(_),
            ) => [ChoiceValue::Boolean(false), ChoiceValue::Boolean(true)]
                .into_iter()
                .take(limit)
                .collect(),
            (
                CandidateGeneratorAlgorithm::All,
                crate::STATIC_ALL_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Discrete(discrete),
            ) => discrete
                .alternatives()
                .keys()
                .take(limit)
                .copied()
                .map(ChoiceValue::Discrete)
                .collect(),
            (
                CandidateGeneratorAlgorithm::All,
                crate::STATIC_ALL_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Integer(integer),
            ) => ordinals()?
                .map(|ordinal| {
                    integer_candidate_at_offset(integer, u128::from(ordinal - 1))
                        .map(ChoiceValue::Integer)
                })
                .collect::<Result<Vec<_>, _>>()?,
            (
                CandidateGeneratorAlgorithm::WeightedCategorical { weights },
                crate::WEIGHTED_CATEGORICAL_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Discrete(discrete),
            ) => self
                .weighted_categorical_candidates(request, discrete, weights)?
                .into_iter()
                .take(limit)
                .map(ChoiceValue::Discrete)
                .collect(),
            (
                CandidateGeneratorAlgorithm::OrderedMixture { components },
                crate::ORDERED_MIXTURE_GENERATOR_IMPLEMENTATION_VERSION,
                _,
            ) => self
                .ordered_mixture_candidates(request, domain, components)?
                .ok_or_else(|| integrity("generated-proposal-owner-is-not-implemented"))?
                .into_iter()
                .take(limit)
                .collect(),
            (
                CandidateGeneratorAlgorithm::BoundaryInteger,
                crate::BOUNDARY_INTEGER_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Integer(integer),
            ) => self
                .boundary_integer_candidates(request, integer)?
                .into_iter()
                .take(limit)
                .map(ChoiceValue::Integer)
                .collect(),
            (
                CandidateGeneratorAlgorithm::StratifiedInteger { strata },
                crate::STRATIFIED_INTEGER_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Integer(integer),
            ) => ordinals()?
                .map(|ordinal| {
                    stratified_integer_candidate(*strata, integer, ordinal)
                        .map(ChoiceValue::Integer)
                })
                .collect::<Result<Vec<_>, _>>()?,
            (
                CandidateGeneratorAlgorithm::LogInteger { base },
                crate::LOG_INTEGER_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Integer(integer),
            ) => log_integer_candidates(*base, integer)?
                .into_iter()
                .take(limit)
                .map(ChoiceValue::Integer)
                .collect(),
            (
                CandidateGeneratorAlgorithm::PermutedInteger,
                crate::PERMUTED_INTEGER_GENERATOR_IMPLEMENTATION_VERSION,
                ChoiceDomain::Integer(integer),
            ) if matches!(request.source(), CandidateSource::ModeledGenerated(_)) => ordinals()?
                .map(|ordinal| {
                    modeled_uniform_integer_candidate(request, integer, ordinal)
                        .map(ChoiceValue::Integer)
                })
                .collect::<Result<Vec<_>, _>>()?,
            _ => return Err(integrity("static-candidate-prefix-is-not-implemented")),
        };
        Ok(candidates)
    }
}
