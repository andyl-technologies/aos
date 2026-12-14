//! Owner-recomputed SMC generation records and stage derivation.

use std::collections::BTreeMap;

use crate::codec::{self, Canonical, Decoder, Encoder};
use crate::{
    CampaignCodecError, CampaignHash, CampaignPolicyId, CampaignSeed, SequentialMonteCarloDesign,
    SmcOpportunitySelector, StatisticalEstimateReport, StatisticalGenerationId,
    StatisticalRational,
};

use super::MAX_SMC_PARTICLES;
use super::particle::{StatisticalParticleOutcome, StatisticalParticleSlot};
use super::resampling::{
    average_weight, effective_sample_size, initial_particle_id, systematic_ancestor_indexes,
};

const SMC_GENERATION_SCHEMA_VERSION: u32 = 1;
const MAX_SMC_GENERATION_BYTES: usize = 16 * 1024 * 1024;

/// Owner-recomputed next-generation input for one completed SMC stage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatisticalGeneration {
    schema_version: u32,
    policy: CampaignPolicyId,
    completed_stage: u32,
    next_stage: u32,
    selector: SmcOpportunitySelector,
    pub(super) resampled: bool,
    pub(super) systematic_offset: Option<u128>,
    pub(super) normalization_factor: StatisticalRational,
    pub(super) slots: Vec<StatisticalParticleSlot>,
}

impl StatisticalGeneration {
    pub(crate) fn from_initial_report(
        policy: CampaignPolicyId,
        campaign_seed: CampaignSeed,
        design: &SequentialMonteCarloDesign,
        report: &StatisticalEstimateReport,
    ) -> Result<Self, CampaignCodecError> {
        if report.policy() != policy
            || report.endpoints().len()
                != usize::try_from(design.particle_count()).map_err(|_| {
                    CampaignCodecError::InvalidValue {
                        reason: "SMC particle count cannot be represented",
                    }
                })?
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "SMC initial report disagrees with policy",
            });
        }
        let next_stage = 1;
        let stage = design
            .stage(next_stage)
            .ok_or(CampaignCodecError::InvalidValue {
                reason: "SMC first transition is missing",
            })?;
        let particle_count = u128::from(design.particle_count());
        let threshold = design.resampling().effective_sample_size_threshold();
        let threshold_count = StatisticalRational::new(
            particle_count
                .checked_mul(u128::from(threshold.numerator()))
                .ok_or(CampaignCodecError::InvalidValue {
                    reason: "SMC effective-sample-size threshold overflows",
                })?,
            u128::from(threshold.denominator()),
        )?;
        let resampled = report
            .diagnostics()
            .effective_sample_size()
            .checked_cmp(threshold_count)?
            .is_le();

        let (source_indexes, systematic_offset) = if resampled {
            let selection = systematic_ancestor_indexes(
                campaign_seed,
                next_stage,
                report
                    .endpoints()
                    .iter()
                    .map(|endpoint| endpoint.importance_weight()),
            )?;
            (selection.ancestors, Some(selection.offset))
        } else {
            ((0..report.endpoints().len()).collect(), None)
        };
        let mut multiplicities = vec![0_u32; report.endpoints().len()];
        for source_index in &source_indexes {
            multiplicities[*source_index] = multiplicities[*source_index].checked_add(1).ok_or(
                CampaignCodecError::InvalidValue {
                    reason: "SMC resampling multiplicity overflows",
                },
            )?;
        }

        let normalization_factor = if resampled {
            average_weight(
                report
                    .endpoints()
                    .iter()
                    .map(|endpoint| endpoint.importance_weight()),
                report.endpoints().len(),
            )?
        } else {
            StatisticalRational::one()
        };
        let reset_weight = StatisticalRational::one();
        let mut slots = Vec::with_capacity(source_indexes.len());
        for (slot, source_index) in source_indexes.into_iter().enumerate() {
            let endpoint = &report.endpoints()[source_index];
            let parent = initial_particle_id(policy, source_index, endpoint);
            slots.push(StatisticalParticleSlot::new(
                next_stage,
                u32::try_from(slot).map_err(|_| CampaignCodecError::InvalidValue {
                    reason: "SMC particle slot cannot be represented",
                })?,
                parent,
                endpoint.coordinate(),
                endpoint.proposal(),
                endpoint.attempt(),
                endpoint.observation(),
                endpoint.path(),
                endpoint.target_probability(),
                endpoint.proposal_probability(),
                if resampled {
                    reset_weight
                } else {
                    endpoint.importance_weight()
                },
                multiplicities[source_index],
            )?);
        }
        Self::new(
            policy,
            0,
            next_stage,
            stage.selector().clone(),
            resampled,
            systematic_offset,
            normalization_factor,
            slots,
        )
    }

    pub(crate) fn from_completed_stage(
        policy: CampaignPolicyId,
        campaign_seed: CampaignSeed,
        design: &SequentialMonteCarloDesign,
        completed_stage: u32,
        outcomes: &[StatisticalParticleOutcome],
    ) -> Result<Self, CampaignCodecError> {
        let next_stage =
            completed_stage
                .checked_add(1)
                .ok_or(CampaignCodecError::InvalidValue {
                    reason: "SMC generation stage overflows",
                })?;
        let stage = design
            .stage(next_stage)
            .ok_or(CampaignCodecError::InvalidValue {
                reason: "SMC next transition is not planned",
            })?;
        if outcomes.len()
            != usize::try_from(design.particle_count()).map_err(|_| {
                CampaignCodecError::InvalidValue {
                    reason: "SMC particle count cannot be represented",
                }
            })?
            || outcomes.iter().enumerate().any(|(slot, outcome)| {
                outcome.stage() != completed_stage
                    || usize::try_from(outcome.slot()).ok() != Some(slot)
            })
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "SMC completed stage disagrees with its design",
            });
        }

        let effective_sample_size = effective_sample_size(
            outcomes
                .iter()
                .map(StatisticalParticleOutcome::estimator_weight),
        )?;
        let particle_count = u128::from(design.particle_count());
        let threshold = design.resampling().effective_sample_size_threshold();
        let threshold_count = StatisticalRational::new(
            particle_count
                .checked_mul(u128::from(threshold.numerator()))
                .ok_or(CampaignCodecError::InvalidValue {
                    reason: "SMC effective-sample-size threshold overflows",
                })?,
            u128::from(threshold.denominator()),
        )?;
        let resampled = effective_sample_size.checked_cmp(threshold_count)?.is_le();
        let (source_indexes, systematic_offset) = if resampled {
            let selection = systematic_ancestor_indexes(
                campaign_seed,
                next_stage,
                outcomes
                    .iter()
                    .map(StatisticalParticleOutcome::estimator_weight),
            )?;
            (selection.ancestors, Some(selection.offset))
        } else {
            ((0..outcomes.len()).collect(), None)
        };
        let mut multiplicities = vec![0_u32; outcomes.len()];
        for source_index in &source_indexes {
            multiplicities[*source_index] = multiplicities[*source_index].checked_add(1).ok_or(
                CampaignCodecError::InvalidValue {
                    reason: "SMC resampling multiplicity overflows",
                },
            )?;
        }
        let normalization_factor = if resampled {
            average_weight(
                outcomes
                    .iter()
                    .map(StatisticalParticleOutcome::estimator_weight),
                outcomes.len(),
            )?
        } else {
            StatisticalRational::one()
        };
        let mut slots = Vec::with_capacity(source_indexes.len());
        for (slot, source_index) in source_indexes.into_iter().enumerate() {
            let outcome = &outcomes[source_index];
            slots.push(StatisticalParticleSlot::new(
                next_stage,
                u32::try_from(slot).map_err(|_| CampaignCodecError::InvalidValue {
                    reason: "SMC particle slot cannot be represented",
                })?,
                outcome.id(),
                outcome.source_coordinate(),
                outcome.proposal(),
                outcome.attempt(),
                outcome.observation(),
                outcome.path(),
                outcome.cumulative_target_probability(),
                outcome.cumulative_proposal_probability(),
                if resampled {
                    StatisticalRational::one()
                } else {
                    outcome.estimator_weight()
                },
                multiplicities[source_index],
            )?);
        }
        Self::new(
            policy,
            completed_stage,
            next_stage,
            stage.selector().clone(),
            resampled,
            systematic_offset,
            normalization_factor,
            slots,
        )
    }

    // crucible-lint: allow rust-allow -- generation decoding and derivation share one complete invariant-checking constructor.
    #[allow(clippy::too_many_arguments)]
    fn new(
        policy: CampaignPolicyId,
        completed_stage: u32,
        next_stage: u32,
        selector: SmcOpportunitySelector,
        resampled: bool,
        systematic_offset: Option<u128>,
        normalization_factor: StatisticalRational,
        slots: Vec<StatisticalParticleSlot>,
    ) -> Result<Self, CampaignCodecError> {
        let unit_weight = StatisticalRational::one();
        let normalization_is_valid = if resampled {
            slots
                .iter()
                .all(|particle| particle.estimator_weight() == unit_weight)
        } else {
            normalization_factor == unit_weight
                && slots
                    .iter()
                    .all(|particle| particle.resampling_multiplicity() == 1)
        };
        let mut parent_multiplicities = BTreeMap::new();
        for particle in &slots {
            let multiplicity = parent_multiplicities
                .entry(particle.parent())
                .or_insert(0_u32);
            *multiplicity =
                multiplicity
                    .checked_add(1)
                    .ok_or(CampaignCodecError::InvalidValue {
                        reason: "SMC resampling multiplicity overflows",
                    })?;
        }
        let multiplicities_are_valid = slots.iter().all(|particle| {
            parent_multiplicities.get(&particle.parent()).copied()
                == Some(particle.resampling_multiplicity())
        });

        if next_stage
            != completed_stage
                .checked_add(1)
                .ok_or(CampaignCodecError::InvalidValue {
                    reason: "SMC generation stage overflows",
                })?
            || slots.is_empty()
            || slots.len() > MAX_SMC_PARTICLES
            || normalization_factor.numerator() == 0
            || resampled != systematic_offset.is_some()
            || !normalization_is_valid
            || !multiplicities_are_valid
            || slots.iter().enumerate().any(|(slot, particle)| {
                particle.generation() != next_stage
                    || usize::try_from(particle.slot()).ok() != Some(slot)
            })
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "SMC generation is inconsistent",
            });
        }
        let generation = Self {
            schema_version: SMC_GENERATION_SCHEMA_VERSION,
            policy,
            completed_stage,
            next_stage,
            selector,
            resampled,
            systematic_offset,
            normalization_factor,
            slots,
        };
        codec::ensure_encoded_size(
            &generation,
            MAX_SMC_GENERATION_BYTES,
            "SMC generation encoded bytes",
        )?;
        Ok(generation)
    }

    /// Returns the policy that predeclared this generation.
    #[must_use]
    pub const fn policy(&self) -> CampaignPolicyId {
        self.policy
    }

    /// Returns the completely observed parent stage.
    #[must_use]
    pub const fn completed_stage(&self) -> u32 {
        self.completed_stage
    }

    /// Returns the stage these slots will execute.
    #[must_use]
    pub const fn next_stage(&self) -> u32 {
        self.next_stage
    }

    /// Returns the pre-observation selector for every next-stage slot.
    #[must_use]
    pub const fn selector(&self) -> &SmcOpportunitySelector {
        &self.selector
    }

    /// Returns whether ancestor selection reset the carried estimator weights.
    #[must_use]
    pub const fn resampled(&self) -> bool {
        self.resampled
    }

    /// Returns the exact seeded systematic offset when resampling occurred.
    #[must_use]
    pub const fn systematic_offset(&self) -> Option<u128> {
        self.systematic_offset
    }

    /// Returns the average pre-resampling weight retained for normalization.
    ///
    /// The factor is one for a generation that did not resample.
    #[must_use]
    pub const fn normalization_factor(&self) -> StatisticalRational {
        self.normalization_factor
    }

    /// Returns the complete next generation in stable slot order.
    #[must_use]
    pub fn slots(&self) -> &[StatisticalParticleSlot] {
        &self.slots
    }

    /// Returns the canonical representation used by [`Self::id`].
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        codec::encode(self)
    }

    /// Decodes and validates canonical generation bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for malformed, oversized, unsupported,
    /// or internally inconsistent state.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CampaignCodecError> {
        if bytes.len() > MAX_SMC_GENERATION_BYTES {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "SMC generation encoded bytes",
            });
        }
        codec::decode(bytes)
    }

    /// Returns the semantic identity of the complete generation input.
    #[must_use]
    pub fn id(&self) -> StatisticalGenerationId {
        StatisticalGenerationId::from_hash(CampaignHash::derive(
            "crucible.campaign.smc-generation.v1",
            &self.canonical_bytes(),
        ))
    }
}

impl Canonical for StatisticalGeneration {
    fn encode(&self, encoder: &mut Encoder) {
        self.schema_version.encode(encoder);
        self.policy.encode(encoder);
        self.completed_stage.encode(encoder);
        self.next_stage.encode(encoder);
        self.selector.encode(encoder);
        self.resampled.encode(encoder);
        self.systematic_offset.encode(encoder);
        self.normalization_factor.encode(encoder);
        self.slots.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        let schema_version = u32::decode(decoder)?;
        if schema_version != SMC_GENERATION_SCHEMA_VERSION {
            return Err(CampaignCodecError::InvalidValue {
                reason: "unsupported SMC generation schema version",
            });
        }
        Self::new(
            CampaignPolicyId::decode(decoder)?,
            u32::decode(decoder)?,
            u32::decode(decoder)?,
            SmcOpportunitySelector::decode(decoder)?,
            bool::decode(decoder)?,
            Option::<u128>::decode(decoder)?,
            StatisticalRational::decode(decoder)?,
            decoder.sequence_bounded(
                MAX_SMC_PARTICLES,
                "SMC generation particle count",
                StatisticalParticleSlot::decode,
            )?,
        )
    }
}
