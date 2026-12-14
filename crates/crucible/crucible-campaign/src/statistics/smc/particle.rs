//! Completed SMC particle transitions and next-generation particle slots.

use crate::codec::{self, Canonical, Decoder, Encoder};
use crate::{
    AttemptId, BranchPathId, CampaignCodecError, CampaignHash, ObservationId, ProposalId,
    StatisticalParticleId, StatisticalRational,
};

use super::MAX_SMC_PARTICLES;

/// One owner-authenticated completed SMC particle transition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatisticalParticleOutcome {
    stage: u32,
    slot: u32,
    input_particle: StatisticalParticleId,
    source_coordinate: u64,
    proposal: ProposalId,
    attempt: AttemptId,
    observation: ObservationId,
    path: BranchPathId,
    cumulative_target_probability: StatisticalRational,
    cumulative_proposal_probability: StatisticalRational,
    estimator_weight: StatisticalRational,
}

impl StatisticalParticleOutcome {
    // crucible-lint: allow rust-allow -- completed-particle construction keeps every audited identity and exact weight explicit.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        stage: u32,
        slot: u32,
        input_particle: StatisticalParticleId,
        source_coordinate: u64,
        proposal: ProposalId,
        attempt: AttemptId,
        observation: ObservationId,
        path: BranchPathId,
        cumulative_target_probability: StatisticalRational,
        cumulative_proposal_probability: StatisticalRational,
        estimator_weight: StatisticalRational,
    ) -> Result<Self, CampaignCodecError> {
        if stage == 0
            || usize::try_from(slot).map_or(true, |slot| slot >= MAX_SMC_PARTICLES)
            || cumulative_target_probability.numerator() == 0
            || cumulative_target_probability.numerator()
                > cumulative_target_probability.denominator()
            || cumulative_proposal_probability.numerator() == 0
            || cumulative_proposal_probability.numerator()
                > cumulative_proposal_probability.denominator()
            || estimator_weight.numerator() == 0
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "SMC particle outcome has an invalid bound or weight",
            });
        }
        Ok(Self {
            stage,
            slot,
            input_particle,
            source_coordinate,
            proposal,
            attempt,
            observation,
            path,
            cumulative_target_probability,
            cumulative_proposal_probability,
            estimator_weight,
        })
    }

    /// Returns the completed transition stage.
    #[must_use]
    pub const fn stage(&self) -> u32 {
        self.stage
    }

    /// Returns the stable particle slot within the completed stage.
    #[must_use]
    pub const fn slot(&self) -> u32 {
        self.slot
    }

    /// Returns the exact input particle consumed by this transition.
    #[must_use]
    pub const fn input_particle(&self) -> StatisticalParticleId {
        self.input_particle
    }

    /// Returns the initial finite-flight coordinate retained through ancestry.
    #[must_use]
    pub const fn source_coordinate(&self) -> u64 {
        self.source_coordinate
    }

    /// Returns the selected proposal.
    #[must_use]
    pub const fn proposal(&self) -> ProposalId {
        self.proposal
    }

    /// Returns the semantic attempt, which can be shared by duplicate slots.
    #[must_use]
    pub const fn attempt(&self) -> AttemptId {
        self.attempt
    }

    /// Returns the canonical observation, which can be shared by duplicate slots.
    #[must_use]
    pub const fn observation(&self) -> ObservationId {
        self.observation
    }

    /// Returns the authenticated path for the transition.
    #[must_use]
    pub const fn path(&self) -> BranchPathId {
        self.path
    }

    /// Returns the audited product of target branch probabilities along ancestry.
    #[must_use]
    pub const fn cumulative_target_probability(&self) -> StatisticalRational {
        self.cumulative_target_probability
    }

    /// Returns the audited product of proposal branch probabilities along ancestry.
    #[must_use]
    pub const fn cumulative_proposal_probability(&self) -> StatisticalRational {
        self.cumulative_proposal_probability
    }

    /// Returns the exact estimator weight after this transition.
    #[must_use]
    pub const fn estimator_weight(&self) -> StatisticalRational {
        self.estimator_weight
    }

    /// Returns the semantic identity of this completed transition.
    #[must_use]
    pub fn id(&self) -> StatisticalParticleId {
        StatisticalParticleId::from_hash(CampaignHash::derive(
            "crucible.campaign.smc-particle-outcome.v1",
            &codec::encode(self),
        ))
    }
}

impl Canonical for StatisticalParticleOutcome {
    fn encode(&self, encoder: &mut Encoder) {
        self.stage.encode(encoder);
        self.slot.encode(encoder);
        self.input_particle.encode(encoder);
        self.source_coordinate.encode(encoder);
        self.proposal.encode(encoder);
        self.attempt.encode(encoder);
        self.observation.encode(encoder);
        self.path.encode(encoder);
        self.cumulative_target_probability.encode(encoder);
        self.cumulative_proposal_probability.encode(encoder);
        self.estimator_weight.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        Self::new(
            u32::decode(decoder)?,
            u32::decode(decoder)?,
            StatisticalParticleId::decode(decoder)?,
            u64::decode(decoder)?,
            ProposalId::decode(decoder)?,
            AttemptId::decode(decoder)?,
            ObservationId::decode(decoder)?,
            BranchPathId::decode(decoder)?,
            StatisticalRational::decode(decoder)?,
            StatisticalRational::decode(decoder)?,
            StatisticalRational::decode(decoder)?,
        )
    }
}

/// One next-generation SMC slot with its exact source and genealogy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatisticalParticleSlot {
    generation: u32,
    slot: u32,
    parent: StatisticalParticleId,
    source_coordinate: u64,
    proposal: ProposalId,
    attempt: AttemptId,
    observation: ObservationId,
    path: BranchPathId,
    pub(super) cumulative_target_probability: StatisticalRational,
    cumulative_proposal_probability: StatisticalRational,
    pub(super) estimator_weight: StatisticalRational,
    pub(super) resampling_multiplicity: u32,
}

impl StatisticalParticleSlot {
    // crucible-lint: allow rust-allow -- a generation slot retains its complete genealogy and resampling state.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        generation: u32,
        slot: u32,
        parent: StatisticalParticleId,
        source_coordinate: u64,
        proposal: ProposalId,
        attempt: AttemptId,
        observation: ObservationId,
        path: BranchPathId,
        cumulative_target_probability: StatisticalRational,
        cumulative_proposal_probability: StatisticalRational,
        estimator_weight: StatisticalRational,
        resampling_multiplicity: u32,
    ) -> Result<Self, CampaignCodecError> {
        if generation == 0
            || usize::try_from(slot).map_or(true, |slot| slot >= MAX_SMC_PARTICLES)
            || cumulative_target_probability.numerator() == 0
            || cumulative_target_probability.numerator()
                > cumulative_target_probability.denominator()
            || cumulative_proposal_probability.numerator() == 0
            || cumulative_proposal_probability.numerator()
                > cumulative_proposal_probability.denominator()
            || estimator_weight.numerator() == 0
            || resampling_multiplicity == 0
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "SMC particle slot has an invalid bound or weight",
            });
        }
        Ok(Self {
            generation,
            slot,
            parent,
            source_coordinate,
            proposal,
            attempt,
            observation,
            path,
            cumulative_target_probability,
            cumulative_proposal_probability,
            estimator_weight,
            resampling_multiplicity,
        })
    }

    /// Returns the one-based particle generation.
    #[must_use]
    pub const fn generation(&self) -> u32 {
        self.generation
    }

    /// Returns the zero-based stable slot within the generation.
    #[must_use]
    pub const fn slot(&self) -> u32 {
        self.slot
    }

    /// Returns the selected particle from the completed parent generation.
    #[must_use]
    pub const fn parent(&self) -> StatisticalParticleId {
        self.parent
    }

    /// Returns the finite-flight coordinate that supplied the source endpoint.
    #[must_use]
    pub const fn source_coordinate(&self) -> u64 {
        self.source_coordinate
    }

    /// Returns the source proposal.
    #[must_use]
    pub const fn proposal(&self) -> ProposalId {
        self.proposal
    }

    /// Returns the source semantic attempt.
    #[must_use]
    pub const fn attempt(&self) -> AttemptId {
        self.attempt
    }

    /// Returns the source canonical observation.
    #[must_use]
    pub const fn observation(&self) -> ObservationId {
        self.observation
    }

    /// Returns the source authenticated branch path.
    #[must_use]
    pub const fn path(&self) -> BranchPathId {
        self.path
    }

    /// Returns the audited product of target branch probabilities along ancestry.
    ///
    /// This value does not describe the resampled genealogy's marginal or joint
    /// target law and is separate from [`Self::estimator_weight`].
    #[must_use]
    pub const fn cumulative_target_probability(&self) -> StatisticalRational {
        self.cumulative_target_probability
    }

    /// Returns the audited product of proposal branch probabilities along ancestry.
    ///
    /// This value does not include ancestor selection under the resampling law
    /// and is separate from [`Self::estimator_weight`].
    #[must_use]
    pub const fn cumulative_proposal_probability(&self) -> StatisticalRational {
        self.cumulative_proposal_probability
    }

    /// Returns the estimator weight carried into the next transition.
    ///
    /// This is one after resampling and the source importance weight when the
    /// generation did not resample.
    #[must_use]
    pub const fn estimator_weight(&self) -> StatisticalRational {
        self.estimator_weight
    }

    /// Returns how many next-generation slots selected this same parent.
    #[must_use]
    pub const fn resampling_multiplicity(&self) -> u32 {
        self.resampling_multiplicity
    }

    /// Returns the semantic identity of this slot and its genealogy.
    #[must_use]
    pub fn id(&self) -> StatisticalParticleId {
        StatisticalParticleId::from_hash(CampaignHash::derive(
            "crucible.campaign.smc-particle.v1",
            &codec::encode(self),
        ))
    }
}

impl Canonical for StatisticalParticleSlot {
    fn encode(&self, encoder: &mut Encoder) {
        self.generation.encode(encoder);
        self.slot.encode(encoder);
        self.parent.encode(encoder);
        self.source_coordinate.encode(encoder);
        self.proposal.encode(encoder);
        self.attempt.encode(encoder);
        self.observation.encode(encoder);
        self.path.encode(encoder);
        self.cumulative_target_probability.encode(encoder);
        self.cumulative_proposal_probability.encode(encoder);
        self.estimator_weight.encode(encoder);
        self.resampling_multiplicity.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        Self::new(
            u32::decode(decoder)?,
            u32::decode(decoder)?,
            StatisticalParticleId::decode(decoder)?,
            u64::decode(decoder)?,
            ProposalId::decode(decoder)?,
            AttemptId::decode(decoder)?,
            ObservationId::decode(decoder)?,
            BranchPathId::decode(decoder)?,
            StatisticalRational::decode(decoder)?,
            StatisticalRational::decode(decoder)?,
            StatisticalRational::decode(decoder)?,
            u32::decode(decoder)?,
        )
    }
}
