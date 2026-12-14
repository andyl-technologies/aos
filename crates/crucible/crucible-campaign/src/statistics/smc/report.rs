//! Owner-replayed sequential Monte Carlo estimate reports and support metadata.

use std::collections::BTreeSet;

use crate::{
    CampaignCodecError, CampaignPolicyId, CampaignSnapshotId, ObservationId,
    SmcResamplingAlgorithm, StatisticalRational, StatisticalWeightDiagnostics,
};

use super::generation::StatisticalGeneration;
use super::particle::StatisticalParticleOutcome;

/// Proven support contract for a completed SMC report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmcSupportValidation {
    /// Every runtime domain exactly matched one finite, positive policy support.
    ExactFinitePositive,
}

/// Statistical interpretation attached to one SMC point-estimate method.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmcEstimateLabel {
    /// Unnormalized importance estimate with fixed particle-count denominator.
    UnbiasedImportanceSampling,
    /// Realized-weight normalization with finite-sample bias.
    SelfNormalizedFiniteSampleBiased,
}

/// Dependence statement for one realized resampled genealogy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmcUncertaintyStatement {
    /// Particles share ancestry, so this report does not claim an IID interval.
    GenealogicallyCorrelatedNoIidInterval,
}

/// Complete owner-replayed estimate after every predeclared SMC stage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SequentialMonteCarloEstimateReport {
    snapshot: CampaignSnapshotId,
    policy: CampaignPolicyId,
    resampling_algorithm: SmcResamplingAlgorithm,
    generations: Vec<StatisticalGeneration>,
    normalization_product: StatisticalRational,
    final_particles: Vec<StatisticalParticleOutcome>,
    diagnostics: StatisticalWeightDiagnostics,
}

impl SequentialMonteCarloEstimateReport {
    pub(crate) fn new(
        snapshot: CampaignSnapshotId,
        policy: CampaignPolicyId,
        resampling_algorithm: SmcResamplingAlgorithm,
        generations: Vec<StatisticalGeneration>,
        normalization_product: StatisticalRational,
        final_particles: Vec<StatisticalParticleOutcome>,
        diagnostics: StatisticalWeightDiagnostics,
    ) -> Result<Self, CampaignCodecError> {
        if generations.is_empty()
            || final_particles.is_empty()
            || final_particles.iter().enumerate().any(|(slot, particle)| {
                usize::try_from(particle.slot()).ok() != Some(slot)
                    || particle.stage()
                        != generations
                            .last()
                            .map_or(0, StatisticalGeneration::next_stage)
            })
            || normalization_product.numerator() == 0
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "SMC estimate report is incomplete or inconsistent",
            });
        }
        Ok(Self {
            snapshot,
            policy,
            resampling_algorithm,
            generations,
            normalization_product,
            final_particles,
            diagnostics,
        })
    }

    /// Returns the exact complete snapshot used by owner replay.
    #[must_use]
    pub const fn snapshot(&self) -> CampaignSnapshotId {
        self.snapshot
    }

    /// Returns the policy that predeclared the complete SMC design.
    #[must_use]
    pub const fn policy(&self) -> CampaignPolicyId {
        self.policy
    }

    /// Returns the versioned deterministic resampling algorithm.
    #[must_use]
    pub const fn resampling_algorithm(&self) -> SmcResamplingAlgorithm {
        self.resampling_algorithm
    }

    /// Returns the validated runtime-support contract.
    #[must_use]
    pub const fn support_validation(&self) -> SmcSupportValidation {
        SmcSupportValidation::ExactFinitePositive
    }

    /// Returns every generation that supplied a post-initial transition.
    #[must_use]
    pub fn generations(&self) -> &[StatisticalGeneration] {
        &self.generations
    }

    /// Returns the product of mean-weight factors recorded before resampling.
    #[must_use]
    pub const fn normalization_product(&self) -> StatisticalRational {
        self.normalization_product
    }

    /// Returns every final particle in slot order, preserving duplicate ancestry.
    #[must_use]
    pub fn final_particles(&self) -> &[StatisticalParticleOutcome] {
        &self.final_particles
    }

    /// Returns descriptive concentration and effective sample size.
    #[must_use]
    pub const fn diagnostics(&self) -> StatisticalWeightDiagnostics {
        self.diagnostics
    }

    /// Returns the dependence statement governing uncertainty interpretation.
    #[must_use]
    pub const fn uncertainty(&self) -> SmcUncertaintyStatement {
        SmcUncertaintyStatement::GenealogicallyCorrelatedNoIidInterval
    }

    /// Returns the label for [`Self::estimate_event`].
    #[must_use]
    pub const fn ordinary_estimate_label(&self) -> SmcEstimateLabel {
        SmcEstimateLabel::UnbiasedImportanceSampling
    }

    /// Returns the label for [`Self::estimate_event_self_normalized`].
    #[must_use]
    pub const fn self_normalized_estimate_label(&self) -> SmcEstimateLabel {
        SmcEstimateLabel::SelfNormalizedFiniteSampleBiased
    }

    /// Returns the ordinary fixed-denominator SMC importance estimate.
    ///
    /// Each slot contributes once, including when its proposal, attempt, or
    /// observation was deduplicated with another slot. The result is not clamped
    /// and can exceed one for a realized finite population.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for an unknown observation or bounded
    /// rational arithmetic overflow.
    pub fn estimate_event(
        &self,
        event: &BTreeSet<ObservationId>,
    ) -> Result<StatisticalRational, CampaignCodecError> {
        self.validate_event(event)?;
        let mut selected = StatisticalRational::new(0, 1)?;
        for particle in &self.final_particles {
            if event.contains(&particle.observation()) {
                selected = selected.checked_add(particle.estimator_weight())?;
            }
        }
        let mean = selected.checked_divide(StatisticalRational::new(
            self.final_particles.len() as u128,
            1,
        )?)?;
        self.normalization_product.checked_multiply(mean)
    }

    /// Returns the realized-weight self-normalized SMC estimate.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] for an unknown observation or bounded
    /// rational arithmetic overflow.
    pub fn estimate_event_self_normalized(
        &self,
        event: &BTreeSet<ObservationId>,
    ) -> Result<StatisticalRational, CampaignCodecError> {
        self.validate_event(event)?;
        let mut selected = StatisticalRational::new(0, 1)?;
        let mut all = StatisticalRational::new(0, 1)?;
        for particle in &self.final_particles {
            all = all.checked_add(particle.estimator_weight())?;
            if event.contains(&particle.observation()) {
                selected = selected.checked_add(particle.estimator_weight())?;
            }
        }
        selected.checked_divide(all)
    }

    fn validate_event(&self, event: &BTreeSet<ObservationId>) -> Result<(), CampaignCodecError> {
        if event.iter().any(|observation| {
            !self
                .final_particles
                .iter()
                .any(|particle| particle.observation() == *observation)
        }) {
            return Err(CampaignCodecError::InvalidValue {
                reason: "SMC event contains an unknown observation",
            });
        }
        Ok(())
    }
}
