//! Canonical SMC genealogy and exact systematic resampling.
//!
//! The stage-zero finite flight supplies complete canonical endpoints. This
//! module turns those endpoints into the next generation's particle slots. A
//! resampling generation records the average incoming weight as its
//! normalization factor and resets every selected slot's estimator weight to
//! one. The retained cumulative `P(path)` and `Q(path)` values are products of
//! branch-transition probabilities along the selected ancestry. They are audit
//! evidence, not the marginal or joint proposal law of the resampled genealogy;
//! multiplying them into the reset estimator weight would count ancestral
//! importance twice.
//!
//! Repository execution issues exactly one request and proposal per particle
//! slot, waits for every observation in a stage, and derives the next generation
//! by replaying authenticated requests, proposals, attempts, observations, and
//! paths. Every nonfinal particle must reach its declared stop and expose one
//! selector-matching opportunity. A completed report retains slot multiplicity,
//! includes each prefinal resampling normalization factor, and leaves the final
//! population unresampled. It provides both the ordinary fixed-denominator
//! importance estimate and an explicitly finite-sample-biased self-normalized
//! estimate; genealogical dependence precludes an IID uncertainty interval.

#[cfg(test)]
use std::collections::BTreeSet;

#[cfg(test)]
use crate::codec;
#[cfg(test)]
use crate::{
    AttemptId, BranchPathId, CampaignCodecError, CampaignHash, CampaignPolicyId, CampaignSeed,
    ObservationId, ProposalId, SmcOpportunitySelector, StatisticalEstimateReport,
    StatisticalRational,
};

mod generation;
mod particle;
mod report;
mod resampling;
#[cfg(test)]
mod tests;

pub use generation::StatisticalGeneration;
pub use particle::{StatisticalParticleOutcome, StatisticalParticleSlot};
pub use report::{
    SequentialMonteCarloEstimateReport, SmcEstimateLabel, SmcSupportValidation,
    SmcUncertaintyStatement,
};

#[cfg(test)]
use resampling::common_integer_masses;

const MAX_SMC_PARTICLES: usize = 4_096;
