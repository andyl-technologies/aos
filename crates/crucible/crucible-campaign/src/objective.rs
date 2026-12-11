//! Exact objective evaluation, deterministic ranking, and survivor evidence.
//!
//! Execution-model adapters project already-verified measurement aggregates
//! into [`ObjectiveValue`] values. This module applies immutable campaign
//! policy using integer and arbitrary-precision rational arithmetic only. It
//! records every considered evaluation and a stable explanation for every
//! selected, filtered, dominated, or rank-pruned configuration.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use crucible_store::content_store::ContentId;
use num_bigint::{BigInt, BigUint, Sign};
use num_integer::Integer;
use num_traits::Zero;

use crate::codec::{self, Canonical, Decoder, Encoder};
use crate::policy::{MAX_IDENTIFIER_BYTES, validate_identifier};
use crate::{
    CampaignCodecError, CampaignPolicy, CampaignPolicyId, ConfigurationId, Objective,
    ObjectiveEvaluationId, ObjectiveGoal, Observation, ObservationId, PropertyVerdict,
    PropertyVerdictSet, RankingExplanationId, SurvivorSelectionId,
};

const RECORD_SCHEMA_VERSION: u32 = 1;
const OBJECTIVE_SCHEMA_VERSION: u32 = 2;
const MAX_OBJECTIVE_RECORD_BYTES: usize = 4 * 1024 * 1024;
const MAX_SURVIVOR_SELECTION_BYTES: usize = 32 * 1024 * 1024;
const MAX_FIXED_REWARD_MAGNITUDE_BYTES: usize = 8 * 1024;
const MAX_FIXED_REWARD_WORK_BYTES: usize = 64 * 1024 * 1024;
const OBJECTIVE_CONTRACT_DOMAIN: &str = "crucible.campaign.objective-contract.v1";
/// Maximum observations considered by one survivor decision.
pub const MAX_SURVIVOR_CANDIDATES: usize = 16_384;
/// Maximum aggregate canonical evaluation and explanation bytes in one decision.
pub const MAX_SURVIVOR_EVIDENCE_BYTES: usize = 128 * 1024 * 1024;
/// Maximum pair-by-component comparisons admitted by Pareto ranking.
pub const MAX_PARETO_COMPONENT_VISITS: usize = 4_000_000;
/// Maximum component visits conservatively admitted by lexicographic ranking.
pub const MAX_LEXICOGRAPHIC_COMPONENT_VISITS: usize = 4_000_000;
/// Maximum conservative reward-operand byte visits admitted by weighted ordering.
pub const MAX_WEIGHTED_RANKING_BYTE_VISITS: usize = 512 * 1024 * 1024;

pub(crate) fn objective_contract_hash<'a>(
    components: impl ExactSizeIterator<Item = (&'a str, ObjectiveGoal, u64)>,
) -> crate::CampaignHash {
    let mut encoder = Encoder::new();
    encoder.u64(components.len() as u64);
    for (measurement, goal, weight_micros) in components {
        measurement.to_owned().encode(&mut encoder);
        goal.encode(&mut encoder);
        weight_micros.encode(&mut encoder);
    }
    crate::CampaignHash::derive(OBJECTIVE_CONTRACT_DOMAIN, &encoder.finish())
}

mod codec_helpers;
mod evaluation;
mod ranking;
mod ranking_types;
mod values;

use codec_helpers::*;
pub use evaluation::{ObjectiveEvaluation, ObjectiveRejection, evaluate_objectives};
pub(crate) use ranking::charge_survivor_evidence_bytes;
pub use ranking::rank_survivors;
pub use ranking_types::{
    RankingCandidate, RankingDisposition, RankingExplanation, RankingMethod, SurvivorRule,
    SurvivorSelection, SurvivorSelectionBundle,
};
use values::compute_scalar_reward;
pub use values::{FixedReward, ObjectiveComponent, ObjectiveValue};

#[cfg(test)]
mod tests;
