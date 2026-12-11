//! Exact integer-mass systematic resampling and weight statistics for SMC.

use crate::codec::{Canonical, Encoder};
use crate::{
    CampaignCodecError, CampaignHash, CampaignPolicyId, CampaignSeed, StatisticalParticleId,
    StatisticalRational,
};

use super::MAX_SMC_PARTICLES;

const MAX_SYSTEMATIC_OFFSET_REJECTION_DRAWS: u64 = 256;

pub(super) fn initial_particle_id(
    policy: CampaignPolicyId,
    slot: usize,
    endpoint: &crate::StatisticalEndpointEstimate,
) -> StatisticalParticleId {
    let mut encoder = Encoder::new();
    policy.encode(&mut encoder);
    0_u32.encode(&mut encoder);
    (slot as u64).encode(&mut encoder);
    endpoint.coordinate().encode(&mut encoder);
    endpoint.proposal().encode(&mut encoder);
    endpoint.attempt().encode(&mut encoder);
    endpoint.observation().encode(&mut encoder);
    endpoint.path().encode(&mut encoder);
    endpoint.target_probability().encode(&mut encoder);
    endpoint.proposal_probability().encode(&mut encoder);
    StatisticalParticleId::from_hash(CampaignHash::derive(
        "crucible.campaign.smc-initial-particle.v1",
        &encoder.finish(),
    ))
}

pub(super) fn average_weight(
    weights: impl Iterator<Item = StatisticalRational>,
    count: usize,
) -> Result<StatisticalRational, CampaignCodecError> {
    let mut sum = StatisticalRational::new(0, 1)?;
    for weight in weights {
        sum = sum.checked_add(weight)?;
    }
    sum.checked_divide(StatisticalRational::new(count as u128, 1)?)
}

pub(super) fn effective_sample_size(
    weights: impl Iterator<Item = StatisticalRational>,
) -> Result<StatisticalRational, CampaignCodecError> {
    let mut sum = StatisticalRational::new(0, 1)?;
    let mut sum_squares = StatisticalRational::new(0, 1)?;
    for weight in weights {
        sum = sum.checked_add(weight)?;
        sum_squares = sum_squares.checked_add(weight.checked_multiply(weight)?)?;
    }
    sum.checked_multiply(sum)?.checked_divide(sum_squares)
}

pub(super) struct SystematicSelection {
    pub(super) ancestors: Vec<usize>,
    pub(super) offset: u128,
}

pub(super) fn systematic_ancestor_indexes(
    campaign_seed: CampaignSeed,
    stage: u32,
    weights: impl Iterator<Item = StatisticalRational>,
) -> Result<SystematicSelection, CampaignCodecError> {
    let integer_masses = common_integer_masses(weights)?;
    let total_mass = checked_mass_total(&integer_masses)?;
    let particle_count = integer_masses.len();
    let offset = systematic_offset(campaign_seed, stage, total_mass)?;
    total_mass
        .checked_mul(particle_count as u128)
        .ok_or(CampaignCodecError::InvalidValue {
            reason: "SMC systematic resampling scale overflows",
        })?;

    let mut ancestors = Vec::with_capacity(particle_count);
    let mut source_index = 0_usize;
    let mut cumulative = integer_masses[0];
    for slot in 0..particle_count {
        let point = offset
            .checked_add((slot as u128).checked_mul(total_mass).ok_or(
                CampaignCodecError::InvalidValue {
                    reason: "SMC systematic resampling point overflows",
                },
            )?)
            .ok_or(CampaignCodecError::InvalidValue {
                reason: "SMC systematic resampling point overflows",
            })?;
        while point
            >= cumulative.checked_mul(particle_count as u128).ok_or(
                CampaignCodecError::InvalidValue {
                    reason: "SMC systematic resampling scale overflows",
                },
            )?
        {
            source_index = source_index
                .checked_add(1)
                .ok_or(CampaignCodecError::InvalidValue {
                    reason: "SMC systematic ancestor index overflows",
                })?;
            let mass =
                integer_masses
                    .get(source_index)
                    .ok_or(CampaignCodecError::InvalidValue {
                        reason: "SMC systematic point exceeds total weight",
                    })?;
            cumulative = cumulative
                .checked_add(*mass)
                .ok_or(CampaignCodecError::InvalidValue {
                    reason: "SMC systematic cumulative mass overflows",
                })?;
        }
        ancestors.push(source_index);
    }
    Ok(SystematicSelection { ancestors, offset })
}

pub(super) fn common_integer_masses(
    weights: impl Iterator<Item = StatisticalRational>,
) -> Result<Vec<u128>, CampaignCodecError> {
    let weights = weights.collect::<Vec<_>>();
    if weights.is_empty() || weights.len() > MAX_SMC_PARTICLES {
        return Err(CampaignCodecError::InvalidValue {
            reason: "SMC resampling weight set is empty or oversized",
        });
    }
    if weights.iter().any(|weight| weight.numerator() == 0) {
        return Err(CampaignCodecError::InvalidValue {
            reason: "SMC resampling weight is zero",
        });
    }

    // Express every later weight relative to the first. Cancelling factor by
    // factor avoids constructing an overflowing common denominator when the
    // normalized integer masses themselves still fit.
    let anchor = weights[0];
    let mut masses = vec![1_u128];
    for weight in weights.into_iter().skip(1) {
        let mut numerator_factors = [masses[0], weight.numerator(), anchor.denominator()];
        let mut denominator_factors = [weight.denominator(), anchor.numerator()];
        for numerator in &mut numerator_factors {
            for denominator in &mut denominator_factors {
                let divisor = super::super::greatest_common_divisor_u128(*numerator, *denominator);
                *numerator /= divisor;
                *denominator /= divisor;
            }
        }
        let existing_scale = checked_mass_product(&denominator_factors)?;
        let next_mass = checked_mass_product(&numerator_factors)?;
        for mass in &mut masses {
            *mass = mass
                .checked_mul(existing_scale)
                .ok_or(CampaignCodecError::InvalidValue {
                    reason: "SMC resampling integer mass overflows",
                })?;
        }
        masses.push(next_mass);

        let common_divisor = masses
            .iter()
            .copied()
            .reduce(super::super::greatest_common_divisor_u128)
            .ok_or(CampaignCodecError::InvalidValue {
                reason: "SMC resampling weight set is empty",
            })?;
        for mass in &mut masses {
            *mass /= common_divisor;
        }
    }
    Ok(masses)
}

fn checked_mass_product(factors: &[u128]) -> Result<u128, CampaignCodecError> {
    factors.iter().try_fold(1_u128, |product, factor| {
        product
            .checked_mul(*factor)
            .ok_or(CampaignCodecError::InvalidValue {
                reason: "SMC resampling integer mass overflows",
            })
    })
}

fn checked_mass_total(masses: &[u128]) -> Result<u128, CampaignCodecError> {
    masses.iter().try_fold(0_u128, |total, mass| {
        total
            .checked_add(*mass)
            .ok_or(CampaignCodecError::InvalidValue {
                reason: "SMC resampling mass total overflows",
            })
    })
}

fn systematic_offset(
    campaign_seed: CampaignSeed,
    stage: u32,
    total_mass: u128,
) -> Result<u128, CampaignCodecError> {
    if total_mass == 0 {
        return Err(CampaignCodecError::InvalidValue {
            reason: "SMC systematic weight total is zero",
        });
    }
    let rejection_threshold = 0_u128.wrapping_sub(total_mass) % total_mass;
    for nonce in 0..MAX_SYSTEMATIC_OFFSET_REJECTION_DRAWS {
        let mut basis = [0_u8; 44];
        basis[..32].copy_from_slice(&campaign_seed.as_bytes());
        basis[32..36].copy_from_slice(&stage.to_be_bytes());
        basis[36..].copy_from_slice(&nonce.to_be_bytes());
        let hash = CampaignHash::derive("crucible.campaign.smc-systematic-offset.v1", &basis);
        let mut sample_bytes = [0_u8; 16];
        sample_bytes.copy_from_slice(&hash.as_bytes()[..16]);
        let sample = u128::from_be_bytes(sample_bytes);
        if sample >= rejection_threshold {
            return Ok(sample % total_mass);
        }
    }
    Err(CampaignCodecError::InvalidValue {
        reason: "SMC systematic offset rejection limit exceeded",
    })
}
