//! Unit tests for sequential Monte Carlo staging, weights, and systematic resampling.

// crucible-lint: allow panic-shortcut -- fixture construction uses exact panic localization.
#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use crucible_store::content_store::{ContentId, ObjectKind};

use super::*;
use crate::{
    CampaignSnapshotId, ChoiceDomainSemanticId, ChoiceValue, ExactRational, ProbabilityModelId,
    SelectableSemanticId, SequentialMonteCarloDesign, SmcResamplingAlgorithm, SmcResamplingPolicy,
    SmcStagePlan, StatisticalDistribution, StatisticalEndpointEstimate,
    StatisticalWeightDiagnostics, StopCondition,
};

fn content_id(kind: ObjectKind, schema: u32, label: &str) -> ContentId {
    ContentId::for_bytes(kind, schema, label.as_bytes())
}

fn policy_id(label: &str) -> CampaignPolicyId {
    CampaignPolicyId::from_content_id(content_id(ObjectKind::Policy, 5, label)).expect("policy ID")
}

fn snapshot_id(label: &str) -> CampaignSnapshotId {
    CampaignSnapshotId::from_content_id(content_id(ObjectKind::CampaignSnapshot, 3, label))
        .expect("snapshot ID")
}

fn endpoint(
    coordinate: u64,
    label: &str,
    target: StatisticalRational,
    proposal: StatisticalRational,
    weight: StatisticalRational,
) -> StatisticalEndpointEstimate {
    StatisticalEndpointEstimate::new(
        coordinate,
        ProposalId::from_content_id(content_id(ObjectKind::CampaignFact, 3, label))
            .expect("proposal ID"),
        AttemptId::from_content_id(content_id(ObjectKind::CampaignFact, 9, label))
            .expect("attempt ID"),
        ObservationId::from_content_id(content_id(ObjectKind::Observation, 14, label))
            .expect("observation ID"),
        BranchPathId::from_content_id(content_id(ObjectKind::CampaignFact, 2, label))
            .expect("path ID"),
        target,
        proposal,
        weight,
    )
}

fn report(
    policy: CampaignPolicyId,
    labels: [&str; 2],
    weights: [StatisticalRational; 2],
    effective_sample_size: StatisticalRational,
) -> StatisticalEstimateReport {
    let endpoints = labels
        .into_iter()
        .zip(weights)
        .enumerate()
        .map(|(coordinate, (label, weight))| {
            endpoint(
                coordinate as u64,
                label,
                StatisticalRational::new(1, 2).expect("target probability"),
                StatisticalRational::new(1, 2).expect("proposal probability"),
                weight,
            )
        })
        .collect();
    StatisticalEstimateReport::new(
        snapshot_id("snapshot"),
        policy,
        endpoints,
        StatisticalWeightDiagnostics::new(
            StatisticalRational::new(1, 2).expect("concentration"),
            effective_sample_size,
        ),
    )
}

fn design(threshold_numerator: u64, threshold_denominator: u64) -> SequentialMonteCarloDesign {
    let model = ProbabilityModelId::from_hash(CampaignHash::derive("test.model", b"model"));
    let distribution = StatisticalDistribution::new(
        BTreeMap::from([
            (ChoiceValue::Boolean(false), 1),
            (ChoiceValue::Boolean(true), 1),
        ]),
        BTreeMap::from([
            (ChoiceValue::Boolean(false), 1),
            (ChoiceValue::Boolean(true), 1),
        ]),
    )
    .expect("distribution");
    let selector = SmcOpportunitySelector::new(
        SelectableSemanticId::from_hash(CampaignHash::derive("test.declaration", b"declaration")),
        ChoiceDomainSemanticId::from_hash(CampaignHash::derive("test.domain", b"domain")),
        "next-choice",
        model,
        StopCondition::NextChoice,
    )
    .expect("selector");
    let resampling = SmcResamplingPolicy::new(
        SmcResamplingAlgorithm::SystematicV1,
        ExactRational::new(threshold_numerator, threshold_denominator).expect("ESS threshold"),
    )
    .expect("resampling policy");
    SequentialMonteCarloDesign::new(
        2,
        BTreeMap::from([(model, distribution)]),
        BTreeMap::from([(1, SmcStagePlan::new(0, selector))]),
        resampling,
    )
    .expect("SMC design")
}

#[test]
fn threshold_equality_resamples_and_resets_estimator_weights() {
    let policy = policy_id("equal-threshold-policy");
    let unit = StatisticalRational::one();
    let initial = report(
        policy,
        ["equal-a", "equal-b"],
        [unit, unit],
        StatisticalRational::new(2, 1).expect("ESS"),
    );

    let generation = StatisticalGeneration::from_initial_report(
        policy,
        CampaignSeed::from_bytes([7; 32]),
        &design(1, 1),
        &initial,
    )
    .expect("generation");

    assert!(generation.resampled());
    assert!(generation.systematic_offset().is_some());
    assert_eq!(generation.normalization_factor(), unit);
    assert!(
        generation
            .slots()
            .iter()
            .all(|particle| particle.estimator_weight() == unit)
    );
    assert_eq!(
        StatisticalGeneration::from_canonical_bytes(&generation.canonical_bytes())
            .expect("canonical round trip"),
        generation
    );
    assert_eq!(
        StatisticalGeneration::from_canonical_bytes(&generation.canonical_bytes())
            .expect("canonical identity")
            .id(),
        generation.id()
    );
}

#[test]
fn effective_sample_size_above_threshold_preserves_weights() {
    let policy = policy_id("no-resample-policy");
    let weights = [
        StatisticalRational::new(1, 2).expect("weight"),
        StatisticalRational::new(3, 2).expect("weight"),
    ];
    let initial = report(
        policy,
        ["preserved-a", "preserved-b"],
        weights,
        StatisticalRational::new(8, 5).expect("ESS"),
    );

    let generation = StatisticalGeneration::from_initial_report(
        policy,
        CampaignSeed::from_bytes([8; 32]),
        &design(1, 2),
        &initial,
    )
    .expect("generation");

    assert!(!generation.resampled());
    assert_eq!(generation.systematic_offset(), None);
    assert_eq!(
        generation.normalization_factor(),
        StatisticalRational::one()
    );
    assert_eq!(
        generation
            .slots()
            .iter()
            .map(StatisticalParticleSlot::estimator_weight)
            .collect::<Vec<_>>(),
        weights
    );
}

#[test]
fn resampling_offset_ignores_observation_identity_and_tracks_duplicate_ancestors() {
    let policy = policy_id("duplicate-policy");
    let weights = [
        StatisticalRational::new(1, 81).expect("weight"),
        StatisticalRational::new(1, 1).expect("weight"),
    ];
    let effective_sample_size = StatisticalRational::new(3362, 3281).expect("ESS");
    let seed = CampaignSeed::from_bytes([9; 32]);
    let design = design(1, 1);
    let first = StatisticalGeneration::from_initial_report(
        policy,
        seed,
        &design,
        &report(
            policy,
            ["first-a", "first-b"],
            weights,
            effective_sample_size,
        ),
    )
    .expect("first generation");
    let second = StatisticalGeneration::from_initial_report(
        policy,
        seed,
        &design,
        &report(
            policy,
            ["different-a", "different-b"],
            weights,
            effective_sample_size,
        ),
    )
    .expect("second generation");

    assert_eq!(first.systematic_offset(), second.systematic_offset());
    assert_eq!(first.slots()[0].parent(), first.slots()[1].parent());
    assert!(
        first
            .slots()
            .iter()
            .all(|particle| particle.resampling_multiplicity() == 2)
    );
}

#[test]
fn generation_decode_rejects_invalid_reset_probability_and_multiplicity_state() {
    let policy = policy_id("decode-policy");
    let initial = report(
        policy,
        ["decode-a", "decode-b"],
        [StatisticalRational::one(), StatisticalRational::one()],
        StatisticalRational::new(2, 1).expect("ESS"),
    );
    let generation = StatisticalGeneration::from_initial_report(
        policy,
        CampaignSeed::from_bytes([10; 32]),
        &design(1, 1),
        &initial,
    )
    .expect("generation");

    let mut invalid_weight = generation.clone();
    invalid_weight.slots[0].estimator_weight =
        StatisticalRational::new(2, 1).expect("invalid reset weight");
    assert!(StatisticalGeneration::from_canonical_bytes(&codec::encode(&invalid_weight)).is_err());

    let mut invalid_probability = generation.clone();
    invalid_probability.slots[0].cumulative_target_probability =
        StatisticalRational::new(2, 1).expect("invalid probability");
    assert!(
        StatisticalGeneration::from_canonical_bytes(&codec::encode(&invalid_probability)).is_err()
    );

    let mut invalid_normalization = generation.clone();
    invalid_normalization.resampled = false;
    invalid_normalization.systematic_offset = None;
    invalid_normalization.normalization_factor =
        StatisticalRational::new(2, 1).expect("invalid normalization");
    assert!(
        StatisticalGeneration::from_canonical_bytes(&codec::encode(&invalid_normalization))
            .is_err()
    );

    let mut invalid_multiplicity = generation;
    invalid_multiplicity.slots[0].resampling_multiplicity = 2;
    assert!(
        StatisticalGeneration::from_canonical_bytes(&codec::encode(&invalid_multiplicity)).is_err()
    );
}

#[test]
fn common_masses_reduce_avoidable_growth_and_refuse_unrepresentable_ratios() {
    assert_eq!(
        common_integer_masses(
            [
                StatisticalRational::new(2, 3).expect("weight"),
                StatisticalRational::new(4, 3).expect("weight"),
            ]
            .into_iter(),
        )
        .expect("integer masses"),
        vec![1, 2]
    );
    assert!(
        common_integer_masses(
            [
                StatisticalRational::new(1, u128::MAX).expect("weight"),
                StatisticalRational::new(1, u128::MAX - 1).expect("weight"),
            ]
            .into_iter(),
        )
        .is_ok_and(|masses| masses == vec![u128::MAX - 1, u128::MAX])
    );
    assert!(
        common_integer_masses(
            [
                StatisticalRational::new(1, u128::MAX).expect("weight"),
                StatisticalRational::new(u128::MAX, 1).expect("weight"),
            ]
            .into_iter(),
        )
        .is_err()
    );
}

#[test]
fn estimate_counts_duplicate_slots_and_keeps_the_ordinary_result_unclamped() {
    let policy = policy_id("duplicate-estimate-policy");
    let generation = StatisticalGeneration::from_initial_report(
        policy,
        CampaignSeed::from_bytes([11; 32]),
        &design(1, 2),
        &report(
            policy,
            ["duplicate-source-a", "duplicate-source-b"],
            [StatisticalRational::one(), StatisticalRational::one()],
            StatisticalRational::new(2, 1).expect("ESS"),
        ),
    )
    .expect("input generation");
    let proposal =
        ProposalId::from_content_id(content_id(ObjectKind::CampaignFact, 3, "shared-proposal"))
            .expect("shared proposal ID");
    let attempt =
        AttemptId::from_content_id(content_id(ObjectKind::CampaignFact, 9, "shared-attempt"))
            .expect("shared attempt ID");
    let observation = ObservationId::from_content_id(content_id(
        ObjectKind::Observation,
        14,
        "shared-observation",
    ))
    .expect("shared observation ID");
    let path =
        BranchPathId::from_content_id(content_id(ObjectKind::CampaignFact, 2, "shared-path"))
            .expect("shared path ID");
    let weights = [
        StatisticalRational::new(2, 1).expect("first weight"),
        StatisticalRational::new(4, 1).expect("second weight"),
    ];
    let outcomes = generation
        .slots()
        .iter()
        .zip(weights)
        .map(|(input, weight)| {
            StatisticalParticleOutcome::new(
                1,
                input.slot(),
                input.id(),
                input.source_coordinate(),
                proposal,
                attempt,
                observation,
                path,
                StatisticalRational::new(1, 2).expect("target probability"),
                StatisticalRational::new(1, 2).expect("proposal probability"),
                weight,
            )
            .expect("particle outcome")
        })
        .collect::<Vec<_>>();
    let estimate = SequentialMonteCarloEstimateReport::new(
        snapshot_id("duplicate-estimate-snapshot"),
        policy,
        SmcResamplingAlgorithm::SystematicV1,
        vec![generation],
        StatisticalRational::new(3, 2).expect("normalization product"),
        outcomes,
        StatisticalWeightDiagnostics::new(
            StatisticalRational::new(2, 3).expect("concentration"),
            StatisticalRational::new(9, 5).expect("ESS"),
        ),
    )
    .expect("SMC estimate report");
    let event = BTreeSet::from([observation]);

    assert_eq!(
        estimate.estimate_event(&event).expect("ordinary estimate"),
        StatisticalRational::new(9, 2).expect("unclamped estimate")
    );
    assert_eq!(
        estimate
            .estimate_event_self_normalized(&event)
            .expect("self-normalized estimate"),
        StatisticalRational::one()
    );
    assert_eq!(
        estimate.estimate_event(&BTreeSet::from([ObservationId::from_content_id(
            content_id(ObjectKind::Observation, 14, "unknown-observation",)
        )
        .expect("unknown observation ID")])),
        Err(CampaignCodecError::InvalidValue {
            reason: "SMC event contains an unknown observation"
        })
    );
}
