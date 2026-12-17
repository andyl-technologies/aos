//! Unit tests for PUCT exploration guidance, coverage scoring, and branch statistics.

use super::*;

#[test]
fn branch_edge_visits_form_one_exact_positive_partition() {
    let branch_point = BranchPointId::from_hash(crate::CampaignHash::derive(
        "test.branch-edge-visits",
        b"branch-point",
    ));
    let first = BranchEdgeId::from_hash(crate::CampaignHash::derive(
        "test.branch-edge-visits",
        b"first",
    ));
    let second = BranchEdgeId::from_hash(crate::CampaignHash::derive(
        "test.branch-edge-visits",
        b"second",
    ));
    let statistics =
        BranchEdgeVisitStatistics::new(branch_point, 3, BTreeMap::from([(first, 2), (second, 1)]))
            .expect("exact visit partition");
    assert_eq!(statistics.parent_visits(), 3);
    assert_eq!(statistics.edge_visits().get(&first), Some(&2));
    assert!(matches!(
        BranchEdgeVisitStatistics::new(branch_point, 2, BTreeMap::from([(first, 1)])),
        Err(CampaignCodecError::InvalidValue {
            reason: "branch-edge visits do not partition parent visits"
        })
    ));
    assert!(matches!(
        BranchEdgeVisitStatistics::new(branch_point, 0, BTreeMap::from([(first, 0)])),
        Err(CampaignCodecError::InvalidValue {
            reason: "branch-edge visits do not partition parent visits"
        })
    ));
}

#[test]
fn neutral_branch_puct_projection_is_uniform_exact_and_fair() {
    let branch_point = BranchPointId::from_hash(crate::CampaignHash::derive(
        "test.branch-puct-projection",
        b"branch-point",
    ));
    let edges = [
        b"first".as_slice(),
        b"second".as_slice(),
        b"third".as_slice(),
    ]
    .map(|label| {
        BranchEdgeId::from_hash(crate::CampaignHash::derive(
            "test.branch-puct-projection",
            label,
        ))
    });
    let visits = BranchEdgeVisitStatistics::new(
        branch_point,
        6,
        BTreeMap::from([(edges[0], 2), (edges[1], 2), (edges[2], 2)]),
    )
    .expect("visit partition");
    let policy =
        CampaignPolicyId::from_content_id(crucible_store::content_store::ContentId::for_bytes(
            crucible_store::content_store::ObjectKind::Policy,
            5,
            b"test.branch-puct-projection.policy",
        ))
        .expect("policy id");
    let projection = BranchPuctProjection::new_uniform(
        policy,
        PuctPolicy::new(1_000_000, 50_000, 25_000),
        visits,
    )
    .expect("neutral PUCT projection");

    assert_eq!(projection.branch_point(), branch_point);
    assert_eq!(projection.policy(), policy);
    assert_eq!(projection.parent_visits(), 6);
    assert_eq!(
        projection
            .edge_statistics()
            .values()
            .map(|statistics| statistics.prior_micros())
            .sum::<u64>(),
        GUIDANCE_MICROS_PER_UNIT
    );
    let canonical_edges = projection
        .edge_statistics()
        .keys()
        .copied()
        .collect::<Vec<_>>();
    assert_eq!(
        projection.edge_statistics()[&canonical_edges[0]].prior_micros(),
        333_334
    );
    assert_eq!(
        projection.edge_statistics()[&canonical_edges[1]].prior_micros(),
        333_333
    );
    assert_eq!(
        projection.edge_statistics()[&canonical_edges[2]].prior_micros(),
        333_333
    );
    assert!(projection.edge_statistics()[&canonical_edges[0]].is_fairness_reserved());
    assert!(
        projection
            .edge_statistics()
            .iter()
            .filter(|(_, statistics)| statistics.is_fairness_reserved())
            .count()
            == 1
    );
    assert!(
        projection
            .edge_statistics()
            .values()
            .all(|statistics| { statistics.reward_sum_micros() == 0 && !statistics.is_novel() })
    );
    assert_eq!(projection.edge_scores().len(), 3);
}

#[test]
fn candidate_evidence_reuses_completed_edges_and_scores_one_prospective_edge() {
    let branch_point = BranchPointId::from_hash(crate::CampaignHash::derive(
        "test.branch-puct-candidate",
        b"branch-point",
    ));
    let completed = BranchEdgeId::from_hash(crate::CampaignHash::derive(
        "test.branch-puct-candidate",
        b"completed",
    ));
    let prospective = BranchEdgeId::from_hash(crate::CampaignHash::derive(
        "test.branch-puct-candidate",
        b"prospective",
    ));
    let policy =
        CampaignPolicyId::from_content_id(crucible_store::content_store::ContentId::for_bytes(
            crucible_store::content_store::ObjectKind::Policy,
            5,
            b"test.branch-puct-candidate.policy",
        ))
        .expect("policy id");
    let projection = BranchPuctProjection::new_with_evidence(
        policy,
        PuctPolicy::new(1_000_000, 50_000, 25_000),
        BranchEdgeVisitStatistics::new(branch_point, 2, BTreeMap::from([(completed, 2)]))
            .expect("completed visit partition"),
        BranchPuctProjectedEvidence {
            prior_weights: BTreeMap::from([(completed, 1)]),
            novelty_events: BTreeMap::from([(completed, 3)]),
            rarity_weights: BTreeMap::new(),
            finding_weights: BTreeMap::from([(FindingKind::Divergence, 7)]),
            finding_events: BTreeMap::from([(
                completed,
                BTreeMap::from([(FindingKind::Divergence, 1)]),
            )]),
            objective_reward_micros: BTreeMap::new(),
            proximity_weight_micros: 0,
            proximity_scores_micros: BTreeMap::new(),
        },
    )
    .expect("completed projection");

    let completed_evidence = projection
        .candidate_evidence(completed)
        .expect("completed evidence");
    assert_eq!(
        completed_evidence.statistics,
        projection.edge_statistics()[&completed]
    );
    assert_eq!(completed_evidence.novelty_events, 3);
    assert_eq!(
        completed_evidence.finding_events,
        BTreeMap::from([(FindingKind::Divergence, 1)])
    );

    let prospective_evidence = projection
        .candidate_evidence(prospective)
        .expect("prospective evidence");
    assert_eq!(prospective_evidence.statistics.parent_visits(), 2);
    assert_eq!(prospective_evidence.statistics.edge_visits(), 0);
    assert_eq!(prospective_evidence.statistics.reward_sum_micros(), 0);
    assert_eq!(prospective_evidence.statistics.prior_micros(), 500_000);
    assert!(!prospective_evidence.statistics.is_novel());
    assert!(prospective_evidence.statistics.is_fairness_reserved());
    assert_eq!(prospective_evidence.novelty_events, 0);
    assert!(prospective_evidence.finding_events.is_empty());
}

#[test]
fn explicit_prior_weights_normalize_exactly_with_edge_order_remainders() {
    let branch_point = BranchPointId::from_hash(crate::CampaignHash::derive(
        "test.weighted-branch-puct",
        b"branch-point",
    ));
    let mut edges = [b"one".as_slice(), b"two".as_slice(), b"three".as_slice()]
        .into_iter()
        .map(|label| {
            BranchEdgeId::from_hash(crate::CampaignHash::derive(
                "test.weighted-branch-puct",
                label,
            ))
        })
        .collect::<Vec<_>>();
    edges.sort_unstable();
    let [first, second, prospective] = edges.as_slice() else {
        panic!("three weighted edges")
    };
    let policy =
        CampaignPolicyId::from_content_id(crucible_store::content_store::ContentId::for_bytes(
            crucible_store::content_store::ObjectKind::Policy,
            5,
            b"test.weighted-branch-puct.policy",
        ))
        .expect("policy id");
    let projection = BranchPuctProjection::new_with_evidence(
        policy,
        PuctPolicy::new(1_000_000, 0, 0),
        BranchEdgeVisitStatistics::new(
            branch_point,
            2,
            BTreeMap::from([(*first, 1), (*second, 1)]),
        )
        .expect("weighted visit partition"),
        BranchPuctProjectedEvidence {
            prior_weights: BTreeMap::from([(*first, 1), (*second, 2)]),
            novelty_events: BTreeMap::new(),
            rarity_weights: BTreeMap::new(),
            finding_weights: BTreeMap::new(),
            finding_events: BTreeMap::new(),
            objective_reward_micros: BTreeMap::new(),
            proximity_weight_micros: 0,
            proximity_scores_micros: BTreeMap::new(),
        },
    )
    .expect("weighted projection");
    assert_eq!(projection.edge_statistics()[first].prior_micros(), 333_334);
    assert_eq!(projection.edge_statistics()[second].prior_micros(), 666_666);

    let prospective_evidence = projection
        .candidate_evidence_with_prior(*prospective, 3)
        .expect("weighted prospective evidence");
    assert_eq!(prospective_evidence.statistics.prior_micros(), 500_000);
    for (index, raw_weight) in [1, 3, u64::MAX].into_iter().enumerate() {
        let candidate = BranchEdgeId::from_hash(crate::CampaignHash::derive(
            "test.weighted-branch-puct.prospective",
            &index.to_be_bytes(),
        ));
        let mut expected_weights = projection.edge_prior_weights().clone();
        expected_weights.insert(candidate, raw_weight);
        let expected = normalize_prior_weights(&expected_weights)
            .expect("reference prospective normalization")[&candidate];
        assert_eq!(
            projection
                .candidate_evidence_with_prior(candidate, raw_weight)
                .expect("prospective normalization")
                .statistics
                .prior_micros(),
            expected
        );
    }
    assert!(matches!(
        projection.candidate_evidence_with_prior(*prospective, 0),
        Err(CampaignCodecError::InvalidValue {
            reason: "prospective branch prior weight is zero"
        })
    ));
}

#[test]
fn empty_branch_puct_projection_has_no_synthetic_prior_or_fairness() {
    let branch_point = BranchPointId::from_hash(crate::CampaignHash::derive(
        "test.empty-branch-puct-projection",
        b"branch-point",
    ));
    let policy =
        CampaignPolicyId::from_content_id(crucible_store::content_store::ContentId::for_bytes(
            crucible_store::content_store::ObjectKind::Policy,
            5,
            b"test.empty-branch-puct-projection.policy",
        ))
        .expect("policy id");
    let projection = BranchPuctProjection::new_uniform(
        policy,
        PuctPolicy::new(1_000_000, 50_000, 25_000),
        BranchEdgeVisitStatistics::new(branch_point, 0, BTreeMap::new())
            .expect("empty visit partition"),
    )
    .expect("empty neutral PUCT projection");
    assert_eq!(projection.parent_visits(), 0);
    assert!(projection.edge_statistics().is_empty());
    assert!(projection.edge_scores().is_empty());
}

#[test]
fn branch_puct_projection_applies_only_exact_positive_novelty_events() {
    let branch_point = BranchPointId::from_hash(crate::CampaignHash::derive(
        "test.branch-puct-novelty",
        b"branch-point",
    ));
    let edge = BranchEdgeId::from_hash(crate::CampaignHash::derive(
        "test.branch-puct-novelty",
        b"edge",
    ));
    let foreign = BranchEdgeId::from_hash(crate::CampaignHash::derive(
        "test.branch-puct-novelty",
        b"foreign",
    ));
    let policy =
        CampaignPolicyId::from_content_id(crucible_store::content_store::ContentId::for_bytes(
            crucible_store::content_store::ObjectKind::Policy,
            5,
            b"test.branch-puct-novelty.policy",
        ))
        .expect("policy id");
    let visits = || {
        BranchEdgeVisitStatistics::new(branch_point, 1, BTreeMap::from([(edge, 1)]))
            .expect("visit partition")
    };
    let projection = BranchPuctProjection::new_with_novelty(
        policy,
        PuctPolicy::new(0, 75_000, 0),
        visits(),
        BTreeMap::from([(edge, 2)]),
    )
    .expect("novel PUCT projection");
    assert_eq!(
        projection.edge_novelty_events(),
        &BTreeMap::from([(edge, 2)])
    );
    assert!(projection.edge_statistics()[&edge].is_novel());
    assert_eq!(
        projection.edge_scores()[&edge].novelty_bonus_micros(),
        75_000
    );
    assert!(matches!(
        BranchPuctProjection::new_with_novelty(
            policy,
            PuctPolicy::new(0, 75_000, 0),
            visits(),
            BTreeMap::from([(foreign, 1)]),
        ),
        Err(CampaignCodecError::InvalidValue {
            reason: "branch novelty events disagree with completed edges"
        })
    ));
    assert!(matches!(
        BranchPuctProjection::new_with_novelty(
            policy,
            PuctPolicy::new(0, 75_000, 0),
            visits(),
            BTreeMap::from([(edge, 0)]),
        ),
        Err(CampaignCodecError::InvalidValue {
            reason: "branch novelty events disagree with completed edges"
        })
    ));

    let finding = BranchPuctProjection::new_with_evidence(
        policy,
        PuctPolicy::new(0, 0, 0),
        visits(),
        BranchPuctProjectedEvidence {
            prior_weights: BTreeMap::from([(edge, 1)]),
            novelty_events: BTreeMap::new(),
            rarity_weights: BTreeMap::new(),
            finding_weights: BTreeMap::from([(FindingKind::Divergence, u64::MAX)]),
            finding_events: BTreeMap::from([(
                edge,
                BTreeMap::from([(FindingKind::Divergence, 2)]),
            )]),
            objective_reward_micros: BTreeMap::new(),
            proximity_weight_micros: 0,
            proximity_scores_micros: BTreeMap::new(),
        },
    )
    .expect("weighted finding projection");
    assert_eq!(
        finding.edge_finding_events(),
        &BTreeMap::from([(edge, BTreeMap::from([(FindingKind::Divergence, 2)]),)])
    );
    assert_eq!(
        finding.edge_statistics()[&edge].reward_sum_micros(),
        i64::MAX
    );
    assert!(matches!(
        BranchPuctProjection::new_with_evidence(
            policy,
            PuctPolicy::new(0, 0, 0),
            visits(),
            BranchPuctProjectedEvidence {
                prior_weights: BTreeMap::from([(edge, 1)]),
                novelty_events: BTreeMap::new(),
                rarity_weights: BTreeMap::new(),
                finding_weights: BTreeMap::new(),
                finding_events: BTreeMap::from([(
                    edge,
                    BTreeMap::from([(FindingKind::Divergence, 1)]),
                )]),
                objective_reward_micros: BTreeMap::new(),
                proximity_weight_micros: 0,
                proximity_scores_micros: BTreeMap::new(),
            },
        ),
        Err(CampaignCodecError::InvalidValue {
            reason: "branch finding events disagree with completed edges or policy"
        })
    ));
}

#[test]
fn branch_puct_projection_wires_novelty_counts_rarity_mass_and_assertion_proximity() {
    let branch_point = BranchPointId::from_hash(crate::CampaignHash::derive(
        "test.branch-puct-full-wiring",
        b"branch-point",
    ));
    let edge_common = BranchEdgeId::from_hash(crate::CampaignHash::derive(
        "test.branch-puct-full-wiring",
        b"common",
    ));
    let edge_rich = BranchEdgeId::from_hash(crate::CampaignHash::derive(
        "test.branch-puct-full-wiring",
        b"rich",
    ));
    let policy =
        CampaignPolicyId::from_content_id(crucible_store::content_store::ContentId::for_bytes(
            crucible_store::content_store::ObjectKind::Policy,
            5,
            b"test.branch-puct-full-wiring.policy",
        ))
        .expect("policy id");
    let puct =
        PuctPolicy::with_novelty_and_rarity(1_000_000, 250_000, 0, 4_000_000, 500_000, 2_000_000);
    let visits = BranchEdgeVisitStatistics::new(
        branch_point,
        2,
        BTreeMap::from([(edge_common, 1), (edge_rich, 1)]),
    )
    .expect("visit partition");
    let projection = BranchPuctProjection::new_with_evidence(
        policy,
        puct,
        visits,
        BranchPuctProjectedEvidence {
            prior_weights: BTreeMap::from([(edge_common, 1), (edge_rich, 1)]),
            novelty_events: BTreeMap::from([(edge_common, 1), (edge_rich, 500)]),
            rarity_weights: BTreeMap::from([
                (edge_common, RARITY_WEIGHT_SCALE),
                (edge_rich, RARITY_WEIGHT_SCALE * 10),
            ]),
            finding_weights: BTreeMap::new(),
            finding_events: BTreeMap::new(),
            objective_reward_micros: BTreeMap::new(),
            proximity_weight_micros: 1_000_000,
            proximity_scores_micros: BTreeMap::from([(edge_common, 100_000), (edge_rich, 500_000)]),
        },
    )
    .expect("projection with novelty counts, rarity mass, and proximity");

    let common_stats = projection.edge_statistics()[&edge_common];
    let rich_stats = projection.edge_statistics()[&edge_rich];
    assert_eq!(common_stats.novelty_events(), 1);
    assert_eq!(rich_stats.novelty_events(), 500);
    assert_eq!(common_stats.rarity_mass(), RARITY_WEIGHT_SCALE);
    assert_eq!(rich_stats.rarity_mass(), RARITY_WEIGHT_SCALE * 10);
    assert_eq!(
        projection.edge_proximity_reward_micros()[&edge_common],
        100_000
    );
    assert_eq!(
        projection.edge_proximity_reward_micros()[&edge_rich],
        500_000
    );
    assert_eq!(common_stats.reward_sum_micros(), 100_000);
    assert_eq!(rich_stats.reward_sum_micros(), 500_000);

    let common_score = projection.edge_scores()[&edge_common];
    let rich_score = projection.edge_scores()[&edge_rich];
    assert!(rich_score.novelty_bonus_micros() > common_score.novelty_bonus_micros());
    assert!(rich_score.rarity_bonus_micros() > common_score.rarity_bonus_micros());
    assert!(rich_score.mean_reward_micros() > common_score.mean_reward_micros());
    assert!(rich_score.total_micros() > common_score.total_micros());
}

#[test]
fn fixed_point_puct_score_uses_exact_staged_rounding() {
    let statistics = PuctEdgeStatistics::new(4, 1, -3_000_000, 500_000, 1, 0, true)
        .expect("valid PUCT statistics");
    let score = PuctScore::derive(PuctPolicy::new(1_000_000, 200_000, 100_000), statistics)
        .expect("exact PUCT score");

    assert_eq!(score.mean_reward_micros(), -3_000_000);
    assert_eq!(score.exploration_bonus_micros(), 500_000);
    assert_eq!(score.novelty_bonus_micros(), 200_000);
    assert_eq!(score.rarity_bonus_micros(), 0);
    assert_eq!(score.fairness_bonus_micros(), 100_000);
    assert_eq!(score.total_micros(), -2_200_000);
}

#[test]
fn fixed_point_puct_discriminates_novelty_counts_and_rarity_mass() {
    let policy =
        PuctPolicy::with_novelty_and_rarity(1_000_000, 250_000, 0, 4_000_000, 500_000, 2_000_000);
    let one_novel =
        PuctEdgeStatistics::new(4, 1, 0, 500_000, 1, RARITY_WEIGHT_SCALE, false).expect("one");
    let five_hundred_novel =
        PuctEdgeStatistics::new(4, 1, 0, 500_000, 500, RARITY_WEIGHT_SCALE * 10, false)
            .expect("five hundred");

    let score_one = PuctScore::derive(policy, one_novel).expect("score one");
    let score_many = PuctScore::derive(policy, five_hundred_novel).expect("score many");

    assert_eq!(score_one.novelty_bonus_micros(), 250_000);
    assert_eq!(score_one.rarity_bonus_micros(), 500_000);
    assert_eq!(score_many.novelty_bonus_micros(), 4_000_000);
    assert_eq!(score_many.rarity_bonus_micros(), 2_000_000);
    assert!(score_many.total_micros() > score_one.total_micros());
}

#[test]
fn fixed_point_puct_square_root_rounds_down() {
    let statistics =
        PuctEdgeStatistics::new(2, 0, 0, 1_000_000, 0, 0, false).expect("valid PUCT statistics");
    let score =
        PuctScore::derive(PuctPolicy::new(1_000_000, 0, 0), statistics).expect("exact PUCT score");

    assert_eq!(score.exploration_bonus_micros(), 1_414_213);
    assert_eq!(score.total_micros(), 1_414_213);
}

#[test]
fn fixed_point_puct_signed_mean_truncates_toward_zero() {
    let statistics =
        PuctEdgeStatistics::new(2, 2, -3_000_001, 0, 0, 0, false).expect("valid PUCT statistics");
    let score = PuctScore::derive(PuctPolicy::new(0, 0, 0), statistics).expect("exact PUCT score");

    assert_eq!(score.mean_reward_micros(), -1_500_000);
    assert_eq!(score.total_micros(), -1_500_000);
}

#[test]
fn fixed_point_puct_saturates_positive_terms_and_total() {
    let statistics = PuctEdgeStatistics::new(
        u64::MAX,
        1,
        i64::MAX,
        GUIDANCE_MICROS_PER_UNIT,
        1,
        u64::MAX,
        true,
    )
    .expect("valid PUCT statistics");
    let score = PuctScore::derive(
        PuctPolicy::with_novelty_and_rarity(
            u64::MAX,
            u64::MAX,
            u64::MAX,
            u64::MAX,
            u64::MAX,
            u64::MAX,
        ),
        statistics,
    )
    .expect("saturated PUCT score");

    assert_eq!(score.exploration_bonus_micros(), i64::MAX as u64);
    assert_eq!(score.novelty_bonus_micros(), i64::MAX as u64);
    assert_eq!(score.rarity_bonus_micros(), i64::MAX as u64);
    assert_eq!(score.fairness_bonus_micros(), i64::MAX as u64);
    assert_eq!(score.total_micros(), i64::MAX);
}

#[test]
fn fixed_point_puct_rejects_inconsistent_statistics() {
    assert_eq!(
        PuctEdgeStatistics::new(0, 1, 0, 0, 0, 0, false),
        Err(CampaignCodecError::InvalidValue {
            reason: "PUCT edge visits exceed parent visits",
        })
    );
    assert_eq!(
        PuctEdgeStatistics::new(0, 0, 1, 0, 0, 0, false),
        Err(CampaignCodecError::InvalidValue {
            reason: "unvisited PUCT edge has reward, novelty, or rarity",
        })
    );
    assert_eq!(
        PuctEdgeStatistics::new(2, 0, 0, 0, 1, 0, false),
        Err(CampaignCodecError::InvalidValue {
            reason: "unvisited PUCT edge has reward, novelty, or rarity",
        })
    );
    assert_eq!(
        PuctEdgeStatistics::new(2, 0, 0, 0, 0, RARITY_WEIGHT_SCALE, false),
        Err(CampaignCodecError::InvalidValue {
            reason: "unvisited PUCT edge has reward, novelty, or rarity",
        })
    );
    assert_eq!(
        PuctEdgeStatistics::new(0, 0, 0, GUIDANCE_MICROS_PER_UNIT + 1, 0, 0, false),
        Err(CampaignCodecError::InvalidValue {
            reason: "PUCT prior exceeds one",
        })
    );
}

#[test]
fn progressive_widening_uses_exact_irrational_ceiling() {
    let policy = ProgressiveWideningPolicy::new(
        crate::ExactRational::new(2, 1).expect("widening multiplier"),
        crate::ExactRational::new(1, 2).expect("square-root exponent"),
        0,
        64,
        1,
    )
    .expect("widening policy");

    let after_two = ProgressiveWideningDecision::derive(policy, 2, 0).expect("widening decision");
    assert_eq!(after_two.permitted_children(), 3);
    let after_four = ProgressiveWideningDecision::derive(policy, 4, 0).expect("widening decision");
    assert_eq!(after_four.permitted_children(), 4);

    assert_eq!(
        square_root_ratio_capped(u64::MAX, u64::MAX, u64::MAX, u64::MAX),
        4_294_967_296
    );
}

#[test]
fn progressive_widening_square_root_matches_small_exact_products() {
    for numerator in 0_u64..=5 {
        for denominator in 1_u64..=5 {
            for visits in 0_u64..=100 {
                let cap = 20_u64;
                let right = u128::from(numerator) * u128::from(numerator) * u128::from(visits);
                let expected = (0..=cap)
                    .find(|candidate| {
                        let scaled = u128::from(*candidate) * u128::from(denominator);
                        scaled * scaled >= right
                    })
                    .unwrap_or(cap);
                assert_eq!(
                    square_root_ratio_capped(numerator, denominator, visits, cap),
                    expected,
                    "a={numerator}, b={denominator}, N={visits}"
                );
            }
        }
    }
}

#[test]
fn progressive_widening_initial_allocation_and_visit_floor_are_exact() {
    let policy = ProgressiveWideningPolicy::new(
        crate::ExactRational::new(2, 1).expect("widening multiplier"),
        crate::ExactRational::new(1, 2).expect("square-root exponent"),
        3,
        64,
        2,
    )
    .expect("widening policy");

    let initial =
        ProgressiveWideningDecision::derive(policy, 0, 2).expect("initial widening decision");
    assert_eq!(initial.permitted_children(), 3);
    assert_eq!(initial.required_completed_visits(), 0);
    assert!(initial.is_eligible());

    let blocked = ProgressiveWideningDecision::derive(policy, 5, 3)
        .expect("feedback-gated widening decision");
    assert_eq!(blocked.permitted_children(), 5);
    assert_eq!(blocked.required_completed_visits(), 6);
    assert!(!blocked.is_visit_floor_satisfied());
    assert!(!blocked.is_eligible());

    let ready = ProgressiveWideningDecision::derive(policy, 6, 3)
        .expect("feedback-ready widening decision");
    assert_eq!(ready.permitted_children(), 5);
    assert!(ready.is_visit_floor_satisfied());
    assert!(ready.is_eligible());
}

#[test]
fn progressive_widening_caps_overflowing_power_laws_and_visit_floors() {
    let policy = ProgressiveWideningPolicy::new(
        crate::ExactRational::new(u64::MAX, 1).expect("widening multiplier"),
        crate::ExactRational::new(1, 1).expect("linear exponent"),
        1,
        u64::MAX,
        u64::MAX,
    )
    .expect("widening policy");
    let decision = ProgressiveWideningDecision::derive(policy, u64::MAX, u64::MAX - 1)
        .expect("bounded widening decision");

    assert_eq!(decision.permitted_children(), u64::MAX);
    assert!(decision.required_completed_visits() > u128::from(u64::MAX));
    assert!(!decision.is_eligible());
    assert_eq!(
        ProgressiveWideningDecision::derive(policy, 0, u64::MAX),
        Ok(ProgressiveWideningDecision {
            permitted_children: 1,
            required_completed_visits: u128::from(u64::MAX) * u128::from(u64::MAX),
            visit_floor_satisfied: false,
            eligible: false,
        })
    );
}

#[test]
fn progressive_widening_rejects_children_above_the_hard_cap() {
    let policy = ProgressiveWideningPolicy::new(
        crate::ExactRational::new(1, 1).expect("widening multiplier"),
        crate::ExactRational::new(0, 1).expect("constant exponent"),
        1,
        1,
        1,
    )
    .expect("widening policy");

    assert_eq!(
        ProgressiveWideningDecision::derive(policy, 0, 2),
        Err(CampaignCodecError::InvalidValue {
            reason: "progressive-widening child count exceeds policy",
        })
    );
}
