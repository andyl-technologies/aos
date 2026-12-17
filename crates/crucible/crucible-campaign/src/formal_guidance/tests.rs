//! Unit and benchmark tests for Lean-guided exploration, lineage pinning,
//! soft/hard semantic deduplication, fleet equivalence, and guided-vs-unguided
//! spatial-network search.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crucible_store::content_store::{ContentId, ObjectKind};
use serde_json::{Value, json};

use super::*;
use crate::{
    BranchBudget, BranchEdgeId, BranchEdgeVisitStatistics, BranchPointId, BranchPuctProjection,
    BranchRequest, BranchRequestCause, CampaignCommandId, CampaignLineage, CampaignMode,
    CampaignPlanningBundle, CampaignPolicy, CampaignPolicyId, CampaignRecordKind, CampaignRoots,
    CampaignSeed, CampaignSnapshot, CampaignSnapshotId, CandidateGeneratorAlgorithm,
    CandidateGeneratorSpec, CandidateSource, CanonicalPuctPlanner, ChoiceDomain, ChoiceDomainId,
    ChoiceDomainSemanticId, ChoiceOpportunityId, ChoicePolicy, ChoiceValue,
    ConfigurationArtifactId, ContinuationProjection, ContinuationState, CoverageProjection,
    ExactRational, ExplorerPolicy, FairnessPolicy, FormalGuidedPuctPlanner, IntegerDomain,
    IntegerRepresentation, IntegerValue, MerkleMap, ObjectEnvelope, PlannerCandidateBudget,
    PlannerCandidateGuidance, PlannerInvocation, PlannerProposalDisposition, PlannerRequest,
    PlanningBudget, PlanningScanPage, PlanningScanPosition, ProgressiveWideningPolicy, Proposal,
    PuctEdgeStatistics, PuctPolicy, PurePlannerEngine, RetentionPolicy, ScenarioArtifactId,
    ScenarioDefId, Selection, StopCondition, test_budget_ledger_id,
};

fn test_config_id(label: &str) -> ConfigurationId {
    ConfigurationId::from_hash(CampaignHash::derive("test.config", label.as_bytes()))
}

fn test_lineage() -> CampaignLineage {
    let scenario = ScenarioDefId::from_hash(CampaignHash::derive("test.scenario", b"spatial"));
    let scenario_content = ScenarioArtifactId::from_content_id(ContentId::for_bytes(
        ObjectKind::Scenario,
        1,
        b"spatial-scenario",
    ))
    .expect("scenario artifact id");
    let genesis = test_config_id("genesis");
    let genesis_content = ConfigurationArtifactId::from_content_id(ContentId::for_bytes(
        ObjectKind::Configuration,
        1,
        b"spatial-genesis",
    ))
    .expect("genesis artifact id");
    let mut protocols = BTreeMap::new();
    protocols.insert(String::from("formal_oracle"), 1);

    CampaignLineage::new(
        scenario,
        scenario_content,
        genesis,
        genesis_content,
        "0.1.0-test",
        "qemu-11.1.1-test",
        protocols,
        1,
        1,
    )
    .expect("valid test lineage")
}

fn test_planning_view() -> CampaignPlanningView {
    let empty_root = MerkleMap::empty_content_id().expect("empty merkle root");
    let roots = CampaignRoots {
        graph: empty_root,
        exploration: empty_root,
        observations: empty_root,
        corpus: empty_root,
        coverage: empty_root,
        findings: empty_root,
        pins: empty_root,
        accounting: empty_root,
        coordination: empty_root,
    };
    let lineage_id = test_lineage().id().expect("lineage id");
    let policy_id = CampaignPolicyId::from_content_id(ContentId::for_bytes(
        ObjectKind::Policy,
        5,
        b"test-policy",
    ))
    .expect("policy id");
    let snapshot = CampaignSnapshot::genesis(lineage_id, policy_id, roots, test_budget_ledger_id())
        .expect("genesis snapshot");
    snapshot.planning_view()
}

fn base_puct_score(parent_visits: u64, edge_visits: u64, reward_sum_micros: i64) -> PuctScore {
    let policy = PuctPolicy::new(1_000_000, 100_000, 50_000);
    let stats = PuctEdgeStatistics::new(
        parent_visits,
        edge_visits,
        reward_sum_micros,
        500_000,
        0,
        0,
        false,
    )
    .expect("puct stats");
    PuctScore::derive(policy, stats).expect("puct score")
}

fn spatial_oracle_binary() -> Option<PathBuf> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir.parent()?.parent()?.parent()?;
    let candidate = workspace_root.join("formal/crucible/.lake/build/bin/spatial-pacing-oracle");
    candidate.is_file().then_some(candidate)
}

#[test]
fn campaign_lineage_pins_formal_oracle_and_rejects_mismatches() {
    let unguided = test_lineage();
    assert!(unguided.formal_oracle().is_none());

    // Serde omits `formal_oracle` when absent, preserving legacy JSON compatibility.
    let unguided_json = serde_json::to_value(&unguided).expect("serialize unguided lineage");
    assert!(unguided_json.get("formal_oracle").is_none());
    let decoded_unguided: CampaignLineage =
        serde_json::from_value(unguided_json).expect("deserialize unguided lineage");
    assert_eq!(decoded_unguided, unguided);

    // Canonical binary encoding uses v1 for unguided lineages.
    let unguided_bytes = unguided.canonical_bytes();
    assert_eq!(&unguided_bytes[..4], &1_u32.to_be_bytes());
    assert_eq!(
        CampaignLineage::from_canonical_bytes(&unguided_bytes).expect("decode v1 lineage"),
        unguided
    );

    let pin_soft = FormalOracleLineagePin::new(
        "crucible-workload:v1:spatial-pacing",
        vec![
            ChannelRequirement::channel_only(TraceChannel::FAULT_SIGNAL),
            ChannelRequirement::with_min_payload_bytes(TraceChannel::NET_FRAMES, 128),
        ],
        AbstractDedupMode::Soft,
    )
    .expect("valid pin");

    // Reversed channel order normalizes to identical canonical pin.
    let pin_soft_reordered = FormalOracleLineagePin::new(
        "crucible-workload:v1:spatial-pacing",
        vec![
            ChannelRequirement::with_min_payload_bytes(TraceChannel::NET_FRAMES, 128),
            ChannelRequirement::channel_only(TraceChannel::FAULT_SIGNAL),
        ],
        AbstractDedupMode::Soft,
    )
    .expect("valid reordered pin");
    assert_eq!(pin_soft, pin_soft_reordered);

    let guided_soft = unguided
        .clone()
        .with_formal_oracle(pin_soft.clone())
        .expect("attach pin");
    assert_eq!(guided_soft.formal_oracle(), Some(&pin_soft));
    assert_ne!(
        guided_soft.id().expect("guided id"),
        unguided.id().expect("unguided id")
    );

    // Canonical binary v2 round-trip and JSON round-trip.
    let guided_bytes = guided_soft.canonical_bytes();
    assert_eq!(&guided_bytes[..4], &2_u32.to_be_bytes());
    assert_eq!(
        CampaignLineage::from_canonical_bytes(&guided_bytes).expect("decode v2 lineage"),
        guided_soft
    );
    let guided_json = serde_json::to_string(&guided_soft).expect("serialize guided lineage");
    let decoded_guided: CampaignLineage =
        serde_json::from_str(&guided_json).expect("deserialize guided lineage");
    assert_eq!(decoded_guided, guided_soft);

    // Changing oracle digest or dedup mode changes lineage identity and fails verification.
    let pin_other_digest = FormalOracleLineagePin::new(
        "crucible-workload:v2:spatial-pacing",
        pin_soft.required_channels.clone(),
        AbstractDedupMode::Soft,
    )
    .expect("other digest pin");
    let pin_hard = FormalOracleLineagePin::new(
        "crucible-workload:v1:spatial-pacing",
        pin_soft.required_channels.clone(),
        AbstractDedupMode::Hard,
    )
    .expect("hard dedup pin");
    let pin_other_channels = FormalOracleLineagePin::new(
        "crucible-workload:v1:spatial-pacing",
        vec![ChannelRequirement::with_min_payload_bytes(
            TraceChannel::NET_FRAMES,
            256,
        )],
        AbstractDedupMode::Soft,
    )
    .expect("other channels pin");

    let guided_other_digest = unguided
        .clone()
        .with_formal_oracle(pin_other_digest.clone())
        .expect("guided other digest");
    let guided_hard = unguided
        .clone()
        .with_formal_oracle(pin_hard.clone())
        .expect("guided hard");

    assert_ne!(
        guided_soft.id().expect("soft id"),
        guided_other_digest.id().expect("other digest id")
    );
    assert_ne!(
        guided_soft.id().expect("soft id"),
        guided_hard.id().expect("hard id")
    );

    assert_eq!(
        guided_soft.verify_formal_oracle_pin(Some(&pin_soft)),
        Ok(())
    );
    assert_eq!(unguided.verify_formal_oracle_pin(None), Ok(()));
    assert!(matches!(
        unguided.verify_formal_oracle_pin(Some(&pin_soft)),
        Err(FormalOracleLineageMismatch::UnexpectedOraclePin { .. })
    ));
    assert!(matches!(
        guided_soft.verify_formal_oracle_pin(None),
        Err(FormalOracleLineageMismatch::MissingOraclePin { .. })
    ));
    assert!(matches!(
        guided_soft.verify_formal_oracle_pin(Some(&pin_other_digest)),
        Err(FormalOracleLineageMismatch::OracleDigestMismatch { .. })
    ));
    assert!(matches!(
        guided_soft.verify_formal_oracle_pin(Some(&pin_hard)),
        Err(FormalOracleLineageMismatch::DedupModeMismatch {
            expected: AbstractDedupMode::Soft,
            actual: AbstractDedupMode::Hard,
        })
    ));
    assert!(matches!(
        guided_soft.verify_formal_oracle_pin(Some(&pin_other_channels)),
        Err(FormalOracleLineageMismatch::RequiredChannelsMismatch { .. })
    ));
}

#[test]
fn soft_dedup_never_prunes_while_hard_dedup_prunes_revisited_abstract_states() {
    let planning_view = test_planning_view();
    let puct = base_puct_score(10, 1, 100_000);

    let shared_key = "beam=beam-0|link=up|inflight=high|hq=1|lq=1|fault=clean";
    let first_concrete = GuidedBranchCandidate {
        configuration_id: test_config_id("concrete-a"),
        branch_label: String::from("concrete-a"),
        puct,
        guidance: Some(OracleGuidance {
            abstract_state_key: String::from(shared_key),
            transition_kind: String::from("emit_high"),
            margins: BTreeMap::from([(String::from("bdp_headroom"), 128)]),
            fork_interest: ForkInterest {
                priority: 500,
                tags: vec![String::from("near_bdp_cliff")],
                recommended_anchor: true,
            },
            causally_relevant_seqs: vec![1, 2],
            suggested_choices: Vec::new(),
        }),
        prior_abstract_visits: 0,
        is_novel_semantic_transition: true,
        action_prior_micros: 0,
        explicit_seed_id: None,
    };
    let revisited_concrete = GuidedBranchCandidate {
        configuration_id: test_config_id("concrete-b"),
        branch_label: String::from("concrete-b"),
        puct,
        guidance: Some(OracleGuidance {
            abstract_state_key: String::from(shared_key),
            transition_kind: String::from("emit_high"),
            margins: BTreeMap::from([(String::from("bdp_headroom"), 128)]),
            fork_interest: ForkInterest {
                priority: 500,
                tags: vec![String::from("near_bdp_cliff")],
                recommended_anchor: true,
            },
            causally_relevant_seqs: vec![1, 2, 3],
            suggested_choices: Vec::new(),
        }),
        prior_abstract_visits: 3,
        is_novel_semantic_transition: false,
        action_prior_micros: 0,
        explicit_seed_id: None,
    };

    // Default mode is Soft and NEVER prunes concrete branches.
    let soft_ranker = GuidedBranchRanker::default();
    assert_eq!(soft_ranker.config().dedup.mode, AbstractDedupMode::Soft);
    let soft_report = soft_ranker.rank(
        planning_view,
        &[revisited_concrete.clone(), first_concrete.clone()],
        &[],
    );
    assert!(soft_report.pruned.is_empty());
    assert_eq!(soft_report.ranked.len(), 2);
    assert_eq!(soft_report.ranked[0].branch_label, "concrete-a");
    assert_eq!(
        soft_report.ranked[0].dedup_decision,
        SemanticDedupDecision::Explore
    );
    assert_eq!(soft_report.ranked[1].branch_label, "concrete-b");
    assert_eq!(
        soft_report.ranked[1].dedup_decision,
        SemanticDedupDecision::Deprioritize {
            revisit_count: 3,
            puct_penalty_bps: 4_500,
        }
    );
    assert!(soft_report.ranked[0].total_score_micros > soft_report.ranked[1].total_score_micros);

    // Hard mode prunes revisited abstract states while keeping the first visit.
    let hard_ranker =
        GuidedBranchRanker::new(GuidedRankingConfig::for_dedup_mode(AbstractDedupMode::Hard));
    let hard_report = hard_ranker.rank(planning_view, &[revisited_concrete, first_concrete], &[]);
    assert_eq!(hard_report.ranked.len(), 1);
    assert_eq!(hard_report.ranked[0].branch_label, "concrete-a");
    assert_eq!(hard_report.pruned.len(), 1);
    assert_eq!(hard_report.pruned[0].branch_label, "concrete-b");
    assert_eq!(
        hard_report.pruned[0].dedup_decision,
        SemanticDedupDecision::Prune
    );
}

#[test]
fn guided_branch_ranking_is_bit_identical_across_1_worker_and_4_worker_orderings() {
    let planning_view = test_planning_view();
    let seeds = vec![
        AdversarialSeed {
            seed_id: String::from("seed-bdp-fade"),
            target_invariant: String::from("bdp_headroom"),
            tags: vec![String::from("near_bdp_cliff"), String::from("beam_handoff")],
            events: vec![json!({"kind": "link_state_changed", "bandwidth_bps": 500_000})],
        },
        AdversarialSeed {
            seed_id: String::from("seed-qos-inversion"),
            target_invariant: String::from("qos_priority_preservation"),
            tags: vec![String::from("priority_contention")],
            events: vec![json!({"kind": "net_frame_observed", "priority": 1})],
        },
    ];

    let candidates: Vec<GuidedBranchCandidate> = (0_u64..8)
        .map(|idx| {
            let headroom = match idx {
                0 => 4_000,
                1 => 2_500,
                2 => 900,
                3 => 320,
                4 => 48,
                5 => 12,
                6 => 1_800,
                _ => 64,
            };
            let tags = if idx == 5 {
                vec![String::from("beam_handoff"), String::from("near_bdp_cliff")]
            } else if idx == 4 || idx == 7 {
                vec![String::from("priority_contention")]
            } else {
                vec![String::from("nominal")]
            };
            GuidedBranchCandidate {
                configuration_id: test_config_id(&format!("branch-{idx}")),
                branch_label: format!("branch-{idx}"),
                puct: base_puct_score(16, (idx % 3) + 1, (idx as i64) * 10_000),
                guidance: Some(OracleGuidance {
                    abstract_state_key: format!("beam=b{}|inflight={headroom}", idx % 3),
                    transition_kind: if idx % 2 == 0 {
                        String::from("emit_low")
                    } else {
                        String::from("emit_high")
                    },
                    margins: BTreeMap::from([(String::from("bdp_headroom"), headroom)]),
                    fork_interest: ForkInterest {
                        priority: if idx == 5 { 950 } else { (idx as u32) * 80 },
                        tags,
                        recommended_anchor: idx == 5 || idx == 7,
                    },
                    causally_relevant_seqs: vec![0, idx],
                    suggested_choices: Vec::new(),
                }),
                prior_abstract_visits: idx % 4,
                is_novel_semantic_transition: idx % 2 == 1,
                action_prior_micros: 0,
                explicit_seed_id: None,
            }
        })
        .collect();

    // Simulate 1-worker sequential discovery vs 4-worker interleaved completion orders.
    let worker_4_candidates = vec![
        candidates[3].clone(),
        candidates[7].clone(),
        candidates[1].clone(),
        candidates[5].clone(),
        candidates[0].clone(),
        candidates[6].clone(),
        candidates[2].clone(),
        candidates[4].clone(),
    ];
    let worker_4_reversed: Vec<GuidedBranchCandidate> = candidates.iter().rev().cloned().collect();
    let seeds_reversed: Vec<AdversarialSeed> = seeds.iter().rev().cloned().collect();

    let ranker = GuidedBranchRanker::default();
    let report_1w = ranker.rank(planning_view, &candidates, &seeds);
    let report_4w_a = ranker.rank(planning_view, &worker_4_candidates, &seeds_reversed);
    let report_4w_b = ranker.rank(planning_view, &worker_4_reversed, &seeds_reversed);

    assert_eq!(report_1w, report_4w_a);
    assert_eq!(report_1w, report_4w_b);
    assert_eq!(report_1w.decision_digest, report_4w_a.decision_digest);
    assert_eq!(report_1w.decision_digest, report_4w_b.decision_digest);
    assert_eq!(report_1w.ranked[0].branch_label, "branch-5");
    assert_eq!(
        report_1w.ranked[0].matched_seed_id.as_deref(),
        Some("seed-bdp-fade")
    );
}

#[test]
fn semantic_coverage_merges_with_coverage_projection_and_scores_anchors() {
    let mut tracker = SemanticCoverageTracker::new();
    let idle = OracleGuidance {
        abstract_state_key: String::from(
            "beam=beam-0|link=up|inflight=empty|hq=0|lq=0|fault=clean",
        ),
        transition_kind: String::from("idle"),
        margins: BTreeMap::from([(String::from("bdp_headroom"), 4_000)]),
        fork_interest: ForkInterest {
            priority: 10,
            tags: Vec::new(),
            recommended_anchor: false,
        },
        causally_relevant_seqs: Vec::new(),
        suggested_choices: Vec::new(),
    };
    let cliff = OracleGuidance {
        abstract_state_key: String::from(
            "beam=beam-fade|link=up|inflight=critical|hq=1|lq=1|fault=fade",
        ),
        transition_kind: String::from("beam_handoff"),
        margins: BTreeMap::from([
            (String::from("bdp_headroom"), 16),
            (String::from("queue_headroom"), 1),
        ]),
        fork_interest: ForkInterest {
            priority: 950,
            tags: vec![String::from("beam_handoff"), String::from("near_bdp_cliff")],
            recommended_anchor: true,
        },
        causally_relevant_seqs: vec![0, 2, 4],
        suggested_choices: Vec::new(),
    };

    let obs1 = tracker.observe(&idle);
    let obs2 = tracker.observe(&idle);
    let obs3 = tracker.observe(&cliff);
    assert!(obs1.is_novel_transition && obs1.is_novel_state);
    assert!(!obs2.is_novel_transition && !obs2.is_novel_state);
    assert_eq!(obs2.state_visit_count, 2);
    assert!(obs3.is_novel_transition && obs3.is_novel_state);
    assert_eq!(tracker.distinct_transition_count(), 2);
    assert_eq!(tracker.distinct_state_count(), 2);

    // Semantic coverage merges cleanly alongside basic-block identities.
    let bb_hash = CampaignHash::derive("test.bb", b"block-0x1000");
    let base_projection =
        CoverageProjection::new(BTreeSet::from([bb_hash]), BTreeSet::new()).expect("base proj");
    let merged = tracker
        .merge_into_coverage_projection(&base_projection)
        .expect("merged proj");
    assert_eq!(merged.identities().len(), 3);
    assert!(merged.identities().contains(&bb_hash));
    assert!(merged.identities().contains(&obs1.identity));
    assert!(merged.identities().contains(&obs3.identity));

    // Directed margin urgency is strictly monotonic toward the invariant cliff.
    let urgency_idle = margin_urgency_score(&idle.margins);
    let urgency_cliff = margin_urgency_score(&cliff.margins);
    let urgency_breach =
        margin_urgency_score(&BTreeMap::from([(String::from("bdp_headroom"), -64)]));
    assert!(urgency_breach > urgency_cliff);
    assert!(urgency_cliff > urgency_idle);
    assert_eq!(
        margin_urgency_objective_value(&cliff.margins),
        ObjectiveValue::Unsigned(urgency_cliff)
    );

    // Smart hot-fork anchor scoring strongly promotes cliff/handoff anchors over idle states.
    let idle_anchor = HotForkAnchorScore::from_guidance(&idle, false);
    let cliff_anchor = HotForkAnchorScore::from_guidance(&cliff, true);
    assert!(cliff_anchor > idle_anchor);
    assert!(cliff_anchor.to_anchor_priority() > idle_anchor.to_anchor_priority());
}

/// Deterministic spatial-network state used to benchmark unguided vs Lean-guided
/// search over a multi-branch satellite beam-handoff and BDP/priority cliff tree.
#[derive(Clone, Debug)]
struct SpatialSearchNode {
    path: String,
    depth: usize,
    bandwidth_bps: u64,
    rtt_us: u64,
    in_flight_bytes: u64,
    high_prio_queued: u32,
    low_prio_queued: u32,
    beam_id: &'static str,
    last_transition: &'static str,
    violated: bool,
}

impl SpatialSearchNode {
    fn genesis() -> Self {
        Self {
            path: String::from("root"),
            depth: 0,
            bandwidth_bps: 8_000_000,
            rtt_us: 4_000,
            in_flight_bytes: 0,
            high_prio_queued: 0,
            low_prio_queued: 0,
            beam_id: "beam-clear",
            last_transition: "init",
            violated: false,
        }
    }

    fn bdp_bytes(&self) -> u64 {
        (self.bandwidth_bps / 8) * self.rtt_us / 1_000_000
    }

    fn guidance(&self) -> OracleGuidance {
        let bdp = self.bdp_bytes();
        let bdp_headroom = (bdp as i64) - (self.in_flight_bytes as i64);
        let queue_headroom = 6_i64 - i64::from(self.high_prio_queued + self.low_prio_queued);
        let bucket = if bdp_headroom <= 256 {
            "critical"
        } else if bdp_headroom <= 1_000 {
            "high"
        } else {
            "low"
        };
        let mut tags = Vec::new();
        let mut priority = 10_u32;
        if self.beam_id != "beam-clear" {
            tags.push(String::from("beam_handoff"));
            priority += 350;
        }
        if bdp_headroom <= 400 {
            tags.push(String::from("near_bdp_cliff"));
            priority += 500;
        }
        if self.high_prio_queued > 0 && self.low_prio_queued > 0 {
            tags.push(String::from("priority_contention"));
            priority += 200;
        }
        OracleGuidance {
            abstract_state_key: format!(
                "beam={}|inflight={bucket}|hq={}|lq={}",
                self.beam_id, self.high_prio_queued, self.low_prio_queued
            ),
            transition_kind: String::from(self.last_transition),
            margins: BTreeMap::from([
                (String::from("bdp_headroom"), bdp_headroom),
                (String::from("queue_headroom"), queue_headroom),
            ]),
            fork_interest: ForkInterest {
                priority,
                tags,
                recommended_anchor: priority >= 500,
            },
            causally_relevant_seqs: (0..self.depth as u64).collect(),
            suggested_choices: Vec::new(),
        }
    }

    fn expand(&self) -> Vec<Self> {
        if self.depth >= 4 || self.violated {
            return Vec::new();
        }
        // Four deterministic actions per step; actions 0..2 are nominal/idle/deliver
        // paths and action 3 progresses toward the beam-fade BDP + priority cliff.
        let mut children = Vec::with_capacity(4);
        for action in 0..4_u8 {
            let mut next = self.clone();
            next.depth += 1;
            next.path = format!("{}/a{action}", self.path);
            match action {
                0 => {
                    next.last_transition = "keepalive_idle";
                }
                1 => {
                    next.in_flight_bytes = next.in_flight_bytes.saturating_sub(128);
                    next.last_transition = "deliver_ack";
                }
                2 => {
                    next.in_flight_bytes = next.in_flight_bytes.saturating_add(64);
                    next.high_prio_queued = next.high_prio_queued.saturating_add(1).min(2);
                    next.last_transition = "emit_paced_high";
                }
                _ => match self.depth {
                    0 => {
                        next.beam_id = "beam-handoff-1";
                        next.bandwidth_bps = 1_600_000; // 800 B BDP
                        next.in_flight_bytes = next.in_flight_bytes.saturating_add(256);
                        next.low_prio_queued = next.low_prio_queued.saturating_add(1);
                        next.last_transition = "beam_handoff_fade";
                    }
                    1 => {
                        next.beam_id = "beam-storm-2";
                        next.bandwidth_bps = 800_000; // 400 B BDP
                        next.in_flight_bytes = next.in_flight_bytes.saturating_add(128);
                        next.high_prio_queued = next.high_prio_queued.saturating_add(1);
                        next.last_transition = "storm_attenuation";
                    }
                    2 => {
                        next.beam_id = "beam-cliff-3";
                        next.bandwidth_bps = 500_000; // 250 B BDP
                        next.in_flight_bytes = next.in_flight_bytes.saturating_add(64);
                        next.low_prio_queued = next.low_prio_queued.saturating_add(1);
                        next.last_transition = "unpaced_low_burst";
                    }
                    _ => {
                        next.in_flight_bytes = next.in_flight_bytes.saturating_add(256);
                        next.last_transition = "bdp_overflow_burst";
                    }
                },
            }
            if next.in_flight_bytes > next.bdp_bytes() && next.low_prio_queued > 0 {
                next.violated = true;
            }
            children.push(next);
        }
        children
    }
}

#[test]
fn guided_vs_unguided_spatial_network_search_finds_cliff_in_strictly_fewer_branches() {
    let planning_view = test_planning_view();
    let uniform_puct = base_puct_score(1, 0, 0);
    let adversarial_seeds = vec![AdversarialSeed {
        seed_id: String::from("spatial-bdp-handoff-cliff"),
        target_invariant: String::from("bdp_headroom"),
        tags: vec![
            String::from("beam_handoff"),
            String::from("near_bdp_cliff"),
            String::from("priority_contention"),
        ],
        events: Vec::new(),
    }];

    // 1. Unguided exploration: uniform PUCT without Lean guidance (BFS/lexicographic frontier).
    let mut unguided_frontier: Vec<SpatialSearchNode> = SpatialSearchNode::genesis().expand();
    let mut unguided_explored = 0_usize;
    let mut unguided_found = false;
    while !unguided_frontier.is_empty() {
        let node = unguided_frontier.remove(0);
        unguided_explored += 1;
        if node.violated {
            unguided_found = true;
            break;
        }
        unguided_frontier.extend(node.expand());
    }
    assert!(
        unguided_found,
        "unguided search must eventually find the seeded cliff"
    );

    // 2. Lean-guided exploration: GuidedBranchRanker + HotForkAnchorScore +
    // margin_urgency_score + SemanticCoverageTracker + Soft dedup.
    let ranker = GuidedBranchRanker::default();
    let mut coverage = SemanticCoverageTracker::new();
    let mut guided_frontier: BTreeMap<String, SpatialSearchNode> = SpatialSearchNode::genesis()
        .expand()
        .into_iter()
        .map(|node| (node.path.clone(), node))
        .collect();
    let mut guided_explored = 0_usize;
    let mut guided_found = false;
    let mut top_anchor_priorities = Vec::new();

    while !guided_frontier.is_empty() {
        let candidates: Vec<GuidedBranchCandidate> = guided_frontier
            .values()
            .map(|node| {
                let g = node.guidance();
                let prior_visits = coverage.state_visits(&g.abstract_state_key);
                let is_novel = coverage.is_novel_transition(&g);
                GuidedBranchCandidate {
                    configuration_id: test_config_id(&node.path),
                    branch_label: node.path.clone(),
                    puct: uniform_puct,
                    guidance: Some(g),
                    prior_abstract_visits: prior_visits,
                    is_novel_semantic_transition: is_novel,
                    action_prior_micros: 0,
                    explicit_seed_id: None,
                }
            })
            .collect();

        let report = ranker.rank(planning_view, &candidates, &adversarial_seeds);
        assert!(
            report.pruned.is_empty(),
            "default Soft dedup must never prune concrete branches"
        );
        let chosen = &report.ranked[0];
        top_anchor_priorities.push(chosen.anchor_score.to_anchor_priority());
        let node = guided_frontier
            .remove(&chosen.branch_label)
            .expect("chosen branch must exist in frontier");

        let _ = coverage.observe(&node.guidance());
        guided_explored += 1;
        if node.violated {
            guided_found = true;
            break;
        }
        for child in node.expand() {
            guided_frontier.insert(child.path.clone(), child);
        }
    }

    assert!(guided_found, "guided search must discover the seeded cliff");
    eprintln!(
        "[spatial-guided-benchmark] guided_explored={guided_explored} unguided_explored={unguided_explored}"
    );
    assert!(
        guided_explored < unguided_explored,
        "Lean-guided exploration must discover the BDP cliff in strictly fewer branches \
         (guided={guided_explored}, unguided={unguided_explored})"
    );
    assert!(
        guided_explored * 4 < unguided_explored,
        "expected strong speedup on spatial cliff tree (guided={guided_explored}, unguided={unguided_explored})"
    );
    assert!(
        top_anchor_priorities.iter().any(|&p| p >= 500_000),
        "guided search should identify high-priority hot-fork anchors: {top_anchor_priorities:?}"
    );

    // 3. When the compiled Lean `spatial-pacing-oracle` binary is present, also
    // verify live oracle guidance + adversarial seeds integrate end-to-end.
    if let Some(bin) = spatial_oracle_binary() {
        let mut child = Command::new(&bin)
            .arg("serve")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn spatial-pacing-oracle");
        let mut stdin = child.stdin.take().expect("stdin");
        let stdout = child.stdout.take().expect("stdout");
        let mut reader = BufReader::new(stdout);

        let mut rpc = |req: Value| -> Value {
            let line = serde_json::to_string(&req).expect("encode req");
            stdin.write_all(line.as_bytes()).expect("write req");
            stdin.write_all(b"\n").expect("write newline");
            stdin.flush().expect("flush");
            let mut reply = String::new();
            reader.read_line(&mut reply).expect("read reply");
            serde_json::from_str(&reply).expect("decode reply")
        };

        let hello = rpc(json!({
            "op": "hello",
            "protocol": "crucible.formal-oracle.v1",
            "encoding": "ndjson"
        }));
        assert_eq!(hello.get("ok").and_then(Value::as_bool), Some(true));
        if hello.get("supports_guidance").and_then(Value::as_bool) == Some(true) {
            let seeds_resp = rpc(json!({"op": "query", "field": "adversarial_seeds"}));
            assert_eq!(seeds_resp.get("ok").and_then(Value::as_bool), Some(true));
            let live_seeds: Vec<AdversarialSeed> =
                serde_json::from_value(seeds_resp["value"].clone())
                    .expect("parse live adversarial seeds");
            assert!(
                !live_seeds.is_empty(),
                "live spatial-pacing-oracle must export adversarial seeds"
            );

            let _ = rpc(json!({"op": "reset"}));
            let step_resp = rpc(json!({
                "op": "step",
                "event": {
                    "kind": "link_state_changed",
                    "virtual_time_ticks": 1000,
                    "link_id": "sat-ground-0",
                    "up": true,
                    "bandwidth_bps": 600_000,
                    "rtt_us": 4_000,
                    "loss_ppm": 100_000,
                    "beam_id": "beam-fade"
                }
            }));
            assert_eq!(step_resp.get("ok").and_then(Value::as_bool), Some(true));
            let live_guidance: OracleGuidance =
                serde_json::from_value(step_resp["guidance"].clone()).expect("parse live guidance");
            assert!(!live_guidance.abstract_state_key.is_empty());
            assert!(margin_urgency_score(&live_guidance.margins) > 0);
            let live_anchor = HotForkAnchorScore::from_guidance(&live_guidance, true);
            assert!(live_anchor.to_anchor_priority() > 0);
        }

        drop(stdin);
        let _ = child.wait();
    }
}

#[test]
fn hot_fork_anchor_score_ord_is_consistent_with_eq_for_capped_negative_margins() {
    let guidance_600 = OracleGuidance {
        abstract_state_key: String::from("beam=b0|inflight=breach"),
        transition_kind: String::from("bdp_breach"),
        margins: BTreeMap::from([(String::from("bdp_headroom"), -600_000)]),
        fork_interest: ForkInterest {
            priority: 800,
            tags: vec![String::from("near_bdp_cliff")],
            recommended_anchor: true,
        },
        causally_relevant_seqs: vec![1],
        suggested_choices: Vec::new(),
    };
    let guidance_700 = OracleGuidance {
        margins: BTreeMap::from([(String::from("bdp_headroom"), -700_000)]),
        ..guidance_600.clone()
    };

    let score_600 = HotForkAnchorScore::from_guidance(&guidance_600, true);
    let score_700 = HotForkAnchorScore::from_guidance(&guidance_700, true);
    let mut score_none = score_600;
    score_none.min_margin = None;

    // Both negative margins hit the breach cap, so primary fields match while min_margin differs.
    assert_eq!(score_600.priority, score_700.priority);
    assert_eq!(
        score_600.margin_urgency_micros,
        score_700.margin_urgency_micros
    );
    assert_eq!(score_600.min_margin, Some(-600_000));
    assert_eq!(score_700.min_margin, Some(-700_000));
    assert_ne!(score_600, score_700);
    assert_ne!(score_600, score_none);
    assert_ne!(score_700, score_none);

    // Tighter / deeper breach (-700_000) outranks -600_000, which outranks None.
    assert_eq!(score_700.cmp(&score_600), Ordering::Greater);
    assert_eq!(score_600.cmp(&score_none), Ordering::Greater);
    assert_eq!(score_700.cmp(&score_none), Ordering::Greater);

    let items = [score_none, score_600, score_700];
    for a in &items {
        assert_eq!(a.cmp(a), Ordering::Equal);
        for b in &items {
            assert_eq!(a == b, a.cmp(b) == Ordering::Equal);
            assert_eq!(a.cmp(b), b.cmp(a).reverse());
            assert_eq!(a.partial_cmp(b), Some(a.cmp(b)));
            for c in &items {
                if a.cmp(b) != Ordering::Greater && b.cmp(c) != Ordering::Greater {
                    assert_ne!(a.cmp(c), Ordering::Greater);
                }
            }
        }
    }
}

fn test_puct_request_with_two_candidates() -> (
    PlannerRequest,
    BranchEdgeId,
    PlanningScanPosition,
    BranchEdgeId,
    PlanningScanPosition,
) {
    let stats_a = PuctEdgeStatistics::new(10, 2, 800_000, 500_000, 0, 0, false).expect("stats a");
    let stats_b = PuctEdgeStatistics::new(10, 2, 100_000, 500_000, 0, 0, false).expect("stats b");
    test_puct_request_with_two_candidates_custom(
        FairnessPolicy::new(1, 1).expect("fairness"),
        stats_a,
        stats_b,
    )
}

fn test_puct_request_with_two_candidates_custom(
    fairness: FairnessPolicy,
    stats_a: PuctEdgeStatistics,
    stats_b: PuctEdgeStatistics,
) -> (
    PlannerRequest,
    BranchEdgeId,
    PlanningScanPosition,
    BranchEdgeId,
    PlanningScanPosition,
) {
    let basis = CanonicalPuctPlanner::basis().expect("puct planner basis");
    let (engine, artifact, state) = basis.into_parts();
    let engine_id = engine.id().expect("engine id");

    let generator = CandidateGeneratorSpec::new(
        crate::STATIC_ALL_GENERATOR_IMPLEMENTATION_VERSION,
        CandidateGeneratorAlgorithm::All,
    )
    .expect("generator");
    let puct_policy = PuctPolicy::new(1_000_000, 100_000, 50_000);
    let policy = CampaignPolicy::new(
        CampaignPolicy::identity(
            ScenarioDefId::from_hash(CampaignHash::derive(
                "crucible.test.formal-guided.scenario.v1",
                b"spatial",
            )),
            CampaignSeed::from_bytes([0x42; 32]),
            CampaignMode::Strict,
            ExplorerPolicy::TreeSearch {
                puct: puct_policy,
                widening: Some(
                    ProgressiveWideningPolicy::new(
                        crate::ExactRational::new(1, 1).expect("k"),
                        crate::ExactRational::new(1, 2).expect("alpha"),
                        1,
                        4,
                        1,
                    )
                    .expect("widening"),
                ),
            },
        ),
        CampaignPolicy::rules(
            BTreeMap::from([(
                String::from("test.choice"),
                ChoicePolicy::new("test.choice", generator.id().expect("generator id"), true)
                    .expect("choice policy"),
            )]),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeSet::new(),
            fairness,
            RetentionPolicy::new(false, 1, false, false),
            false,
        ),
    )
    .expect("puct campaign policy");
    let policy_id = policy.id().expect("policy id");

    let view = test_planning_view();
    let view_id = view.id().expect("view id");
    let snapshot_id = CampaignSnapshotId::from_content_id(ContentId::for_bytes(
        ObjectKind::CampaignSnapshot,
        3,
        b"formal-guided-puct-snapshot",
    ))
    .expect("snapshot id");

    let domain = ChoiceDomain::Integer(
        IntegerDomain::new(
            1,
            IntegerRepresentation::Signed64,
            IntegerValue::Signed(0),
            IntegerValue::Signed(10),
            1,
            None,
            ExactRational::new(1, 1).expect("unit scale"),
            Vec::new(),
        )
        .expect("integer domain"),
    );
    let domain_id: ChoiceDomainId = domain.id().expect("domain id");
    let domain_semantics: ChoiceDomainSemanticId = domain.semantic_id();
    let parent_artifact = ConfigurationArtifactId::from_content_id(ContentId::for_bytes(
        ObjectKind::Configuration,
        1,
        b"formal-guided-parent-config",
    ))
    .expect("parent artifact");
    let opportunity_a = ChoiceOpportunityId::from_content_id(ContentId::for_bytes(
        ObjectKind::CampaignFact,
        1,
        b"formal-guided-opp-a",
    ))
    .expect("opp a");
    let opportunity_b = ChoiceOpportunityId::from_content_id(ContentId::for_bytes(
        ObjectKind::CampaignFact,
        1,
        b"formal-guided-opp-b",
    ))
    .expect("opp b");

    let branch_point_a =
        BranchPointId::from_hash(CampaignHash::derive("test.bp", b"formal-guided-bp-a"));
    let branch_point_b =
        BranchPointId::from_hash(CampaignHash::derive("test.bp", b"formal-guided-bp-b"));

    let value_a = ChoiceValue::Integer(IntegerValue::Signed(1));
    let value_b = ChoiceValue::Integer(IntegerValue::Signed(2));

    let op_a = CampaignCommandId::from_hash(CampaignHash::derive("test.cmd", b"op-a"));
    let op_b = CampaignCommandId::from_hash(CampaignHash::derive("test.cmd", b"op-b"));

    let req_a = BranchRequest::new(
        BranchRequest::identity(branch_point_a, parent_artifact, opportunity_a, domain_id),
        CandidateSource::finite(BTreeSet::from([value_a.clone()])).expect("finite source a"),
        BranchRequestCause::Operator(op_a),
        BranchBudget::new(2, 2).expect("budget a"),
        StopCondition::NextChoice,
    )
    .expect("branch request a");
    let req_b = BranchRequest::new(
        BranchRequest::identity(branch_point_b, parent_artifact, opportunity_b, domain_id),
        CandidateSource::finite(BTreeSet::from([value_b.clone()])).expect("finite source b"),
        BranchRequestCause::Operator(op_b),
        BranchBudget::new(2, 2).expect("budget b"),
        StopCondition::NextChoice,
    )
    .expect("branch request b");

    let pos_a = PlanningScanPosition::new(branch_point_a, req_a.id().expect("req a id"));
    let pos_b = PlanningScanPosition::new(branch_point_b, req_b.id().expect("req b id"));

    let mut positions = vec![pos_a, pos_b];
    positions.sort();

    let cont_a = ContinuationProjection::new(
        req_a.id().expect("req a id"),
        branch_point_a,
        ContinuationState::Ready,
    );
    let cont_b = ContinuationProjection::new(
        req_b.id().expect("req b id"),
        branch_point_b,
        ContinuationState::Ready,
    );

    let input_bytes = (req_a.canonical_bytes().len() + req_b.canonical_bytes().len()) as u64;
    let page = PlanningScanPage::new(None, 8, positions, true, input_bytes).expect("scan page");
    let invocation = PlannerInvocation::new(
        engine_id,
        artifact.id().expect("artifact id"),
        policy_id,
        state.id().expect("state id"),
        view_id,
        page,
        PlanningBudget::new(4, 4, 32, 1024 * 1024, 1024).expect("planning budget"),
    )
    .expect("invocation");
    let invocation_id = invocation.id().expect("invocation id");

    let offer_a = Proposal::new(
        branch_point_a,
        req_a.id().expect("req a id"),
        domain_id,
        value_a.clone(),
        policy_id,
        Some(invocation_id),
        1,
        view_id,
    )
    .expect("offer a");
    let offer_b = Proposal::new(
        branch_point_b,
        req_b.id().expect("req b id"),
        domain_id,
        value_b.clone(),
        policy_id,
        Some(invocation_id),
        1,
        view_id,
    )
    .expect("offer b");

    let edge_a = Selection::campaign_edge_id(branch_point_a, domain_semantics, &value_a);
    let edge_b = Selection::campaign_edge_id(branch_point_b, domain_semantics, &value_b);

    let guidance_a = PlannerCandidateGuidance::new(
        view_id,
        policy_id,
        pos_a,
        domain_id,
        domain_semantics,
        value_a,
        1,
        edge_a,
        stats_a,
        stats_a.novelty_events(),
        stats_a.reward_sum_micros(),
        BTreeMap::new(),
    )
    .expect("guidance a");
    let guidance_b = PlannerCandidateGuidance::new(
        view_id,
        policy_id,
        pos_b,
        domain_id,
        domain_semantics,
        value_b,
        1,
        edge_b,
        stats_b,
        stats_b.novelty_events(),
        stats_b.reward_sum_micros(),
        BTreeMap::new(),
    )
    .expect("guidance b");

    let budget_a = PlannerCandidateBudget::new(&offer_a, 10, 10, false, 2).expect("budget proj a");
    let budget_b = PlannerCandidateBudget::new(&offer_b, 10, 10, false, 2).expect("budget proj b");

    let envelopes = vec![
        ObjectEnvelope::for_record(
            CampaignRecordKind::BranchRequest,
            crate::object::content_children(req_a.content_children()).expect("req a children"),
            req_a.canonical_bytes(),
        )
        .expect("env req a"),
        ObjectEnvelope::for_record(
            CampaignRecordKind::BranchRequest,
            crate::object::content_children(req_b.content_children()).expect("req b children"),
            req_b.canonical_bytes(),
        )
        .expect("env req b"),
        ObjectEnvelope::for_record(
            CampaignRecordKind::ContinuationProjection,
            crate::object::content_children(cont_a.content_children()).expect("cont a children"),
            cont_a.canonical_bytes(),
        )
        .expect("env cont a"),
        ObjectEnvelope::for_record(
            CampaignRecordKind::ContinuationProjection,
            crate::object::content_children(cont_b.content_children()).expect("cont b children"),
            cont_b.canonical_bytes(),
        )
        .expect("env cont b"),
        ObjectEnvelope::for_record(
            CampaignRecordKind::Proposal,
            crate::object::content_children(offer_a.content_children()).expect("offer a children"),
            offer_a.canonical_bytes(),
        )
        .expect("env offer a"),
        ObjectEnvelope::for_record(
            CampaignRecordKind::Proposal,
            crate::object::content_children(offer_b.content_children()).expect("offer b children"),
            offer_b.canonical_bytes(),
        )
        .expect("env offer b"),
        ObjectEnvelope::for_record(
            CampaignRecordKind::PlannerCandidateGuidance,
            crate::object::content_children(guidance_a.content_children())
                .expect("guidance a children"),
            guidance_a.canonical_bytes(),
        )
        .expect("env guidance a"),
        ObjectEnvelope::for_record(
            CampaignRecordKind::PlannerCandidateGuidance,
            crate::object::content_children(guidance_b.content_children())
                .expect("guidance b children"),
            guidance_b.canonical_bytes(),
        )
        .expect("env guidance b"),
        ObjectEnvelope::for_record(
            CampaignRecordKind::PlannerCandidateBudget,
            crate::object::content_children(budget_a.content_children())
                .expect("budget a children"),
            budget_a.canonical_bytes(),
        )
        .expect("env budget a"),
        ObjectEnvelope::for_record(
            CampaignRecordKind::PlannerCandidateBudget,
            crate::object::content_children(budget_b.content_children())
                .expect("budget b children"),
            budget_b.canonical_bytes(),
        )
        .expect("env budget b"),
    ];

    let bundle = CampaignPlanningBundle::new(envelopes).expect("planning bundle");
    let request = PlannerRequest::new(
        snapshot_id,
        invocation,
        engine,
        artifact,
        policy,
        state,
        view,
        bundle,
    )
    .expect("puct planner request");

    (request, edge_a, pos_a, edge_b, pos_b)
}

#[test]
fn formal_guided_puct_planner_preserves_unguided_bit_identity_and_reranks_with_soft_and_hard_dedup()
{
    let (request, edge_a, pos_a, edge_b, pos_b) = test_puct_request_with_two_candidates();

    // 1. Unguided lineage yields None config and bit-identical output to CanonicalPuctPlanner.
    let unguided_lineage = test_lineage();
    assert_eq!(GuidedRankingConfig::from_lineage(&unguided_lineage), None);

    let canonical_output = CanonicalPuctPlanner
        .plan(&request)
        .expect("canonical puct plan");
    let mut unguided_planner = FormalGuidedPuctPlanner::from_lineage(&unguided_lineage);
    let unguided_output = unguided_planner
        .plan(&request)
        .expect("unguided formal planner plan");
    assert_eq!(unguided_output, canonical_output);
    let PlannerProposalDisposition::Issue { selected, .. } =
        canonical_output.proposal().disposition()
    else {
        panic!("expected canonical PUCT issue disposition");
    };
    assert_eq!(*selected, pos_a);

    // 2. Guided lineage derives config from the pinned dedup mode.
    let pin_soft = FormalOracleLineagePin::new(
        "crucible-workload:v1:spatial-pacing",
        vec![ChannelRequirement::channel_only(TraceChannel::FAULT_SIGNAL)],
        AbstractDedupMode::Soft,
    )
    .expect("soft pin");
    let pin_hard = FormalOracleLineagePin::new(
        "crucible-workload:v1:spatial-pacing",
        vec![ChannelRequirement::channel_only(TraceChannel::FAULT_SIGNAL)],
        AbstractDedupMode::Hard,
    )
    .expect("hard pin");
    let lineage_soft = unguided_lineage
        .clone()
        .with_formal_oracle(pin_soft)
        .expect("soft lineage");
    let lineage_hard = unguided_lineage
        .with_formal_oracle(pin_hard)
        .expect("hard lineage");
    assert_eq!(
        GuidedRankingConfig::from_lineage(&lineage_soft)
            .expect("soft config")
            .dedup
            .mode,
        AbstractDedupMode::Soft
    );
    assert_eq!(
        GuidedRankingConfig::from_lineage(&lineage_hard)
            .expect("hard config")
            .dedup
            .mode,
        AbstractDedupMode::Hard
    );

    let idle_revisited = OracleGuidance {
        abstract_state_key: String::from("beam=clear|inflight=idle"),
        transition_kind: String::from("keepalive"),
        margins: BTreeMap::from([(String::from("bdp_headroom"), 5_000)]),
        fork_interest: ForkInterest {
            priority: 10,
            tags: Vec::new(),
            recommended_anchor: false,
        },
        causally_relevant_seqs: vec![0],
        suggested_choices: Vec::new(),
    };
    let cliff_novel = OracleGuidance {
        abstract_state_key: String::from("beam=fade|inflight=critical"),
        transition_kind: String::from("beam_handoff"),
        margins: BTreeMap::from([(String::from("bdp_headroom"), 4)]),
        fork_interest: ForkInterest {
            priority: 950,
            tags: vec![String::from("near_bdp_cliff")],
            recommended_anchor: true,
        },
        causally_relevant_seqs: vec![1, 2],
        suggested_choices: Vec::new(),
    };

    // 3. Request-level helper ranks cliff candidate B ahead of higher-PUCT idle candidate A.
    let mut tracker = SemanticCoverageTracker::new();
    let _ = tracker.observe(&idle_revisited);
    let guidance_map = BTreeMap::from([
        (edge_a, idle_revisited.clone()),
        (edge_b, cliff_novel.clone()),
    ]);
    let report = request
        .ranked_candidates_with_formal_guidance(
            &GuidedBranchRanker::default(),
            &tracker,
            &guidance_map,
            &[],
        )
        .expect("guided ranking report");
    assert_eq!(report.ranked.len(), 2);
    assert!(report.pruned.is_empty());
    assert_eq!(
        report.ranked[0].configuration_id,
        ConfigurationId::from_hash(edge_b.as_hash())
    );
    assert_eq!(
        report.ranked[1].configuration_id,
        ConfigurationId::from_hash(edge_a.as_hash())
    );

    // 4. Soft-dedup FormalGuidedPuctPlanner reranks to cliff B and records all 5 guided terms.
    let mut soft_planner = FormalGuidedPuctPlanner::from_lineage(&lineage_soft);
    let obs = soft_planner.observe_guidance(edge_a, idle_revisited.clone());
    assert!(obs.is_novel_transition);
    soft_planner.register_edge_guidance(edge_b, cliff_novel);

    let soft_output = soft_planner.plan(&request).expect("soft guided plan");
    let PlannerProposalDisposition::Issue { selected, .. } = soft_output.proposal().disposition()
    else {
        panic!("expected soft guided issue disposition");
    };
    assert_eq!(*selected, pos_b);

    let terms = soft_output.proposal().explanation().terms_micros();
    for key in [
        "formal-guided-total-micros",
        "formal-semantic-novelty-micros",
        "formal-margin-urgency-micros",
        "formal-dedup-penalty-micros",
        "formal-anchor-priority",
    ] {
        assert!(
            terms.contains_key(key),
            "missing formal guidance evidence term `{key}` in {terms:?}"
        );
    }
    assert!(terms["formal-semantic-novelty-micros"] > 0);
    assert!(terms["formal-margin-urgency-micros"] > 0);
    assert_eq!(terms["formal-dedup-penalty-micros"], 0);
    assert!(terms["formal-anchor-priority"] > 0);

    // 5. When both candidates revisit an already-observed abstract state, Soft keeps them
    // eligible with a positive dedup penalty while Hard prunes them to NoWork.
    let mut soft_revisited = FormalGuidedPuctPlanner::from_lineage(&lineage_soft);
    let _ = soft_revisited.observe_guidance(edge_a, idle_revisited.clone());
    let _ = soft_revisited.observe_guidance(edge_b, idle_revisited.clone());
    let soft_revisited_out = soft_revisited.plan(&request).expect("soft revisited plan");
    assert!(matches!(
        soft_revisited_out.proposal().disposition(),
        PlannerProposalDisposition::Issue { .. }
    ));
    assert!(
        soft_revisited_out.proposal().explanation().terms_micros()["formal-dedup-penalty-micros"]
            > 0
    );

    let mut hard_revisited = FormalGuidedPuctPlanner::from_lineage(&lineage_hard);
    let _ = hard_revisited.observe_guidance(edge_a, idle_revisited.clone());
    let _ = hard_revisited.observe_guidance(edge_b, idle_revisited);
    let hard_revisited_out = hard_revisited.plan(&request).expect("hard revisited plan");
    assert_eq!(
        hard_revisited_out.proposal().disposition(),
        &PlannerProposalDisposition::NoWork
    );
}

#[test]
fn coverage_projection_with_semantic_coverage_feeds_branch_puct_novelty() {
    let bb_shared = CampaignHash::derive("test.bb", b"block-shared");
    let base_projection =
        CoverageProjection::new(BTreeSet::from([bb_shared]), BTreeSet::new()).expect("base proj");

    let mut tracker = SemanticCoverageTracker::new();
    let guidance = OracleGuidance {
        abstract_state_key: String::from("beam=beam-1|inflight=critical"),
        transition_kind: String::from("beam_handoff"),
        margins: BTreeMap::from([(String::from("bdp_headroom"), 16)]),
        fork_interest: ForkInterest {
            priority: 750,
            tags: vec![String::from("beam_handoff")],
            recommended_anchor: true,
        },
        causally_relevant_seqs: vec![1, 2],
        suggested_choices: Vec::new(),
    };
    let obs = tracker.observe(&guidance);
    let merged = base_projection
        .with_semantic_coverage(&tracker)
        .expect("merge semantic coverage");
    assert!(merged.identities().contains(&bb_shared));
    assert!(merged.identities().contains(&obs.identity));

    // Novelty delta between baseline coverage and semantic-enriched coverage.
    let novel_count = merged
        .identities()
        .difference(base_projection.identities())
        .count() as u64;
    assert_eq!(novel_count, 1);

    let branch_point = BranchPointId::from_hash(CampaignHash::derive("test.bp", b"puct-novelty"));
    let edge_novel = BranchEdgeId::from_hash(CampaignHash::derive("test.edge", b"edge-novel"));
    let edge_plain = BranchEdgeId::from_hash(CampaignHash::derive("test.edge", b"edge-plain"));
    let visits = BranchEdgeVisitStatistics::new(
        branch_point,
        2,
        BTreeMap::from([(edge_novel, 1), (edge_plain, 1)]),
    )
    .expect("visit stats");
    let policy_id = CampaignPolicyId::from_content_id(ContentId::for_bytes(
        ObjectKind::Policy,
        5,
        b"semantic-novelty-policy",
    ))
    .expect("policy id");
    let puct_policy = PuctPolicy::new(1_000_000, 250_000, 50_000);
    let projection = BranchPuctProjection::new_with_novelty(
        policy_id,
        puct_policy,
        visits,
        BTreeMap::from([(edge_novel, novel_count)]),
    )
    .expect("branch puct projection with semantic novelty");

    let score_novel = projection
        .edge_scores()
        .get(&edge_novel)
        .copied()
        .expect("novel score");
    let score_plain = projection
        .edge_scores()
        .get(&edge_plain)
        .copied()
        .expect("plain score");
    assert_eq!(score_novel.novelty_bonus_micros(), 250_000);
    assert_eq!(score_plain.novelty_bonus_micros(), 0);
    assert!(score_novel.total_micros() > score_plain.total_micros());
}

#[test]
fn formal_guided_puct_branch_point_inheritance_prioritizes_cliff_and_enforces_dedup_modes() {
    let (request, _edge_a, pos_a, _edge_b, pos_b) = test_puct_request_with_two_candidates();
    let idle = OracleGuidance {
        abstract_state_key: String::from("beam=clear|inflight=idle"),
        transition_kind: String::from("keepalive"),
        margins: BTreeMap::from([(String::from("bdp_headroom"), 5_000)]),
        fork_interest: ForkInterest {
            priority: 10,
            tags: Vec::new(),
            recommended_anchor: false,
        },
        causally_relevant_seqs: vec![0],
        suggested_choices: Vec::new(),
    };
    let cliff = OracleGuidance {
        abstract_state_key: String::from("beam=fade|inflight=critical"),
        transition_kind: String::from("beam_handoff"),
        margins: BTreeMap::from([(String::from("bdp_headroom"), 4)]),
        fork_interest: ForkInterest {
            priority: 950,
            tags: vec![String::from("near_bdp_cliff")],
            recommended_anchor: true,
        },
        causally_relevant_seqs: vec![1, 2],
        suggested_choices: Vec::new(),
    };

    // Parent-observation branch-point guidance: first visit to idle (pos_a) vs
    // first visit to cliff (pos_b) ranks cliff strictly ahead of higher-PUCT idle.
    let mut soft_planner =
        FormalGuidedPuctPlanner::new(GuidedRankingConfig::for_dedup_mode(AbstractDedupMode::Soft));
    let (idle_bp, idle_dec) = soft_planner.record_observation_guidance(&idle);
    assert_eq!(idle_dec, SemanticDedupDecision::Explore);
    assert_eq!(idle_bp.prior_abstract_visits, 0);
    let (cliff_bp, cliff_dec) = soft_planner.record_observation_guidance(&cliff);
    assert_eq!(cliff_dec, SemanticDedupDecision::Explore);
    assert_eq!(cliff_bp.prior_abstract_visits, 0);
    soft_planner.register_branch_point_guidance(pos_a.branch_point(), idle_bp);
    soft_planner.register_branch_point_guidance(pos_b.branch_point(), cliff_bp);

    let out = soft_planner
        .plan(&request)
        .expect("branch-point guided plan");
    let PlannerProposalDisposition::Issue { selected, .. } = out.proposal().disposition() else {
        panic!("expected issue disposition");
    };
    assert_eq!(*selected, pos_b);

    // Second visit to `idle` under Hard dedup returns Prune, while Soft returns Deprioritize.
    let (revisit_soft, soft_dec) = soft_planner.record_observation_guidance(&idle);
    assert_eq!(revisit_soft.prior_abstract_visits, 1);
    assert!(matches!(
        soft_dec,
        SemanticDedupDecision::Deprioritize {
            revisit_count: 1,
            ..
        }
    ));

    let mut hard_planner =
        FormalGuidedPuctPlanner::new(GuidedRankingConfig::for_dedup_mode(AbstractDedupMode::Hard));
    let (_, first_hard) = hard_planner.record_observation_guidance(&idle);
    assert_eq!(first_hard, SemanticDedupDecision::Explore);
    let (revisit_hard, second_hard) = hard_planner.record_observation_guidance(&idle);
    assert_eq!(revisit_hard.prior_abstract_visits, 1);
    assert_eq!(second_hard, SemanticDedupDecision::Prune);

    // FormalGuidedPuctPlanner::basis() produces a distinct descriptor accepted by itself.
    let guided_basis = FormalGuidedPuctPlanner::basis().expect("formal guided puct basis");
    assert!(
        FormalGuidedPuctPlanner::supports_descriptor(guided_basis.engine())
            .expect("guided supports descriptor")
    );
    assert!(
        !CanonicalPuctPlanner::supports_descriptor(guided_basis.engine())
            .expect("canonical does not claim guided descriptor")
    );
}

#[test]
fn formal_guided_search_planner_basis_and_dedup_decisions_are_distinct_and_deterministic() {
    let bfs_basis =
        crate::FormalGuidedSearchPlanner::basis(crate::CanonicalSearchStrategy::BreadthFirst)
            .expect("formal guided bfs basis");
    assert!(
        crate::FormalGuidedSearchPlanner::supports_descriptor(bfs_basis.engine())
            .expect("guided search supports descriptor")
    );
    assert!(
        !crate::CanonicalSearchPlanner::supports_descriptor(bfs_basis.engine())
            .expect("canonical search does not claim guided descriptor")
    );

    let idle = OracleGuidance {
        abstract_state_key: String::from("state=idle"),
        transition_kind: String::from("noop"),
        margins: BTreeMap::from([(String::from("headroom"), 5_000)]),
        fork_interest: ForkInterest {
            priority: 10,
            tags: Vec::new(),
            recommended_anchor: false,
        },
        causally_relevant_seqs: vec![0],
        suggested_choices: Vec::new(),
    };
    let mut soft_search = crate::FormalGuidedSearchPlanner::new(
        crate::CanonicalSearchStrategy::BreadthFirst,
        GuidedRankingConfig::for_dedup_mode(AbstractDedupMode::Soft),
    );
    assert_eq!(
        soft_search.record_observation_guidance(&idle).1,
        SemanticDedupDecision::Explore
    );
    assert!(matches!(
        soft_search.record_observation_guidance(&idle).1,
        SemanticDedupDecision::Deprioritize {
            revisit_count: 1,
            ..
        }
    ));

    let mut hard_search = crate::FormalGuidedSearchPlanner::new(
        crate::CanonicalSearchStrategy::BreadthFirst,
        GuidedRankingConfig::for_dedup_mode(AbstractDedupMode::Hard),
    );
    assert_eq!(
        hard_search.record_observation_guidance(&idle).1,
        SemanticDedupDecision::Explore
    );
    assert_eq!(
        hard_search.record_observation_guidance(&idle).1,
        SemanticDedupDecision::Prune
    );
}

#[test]
fn canonical_puct_planner_honors_fairness_breadth_first_and_novelty_reserve() {
    // Candidate A: heavily visited (5 visits), huge reward (10_000_000), non-novel.
    // Candidate B: lightly visited (1 visit), lower reward (100_000), 1 novel event.
    let stats_a = PuctEdgeStatistics::new(10, 5, 10_000_000, 500_000, 0, 0, false).expect("a");
    let stats_b = PuctEdgeStatistics::new(10, 1, 100_000, 500_000, 1, 0, false).expect("b");

    // 1. Baseline FairnessPolicy(0, 0): higher PUCT score (A) wins.
    let (req_base, _, pos_a, _, pos_b) = test_puct_request_with_two_candidates_custom(
        FairnessPolicy::new(0, 0).expect("fairness"),
        stats_a,
        stats_b,
    );
    let baseline = CanonicalPuctPlanner.plan(&req_base).expect("plan");
    let PlannerProposalDisposition::Issue { selected, .. } = baseline.proposal().disposition()
    else {
        panic!("expected Issue");
    };
    assert_eq!(*selected, pos_a);

    // 2. Breadth-first fairness (100%): least-visited candidate (B) wins.
    let (req_bf, _, _, _, _) = test_puct_request_with_two_candidates_custom(
        FairnessPolicy::new(100, 0).expect("fairness"),
        stats_a,
        stats_b,
    );
    let bf = CanonicalPuctPlanner.plan(&req_bf).expect("plan");
    let PlannerProposalDisposition::Issue { selected, .. } = bf.proposal().disposition() else {
        panic!("expected Issue");
    };
    assert_eq!(*selected, pos_b);
    assert_eq!(
        bf.proposal()
            .explanation()
            .terms_micros()
            .get("fairness-breadth-first-active"),
        Some(&1)
    );

    // 3. Novelty reserve (0% breadth-first, novelty_reserve = 3): under-visited novel edge (B) wins.
    let (req_nr, _, _, _, _) = test_puct_request_with_two_candidates_custom(
        FairnessPolicy::new(0, 3).expect("fairness"),
        stats_a,
        stats_b,
    );
    let nr = CanonicalPuctPlanner.plan(&req_nr).expect("plan");
    let PlannerProposalDisposition::Issue { selected, .. } = nr.proposal().disposition() else {
        panic!("expected Issue");
    };
    assert_eq!(*selected, pos_b);
    assert_eq!(
        nr.proposal()
            .explanation()
            .terms_micros()
            .get("fairness-novelty-reserve-active"),
        Some(&1)
    );
}

#[test]
fn action_prior_micros_from_suggested_choices_and_score_choices_boosts_puct_selection() {
    // Two edges with identical base PUCT scores (edge_a wins lexicographic tie by default).
    let stats = PuctEdgeStatistics::new(10, 1, 100_000, 500_000, 0, 0, false).expect("stats");
    let (request, edge_a, pos_a, edge_b, pos_b) = test_puct_request_with_two_candidates_custom(
        FairnessPolicy::new(0, 0).expect("fairness"),
        stats,
        stats,
    );

    // 1. OracleGuidance.suggested_choices matching edge_b's candidate value (`2`)
    // boosts edge_b ahead of edge_a via `action_prior_micros`.
    let mut suggested_planner = FormalGuidedPuctPlanner::new(GuidedRankingConfig::default());
    let shared_guidance = OracleGuidance {
        abstract_state_key: String::from("state=contention"),
        transition_kind: String::from("inject"),
        margins: BTreeMap::from([(String::from("bdp_headroom"), 500)]),
        fork_interest: ForkInterest::default(),
        causally_relevant_seqs: vec![1],
        suggested_choices: vec![
            SuggestedChoice {
                decision_kind: String::from("fault_injection"),
                binding_or_node: String::new(),
                candidate_value: String::from("1"),
                prior_micros: 50_000,
                reason: String::from("baseline"),
            },
            SuggestedChoice {
                decision_kind: String::from("fault_injection"),
                binding_or_node: String::new(),
                candidate_value: String::from("2"),
                prior_micros: 900_000,
                reason: String::from("cliff_trigger"),
            },
        ],
    };
    suggested_planner.register_edge_guidance(edge_a, shared_guidance.clone());
    suggested_planner.register_edge_guidance(edge_b, shared_guidance);
    let out_suggested = suggested_planner
        .plan(&request)
        .expect("suggested choices plan");
    let PlannerProposalDisposition::Issue { selected, .. } = out_suggested.proposal().disposition()
    else {
        panic!("expected Issue");
    };
    assert_eq!(*selected, pos_b);
    assert_eq!(
        out_suggested
            .proposal()
            .explanation()
            .terms_micros()
            .get("formal-action-prior-micros"),
        Some(&900_000)
    );

    // 2. Explicit `score_choices` RPC results registered per branch point override
    // unguided ordering and flip selection to edge_a when `1` scores higher than `2`.
    let mut scored_planner = FormalGuidedPuctPlanner::new(GuidedRankingConfig::default());
    scored_planner.register_scored_choices(
        pos_a.branch_point(),
        vec![SuggestedChoice {
            decision_kind: String::from("fault_injection"),
            binding_or_node: String::new(),
            candidate_value: String::from("1"),
            prior_micros: 950_000,
            reason: String::from("v2_score_choices_prefers_a"),
        }],
    );
    scored_planner.register_scored_choices(
        pos_b.branch_point(),
        vec![SuggestedChoice {
            decision_kind: String::from("fault_injection"),
            binding_or_node: String::new(),
            candidate_value: String::from("2"),
            prior_micros: 100_000,
            reason: String::from("v2_score_choices_deprioritizes_b"),
        }],
    );
    let out_scored = scored_planner.plan(&request).expect("scored choices plan");
    let PlannerProposalDisposition::Issue { selected, .. } = out_scored.proposal().disposition()
    else {
        panic!("expected Issue");
    };
    assert_eq!(*selected, pos_a);
    assert_eq!(
        out_scored
            .proposal()
            .explanation()
            .terms_micros()
            .get("formal-action-prior-micros"),
        Some(&950_000)
    );

    // 3. Compiled SeedChoiceChain populates explicit_seed_id and boosts matching edge_b (`2`).
    let mut seed_planner = FormalGuidedPuctPlanner::new(GuidedRankingConfig::default())
        .with_adversarial_seeds(vec![AdversarialSeed {
            seed_id: String::from("seed-rain-fade"),
            target_invariant: String::from("bdp_inflight_ceiling"),
            tags: Vec::new(),
            events: Vec::new(),
        }])
        .with_seed_choice_chains(vec![SeedChoiceChain {
            seed_id: String::from("seed-rain-fade"),
            target_invariant: String::from("bdp_inflight_ceiling"),
            steps: vec![SeedChoiceStep {
                depth: None,
                decision_kind: String::from("fault_injection"),
                binding_or_node: String::from("sat-ground-0"),
                candidate_value: String::from("2"),
                virtual_time_ticks: Some(25),
            }],
        }]);
    let out_seed = seed_planner.plan(&request).expect("seed chain plan");
    let PlannerProposalDisposition::Issue { selected, .. } = out_seed.proposal().disposition()
    else {
        panic!("expected Issue");
    };
    assert_eq!(*selected, pos_b);
}
