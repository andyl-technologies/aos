//! Gates deterministic failure-preserving minimization.

#![forbid(unsafe_code)]
// crucible-lint: allow panic-shortcut -- test assertions use panic shortcuts for fixture setup and failure localization.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::error::Error;

use crucible_engine::{
    AppRandomSelectable, AssertionDef, AssertionId, AssertionQuantifierKind, AssertionRunVerdict,
    BlackBoxHostOracle, ChoiceTag, Configuration, ContentHash, Decision, DecisionTraceSpan,
    EngineError, FailureGuestCrashRecord, FailureKind, FailureRecordedEventLog, FailureSignature,
    FailureTimeoutBudgetKind, FailureTimeoutRecord, FindingDiscoveryPath,
    FindingReproductionArtifact, Icount, InterestingScheduleWindowBasis, LeanWorkloadViolation,
    MAX_AUTOMATIC_INTERESTING_WINDOW_DECISIONS, MAX_MINIMIZATION_CANDIDATES, MarkerId,
    MinimizationConfig, NodeId, NodeTemplate, ObservableEvent, OfflineAssertionChecker,
    OverrideDecision, Plan, Predicate, Properties, Property, QuantumDecisionTraceIndex, ReadyPoint,
    RecordedAssertionLog, RngDecision, RngStreamId, ScenarioDefForm, Schedule,
    SchedulerEvaluationBoundaryKind, SchedulerEventLogEntry, SchedulerEventLogPayload,
    SchedulingPoint, Seed, SelectionDecision, SignaturePolicy, VirtualTime, WhiteBoxPolicy, World,
    WorldNode,
};

#[test]
fn gate_minimization_shrinks_schedule_and_rng_decisions_deterministically()
-> Result<(), Box<dyn Error>> {
    let scenario = scenario_form()?;
    let original_schedule = Schedule::from_decisions([
        override_decision("guard-left", "enabled"),
        rng_decision("unused-network-draw", 0),
        override_decision("critical-assertion", "fail"),
        override_decision("guard-right", "enabled"),
    ]);
    let target = failure_fingerprint_for_schedule(&scenario, &original_schedule)?
        .expect("original schedule should violate the assertion");
    let original = finding_artifact(&scenario, original_schedule, target)?;
    let config = MinimizationConfig::new(Seed::from_u64(0x5151));

    let first = original.minimize(config.clone(), |candidate| {
        failure_oracle(target, candidate)
    })?;
    let second = original.minimize(config.clone(), |candidate| {
        failure_oracle(target, candidate)
    })?;

    assert_eq!(first, second);
    assert!(first.shrank());
    assert_eq!(first.seed, config.seed);
    assert_eq!(first.target_fingerprint, target);
    assert_eq!(first.original.artifact.id(), original.artifact.id());
    assert_eq!(first.accepted_attempts(), 1);
    assert!(first.attempts.iter().any(|attempt| !attempt.accepted));
    assert!(first.attempts.iter().all(|attempt| {
        attempt.replayed_state != ContentHash::default()
            && (!attempt.accepted || attempt.observed_fingerprint == Some(target))
    }));

    let minimized_schedule = first.minimized.artifact.schedule();
    assert_eq!(minimized_schedule.len(), 1);
    assert!(matches!(
        &minimized_schedule.decisions()[0],
        Decision::Override(decision)
            if decision.point.key == "critical-assertion" && decision.choice.name == "fail"
    ));
    let accepted = first
        .attempts
        .iter()
        .find(|attempt| attempt.accepted)
        .expect("minimization should accept one candidate");
    assert_eq!(accepted.removed_indices.len(), 3);
    assert!(
        accepted
            .removed_decisions
            .iter()
            .any(|decision| matches!(decision, Decision::RngDraw(_)))
    );
    assert_eq!(
        first.minimized.discovery_path,
        FindingDiscoveryPath::CoverageGuidedFuzzing
    );
    assert_eq!(first.minimized.finding_fingerprint, target);
    assert_eq!(first.minimized.replay, first.minimized.artifact.replay()?);

    Ok(())
}

#[test]
fn gate_minimization_rejects_non_reproducing_start() -> Result<(), Box<dyn Error>> {
    let scenario = scenario_form()?;
    let target = finding_fingerprint("missing-start-failure");
    let original = finding_artifact(
        &scenario,
        Schedule::from_decisions([override_decision("noise-only", "left")]),
        target,
    )?;

    assert!(matches!(
        original.minimize(
            MinimizationConfig::new(Seed::from_u64(0x5152)),
            |candidate| { failure_oracle(target, candidate) }
        ),
        Err(EngineError::ReplayTargetMismatch { .. })
    ));

    Ok(())
}

#[test]
fn gate_minimization_validates_public_artifact_before_oracle() -> Result<(), Box<dyn Error>> {
    let scenario = scenario_form()?;
    let target = finding_fingerprint("stale-replay");
    let original = finding_artifact(
        &scenario,
        Schedule::from_decisions([override_decision("critical-assertion", "fail")]),
        target,
    )?;

    let mut stale = original.clone();
    stale.replay.state = finding_fingerprint("forged-replay-state");

    let error = stale
        .minimize(
            MinimizationConfig::new(Seed::from_u64(0x5153)),
            |_candidate| -> Result<Option<ContentHash>, EngineError> {
                panic!("oracle must not run for stale public artifact")
            },
        )
        .expect_err("stale public replay evidence should be rejected");

    assert!(matches!(
        error,
        EngineError::ReproductionArtifactReplayMismatch { .. }
    ));

    Ok(())
}

#[test]
fn gate_minimization_caps_exponential_candidate_enumeration() -> Result<(), Box<dyn Error>> {
    let scenario = scenario_form()?;
    let schedule = Schedule::from_decisions(
        (0..16).map(|index| override_decision(&format!("bounded-noise-{index:02}"), "enabled")),
    );
    let target = finding_fingerprint("bounded-minimization");
    let original = finding_artifact(&scenario, schedule, target)?;
    let original_id = original.artifact.id();
    let mut calls = 0usize;

    let run = original.minimize(
        MinimizationConfig::new(Seed::from_u64(0x5154)),
        |candidate| {
            calls += 1;
            Ok((candidate.artifact.id() == original_id).then_some(target))
        },
    )?;

    assert!(run.attempts.len() <= MAX_MINIMIZATION_CANDIDATES);
    assert!(
        run.attempts.len() < 128,
        "deterministic Zeller ddmin should explore polynomially many probes on 16 decisions, got {}",
        run.attempts.len()
    );
    assert_eq!(calls, run.attempts.len() + 1);
    assert!(!run.shrank());
    assert_eq!(run.minimized, run.original);

    // Explicit evaluation budget caps pathological inputs cleanly.
    let mut capped_calls = 0usize;
    let capped = original.minimize(
        MinimizationConfig::new(Seed::from_u64(0x5154)).with_max_evaluations(12),
        |candidate| {
            capped_calls += 1;
            Ok((candidate.artifact.id() == original_id).then_some(target))
        },
    )?;
    assert_eq!(capped.attempts.len(), 12);
    assert_eq!(capped_calls, 13);
    assert!(!capped.shrank());
    assert_eq!(capped.minimized, capped.original);
    Ok(())
}

#[test]
fn gate_minimization_preserves_campaign_branch_prefixes_and_reduces_suffixes()
-> Result<(), Box<dyn Error>> {
    let scenario = scenario_form()?;
    let scenario_def = scenario.scenario_def();
    let prefix = (0..12)
        .map(|index| override_decision(&format!("branch-prefix-{index:02}"), "retained"))
        .collect::<Vec<_>>();
    let parent = Configuration {
        def: scenario_def.clone(),
        schedule: Schedule::from_decisions(prefix.clone()),
    };
    let selectable = AppRandomSelectable::new(
        &scenario_def,
        node("minimize-node"),
        RngStreamId::from_name("minimization/campaign-branch"),
        1,
        8,
    )?;
    let branch = Decision::Selection(SelectionDecision::new(
        &selectable.branch_selection(&parent, 7)?,
    ));
    let suffix = override_decision("branch-suffix", "removable");
    let mut original_decisions = prefix.clone();
    original_decisions.extend([branch.clone(), suffix]);
    let original_schedule = Schedule::from_decisions(original_decisions);
    let target = finding_fingerprint("campaign-branch-prefix");
    let original = finding_artifact(&scenario, original_schedule.clone(), target)?;
    let mut expected_decisions = prefix.clone();
    expected_decisions.push(branch.clone());
    let expected_minimized = Schedule::from_decisions(expected_decisions);
    let mut replayed_schedules = Vec::new();

    let run = original.minimize(
        MinimizationConfig::new(Seed::from_u64(0x5155)),
        |candidate| {
            let schedule = candidate.artifact.schedule();
            if let Some(index) = schedule
                .decisions()
                .iter()
                .position(|decision| decision == &branch)
                && (index != prefix.len() || schedule.decisions()[..index] != prefix)
            {
                return Err(EngineError::ScenarioSerialization {
                    reason: "campaign branch selection lost its authenticated prefix".to_owned(),
                });
            }
            replayed_schedules.push(schedule.clone());

            Ok(
                ((schedule == &original_schedule) || (schedule == &expected_minimized))
                    .then_some(target),
            )
        },
    )?;

    assert_eq!(run.minimized.artifact.schedule(), &expected_minimized);
    assert!(run.shrank());
    assert!(run.attempts.len() <= MAX_MINIMIZATION_CANDIDATES);
    assert!(
        replayed_schedules
            .iter()
            .any(|schedule| { schedule == &expected_minimized })
    );
    assert!(replayed_schedules.iter().all(|schedule| {
        schedule
            .decisions()
            .iter()
            .position(|decision| decision == &branch)
            .is_none_or(|index| index == prefix.len() && schedule.decisions()[..index] == prefix)
    }));

    Ok(())
}

#[test]
fn automatic_minimization_selects_and_authenticates_the_latest_interesting_window()
-> Result<(), Box<dyn Error>> {
    let scenario = scenario_form()?;
    let scenario_def = scenario.scenario_def();
    let fixed_prefix_len = MAX_AUTOMATIC_INTERESTING_WINDOW_DECISIONS + 8;
    let prefix = (0..fixed_prefix_len)
        .map(|index| override_decision(&format!("fixed-prefix-{index:03}"), "retained"))
        .collect::<Vec<_>>();
    let parent = Configuration {
        def: scenario_def.clone(),
        schedule: Schedule::from_decisions(prefix.clone()),
    };
    let selectable = AppRandomSelectable::new(
        &scenario_def,
        node("automatic-window-node"),
        RngStreamId::from_name("minimization/automatic-window"),
        1,
        8,
    )?;
    let branch = Decision::Selection(SelectionDecision::new(
        &selectable.branch_selection(&parent, 5)?,
    ));
    let mut original_decisions = prefix.clone();
    original_decisions.extend([
        branch.clone(),
        override_decision("interesting-noise-left", "removable"),
        override_decision("interesting-noise-right", "removable"),
    ]);
    let original_schedule = Schedule::from_decisions(original_decisions);
    let target = finding_fingerprint("automatic-interesting-window");
    let original = finding_artifact(&scenario, original_schedule.clone(), target)?;
    let config = MinimizationConfig::automatic_interesting_suffix(
        Seed::from_u64(0x5156),
        &original_schedule,
    );
    let window = config
        .interesting_window()
        .expect("automatic minimization selects a window");
    let mut expected_decisions = prefix.clone();
    expected_decisions.push(branch);
    let expected_minimized = Schedule::from_decisions(expected_decisions);

    let first = original.minimize(config.clone(), |candidate| {
        let schedule = candidate.artifact.schedule();
        Ok(
            ((schedule == &original_schedule) || (schedule == &expected_minimized))
                .then_some(target),
        )
    })?;
    let second = original.minimize(config.clone(), |candidate| {
        let schedule = candidate.artifact.schedule();
        Ok(
            ((schedule == &original_schedule) || (schedule == &expected_minimized))
                .then_some(target),
        )
    })?;

    assert_eq!(window.start(), fixed_prefix_len);
    assert_eq!(window.end(), original_schedule.len());
    assert_eq!(
        window.basis(),
        InterestingScheduleWindowBasis::LatestCampaignBranch
    );
    assert_eq!(first, second);
    assert_eq!(first.config(), config);
    assert_eq!(first.minimized.artifact.schedule(), &expected_minimized);
    assert!(first.attempts.iter().all(|attempt| {
        attempt
            .removed_indices
            .iter()
            .all(|index| *index >= window.start() && *index < window.end())
    }));

    Ok(())
}

#[test]
fn automatic_minimization_uses_the_bounded_terminal_suffix_without_a_campaign_branch()
-> Result<(), Box<dyn Error>> {
    let scenario = scenario_form()?;
    let schedule = Schedule::from_decisions(
        (0..MAX_AUTOMATIC_INTERESTING_WINDOW_DECISIONS + 9)
            .map(|index| override_decision(&format!("terminal-suffix-{index:03}"), "removable")),
    );
    let target = finding_fingerprint("automatic-terminal-suffix");
    let original = finding_artifact(&scenario, schedule.clone(), target)?;
    let config =
        MinimizationConfig::automatic_interesting_suffix(Seed::from_u64(0x5157), &schedule);
    let window = config
        .interesting_window()
        .expect("automatic minimization selects a window");
    let immutable_prefix = schedule.decisions()[..window.start()].to_vec();

    let run = original.minimize(config, |candidate| {
        let decisions = candidate.artifact.schedule().decisions();
        Ok((decisions.starts_with(&immutable_prefix)).then_some(target))
    })?;

    assert_eq!(
        window.start(),
        schedule.len() - MAX_AUTOMATIC_INTERESTING_WINDOW_DECISIONS
    );
    assert_eq!(
        window.basis(),
        InterestingScheduleWindowBasis::TerminalSuffix
    );
    assert_eq!(
        run.minimized.artifact.schedule().decisions(),
        immutable_prefix
    );
    assert!(run.attempts.iter().all(|attempt| {
        attempt
            .removed_indices
            .iter()
            .all(|index| *index >= window.start())
    }));

    Ok(())
}

fn finding_artifact(
    scenario: &ScenarioDefForm,
    schedule: Schedule,
    fingerprint: ContentHash,
) -> Result<FindingReproductionArtifact, EngineError> {
    let configuration = Configuration {
        def: scenario.scenario_def(),
        schedule,
    };
    FindingReproductionArtifact::capture(
        FindingDiscoveryPath::CoverageGuidedFuzzing,
        fingerprint,
        scenario,
        &configuration,
    )
}

fn failure_oracle(
    target: ContentHash,
    candidate: &FindingReproductionArtifact,
) -> Result<Option<ContentHash>, EngineError> {
    let _ = candidate.artifact.replay()?;
    let fingerprint = failure_fingerprint_for_schedule(
        candidate.artifact.scenario_form(),
        candidate.artifact.schedule(),
    )?;
    Ok((fingerprint == Some(target)).then_some(target))
}

fn failure_fingerprint_for_schedule(
    scenario: &ScenarioDefForm,
    schedule: &Schedule,
) -> Result<Option<ContentHash>, EngineError> {
    let retained = retained_event_log(schedule)?;
    let mut oracle = BlackBoxHostOracle;
    let report = OfflineAssertionChecker::new()
        .with_world_white_box_policies(scenario.world())
        .check_run_with_oracle(scenario.properties(), &retained, &mut oracle)
        .map_err(|source| EngineError::ScenarioSerialization {
            reason: format!("assertion fold failed: {source}"),
        })?;
    let fingerprint = report
        .violations()
        .iter()
        .find(|violation| {
            violation.assertion == assertion_id("no-forbidden-marker")
                && violation.quantifier == AssertionQuantifierKind::Always
        })
        .map(assertion_fold_failure_fingerprint);
    assert!(
        matches!(report.verdict(), AssertionRunVerdict::Failed { .. }) == fingerprint.is_some()
    );
    Ok(fingerprint)
}

fn retained_event_log(schedule: &Schedule) -> Result<RecordedAssertionLog, EngineError> {
    let mut entries = schedule
        .decisions()
        .iter()
        .enumerate()
        .map(|(sequence, decision)| {
            crucible_engine::test_support::condition_payload_entry_for_test(
                sequence as u64,
                time(sequence as u64),
                SchedulerEventLogPayload::Decision(decision.clone()),
            )
        })
        .collect::<Vec<_>>();
    let mut sequence = entries.len() as u64;
    if schedule_emits_forbidden_marker(schedule) {
        entries.push(
            crucible_engine::test_support::condition_observation_entry_for_test(
                sequence,
                &ObservableEvent::guest_marker(
                    icount(7),
                    node("minimize-node"),
                    marker_id("forbidden"),
                ),
            ),
        );
        sequence += 1;
    }
    entries.push(
        crucible_engine::test_support::condition_boundary_entry_for_test(
            sequence,
            time(7),
            SchedulerEvaluationBoundaryKind::Quantum,
        ),
    );
    RecordedAssertionLog::from_segments(vec![entries]).map_err(|source| {
        EngineError::ScenarioSerialization {
            reason: format!("retained minimization assertion log failed: {source}"),
        }
    })
}

fn schedule_emits_forbidden_marker(schedule: &Schedule) -> bool {
    let has_critical = schedule.decisions().iter().any(|decision| {
        matches!(
            decision,
            Decision::Override(override_decision)
                if override_decision.point.key == "critical-assertion"
                    && override_decision.choice.name == "fail"
        )
    });
    let guards = ["guard-left", "guard-right"]
        .into_iter()
        .filter(|guard| {
            schedule.decisions().iter().any(|decision| {
                matches!(
                    decision,
                    Decision::Override(override_decision)
                        if override_decision.point.key == *guard
                            && override_decision.choice.name == "enabled"
                )
            })
        })
        .count();
    has_critical && guards != 1
}

fn assertion_fold_failure_fingerprint(
    violation: &crucible_engine::HostAssertionViolation,
) -> ContentHash {
    let icount = violation
        .at_icount
        .map(|value| value.retired.to_string())
        .unwrap_or_else(|| "none".to_owned());
    let node = violation
        .node
        .as_ref()
        .map(|value| value.name.as_str())
        .unwrap_or("none");
    ContentHash::from_canonical_material(
        "crucible.test.minimization.assertion-fold.v1",
        &format!(
            "assertion={}\nmessage={}\nquantifier={:?}\nicount={icount}\nvirtual_time={}\nnode={node}\ndetail={}",
            violation.assertion.name,
            violation.message,
            violation.quantifier,
            violation.at_virtual_time.ticks,
            violation.detail
        ),
    )
}

fn scenario_form() -> Result<ScenarioDefForm, EngineError> {
    let world = World::from_nodes(vec![WorldNode {
        id: node("minimize-node"),
        arch: NodeTemplate::DEFAULT_ARCH,
        memory_mib: NodeTemplate::DEFAULT_MEMORY_MIB,
        cmdline: "crucible-minimization".to_owned(),
        ready_point: ReadyPoint::FixedIcount {
            icount: Icount { retired: 64 },
        },
        white_box: WhiteBoxPolicy::Enabled,
        smp_vcpus: NodeTemplate::DEFAULT_SMP_VCPUS,
        kernel: None,
        root_image: None,
        initrd: None,
    }])?;
    ScenarioDefForm::from_components(
        &world,
        &Plan::empty(),
        &Properties::from_assertions_for_world(
            &world,
            vec![AssertionDef {
                id: assertion_id("no-forbidden-marker"),
                message: "forbidden marker must stay absent".to_owned(),
                property: Property::Always {
                    predicate: Predicate::not(Predicate::guest_marker(marker_id("forbidden"))),
                },
            }],
        )?,
        Seed::default(),
    )
}

fn override_decision(point: &str, choice: &str) -> Decision {
    Decision::Override(OverrideDecision {
        point: SchedulingPoint {
            key: point.to_owned(),
        },
        choice: ChoiceTag {
            name: choice.to_owned(),
        },
    })
}

fn rng_decision(name: &str, value: u64) -> Decision {
    Decision::RngDraw(RngDecision::ordinal(RngStreamId::from_name(name), 0, value))
}

fn finding_fingerprint(label: &str) -> ContentHash {
    ContentHash::from_canonical_material("crucible.test.minimization", label)
}

fn assertion_id(name: &str) -> AssertionId {
    AssertionId::from_name(name)
}

fn marker_id(name: &str) -> MarkerId {
    MarkerId::from_name(name)
}

fn node(name: &str) -> NodeId {
    NodeId {
        name: name.to_owned(),
    }
}

fn time(ticks: u64) -> VirtualTime {
    VirtualTime { ticks }
}

fn icount(retired: u64) -> Icount {
    Icount { retired }
}

#[test]
fn gate_minimization_automatic_window_skips_trailing_non_controllable_decisions()
-> Result<(), Box<dyn Error>> {
    let scenario = scenario_form()?;
    let scenario_def = scenario.scenario_def();
    let mut prefix = Vec::new();
    for index in 0..8 {
        prefix.push(rng_decision("link/jitter", index));
    }
    let parent = Configuration {
        def: scenario_def.clone(),
        schedule: Schedule::from_decisions(prefix.clone()),
    };
    let selectable = AppRandomSelectable::new(
        &scenario_def,
        node("minimize-node"),
        RngStreamId::from_name("minimization/network-branch"),
        1,
        8,
    )?;
    let branch = Decision::Selection(SelectionDecision::new(
        &selectable.branch_selection(&parent, 7)?,
    ));
    let branch_index = prefix.len();
    let mut decisions = prefix;
    decisions.push(branch);
    for index in 0..100 {
        decisions.push(rng_decision("link/jitter-tail", index));
    }
    let original_len = decisions.len();
    let target = finding_fingerprint("network-branch-trailing-rng");
    let original = finding_artifact(&scenario, Schedule::from_decisions(decisions), target)?;
    let original_id = original.artifact.id();

    let config = MinimizationConfig::automatic_interesting_suffix(
        Seed::from_u64(0x6162),
        original.artifact.schedule(),
    );
    let window = config
        .interesting_window()
        .expect("automatic minimization window");
    assert_eq!(window.start(), branch_index);
    assert_eq!(window.end(), original_len);
    assert_eq!(
        window.basis(),
        crucible_engine::InterestingScheduleWindowBasis::LatestCampaignBranch
    );

    let mut calls = 0_usize;
    let run = original.minimize(config, |candidate| {
        calls += 1;
        Ok((candidate.artifact.id() == original_id).then_some(target))
    })?;
    assert_eq!(run.attempts.len(), 1);
    assert_eq!(calls, 2);
    assert_eq!(run.attempts[0].removed_indices.first(), Some(&branch_index));
    assert!(!run.shrank());
    Ok(())
}

#[test]
fn gate_minimization_terminal_suffix_without_controllable_decisions_emits_single_drop()
-> Result<(), Box<dyn Error>> {
    let scenario = scenario_form()?;
    let decisions = (0..100)
        .map(|index| rng_decision("link/jitter-only", index))
        .collect::<Vec<_>>();
    let target = finding_fingerprint("terminal-suffix-rng-only");
    let original = finding_artifact(&scenario, Schedule::from_decisions(decisions), target)?;
    let original_id = original.artifact.id();

    let config = MinimizationConfig::automatic_interesting_suffix(
        Seed::from_u64(0x6163),
        original.artifact.schedule(),
    );
    let mut calls = 0_usize;
    let run = original.minimize(config, |candidate| {
        calls += 1;
        Ok((candidate.artifact.id() == original_id).then_some(target))
    })?;
    assert_eq!(run.attempts.len(), 1);
    assert_eq!(calls, 2);
    assert_eq!(
        run.attempts[0].removed_indices,
        (0..100).collect::<Vec<_>>()
    );
    Ok(())
}

#[test]
fn gate_minimization_interleaved_controllable_preserves_prefix_before_removed_override()
-> Result<(), Box<dyn Error>> {
    let scenario = scenario_form()?;
    let scenario_def = scenario.scenario_def();
    let parent = Configuration {
        def: scenario_def.clone(),
        schedule: Schedule::empty(),
    };
    let selectable = AppRandomSelectable::new(
        &scenario_def,
        node("minimize-node"),
        RngStreamId::from_name("minimization/interleaved-branch"),
        1,
        8,
    )?;
    let branch = Decision::Selection(SelectionDecision::new(
        &selectable.branch_selection(&parent, 3)?,
    ));
    let decisions = vec![
        branch,
        rng_decision("link/jitter-mid", 1),
        override_decision("removable-override", "enabled"),
        rng_decision("link/jitter-tail", 2),
    ];
    let target = finding_fingerprint("interleaved-controllable");
    let original = finding_artifact(&scenario, Schedule::from_decisions(decisions), target)?;
    let config = MinimizationConfig::automatic_interesting_suffix(
        Seed::from_u64(0x6164),
        original.artifact.schedule(),
    );

    let run = original.minimize(config, |candidate| {
        let keeps_branch_and_mid = candidate.artifact.schedule().len() >= 2
            && matches!(
                candidate.artifact.schedule().decisions()[0],
                Decision::Selection(_)
            )
            && matches!(
                candidate.artifact.schedule().decisions()[1],
                Decision::RngDraw(_)
            );
        Ok(keeps_branch_and_mid.then_some(target))
    })?;
    assert!(run.shrank());
    assert_eq!(run.minimized.artifact.schedule().len(), 2);
    Ok(())
}

#[test]
fn gate_minimization_causal_relevance_hint_sheds_irrelevant_faults_in_strictly_fewer_probes()
-> Result<(), Box<dyn Error>> {
    use std::collections::BTreeSet;

    use crucible_engine::order_drop_candidates_by_causal_relevance;

    // 1. Direct helper ordering places all irrelevant indices strictly ahead of
    // causally relevant indices while preserving deterministic relative order.
    let relevant_set = BTreeSet::from([2_u64, 6_u64]);
    let ordered =
        order_drop_candidates_by_causal_relevance(&[0, 1, 2, 3, 4, 5, 6, 7], &relevant_set);
    assert_eq!(ordered, vec![0, 1, 3, 4, 5, 7, 2, 6]);

    // 2. End-to-end schedule minimization: 8-step schedule where only steps 2
    // ("beam-fade") and 6 ("unpaced-burst") are needed to trigger the violation.
    let scenario = scenario_form()?;
    let original_schedule = Schedule::from_decisions([
        override_decision("irrelevant-0", "noop"),
        override_decision("irrelevant-1", "noop"),
        override_decision("beam-fade", "active"),
        override_decision("irrelevant-3", "noop"),
        override_decision("irrelevant-4", "noop"),
        override_decision("irrelevant-5", "noop"),
        override_decision("unpaced-burst", "active"),
        override_decision("irrelevant-7", "noop"),
    ]);
    let target = finding_fingerprint("spatial-bdp-causal-minimization");
    let original = finding_artifact(&scenario, original_schedule, target)?;

    let requires_fade_and_burst = |candidate: &FindingReproductionArtifact| {
        let decisions = candidate.artifact.schedule().decisions();
        let has_fade = decisions.iter().any(
            |decision| matches!(decision, Decision::Override(ov) if ov.point.key == "beam-fade"),
        );
        let has_burst = decisions.iter().any(|decision| {
            matches!(decision, Decision::Override(ov) if ov.point.key == "unpaced-burst")
        });
        Ok((has_fade && has_burst).then_some(target))
    };

    let seed = Seed::from_u64(0xca5a_1001);
    let mut unguided_probes = 0_usize;
    let unguided = original.minimize(MinimizationConfig::new(seed), |candidate| {
        unguided_probes += 1;
        requires_fade_and_burst(candidate)
    })?;

    let mut guided_probes = 0_usize;
    let guided_config = MinimizationConfig::new(seed).with_causally_relevant_seqs([2, 6]);
    let guided = original.minimize(guided_config.clone(), |candidate| {
        guided_probes += 1;
        requires_fade_and_burst(candidate)
    })?;

    // Exact same minimized schedule, discovered in strictly fewer probe steps.
    assert_eq!(
        guided.minimized.artifact.schedule(),
        unguided.minimized.artifact.schedule()
    );
    assert_eq!(guided.minimized.artifact.schedule().len(), 2);
    assert_eq!(guided.config(), guided_config);
    assert!(
        guided.attempts[0].accepted,
        "first causal minimization probe should immediately shed all 6 irrelevant steps"
    );
    assert_eq!(guided.attempts[0].removed_indices, vec![0, 1, 3, 4, 5, 7]);
    eprintln!(
        "[causal-minimization-benchmark] guided_probes={guided_probes} unguided_probes={unguided_probes}"
    );
    assert!(
        guided_probes < unguided_probes,
        "causal relevance hint must reduce oracle probes (guided={guided_probes}, unguided={unguided_probes})"
    );

    // 3. Over-approximate causal hint ({2, 4, 6}) still reaches the exact
    // 2-step minimal schedule in strictly fewer probes than unguided search.
    let mut over_approx_probes = 0_usize;
    let over_approx = original.minimize(
        MinimizationConfig::new(seed).with_causally_relevant_seqs([2, 4, 6]),
        |candidate| {
            over_approx_probes += 1;
            requires_fade_and_burst(candidate)
        },
    )?;
    assert_eq!(
        over_approx.minimized.artifact.schedule(),
        unguided.minimized.artifact.schedule()
    );
    assert!(over_approx_probes < unguided_probes);

    // 4. Under-approximate causal hint ({2}, missing step 6) safely falls back
    // and still returns the exact 2-step minimal schedule.
    let under_approx = original.minimize(
        MinimizationConfig::new(seed).with_causally_relevant_seqs([2]),
        requires_fade_and_burst,
    )?;
    assert_eq!(
        under_approx.minimized.artifact.schedule(),
        unguided.minimized.artifact.schedule()
    );
    Ok(())
}

#[test]
fn gate_minimization_quantum_decision_trace_index_maps_multi_event_quanta()
-> Result<(), Box<dyn Error>> {
    use std::collections::BTreeSet;

    // 1. Validate span construction rejects empty or overlapping intervals.
    assert!(DecisionTraceSpan::new(0, 5, 5).is_err());
    assert!(DecisionTraceSpan::new(0, 6, 4).is_err());
    assert!(
        QuantumDecisionTraceIndex::from_spans([
            DecisionTraceSpan::new(0, 0, 4)?,
            DecisionTraceSpan::new(1, 3, 7)?,
        ])
        .is_err()
    );

    // 2. Multi-event quanta where trace_seq != decision_idx:
    // decision 0 -> [0, 3), decision 1 -> [3, 6), decision 2 -> [6, 9),
    // decision 3 -> [9, 12), decision 4 -> [12, 15).
    let index = QuantumDecisionTraceIndex::from_event_counts(&[3, 3, 3, 3, 3]);
    assert_eq!(index.decision_for_trace_seq(0), Some(0));
    assert_eq!(index.decision_for_trace_seq(2), Some(0));
    assert_eq!(index.decision_for_trace_seq(3), Some(1));
    assert_eq!(index.decision_for_trace_seq(5), Some(1));
    assert_eq!(index.decision_for_trace_seq(11), Some(3));
    assert_eq!(index.decision_for_trace_seq(14), Some(4));
    assert_eq!(index.decision_for_trace_seq(15), None);
    assert_eq!(
        index.map_relevant_trace_seqs([4, 13, 99]),
        BTreeSet::from([1, 4])
    );

    // 3. Interleaved event-log entries: observations emitted before and between
    // decision entries map back to the exact owning decision.
    let decisions = vec![
        override_decision("d0-noise", "noop"),
        override_decision("d1-causal", "trigger"),
        override_decision("d2-noise", "noop"),
        override_decision("d3-causal", "trigger"),
        override_decision("d4-noise", "noop"),
    ];
    let mut entries: Vec<SchedulerEventLogEntry> = Vec::new();
    let mut seq = 0_u64;
    // Unmapped observation before the first decision.
    entries.push(
        crucible_engine::test_support::condition_boundary_entry_for_test(
            seq,
            time(0),
            SchedulerEvaluationBoundaryKind::Quantum,
        ),
    );
    seq += 1;
    for (idx, decision) in decisions.iter().enumerate() {
        entries.push(
            crucible_engine::test_support::condition_payload_entry_for_test(
                seq,
                time(idx as u64 + 1),
                SchedulerEventLogPayload::Decision(decision.clone()),
            ),
        );
        seq += 1;
        // Two extra non-decision events emitted within the same quantum.
        for extra in 0..2 {
            entries.push(
                crucible_engine::test_support::condition_boundary_entry_for_test(
                    seq,
                    time(idx as u64 + 1 + extra),
                    SchedulerEvaluationBoundaryKind::Quantum,
                ),
            );
            seq += 1;
        }
    }
    let log_index = QuantumDecisionTraceIndex::from_event_log_entries(&entries);
    // Decision 0 starts at seq 1 ([1, 4)), decision 1 at seq 4 ([4, 7)),
    // decision 3 at seq 10 ([10, 13)).
    assert_eq!(log_index.decision_for_trace_seq(0), None);
    assert_eq!(log_index.decision_for_trace_seq(5), Some(1));
    assert_eq!(log_index.decision_for_trace_seq(12), Some(3));

    // 4. End-to-end minimization using raw oracle trace_seqs [5, 12] (both out
    // of bounds as raw decision indices for a 5-decision schedule!) resolves
    // cleanly to decisions [1, 3] and sheds all 3 irrelevant steps on attempt 0.
    let scenario = scenario_form()?;
    let target = finding_fingerprint("trace-index-multi-event-quanta");
    let original = finding_artifact(&scenario, Schedule::from_decisions(decisions), target)?;
    let config = MinimizationConfig::new(Seed::from_u64(0x74a0))
        .with_causally_relevant_trace_seqs(&log_index, [5, 12]);
    let run = original.minimize(config, |candidate| {
        let decs = candidate.artifact.schedule().decisions();
        let has_d1 = decs
            .iter()
            .any(|d| matches!(d, Decision::Override(ov) if ov.point.key == "d1-causal"));
        let has_d3 = decs
            .iter()
            .any(|d| matches!(d, Decision::Override(ov) if ov.point.key == "d3-causal"));
        Ok((has_d1 && has_d3).then_some(target))
    })?;

    assert!(run.attempts[0].accepted);
    assert_eq!(run.attempts[0].removed_indices, vec![0, 2, 4]);
    assert_eq!(run.minimized.artifact.schedule().len(), 2);
    Ok(())
}

#[test]
fn gate_minimization_zeller_ddmin_shrinks_64_decision_schedule_to_exact_1_minimal_core()
-> Result<(), Box<dyn Error>> {
    let scenario = scenario_form()?;
    let scenario_def = scenario.scenario_def();
    let total_decisions = 72_usize;
    let causal_indices = [5_usize, 31_usize, 66_usize];

    // Build a 72-decision schedule with two earlier irrelevant controllable
    // campaign branches (at indices 12 and 44) BEFORE the third causal decision
    // at index 66 so suffix-only minimization would fail to shrink indices 0..44.
    let mut decisions = Vec::with_capacity(total_decisions);
    let selectable = AppRandomSelectable::new(
        &scenario_def,
        node("minimize-node"),
        RngStreamId::from_name("minimization/multi-branch-64"),
        1,
        8,
    )?;
    for index in 0..total_decisions {
        if index == 12 || index == 44 {
            let parent = Configuration {
                def: scenario_def.clone(),
                schedule: Schedule::from_decisions(decisions.clone()),
            };
            let branch = Decision::Selection(SelectionDecision::new(
                &selectable.branch_selection(&parent, (index % 7) as u64 + 1)?,
            ));
            decisions.push(branch);
        } else if causal_indices.contains(&index) {
            decisions.push(override_decision(&format!("causal-{index:02}"), "required"));
        } else {
            decisions.push(override_decision(
                &format!("noise-{index:02}"),
                "irrelevant",
            ));
        }
    }

    let original_schedule = Schedule::from_decisions(decisions);
    let target = finding_fingerprint("zeller-ddmin-72-core-3");
    let original = finding_artifact(&scenario, original_schedule.clone(), target)?;

    let oracle = |candidate: &FindingReproductionArtifact| {
        let decs = candidate.artifact.schedule().decisions();
        let all_causal_present = causal_indices.iter().all(|&idx| {
            let key = format!("causal-{idx:02}");
            decs.iter()
                .any(|d| matches!(d, Decision::Override(ov) if ov.point.key == key))
        });
        Ok(all_causal_present.then_some(target))
    };

    // Full controllable window shrinks across ALL controllable branches
    // (including removing irrelevant earlier branches at indices 12 and 44).
    let full_config = MinimizationConfig::automatic_full_controllable_window(
        Seed::from_u64(0xdd01),
        &original_schedule,
    );
    assert_eq!(
        full_config.interesting_window().map(|w| w.basis()),
        Some(InterestingScheduleWindowBasis::FullControllableWindow)
    );

    let mut probes_first = 0_usize;
    let first = original.minimize(full_config.clone(), |candidate| {
        probes_first += 1;
        oracle(candidate)
    })?;
    let second = original.minimize(full_config, oracle)?;

    // Determinism: two runs produce bit-identical results and attempt traces.
    assert_eq!(first, second);

    // Polynomial scaling: far fewer than 2^72 evaluations.
    assert!(
        probes_first < 250,
        "Zeller ddmin on 72 decisions with 3 causal steps should complete in polynomial probes, got {probes_first}"
    );

    // Exact 3-decision causal core, with both earlier branches removed.
    let minimized_decisions = first.minimized.artifact.schedule().decisions();
    assert_eq!(minimized_decisions.len(), 3);
    assert!(
        minimized_decisions
            .iter()
            .all(|d| !matches!(d, Decision::Selection(_))),
        "earlier irrelevant controllable campaign branches must be removed"
    );

    // Exact 1-minimality verification: dropping any single remaining decision
    // causes the failure predicate to stop holding.
    for remove_pos in 0..minimized_decisions.len() {
        let mut shorter = minimized_decisions.to_vec();
        shorter.remove(remove_pos);
        let shorter_finding =
            finding_artifact(&scenario, Schedule::from_decisions(shorter), target)?;
        assert_eq!(
            oracle(&shorter_finding)?,
            None,
            "minimized schedule must be 1-minimal; removing position {remove_pos} still failed"
        );
    }

    // With QuantumDecisionTraceIndex mapping 3-event quanta (trace_seq up to
    // 215), causal ddmin sheds all 69 irrelevant decisions on attempt 0.
    let counts = vec![3_u64; total_decisions];
    let trace_index = QuantumDecisionTraceIndex::from_event_counts(&counts);
    let raw_causal_trace_seqs = [5 * 3 + 1, 31 * 3 + 2, 66 * 3];
    let guided_config = MinimizationConfig::automatic_full_controllable_window(
        Seed::from_u64(0xdd01),
        &original_schedule,
    )
    .with_causally_relevant_trace_seqs(&trace_index, raw_causal_trace_seqs);
    let mut guided_probes = 0_usize;
    let guided = original.minimize(guided_config, |candidate| {
        guided_probes += 1;
        oracle(candidate)
    })?;
    assert_eq!(
        guided.minimized.artifact.schedule(),
        first.minimized.artifact.schedule()
    );
    assert!(guided.attempts[0].accepted);
    assert!(
        guided_probes <= 12,
        "trace-indexed causal shed + 1-minimality verification should take <= 12 probes, got {guided_probes}"
    );

    Ok(())
}

#[test]
fn gate_minimization_supports_timeout_guest_crash_and_lean_workload_violation_while_rejecting_unrelated_kinds()
-> Result<(), Box<dyn Error>> {
    let scenario = scenario_form()?;
    let policy = SignaturePolicy::default_policy();
    let coverage = ContentHash::from_bytes(b"phase4-ddmin-coverage");

    // Helper: construct a minimal recorded event log bound to a finding.
    let make_log = |finding: &FindingReproductionArtifact,
                    budget_label: &str,
                    at_time: VirtualTime,
                    at_node: Option<NodeId>,
                    at_icount: Option<Icount>|
     -> Result<FailureRecordedEventLog, EngineError> {
        let mut at = crucible_engine::EventLogTime::from_virtual_time(at_time);
        if let Some(node_id) = at_node {
            at.stamp.node = Some(node_id);
            at.stamp.retired = at_icount;
        }
        let entry =
            SchedulerEventLogEntry::execution_budget_exhausted_with_time(0, at, budget_label);
        FailureRecordedEventLog::from_causal_entries_and_coverage(finding, &[entry], coverage)
    };

    // 1. Timeout minimization (rejects GuestCrash and wrong budget kind under
    // fine policy, which includes the causal slice containing the budget kind).
    let timeout_schedule = Schedule::from_decisions([
        override_decision("noise-a", "off"),
        override_decision("trigger-hang-loop", "on"),
        override_decision("noise-b", "off"),
        override_decision("trigger-unrelated-crash", "on"),
    ]);
    let timeout_target_fp = finding_fingerprint("timeout-target");
    let timeout_original = finding_artifact(&scenario, timeout_schedule, timeout_target_fp)?;
    let timeout_sig = |finding: &FindingReproductionArtifact, budget: FailureTimeoutBudgetKind| {
        let budget_label = match budget {
            FailureTimeoutBudgetKind::ExecutionQuanta => "execution-quanta",
            FailureTimeoutBudgetKind::VirtualTime => "virtual-time",
        };
        let log = make_log(
            finding,
            budget_label,
            time(640),
            Some(node("minimize-node")),
            Some(icount(100)),
        )?;
        let record = FailureTimeoutRecord::new(
            budget,
            Some(64),
            64,
            time(640),
            Some(icount(100)),
            Some(node("minimize-node")),
            finding.artifact.id(),
        );
        FailureSignature::from_recorded_timeout(finding, &log, &record)
    };
    let target_timeout_sig =
        timeout_sig(&timeout_original, FailureTimeoutBudgetKind::ExecutionQuanta)?;
    let timeout_run = timeout_original.minimize_preserving_signature(
        MinimizationConfig::new(Seed::from_u64(0x9001)),
        SignaturePolicy::fine(),
        &target_timeout_sig,
        |candidate| {
            let decs = candidate.artifact.schedule().decisions();
            let has_loop = decs
                .iter()
                .any(|d| matches!(d, Decision::Override(ov) if ov.point.key == "trigger-hang-loop"));
            let has_crash = decs.iter().any(
                |d| matches!(d, Decision::Override(ov) if ov.point.key == "trigger-unrelated-crash"),
            );
            if has_loop {
                Ok(Some(timeout_sig(
                    candidate,
                    FailureTimeoutBudgetKind::ExecutionQuanta,
                )?))
            } else if has_crash {
                // Unrelated GuestCrash must be rejected when minimizing a Timeout.
                let log = make_log(
                    candidate,
                    "execution-quanta",
                    time(120),
                    Some(node("minimize-node")),
                    Some(icount(40)),
                )?;
                let crash = FailureGuestCrashRecord::new(
                    "kernel-panic",
                    12,
                    time(120),
                    Some(icount(40)),
                    Some(node("minimize-node")),
                    candidate.artifact.id(),
                );
                Ok(Some(FailureSignature::from_recorded_guest_crash(
                    candidate, &log, &crash,
                )?))
            } else {
                // Different timeout budget kind must also be rejected.
                Ok(Some(timeout_sig(
                    candidate,
                    FailureTimeoutBudgetKind::VirtualTime,
                )?))
            }
        },
    )?;
    assert_eq!(target_timeout_sig.failure_kind, FailureKind::Timeout);
    assert_eq!(timeout_run.minimized.artifact.schedule().len(), 1);
    assert!(matches!(
        &timeout_run.minimized.artifact.schedule().decisions()[0],
        Decision::Override(ov) if ov.point.key == "trigger-hang-loop"
    ));

    // 2. GuestCrash minimization (rejects Timeout and different crash class).
    let crash_schedule = Schedule::from_decisions([
        override_decision("noise-0", "off"),
        override_decision("trigger-panic-a", "on"),
        override_decision("noise-1", "off"),
        override_decision("trigger-panic-b", "on"),
        override_decision("trigger-alt-hang", "on"),
    ]);
    let crash_target_fp = finding_fingerprint("guest-crash-target");
    let crash_original = finding_artifact(&scenario, crash_schedule, crash_target_fp)?;
    let crash_sig = |finding: &FindingReproductionArtifact, class: &str| {
        let log = make_log(
            finding,
            "execution-quanta",
            time(240),
            Some(node("minimize-node")),
            Some(icount(88)),
        )?;
        let record = FailureGuestCrashRecord::new(
            class,
            24,
            time(240),
            Some(icount(88)),
            Some(node("minimize-node")),
            finding.artifact.id(),
        );
        FailureSignature::from_recorded_guest_crash(finding, &log, &record)
    };
    let target_crash_sig = crash_sig(&crash_original, "kernel-panic")?;
    let crash_run = crash_original.minimize_preserving_signature(
        MinimizationConfig::new(Seed::from_u64(0x9002)),
        policy,
        &target_crash_sig,
        |candidate| {
            let decs = candidate.artifact.schedule().decisions();
            let has_a = decs
                .iter()
                .any(|d| matches!(d, Decision::Override(ov) if ov.point.key == "trigger-panic-a"));
            let has_b = decs
                .iter()
                .any(|d| matches!(d, Decision::Override(ov) if ov.point.key == "trigger-panic-b"));
            let has_alt = decs
                .iter()
                .any(|d| matches!(d, Decision::Override(ov) if ov.point.key == "trigger-alt-hang"));
            if has_a && has_b {
                Ok(Some(crash_sig(candidate, "kernel-panic")?))
            } else if has_alt {
                // Different crash class must be rejected.
                Ok(Some(crash_sig(candidate, "hang-idle-deadlock")?))
            } else {
                // Unrelated Timeout must be rejected.
                Ok(Some(timeout_sig(
                    candidate,
                    FailureTimeoutBudgetKind::ExecutionQuanta,
                )?))
            }
        },
    )?;
    assert_eq!(target_crash_sig.failure_kind, FailureKind::GuestCrash);
    assert_eq!(crash_run.minimized.artifact.schedule().len(), 2);

    // 3. LeanWorkloadViolation minimization (rejects different guard/invariant
    // and unrelated failure kinds).
    let lean_schedule = Schedule::from_decisions([
        override_decision("noise-x", "off"),
        override_decision("violate-pacing-guard", "on"),
        override_decision("noise-y", "off"),
        override_decision("violate-other-guard", "on"),
    ]);
    let lean_target_fp = finding_fingerprint("lean-workload-target");
    let lean_original = finding_artifact(&scenario, lean_schedule, lean_target_fp)?;
    let target_violation = LeanWorkloadViolation::new(
        "spatial-pacing-oracle",
        "blake3:oracle-rev-1",
        "bdp_pacing_bound",
        "guard_window_overflow",
    )
    .with_node(node("minimize-node"));
    let other_violation = LeanWorkloadViolation::new(
        "spatial-pacing-oracle",
        "blake3:oracle-rev-1",
        "bdp_pacing_bound",
        "guard_other_refusal",
    )
    .with_node(node("minimize-node"));
    let target_lean_sig =
        FailureSignature::from_lean_workload_violation(&target_violation, coverage, None);
    let lean_run = lean_original.minimize_preserving_signature(
        MinimizationConfig::new(Seed::from_u64(0x9003)),
        policy,
        &target_lean_sig,
        |candidate| {
            let decs = candidate.artifact.schedule().decisions();
            let has_target = decs.iter().any(
                |d| matches!(d, Decision::Override(ov) if ov.point.key == "violate-pacing-guard"),
            );
            let has_other = decs.iter().any(
                |d| matches!(d, Decision::Override(ov) if ov.point.key == "violate-other-guard"),
            );
            if has_target {
                Ok(Some(FailureSignature::from_lean_workload_violation(
                    &target_violation,
                    coverage,
                    None,
                )))
            } else if has_other {
                Ok(Some(FailureSignature::from_lean_workload_violation(
                    &other_violation,
                    coverage,
                    None,
                )))
            } else {
                Ok(None)
            }
        },
    )?;
    assert_eq!(lean_run.minimized.artifact.schedule().len(), 1);
    assert!(matches!(
        &lean_run.minimized.artifact.schedule().decisions()[0],
        Decision::Override(ov) if ov.point.key == "violate-pacing-guard"
    ));

    Ok(())
}
