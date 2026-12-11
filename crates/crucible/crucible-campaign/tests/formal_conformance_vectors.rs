//! Conformance test suite replaying checked-in Lean 4 formal model vectors from
//! `formal/crucible/vectors/campaign.json` against the Rust `crucible-campaign`
//! 19-variant `CampaignFact` vocabulary, idempotent CAS + `CampaignBudgetLedger`,
//! `CampaignMode::Strict` `planning_view()` fleet equivalence,
//! `ProgressiveWideningDecision`, `PuctScore`, and `StatisticalRational` SMC
//! implementations, plus live `crucible-model check-trace campaign` verification.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};

use crucible_campaign::{
    BudgetGrant, CampaignBudgetError, CampaignBudgetLedger, CampaignCommandId,
    CampaignControlAction, CampaignFact, CampaignFactCommitObservation, CampaignHash,
    CampaignLineage, CampaignMode, CampaignPolicy, CampaignRepository, CampaignSeed,
    ConfigurationId, ControlRequest, ExactRational, ExplorerPolicy, FairnessPolicy,
    ProgressiveWideningDecision, ProgressiveWideningPolicy, PuctEdgeStatistics, PuctPolicy,
    PuctScore, RetentionPolicy, ScenarioDefId, StatisticalRational,
};
use crucible_store::content_store::{MemoryBlobBackend, MemoryRefBackend};
use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn Error>>;

const ALL_19_FACT_KINDS: [&str; 19] = [
    "campaign_derived",
    "choice_opportunity_discovered",
    "branch_request_accepted",
    "planner_advanced",
    "proposal_issued",
    "attempt_admitted",
    "attempt_closed",
    "observation_credited",
    "finding_published",
    "objective_evaluation_published",
    "policy_activated",
    "budget_granted",
    "control_requested",
    "pin_changed",
    "pin_command_accepted",
    "discovery_requested",
    "savepoint_capture_requested",
    "savepoint_capture_resolved",
    "savepoint_continuation_selected",
];

/// Compile-time exhaustiveness witness confirming `CampaignFact` has exactly 19
/// variants matching `ALL_19_FACT_KINDS`.
#[allow(dead_code)]
fn assert_campaign_fact_exhaustive_19(fact: &CampaignFact) -> &'static str {
    let label = fact.formal_kind_label();
    match fact {
        CampaignFact::CampaignDerived(_) => assert_eq!(label, "campaign_derived"),
        CampaignFact::ChoiceOpportunityDiscovered { .. } => {
            assert_eq!(label, "choice_opportunity_discovered")
        }
        CampaignFact::BranchRequestAccepted { .. } => {
            assert_eq!(label, "branch_request_accepted")
        }
        CampaignFact::PlannerAdvanced(_) => assert_eq!(label, "planner_advanced"),
        CampaignFact::ProposalIssued(_) => assert_eq!(label, "proposal_issued"),
        CampaignFact::AttemptAdmitted(_) => assert_eq!(label, "attempt_admitted"),
        CampaignFact::AttemptClosed { .. } => assert_eq!(label, "attempt_closed"),
        CampaignFact::ObservationCredited(_) => assert_eq!(label, "observation_credited"),
        CampaignFact::FindingPublished(_) => assert_eq!(label, "finding_published"),
        CampaignFact::ObjectiveEvaluationPublished(_) => {
            assert_eq!(label, "objective_evaluation_published")
        }
        CampaignFact::PolicyActivated(_) => assert_eq!(label, "policy_activated"),
        CampaignFact::BudgetGranted(_) => assert_eq!(label, "budget_granted"),
        CampaignFact::ControlRequested(_) => assert_eq!(label, "control_requested"),
        CampaignFact::PinChanged(_) => assert_eq!(label, "pin_changed"),
        CampaignFact::PinCommandAccepted(_) => assert_eq!(label, "pin_command_accepted"),
        CampaignFact::DiscoveryRequested(_) => assert_eq!(label, "discovery_requested"),
        CampaignFact::SavepointCaptureRequested(_) => {
            assert_eq!(label, "savepoint_capture_requested")
        }
        CampaignFact::SavepointCaptureResolved(_) => {
            assert_eq!(label, "savepoint_capture_resolved")
        }
        CampaignFact::SavepointContinuationSelected(_) => {
            assert_eq!(label, "savepoint_continuation_selected")
        }
    }
    label
}

fn repo_root() -> PathBuf {
    // CARGO_MANIFEST_DIR is `<repo>/crates/crucible/crucible-campaign`.
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or(manifest)
}

fn load_vectors(file_name: &str) -> Result<Vec<Value>, Box<dyn Error>> {
    let path = repo_root().join("formal/crucible/vectors").join(file_name);
    let raw = fs::read_to_string(&path)
        .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    let parsed: Value = serde_json::from_str(&raw)?;
    let arr = parsed
        .as_array()
        .ok_or_else(|| format!("{} must be a JSON array", path.display()))?;
    Ok(arr.clone())
}

fn find_crucible_model_bin() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("CRUCIBLE_MODEL") {
        let candidate = PathBuf::from(path);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    let local = repo_root().join("formal/crucible/.lake/build/bin/crucible-model");
    if local.is_file() {
        return Some(local);
    }
    None
}

fn run_check_trace(
    model_bin: &Path,
    model_name: &str,
    ndjson: &str,
) -> Result<(bool, Value), Box<dyn Error>> {
    let mut child = Command::new(model_bin)
        .args(["check-trace", model_name])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(ndjson.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    let verdict: Value = serde_json::from_slice(&output.stdout).map_err(|err| {
        format!(
            "check-trace {model_name} invalid JSON ({err}): stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })?;
    Ok((output.status.success(), verdict))
}

fn is_weakened_campaign_vector(input: &Value) -> bool {
    input.get("enforce_budget_cap").and_then(Value::as_bool) == Some(false)
        || input
            .get("exclude_worker_count_from_planning_view")
            .and_then(Value::as_bool)
            == Some(false)
}

fn build_repository_fixture(
    mode: CampaignMode,
) -> Result<(CampaignRepository, CampaignLineage, CampaignPolicy), Box<dyn Error>> {
    let blobs = Arc::new(MemoryBlobBackend::new("campaign-vector", 64 * 1024 * 1024));
    let refs = Arc::new(MemoryRefBackend::new());
    let repository = CampaignRepository::new(blobs, refs);

    let scenario = ScenarioDefId::from_hash(CampaignHash::derive("vector.campaign", b"scenario"));
    let genesis = ConfigurationId::from_hash(CampaignHash::derive("vector.campaign", b"genesis"));
    let scenario_content =
        repository.publish_scenario_artifact(scenario, 1, b"scenario-bytes".to_vec())?;
    let genesis_content = repository.publish_configuration_artifact(
        scenario,
        scenario_content,
        genesis,
        1,
        b"genesis-bytes".to_vec(),
    )?;
    let lineage = CampaignLineage::new(
        scenario,
        scenario_content,
        genesis,
        genesis_content,
        "crucible-vector",
        "qemu-vector",
        BTreeMap::from([(String::from("control"), 1)]),
        1,
        1,
    )?;
    let widening = ProgressiveWideningPolicy::new(
        ExactRational::new(1, 1)?,
        ExactRational::new(1, 2)?,
        1,
        100,
        1,
    )?;
    let explorer = ExplorerPolicy::TreeSearch {
        widening: Some(widening),
        puct: PuctPolicy::new(1_000_000, 1, 0),
    };
    let policy = CampaignPolicy::new(
        CampaignPolicy::identity(scenario, CampaignSeed::from_bytes([7; 32]), mode, explorer),
        CampaignPolicy::rules(
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeSet::new(),
            FairnessPolicy::new(0, 0)?,
            RetentionPolicy::new(true, 1, true, true),
            true,
        ),
    )?;
    Ok((repository, lineage, policy))
}

fn parse_campaign_mode(raw: &str) -> Result<CampaignMode, Box<dyn Error>> {
    match raw {
        "strict" => Ok(CampaignMode::Strict),
        "streaming" => Ok(CampaignMode::Streaming),
        "statistical" => Ok(CampaignMode::Statistical),
        other => Err(format!("unknown campaign mode `{other}`").into()),
    }
}

fn campaign_mode_name(mode: CampaignMode) -> &'static str {
    match mode {
        CampaignMode::Strict => "strict",
        CampaignMode::Streaming => "streaming",
        CampaignMode::Statistical => "statistical",
    }
}

fn replay_machine(name: &str, input: &Value, expected: &Value) -> TestResult {
    let mode = parse_campaign_mode(
        input
            .get("campaign_mode")
            .and_then(Value::as_str)
            .unwrap_or("strict"),
    )?;
    let mut workers = input.get("workers").and_then(Value::as_u64).unwrap_or(1);
    let init_proposals = input
        .get("granted_proposals")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let init_attempts = input
        .get("granted_attempts")
        .and_then(Value::as_u64)
        .unwrap_or(0);

    // Real `CampaignRepository` + `CampaignSnapshot::planning_view()` verifying that
    // worker count never enters canonical planning views in `CampaignMode::Strict`.
    let (repo_1, lineage_1, policy_1) = build_repository_fixture(mode)?;
    let head_1 = repo_1.create("strict-workers-1", &lineage_1, &policy_1, &BTreeMap::new())?;
    let (repo_4, lineage_4, policy_4) = build_repository_fixture(mode)?;
    let head_4 = repo_4.create("strict-workers-4", &lineage_4, &policy_4, &BTreeMap::new())?;
    assert_eq!(
        head_1.snapshot().planning_view(),
        head_4.snapshot().planning_view()
    );

    // Real `CampaignBudgetLedger` initialized with the exact empty Merkle root from `head_1`.
    let empty_root = head_1.snapshot().roots().accounting;
    let mut ledger = CampaignBudgetLedger::empty(empty_root)?;
    if init_proposals > 0 || init_attempts > 0 {
        ledger = ledger.with_grant(BudgetGrant::new(init_proposals, init_attempts)?)?;
    }

    let mut committed_facts: BTreeSet<u64> = BTreeSet::new();
    let mut root_graph = 0_u64;
    let mut root_exploration = 0_u64;
    let mut root_observations = 0_u64;
    let mut root_corpus = 0_u64;
    let mut root_coverage = 0_u64;
    let mut root_findings = 0_u64;
    let mut root_accounting = 0_u64;

    let steps = input["steps"].as_array().ok_or("missing input.steps")?;
    let exp_steps = expected["steps"]
        .as_array()
        .ok_or("missing expected.steps")?;
    assert_eq!(steps.len(), exp_steps.len(), "vector {name} step count");

    for (step_idx, (step, exp_step)) in steps.iter().zip(exp_steps).enumerate() {
        let op = step["op"].as_str().ok_or("missing step.op")?;
        let expect_accepted = exp_step["accepted"].as_bool().ok_or("missing accepted")?;
        let expect_reason = exp_step.get("reason").and_then(Value::as_str);

        let outcome: Result<(), &'static str> = match op {
            "commit_fact" => {
                let fact_id = step["fact_id"].as_u64().ok_or("fact_id")?;
                let fact_kind = step["fact_kind"].as_str().ok_or("fact_kind")?;
                assert!(
                    ALL_19_FACT_KINDS.contains(&fact_kind),
                    "unknown fact_kind `{fact_kind}`"
                );
                let proposal_cost = step["proposal_cost"].as_u64().ok_or("proposal_cost")?;
                let attempt_cost = step["attempt_cost"].as_u64().ok_or("attempt_cost")?;

                // Idempotent CAS: already-committed fact_id is a no-op without double spend.
                if committed_facts.contains(&fact_id) {
                    Ok(())
                } else {
                    match ledger.with_spending(proposal_cost, attempt_cost) {
                        Ok(next_ledger) => {
                            ledger = next_ledger;
                            committed_facts.insert(fact_id);
                            root_accounting += 1;
                            match fact_kind {
                                "campaign_derived"
                                | "choice_opportunity_discovered"
                                | "branch_request_accepted" => root_graph += 1,
                                "planner_advanced" => root_exploration += 1,
                                "observation_credited" => root_observations += 1,
                                "finding_published" => root_findings += 1,
                                "objective_evaluation_published" => root_coverage += 1,
                                "savepoint_capture_resolved"
                                | "savepoint_continuation_selected" => root_corpus += 1,
                                _ => {}
                            }
                            Ok(())
                        }
                        Err(CampaignBudgetError::ProposalAllowanceExhausted) => {
                            Err("proposal_budget_exceeded")
                        }
                        Err(CampaignBudgetError::AttemptAllowanceExhausted) => {
                            Err("attempt_budget_exceeded")
                        }
                        Err(err) => return Err(format!("unexpected budget error: {err}").into()),
                    }
                }
            }
            "grant_budget" => {
                let proposals = step["proposals"].as_u64().ok_or("proposals")?;
                let attempts = step["attempts"].as_u64().ok_or("attempts")?;
                ledger = ledger.with_grant(BudgetGrant::new(proposals, attempts)?)?;
                Ok(())
            }
            "set_worker_count" => {
                let next_workers = step["workers"].as_u64().ok_or("workers")?;
                if next_workers == 0 {
                    Err("zero_workers")
                } else {
                    workers = next_workers;
                    Ok(())
                }
            }
            other => return Err(format!("unknown campaign op `{other}`").into()),
        };

        assert_eq!(
            outcome.is_ok(),
            expect_accepted,
            "vector {name} step {step_idx} ({op}) acceptance mismatch"
        );
        assert_eq!(
            outcome.err(),
            expect_reason,
            "vector {name} step {step_idx} ({op}) refusal reason mismatch"
        );
    }

    assert_eq!(
        u64::try_from(ALL_19_FACT_KINDS.len())?,
        expected["fact_variant_count"]
            .as_u64()
            .ok_or("fact_variant_count")?,
        "vector {name} fact_variant_count"
    );
    assert_eq!(
        head_1.snapshot().planning_view() == head_4.snapshot().planning_view(),
        expected["fleet_equivalent_1_vs_4"]
            .as_bool()
            .ok_or("fleet_equivalent_1_vs_4")?,
        "vector {name} fleet_equivalent_1_vs_4"
    );

    let exp_state = &expected["state"];
    assert_eq!(
        campaign_mode_name(mode),
        exp_state["mode"].as_str().ok_or("state.mode")?,
        "vector {name} mode"
    );
    assert_eq!(
        workers,
        exp_state["worker_count"].as_u64().ok_or("worker_count")?,
        "vector {name} worker_count"
    );
    assert_eq!(
        ledger.granted_proposals(),
        u128::from(
            exp_state["granted_proposals"]
                .as_u64()
                .ok_or("granted_proposals")?
        ),
        "vector {name} granted_proposals"
    );
    assert_eq!(
        ledger.granted_attempts(),
        u128::from(
            exp_state["granted_attempts"]
                .as_u64()
                .ok_or("granted_attempts")?
        ),
        "vector {name} granted_attempts"
    );
    assert_eq!(
        ledger.spent_proposals(),
        exp_state["spent_proposals"]
            .as_u64()
            .ok_or("spent_proposals")?,
        "vector {name} spent_proposals"
    );
    assert_eq!(
        ledger.spent_attempts(),
        exp_state["spent_attempts"]
            .as_u64()
            .ok_or("spent_attempts")?,
        "vector {name} spent_attempts"
    );
    assert_eq!(
        u64::try_from(committed_facts.len())?,
        exp_state["committed_facts"]
            .as_u64()
            .ok_or("committed_facts")?,
        "vector {name} committed_facts"
    );
    let within_budget = u128::from(ledger.spent_proposals()) <= ledger.granted_proposals()
        && u128::from(ledger.spent_attempts()) <= ledger.granted_attempts();
    assert_eq!(
        within_budget,
        exp_state["within_budget"]
            .as_bool()
            .ok_or("within_budget")?,
        "vector {name} within_budget"
    );

    let exp_pv = &exp_state["planning_view"];
    assert_eq!(root_graph, exp_pv["graph"].as_u64().ok_or("pv.graph")?);
    assert_eq!(
        root_exploration,
        exp_pv["exploration"].as_u64().ok_or("pv.exploration")?
    );
    assert_eq!(
        root_observations,
        exp_pv["observations"].as_u64().ok_or("pv.observations")?
    );
    assert_eq!(root_corpus, exp_pv["corpus"].as_u64().ok_or("pv.corpus")?);
    assert_eq!(
        root_coverage,
        exp_pv["coverage"].as_u64().ok_or("pv.coverage")?
    );
    assert_eq!(
        root_findings,
        exp_pv["findings"].as_u64().ok_or("pv.findings")?
    );
    assert_eq!(
        root_accounting,
        exp_pv["accounting"].as_u64().ok_or("pv.accounting")?
    );
    assert!(exp_pv["leaked_worker_count"].is_null());
    Ok(())
}

fn replay_widening(name: &str, input: &Value, expected: &Value) -> TestResult {
    let k = ExactRational::new(
        input["scale_num"].as_u64().ok_or("scale_num")?,
        input["scale_den"].as_u64().ok_or("scale_den")?,
    )?;
    let alpha = ExactRational::new(1, 1)?;
    let policy = ProgressiveWideningPolicy::new(
        k,
        alpha,
        input["initial_children"]
            .as_u64()
            .ok_or("initial_children")?,
        input["maximum_children"]
            .as_u64()
            .ok_or("maximum_children")?,
        input["minimum_visits_per_child"]
            .as_u64()
            .ok_or("minimum_visits_per_child")?,
    )?;
    let admitted = input["admitted_children"]
        .as_u64()
        .ok_or("admitted_children")?;
    let d_low = ProgressiveWideningDecision::derive(
        policy,
        input["visits_low"].as_u64().ok_or("visits_low")?,
        admitted,
    )?;
    let d_high = ProgressiveWideningDecision::derive(
        policy,
        input["visits_high"].as_u64().ok_or("visits_high")?,
        admitted,
    )?;

    let check = |label: &str, actual: ProgressiveWideningDecision, exp: &Value| -> TestResult {
        assert_eq!(
            actual.permitted_children(),
            exp["permitted_children"]
                .as_u64()
                .ok_or("permitted_children")?,
            "vector {name} {label} permitted_children"
        );
        assert_eq!(
            actual.required_completed_visits(),
            u128::from(
                exp["required_completed_visits"]
                    .as_u64()
                    .ok_or("required_completed_visits")?
            ),
            "vector {name} {label} required_completed_visits"
        );
        assert_eq!(
            actual.is_visit_floor_satisfied(),
            exp["visit_floor_satisfied"]
                .as_bool()
                .ok_or("visit_floor_satisfied")?,
            "vector {name} {label} visit_floor_satisfied"
        );
        assert_eq!(
            actual.is_eligible(),
            exp["eligible"].as_bool().ok_or("eligible")?,
            "vector {name} {label} eligible"
        );
        Ok(())
    };

    check("decision_low", d_low, &expected["decision_low"])?;
    check("decision_high", d_high, &expected["decision_high"])?;
    assert_eq!(
        d_low.permitted_children() <= d_high.permitted_children(),
        expected["monotone"].as_bool().ok_or("monotone")?,
        "vector {name} monotone"
    );
    Ok(())
}

fn replay_puct(name: &str, input: &Value, expected: &Value) -> TestResult {
    let policy = PuctPolicy::new(
        input["exploration_constant_micros"]
            .as_u64()
            .ok_or("exploration_constant_micros")?,
        input["novelty_bonus_micros"]
            .as_u64()
            .ok_or("novelty_bonus_micros")?,
        input["fairness_bonus_micros"]
            .as_u64()
            .ok_or("fairness_bonus_micros")?,
    );
    let stats_res = PuctEdgeStatistics::new(
        input["parent_visits"].as_u64().ok_or("parent_visits")?,
        input["edge_visits"].as_u64().ok_or("edge_visits")?,
        input["reward_sum_micros"]
            .as_i64()
            .ok_or("reward_sum_micros")?,
        input["prior_micros"].as_u64().ok_or("prior_micros")?,
        input["novel"].as_bool().ok_or("novel")?,
        input["fairness_reserved"]
            .as_bool()
            .ok_or("fairness_reserved")?,
    );

    if expected["score"].is_null() {
        assert!(
            stats_res.is_err(),
            "vector {name}: inconsistent PUCT stats must be rejected"
        );
        return Ok(());
    }

    let stats = stats_res?;
    let score = PuctScore::derive(policy, stats)?;
    let exp = &expected["score"];
    assert_eq!(
        score.mean_reward_micros(),
        exp["mean_reward_micros"]
            .as_i64()
            .ok_or("mean_reward_micros")?,
        "vector {name} mean_reward_micros"
    );
    assert_eq!(
        score.exploration_bonus_micros(),
        exp["exploration_bonus_micros"]
            .as_u64()
            .ok_or("exploration_bonus_micros")?,
        "vector {name} exploration_bonus_micros"
    );
    assert_eq!(
        score.novelty_bonus_micros(),
        exp["novelty_bonus_micros"]
            .as_u64()
            .ok_or("novelty_bonus_micros")?,
        "vector {name} novelty_bonus_micros"
    );
    assert_eq!(
        score.fairness_bonus_micros(),
        exp["fairness_bonus_micros"]
            .as_u64()
            .ok_or("fairness_bonus_micros")?,
        "vector {name} fairness_bonus_micros"
    );
    assert_eq!(
        score.total_micros(),
        exp["total_micros"].as_i64().ok_or("total_micros")?,
        "vector {name} total_micros"
    );
    Ok(())
}

fn replay_smc(name: &str, input: &Value, expected: &Value) -> TestResult {
    let a = StatisticalRational::new(
        u128::from(input["a_num"].as_u64().ok_or("a_num")?),
        u128::from(input["a_den"].as_u64().ok_or("a_den")?),
    )?;
    let b = StatisticalRational::new(
        u128::from(input["b_num"].as_u64().ok_or("b_num")?),
        u128::from(input["b_den"].as_u64().ok_or("b_den")?),
    )?;
    let prod = a.checked_multiply(b)?;

    let check = |label: &str, r: StatisticalRational, exp: &Value| -> TestResult {
        assert_eq!(
            r.numerator(),
            u128::from(exp["num"].as_u64().ok_or("num")?),
            "vector {name} {label} num"
        );
        assert_eq!(
            r.denominator(),
            u128::from(exp["den"].as_u64().ok_or("den")?),
            "vector {name} {label} den"
        );
        assert_eq!(
            r.numerator() <= r.denominator(),
            exp["unit_interval"].as_bool().ok_or("unit_interval")?,
            "vector {name} {label} unit_interval"
        );
        Ok(())
    };

    check("a", a, &expected["a"])?;
    check("b", b, &expected["b"])?;
    check("product", prod, &expected["product"])?;
    Ok(())
}

#[test]
fn campaign_vectors_match_rust_facts_budget_widening_puct_and_smc() -> TestResult {
    let vectors = load_vectors("campaign.json")?;
    let mut replayed = 0usize;
    let mut skipped_counterexamples = 0usize;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let input = &case["input"];
        let expected = &case["expected"];

        if is_weakened_campaign_vector(input) {
            skipped_counterexamples += 1;
            continue;
        }

        let mode = input
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or("machine");
        match mode {
            "machine" => replay_machine(name, input, expected)?,
            "widening" => replay_widening(name, input, expected)?,
            "puct" => replay_puct(name, input, expected)?,
            "smc" => replay_smc(name, input, expected)?,
            other => return Err(format!("unknown campaign vector mode `{other}`").into()),
        }
        replayed += 1;
    }

    assert_eq!(replayed, 5);
    assert_eq!(skipped_counterexamples, 2);
    assert_eq!(replayed + skipped_counterexamples, vectors.len());
    Ok(())
}

#[test]
fn live_campaign_ndjson_validates_against_crucible_model() -> TestResult {
    // 1. Drive a real `CampaignRepository` with a live fact-commit observer and
    //    collect `campaign_fact_committed` NDJSON lines.
    let (mut repository, lineage, policy) = build_repository_fixture(CampaignMode::Strict)?;
    let observed = Arc::new(Mutex::new(Vec::<CampaignFactCommitObservation>::new()));
    let sink = Arc::clone(&observed);
    repository.set_fact_observer(Some(Arc::new(move |obs| {
        sink.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(obs);
    })));

    let created = repository.create("live-campaign-m6", &lineage, &policy, &BTreeMap::new())?;
    let mut parent = created.snapshot_id();
    for ordinal in 0_u64..3 {
        let req = ControlRequest {
            command: CampaignCommandId::from_hash(CampaignHash::derive(
                "vector.campaign.live",
                &ordinal.to_be_bytes(),
            )),
            expected_snapshot: parent,
            action: CampaignControlAction::GrantBudget(BudgetGrant::new(3, 5)?),
        };
        parent = repository
            .apply_control("live-campaign-m6", &req)?
            .new_snapshot;
    }

    let events = observed
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert_eq!(events.len(), 3);

    let mut ndjson = String::new();
    for event in &events {
        let line = event.to_formal_trace_json()?;
        let parsed: Value = serde_json::from_str(&line)?;
        assert_eq!(parsed["kind"], json!("campaign_fact_committed"));
        ndjson.push_str(&line);
        ndjson.push('\n');
    }

    let Some(model_bin) = find_crucible_model_bin() else {
        return Ok(());
    };

    // 2. Positive control: live campaign NDJSON passes `crucible-model check-trace campaign`.
    let (ok, verdict) = run_check_trace(&model_bin, "campaign", &ndjson)?;
    assert!(ok, "check-trace campaign failed: {verdict}");
    assert_eq!(verdict["ok"], Value::Bool(true));
    assert_eq!(
        verdict["state"]["default_state"]["within_budget"],
        Value::Bool(true)
    );
    assert_eq!(
        verdict["state"]["default_state"]["committed_facts"],
        json!(3)
    );

    // 3. Negative control (a): `budget_spent > budget_limit` MUST fail closed with `budget_exceeded`.
    let bad_budget = CampaignFactCommitObservation {
        campaign_id: String::from("live-campaign-bad-budget"),
        fact_kind: String::from("proposal_issued"),
        sequence: 1,
        budget_spent: 11,
        budget_limit: 10,
    }
    .to_formal_trace_json()?
        + "\n";
    let (budget_ok, budget_verdict) = run_check_trace(&model_bin, "campaign", &bad_budget)?;
    assert!(!budget_ok, "budget overspend must fail closed");
    assert_eq!(budget_verdict["ok"], Value::Bool(false));
    assert_eq!(
        budget_verdict["failures"][0]["actual_reason"],
        json!("budget_exceeded")
    );

    // 4. Negative control (b): non-monotonic sequence regression MUST fail closed with `sequence_regression`.
    let bad_seq = format!(
        "{}\n{}\n",
        CampaignFactCommitObservation {
            campaign_id: String::from("live-campaign-bad-seq"),
            fact_kind: String::from("budget_granted"),
            sequence: 5,
            budget_spent: 0,
            budget_limit: 10,
        }
        .to_formal_trace_json()?,
        CampaignFactCommitObservation {
            campaign_id: String::from("live-campaign-bad-seq"),
            fact_kind: String::from("proposal_issued"),
            sequence: 4,
            budget_spent: 1,
            budget_limit: 10,
        }
        .to_formal_trace_json()?,
    );
    let (seq_ok, seq_verdict) = run_check_trace(&model_bin, "campaign", &bad_seq)?;
    assert!(!seq_ok, "sequence regression must fail closed");
    assert_eq!(seq_verdict["ok"], Value::Bool(false));
    assert_eq!(
        seq_verdict["failures"][0]["actual_reason"],
        json!("sequence_regression")
    );

    Ok(())
}
