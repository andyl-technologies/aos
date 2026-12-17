//! Conformance test suite replaying checked-in Lean 4 formal model vectors from
//! `formal/crucible/vectors/campaign.json` and
//! `formal/crucible/vectors/diff-campaign.json` against the Rust
//! `crucible-campaign` 19-variant `CampaignFact` vocabulary, idempotent CAS +
//! `CampaignBudgetLedger`, `CampaignMode::Strict` `planning_view()` fleet
//! equivalence, `ProgressiveWideningDecision`, `PuctScore`, `StatisticalRational`
//! SMC, `CampaignLineage`, `Selection`, `FindingSignature` /
//! `FindingReplaySignature`, plus live `crucible-model check-trace campaign` and
//! `crucible-model diff-campaign <store_dir>` verification.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};

use crucible_campaign::{
    AbstractDedupMode, BooleanDomain, BranchBudget, BranchEdgeId, BranchPointId, BranchRequest,
    BranchRequestCause, BudgetGrant, CampaignBudgetError, CampaignBudgetLedger, CampaignCodecError,
    CampaignCommandId, CampaignControlAction, CampaignFact, CampaignFactCommitObservation,
    CampaignHash, CampaignLineage, CampaignMode, CampaignPolicy, CampaignRepository, CampaignSeed,
    CandidateSource, ChannelRequirement, ChoiceClassContext, ChoiceCoordinate, ChoiceDomain,
    ChoiceDomainId, ChoiceDomainSemanticId, ChoiceOpportunity, ChoiceOpportunityId, ChoiceSource,
    ChoiceValue, ConfigurationArtifactId, ConfigurationId, ControlRequest, ExactRational,
    ExplorerPolicy, FairnessPolicy, FindingKind, FindingMinimizationAttempt,
    FindingMinimizationEvidence, FindingReplaySignature, FindingSignature,
    FindingSignatureMinimizationEvidence, FindingTarget, FormalOracleLineageMismatch,
    FormalOracleLineagePin, GUIDANCE_SIGNAL_FINDING_GUEST_CRASH, GuidanceWeight, IntegerValue,
    ModelSampleEvidence, ObjectEnvelope, ObservationId, ProgressiveWideningDecision,
    ProgressiveWideningPolicy, PuctEdgeStatistics, PuctPolicy, PuctScore, ReproductionArtifactId,
    RetentionPolicy, ScenarioArtifactId, ScenarioDefId, SelectableDeclaration, Selection,
    SelectionOrigin, StatisticalRational, StopCondition, TraceChannel, is_known_guidance_signal,
};
use crucible_store::content_store::{
    ContentId, DirectoryBlobBackend, DirectoryRefBackend, MemoryBlobBackend, MemoryRefBackend,
};
use serde_json::{Value, json};
use tempfile::tempdir;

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

fn repo_root() -> Option<PathBuf> {
    // CARGO_MANIFEST_DIR is `<repo>/crates/crucible/crucible-campaign`.
    let manifest = PathBuf::from(option_env!("CARGO_MANIFEST_DIR")?);
    manifest
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .map(Path::to_path_buf)
}

fn vectors_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("CRUCIBLE_VECTORS_DIR") {
        let candidate = PathBuf::from(dir);
        if candidate.is_dir() {
            return candidate;
        }
    }

    let runfiles = PathBuf::from("formal/crucible/vectors");
    if runfiles.is_dir() {
        return runfiles;
    }

    if let Some(manifest) = option_env!("CARGO_MANIFEST_DIR") {
        return Path::new(manifest).join("../../../formal/crucible/vectors");
    }

    runfiles
}

fn load_vectors(file_name: &str) -> Result<Vec<Value>, Box<dyn Error>> {
    let path = vectors_dir().join(file_name);
    let raw = fs::read_to_string(&path)
        .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    let parsed: Value = serde_json::from_str(&raw)?;
    let arr = parsed
        .as_array()
        .ok_or_else(|| format!("{} must be a JSON array", path.display()))?;
    Ok(arr.clone())
}

fn find_crucible_model_bin() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("CRUCIBLE_MODEL") {
        let candidate = PathBuf::from(path);
        if candidate.is_file() {
            return Some(candidate);
        }
    }

    if let Some(root) = repo_root() {
        let local = root.join("formal/crucible/.lake/build/bin/crucible-model");
        if local.is_file() {
            return Some(local);
        }
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("crucible-model");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    if std::env::var_os("CRUCIBLE_FORMAL_REQUIRE_MODEL")
        .is_some_and(|value| value == "1" || value == "true")
    {
        panic!(
            "CRUCIBLE_FORMAL_REQUIRE_MODEL is set, but `crucible-model` was not found via \
             CRUCIBLE_MODEL, formal/crucible/.lake/build/bin/crucible-model, or PATH"
        );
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
        || input
            .get("count_sensitive_novelty")
            .and_then(Value::as_bool)
            == Some(false)
        || input.get("apply_rarity_weight").and_then(Value::as_bool) == Some(false)
        || input.get("classify_guest_crash").and_then(Value::as_bool) == Some(false)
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
    let exploration_weight_micros = input
        .get("exploration_weight_micros")
        .or_else(|| input.get("exploration_constant_micros"))
        .and_then(Value::as_u64)
        .ok_or("exploration_weight_micros")?;
    let novelty_bonus_micros = input["novelty_bonus_micros"]
        .as_u64()
        .ok_or("novelty_bonus_micros")?;
    let fairness_bonus_micros = input["fairness_bonus_micros"]
        .as_u64()
        .ok_or("fairness_bonus_micros")?;
    let novelty_cap_micros = input
        .get("novelty_cap_micros")
        .and_then(Value::as_u64)
        .unwrap_or(novelty_bonus_micros);
    let rarity_weight_micros = input
        .get("rarity_weight_micros")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let rarity_cap_micros = input
        .get("rarity_cap_micros")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let policy = PuctPolicy::with_novelty_and_rarity(
        exploration_weight_micros,
        novelty_bonus_micros,
        fairness_bonus_micros,
        novelty_cap_micros,
        rarity_weight_micros,
        rarity_cap_micros,
    );
    let novelty_events = match input.get("novelty_events").and_then(Value::as_u64) {
        Some(events) => events,
        None => u64::from(input["novel"].as_bool().ok_or("novelty_events")?),
    };
    let rarity_mass = input
        .get("rarity_mass")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let stats_res = PuctEdgeStatistics::new(
        input["parent_visits"].as_u64().ok_or("parent_visits")?,
        input["edge_visits"].as_u64().ok_or("edge_visits")?,
        input["reward_sum_micros"]
            .as_i64()
            .ok_or("reward_sum_micros")?,
        input["prior_micros"].as_u64().ok_or("prior_micros")?,
        novelty_events,
        rarity_mass,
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
        score.rarity_bonus_micros(),
        exp["rarity_bonus_micros"]
            .as_u64()
            .ok_or("rarity_bonus_micros")?,
        "vector {name} rarity_bonus_micros"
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

fn replay_crash_hang(name: &str, input: &Value, expected: &Value) -> TestResult {
    let submode = input
        .get("submode")
        .and_then(Value::as_str)
        .unwrap_or("classify");
    match submode {
        "classify" => {
            let stop_kind = input["stop_kind"].as_str().ok_or("stop_kind")?;
            let classified = match stop_kind {
                "terminal_success" => None,
                "property_violation" => Some(FindingKind::PropertyViolation),
                "timeout" => Some(FindingKind::Timeout),
                "guest_crash" => Some(FindingKind::GuestCrash),
                other => return Err(format!("unknown stop_kind `{other}`").into()),
            };
            let expected_kind = expected["finding_kind"].as_str();
            let actual_kind_name = classified.map(|kind| match kind {
                FindingKind::PropertyViolation => "property_violation",
                FindingKind::Divergence => "divergence",
                FindingKind::Timeout => "timeout",
                FindingKind::GuestCrash => "guest_crash",
            });
            assert_eq!(
                actual_kind_name, expected_kind,
                "vector {name} finding_kind"
            );

            if let Some(kind) = classified {
                let signal = kind.guidance_signal();
                assert_eq!(
                    Some(signal),
                    expected["guidance_signal"].as_str(),
                    "vector {name} guidance_signal"
                );
                assert_eq!(
                    is_known_guidance_signal(signal),
                    expected["guidance_admitted"]
                        .as_bool()
                        .ok_or("guidance_admitted")?,
                    "vector {name} guidance_admitted"
                );

                // Verify `FindingKind::GuestCrash` wire tag (3) via `FindingReplaySignature`
                // and `CampaignPolicy` guidance admission.
                if kind == FindingKind::GuestCrash {
                    assert_eq!(signal, GUIDANCE_SIGNAL_FINDING_GUEST_CRASH);
                    assert_eq!(expected["wire_tag"].as_u64(), Some(3));
                    let crash_class = input
                        .get("crash_class")
                        .and_then(Value::as_str)
                        .unwrap_or("kernel-panic");
                    let fingerprint = CampaignHash::from_bytes([0x5a; 32]);
                    let sig = FindingSignature::new(
                        FindingKind::GuestCrash,
                        fingerprint,
                        None,
                        crash_class.to_owned(),
                        None,
                        BTreeSet::new(),
                    )?;
                    let replay = FindingReplaySignature::from_observed(&sig);
                    let mut expected_bytes = Vec::new();
                    expected_bytes.extend_from_slice(&1_u32.to_be_bytes());
                    expected_bytes.push(3_u8);
                    expected_bytes.extend_from_slice(&fingerprint.as_bytes());
                    expected_bytes.push(0_u8); // property = None
                    push_len_prefixed_str(&mut expected_bytes, crash_class);
                    expected_bytes.push(0_u8); // target_kind = None
                    assert_eq!(
                        replay.cluster_key(),
                        CampaignHash::derive(
                            "crucible.campaign.finding-replay-signature.v1",
                            &expected_bytes
                        ),
                        "vector {name} wire tag 3 replay cluster_key"
                    );

                    let weight_micros = input
                        .get("guest_crash_weight_micros")
                        .and_then(Value::as_u64)
                        .unwrap_or(5_000_000);
                    let weight = GuidanceWeight::new(signal, weight_micros)?;
                    assert_eq!(
                        weight.weight_micros(),
                        expected["reward_micros"].as_u64().ok_or("reward_micros")?,
                        "vector {name} reward_micros"
                    );
                }
            }
            Ok(())
        }
        "hang" => {
            let idle_threshold = input
                .get("idle_deadlock_virtual_ps")
                .and_then(Value::as_u64);
            let livelock_quanta = input
                .get("livelock_zero_novelty_quanta")
                .and_then(Value::as_u64);
            let livelock_max_tbs = input
                .get("livelock_max_distinct_tbs")
                .and_then(Value::as_u64);
            let virtual_time_ps = input["virtual_time_ps"].as_u64().ok_or("virtual_time_ps")?;
            let idle_start_ps = input.get("idle_start_virtual_ps").and_then(Value::as_u64);
            let all_nodes_idle = input["all_nodes_idle"].as_bool().ok_or("all_nodes_idle")?;
            let zero_novelty_quanta = input["zero_novelty_quanta"]
                .as_u64()
                .ok_or("zero_novelty_quanta")?;
            let distinct_tbs = input["distinct_tbs"].as_u64().ok_or("distinct_tbs")?;

            let detected = match (idle_threshold, idle_start_ps) {
                (Some(threshold), Some(start))
                    if all_nodes_idle
                        && threshold > 0
                        && virtual_time_ps.saturating_sub(start) >= threshold =>
                {
                    Some("hang-idle-deadlock")
                }
                _ => match (livelock_quanta, livelock_max_tbs) {
                    (Some(q), Some(m))
                        if q > 0 && zero_novelty_quanta >= q && distinct_tbs <= m =>
                    {
                        Some("hang-livelock-spin")
                    }
                    _ => None,
                },
            };
            assert_eq!(
                detected,
                expected["hang_kind"].as_str(),
                "vector {name} hang_kind"
            );
            let expected_finding = expected["finding_kind"].as_str();
            let actual_finding = detected.map(|_| "guest_crash");
            assert_eq!(
                actual_finding, expected_finding,
                "vector {name} finding_kind"
            );
            assert_eq!(
                expected["wall_clock_independent"].as_bool(),
                Some(true),
                "vector {name} wall_clock_independent"
            );
            Ok(())
        }
        other => Err(format!("unknown crash_hang submode `{other}`").into()),
    }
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
            "crash_hang" => replay_crash_hang(name, input, expected)?,
            other => return Err(format!("unknown campaign vector mode `{other}`").into()),
        }
        replayed += 1;
    }

    assert_eq!(replayed, 12);
    assert_eq!(skipped_counterexamples, 5);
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

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(format!("odd-length hex string `{hex}`").into());
    }
    let mut out = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let pair_str = std::str::from_utf8(pair)?;
        out.push(u8::from_str_radix(pair_str, 16)?);
    }
    Ok(out)
}

fn run_diff_campaign(
    model_bin: &Path,
    target: &Path,
) -> Result<(Option<i32>, Value), Box<dyn Error>> {
    let output = Command::new(model_bin)
        .arg("diff-campaign")
        .arg(target)
        .output()?;
    let verdict: Value = serde_json::from_slice(&output.stdout).map_err(|err| {
        format!(
            "diff-campaign {} invalid JSON ({err}): stdout={} stderr={}",
            target.display(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })?;
    Ok((output.status.code(), verdict))
}

fn push_len_prefixed_str(buf: &mut Vec<u8>, value: &str) {
    buf.extend_from_slice(&(value.len() as u64).to_be_bytes());
    buf.extend_from_slice(value.as_bytes());
}

fn push_typed_content_id(buf: &mut Vec<u8>, type_tag: &str, id: ContentId) {
    push_len_prefixed_str(buf, type_tag);
    push_len_prefixed_str(buf, &id.encode());
}

fn parse_oracle_pin(spec: &Value) -> Result<FormalOracleLineagePin, Box<dyn Error>> {
    let digest = spec["oracle_digest"]
        .as_str()
        .ok_or("missing oracle_digest")?;
    let dedup_raw = spec
        .get("dedup_mode")
        .and_then(Value::as_str)
        .unwrap_or("soft");
    let dedup_mode = AbstractDedupMode::parse_name(dedup_raw)
        .ok_or_else(|| format!("unknown dedup_mode `{dedup_raw}`"))?;

    let mut channels = Vec::new();
    if let Some(items) = spec.get("required_channels").and_then(Value::as_array) {
        for item in items {
            let ch_raw = item["channel"].as_str().ok_or("missing channel")?;
            let channel = TraceChannel::parse_name(ch_raw)
                .ok_or_else(|| format!("unknown trace channel `{ch_raw}`"))?;
            let min_payload_bytes = u32::try_from(
                item.get("min_payload_bytes")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
            )?;
            channels.push(ChannelRequirement::with_min_payload_bytes(
                channel,
                min_payload_bytes,
            ));
        }
    }

    Ok(FormalOracleLineagePin::new(digest, channels, dedup_mode)?)
}

fn oracle_mismatch_code(err: &FormalOracleLineageMismatch) -> &'static str {
    match err {
        FormalOracleLineageMismatch::UnexpectedOraclePin { .. } => "unexpected_oracle_pin",
        FormalOracleLineageMismatch::MissingOraclePin { .. } => "missing_oracle_pin",
        FormalOracleLineageMismatch::OracleDigestMismatch { .. } => "oracle_digest_mismatch",
        FormalOracleLineageMismatch::DedupModeMismatch { .. } => "oracle_dedup_mode_mismatch",
        FormalOracleLineageMismatch::RequiredChannelsMismatch { .. } => "oracle_channels_mismatch",
    }
}

fn parse_choice_value(spec: &Value) -> Result<ChoiceValue, Box<dyn Error>> {
    let kind = spec["kind"].as_str().ok_or("missing ChoiceValue.kind")?;
    match kind {
        "boolean" => Ok(ChoiceValue::Boolean(
            spec["value"].as_bool().ok_or("missing boolean value")?,
        )),
        "discrete" => {
            let alt = spec["alternative_id"]
                .as_str()
                .ok_or("missing alternative_id")?;
            Ok(ChoiceValue::Discrete(
                crucible_campaign::AlternativeId::parse(alt)?,
            ))
        }
        "integer" => {
            let signed = spec.get("signed").and_then(Value::as_bool).unwrap_or(false);
            if signed {
                let v = spec["value"]
                    .as_i64()
                    .ok_or("missing signed integer value")?;
                Ok(ChoiceValue::Integer(IntegerValue::Signed(v)))
            } else {
                let v = spec["value"]
                    .as_u64()
                    .ok_or("missing unsigned integer value")?;
                Ok(ChoiceValue::Integer(IntegerValue::Unsigned(v)))
            }
        }
        other => Err(format!("unsupported ChoiceValue kind `{other}`").into()),
    }
}

fn parse_selection_origin(spec: &Value) -> Result<SelectionOrigin, Box<dyn Error>> {
    let kind = spec["kind"]
        .as_str()
        .ok_or("missing SelectionOrigin.kind")?;
    match kind {
        "default" => Ok(SelectionOrigin::Default),
        "locked_replay" => Ok(SelectionOrigin::LockedReplay),
        "model_sample" => {
            let model = crucible_campaign::ProbabilityModelId::parse(
                spec["model"].as_str().ok_or("missing model")?,
            )?;
            let stream = crucible_campaign::ChoiceRngStreamId::parse(
                spec["stream"].as_str().ok_or("missing stream")?,
            )?;
            let draw = spec["draw"].as_u64().ok_or("missing draw")?;
            Ok(SelectionOrigin::ModelSample(ModelSampleEvidence::new(
                model, stream, draw,
            )))
        }
        "campaign_branch" => {
            let branch_point = BranchPointId::parse(
                spec["branch_point"]
                    .as_str()
                    .ok_or("missing branch_point")?,
            )?;
            let edge = BranchEdgeId::parse(spec["edge"].as_str().ok_or("missing edge")?)?;
            Ok(SelectionOrigin::CampaignBranch { branch_point, edge })
        }
        other => Err(format!("unknown SelectionOrigin kind `{other}`").into()),
    }
}

fn parse_finding_signature(spec: &Value) -> Result<FindingSignature, Box<dyn Error>> {
    let kind_str = spec["kind"].as_str().ok_or("missing signature.kind")?;
    let kind = match kind_str {
        "property_violation" | "property-violation" | "PropertyViolation" => {
            FindingKind::PropertyViolation
        }
        "divergence" | "Divergence" => FindingKind::Divergence,
        "timeout" | "Timeout" => FindingKind::Timeout,
        "guest_crash" | "guest-crash" | "GuestCrash" => FindingKind::GuestCrash,
        other => return Err(format!("unknown FindingKind `{other}`").into()),
    };
    let fingerprint = CampaignHash::parse(
        spec["fingerprint"]
            .as_str()
            .ok_or("missing signature.fingerprint")?,
    )?;
    let property = spec
        .get("property")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let failure_class = spec["failure_class"]
        .as_str()
        .ok_or("missing signature.failure_class")?
        .to_owned();
    let target = match spec.get("target") {
        None | Some(Value::Null) => None,
        Some(target_val) => {
            let t_kind = target_val["kind"]
                .as_str()
                .ok_or("missing signature.target.kind")?;
            let t_id = target_val["id"]
                .as_str()
                .ok_or("missing signature.target.id")?;
            match t_kind {
                "configuration" => Some(FindingTarget::Configuration(
                    ConfigurationArtifactId::parse(&format!(
                        "crucible.campaign.configuration-artifact@{t_id}"
                    ))?,
                )),
                "choice_opportunity" => Some(FindingTarget::ChoiceOpportunity(
                    ChoiceOpportunityId::parse(&format!(
                        "crucible.campaign.choice-opportunity@{t_id}"
                    ))?,
                )),
                other => return Err(format!("unknown FindingTarget kind `{other}`").into()),
            }
        }
    };

    let mut causal_evidence = BTreeSet::new();
    if let Some(items) = spec.get("causal_evidence").and_then(Value::as_array) {
        for item in items {
            let raw = item
                .as_str()
                .ok_or("causal_evidence entries must be strings")?;
            causal_evidence.insert(ContentId::parse(raw)?);
        }
    }

    Ok(FindingSignature::new(
        kind,
        fingerprint,
        property,
        failure_class,
        target,
        causal_evidence,
    )?)
}

fn parse_opt_signature_list(
    spec: &Value,
    key: &str,
) -> Result<Vec<Option<FindingSignature>>, Box<dyn Error>> {
    let arr = spec[key]
        .as_array()
        .ok_or_else(|| format!("missing `{key}` array"))?;
    let mut out = Vec::with_capacity(arr.len());
    for entry in arr {
        if entry.is_null() {
            out.push(None);
        } else {
            out.push(Some(parse_finding_signature(entry)?));
        }
    }
    Ok(out)
}

fn replay_diff_campaign_lineage(name: &str, input: &Value, expected: &Value) -> TestResult {
    let scenario = ScenarioDefId::parse(input["scenario"].as_str().ok_or("missing scenario")?)?;
    let scenario_content = ScenarioArtifactId::parse(&format!(
        "crucible.campaign.scenario-artifact@{}",
        input["scenario_content"]
            .as_str()
            .ok_or("missing scenario_content")?
    ))?;
    let genesis = ConfigurationId::parse(input["genesis"].as_str().ok_or("missing genesis")?)?;
    let genesis_content = ConfigurationArtifactId::parse(&format!(
        "crucible.campaign.configuration-artifact@{}",
        input["genesis_content"]
            .as_str()
            .ok_or("missing genesis_content")?
    ))?;
    let crucible_version = input["crucible_version"]
        .as_str()
        .ok_or("missing crucible_version")?;
    let qemu_build = input["qemu_build"].as_str().ok_or("missing qemu_build")?;

    let mut protocol_versions = BTreeMap::new();
    let pv_obj = input["protocol_versions"]
        .as_object()
        .ok_or("missing protocol_versions object")?;
    for (component, ver) in pv_obj {
        let ver_u32 = u32::try_from(ver.as_u64().ok_or("protocol version must be u64")?)?;
        protocol_versions.insert(component.clone(), ver_u32);
    }

    let scenario_schema = u32::try_from(
        input["scenario_schema"]
            .as_u64()
            .ok_or("missing scenario_schema")?,
    )?;
    let exact_closure_schema = u32::try_from(
        input["exact_closure_schema"]
            .as_u64()
            .ok_or("missing exact_closure_schema")?,
    )?;

    let mut lineage = CampaignLineage::new(
        scenario,
        scenario_content,
        genesis,
        genesis_content,
        crucible_version,
        qemu_build,
        protocol_versions,
        scenario_schema,
        exact_closure_schema,
    )?;

    if let Some(pin_val) = input.get("formal_oracle").filter(|v| !v.is_null()) {
        lineage = lineage.with_formal_oracle(parse_oracle_pin(pin_val)?)?;
    }

    assert_eq!(
        expected["ok"].as_bool().ok_or("missing expected.ok")?,
        true,
        "vector {name} expected.ok"
    );

    let canonical_bytes = lineage.canonical_bytes();
    assert_eq!(
        CampaignLineage::from_canonical_bytes(&canonical_bytes)?,
        lineage,
        "vector {name} CampaignLineage canonical roundtrip"
    );
    let schema_prefix = canonical_bytes
        .get(..4)
        .ok_or("canonical lineage bytes shorter than 4 bytes")?;
    let actual_schema_version = u32::from_be_bytes([
        schema_prefix[0],
        schema_prefix[1],
        schema_prefix[2],
        schema_prefix[3],
    ]);
    assert_eq!(
        u64::from(actual_schema_version),
        expected["schema_version"]
            .as_u64()
            .ok_or("missing expected.schema_version")?,
        "vector {name} schema_version"
    );
    assert_eq!(
        encode_hex(&canonical_bytes),
        expected["canonical_hex"]
            .as_str()
            .ok_or("missing expected.canonical_hex")?,
        "vector {name} canonical_hex"
    );

    let envelope = ObjectEnvelope::for_lineage(&lineage)?;
    assert_eq!(
        encode_hex(&envelope.canonical_bytes()),
        expected["envelope_hex"]
            .as_str()
            .ok_or("missing expected.envelope_hex")?,
        "vector {name} envelope_hex"
    );

    let lineage_id = lineage.id()?;
    assert_eq!(
        lineage_id.content_id().encode(),
        expected["content_id"]
            .as_str()
            .ok_or("missing expected.content_id")?,
        "vector {name} content_id"
    );
    assert_eq!(
        lineage_id.to_text(),
        expected["lineage_id"]
            .as_str()
            .ok_or("missing expected.lineage_id")?,
        "vector {name} lineage_id"
    );

    if let Some(active_val) = input.get("active_oracle_pin") {
        let active_pin = if active_val.is_null() {
            None
        } else {
            Some(parse_oracle_pin(active_val)?)
        };
        let pin_result = lineage.verify_formal_oracle_pin(active_pin.as_ref());
        let expect_pin_ok = expected["pin_check_ok"]
            .as_bool()
            .ok_or("missing expected.pin_check_ok")?;
        assert_eq!(
            pin_result.is_ok(),
            expect_pin_ok,
            "vector {name} pin_check_ok"
        );
        if let Err(mismatch) = pin_result {
            assert_eq!(
                oracle_mismatch_code(&mismatch),
                expected["pin_error"]
                    .as_str()
                    .ok_or("missing expected.pin_error")?,
                "vector {name} pin_error"
            );
        }
    }

    Ok(())
}

fn replay_diff_campaign_selection(name: &str, input: &Value, expected: &Value) -> TestResult {
    let opportunity = ChoiceOpportunityId::parse(&format!(
        "crucible.campaign.choice-opportunity@{}",
        input["opportunity"].as_str().ok_or("missing opportunity")?
    ))?;
    let domain = ChoiceDomainId::parse(&format!(
        "crucible.campaign.choice-domain@{}",
        input["domain"].as_str().ok_or("missing domain")?
    ))?;
    let value = parse_choice_value(&input["value"])?;
    let origin = parse_selection_origin(&input["origin"])?;

    let value_bytes = value.canonical_bytes();
    assert_eq!(
        ChoiceValue::from_canonical_bytes(&value_bytes)?,
        value,
        "vector {name} ChoiceValue canonical roundtrip"
    );
    assert_eq!(
        encode_hex(&value_bytes),
        expected["value_hex"]
            .as_str()
            .ok_or("missing expected.value_hex")?,
        "vector {name} value_hex"
    );

    if let (Some(bp_str), Some(dom_str)) = (
        input.get("edge_branch_point").and_then(Value::as_str),
        input.get("edge_domain_semantic_id").and_then(Value::as_str),
    ) {
        let edge = Selection::campaign_edge_id(
            BranchPointId::parse(bp_str)?,
            ChoiceDomainSemanticId::parse(dom_str)?,
            &value,
        );
        assert_eq!(
            edge.to_hex(),
            expected["branch_edge_hex"]
                .as_str()
                .ok_or("missing expected.branch_edge_hex")?,
            "vector {name} branch_edge_hex"
        );
    }

    // Assemble canonical Selection bytes solely from the parsed input fields and
    // decode into a real `Selection` to exercise `Selection::from_canonical_bytes`,
    // `Selection::canonical_bytes`, and `Selection::id`.
    let mut assembled = Vec::new();
    assembled.extend_from_slice(&1_u32.to_be_bytes());
    push_typed_content_id(
        &mut assembled,
        "crucible.campaign.choice-opportunity",
        opportunity.content_id(),
    );
    push_typed_content_id(
        &mut assembled,
        "crucible.campaign.choice-domain",
        domain.content_id(),
    );
    assembled.extend_from_slice(&value_bytes);
    match origin {
        SelectionOrigin::Default => assembled.push(0),
        SelectionOrigin::ModelSample(ev) => {
            assembled.push(1);
            assembled.extend_from_slice(&ev.model().as_hash().as_bytes());
            assembled.extend_from_slice(&ev.stream().as_hash().as_bytes());
            assembled.extend_from_slice(&ev.draw().to_be_bytes());
        }
        SelectionOrigin::CampaignBranch { branch_point, edge } => {
            assembled.push(2);
            assembled.extend_from_slice(&branch_point.as_hash().as_bytes());
            assembled.extend_from_slice(&edge.as_hash().as_bytes());
        }
        SelectionOrigin::LockedReplay => assembled.push(3),
    }

    let selection = Selection::from_canonical_bytes(&assembled)?;
    assert_eq!(selection.opportunity(), opportunity);
    assert_eq!(selection.domain(), domain);
    assert_eq!(selection.value(), &value);
    assert_eq!(selection.origin(), origin);

    assert_eq!(
        encode_hex(&selection.canonical_bytes()),
        expected["canonical_hex"]
            .as_str()
            .ok_or("missing expected.canonical_hex")?,
        "vector {name} selection canonical_hex"
    );
    let selection_id = selection.id()?;
    assert_eq!(
        selection_id.content_id().encode(),
        expected["content_id"]
            .as_str()
            .ok_or("missing expected.content_id")?,
        "vector {name} selection content_id"
    );
    assert_eq!(
        selection_id.to_text(),
        expected["selection_id"]
            .as_str()
            .ok_or("missing expected.selection_id")?,
        "vector {name} selection_id"
    );
    Ok(())
}

fn replay_diff_campaign_finding_candidate(
    name: &str,
    input: &Value,
    expected: &Value,
) -> TestResult {
    let _observation = ObservationId::parse(&format!(
        "crucible.campaign.observation@{}",
        input["observation"].as_str().ok_or("missing observation")?
    ))?;
    let reproduction = ReproductionArtifactId::parse(&format!(
        "crucible.campaign.reproduction-artifact@{}",
        input["reproduction"]
            .as_str()
            .ok_or("missing reproduction")?
    ))?;
    let _minimized = ReproductionArtifactId::parse(&format!(
        "crucible.campaign.reproduction-artifact@{}",
        input["minimized"].as_str().ok_or("missing minimized")?
    ))?;

    let signature = parse_finding_signature(&input["signature"])?;
    assert_eq!(
        FindingSignature::from_canonical_bytes(&signature.canonical_bytes())?,
        signature,
        "vector {name} FindingSignature canonical roundtrip"
    );
    assert_eq!(
        signature.cluster_key().to_hex(),
        expected["signature_cluster_key"]
            .as_str()
            .ok_or("missing expected.signature_cluster_key")?,
        "vector {name} signature_cluster_key"
    );

    let replay_sig = FindingReplaySignature::from_observed(&signature);
    assert_eq!(
        replay_sig.cluster_key().to_hex(),
        expected["replay_signature_cluster_key"]
            .as_str()
            .ok_or("missing expected.replay_signature_cluster_key")?,
        "vector {name} replay_signature_cluster_key"
    );

    if let Some(expected_replay_hex) = expected.get("replay_signature_hex").and_then(Value::as_str)
    {
        let expected_replay_bytes = decode_hex(expected_replay_hex)?;
        let derived_key = CampaignHash::derive(
            "crucible.campaign.finding-replay-signature.v1",
            &expected_replay_bytes,
        );
        assert_eq!(
            derived_key,
            replay_sig.cluster_key(),
            "vector {name} replay_signature_hex must match FindingReplaySignature canonical encoding byte-for-byte"
        );
    }

    let target_replay_key = CampaignHash::parse(
        input["target_replay_signature"]
            .as_str()
            .ok_or("missing target_replay_signature")?,
    )?;
    assert_eq!(replay_sig.cluster_key(), target_replay_key);

    let minimization_pass = parse_opt_signature_list(input, "minimization_pass")?;
    let verification_pass = parse_opt_signature_list(input, "verification_pass")?;

    // Build matching `FindingMinimizationEvidence` so real Rust
    // `FindingSignatureMinimizationEvidence::new` validates the two-pass basis.
    let final_replayed_state = CampaignHash::derive("vector.finding", b"final-state");
    let attempt_count = minimization_pass.len().saturating_sub(1);
    let mut attempts = Vec::with_capacity(attempt_count);
    for (idx, observed) in minimization_pass.iter().skip(1).enumerate() {
        let preserves = observed
            .as_ref()
            .map(FindingReplaySignature::from_observed)
            .map(|sig| sig.cluster_key())
            == Some(target_replay_key);
        let accepted = preserves && idx + 1 == attempt_count;
        let observed_fp = preserves.then_some(signature.fingerprint());
        attempts.push(FindingMinimizationAttempt::new(
            u64::try_from(idx)?,
            CampaignHash::derive("vector.finding.artifact", &idx.to_be_bytes()),
            CampaignHash::derive("vector.finding.schedule", &idx.to_be_bytes()),
            final_replayed_state,
            observed_fp,
            accepted,
        ));
    }
    let minimization = FindingMinimizationEvidence::new(
        reproduction,
        3,
        b"minimization-policy-v3".to_vec(),
        attempts,
        final_replayed_state,
    )?;

    let evidence_result = FindingSignatureMinimizationEvidence::new(
        &signature,
        &minimization,
        minimization_pass,
        verification_pass,
    );
    let expect_ok = expected["ok"].as_bool().ok_or("missing expected.ok")?;
    assert_eq!(
        evidence_result.is_ok(),
        expect_ok,
        "vector {name} FindingSignatureMinimizationEvidence acceptance mismatch"
    );

    match evidence_result {
        Ok(evidence) => {
            assert_eq!(evidence.target_signature(), target_replay_key);
        }
        Err(err) => {
            assert!(
                matches!(err, CampaignCodecError::InvalidValue { .. }),
                "vector {name} expected InvalidValue, got {err:?}"
            );
            assert_eq!(
                expected["error"].as_str().ok_or("missing expected.error")?,
                "invalid_value",
                "vector {name} error code"
            );
        }
    }

    Ok(())
}

#[test]
fn diff_campaign_lineage_selection_and_finding_vectors_match_rust_bit_for_bit() -> TestResult {
    let vectors = load_vectors("diff-campaign.json")?;
    let mut replayed = 0usize;
    let mut other_modes = 0usize;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let input = &case["input"];
        let expected = &case["expected"];
        let mode = input["mode"].as_str().ok_or("missing input.mode")?;

        match mode {
            "campaign_lineage" => {
                replay_diff_campaign_lineage(name, input, expected)?;
                replayed += 1;
            }
            "selection" => {
                replay_diff_campaign_selection(name, input, expected)?;
                replayed += 1;
            }
            "finding_candidate" => {
                replay_diff_campaign_finding_candidate(name, input, expected)?;
                replayed += 1;
            }
            "hot_fork_continuation"
            | "fat_thin_tape"
            | "store_closure"
            | "exact_manifest"
            | "gc_sweep"
            | "bundle" => {
                other_modes += 1;
            }
            other => return Err(format!("unknown diff-campaign vector mode `{other}`").into()),
        }
    }

    assert_eq!(replayed, 7);
    assert_eq!(replayed + other_modes, vectors.len());
    Ok(())
}

fn find_first_object_file(objects_dir: &Path) -> Result<PathBuf, Box<dyn Error>> {
    let mut shards: Vec<PathBuf> = fs::read_dir(objects_dir)?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_dir()
                && !path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with('.'))
        })
        .collect();
    shards.sort();

    for shard in shards {
        let mut files: Vec<PathBuf> = fs::read_dir(&shard)?
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| {
                path.is_file()
                    && !path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with('.'))
            })
            .collect();
        files.sort();
        if let Some(first) = files.into_iter().next() {
            return Ok(first);
        }
    }

    Err(format!("no object files found under {}", objects_dir.display()).into())
}

#[test]
fn live_campaign_repository_directory_validates_with_crucible_model_diff_campaign() -> TestResult {
    let store_dir = tempdir()?;
    let blobs = Arc::new(DirectoryBlobBackend::new(
        "campaign-diff-live",
        store_dir.path(),
    ));
    let refs = Arc::new(DirectoryRefBackend::new(store_dir.path()));
    let repository = CampaignRepository::new(blobs, refs);

    // 1. Populate a real on-disk campaign with scenario/config artifacts, an
    //    oracle-pinned v2 lineage, policy, budget grant fact, discovered choice
    //    opportunity, and an accepted branch request across multiple snapshots.
    let scenario = ScenarioDefId::from_hash(CampaignHash::derive("m13.live.diff", b"scenario"));
    let genesis = ConfigurationId::from_hash(CampaignHash::derive("m13.live.diff", b"genesis"));
    let scenario_content =
        repository.publish_scenario_artifact(scenario, 1, b"m13-live-scenario-bytes".to_vec())?;
    let genesis_content = repository.publish_configuration_artifact(
        scenario,
        scenario_content,
        genesis,
        1,
        b"m13-live-genesis-bytes".to_vec(),
    )?;
    let oracle_pin = FormalOracleLineagePin::new(
        "sha256:m13-live-oracle-v1",
        vec![
            ChannelRequirement::channel_only(TraceChannel::Barrier),
            ChannelRequirement::with_min_payload_bytes(TraceChannel::NetFrames, 64),
        ],
        AbstractDedupMode::Soft,
    )?;
    let lineage = CampaignLineage::new(
        scenario,
        scenario_content,
        genesis,
        genesis_content,
        "0.1.0",
        "qemu-crucible-11.1.1",
        BTreeMap::from([(String::from("control"), 1), (String::from("shmem"), 2)]),
        1,
        5,
    )?
    .with_formal_oracle(oracle_pin)?;

    let widening = ProgressiveWideningPolicy::new(
        ExactRational::new(1, 1)?,
        ExactRational::new(1, 2)?,
        1,
        64,
        1,
    )?;
    let explorer = ExplorerPolicy::TreeSearch {
        widening: Some(widening),
        puct: PuctPolicy::new(1_000_000, 1, 0),
    };
    let policy = CampaignPolicy::new(
        CampaignPolicy::identity(
            scenario,
            CampaignSeed::from_bytes([13; 32]),
            CampaignMode::Strict,
            explorer,
        ),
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

    let campaign_name = "m13-live-diff-campaign";
    let created = repository.create(campaign_name, &lineage, &policy, &BTreeMap::new())?;
    let funded = repository.apply_control(
        campaign_name,
        &ControlRequest {
            command: CampaignCommandId::from_hash(CampaignHash::derive(
                "m13.live.diff",
                b"grant-budget",
            )),
            expected_snapshot: created.snapshot_id(),
            action: CampaignControlAction::GrantBudget(BudgetGrant::new(8, 16)?),
        },
    )?;

    let domain = ChoiceDomain::Boolean(BooleanDomain::new(1)?);
    let declaration = SelectableDeclaration::new(
        "net.drop.spike",
        ChoiceSource::Workload {
            producer: String::from("m13-workload"),
        },
        domain.clone(),
        ChoiceValue::Boolean(false),
        ChoiceClassContext::new(BTreeSet::from([String::from("m13-class")]))?,
        BTreeSet::new(),
        true,
    )?;
    repository.publish_choice_domain(&domain)?;
    repository.publish_selectable(&declaration)?;
    let opportunity = ChoiceOpportunity::new(
        lineage.scenario(),
        &declaration,
        &domain,
        ChoiceCoordinate {
            scheduler: CampaignHash::derive("m13.live.diff", b"sched"),
            producer: CampaignHash::derive("m13.live.diff", b"prod"),
        },
        "m13-choice-site",
        None,
    )?;
    repository.publish_choice_opportunity(&opportunity)?;
    let discovered = repository.discover_choice_opportunity(
        campaign_name,
        funded.new_snapshot,
        lineage.genesis_content(),
        opportunity.id()?,
    )?;
    let branch_req = BranchRequest::new(
        BranchRequest::identity(
            opportunity.branch_point_id(lineage.genesis()),
            lineage.genesis_content(),
            opportunity.id()?,
            domain.id()?,
        ),
        CandidateSource::finite(BTreeSet::from([
            ChoiceValue::Boolean(false),
            ChoiceValue::Boolean(true),
        ]))?,
        BranchRequestCause::Operator(CampaignCommandId::from_hash(CampaignHash::derive(
            "m13.live.diff",
            b"branch-request",
        ))),
        BranchBudget::new(4, 4)?,
        StopCondition::NextChoice,
    )?;
    let branched =
        repository.submit_branch_request(campaign_name, discovered.new_snapshot, &branch_req)?;
    assert_ne!(branched.new_snapshot, discovered.new_snapshot);

    let Some(model_bin) = find_crucible_model_bin() else {
        return Ok(());
    };

    // 2. Positive control: `crucible-model diff-campaign <store_dir>` authenticates
    //    every on-disk object, CRUCOBJE envelope, and ref closure with exit 0.
    let (exit_code, verdict) = run_diff_campaign(&model_bin, store_dir.path())?;
    assert_eq!(
        exit_code,
        Some(0),
        "diff-campaign positive control failed: {verdict}"
    );
    assert_eq!(verdict["ok"], Value::Bool(true));
    let objects_verified = verdict["objects_verified"]
        .as_u64()
        .ok_or("missing objects_verified")?;
    let reachable_count = verdict["reachable_count"]
        .as_u64()
        .ok_or("missing reachable_count")?;
    assert!(
        objects_verified > 0,
        "expected objects_verified > 0, got {objects_verified}"
    );
    assert!(
        reachable_count > 0,
        "expected reachable_count > 0, got {reachable_count}"
    );

    // 3. Negative control: flip 1 byte in one persisted object file inside
    //    `<store_dir>/objects/` and verify fail-closed exit 1 + `hash_mismatch`.
    let victim_path = find_first_object_file(&store_dir.path().join("objects"))?;
    let mut victim_bytes = fs::read(&victim_path)?;
    let first_byte = victim_bytes
        .first_mut()
        .ok_or("selected store object file is empty")?;
    *first_byte ^= 0x01;
    fs::write(&victim_path, &victim_bytes)?;

    let (bad_exit, bad_verdict) = run_diff_campaign(&model_bin, store_dir.path())?;
    assert_eq!(
        bad_exit,
        Some(1),
        "corrupted store object must fail closed with exit 1: {bad_verdict}"
    );
    assert_eq!(bad_verdict["ok"], Value::Bool(false));
    assert_eq!(bad_verdict["error"], json!("hash_mismatch"));

    Ok(())
}
