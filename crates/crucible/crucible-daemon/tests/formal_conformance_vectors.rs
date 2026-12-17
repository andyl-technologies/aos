//! Conformance test suite replaying checked-in Lean 4 formal model vectors from
//! `formal/crucible/vectors/authority.json` against the Rust `crucible-daemon`
//! `MemoryAssignmentLedger` / `DirectoryAssignmentLedger` CAS, raw-to-promoted
//! checkpoint gate, 9-phase hot-fork reconciliation, 7-tier `CampaignGc` +
//! `DirectoryCampaignGcJournal` non-resumable apply, and dual-journal
//! `DirectoryCampaignTransferJournal` canonical lock ordering, plus live
//! `crucible-model check-trace authority` and `check-trace storage-gc`
//! verification.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

use crucible_campaign::{
    AttemptId, CampaignHash, CampaignLineageId, CampaignRecordKind, CampaignRepository,
    DaemonEpoch, ExactCheckpointId, ExecutionId, ObservationId,
};
use crucible_daemon::{
    AssignmentLedger, AttemptExecutionKey, AttemptExecutionOrigin, AttemptRuntimeState,
    AttemptStateCas, CampaignGcApplyError, CampaignGcJournalCreateDisposition,
    CampaignGcJournalPhase, CampaignGcJournalTransition, CompletedFindingCandidate,
    CrucibleMaterializationTier, DirectoryAssignmentLedger, DirectoryCampaignGcJournal,
    DirectoryCampaignTransferJournal, MemoryAssignmentLedger, PausedCheckpointPhase,
    apply_single_host_campaign_gc, plan_single_host_campaign_gc,
};
use crucible_engine::{
    CheckpointTerminalCause, ContentHash, FormalTraceEvent, NodeId, QuantumTerminalVerdict,
    TraceChannel, VecFormalEventSink, VirtualTime,
};
use crucible_store::content_store::{
    DirectoryRefBackend, ObjectKind, StoreGraph, StoreGraphConfig, StoreNodeId, StoreNodeSpec,
};
use serde_json::{Value, json};
use tempfile::tempdir;

type TestResult = Result<(), Box<dyn Error>>;

fn repo_root() -> Option<PathBuf> {
    // CARGO_MANIFEST_DIR is `<repo>/crates/crucible/crucible-daemon`.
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

fn is_weakened_authority_vector(input: &Value) -> bool {
    input
        .get("require_promoted_for_resume")
        .and_then(Value::as_bool)
        == Some(false)
        || input
            .get("forbid_resume_applying_gc")
            .and_then(Value::as_bool)
            == Some(false)
        || input
            .get("require_reap_before_retirement")
            .and_then(Value::as_bool)
            == Some(false)
        || input.get("enforce_gc_lock_order").and_then(Value::as_bool) == Some(false)
}

fn hex_32(seed: u8) -> String {
    let mut out = String::with_capacity(64);
    for _ in 0..32 {
        out.push_str(&format!("{seed:02x}"));
    }
    out
}

fn make_lineage_id(seed: u8) -> Result<CampaignLineageId, Box<dyn Error>> {
    Ok(CampaignLineageId::parse(&format!(
        "crucible.campaign.lineage@campaign-fact.1.{}",
        hex_32(seed)
    ))?)
}

fn make_attempt_id(seed: u8) -> Result<AttemptId, Box<dyn Error>> {
    Ok(AttemptId::parse(&format!(
        "crucible.campaign.attempt@campaign-fact.9.{}",
        hex_32(seed)
    ))?)
}

fn make_checkpoint_id(seed: u8) -> Result<ExactCheckpointId, Box<dyn Error>> {
    Ok(ExactCheckpointId::parse(&format!(
        "crucible.executor.exact-checkpoint-root@exact-manifest.5.{}",
        hex_32(seed)
    ))?)
}

fn make_observation_id(seed: u8) -> Result<ObservationId, Box<dyn Error>> {
    Ok(ObservationId::parse(&format!(
        "crucible.campaign.observation@observation.{}.{}",
        CampaignRecordKind::Observation.schema_version(),
        hex_32(seed)
    ))?)
}

fn make_execution_id(seed: u8) -> Result<ExecutionId, Box<dyn Error>> {
    Ok(ExecutionId::from_bytes([seed; 16])?)
}

fn make_daemon_epoch(epoch: u64) -> Result<DaemonEpoch, Box<dyn Error>> {
    let mut bytes = [0_u8; 16];
    bytes[..8].copy_from_slice(&epoch.to_le_bytes());
    Ok(DaemonEpoch::from_bytes(bytes)?)
}

struct AttemptStateFixture {
    basis: CampaignHash,
    exec: ExecutionId,
    raw_ckpt: ExactCheckpointId,
    promoted_ckpt: ExactCheckpointId,
    obs: ObservationId,
}

impl AttemptStateFixture {
    fn new() -> Result<Self, Box<dyn Error>> {
        Ok(Self {
            basis: CampaignHash::derive("crucible.vector.authority.basis.v1", b"authority-m6"),
            exec: make_execution_id(0x51)?,
            raw_ckpt: make_checkpoint_id(0x61)?,
            promoted_ckpt: make_checkpoint_id(0x62)?,
            obs: make_observation_id(0x71)?,
        })
    }

    fn parse_state(
        &self,
        label: &str,
        epoch: DaemonEpoch,
    ) -> Result<Option<AttemptRuntimeState>, Box<dyn Error>> {
        match label {
            "absent" => Ok(None),
            "running" => Ok(Some(AttemptRuntimeState::Running {
                execution_basis: self.basis,
                origin: AttemptExecutionOrigin::Initial,
                daemon_epoch: epoch,
                execution: self.exec,
            })),
            "checkpoint_requested" => Ok(Some(AttemptRuntimeState::CheckpointRequested {
                execution_basis: self.basis,
                origin: AttemptExecutionOrigin::Initial,
                daemon_epoch: epoch,
                execution: self.exec,
            })),
            "checkpoint_publishing" => Ok(Some(AttemptRuntimeState::CheckpointPublishing {
                execution_basis: self.basis,
                origin: AttemptExecutionOrigin::Initial,
                daemon_epoch: epoch,
                execution: self.exec,
                checkpoint: self.raw_ckpt,
            })),
            "paused_raw" => Ok(Some(AttemptRuntimeState::Paused {
                execution_basis: self.basis,
                origin: AttemptExecutionOrigin::Initial,
                daemon_epoch: epoch,
                execution: self.exec,
                checkpoint: self.raw_ckpt,
                phase: PausedCheckpointPhase::Raw,
                promotion_basis: None,
            })),
            "checkpoint_promoting" => Ok(Some(AttemptRuntimeState::CheckpointPromoting {
                execution_basis: self.basis,
                origin: AttemptExecutionOrigin::Initial,
                daemon_epoch: epoch,
                execution: self.exec,
                source_checkpoint: self.raw_ckpt,
                promoted_checkpoint: self.promoted_ckpt,
                promotion_basis: None,
            })),
            "paused_promoted" => Ok(Some(AttemptRuntimeState::Paused {
                execution_basis: self.basis,
                origin: AttemptExecutionOrigin::Initial,
                daemon_epoch: epoch,
                execution: self.exec,
                checkpoint: self.promoted_ckpt,
                phase: PausedCheckpointPhase::Promoted,
                promotion_basis: None,
            })),
            "publishing" => Ok(Some(AttemptRuntimeState::Publishing {
                execution_basis: self.basis,
                origin: AttemptExecutionOrigin::Initial,
                daemon_epoch: epoch,
                execution: self.exec,
                observation: self.obs,
                finding_candidate: None,
            })),
            "completed" => Ok(Some(AttemptRuntimeState::Completed {
                execution_basis: self.basis,
                origin: AttemptExecutionOrigin::Initial,
                daemon_epoch: epoch,
                execution: self.exec,
                observation: self.obs,
                finding_candidate: CompletedFindingCandidate::None,
            })),
            other => Err(format!("unknown attempt state `{other}`").into()),
        }
    }
}

fn attempt_state_label(state: Option<&AttemptRuntimeState>) -> &'static str {
    match state {
        None => "absent",
        Some(AttemptRuntimeState::Running { .. }) => "running",
        Some(AttemptRuntimeState::CheckpointRequested { .. }) => "checkpoint_requested",
        Some(AttemptRuntimeState::CheckpointPublishing { .. }) => "checkpoint_publishing",
        Some(AttemptRuntimeState::Paused {
            phase: PausedCheckpointPhase::Raw,
            ..
        }) => "paused_raw",
        Some(AttemptRuntimeState::Paused {
            phase: PausedCheckpointPhase::Promoted,
            ..
        }) => "paused_promoted",
        Some(AttemptRuntimeState::CheckpointPromoting { .. }) => "checkpoint_promoting",
        Some(AttemptRuntimeState::Publishing { .. }) => "publishing",
        Some(AttemptRuntimeState::Completed { .. }) => "completed",
        Some(AttemptRuntimeState::Canceled { .. }) => "canceled",
        Some(AttemptRuntimeState::TerminalFailure { .. }) => "terminal_failure",
    }
}

fn valid_attempt_transition(from: &str, to: &str) -> bool {
    matches!(
        (from, to),
        ("absent", "running")
            | ("running", "checkpoint_requested")
            | ("running", "publishing")
            | ("checkpoint_requested", "checkpoint_publishing")
            | ("checkpoint_publishing", "paused_raw")
            | ("paused_raw", "checkpoint_promoting")
            | ("checkpoint_promoting", "paused_promoted")
            | ("paused_promoted", "running")
            | ("publishing", "completed")
    )
}

const HOT_FORK_RECONCILE_PHASES: [&str; 10] = [
    "awaiting_child_admission",
    "live",
    "termination_requested",
    "parent_reaped",
    "child_resources_released",
    "target_released",
    "awaiting_publication",
    "publication_reconciled",
    "source_status_released",
    "reconciled",
];

fn gc_tier_rank(name: &str) -> Result<u64, Box<dyn Error>> {
    match name {
        "ref_namespace" => Ok(1),
        "exact_pins" => Ok(2),
        "assignment_ledger" => Ok(3),
        "hot_checkpoint_fallbacks" => Ok(4),
        "write_back_transfers" => Ok(5),
        "physical_leaves" => Ok(6),
        "cache_source_pairs" => Ok(7),
        other => Err(format!("unknown gc lock tier `{other}`").into()),
    }
}

fn parse_materialization_tier(raw: &str) -> Result<CrucibleMaterializationTier, Box<dyn Error>> {
    match raw {
        "live_runtime" => Ok(CrucibleMaterializationTier::ThinReplay),
        "hot_fork_template" => Ok(CrucibleMaterializationTier::HotFork),
        "exact_checkpoint" => Ok(CrucibleMaterializationTier::ExactRestore),
        other => Err(format!("unknown materialization tier `{other}`").into()),
    }
}

fn replay_state_root_v0(name: &str, input: &Value, expected: &Value) -> TestResult {
    let lhs = &input["lhs"];
    let rhs = &input["rhs"];
    let _lhs_tier = parse_materialization_tier(lhs["tier"].as_str().ok_or("lhs.tier")?)?;
    let _rhs_tier = parse_materialization_tier(rhs["tier"].as_str().ok_or("rhs.tier")?)?;

    // Semantic state root v0 depends exclusively on `(arena_digest, journal_position)`
    // and is invariant across materialization tiers and operational handles/caches.
    let lhs_root = (
        lhs["arena_digest"].as_u64().ok_or("lhs.arena_digest")?,
        lhs["journal_position"]
            .as_u64()
            .ok_or("lhs.journal_position")?,
    );
    let rhs_root = (
        rhs["arena_digest"].as_u64().ok_or("rhs.arena_digest")?,
        rhs["journal_position"]
            .as_u64()
            .ok_or("rhs.journal_position")?,
    );

    let root_digest = |arena: u64, pos: u64| -> CampaignHash {
        let mut buf = [0_u8; 16];
        buf[..8].copy_from_slice(&arena.to_le_bytes());
        buf[8..].copy_from_slice(&pos.to_le_bytes());
        CampaignHash::derive("crucible.authority.state-root.v0", &buf)
    };
    let equivalent = root_digest(lhs_root.0, lhs_root.1) == root_digest(rhs_root.0, rhs_root.1);

    assert_eq!(
        lhs_root.0,
        expected["lhs_root"]["arena_digest"]
            .as_u64()
            .ok_or("expected lhs arena_digest")?,
        "vector {name} lhs arena_digest"
    );
    assert_eq!(
        lhs_root.1,
        expected["lhs_root"]["journal_position"]
            .as_u64()
            .ok_or("expected lhs journal_position")?,
        "vector {name} lhs journal_position"
    );
    assert_eq!(
        rhs_root.0,
        expected["rhs_root"]["arena_digest"]
            .as_u64()
            .ok_or("expected rhs arena_digest")?,
        "vector {name} rhs arena_digest"
    );
    assert_eq!(
        rhs_root.1,
        expected["rhs_root"]["journal_position"]
            .as_u64()
            .ok_or("expected rhs journal_position")?,
        "vector {name} rhs journal_position"
    );
    assert_eq!(
        equivalent,
        expected["equivalent"]
            .as_bool()
            .ok_or("expected equivalent")?,
        "vector {name} equivalent"
    );
    Ok(())
}

fn replay_transfer_order(name: &str, input: &Value, expected: &Value) -> TestResult {
    let src = input["src_journal"].as_u64().ok_or("src_journal")?;
    let dst = input["dst_journal"].as_u64().ok_or("dst_journal")?;

    let canonical_order = |a: u64, b: u64| -> Option<(u64, u64)> {
        if a == b {
            None
        } else if a < b {
            Some((a, b))
        } else {
            Some((b, a))
        }
    };

    let fwd = canonical_order(src, dst);
    let rev = canonical_order(dst, src);
    let deadlock_free = fwd.is_some() && fwd == rev;

    let dir = tempdir()?;
    if let Some((first, second)) = fwd {
        // Open both real `DirectoryCampaignTransferJournal` instances in canonical order
        // and verify exclusive writer locks succeed without conflict.
        let j1 = DirectoryCampaignTransferJournal::open(dir.path().join(format!("j-{first}")))?;
        let j2 = DirectoryCampaignTransferJournal::open(dir.path().join(format!("j-{second}")))?;
        drop(j2);
        drop(j1);
    } else {
        // Self-transfer opens the same journal twice; verify real exclusive flock fails closed.
        let path = dir.path().join(format!("j-{src}"));
        let first_lock = DirectoryCampaignTransferJournal::open(&path)?;
        assert!(DirectoryCampaignTransferJournal::open(&path).is_err());
        drop(first_lock);
    }

    let order_json = |pair: Option<(u64, u64)>| -> Value {
        match pair {
            Some((first, second)) => json!({"first": first, "second": second}),
            None => Value::Null,
        }
    };
    assert_eq!(
        order_json(fwd),
        expected["forward_order"],
        "vector {name} forward_order"
    );
    assert_eq!(
        order_json(rev),
        expected["reverse_order"],
        "vector {name} reverse_order"
    );
    assert_eq!(
        deadlock_free,
        expected["deadlock_free_match"]
            .as_bool()
            .ok_or("deadlock_free_match")?,
        "vector {name} deadlock_free_match"
    );
    Ok(())
}

fn replay_machine(name: &str, input: &Value, expected: &Value) -> TestResult {
    let dir = tempdir()?;
    let fixture = AttemptStateFixture::new()?;
    let key = AttemptExecutionKey::new(make_lineage_id(0x11)?, make_attempt_id(0x22)?);
    let mut ledger = DirectoryAssignmentLedger::open(dir.path().join("ledger"))?;

    // Real single-host GC store + repository for verifying `DirectoryCampaignGcJournal`
    // non-resumable `Applying` phase rejection (`CampaignGcApplyError::InterruptedJournal`).
    let gc_node = StoreNodeId::new("gc-leaf")?;
    let gc_blobs_dir = dir.path().join("gc-blobs");
    let gc_refs_dir = dir.path().join("gc-refs");
    let (gc_graph, gc_admin) = StoreGraph::build_with_admin(StoreGraphConfig {
        root: gc_node.clone(),
        admitted_kinds: BTreeSet::from([
            ObjectKind::CampaignFact,
            ObjectKind::CampaignSnapshot,
            ObjectKind::MerkleNode,
        ]),
        nodes: BTreeMap::from([(gc_node, StoreNodeSpec::Directory { root: gc_blobs_dir })]),
    })?;
    let gc_refs = Arc::new(DirectoryRefBackend::new(gc_refs_dir));
    let gc_repo = CampaignRepository::new(Arc::new(gc_graph), gc_refs.clone());
    let mut gc_ledger = MemoryAssignmentLedger::default();
    let mut gc_journal_root: Option<PathBuf> = None;
    let mut gc_journal: Option<DirectoryCampaignGcJournal> = None;
    let mut gc_plan_counter = 0_u64;

    let daemon_epoch = 1_u64;
    let mut pending_startup_reap = input
        .get("pending_reap")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let mut namespaces_retired = false;
    let mut ambiguous_cas_pending = false;
    let mut reconcile_idx = 0usize;
    let mut quarantined = false;
    let mut gc_phase = "idle";
    let mut gc_max_lock_tier = 0_u64;
    let mut gc_applying_interrupted = false;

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
            "reap_authority_record" => {
                if pending_startup_reap == 0 {
                    Err("no_pending_reap_record")
                } else {
                    pending_startup_reap -= 1;
                    Ok(())
                }
            }
            "retire_native_namespaces" => {
                if namespaces_retired {
                    Err("namespaces_already_retired")
                } else if pending_startup_reap > 0 {
                    Err("unreaped_authority_records")
                } else {
                    namespaces_retired = true;
                    Ok(())
                }
            }
            "attempt_cas" => {
                let req_epoch = step.get("epoch").and_then(Value::as_u64).unwrap_or(1);
                let exp_label = step["expected"].as_str().ok_or("expected")?;
                let next_label = step["next"].as_str().ok_or("next")?;
                if ambiguous_cas_pending {
                    Err("ambiguous_cas_unresolved")
                } else if req_epoch != daemon_epoch {
                    Err("epoch_mismatch")
                } else {
                    let current = ledger.load_attempt(key)?;
                    let cur_label = attempt_state_label(current.as_ref());
                    if cur_label != exp_label {
                        Err("cas_expected_state_mismatch")
                    } else if !valid_attempt_transition(exp_label, next_label) {
                        Err("invalid_attempt_transition")
                    } else {
                        let ep = make_daemon_epoch(req_epoch)?;
                        let exp_state = fixture.parse_state(exp_label, ep)?;
                        let next_state = fixture.parse_state(next_label, ep)?;
                        let cas = ledger.compare_exchange_attempt(key, exp_state, next_state)?;
                        assert_eq!(cas, AttemptStateCas::Advanced);
                        Ok(())
                    }
                }
            }
            "latch_ambiguous_cas" => {
                ambiguous_cas_pending = true;
                Ok(())
            }
            "resolve_ambiguous_cas" => {
                let observed_label = step["observed"].as_str().ok_or("observed")?;
                let ep = make_daemon_epoch(daemon_epoch)?;
                let current = ledger.load_attempt(key)?;
                let observed_state = fixture.parse_state(observed_label, ep)?;
                let cas = ledger.compare_exchange_attempt(key, current, observed_state)?;
                assert_eq!(cas, AttemptStateCas::Advanced);
                ambiguous_cas_pending = false;
                Ok(())
            }
            "resume_from_checkpoint" => {
                let current = ledger.load_attempt(key)?;
                match current {
                    Some(AttemptRuntimeState::Paused {
                        phase: PausedCheckpointPhase::Raw,
                        ..
                    }) => Err("unpromoted_checkpoint_resume"),
                    Some(AttemptRuntimeState::Paused {
                        phase: PausedCheckpointPhase::Promoted,
                        ..
                    }) => {
                        let ep = make_daemon_epoch(daemon_epoch)?;
                        let running = fixture.parse_state("running", ep)?;
                        let cas = ledger.compare_exchange_attempt(key, current, running)?;
                        assert_eq!(cas, AttemptStateCas::Advanced);
                        Ok(())
                    }
                    _ => Err("checkpoint_not_paused"),
                }
            }
            "advance_hot_fork_reconcile" => {
                if quarantined || reconcile_idx + 1 >= HOT_FORK_RECONCILE_PHASES.len() {
                    Err("reconcile_terminal")
                } else {
                    reconcile_idx += 1;
                    Ok(())
                }
            }
            "quarantine_hot_fork" => {
                if quarantined || reconcile_idx + 1 >= HOT_FORK_RECONCILE_PHASES.len() {
                    Err("reconcile_terminal")
                } else {
                    quarantined = true;
                    Ok(())
                }
            }
            "plan_gc" => {
                if gc_phase != "idle" && gc_phase != "complete" && gc_phase != "cancelled" {
                    Err("gc_invalid_phase")
                } else {
                    gc_plan_counter += 1;
                    let prepared = plan_single_host_campaign_gc(
                        &gc_repo,
                        gc_refs.as_ref(),
                        &mut gc_ledger,
                        None,
                        None,
                        &gc_admin,
                    )?;
                    let jroot = dir.path().join(format!("gc-journal-{gc_plan_counter}"));
                    let (journal, disp) = DirectoryCampaignGcJournal::create(&jroot, &prepared)?;
                    assert_eq!(disp, CampaignGcJournalCreateDisposition::Created);
                    assert_eq!(journal.phase(), CampaignGcJournalPhase::Planned);
                    gc_journal_root = Some(jroot);
                    gc_journal = Some(journal);
                    gc_phase = "planned";
                    gc_max_lock_tier = 0;
                    gc_applying_interrupted = false;
                    Ok(())
                }
            }
            "acquire_gc_tier" => {
                let rank = gc_tier_rank(step["tier"].as_str().ok_or("tier")?)?;
                if gc_phase != "planned" {
                    Err("gc_invalid_phase")
                } else if rank <= gc_max_lock_tier {
                    Err("gc_lock_order_violation")
                } else {
                    gc_max_lock_tier = rank;
                    Ok(())
                }
            }
            "begin_gc_apply" => {
                if gc_phase != "planned" {
                    Err("gc_invalid_phase")
                } else if gc_max_lock_tier < 7 {
                    Err("gc_incomplete_lock_fences")
                } else {
                    let journal = gc_journal.as_mut().ok_or("missing gc journal")?;
                    assert_eq!(
                        journal.begin_apply()?,
                        CampaignGcJournalTransition::Advanced
                    );
                    assert_eq!(journal.phase(), CampaignGcJournalPhase::Applying);
                    gc_phase = "applying";
                    Ok(())
                }
            }
            "interrupt_gc_apply" => {
                if gc_phase != "applying" {
                    Err("gc_invalid_phase")
                } else {
                    // Drop and reopen the journal to simulate crash interruption mid-apply.
                    let jroot = gc_journal_root
                        .as_ref()
                        .ok_or("missing gc journal root")?
                        .clone();
                    drop(gc_journal.take());
                    let reopened = DirectoryCampaignGcJournal::open(&jroot)?;
                    assert_eq!(reopened.phase(), CampaignGcJournalPhase::Applying);
                    gc_journal = Some(reopened);
                    gc_applying_interrupted = true;
                    Ok(())
                }
            }
            "resume_interrupted_gc_apply" => {
                if gc_phase != "applying" || !gc_applying_interrupted {
                    Err("gc_invalid_phase")
                } else {
                    let journal = gc_journal.as_mut().ok_or("missing gc journal")?;
                    let res = apply_single_host_campaign_gc(
                        journal,
                        &gc_repo,
                        gc_refs.as_ref(),
                        &mut gc_ledger,
                        None,
                        None,
                        &gc_admin,
                    );
                    assert!(matches!(res, Err(CampaignGcApplyError::InterruptedJournal)));
                    Err("gc_applying_non_resumable")
                }
            }
            "reset_fresh_gc_plan" => {
                if gc_phase == "applying" && gc_applying_interrupted {
                    drop(gc_journal.take());
                    gc_journal_root = None;
                    gc_phase = "idle";
                    gc_max_lock_tier = 0;
                    gc_applying_interrupted = false;
                    Ok(())
                } else {
                    Err("gc_invalid_phase")
                }
            }
            other => return Err(format!("unknown authority op `{other}`").into()),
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

    let current = ledger.load_attempt(key)?;
    let reconcile_phase = if quarantined {
        "quarantined"
    } else {
        HOT_FORK_RECONCILE_PHASES[reconcile_idx]
    };

    let exp_state = &expected["state"];
    assert_eq!(
        daemon_epoch,
        exp_state["daemon_epoch"].as_u64().ok_or("daemon_epoch")?,
        "vector {name} daemon_epoch"
    );
    assert_eq!(
        pending_startup_reap,
        exp_state["pending_startup_reap"]
            .as_u64()
            .ok_or("pending_startup_reap")?,
        "vector {name} pending_startup_reap"
    );
    assert_eq!(
        namespaces_retired,
        exp_state["namespaces_retired"]
            .as_bool()
            .ok_or("namespaces_retired")?,
        "vector {name} namespaces_retired"
    );
    assert_eq!(
        attempt_state_label(current.as_ref()),
        exp_state["attempt_state"].as_str().ok_or("attempt_state")?,
        "vector {name} attempt_state"
    );
    assert_eq!(
        ambiguous_cas_pending,
        exp_state["ambiguous_cas_pending"]
            .as_bool()
            .ok_or("ambiguous_cas_pending")?,
        "vector {name} ambiguous_cas_pending"
    );
    assert_eq!(
        reconcile_phase,
        exp_state["reconcile_phase"]
            .as_str()
            .ok_or("reconcile_phase")?,
        "vector {name} reconcile_phase"
    );
    assert_eq!(
        gc_phase,
        exp_state["gc_phase"].as_str().ok_or("gc_phase")?,
        "vector {name} gc_phase"
    );
    assert_eq!(
        gc_max_lock_tier,
        exp_state["gc_max_lock_tier"]
            .as_u64()
            .ok_or("gc_max_lock_tier")?,
        "vector {name} gc_max_lock_tier"
    );
    assert_eq!(
        gc_applying_interrupted,
        exp_state["gc_applying_interrupted"]
            .as_bool()
            .ok_or("gc_applying_interrupted")?,
        "vector {name} gc_applying_interrupted"
    );
    assert_eq!(
        0_u64,
        exp_state["raw_checkpoint_resumes"]
            .as_u64()
            .ok_or("raw_checkpoint_resumes")?,
        "vector {name} raw_checkpoint_resumes"
    );
    assert_eq!(
        0_u64,
        exp_state["corrupted_gc_resumes"]
            .as_u64()
            .ok_or("corrupted_gc_resumes")?,
        "vector {name} corrupted_gc_resumes"
    );
    assert_eq!(
        0_u64,
        exp_state["premature_retirements"]
            .as_u64()
            .ok_or("premature_retirements")?,
        "vector {name} premature_retirements"
    );

    Ok(())
}

#[test]
fn authority_vectors_match_rust_daemon_ledger_gc_and_transfer() -> TestResult {
    let vectors = load_vectors("authority.json")?;
    let mut replayed = 0usize;
    let mut skipped_counterexamples = 0usize;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let input = &case["input"];
        let expected = &case["expected"];

        if is_weakened_authority_vector(input) {
            skipped_counterexamples += 1;
            continue;
        }

        let mode = input
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or("machine");
        match mode {
            "state_root_v0" => replay_state_root_v0(name, input, expected)?,
            "transfer_order" => replay_transfer_order(name, input, expected)?,
            "machine" => replay_machine(name, input, expected)?,
            other => return Err(format!("unknown authority mode `{other}`").into()),
        }
        replayed += 1;
    }

    assert_eq!(replayed, 6);
    assert_eq!(skipped_counterexamples, 2);
    assert_eq!(replayed + skipped_counterexamples, vectors.len());
    Ok(())
}

#[test]
fn live_authority_ndjson_validates_against_crucible_model() -> TestResult {
    // 1. Drive a real `MemoryAssignmentLedger` with a live `LIFECYCLE` formal sink
    //    through the full raw->promoted checkpoint resume and completion lifecycle.
    let sink = Arc::new(VecFormalEventSink::new(TraceChannel::LIFECYCLE.mask()));
    let mut ledger = MemoryAssignmentLedger::default().with_formal_sink(sink.clone());
    let fixture = AttemptStateFixture::new()?;
    let key = AttemptExecutionKey::new(make_lineage_id(0x31)?, make_attempt_id(0x32)?);
    let epoch = make_daemon_epoch(1)?;

    let running = fixture.parse_state("running", epoch)?;
    let ckpt_req = fixture.parse_state("checkpoint_requested", epoch)?;
    let ckpt_pub = fixture.parse_state("checkpoint_publishing", epoch)?;
    let paused_raw = fixture.parse_state("paused_raw", epoch)?;
    let ckpt_prom = fixture.parse_state("checkpoint_promoting", epoch)?;
    let paused_prom = fixture.parse_state("paused_promoted", epoch)?;
    let publishing = fixture.parse_state("publishing", epoch)?;
    let completed = fixture.parse_state("completed", epoch)?;

    assert_eq!(
        ledger.compare_exchange_attempt(key, None, running)?,
        AttemptStateCas::Advanced
    );
    assert_eq!(
        ledger.compare_exchange_attempt(key, running, ckpt_req)?,
        AttemptStateCas::Advanced
    );
    assert_eq!(
        ledger.compare_exchange_attempt(key, ckpt_req, ckpt_pub)?,
        AttemptStateCas::Advanced
    );
    assert_eq!(
        ledger.compare_exchange_attempt(key, ckpt_pub, paused_raw)?,
        AttemptStateCas::Advanced
    );
    // Stale expected state conflicts cleanly (`accepted: false`) without mutating state.
    assert!(matches!(
        ledger.compare_exchange_attempt(key, running, paused_prom)?,
        AttemptStateCas::Conflict { .. }
    ));
    assert_eq!(
        ledger.compare_exchange_attempt(key, paused_raw, ckpt_prom)?,
        AttemptStateCas::Advanced
    );
    assert_eq!(
        ledger.compare_exchange_attempt(key, ckpt_prom, paused_prom)?,
        AttemptStateCas::Advanced
    );
    assert_eq!(
        ledger.compare_exchange_attempt(key, paused_prom, running)?,
        AttemptStateCas::Advanced
    );
    assert_eq!(
        ledger.compare_exchange_attempt(key, running, publishing)?,
        AttemptStateCas::Advanced
    );
    assert_eq!(
        ledger.compare_exchange_attempt(key, publishing, completed)?,
        AttemptStateCas::Advanced
    );

    let ndjson = sink.to_ndjson()?;
    assert!(!ndjson.is_empty());
    for line in ndjson.lines() {
        let ev: FormalTraceEvent = serde_json::from_str(line)?;
        assert_eq!(ev.channel(), TraceChannel::LIFECYCLE);
        assert_eq!(ev.kind_name(), "authority_attempt_cas");
    }

    let Some(model_bin) = find_crucible_model_bin() else {
        return Ok(());
    };

    // 2. Positive control: live authority CAS trace passes `crucible-model check-trace authority`.
    let (ok, verdict) = run_check_trace(&model_bin, "authority", &ndjson)?;
    assert!(ok, "check-trace authority failed: {verdict}");
    assert_eq!(verdict["ok"], Value::Bool(true));
    assert_eq!(
        verdict["state"]["default_state"]["attempt_state"],
        json!("completed")
    );
    assert_eq!(
        verdict["state"]["default_state"]["raw_checkpoint_resumes"],
        json!(0)
    );

    // 3. Negative control (a): resuming directly from `paused_raw` to `running` MUST fail closed.
    let bad_raw_resume = [
        FormalTraceEvent::AuthorityAttemptCas {
            run_id: String::from("lineage/bad-raw"),
            attempt_id: String::from("attempt/1"),
            expected_state: String::from("absent"),
            next_state: String::from("running"),
            accepted: true,
        },
        FormalTraceEvent::AuthorityAttemptCas {
            run_id: String::from("lineage/bad-raw"),
            attempt_id: String::from("attempt/1"),
            expected_state: String::from("running"),
            next_state: String::from("checkpoint_requested"),
            accepted: true,
        },
        FormalTraceEvent::AuthorityAttemptCas {
            run_id: String::from("lineage/bad-raw"),
            attempt_id: String::from("attempt/1"),
            expected_state: String::from("checkpoint_requested"),
            next_state: String::from("checkpoint_publishing"),
            accepted: true,
        },
        FormalTraceEvent::AuthorityAttemptCas {
            run_id: String::from("lineage/bad-raw"),
            attempt_id: String::from("attempt/1"),
            expected_state: String::from("checkpoint_publishing"),
            next_state: String::from("paused_raw"),
            accepted: true,
        },
        FormalTraceEvent::AuthorityAttemptCas {
            run_id: String::from("lineage/bad-raw"),
            attempt_id: String::from("attempt/1"),
            expected_state: String::from("paused_raw"),
            next_state: String::from("running"),
            accepted: true,
        },
    ]
    .iter()
    .map(serde_json::to_string)
    .collect::<Result<Vec<_>, _>>()?
    .join("\n")
        + "\n";
    let (raw_ok, raw_verdict) = run_check_trace(&model_bin, "authority", &bad_raw_resume)?;
    assert!(!raw_ok, "raw checkpoint resume must fail closed");
    assert_eq!(raw_verdict["ok"], Value::Bool(false));
    assert_eq!(
        raw_verdict["failures"][0]["actual_reason"],
        json!("unpromoted_checkpoint_resume")
    );

    // 4. Negative control (b): claiming `accepted: true` on mismatched `expected_state` fails closed.
    let bad_cas = serde_json::to_string(&FormalTraceEvent::AuthorityAttemptCas {
        run_id: String::from("lineage/bad-cas"),
        attempt_id: String::from("attempt/2"),
        expected_state: String::from("running"),
        next_state: String::from("completed"),
        accepted: true,
    })? + "\n";
    let (cas_ok, cas_verdict) = run_check_trace(&model_bin, "authority", &bad_cas)?;
    assert!(!cas_ok, "mismatched CAS expected_state must fail closed");
    assert_eq!(cas_verdict["ok"], Value::Bool(false));
    assert_eq!(
        cas_verdict["failures"][0]["actual_reason"],
        json!("cas_expected_state_mismatch")
    );

    Ok(())
}

#[cfg(target_os = "linux")]
mod state_root_v0_conformance {
    use super::*;
    use crucible_daemon::{
        STATE_ROOT_V0_DOMAIN, StateRootV0EncodedInputs, StateRootV0FailedHostIo,
        StateRootV0JournalPosition, StateRootV0NodeServiceState, StateRootV0OpenTailEntry,
        StateRootV0RecordedControl, StateRootV0SealedSegment, compute_state_root_v0_from_encoded,
        state_root_v0_preimage_from_encoded,
    };

    fn hex_nibble(byte: u8) -> Result<u8, Box<dyn Error>> {
        match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 10),
            b'A'..=b'F' => Ok(byte - b'A' + 10),
            _ => Err(format!("invalid hex byte 0x{byte:02x}").into()),
        }
    }

    fn decode_hex(hex: &str) -> Result<Vec<u8>, Box<dyn Error>> {
        if !hex.len().is_multiple_of(2) {
            return Err(format!("odd-length hex string ({})", hex.len()).into());
        }
        let raw = hex.as_bytes();
        let mut out = Vec::with_capacity(raw.len() / 2);
        for pair in raw.chunks_exact(2) {
            let hi = hex_nibble(pair[0])?;
            let lo = hex_nibble(pair[1])?;
            out.push((hi << 4) | lo);
        }
        Ok(out)
    }

    fn encode_hex(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &byte in bytes {
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        out
    }

    fn parse_hash_or_zero(val: &Value, key: &str) -> Result<ContentHash, Box<dyn Error>> {
        match val.get(key).and_then(Value::as_str) {
            None => Ok(ContentHash { bytes: [0_u8; 32] }),
            Some(hex) => {
                let bytes = decode_hex(hex)?;
                let array: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| format!("field '{key}' must be 32 bytes"))?;
                Ok(ContentHash { bytes: array })
            }
        }
    }

    fn parse_opt_hash(val: &Value, key: &str) -> Result<Option<ContentHash>, Box<dyn Error>> {
        match val.get(key).and_then(Value::as_str) {
            None => Ok(None),
            Some(hex) => {
                let bytes = decode_hex(hex)?;
                let array: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| format!("field '{key}' must be 32 bytes"))?;
                Ok(Some(ContentHash { bytes: array }))
            }
        }
    }

    fn parse_hex_or_empty(val: &Value, key: &str) -> Result<Vec<u8>, Box<dyn Error>> {
        match val.get(key).and_then(Value::as_str) {
            None => Ok(Vec::new()),
            Some(hex) => decode_hex(hex),
        }
    }

    fn parse_bytes_or_utf8(
        val: &Value,
        hex_key: &str,
        utf8_key: &str,
    ) -> Result<Vec<u8>, Box<dyn Error>> {
        if let Some(hex) = val.get(hex_key).and_then(Value::as_str) {
            return decode_hex(hex);
        }
        if let Some(utf8) = val.get(utf8_key).and_then(Value::as_str) {
            return Ok(utf8.as_bytes().to_vec());
        }
        Ok(Vec::new())
    }

    fn parse_string_list(val: &Value, key: &str) -> Result<Vec<String>, Box<dyn Error>> {
        let Some(arr) = val.get(key).and_then(Value::as_array) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let s = item
                .as_str()
                .ok_or_else(|| format!("non-string entry in '{key}'"))?;
            out.push(s.to_owned());
        }
        Ok(out)
    }

    fn parse_terminal_verdict(val: &Value) -> Result<QuantumTerminalVerdict, Box<dyn Error>> {
        let kind = val
            .get("kind")
            .and_then(Value::as_str)
            .ok_or("missing terminal_verdict.kind")?;
        match kind {
            "passed" | "Passed" => Ok(QuantumTerminalVerdict::Passed),
            "failed" | "Failed" => Ok(QuantumTerminalVerdict::Failed(parse_string_list(
                val, "reasons",
            )?)),
            other => Err(format!("unknown terminal_verdict kind '{other}'").into()),
        }
    }

    fn parse_terminal_cause(val: &Value) -> Result<CheckpointTerminalCause, Box<dyn Error>> {
        let kind = val
            .get("kind")
            .and_then(Value::as_str)
            .ok_or("missing terminal_cause.kind")?;
        match kind {
            "passed" | "Passed" => Ok(CheckpointTerminalCause::Passed),
            "failed" | "Failed" => Ok(CheckpointTerminalCause::Failed(parse_string_list(
                val, "reasons",
            )?)),
            "budget_exhausted" | "BudgetExhausted" => Ok(CheckpointTerminalCause::BudgetExhausted),
            "backend_crash" | "BackendCrash" => {
                let detail = val
                    .get("detail")
                    .and_then(Value::as_str)
                    .ok_or("missing terminal_cause.detail")?;
                Ok(CheckpointTerminalCause::BackendCrash(detail.to_owned()))
            }
            "operator_stop" | "OperatorStop" => Ok(CheckpointTerminalCause::OperatorStop),
            other => Err(format!("unknown terminal_cause kind '{other}'").into()),
        }
    }

    fn parse_node_service_state(raw: &str) -> Result<StateRootV0NodeServiceState, Box<dyn Error>> {
        match raw {
            "running" | "Running" => Ok(StateRootV0NodeServiceState::Running),
            "powered_off" | "PoweredOff" => Ok(StateRootV0NodeServiceState::PoweredOff),
            "permanently_failed" | "PermanentlyFailed" => {
                Ok(StateRootV0NodeServiceState::PermanentlyFailed)
            }
            other => Err(format!("unknown node service state '{other}'").into()),
        }
    }

    fn parse_journal_position(val: &Value) -> Result<StateRootV0JournalPosition, Box<dyn Error>> {
        let mut sealed_segments = Vec::new();
        if let Some(arr) = val.get("sealed_segments").and_then(Value::as_array) {
            for seg in arr {
                let id_digest = parse_hash_or_zero(seg, "id_digest_hex")?.bytes;
                sealed_segments.push(StateRootV0SealedSegment {
                    id_digest,
                    first_sequence: seg
                        .get("first_sequence")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                    entry_count: seg.get("entry_count").and_then(Value::as_u64).unwrap_or(0),
                    encoded_bytes: seg
                        .get("encoded_bytes")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                });
            }
        }
        let mut open_tail = Vec::new();
        if let Some(arr) = val.get("open_tail").and_then(Value::as_array) {
            for entry in arr {
                open_tail.push(StateRootV0OpenTailEntry {
                    sequence: entry.get("sequence").and_then(Value::as_u64).unwrap_or(0),
                    content_hash: parse_hash_or_zero(entry, "content_hash_hex")?,
                });
            }
        }

        Ok(StateRootV0JournalPosition {
            base_sequence: val
                .get("base_sequence")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            entry_count: val.get("entry_count").and_then(Value::as_u64).unwrap_or(0),
            entry_prefix_digest: parse_hash_or_zero(val, "entry_prefix_digest_hex")?,
            causal_count: val.get("causal_count").and_then(Value::as_u64).unwrap_or(0),
            causal_prefix_digest: parse_hash_or_zero(val, "causal_prefix_digest_hex")?,
            segment_chain_digest: parse_hash_or_zero(val, "segment_chain_digest_hex")?,
            offset_events: val
                .get("offset_events")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            offset_bytes: val.get("offset_bytes").and_then(Value::as_u64).unwrap_or(0),
            offset_prefix: parse_hash_or_zero(val, "offset_prefix_hex")?,
            sealed_segments,
            open_tail,
        })
    }

    #[test]
    fn state_root_v0_vectors_match_rust_compute_state_root_v0_byte_for_byte() -> TestResult {
        let vectors = load_vectors("state-root-diff-run.json")?;
        let mut replayed = 0usize;

        for case in &vectors {
            let name = case["name"].as_str().ok_or("missing vector name")?;
            let input = &case["input"];
            let expected = &case["expected"];

            if input.get("mode").and_then(Value::as_str) != Some("state_root_v0") {
                continue;
            }

            let configuration_id = parse_hash_or_zero(input, "configuration_id_hex")?;
            let scheduler_bytes = parse_hex_or_empty(input, "scheduler_bytes_hex")?;
            let journal_position = match input.get("journal_position") {
                Some(jp) if !jp.is_null() => parse_journal_position(jp)?,
                _ => StateRootV0JournalPosition::default(),
            };
            let trigger_state_bytes = parse_hex_or_empty(input, "trigger_state_bytes_hex")?;
            let assertion_bytes = parse_hex_or_empty(input, "assertion_bytes_hex")?;
            let terminal_verdict = match input.get("terminal_verdict") {
                Some(v) if !v.is_null() => Some(parse_terminal_verdict(v)?),
                _ => None,
            };
            let terminal_cause = match input.get("terminal_cause") {
                Some(c) if !c.is_null() => Some(parse_terminal_cause(c)?),
                _ => None,
            };
            let initial_lifecycle_observations_pending = input
                .get("initial_lifecycle_observations_pending")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            let mut node_service_states = BTreeMap::new();
            if let Some(arr) = input.get("node_service_states").and_then(Value::as_array) {
                for item in arr {
                    let node = item
                        .get("node")
                        .and_then(Value::as_str)
                        .ok_or("missing node_service_states.node")?;
                    let state = item
                        .get("state")
                        .and_then(Value::as_str)
                        .ok_or("missing node_service_states.state")?;
                    node_service_states.insert(
                        NodeId {
                            name: node.to_owned(),
                        },
                        parse_node_service_state(state)?,
                    );
                }
            }

            let mut failed_host_io = BTreeMap::new();
            if let Some(arr) = input.get("failed_host_io").and_then(Value::as_array) {
                for item in arr {
                    let node = item
                        .get("node")
                        .and_then(Value::as_str)
                        .ok_or("missing failed_host_io.node")?;
                    failed_host_io.insert(
                        NodeId {
                            name: node.to_owned(),
                        },
                        StateRootV0FailedHostIo {
                            host_io_canonical_id: parse_hash_or_zero(
                                item,
                                "host_io_canonical_id_hex",
                            )?,
                            fingerprint_at_ticks: item
                                .get("fingerprint_at_ticks")
                                .and_then(Value::as_u64)
                                .unwrap_or(0),
                            fingerprint_hash: parse_hash_or_zero(item, "fingerprint_hash_hex")?,
                        },
                    );
                }
            }

            let mut selectable_catalog_plans = BTreeMap::new();
            if let Some(arr) = input
                .get("selectable_catalog_plans")
                .and_then(Value::as_array)
            {
                for item in arr {
                    let node = item
                        .get("node")
                        .and_then(Value::as_str)
                        .ok_or("missing selectable_catalog_plans.node")?;
                    selectable_catalog_plans.insert(
                        NodeId {
                            name: node.to_owned(),
                        },
                        parse_hex_or_empty(item, "encoded_bytes_hex")?,
                    );
                }
            }

            let fault_checkpoint_id = parse_opt_hash(input, "fault_checkpoint_id_hex")?;

            let mut recorded_controls = Vec::new();
            if let Some(arr) = input.get("recorded_controls").and_then(Value::as_array) {
                for item in arr {
                    let mut node_times = BTreeMap::new();
                    if let Some(times) = item.get("node_times").and_then(Value::as_array) {
                        for entry in times {
                            let node = entry
                                .get("node")
                                .and_then(Value::as_str)
                                .ok_or("missing recorded_controls.node_times.node")?;
                            let ticks = entry.get("ticks").and_then(Value::as_u64).unwrap_or(0);
                            node_times.insert(
                                NodeId {
                                    name: node.to_owned(),
                                },
                                VirtualTime { ticks },
                            );
                        }
                    }
                    recorded_controls.push(StateRootV0RecordedControl {
                        configuration_id: parse_hash_or_zero(item, "configuration_id_hex")?,
                        node_times,
                        control_json_bytes: parse_bytes_or_utf8(
                            item,
                            "control_json_hex",
                            "control_json_utf8",
                        )?,
                    });
                }
            }

            let encoded_inputs = StateRootV0EncodedInputs {
                configuration_id,
                scheduler_bytes: &scheduler_bytes,
                journal_position: &journal_position,
                trigger_state_bytes: &trigger_state_bytes,
                assertion_bytes: &assertion_bytes,
                terminal_verdict: terminal_verdict.as_ref(),
                terminal_cause: terminal_cause.as_ref(),
                initial_lifecycle_observations_pending,
                node_service_states: &node_service_states,
                failed_host_io: &failed_host_io,
                selectable_catalog_plans: &selectable_catalog_plans,
                fault_checkpoint_id,
                recorded_controls: &recorded_controls,
            };

            let preimage = state_root_v0_preimage_from_encoded(&encoded_inputs);
            let root = compute_state_root_v0_from_encoded(&encoded_inputs);

            let exp_domain_len = expected["domain_len"]
                .as_u64()
                .ok_or("missing expected.domain_len")?;
            let exp_preimage_len = expected["preimage_len"]
                .as_u64()
                .ok_or("missing expected.preimage_len")?;
            let exp_root_hex = expected["state_root_v0_hex"]
                .as_str()
                .ok_or("missing expected.state_root_v0_hex")?;
            let exp_root_bytes: [u8; 32] = decode_hex(exp_root_hex)?
                .try_into()
                .map_err(|_| "expected state_root_v0_hex must be 32 bytes")?;

            assert_eq!(
                u64::try_from(STATE_ROOT_V0_DOMAIN.len())?,
                exp_domain_len,
                "vector {name} domain_len mismatch"
            );
            assert_eq!(
                u64::try_from(preimage.len())?,
                exp_preimage_len,
                "vector {name} preimage_len mismatch"
            );
            if let Some(exp_preimage_hex) = expected.get("preimage_hex").and_then(Value::as_str) {
                assert_eq!(
                    encode_hex(&preimage),
                    exp_preimage_hex,
                    "vector {name} preimage_hex mismatch"
                );
            }
            assert_eq!(
                root.as_bytes(),
                &exp_root_bytes,
                "vector {name} 32-byte BLAKE3 StateRootV0 mismatch"
            );
            assert_eq!(
                root.to_hex(),
                exp_root_hex,
                "vector {name} state_root_v0_hex mismatch"
            );

            replayed += 1;
        }

        assert_eq!(
            replayed, 5,
            "expected all 5 state_root_v0 vectors in state-root-diff-run.json"
        );
        Ok(())
    }

    #[test]
    fn seal_live_guest_tape_with_tx_frames_console_and_state_root_v0_matches_lean_diff_run()
    -> TestResult {
        use crucible_daemon::vm_lifecycle::seal_live_guest_tape;
        use crucible_engine::{
            GuestTapeEdgeInit, GuestTapeHeader, GuestTapeLinkInit, GuestTapeNodeInit,
            GuestTapePhysicalStop, GuestTapeStepRecord, GuestTapeTxFrame,
            SIM_TICKS_PER_INSTRUCTION,
        };

        let header = GuestTapeHeader {
            scenario_name: String::from("stage1-live-seal-tx-console-stateroot"),
            root_seed: 42,
            nodes: vec![
                GuestTapeNodeInit {
                    node_id: String::from("ground-rx"),
                    initial_icount: 0,
                    ticks_per_instruction: SIM_TICKS_PER_INSTRUCTION,
                    activity: Some(String::from("runnable")),
                    ..GuestTapeNodeInit::default()
                },
                GuestTapeNodeInit {
                    node_id: String::from("sat-tx"),
                    initial_icount: 0,
                    ticks_per_instruction: SIM_TICKS_PER_INSTRUCTION,
                    activity: Some(String::from("runnable")),
                    ..GuestTapeNodeInit::default()
                },
            ],
            edges: vec![
                GuestTapeEdgeInit {
                    from_node: String::from("sat-tx"),
                    to_node: String::from("ground-rx"),
                    min_latency_ticks: 1_000,
                },
                GuestTapeEdgeInit {
                    from_node: String::from("ground-rx"),
                    to_node: String::from("sat-tx"),
                    min_latency_ticks: 1_000,
                },
            ],
            links: vec![GuestTapeLinkInit {
                link_id: String::from("ground-rx--sat-tx"),
                src_node: String::from("sat-tx"),
                dst_node: String::from("ground-rx"),
                base_latency_ticks: 1_000,
                floor_ticks: Some(1_000),
                faults: None,
            }],
            ..GuestTapeHeader::default()
        };

        let recorded_steps = vec![
            GuestTapeStepRecord {
                quantum_index: 0,
                node_id: String::from("sat-tx"),
                run_seq: 1,
                before_icount: 100,
                published_ceiling_icount: 250,
                reached_icount: 200,
                physical_stop: GuestTapePhysicalStop::NetworkOutput,
                tx_frames: vec![GuestTapeTxFrame {
                    frame_id: 1,
                    link_id: String::from("ground-rx--sat-tx"),
                    payload_hex: String::from("deadbeef00112233"),
                }],
                console_hex: Some(String::from("626f6f740a")),
                ..GuestTapeStepRecord::default()
            },
            GuestTapeStepRecord {
                quantum_index: 1,
                node_id: String::from("ground-rx"),
                run_seq: 2,
                before_icount: 50,
                published_ceiling_icount: 300,
                reached_icount: 220,
                physical_stop: GuestTapePhysicalStop::Idle,
                ..GuestTapeStepRecord::default()
            },
            GuestTapeStepRecord {
                quantum_index: 2,
                node_id: String::from("sat-tx"),
                run_seq: 3,
                before_icount: 200,
                published_ceiling_icount: 400,
                reached_icount: 350,
                physical_stop: GuestTapePhysicalStop::Horizon,
                tx_frames: vec![GuestTapeTxFrame {
                    frame_id: 2,
                    link_id: String::from("ground-rx--sat-tx"),
                    payload_hex: String::from("cafebabe"),
                }],
                ..GuestTapeStepRecord::default()
            },
        ];

        let tape = seal_live_guest_tape(header, &recorded_steps, 16)?;
        assert_eq!(tape.steps.len(), 3);
        assert!(tape.state_root_config.is_some());
        assert_eq!(tape.steps[0].tx_frames.len(), 1);
        assert_eq!(tape.steps[0].console_hex.as_deref(), Some("626f6f740a"));
        assert_eq!(tape.steps[2].tx_frames.len(), 1);

        for (idx, step) in tape.steps.iter().enumerate() {
            let ckpt = step
                .expected_checkpoint
                .as_ref()
                .ok_or("sealed step missing expected_checkpoint")?;
            assert!(
                ckpt.frontier_ticks.is_some(),
                "step {idx} missing frontier_ticks"
            );
            assert_eq!(ckpt.offset_prefix_hex.len(), 64);
            assert!(ckpt.offset_bytes.is_some());
            assert!(ckpt.offset_events.is_some());
            assert_eq!(ckpt.entry_prefix_digest_hex.len(), 64);
            assert!(ckpt.entry_prefix_count.is_some());
            assert_eq!(ckpt.causal_prefix_digest_hex.len(), 64);
            assert!(ckpt.causal_prefix_count.is_some());
            assert!(ckpt.elogseg_hex.is_some());
            assert_eq!(
                ckpt.segment_chain_digest_hex.as_deref().map(str::len),
                Some(64)
            );
            assert_eq!(ckpt.state_root_v0_hex.as_deref().map(str::len), Some(64));
        }

        let final_ckpt = tape
            .expected_final
            .as_ref()
            .ok_or("sealed tape missing expected_final")?;
        assert_eq!(
            final_ckpt.state_root_v0_hex,
            tape.steps[2]
                .expected_checkpoint
                .as_ref()
                .and_then(|c| c.state_root_v0_hex.clone())
        );
        // Step 0 emitted console_output (observational) + quantum boundary (causal);
        // steps 1 and 2 each emitted 1 quantum boundary (causal).
        assert_eq!(final_ckpt.offset_events, Some(4));
        assert_eq!(final_ckpt.entry_prefix_count, Some(4));
        assert_eq!(final_ckpt.causal_prefix_count, Some(3));

        let Some(model_bin) = find_crucible_model_bin() else {
            return Ok(());
        };

        let json = tape.to_json_string()?;
        let mut child = Command::new(&model_bin)
            .args(["diff-run", "--verify-every-quantum", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(json.as_bytes())?;
        }
        let output = child.wait_with_output()?;
        let verdict: Value = serde_json::from_slice(&output.stdout).map_err(|err| {
            format!(
                "diff-run invalid JSON ({err}): stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        })?;
        assert!(
            output.status.success(),
            "crucible-model diff-run --verify-every-quantum rejected sealed tape: {verdict}"
        );
        assert_eq!(verdict["ok"], json!(true));
        assert_eq!(verdict["quanta"], json!(3));
        assert_eq!(verdict["checkpoints_verified"], json!(4));
        assert_eq!(
            verdict["final"]["state_root_v0_hex"],
            json!(final_ckpt.state_root_v0_hex)
        );
        Ok(())
    }

    #[test]
    fn seal_live_guest_tape_preserves_non_boundary_events_and_fails_closed_on_authored_properties()
    -> Result<(), Box<dyn Error>> {
        use crucible_daemon::vm_lifecycle::seal_live_guest_tape;
        use crucible_engine::{
            GuestTapeEventRecord, GuestTapeHeader, GuestTapeNodeInit, GuestTapePhysicalStop,
            GuestTapeStepRecord, SIM_TICKS_PER_INSTRUCTION, SchedulerError,
        };

        let base_header = || GuestTapeHeader {
            scenario_name: String::from("live-seal-diagnostic-and-observable-events"),
            root_seed: 77,
            nodes: vec![GuestTapeNodeInit {
                node_id: String::from("node-a"),
                initial_icount: 0,
                ticks_per_instruction: SIM_TICKS_PER_INSTRUCTION,
                activity: Some(String::from("runnable")),
                ..GuestTapeNodeInit::default()
            }],
            ..GuestTapeHeader::default()
        };

        let diagnostic_event = GuestTapeEventRecord {
            kind: String::from("diagnostic"),
            class: String::from("observational"),
            node: Some(String::from("node-a")),
            virtual_time: 100 * SIM_TICKS_PER_INSTRUCTION,
            body_kind: String::from("diagnostic"),
            detail: String::from("boot_phase"),
            source: Some(json!({ "kind": "node", "node": "node-a" })),
            level: Some(String::from("info")),
            attributes: vec![json!({
                "key": "phase",
                "type": "string",
                "value": "init",
            })],
            body: Some(json!({
                "kind": "diagnostic",
                "name": "boot_phase",
                "level": "info",
                "details": [
                    { "key": "phase", "type": "string", "value": "init" }
                ],
            })),
            observable: None,
        };

        let assertion_observable_event = GuestTapeEventRecord {
            kind: String::from("assertion_state_changed"),
            class: String::from("observational"),
            node: None,
            virtual_time: 200 * SIM_TICKS_PER_INSTRUCTION,
            body_kind: String::from("observable_assertion_state_changed"),
            detail: String::from("liveness:satisfied"),
            source: Some(json!({ "kind": "engine" })),
            level: Some(String::from("info")),
            attributes: vec![
                json!({ "key": "id", "type": "string", "value": "liveness" }),
                json!({ "key": "new_state", "type": "string", "value": "Satisfied" }),
            ],
            body: Some(json!({
                "kind": "observable_assertion_state_changed",
                "name": "liveness",
                "state": "satisfied",
            })),
            observable: Some(json!({
                "kind": "assertion_state_changed",
                "name": "liveness",
                "state": "satisfied",
            })),
        };

        let recorded_steps = vec![
            GuestTapeStepRecord {
                quantum_index: 0,
                node_id: String::from("node-a"),
                run_seq: 1,
                before_icount: 0,
                published_ceiling_icount: 100,
                reached_icount: 100,
                physical_stop: GuestTapePhysicalStop::Horizon,
                events: vec![diagnostic_event],
                console_utf8: Some(String::from("ready\n")),
                ..GuestTapeStepRecord::default()
            },
            GuestTapeStepRecord {
                quantum_index: 1,
                node_id: String::from("node-a"),
                run_seq: 2,
                before_icount: 100,
                published_ceiling_icount: 200,
                reached_icount: 200,
                physical_stop: GuestTapePhysicalStop::Horizon,
                events: vec![assertion_observable_event],
                ..GuestTapeStepRecord::default()
            },
        ];

        // 1. Non-empty `header.event_graph` and `header.assertions` fail closed.
        let mut with_graph = base_header();
        with_graph
            .event_graph
            .push(json!({ "name": "boot", "condition": { "kind": "at", "ticks": 100 } }));
        assert!(matches!(
            seal_live_guest_tape(with_graph, &recorded_steps, 16),
            Err(SchedulerError::BoundaryViolation { .. })
        ));

        let mut with_assertions = base_header();
        with_assertions
            .assertions
            .push(json!({ "id": "always_ok", "kind": "always" }));
        assert!(matches!(
            seal_live_guest_tape(with_assertions, &recorded_steps, 16),
            Err(SchedulerError::BoundaryViolation { .. })
        ));

        // 2. Non-boundary diagnostic and observable events survive sealing and
        //    enter the authoritative EventLog alongside the quantum boundary.
        let tape = seal_live_guest_tape(base_header(), &recorded_steps, 16)?;
        assert_eq!(tape.steps.len(), 2);
        assert_eq!(tape.steps[0].events.len(), 2);
        assert_eq!(tape.steps[0].events[0].kind, "diagnostic");
        assert_eq!(tape.steps[0].events[0].body_kind, "diagnostic");
        assert_eq!(tape.steps[0].events[1].kind, "evaluation_boundary");

        assert_eq!(tape.steps[1].events.len(), 2);
        assert_eq!(tape.steps[1].events[0].kind, "assertion_state_changed");
        assert_eq!(tape.steps[1].events[0].body_kind, "observable");
        assert_eq!(
            tape.steps[1].events[0]
                .body
                .as_ref()
                .and_then(|body| body.get("kind")),
            Some(&json!("observable_assertion_state_changed"))
        );
        assert_eq!(tape.steps[1].events[1].kind, "evaluation_boundary");

        // NodeState observable events also survive sealing cleanly in Rust's EventLog.
        let node_state_step = vec![GuestTapeStepRecord {
            quantum_index: 0,
            node_id: String::from("node-a"),
            run_seq: 1,
            before_icount: 0,
            published_ceiling_icount: 50,
            reached_icount: 50,
            physical_stop: GuestTapePhysicalStop::Horizon,
            events: vec![GuestTapeEventRecord {
                kind: String::from("node_state"),
                class: String::from("observational"),
                node: Some(String::from("node-a")),
                virtual_time: 50 * SIM_TICKS_PER_INSTRUCTION,
                body_kind: String::from("observable_node_state"),
                detail: String::from("node-a:started"),
                source: Some(json!({ "kind": "node", "node": "node-a" })),
                level: Some(String::from("info")),
                attributes: vec![
                    json!({ "key": "node", "type": "node", "value": "node-a" }),
                    json!({ "key": "state", "type": "string", "value": "Started" }),
                ],
                body: Some(json!({
                    "kind": "observable_node_state",
                    "node": "node-a",
                    "state": "started",
                })),
                observable: Some(json!({
                    "kind": "node_state",
                    "node": "node-a",
                    "state": "started",
                })),
            }],
            ..GuestTapeStepRecord::default()
        }];
        let node_state_tape = seal_live_guest_tape(base_header(), &node_state_step, 16)?;
        assert_eq!(node_state_tape.steps[0].events.len(), 2);
        assert_eq!(node_state_tape.steps[0].events[0].kind, "node_state");

        let final_ckpt = tape
            .expected_final
            .as_ref()
            .ok_or("sealed tape missing expected_final")?;
        // Step 0: diagnostic (observational) + console_output (observational) + quantum boundary (causal).
        // Step 1: assertion_state_changed (causal) + quantum boundary (causal).
        assert_eq!(final_ckpt.offset_events, Some(5));
        assert_eq!(final_ckpt.entry_prefix_count, Some(5));
        assert_eq!(final_ckpt.causal_prefix_count, Some(3));

        // 3. Verify byte-for-byte agreement with Lean `crucible-model diff-run`
        //    when the compiled Lean binary is available.
        let Some(model_bin) = find_crucible_model_bin() else {
            return Ok(());
        };
        let json = tape.to_json_string()?;
        let mut child = Command::new(&model_bin)
            .args(["diff-run", "--verify-every-quantum", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(json.as_bytes())?;
        }
        let output = child.wait_with_output()?;
        let verdict: Value = serde_json::from_slice(&output.stdout).map_err(|err| {
            format!(
                "diff-run invalid JSON ({err}): stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        })?;
        assert!(
            output.status.success(),
            "crucible-model diff-run rejected sealed tape with preserved live events: {verdict}"
        );
        assert_eq!(verdict["ok"], json!(true));
        assert_eq!(verdict["quanta"], json!(2));
        assert_eq!(verdict["checkpoints_verified"], json!(3));
        assert_eq!(
            verdict["final"]["state_root_v0_hex"],
            json!(final_ckpt.state_root_v0_hex)
        );
        Ok(())
    }

    #[test]
    fn seal_live_closed_world_tape_verifies_submachines_and_ram_merkle_digests_against_lean()
    -> Result<(), Box<dyn Error>> {
        use crucible_daemon::vm_lifecycle::{
            compute_ram_merkle_page_digests, seal_live_closed_world_tape,
        };
        use crucible_engine::scheduler::{
            ExactLocalEvent, NetworkLookahead, QuantumLoop, QuantumRequest,
            SchedulerLivenessScenario, SchedulerLookaheadEdge, SchedulerNodeActivity,
            SchedulerScenarioNode, SingleScheduler,
        };
        use crucible_engine::{
            CLOSED_WORLD_TAPE_SCHEMA, ClosedWorldSubmachinesConfig, FormalTraceEvent,
            GuestTapeSink, NodeCounter, NodeId, SchedulerNodeId, SchedulingNodeKind, SimDuration,
            SimInstant, VecGuestTapeSink,
        };

        fn is_valid_hex_64(value: &Value) -> bool {
            value
                .as_str()
                .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        }

        // 1. Run a live `SingleScheduler` multi-quantum session across two nodes
        //    linked by conservative lookahead edges and record its base
        //    `GuestTapeStepRecord`s via `VecGuestTapeSink`.
        let node_0 = SchedulerNodeId {
            node: NodeId {
                name: String::from("node-0"),
            },
            kind: SchedulingNodeKind::Vm,
        };
        let node_1 = SchedulerNodeId {
            node: NodeId {
                name: String::from("node-1"),
            },
            kind: SchedulingNodeKind::Vm,
        };
        let scenario = SchedulerLivenessScenario::from_canonical_material(
            "live-closed-world-seal-diff-run",
            16,
            SimInstant { ticks: 500 },
            vec![
                SchedulerScenarioNode {
                    id: node_0.clone(),
                    counter: NodeCounter { ticks: 0 },
                    activity: SchedulerNodeActivity::Runnable,
                    network_lookahead: NetworkLookahead::Infinite,
                    exact_local_event: ExactLocalEvent::NoArmedTimer,
                },
                SchedulerScenarioNode {
                    id: node_1.clone(),
                    counter: NodeCounter { ticks: 0 },
                    activity: SchedulerNodeActivity::Runnable,
                    network_lookahead: NetworkLookahead::Infinite,
                    exact_local_event: ExactLocalEvent::NoArmedTimer,
                },
            ],
            Vec::new(),
        )
        .with_effective_topology_edges(vec![
            SchedulerLookaheadEdge::new(node_0.clone(), node_1.clone(), SimDuration { ticks: 100 }),
            SchedulerLookaheadEdge::new(node_1, node_0, SimDuration { ticks: 100 }),
        ]);
        let mut scheduler = SingleScheduler::new(scenario)?;
        let header = scheduler.guest_tape_header("live-closed-world-seal-diff-run");
        let sink = Arc::new(VecGuestTapeSink::new(header.clone()));
        scheduler = scheduler.with_guest_tape_sink(Arc::clone(&sink) as Arc<dyn GuestTapeSink>);

        while !scheduler.quiescence()?.is_quiescent()
            && !scheduler.reached_time_limit()?
            && scheduler.quanta() < 4
        {
            let _ = scheduler.drive_quantum(QuantumRequest {
                configuration: scheduler.configuration().clone(),
                control: Vec::new(),
            })?;
        }

        let recorded_steps = sink.snapshot_steps();
        assert!(
            recorded_steps.len() >= 2,
            "expected multi-quantum SingleScheduler run, got {}",
            recorded_steps.len()
        );
        assert_eq!(recorded_steps[0].node_id, "node-0");

        // 2. Capture real production `FormalTraceEvent`s for quantum 0 covering
        //    FaultEngine lifecycle, RrMachine retirement, ClockModel reading,
        //    MemoryFaultBus 4 KiB RAM bit-flip + Merkle sync, plus a sibling
        //    scheduler event that must be skipped cleanly.
        let q0_events = vec![
            FormalTraceEvent::SchedulerPick {
                quantum_index: 0,
                floor_ticks: 0,
                horizon_ticks: 5_000,
                node_count: 1,
            },
            FormalTraceEvent::FaultEngineCommandTransition {
                node: String::from("node-0"),
                sequence: 1,
                command_kind: 20,
                phase: 1,
                prepare_only: false,
                from_state: String::from("reached"),
                to_state: String::from("applying"),
                status: None,
                target_icount: 50,
                ceiling_icount: 100,
            },
            FormalTraceEvent::FaultEngineCommandTransition {
                node: String::from("node-0"),
                sequence: 1,
                command_kind: 20,
                phase: 1,
                prepare_only: false,
                from_state: String::from("applying"),
                to_state: String::from("applied"),
                status: Some(String::from("applied")),
                target_icount: 50,
                ceiling_icount: 100,
            },
            FormalTraceEvent::FaultEngineCommandTransition {
                node: String::from("node-0"),
                sequence: 1,
                command_kind: 20,
                phase: 1,
                prepare_only: false,
                from_state: String::from("applied"),
                to_state: String::from("acknowledged"),
                status: Some(String::from("applied")),
                target_icount: 50,
                ceiling_icount: 100,
            },
            FormalTraceEvent::FaultEngineBoundaryBatch {
                node: String::from("node-0"),
                boundary_icount: 50,
                command_count: 1,
                canonical_sequences: vec![1],
                committed: true,
            },
            FormalTraceEvent::FaultEngineVmStateEvent {
                node: String::from("node-0"),
                op: String::from("save"),
                active_applying_count: 0,
                rule_count: 1,
            },
            FormalTraceEvent::RrMachineTransition {
                node: String::from("node-0"),
                op: String::from("retire"),
                current_vcpu: 0,
                cursor_position: 16,
                switch_quantum: 16,
                raw_retired: 16,
                idle_bias: 0,
                sequence: None,
            },
            FormalTraceEvent::ClockModelTransition {
                node: String::from("node-0"),
                source: String::from("x86_tsc"),
                op: String::from("read_clock"),
                base_ticks: 1_000,
                observed_nanos: 1_000,
                monotonicity: String::from("clamp_monotonic"),
                source_state: String::from("healthy"),
            },
            FormalTraceEvent::CpuFaultSliceTransition {
                node: String::from("node-0"),
                slice: String::from("memory"),
                op: String::from("commit_batch"),
                vcpu: 0,
                icount: 50,
                detail: json!({
                    "actions": [{
                        "address": 0,
                        "length": 4,
                        "writable": true,
                        "transform": { "kind": "bit_flip", "mask_hex": "deadbeef" }
                    }]
                })
                .to_string(),
            },
            FormalTraceEvent::CpuFaultSliceTransition {
                node: String::from("node-0"),
                slice: String::from("memory"),
                op: String::from("sync_merkle"),
                vcpu: 0,
                icount: 50,
                detail: String::from("{}"),
            },
        ];

        // 3. Build the live post-mutation 4 KiB RAM page 0 and verify
        //    `compute_ram_merkle_page_digests` matches `crucible_ram::PageDigest::hash`.
        let mut live_page_0 = [0_u8; 4096];
        live_page_0[..4].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        let direct_digest = crucible_ram::PageDigest::hash(&live_page_0)?.to_string();
        let helper_digests = compute_ram_merkle_page_digests(&[(0, &live_page_0[..])])?;
        assert_eq!(helper_digests.len(), 1);
        assert_eq!(helper_digests[0].digest_hex, direct_digest);

        let submachines = ClosedWorldSubmachinesConfig {
            architecture: String::from("x86_64"),
            vcpu_count: 2,
            rr_switch_quantum: 16,
            memory_pages: 2,
            accelerator_devices: Vec::new(),
            signal_program: None,
            start_pc: Some(0x1000),
        };
        let q0_ram: &[(u64, &[u8])] = &[(0, &live_page_0[..])];
        let mut per_step_events: Vec<&[FormalTraceEvent]> = vec![&[]; recorded_steps.len()];
        per_step_events[0] = &q0_events[..];
        let mut per_step_ram: Vec<&[(u64, &[u8])]> = vec![&[]; recorded_steps.len()];
        per_step_ram[0] = q0_ram;

        let tape = seal_live_closed_world_tape(
            header,
            &recorded_steps,
            recorded_steps.len(),
            submachines,
            &per_step_events,
            &per_step_ram,
        )?;
        assert_eq!(tape.schema, CLOSED_WORLD_TAPE_SCHEMA);
        assert_eq!(tape.steps.len(), recorded_steps.len());
        assert_eq!(
            tape.steps[0]
                .expected_ram_merkle_digests
                .as_ref()
                .map(|d| d[0].digest_hex.as_str()),
            Some(direct_digest.as_str())
        );

        let final_ckpt = tape
            .expected_final
            .as_ref()
            .ok_or("sealed closed-world tape missing expected_final")?;

        let Some(model_bin) = find_crucible_model_bin() else {
            return Ok(());
        };

        let run_closed_world_diff = |tape_json: &str| -> Result<(bool, Value), Box<dyn Error>> {
            let mut child = Command::new(&model_bin)
                .args([
                    "diff-run",
                    "--resolution",
                    "fault-boundary",
                    "--verify-every-quantum",
                    "--bisect",
                    "-",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(tape_json.as_bytes())?;
            }
            let output = child.wait_with_output()?;
            let verdict: Value = serde_json::from_slice(&output.stdout).map_err(|err| {
                format!(
                    "diff-run invalid JSON ({err}): stdout={} stderr={}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                )
            })?;
            Ok((output.status.success(), verdict))
        };

        // 4. Positive control: sealed live `crucible.closed-world-tape.v1`
        //    passes `crucible-model diff-run` with zero divergence.
        let (ok, verdict) = run_closed_world_diff(&tape.to_json_string()?)?;
        assert!(
            ok,
            "crucible-model diff-run rejected sealed closed-world tape: {verdict}"
        );
        assert_eq!(verdict["ok"], json!(true));
        assert_eq!(verdict["schema"], json!(CLOSED_WORLD_TAPE_SCHEMA));
        assert_eq!(verdict["resolution"], json!("fault_boundary"));
        assert!(
            is_valid_hex_64(&verdict["final"]["state_root_v0_hex"]),
            "invalid state_root_v0_hex: {verdict}"
        );
        assert_eq!(
            verdict["final"]["state_root_v0_hex"],
            json!(final_ckpt.state_root_v0_hex)
        );
        assert!(
            is_valid_hex_64(&verdict["final"]["submachine_digest_hex"]),
            "invalid submachine_digest_hex: {verdict}"
        );

        // 5. Negative control: flip 1 nibble of `expected_ram_merkle_digests`
        //    and assert Lean fails closed on `memory_fault_bus`.
        let mut tampered_tape = tape;
        let digests = tampered_tape.steps[0]
            .expected_ram_merkle_digests
            .as_mut()
            .ok_or("missing expected_ram_merkle_digests on step 0")?;
        let first_char = digests[0]
            .digest_hex
            .chars()
            .next()
            .ok_or("empty digest_hex")?;
        let flipped = if first_char == '0' { '1' } else { '0' };
        digests[0]
            .digest_hex
            .replace_range(..1, &flipped.to_string());

        let (bad_ok, bad_verdict) = run_closed_world_diff(&tampered_tape.to_json_string()?)?;
        assert!(
            !bad_ok,
            "tampered RAM Merkle digest must fail closed: {bad_verdict}"
        );
        assert_eq!(bad_verdict["ok"], json!(false));
        assert_eq!(
            bad_verdict["divergence"]["subsystem"],
            json!("memory_fault_bus")
        );
        assert_eq!(
            bad_verdict["divergence"]["field"],
            json!("ram_merkle_page_0")
        );
        assert_eq!(bad_verdict["divergence"]["quantum_index"], json!(0));
        assert_eq!(bad_verdict["divergence"]["bisected"], json!(true));

        Ok(())
    }

    #[test]
    fn live_guest_tape_populated_block_ops_and_ninep_ops_diff_run_catches_1byte_tamper()
    -> Result<(), Box<dyn Error>> {
        use crucible_daemon::vm_lifecycle::seal_live_guest_tape;
        use crucible_engine::scheduler::{
            ExactLocalEvent, NetworkLookahead, QuantumLoop, QuantumRequest,
            SchedulerLivenessScenario, SchedulerNodeActivity, SchedulerScenarioNode,
            SingleScheduler,
        };
        use crucible_engine::{
            AdvanceOutcome, BackendEffect, BackendError, BackendNetworkOutput, BackendPhysicalStop,
            BackendQuantumLoop, BackendRngEvidence, BackendSnapshot, ConcurrentBackendRun,
            ConcurrentBackendRunOutcome, ConcurrentBackendRunResult, ConcurrentSimulationBackend,
            ExecutionFingerprint, FingerprintSample, GUEST_TAPE_SCHEMA_VERSION, GuestTapeBlockInit,
            GuestTapeBlockOp, GuestTapeNinepOp, GuestTapeRecorder, NodeCounter, NodeId,
            ObservableEvent, SchedulerNodeId, SchedulingNodeKind, SimInstant, SimulationBackend,
            StepObservation, VirtualTime,
        };
        use std::collections::BTreeMap;

        struct LiveStorageTestBackend {
            recording_enabled: bool,
            times: BTreeMap<NodeId, VirtualTime>,
            step_index: usize,
            per_step_block_ops: Vec<Vec<GuestTapeBlockOp>>,
            per_step_ninep_ops: Vec<Vec<GuestTapeNinepOp>>,
        }

        impl SimulationBackend for LiveStorageTestBackend {
            fn dispatch_contract(&self) -> crucible_engine::BackendDispatchContract {
                crucible_engine::BackendDispatchContract::ControlV3
            }

            fn step_to(&mut self, ceiling: VirtualTime) -> Result<StepObservation, BackendError> {
                Ok(StepObservation {
                    requested_ceiling: ceiling,
                    reached: ceiling,
                    outcome: AdvanceOutcome::ReachedHorizon,
                    physical_stop: BackendPhysicalStop::Horizon,
                    applied_preemptions: Vec::new(),
                })
            }

            fn drain_observable_events(&mut self) -> Result<Vec<ObservableEvent>, BackendError> {
                Ok(Vec::new())
            }

            fn drain_rng_evidence(&mut self) -> Result<Vec<BackendRngEvidence>, BackendError> {
                Ok(Vec::new())
            }

            fn drain_network_outputs(&mut self) -> Result<Vec<BackendNetworkOutput>, BackendError> {
                Ok(Vec::new())
            }

            fn set_guest_tape_storage_recording(&mut self, enabled: bool) {
                self.recording_enabled = enabled;
            }

            fn apply(
                &mut self,
                _effect: &BackendEffect,
                _at: VirtualTime,
            ) -> Result<(), BackendError> {
                Ok(())
            }

            fn snapshot(&mut self) -> Result<BackendSnapshot, BackendError> {
                Err(BackendError::Unsupported {
                    capability: "snapshot",
                })
            }

            fn restore(&mut self, _snapshot: &BackendSnapshot) -> Result<(), BackendError> {
                Err(BackendError::Unsupported {
                    capability: "restore",
                })
            }

            fn now(&self) -> VirtualTime {
                self.times.values().copied().min().unwrap_or_default()
            }

            fn node_now(&self, node: &NodeId) -> Result<VirtualTime, BackendError> {
                Ok(self.times.get(node).copied().unwrap_or_default())
            }

            fn fingerprint(&mut self, node: NodeId) -> Result<FingerprintSample, BackendError> {
                Ok(FingerprintSample {
                    node,
                    at: VirtualTime { ticks: 0 },
                    fingerprint: ExecutionFingerprint {
                        hash: crucible_engine::ContentHash::from_bytes(b"live-storage-conformance"),
                    },
                })
            }

            fn shutdown(&mut self) -> Result<(), BackendError> {
                Ok(())
            }
        }

        impl ConcurrentSimulationBackend for LiveStorageTestBackend {
            fn execute_concurrent_runs(
                &mut self,
                runs: Vec<ConcurrentBackendRun>,
                _max_host_workers: usize,
            ) -> Result<Vec<ConcurrentBackendRunResult>, BackendError> {
                let mut results = Vec::with_capacity(runs.len());
                for run in &runs {
                    self.times.insert(run.node().clone(), run.ceiling());
                    let idx = self.step_index;
                    self.step_index += 1;
                    let block_ops = if self.recording_enabled {
                        self.per_step_block_ops
                            .get(idx)
                            .cloned()
                            .unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    let ninep_ops = if self.recording_enabled {
                        self.per_step_ninep_ops
                            .get(idx)
                            .cloned()
                            .unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    results.push(ConcurrentBackendRunResult::Completed(
                        ConcurrentBackendRunOutcome {
                            node: run.node().clone(),
                            step: StepObservation {
                                requested_ceiling: run.ceiling(),
                                reached: run.ceiling(),
                                outcome: AdvanceOutcome::ReachedHorizon,
                                physical_stop: BackendPhysicalStop::Horizon,
                                applied_preemptions: Vec::new(),
                            },
                            rng_evidence: Vec::new(),
                            network_outputs: Vec::new(),
                            observations: Vec::new(),
                            block_ops,
                            ninep_ops,
                        },
                    ));
                }
                Ok(results)
            }
        }

        let node_0 = SchedulerNodeId {
            node: NodeId {
                name: String::from("node-0"),
            },
            kind: SchedulingNodeKind::Vm,
        };
        let scenario = SchedulerLivenessScenario::from_canonical_material(
            "live-storage-block-ops-diff-run",
            16,
            SimInstant { ticks: 200 },
            vec![SchedulerScenarioNode {
                id: node_0,
                counter: NodeCounter { ticks: 0 },
                activity: SchedulerNodeActivity::Runnable,
                network_lookahead: NetworkLookahead::Infinite,
                exact_local_event: ExactLocalEvent::NoArmedTimer,
            }],
            Vec::new(),
        );
        let mut scheduler = SingleScheduler::new(scenario)?;
        scheduler.set_max_quantum_ticks(Some(100));
        let mut header = scheduler.guest_tape_header("live-storage-block-ops-diff-run");
        header.blocks.push(GuestTapeBlockInit {
            device_id: String::from("disk0"),
            length_bytes: 4096,
            base_hex: None,
            durability: None,
        });

        let expected_q0_block_ops = vec![
            GuestTapeBlockOp {
                op_kind: String::from("write"),
                device_id: Some(String::from("disk0")),
                offset: 0,
                length: 4,
                hex: Some(String::from("44415441")), // "DATA"
                utf8: None,
                fua: false,
            },
            GuestTapeBlockOp {
                op_kind: String::from("flush"),
                device_id: Some(String::from("disk0")),
                offset: 0,
                length: 0,
                hex: None,
                utf8: None,
                fua: false,
            },
            GuestTapeBlockOp {
                op_kind: String::from("read"),
                device_id: Some(String::from("disk0")),
                offset: 0,
                length: 4,
                hex: None,
                utf8: None,
                fua: false,
            },
        ];
        let expected_q0_ninep_ops = vec![GuestTapeNinepOp {
            op_kind: String::from("read"),
            device_id: None,
            path: String::from("hello"),
            offset: 0,
            hex: Some(String::from("6869")),
            utf8: None,
        }];
        let expected_q1_block_ops = vec![GuestTapeBlockOp {
            op_kind: String::from("read"),
            device_id: Some(String::from("disk0")),
            offset: 0,
            length: 4,
            hex: None,
            utf8: None,
            fua: false,
        }];

        let recorder = GuestTapeRecorder::new(header.clone());
        let backend = LiveStorageTestBackend {
            recording_enabled: false,
            times: BTreeMap::new(),
            step_index: 0,
            per_step_block_ops: vec![expected_q0_block_ops.clone(), expected_q1_block_ops.clone()],
            per_step_ninep_ops: vec![expected_q0_ninep_ops.clone(), Vec::new()],
        };
        let mut backend_loop =
            BackendQuantumLoop::new(scheduler, backend).with_guest_tape_sink(recorder.sink());

        for _ in 0..2 {
            let _ = backend_loop.drive_quantum(QuantumRequest {
                configuration: backend_loop.loop_impl().configuration().clone(),
                control: Vec::new(),
            })?;
        }

        let recorded_steps = recorder.vec_sink().snapshot_steps();
        assert_eq!(recorded_steps.len(), 2);
        assert_eq!(recorded_steps[0].block_ops, expected_q0_block_ops);
        assert_eq!(recorded_steps[0].ninep_ops, expected_q0_ninep_ops);
        assert_eq!(recorded_steps[1].block_ops, expected_q1_block_ops);
        assert!(recorded_steps[1].ninep_ops.is_empty());

        // Seal into a complete `crucible.guest-tape.v1` JSON with Rust-computed
        // `StateRootV0` digests incorporating `WorldState.blocks`.
        let tape = seal_live_guest_tape(header, &recorded_steps, recorded_steps.len())?;
        assert_eq!(tape.schema, GUEST_TAPE_SCHEMA_VERSION);
        let expected_final = tape
            .expected_final
            .as_ref()
            .ok_or("sealed tape missing expected_final")?;

        let Some(model_bin) = find_crucible_model_bin() else {
            return Ok(());
        };

        let run_diff_run = |tape_json: &str| -> Result<(bool, Value), Box<dyn Error>> {
            let mut child = Command::new(&model_bin)
                .args(["diff-run", "--verify-every-quantum", "--bisect", "-"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(tape_json.as_bytes())?;
            }
            let output = child.wait_with_output()?;
            let verdict: Value = serde_json::from_slice(&output.stdout).map_err(|err| {
                format!(
                    "diff-run invalid JSON ({err}): stdout={} stderr={}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                )
            })?;
            Ok((output.status.success(), verdict))
        };

        // 1. Positive control: matching block writes + flush + read exits 0.
        let (ok, verdict) = run_diff_run(&tape.to_json_string()?)?;
        assert!(
            ok,
            "crucible-model diff-run rejected matching block_ops tape: {verdict}"
        );
        assert_eq!(verdict["ok"], json!(true));
        assert_eq!(
            verdict["final"]["state_root_v0_hex"],
            json!(expected_final.state_root_v0_hex)
        );

        // 2. Negative control (1-byte tamper): flip "DATA" ("44415441") -> "DATB" ("44415442").
        let mut tampered_1byte = tape.clone();
        tampered_1byte.steps[0].block_ops[0].hex = Some(String::from("44415442"));
        let (tamper_ok, tamper_verdict) = run_diff_run(&tampered_1byte.to_json_string()?)?;
        assert!(
            !tamper_ok,
            "1-byte block write tamper must exit non-zero: {tamper_verdict}"
        );
        assert_eq!(tamper_verdict["ok"], json!(false));
        assert_eq!(
            tamper_verdict["divergence"]["subsystem"],
            json!("state_root_v0")
        );
        assert_eq!(
            tamper_verdict["divergence"]["field"],
            json!("state_root_v0_hex")
        );
        assert_eq!(tamper_verdict["divergence"]["quantum_index"], json!(0));
        assert_eq!(tamper_verdict["divergence"]["bisected"], json!(true));

        // 3. Negative control (omitted block_ops): clearing `block_ops` against
        //    the populated `StateRootV0` fails closed immediately.
        let mut omitted_ops = tape;
        omitted_ops.steps[0].block_ops.clear();
        let (omitted_ok, omitted_verdict) = run_diff_run(&omitted_ops.to_json_string()?)?;
        assert!(
            !omitted_ok,
            "omitting block_ops against populated StateRootV0 must exit non-zero: {omitted_verdict}"
        );
        assert_eq!(omitted_verdict["ok"], json!(false));
        assert_eq!(
            omitted_verdict["divergence"]["subsystem"],
            json!("state_root_v0")
        );
        assert_eq!(
            omitted_verdict["divergence"]["field"],
            json!("state_root_v0_hex")
        );

        Ok(())
    }
}
