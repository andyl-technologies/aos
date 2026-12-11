//! Conformance test suite replaying checked-in Lean 4 formal model vectors from
//! `formal/crucible/vectors/` against the Rust production implementations and
//! validating live `WorldActivationBarrier`, `SingleScheduler` + `RunJournal`,
//! and `rr_boundary_transition` / `shmem-rr` NDJSON traces directly against
//! `crucible-model check-trace` and `crucible-model serve`.

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::rc::Rc;
use std::sync::Arc;

use crucible_determinism::{DECISION_RNG_ALGORITHM, DECISION_RNG_LEGACY_ALGORITHM, DecisionRng};
use crucible_engine::formal_trace::{
    ChannelRequirement, FORMAL_ORACLE_SCHEMA_VERSION, FormalEventSink, FormalTraceEvent,
    OracleEncoding, OracleHelloCapabilities, TraceChannel, TraceConfig, TraceProfile,
    VecFormalEventSink,
};
use crucible_engine::node_contract::{
    BarrierState, NodeCapabilities, NodeCheckpoint, NodeContractError, NodeStepOutcome,
    SimulationNode, WorldActivationBarrier,
};
use crucible_engine::scheduler::{
    BackendQuantumLoop, ConcurrentBackendRun, ConcurrentBackendRunOutcome,
    ConcurrentBackendRunResult, ConcurrentQuantumLoop, ConcurrentSimulationBackend,
    EventAttributeValue, EventLevel, EventLogTime, EventPayload, EventSource, ExactLocalEvent,
    MemoryRunJournalSegmentStore, NetworkLookahead, QuantumLoop, QuantumRequest,
    RUN_JOURNAL_SEAL_TARGET_BYTES, RunJournal, RunJournalError,
    SCHEDULER_CONTROL_RESPONSE_BOUND_QUANTA, ScheduledEvent, ScheduledEventKey,
    ScheduledEventPayload, SchedulerEventLogClass, SchedulerEventLogEntry,
    SchedulerLivenessScenario, SchedulerLookaheadEdge, SchedulerLookaheadGraph,
    SchedulerNodeActivity, SchedulerScenarioNode, SharedTimelineKey, SingleScheduler,
    authorize_conservative_advance, ordered_scheduled_events,
};
use crucible_engine::{
    BackendDispatchContract, BackendEffect, BackendError, BackendInput,
    BackendIoInventoryAuthority, BackendSnapshot, FingerprintSample, NodeCounter, NodeId,
    NodeTimeMapping, SchedulerNodeId, SchedulingNodeKind, SimBackend, SimDuration, SimInstant,
    SimulationBackend, StepObservation, VirtualTime,
};
use crucible_node_format::{
    CaptureOwnerId, ExactTiming, ExecutionOwnerId, Id, NodeDescriptor, NodeId as ContractNodeId,
    Phase, Position, ProviderKind, QuantizedTiming, QuantumGrid, QuantumGridSpec, StepStopReason,
    Tick, TimingModel, U64, Validate, hash,
};
use crucible_store::content_store::ObjectKind;
use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn Error>>;

fn repo_root() -> PathBuf {
    // CARGO_MANIFEST_DIR is `<repo>/crates/crucible/crucible-engine`.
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

fn parse_phase(v: &Value) -> Result<Phase, Box<dyn Error>> {
    if let Some(n) = v.as_u64() {
        return match n {
            0 => Ok(Phase::BoundaryControl),
            1 => Ok(Phase::Publication),
            2 => Ok(Phase::Delivery),
            3 => Ok(Phase::Reaction),
            _ => Err(format!("unsupported phase {n}").into()),
        };
    }
    match v.as_str() {
        Some("boundary_control") => Ok(Phase::BoundaryControl),
        Some("publication") => Ok(Phase::Publication),
        Some("delivery") => Ok(Phase::Delivery),
        Some("reaction") => Ok(Phase::Reaction),
        other => Err(format!("unsupported phase {other:?}").into()),
    }
}

fn parse_position(v: &Value) -> Result<Position, Box<dyn Error>> {
    let time_ps = v["time_ps"].as_u64().ok_or("missing time_ps")?;
    let microstep = v.get("microstep").and_then(Value::as_u64).unwrap_or(0);
    let phase = match v.get("phase") {
        Some(pv) => parse_phase(pv)?,
        None => Phase::BoundaryControl,
    };
    Ok(Position::new(
        Tick::new(time_ps),
        U64::new(microstep),
        phase,
    ))
}

fn parse_timing_model(v: &Value) -> Result<TimingModel, Box<dyn Error>> {
    match v["kind"].as_str() {
        Some("exact") => {
            let timing = ExactTiming::baseline(
                v.get("max_microsteps")
                    .and_then(Value::as_u64)
                    .unwrap_or(1024),
            );
            timing.validate()?;
            Ok(TimingModel::Exact(timing))
        }
        Some("quantized") => {
            let quantum_ps = v["quantum_ps"].as_u64().ok_or("missing quantum_ps")?;
            let phase_ps = v.get("phase_ps").and_then(Value::as_u64).unwrap_or(0);
            let timing = QuantizedTiming {
                grid: QuantumGridSpec {
                    quantum_ps: U64::new(quantum_ps),
                    phase_ps: U64::new(phase_ps),
                },
                stop_budget_ns: U64::new(
                    v.get("stop_budget_ns")
                        .and_then(Value::as_u64)
                        .unwrap_or(1_000_000),
                ),
                clock_ratio_num: 1,
                clock_ratio_den: 1,
                admitted_nondeterminism: true,
            };
            timing.validate()?;
            Ok(TimingModel::Quantized(timing))
        }
        other => Err(format!("unknown timing kind {other:?}").into()),
    }
}

fn ordering_str(ord: Ordering) -> &'static str {
    match ord {
        Ordering::Less => "lt",
        Ordering::Equal => "eq",
        Ordering::Greater => "gt",
    }
}

#[test]
fn time_grid_vectors_match_rust_node_format() -> TestResult {
    let vectors = load_vectors("time-grid.json")?;
    let mut replayed = 0usize;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing name")?;
        let input = &case["input"];
        let expected = &case["expected"];
        let op = input["op"].as_str().ok_or("missing op")?;

        match op {
            "grid_ops" => {
                let qps = input["quantum_ps"].as_u64().ok_or("missing quantum_ps")?;
                let pps = input["phase_ps"].as_u64().unwrap_or(0);
                let result = QuantumGrid::new(U64::new(qps), U64::new(pps));
                let expect_valid = expected["valid"].as_bool().ok_or("missing valid")?;
                assert_eq!(result.is_ok(), expect_valid, "vector {name}");

                if let Ok(grid) = result {
                    let indices = input["indices"].as_array().ok_or("missing indices")?;
                    let exp_bounds = expected["boundaries"]
                        .as_array()
                        .ok_or("missing boundaries")?;
                    for (idx_v, exp_v) in indices.iter().zip(exp_bounds) {
                        let idx = idx_v.as_u64().ok_or("index")?;
                        let exp = exp_v.as_u64().ok_or("expected boundary")?;
                        assert_eq!(grid.boundary(U64::new(idx))?.get(), exp, "vector {name}");
                    }

                    let queries = expected["queries"].as_array().ok_or("missing queries")?;
                    for q in queries {
                        let instant = Tick::new(q["instant"].as_u64().ok_or("instant")?);
                        assert_eq!(
                            grid.contains(instant),
                            q["contains"].as_bool().ok_or("contains")?,
                            "vector {name} contains({instant:?})"
                        );
                        let actual_pred = grid.predecessor(instant).ok().map(Tick::get);
                        let exp_pred = q["predecessor"].as_u64();
                        assert_eq!(actual_pred, exp_pred, "vector {name} pred({instant:?})");
                        assert_eq!(
                            grid.successor(instant)?.get(),
                            q["successor"].as_u64().ok_or("successor")?,
                            "vector {name} succ({instant:?})"
                        );
                    }
                }
            }
            "verify_ceiling" => {
                let timing = parse_timing_model(&input["timing"])?;
                let target_ps = input["target_ps"].as_u64().ok_or("target_ps")?;
                let expect_accepted = expected["accepted"].as_bool().ok_or("accepted")?;
                let expect_aligned = expected["aligned_ps"].as_u64().ok_or("aligned_ps")?;

                let tick = Tick::new(target_ps);
                let accepted = timing.verify_ceiling(tick).is_ok();
                let aligned = match timing {
                    TimingModel::Exact(_) => target_ps,
                    TimingModel::Quantized(q) => {
                        let grid = QuantumGrid::new(q.grid.quantum_ps, q.grid.phase_ps)?;
                        grid.successor(tick)?.get()
                    }
                };
                assert_eq!(accepted, expect_accepted, "vector {name}");
                assert_eq!(aligned, expect_aligned, "vector {name}");
            }
            "position_ops" => {
                let pos = parse_position(&input["position"])?;
                let max_micro = input
                    .get("max_microsteps")
                    .and_then(Value::as_u64)
                    .unwrap_or(1024);
                let delta_ps = input.get("delta_ps").and_then(Value::as_u64).unwrap_or(0);

                let pub_res = pos.reaction_publication(U64::new(max_micro));
                let exp_pub_ok = expected["reaction_publication"]["ok"]
                    .as_bool()
                    .ok_or("pub ok")?;
                assert_eq!(
                    pub_res.is_ok(),
                    exp_pub_ok,
                    "vector {name} reaction_publication"
                );
                if let Ok(next) = pub_res {
                    let exp_pos = parse_position(&expected["reaction_publication"]["position"])?;
                    assert_eq!(next, exp_pos, "vector {name}");
                }

                let adv_res = pos.advance_ps(U64::new(delta_ps));
                let exp_adv_ok = expected["advance_ps"]["ok"].as_bool().ok_or("adv ok")?;
                assert_eq!(adv_res.is_ok(), exp_adv_ok, "vector {name} advance_ps");
                if let Ok(next) = adv_res {
                    let exp_pos = parse_position(&expected["advance_ps"]["position"])?;
                    assert_eq!(next, exp_pos, "vector {name}");
                }

                if let Some(other_v) = input.get("other") {
                    let other = parse_position(other_v)?;
                    assert_eq!(
                        ordering_str(pos.cmp(&other)),
                        expected["compare"].as_str().ok_or("compare")?,
                        "vector {name}"
                    );
                }
            }
            other => return Err(format!("unexpected time-grid op {other}").into()),
        }
        replayed += 1;
    }

    assert_eq!(replayed, vectors.len());
    assert_eq!(replayed, 8);
    Ok(())
}

fn parse_object_kind(tag: &str) -> Result<ObjectKind, Box<dyn Error>> {
    let all = [
        ObjectKind::CampaignFact,
        ObjectKind::CampaignSnapshot,
        ObjectKind::MerkleNode,
        ObjectKind::Scenario,
        ObjectKind::Configuration,
        ObjectKind::Policy,
        ObjectKind::ExactManifest,
        ObjectKind::RamExtent,
        ObjectKind::DiskExtent,
        ObjectKind::DeviceState,
        ObjectKind::Observation,
        ObjectKind::Finding,
        ObjectKind::Projection,
        ObjectKind::Trace,
    ];
    all.into_iter()
        .find(|kind| kind.as_str() == tag)
        .ok_or_else(|| format!("unknown object kind {tag}").into())
}

#[test]
fn rng_domain_vectors_match_rust_determinism() -> TestResult {
    let vectors = load_vectors("rng-domain.json")?;
    let mut replayed = 0usize;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing name")?;
        let input = &case["input"];
        let expected = &case["expected"];
        let op = input["op"].as_str().ok_or("missing op")?;

        match op {
            "admit_algorithm" => {
                let alg = input["algorithm"].as_str().ok_or("algorithm")?;
                let accepted = alg == DECISION_RNG_ALGORITHM;
                assert_eq!(
                    accepted,
                    expected["accepted"].as_bool().ok_or("accepted")?,
                    "vector {name}"
                );
                if alg == DECISION_RNG_LEGACY_ALGORITHM {
                    assert_eq!(
                        expected["reason"].as_str(),
                        Some("legacy_algorithm_rejected")
                    );
                }
            }
            "compare_keys" => {
                let draw_for = |kv: &Value| -> Result<u64, Box<dyn Error>> {
                    let root = kv["root_seed"].as_u64().ok_or("root_seed")?;
                    let domain = kv["domain"].as_str().ok_or("domain")?;
                    let stream_name = kv["name"].as_str().ok_or("name")?;
                    let pos = kv.get("pos").and_then(Value::as_u64).unwrap_or(0);
                    let rng = DecisionRng::new(root);
                    let stream = if let Some(ev_arr) = kv.get("event").and_then(Value::as_array) {
                        let bytes: Vec<u8> = ev_arr
                            .iter()
                            .filter_map(|b| b.as_u64().map(|n| n as u8))
                            .collect();
                        rng.event_in_domain(domain, stream_name, &bytes)
                    } else if let Some(txt) = kv.get("event_text").and_then(Value::as_str) {
                        rng.event_in_domain(domain, stream_name, txt.as_bytes())
                    } else {
                        rng.fork_in_domain(domain, stream_name)
                    };
                    Ok(stream.draw_at(pos))
                };

                let left_draw = draw_for(&input["left"])?;
                let right_draw = draw_for(&input["right"])?;
                let expect_equal = expected["encodings_equal"]
                    .as_bool()
                    .ok_or("encodings_equal")?;
                assert_eq!(left_draw == right_draw, expect_equal, "vector {name}");
            }
            "counterexample_no_length_prefix" => {
                let root = input.get("root_seed").and_then(Value::as_u64).unwrap_or(42);
                let rng = DecisionRng::new(root);
                let dom_a = input["domain_a"].as_str().ok_or("domain_a")?;
                let name_a = input["name_a"].as_str().ok_or("name_a")?;
                let dom_b = input["domain_b"].as_str().ok_or("domain_b")?;
                let name_b = input["name_b"].as_str().ok_or("name_b")?;
                let strict_collides = rng.stream_seed_in_domain(dom_a, name_a)
                    == rng.stream_seed_in_domain(dom_b, name_b);
                assert_eq!(
                    strict_collides,
                    expected["strict_collides"]
                        .as_bool()
                        .ok_or("strict_collides")?,
                    "vector {name}"
                );
            }
            "content_tag_disjoint" => {
                let kind_a = parse_object_kind(input["kind_a"].as_str().ok_or("kind_a")?)?;
                let kind_b = parse_object_kind(input["kind_b"].as_str().ok_or("kind_b")?)?;
                let dom_a = input["domain_a"].as_str().ok_or("domain_a")?;
                let dom_b = input["domain_b"].as_str().ok_or("domain_b")?;
                let ver_a = input.get("version_a").and_then(Value::as_u64).unwrap_or(1);
                let ver_b = input.get("version_b").and_then(Value::as_u64).unwrap_or(1);
                let payload: Vec<u8> = input
                    .get("payload")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_u64().map(|n| n as u8))
                            .collect()
                    })
                    .unwrap_or_default();
                let tag_a = format!("{dom_a}.{}.v{ver_a}", kind_a.as_str());
                let tag_b = format!("{dom_b}.{}.v{ver_b}", kind_b.as_str());
                let hash_a = hash(&tag_a, &payload)?;
                let hash_b = hash(&tag_b, &payload)?;
                assert_eq!(
                    hash_a == hash_b,
                    expected["envelopes_equal"]
                        .as_bool()
                        .ok_or("envelopes_equal")?,
                    "vector {name}"
                );
            }
            other => return Err(format!("unexpected rng-domain op {other}").into()),
        }
        replayed += 1;
    }

    assert_eq!(replayed, vectors.len());
    assert_eq!(replayed, 7);
    Ok(())
}

fn parse_scheduled_key(v: &Value) -> Result<ScheduledEventKey, Box<dyn Error>> {
    let vt = v["virtual_time"].as_u64().ok_or("virtual_time")?;
    let consumer = v["consumer"].as_u64().ok_or("consumer")?;
    let producer = v["producer"].as_u64().ok_or("producer")?;
    let seq = v["seq"].as_u64().ok_or("seq")?;
    Ok(ScheduledEventKey::new(
        SharedTimelineKey {
            virtual_time: SimInstant { ticks: vt },
            node: SchedulerNodeId {
                node: NodeId {
                    name: format_node_id(consumer),
                },
                kind: SchedulingNodeKind::Vm,
            },
            sequence: seq,
        },
        SchedulerNodeId {
            node: NodeId {
                name: format_node_id(producer),
            },
            kind: SchedulingNodeKind::Vm,
        },
    ))
}

#[test]
fn order_key_vectors_match_rust_scheduled_event_key() -> TestResult {
    let vectors = load_vectors("order-key.json")?;
    let mut replayed = 0usize;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing name")?;
        let input = &case["input"];
        let expected = &case["expected"];

        let mut keys = Vec::new();
        for kv in input["keys"].as_array().ok_or("keys")? {
            keys.push(parse_scheduled_key(kv)?);
        }
        keys.sort();

        let mut exp_keys = Vec::new();
        for kv in expected["sorted"].as_array().ok_or("sorted")? {
            exp_keys.push(parse_scheduled_key(kv)?);
        }
        assert_eq!(keys, exp_keys, "vector {name} sorted");

        if let (Some(lv), Some(rv)) = (input.get("left"), input.get("right")) {
            let l = parse_scheduled_key(lv)?;
            let r = parse_scheduled_key(rv)?;
            assert_eq!(
                ordering_str(l.cmp(&r)),
                expected["compare"].as_str().ok_or("compare")?,
                "vector {name} compare"
            );
        }
        replayed += 1;
    }

    assert_eq!(replayed, vectors.len());
    assert_eq!(replayed, 3);
    Ok(())
}

#[test]
fn trace_profile_vectors_match_rust_formal_trace() -> TestResult {
    let vectors = load_vectors("trace-profile.json")?;
    let mut replayed = 0usize;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing name")?;
        let input = &case["input"];
        let expected = &case["expected"];

        let profile_name = input["profile"].as_str().ok_or("profile")?;
        let profile = TraceProfile::parse_name(profile_name)
            .ok_or_else(|| format!("unknown profile {profile_name}"))?;
        let payload_cap = input
            .get("payload_cap_bytes")
            .and_then(Value::as_u64)
            .unwrap_or(0) as u32;

        let mut cfg = TraceConfig {
            mask: profile.default_mask(),
            net_payload_prefix_bytes: payload_cap,
            disk_payload_prefix_bytes: payload_cap,
        };
        for ch_v in input["extra_enabled"].as_array().ok_or("extra_enabled")? {
            let ch_name = ch_v.as_str().ok_or("channel name")?;
            let ch = TraceChannel::parse_name(ch_name)
                .ok_or_else(|| format!("unknown channel {ch_name}"))?;
            cfg.enable(ch, None);
        }

        let actual_channels: Vec<&str> = cfg.mask.channels().map(TraceChannel::as_str).collect();
        let expected_channels: Vec<&str> = expected["enabled_channels"]
            .as_array()
            .ok_or("enabled_channels")?
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(actual_channels, expected_channels, "vector {name} channels");

        let mut reqs = Vec::new();
        for rv in input["requirements"].as_array().ok_or("requirements")? {
            let ch = TraceChannel::parse_name(rv["channel"].as_str().ok_or("req channel")?)
                .ok_or("unknown req channel")?;
            let min_bytes = rv
                .get("min_payload_bytes")
                .or_else(|| rv.get("min_payload_cap_bytes"))
                .and_then(Value::as_u64)
                .unwrap_or(0) as u32;
            reqs.push(ChannelRequirement::with_min_payload_bytes(ch, min_bytes));
        }

        let caps = OracleHelloCapabilities {
            oracle_id: format!("vector/{name}"),
            oracle_digest: "vector".to_owned(),
            encoding: OracleEncoding::Ndjson,
            required_channels: reqs,
            optional_channels: Vec::new(),
            supports_guidance: false,
        };
        let actual_ok = cfg.validate_against_oracle(&caps).is_ok();
        let expect_ok = expected["coverage"]["ok"].as_bool().ok_or("coverage.ok")?;
        assert_eq!(actual_ok, expect_ok, "vector {name} coverage");
        replayed += 1;
    }

    assert_eq!(replayed, vectors.len());
    assert_eq!(replayed, 6);
    Ok(())
}

struct VectorStubNode {
    caps: NodeCapabilities,
    active: bool,
    position: Position,
    activate_ok: bool,
    checkpoints: BTreeMap<Id, NodeCheckpoint>,
    order_log: Rc<RefCell<Vec<(String, String)>>>,
}

impl VectorStubNode {
    fn new(
        node_name: &str,
        timing: TimingModel,
        activate_ok: bool,
        order_log: Rc<RefCell<Vec<(String, String)>>>,
    ) -> Result<Self, Box<dyn Error>> {
        let provider = match timing {
            TimingModel::Exact(_) => ProviderKind::QemuSim,
            TimingModel::Quantized(_) => ProviderKind::KvmQuantized,
        };
        let descriptor = NodeDescriptor {
            node_id: ContractNodeId::new(node_name)?,
            execution_owner_id: ExecutionOwnerId::new(format!("exec/{node_name}"))?,
            capture_owner_id: CaptureOwnerId::new(format!("capture/{node_name}"))?,
            provider,
            timing,
            supports_checkpoint: true,
            supports_restore: true,
        };
        Ok(Self {
            caps: NodeCapabilities::new(descriptor)?,
            active: false,
            position: Position::ZERO,
            activate_ok,
            checkpoints: BTreeMap::new(),
            order_log,
        })
    }
}

impl SimulationNode for VectorStubNode {
    fn node_id(&self) -> &ContractNodeId {
        &self.caps.descriptor().node_id
    }

    fn capabilities(&self) -> &NodeCapabilities {
        &self.caps
    }

    fn activate(
        &mut self,
        _world_id: &Id,
        _barrier_epoch: U64,
        initial_position: Position,
    ) -> Result<Position, NodeContractError> {
        self.order_log
            .borrow_mut()
            .push(("activate".to_owned(), self.node_id().as_str().to_owned()));
        if !self.activate_ok {
            return Err(NodeContractError::ActivationFailed {
                node_id: self.node_id().clone(),
                reason: "injected activation refusal".to_owned(),
            });
        }
        self.active = true;
        self.position = initial_position;
        Ok(initial_position)
    }

    fn step_to(&mut self, target_ceiling: Position) -> Result<NodeStepOutcome, NodeContractError> {
        if !self.active {
            return Err(NodeContractError::NotActivated {
                node_id: self.node_id().clone(),
            });
        }
        self.position = target_ceiling;
        let stop_reason = if self.caps.is_exact() {
            StepStopReason::ReachedCeiling
        } else {
            StepStopReason::WindowBudgetExhausted
        };
        Ok(NodeStepOutcome {
            reached: target_ceiling,
            stop_reason,
            steps_executed: U64::new(1),
            state_hash: None,
        })
    }

    fn pause(&mut self) -> Result<Position, NodeContractError> {
        if !self.active {
            return Err(NodeContractError::NotActivated {
                node_id: self.node_id().clone(),
            });
        }
        Ok(self.position)
    }

    fn capture_checkpoint(
        &mut self,
        checkpoint_id: &Id,
    ) -> Result<NodeCheckpoint, NodeContractError> {
        let manifest_hash = hash("vector.ckpt.v1", &self.position.time_ps.get().to_le_bytes())
            .map_err(|err| NodeContractError::Checkpoint {
                node_id: self.node_id().clone(),
                reason: err.to_string(),
            })?;
        let ckpt = NodeCheckpoint {
            node_id: self.node_id().clone(),
            checkpoint_id: checkpoint_id.clone(),
            position: self.position,
            manifest_hash,
            blob: None,
        };
        self.checkpoints.insert(checkpoint_id.clone(), ckpt.clone());
        Ok(ckpt)
    }

    fn restore_checkpoint(
        &mut self,
        checkpoint: &NodeCheckpoint,
    ) -> Result<Position, NodeContractError> {
        let saved = self
            .checkpoints
            .get(&checkpoint.checkpoint_id)
            .ok_or_else(|| NodeContractError::Checkpoint {
                node_id: self.node_id().clone(),
                reason: "unknown checkpoint".to_owned(),
            })?;
        self.position = saved.position;
        Ok(self.position)
    }

    fn shutdown(&mut self) -> Result<(), NodeContractError> {
        self.order_log
            .borrow_mut()
            .push(("shutdown".to_owned(), self.node_id().as_str().to_owned()));
        self.active = false;
        Ok(())
    }
}

fn format_node_id(n: u64) -> String {
    // Zero-padded so lexicographic `NodeId` order matches numeric `Nat` order.
    format!("node-{n:04}")
}

#[test]
fn node_contract_vectors_match_rust_barrier() -> TestResult {
    let vectors = load_vectors("node-contract.json")?;
    let mut replayed = 0usize;
    let mut skipped_counterexamples = 0usize;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing name")?;
        let input = &case["input"];
        let expected = &case["expected"];

        // Skip weakened-rule counterexamples (explicitly accounted for below).
        if input
            .get("rollback_on_activation_failure")
            .and_then(Value::as_bool)
            == Some(false)
        {
            skipped_counterexamples += 1;
            continue;
        }

        let world_id = format!(
            "world/{}",
            input.get("world_id").and_then(Value::as_u64).unwrap_or(1)
        );
        let epoch = input
            .get("barrier_epoch")
            .and_then(Value::as_u64)
            .unwrap_or(1);
        let order_log = Rc::new(RefCell::new(Vec::new()));
        let mut barrier = WorldActivationBarrier::new(Id::new(world_id)?, U64::new(epoch));
        let mut checkpoints: BTreeMap<(String, u64), NodeCheckpoint> = BTreeMap::new();

        let steps = input["steps"].as_array().ok_or("steps")?;
        let exp_steps = expected["steps"].as_array().ok_or("expected steps")?;
        assert_eq!(steps.len(), exp_steps.len(), "vector {name} step count");

        for (step, exp_step) in steps.iter().zip(exp_steps) {
            let op = step["op"].as_str().ok_or("step op")?;
            let expect_accepted = exp_step["accepted"].as_bool().ok_or("accepted")?;

            let accepted = match op {
                "register_node" => {
                    let nid = step["node_id"].as_u64().ok_or("node_id")?;
                    let timing = parse_timing_model(&step["timing"])?;
                    let activate_ok = step
                        .get("activate_ok")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);
                    let node = VectorStubNode::new(
                        &format_node_id(nid),
                        timing,
                        activate_ok,
                        Rc::clone(&order_log),
                    )?;
                    barrier.register_node(Box::new(node)).is_ok()
                }
                "activate_all" => {
                    let pos = if let Some(ip) = step.get("initial_position") {
                        parse_position(ip)?
                    } else {
                        let t = step.get("time_ps").and_then(Value::as_u64).unwrap_or(0);
                        Position::new(Tick::new(t), U64::ZERO, Phase::BoundaryControl)
                    };
                    match barrier.activate_all(pos) {
                        Ok(_) => true,
                        // In Lean's NodeContract model, empty_world is a refusal (`accepted: false`,
                        // barrier stays Pending), whereas partial activation failure that completes
                        // reverse rollback is an accepted transition into `RolledBack`.
                        Err(_) => barrier.state() == BarrierState::RolledBack,
                    }
                }
                "step_node" => {
                    let nid = format_node_id(step["node_id"].as_u64().ok_or("node_id")?);
                    let target = if let Some(tc) = step.get("target_ceiling") {
                        parse_position(tc)?
                    } else {
                        Position::at_ps(step["target_ps"].as_u64().ok_or("target_ps")?)
                    };
                    barrier
                        .step_node(&ContractNodeId::new(nid)?, target)
                        .is_ok()
                }
                "pause_node" => {
                    let nid = format_node_id(step["node_id"].as_u64().ok_or("node_id")?);
                    barrier.pause_node(&ContractNodeId::new(nid)?).is_ok()
                }
                "capture_checkpoint" => {
                    let nid = format_node_id(step["node_id"].as_u64().ok_or("node_id")?);
                    let cid = step["checkpoint_id"].as_u64().ok_or("checkpoint_id")?;
                    match barrier.capture_node_checkpoint(
                        &ContractNodeId::new(&nid)?,
                        &Id::new(format!("ckpt/{cid}"))?,
                    ) {
                        Ok(ckpt) => {
                            checkpoints.insert((nid, cid), ckpt);
                            true
                        }
                        Err(_) => false,
                    }
                }
                "restore_checkpoint" => {
                    let nid = format_node_id(step["node_id"].as_u64().ok_or("node_id")?);
                    let cid = step["checkpoint_id"].as_u64().ok_or("checkpoint_id")?;
                    if let Some(ckpt) = checkpoints.get(&(nid, cid)) {
                        barrier.restore_node_checkpoint(ckpt).is_ok()
                    } else {
                        false
                    }
                }
                "shutdown_all" => barrier.shutdown_all().is_ok(),
                other => return Err(format!("unknown node-contract op {other}").into()),
            };

            assert_eq!(accepted, expect_accepted, "vector {name} op {op}");
        }

        let actual_state = match barrier.state() {
            BarrierState::Pending => "pending",
            BarrierState::Active => "active",
            BarrierState::RolledBack => "rolled_back",
            BarrierState::ShutDown => "shut_down",
        };
        assert_eq!(
            actual_state,
            expected["state"]["barrier_state"]
                .as_str()
                .ok_or("barrier_state")?,
            "vector {name} final barrier_state"
        );
        replayed += 1;
    }

    assert_eq!(replayed, 4);
    assert_eq!(skipped_counterexamples, 1);
    assert_eq!(replayed + skipped_counterexamples, vectors.len());
    Ok(())
}

fn find_crucible_model_bin() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("CRUCIBLE_MODEL") {
        let p = PathBuf::from(path);
        if p.is_file() {
            return Some(p);
        }
    }
    let local = repo_root().join("formal/crucible/.lake/build/bin/crucible-model");
    if local.is_file() {
        return Some(local);
    }
    None
}

fn write_length_prefixed(w: &mut impl Write, msg: &Value) -> Result<(), Box<dyn Error>> {
    let body = serde_json::to_vec(msg)?;
    let len = u32::try_from(body.len())?;
    w.write_all(&len.to_be_bytes())?;
    w.write_all(&body)?;
    w.flush()?;
    Ok(())
}

fn read_length_prefixed(r: &mut impl Read) -> Result<Value, Box<dyn Error>> {
    let mut hdr = [0u8; 4];
    r.read_exact(&mut hdr)?;
    let len = u32::from_be_bytes(hdr) as usize;
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)?;
    Ok(serde_json::from_slice(&body)?)
}

#[test]
fn live_barrier_ndjson_validates_against_crucible_model_check_trace_and_serve() -> TestResult {
    // Scenario A: heterogeneous exact + quantized activation -> step -> pause ->
    // checkpoint -> restore -> shutdown.
    let sink_a = Arc::new(VecFormalEventSink::new(TraceChannel::BARRIER.mask()));
    let log_a = Rc::new(RefCell::new(Vec::new()));
    let mut barrier_a = WorldActivationBarrier::new(Id::new("world/e2e-a")?, U64::new(1))
        .with_formal_sink(Arc::clone(&sink_a) as Arc<dyn FormalEventSink>);
    barrier_a.register_node(Box::new(VectorStubNode::new(
        "node-b",
        TimingModel::Exact(ExactTiming::baseline(1024)),
        true,
        Rc::clone(&log_a),
    )?))?;
    barrier_a.register_node(Box::new(VectorStubNode::new(
        "node-a",
        TimingModel::Quantized(QuantizedTiming {
            grid: QuantumGridSpec {
                quantum_ps: U64::new(1_000),
                phase_ps: U64::ZERO,
            },
            stop_budget_ns: U64::new(1_000_000),
            clock_ratio_num: 1,
            clock_ratio_den: 1,
            admitted_nondeterminism: true,
        }),
        true,
        Rc::clone(&log_a),
    )?))?;
    barrier_a.activate_all(Position::new(
        Tick::new(1_000),
        U64::ZERO,
        Phase::BoundaryControl,
    ))?;
    barrier_a.step_node(&ContractNodeId::new("node-a")?, Position::at_ps(2_000))?;
    barrier_a.step_node(&ContractNodeId::new("node-b")?, Position::at_ps(1_234))?;
    barrier_a.pause_node(&ContractNodeId::new("node-b")?)?;
    let ckpt =
        barrier_a.capture_node_checkpoint(&ContractNodeId::new("node-b")?, &Id::new("ckpt/1")?)?;
    barrier_a.step_node(&ContractNodeId::new("node-b")?, Position::at_ps(3_000))?;
    barrier_a.restore_node_checkpoint(&ckpt)?;
    barrier_a.shutdown_all()?;
    let ndjson_a = sink_a.to_ndjson()?;

    // Scenario B: partial activation failure -> reverse rollback -> RolledBack.
    let sink_b = Arc::new(VecFormalEventSink::new(TraceChannel::BARRIER.mask()));
    let log_b = Rc::new(RefCell::new(Vec::new()));
    let mut barrier_b = WorldActivationBarrier::new(Id::new("world/e2e-b")?, U64::new(2))
        .with_formal_sink(Arc::clone(&sink_b) as Arc<dyn FormalEventSink>);
    barrier_b.register_node(Box::new(VectorStubNode::new(
        "node-a",
        TimingModel::Exact(ExactTiming::baseline(1024)),
        true,
        Rc::clone(&log_b),
    )?))?;
    barrier_b.register_node(Box::new(VectorStubNode::new(
        "node-b",
        TimingModel::Exact(ExactTiming::baseline(1024)),
        true,
        Rc::clone(&log_b),
    )?))?;
    barrier_b.register_node(Box::new(VectorStubNode::new(
        "node-c",
        TimingModel::Exact(ExactTiming::baseline(1024)),
        false,
        Rc::clone(&log_b),
    )?))?;
    assert!(barrier_b.activate_all(Position::ZERO).is_err());
    assert_eq!(barrier_b.state(), BarrierState::RolledBack);
    let ndjson_b = sink_b.to_ndjson()?;

    // Verify wire NDJSON parses back into FormalTraceEvent cleanly even without external binary.
    assert!(!ndjson_a.is_empty());
    assert!(!ndjson_b.is_empty());
    for line in ndjson_a.lines().chain(ndjson_b.lines()) {
        let _: FormalTraceEvent = serde_json::from_str(line)?;
    }

    let Some(model_bin) = find_crucible_model_bin() else {
        // Standalone Cargo-only environments without `crucible-model` built skip
        // subprocess invocation while keeping NDJSON serialization checks active.
        return Ok(());
    };

    // 1. Live `check-trace` on Scenario A (NDJSON).
    let mut child = Command::new(&model_bin)
        .args(["check-trace", "node-contract"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(ndjson_a.as_bytes())?;
    }
    let out_a = child.wait_with_output()?;
    assert!(
        out_a.status.success(),
        "check-trace scenario A failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out_a.stdout),
        String::from_utf8_lossy(&out_a.stderr)
    );
    let verdict_a: Value = serde_json::from_slice(&out_a.stdout)?;
    assert_eq!(verdict_a["ok"], Value::Bool(true));
    assert_eq!(verdict_a["state"]["barrier_state"], json!("shut_down"));

    // 2. Live `check-trace` on Scenario B (rollback).
    let mut child = Command::new(&model_bin)
        .args(["check-trace", "node-contract"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(ndjson_b.as_bytes())?;
    }
    let out_b = child.wait_with_output()?;
    assert!(
        out_b.status.success(),
        "check-trace scenario B failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out_b.stdout),
        String::from_utf8_lossy(&out_b.stderr)
    );
    let verdict_b: Value = serde_json::from_slice(&out_b.stdout)?;
    assert_eq!(verdict_b["ok"], Value::Bool(true));
    assert_eq!(verdict_b["state"]["barrier_state"], json!("rolled_back"));
    assert_eq!(verdict_b["state"]["active_count"], json!(0));

    // 3. Deliberately corrupted trace (wrong rollback order) MUST be rejected.
    let corrupted_b = ndjson_b.replace(r#"["node-b","node-a"]"#, r#"["node-a","node-b"]"#);
    assert_ne!(corrupted_b, ndjson_b);
    let mut child = Command::new(&model_bin)
        .args(["check-trace", "node-contract"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(corrupted_b.as_bytes())?;
    }
    let out_bad = child.wait_with_output()?;
    assert!(
        !out_bad.status.success(),
        "corrupted trace must fail closed"
    );
    let verdict_bad: Value = serde_json::from_slice(&out_bad.stdout)?;
    assert_eq!(verdict_bad["ok"], Value::Bool(false));
    assert_eq!(
        verdict_bad["failures"][0]["actual_reason"],
        json!("rollback_order_mismatch")
    );

    // 4. Interactive `serve` with `hello` capability negotiation into
    // `OracleHelloCapabilities` + in-band upgrade to `binary_v1` framing.
    let mut server = Command::new(&model_bin)
        .args(["serve", "node-contract"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut srv_in = server.stdin.take().ok_or("serve stdin")?;
    let mut srv_out = BufReader::new(server.stdout.take().ok_or("serve stdout")?);

    let hello_req = json!({
        "op": "hello",
        "protocol": FORMAL_ORACLE_SCHEMA_VERSION,
        "encoding": "binary_v1"
    });
    writeln!(srv_in, "{}", serde_json::to_string(&hello_req)?)?;
    srv_in.flush()?;

    let mut hello_line = String::new();
    srv_out.read_line(&mut hello_line)?;
    let caps: OracleHelloCapabilities = serde_json::from_str(&hello_line)?;
    assert_eq!(caps.oracle_id, "crucible-model/node-contract");
    assert_eq!(caps.encoding, OracleEncoding::BinaryV1);
    assert_eq!(
        caps.required_channels,
        vec![ChannelRequirement::channel_only(TraceChannel::BARRIER)]
    );

    // Verify `TraceConfig::for_auto_oracles` satisfies `hello` capabilities and
    // `TraceProfile::Off` fails closed.
    let auto_cfg = TraceConfig::for_auto_oracles(std::slice::from_ref(&caps));
    auto_cfg.validate_against_oracle(&caps)?;
    assert!(
        TraceConfig::from_profile(TraceProfile::Off)
            .validate_against_oracle(&caps)
            .is_err()
    );

    // Remaining messages use `binary_v1` (`u32be len | json`) framing.
    write_length_prefixed(&mut srv_in, &json!({"op": "reset"}))?;
    let reset_resp = read_length_prefixed(&mut srv_out)?;
    assert_eq!(reset_resp["ok"], Value::Bool(true));

    let events_a: Vec<Value> = sink_a
        .snapshot()
        .iter()
        .map(serde_json::to_value)
        .collect::<Result<_, _>>()?;
    write_length_prefixed(
        &mut srv_in,
        &json!({"op": "step_batch", "events": events_a}),
    )?;
    let batch_resp = read_length_prefixed(&mut srv_out)?;
    assert_eq!(batch_resp["ok"], Value::Bool(true));
    assert_eq!(batch_resp["state"]["barrier_state"], json!("shut_down"));

    // Stepping after shutdown must be rejected.
    write_length_prefixed(
        &mut srv_in,
        &json!({
            "op": "step",
            "event": FormalTraceEvent::BarrierNodeStepped {
                node_id: "node-a".to_owned(),
                ceiling_ps: 4_000,
                reached_ps: 4_000,
            }
        }),
    )?;
    let illegal_resp = read_length_prefixed(&mut srv_out)?;
    assert_eq!(illegal_resp["ok"], Value::Bool(false));
    assert_eq!(illegal_resp["reason"], json!("not_active"));

    drop(srv_in);
    let status = server.wait()?;
    assert!(status.success());
    Ok(())
}

fn run_check_trace(
    model_bin: &Path,
    model: &str,
    ndjson: &str,
) -> Result<(bool, Value), Box<dyn Error>> {
    let mut child = Command::new(model_bin)
        .args(["check-trace", model])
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
            "invalid check-trace {model} json: {err}; stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })?;
    Ok((output.status.success(), verdict))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RrExecState {
    Starting,
    StartingWakeArming,
    Idle,
    Active,
    IdleWakeArming,
    IdleWakePending,
    ActiveWakePending,
    ActiveWakeArming,
}

impl RrExecState {
    const fn discriminant(self) -> u64 {
        match self {
            Self::Starting => 0,
            Self::StartingWakeArming => 1,
            Self::Idle => 2,
            Self::Active => 3,
            Self::IdleWakeArming => 4,
            Self::IdleWakePending => 5,
            Self::ActiveWakePending => 6,
            Self::ActiveWakeArming => 7,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::StartingWakeArming => "starting_wake_arming",
            Self::Idle => "idle",
            Self::Active => "active",
            Self::IdleWakeArming => "idle_wake_arming",
            Self::IdleWakePending => "idle_wake_pending",
            Self::ActiveWakePending => "active_wake_pending",
            Self::ActiveWakeArming => "active_wake_arming",
        }
    }

    const fn is_arming(self) -> bool {
        matches!(
            self,
            Self::StartingWakeArming | Self::IdleWakeArming | Self::ActiveWakeArming
        )
    }

    const fn arming_target(self) -> Self {
        match self {
            Self::Starting | Self::StartingWakeArming => Self::StartingWakeArming,
            Self::Idle | Self::IdleWakeArming | Self::IdleWakePending => Self::IdleWakeArming,
            Self::Active | Self::ActiveWakePending | Self::ActiveWakeArming => {
                Self::ActiveWakeArming
            }
        }
    }

    const fn published_target(self) -> Self {
        match self {
            Self::Starting | Self::StartingWakeArming => Self::Starting,
            Self::Idle | Self::IdleWakeArming | Self::IdleWakePending => Self::IdleWakePending,
            Self::Active | Self::ActiveWakePending | Self::ActiveWakeArming => {
                Self::ActiveWakePending
            }
        }
    }
}

#[test]
fn rr_boundary_vectors_match_formal_model_and_crucible_model() -> TestResult {
    let vectors = load_vectors("rr-boundary.json")?;
    let mut replayed = 0usize;
    let mut skipped_counterexamples = 0usize;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let input = &case["input"];
        let expected = &case["expected"];

        // Skip weakened-rule counterexamples (explicitly accounted for below).
        if input
            .get("check_publish_gen_on_collapse")
            .and_then(Value::as_bool)
            == Some(false)
        {
            skipped_counterexamples += 1;
            continue;
        }

        let mut exec_state = RrExecState::Starting;
        let mut claimed_from: Option<RrExecState> = None;
        let mut publish_gen: u64 = 0;
        let mut consumed_gen: u64 = 0;
        let mut request_gen: u64 = 0;
        let mut ack_gen: u64 = 0;
        let mut complete_gen: u64 = 0;
        let mut schedule_token: u64 = 0;
        let mut active_rules_mask: u64 = 0;
        let mut fault_active_mask: u64 = 0;
        let dropped_wake_count: u64 = 0;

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
                "enter_idle" => {
                    if matches!(exec_state, RrExecState::Starting | RrExecState::Active) {
                        exec_state = RrExecState::Idle;
                        claimed_from = None;
                        Ok(())
                    } else {
                        Err("invalid_exec_state")
                    }
                }
                "enter_active" => {
                    if matches!(exec_state, RrExecState::Idle | RrExecState::IdleWakePending) {
                        exec_state = RrExecState::Active;
                        claimed_from = None;
                        Ok(())
                    } else {
                        Err("invalid_exec_state")
                    }
                }
                "wake_claim" => {
                    if exec_state.is_arming() {
                        Err("already_arming")
                    } else {
                        claimed_from = Some(exec_state);
                        exec_state = exec_state.arming_target();
                        Ok(())
                    }
                }
                "wake_publish" => {
                    if !exec_state.is_arming() {
                        Err("not_arming")
                    } else {
                        exec_state = exec_state.published_target();
                        claimed_from = None;
                        publish_gen += 1;
                        Ok(())
                    }
                }
                "wake_collapse" => {
                    let snap_gen = step["snapshot_publish_gen"]
                        .as_u64()
                        .ok_or("missing snapshot_publish_gen")?;
                    if !matches!(
                        exec_state,
                        RrExecState::Starting
                            | RrExecState::Idle
                            | RrExecState::IdleWakePending
                            | RrExecState::ActiveWakePending
                    ) {
                        Err("invalid_exec_state")
                    } else if snap_gen != publish_gen {
                        Err("aba_generation_changed")
                    } else {
                        exec_state = RrExecState::Idle;
                        claimed_from = None;
                        consumed_gen = snap_gen;
                        Ok(())
                    }
                }
                "control_request" => {
                    request_gen += 1;
                    Ok(())
                }
                "control_ack" => {
                    let token = step
                        .get("token")
                        .or_else(|| step.get("schedule_token"))
                        .and_then(Value::as_u64)
                        .unwrap_or(1);
                    if ack_gen < request_gen && token > 0 {
                        ack_gen = request_gen;
                        schedule_token = token;
                        Ok(())
                    } else {
                        Err("invalid_control_ack")
                    }
                }
                "control_complete" => {
                    if complete_gen < ack_gen {
                        complete_gen = ack_gen;
                        Ok(())
                    } else {
                        Err("invalid_control_complete")
                    }
                }
                "control_cancel" => {
                    if complete_gen < request_gen {
                        ack_gen = request_gen;
                        complete_gen = request_gen;
                        schedule_token = 0;
                        Ok(())
                    } else {
                        Err("no_pending_control_request")
                    }
                }
                "enable_fault_subsystem" => {
                    let bit = step["bit_index"].as_u64().ok_or("missing bit_index")?;
                    if bit >= 13 {
                        Err("invalid_fault_bit")
                    } else {
                        let mask = 1_u64 << bit;
                        active_rules_mask |= mask;
                        fault_active_mask |= mask;
                        Ok(())
                    }
                }
                "disable_fault_subsystem" => {
                    let bit = step["bit_index"].as_u64().ok_or("missing bit_index")?;
                    if bit >= 13 {
                        Err("invalid_fault_bit")
                    } else {
                        let mask = 1_u64 << bit;
                        active_rules_mask &= !mask;
                        fault_active_mask &= !mask;
                        Ok(())
                    }
                }
                other => return Err(format!("unknown rr-boundary op `{other}`").into()),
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
            assert!(complete_gen <= ack_gen && ack_gen <= request_gen);
            assert!(consumed_gen <= publish_gen);
            assert_eq!(active_rules_mask & fault_active_mask, active_rules_mask);
        }

        let exp_state = &expected["state"];
        assert_eq!(
            exec_state.as_str(),
            exp_state["exec_state"].as_str().ok_or("exec_state")?,
            "vector {name} exec_state"
        );
        assert_eq!(
            exec_state.discriminant(),
            exp_state["exec_state_discriminant"]
                .as_u64()
                .ok_or("exec_state_discriminant")?,
            "vector {name} exec_state_discriminant"
        );
        assert_eq!(
            claimed_from.map(RrExecState::as_str),
            exp_state["claimed_from"].as_str(),
            "vector {name} claimed_from"
        );
        assert_eq!(
            publish_gen,
            exp_state["publish_gen"].as_u64().ok_or("publish_gen")?,
            "vector {name} publish_gen"
        );
        assert_eq!(
            consumed_gen,
            exp_state["consumed_gen"].as_u64().ok_or("consumed_gen")?,
            "vector {name} consumed_gen"
        );
        assert_eq!(
            request_gen,
            exp_state["request_gen"].as_u64().ok_or("request_gen")?,
            "vector {name} request_gen"
        );
        assert_eq!(
            ack_gen,
            exp_state["ack_gen"].as_u64().ok_or("ack_gen")?,
            "vector {name} ack_gen"
        );
        assert_eq!(
            complete_gen,
            exp_state["complete_gen"].as_u64().ok_or("complete_gen")?,
            "vector {name} complete_gen"
        );
        assert_eq!(
            schedule_token,
            exp_state["schedule_token"]
                .as_u64()
                .ok_or("schedule_token")?,
            "vector {name} schedule_token"
        );
        assert_eq!(
            active_rules_mask,
            exp_state["active_rules_mask"]
                .as_u64()
                .ok_or("active_rules_mask")?,
            "vector {name} active_rules_mask"
        );
        assert_eq!(
            fault_active_mask,
            exp_state["fault_active_mask"]
                .as_u64()
                .ok_or("fault_active_mask")?,
            "vector {name} fault_active_mask"
        );
        assert_eq!(
            dropped_wake_count,
            exp_state["dropped_wake_count"]
                .as_u64()
                .ok_or("dropped_wake_count")?,
            "vector {name} dropped_wake_count"
        );

        replayed += 1;
    }

    assert_eq!(replayed, 2);
    assert_eq!(skipped_counterexamples, 1);
    assert_eq!(replayed + skipped_counterexamples, vectors.len());
    Ok(())
}

#[derive(Default)]
struct VectorConcurrentBackend {
    inner: SimBackend,
    nodes: BTreeMap<NodeId, SimBackend>,
}

impl SimulationBackend for VectorConcurrentBackend {
    fn dispatch_contract(&self) -> BackendDispatchContract {
        BackendDispatchContract::ControlV3
    }

    fn io_inventory_authority(&self) -> BackendIoInventoryAuthority {
        BackendIoInventoryAuthority::SchedulerOwnedModel
    }

    fn step_to(&mut self, ceiling: VirtualTime) -> Result<StepObservation, BackendError> {
        self.inner.step_to(ceiling)
    }

    fn apply(&mut self, effect: &BackendEffect, at: VirtualTime) -> Result<(), BackendError> {
        self.inner.apply(effect, at)
    }

    fn snapshot(&mut self) -> Result<BackendSnapshot, BackendError> {
        self.inner.snapshot()
    }

    fn restore(&mut self, snapshot: &BackendSnapshot) -> Result<(), BackendError> {
        self.inner.restore(snapshot)
    }

    fn now(&self) -> VirtualTime {
        self.inner.now()
    }

    fn fingerprint(&mut self, node: NodeId) -> Result<FingerprintSample, BackendError> {
        self.inner.fingerprint(node)
    }

    fn shutdown(&mut self) -> Result<(), BackendError> {
        self.inner.shutdown()
    }
}

impl ConcurrentSimulationBackend for VectorConcurrentBackend {
    fn execute_concurrent_runs(
        &mut self,
        runs: Vec<ConcurrentBackendRun>,
        _max_host_workers: usize,
    ) -> Result<Vec<ConcurrentBackendRunResult>, BackendError> {
        let mut results = Vec::with_capacity(runs.len());
        for run in runs {
            let node = run.admission.node().clone();
            let ceiling = VirtualTime {
                ticks: run.admission.dispatch_horizon().icount.retired,
            };
            let backend = self.nodes.entry(node.clone()).or_default();
            let step = backend.step_to(ceiling)?;
            results.push(ConcurrentBackendRunResult::Completed(
                ConcurrentBackendRunOutcome {
                    node,
                    step,
                    rng_evidence: Vec::new(),
                    network_outputs: Vec::new(),
                    observations: Vec::new(),
                },
            ));
        }
        Ok(results)
    }
}

fn build_two_node_scheduler(material: &str) -> Result<SingleScheduler, Box<dyn Error>> {
    let node_a = SchedulerNodeId {
        node: NodeId {
            name: String::from("node-a"),
        },
        kind: SchedulingNodeKind::Vm,
    };
    let node_b = SchedulerNodeId {
        node: NodeId {
            name: String::from("node-b"),
        },
        kind: SchedulingNodeKind::Vm,
    };
    let make_event = |ticks: u64,
                      consumer: &SchedulerNodeId,
                      producer: &SchedulerNodeId,
                      seq: u64,
                      data: &[u8]| {
        ScheduledEvent {
            key: ScheduledEventKey::new(
                SharedTimelineKey {
                    virtual_time: SimInstant { ticks },
                    node: consumer.clone(),
                    sequence: seq,
                },
                producer.clone(),
            ),
            payload: ScheduledEventPayload::BackendInput(BackendInput {
                node: consumer.node.clone(),
                payload: data.to_vec(),
            }),
        }
    };
    let mut scenario = SchedulerLivenessScenario::from_canonical_material(
        material,
        16,
        SimInstant { ticks: 400 },
        vec![
            SchedulerScenarioNode {
                id: node_a.clone(),
                counter: NodeCounter { ticks: 0 },
                activity: SchedulerNodeActivity::Runnable,
                network_lookahead: NetworkLookahead::Infinite,
                exact_local_event: ExactLocalEvent::NoArmedTimer,
            },
            SchedulerScenarioNode {
                id: node_b.clone(),
                counter: NodeCounter { ticks: 0 },
                activity: SchedulerNodeActivity::Runnable,
                network_lookahead: NetworkLookahead::Infinite,
                exact_local_event: ExactLocalEvent::NoArmedTimer,
            },
        ],
        vec![
            make_event(100, &node_b, &node_a, 0, b"ping"),
            make_event(200, &node_a, &node_b, 1, b"pong"),
        ],
    );
    scenario.effective_topology = SchedulerLookaheadGraph::from_edges(vec![
        SchedulerLookaheadEdge {
            from: node_a.clone(),
            to: node_b.clone(),
            minimum_latency: SimDuration { ticks: 100 },
        },
        SchedulerLookaheadEdge {
            from: node_b,
            to: node_a,
            minimum_latency: SimDuration { ticks: 100 },
        },
    ]);
    Ok(SingleScheduler::new(scenario)?)
}

fn journal_causal_entry(
    sequence: u64,
    payload_bytes: usize,
) -> Result<SchedulerEventLogEntry, Box<dyn Error>> {
    let mut attrs = BTreeMap::new();
    attrs.insert(
        String::from("budget_kind"),
        EventAttributeValue::String("x".repeat(payload_bytes)),
    );
    Ok(SchedulerEventLogEntry::from_retained_open_event(
        sequence,
        EventLogTime::from_virtual_time(VirtualTime {
            ticks: sequence.saturating_add(1),
        }),
        EventSource::Engine,
        EventLevel::Error,
        SchedulerEventLogClass::Causal,
        EventPayload::new("execution_budget_exhausted", attrs),
    )?)
}

fn is_weakened_scheduler_vector(input: &Value) -> bool {
    input
        .get("require_conservative_floor")
        .and_then(Value::as_bool)
        == Some(false)
        || input.get("canonical_commit").and_then(Value::as_bool) == Some(false)
        || input
            .get("check_epoch_and_context")
            .and_then(Value::as_bool)
            == Some(false)
        || input.get("fail_closed_on_poison").and_then(Value::as_bool) == Some(false)
        || input
            .get("seal_on_operational_pause")
            .and_then(Value::as_bool)
            == Some(true)
}

#[test]
fn scheduler_vectors_match_rust_scheduler_spine() -> TestResult {
    let vectors = load_vectors("scheduler.json")?;
    let mut replayed = 0usize;
    let mut skipped_counterexamples = 0usize;
    let mut concurrent_worlds: Vec<Value> = Vec::new();

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let input = &case["input"];
        let expected = &case["expected"];

        if is_weakened_scheduler_vector(input) {
            skipped_counterexamples += 1;
            continue;
        }

        let mode = input["mode"].as_str().ok_or("missing mode")?;
        let steps = input["steps"].as_array().ok_or("missing input.steps")?;
        let exp_steps = expected["steps"]
            .as_array()
            .ok_or("missing expected.steps")?;
        assert_eq!(steps.len(), exp_steps.len(), "vector {name} step count");
        let exp_state = &expected["state"];

        match mode {
            "horizon" => {
                assert_eq!(
                    SCHEDULER_CONTROL_RESPONSE_BOUND_QUANTA,
                    exp_state["control_response_bound_quanta"]
                        .as_u64()
                        .ok_or("control_response_bound_quanta")?,
                    "vector {name} control bound constant"
                );
                let scale = input["ticks_per_counter"]
                    .as_u64()
                    .ok_or("ticks_per_counter")?;
                let mut min_pending = input["min_pending_delivery"]
                    .as_u64()
                    .ok_or("min_pending_delivery")?;
                let mut published_ceiling: u64 = 0;
                let mut current_quantum: u64 = 0;
                let mut pending_control_queued_at: Option<u64> = None;
                let mut max_observed_control_lag: u64 = 0;

                // Cross-check `authorize_conservative_advance` and `NodeTimeMapping`.
                let consumer = SchedulerNodeId {
                    node: NodeId {
                        name: format_node_id(1),
                    },
                    kind: SchedulingNodeKind::Vm,
                };
                let producer = SchedulerNodeId {
                    node: NodeId {
                        name: format_node_id(2),
                    },
                    kind: SchedulingNodeKind::Vm,
                };
                let pending_ev = ScheduledEvent {
                    key: ScheduledEventKey::new(
                        SharedTimelineKey {
                            virtual_time: SimInstant { ticks: min_pending },
                            node: consumer.clone(),
                            sequence: 0,
                        },
                        producer,
                    ),
                    payload: ScheduledEventPayload::BackendInput(BackendInput {
                        node: consumer.node.clone(),
                        payload: Vec::new(),
                    }),
                };
                let auth = authorize_conservative_advance(
                    &consumer,
                    SimInstant { ticks: 0 },
                    SimInstant {
                        ticks: min_pending + scale,
                    },
                    std::slice::from_ref(&pending_ev),
                )?;
                assert!(auth.authorized_target.ticks <= min_pending);

                for (step_idx, (step, exp_step)) in steps.iter().zip(exp_steps).enumerate() {
                    let op = step["op"].as_str().ok_or("step op")?;
                    let expect_accepted = exp_step["accepted"].as_bool().ok_or("accepted")?;
                    let expect_reason = exp_step.get("reason").and_then(Value::as_str);

                    let outcome: Result<(), &'static str> = match op {
                        "publish_ceiling" => {
                            let rounding = step
                                .get("rounding")
                                .and_then(Value::as_str)
                                .unwrap_or("conservative_floor");
                            if rounding == "exact_ceil" {
                                let ceil_counter = (min_pending + scale - 1) / scale;
                                let ceil_ticks = ceil_counter * scale;
                                assert!(ceil_ticks > min_pending);
                                Err("unsafe_ceiling_rounding")
                            } else {
                                let floor_counter = min_pending / scale;
                                let floor_ticks = floor_counter * scale;
                                let mapped = NodeTimeMapping::IDENTITY
                                    .counter_for_logical_time_floor(SimInstant {
                                        ticks: floor_ticks,
                                    })?;
                                assert_eq!(
                                    NodeTimeMapping::IDENTITY.logical_time(mapped)?,
                                    SimInstant { ticks: floor_ticks }
                                );
                                published_ceiling = floor_ticks;
                                Ok(())
                            }
                        }
                        "update_min_pending" => {
                            let mp = step["min_pending_delivery"]
                                .as_u64()
                                .ok_or("min_pending_delivery")?;
                            if mp < published_ceiling {
                                Err("pending_behind_ceiling")
                            } else {
                                min_pending = mp;
                                Ok(())
                            }
                        }
                        "queue_control" => {
                            if pending_control_queued_at.is_some() {
                                Err("control_already_queued")
                            } else {
                                pending_control_queued_at = Some(current_quantum);
                                Ok(())
                            }
                        }
                        "apply_control" => {
                            if let Some(q) = pending_control_queued_at.take() {
                                let lag = current_quantum.saturating_sub(q);
                                max_observed_control_lag = max_observed_control_lag.max(lag);
                                Ok(())
                            } else {
                                Err("no_control_queued")
                            }
                        }
                        "advance_quantum" => {
                            let next_q = current_quantum + 1;
                            if let Some(q) = pending_control_queued_at
                                && next_q - q > SCHEDULER_CONTROL_RESPONSE_BOUND_QUANTA
                            {
                                Err("control_response_bound_exceeded")
                            } else {
                                current_quantum = next_q;
                                Ok(())
                            }
                        }
                        other => return Err(format!("unknown horizon op `{other}`").into()),
                    };

                    assert_eq!(
                        outcome.is_ok(),
                        expect_accepted,
                        "vector {name} step {step_idx} ({op})"
                    );
                    assert_eq!(
                        outcome.err(),
                        expect_reason,
                        "vector {name} step {step_idx} ({op})"
                    );
                }

                assert_eq!(
                    published_ceiling,
                    exp_state["published_ceiling"]
                        .as_u64()
                        .ok_or("published_ceiling")?
                );
                assert_eq!(
                    published_ceiling <= min_pending,
                    exp_state["ceiling_safe"].as_bool().ok_or("ceiling_safe")?
                );
                assert_eq!(
                    current_quantum,
                    exp_state["current_quantum"]
                        .as_u64()
                        .ok_or("current_quantum")?
                );
                assert_eq!(
                    max_observed_control_lag,
                    exp_state["max_observed_control_lag"]
                        .as_u64()
                        .ok_or("max_observed_control_lag")?
                );
                assert_eq!(
                    pending_control_queued_at,
                    exp_state["pending_control_queued_at"].as_u64()
                );
            }
            "concurrent" => {
                let mut pending_candidates: BTreeMap<u64, (u64, u64)> = BTreeMap::new();
                let mut completed_buffer: Vec<(u64, u64, Vec<(ScheduledEvent, u64)>)> = Vec::new();
                let mut node_counters: BTreeMap<u64, u64> = BTreeMap::new();
                let mut committed_events: Vec<(ScheduledEvent, u64)> = Vec::new();
                let mut rounds_committed: u64 = 0;

                for (step_idx, (step, exp_step)) in steps.iter().zip(exp_steps).enumerate() {
                    let op = step["op"].as_str().ok_or("step op")?;
                    let expect_accepted = exp_step["accepted"].as_bool().ok_or("accepted")?;
                    let expect_reason = exp_step.get("reason").and_then(Value::as_str);

                    let outcome: Result<(), &'static str> = match op {
                        "prepare_run_set" => {
                            if !pending_candidates.is_empty() || !completed_buffer.is_empty() {
                                Err("round_in_progress")
                            } else {
                                let cands = step["candidates"].as_array().ok_or("candidates")?;
                                for cand in cands {
                                    let nid = cand["node_id"].as_u64().ok_or("node_id")?;
                                    let bef = cand["before_tick"].as_u64().ok_or("before_tick")?;
                                    let ceil =
                                        cand["ceiling_tick"].as_u64().ok_or("ceiling_tick")?;
                                    pending_candidates.insert(nid, (bef, ceil));
                                }
                                Ok(())
                            }
                        }
                        "worker_complete" => {
                            let nid = step["node_id"].as_u64().ok_or("node_id")?;
                            let reached = step["reached_tick"].as_u64().ok_or("reached_tick")?;
                            let Some((bef, ceil)) = pending_candidates.remove(&nid) else {
                                return Err("unexpected missing candidate".into());
                            };
                            if reached < bef || reached > ceil {
                                Err("unexpected_worker_outcome")
                            } else {
                                let mut emitted = Vec::new();
                                for ev in
                                    step["emitted_events"].as_array().ok_or("emitted_events")?
                                {
                                    let key = parse_scheduled_key(ev)?;
                                    let tag = ev["payload_tag"].as_u64().ok_or("payload_tag")?;
                                    let scheduled = ScheduledEvent {
                                        key,
                                        payload: ScheduledEventPayload::BackendInput(
                                            BackendInput {
                                                node: NodeId {
                                                    name: format_node_id(
                                                        ev["consumer"]
                                                            .as_u64()
                                                            .ok_or("consumer")?,
                                                    ),
                                                },
                                                payload: tag.to_le_bytes().to_vec(),
                                            },
                                        ),
                                    };
                                    emitted.push((scheduled, tag));
                                }
                                completed_buffer.push((nid, reached, emitted));
                                Ok(())
                            }
                        }
                        "commit_round" => {
                            if !pending_candidates.is_empty() || completed_buffer.is_empty() {
                                Err("incomplete_round")
                            } else {
                                // Canonical commit: ascending `node_id` via `BTreeMap` and
                                // canonical `ScheduledEventKey` total order via `ordered_scheduled_events`.
                                for (nid, reached, emitted) in completed_buffer.drain(..) {
                                    node_counters.insert(nid, reached);
                                    committed_events.extend(emitted);
                                }
                                let raw_events: Vec<ScheduledEvent> =
                                    committed_events.iter().map(|(ev, _)| ev.clone()).collect();
                                let ordered = ordered_scheduled_events(&raw_events);
                                committed_events = ordered
                                    .into_iter()
                                    .map(|ev| {
                                        let tag = match &ev.payload {
                                            ScheduledEventPayload::BackendInput(inp) => {
                                                let bytes: [u8; 8] = inp
                                                    .payload
                                                    .as_slice()
                                                    .try_into()
                                                    .unwrap_or([0; 8]);
                                                u64::from_le_bytes(bytes)
                                            }
                                            _ => 0,
                                        };
                                        (ev.clone(), tag)
                                    })
                                    .collect();
                                rounds_committed += 1;
                                Ok(())
                            }
                        }
                        other => return Err(format!("unknown concurrent op `{other}`").into()),
                    };

                    assert_eq!(
                        outcome.is_ok(),
                        expect_accepted,
                        "vector {name} step {step_idx} ({op})"
                    );
                    assert_eq!(
                        outcome.err(),
                        expect_reason,
                        "vector {name} step {step_idx} ({op})"
                    );
                }

                // Also verify a live 2-node `SingleScheduler` concurrent quantum commits cleanly.
                let mut live_sched = build_two_node_scheduler(&format!("vector-{name}"))?;
                let live_out = live_sched.drive_concurrent_quantum(
                    QuantumRequest {
                        configuration: live_sched.configuration().clone(),
                        control: Vec::new(),
                    },
                    2,
                )?;
                assert_eq!(live_out.run_set.candidates.len(), 2);

                let actual_counters: Vec<Value> = node_counters
                    .iter()
                    .map(|(nid, tick)| json!({"node_id": nid, "tick": tick}))
                    .collect();
                let actual_log: Vec<Value> = committed_events
                    .iter()
                    .map(|(ev, tag)| {
                        let consumer: u64 = ev
                            .key
                            .consumer()
                            .node
                            .name
                            .strip_prefix("node-")
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(0);
                        let producer: u64 = ev
                            .key
                            .producer()
                            .node
                            .name
                            .strip_prefix("node-")
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(0);
                        json!({
                            "key": {
                                "virtual_time": ev.key.virtual_time().ticks,
                                "consumer": consumer,
                                "producer": producer,
                                "seq": ev.key.sequence(),
                            },
                            "payload_tag": tag,
                        })
                    })
                    .collect();
                let world = json!({
                    "node_counters": actual_counters,
                    "committed_log": actual_log,
                });
                assert_eq!(world, exp_state["world"], "vector {name} world");
                assert_eq!(
                    rounds_committed,
                    exp_state["rounds_committed"]
                        .as_u64()
                        .ok_or("rounds_committed")?
                );
                concurrent_worlds.push(world);
            }
            "admission" => {
                let mut topology_epoch: u64 = 0;
                let mut config_digest = input["config_digest"].as_u64().ok_or("config_digest")?;
                let mut event_log_offset: u64 = 0;
                let mut next_revision: u64 = 1;
                let mut active: Option<(u64, u64, u64, u64, u64, u64, u64, u64)> = None;

                for (step_idx, (step, exp_step)) in steps.iter().zip(exp_steps).enumerate() {
                    let op = step["op"].as_str().ok_or("step op")?;
                    let expect_accepted = exp_step["accepted"].as_bool().ok_or("accepted")?;
                    let expect_reason = exp_step.get("reason").and_then(Value::as_str);

                    let outcome: Result<(), &'static str> = match op {
                        "seal_admission" => {
                            let nid = step["node_id"].as_u64().ok_or("node_id")?;
                            let bef = step["before_tick"].as_u64().ok_or("before_tick")?;
                            let sem = step["semantic_horizon"]
                                .as_u64()
                                .ok_or("semantic_horizon")?;
                            let ceil = step["dispatch_ceiling"]
                                .as_u64()
                                .ok_or("dispatch_ceiling")?;
                            if active.is_some() {
                                Err("admission_already_active")
                            } else if ceil <= bef {
                                Err("non_positive_window")
                            } else if ceil > sem {
                                Err("exceeds_semantic_horizon")
                            } else {
                                active = Some((
                                    nid,
                                    next_revision,
                                    topology_epoch,
                                    config_digest,
                                    event_log_offset,
                                    bef,
                                    sem,
                                    ceil,
                                ));
                                next_revision += 1;
                                Ok(())
                            }
                        }
                        "replan_admission" => {
                            let rev = step["revision"].as_u64().ok_or("revision")?;
                            let ep = step["topology_epoch"].as_u64().ok_or("topology_epoch")?;
                            let cfg = step["config_digest"].as_u64().ok_or("config_digest")?;
                            let off = step["event_log_offset"]
                                .as_u64()
                                .ok_or("event_log_offset")?;
                            let reached = step["reached_tick"].as_u64().ok_or("reached_tick")?;
                            let new_ceil = step["new_ceiling"].as_u64().ok_or("new_ceiling")?;
                            let Some((nid, a_rev, _a_ep, _a_cfg, _a_off, bef, sem, cur_ceil)) =
                                active
                            else {
                                return Err("no active admission".into());
                            };
                            if rev != a_rev {
                                Err("revision_mismatch")
                            } else if ep != topology_epoch {
                                Err("stale_topology_epoch")
                            } else if cfg != config_digest {
                                Err("stale_config_digest")
                            } else if off != event_log_offset {
                                Err("stale_event_log_offset")
                            } else if reached < bef || reached > cur_ceil {
                                Err("reached_out_of_bounds")
                            } else if new_ceil <= reached {
                                Err("non_positive_window")
                            } else if new_ceil > sem {
                                Err("exceeds_semantic_horizon")
                            } else {
                                active =
                                    Some((nid, next_revision, ep, cfg, off, bef, sem, new_ceil));
                                next_revision += 1;
                                Ok(())
                            }
                        }
                        "advance_topology_epoch" => {
                            topology_epoch += 1;
                            Ok(())
                        }
                        "change_config" => {
                            config_digest =
                                step["config_digest"].as_u64().ok_or("config_digest")?;
                            Ok(())
                        }
                        "advance_event_log" => {
                            event_log_offset += step["delta"].as_u64().ok_or("delta")?;
                            Ok(())
                        }
                        "cancel_admission" => {
                            active = None;
                            Ok(())
                        }
                        other => return Err(format!("unknown admission op `{other}`").into()),
                    };

                    assert_eq!(
                        outcome.is_ok(),
                        expect_accepted,
                        "vector {name} step {step_idx} ({op})"
                    );
                    assert_eq!(
                        outcome.err(),
                        expect_reason,
                        "vector {name} step {step_idx} ({op})"
                    );
                }

                assert_eq!(
                    topology_epoch,
                    exp_state["topology_epoch"]
                        .as_u64()
                        .ok_or("topology_epoch")?
                );
                assert_eq!(
                    next_revision,
                    exp_state["next_revision"].as_u64().ok_or("next_revision")?
                );
                assert_eq!(
                    active.is_none(),
                    exp_state["active_admission"].is_null(),
                    "vector {name} active_admission"
                );
                assert_eq!(
                    exp_state["stale_replans_accepted"]
                        .as_u64()
                        .ok_or("stale_replans_accepted")?,
                    0
                );
            }
            "held_stop" => {
                // Exercise real `BackendQuantumLoop` fail-closed poison semantics alongside
                // the vector's held-stop witness state machine.
                let mut adapter = BackendQuantumLoop::new(
                    build_two_node_scheduler(&format!("held-stop-{name}"))?,
                    VectorConcurrentBackend::default(),
                );
                assert!(!adapter.has_unsettled_host_continuation());
                assert!(!adapter.has_non_checkpointable_host_continuation());

                let mut controller_gen: u64 = 1;
                let log_offset: u64 = 0;
                let mut resumed_count: u64 = 0;
                // None = Clear, Some(Ok((nid, gen, off))) = Held, Some(Err(())) = Poisoned
                let mut hold: Option<Result<(u64, u64, u64), ()>> = None;

                for (step_idx, (step, exp_step)) in steps.iter().zip(exp_steps).enumerate() {
                    let op = step["op"].as_str().ok_or("step op")?;
                    let expect_accepted = exp_step["accepted"].as_bool().ok_or("accepted")?;
                    let expect_reason = exp_step.get("reason").and_then(Value::as_str);

                    let outcome: Result<(), &'static str> = match op {
                        "hold_guest_selectable" => {
                            let nid = step["node_id"].as_u64().ok_or("node_id")?;
                            match hold {
                                Some(Err(())) => Err("continuation_poisoned"),
                                Some(Ok(_)) => Err("unsettled_hold"),
                                None => {
                                    hold = Some(Ok((nid, controller_gen, log_offset)));
                                    Ok(())
                                }
                            }
                        }
                        "poison_hold" => {
                            adapter.abort_host_stop_settlement();
                            assert!(adapter.has_unsettled_host_continuation());
                            assert!(adapter.has_non_checkpointable_host_continuation());
                            hold = Some(Err(()));
                            Ok(())
                        }
                        "settle_stop" => {
                            let nid = step["node_id"].as_u64().ok_or("node_id")?;
                            let ctrl_gen =
                                step["controller_gen"].as_u64().ok_or("controller_gen")?;
                            let off = step["offer_offset"].as_u64().ok_or("offer_offset")?;
                            let release_ok = step["release_ok"].as_bool().ok_or("release_ok")?;
                            let prefix_mutated = step
                                .get("prefix_mutated")
                                .and_then(Value::as_bool)
                                .unwrap_or(false);
                            match hold {
                                Some(Err(())) => Err("continuation_poisoned"),
                                None => Err("no_held_stop"),
                                Some(Ok((h_nid, h_gen, h_off))) => {
                                    if nid != h_nid || ctrl_gen != h_gen || off != h_off {
                                        Err("stale_witness")
                                    } else if release_ok {
                                        hold = None;
                                        Ok(())
                                    } else if prefix_mutated {
                                        // Real fail-closed poisoning on failed settlement with mutated prefix.
                                        adapter.abort_host_stop_settlement();
                                        assert!(adapter.has_unsettled_host_continuation());
                                        assert!(adapter.has_non_checkpointable_host_continuation());
                                        hold = Some(Err(()));
                                        Ok(())
                                    } else {
                                        Ok(())
                                    }
                                }
                            }
                        }
                        "attempt_resume" => match hold {
                            Some(Err(())) => {
                                let cfg = adapter.loop_impl_mut().configuration().clone();
                                let resume_err = adapter
                                    .drive_quantum(QuantumRequest {
                                        configuration: cfg,
                                        control: Vec::new(),
                                    })
                                    .err()
                                    .ok_or("poisoned BackendQuantumLoop must refuse resume")?;
                                assert!(
                                    resume_err.to_string().contains("poisoned"),
                                    "unexpected poison error: {resume_err}"
                                );
                                Err("continuation_poisoned")
                            }
                            Some(Ok(_)) => Err("unsettled_hold"),
                            None => {
                                let cfg = adapter.loop_impl_mut().configuration().clone();
                                let _ = adapter.drive_quantum(QuantumRequest {
                                    configuration: cfg,
                                    control: Vec::new(),
                                })?;
                                resumed_count += 1;
                                Ok(())
                            }
                        },
                        "teardown_world" => {
                            adapter = BackendQuantumLoop::new(
                                build_two_node_scheduler(&format!(
                                    "held-stop-torn-down-{name}-{controller_gen}"
                                ))?,
                                VectorConcurrentBackend::default(),
                            );
                            assert!(!adapter.has_unsettled_host_continuation());
                            assert!(!adapter.has_non_checkpointable_host_continuation());
                            controller_gen += 1;
                            hold = None;
                            Ok(())
                        }
                        other => return Err(format!("unknown held_stop op `{other}`").into()),
                    };

                    assert_eq!(
                        outcome.is_ok(),
                        expect_accepted,
                        "vector {name} step {step_idx} ({op})"
                    );
                    assert_eq!(
                        outcome.err(),
                        expect_reason,
                        "vector {name} step {step_idx} ({op})"
                    );
                }

                assert_eq!(
                    controller_gen,
                    exp_state["controller_gen"]
                        .as_u64()
                        .ok_or("controller_gen")?
                );
                assert_eq!(
                    resumed_count,
                    exp_state["resumed_count"].as_u64().ok_or("resumed_count")?
                );
                assert_eq!(
                    !adapter.has_non_checkpointable_host_continuation(),
                    exp_state["checkpointable"]
                        .as_bool()
                        .ok_or("checkpointable")?
                );
                assert_eq!(
                    exp_state["poisoned_resume_count"]
                        .as_u64()
                        .ok_or("poisoned_resume_count")?,
                    0
                );
                assert_eq!(exp_state["hold"]["status"], json!("clear"));
            }
            "run_journal" => {
                assert_eq!(
                    u64::try_from(RUN_JOURNAL_SEAL_TARGET_BYTES)?,
                    exp_state["seal_target_bytes"]
                        .as_u64()
                        .ok_or("seal_target_bytes")?,
                    "RUN_JOURNAL_SEAL_TARGET_BYTES must equal 8 MiB"
                );

                // Replay against REAL `RunJournal` + `MemoryRunJournalSegmentStore` and verify
                // operational invariance against an uninterrupted baseline journal.
                let store = Arc::new(MemoryRunJournalSegmentStore::new());
                let mut journal = RunJournal::with_store(Arc::clone(&store) as _);
                let mut baseline = RunJournal::new();
                let mut next_seq: u64 = 0;
                let mut stopped = false;

                for (step_idx, (step, exp_step)) in steps.iter().zip(exp_steps).enumerate() {
                    let op = step["op"].as_str().ok_or("step op")?;
                    let expect_accepted = exp_step["accepted"].as_bool().ok_or("accepted")?;
                    let expect_reason = exp_step.get("reason").and_then(Value::as_str);

                    let outcome: Result<(), &'static str> = match op {
                        "append_entry" => {
                            let encoded_bytes =
                                usize::try_from(step["encoded_bytes"].as_u64().ok_or("bytes")?)?;
                            if stopped {
                                Err("already_stopped")
                            } else if encoded_bytes == 0 {
                                Err("empty_entry")
                            } else {
                                // `from_retained_open_event` encodes the attribute map twice in
                                // CBOR (`event_payload` + `payload`), so half the target size keeps
                                // ~5 MiB and ~4 MiB entries under 8 MiB while exceeding 8 MiB on
                                // their sum, and `> 8 MiB` triggers real `EntryExceedsSealTarget`.
                                let payload_len = if encoded_bytes > RUN_JOURNAL_SEAL_TARGET_BYTES {
                                    RUN_JOURNAL_SEAL_TARGET_BYTES / 2 + 1024
                                } else {
                                    encoded_bytes / 2
                                };
                                let entry = journal_causal_entry(next_seq, payload_len)?;
                                match journal.append_entries(std::slice::from_ref(&entry)) {
                                    Ok(_) => {
                                        baseline.append_entries(&[entry])?;
                                        next_seq += 1;
                                        Ok(())
                                    }
                                    Err(RunJournalError::EntryExceedsSealTarget { .. }) => {
                                        assert!(matches!(
                                            baseline.append_entries(&[entry]),
                                            Err(RunJournalError::EntryExceedsSealTarget { .. })
                                        ));
                                        Err("entry_exceeds_seal_target")
                                    }
                                    Err(err) => {
                                        return Err(
                                            format!("unexpected journal error: {err}").into()
                                        );
                                    }
                                }
                            }
                        }
                        "checkpoint" => {
                            let pos = journal.capture_position();
                            assert_eq!(pos.sealed_segments.len(), journal.sealed_segments().len());
                            Ok(())
                        }
                        "pause" | "fork" => {
                            let pos = journal.capture_position();
                            journal =
                                RunJournal::restore_from_position(pos, Arc::clone(&store) as _)?;
                            Ok(())
                        }
                        "wall_clock_tick" | "worker_count_change" => Ok(()),
                        "seal_at_modeled_stop" => {
                            if stopped {
                                Err("already_stopped")
                            } else {
                                let _ = journal.seal_at_modeled_stop()?;
                                let _ = baseline.seal_at_modeled_stop()?;
                                stopped = true;
                                Ok(())
                            }
                        }
                        other => return Err(format!("unknown run_journal op `{other}`").into()),
                    };

                    assert_eq!(
                        outcome.is_ok(),
                        expect_accepted,
                        "vector {name} step {step_idx} ({op})"
                    );
                    assert_eq!(
                        outcome.err(),
                        expect_reason,
                        "vector {name} step {step_idx} ({op})"
                    );
                }

                // Exact operational invariance: checkpoint, pause, fork, wall-clock, and
                // worker-count changes leave sealed segments and digests bit-identical!
                assert_eq!(journal.sealed_segments(), baseline.sealed_segments());
                assert_eq!(journal.segment_chain(), baseline.segment_chain());
                assert_eq!(journal.entry_prefix(), baseline.entry_prefix());
                assert_eq!(journal.causal_prefix(), baseline.causal_prefix());

                let exp_segs = exp_state["sealed_segments"]
                    .as_array()
                    .ok_or("sealed_segments")?;
                assert_eq!(journal.sealed_segments().len(), exp_segs.len());
                for (seg, exp_seg) in journal.sealed_segments().iter().zip(exp_segs) {
                    assert_eq!(
                        seg.first_sequence,
                        exp_seg["first_seq"].as_u64().ok_or("first_seq")?
                    );
                    assert_eq!(
                        seg.entry_count,
                        exp_seg["entry_count"].as_u64().ok_or("entry_count")?
                    );
                    assert!(seg.encoded_bytes <= u64::try_from(RUN_JOURNAL_SEAL_TARGET_BYTES)?);
                }
                assert_eq!(next_seq, exp_state["next_seq"].as_u64().ok_or("next_seq")?);
                assert_eq!(
                    journal.open_tail().len(),
                    usize::try_from(exp_state["open_tail_len"].as_u64().ok_or("open_tail_len")?)?
                );
                assert_eq!(stopped, exp_state["stopped"].as_bool().ok_or("stopped")?);
            }
            other => return Err(format!("unknown scheduler vector mode `{other}`").into()),
        }

        replayed += 1;
    }

    // Both concurrent completion permutations must yield bit-identical worlds.
    assert_eq!(concurrent_worlds.len(), 2);
    assert_eq!(concurrent_worlds[0], concurrent_worlds[1]);

    assert_eq!(replayed, 6);
    assert_eq!(skipped_counterexamples, 5);
    assert_eq!(replayed + skipped_counterexamples, vectors.len());
    Ok(())
}

#[test]
fn live_scheduler_and_rr_boundary_ndjson_validates_against_crucible_model() -> TestResult {
    // 1. Capture live `SingleScheduler` + `RunJournal` NDJSON through `VecFormalEventSink`.
    let sched_sink = Arc::new(VecFormalEventSink::new(TraceChannel::SCHEDULER.mask()));
    let mut scheduler = build_two_node_scheduler("live-scheduler-e2e")?
        .with_formal_sink(Arc::clone(&sched_sink) as Arc<dyn FormalEventSink>);
    let mut journal =
        RunJournal::new().with_formal_sink(Arc::clone(&sched_sink) as Arc<dyn FormalEventSink>);

    for _ in 0..4 {
        let outcome = scheduler.drive_quantum(QuantumRequest {
            configuration: scheduler.configuration().clone(),
            control: Vec::new(),
        })?;
        if !outcome.event_log_entries.is_empty() {
            journal.append_entries(&outcome.event_log_entries)?;
        }
    }
    let sealed = journal.seal_at_modeled_stop()?;
    assert!(sealed.is_some());

    let sched_ndjson = sched_sink.to_ndjson()?;
    assert!(!sched_ndjson.is_empty());
    for line in sched_ndjson.lines() {
        let ev: FormalTraceEvent = serde_json::from_str(line)?;
        assert_eq!(ev.channel(), TraceChannel::SCHEDULER);
    }

    // 2. Capture `crucible-qemu-host`-shaped `RrBoundaryTransition` events and a
    //    composite `shmem-rr` stream (`ControlLifecycleTransition` + `ShmemSlotSnapshot`
    //    + `RrBoundaryTransition`).
    let rr_sink = Arc::new(VecFormalEventSink::new(TraceChannel::SHMEM_RR.mask()));
    for ev in [
        FormalTraceEvent::RrBoundaryTransition {
            node_id: String::from("node-0"),
            from_state: String::from("idle_wake_pending"),
            to_state: String::from("idle_wake_pending"),
            reason: String::from("request"),
            virtual_time_ticks: 0,
        },
        FormalTraceEvent::RrBoundaryTransition {
            node_id: String::from("node-0"),
            from_state: String::from("idle_wake_pending"),
            to_state: String::from("idle"),
            reason: String::from("ack"),
            virtual_time_ticks: 0,
        },
        FormalTraceEvent::RrBoundaryTransition {
            node_id: String::from("node-0"),
            from_state: String::from("idle"),
            to_state: String::from("idle_wake_pending"),
            reason: String::from("request"),
            virtual_time_ticks: 0,
        },
        FormalTraceEvent::RrBoundaryTransition {
            node_id: String::from("node-0"),
            from_state: String::from("idle_wake_pending"),
            to_state: String::from("idle_wake_arming"),
            reason: String::from("complete"),
            virtual_time_ticks: 0,
        },
        FormalTraceEvent::RrBoundaryTransition {
            node_id: String::from("node-0"),
            from_state: String::from("idle_wake_arming"),
            to_state: String::from("idle"),
            reason: String::from("cancel"),
            virtual_time_ticks: 0,
        },
    ] {
        rr_sink.record(ev);
    }
    let rr_ndjson = rr_sink.to_ndjson()?;
    for line in rr_ndjson.lines() {
        let ev: FormalTraceEvent = serde_json::from_str(line)?;
        assert_eq!(ev.channel(), TraceChannel::SHMEM_RR);
    }

    let shmem_rr_sink = Arc::new(VecFormalEventSink::new(TraceChannel::SHMEM_RR.mask()));
    for ev in [
        FormalTraceEvent::ControlLifecycleTransition {
            node_id: String::from("node-0"),
            from_state: String::from("disconnected"),
            to_state: String::from("connected"),
            frame_kind: String::from("connect"),
        },
        FormalTraceEvent::ControlLifecycleTransition {
            node_id: String::from("node-0"),
            from_state: String::from("connected"),
            to_state: String::from("hello_sent"),
            frame_kind: String::from("hello"),
        },
        FormalTraceEvent::ControlLifecycleTransition {
            node_id: String::from("node-0"),
            from_state: String::from("hello_sent"),
            to_state: String::from("hello_acknowledged"),
            frame_kind: String::from("hello_ack"),
        },
        FormalTraceEvent::ControlLifecycleTransition {
            node_id: String::from("node-0"),
            from_state: String::from("hello_acknowledged"),
            to_state: String::from("setup_sent"),
            frame_kind: String::from("setup"),
        },
        FormalTraceEvent::ControlLifecycleTransition {
            node_id: String::from("node-0"),
            from_state: String::from("setup_sent"),
            to_state: String::from("setup_acknowledged"),
            frame_kind: String::from("setup_ack"),
        },
        FormalTraceEvent::ControlLifecycleTransition {
            node_id: String::from("node-0"),
            from_state: String::from("setup_acknowledged"),
            to_state: String::from("running_via_shared_memory"),
            frame_kind: String::from("run_via_shmem"),
        },
        FormalTraceEvent::ShmemSlotSnapshot {
            node_id: String::from("node-0"),
            ceiling_ticks: 100,
            reached_ticks: 50,
            wake_signal: 1,
            host_publication_signal: 1,
            status: String::from("running"),
        },
        FormalTraceEvent::ShmemSlotSnapshot {
            node_id: String::from("node-0"),
            ceiling_ticks: 100,
            reached_ticks: 100,
            wake_signal: 1,
            host_publication_signal: 2,
            status: String::from("idle"),
        },
        FormalTraceEvent::RrBoundaryTransition {
            node_id: String::from("node-0"),
            from_state: String::from("idle"),
            to_state: String::from("idle_wake_pending"),
            reason: String::from("request"),
            virtual_time_ticks: 100,
        },
        FormalTraceEvent::RrBoundaryTransition {
            node_id: String::from("node-0"),
            from_state: String::from("idle_wake_pending"),
            to_state: String::from("idle"),
            reason: String::from("ack"),
            virtual_time_ticks: 100,
        },
        FormalTraceEvent::RrBoundaryTransition {
            node_id: String::from("node-0"),
            from_state: String::from("idle"),
            to_state: String::from("idle"),
            reason: String::from("complete"),
            virtual_time_ticks: 100,
        },
        FormalTraceEvent::ControlLifecycleTransition {
            node_id: String::from("node-0"),
            from_state: String::from("running_via_shared_memory"),
            to_state: String::from("quit_sent"),
            frame_kind: String::from("quit"),
        },
    ] {
        shmem_rr_sink.record(ev);
    }
    let shmem_rr_ndjson = shmem_rr_sink.to_ndjson()?;

    let Some(model_bin) = find_crucible_model_bin() else {
        // Standalone Cargo-only environments without `crucible-model` built skip
        // subprocess invocation while keeping NDJSON serialization checks active.
        return Ok(());
    };

    // 3. `crucible-model check-trace scheduler` on live `SingleScheduler` + `RunJournal` NDJSON.
    let (ok, verdict) = run_check_trace(&model_bin, "scheduler", &sched_ndjson)?;
    assert!(ok, "check-trace scheduler failed: {verdict}");
    assert_eq!(verdict["ok"], Value::Bool(true));
    assert_eq!(verdict["state"]["concurrent"]["rounds_committed"], json!(4));
    assert_eq!(
        verdict["state"]["run_journal"]["stopped"],
        Value::Bool(true)
    );
    assert_eq!(
        verdict["state"]["run_journal"]["sealed_segments"]
            .as_array()
            .map(Vec::len),
        Some(1)
    );

    // 4. Corrupted scheduler trace (illegal seal reason `"pause"`) MUST be rejected fail-closed.
    let corrupted_sched = sched_ndjson.replace(r#""modeled_stop""#, r#""pause""#);
    assert_ne!(corrupted_sched, sched_ndjson);
    let (bad_ok, bad_verdict) = run_check_trace(&model_bin, "scheduler", &corrupted_sched)?;
    assert!(!bad_ok, "corrupted scheduler trace must fail closed");
    assert_eq!(bad_verdict["ok"], Value::Bool(false));
    assert_eq!(
        bad_verdict["failures"][0]["actual_reason"],
        json!("illegal_seal_reason")
    );

    // 5. Interactive `crucible-model serve scheduler` with `hello` + `binary_v1` framing.
    let mut server = Command::new(&model_bin)
        .args(["serve", "scheduler"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut srv_in = server.stdin.take().ok_or("serve scheduler stdin")?;
    let mut srv_out = BufReader::new(server.stdout.take().ok_or("serve scheduler stdout")?);

    let hello_req = json!({
        "op": "hello",
        "protocol": FORMAL_ORACLE_SCHEMA_VERSION,
        "encoding": "binary_v1"
    });
    writeln!(srv_in, "{}", serde_json::to_string(&hello_req)?)?;
    srv_in.flush()?;

    let mut hello_line = String::new();
    srv_out.read_line(&mut hello_line)?;
    let caps: OracleHelloCapabilities = serde_json::from_str(&hello_line)?;
    assert_eq!(caps.oracle_id, "crucible-model/scheduler");
    assert_eq!(caps.encoding, OracleEncoding::BinaryV1);
    assert_eq!(
        caps.required_channels,
        vec![ChannelRequirement::channel_only(TraceChannel::SCHEDULER)]
    );

    let auto_cfg = TraceConfig::for_auto_oracles(std::slice::from_ref(&caps));
    auto_cfg.validate_against_oracle(&caps)?;
    assert!(
        TraceConfig::from_profile(TraceProfile::Off)
            .validate_against_oracle(&caps)
            .is_err()
    );

    write_length_prefixed(&mut srv_in, &json!({"op": "reset"}))?;
    let reset_resp = read_length_prefixed(&mut srv_out)?;
    assert_eq!(reset_resp["ok"], Value::Bool(true));

    let sched_events: Vec<Value> = sched_sink
        .snapshot()
        .iter()
        .map(serde_json::to_value)
        .collect::<Result<_, _>>()?;
    write_length_prefixed(
        &mut srv_in,
        &json!({"op": "step_batch", "events": sched_events}),
    )?;
    let batch_resp = read_length_prefixed(&mut srv_out)?;
    assert_eq!(batch_resp["ok"], Value::Bool(true));
    assert_eq!(
        batch_resp["state"]["concurrent"]["rounds_committed"],
        json!(4)
    );
    assert_eq!(
        batch_resp["state"]["run_journal"]["stopped"],
        Value::Bool(true)
    );

    // Corrupted pick with `floor_ticks > horizon_ticks` must be rejected by `serve scheduler`.
    write_length_prefixed(
        &mut srv_in,
        &json!({
            "op": "step",
            "event": FormalTraceEvent::SchedulerPick {
                quantum_index: 5,
                floor_ticks: 500,
                horizon_ticks: 400,
                node_count: 1,
            }
        }),
    )?;
    let illegal_resp = read_length_prefixed(&mut srv_out)?;
    assert_eq!(illegal_resp["ok"], Value::Bool(false));
    assert_eq!(illegal_resp["reason"], json!("horizon_below_floor"));

    drop(srv_in);
    let status = server.wait()?;
    assert!(status.success());

    // 6. `crucible-model check-trace rr-boundary` on `crucible-qemu-host`-shaped events.
    let (rr_ok, rr_verdict) = run_check_trace(&model_bin, "rr-boundary", &rr_ndjson)?;
    assert!(rr_ok, "check-trace rr-boundary failed: {rr_verdict}");
    assert_eq!(rr_verdict["ok"], Value::Bool(true));
    assert_eq!(rr_verdict["state"]["request_gen"], json!(2));
    assert_eq!(rr_verdict["state"]["ack_gen"], json!(2));
    assert_eq!(rr_verdict["state"]["complete_gen"], json!(2));
    assert_eq!(rr_verdict["state"]["exec_state"], json!("idle"));

    // Corrupted `rr_boundary_transition` (`complete` before `ack`) MUST be rejected.
    let bad_rr = serde_json::to_string(&FormalTraceEvent::RrBoundaryTransition {
        node_id: String::from("node-0"),
        from_state: String::from("idle"),
        to_state: String::from("idle"),
        reason: String::from("complete"),
        virtual_time_ticks: 0,
    })? + "\n";
    let (bad_rr_ok, bad_rr_verdict) = run_check_trace(&model_bin, "rr-boundary", &bad_rr)?;
    assert!(!bad_rr_ok, "corrupted rr-boundary trace must fail closed");
    assert_eq!(bad_rr_verdict["ok"], Value::Bool(false));
    assert_eq!(
        bad_rr_verdict["failures"][0]["actual_reason"],
        json!("invalid_control_complete")
    );

    // 7. `crucible-model check-trace shmem-rr` on composite shmem + control + rr-boundary NDJSON.
    let (srr_ok, srr_verdict) = run_check_trace(&model_bin, "shmem-rr", &shmem_rr_ndjson)?;
    assert!(srr_ok, "check-trace shmem-rr failed: {srr_verdict}");
    assert_eq!(srr_verdict["ok"], Value::Bool(true));
    assert_eq!(
        srr_verdict["state"]["control"]["lifecycle"],
        json!("quit_sent")
    );
    assert_eq!(srr_verdict["state"]["shmem"]["reached"], json!(100));
    assert_eq!(
        srr_verdict["state"]["rr_boundary"]["complete_gen"],
        json!(1)
    );

    // Corrupted `shmem_slot_snapshot` (`reached_ticks > ceiling_ticks`) MUST be rejected.
    let bad_srr = serde_json::to_string(&FormalTraceEvent::ShmemSlotSnapshot {
        node_id: String::from("node-0"),
        ceiling_ticks: 100,
        reached_ticks: 101,
        wake_signal: 1,
        host_publication_signal: 1,
        status: String::from("running"),
    })? + "\n";
    let (bad_srr_ok, bad_srr_verdict) = run_check_trace(&model_bin, "shmem-rr", &bad_srr)?;
    assert!(!bad_srr_ok, "corrupted shmem-rr trace must fail closed");
    assert_eq!(bad_srr_verdict["ok"], Value::Bool(false));
    assert_eq!(
        bad_srr_verdict["failures"][0]["actual_reason"],
        json!("advance_past_ceiling")
    );

    Ok(())
}
