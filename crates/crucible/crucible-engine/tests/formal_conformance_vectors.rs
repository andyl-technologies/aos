//! Conformance test suite replaying checked-in Lean 4 formal model vectors from
//! `formal/crucible/vectors/` against the Rust production implementations and
//! validating live `WorldActivationBarrier` NDJSON traces directly against
//! `crucible-model check-trace` and `crucible-model serve`.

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
use crucible_engine::scheduler::{ScheduledEventKey, SharedTimelineKey};
use crucible_engine::{NodeId, SchedulerNodeId, SchedulingNodeKind, SimInstant};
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
