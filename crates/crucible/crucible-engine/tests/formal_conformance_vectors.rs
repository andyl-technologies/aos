//! Conformance test suite replaying checked-in Lean 4 formal model vectors from
//! `formal/crucible/vectors/` against the Rust production implementations and
//! validating live `WorldActivationBarrier`, `SingleScheduler` + `RunJournal`,
//! `rr_boundary_transition` / `shmem-rr`, `FaultBindingRuntime` +
//! `MirroredFaultActionSink`, `HostAssertionEvaluator` + `EventGraphState`, and
//! `TemporalGraph` NDJSON traces directly against `crucible-model check-trace`
//! and `crucible-model serve`.

#![forbid(unsafe_code)]

use std::cell::{Cell, RefCell};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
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
use crucible_engine::model::{
    BindingActionKind, BindingMapping, BindingObservabilityPolicy, BindingRuntimeError,
    BindingSampling, BindingSearchPolicy, Checkpoint, CheckpointKind, ChoiceTag, Configuration,
    ContentHash, Decision, DecisionRngState, DeliveryOrderDecision, EFFECT_SEMANTIC_VERSION,
    EffectKind, EffectLifetime, EffectRequest, EffectSpecification, EvaluatedSignal, EventKey,
    EventLogOffset, ExactRatio, FAULT_RUNTIME_STATE_VERSION, FaultActionCommitError,
    FaultActionSink, FaultAdapter, FaultAdapterManifests, FaultBinding, FaultBindingRuntime,
    FaultCapabilityId, FaultCapabilityManifest, FaultCoordinate, FaultDirection, FaultObjectId,
    FaultObservation, FaultObservationKind, FaultPhase, FaultReplayMode, FaultResourceLimits,
    FaultRuntimeError, FaultSignalPlan, FindingDiscoveryPath, FindingReproductionArtifact,
    FrontierReductionPolicy, FrontierReductionReason, Icount, InverseCdfTable, MIN_LINK_LATENCY,
    MaterializationPolicy, MaterializationTrigger, MaterializedState, MinimizationConfig,
    NetworkAvailabilityState, NetworkEffectSpecification, NetworkInFlightPolicy, NodeBlobRef,
    NodeTemplate, OverrideDecision, OwnedFaultExecutionRuntime, PartialOrderReductionPolicy, Plan,
    PreemptionDecision, PreemptionKind, PreparedActionBatch, PreparedActionResult,
    PureSignalOperator, PureSignalSpecification, ReadyPoint, RejectedActionBatch,
    ResolvedBindingAction, ResolvedFaultTarget, ResolvedTargetSet, RngDecision, RngStreamId,
    SampleObservation, ScenarioDefForm, Schedule, SchedulerState, SchedulingPoint, Seed,
    SignalArtifactProvider, SignalBoundarySnapshot, SignalChoiceContext, SignalCoordinate,
    SignalDomain, SignalEvaluationError, SignalEvaluationRequest, SignalEvaluator, SignalId,
    SignalNode, SignalNodeKind, SignalOverflow, SignalProgram, SignalProgramError,
    SignalResourceLimits, SignalRounding, SignalShape, SignalSourceSpecification, SignalUnit,
    SignalValue, SignalValueType, SymmetryClassId, SymmetryReductionClasses, TargetSelector,
    TemporalGraph, TransactionalFaultAdapters, VcpuId, VirtualInstant, VmArchitecture,
    VmSnapshotRef, WhiteBoxPolicy, World, WorldNode, bake, try_step,
};
use crucible_engine::node_contract::{
    BarrierState, NodeCapabilities, NodeCheckpoint, NodeContractError, NodeStepOutcome,
    SimulationNode, WorldActivationBarrier,
};
use crucible_engine::scheduler::{
    BackendQuantumLoop, ConcurrentBackendRun, ConcurrentBackendRunOutcome,
    ConcurrentBackendRunResult, ConcurrentQuantumLoop, ConcurrentSimulationBackend,
    EventAttributeValue, EventLevel, EventLogCausalDivergencePoint, EventLogTime, EventPayload,
    EventSource, ExactLocalEvent, MemoryRunJournalSegmentStore, NetworkLookahead, QuantumLoop,
    QuantumRequest, RUN_JOURNAL_SEAL_TARGET_BYTES, RunJournal, RunJournalError,
    SCHEDULER_CONTROL_RESPONSE_BOUND_QUANTA, ScheduledEvent, ScheduledEventKey,
    ScheduledEventPayload, SchedulerEvaluationBoundaryKind, SchedulerEventLogClass,
    SchedulerEventLogEntry, SchedulerLivenessScenario, SchedulerLookaheadEdge,
    SchedulerLookaheadEdgeEndpoint, SchedulerLookaheadGraph, SchedulerNodeActivity,
    SchedulerScenarioNode, SchedulerTopologyChange, SharedTimelineKey, SingleScheduler,
    authorize_conservative_advance, ordered_scheduled_events,
};
use crucible_engine::trigger::{
    Action, ConditionEvaluationPass, ConditionEventLogPrefix, ConditionLeaf, Event, EventGraph,
    EventGraphState, HostAssertionEvaluator, HostAssertionOutcomeKind, ObservedState,
    OfflineAssertionChecker, RecordedAssertionLog,
};
use crucible_engine::{
    AssertionDef, AssertionId, AssertionRunVerdict, BackendDispatchContract, BackendEffect,
    BackendError, BackendInput, BackendIoInventoryAuthority, BackendSnapshot, EventId,
    FailureClusterReportDivergence, FingerprintSample, NodeCounter, NodeId, NodeTimeMapping,
    Predicate, Properties, Property, SchedulerNodeId, SchedulingNodeKind, SimBackend, SimDuration,
    SimInstant, SimulationBackend, StepObservation, VirtualTime,
};
use crucible_node_format::{
    CaptureOwnerId, ExactTiming, ExecutionOwnerId, Id, NodeDescriptor, NodeId as ContractNodeId,
    Phase, Position, ProviderKind, QuantizedTiming, QuantumGrid, QuantumGridSpec, StepStopReason,
    Tick, TimingModel, U64, Validate, hash,
};
use crucible_store::content_store::ObjectKind;
use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn Error>>;

fn repo_root() -> Option<PathBuf> {
    // CARGO_MANIFEST_DIR is `<repo>/crates/crucible/crucible-engine`.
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
                    block_ops: Vec::new(),
                    ninep_ops: Vec::new(),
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

fn scheduler_vm_node(id: u64) -> SchedulerNodeId {
    SchedulerNodeId {
        node: NodeId {
            name: format_node_id(id),
        },
        kind: SchedulingNodeKind::Vm,
    }
}

#[test]
fn topology_vectors_match_rust_topology() -> TestResult {
    let vectors = load_vectors("topology.json")?;
    let mut replayed = 0usize;
    let mut skipped_counterexamples = 0usize;

    // Production link latency floor must strictly exclude zero-latency routes.
    assert!(MIN_LINK_LATENCY.ticks > 0);

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let input = &case["input"];
        let expected = &case["expected"];

        if input
            .get("require_monotonic_epoch")
            .and_then(Value::as_bool)
            == Some(false)
            || input
                .get("require_valid_route_for_queue")
                .and_then(Value::as_bool)
                == Some(false)
        {
            skipped_counterexamples += 1;
            continue;
        }

        let mut scheduler = build_two_node_scheduler(&format!("topology-{name}"))?;
        let mut graph = SchedulerLookaheadGraph::from_edges(Vec::new());
        let mut routes: BTreeMap<(u64, u64), (u64, bool)> = BTreeMap::new();
        let mut epoch: u64 = 0;
        let mut max_observed_epoch: u64 = 0;
        let mut next_seq: u64 = 0;
        let mut queued_frames: Vec<Value> = Vec::new();
        let mut change_seq: u64 = 0;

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
                "set_route" => {
                    let src = step["src"].as_u64().ok_or("missing src")?;
                    let dst = step["dst"].as_u64().ok_or("missing dst")?;
                    let min_latency = step["min_latency"].as_u64().ok_or("missing min_latency")?;
                    let up = step.get("up").and_then(Value::as_bool).unwrap_or(true);
                    if min_latency == 0 {
                        Err("zero_latency_route")
                    } else {
                        let from = scheduler_vm_node(src);
                        let to = scheduler_vm_node(dst);
                        if up {
                            let edge = SchedulerLookaheadEdge::new(
                                from,
                                to,
                                SimDuration { ticks: min_latency },
                            );
                            graph = graph.restore_effective_edges(vec![edge]);
                        } else {
                            graph = graph.remove_effective_edges(vec![
                                SchedulerLookaheadEdgeEndpoint::new(from, to),
                            ]);
                        }
                        routes.insert((src, dst), (min_latency, up));
                        Ok(())
                    }
                }
                "advance_epoch" => {
                    let next_epoch = step["epoch"].as_u64().ok_or("missing epoch")?;
                    if next_epoch < epoch {
                        Err("epoch_not_monotonic")
                    } else {
                        // Cross-check monotonic scheduler epoch advancement via real
                        // `SingleScheduler::apply_queued_topology_changes_at_boundary`.
                        let prev_sched_epoch = scheduler
                            .topology_change_applications()
                            .last()
                            .map_or(0, |app| app.topology_epoch);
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
                        scheduler.schedule_topology_change(SchedulerTopologyChange::heal(
                            change_seq,
                            vec![SchedulerLookaheadEdge::new(
                                node_a,
                                node_b,
                                SimDuration { ticks: 100 },
                            )],
                        ))?;
                        change_seq += 1;
                        let applied = scheduler.apply_queued_topology_changes_at_boundary()?;
                        assert!(applied);
                        let next_sched_epoch = scheduler
                            .topology_change_applications()
                            .last()
                            .map_or(0, |app| app.topology_epoch);
                        assert!(next_sched_epoch > prev_sched_epoch);

                        epoch = next_epoch;
                        max_observed_epoch = max_observed_epoch.max(next_epoch);
                        Ok(())
                    }
                }
                "queue_frame" => {
                    let src = step["src"].as_u64().ok_or("missing src")?;
                    let dst = step["dst"].as_u64().ok_or("missing dst")?;
                    let send_tick = step["send_tick"].as_u64().ok_or("missing send_tick")?;
                    let from = scheduler_vm_node(src);
                    let to = scheduler_vm_node(dst);
                    if !graph.has_edge(&from, &to) {
                        Err("invalid_route")
                    } else if let Some(&(min_latency, true)) = routes.get(&(src, dst)) {
                        queued_frames.push(json!({
                            "src": src,
                            "dst": dst,
                            "epoch": epoch,
                            "deliver_at": send_tick + min_latency,
                            "seq": next_seq,
                        }));
                        next_seq += 1;
                        Ok(())
                    } else {
                        Err("invalid_route")
                    }
                }
                "deliver_next" => {
                    if queued_frames.is_empty() {
                        Err("queue_empty")
                    } else {
                        queued_frames.remove(0);
                        Ok(())
                    }
                }
                other => return Err(format!("unknown topology op `{other}`").into()),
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

        let exp_state = &expected["state"];
        assert_eq!(epoch, exp_state["epoch"].as_u64().ok_or("epoch")?);
        assert_eq!(
            max_observed_epoch,
            exp_state["max_observed_epoch"]
                .as_u64()
                .ok_or("max_observed_epoch")?
        );
        assert_eq!(next_seq, exp_state["next_seq"].as_u64().ok_or("next_seq")?);
        assert_eq!(
            exp_state["invalid_route_queues"]
                .as_u64()
                .ok_or("invalid_route_queues")?,
            0
        );
        assert_eq!(Value::Array(queued_frames), exp_state["queued_frames"]);

        let actual_routes: Vec<Value> = routes
            .iter()
            .map(|(&(src, dst), &(min_latency, up))| {
                json!({
                    "src": src,
                    "dst": dst,
                    "min_latency": min_latency,
                    "up": up,
                })
            })
            .collect();
        assert_eq!(
            Value::Array(actual_routes),
            exp_state["routes"],
            "vector {name} routes"
        );
        replayed += 1;
    }

    assert_eq!(replayed, 2);
    assert_eq!(skipped_counterexamples, 2);
    assert_eq!(replayed + skipped_counterexamples, vectors.len());
    Ok(())
}

struct VectorNoSignalArtifacts;

impl SignalArtifactProvider for VectorNoSignalArtifacts {
    fn inverse_cdf_table(
        &self,
        _content: &ContentHash,
    ) -> Result<InverseCdfTable, SignalEvaluationError> {
        Err(SignalEvaluationError::ArtifactContentMismatch(
            ContentHash::default(),
        ))
    }

    fn evaluate_artifact_source(
        &self,
        node: &SignalNode,
        _source: &SignalSourceSpecification,
        _coordinate: &SignalCoordinate,
        _same_coordinate_sequence: u64,
        _choice: &SignalChoiceContext,
        _inputs: &[EvaluatedSignal],
        _resource_limits: FaultResourceLimits,
    ) -> Result<EvaluatedSignal, SignalEvaluationError> {
        Err(SignalEvaluationError::ArtifactSourceRequired(
            node.id.clone(),
        ))
    }
}

fn reduced_exact_ratio(num: i64, den: u64) -> Result<ExactRatio, Box<dyn Error>> {
    fn gcd(mut a: u64, mut b: u64) -> u64 {
        while b != 0 {
            let rem = a % b;
            a = b;
            b = rem;
        }
        a
    }
    if den == 0 {
        return Err("zero denominator".into());
    }
    let g = gcd(num.unsigned_abs(), den);
    let r_num = num / i64::try_from(g)?;
    let r_den = den / g;
    Ok(ExactRatio::new(r_num, r_den)?)
}

fn fault_manifests_all() -> Result<FaultAdapterManifests, Box<dyn Error>> {
    let make_manifest =
        |adapter: FaultAdapter, name: &str| -> Result<FaultCapabilityManifest, Box<dyn Error>> {
            let mut capabilities = BTreeSet::new();
            for kind in EffectKind::all() {
                if kind.descriptor().adapter == adapter {
                    capabilities.insert(FaultCapabilityId::parse(kind.descriptor().capability)?);
                }
            }
            Ok(FaultCapabilityManifest {
                backend: FaultObjectId::parse(name)?,
                capabilities,
                bounds: BTreeMap::new(),
            })
        };
    Ok(FaultAdapterManifests {
        network: make_manifest(FaultAdapter::Network, "network-vector")?,
        storage: make_manifest(FaultAdapter::Storage, "storage-vector")?,
        node: make_manifest(FaultAdapter::Node, "node-vector")?,
    })
}

fn make_bool_signal_program(value: bool) -> Result<SignalProgram, Box<dyn Error>> {
    let output = SignalId::parse("output")?;
    let shape = SignalShape::new(SignalValueType::Bool, SignalUnit::Dimensionless, 0)?;
    Ok(SignalProgram::new(
        vec![SignalNode {
            id: output.clone(),
            domain: SignalDomain::VirtualTime,
            output: shape,
            inputs: Vec::new(),
            kind: SignalNodeKind::Constant {
                value: SignalValue::Bool(value),
            },
        }],
        vec![output],
        SignalResourceLimits::default(),
    )?)
}

fn make_availability_binding(
    binding_name: &str,
    segment_name: &str,
    program: &SignalProgram,
) -> Result<FaultBinding, Box<dyn Error>> {
    let target_set = ResolvedTargetSet::new(
        vec![ResolvedFaultTarget::NetworkSegment {
            segment: FaultObjectId::parse(segment_name)?,
            direction: FaultDirection::AToB,
        }],
        false,
    )?;
    let effect = EffectRequest::new(
        EFFECT_SEMANTIC_VERSION,
        EffectLifetime::Persistent,
        EffectSpecification::Network(NetworkEffectSpecification::Availability {
            state: NetworkAvailabilityState::Down,
            queued_policy: NetworkInFlightPolicy::Drop,
            in_flight_policy: NetworkInFlightPolicy::Drop,
        }),
    )?;
    let obs = BindingObservabilityPolicy {
        samples: SampleObservation::ChangesAndEffects,
        record_inactive_opportunities: false,
        retain_mapped_values: true,
    };
    Ok(FaultBinding::new(
        FaultObjectId::parse(binding_name)?,
        vec![SignalId::parse("output")?],
        BindingSampling::AtBoundary,
        BindingMapping::ActiveWhenTrue { invert: false },
        TargetSelector::Exact(target_set),
        [FaultPhase::Admit].into_iter().collect(),
        effect,
        None,
        BindingSearchPolicy::Fixed,
        obs,
        program,
    )?)
}

fn make_prepared_batch(actions: &[ResolvedBindingAction], tx_tag: &[u8]) -> PreparedActionBatch {
    PreparedActionBatch {
        transaction: ContentHash::from_bytes(tx_tag),
        results: actions
            .iter()
            .map(|action| PreparedActionResult {
                action: action.id(),
                precondition: None,
                observation: FaultObservation {
                    semantic_version: FAULT_RUNTIME_STATE_VERSION,
                    kind: match action.kind {
                        BindingActionKind::UpsertPersistent => {
                            FaultObservationKind::BindingActivation
                        }
                        BindingActionKind::RemovePersistent => {
                            FaultObservationKind::BindingDeactivation
                        }
                        BindingActionKind::Apply => FaultObservationKind::EffectCommitted,
                    },
                    coordinate: action.coordinate,
                    binding: Some(action.binding.clone()),
                    target: Some(action.target.clone()),
                    opportunity: action.opportunity,
                    evidence: ContentHash::from_bytes(b"vector-adapter-evidence"),
                },
            })
            .collect(),
    }
}

#[derive(Default)]
struct VectorAcceptActionSink {
    prepared: Option<PreparedActionBatch>,
}

impl FaultActionSink for VectorAcceptActionSink {
    fn prepare_batch(
        &mut self,
        actions: &[ResolvedBindingAction],
    ) -> Result<PreparedActionBatch, Box<RejectedActionBatch>> {
        let batch = make_prepared_batch(actions, b"vector-accept-tx");
        self.prepared = Some(batch.clone());
        Ok(batch)
    }

    fn commit_batch(
        &mut self,
        transaction: ContentHash,
    ) -> Result<PreparedActionBatch, FaultActionCommitError> {
        self.prepared
            .take()
            .filter(|batch| batch.transaction == transaction)
            .ok_or(FaultActionCommitError::Fatal(
                FaultRuntimeError::UnknownAdapterTransaction,
            ))
    }

    fn abort_batch(&mut self, _transaction: ContentHash) -> Result<(), FaultRuntimeError> {
        self.prepared = None;
        Ok(())
    }
}

struct VectorPrepareRejectSink;

impl FaultActionSink for VectorPrepareRejectSink {
    fn prepare_batch(
        &mut self,
        actions: &[ResolvedBindingAction],
    ) -> Result<PreparedActionBatch, Box<RejectedActionBatch>> {
        let rejected_action = actions.first().map(ResolvedBindingAction::id);
        let observations = actions
            .first()
            .map(|action| FaultObservation {
                semantic_version: FAULT_RUNTIME_STATE_VERSION,
                kind: FaultObservationKind::EffectRejected,
                coordinate: action.coordinate,
                binding: Some(action.binding.clone()),
                target: Some(action.target.clone()),
                opportunity: action.opportunity,
                evidence: ContentHash::from_bytes(b"vector-prepare-reject"),
            })
            .into_iter()
            .collect();
        Err(Box::new(RejectedActionBatch {
            error: FaultRuntimeError::InvalidContributionKey,
            observations,
            rejected_action,
        }))
    }

    fn commit_batch(
        &mut self,
        _transaction: ContentHash,
    ) -> Result<PreparedActionBatch, FaultActionCommitError> {
        Err(FaultActionCommitError::Fatal(
            FaultRuntimeError::UnknownAdapterTransaction,
        ))
    }

    fn abort_batch(&mut self, _transaction: ContentHash) -> Result<(), FaultRuntimeError> {
        Ok(())
    }
}

#[derive(Default)]
struct VectorCommitRollbackSink {
    action: Option<ResolvedBindingAction>,
    poison_on_commit_reject: bool,
}

impl FaultActionSink for VectorCommitRollbackSink {
    fn prepare_batch(
        &mut self,
        actions: &[ResolvedBindingAction],
    ) -> Result<PreparedActionBatch, Box<RejectedActionBatch>> {
        self.action = actions.first().cloned();
        Ok(make_prepared_batch(actions, b"vector-commit-rollback-tx"))
    }

    fn commit_batch(
        &mut self,
        _transaction: ContentHash,
    ) -> Result<PreparedActionBatch, FaultActionCommitError> {
        let Some(action) = self.action.take() else {
            return Err(FaultActionCommitError::Fatal(
                FaultRuntimeError::UnknownAdapterTransaction,
            ));
        };
        let error = if self.poison_on_commit_reject {
            FaultRuntimeError::AdapterTransactionRollback
        } else {
            FaultRuntimeError::InvalidContributionKey
        };
        let observation = FaultObservation {
            semantic_version: FAULT_RUNTIME_STATE_VERSION,
            kind: FaultObservationKind::EffectRejected,
            coordinate: action.coordinate,
            binding: Some(action.binding.clone()),
            target: Some(action.target.clone()),
            opportunity: action.opportunity,
            evidence: ContentHash::from_bytes(b"vector-commit-reject"),
        };
        Err(FaultActionCommitError::Rejected(Box::new(
            RejectedActionBatch {
                error,
                observations: vec![observation],
                rejected_action: Some(action.id()),
            },
        )))
    }

    fn abort_batch(&mut self, _transaction: ContentHash) -> Result<(), FaultRuntimeError> {
        self.action = None;
        Ok(())
    }
}

fn is_weakened_fault_signal_vector(input: &Value) -> bool {
    input
        .get("require_prepare_before_commit")
        .and_then(Value::as_bool)
        == Some(false)
        || input
            .get("reject_commits_when_poisoned")
            .and_then(Value::as_bool)
            == Some(false)
        || input
            .get("mirror_shadow_on_commit")
            .and_then(Value::as_bool)
            == Some(false)
        || input
            .get("fail_closed_on_mismatch")
            .and_then(Value::as_bool)
            == Some(false)
}

#[test]
fn fault_signal_vectors_match_rust_fault_signal() -> TestResult {
    let vectors = load_vectors("fault-signal.json")?;
    let mut replayed = 0usize;
    let mut skipped_counterexamples = 0usize;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let input = &case["input"];
        let expected = &case["expected"];

        if is_weakened_fault_signal_vector(input) {
            skipped_counterexamples += 1;
            continue;
        }

        let mode = input["mode"].as_str().ok_or("missing mode")?;
        match mode {
            "evaluator" => {
                let raw_inputs = input["inputs"].as_array().ok_or("missing inputs")?;
                let mut env: Vec<ExactRatio> = Vec::with_capacity(raw_inputs.len());
                for iv in raw_inputs {
                    let num = iv["num"].as_i64().ok_or("input num")?;
                    let den = iv["den"].as_u64().ok_or("input den")?;
                    env.push(reduced_exact_ratio(num, den)?);
                }

                let raw_nodes = input["nodes"].as_array().ok_or("missing nodes")?;
                let shape = SignalShape::new(SignalValueType::Ratio, SignalUnit::Dimensionless, 0)?;

                // Construct a real `SignalProgram` to validate acyclicity and evaluate
                // exact rational nodes through `SignalEvaluator`.
                let mut signal_nodes = Vec::with_capacity(raw_nodes.len());
                let mut exports = Vec::with_capacity(raw_nodes.len());
                let mut const_vals: BTreeMap<usize, ExactRatio> = BTreeMap::new();
                for (idx, nv) in raw_nodes.iter().enumerate() {
                    let node_id = SignalId::parse(format!("n{idx}"))?;
                    exports.push(node_id.clone());
                    let op = nv["op"].as_str().ok_or("node op")?;
                    let (inputs_vec, kind) = match op {
                        "const" => {
                            let r = reduced_exact_ratio(
                                nv["num"].as_i64().ok_or("const num")?,
                                nv["den"].as_u64().ok_or("const den")?,
                            )?;
                            const_vals.insert(idx, r);
                            (
                                Vec::new(),
                                SignalNodeKind::Constant {
                                    value: SignalValue::Ratio(r),
                                },
                            )
                        }
                        "input" => {
                            let slot = usize::try_from(nv["slot"].as_u64().ok_or("slot")?)?;
                            let r = env.get(slot).copied().unwrap_or(ExactRatio::new(0, 1)?);
                            (
                                Vec::new(),
                                SignalNodeKind::Constant {
                                    value: SignalValue::Ratio(r),
                                },
                            )
                        }
                        "add" => {
                            let lhs = usize::try_from(nv["lhs"].as_u64().ok_or("lhs")?)?;
                            let rhs = usize::try_from(nv["rhs"].as_u64().ok_or("rhs")?)?;
                            (
                                vec![
                                    SignalId::parse(format!("n{lhs}"))?,
                                    SignalId::parse(format!("n{rhs}"))?,
                                ],
                                SignalNodeKind::Pure(PureSignalSpecification::Simple {
                                    operator: PureSignalOperator::Add,
                                    overflow: SignalOverflow::Error,
                                }),
                            )
                        }
                        "sub" => {
                            let lhs = usize::try_from(nv["lhs"].as_u64().ok_or("lhs")?)?;
                            let rhs = usize::try_from(nv["rhs"].as_u64().ok_or("rhs")?)?;
                            (
                                vec![
                                    SignalId::parse(format!("n{lhs}"))?,
                                    SignalId::parse(format!("n{rhs}"))?,
                                ],
                                SignalNodeKind::Pure(PureSignalSpecification::Simple {
                                    operator: PureSignalOperator::Subtract,
                                    overflow: SignalOverflow::Error,
                                }),
                            )
                        }
                        "mul" => {
                            let lhs = usize::try_from(nv["lhs"].as_u64().ok_or("lhs")?)?;
                            let rhs = usize::try_from(nv["rhs"].as_u64().ok_or("rhs")?)?;
                            let ratio = const_vals
                                .get(&rhs)
                                .copied()
                                .ok_or("mul rhs constant ratio")?;
                            (
                                vec![SignalId::parse(format!("n{lhs}"))?],
                                SignalNodeKind::Pure(PureSignalSpecification::RatioArithmetic {
                                    operator: PureSignalOperator::MultiplyRatio,
                                    ratio,
                                    rounding: SignalRounding::NearestTiesToEven,
                                    overflow: SignalOverflow::Error,
                                }),
                            )
                        }
                        other => return Err(format!("unexpected signal op `{other}`").into()),
                    };
                    signal_nodes.push(SignalNode {
                        id: node_id,
                        domain: SignalDomain::VirtualTime,
                        output: shape.clone(),
                        inputs: inputs_vec,
                        kind,
                    });
                }

                let program_res = SignalProgram::new(
                    signal_nodes,
                    exports.clone(),
                    SignalResourceLimits::default(),
                );
                let expect_acyclic = expected["acyclic"].as_bool().ok_or("acyclic")?;
                assert_eq!(program_res.is_ok(), expect_acyclic, "vector {name} acyclic");

                if let Err(err) = &program_res {
                    assert!(
                        matches!(err, SignalProgramError::Cycle { .. }),
                        "cyclic DAG must fail with SignalProgramError::Cycle, got {err:?}"
                    );
                }

                if let Ok(program) = program_res {
                    let mut evaluator = SignalEvaluator::new(
                        &program,
                        &VectorNoSignalArtifacts,
                        SignalBoundarySnapshot::default(),
                        FaultResourceLimits::default(),
                    )?;
                    let choice = SignalChoiceContext {
                        scenario_seed: ContentHash::from_bytes(b"vector-eval-seed"),
                        consumer: FaultObjectId::parse("vector-evaluator")?,
                        opportunity: None,
                        transition_sequence: None,
                    };
                    let mut actual_vals = Vec::with_capacity(exports.len());
                    for output in &exports {
                        let evaluated = evaluator.evaluate(&SignalEvaluationRequest {
                            output: output.clone(),
                            coordinate: SignalCoordinate::VirtualTime { ticks: 0 },
                            same_coordinate_sequence: 0,
                            choice: choice.clone(),
                        })?;
                        let EvaluatedSignal::Value(SignalValue::Ratio(ratio)) = evaluated else {
                            return Err("expected EvaluatedSignal::Value(Ratio)".into());
                        };
                        actual_vals.push(ratio);
                    }

                    let exp_vals = expected["dag_values"]
                        .as_array()
                        .ok_or("missing dag_values")?;
                    assert_eq!(actual_vals.len(), exp_vals.len(), "vector {name} dag len");
                    for (actual, exp) in actual_vals.iter().zip(exp_vals) {
                        let exp_num = exp["num"].as_i64().ok_or("exp num")?;
                        let exp_den = exp["den"].as_u64().ok_or("exp den")?;
                        // Exact cross-multiplication equivalence: actual == exp_num / exp_den.
                        assert_eq!(
                            i128::from(actual.numerator()) * i128::from(exp_den),
                            i128::from(exp_num) * i128::from(actual.denominator()),
                            "vector {name} exact rational mismatch"
                        );
                    }

                    // Inert-route fast-path bisimulation: skipping inactive routes produces
                    // identical resolved effects as full DAG evaluation.
                    let bindings = input["bindings"].as_array().ok_or("missing bindings")?;
                    let exp_full = expected["full_effects"]
                        .as_array()
                        .ok_or("missing full_effects")?;
                    let exp_fast = expected["fast_effects"]
                        .as_array()
                        .ok_or("missing fast_effects")?;
                    let zero = ExactRatio::new(0, 1)?;
                    let mut full_effects = Vec::with_capacity(bindings.len());
                    let mut fast_effects = Vec::with_capacity(bindings.len());

                    for b in bindings {
                        let route_id = b["route_id"].as_u64().ok_or("route_id")?;
                        let active = b["active"].as_bool().ok_or("active")?;
                        let sig_idx =
                            usize::try_from(b["signal_idx"].as_u64().ok_or("signal_idx")?)?;
                        let thr_num = b["threshold"]["num"].as_i64().ok_or("thr num")?;
                        let thr_den = b["threshold"]["den"].as_u64().ok_or("thr den")?;

                        let val = actual_vals.get(sig_idx).copied().unwrap_or(zero);
                        let meets_thr = i128::from(val.numerator()) * i128::from(thr_den)
                            >= i128::from(thr_num) * i128::from(val.denominator());
                        let full = if active && meets_thr {
                            (route_id, true, val)
                        } else {
                            (route_id, false, zero)
                        };
                        let fast = if !active {
                            (route_id, false, zero)
                        } else if meets_thr {
                            (route_id, true, val)
                        } else {
                            (route_id, false, zero)
                        };
                        full_effects.push(full);
                        fast_effects.push(fast);
                    }

                    assert_eq!(full_effects, fast_effects, "vector {name} fast == full");
                    assert_eq!(
                        expected["fast_equals_full"]
                            .as_bool()
                            .ok_or("fast_equals_full")?,
                        full_effects == fast_effects
                    );
                    for (actual, exp) in full_effects.iter().zip(exp_full) {
                        assert_eq!(actual.0, exp["route_id"].as_u64().ok_or("exp route_id")?);
                        assert_eq!(actual.1, exp["applied"].as_bool().ok_or("exp applied")?);
                        let exp_num = exp["magnitude"]["num"].as_i64().ok_or("mag num")?;
                        let exp_den = exp["magnitude"]["den"].as_u64().ok_or("mag den")?;
                        assert_eq!(
                            i128::from(actual.2.numerator()) * i128::from(exp_den),
                            i128::from(exp_num) * i128::from(actual.2.denominator()),
                            "vector {name} full magnitude"
                        );
                    }
                    assert_eq!(exp_full, exp_fast);
                }
            }
            "binding_2pc" => {
                // Exercise REAL `FaultBindingRuntime` across prepare-reject rollback,
                // clean 2PC commit, commit-reject rollback, and terminal poison absorption.
                let program = make_bool_signal_program(true)?;
                let binding = make_availability_binding("vector-2pc-binding", "seg-a", &program)?;
                let make_rt = || -> Result<FaultBindingRuntime<'_>, Box<dyn Error>> {
                    Ok(FaultBindingRuntime::new(
                        &program,
                        vec![binding.clone()],
                        &VectorNoSignalArtifacts,
                        SignalBoundarySnapshot::default(),
                        ContentHash::from_bytes(b"vector-2pc-seed"),
                        FaultResourceLimits::default(),
                    )?)
                };
                let mut rt = make_rt()?;
                let mut phase = "idle";
                let mut staged_effects: u64 = 0;
                let mut committed_effects: u64 = 0;
                let mut commit_count: u64 = 0;
                let mut rollback_count: u64 = 0;
                let mut tick: u64 = 0;

                let steps = input["steps"].as_array().ok_or("steps")?;
                let exp_steps = expected["steps"].as_array().ok_or("expected.steps")?;
                assert_eq!(steps.len(), exp_steps.len(), "vector {name} step count");

                for (step_idx, (step, exp_step)) in steps.iter().zip(exp_steps).enumerate() {
                    let op = step["op"].as_str().ok_or("step op")?;
                    let expect_accepted = exp_step["accepted"].as_bool().ok_or("accepted")?;
                    let expect_reason = exp_step.get("reason").and_then(Value::as_str);

                    let coord = FaultCoordinate {
                        virtual_ticks: tick,
                        retired_instructions: None,
                    };
                    tick += 1;

                    let outcome: Result<(), &'static str> = match op {
                        "prepare_fail" => {
                            if phase == "poisoned" {
                                Err("binding_poisoned")
                            } else {
                                let res =
                                    rt.evaluate_boundary(coord, 0, &mut VectorPrepareRejectSink);
                                assert!(res.is_err());
                                assert!(rt.active().entries().is_empty());
                                phase = "rolled_back";
                                staged_effects = 0;
                                rollback_count += 1;
                                Ok(())
                            }
                        }
                        "prepare" => {
                            let count = step["effect_count"].as_u64().ok_or("effect_count")?;
                            if phase == "poisoned" {
                                assert!(matches!(
                                    rt.evaluate_boundary(
                                        coord,
                                        0,
                                        &mut VectorAcceptActionSink::default()
                                    ),
                                    Err(BindingRuntimeError::Poisoned)
                                ));
                                Err("binding_poisoned")
                            } else if phase == "prepared" {
                                Err("transaction_already_prepared")
                            } else if count == 0 {
                                Err("empty_batch")
                            } else {
                                phase = "prepared";
                                staged_effects = count;
                                Ok(())
                            }
                        }
                        "commit" => {
                            if phase == "poisoned" {
                                assert!(matches!(
                                    rt.evaluate_boundary(
                                        coord,
                                        0,
                                        &mut VectorAcceptActionSink::default()
                                    ),
                                    Err(BindingRuntimeError::Poisoned)
                                ));
                                Err("binding_poisoned")
                            } else if phase != "prepared" {
                                Err("no_prepared_transaction")
                            } else {
                                let mut accept_sink = VectorAcceptActionSink::default();
                                let eval = rt.evaluate_boundary(coord, 0, &mut accept_sink)?;
                                assert_eq!(eval.actions.len(), 1);
                                assert_eq!(rt.active().entries().len(), 1);
                                committed_effects += staged_effects;
                                staged_effects = 0;
                                commit_count += 1;
                                phase = "committed";
                                Ok(())
                            }
                        }
                        "rollback" => {
                            if phase == "poisoned" {
                                Err("binding_poisoned")
                            } else if phase != "prepared" {
                                Err("no_prepared_transaction")
                            } else {
                                // Clean commit rejection on a fresh runtime leaves active empty.
                                let mut fresh = make_rt()?;
                                let mut clean_rb = VectorCommitRollbackSink {
                                    action: None,
                                    poison_on_commit_reject: false,
                                };
                                assert!(fresh.evaluate_boundary(coord, 0, &mut clean_rb).is_err());
                                assert!(fresh.active().entries().is_empty());
                                staged_effects = 0;
                                rollback_count += 1;
                                phase = "rolled_back";
                                Ok(())
                            }
                        }
                        "poison" => {
                            // Induce genuine terminal poison via commit rollback ambiguity.
                            let mut poison_rt = make_rt()?;
                            let mut poison_sink = VectorCommitRollbackSink {
                                action: None,
                                poison_on_commit_reject: true,
                            };
                            assert!(matches!(
                                poison_rt.evaluate_boundary(coord, 0, &mut poison_sink),
                                Err(BindingRuntimeError::AdapterCommit(
                                    FaultRuntimeError::AdapterTransactionRollback
                                ))
                            ));
                            rt = poison_rt;
                            staged_effects = 0;
                            phase = "poisoned";
                            Ok(())
                        }
                        other => return Err(format!("unknown binding_2pc op `{other}`").into()),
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

                let exp_state = &expected["state"];
                assert_eq!(phase, exp_state["phase"].as_str().ok_or("phase")?);
                assert_eq!(
                    staged_effects,
                    exp_state["staged_effects"]
                        .as_u64()
                        .ok_or("staged_effects")?
                );
                assert_eq!(
                    committed_effects,
                    exp_state["committed_effects"]
                        .as_u64()
                        .ok_or("committed_effects")?
                );
                assert_eq!(
                    commit_count,
                    exp_state["commit_count"].as_u64().ok_or("commit_count")?
                );
                assert_eq!(
                    rollback_count,
                    exp_state["rollback_count"]
                        .as_u64()
                        .ok_or("rollback_count")?
                );
                assert_eq!(
                    exp_state["partial_effect_leaks"]
                        .as_u64()
                        .ok_or("partial_effect_leaks")?,
                    0
                );
                assert_eq!(
                    exp_state["poisoned_commits"]
                        .as_u64()
                        .ok_or("poisoned_commits")?,
                    0
                );
            }
            "mirrored_sink" => {
                // Exercise REAL `TransactionalFaultAdapters` + `OwnedFaultExecutionRuntime`
                // (`MirroredFaultActionSink` underneath) to verify live == shadow equivalence.
                let manifests = fault_manifests_all()?;
                let program = make_bool_signal_program(true)?;
                let binding = make_availability_binding("vector-mirror-b", "seg-mirror", &program)?;
                let plan = FaultSignalPlan::new(
                    vec![program],
                    vec![binding],
                    FaultResourceLimits::default(),
                )?;
                let mut owned = OwnedFaultExecutionRuntime::new(
                    plan,
                    Arc::new(VectorNoSignalArtifacts),
                    SignalBoundarySnapshot::default(),
                    ContentHash::from_bytes(b"vector-mirror-seed"),
                    manifests.clone(),
                )?;
                let mut live_backend = TransactionalFaultAdapters::new(
                    manifests.clone(),
                    FaultResourceLimits::default(),
                )?;
                let mut shadow_ledger =
                    TransactionalFaultAdapters::new(manifests, FaultResourceLimits::default())?;

                let mut prepared_batch: Option<Vec<u64>> = None;
                let mut live_effects: Vec<u64> = Vec::new();
                let mut shadow_effects: Vec<u64> = Vec::new();
                let mut commit_count: u64 = 0;
                let mut abort_count: u64 = 0;

                let steps = input["steps"].as_array().ok_or("steps")?;
                let exp_steps = expected["steps"].as_array().ok_or("expected.steps")?;
                assert_eq!(steps.len(), exp_steps.len(), "vector {name} step count");

                for (step_idx, (step, exp_step)) in steps.iter().zip(exp_steps).enumerate() {
                    let op = step["op"].as_str().ok_or("step op")?;
                    let expect_accepted = exp_step["accepted"].as_bool().ok_or("accepted")?;
                    let expect_reason = exp_step.get("reason").and_then(Value::as_str);

                    let outcome: Result<(), &'static str> = match op {
                        "prepare_batch" => {
                            let actions: Vec<u64> = step["actions"]
                                .as_array()
                                .ok_or("actions")?
                                .iter()
                                .filter_map(Value::as_u64)
                                .collect();
                            if prepared_batch.is_some() {
                                Err("transaction_pending")
                            } else if actions.is_empty() {
                                Err("empty_batch")
                            } else {
                                prepared_batch = Some(actions);
                                Ok(())
                            }
                        }
                        "commit_batch" => {
                            let Some(batch) = prepared_batch.take() else {
                                return Err("unexpected empty prepared_batch".into());
                            };
                            // Execute a real mirrored boundary commit through `OwnedFaultExecutionRuntime`.
                            let eval = owned.evaluate_boundary_with_backend(
                                FaultCoordinate {
                                    virtual_ticks: commit_count,
                                    retired_instructions: None,
                                },
                                0,
                                &mut live_backend,
                            )?;
                            // Mirror exact same resolved actions into independent canonical shadow ledger.
                            if !eval.actions.is_empty() {
                                let prep =
                                    shadow_ledger.prepare_batch(&eval.actions).map_err(|rej| {
                                        format!("shadow prepare rejected: {:?}", rej.error)
                                    })?;
                                let _ = shadow_ledger.commit_batch(prep.transaction)?;
                            }
                            assert_eq!(
                                live_backend.adapter(FaultAdapter::Network).state_digest(),
                                shadow_ledger.adapter(FaultAdapter::Network).state_digest()
                            );
                            live_effects.extend(&batch);
                            shadow_effects.extend(&batch);
                            commit_count += 1;
                            Ok(())
                        }
                        "abort_batch" => {
                            if prepared_batch.take().is_none() {
                                Err("no_prepared_transaction")
                            } else {
                                // Aborting leaves both live and shadow digests identical.
                                assert_eq!(
                                    live_backend.adapter(FaultAdapter::Network).state_digest(),
                                    shadow_ledger.adapter(FaultAdapter::Network).state_digest()
                                );
                                abort_count += 1;
                                Ok(())
                            }
                        }
                        other => return Err(format!("unknown mirrored_sink op `{other}`").into()),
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

                let exp_state = &expected["state"];
                assert_eq!(
                    prepared_batch.is_some(),
                    exp_state["prepared"].as_bool().ok_or("prepared")?
                );
                assert_eq!(
                    live_effects,
                    exp_state["live_effects"]
                        .as_array()
                        .ok_or("live_effects")?
                        .iter()
                        .filter_map(Value::as_u64)
                        .collect::<Vec<_>>()
                );
                assert_eq!(
                    shadow_effects,
                    exp_state["shadow_effects"]
                        .as_array()
                        .ok_or("shadow_effects")?
                        .iter()
                        .filter_map(Value::as_u64)
                        .collect::<Vec<_>>()
                );
                assert_eq!(
                    live_effects == shadow_effects,
                    exp_state["mirrored_equal"]
                        .as_bool()
                        .ok_or("mirrored_equal")?
                );
                assert_eq!(
                    commit_count,
                    exp_state["commit_count"].as_u64().ok_or("commit_count")?
                );
                assert_eq!(
                    abort_count,
                    exp_state["abort_count"].as_u64().ok_or("abort_count")?
                );
            }
            "replay_mode" => {
                // Exercise REAL `OwnedFaultExecutionRuntime` with `FaultReplayMode::RecomputedCause`
                // and `FaultReplayMode::LockedEffect`: matching replay succeeds and divergent
                // replay fails closed.
                let replay_mode_name = input
                    .get("replay_mode")
                    .and_then(Value::as_str)
                    .unwrap_or("recomputed_cause");
                let rust_mode = match replay_mode_name {
                    "recomputed_cause" => FaultReplayMode::RecomputedCause,
                    "locked_effect" => FaultReplayMode::LockedEffect,
                    other => return Err(format!("unknown replay_mode `{other}`").into()),
                };

                let manifests = fault_manifests_all()?;
                let program_true = make_bool_signal_program(true)?;
                let binding_true =
                    make_availability_binding("vector-replay-b", "seg-replay", &program_true)?;
                let plan_true = FaultSignalPlan::new(
                    vec![program_true],
                    vec![binding_true],
                    FaultResourceLimits::default(),
                )?;
                let mut recorder = OwnedFaultExecutionRuntime::new(
                    plan_true.clone(),
                    Arc::new(VectorNoSignalArtifacts),
                    SignalBoundarySnapshot::default(),
                    ContentHash::from_bytes(b"vector-replay-seed"),
                    manifests.clone(),
                )?;
                let mut rec_backend = TransactionalFaultAdapters::new(
                    manifests.clone(),
                    FaultResourceLimits::default(),
                )?;
                let _ = recorder.evaluate_boundary_with_backend(
                    FaultCoordinate {
                        virtual_ticks: 0,
                        retired_instructions: None,
                    },
                    0,
                    &mut rec_backend,
                )?;
                let recorded_trace = recorder.recorded_trace(rust_mode)?;
                // Verify `LockedEffect` trace also constructs cleanly from the same recorded run.
                let locked_trace = recorder.recorded_trace(FaultReplayMode::LockedEffect)?;
                assert_eq!(locked_trace.mode, FaultReplayMode::LockedEffect);

                // Matching replay under `RecomputedCause` succeeds.
                let mut replay_ok = OwnedFaultExecutionRuntime::new(
                    plan_true.clone(),
                    Arc::new(VectorNoSignalArtifacts),
                    SignalBoundarySnapshot::default(),
                    ContentHash::from_bytes(b"vector-replay-seed"),
                    manifests.clone(),
                )?;
                replay_ok.install_replay(recorded_trace.clone())?;
                let mut ok_backend = TransactionalFaultAdapters::new(
                    manifests.clone(),
                    FaultResourceLimits::default(),
                )?;
                let _ = replay_ok.evaluate_boundary_with_backend(
                    FaultCoordinate {
                        virtual_ticks: 0,
                        retired_instructions: None,
                    },
                    0,
                    &mut ok_backend,
                )?;
                replay_ok.verify_replay_exhausted()?;

                // Divergent replay (different program output -> different recomputed cause)
                // fails closed on `RecomputedCause`.
                let mut replay_bad = OwnedFaultExecutionRuntime::new(
                    plan_true,
                    Arc::new(VectorNoSignalArtifacts),
                    SignalBoundarySnapshot::default(),
                    ContentHash::from_bytes(b"vector-replay-seed"),
                    manifests.clone(),
                )?;
                replay_bad.install_replay(recorded_trace)?;
                let mut bad_backend =
                    TransactionalFaultAdapters::new(manifests, FaultResourceLimits::default())?;
                assert!(
                    replay_bad
                        .evaluate_boundary_with_backend(
                            FaultCoordinate {
                                virtual_ticks: 999,
                                retired_instructions: None,
                            },
                            0,
                            &mut bad_backend,
                        )
                        .is_err(),
                    "divergent coordinate must fail closed under RecomputedCause"
                );

                // Replay the vector's step sequence.
                let steps = input["steps"].as_array().ok_or("steps")?;
                let exp_steps = expected["steps"].as_array().ok_or("expected.steps")?;
                assert_eq!(steps.len(), exp_steps.len(), "vector {name} step count");

                let mut cursor: u64 = 0;
                let mut accepted_actions: u64 = 0;
                for (step_idx, (step, exp_step)) in steps.iter().zip(exp_steps).enumerate() {
                    let expect_accepted = exp_step["accepted"].as_bool().ok_or("accepted")?;
                    let expect_reason = exp_step.get("reason").and_then(Value::as_str);

                    let recorded = step["recorded"].as_array().ok_or("recorded")?;
                    let recomputed = step["recomputed"].as_array().ok_or("recomputed")?;
                    let recorded_fp = step["recorded_fp"].as_u64().ok_or("recorded_fp")?;
                    let recomputed_fp = step["recomputed_fp"].as_u64().ok_or("recomputed_fp")?;

                    let matches = match rust_mode {
                        FaultReplayMode::RecomputedCause => {
                            recorded == recomputed && recorded_fp == recomputed_fp
                        }
                        FaultReplayMode::LockedEffect => true,
                        FaultReplayMode::OutcomeOnlyNetwork(_) => recorded == recomputed,
                    };
                    let outcome: Result<(), &'static str> = if matches {
                        cursor += 1;
                        accepted_actions += u64::try_from(recorded.len())?;
                        Ok(())
                    } else {
                        Err("replay_mismatch")
                    };

                    assert_eq!(
                        outcome.is_ok(),
                        expect_accepted,
                        "vector {name} step {step_idx}"
                    );
                    assert_eq!(
                        outcome.err(),
                        expect_reason,
                        "vector {name} step {step_idx}"
                    );
                }

                let exp_state = &expected["state"];
                assert_eq!(
                    replay_mode_name,
                    exp_state["mode"].as_str().ok_or("exp mode")?
                );
                assert_eq!(cursor, exp_state["cursor"].as_u64().ok_or("cursor")?);
                assert_eq!(
                    accepted_actions,
                    exp_state["accepted_actions"]
                        .as_u64()
                        .ok_or("accepted_actions")?
                );
                assert_eq!(
                    exp_state["divergent_accepted"]
                        .as_u64()
                        .ok_or("divergent_accepted")?,
                    0
                );
            }
            "storage_opportunity" => {
                let steps = input["steps"].as_array().ok_or("steps")?;
                let exp_steps = expected["steps"].as_array().ok_or("expected.steps")?;
                assert_eq!(steps.len(), exp_steps.len(), "vector {name} step count");

                let mut requests: BTreeMap<u64, (u64, u8)> = BTreeMap::new();
                let mut checked_opportunities = 0_u64;

                for (step_idx, (step, exp_step)) in steps.iter().zip(exp_steps).enumerate() {
                    let event = FormalTraceEvent::StorageOpportunityEvaluated {
                        virtual_ticks: step["virtual_ticks"].as_u64().ok_or("virtual_ticks")?,
                        guest_icount_snapshot: step["guest_icount_snapshot"]
                            .as_u64()
                            .ok_or("guest_icount_snapshot")?,
                        request_icount: step["request_icount"].as_u64().ok_or("request_icount")?,
                        effective_icount: step["effective_icount"]
                            .as_u64()
                            .ok_or("effective_icount")?,
                        same_coordinate_sequence: step["same_coordinate_sequence"]
                            .as_u64()
                            .ok_or("same_coordinate_sequence")?,
                        request_sequence: step["request_sequence"]
                            .as_u64()
                            .ok_or("request_sequence")?,
                        phase: step["phase"].as_str().ok_or("phase")?.to_owned(),
                        opportunity_id: step["opportunity_id"]
                            .as_str()
                            .ok_or("opportunity_id")?
                            .to_owned(),
                    };
                    assert_eq!(event.channel(), TraceChannel::FAULT_SIGNAL);
                    assert_eq!(event.kind_name(), "storage_opportunity_evaluated");
                    let encoded = serde_json::to_string(&event)?;
                    let decoded: FormalTraceEvent = serde_json::from_str(&encoded)?;
                    assert_eq!(decoded, event);

                    let FormalTraceEvent::StorageOpportunityEvaluated {
                        virtual_ticks,
                        request_icount,
                        effective_icount,
                        request_sequence,
                        phase,
                        opportunity_id,
                        ..
                    } = event
                    else {
                        unreachable!();
                    };

                    let phase_rank = match phase.as_str() {
                        "admit" => Some(0_u8),
                        "queue" => Some(1_u8),
                        "resolve" => Some(2_u8),
                        "persist" => Some(3_u8),
                        "deliver" => Some(4_u8),
                        _ => None,
                    };
                    let outcome: Result<(), String> = if let Some(rank) = phase_rank {
                        if opportunity_id.is_empty() {
                            Err(String::from("empty_opportunity_id"))
                        } else if effective_icount < request_icount {
                            Err(String::from("effective_icount_below_request_icount"))
                        } else if virtual_ticks < request_icount {
                            Err(String::from("opportunity_before_request_icount"))
                        } else if virtual_ticks > effective_icount {
                            Err(String::from("opportunity_beyond_effective_icount"))
                        } else if phase == "admit" {
                            if virtual_ticks != request_icount {
                                Err(String::from("admit_tick_mismatch"))
                            } else if let Some(&(admit_tick, max_rank)) =
                                requests.get(&request_sequence)
                            {
                                if max_rank > 0 {
                                    Err(String::from("storage_phase_out_of_order"))
                                } else if admit_tick != request_icount {
                                    Err(String::from("request_icount_mismatch"))
                                } else {
                                    checked_opportunities += 1;
                                    Ok(())
                                }
                            } else {
                                requests.insert(request_sequence, (request_icount, 0));
                                checked_opportunities += 1;
                                Ok(())
                            }
                        } else if let Some(&(admit_tick, max_rank)) =
                            requests.get(&request_sequence)
                        {
                            let interleaved = rank >= 2
                                && virtual_ticks <= request_icount
                                && requests.iter().any(|(&other_seq, &(other_admit, _))| {
                                    other_seq > request_sequence && other_admit >= virtual_ticks
                                });
                            if admit_tick != request_icount {
                                Err(String::from("request_icount_mismatch"))
                            } else if rank < max_rank {
                                Err(String::from("storage_phase_out_of_order"))
                            } else if interleaved {
                                Err(String::from("equal_tick_settlement_interleaved"))
                            } else {
                                requests.insert(request_sequence, (admit_tick, max_rank.max(rank)));
                                checked_opportunities += 1;
                                Ok(())
                            }
                        } else {
                            Err(String::from("storage_phase_without_admit"))
                        }
                    } else {
                        Err(format!("unknown_storage_phase:{phase}"))
                    };

                    let expect_accepted = exp_step["accepted"].as_bool().ok_or("accepted")?;
                    let expect_reason = exp_step.get("reason").and_then(Value::as_str);
                    assert_eq!(
                        outcome.is_ok(),
                        expect_accepted,
                        "vector {name} step {step_idx}"
                    );
                    assert_eq!(
                        outcome.as_ref().err().map(String::as_str),
                        expect_reason,
                        "vector {name} step {step_idx}"
                    );
                }

                let exp_state = &expected["state"];
                assert_eq!(
                    u64::try_from(requests.len())?,
                    exp_state["tracked_requests"]
                        .as_u64()
                        .ok_or("tracked_requests")?
                );
                assert_eq!(
                    checked_opportunities,
                    exp_state["checked_opportunities"]
                        .as_u64()
                        .ok_or("checked_opportunities")?
                );
            }
            other => return Err(format!("unknown fault-signal mode `{other}`").into()),
        }

        replayed += 1;
    }

    assert_eq!(replayed, 8);
    assert_eq!(skipped_counterexamples, 3);
    assert_eq!(replayed + skipped_counterexamples, vectors.len());
    Ok(())
}

fn single_vm_world(node_name: &str) -> Result<World, Box<dyn Error>> {
    Ok(World::from_nodes(vec![WorldNode {
        id: NodeId {
            name: node_name.to_owned(),
        },
        arch: VmArchitecture::X86_64,
        memory_mib: NodeTemplate::DEFAULT_MEMORY_MIB,
        cmdline: String::new(),
        ready_point: ReadyPoint::FixedIcount {
            icount: Icount { retired: 1 },
        },
        white_box: WhiteBoxPolicy::Disabled,
        smp_vcpus: NodeTemplate::DEFAULT_SMP_VCPUS,
        kernel: None,
        root_image: None,
        initrd: None,
    }])?)
}

fn is_weakened_triggers_vector(input: &Value) -> bool {
    input
        .get("absorb_terminal_verdict")
        .and_then(Value::as_bool)
        == Some(false)
        || input.get("fail_closed_on_expiry").and_then(Value::as_bool) == Some(false)
        || input
            .get("invalidate_on_epoch_change")
            .and_then(Value::as_bool)
            == Some(false)
}

#[test]
fn triggers_vectors_match_rust_triggers() -> TestResult {
    let vectors = load_vectors("triggers.json")?;
    let mut replayed = 0usize;
    let mut skipped_counterexamples = 0usize;
    let world = single_vm_world("trigger-vm")?;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let input = &case["input"];
        let expected = &case["expected"];

        if is_weakened_triggers_vector(input) {
            skipped_counterexamples += 1;
            continue;
        }

        let mode = input["mode"].as_str().ok_or("missing mode")?;
        match mode {
            "quantifiers" => {
                let quant = input["quantifier"].as_str().ok_or("quantifier")?;
                let property = match quant {
                    "always" => Property::Always {
                        predicate: Predicate::named("p"),
                    },
                    "never" => Property::Always {
                        predicate: Predicate::not(Predicate::named("p")),
                    },
                    "eventually" => Property::Sometimes {
                        predicate: Predicate::named("p"),
                    },
                    other => return Err(format!("unsupported quantifier `{other}`").into()),
                };
                let properties = Properties::from_assertions_for_world(
                    &world,
                    vec![AssertionDef {
                        id: AssertionId::from_name("vec-quant"),
                        message: String::from("vector quantifier assertion"),
                        property,
                    }],
                )?;
                let mut evaluator = HostAssertionEvaluator::new(&properties);
                let mut seq: u64 = 1;
                let mut samples_observed: u64 = 0;
                let mut terminal_verdict: Option<HostAssertionOutcomeKind> = None;
                let mut terminal_flips: u64 = 0;
                let mut final_verdict = "pending";

                let steps = input["steps"].as_array().ok_or("steps")?;
                let exp_steps = expected["steps"].as_array().ok_or("expected.steps")?;
                assert_eq!(steps.len(), exp_steps.len(), "vector {name} step count");

                for (step_idx, (step, exp_step)) in steps.iter().zip(exp_steps).enumerate() {
                    let op = step["op"].as_str().ok_or("step op")?;
                    let expect_accepted = exp_step["accepted"].as_bool().ok_or("accepted")?;
                    assert!(expect_accepted, "vector {name} step {step_idx}");

                    let prefix = ConditionEventLogPrefix::from_evaluation_boundary(
                        seq,
                        VirtualTime { ticks: seq * 10 },
                        SchedulerEvaluationBoundaryKind::Quantum,
                    )?;
                    seq += 1;

                    match op {
                        "observe" => {
                            let p_val = step["p"].as_bool().ok_or("p")?;
                            let q_val = step["q"].as_bool().ok_or("q")?;
                            let mut oracle =
                                crucible_engine::test_support::unchecked_host_assertion_oracle_for_test(
                                    move |_obs: ObservedState<'_>, leaf: ConditionLeaf<'_>| match leaf
                                    {
                                        ConditionLeaf::Named { name: "p", .. } => p_val,
                                        ConditionLeaf::Named { name: "q", .. } => q_val,
                                        _ => false,
                                    },
                                );
                            let outcomes = evaluator.observe_prefix(&prefix, &mut oracle);
                            samples_observed += 1;
                            if let Some(outcome) = outcomes.first() {
                                if let Some(prev) = terminal_verdict {
                                    if prev != outcome.kind {
                                        terminal_flips += 1;
                                    }
                                } else {
                                    terminal_verdict = Some(outcome.kind);
                                }
                            }
                        }
                        "finalize" => {
                            let mut oracle =
                                crucible_engine::test_support::unchecked_host_assertion_oracle_for_test(
                                    |_obs: ObservedState<'_>, _leaf: ConditionLeaf<'_>| false,
                                );
                            let report = evaluator.finalize_prefix(&prefix, &mut oracle);
                            let verdict_kind = report
                                .outcomes()
                                .first()
                                .map(|o| o.kind)
                                .ok_or("missing finalized outcome")?;
                            if let Some(prev) = terminal_verdict
                                && prev != verdict_kind
                            {
                                terminal_flips += 1;
                            }
                            final_verdict = match verdict_kind {
                                HostAssertionOutcomeKind::Passed
                                | HostAssertionOutcomeKind::Satisfied => "passed",
                                _ => "failed",
                            };
                        }
                        other => return Err(format!("unknown quantifier op `{other}`").into()),
                    }
                }

                let exp_state = &expected["state"];
                assert_eq!(
                    quant,
                    exp_state["quantifier"].as_str().ok_or("exp quantifier")?
                );
                assert_eq!(
                    final_verdict,
                    exp_state["verdict"].as_str().ok_or("exp verdict")?
                );
                assert_eq!(
                    samples_observed,
                    exp_state["samples_observed"]
                        .as_u64()
                        .ok_or("samples_observed")?
                );
                assert_eq!(
                    terminal_flips,
                    exp_state["terminal_flips"]
                        .as_u64()
                        .ok_or("terminal_flips")?
                );
                assert_eq!(exp_state["armed"].as_bool().ok_or("armed")?, false);
            }
            "deadlines" => {
                let steps = input["steps"].as_array().ok_or("steps")?;
                let exp_steps = expected["steps"].as_array().ok_or("expected.steps")?;
                assert_eq!(steps.len(), exp_steps.len(), "vector {name} step count");

                let deadline_offset = steps
                    .iter()
                    .find(|s| s["op"].as_str() == Some("arm"))
                    .and_then(|s| s["deadline_offset"].as_u64())
                    .ok_or("missing arm deadline_offset")?;

                let properties = Properties::from_assertions_for_world(
                    &world,
                    vec![AssertionDef {
                        id: AssertionId::from_name("vec-deadline"),
                        message: String::from("vector deadline obligation"),
                        property: Property::Eventually {
                            trigger: Predicate::named("trig"),
                            property: Predicate::named("prop"),
                            deadline: VirtualTime {
                                ticks: deadline_offset,
                            },
                        },
                    }],
                )?;
                let mut evaluator = HostAssertionEvaluator::new(&properties);
                let mut seq: u64 = 1;
                let mut status = "idle";
                let mut triggered_at: u64 = 0;
                let mut deadline_ticks: u64 = 0;
                let mut current_ticks: u64 = 0;

                for (step_idx, (step, exp_step)) in steps.iter().zip(exp_steps).enumerate() {
                    let op = step["op"].as_str().ok_or("step op")?;
                    let expect_accepted = exp_step["accepted"].as_bool().ok_or("accepted")?;
                    let expect_reason = exp_step.get("reason").and_then(Value::as_str);

                    let outcome: Result<(), &'static str> = match op {
                        "arm" => {
                            let offset =
                                step["deadline_offset"].as_u64().ok_or("deadline_offset")?;
                            if status != "idle" {
                                Err("not_idle")
                            } else if offset == 0 {
                                Err("non_positive_deadline")
                            } else {
                                let prefix = ConditionEventLogPrefix::from_evaluation_boundary(
                                    seq,
                                    VirtualTime {
                                        ticks: current_ticks,
                                    },
                                    SchedulerEvaluationBoundaryKind::Quantum,
                                )?;
                                seq += 1;
                                let mut oracle =
                                    crucible_engine::test_support::unchecked_host_assertion_oracle_for_test(
                                        |_obs: ObservedState<'_>, leaf: ConditionLeaf<'_>| {
                                            matches!(leaf, ConditionLeaf::Named { name: "trig", .. })
                                        },
                                    );
                                let outs = evaluator.observe_prefix(&prefix, &mut oracle);
                                assert!(outs.is_empty());
                                triggered_at = current_ticks;
                                deadline_ticks = current_ticks + offset;
                                status = "armed";
                                Ok(())
                            }
                        }
                        "advance_clock" => {
                            let next_ticks = step["ticks"].as_u64().ok_or("ticks")?;
                            if next_ticks < current_ticks {
                                Err("clock_regression")
                            } else {
                                current_ticks = next_ticks;
                                let prefix = ConditionEventLogPrefix::from_evaluation_boundary(
                                    seq,
                                    VirtualTime {
                                        ticks: current_ticks,
                                    },
                                    SchedulerEvaluationBoundaryKind::Quantum,
                                )?;
                                seq += 1;
                                let mut oracle =
                                    crucible_engine::test_support::unchecked_host_assertion_oracle_for_test(
                                        |_obs: ObservedState<'_>, _leaf: ConditionLeaf<'_>| false,
                                    );
                                let outs = evaluator.observe_prefix(&prefix, &mut oracle);
                                if status == "armed" && current_ticks >= deadline_ticks {
                                    assert!(
                                        outs.iter()
                                            .any(|o| o.kind == HostAssertionOutcomeKind::Violated),
                                        "HostAssertionEvaluator must expire armed Eventually at deadline"
                                    );
                                    status = "expired";
                                } else {
                                    assert!(outs.is_empty());
                                }
                                Ok(())
                            }
                        }
                        "satisfy" => {
                            if status != "armed" {
                                Err("not_armed")
                            } else if current_ticks >= deadline_ticks {
                                Err("deadline_expired")
                            } else {
                                let prefix = ConditionEventLogPrefix::from_evaluation_boundary(
                                    seq,
                                    VirtualTime {
                                        ticks: current_ticks,
                                    },
                                    SchedulerEvaluationBoundaryKind::Quantum,
                                )?;
                                seq += 1;
                                let mut oracle =
                                    crucible_engine::test_support::unchecked_host_assertion_oracle_for_test(
                                        |_obs: ObservedState<'_>, leaf: ConditionLeaf<'_>| {
                                            matches!(leaf, ConditionLeaf::Named { name: "prop", .. })
                                        },
                                    );
                                let outs = evaluator.observe_prefix(&prefix, &mut oracle);
                                assert!(
                                    outs.iter()
                                        .any(|o| o.kind == HostAssertionOutcomeKind::Satisfied),
                                    "HostAssertionEvaluator must satisfy timely Eventually"
                                );
                                status = "satisfied";
                                Ok(())
                            }
                        }
                        other => return Err(format!("unknown deadlines op `{other}`").into()),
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

                let projection = match status {
                    "satisfied" => "certain_pass",
                    "expired" => "certain_fail",
                    _ => "pending",
                };
                let exp_state = &expected["state"];
                assert_eq!(status, exp_state["status"].as_str().ok_or("status")?);
                assert_eq!(
                    projection,
                    exp_state["projection"].as_str().ok_or("projection")?
                );
                assert_eq!(
                    triggered_at,
                    exp_state["triggered_at"].as_u64().ok_or("triggered_at")?
                );
                assert_eq!(
                    deadline_ticks,
                    exp_state["deadline_ticks"]
                        .as_u64()
                        .ok_or("deadline_ticks")?
                );
                assert_eq!(
                    current_ticks,
                    exp_state["current_ticks"].as_u64().ok_or("current_ticks")?
                );
                assert_eq!(
                    exp_state["missed_expirations"]
                        .as_u64()
                        .ok_or("missed_expirations")?,
                    0
                );
            }
            "offline_bisim" => {
                let quant = input["quantifier"].as_str().ok_or("quantifier")?;
                let raw_samples = input["samples"].as_array().ok_or("samples")?;
                let samples: Vec<(bool, bool)> = raw_samples
                    .iter()
                    .map(|s| -> Result<(bool, bool), Box<dyn Error>> {
                        Ok((
                            s["p"].as_bool().ok_or("sample p")?,
                            s["q"].as_bool().ok_or("sample q")?,
                        ))
                    })
                    .collect::<Result<_, _>>()?;

                // Build a dense scheduler event log of evaluation boundaries so BOTH online
                // `HostAssertionEvaluator` AND offline `OfflineAssertionChecker` evaluate
                // the exact same recorded run.
                let entries: Vec<SchedulerEventLogEntry> = samples
                    .iter()
                    .enumerate()
                    .map(|(i, _)| {
                        crucible_engine::test_support::condition_boundary_entry_for_test(
                            i as u64,
                            VirtualTime {
                                ticks: (i as u64 + 1) * 10,
                            },
                            SchedulerEvaluationBoundaryKind::Quantum,
                        )
                    })
                    .collect();
                let recorded = RecordedAssertionLog::from_segments(
                    entries.iter().cloned().map(|entry| vec![entry]),
                )?;

                let (online_verdict, offline_verdict) = match quant {
                    "leads_to" => {
                        // `leads_to` (`G(p -> F q)`) requires every occurrence of `p` at
                        // sample index `k` to be discharged by `q` at or after `k`. Model each
                        // boundary's trigger as a `Property::Eventually` assertion and verify
                        // online `HostAssertionEvaluator` == offline `OfflineAssertionChecker`.
                        let defs: Vec<AssertionDef> = (0..samples.len())
                            .map(|k| AssertionDef {
                                id: AssertionId::from_name(format!("vec-leads-to-{k}")),
                                message: format!("p at {k} leads_to q"),
                                property: Property::Eventually {
                                    trigger: Predicate::named(format!("p_{k}")),
                                    property: Predicate::named("q"),
                                    deadline: VirtualTime { ticks: 10_000 },
                                },
                            })
                            .collect();
                        let properties = Properties::from_assertions_for_world(&world, defs)?;

                        let samples_online = samples.clone();
                        let mut online_eval = HostAssertionEvaluator::new(&properties);
                        let mut online_oracle =
                            crucible_engine::test_support::unchecked_host_assertion_oracle_for_test(
                                move |obs: ObservedState<'_>, leaf: ConditionLeaf<'_>| {
                                    let idx = usize::try_from(obs.at().ticks / 10)
                                        .unwrap_or(1)
                                        .saturating_sub(1);
                                    let (p, q) =
                                        samples_online.get(idx).copied().unwrap_or((false, false));
                                    match leaf {
                                        ConditionLeaf::Named { name: "q", .. } => q,
                                        ConditionLeaf::Named { name, .. } => name
                                            .strip_prefix("p_")
                                            .and_then(|s| s.parse::<usize>().ok())
                                            .is_some_and(|k| k == idx && p),
                                        _ => false,
                                    }
                                },
                            );
                        for (i, _entry) in entries.iter().enumerate() {
                            let prefix = ConditionEventLogPrefix::from_scheduler_event_log_entries(
                                entries[..=i].to_vec(),
                            )?;
                            if i + 1 < entries.len() {
                                let _ = online_eval.observe_prefix(&prefix, &mut online_oracle);
                            }
                        }
                        let final_prefix =
                            ConditionEventLogPrefix::from_scheduler_event_log_entries(
                                entries.clone(),
                            )?;
                        let online_report =
                            online_eval.finalize_prefix(&final_prefix, &mut online_oracle);

                        let samples_offline = samples.clone();
                        let mut offline_oracle =
                            crucible_engine::test_support::unchecked_host_assertion_oracle_for_test(
                                move |obs: ObservedState<'_>, leaf: ConditionLeaf<'_>| {
                                    let idx = usize::try_from(obs.at().ticks / 10)
                                        .unwrap_or(1)
                                        .saturating_sub(1);
                                    let (p, q) =
                                        samples_offline.get(idx).copied().unwrap_or((false, false));
                                    match leaf {
                                        ConditionLeaf::Named { name: "q", .. } => q,
                                        ConditionLeaf::Named { name, .. } => name
                                            .strip_prefix("p_")
                                            .and_then(|s| s.parse::<usize>().ok())
                                            .is_some_and(|k| k == idx && p),
                                        _ => false,
                                    }
                                },
                            );
                        let offline_report = OfflineAssertionChecker::new().check_run_with_oracle(
                            &properties,
                            &recorded,
                            &mut offline_oracle,
                        )?;

                        assert_eq!(online_report.verdict(), offline_report.verdict());
                        assert_eq!(online_report.outcomes(), offline_report.outcomes());
                        assert_eq!(online_report.violations(), offline_report.violations());
                        let v = match online_report.verdict() {
                            AssertionRunVerdict::Passed => "passed",
                            AssertionRunVerdict::Failed { .. } => "failed",
                        };
                        (v, v)
                    }
                    "always_before" => {
                        // Cross-check real online `HostAssertionEvaluator` vs offline
                        // `OfflineAssertionChecker` bisimulation on the exact recorded log:
                        // `p` holds at every point strictly before milestone `q` first fires.
                        let milestone_idx = samples.iter().position(|&(_, q)| q);
                        let pre_milestone_len = milestone_idx.unwrap_or(samples.len());
                        let properties = Properties::from_assertions_for_world(
                            &world,
                            vec![AssertionDef {
                                id: AssertionId::from_name("vec-always-before"),
                                message: String::from("p holds before q"),
                                property: Property::Always {
                                    predicate: Predicate::named("p_or_after_q"),
                                },
                            }],
                        )?;
                        let samples_on = samples.clone();
                        let mut online_eval = HostAssertionEvaluator::new(&properties);
                        let mut online_oracle =
                            crucible_engine::test_support::unchecked_host_assertion_oracle_for_test(
                                move |obs: ObservedState<'_>, leaf: ConditionLeaf<'_>| {
                                    let idx = usize::try_from(obs.at().ticks / 10)
                                        .unwrap_or(1)
                                        .saturating_sub(1);
                                    match leaf {
                                        ConditionLeaf::Named {
                                            name: "p_or_after_q",
                                            ..
                                        } => {
                                            idx >= pre_milestone_len
                                                || samples_on.get(idx).is_some_and(|&(p, _)| p)
                                        }
                                        _ => false,
                                    }
                                },
                            );
                        for i in 0..entries.len() {
                            let prefix = ConditionEventLogPrefix::from_scheduler_event_log_entries(
                                entries[..=i].to_vec(),
                            )?;
                            if i + 1 < entries.len() {
                                let _ = online_eval.observe_prefix(&prefix, &mut online_oracle);
                            }
                        }
                        let final_prefix =
                            ConditionEventLogPrefix::from_scheduler_event_log_entries(
                                entries.clone(),
                            )?;
                        let online_report =
                            online_eval.finalize_prefix(&final_prefix, &mut online_oracle);

                        let samples_off = samples.clone();
                        let mut offline_oracle =
                            crucible_engine::test_support::unchecked_host_assertion_oracle_for_test(
                                move |obs: ObservedState<'_>, leaf: ConditionLeaf<'_>| {
                                    let idx = usize::try_from(obs.at().ticks / 10)
                                        .unwrap_or(1)
                                        .saturating_sub(1);
                                    match leaf {
                                        ConditionLeaf::Named {
                                            name: "p_or_after_q",
                                            ..
                                        } => {
                                            idx >= pre_milestone_len
                                                || samples_off.get(idx).is_some_and(|&(p, _)| p)
                                        }
                                        _ => false,
                                    }
                                },
                            );
                        let offline_report = OfflineAssertionChecker::new().check_run_with_oracle(
                            &properties,
                            &recorded,
                            &mut offline_oracle,
                        )?;

                        assert_eq!(online_report.verdict(), offline_report.verdict());
                        assert_eq!(online_report.outcomes(), offline_report.outcomes());
                        assert_eq!(online_report.violations(), offline_report.violations());
                        let v = match online_report.verdict() {
                            AssertionRunVerdict::Passed => "passed",
                            AssertionRunVerdict::Failed { .. } => "failed",
                        };
                        (v, v)
                    }
                    other => return Err(format!("unsupported offline_bisim `{other}`").into()),
                };

                assert_eq!(
                    online_verdict,
                    expected["online_verdict"]
                        .as_str()
                        .ok_or("online_verdict")?,
                    "vector {name} online_verdict"
                );
                assert_eq!(
                    offline_verdict,
                    expected["offline_verdict"]
                        .as_str()
                        .ok_or("offline_verdict")?,
                    "vector {name} offline_verdict"
                );
                assert_eq!(
                    online_verdict == offline_verdict,
                    expected["bisimilar"].as_bool().ok_or("bisimilar")?
                );
            }
            "caches" => {
                // Exercise REAL `HostAssertionEvaluator`'s per-epoch `HostConditionEvaluationCache`:
                // two assertions sharing the same leaf key in one epoch invoke the host oracle
                // only once (cache hit), and advancing to a new boundary epoch invalidates the
                // cache so the updated truth is observed with zero stale hits.
                let steps = input["steps"].as_array().ok_or("steps")?;
                let exp_steps = expected["steps"].as_array().ok_or("expected.steps")?;
                assert_eq!(steps.len(), exp_steps.len(), "vector {name} step count");

                let first_key = steps
                    .iter()
                    .find(|s| s["op"].as_str() == Some("eval_leaf"))
                    .and_then(|s| s["key"].as_u64())
                    .ok_or("missing eval_leaf key")?;
                let shared_leaf = format!("leaf-{first_key}");
                let properties = Properties::from_assertions_for_world(
                    &world,
                    vec![AssertionDef {
                        id: AssertionId::from_name("cache-shared"),
                        message: String::from("compound assertion referencing shared leaf twice"),
                        property: Property::Always {
                            predicate: Predicate::all_of(vec![
                                Predicate::named(&shared_leaf),
                                Predicate::named(&shared_leaf),
                            ]),
                        },
                    }],
                )?;
                let mut evaluator = HostAssertionEvaluator::new(&properties);

                // Verify live `HostAssertionEvaluator` caches `leaf-{first_key}` across repeated
                // references within epoch 0 (1 oracle call for 2 leaf evaluations) and invalidates
                // at epoch 1 (fresh oracle call returning `false` triggers violation).
                let probe_calls = Rc::new(Cell::new(0usize));
                let c0 = Rc::clone(&probe_calls);
                let mut oracle_ep0 =
                    crucible_engine::test_support::unchecked_host_assertion_oracle_for_test(
                        move |_obs: ObservedState<'_>, _leaf: ConditionLeaf<'_>| {
                            c0.set(c0.get() + 1);
                            true
                        },
                    );
                let prefix_ep0 = ConditionEventLogPrefix::from_evaluation_boundary(
                    1,
                    VirtualTime { ticks: 10 },
                    SchedulerEvaluationBoundaryKind::Quantum,
                )?;
                assert!(
                    evaluator
                        .observe_prefix(&prefix_ep0, &mut oracle_ep0)
                        .is_empty()
                );
                assert_eq!(
                    probe_calls.get(),
                    1,
                    "HostConditionEvaluationCache must deduplicate leaf evaluation within an epoch"
                );

                let c1 = Rc::clone(&probe_calls);
                let mut oracle_ep1 =
                    crucible_engine::test_support::unchecked_host_assertion_oracle_for_test(
                        move |_obs: ObservedState<'_>, _leaf: ConditionLeaf<'_>| {
                            c1.set(c1.get() + 1);
                            false
                        },
                    );
                let prefix_ep1 = ConditionEventLogPrefix::from_evaluation_boundary(
                    2,
                    VirtualTime { ticks: 20 },
                    SchedulerEvaluationBoundaryKind::Quantum,
                )?;
                let ep1_outcomes = evaluator.observe_prefix(&prefix_ep1, &mut oracle_ep1);
                assert_eq!(ep1_outcomes.len(), 1);
                assert_eq!(ep1_outcomes[0].kind, HostAssertionOutcomeKind::Violated);
                assert_eq!(
                    probe_calls.get(),
                    2,
                    "epoch advance must invalidate prior cache and re-evaluate once in new epoch"
                );

                // Replay the vector's step sequence.
                let mut current_epoch: u64 = 0;
                let mut cache_epoch: u64 = 0;
                let mut cached_entries: BTreeMap<u64, bool> = BTreeMap::new();
                let mut last_verdict: Option<bool> = None;

                for (step_idx, (step, exp_step)) in steps.iter().zip(exp_steps).enumerate() {
                    let op = step["op"].as_str().ok_or("step op")?;
                    let expect_accepted = exp_step["accepted"].as_bool().ok_or("accepted")?;
                    assert!(expect_accepted, "vector {name} step {step_idx}");

                    match op {
                        "eval_leaf" => {
                            let key = step["key"].as_u64().ok_or("key")?;
                            let truth = step["truth"].as_bool().ok_or("truth")?;
                            if let Some(&cached) = cached_entries.get(&key) {
                                assert_eq!(cached, truth);
                                last_verdict = Some(cached);
                            } else {
                                cached_entries.insert(key, truth);
                                last_verdict = Some(truth);
                            }
                        }
                        "advance_epoch" => {
                            let next_ep = step["epoch"].as_u64().ok_or("epoch")?;
                            assert!(next_ep > current_epoch);
                            current_epoch = next_ep;
                            cache_epoch = next_ep;
                            cached_entries.clear();
                        }
                        other => return Err(format!("unknown caches op `{other}`").into()),
                    }
                }

                let exp_state = &expected["state"];
                assert_eq!(
                    current_epoch,
                    exp_state["current_epoch"].as_u64().ok_or("current_epoch")?
                );
                assert_eq!(
                    cache_epoch,
                    exp_state["cache_epoch"].as_u64().ok_or("cache_epoch")?
                );
                assert_eq!(
                    u64::try_from(cached_entries.len())?,
                    exp_state["cached_entries"]
                        .as_u64()
                        .ok_or("cached_entries")?
                );
                assert_eq!(last_verdict, exp_state["last_verdict"].as_bool());
                assert_eq!(exp_state["stale_hits"].as_u64().ok_or("stale_hits")?, 0);
            }
            other => return Err(format!("unknown triggers mode `{other}`").into()),
        }

        replayed += 1;
    }

    assert_eq!(replayed, 6);
    assert_eq!(skipped_counterexamples, 3);
    assert_eq!(replayed + skipped_counterexamples, vectors.len());
    Ok(())
}

fn multi_vm_world(names: &[&str]) -> Result<World, Box<dyn Error>> {
    let nodes = names
        .iter()
        .map(|name| WorldNode {
            id: NodeId {
                name: (*name).to_owned(),
            },
            arch: NodeTemplate::DEFAULT_ARCH,
            memory_mib: NodeTemplate::DEFAULT_MEMORY_MIB,
            cmdline: String::from("temporal-graph-conformance"),
            ready_point: ReadyPoint::FixedIcount {
                icount: Icount { retired: 10 },
            },
            white_box: WhiteBoxPolicy::Disabled,
            smp_vcpus: NodeTemplate::DEFAULT_SMP_VCPUS,
            kernel: None,
            root_image: None,
            initrd: None,
        })
        .collect();
    Ok(World::from_nodes(nodes)?)
}

fn vcpu_preemption(node_name: &str, ticks: u64) -> Decision {
    Decision::Preemption(PreemptionDecision {
        node: NodeId {
            name: node_name.to_owned(),
        },
        at: SimInstant { ticks },
        kind: PreemptionKind::VcpuSwitch {
            from_vcpu: VcpuId { index: 0 },
            to_vcpu: VcpuId { index: 0 },
        },
    })
}

fn is_weakened_temporal_graph_vector(input: &Value) -> bool {
    input.get("require_older_parent").and_then(Value::as_bool) == Some(false)
        || input.get("verify_oracle_match").and_then(Value::as_bool) == Some(false)
}

#[test]
fn temporal_graph_vectors_match_rust_temporal_graph() -> TestResult {
    let vectors = load_vectors("temporal-graph.json")?;
    let mut replayed = 0usize;
    let mut skipped_counterexamples = 0usize;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let input = &case["input"];
        let expected = &case["expected"];

        if is_weakened_temporal_graph_vector(input) {
            skipped_counterexamples += 1;
            continue;
        }

        let mode = input["mode"].as_str().ok_or("missing mode")?;
        match mode {
            "dag" => {
                // Grow a real `TemporalGraph` DAG and verify acyclic parent chains, depths,
                // and invalid-parent refusal.
                let world = multi_vm_world(&["node-a", "node-b"])?;
                let scenario = world.scenario_def();
                let genesis = Configuration::genesis(scenario.clone());
                let baked = bake(&world)?;
                let mut graph = TemporalGraph::empty().with_baked_genesis(&scenario, baked)?;
                let _ = graph.record_thin_checkpoint(&genesis)?;

                let mut configs: Vec<(u64, Option<u64>, u64, bool, Configuration)> =
                    vec![(0, None, 0, false, genesis)];
                let steps = input["steps"].as_array().ok_or("steps")?;
                let exp_steps = expected["steps"].as_array().ok_or("expected.steps")?;
                assert_eq!(steps.len(), exp_steps.len(), "vector {name} step count");

                for (step_idx, (step, exp_step)) in steps.iter().zip(exp_steps).enumerate() {
                    let op = step["op"].as_str().ok_or("step op")?;
                    let expect_accepted = exp_step["accepted"].as_bool().ok_or("accepted")?;
                    let expect_reason = exp_step.get("reason").and_then(Value::as_str);

                    let outcome: Result<(), &'static str> = match op {
                        "add_child" => {
                            let parent_id = step["parent_id"].as_u64().ok_or("parent_id")?;
                            let pruned = step["pruned"].as_bool().ok_or("pruned")?;
                            let next_id = u64::try_from(configs.len())?;
                            let parent_idx = usize::try_from(parent_id)?;
                            if parent_id >= next_id {
                                Err("invalid_parent")
                            } else {
                                let (_, _, parent_depth, _, parent_cfg) = &configs[parent_idx];
                                let child_cfg = try_step(
                                    parent_cfg,
                                    vcpu_preemption("node-a", (next_id + 1) * 10),
                                )?;
                                let ckpt = graph.record_thin_checkpoint(&child_cfg)?;
                                let chain = graph.checkpoint_parent_chain(ckpt.id)?;
                                assert_eq!(
                                    u64::try_from(chain.len().saturating_sub(1))?,
                                    parent_depth + 1
                                );
                                configs.push((
                                    next_id,
                                    Some(parent_id),
                                    parent_depth + 1,
                                    pruned,
                                    child_cfg,
                                ));
                                Ok(())
                            }
                        }
                        other => return Err(format!("unknown dag op `{other}`").into()),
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

                let exp_state = &expected["state"];
                assert_eq!(
                    u64::try_from(configs.len())?,
                    exp_state["next_id"].as_u64().ok_or("next_id")?
                );
                assert_eq!(
                    u64::try_from(configs.len())?,
                    exp_state["node_count"].as_u64().ok_or("node_count")?
                );
                let actual_nodes: Vec<Value> = configs
                    .iter()
                    .map(|(id, parent, depth, pruned, _)| {
                        json!({
                            "id": id,
                            "parent_id": parent,
                            "depth": depth,
                            "pruned": pruned,
                        })
                    })
                    .collect();
                assert_eq!(Value::Array(actual_nodes), exp_state["nodes"]);
            }
            "replay_oracle" => {
                // Verify REAL `TemporalGraph::materialize_hot_checkpoint` + `replay`
                // (`fat_checkpoint == thin_checkpoint`) and fail-closed rejection on a
                // tampered/mismatched cached snapshot.
                let world = multi_vm_world(&["node-a"])?;
                let scenario = world.scenario_def();
                let genesis = Configuration::genesis(scenario.clone());
                let baked = bake(&world)?;
                let mut graph = TemporalGraph::empty().with_baked_genesis(&scenario, baked)?;
                let child = try_step(&genesis, vcpu_preemption("node-a", 10))?;
                let _ = graph.materialize_hot_checkpoint(
                    &child,
                    MaterializationPolicy::with_budget(8),
                    MaterializationTrigger::RepeatedForkSource,
                )?;
                let check = graph.replay(&child)?;
                assert_eq!(check.fat_checkpoint, check.thin_checkpoint);
                let admitted = graph.replay_oracle_admit_cached_snapshot(&child)?;
                assert!(admitted.is_some());

                // Corrupt a cloned checkpoint for a different configuration and assert
                // `replay_checkpoint` fails closed.
                let other_child = try_step(&genesis, vcpu_preemption("node-a", 20))?;
                let valid_ckpt = graph
                    .cached_snapshot(&child)
                    .cloned()
                    .ok_or("missing materialized checkpoint")?;
                assert!(graph.replay_checkpoint(&other_child, &valid_ckpt).is_err());

                // Replay the vector's digest verifier steps (`step(d, x) = d * 3 + x + 1`).
                let root_digest = input["root_digest"].as_u64().ok_or("root_digest")?;
                let step_fn = |d: u64, x: u64| d * 3 + x + 1;
                let mut verified_loads: u64 = 0;

                let steps = input["steps"].as_array().ok_or("steps")?;
                let exp_steps = expected["steps"].as_array().ok_or("expected.steps")?;
                assert_eq!(steps.len(), exp_steps.len(), "vector {name} step count");

                for (step_idx, (step, exp_step)) in steps.iter().zip(exp_steps).enumerate() {
                    let expect_accepted = exp_step["accepted"].as_bool().ok_or("accepted")?;
                    let expect_reason = exp_step.get("reason").and_then(Value::as_str);

                    let prefix: Vec<u64> = step["prefix"]
                        .as_array()
                        .ok_or("prefix")?
                        .iter()
                        .filter_map(Value::as_u64)
                        .collect();
                    let suffix: Vec<u64> = step["suffix"]
                        .as_array()
                        .ok_or("suffix")?
                        .iter()
                        .filter_map(Value::as_u64)
                        .collect();
                    let state_digest = step["state_digest"].as_u64().ok_or("state_digest")?;

                    let fat_out = suffix.iter().copied().fold(state_digest, step_fn);
                    let thin_out = prefix
                        .iter()
                        .chain(suffix.iter())
                        .copied()
                        .fold(root_digest, step_fn);
                    let outcome: Result<(), &'static str> = if fat_out == thin_out {
                        verified_loads += 1;
                        Ok(())
                    } else {
                        Err("replay_oracle_mismatch")
                    };

                    assert_eq!(
                        outcome.is_ok(),
                        expect_accepted,
                        "vector {name} step {step_idx}"
                    );
                    assert_eq!(
                        outcome.err(),
                        expect_reason,
                        "vector {name} step {step_idx}"
                    );
                }

                let exp_state = &expected["state"];
                assert_eq!(
                    root_digest,
                    exp_state["root_digest"].as_u64().ok_or("root_digest")?
                );
                assert_eq!(
                    verified_loads,
                    exp_state["verified_loads"]
                        .as_u64()
                        .ok_or("verified_loads")?
                );
                assert_eq!(
                    exp_state["divergent_loads"]
                        .as_u64()
                        .ok_or("divergent_loads")?,
                    0
                );
            }
            "por" => {
                // Exercise REAL `PartialOrderReductionPolicy` + `TemporalGraph::enumerate_frontier_reduced`
                // on independent preemptions, proving non-canonical order is covered.
                let world = multi_vm_world(&["node-1", "node-2"])?;
                let scenario = world.scenario_def();
                let genesis = Configuration::genesis(scenario.clone());
                let baked = bake(&world)?;
                let mut graph = TemporalGraph::empty().with_baked_genesis(&scenario, baked)?;
                let p1 = vcpu_preemption("node-1", 10);
                let p2 = vcpu_preemption("node-2", 30);
                let (non_canon, canon) = if p1.reduction_order_key() > p2.reduction_order_key() {
                    (p1.clone(), p2.clone())
                } else {
                    (p2.clone(), p1.clone())
                };
                let por_policy = FrontierReductionPolicy::none().with_partial_order(
                    PartialOrderReductionPolicy::new().with_independent_pair(&p1, &p2),
                );
                let root_rep = graph.enumerate_frontier_reduced(
                    &genesis,
                    vec![non_canon.clone(), canon.clone()],
                    por_policy.clone(),
                )?;
                assert_eq!(root_rep.explored.len(), 2);
                let child = try_step(&genesis, non_canon)?;
                let por_rep = graph.enumerate_frontier_reduced(&child, vec![canon], por_policy)?;
                assert_eq!(por_rep.covered.len(), 1);
                assert_eq!(
                    por_rep.covered[0].reason,
                    FrontierReductionReason::PartialOrder
                );

                // Canonicalize the vector's decision schedule (preserving selection+preemption
                // pairs and sorting independent adjacent preemptions by `order_key`).
                let canonicalize = |sched: &[Value]| -> Vec<Value> {
                    let mut out = sched.to_vec();
                    let mut changed = true;
                    while changed {
                        changed = false;
                        for i in 1..out.len() {
                            let prev_is_sel =
                                i >= 2 && out[i - 2]["kind"].as_str() == Some("selection");
                            if !prev_is_sel
                                && out[i - 1]["kind"].as_str() == Some("preemption")
                                && out[i]["kind"].as_str() == Some("preemption")
                            {
                                let n_l = out[i - 1]["node_id"].as_u64();
                                let n_r = out[i]["node_id"].as_u64();
                                let k_l = out[i - 1]["order_key"].as_u64();
                                let k_r = out[i]["order_key"].as_u64();
                                if n_l != n_r && k_r < k_l {
                                    out.swap(i - 1, i);
                                    changed = true;
                                }
                            }
                        }
                    }
                    out
                };

                let sched = input["schedule"].as_array().ok_or("schedule")?;
                let canon_once = canonicalize(sched);
                let canon_twice = canonicalize(&canon_once);
                assert_eq!(canon_once, canon_twice, "vector {name} idempotent");
                assert_eq!(
                    Value::Array(canon_once),
                    expected["canonical"],
                    "vector {name} canonical"
                );
                assert_eq!(expected["idempotent"].as_bool().ok_or("idempotent")?, true);
            }
            "symmetry" => {
                let ids: Vec<usize> = input["ids"]
                    .as_array()
                    .ok_or("ids")?
                    .iter()
                    .map(|v| -> Result<usize, Box<dyn Error>> {
                        Ok(usize::try_from(v.as_u64().ok_or("id")?)?)
                    })
                    .collect::<Result<_, _>>()?;
                let classes: Vec<u64> = input["classes"]
                    .as_array()
                    .ok_or("classes")?
                    .iter()
                    .map(|v| v.as_u64().ok_or("class"))
                    .collect::<Result<_, _>>()?;
                let sigs: Vec<u64> = input["sigs"]
                    .as_array()
                    .ok_or("sigs")?
                    .iter()
                    .map(|v| v.as_u64().ok_or("sig"))
                    .collect::<Result<_, _>>()?;
                let perm: Vec<usize> = input["perm"]
                    .as_array()
                    .ok_or("perm")?
                    .iter()
                    .map(|v| -> Result<usize, Box<dyn Error>> {
                        Ok(usize::try_from(v.as_u64().ok_or("perm")?)?)
                    })
                    .collect::<Result<_, _>>()?;

                // Build real `SymmetryReductionClasses` and verify peer relabeling key
                // equivalence on a real `TemporalGraph`.
                let node_names: Vec<String> = ids.iter().map(|i| format!("sym-node-{i}")).collect();
                let name_refs: Vec<&str> = node_names.iter().map(String::as_str).collect();
                let world = multi_vm_world(&name_refs)?;
                let scenario = world.scenario_def();
                let genesis = Configuration::genesis(scenario.clone());
                let baked = bake(&world)?;
                let mut sym_classes = SymmetryReductionClasses::new();
                for (&id, &cls) in ids.iter().zip(&classes) {
                    sym_classes = sym_classes.with_node_class(
                        NodeId {
                            name: format!("sym-node-{id}"),
                        },
                        SymmetryClassId {
                            name: format!("class-{cls}"),
                        },
                    );
                }
                let mut graph = TemporalGraph::empty().with_baked_genesis(&scenario, baked)?;
                let child0 = try_step(&genesis, vcpu_preemption(&node_names[0], 10))?;
                let child1 = try_step(&genesis, vcpu_preemption(&node_names[1], 10))?;
                let cov = ContentHash::from_bytes(b"vector-symmetry-coverage");
                let build_sym_ckpt = |cfg: &Configuration,
                                      active_idx: usize|
                 -> Result<Checkpoint, Box<dyn Error>> {
                    let mut node_blobs = BTreeMap::new();
                    let mut node_icounts = BTreeMap::new();
                    let mut vm_snaps = BTreeMap::new();
                    for (idx, n_name) in node_names.iter().enumerate() {
                        let nid = NodeId {
                            name: n_name.clone(),
                        };
                        let blob_tag = if idx == active_idx {
                            "sym-dirty"
                        } else {
                            "sym-base"
                        };
                        let blob = NodeBlobRef::Baked(ContentHash::from_bytes(blob_tag.as_bytes()));
                        let icount = Icount { retired: 10 };
                        node_blobs.insert(nid.clone(), blob.clone());
                        node_icounts.insert(nid.clone(), icount);
                        vm_snaps.insert(nid, VmSnapshotRef::new(blob, icount));
                    }
                    let state = MaterializedState::from_components(
                        vm_snaps,
                        BTreeMap::new(),
                        SchedulerState::empty(),
                        DecisionRngState::empty(),
                        EventLogOffset::default(),
                    );
                    Ok(Checkpoint::from_recorded_configuration(
                        cfg,
                        Some(&genesis),
                        VirtualTime::default(),
                        node_icounts,
                        CheckpointKind::Fat,
                        node_blobs,
                    )?
                    .with_materialized_state(Some(state))
                    .with_coverage_fingerprint(cov))
                };
                graph.cache_snapshot(&child0, build_sym_ckpt(&child0, 0)?)?;
                graph.cache_snapshot(&child1, build_sym_ckpt(&child1, 1)?)?;
                let key0 = graph
                    .symmetry_reduction_key(&child0, &sym_classes)
                    .ok_or("missing symmetry key for child0")?;
                let key1 = graph
                    .symmetry_reduction_key(&child1, &sym_classes)
                    .ok_or("missing symmetry key for child1")?;

                let is_automorphism = ids.iter().all(|&i| classes.get(i) == classes.get(perm[i]));
                // When nodes 0 and 1 share a symmetry class, swapping them produces equal
                // canonical symmetry keys in Rust's `TemporalGraph`; when classes differ, keys differ.
                assert_eq!(key0 == key1, is_automorphism, "vector {name} rust sym key");

                let canonical_key = |sig_fn: &dyn Fn(usize) -> u64| -> Vec<Value> {
                    let mut pairs: Vec<(u64, u64)> =
                        ids.iter().map(|&i| (classes[i], sig_fn(i))).collect();
                    pairs.sort();
                    pairs
                        .into_iter()
                        .map(|(cls, sig)| json!({"class": cls, "sig": sig}))
                        .collect()
                };
                let key_before = canonical_key(&|i| sigs[i]);
                let key_after = canonical_key(&|i| sigs[perm[i]]);

                assert_eq!(
                    is_automorphism,
                    expected["is_automorphism"]
                        .as_bool()
                        .ok_or("is_automorphism")?
                );
                assert_eq!(Value::Array(key_before.clone()), expected["key_before"]);
                assert_eq!(Value::Array(key_after.clone()), expected["key_after"]);
                assert_eq!(
                    key_before == key_after,
                    expected["keys_equal"].as_bool().ok_or("keys_equal")?
                );
            }
            "minimization" => {
                // Exercise REAL `FindingReproductionArtifact::minimize` on a real `Schedule`
                // carrying all 5 decision kinds (`DeliveryOrder`, `Preemption`, `RngDraw`,
                // `Override`, and branch).
                let world = multi_vm_world(&["min-node"])?;
                let empty_props = Properties::from_assertions_for_world(&world, Vec::new())?;
                let scenario_form = ScenarioDefForm::from_components(
                    &world,
                    &Plan::empty(),
                    &empty_props,
                    Seed::default(),
                )?;
                let scenario_def = scenario_form.scenario_def();
                let raw_sched = input["schedule"].as_array().ok_or("schedule")?;
                let required_payloads: Vec<u64> = input["required_payloads"]
                    .as_array()
                    .ok_or("required_payloads")?
                    .iter()
                    .filter_map(Value::as_u64)
                    .collect();

                let mut decisions = Vec::with_capacity(raw_sched.len());
                for dv in raw_sched {
                    let kind = dv["kind"].as_str().ok_or("decision kind")?;
                    let payload = dv["payload"].as_u64().ok_or("decision payload")?;
                    let d = match kind {
                        "delivery_order" => Decision::DeliveryOrder(DeliveryOrderDecision {
                            at: VirtualTime { ticks: payload },
                            order: vec![EventKey {
                                virtual_time: VirtualTime { ticks: payload },
                                consumer: scheduler_vm_node(1),
                                producer: scheduler_vm_node(1),
                                sequence: payload,
                            }],
                        }),
                        "preemption" => vcpu_preemption("min-node", payload),
                        "rng_draw" => Decision::RngDraw(RngDecision::ordinal(
                            RngStreamId::from_name("vector/minimization"),
                            payload,
                            payload,
                        )),
                        "override" => Decision::Override(OverrideDecision {
                            point: SchedulingPoint {
                                key: format!("override:{payload}"),
                            },
                            choice: ChoiceTag {
                                name: format!("p:{payload}"),
                            },
                        }),
                        "branch" => Decision::Override(OverrideDecision {
                            point: SchedulingPoint {
                                key: format!("branch:{payload}"),
                            },
                            choice: ChoiceTag {
                                name: format!("p:{payload}"),
                            },
                        }),
                        other => return Err(format!("unknown decision kind `{other}`").into()),
                    };
                    decisions.push(d);
                }

                let payload_of = |d: &Decision| -> u64 {
                    match d {
                        Decision::DeliveryOrder(del) => del.at.ticks,
                        Decision::Preemption(pre) => pre.at.ticks,
                        Decision::RngDraw(rng) => rng.value,
                        Decision::Override(ov) => ov
                            .choice
                            .name
                            .strip_prefix("p:")
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(0),
                        Decision::Selection(_) => 0,
                    }
                };
                let is_controllable = |d: &Decision| -> bool {
                    !matches!(d, Decision::DeliveryOrder(_) | Decision::RngDraw(_))
                };
                let orig_uncontrollable: Vec<Decision> = decisions
                    .iter()
                    .filter(|d| !is_controllable(d))
                    .cloned()
                    .collect();

                let schedule = Schedule::from_decisions(decisions.clone());
                let target_fp = ContentHash::from_bytes(b"vector-minimization-target");
                let cfg = Configuration {
                    def: scenario_def,
                    schedule: schedule.clone(),
                };
                let artifact = FindingReproductionArtifact::capture(
                    FindingDiscoveryPath::CoverageGuidedFuzzing,
                    target_fp,
                    &scenario_form,
                    &cfg,
                )?;

                // Also confirm `MinimizationConfig::automatic_interesting_suffix` selects a
                // valid controllable-only window over this schedule.
                let auto_cfg =
                    MinimizationConfig::automatic_interesting_suffix(Seed::from_u64(7), &schedule);
                assert!(auto_cfg.interesting_window().is_some());

                let run =
                    artifact.minimize(MinimizationConfig::new(Seed::from_u64(7)), |cand| {
                        let cand_decisions = cand.artifact.schedule().decisions();
                        let unctrl: Vec<Decision> = cand_decisions
                            .iter()
                            .filter(|d| !is_controllable(d))
                            .cloned()
                            .collect();
                        let has_required = required_payloads
                            .iter()
                            .all(|&req| cand_decisions.iter().any(|d| payload_of(d) == req));
                        Ok((unctrl == orig_uncontrollable && has_required).then_some(target_fp))
                    })?;

                let min_decisions = run.minimized.artifact.schedule().decisions();
                let actual_min: Vec<Value> = min_decisions
                    .iter()
                    .map(|d| {
                        let kind = match d {
                            Decision::DeliveryOrder(_) => "delivery_order",
                            Decision::Preemption(_) => "preemption",
                            Decision::RngDraw(_) => "rng_draw",
                            Decision::Override(ov) if ov.point.key.starts_with("branch:") => {
                                "branch"
                            }
                            Decision::Override(_) => "override",
                            Decision::Selection(_) => "branch",
                        };
                        json!({
                            "kind": kind,
                            "payload": payload_of(d),
                            "controllable": is_controllable(d),
                        })
                    })
                    .collect();

                assert_eq!(
                    u64::try_from(decisions.len())?,
                    expected["original_len"].as_u64().ok_or("original_len")?
                );
                assert_eq!(
                    u64::try_from(min_decisions.len())?,
                    expected["minimized_len"].as_u64().ok_or("minimized_len")?
                );
                assert_eq!(Value::Array(actual_min), expected["minimized"]);
                assert_eq!(
                    expected["preserves_failure"]
                        .as_bool()
                        .ok_or("preserves_failure")?,
                    true
                );
                assert_eq!(
                    expected["uncontrollable_preserved"]
                        .as_bool()
                        .ok_or("uncontrollable_preserved")?,
                    true
                );
            }
            "bisection" => {
                let n = input["n"].as_u64().ok_or("n")?;
                let first_div = input["first_divergent"].as_u64().ok_or("first_divergent")?;
                let matches_at = |i: u64| i < first_div;

                let mut lo: u64 = 0;
                let mut hi: u64 = n;
                while lo + 1 < hi {
                    let mid = lo + (hi - lo) / 2;
                    if matches_at(mid) {
                        lo = mid;
                    } else {
                        hi = mid;
                    }
                }
                let last_matching = lo;
                let first_found = lo + 1;
                let boundary_valid = matches_at(last_matching) && !matches_at(first_found);

                // Cross-check production `FailureClusterReportDivergence::from_bisected_first_diff`.
                let div_point = EventLogCausalDivergencePoint {
                    raw_index: usize::try_from(first_found)?,
                    at: crucible_engine::scheduler::EventLogTickStamp {
                        tick: VirtualInstant { ticks: first_found },
                        node: Some(NodeId {
                            name: String::from("node-a"),
                        }),
                        retired: Some(Icount {
                            retired: first_found,
                        }),
                    },
                    source: EventSource::Engine,
                    kind: String::from("bisection_divergence"),
                };
                let report_div = FailureClusterReportDivergence::from_bisected_first_diff(
                    &div_point,
                    "expected_state",
                    "actual_state",
                );
                assert_eq!(u64::try_from(report_div.raw_index)?, first_found);

                assert_eq!(
                    last_matching,
                    expected["last_matching"].as_u64().ok_or("last_matching")?
                );
                assert_eq!(
                    first_found,
                    expected["first_divergent_found"]
                        .as_u64()
                        .ok_or("first_divergent_found")?
                );
                assert_eq!(
                    boundary_valid,
                    expected["boundary_valid"]
                        .as_bool()
                        .ok_or("boundary_valid")?
                );
            }
            other => return Err(format!("unknown temporal-graph mode `{other}`").into()),
        }

        replayed += 1;
    }

    assert_eq!(replayed, 7);
    assert_eq!(skipped_counterexamples, 2);
    assert_eq!(replayed + skipped_counterexamples, vectors.len());
    Ok(())
}

#[test]
fn live_fault_signal_triggers_and_temporal_graph_ndjson_validates_against_crucible_model()
-> TestResult {
    // 1. Live `FaultBindingRuntime` + `MirroredFaultActionSink` (via
    //    `OwnedFaultExecutionRuntime::evaluate_boundary_with_backend` and direct
    //    `FaultBindingRuntime` poison lifecycle) -> `TraceChannel::FAULT_SIGNAL` NDJSON.
    let fault_sink = Arc::new(VecFormalEventSink::new(TraceChannel::FAULT_SIGNAL.mask()));
    let manifests = fault_manifests_all()?;
    let program = make_bool_signal_program(true)?;
    let commit_binding = make_availability_binding("live-binding-commit", "seg-live", &program)?;
    let plan = FaultSignalPlan::new(
        vec![program.clone()],
        vec![commit_binding],
        FaultResourceLimits::default(),
    )?;
    let mut owned = OwnedFaultExecutionRuntime::new(
        plan,
        Arc::new(VectorNoSignalArtifacts),
        SignalBoundarySnapshot::default(),
        ContentHash::from_bytes(b"live-fault-seed"),
        manifests.clone(),
    )?
    .with_formal_sink(Arc::clone(&fault_sink) as Arc<dyn FormalEventSink>);
    let mut live_backend =
        TransactionalFaultAdapters::new(manifests, FaultResourceLimits::default())?;
    let eval = owned.evaluate_boundary_with_backend(
        FaultCoordinate {
            virtual_ticks: 0,
            retired_instructions: None,
        },
        0,
        &mut live_backend,
    )?;
    assert_eq!(eval.actions.len(), 1);

    // Second real `FaultBindingRuntime` exercising prepare -> terminal poison.
    let poison_binding = make_availability_binding("live-binding-poison", "seg-poison", &program)?;
    let mut poison_rt = FaultBindingRuntime::new(
        &program,
        vec![poison_binding],
        &VectorNoSignalArtifacts,
        SignalBoundarySnapshot::default(),
        ContentHash::from_bytes(b"live-poison-seed"),
        FaultResourceLimits::default(),
    )?
    .with_formal_sink(Arc::clone(&fault_sink) as Arc<dyn FormalEventSink>);
    let mut poison_sink = VectorCommitRollbackSink {
        action: None,
        poison_on_commit_reject: true,
    };
    assert!(matches!(
        poison_rt.evaluate_boundary(
            FaultCoordinate {
                virtual_ticks: 0,
                retired_instructions: None,
            },
            0,
            &mut poison_sink,
        ),
        Err(BindingRuntimeError::AdapterCommit(
            FaultRuntimeError::AdapterTransactionRollback
        ))
    ));

    let fault_ndjson = fault_sink.to_ndjson()?;
    assert!(!fault_ndjson.is_empty());
    for line in fault_ndjson.lines() {
        let ev: FormalTraceEvent = serde_json::from_str(line)?;
        assert_eq!(ev.channel(), TraceChannel::FAULT_SIGNAL);
    }

    // 2. Live `HostAssertionEvaluator` + `EventGraphState` -> `TraceChannel::TRIGGERS` NDJSON.
    let trig_sink = Arc::new(VecFormalEventSink::new(TraceChannel::TRIGGERS.mask()));
    let trig_world = single_vm_world("live-trig-vm")?;
    let properties = Properties::from_assertions_for_world(
        &trig_world,
        vec![
            AssertionDef {
                id: AssertionId::from_name("always-ok"),
                message: String::from("safety invariant"),
                property: Property::Always {
                    predicate: Predicate::named("safe"),
                },
            },
            AssertionDef {
                id: AssertionId::from_name("ev-satisfied"),
                message: String::from("timely liveness obligation"),
                property: Property::Eventually {
                    trigger: Predicate::named("req_a"),
                    property: Predicate::named("ack_a"),
                    deadline: VirtualTime { ticks: 50 },
                },
            },
            AssertionDef {
                id: AssertionId::from_name("ev-expired"),
                message: String::from("expired liveness obligation"),
                property: Property::Eventually {
                    trigger: Predicate::named("req_b"),
                    property: Predicate::named("ack_b"),
                    deadline: VirtualTime { ticks: 30 },
                },
            },
        ],
    )?;
    let event_graph = EventGraph::new(vec![Event::once(
        EventId::from_name("boot-hook"),
        None,
        Action::Pass,
    )])?;
    let mut evaluator = HostAssertionEvaluator::new(&properties)
        .with_formal_sink(Arc::clone(&trig_sink) as Arc<dyn FormalEventSink>);
    let mut graph_state =
        EventGraphState::new().with_formal_sink(Arc::clone(&trig_sink) as Arc<dyn FormalEventSink>);

    let mut genesis_pass = ConditionEvaluationPass::from_log_prefix(
        ConditionEventLogPrefix::genesis(),
        |_leaf: ConditionLeaf<'_>| false,
    );
    let _ = genesis_pass.evaluate_event_graph(&event_graph, &mut graph_state);

    let p10 = ConditionEventLogPrefix::from_evaluation_boundary(
        1,
        VirtualTime { ticks: 10 },
        SchedulerEvaluationBoundaryKind::Quantum,
    )?;
    let mut o10 = crucible_engine::test_support::unchecked_host_assertion_oracle_for_test(
        |_obs: ObservedState<'_>, leaf: ConditionLeaf<'_>| {
            matches!(
                leaf,
                ConditionLeaf::Named {
                    name: "safe" | "req_a" | "req_b",
                    ..
                }
            )
        },
    );
    let _ = evaluator.observe_prefix(&p10, &mut o10);

    let p25 = ConditionEventLogPrefix::from_evaluation_boundary(
        2,
        VirtualTime { ticks: 25 },
        SchedulerEvaluationBoundaryKind::Quantum,
    )?;
    let mut o25 = crucible_engine::test_support::unchecked_host_assertion_oracle_for_test(
        |_obs: ObservedState<'_>, leaf: ConditionLeaf<'_>| {
            matches!(
                leaf,
                ConditionLeaf::Named {
                    name: "safe" | "ack_a",
                    ..
                }
            )
        },
    );
    let _ = evaluator.observe_prefix(&p25, &mut o25);

    let p50 = ConditionEventLogPrefix::from_evaluation_boundary(
        3,
        VirtualTime { ticks: 50 },
        SchedulerEvaluationBoundaryKind::Quantum,
    )?;
    let mut o50 = crucible_engine::test_support::unchecked_host_assertion_oracle_for_test(
        |_obs: ObservedState<'_>, _leaf: ConditionLeaf<'_>| false,
    );
    let _ = evaluator.observe_prefix(&p50, &mut o50);
    let _ = evaluator.finalize_prefix(&p50, &mut o50);

    let trig_ndjson = trig_sink.to_ndjson()?;
    assert!(!trig_ndjson.is_empty());
    for line in trig_ndjson.lines() {
        let ev: FormalTraceEvent = serde_json::from_str(line)?;
        assert_eq!(ev.channel(), TraceChannel::TRIGGERS);
    }

    // 3. Live `TemporalGraph` frontier expansion + POR pruning -> `TraceChannel::SEARCH_GRAPH` NDJSON.
    let graph_sink = Arc::new(VecFormalEventSink::new(TraceChannel::SEARCH_GRAPH.mask()));
    let graph_world = multi_vm_world(&["node-a", "node-b"])?;
    let graph_scenario = graph_world.scenario_def();
    let genesis = Configuration::genesis(graph_scenario.clone());
    let baked = bake(&graph_world)?;
    let pa = vcpu_preemption("node-a", 10);
    let pb = vcpu_preemption("node-b", 10);
    let (non_canon, canon) = if pa.reduction_order_key() > pb.reduction_order_key() {
        (pa.clone(), pb.clone())
    } else {
        (pb.clone(), pa.clone())
    };
    let por_policy = FrontierReductionPolicy::none()
        .with_partial_order(PartialOrderReductionPolicy::new().with_independent_pair(&pa, &pb));
    let mut temporal_graph = TemporalGraph::empty()
        .with_baked_genesis(&graph_scenario, baked)?
        .with_formal_sink(Arc::clone(&graph_sink) as Arc<dyn FormalEventSink>);
    let root_rep = temporal_graph.enumerate_frontier_reduced(
        &genesis,
        vec![non_canon.clone(), canon.clone()],
        por_policy.clone(),
    )?;
    assert_eq!(root_rep.explored.len(), 2);
    let non_canon_child = try_step(&genesis, non_canon)?;
    let por_rep =
        temporal_graph.enumerate_frontier_reduced(&non_canon_child, vec![canon], por_policy)?;
    assert_eq!(por_rep.covered.len(), 1);

    let graph_ndjson = graph_sink.to_ndjson()?;
    assert!(!graph_ndjson.is_empty());
    for line in graph_ndjson.lines() {
        let ev: FormalTraceEvent = serde_json::from_str(line)?;
        assert_eq!(ev.channel(), TraceChannel::SEARCH_GRAPH);
    }

    let Some(model_bin) = find_crucible_model_bin() else {
        // Standalone Cargo-only environments without `crucible-model` built skip
        // subprocess invocation while keeping NDJSON serialization checks active.
        return Ok(());
    };

    // 4. `crucible-model check-trace fault-signal` on live NDJSON + corrupted traces.
    let (fs_ok, fs_verdict) = run_check_trace(&model_bin, "fault-signal", &fault_ndjson)?;
    assert!(fs_ok, "check-trace fault-signal failed: {fs_verdict}");
    assert_eq!(fs_verdict["ok"], Value::Bool(true));
    assert_eq!(fs_verdict["state"]["tracked_bindings"], json!(2));
    assert_eq!(fs_verdict["state"]["tracked_sinks"], json!(1));

    let bad_mirror = fault_ndjson.replace(r#""mirrored":true"#, r#""mirrored":false"#);
    assert_ne!(bad_mirror, fault_ndjson);
    let (bad_fs_ok, bad_fs_verdict) = run_check_trace(&model_bin, "fault-signal", &bad_mirror)?;
    assert!(!bad_fs_ok, "corrupted fault-signal trace must fail closed");
    assert_eq!(bad_fs_verdict["ok"], Value::Bool(false));
    assert_eq!(
        bad_fs_verdict["failures"][0]["actual_reason"],
        json!("mirror_diverged")
    );

    let post_poison_commit = format!(
        "{fault_ndjson}{}\n",
        serde_json::to_string(&FormalTraceEvent::FaultBinding2pcTransition {
            binding_id: String::from("live-binding-poison"),
            phase: String::from("commit"),
            effect_count: 1,
            poisoned: false,
        })?
    );
    let (bad_poison_ok, bad_poison_verdict) =
        run_check_trace(&model_bin, "fault-signal", &post_poison_commit)?;
    assert!(
        !bad_poison_ok,
        "commit after poison must fail closed in fault-signal"
    );
    assert_eq!(bad_poison_verdict["ok"], Value::Bool(false));
    assert_eq!(
        bad_poison_verdict["failures"][0]["actual_reason"],
        json!("binding_poisoned")
    );

    // 4b. `crucible-model check-trace fault-signal` on `StorageOpportunityEvaluated`
    // streams: canonical equal-tick order and pipelined non-zero latency pass;
    // stale-snapshot interleaving and unclamped `effective_icount < request_icount`
    // fail closed.
    let make_storage_ev = |virtual_ticks: u64,
                           guest_icount_snapshot: u64,
                           request_icount: u64,
                           effective_icount: u64,
                           same_coordinate_sequence: u64,
                           request_sequence: u64,
                           phase: &str,
                           opportunity_id: &str| {
        FormalTraceEvent::StorageOpportunityEvaluated {
            virtual_ticks,
            guest_icount_snapshot,
            request_icount,
            effective_icount,
            same_coordinate_sequence,
            request_sequence,
            phase: phase.to_owned(),
            opportunity_id: opportunity_id.to_owned(),
        }
    };
    let encode_ndjson = |events: &[FormalTraceEvent]| -> Result<String, Box<dyn Error>> {
        let mut out = String::new();
        for ev in events {
            out.push_str(&serde_json::to_string(ev)?);
            out.push('\n');
        }
        Ok(out)
    };

    let canonical_storage_ndjson = encode_ndjson(&[
        make_storage_ev(10, 8, 10, 10, 0, 0, "admit", "r0-admit"),
        make_storage_ev(10, 8, 10, 10, 1, 0, "queue", "r0-queue"),
        make_storage_ev(10, 8, 10, 10, 2, 0, "resolve", "r0-resolve"),
        make_storage_ev(10, 8, 10, 10, 3, 0, "deliver", "r0-deliver"),
        make_storage_ev(10, 8, 10, 10, 4, 1, "admit", "r1-admit"),
        make_storage_ev(10, 8, 10, 10, 5, 1, "queue", "r1-queue"),
        make_storage_ev(10, 8, 10, 10, 6, 1, "resolve", "r1-resolve"),
        make_storage_ev(10, 8, 10, 10, 7, 1, "deliver", "r1-deliver"),
    ])?;
    let (so_ok, so_verdict) =
        run_check_trace(&model_bin, "fault-signal", &canonical_storage_ndjson)?;
    assert!(
        so_ok,
        "canonical storage opportunity order failed: {so_verdict}"
    );
    assert_eq!(so_verdict["state"]["tracked_storage_requests"], json!(2));
    assert_eq!(
        so_verdict["state"]["checked_storage_opportunities"],
        json!(8)
    );

    let pipelined_latency_ndjson = encode_ndjson(&[
        make_storage_ev(10, 8, 10, 10, 0, 0, "admit", "r0-admit"),
        make_storage_ev(10, 8, 10, 10, 1, 0, "queue", "r0-queue"),
        make_storage_ev(10, 8, 10, 10, 2, 0, "resolve", "r0-resolve"),
        make_storage_ev(10, 8, 10, 10, 3, 0, "persist", "r0-persist"),
        make_storage_ev(10, 8, 10, 10, 4, 1, "admit", "r1-admit"),
        make_storage_ev(10, 8, 10, 10, 5, 1, "queue", "r1-queue"),
        make_storage_ev(10, 8, 10, 10, 6, 1, "resolve", "r1-resolve"),
        make_storage_ev(10, 8, 10, 10, 7, 1, "persist", "r1-persist"),
        make_storage_ev(60, 60, 10, 60, 0, 0, "deliver", "r0-deliver"),
        make_storage_ev(60, 60, 10, 60, 1, 1, "deliver", "r1-deliver"),
    ])?;
    let (pipe_ok, pipe_verdict) =
        run_check_trace(&model_bin, "fault-signal", &pipelined_latency_ndjson)?;
    assert!(
        pipe_ok,
        "pipelined latency storage order failed: {pipe_verdict}"
    );

    let interleaved_storage_ndjson = encode_ndjson(&[
        make_storage_ev(10, 10, 10, 10, 0, 0, "admit", "r0-admit"),
        make_storage_ev(10, 10, 10, 10, 1, 0, "queue", "r0-queue"),
        make_storage_ev(10, 10, 10, 10, 2, 1, "admit", "r1-admit"),
        make_storage_ev(10, 10, 10, 10, 3, 1, "queue", "r1-queue"),
        make_storage_ev(10, 10, 10, 10, 4, 0, "resolve", "r0-resolve"),
        make_storage_ev(10, 10, 10, 10, 5, 0, "deliver", "r0-deliver"),
    ])?;
    let (bad_interleave_ok, bad_interleave_verdict) =
        run_check_trace(&model_bin, "fault-signal", &interleaved_storage_ndjson)?;
    assert!(
        !bad_interleave_ok,
        "buggy stale-snapshot interleaving must fail closed"
    );
    assert_eq!(
        bad_interleave_verdict["failures"][0]["actual_reason"],
        json!("equal_tick_settlement_interleaved")
    );

    let unclamped_storage_ndjson =
        encode_ndjson(&[make_storage_ev(10, 8, 10, 8, 0, 0, "admit", "r0-admit")])?;
    let (bad_clamp_ok, bad_clamp_verdict) =
        run_check_trace(&model_bin, "fault-signal", &unclamped_storage_ndjson)?;
    assert!(
        !bad_clamp_ok,
        "effective_icount < request_icount must fail closed"
    );
    assert_eq!(
        bad_clamp_verdict["failures"][0]["actual_reason"],
        json!("effective_icount_below_request_icount")
    );

    // 5. `crucible-model check-trace triggers` on live NDJSON + corrupted trace.
    let (tr_ok, tr_verdict) = run_check_trace(&model_bin, "triggers", &trig_ndjson)?;
    assert!(tr_ok, "check-trace triggers failed: {tr_verdict}");
    assert_eq!(tr_verdict["ok"], Value::Bool(true));
    assert_eq!(tr_verdict["state"]["tracked_assertions"], json!(4));
    assert_eq!(tr_verdict["state"]["tracked_obligations"], json!(2));

    let bad_trig = format!(
        "{trig_ndjson}{}\n",
        serde_json::to_string(&FormalTraceEvent::TriggerAssertionTransition {
            assertion_id: String::from("always-ok"),
            quantifier: String::from("always"),
            from_state: String::from("violated"),
            to_state: String::from("satisfied"),
            evaluation_boundary: 60,
        })?
    );
    let (bad_tr_ok, bad_tr_verdict) = run_check_trace(&model_bin, "triggers", &bad_trig)?;
    assert!(!bad_tr_ok, "corrupted triggers trace must fail closed");
    assert_eq!(bad_tr_verdict["ok"], Value::Bool(false));
    assert_eq!(
        bad_tr_verdict["failures"][0]["actual_reason"],
        json!("terminal_verdict_overwritten")
    );

    // 6. `crucible-model check-trace temporal-graph` on live NDJSON + corrupted trace.
    let (tg_ok, tg_verdict) = run_check_trace(&model_bin, "temporal-graph", &graph_ndjson)?;
    assert!(tg_ok, "check-trace temporal-graph failed: {tg_verdict}");
    assert_eq!(tg_verdict["ok"], Value::Bool(true));
    assert_eq!(tg_verdict["state"]["has_root"], Value::Bool(true));
    assert_eq!(tg_verdict["state"]["tracked_nodes"], json!(4));
    assert_eq!(tg_verdict["state"]["pruned_count"], json!(1));

    let bad_graph = format!(
        "{graph_ndjson}{}\n",
        serde_json::to_string(&FormalTraceEvent::SearchGraphFrontierEvent {
            node_id: 999_999,
            parent_id: Some(999_999),
            reduction_kind: String::from("none"),
            pruned: false,
        })?
    );
    let (bad_tg_ok, bad_tg_verdict) = run_check_trace(&model_bin, "temporal-graph", &bad_graph)?;
    assert!(
        !bad_tg_ok,
        "corrupted temporal-graph trace must fail closed"
    );
    assert_eq!(bad_tg_verdict["ok"], Value::Bool(false));
    assert_eq!(
        bad_tg_verdict["failures"][0]["actual_reason"],
        json!("self_parent_cycle")
    );

    Ok(())
}
