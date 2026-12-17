//! End-to-end integration tests for the `crucible.formal-oracle.v1` sidecar
//! client, 0-quantum-slip `PauseReason::OracleViolation` break-on-violation
//! debugging, `reverse-step` recovery, `FailClosed` finding signatures, and
//! fail-closed infrastructure error handling.

#![forbid(unsafe_code)]

use std::error::Error;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crucible_engine::{
    ChoiceCandidate, ChoiceTag, Configuration, ContentHash, DebugCoordinate, DebugGdbEndpoint,
    DebugReverseStepGrain, DebugReverseStepReport, DebugReverseStepRequest,
    DebugRuntimeRepositionReport, DebugRuntimeRepositionRequest, Decision, EventLog,
    EventLogOffset, FailureKind, FormalEventSink, FormalTraceCapabilityError, FormalTraceEvent,
    GdbAttachInfo, GdbListen, Icount, LeanWorkloadViolation, NodeId, NodeTemplate, OracleEncoding,
    OracleHelloCapabilities, OracleProtocolVersion, OverrideDecision, QuantumLoop, QuantumOutcome,
    QuantumRequest, ReadyPoint, RuntimeState, SchedulerError, SchedulerEvaluationBoundaryKind,
    SchedulingPoint, SignaturePolicy, TemporalGraph, TraceChannel, TraceConfig, TraceProfile,
    VirtualTime, VmArchitecture, WhiteBoxPolicy, World, WorldNode, bake, try_step,
};
use crucible_session::{
    CommandReply, Engine, EngineState, FormalOracleClient, FormalOracleError, FormalOracleHook,
    FormalOracleMode, FormalOracleSpawnConfig, OracleStepVerdict, Outcome, PauseReason, QueryKind,
    QueryResult, SessionActor, SessionCommand, SessionError, SessionFormalTraceSink,
};
use serde_json::json;
use tokio::sync::mpsc;

type TestResult = Result<(), Box<dyn Error>>;

fn formal_bin_path(env_var: &str, binary_name: &str) -> Option<PathBuf> {
    if let Some(path) = std::env::var_os(env_var) {
        let candidate = PathBuf::from(path);
        if candidate.is_file() {
            return Some(candidate);
        }
    }

    if let Some(manifest_dir) = option_env!("CARGO_MANIFEST_DIR") {
        if let Some(workspace_root) = Path::new(manifest_dir)
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        {
            let candidate = workspace_root
                .join("formal/crucible/.lake/build/bin")
                .join(binary_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(binary_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    None
}

fn require_spatial_pacing_oracle() -> PathBuf {
    formal_bin_path("SPATIAL_PACING_ORACLE", "spatial-pacing-oracle").unwrap_or_else(|| {
        panic!(
            "compiled spatial-pacing-oracle binary not found via SPATIAL_PACING_ORACLE, \
             formal/crucible/.lake/build/bin/, or PATH"
        )
    })
}

fn require_crucible_model() -> PathBuf {
    formal_bin_path("CRUCIBLE_MODEL", "crucible-model").unwrap_or_else(|| {
        panic!(
            "compiled crucible-model binary not found via CRUCIBLE_MODEL, \
             formal/crucible/.lake/build/bin/, or PATH"
        )
    })
}

fn node_id(name: &str) -> NodeId {
    NodeId {
        name: name.to_owned(),
    }
}

fn build_debug_world() -> Result<(World, Configuration, TemporalGraph), Box<dyn Error>> {
    let world = World::from_nodes(vec![WorldNode {
        id: node_id("sat-tx"),
        arch: VmArchitecture::X86_64,
        memory_mib: NodeTemplate::DEFAULT_MEMORY_MIB,
        cmdline: String::from("console=ttyS0"),
        ready_point: ReadyPoint::FixedIcount {
            icount: Icount { retired: 100 },
        },
        white_box: WhiteBoxPolicy::Disabled,
        smp_vcpus: NodeTemplate::DEFAULT_SMP_VCPUS,
        kernel: None,
        root_image: None,
        initrd: None,
    }])?;
    let scenario = world.scenario_def();
    let root = Configuration::genesis(scenario.clone());
    let baked = bake(&world)?;
    let graph = TemporalGraph::empty().with_baked_genesis(&scenario, baked)?;
    Ok((world, root, graph))
}

/// Deterministic multi-quantum loop that advances one `Decision` and appends a
/// real `EvaluationBoundary(Quantum)` event per quantum, emits scripted
/// `FormalTraceEvent`s into the session's `SessionFormalTraceSink`, and
/// implements debugger gdbstub attach + runtime reposition.
struct ScriptedFormalWorkloadLoop {
    sink: Arc<Mutex<Option<Arc<SessionFormalTraceSink>>>>,
    quantum_events: Vec<Vec<FormalTraceEvent>>,
    driven_quanta: Arc<AtomicU64>,
    event_log: EventLog,
    ticks_per_quantum: u64,
}

impl ScriptedFormalWorkloadLoop {
    fn new(
        sink: Arc<Mutex<Option<Arc<SessionFormalTraceSink>>>>,
        quantum_events: Vec<Vec<FormalTraceEvent>>,
        driven_quanta: Arc<AtomicU64>,
    ) -> Self {
        Self {
            sink,
            quantum_events,
            driven_quanta,
            event_log: EventLog::new(),
            ticks_per_quantum: 10_000,
        }
    }
}

impl QuantumLoop for ScriptedFormalWorkloadLoop {
    fn drive_quantum(&mut self, request: QuantumRequest) -> Result<QuantumOutcome, SchedulerError> {
        let quantum_num = self.driven_quanta.fetch_add(1, Ordering::SeqCst) + 1;
        let idx = usize::try_from(quantum_num.saturating_sub(1)).unwrap_or(usize::MAX);

        let decision = Decision::Override(OverrideDecision {
            point: SchedulingPoint {
                key: String::from("formal-oracle/quantum"),
            },
            choice: ChoiceTag {
                name: format!("q{quantum_num}"),
            },
        });
        let next_config = try_step(&request.configuration, decision.clone()).map_err(|error| {
            SchedulerError::BoundaryViolation {
                message: error.to_string(),
            }
        })?;

        if let Ok(guard) = self.sink.lock()
            && let Some(sink) = guard.as_ref()
            && let Some(events) = self.quantum_events.get(idx)
        {
            for event in events {
                sink.record(event.clone());
            }
        }

        let frontier = VirtualTime {
            ticks: quantum_num.saturating_mul(self.ticks_per_quantum),
        };
        let append = self
            .event_log
            .append_evaluation_boundary(frontier, SchedulerEvaluationBoundaryKind::Quantum)?;

        Ok(QuantumOutcome {
            configuration: next_config,
            frontier,
            advanced_node: None,
            resolved_events: Vec::new(),
            decisions: vec![decision],
            discovered_choices: Vec::new(),
            event_log_entries: append.entries,
            event_log_segment_bytes: append.segment_bytes,
            event_log_segment_text: append.segment_text,
            event_log_segment_hash: append.segment_hash,
            event_log_offset: append.offset,
            scheduler_quiescence: None,
        })
    }

    fn open_gdbstub(
        &mut self,
        node: NodeId,
        listen: GdbListen,
    ) -> Result<GdbAttachInfo, SchedulerError> {
        GdbAttachInfo::new(node, "tcp:127.0.0.1:9101", listen).map_err(SchedulerError::from)
    }

    fn resolve_debug_coordinate_runtime_evidence(
        &self,
        target_coordinate: &DebugCoordinate,
        runtime: &RuntimeState,
    ) -> Result<RuntimeState, SchedulerError> {
        let mut updated = runtime.clone();
        if let DebugCoordinate::EventSequence(sequence) = target_coordinate {
            updated.event_log =
                EventLogOffset::new(ContentHash::default(), 0, sequence.saturating_add(1));
        }
        Ok(updated)
    }

    fn reposition_debug_runtime(
        &mut self,
        request: DebugRuntimeRepositionRequest,
    ) -> Result<DebugRuntimeRepositionReport, SchedulerError> {
        let next_endpoint = if request.current_qemu_gdbstub.as_str().ends_with(":9101") {
            "tcp:127.0.0.1:9102"
        } else {
            "tcp:127.0.0.1:9101"
        };
        let endpoint = DebugGdbEndpoint::new("qemu_gdbstub", next_endpoint).map_err(|error| {
            SchedulerError::BoundaryViolation {
                message: error.to_string(),
            }
        })?;
        Ok(DebugRuntimeRepositionReport::completed(
            &request, endpoint, 1,
        ))
    }
}

fn spatial_pacing_events_violating_at_quantum_3() -> Vec<Vec<FormalTraceEvent>> {
    vec![
        // Quantum 1: clear link (8 Mbps, 4 ms RTT => 4000 B BDP) + paced 256 B Class 0 frame.
        vec![
            FormalTraceEvent::LinkStateChanged {
                virtual_time_ticks: 1_000,
                link_id: String::from("sat-ground-0"),
                up: true,
                bandwidth_bps: 8_000_000,
                rtt_us: 4_000,
                loss_ppm: 0,
                beam_id: String::from("beam-0"),
            },
            FormalTraceEvent::NetFrameObserved {
                virtual_time_ticks: 2_000,
                src_node: String::from("sat-tx"),
                dst_node: String::from("ground-rx"),
                link_id: String::from("sat-ground-0"),
                priority: 0,
                seq: 1,
                bytes: 256,
                action: String::from("emit"),
                payload_prefix_hex: String::new(),
            },
        ],
        // Quantum 2: clean delivery of seq 1.
        vec![FormalTraceEvent::NetFrameObserved {
            virtual_time_ticks: 12_000,
            src_node: String::from("sat-tx"),
            dst_node: String::from("ground-rx"),
            link_id: String::from("sat-ground-0"),
            priority: 0,
            seq: 1,
            bytes: 256,
            action: String::from("deliver"),
            payload_prefix_hex: String::new(),
        }],
        // Quantum 3: link degrades to 500 kbps / 4 ms (250 B BDP) and sender
        // emits an unpaced 512 B burst, violating `bdp_inflight_ceiling`.
        vec![
            FormalTraceEvent::LinkStateChanged {
                virtual_time_ticks: 21_000,
                link_id: String::from("sat-ground-0"),
                up: true,
                bandwidth_bps: 500_000,
                rtt_us: 4_000,
                loss_ppm: 240_000,
                beam_id: String::from("beam-fade"),
            },
            FormalTraceEvent::NetFrameObserved {
                virtual_time_ticks: 22_000,
                src_node: String::from("sat-tx"),
                dst_node: String::from("ground-rx"),
                link_id: String::from("sat-ground-0"),
                priority: 1,
                seq: 2,
                bytes: 512,
                action: String::from("emit"),
                payload_prefix_hex: String::new(),
            },
        ],
        // Quantum 4 & 5: must NEVER be reached in Break or FailClosed mode.
        vec![FormalTraceEvent::GuestMarkerObserved {
            virtual_time_ticks: 31_000,
            node_id: String::from("sat-tx"),
            tag: String::from("must_not_execute_q4"),
            value: 4,
        }],
        vec![FormalTraceEvent::GuestMarkerObserved {
            virtual_time_ticks: 41_000,
            node_id: String::from("sat-tx"),
            tag: String::from("must_not_execute_q5"),
            value: 5,
        }],
    ]
}

async fn query_snapshot(
    sender: &mpsc::Sender<SessionCommand>,
) -> Result<crucible_session::EngineSnapshot, Box<dyn Error>> {
    let (reply, rx) = CommandReply::channel();
    sender
        .send(SessionCommand::Query {
            kind: QueryKind::Snapshot,
            reply,
        })
        .await?;
    match rx.await?? {
        QueryResult::Snapshot(snapshot) => Ok(*snapshot),
        other => Err(format!("unexpected query result: {other:?}").into()),
    }
}

#[test]
fn formal_oracle_client_ndjson_and_binary_v1_handshake_and_capability_validation() -> TestResult {
    let spatial_bin = require_spatial_pacing_oracle();
    let model_bin = require_crucible_model();

    for encoding in [OracleEncoding::Ndjson, OracleEncoding::BinaryV1] {
        let mut client = FormalOracleClient::spawn_command(
            &spatial_bin,
            ["serve"],
            FormalOracleMode::Break,
            encoding,
        )?;
        assert_eq!(client.encoding(), encoding);
        assert_eq!(
            client.capabilities().oracle_id,
            "crucible-workload/spatial-pacing"
        );
        assert_eq!(client.model_name(), "spatial-pacing");

        // Auto trace profile computes the minimal required channel mask.
        let auto_cfg = TraceConfig::for_auto_oracles(std::slice::from_ref(client.capabilities()));
        assert!(auto_cfg.is_enabled(TraceChannel::NET_FRAMES));
        assert!(!auto_cfg.is_enabled(TraceChannel::DISK_IO));
        client.validate_trace_config(&auto_cfg)?;

        // Off profile fails closed on missing required channel.
        let off_cfg = TraceConfig::from_profile(TraceProfile::Off);
        assert_eq!(
            client.validate_trace_config(&off_cfg),
            Err(FormalOracleError::CapabilityMismatch(
                FormalTraceCapabilityError::MissingRequiredChannel {
                    oracle_id: String::from("crucible-workload/spatial-pacing"),
                    channel: TraceChannel::NET_FRAMES,
                }
            ))
        );

        let initial_state = client.reset(None)?;
        assert_eq!(
            initial_state
                .get("bdp_bytes")
                .and_then(serde_json::Value::as_u64),
            Some(4_000)
        );

        let batch = spatial_pacing_events_violating_at_quantum_3();
        assert!(client.step_batch(1, &batch[0])?.is_accepted());
        assert!(client.step_batch(2, &batch[1])?.is_accepted());

        let verdict = client.step_batch(3, &batch[2])?;
        let OracleStepVerdict::Violation(violation) = verdict else {
            return Err("expected BDP ceiling violation on quantum 3".into());
        };
        assert_eq!(violation.oracle_id, "crucible-workload/spatial-pacing");
        assert_eq!(violation.quantum_index, 3);
        assert_eq!(violation.machine, "Crucible.Workload.SpatialPacing");
        assert_eq!(violation.invariant, "bdp_inflight_ceiling");
        assert_eq!(
            violation.failed_guard,
            "window.inFlightBytes + bytes <= window.bdpBytes"
        );
        assert_eq!(violation.reason, "bdp_ceiling_exceeded");
        assert!(!violation.causal_event_seqs.is_empty());

        let queried_bdp = client.query(Some("bdp_bytes"))?;
        assert_eq!(queried_bdp.as_u64(), Some(256));

        client.shutdown()?;
    }

    // Verify `crucible-model serve node-contract` also negotiates BinaryV1 cleanly.
    let mut barrier_client = FormalOracleClient::spawn_command(
        &model_bin,
        ["serve", "node-contract"],
        FormalOracleMode::Observe,
        OracleEncoding::BinaryV1,
    )?;
    assert_eq!(barrier_client.encoding(), OracleEncoding::BinaryV1);
    assert_eq!(
        barrier_client.capabilities().oracle_id,
        "crucible-model/node-contract"
    );
    let reg = FormalTraceEvent::BarrierNodeRegistered {
        world_id: String::from("world/test"),
        barrier_epoch: 1,
        node_id: String::from("node-a"),
        is_exact: true,
    };
    assert!(barrier_client.step(1, &reg)?.is_accepted());
    let dup = barrier_client.step(2, &reg)?;
    let OracleStepVerdict::Violation(dup_v) = dup else {
        return Err("expected duplicate_node refusal".into());
    };
    assert_eq!(dup_v.reason, "duplicate_node");
    barrier_client.shutdown()?;

    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn session_actor_break_mode_zero_quantum_slip_and_reverse_step() -> TestResult {
    let spatial_bin = require_spatial_pacing_oracle();
    let (_world, root, graph) = build_debug_world()?;

    let client = FormalOracleClient::spawn_command(
        &spatial_bin,
        ["serve"],
        FormalOracleMode::Break,
        OracleEncoding::BinaryV1,
    )?;

    let driven_quanta = Arc::new(AtomicU64::new(0));
    let sink_slot = Arc::new(Mutex::new(None));
    let engine = Engine::new(
        root,
        graph,
        ScriptedFormalWorkloadLoop::new(
            Arc::clone(&sink_slot),
            spatial_pacing_events_violating_at_quantum_3(),
            Arc::clone(&driven_quanta),
        ),
    )
    .with_formal_oracle_auto(Box::new(client))?;

    if let Ok(mut guard) = sink_slot.lock() {
        *guard = Some(engine.formal_trace_sink());
    }

    let (sender, receiver) = mpsc::channel(16);
    let actor = SessionActor::new(engine, receiver);
    let mut transitions = actor.state_transition_stream();
    let actor_task = tokio::spawn(async move { actor.run().await });

    sender.send(SessionCommand::Start).await?;
    sender.send(SessionCommand::Continue).await?;

    // Wait for the state transition into `Paused { reason: OracleViolation(..) }`.
    let violation = loop {
        let frame = tokio::time::timeout(Duration::from_secs(10), transitions.recv())
            .await?
            .map_err(|error| format!("state transition stream failed: {error}"))?
            .ok_or("state transition stream closed before OracleViolation pause")?;
        if let EngineState::Paused {
            reason: PauseReason::OracleViolation(violation),
        } = frame.to_state
        {
            break *violation;
        }
    };

    // 0-quantum-slip verification: stopped at exact quantum k = 3.
    let paused_snapshot = query_snapshot(&sender).await?;
    assert_eq!(paused_snapshot.quanta, 3);
    assert_eq!(driven_quanta.load(Ordering::SeqCst), 3);
    assert_eq!(violation.quantum_index, 3);
    assert_eq!(violation.oracle_id, "crucible-workload/spatial-pacing");
    assert_eq!(violation.invariant, "bdp_inflight_ceiling");
    assert_eq!(violation.reason, "bdp_ceiling_exceeded");
    assert_eq!(paused_snapshot.configuration.schedule.len(), 3);

    // Attach debugger at the paused violation boundary.
    let (attach_reply, attach_rx) = CommandReply::channel();
    sender
        .send(SessionCommand::AttachGdb {
            node: node_id("sat-tx"),
            listen: GdbListen::new("127.0.0.1:0")?,
            debug_genesis: None,
            reply: attach_reply,
        })
        .await?;
    let _attach = attach_rx.await??;

    // Issue `reverse-step quantum` at the paused violation boundary:
    // - First reverse-step positions the debug cursor onto quantum k = 3's
    //   evaluation boundary (`seq = 2`),
    // - Second reverse-step moves strictly earlier to quantum k - 1 = 2
    //   (`seq = 1`, `schedule.len() == 2`),
    // - And `reverse-step decision` steps cleanly back one more quantum to k - 2 = 1.
    let (rev_boundary_reply, rev_boundary_rx) = CommandReply::channel();
    sender
        .send(SessionCommand::DebugReverseStep {
            request: DebugReverseStepRequest::new(
                paused_snapshot.configuration.clone(),
                DebugReverseStepGrain::Quantum,
                Vec::new(),
            ),
            reply: rev_boundary_reply,
        })
        .await?;
    let rev_boundary_report: DebugReverseStepReport = rev_boundary_rx.await??;
    assert_eq!(rev_boundary_report.target_event_sequence, Some(2));
    assert!(rev_boundary_report.realized_by_goto());

    let (rev_reply, rev_rx) = CommandReply::channel();
    sender
        .send(SessionCommand::DebugReverseStep {
            request: DebugReverseStepRequest::new(
                paused_snapshot.configuration.clone(),
                DebugReverseStepGrain::Quantum,
                Vec::new(),
            ),
            reply: rev_reply,
        })
        .await?;
    let rev_report: DebugReverseStepReport = rev_rx.await??;
    assert_eq!(rev_report.target_event_sequence, Some(1));
    assert!(rev_report.realized_by_goto());

    let after_reverse = query_snapshot(&sender).await?;
    assert_eq!(
        after_reverse.configuration.schedule.len(),
        2,
        "reverse-step quantum from k=3 must land cleanly at k-1=2"
    );
    assert_eq!(
        after_reverse.configuration.id(),
        rev_report.target_configuration
    );
    assert!(matches!(after_reverse.state, EngineState::Paused { .. }));

    let (rev_dec_reply, rev_dec_rx) = CommandReply::channel();
    sender
        .send(SessionCommand::DebugReverseStep {
            request: DebugReverseStepRequest::new(
                after_reverse.configuration.clone(),
                DebugReverseStepGrain::Decision,
                Vec::new(),
            ),
            reply: rev_dec_reply,
        })
        .await?;
    let rev_dec_report: DebugReverseStepReport = rev_dec_rx.await??;
    assert!(rev_dec_report.realized_by_goto());
    let after_decision_reverse = query_snapshot(&sender).await?;
    assert_eq!(after_decision_reverse.configuration.schedule.len(), 1);

    sender.send(SessionCommand::Stop).await?;
    let run_report = actor_task.await??;
    assert_eq!(run_report.quanta, 3);
    assert!(matches!(
        run_report.final_snapshot.state,
        EngineState::Stopped {
            outcome: Outcome::Stopped
        }
    ));
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn session_actor_fail_closed_aborts_and_mints_deterministic_signature() -> TestResult {
    let spatial_bin = require_spatial_pacing_oracle();

    async fn run_fail_closed_once(
        spatial_bin: &Path,
    ) -> Result<(Outcome, u64, crucible_engine::FailureSignature), Box<dyn Error>> {
        let (_world, root, graph) = build_debug_world()?;
        let client = FormalOracleClient::spawn_command(
            spatial_bin,
            ["serve"],
            FormalOracleMode::FailClosed,
            OracleEncoding::Ndjson,
        )?;

        let sink_slot = Arc::new(Mutex::new(None));
        let driven_quanta = Arc::new(AtomicU64::new(0));
        let engine = Engine::new(
            root,
            graph,
            ScriptedFormalWorkloadLoop::new(
                Arc::clone(&sink_slot),
                spatial_pacing_events_violating_at_quantum_3(),
                Arc::clone(&driven_quanta),
            ),
        )
        .with_formal_oracle_auto(Box::new(client))?;
        if let Ok(mut guard) = sink_slot.lock() {
            *guard = Some(engine.formal_trace_sink());
        }

        let (sender, receiver) = mpsc::channel(8);
        let actor = SessionActor::new(engine, receiver);
        let actor_task = tokio::spawn(async move { actor.run().await });

        sender.send(SessionCommand::Start).await?;
        sender.send(SessionCommand::Continue).await?;

        let report = tokio::time::timeout(Duration::from_secs(10), actor_task).await???;
        let EngineState::Stopped { outcome } = report.final_snapshot.state.clone() else {
            return Err("expected Stopped outcome in FailClosed mode".into());
        };
        assert_eq!(driven_quanta.load(Ordering::SeqCst), 3);

        let expected_sig = LeanWorkloadViolation::new(
            "crucible-workload/spatial-pacing",
            "crucible-workload:v1:spatial-pacing",
            "bdp_inflight_ceiling",
            "window.inFlightBytes + bytes <= window.bdpBytes",
        )
        .to_failure_signature(report.final_snapshot.configuration.id());
        assert_eq!(expected_sig.failure_kind, FailureKind::PropertyViolation);
        assert_eq!(
            expected_sig.first_failing_point.event_kind,
            "lean_workload_violation"
        );
        let _ = expected_sig.signature_key(SignaturePolicy::exact())?;

        Ok((outcome, report.quanta, expected_sig))
    }

    let (outcome_a, quanta_a, sig_a) = run_fail_closed_once(&spatial_bin).await?;
    let (outcome_b, quanta_b, sig_b) = run_fail_closed_once(&spatial_bin).await?;

    assert_eq!(quanta_a, 3);
    assert_eq!(quanta_b, 3);
    assert_eq!(sig_a.content_hash(), sig_b.content_hash());
    assert_eq!(outcome_a, outcome_b);

    let Outcome::Failed { violations } = outcome_a else {
        return Err(format!("expected Outcome::Failed, got {outcome_a:?}").into());
    };
    assert_eq!(violations.len(), 1);
    assert!(
        violations[0].contains("crucible-workload/spatial-pacing")
            && violations[0].contains("bdp_inflight_ceiling")
            && violations[0].contains("@q3"),
        "unexpected violation label: {}",
        violations[0]
    );
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn crashed_malformed_and_timed_out_oracle_fails_closed_never_false_violation() -> TestResult {
    let bash_bin = std::env::var_os("SHELL")
        .filter(|shell| Path::new(shell).is_file())
        .unwrap_or_else(|| std::ffi::OsString::from("bash"));

    // 1. Malformed JSON during handshake returns `InvalidJson`.
    let malformed = FormalOracleClient::spawn(
        FormalOracleSpawnConfig::new(&bash_bin, ["-c", "read -r _line; printf '{not-json\\n'"])
            .with_io_timeout(Duration::from_secs(2)),
    );
    assert!(
        matches!(malformed, Err(FormalOracleError::InvalidJson { .. })),
        "malformed JSON must return InvalidJson, got: {malformed:?}"
    );

    // 2. Abrupt exit mid-step returns `ProcessExited` (never a model violation).
    let hello_reply = json!({
        "ok": true,
        "protocol": "crucible.formal-oracle.v1",
        "model": "crash-test",
        "oracle_id": "test/crash",
        "oracle_digest": "test:v1:crash",
        "encoding": "ndjson",
        "framing": "ndjson",
        "required_channels": [],
        "optional_channels": [],
        "supports_guidance": false
    })
    .to_string();
    let crash_script = format!("read -r _h; printf '%s\\n' '{hello_reply}'; exit 42");
    let mut crashing_client = FormalOracleClient::spawn(
        FormalOracleSpawnConfig::new(&bash_bin, ["-c", &crash_script])
            .with_io_timeout(Duration::from_secs(2)),
    )?;
    let step_err = crashing_client.step(
        1,
        &FormalTraceEvent::GuestMarkerObserved {
            virtual_time_ticks: 100,
            node_id: String::from("sat-tx"),
            tag: String::from("ping"),
            value: 1,
        },
    );
    assert!(
        matches!(
            step_err,
            Err(FormalOracleError::ProcessExited { .. } | FormalOracleError::Io { .. })
        ),
        "crashed oracle must return ProcessExited/Io, got: {step_err:?}"
    );

    // 3. Hung oracle returns `Timeout` within bounded duration.
    let hang_script = format!(
        "read -r _h; printf '%s\\n' '{hello_reply}'; read -r _s; while true; do read -r _never || break; done"
    );
    let mut hung_client = FormalOracleClient::spawn(
        FormalOracleSpawnConfig::new(&bash_bin, ["-c", &hang_script])
            .with_io_timeout(Duration::from_millis(150)),
    )?;
    let timeout_err = hung_client.step(
        1,
        &FormalTraceEvent::GuestMarkerObserved {
            virtual_time_ticks: 100,
            node_id: String::from("sat-tx"),
            tag: String::from("hang"),
            value: 1,
        },
    );
    assert!(
        matches!(timeout_err, Err(FormalOracleError::Timeout { .. })),
        "hung oracle must return Timeout, got: {timeout_err:?}"
    );

    // 4. Inside `SessionActor`, an oracle infrastructure error fails closed in
    // ALL active modes (`Observe`, `Break`, and `FailClosed`).
    struct CrashingHook {
        mode: FormalOracleMode,
        caps: OracleHelloCapabilities,
    }
    impl FormalOracleHook for CrashingHook {
        fn mode(&self) -> FormalOracleMode {
            self.mode
        }
        fn capabilities(&self) -> &OracleHelloCapabilities {
            &self.caps
        }
        fn on_quantum_boundary(
            &mut self,
            _quantum_index: u64,
            _events: &[FormalTraceEvent],
        ) -> Result<OracleStepVerdict, FormalOracleError> {
            Err(FormalOracleError::ProcessExited {
                code: Some(139),
                detail: String::from("simulated oracle crash"),
            })
        }
    }

    for mode in [
        FormalOracleMode::Observe,
        FormalOracleMode::Break,
        FormalOracleMode::FailClosed,
    ] {
        let (_world, root, graph) = build_debug_world()?;
        let hook = CrashingHook {
            mode,
            caps: OracleHelloCapabilities {
                oracle_id: String::from("test/crashing-hook"),
                oracle_digest: String::from("test:v1:crashing"),
                encoding: OracleEncoding::Ndjson,
                required_channels: Vec::new(),
                optional_channels: Vec::new(),
                supports_guidance: false,
            },
        };
        let sink_slot = Arc::new(Mutex::new(None));
        let engine = Engine::new(
            root,
            graph,
            ScriptedFormalWorkloadLoop::new(
                Arc::clone(&sink_slot),
                spatial_pacing_events_violating_at_quantum_3(),
                Arc::new(AtomicU64::new(0)),
            ),
        )
        .with_formal_oracle_auto(Box::new(hook))?;
        if let Ok(mut guard) = sink_slot.lock() {
            *guard = Some(engine.formal_trace_sink());
        }

        let (sender, receiver) = mpsc::channel(8);
        let actor = SessionActor::new(engine, receiver);
        let actor_task = tokio::spawn(async move { actor.run().await });

        sender.send(SessionCommand::Start).await?;
        sender.send(SessionCommand::Continue).await?;

        let result = tokio::time::timeout(Duration::from_secs(5), actor_task).await??;
        assert!(
            matches!(
                result,
                Err(SessionError::FormalOracle(
                    FormalOracleError::ProcessExited {
                        code: Some(139),
                        ..
                    }
                ))
            ),
            "mode {mode} must fail closed on oracle infrastructure crash, got: {result:?}"
        );
    }

    Ok(())
}

#[test]
fn formal_oracle_client_parses_live_guidance_and_adversarial_seeds() -> TestResult {
    let spatial_bin = require_spatial_pacing_oracle();

    for encoding in [OracleEncoding::Ndjson, OracleEncoding::BinaryV1] {
        let mut client = FormalOracleClient::spawn_command(
            &spatial_bin,
            ["serve"],
            FormalOracleMode::Observe,
            encoding,
        )?;
        assert!(
            client.capabilities().supports_guidance,
            "spatial-pacing-oracle must advertise supports_guidance=true"
        );

        let seeds = client.query_adversarial_seeds()?;
        assert!(
            !seeds.is_empty(),
            "spatial-pacing-oracle must export deterministic adversarial seeds"
        );
        for seed in &seeds {
            assert!(!seed.seed_id.is_empty());
            assert!(!seed.target_invariant.is_empty());
            assert!(!seed.events.is_empty());
        }

        let _ = client.reset(None)?;

        // Single step returns populated `OracleGuidance`.
        let step_verdict = client.step(
            1,
            &FormalTraceEvent::LinkStateChanged {
                virtual_time_ticks: 1_000,
                link_id: String::from("sat-ground-0"),
                up: true,
                bandwidth_bps: 1_000_000,
                rtt_us: 4_000,
                loss_ppm: 50_000,
                beam_id: String::from("beam-handoff-1"),
            },
        )?;
        let OracleStepVerdict::Accepted {
            guidance: Some(step_guidance),
            ..
        } = step_verdict
        else {
            return Err("expected Accepted with Some(OracleGuidance) from step".into());
        };
        assert!(!step_guidance.abstract_state_key.is_empty());
        assert!(!step_guidance.transition_kind.is_empty());
        assert!(!step_guidance.margins.is_empty());

        // Batch step returns populated `OracleGuidance` as well.
        let batch_verdict = client.step_batch(
            2,
            &[FormalTraceEvent::NetFrameObserved {
                virtual_time_ticks: 2_000,
                src_node: String::from("sat-tx"),
                dst_node: String::from("ground-rx"),
                link_id: String::from("sat-ground-0"),
                priority: 0,
                seq: 1,
                bytes: 256,
                action: String::from("emit"),
                payload_prefix_hex: String::new(),
            }],
        )?;
        let batch_guidance = batch_verdict
            .guidance()
            .ok_or("expected Some(OracleGuidance) from step_batch")?;
        assert!(!batch_guidance.abstract_state_key.is_empty());
        assert!(!batch_guidance.margins.is_empty());
        assert!(batch_guidance.fork_interest.priority > 0);
        assert!(!batch_guidance.causally_relevant_seqs.is_empty());

        client.shutdown()?;
    }

    // Verify backward compatibility: a model that omits `guidance` parses as `None`.
    let model_bin = require_crucible_model();
    let mut barrier_client = FormalOracleClient::spawn_command(
        &model_bin,
        ["serve", "node-contract"],
        FormalOracleMode::Observe,
        OracleEncoding::Ndjson,
    )?;
    let reg_verdict = barrier_client.step(
        1,
        &FormalTraceEvent::BarrierNodeRegistered {
            world_id: String::from("world/compat"),
            barrier_epoch: 1,
            node_id: String::from("node-a"),
            is_exact: true,
        },
    )?;
    assert!(reg_verdict.is_accepted());
    assert_eq!(reg_verdict.guidance(), None);
    barrier_client.shutdown()?;

    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn multi_oracle_fault_boundary_shared_channel_engine_conformance() -> TestResult {
    let model_bin = require_crucible_model();
    let (_world, root, graph) = build_debug_world()?;

    let quantum_events = vec![
        // Quantum 1: mixed valid events across FAULT_SIGNAL and SHMEM_RR shared
        // by all four fault-boundary oracles concurrently.
        vec![
            FormalTraceEvent::AppliedFaultObserved {
                virtual_time_ticks: 10_000,
                fault_id: String::from("bind-0"),
                target: String::from("sat-tx"),
                kind: String::from("memory.service"),
                active: true,
            },
            FormalTraceEvent::FaultEngineCommandTransition {
                node: String::from("sat-tx"),
                sequence: 1,
                command_kind: 20,
                phase: 1,
                prepare_only: false,
                from_state: String::from("reached"),
                to_state: String::from("applying"),
                status: None,
                target_icount: 100,
                ceiling_icount: 100,
            },
            FormalTraceEvent::FaultEngineCommandTransition {
                node: String::from("sat-tx"),
                sequence: 1,
                command_kind: 20,
                phase: 1,
                prepare_only: false,
                from_state: String::from("applying"),
                to_state: String::from("applied"),
                status: Some(String::from("applied")),
                target_icount: 100,
                ceiling_icount: 100,
            },
            FormalTraceEvent::FaultEngineCommandTransition {
                node: String::from("sat-tx"),
                sequence: 1,
                command_kind: 20,
                phase: 1,
                prepare_only: false,
                from_state: String::from("applied"),
                to_state: String::from("acknowledged"),
                status: Some(String::from("applied")),
                target_icount: 100,
                ceiling_icount: 100,
            },
            FormalTraceEvent::FaultEngineBoundaryBatch {
                node: String::from("sat-tx"),
                boundary_icount: 100,
                command_count: 1,
                canonical_sequences: vec![1],
                committed: true,
            },
            FormalTraceEvent::RrMachineTransition {
                node: String::from("sat-tx"),
                op: String::from("retire"),
                current_vcpu: 0,
                cursor_position: 100,
                switch_quantum: 4_096,
                raw_retired: 100,
                idle_bias: 0,
                sequence: Some(1),
            },
            FormalTraceEvent::ClockModelTransition {
                node: String::from("sat-tx"),
                source: String::from("x86-tsc-vcpu-0"),
                op: String::from("transform"),
                base_ticks: 100,
                observed_nanos: 100,
                monotonicity: String::from("clamp_monotonic"),
                source_state: String::from("healthy"),
            },
            FormalTraceEvent::CpuFaultSliceTransition {
                node: String::from("sat-tx"),
                slice: String::from("memory"),
                op: String::from("configure_service"),
                vcpu: 0,
                icount: 100,
                detail: String::from(r#"{"latency_ps":250,"scope":"node"}"#),
            },
            FormalTraceEvent::AcceleratorTransition {
                node: String::from("sat-tx"),
                device: String::from("accelerator-0"),
                op: String::from("service"),
                sequence: 1,
                job_kind: 0,
                status: 0,
                detail: String::from(
                    r#"{"capacity_numerator":1,"capacity_denominator":1,"temperature_millikelvin":300000,"power_milliwatts":150000}"#,
                ),
            },
        ],
        // Quantum 2: real fault-engine VMState invariant violation (snapshot while applying).
        vec![FormalTraceEvent::FaultEngineVmStateEvent {
            node: String::from("sat-tx"),
            op: String::from("snapshot"),
            active_applying_count: 1,
            rule_count: 0,
        }],
        // Quantum 3: must not be reached in FailClosed mode.
        vec![FormalTraceEvent::GuestMarkerObserved {
            virtual_time_ticks: 30_000,
            node_id: String::from("sat-tx"),
            tag: String::from("must_not_execute_q3"),
            value: 3,
        }],
    ];

    let sink_slot = Arc::new(Mutex::new(None));
    let driven_quanta = Arc::new(AtomicU64::new(0));
    let mut engine = Engine::new(
        root,
        graph,
        ScriptedFormalWorkloadLoop::new(
            Arc::clone(&sink_slot),
            quantum_events,
            Arc::clone(&driven_quanta),
        ),
    );

    let mut clients = Vec::with_capacity(4);
    let mut capabilities = Vec::with_capacity(4);
    for model in [
        "fault-engine",
        "rr-clock",
        "cpu-fault-slices",
        "accelerator",
    ] {
        let client = FormalOracleClient::spawn_command(
            &model_bin,
            ["serve", model],
            FormalOracleMode::FailClosed,
            OracleEncoding::Ndjson,
        )?;
        capabilities.push(client.capabilities().clone());
        clients.push(client);
    }
    let auto_cfg = TraceConfig::for_auto_oracles(&capabilities);
    assert!(auto_cfg.is_enabled(TraceChannel::FAULT_SIGNAL));
    assert!(auto_cfg.is_enabled(TraceChannel::SHMEM_RR));
    engine.set_formal_trace_config(auto_cfg);
    for client in clients {
        engine.attach_formal_oracle(Box::new(client))?;
    }

    if let Ok(mut guard) = sink_slot.lock() {
        *guard = Some(engine.formal_trace_sink());
    }

    let (sender, receiver) = mpsc::channel(8);
    let actor = SessionActor::new(engine, receiver);
    let actor_task = tokio::spawn(async move { actor.run().await });

    sender.send(SessionCommand::Start).await?;
    sender.send(SessionCommand::Continue).await?;

    let report = tokio::time::timeout(Duration::from_secs(10), actor_task).await???;
    assert_eq!(report.quanta, 2);
    assert_eq!(driven_quanta.load(Ordering::SeqCst), 2);
    let EngineState::Stopped {
        outcome: Outcome::Failed { violations },
    } = report.final_snapshot.state
    else {
        return Err(format!(
            "expected FailClosed Outcome::Failed at quantum 2, got {:?}",
            report.final_snapshot.state
        )
        .into());
    };
    assert_eq!(violations.len(), 1);
    assert!(
        violations[0].contains("crucible-model/fault-engine") && violations[0].contains("@q2"),
        "unexpected multi-oracle violation label: {}",
        violations[0]
    );
    Ok(())
}

#[test]
fn formal_oracle_v2_live_checkpoint_restore_score_choices_and_v1_fallback() -> TestResult {
    let bash_bin = std::env::var_os("SHELL")
        .filter(|shell| Path::new(shell).is_file())
        .unwrap_or_else(|| std::ffi::OsString::from("bash"));

    // 1. Automatic graceful fallback from v2 -> v1 against a legacy v1-only oracle.
    let v1_script = r#"
while IFS= read -r line; do
  case "$line" in
    *'"op":"hello"'*'"protocol":"crucible.formal-oracle.v2"'*)
      printf '{"ok":false,"error":"unsupported protocol crucible.formal-oracle.v2, expected crucible.formal-oracle.v1"}\n'
      ;;
    *'"op":"hello"'*'"protocol":"crucible.formal-oracle.v1"'*)
      printf '{"ok":true,"protocol":"crucible.formal-oracle.v1","model":"legacy-v1","oracle_id":"test/legacy-v1","oracle_digest":"test:v1:legacy","encoding":"ndjson","framing":"ndjson","required_channels":[],"optional_channels":[],"supports_guidance":false,"ops":["hello","reset","step","step_batch","query"]}\n'
      ;;
    *'"op":"query"'*)
      printf '{"ok":true,"step_count":0,"state":{"legacy":true}}\n'
      ;;
    *)
      printf '{"ok":false,"error":"unexpected op"}\n'
      ;;
  esac
done
"#;
    let mut legacy_client = FormalOracleClient::spawn(
        FormalOracleSpawnConfig::new(&bash_bin, ["-c", v1_script])
            .with_io_timeout(Duration::from_secs(5)),
    )?;
    assert_eq!(legacy_client.protocol_version(), OracleProtocolVersion::V1);
    assert!(!legacy_client.supports_checkpoints());
    assert!(!legacy_client.supports_score_choices());
    assert_eq!(legacy_client.query(None)?, json!({ "legacy": true }));
    assert!(matches!(
        legacy_client.checkpoint("cp-v1"),
        Err(FormalOracleError::ProtocolMismatch { .. })
    ));
    assert!(matches!(
        legacy_client.score_choices(&[]),
        Err(FormalOracleError::ProtocolMismatch { .. })
    ));
    legacy_client.shutdown()?;

    // 2. Live integration test against freshly built `crucible-model serve spatial-pacing`.
    let Some(model_bin) = formal_bin_path("CRUCIBLE_MODEL", "crucible-model") else {
        return Ok(());
    };

    let prefix = vec![
        FormalTraceEvent::LinkStateChanged {
            virtual_time_ticks: 10,
            link_id: String::from("sat-ground-0"),
            up: true,
            bandwidth_bps: 1_000_000,
            rtt_us: 4_000,
            loss_ppm: 0,
            beam_id: String::from("beam-a"),
        },
        FormalTraceEvent::NetFrameObserved {
            virtual_time_ticks: 20,
            src_node: String::from("sat-tx"),
            dst_node: String::from("ground-rx"),
            link_id: String::from("sat-ground-0"),
            priority: 0,
            seq: 1,
            bytes: 400,
            action: String::from("emit"),
            payload_prefix_hex: String::new(),
        },
    ];
    let branch_a = vec![
        FormalTraceEvent::NetFrameObserved {
            virtual_time_ticks: 25,
            src_node: String::from("sat-tx"),
            dst_node: String::from("ground-rx"),
            link_id: String::from("sat-ground-0"),
            priority: 0,
            seq: 1,
            bytes: 400,
            action: String::from("deliver"),
            payload_prefix_hex: String::new(),
        },
        FormalTraceEvent::NetFrameObserved {
            virtual_time_ticks: 30,
            src_node: String::from("sat-tx"),
            dst_node: String::from("ground-rx"),
            link_id: String::from("sat-ground-0"),
            priority: 0,
            seq: 2,
            bytes: 256,
            action: String::from("emit"),
            payload_prefix_hex: String::new(),
        },
    ];
    let branch_b = vec![FormalTraceEvent::NetFrameObserved {
        virtual_time_ticks: 30,
        src_node: String::from("sat-tx"),
        dst_node: String::from("ground-rx"),
        link_id: String::from("sat-ground-0"),
        priority: 0,
        seq: 3,
        bytes: 256,
        action: String::from("emit"),
        payload_prefix_hex: String::new(),
    }];

    // Hot v2 session: prefix -> checkpoint -> score_choices -> branch A -> restore -> branch B.
    let mut hot = FormalOracleClient::spawn(
        FormalOracleSpawnConfig::new(&model_bin, ["serve", "spatial-pacing"])
            .with_requested_encoding(OracleEncoding::BinaryV1)
            .with_io_timeout(Duration::from_secs(10)),
    )?;
    assert_eq!(hot.protocol_version(), OracleProtocolVersion::V2);
    assert!(hot.supports_checkpoints());
    assert!(hot.supports_score_choices());

    let pfx_verdict = hot.step_batch(1, &prefix)?;
    assert!(pfx_verdict.is_accepted());

    let receipt = hot.checkpoint("anchor-bdp-cliff")?;
    assert_eq!(receipt.checkpoint_id, "anchor-bdp-cliff");
    assert_eq!(receipt.step_count, 2);
    assert_eq!(receipt.state_digest.len(), 64);

    // Duplicate checkpoint ID fails closed.
    assert!(matches!(
        hot.checkpoint("anchor-bdp-cliff"),
        Err(FormalOracleError::ProtocolMismatch { .. })
    ));

    // `score_choices` is pure and action-conditioned.
    let state_before_score = hot.query(None)?;
    let scores = hot.score_choices(&[
        ChoiceCandidate {
            decision_kind: String::from("fault_injection"),
            binding_or_node: String::from("sat-ground-0"),
            candidate_value: String::from("drop_50pct"),
        },
        ChoiceCandidate {
            decision_kind: String::from("packet_duplicate"),
            binding_or_node: String::from("sat-ground-0"),
            candidate_value: String::from("dup_seq_1"),
        },
        ChoiceCandidate {
            decision_kind: String::from("idle_probe"),
            binding_or_node: String::from("sat-tx"),
            candidate_value: String::from("noop"),
        },
    ])?;
    let state_after_score = hot.query(None)?;
    assert_eq!(state_after_score, state_before_score);
    assert_eq!(scores.len(), 3);
    assert_eq!(scores[0].prior_micros, 950_000);
    assert_eq!(scores[1].prior_micros, 880_000);
    assert_eq!(scores[2].prior_micros, 500_000);

    // Branch A succeeds cleanly (delivers 400B, then emits 256B under 500B BDP).
    let branch_a_verdict = hot.step_batch(2, &branch_a)?;
    assert!(branch_a_verdict.is_accepted());

    // Restore back to `anchor-bdp-cliff` and execute Branch B.
    let restored = hot.restore("anchor-bdp-cliff")?;
    assert_eq!(restored.step_count, 2);
    assert_eq!(restored.state, state_before_score);

    let hot_branch_b = hot.step_batch(2, &branch_b)?;
    assert!(hot_branch_b.violation().is_some());

    // Dropping the checkpoint makes subsequent restore fail closed.
    hot.drop_checkpoint("anchor-bdp-cliff")?;
    assert!(matches!(
        hot.restore("anchor-bdp-cliff"),
        Err(FormalOracleError::ProtocolMismatch { .. })
    ));
    hot.shutdown()?;

    // Cold session: replay `prefix ++ branch_b` from genesis and assert exact equality!
    let mut cold = FormalOracleClient::spawn(
        FormalOracleSpawnConfig::new(&model_bin, ["serve", "spatial-pacing"])
            .with_requested_encoding(OracleEncoding::BinaryV1)
            .with_io_timeout(Duration::from_secs(10)),
    )?;
    let mut cold_events = prefix.clone();
    cold_events.extend(branch_b.clone());
    let cold_verdict = cold.step_batch(2, &cold_events)?;
    assert_eq!(hot_branch_b, cold_verdict);
    cold.shutdown()?;

    // Explicit v1 negotiation against the v2 `crucible-model` server downgrades cleanly.
    let mut v1_client = FormalOracleClient::spawn(
        FormalOracleSpawnConfig::new(&model_bin, ["serve", "spatial-pacing"])
            .with_preferred_protocol(OracleProtocolVersion::V1)
            .with_io_timeout(Duration::from_secs(10)),
    )?;
    assert_eq!(v1_client.protocol_version(), OracleProtocolVersion::V1);
    assert!(!v1_client.supports_checkpoints());
    assert!(!v1_client.supports_score_choices());
    let v1_verdict = v1_client.step_batch(2, &cold_events)?;
    assert_eq!(v1_verdict, cold_verdict);
    v1_client.shutdown()?;

    Ok(())
}
