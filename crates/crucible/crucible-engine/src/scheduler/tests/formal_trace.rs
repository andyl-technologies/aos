//! Zero-perturbation formal trace instrumentation tests for the scheduler and
//! Run Journal.

use std::sync::Arc;

use super::*;
use crate::formal_trace::{
    FormalEventSink, FormalTraceEvent, NoopFormalEventSink, TraceChannel, TraceChannelMask,
    VecFormalEventSink,
};

struct PanickingSchedulerSink;

impl FormalEventSink for PanickingSchedulerSink {
    fn channel_mask(&self) -> TraceChannelMask {
        TraceChannel::SCHEDULER.mask()
    }

    fn record(&self, _event: FormalTraceEvent) {
        panic!("observer panic must never perturb scheduler execution");
    }
}

fn two_node_scheduler() -> SingleScheduler {
    let node_a = scheduler_node("node-a", SchedulingNodeKind::Vm);
    let node_b = scheduler_node("node-b", SchedulingNodeKind::Vm);
    let mut scenario = SchedulerLivenessScenario::from_canonical_material(
        "test-scheduler-formal-trace",
        16,
        SimInstant { ticks: 400 },
        vec![
            test_scenario_node(
                "node-a",
                0,
                SchedulerNodeActivity::Runnable,
                NetworkLookahead::Infinite,
                ExactLocalEvent::NoArmedTimer,
            ),
            test_scenario_node(
                "node-b",
                0,
                SchedulerNodeActivity::Runnable,
                NetworkLookahead::Infinite,
                ExactLocalEvent::NoArmedTimer,
            ),
        ],
        vec![
            event(100, &node_b, &node_a, 0, b"ping"),
            event(200, &node_a, &node_b, 1, b"pong"),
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
    SingleScheduler::new(scenario)
        .unwrap_or_else(|error| panic!("test scheduler should build: {error}"))
}

fn drive_four_quanta_and_seal(
    scheduler: &mut SingleScheduler,
) -> (Vec<QuantumOutcome>, Option<RunJournalSegmentRef>) {
    let mut outcomes = Vec::with_capacity(4);
    for _ in 0..4 {
        let outcome = scheduler
            .drive_quantum(QuantumRequest {
                configuration: scheduler.configuration().clone(),
                control: Vec::new(),
            })
            .unwrap_or_else(|error| panic!("scheduler quantum should succeed: {error}"));
        outcomes.push(outcome);
    }
    let sealed = scheduler
        .event_log
        .seal_journal_at_modeled_stop()
        .unwrap_or_else(|error| panic!("run journal modeled stop seal should succeed: {error}"));
    (outcomes, sealed)
}

#[test]
fn scheduler_formal_sink_is_zero_perturbation_and_emits_pick_commit_and_seal() {
    let mut baseline = two_node_scheduler().with_formal_sink(Arc::new(NoopFormalEventSink));

    let sink = Arc::new(VecFormalEventSink::new(TraceChannel::SCHEDULER.mask()));
    let mut observed =
        two_node_scheduler().with_formal_sink(Arc::clone(&sink) as Arc<dyn FormalEventSink>);

    let mut panicking = two_node_scheduler().with_formal_sink(Arc::new(PanickingSchedulerSink));

    let (base_outcomes, base_sealed) = drive_four_quanta_and_seal(&mut baseline);
    let (obs_outcomes, obs_sealed) = drive_four_quanta_and_seal(&mut observed);
    let (panic_outcomes, panic_sealed) = drive_four_quanta_and_seal(&mut panicking);

    assert_eq!(base_outcomes, obs_outcomes);
    assert_eq!(base_outcomes, panic_outcomes);
    assert_eq!(base_sealed, obs_sealed);
    assert_eq!(base_sealed, panic_sealed);
    assert_eq!(
        baseline.event_log.entry_prefix_digest(),
        observed.event_log.entry_prefix_digest()
    );
    assert_eq!(
        baseline.event_log.causal_prefix_digest(),
        observed.event_log.causal_prefix_digest()
    );
    assert_eq!(
        baseline.event_log.journal_position().segment_chain,
        observed.event_log.journal_position().segment_chain
    );

    let events = sink.snapshot();
    let picks: Vec<&FormalTraceEvent> = events
        .iter()
        .filter(|event| matches!(event, FormalTraceEvent::SchedulerPick { .. }))
        .collect();
    let commits: Vec<&FormalTraceEvent> = events
        .iter()
        .filter(|event| matches!(event, FormalTraceEvent::SchedulerCommit { .. }))
        .collect();
    let seals: Vec<&FormalTraceEvent> = events
        .iter()
        .filter(|event| matches!(event, FormalTraceEvent::SchedulerRunJournalSealed { .. }))
        .collect();

    assert_eq!(picks.len(), 4);
    assert_eq!(commits.len(), 4);
    assert_eq!(seals.len(), 1);
    assert!(matches!(
        seals[0],
        FormalTraceEvent::SchedulerRunJournalSealed {
            segment_index: 0,
            byte_len,
            stop_reason,
        } if *byte_len > 0 && stop_reason == "modeled_stop"
    ));

    let ndjson = sink.to_ndjson().unwrap_or_else(|error| {
        panic!("scheduler formal trace should serialize to ndjson: {error}")
    });
    for line in ndjson.lines() {
        let decoded: FormalTraceEvent = serde_json::from_str(line)
            .unwrap_or_else(|error| panic!("emitted ndjson line should deserialize: {error}"));
        assert_eq!(decoded.channel(), TraceChannel::SCHEDULER);
    }
}

#[test]
fn scheduler_concurrent_quantum_emits_pick_and_commits_without_perturbation() {
    let mut baseline = two_node_scheduler().with_formal_sink(Arc::new(NoopFormalEventSink));

    let sink = Arc::new(VecFormalEventSink::new(TraceChannel::SCHEDULER.mask()));
    let mut observed =
        two_node_scheduler().with_formal_sink(Arc::clone(&sink) as Arc<dyn FormalEventSink>);

    let base_out = baseline
        .drive_concurrent_authoritative_quantum(QuantumRequest {
            configuration: baseline.configuration().clone(),
            control: Vec::new(),
        })
        .unwrap_or_else(|error| panic!("baseline concurrent quantum should succeed: {error}"));
    let obs_out = observed
        .drive_concurrent_authoritative_quantum(QuantumRequest {
            configuration: observed.configuration().clone(),
            control: Vec::new(),
        })
        .unwrap_or_else(|error| panic!("observed concurrent quantum should succeed: {error}"));

    assert_eq!(base_out, obs_out);
    assert_eq!(baseline.frontier, observed.frontier);

    let events = sink.snapshot();
    assert!(events.iter().any(|event| matches!(
        event,
        FormalTraceEvent::SchedulerPick { node_count, .. } if *node_count == base_out.run_set.candidates.len()
    )));
    let commit_count = events
        .iter()
        .filter(|event| matches!(event, FormalTraceEvent::SchedulerCommit { .. }))
        .count();
    assert_eq!(commit_count, base_out.outcomes.len());
}

#[test]
fn backend_loop_held_stop_abort_emits_poisoned_scheduler_held_stop() {
    let sink = Arc::new(VecFormalEventSink::new(TraceChannel::SCHEDULER.mask()));
    let scheduler = two_node_scheduler();
    let mut adapter = BackendQuantumLoop::new(scheduler, MockSimulationBackend::default())
        .with_formal_sink(Arc::clone(&sink) as Arc<dyn FormalEventSink>);

    adapter.abort_host_stop_settlement();

    assert!(adapter.has_unsettled_host_continuation());
    assert_eq!(
        sink.snapshot(),
        vec![FormalTraceEvent::SchedulerHeldStop {
            node_id: String::new(),
            reason: String::from("aborted_settlement"),
            poisoned: true,
        }]
    );
}

struct PanickingNetFramesSink;

impl FormalEventSink for PanickingNetFramesSink {
    fn channel_mask(&self) -> TraceChannelMask {
        TraceChannel::NET_FRAMES.mask()
    }

    fn record(&self, _event: FormalTraceEvent) {
        panic!("observer panic must never perturb topology epoch updates");
    }
}

fn apply_partition_and_heal(
    scheduler: &mut SingleScheduler,
) -> (Vec<SchedulerTopologyChangeApplication>, u64) {
    let node_a = scheduler_node("node-a", SchedulingNodeKind::Vm);
    let node_b = scheduler_node("node-b", SchedulingNodeKind::Vm);

    scheduler
        .schedule_topology_change(SchedulerTopologyChange::partition(
            0,
            vec![SchedulerLookaheadEdgeEndpoint::new(
                node_a.clone(),
                node_b.clone(),
            )],
        ))
        .unwrap_or_else(|error| panic!("partition topology change should enqueue: {error}"));
    let applied_partition = scheduler
        .apply_queued_topology_changes_at_boundary()
        .unwrap_or_else(|error| panic!("partition boundary apply should succeed: {error}"));
    assert!(applied_partition);

    scheduler
        .schedule_topology_change(SchedulerTopologyChange::heal(
            1,
            vec![SchedulerLookaheadEdge::new(
                node_a,
                node_b,
                SimDuration { ticks: 100 },
            )],
        ))
        .unwrap_or_else(|error| panic!("heal topology change should enqueue: {error}"));
    let applied_heal = scheduler
        .apply_queued_topology_changes_at_boundary()
        .unwrap_or_else(|error| panic!("heal boundary apply should succeed: {error}"));
    assert!(applied_heal);

    (
        scheduler.topology_change_applications().to_vec(),
        scheduler.topology_epoch,
    )
}

#[test]
fn scheduler_topology_epoch_updates_emit_net_frames_events_without_perturbation() {
    let mut baseline = two_node_scheduler().with_formal_sink(Arc::new(NoopFormalEventSink));

    let sink = Arc::new(VecFormalEventSink::new(TraceChannel::NET_FRAMES.mask()));
    let mut observed =
        two_node_scheduler().with_formal_sink(Arc::clone(&sink) as Arc<dyn FormalEventSink>);

    let mut panicking = two_node_scheduler().with_formal_sink(Arc::new(PanickingNetFramesSink));

    let (base_apps, base_epoch) = apply_partition_and_heal(&mut baseline);
    let (obs_apps, obs_epoch) = apply_partition_and_heal(&mut observed);
    let (panic_apps, panic_epoch) = apply_partition_and_heal(&mut panicking);

    assert_eq!(base_apps, obs_apps);
    assert_eq!(base_apps, panic_apps);
    assert_eq!(base_epoch, 2);
    assert_eq!(base_epoch, obs_epoch);
    assert_eq!(base_epoch, panic_epoch);
    assert_eq!(baseline.effective_topology, observed.effective_topology);
    assert_eq!(baseline.effective_topology, panicking.effective_topology);

    assert_eq!(
        sink.snapshot(),
        vec![
            FormalTraceEvent::TopologyEpochChanged {
                epoch: 1,
                link_count: 1,
                active_routes: 1,
            },
            FormalTraceEvent::LinkStateChanged {
                virtual_time_ticks: 0,
                link_id: String::from("node-a->node-b"),
                up: false,
                bandwidth_bps: 0,
                rtt_us: 0,
                loss_ppm: 1_000_000,
                beam_id: String::new(),
            },
            FormalTraceEvent::TopologyEpochChanged {
                epoch: 2,
                link_count: 2,
                active_routes: 2,
            },
            FormalTraceEvent::LinkStateChanged {
                virtual_time_ticks: 0,
                link_id: String::from("node-a->node-b"),
                up: true,
                bandwidth_bps: 0,
                rtt_us: 200,
                loss_ppm: 0,
                beam_id: String::new(),
            },
        ]
    );

    let ndjson = sink
        .to_ndjson()
        .unwrap_or_else(|error| panic!("topology formal trace should encode as ndjson: {error}"));
    let lines: Vec<&str> = ndjson.lines().collect();
    assert_eq!(lines.len(), 4);
    for line in &lines {
        let decoded: FormalTraceEvent = serde_json::from_str(line)
            .unwrap_or_else(|error| panic!("ndjson line should deserialize: {error}"));
        assert_eq!(decoded.channel(), TraceChannel::NET_FRAMES);
    }
}

fn build_eth_ipv4_tcp_frame(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(14 + 20 + 20 + payload.len());
    // Ethernet II header: dst MAC, src MAC, EtherType 0x0800 (IPv4).
    frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    frame.extend_from_slice(&0x0800_u16.to_be_bytes());
    // IPv4 header (20 bytes).
    let total_len = u16::try_from(20 + 20 + payload.len()).unwrap_or(u16::MAX);
    frame.push(0x45);
    frame.push(0x00);
    frame.extend_from_slice(&total_len.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x01, 0x00, 0x00]);
    frame.push(64);
    frame.push(6); // TCP
    frame.extend_from_slice(&[0x00, 0x00]); // header checksum (not required by passive tap)
    frame.extend_from_slice(&src_ip);
    frame.extend_from_slice(&dst_ip);
    // TCP header (20 bytes).
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&seq.to_be_bytes());
    frame.extend_from_slice(&0_u32.to_be_bytes());
    frame.push(0x50); // data offset = 5 (20 bytes)
    frame.push(flags);
    frame.extend_from_slice(&65535_u16.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    frame.extend_from_slice(payload);
    frame
}

#[test]
fn scheduler_live_emitters_cover_net_stream_tap_markers_lifecycle_faults_and_checkpoints() {
    let syn_frame = build_eth_ipv4_tcp_frame(
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        49152,
        80,
        100,
        0x02, // SYN
        &[],
    );
    let http_frame = build_eth_ipv4_tcp_frame(
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        49152,
        80,
        101,
        0x18, // PSH | ACK
        b"GET /health HTTP/1.1\r\nHost: node-b\r\n\r\n",
    );

    let build_scheduler_with_eth = |sink: Arc<dyn FormalEventSink>| {
        let node_a = scheduler_node("node-a", SchedulingNodeKind::Vm);
        let node_b = scheduler_node("node-b", SchedulingNodeKind::Vm);
        let mut scenario = SchedulerLivenessScenario::from_canonical_material(
            "test-live-emitters",
            16,
            SimInstant { ticks: 500 },
            vec![
                test_scenario_node(
                    "node-a",
                    0,
                    SchedulerNodeActivity::Runnable,
                    NetworkLookahead::Infinite,
                    ExactLocalEvent::NoArmedTimer,
                ),
                test_scenario_node(
                    "node-b",
                    0,
                    SchedulerNodeActivity::Runnable,
                    NetworkLookahead::Infinite,
                    ExactLocalEvent::NoArmedTimer,
                ),
            ],
            vec![
                event(100, &node_a, &node_b, 0, &syn_frame),
                event(120, &node_a, &node_b, 1, &http_frame),
            ],
        );
        scenario.effective_topology = SchedulerLookaheadGraph::from_edges(vec![
            SchedulerLookaheadEdge {
                from: node_a.clone(),
                to: node_b.clone(),
                minimum_latency: SimDuration { ticks: 50 },
            },
            SchedulerLookaheadEdge {
                from: node_b,
                to: node_a,
                minimum_latency: SimDuration { ticks: 50 },
            },
        ]);
        SingleScheduler::new(scenario)
            .unwrap_or_else(|error| panic!("scheduler should build: {error}"))
            .with_formal_sink(sink)
    };

    // 1. With NET_STREAM disabled, StreamTap must never allocate or emit.
    let no_stream_sink = Arc::new(VecFormalEventSink::new(TraceChannel::NET_FRAMES.mask()));
    let mut no_stream_sched =
        build_scheduler_with_eth(Arc::clone(&no_stream_sink) as Arc<dyn FormalEventSink>);
    for _ in 0..4 {
        no_stream_sched
            .drive_quantum(QuantumRequest {
                configuration: no_stream_sched.configuration().clone(),
                control: Vec::new(),
            })
            .expect("quantum should succeed");
    }
    assert!(no_stream_sched.stream_tap.is_none());
    assert!(
        !no_stream_sink
            .snapshot()
            .iter()
            .any(|ev| matches!(ev, FormalTraceEvent::NetStreamEventObserved { .. }))
    );

    // 2. With all workload + lifecycle + checkpoint channels enabled.
    let all_mask = TraceChannel::NET_FRAMES
        .mask()
        .with(TraceChannel::NET_STREAM)
        .with(TraceChannel::GUEST_MARKERS)
        .with(TraceChannel::LIFECYCLE)
        .with(TraceChannel::FAULT_SIGNAL)
        .with(TraceChannel::HOT_FORK_CKPT);
    let all_sink = Arc::new(VecFormalEventSink::new(all_mask));
    let mut sched = build_scheduler_with_eth(Arc::clone(&all_sink) as Arc<dyn FormalEventSink>);

    for _ in 0..4 {
        sched
            .drive_quantum(QuantumRequest {
                configuration: sched.configuration().clone(),
                control: Vec::new(),
            })
            .expect("quantum should succeed");
    }

    // Emit TX + split + delay + reorder actions through the live TX emitter.
    let mut effects = crucible_device::ResolvedNetworkFrameEffects::default();
    effects.add_delay(15).expect("delay should fit");
    let draws = crucible_device::FrameDraws {
        reorder: 7,
        ..Default::default()
    };
    sched.emit_net_frame_observed_tx(
        150,
        &NodeId {
            name: String::from("node-a"),
        },
        &NodeId {
            name: String::from("node-b"),
        },
        &LinkId {
            name: String::from("lan-0"),
        },
        9,
        &http_frame,
        &effects,
        &draws,
        2,
    );

    let boundary_at = sched.frontier();

    // Emit modeled network drop.
    sched
        .append_message_dropped_events([NetworkMessageDrop {
            at: boundary_at,
            from: NodeId {
                name: String::from("node-a"),
            },
            to: NodeId {
                name: String::from("node-b"),
            },
            link: LinkId {
                name: String::from("lan-0"),
            },
            reason: String::from("modeled-loss"),
        }])
        .expect("drop append should succeed");

    // Emit GuestMarker, NodeState, and FaultObservation at boundary.
    sched
        .append_observable_events([
            ObservableEvent::guest_marker(
                Icount {
                    retired: boundary_at.ticks,
                },
                NodeId {
                    name: String::from("node-a"),
                },
                MarkerId {
                    name: String::from("boot_ready"),
                },
            ),
            ObservableEvent::node_state(
                boundary_at,
                NodeId {
                    name: String::from("node-a"),
                },
                NodeLifecycle::Crashed,
            ),
        ])
        .expect("observable append should succeed");

    sched
        .append_fault_observations([crate::model::FaultObservation {
            semantic_version: 1,
            kind: crate::model::FaultObservationKind::EffectApplied,
            coordinate: crate::model::FaultCoordinate {
                virtual_ticks: boundary_at.ticks,
                retired_instructions: None,
            },
            binding: Some(
                crate::model::FaultObjectId::parse("rain-fade-1").expect("valid fault id"),
            ),
            target: Some(crate::model::ResolvedFaultTarget::Node {
                node: crate::model::FaultObjectId::parse("node-a").expect("valid node id"),
            }),
            opportunity: None,
            evidence: ContentHash::from_bytes(b"fault-evidence"),
        }])
        .expect("fault observation append should succeed");

    sched
        .record_node_checkpoint(&NodeId {
            name: String::from("node-a"),
        })
        .expect("node checkpoint should succeed");

    let events = all_sink.snapshot();
    // Verify NetFrameObserved covers rx, tx, split, delay, reorder, and drop.
    for action in ["rx", "tx", "split", "delay", "reorder", "drop"] {
        assert!(
            events.iter().any(|ev| matches!(
                ev,
                FormalTraceEvent::NetFrameObserved { action: a, .. } if a == action
            )),
            "expected NetFrameObserved with action `{action}`"
        );
    }
    // Verify PassiveStreamTap emitted TCP SYN and HTTP/1.1 request events.
    assert!(events.iter().any(|ev| matches!(
        ev,
        FormalTraceEvent::NetStreamEventObserved {
            protocol,
            event_kind,
            ..
        } if protocol == "tcp" && event_kind == "syn"
    )));
    assert!(events.iter().any(|ev| matches!(
        ev,
        FormalTraceEvent::NetStreamEventObserved {
            protocol,
            event_kind,
            detail,
            ..
        } if protocol == "http1" && event_kind == "http1_request" && detail.contains("GET /health")
    )));
    // Verify GuestMarkerObserved, NodeLifecycleObserved, AppliedFaultObserved, CheckpointEpochTransition.
    assert!(events.iter().any(|ev| matches!(
        ev,
        FormalTraceEvent::GuestMarkerObserved { node_id, tag, value, .. }
            if node_id == "node-a" && tag == "boot_ready" && *value == boundary_at.ticks
    )));
    assert!(events.iter().any(|ev| matches!(
        ev,
        FormalTraceEvent::NodeLifecycleObserved { node_id, phase, .. }
            if node_id == "node-a" && phase == "crash"
    )));
    assert!(events.iter().any(|ev| matches!(
        ev,
        FormalTraceEvent::AppliedFaultObserved {
            fault_id,
            target,
            active: true,
            ..
        } if fault_id == "rain-fade-1" && target == "node-a"
    )));
    assert!(events.iter().any(|ev| matches!(
        ev,
        FormalTraceEvent::CheckpointEpochTransition {
            node_id,
            vm_state,
            valid: true,
            ..
        } if node_id == "node-a" && vm_state == "paused"
    )));
}
