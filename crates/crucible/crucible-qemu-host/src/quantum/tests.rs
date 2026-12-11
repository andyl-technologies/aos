//! Tests for the QEMU per-quantum shared-memory hot path.

use super::*;

mod channel_behavior;
mod completion;
mod network_delivery;
mod network_output;
mod source_assertions;
use crucible_qemu_shmem::{
    AdvanceCeiling, FRAME_DELIVERY_RETRY_INTERVAL_ICOUNT, FrameEntry, NodeSlot, STATUS_IDLE,
    STATUS_RUNNING,
};
use source_assertions::{assert_source_order, function_source};

const QUANTUM_SOURCE: &str = include_str!("../quantum.rs");
static ALLOW_ALL_SENDS: AllowAllSchedulerSendAuthorizer = AllowAllSchedulerSendAuthorizer;

struct AllowAllSchedulerSendAuthorizer;

impl crucible_engine::SchedulerSendAuthorizer for AllowAllSchedulerSendAuthorizer {
    fn authorize_cross_node_send(
        &self,
        producer: &crucible_engine::SchedulerNodeId,
        consumer: &crucible_engine::SchedulerNodeId,
    ) -> Result<crucible_engine::SchedulerSendAuthorization, crucible_engine::SchedulerError> {
        Ok(crucible_engine::SchedulerSendAuthorization {
            producer: producer.clone(),
            consumer: consumer.clone(),
            topology_epoch: 0,
        })
    }
}

#[test]
fn qemu_quantum_binds_external_shmem_and_finishes_after_plugin_report() {
    let slot = NodeSlot::default();
    let inbound_ring = RingHeader::new();
    let outbound_ring = RingHeader::new();
    let mut inbound_entries = frame_entries(8);
    let mut outbound_entries = frame_entries(8);
    let mut hot_path = hot_path(
        &slot,
        &inbound_ring,
        &mut inbound_entries,
        &outbound_ring,
        &mut outbound_entries,
    );

    let pending =
        match hot_path.start_quantum(horizon(10), crate::QemuQuantumStopCondition::Ceiling) {
            Ok(pending) => pending,
            Err(error) => panic!("quantum start should publish ceiling: {error}"),
        };
    assert_eq!(slot.snapshot().max_advance_icount, 10);
    assert_eq!(slot.snapshot().current_icount, 0);
    assert!(
        hot_path
            .operation_log()
            .contains(&QemuQuantumOperation::FutexWake)
    );

    if let Err(error) = slot.publish_reached_icount(10) {
        panic!("plugin report should publish through shared node slot: {error}");
    }
    let report = match hot_path.finish_quantum(pending) {
        Ok(report) => report,
        Err(error) => panic!("quantum finish should observe plugin report: {error}"),
    };

    assert_eq!(report.initial_state.current_icount, icount(0));
    assert_eq!(report.ceiling, icount(10));
    assert_eq!(report.final_state.current_icount, icount(10));
    assert_eq!(report.outcome, AdvanceOutcome::ReachedHorizon);
    assert_eq!(report.inbound_frames_consumed, 0);
    assert!(report.emitted_frames.is_empty());
    assert!(assert_qemu_quantum_hot_path_is_shmem_only(&report.operations).is_ok());
    assert!(
        report
            .operations
            .contains(&QemuQuantumOperation::ReadNodeReport)
    );
    assert!(
        report
            .operations
            .contains(&QemuQuantumOperation::StoreSchedulerCeiling)
    );
    assert!(report.operations.contains(&QemuQuantumOperation::FutexWake));
    assert!(
        report
            .operations
            .contains(&QemuQuantumOperation::ObservePluginReport)
    );
    assert_eq!(slot.snapshot().status, STATUS_RUNNING);
}

#[test]
fn qemu_quantum_start_uses_ordered_scheduler_wake_handoff() {
    let source = function_source("pub fn start_quantum(");
    assert_source_order(
        source,
        &[
            "self.record(QemuQuantumOperation::StoreSchedulerCeiling);",
            "self.record(QemuQuantumOperation::FutexWake);",
            ".publish_scheduler_inbox_and_advance(",
            "self.config.vm_slot,",
            "self.config.router_slot,",
            "self.view.inbound_ring,",
            "self.view.inbound_entries,",
            "&[],",
            "ceiling,",
        ],
        "QEMU start_quantum must publish RUN through the ordered inbox/ceiling/wake helper",
    );
}

#[test]
fn qemu_quantum_inbound_uses_ordered_scheduler_wake_handoff() {
    let source = function_source("fn publish_inbound_entry_and_wake(");
    assert_source_order(
        source,
        &[
            "self.record(QemuQuantumOperation::EnqueueInboundFrame);",
            "self.record(QemuQuantumOperation::StoreSchedulerCeiling);",
            "self.record(QemuQuantumOperation::FutexWake);",
            ".publish_scheduler_inbox_and_advance(",
            "self.config.vm_slot,",
            "entry.src_node,",
            "self.view.inbound_ring,",
            "self.view.inbound_entries,",
            "std::slice::from_ref(entry),",
            "ceiling,",
        ],
        "QEMU inbound publication must publish the nonempty inbox frame through the ordered helper",
    );
}

#[test]
fn qemu_quantum_rejects_finish_before_reaching_a_boundary() {
    let slot = NodeSlot::default();
    let inbound_ring = RingHeader::new();
    let outbound_ring = RingHeader::new();
    let mut inbound_entries = frame_entries(8);
    let mut outbound_entries = frame_entries(8);
    let mut hot_path = hot_path(
        &slot,
        &inbound_ring,
        &mut inbound_entries,
        &outbound_ring,
        &mut outbound_entries,
    );

    let pending =
        match hot_path.start_quantum(horizon(10), crate::QemuQuantumStopCondition::Ceiling) {
            Ok(pending) => pending,
            Err(error) => panic!("quantum start should publish ceiling: {error}"),
        };
    let result = hot_path.finish_quantum(pending);

    assert!(matches!(
        result,
        Err(QemuQuantumError::PluginReportNotPublished {
            current_icount: 0,
            ceiling: 10,
        })
    ));
}

#[test]
fn qemu_quantum_accepts_a_fresh_explicit_quiesced_boundary() {
    let slot = NodeSlot::default();
    let inbound_ring = RingHeader::new();
    let outbound_ring = RingHeader::new();
    let mut inbound_entries = frame_entries(8);
    let mut outbound_entries = frame_entries(8);
    let mut hot_path = hot_path(
        &slot,
        &inbound_ring,
        &mut inbound_entries,
        &outbound_ring,
        &mut outbound_entries,
    );

    let pending = hot_path
        .start_quantum(horizon(10), crate::QemuQuantumStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("quantum start should publish ceiling: {error}"));
    slot.publish_pause_quiesced(0, 0)
        .unwrap_or_else(|error| panic!("fresh quiesced boundary should publish: {error}"));
    let report = hot_path
        .finish_quantum(pending)
        .unwrap_or_else(|error| panic!("fresh quiesced boundary should complete: {error}"));

    assert_eq!(
        report.outcome,
        AdvanceOutcome::Paused {
            at: Icount { retired: 0 },
        }
    );
}

#[test]
fn qemu_quantum_reports_idle_before_horizon() {
    let slot = NodeSlot::default();
    let inbound_ring = RingHeader::new();
    let outbound_ring = RingHeader::new();
    let mut inbound_entries = frame_entries(8);
    let mut outbound_entries = frame_entries(8);
    let mut hot_path = hot_path(
        &slot,
        &inbound_ring,
        &mut inbound_entries,
        &outbound_ring,
        &mut outbound_entries,
    );

    let pending =
        match hot_path.start_quantum(horizon(10), crate::QemuQuantumStopCondition::Ceiling) {
            Ok(pending) => pending,
            Err(error) => panic!("quantum start should publish ceiling: {error}"),
        };
    if let Err(error) = slot.publish_idle(4, 12) {
        panic!("plugin idle report should publish through shared node slot: {error}");
    }
    let report = match hot_path.finish_quantum(pending) {
        Ok(report) => report,
        Err(error) => panic!("idle quantum should finish: {error}"),
    };

    assert_eq!(report.outcome, AdvanceOutcome::Paused { at: icount(4) });
    assert_eq!(report.final_state.current_icount, icount(4));
    assert_eq!(report.final_state.next_deadline, Some(icount(12)));
    assert_eq!(slot.snapshot().status, STATUS_IDLE);
    assert_eq!(slot.snapshot().idle_wake_icount, 12);
}

#[path = "tests/retained_inbound.rs"]
mod retained_inbound;
#[test]
fn qemu_quantum_caps_horizon_at_next_possible_frame_delivery() {
    let slot = NodeSlot::default();
    let inbound_ring = RingHeader::new();
    let outbound_ring = RingHeader::new();
    let mut inbound_entries = frame_entries(8);
    let mut outbound_entries = frame_entries(8);
    let mut hot_path = hot_path(
        &slot,
        &inbound_ring,
        &mut inbound_entries,
        &outbound_ring,
        &mut outbound_entries,
    );
    let enqueue = hot_path.enqueue_inbound_frame(QemuInboundFrame {
        delivery_icount: icount(50),
        src_node: 31,
        sequence: 7,
        payload: vec![1, 2, 3],
    });
    assert!(enqueue.is_ok());

    let pending =
        match hot_path.start_quantum(horizon(100), crate::QemuQuantumStopCondition::Ceiling) {
            Ok(pending) => pending,
            Err(error) => panic!("pending delivery should cap the quantum: {error}"),
        };
    assert_eq!(pending.requested_horizon, icount(100));
    assert_eq!(pending.ceiling, icount(50));
    assert_eq!(
        pending.completion_fence,
        Some(QemuAdvanceCompletionFence {
            initial_publish_generation: 0,
            stop_condition: crate::QemuQuantumStopCondition::Ceiling,
        })
    );
    let consumed = plugin_consume_inbound(&mut hot_path, 1);
    if let Err(error) = slot.publish_reached_icount(50) {
        panic!("plugin should stop at the delivery boundary: {error}");
    }
    let report = match hot_path.finish_quantum(pending) {
        Ok(report) => report,
        Err(error) => panic!("delivery-capped quantum should finish: {error}"),
    };

    assert_eq!(report.ceiling, icount(50));
    assert_eq!(report.outcome, AdvanceOutcome::Paused { at: icount(50) });
    assert_eq!(report.inbound_frames_consumed, 1);
    assert_eq!(
        consumed[0].delivery_key(),
        frame(50, 31, 7, &[1, 2, 3]).delivery_key()
    );
    assert_eq!(inbound_ring.read_index(), 1);
}

#[test]
fn qemu_quantum_extends_sub_instruction_delivery_ceiling_to_next_instruction_boundary() {
    let slot = NodeSlot::default();
    let start_tick = 572_555_754_900;
    let delivery_tick = 572_555_754_946;
    let expected_ceiling = 572_555_754_950;
    let horizon_tick = 572_581_769_378;
    if let Err(error) = slot.publish_scheduler_advance(
        ceiling(0, start_tick),
        crucible_qemu_shmem::AdvanceStopCondition::Ceiling,
    ) {
        panic!("setup ceiling should publish: {error}");
    }
    if let Err(error) = slot.publish_reached_icount(start_tick) {
        panic!("setup current icount should publish: {error}");
    }
    let inbound_ring = RingHeader::new();
    let outbound_ring = RingHeader::new();
    let mut inbound_entries = frame_entries(8);
    let mut outbound_entries = frame_entries(8);
    let mut hot_path = hot_path(
        &slot,
        &inbound_ring,
        &mut inbound_entries,
        &outbound_ring,
        &mut outbound_entries,
    );
    assert!(
        hot_path
            .enqueue_inbound_frame(QemuInboundFrame {
                delivery_icount: icount(delivery_tick),
                src_node: 1,
                sequence: 9,
                payload: vec![4, 5, 6],
            })
            .is_ok()
    );

    let pending = match hot_path.start_quantum(
        horizon(horizon_tick),
        crate::QemuQuantumStopCondition::Ceiling,
    ) {
        Ok(pending) => pending,
        Err(error) => panic!("sub-instruction delivery should authorize next boundary: {error}"),
    };
    assert_eq!(pending.ceiling, icount(expected_ceiling));

    let consumed = plugin_consume_inbound(&mut hot_path, 1);
    if let Err(error) = slot.publish_reached_icount(expected_ceiling) {
        panic!("runnable vCPU should retire one instruction to delivery boundary: {error}");
    }
    let report = match hot_path.finish_quantum(pending) {
        Ok(report) => report,
        Err(error) => panic!("sub-instruction delivery quantum should finish: {error}"),
    };

    assert_eq!(report.ceiling, icount(expected_ceiling));
    assert_eq!(
        report.outcome,
        AdvanceOutcome::Paused {
            at: icount(expected_ceiling)
        }
    );
    assert_eq!(report.inbound_frames_consumed, 1);
    assert_eq!(
        consumed[0].delivery_key(),
        frame(delivery_tick, 1, 9, &[4, 5, 6]).delivery_key()
    );
}

#[test]
fn qemu_quantum_halted_sub_instruction_delivery_wakes_at_exact_delivery_tick() {
    let slot = NodeSlot::default();
    let start_tick = 572_555_754_900;
    let delivery_tick = 572_555_754_946;
    let expected_ceiling = 572_555_754_950;
    if let Err(error) = slot.publish_scheduler_advance(
        ceiling(0, start_tick),
        crucible_qemu_shmem::AdvanceStopCondition::Ceiling,
    ) {
        panic!("setup ceiling should publish: {error}");
    }
    if let Err(error) = slot.publish_idle(start_tick, 572_581_769_378) {
        panic!("setup idle state should publish: {error}");
    }
    let inbound_ring = RingHeader::new();
    let outbound_ring = RingHeader::new();
    let mut inbound_entries = frame_entries(8);
    let mut outbound_entries = frame_entries(8);
    let mut hot_path = hot_path(
        &slot,
        &inbound_ring,
        &mut inbound_entries,
        &outbound_ring,
        &mut outbound_entries,
    );
    assert!(
        hot_path
            .enqueue_inbound_frame(QemuInboundFrame {
                delivery_icount: icount(delivery_tick),
                src_node: 2,
                sequence: 10,
                payload: vec![7, 8],
            })
            .is_ok()
    );

    let pending = match hot_path.start_quantum(
        horizon(572_581_769_378),
        crate::QemuQuantumStopCondition::Ceiling,
    ) {
        Ok(pending) => pending,
        Err(error) => panic!("halted sub-instruction delivery should start: {error}"),
    };
    assert_eq!(pending.ceiling, icount(expected_ceiling));

    let _consumed = plugin_consume_inbound(&mut hot_path, 1);
    if let Err(error) = slot.publish_settled_icount(delivery_tick, expected_ceiling) {
        panic!("halted vCPU should wake at exact delivery tick and settle ceiling: {error}");
    }
    let report = match hot_path.finish_quantum(pending) {
        Ok(report) => report,
        Err(error) => panic!("halted delivery quantum should finish: {error}"),
    };

    assert_eq!(
        report.outcome,
        AdvanceOutcome::Paused {
            at: icount(delivery_tick)
        }
    );
    assert_eq!(report.inbound_frames_consumed, 1);
}

#[test]
fn qemu_quantum_sub_instruction_delivery_never_exceeds_horizon_or_one_instruction() {
    let slot = NodeSlot::default();
    let start_tick = 572_555_754_912;
    let delivery_tick = 572_555_754_946;
    let next_boundary = 572_555_754_962;
    let clamped_horizon = 572_555_754_948;
    if let Err(error) = slot.publish_scheduler_advance(
        ceiling(0, start_tick),
        crucible_qemu_shmem::AdvanceStopCondition::Ceiling,
    ) {
        panic!("setup ceiling should publish: {error}");
    }
    if let Err(error) = slot.publish_reached_icount(start_tick) {
        panic!("setup current icount should publish: {error}");
    }
    let inbound_ring = RingHeader::new();
    let outbound_ring = RingHeader::new();
    let mut inbound_entries = frame_entries(8);
    let mut outbound_entries = frame_entries(8);
    let mut hot_path = hot_path(
        &slot,
        &inbound_ring,
        &mut inbound_entries,
        &outbound_ring,
        &mut outbound_entries,
    );
    assert!(
        hot_path
            .enqueue_inbound_frame(QemuInboundFrame {
                delivery_icount: icount(delivery_tick),
                src_node: 3,
                sequence: 11,
                payload: vec![9],
            })
            .is_ok()
    );

    // Horizon shorter than the next instruction boundary still clamps ceiling.
    let pending = match hot_path.start_quantum(
        horizon(clamped_horizon),
        crate::QemuQuantumStopCondition::Ceiling,
    ) {
        Ok(pending) => pending,
        Err(error) => panic!("clamped horizon should authorize: {error}"),
    };
    assert_eq!(pending.ceiling, icount(clamped_horizon));

    // Boundary helper aligns relative to an unaligned current icount and fails
    // closed for any ceiling strictly past that first instruction boundary.
    assert_eq!(
        super::support::first_boundary_at_or_after(start_tick, delivery_tick),
        next_boundary
    );
    assert!(
        super::support::authorize_qemu_delivery_ceiling(
            start_tick,
            next_boundary,
            Some(delivery_tick),
        )
        .is_ok()
    );
    assert!(
        super::support::authorize_qemu_delivery_ceiling(
            start_tick,
            next_boundary + 1,
            Some(delivery_tick),
        )
        .is_err()
    );
}

#[test]
fn qemu_quantum_rejects_unproven_frame_behind_current_icount() {
    let slot = NodeSlot::default();
    if let Err(error) = slot.publish_scheduler_advance(
        ceiling(0, 5),
        crucible_qemu_shmem::AdvanceStopCondition::Ceiling,
    ) {
        panic!("test ceiling should publish: {error}");
    }
    if let Err(error) = slot.publish_reached_icount(5) {
        panic!("test current icount should publish: {error}");
    }
    let inbound_ring = RingHeader::new();
    let outbound_ring = RingHeader::new();
    let mut inbound_entries = frame_entries(8);
    let mut outbound_entries = frame_entries(8);
    enqueue_raw(
        &inbound_ring,
        &mut inbound_entries,
        frame(4, 31, 7, b"late"),
    );
    let mut hot_path = hot_path(
        &slot,
        &inbound_ring,
        &mut inbound_entries,
        &outbound_ring,
        &mut outbound_entries,
    );

    let pending = hot_path
        .start_quantum(horizon(5), crate::QemuQuantumStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("late-frame rejection quantum should start: {error}"));
    assert_eq!(
        hot_path.finish_quantum(pending),
        Err(QemuQuantumError::InboundFrameNotConsumedAtDelivery {
            current_icount: 5,
            frame: frame(4, 31, 7, b"late").delivery_key(),
        })
    );
    assert_eq!(inbound_ring.read_index(), 0);
}

#[test]
fn qemu_quantum_rejects_unconsumed_mid_quantum_publication() {
    let slot = NodeSlot::default();
    let inbound_ring = RingHeader::new();
    let outbound_ring = RingHeader::new();
    let mut inbound_entries = frame_entries(8);
    let mut outbound_entries = frame_entries(8);
    let mut hot_path = hot_path(
        &slot,
        &inbound_ring,
        &mut inbound_entries,
        &outbound_ring,
        &mut outbound_entries,
    );

    let pending =
        match hot_path.start_quantum(horizon(10), crate::QemuQuantumStopCondition::Ceiling) {
            Ok(pending) => pending,
            Err(error) => panic!("quantum should start with no known inbound frame: {error}"),
        };
    enqueue_raw(
        &inbound_ring,
        hot_path.view.inbound_entries,
        frame(5, 31, 7, b"late-mid-quantum"),
    );
    if let Err(error) = slot.publish_reached_icount(10) {
        panic!("plugin report should publish through shared node slot: {error}");
    }

    assert_eq!(
        hot_path.finish_quantum(pending),
        Err(QemuQuantumError::InboundFrameNotConsumedAtDelivery {
            current_icount: 10,
            frame: frame(5, 31, 7, b"").delivery_key(),
        })
    );
    assert_eq!(inbound_ring.read_index(), 0);
}

#[test]
fn qemu_quantum_accepts_ledgered_mid_quantum_publication() {
    let slot = NodeSlot::default();
    let inbound_ring = RingHeader::new();
    let outbound_ring = RingHeader::new();
    let mut inbound_entries = frame_entries(8);
    let mut outbound_entries = frame_entries(8);
    let mut hot_path = hot_path(
        &slot,
        &inbound_ring,
        &mut inbound_entries,
        &outbound_ring,
        &mut outbound_entries,
    );

    let pending = hot_path
        .start_quantum(horizon(10), crate::QemuQuantumStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("quantum should start without inbound frames: {error}"));
    hot_path
        .enqueue_inbound_frame(QemuInboundFrame {
            delivery_icount: icount(5),
            src_node: 31,
            sequence: 7,
            payload: b"mid-quantum".to_vec(),
        })
        .unwrap_or_else(|error| panic!("host publication should join the ledger: {error}"));
    let consumed = plugin_consume_inbound(&mut hot_path, 1);
    slot.publish_reached_icount(10)
        .unwrap_or_else(|error| panic!("plugin report should publish: {error}"));

    let report = hot_path
        .finish_quantum(pending)
        .unwrap_or_else(|error| panic!("ledgered publication should finish: {error}"));
    assert_eq!(report.inbound_frames_consumed, 1);
    assert_eq!(
        consumed[0].delivery_key(),
        frame(5, 31, 7, b"").delivery_key()
    );
}

fn hot_path<'a>(
    slot: &'a NodeSlot,
    inbound_ring: &'a RingHeader,
    inbound_entries: &'a mut [FrameEntry],
    outbound_ring: &'a RingHeader,
    outbound_entries: &'a mut [FrameEntry],
) -> QemuQuantumShmemHotPath<'a> {
    hot_path_with_send_authorizer(
        slot,
        inbound_ring,
        inbound_entries,
        outbound_ring,
        outbound_entries,
        &ALLOW_ALL_SENDS,
    )
}

fn hot_path_with_send_authorizer<'a>(
    slot: &'a NodeSlot,
    inbound_ring: &'a RingHeader,
    inbound_entries: &'a mut [FrameEntry],
    outbound_ring: &'a RingHeader,
    outbound_entries: &'a mut [FrameEntry],
    send_authorizer: &'a dyn crucible_engine::SchedulerSendAuthorizer,
) -> QemuQuantumShmemHotPath<'a> {
    static FINGERPRINT_SAMPLE: FingerprintSampleSlot = FingerprintSampleSlot::new();
    let view = match QemuQuantumShmemView::new(
        slot,
        &FINGERPRINT_SAMPLE,
        inbound_ring,
        inbound_entries,
        outbound_ring,
        outbound_entries,
    ) {
        Ok(view) => view,
        Err(error) => panic!("view should bind to shared-memory objects: {error}"),
    };
    let config =
        QemuQuantumShmemConfig::new(node_id("vm-a"), 0).with_router(node_id("net-router"), 31);
    match QemuQuantumShmemHotPath::new(config, view, send_authorizer) {
        Ok(hot_path) => hot_path,
        Err(error) => panic!("hot path should construct: {error}"),
    }
}

fn pending_topology_scheduler() -> crucible_engine::SingleScheduler {
    let vm = qemu_scheduler_node(&node_id("vm-a"), SchedulingNodeKind::Vm);
    let router = qemu_scheduler_node(&node_id("net-router"), SchedulingNodeKind::Network);
    let scenario = crucible_engine::SchedulerLivenessScenario::from_canonical_material(
        "qemu-outbound-send-freeze",
        8,
        crucible_engine::SimInstant { ticks: 40 },
        vec![crucible_engine::SchedulerScenarioNode {
            id: vm.clone(),
            counter: crucible_engine::NodeCounter { ticks: 0 },
            activity: crucible_engine::SchedulerNodeActivity::Runnable,
            network_lookahead: crucible_engine::NetworkLookahead::Infinite,
            exact_local_event: crucible_engine::ExactLocalEvent::NoArmedTimer,
        }],
        Vec::new(),
    )
    .with_effective_topology_edges(vec![crucible_engine::SchedulerLookaheadEdge::new(
        vm.clone(),
        router.clone(),
        crucible_engine::SimDuration { ticks: 20 },
    )]);
    let mut scheduler =
        crucible_engine::SingleScheduler::new(scenario).expect("scenario should build");
    scheduler
        .schedule_topology_change(crucible_engine::SchedulerTopologyChange::new(
            1,
            crucible_engine::SchedulerTopologyChangeTrigger::LatencyChange,
            vec![crucible_engine::SchedulerLookaheadEdge::new(
                vm,
                router,
                crucible_engine::SimDuration { ticks: 5 },
            )],
        ))
        .expect("future topology change should enqueue");
    scheduler
}

fn frame_entries(count: usize) -> Vec<FrameEntry> {
    vec![FrameEntry::default(); count]
}

fn enqueue_raw(ring: &RingHeader, entries: &mut [FrameEntry], frame: FrameEntry) {
    if let Err(error) = ring.enqueue(entries, &frame) {
        panic!("test frame should enqueue: {error}");
    }
}

fn plugin_consume_inbound(
    hot_path: &mut QemuQuantumShmemHotPath<'_>,
    count: usize,
) -> Vec<FrameEntry> {
    let mut frames = (0..count)
        .map(|_| {
            hot_path
                .view
                .inbound_ring
                .dequeue(hot_path.view.inbound_entries)
                .unwrap_or_else(|error| panic!("plugin dequeue should succeed: {error}"))
                .unwrap_or_else(|| panic!("plugin dequeue should find a published frame"))
        })
        .collect::<Vec<_>>();
    frames.sort_by_key(FrameEntry::delivery_key);
    frames
}

fn plugin_mark_inbound_retained(hot_path: &QemuQuantumShmemHotPath<'_>, current_icount: u64) {
    hot_path
        .view
        .inbound_ring
        .peek(hot_path.view.inbound_entries)
        .unwrap_or_else(|error| panic!("plugin retained peek should succeed: {error}"))
        .unwrap_or_else(|| panic!("plugin retained peek should find a published frame"));
    let slot = (hot_path.view.inbound_ring.read_index()
        & (hot_path.view.inbound_entries.len() as u64 - 1)) as usize;
    let entry = &hot_path.view.inbound_entries[slot];
    entry
        .record_delivery_attempt(
            current_icount,
            crucible_qemu_shmem::MAX_FRAME_DELIVERY_ATTEMPTS,
        )
        .unwrap_or_else(|error| panic!("shared delivery attempt should succeed: {error}"));
    entry
        .mark_delivery_retained()
        .unwrap_or_else(|error| panic!("shared retained mark should succeed: {error}"));
}

fn frame(delivery_icount: u64, src_node: u32, seq: u32, payload: &[u8]) -> FrameEntry {
    match FrameEntry::new(delivery_icount, src_node, seq, payload) {
        Ok(frame) => frame,
        Err(error) => panic!("test frame should fit: {error}"),
    }
}

fn horizon(retired: u64) -> ExecutionHorizon {
    ExecutionHorizon {
        icount: icount(retired),
    }
}

fn ceiling(current_icount: u64, max_advance_icount: u64) -> AdvanceCeiling {
    match authorize_advance_ceiling(current_icount, max_advance_icount, None) {
        Ok(ceiling) => ceiling,
        Err(error) => panic!("test ceiling should authorize: {error}"),
    }
}

fn icount(retired: u64) -> Icount {
    Icount { retired }
}

fn node_id(name: &str) -> NodeId {
    NodeId {
        name: name.to_owned(),
    }
}
