//! Accepted-prefix ownership and uncertain RX checkpoint refusal regressions.

use std::cell::RefCell;
use std::collections::VecDeque;

use super::*;

thread_local! {
    static RX_RESULTS: RefCell<VecDeque<i32>> = const { RefCell::new(VecDeque::new()) };
    static RX_ATTEMPTS: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

extern "C" fn scripted_rx(payload: *const u8, payload_len: usize) -> i32 {
    // SAFETY: QemuCanonicalNetworkRx supplies the borrowed frame payload for
    // the complete synchronous call. The test copies it before returning.
    let payload = unsafe { std::slice::from_raw_parts(payload, payload_len) };
    RX_ATTEMPTS.with_borrow_mut(|attempts| attempts.push(payload.to_vec()));
    RX_RESULTS.with_borrow_mut(|results| results.pop_front().unwrap_or(0))
}

struct NetworkFixture {
    slot: NodeSlot,
    outbound: RingHeader,
    inbound: RingHeader,
    outbound_entries: Vec<FrameEntry>,
    inbound_entries: Vec<FrameEntry>,
}

impl NetworkFixture {
    fn new() -> Self {
        RX_RESULTS.with_borrow_mut(VecDeque::clear);
        RX_ATTEMPTS.with_borrow_mut(Vec::clear);

        Self {
            slot: NodeSlot::new(KIND_VM),
            outbound: RingHeader::new(),
            inbound: RingHeader::new(),
            outbound_entries: vec![FrameEntry::default(); 4],
            inbound_entries: vec![FrameEntry::default(); 4],
        }
    }

    fn enqueue(&mut self, sequence: u32, payload: &[u8]) -> FrameEntry {
        let frame = FrameEntry::new(20, SLOT_NET_ROUTER as u32, sequence, payload)
            .unwrap_or_else(|error| panic!("test frame should construct: {error}"));
        self.inbound
            .enqueue(&mut self.inbound_entries, &frame)
            .unwrap_or_else(|error| panic!("test frame should enqueue: {error}"));
        frame
    }

    fn state(&mut self) -> LiveVcpuTimeCallbackState {
        let rx_queue = QemuCanonicalNetworkRx::require(Some(scripted_rx))
            .unwrap_or_else(|error| panic!("scripted RX should attach: {error}"));
        let outbound = MappedDirectedRingMut {
            descriptor: DirectedRing {
                index: 0,
                src_slot: 0,
                dst_slot: SLOT_NET_ROUTER as u32,
            },
            header: &self.outbound,
            entries: &mut self.outbound_entries,
        };
        let inbound = MappedDirectedRingMut {
            descriptor: DirectedRing {
                index: 1,
                src_slot: SLOT_NET_ROUTER as u32,
                dst_slot: 0,
            },
            header: &self.inbound,
            entries: &mut self.inbound_entries,
        };

        test_live_state(149, 1, 0, &self.slot)
            .and_then(|state| state.attach_network(0, outbound, inbound, rx_queue, 0))
            .unwrap_or_else(|error| panic!("live network state should construct: {error}"))
    }
}

#[test]
fn live_empty_rx_pass_leaves_a_later_publication_for_exactly_one_delivery() {
    let mut fixture = NetworkFixture::new();
    let state = fixture.state();

    assert_eq!(state.inject_due_network_inbound(20, 20), Ok(()));
    assert_eq!(fixture.inbound.read_index(), 0);
    assert_eq!(fixture.inbound.write_index(), 0);
    RX_ATTEMPTS.with_borrow(|attempts| assert!(attempts.is_empty()));

    fixture.enqueue(0, b"published-after-empty");
    assert_eq!(state.inject_due_network_inbound(20, 20), Ok(()));
    assert_eq!(state.inject_due_network_inbound(20, 20), Ok(()));

    assert_eq!(fixture.inbound.read_index(), 1);
    RX_ATTEMPTS.with_borrow(|attempts| {
        assert_eq!(attempts, &vec![b"published-after-empty".to_vec()]);
    });
}

#[test]
fn live_future_rx_preview_retains_the_original_head_without_guest_delivery() {
    let mut fixture = NetworkFixture::new();
    let frame = fixture.enqueue(0, b"future");
    let state = fixture.state();
    let original = state.network_inbound_head_observe();

    assert_eq!(state.inject_due_network_inbound(19, 19), Ok(()));

    assert_eq!(state.network_inbound_head_observe(), original);
    assert_eq!(fixture.inbound.read_index(), 0);
    assert_eq!(fixture.inbound_entries[0], frame);
    RX_ATTEMPTS.with_borrow(|attempts| assert!(attempts.is_empty()));
}

#[test]
fn live_empty_rx_still_rejects_an_invalid_delivery_window_and_releases_admission() {
    let mut fixture = NetworkFixture::new();
    let state = fixture.state();

    assert_eq!(
        state.inject_due_network_inbound(19, 20),
        Err(LiveVcpuTimeCallbackError::InboundFrames {
            source: InboundFrameError::InvalidDeliveryWindow {
                passed_delivery_floor_icount: 20,
                consumer_current_icount: 19,
            },
        })
    );

    assert!(
        state
            .network
            .as_ref()
            .is_some_and(|network| !network.rx_delivery_active.load(Ordering::Acquire))
    );
    assert_eq!(state.inject_due_network_inbound(20, 20), Ok(()));
    RX_ATTEMPTS.with_borrow(|attempts| assert!(attempts.is_empty()));
}

#[test]
fn live_empty_rx_still_validates_ring_geometry_before_returning() {
    let mut fixture = NetworkFixture::new();
    let mut state = fixture.state();
    let Some(network) = state.network.as_mut() else {
        panic!("network fixture should retain its registered network");
    };
    // The allocation remains four entries; this shorter view deliberately
    // violates ring geometry without constructing an invalid memory range.
    network.inbound.entry_count = 3;

    assert_eq!(
        state.inject_due_network_inbound(20, 20),
        Err(LiveVcpuTimeCallbackError::InboundFrames {
            source: InboundFrameError::RingOperation {
                ring_index: 1,
                source: crucible_qemu_shmem::SpscRingError::InvalidCapacity { capacity: 3 },
            },
        })
    );

    assert!(
        state
            .network
            .as_ref()
            .is_some_and(|network| !network.rx_delivery_active.load(Ordering::Acquire))
    );
    assert_eq!(fixture.inbound.read_index(), 0);
    RX_ATTEMPTS.with_borrow(|attempts| assert!(attempts.is_empty()));
}

#[test]
fn live_owned_rx_admission_precedes_preview_errors_and_preserves_the_pending_head() {
    let mut fixture = NetworkFixture::new();
    fixture.enqueue(0, b"outer-owner");
    let state = fixture.state();
    let Some(network) = state.network.as_ref() else {
        panic!("network fixture should retain its registered network");
    };
    network.rx_delivery_active.store(true, Ordering::Release);

    assert_eq!(state.inject_due_network_inbound(19, 20), Ok(()));

    assert!(network.rx_delivery_active.load(Ordering::Acquire));
    assert_eq!(fixture.inbound.read_index(), 0);
    RX_ATTEMPTS.with_borrow(|attempts| assert!(attempts.is_empty()));

    network.rx_delivery_active.store(false, Ordering::Release);
    assert_eq!(state.inject_due_network_inbound(20, 20), Ok(()));
    assert_eq!(fixture.inbound.read_index(), 1);
    RX_ATTEMPTS.with_borrow(|attempts| {
        assert_eq!(attempts, &vec![b"outer-owner".to_vec()]);
    });
}

#[test]
fn live_later_frame_error_never_replays_the_accepted_prefix() {
    let mut fixture = NetworkFixture::new();
    fixture.enqueue(0, b"accepted");
    let second = fixture.enqueue(1, b"failed");
    let state = fixture.state();
    RX_RESULTS.with_borrow_mut(|results| results.extend([0, -libc::EIO, 0]));

    assert!(matches!(
        state.inject_due_network_inbound(20, 20),
        Err(LiveVcpuTimeCallbackError::NetworkRx {
            source: crate::NetworkRxError::Delivery { .. }
        })
    ));
    assert_eq!(fixture.inbound.read_index(), 1);
    assert!(!state.network_rx_commit_uncertain());
    let remaining = state
        .network_inbound_head_observe()
        .unwrap_or_else(|error| panic!("network fixture operation should succeed: {error}"))
        .unwrap_or_else(|| panic!("original network fixture state should be present"));
    assert_eq!(remaining.frame, second);
    assert_eq!(remaining.read_index, 1);

    assert_eq!(state.inject_due_network_inbound(20, 20), Ok(()));
    assert_eq!(fixture.inbound.read_index(), 2);
    assert_eq!(state.network_inbound_head_observe(), Ok(None));
    RX_ATTEMPTS.with_borrow(|attempts| {
        assert_eq!(
            attempts,
            &vec![b"accepted".to_vec(), b"failed".to_vec(), b"failed".to_vec()]
        );
    });
}

#[test]
fn registered_head_observation_rejects_foreign_owner_and_reused_frame_bytes() {
    let mut fixture = NetworkFixture::new();
    let frame = fixture.enqueue(0, b"head");
    fixture.enqueue(0, b"head");
    let state = fixture.state();
    let original = state
        .network_inbound_head_observe()
        .unwrap_or_else(|error| panic!("network fixture operation should succeed: {error}"))
        .unwrap_or_else(|| panic!("original network fixture state should be present"));
    assert_eq!(state.network_inbound_head_current(&original), Ok(true));

    let mut foreign = original.clone();
    foreign.owner_generation += 1;
    assert_eq!(state.network_inbound_head_current(&foreign), Ok(false));
    let mut replaced_payload = original.clone();
    replaced_payload.frame = FrameEntry::new(20, SLOT_NET_ROUTER as u32, 0, b"other")
        .unwrap_or_else(|error| panic!("network fixture operation should succeed: {error}"));
    assert_eq!(replaced_payload.frame.delivery_key(), frame.delivery_key());
    assert_eq!(
        state.network_inbound_head_current(&replaced_payload),
        Ok(false)
    );

    assert_eq!(
        PluginShmemOrdering::dequeue_inbound_frame(&fixture.inbound, &fixture.inbound_entries),
        Ok(Some(frame.clone()))
    );
    let successor = state
        .network_inbound_head_observe()
        .unwrap_or_else(|error| panic!("network fixture operation should succeed: {error}"))
        .unwrap_or_else(|| panic!("original network fixture state should be present"));
    assert_eq!(successor.frame, frame);
    assert_eq!(successor.read_index, 1);
    assert_eq!(state.network_inbound_head_current(&original), Ok(false));
    assert_eq!(state.network_inbound_head_current(&successor), Ok(true));
    RX_ATTEMPTS.with_borrow(|attempts| assert!(attempts.is_empty()));
}

#[test]
fn hot_fork_rejects_rx_poison_when_an_in_flight_callback_finishes_during_snapshot() {
    for action in [
        crate::QEMU_PLUGIN_HOT_FORK_BARRIER_HOLD,
        crate::QEMU_PLUGIN_HOT_FORK_BARRIER_QUERY,
    ] {
        let mut fixture = NetworkFixture::new();
        let frame = fixture.enqueue(0, b"accepted");
        let state = fixture.state();
        let callback = state
            .quiescence
            .enter()
            .unwrap_or_else(|| panic!("original network fixture state should be present"));
        if action == crate::QEMU_PLUGIN_HOT_FORK_BARRIER_QUERY {
            assert_eq!(state.quiescence.hold_hot_fork().in_flight, 1);
        }
        assert!(!state.network_rx_commit_uncertain());

        let result = crate::runtime::collect_hot_fork_state_with_network_rx_check(
            Some(&state),
            action,
            || {
                // Finish an admitted RX callback after the entry poison check
                // and before the barrier acquires its quiescence snapshot.
                let network = state
                    .network
                    .as_ref()
                    .unwrap_or_else(|| panic!("original network fixture state should be present"));
                let mut rx_queue = network.rx_queue;
                assert!(matches!(
                    network.rx.inject_due_frames_with_commit(
                        &mut rx_queue,
                        20,
                        20,
                        std::slice::from_ref(&frame),
                        |_| Err(InboundFrameError::CommittedBatchMismatch {
                            expected: vec![frame.delivery_key()],
                            actual: Vec::new(),
                        }),
                    ),
                    Err(crate::NetworkRxError::Commit { .. })
                ));
                drop(callback);

                let snapshot = if action == crate::QEMU_PLUGIN_HOT_FORK_BARRIER_HOLD {
                    state.quiescence.hold_hot_fork()
                } else {
                    state.quiescence.snapshot()
                };
                assert_eq!(snapshot.in_flight, 0);
                assert!(snapshot.hot_fork_held);
                Ok(snapshot)
            },
        );

        assert!(matches!(result, Err(status) if status == -libc::EPROTO));
        assert!(state.network_rx_commit_uncertain());
        assert_eq!(fixture.inbound.read_index(), 0);
        RX_ATTEMPTS.with_borrow(|attempts| {
            assert_eq!(attempts, &vec![b"accepted".to_vec()]);
        });

        let released = crate::runtime::collect_hot_fork_state_with_network_rx_check(
            Some(&state),
            crate::QEMU_PLUGIN_HOT_FORK_BARRIER_RELEASE,
            || Ok(state.quiescence.release_hot_fork()),
        )
        .unwrap_or_else(|error| panic!("network fixture operation should succeed: {error}"));
        assert!(!released.hot_fork_held);
        assert!(state.network_rx_commit_uncertain());
    }
}

#[test]
fn uncertain_guest_acceptance_refuses_replay_checkpoint_and_restore() {
    let mut fixture = NetworkFixture::new();
    let frame = fixture.enqueue(0, b"accepted");
    let state = fixture.state();
    let network = state
        .network
        .as_ref()
        .unwrap_or_else(|| panic!("original network fixture state should be present"));
    let mut rx_queue = network.rx_queue;

    assert!(matches!(
        network.rx.inject_due_frames_with_commit(
            &mut rx_queue,
            20,
            20,
            std::slice::from_ref(&frame),
            |_| Err(InboundFrameError::CommittedBatchMismatch {
                expected: vec![frame.delivery_key()],
                actual: Vec::new(),
            }),
        ),
        Err(crate::NetworkRxError::Commit { .. })
    ));
    assert!(state.network_rx_commit_uncertain());
    assert_eq!(fixture.inbound.read_index(), 0);

    assert_eq!(
        state.inject_due_network_inbound(20, 20),
        Err(LiveVcpuTimeCallbackError::NetworkRx {
            source: crate::NetworkRxError::CommitUncertain,
        })
    );

    state
        .header
        .get()
        .request_pause([&fixture.slot])
        .unwrap_or_else(|error| panic!("network fixture operation should succeed: {error}"));
    let before_pause = fixture.slot.snapshot();
    assert_eq!(
        state.publish_pause_for_boundary(0, true, false, None, "poisoned-test"),
        Err(LiveVcpuTimeCallbackError::NetworkRx {
            source: crate::NetworkRxError::CommitUncertain,
        })
    );
    assert_eq!(fixture.slot.snapshot(), before_pause);

    let control_request = fixture
        .slot
        .request_control_boundary(0, None)
        .unwrap_or_else(|error| panic!("network fixture operation should succeed: {error}"));
    assert_eq!(
        state.on_control_boundary(0),
        Err(LiveVcpuTimeCallbackError::NetworkRx {
            source: crate::NetworkRxError::CommitUncertain,
        })
    );
    assert_eq!(
        fixture.slot.snapshot().control_boundary_ack,
        control_request
    );

    for action in [
        crate::QEMU_PLUGIN_HOT_FORK_BARRIER_HOLD,
        crate::QEMU_PLUGIN_HOT_FORK_BARRIER_QUERY,
    ] {
        assert_eq!(
            crate::runtime::check_hot_fork_network_rx(Some(&state), action),
            Err(-libc::EPROTO)
        );
    }
    assert_eq!(
        crate::runtime::check_hot_fork_network_rx(
            Some(&state),
            crate::QEMU_PLUGIN_HOT_FORK_BARRIER_RELEASE,
        ),
        Ok(())
    );

    let generation = fixture
        .slot
        .arm_logical_time_restore(20)
        .unwrap_or_else(|error| panic!("network fixture operation should succeed: {error}"));
    assert_eq!(
        state.restore_logical_time_if_requested(0, true),
        Err(LiveVcpuTimeCallbackError::NetworkRx {
            source: crate::NetworkRxError::CommitUncertain,
        })
    );
    assert_ne!(fixture.slot.snapshot().logical_time_restore_ack, generation);
    assert!(state.network_rx_commit_uncertain());
    assert_eq!(fixture.inbound.read_index(), 0);
    RX_ATTEMPTS.with_borrow(|attempts| {
        assert_eq!(attempts, &vec![b"accepted".to_vec()]);
    });
}

#[test]
fn sub_instruction_delivery_grants_one_instruction_and_delivers_after_device_callback() {
    let mut fixture = NetworkFixture::new();
    let start_raw = 11_451_115_098_u64;
    let start_tick = start_raw * crucible_qemu_shmem::TICKS_PER_INSTRUCTION;
    let delivery_tick = start_tick + 46;
    let ceiling_tick = start_tick + crucible_qemu_shmem::TICKS_PER_INSTRUCTION;
    let frame = FrameEntry::new(delivery_tick, SLOT_NET_ROUTER as u32, 1, b"sub-insn-rx")
        .unwrap_or_else(|error| panic!("test frame should construct: {error}"));
    fixture
        .inbound
        .enqueue(&mut fixture.inbound_entries, &frame)
        .unwrap_or_else(|error| panic!("test frame should enqueue: {error}"));
    let setup_ceiling = authorize_advance_ceiling(0, start_tick, None)
        .unwrap_or_else(|error| panic!("setup ceiling should authorize: {error}"));
    fixture
        .slot
        .publish_scheduler_advance(setup_ceiling, AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("setup ceiling should publish: {error}"));
    fixture
        .slot
        .publish_reached_icount(start_tick)
        .unwrap_or_else(|error| panic!("setup reached icount should publish: {error}"));
    let advance_ceiling = authorize_advance_ceiling(start_tick, ceiling_tick, None)
        .unwrap_or_else(|error| panic!("extended ceiling should authorize: {error}"));
    fixture
        .slot
        .publish_scheduler_advance(advance_ceiling, AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("extended ceiling should publish: {error}"));

    let state = fixture.state();
    state
        .on_vcpu_init(0)
        .unwrap_or_else(|error| panic!("vCPU init should succeed: {error}"));
    state.logical_icount_offset.store(0, Ordering::Release);
    state.last_raw_icount.store(start_raw, Ordering::Release);
    state.last_icount.store(start_tick, Ordering::Release);
    state
        .last_network_rx_floor_icount
        .store(start_tick, Ordering::Release);
    super::TEST_ICOUNT_RAW.set(start_raw);

    // Runnable vCPU receives a 1-instruction budget to cross the +46 tick frame.
    assert_eq!(state.max_advance_icount(), Ok(start_raw + 1));

    // An intervening callback at the retired instruction advances `last_icount`
    // without running network RX; the separate RX floor must keep the +46 tick
    // frame eligible for delivery at the subsequent boundary instead of failing
    // with DeliveryAlreadyPassed.
    let retired_raw = start_raw + 1;
    super::TEST_ICOUNT_RAW.set(retired_raw);
    assert_eq!(
        state.publish_callback_icount_without_pause(retired_raw, retired_raw, "device-callback"),
        Ok(ceiling_tick)
    );
    assert_eq!(state.last_icount.load(Ordering::Acquire), ceiling_tick);
    assert_eq!(
        state.last_network_rx_floor_icount.load(Ordering::Acquire),
        start_tick
    );

    assert_eq!(
        state.publish_boundary_icount(retired_raw, true, "sub-insn-delivery", None),
        Ok(())
    );
    assert_eq!(fixture.inbound.read_index(), 1);
    assert_eq!(
        state.last_network_rx_floor_icount.load(Ordering::Acquire),
        ceiling_tick
    );
    RX_ATTEMPTS.with_borrow(|attempts| {
        assert_eq!(attempts, &vec![b"sub-insn-rx".to_vec()]);
    });
}

#[test]
fn halted_vcpu_wakes_at_exact_sub_instruction_delivery_tick_within_extended_ceiling() {
    let mut fixture = NetworkFixture::new();
    let start_raw = 11_451_115_098_u64;
    let start_tick = start_raw * crucible_qemu_shmem::TICKS_PER_INSTRUCTION;
    let delivery_tick = start_tick + 46;
    let ceiling_tick = start_tick + crucible_qemu_shmem::TICKS_PER_INSTRUCTION;
    let frame = FrameEntry::new(delivery_tick, SLOT_NET_ROUTER as u32, 2, b"halted-rx")
        .unwrap_or_else(|error| panic!("test frame should construct: {error}"));
    fixture
        .inbound
        .enqueue(&mut fixture.inbound_entries, &frame)
        .unwrap_or_else(|error| panic!("test frame should enqueue: {error}"));
    let setup_ceiling = authorize_advance_ceiling(0, start_tick, None)
        .unwrap_or_else(|error| panic!("setup ceiling should authorize: {error}"));
    fixture
        .slot
        .publish_scheduler_advance(setup_ceiling, AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("setup ceiling should publish: {error}"));
    fixture
        .slot
        .publish_reached_icount(start_tick)
        .unwrap_or_else(|error| panic!("setup reached icount should publish: {error}"));
    let advance_ceiling = authorize_advance_ceiling(start_tick, ceiling_tick, None)
        .unwrap_or_else(|error| panic!("extended ceiling should authorize: {error}"));
    fixture
        .slot
        .publish_scheduler_advance(advance_ceiling, AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("extended ceiling should publish: {error}"));

    let state = fixture.state();
    state
        .on_vcpu_init(0)
        .unwrap_or_else(|error| panic!("vCPU init should succeed: {error}"));
    state.logical_icount_offset.store(0, Ordering::Release);
    state.last_raw_icount.store(start_raw, Ordering::Release);
    state.last_icount.store(start_tick, Ordering::Release);
    state
        .last_network_rx_floor_icount
        .store(start_tick, Ordering::Release);
    super::TEST_ICOUNT_RAW.set(start_raw);

    let plan = compute_idle_wake_plan(
        start_tick,
        ExactDeadlineReport::Armed {
            deadline_ps: start_tick + 10_000,
        },
        Some(delivery_tick),
        SchedulerCeiling::new(ceiling_tick),
        false,
        None,
    )
    .unwrap_or_else(|error| panic!("idle plan should construct: {error}"));
    let futex_wait = PluginShmemOrdering::publish_idle_wait(
        state.slot.get(),
        start_tick,
        plan.desired_wake_icount(),
    )
    .unwrap_or_else(|error| panic!("idle wait should publish: {error}"));
    let request = IdleParkRequest::from_published(plan, futex_wait);
    assert_eq!(
        state.wait_for_scheduler_release_or_inbound(0, &request, start_raw),
        Ok(IdleSchedulerWaitDisposition::AdvanceTo(delivery_tick))
    );

    let pending = state
        .queued_idle_advance
        .enqueue(delivery_tick)
        .unwrap_or_else(|error| panic!("pending idle advance should enqueue: {error}"));
    assert_eq!(
        state.arm_idle_advance(start_raw, delivery_tick, pending, None),
        Ok(IdleAdvanceArmOutcome::Armed { generation: 0 })
    );
    let completion = TimeAdvanceCompletion::from_qemu(
        0,
        i64::try_from(delivery_tick)
            .unwrap_or_else(|error| panic!("delivery tick should fit i64: {error}")),
    );
    assert_eq!(state.complete_idle_advance(completion), Ok(delivery_tick));
    assert_eq!(fixture.inbound.read_index(), 1);
    assert_eq!(fixture.slot.snapshot().current_icount, delivery_tick);
    assert_eq!(state.logical_icount_offset.load(Ordering::Acquire), 46);
    // Remaining budget inside the 1-instruction extended ceiling is 4 ticks (< 50),
    // so after waking at delivery_tick, runnable budget is 0 instructions (raw == start_raw).
    assert_eq!(state.max_advance_icount(), Ok(start_raw));
    RX_ATTEMPTS.with_borrow(|attempts| {
        assert_eq!(attempts, &vec![b"halted-rx".to_vec()]);
    });
}
