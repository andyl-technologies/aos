//! Block-wait and joined-completion callback cases.

use super::*;

/// Parks every vCPU, as the RR idle scan does before a guest-idle device wait.
fn park_every_vcpu(state: &LiveVcpuTimeCallbackState) {
    let mut halted_vcpus = state
        .try_halted_vcpus()
        .unwrap_or_else(|error| panic!("halt tracker should be free: {error}"));
    for vcpu in 0..halted_vcpus.vcpu_count() {
        halted_vcpus
            .mark_halted(vcpu)
            .unwrap_or_else(|error| panic!("test vCPU should halt: {error}"));
    }
}

#[test]
fn live_block_wait_defers_until_the_host_publishes_a_deadline() {
    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 20, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    let state = test_live_state(48, 1, 0, &slot)
        .unwrap_or_else(|error| panic!("live callback state should build: {error}"));
    park_every_vcpu(&state);
    TEST_CLOCK_DEADLINE_PS.set(-1);
    LAST_QUEUED_ADVANCE_TICK.set(-1);

    state
        .on_block_wait(1)
        .unwrap_or_else(|error| panic!("unpublished device deadline should defer: {error}"));
    assert_eq!(LAST_QUEUED_ADVANCE_TICK.get(), -1);
}

#[test]
fn live_block_wait_does_not_authorize_a_deadline_during_next_idle() {
    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 20, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, AdvanceStopCondition::NextAuthenticatedIdle)
        .unwrap_or_else(|error| panic!("next-idle advance should publish: {error}"));
    slot.store_device_completion_deadline_tick(12);
    let state = test_live_state(148, 1, 0, &slot)
        .unwrap_or_else(|error| panic!("live callback state should build: {error}"));
    park_every_vcpu(&state);
    TEST_CLOCK_DEADLINE_PS.set(-1);
    LAST_QUEUED_ADVANCE_TICK.set(-1);

    assert_eq!(
        state.on_block_wait(1),
        Err(LiveVcpuTimeCallbackError::IdleHotLoop {
            source: IdleHotLoopError::WakeNotAuthorized {
                desired_wake_icount: 12,
                ceiling_icount: 20,
            }
        })
    );
    assert_eq!(LAST_QUEUED_ADVANCE_TICK.get(), -1);
    assert!(!state.idle_advance_is_pending());
}

#[test]
fn live_block_wait_parks_when_an_advance_still_owns_the_qemu_barrier() {
    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 20, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    slot.store_device_completion_deadline_tick(12);
    let state = test_live_state(48, 1, 0, &slot)
        .unwrap_or_else(|error| panic!("live callback state should build: {error}"));
    park_every_vcpu(&state);
    TEST_CLOCK_DEADLINE_PS.set(-1);
    LAST_QUEUED_ADVANCE_TICK.set(-1);
    TEST_QUEUED_ADVANCE_STATUS.set(-libc::EBUSY);

    let result = state.on_block_wait(1);
    TEST_QUEUED_ADVANCE_STATUS.set(0);

    result.unwrap_or_else(|error| panic!("busy QEMU barrier should defer the waiter: {error}"));
    assert_eq!(LAST_QUEUED_ADVANCE_TICK.get(), 12);
    assert!(
        state
            .try_pending_idle_advance()
            .unwrap_or_else(|error| panic!("pending state should remain readable: {error}"))
            .is_none()
    );
}

#[test]
fn live_block_wait_queues_and_commits_the_device_deadline() {
    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 20, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    slot.store_device_completion_deadline_tick(12);
    let state = test_live_state(48, 1, 0, &slot)
        .unwrap_or_else(|error| panic!("live callback state should build: {error}"));
    park_every_vcpu(&state);
    TEST_CLOCK_DEADLINE_PS.set(-1);
    LAST_QUEUED_ADVANCE_TICK.set(-1);

    state
        .on_block_wait(1)
        .unwrap_or_else(|error| panic!("device wait should queue its deadline: {error}"));
    assert_eq!(LAST_QUEUED_ADVANCE_TICK.get(), 12);
    assert_eq!(slot.snapshot().current_icount, 0);
    state
        .complete_idle_advance(TimeAdvanceCompletion::from_qemu(0, 12))
        .unwrap_or_else(|error| panic!("device deadline completion should commit: {error}"));
    assert_eq!(slot.snapshot().current_icount, 12);
}

#[test]
fn live_block_wait_leaves_clock_unchanged_when_device_deadline_is_beyond_ceiling() {
    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 20, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    slot.store_device_completion_deadline_tick(50);
    let state = test_live_state(48, 1, 0, &slot)
        .unwrap_or_else(|error| panic!("live callback state should build: {error}"));
    park_every_vcpu(&state);
    TEST_CLOCK_DEADLINE_PS.set(-1);
    LAST_QUEUED_ADVANCE_TICK.set(-1);

    state.on_block_wait(1).unwrap_or_else(|error| {
        panic!("device wait beyond ceiling should park without advancing: {error}")
    });
    assert_eq!(LAST_QUEUED_ADVANCE_TICK.get(), -1);
    assert_eq!(slot.snapshot().current_icount, 0);
    assert_eq!(slot.device_completion_deadline_tick(), 50);
}

#[test]
fn live_block_wait_preserves_an_earlier_timer_deadline() {
    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 20, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    slot.store_device_completion_deadline_tick(12);
    let state = test_live_state(48, 1, 0, &slot)
        .unwrap_or_else(|error| panic!("live callback state should build: {error}"));
    park_every_vcpu(&state);
    TEST_CLOCK_DEADLINE_PS.set(8);
    LAST_QUEUED_ADVANCE_TICK.set(-1);

    state
        .on_block_wait(1)
        .unwrap_or_else(|error| panic!("device wait should retain exact timer ordering: {error}"));
    assert_eq!(LAST_QUEUED_ADVANCE_TICK.get(), 8);
    TEST_CLOCK_DEADLINE_PS.set(-1);
}

#[test]
fn live_block_wait_arms_from_its_fresh_raw_coordinate() {
    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 1000, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    slot.store_device_completion_deadline_tick(300);
    let state = test_live_state(48, 1, 0, &slot)
        .unwrap_or_else(|error| panic!("live callback state should build: {error}"));
    park_every_vcpu(&state);
    TEST_CLOCK_DEADLINE_PS.set(-1);
    LAST_QUEUED_ADVANCE_TICK.set(-1);
    TEST_ICOUNT_RAW.set(4);

    let result = state.on_block_wait(1);
    TEST_ICOUNT_RAW.set(0);

    result.unwrap_or_else(|error| panic!("device wait should arm from its sampled time: {error}"));
    assert_eq!(state.last_raw_icount.load(Ordering::Acquire), 4);
    assert_eq!(state.last_icount.load(Ordering::Acquire), 200);
    assert_eq!(slot.snapshot().current_icount, 200);
    assert_eq!(LAST_QUEUED_ADVANCE_TICK.get(), 300);
}

#[test]
fn live_block_wait_retries_while_any_vcpu_is_running_or_dispatchable() {
    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 1000, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    slot.store_device_completion_deadline_tick(300);
    let state = test_live_state(48, 1, 0, &slot)
        .unwrap_or_else(|error| panic!("live callback state should build: {error}"));
    TEST_CLOCK_DEADLINE_PS.set(-1);
    LAST_QUEUED_ADVANCE_TICK.set(-1);

    // While a vCPU is still running, block wait must not arm an idle jump.
    state
        .on_block_wait(1)
        .unwrap_or_else(|error| panic!("running vCPU should make block wait retry: {error}"));
    assert_eq!(LAST_QUEUED_ADVANCE_TICK.get(), -1);
    assert!(!state.idle_advance_is_pending());

    // A halted vCPU marked dispatchable by a deferred resume also cannot admit
    // an idle jump.
    park_every_vcpu(&state);
    state
        .try_halted_vcpus()
        .unwrap_or_else(|error| panic!("halt tracker should be free: {error}"))
        .mark_dispatchable(0)
        .unwrap_or_else(|error| panic!("test vCPU should become dispatchable: {error}"));
    state
        .on_block_wait(1)
        .unwrap_or_else(|error| panic!("dispatchable vCPU should make block wait retry: {error}"));
    assert_eq!(LAST_QUEUED_ADVANCE_TICK.get(), -1);
    assert!(!state.idle_advance_is_pending());

    // Once parked again, block wait arms the device deadline cleanly.
    park_every_vcpu(&state);
    state
        .on_block_wait(1)
        .unwrap_or_else(|error| panic!("parked block wait should arm: {error}"));
    assert_eq!(LAST_QUEUED_ADVANCE_TICK.get(), 300);
    assert!(state.idle_advance_is_pending());
}

#[test]
fn live_block_wait_defers_while_inbound_response_or_demux_buffer_is_pending() {
    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 1000, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    slot.store_device_completion_deadline_tick(300);

    let block_inbound_ring = RingHeader::new();
    let mut inbound_entries = vec![FrameEntry::default(); 2];
    let frame = FrameEntry::new(0, 1, 1, b"resp")
        .unwrap_or_else(|error| panic!("inbound frame should build: {error}"));
    block_inbound_ring
        .enqueue(&mut inbound_entries, &frame)
        .unwrap_or_else(|error| panic!("inbound frame should enqueue: {error}"));

    let mut state = test_live_state(48, 1, 0, &slot)
        .unwrap_or_else(|error| panic!("live callback state should build: {error}"));
    state.block_inbound_ring = Some(StableRingHeaderHandle::new(NonNull::from(
        &block_inbound_ring,
    )));
    park_every_vcpu(&state);
    TEST_CLOCK_DEADLINE_PS.set(-1);
    LAST_QUEUED_ADVANCE_TICK.set(-1);

    // Unconsumed inbound ring frame suppresses advancing to the later slot deadline.
    state.on_block_wait(0).unwrap_or_else(|error| {
        panic!("block wait should defer on non-empty inbound ring: {error}")
    });
    assert_eq!(LAST_QUEUED_ADVANCE_TICK.get(), -1);
    assert!(!state.idle_advance_is_pending());

    // Simulate out-of-order demux: publish `block_completed_pending` before dequeuing.
    state
        .block_completed_pending
        .fetch_add(1, Ordering::Release);
    let _dequeued = block_inbound_ring
        .dequeue(&inbound_entries)
        .unwrap_or_else(|error| panic!("inbound frame should dequeue: {error}"));
    state.on_block_wait(0).unwrap_or_else(|error| {
        panic!("block wait should defer while demux buffer holds entry: {error}")
    });
    assert_eq!(LAST_QUEUED_ADVANCE_TICK.get(), -1);
    assert!(!state.idle_advance_is_pending());

    // Clearing the buffered completion allows the waiter to arm the later deadline.
    state
        .block_completed_pending
        .fetch_sub(1, Ordering::Release);
    state.on_block_wait(0).unwrap_or_else(|error| {
        panic!("block wait should arm once pending responses drain: {error}")
    });
    assert_eq!(LAST_QUEUED_ADVANCE_TICK.get(), 300);
    assert!(state.idle_advance_is_pending());
}

#[test]
fn zero_length_advance_retains_idle_boundary_and_device_deadline_rounds_up() {
    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 500, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    let state = test_live_state(48, 1, 0, &slot)
        .unwrap_or_else(|error| panic!("live callback state should build: {error}"));
    state
        .on_vcpu_init(0)
        .unwrap_or_else(|error| panic!("vCPU should initialize: {error}"));
    TEST_ICOUNT_RAW.set(1);
    state
        .publish_current_icount(1)
        .unwrap_or_else(|error| panic!("boundary should publish: {error}"));

    // Device completion 24 ps past boundary 50 rounds up to boundary 100 (raw 2).
    slot.mark_device_io_active();
    slot.store_device_completion_deadline_tick(74);
    assert_eq!(state.max_advance_icount(), Ok(2));
    slot.clear_device_io_active();

    // Post-quantum clamp at an idle boundary keeps STATUS_IDLE and wake deadline.
    slot.publish_idle(50, 350)
        .unwrap_or_else(|error| panic!("idle boundary should publish: {error}"));
    let clamp = authorize_advance_ceiling(50, 50, None)
        .unwrap_or_else(|error| panic!("clamp ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(clamp, AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("clamp ceiling should publish: {error}"));
    let before_gen = slot.snapshot().publish_gen;
    assert_eq!(state.max_advance_icount(), Ok(1));
    TEST_ICOUNT_RAW.set(0);

    let after = slot.snapshot();
    assert_ne!(after.publish_gen, before_gen);
    assert_eq!(after.current_icount, 50);
    assert_eq!(after.status, STATUS_IDLE);
    assert_eq!(after.idle_wake_icount, 350);
}

#[test]
fn live_completion_joins_buffered_tx_inbound_ring_rx_and_clock_commit() {
    let _runtime_state = crate::runtime::isolate_runtime_state_for_test();
    TEST_REQUEST_VMSTOP_CALLS.set(0);
    TEST_REQUEST_VMSTOP_STATUS.set(0);
    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 20, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    let outbound_header = RingHeader::new();
    let inbound_header = RingHeader::new();
    let mut outbound_entries = vec![FrameEntry::default(); 4];
    let mut inbound_entries = vec![FrameEntry::default(); 4];
    let inbound_frame = FrameEntry::new(7, SLOT_NET_ROUTER as u32, 0, b"inbound")
        .unwrap_or_else(|error| panic!("test inbound frame should build: {error}"));
    inbound_header
        .enqueue(&mut inbound_entries, &inbound_frame)
        .unwrap_or_else(|error| panic!("test inbound frame should enqueue: {error}"));
    let outbound = MappedDirectedRingMut {
        descriptor: DirectedRing {
            index: 0,
            src_slot: 0,
            dst_slot: SLOT_NET_ROUTER as u32,
        },
        header: &outbound_header,
        entries: &mut outbound_entries,
    };
    let inbound = MappedDirectedRingMut {
        descriptor: DirectedRing {
            index: 1,
            src_slot: SLOT_NET_ROUTER as u32,
            dst_slot: 0,
        },
        header: &inbound_header,
        entries: &mut inbound_entries,
    };
    let rx_queue = QemuCanonicalNetworkRx::require(Some(test_reentrant_net_inject))
        .unwrap_or_else(|error| panic!("test RX queue should build: {error}"));
    let state = Box::new(
        test_live_state(49, 1, 0, &slot)
            .and_then(|state| state.attach_network(0, outbound, inbound, rx_queue, 0))
            .unwrap_or_else(|error| panic!("live network callback state should build: {error}")),
    );
    let original_head = state
        .network_inbound_head_observe()
        .unwrap_or_else(|error| panic!("registered inbound head should be observable: {error}"))
        .unwrap_or_else(|| panic!("inbound frame should remain queued"));
    assert_eq!(original_head.ring_index, 1);
    assert_ne!(original_head.owner_generation, 0);
    assert_eq!(original_head.src_slot, SLOT_NET_ROUTER as u32);
    assert_eq!(original_head.dst_slot, 0);
    assert_eq!(original_head.read_index, 0);
    assert_eq!(original_head.frame, inbound_frame);
    assert_eq!(state.network_inbound_head_current(&original_head), Ok(true));
    let mut foreign_owner = original_head.clone();
    foreign_owner.owner_generation += 1;
    assert_eq!(
        state.network_inbound_head_current(&foreign_owner),
        Ok(false)
    );
    TEST_REENTRANT_RX_STATE.store(
        std::ptr::from_ref(state.as_ref()).cast_mut(),
        Ordering::Release,
    );
    state
        .on_vcpu_init(0)
        .unwrap_or_else(|error| panic!("vCPU should initialize: {error}"));
    TEST_CLOCK_DEADLINE_PS.set(-1);
    LAST_QUEUED_ADVANCE_TICK.set(-1);
    TEST_RX_INJECT_COUNT.store(0, Ordering::SeqCst);
    TEST_RX_LAST_LEN.store(0, Ordering::SeqCst);
    TEST_RX_INJECT_STATUS.store(0, Ordering::SeqCst);

    state
        .on_vcpu_idle(0, 0)
        .unwrap_or_else(|error| panic!("inbound-aware idle callback should queue: {error}"));
    assert_eq!(LAST_QUEUED_ADVANCE_TICK.get(), 7);
    state
        .on_network_tx(0, b"timer-tx")
        .unwrap_or_else(|error| panic!("pending timer TX should buffer: {error}"));
    assert_eq!(outbound_header.write_index(), 0);
    assert_eq!(inbound_header.read_index(), 0);
    assert_eq!(slot.snapshot().current_icount, 0);
    assert_eq!(TEST_RX_INJECT_COUNT.load(Ordering::SeqCst), 0);
    assert_eq!(TEST_REQUEST_VMSTOP_CALLS.get(), 0);

    assert!(matches!(
        state.complete_idle_advance(TimeAdvanceCompletion::from_qemu(0, 8)),
        Err(LiveVcpuTimeCallbackError::IdleAdvanceCompletion { .. })
    ));
    assert_eq!(outbound_header.write_index(), 0);
    assert_eq!(inbound_header.read_index(), 0);
    assert_eq!(slot.snapshot().current_icount, 0);
    assert_eq!(TEST_RX_INJECT_COUNT.load(Ordering::SeqCst), 0);

    TEST_RX_INJECT_STATUS.store(5, Ordering::SeqCst);
    assert!(matches!(
        state.complete_idle_advance(TimeAdvanceCompletion::from_qemu(0, 7)),
        Err(LiveVcpuTimeCallbackError::NetworkRx { .. })
    ));
    assert_eq!(outbound_header.write_index(), 0);
    assert_eq!(inbound_header.read_index(), 0);
    assert_eq!(slot.snapshot().current_icount, 0);
    TEST_RX_INJECT_STATUS.store(0, Ordering::SeqCst);

    state
        .complete_idle_advance(TimeAdvanceCompletion::from_qemu(0, 7))
        .unwrap_or_else(|error| panic!("exact completion should commit network state: {error}"));
    TEST_REENTRANT_RX_STATE.store(std::ptr::null_mut(), Ordering::Release);
    assert_eq!(slot.snapshot().current_icount, 7);
    assert_eq!(slot.snapshot().status, STATUS_IDLE);
    assert_eq!(slot.snapshot().idle_wake_icount, 7);
    assert_eq!(slot.snapshot().logical_time_raw_icount, 0);
    assert_eq!(TEST_REQUEST_VMSTOP_CALLS.get(), 1);
    assert!(!state.idle_advance_is_pending());
    assert_eq!(outbound_header.write_index(), 2);
    assert_eq!(outbound_entries[0].delivery_icount, 7);
    assert_eq!(outbound_entries[0].payload(), Ok(b"timer-tx".as_slice()));
    assert_eq!(outbound_entries[1].delivery_icount, 7);
    assert_eq!(outbound_entries[1].payload(), Ok(b"flush-tx".as_slice()));
    assert_eq!(inbound_header.read_index(), 1);
    assert_eq!(
        state.network_inbound_head_current(&original_head),
        Ok(false)
    );
    assert_eq!(TEST_RX_INJECT_COUNT.load(Ordering::SeqCst), 2);
    assert_eq!(TEST_RX_LAST_LEN.load(Ordering::SeqCst), 7);
}

#[test]
fn busy_boundary_retains_backpressured_inbound_until_guest_acceptance() {
    let _runtime_state = crate::runtime::isolate_runtime_state_for_test();
    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 350, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    let outbound_header = RingHeader::new();
    let inbound_header = RingHeader::new();
    let mut outbound_entries = vec![FrameEntry::default(); 4];
    let mut inbound_entries = vec![FrameEntry::default(); 4];
    let inbound_frame = FrameEntry::new(350, SLOT_NET_ROUTER as u32, 0, b"busy-inbound")
        .unwrap_or_else(|error| panic!("test inbound frame should build: {error}"));
    inbound_header
        .enqueue(&mut inbound_entries, &inbound_frame)
        .unwrap_or_else(|error| panic!("test inbound frame should enqueue: {error}"));
    let outbound = MappedDirectedRingMut {
        descriptor: DirectedRing {
            index: 0,
            src_slot: 0,
            dst_slot: SLOT_NET_ROUTER as u32,
        },
        header: &outbound_header,
        entries: &mut outbound_entries,
    };
    let inbound = MappedDirectedRingMut {
        descriptor: DirectedRing {
            index: 1,
            src_slot: SLOT_NET_ROUTER as u32,
            dst_slot: 0,
        },
        header: &inbound_header,
        entries: &mut inbound_entries,
    };
    let rx_queue = QemuCanonicalNetworkRx::require(Some(test_reentrant_net_inject))
        .unwrap_or_else(|error| panic!("test RX queue should build: {error}"));
    let state = Box::new(
        test_live_state(50, 1, 0, &slot)
            .and_then(|state| state.attach_network(0, outbound, inbound, rx_queue, 0))
            .unwrap_or_else(|error| panic!("live network callback state should build: {error}")),
    );
    TEST_REENTRANT_RX_STATE.store(
        std::ptr::from_ref(state.as_ref()).cast_mut(),
        Ordering::Release,
    );
    state
        .on_vcpu_init(0)
        .unwrap_or_else(|error| panic!("vCPU should initialize: {error}"));
    TEST_RX_INJECT_COUNT.store(0, Ordering::SeqCst);
    TEST_RX_LAST_LEN.store(0, Ordering::SeqCst);
    TEST_RX_INJECT_STATUS.store(1, Ordering::SeqCst);
    TEST_ICOUNT_RAW.set(7);

    state
        .publish_current_icount(7)
        .unwrap_or_else(|error| panic!("backpressured boundary should remain canonical: {error}"));
    assert_eq!(slot.snapshot().current_icount, 350);
    assert_eq!(inbound_header.read_index(), 0);
    assert_eq!(TEST_RX_INJECT_COUNT.load(Ordering::SeqCst), 1);

    TEST_RX_INJECT_STATUS.store(0, Ordering::SeqCst);
    state
        .publish_current_icount(7)
        .unwrap_or_else(|error| panic!("early callback should leave retained inbound: {error}"));
    assert_eq!(inbound_header.read_index(), 0);
    assert_eq!(TEST_RX_INJECT_COUNT.load(Ordering::SeqCst), 1);

    let retry_icount = 350 + crate::NETWORK_RX_RETRY_INTERVAL_ICOUNT;
    let retry_ceiling = authorize_advance_ceiling(350, retry_icount, None)
        .unwrap_or_else(|error| panic!("retry ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(
        retry_ceiling,
        crucible_qemu_shmem::AdvanceStopCondition::Ceiling,
    )
    .unwrap_or_else(|error| panic!("retry ceiling should publish: {error}"));
    TEST_ICOUNT_RAW.set(retry_icount / 50);
    state
        .publish_current_icount(retry_icount / 50)
        .unwrap_or_else(|error| {
            panic!("scheduled retry should transfer accepted inbound: {error}")
        });
    TEST_ICOUNT_RAW.set(0);
    TEST_REENTRANT_RX_STATE.store(std::ptr::null_mut(), Ordering::Release);

    assert_eq!(slot.snapshot().current_icount, retry_icount);
    assert_eq!(inbound_header.read_index(), 1);
    assert_eq!(TEST_RX_INJECT_COUNT.load(Ordering::SeqCst), 2);
    assert_eq!(TEST_RX_LAST_LEN.load(Ordering::SeqCst), 12);
    assert_eq!(outbound_header.write_index(), 1);
    assert_eq!(outbound_entries[0].payload(), Ok(b"flush-tx".as_slice()));
}
