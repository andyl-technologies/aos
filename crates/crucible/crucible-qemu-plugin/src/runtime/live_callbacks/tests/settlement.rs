//! Bounded-ceiling settlement callback tests.

use super::*;

#[test]
fn exact_event_tick_reports_device_deadline_only_when_device_io_is_active() {
    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 500, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    let state = test_live_state(90, 1, 0, &slot)
        .unwrap_or_else(|error| panic!("live callback state should build: {error}"));

    assert_eq!(state.exact_event_tick(), Ok(u64::MAX));

    slot.store_device_completion_deadline_tick(250);
    assert_eq!(state.exact_event_tick(), Ok(u64::MAX));

    slot.mark_device_io_active();
    assert_eq!(state.exact_event_tick(), Ok(250));

    slot.store_device_completion_deadline_tick(0);
    assert_eq!(state.exact_event_tick(), Ok(u64::MAX));
}

#[test]
fn settled_boundary_publication_records_settlement_only_for_live_ceiling() {
    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 99, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    let state = test_live_state(91, 1, 0, &slot)
        .unwrap_or_else(|error| panic!("live callback state should build: {error}"));
    state
        .on_vcpu_init(0)
        .unwrap_or_else(|error| panic!("vCPU should initialize: {error}"));

    // Stale ceiling publishes the reached clock without recording settlement.
    state
        .publish_boundary_icount(1, true, "test-settled", Some(98))
        .unwrap_or_else(|error| panic!("stale settlement should still publish clock: {error}"));
    assert_eq!(
        slot.snapshot().current_icount,
        crucible_qemu_shmem::TICKS_PER_INSTRUCTION
    );
    assert!(!slot.snapshot().settles_current_advance());

    // Live ceiling records settlement bound to this advance sequence.
    state
        .publish_boundary_icount(1, true, "test-settled", Some(99))
        .unwrap_or_else(|error| panic!("matching settlement should publish: {error}"));
    let snapshot = slot.snapshot();
    assert_eq!(
        snapshot.current_icount,
        crucible_qemu_shmem::TICKS_PER_INSTRUCTION
    );
    assert!(snapshot.settles_current_advance());
    assert_eq!(snapshot.settled_ceiling_tick, 99);
}

#[test]
fn settled_boundary_publication_is_suppressed_while_device_io_is_unpinned_or_within_ceiling() {
    let slot = NodeSlot::new(KIND_VM);
    let block_outbound_ring = RingHeader::new();
    let ceiling = authorize_advance_ceiling(0, 99, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    let mut state = test_live_state(92, 1, 0, &slot)
        .unwrap_or_else(|error| panic!("live callback state should build: {error}"));
    state.block_outbound_ring = Some(StableRingHeaderHandle::new(NonNull::from(
        &block_outbound_ring,
    )));
    state
        .on_vcpu_init(0)
        .unwrap_or_else(|error| panic!("vCPU should initialize: {error}"));

    // Active device I/O with no pinned deadline must not attest settlement.
    slot.mark_device_io_active();
    slot.store_device_completion_deadline_tick(0);
    state
        .publish_boundary_icount(1, true, "test-settled-unpinned", Some(99))
        .unwrap_or_else(|error| panic!("unpinned device IO should publish reached clock: {error}"));
    assert!(!slot.snapshot().settles_current_advance());

    // Active device I/O completing at or before the ceiling must not attest settlement.
    slot.store_device_completion_deadline_tick(80);
    state
        .publish_boundary_icount(1, true, "test-settled-sub-ceiling", Some(99))
        .unwrap_or_else(|error| {
            panic!("sub-ceiling device IO should publish reached clock: {error}")
        });
    assert!(!slot.snapshot().settles_current_advance());

    // An unconsumed outbound block request suppresses settlement even if the
    // slot deadline reflects an earlier request strictly beyond the ceiling.
    slot.store_device_completion_deadline_tick(200);
    let mut outbound_entries = vec![FrameEntry::default(); 2];
    let frame = FrameEntry::new(50, 0, 1, b"blk")
        .unwrap_or_else(|error| panic!("block test frame should build: {error}"));
    block_outbound_ring
        .enqueue(&mut outbound_entries, &frame)
        .unwrap_or_else(|error| panic!("block test frame should enqueue: {error}"));
    state
        .publish_boundary_icount(1, true, "test-settled-outbound-pending", Some(99))
        .unwrap_or_else(|error| {
            panic!("queued outbound block request should publish reached clock: {error}")
        });
    assert!(!slot.snapshot().settles_current_advance());

    // Once the outbound ring is drained and the pinned deadline lies strictly
    // beyond the ceiling, settlement through 99 is sound and recorded.
    let _dequeued = block_outbound_ring
        .dequeue(&outbound_entries)
        .unwrap_or_else(|error| panic!("block test frame should dequeue: {error}"));
    state
        .publish_boundary_icount(1, true, "test-settled-future-device", Some(99))
        .unwrap_or_else(|error| panic!("future pinned device IO may settle: {error}"));
    let snapshot = slot.snapshot();
    assert!(snapshot.settles_current_advance());
    assert_eq!(snapshot.settled_ceiling_tick, 99);
}
