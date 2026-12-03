//! Checks the shared-memory region header, geometry, and slot allocator.

#![forbid(unsafe_code)]

use crucible_qemu_shmem::{
    ABI_VERSION, ACCELERATOR_ENTRY_ALIGN, ACCELERATOR_ENTRY_DATA_OFFSET,
    ACCELERATOR_ENTRY_OUTPUT_CAPACITY_OFFSET, ACCELERATOR_ENTRY_RESERVED_OFFSET,
    ACCELERATOR_ENTRY_SERVICE_UNITS_OFFSET, ACCELERATOR_ENTRY_SIZE,
    ACCELERATOR_ENTRY_SUBMIT_ICOUNT_OFFSET, COVERAGE_ENTRY_ALIGN, COVERAGE_ENTRY_BLOCK_LEN_OFFSET,
    COVERAGE_ENTRY_CURRENT_ICOUNT_OFFSET, COVERAGE_ENTRY_GUEST_PC_OFFSET,
    COVERAGE_ENTRY_MAP_INDEX_OFFSET, COVERAGE_ENTRY_RESERVED_OFFSET, COVERAGE_ENTRY_SIZE,
    COVERAGE_ENTRY_VCPU_INDEX_OFFSET, COVERAGE_QUEUE_CAPACITY, DEFAULT_FAULT_COMMAND_CAPACITY,
    DEFAULT_FAULT_PAYLOAD_ARENA_BYTES, DEFAULT_FAULT_PAYLOAD_BYTES, DEFAULT_QUEUE_CAPACITY,
    FAULT_COMMAND_SLOT_V1_BYTES, FAULT_EVENT_SLOT_V1_BYTES, FAULT_PAYLOAD_ARENA_HEADER_BYTES,
    FAULT_RESULT_SLOT_V2_BYTES, FINGERPRINT_SAMPLE_SLOT_ALIGN, FINGERPRINT_SAMPLE_SLOT_SIZE,
    FRAME_ENTRY_ALIGN, FRAME_ENTRY_DATA_OFFSET, FRAME_ENTRY_DELIVERY_ATTEMPTS_OFFSET,
    FRAME_ENTRY_DELIVERY_ICOUNT_OFFSET, FRAME_ENTRY_DELIVERY_STATE_OFFSET,
    FRAME_ENTRY_LAST_DELIVERY_ATTEMPT_ICOUNT_OFFSET, FRAME_ENTRY_LEN_OFFSET,
    FRAME_ENTRY_PAD_OFFSET, FRAME_ENTRY_SEQ_OFFSET, FRAME_ENTRY_SIZE, FRAME_ENTRY_SRC_NODE_OFFSET,
    GUEST_INTROSPECTION_ENTRY_ALIGN, GUEST_INTROSPECTION_ENTRY_DATA_OFFSET,
    GUEST_INTROSPECTION_ENTRY_LEN_OFFSET, GUEST_INTROSPECTION_ENTRY_PAD_OFFSET,
    GUEST_INTROSPECTION_ENTRY_RESERVED_OFFSET, GUEST_INTROSPECTION_ENTRY_SEQUENCE_OFFSET,
    GUEST_INTROSPECTION_ENTRY_SIZE, GUEST_INTROSPECTION_QUEUE_CAPACITY, GuestIntrospectionEntry,
    GuestIntrospectionRingDirection, HARD_FAULT_PAYLOAD_ARENA_BYTES, KIND_9P, KIND_BLK, KIND_NET,
    LAYOUT_TARGET_SUPPORTED, LAYOUT_TARGET_TRIPLE, MAX_NODES, MAX_VM_NODES,
    NODE_SLOT_ADVANCE_STOP_CONDITION_OFFSET, NODE_SLOT_ALIGN,
    NODE_SLOT_ANSWERED_ADVANCE_SEQUENCE_OFFSET, NODE_SLOT_CURRENT_ICOUNT_OFFSET,
    NODE_SLOT_CURRENT_NS_OFFSET, NODE_SLOT_DEVICE_COMPLETION_DEADLINE_TICK_OFFSET,
    NODE_SLOT_DEVICE_IO_ACTIVE_OFFSET, NODE_SLOT_HOST_PUBLICATION_SIGNAL_OFFSET,
    NODE_SLOT_HOST_PUBLICATION_WAITERS_OFFSET, NODE_SLOT_IDLE_WAKE_ICOUNT_OFFSET,
    NODE_SLOT_KIND_OFFSET, NODE_SLOT_LOGICAL_TIME_RAW_ICOUNT_OFFSET,
    NODE_SLOT_LOGICAL_TIME_RESTORE_ACK_OFFSET, NODE_SLOT_LOGICAL_TIME_RESTORE_REQUEST_OFFSET,
    NODE_SLOT_LOGICAL_TIME_RESTORE_TARGET_OFFSET, NODE_SLOT_MAX_ADVANCE_ICOUNT_OFFSET,
    NODE_SLOT_PAD2_OFFSET, NODE_SLOT_PAD4_OFFSET, NODE_SLOT_PUBLISH_GEN_OFFSET,
    NODE_SLOT_SETTLED_CEILING_TICK_OFFSET, NODE_SLOT_SETTLED_PUBLICATION_SEQUENCE_OFFSET,
    NODE_SLOT_SIZE, NODE_SLOT_STATUS_OFFSET, NODE_SLOT_WAKE_SIGNAL_OFFSET,
    REGION_HEADER_ABI_VERSION_OFFSET, REGION_HEADER_ALIGN, REGION_HEADER_CONTROL_PADDING_OFFSET,
    REGION_HEADER_ENTRY_STRIDE_OFFSET, REGION_HEADER_FAULT_PAYLOAD_ARENA_BYTES_OFFSET,
    REGION_HEADER_MAGIC_OFFSET, REGION_HEADER_NODE_COUNT_OFFSET,
    REGION_HEADER_PAUSE_REQUESTED_OFFSET, REGION_HEADER_QUEUE_CAPACITY_OFFSET,
    REGION_HEADER_REGION_SIZE_OFFSET, REGION_HEADER_RESERVED_OFFSET,
    REGION_HEADER_RING_COUNT_OFFSET, REGION_HEADER_RING_DATA_OFF_OFFSET,
    REGION_HEADER_RING_HDR_OFF_OFFSET, REGION_HEADER_SHUTDOWN_REQUESTED_OFFSET, REGION_HEADER_SIZE,
    REGION_HEADER_TICKS_PER_NS_OFFSET, REGION_MAGIC, RESERVED_SLOTS, RING_HEADER_ALIGN,
    RING_HEADER_CONSUMER_STATE_OFFSET, RING_HEADER_PAD_READ_OFFSET, RING_HEADER_PAD_WRITE_OFFSET,
    RING_HEADER_PRODUCER_STATE_OFFSET, RING_HEADER_READ_IDX_OFFSET, RING_HEADER_SIZE,
    RING_HEADER_WRITE_IDX_OFFSET, RegionAllocation, RegionConfig, RegionHeader,
    RegionHeaderSnapshot, RegionLayout, RegionLayoutError, ReservedExecutorSlot,
    SELECTABLE_REPLY_QUEUE_CAPACITY, SLOT_9P_IO, SLOT_BLK_IO, SLOT_NET_ROUTER, TICKS_PER_NS,
    WHITEBOX_MARKER_ENTRY_ALIGN, WHITEBOX_MARKER_ENTRY_CURRENT_ICOUNT_OFFSET,
    WHITEBOX_MARKER_ENTRY_KIND_OFFSET, WHITEBOX_MARKER_ENTRY_PAYLOAD_LEN_OFFSET,
    WHITEBOX_MARKER_ENTRY_PAYLOAD_OFFSET, WHITEBOX_MARKER_ENTRY_RESERVED_OFFSET,
    WHITEBOX_MARKER_ENTRY_SIZE, WHITEBOX_MARKER_ENTRY_VCPU_INDEX_OFFSET,
    WHITEBOX_MARKER_QUEUE_CAPACITY, validate_layout_target,
};

#[cfg(all(
    target_arch = "x86_64",
    target_abi = "",
    target_endian = "little",
    target_env = "gnu",
    target_os = "linux",
    target_pointer_width = "64"
))]
use crucible_qemu_shmem::{DirectedRing, KIND_VM, STATUS_DONE, STATUS_IDLE};

#[test]
fn region_header_layout_matches_wire_contract() {
    assert_eq!(REGION_HEADER_SIZE, 256);
    assert_eq!(REGION_HEADER_ALIGN, 128);
    assert_eq!(LAYOUT_TARGET_TRIPLE, "x86_64-unknown-linux-gnu");
    assert_eq!(REGION_HEADER_MAGIC_OFFSET, 0);
    assert_eq!(REGION_HEADER_ABI_VERSION_OFFSET, 8);
    assert_eq!(REGION_HEADER_NODE_COUNT_OFFSET, 12);
    assert_eq!(REGION_HEADER_QUEUE_CAPACITY_OFFSET, 16);
    assert_eq!(REGION_HEADER_RING_COUNT_OFFSET, 20);
    assert_eq!(REGION_HEADER_RING_HDR_OFF_OFFSET, 24);
    assert_eq!(REGION_HEADER_RING_DATA_OFF_OFFSET, 32);
    assert_eq!(REGION_HEADER_ENTRY_STRIDE_OFFSET, 40);
    assert_eq!(REGION_HEADER_REGION_SIZE_OFFSET, 48);
    assert_eq!(REGION_HEADER_TICKS_PER_NS_OFFSET, 56);
    assert_eq!(REGION_HEADER_PAUSE_REQUESTED_OFFSET, 60);
    assert_eq!(REGION_HEADER_SHUTDOWN_REQUESTED_OFFSET, 61);
    assert_eq!(REGION_HEADER_CONTROL_PADDING_OFFSET, 62);
    assert_eq!(REGION_HEADER_FAULT_PAYLOAD_ARENA_BYTES_OFFSET, 64);
    assert_eq!(REGION_HEADER_RESERVED_OFFSET, 68);

    assert_eq!(MAX_NODES, 32);
    assert_eq!(RESERVED_SLOTS, 3);
    assert_eq!(MAX_VM_NODES, 29);
    assert_eq!(SLOT_NET_ROUTER, 31);
    assert_eq!(SLOT_BLK_IO, 30);
    assert_eq!(SLOT_9P_IO, 29);
    assert_eq!(NODE_SLOT_SIZE, 256);
    assert_eq!(NODE_SLOT_ALIGN, 128);
    assert_eq!(NODE_SLOT_CURRENT_ICOUNT_OFFSET, 0);
    assert_eq!(NODE_SLOT_CURRENT_NS_OFFSET, 8);
    assert_eq!(NODE_SLOT_IDLE_WAKE_ICOUNT_OFFSET, 24);
    assert_eq!(NODE_SLOT_MAX_ADVANCE_ICOUNT_OFFSET, 16);
    assert_eq!(NODE_SLOT_WAKE_SIGNAL_OFFSET, 32);
    assert_eq!(NODE_SLOT_STATUS_OFFSET, 36);
    assert_eq!(NODE_SLOT_KIND_OFFSET, 37);
    assert_eq!(NODE_SLOT_DEVICE_IO_ACTIVE_OFFSET, 38);
    assert_eq!(NODE_SLOT_ADVANCE_STOP_CONDITION_OFFSET, 39);
    assert_eq!(NODE_SLOT_PUBLISH_GEN_OFFSET, 40);
    assert_eq!(NODE_SLOT_DEVICE_COMPLETION_DEADLINE_TICK_OFFSET, 48);
    assert_eq!(NODE_SLOT_PAD2_OFFSET, 97);
    assert_eq!(NODE_SLOT_LOGICAL_TIME_RAW_ICOUNT_OFFSET, 104);
    assert_eq!(NODE_SLOT_LOGICAL_TIME_RESTORE_TARGET_OFFSET, 112);
    assert_eq!(NODE_SLOT_LOGICAL_TIME_RESTORE_REQUEST_OFFSET, 120);
    assert_eq!(NODE_SLOT_LOGICAL_TIME_RESTORE_ACK_OFFSET, 124);
    assert_eq!(NODE_SLOT_SETTLED_CEILING_TICK_OFFSET, 216);
    assert_eq!(NODE_SLOT_SETTLED_PUBLICATION_SEQUENCE_OFFSET, 224);
    assert_eq!(NODE_SLOT_ANSWERED_ADVANCE_SEQUENCE_OFFSET, 228);
    assert_eq!(NODE_SLOT_HOST_PUBLICATION_SIGNAL_OFFSET, 232);
    assert_eq!(NODE_SLOT_HOST_PUBLICATION_WAITERS_OFFSET, 236);
    assert_eq!(NODE_SLOT_PAD4_OFFSET, 240);
    assert_eq!(ACCELERATOR_ENTRY_SERVICE_UNITS_OFFSET, 64);
    assert_eq!(ACCELERATOR_ENTRY_SUBMIT_ICOUNT_OFFSET, 72);
    assert_eq!(ACCELERATOR_ENTRY_OUTPUT_CAPACITY_OFFSET, 80);
    assert_eq!(ACCELERATOR_ENTRY_DATA_OFFSET, 84);
    assert_eq!(ACCELERATOR_ENTRY_RESERVED_OFFSET, 4_692);
    assert_eq!(ACCELERATOR_ENTRY_SIZE, 4_736);
    assert_eq!(ACCELERATOR_ENTRY_ALIGN, 64);
    assert_eq!(FRAME_ENTRY_DELIVERY_ICOUNT_OFFSET, 0);
    assert_eq!(FRAME_ENTRY_SRC_NODE_OFFSET, 8);
    assert_eq!(FRAME_ENTRY_SEQ_OFFSET, 12);
    assert_eq!(FRAME_ENTRY_LEN_OFFSET, 16);
    assert_eq!(FRAME_ENTRY_DELIVERY_STATE_OFFSET, 18);
    assert_eq!(FRAME_ENTRY_PAD_OFFSET, 19);
    assert_eq!(FRAME_ENTRY_DELIVERY_ATTEMPTS_OFFSET, 20);
    assert_eq!(FRAME_ENTRY_LAST_DELIVERY_ATTEMPT_ICOUNT_OFFSET, 24);
    assert_eq!(FRAME_ENTRY_DATA_OFFSET, 32);
    assert_eq!(FRAME_ENTRY_SIZE, 32 + 4608);
    assert_eq!(FRAME_ENTRY_ALIGN, 8);
    assert_eq!(RING_HEADER_READ_IDX_OFFSET, 0);
    assert_eq!(RING_HEADER_CONSUMER_STATE_OFFSET, 8);
    assert_eq!(RING_HEADER_PAD_READ_OFFSET, 16);
    assert_eq!(RING_HEADER_WRITE_IDX_OFFSET, 64);
    assert_eq!(RING_HEADER_PRODUCER_STATE_OFFSET, 72);
    assert_eq!(RING_HEADER_PAD_WRITE_OFFSET, 80);
    assert_eq!(RING_HEADER_SIZE, 128);
    assert_eq!(RING_HEADER_ALIGN, 128);
    assert_eq!(COVERAGE_QUEUE_CAPACITY, 65_536);
    assert_eq!(COVERAGE_ENTRY_CURRENT_ICOUNT_OFFSET, 0);
    assert_eq!(COVERAGE_ENTRY_GUEST_PC_OFFSET, 8);
    assert_eq!(COVERAGE_ENTRY_MAP_INDEX_OFFSET, 16);
    assert_eq!(COVERAGE_ENTRY_VCPU_INDEX_OFFSET, 24);
    assert_eq!(COVERAGE_ENTRY_BLOCK_LEN_OFFSET, 28);
    assert_eq!(COVERAGE_ENTRY_RESERVED_OFFSET, 32);
    assert_eq!(COVERAGE_ENTRY_SIZE, 64);
    assert_eq!(COVERAGE_ENTRY_ALIGN, 64);
    assert_eq!(WHITEBOX_MARKER_QUEUE_CAPACITY, 1_024);
    assert_eq!(WHITEBOX_MARKER_ENTRY_CURRENT_ICOUNT_OFFSET, 0);
    assert_eq!(WHITEBOX_MARKER_ENTRY_VCPU_INDEX_OFFSET, 8);
    assert_eq!(WHITEBOX_MARKER_ENTRY_KIND_OFFSET, 12);
    assert_eq!(WHITEBOX_MARKER_ENTRY_PAYLOAD_LEN_OFFSET, 14);
    assert_eq!(WHITEBOX_MARKER_ENTRY_PAYLOAD_OFFSET, 16);
    assert_eq!(WHITEBOX_MARKER_ENTRY_RESERVED_OFFSET, 4_624);
    assert_eq!(WHITEBOX_MARKER_ENTRY_SIZE, 4_672);
    assert_eq!(WHITEBOX_MARKER_ENTRY_ALIGN, 64);
    assert_eq!(GUEST_INTROSPECTION_QUEUE_CAPACITY, 64);
    assert_eq!(GUEST_INTROSPECTION_ENTRY_SEQUENCE_OFFSET, 0);
    assert_eq!(GUEST_INTROSPECTION_ENTRY_LEN_OFFSET, 8);
    assert_eq!(GUEST_INTROSPECTION_ENTRY_PAD_OFFSET, 10);
    assert_eq!(GUEST_INTROSPECTION_ENTRY_DATA_OFFSET, 16);
    assert_eq!(GUEST_INTROSPECTION_ENTRY_RESERVED_OFFSET, 4_624);
    assert_eq!(GUEST_INTROSPECTION_ENTRY_SIZE, 4_672);
    assert_eq!(GUEST_INTROSPECTION_ENTRY_ALIGN, 64);
}

#[test]
fn region_layout_computes_offsets_and_directed_rings() {
    let layout = layout(RegionConfig::new(2, DEFAULT_QUEUE_CAPACITY));

    assert_eq!(layout.vm_node_count, 2);
    assert_eq!(layout.node_count, MAX_NODES as u32);
    assert_eq!(layout.queue_capacity, DEFAULT_QUEUE_CAPACITY);
    assert_eq!(layout.ring_count, 2 * RESERVED_SLOTS as u32 * 2);
    assert_eq!(layout.node_slots_off, REGION_HEADER_SIZE as u64);
    assert_eq!(
        layout.ring_hdr_off,
        (REGION_HEADER_SIZE + MAX_NODES * NODE_SLOT_SIZE) as u64
    );
    assert_eq!(
        layout.ring_data_off,
        layout.ring_hdr_off + u64::from(layout.ring_count) * RING_HEADER_SIZE as u64
    );
    assert_eq!(layout.entry_stride, FRAME_ENTRY_SIZE as u64);
    let frame_data_end =
        layout.ring_data_off + layout.frame_entry_count() * FRAME_ENTRY_SIZE as u64;
    let expected_coverage_ring_hdr_off =
        frame_data_end.div_ceil(RING_HEADER_ALIGN as u64) * RING_HEADER_ALIGN as u64;
    assert_eq!(layout.coverage_ring_count, layout.vm_node_count);
    assert_eq!(layout.coverage_queue_capacity, COVERAGE_QUEUE_CAPACITY);
    assert_eq!(layout.coverage_ring_hdr_off, expected_coverage_ring_hdr_off);
    assert_eq!(
        layout.coverage_ring_data_off,
        layout.coverage_ring_hdr_off
            + u64::from(layout.coverage_ring_count) * RING_HEADER_SIZE as u64
    );
    assert_eq!(layout.coverage_entry_stride, COVERAGE_ENTRY_SIZE as u64);
    let coverage_data_end =
        layout.coverage_ring_data_off + layout.coverage_entry_count() * COVERAGE_ENTRY_SIZE as u64;
    assert_eq!(layout.fingerprint_sample_count, layout.vm_node_count);
    assert_eq!(
        layout.fingerprint_sample_stride,
        FINGERPRINT_SAMPLE_SLOT_SIZE as u64
    );
    assert_eq!(
        layout.fingerprint_sample_off,
        coverage_data_end.div_ceil(FINGERPRINT_SAMPLE_SLOT_ALIGN as u64)
            * FINGERPRINT_SAMPLE_SLOT_ALIGN as u64
    );
    let fingerprint_data_end = layout.fingerprint_sample_off
        + u64::from(layout.fingerprint_sample_count) * layout.fingerprint_sample_stride;
    assert_eq!(layout.whitebox_marker_ring_count, layout.vm_node_count);
    assert_eq!(
        layout.whitebox_marker_queue_capacity,
        WHITEBOX_MARKER_QUEUE_CAPACITY
    );
    assert_eq!(
        layout.whitebox_marker_ring_hdr_off,
        fingerprint_data_end.div_ceil(RING_HEADER_ALIGN as u64) * RING_HEADER_ALIGN as u64
    );
    assert_eq!(
        layout.whitebox_marker_ring_data_off,
        layout.whitebox_marker_ring_hdr_off
            + u64::from(layout.whitebox_marker_ring_count) * RING_HEADER_SIZE as u64
    );
    assert_eq!(
        layout.whitebox_marker_entry_stride,
        WHITEBOX_MARKER_ENTRY_SIZE as u64
    );
    let whitebox_data_end = layout.whitebox_marker_ring_data_off
        + layout.whitebox_marker_entry_count() * layout.whitebox_marker_entry_stride;
    assert_eq!(layout.fault_command_ring_count, layout.vm_node_count);
    assert_eq!(
        layout.fault_command_queue_capacity,
        DEFAULT_FAULT_COMMAND_CAPACITY
    );
    assert_eq!(layout.fault_command_ring_hdr_off, whitebox_data_end);
    assert_eq!(
        layout.fault_command_slot_off,
        layout.fault_command_ring_hdr_off
            + u64::from(layout.fault_command_ring_count) * RING_HEADER_SIZE as u64
    );
    assert_eq!(
        layout.fault_command_slot_stride,
        FAULT_COMMAND_SLOT_V1_BYTES as u64
    );
    assert_eq!(
        layout.fault_command_arena_hdr_off,
        layout.fault_command_slot_off
            + layout.fault_command_slot_count() * layout.fault_command_slot_stride
    );
    assert_eq!(
        layout.fault_command_arena_off,
        layout.fault_command_arena_hdr_off
            + u64::from(layout.fault_command_ring_count) * FAULT_PAYLOAD_ARENA_HEADER_BYTES as u64
    );
    assert_eq!(
        layout.fault_command_arena_stride,
        u64::from(DEFAULT_FAULT_PAYLOAD_BYTES)
    );
    let command_data_end = layout.fault_command_arena_off
        + u64::from(layout.fault_command_ring_count) * layout.fault_command_arena_stride;
    assert_eq!(
        layout.fault_result_ring_hdr_off,
        command_data_end.div_ceil(RING_HEADER_ALIGN as u64) * RING_HEADER_ALIGN as u64
    );
    assert_eq!(
        layout.fault_result_slot_off,
        layout.fault_result_ring_hdr_off
            + u64::from(layout.fault_result_ring_count) * RING_HEADER_SIZE as u64
    );
    assert_eq!(
        layout.fault_result_slot_stride,
        FAULT_RESULT_SLOT_V2_BYTES as u64
    );
    assert_eq!(
        layout.fault_result_arena_hdr_off,
        layout.fault_result_slot_off
            + layout.fault_result_slot_count() * layout.fault_result_slot_stride
    );
    assert_eq!(
        layout.fault_result_arena_off,
        layout.fault_result_arena_hdr_off
            + u64::from(layout.fault_result_ring_count) * FAULT_PAYLOAD_ARENA_HEADER_BYTES as u64
    );
    let result_data_end = layout.fault_result_arena_off
        + u64::from(layout.fault_result_ring_count) * layout.fault_result_arena_stride;
    assert_eq!(
        layout.fault_event_ring_hdr_off,
        result_data_end.div_ceil(RING_HEADER_ALIGN as u64) * RING_HEADER_ALIGN as u64
    );
    assert_eq!(
        layout.fault_event_slot_off,
        layout.fault_event_ring_hdr_off
            + u64::from(layout.fault_event_ring_count) * RING_HEADER_SIZE as u64
    );
    assert_eq!(
        layout.fault_event_slot_stride,
        FAULT_EVENT_SLOT_V1_BYTES as u64
    );
    assert_eq!(
        layout.fault_event_arena_hdr_off,
        layout.fault_event_slot_off
            + layout.fault_event_slot_count() * layout.fault_event_slot_stride
    );
    assert_eq!(
        layout.fault_event_arena_off,
        layout.fault_event_arena_hdr_off
            + u64::from(layout.fault_event_ring_count) * FAULT_PAYLOAD_ARENA_HEADER_BYTES as u64
    );
    let fault_event_data_end = layout.fault_event_arena_off
        + u64::from(layout.fault_event_ring_count) * layout.fault_event_arena_stride;
    assert_eq!(
        layout.guest_introspection_ring_count,
        2 * layout.vm_node_count
    );
    assert_eq!(
        layout.guest_introspection_queue_capacity,
        GUEST_INTROSPECTION_QUEUE_CAPACITY
    );
    assert_eq!(
        layout.guest_introspection_ring_hdr_off,
        fault_event_data_end.div_ceil(RING_HEADER_ALIGN as u64) * RING_HEADER_ALIGN as u64
    );
    assert_eq!(
        layout.guest_introspection_ring_data_off,
        layout.guest_introspection_ring_hdr_off
            + u64::from(layout.guest_introspection_ring_count) * RING_HEADER_SIZE as u64
    );
    assert_eq!(
        layout.guest_introspection_entry_stride,
        GUEST_INTROSPECTION_ENTRY_SIZE as u64
    );
    assert_eq!(
        layout.accelerator_ring_hdr_off,
        (layout.guest_introspection_ring_data_off
            + layout.guest_introspection_entry_count() * layout.guest_introspection_entry_stride)
            .div_ceil(RING_HEADER_ALIGN as u64)
            * RING_HEADER_ALIGN as u64
    );
    assert_eq!(layout.accelerator_ring_count, 2 * layout.vm_node_count);
    assert_eq!(
        layout.accelerator_ring_data_off,
        layout.accelerator_ring_hdr_off
            + u64::from(layout.accelerator_ring_count) * RING_HEADER_SIZE as u64
    );
    assert_eq!(
        layout.selectable_reply_ring_hdr_off,
        layout.accelerator_ring_data_off
            + layout.accelerator_entry_count() * layout.accelerator_entry_stride
    );
    assert_eq!(layout.selectable_reply_ring_count, layout.vm_node_count);
    assert_eq!(
        layout.selectable_reply_queue_capacity,
        SELECTABLE_REPLY_QUEUE_CAPACITY
    );
    assert_eq!(
        layout.selectable_reply_ring_data_off,
        layout.selectable_reply_ring_hdr_off
            + u64::from(layout.selectable_reply_ring_count) * RING_HEADER_SIZE as u64
    );
    assert_eq!(
        layout.region_size,
        layout.selectable_reply_ring_data_off
            + layout.selectable_reply_entry_count() * layout.selectable_reply_entry_stride
    );
    assert_eq!(
        layout.frame_entry_count(),
        u64::from(layout.ring_count) * u64::from(DEFAULT_QUEUE_CAPACITY)
    );
}

#[test]
fn guest_introspection_rings_are_directional_bounded_and_vm_isolated() {
    const CLOSE_RECORD: &[u8] =
        b"CRGI\x01\x00\x07\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
    let mut allocation = match RegionAllocation::new_model(RegionConfig::new(2, 8)) {
        Ok(allocation) => allocation,
        Err(error) => panic!("guest-introspection test region should allocate: {error}"),
    };
    let request = match GuestIntrospectionEntry::new(1, CLOSE_RECORD) {
        Ok(entry) => entry,
        Err(error) => panic!("request entry should fit: {error}"),
    };
    let response = match GuestIntrospectionEntry::new(2, CLOSE_RECORD) {
        Ok(entry) => entry,
        Err(error) => panic!("response entry should fit: {error}"),
    };

    assert_eq!(
        GuestIntrospectionRingDirection::Request.ring_index(0),
        Some(0)
    );
    assert_eq!(
        GuestIntrospectionRingDirection::Response.ring_index(0),
        Some(1)
    );
    assert_eq!(
        GuestIntrospectionRingDirection::Request.ring_index(1),
        Some(2)
    );
    assert_eq!(
        GuestIntrospectionRingDirection::Response.ring_index(1),
        Some(3)
    );

    assert_eq!(
        allocation.enqueue_guest_introspection_request(0, request),
        Ok(())
    );
    assert_eq!(
        allocation.enqueue_guest_introspection_response(1, response),
        Ok(())
    );
    assert_eq!(allocation.dequeue_guest_introspection_response(0), Ok(None));
    assert_eq!(allocation.dequeue_guest_introspection_request(1), Ok(None));
    assert_eq!(
        allocation.dequeue_guest_introspection_request(0),
        Ok(Some(request))
    );
    assert_eq!(
        allocation.dequeue_guest_introspection_response(1),
        Ok(Some(response))
    );
}

#[test]
fn region_header_records_computed_geometry() {
    let layout = layout(RegionConfig::new(3, 16));
    let header = RegionHeader::new(layout);

    assert_eq!(
        header.snapshot(),
        RegionHeaderSnapshot {
            magic: REGION_MAGIC,
            abi_version: ABI_VERSION,
            node_count: MAX_NODES as u32,
            queue_capacity: 16,
            ring_count: 3 * RESERVED_SLOTS as u32 * 2,
            ring_hdr_off: layout.ring_hdr_off,
            ring_data_off: layout.ring_data_off,
            entry_stride: FRAME_ENTRY_SIZE as u64,
            region_size: layout.region_size,
            ticks_per_ns: TICKS_PER_NS as u32,
            pause_requested: 0,
            shutdown_requested: 0,
            fault_payload_arena_bytes: DEFAULT_FAULT_PAYLOAD_ARENA_BYTES,
        }
    );
    assert!(header.reserved_bytes_are_zero());
}

#[test]
fn region_layout_rejects_invalid_shapes() {
    assert_eq!(
        RegionLayout::for_config(RegionConfig::new(MAX_VM_NODES as u32 + 1, 16)),
        Err(RegionLayoutError::TooManyVmNodes {
            requested: MAX_VM_NODES as u32 + 1,
            max: MAX_VM_NODES as u32,
        })
    );
    assert_eq!(
        RegionLayout::for_config(RegionConfig::new(1, 0)),
        Err(RegionLayoutError::InvalidQueueCapacity { capacity: 0 })
    );
    assert_eq!(
        RegionLayout::for_config(RegionConfig::new(1, 3)),
        Err(RegionLayoutError::InvalidQueueCapacity { capacity: 3 })
    );
    assert_eq!(
        RegionLayout::for_config(
            RegionConfig::new(1, 8).with_fault_payload_arena_bytes(DEFAULT_FAULT_PAYLOAD_BYTES - 1),
        ),
        Err(RegionLayoutError::InvalidFaultPayloadArenaBytes {
            bytes: DEFAULT_FAULT_PAYLOAD_BYTES - 1,
            minimum: DEFAULT_FAULT_PAYLOAD_BYTES,
            maximum: HARD_FAULT_PAYLOAD_ARENA_BYTES,
        })
    );
    assert_eq!(
        RegionLayout::for_config(
            RegionConfig::new(1, 8)
                .with_fault_payload_arena_bytes(HARD_FAULT_PAYLOAD_ARENA_BYTES + 1),
        ),
        Err(RegionLayoutError::InvalidFaultPayloadArenaBytes {
            bytes: HARD_FAULT_PAYLOAD_ARENA_BYTES + 1,
            minimum: DEFAULT_FAULT_PAYLOAD_BYTES,
            maximum: HARD_FAULT_PAYLOAD_ARENA_BYTES,
        })
    );
}

#[test]
fn region_header_round_trips_explicit_fault_payload_geometry() {
    let configured = DEFAULT_FAULT_PAYLOAD_ARENA_BYTES + 4096;
    let layout = layout(RegionConfig::new(2, 8).with_fault_payload_arena_bytes(configured));
    let snapshot = RegionHeader::new(layout).snapshot();

    assert_eq!(snapshot.fault_payload_arena_bytes, configured);
    assert_eq!(layout.fault_command_arena_stride, u64::from(configured));
    assert_eq!(layout.fault_result_arena_stride, u64::from(configured));
}

#[test]
#[cfg(not(all(
    target_arch = "x86_64",
    target_abi = "",
    target_endian = "little",
    target_env = "gnu",
    target_os = "linux",
    target_pointer_width = "64"
)))]
fn region_allocation_rejects_unpinned_developer_targets() {
    const { assert!(!LAYOUT_TARGET_SUPPORTED) };
    assert!(matches!(
        validate_layout_target(),
        Err(RegionLayoutError::UnsupportedTarget {
            expected: LAYOUT_TARGET_TRIPLE,
            ..
        })
    ));
    assert!(matches!(
        RegionAllocation::new(RegionConfig::new(1, 8)),
        Err(RegionLayoutError::UnsupportedTarget { .. })
    ));
}

#[test]
#[cfg(all(
    target_arch = "x86_64",
    target_abi = "",
    target_endian = "little",
    target_env = "gnu",
    target_os = "linux",
    target_pointer_width = "64"
))]
fn region_allocation_initializes_slots_rings_and_storage() {
    const { assert!(LAYOUT_TARGET_SUPPORTED) };
    assert_eq!(validate_layout_target(), Ok(()));

    let allocation = allocation(RegionConfig::new(2, 8));
    let layout = allocation.layout();

    assert_eq!(allocation.header().snapshot().node_count, MAX_NODES as u32);
    assert_eq!(allocation.slots().len(), MAX_NODES);
    assert_eq!(allocation.ring_headers().len(), layout.ring_count as usize);
    assert_eq!(
        allocation.frame_entries().len(),
        layout.frame_entry_count() as usize
    );
    assert_eq!(allocation.rings().len(), layout.ring_count as usize);
    assert_eq!(
        allocation.selectable_reply_ring_headers().len(),
        layout.selectable_reply_ring_count as usize
    );
    assert_eq!(
        allocation.selectable_reply_entries().len(),
        layout.selectable_reply_entry_count() as usize
    );

    assert_slot(&allocation, 0, KIND_VM, STATUS_IDLE);
    assert_slot(&allocation, 1, KIND_VM, STATUS_IDLE);
    assert_slot(&allocation, 2, KIND_VM, STATUS_DONE);
    assert_slot(&allocation, SLOT_NET_ROUTER, KIND_NET, STATUS_IDLE);
    assert_slot(&allocation, SLOT_BLK_IO, KIND_BLK, STATUS_IDLE);
    assert_slot(&allocation, SLOT_9P_IO, KIND_9P, STATUS_IDLE);
    assert!(allocation.header().reserved_bytes_are_zero());
    assert!(
        allocation
            .slots()
            .iter()
            .all(|slot| slot.reserved_bytes_are_zero())
    );
    assert!(
        allocation
            .ring_headers()
            .iter()
            .all(|ring| ring.padding_bytes_are_zero())
    );
    assert!(
        allocation
            .frame_entries()
            .iter()
            .all(|entry| entry.padding_bytes_are_zero())
    );
    assert!(
        allocation
            .frame_entries()
            .iter()
            .all(|entry| entry.payload() == Ok([].as_slice()))
    );

    assert_eq!(
        allocation.rings(),
        &[
            ring(0, 0, SLOT_NET_ROUTER),
            ring(1, SLOT_NET_ROUTER, 0),
            ring(2, 0, SLOT_BLK_IO),
            ring(3, SLOT_BLK_IO, 0),
            ring(4, 0, SLOT_9P_IO),
            ring(5, SLOT_9P_IO, 0),
            ring(6, 1, SLOT_NET_ROUTER),
            ring(7, SLOT_NET_ROUTER, 1),
            ring(8, 1, SLOT_BLK_IO),
            ring(9, SLOT_BLK_IO, 1),
            ring(10, 1, SLOT_9P_IO),
            ring(11, SLOT_9P_IO, 1),
        ]
    );
}

#[test]
fn reserved_executor_slot_constants_are_stable() {
    assert_eq!(
        ReservedExecutorSlot::all(),
        [
            ReservedExecutorSlot::NetRouter,
            ReservedExecutorSlot::BlockIo,
            ReservedExecutorSlot::NineP,
        ]
    );
    assert_eq!(ReservedExecutorSlot::NetRouter.slot(), SLOT_NET_ROUTER);
    assert_eq!(ReservedExecutorSlot::BlockIo.slot(), SLOT_BLK_IO);
    assert_eq!(ReservedExecutorSlot::NineP.slot(), SLOT_9P_IO);
    assert_eq!(ReservedExecutorSlot::NetRouter.kind(), KIND_NET);
    assert_eq!(ReservedExecutorSlot::BlockIo.kind(), KIND_BLK);
    assert_eq!(ReservedExecutorSlot::NineP.kind(), KIND_9P);
}

#[path = "region_layout/support.rs"]
mod support;

use support::*;
