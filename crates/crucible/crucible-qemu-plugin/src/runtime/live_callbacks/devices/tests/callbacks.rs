//! Live device callback ownership and completion tests.

use super::*;

#[test]
fn live_device_adapters_retain_tokens_and_complete_block_and_ninep() {
    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 20, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    let mut storage = DeviceRingStorage::new();
    let block = storage.block_pair();
    let ninep = storage.ninep_pair();
    let accelerator = storage.accelerator_rings();
    let mut devices = LiveDeviceCallbackState::new(0, block, ninep, 1, accelerator)
        .unwrap_or_else(|error| panic!("live devices should bind fixed rings: {error}"));

    devices
        .submit_block(&slot, 5, 0, 0, 0, 12, None, 4)
        .unwrap_or_else(|error| panic!("block read should submit: {error}"));
    assert_eq!(storage.block_out_header.write_index(), 1);
    assert_eq!(slot.snapshot().device_io_active, 1);
    let mut block_output = [0_u8; 4];
    assert_eq!(
        devices
            .poll_block(&slot, 5, 0, 0, &mut block_output)
            .unwrap_or_else(|error| panic!("empty block poll should stay pending: {error}")),
        QEMU_PLUGIN_BLOCK_POLL_PENDING
    );
    let block_response = BlockResponse::new(BlockResponseStatus::Ok, 0, b"data".to_vec())
        .encode()
        .unwrap_or_else(|error| panic!("block response should encode: {error}"));
    enqueue_response(
        &storage.block_in_header,
        &mut storage.block_in_entries,
        5,
        SLOT_BLK_IO as u32,
        0,
        &block_response,
    );
    assert_eq!(
        devices
            .poll_block(&slot, 5, 0, 0, &mut block_output)
            .unwrap_or_else(|error| panic!("due block response should complete: {error}")),
        4
    );
    assert_eq!(&block_output, b"data");
    assert_eq!(storage.block_in_header.read_index(), 1);
    assert_eq!(slot.snapshot().device_io_active, 0);

    devices
        .begin_ninep_burst(&slot)
        .unwrap_or_else(|error| panic!("9p burst should start: {error}"));
    devices
        .submit_ninep(&slot, 7, 0, b"request", 8)
        .unwrap_or_else(|error| panic!("9p request should submit: {error}"));
    assert_eq!(storage.ninep_out_header.write_index(), 1);
    enqueue_response(
        &storage.ninep_in_header,
        &mut storage.ninep_in_entries,
        7,
        SLOT_9P_IO as u32,
        0,
        b"response",
    );
    let mut ninep_output = [0_u8; 8];
    assert_eq!(
        devices
            .poll_ninep(&slot, 7, 0, &mut ninep_output)
            .unwrap_or_else(|error| panic!("due 9p response should complete: {error}")),
        8
    );
    assert_eq!(&ninep_output, b"response");
    devices
        .finish_ninep_burst(&slot)
        .unwrap_or_else(|error| panic!("answered 9p burst should finish: {error}"));
    assert_eq!(slot.snapshot().device_io_active, 0);
}

#[test]
fn live_block_poll_retries_small_guest_buffer_with_original_token() {
    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 20, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    let mut storage = DeviceRingStorage::new();
    let block = storage.block_pair();
    let ninep = storage.ninep_pair();
    let accelerator = storage.accelerator_rings();
    let mut devices = LiveDeviceCallbackState::new(0, block, ninep, 1, accelerator)
        .unwrap_or_else(|error| panic!("live devices should bind fixed rings: {error}"));

    devices
        .submit_block(&slot, 5, 0, 0, 0, 12, None, 4)
        .unwrap_or_else(|error| panic!("block read should submit: {error}"));
    let response = BlockResponse::new(BlockResponseStatus::Ok, 0, b"data".to_vec())
        .encode()
        .unwrap_or_else(|error| panic!("block response should encode: {error}"));
    enqueue_response(
        &storage.block_in_header,
        &mut storage.block_in_entries,
        5,
        SLOT_BLK_IO as u32,
        0,
        &response,
    );
    let mut too_small = [0xa5; 2];
    assert_eq!(
        devices
            .poll_block(&slot, 5, 0, 0, &mut too_small)
            .unwrap_or_else(|error| panic!("small output must remain pending: {error}")),
        QEMU_PLUGIN_BLOCK_POLL_PENDING
    );
    assert_eq!(too_small, [0xa5; 2]);
    assert_eq!(storage.block_in_header.read_index(), 0);
    assert_eq!(slot.snapshot().device_io_active, 1);
    assert_eq!(devices.block_tokens.len(), 1);

    let mut output = [0; 4];
    assert_eq!(
        devices
            .poll_block(&slot, 5, 0, 0, &mut output)
            .unwrap_or_else(|error| panic!("original token must complete: {error}")),
        4
    );
    assert_eq!(&output, b"data");
    assert_eq!(storage.block_in_header.read_index(), 1);
    assert_eq!(slot.snapshot().device_io_active, 0);
    assert!(devices.block_tokens.is_empty());
}

#[test]
fn live_ninep_delivery_retry_keeps_the_original_head_and_request() {
    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 20, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    let mut storage = DeviceRingStorage::new();
    let mut devices = LiveDeviceCallbackState::new(
        0,
        storage.block_pair(),
        storage.ninep_pair(),
        1,
        storage.accelerator_rings(),
    )
    .unwrap_or_else(|error| panic!("live devices should bind fixed rings: {error}"));

    devices
        .begin_ninep_burst(&slot)
        .unwrap_or_else(|error| panic!("9p burst should start: {error}"));
    devices
        .submit_ninep(&slot, 7, 0, b"request", 4)
        .unwrap_or_else(|error| panic!("9p request should submit: {error}"));
    enqueue_response(
        &storage.ninep_in_header,
        &mut storage.ninep_in_entries,
        7,
        SLOT_9P_IO as u32,
        0,
        b"response",
    );

    let mut short_output = [0_u8; 4];
    assert_eq!(
        devices
            .poll_ninep(&slot, 7, 0, &mut short_output)
            .unwrap_or_else(|error| panic!("no-effect delivery failure should retry: {error}")),
        QEMU_PLUGIN_NINEP_POLL_PENDING
    );
    assert_eq!(short_output, [0; 4]);
    assert_eq!(storage.ninep_in_header.read_index(), 0);
    assert!(devices.ninep_tokens.contains_key(&0));
    assert_eq!(devices.freeze.pending_requests(), 1);
    assert_eq!(slot.snapshot().device_io_active, 1);

    let mut full_output = [0_u8; 8];
    assert_eq!(
        devices
            .poll_ninep(&slot, 7, 0, &mut full_output)
            .unwrap_or_else(|error| panic!("same 9p response should settle: {error}")),
        8
    );
    assert_eq!(&full_output, b"response");
    assert_eq!(storage.ninep_in_header.read_index(), 1);
    assert!(!devices.ninep_tokens.contains_key(&0));
    assert_eq!(devices.freeze.pending_requests(), 0);
}

#[test]
fn live_ninep_settlement_retry_copies_into_the_final_poll_buffer() {
    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 20, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    let mut storage = DeviceRingStorage::new();
    let mut devices = LiveDeviceCallbackState::new(
        0,
        storage.block_pair(),
        storage.ninep_pair(),
        1,
        storage.accelerator_rings(),
    )
    .unwrap_or_else(|error| panic!("live devices should bind fixed rings: {error}"));

    devices
        .begin_ninep_burst(&slot)
        .unwrap_or_else(|error| panic!("9p burst should start: {error}"));
    devices
        .submit_ninep(&slot, 7, 0, b"request", 8)
        .unwrap_or_else(|error| panic!("9p request should submit: {error}"));
    enqueue_response(
        &storage.ninep_in_header,
        &mut storage.ninep_in_entries,
        7,
        SLOT_9P_IO as u32,
        0,
        b"response",
    );

    assert!(
        storage
            .ninep_in_header
            .hold_hot_fork_consumers()
            .quiescent()
    );
    let mut first_output = [0_u8; 8];
    assert_eq!(
        devices
            .poll_ninep(&slot, 7, 0, &mut first_output)
            .unwrap_or_else(|error| panic!("held settlement should retry: {error}")),
        QEMU_PLUGIN_NINEP_POLL_PENDING
    );
    assert_eq!(storage.ninep_in_header.read_index(), 0);
    assert_eq!(devices.freeze.pending_requests(), 1);
    assert!(devices.ninep_tokens.contains_key(&0));

    assert!(!storage.ninep_in_header.release_hot_fork_consumers().held());
    let mut final_output = [0_u8; 8];
    assert_eq!(
        devices
            .poll_ninep(&slot, 7, 0, &mut final_output)
            .unwrap_or_else(|error| panic!("same response should settle: {error}")),
        8
    );
    assert_eq!(&final_output, b"response");
    assert_eq!(storage.ninep_in_header.read_index(), 1);
    assert_eq!(devices.freeze.pending_requests(), 0);
}

#[test]
fn live_block_event_poll_delivers_reset_without_losing_pre_reset_tokens() {
    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 40, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    let mut storage = DeviceRingStorage::new();
    let block = storage.block_pair();
    let ninep = storage.ninep_pair();
    let accelerator = storage.accelerator_rings();
    let mut devices = LiveDeviceCallbackState::new(0, block, ninep, 1, accelerator)
        .unwrap_or_else(|error| panic!("live devices should bind fixed rings: {error}"));

    devices
        .submit_block(&slot, 5, 0, 0, 0, 0, None, 4)
        .unwrap_or_else(|error| panic!("primary read should submit: {error}"));
    let primary = BlockResponse::new(BlockResponseStatus::Ok, 0, b"data".to_vec())
        .encode()
        .unwrap_or_else(|error| panic!("primary response should encode: {error}"));
    enqueue_response(
        &storage.block_in_header,
        &mut storage.block_in_entries,
        10,
        SLOT_BLK_IO as u32,
        0,
        &primary,
    );
    let mut primary_output = [0_u8; 4];
    assert_eq!(
        devices
            .poll_block(&slot, 10, 0, 0, &mut primary_output)
            .unwrap_or_else(|error| panic!("primary should complete: {error}")),
        4
    );

    devices
        .submit_block(&slot, 11, 0, 1, 0, 4, None, 4)
        .unwrap_or_else(|error| panic!("pre-reset request should submit: {error}"));
    assert_eq!(slot.snapshot().device_io_active, 1);
    let reset = crate::BlockTransportReset {
        next_epoch: 1,
        recovery_nanos: 50,
        request_ids: crate::BlockTransportRequestIds::NewEpochFromZero,
        reenumerate_declared: true,
        preserve_duplicate_history: false,
        failure_result: BlockResponseErrorCode::IoError,
        unadmitted: crate::BlockTransportUnadmitted::WaitForRecovery,
        queued: crate::BlockTransportPending::RetryNewId,
        executing: crate::BlockTransportPending::Fail,
        resolved: crate::BlockTransportResolved::RetryPreserveId,
        completed_undelivered: crate::BlockTransportUndelivered::DropCompletion,
        preserve_controller_buffer: false,
        preserve_volatile_cache: true,
    };
    let event = BlockResponse::reset_event(crate::BlockRequestIdentity::new(0, 0), reset)
        .encode()
        .unwrap_or_else(|error| panic!("reset event should encode: {error}"));
    enqueue_response(
        &storage.block_in_header,
        &mut storage.block_in_entries,
        12,
        SLOT_BLK_IO as u32,
        0,
        &event,
    );
    let mut event_output = [0_u8; QEMU_PLUGIN_BLOCK_EVENT_CAPACITY];
    assert_eq!(
        devices
            .poll_block_event(&slot, 12, &mut event_output)
            .unwrap_or_else(|error| panic!("reset event should deliver: {error}")),
        i64::try_from(QEMU_PLUGIN_BLOCK_EVENT_CAPACITY)
            .unwrap_or_else(|error| panic!("event length should fit: {error}"))
    );
    let decoded = BlockResponse::decode(&event_output)
        .unwrap_or_else(|error| panic!("returned reset event should decode: {error}"));
    assert_eq!(decoded.status(), BlockResponseStatus::TransportReset);
    assert_eq!(decoded.transport_reset(), Ok(reset));
    assert_eq!(devices.block.request_epoch(), 0);
    assert_eq!(storage.block_in_header.read_index(), 1);
    devices
        .commit_block_event()
        .unwrap_or_else(|error| panic!("accepted reset event should commit: {error}"));
    assert_eq!(devices.block.request_epoch(), 1);
    assert_eq!(storage.block_in_header.read_index(), 2);
    assert_eq!(devices.block_tokens.len(), 1);
    assert_eq!(slot.snapshot().device_io_active, 1);
    assert_eq!(
        devices
            .poll_block_event(&slot, 12, &mut event_output)
            .unwrap_or_else(|error| panic!("empty event poll should succeed: {error}")),
        0
    );
}

#[test]
fn preserved_retry_authorization_survives_outbound_ring_backpressure() {
    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 40, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    let mut storage = DeviceRingStorage::new();
    let block = storage.block_pair();
    let ninep = storage.ninep_pair();
    let accelerator = storage.accelerator_rings();
    let mut devices = LiveDeviceCallbackState::new(0, block, ninep, 1, accelerator)
        .unwrap_or_else(|error| panic!("live devices should bind fixed rings: {error}"));
    let identity = crate::BlockRequestIdentity::new(0, 0);

    devices
        .submit_block(
            &slot,
            5,
            identity.epoch(),
            identity.request_id(),
            0,
            0,
            None,
            4,
        )
        .unwrap_or_else(|error| panic!("original request should submit: {error}"));
    let _submitted = storage
        .block_out_header
        .dequeue(&storage.block_out_entries)
        .unwrap_or_else(|error| panic!("host should dequeue original request: {error}"))
        .unwrap_or_else(|| panic!("original request frame should exist"));
    let retry =
        BlockResponse::with_identity(BlockResponseStatus::RetryPreserveId, identity, Vec::new())
            .encode()
            .unwrap_or_else(|error| panic!("retry disposition should encode: {error}"));
    enqueue_response(
        &storage.block_in_header,
        &mut storage.block_in_entries,
        5,
        SLOT_BLK_IO as u32,
        0,
        &retry,
    );
    assert_eq!(
        devices
            .poll_block(&slot, 5, identity.epoch(), identity.request_id(), &mut [])
            .unwrap_or_else(|error| panic!("retry disposition should poll: {error}")),
        QEMU_PLUGIN_BLOCK_RETRY_PRESERVE_ID
    );
    assert!(devices.block_reissue_preserve.contains(&identity));
    assert!(!devices.block_tokens.contains_key(&identity));

    for sequence in 0..storage.block_out_entries.len() {
        let frame = FrameEntry::new(6, 0, sequence as u32, &[0])
            .unwrap_or_else(|error| panic!("filler frame should encode: {error}"));
        storage
            .block_out_header
            .enqueue(&mut storage.block_out_entries, &frame)
            .unwrap_or_else(|error| panic!("filler frame should enqueue: {error}"));
    }
    assert!(
        devices
            .submit_block(
                &slot,
                6,
                identity.epoch(),
                identity.request_id(),
                0,
                0,
                None,
                4
            )
            .is_err()
    );
    assert!(devices.block_reissue_preserve.contains(&identity));
    assert!(!devices.block_tokens.contains_key(&identity));
    assert_eq!(slot.snapshot().device_io_active, 0);

    let _freed = storage
        .block_out_header
        .dequeue(&storage.block_out_entries)
        .unwrap_or_else(|error| panic!("host should free one outbound slot: {error}"))
        .unwrap_or_else(|| panic!("one filler frame should exist"));
    devices
        .submit_block(
            &slot,
            7,
            identity.epoch(),
            identity.request_id(),
            0,
            0,
            None,
            4,
        )
        .unwrap_or_else(|error| panic!("preserved retry should survive backpressure: {error}"));
    assert!(!devices.block_reissue_preserve.contains(&identity));
    assert!(devices.block_tokens.contains_key(&identity));
    assert_eq!(slot.snapshot().device_io_active, 1);
}

#[test]
fn transport_continuation_rejects_every_live_callback_continuation() {
    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 40, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    let mut storage = DeviceRingStorage::new();
    let block = storage.block_pair();
    let ninep = storage.ninep_pair();
    let accelerator = storage.accelerator_rings();
    let mut devices = LiveDeviceCallbackState::new(0, block, ninep, 1, accelerator)
        .unwrap_or_else(|error| panic!("live devices should bind fixed rings: {error}"));

    let continuation_len = devices
        .save_block_transport(&mut [])
        .unwrap_or_else(|error| panic!("pristine continuation should size: {error}"));
    let mut continuation = vec![0; continuation_len];
    assert_eq!(
        devices
            .save_block_transport(&mut continuation)
            .unwrap_or_else(|error| panic!("pristine continuation should save: {error}")),
        continuation_len
    );

    devices
        .submit_block(&slot, 5, 0, 0, 0, 0, None, 4)
        .unwrap_or_else(|error| panic!("authenticated request should submit: {error}"));
    let completed = BlockResponse::new(BlockResponseStatus::Ok, 0, b"data".to_vec())
        .encode()
        .unwrap_or_else(|error| panic!("authenticated response should encode: {error}"));
    enqueue_response(
        &storage.block_in_header,
        &mut storage.block_in_entries,
        5,
        SLOT_BLK_IO as u32,
        0,
        &completed,
    );
    let mut output = [0; 4];
    assert_eq!(
        devices
            .poll_block(&slot, 5, 0, 0, &mut output)
            .unwrap_or_else(|error| panic!("authenticated request should complete: {error}")),
        4
    );
    devices
        .submit_block(&slot, 6, 0, 1, 0, 4, None, 4)
        .unwrap_or_else(|error| panic!("live continuation request should submit: {error}"));
    devices
        .block_reissue_preserve
        .insert(crate::BlockRequestIdentity::new(0, 7));
    let event = BlockResponse::reset_event(
        crate::BlockRequestIdentity::new(0, 0),
        crate::BlockTransportReset {
            next_epoch: 1,
            recovery_nanos: 1,
            request_ids: crate::BlockTransportRequestIds::NewEpochFromZero,
            reenumerate_declared: false,
            preserve_duplicate_history: true,
            failure_result: BlockResponseErrorCode::IoError,
            unadmitted: crate::BlockTransportUnadmitted::Reject,
            queued: crate::BlockTransportPending::Fail,
            executing: crate::BlockTransportPending::Fail,
            resolved: crate::BlockTransportResolved::Fail,
            completed_undelivered: crate::BlockTransportUndelivered::Fail,
            preserve_controller_buffer: true,
            preserve_volatile_cache: true,
        },
    )
    .encode()
    .unwrap_or_else(|error| panic!("reset event should encode: {error}"));
    enqueue_response(
        &storage.block_in_header,
        &mut storage.block_in_entries,
        6,
        SLOT_BLK_IO as u32,
        1,
        &event,
    );
    let mut event_output = [0; QEMU_PLUGIN_BLOCK_EVENT_CAPACITY];
    assert_eq!(
        devices
            .poll_block_event(&slot, 6, &mut event_output)
            .unwrap_or_else(|error| panic!("reset event should prepare: {error}")),
        i64::try_from(QEMU_PLUGIN_BLOCK_EVENT_CAPACITY)
            .unwrap_or_else(|error| panic!("event capacity should fit: {error}"))
    );

    let expected = LiveDeviceCallbackError::TransportContinuationBusy {
        block_tokens: 1,
        retry_authorizations: 1,
        prepared_event: true,
    };
    assert_eq!(devices.save_block_transport(&mut []), Err(expected.clone()));
    assert_eq!(
        devices.restore_block_transport(&continuation, 0, 0),
        Err(expected)
    );
}

#[test]
fn live_device_preflight_rejects_qemu_request_id_drift_without_mutation() {
    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 20, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    let mut storage = DeviceRingStorage::new();
    let block = storage.block_pair();
    let ninep = storage.ninep_pair();
    let accelerator = storage.accelerator_rings();
    let mut devices = LiveDeviceCallbackState::new(0, block, ninep, 1, accelerator)
        .unwrap_or_else(|error| panic!("live devices should bind fixed rings: {error}"));

    assert_eq!(
        devices.submit_block(&slot, 5, 0, 3, 0, 0, None, 1),
        Err(LiveDeviceCallbackError::RequestIdMismatch {
            family: "block",
            qemu_epoch: 0,
            qemu_request_id: 3,
            plugin_epoch: 0,
            plugin_request_id: 0,
        })
    );
    assert_eq!(storage.block_out_header.write_index(), 0);
    assert_eq!(slot.snapshot().device_io_active, 0);
}

#[test]
fn live_device_callback_reentry_is_rejected_before_ring_or_freeze_mutation() {
    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 20, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    let layout = RegionLayout::for_config(RegionConfig::new(1, 4))
        .unwrap_or_else(|error| panic!("test region layout should validate: {error}"));
    let header = RegionHeader::new(layout);
    let deadline = crate::ExactDeadlineReader::require(Some(test_deadline))
        .unwrap_or_else(|error| panic!("test deadline should bind: {error}"));
    let advance = crate::QueuedIdleAdvance::require(Some(test_advance))
        .unwrap_or_else(|error| panic!("test advance should bind: {error}"));
    let mut storage = DeviceRingStorage::new();
    let block = storage.block_pair();
    let ninep = storage.ninep_pair();
    let (teardown_sender, teardown_receiver) = std::sync::mpsc::channel();
    std::mem::forget(teardown_receiver);
    let state = LiveVcpuTimeCallbackState::new(
        test_icount_raw,
        crate::runtime::live_callbacks::test_support::test_force_vcpu_exit,
        crate::runtime::live_callbacks::test_support::test_idle_wake_wait(),
        crate::runtime::live_callbacks::test_support::test_request_vmstop,
        crate::runtime::live_callbacks::test_support::test_preemption_injector(),
        1,
        0,
        deadline,
        advance,
        crate::runtime::live_callbacks::test_support::test_virtual_timer_witness(),
        Box::new(crate::runtime::live_callbacks::TestFaultCommandBridge::empty()),
        &header,
        &slot,
        Arc::new(LiveCallbackQuiescence::new()),
        LiveRuntimeTeardownRouter::new(teardown_sender),
    )
    .and_then(|state| state.attach_devices(0, block, ninep, 1, storage.accelerator_rings()))
    .unwrap_or_else(|error| panic!("test live state should attach devices: {error}"));
    let devices = state
        .devices
        .as_ref()
        .unwrap_or_else(|| panic!("test device state should exist"));
    let guard = devices
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    assert_eq!(
        state.block_submit(0, 0, 0, 0, None, 1),
        Err(LiveVcpuTimeCallbackError::live_device(
            LiveDeviceCallbackError::CallbackReentered,
        ))
    );
    drop(guard);
    assert_eq!(storage.block_out_header.write_index(), 0);
    assert_eq!(slot.snapshot().device_io_active, 0);
}

#[test]
fn live_device_ninep_continuation_restores_exact_request_id_and_rejects_in_flight() {
    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 20, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    let mut storage = DeviceRingStorage::new();
    let block = storage.block_pair();
    let ninep = storage.ninep_pair();
    let accelerator = storage.accelerator_rings();
    let mut devices = LiveDeviceCallbackState::new_with_history_limits(
        0,
        block,
        ninep,
        7,
        crate::PluginStorageHistoryLimits::compiled_maximum(),
        1,
        accelerator,
        Arc::new(AtomicUsize::new(0)),
    )
    .unwrap_or_else(|error| panic!("live devices should bind restored 9p id: {error}"));

    devices.ninep.restore_next_request_id(3);
    assert_eq!(devices.restore_ninep_continuation(), Ok(()));
    assert_eq!(devices.ninep.next_request_id(), 7);

    assert_eq!(devices.begin_ninep_burst(&slot), Ok(()));
    assert_eq!(devices.submit_ninep(&slot, 5, 7, b"Tstatfs", 64), Ok(()));
    assert_eq!(devices.ninep.next_request_id(), 8);
    assert_eq!(
        devices.restore_ninep_continuation(),
        Err(LiveDeviceCallbackError::NinePContinuationBusy { ninep_tokens: 1 })
    );
}

#[test]
fn live_block_poll_defers_non_head_caller_until_head_owner_consumes_response() {
    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 100, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    let mut storage = DeviceRingStorage::new();
    let block = storage.block_pair();
    let ninep = storage.ninep_pair();
    let accelerator = storage.accelerator_rings();
    let mut devices = LiveDeviceCallbackState::new(0, block, ninep, 1, accelerator)
        .unwrap_or_else(|error| panic!("live devices should bind fixed rings: {error}"));

    // Advance request IDs through 0..5 so the concurrent pair reproduces IDs 5 and 6.
    for request_id in 0..5 {
        let icount = u64::from(request_id) + 1;
        devices
            .submit_block(&slot, icount, 0, request_id, 0, 0, None, 4)
            .unwrap_or_else(|error| panic!("setup request {request_id} should submit: {error}"));
        let _ = storage
            .block_out_header
            .dequeue(&storage.block_out_entries)
            .unwrap_or_else(|error| panic!("setup outbound should dequeue: {error}"));
        let encoded = BlockResponse::new(BlockResponseStatus::Ok, request_id, b"init".to_vec())
            .encode()
            .unwrap_or_else(|error| panic!("setup response should encode: {error}"));
        enqueue_response(
            &storage.block_in_header,
            &mut storage.block_in_entries,
            icount,
            SLOT_BLK_IO as u32,
            request_id,
            &encoded,
        );
        let mut output = [0_u8; 4];
        assert_eq!(
            devices
                .poll_block(&slot, icount, 0, request_id, &mut output)
                .unwrap_or_else(|error| panic!("setup request should complete: {error}")),
            4
        );
    }

    // Submit concurrent requests 5 and 6, then deliver response 6 first.
    devices
        .submit_block(&slot, 10, 0, 5, 0, 0, None, 4)
        .unwrap_or_else(|error| panic!("request 5 should submit: {error}"));
    devices
        .submit_block(&slot, 10, 0, 6, 0, 4096, None, 4)
        .unwrap_or_else(|error| panic!("request 6 should submit: {error}"));
    assert_eq!(devices.freeze.pending_requests(), 2);
    assert_eq!(slot.snapshot().device_io_active, 1);

    let response_6 = BlockResponse::new(BlockResponseStatus::Ok, 6, b"six!".to_vec())
        .encode()
        .unwrap_or_else(|error| panic!("response 6 should encode: {error}"));
    enqueue_response(
        &storage.block_in_header,
        &mut storage.block_in_entries,
        12,
        SLOT_BLK_IO as u32,
        6,
        &response_6,
    );

    // Coroutine 5 polls first: response 6 stays untouched at the ring head and
    // coroutine 5 stays pending until coroutine 6 consumes it.
    let mut output_5 = [0_u8; 4];
    assert_eq!(
        devices
            .poll_block(&slot, 12, 0, 5, &mut output_5)
            .unwrap_or_else(|error| panic!(
                "sibling-owned head must defer instead of failing: {error}"
            )),
        QEMU_PLUGIN_BLOCK_POLL_PENDING
    );
    assert_eq!(storage.block_in_header.read_index(), 5);
    assert!(
        devices
            .block_tokens
            .contains_key(&BlockRequestIdentity::new(0, 5))
    );
    assert!(
        devices
            .block_tokens
            .contains_key(&BlockRequestIdentity::new(0, 6))
    );
    assert!(devices.block_completed.is_empty());
    assert_eq!(devices.freeze.pending_requests(), 2);
    assert_eq!(slot.snapshot().device_io_active, 1);

    // Checkpoint save must still reject while both tokens remain in flight.
    assert_eq!(
        devices.save_block_transport(&mut []),
        Err(LiveDeviceCallbackError::TransportContinuationBusy {
            block_tokens: 2,
            retry_authorizations: 0,
            prepared_event: false,
        })
    );

    // Small output buffer on response 6 must stay pending without losing it.
    let mut too_small = [0xaa_u8; 2];
    assert_eq!(
        devices
            .poll_block(&slot, 12, 0, 6, &mut too_small)
            .unwrap_or_else(|error| panic!("small output buffer must stay pending: {error}")),
        QEMU_PLUGIN_BLOCK_POLL_PENDING
    );
    assert_eq!(too_small, [0xaa_u8; 2]);
    assert_eq!(storage.block_in_header.read_index(), 5);

    // Coroutine 6 polls with full buffer and receives response 6 directly.
    let mut output_6 = [0_u8; 4];
    assert_eq!(
        devices
            .poll_block(&slot, 12, 0, 6, &mut output_6)
            .unwrap_or_else(|error| panic!("head response 6 should complete: {error}")),
        4
    );
    assert_eq!(&output_6, b"six!");
    assert_eq!(storage.block_in_header.read_index(), 6);
    assert!(devices.block_completed.is_empty());
    assert_eq!(devices.freeze.pending_requests(), 1);
    assert_eq!(slot.snapshot().device_io_active, 1);

    // Once response 5 arrives, coroutine 5 receives its exact payload and releases freeze.
    let response_5 = BlockResponse::new(BlockResponseStatus::Ok, 5, b"five".to_vec())
        .encode()
        .unwrap_or_else(|error| panic!("response 5 should encode: {error}"));
    enqueue_response(
        &storage.block_in_header,
        &mut storage.block_in_entries,
        15,
        SLOT_BLK_IO as u32,
        5,
        &response_5,
    );
    assert_eq!(
        devices
            .poll_block(&slot, 15, 0, 5, &mut output_5)
            .unwrap_or_else(|error| panic!("response 5 should complete cleanly: {error}")),
        4
    );
    assert_eq!(&output_5, b"five");
    assert!(devices.block_tokens.is_empty());
    assert!(devices.block_completed.is_empty());
    assert_eq!(devices.freeze.pending_requests(), 0);
    assert_eq!(slot.snapshot().device_io_active, 0);
}

#[test]
fn live_block_poll_enforces_strict_head_order_across_queued_responses() {
    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 100, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    let mut storage = DeviceRingStorage::new();
    let mut devices = LiveDeviceCallbackState::new(
        0,
        storage.block_pair(),
        storage.ninep_pair(),
        1,
        storage.accelerator_rings(),
    )
    .unwrap_or_else(|error| panic!("live devices should bind fixed rings: {error}"));

    for request_id in 0..3 {
        devices
            .submit_block(
                &slot,
                5,
                0,
                request_id,
                0,
                u64::from(request_id) * 512,
                None,
                4,
            )
            .unwrap_or_else(|error| panic!("request {request_id} should submit: {error}"));
    }

    let resp_2 = BlockResponse::new(BlockResponseStatus::Ok, 2, b"two!".to_vec())
        .encode()
        .unwrap_or_else(|error| panic!("response 2 should encode: {error}"));
    let resp_1 = BlockResponse::new(BlockResponseStatus::RetryPreserveId, 1, Vec::new())
        .encode()
        .unwrap_or_else(|error| panic!("response 1 should encode: {error}"));
    let resp_0 = BlockResponse::new(BlockResponseStatus::Ok, 0, b"zero".to_vec())
        .encode()
        .unwrap_or_else(|error| panic!("response 0 should encode: {error}"));
    for (seq, encoded) in [(2, &resp_2), (1, &resp_1), (0, &resp_0)] {
        enqueue_response(
            &storage.block_in_header,
            &mut storage.block_in_entries,
            10,
            SLOT_BLK_IO as u32,
            seq,
            encoded,
        );
    }

    // Ring head is response 2: polling request 0 or 1 must stay pending without
    // advancing `read_index` or skipping past earlier queued completions.
    let mut output_0 = [0_u8; 4];
    assert_eq!(
        devices
            .poll_block(&slot, 10, 0, 0, &mut output_0)
            .unwrap_or_else(|error| panic!("non-head poll 0 should defer: {error}")),
        QEMU_PLUGIN_BLOCK_POLL_PENDING
    );
    assert_eq!(
        devices
            .poll_block(&slot, 10, 0, 1, &mut [])
            .unwrap_or_else(|error| panic!("non-head poll 1 should defer: {error}")),
        QEMU_PLUGIN_BLOCK_POLL_PENDING
    );
    assert_eq!(storage.block_in_header.read_index(), 0);
    assert_eq!(devices.freeze.pending_requests(), 3);
    assert_eq!(slot.snapshot().device_io_active, 1);

    // Coroutine 2 consumes the head response first.
    let mut output_2 = [0_u8; 4];
    assert_eq!(
        devices
            .poll_block(&slot, 10, 0, 2, &mut output_2)
            .unwrap_or_else(|error| panic!("head response 2 should deliver: {error}")),
        4
    );
    assert_eq!(&output_2, b"two!");
    assert_eq!(storage.block_in_header.read_index(), 1);
    assert_eq!(devices.freeze.pending_requests(), 2);
    assert!(
        !devices
            .block_reissue_preserve
            .contains(&BlockRequestIdentity::new(0, 1))
    );

    // Ring head is now response 1: request 0 still defers until request 1 polls.
    assert_eq!(
        devices
            .poll_block(&slot, 10, 0, 0, &mut output_0)
            .unwrap_or_else(|error| panic!("request 0 must wait behind head 1: {error}")),
        QEMU_PLUGIN_BLOCK_POLL_PENDING
    );
    assert_eq!(storage.block_in_header.read_index(), 1);

    // RetryPreserveId authorizes preserved retry when coroutine 1 consumes head.
    assert_eq!(
        devices
            .poll_block(&slot, 10, 0, 1, &mut [])
            .unwrap_or_else(|error| panic!("head retry disposition should deliver: {error}")),
        QEMU_PLUGIN_BLOCK_RETRY_PRESERVE_ID
    );
    assert!(
        devices
            .block_reissue_preserve
            .contains(&BlockRequestIdentity::new(0, 1))
    );
    assert_eq!(storage.block_in_header.read_index(), 2);
    assert_eq!(devices.freeze.pending_requests(), 1);
    assert_eq!(slot.snapshot().device_io_active, 1);

    // Ring head is now response 0: request 0 completes and releases device_io_active.
    assert_eq!(
        devices
            .poll_block(&slot, 10, 0, 0, &mut output_0)
            .unwrap_or_else(|error| panic!("head response 0 should deliver: {error}")),
        4
    );
    assert_eq!(&output_0, b"zero");
    assert_eq!(storage.block_in_header.read_index(), 3);
    assert_eq!(devices.freeze.pending_requests(), 0);
    assert_eq!(slot.snapshot().device_io_active, 0);
}

#[test]
fn live_block_poll_fails_closed_on_untracked_or_wrong_epoch_response_id() {
    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 100, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    let mut storage = DeviceRingStorage::new();
    let mut devices = LiveDeviceCallbackState::new(
        0,
        storage.block_pair(),
        storage.ninep_pair(),
        1,
        storage.accelerator_rings(),
    )
    .unwrap_or_else(|error| panic!("live devices should bind fixed rings: {error}"));

    devices
        .submit_block(&slot, 5, 0, 0, 0, 0, None, 4)
        .unwrap_or_else(|error| panic!("request 0 should submit: {error}"));
    devices
        .submit_block(&slot, 5, 0, 1, 0, 512, None, 4)
        .unwrap_or_else(|error| panic!("request 1 should submit: {error}"));

    let untracked = BlockResponse::new(BlockResponseStatus::Ok, 99, b"nope".to_vec())
        .encode()
        .unwrap_or_else(|error| panic!("untracked response should encode: {error}"));
    enqueue_response(
        &storage.block_in_header,
        &mut storage.block_in_entries,
        10,
        SLOT_BLK_IO as u32,
        99,
        &untracked,
    );
    let mut output = [0_u8; 4];
    assert!(matches!(
        devices.poll_block(&slot, 10, 0, 0, &mut output),
        Err(LiveDeviceCallbackError::Block {
            source: BlockIoError::UnexpectedResponse {
                expected_request_id: 0,
                actual_request_id: 99,
                ..
            }
        })
    ));
    assert_eq!(storage.block_in_header.read_index(), 0);

    // Replace head with matching request_id=1 under the wrong epoch (1, 1).
    let wrong_epoch = BlockResponse::with_identity(
        BlockResponseStatus::Ok,
        BlockRequestIdentity::new(1, 1),
        b"epch".to_vec(),
    )
    .encode()
    .unwrap_or_else(|error| panic!("wrong-epoch response should encode: {error}"));
    storage.block_in_entries[0] = FrameEntry::new(10, SLOT_BLK_IO as u32, 1, &wrong_epoch)
        .unwrap_or_else(|error| panic!("wrong-epoch frame should build: {error}"));
    assert!(matches!(
        devices.poll_block(&slot, 10, 0, 1, &mut output),
        Err(LiveDeviceCallbackError::Block {
            source: BlockIoError::UnexpectedResponse {
                expected_request_id: 1,
                actual_request_id: 1,
                ..
            }
        })
    ));
    assert_eq!(storage.block_in_header.read_index(), 0);
}

#[test]
fn live_block_poll_fails_closed_on_duplicate_response_for_in_flight_token() {
    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 100, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    let mut storage = DeviceRingStorage::new();
    let mut devices = LiveDeviceCallbackState::new(
        0,
        storage.block_pair(),
        storage.ninep_pair(),
        1,
        storage.accelerator_rings(),
    )
    .unwrap_or_else(|error| panic!("live devices should bind fixed rings: {error}"));

    devices
        .submit_block(&slot, 5, 0, 0, 0, 0, None, 4)
        .unwrap_or_else(|error| panic!("request 0 should submit: {error}"));
    devices
        .submit_block(&slot, 5, 0, 1, 0, 512, None, 4)
        .unwrap_or_else(|error| panic!("request 1 should submit: {error}"));

    let first_dup = BlockResponse::new(BlockResponseStatus::Ok, 1, b"one1".to_vec())
        .encode()
        .unwrap_or_else(|error| panic!("first response 1 should encode: {error}"));
    let second_dup = BlockResponse::new(BlockResponseStatus::Ok, 1, b"one2".to_vec())
        .encode()
        .unwrap_or_else(|error| panic!("duplicate response 1 should encode: {error}"));
    enqueue_response(
        &storage.block_in_header,
        &mut storage.block_in_entries,
        10,
        SLOT_BLK_IO as u32,
        1,
        &first_dup,
    );
    enqueue_response(
        &storage.block_in_header,
        &mut storage.block_in_entries,
        10,
        SLOT_BLK_IO as u32,
        1,
        &second_dup,
    );

    // Request 0 defers while tracked request 1 owns the head response.
    let mut output = [0_u8; 4];
    assert_eq!(
        devices
            .poll_block(&slot, 10, 0, 0, &mut output)
            .unwrap_or_else(|error| panic!("non-head poll 0 should defer: {error}")),
        QEMU_PLUGIN_BLOCK_POLL_PENDING
    );
    assert_eq!(storage.block_in_header.read_index(), 0);

    // Request 1 consumes its primary response, leaving the duplicate at head.
    let mut output_1 = [0_u8; 4];
    assert_eq!(
        devices
            .poll_block(&slot, 10, 0, 1, &mut output_1)
            .unwrap_or_else(|error| panic!("request 1 should consume primary response: {error}")),
        4
    );
    assert_eq!(&output_1, b"one1");
    assert_eq!(storage.block_in_header.read_index(), 1);

    // The duplicate primary response for completed request 1 is no longer tracked,
    // so request 0 fails closed with UnexpectedResponse without consuming it.
    assert!(matches!(
        devices.poll_block(&slot, 10, 0, 0, &mut output),
        Err(LiveDeviceCallbackError::Block {
            source: BlockIoError::UnexpectedResponse {
                expected_request_id: 0,
                actual_request_id: 1,
                ..
            }
        })
    ));
    assert_eq!(storage.block_in_header.read_index(), 1);
    assert!(devices.block_completed.is_empty());
    assert!(
        !devices
            .block_tokens
            .contains_key(&BlockRequestIdentity::new(0, 1))
    );
}

#[test]
fn live_block_poll_head_order_preserves_transport_event_and_history_ordering() {
    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 100, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    let mut storage = DeviceRingStorage::new();
    let mut devices = LiveDeviceCallbackState::new(
        0,
        storage.block_pair(),
        storage.ninep_pair(),
        1,
        storage.accelerator_rings(),
    )
    .unwrap_or_else(|error| panic!("live devices should bind fixed rings: {error}"));

    devices
        .submit_block(&slot, 5, 0, 0, 0, 0, None, 4)
        .unwrap_or_else(|error| panic!("request 0 should submit: {error}"));
    devices
        .submit_block(&slot, 5, 0, 1, 0, 512, None, 4)
        .unwrap_or_else(|error| panic!("request 1 should submit: {error}"));

    let resp_1 = BlockResponse::new(BlockResponseStatus::Ok, 1, b"one!".to_vec())
        .encode()
        .unwrap_or_else(|error| panic!("response 1 should encode: {error}"));
    let dup_event = BlockResponse::with_identity(
        BlockResponseStatus::DuplicateIgnored,
        BlockRequestIdentity::new(0, 1),
        Vec::new(),
    )
    .encode()
    .unwrap_or_else(|error| panic!("duplicate event should encode: {error}"));
    let resp_0 = BlockResponse::new(BlockResponseStatus::Ok, 0, b"zero".to_vec())
        .encode()
        .unwrap_or_else(|error| panic!("response 0 should encode: {error}"));
    for (seq, encoded) in [(1, &resp_1), (1, &dup_event), (0, &resp_0)] {
        enqueue_response(
            &storage.block_in_header,
            &mut storage.block_in_entries,
            10,
            SLOT_BLK_IO as u32,
            seq,
            encoded,
        );
    }

    // Request 0 defers while response 1 sits at the ring head.
    let mut output_0 = [0_u8; 4];
    assert_eq!(
        devices
            .poll_block(&slot, 10, 0, 0, &mut output_0)
            .unwrap_or_else(|error| panic!("poll 0 should defer behind head 1: {error}")),
        QEMU_PLUGIN_BLOCK_POLL_PENDING
    );
    assert_eq!(storage.block_in_header.read_index(), 0);

    // Request 1 consumes response 1 and records it in completed history.
    let mut output_1 = [0_u8; 4];
    assert_eq!(
        devices
            .poll_block(&slot, 10, 0, 1, &mut output_1)
            .unwrap_or_else(|error| panic!("head request 1 should complete: {error}")),
        4
    );
    assert_eq!(&output_1, b"one!");
    assert_eq!(storage.block_in_header.read_index(), 1);

    // Request 0 now pauses before the asynchronous duplicate transport event.
    assert_eq!(
        devices
            .poll_block(&slot, 10, 0, 0, &mut output_0)
            .unwrap_or_else(|error| panic!("poll should pause at transport event: {error}")),
        QEMU_PLUGIN_BLOCK_POLL_PENDING
    );
    assert_eq!(storage.block_in_header.read_index(), 1);

    // The transport event for request 1 validates because request 1 was recorded at dequeue.
    let mut event_output = [0_u8; QEMU_PLUGIN_BLOCK_EVENT_CAPACITY];
    assert!(
        devices
            .poll_block_event(&slot, 10, &mut event_output)
            .unwrap_or_else(|error| panic!("duplicate event should prepare: {error}"))
            > 0
    );
    devices
        .commit_block_event()
        .unwrap_or_else(|error| panic!("duplicate event should commit: {error}"));
    assert_eq!(storage.block_in_header.read_index(), 2);

    // Now request 0 completes cleanly and releases device_io_active.
    assert_eq!(
        devices
            .poll_block(&slot, 10, 0, 0, &mut output_0)
            .unwrap_or_else(|error| panic!(
                "request 0 should complete after event commit: {error}"
            )),
        4
    );
    assert_eq!(&output_0, b"zero");
    assert_eq!(devices.freeze.pending_requests(), 0);
    assert_eq!(slot.snapshot().device_io_active, 0);
}

#[test]
fn pipelined_block_request_freezes_max_advance_until_host_drains_outbound_ring() {
    use std::cell::Cell;

    thread_local! {
        static PIPELINED_ICOUNT_RAW: Cell<u64> = const { Cell::new(30) };
    }
    extern "C" fn pipelined_icount_raw() -> u64 {
        PIPELINED_ICOUNT_RAW.get()
    }

    PIPELINED_ICOUNT_RAW.set(30);
    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 50_000, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    let layout = RegionLayout::for_config(RegionConfig::new(1, 4))
        .unwrap_or_else(|error| panic!("test region layout should validate: {error}"));
    let header = RegionHeader::new(layout);
    let deadline = crate::ExactDeadlineReader::require(Some(test_deadline))
        .unwrap_or_else(|error| panic!("test deadline should bind: {error}"));
    let advance = crate::QueuedIdleAdvance::require(Some(test_advance))
        .unwrap_or_else(|error| panic!("test advance should bind: {error}"));
    let mut storage = DeviceRingStorage::new();
    let block = storage.block_pair();
    let ninep = storage.ninep_pair();
    let (teardown_sender, teardown_receiver) = std::sync::mpsc::channel();
    std::mem::forget(teardown_receiver);
    let state = LiveVcpuTimeCallbackState::new(
        pipelined_icount_raw,
        crate::runtime::live_callbacks::test_support::test_force_vcpu_exit,
        crate::runtime::live_callbacks::test_support::test_idle_wake_wait(),
        crate::runtime::live_callbacks::test_support::test_request_vmstop,
        crate::runtime::live_callbacks::test_support::test_preemption_injector(),
        1,
        0,
        deadline,
        advance,
        crate::runtime::live_callbacks::test_support::test_virtual_timer_witness(),
        Box::new(crate::runtime::live_callbacks::TestFaultCommandBridge::empty()),
        &header,
        &slot,
        Arc::new(LiveCallbackQuiescence::new()),
        LiveRuntimeTeardownRouter::new(teardown_sender),
    )
    .and_then(|state| state.attach_devices(0, block, ninep, 1, storage.accelerator_rings()))
    .unwrap_or_else(|error| panic!("test live state should attach devices: {error}"));

    // Submit Request A (write) at raw icount 30 (logical 1_500), then simulate
    // the host pinning d_A = 10_000 and dequeuing Request A from outbound ring.
    let write_data = [0x5a_u8; 4];
    state
        .block_submit(0, 0, 1, 0, Some(&write_data), write_data.len())
        .unwrap_or_else(|error| panic!("request A should submit: {error}"));
    assert_eq!(slot.snapshot().device_io_active, 1);
    assert_eq!(state.effective_device_completion_deadline_tick(), 0);
    assert_eq!(state.max_advance_icount(), Ok(30));

    let d_a: u64 = 10_000;
    slot.store_device_completion_deadline_tick(d_a);
    let dequeued_a = storage
        .block_out_header
        .dequeue(&storage.block_out_entries)
        .unwrap_or_else(|error| panic!("request A should dequeue: {error}"));
    assert!(dequeued_a.is_some());
    assert_eq!(storage.block_out_header.read_index(), 1);
    assert_eq!(storage.block_out_header.write_index(), 1);
    assert_eq!(state.effective_device_completion_deadline_tick(), d_a);
    assert_eq!(
        state.max_advance_icount(),
        Ok(d_a / crucible_qemu_shmem::TICKS_PER_INSTRUCTION)
    );

    // Advance guest to raw icount 40 (logical 2_000) and pipeline Request B
    // (flush) while Request A's deadline d_A is still non-zero in the slot.
    PIPELINED_ICOUNT_RAW.set(40);
    state
        .block_submit(0, 1, 2, 0, None, 0)
        .unwrap_or_else(|error| panic!("request B should submit: {error}"));
    assert_eq!(slot.snapshot().device_io_active, 1);
    assert_eq!(slot.device_completion_deadline_tick(), d_a);
    assert_eq!(storage.block_out_header.read_index(), 1);
    assert_eq!(storage.block_out_header.write_index(), 2);

    // Unconsumed frame in outbound ring must force effective deadline to 0 and
    // freeze max_advance_icount at current_icount (0 instructions advance).
    assert_eq!(state.effective_device_completion_deadline_tick(), 0);
    assert_eq!(state.max_advance_icount(), Ok(40));
    assert_eq!(state.exact_event_tick(), Ok(u64::MAX));

    // Host pins min(d_A, d_B) = 3_000 before advancing outbound read_index.
    let d_b: u64 = 3_000;
    slot.store_device_completion_deadline_tick(d_b);
    let dequeued_b = storage
        .block_out_header
        .dequeue(&storage.block_out_entries)
        .unwrap_or_else(|error| panic!("request B should dequeue: {error}"));
    assert!(dequeued_b.is_some());
    assert_eq!(storage.block_out_header.read_index(), 2);
    assert_eq!(storage.block_out_header.write_index(), 2);

    assert_eq!(state.effective_device_completion_deadline_tick(), d_b);
    assert_eq!(
        state.max_advance_icount(),
        Ok(d_b / crucible_qemu_shmem::TICKS_PER_INSTRUCTION)
    );
    assert_eq!(state.exact_event_tick(), Ok(d_b));
}

#[test]
fn block_submit_prefers_force_vcpu_tb_exit_and_falls_back_on_error() {
    use std::cell::Cell;

    thread_local! {
        static TB_EXIT_CALLS: Cell<usize> = const { Cell::new(0) };
        static TB_EXIT_STATUS: Cell<c_int> = const { Cell::new(0) };
        static FALLBACK_EXIT_CALLS: Cell<usize> = const { Cell::new(0) };
    }
    extern "C" fn stub_force_vcpu_tb_exit() -> c_int {
        TB_EXIT_CALLS.set(TB_EXIT_CALLS.get() + 1);
        TB_EXIT_STATUS.get()
    }
    extern "C" fn stub_force_vcpu_exit() {
        FALLBACK_EXIT_CALLS.set(FALLBACK_EXIT_CALLS.get() + 1);
    }

    TB_EXIT_CALLS.set(0);
    TB_EXIT_STATUS.set(0);
    FALLBACK_EXIT_CALLS.set(0);

    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 10_000, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    let layout = RegionLayout::for_config(RegionConfig::new(1, 4))
        .unwrap_or_else(|error| panic!("test region layout should validate: {error}"));
    let header = RegionHeader::new(layout);
    let deadline = crate::ExactDeadlineReader::require(Some(test_deadline))
        .unwrap_or_else(|error| panic!("test deadline should bind: {error}"));
    let advance = crate::QueuedIdleAdvance::require(Some(test_advance))
        .unwrap_or_else(|error| panic!("test advance should bind: {error}"));
    let mut storage = DeviceRingStorage::new();
    let block = storage.block_pair();
    let ninep = storage.ninep_pair();
    let (teardown_sender, teardown_receiver) = std::sync::mpsc::channel();
    std::mem::forget(teardown_receiver);
    let mut state = LiveVcpuTimeCallbackState::new(
        test_icount_raw,
        stub_force_vcpu_exit,
        crate::runtime::live_callbacks::test_support::test_idle_wake_wait(),
        crate::runtime::live_callbacks::test_support::test_request_vmstop,
        crate::runtime::live_callbacks::test_support::test_preemption_injector(),
        1,
        0,
        deadline,
        advance,
        crate::runtime::live_callbacks::test_support::test_virtual_timer_witness(),
        Box::new(crate::runtime::live_callbacks::TestFaultCommandBridge::empty()),
        &header,
        &slot,
        Arc::new(LiveCallbackQuiescence::new()),
        LiveRuntimeTeardownRouter::new(teardown_sender),
    )
    .and_then(|state| state.attach_devices(0, block, ninep, 1, storage.accelerator_rings()))
    .unwrap_or_else(|error| panic!("test live state should attach devices: {error}"))
    .with_force_vcpu_tb_exit(Some(stub_force_vcpu_tb_exit));

    // When `force_vcpu_tb_exit` succeeds (returns 0), do not call fallback.
    state
        .block_submit(0, 0, 2, 0, None, 0)
        .unwrap_or_else(|error| panic!("first block submit should succeed: {error}"));
    assert_eq!(TB_EXIT_CALLS.get(), 1);
    assert_eq!(FALLBACK_EXIT_CALLS.get(), 0);

    // When `force_vcpu_tb_exit` returns `-EINVAL` (e.g. main-loop coroutine
    // with `current_cpu == NULL`), fall back cleanly to `force_vcpu_exit`.
    TB_EXIT_STATUS.set(-libc::EINVAL);
    state
        .block_submit(0, 1, 2, 0, None, 0)
        .unwrap_or_else(|error| panic!("second block submit should succeed: {error}"));
    assert_eq!(TB_EXIT_CALLS.get(), 2);
    assert_eq!(FALLBACK_EXIT_CALLS.get(), 1);

    // When `force_vcpu_tb_exit` is absent (`None`), call `force_vcpu_exit`.
    state = state.with_force_vcpu_tb_exit(None);
    state
        .block_submit(0, 2, 2, 0, None, 0)
        .unwrap_or_else(|error| panic!("third block submit should succeed: {error}"));
    assert_eq!(TB_EXIT_CALLS.get(), 2);
    assert_eq!(FALLBACK_EXIT_CALLS.get(), 2);
}

#[test]
fn unconsumed_block_inbound_response_freezes_deadline_while_later_request_is_pinned() {
    use std::cell::Cell;

    thread_local! {
        static INBOUND_ICOUNT_RAW: Cell<u64> = const { Cell::new(30) };
    }
    extern "C" fn inbound_icount_raw() -> u64 {
        INBOUND_ICOUNT_RAW.get()
    }

    INBOUND_ICOUNT_RAW.set(30);
    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 50_000, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    let layout = RegionLayout::for_config(RegionConfig::new(1, 4))
        .unwrap_or_else(|error| panic!("test region layout should validate: {error}"));
    let header = RegionHeader::new(layout);
    let deadline = crate::ExactDeadlineReader::require(Some(test_deadline))
        .unwrap_or_else(|error| panic!("test deadline should bind: {error}"));
    let advance = crate::QueuedIdleAdvance::require(Some(test_advance))
        .unwrap_or_else(|error| panic!("test advance should bind: {error}"));
    let mut storage = DeviceRingStorage::new();
    let block = storage.block_pair();
    let ninep = storage.ninep_pair();
    let (teardown_sender, teardown_receiver) = std::sync::mpsc::channel();
    std::mem::forget(teardown_receiver);
    let state = LiveVcpuTimeCallbackState::new(
        inbound_icount_raw,
        crate::runtime::live_callbacks::test_support::test_force_vcpu_exit,
        crate::runtime::live_callbacks::test_support::test_idle_wake_wait(),
        crate::runtime::live_callbacks::test_support::test_request_vmstop,
        crate::runtime::live_callbacks::test_support::test_preemption_injector(),
        1,
        0,
        deadline,
        advance,
        crate::runtime::live_callbacks::test_support::test_virtual_timer_witness(),
        Box::new(crate::runtime::live_callbacks::TestFaultCommandBridge::empty()),
        &header,
        &slot,
        Arc::new(LiveCallbackQuiescence::new()),
        LiveRuntimeTeardownRouter::new(teardown_sender),
    )
    .and_then(|state| state.attach_devices(0, block, ninep, 1, storage.accelerator_rings()))
    .unwrap_or_else(|error| panic!("test live state should attach devices: {error}"));
    state
        .try_halted_vcpus()
        .unwrap_or_else(|error| panic!("halt tracker should be free: {error}"))
        .mark_halted(0)
        .unwrap_or_else(|error| panic!("vCPU 0 should halt: {error}"));

    // Submit two concurrent block reads at raw icount 30 (logical 1_500):
    // request 0 with later deadline D2 = 10_000 and request 1 with earlier D1 = 3_000.
    state
        .block_submit(0, 0, 0, 0, None, 4)
        .unwrap_or_else(|error| panic!("request 0 should submit: {error}"));
    state
        .block_submit(0, 1, 0, 4096, None, 4)
        .unwrap_or_else(|error| panic!("request 1 should submit: {error}"));
    let _req0 = storage
        .block_out_header
        .dequeue(&storage.block_out_entries)
        .unwrap_or_else(|error| panic!("request 0 should dequeue: {error}"));
    let _req1 = storage
        .block_out_header
        .dequeue(&storage.block_out_entries)
        .unwrap_or_else(|error| panic!("request 1 should dequeue: {error}"));

    // Advance virtual time to D1 = 3_000 (raw 60). Host pushes request 1's due
    // response onto `block_in_header` and overwrites slot deadline with D2 = 10_000.
    let d1: u64 = 3_000;
    let d2: u64 = 10_000;
    INBOUND_ICOUNT_RAW.set(d1 / crucible_qemu_shmem::TICKS_PER_INSTRUCTION);
    state
        .callback_current_icount()
        .unwrap_or_else(|error| panic!("clock sample at D1 should publish: {error}"));
    let resp1 = BlockResponse::new(BlockResponseStatus::Ok, 1, b"fast".to_vec())
        .encode()
        .unwrap_or_else(|error| panic!("response 1 should encode: {error}"));
    enqueue_response(
        &storage.block_in_header,
        &mut storage.block_in_entries,
        d1,
        SLOT_BLK_IO as u32,
        1,
        &resp1,
    );
    slot.store_device_completion_deadline_tick(d2);

    // Race A: while request 1's due response sits unconsumed in the inbound ring,
    // effective deadline must stay 0 so neither RR dispatch nor block wait can
    // advance virtual time to D2 before QEMU consumes D1.
    assert_eq!(slot.device_completion_deadline_tick(), d2);
    assert_eq!(state.effective_device_completion_deadline_tick(), 0);
    assert_eq!(
        state.max_advance_icount(),
        Ok(d1 / crucible_qemu_shmem::TICKS_PER_INSTRUCTION)
    );
    assert_eq!(state.exact_event_tick(), Ok(u64::MAX));
    state.on_block_wait(0).unwrap_or_else(|error| {
        panic!("block wait should defer while inbound has frames: {error}")
    });
    state.on_block_wait(1).unwrap_or_else(|error| {
        panic!("request 1 initial wait should defer before post-yield poll: {error}")
    });
    assert!(!state.idle_advance_is_pending());

    // Once QEMU consumes request 1 directly, the inbound ring empties and D2 becomes
    // visible for subsequent advancement.
    let mut out1 = [0_u8; 4];
    assert_eq!(
        state
            .block_poll(0, 1, &mut out1)
            .unwrap_or_else(|error| panic!("request 1 should complete: {error}")),
        4
    );
    assert_eq!(&out1, b"fast");
    assert_eq!(state.block_completed_pending.load(Ordering::Acquire), 0);
    assert_eq!(state.effective_device_completion_deadline_tick(), d2);
    assert_eq!(
        state.max_advance_icount(),
        Ok(d2 / crucible_qemu_shmem::TICKS_PER_INSTRUCTION)
    );
    assert_eq!(state.exact_event_tick(), Ok(d2));

    // Symmetric guard for an unconsumed 9p inbound response while D2 is pinned.
    enqueue_response(
        &storage.ninep_in_header,
        &mut storage.ninep_in_entries,
        d1,
        SLOT_9P_IO as u32,
        0,
        b"9p",
    );
    assert_eq!(state.effective_device_completion_deadline_tick(), 0);
    let _ninep = storage
        .ninep_in_header
        .dequeue(&storage.ninep_in_entries)
        .unwrap_or_else(|error| panic!("9p test frame should dequeue: {error}"));
    assert_eq!(state.effective_device_completion_deadline_tick(), d2);
}

#[test]
fn out_of_order_block_demux_holds_deadline_frozen_until_buffered_response_is_consumed() {
    use std::cell::Cell;

    thread_local! {
        static DEMUX_ICOUNT_RAW: Cell<u64> = const { Cell::new(30) };
    }
    extern "C" fn demux_icount_raw() -> u64 {
        DEMUX_ICOUNT_RAW.get()
    }

    DEMUX_ICOUNT_RAW.set(30);
    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 50_000, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    let layout = RegionLayout::for_config(RegionConfig::new(1, 4))
        .unwrap_or_else(|error| panic!("test region layout should validate: {error}"));
    let header = RegionHeader::new(layout);
    let deadline = crate::ExactDeadlineReader::require(Some(test_deadline))
        .unwrap_or_else(|error| panic!("test deadline should bind: {error}"));
    let advance = crate::QueuedIdleAdvance::require(Some(test_advance))
        .unwrap_or_else(|error| panic!("test advance should bind: {error}"));
    let mut storage = DeviceRingStorage::new();
    let block = storage.block_pair();
    let ninep = storage.ninep_pair();
    let (teardown_sender, teardown_receiver) = std::sync::mpsc::channel();
    std::mem::forget(teardown_receiver);
    let state = LiveVcpuTimeCallbackState::new(
        demux_icount_raw,
        crate::runtime::live_callbacks::test_support::test_force_vcpu_exit,
        crate::runtime::live_callbacks::test_support::test_idle_wake_wait(),
        crate::runtime::live_callbacks::test_support::test_request_vmstop,
        crate::runtime::live_callbacks::test_support::test_preemption_injector(),
        1,
        0,
        deadline,
        advance,
        crate::runtime::live_callbacks::test_support::test_virtual_timer_witness(),
        Box::new(crate::runtime::live_callbacks::TestFaultCommandBridge::empty()),
        &header,
        &slot,
        Arc::new(LiveCallbackQuiescence::new()),
        LiveRuntimeTeardownRouter::new(teardown_sender),
    )
    .and_then(|state| state.attach_devices(0, block, ninep, 1, storage.accelerator_rings()))
    .unwrap_or_else(|error| panic!("test live state should attach devices: {error}"));
    state
        .try_halted_vcpus()
        .unwrap_or_else(|error| panic!("halt tracker should be free: {error}"))
        .mark_halted(0)
        .unwrap_or_else(|error| panic!("vCPU 0 should halt: {error}"));

    // Submit request 0 (D2 = 10_000) and request 1 (D1 = 3_000), dequeue outbound.
    state
        .block_submit(0, 0, 0, 0, None, 4)
        .unwrap_or_else(|error| panic!("request 0 should submit: {error}"));
    state
        .block_submit(0, 1, 0, 4096, None, 4)
        .unwrap_or_else(|error| panic!("request 1 should submit: {error}"));
    let _req0 = storage
        .block_out_header
        .dequeue(&storage.block_out_entries)
        .unwrap_or_else(|error| panic!("request 0 should dequeue: {error}"));
    let _req1 = storage
        .block_out_header
        .dequeue(&storage.block_out_entries)
        .unwrap_or_else(|error| panic!("request 1 should dequeue: {error}"));

    // Consume the post-submit initial waits as QEMU's coroutine loop does
    // before parking both waiters on `pending_requests`.
    state
        .on_block_wait(0)
        .unwrap_or_else(|error| panic!("request 0 initial wait should defer: {error}"));
    state
        .on_block_wait(1)
        .unwrap_or_else(|error| panic!("request 1 initial wait should defer: {error}"));
    assert!(!state.idle_advance_is_pending());

    let d1: u64 = 3_000;
    let d2: u64 = 10_000;
    DEMUX_ICOUNT_RAW.set(d1 / crucible_qemu_shmem::TICKS_PER_INSTRUCTION);
    state
        .callback_current_icount()
        .unwrap_or_else(|error| panic!("clock sample at D1 should publish: {error}"));
    let resp1 = BlockResponse::new(BlockResponseStatus::Ok, 1, b"demx".to_vec())
        .encode()
        .unwrap_or_else(|error| panic!("response 1 should encode: {error}"));
    enqueue_response(
        &storage.block_in_header,
        &mut storage.block_in_entries,
        d1,
        SLOT_BLK_IO as u32,
        1,
        &resp1,
    );
    slot.store_device_completion_deadline_tick(d2);

    // Race B: Coroutine 0 wakes first (FIFO), sees request 1 at the inbound
    // ring head, and gets PENDING without dequeuing request 1.
    let mut out0 = [0_u8; 4];
    assert_eq!(
        state
            .block_poll(0, 0, &mut out0)
            .unwrap_or_else(|error| panic!("coroutine 0 poll should defer behind head 1: {error}")),
        QEMU_PLUGIN_BLOCK_POLL_PENDING
    );
    assert_eq!(storage.block_in_header.read_index(), 0);
    assert_eq!(storage.block_in_header.write_index(), 1);
    assert_eq!(state.block_completed_pending.load(Ordering::Acquire), 0);

    // Because request 1's response remains unconsumed in the inbound ring,
    // effective deadline stays 0 so Coroutine 0's `on_block_wait` cannot arm
    // an idle advance to D2 ahead of Coroutine 1.
    assert_eq!(state.effective_device_completion_deadline_tick(), 0);
    assert_eq!(
        state.max_advance_icount(),
        Ok(d1 / crucible_qemu_shmem::TICKS_PER_INSTRUCTION)
    );
    assert_eq!(state.exact_event_tick(), Ok(u64::MAX));
    state
        .on_block_wait(0)
        .unwrap_or_else(|error| panic!("coroutine 0 block wait must not arm D2: {error}"));
    assert!(!state.idle_advance_is_pending());

    // An undersized retry by Coroutine 1 must keep the response unconsumed and
    // leave the effective deadline frozen at 0.
    let mut short = [0_u8; 2];
    assert_eq!(
        state
            .block_poll(0, 1, &mut short)
            .unwrap_or_else(|error| panic!("short buffer retry should stay pending: {error}")),
        QEMU_PLUGIN_BLOCK_POLL_PENDING
    );
    assert_eq!(storage.block_in_header.read_index(), 0);
    assert_eq!(state.effective_device_completion_deadline_tick(), 0);

    // Coroutine 1 drains its head response directly, exposing D2, while halted
    // vCPUs are marked dispatchable so Coroutine 0 cannot jump over Coroutine 1's
    // completion IRQ at D1 before RR syncs.
    let mut out1 = [0_u8; 4];
    assert_eq!(
        state
            .block_poll(0, 1, &mut out1)
            .unwrap_or_else(|error| panic!("coroutine 1 should drain head response: {error}")),
        4
    );
    assert_eq!(&out1, b"demx");
    assert_eq!(storage.block_in_header.read_index(), 1);
    assert_eq!(state.block_completed_pending.load(Ordering::Acquire), 0);
    assert_eq!(state.effective_device_completion_deadline_tick(), d2);
    assert_eq!(state.exact_event_tick(), Ok(d2));

    state
        .on_block_wait(0)
        .unwrap_or_else(|error| panic!("coroutine 0 wait must defer until RR syncs: {error}"));
    assert!(!state.idle_advance_is_pending());

    // Once RR confirms vCPU 0 is parked again (either after handling D1's IRQ
    // and re-halting or observing no wake), Coroutine 0 can arm D2.
    state
        .try_halted_vcpus()
        .unwrap_or_else(|error| panic!("halt tracker should be free: {error}"))
        .mark_halted(0)
        .unwrap_or_else(|error| panic!("vCPU 0 should re-park: {error}"));
    state
        .on_block_wait(0)
        .unwrap_or_else(|error| panic!("coroutine 0 wait should now arm D2: {error}"));
    assert!(state.idle_advance_is_pending());
}

#[test]
fn block_submit_batch_defers_initial_wait_until_host_wake_exposes_earliest_deadline() {
    use std::cell::Cell;

    thread_local! {
        static BATCH_ICOUNT_RAW: Cell<u64> = const { Cell::new(30) };
        static BATCH_LAST_ADVANCE: Cell<i64> = const { Cell::new(-1) };
    }
    extern "C" fn batch_icount_raw() -> u64 {
        BATCH_ICOUNT_RAW.get()
    }
    extern "C" fn batch_advance(target_tick: i64) -> std::os::raw::c_int {
        BATCH_LAST_ADVANCE.set(target_tick);
        0
    }

    BATCH_ICOUNT_RAW.set(30);
    BATCH_LAST_ADVANCE.set(-1);
    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 50_000, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    let layout = RegionLayout::for_config(RegionConfig::new(1, 4))
        .unwrap_or_else(|error| panic!("test region layout should validate: {error}"));
    let header = RegionHeader::new(layout);
    let deadline = crate::ExactDeadlineReader::require(Some(test_deadline))
        .unwrap_or_else(|error| panic!("test deadline should bind: {error}"));
    let advance = crate::QueuedIdleAdvance::require(Some(batch_advance))
        .unwrap_or_else(|error| panic!("test advance should bind: {error}"));
    let mut storage = DeviceRingStorage::new();
    let block = storage.block_pair();
    let ninep = storage.ninep_pair();
    let (teardown_sender, teardown_receiver) = std::sync::mpsc::channel();
    std::mem::forget(teardown_receiver);
    let state = LiveVcpuTimeCallbackState::new(
        batch_icount_raw,
        crate::runtime::live_callbacks::test_support::test_force_vcpu_exit,
        crate::runtime::live_callbacks::test_support::test_idle_wake_wait(),
        crate::runtime::live_callbacks::test_support::test_request_vmstop,
        crate::runtime::live_callbacks::test_support::test_preemption_injector(),
        1,
        0,
        deadline,
        advance,
        crate::runtime::live_callbacks::test_support::test_virtual_timer_witness(),
        Box::new(crate::runtime::live_callbacks::TestFaultCommandBridge::empty()),
        &header,
        &slot,
        Arc::new(LiveCallbackQuiescence::new()),
        LiveRuntimeTeardownRouter::new(teardown_sender),
    )
    .and_then(|state| state.attach_devices(0, block, ninep, 1, storage.accelerator_rings()))
    .unwrap_or_else(|error| panic!("test live state should attach devices: {error}"));
    state
        .try_halted_vcpus()
        .unwrap_or_else(|error| panic!("halt tracker should be free: {error}"))
        .mark_halted(0)
        .unwrap_or_else(|error| panic!("vCPU 0 should halt: {error}"));

    let d2: u64 = 15_596;
    let d1: u64 = 12_524;

    // Submit req0 (4096B -> D2) while all vCPUs are already halted.
    // Even if the host drains req0 and publishes D2 before req0's synchronous
    // initial `on_block_wait(0)` runs, that initial wait MUST defer so the
    // submission loop can enqueue req1 (1024B -> D1) before any jump is armed.
    state
        .block_submit(0, 0, 0, 0, None, 4096)
        .unwrap_or_else(|error| panic!("request 0 should submit: {error}"));
    let _req0 = storage
        .block_out_header
        .dequeue(&storage.block_out_entries)
        .unwrap_or_else(|error| panic!("request 0 should dequeue: {error}"));
    slot.store_device_completion_deadline_tick(d2);

    state
        .on_block_wait(0)
        .unwrap_or_else(|error| panic!("initial synchronous block wait should defer: {error}"));
    assert!(!state.idle_advance_is_pending());
    assert_eq!(BATCH_LAST_ADVANCE.get(), -1);

    // Submission loop now enqueues req1 (1024B -> D1); its initial wait defers too.
    state
        .block_submit(0, 1, 0, 4096, None, 1024)
        .unwrap_or_else(|error| panic!("request 1 should submit: {error}"));
    state
        .on_block_wait(1)
        .unwrap_or_else(|error| panic!("request 1 initial wait should defer: {error}"));
    assert!(!state.idle_advance_is_pending());

    // Host drains req1 and tightens the slot deadline to min(D1, D2) = D1, then
    // rings wake_fd. The resumed coroutine's second `on_block_wait(0)` arms D1.
    let _req1 = storage
        .block_out_header
        .dequeue(&storage.block_out_entries)
        .unwrap_or_else(|error| panic!("request 1 should dequeue: {error}"));
    slot.store_device_completion_deadline_tick(d1);

    state
        .on_block_wait(0)
        .unwrap_or_else(|error| panic!("post-wake block wait should arm D1: {error}"));
    assert!(state.idle_advance_is_pending());
    assert_eq!(BATCH_LAST_ADVANCE.get(), d1 as i64);
}

#[test]
fn block_poll_completion_marks_halted_vcpus_dispatchable_and_clears_initial_wait() {
    use std::cell::Cell;

    thread_local! {
        static POLL_ICOUNT_RAW: Cell<u64> = const { Cell::new(30) };
        static POLL_LAST_ADVANCE: Cell<i64> = const { Cell::new(-1) };
    }
    extern "C" fn poll_icount_raw() -> u64 {
        POLL_ICOUNT_RAW.get()
    }
    extern "C" fn poll_advance(target_tick: i64) -> std::os::raw::c_int {
        POLL_LAST_ADVANCE.set(target_tick);
        0
    }

    POLL_ICOUNT_RAW.set(30);
    POLL_LAST_ADVANCE.set(-1);
    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 50_000, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    let layout = RegionLayout::for_config(RegionConfig::new(1, 4))
        .unwrap_or_else(|error| panic!("test region layout should validate: {error}"));
    let header = RegionHeader::new(layout);
    let deadline = crate::ExactDeadlineReader::require(Some(test_deadline))
        .unwrap_or_else(|error| panic!("test deadline should bind: {error}"));
    let advance = crate::QueuedIdleAdvance::require(Some(poll_advance))
        .unwrap_or_else(|error| panic!("test advance should bind: {error}"));
    let mut storage = DeviceRingStorage::new();
    let block = storage.block_pair();
    let ninep = storage.ninep_pair();
    let (teardown_sender, teardown_receiver) = std::sync::mpsc::channel();
    std::mem::forget(teardown_receiver);
    let state = LiveVcpuTimeCallbackState::new(
        poll_icount_raw,
        crate::runtime::live_callbacks::test_support::test_force_vcpu_exit,
        crate::runtime::live_callbacks::test_support::test_idle_wake_wait(),
        crate::runtime::live_callbacks::test_support::test_request_vmstop,
        crate::runtime::live_callbacks::test_support::test_preemption_injector(),
        1,
        0,
        deadline,
        advance,
        crate::runtime::live_callbacks::test_support::test_virtual_timer_witness(),
        Box::new(crate::runtime::live_callbacks::TestFaultCommandBridge::empty()),
        &header,
        &slot,
        Arc::new(LiveCallbackQuiescence::new()),
        LiveRuntimeTeardownRouter::new(teardown_sender),
    )
    .and_then(|state| state.attach_devices(0, block, ninep, 1, storage.accelerator_rings()))
    .unwrap_or_else(|error| panic!("test live state should attach devices: {error}"));
    state
        .try_halted_vcpus()
        .unwrap_or_else(|error| panic!("halt tracker should be free: {error}"))
        .mark_halted(0)
        .unwrap_or_else(|error| panic!("vCPU 0 should halt: {error}"));

    // Submit req0 (D1 = 3_000) and req1 (D2 = 10_000).
    state
        .block_submit(0, 0, 0, 0, None, 4)
        .unwrap_or_else(|error| panic!("request 0 should submit: {error}"));
    state
        .on_block_wait(0)
        .unwrap_or_else(|error| panic!("request 0 initial wait should defer: {error}"));
    state
        .block_submit(0, 1, 0, 4096, None, 4)
        .unwrap_or_else(|error| panic!("request 1 should submit: {error}"));
    state
        .on_block_wait(1)
        .unwrap_or_else(|error| panic!("request 1 initial wait should defer: {error}"));
    let _req0 = storage
        .block_out_header
        .dequeue(&storage.block_out_entries)
        .unwrap_or_else(|error| panic!("request 0 should dequeue: {error}"));
    let _req1 = storage
        .block_out_header
        .dequeue(&storage.block_out_entries)
        .unwrap_or_else(|error| panic!("request 1 should dequeue: {error}"));

    // At D1, req0 completes directly on the first coroutine entered by
    // `crucible_shmem_wake`, emptying the inbound ring while D2 is in the slot.
    let d1: u64 = 3_000;
    let d2: u64 = 10_000;
    POLL_ICOUNT_RAW.set(d1 / crucible_qemu_shmem::TICKS_PER_INSTRUCTION);
    state
        .callback_current_icount()
        .unwrap_or_else(|error| panic!("clock sample at D1 should publish: {error}"));
    let resp0 = BlockResponse::new(BlockResponseStatus::Ok, 0, b"done".to_vec())
        .encode()
        .unwrap_or_else(|error| panic!("response 0 should encode: {error}"));
    enqueue_response(
        &storage.block_in_header,
        &mut storage.block_in_entries,
        d1,
        SLOT_BLK_IO as u32,
        0,
        &resp0,
    );
    slot.store_device_completion_deadline_tick(d2);

    let mut out0 = [0_u8; 4];
    assert_eq!(
        state
            .block_poll(0, 0, &mut out0)
            .unwrap_or_else(|error| panic!("request 0 should complete: {error}")),
        4
    );
    assert_eq!(&out0, b"done");

    // In the same `qemu_co_enter_all` pass (before RR fires `on_vcpu_resume`
    // for req0's VirtIO IRQ), req1 calls `on_block_wait(1)` and MUST NOT arm D2.
    state
        .on_block_wait(1)
        .unwrap_or_else(|error| panic!("sibling wait must defer after completion: {error}"));
    assert!(!state.idle_advance_is_pending());
    assert_eq!(POLL_LAST_ADVANCE.get(), -1);

    // Once RR re-parks vCPU 0, req1's wake-driven wait arms D2 cleanly.
    state
        .try_halted_vcpus()
        .unwrap_or_else(|error| panic!("halt tracker should be free: {error}"))
        .mark_halted(0)
        .unwrap_or_else(|error| panic!("vCPU 0 should re-park: {error}"));
    state
        .on_block_wait(1)
        .unwrap_or_else(|error| panic!("sibling wait should arm D2 after RR re-park: {error}"));
    assert!(state.idle_advance_is_pending());
    assert_eq!(POLL_LAST_ADVANCE.get(), d2 as i64);

    // Verify pre-yield `block_poll` defers even when a due zero-latency response
    // is already sitting in the inbound ring, so multi-chunk coroutines always
    // yield through `on_block_wait` before submitting a follow-up chunk ahead of
    // batch siblings.
    state
        .complete_idle_advance(crate::TimeAdvanceCompletion::from_qemu(0, d2 as i64))
        .unwrap_or_else(|error| panic!("idle advance to D2 should commit: {error}"));
    state
        .block_submit(0, 2, 0, 8192, None, 4)
        .unwrap_or_else(|error| panic!("request 2 should submit: {error}"));
    let _req2 = storage
        .block_out_header
        .dequeue(&storage.block_out_entries)
        .unwrap_or_else(|error| panic!("request 2 should dequeue: {error}"));
    let resp2 = BlockResponse::new(BlockResponseStatus::Ok, 2, b"sync".to_vec())
        .encode()
        .unwrap_or_else(|error| panic!("response 2 should encode: {error}"));
    enqueue_response(
        &storage.block_in_header,
        &mut storage.block_in_entries,
        d2,
        SLOT_BLK_IO as u32,
        2,
        &resp2,
    );
    let mut out2 = [0_u8; 4];
    assert_eq!(
        state
            .block_poll(0, 2, &mut out2)
            .unwrap_or_else(|error| panic!("pre-yield poll must defer: {error}")),
        QEMU_PLUGIN_BLOCK_POLL_PENDING
    );
    assert!(
        state
            .block_initial_wait_pending
            .try_lock()
            .unwrap_or_else(|error| panic!("initial-wait lock should be free: {error}"))
            .contains(&2)
    );
    state
        .on_block_wait(2)
        .unwrap_or_else(|error| panic!("request 2 initial wait should clear marker: {error}"));
    assert_eq!(
        state
            .block_poll(0, 2, &mut out2)
            .unwrap_or_else(|error| panic!("post-yield poll should complete request 2: {error}")),
        4
    );
    assert_eq!(&out2, b"sync");
    assert!(
        state
            .block_initial_wait_pending
            .lock()
            .unwrap_or_else(|error| panic!("initial-wait lock should be free: {error}"))
            .is_empty()
    );
}

#[test]
fn split_wake_three_vs_two_chunks_preserves_submission_order_under_inverted_coqueue() {
    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 100, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    let mut storage = DeviceRingStorage::new();
    let mut devices = LiveDeviceCallbackState::new(
        0,
        storage.block_pair(),
        storage.ninep_pair(),
        1,
        storage.accelerator_rings(),
    )
    .unwrap_or_else(|error| panic!("live devices should bind fixed rings: {error}"));

    let mut next_request_id: u32 = 0;
    let mut submitted_chunks: Vec<(&'static str, u32, u64)> = Vec::new();
    let submit_chunk = |devices: &mut LiveDeviceCallbackState,
                        storage: &DeviceRingStorage,
                        next_request_id: &mut u32,
                        submitted_chunks: &mut Vec<(&'static str, u32, u64)>,
                        label: &'static str,
                        icount: u64,
                        offset: u64|
     -> u32 {
        let request_id = *next_request_id;
        *next_request_id += 1;
        devices
            .submit_block(&slot, icount, 0, request_id, 0, offset, None, 4)
            .unwrap_or_else(|error| panic!("{label} chunk {request_id} should submit: {error}"));
        let frame = storage
            .block_out_header
            .dequeue(&storage.block_out_entries)
            .unwrap_or_else(|error| panic!("{label} outbound should dequeue: {error}"));
        assert!(frame.is_some());
        submitted_chunks.push((label, request_id, offset));
        request_id
    };

    // Coroutine A has 3 chunks (offsets 0, 4096, 8192); Coroutine B has 2 chunks
    // (offsets 16384, 20480). Both submit chunk 1 and park as [A(0), B(1)].
    let a1 = submit_chunk(
        &mut devices,
        &storage,
        &mut next_request_id,
        &mut submitted_chunks,
        "A1",
        5,
        0,
    );
    let b1 = submit_chunk(
        &mut devices,
        &storage,
        &mut next_request_id,
        &mut submitted_chunks,
        "B1",
        5,
        16384,
    );

    // Split wake at icount 10 delivers only A1(0). Entering [A(0), B(1)] lets A
    // complete A1, submit A2(2), and re-park ahead of B(1), inverting QEMU's
    // `pending_requests` CoQueue to [A(2), B(1)].
    let resp_a1 = BlockResponse::new(BlockResponseStatus::Ok, a1, b"a1!!".to_vec())
        .encode()
        .unwrap_or_else(|error| panic!("A1 response should encode: {error}"));
    enqueue_response(
        &storage.block_in_header,
        &mut storage.block_in_entries,
        10,
        SLOT_BLK_IO as u32,
        a1,
        &resp_a1,
    );

    let mut out = [0_u8; 4];
    assert_eq!(
        devices
            .poll_block(&slot, 10, 0, a1, &mut out)
            .unwrap_or_else(|error| panic!("A1 should complete: {error}")),
        4
    );
    assert_eq!(&out, b"a1!!");
    let a2 = submit_chunk(
        &mut devices,
        &storage,
        &mut next_request_id,
        &mut submitted_chunks,
        "A2",
        10,
        4096,
    );
    assert_eq!(
        devices
            .poll_block(&slot, 10, 0, b1, &mut out)
            .unwrap_or_else(|error| panic!("B1 should stay pending during split wake: {error}")),
        QEMU_PLUGIN_BLOCK_POLL_PENDING
    );

    // At icount 20, the host publishes inbound_ring = [B1(1), A2(2)] while
    // QEMU's CoQueue is inverted as [A(2), B(1)].
    for (request_id, payload) in [(b1, b"b1!!"), (a2, b"a2!!")] {
        let encoded = BlockResponse::new(BlockResponseStatus::Ok, request_id, payload.to_vec())
            .encode()
            .unwrap_or_else(|error| panic!("response {request_id} should encode: {error}"));
        enqueue_response(
            &storage.block_in_header,
            &mut storage.block_in_entries,
            20,
            SLOT_BLK_IO as u32,
            request_id,
            &encoded,
        );
    }

    // Wake pass 1 enters [A(2), B(1)]: A(2) MUST defer behind head B1(1) instead
    // of skipping ahead to submit A3 before B submits B2.
    assert_eq!(
        devices
            .poll_block(&slot, 20, 0, a2, &mut out)
            .unwrap_or_else(|error| panic!("A2 must defer behind head B1: {error}")),
        QEMU_PLUGIN_BLOCK_POLL_PENDING
    );
    assert_eq!(
        devices
            .poll_block(&slot, 20, 0, b1, &mut out)
            .unwrap_or_else(|error| panic!("B1 should consume ring head first: {error}")),
        4
    );
    assert_eq!(&out, b"b1!!");
    let b2 = submit_chunk(
        &mut devices,
        &storage,
        &mut next_request_id,
        &mut submitted_chunks,
        "B2",
        20,
        20480,
    );

    // Wake pass 2 re-enters A(2): A2 is now at ring head and submits A3 AFTER B2.
    assert_eq!(
        devices
            .poll_block(&slot, 20, 0, a2, &mut out)
            .unwrap_or_else(|error| panic!("A2 should complete after B1 drains: {error}")),
        4
    );
    assert_eq!(&out, b"a2!!");
    let a3 = submit_chunk(
        &mut devices,
        &storage,
        &mut next_request_id,
        &mut submitted_chunks,
        "A3",
        20,
        8192,
    );

    assert_eq!(
        submitted_chunks,
        vec![
            ("A1", 0, 0),
            ("B1", 1, 16384),
            ("A2", 2, 4096),
            ("B2", 3, 20480),
            ("A3", 4, 8192),
        ]
    );

    // Drain B2 and A3 to verify clean quiescence.
    for (request_id, payload) in [(b2, b"b2!!"), (a3, b"a3!!")] {
        let encoded = BlockResponse::new(BlockResponseStatus::Ok, request_id, payload.to_vec())
            .encode()
            .unwrap_or_else(|error| panic!("response {request_id} should encode: {error}"));
        enqueue_response(
            &storage.block_in_header,
            &mut storage.block_in_entries,
            30,
            SLOT_BLK_IO as u32,
            request_id,
            &encoded,
        );
        assert_eq!(
            devices
                .poll_block(&slot, 30, 0, request_id, &mut out)
                .unwrap_or_else(|error| panic!(
                    "final chunk {request_id} should complete: {error}"
                )),
            4
        );
        assert_eq!(&out, payload);
    }
    assert_eq!(devices.freeze.pending_requests(), 0);
    assert_eq!(slot.snapshot().device_io_active, 0);
}

#[test]
fn split_wake_two_vs_one_chunk_preserves_virtqueue_completion_order_under_inverted_coqueue() {
    let slot = NodeSlot::new(KIND_VM);
    let ceiling = authorize_advance_ceiling(0, 100, None)
        .unwrap_or_else(|error| panic!("test ceiling should authorize: {error}"));
    slot.publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    let mut storage = DeviceRingStorage::new();
    let mut devices = LiveDeviceCallbackState::new(
        0,
        storage.block_pair(),
        storage.ninep_pair(),
        1,
        storage.accelerator_rings(),
    )
    .unwrap_or_else(|error| panic!("live devices should bind fixed rings: {error}"));

    // Coroutine A has 2 chunks (A1=0, A2=2); Coroutine B has 1 chunk (B1=1).
    devices
        .submit_block(&slot, 5, 0, 0, 0, 0, None, 4)
        .unwrap_or_else(|error| panic!("A1 should submit: {error}"));
    devices
        .submit_block(&slot, 5, 0, 1, 0, 16384, None, 4)
        .unwrap_or_else(|error| panic!("B1 should submit: {error}"));
    for _ in 0..2 {
        let frame = storage
            .block_out_header
            .dequeue(&storage.block_out_entries)
            .unwrap_or_else(|error| panic!("outbound chunk should dequeue: {error}"));
        assert!(frame.is_some());
    }

    // Split wake delivers A1(0): A submits A2(2) and re-parks ahead of B(1),
    // inverting QEMU's CoQueue to [A(2), B(1)].
    let resp_a1 = BlockResponse::new(BlockResponseStatus::Ok, 0, b"a1!!".to_vec())
        .encode()
        .unwrap_or_else(|error| panic!("A1 response should encode: {error}"));
    enqueue_response(
        &storage.block_in_header,
        &mut storage.block_in_entries,
        10,
        SLOT_BLK_IO as u32,
        0,
        &resp_a1,
    );
    let mut out = [0_u8; 4];
    assert_eq!(
        devices
            .poll_block(&slot, 10, 0, 0, &mut out)
            .unwrap_or_else(|error| panic!("A1 should complete: {error}")),
        4
    );
    devices
        .submit_block(&slot, 10, 0, 2, 0, 4096, None, 4)
        .unwrap_or_else(|error| panic!("A2 should submit: {error}"));
    let frame = storage
        .block_out_header
        .dequeue(&storage.block_out_entries)
        .unwrap_or_else(|error| panic!("A2 outbound should dequeue: {error}"));
    assert!(frame.is_some());
    assert_eq!(
        devices
            .poll_block(&slot, 10, 0, 1, &mut out)
            .unwrap_or_else(|error| panic!("B1 should stay pending: {error}")),
        QEMU_PLUGIN_BLOCK_POLL_PENDING
    );

    // At icount 20, inbound_ring = [B1(1), A2(2)] while CoQueue = [A(2), B(1)].
    for (request_id, payload) in [(1_u32, b"b1!!"), (2_u32, b"a2!!")] {
        let encoded = BlockResponse::new(BlockResponseStatus::Ok, request_id, payload.to_vec())
            .encode()
            .unwrap_or_else(|error| panic!("response {request_id} should encode: {error}"));
        enqueue_response(
            &storage.block_in_header,
            &mut storage.block_in_entries,
            20,
            SLOT_BLK_IO as u32,
            request_id,
            &encoded,
        );
    }

    // Simulate fixpoint wake passes over the inverted CoQueue [A(2), B(1)] and
    // record the resulting virtio `vring_used` push order.
    let mut pending_coqueue: Vec<(&'static str, u32)> = vec![("A", 2), ("B", 1)];
    let mut virtqueue_push_order: Vec<(&'static str, u32)> = Vec::new();
    let mut wake_passes = 0_usize;

    loop {
        wake_passes += 1;
        let mut next_coqueue = Vec::new();
        let mut consumed_in_pass = 0_usize;
        for (coroutine, request_id) in pending_coqueue {
            let status = devices
                .poll_block(&slot, 20, 0, request_id, &mut out)
                .unwrap_or_else(|error| panic!("{coroutine}({request_id}) poll failed: {error}"));
            if status == QEMU_PLUGIN_BLOCK_POLL_PENDING {
                next_coqueue.push((coroutine, request_id));
            } else {
                assert_eq!(status, 4);
                consumed_in_pass += 1;
                virtqueue_push_order.push((coroutine, request_id));
            }
        }
        pending_coqueue = next_coqueue;
        if consumed_in_pass == 0 || pending_coqueue.is_empty() {
            break;
        }
    }

    // Pass 1 delivers B(1) while deferring A(2); Pass 2 delivers A(2).
    // Guest `vring_used` order strictly matches `inbound_ring` head order [B, A].
    assert_eq!(wake_passes, 2);
    assert!(pending_coqueue.is_empty());
    assert_eq!(virtqueue_push_order, vec![("B", 1), ("A", 2)]);
    assert_eq!(devices.freeze.pending_requests(), 0);
    assert_eq!(slot.snapshot().device_io_active, 0);
}
