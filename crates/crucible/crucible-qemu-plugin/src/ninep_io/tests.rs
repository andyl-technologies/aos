//! Unit tests for deterministic 9p shmem I/O and wire parsing.

use super::*;

use crucible_qemu_shmem::{
    KIND_VM, MAX_FRAME_DATA, RegionConfig, RegionLayout, ReservedExecutorSlot,
};

#[test]
fn inbound_head_custody_follows_the_original_request_and_read_frontier() {
    let slot = NodeSlot::new(KIND_VM);
    let mut freeze = PluginDeviceIoFreeze::new();
    let ninep = PluginNinePIo::new(2, 10, 11);
    start_burst(&ninep, &mut freeze, &slot);

    let outbound_header = RingHeader::new();
    let mut outbound_entries = empty_entries(4);
    let mut outbound = outbound_ring(10, 2, &outbound_header, &mut outbound_entries);
    let first = submit_raw(&ninep, &mut freeze, &slot, &mut outbound, 70).into_token();
    let second = submit_raw(&ninep, &mut freeze, &slot, &mut outbound, 70).into_token();
    let other_owner = PluginNinePIo::new(2, 10, 11);
    let copied_request_id =
        submit_raw(&other_owner, &mut freeze, &slot, &mut outbound, 70).into_token();
    assert_eq!(copied_request_id.request_id(), first.request_id());

    let inbound_header = RingHeader::new();
    let mut inbound_entries = empty_entries(4);
    enqueue(
        &inbound_header,
        &mut inbound_entries,
        response_frame(80, first.request_id(), b"Rfirst"),
    );
    enqueue(
        &inbound_header,
        &mut inbound_entries,
        response_frame(80, second.request_id(), b"Rsecond"),
    );
    let inbound = inbound_ring(11, 2, &inbound_header, &inbound_entries);

    let observed = ninep
        .observe_inbound_head(&freeze, &inbound, &first)
        .unwrap_or_else(|error| panic!("original inbound head should be readable: {error}"))
        .unwrap_or_else(|| panic!("first request owns the physical head"));
    assert_eq!(observed.ring_index(), 11);
    assert_eq!(observed.ring_generation(), 1);
    assert_eq!(observed.read_index(), 0);
    assert_eq!(observed.delivery_key().seq, first.request_id());
    let unregistered =
        NinePInboundRing::new(11, NINEP_IO_SLOT_U32, 2, &inbound_header, &inbound_entries);
    assert!(
        ninep
            .observe_inbound_head(&freeze, &unregistered, &first)
            .unwrap_or_else(|error| panic!(
                "unregistered ring view should be a factual refusal: {error}"
            ))
            .is_none()
    );
    assert!(
        ninep
            .inbound_head_current(&freeze, &inbound, &first, &observed)
            .unwrap_or_else(|error| panic!(
                "original head currentness should be readable: {error}"
            ))
    );
    assert!(
        ninep
            .observe_inbound_head(&freeze, &inbound, &second)
            .unwrap_or_else(|error| panic!("second request should be readable: {error}"))
            .is_none()
    );
    assert!(
        ninep
            .observe_inbound_head(&freeze, &inbound, &copied_request_id)
            .unwrap_or_else(|error| panic!("foreign token must be a factual refusal: {error}"))
            .is_none()
    );

    PluginShmemOrdering::dequeue_inbound_frame(&inbound_header, &inbound_entries)
        .unwrap_or_else(|error| panic!("physical dequeue should succeed: {error}"))
        .unwrap_or_else(|| panic!("first response should be present"));
    assert!(
        !ninep
            .inbound_head_current(&freeze, &inbound, &first, &observed)
            .unwrap_or_else(|error| panic!("moved head should be a factual refusal: {error}"))
    );
    assert!(
        ninep
            .observe_inbound_head(&freeze, &inbound, &second)
            .unwrap_or_else(|error| panic!(
                "second original request should still be readable: {error}"
            ))
            .is_some()
    );
}

#[test]
fn ninep_io_state_binds_reserved_9p_rings() {
    let layout = layout();
    let (outbound, inbound) = ninep_rings(layout, 1);
    let ninep = match PluginNinePIo::from_directed_rings(1, outbound, inbound) {
        Ok(ninep) => ninep,
        Err(error) => panic!("9p rings should bind: {error}"),
    };

    assert_eq!(ninep.vm_slot(), 1);
    assert_eq!(ninep.ninep_slot(), NINEP_IO_SLOT_U32);
    assert_eq!(ninep.outbound_ring_index(), outbound.index);
    assert_eq!(ninep.inbound_ring_index(), inbound.index);
    assert_eq!(ninep.next_request_id(), 0);

    let wrong = DirectedRing {
        index: outbound.index,
        src_slot: 1,
        dst_slot: ReservedExecutorSlot::BlockIo.slot() as u32,
    };
    assert_eq!(
        match PluginNinePIo::from_directed_rings(1, wrong, inbound) {
            Ok(_) => panic!("wrong 9p outbound ring should be rejected"),
            Err(error) => error,
        },
        NinePIoError::WrongOutboundRing {
            expected_src_slot: 1,
            expected_dst_slot: NINEP_IO_SLOT_U32,
            expected_ring_index: None,
            actual_src_slot: 1,
            actual_dst_slot: ReservedExecutorSlot::BlockIo.slot() as u32,
            actual_ring_index: outbound.index,
        }
    );
}

#[test]
fn ninep_submit_requires_active_burst() {
    let slot = NodeSlot::new(KIND_VM);
    let mut freeze = PluginDeviceIoFreeze::new();
    let ninep = PluginNinePIo::new(2, 10, 11);
    let header = RingHeader::new();
    let mut entries = empty_entries(4);
    let mut ring = outbound_ring(10, 2, &header, &mut entries);

    assert_eq!(
        ninep.submit_request(
            &mut freeze,
            &slot,
            &mut ring,
            77,
            &NinePRequest::new(b"Twalk".to_vec()),
        ),
        Err(NinePIoError::SubmitOutsideBurst)
    );
    assert_eq!(freeze.pending_requests(), 0);
    assert_eq!(slot.snapshot().device_io_active, 0);
    assert_eq!(header.write_index(), 0);
}

#[test]
fn ninep_submit_encodes_raw_message_stamps_icount_and_holds_burst() {
    let slot = NodeSlot::new(KIND_VM);
    let mut freeze = PluginDeviceIoFreeze::new();
    let ninep = PluginNinePIo::new(2, 10, 11);
    let header = RingHeader::new();
    let mut entries = empty_entries(4);
    let mut ring = outbound_ring(10, 2, &header, &mut entries);
    start_burst(&ninep, &mut freeze, &slot);

    let submit = match handle_9p_submit_callback(
        &ninep,
        &mut freeze,
        &slot,
        &mut ring,
        77,
        &NinePRequest::new(b"Tread".to_vec()),
    ) {
        Ok(submit) => submit,
        Err(error) => panic!("9p submit should enqueue: {error}"),
    };

    assert_eq!(submit.ring_index(), 10);
    assert_eq!(submit.submit_icount(), 77);
    assert_eq!(submit.request_id(), 0);
    assert_eq!(submit.payload_len(), 5);
    assert_eq!(ninep.next_request_id(), 1);
    assert_eq!(freeze.pending_requests(), 1);
    assert!(freeze.burst_active());
    assert_eq!(slot.snapshot().device_io_active, 1);
    assert_eq!(header.write_index(), 1);
    assert_frame(&ring.entries[0], 77, 2, 0);
    assert_eq!(ring.entries[0].payload(), Ok(&b"Tread"[..]));
}

#[test]
fn ninep_io_restore_next_request_id_continues_exact_sequence() {
    let layout = layout();
    let (outbound_desc, inbound_desc) = ninep_rings(layout, 1);
    let ninep =
        PluginNinePIo::from_directed_rings_with_next_request_id(1, outbound_desc, inbound_desc, 7)
            .unwrap_or_else(|error| panic!("9p rings should bind with restored id: {error}"));
    assert_eq!(ninep.next_request_id(), 7);

    ninep.restore_next_request_id(11);
    assert_eq!(ninep.next_request_id(), 11);
    ninep.restore_next_request_id(7);
    assert_eq!(ninep.next_request_id(), 7);

    let slot = NodeSlot::new(KIND_VM);
    let mut freeze = PluginDeviceIoFreeze::new();
    let header = RingHeader::new();
    let mut entries = empty_entries(4);
    let mut ring = outbound_ring(outbound_desc.index, 1, &header, &mut entries);
    start_burst(&ninep, &mut freeze, &slot);

    let submit = handle_9p_submit_callback(
        &ninep,
        &mut freeze,
        &slot,
        &mut ring,
        77,
        &NinePRequest::new(b"Tgetattr".to_vec()),
    )
    .unwrap_or_else(|error| panic!("restored 9p submit should enqueue: {error}"));

    assert_eq!(submit.request_id(), 7);
    assert_eq!(ninep.next_request_id(), 8);
    assert_frame(&ring.entries[0], 77, 1, 7);
}

#[test]
fn ninep_poll_holds_burst_until_burst_done_after_all_requests_complete() {
    let slot = NodeSlot::new(KIND_VM);
    let mut freeze = PluginDeviceIoFreeze::new();
    let ninep = PluginNinePIo::new(2, 10, 11);
    start_burst(&ninep, &mut freeze, &slot);
    let outbound_header = RingHeader::new();
    let mut outbound_entries = empty_entries(4);
    let mut outbound = outbound_ring(10, 2, &outbound_header, &mut outbound_entries);
    let token = submit_raw(&ninep, &mut freeze, &slot, &mut outbound, 77).into_token();
    let inbound_header = RingHeader::new();
    let mut inbound_entries = empty_entries(4);
    enqueue(
        &inbound_header,
        &mut inbound_entries,
        response_frame(90, 0, b"Rread"),
    );
    let inbound = inbound_ring(11, 2, &inbound_header, &inbound_entries);
    let mut completion = RecordingCompletion::default();

    let poll = match ninep.poll_response(&mut freeze, &slot, &inbound, &mut completion, 90, token) {
        Ok(poll) => poll,
        Err(error) => panic!("due 9p response should complete: {error}"),
    };
    let NinePPoll::Completed { response, release } = poll else {
        panic!("due response should complete");
    };
    assert_eq!(response.payload(), b"Rread");
    assert_eq!(release.pending_requests(), 0);
    assert!(release.burst_active());
    assert!(release.device_io_active());
    assert_eq!(inbound_header.read_index(), 1);
    assert_eq!(completion.responses, vec![response]);
    assert_eq!(slot.snapshot().device_io_active, 1);

    let done = match handle_9p_burst_done_callback(&ninep, &mut freeze, &slot) {
        Ok(done) => done,
        Err(error) => panic!("burst done should release completed 9p burst: {error}"),
    };
    assert_eq!(done.pending_requests(), 0);
    assert!(!done.burst_active());
    assert!(!done.device_io_active());
    assert_eq!(slot.snapshot().device_io_active, 0);
}

#[test]
fn ninep_poll_returns_not_ready_until_delivery_icount_is_reached() {
    let slot = NodeSlot::new(KIND_VM);
    let mut freeze = PluginDeviceIoFreeze::new();
    let ninep = PluginNinePIo::new(2, 10, 11);
    start_burst(&ninep, &mut freeze, &slot);
    let outbound_header = RingHeader::new();
    let mut outbound_entries = empty_entries(4);
    let mut outbound = outbound_ring(10, 2, &outbound_header, &mut outbound_entries);
    let token = submit_raw(&ninep, &mut freeze, &slot, &mut outbound, 77).into_token();
    let inbound_header = RingHeader::new();
    let mut inbound_entries = empty_entries(4);
    enqueue(
        &inbound_header,
        &mut inbound_entries,
        response_frame(90, 0, b"Rwalk"),
    );
    let inbound = inbound_ring(11, 2, &inbound_header, &inbound_entries);
    let mut completion = RecordingCompletion::default();

    let token = match ninep.poll_response(&mut freeze, &slot, &inbound, &mut completion, 89, token)
    {
        Ok(NinePPoll::NotReady { token }) => token,
        other => panic!("future response should not be ready: {other:?}"),
    };

    assert_eq!(inbound_header.read_index(), 0);
    assert_eq!(freeze.pending_requests(), 1);
    assert!(completion.responses.is_empty());

    let poll = match ninep.poll_response(&mut freeze, &slot, &inbound, &mut completion, 90, token) {
        Ok(poll) => poll,
        Err(error) => panic!("due 9p response should complete: {error}"),
    };
    assert!(matches!(poll, NinePPoll::Completed { .. }));
}

#[test]
fn ninep_poll_allows_out_of_order_due_response_for_another_pending_token() {
    let slot = NodeSlot::new(KIND_VM);
    let mut freeze = PluginDeviceIoFreeze::new();
    let ninep = PluginNinePIo::new(2, 10, 11);
    start_burst(&ninep, &mut freeze, &slot);
    let outbound_header = RingHeader::new();
    let mut outbound_entries = empty_entries(4);
    let mut outbound = outbound_ring(10, 2, &outbound_header, &mut outbound_entries);
    let token0 = submit_raw(&ninep, &mut freeze, &slot, &mut outbound, 77).into_token();
    let token1 = submit_raw(&ninep, &mut freeze, &slot, &mut outbound, 78).into_token();
    let inbound_header = RingHeader::new();
    let mut inbound_entries = empty_entries(4);
    enqueue(
        &inbound_header,
        &mut inbound_entries,
        response_frame(90, 1, b"Rsecond"),
    );
    enqueue(
        &inbound_header,
        &mut inbound_entries,
        response_frame(91, 0, b"Rfirst"),
    );
    let inbound = inbound_ring(11, 2, &inbound_header, &inbound_entries);
    let mut completion = RecordingCompletion::default();

    let token0 =
        match ninep.poll_response(&mut freeze, &slot, &inbound, &mut completion, 90, token0) {
            Ok(NinePPoll::NotReady { token }) => token,
            other => panic!("response for another pending token should not fail: {other:?}"),
        };
    assert_eq!(inbound_header.read_index(), 0);
    assert_eq!(freeze.pending_requests(), 2);
    assert!(completion.responses.is_empty());

    let second =
        match ninep.poll_response(&mut freeze, &slot, &inbound, &mut completion, 90, token1) {
            Ok(NinePPoll::Completed { response, release }) => {
                assert_eq!(release.pending_requests(), 1);
                response
            }
            other => panic!("second response should complete first: {other:?}"),
        };
    assert_eq!(second.request_id(), 1);
    assert_eq!(second.payload(), b"Rsecond");
    assert_eq!(inbound_header.read_index(), 1);
    assert_eq!(freeze.pending_requests(), 1);
    assert!(freeze.burst_active());
    assert_eq!(slot.snapshot().device_io_active, 1);

    let first = match ninep.poll_response(&mut freeze, &slot, &inbound, &mut completion, 91, token0)
    {
        Ok(NinePPoll::Completed { response, release }) => {
            assert_eq!(release.pending_requests(), 0);
            response
        }
        other => panic!("first response should complete after head advances: {other:?}"),
    };
    assert_eq!(first.request_id(), 0);
    assert_eq!(first.payload(), b"Rfirst");
    assert_eq!(completion.responses, vec![second, first]);
    assert_eq!(inbound_header.read_index(), 2);
    assert_eq!(freeze.pending_requests(), 0);
    assert!(freeze.burst_active());

    let done = match ninep.burst_done(&mut freeze, &slot) {
        Ok(done) => done,
        Err(error) => panic!("burst done should release out-of-order burst: {error}"),
    };
    assert!(!done.device_io_active());
    assert_eq!(slot.snapshot().device_io_active, 0);
}

#[test]
fn ninep_poll_rejects_unknown_request_id_and_releases_request_token() {
    let slot = NodeSlot::new(KIND_VM);
    let mut freeze = PluginDeviceIoFreeze::new();
    let ninep = PluginNinePIo::new(2, 10, 11);
    start_burst(&ninep, &mut freeze, &slot);
    let outbound_header = RingHeader::new();
    let mut outbound_entries = empty_entries(4);
    let mut outbound = outbound_ring(10, 2, &outbound_header, &mut outbound_entries);
    let token = submit_raw(&ninep, &mut freeze, &slot, &mut outbound, 77).into_token();
    let inbound_header = RingHeader::new();
    let mut inbound_entries = empty_entries(4);
    enqueue(
        &inbound_header,
        &mut inbound_entries,
        response_frame(90, 1, b"wrong"),
    );
    let inbound = inbound_ring(11, 2, &inbound_header, &inbound_entries);
    let mut completion = RecordingCompletion::default();

    let error = match ninep.poll_response(&mut freeze, &slot, &inbound, &mut completion, 90, token)
    {
        Ok(_) => panic!("wrong request id should fail"),
        Err(error) => error,
    };
    match error {
        NinePIoError::UnexpectedResponse {
            expected_request_id: 0,
            actual_request_id: 1,
            frame,
            release,
        } => {
            assert_eq!(frame, response_frame(90, 1, b"wrong").delivery_key());
            assert_eq!(release.pending_requests(), 0);
            assert_eq!(release.outcome(), crate::DeviceIoRequestOutcome::Failed);
            assert!(release.burst_active());
            assert!(release.device_io_active());
        }
        other => panic!("wrong request id should be unexpected response: {other:?}"),
    }
    assert_eq!(inbound_header.read_index(), 0);
    assert_eq!(freeze.pending_requests(), 0);
    assert!(freeze.burst_active());
    assert_eq!(slot.snapshot().device_io_active, 1);
    assert!(completion.responses.is_empty());
}

#[test]
fn ninep_poll_rejects_wrong_response_source_and_releases_request_token() {
    let slot = NodeSlot::new(KIND_VM);
    let mut freeze = PluginDeviceIoFreeze::new();
    let ninep = PluginNinePIo::new(2, 10, 11);
    start_burst(&ninep, &mut freeze, &slot);
    let outbound_header = RingHeader::new();
    let mut outbound_entries = empty_entries(4);
    let mut outbound = outbound_ring(10, 2, &outbound_header, &mut outbound_entries);
    let token = submit_raw(&ninep, &mut freeze, &slot, &mut outbound, 77).into_token();
    let inbound_header = RingHeader::new();
    let mut inbound_entries = empty_entries(4);
    let malformed_source = frame(90, 99, 0, b"bad-source");
    enqueue(
        &inbound_header,
        &mut inbound_entries,
        malformed_source.clone(),
    );
    let inbound = inbound_ring(11, 2, &inbound_header, &inbound_entries);
    let mut completion = RecordingCompletion::default();

    let error = match ninep.poll_response(&mut freeze, &slot, &inbound, &mut completion, 90, token)
    {
        Ok(_) => panic!("wrong response source should fail"),
        Err(error) => error,
    };
    match error {
        NinePIoError::UnexpectedSource {
            expected_src_node: NINEP_IO_SLOT_U32,
            actual_src_node: 99,
            frame,
            release,
        } => {
            assert_eq!(frame, malformed_source.delivery_key());
            assert_eq!(release.pending_requests(), 0);
            assert_eq!(release.outcome(), crate::DeviceIoRequestOutcome::Failed);
            assert!(release.burst_active());
            assert!(release.device_io_active());
        }
        other => panic!("wrong response source should be unexpected source: {other:?}"),
    }
    assert_eq!(inbound_header.read_index(), 0);
    assert_eq!(freeze.pending_requests(), 0);
    assert!(freeze.burst_active());
    assert_eq!(slot.snapshot().device_io_active, 1);
    assert!(completion.responses.is_empty());
}

#[test]
fn ninep_poll_guest_completion_failure_retains_original_head_and_token() {
    let slot = NodeSlot::new(KIND_VM);
    let mut freeze = PluginDeviceIoFreeze::new();
    let ninep = PluginNinePIo::new(2, 10, 11);
    start_burst(&ninep, &mut freeze, &slot);
    let outbound_header = RingHeader::new();
    let mut outbound_entries = empty_entries(4);
    let mut outbound = outbound_ring(10, 2, &outbound_header, &mut outbound_entries);
    let token = submit_raw(&ninep, &mut freeze, &slot, &mut outbound, 77).into_token();
    let inbound_header = RingHeader::new();
    let mut inbound_entries = empty_entries(4);
    enqueue(
        &inbound_header,
        &mut inbound_entries,
        response_frame(90, 0, b"Rread"),
    );
    let inbound = inbound_ring(11, 2, &inbound_header, &inbound_entries);
    let mut completion = RecordingCompletion {
        fail_message: Some("guest completion failure"),
        ..RecordingCompletion::default()
    };

    let token = match ninep.poll_response(&mut freeze, &slot, &inbound, &mut completion, 90, token)
    {
        Ok(NinePPoll::Retry {
            token,
            source:
                NinePIoError::GuestCompletion {
                    request_id: 0,
                    source,
                },
        }) => {
            assert_eq!(
                source,
                NinePGuestCompletionError::new("guest completion failure")
            );
            token
        }
        other => panic!("guest failure must retain the original token: {other:?}"),
    };
    assert_eq!(inbound_header.read_index(), 0);
    assert_eq!(freeze.pending_requests(), 1);
    assert!(freeze.burst_active());
    assert_eq!(slot.snapshot().device_io_active, 1);
    assert!(completion.responses.is_empty());

    completion.fail_message = None;
    let original_head = inbound_entries[0].clone();
    inbound_entries[0] = response_frame(90, 0, b"changed");
    let inbound = inbound_ring(11, 2, &inbound_header, &inbound_entries);
    let token = match ninep.poll_response(&mut freeze, &slot, &inbound, &mut completion, 90, token)
    {
        Ok(NinePPoll::Retry {
            token,
            source: NinePIoError::DequeuedUnexpectedFrame { .. },
        }) => token,
        other => panic!("changed original head must refuse delivery: {other:?}"),
    };
    assert_eq!(inbound_header.read_index(), 0);
    assert_eq!(freeze.pending_requests(), 1);
    assert!(completion.responses.is_empty());

    inbound_entries[0] = original_head;
    let inbound = inbound_ring(11, 2, &inbound_header, &inbound_entries);
    let result = ninep.poll_response(&mut freeze, &slot, &inbound, &mut completion, 90, token);
    match result {
        Ok(NinePPoll::Completed { response, release }) => {
            assert_eq!(response.payload(), b"Rread");
            assert_eq!(release.pending_requests(), 0);
            assert_eq!(release.outcome(), crate::DeviceIoRequestOutcome::Completed);
        }
        other => panic!("retry must settle the same response: {other:?}"),
    }
    assert_eq!(inbound_header.read_index(), 1);
    assert_eq!(freeze.pending_requests(), 0);
    assert!(freeze.burst_active());
    assert_eq!(slot.snapshot().device_io_active, 1);
    assert_eq!(completion.responses.len(), 1);
}

#[test]
fn ninep_poll_retries_settlement_without_delivering_twice() {
    let slot = NodeSlot::new(KIND_VM);
    let mut freeze = PluginDeviceIoFreeze::new();
    let ninep = PluginNinePIo::new(2, 10, 11);
    start_burst(&ninep, &mut freeze, &slot);
    let outbound_header = RingHeader::new();
    let mut outbound_entries = empty_entries(4);
    let mut outbound = outbound_ring(10, 2, &outbound_header, &mut outbound_entries);
    let token = submit_raw(&ninep, &mut freeze, &slot, &mut outbound, 77).into_token();
    let inbound_header = RingHeader::new();
    let mut inbound_entries = empty_entries(4);
    enqueue(
        &inbound_header,
        &mut inbound_entries,
        response_frame(90, 0, b"Rread"),
    );
    let inbound = inbound_ring(11, 2, &inbound_header, &inbound_entries);
    let mut completion = HoldConsumerOnDelivery {
        ring: &inbound_header,
        delivered: 0,
    };

    let token = match ninep.poll_response(&mut freeze, &slot, &inbound, &mut completion, 90, token)
    {
        Ok(NinePPoll::Retry {
            token,
            source:
                NinePIoError::RingDequeue {
                    source: SpscRingError::ConsumerBarrierHeld,
                    ..
                },
        }) => token,
        other => panic!("held consumer must retain settlement: {other:?}"),
    };
    assert_eq!(completion.delivered, 1);
    assert_eq!(inbound_header.read_index(), 0);
    assert_eq!(freeze.pending_requests(), 1);
    assert!(matches!(
        ninep.burst_done(&mut freeze, &slot),
        Err(NinePIoError::DeviceIoFreeze {
            source: DeviceIoFreezeError::BurstDoneWithPendingRequests {
                pending_requests: 1,
            },
        })
    ));
    assert!(freeze.burst_active());

    assert!(!inbound_header.release_hot_fork_consumers().held());
    let result = ninep.poll_response(&mut freeze, &slot, &inbound, &mut completion, 90, token);
    assert!(matches!(result, Ok(NinePPoll::Completed { .. })));
    assert_eq!(completion.delivered, 1);
    assert_eq!(inbound_header.read_index(), 1);
    assert_eq!(freeze.pending_requests(), 0);
}

#[test]
fn ninep_poll_quarantines_changed_head_after_delivered_settlement_retry() {
    let slot = NodeSlot::new(KIND_VM);
    let mut freeze = PluginDeviceIoFreeze::new();
    let ninep = PluginNinePIo::new(2, 10, 11);
    start_burst(&ninep, &mut freeze, &slot);
    let outbound_header = RingHeader::new();
    let mut outbound_entries = empty_entries(4);
    let mut outbound = outbound_ring(10, 2, &outbound_header, &mut outbound_entries);
    let token = submit_raw(&ninep, &mut freeze, &slot, &mut outbound, 77).into_token();
    let inbound_header = RingHeader::new();
    let mut inbound_entries = empty_entries(4);
    enqueue(
        &inbound_header,
        &mut inbound_entries,
        response_frame(90, 0, b"Rread"),
    );
    let inbound = inbound_ring(11, 2, &inbound_header, &inbound_entries);
    let mut completion = HoldConsumerOnDelivery {
        ring: &inbound_header,
        delivered: 0,
    };
    let token = match ninep.poll_response(&mut freeze, &slot, &inbound, &mut completion, 90, token)
    {
        Ok(NinePPoll::Retry { token, .. }) => token,
        other => panic!("consumer hold should retain original head: {other:?}"),
    };

    assert!(!inbound_header.release_hot_fork_consumers().held());
    inbound_entries[0] = response_frame(90, 0, b"changed");
    let changed = inbound_ring(11, 2, &inbound_header, &inbound_entries);
    let result = ninep.poll_response(&mut freeze, &slot, &changed, &mut completion, 90, token);
    assert!(matches!(result, Ok(NinePPoll::Quarantined { .. })));
    assert_eq!(completion.delivered, 1);
    assert_eq!(inbound_header.read_index(), 0);
    assert_eq!(freeze.pending_requests(), 1);
}

#[test]
fn ninep_poll_quarantines_missing_head_after_delivered_settlement_retry() {
    let slot = NodeSlot::new(KIND_VM);
    let mut freeze = PluginDeviceIoFreeze::new();
    let ninep = PluginNinePIo::new(2, 10, 11);
    start_burst(&ninep, &mut freeze, &slot);
    let outbound_header = RingHeader::new();
    let mut outbound_entries = empty_entries(4);
    let mut outbound = outbound_ring(10, 2, &outbound_header, &mut outbound_entries);
    let token = submit_raw(&ninep, &mut freeze, &slot, &mut outbound, 77).into_token();
    let inbound_header = RingHeader::new();
    let mut inbound_entries = empty_entries(4);
    enqueue(
        &inbound_header,
        &mut inbound_entries,
        response_frame(90, 0, b"Rread"),
    );
    let inbound = inbound_ring(11, 2, &inbound_header, &inbound_entries);
    let mut completion = HoldConsumerOnDelivery {
        ring: &inbound_header,
        delivered: 0,
    };
    let token = match ninep.poll_response(&mut freeze, &slot, &inbound, &mut completion, 90, token)
    {
        Ok(NinePPoll::Retry { token, .. }) => token,
        other => panic!("consumer hold should retain original head: {other:?}"),
    };

    assert!(!inbound_header.release_hot_fork_consumers().held());
    assert!(
        inbound_header
            .dequeue(&inbound_entries)
            .unwrap_or_else(|error| panic!("test consumer should dequeue: {error}"))
            .is_some()
    );
    let result = ninep.poll_response(&mut freeze, &slot, &inbound, &mut completion, 90, token);
    assert!(matches!(result, Ok(NinePPoll::Quarantined { .. })));
    assert_eq!(completion.delivered, 1);
    assert_eq!(inbound_header.read_index(), 1);
    assert_eq!(freeze.pending_requests(), 1);
}

#[test]
fn ninep_poll_refuses_foreign_freeze_before_guest_delivery() {
    let slot = NodeSlot::new(KIND_VM);
    let mut freeze = PluginDeviceIoFreeze::new();
    let ninep = PluginNinePIo::new(2, 10, 11);
    start_burst(&ninep, &mut freeze, &slot);
    let outbound_header = RingHeader::new();
    let mut outbound_entries = empty_entries(4);
    let mut outbound = outbound_ring(10, 2, &outbound_header, &mut outbound_entries);
    let token = submit_raw(&ninep, &mut freeze, &slot, &mut outbound, 77).into_token();
    let inbound_header = RingHeader::new();
    let mut inbound_entries = empty_entries(4);
    enqueue(
        &inbound_header,
        &mut inbound_entries,
        response_frame(90, 0, b"Rread"),
    );
    let inbound = inbound_ring(11, 2, &inbound_header, &inbound_entries);
    let mut completion = RecordingCompletion::default();
    let mut foreign_freeze = PluginDeviceIoFreeze::new();

    let result = ninep.poll_response(
        &mut foreign_freeze,
        &slot,
        &inbound,
        &mut completion,
        90,
        token,
    );
    assert!(matches!(
        result,
        Ok(NinePPoll::Retry {
            source: NinePIoError::DeviceIoFreeze {
                source: DeviceIoFreezeError::CompletionForDifferentFreezeState { .. },
            },
            ..
        })
    ));
    assert_eq!(inbound_header.read_index(), 0);
    assert_eq!(freeze.pending_requests(), 1);
    assert!(completion.responses.is_empty());
}

#[test]
fn ninep_poll_quarantines_head_removed_during_guest_delivery() {
    let slot = NodeSlot::new(KIND_VM);
    let mut freeze = PluginDeviceIoFreeze::new();
    let ninep = PluginNinePIo::new(2, 10, 11);
    start_burst(&ninep, &mut freeze, &slot);
    let outbound_header = RingHeader::new();
    let mut outbound_entries = empty_entries(4);
    let mut outbound = outbound_ring(10, 2, &outbound_header, &mut outbound_entries);
    let token = submit_raw(&ninep, &mut freeze, &slot, &mut outbound, 77).into_token();
    let inbound_header = RingHeader::new();
    let mut inbound_entries = empty_entries(4);
    enqueue(
        &inbound_header,
        &mut inbound_entries,
        response_frame(90, 0, b"Rread"),
    );
    let inbound = inbound_ring(11, 2, &inbound_header, &inbound_entries);
    let mut completion = StealConsumerOnDelivery {
        ring: &inbound_header,
        entries: &inbound_entries,
        delivered: 0,
    };

    let token = match ninep.poll_response(&mut freeze, &slot, &inbound, &mut completion, 90, token)
    {
        Ok(NinePPoll::Quarantined {
            token,
            source: NinePIoError::DequeuedUnexpectedFrame { actual: None, .. },
        }) => token,
        other => panic!("stolen head must be quarantined: {other:?}"),
    };
    assert_eq!(completion.delivered, 1);
    assert_eq!(freeze.pending_requests(), 1);
    assert_eq!(inbound_header.read_index(), 1);

    let result = ninep.poll_response(&mut freeze, &slot, &inbound, &mut completion, 90, token);
    assert!(matches!(result, Ok(NinePPoll::Quarantined { .. })));
    assert_eq!(completion.delivered, 1);
    assert_eq!(freeze.pending_requests(), 1);
}

#[test]
fn ninep_submit_full_ring_releases_request_token_and_pending_id() {
    let slot = NodeSlot::new(KIND_VM);
    let mut freeze = PluginDeviceIoFreeze::new();
    let ninep = PluginNinePIo::new(2, 10, 11);
    start_burst(&ninep, &mut freeze, &slot);
    let header = RingHeader::new();
    let mut entries = empty_entries(1);
    enqueue(&header, &mut entries, frame(70, 2, 99, b"occupied"));
    let mut ring = outbound_ring(10, 2, &header, &mut entries);

    let error = match ninep.submit_request(
        &mut freeze,
        &slot,
        &mut ring,
        77,
        &NinePRequest::new(b"Tread".to_vec()),
    ) {
        Ok(_) => panic!("full 9p ring should fail"),
        Err(error) => error,
    };
    assert!(matches!(
        error,
        NinePIoError::RingEnqueueFailed {
            source: SpscRingError::QueueFull { capacity: 1 },
            ..
        }
    ));
    assert_eq!(freeze.pending_requests(), 0);
    assert!(freeze.burst_active());
    assert_eq!(slot.snapshot().device_io_active, 1);
    assert_eq!(ninep.next_request_id(), 0);
}

#[test]
fn ninep_submit_rejects_request_id_overflow_before_freezing() {
    let slot = NodeSlot::new(KIND_VM);
    let mut freeze = PluginDeviceIoFreeze::new();
    let ninep = PluginNinePIo::new(2, 10, 11);
    ninep.next_request_id.set(u32::MAX);
    start_burst(&ninep, &mut freeze, &slot);
    let header = RingHeader::new();
    let mut entries = empty_entries(4);
    let mut ring = outbound_ring(10, 2, &header, &mut entries);

    assert_eq!(
        ninep.submit_request(
            &mut freeze,
            &slot,
            &mut ring,
            77,
            &NinePRequest::new(b"Tread".to_vec()),
        ),
        Err(NinePIoError::RequestIdOverflow {
            request_id: u32::MAX,
        })
    );
    assert_eq!(freeze.pending_requests(), 0);
    assert_eq!(header.write_index(), 0);
    assert!(freeze.burst_active());
    assert_eq!(slot.snapshot().device_io_active, 1);
}

#[test]
fn ninep_burst_done_rejects_pending_requests_and_keeps_hold_active() {
    let slot = NodeSlot::new(KIND_VM);
    let mut freeze = PluginDeviceIoFreeze::new();
    let ninep = PluginNinePIo::new(2, 10, 11);
    start_burst(&ninep, &mut freeze, &slot);
    let outbound_header = RingHeader::new();
    let mut outbound_entries = empty_entries(4);
    let mut outbound = outbound_ring(10, 2, &outbound_header, &mut outbound_entries);
    let _token = submit_raw(&ninep, &mut freeze, &slot, &mut outbound, 77).into_token();

    assert_eq!(
        handle_9p_burst_done_callback(&ninep, &mut freeze, &slot),
        Err(NinePIoError::DeviceIoFreeze {
            source: DeviceIoFreezeError::BurstDoneWithPendingRequests {
                pending_requests: 1,
            },
        })
    );
    assert_eq!(freeze.pending_requests(), 1);
    assert!(freeze.burst_active());
    assert_eq!(slot.snapshot().device_io_active, 1);
}

#[derive(Default)]
struct RecordingCompletion {
    responses: Vec<NinePResponse>,
    fail_message: Option<&'static str>,
}

struct HoldConsumerOnDelivery<'a> {
    ring: &'a RingHeader,
    delivered: usize,
}

impl NinePGuestCompletion for HoldConsumerOnDelivery<'_> {
    fn complete_9p_response(
        &mut self,
        _response: &NinePResponse,
    ) -> Result<(), NinePGuestCompletionError> {
        self.delivered += 1;
        assert!(self.ring.hold_hot_fork_consumers().quiescent());
        Ok(())
    }
}

struct StealConsumerOnDelivery<'a> {
    ring: &'a RingHeader,
    entries: &'a [FrameEntry],
    delivered: usize,
}

impl NinePGuestCompletion for StealConsumerOnDelivery<'_> {
    fn complete_9p_response(
        &mut self,
        _response: &NinePResponse,
    ) -> Result<(), NinePGuestCompletionError> {
        self.delivered += 1;
        let removed = self
            .ring
            .dequeue(self.entries)
            .unwrap_or_else(|error| panic!("test consumer should dequeue: {error}"));
        assert!(removed.is_some());
        Ok(())
    }
}

impl NinePGuestCompletion for RecordingCompletion {
    fn complete_9p_response(
        &mut self,
        response: &NinePResponse,
    ) -> Result<(), NinePGuestCompletionError> {
        if let Some(message) = self.fail_message {
            return Err(NinePGuestCompletionError::new(message));
        }
        self.responses.push(response.clone());
        Ok(())
    }
}

fn layout() -> RegionLayout {
    match RegionLayout::for_config(RegionConfig::new(2, 4)) {
        Ok(layout) => layout,
        Err(error) => panic!("layout should be valid: {error}"),
    }
}

fn ninep_rings(layout: RegionLayout, vm_slot: u32) -> (DirectedRing, DirectedRing) {
    let rings_per_vm = ReservedExecutorSlot::all().len() as u32 * 2;
    let index = vm_slot * rings_per_vm + 4;
    assert!(index + 1 < layout.ring_count);
    (
        DirectedRing {
            index,
            src_slot: vm_slot,
            dst_slot: NINEP_IO_SLOT_U32,
        },
        DirectedRing {
            index: index + 1,
            src_slot: NINEP_IO_SLOT_U32,
            dst_slot: vm_slot,
        },
    )
}

fn empty_entries(capacity: usize) -> Vec<FrameEntry> {
    vec![FrameEntry::default(); capacity]
}

fn outbound_ring<'a>(
    ring_index: u32,
    vm_slot: u32,
    header: &'a RingHeader,
    entries: &'a mut [FrameEntry],
) -> NinePOutboundRing<'a> {
    NinePOutboundRing::new(ring_index, vm_slot, NINEP_IO_SLOT_U32, header, entries)
}

fn inbound_ring<'a>(
    ring_index: u32,
    vm_slot: u32,
    header: &'a RingHeader,
    entries: &'a [FrameEntry],
) -> NinePInboundRing<'a> {
    NinePInboundRing::registered(ring_index, 1, NINEP_IO_SLOT_U32, vm_slot, header, entries)
}

fn start_burst(ninep: &PluginNinePIo, freeze: &mut PluginDeviceIoFreeze, slot: &NodeSlot) {
    if let Err(error) = handle_9p_burst_start_callback(ninep, freeze, slot) {
        panic!("9p burst should start: {error}");
    }
}

fn submit_raw(
    ninep: &PluginNinePIo,
    freeze: &mut PluginDeviceIoFreeze,
    slot: &NodeSlot,
    outbound: &mut NinePOutboundRing<'_>,
    submit_icount: u64,
) -> NinePSubmit {
    match ninep.submit_request(
        freeze,
        slot,
        outbound,
        submit_icount,
        &NinePRequest::new(b"Tread".to_vec()),
    ) {
        Ok(submit) => submit,
        Err(error) => panic!("9p submit should succeed: {error}"),
    }
}

fn response_frame(delivery_icount: u64, request_id: u32, payload: &[u8]) -> FrameEntry {
    frame(delivery_icount, NINEP_IO_SLOT_U32, request_id, payload)
}

fn frame(delivery_icount: u64, src_node: u32, seq: u32, payload: &[u8]) -> FrameEntry {
    match FrameEntry::new(delivery_icount, src_node, seq, payload) {
        Ok(frame) => frame,
        Err(error) => panic!("test frame should construct: {error}"),
    }
}

fn enqueue(header: &RingHeader, entries: &mut [FrameEntry], frame: FrameEntry) {
    if let Err(error) = PluginShmemOrdering::enqueue_outbound_frame(header, entries, &frame) {
        panic!("test frame should enqueue: {error}");
    }
}

fn assert_frame(frame: &FrameEntry, delivery_icount: u64, src_node: u32, seq: u32) {
    assert_eq!(frame.delivery_icount, delivery_icount);
    assert_eq!(frame.src_node, src_node);
    assert_eq!(frame.seq, seq);
    assert!(usize::from(frame.len) <= MAX_FRAME_DATA);
}

#[test]
fn submit_request_signals_host_publication_after_enqueue_even_when_pipelined() {
    let slot = NodeSlot::new(KIND_VM);
    let mut freeze = PluginDeviceIoFreeze::new();
    let ninep = PluginNinePIo::new(0, 4, 5);
    start_burst(&ninep, &mut freeze, &slot);

    let outbound_header = RingHeader::new();
    let mut outbound_entries = empty_entries(4);
    let mut outbound = outbound_ring(4, 0, &outbound_header, &mut outbound_entries);

    let before_first = slot.host_publication_signal();
    let _first = submit_raw(&ninep, &mut freeze, &slot, &mut outbound, 100);
    let after_first = slot.host_publication_signal();
    assert!(after_first > before_first);
    assert_eq!(outbound_header.write_index(), 1);

    let _second = submit_raw(&ninep, &mut freeze, &slot, &mut outbound, 120);
    let after_second = slot.host_publication_signal();
    assert!(after_second > after_first);
    assert_eq!(outbound_header.write_index(), 2);
}
