//! Unit tests for the production host-I/O checkpoint boundary.

use super::control::PendingControlBoundary;
use super::*;

#[cfg(target_os = "linux")]
mod block_coordinator;
mod network_output;

#[test]
fn on_demand_fingerprint_host_waits_for_exact_capture_request_ack()
-> Result<(), Box<dyn std::error::Error>> {
    use std::io::{Read, Write};
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;

    let allocation = crucible_qemu_shmem::RegionAllocation::new_model(
        crucible_qemu_shmem::RegionConfig::new(1, 2),
    )?;
    let layout = allocation.layout();
    let bytes = allocation.setup_region_bytes()?;
    let mut shmem = std::fs::File::from(crate::spawn::memfd_region(layout.region_size)?);
    shmem.write_all(&bytes)?;
    let (mut wake_notifications, wake) = UnixStream::pair()?;
    let plugin = crucible_qemu_shmem::mmap_setup_region(shmem.as_fd(), layout.region_size)?;
    let mut runtime = QemuLiveHostIoRuntime::from_shmem_fd_with_poll_interval(
        shmem.as_fd(),
        wake.as_fd(),
        layout.region_size,
        0,
        Duration::from_millis(1),
    )?;
    drop(wake);

    let host = std::thread::spawn(move || {
        runtime.publish_current_execution_fingerprint(Duration::from_secs(1))
    });
    let mut wake_notification = [0_u8; std::mem::size_of::<u64>()];
    wake_notifications.read_exact(&mut wake_notification)?;
    assert_eq!(u64::from_ne_bytes(wake_notification), 1);
    let request = plugin
        .fingerprint_sample(0)?
        .pending_capture_request_v1()
        .ok_or("host did not publish an on-demand fingerprint request")?;
    plugin.node_slot(0)?.publish_control_boundary(0, 0)?;
    plugin.node_slot(0)?.acknowledge_control_boundary();

    // Control publication runs under the BQL, while digest publication is
    // intentionally detached. The host must retain the exact odd request while
    // the worker computes the sample. Its periodic second doorbell proves it
    // observed this intermediate ordering without returning an error.
    wake_notifications.set_read_timeout(Some(Duration::from_secs(1)))?;
    wake_notifications.read_exact(&mut wake_notification)?;
    assert_eq!(u64::from_ne_bytes(wake_notification), 1);

    plugin
        .fingerprint_sample(0)?
        .publish(&crucible_qemu_shmem::FingerprintSample::default())?;
    assert!(
        plugin
            .fingerprint_sample(0)?
            .acknowledge_capture_v1(request)
    );
    host.join()
        .map_err(|_panic| "fingerprint host thread panicked")??;
    assert_eq!(
        plugin.fingerprint_sample(0)?.capture_request_generation(),
        request.wrapping_add(1)
    );
    Ok(())
}

/// Builds the real mapped host runtime after exercising lossless event retry.
pub(crate) fn staged_fault_event_runtime(
    event: DequeuedFaultEvent,
) -> Result<QemuLiveHostIoRuntime, Box<dyn std::error::Error>> {
    use std::io::Write;
    use std::os::fd::AsFd;

    let allocation = crucible_qemu_shmem::RegionAllocation::new_model(
        crucible_qemu_shmem::RegionConfig::new(1, 4),
    )?;
    let layout = allocation.layout();
    let bytes = allocation.setup_region_bytes()?;
    let mut shmem = std::fs::File::from(crate::spawn::memfd_region(layout.region_size)?);
    shmem.write_all(&bytes)?;
    {
        let mut producer =
            crucible_qemu_shmem::mmap_setup_region(shmem.as_fd(), layout.region_size)?;
        let transport = producer.fault_event_transport_mut(0)?;
        crucible_qemu_shmem::enqueue_fault_event(
            transport.ring,
            transport.slots,
            transport.arena_header,
            transport.arena,
            transport.arena_region_offset,
            event.header,
            &event.payload,
        )?;
    }
    let wake = tempfile::tempfile()?;
    let mut runtime = QemuLiveHostIoRuntime::from_shmem_fd_with_poll_interval(
        shmem.as_fd(),
        wake.as_fd(),
        layout.region_size,
        0,
        Duration::from_millis(1),
    )?;
    let timeout = Duration::from_secs(1);

    let rejected = runtime.drain_fault_events_for_pump(
        0,
        &HostSupervisionDeadline::start(timeout),
        timeout,
        "test rejected host fault-event drain",
    );
    let Err(error) = rejected else {
        panic!("zero-capacity drain should reject");
    };
    assert_eq!(
        error.fault_event_storage_coordinates(),
        Some((0, 1, HARD_FAULT_EVENT_CAPACITY as u64))
    );
    assert!(runtime.staged_fault_events.is_empty());

    runtime.drain_fault_events_for_pump(
        1,
        &HostSupervisionDeadline::start(timeout),
        timeout,
        "test admitted host fault-event drain",
    )?;
    assert_eq!(runtime.staged_fault_events.len(), 1);
    Ok(runtime)
}

#[test]
fn bounded_poll_attempts_is_at_least_one() {
    assert_eq!(
        bounded_poll_attempts(Duration::ZERO, Duration::from_millis(1)),
        1
    );
    assert_eq!(
        bounded_poll_attempts(Duration::from_micros(1), Duration::from_millis(1)),
        1
    );
}

#[test]
fn bounded_poll_attempts_divides_the_budget() {
    assert_eq!(
        bounded_poll_attempts(Duration::from_millis(10), Duration::from_millis(1)),
        10
    );
    assert_eq!(
        bounded_poll_attempts(Duration::from_millis(1), Duration::from_micros(250)),
        4
    );
}

#[test]
fn bounded_poll_attempts_tolerates_a_zero_interval() {
    assert_eq!(
        bounded_poll_attempts(Duration::from_millis(1), Duration::ZERO),
        1000
    );
}

// crucible-lint: allow clippy-disallowed-method -- this test measures host wait liveness only; elapsed time never enters modeled state.
#[allow(clippy::disallowed_methods)]
#[test]
fn advance_completion_poll_respects_elapsed_host_deadline() -> Result<(), Box<dyn std::error::Error>>
{
    use std::io::Write;
    use std::os::fd::AsFd;
    use std::time::Instant;

    let allocation = crucible_qemu_shmem::RegionAllocation::new_model(
        crucible_qemu_shmem::RegionConfig::new(1, 2),
    )?;
    let layout = allocation.layout();
    let bytes = allocation.setup_region_bytes()?;
    let mut shmem = std::fs::File::from(crate::spawn::memfd_region(layout.region_size)?);
    shmem.write_all(&bytes)?;
    let plugin = crucible_qemu_shmem::mmap_setup_region(shmem.as_fd(), layout.region_size)?;
    let ceiling = authorize_advance_ceiling(0, 100, None)?;
    let slot = plugin.node_slot(0)?;
    slot.publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)?;
    slot.publish_reached_icount(0)?;

    let wake = tempfile::tempfile()?;
    let mut runtime = QemuLiveHostIoRuntime::from_shmem_fd_with_poll_interval(
        shmem.as_fd(),
        wake.as_fd(),
        layout.region_size,
        0,
        Duration::from_nanos(1),
    )?;
    let timeout = Duration::from_millis(30);
    let started = Instant::now();

    let outcome = runtime.await_child(QemuAsyncWait::AdvanceCompletion, timeout)?;

    assert_eq!(outcome, QemuAsyncWaitOutcome::TimedOut);
    assert!(started.elapsed() < Duration::from_secs(1));
    Ok(())
}

#[test]
fn preparation_result_is_admitted_before_exact_storage_allocation() {
    assert_eq!(fault_result::admit_fault_preparation_result(31, 31), Ok(()));
    assert_eq!(
        fault_result::admit_fault_preparation_result(32, 31),
        Err(QemuAsyncDriverRuntimeError::fault_result_storage(32, 31))
    );
}

#[test]
fn expired_fault_event_deadline_distinguishes_empty_and_pending_rings()
-> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;
    use std::os::fd::AsFd;

    let allocation = crucible_qemu_shmem::RegionAllocation::new_model(
        crucible_qemu_shmem::RegionConfig::new(1, 2),
    )?;
    let layout = allocation.layout();
    let bytes = allocation.setup_region_bytes()?;
    let mut shmem = std::fs::File::from(crate::spawn::memfd_region(layout.region_size)?);
    shmem.write_all(&bytes)?;
    let wake = tempfile::tempfile()?;
    let mut runtime = QemuLiveHostIoRuntime::from_shmem_fd_with_poll_interval(
        shmem.as_fd(),
        wake.as_fd(),
        layout.region_size,
        0,
        Duration::from_millis(1),
    )?;

    runtime.drain_fault_events_for_pump(
        1,
        &HostSupervisionDeadline::start(Duration::ZERO),
        Duration::ZERO,
        "test empty fault-event drain",
    )?;

    let mut producer = crucible_qemu_shmem::mmap_setup_region(shmem.as_fd(), layout.region_size)?;
    let transport = producer.fault_event_transport_mut(0)?;
    crucible_qemu_shmem::enqueue_fault_event(
        transport.ring,
        transport.slots,
        transport.arena_header,
        transport.arena,
        transport.arena_region_offset,
        crucible_qemu_shmem::FaultEventHeaderV1 {
            command_kind: crucible_qemu_shmem::FaultCommandKind::MemoryAccessTransform,
            outcome: crucible_qemu_shmem::FaultEventOutcomeV1::Applied,
            event_sequence: 1,
            rule_command_sequence: 1,
            observed_icount: 300,
            model_phase: 18,
            target_kind: 4,
            generation: 1,
            binding_hash: [1; 32],
            opportunity_hash: [2; 32],
            action_hash: [3; 32],
            target_hash: [4; 32],
            before_hash: [5; 32],
            after_hash: [6; 32],
            evidence_hash: [0; 32],
            payload_hash: [0; 32],
            payload_offset: 0,
            payload_length: 0,
        },
        b"x",
    )?;
    let rejected = runtime.drain_fault_events_for_pump(
        1,
        &HostSupervisionDeadline::start(Duration::ZERO),
        Duration::ZERO,
        "test pending fault-event drain",
    );
    let Err(error) = rejected else {
        panic!("an expired deadline must reject a pending event");
    };
    let message = error.to_string();
    assert!(message.contains(
        "ring read index 0, write index 1, arena read cursor 0, write cursor 1, staged events 0"
    ));
    Ok(())
}

#[test]
fn unacknowledged_device_wake_invalidates_an_idle_snapshot() {
    let idle = crate::QemuNodeIdleState {
        current_icount: crucible_engine::Icount { retired: 40 },
        next_deadline: Some(crucible_engine::Icount { retired: 200 }),
    };

    assert_eq!(
        classify_after_host_wake(
            &idle,
            100,
            crate::QemuQuantumStopCondition::Ceiling,
            false,
            false,
        ),
        QuantumBoundary::Paused {
            at: 40,
            deadline: 200,
        }
    );
    assert_eq!(
        classify_after_host_wake(
            &idle,
            100,
            crate::QemuQuantumStopCondition::Ceiling,
            false,
            true,
        ),
        QuantumBoundary::Pending
    );
}

#[test]
fn unacknowledged_device_wake_preserves_a_reached_boundary() {
    let idle = crate::QemuNodeIdleState {
        current_icount: crucible_engine::Icount { retired: 100 },
        next_deadline: Some(crucible_engine::Icount { retired: 200 }),
    };

    assert_eq!(
        classify_after_host_wake(
            &idle,
            100,
            crate::QemuQuantumStopCondition::Ceiling,
            false,
            true,
        ),
        QuantumBoundary::Reached { icount: 100 }
    );
}

#[test]
fn stale_scheduler_publication_cannot_complete_next_idle_advance() {
    let idle = crate::QemuNodeIdleState {
        current_icount: crucible_engine::Icount { retired: 40 },
        next_deadline: Some(crucible_engine::Icount { retired: 80 }),
    };

    assert_eq!(
        classify_after_scheduler_and_host_wake(
            &idle,
            1_000_000,
            crate::QemuQuantumStopCondition::NextAuthenticatedIdle,
            false,
            true,
            false,
        ),
        QuantumBoundary::Pending,
    );
    assert_eq!(
        classify_after_scheduler_and_host_wake(
            &idle,
            1_000_000,
            crate::QemuQuantumStopCondition::NextAuthenticatedIdle,
            false,
            false,
            false,
        ),
        QuantumBoundary::Paused {
            at: 40,
            deadline: 80,
        },
    );
}

#[test]
fn advance_requires_a_plugin_publication_after_a_device_wake() {
    let slot = crucible_qemu_shmem::NodeSlot::new(crucible_qemu_shmem::KIND_VM);
    let initial = slot.snapshot();
    assert!(device_wake_publication_is_unobserved(
        Some(initial.publish_gen),
        &initial,
    ));

    slot.publish_control_boundary(0, 0)
        .unwrap_or_else(|error| panic!("control boundary should publish: {error}"));
    let published = slot.snapshot();
    assert!(!device_wake_publication_is_unobserved(
        Some(initial.publish_gen),
        &published,
    ));

    assert!(!device_wake_publication_is_unobserved(None, &initial));
}

#[test]
fn advance_rejects_checkpoint_idle_until_qemu_releases_it() {
    let slot = crucible_qemu_shmem::NodeSlot::new(crucible_qemu_shmem::KIND_VM);
    slot.arm_external_state_restore_ceiling(200)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    slot.publish_idle(40, 40)
        .unwrap_or_else(|error| panic!("checkpoint idle should publish: {error}"));
    let checkpoint_idle = slot.snapshot();
    let coordinate = checkpoint_idle_coordinate(&checkpoint_idle);
    assert_eq!(coordinate, Some(40));
    assert!(checkpoint_idle_publication_is_unreleased(
        coordinate,
        &checkpoint_idle,
    ));

    slot.publish_idle(40, 200)
        .unwrap_or_else(|error| panic!("future idle should publish: {error}"));
    assert!(!checkpoint_idle_publication_is_unreleased(
        coordinate,
        &slot.snapshot(),
    ));
}

#[test]
fn zero_length_advance_at_checkpoint_idle_coordinate_does_not_hold_unreleased() {
    let slot = crucible_qemu_shmem::NodeSlot::new(crucible_qemu_shmem::KIND_VM);
    slot.arm_external_state_restore_ceiling(40)
        .unwrap_or_else(|error| panic!("zero-length ceiling should publish: {error}"));
    slot.publish_idle(40, 40)
        .unwrap_or_else(|error| panic!("zero-length idle should publish: {error}"));
    let zero_length = slot.snapshot();

    assert_eq!(checkpoint_idle_coordinate(&zero_length), None);
    assert!(!checkpoint_idle_publication_is_unreleased(
        Some(40),
        &zero_length,
    ));
}

#[test]
fn advance_accepts_future_idle_without_a_generation_fence() {
    let slot = crucible_qemu_shmem::NodeSlot::new(crucible_qemu_shmem::KIND_VM);
    slot.arm_external_state_restore_ceiling(200)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    slot.publish_idle(40, 200)
        .unwrap_or_else(|error| panic!("future idle should publish: {error}"));
    let future_idle = slot.snapshot();

    assert_eq!(checkpoint_idle_coordinate(&future_idle), None);
    assert!(!checkpoint_idle_publication_is_unreleased(
        None,
        &future_idle,
    ));
}

#[test]
fn checkpoint_pause_wakes_reached_boundary_but_not_device_idle_waiter() {
    let running_slot = crucible_qemu_shmem::NodeSlot::new(crucible_qemu_shmem::KIND_VM);
    running_slot
        .arm_external_state_restore_ceiling(200)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    running_slot
        .publish_reached_icount(40)
        .unwrap_or_else(|error| panic!("test progress should publish: {error}"));
    let running = running_slot.snapshot();
    assert!(checkpoint_pause_requires_control_doorbell(&running, true));

    let idle_slot = crucible_qemu_shmem::NodeSlot::new(crucible_qemu_shmem::KIND_VM);
    idle_slot
        .arm_external_state_restore_ceiling(200)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    idle_slot
        .publish_idle(40, 200)
        .unwrap_or_else(|error| panic!("test idle should publish: {error}"));
    let idle = idle_slot.snapshot();
    assert!(!checkpoint_pause_requires_control_doorbell(&idle, true));
    assert!(checkpoint_pause_requires_control_doorbell(&idle, false));

    let clamped_ceiling = crucible_qemu_shmem::authorize_advance_ceiling(40, 40, None)
        .unwrap_or_else(|error| panic!("clamped ceiling should authorize: {error}"));
    idle_slot
        .publish_scheduler_advance(
            clamped_ceiling,
            crucible_qemu_shmem::AdvanceStopCondition::Ceiling,
        )
        .unwrap_or_else(|error| panic!("clamped ceiling should publish: {error}"));
    let clamped_idle = idle_slot.snapshot();
    assert!(checkpoint_pause_requires_control_doorbell(
        &clamped_idle,
        true
    ));

    idle_slot
        .arm_external_state_restore_ceiling(200)
        .unwrap_or_else(|error| panic!("test ceiling should publish: {error}"));
    idle_slot
        .publish_idle(40, 40)
        .unwrap_or_else(|error| panic!("test zero-length idle should publish: {error}"));
    let zero_length_idle = idle_slot.snapshot();
    assert!(checkpoint_pause_requires_control_doorbell(
        &zero_length_idle,
        true
    ));
}

#[test]
fn advance_accepts_its_control_acknowledgement_and_later_serials() {
    let slot = crucible_qemu_shmem::NodeSlot::new(crucible_qemu_shmem::KIND_VM);
    let generation = slot
        .request_control_boundary(0, None)
        .unwrap_or_else(|error| panic!("control request should publish: {error}"));
    let request = PendingControlBoundary {
        generation,
        fault_command_frontier: 0,
        fingerprint_capture_request: None,
    };
    slot.publish_control_boundary(0, 0)
        .unwrap_or_else(|error| panic!("control boundary should publish: {error}"));
    slot.acknowledge_control_boundary();
    let acknowledged_with_publication = slot.snapshot();

    let mut later_acknowledgement = acknowledged_with_publication;
    later_acknowledgement.control_boundary_ack = generation.wrapping_add(3);
    assert!(control_boundary_request_is_acknowledged(
        request,
        &later_acknowledgement,
    ));

    let mut stale_acknowledgement = acknowledged_with_publication;
    stale_acknowledgement.control_boundary_ack = generation.wrapping_sub(1);
    assert!(!control_boundary_request_is_acknowledged(
        request,
        &stale_acknowledgement,
    ));
}

#[test]
fn control_acknowledgement_order_wraps_without_accepting_stale_serials() {
    let mut snapshot = crucible_qemu_shmem::NodeSlot::new(crucible_qemu_shmem::KIND_VM).snapshot();
    let request = PendingControlBoundary {
        generation: 0,
        fault_command_frontier: 0,
        fingerprint_capture_request: None,
    };
    snapshot.control_boundary_ack = 1;
    assert!(control_boundary_request_is_acknowledged(request, &snapshot));

    snapshot.control_boundary_ack = u32::MAX;
    assert!(!control_boundary_request_is_acknowledged(
        request, &snapshot
    ));
}

#[test]
fn fault_result_publication_waits_for_the_full_control_pump() {
    let slot = crucible_qemu_shmem::NodeSlot::new(crucible_qemu_shmem::KIND_VM);
    let generation = slot
        .request_control_boundary(0, None)
        .unwrap_or_else(|error| panic!("control request should publish: {error}"));
    let request = PendingControlBoundary {
        generation,
        fault_command_frontier: 0,
        fingerprint_capture_request: None,
    };

    // A result can become visible while the plugin is still translating the
    // paired QEMU occurrence event. The even request token remains unacknowledged
    // throughout that window and must not be treated as a completed pump.
    assert!(!control_boundary_request_is_acknowledged(
        request,
        &slot.snapshot(),
    ));

    slot.publish_control_boundary(0, 0)
        .unwrap_or_else(|error| panic!("control boundary should publish: {error}"));
    slot.acknowledge_control_boundary();
    assert!(control_boundary_request_is_acknowledged(
        request,
        &slot.snapshot(),
    ));
}

#[test]
fn priming_handoff_waits_for_an_acknowledged_post_device_boundary()
-> Result<(), Box<dyn std::error::Error>> {
    use std::io::{Read, Write};
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;

    let allocation = crucible_qemu_shmem::RegionAllocation::new_model(
        crucible_qemu_shmem::RegionConfig::new(1, 2),
    )?;
    let layout = allocation.layout();
    let bytes = allocation.setup_region_bytes()?;
    let mut shmem = std::fs::File::from(crate::spawn::memfd_region(layout.region_size)?);
    shmem.write_all(&bytes)?;
    let (mut wake_notifications, wake) = UnixStream::pair()?;
    let plugin = crucible_qemu_shmem::mmap_setup_region(shmem.as_fd(), layout.region_size)?;
    plugin
        .node_slot(0)?
        .arm_external_state_restore_ceiling(40)?;
    plugin.node_slot(0)?.publish_reached_icount(40)?;
    let mut runtime = QemuLiveHostIoRuntime::from_shmem_fd_with_poll_interval(
        shmem.as_fd(),
        wake.as_fd(),
        layout.region_size,
        0,
        Duration::from_millis(1),
    )?;
    drop(wake);

    let host = std::thread::spawn(move || runtime.fence_priming_handoff(Duration::from_secs(1)));
    let mut wake_notification = [0_u8; std::mem::size_of::<u64>()];
    wake_notifications.read_exact(&mut wake_notification)?;
    assert_eq!(u64::from_ne_bytes(wake_notification), 1);

    let requested = plugin.node_slot(0)?.snapshot();
    assert_eq!(requested.control_boundary_ack & 1, 0);
    assert_eq!(requested.max_advance_icount, 40);
    plugin.node_slot(0)?.publish_idle(40, 40)?;
    plugin.node_slot(0)?.publish_control_boundary(40, 0)?;
    plugin.node_slot(0)?.acknowledge_control_boundary();

    host.join()
        .map_err(|_panic| "priming handoff host thread panicked")??;
    let settled = plugin.node_slot(0)?.snapshot();
    assert_eq!(
        settled.control_boundary_ack,
        requested.control_boundary_ack + 1
    );
    assert_eq!(settled.max_advance_icount, settled.current_icount);
    Ok(())
}

#[test]
fn completed_clamp_accepts_preserved_future_idle_deadline() {
    let slot = crucible_qemu_shmem::NodeSlot::new(crucible_qemu_shmem::KIND_VM);
    slot.arm_external_state_restore_ceiling(200)
        .unwrap_or_else(|error| panic!("idle ceiling should publish: {error}"));
    slot.publish_idle(40, 200)
        .unwrap_or_else(|error| panic!("idle state should publish: {error}"));
    slot.publish_scheduler_advance(
        authorize_advance_ceiling(40, 40, None)
            .unwrap_or_else(|error| panic!("clamp should authorize: {error}")),
        crucible_qemu_shmem::AdvanceStopCondition::Ceiling,
    )
    .unwrap_or_else(|error| panic!("clamp should publish: {error}"));
    let snapshot = slot.snapshot();

    assert!(completed_quantum_clamp_is_settled(
        true, true, 40, 200, false, &snapshot,
    ));
    assert!(completed_quantum_clamp_is_settled(
        true, true, 40, 40, false, &snapshot,
    ));

    slot.publish_idle(40, 180)
        .unwrap_or_else(|error| panic!("tightened idle state should publish: {error}"));
    assert!(completed_quantum_clamp_is_settled(
        true,
        true,
        40,
        200,
        false,
        &slot.snapshot(),
    ));

    slot.publish_idle(40, 201)
        .unwrap_or_else(|error| panic!("extended idle state should publish: {error}"));
    assert!(!completed_quantum_clamp_is_settled(
        true,
        true,
        40,
        200,
        false,
        &slot.snapshot(),
    ));

    slot.publish_idle(40, 40)
        .unwrap_or_else(|error| panic!("current idle state should publish: {error}"));
    assert!(!completed_quantum_clamp_is_settled(
        true,
        true,
        40,
        200,
        false,
        &slot.snapshot(),
    ));

    slot.publish_idle(40, 180)
        .unwrap_or_else(|error| panic!("retained idle state should publish: {error}"));
    slot.mark_running();
    assert!(completed_quantum_clamp_is_settled(
        true,
        true,
        40,
        200,
        false,
        &slot.snapshot(),
    ));
    assert!(!completed_quantum_clamp_is_settled(
        true,
        false,
        40,
        200,
        false,
        &slot.snapshot(),
    ));
    assert!(!completed_quantum_clamp_is_settled(
        true,
        true,
        40,
        200,
        true,
        &slot.snapshot(),
    ));

    slot.mark_device_io_active();
    assert!(!completed_quantum_clamp_is_settled(
        true,
        true,
        40,
        200,
        false,
        &slot.snapshot(),
    ));
    // An idle node with an active in-flight device completion strictly in the
    // future is settled at the clamped coordinate only when the host has pinned
    // a future completion deadline; due or unpinned freezes stay unsettled even
    // if `idle_wake_icount` retains a future guest timer or `IDLE_WAKE_NONE`.
    slot.publish_idle(40, 180)
        .unwrap_or_else(|error| panic!("future device idle should publish: {error}"));
    assert!(!completed_quantum_clamp_is_settled_with_device_deadline(
        true,
        true,
        40,
        200,
        false,
        0,
        &slot.snapshot(),
    ));
    assert!(!completed_quantum_clamp_is_settled_with_device_deadline(
        true,
        true,
        40,
        200,
        false,
        40,
        &slot.snapshot(),
    ));
    assert!(completed_quantum_clamp_is_settled_with_device_deadline(
        true,
        true,
        40,
        200,
        false,
        180,
        &slot.snapshot(),
    ));
    slot.publish_idle(40, 40)
        .unwrap_or_else(|error| panic!("due device idle should publish: {error}"));
    assert!(!completed_quantum_clamp_is_settled_with_device_deadline(
        true,
        true,
        40,
        40,
        false,
        0,
        &slot.snapshot(),
    ));
    slot.clear_device_io_active();

    slot.arm_external_state_restore_ceiling(41)
        .unwrap_or_else(|error| panic!("extended ceiling should publish: {error}"));
    assert!(!completed_quantum_clamp_is_settled(
        true,
        true,
        40,
        200,
        false,
        &slot.snapshot(),
    ));
}

#[test]
fn completed_clamp_rejects_unacknowledged_or_active_boundary() {
    let slot = crucible_qemu_shmem::NodeSlot::new(crucible_qemu_shmem::KIND_VM);
    let snapshot = slot.snapshot();

    assert!(completed_quantum_clamp_is_settled(
        true, true, 0, 0, false, &snapshot,
    ));
    assert!(!completed_quantum_clamp_is_settled(
        false, false, 0, 0, false, &snapshot,
    ));
    assert!(!completed_quantum_clamp_is_settled(
        true, true, 0, 0, true, &snapshot,
    ));

    slot.publish_idle(0, 10)
        .unwrap_or_else(|error| panic!("fresh idle deadline should publish: {error}"));
    assert!(completed_quantum_clamp_is_settled(
        true,
        true,
        0,
        0,
        false,
        &slot.snapshot(),
    ));
}

#[test]
fn completed_clamp_uses_current_coordinate_after_device_progress() {
    let slot = crucible_qemu_shmem::NodeSlot::new(crucible_qemu_shmem::KIND_VM);
    slot.arm_external_state_restore_ceiling(200)
        .unwrap_or_else(|error| panic!("idle ceiling should publish: {error}"));
    slot.publish_idle(40, 200)
        .unwrap_or_else(|error| panic!("idle state should publish: {error}"));
    slot.publish_scheduler_advance(
        authorize_advance_ceiling(40, 40, None)
            .unwrap_or_else(|error| panic!("clamp should authorize: {error}")),
        crucible_qemu_shmem::AdvanceStopCondition::Ceiling,
    )
    .unwrap_or_else(|error| panic!("clamp should publish: {error}"));
    slot.mark_running();
    slot.publish_control_boundary(40, 0)
        .unwrap_or_else(|error| panic!("post-device boundary should publish: {error}"));
    slot.mark_running();
    let snapshot = slot.snapshot();

    assert!(completed_quantum_clamp_is_settled(
        true, true, 40, 40, false, &snapshot,
    ));
    assert!(!completed_quantum_clamp_is_settled(
        true, true, 40, 200, false, &snapshot,
    ));

    slot.publish_idle(40, 180)
        .unwrap_or_else(|error| panic!("fresh post-device deadline should publish: {error}"));
    assert!(completed_quantum_clamp_is_settled(
        true,
        true,
        40,
        40,
        false,
        &slot.snapshot(),
    ));
}

#[cfg(target_os = "linux")]
struct TestNinepCoordinator;

#[cfg(target_os = "linux")]
impl QemuNinepFaultCoordinator for TestNinepCoordinator {
    fn service_ninep_io(
        &mut self,
        servicer: &mut QemuLive9pIoServicer,
        guest_icount: u64,
    ) -> Result<crate::QemuLive9pIoServiceStep, QemuAsyncDriverRuntimeError> {
        servicer.service(guest_icount).map_err(|source| {
            QemuAsyncDriverRuntimeError::new("test 9p coordinator", source.to_string())
        })
    }
}

#[cfg(target_os = "linux")]
fn private_region_pair() -> Result<(std::fs::File, std::fs::File, u64), Box<dyn std::error::Error>>
{
    use std::io::Write;

    let allocation = crucible_qemu_shmem::RegionAllocation::new_model(
        crucible_qemu_shmem::RegionConfig::new(1, 4),
    )?;
    let layout = allocation.layout();
    let bytes = allocation.setup_region_bytes()?;
    let mut source = std::fs::File::from(crate::spawn::memfd_region(layout.region_size)?);
    source.write_all(&bytes)?;
    let mut child = std::fs::File::from(crate::spawn::memfd_region(layout.region_size)?);
    child.write_all(&bytes)?;
    Ok((source, child, layout.region_size))
}

#[cfg(target_os = "linux")]
#[test]
fn hot_fork_rejects_pending_on_demand_fingerprint_request() -> Result<(), Box<dyn std::error::Error>>
{
    use std::os::fd::AsFd;

    let (source_region, child_region, region_len) = private_region_pair()?;
    let source_wake = tempfile::tempfile()?;
    let child_wake = tempfile::tempfile()?;
    let mut source = QemuLiveHostIoRuntime::from_shmem_fd(
        source_region.as_fd(),
        source_wake.as_fd(),
        region_len,
        0,
    )?;
    let request = source.region.fingerprint_sample(0)?.request_capture_v1();

    let error = match source.clone_hot_fork_host_io_continuation(
        ContentHash::from_bytes(b"pending-fingerprint-request"),
        child_region.as_fd(),
        child_wake.as_fd(),
        region_len,
        None,
    ) {
        Ok(_) => return Err("pending fingerprint request must reject hot fork".into()),
        Err(error) => error,
    };

    assert_eq!(request & 1, 1);
    assert!(
        error
            .to_string()
            .contains("fingerprint capture request remains pending")
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn hot_fork_clone_reconstructs_private_host_devices_without_aliasing_source()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::fd::AsFd;

    let (source_region, child_region, region_len) = private_region_pair()?;
    let source_wake = tempfile::tempfile()?;
    let child_wake = tempfile::tempfile()?;
    let block =
        QemuLiveBlockIoServicer::from_shmem_fd(source_region.as_fd(), region_len, 0, 16 * 1024)?;
    let ninep = QemuLive9pIoServicer::from_shmem_fd(source_region.as_fd(), region_len, 0)?;
    let accelerator =
        QemuLiveAcceleratorServicer::from_shmem_fd(source_region.as_fd(), region_len, 0)?;
    let mut source = QemuLiveHostIoRuntime::from_shmem_fd(
        source_region.as_fd(),
        source_wake.as_fd(),
        region_len,
        0,
    )?
    .with_block_servicer(block, BlockIoDiagnostics::shared())?
    .with_ninep_servicer(ninep, NinepIoDiagnostics::shared())
    .with_accelerator_servicer(accelerator);
    let binding = ContentHash::from_bytes(b"branch-private-host-io");
    let before = source.checkpoint_host_io(binding)?;
    let source_block = source
        .shared_block_device()
        .ok_or("source block device should be present")?;

    let mut child = source.clone_hot_fork_host_io_continuation(
        binding,
        child_region.as_fd(),
        child_wake.as_fd(),
        region_len,
        None,
    )?;

    assert_eq!(source.checkpoint_host_io(binding)?, before);
    assert_eq!(child.checkpoint_host_io(binding)?, before);
    let child_block = child
        .shared_block_device()
        .ok_or("child block device should be present")?;
    assert!(!source_block.ptr_eq(&child_block));
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn hot_fork_clone_does_not_fall_back_to_uncoordinated_ninep_service()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::fd::AsFd;

    let (source_region, child_region, region_len) = private_region_pair()?;
    let source_wake = tempfile::tempfile()?;
    let child_wake = tempfile::tempfile()?;
    let ninep = QemuLive9pIoServicer::from_shmem_fd(source_region.as_fd(), region_len, 0)?;
    let mut source = QemuLiveHostIoRuntime::from_shmem_fd(
        source_region.as_fd(),
        source_wake.as_fd(),
        region_len,
        0,
    )?
    .with_ninep_servicer(ninep, NinepIoDiagnostics::shared());
    source.install_ninep_fault_coordinator(Box::new(TestNinepCoordinator))?;
    let mut child = source.clone_hot_fork_host_io_continuation(
        ContentHash::from_bytes(b"ninep-coordinator-isolation"),
        child_region.as_fd(),
        child_wake.as_fd(),
        region_len,
        None,
    )?;
    let snapshot = crucible_qemu_shmem::NodeSlot::new(crucible_qemu_shmem::KIND_VM).snapshot();

    let error = match child.service_ninep_io_for_test(&snapshot) {
        Ok(serviced) => {
            panic!("a hot-fork child must require a fresh 9p coordinator, serviced={serviced}")
        }
        Err(error) => error,
    };
    assert!(
        error
            .to_string()
            .contains("requires a fresh signal coordinator"),
        "unexpected missing-coordinator error: {error}"
    );

    child.install_ninep_fault_coordinator(Box::new(TestNinepCoordinator))?;
    assert!(!child.service_ninep_io_for_test(&snapshot)?);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn hot_fork_clone_requires_and_accepts_fresh_child_console()
-> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;

    let (source_region, child_region, region_len) = private_region_pair()?;
    let source_wake = tempfile::tempfile()?;
    let child_wake = tempfile::tempfile()?;
    let (mut source_writer, reader) = UnixStream::pair()?;
    let console = crate::console_observation::QemuConsoleObservationReader::new(
        reader,
        crate::console_observation::QemuConsoleObservationSpool::new(),
    )?;
    let mut source = QemuLiveHostIoRuntime::from_shmem_fd(
        source_region.as_fd(),
        source_wake.as_fd(),
        region_len,
        0,
    )?
    .with_console_observation(console)?;

    let missing = source.clone_hot_fork_host_io_continuation(
        ContentHash::from_bytes(b"unsupported-console"),
        child_region.as_fd(),
        child_wake.as_fd(),
        region_len,
        None,
    );
    assert!(missing.is_err());

    let (mut child_writer, child_reader) = UnixStream::pair()?;
    let child_console = crate::QemuHotForkChildConsoleObservation::from_stream(child_reader)?;
    let child_spool = child_console.spool();
    let mut child = source.clone_hot_fork_host_io_continuation(
        ContentHash::from_bytes(b"branch-private-console"),
        child_region.as_fd(),
        child_wake.as_fd(),
        region_len,
        Some(child_console),
    )?;
    source_writer.write_all(b"source-only")?;
    child_writer.write_all(b"child-only")?;
    let _completion =
        child.await_child(QemuAsyncWait::AdvanceCompletion, Duration::from_millis(100));
    assert_eq!(child_spool.take()?, b"child-only");
    drop(child);
    Ok(())
}

#[test]
fn active_device_io_freeze_holds_both_unpinned_and_due_idle_publications_pending() {
    let slot = crucible_qemu_shmem::NodeSlot::default();
    let ceiling = match authorize_advance_ceiling(0, 1_000, None) {
        Ok(ceiling) => ceiling,
        Err(error) => panic!("ceiling should authorize: {error}"),
    };
    assert!(
        slot.publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
            .is_ok()
    );
    slot.mark_device_io_active();
    assert!(slot.publish_idle(500, IDLE_WAKE_NONE).is_ok());
    assert!(device_io_freeze_is_pending(&slot.snapshot()));

    // A due completion (`idle_wake_icount == current_icount`) while
    // `device_io_active != 0` is awaiting guest polling, not a quiesced stop.
    assert!(slot.publish_idle(500, 500).is_ok());
    assert!(device_io_freeze_is_pending(&slot.snapshot()));

    // A future device deadline above `current_icount` is not a zero-length
    // freeze; clearing `device_io_active` releases the guard completely.
    assert!(slot.publish_idle(500, 600).is_ok());
    assert!(!device_io_freeze_is_pending(&slot.snapshot()));
    // With deadline awareness, unpinned (0) or due (<= 500) device I/O stays
    // pending even when `idle_wake_icount` holds a future timer (600 > 500).
    assert!(device_io_freeze_is_pending_with_deadline(
        &slot.snapshot(),
        0
    ));
    assert!(device_io_freeze_is_pending_with_deadline(
        &slot.snapshot(),
        500
    ));
    assert!(!device_io_freeze_is_pending_with_deadline(
        &slot.snapshot(),
        600
    ));

    slot.clear_device_io_active();
    assert!(slot.publish_idle(500, 500).is_ok());
    assert!(!device_io_freeze_is_pending(&slot.snapshot()));
    assert!(slot.publish_idle(500, IDLE_WAKE_NONE).is_ok());
    assert!(!device_io_freeze_is_pending(&slot.snapshot()));
}

#[cfg(target_os = "linux")]
#[test]
fn completed_quantum_clamp_fast_skips_when_settled_and_falls_back_when_devices_require_fence()
-> Result<(), Box<dyn std::error::Error>> {
    use std::io::{Read, Write};
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;

    let allocation = crucible_qemu_shmem::RegionAllocation::new_model(
        crucible_qemu_shmem::RegionConfig::new(1, 4),
    )?;
    let layout = allocation.layout();
    let bytes = allocation.setup_region_bytes()?;
    let mut shmem = std::fs::File::from(crate::spawn::memfd_region(layout.region_size)?);
    shmem.write_all(&bytes)?;
    let (mut wake_notifications, wake) = UnixStream::pair()?;
    wake_notifications.set_nonblocking(true)?;
    let mut plugin = crucible_qemu_shmem::mmap_setup_region(shmem.as_fd(), layout.region_size)?;

    // Case 1: No device servicers attached, settled below ceiling with a
    // staged fault event -> fast-skips signal_wake(), revokes unused tail, and
    // drains the fault event.
    let ceiling = authorize_advance_ceiling(0, 500, None)?;
    plugin
        .node_slot(0)?
        .publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)?;
    plugin.node_slot(0)?.publish_settled_icount(200, 500)?;
    {
        let transport = plugin.fault_event_transport_mut(0)?;
        crucible_qemu_shmem::enqueue_fault_event(
            transport.ring,
            transport.slots,
            transport.arena_header,
            transport.arena,
            transport.arena_region_offset,
            crucible_qemu_shmem::FaultEventHeaderV1 {
                command_kind: crucible_qemu_shmem::FaultCommandKind::MemoryAccessTransform,
                outcome: crucible_qemu_shmem::FaultEventOutcomeV1::Applied,
                event_sequence: 1,
                rule_command_sequence: 1,
                observed_icount: 200,
                model_phase: 18,
                target_kind: 4,
                generation: 1,
                binding_hash: [1; 32],
                opportunity_hash: [2; 32],
                action_hash: [3; 32],
                target_hash: [4; 32],
                before_hash: [5; 32],
                after_hash: [6; 32],
                evidence_hash: [0; 32],
                payload_hash: [0; 32],
                payload_offset: 0,
                payload_length: 0,
            },
            b"y",
        )?;
    }

    let mut runtime = QemuLiveHostIoRuntime::from_shmem_fd_with_poll_interval(
        shmem.as_fd(),
        wake.as_fd(),
        layout.region_size,
        0,
        Duration::from_millis(1),
    )?;
    let snapshot = plugin.node_slot(0)?.snapshot();
    assert!(snapshot.settles_current_advance());
    runtime.clamp_completed_quantum_or_fast_skip(
        &snapshot,
        false,
        false,
        Duration::from_secs(1),
    )?;

    // No signal_wake() control boundary was requested (token stayed odd and
    // wake socket received zero bytes), unused tail was revoked to 200, and
    // the fault event was drained.
    let after = plugin.node_slot(0)?.snapshot();
    assert_eq!(after.control_boundary_ack & 1, 1);
    assert_eq!(after.max_advance_icount, 200);
    assert_eq!(runtime.staged_fault_events.len(), 1);
    let mut buf = [0_u8; 8];
    assert!(matches!(
        wake_notifications.read(&mut buf),
        Err(ref error) if error.kind() == std::io::ErrorKind::WouldBlock
    ));

    // Case 2: With a 9p servicer attached and STATUS_IDLE + settled + empty
    // rings, fast-skip still succeeds without waking QEMU.
    let ninep = QemuLive9pIoServicer::from_shmem_fd(shmem.as_fd(), layout.region_size, 0)?;
    let mut device_runtime = QemuLiveHostIoRuntime::from_shmem_fd_with_poll_interval(
        shmem.as_fd(),
        wake.as_fd(),
        layout.region_size,
        0,
        Duration::from_millis(1),
    )?
    .with_ninep_servicer(ninep, NinepIoDiagnostics::shared());
    let ceiling2 = authorize_advance_ceiling(200, 600, None)?;
    plugin
        .node_slot(0)?
        .publish_scheduler_advance(ceiling2, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)?;
    plugin.node_slot(0)?.publish_idle(300, 600)?;
    plugin.node_slot(0)?.publish_settled_icount(300, 600)?;
    let idle_settled = plugin.node_slot(0)?.snapshot();
    assert_eq!(idle_settled.status, STATUS_IDLE);
    assert!(idle_settled.settles_current_advance());
    device_runtime.clamp_completed_quantum_or_fast_skip(
        &idle_settled,
        false,
        false,
        Duration::from_secs(1),
    )?;
    assert_eq!(plugin.node_slot(0)?.snapshot().max_advance_icount, 300);
    assert_eq!(plugin.node_slot(0)?.snapshot().control_boundary_ack & 1, 1);
    assert!(matches!(
        wake_notifications.read(&mut buf),
        Err(ref error) if error.kind() == std::io::ErrorKind::WouldBlock
    ));

    // Case 3: With a device servicer attached and STATUS_RUNNING (even at
    // exact ceiling), fast-skip must fall back to full clamp with signal_wake().
    let ceiling3 = authorize_advance_ceiling(300, 400, None)?;
    plugin
        .node_slot(0)?
        .publish_scheduler_advance(ceiling3, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)?;
    plugin.node_slot(0)?.publish_reached_icount(400)?;
    let running_at_ceiling = plugin.node_slot(0)?.snapshot();
    drop(wake);
    wake_notifications.set_nonblocking(false)?;
    let host = std::thread::spawn(move || {
        device_runtime.clamp_completed_quantum_or_fast_skip(
            &running_at_ceiling,
            false,
            false,
            Duration::from_secs(1),
        )
    });
    wake_notifications.read_exact(&mut buf)?;
    assert_eq!(u64::from_ne_bytes(buf), 1);
    let requested = plugin.node_slot(0)?.snapshot();
    assert_eq!(requested.control_boundary_ack & 1, 0);
    plugin.node_slot(0)?.publish_control_boundary(400, 0)?;
    plugin.node_slot(0)?.acknowledge_control_boundary();
    host.join()
        .map_err(|_panic| "full-clamp fallback thread panicked")??;
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn advance_poll_keeps_quantum_pending_while_block_inbound_ring_has_unconsumed_response()
-> Result<(), Box<dyn std::error::Error>> {
    use std::io::{Read, Write};
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;

    let allocation = crucible_qemu_shmem::RegionAllocation::new_model(
        crucible_qemu_shmem::RegionConfig::new(1, 4),
    )?;
    let layout = allocation.layout();
    let bytes = allocation.setup_region_bytes()?;
    let mut shmem = std::fs::File::from(crate::spawn::memfd_region(layout.region_size)?);
    shmem.write_all(&bytes)?;
    let (mut wake_notifications, wake) = UnixStream::pair()?;
    wake_notifications.set_nonblocking(true)?;
    let mut plugin = crucible_qemu_shmem::mmap_setup_region(shmem.as_fd(), layout.region_size)?;

    // Install a live block servicer with a genuine in-flight write whose
    // deterministic completion deadline D2 = 1_100 lies strictly beyond the
    // quantum ceiling (500).
    let latency = crucible_device::BlockLatency::new(0, 1_000, 0, 0, 0);
    let mut block = QemuLiveBlockIoServicer::from_shmem_fd_with_base_and_latency(
        shmem.as_fd(),
        layout.region_size,
        0,
        crucible_device::BaseImage::new(vec![0_u8; 16 * 1024]),
        latency,
    )?;
    {
        let blk_slot = crucible_qemu_shmem::SLOT_BLK_IO as u32;
        let write_payload = crucible_device::BlockRequest::write(0, 0, vec![0xaa; 512]).encode()?;
        let write_frame = crucible_qemu_shmem::FrameEntry::new(100, 0, 0, &write_payload)?;
        let pair = plugin.node_directed_ring_pair_mut(0, 0, blk_slot, blk_slot, 0)?;
        pair.first
            .header
            .enqueue(pair.first.entries, &write_frame)?;
    }
    let _step = block.service(100)?;
    let d2 = block
        .next_completion_icount()?
        .ok_or("in-flight write should retain future completion deadline D2")?;
    assert!(d2 > 500, "D2 ({d2}) must lie strictly beyond ceiling 500");

    let mut runtime = QemuLiveHostIoRuntime::from_shmem_fd_with_poll_interval(
        shmem.as_fd(),
        wake.as_fd(),
        layout.region_size,
        0,
        Duration::from_millis(2),
    )?
    .with_block_servicer(block, BlockIoDiagnostics::shared())?;

    // Publish an idle, settled boundary at 300 under ceiling 500 while D2 > 500
    // is pinned in the servicer and an earlier due response (D1 = 300) remains
    // unconsumed in `SLOT_BLK_IO`'s inbound ring (`pair.second`).
    let ceiling = authorize_advance_ceiling(0, 500, None)?;
    plugin
        .node_slot(0)?
        .publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)?;
    plugin.node_slot(0)?.mark_device_io_active();
    plugin
        .node_slot(0)?
        .store_device_completion_deadline_tick(d2);
    plugin.node_slot(0)?.publish_idle(300, d2)?;
    plugin.node_slot(0)?.publish_settled_icount(300, 500)?;
    {
        let blk_slot = crucible_qemu_shmem::SLOT_BLK_IO as u32;
        let pair = plugin.node_directed_ring_pair_mut(0, 0, blk_slot, blk_slot, 0)?;
        let response = crucible_qemu_shmem::FrameEntry::new(300, blk_slot, 1, b"d1-resp")?;
        pair.second.header.enqueue(pair.second.entries, &response)?;
    }

    assert!(runtime.block_inbound_has_unconsumed_frames()?);

    // While `pair.second` holds an unconsumed response, `poll_advance_completion`
    // must keep the quantum pending even though `slot_deadline == D2 > ceiling`,
    // and must ring the wake doorbell again after a backstop timeout.
    let outcome = runtime.poll_advance_completion(Duration::from_millis(12))?;
    assert_eq!(outcome, QemuAsyncWaitOutcome::TimedOut);
    assert_eq!(plugin.node_slot(0)?.device_completion_deadline_tick(), d2);
    let mut wake_bytes = Vec::new();
    let mut chunk = [0_u8; 64];
    loop {
        match wake_notifications.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => wake_bytes.extend_from_slice(&chunk[..read]),
            Err(ref error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(error) => return Err(error.into()),
        }
    }
    // Initial poll doorbell + at least one backstop retry doorbell.
    assert!(
        wake_bytes.len() >= 16,
        "expected initial + backstop wake doorbells, got {} bytes",
        wake_bytes.len()
    );

    // Once QEMU drains `pair.second`, the boundary settles cleanly even while
    // `device_io_active != 0` and D2 > ceiling remains pinned in flight.
    {
        let blk_slot = crucible_qemu_shmem::SLOT_BLK_IO as u32;
        let pair = plugin.node_directed_ring_pair_mut(0, 0, blk_slot, blk_slot, 0)?;
        let dequeued = pair.second.header.dequeue(pair.second.entries)?;
        assert!(dequeued.is_some());
    }
    assert!(!runtime.block_inbound_has_unconsumed_frames()?);
    drop(wake);

    let host = std::thread::spawn(move || runtime.poll_advance_completion(Duration::from_secs(2)));
    for _ in 0..500 {
        let snapshot = plugin.node_slot(0)?.snapshot();
        if snapshot.control_boundary_ack & 1 == 0 {
            plugin.node_slot(0)?.publish_control_boundary(300, 0)?;
            plugin.node_slot(0)?.publish_idle(300, d2)?;
            plugin.node_slot(0)?.acknowledge_control_boundary();
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let outcome = host
        .join()
        .map_err(|_panic| "advance poll thread panicked")??;
    assert_eq!(outcome, QemuAsyncWaitOutcome::Completed);
    Ok(())
}
