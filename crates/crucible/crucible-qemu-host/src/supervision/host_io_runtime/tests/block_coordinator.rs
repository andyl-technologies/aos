//! Block coordinator startup and hot-fork ownership tests.

use super::*;

struct TestBlockCoordinator;

impl QemuBlockFaultCoordinator for TestBlockCoordinator {
    fn apply_boundary_actions(
        &mut self,
        _servicer: &mut QemuLiveBlockIoServicer,
        _coordinate: crucible_engine::model::FaultCoordinate,
        _evaluation_sequence: u64,
        _actions: &[crucible_engine::model::ResolvedBindingAction],
    ) -> Result<(), QemuAsyncDriverRuntimeError> {
        Ok(())
    }

    fn service_block_io(
        &mut self,
        servicer: &mut QemuLiveBlockIoServicer,
        guest_icount: u64,
    ) -> Result<crate::QemuLiveBlockIoServiceStep, QemuAsyncDriverRuntimeError> {
        servicer.service(guest_icount).map_err(|source| {
            QemuAsyncDriverRuntimeError::new("test block coordinator", source.to_string())
        })
    }
}

#[cfg(target_os = "linux")]
#[test]
fn empty_block_poll_does_not_block_late_fault_coordinator_installation()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::fd::AsFd;

    let (region, _unused_region, region_len) = private_region_pair()?;
    let wake = tempfile::tempfile()?;
    let block = QemuLiveBlockIoServicer::from_shmem_fd(region.as_fd(), region_len, 0, 16 * 1024)?;
    let mut runtime =
        QemuLiveHostIoRuntime::from_shmem_fd(region.as_fd(), wake.as_fd(), region_len, 0)?
            .with_block_servicer(block, BlockIoDiagnostics::shared())?;
    let snapshot = runtime.region.node_slot(0)?.snapshot();

    assert!(!runtime.service_block_io(&snapshot)?);
    assert!(
        !runtime
            .block
            .as_ref()
            .ok_or("block servicer should be present")?
            .worker
            .work_in_flight()
    );
    runtime.install_block_fault_coordinator(Box::new(TestBlockCoordinator))?;
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn hot_fork_clone_requires_fresh_branch_local_fault_coordinator()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::fd::AsFd;

    let (source_region, child_region, region_len) = private_region_pair()?;
    let source_wake = tempfile::tempfile()?;
    let child_wake = tempfile::tempfile()?;
    let block =
        QemuLiveBlockIoServicer::from_shmem_fd(source_region.as_fd(), region_len, 0, 16 * 1024)?;
    let mut source = QemuLiveHostIoRuntime::from_shmem_fd(
        source_region.as_fd(),
        source_wake.as_fd(),
        region_len,
        0,
    )?
    .with_block_servicer(block, BlockIoDiagnostics::shared())?;
    source.install_block_fault_coordinator(Box::new(TestBlockCoordinator))?;
    let binding = ContentHash::from_bytes(b"coordinator-isolation");
    let mut child = source.clone_hot_fork_host_io_continuation(
        binding,
        child_region.as_fd(),
        child_wake.as_fd(),
        region_len,
        None,
    )?;
    let coordinate = crucible_engine::model::FaultCoordinate {
        virtual_ticks: 0,
        retired_instructions: Some(0),
    };

    assert!(
        child
            .apply_block_boundary_actions(coordinate, 0, &[])
            .is_err()
    );
    child.install_block_fault_coordinator(Box::new(TestBlockCoordinator))?;
    child.apply_block_boundary_actions(coordinate, 0, &[])?;
    Ok(())
}

struct CountingBlockCoordinator {
    calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl QemuBlockFaultCoordinator for CountingBlockCoordinator {
    fn apply_boundary_actions(
        &mut self,
        _servicer: &mut QemuLiveBlockIoServicer,
        _coordinate: crucible_engine::model::FaultCoordinate,
        _evaluation_sequence: u64,
        _actions: &[crucible_engine::model::ResolvedBindingAction],
    ) -> Result<(), QemuAsyncDriverRuntimeError> {
        Ok(())
    }

    fn service_block_io(
        &mut self,
        servicer: &mut QemuLiveBlockIoServicer,
        guest_icount: u64,
    ) -> Result<crate::QemuLiveBlockIoServiceStep, QemuAsyncDriverRuntimeError> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        servicer.service(guest_icount).map_err(|source| {
            QemuAsyncDriverRuntimeError::new("counting block coordinator", source.to_string())
        })
    }
}

#[cfg(target_os = "linux")]
#[test]
fn pinned_block_io_skips_redundant_worker_dispatches_at_same_icount()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::fd::AsFd;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let (region, _unused_region, region_len) = private_region_pair()?;
    let wake = tempfile::tempfile()?;
    let mut plugin = crucible_qemu_shmem::mmap_setup_region(region.as_fd(), region_len)?;
    let ceiling = authorize_advance_ceiling(0, 10_000_000, None)?;
    plugin
        .node_slot(0)?
        .publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)?;
    plugin.node_slot(0)?.publish_reached_icount(1_000)?;
    plugin.node_slot(0)?.mark_device_io_active();

    let payload = crucible_device::BlockRequest::read(1, 0, 512).encode()?;
    let frame = crucible_qemu_shmem::FrameEntry::new(1_000, 0, 1, &payload)?;
    {
        let pair = plugin.node_directed_ring_pair_mut(
            0,
            0,
            crucible_qemu_shmem::SLOT_BLK_IO as u32,
            crucible_qemu_shmem::SLOT_BLK_IO as u32,
            0,
        )?;
        pair.first.header.enqueue(pair.first.entries, &frame)?;
    }

    let calls = Arc::new(AtomicUsize::new(0));
    let block = QemuLiveBlockIoServicer::from_shmem_fd(region.as_fd(), region_len, 0, 16 * 1024)?;
    let mut runtime =
        QemuLiveHostIoRuntime::from_shmem_fd(region.as_fd(), wake.as_fd(), region_len, 0)?
            .with_block_servicer(block, BlockIoDiagnostics::shared())?;
    runtime.install_block_fault_coordinator(Box::new(CountingBlockCoordinator {
        calls: Arc::clone(&calls),
    }))?;

    // Drain the queued request until it is pinned and the outbound ring is empty.
    for _ in 0..200 {
        let snapshot = runtime.region.node_slot(0)?.snapshot();
        let _ = runtime.service_block_io(&snapshot)?;
        let deadline = runtime
            .region
            .node_slot(0)?
            .device_completion_deadline_tick();
        if deadline != 0
            && !runtime
                .block
                .as_ref()
                .ok_or("block servicer should be present")?
                .worker
                .work_in_flight()
            && runtime
                .block
                .as_ref()
                .ok_or("block servicer should be present")?
                .last_quiescent_check_icount
                == Some(1_000)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }

    let pinned = runtime.region.node_slot(0)?.snapshot();
    let pinned_deadline = runtime
        .region
        .node_slot(0)?
        .device_completion_deadline_tick();
    assert!(pinned_deadline > 1_000);
    let calls_after_quiescent = calls.load(Ordering::SeqCst);
    assert!(calls_after_quiescent > 0);

    // Repeated polls while current_icount stays below the pinned deadline must
    // short-circuit without dispatching redundant background worker passes.
    for _ in 0..10 {
        assert!(!runtime.service_block_io(&pinned)?);
        assert!(
            !runtime
                .block
                .as_ref()
                .ok_or("block servicer should be present")?
                .worker
                .work_in_flight()
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), calls_after_quiescent);

    // Advancing guest current_icount to the pinned deadline must dispatch again
    // and deliver the completion.
    plugin
        .node_slot(0)?
        .publish_reached_icount(pinned_deadline)?;
    let at_deadline = runtime.region.node_slot(0)?.snapshot();
    let mut delivered = false;
    for _ in 0..200 {
        if runtime.service_block_io(&at_deadline)? {
            delivered = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(delivered);
    assert!(calls.load(Ordering::SeqCst) > calls_after_quiescent);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn advance_poll_wakes_parked_guest_while_pinned_block_io_awaits_deadline()
-> Result<(), Box<dyn std::error::Error>> {
    use std::io::Read;
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;

    let (region, _unused_region, region_len) = private_region_pair()?;
    let (mut wake_notifications, wake) = UnixStream::pair()?;
    wake_notifications.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut plugin = crucible_qemu_shmem::mmap_setup_region(region.as_fd(), region_len)?;
    let ceiling = authorize_advance_ceiling(0, 10_000_000, None)?;
    plugin
        .node_slot(0)?
        .publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)?;
    plugin.node_slot(0)?.publish_reached_icount(1_000)?;
    plugin.node_slot(0)?.mark_device_io_active();

    let payload = crucible_device::BlockRequest::read(1, 0, 512).encode()?;
    let frame = crucible_qemu_shmem::FrameEntry::new(1_000, 0, 1, &payload)?;
    {
        let pair = plugin.node_directed_ring_pair_mut(
            0,
            0,
            crucible_qemu_shmem::SLOT_BLK_IO as u32,
            crucible_qemu_shmem::SLOT_BLK_IO as u32,
            0,
        )?;
        pair.first.header.enqueue(pair.first.entries, &frame)?;
    }

    let block = QemuLiveBlockIoServicer::from_shmem_fd(region.as_fd(), region_len, 0, 16 * 1024)?;
    let mut runtime = QemuLiveHostIoRuntime::from_shmem_fd_with_poll_interval(
        region.as_fd(),
        wake.as_fd(),
        region_len,
        0,
        Duration::from_millis(1),
    )?
    .with_block_servicer(block, BlockIoDiagnostics::shared())?;
    drop(wake);

    let host = std::thread::spawn(move || runtime.poll_advance_completion(Duration::from_secs(5)));

    // The first wake comes from intake pinning; keep the guest "parked" below
    // the deadline (simulating a missed wake on a pipelined submit) and verify
    // that the host still sends a follow-up backstop wake rather than starving
    // backstop_timeouts via redundant block worker dispatches.
    let mut buf = [0_u8; 8];
    wake_notifications.read_exact(&mut buf)?;
    assert_eq!(u64::from_ne_bytes(buf), 1);
    wake_notifications.read_exact(&mut buf)?;
    assert_eq!(u64::from_ne_bytes(buf), 1);

    plugin.node_slot(0)?.publish_reached_icount(10_000_000)?;
    // Drain the delivered block response from `pair.second`, clear
    // `device_io_active`, and acknowledge the completed-quantum control
    // boundary requested by the host after device work completed during the
    // advance.
    for _ in 0..500 {
        {
            let pair = plugin.node_directed_ring_pair_mut(
                0,
                0,
                crucible_qemu_shmem::SLOT_BLK_IO as u32,
                crucible_qemu_shmem::SLOT_BLK_IO as u32,
                0,
            )?;
            if pair.second.header.dequeue(pair.second.entries)?.is_some() {
                plugin.node_slot(0)?.clear_device_io_active();
            }
        }
        let snapshot = plugin.node_slot(0)?.snapshot();
        if snapshot.control_boundary_ack & 1 == 0 {
            plugin
                .node_slot(0)?
                .publish_control_boundary(10_000_000, 0)?;
            plugin.node_slot(0)?.acknowledge_control_boundary();
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let completed = host
        .join()
        .map_err(|_panic| "advance poll thread panicked")??;
    assert_eq!(completed, QemuAsyncWaitOutcome::Completed);
    Ok(())
}

struct BarrierTighteningBlockCoordinator {
    entered_second_pass: std::sync::Arc<std::sync::Barrier>,
    request_enqueued: std::sync::Arc<std::sync::Barrier>,
    dequeued_and_tightened: std::sync::Arc<std::sync::Barrier>,
    release_worker: std::sync::Arc<std::sync::Barrier>,
    pass: usize,
}

impl QemuBlockFaultCoordinator for BarrierTighteningBlockCoordinator {
    fn apply_boundary_actions(
        &mut self,
        _servicer: &mut QemuLiveBlockIoServicer,
        _coordinate: crucible_engine::model::FaultCoordinate,
        _evaluation_sequence: u64,
        _actions: &[crucible_engine::model::ResolvedBindingAction],
    ) -> Result<(), QemuAsyncDriverRuntimeError> {
        Ok(())
    }

    fn service_block_io(
        &mut self,
        servicer: &mut QemuLiveBlockIoServicer,
        guest_icount: u64,
    ) -> Result<crate::QemuLiveBlockIoServiceStep, QemuAsyncDriverRuntimeError> {
        self.pass += 1;
        if self.pass == 2 {
            // Wait for the guest to enqueue a tighter request after the owner's
            // pre-dispatch pin already cached the looser deadline D2.
            self.entered_second_pass.wait();
            self.request_enqueued.wait();
            let _ = servicer.pin_next_request_completion().map_err(|source| {
                QemuAsyncDriverRuntimeError::new("barrier pin", source.to_string())
            })?;
            let intake = servicer.process_one_storage_request().map_err(|source| {
                QemuAsyncDriverRuntimeError::new("barrier intake", source.to_string())
            })?;
            // Hold the worker in flight after dequeuing the tighter request
            // (so the outbound ring is empty and the node slot holds D1) while
            // the owner thread invokes `publish_device_completion_deadline`.
            self.dequeued_and_tightened.wait();
            self.release_worker.wait();
            let delivery = servicer
                .advance_storage_to(guest_icount)
                .map_err(|source| {
                    QemuAsyncDriverRuntimeError::new("barrier delivery", source.to_string())
                })?;
            return Ok(crate::QemuLiveBlockIoServiceStep {
                processed: intake.processed,
                write_frames_processed: intake.write_frames_processed,
                delivered: delivery.delivered,
                first_request_icount: intake.first_request_icount,
                computed_completion_icount: intake.computed_completion_icount,
                next_completion_icount: delivery.next_completion_icount,
                choice_pause_icount: None,
            });
        }
        servicer.service(guest_icount).map_err(|source| {
            QemuAsyncDriverRuntimeError::new("barrier block coordinator", source.to_string())
        })
    }
}

#[cfg(target_os = "linux")]
#[test]
fn publish_device_completion_deadline_preserves_tighter_worker_deadline_while_in_flight()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::fd::AsFd;
    use std::sync::{Arc, Barrier};

    let (region, _unused_region, region_len) = private_region_pair()?;
    let wake = tempfile::tempfile()?;
    let mut plugin = crucible_qemu_shmem::mmap_setup_region(region.as_fd(), region_len)?;
    let ceiling = authorize_advance_ceiling(0, 100_000_000, None)?;
    plugin
        .node_slot(0)?
        .publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)?;
    plugin.node_slot(0)?.publish_reached_icount(1_000)?;
    plugin.node_slot(0)?.mark_device_io_active();

    let latency = crucible_device::BlockLatency {
        read_base_ns: 1_000,
        write_base_ns: 1_000,
        flush_ns: 1_000,
        get_length_ns: 1_000,
        per_byte_ns: 1,
    };
    let block = QemuLiveBlockIoServicer::from_shmem_fd_with_base_and_latency(
        region.as_fd(),
        region_len,
        0,
        crucible_device::BaseImage::new(vec![0_u8; 16 * 1024]),
        latency,
    )?;
    let mut runtime =
        QemuLiveHostIoRuntime::from_shmem_fd(region.as_fd(), wake.as_fd(), region_len, 0)?
            .with_block_servicer(block, BlockIoDiagnostics::shared())?;

    let entered_second_pass = Arc::new(Barrier::new(2));
    let request_enqueued = Arc::new(Barrier::new(2));
    let dequeued_and_tightened = Arc::new(Barrier::new(2));
    let release_worker = Arc::new(Barrier::new(2));
    runtime.install_block_fault_coordinator(Box::new(BarrierTighteningBlockCoordinator {
        entered_second_pass: Arc::clone(&entered_second_pass),
        request_enqueued: Arc::clone(&request_enqueued),
        dequeued_and_tightened: Arc::clone(&dequeued_and_tightened),
        release_worker: Arc::clone(&release_worker),
        pass: 0,
    }))?;

    // Pass 1: admit a slower 4096B read so D2 is pinned in the servicer and
    // cached in `block.worker.published_completion_deadline()`.
    {
        let payload = crucible_device::BlockRequest::read(1, 0, 4096).encode()?;
        let frame = crucible_qemu_shmem::FrameEntry::new(1_000, 0, 1, &payload)?;
        let pair = plugin.node_directed_ring_pair_mut(
            0,
            0,
            crucible_qemu_shmem::SLOT_BLK_IO as u32,
            crucible_qemu_shmem::SLOT_BLK_IO as u32,
            0,
        )?;
        pair.first.header.enqueue(pair.first.entries, &frame)?;
    }
    let snapshot = runtime.region.node_slot(0)?.snapshot();
    for _ in 0..200 {
        if runtime.service_block_io(&snapshot)? {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let d2 = runtime
        .region
        .node_slot(0)?
        .device_completion_deadline_tick();
    assert!(d2 > 1_000);
    assert_eq!(
        runtime
            .block
            .as_ref()
            .ok_or("block servicer should be present")?
            .worker
            .published_completion_deadline(),
        Some(d2)
    );

    // Pass 2: dispatch a coordinated pass while the outbound ring is empty
    // (caching D2 as the pre-dispatch deadline), then let a faster 512B read
    // arrive and be dequeued by the in-flight worker at D1 < D2.
    let _ = runtime.service_block_io(&snapshot)?;
    assert!(
        runtime
            .block
            .as_ref()
            .ok_or("block servicer should be present")?
            .worker
            .work_in_flight()
    );
    entered_second_pass.wait();
    {
        let payload = crucible_device::BlockRequest::read(2, 0, 512).encode()?;
        let frame = crucible_qemu_shmem::FrameEntry::new(1_000, 0, 2, &payload)?;
        let pair = plugin.node_directed_ring_pair_mut(
            0,
            0,
            crucible_qemu_shmem::SLOT_BLK_IO as u32,
            crucible_qemu_shmem::SLOT_BLK_IO as u32,
            0,
        )?;
        pair.first.header.enqueue(pair.first.entries, &frame)?;
    }
    request_enqueued.wait();
    dequeued_and_tightened.wait();

    // The outbound ring is now empty and the worker published D1 < D2 while
    // `work_in_flight()` is still true and the owner cache still holds D2.
    assert!(!runtime.block_outbound_has_unconsumed_frames()?);
    let d1 = runtime
        .region
        .node_slot(0)?
        .device_completion_deadline_tick();
    assert!(d1 > 1_000 && d1 < d2, "expected D1 ({d1}) < D2 ({d2})");

    // Reconciling deadlines while the worker is in flight must not overwrite D1
    // back to the stale pre-dispatch D2.
    runtime.publish_device_completion_deadline()?;
    assert_eq!(
        runtime
            .region
            .node_slot(0)?
            .device_completion_deadline_tick(),
        d1
    );

    release_worker.wait();
    for _ in 0..200 {
        if runtime.service_block_io(&snapshot)? {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    runtime.publish_device_completion_deadline()?;
    assert_eq!(
        runtime
            .region
            .node_slot(0)?
            .device_completion_deadline_tick(),
        d1
    );
    Ok(())
}

struct RecordingIcountBlockCoordinator {
    observed_icounts: Arc<std::sync::Mutex<Vec<u64>>>,
}

impl QemuBlockFaultCoordinator for RecordingIcountBlockCoordinator {
    fn apply_boundary_actions(
        &mut self,
        _servicer: &mut QemuLiveBlockIoServicer,
        _coordinate: crucible_engine::model::FaultCoordinate,
        _evaluation_sequence: u64,
        _actions: &[crucible_engine::model::ResolvedBindingAction],
    ) -> Result<(), QemuAsyncDriverRuntimeError> {
        Ok(())
    }

    fn service_block_io(
        &mut self,
        servicer: &mut QemuLiveBlockIoServicer,
        guest_icount: u64,
    ) -> Result<crate::QemuLiveBlockIoServiceStep, QemuAsyncDriverRuntimeError> {
        if let Ok(mut guard) = self.observed_icounts.lock() {
            guard.push(guest_icount);
        }
        servicer.service(guest_icount).map_err(|source| {
            QemuAsyncDriverRuntimeError::new("recording block coordinator", source.to_string())
        })
    }
}

#[cfg(target_os = "linux")]
#[test]
fn service_block_io_clamps_stale_snapshot_icount_up_to_pinned_request_icount()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::fd::AsFd;
    use std::sync::Arc;

    let (region, _unused_region, region_len) = private_region_pair()?;
    let wake = tempfile::tempfile()?;
    let mut plugin = crucible_qemu_shmem::mmap_setup_region(region.as_fd(), region_len)?;
    let ceiling = authorize_advance_ceiling(0, 10_000_000, None)?;
    plugin
        .node_slot(0)?
        .publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)?;
    // NodeSlot snapshot lags behind the submitted request's `request_icount`.
    plugin.node_slot(0)?.publish_reached_icount(1_000)?;
    let request_icount = 5_000_u64;
    let payload = crucible_device::BlockRequest::read(1, 0, 512).encode()?;
    let frame = crucible_qemu_shmem::FrameEntry::new(request_icount, 0, 1, &payload)?;
    {
        let pair = plugin.node_directed_ring_pair_mut(
            0,
            0,
            crucible_qemu_shmem::SLOT_BLK_IO as u32,
            crucible_qemu_shmem::SLOT_BLK_IO as u32,
            0,
        )?;
        pair.first.header.enqueue(pair.first.entries, &frame)?;
    }

    let block = QemuLiveBlockIoServicer::from_shmem_fd(region.as_fd(), region_len, 0, 16 * 1024)?;
    let observed_icounts = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut runtime =
        QemuLiveHostIoRuntime::from_shmem_fd(region.as_fd(), wake.as_fd(), region_len, 0)?
            .with_block_servicer(block, BlockIoDiagnostics::shared())?;
    runtime.install_block_fault_coordinator(Box::new(RecordingIcountBlockCoordinator {
        observed_icounts: Arc::clone(&observed_icounts),
    }))?;

    let stale_snapshot = runtime.region.node_slot(0)?.snapshot();
    assert_eq!(stale_snapshot.current_icount, 1_000);
    let mut progressed = false;
    for _ in 0..200 {
        if runtime.service_block_io(&stale_snapshot)? {
            progressed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(
        progressed,
        "pinned request should be serviced on first clamped pass"
    );
    let recorded = observed_icounts
        .lock()
        .map_err(|_| "observed_icounts mutex poisoned")?
        .clone();
    assert_eq!(recorded, vec![request_icount]);
    Ok(())
}
