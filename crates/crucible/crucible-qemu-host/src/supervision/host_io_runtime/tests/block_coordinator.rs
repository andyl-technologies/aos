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
