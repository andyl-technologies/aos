//! Production host-I/O runtime for a live QEMU node.
//!
//! [`QemuLiveHostIoRuntime`] maps the hot-path channel's `MAP_SHARED` descriptor.
//! On an `AdvanceCompletion` await, it signals QEMU's plugin wake eventfd and
//! polls the node slot through the shared [`classify_quantum_boundary`] decision.
//!
//! The initial wake signal per advance is load-bearing: the node's shared-memory
//! `start_quantum` futex wake alone releases the boot barrier, but a vCPU parked
//! in its between-quanta idle wait re-parks on the inherited wake eventfd, which
//! only an eventfd signal rouses. The runtime also re-signals after an unchanged
//! observation or after servicing device work so QEMU can dispatch asynchronous
//! completion without host polling cadence becoming a guest-time source.
//!
//! The runtime observes only the shared-memory advance boundary. Lifecycle
//! awaits (handshake, QMP, process-exit) are not gated here: the node driver
//! observes those directly on its control-socket, QMP, and child handles, so
//! this runtime treats a non-advance await as an immediate host-liveness yield.
//!
//! At a retained-template hot fork, the runtime checkpoints its quiescent
//! block, 9p, and deterministic accelerator state and reconstructs independent
//! devices over the child's already-imaged private setup region. Source
//! signal-coordinator capabilities are never shared across worlds; the child
//! retains only the requirement for a fresh branch-local coordinator.

use std::fs::File;
use std::os::fd::BorrowedFd;
use std::sync::Arc;
use std::time::Duration;

use crucible_engine::model::ContentHash;
use crucible_qemu_shmem::{
    DequeuedFaultEvent, DequeuedFaultResult, HARD_FAULT_EVENT_CAPACITY, IDLE_WAKE_NONE,
    MappedSetupRegion, STATUS_IDLE, authorize_advance_ceiling, mmap_setup_region,
};

use super::accelerator_io_servicer::QemuLiveAcceleratorServicer;
use super::block_io_servicer::{
    BlockIoDiagnostics, BlockIoDiagnosticsSnapshot, QemuLiveBlockIoServicer,
};
use super::ninep_io_servicer::{NinepIoDiagnostics, QemuLive9pIoServicer};
use crate::console_observation::QemuConsoleObservationReader;
use crate::quantum::idle_state_from_snapshot;
use crate::quantum_boundary::{QuantumBoundary, classify_quantum_boundary};
use crate::supervision::HostSupervisionDeadline;
use crate::{
    QemuAdvanceCompletionFence, QemuAsyncDriverRuntimeError, QemuAsyncWait, QemuAsyncWaitOutcome,
    QemuHostIoCheckpoint, QemuHostIoRuntime,
};
use deadline::{AdvanceWaitDeadline, DEFAULT_POLL_INTERVAL};

mod advance_poll;
mod boundary;
mod checkpoint_devices;
mod checkpoint_pause;
mod control;
mod deadline;
mod device_service;
mod error;
mod fault_result;
mod performance;
mod servicing;
mod wait_observation;

use boundary::*;
pub use error::QemuLiveHostIoRuntimeError;
use error::map_slot_error;
use servicing::{BlockIoServicing, NinepIoServicing};

/// A production host-I/O runtime backed by an independently mapped shared-memory view.
///
/// The runtime reads the guest node slot and owns the global coordinated-pause
/// request/clear operations. It does not write scheduler ceilings, ring indices,
/// or plugin-owned slot state. An optional [`QemuLiveBlockIoServicer`] added with
/// [`QemuLiveHostIoRuntime::with_block_servicer`] is the participant half -- it
/// owns a separate writable mapping confined to the `SLOT_BLK_IO` ring pair and
/// is driven once per advance poll so a guest blocked on real block I/O can make
/// progress.
pub struct QemuLiveHostIoRuntime {
    region: MappedSetupRegion,
    wake: Arc<File>,
    vm_slot: u32,
    poll_interval: Duration,
    performance: performance::PerformanceDiagnostics,
    wait_observation: wait_observation::WaitObservation,
    advance_wait_deadline: AdvanceWaitDeadline,
    /// Pre-wake generation for scheduler input that invalidated an idle report.
    scheduler_input_publish_generation: Option<u32>,
    /// Completion semantics armed with the current scheduler wake.
    advance_stop_condition: crate::QemuQuantumStopCondition,
    /// Plugin generation observed before host-serviced device work wakes QEMU.
    device_wake_publish_generation: Option<u32>,
    /// Zero-length idle coordinate left by an exact checkpoint pause.
    checkpoint_idle_coordinate: Option<u64>,
    /// Pre-clamp discovery snapshot preserved across post-quantum clamping.
    completed_settlement_snapshot: Option<crucible_qemu_shmem::NodeSlotSnapshot>,
    /// Exact device completion tick where a pre-op storage choice pause stopped.
    storage_choice_pause_icount: Option<u64>,
    /// Outbound producer frontier covered by the preceding completed quantum.
    completed_outbound_write_index: u64,
    block: Option<BlockIoServicing>,
    ninep: Option<NinepIoServicing>,
    accelerator: Option<QemuLiveAcceleratorServicer>,
    console: Option<QemuConsoleObservationReader>,
    /// Events physically consumed to release a fault-pump control fence.
    staged_fault_events: Vec<DequeuedFaultEvent>,
    /// Plan-authored remaining aggregate capacity for staged events.
    fault_event_staging_limit: usize,
    /// Canonical records owned outside this runtime's local staging vector.
    fault_event_canonical_current_offset: usize,
    /// Plan-authored aggregate event-record ceiling reported by the resource limit.
    fault_event_configured_limit: usize,
    /// Minimum timeout floor for post-quantum control-boundary clamp handshakes.
    ///
    /// Unbounded advance completion clamps its non-fatal liveness renewal poll
    /// to 1s so host cancellation is observed promptly, whereas the final
    /// completed-quantum clamp is fatal on timeout and must use the full
    /// completion policy budget under heavy host contention.
    clamp_timeout: Duration,
}

/// Owns exact signal evaluation around one live block servicing pass.
///
/// Production implementations pin the immutable request, evaluate each authored
/// phase, install authenticated directives, advance the device, and persist the
/// resulting evidence. The host-I/O runtime supplies only the guest coordinate;
/// it never invents a fault-free fallback when a coordinator is installed.
pub trait QemuBlockFaultCoordinator: Send {
    /// Applies storage-targeted actions at one exact scheduler boundary.
    ///
    /// # Errors
    ///
    /// Returns [`QemuAsyncDriverRuntimeError`] when a matching boundary action
    /// cannot be resolved, mutated, or recorded atomically.
    fn apply_boundary_actions(
        &mut self,
        servicer: &mut QemuLiveBlockIoServicer,
        coordinate: crucible_engine::model::FaultCoordinate,
        evaluation_sequence: u64,
        actions: &[crucible_engine::model::ResolvedBindingAction],
    ) -> Result<(), QemuAsyncDriverRuntimeError>;

    /// Services one poll of `servicer` at the observed guest coordinate.
    ///
    /// # Errors
    ///
    /// Returns [`QemuAsyncDriverRuntimeError`] when opportunity construction,
    /// signal evaluation, directive installation, device mutation, or evidence
    /// recording fails. Errors fail the enclosing node advance closed.
    fn service_block_io(
        &mut self,
        servicer: &mut QemuLiveBlockIoServicer,
        guest_icount: u64,
    ) -> Result<super::QemuLiveBlockIoServiceStep, QemuAsyncDriverRuntimeError>;
}

/// Owns exact signal evaluation around one live 9p servicing pass.
pub trait QemuNinepFaultCoordinator: Send {
    /// Services one request/delivery pass at the observed guest coordinate.
    ///
    /// # Errors
    ///
    /// Returns [`QemuAsyncDriverRuntimeError`] when opportunity construction,
    /// signal evaluation, state mutation, or evidence recording fails.
    fn service_ninep_io(
        &mut self,
        servicer: &mut QemuLive9pIoServicer,
        guest_icount: u64,
    ) -> Result<super::QemuLive9pIoServiceStep, QemuAsyncDriverRuntimeError>;
}

impl QemuLiveHostIoRuntime {
    /// Maps `shmem_fd`, clones `wake_fd`, and binds the runtime to `vm_slot`.
    ///
    /// The shmem descriptor is the same region the node's hot-path channel writes;
    /// this independent mapping observes the plugin's published node slot without
    /// taking a second owning handle to the channel's mapping. The wake descriptor
    /// is QEMU's plugin wake eventfd: the runtime clones it and signals it once at
    /// the start of each advance await, which is required to rouse a vCPU parked in
    /// its between-quanta idle wait (the node's shared-memory `start_quantum` futex
    /// wake alone does not, exactly as the M1 scheduler signals it per quantum).
    /// A pending advance also re-signals after an unchanged-icount poll so QEMU's
    /// main loop dispatches ordinary asynchronous device completion while the
    /// vCPU is parked.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveHostIoRuntimeError::MapRegion`] when the shared-memory
    /// region cannot be mapped, or [`QemuLiveHostIoRuntimeError::CloneWakeFd`] when
    /// the wake descriptor cannot be cloned, or
    /// [`QemuLiveHostIoRuntimeError::NetworkRing`] when the node's outbound
    /// network ring cannot be bound.
    pub fn from_shmem_fd(
        shmem_fd: BorrowedFd<'_>,
        wake_fd: BorrowedFd<'_>,
        region_len: u64,
        vm_slot: u32,
    ) -> Result<Self, QemuLiveHostIoRuntimeError> {
        Self::from_shmem_fd_with_poll_interval(
            shmem_fd,
            wake_fd,
            region_len,
            vm_slot,
            DEFAULT_POLL_INTERVAL,
        )
    }

    /// Maps the region with an explicit poll interval for the advance await.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveHostIoRuntimeError::MapRegion`] when the shared-memory
    /// region cannot be mapped, [`QemuLiveHostIoRuntimeError::CloneWakeFd`] when the
    /// wake descriptor cannot be cloned, or
    /// [`QemuLiveHostIoRuntimeError::ZeroPollInterval`] when `poll_interval` is zero,
    /// or [`QemuLiveHostIoRuntimeError::NetworkRing`] when the node's outbound
    /// network ring cannot be bound.
    pub fn from_shmem_fd_with_poll_interval(
        shmem_fd: BorrowedFd<'_>,
        wake_fd: BorrowedFd<'_>,
        region_len: u64,
        vm_slot: u32,
        poll_interval: Duration,
    ) -> Result<Self, QemuLiveHostIoRuntimeError> {
        if poll_interval.is_zero() {
            return Err(QemuLiveHostIoRuntimeError::ZeroPollInterval);
        }
        let mut region = mmap_setup_region(shmem_fd, region_len)
            .map_err(|source| QemuLiveHostIoRuntimeError::MapRegion { source })?;
        let completed_outbound_write_index = region
            .node_directed_ring_pair_mut(
                vm_slot,
                vm_slot,
                crucible_qemu_shmem::SLOT_NET_ROUTER as u32,
                crucible_qemu_shmem::SLOT_NET_ROUTER as u32,
                vm_slot,
            )
            .map_err(|source| QemuLiveHostIoRuntimeError::NetworkRing { source })?
            .first
            .header
            .write_index();
        let wake = wake_fd
            .try_clone_to_owned()
            .map(File::from)
            .map_err(|source| QemuLiveHostIoRuntimeError::CloneWakeFd { source })?;
        Ok(Self {
            region,
            wake: Arc::new(wake),
            vm_slot,
            poll_interval,
            performance: performance::PerformanceDiagnostics::from_environment(shmem_fd),
            wait_observation: wait_observation::WaitObservation::from_environment(shmem_fd),
            advance_wait_deadline: AdvanceWaitDeadline::default(),
            scheduler_input_publish_generation: None,
            advance_stop_condition: crate::QemuQuantumStopCondition::Ceiling,
            device_wake_publish_generation: None,
            checkpoint_idle_coordinate: None,
            completed_settlement_snapshot: None,
            storage_choice_pause_icount: None,
            completed_outbound_write_index,
            block: None,
            ninep: None,
            accelerator: None,
            console: None,
            staged_fault_events: Vec::new(),
            fault_event_staging_limit: HARD_FAULT_EVENT_CAPACITY as usize,
            fault_event_canonical_current_offset: 0,
            fault_event_configured_limit: HARD_FAULT_EVENT_CAPACITY as usize,
            clamp_timeout: Duration::ZERO,
        })
    }

    /// Sets the minimum timeout floor for completed-quantum clamp handshakes.
    #[must_use]
    pub const fn with_clamp_timeout(mut self, clamp_timeout: Duration) -> Self {
        self.clamp_timeout = clamp_timeout;
        self
    }

    /// Attaches a block-I/O servicer driven once per advance poll.
    ///
    /// The servicer owns its own writable mapping confined to the `SLOT_BLK_IO`
    /// ring pair; `diagnostics` is the shared sink the caller reads back after the
    /// advance. With a servicer attached, each advance poll drains newly arrived
    /// block requests and delivers responses due at the guest's observed icount,
    /// so a guest blocked on real block I/O can make progress.
    ///
    /// # Errors
    ///
    /// Returns [`crate::QemuLiveBlockIoServicerError`] when the device's
    /// remote-mutation notification channel is poisoned or was already attached
    /// to a runtime.
    pub fn with_block_servicer(
        mut self,
        servicer: QemuLiveBlockIoServicer,
        diagnostics: Arc<BlockIoDiagnostics>,
    ) -> Result<Self, super::QemuLiveBlockIoServicerError> {
        servicer
            .shared_device()
            .attach_notification_wake(Arc::clone(&self.wake))?;
        let (worker, servicer) = super::QemuLiveBlockHostWorkPool::from_servicer(servicer)
            .map_err(|source| super::QemuLiveBlockIoServicerError::HostWorker {
                message: source.to_string(),
            })?;
        self.block = Some(BlockIoServicing {
            servicer,
            worker,
            diagnostics,
            coordinator_required: false,
            last_quiescent_check_icount: None,
        });
        Ok(self)
    }

    /// Attaches a 9p servicer driven once per advance poll.
    ///
    /// The servicer owns the `SLOT_9P_IO` rings and serves the immutable World
    /// tree supplied at launch. Each poll drains requests, advances virtual
    /// device time, and publishes due replies before the boundary is classified.
    #[must_use]
    pub fn with_ninep_servicer(
        mut self,
        servicer: QemuLive9pIoServicer,
        diagnostics: Arc<NinepIoDiagnostics>,
    ) -> Self {
        self.ninep = Some(NinepIoServicing {
            servicer,
            diagnostics,
            coordinator: None,
            coordinator_required: false,
        });
        self
    }

    /// Attaches the production deterministic accelerator adapter.
    #[must_use]
    pub fn with_accelerator_servicer(mut self, servicer: QemuLiveAcceleratorServicer) -> Self {
        self.accelerator = Some(servicer);
        self
    }
}

impl QemuHostIoRuntime for QemuLiveHostIoRuntime {
    fn renew_advance_completion_poll(
        &mut self,
        timeout: Duration,
    ) -> Result<(), QemuAsyncDriverRuntimeError> {
        if self.advance_wait_deadline.start(timeout) {
            // The async driver renews after TimedOut to check child liveness.
            // Count only budget consumption already observed by that poll;
            // early renewal cannot manufacture diagnostic elapsed time.
            self.wait_observation.renew(timeout);
            Ok(())
        } else {
            Err(QemuAsyncDriverRuntimeError::new(
                "renew advance completion poll",
                "timeout deadline overflow",
            ))
        }
    }

    #[cfg(test)]
    fn service_ninep_io_for_test(
        &mut self,
        snapshot: &crucible_qemu_shmem::NodeSlotSnapshot,
    ) -> Result<bool, QemuAsyncDriverRuntimeError> {
        self.service_ninep_io(snapshot)
    }

    fn clone_hot_fork_host_io_continuation(
        &mut self,
        execution_binding: ContentHash,
        shmem_fd: BorrowedFd<'_>,
        wake_fd: BorrowedFd<'_>,
        region_len: u64,
        console: Option<crate::QemuHotForkChildConsoleObservation>,
    ) -> Result<Box<dyn QemuHostIoRuntime>, QemuAsyncDriverRuntimeError> {
        self.clone_hot_fork_host_io_continuation_impl(
            execution_binding,
            shmem_fd,
            wake_fd,
            region_len,
            console,
        )
    }

    fn set_fault_event_staging_limit(
        &mut self,
        maximum_local_records: usize,
        canonical_current_offset: usize,
        configured_event_records: usize,
    ) -> Result<(), QemuAsyncDriverRuntimeError> {
        let current = self.staged_fault_events.len();
        if current > maximum_local_records {
            return Err(QemuAsyncDriverRuntimeError::fault_event_storage(
                canonical_current_offset.saturating_add(current),
                0,
                configured_event_records,
            ));
        }
        self.fault_event_staging_limit = maximum_local_records;
        self.fault_event_canonical_current_offset = canonical_current_offset;
        self.fault_event_configured_limit = configured_event_records;
        Ok(())
    }

    fn arm_advance_completion_fence(
        &mut self,
        fence: Option<QemuAdvanceCompletionFence>,
    ) -> Result<(), QemuAsyncDriverRuntimeError> {
        self.scheduler_input_publish_generation =
            fence.map(|fence| fence.initial_publish_generation);
        self.advance_stop_condition = fence
            .map(|fence| fence.stop_condition)
            .unwrap_or(crate::QemuQuantumStopCondition::Ceiling);
        self.completed_settlement_snapshot = None;
        self.performance.arm();
        Ok(())
    }

    fn checkpoint_device_io_is_quiescent(&mut self) -> Result<bool, QemuAsyncDriverRuntimeError> {
        Ok(self
            .region
            .node_slot(self.vm_slot)
            .map_err(map_slot_error)?
            .snapshot()
            .device_io_active
            == 0)
    }

    fn probe_checkpoint_device_io(
        &mut self,
        timeout: Duration,
    ) -> Result<bool, QemuAsyncDriverRuntimeError> {
        self.probe_checkpoint_device_io_impl(timeout)
    }

    fn publish_current_execution_fingerprint(
        &mut self,
        timeout: Duration,
    ) -> Result<(), QemuAsyncDriverRuntimeError> {
        self.publish_current_execution_fingerprint_impl(timeout)
    }

    /// Requests an exact plugin boundary and hands QEMU's execution path to QMP.
    fn quiesce_for_checkpoint(
        &mut self,
        timeout: Duration,
    ) -> Result<(), QemuAsyncDriverRuntimeError> {
        self.quiesce_for_checkpoint_impl(timeout)
    }

    fn clear_checkpoint_pause_while_stopped(&mut self) -> Result<(), QemuAsyncDriverRuntimeError> {
        // QMP has already confirmed RUN_STATE_PAUSED. Clearing the protocol
        // flag is sufficient for the later `cont`; waking either the shared
        // futex or QEMU's doorbell here can re-enter the vCPU-idle callback
        // while the VM remains stopped. That callback waits with the BQL held,
        // which would prevent the intervening VMState QMP job from running.
        self.region.header().clear_pause();
        Ok(())
    }

    fn abort_checkpoint_pause(&mut self) -> Result<(), QemuAsyncDriverRuntimeError> {
        self.abort_checkpoint_pause_with_wake()
    }

    fn has_pending_device_io(&mut self) -> Result<bool, QemuAsyncDriverRuntimeError> {
        self.has_pending_device_io_impl()
    }

    fn checkpoint_host_io(
        &mut self,
        execution_binding: ContentHash,
    ) -> Result<QemuHostIoCheckpoint, QemuAsyncDriverRuntimeError> {
        self.checkpoint_host_io_impl(execution_binding)
    }

    fn validate_host_io_checkpoint(
        &mut self,
        execution_binding: ContentHash,
        checkpoint: &QemuHostIoCheckpoint,
    ) -> Result<(), QemuAsyncDriverRuntimeError> {
        self.validate_host_io_checkpoint_impl(execution_binding, checkpoint)
    }

    fn restore_host_io_checkpoint(
        &mut self,
        execution_binding: ContentHash,
        checkpoint: &QemuHostIoCheckpoint,
    ) -> Result<(), QemuAsyncDriverRuntimeError> {
        self.restore_host_io_checkpoint_impl(execution_binding, checkpoint)
    }

    fn checkpoint_block_boundary_state(
        &self,
    ) -> Result<Option<crucible_device::block::BlockFaultState>, QemuAsyncDriverRuntimeError> {
        self.block
            .as_ref()
            .map(|block| {
                block
                    .lock_servicer("capture block boundary state")?
                    .storage_fault_state()
                    .map_err(|source| {
                        QemuAsyncDriverRuntimeError::new(
                            "capture block boundary state",
                            source.to_string(),
                        )
                    })
            })
            .transpose()
    }

    fn shared_block_device(&self) -> Option<crate::QemuSharedBlockDevice> {
        self.block
            .as_ref()
            .map(|block| block.worker.shared_device())
    }

    fn block_io_diagnostics(&self) -> Option<BlockIoDiagnosticsSnapshot> {
        self.block
            .as_ref()
            .map(|block| block.diagnostics.snapshot())
    }

    fn restore_block_boundary_state(
        &mut self,
        state: Option<crucible_device::block::BlockFaultState>,
    ) -> Result<(), QemuAsyncDriverRuntimeError> {
        match (self.block.as_mut(), state) {
            (Some(block), Some(state)) => {
                block.last_quiescent_check_icount = None;
                block
                    .lock_servicer("restore block boundary state")?
                    .restore_storage_fault_state(state)
                    .map_err(|source| {
                        QemuAsyncDriverRuntimeError::new(
                            "restore block boundary state",
                            source.to_string(),
                        )
                    })?;
                Ok(())
            }
            (None, None) => Ok(()),
            _ => Err(QemuAsyncDriverRuntimeError::new(
                "restore block boundary state",
                "captured block state does not match the live host-I/O topology",
            )),
        }
    }

    fn apply_block_boundary_actions(
        &mut self,
        coordinate: crucible_engine::model::FaultCoordinate,
        evaluation_sequence: u64,
        actions: &[crucible_engine::model::ResolvedBindingAction],
    ) -> Result<(), QemuAsyncDriverRuntimeError> {
        let Some(block) = self.block.as_mut() else {
            return Ok(());
        };
        block.last_quiescent_check_icount = None;
        block
            .worker
            .apply_boundary_actions(coordinate, evaluation_sequence, actions.to_vec())
            .map_err(|source| {
                QemuAsyncDriverRuntimeError::new("apply block boundary actions", source.to_string())
            })
    }

    fn install_block_fault_coordinator(
        &mut self,
        coordinator: Box<dyn QemuBlockFaultCoordinator>,
    ) -> Result<(), QemuAsyncDriverRuntimeError> {
        let block = self.block.as_mut().ok_or_else(|| {
            QemuAsyncDriverRuntimeError::new(
                "install block fault coordinator",
                "live node has no shared-memory block servicer",
            )
        })?;
        block.last_quiescent_check_icount = None;
        block
            .worker
            .install_fault_coordinator(coordinator)
            .map_err(|source| {
                QemuAsyncDriverRuntimeError::new(
                    "install block fault coordinator",
                    source.to_string(),
                )
            })?;
        block.coordinator_required = true;
        Ok(())
    }

    fn install_ninep_fault_coordinator(
        &mut self,
        coordinator: Box<dyn QemuNinepFaultCoordinator>,
    ) -> Result<(), QemuAsyncDriverRuntimeError> {
        let ninep = self.ninep.as_mut().ok_or_else(|| {
            QemuAsyncDriverRuntimeError::new(
                "install 9p fault coordinator",
                "live node has no shared-memory 9p servicer",
            )
        })?;
        if ninep.coordinator.is_some() {
            return Err(QemuAsyncDriverRuntimeError::new(
                "install 9p fault coordinator",
                "live 9p servicer already owns a signal coordinator",
            ));
        }
        ninep.servicer.require_fault_directives();
        ninep.coordinator_required = true;
        ninep.coordinator = Some(coordinator);
        Ok(())
    }

    fn set_formal_sink(
        &mut self,
        node_id: &str,
        sink: Option<std::sync::Arc<dyn crucible_engine::formal_trace::FormalEventSink>>,
    ) {
        if let Some(block) = self.block.as_mut()
            && let Ok(mut servicer) = block.servicer.lock()
        {
            servicer.set_node_id(node_id);
            servicer.set_formal_sink(sink.clone());
        }
        if let Some(ninep) = self.ninep.as_mut() {
            ninep.servicer.set_node_id(node_id);
            ninep.servicer.set_formal_sink(sink.clone());
        }
        if let Some(accelerator) = self.accelerator.as_mut() {
            accelerator.set_node_id(node_id);
            accelerator.set_formal_sink(sink);
        }
    }

    fn set_guest_tape_storage_recording(&mut self, enabled: bool) {
        if let Some(block) = self.block.as_mut()
            && let Ok(mut servicer) = block.servicer.lock()
        {
            servicer.set_guest_tape_recording(enabled);
        }
        if let Some(ninep) = self.ninep.as_mut() {
            ninep.servicer.set_guest_tape_recording(enabled);
        }
    }

    fn drain_guest_tape_block_ops(&mut self) -> Vec<crucible_engine::GuestTapeBlockOp> {
        self.block
            .as_mut()
            .and_then(|block| block.servicer.lock().ok())
            .map(|mut servicer| servicer.drain_guest_tape_block_ops())
            .unwrap_or_default()
    }

    fn drain_guest_tape_ninep_ops(&mut self) -> Vec<crucible_engine::GuestTapeNinepOp> {
        self.ninep
            .as_mut()
            .map(|ninep| ninep.servicer.drain_guest_tape_ninep_ops())
            .unwrap_or_default()
    }

    fn yield_to_control_plane(&mut self) -> Result<(), QemuAsyncDriverRuntimeError> {
        Ok(())
    }

    fn take_completed_settlement_snapshot(
        &mut self,
    ) -> Option<crucible_qemu_shmem::NodeSlotSnapshot> {
        self.completed_settlement_snapshot.take()
    }

    fn await_child(
        &mut self,
        wait: QemuAsyncWait,
        timeout: Duration,
    ) -> Result<QemuAsyncWaitOutcome, QemuAsyncDriverRuntimeError> {
        match wait {
            QemuAsyncWait::AdvanceCompletion => self.poll_advance_completion(timeout),
            QemuAsyncWait::Handshake | QemuAsyncWait::QmpCommand | QemuAsyncWait::ProcessEvent => {
                Ok(QemuAsyncWaitOutcome::Completed)
            }
        }
    }

    fn repoll_child(
        &mut self,
        wait: QemuAsyncWait,
        timeout: Duration,
    ) -> Result<QemuAsyncWaitOutcome, QemuAsyncDriverRuntimeError> {
        match wait {
            QemuAsyncWait::AdvanceCompletion => self.repoll_advance_completion(timeout),
            QemuAsyncWait::Handshake | QemuAsyncWait::QmpCommand | QemuAsyncWait::ProcessEvent => {
                self.await_child(wait, timeout)
            }
        }
    }

    fn await_fault_result(
        &mut self,
        timeout: Duration,
        payload_buffer: Vec<u8>,
        maximum_event_records: usize,
    ) -> Result<DequeuedFaultResult, QemuAsyncDriverRuntimeError> {
        self.poll_fault_result(timeout, payload_buffer, maximum_event_records)
    }

    fn await_fault_preparation_result(
        &mut self,
        timeout: Duration,
        maximum_payload_bytes: usize,
        maximum_event_records: usize,
    ) -> Result<DequeuedFaultResult, QemuAsyncDriverRuntimeError> {
        self.poll_fault_preparation_result(timeout, maximum_payload_bytes, maximum_event_records)
    }

    fn take_staged_fault_events(
        &mut self,
    ) -> Result<Vec<DequeuedFaultEvent>, QemuAsyncDriverRuntimeError> {
        Ok(std::mem::take(&mut self.staged_fault_events))
    }

    fn staged_fault_events(&self) -> &[DequeuedFaultEvent] {
        &self.staged_fault_events
    }

    fn staged_fault_events_pending(&self) -> bool {
        !self.staged_fault_events.is_empty()
    }

    fn staged_fault_event_count(&self) -> usize {
        self.staged_fault_events.len()
    }
}

#[cfg(test)]
pub(crate) mod tests;
