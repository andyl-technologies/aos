//! Shared-memory advance-completion polling and host publication waits.

use std::thread;
use std::time::Duration;

use crucible_qemu_shmem::{HostPublicationWaitOutcome, STATUS_DONE};

use super::*;

impl QemuLiveHostIoRuntime {
    /// Parks on the slot's host-publication futex word until a new publication
    /// arrives after `observed_signal` or the bounded liveness backstop elapses.
    ///
    /// Returns `true` when the wait ended because the backstop elapsed (or
    /// fell back to sleep), and `false` when woken by a publication or signal.
    pub(super) fn wait_for_node_publication(
        &mut self,
        observed_signal: u32,
        remaining: Duration,
    ) -> bool {
        self.performance.pending_sleep();
        let backstop = self.poll_interval.min(remaining);
        if backstop.is_zero() {
            return false;
        }
        let Ok(slot) = self.region.node_slot(self.vm_slot) else {
            thread::sleep(backstop);
            return true;
        };
        match slot.wait_host_publication(observed_signal, backstop) {
            Ok(HostPublicationWaitOutcome::TimedOut) => true,
            Ok(_) => false,
            Err(_) => {
                thread::sleep(backstop);
                true
            }
        }
    }

    pub(super) fn sample_host_publication_signal(
        &self,
    ) -> Result<u32, QemuAsyncDriverRuntimeError> {
        Ok(self
            .region
            .node_slot(self.vm_slot)
            .map_err(map_slot_error)?
            .host_publication_signal())
    }

    /// Reports whether the attached block servicer's outbound `SLOT_BLK_IO` ring
    /// still holds unconsumed guest request frames.
    pub(super) fn block_outbound_has_unconsumed_frames(
        &mut self,
    ) -> Result<bool, QemuAsyncDriverRuntimeError> {
        if self.block.is_none() {
            return Ok(false);
        }
        let blk_slot = crucible_qemu_shmem::SLOT_BLK_IO as u32;
        let pair = self
            .region
            .node_directed_ring_pair_mut(
                self.vm_slot,
                self.vm_slot,
                blk_slot,
                blk_slot,
                self.vm_slot,
            )
            .map_err(map_slot_error)?;
        Ok(pair.first.header.read_index() != pair.first.header.write_index())
    }

    /// Reports whether the attached block servicer's inbound `SLOT_BLK_IO` ring
    /// still holds unconsumed host response frames awaiting QEMU delivery.
    pub(super) fn block_inbound_has_unconsumed_frames(
        &mut self,
    ) -> Result<bool, QemuAsyncDriverRuntimeError> {
        if self.block.is_none() {
            return Ok(false);
        }
        let blk_slot = crucible_qemu_shmem::SLOT_BLK_IO as u32;
        let pair = self
            .region
            .node_directed_ring_pair_mut(
                self.vm_slot,
                self.vm_slot,
                blk_slot,
                blk_slot,
                self.vm_slot,
            )
            .map_err(map_slot_error)?;
        Ok(pair.second.header.read_index() != pair.second.header.write_index())
    }

    /// Polls the node slot for a quantum boundary within a bounded attempt count.
    ///
    /// Signals the plugin wake eventfd once before polling.
    ///
    /// Publishing the scheduler ceiling already wakes and orders the plugin's
    /// idle futex. A node parked at a later deterministic deadline therefore
    /// needs no additional main-loop acknowledgement: the published idle state
    /// remains a valid boundary for every smaller ceiling. Only device work
    /// serviced while polling can invalidate the observed state, so that path
    /// records the plugin generation and requires a later publication.
    pub(super) fn poll_advance_completion(
        &mut self,
        timeout: Duration,
    ) -> Result<QemuAsyncWaitOutcome, QemuAsyncDriverRuntimeError> {
        if !self.advance_wait_deadline.start(timeout) {
            return Err(QemuAsyncDriverRuntimeError::new(
                "start advance completion deadline",
                "timeout deadline overflow",
            ));
        }
        let initial = self
            .region
            .node_slot(self.vm_slot)
            .map_err(map_slot_error)?
            .snapshot();
        self.wait_observation.begin(timeout);
        self.device_wake_publish_generation = None;
        self.completed_settlement_snapshot = None;
        self.storage_choice_pause_icount = None;
        if let Some(block) = self.block.as_mut() {
            block.last_quiescent_check_icount = None;
        }
        self.checkpoint_idle_coordinate = checkpoint_idle_coordinate(&initial);
        if self.checkpoint_idle_coordinate.is_some() {
            // A QMP-resumed checkpoint retains the plugin's completed
            // all-halted edge. An acknowledged control boundary republishes
            // the coordinate and re-arms that edge before the fresh ceiling
            // may be classified; a bare doorbell cannot make that transition.
            let _request = self.signal_wake(None)?;
        } else {
            self.write_wake_doorbell()?;
        }
        self.repoll_advance_completion(timeout)
    }

    /// Polls for a quantum boundary after the initial plugin wake was sent.
    ///
    /// A host-serviced device transition rings the eventfd and records the
    /// preceding plugin generation. A later generation proves QEMU consumed
    /// that transition before the runtime accepts a boundary. The
    /// completed-quantum clamp performs a separate post-device control-token
    /// handshake before this runtime returns.
    pub(super) fn repoll_advance_completion(
        &mut self,
        timeout: Duration,
    ) -> Result<QemuAsyncWaitOutcome, QemuAsyncDriverRuntimeError> {
        let remaining = self.advance_wait_deadline.remaining().ok_or_else(|| {
            QemuAsyncDriverRuntimeError::new(
                "repoll advance completion",
                "initial await did not establish a deadline",
            )
        })?;
        self.wait_observation.observe_remaining(remaining);
        if remaining.is_zero() {
            return Ok(QemuAsyncWaitOutcome::TimedOut);
        }
        let mut backstop_timeouts: u64 = 0;
        loop {
            let remaining = self.advance_wait_deadline.remaining().ok_or_else(|| {
                QemuAsyncDriverRuntimeError::new(
                    "repoll advance completion",
                    "initial await did not establish a deadline",
                )
            })?;
            self.wait_observation.observe_remaining(remaining);
            if remaining.is_zero() {
                return Ok(QemuAsyncWaitOutcome::TimedOut);
            }

            self.service_console_output()?;
            let publication_signal = self.sample_host_publication_signal()?;
            let snapshot = self
                .region
                .node_slot(self.vm_slot)
                .map_err(map_slot_error)?
                .snapshot();
            if self
                .scheduler_input_publish_generation
                .is_some_and(|generation| snapshot.publish_gen != generation)
            {
                self.scheduler_input_publish_generation = None;
            }
            let device_wake_generation_observed = self
                .device_wake_publish_generation
                .is_some_and(|generation| snapshot.publish_gen != generation);
            if device_wake_generation_observed {
                self.device_wake_publish_generation = None;
            }
            let output_stop = self.network_output_stop_write_index(&snapshot)?;
            let checkpoint_idle_unreleased = output_stop.is_none()
                && !snapshot.settles_current_advance()
                && checkpoint_idle_publication_is_unreleased(
                    self.checkpoint_idle_coordinate,
                    &snapshot,
                );
            if !checkpoint_idle_unreleased {
                self.checkpoint_idle_coordinate = None;
            }
            // Service block I/O before classifying the boundary: a guest blocked
            // on a probe read cannot reach the ceiling until its response is
            // delivered, so draining and delivering at the observed icount is what
            // lets the advance make progress.
            let block_progress = self.service_block_io(&snapshot)?;
            if self.storage_choice_pause_icount.is_some() {
                self.scheduler_input_publish_generation = None;
                self.checkpoint_idle_coordinate = None;
                self.completed_settlement_snapshot = Some(snapshot);
                self.clamp_completed_quantum_or_fast_skip(
                    &snapshot,
                    false,
                    true,
                    timeout.max(self.clamp_timeout),
                )?;
                self.completed_outbound_write_index = self.outbound_write_index()?;
                self.service_console_output()?;
                return Ok(QemuAsyncWaitOutcome::Completed);
            }
            let ninep_progress = self.service_ninep_io(&snapshot)?;
            let accelerator_progress = self.service_accelerator_io(&snapshot)?;
            let device_progress = block_progress || ninep_progress || accelerator_progress;
            if device_progress && self.device_wake_publish_generation.is_none() {
                self.device_wake_publish_generation = Some(snapshot.publish_gen);
            }
            self.publish_device_completion_deadline()?;
            let block_in_flight = self
                .block
                .as_ref()
                .is_some_and(|block| block.worker.work_in_flight());
            let block_outbound_unconsumed = self.block_outbound_has_unconsumed_frames()?;
            let slot_deadline = self
                .region
                .node_slot(self.vm_slot)
                .map_err(map_slot_error)?
                .device_completion_deadline_tick();
            let block_inbound_unconsumed = self.block_inbound_has_unconsumed_frames()?;
            if device_wake_generation_observed
                && !device_progress
                && snapshot.device_io_active != 0
                && !block_outbound_unconsumed
                && !block_inbound_unconsumed
                && slot_deadline != 0
                && snapshot.current_icount < slot_deadline
            {
                if snapshot.status == crucible_qemu_shmem::STATUS_RUNNING {
                    // The guest may have published its pre-pin dispatch
                    // boundary right after our previous device wake doorbell
                    // was drained and then parked on `rr_dispatch_ceiling_event`.
                    // Ring once after observing that publication so the vCPU
                    // re-evaluates `max_advance_icount` with the now-drained
                    // outbound ring instead of waiting for the liveness backstop.
                    self.write_wake_doorbell()?;
                } else if snapshot.status == STATUS_IDLE
                    && snapshot.idle_wake_icount > slot_deadline
                {
                    let _ = self
                        .region
                        .node_slot(self.vm_slot)
                        .map_err(map_slot_error)?
                        .wake_for_device_io_release();
                    self.write_wake_doorbell()?;
                }
            }
            let effective_device_deadline =
                if block_in_flight || block_outbound_unconsumed || block_inbound_unconsumed {
                    0
                } else {
                    slot_deadline
                };
            let mut idle = idle_state_from_snapshot(snapshot);
            crate::quantum::clamp_idle_state_for_active_device_io(
                &mut idle,
                &snapshot,
                effective_device_deadline,
            );
            let wake_unacknowledged = device_wake_publication_is_unobserved(
                self.device_wake_publish_generation,
                &snapshot,
            );
            let scheduler_input_unobserved = device_wake_publication_is_unobserved(
                self.scheduler_input_publish_generation,
                &snapshot,
            );
            let device_io_freeze_pending = output_stop.is_none()
                && (block_in_flight
                    || block_outbound_unconsumed
                    || block_inbound_unconsumed
                    || device_io_freeze_is_pending_with_deadline(
                        &snapshot,
                        effective_device_deadline,
                    ));
            let settled = snapshot.settles_current_advance()
                && !block_in_flight
                && !block_outbound_unconsumed
                && !block_inbound_unconsumed
                && !crate::quantum::device_io_blocks_ceiling_settlement(
                    &snapshot,
                    effective_device_deadline,
                    snapshot.max_advance_icount,
                );
            let boundary = if checkpoint_idle_unreleased || device_io_freeze_pending {
                QuantumBoundary::Pending
            } else {
                classify_after_scheduler_and_host_wake(
                    &idle,
                    snapshot.max_advance_icount,
                    self.advance_stop_condition,
                    settled,
                    scheduler_input_unobserved,
                    wake_unacknowledged,
                )
            };
            match boundary {
                QuantumBoundary::Reached { .. } | QuantumBoundary::Paused { .. } => {
                    self.scheduler_input_publish_generation = None;
                    self.checkpoint_idle_coordinate = None;
                    self.completed_settlement_snapshot = Some(snapshot);
                    self.clamp_completed_quantum_or_fast_skip(
                        &snapshot,
                        device_progress,
                        output_stop.is_some(),
                        timeout.max(self.clamp_timeout),
                    )?;
                    self.completed_outbound_write_index = self.outbound_write_index()?;
                    self.service_console_output()?;
                    return Ok(QemuAsyncWaitOutcome::Completed);
                }
                QuantumBoundary::Pending => {
                    if snapshot.status == STATUS_DONE {
                        self.device_wake_publish_generation = None;
                        self.checkpoint_idle_coordinate = None;
                        return Ok(QemuAsyncWaitOutcome::Completed);
                    }
                    let pinned_device_io_stalled = backstop_timeouts > 0
                        && snapshot.device_io_active != 0
                        && (snapshot.status == crucible_qemu_shmem::STATUS_RUNNING
                            || (snapshot.status == STATUS_IDLE
                                && snapshot.idle_wake_icount > slot_deadline))
                        && !block_outbound_unconsumed
                        && !block_inbound_unconsumed
                        && slot_deadline != 0
                        && snapshot.current_icount < slot_deadline;
                    let inbound_delivery_stalled =
                        backstop_timeouts > 0 && block_inbound_unconsumed;
                    if pinned_device_io_stalled
                        || inbound_delivery_stalled
                        || (backstop_timeouts > 0 && backstop_timeouts.is_multiple_of(16))
                    {
                        if pinned_device_io_stalled && snapshot.status == STATUS_IDLE {
                            let _ = self
                                .region
                                .node_slot(self.vm_slot)
                                .map_err(map_slot_error)?
                                .wake_for_device_io_release();
                        }
                        if self.device_wake_publish_generation.is_none()
                            && checkpoint_idle_unreleased
                            && (snapshot.control_boundary_ack & 1) != 0
                        {
                            let _request = self.signal_wake(None)?;
                        } else {
                            self.write_wake_doorbell()?;
                        }
                    }
                }
            }
            let remaining = self.advance_wait_deadline.remaining().ok_or_else(|| {
                QemuAsyncDriverRuntimeError::new(
                    "repoll advance completion",
                    "initial await did not establish a deadline",
                )
            })?;
            self.wait_observation.observe_remaining(remaining);
            if remaining.is_zero() {
                return Ok(QemuAsyncWaitOutcome::TimedOut);
            }
            // Do not sleep on the host-publication futex while block I/O just
            // progressed, a worker pass is in flight, or outbound request
            // frames remain queued. QEMU freezes while unconsumed block
            // requests sit in the ring and will not publish a new signal until
            // the host pins and drains the burst.
            let block_in_flight = self
                .block
                .as_ref()
                .is_some_and(|block| block.worker.work_in_flight());
            if block_progress || block_in_flight || self.block_outbound_has_unconsumed_frames()? {
                if block_progress {
                    backstop_timeouts = 0;
                }
                if block_in_flight {
                    thread::yield_now();
                }
                continue;
            }
            self.observe_pending_wait("advance-pending", &snapshot, None, remaining);
            if self.wait_for_node_publication(publication_signal, remaining) {
                backstop_timeouts = backstop_timeouts.wrapping_add(1);
            } else {
                backstop_timeouts = 0;
            }
        }
    }
}
