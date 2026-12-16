//! Tokenized control-boundary publication and pause rollback.

use std::io::Write;

use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PendingControlBoundary {
    pub(super) generation: u32,
    pub(super) fault_command_frontier: u64,
    pub(super) fingerprint_capture_request: Option<u32>,
}

impl QemuLiveHostIoRuntime {
    /// Attaches an output-only QEMU console reader and its boundary spool.
    ///
    /// The stream is drained during every in-flight advance poll so guest
    /// console backpressure cannot prevent QEMU from reaching its scheduler
    /// ceiling. Bytes remain in `spool` until the node emits them at that exact
    /// completed boundary.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveHostIoRuntimeError::DuplicateConsole`] when a console
    /// is already attached.
    pub(crate) fn with_console_observation(
        mut self,
        reader: QemuConsoleObservationReader,
    ) -> Result<Self, QemuLiveHostIoRuntimeError> {
        if self.console.is_some() {
            return Err(QemuLiveHostIoRuntimeError::DuplicateConsole);
        }
        self.console = Some(reader);
        Ok(self)
    }

    /// Drains all currently available console bytes into boundary staging.
    pub(super) fn service_console_output(&mut self) -> Result<(), QemuAsyncDriverRuntimeError> {
        let Some(console) = &mut self.console else {
            return Ok(());
        };
        console.drain_available()
    }

    /// Signals QEMU's plugin wake eventfd with the exact eight-byte counter write.
    pub(super) fn write_wake_doorbell(&mut self) -> Result<(), QemuAsyncDriverRuntimeError> {
        self.performance.wake_write();
        let mut wake = self.wake.as_ref();
        wake.write_all(&1_u64.to_ne_bytes()).map_err(|error| {
            QemuAsyncDriverRuntimeError::new("signal plugin wake", error.to_string())
        })
    }

    /// Publishes a frontier-bound control request and rings QEMU's eventfd.
    ///
    /// The mutable runtime borrow is the host-side single-producer admission.
    /// Once published, the request's command frontier and fingerprint
    /// generation are immutable. A later command publication intentionally
    /// leaves that request unacknowledged so it cannot capture a mixed epoch.
    pub(super) fn signal_wake(
        &mut self,
        fingerprint_capture_request: Option<u32>,
    ) -> Result<PendingControlBoundary, QemuAsyncDriverRuntimeError> {
        let fault_command_frontier = self
            .region
            .fault_command_write_index(self.vm_slot)
            .map_err(map_slot_error)?;
        let generation = self
            .region
            .node_slot(self.vm_slot)
            .map_err(map_slot_error)?
            .request_control_boundary(fault_command_frontier, fingerprint_capture_request)
            .map_err(|source| {
                QemuAsyncDriverRuntimeError::new(
                    "request plugin control boundary",
                    source.to_string(),
                )
            })?;
        self.write_wake_doorbell()?;
        Ok(PendingControlBoundary {
            generation,
            fault_command_frontier,
            fingerprint_capture_request,
        })
    }

    /// Aborts a coordinated pause and wakes both plugin wait mechanisms.
    pub(super) fn abort_checkpoint_pause_with_wake(
        &mut self,
    ) -> Result<(), QemuAsyncDriverRuntimeError> {
        self.region.header().clear_pause();
        let futex_result = self
            .region
            .node_slot(self.vm_slot)
            .map_err(map_slot_error)
            .and_then(|slot| {
                slot.wake_for_frame_delivery().map_err(|source| {
                    QemuAsyncDriverRuntimeError::new(
                        "resume from checkpoint pause",
                        source.to_string(),
                    )
                })
            });
        let doorbell_result = self.signal_wake(None);
        match (futex_result, doorbell_result) {
            (Ok(_), Ok(_)) => Ok(()),
            (Err(futex), Ok(_)) => Err(futex),
            (Ok(_), Err(doorbell)) => Err(doorbell),
            (Err(futex), Err(doorbell)) => Err(QemuAsyncDriverRuntimeError::new(
                "resume from checkpoint pause",
                format!("futex wake failed: {futex}; doorbell wake failed: {doorbell}"),
            )),
        }
    }

    /// Releases a failed pause transaction while retaining both diagnostics.
    pub(super) fn fail_checkpoint_pause(
        &mut self,
        primary: QemuAsyncDriverRuntimeError,
    ) -> Result<(), QemuAsyncDriverRuntimeError> {
        match self.abort_checkpoint_pause_with_wake() {
            Ok(()) => Err(primary),
            Err(cleanup) => Err(QemuAsyncDriverRuntimeError::new(
                "rollback failed checkpoint pause",
                format!("primary failure: {primary}; pause release failure: {cleanup}"),
            )),
        }
    }

    /// Fences setup-time activity before the node enters ordinary scheduling.
    ///
    /// Guest priming uses a temporary quantum channel over this runtime's shared
    /// region. Its completion proves the guest reached the first ceiling, but a
    /// wake-drained device or control callback may still be queued in QEMU's
    /// main loop. This acknowledged clamp transfers the region to the live
    /// runtime only after those callbacks and their fault-event publications are
    /// settled at the primed coordinate.
    ///
    /// # Errors
    ///
    /// Returns [`QemuAsyncDriverRuntimeError`] when the primed slot cannot be
    /// read or QEMU does not acknowledge the exact post-device clamp.
    pub(crate) fn fence_priming_handoff(
        &mut self,
        timeout: Duration,
    ) -> Result<(), QemuAsyncDriverRuntimeError> {
        let snapshot = self
            .region
            .node_slot(self.vm_slot)
            .map_err(map_slot_error)?
            .snapshot();
        self.clamp_completed_quantum(&snapshot, timeout)
    }

    /// Completes post-quantum clamping, fast-skipping the QEMU `signal_wake()`
    /// roundtrip when the boundary is already settled and device-quiescent.
    pub(super) fn clamp_completed_quantum_or_fast_skip(
        &mut self,
        snapshot: &crucible_qemu_shmem::NodeSlotSnapshot,
        device_progress: bool,
        output_stop_active: bool,
        timeout: Duration,
    ) -> Result<(), QemuAsyncDriverRuntimeError> {
        if self.can_fast_skip_completed_quantum_clamp(
            snapshot,
            device_progress,
            output_stop_active,
        )? {
            self.fast_skip_completed_quantum_clamp(snapshot, timeout)
        } else {
            self.clamp_completed_quantum(snapshot, timeout)
        }
    }

    fn can_fast_skip_completed_quantum_clamp(
        &mut self,
        snapshot: &crucible_qemu_shmem::NodeSlotSnapshot,
        device_progress: bool,
        output_stop_active: bool,
    ) -> Result<bool, QemuAsyncDriverRuntimeError> {
        if output_stop_active
            || snapshot.device_io_active != 0
            || (snapshot.control_boundary_ack & 1) == 0
        {
            return Ok(false);
        }
        let slot_deadline = self
            .region
            .node_slot(self.vm_slot)
            .map_err(map_slot_error)?
            .device_completion_deadline_tick();
        if slot_deadline != 0 {
            return Ok(false);
        }
        let fault_commands_pending = {
            let transport = self
                .region
                .fault_command_transport_mut(self.vm_slot)
                .map_err(map_slot_error)?;
            transport.ring.read_index() != transport.ring.write_index()
        };
        if fault_commands_pending {
            return Ok(false);
        }

        let boundary_settled = snapshot.settles_current_advance()
            || (snapshot.current_icount == snapshot.max_advance_icount
                && self.advance_stop_condition == crate::QemuQuantumStopCondition::Ceiling);
        if !boundary_settled {
            return Ok(false);
        }

        let no_devices_attached =
            self.block.is_none() && self.ninep.is_none() && self.accelerator.is_none();
        if no_devices_attached {
            return Ok(true);
        }

        if snapshot.status != STATUS_IDLE || !snapshot.settles_current_advance() || device_progress
        {
            return Ok(false);
        }

        self.all_device_rings_empty()
    }

    fn all_device_rings_empty(&mut self) -> Result<bool, QemuAsyncDriverRuntimeError> {
        if let Some(block) = &self.block {
            if block.worker.work_in_flight() || block.worker.has_pending_completions() {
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
            if pair.first.header.read_index() != pair.first.header.write_index()
                || pair.second.header.read_index() != pair.second.header.write_index()
            {
                return Ok(false);
            }
        }
        if let Some(ninep) = &self.ninep {
            if ninep.servicer.next_completion_icount().is_some() {
                return Ok(false);
            }
            let ninep_slot = crucible_qemu_shmem::SLOT_9P_IO as u32;
            let pair = self
                .region
                .node_directed_ring_pair_mut(
                    self.vm_slot,
                    self.vm_slot,
                    ninep_slot,
                    ninep_slot,
                    self.vm_slot,
                )
                .map_err(map_slot_error)?;
            if pair.first.header.read_index() != pair.first.header.write_index()
                || pair.second.header.read_index() != pair.second.header.write_index()
            {
                return Ok(false);
            }
        }
        if let Some(accelerator) = &mut self.accelerator {
            let pending = accelerator.has_pending_work().map_err(|source| {
                QemuAsyncDriverRuntimeError::new(
                    "inspect pending accelerator I/O",
                    source.to_string(),
                )
            })?;
            if pending {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn fast_skip_completed_quantum_clamp(
        &mut self,
        snapshot: &crucible_qemu_shmem::NodeSlotSnapshot,
        timeout: Duration,
    ) -> Result<(), QemuAsyncDriverRuntimeError> {
        self.performance.boundary(self.vm_slot);
        if snapshot.current_icount < snapshot.max_advance_icount {
            let ceiling =
                authorize_advance_ceiling(snapshot.current_icount, snapshot.current_icount, None)
                    .map_err(|source| {
                    QemuAsyncDriverRuntimeError::new("clamp completed quantum", source.to_string())
                })?;
            self.region
                .node_slot(self.vm_slot)
                .map_err(map_slot_error)?
                .publish_scheduler_advance(
                    ceiling,
                    crucible_qemu_shmem::AdvanceStopCondition::Ceiling,
                )
                .map(|_| ())
                .map_err(|source| {
                    QemuAsyncDriverRuntimeError::new(
                        "publish completed-quantum ceiling",
                        source.to_string(),
                    )
                })?;
        }
        let deadline = HostSupervisionDeadline::start(timeout);
        self.drain_fault_events_for_pump(
            self.fault_event_staging_limit,
            &deadline,
            timeout,
            "drain fault events on fast-skipped completed-quantum clamp",
        )?;
        self.performance.finish(self.vm_slot, "fast-skipped");
        Ok(())
    }

    /// Revokes the unused tail of a completed quantum before returning it.
    ///
    /// A reached boundary already equals its ceiling. An early idle boundary
    /// can retain a future ceiling, however, and QEMU may otherwise consume it
    /// after the host records completion. Clamping makes every authorization
    /// single-use; the next quantum must explicitly publish its own ceiling.
    pub(super) fn clamp_completed_quantum(
        &mut self,
        snapshot: &crucible_qemu_shmem::NodeSlotSnapshot,
        timeout: Duration,
    ) -> Result<(), QemuAsyncDriverRuntimeError> {
        self.performance.boundary(self.vm_slot);
        let ceiling =
            authorize_advance_ceiling(snapshot.current_icount, snapshot.current_icount, None)
                .map_err(|source| {
                    QemuAsyncDriverRuntimeError::new("clamp completed quantum", source.to_string())
                })?;
        self.region
            .node_slot(self.vm_slot)
            .map_err(map_slot_error)?
            .publish_scheduler_advance(ceiling, crucible_qemu_shmem::AdvanceStopCondition::Ceiling)
            .map(|_| ())
            .map_err(|source| {
                QemuAsyncDriverRuntimeError::new(
                    "publish completed-quantum ceiling",
                    source.to_string(),
                )
            })?;

        // The futex publication revokes TCG dispatch, but QEMU's main loop can
        // still own a device bottom half queued by the completed slice. Probe
        // the drained eventfd boundary after the clamp and wait for its paired
        // post-device publication. This makes the later read-only checkpoint
        // readiness observation stable: any newly submitted coroutine is
        // already represented by `device_io_active` before the quantum returns.
        let request = self.signal_wake(None)?;
        // Boundary discovery and revocation acknowledgement are distinct
        // liveness phases. A quantum may consume nearly all of its discovery
        // budget under a heavily loaded TCG host; carrying only the residual
        // milliseconds into this mandatory odd-token handshake would make a
        // correct guest outcome depend on host contention. Give the handshake
        // its own bounded policy interval. Neither interval enters canonical
        // state or changes the exact guest coordinate.
        let deadline = HostSupervisionDeadline::start(timeout);
        self.wait_observation.begin_clamp(timeout);
        let mut last_observed_state;
        let mut boundary_acknowledged = false;
        let initial_fault_event_indices = self.fault_event_ring_indices()?;
        let mut last_fault_event_indices;
        let mut drained_fault_events = 0;
        let initial_idle_wake_icount = if snapshot.status == STATUS_IDLE {
            snapshot.idle_wake_icount
        } else {
            snapshot.current_icount
        };
        let mut device_progress_observed = false;
        loop {
            drained_fault_events += self.drain_fault_events_for_pump(
                self.fault_event_staging_limit,
                &deadline,
                timeout,
                "acknowledge completed-quantum clamp",
            )?;
            last_fault_event_indices = self.fault_event_ring_indices()?;
            self.service_console_output()?;
            let publication_signal = self.sample_host_publication_signal()?;
            let observed = self
                .region
                .node_slot(self.vm_slot)
                .map_err(map_slot_error)?
                .snapshot();
            let block_progress = self.service_block_io(&observed)?;
            let ninep_progress = self.service_ninep_io(&observed)?;
            let accelerator_progress = self.service_accelerator_io(&observed)?;
            let device_progress = block_progress || ninep_progress || accelerator_progress;
            device_progress_observed |= device_progress;
            let expected_idle_wake_icount = if device_progress_observed {
                snapshot.current_icount
            } else {
                initial_idle_wake_icount
            };
            last_observed_state = (observed, device_progress);
            if device_progress {
                self.publish_device_completion_deadline()?;
            }
            let request_acknowledged = control_boundary_request_is_acknowledged(request, &observed);
            let boundary_exactly_acknowledged = request_acknowledged
                && observed.control_boundary_ack == request.generation.wrapping_add(1);
            if request_acknowledged {
                boundary_acknowledged = true;
            }
            // The control callback publishes the exact clamped coordinate
            // before release-acknowledging the request. A node that retained a
            // future idle deadline may only tighten it. A node with no retained
            // future may immediately republish QEMU's fresh exact deadline from
            // its re-armed all-halted callback; accepting both states prevents
            // host observation timing from selecting liveness. Servicing device
            // work invalidates the retained deadline and requires another
            // observation after the current-coordinate fence.
            let block_in_flight = self
                .block
                .as_ref()
                .is_some_and(|block| block.worker.work_in_flight());
            let block_unpinned = block_in_flight || self.block_outbound_has_unconsumed_frames()?;
            let slot_deadline = self
                .region
                .node_slot(self.vm_slot)
                .map_err(map_slot_error)?
                .device_completion_deadline_tick();
            let block_inbound_unconsumed = self.block_inbound_has_unconsumed_frames()?;
            let device_completion_deadline = if block_unpinned || block_inbound_unconsumed {
                0
            } else {
                slot_deadline
            };
            if !block_unpinned
                && !block_inbound_unconsumed
                && completed_quantum_clamp_is_settled_with_device_deadline(
                    boundary_acknowledged,
                    boundary_exactly_acknowledged,
                    snapshot.current_icount,
                    expected_idle_wake_icount,
                    device_progress,
                    device_completion_deadline,
                    &observed,
                )
            {
                self.performance.finish(self.vm_slot, "acknowledged");
                return Ok(());
            }
            let Some(remaining) = deadline.remaining() else {
                break;
            };
            if block_progress || block_unpinned {
                if block_in_flight {
                    std::thread::yield_now();
                }
                continue;
            }
            self.observe_pending_wait(
                "clamp-ack-pending",
                &observed,
                Some(wait_observation::ClampExpectation {
                    request,
                    current_ps: snapshot.current_icount,
                    idle_ps: expected_idle_wake_icount,
                    acknowledgement_seen: boundary_acknowledged,
                    device_progress,
                }),
                remaining,
            );
            if self.wait_for_node_publication(publication_signal, remaining)
                && block_inbound_unconsumed
            {
                self.write_wake_doorbell()?;
            }
        }

        let fault_command_indices = match self.region.fault_command_transport_mut(self.vm_slot) {
            Ok(transport) => {
                format!(
                    "{}/{}",
                    transport.ring.read_index(),
                    transport.ring.write_index()
                )
            }
            Err(source) => format!("unavailable ({source})"),
        };
        self.performance.finish(self.vm_slot, "timeout");
        Err(QemuAsyncDriverRuntimeError::new(
            "acknowledge completed-quantum clamp",
            format!(
                "QEMU did not publish the post-device control boundary within {timeout:?}: requested token {}, bound fault-command frontier {}, observed fault-command ring read/write {fault_command_indices}, expected current icount {}, retained-or-current idle wake icount {}, device progress observed {device_progress_observed}, fault-event ring initial read/write {}/{}, last read/write {}/{}, drained records {}, last observation {}",
                request.generation,
                request.fault_command_frontier,
                snapshot.current_icount,
                if device_progress_observed {
                    snapshot.current_icount
                } else {
                    initial_idle_wake_icount
                },
                initial_fault_event_indices.0,
                initial_fault_event_indices.1,
                last_fault_event_indices.0,
                last_fault_event_indices.1,
                drained_fault_events,
                {
                    let (observed, device_progress) = last_observed_state;
                    format!(
                        "token {}, wake signal {}, publish generation {}, current icount {}, raw icount {}, max advance icount {}, idle wake icount {}, status {}, device I/O active {}, fault-command frontier {}, fingerprint capture request {}, device progress {device_progress}",
                        observed.control_boundary_ack,
                        observed.wake_signal,
                        observed.publish_gen,
                        observed.current_icount,
                        observed.logical_time_raw_icount,
                        observed.max_advance_icount,
                        observed.idle_wake_icount,
                        observed.status,
                        observed.device_io_active,
                        observed.control_boundary_fault_command_frontier,
                        observed.control_boundary_capture_request,
                    )
                }
            ),
        ))
    }
}
