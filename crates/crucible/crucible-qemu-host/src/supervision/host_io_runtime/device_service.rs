//! Host-side servicing for live block, 9p, and accelerator device rings.

use super::*;

impl QemuLiveHostIoRuntime {
    /// Services the block-I/O ring at the guest's observed icount, if attached.
    pub(super) fn service_block_io(
        &mut self,
        snapshot: &crucible_qemu_shmem::NodeSlotSnapshot,
    ) -> Result<bool, QemuAsyncDriverRuntimeError> {
        let Some(block) = &mut self.block else {
            return Ok(false);
        };
        block.diagnostics.observe_slot(
            snapshot.current_icount,
            snapshot.device_io_active != 0,
            snapshot.idle_wake_icount,
            snapshot.control_boundary_ack,
        );
        if !block.worker.work_in_flight() {
            if !block.worker.worker_exited() {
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
                let outbound_empty =
                    pair.first.header.read_index() == pair.first.header.write_index();
                if outbound_empty {
                    let slot_deadline = pair.node_slot.device_completion_deadline_tick();
                    if !block.worker.has_pending_completions() && slot_deadline == 0 {
                        return Ok(false);
                    }
                    if block.last_quiescent_check_icount == Some(snapshot.current_icount)
                        && block
                            .worker
                            .published_completion_deadline()
                            .is_some_and(|deadline| {
                                slot_deadline == deadline && snapshot.current_icount < deadline
                            })
                    {
                        return Ok(false);
                    }
                }
            }
            block.last_quiescent_check_icount = None;
            self.performance.pin_call();
            let pin = block
                .worker
                .pin_next_request_completion()
                .map_err(|source| {
                    QemuAsyncDriverRuntimeError::new("pin block host work", source.to_string())
                })?;
            if pin.observed.is_none() && pin.next_completion_icount.is_none() {
                // An empty pass has no device work to advance. Leaving it in
                // flight can race coordinator installation during startup.
                return Ok(false);
            }
            // The lock-free `NodeSlot` snapshot may predate the guest's
            // submission of the pinned ring entry. Clamp `service_icount` up to
            // `observed.request_icount` so admitting a request and settling
            // zero-latency opportunities at its own submission tick cannot
            // reorder behind a later request based on host poll timing.
            let service_icount = pin
                .observed
                .as_ref()
                .map_or(snapshot.current_icount, |observed| {
                    snapshot.current_icount.max(observed.request_icount)
                });
            if !block.coordinator_required {
                block
                    .worker
                    .dispatch(service_icount, crate::QemuDeviceHostWorkDelay::None)
                    .map_err(|source| {
                        QemuAsyncDriverRuntimeError::new(
                            "dispatch block host work",
                            source.to_string(),
                        )
                    })?;
            } else {
                block
                    .worker
                    .dispatch_coordinated(service_icount)
                    .map_err(|source| {
                        QemuAsyncDriverRuntimeError::new(
                            "dispatch coordinated block host work",
                            source.to_string(),
                        )
                    })?;
            }
        }
        let Some(serviced) = block.worker.try_complete().map_err(|source| {
            QemuAsyncDriverRuntimeError::new("complete block host work", source.to_string())
        })?
        else {
            return Ok(false);
        };
        block.diagnostics.record(
            snapshot.current_icount,
            snapshot.device_io_active != 0,
            snapshot.idle_wake_icount,
            snapshot.control_boundary_ack,
            &serviced,
        );
        if let Some(pause_icount) = serviced.choice_pause_icount {
            self.storage_choice_pause_icount = Some(pause_icount);
            block.last_quiescent_check_icount = None;
            return Ok(false);
        }
        let made_progress = serviced.processed > 0 || serviced.delivered > 0;
        if made_progress {
            block.last_quiescent_check_icount = None;
            self.write_wake_doorbell()?;
        } else {
            block.last_quiescent_check_icount = Some(snapshot.current_icount);
        }
        Ok(made_progress)
    }

    /// Services the 9p ring at the guest's observed coordinate, if attached.
    pub(super) fn service_ninep_io(
        &mut self,
        snapshot: &crucible_qemu_shmem::NodeSlotSnapshot,
    ) -> Result<bool, QemuAsyncDriverRuntimeError> {
        // Avoid racing with an active block worker over the shared node-slot
        // completion deadline: `service_ninep_io` writes its own device horizon
        // directly to the slot before `publish_device_completion_deadline`
        // reconciles all attached devices.
        if self
            .block
            .as_ref()
            .is_some_and(|block| block.worker.work_in_flight())
        {
            return Ok(false);
        }
        let Some(ninep) = &mut self.ninep else {
            return Ok(false);
        };
        if ninep.coordinator_required && ninep.coordinator.is_none() {
            return Err(QemuAsyncDriverRuntimeError::new(
                "service 9p io",
                "branch-private 9p continuation requires a fresh signal coordinator",
            ));
        }
        let serviced = match &mut ninep.coordinator {
            Some(coordinator) => {
                coordinator.service_ninep_io(&mut ninep.servicer, snapshot.current_icount)?
            }
            None => ninep
                .servicer
                .service(snapshot.current_icount)
                .map_err(|source| {
                    QemuAsyncDriverRuntimeError::new("service 9p io", source.to_string())
                })?,
        };
        ninep.diagnostics.record(
            snapshot.current_icount,
            snapshot.device_io_active != 0,
            snapshot.idle_wake_icount,
            &serviced,
        );
        let made_progress = serviced.processed > 0 || serviced.delivered > 0;
        if made_progress {
            self.write_wake_doorbell()?;
        }
        Ok(made_progress)
    }

    /// Services the accelerator ring at the guest's observed coordinate.
    pub(super) fn service_accelerator_io(
        &mut self,
        snapshot: &crucible_qemu_shmem::NodeSlotSnapshot,
    ) -> Result<bool, QemuAsyncDriverRuntimeError> {
        let Some(accelerator) = &mut self.accelerator else {
            return Ok(false);
        };
        let serviced = accelerator
            .service(snapshot.current_icount)
            .map_err(|source| {
                QemuAsyncDriverRuntimeError::new("service accelerator io", source.to_string())
            })?;
        let made_progress = serviced.processed > 0 || serviced.delivered > 0;
        if made_progress {
            self.write_wake_doorbell()?;
        }
        Ok(made_progress)
    }
}
