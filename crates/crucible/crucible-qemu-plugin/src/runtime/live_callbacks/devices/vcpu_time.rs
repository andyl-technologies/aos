//! vCPU-time callback state methods forwarding device I/O and hot-fork rebinding.

use super::*;

impl LiveVcpuTimeCallbackState {
    pub(in crate::runtime) fn rebind_hot_fork_process_generation(
        &mut self,
        parent: u64,
        child: u64,
    ) -> Result<(), LiveVcpuTimeCallbackError> {
        let devices = self.devices.as_mut().ok_or_else(|| {
            LiveVcpuTimeCallbackError::live_device(LiveDeviceCallbackError::StateUnavailable)
        })?;
        let devices = devices.get_mut().map_err(|_poisoned| {
            LiveVcpuTimeCallbackError::live_device(LiveDeviceCallbackError::StatePoisoned)
        })?;
        if devices.accelerator_generation != parent || parent.checked_add(1) != Some(child) {
            return Err(LiveVcpuTimeCallbackError::live_device(
                LiveDeviceCallbackError::ProcessGeneration {
                    expected_parent: devices.accelerator_generation,
                    supplied_parent: parent,
                    supplied_child: child,
                },
            ));
        }
        devices.accelerator_generation = child;
        Ok(())
    }

    pub(super) fn lock_devices(
        &self,
    ) -> Result<MutexGuard<'_, LiveDeviceCallbackState>, LiveVcpuTimeCallbackError> {
        let devices = self.devices.as_ref().ok_or_else(|| {
            LiveVcpuTimeCallbackError::live_device(LiveDeviceCallbackError::StateUnavailable)
        })?;
        match devices.try_lock() {
            Ok(devices) => Ok(devices),
            Err(TryLockError::WouldBlock) => Err(LiveVcpuTimeCallbackError::live_device(
                LiveDeviceCallbackError::CallbackReentered,
            )),
            Err(TryLockError::Poisoned(_error)) => Err(LiveVcpuTimeCallbackError::live_device(
                LiveDeviceCallbackError::StatePoisoned,
            )),
        }
    }

    /// Forces the current vCPU to exit its active TCG translation block so the
    /// sim loop re-reads `max_advance_icount` before retiring another instruction.
    ///
    /// Prefers `qemu_plugin_crucible_force_vcpu_tb_exit()`, which also trips
    /// `neg.icount_decr.u16.high = -1` so chained TBs stop immediately instead of
    /// running to the end of the round-robin switch quantum. Falls back to
    /// `qemu_plugin_force_vcpu_exit()` when the symbol is absent or returns a
    /// non-zero status (for example `-EINVAL` when invoked from a main-loop
    /// coroutine wake with `current_cpu == NULL`).
    pub(in crate::runtime::live_callbacks) fn force_vcpu_exit_for_device_submit(&self) {
        if let Some(force_tb_exit) = self.force_vcpu_tb_exit
            && force_tb_exit() == 0
        {
            return;
        }
        (self.force_vcpu_exit)();
    }

    pub(super) fn block_submit(
        &self,
        epoch: u64,
        request_id: u32,
        operation: u32,
        offset: u64,
        data: Option<&[u8]>,
        len: usize,
    ) -> Result<(), LiveVcpuTimeCallbackError> {
        let current_icount = self.device_callback_icount()?;
        self.lock_devices()?
            .submit_block(
                self.slot.get(),
                current_icount,
                epoch,
                request_id,
                operation,
                offset,
                data,
                len,
            )
            .map_err(LiveVcpuTimeCallbackError::live_device)?;
        self.record_block_initial_wait(request_id)?;
        // The submit callback has release-published `device_io_active` and the
        // request frame. Leave the active TCG reservation now so the sim loop
        // re-reads max-advance and freezes at this exact request boundary until
        // the host pins the deterministic completion deadline.
        self.force_vcpu_exit_for_device_submit();
        Ok(())
    }

    pub(super) fn block_poll(
        &self,
        epoch: u64,
        request_id: u32,
        output: &mut [u8],
    ) -> Result<i64, LiveVcpuTimeCallbackError> {
        // Defer the synchronous pre-yield poll right after `block_submit` even
        // when the host has already published a zero-latency response into the
        // inbound ring. Completing before the coroutine yields would let a
        // multi-chunk transfer (`crucible_shmem_co_preadv`/`pwritev`) submit
        // its next chunk ahead of sibling coroutines in the same guest batch,
        // making ring submission order depend on host response latency.
        if self.idle_advance_is_pending() || self.has_block_initial_wait_pending(request_id)? {
            return Ok(QEMU_PLUGIN_BLOCK_POLL_PENDING);
        }
        let current_icount = self.callback_current_icount()?;
        let result = self
            .lock_devices()?
            .poll_block(self.slot.get(), current_icount, epoch, request_id, output)
            .map_err(LiveVcpuTimeCallbackError::live_device)?;
        if result != QEMU_PLUGIN_BLOCK_POLL_PENDING {
            self.mark_halted_vcpus_dispatchable_after_device_completion()?;
        }
        self.publish_device_completion_pause_if_quiesced("block-poll")?;
        Ok(result)
    }

    pub(super) fn block_event_poll(
        &self,
        output: &mut [u8],
    ) -> Result<i64, LiveVcpuTimeCallbackError> {
        // A wake carrying a transport event is edge-triggered. When it races
        // QEMU's queued idle-advance completion, deferring the poll would lose
        // the only wake and strand the event in the inbound ring. Device events
        // belong to the already-authorized advance target, just like requests
        // dispatched from the same main-loop timer slice.
        let current_icount = self.device_callback_icount()?;
        self.lock_devices()?
            .poll_block_event(self.slot.get(), current_icount, output)
            .map_err(LiveVcpuTimeCallbackError::live_device)
    }

    pub(super) fn block_event_commit(&self) -> Result<(), LiveVcpuTimeCallbackError> {
        self.lock_devices()?
            .commit_block_event()
            .map_err(LiveVcpuTimeCallbackError::live_device)
    }

    pub(super) fn block_transport_save(
        &self,
        output: &mut [u8],
    ) -> Result<usize, LiveVcpuTimeCallbackError> {
        self.lock_devices()?
            .save_block_transport(output)
            .map_err(LiveVcpuTimeCallbackError::live_device)
    }

    pub(super) fn block_transport_restore(
        &self,
        encoded: &[u8],
        qemu_epoch: u64,
        qemu_next_request_id: u32,
    ) -> Result<(), LiveVcpuTimeCallbackError> {
        self.lock_devices()?
            .restore_block_transport(encoded, qemu_epoch, qemu_next_request_id)
            .map_err(LiveVcpuTimeCallbackError::live_device)?;
        self.clear_all_block_initial_waits()
    }

    pub(in crate::runtime::live_callbacks) fn restore_ninep_continuation(
        &self,
    ) -> Result<(), LiveVcpuTimeCallbackError> {
        self.lock_devices()?
            .restore_ninep_continuation()
            .map_err(LiveVcpuTimeCallbackError::live_device)
    }

    pub(super) fn ninep_burst_start(&self) -> Result<(), LiveVcpuTimeCallbackError> {
        self.lock_devices()?
            .begin_ninep_burst(self.slot.get())
            .map_err(LiveVcpuTimeCallbackError::live_device)
    }

    pub(super) fn ninep_submit(
        &self,
        request_id: u32,
        payload: &[u8],
        response_capacity: usize,
    ) -> Result<(), LiveVcpuTimeCallbackError> {
        let current_icount = self.device_callback_icount()?;
        self.lock_devices()?
            .submit_ninep(
                self.slot.get(),
                current_icount,
                request_id,
                payload,
                response_capacity,
            )
            .map_err(LiveVcpuTimeCallbackError::live_device)?;
        // Match block and accelerator submission: once the request and active
        // hold are release-published, revoke the current TCG reservation so
        // max-advance can freeze at this request coordinate until the host
        // publishes its deterministic completion deadline.
        self.force_vcpu_exit_for_device_submit();
        Ok(())
    }

    pub(super) fn ninep_poll(
        &self,
        request_id: u32,
        output: &mut [u8],
    ) -> Result<i64, LiveVcpuTimeCallbackError> {
        if self.idle_advance_is_pending() {
            return Ok(QEMU_PLUGIN_NINEP_POLL_PENDING);
        }
        let current_icount = self.callback_current_icount()?;
        let result = self
            .lock_devices()?
            .poll_ninep(self.slot.get(), current_icount, request_id, output)
            .map_err(LiveVcpuTimeCallbackError::live_device)?;
        if result != QEMU_PLUGIN_NINEP_POLL_PENDING {
            self.mark_halted_vcpus_dispatchable_after_device_completion()?;
        }
        self.publish_device_completion_pause_if_quiesced("ninep-poll")?;
        Ok(result)
    }

    pub(super) fn ninep_burst_done(&self) -> Result<(), LiveVcpuTimeCallbackError> {
        // Completion polling can finish from QEMU's main loop while an idle
        // advance is still being retired. Burst-done only releases the existing
        // device-I/O hold; it neither submits work nor observes guest time, so
        // it must remain legal at that boundary.
        self.lock_devices()?
            .finish_ninep_burst(self.slot.get())
            .map_err(LiveVcpuTimeCallbackError::live_device)?;
        self.publish_device_completion_pause_if_quiesced("ninep-burst-done")
    }

    // crucible-lint: allow rust-allow -- the callback mirrors every fixed field in QEMU's accelerator ABI.
    #[allow(
        clippy::too_many_arguments,
        reason = "the QEMU accelerator ABI has fixed fields"
    )]
    pub(super) fn accelerator_submit(
        &self,
        sequence: u64,
        device_id: [u8; 32],
        class_id: u16,
        job_kind: u16,
        queue_id: u16,
        service_units: u64,
        input: &[u8],
        output_capacity: usize,
    ) -> Result<(), LiveVcpuTimeCallbackError> {
        let current_icount = self.device_callback_icount()?;
        self.lock_devices()?
            .submit_accelerator(
                self.slot.get(),
                current_icount,
                sequence,
                device_id,
                class_id,
                job_kind,
                queue_id,
                service_units,
                input,
                output_capacity,
            )
            .map_err(LiveVcpuTimeCallbackError::live_device)?;
        self.force_vcpu_exit_for_device_submit();
        Ok(())
    }

    pub(super) fn accelerator_poll(
        &self,
        sequence: u64,
        output: &mut [u8],
    ) -> Result<(u16, i64), LiveVcpuTimeCallbackError> {
        if self.idle_advance_is_pending() {
            return Ok((0, QEMU_PLUGIN_ACCELERATOR_POLL_PENDING));
        }
        let result = self
            .lock_devices()?
            .poll_accelerator(self.slot.get(), sequence, output)
            .map_err(LiveVcpuTimeCallbackError::live_device)?;
        if result.1 != QEMU_PLUGIN_ACCELERATOR_POLL_PENDING {
            self.mark_halted_vcpus_dispatchable_after_device_completion()?;
        }
        self.publish_device_completion_pause_if_quiesced("accelerator-poll")?;
        Ok(result)
    }

    pub(super) fn accelerator_cancel(
        &self,
        sequence: u64,
    ) -> Result<(), LiveVcpuTimeCallbackError> {
        let current_icount = self.device_callback_icount()?;
        self.lock_devices()?
            .cancel_accelerator(self.slot.get(), current_icount, sequence)
            .map_err(LiveVcpuTimeCallbackError::live_device)
    }
}
