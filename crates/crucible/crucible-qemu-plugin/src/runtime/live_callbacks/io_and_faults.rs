//! Network TX, block wait, icount calibration, fault-command pumping, and C callback trampolines.

use super::*;

impl LiveVcpuTimeCallbackState {
    pub(super) fn on_network_tx(
        &self,
        raw_emit_icount: u64,
        payload: &[u8],
    ) -> Result<(), LiveVcpuTimeCallbackError> {
        let network = self
            .network
            .as_ref()
            .ok_or(LiveVcpuTimeCallbackError::NetworkStateUnavailable)?;
        if network
            .tx_callback_active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(LiveVcpuTimeCallbackError::NetworkTxReentered);
        }
        let _active = NetworkTxActiveGuard(&network.tx_callback_active);
        let mut pending_slot = self.try_pending_idle_advance()?;
        if let Some(pending) = pending_slot.as_mut() {
            let _output_stop = self.begin_network_output_stop(
                pending.target_icount,
                raw_emit_icount,
                "network-tx-pending",
            )?;

            // Timer TX belongs to this immutable idle request. Preserve a
            // differing native sample as a refusal before buffering or output.
            if raw_emit_icount != pending.raw_icount_at_request {
                return Err(LiveVcpuTimeCallbackError::IdleAdvanceRawIcountChanged {
                    expected_raw_icount: pending.raw_icount_at_request,
                    observed_raw_icount: raw_emit_icount,
                });
            }

            FrameEntry::new(pending.target_icount, network.tx.src_slot(), 0, payload).map_err(
                |crucible_qemu_shmem::FrameEntryError::PayloadLengthExceedsCapacity {
                     len,
                     capacity,
                 }| {
                    LiveVcpuTimeCallbackError::NetworkTx {
                        source: NetworkTxError::PayloadTooLarge { len, capacity },
                    }
                },
            )?;
            let outbound = network.outbound.outbound();
            let batch_len = pending
                .buffered_tx_payloads
                .len()
                .checked_add(1)
                .ok_or(LiveVcpuTimeCallbackError::BufferedNetworkTxCountOverflow)?;
            network
                .tx
                .preflight_guest_frame_batch(&outbound, batch_len)
                .map_err(|source| LiveVcpuTimeCallbackError::NetworkTx { source })?;
            pending.buffered_tx_payloads.push(payload.to_vec());
            return Ok(());
        }
        drop(pending_slot);

        let current_icount = self.callback_supplied_raw_icount_without_pause(raw_emit_icount)?;
        let captured_icount = self.logical_icount_for_raw(raw_emit_icount)?;
        if current_icount != captured_icount {
            // TX binds the frame to QEMU's original device sample. A newer
            // publication cannot silently replace that event coordinate.
            return Err(LiveVcpuTimeCallbackError::NetworkTxBoundarySuperseded {
                captured_icount,
                current_icount,
            });
        }
        let mut output_stop =
            self.begin_network_output_stop(current_icount, raw_emit_icount, "network-tx-direct")?;
        {
            let mut outbound = network.outbound.outbound();
            network
                .tx
                .enqueue_guest_frame(&mut outbound, current_icount, payload)
                .map_err(|source| LiveVcpuTimeCallbackError::NetworkTx { source })?;
        }

        let original = self.finish_network_output_stop(
            &mut output_stop,
            current_icount,
            raw_emit_icount,
            network_output_stop::ArmOrigin::DirectTx,
        )?;
        drop(output_stop);
        self.request_network_output_stop(original)
    }

    /// Keeps a deferred resume's halt bit while recording that QEMU can run the vCPU.
    ///
    /// Early returns in [`Self::on_vcpu_resume`] defer wake publication, so the
    /// halt bit must survive until a later resume or idle callback settles it.
    /// QEMU fires resume only for a runnable vCPU, though, and may dispatch it
    /// once the BQL drops. Marking it dispatchable keeps device waits from
    /// arming an idle jump while it can still retire instructions.
    pub(super) fn retain_halt_bit_while_dispatchable(
        &self,
        vcpu_index: u32,
    ) -> Result<(), LiveVcpuTimeCallbackError> {
        self.try_halted_vcpus()?
            .mark_dispatchable(vcpu_index)
            .map_err(|source| LiveVcpuTimeCallbackError::VcpuHaltTracking { source })
    }

    /// Marks every halted vCPU dispatchable after a main-loop device completion.
    ///
    /// Completing a block, 9p, or accelerator request on QEMU's main loop can
    /// raise a VirtIO IRQ for a halted vCPU while the main loop still holds the
    /// BQL, before the RR thread can fire `on_vcpu_resume`. Marking halted
    /// vCPUs dispatchable keeps sibling coroutines (in the same wake pass or a
    /// racing wake before RR acquires the BQL) from arming an idle advance past
    /// the completion coordinate. Once RR runs its next halt-callback sync, any
    /// woken vCPU fires `on_vcpu_resume`, while any still-halted vCPU fires
    /// `on_vcpu_idle` (which clears `dispatchable` via `mark_halted`) and plans
    /// the next wake cleanly.
    pub(super) fn mark_halted_vcpus_dispatchable_after_device_completion(
        &self,
    ) -> Result<(), LiveVcpuTimeCallbackError> {
        let mut halted_vcpus = self.try_halted_vcpus()?;
        for vcpu_index in 0..self.vcpu_count {
            halted_vcpus
                .mark_dispatchable(vcpu_index)
                .map_err(|source| LiveVcpuTimeCallbackError::VcpuHaltTracking { source })?;
        }
        // Release the one-shot all-halted edge so that if the completion did
        // not raise a wake IRQ (e.g. an intermediate chunk of a multi-chunk
        // block transfer), the RR thread's next `on_vcpu_idle` re-arms from
        // the updated device deadline instead of exiting on a stale edge while
        // `on_block_wait` deferred behind `dispatchable`.
        self.all_halted_idle_handled.store(false, Ordering::Release);
        Ok(())
    }

    pub(super) fn record_block_initial_wait(
        &self,
        request_id: u32,
    ) -> Result<(), LiveVcpuTimeCallbackError> {
        let mut pending = self.try_block_initial_wait_pending()?;
        pending.insert(request_id);
        Ok(())
    }

    pub(super) fn clear_block_initial_wait(
        &self,
        request_id: u32,
    ) -> Result<(), LiveVcpuTimeCallbackError> {
        let mut pending = self.try_block_initial_wait_pending()?;
        pending.remove(&request_id);
        Ok(())
    }

    pub(super) fn clear_all_block_initial_waits(&self) -> Result<(), LiveVcpuTimeCallbackError> {
        let mut pending = self.try_block_initial_wait_pending()?;
        pending.clear();
        Ok(())
    }

    fn consume_block_initial_wait(
        &self,
        request_id: u32,
    ) -> Result<bool, LiveVcpuTimeCallbackError> {
        match self.block_initial_wait_pending.try_lock() {
            Ok(mut pending) => Ok(pending.remove(&request_id)),
            // Conservative retry if the initial-wait set is transiently borrowed.
            Err(TryLockError::WouldBlock) => Ok(true),
            Err(TryLockError::Poisoned(_error)) => {
                Err(LiveVcpuTimeCallbackError::CallbackStatePoisoned)
            }
        }
    }

    fn try_block_initial_wait_pending(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, std::collections::BTreeSet<u32>>, LiveVcpuTimeCallbackError>
    {
        match self.block_initial_wait_pending.try_lock() {
            Ok(pending) => Ok(pending),
            Err(TryLockError::WouldBlock) => Err(LiveVcpuTimeCallbackError::live_device(
                LiveDeviceCallbackError::CallbackReentered,
            )),
            Err(TryLockError::Poisoned(_error)) => {
                Err(LiveVcpuTimeCallbackError::CallbackStatePoisoned)
            }
        }
    }

    /// Reports whether every vCPU is halted and parked, so an idle jump may move time.
    ///
    /// Both the initial async `virtio-blk` coroutine entry on the RR thread
    /// (which immediately yields back to the running vCPU) and main-loop wake
    /// retries while the RR thread executes guest code can fire `on_block_wait`
    /// while a vCPU is still dispatchable. Arming an idle advance then would
    /// pin a raw coordinate that the vCPU keeps retiring past, violating the
    /// pending-jump invariant. Requiring every vCPU to be halted and parked
    /// ensures no guest instructions can retire before QEMU's advance barrier
    /// freezes dispatch. A borrowed halt tracker counts as not parked so the
    /// waiter retries without moving time.
    fn all_vcpus_halted_for_device_wait(&self) -> Result<bool, LiveVcpuTimeCallbackError> {
        match self.try_halted_vcpus() {
            Ok(halted_vcpus) => Ok(halted_vcpus.all_halted_and_parked()),
            Err(LiveVcpuTimeCallbackError::HaltStateBorrowed) => Ok(false),
            Err(error) => Err(error),
        }
    }

    pub(super) fn on_block_wait(&self, request_id: u32) -> Result<(), LiveVcpuTimeCallbackError> {
        // Consume the post-submit initial-wait marker unconditionally before
        // other early returns so only the synchronous wait right after
        // `block_submit` is deferred. Once QEMU's submission loop yields to the
        // main loop, the host's wake doorbell (guaranteed whenever the host pops
        // a submitted request from `block_outbound_ring`) re-enters this
        // coroutine with the full batch's minimum completion deadline visible.
        if self.consume_block_initial_wait(request_id)? {
            return Ok(());
        }
        if self.idle_advance_is_pending() || self.has_unconsumed_network_output_stop()? {
            return Ok(());
        }
        if !self.all_vcpus_halted_for_device_wait()? {
            // The guest still owns time: it advances by retiring instructions
            // until the device deadline or until every vCPU halts, when the
            // all-halted idle path plans the same wake.
            return Ok(());
        }

        // Keep the one live sample: the jump below may arm only there.
        let raw_icount_at_entry = self.last_raw_icount.load(Ordering::Acquire);
        let sampled_raw_icount = (self.icount_raw)();
        let current_icount = self.publish_callback_icount_without_pause(
            raw_icount_at_entry,
            sampled_raw_icount,
            "device-current",
        )?;
        let device_deadline = self.effective_device_completion_deadline_tick();
        if device_deadline == 0 {
            // The host publishes the deterministic deadline before signalling
            // the wake fd. QEMU re-fires this callback after that wake, so this
            // wall-time race changes only how long the coroutine stays parked.
            return Ok(());
        }
        let ceiling_icount = self.scheduler_idle_ceiling(device_deadline)?;
        let exact_deadline = self
            .exact_deadline
            .read_next_deadline()
            .map_err(|source| LiveVcpuTimeCallbackError::ExactDeadlineRead { source })?;
        let plan = compute_idle_wake_plan(
            current_icount,
            exact_deadline,
            None,
            SchedulerCeiling::new(ceiling_icount),
            true,
            Some(device_deadline),
        )
        .map_err(|source| LiveVcpuTimeCallbackError::IdleHotLoop { source })?;
        // A block coroutine can park before the vCPU gets another opportunity
        // to query `max_advance_icount`. A wake beyond the current ceiling
        // leaves the clock where it is: the ceiling is an upper bound, not a
        // wake target. The idle path settles the parked node and the host wake
        // after publishing a later ceiling re-fires this hook.
        let target_icount = plan.desired_wake_icount();
        if target_icount > ceiling_icount {
            return Ok(());
        }
        if target_icount <= current_icount {
            // Virtual time already admits the response. If its ring write is
            // still physically pending, the next host wake retries the poll at
            // this same icount without exposing host timing to the guest.
            return Ok(());
        }
        // Arm only at the live raw coordinate. A sample that was not committed
        // (a preserved output stop, a superseded publication) leaves the
        // published raw count apart from QEMU's, and a jump pinned there would
        // fail the pending-jump invariant on the next read.
        let raw_icount = self.last_raw_icount.load(Ordering::Acquire);
        if raw_icount != sampled_raw_icount {
            return Ok(());
        }
        self.arm_and_enqueue_idle_advance_or_defer(raw_icount, target_icount, None)?;
        Ok(())
    }

    /// Publishes and enqueues an idle advance, or defers behind QEMU's barrier.
    ///
    /// QEMU notifies every idle and device waiter after releasing an accepted
    /// advance, so `-EBUSY` means this callback can park and recompute its target
    /// on that deterministic retry. Guest execution remains frozen by the
    /// outstanding barrier in the meantime.
    pub(super) fn arm_and_enqueue_idle_advance_or_defer(
        &self,
        raw_icount_at_request: u64,
        target_icount: u64,
        timer_deadline_ps: Option<u64>,
    ) -> Result<bool, LiveVcpuTimeCallbackError> {
        let prepared = self
            .queued_idle_advance
            .prepare(target_icount)
            .map_err(|source| LiveVcpuTimeCallbackError::QueuedIdleAdvance { source })?;
        let pending = prepared.pending();

        // The QEMU enqueue schedules completion on the normal main loop. Make
        // its exact identity visible first because that loop can run as soon as
        // the vCPU callback releases the BQL, before the enqueue call returns.
        let generation = match self.arm_idle_advance(
            raw_icount_at_request,
            target_icount,
            pending,
            timer_deadline_ps,
        )? {
            IdleAdvanceArmOutcome::Armed { generation } => generation,
            IdleAdvanceArmOutcome::Occupied => return Ok(false),
        };
        match self.queued_idle_advance.enqueue_prepared(prepared) {
            Ok(()) => Ok(true),
            Err(QueuedIdleAdvanceError::EnqueueRejected { status, .. })
                if status == -libc::EBUSY =>
            {
                self.rollback_idle_advance(
                    generation,
                    raw_icount_at_request,
                    target_icount,
                    pending,
                )?;
                Ok(false)
            }
            Err(source) => {
                self.rollback_idle_advance(
                    generation,
                    raw_icount_at_request,
                    target_icount,
                    pending,
                )?;
                Err(LiveVcpuTimeCallbackError::QueuedIdleAdvance { source })
            }
        }
    }

    /// Removes the exact prepublished identity after QEMU rejects its enqueue.
    pub(super) fn rollback_idle_advance(
        &self,
        generation: u64,
        raw_icount_at_request: u64,
        target_icount: u64,
        pending: PendingIdleAdvance,
    ) -> Result<(), LiveVcpuTimeCallbackError> {
        let mut pending_slot = self.try_pending_idle_advance()?;
        let Some(armed) = pending_slot.as_ref() else {
            return Err(LiveVcpuTimeCallbackError::IdleAdvanceCompletionWithoutPending);
        };
        if armed.generation != generation
            || armed.raw_icount_at_request != raw_icount_at_request
            || armed.target_icount != target_icount
            || armed.pending != pending
        {
            return Err(LiveVcpuTimeCallbackError::IdleAdvanceAlreadyPending);
        }

        *pending_slot = None;
        self.pending_idle_advance_active
            .store(false, Ordering::Release);
        Ok(())
    }

    pub(super) fn callback_current_icount(&self) -> Result<u64, LiveVcpuTimeCallbackError> {
        self.callback_current_icount_without_pause()
    }

    /// Samples callback time without publishing a pause acknowledgement.
    ///
    /// Device callbacks can be nested inside operations that QEMU must drain
    /// before entering paused runstate. They first finish work already admitted
    /// by the scheduler; the completion callback that clears the final active
    /// marker then acknowledges and hands off a pending checkpoint pause.
    pub(super) fn callback_current_icount_without_pause(
        &self,
    ) -> Result<u64, LiveVcpuTimeCallbackError> {
        // Capture the publication coordinate before sampling QEMU. Another
        // exact callback can finish between the raw read and our commit. In
        // that case its newer publication supersedes this callback; loading
        // the baseline after sampling would misclassify the overlap as a real
        // QEMU clock regression.
        let raw_icount_at_entry = self.last_raw_icount.load(Ordering::Acquire);
        let raw_icount = (self.icount_raw)();
        self.publish_callback_icount_without_pause(
            raw_icount_at_entry,
            raw_icount,
            "device-current",
        )
    }

    /// Publishes a device coordinate supplied atomically by QEMU.
    ///
    /// Network TX crosses from QEMU with the raw icount committed at the
    /// synchronous virtio device boundary. Re-sampling after entering Rust can
    /// otherwise observe a later translation-block accounting state after a
    /// cold VMState restore.
    pub(super) fn callback_supplied_raw_icount_without_pause(
        &self,
        raw_icount: u64,
    ) -> Result<u64, LiveVcpuTimeCallbackError> {
        let raw_icount_at_entry = self.last_raw_icount.load(Ordering::Acquire);
        self.publish_callback_icount_without_pause(
            raw_icount_at_entry,
            raw_icount,
            "network-tx-direct",
        )
    }

    pub(super) fn publish_callback_icount_without_pause(
        &self,
        raw_icount_at_entry: u64,
        raw_icount: u64,
        phase: &'static str,
    ) -> Result<u64, LiveVcpuTimeCallbackError> {
        // Device callbacks run before the two-pass control boundary. They need
        // the restored offset to interpret raw QEMU time, but acknowledging the
        // transaction here would expose an intermediate RUNNING publication to
        // the host before the exact pause callback publishes quiescence.
        self.restore_logical_time_if_requested(raw_icount, false)?;
        let latest_raw_icount = self.last_raw_icount.load(Ordering::Acquire);
        if raw_icount_publication_is_superseded(raw_icount_at_entry, raw_icount, latest_raw_icount)?
        {
            return self.logical_icount_for_raw(latest_raw_icount);
        }
        if self.preserve_network_output_stop(raw_icount, phase)? {
            return Ok(self.last_icount.load(Ordering::Acquire));
        }
        let current_icount = self.logical_icount_for_raw(raw_icount)?;
        let (ceiling_icount, stop_condition) = self.scheduler_advance()?;
        if current_icount > ceiling_icount {
            return Err(LiveVcpuTimeCallbackError::IcountBeyondCeiling {
                current_icount,
                ceiling_icount,
            });
        }
        if stop_condition == AdvanceStopCondition::Ceiling && current_icount == ceiling_icount {
            PluginShmemOrdering::publish_reached_icount_retaining_idle(
                self.slot.get(),
                current_icount,
            )
        } else {
            PluginShmemOrdering::publish_reached_icount(self.slot.get(), current_icount)
        }
        .map_err(|source| LiveVcpuTimeCallbackError::PublishIcount { source })?;
        self.last_raw_icount.store(raw_icount, Ordering::Release);
        self.last_icount.store(current_icount, Ordering::Release);
        Ok(current_icount)
    }

    /// Publishes a deferred checkpoint pause after device completion quiesces.
    pub(super) fn publish_device_completion_pause_if_quiesced(
        &self,
        boundary: &'static str,
    ) -> Result<(), LiveVcpuTimeCallbackError> {
        if !PluginShmemOrdering::device_io_active(self.slot.get()) {
            let raw_icount = (self.icount_raw)();
            let _pause_observed =
                self.publish_pause_for_boundary(raw_icount, true, false, None, boundary)?;
        }
        Ok(())
    }

    /// Returns the logical icount for a device callback dispatched from QEMU's
    /// main-loop timer boundary.
    ///
    /// QEMU runs timer-produced bottom halves before the queued idle-advance
    /// completion callback. The authoritative QEMU tick already includes that
    /// advance even though the plugin has not committed its local offset yet.
    pub(super) fn device_callback_icount(&self) -> Result<u64, LiveVcpuTimeCallbackError> {
        if self.sim_tick_observed.is_some() {
            return self.logical_icount_for_raw((self.icount_raw)());
        }
        if self.pending_idle_advance_active.load(Ordering::Acquire) {
            return Ok(self
                .pending_idle_advance_target_icount
                .load(Ordering::Acquire));
        }
        self.callback_current_icount()
    }

    pub(super) fn logical_icount_for_raw(
        &self,
        raw_icount: u64,
    ) -> Result<u64, LiveVcpuTimeCallbackError> {
        self.logical_icount_and_offset_for_raw(raw_icount)
            .map(|(logical_icount, _offset)| logical_icount)
    }

    pub(super) fn logical_icount_and_offset_for_raw(
        &self,
        raw_icount: u64,
    ) -> Result<(u64, u64), LiveVcpuTimeCallbackError> {
        if let Some(observe_tick) = self.sim_tick_observed {
            let observed_tick = observe_tick();
            let logical_icount = u64::try_from(observed_tick).map_err(|_error| {
                LiveVcpuTimeCallbackError::InvalidSimTickObservation { observed_tick }
            })?;
            let offset = raw_icount
                .checked_mul(crucible_qemu_shmem::TICKS_PER_INSTRUCTION)
                .and_then(|raw_tick| logical_icount.checked_sub(raw_tick))
                .ok_or(LiveVcpuTimeCallbackError::InitialRawIcountBeyondLogical {
                    raw_icount,
                    logical_icount,
                })?;
            self.logical_icount_offset.store(offset, Ordering::Release);
            return Ok((logical_icount, offset));
        }
        let offset = self.logical_icount_offset.load(Ordering::Acquire);
        let logical_icount = raw_icount
            .checked_mul(crucible_qemu_shmem::TICKS_PER_INSTRUCTION)
            .and_then(|raw_tick| raw_tick.checked_add(offset))
            .ok_or(LiveVcpuTimeCallbackError::LogicalIcountOverflow { raw_icount, offset })?;
        Ok((logical_icount, offset))
    }

    pub(super) fn fault_offset_for_raw(
        &self,
        raw_icount: u64,
    ) -> Result<u64, crate::fault_command::FaultCommandBridgeError> {
        self.fault_offset_and_logical_for_raw(raw_icount)
            .map(|(_logical, offset)| offset)
    }

    fn fault_offset_and_logical_for_raw(
        &self,
        raw_icount: u64,
    ) -> Result<(Option<u64>, u64), crate::fault_command::FaultCommandBridgeError> {
        let Some(observe_tick) = self.sim_tick_observed else {
            return Ok((None, self.logical_icount_offset.load(Ordering::Acquire)));
        };
        let observed_tick = observe_tick();
        let logical_icount = u64::try_from(observed_tick).map_err(|_error| {
            crate::fault_command::FaultCommandBridgeError::InvalidSimTickObservation {
                observed_tick,
                raw_icount,
            }
        })?;
        let offset = raw_icount
            .checked_mul(crucible_qemu_shmem::TICKS_PER_INSTRUCTION)
            .and_then(|raw_tick| logical_icount.checked_sub(raw_tick))
            .ok_or(
                crate::fault_command::FaultCommandBridgeError::InvalidSimTickObservation {
                    observed_tick,
                    raw_icount,
                },
            )?;
        self.logical_icount_offset.store(offset, Ordering::Release);
        Ok((Some(logical_icount), offset))
    }

    pub(super) fn try_pending_idle_advance(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, Option<LivePendingIdleAdvance>>, LiveVcpuTimeCallbackError>
    {
        match self.pending_idle_advance.try_lock() {
            Ok(pending) => Ok(pending),
            Err(TryLockError::WouldBlock) => {
                Err(LiveVcpuTimeCallbackError::PendingIdleAdvanceBorrowed)
            }
            Err(TryLockError::Poisoned(_error)) => {
                Err(LiveVcpuTimeCallbackError::CallbackStatePoisoned)
            }
        }
    }

    pub(super) fn try_halted_vcpus(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, VcpuHaltTracker>, LiveVcpuTimeCallbackError> {
        match self.halted_vcpus.try_lock() {
            Ok(halted_vcpus) => Ok(halted_vcpus),
            Err(TryLockError::WouldBlock) => Err(LiveVcpuTimeCallbackError::HaltStateBorrowed),
            Err(TryLockError::Poisoned(_error)) => {
                Err(LiveVcpuTimeCallbackError::HaltStatePoisoned)
            }
        }
    }

    pub(super) fn pump_fault_commands(
        &self,
        raw_icount: u64,
    ) -> Result<bool, LiveVcpuTimeCallbackError> {
        self.pump_fault_commands_observing_logical_icount(raw_icount)
            .map(|(drained, _observed)| drained)
    }

    /// Pumps pending fault commands and returns the final `(logical_icount, offset)`
    /// already observed from `sim_tick_observed()`, avoiding redundant FFI reads
    /// in callers such as `max_advance_icount()`.
    pub(super) fn pump_fault_commands_observing_logical_icount(
        &self,
        raw_icount: u64,
    ) -> Result<(bool, Option<(u64, u64)>), LiveVcpuTimeCallbackError> {
        if self.fault_command_pump_active.load(Ordering::Acquire) {
            // Fast lock-free pre-check for nested QEMU queries while an outer
            // pump already owns the command and result transports.
            return Ok((true, None));
        }
        if self
            .fault_command_pump_active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            // Applying a QEMU mutation may synchronously make QEMU query the
            // simulator ceiling. The outer pump still owns the command and
            // result transports, so the nested query must use the already
            // published scheduling state without trying to dequeue again.
            return Ok((true, None));
        }
        let _pump_active = FaultCommandPumpGuard(&self.fault_command_pump_active);
        let mut bridge = match self.fault_commands.try_lock() {
            Ok(bridge) => bridge,
            Err(TryLockError::WouldBlock) => {
                return Err(LiveVcpuTimeCallbackError::FaultCommandStateBorrowed);
            }
            Err(TryLockError::Poisoned(_error)) => {
                return Err(LiveVcpuTimeCallbackError::CallbackStatePoisoned);
            }
        };
        let bridge = &mut *bridge;
        let observed_time = std::cell::Cell::new(None);
        let drained = bridge
            .pump_with_offset_reader(raw_icount, &|| {
                let (logical_icount, offset) = self.fault_offset_and_logical_for_raw(raw_icount)?;
                if let Some(logical_icount) = logical_icount {
                    observed_time.set(Some((logical_icount, offset)));
                }
                Ok(offset)
            })
            .map_err(|source| LiveVcpuTimeCallbackError::FaultCommands { source })?;
        let observed = match observed_time.get() {
            Some(observed) => observed,
            None => self.logical_icount_and_offset_for_raw(raw_icount)?,
        };
        Ok((drained, Some(observed)))
    }

    pub(super) fn settle_fault_commands_at_control_boundary(
        &self,
        raw_icount: u64,
        control_request: u32,
        fault_command_frontier: u64,
    ) -> Result<bool, LiveVcpuTimeCallbackError> {
        if self
            .fault_command_pump_active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            self.emit_control_boundary_defer_diagnostic(
                raw_icount,
                control_request,
                fault_command_frontier,
                "pump-active",
            );
            return Ok(false);
        }
        let _pump_active = FaultCommandPumpGuard(&self.fault_command_pump_active);
        let mut bridge = match self.fault_commands.try_lock() {
            Ok(bridge) => bridge,
            Err(TryLockError::WouldBlock) => {
                return Err(LiveVcpuTimeCallbackError::FaultCommandStateBorrowed);
            }
            Err(TryLockError::Poisoned(_error)) => {
                return Err(LiveVcpuTimeCallbackError::CallbackStatePoisoned);
            }
        };
        let bridge = &mut *bridge;

        if !bridge
            .pump_through_frontier_with_offset_reader(raw_icount, fault_command_frontier, &|| {
                self.fault_offset_for_raw(raw_icount)
            })
            .map_err(|source| LiveVcpuTimeCallbackError::FaultCommands { source })?
        {
            self.emit_control_boundary_defer_diagnostic(
                raw_icount,
                control_request,
                fault_command_frontier,
                "pump-through-frontier-pending",
            );
            return Ok(false);
        }
        if self
            .control_boundary_dispatch_generation
            .load(Ordering::Acquire)
            != control_request
        {
            bridge
                .dispatch_node_boundary(raw_icount)
                .map_err(|source| LiveVcpuTimeCallbackError::FaultCommands { source })?;
            self.control_boundary_dispatch_generation
                .store(control_request, Ordering::Release);
        }
        let (_logical_icount, refreshed_offset) =
            self.logical_icount_and_offset_for_raw(raw_icount)?;
        if !bridge
            .drain_publications(refreshed_offset)
            .map_err(|source| LiveVcpuTimeCallbackError::FaultCommands { source })?
        {
            self.emit_control_boundary_defer_diagnostic(
                raw_icount,
                control_request,
                fault_command_frontier,
                "publication-backpressure",
            );
            return Ok(false);
        }
        let settled = bridge.command_frontier_is_settled(fault_command_frontier);
        if !settled {
            self.emit_control_boundary_defer_diagnostic(
                raw_icount,
                control_request,
                fault_command_frontier,
                "command-frontier-unsettled",
            );
        }
        Ok(settled)
    }

    pub(super) fn emit_control_boundary_defer_diagnostic(
        &self,
        raw_icount: u64,
        control_request: u32,
        fault_command_frontier: u64,
        reason: &'static str,
    ) {
        if self
            .control_boundary_defer_diagnostic_generation
            .swap(u64::from(control_request), Ordering::AcqRel)
            == u64::from(control_request)
        {
            return;
        }
        let token_after = self.slot.get().snapshot().control_boundary_ack;
        // crucible-lint: allow direct-diagnostic -- this bounded callback record
        // is the only channel that can identify an unacknowledged retry reason.
        let _write_result = std::io::Write::write_fmt(
            &mut std::io::stderr().lock(),
            format_args!(
                "CRUCIBLE-RR-CONTROL-DEFER-V1 reason={reason} raw_icount={raw_icount} token_before={control_request} token_after={token_after} fault_command_frontier={fault_command_frontier}\n"
            ),
        );
    }

    pub(super) fn initialize_fault_commands(&self) -> Result<(), LiveVcpuTimeCallbackError> {
        let mut bridge = match self.fault_commands.try_lock() {
            Ok(bridge) => bridge,
            Err(TryLockError::WouldBlock) => {
                return Err(LiveVcpuTimeCallbackError::FaultCommandStateBorrowed);
            }
            Err(TryLockError::Poisoned(_error)) => {
                return Err(LiveVcpuTimeCallbackError::CallbackStatePoisoned);
            }
        };
        let bridge = &mut *bridge;
        bridge
            .initialize()
            .map_err(|source| LiveVcpuTimeCallbackError::FaultCommands { source })
    }

    /// Processes setup-time capability admission before the ready ACK.
    pub(crate) fn admit_fault_capabilities(&self) -> Result<(), LiveVcpuTimeCallbackError> {
        self.initialize_fault_commands()?;
        self.pump_fault_commands((self.icount_raw)()).map(|_| ())
    }

    pub(super) fn vcpu_flag(
        &self,
        vcpu_index: u32,
    ) -> Result<&AtomicBool, LiveVcpuTimeCallbackError> {
        self.initialized_vcpus.get(vcpu_index as usize).ok_or(
            LiveVcpuTimeCallbackError::VcpuOutOfRange {
                vcpu_index,
                vcpu_count: self.vcpu_count,
            },
        )
    }

    pub(super) fn require_initialized_vcpu(
        &self,
        vcpu_index: u32,
    ) -> Result<(), LiveVcpuTimeCallbackError> {
        if self.vcpu_flag(vcpu_index)?.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err(LiveVcpuTimeCallbackError::VcpuNotInitialized { vcpu_index })
        }
    }

    /// Lock-free predicate reporting whether QEMU must take a full two-pass
    /// main-loop control boundary after a wake-doorbell signal.
    ///
    /// Fails closed to `true` whenever a control boundary is requested, a
    /// global pause or shutdown is active, device I/O is active, a restore,
    /// idle advance, selectable vmstop, or network output refusal is pending,
    /// the fault-command ring is unattached or has unread entries, or the
    /// scheduler ceiling is at or below the current icount.
    pub(super) fn control_boundary_needed(&self) -> bool {
        let header = self.header.get();
        let slot = self.slot.get();

        if PluginShmemOrdering::control_boundary_is_requested(slot) {
            return true;
        }
        if PluginShmemOrdering::observe_control_action(header) != RegionControlAction::Continue {
            return true;
        }
        if PluginShmemOrdering::device_io_active(slot) {
            return true;
        }
        if PluginShmemOrdering::pending_logical_time_restore(slot).is_some()
            || self.selectable_vmstop.is_pending()
            || self.pending_idle_advance_active.load(Ordering::Acquire)
        {
            return true;
        }
        if self
            .network
            .as_ref()
            .is_some_and(|network| network.output_stop_refusal.load(Ordering::Acquire) != 0)
        {
            return true;
        }
        let Some(fault_command_ring) = self.fault_command_ring.as_ref() else {
            return true;
        };
        let ring = fault_command_ring.get();
        if ring.read_index() != ring.write_index() {
            return true;
        }
        let Ok((logical_ceiling, _stop_condition)) =
            PluginShmemOrdering::load_scheduler_advance(slot)
        else {
            return true;
        };
        let current_icount = self.last_icount.load(Ordering::Acquire);
        logical_ceiling <= current_icount
    }
}

pub(super) struct NetworkTxActiveGuard<'a>(pub(super) &'a AtomicBool);

impl Drop for NetworkTxActiveGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

pub(super) struct NetworkRxDeliveryActiveGuard<'a>(pub(super) &'a AtomicBool);

impl Drop for NetworkRxDeliveryActiveGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

pub(crate) extern "C" fn crucible_qemu_plugin_live_vcpu_init_cb(
    vcpu_index: c_uint,
    userdata: *mut c_void,
) {
    let state = callback_userdata_or_abort(userdata);
    let Some(_in_flight) = state.callback_guard() else {
        return;
    };
    if let Err(error) = state.on_vcpu_init(vcpu_index) {
        abort_live_callback(error);
    }
}

pub(super) extern "C" fn crucible_qemu_plugin_live_vcpu_and_whitebox_init_cb(
    vcpu_index: c_uint,
    userdata: *mut c_void,
) {
    crucible_qemu_plugin_live_vcpu_init_cb(vcpu_index, userdata);
    crucible_qemu_plugin_live_whitebox_vcpu_init_cb(vcpu_index, userdata);
}

pub(crate) extern "C" fn crucible_qemu_plugin_live_vcpu_idle_cb(
    vcpu_index: c_uint,
    raw_icount: u64,
    userdata: *mut c_void,
) {
    let state = callback_userdata_or_abort(userdata);
    let Some(_in_flight) = state.callback_guard() else {
        return;
    };
    if let Err(error) = state.on_vcpu_idle(vcpu_index, raw_icount) {
        abort_live_callback(error);
    }
}

pub(crate) extern "C" fn crucible_qemu_plugin_live_vcpu_resume_cb(
    vcpu_index: c_uint,
    raw_icount: u64,
    userdata: *mut c_void,
) {
    let state = callback_userdata_or_abort(userdata);
    let Some(_in_flight) = state.callback_guard() else {
        return;
    };
    if let Err(error) = state.on_vcpu_resume(vcpu_index, raw_icount) {
        abort_live_callback(error);
    }
}

pub(crate) extern "C" fn crucible_qemu_plugin_live_publish_icount_cb(
    current_icount: u64,
    userdata: *mut c_void,
) {
    let state = callback_userdata_or_abort(userdata);
    let Some(_in_flight) = state.callback_guard() else {
        return;
    };
    let result = state
        .publish_boundary_icount_as(
            current_icount,
            true,
            "sim-publication",
            BoundaryIcountPublication::RetainingIdle,
        )
        .and_then(|()| state.request_selectable_vmstop_if_pending(current_icount));
    if let Err(error) = result {
        abort_live_callback(error);
    }
}

pub(crate) extern "C" fn crucible_qemu_plugin_live_control_boundary_cb(
    _vcpu_index: u32,
    raw_icount: u64,
    userdata: *mut c_void,
) {
    let state = callback_userdata_or_abort(userdata);
    state.control_callback_with_witness(raw_icount);
}

/// Lock-free QEMU callback reporting whether a wake signal requires a full
/// two-pass main-loop control boundary.
///
/// Fails closed to `true` when live plugin state is uninitialized, mismatched,
/// or quiesced for teardown or hot fork.
pub(crate) extern "C" fn crucible_qemu_plugin_live_control_boundary_needed_cb(
    userdata: *mut c_void,
) -> bool {
    let Some(state_ptr) = NonNull::new(userdata.cast::<LiveVcpuTimeCallbackState>()) else {
        return true;
    };
    let live_ptr = LIVE_VCPU_TIME_STATE.load(Ordering::Acquire);
    if live_ptr.is_null() || live_ptr != state_ptr.as_ptr() {
        return true;
    }
    // SAFETY: `live_ptr` matches the pinned live callback allocation published
    // by `LiveVcpuTimeCallbackRegistrar::register` and retained for process
    // lifetime.
    let state = unsafe { state_ptr.as_ref() };
    let Some(_in_flight) = state.quiescence.enter() else {
        return true;
    };
    state.control_boundary_needed()
}

pub(crate) extern "C" fn crucible_qemu_plugin_live_max_advance_icount_cb(
    userdata: *mut c_void,
) -> u64 {
    let state = callback_userdata_or_abort(userdata);
    let Some(_in_flight) = state.callback_guard() else {
        return state.last_icount.load(Ordering::SeqCst);
    };
    match state.max_advance_icount() {
        Ok(max_advance_icount) => max_advance_icount,
        Err(error) => abort_live_callback(error),
    }
}

pub(crate) extern "C" fn crucible_qemu_plugin_live_logical_ceiling_cb(
    userdata: *mut c_void,
) -> u64 {
    let state = callback_userdata_or_abort(userdata);
    let Some(_in_flight) = state.callback_guard() else {
        return 0;
    };
    match state.logical_ceiling() {
        Ok(ceiling) => ceiling,
        Err(error) => abort_live_callback(error),
    }
}

pub(crate) extern "C" fn crucible_qemu_plugin_live_time_advance_completion_cb(
    status: std::os::raw::c_int,
    target_tick: i64,
    userdata: *mut c_void,
) {
    let state = callback_userdata_or_abort(userdata);
    let Some(_in_flight) = state.callback_guard() else {
        return;
    };
    if let Err(error) =
        state.complete_idle_advance(TimeAdvanceCompletion::from_qemu(status, target_tick))
    {
        abort_live_callback(error);
    }
}

pub(crate) extern "C" fn crucible_qemu_plugin_live_block_wait_cb(
    request_id: u32,
    userdata: *mut c_void,
) {
    let state = callback_userdata_or_abort(userdata);
    let Some(_in_flight) = state.callback_guard() else {
        return;
    };
    if let Err(error) = state.on_block_wait(request_id) {
        abort_live_callback(error);
    }
}

pub(crate) extern "C" fn crucible_qemu_plugin_live_network_tx_cb(
    payload: *const u8,
    payload_len: usize,
    raw_emit_icount: u64,
    userdata: *mut c_void,
) -> std::os::raw::c_int {
    let state = callback_userdata_or_abort(userdata);
    let Some(_in_flight) = state.callback_guard() else {
        return -1;
    };
    let payload = if payload_len == 0 {
        &[]
    } else {
        let Some(payload) = NonNull::new(payload.cast_mut()) else {
            abort_live_callback(LiveVcpuTimeCallbackError::NullNetworkTxPayload { payload_len });
        };
        // SAFETY: QEMU promises that a non-null callback payload remains
        // readable for `payload_len` bytes until this callback returns.
        unsafe { core::slice::from_raw_parts(payload.as_ptr(), payload_len) }
    };
    if let Err(error) = state.on_network_tx(raw_emit_icount, payload) {
        abort_live_callback(error);
    }
    0
}

pub(super) fn callback_userdata_or_abort(
    userdata: *mut c_void,
) -> &'static LiveVcpuTimeCallbackState {
    let Some(state) = NonNull::new(userdata.cast::<LiveVcpuTimeCallbackState>()) else {
        abort_live_callback(LiveVcpuTimeCallbackError::NullCallbackUserdata);
    };
    // SAFETY: the registrar passes only the pointer to the pinned live callback
    // allocation retained by `OwnedCallbackRuntimeState` for process lifetime.
    unsafe { state.as_ref() }
}

pub(super) fn abort_live_callback(error: LiveVcpuTimeCallbackError) -> ! {
    use std::io::Write as _;

    let _write_result = writeln!(
        std::io::stderr().lock(),
        "crucible-qemu-plugin: fatal live callback failure: {error}"
    );
    std::process::abort();
}

pub(super) fn live_callback_registration_error(
    source: LiveVcpuTimeCallbackError,
) -> OwnedCallbackRegistrationError {
    OwnedCallbackRegistrationError::LiveVcpuTime { source }
}
