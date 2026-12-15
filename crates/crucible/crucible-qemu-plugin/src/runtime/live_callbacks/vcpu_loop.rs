//! vCPU init/idle/resume loop, boundary publication, selectable vmstop, and idle advance.

use super::*;

impl LiveVcpuTimeCallbackState {
    pub(super) fn idle_advance_is_pending(&self) -> bool {
        self.pending_idle_advance_active.load(Ordering::Acquire)
    }

    /// Returns the raw dispatch clamp while a queued time jump is pending.
    pub(super) fn pending_idle_advance_clamp(
        &self,
        raw_icount: u64,
    ) -> Result<Option<u64>, LiveVcpuTimeCallbackError> {
        if !self.idle_advance_is_pending() {
            return Ok(None);
        }
        let raw_icount_at_request = self.pending_idle_advance_raw_icount.load(Ordering::Acquire);
        if raw_icount != raw_icount_at_request {
            return Err(
                LiveVcpuTimeCallbackError::GuestProgressWhileIdleAdvancePending {
                    expected_raw_icount: raw_icount_at_request,
                    observed_raw_icount: raw_icount,
                },
            );
        }
        Ok(Some(raw_icount_at_request))
    }

    pub(super) fn on_vcpu_init(&self, vcpu_index: u32) -> Result<(), LiveVcpuTimeCallbackError> {
        self.initialize_fault_commands()?;
        let initialized = self.vcpu_flag(vcpu_index)?;
        initialized.store(true, Ordering::Release);
        Ok(())
    }

    pub(super) fn on_vcpu_idle(
        &self,
        vcpu_index: u32,
        raw_icount: u64,
    ) -> Result<(), LiveVcpuTimeCallbackError> {
        self.require_initialized_vcpu(vcpu_index)?;
        let all_halted = {
            let mut halted_vcpus = self.try_halted_vcpus()?;
            halted_vcpus
                .mark_halted(vcpu_index)
                .map_err(|source| LiveVcpuTimeCallbackError::VcpuHaltTracking { source })?;
            halted_vcpus.all_halted()
        };
        if !all_halted
            || self
                .all_halted_idle_handled
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return Ok(());
        }
        if self.idle_advance_is_pending() {
            // The accepted advance will wake every halted vCPU after its
            // completion commits. Release this one-shot edge so that wake can
            // recompute the next target without disturbing the winner.
            self.all_halted_idle_handled.store(false, Ordering::Release);
            return Ok(());
        }
        // The all-halted callback still runs on the last vCPU thread. With no
        // serialized RR owner, cross-vCPU register capture is intentionally
        // forbidden there; the host requests a BQL-held control boundary after
        // accepting the paused quantum and samples that exact coordinate.
        let delivered_network_rx = self.publish_boundary_icount_observing_network_rx(
            raw_icount,
            true,
            "vcpu-idle",
            BoundaryIcountPublication::Reached,
        )?;
        if self.preserve_network_output_stop(raw_icount, "vcpu-idle")? {
            return Ok(());
        }
        if delivered_network_rx {
            // Delivering an inbound network frame at `current_icount` raises a
            // guest NIC interrupt that wakes a halted vCPU immediately. Do not
            // publish `STATUS_IDLE` with a future timer deadline over that live
            // wake: the host could otherwise clamp `max_advance_icount` or
            // attest a settled gap across the already-pending RX interrupt.
            // Clear the one-shot edge and return under `STATUS_RUNNING` so
            // QEMU's RR loop either dispatches the woken vCPU or re-enters
            // idle cleanly if the guest left the IRQ masked.
            self.all_halted_idle_handled.store(false, Ordering::Release);
            return Ok(());
        }
        let current_icount = self.last_icount.load(Ordering::Acquire);
        let next_inbound_delivery_icount = if let Some(network) = self.network.as_ref() {
            let inbound = network.inbound.inbound();
            PluginInboundFrames::reject_already_passed_ring_heads([inbound], current_icount)
                .map_err(|source| LiveVcpuTimeCallbackError::InboundFrames { source })?;
            PluginInboundFrames::peek_next_delivery_icount([inbound])
                .map_err(|source| LiveVcpuTimeCallbackError::InboundFrames { source })?
        } else {
            None
        };
        let exact_deadline = self
            .exact_deadline
            .read_next_deadline()
            .map_err(|source| LiveVcpuTimeCallbackError::ExactDeadlineRead { source })?;
        let timer_deadline_ps = match exact_deadline {
            ExactDeadlineReport::Armed { deadline_ps } => Some(deadline_ps),
            ExactDeadlineReport::NoArmedTimer => None,
        };
        let (ceiling_icount, _) = self.scheduler_advance()?;
        let device_io_holding_ticks = PluginShmemOrdering::device_io_active(self.slot.get());
        let device_completion_deadline_tick = if device_io_holding_ticks {
            Some(self.effective_device_completion_deadline_tick())
        } else {
            None
        };
        let plan = compute_idle_wake_plan(
            current_icount,
            exact_deadline,
            next_inbound_delivery_icount,
            SchedulerCeiling::new(ceiling_icount),
            device_io_holding_ticks,
            device_completion_deadline_tick,
        )
        .map_err(|source| LiveVcpuTimeCallbackError::IdleHotLoop { source })?;
        let futex_wait = PluginShmemOrdering::publish_idle_wait(
            self.slot.get(),
            current_icount,
            plan.desired_wake_icount(),
        )
        .map_err(|source| LiveVcpuTimeCallbackError::PublishIdle { source })?;
        let request = IdleParkRequest::from_published(plan, futex_wait);
        match self.wait_for_scheduler_release_or_inbound(vcpu_index, &request, raw_icount)? {
            IdleSchedulerWaitDisposition::ReturnToQemu
            | IdleSchedulerWaitDisposition::RescanInQemu => Ok(()),
            IdleSchedulerWaitDisposition::AdvanceTo(target_icount) => {
                if !self.arm_and_enqueue_idle_advance_or_defer(
                    raw_icount,
                    target_icount,
                    (plan.cause() == IdleWakeCause::TimerDeadline)
                        .then_some(timer_deadline_ps)
                        .flatten(),
                )? {
                    // QEMU still owns the preceding advance barrier. Its
                    // completion kicks every halted vCPU, so release this
                    // one-shot edge and let that later all-halted callback
                    // recompute from the then-current ceiling and inbox.
                    self.all_halted_idle_handled.store(false, Ordering::Release);
                    return Ok(());
                }
                Ok(())
            }
        }
    }

    pub(super) fn wait_for_scheduler_release_or_inbound(
        &self,
        vcpu_index: u32,
        request: &IdleParkRequest,
        raw_icount: u64,
    ) -> Result<IdleSchedulerWaitDisposition, LiveVcpuTimeCallbackError> {
        loop {
            match PluginShmemOrdering::observe_control_action(self.header.get()) {
                RegionControlAction::Shutdown => {
                    self.signal_shared_shutdown()?;
                    return Ok(IdleSchedulerWaitDisposition::ReturnToQemu);
                }
                RegionControlAction::Pause => {
                    if PluginShmemOrdering::control_boundary_is_requested(self.slot.get()) {
                        // The eventfd-driven two-pass callback owns the paired
                        // pause after device waiters have run.
                        return Ok(IdleSchedulerWaitDisposition::ReturnToQemu);
                    }
                    if !PluginShmemOrdering::device_io_active(self.slot.get()) {
                        PluginShmemOrdering::publish_pause_quiesced(
                            self.slot.get(),
                            request.plan().current_icount(),
                            raw_icount,
                        )
                        .map_err(|source| LiveVcpuTimeCallbackError::PublishPause { source })?;
                        self.request_checkpoint_vmstop("vcpu-idle-wait")?;
                        // Leave the callback without authorizing an idle advance.
                        // This hands QEMU's execution path back to its main loop so
                        // it can consume the queued asynchronous stop request and
                        // remain QMP-responsive at the fenced coordinate.
                        return Ok(IdleSchedulerWaitDisposition::ReturnToQemu);
                    }
                }
                RegionControlAction::Continue => {}
            }
            if PluginShmemOrdering::control_boundary_is_requested(self.slot.get()) {
                // Return to QEMU's main loop without authorizing guest or idle
                // time. The registered eventfd callback publishes and
                // acknowledges the requested post-device boundary.
                return Ok(IdleSchedulerWaitDisposition::ReturnToQemu);
            }
            let (ceiling_icount, stop_condition) =
                PluginShmemOrdering::load_scheduler_advance(self.slot.get()).map_err(|source| {
                    LiveVcpuTimeCallbackError::IdleHotLoop {
                        source: IdleHotLoopError::AdvanceStopCondition { source },
                    }
                })?;
            let device_io_frozen = request.plan().cause() == IdleWakeCause::DeviceIoFreeze;
            if device_io_frozen
                && (!PluginShmemOrdering::device_io_active(self.slot.get())
                    || self.effective_device_completion_deadline_tick() != 0)
            {
                // The host published a completion deadline or released the
                // device-I/O hold after `compute_idle_wake_plan` sampled the
                // slot. Clear the one-shot edge and let QEMU re-enter idle so
                // the plugin replans with the published deadline.
                self.all_halted_idle_handled.store(false, Ordering::Release);
                return Ok(IdleSchedulerWaitDisposition::RescanInQemu);
            }
            if stop_condition == AdvanceStopCondition::Ceiling && !device_io_frozen {
                if let Some(network) = self.network.as_ref() {
                    let inbound = network.inbound.inbound();
                    PluginInboundFrames::reject_already_passed_ring_heads(
                        [inbound],
                        request.plan().current_icount(),
                    )
                    .map_err(|source| LiveVcpuTimeCallbackError::InboundFrames { source })?;
                    if let Some(delivery_icount) =
                        PluginInboundFrames::peek_next_delivery_icount([inbound])
                            .map_err(|source| LiveVcpuTimeCallbackError::InboundFrames { source })?
                        && delivery_icount <= ceiling_icount
                    {
                        return Ok(IdleSchedulerWaitDisposition::AdvanceTo(
                            request.plan().desired_wake_icount().min(delivery_icount),
                        ));
                    }
                }
                if ceiling_icount >= request.plan().desired_wake_icount() {
                    return Ok(IdleSchedulerWaitDisposition::AdvanceTo(
                        request.plan().desired_wake_icount(),
                    ));
                }
            }

            let Some(status) =
                self.idle_wake_wait
                    .wait_once(vcpu_index, self.slot.get(), request.futex_wait())
            else {
                // The published wait was already runnable, so QEMU kept the BQL.
                // Rescan inside this callback without crossing the FFI boundary.
                continue;
            };

            // QEMU released and reacquired the BQL around an admitted raw wait.
            // Clear the edge before handling every status. No result may reuse
            // this callback's authorization basis or enqueue work after return.
            self.all_halted_idle_handled.store(false, Ordering::Release);
            return match status {
                QemuIdleWakeWaitStatus::Woken
                | QemuIdleWakeWaitStatus::ValueChanged
                | QemuIdleWakeWaitStatus::Interrupted
                | QemuIdleWakeWaitStatus::CpuChanged
                | QemuIdleWakeWaitStatus::QemuWorkPending => {
                    Ok(IdleSchedulerWaitDisposition::RescanInQemu)
                }
                QemuIdleWakeWaitStatus::InvalidArgument
                | QemuIdleWakeWaitStatus::InvalidContext
                | QemuIdleWakeWaitStatus::AlreadyIssued
                | QemuIdleWakeWaitStatus::Unsupported
                | QemuIdleWakeWaitStatus::SyscallError
                | QemuIdleWakeWaitStatus::Unknown(_) => {
                    Err(LiveVcpuTimeCallbackError::IdleWakeWaitRejected {
                        status: status.into_raw(),
                    })
                }
            };
        }
    }

    pub(super) fn on_vcpu_resume(
        &self,
        vcpu_index: u32,
        raw_icount: u64,
    ) -> Result<(), LiveVcpuTimeCallbackError> {
        self.require_initialized_vcpu(vcpu_index)?;
        if self.publish_pause_for_boundary(raw_icount, true, false, None, "vcpu-resume")? {
            return self.retain_halt_bit_while_dispatchable(vcpu_index);
        }
        if self.preserve_network_output_stop(raw_icount, "vcpu-resume")? {
            return self.retain_halt_bit_while_dispatchable(vcpu_index);
        }
        let control_boundary_requested =
            PluginShmemOrdering::control_boundary_is_requested(self.slot.get());
        if self.idle_advance_is_pending() {
            if control_boundary_requested {
                return self.retain_halt_bit_while_dispatchable(vcpu_index);
            }
            return Err(LiveVcpuTimeCallbackError::ResumeWhileIdleAdvancePending);
        }
        let current_icount = self.logical_icount_for_raw(raw_icount)?;
        deliver_selectable_reply_on_vcpu_resume(vcpu_index, current_icount).map_err(|source| {
            LiveVcpuTimeCallbackError::WhiteboxCallback {
                message: source.to_string(),
            }
        })?;
        if control_boundary_requested {
            // The exact resume callback remains the sole authority for a
            // host-selected guest-memory write. Settle that reply before the
            // control boundary, but retain halt tracking and the published
            // future idle deadline until the control callback acknowledges it.
            return self.retain_halt_bit_while_dispatchable(vcpu_index);
        }
        let was_halted = {
            let mut halted_vcpus = self.try_halted_vcpus()?;
            let was_halted = halted_vcpus
                .is_halted(vcpu_index)
                .map_err(|source| LiveVcpuTimeCallbackError::VcpuHaltTracking { source })?;
            halted_vcpus
                .mark_running(vcpu_index)
                .map_err(|source| LiveVcpuTimeCallbackError::VcpuHaltTracking { source })?;
            was_halted
        };
        if !was_halted {
            return Ok(());
        }
        self.all_halted_idle_handled.store(false, Ordering::Release);
        // A resume from the all-halted idle path precedes RR-owner selection,
        // so cross-vCPU capture is no safer here than in the matching idle
        // callback. Publish progress now and let the host's BQL-held terminal
        // boundary own the fingerprint.
        self.publish_current_icount_for_boundary(raw_icount, true, "vcpu-resume")?;
        PluginShmemOrdering::mark_running_after_wake(self.slot.get());
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn publish_current_icount(
        &self,
        raw_icount: u64,
    ) -> Result<(), LiveVcpuTimeCallbackError> {
        self.publish_current_icount_for_boundary(raw_icount, true, "progress-publication")
    }

    pub(super) fn publish_current_icount_for_boundary(
        &self,
        raw_icount: u64,
        checkpoint_handoff: bool,
        boundary: &'static str,
    ) -> Result<(), LiveVcpuTimeCallbackError> {
        self.publish_boundary_icount(raw_icount, checkpoint_handoff, boundary, None)
    }

    pub(super) fn publish_boundary_icount(
        &self,
        raw_icount: u64,
        checkpoint_handoff: bool,
        boundary: &'static str,
        settled_ceiling: Option<u64>,
    ) -> Result<(), LiveVcpuTimeCallbackError> {
        let publication = settled_ceiling.map_or(
            BoundaryIcountPublication::Reached,
            BoundaryIcountPublication::Settled,
        );
        self.publish_boundary_icount_as(raw_icount, checkpoint_handoff, boundary, publication)
    }

    pub(super) fn publish_boundary_icount_as(
        &self,
        raw_icount: u64,
        checkpoint_handoff: bool,
        boundary: &'static str,
        publication: BoundaryIcountPublication,
    ) -> Result<(), LiveVcpuTimeCallbackError> {
        self.publish_boundary_icount_observing_network_rx(
            raw_icount,
            checkpoint_handoff,
            boundary,
            publication,
        )
        .map(|_delivered_network_rx| ())
    }

    fn publish_boundary_icount_observing_network_rx(
        &self,
        raw_icount: u64,
        checkpoint_handoff: bool,
        boundary: &'static str,
        publication: BoundaryIcountPublication,
    ) -> Result<bool, LiveVcpuTimeCallbackError> {
        if self.publish_pause_for_boundary(raw_icount, checkpoint_handoff, false, None, boundary)? {
            return Ok(false);
        }
        if self.preserve_network_output_stop(raw_icount, boundary)? {
            return Ok(false);
        }
        let raw_icount_at_entry = self.last_raw_icount.load(Ordering::Acquire);
        let _fault_pump_drained = self.pump_fault_commands(raw_icount)?;
        let latest_raw_icount = self.last_raw_icount.load(Ordering::Acquire);
        if raw_icount_publication_is_superseded(raw_icount_at_entry, raw_icount, latest_raw_icount)?
        {
            // A QEMU mutation may synchronously re-enter the sim loop and
            // publish a newer exact boundary before the outer callback resumes.
            // The older callback has no remaining state to commit.
            return Ok(false);
        }
        if self.pending_idle_advance_clamp(raw_icount)?.is_some() {
            return Ok(false);
        }
        let current_icount = self.logical_icount_for_raw(raw_icount)?;
        let (ceiling_icount, stop_condition) = self.scheduler_advance()?;
        if current_icount > ceiling_icount {
            return Err(LiveVcpuTimeCallbackError::IcountBeyondCeiling {
                current_icount,
                ceiling_icount,
            });
        }
        let passed_delivery_floor_icount =
            self.last_network_rx_floor_icount.load(Ordering::Acquire);
        let delivered_network_rx = self
            .inject_due_network_inbound_counted(current_icount, passed_delivery_floor_icount)?
            > 0;
        let slot = self.slot.get();
        // Suppress intermediate cross-process FUTEX_WAKE only while running
        // strictly below the scheduler ceiling with no control, pause,
        // shutdown, device I/O, or selectable-vmstop transition pending.
        let quiet_mid_quantum = current_icount < ceiling_icount
            && !PluginShmemOrdering::device_io_active(slot)
            && !PluginShmemOrdering::control_boundary_is_requested(slot)
            && !self.selectable_vmstop.is_pending()
            && PluginShmemOrdering::observe_control_action(self.header.get())
                == RegionControlAction::Continue;
        match publication {
            BoundaryIcountPublication::Reached => {
                if quiet_mid_quantum {
                    PluginShmemOrdering::publish_reached_icount_quiet(slot, current_icount)
                } else {
                    PluginShmemOrdering::publish_reached_icount(slot, current_icount)
                }
            }
            BoundaryIcountPublication::RetainingIdle => {
                if stop_condition == AdvanceStopCondition::Ceiling
                    && current_icount == ceiling_icount
                {
                    PluginShmemOrdering::publish_reached_icount_retaining_idle(slot, current_icount)
                } else if quiet_mid_quantum {
                    PluginShmemOrdering::publish_reached_icount_quiet(slot, current_icount)
                } else {
                    PluginShmemOrdering::publish_reached_icount(slot, current_icount)
                }
            }
            BoundaryIcountPublication::Settled(settled_ceiling) => {
                if self.device_io_blocks_settlement(settled_ceiling) {
                    PluginShmemOrdering::publish_reached_icount(slot, current_icount)
                } else {
                    PluginShmemOrdering::publish_settled_icount(
                        slot,
                        current_icount,
                        settled_ceiling,
                    )
                    .map(|_recorded| ())
                }
            }
        }
        .map_err(|source| LiveVcpuTimeCallbackError::PublishIcount { source })?;
        self.last_raw_icount.store(raw_icount, Ordering::Release);
        self.last_icount.store(current_icount, Ordering::Release);
        Ok(delivered_network_rx)
    }

    /// Reports whether pending or unpinned local device I/O forbids settling
    /// through `settled_ceiling`.
    ///
    /// A settled boundary attests that no local event lies in
    /// `(current_icount, settled_ceiling]`. Any unconsumed outbound block
    /// request, any unpinned active device I/O (`deadline == 0`), or any
    /// active device completion at or below `settled_ceiling` can wake the
    /// guest inside that interval and must keep settlement unrecorded.
    fn device_io_blocks_settlement(&self, settled_ceiling: u64) -> bool {
        if let Some(ring_handle) = self.block_outbound_ring.as_ref() {
            let ring = ring_handle.get();
            if ring.read_index() != ring.write_index() {
                return true;
            }
        }
        if PluginShmemOrdering::device_io_active(self.slot.get()) {
            let deadline = self.effective_device_completion_deadline_tick();
            if deadline == 0 || deadline <= settled_ceiling {
                return true;
            }
        }
        false
    }

    pub(super) fn publish_pause_for_boundary(
        &self,
        raw_icount: u64,
        checkpoint_handoff: bool,
        control_boundary_dispatch: bool,
        fingerprint_capture_request: Option<u32>,
        boundary: &'static str,
    ) -> Result<bool, LiveVcpuTimeCallbackError> {
        self.restore_logical_time_if_requested(raw_icount, true)?;
        match PluginShmemOrdering::observe_control_action(self.header.get()) {
            RegionControlAction::Shutdown => {
                self.signal_shared_shutdown()?;
                Ok(true)
            }
            RegionControlAction::Pause => {
                self.require_network_rx_commit_certain()?;

                // A paired control request owns checkpoint ordering. Its
                // eventfd callback first resumes device waiters, then invokes
                // the two-pass control boundary after their bottom halves are
                // visible. Futex, vCPU, and device callbacks must fence guest
                // progress but defer publication and native stop to that final
                // callback; stopping here can strand a newly active coroutine.
                if PluginShmemOrdering::control_boundary_is_requested(self.slot.get())
                    && !control_boundary_dispatch
                {
                    return Ok(true);
                }
                if PluginShmemOrdering::device_io_active(self.slot.get()) {
                    return Ok(true);
                }
                let previous_raw_icount = self.last_raw_icount.load(Ordering::Acquire);
                if raw_icount < previous_raw_icount {
                    return Err(LiveVcpuTimeCallbackError::IcountRegressed {
                        previous_icount: previous_raw_icount,
                        current_icount: raw_icount,
                    });
                }
                let current_icount = self.logical_icount_for_raw(raw_icount)?;
                let (ceiling_icount, _) = self.scheduler_advance()?;
                if current_icount > ceiling_icount {
                    return Err(LiveVcpuTimeCallbackError::IcountBeyondCeiling {
                        current_icount,
                        ceiling_icount,
                    });
                }
                if self.fingerprint.is_some()
                    && let Some(capture_request) = fingerprint_capture_request
                {
                    self.publish_fingerprint_sample(current_icount, boundary, capture_request)?;
                }
                PluginShmemOrdering::publish_pause_quiesced(
                    self.slot.get(),
                    current_icount,
                    raw_icount,
                )
                .map_err(|source| LiveVcpuTimeCallbackError::PublishPause { source })?;
                self.last_raw_icount.store(raw_icount, Ordering::Release);
                self.last_icount.store(current_icount, Ordering::Release);
                if checkpoint_handoff {
                    self.request_checkpoint_vmstop(boundary)?;
                }
                Ok(true)
            }
            RegionControlAction::Continue => Ok(false),
        }
    }

    /// Publishes and admits a doorbell-deferred stop from this exact callback.
    pub(super) fn request_selectable_vmstop_if_pending(
        &self,
        raw_icount: u64,
    ) -> Result<(), LiveVcpuTimeCallbackError> {
        let Some(kind) = self.selectable_vmstop.claim() else {
            return Ok(());
        };

        let result = (|| {
            let current_icount = self.logical_icount_for_raw(raw_icount)?;
            let (ceiling_icount, _) = self.scheduler_advance()?;
            if current_icount > ceiling_icount {
                return Err(LiveVcpuTimeCallbackError::IcountBeyondCeiling {
                    current_icount,
                    ceiling_icount,
                });
            }
            let boundary = match kind {
                DeferredVmstopKind::Selectable => "selectable-sim-publication",
                DeferredVmstopKind::CampaignMarker => "campaign-marker-sim-publication",
            };
            self.notice_claimed_stop(boundary, raw_icount, current_icount);
            if kind == DeferredVmstopKind::Selectable {
                rebind_selectable_pending_boundary(raw_icount, current_icount).map_err(
                    |source| LiveVcpuTimeCallbackError::WhiteboxCallback {
                        message: source.to_string(),
                    },
                )?;
            }
            PluginShmemOrdering::publish_pause_quiesced(
                self.slot.get(),
                current_icount,
                raw_icount,
            )
            .map_err(|source| LiveVcpuTimeCallbackError::PublishPause { source })?;
            self.last_raw_icount.store(raw_icount, Ordering::Release);
            self.last_icount.store(current_icount, Ordering::Release);
            self.request_checkpoint_vmstop(boundary)
        })();
        if let Err(error) = result {
            self.selectable_vmstop.restore(kind);
            return Err(error);
        }
        Ok(())
    }

    /// Shares the process-local handoff with the sibling white-box callback.
    pub(crate) fn selectable_vmstop_handoff(&self) -> Arc<SelectableVmstopHandoff> {
        Arc::clone(&self.selectable_vmstop)
    }

    /// Shares the restore-adjusted raw-to-logical icount calibration.
    pub(crate) fn logical_icount_offset(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.logical_icount_offset)
    }

    pub(super) fn arm_idle_advance(
        &self,
        raw_icount_at_request: u64,
        target_icount: u64,
        pending: PendingIdleAdvance,
        timer_deadline_ps: Option<u64>,
    ) -> Result<IdleAdvanceArmOutcome, LiveVcpuTimeCallbackError> {
        let mut pending_slot = match self.pending_idle_advance.try_lock() {
            Ok(pending_slot) => pending_slot,
            Err(TryLockError::WouldBlock) => return Ok(IdleAdvanceArmOutcome::Occupied),
            Err(TryLockError::Poisoned(_error)) => {
                return Err(LiveVcpuTimeCallbackError::CallbackStatePoisoned);
            }
        };
        if pending_slot.is_some() {
            return Ok(IdleAdvanceArmOutcome::Occupied);
        }
        let observed_raw_icount = self.last_raw_icount.load(Ordering::Acquire);
        if observed_raw_icount != raw_icount_at_request {
            return Err(LiveVcpuTimeCallbackError::IdleAdvanceRawIcountChanged {
                expected_raw_icount: raw_icount_at_request,
                observed_raw_icount,
            });
        }
        let current_icount = self.last_icount.load(Ordering::Acquire);
        if target_icount < current_icount {
            return Err(LiveVcpuTimeCallbackError::IdleAdvanceTargetRegressed {
                current_icount,
                target_icount,
            });
        }
        let target_tick = target_icount;
        if target_tick != pending.target_tick() {
            return Err(
                LiveVcpuTimeCallbackError::IdleAdvancePendingTargetMismatch {
                    target_icount,
                    expected_target_tick: target_tick,
                    pending_target_tick: pending.target_tick(),
                },
            );
        }
        let ceiling_icount = self.scheduler_idle_ceiling(target_icount)?;
        if target_icount > ceiling_icount {
            return Err(LiveVcpuTimeCallbackError::IcountBeyondCeiling {
                current_icount: target_icount,
                ceiling_icount,
            });
        }

        // Wrapping remains unique among live requests because this slot admits
        // only one generation at a time.
        let generation = self.idle_advance_generation.fetch_add(1, Ordering::Relaxed);
        let timer_witness = timer_deadline_ps
            .map(|deadline_ps| self.virtual_timer_witness.arm(deadline_ps, target_icount))
            .transpose()
            .map_err(|source| LiveVcpuTimeCallbackError::VirtualTimerWitness { source })?;
        *pending_slot = Some(LivePendingIdleAdvance {
            generation,
            raw_icount_at_request,
            target_icount,
            pending,
            timer_witness,
            buffered_tx_payloads: Vec::new(),
        });
        self.pending_idle_advance_raw_icount
            .store(raw_icount_at_request, Ordering::Relaxed);
        self.pending_idle_advance_target_icount
            .store(target_icount, Ordering::Relaxed);
        self.pending_idle_advance_active
            .store(true, Ordering::Release);
        Ok(IdleAdvanceArmOutcome::Armed { generation })
    }

    pub(super) fn complete_idle_advance(
        &self,
        completion: TimeAdvanceCompletion,
    ) -> Result<u64, LiveVcpuTimeCallbackError> {
        if self
            .idle_advance_completion_active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(LiveVcpuTimeCallbackError::IdleAdvanceCompletionReentered);
        }
        let _completion_active = IdleAdvanceCompletionGuard(&self.idle_advance_completion_active);
        let (target_icount, logical_icount_offset) = {
            let pending_slot = self.try_pending_idle_advance()?;
            let pending = pending_slot
                .as_ref()
                .ok_or(LiveVcpuTimeCallbackError::IdleAdvanceCompletionWithoutPending)?;
            pending
                .pending
                .validate_completion(completion)
                .map_err(|source| LiveVcpuTimeCallbackError::IdleAdvanceCompletion { source })?;

            let observed_raw_icount = self.last_raw_icount.load(Ordering::Acquire);
            if observed_raw_icount != pending.raw_icount_at_request {
                return Err(LiveVcpuTimeCallbackError::IdleAdvanceRawIcountChanged {
                    expected_raw_icount: pending.raw_icount_at_request,
                    observed_raw_icount,
                });
            }
            if let Some(timer_witness) = pending.timer_witness {
                let evidence = self
                    .virtual_timer_witness
                    .query_completed(
                        timer_witness,
                        pending.raw_icount_at_request,
                        pending.pending.target_tick(),
                    )
                    .map_err(|source| LiveVcpuTimeCallbackError::VirtualTimerWitness { source })?;
                PluginShmemOrdering::publish_virtual_timer_witness(
                    self.slot.get(),
                    evidence.into_shared(),
                );
            }
            let logical_icount_offset = pending
                .target_icount
                .checked_sub(
                    observed_raw_icount
                        .checked_mul(crucible_qemu_shmem::TICKS_PER_INSTRUCTION)
                        .ok_or(LiveVcpuTimeCallbackError::IdleAdvanceOffsetUnderflow {
                            raw_icount: observed_raw_icount,
                            target_icount: pending.target_icount,
                        })?,
                )
                .ok_or(LiveVcpuTimeCallbackError::IdleAdvanceOffsetUnderflow {
                    raw_icount: observed_raw_icount,
                    target_icount: pending.target_icount,
                })?;
            if let Some(network) = self.network.as_ref() {
                let outbound = network.outbound.outbound();
                network
                    .tx
                    .preflight_guest_frame_batch(&outbound, pending.buffered_tx_payloads.len())
                    .map_err(|source| LiveVcpuTimeCallbackError::NetworkTx { source })?;
            }
            (pending.target_icount, logical_icount_offset)
        };
        let ceiling_icount = self.scheduler_idle_ceiling(target_icount)?;
        if target_icount > ceiling_icount {
            return Err(LiveVcpuTimeCallbackError::IcountBeyondCeiling {
                current_icount: target_icount,
                ceiling_icount,
            });
        }

        // QEMU RX injection may synchronously invoke another plugin callback.
        // Keep the pending token armed, but release its mutex and every mutable
        // ring view before crossing that boundary.
        let passed_delivery_floor_icount =
            self.last_network_rx_floor_icount.load(Ordering::Acquire);
        self.inject_due_network_inbound(target_icount, passed_delivery_floor_icount)?;

        // Time-advance completion can run without the BQL and with no serialized
        // RR owner. Even when it lands exactly on the ceiling, cross-vCPU
        // fingerprint capture is unsafe here. The host requests a BQL-held
        // control boundary after accepting the completed quantum.

        // Reacquire after callback-capable work so TX emitted by the guest while
        // RX was flushed joins the same deterministic idle-completion batch.
        let mut pending_slot = self.try_pending_idle_advance()?;
        let pending = pending_slot
            .as_ref()
            .ok_or(LiveVcpuTimeCallbackError::IdleAdvanceCompletionWithoutPending)?;
        pending
            .pending
            .validate_completion(completion)
            .map_err(|source| LiveVcpuTimeCallbackError::IdleAdvanceCompletion { source })?;
        let emitted_network_output = !pending.buffered_tx_payloads.is_empty();
        let mut output_stop = if emitted_network_output {
            Some(self.begin_network_output_stop(
                target_icount,
                self.last_raw_icount.load(Ordering::Acquire),
                "idle-advance-completion",
            )?)
        } else {
            None
        };
        if let Some(network) = self.network.as_ref() {
            let mut outbound = network.outbound.outbound();
            network
                .tx
                .preflight_guest_frame_batch(&outbound, pending.buffered_tx_payloads.len())
                .map_err(|source| LiveVcpuTimeCallbackError::NetworkTx { source })?;
            network
                .tx
                .enqueue_guest_frame_batch(
                    &mut outbound,
                    target_icount,
                    &pending.buffered_tx_payloads,
                )
                .map_err(|source| LiveVcpuTimeCallbackError::NetworkTx { source })?;
        }

        self.logical_icount_offset
            .store(logical_icount_offset, Ordering::Release);
        if self.sim_tick_observed.is_some() {
            let observed_icount =
                self.logical_icount_for_raw(self.last_raw_icount.load(Ordering::Acquire))?;
            if observed_icount != target_icount {
                return Err(LiveVcpuTimeCallbackError::SimTickTargetMismatch {
                    target_icount,
                    observed_icount,
                });
            }
        }
        self.last_icount.store(target_icount, Ordering::Release);
        *pending_slot = None;
        self.pending_idle_advance_active
            .store(false, Ordering::Release);
        drop(pending_slot);
        self.all_halted_idle_handled.store(false, Ordering::Release);
        // Publish the reached coordinate only after clearing the pending token.
        // The host treats this release-published coordinate as permission to
        // expose a due device response and wake its coroutine. Publishing first
        // would let that wake re-enter QEMU while this callback still considered
        // the queued idle advance pending.
        if let Some(mut output_stop) = output_stop.take() {
            let original = self.finish_network_output_stop(
                &mut output_stop,
                target_icount,
                self.last_raw_icount.load(Ordering::Acquire),
                network_output_stop::ArmOrigin::IdleAdvanceCompletion,
            )?;
            drop(output_stop);
            self.request_network_output_stop(original)?;
        } else {
            PluginShmemOrdering::publish_reached_icount(self.slot.get(), target_icount)
                .map_err(|source| LiveVcpuTimeCallbackError::PublishIcount { source })?;
        }
        Ok(target_icount)
    }
}
