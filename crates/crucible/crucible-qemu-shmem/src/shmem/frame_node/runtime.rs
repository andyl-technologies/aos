//! Per-node shared-memory publication and control operations.

use super::*;

impl NodeSlot {
    /// Builds a zeroed node slot with `max_advance_icount` held at the boot barrier.
    #[must_use]
    pub const fn new(kind: u8) -> Self {
        Self::new_with_status(kind, STATUS_IDLE)
    }

    pub(crate) const fn new_with_status(kind: u8, status: u8) -> Self {
        Self {
            current_icount: AtomicU64::new(0),
            current_ns: AtomicU64::new(0),
            max_advance_icount: AtomicU64::new(0),
            idle_wake_icount: AtomicU64::new(0),
            wake_signal: AtomicU32::new(0),
            status: AtomicU8::new(status),
            kind: AtomicU8::new(kind),
            device_io_active: AtomicU8::new(0),
            advance_stop_condition: AtomicU8::new(ADVANCE_STOP_CONDITION_CEILING),
            publish_gen: AtomicU32::new(0),
            // Odd values are acknowledged; the host publishes the even
            // successor while one main-loop control boundary is requested.
            control_boundary_ack: AtomicU32::new(1),
            device_completion_deadline_tick: AtomicU64::new(0),
            preemption_at_tick: AtomicU64::new(0),
            preemption_deadline_tick: AtomicU64::new(0),
            preemption_ceiling_tick: AtomicU64::new(0),
            preemption_published_sequence: AtomicU32::new(0),
            preemption_consumed_sequence: AtomicU32::new(0),
            preemption_arg0: AtomicU32::new(0),
            preemption_arg1: AtomicU32::new(0),
            preemption_kind: AtomicU8::new(PREEMPTION_KIND_NONE),
            _pad2: [0; 7],
            logical_time_raw_icount: AtomicU64::new(0),
            logical_time_restore_target: AtomicU64::new(0),
            logical_time_restore_request: AtomicU32::new(0),
            logical_time_restore_ack: AtomicU32::new(0),
            control_boundary_fault_command_frontier: AtomicU64::new(0),
            control_boundary_capture_request: AtomicU32::new(0),
            _pad3: [0; 4],
            timer_witness_generation: AtomicU64::new(0),
            timer_witness_deadline_ps: AtomicU64::new(0),
            timer_witness_deadline_tick: AtomicU64::new(0),
            timer_witness_armed_raw_icount: AtomicU64::new(0),
            timer_witness_fired_expire_ps: AtomicU64::new(0),
            timer_witness_fired_virtual_ps: AtomicU64::new(0),
            timer_witness_fired_raw_icount: AtomicU64::new(0),
            timer_witness_completed: AtomicU32::new(0),
            timer_witness_reserved: AtomicU32::new(0),
            advance_publication_sequence: AtomicU64::new(0),
            settled_ceiling_tick: AtomicU64::new(0),
            settled_publication_sequence: AtomicU32::new(0),
            answered_advance_sequence: AtomicU32::new(0),
            host_publication_signal: AtomicU32::new(0),
            host_publication_waiters: AtomicU32::new(0),
            _pad4: [0; 16],
        }
    }

    /// Publishes one plugin-validated actual virtual-timer callback witness.
    pub fn publish_virtual_timer_witness(&self, witness: VirtualTimerFireWitness) {
        self.publish_gen.fetch_add(1, Ordering::AcqRel);
        self.timer_witness_deadline_ps
            .store(witness.deadline_ps, Ordering::Release);
        self.timer_witness_deadline_tick
            .store(witness.deadline_tick, Ordering::Release);
        self.timer_witness_armed_raw_icount
            .store(witness.armed_raw_icount, Ordering::Release);
        self.timer_witness_fired_expire_ps
            .store(witness.fired_expire_ps, Ordering::Release);
        self.timer_witness_fired_virtual_ps
            .store(witness.fired_virtual_ps, Ordering::Release);
        self.timer_witness_fired_raw_icount
            .store(witness.fired_raw_icount, Ordering::Release);
        self.timer_witness_completed
            .store(witness.completed, Ordering::Release);
        self.timer_witness_reserved
            .store(witness.reserved, Ordering::Release);
        self.timer_witness_generation
            .store(witness.generation, Ordering::Release);
        self.close_node_publication();
    }

    /// Publishes one scheduler advance with explicit completion semantics.
    ///
    /// # Errors
    ///
    /// Returns [`NodeSlotError::CeilingBeforePublishedCurrent`] when the ceiling
    /// is behind the slot's published current icount, or
    /// [`NodeSlotError::FutexWake`] when the non-private futex wake fails.
    pub fn publish_scheduler_advance(
        &self,
        ceiling: AdvanceCeiling,
        stop_condition: AdvanceStopCondition,
    ) -> Result<WakeAction, NodeSlotError> {
        self.validate_scheduler_ceiling(ceiling)?;

        self.publish_prevalidated_scheduler_ceiling(ceiling, stop_condition)
    }

    /// Arms a ceiling for an externally restored execution state without waking it.
    ///
    /// A process supervisor uses this only while the external executor is
    /// quiesced immediately before restoring state whose first published
    /// instruction counter may be ahead of this slot's current value. Unlike a
    /// normal scheduler handoff, this operation deliberately does not increment
    /// the futex word: the restore command, not a scheduler quantum, owns the
    /// executor transition. The restored executor must publish its exact current
    /// state before normal scheduling resumes.
    ///
    /// # Errors
    ///
    /// Returns [`NodeSlotError::CeilingBeforePublishedCurrent`] when
    /// `restored_icount` is behind the slot's currently published counter.
    pub fn arm_external_state_restore_ceiling(
        &self,
        restored_icount: u64,
    ) -> Result<(), NodeSlotError> {
        let ceiling = AdvanceCeiling {
            current_icount: self.current_icount.load(Ordering::Acquire),
            max_advance_icount: restored_icount,
        };
        self.validate_scheduler_ceiling(ceiling)?;
        self.publish_scheduler_advance_fields(restored_icount, AdvanceStopCondition::Ceiling);
        Ok(())
    }

    /// Publishes pending inbox frames, then the scheduler ceiling, then the wake.
    ///
    /// This borrowed-ring variant is for runtime adapters that hold one node
    /// slot and one inbound SPSC ring rather than a typed [`RegionAllocation`].
    /// It validates the ceiling and ring capacity before publishing any frame,
    /// release-publishes every frame to the inbox, release-publishes the
    /// ceiling, and only then increments the non-private futex wake word.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerWakePublicationError`] when the node slot rejects the
    /// ceiling, an input frame is stamped with a different source than
    /// `src_slot`, the inbox rejects the batch, or the futex wake fails.
    // crucible-lint: allow rust-allow -- the borrowed adapter binds every independent ring and scheduler-advance input explicitly.
    #[allow(
        clippy::too_many_arguments,
        reason = "the borrowed adapter binds one directed ring and one typed scheduler advance"
    )]
    pub fn publish_scheduler_inbox_and_advance(
        &self,
        dst_slot: u32,
        src_slot: u32,
        inbox: &RingHeader,
        inbox_entries: &mut [FrameEntry],
        pending_inputs: &[FrameEntry],
        ceiling: AdvanceCeiling,
        stop_condition: AdvanceStopCondition,
    ) -> Result<SchedulerWakePublication, SchedulerWakePublicationError> {
        self.validate_scheduler_ceiling(ceiling)?;
        for (input_index, frame) in pending_inputs.iter().enumerate() {
            crate::region::helpers::validate_pending_input_source(input_index, src_slot, frame)?;
        }
        crate::region::helpers::preflight_ring_enqueue_capacity(
            inbox,
            inbox_entries,
            pending_inputs.len(),
        )
        .map_err(RegionAllocationAccessError::from)?;

        for frame in pending_inputs {
            inbox
                .enqueue(inbox_entries, frame)
                .map_err(RegionAllocationAccessError::from)?;
        }

        let wake = self.publish_prevalidated_scheduler_ceiling(ceiling, stop_condition)?;
        Ok(SchedulerWakePublication {
            dst_slot,
            pending_input_count: pending_inputs.len(),
            max_advance_icount: ceiling.max_advance_icount,
            wake,
        })
    }

    /// Loads a scheduler ceiling paired with a stable advance-stop condition.
    ///
    /// The publication sequence excludes both partial transitions and a full
    /// ceiling-to-next-idle-to-ceiling ABA while the tuple is being read.
    ///
    /// # Errors
    ///
    /// Returns [`NodeSlotError::InvalidAdvanceStopCondition`] when the stable
    /// tuple contains an unknown current-ABI encoding.
    pub fn load_scheduler_advance(&self) -> Result<(u64, AdvanceStopCondition), NodeSlotError> {
        let (ceiling, stop_condition, _) = self.load_scheduler_advance_publication()?;
        Ok((ceiling, stop_condition))
    }

    /// Loads a scheduler ceiling paired with its stop condition and sequence.
    ///
    /// # Errors
    ///
    /// Returns [`NodeSlotError::InvalidAdvanceStopCondition`] when the stable
    /// tuple contains an unknown current-ABI encoding.
    pub fn load_scheduler_advance_publication(
        &self,
    ) -> Result<(u64, AdvanceStopCondition, u64), NodeSlotError> {
        let (ceiling, encoded, sequence) = self.load_scheduler_advance_raw();
        Ok((ceiling, AdvanceStopCondition::decode(encoded)?, sequence))
    }

    /// Publishes that this node has plugin-submitted device I/O in flight.
    pub fn mark_device_io_active(&self) {
        self.publish_device_io_active(true);
    }

    /// Publishes that this node no longer has plugin-submitted device I/O in flight.
    pub fn clear_device_io_active(&self) {
        self.publish_device_io_active(false);
    }

    /// Returns whether plugin-submitted device I/O is currently active.
    #[must_use]
    pub fn load_device_io_active(&self) -> bool {
        self.device_io_active.load(Ordering::Acquire) != 0
    }

    /// Checks whether a node may advance to `next_icount` under the current ceiling.
    ///
    /// # Errors
    ///
    /// Returns [`NodeSlotError::NodeAdvancePastCeiling`] when `next_icount`
    /// exceeds the acquire-loaded scheduler ceiling.
    pub fn check_node_may_advance_to(&self, next_icount: u64) -> Result<(), NodeSlotError> {
        let (max_advance_icount, _) = self.load_scheduler_advance()?;
        if next_icount > max_advance_icount {
            Err(NodeSlotError::NodeAdvancePastCeiling {
                next_icount,
                max_advance_icount,
            })
        } else {
            Ok(())
        }
    }

    /// Publishes the reached icount and derived virtual time while the node runs.
    ///
    /// # Errors
    ///
    /// Returns [`NodeSlotError`] when the reached icount exceeds the published
    /// ceiling.
    pub fn publish_reached_icount(&self, reached_icount: u64) -> Result<(), NodeSlotError> {
        self.check_node_may_advance_to(reached_icount)?;
        let current_ns = icount_to_virtual_ns(reached_icount);
        self.publish_state(reached_icount, current_ns, None, STATUS_RUNNING);
        Ok(())
    }

    /// Seeds a freshly cloned hot-fork branch slot with the source slot's
    /// paused coordinate so pre-step boundary operations (such as delivering a
    /// selectable reply before the forked child's first quantum) observe the
    /// exact paused boundary instead of `0`.
    pub fn seed_hot_fork_paused_boundary(&self, source: &NodeSlotSnapshot) {
        self.publish_gen.fetch_add(1, Ordering::AcqRel);
        self.current_icount
            .store(source.current_icount, Ordering::Release);
        self.current_ns.store(source.current_ns, Ordering::Release);
        self.logical_time_raw_icount
            .store(source.logical_time_raw_icount, Ordering::Release);
        self.idle_wake_icount
            .store(source.idle_wake_icount, Ordering::Release);
        self.device_io_active
            .store(source.device_io_active, Ordering::Release);
        self.status.store(source.status, Ordering::Release);
        self.publish_gen.fetch_add(1, Ordering::AcqRel);
    }

    /// Publishes the reached icount and derived virtual time without waking waiting hosts.
    ///
    /// Updates the `publish_gen` seqlock, `current_icount`, `current_ns`, and
    /// `status = STATUS_RUNNING` identically to [`Self::publish_reached_icount`],
    /// omitting the cross-process `host_publication_signal` increment and
    /// `FUTEX_WAKE`. Intended only for intermediate mid-quantum progress slices
    /// strictly below the ceiling while no control, pause, shutdown, or device
    /// transition requires host wakeup.
    ///
    /// # Errors
    ///
    /// Returns [`NodeSlotError`] when the reached icount exceeds the published
    /// ceiling.
    pub fn publish_reached_icount_quiet(&self, reached_icount: u64) -> Result<(), NodeSlotError> {
        self.check_node_may_advance_to(reached_icount)?;
        let current_ns = icount_to_virtual_ns(reached_icount);
        self.publish_gen.fetch_add(1, Ordering::AcqRel);
        self.current_icount.store(reached_icount, Ordering::Release);
        self.current_ns.store(current_ns, Ordering::Release);
        self.status.store(STATUS_RUNNING, Ordering::Release);
        self.publish_gen.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    /// Republishes the reached icount without demoting an idle boundary there.
    ///
    /// An answer to an advance that ends at the node's current coordinate adds
    /// a fresh publication but retires nothing and wakes no vCPU. When the
    /// node already published idle at `reached_icount`, the publication keeps
    /// that classification and its wake deadline: only a vCPU resume makes
    /// the node running again. Any other state publishes as
    /// [`Self::publish_reached_icount`] does.
    ///
    /// # Errors
    ///
    /// Returns [`NodeSlotError`] when the reached icount exceeds the published
    /// ceiling.
    pub fn publish_reached_icount_retaining_idle(
        &self,
        reached_icount: u64,
    ) -> Result<(), NodeSlotError> {
        self.check_node_may_advance_to(reached_icount)?;
        let current_ns = icount_to_virtual_ns(reached_icount);
        let idle_here = self.status.load(Ordering::Acquire) == STATUS_IDLE
            && self.current_icount.load(Ordering::Acquire) == reached_icount;
        let status = if idle_here {
            STATUS_IDLE
        } else {
            STATUS_RUNNING
        };
        self.publish_state(reached_icount, current_ns, None, status);
        Ok(())
    }

    /// Publishes the reached icount together with QEMU's settlement attestation.
    ///
    /// QEMU invokes this when the next instruction retirement would exceed
    /// `settled_ceiling` and no exact event lies in `(reached_icount, settled_ceiling]`.
    /// The settlement fields are recorded only while the live advance still
    /// names `settled_ceiling` under [`AdvanceStopCondition::Ceiling`]; a stale
    /// settlement publishes the reached clock alone and returns `Ok(false)`.
    ///
    /// # Errors
    ///
    /// Returns [`NodeSlotError`] when `reached_icount` exceeds the live
    /// scheduler ceiling or the advance stop condition cannot be decoded.
    pub fn publish_settled_icount(
        &self,
        reached_icount: u64,
        settled_ceiling: u64,
    ) -> Result<bool, NodeSlotError> {
        let (max_advance_icount, stop_condition, advance_sequence) =
            self.load_scheduler_advance_publication()?;
        if reached_icount > max_advance_icount {
            return Err(NodeSlotError::NodeAdvancePastCeiling {
                next_icount: reached_icount,
                max_advance_icount,
            });
        }
        let settles = max_advance_icount == settled_ceiling
            && stop_condition == AdvanceStopCondition::Ceiling;
        let current_ns = icount_to_virtual_ns(reached_icount);
        // Preserve an existing idle boundary at the exact same coordinate when
        // the ceiling is clamped here or settles the live advance so halted
        // dispatch-ceiling settlement cannot demote `STATUS_IDLE` to
        // `STATUS_RUNNING` and clobber its future wake deadline during clamp.
        let idle_here = (reached_icount == max_advance_icount || settles)
            && self.status.load(Ordering::Acquire) == STATUS_IDLE
            && self.current_icount.load(Ordering::Acquire) == reached_icount;
        let status = if idle_here {
            STATUS_IDLE
        } else {
            STATUS_RUNNING
        };
        self.publish_gen.fetch_add(1, Ordering::AcqRel);
        self.current_icount.store(reached_icount, Ordering::Release);
        self.current_ns.store(current_ns, Ordering::Release);
        self.status.store(status, Ordering::Release);
        if settles {
            self.settled_ceiling_tick
                .store(settled_ceiling, Ordering::Release);
            self.answered_advance_sequence
                .store(advance_sequence as u32, Ordering::Release);
            self.settled_publication_sequence
                .fetch_add(1, Ordering::AcqRel);
        }
        self.close_node_publication();
        Ok(settles)
    }

    /// Publishes that the node is idle and prepares the futex wait precondition.
    ///
    /// # Errors
    ///
    /// Returns [`NodeSlotError`] when `reached_icount` exceeds the published
    /// ceiling, `idle_wake_icount` is behind `reached_icount`.
    pub fn publish_idle(
        &self,
        reached_icount: u64,
        idle_wake_icount: u64,
    ) -> Result<FutexWait, NodeSlotError> {
        self.check_node_may_advance_to(reached_icount)?;
        if idle_wake_icount < reached_icount {
            return Err(NodeSlotError::IdleWakeBeforeCurrent {
                current_icount: reached_icount,
                idle_wake_icount,
            });
        }

        let current_ns = icount_to_virtual_ns(reached_icount);
        self.publish_state(
            reached_icount,
            current_ns,
            Some(idle_wake_icount),
            STATUS_IDLE,
        );
        Ok(self.prepare_futex_wait())
    }

    /// Publishes that a node quiesced at a pause boundary.
    ///
    /// # Errors
    ///
    /// Returns [`NodeSlotError`] if the publication violates node state.
    pub fn publish_pause_quiesced(
        &self,
        reached_icount: u64,
        raw_icount: u64,
    ) -> Result<(), NodeSlotError> {
        validate_raw_retirement_at_tick(raw_icount, reached_icount)?;
        let current_ns = icount_to_virtual_ns(reached_icount);
        self.publish_gen.fetch_add(1, Ordering::AcqRel);
        self.current_icount.store(reached_icount, Ordering::Release);
        self.current_ns.store(current_ns, Ordering::Release);
        self.idle_wake_icount
            .store(reached_icount, Ordering::Release);
        self.logical_time_raw_icount
            .store(raw_icount, Ordering::Release);
        self.status.store(STATUS_IDLE, Ordering::Release);
        self.close_node_publication();
        Ok(())
    }

    /// Republishes the exact coordinate observed by a QEMU control callback.
    ///
    /// At the scheduler ceiling, or when settled through it, the callback
    /// publishes an exact idle boundary: the vCPU has yielded, the ceiling
    /// prevents another dispatch, and QEMU has already run the preceding
    /// device bottom halves. An existing idle publication retains its future
    /// wake deadline so the scheduler can still classify an early pause
    /// against the original quantum horizon. A previously running node instead
    /// receives the exact reached coordinate as its idle coordinate. Below the
    /// ceiling, the publication preserves the preceding classification because
    /// an arbitrary main-loop yield is not proof of scheduler idleness. Device
    /// work is represented independently by `device_io_active`.
    ///
    /// # Errors
    ///
    /// Returns [`NodeSlotError`] when `reached_icount` exceeds the scheduler
    /// ceiling.
    pub fn publish_control_boundary(
        &self,
        reached_icount: u64,
        raw_icount: u64,
    ) -> Result<(), NodeSlotError> {
        let (max_advance_icount, stop_condition, advance_sequence) =
            self.load_scheduler_advance_publication()?;
        if reached_icount > max_advance_icount {
            return Err(NodeSlotError::NodeAdvancePastCeiling {
                next_icount: reached_icount,
                max_advance_icount,
            });
        }
        validate_raw_retirement_at_tick(raw_icount, reached_icount)?;
        let current_ns = icount_to_virtual_ns(reached_icount);
        let was_idle = self.status.load(Ordering::Acquire) == STATUS_IDLE;
        let settled = self.settled_publication_sequence.load(Ordering::Acquire) != 0
            && self.answered_advance_sequence.load(Ordering::Acquire) == advance_sequence as u32
            && self.settled_ceiling_tick.load(Ordering::Acquire) == max_advance_icount
            && self.current_icount.load(Ordering::Acquire) == reached_icount;
        self.publish_gen.fetch_add(1, Ordering::AcqRel);
        self.current_icount.store(reached_icount, Ordering::Release);
        self.current_ns.store(current_ns, Ordering::Release);
        self.logical_time_raw_icount
            .store(raw_icount, Ordering::Release);
        if (reached_icount == max_advance_icount || settled)
            && stop_condition == AdvanceStopCondition::Ceiling
        {
            if !was_idle {
                self.idle_wake_icount
                    .store(reached_icount, Ordering::Release);
            }
            self.status.store(STATUS_IDLE, Ordering::Release);
        }
        self.close_node_publication();
        Ok(())
    }

    /// Arms one host-to-plugin logical-time restore transaction.
    ///
    /// The caller must hold the external executor stopped. The returned
    /// generation identifies the request that the plugin must acknowledge
    /// after VMState has restored QEMU's raw icount.
    ///
    /// # Errors
    ///
    /// Returns [`NodeSlotError::LogicalTimeRestoreAlreadyPending`] when a prior
    /// request has not been acknowledged.
    pub fn arm_logical_time_restore(&self, target_icount: u64) -> Result<u32, NodeSlotError> {
        let request = self.logical_time_restore_request.load(Ordering::Acquire);
        let ack = self.logical_time_restore_ack.load(Ordering::Acquire);
        if request != ack {
            return Err(NodeSlotError::LogicalTimeRestoreAlreadyPending { request, ack });
        }
        let mut next = request.wrapping_add(1);
        if next == 0 {
            next = 1;
        }
        self.logical_time_restore_target
            .store(target_icount, Ordering::Release);
        self.logical_time_restore_request
            .store(next, Ordering::Release);
        Ok(next)
    }

    /// Returns the pending logical-time restore request, if any.
    #[must_use]
    pub fn pending_logical_time_restore(&self) -> Option<LogicalTimeRestoreRequest> {
        let request = self.logical_time_restore_request.load(Ordering::Acquire);
        let ack = self.logical_time_restore_ack.load(Ordering::Acquire);
        (request != ack).then(|| LogicalTimeRestoreRequest {
            generation: request,
            target_icount: self.logical_time_restore_target.load(Ordering::Acquire),
        })
    }

    /// Acknowledges a logical-time restore and publishes its exact boundary.
    ///
    /// # Errors
    ///
    /// Returns [`NodeSlotError`] when the request is stale or its logical target
    /// differs from `reached_icount`.
    pub fn acknowledge_logical_time_restore(
        &self,
        request: LogicalTimeRestoreRequest,
        reached_icount: u64,
        raw_icount: u64,
    ) -> Result<(), NodeSlotError> {
        let published_request = self.logical_time_restore_request.load(Ordering::Acquire);
        if published_request != request.generation {
            return Err(NodeSlotError::LogicalTimeRestoreRequestChanged {
                expected: request.generation,
                observed: published_request,
            });
        }
        if request.target_icount != reached_icount {
            return Err(NodeSlotError::LogicalTimeRestoreTargetMismatch {
                requested: request.target_icount,
                reached: reached_icount,
            });
        }
        validate_raw_retirement_at_tick(raw_icount, reached_icount)?;
        let current_ns = icount_to_virtual_ns(reached_icount);
        self.publish_gen.fetch_add(1, Ordering::AcqRel);
        self.current_icount.store(reached_icount, Ordering::Release);
        self.current_ns.store(current_ns, Ordering::Release);
        self.idle_wake_icount
            .store(reached_icount, Ordering::Release);
        self.logical_time_raw_icount
            .store(raw_icount, Ordering::Release);
        self.status.store(STATUS_IDLE, Ordering::Release);
        self.logical_time_restore_ack
            .store(request.generation, Ordering::Release);
        self.close_node_publication();
        Ok(())
    }

    /// Marks a woken node as running.
    pub fn mark_running(&self) {
        self.publish_gen.fetch_add(1, Ordering::AcqRel);
        self.status.store(STATUS_RUNNING, Ordering::Release);
        self.close_node_publication();
    }

    /// Marks a node as done after it observes shutdown.
    pub fn mark_done(&self) {
        self.publish_gen.fetch_add(1, Ordering::AcqRel);
        self.status.store(STATUS_DONE, Ordering::Release);
        self.close_node_publication();
    }

    /// Returns a stable snapshot of the slot's published fields.
    #[must_use]
    pub fn snapshot(&self) -> NodeSlotSnapshot {
        loop {
            let before = self.publish_gen.load(Ordering::Acquire);
            if !before.is_multiple_of(2) {
                continue;
            }
            // Read the independently published control acknowledgement before
            // the fields it orders. Its acquire pairs with the plugin's release
            // only for operations that follow this load; reading it later could
            // return a new acknowledgement beside slot fields fetched before
            // the corresponding control callback published them.
            let control_boundary_ack = self.control_boundary_ack.load(Ordering::Acquire);
            let (max_advance_icount, advance_stop_condition, advance_publication_sequence) =
                self.load_scheduler_advance_raw();
            let snapshot = NodeSlotSnapshot {
                current_icount: self.current_icount.load(Ordering::Acquire),
                current_ns: self.current_ns.load(Ordering::Acquire),
                max_advance_icount,
                idle_wake_icount: self.idle_wake_icount.load(Ordering::Acquire),
                wake_signal: self.wake_signal.load(Ordering::Acquire),
                status: self.status.load(Ordering::Acquire),
                kind: self.kind.load(Ordering::Acquire),
                device_io_active: self.device_io_active.load(Ordering::Acquire),
                advance_stop_condition,
                advance_publication_sequence,
                settled_ceiling_tick: self.settled_ceiling_tick.load(Ordering::Acquire),
                settled_publication_sequence: self
                    .settled_publication_sequence
                    .load(Ordering::Acquire),
                answered_advance_sequence: self.answered_advance_sequence.load(Ordering::Acquire),
                host_publication_signal: self.host_publication_signal.load(Ordering::Acquire),
                host_publication_waiters: self.host_publication_waiters.load(Ordering::Acquire),
                publish_gen: before,
                control_boundary_ack,
                control_boundary_fault_command_frontier: self
                    .control_boundary_fault_command_frontier
                    .load(Ordering::Acquire),
                control_boundary_capture_request: self
                    .control_boundary_capture_request
                    .load(Ordering::Acquire),
                logical_time_raw_icount: self.logical_time_raw_icount.load(Ordering::Acquire),
                logical_time_restore_target: self
                    .logical_time_restore_target
                    .load(Ordering::Acquire),
                logical_time_restore_request: self
                    .logical_time_restore_request
                    .load(Ordering::Acquire),
                logical_time_restore_ack: self.logical_time_restore_ack.load(Ordering::Acquire),
                virtual_timer_witness: match self.timer_witness_generation.load(Ordering::Acquire) {
                    0 => None,
                    generation => Some(VirtualTimerFireWitness {
                        generation,
                        deadline_ps: self.timer_witness_deadline_ps.load(Ordering::Acquire),
                        deadline_tick: self.timer_witness_deadline_tick.load(Ordering::Acquire),
                        armed_raw_icount: self
                            .timer_witness_armed_raw_icount
                            .load(Ordering::Acquire),
                        fired_expire_ps: self.timer_witness_fired_expire_ps.load(Ordering::Acquire),
                        fired_virtual_ps: self
                            .timer_witness_fired_virtual_ps
                            .load(Ordering::Acquire),
                        fired_raw_icount: self
                            .timer_witness_fired_raw_icount
                            .load(Ordering::Acquire),
                        completed: self.timer_witness_completed.load(Ordering::Acquire),
                        reserved: self.timer_witness_reserved.load(Ordering::Acquire),
                    }),
                },
            };
            let after = self.publish_gen.load(Ordering::Acquire);
            if before == after && after.is_multiple_of(2) {
                return snapshot;
            }
        }
    }

    /// Returns `true` when all forward-compatible reserved slot bytes are zero.
    #[must_use]
    pub fn reserved_bytes_are_zero(&self) -> bool {
        self._pad2.iter().all(|byte| *byte == 0)
            && self._pad3.iter().all(|byte| *byte == 0)
            && self._pad4.iter().all(|byte| *byte == 0)
    }

    /// Requests one QEMU main-loop control boundary and wakes an idle plugin.
    ///
    /// Odd values are acknowledged tokens. The host publishes their even
    /// successor as the request and leaves an already-outstanding even request
    /// unchanged. The plugin must publish the boundary state before storing the
    /// odd successor as its release acknowledgement.
    ///
    /// The plugin's vCPU-resume callback recognizes the outstanding even token
    /// and preserves its halt/idle classification while returning control to
    /// QEMU's main loop. The caller also rings QEMU's eventfd after publication.
    ///
    /// # Errors
    ///
    /// Returns [`NodeSlotError::FutexWake`] when the non-private futex wake
    /// syscall fails.
    pub fn request_control_boundary(
        &self,
        fault_command_frontier: u64,
        capture_request: Option<u32>,
    ) -> Result<u32, NodeSlotError> {
        let capture_request = capture_request.unwrap_or(0);
        if capture_request != 0 && capture_request & 1 == 0 {
            return Err(NodeSlotError::InvalidControlBoundaryCaptureRequest {
                request: capture_request,
            });
        }
        let request = loop {
            let observed = self.control_boundary_ack.load(Ordering::Acquire);
            if observed & 1 == 0 {
                let observed_frontier = self
                    .control_boundary_fault_command_frontier
                    .load(Ordering::Acquire);
                let observed_capture = self
                    .control_boundary_capture_request
                    .load(Ordering::Acquire);
                if observed_frontier != fault_command_frontier
                    || observed_capture != capture_request
                {
                    return Err(NodeSlotError::ControlBoundaryRequestChanged {
                        expected_frontier: observed_frontier,
                        observed_frontier: fault_command_frontier,
                        expected_capture_request: observed_capture,
                        observed_capture_request: capture_request,
                    });
                }
                break observed;
            }
            let request = observed.wrapping_add(1);
            self.control_boundary_fault_command_frontier
                .store(fault_command_frontier, Ordering::Relaxed);
            self.control_boundary_capture_request
                .store(capture_request, Ordering::Relaxed);
            match self.control_boundary_ack.compare_exchange(
                observed,
                request,
                Ordering::Release,
                Ordering::Acquire,
            ) {
                Ok(_) => break request,
                Err(_) => continue,
            }
        };
        self.wake_after_signal_increment()
            .map_err(|source| NodeSlotError::FutexWake { source })?;
        Ok(request)
    }

    /// Returns the fault-command frontier bound to the pending control request.
    #[must_use]
    pub fn control_boundary_fault_command_frontier(&self) -> u64 {
        self.control_boundary_fault_command_frontier
            .load(Ordering::Acquire)
    }

    /// Returns the fingerprint request generation bound to the control request.
    #[must_use]
    pub fn control_boundary_capture_request(&self) -> Option<u32> {
        let request = self
            .control_boundary_capture_request
            .load(Ordering::Acquire);
        (request != 0).then_some(request)
    }

    /// Returns whether the host has published an unacknowledged even request.
    #[must_use]
    pub fn control_boundary_is_requested(&self) -> bool {
        self.control_boundary_ack.load(Ordering::Acquire) & 1 == 0
    }

    /// Returns the control request or acknowledgement from one acquire load.
    ///
    /// Even values identify pending requests; their odd successors acknowledge
    /// completion. This observational read does not snapshot other slot fields.
    #[must_use]
    pub fn control_boundary_token(&self) -> u32 {
        self.control_boundary_ack.load(Ordering::Acquire)
    }

    /// Release-acknowledges the currently requested QEMU main-loop boundary.
    ///
    /// The caller must publish the exact boundary state first. If no request is
    /// pending, this method is an idempotent no-op and returns the current odd
    /// acknowledgement.
    pub fn acknowledge_control_boundary(&self) -> u32 {
        let request = self.control_boundary_ack.load(Ordering::Acquire);
        if request & 1 != 0 {
            return request;
        }
        let acknowledgement = request.wrapping_add(1);
        self.control_boundary_ack
            .store(acknowledgement, Ordering::Release);
        self.signal_host_publication_best_effort();
        acknowledgement
    }

    /// Publishes the host-computed device-completion deadline icount for this slot.
    ///
    /// This field is host-owned in the host-to-plugin direction: the host writes
    /// the exact icount at which a pending device completion for this VM will be
    /// delivered, and a time-owning plugin whose guest is blocked on device I/O
    /// idle-jumps virtual time to it. A value of zero means no device completion
    /// is pending. It is deliberately distinct from `idle_wake_icount` (which is
    /// plugin-published in the other direction) so the two directions never share
    /// one field.
    pub fn store_device_completion_deadline_tick(&self, icount: u64) {
        self.device_completion_deadline_tick
            .store(icount, Ordering::Release);
    }

    /// Returns the host-published device-completion deadline icount, or zero when
    /// no device completion is pending for this slot.
    #[must_use]
    pub fn device_completion_deadline_tick(&self) -> u64 {
        self.device_completion_deadline_tick.load(Ordering::Acquire)
    }

    /// Returns the plugin-settled ceiling tick.
    #[must_use]
    pub fn settled_ceiling_tick(&self) -> u64 {
        self.settled_ceiling_tick.load(Ordering::Acquire)
    }

    /// Returns the plugin-published settled-advance sequence.
    #[must_use]
    pub fn settled_publication_sequence(&self) -> u32 {
        self.settled_publication_sequence.load(Ordering::Acquire)
    }

    /// Returns the advance-publication sequence answered by the plugin.
    #[must_use]
    pub fn answered_advance_sequence(&self) -> u32 {
        self.answered_advance_sequence.load(Ordering::Acquire)
    }

    /// Returns the cross-process host-publication futex signal word.
    #[must_use]
    pub fn host_publication_signal(&self) -> u32 {
        self.host_publication_signal.load(Ordering::SeqCst)
    }

    /// Returns the count of host waiters registered on `host_publication_signal`.
    #[must_use]
    pub fn host_publication_waiters(&self) -> u32 {
        self.host_publication_waiters.load(Ordering::Acquire)
    }

    /// Publishes a settled advance boundary and signals waiting hosts if armed.
    ///
    /// Updates `settled_ceiling_tick`, `answered_advance_sequence`, and
    /// increments `settled_publication_sequence` within the `publish_gen`
    /// seqlock, then increments `host_publication_signal` and wakes registered
    /// host waiters.
    ///
    /// # Errors
    ///
    /// Returns [`FutexError`] when waking registered host waiters fails.
    pub fn publish_settled_advance(
        &self,
        settled_ceiling_tick: u64,
        answered_advance_sequence: u32,
    ) -> Result<u32, FutexError> {
        self.publish_gen.fetch_add(1, Ordering::AcqRel);
        self.settled_ceiling_tick
            .store(settled_ceiling_tick, Ordering::Release);
        self.answered_advance_sequence
            .store(answered_advance_sequence, Ordering::Release);
        let next_sequence = self
            .settled_publication_sequence
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        self.publish_gen.fetch_add(1, Ordering::AcqRel);
        self.signal_host_publication()?;
        Ok(next_sequence)
    }

    /// Increments `host_publication_signal` and wakes waiters when armed.
    ///
    /// Uses `SeqCst` ordering against waiter registration so a concurrent host
    /// waiter cannot miss a wake signal.
    ///
    /// # Errors
    ///
    /// Returns [`FutexError`] when the Linux non-private futex wake fails.
    pub fn signal_host_publication(&self) -> Result<Option<WakeAction>, FutexError> {
        let previous = self.host_publication_signal.fetch_add(1, Ordering::SeqCst);
        if self.host_publication_waiters.load(Ordering::SeqCst) == 0 {
            return Ok(None);
        }
        let futex = self.futex_wake_host_publication_nonprivate(u32::MAX)?;
        Ok(Some(WakeAction::Wake {
            previous,
            new: previous.wrapping_add(1),
            futex,
        }))
    }

    fn close_node_publication(&self) {
        self.publish_gen.fetch_add(1, Ordering::AcqRel);
        self.signal_host_publication_best_effort();
    }

    fn signal_host_publication_best_effort(&self) {
        // Notification only: waiting hosts use a bounded backstop timeout if
        // the wake syscall fails.
        let _ = self.signal_host_publication();
    }

    fn publish_state(
        &self,
        current_icount: u64,
        current_ns: u64,
        idle_wake_icount: Option<u64>,
        status: u8,
    ) {
        self.publish_gen.fetch_add(1, Ordering::AcqRel);
        self.current_icount.store(current_icount, Ordering::Release);
        self.current_ns.store(current_ns, Ordering::Release);
        if let Some(idle_wake_icount) = idle_wake_icount {
            self.idle_wake_icount
                .store(idle_wake_icount, Ordering::Release);
        }
        self.status.store(status, Ordering::Release);
        self.close_node_publication();
    }

    fn publish_device_io_active(&self, active: bool) {
        self.publish_gen.fetch_add(1, Ordering::AcqRel);
        self.device_io_active
            .store(u8::from(active), Ordering::Release);
        self.close_node_publication();
    }

    pub(crate) fn validate_scheduler_ceiling(
        &self,
        ceiling: AdvanceCeiling,
    ) -> Result<(), NodeSlotError> {
        let current_icount = self.current_icount.load(Ordering::Acquire);
        if ceiling.max_advance_icount < current_icount {
            Err(NodeSlotError::CeilingBeforePublishedCurrent {
                current_icount,
                max_advance_icount: ceiling.max_advance_icount,
            })
        } else {
            Ok(())
        }
    }

    pub(crate) fn publish_prevalidated_scheduler_ceiling(
        &self,
        ceiling: AdvanceCeiling,
        stop_condition: AdvanceStopCondition,
    ) -> Result<WakeAction, NodeSlotError> {
        self.publish_scheduler_advance_fields(ceiling.max_advance_icount, stop_condition);

        self.wake_after_signal_increment()
            .map_err(|source| NodeSlotError::FutexWake { source })
    }

    fn publish_scheduler_advance_fields(
        &self,
        max_advance_icount: u64,
        stop_condition: AdvanceStopCondition,
    ) {
        let published_sequence = loop {
            let observed = self.advance_publication_sequence.load(Ordering::Acquire);
            if !observed.is_multiple_of(2) {
                core::hint::spin_loop();
                continue;
            }
            match self.advance_publication_sequence.compare_exchange(
                observed,
                observed.wrapping_add(1),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break observed.wrapping_add(2),
                Err(_) => core::hint::spin_loop(),
            }
        };

        match stop_condition {
            AdvanceStopCondition::NextAuthenticatedIdle => {
                // A peer that observes the raised ceiling must also observe the
                // stop mode that prevents that ceiling from authorizing an idle
                // deadline.
                self.advance_stop_condition
                    .store(stop_condition.encode(), Ordering::Release);
                self.max_advance_icount
                    .store(max_advance_icount, Ordering::Release);
            }
            AdvanceStopCondition::Ceiling => {
                // A peer that observes the cleared mode must first observe the
                // clamp or replacement ceiling that bounds renewed execution.
                self.max_advance_icount
                    .store(max_advance_icount, Ordering::Release);
                self.advance_stop_condition
                    .store(stop_condition.encode(), Ordering::Release);
            }
        }

        self.advance_publication_sequence
            .store(published_sequence, Ordering::Release);
    }

    pub(crate) fn load_scheduler_advance_raw(&self) -> (u64, u8, u64) {
        loop {
            let before = self.advance_publication_sequence.load(Ordering::Acquire);
            if !before.is_multiple_of(2) {
                core::hint::spin_loop();
                continue;
            }
            let stop_condition = self.advance_stop_condition.load(Ordering::Acquire);
            let max_advance_icount = self.max_advance_icount.load(Ordering::Acquire);
            let after = self.advance_publication_sequence.load(Ordering::Acquire);
            if before == after && after.is_multiple_of(2) {
                return (max_advance_icount, stop_condition, after);
            }
        }
    }

    pub(super) fn is_runnable_after_idle_publish(&self) -> bool {
        let Ok((max_advance_icount, AdvanceStopCondition::Ceiling)) = self.load_scheduler_advance()
        else {
            return false;
        };
        let status = self.status.load(Ordering::Acquire);
        let idle_wake_icount = self.idle_wake_icount.load(Ordering::Acquire);
        status != STATUS_IDLE || max_advance_icount >= idle_wake_icount
    }

    pub(crate) fn wake_after_signal_increment(&self) -> Result<WakeAction, FutexError> {
        let previous = self.wake_signal.fetch_add(1, Ordering::Release);
        let futex = self.futex_wake_nonprivate(1)?;
        Ok(WakeAction::Wake {
            previous,
            new: previous.wrapping_add(1),
            futex,
        })
    }
}

impl Default for NodeSlot {
    fn default() -> Self {
        Self::new(KIND_VM)
    }
}

fn validate_raw_retirement_at_tick(
    raw_icount: u64,
    logical_tick: u64,
) -> Result<(), NodeSlotError> {
    let retired_ticks = raw_icount.checked_mul(crate::TICKS_PER_INSTRUCTION);
    if retired_ticks.is_none_or(|ticks| ticks > logical_tick) {
        return Err(NodeSlotError::RawRetirementAhead {
            logical_icount: logical_tick,
            raw_icount,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publish_reached_icount_quiet_matches_state_without_waking_host() {
        let noisy = NodeSlot::new(KIND_VM);
        let quiet = NodeSlot::new(KIND_VM);

        noisy
            .arm_external_state_restore_ceiling(500)
            .unwrap_or_else(|error| panic!("noisy ceiling should arm: {error}"));
        quiet
            .arm_external_state_restore_ceiling(500)
            .unwrap_or_else(|error| panic!("quiet ceiling should arm: {error}"));

        noisy
            .publish_reached_icount(250)
            .unwrap_or_else(|error| panic!("noisy publish should succeed: {error}"));
        quiet
            .publish_reached_icount_quiet(250)
            .unwrap_or_else(|error| panic!("quiet publish should succeed: {error}"));

        let noisy_snap = noisy.snapshot();
        let quiet_snap = quiet.snapshot();

        assert_eq!(quiet_snap.publish_gen, noisy_snap.publish_gen);
        assert_eq!(quiet_snap.publish_gen, 2);
        assert_eq!(quiet_snap.current_icount, noisy_snap.current_icount);
        assert_eq!(quiet_snap.current_icount, 250);
        assert_eq!(quiet_snap.current_ns, noisy_snap.current_ns);
        assert_eq!(quiet_snap.current_ns, icount_to_virtual_ns(250));
        assert_eq!(quiet_snap.status, STATUS_RUNNING);
        assert_eq!(noisy_snap.status, STATUS_RUNNING);

        assert_eq!(noisy_snap.host_publication_signal, 1);
        assert_eq!(quiet_snap.host_publication_signal, 0);

        assert_eq!(
            quiet.publish_reached_icount_quiet(501),
            Err(NodeSlotError::NodeAdvancePastCeiling {
                next_icount: 501,
                max_advance_icount: 500,
            })
        );
    }
}
