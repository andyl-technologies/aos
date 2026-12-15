//! Quantum stepping, selectable coordination, and network frame delivery on [`QemuNode`].

use super::*;

/// Tracks one scheduler-commanded preemption from staging through plugin consumption.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum QemuScheduledPreemption {
    /// Staged by the scheduler and waiting for publication before its RUN.
    Staged(crucible_engine::PreemptionDecision),
    /// Published to the shared-memory preemption mailbox under `sequence`.
    Published {
        decision: crucible_engine::PreemptionDecision,
        sequence: u32,
    },
}

impl QemuScheduledPreemption {
    pub(super) const fn decision(&self) -> &crucible_engine::PreemptionDecision {
        match self {
            Self::Staged(decision) | Self::Published { decision, .. } => decision,
        }
    }
}

pub(super) fn scheduler_preemption_command(
    decision: &crucible_engine::PreemptionDecision,
    deadline_tick: u64,
    ceiling_tick: u64,
) -> Result<SchedulerPreemptionCommand, BackendError> {
    build_scheduler_preemption_command(decision, deadline_tick, ceiling_tick)
}

impl QemuNode {
    /// Publishes any staged scheduler preemption to the shared-memory mailbox.
    ///
    /// Leaves an already-published preemption untouched so reissued quanta
    /// observe the original sequence without double-publishing.
    pub(super) fn publish_pending_preemption(
        &mut self,
        ceiling: Icount,
    ) -> Result<(), BackendError> {
        let Some(QemuScheduledPreemption::Staged(decision)) = self.pending_preemption.as_ref()
        else {
            return Ok(());
        };
        let command =
            scheduler_preemption_command(decision, self.last_observed_time.ticks, ceiling.retired)?;
        let sequence = self
            .channels
            .shmem_hot_path
            .publish_preemption_command(command)
            .map_err(|source| {
                QemuNodeError::from_channel(QemuNodeChannelPlane::ShmemHotPath, source)
            })?;
        let decision = decision.clone();
        self.rr_trace
            .emit_publish_preemption(&command, &decision.node.name, sequence);
        self.pending_preemption = Some(QemuScheduledPreemption::Published { decision, sequence });
        Ok(())
    }

    /// Collects the published scheduler preemption once the plugin acknowledges
    /// its sequence and guest execution reaches `decision.at`.
    pub(super) fn collect_applied_preemptions(
        &mut self,
        reached: VirtualTime,
    ) -> Result<Vec<crucible_engine::PreemptionDecision>, BackendError> {
        let Some(QemuScheduledPreemption::Published { decision, sequence }) =
            self.pending_preemption.as_ref()
        else {
            return Ok(Vec::new());
        };
        let consumed = self
            .channels
            .shmem_hot_path
            .consumed_preemption_sequence()
            .map_err(|source| {
                QemuNodeError::from_channel(QemuNodeChannelPlane::ShmemHotPath, source)
            })?;
        if consumed == *sequence && reached.ticks >= decision.at.ticks {
            let applied_sequence = *sequence;
            let decision = decision.clone();
            self.pending_preemption = None;
            self.rr_trace
                .emit_consume_preemption(&decision, applied_sequence, reached.ticks);
            return Ok(vec![decision]);
        }
        Ok(Vec::new())
    }
    /// Returns the fixed channel roles owned by this node.
    #[must_use]
    pub const fn channel_roles(&self) -> [QemuNodeChannelPlane; 3] {
        self.channels.roles()
    }

    /// Reads the current retired-instruction count through shared memory.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when the shared-memory hot path cannot be read.
    pub fn current_icount(&mut self) -> Result<Icount, QemuNodeError> {
        self.channels
            .shmem_hot_path
            .current_icount()
            .map_err(|source| {
                QemuNodeError::from_channel(QemuNodeChannelPlane::ShmemHotPath, source)
            })
    }

    /// Synchronizes the scheduler-facing time mirror after launch-time priming.
    ///
    /// Node factories use this once after the boot barrier has been released
    /// and before the node is returned to an authoritative scheduler.
    pub(crate) fn synchronize_observed_time(&mut self) -> Result<VirtualTime, QemuNodeError> {
        let current = self.current_icount()?;
        self.last_observed_time = VirtualTime {
            ticks: current.retired,
        };
        Ok(self.last_observed_time)
    }

    /// Retains frames emitted while a fresh guest crossed the boot barrier.
    ///
    /// The launch-time hot path owns and drains the outbound ring before the
    /// scheduler node maps it. Fresh-boot factories transfer that drained batch
    /// here so the authoritative scheduler observes it at the first boundary.
    /// Restore factories intentionally omit the transfer because the restored
    /// checkpoint supersedes the primed machine state.
    pub(crate) fn retain_priming_network_outputs(
        &mut self,
        outputs: Vec<QemuNodeEmittedFrame>,
    ) -> Result<(), QemuNodeError> {
        self.observe_network_output_batch(&outputs)?;
        self.pending_network_outputs.extend(outputs);
        Ok(())
    }

    pub(super) fn observe_network_output_batch(
        &mut self,
        outputs: &[QemuNodeEmittedFrame],
    ) -> Result<(), QemuNodeError> {
        let mut next_sequence = self.next_network_output_sequence;
        for output in outputs {
            if output.sequence != next_sequence {
                return Err(QemuNodeError::NetworkOutputSequence {
                    expected: next_sequence,
                    observed: output.sequence,
                });
            }
            next_sequence = next_sequence.checked_add(1).ok_or({
                QemuNodeError::NetworkOutputSequence {
                    expected: next_sequence,
                    observed: output.sequence,
                }
            })?;
        }
        self.next_network_output_sequence = next_sequence;
        Ok(())
    }

    pub(super) fn observe_network_output_sequence(
        &mut self,
        output: &QemuNodeEmittedFrame,
    ) -> Result<(), QemuNodeError> {
        if output.sequence != self.next_network_output_sequence {
            return Err(QemuNodeError::NetworkOutputSequence {
                expected: self.next_network_output_sequence,
                observed: output.sequence,
            });
        }
        self.next_network_output_sequence = self
            .next_network_output_sequence
            .checked_add(1)
            .ok_or(QemuNodeError::NetworkOutputSequence {
                expected: self.next_network_output_sequence,
                observed: output.sequence,
            })?;
        Ok(())
    }

    /// Advances the child to an instruction-count ceiling through shared memory.
    ///
    /// This drives a single bounded quantum (one publish/await/finish). It is
    /// therefore not, on its own, an idle driver: when the guest parks idle
    /// before the ceiling it returns [`AdvanceOutcome::Paused`], and a caller that
    /// needs to advance an idle guest to a later boundary must re-issue the
    /// advance in a loop (raising the ceiling and re-waking the plugin) — the same
    /// caller-side re-issue loop the raw shared-memory hot path requires. The
    /// async driver's yields are no-ops for a standalone gate, so wrapping this
    /// call does not by itself advance an idle guest.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when the bounded async driver, shared-memory hot
    /// path, or timeout shutdown escalation fails.
    pub fn advance_to_ceiling(&mut self, ceiling: Icount) -> Result<AdvanceOutcome, QemuNodeError> {
        if self.channels.shmem_hot_path.coverage_enabled() {
            return Err(QemuNodeError::CoverageEventLogRequired);
        }
        let report = self.advance_to_ceiling_report(ceiling)?;
        self.finish_advance_report(ceiling, report)
    }

    /// Advances until the next authenticated all-vCPU idle publication.
    ///
    /// `liveness_ceiling` bounds guest execution if no idle boundary appears.
    /// The advance still completes immediately at the first fresh idle
    /// publication, including when its timer deadline lies below the ceiling.
    /// [`AdvanceOutcome::ReachedHorizon`] therefore means that the liveness
    /// bound was reached before the requested idle boundary.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when coverage requires an event log, the
    /// bounded async driver fails, or the shared-memory boundary cannot be
    /// authenticated.
    pub fn advance_to_next_idle(
        &mut self,
        liveness_ceiling: Icount,
    ) -> Result<AdvanceOutcome, QemuNodeError> {
        if self.channels.shmem_hot_path.coverage_enabled() {
            return Err(QemuNodeError::CoverageEventLogRequired);
        }
        let report = self.advance_to_ceiling_report_with_stop_condition(
            liveness_ceiling,
            crate::QemuQuantumStopCondition::NextAuthenticatedIdle,
        )?;
        self.finish_advance_report(liveness_ceiling, report)
    }

    /// Advances the child and appends every coverage observation to one event log.
    ///
    /// This is the required coverage-enabled execution path. The SPSC queue is
    /// drained only after QEMU publishes a completed quantum, then the complete
    /// FIFO batch is appended through [`EventLog::append_observable_events`]. No
    /// QEMU wrapper collection survives the call, so coverage cannot form a
    /// second persistent record parallel to the unified log.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when the bounded quantum fails or the unified
    /// event log rejects the observational batch.
    pub fn advance_to_ceiling_with_event_log(
        &mut self,
        ceiling: Icount,
        event_log: &mut EventLog,
    ) -> Result<(AdvanceOutcome, SchedulerEventLogAppend), QemuNodeError> {
        let report = self.advance_to_ceiling_report(ceiling)?;
        let appended = self.drain_observable_events_into(event_log)?;
        let outcome = self.finish_advance_report(ceiling, report)?;
        Ok((outcome, appended))
    }

    pub(crate) const fn has_pending_stopped_boundary_resume(&self) -> bool {
        self.selectable_resume_pending
            || self.network_output_resume_pending
            || self.hot_fork_resume_pending
    }

    pub(crate) fn advance_to_ceiling_with_event_log_and_markers(
        &mut self,
        ceiling: Icount,
        event_log: &mut EventLog,
    ) -> Result<(AdvanceOutcome, Vec<crucible_engine::ObservableEvent>), QemuNodeError> {
        let report = self.advance_to_ceiling_report(ceiling)?;
        let events = self.drain_scheduler_observable_events()?;
        let marker_events = events
            .iter()
            .filter(|event| {
                matches!(
                    event.payload(),
                    crucible_engine::ObservableEventPayload::GuestMarker { .. }
                )
            })
            .cloned()
            .collect();
        event_log
            .append_observable_events(events)
            .map_err(|source| QemuNodeError::CoverageEventLog {
                message: source.to_string(),
            })?;
        let outcome = self.finish_advance_report(ceiling, report)?;
        Ok((outcome, marker_events))
    }

    /// Drains pending observable events into the run's unified event log.
    ///
    /// A campaign driver calls this at its modeled observation boundary before
    /// constructing canonical coverage evidence. The node remains paused and
    /// retains process ownership.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when the shared-memory drain or unified-log
    /// append fails.
    pub fn drain_observable_events_into(
        &mut self,
        event_log: &mut EventLog,
    ) -> Result<SchedulerEventLogAppend, QemuNodeError> {
        let events = self.drain_scheduler_observable_events()?;
        event_log
            .append_observable_events(events)
            .map_err(|source| QemuNodeError::CoverageEventLog {
                message: source.to_string(),
            })
    }

    /// Drains selectable requests retained at the current paused boundary.
    ///
    /// The result is still untrusted plugin output. A campaign driver must bind
    /// each request to its scenario declaration and make the semantic choice
    /// before any reply is delivered or another guest quantum begins.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when the shared-memory marker transport is
    /// malformed or carries a request after the completed boundary.
    pub fn drain_pending_selectable_requests(
        &mut self,
    ) -> Result<
        Vec<crucible_qemu_protocol::selectable_catalog_plan::SelectablePlanPendingRequest>,
        QemuNodeError,
    > {
        self.channels
            .shmem_hot_path
            .drain_pending_selectable_requests()
            .map_err(|source| {
                QemuNodeError::from_channel(QemuNodeChannelPlane::ShmemHotPath, source)
            })
    }

    /// Enqueues one exact host-authorized selectable reply for the next quantum.
    ///
    /// QEMU remains stopped until the next bounded step publishes its scheduler
    /// ceiling. The step then resumes QEMU, so the reply and new ceiling are
    /// both visible before the resumed vCPU may execute.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when QEMU cannot confirm the native paused
    /// state, the pending token is stale or malformed, the reply does not fit
    /// its guest reservation, shared-memory publication fails, or another
    /// selectable resume is already pending.
    pub fn enqueue_selectable_reply(
        &mut self,
        pending: &crucible_qemu_protocol::selectable_catalog_plan::SelectablePlanPendingRequest,
        reply: &crucible_qemu_protocol::SelectionReply,
    ) -> Result<(), QemuNodeError> {
        if self.selectable_resume_pending {
            return Err(QemuNodeError::from_channel(
                QemuNodeChannelPlane::ShmemHotPath,
                QemuNodeChannelError::new(
                    "enqueue selectable reply",
                    "one selectable resume is already pending",
                ),
            ));
        }
        self.channels
            .qmp_machine_control
            .stop_for_checkpoint()
            .map_err(|source| {
                QemuNodeError::from_channel(QemuNodeChannelPlane::QmpMachineControl, source)
            })?;
        self.channels
            .shmem_hot_path
            .enqueue_selectable_reply(pending, reply)
            .map_err(|source| {
                QemuNodeError::from_channel(QemuNodeChannelPlane::ShmemHotPath, source)
            })?;
        self.selectable_resume_pending = true;
        Ok(())
    }

    /// Confirms the native paused state at a campaign marker and arms QMP
    /// resume for the next scheduler quantum.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when QEMU cannot confirm the native paused
    /// state or another selectable resume is already pending.
    pub fn arm_campaign_marker_resume(&mut self) -> Result<(), QemuNodeError> {
        if self.selectable_resume_pending {
            return Err(QemuNodeError::from_channel(
                QemuNodeChannelPlane::ShmemHotPath,
                QemuNodeChannelError::new(
                    "release parked campaign marker",
                    "one selectable resume is already pending",
                ),
            ));
        }
        self.channels
            .qmp_machine_control
            .stop_for_checkpoint()
            .map_err(|source| {
                QemuNodeError::from_channel(QemuNodeChannelPlane::QmpMachineControl, source)
            })?;
        self.selectable_resume_pending = true;
        Ok(())
    }

    /// Returns a copy of the exact host-mirrored selectable catalog plan.
    #[must_use]
    pub fn selectable_catalog_plan(
        &self,
    ) -> Option<crucible_qemu_protocol::selectable_catalog_plan::SelectableCatalogPlan> {
        self.channels
            .shmem_hot_path
            .selectable_catalog_plan()
            .cloned()
    }

    /// Reports whether no selectable reply awaits plugin consumption.
    #[must_use]
    pub fn selectable_reply_is_checkpoint_quiescent(&self) -> bool {
        self.channels
            .shmem_hot_path
            .selectable_reply_is_checkpoint_quiescent()
    }

    /// Prepares the paused node's observable stream for authoritative execution.
    ///
    /// Restore setup and boot-barrier priming execute before checkpoint load
    /// establishes the canonical runtime. The ABI-versioned logical-time
    /// restore acknowledgement resets coverage producer and consumer novelty
    /// state while QEMU is paused; this final drain discards the remaining
    /// non-coverage setup observations before the node becomes authoritative.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when the shared-memory queue cannot be drained.
    pub fn prepare_authoritative_observation_stream(&mut self) -> Result<usize, QemuNodeError> {
        self.channels
            .shmem_hot_path
            .drain_observable_events()
            .map(|events| events.len())
            .map_err(|source| {
                QemuNodeError::from_channel(QemuNodeChannelPlane::ShmemHotPath, source)
            })
    }

    pub(super) fn advance_to_ceiling_report(
        &mut self,
        ceiling: Icount,
    ) -> Result<crate::QemuAsyncNodeStepReport, QemuNodeError> {
        self.advance_to_ceiling_report_with_stop_condition(
            ceiling,
            crate::QemuQuantumStopCondition::Ceiling,
        )
    }

    pub(super) fn advance_to_ceiling_report_with_stop_condition(
        &mut self,
        ceiling: Icount,
        stop_condition: crate::QemuQuantumStopCondition,
    ) -> Result<crate::QemuAsyncNodeStepReport, QemuNodeError> {
        let Some(evidence) = self.bounded_scheduler_preemption.take() else {
            return self.advance_to_ceiling_report_without_host_preemption(ceiling, stop_condition);
        };
        // `pidfd_open` starts from a numeric PID. Only a directly owned,
        // unreaped child proves that the PID cannot have been recycled before
        // the kernel turns it into a stable process handle.
        let process_id = match &self.child {
            QemuNodeProcessControl::Direct(child) if child.reaped() => {
                return Err(QemuNodeError::BoundedSchedulerPreemptionTarget {
                    target: QemuBoundedSchedulerPreemptionTargetError::AlreadyReaped,
                });
            }
            QemuNodeProcessControl::Direct(child) => child.process_id(),
            QemuNodeProcessControl::External(_control) => {
                return Err(QemuNodeError::BoundedSchedulerPreemptionTarget {
                    target: QemuBoundedSchedulerPreemptionTargetError::ExternallyOwned,
                });
            }
        };
        let mut adversary =
            crate::supervision::bounded_scheduler_preemption::BoundedSchedulerPreemption::start_if(
                true, process_id,
            )
            .map_err(QemuNodeError::from_bounded_scheduler_preemption)?;
        let mut pending_quantum_certified = false;
        let resume_stopped_boundary = self.selectable_resume_pending
            || self.network_output_resume_pending
            || self.hot_fork_resume_pending;
        let mut target = QemuNodeAsyncStepTarget {
            child: &mut self.child,
            channels: &mut self.channels,
            lifecycle_state: &mut self.lifecycle_state,
            shutdown_policy: self.shutdown_policy,
            stop_condition,
        };
        let step = run_bounded_qemu_node_step_with_start_hook(
            &mut target,
            self.host_io_runtime.as_mut(),
            self.async_policy,
            &self.crash_detector,
            ExecutionHorizon { icount: ceiling },
            |target, pending| {
                if resume_stopped_boundary {
                    target
                        .channels
                        .qmp_machine_control
                        .resume_after_checkpoint()?;
                }
                pending_quantum_certified = crate::supervision::bounded_scheduler_preemption::BoundedSchedulerPreemption::certify_async_quantum_pending(
                    &mut adversary,
                    target,
                    pending,
                )
                .map_err(|source| {
                    QemuNodeChannelError::new(
                        "certify bounded scheduler preemption over pending quantum",
                        source.to_string(),
                    )
                })?;
                Ok(())
            },
        );
        let preemption = crate::supervision::bounded_scheduler_preemption::BoundedSchedulerPreemption::finish_if_present(
            &mut adversary,
        );
        let report = step.map_err(QemuNodeError::from_async_driver)?;
        let preemption = preemption.map_err(QemuNodeError::from_bounded_scheduler_preemption)?;
        let preemption = preemption.ok_or_else(|| {
            QemuNodeError::from_bounded_scheduler_preemption(
                crate::BoundedSchedulerPreemptionError::NotStarted,
            )
        })?;
        evidence
            .record(preemption, pending_quantum_certified)
            .map_err(|source| {
                QemuNodeError::bounded_scheduler_preemption_message(source.to_string())
            })?;
        if resume_stopped_boundary {
            self.selectable_resume_pending = false;
            self.network_output_resume_pending = false;
            self.hot_fork_resume_pending = false;
        }
        Ok(report)
    }

    pub(super) fn advance_to_ceiling_report_without_host_preemption(
        &mut self,
        ceiling: Icount,
        stop_condition: crate::QemuQuantumStopCondition,
    ) -> Result<crate::QemuAsyncNodeStepReport, QemuNodeError> {
        let mut target = QemuNodeAsyncStepTarget {
            child: &mut self.child,
            channels: &mut self.channels,
            lifecycle_state: &mut self.lifecycle_state,
            shutdown_policy: self.shutdown_policy,
            stop_condition,
        };
        let horizon = ExecutionHorizon { icount: ceiling };
        let resume_stopped_boundary = self.selectable_resume_pending
            || self.network_output_resume_pending
            || self.hot_fork_resume_pending;
        let report = if resume_stopped_boundary {
            run_bounded_qemu_node_step_with_start_hook(
                &mut target,
                self.host_io_runtime.as_mut(),
                self.async_policy,
                &self.crash_detector,
                horizon,
                |target, _pending| {
                    target
                        .channels
                        .qmp_machine_control
                        .resume_after_checkpoint()
                },
            )
        } else {
            run_bounded_qemu_node_step(
                &mut target,
                self.host_io_runtime.as_mut(),
                self.async_policy,
                &self.crash_detector,
                horizon,
            )
        }
        .map_err(QemuNodeError::from_async_driver)?;
        if resume_stopped_boundary {
            self.selectable_resume_pending = false;
            self.network_output_resume_pending = false;
            self.hot_fork_resume_pending = false;
        }
        Ok(report)
    }

    pub(super) fn finish_advance_report(
        &mut self,
        ceiling: Icount,
        report: crate::QemuAsyncNodeStepReport,
    ) -> Result<AdvanceOutcome, QemuNodeError> {
        let output_boundary = network_output::exact_output_boundary(&report, ceiling)?;
        if output_boundary.is_some() {
            if self.channels.shmem_hot_path.device_io_active() {
                // While local device I/O is in flight with a future deadline,
                // invoking QMP `stop` (`do_vm_stop` -> `bdrv_drain_all`) would
                // deadlock against the in-flight `crucible-shmem` coroutine.
                // The plugin skipped `request_vmstop` and fenced execution at
                // `max_advance_icount == current_icount`; check read-only QMP
                // runstate only to detect if QEMU already paused beforehand.
                if matches!(
                    self.channels
                        .qmp_machine_control
                        .is_paused_for_hot_fork_template(),
                    Ok(true)
                ) {
                    self.network_output_resume_pending = true;
                }
            } else {
                // The producer's native dispatch fence precedes this confirmation.
                // Every bounded advance path retains the stop until a later step
                // publishes its ceiling and explicitly resumes QEMU.
                self.channels
                    .qmp_machine_control
                    .stop_for_checkpoint()
                    .map_err(|source| {
                        QemuNodeError::from_channel(QemuNodeChannelPlane::QmpMachineControl, source)
                    })?;
                self.network_output_resume_pending = true;
            }
        }
        self.last_step_ceiling = report.ceiling;
        self.last_step_final_state = report.final_state;
        self.last_step_inbound_frames_consumed = report.inbound_frames_consumed;
        self.observe_network_output_batch(&report.emitted_frames)?;
        self.pending_network_outputs.extend(report.emitted_frames);
        let advance = match report.outcome {
            QemuAsyncNodeStepOutcome::Completed { advance } => Ok(advance),
            QemuAsyncNodeStepOutcome::Crashed { status, shutdown } => Err(QemuNodeError::Crashed {
                status: Box::new(status),
                shutdown: Box::new(shutdown),
            }),
        }?;
        let advance = output_boundary.map_or(advance, |at| AdvanceOutcome::Paused { at });
        let before_icount = self.last_observed_time.ticks;
        self.last_observed_time =
            virtual_time_from_advance_outcome(ceiling, advance, self.last_step_final_state);
        self.rr_trace
            .emit_retire(before_icount, self.last_observed_time.ticks);
        Ok(advance)
    }

    /// Returns how many scheduler-staged inputs the last completed step consumed.
    #[must_use]
    pub(crate) const fn last_step_inbound_frames_consumed(&self) -> usize {
        self.last_step_inbound_frames_consumed
    }

    /// Returns the attested state from the last completed scheduler step.
    #[must_use]
    pub(crate) const fn last_step_final_state(&self) -> Option<QemuNodeIdleState> {
        self.last_step_final_state
    }

    /// Returns the effective shared-memory ceiling from the last scheduler step.
    #[must_use]
    pub(crate) const fn last_step_ceiling(&self) -> Option<Icount> {
        self.last_step_ceiling
    }

    /// Delivers deterministic input through shared memory.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when the shared-memory input ring rejects the frame.
    pub fn deliver_frame(&mut self, input: BackendInput) -> Result<(), QemuNodeError> {
        self.channels
            .shmem_hot_path
            .deliver_frame(input)
            .map_err(|source| {
                QemuNodeError::from_channel(QemuNodeChannelPlane::ShmemHotPath, source)
            })
    }

    /// Delivers deterministic input at the scheduler-resolved virtual time.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when the shared-memory input ring rejects the
    /// timestamped frame.
    pub fn deliver_frame_at(
        &mut self,
        // crucible-lint: allow host-nondeterminism-state -- the node transports an already scheduler-resolved input without deriving engine state.
        input: BackendInput,
        at: VirtualTime,
    ) -> Result<(), QemuNodeError> {
        self.channels
            .shmem_hot_path
            .deliver_frame_at(input, Icount { retired: at.ticks })
            .map_err(|source| {
                QemuNodeError::from_channel(QemuNodeChannelPlane::ShmemHotPath, source)
            })
    }

    /// Captures the paused replay node's host network-ring continuation.
    ///
    /// # Errors
    ///
    /// Returns an error when a ring snapshot is invalid.
    pub(crate) fn replay_network_transport_checkpoint(
        &mut self,
    ) -> Result<crate::QemuNetworkTransportCheckpoint, QemuNodeError> {
        self.channels
            .shmem_hot_path
            .checkpoint_network_transport()
            .map_err(|source| {
                QemuNodeError::from_channel(QemuNodeChannelPlane::ShmemHotPath, source)
            })
    }

    /// Clamps any live queued inbound frame delivery coordinate above `max_icount`.
    ///
    /// A VM parked at a campaign marker stays frozen at `max_icount` while peer
    /// nodes advance the scheduler frontier; clamping queued inbound coordinates
    /// before releasing the marker keeps the inbound SPSC ring non-decreasing
    /// once the node's scheduler time mapping is rebased back to `max_icount`.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when the shared-memory network transport cannot
    /// be snapshotted or restored.
    pub(crate) fn clamp_queued_inbound_delivery_icounts(
        &mut self,
        max_icount: Icount,
    ) -> Result<(), QemuNodeError> {
        let mut checkpoint = self
            .channels
            .shmem_hot_path
            .checkpoint_network_transport()
            .map_err(|source| {
                QemuNodeError::from_channel(QemuNodeChannelPlane::ShmemHotPath, source)
            })?;
        let mut clamped = false;
        for frame in &mut checkpoint.inbound.frames {
            if frame.delivery_icount > max_icount.retired {
                frame.delivery_icount = max_icount.retired;
                clamped = true;
            }
        }
        if clamped {
            self.channels
                .shmem_hot_path
                .restore_network_transport(&checkpoint)
                .map_err(|source| {
                    QemuNodeError::from_channel(QemuNodeChannelPlane::ShmemHotPath, source)
                })?;
        }
        Ok(())
    }

    /// Reads one emitted frame through shared memory.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when the shared-memory output ring cannot be read.
    pub fn emit_frame(&mut self) -> Result<Option<QemuNodeEmittedFrame>, QemuNodeError> {
        self.channels.shmem_hot_path.emit_frame().map_err(|source| {
            QemuNodeError::from_channel(QemuNodeChannelPlane::ShmemHotPath, source)
        })
    }

    /// Reads the current idle state through shared memory.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when the shared-memory idle state cannot be read.
    pub fn idle_state(&mut self) -> Result<QemuNodeIdleState, QemuNodeError> {
        self.channels.shmem_hot_path.idle_state().map_err(|source| {
            QemuNodeError::from_channel(QemuNodeChannelPlane::ShmemHotPath, source)
        })
    }
}
