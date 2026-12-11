//! Engine debug-repositioning, boundary control application, and breakpoint evaluation.

use super::*;

impl<L> Engine<L> {
    pub(super) fn current_debug_attach(
        &self,
        operation: &'static str,
    ) -> Result<DebugAttachReport, SessionError> {
        self.debug_attach
            .clone()
            .ok_or(SessionError::DebugAttachRequired { operation })
    }

    pub(super) fn reject_debug_forward_without_branch(
        &self,
        command: &SessionCommand,
    ) -> Result<(), SessionError> {
        if self.debug_branch_required && command.requires_non_canonical_debug_branch() {
            return Err(SessionError::DebugNonCanonicalBranchRequired {
                operation: SessionCommandKind::from(command).operation_name(),
            });
        }
        Ok(())
    }

    pub(super) fn reposition_debug_runtime(
        &mut self,
        previous_attach: &DebugAttachReport,
        mut candidate_graph: TemporalGraph,
        goto: &mut DebugGotoReport,
    ) -> Result<DebugAttachReport, SessionError>
    where
        L: QuantumLoop,
    {
        let configuration = candidate_graph
            .checkpoint_configuration(goto.target_configuration)
            .or_else(|| candidate_graph.checkpoint_configuration(goto.target_checkpoint))
            .cloned()
            .ok_or(SessionError::Engine(EngineError::CheckpointNotRecorded {
                checkpoint: goto.target_configuration,
            }))?;
        let frontier = candidate_graph
            .checkpoint_record(goto.target_configuration)
            .or_else(|| candidate_graph.checkpoint_record(goto.target_checkpoint))
            .map_or_else(
                || {
                    let ticks = goto
                        .runtime
                        .runtime
                        .node_icounts
                        .values()
                        .map(|icount| icount.retired)
                        .min()
                        .unwrap_or_default();
                    VirtualTime { ticks }
                },
                |checkpoint| checkpoint.virtual_time,
            );
        let mut reposition = DebugRuntimeRepositionRequest::from_goto(
            configuration.clone(),
            goto,
            previous_attach.gdbstub.node.clone(),
            previous_attach.gdbstub.qemu_endpoint.clone(),
        )?;
        reposition.target_runtime = self
            .quantum_loop
            .resolve_debug_coordinate_runtime_evidence(
                &goto.target_coordinate,
                &reposition.target_runtime,
            )?;
        let landed_frontier = self.quantum_loop.resolve_debug_coordinate_frontier(
            &goto.target_coordinate,
            &reposition.target_runtime,
            frontier,
        )?;
        goto.landed_virtual_time = landed_frontier;
        let attach_request = DebugAttachRequest {
            configuration: configuration.clone(),
            node: previous_attach.gdbstub.node.clone(),
            qemu_gdbstub: previous_attach.gdbstub.qemu_endpoint.clone(),
            gdb_listen: previous_attach.gdbstub.operator_listen.clone(),
        };
        let mut refreshed = candidate_graph.debug_attach(&attach_request)?;
        let previous_coordinator_state = self.debug_coordinator.state().clone();
        let guest_run_suspended = self.suspend_guest_channel_run_for_reposition()?;
        self.debug_coordinator
            .begin_reposition(reposition.target.id());
        let evidence = match self
            .quantum_loop
            .reposition_debug_runtime(reposition.clone())
        {
            Ok(evidence) => evidence,
            Err(error) => {
                self.debug_coordinator
                    .restore_state(previous_coordinator_state);
                if let Err(resume_error) =
                    self.resume_guest_channel_run_after_failed_reposition(guest_run_suspended)
                {
                    self.close_guest_channels_for_reposition()?;
                    self.debug_coordinator.failed(format!(
                        "runtime replacement failed: {error}; guest scheduler ownership restoration also failed: {resume_error}"
                    ));
                    return Err(resume_error);
                }
                return Err(error.into());
            }
        };
        if !evidence.proves(&reposition) {
            self.debug_coordinator.failed(String::from(
                "runtime replacement returned mismatched committed-backend evidence",
            ));
            if guest_run_suspended
                || !self.guest_channels.is_empty()
                || self.pending_guest_activation.is_some()
            {
                self.close_guest_channels_for_reposition()?;
            }
            return Err(SessionError::DebugRuntimeRepositionMismatch(Box::new(
                DebugRuntimeRepositionEvidenceMismatch {
                    expected_node: reposition.node,
                    expected_previous_configuration: reposition.current_configuration,
                    expected_configuration: reposition.target.id(),
                    expected_checkpoint: reposition.target_checkpoint,
                    expected_previous_qemu_gdbstub: reposition.current_qemu_gdbstub,
                    actual_node: evidence.node,
                    actual_previous_configuration: evidence.previous_configuration,
                    actual_configuration: evidence.target_configuration,
                    actual_checkpoint: evidence.target_checkpoint,
                    actual_qemu_gdbstub: evidence.qemu_gdbstub,
                    actual_gateway_generation: evidence.gateway_generation,
                },
            )));
        }

        if let Err(error) = self.close_guest_channels_for_reposition() {
            self.debug_coordinator.failed(format!(
                "runtime replacement committed but guest-channel closure failed: {error}"
            ));
            return Err(error);
        }

        refreshed.gdbstub.qemu_endpoint = evidence.qemu_gdbstub.clone();
        goto.runtime.runtime = reposition.target_runtime.clone();
        goto.live_reposition = Some(evidence);

        self.graph = candidate_graph;
        self.configuration = configuration.clone();
        self.runtime = Some(reposition.target_runtime.clone());
        self.runtime_instantiated = true;
        self.frontier = landed_frontier;
        self.event_log_len = u64_to_usize(reposition.target_runtime.event_log.events);
        self.active_step = None;
        if matches!(self.state, EngineState::Running) {
            self.state = EngineState::Paused {
                reason: PauseReason::UserRequested,
            };
        }
        self.debug_branch_required = true;
        self.debug_event_cursor = match &goto.target_coordinate {
            DebugCoordinate::EventSequence(sequence) => Some(*sequence),
            _ => None,
        };
        self.debug_attach = Some(refreshed.clone());
        self.debug_coordinator
            .repositioned_canonical(configuration.id());
        Ok(refreshed)
    }

    pub(super) fn admit_control_operation(&mut self, kind: ControlOperationKind) {
        self.next_control_sequence = self.next_control_sequence.saturating_add(1);
        self.pending_control.push(ControlOperation {
            sequence: self.next_control_sequence,
            kind,
        });
    }

    pub(super) fn apply_control_operations_at_boundary(
        &mut self,
        kinds: Vec<ControlOperationKind>,
    ) -> Result<(), SessionError>
    where
        L: QuantumLoop,
    {
        if kinds.is_empty() {
            return Ok(());
        }
        let mut control = Vec::with_capacity(kinds.len());
        for kind in kinds {
            self.next_control_sequence = self.next_control_sequence.saturating_add(1);
            control.push(ControlOperation {
                sequence: self.next_control_sequence,
                kind,
            });
        }
        let entries = self.quantum_loop.apply_control_at_boundary(control)?;
        self.append_boundary_event_log_entries(entries)
    }

    pub(super) fn append_boundary_event_log_entries(
        &mut self,
        entries: Vec<SchedulerEventLogEntry>,
    ) -> Result<(), SessionError> {
        let current_event_log_len = usize_to_u64(self.event_log_len);
        let emitted_event_log_entries = usize_to_u64(entries.len());
        let expected_event_log_len = current_event_log_len
            .checked_add(emitted_event_log_entries)
            .ok_or(SessionError::EventLogOffsetMismatch {
                current: current_event_log_len,
                emitted: emitted_event_log_entries,
                next: current_event_log_len,
            })?;
        for (index, entry) in entries.iter().enumerate() {
            let expected_sequence = current_event_log_len.saturating_add(usize_to_u64(index));
            if entry.sequence() != expected_sequence {
                return Err(SessionError::EventLogOffsetMismatch {
                    current: current_event_log_len,
                    emitted: emitted_event_log_entries,
                    next: entry.sequence(),
                });
            }
        }
        self.event_log_len = u64_to_usize(expected_event_log_len);
        self.pending_event_log_entries.extend(entries);
        Ok(())
    }

    pub(super) fn shutdown_quantum_loop(&mut self) -> Result<(), SessionError>
    where
        L: QuantumLoop,
    {
        self.resolve_guest_introspection_for_terminal();
        let entries = self.quantum_loop.shutdown()?;
        self.append_boundary_event_log_entries(entries)
    }

    pub(super) fn validate_event_log_prefix(
        &self,
        event_log: &[SchedulerEventLogEntry],
    ) -> Result<(), SessionError> {
        let current_event_log_len = usize_to_u64(self.event_log_len);
        let expected_suffix_len = self.event_log_len.saturating_sub(self.event_log_floor);
        if event_log.len() != expected_suffix_len {
            return Err(SessionError::EventLogOffsetMismatch {
                current: current_event_log_len,
                emitted: 0,
                next: usize_to_u64(self.event_log_floor.saturating_add(event_log.len())),
            });
        }
        let floor = usize_to_u64(self.event_log_floor);
        for (index, entry) in event_log.iter().enumerate() {
            let expected_sequence = floor.saturating_add(usize_to_u64(index));
            if entry.sequence() != expected_sequence {
                return Err(SessionError::EventLogOffsetMismatch {
                    current: current_event_log_len,
                    emitted: 0,
                    next: entry.sequence(),
                });
            }
        }
        Ok(())
    }

    pub(crate) fn record_boundary_control(
        &mut self,
        command: &SessionCommand,
        scheduler_control: Option<ControlOperationKind>,
    ) {
        let event_log_sequence_before = usize_to_u64(self.event_log_len());
        self.record_boundary_control_at(command, scheduler_control, event_log_sequence_before);
    }

    pub(super) fn record_boundary_control_at(
        &mut self,
        command: &SessionCommand,
        scheduler_control: Option<ControlOperationKind>,
        event_log_sequence_before: u64,
    ) {
        let payload = SessionControlPayload::from(command);
        let scheduler_batch = if scheduler_control.is_some() {
            self.next_boundary_control_batch()
        } else {
            0
        };
        self.record_boundary_control_kind_payload_in_batch(
            SessionCommandKind::from(command),
            payload,
            scheduler_control,
            scheduler_batch,
            event_log_sequence_before,
        );
    }

    pub(super) fn record_boundary_control_kind_in_batch(
        &mut self,
        command: SessionCommandKind,
        scheduler_control: Option<ControlOperationKind>,
        scheduler_batch: u64,
        event_log_sequence_before: u64,
    ) {
        let payload =
            SessionControlPayload::from_control_or_kind(command, scheduler_control.as_ref());
        self.record_boundary_control_kind_payload_in_batch(
            command,
            payload,
            scheduler_control,
            scheduler_batch,
            event_log_sequence_before,
        );
    }

    pub(super) fn record_boundary_control_kind_payload_in_batch(
        &mut self,
        command: SessionCommandKind,
        payload: SessionControlPayload,
        scheduler_control: Option<ControlOperationKind>,
        scheduler_batch: u64,
        event_log_sequence_before: u64,
    ) {
        self.next_boundary_control_sequence = self.next_boundary_control_sequence.saturating_add(1);
        self.boundary_control_log.push(SessionControlLogEntry {
            sequence: self.next_boundary_control_sequence,
            command,
            payload,
            frontier: self.frontier,
            quanta: self.quanta,
            event_log_sequence_before,
            result: SessionControlResult::Accepted,
            scheduler_batch,
            scheduler_control,
        });
    }

    pub(super) fn next_boundary_control_batch(&mut self) -> u64 {
        self.next_boundary_control_batch = self.next_boundary_control_batch.saturating_add(1);
        self.next_boundary_control_batch
    }

    pub(crate) fn evaluate_breakpoints(
        &mut self,
        event_log_entries: &[SchedulerEventLogEntry],
        emitted_event_log_entries: usize,
    ) -> Result<(), SessionError>
    where
        L: QuantumLoop,
    {
        if matches!(self.state, EngineState::Stopped { .. }) || self.breakpoints.is_empty() {
            return Ok(());
        }

        let Some(prefix) =
            self.breakpoint_condition_prefix(event_log_entries, emitted_event_log_entries)?
        else {
            return Ok(());
        };
        let evaluations = self
            .breakpoints
            .iter()
            .map(|(id, spec, was_true)| {
                let mut pass = ConditionEvaluationPass::from_log_prefix_ref(
                    &prefix,
                    self.breakpoint_host_metadata.oracle_at(self.frontier),
                )
                .with_once_latches(self.breakpoints.once_latches(id))
                .with_white_box_policies(self.white_box_policies.clone())
                .with_resolved_code_points(self.breakpoint_host_metadata.resolved_code_points())
                .with_resolved_mem_places(self.breakpoint_host_metadata.resolved_mem_places());
                if let Some(quiescence) = self.scheduler_quiescence.clone() {
                    pass = pass.with_scheduler_quiescence(quiescence);
                }
                let is_true = pass.evaluate_assertion_condition(&spec.predicate);
                (
                    id,
                    spec.clone(),
                    was_true,
                    is_true,
                    pass.once_latches().to_vec(),
                )
            })
            .collect::<Vec<_>>();

        for (id, spec, was_true, is_true, once_latches) in evaluations {
            if is_true && !was_true {
                self.fire_breakpoint(id, &spec)?;
                if matches!(spec.policy, BreakpointPolicy::OneShot) {
                    self.breakpoints.remove(id);
                } else {
                    self.breakpoints.set_once_latches(id, once_latches);
                    self.breakpoints.set_last_truth(id, true);
                }
            } else {
                self.breakpoints.set_once_latches(id, once_latches);
                self.breakpoints.set_last_truth(id, is_true);
            }
        }

        Ok(())
    }

    pub(super) fn fire_breakpoint(
        &mut self,
        id: BreakpointId,
        spec: &BreakpointSpec,
    ) -> Result<(), SessionError>
    where
        L: QuantumLoop,
    {
        let mut scheduler_controls = Vec::new();
        match &spec.disposition {
            BreakpointDisposition::Suspend => {
                self.active_step = None;
                self.state = EngineState::Paused {
                    reason: PauseReason::Breakpoint { id },
                };
            }
            BreakpointDisposition::Trace => {}
            BreakpointDisposition::Action(action) => {
                self.apply_breakpoint_action(action, &mut scheduler_controls)?;
            }
        }

        self.next_breakpoint_firing_sequence =
            self.next_breakpoint_firing_sequence.saturating_add(1);
        self.breakpoint_firings.push(BreakpointFiring {
            sequence: self.next_breakpoint_firing_sequence,
            id,
            predicate: spec.predicate.clone(),
            disposition: spec.disposition.clone(),
            frontier: self.frontier,
            quanta: self.quanta,
            scheduler_controls,
        });
        Ok(())
    }

    pub(super) fn apply_breakpoint_action(
        &mut self,
        action: &Action,
        scheduler_controls: &mut Vec<ControlOperationKind>,
    ) -> Result<(), SessionError>
    where
        L: QuantumLoop,
    {
        let planned_controls = Self::plan_breakpoint_action(action)?;
        let (passed, violations) = breakpoint_terminal_verdict(action);
        let event_log_sequence_before = usize_to_u64(self.event_log_len());
        self.apply_control_operations_at_boundary(planned_controls.clone())?;
        let scheduler_batch = if planned_controls.is_empty() {
            0
        } else {
            self.next_boundary_control_batch()
        };
        for control in &planned_controls {
            if let Some(command) = control_operation_command_kind(control) {
                self.record_boundary_control_kind_in_batch(
                    command,
                    Some(control.clone()),
                    scheduler_batch,
                    event_log_sequence_before,
                );
            }
        }
        scheduler_controls.extend(planned_controls);
        if !violations.is_empty() {
            self.pending_control.clear();
            self.active_step = None;
            self.enter_stopped(TerminalCause::Failed(violations))?;
        } else if passed {
            self.pending_control.clear();
            self.active_step = None;
            self.enter_stopped(TerminalCause::Passed)?;
        }
        Ok(())
    }

    pub(super) fn plan_breakpoint_action(
        action: &Action,
    ) -> Result<Vec<ControlOperationKind>, SessionError> {
        Self::validate_breakpoint_action(action)?;
        Ok(Vec::new())
    }

    pub(super) fn validate_breakpoint_action(action: &Action) -> Result<(), SessionError> {
        match action {
            Action::Group(actions) => {
                for action in actions {
                    Self::validate_breakpoint_action(action)?;
                }
            }
            Action::ArmTimer { .. }
            | Action::CancelTimer { .. }
            | Action::StartNode { .. }
            | Action::StopNode { .. }
            | Action::CreateSavepoint { .. }
            | Action::Fork { .. }
            | Action::Log { .. } => {
                return Err(SessionError::UnsupportedBreakpointAction {
                    action: breakpoint_action_kind(action),
                });
            }
            Action::Pass | Action::Fail { .. } => {}
        }
        Ok(())
    }

    pub(crate) fn evaluate_formal_oracles(&mut self) -> Result<(), SessionError>
    where
        L: QuantumLoop,
    {
        let drained = self.formal_trace_sink.drain();
        if matches!(self.state, EngineState::Stopped { .. }) || self.formal_oracles.is_empty() {
            return Ok(());
        }

        let quantum_index = self.quanta;
        let coverage_fingerprint = self.configuration.id();

        let mut break_violation: Option<FormalOracleViolation> = None;
        let mut fail_closed_violation: Option<FormalOracleViolation> = None;

        for oracle in &mut self.formal_oracles {
            let subscribed = oracle_subscribed_mask(oracle.capabilities());
            let verdict = if subscribed.is_empty() {
                oracle.on_quantum_boundary(quantum_index, &drained)?
            } else {
                let filtered: Vec<crucible_engine::FormalTraceEvent> = drained
                    .iter()
                    .filter(|event| subscribed.contains(event.channel()))
                    .cloned()
                    .collect();
                oracle.on_quantum_boundary(quantum_index, &filtered)?
            };

            if let OracleStepVerdict::Violation(violation) = verdict {
                let signature = violation.to_failure_signature(coverage_fingerprint);
                self.formal_oracle_violations.push(violation.clone());
                self.formal_oracle_signatures.push(signature);

                match oracle.mode() {
                    FormalOracleMode::Observe => {}
                    FormalOracleMode::Break => {
                        break_violation = Some(violation);
                        break;
                    }
                    FormalOracleMode::FailClosed => {
                        fail_closed_violation = Some(violation);
                        break;
                    }
                }
            }
        }

        if let Some(violation) = fail_closed_violation {
            self.pending_control.clear();
            self.active_step = None;
            self.enter_stopped(TerminalCause::Failed(vec![violation.canonical_label()]))?;
        } else if let Some(violation) = break_violation {
            self.active_step = None;
            self.state = EngineState::Paused {
                reason: PauseReason::OracleViolation(Box::new(violation)),
            };
        }

        Ok(())
    }

    pub(crate) fn pending_control_len(&self) -> usize {
        self.pending_control.len()
    }

    pub(crate) fn drain_event_log_entries(&mut self) -> Vec<SchedulerEventLogEntry> {
        std::mem::take(&mut self.pending_event_log_entries)
    }

    pub(crate) fn resolve_fork_checkpoint(
        &mut self,
        from: CheckpointRef,
    ) -> Result<Checkpoint, SessionError>
    where
        L: QuantumLoop,
    {
        match from {
            CheckpointRef::Current => self.save_current_checkpoint(),
            CheckpointRef::Checkpoint(checkpoint) => self
                .graph
                .checkpoint_node(checkpoint)
                .cloned()
                .ok_or(SessionError::Engine(EngineError::CheckpointNotRecorded {
                    checkpoint,
                })),
        }
    }
}
