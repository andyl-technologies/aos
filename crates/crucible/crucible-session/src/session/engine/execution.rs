//! Engine runtime lifecycle, command dispatch, and quantum stepping.

use super::*;

impl<L: QuantumLoop> Engine<L> {
    /// Instantiates the engine runtime from its source-of-truth configuration.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::InvalidEngineState`] when the engine is not
    /// loaded. Returns [`SessionError::Engine`] when the execution model cannot
    /// instantiate the current configuration from the temporal graph.
    pub fn instantiate_runtime(&mut self) -> Result<EngineSnapshot, SessionError> {
        if !matches!(self.state, EngineState::Loaded) {
            return Err(self.invalid_engine_state("instantiate_runtime"));
        }

        let runtime = self.graph.resume(&self.configuration)?.runtime;
        let runtime = self
            .quantum_loop
            .bind_debug_runtime_evidence(&self.configuration, &runtime)?;
        self.runtime = Some(runtime);
        self.runtime_instantiated = true;
        self.state = EngineState::Paused {
            reason: PauseReason::Instantiated,
        };
        Ok(self.snapshot())
    }

    /// Drops the cached runtime while preserving the source-of-truth state.
    ///
    /// The runtime is a rebuildable cache. Evicting it must not change the
    /// engine's boundary snapshot, configuration, frontier, log length, or
    /// quantum count.
    pub fn evict_runtime_cache(&mut self) -> EngineSnapshot {
        self.runtime = None;
        self.snapshot()
    }

    /// Rebuilds the cached runtime from the source-of-truth configuration.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::InvalidEngineState`] when the runtime has not
    /// been initially instantiated. Returns [`SessionError::Engine`] when the
    /// execution model cannot instantiate the current configuration from the
    /// temporal graph.
    pub fn reinstantiate_runtime_cache(&mut self) -> Result<EngineSnapshot, SessionError> {
        if !self.runtime_instantiated {
            return Err(self.invalid_engine_state("reinstantiate_runtime_cache"));
        }

        let runtime = self.graph.resume(&self.configuration)?.runtime;
        let runtime = self
            .quantum_loop
            .bind_debug_runtime_evidence(&self.configuration, &runtime)?;
        self.runtime = Some(runtime);
        Ok(self.snapshot())
    }

    /// Drops and rebuilds the cached runtime at the current boundary.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::InvalidEngineState`] when the runtime has not
    /// been initially instantiated. Returns [`SessionError::Engine`] when the
    /// execution model cannot instantiate the current configuration from the
    /// temporal graph.
    pub fn refresh_runtime_cache(&mut self) -> Result<EngineSnapshot, SessionError> {
        if !self.runtime_instantiated {
            return Err(self.invalid_engine_state("refresh_runtime_cache"));
        }

        let runtime = self.graph.resume(&self.configuration)?.runtime;
        let runtime = self
            .quantum_loop
            .bind_debug_runtime_evidence(&self.configuration, &runtime)?;
        self.runtime = None;
        self.runtime = Some(runtime);
        Ok(self.snapshot())
    }

    /// Applies one actor-owned command at a state-machine boundary.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::InvalidTransition`] if the command is not valid
    /// in the current state. Returns [`SessionError::Engine`] or
    /// [`SessionError::Scheduler`] if the model or scheduler boundary fails.
    pub fn apply_command(&mut self, command: SessionCommand) -> Result<EngineSnapshot, SessionError>
    where
        L: QuantumLoop,
    {
        self.apply_command_with_event_log(command, &[])
    }

    /// Applies one actor-owned command with the current event-log prefix.
    ///
    /// `event_log` is used only by debugger branch-marking commands that must
    /// append visible non-canonical fork metadata to the actor-owned log.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::InvalidTransition`] if the command is not valid
    /// in the current state. Returns [`SessionError::Engine`] or
    /// [`SessionError::Scheduler`] if the model or scheduler boundary fails.
    pub fn apply_command_with_event_log(
        &mut self,
        command: SessionCommand,
        event_log: &[SchedulerEventLogEntry],
    ) -> Result<EngineSnapshot, SessionError>
    where
        L: QuantumLoop,
    {
        match &command {
            SessionCommand::Acknowledge { command, reply } => {
                let result = self.apply_command_with_event_log((**command).clone(), event_log);
                match &result {
                    Ok(_) => reply.complete(Ok(())),
                    Err(error) => reply.complete(Err(error.clone())),
                }
                result
            }
            SessionCommand::Start => {
                if matches!(self.state, EngineState::Loaded) {
                    self.instantiate_runtime()
                } else {
                    Err(self.invalid_transition(command.clone()))
                }
            }
            SessionCommand::Continue => {
                if matches!(self.state, EngineState::Paused { .. }) {
                    self.reject_debug_forward_without_branch(&command)?;
                    if self.quanta > 0 {
                        self.record_boundary_control(&command, None);
                    }
                    self.active_step = None;
                    self.state = EngineState::Running;
                    Ok(self.snapshot())
                } else {
                    Err(self.invalid_transition(command.clone()))
                }
            }
            SessionCommand::Pause => match self.state {
                EngineState::Running | EngineState::Paused { .. } => {
                    if matches!(self.state, EngineState::Running) {
                        self.record_boundary_control(&command, None);
                    }
                    self.active_step = None;
                    self.state = EngineState::Paused {
                        reason: PauseReason::UserRequested,
                    };
                    Ok(self.snapshot())
                }
                EngineState::Loaded | EngineState::Stopped { .. } => {
                    Err(self.invalid_transition(command.clone()))
                }
            },
            SessionCommand::Step { mode } => match self.state {
                EngineState::Running | EngineState::Paused { .. } => {
                    self.reject_debug_forward_without_branch(&command)?;
                    self.record_boundary_control(&command, None);
                    self.active_step = Some(ActiveStep::new(*mode, self.frontier));
                    self.state = EngineState::Running;
                    Ok(self.snapshot())
                }
                EngineState::Loaded | EngineState::Stopped { .. } => {
                    Err(self.invalid_transition(command.clone()))
                }
            },
            SessionCommand::Fork { from, reply } => match self.state {
                EngineState::Running | EngineState::Paused { .. } | EngineState::Stopped { .. } => {
                    let checkpoint = self.resolve_fork_checkpoint(*from)?;
                    if matches!(self.state, EngineState::Running) {
                        self.record_boundary_control(&command, None);
                        self.active_step = None;
                        self.state = EngineState::Paused {
                            reason: PauseReason::UserRequested,
                        };
                    }
                    let handle = SessionHandle::new(self.configuration.id(), &checkpoint);
                    reply.complete(Ok(handle));
                    Ok(self.snapshot())
                }
                EngineState::Loaded => Err(self.invalid_transition(command.clone())),
            },
            SessionCommand::SetBreakpoint { spec, reply } => match self.state {
                EngineState::Loaded | EngineState::Running | EngineState::Paused { .. } => {
                    self.reject_debug_forward_without_branch(&command)?;
                    if matches!(self.state, EngineState::Running) {
                        self.record_boundary_control(&command, None);
                    }
                    let id = self.breakpoints.insert(spec.clone());
                    reply.complete(Ok(id));
                    Ok(self.snapshot())
                }
                EngineState::Stopped { .. } => Err(self.invalid_transition(command.clone())),
            },
            SessionCommand::RemoveBreakpoint { id, reply } => match self.state {
                EngineState::Loaded | EngineState::Running | EngineState::Paused { .. } => {
                    self.reject_debug_forward_without_branch(&command)?;
                    let removed = self.breakpoints.remove(*id);
                    if !removed {
                        let error = SessionError::BreakpointNotFound { id: *id };
                        reply.complete(Err(error.clone()));
                        return Err(error);
                    }
                    if matches!(self.state, EngineState::Running) {
                        self.record_boundary_control(&command, None);
                    }
                    reply.complete(Ok(true));
                    Ok(self.snapshot())
                }
                EngineState::Stopped { .. } => Err(self.invalid_transition(command.clone())),
            },
            SessionCommand::CreateSavepoint { label, reply } => match self.state {
                EngineState::Running | EngineState::Paused { .. } => {
                    let checkpoint = self.save_current_checkpoint()?;
                    if matches!(self.state, EngineState::Running) {
                        self.record_boundary_control(&command, None);
                    }
                    reply.complete(Ok(SavepointInfo {
                        label: label.clone(),
                        configuration: self.configuration.id(),
                        checkpoint,
                    }));
                    Ok(self.snapshot())
                }
                EngineState::Loaded | EngineState::Stopped { .. } => {
                    Err(self.invalid_transition(command.clone()))
                }
            },
            SessionCommand::Stop => {
                if matches!(self.state, EngineState::Stopped { .. }) {
                    Err(self.invalid_transition(command.clone()))
                } else {
                    self.record_boundary_control(&command, None);
                    self.pending_control.clear();
                    self.active_step = None;
                    self.debug_branch_required = false;
                    self.debug_attach = None;
                    self.enter_stopped(TerminalCause::OperatorStop)?;
                    Ok(self.snapshot())
                }
            }
            SessionCommand::Teardown => {
                if matches!(self.state, EngineState::Stopped { .. }) {
                    Ok(self.snapshot())
                } else {
                    self.pending_control.clear();
                    self.active_step = None;
                    self.debug_branch_required = false;
                    self.debug_attach = None;
                    self.enter_stopped_without_checkpoint(TerminalCause::OperatorStop)?;
                    Ok(self.snapshot())
                }
            }
            SessionCommand::ExhaustBudget => {
                if matches!(self.state, EngineState::Stopped { .. }) {
                    Err(self.invalid_transition(command.clone()))
                } else {
                    self.record_boundary_control(&command, None);
                    self.debug_branch_required = false;
                    self.stop_after_budget_exhaustion()?;
                    Ok(self.snapshot())
                }
            }
            SessionCommand::Query { kind, reply } => {
                if matches!(self.state, EngineState::Running) {
                    self.admit_control_operation(ControlOperationKind::Query);
                    self.record_boundary_control(&command, Some(ControlOperationKind::Query));
                }
                let snapshot = self.snapshot();
                let result = match kind {
                    QueryKind::Snapshot => QueryResult::Snapshot(Box::new(snapshot.clone())),
                    QueryKind::BreakpointFirings => {
                        QueryResult::BreakpointFirings(self.breakpoint_firings.clone())
                    }
                    QueryKind::State => {
                        QueryResult::State(LifecycleStateKind::from(&snapshot.state))
                    }
                    QueryKind::EventLogLength => {
                        QueryResult::EventLogLength(snapshot.event_log_len)
                    }
                    QueryKind::SearchFrontier => QueryResult::SearchFrontier {
                        frontiers: self.quantum_loop.search_frontiers()?,
                        pending_branch_choices: self.quantum_loop.pending_search_branch_choices(),
                    },
                    QueryKind::ResolvedEffectTrace => {
                        QueryResult::ResolvedEffectTrace(self.quantum_loop.resolved_effect_trace()?)
                    }
                    QueryKind::ExecutionFingerprint { node } => QueryResult::ExecutionFingerprint(
                        self.quantum_loop.sample_fingerprint(node.clone())?,
                    ),
                    QueryKind::DebugOperatorEndpoint => QueryResult::DebugOperatorEndpoint(
                        self.debug_attach.as_ref().map(|attach| {
                            (
                                attach.gdbstub.node.clone(),
                                attach.gdbstub.operator_listen.clone(),
                            )
                        }),
                    ),
                };
                reply.complete(Ok(result));
                Ok(snapshot)
            }
            SessionCommand::AttachGdb {
                node,
                listen,
                debug_genesis,
                reply,
            } => match self.state {
                EngineState::Running | EngineState::Paused { .. } => {
                    let runtime = self.runtime.as_ref().ok_or_else(|| {
                        self.invalid_engine_state("bind debugger runtime evidence")
                    })?;
                    let mut candidate_graph = self.graph.clone();
                    let needs_debug_genesis = !runtime.node_blobs.contains_key(node)
                        || !runtime.node_icounts.contains_key(node);
                    let debug_runtime = if needs_debug_genesis
                        && let Some(genesis) = debug_genesis.as_deref().cloned()
                    {
                        candidate_graph = TemporalGraph::empty();
                        candidate_graph.hydrate_standalone_snapshot_from_genesis(
                            &self.configuration,
                            &genesis,
                        )?
                    } else {
                        runtime.clone()
                    };
                    let debug_runtime = self
                        .quantum_loop
                        .bind_debug_runtime_evidence(&self.configuration, &debug_runtime)?;
                    let info = self
                        .quantum_loop
                        .open_gdbstub(node.clone(), listen.clone())?;
                    let qemu_endpoint = info.qemu_endpoint.clone();
                    let operator_listen = info.operator_listen.as_str().to_owned();
                    let request = DebugAttachRequest::new(
                        self.configuration.clone(),
                        info.node,
                        qemu_endpoint,
                        operator_listen,
                    )?;
                    let attach = candidate_graph.debug_attach(&request)?;
                    self.graph = candidate_graph;
                    self.runtime = Some(debug_runtime);
                    self.debug_attach = Some(attach.clone());
                    self.debug_coordinator
                        .attached_canonical(self.configuration.id());
                    if matches!(self.state, EngineState::Running) {
                        self.active_step = None;
                        self.state = EngineState::Paused {
                            reason: PauseReason::UserRequested,
                        };
                    }
                    reply.complete(Ok(attach));
                    Ok(self.snapshot())
                }
                EngineState::Loaded | EngineState::Stopped { .. } => {
                    Err(self.invalid_transition(command.clone()))
                }
            },
            SessionCommand::DebugGoto { request, reply } => match self.state {
                EngineState::Running | EngineState::Paused { .. } => {
                    let attach = self.current_debug_attach("debug-goto")?;
                    let mut candidate_graph = self.graph.clone();
                    let mut report = candidate_graph.debug_goto(&attach, request)?;
                    let _refreshed =
                        self.reposition_debug_runtime(&attach, candidate_graph, &mut report)?;
                    reply.complete(Ok(report));
                    Ok(self.snapshot())
                }
                EngineState::Loaded | EngineState::Stopped { .. } => {
                    Err(self.invalid_transition(command.clone()))
                }
            },
            SessionCommand::DebugReverseStep { request, reply } => match self.state {
                EngineState::Running | EngineState::Paused { .. } => {
                    let attach = self.current_debug_attach("debug-reverse-step")?;
                    let mut request = request.clone();
                    if request.grain == DebugReverseStepGrain::Instruction
                        && request.current_node_icount.is_none()
                    {
                        request.current_node_icount = self
                            .quantum_loop
                            .debug_node_icount(&attach.gdbstub.node)?
                            .or_else(|| {
                                self.runtime.as_ref().and_then(|rt| {
                                    rt.node_icounts.get(&attach.gdbstub.node).copied()
                                })
                            });
                    }
                    let mut candidate_graph = self.graph.clone();
                    let mut report = candidate_graph.debug_reverse_step(&attach, &request)?;
                    let _refreshed =
                        self.reposition_debug_runtime(&attach, candidate_graph, &mut report.goto)?;
                    reply.complete(Ok(report));
                    Ok(self.snapshot())
                }
                EngineState::Loaded | EngineState::Stopped { .. } => {
                    Err(self.invalid_transition(command.clone()))
                }
            },
            SessionCommand::DebugReverseContinue { request, reply } => match self.state {
                EngineState::Running | EngineState::Paused { .. } => {
                    let attach = self.current_debug_attach("debug-reverse-continue")?;
                    let mut candidate_graph = self.graph.clone();
                    let effective_request = if request.white_box_policies.is_empty()
                        && !self.white_box_policies.is_empty()
                    {
                        request
                            .clone()
                            .with_white_box_policies(self.white_box_policies.clone())
                    } else {
                        request.clone()
                    };
                    let mut report =
                        candidate_graph.debug_reverse_continue(&attach, &effective_request)?;
                    if let Some(matched) = report.matched.as_mut() {
                        let _refreshed = self.reposition_debug_runtime(
                            &attach,
                            candidate_graph,
                            &mut matched.goto,
                        )?;
                    } else if matches!(self.state, EngineState::Running) {
                        self.graph = candidate_graph;
                        self.active_step = None;
                        self.state = EngineState::Paused {
                            reason: PauseReason::UserRequested,
                        };
                    } else {
                        self.graph = candidate_graph;
                    }
                    reply.complete(Ok(report));
                    Ok(self.snapshot())
                }
                EngineState::Loaded | EngineState::Stopped { .. } => {
                    Err(self.invalid_transition(command.clone()))
                }
            },
            SessionCommand::DebugForkNonCanonical { request, reply } => {
                match self.state {
                    EngineState::Running | EngineState::Paused { .. } => {
                        self.validate_event_log_prefix(event_log)?;
                        let attach = self.current_debug_attach("debug-fork-non-canonical")?;
                        let introspection_node =
                            request.actions.first().and_then(|action| match action {
                                DebugNonCanonicalBranchAction::GuestIntrospection { node } => {
                                    Some(node.clone())
                                }
                                _ => None,
                            });
                        if let Some(node) = introspection_node.as_ref()
                            && self.white_box_policies.get(node) != Some(&WhiteBoxPolicy::Enabled)
                        {
                            return Err(SessionError::GuestIntrospectionNotAuthorized {
                                node: node.name.clone(),
                            });
                        }
                        let mut candidate_graph = self.graph.clone();
                        let report = candidate_graph.debug_non_canonical_branch_at_sequence(
                            &attach,
                            request,
                            event_log,
                            usize_to_u64(self.event_log_len),
                        )?;
                        let entries = report
                            .event_log_with_fork_marker
                            .iter()
                            .skip(event_log.len())
                            .cloned()
                            .collect::<Vec<_>>();
                        let entries = self
                            .quantum_loop
                            .append_noncanonical_debug_event_log_entries(entries)?;
                        self.append_boundary_event_log_entries(entries)?;
                        let guest_edit = request.actions.iter().any(|action| {
                            matches!(action, DebugNonCanonicalBranchAction::GuestEdit(_))
                        });
                        self.graph = candidate_graph;
                        self.debug_branch_required = false;
                        self.debug_coordinator
                            .forked_non_canonical(self.configuration.id());
                        if guest_edit {
                            if matches!(self.state, EngineState::Running) {
                                self.active_step = None;
                                self.state = EngineState::Paused {
                                    reason: PauseReason::UserRequested,
                                };
                            }
                            // A failed gateway transition leaves an accurately marked,
                            // paused branch whose operator relay still denies writes.
                            self.quantum_loop.authorize_noncanonical_guest_write()?;
                        }
                        if let Some(node) = introspection_node {
                            self.begin_debug_guest_activation(node, report, reply.clone());
                        } else if matches!(self.state, EngineState::Running) {
                            self.active_step = None;
                            self.state = EngineState::Paused {
                                reason: PauseReason::UserRequested,
                            };
                            reply.complete(Ok(report));
                        } else {
                            reply.complete(Ok(report));
                        }
                        Ok(self.snapshot())
                    }
                    EngineState::Loaded | EngineState::Stopped { .. } => {
                        Err(self.invalid_transition(command.clone()))
                    }
                }
            }
            SessionCommand::GuestIntrospection {
                node,
                channel_id,
                request,
                reply,
            } => match self.state {
                EngineState::Running | EngineState::Paused { .. } => {
                    let response = self.handle_guest_introspection_command(
                        node,
                        *channel_id,
                        request.as_ref(),
                    )?;
                    reply.complete(Ok(response));
                    Ok(self.snapshot())
                }
                EngineState::Loaded | EngineState::Stopped { .. } => {
                    Err(self.invalid_transition(command.clone()))
                }
            },
        }
    }

    /// Advances exactly one bounded scheduler quantum.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::InvalidEngineState`] if the engine is not
    /// running. Returns [`SessionError::Scheduler`] if the quantum loop rejects
    /// the boundary request. Returns [`SessionError::EventLogOffsetRegression`]
    /// or [`SessionError::EventLogOffsetMismatch`] if the scheduler's emitted
    /// entries do not match its returned event-log offset. Returns
    /// [`SessionError::Engine`] if the resulting configuration cannot be
    /// re-instantiated.
    pub fn step_quantum(&mut self) -> Result<QuantumOutcome, SessionError> {
        if !matches!(self.state, EngineState::Running) {
            return Err(self.invalid_engine_state("step_quantum"));
        }

        let outcome = self.quantum_loop.drive_quantum(QuantumRequest {
            configuration: self.configuration.clone(),
            control: std::mem::take(&mut self.pending_control),
        })?;
        let current_event_log_len = usize_to_u64(self.event_log_len);
        let emitted_event_log_entries = usize_to_u64(outcome.event_log_entries.len());
        let expected_event_log_len = current_event_log_len
            .checked_add(emitted_event_log_entries)
            .ok_or(SessionError::EventLogOffsetMismatch {
                current: current_event_log_len,
                emitted: emitted_event_log_entries,
                next: outcome.event_log_offset.events,
            })?;
        if outcome.event_log_offset.events < current_event_log_len {
            return Err(SessionError::EventLogOffsetRegression {
                current: current_event_log_len,
                next: outcome.event_log_offset.events,
            });
        }
        if outcome.event_log_offset.events != expected_event_log_len {
            return Err(SessionError::EventLogOffsetMismatch {
                current: current_event_log_len,
                emitted: emitted_event_log_entries,
                next: outcome.event_log_offset.events,
            });
        }
        let step_completion = if let Some(step) = self.active_step.as_ref() {
            Some((
                step.mode,
                step.is_complete(&outcome, current_event_log_len)
                    .map_err(|error| SessionError::BreakpointConditionPrefix {
                        reason: error.to_string(),
                    })?,
            ))
        } else {
            None
        };
        let mut attached_runtime = self.graph.resume(&outcome.configuration)?;
        attached_runtime.runtime = self
            .quantum_loop
            .bind_debug_runtime_evidence(&outcome.configuration, &attached_runtime.runtime)?;
        let runtime = attached_runtime.runtime.clone();

        self.configuration = outcome.configuration.clone();
        self.runtime = Some(runtime.clone());
        self.runtime_instantiated = true;
        self.frontier = outcome.frontier;
        self.event_log_len = u64_to_usize(outcome.event_log_offset.events);
        self.scheduler_quiescence = outcome.scheduler_quiescence.clone();
        self.quanta = self.quanta.saturating_add(1);
        self.debug_event_cursor = None;
        if let Some(attach) = self.debug_attach.as_mut() {
            attach.configuration = self.configuration.id();
            attach.checkpoint = attached_runtime.checkpoint;
            attach.runtime = attached_runtime;
            attach.reduced_state = runtime.id;
        }
        self.pending_event_log_entries
            .extend(outcome.event_log_entries.iter().cloned());
        if let Some((mode, true)) = step_completion {
            self.state = EngineState::Paused {
                reason: PauseReason::StepComplete { mode },
            };
            self.active_step = None;
        }
        if let Some(verdict) = self.quantum_loop.terminal_verdict_for_stop() {
            self.pending_control.clear();
            self.active_step = None;
            match verdict {
                QuantumTerminalVerdict::Passed => self.enter_stopped(TerminalCause::Passed)?,
                QuantumTerminalVerdict::Failed(violations) => {
                    self.enter_stopped(TerminalCause::Failed(violations))?
                }
            }
        }

        Ok(outcome)
    }

    pub(crate) fn stop_on_continuous_quiescence(&mut self) -> Result<(), SessionError> {
        if matches!(self.state, EngineState::Running)
            && self.active_step.is_none()
            && self.breakpoints.is_empty()
            && self
                .scheduler_quiescence
                .as_ref()
                .is_some_and(SchedulerQuiescence::is_quiescent)
        {
            self.pending_control.clear();
            self.enter_stopped(TerminalCause::Passed)?;
        }
        Ok(())
    }
}
