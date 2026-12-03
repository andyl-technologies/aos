//! Deterministic replay of recorded session control artifacts.

use super::*;

impl<L: QuantumLoop> Engine<L> {
    /// Replays deterministic scheduler-control payloads from `artifact`.
    ///
    /// The supplied temporal graph and quantum loop must represent the same
    /// deterministic model used to produce the artifact. Replay starts from the
    /// artifact's initial configuration, applies every recorded scheduler-owned
    /// control payload at its recorded quanta/frontier boundary, and advances to
    /// the final recorded quantum boundary.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::InvalidTransition`] if the initial configuration
    /// cannot be started, [`SessionError::Scheduler`] or [`SessionError::Engine`]
    /// if the replay loop cannot advance, or a control-replay mismatch error if
    /// the artifact records a control entry for a boundary not reached by replay.
    pub fn replay_control_replay_artifact(
        &mut self,
        artifact: &SessionControlReplayArtifact,
    ) -> Result<EngineSnapshot, SessionError> {
        self.replay_control_replay_artifact_inner(artifact, None)
    }

    /// Replays an operator-stopped artifact and samples its owned terminal nodes.
    ///
    /// Samples are obtained through the backend's existing fingerprint API at
    /// the original paused boundary, immediately before the final recorded Stop.
    /// The Stop and all control, event, frontier, quantum, and snapshot checks
    /// remain part of replay. Sampling never drives an additional quantum.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError`] for invalid replay state or records, an empty
    /// or repeated node list, an unpaused final boundary, backend sampling or
    /// shutdown refusal, or final snapshot divergence. A sampling refusal still
    /// executes the recorded Stop; simultaneous failures preserve both causes.
    pub fn replay_control_replay_artifact_with_terminal_fingerprints(
        &mut self,
        artifact: &SessionControlReplayArtifact,
        nodes: &[NodeId],
    ) -> Result<(EngineSnapshot, Vec<FingerprintSample>), SessionError> {
        let mut nodes = nodes.to_vec();
        nodes.sort_by(|left, right| left.name.cmp(&right.name));
        if nodes.is_empty()
            || nodes.windows(2).any(|pair| pair[0] == pair[1])
            || artifact.control_log.last().is_none_or(|entry| {
                entry.command != SessionCommandKind::Stop
                    || entry.quanta != artifact.final_snapshot.quanta
            })
            || !matches!(
                artifact.final_snapshot.state,
                EngineState::Stopped {
                    outcome: Outcome::Stopped
                }
            )
        {
            return Err(SessionError::ControlReplayRecordInvalid {
                sequence: artifact
                    .control_log
                    .last()
                    .map_or(0, |entry| entry.sequence),
                reason: String::from(
                    "terminal sampling requires unique nodes and a final operator Stop",
                ),
            });
        }

        let mut fingerprints = Vec::with_capacity(nodes.len());
        let snapshot =
            self.replay_control_replay_artifact_inner(artifact, Some((&nodes, &mut fingerprints)))?;
        Ok((snapshot, fingerprints))
    }

    pub(super) fn replay_control_replay_artifact_inner(
        &mut self,
        artifact: &SessionControlReplayArtifact,
        mut terminal_sampling: Option<(&[NodeId], &mut Vec<FingerprintSample>)>,
    ) -> Result<EngineSnapshot, SessionError> {
        if self.configuration != artifact.initial_configuration {
            return Err(SessionError::ControlReplayInitialConfigurationMismatch {
                expected: artifact.initial_configuration.id(),
                actual: self.configuration.id(),
            });
        }
        if !matches!(self.state, EngineState::Loaded)
            || self.quanta != 0
            || self.event_log_len != 0
            || !self.boundary_control_log.is_empty()
        {
            return Err(self.invalid_engine_state("replay_control_replay_artifact"));
        }
        self.validate_control_replay_records(artifact)?;

        self.apply_command(SessionCommand::Start)?;
        self.apply_command(SessionCommand::Continue)?;

        let mut log_index = 0;
        while self.quanta < artifact.final_snapshot.quanta {
            self.replay_controls_at_current_boundary(
                artifact,
                &mut log_index,
                &mut terminal_sampling,
            )?;
            let _ = self.step_quantum()?;
        }
        self.replay_controls_at_current_boundary(artifact, &mut log_index, &mut terminal_sampling)?;
        if let Some(entry) = artifact.control_log.get(log_index) {
            return Err(SessionError::ControlReplayBoundaryMismatch {
                current_quanta: self.quanta,
                recorded_quanta: entry.quanta,
            });
        }

        self.next_boundary_control_sequence = artifact
            .control_log
            .last()
            .map_or(0, |entry| entry.sequence);
        self.next_boundary_control_batch = artifact
            .control_log
            .iter()
            .map(|entry| entry.scheduler_batch)
            .max()
            .unwrap_or(0);

        let replayed = self.snapshot();
        if replayed != artifact.final_snapshot {
            return Err(SessionError::ControlReplayFinalSnapshotMismatch {
                expected: Box::new(artifact.final_snapshot.clone()),
                actual: Box::new(replayed),
            });
        }
        Ok(replayed)
    }

    pub(super) fn validate_control_replay_records(
        &self,
        artifact: &SessionControlReplayArtifact,
    ) -> Result<(), SessionError> {
        let mut previous_batch = 0;
        let mut previous_scheduler_boundary = None;
        for (index, entry) in artifact.control_log.iter().enumerate() {
            let expected_sequence = u64::try_from(index).unwrap_or(u64::MAX).saturating_add(1);
            if entry.sequence != expected_sequence {
                return Err(SessionError::ControlReplayRecordInvalid {
                    sequence: entry.sequence,
                    reason: format!(
                        "sequence must be contiguous from one; expected {expected_sequence}"
                    ),
                });
            }
            if entry.result != SessionControlResult::Accepted {
                return Err(SessionError::ControlReplayRecordInvalid {
                    sequence: entry.sequence,
                    reason: String::from("result must be accepted"),
                });
            }
            match (&entry.scheduler_control, entry.scheduler_batch) {
                (None, 0) => {
                    previous_scheduler_boundary = None;
                }
                (Some(_), batch) if batch == previous_batch => {
                    let boundary = (
                        entry.quanta,
                        entry.frontier,
                        entry.event_log_sequence_before,
                    );
                    if previous_scheduler_boundary != Some(boundary) {
                        return Err(SessionError::ControlReplayBatchMismatch {
                            sequence: entry.sequence,
                            scheduler_batch: batch,
                        });
                    }
                }
                (Some(_), batch) if batch == previous_batch.saturating_add(1) => {
                    previous_batch = batch;
                    previous_scheduler_boundary = Some((
                        entry.quanta,
                        entry.frontier,
                        entry.event_log_sequence_before,
                    ));
                }
                (None, batch) | (Some(_), batch) => {
                    return Err(SessionError::ControlReplayBatchMismatch {
                        sequence: entry.sequence,
                        scheduler_batch: batch,
                    });
                }
            }
        }
        Ok(())
    }

    pub(super) fn replay_controls_at_current_boundary(
        &mut self,
        artifact: &SessionControlReplayArtifact,
        log_index: &mut usize,
        terminal_sampling: &mut Option<(&[NodeId], &mut Vec<FingerprintSample>)>,
    ) -> Result<(), SessionError> {
        while let Some(entry) = artifact.control_log.get(*log_index) {
            if entry.quanta < self.quanta {
                return Err(SessionError::ControlReplayBoundaryMismatch {
                    current_quanta: self.quanta,
                    recorded_quanta: entry.quanta,
                });
            }
            if entry.quanta != self.quanta {
                return Ok(());
            }
            if entry.frontier != self.frontier {
                return Err(SessionError::ControlReplayFrontierMismatch {
                    current: self.frontier,
                    recorded: entry.frontier,
                });
            }
            if entry.event_log_sequence_before != usize_to_u64(self.event_log_len) {
                return Err(SessionError::ControlReplayRecordInvalid {
                    sequence: entry.sequence,
                    reason: format!(
                        "event boundary {} does not match replay event boundary {}",
                        entry.event_log_sequence_before, self.event_log_len
                    ),
                });
            }
            if entry.scheduler_control.is_none() {
                let samples = if entry.command == SessionCommandKind::Stop
                    && *log_index + 1 == artifact.control_log.len()
                    && let Some((nodes, _)) = terminal_sampling.as_ref()
                {
                    Some(self.sample_control_replay_terminal_fingerprints(nodes))
                } else {
                    None
                };
                let stopped = self.replay_non_scheduler_boundary_control(entry);
                if let Some(Err(sampling)) = samples.as_ref()
                    && let Err(shutdown) = stopped.as_ref()
                {
                    return Err(SessionError::ControlReplayTerminalSamplingCleanup {
                        sampling: Box::new(sampling.clone()),
                        shutdown: Box::new(shutdown.clone()),
                    });
                }
                stopped?;
                self.boundary_control_log.push(entry.clone());
                if let Some(samples) = samples
                    && let Some((_, fingerprints)) = terminal_sampling.as_mut()
                {
                    **fingerprints = samples?;
                }
                *log_index += 1;
                continue;
            }

            let scheduler_batch = entry.scheduler_batch;
            if scheduler_batch == 0 {
                return Err(SessionError::ControlReplayBatchMismatch {
                    sequence: entry.sequence,
                    scheduler_batch,
                });
            }
            let batch_start = *log_index;
            let mut controls = Vec::new();
            while let Some(batch_entry) = artifact.control_log.get(*log_index) {
                if batch_entry.quanta != self.quanta
                    || batch_entry.frontier != self.frontier
                    || batch_entry.scheduler_batch != scheduler_batch
                {
                    break;
                }
                let Some(control) = batch_entry.scheduler_control.clone() else {
                    return Err(SessionError::ControlReplayBatchMismatch {
                        sequence: batch_entry.sequence,
                        scheduler_batch,
                    });
                };
                controls.push(control);
                *log_index += 1;
            }
            self.apply_control_operations_at_boundary(controls)?;
            self.boundary_control_log
                .extend_from_slice(&artifact.control_log[batch_start..*log_index]);
        }
        Ok(())
    }

    pub(super) fn sample_control_replay_terminal_fingerprints(
        &mut self,
        nodes: &[NodeId],
    ) -> Result<Vec<FingerprintSample>, SessionError> {
        if !matches!(self.state, EngineState::Paused { .. }) {
            return Err(self.invalid_engine_state("sample paused replay terminal fingerprints"));
        }
        nodes
            .iter()
            .map(|node| {
                self.quantum_loop
                    .sample_fingerprint(node.clone())
                    .map_err(SessionError::from)
            })
            .collect()
    }

    pub(super) fn replay_non_scheduler_boundary_control(
        &mut self,
        entry: &SessionControlLogEntry,
    ) -> Result<(), SessionError> {
        match entry.command {
            SessionCommandKind::Pause => {
                self.active_step = None;
                self.state = EngineState::Paused {
                    reason: PauseReason::UserRequested,
                };
            }
            SessionCommandKind::Fork if matches!(self.state, EngineState::Running) => {
                self.active_step = None;
                self.state = EngineState::Paused {
                    reason: PauseReason::UserRequested,
                };
            }
            SessionCommandKind::Fork => {}
            SessionCommandKind::Continue => {
                self.active_step = None;
                self.state = EngineState::Running;
            }
            SessionCommandKind::StepQuantum => self.begin_replayed_step(StepMode::Quantum),
            SessionCommandKind::StepEvent => self.begin_replayed_step(StepMode::Event),
            SessionCommandKind::StepAssertion => self.begin_replayed_step(StepMode::Assertion),
            SessionCommandKind::StepTimer => self.begin_replayed_step(StepMode::Timer),
            SessionCommandKind::StepDuration => {
                self.begin_replayed_step(StepMode::Duration(StepMode::DEFAULT_DURATION));
            }
            SessionCommandKind::SetBreakpoint => {
                let SessionControlPayload::SetBreakpoint { spec } = &entry.payload else {
                    return Err(SessionError::ControlReplayRecordInvalid {
                        sequence: entry.sequence,
                        reason: String::from("set-breakpoint record omitted its typed payload"),
                    });
                };
                let _ = self.breakpoints.insert(spec.clone());
            }
            SessionCommandKind::RemoveBreakpoint => {
                let SessionControlPayload::RemoveBreakpoint { id } = &entry.payload else {
                    return Err(SessionError::ControlReplayRecordInvalid {
                        sequence: entry.sequence,
                        reason: String::from("remove-breakpoint record omitted its typed payload"),
                    });
                };
                if !self.breakpoints.remove(*id) {
                    return Err(SessionError::BreakpointNotFound { id: *id });
                }
            }
            SessionCommandKind::CreateSavepoint => {
                let _ = self.save_current_checkpoint()?;
            }
            SessionCommandKind::Stop => {
                self.pending_control.clear();
                self.active_step = None;
                self.enter_stopped(TerminalCause::OperatorStop)?;
            }
            SessionCommandKind::ExhaustBudget => {
                self.stop_after_budget_exhaustion()?;
            }
            SessionCommandKind::Start
            | SessionCommandKind::Query
            | SessionCommandKind::AttachGdb
            | SessionCommandKind::DebugGoto
            | SessionCommandKind::DebugReverseStep
            | SessionCommandKind::DebugReverseContinue
            | SessionCommandKind::DebugForkNonCanonical
            | SessionCommandKind::GuestIntrospection => {}
        }
        Ok(())
    }

    pub(super) fn begin_replayed_step(&mut self, mode: StepMode) {
        self.active_step = Some(ActiveStep::new(mode, self.frontier));
        self.state = EngineState::Running;
    }
}
