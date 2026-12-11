//! Signal evaluator lifecycle, checkpointing, and recursive node dispatch.

use super::*;

impl<'a> SignalEvaluator<'a> {
    /// Creates an evaluator with validated declared initial state and empty history.
    ///
    /// # Errors
    ///
    /// Returns [`SignalEvaluationError`] when initial state, telemetry, or
    /// retained-history declarations exceed their hard or authored bounds.
    pub fn new(
        program: &'a SignalProgram,
        artifacts: &'a dyn SignalArtifactProvider,
        boundary: SignalBoundarySnapshot,
        resource_limits: FaultResourceLimits,
    ) -> Result<Self, SignalEvaluationError> {
        resource_limits
            .validate()
            .map_err(SignalEvaluationError::PlanResourceLimit)?;
        if boundary.telemetry.len() > HARD_SIGNAL_BOUNDARY_ITEMS {
            return Err(SignalEvaluationError::ResourceLimit);
        }
        let state = initial_states(program)?;
        for (id, value) in &state {
            let actual = encode_node_state(value)?.len();
            let declared = program
                .nodes()
                .iter()
                .find(|node| &node.id == id)
                .and_then(|node| match node.kind {
                    SignalNodeKind::Stateful { state_bytes, .. } => Some(state_bytes),
                    _ => None,
                })
                .ok_or_else(|| SignalEvaluationError::MissingState(id.clone()))?;
            if u64::try_from(actual).map_or(true, |actual| actual > declared) {
                return Err(SignalEvaluationError::StateBoundExceeded {
                    node: id.clone(),
                    actual,
                    declared,
                });
            }
        }
        let history_limits = history_limits(program);
        if history_limits
            .values()
            .try_fold(0_usize, |total, limit| total.checked_add(*limit))
            .is_none_or(|total| total > HARD_SIGNAL_HISTORY_ENTRIES)
        {
            return Err(SignalEvaluationError::ResourceLimit);
        }
        Ok(Self {
            program,
            artifacts,
            resource_limits,
            boundary,
            state,
            state_coordinates: BTreeMap::new(),
            history: BTreeMap::new(),
            history_limits,
            retained_history: 0,
            emitted_events: Vec::new(),
        })
    }

    /// Replaces the immutable start-of-boundary telemetry snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`SignalEvaluationError::ResourceLimit`] when the snapshot
    /// exceeds the compiled telemetry-item ceiling.
    pub fn set_boundary_snapshot(
        &mut self,
        boundary: SignalBoundarySnapshot,
    ) -> Result<(), SignalEvaluationError> {
        if boundary.telemetry.len() > HARD_SIGNAL_BOUNDARY_ITEMS {
            return Err(SignalEvaluationError::ResourceLimit);
        }
        self.boundary = boundary;
        Ok(())
    }

    /// Drains state-machine events emitted since the previous drain.
    #[must_use]
    pub fn take_emitted_events(&mut self) -> Vec<StatefulSignalEvent> {
        std::mem::take(&mut self.emitted_events)
    }

    /// Encodes all mutable state, retained history, delayed telemetry, and
    /// pending state-machine events into one canonical checkpoint.
    ///
    /// # Errors
    ///
    /// Returns [`SignalEvaluationError`] when a node exceeds its authored state
    /// bound, a compiled checkpoint/resource ceiling is exceeded, or a value
    /// cannot be encoded canonically.
    pub fn checkpoint(&self) -> Result<SignalEvaluatorCheckpoint, SignalEvaluationError> {
        if self.boundary.telemetry.len() > HARD_SIGNAL_BOUNDARY_ITEMS
            || self.state.len() > HARD_SIGNAL_BOUNDARY_ITEMS
            || self.state_coordinates.len() > HARD_SIGNAL_BOUNDARY_ITEMS
            || self.history.len() > HARD_SIGNAL_BOUNDARY_ITEMS
            || self.emitted_events.len() > HARD_SIGNAL_BOUNDARY_ITEMS
            || self.retained_history > HARD_SIGNAL_HISTORY_ENTRIES
        {
            return Err(SignalEvaluationError::ResourceLimit);
        }
        let mut writer = EvaluatorWriter::default();
        writer.bytes.extend_from_slice(EVALUATOR_CHECKPOINT_MAGIC);
        writer.u16(SIGNAL_EVALUATOR_VERSION);
        writer.bytes.extend_from_slice(&self.program.id().bytes);
        writer.count(self.boundary.telemetry.len())?;
        for (key, value) in &self.boundary.telemetry {
            writer.id(&key.adapter)?;
            writer.id(&key.target)?;
            writer.id(&key.field)?;
            writer.value(value)?;
        }
        writer.count(self.state.len())?;
        for (id, state) in &self.state {
            writer.id(id)?;
            let bytes = encode_node_state(state)?;
            let declared = self
                .program
                .nodes()
                .iter()
                .find(|node| &node.id == id)
                .and_then(|node| match node.kind {
                    SignalNodeKind::Stateful { state_bytes, .. } => Some(state_bytes),
                    _ => None,
                })
                .ok_or_else(|| SignalEvaluationError::MissingState(id.clone()))?;
            if u64::try_from(bytes.len()).map_or(true, |length| length > declared) {
                return Err(SignalEvaluationError::StateBoundExceeded {
                    node: id.clone(),
                    actual: bytes.len(),
                    declared,
                });
            }
            writer.blob(&bytes)?;
        }
        writer.count(self.state_coordinates.len())?;
        for (id, (coordinate, sequence)) in &self.state_coordinates {
            writer.id(id)?;
            writer.coordinate(coordinate)?;
            writer.u64(*sequence);
        }
        writer.count(self.history.len())?;
        for (id, entries) in &self.history {
            writer.id(id)?;
            writer.count(entries.len())?;
            for entry in entries {
                writer.coordinate(&entry.coordinate)?;
                writer.u64(entry.same_coordinate_sequence);
                writer.evaluated(&entry.output)?;
            }
        }
        writer.count(self.emitted_events.len())?;
        for event in &self.emitted_events {
            writer.id(&event.node)?;
            writer.id(&event.variant)?;
            writer.coordinate(&event.coordinate)?;
            writer.u64(event.same_coordinate_sequence);
        }
        let checkpoint_bytes = u64::try_from(writer.bytes.len()).map_err(|_| {
            SignalEvaluationError::PlanResourceLimit(FaultResourceLimitError::Representation {
                field: "fat_checkpoint_bytes",
                value: u64::MAX,
            })
        })?;
        self.resource_limits
            .reserve("fat_checkpoint_bytes", 0, checkpoint_bytes)
            .map_err(SignalEvaluationError::PlanResourceLimit)?;
        let content = ContentHash::from_bytes(&writer.bytes);
        Ok(SignalEvaluatorCheckpoint {
            bytes: writer.bytes,
            content,
        })
    }

    /// Restores an evaluator from canonical checkpoint bytes.
    ///
    /// # Errors
    ///
    /// Returns [`SignalEvaluationError`] when bytes are malformed,
    /// noncanonical, oversized, for another program/version, incomplete, or
    /// violate a node's type, state, history, or resource contract.
    pub fn restore(
        program: &'a SignalProgram,
        artifacts: &'a dyn SignalArtifactProvider,
        checkpoint: &SignalEvaluatorCheckpoint,
        resource_limits: FaultResourceLimits,
    ) -> Result<Self, SignalEvaluationError> {
        checkpoint.validate_for_program(program, resource_limits)?;
        decode_evaluator_checkpoint(program, artifacts, checkpoint, resource_limits)
    }

    /// Evaluates one exported output at one explicit coordinate.
    ///
    /// # Errors
    ///
    /// Returns [`SignalEvaluationError`] for a non-exported output, domain
    /// mismatch, unavailable artifact or telemetry, inactive required input,
    /// non-monotone stateful evaluation, resource exhaustion, or checked
    /// arithmetic/type failure.
    pub fn evaluate(
        &mut self,
        request: &SignalEvaluationRequest,
    ) -> Result<EvaluatedSignal, SignalEvaluationError> {
        if self.program.exported_shape(&request.output).is_none() {
            return Err(SignalEvaluationError::NotExported(request.output.clone()));
        }
        let mut memo = BTreeMap::new();
        let result = self.evaluate_node(&request.output, request, &mut memo)?;
        for ((id, coordinate, sequence), output) in memo {
            self.record_history(id, coordinate, sequence, output)?;
        }
        Ok(result)
    }

    fn evaluate_node(
        &mut self,
        id: &SignalId,
        request: &SignalEvaluationRequest,
        memo: &mut BTreeMap<(SignalId, SignalCoordinate, u64), EvaluatedSignal>,
    ) -> Result<EvaluatedSignal, SignalEvaluationError> {
        let memo_key = (
            id.clone(),
            request.coordinate.clone(),
            request.same_coordinate_sequence,
        );
        if let Some(value) = memo.get(&memo_key) {
            return Ok(value.clone());
        }
        let node = self
            .program
            .nodes()
            .iter()
            .find(|node| &node.id == id)
            .ok_or_else(|| SignalEvaluationError::MissingNode(id.clone()))?;
        if node.domain != coordinate_domain_runtime(&request.coordinate) {
            return Err(SignalEvaluationError::DomainMismatch {
                node: id.clone(),
                expected: node.domain,
                actual: coordinate_domain_runtime(&request.coordinate),
            });
        }
        let inputs = if let SignalNodeKind::Pure(PureSignalSpecification::MergeEvents {
            source_sequence_limit,
        }) = &node.kind
        {
            self.evaluate_merged_event_input(node, request, memo, *source_sequence_limit)?
        } else if matches!(
            &node.kind,
            SignalNodeKind::Pure(PureSignalSpecification::FieldSample)
                | SignalNodeKind::Pure(PureSignalSpecification::ZoneContains { .. })
        ) {
            self.evaluate_spatial_inputs(node, request, memo)?
        } else {
            let mut inputs = Vec::with_capacity(node.inputs.len());
            for input in &node.inputs {
                inputs.push(self.evaluate_node(input, request, memo)?);
            }
            inputs
        };
        let output = match &node.kind {
            SignalNodeKind::Constant { value } => EvaluatedSignal::Value(value.clone()),
            SignalNodeKind::Source(source) => {
                self.evaluate_source(node, source, request, &inputs)?
            }
            SignalNodeKind::Pure(specification) => {
                self.evaluate_pure(node, specification, request, &inputs)?
            }
            SignalNodeKind::Stateful { specification, .. } => {
                self.evaluate_stateful(node, specification, request, &inputs)?
            }
        };
        validate_evaluated_shape(node, &output)?;
        memo.insert(memo_key, output.clone());
        Ok(output)
    }

    fn evaluate_merged_event_input(
        &mut self,
        node: &SignalNode,
        request: &SignalEvaluationRequest,
        memo: &mut BTreeMap<(SignalId, SignalCoordinate, u64), EvaluatedSignal>,
        source_sequence_limit: u64,
    ) -> Result<Vec<EvaluatedSignal>, SignalEvaluationError> {
        let source_index = request.same_coordinate_sequence / source_sequence_limit;
        let Some(source) = usize::try_from(source_index)
            .ok()
            .and_then(|index| node.inputs.get(index))
        else {
            return Ok(vec![EvaluatedSignal::Inactive]);
        };
        let mut local_request = request.clone();
        local_request.same_coordinate_sequence =
            request.same_coordinate_sequence % source_sequence_limit;
        Ok(vec![self.evaluate_node(source, &local_request, memo)?])
    }

    fn evaluate_spatial_inputs(
        &mut self,
        node: &SignalNode,
        request: &SignalEvaluationRequest,
        memo: &mut BTreeMap<(SignalId, SignalCoordinate, u64), EvaluatedSignal>,
    ) -> Result<Vec<EvaluatedSignal>, SignalEvaluationError> {
        let (field_id, position_id) = match &node.kind {
            SignalNodeKind::Pure(PureSignalSpecification::FieldSample) => {
                (&node.inputs[0], &node.inputs[1])
            }
            SignalNodeKind::Pure(PureSignalSpecification::ZoneContains { .. }) => {
                (&node.inputs[1], &node.inputs[0])
            }
            _ => return Err(SignalEvaluationError::InvalidOperator),
        };
        let position = self.evaluate_node(position_id, request, memo)?;
        let [x_mm, y_mm, z_mm] = position_vector(position.value()?)?;
        let field = self
            .program
            .nodes()
            .iter()
            .find(|candidate| &candidate.id == field_id)
            .ok_or_else(|| SignalEvaluationError::MissingNode(field_id.clone()))?;
        let frame = spatial_frame(field)?;
        let mut spatial_request = request.clone();
        spatial_request.coordinate = SignalCoordinate::Spatial {
            frame,
            x_mm,
            y_mm,
            z_mm,
            yaw_mdeg: 0,
            pitch_mdeg: 0,
            roll_mdeg: 0,
        };
        let sampled = self.evaluate_node(field_id, &spatial_request, memo)?;
        Ok(match &node.kind {
            SignalNodeKind::Pure(PureSignalSpecification::FieldSample) => {
                vec![sampled, position]
            }
            _ => vec![sampled, position],
        })
    }

    fn record_history(
        &mut self,
        id: SignalId,
        coordinate: SignalCoordinate,
        same_coordinate_sequence: u64,
        output: EvaluatedSignal,
    ) -> Result<(), SignalEvaluationError> {
        let Some(limit) = self.history_limits.get(&id).copied() else {
            return Ok(());
        };
        let entries = self.history.entry(id).or_default();
        if let Some(last) = entries.back() {
            if (&coordinate, same_coordinate_sequence)
                < (&last.coordinate, last.same_coordinate_sequence)
            {
                return Err(SignalEvaluationError::NonMonotoneEvaluation);
            }
            if coordinate == last.coordinate
                && same_coordinate_sequence == last.same_coordinate_sequence
            {
                if output != last.output {
                    return Err(SignalEvaluationError::NonDeterministicRepeat);
                }
                return Ok(());
            }
        }
        if entries.len() == limit {
            entries.pop_front();
            self.retained_history = self.retained_history.saturating_sub(1);
        }
        if self.retained_history == HARD_SIGNAL_HISTORY_ENTRIES {
            return Err(SignalEvaluationError::ResourceLimit);
        }
        entries.push_back(HistoryEntry {
            coordinate,
            same_coordinate_sequence,
            output,
        });
        self.retained_history += 1;
        Ok(())
    }
}
