//! Focused binding runtime implementation responsibilities.

use super::evaluation::EvaluateMatchingRequest;
use super::*;

impl<'a> FaultBindingRuntime<'a> {
    /// Attaches an observational [`FormalEventSink`](crate::formal_trace::FormalEventSink)
    /// to this binding runtime for zero-perturbation `FAULT_SIGNAL` 2PC tracing.
    #[must_use]
    pub fn with_formal_sink(mut self, sink: Arc<dyn crate::formal_trace::FormalEventSink>) -> Self {
        self.set_formal_sink(Some(sink));
        self
    }

    /// Replaces or clears the observational [`FormalEventSink`](crate::formal_trace::FormalEventSink)
    /// attached to this binding runtime.
    pub fn set_formal_sink(&mut self, sink: Option<Arc<dyn crate::formal_trace::FormalEventSink>>) {
        self.formal_sink.set(sink);
    }

    pub(super) fn collect_binding_action_counts(
        &self,
        actions: &[ResolvedBindingAction],
    ) -> Vec<(String, usize)> {
        if !self
            .formal_sink
            .is_enabled(crate::formal_trace::TraceChannel::FAULT_SIGNAL)
        {
            return Vec::new();
        }
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for action in actions {
            *counts.entry(action.binding.as_str()).or_insert(0) += 1;
        }
        counts
            .into_iter()
            .map(|(binding, count)| (binding.to_owned(), count))
            .collect()
    }

    pub(super) fn emit_binding_2pc_transition(
        &self,
        binding_id: &str,
        phase: &'static str,
        effect_count: usize,
        poisoned: bool,
    ) {
        self.formal_sink
            .emit(crate::formal_trace::TraceChannel::FAULT_SIGNAL, || {
                crate::formal_trace::FormalTraceEvent::FaultBinding2pcTransition {
                    binding_id: binding_id.to_owned(),
                    phase: phase.to_owned(),
                    effect_count,
                    poisoned,
                }
            });
    }

    pub(super) fn emit_batch_2pc_transition(
        &self,
        counts: &[(String, usize)],
        phase: &'static str,
        poisoned: bool,
    ) {
        if !self
            .formal_sink
            .is_enabled(crate::formal_trace::TraceChannel::FAULT_SIGNAL)
        {
            return;
        }
        for (binding_id, effect_count) in counts {
            self.emit_binding_2pc_transition(binding_id, phase, *effect_count, poisoned);
        }
    }

    pub(crate) fn next_wakeup_after(&self, now: u64) -> Result<Option<u64>, BindingRuntimeError> {
        let mut next: Option<u64> = None;
        for binding in &self.bindings {
            let candidate = match binding.sampling() {
                BindingSampling::CadenceNanos(cadence) => cadence
                    .get()
                    .checked_mul(SIM_TICKS_PER_NS)
                    .and_then(|cadence_ticks| {
                        now.checked_div(cadence_ticks).map(|q| (q, cadence_ticks))
                    })
                    .and_then(|(quotient, cadence_ticks)| {
                        quotient.checked_add(1)?.checked_mul(cadence_ticks)
                    }),
                _ => match (binding.mapping(), self.states.get(binding.id())) {
                    (
                        BindingMapping::Threshold {
                            residence_nanos: 1..,
                            ..
                        },
                        Some(BindingRuntimeState {
                            pending_since_ticks: Some(since),
                            ..
                        }),
                    ) => {
                        let BindingMapping::Threshold {
                            residence_nanos, ..
                        } = binding.mapping()
                        else {
                            return Err(BindingRuntimeError::WakeupOverflow);
                        };
                        residence_nanos
                            .checked_mul(SIM_TICKS_PER_NS)
                            .and_then(|duration_ticks| since.checked_add(duration_ticks))
                    }
                    _ => None,
                },
            };
            if let Some(candidate) = candidate {
                if candidate <= now {
                    continue;
                }
                next = Some(next.map_or(candidate, |current| current.min(candidate)));
            } else if matches!(binding.sampling(), BindingSampling::CadenceNanos(_)) {
                return Err(BindingRuntimeError::WakeupOverflow);
            }
        }
        // Event bindings need their own rendezvous even when no VM is running.
        // Storage recovery references alone do not include the input that can
        // boot a powered-off node or otherwise change host-owned state.
        let mut event_signals = self.referenced_event_signals()?;
        for binding in &self.bindings {
            if matches!(
                binding.sampling(),
                BindingSampling::AtEvent(BindingEventParent::VirtualTime)
            ) {
                event_signals.extend(binding.signals().iter().cloned());
            }
        }
        for signal in event_signals {
            let mut pending = vec![signal];
            let mut visited = BTreeSet::new();
            while let Some(node_id) = pending.pop() {
                if !visited.insert(node_id.clone()) {
                    continue;
                }
                let node = self
                    .program
                    .nodes()
                    .iter()
                    .find(|node| node.id == node_id)
                    .ok_or_else(|| BindingRuntimeError::MissingSignal(node_id.clone()))?;
                if let SignalNodeKind::Source(SignalSourceSpecification::EventSequence { events }) =
                    &node.kind
                {
                    for event in events {
                        let SignalCoordinate::Event { parent, .. } = &event.coordinate else {
                            continue;
                        };
                        let SignalCoordinate::VirtualTime { ticks } = parent.as_ref() else {
                            continue;
                        };
                        if *ticks > now {
                            next = Some(next.map_or(*ticks, |current| current.min(*ticks)));
                            break;
                        }
                    }
                }
                pending.extend(node.inputs.iter().cloned());
            }
        }
        Ok(next)
    }

    /// Samples every due boundary/change/cadence binding.
    ///
    /// # Errors
    ///
    /// Returns [`BindingRuntimeError`] if signal evaluation, mapping, state
    /// transition, target resolution, or active-table mutation fails.
    pub fn evaluate_boundary(
        &mut self,
        coordinate: FaultCoordinate,
        same_coordinate_sequence: u64,
        sink: &mut dyn FaultActionSink,
    ) -> Result<BindingEvaluation, BindingRuntimeError> {
        self.evaluate_matching(EvaluateMatchingRequest {
            coordinate,
            same_coordinate_sequence,
            opportunity: None,
            sink,
            replay: None,
            recorded: None,
            verify_replay_outcomes: true,
        })
    }

    pub(crate) fn evaluate_boundary_traced(
        &mut self,
        coordinate: FaultCoordinate,
        same_coordinate_sequence: u64,
        sink: &mut dyn FaultActionSink,
        replay: Option<&mut ResolvedEffectTrace>,
        recorded: &mut Vec<ResolvedReplayWorkItem>,
    ) -> Result<BindingEvaluation, BindingRuntimeError> {
        self.evaluate_matching(EvaluateMatchingRequest {
            coordinate,
            same_coordinate_sequence,
            opportunity: None,
            sink,
            replay,
            recorded: Some(recorded),
            verify_replay_outcomes: true,
        })
    }

    /// Samples every matching opportunity binding at one exact adapter phase.
    ///
    /// # Errors
    ///
    /// Returns [`BindingRuntimeError`] under the same conditions as
    /// [`Self::evaluate_boundary`], or if opportunity context is inconsistent.
    pub fn evaluate_opportunity(
        &mut self,
        opportunity: &FaultOpportunity,
        same_coordinate_sequence: u64,
        sink: &mut dyn FaultActionSink,
    ) -> Result<BindingEvaluation, BindingRuntimeError> {
        self.evaluate_matching(EvaluateMatchingRequest {
            coordinate: opportunity.coordinate(),
            same_coordinate_sequence,
            opportunity: Some(opportunity),
            sink,
            replay: None,
            recorded: None,
            verify_replay_outcomes: true,
        })
    }

    pub(crate) fn evaluate_opportunity_traced(
        &mut self,
        opportunity: &FaultOpportunity,
        same_coordinate_sequence: u64,
        sink: &mut dyn FaultActionSink,
        replay: Option<&mut ResolvedEffectTrace>,
        recorded: &mut Vec<ResolvedReplayWorkItem>,
    ) -> Result<BindingEvaluation, BindingRuntimeError> {
        self.evaluate_matching(EvaluateMatchingRequest {
            coordinate: opportunity.coordinate(),
            same_coordinate_sequence,
            opportunity: Some(opportunity),
            sink,
            replay,
            recorded: Some(recorded),
            verify_replay_outcomes: true,
        })
    }

    pub(crate) fn preview_boundary_traced(
        &mut self,
        coordinate: FaultCoordinate,
        same_coordinate_sequence: u64,
        sink: &mut dyn FaultActionSink,
        replay: Option<&mut ResolvedEffectTrace>,
    ) -> Result<BindingEvaluation, BindingRuntimeError> {
        self.evaluate_matching(EvaluateMatchingRequest {
            coordinate,
            same_coordinate_sequence,
            opportunity: None,
            sink,
            replay,
            recorded: None,
            verify_replay_outcomes: false,
        })
    }

    pub(crate) fn preview_opportunity_traced(
        &mut self,
        opportunity: &FaultOpportunity,
        same_coordinate_sequence: u64,
        sink: &mut dyn FaultActionSink,
        replay: Option<&mut ResolvedEffectTrace>,
    ) -> Result<BindingEvaluation, BindingRuntimeError> {
        self.evaluate_matching(EvaluateMatchingRequest {
            coordinate: opportunity.coordinate(),
            same_coordinate_sequence,
            opportunity: Some(opportunity),
            sink,
            replay,
            recorded: None,
            verify_replay_outcomes: false,
        })
    }

    /// Returns the canonical active contribution table.
    #[must_use]
    pub const fn active(&self) -> &ActiveContributionTable {
        &self.active
    }

    /// Returns per-binding mapping and transition state.
    #[must_use]
    pub const fn states(&self) -> &BTreeMap<FaultObjectId, BindingRuntimeState> {
        &self.states
    }

    /// Returns total committed fault fires summed across all bindings on this path.
    #[must_use]
    pub const fn total_fires_committed(&self) -> u64 {
        self.total_fires_committed
    }

    /// Returns the optional plan-wide per-path fault-fire cap.
    #[must_use]
    pub const fn max_total_fault_fires_per_path(&self) -> Option<PositiveU64> {
        self.max_total_fault_fires_per_path
    }

    /// Encodes the complete evaluator continuation.
    ///
    /// # Errors
    ///
    /// Returns [`BindingRuntimeError`] when the runtime is poisoned or evaluator
    /// state exceeds a bound.
    pub fn evaluator_checkpoint(&self) -> Result<SignalEvaluatorCheckpoint, BindingRuntimeError> {
        self.ensure_usable()?;
        self.evaluator
            .checkpoint()
            .map_err(BindingRuntimeError::Evaluation)
    }

    /// Captures every mutable bridge state item required for fat resume.
    ///
    /// # Errors
    ///
    /// Returns [`BindingRuntimeError`] if evaluator state cannot be encoded.
    pub fn checkpoint(&self) -> Result<BindingRuntimeCheckpoint, BindingRuntimeError> {
        self.ensure_usable()?;
        Ok(BindingRuntimeCheckpoint {
            semantic_version: FAULT_RUNTIME_STATE_VERSION,
            signal_program: self.program.id(),
            scenario_seed: self.scenario_seed,
            resource_limits: self.resource_limits,
            evaluator: self.evaluator_checkpoint()?,
            bindings: self.states.clone(),
            binding_contracts: self.bindings.clone(),
            active: self.active.clone(),
            dynamic_membership: self.dynamic_membership.clone(),
            consumed_opportunities: self.consumed_opportunities.clone(),
            search_overrides: self.search_overrides.clone(),
            consumed_search_overrides: self.consumed_search_overrides.clone(),
            scheduler_cursor: self.scheduler_cursor,
            boundary_completed_cursor: self.boundary_completed_cursor,
            total_fires_committed: self.total_fires_committed,
            max_total_fault_fires_per_path: self.max_total_fault_fires_per_path,
        })
    }

    /// Verifies that locked replay consumed every supplied search override once.
    ///
    /// # Errors
    ///
    /// Returns [`BindingRuntimeError::UnusedSearchOverride`] if any override was
    /// never reached by this execution.
    pub fn verify_search_overrides_consumed(&self) -> Result<(), BindingRuntimeError> {
        if self
            .search_overrides
            .keys()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
            == self.consumed_search_overrides
        {
            Ok(())
        } else {
            Err(BindingRuntimeError::UnusedSearchOverride)
        }
    }

    /// Restores a complete, authenticated binding-runtime continuation.
    ///
    /// # Errors
    ///
    /// Returns [`BindingRuntimeError`] if program/binding identity, evaluator
    /// bytes, mapping state, active contributions, dynamic membership, or
    /// opportunity continuation is incomplete or inconsistent.
    pub fn restore(
        program: &'a SignalProgram,
        mut bindings: Vec<FaultBinding>,
        artifacts: &'a dyn SignalArtifactProvider,
        scenario_seed: ContentHash,
        resource_limits: FaultResourceLimits,
        checkpoint: &BindingRuntimeCheckpoint,
    ) -> Result<Self, BindingRuntimeError> {
        bindings.sort_by(|left, right| left.id().cmp(right.id()));
        validate_binding_checkpoint(
            program,
            &bindings,
            scenario_seed,
            resource_limits,
            checkpoint,
        )?;
        Ok(Self {
            program,
            bindings,
            evaluator: SignalEvaluator::restore(
                program,
                artifacts,
                &checkpoint.evaluator,
                resource_limits,
            )
            .map_err(BindingRuntimeError::Evaluation)?,
            artifacts,
            scenario_seed: checkpoint.scenario_seed,
            resource_limits,
            states: checkpoint.bindings.clone(),
            active: checkpoint.active.clone(),
            dynamic_membership: checkpoint.dynamic_membership.clone(),
            consumed_opportunities: checkpoint.consumed_opportunities.clone(),
            search_overrides: checkpoint.search_overrides.clone(),
            consumed_search_overrides: checkpoint.consumed_search_overrides.clone(),
            scheduler_cursor: checkpoint.scheduler_cursor,
            boundary_completed_cursor: checkpoint.boundary_completed_cursor,
            total_fires_committed: checkpoint.total_fires_committed,
            max_total_fault_fires_per_path: checkpoint.max_total_fault_fires_per_path,
            poisoned: false,
            formal_sink: crate::formal_trace::FormalSinkSlot::none(),
        })
    }
}
