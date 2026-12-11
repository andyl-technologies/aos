//! Transactional step evaluation, checkpoint capacity preflight, and wire encoders.

use std::sync::OnceLock;

use serde::Serialize;
use serde::ser::{SerializeSeq, Serializer};

use super::checkpoint_size::{MeasuredCborBytes, effective_checkpoint_limit, measure_cbor_bytes};
use super::*;

impl OwnedFaultExecutionRuntime {
    pub(super) fn evaluate_with_backend<B>(
        &mut self,
        coordinate: FaultCoordinate,
        same_coordinate_sequence: u64,
        opportunity: Option<&FaultOpportunity>,
        backend: &mut B,
    ) -> Result<BindingEvaluation, FaultExecutionError>
    where
        B: FaultActionSink,
    {
        self.preflight_checkpoint_capacity(coordinate, same_coordinate_sequence, opportunity)?;

        let program = sole_program(&self.plan)?;
        let limits = self.plan.resource_limits();
        let effective_max = effective_checkpoint_limit(limits);
        let Some(live_adapters) = self.state.adapters.as_ref() else {
            return Err(FaultExecutionError::Poisoned);
        };
        // Clone the small active-contribution tables so any failed or terminal
        // backend transaction leaves `self.state.adapters` untouched.
        let staged_adapters = live_adapters.clone();
        let binding_runtime = FaultBindingRuntime::restore(
            program,
            self.state.bindings.clone(),
            self.artifacts.as_ref(),
            self.scenario_seed,
            limits,
            &self.state.binding_runtime,
        )?;

        let recorded_before_len = self.state.recorded_work_items.len();
        let replay_cursor_before = self.state.replay.as_ref().map(|trace| trace.cursor);
        let recorded_work_items =
            std::mem::take(Arc::make_mut(&mut self.state.recorded_work_items));
        let replay = self.state.replay.take();

        let mut runtime = FaultExecutionRuntime::from_live_components(
            self.plan.id(),
            limits,
            program,
            self.state.bindings.clone(),
            self.scenario_seed,
            binding_runtime,
            staged_adapters,
            replay,
            recorded_work_items,
            BTreeSet::new(),
            self.state.branch_parent,
            self.formal_sink.clone(),
            self.mirror_action_seq,
        );

        let evaluation_result = match opportunity {
            Some(opportunity) => runtime.evaluate_opportunity_with_backend(
                opportunity,
                same_coordinate_sequence,
                backend,
            ),
            None => runtime.evaluate_boundary_with_backend(
                coordinate,
                same_coordinate_sequence,
                backend,
            ),
        };
        self.mirror_action_seq = runtime.mirror_action_seq;

        // Return moved collections immediately before branching so every Ok and
        // Err path retains ownership of the history and replay trace.
        *Arc::make_mut(&mut self.state.recorded_work_items) = runtime.recorded_work_items;
        self.state.replay = runtime.replay;

        let evaluation = match evaluation_result {
            Ok(evaluation) => evaluation,
            Err(error) => {
                self.rollback_staged_history(recorded_before_len, replay_cursor_before);
                if terminal_execution_error(&error) {
                    self.poison();
                }
                return Err(error);
            }
        };

        let commit_result = self.stage_post_commit_state(
            &runtime.binding_runtime,
            runtime.adapters,
            &evaluation,
            recorded_before_len,
            effective_max,
        );
        let committed = match commit_result {
            Ok(committed) => committed,
            Err(error) => {
                self.rollback_staged_history(recorded_before_len, replay_cursor_before);
                self.poison();
                return Err(error);
            }
        };

        // Infallible state commit.
        self.state.binding_runtime = committed.binding_runtime;
        self.state.adapters = Some(committed.adapters);
        if let Some(adapter_checkpoints) = committed.adapter_checkpoints {
            self.state.adapter_checkpoints = adapter_checkpoints;
        }
        self.checkpoint_size = committed.checkpoint_size;
        self.recorded_effect_count = committed.recorded_effect_count;
        self.cached_checkpoint = OnceLock::new();
        Ok(evaluation)
    }

    fn stage_post_commit_state(
        &self,
        binding_runtime: &FaultBindingRuntime<'_>,
        adapters: TransactionalFaultAdapters,
        evaluation: &BindingEvaluation,
        recorded_before_len: usize,
        effective_max: u64,
    ) -> Result<CommittedStep, FaultExecutionError> {
        let next_binding_runtime = binding_runtime.checkpoint()?;
        let next_adapter_checkpoints = if evaluation.actions.is_empty() {
            // An empty action batch never mutates any of the three adapters.
            None
        } else {
            Some(adapters.checkpoints()?)
        };

        let next_binding_bytes = match measure_cbor_bytes(&next_binding_runtime, effective_max)? {
            MeasuredCborBytes::Exact(bytes) => bytes,
            MeasuredCborBytes::Exceeded => {
                return Err(self
                    .exact_checkpoint_limit_error(next_binding_runtime, next_adapter_checkpoints)
                    .into());
            }
        };

        let next_adapters_bytes = match next_adapter_checkpoints.as_ref() {
            Some(checkpoints) => match measure_cbor_bytes(checkpoints, effective_max)? {
                MeasuredCborBytes::Exact(bytes) => bytes,
                MeasuredCborBytes::Exceeded => {
                    return Err(self
                        .exact_checkpoint_limit_error(
                            next_binding_runtime,
                            next_adapter_checkpoints,
                        )
                        .into());
                }
            },
            None => self.checkpoint_size.adapters_bytes,
        };

        let appended = self
            .state
            .recorded_work_items
            .get(recorded_before_len..)
            .unwrap_or(&[]);
        let mut appended_bytes = 0_u64;
        for item in appended {
            let item_bytes = match measure_cbor_bytes(item, effective_max)? {
                MeasuredCborBytes::Exact(bytes) => bytes,
                MeasuredCborBytes::Exceeded => {
                    return Err(self
                        .exact_checkpoint_limit_error(
                            next_binding_runtime,
                            next_adapter_checkpoints,
                        )
                        .into());
                }
            };
            appended_bytes = appended_bytes
                .checked_add(item_bytes)
                .ok_or(FaultRuntimeError::CountOverflow("fat_checkpoint_bytes"))?;
        }

        let next_checkpoint_size = self.checkpoint_size.advance(
            next_binding_bytes,
            next_adapters_bytes,
            self.state.replay.as_ref().map(|trace| trace.cursor),
            self.state.recorded_work_items.len(),
            appended_bytes,
        )?;
        if next_checkpoint_size.total_bytes()? > effective_max {
            return Err(self
                .exact_checkpoint_limit_error(next_binding_runtime, next_adapter_checkpoints)
                .into());
        }

        let next_recorded_effect_count = appended
            .iter()
            .try_fold(self.recorded_effect_count, |total, item| {
                count_new_records(total, Some(item))
            })?;

        Ok(CommittedStep {
            binding_runtime: next_binding_runtime,
            adapters,
            adapter_checkpoints: next_adapter_checkpoints,
            checkpoint_size: next_checkpoint_size,
            recorded_effect_count: next_recorded_effect_count,
        })
    }

    fn preflight_checkpoint_capacity(
        &mut self,
        coordinate: FaultCoordinate,
        same_coordinate_sequence: u64,
        opportunity: Option<&FaultOpportunity>,
    ) -> Result<(), FaultExecutionError> {
        if self.state.poisoned {
            return Err(FaultExecutionError::Poisoned);
        }
        let Some(live_adapters) = self.state.adapters.as_ref() else {
            return Err(FaultExecutionError::Poisoned);
        };
        let program = sole_program(&self.plan)?;
        let limits = self.plan.resource_limits();
        let binding_runtime = FaultBindingRuntime::restore(
            program,
            self.state.bindings.clone(),
            self.artifacts.as_ref(),
            self.scenario_seed,
            limits,
            &self.state.binding_runtime,
        )?;
        let replay_cursor_before = self.state.replay.as_ref().map(|trace| trace.cursor);
        let replay = self.state.replay.take();
        let mut runtime = FaultExecutionRuntime::from_live_components(
            self.plan.id(),
            limits,
            program,
            self.state.bindings.clone(),
            self.scenario_seed,
            binding_runtime,
            live_adapters.clone(),
            replay,
            Vec::new(),
            BTreeSet::new(),
            self.state.branch_parent,
            crate::formal_trace::FormalSinkSlot::none(),
            0,
        );

        let preview_result = match opportunity {
            Some(opportunity) => runtime.preview_opportunity(opportunity, same_coordinate_sequence),
            None => runtime.preview_boundary(coordinate, same_coordinate_sequence),
        };
        // Preview never mutates replay; restore ownership and cursor unconditionally.
        self.state.replay = runtime.replay.take();
        if let (Some(trace), Some(cursor)) = (self.state.replay.as_mut(), replay_cursor_before) {
            trace.cursor = cursor;
        }
        let evaluation = preview_result?;
        let candidate_binding_runtime = runtime.binding_runtime.checkpoint()?;
        let candidate_adapters_opt = if evaluation.actions.is_empty() {
            None
        } else {
            Some(runtime.adapters.checkpoints()?)
        };
        drop(runtime);

        let effective_max = effective_checkpoint_limit(limits);

        let committed = self
            .recorded_effect_count
            .checked_add(self.external_effect_count)
            .ok_or(FaultRuntimeError::CountOverflow("resolved_effect_records"))?;
        let requested = u64::try_from(evaluation.actions.len())
            .map_err(|_| FaultRuntimeError::CountOverflow("resolved_effect_records"))?;
        limits
            .reserve("resolved_effect_records", committed, requested)
            .map_err(FaultRuntimeError::ResourceLimit)?;

        let work_items = u64::try_from(self.state.recorded_work_items.len())
            .map_err(|_| FaultRuntimeError::CountOverflow("thin_replay_events"))?;
        limits
            .reserve("thin_replay_events", work_items, 1)
            .map_err(FaultRuntimeError::ResourceLimit)?;
        limits
            .reserve(
                "resolved_effect_records",
                self.recorded_effect_count,
                requested,
            )
            .map_err(FaultRuntimeError::ResourceLimit)?;
        if evaluation
            .actions
            .iter()
            .any(|action| action.opportunity != opportunity.map(FaultOpportunity::id))
        {
            return Err(FaultRuntimeError::InvalidReplayTrace.into());
        }

        let candidate_binding_bytes =
            match measure_cbor_bytes(&candidate_binding_runtime, effective_max)? {
                MeasuredCborBytes::Exact(bytes) => bytes,
                MeasuredCborBytes::Exceeded => {
                    return Err(self
                        .exact_checkpoint_limit_error(
                            candidate_binding_runtime,
                            candidate_adapters_opt,
                        )
                        .into());
                }
            };
        let candidate_adapters_bytes = match candidate_adapters_opt.as_ref() {
            Some(adapters) => match measure_cbor_bytes(adapters, effective_max)? {
                MeasuredCborBytes::Exact(bytes) => bytes,
                MeasuredCborBytes::Exceeded => {
                    return Err(self
                        .exact_checkpoint_limit_error(
                            candidate_binding_runtime,
                            candidate_adapters_opt,
                        )
                        .into());
                }
            },
            None => self.checkpoint_size.adapters_bytes,
        };

        let candidate_total = self
            .checkpoint_size
            .projected_with_updated_state(candidate_binding_bytes, candidate_adapters_bytes)?;
        if candidate_total > effective_max {
            return Err(self
                .exact_checkpoint_limit_error(candidate_binding_runtime, candidate_adapters_opt)
                .into());
        }

        let derivation = ContentHash::from_bytes(b"checkpoint-capacity-preflight-derivation");
        let precondition = ContentHash::from_bytes(b"checkpoint-capacity-preflight-before");
        let evidence = ContentHash::from_bytes(b"checkpoint-capacity-preflight-evidence");
        let preflight_item = PreflightWorkItem {
            coordinate,
            same_coordinate_sequence,
            opportunity,
            derivation_fingerprint: derivation,
            actions: &evaluation.actions,
            precondition_digest: precondition,
            evidence_digest: evidence,
        };
        let preflight_item_bytes = match measure_cbor_bytes(&preflight_item, effective_max)? {
            MeasuredCborBytes::Exact(bytes) => bytes,
            MeasuredCborBytes::Exceeded => {
                return self.exact_preflight_limit_error(
                    candidate_binding_runtime,
                    candidate_adapters_opt,
                    &preflight_item,
                );
            }
        };

        let projected_total = self.checkpoint_size.projected_with_appended_work_item(
            candidate_binding_bytes,
            candidate_adapters_bytes,
            preflight_item_bytes,
        )?;
        if projected_total > effective_max {
            return self.exact_preflight_limit_error(
                candidate_binding_runtime,
                candidate_adapters_opt,
                &preflight_item,
            );
        }

        Ok(())
    }

    pub(super) fn build_preview_runtime(
        &self,
        replay: Option<ResolvedEffectTrace>,
    ) -> Result<FaultExecutionRuntime<'_>, FaultExecutionError> {
        if self.state.poisoned {
            return Err(FaultExecutionError::Poisoned);
        }
        let Some(live_adapters) = self.state.adapters.as_ref() else {
            return Err(FaultExecutionError::Poisoned);
        };
        let program = sole_program(&self.plan)?;
        let limits = self.plan.resource_limits();
        let binding_runtime = FaultBindingRuntime::restore(
            program,
            self.state.bindings.clone(),
            self.artifacts.as_ref(),
            self.scenario_seed,
            limits,
            &self.state.binding_runtime,
        )?;
        Ok(FaultExecutionRuntime::from_live_components(
            self.plan.id(),
            limits,
            program,
            self.state.bindings.clone(),
            self.scenario_seed,
            binding_runtime,
            live_adapters.clone(),
            replay,
            Vec::new(),
            BTreeSet::new(),
            self.state.branch_parent,
            crate::formal_trace::FormalSinkSlot::none(),
            0,
        ))
    }

    fn rollback_staged_history(
        &mut self,
        recorded_before_len: usize,
        replay_cursor_before: Option<usize>,
    ) {
        Arc::make_mut(&mut self.state.recorded_work_items).truncate(recorded_before_len);
        if let (Some(trace), Some(cursor)) = (self.state.replay.as_mut(), replay_cursor_before) {
            trace.cursor = cursor;
        }
    }

    pub(super) fn exact_checkpoint_limit_error(
        &self,
        binding_runtime: BindingRuntimeCheckpoint,
        adapters: Option<BTreeMap<FaultAdapter, AdapterCheckpointState>>,
    ) -> FaultRuntimeError {
        let candidate = self.checkpoint_with(
            binding_runtime,
            adapters.unwrap_or_else(|| self.state.adapter_checkpoints.clone()),
            self.state.replay.clone(),
        );
        match candidate.canonical_bytes() {
            Err(error) => error,
            Ok(_) => FaultRuntimeError::CheckpointEncoding,
        }
    }

    pub(super) fn exact_replay_limit_error(&self, trace: ResolvedEffectTrace) -> FaultRuntimeError {
        let candidate = self.checkpoint_with(
            self.state.binding_runtime.clone(),
            self.state.adapter_checkpoints.clone(),
            Some(trace),
        );
        match candidate.canonical_bytes() {
            Err(error) => error,
            Ok(_) => FaultRuntimeError::CheckpointEncoding,
        }
    }

    fn exact_preflight_limit_error(
        &self,
        binding_runtime: BindingRuntimeCheckpoint,
        adapters: Option<BTreeMap<FaultAdapter, AdapterCheckpointState>>,
        preflight: &PreflightWorkItem<'_>,
    ) -> Result<(), FaultExecutionError> {
        let candidate = self.checkpoint_with(
            binding_runtime,
            adapters.unwrap_or_else(|| self.state.adapter_checkpoints.clone()),
            self.state.replay.clone(),
        );
        super::super::capacity_preflight::preflight_checkpoint_with_actions(
            &candidate,
            preflight.actions,
            preflight.coordinate,
            preflight.same_coordinate_sequence,
            preflight.opportunity,
            preflight.derivation_fingerprint,
            preflight.precondition_digest,
            preflight.evidence_digest,
        )?;
        Err(FaultRuntimeError::CheckpointEncoding.into())
    }
}

/// Borrowed work-item wire representation matching `capacity_preflight` byte-for-byte
/// so preflight measures only the newly appended work item without allocating.
struct PreflightWorkItem<'a> {
    coordinate: FaultCoordinate,
    same_coordinate_sequence: u64,
    opportunity: Option<&'a FaultOpportunity>,
    derivation_fingerprint: ContentHash,
    actions: &'a [ResolvedBindingAction],
    precondition_digest: ContentHash,
    evidence_digest: ContentHash,
}

impl Serialize for PreflightWorkItem<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Wire<'a> {
            coordinate: FaultCoordinate,
            same_coordinate_sequence: u64,
            opportunity: Option<ContentHash>,
            target: Option<&'a ResolvedFaultTarget>,
            operation: Option<FaultOperation>,
            direction: Option<FaultDirection>,
            phase: Option<FaultPhase>,
            network_frame_key: Option<ContentHash>,
            network_producer_direction_key: Option<ContentHash>,
            derivation_fingerprint: ContentHash,
            records: PreflightRecords<'a>,
        }
        let opportunity = self.opportunity;
        Wire {
            coordinate: self.coordinate,
            same_coordinate_sequence: self.same_coordinate_sequence,
            opportunity: opportunity.map(FaultOpportunity::id),
            target: opportunity.map(FaultOpportunity::target),
            operation: opportunity.map(FaultOpportunity::operation),
            direction: opportunity.and_then(FaultOpportunity::direction),
            phase: opportunity.map(FaultOpportunity::phase),
            network_frame_key: opportunity.and_then(FaultOpportunity::network_frame_key),
            network_producer_direction_key: opportunity
                .and_then(FaultOpportunity::network_producer_direction_key),
            derivation_fingerprint: self.derivation_fingerprint,
            records: PreflightRecords {
                actions: self.actions,
                opportunity,
                same_coordinate_sequence: self.same_coordinate_sequence,
                derivation_fingerprint: self.derivation_fingerprint,
                precondition_digest: self.precondition_digest,
                evidence_digest: self.evidence_digest,
            },
        }
        .serialize(serializer)
    }
}

struct PreflightRecords<'a> {
    actions: &'a [ResolvedBindingAction],
    opportunity: Option<&'a FaultOpportunity>,
    same_coordinate_sequence: u64,
    derivation_fingerprint: ContentHash,
    precondition_digest: ContentHash,
    evidence_digest: ContentHash,
}

impl Serialize for PreflightRecords<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut sequence = serializer.serialize_seq(Some(self.actions.len()))?;
        for action in self.actions {
            sequence.serialize_element(&PreflightRecord {
                action,
                opportunity: self.opportunity,
                same_coordinate_sequence: self.same_coordinate_sequence,
                derivation_fingerprint: self.derivation_fingerprint,
                precondition_digest: self.precondition_digest,
                evidence_digest: self.evidence_digest,
            })?;
        }
        sequence.end()
    }
}

struct PreflightRecord<'a> {
    action: &'a ResolvedBindingAction,
    opportunity: Option<&'a FaultOpportunity>,
    same_coordinate_sequence: u64,
    derivation_fingerprint: ContentHash,
    precondition_digest: ContentHash,
    evidence_digest: ContentHash,
}

impl Serialize for PreflightRecord<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Contributor<'a> {
            binding: &'a FaultObjectId,
            contribution_digest: ContentHash,
        }
        #[derive(Serialize)]
        struct Wire<'a> {
            effect: EffectKind,
            semantic_version: u16,
            action_kind: BindingActionKind,
            binding: &'a FaultObjectId,
            target: &'a ResolvedFaultTarget,
            opportunity: Option<ContentHash>,
            operation: Option<FaultOperation>,
            direction: Option<FaultDirection>,
            network_frame_key: Option<ContentHash>,
            network_producer_direction_key: Option<ContentHash>,
            coordinate: FaultCoordinate,
            same_coordinate_sequence: u64,
            phase: FaultPhase,
            lifetime: EffectLifetime,
            request: &'a EffectRequest,
            mapping_output: &'a ResolvedMappingOutput,
            parameters_digest: ContentHash,
            transition_sequence: u64,
            cause: &'a BindingActionCause,
            derivation_fingerprint: ContentHash,
            contributors: [Contributor<'a>; 1],
            capability: &'static str,
            precondition_digest: Option<ContentHash>,
            evidence_digest: ContentHash,
        }
        let action = self.action;
        let opportunity = self.opportunity;
        let mut coordinate = action.coordinate;
        if action.effect.kind().descriptor().adapter == FaultAdapter::Node
            && coordinate.retired_instructions.is_none()
        {
            coordinate.retired_instructions = Some(u64::MAX);
        }
        Wire {
            effect: action.effect.kind(),
            semantic_version: EFFECT_SEMANTIC_VERSION,
            action_kind: action.kind,
            binding: &action.binding,
            target: &action.target,
            opportunity: action.opportunity,
            operation: opportunity.map(FaultOpportunity::operation),
            direction: opportunity.and_then(FaultOpportunity::direction),
            network_frame_key: opportunity.and_then(FaultOpportunity::network_frame_key),
            network_producer_direction_key: opportunity
                .and_then(FaultOpportunity::network_producer_direction_key),
            coordinate,
            same_coordinate_sequence: self.same_coordinate_sequence,
            phase: action.phase,
            lifetime: action.effect.lifetime(),
            request: action.effect.as_ref(),
            mapping_output: action.mapping_output.as_ref(),
            parameters_digest: action.mapped_digest,
            transition_sequence: action.transition_sequence,
            cause: &action.cause,
            derivation_fingerprint: self.derivation_fingerprint,
            contributors: [Contributor {
                binding: &action.binding,
                contribution_digest: action.mapped_digest,
            }],
            capability: action.effect.capability(),
            precondition_digest: Some(self.precondition_digest),
            evidence_digest: self.evidence_digest,
        }
        .serialize(serializer)
    }
}
