//! Owned fault-execution continuations for scheduler persistence.
//!
//! [`OwnedFaultExecutionRuntime`] keeps live, already-admitted execution state
//! in memory (decoded adapters, append-only recorded work items, active replay
//! trace, and binding-runtime state) while tracking the exact CBOR byte size of
//! the canonical [`FaultRuntimeCheckpoint`] incrementally in `O(1)` per step.
//! Full checkpoints are materialized lazily on demand via [`OnceLock`], and
//! every fallible mutation preserves exact pre-call state on error.

use std::io::{self, Write};
use std::sync::OnceLock;

use serde::Serialize;
use serde::ser::{SerializeSeq, Serializer};

use super::*;

/// An owned, cloneable fault continuation suitable for scheduler state.
///
/// The evaluator borrows its immutable program and artifact provider, so this
/// owner retains the validated live adapter state, copy-on-write recorded work
/// history, replay trace, and binding continuation directly in memory. Steady-
/// state evaluation avoids full checkpoint decoding and `O(E)` CBOR
/// re-serialization while keeping [`Self::checkpoint`] bit-identical on demand
/// and preserving exact pre-call state on any error.
pub struct OwnedFaultExecutionRuntime {
    plan: FaultSignalPlan,
    artifacts: Arc<dyn SignalArtifactProvider>,
    scenario_seed: ContentHash,
    manifests: FaultAdapterManifests,
    state: LiveExecutionState,
    checkpoint_size: IncrementalCheckpointSize,
    cached_checkpoint: OnceLock<FaultRuntimeCheckpoint>,
    recorded_effect_count: u64,
    external_effect_count: u64,
    formal_sink: crate::formal_trace::FormalSinkSlot,
    mirror_action_seq: u64,
}

#[derive(Clone)]
struct LiveExecutionState {
    bindings: Vec<FaultBinding>,
    binding_runtime: BindingRuntimeCheckpoint,
    /// Decoded live adapters; `None` only when restored from a poisoned checkpoint.
    adapters: Option<TransactionalFaultAdapters>,
    adapter_checkpoints: BTreeMap<FaultAdapter, AdapterCheckpointState>,
    replay: Option<ResolvedEffectTrace>,
    /// Copy-on-write append-only history so `Clone` is `O(1)` and steady-state
    /// pushes mutate in place without cloning prior history.
    recorded_work_items: Arc<Vec<ResolvedReplayWorkItem>>,
    retained_effects: BTreeSet<ContentHash>,
    branch_parent: Option<ContentHash>,
    poisoned: bool,
}

struct CommittedStep {
    binding_runtime: BindingRuntimeCheckpoint,
    adapters: TransactionalFaultAdapters,
    adapter_checkpoints: Option<BTreeMap<FaultAdapter, AdapterCheckpointState>>,
    checkpoint_size: IncrementalCheckpointSize,
    recorded_effect_count: u64,
}

impl Clone for OwnedFaultExecutionRuntime {
    fn clone(&self) -> Self {
        Self {
            plan: self.plan.clone(),
            artifacts: Arc::clone(&self.artifacts),
            scenario_seed: self.scenario_seed,
            manifests: self.manifests.clone(),
            state: self.state.clone(),
            checkpoint_size: self.checkpoint_size,
            cached_checkpoint: OnceLock::new(),
            recorded_effect_count: self.recorded_effect_count,
            external_effect_count: self.external_effect_count,
            formal_sink: self.formal_sink.clone(),
            mirror_action_seq: self.mirror_action_seq,
        }
    }
}

impl OwnedFaultExecutionRuntime {
    /// Creates an owned continuation from one admitted nonempty plan.
    ///
    /// # Errors
    ///
    /// Returns [`FaultExecutionError`] when the plan, evaluator state, or live
    /// adapter capabilities cannot be admitted.
    pub fn new(
        plan: FaultSignalPlan,
        artifacts: Arc<dyn SignalArtifactProvider>,
        boundary: SignalBoundarySnapshot,
        scenario_seed: ContentHash,
        manifests: FaultAdapterManifests,
    ) -> Result<Self, FaultExecutionError> {
        Self::new_with_search_overrides(
            plan,
            artifacts,
            boundary,
            scenario_seed,
            manifests,
            BTreeMap::new(),
        )
    }

    /// Creates an owned continuation with concrete finite explorer overrides.
    ///
    /// # Errors
    ///
    /// Returns [`FaultExecutionError`] under the same conditions as
    /// [`Self::new`], or when the override set exceeds admitted bounds.
    pub fn new_with_search_overrides(
        plan: FaultSignalPlan,
        artifacts: Arc<dyn SignalArtifactProvider>,
        boundary: SignalBoundarySnapshot,
        scenario_seed: ContentHash,
        manifests: FaultAdapterManifests,
        search_overrides: BTreeMap<SearchChoiceId, SearchOverride>,
    ) -> Result<Self, FaultExecutionError> {
        let runtime = FaultExecutionRuntime::new_with_search_overrides(
            &plan,
            artifacts.as_ref(),
            boundary,
            scenario_seed,
            manifests.clone(),
            search_overrides,
        )?;
        let binding_runtime = runtime.binding_runtime.checkpoint()?;
        let adapter_checkpoints = runtime.adapters.checkpoints()?;
        let bindings = runtime.bindings;
        let adapters = runtime.adapters;
        let limits = plan.resource_limits();

        let checkpoint = FaultRuntimeCheckpoint {
            semantic_version: FAULT_RUNTIME_STATE_VERSION,
            signal_plan: plan.id(),
            resource_limits: limits,
            binding_runtime: binding_runtime.clone(),
            adapters: adapter_checkpoints.clone(),
            replay: None,
            recorded_work_items: Vec::new(),
            retained_effects: BTreeSet::new(),
            branch_parent: None,
            poisoned: false,
        };
        let initial_bytes = checkpoint.canonical_bytes()?;
        let checkpoint_size =
            IncrementalCheckpointSize::from_checkpoint(&checkpoint, initial_bytes.len(), limits)?;

        let cached_checkpoint = OnceLock::new();
        let _ = cached_checkpoint.set(checkpoint);

        Ok(Self {
            plan,
            artifacts,
            scenario_seed,
            manifests,
            state: LiveExecutionState {
                bindings,
                binding_runtime,
                adapters: Some(adapters),
                adapter_checkpoints,
                replay: None,
                recorded_work_items: Arc::new(Vec::new()),
                retained_effects: BTreeSet::new(),
                branch_parent: None,
                poisoned: false,
            },
            checkpoint_size,
            cached_checkpoint,
            recorded_effect_count: 0,
            external_effect_count: 0,
            formal_sink: crate::formal_trace::FormalSinkSlot::none(),
            mirror_action_seq: 0,
        })
    }

    /// Restores an owned continuation from authenticated runtime state.
    ///
    /// # Errors
    ///
    /// Returns [`FaultExecutionError`] when the checkpoint does not match the
    /// plan, seed, evaluator, or admitted adapter capabilities.
    pub fn restore(
        plan: FaultSignalPlan,
        artifacts: Arc<dyn SignalArtifactProvider>,
        scenario_seed: ContentHash,
        manifests: FaultAdapterManifests,
        checkpoint: FaultRuntimeCheckpoint,
    ) -> Result<Self, FaultExecutionError> {
        let recorded_effect_count = count_recorded_effects(&checkpoint)?;
        let limits = plan.resource_limits();

        let (bindings, adapters) = if checkpoint.poisoned {
            checkpoint.validate(&plan, scenario_seed)?;
            admit_manifests(plan.bindings(), &manifests)?;
            let mut bindings = plan.bindings().to_vec();
            bindings.sort_by(|left, right| left.id().cmp(right.id()));
            (bindings, None)
        } else {
            let runtime = FaultExecutionRuntime::restore(
                &plan,
                artifacts.as_ref(),
                scenario_seed,
                manifests.clone(),
                &checkpoint,
            )?;
            (runtime.bindings, Some(runtime.adapters))
        };

        let initial_bytes = checkpoint.canonical_bytes()?;
        let checkpoint_size =
            IncrementalCheckpointSize::from_checkpoint(&checkpoint, initial_bytes.len(), limits)?;

        let state = LiveExecutionState {
            bindings,
            binding_runtime: checkpoint.binding_runtime.clone(),
            adapters,
            adapter_checkpoints: checkpoint.adapters.clone(),
            replay: checkpoint.replay.clone(),
            recorded_work_items: Arc::new(checkpoint.recorded_work_items.clone()),
            retained_effects: checkpoint.retained_effects.clone(),
            branch_parent: checkpoint.branch_parent,
            poisoned: checkpoint.poisoned,
        };
        let cached_checkpoint = OnceLock::new();
        let _ = cached_checkpoint.set(checkpoint);

        Ok(Self {
            plan,
            artifacts,
            scenario_seed,
            manifests,
            state,
            checkpoint_size,
            cached_checkpoint,
            recorded_effect_count,
            external_effect_count: 0,
            formal_sink: crate::formal_trace::FormalSinkSlot::none(),
            mirror_action_seq: 0,
        })
    }

    /// Attaches an observational [`FormalEventSink`](crate::formal_trace::FormalEventSink)
    /// to this owned fault execution runtime.
    #[must_use]
    pub fn with_formal_sink(mut self, sink: Arc<dyn crate::formal_trace::FormalEventSink>) -> Self {
        self.set_formal_sink(Some(sink));
        self
    }

    /// Replaces or clears the observational [`FormalEventSink`](crate::formal_trace::FormalEventSink)
    /// attached to this owned fault execution runtime.
    pub fn set_formal_sink(&mut self, sink: Option<Arc<dyn crate::formal_trace::FormalEventSink>>) {
        self.formal_sink.set(sink);
    }

    /// Evaluates and commits every due boundary binding through a live backend.
    ///
    /// The stored continuation changes only after both the canonical adapter
    /// ledger and `backend` have committed the same ordered action batch.
    ///
    /// # Errors
    ///
    /// Returns [`FaultExecutionError`] for restore, evaluation, adapter, or
    /// checkpoint failure. A failure leaves the prior continuation intact.
    pub fn evaluate_boundary_with_backend<B>(
        &mut self,
        coordinate: FaultCoordinate,
        same_coordinate_sequence: u64,
        backend: &mut B,
    ) -> Result<BindingEvaluation, FaultExecutionError>
    where
        B: FaultActionSink,
    {
        self.evaluate_with_backend(coordinate, same_coordinate_sequence, None, backend)
    }

    /// Evaluates one boundary against the canonical production adapter ledger
    /// without changing this continuation or an external backend.
    ///
    /// # Errors
    ///
    /// Returns [`FaultExecutionError`] when the current continuation is
    /// poisoned or the deterministic evaluation is rejected.
    pub fn preview_boundary(
        &self,
        coordinate: FaultCoordinate,
        same_coordinate_sequence: u64,
    ) -> Result<BindingEvaluation, FaultExecutionError> {
        let mut runtime = self.build_preview_runtime(self.state.replay.clone())?;
        runtime.preview_boundary(coordinate, same_coordinate_sequence)
    }

    /// Replaces the one-boundary-delayed production telemetry snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`FaultExecutionError`] when the current continuation is
    /// poisoned, the snapshot exceeds admitted bounds, or the updated state
    /// cannot be checkpointed.
    pub fn set_boundary_snapshot(
        &mut self,
        boundary: SignalBoundarySnapshot,
    ) -> Result<(), FaultExecutionError> {
        if self.state.poisoned {
            return Err(FaultExecutionError::Poisoned);
        }
        let program = sole_program(&self.plan)?;
        let limits = self.plan.resource_limits();
        let effective_max = effective_checkpoint_limit(limits);

        let mut binding_runtime = FaultBindingRuntime::restore(
            program,
            self.state.bindings.clone(),
            self.artifacts.as_ref(),
            self.scenario_seed,
            limits,
            &self.state.binding_runtime,
        )?;
        binding_runtime.set_boundary_snapshot(boundary)?;
        let next_binding_runtime = binding_runtime.checkpoint()?;

        let next_binding_bytes = match measure_cbor_bytes(&next_binding_runtime, effective_max)? {
            MeasuredCborBytes::Exact(bytes) => bytes,
            MeasuredCborBytes::Exceeded => {
                return Err(self
                    .exact_checkpoint_limit_error(next_binding_runtime, None)
                    .into());
            }
        };

        let next_total = self.checkpoint_size.projected_with_updated_state(
            next_binding_bytes,
            self.checkpoint_size.adapters_bytes,
        )?;
        if next_total > effective_max {
            return Err(self
                .exact_checkpoint_limit_error(next_binding_runtime, None)
                .into());
        }

        // Infallible commit: prior state stayed untouched through every check.
        self.state.binding_runtime = next_binding_runtime;
        self.checkpoint_size.binding_runtime_bytes = next_binding_bytes;
        self.cached_checkpoint = OnceLock::new();
        Ok(())
    }

    /// Returns the earliest future signal-fault boundary wakeup strictly after `now`.
    ///
    /// # Errors
    ///
    /// Returns [`FaultExecutionError`] when the continuation is poisoned or
    /// wakeup computation overflows.
    pub fn next_wakeup_after(&self, now: u64) -> Result<Option<u64>, FaultExecutionError> {
        if self.state.poisoned {
            return Err(FaultExecutionError::Poisoned);
        }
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
        Ok(binding_runtime.next_wakeup_after(now)?)
    }

    /// Evaluates and commits one exact opportunity through a live backend.
    ///
    /// # Errors
    ///
    /// Returns [`FaultExecutionError`] under the same transactional rules as
    /// [`Self::evaluate_boundary_with_backend`].
    pub fn evaluate_opportunity_with_backend<B>(
        &mut self,
        opportunity: &FaultOpportunity,
        same_coordinate_sequence: u64,
        backend: &mut B,
    ) -> Result<BindingEvaluation, FaultExecutionError>
    where
        B: FaultActionSink,
    {
        self.evaluate_with_backend(
            opportunity.coordinate(),
            same_coordinate_sequence,
            Some(opportunity),
            backend,
        )
    }

    /// Evaluates one opportunity against the canonical production adapter
    /// ledger without changing this continuation or an external backend.
    ///
    /// # Errors
    ///
    /// Returns [`FaultExecutionError`] when the current continuation is
    /// poisoned or the deterministic evaluation is rejected.
    pub fn preview_opportunity(
        &self,
        opportunity: &FaultOpportunity,
        same_coordinate_sequence: u64,
    ) -> Result<BindingEvaluation, FaultExecutionError> {
        let mut runtime = self.build_preview_runtime(self.state.replay.clone())?;
        runtime.preview_opportunity(opportunity, same_coordinate_sequence)
    }

    /// Returns the current authenticated continuation.
    #[must_use]
    pub fn checkpoint(&self) -> &FaultRuntimeCheckpoint {
        self.cached_checkpoint
            .get_or_init(|| self.materialize_checkpoint())
    }

    /// Returns the number of committed signal effects without scanning history.
    #[must_use]
    pub const fn recorded_effect_count(&self) -> u64 {
        self.recorded_effect_count
    }

    /// Sets committed effects owned by another adapter sharing this scenario budget.
    pub fn set_external_effect_count(&mut self, count: u64) {
        self.external_effect_count = count;
    }

    /// Installs a fresh authoritative replay trace into this continuation.
    ///
    /// # Errors
    ///
    /// Returns [`FaultExecutionError`] when the trace is invalid or the updated
    /// complete checkpoint exceeds its resource contract.
    pub fn install_replay(
        &mut self,
        trace: ResolvedEffectTrace,
    ) -> Result<(), FaultExecutionError> {
        let limits = self.plan.resource_limits();
        trace.validate(limits)?;
        if trace.cursor != 0 {
            return Err(FaultRuntimeError::InvalidReplayTrace.into());
        }

        let effective_max = effective_checkpoint_limit(limits);
        let next_replay_size = match ReplayCborSize::measure(Some(&trace), effective_max)? {
            MeasuredCborBytes::Exact(size) => size,
            MeasuredCborBytes::Exceeded => {
                return Err(self.exact_replay_limit_error(trace).into());
            }
        };

        let next_total = self
            .checkpoint_size
            .projected_with_replay(next_replay_size)?;
        if next_total > effective_max {
            return Err(self.exact_replay_limit_error(trace).into());
        }

        // Infallible commit.
        self.state.replay = Some(trace);
        self.checkpoint_size.replay = next_replay_size;
        self.cached_checkpoint = OnceLock::new();
        Ok(())
    }

    /// Requires all installed replay records to have been consumed.
    ///
    /// # Errors
    ///
    /// Returns [`FaultExecutionError`] when no trace is installed or records remain.
    pub fn verify_replay_exhausted(&self) -> Result<(), FaultExecutionError> {
        self.state
            .replay
            .as_ref()
            .ok_or(FaultRuntimeError::InvalidReplayTrace)?
            .require_exhausted()
            .map_err(FaultExecutionError::from)
    }

    /// Requires every installed finite search override to be consumed once.
    ///
    /// # Errors
    ///
    /// Returns [`FaultExecutionError`] when the continuation is poisoned or any
    /// configured override was not reached by execution.
    pub fn verify_search_overrides_consumed(&self) -> Result<(), FaultExecutionError> {
        if self.state.poisoned {
            return Err(FaultExecutionError::Poisoned);
        }
        if self
            .state
            .binding_runtime
            .search_overrides
            .keys()
            .copied()
            .collect::<BTreeSet<_>>()
            == self.state.binding_runtime.consumed_search_overrides
        {
            Ok(())
        } else {
            Err(BindingRuntimeError::UnusedSearchOverride.into())
        }
    }

    /// Reports whether this continuation carries finite explorer overrides.
    #[must_use]
    pub fn has_search_overrides(&self) -> bool {
        !self.state.binding_runtime.search_overrides.is_empty()
    }

    /// Reports whether one exact finite search override was consumed.
    #[must_use]
    pub fn search_override_consumed(
        &self,
        choice: SearchChoiceId,
        expected: &SearchOverride,
    ) -> bool {
        self.state.binding_runtime.search_overrides.get(&choice) == Some(expected)
            && self
                .state
                .binding_runtime
                .consumed_search_overrides
                .contains(&choice)
    }

    /// Returns all committed effects as an unconsumed replay trace.
    ///
    /// # Errors
    ///
    /// Returns [`FaultExecutionError`] when the selected mode rejects a record.
    pub fn recorded_trace(
        &self,
        mode: FaultReplayMode,
    ) -> Result<ResolvedEffectTrace, FaultExecutionError> {
        let work_items = match mode {
            FaultReplayMode::OutcomeOnlyNetwork(_) => self
                .state
                .recorded_work_items
                .iter()
                .filter(|item| item.network_frame_key.is_some())
                .cloned()
                .collect(),
            FaultReplayMode::RecomputedCause | FaultReplayMode::LockedEffect => {
                (*self.state.recorded_work_items).clone()
            }
        };
        let trace = ResolvedEffectTrace {
            mode,
            work_items,
            cursor: 0,
        };
        trace.validate(self.plan.resource_limits())?;
        Ok(trace)
    }

    /// Returns whether backend visibility became ambiguous and execution ended.
    #[must_use]
    pub const fn is_poisoned(&self) -> bool {
        self.state.poisoned
    }

    /// Permanently poisons the continuation after ambiguous external visibility.
    ///
    /// Production owners call this when the fault adapter committed but a
    /// coupled scheduler or device mutation could not be proven complete. A
    /// poisoned continuation rejects every subsequent evaluation and cannot be
    /// restored as runnable state.
    pub fn poison(&mut self) {
        self.state.poisoned = true;
        self.cached_checkpoint = OnceLock::new();
    }

    /// Returns the admitted signal and binding plan.
    #[must_use]
    pub const fn plan(&self) -> &FaultSignalPlan {
        &self.plan
    }

    /// Returns the authoritative scenario seed used for keyed effect choices.
    #[must_use]
    pub const fn scenario_seed(&self) -> ContentHash {
        self.scenario_seed
    }

    #[cfg(test)]
    pub(super) fn tracked_checkpoint_bytes(&self) -> Result<u64, FaultRuntimeError> {
        self.checkpoint_size.total_bytes()
    }

    fn evaluate_with_backend<B>(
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
                    &evaluation.actions,
                    coordinate,
                    same_coordinate_sequence,
                    opportunity,
                    derivation,
                    precondition,
                    evidence,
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
                &evaluation.actions,
                coordinate,
                same_coordinate_sequence,
                opportunity,
                derivation,
                precondition,
                evidence,
            );
        }

        Ok(())
    }

    fn build_preview_runtime(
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

    fn materialize_checkpoint(&self) -> FaultRuntimeCheckpoint {
        self.checkpoint_with(
            self.state.binding_runtime.clone(),
            self.state.adapter_checkpoints.clone(),
            self.state.replay.clone(),
        )
    }

    fn checkpoint_with(
        &self,
        binding_runtime: BindingRuntimeCheckpoint,
        adapters: BTreeMap<FaultAdapter, AdapterCheckpointState>,
        replay: Option<ResolvedEffectTrace>,
    ) -> FaultRuntimeCheckpoint {
        FaultRuntimeCheckpoint {
            semantic_version: FAULT_RUNTIME_STATE_VERSION,
            signal_plan: self.plan.id(),
            resource_limits: self.plan.resource_limits(),
            binding_runtime,
            adapters,
            replay,
            recorded_work_items: (*self.state.recorded_work_items).clone(),
            retained_effects: self.state.retained_effects.clone(),
            branch_parent: self.state.branch_parent,
            poisoned: self.state.poisoned,
        }
    }

    fn exact_checkpoint_limit_error(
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

    fn exact_replay_limit_error(&self, trace: ResolvedEffectTrace) -> FaultRuntimeError {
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

    #[expect(
        clippy::too_many_arguments,
        reason = "forwards exact preflight error context to the canonical capacity encoder"
    )]
    fn exact_preflight_limit_error(
        &self,
        binding_runtime: BindingRuntimeCheckpoint,
        adapters: Option<BTreeMap<FaultAdapter, AdapterCheckpointState>>,
        actions: &[ResolvedBindingAction],
        coordinate: FaultCoordinate,
        same_coordinate_sequence: u64,
        opportunity: Option<&FaultOpportunity>,
        derivation: ContentHash,
        precondition: ContentHash,
        evidence: ContentHash,
    ) -> Result<(), FaultExecutionError> {
        let candidate = self.checkpoint_with(
            binding_runtime,
            adapters.unwrap_or_else(|| self.state.adapter_checkpoints.clone()),
            self.state.replay.clone(),
        );
        super::capacity_preflight::preflight_checkpoint_with_actions(
            &candidate,
            actions,
            coordinate,
            same_coordinate_sequence,
            opportunity,
            derivation,
            precondition,
            evidence,
        )?;
        Err(FaultRuntimeError::CheckpointEncoding.into())
    }
}

/// Exact incremental CBOR byte accounting for [`FaultRuntimeCheckpoint`].
///
/// Because deterministic CBOR is prefix-free and context-independent, the total
/// byte length of a checkpoint equals the sum of its fixed outer overhead, the
/// encoded lengths of `binding_runtime`, `adapters`, and `replay`, the array
/// length header for `recorded_work_items`, and the sum of the encoded lengths
/// of each appended work item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct IncrementalCheckpointSize {
    base_overhead_bytes: u64,
    binding_runtime_bytes: u64,
    adapters_bytes: u64,
    replay: ReplayCborSize,
    recorded_work_item_count: usize,
    recorded_items_payload_bytes: u64,
}

impl IncrementalCheckpointSize {
    fn from_checkpoint(
        checkpoint: &FaultRuntimeCheckpoint,
        total_bytes: usize,
        limits: FaultResourceLimits,
    ) -> Result<Self, FaultRuntimeError> {
        let effective_max = effective_checkpoint_limit(limits);
        let total_bytes = u64::try_from(total_bytes)
            .map_err(|_| FaultRuntimeError::CountOverflow("fat_checkpoint_bytes"))?;

        let binding_runtime_bytes =
            measure_cbor_bytes_exact(&checkpoint.binding_runtime, effective_max)?;
        let adapters_bytes = measure_cbor_bytes_exact(&checkpoint.adapters, effective_max)?;
        let replay = match ReplayCborSize::measure(checkpoint.replay.as_ref(), effective_max)? {
            MeasuredCborBytes::Exact(size) => size,
            MeasuredCborBytes::Exceeded => return Err(FaultRuntimeError::CheckpointEncoding),
        };
        let recorded_work_item_count = checkpoint.recorded_work_items.len();
        let items_header_bytes = cbor_uint_header_len(recorded_work_item_count)?;
        let mut recorded_items_payload_bytes = 0_u64;
        for item in &checkpoint.recorded_work_items {
            let item_bytes = measure_cbor_bytes_exact(item, effective_max)?;
            recorded_items_payload_bytes = recorded_items_payload_bytes
                .checked_add(item_bytes)
                .ok_or(FaultRuntimeError::CountOverflow("fat_checkpoint_bytes"))?;
        }

        let variable_bytes = binding_runtime_bytes
            .checked_add(adapters_bytes)
            .and_then(|sum| sum.checked_add(replay.total_bytes().ok()?))
            .and_then(|sum| sum.checked_add(items_header_bytes))
            .and_then(|sum| sum.checked_add(recorded_items_payload_bytes))
            .ok_or(FaultRuntimeError::CountOverflow("fat_checkpoint_bytes"))?;
        let base_overhead_bytes = total_bytes
            .checked_sub(variable_bytes)
            .ok_or(FaultRuntimeError::CheckpointEncoding)?;

        Ok(Self {
            base_overhead_bytes,
            binding_runtime_bytes,
            adapters_bytes,
            replay,
            recorded_work_item_count,
            recorded_items_payload_bytes,
        })
    }

    fn total_bytes(&self) -> Result<u64, FaultRuntimeError> {
        Self::total_bytes_for(
            self.base_overhead_bytes,
            self.binding_runtime_bytes,
            self.adapters_bytes,
            self.replay.total_bytes()?,
            self.recorded_work_item_count,
            self.recorded_items_payload_bytes,
        )
    }

    fn projected_with_updated_state(
        &self,
        binding_runtime_bytes: u64,
        adapters_bytes: u64,
    ) -> Result<u64, FaultRuntimeError> {
        Self::total_bytes_for(
            self.base_overhead_bytes,
            binding_runtime_bytes,
            adapters_bytes,
            self.replay.total_bytes()?,
            self.recorded_work_item_count,
            self.recorded_items_payload_bytes,
        )
    }

    fn projected_with_replay(&self, replay: ReplayCborSize) -> Result<u64, FaultRuntimeError> {
        Self::total_bytes_for(
            self.base_overhead_bytes,
            self.binding_runtime_bytes,
            self.adapters_bytes,
            replay.total_bytes()?,
            self.recorded_work_item_count,
            self.recorded_items_payload_bytes,
        )
    }

    fn projected_with_appended_work_item(
        &self,
        binding_runtime_bytes: u64,
        adapters_bytes: u64,
        appended_item_bytes: u64,
    ) -> Result<u64, FaultRuntimeError> {
        let next_count = self
            .recorded_work_item_count
            .checked_add(1)
            .ok_or(FaultRuntimeError::CountOverflow("thin_replay_events"))?;
        let next_payload = self
            .recorded_items_payload_bytes
            .checked_add(appended_item_bytes)
            .ok_or(FaultRuntimeError::CountOverflow("fat_checkpoint_bytes"))?;
        Self::total_bytes_for(
            self.base_overhead_bytes,
            binding_runtime_bytes,
            adapters_bytes,
            self.replay.total_bytes()?,
            next_count,
            next_payload,
        )
    }

    fn advance(
        &self,
        binding_runtime_bytes: u64,
        adapters_bytes: u64,
        replay_cursor: Option<usize>,
        recorded_work_item_count: usize,
        appended_item_bytes: u64,
    ) -> Result<Self, FaultRuntimeError> {
        let replay = self.replay.with_cursor(replay_cursor)?;
        let recorded_items_payload_bytes = self
            .recorded_items_payload_bytes
            .checked_add(appended_item_bytes)
            .ok_or(FaultRuntimeError::CountOverflow("fat_checkpoint_bytes"))?;
        Ok(Self {
            base_overhead_bytes: self.base_overhead_bytes,
            binding_runtime_bytes,
            adapters_bytes,
            replay,
            recorded_work_item_count,
            recorded_items_payload_bytes,
        })
    }

    fn total_bytes_for(
        base_overhead_bytes: u64,
        binding_runtime_bytes: u64,
        adapters_bytes: u64,
        replay_bytes: u64,
        recorded_work_item_count: usize,
        recorded_items_payload_bytes: u64,
    ) -> Result<u64, FaultRuntimeError> {
        let items_header_bytes = cbor_uint_header_len(recorded_work_item_count)?;
        base_overhead_bytes
            .checked_add(binding_runtime_bytes)
            .and_then(|total| total.checked_add(adapters_bytes))
            .and_then(|total| total.checked_add(replay_bytes))
            .and_then(|total| total.checked_add(items_header_bytes))
            .and_then(|total| total.checked_add(recorded_items_payload_bytes))
            .ok_or(FaultRuntimeError::CountOverflow("fat_checkpoint_bytes"))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReplayCborSize {
    None {
        null_bytes: u64,
    },
    Some {
        base_without_cursor_bytes: u64,
        cursor: usize,
    },
}

impl ReplayCborSize {
    fn measure(
        replay: Option<&ResolvedEffectTrace>,
        maximum: u64,
    ) -> Result<MeasuredCborBytes<Self>, FaultRuntimeError> {
        match replay {
            None => match measure_cbor_bytes(&None::<ResolvedEffectTrace>, maximum)? {
                MeasuredCborBytes::Exact(null_bytes) => {
                    Ok(MeasuredCborBytes::Exact(Self::None { null_bytes }))
                }
                MeasuredCborBytes::Exceeded => Ok(MeasuredCborBytes::Exceeded),
            },
            Some(trace) => match measure_cbor_bytes(&Some(trace), maximum)? {
                MeasuredCborBytes::Exact(total) => {
                    let cursor_bytes = cbor_uint_header_len(trace.cursor)?;
                    let base_without_cursor_bytes = total
                        .checked_sub(cursor_bytes)
                        .ok_or(FaultRuntimeError::CheckpointEncoding)?;
                    Ok(MeasuredCborBytes::Exact(Self::Some {
                        base_without_cursor_bytes,
                        cursor: trace.cursor,
                    }))
                }
                MeasuredCborBytes::Exceeded => Ok(MeasuredCborBytes::Exceeded),
            },
        }
    }

    fn total_bytes(self) -> Result<u64, FaultRuntimeError> {
        match self {
            Self::None { null_bytes } => Ok(null_bytes),
            Self::Some {
                base_without_cursor_bytes,
                cursor,
            } => base_without_cursor_bytes
                .checked_add(cbor_uint_header_len(cursor)?)
                .ok_or(FaultRuntimeError::CountOverflow("fat_checkpoint_bytes")),
        }
    }

    fn with_cursor(self, cursor: Option<usize>) -> Result<Self, FaultRuntimeError> {
        match (self, cursor) {
            (Self::None { null_bytes }, None) => Ok(Self::None { null_bytes }),
            (
                Self::Some {
                    base_without_cursor_bytes,
                    ..
                },
                Some(cursor),
            ) => Ok(Self::Some {
                base_without_cursor_bytes,
                cursor,
            }),
            _ => Err(FaultRuntimeError::CheckpointEncoding),
        }
    }
}

enum MeasuredCborBytes<T> {
    Exact(T),
    Exceeded,
}

fn effective_checkpoint_limit(limits: FaultResourceLimits) -> u64 {
    limits
        .fat_checkpoint_bytes
        .min(FaultResourceLimits::compiled_maximum().fat_checkpoint_bytes)
}

fn cbor_uint_header_len(value: usize) -> Result<u64, FaultRuntimeError> {
    let value = u64::try_from(value)
        .map_err(|_| FaultRuntimeError::CountOverflow("fat_checkpoint_bytes"))?;
    Ok(match value {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    })
}

fn measure_cbor_bytes_exact<T: Serialize>(
    value: &T,
    maximum: u64,
) -> Result<u64, FaultRuntimeError> {
    match measure_cbor_bytes(value, maximum)? {
        MeasuredCborBytes::Exact(bytes) => Ok(bytes),
        MeasuredCborBytes::Exceeded => Err(FaultRuntimeError::CheckpointEncoding),
    }
}

fn measure_cbor_bytes<T: Serialize>(
    value: &T,
    maximum: u64,
) -> Result<MeasuredCborBytes<u64>, FaultRuntimeError> {
    let mut counter = BoundedCountingWriter::new(maximum);
    match ciborium::ser::into_writer(value, &mut counter) {
        Ok(()) => Ok(MeasuredCborBytes::Exact(counter.length)),
        Err(_) if counter.exceeded => Ok(MeasuredCborBytes::Exceeded),
        Err(_) => Err(FaultRuntimeError::CheckpointEncoding),
    }
}

struct BoundedCountingWriter {
    maximum: u64,
    length: u64,
    exceeded: bool,
}

impl BoundedCountingWriter {
    const fn new(maximum: u64) -> Self {
        Self {
            maximum,
            length: 0,
            exceeded: false,
        }
    }
}

impl Write for BoundedCountingWriter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let additional = u64::try_from(buffer.len()).unwrap_or(u64::MAX);
        let Some(total) = self.length.checked_add(additional) else {
            self.exceeded = true;
            return Err(io::Error::other("checkpoint size overflow"));
        };
        if total > self.maximum {
            self.exceeded = true;
            return Err(io::Error::other("checkpoint size limit exceeded"));
        }
        self.length = total;
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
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

fn count_recorded_effects(checkpoint: &FaultRuntimeCheckpoint) -> Result<u64, FaultExecutionError> {
    checkpoint
        .recorded_work_items
        .iter()
        .try_fold(0_u64, |total, item| count_new_records(total, Some(item)))
}

fn count_new_records(
    current: u64,
    item: Option<&ResolvedReplayWorkItem>,
) -> Result<u64, FaultExecutionError> {
    let additional = item.map_or(0, |item| item.records.len());
    let additional = u64::try_from(additional)
        .map_err(|_| FaultRuntimeError::CountOverflow("resolved_effect_records"))?;
    current
        .checked_add(additional)
        .ok_or(FaultRuntimeError::CountOverflow("resolved_effect_records").into())
}

impl fmt::Debug for OwnedFaultExecutionRuntime {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OwnedFaultExecutionRuntime")
            .field("plan", &self.plan.id())
            .field("scenario_seed", &self.scenario_seed)
            .field("manifests", &self.manifests)
            .field("checkpoint", self.checkpoint())
            .finish_non_exhaustive()
    }
}
