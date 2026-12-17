//! Owned fault-execution continuations for scheduler persistence.
//!
//! [`OwnedFaultExecutionRuntime`] keeps live, already-admitted execution state
//! in memory (decoded adapters, append-only recorded work items, active replay
//! trace, and binding-runtime state) while tracking the exact CBOR byte size of
//! the canonical [`FaultRuntimeCheckpoint`] incrementally in `O(1)` per step.
//! Full checkpoints are materialized lazily on demand via [`OnceLock`], and
//! every fallible mutation preserves exact pre-call state on error.

use std::sync::OnceLock;

use super::*;

mod checkpoint_size;
mod preflight;

use checkpoint_size::{
    IncrementalCheckpointSize, MeasuredCborBytes, ReplayCborSize, effective_checkpoint_limit,
    measure_cbor_bytes,
};

/// One strictly future finite explorer override scheduled for splicing into a
/// restored [`OwnedFaultExecutionRuntime`] continuation.
///
/// Pairing the override with its expected virtual-time frontier enables
/// [`OwnedFaultExecutionRuntime::install_future_search_overrides`] to fail
/// closed whenever a caller attempts to install a retroactive override at or
/// before the runtime's committed scheduler cursor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FutureSearchOverride {
    /// Canonical choice identity reached strictly after the restored cursor.
    pub choice_id: SearchChoiceId,
    /// Concrete finite explorer override to apply when `choice_id` is reached.
    pub search_override: SearchOverride,
    /// Virtual-time frontier at which this choice occurs, when known.
    ///
    /// When `Some(ticks)` and the restored runtime has already committed a
    /// scheduler cursor at or beyond `ticks`, splicing fails closed.
    pub frontier_ticks: Option<u64>,
}

impl FutureSearchOverride {
    /// Builds one future override pinned to an explicit virtual-time frontier.
    #[must_use]
    pub const fn at_frontier(
        choice_id: SearchChoiceId,
        search_override: SearchOverride,
        frontier_ticks: u64,
    ) -> Self {
        Self {
            choice_id,
            search_override,
            frontier_ticks: Some(frontier_ticks),
        }
    }

    /// Builds one future override without an explicit frontier annotation.
    #[must_use]
    pub const fn unpinned(choice_id: SearchChoiceId, search_override: SearchOverride) -> Self {
        Self {
            choice_id,
            search_override,
            frontier_ticks: None,
        }
    }
}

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

    /// Returns the exact finite search overrides already consumed by execution.
    #[must_use]
    pub fn consumed_search_overrides(&self) -> BTreeMap<SearchChoiceId, SearchOverride> {
        self.state
            .binding_runtime
            .consumed_search_overrides
            .iter()
            .filter_map(|choice_id| {
                self.state
                    .binding_runtime
                    .search_overrides
                    .get(choice_id)
                    .map(|search_override| (*choice_id, search_override.clone()))
            })
            .collect()
    }

    /// Returns the last committed scheduler cursor recorded by the binding runtime.
    #[must_use]
    pub const fn scheduler_cursor(&self) -> Option<FaultSchedulerCursor> {
        self.state.binding_runtime.scheduler_cursor
    }

    /// Splices strictly future finite explorer overrides into a live or restored
    /// continuation while preserving every already-consumed override intact.
    ///
    /// Previously installed unconsumed overrides are replaced cleanly by
    /// `future_overrides`, and the lazy `cached_checkpoint` is invalidated so
    /// subsequent snapshots reflect the spliced future schedule. Any failure
    /// leaves prior continuation state completely unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`FaultExecutionError`] fail-closed when:
    /// - the continuation is poisoned;
    /// - `future_overrides` repeats a [`SearchChoiceId`];
    /// - any override collides with `consumed_search_overrides`;
    /// - any override specifies a `frontier_ticks` at or before the committed
    ///   `scheduler_cursor`;
    /// - the merged override set exceeds `resource_limits.search_choices_per_state`
    ///   or `resource_limits.fat_checkpoint_bytes`.
    pub fn install_future_search_overrides(
        &mut self,
        future_overrides: impl IntoIterator<Item = FutureSearchOverride>,
    ) -> Result<(), FaultExecutionError> {
        if self.state.poisoned {
            return Err(FaultExecutionError::Poisoned);
        }

        let program = sole_program(&self.plan)?;
        let limits = self.plan.resource_limits();
        let effective_max = effective_checkpoint_limit(limits);
        let cursor_ticks = self
            .state
            .binding_runtime
            .scheduler_cursor
            .map(|cursor| cursor.virtual_ticks);

        let mut staged_future = BTreeMap::new();
        for entry in future_overrides {
            if self
                .state
                .binding_runtime
                .consumed_search_overrides
                .contains(&entry.choice_id)
            {
                return Err(BindingRuntimeError::SearchChoice.into());
            }
            if entry
                .frontier_ticks
                .is_some_and(|ticks| cursor_ticks.is_some_and(|cursor| ticks <= cursor))
            {
                return Err(BindingRuntimeError::SearchChoice.into());
            }
            if staged_future
                .insert(entry.choice_id, entry.search_override)
                .is_some()
            {
                return Err(BindingRuntimeError::SearchChoice.into());
            }
        }

        // Retain every consumed override verbatim and replace only unconsumed
        // future entries.
        let mut merged = BTreeMap::new();
        for choice_id in &self.state.binding_runtime.consumed_search_overrides {
            let existing = self
                .state
                .binding_runtime
                .search_overrides
                .get(choice_id)
                .ok_or(BindingRuntimeError::CheckpointState)?;
            merged.insert(*choice_id, existing.clone());
        }
        for (choice_id, search_override) in staged_future {
            if merged.insert(choice_id, search_override).is_some() {
                return Err(BindingRuntimeError::SearchChoice.into());
            }
        }

        let total_overrides = u64::try_from(merged.len())
            .map_err(|_| BindingRuntimeError::CountOverflow("search_choices_per_state"))?;
        limits
            .reserve("search_choices_per_state", 0, total_overrides)
            .map_err(BindingRuntimeError::ResourceLimit)?;

        let mut next_binding_runtime = self.state.binding_runtime.clone();
        next_binding_runtime.search_overrides = merged;
        next_binding_runtime.validate(program, &self.state.bindings, self.scenario_seed, limits)?;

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
