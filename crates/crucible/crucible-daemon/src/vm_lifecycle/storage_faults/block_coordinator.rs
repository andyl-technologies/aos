//! Production block-device fault coordinator and opportunity settling.

use crucible_engine::formal_trace::{
    FormalEventSink, FormalSinkSlot, FormalTraceEvent, TraceChannel,
};
use crucible_qemu_host::{
    block_op_is_fua, block_op_payload_prefix_hex, block_response_status_fields,
};

use super::*;

mod array;
mod trait_impl;

#[derive(Clone, Copy)]
pub(super) struct StorageOpportunityTraceContext {
    pub(super) guest_icount_snapshot: u64,
    pub(super) request_icount: u64,
    pub(super) effective_icount: u64,
    pub(super) request_sequence: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AdmitHeadRequestOutcome {
    Empty,
    Admitted(u64),
    PausedForChoice(u64),
}

/// Coordinates one live block servicer with the authoritative signal runtime.
pub(in crate::vm_lifecycle) struct ProductionBlockFaultCoordinator {
    runtime: Arc<Mutex<ProductionFaultRuntime>>,
    cursor: SharedProductionFaultEvaluationCursor,
    observations: ProductionStorageObservations,
    devices: ProductionBlockDevices,
    world: World,
    owner: NodeId,
    target: ResolvedFaultTarget,
    opportunity_targets: Vec<ResolvedFaultTarget>,
    array_targets: Vec<ResolvedFaultTarget>,
    baseline_array_id: Option<String>,
    context: StorageFaultResolutionContext,
    resource_limits: FaultResourceLimits,
    formal_sink: FormalSinkSlot,
    choice_pause: SharedLiveStorageChoicePause,
}

impl ProductionBlockFaultCoordinator {
    /// Binds a World block target to the shared production continuation.
    // crucible-lint: allow rust-allow -- the coordinator binds independently owned runtime, observation, device, world, owner, target, plan, and seed inputs.
    #[allow(
        clippy::too_many_arguments,
        reason = "the coordinator binds independently owned runtime, observation, device, world, owner, target, plan, and seed inputs"
    )]
    pub(in crate::vm_lifecycle) fn new(
        runtime: Arc<Mutex<ProductionFaultRuntime>>,
        cursor: SharedProductionFaultEvaluationCursor,
        observations: ProductionStorageObservations,
        devices: ProductionBlockDevices,
        world: World,
        owner: NodeId,
        target: ResolvedFaultTarget,
        signal_plan: &FaultSignalPlan,
        scenario_seed: ContentHash,
    ) -> Self {
        let mut opportunity_targets = signal_plan
            .bindings()
            .iter()
            .flat_map(|binding| binding.selector().resolved().targets())
            .filter(|candidate| block_targets_same_device(&target, candidate))
            .cloned()
            .collect::<std::collections::BTreeSet<_>>();
        opportunity_targets.insert(target.clone());
        let array_targets = signal_plan
            .bindings()
            .iter()
            .flat_map(|binding| binding.selector().resolved().targets())
            .filter(|candidate| {
                matches!(candidate, ResolvedFaultTarget::StorageArray { .. })
                    && storage_array_target_attaches_device(&world, candidate, &target)
            })
            .cloned()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        let baseline_array_id = world
            .fault_topology()
            .storage_arrays
            .iter()
            .find(|array| storage_array_attaches_device(&world, array, &target))
            .map(|array| array.id.as_str().to_owned());
        Self {
            runtime,
            cursor,
            observations,
            devices,
            world,
            owner,
            target,
            opportunity_targets: opportunity_targets.into_iter().collect(),
            array_targets,
            baseline_array_id,
            context: StorageFaultResolutionContext::new(scenario_seed),
            resource_limits: signal_plan.resource_limits(),
            formal_sink: FormalSinkSlot::none(),
            choice_pause: SharedLiveStorageChoicePause::new(),
        }
    }

    /// Attaches the lifecycle-owned pre-op storage choice pause controller.
    #[must_use]
    pub(in crate::vm_lifecycle) fn with_choice_pause(
        mut self,
        choice_pause: SharedLiveStorageChoicePause,
    ) -> Self {
        self.choice_pause = choice_pause;
        self
    }

    /// Previews a batch of opportunities for a `WRITE` or `FLUSH` request
    /// without mutating cursor, fault-runtime, or block-device state.
    ///
    /// Returns `Ok(Some(t_op))` when live storage choice pause is enabled and
    /// an un-overridden searchable binding choice applies at `t_op`.
    /// Already-overridden choices never pause.
    fn preview_storage_choice_pause(
        &self,
        op: BlockOp,
        request_sequence: u64,
        opportunities: &[crucible_engine::model::FaultOpportunity],
    ) -> Result<Option<u64>, QemuAsyncDriverRuntimeError> {
        if !matches!(op, BlockOp::Write | BlockOp::Flush) || !self.choice_pause.is_enabled() {
            return Ok(None);
        }
        let cursor_guard = self.cursor.lock().map_err(|_| {
            storage_error(
                "preview block fault choice pause",
                "production fault evaluation cursor lock is poisoned",
            )
        })?;
        let mut preview_cursor = cursor_guard.clone();
        drop(cursor_guard);
        let runtime = self.runtime.lock().map_err(|_| {
            storage_error(
                "preview block fault choice pause",
                "production fault runtime lock is poisoned",
            )
        })?;
        for opportunity in opportunities {
            let sequence = preview_cursor
                .next_sequence(opportunity.coordinate().virtual_ticks)
                .map_err(|error| storage_error("preview block fault choice pause", error))?;
            let preview = runtime
                .preview_host_opportunity(opportunity, sequence.same_coordinate)
                .map_err(|error| storage_error("preview block fault choice pause", error))?;
            if let Some(choice) = preview
                .search_choices
                .into_iter()
                .find(|choice| !choice.overridden)
            {
                let ticks = opportunity.coordinate().virtual_ticks;
                let paused = self
                    .choice_pause
                    .record_or_bypass(PendingStoragePreselectionCutpoint {
                        node: self.owner.clone(),
                        target: opportunity.target().clone(),
                        operation: opportunity.operation(),
                        phase: opportunity.phase(),
                        at: crucible_engine::VirtualTime { ticks },
                        request_sequence,
                        choice,
                        handed_off: false,
                    })
                    .map_err(|error| storage_error("record block fault choice pause", error))?;
                if paused {
                    return Ok(Some(ticks));
                }
            }
        }
        Ok(None)
    }

    /// Attaches a zero-perturbation formal-trace observer sink to this coordinator.
    #[must_use]
    pub(in crate::vm_lifecycle) fn with_formal_sink(
        mut self,
        sink: Arc<dyn FormalEventSink>,
    ) -> Self {
        self.set_formal_sink(Some(sink));
        self
    }

    /// Replaces or clears the formal-trace observer sink attached to this coordinator.
    pub(in crate::vm_lifecycle) fn set_formal_sink(
        &mut self,
        sink: Option<Arc<dyn FormalEventSink>>,
    ) {
        self.formal_sink.set(sink);
    }

    fn request_targets(&self, request: &BlockRequest) -> Vec<ResolvedFaultTarget> {
        self.opportunity_targets
            .iter()
            .filter(|target| block_target_intersects_request(target, request))
            .cloned()
            .collect()
    }

    fn range_targets(&self, offset: u64, count: u32) -> Vec<ResolvedFaultTarget> {
        self.opportunity_targets
            .iter()
            .filter(|target| block_target_intersects_range(target, offset, u64::from(count)))
            .cloned()
            .collect()
    }

    fn external_durability_satisfied(
        &self,
        opportunity: &crucible_device::block::BlockDeliveryOpportunity,
    ) -> Result<bool, QemuAsyncDriverRuntimeError> {
        let devices = self.devices.lock().map_err(|_| {
            storage_error(
                "check cross-device durability",
                "authoritative block-device registry is poisoned",
            )
        })?;
        for dependency in &opportunity.resolved.external_durability_dependencies {
            let destination_id = ContentHash {
                bytes: dependency.destination_device,
            };
            let destination = devices.get(&destination_id).cloned().ok_or_else(|| {
                storage_error(
                    "check cross-device durability",
                    format!(
                        "World block device {} has no authoritative live runtime",
                        destination_id.to_hex()
                    ),
                )
            })?;
            if !destination
                .satisfies_external_durability(*dependency)
                .map_err(|error| storage_error("check cross-device durability", error))?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn admit_media_rule_usage(
        &self,
        servicer: &QemuLiveBlockIoServicer,
        rules: &[ResolvedBlockMediaRule],
    ) -> Result<(), QemuAsyncDriverRuntimeError> {
        let (current, requested) = servicer
            .storage_media_rule_usage(rules)
            .map_err(|error| storage_error("measure retained block media intervals", error))?;
        reserve_storage_resource(
            "storage_media_intervals_per_device",
            current,
            requested,
            self.resource_limits,
        )
    }

    fn ensure_observed_tick(
        &self,
        ticks: u64,
        observed_guest_tick: u64,
    ) -> Result<(), QemuAsyncDriverRuntimeError> {
        if ticks > observed_guest_tick {
            return Err(storage_error(
                "validate block coordinate",
                "storage opportunity is later than the observed guest frontier",
            ));
        }
        Ok(())
    }

    fn evaluate_phase(
        &mut self,
        opportunity: &crucible_engine::model::FaultOpportunity,
        trace: Option<StorageOpportunityTraceContext>,
    ) -> Result<EvaluatedStoragePhase, QemuAsyncDriverRuntimeError> {
        let mut cursor = self.cursor.lock().map_err(|_| {
            storage_error(
                "sequence block fault opportunity",
                "production fault evaluation cursor lock is poisoned",
            )
        })?;
        let mut cursor_rollback = cursor.begin_rollback();
        let sequence = cursor
            .next_sequence_recorded(opportunity.coordinate().virtual_ticks, &mut cursor_rollback)
            .map_err(|error| storage_error("sequence block fault opportunity", error))?;
        let mut runtime = self.runtime.lock().map_err(|_| {
            storage_error(
                "evaluate block fault opportunity",
                "production fault runtime lock is poisoned",
            )
        })?;
        let evaluation =
            match runtime.evaluate_host_opportunity(opportunity, sequence.same_coordinate) {
                Ok(evaluation) => evaluation,
                Err(error) => {
                    cursor.rollback(cursor_rollback);
                    return Err(storage_error("evaluate block fault opportunity", error));
                }
            };
        let impulses = runtime.drain_host_impulses();
        if impulses.iter().any(|action| {
            action.target != *opportunity.target() || action.phase != opportunity.phase()
        }) {
            runtime.poison();
            return Err(storage_error(
                "evaluate block fault opportunity",
                "host impulse escaped its exact storage target or phase",
            ));
        }
        let mut actions = runtime
            .host_state()
            .matching(opportunity.target(), opportunity.phase())
            .cloned()
            .collect::<Vec<_>>();
        actions.extend(impulses);
        if let Err(error) =
            super::fault_implementation::require_storage_actions_implemented(actions.iter())
        {
            runtime.poison();
            return Err(storage_error(
                "evaluate block fault opportunity",
                format!(
                    "storage action is absent from the production implementation registry: {error}"
                ),
            ));
        }
        let mut observations = match self.observations.lock() {
            Ok(observations) => observations,
            Err(_) => {
                runtime.poison();
                return Err(storage_error(
                    "record block fault observations",
                    "storage observation queue lock is poisoned",
                ));
            }
        };
        if let Err(error) = observations.append(sequence.journal, evaluation.observations) {
            runtime.poison();
            return Err(error);
        }
        drop(observations);
        drop(runtime);
        if let Some(trace) = trace {
            self.formal_sink.emit(TraceChannel::FAULT_SIGNAL, || {
                FormalTraceEvent::StorageOpportunityEvaluated {
                    virtual_ticks: opportunity.coordinate().virtual_ticks,
                    guest_icount_snapshot: trace.guest_icount_snapshot,
                    request_icount: trace.request_icount,
                    effective_icount: trace.effective_icount,
                    same_coordinate_sequence: sequence.same_coordinate,
                    request_sequence: trace.request_sequence,
                    phase: opportunity.phase().as_str().to_owned(),
                    opportunity_id: opportunity.id().to_hex(),
                }
            });
        }
        Ok(EvaluatedStoragePhase {
            actions,
            same_coordinate_sequence: sequence.same_coordinate,
            journal_sequence: sequence.journal,
        })
    }

    fn persistent_flash_actions(
        &self,
        target: &ResolvedFaultTarget,
    ) -> Result<Vec<ResolvedBindingAction>, QemuAsyncDriverRuntimeError> {
        let runtime = self.runtime.lock().map_err(|_| {
            storage_error(
                "resolve physical storage persistence",
                "production fault runtime lock is poisoned",
            )
        })?;
        let actions = runtime
            .host_state()
            .matching(target, FaultPhase::Persist)
            .filter(|action| {
                matches!(
                    action.effect.specification(),
                    EffectSpecification::Storage(StorageEffectSpecification::FlashState { .. })
                )
            })
            .cloned()
            .collect::<Vec<_>>();
        super::fault_implementation::require_storage_actions_implemented(actions.iter()).map_err(
            |error| {
                storage_error(
                    "resolve physical storage persistence",
                    format!(
                        "storage action is absent from the production implementation registry: {error}"
                    ),
                )
            },
        )?;
        Ok(actions)
    }

    fn after_evaluation<T>(
        &self,
        operation: &'static str,
        result: Result<T, impl std::fmt::Display>,
    ) -> Result<T, QemuAsyncDriverRuntimeError> {
        match result {
            Ok(value) => Ok(value),
            Err(error) => {
                if let Ok(mut runtime) = self.runtime.lock() {
                    runtime.poison();
                }
                Err(storage_error(operation, error))
            }
        }
    }

    fn targets_attached_device(&self, target: &ResolvedFaultTarget) -> bool {
        let attached = match &self.target {
            ResolvedFaultTarget::BlockDevice { device }
            | ResolvedFaultTarget::BlockRange { device, .. } => device,
            _ => return false,
        };
        matches!(
            target,
            ResolvedFaultTarget::BlockDevice { device }
                | ResolvedFaultTarget::BlockRange { device, .. }
                if device == attached
        ) || self.controller_target_attaches_device(target, *attached)
    }

    fn controller_target_attaches_device(
        &self,
        target: &ResolvedFaultTarget,
        attached: ContentHash,
    ) -> bool {
        let ResolvedFaultTarget::StorageController {
            controller,
            namespace_or_path,
        } = target
        else {
            return false;
        };
        let Some(controller) = self
            .world
            .fault_topology()
            .storage_controllers
            .iter()
            .find(|candidate| candidate.id.as_str() == controller.as_str())
        else {
            return false;
        };
        let selected_is_path = controller
            .paths
            .iter()
            .any(|path| path.id.as_str() == namespace_or_path.as_str());
        controller.namespaces.iter().any(|namespace| {
            (selected_is_path || namespace.id.as_str() == namespace_or_path.as_str())
                && self.world.io_nodes().any(|node| {
                    node.id.name == namespace.device.as_str()
                        && node.fault_target_hash() == attached
                })
        })
    }

    fn attached_device_hash(&self) -> Result<ContentHash, QemuAsyncDriverRuntimeError> {
        match self.target {
            ResolvedFaultTarget::BlockDevice { device }
            | ResolvedFaultTarget::BlockRange { device, .. } => Ok(device),
            _ => Err(storage_error(
                "resolve attached block device",
                "production block coordinator target changed to a non-block target",
            )),
        }
    }

    fn resolve_request_directive(
        &self,
        target: &ResolvedFaultTarget,
        request: &BlockRequest,
        request_sequence: u64,
        opportunity: &crucible_engine::model::FaultOpportunity,
        actions: &[ResolvedBindingAction],
        // crucible-lint: allow stringly-error -- the coordinator trait's private adapter diagnostic is immediately wrapped by the lifecycle boundary.
    ) -> Result<crucible_device::block::ResolvedBlockFaultDirective, String> {
        let devices = Arc::clone(&self.devices);
        let mut read_source = move |device: ContentHash, offset: u64, count: u32| {
            let handle = devices
                .lock()
                .map_err(|_| String::from("authoritative block-device registry is poisoned"))?
                .get(&device)
                .cloned()
                .ok_or_else(|| {
                    format!(
                        "World block device {} has no authoritative live runtime",
                        device.to_hex()
                    )
                })?;
            handle
                .inspect_storage_visible(offset, count)
                .map_err(|error| error.to_string())
        };
        resolve_block_fault_directive(
            &self.world,
            target,
            request,
            request_sequence,
            opportunity,
            self.context,
            &mut read_source,
            actions,
        )
        .map_err(|error| error.to_string())
    }

    fn record_device_outcomes(
        &self,
        servicer: &mut QemuLiveBlockIoServicer,
        guest_icount: u64,
    ) -> Result<(), QemuAsyncDriverRuntimeError> {
        let result = self.try_record_device_outcomes(servicer, guest_icount);
        if result.is_err()
            && let Ok(mut runtime) = self.runtime.lock()
        {
            runtime.poison();
        }
        result
    }

    fn try_record_device_outcomes(
        &self,
        servicer: &mut QemuLiveBlockIoServicer,
        guest_icount: u64,
    ) -> Result<(), QemuAsyncDriverRuntimeError> {
        let outcomes = servicer
            .storage_outcomes()
            .map_err(|error| storage_error("inspect storage device outcomes", error))?;
        if outcomes.is_empty() {
            return Ok(());
        }
        let mut observations = Vec::with_capacity(outcomes.len());
        for outcome in &outcomes {
            let (ticks, evidence) = match outcome {
                BlockStorageOutcome::Service(outcome) => {
                    (outcome.finished_ticks, storage_service_evidence(outcome))
                }
                BlockStorageOutcome::Persistence(outcome) => {
                    (outcome.executed_ticks, persistence_media_evidence(outcome))
                }
            };
            self.ensure_observed_tick(ticks, guest_icount)?;
            observations.push((
                ticks,
                FaultObservation {
                    semantic_version: FAULT_RUNTIME_STATE_VERSION,
                    kind: FaultObservationKind::EffectApplied,
                    coordinate: FaultCoordinate {
                        virtual_ticks: ticks,
                        retired_instructions: None,
                    },
                    binding: None,
                    target: Some(self.target.clone()),
                    opportunity: None,
                    evidence,
                },
            ));
        }
        let mut cursor = self.cursor.lock().map_err(|_| {
            storage_error(
                "sequence storage device outcomes",
                "production fault evaluation cursor lock is poisoned",
            )
        })?;
        let mut queued = self.observations.lock().map_err(|_| {
            storage_error(
                "record storage device outcomes",
                "storage observation queue lock is poisoned",
            )
        })?;
        queued.ensure_capacity(observations.len())?;
        let mut cursor_rollback = cursor.begin_rollback();
        let mut batches = Vec::with_capacity(observations.len());
        for (ticks, observation) in observations {
            let sequence = match cursor.next_sequence_recorded(ticks, &mut cursor_rollback) {
                Ok(sequence) => sequence.journal,
                Err(error) => {
                    cursor.rollback(cursor_rollback);
                    return Err(storage_error("sequence storage device outcomes", error));
                }
            };
            batches.push((sequence, observation));
        }
        if let Err(error) = queued.append_batches(batches) {
            cursor.rollback(cursor_rollback);
            return Err(error);
        }
        let drained = servicer
            .drain_storage_outcomes()
            .map_err(|error| storage_error("acknowledge storage device outcomes", error))?;
        if drained != outcomes {
            return Err(storage_error(
                "record storage device outcomes",
                "storage outcome queues changed during their atomic journal commit",
            ));
        }
        Ok(())
    }

    pub(super) fn admit_head_request(
        &mut self,
        servicer: &mut QemuLiveBlockIoServicer,
        guest_icount_snapshot: u64,
    ) -> Result<AdmitHeadRequestOutcome, QemuAsyncDriverRuntimeError> {
        let pin = servicer
            .pin_next_request_completion()
            .map_err(|error| storage_error("pin live block request", error))?;
        let Some(observed) = pin.observed else {
            return Ok(AdmitHeadRequestOutcome::Empty);
        };
        let request = observed.request.ok_or_else(|| {
            storage_error(
                "decode live block request",
                "malformed block request payload",
            )
        })?;
        let request_bytes =
            u64::from(request.count).max(u64::try_from(request.data.len()).map_err(|_| {
                storage_resource_error(
                    FaultResourceLimitError::Representation {
                        field: "storage_request_bytes",
                        value: u64::MAX,
                    },
                    self.resource_limits,
                )
            })?);
        reserve_storage_resource(
            "storage_request_bytes",
            0,
            request_bytes,
            self.resource_limits,
        )?;
        let (pending_operations, largest_request) = servicer
            .storage_pending_operation_usage()
            .map_err(|error| storage_error("admit live block request", error))?;
        reserve_storage_resource(
            "storage_request_bytes",
            0,
            largest_request,
            self.resource_limits,
        )?;
        reserve_storage_resource(
            "storage_pending_operations",
            pending_operations,
            1,
            self.resource_limits,
        )?;
        let request_ticks = observed.request_icount;
        let effective_icount = guest_icount_snapshot.max(request_ticks);
        if effective_icount < request_ticks {
            return Err(storage_error(
                "validate block admission icount",
                format!(
                    "effective settlement icount {effective_icount} is behind admitted request icount {request_ticks}"
                ),
            ));
        }
        let trace = StorageOpportunityTraceContext {
            guest_icount_snapshot,
            request_icount: request_ticks,
            effective_icount,
            request_sequence: observed.request_sequence,
        };
        let coordinate = FaultCoordinate {
            virtual_ticks: request_ticks,
            retired_instructions: None,
        };
        let mut directive = crucible_device::block::ResolvedBlockFaultDirective::fault_free(
            &request,
            servicer
                .storage_fault_state()
                .map_err(|error| storage_error("inspect block fault state", error))?
                .config()
                .length_bytes,
        );
        directive.request_sequence = observed.request_sequence;
        directive.execution_ticks = request_ticks;
        let targets = self.request_targets(&request);
        if matches!(request.op, BlockOp::Write | BlockOp::Flush) && self.choice_pause.is_enabled() {
            let mut preview_opportunities = Vec::with_capacity(targets.len().saturating_mul(2));
            for phase in [FaultPhase::Admit, FaultPhase::Queue] {
                for target in &targets {
                    preview_opportunities.push(
                        block_request_fault_opportunity(
                            target.clone(),
                            &request,
                            observed.wire_digest,
                            phase,
                            coordinate,
                            observed.request_sequence,
                        )
                        .map_err(|error| {
                            storage_error("construct block request opportunity", error)
                        })?,
                    );
                }
            }
            if let Some(pause_tick) = self.preview_storage_choice_pause(
                request.op,
                observed.request_sequence,
                &preview_opportunities,
            )? {
                return Ok(AdmitHeadRequestOutcome::PausedForChoice(pause_tick));
            }
        }
        for phase in [FaultPhase::Admit, FaultPhase::Queue] {
            for target in &targets {
                let opportunity = block_request_fault_opportunity(
                    target.clone(),
                    &request,
                    observed.wire_digest,
                    phase,
                    coordinate,
                    observed.request_sequence,
                )
                .map_err(|error| storage_error("construct block request opportunity", error))?;
                let evaluation = self.evaluate_phase(&opportunity, Some(trace))?;
                let mut partial = self.after_evaluation(
                    "resolve block request phase",
                    self.resolve_request_directive(
                        target,
                        &request,
                        observed.request_sequence,
                        &opportunity,
                        &evaluation.actions,
                    ),
                )?;
                bind_recovery_subscription_sequence(
                    &mut partial,
                    evaluation.same_coordinate_sequence,
                );
                self.after_evaluation(
                    "compose block request phases",
                    merge_block_fault_phase_directive(&mut directive, phase, partial),
                )?;
            }
        }
        directive.execution_ticks = request_ticks;
        self.admit_media_rule_usage(servicer, &directive.media_rules)?;
        self.after_evaluation(
            "install block admission directive",
            servicer.install_storage_fault_directive(request.identity(), directive),
        )?;
        Ok(AdmitHeadRequestOutcome::Admitted(request_ticks))
    }

    fn settle_opportunities(
        &mut self,
        servicer: &mut QemuLiveBlockIoServicer,
        guest_icount_snapshot: u64,
        guest_icount: u64,
        now_ticks: u64,
        aggregate: &mut QemuLiveBlockIoServiceStep,
    ) -> Result<(), QemuAsyncDriverRuntimeError> {
        for _ in 0..HARD_STORAGE_SETTLE_STEPS {
            let mut installed = false;
            while let Some(opportunity) = servicer
                .next_storage_execution_opportunity(now_ticks)
                .map_err(|error| storage_error("inspect block execution opportunity", error))?
            {
                self.ensure_observed_tick(opportunity.ready_ticks, guest_icount)?;
                let trace = StorageOpportunityTraceContext {
                    guest_icount_snapshot,
                    request_icount: opportunity.request_icount,
                    effective_icount: guest_icount,
                    request_sequence: opportunity.request_sequence,
                };
                let coordinate = FaultCoordinate {
                    virtual_ticks: opportunity.ready_ticks,
                    retired_instructions: None,
                };
                let mut directive = opportunity.admission.clone();
                let targets = self.request_targets(&opportunity.request);
                if matches!(opportunity.request.op, BlockOp::Write | BlockOp::Flush)
                    && self.choice_pause.is_enabled()
                {
                    let mut preview_opportunities = Vec::with_capacity(targets.len());
                    for target in &targets {
                        preview_opportunities.push(
                            block_request_fault_opportunity(
                                target.clone(),
                                &opportunity.request,
                                opportunity.wire_digest,
                                FaultPhase::Resolve,
                                coordinate,
                                opportunity.request_sequence,
                            )
                            .map_err(|error| {
                                storage_error("construct block resolve opportunity", error)
                            })?,
                        );
                    }
                    if let Some(pause_tick) = self.preview_storage_choice_pause(
                        opportunity.request.op,
                        opportunity.request_sequence,
                        &preview_opportunities,
                    )? {
                        aggregate.choice_pause_icount = Some(pause_tick);
                        return Ok(());
                    }
                }
                for target in targets {
                    let fault_opportunity = block_request_fault_opportunity(
                        target.clone(),
                        &opportunity.request,
                        opportunity.wire_digest,
                        FaultPhase::Resolve,
                        coordinate,
                        opportunity.request_sequence,
                    )
                    .map_err(|error| storage_error("construct block resolve opportunity", error))?;
                    let evaluation = self.evaluate_phase(&fault_opportunity, Some(trace))?;
                    let mut partial = self.after_evaluation(
                        "resolve block resolve phase",
                        self.resolve_request_directive(
                            &target,
                            &opportunity.request,
                            opportunity.request_sequence,
                            &fault_opportunity,
                            &evaluation.actions,
                        ),
                    )?;
                    bind_recovery_subscription_sequence(
                        &mut partial,
                        evaluation.same_coordinate_sequence,
                    );
                    self.after_evaluation(
                        "compose block resolve phase",
                        merge_block_fault_phase_directive(
                            &mut directive,
                            FaultPhase::Resolve,
                            partial,
                        ),
                    )?;
                }
                let array_policy = self.evaluate_array_phase(
                    &opportunity.request,
                    opportunity.request_sequence,
                    opportunity.wire_digest,
                    FaultPhase::Resolve,
                    coordinate,
                    trace,
                )?;
                self.compose_array_phase(
                    &mut directive,
                    array_policy.as_ref(),
                    &opportunity.request,
                    FaultPhase::Resolve,
                )?;
                directive.execution_ticks = opportunity.ready_ticks;
                self.admit_media_rule_usage(servicer, &directive.media_rules)?;
                self.after_evaluation(
                    "install block resolve directive",
                    servicer.install_storage_execution_directive(ResolvedBlockExecutionDirective {
                        opportunity,
                        directive,
                    }),
                )?;
                installed = true;
            }
            while let Some(opportunity) = servicer
                .next_storage_request_persistence_opportunity(now_ticks)
                .map_err(|error| storage_error("inspect block persistence opportunity", error))?
            {
                self.ensure_observed_tick(opportunity.ready_ticks, guest_icount)?;
                let trace = StorageOpportunityTraceContext {
                    guest_icount_snapshot,
                    request_icount: opportunity.request_icount,
                    effective_icount: guest_icount,
                    request_sequence: opportunity.request_sequence,
                };
                let coordinate = FaultCoordinate {
                    virtual_ticks: opportunity.ready_ticks,
                    retired_instructions: None,
                };
                let mut directive = opportunity.resolved.clone();
                let targets = self.request_targets(&opportunity.request);
                if matches!(opportunity.request.op, BlockOp::Write | BlockOp::Flush)
                    && self.choice_pause.is_enabled()
                {
                    let mut preview_opportunities = Vec::with_capacity(targets.len());
                    for target in &targets {
                        preview_opportunities.push(
                            block_request_persistence_fault_opportunity(
                                target.clone(),
                                &opportunity,
                                coordinate,
                            )
                            .map_err(|error| {
                                storage_error("construct block persist opportunity", error)
                            })?,
                        );
                    }
                    if let Some(pause_tick) = self.preview_storage_choice_pause(
                        opportunity.request.op,
                        opportunity.request_sequence,
                        &preview_opportunities,
                    )? {
                        aggregate.choice_pause_icount = Some(pause_tick);
                        return Ok(());
                    }
                }
                for target in targets {
                    let fault_opportunity = block_request_persistence_fault_opportunity(
                        target.clone(),
                        &opportunity,
                        coordinate,
                    )
                    .map_err(|error| storage_error("construct block persist opportunity", error))?;
                    let evaluation = self.evaluate_phase(&fault_opportunity, Some(trace))?;
                    let mut partial = self.after_evaluation(
                        "resolve block persist phase",
                        self.resolve_request_directive(
                            &target,
                            &opportunity.request,
                            opportunity.request_sequence,
                            &fault_opportunity,
                            &evaluation.actions,
                        ),
                    )?;
                    bind_recovery_subscription_sequence(
                        &mut partial,
                        evaluation.same_coordinate_sequence,
                    );
                    self.after_evaluation(
                        "compose block persist phase",
                        merge_block_fault_phase_directive(
                            &mut directive,
                            FaultPhase::Persist,
                            partial,
                        ),
                    )?;
                }
                let mut array_actions = Vec::new();
                for target in self.array_targets.clone() {
                    let fault_opportunity = block_request_persistence_fault_opportunity(
                        target,
                        &opportunity,
                        coordinate,
                    )
                    .map_err(|error| {
                        storage_error("construct storage array persist opportunity", error)
                    })?;
                    let evaluation = self.evaluate_phase(&fault_opportunity, Some(trace))?;
                    array_actions.extend(evaluation.actions);
                }
                let array_policy = self
                    .active_array_policy(&array_actions)
                    .map_err(|error| storage_error("resolve storage array policy", error))?;
                directive.execution_ticks = opportunity.ready_ticks;
                if !directive.persistence_transforms.is_empty() {
                    directive.persistence_admitted_ticks = opportunity.ready_ticks;
                }
                self.admit_media_rule_usage(servicer, &directive.media_rules)?;
                let resolved = ResolvedBlockRequestPersistenceDirective {
                    opportunity,
                    directive,
                };
                let source = servicer.shared_device();
                if matches!(
                    resolved.opportunity.request.op,
                    BlockOp::Write | BlockOp::Discard | BlockOp::Flush
                ) && let Some(policy) = array_policy
                {
                    let planned = match resolved.opportunity.request.op {
                        BlockOp::Write => self.array_write_destinations(
                            &policy,
                            &resolved.opportunity.request,
                            resolved.directive.execution_ticks,
                        ),
                        BlockOp::Discard => self.array_discard_destinations(
                            &policy,
                            &resolved.opportunity.request,
                            &source,
                            resolved.directive.execution_ticks,
                        ),
                        BlockOp::Flush => self
                            .array_flush_destinations(
                                &policy,
                                resolved.opportunity.request.request_id,
                            )
                            .map(|destinations| (destinations, Vec::new())),
                        BlockOp::Read | BlockOp::GetLength => {
                            return Err(storage_error(
                                "plan storage array persistence",
                                "non-mutating operation entered array persistence",
                            ));
                        }
                    };
                    let (destinations, dirty_writes) = match planned {
                        Ok(destinations) => destinations,
                        Err(StorageArrayError::QuorumUnavailable) => {
                            let mut failed = resolved;
                            failed.directive.error_result = Some(policy.failure_result);
                            self.after_evaluation(
                                "install failed storage array persistence",
                                servicer.install_storage_request_persistence_directive(failed),
                            )?;
                            installed = true;
                            continue;
                        }
                        Err(error) => {
                            return Err(storage_error("plan storage array persistence", error));
                        }
                    };
                    let source_id = self.attached_device_hash()?;
                    self.after_evaluation(
                        "install storage array persistence",
                        source.install_multi_device_mutation(
                            source_id,
                            &destinations,
                            &dirty_writes,
                            resolved,
                        ),
                    )?;
                } else if let BlockFaultWriteDisposition::Misdirected {
                    destination: BlockFaultMisdirectionDestination::ExternalDevice(bytes),
                    ..
                } = &resolved.directive.write_disposition
                {
                    let destination_id = ContentHash { bytes: *bytes };
                    let destination = self
                        .devices
                        .lock()
                        .map_err(|_| {
                            storage_error(
                                "install cross-device block persistence",
                                "authoritative block-device registry is poisoned",
                            )
                        })?
                        .get(&destination_id)
                        .cloned()
                        .ok_or_else(|| {
                            storage_error(
                                "install cross-device block persistence",
                                format!(
                                    "World block device {} has no authoritative live runtime",
                                    destination_id.to_hex()
                                ),
                            )
                        })?;
                    let source = servicer.shared_device();
                    let source_id = self.attached_device_hash()?;
                    self.after_evaluation(
                        "install cross-device block persistence",
                        source.install_cross_device_misdirected_persistence(
                            source_id,
                            &destination,
                            destination_id,
                            resolved,
                        ),
                    )?;
                } else {
                    self.after_evaluation(
                        "install block persist directive",
                        servicer.install_storage_request_persistence_directive(resolved),
                    )?;
                }
                installed = true;
            }
            while let Some(opportunity) = servicer
                .next_storage_persistence_opportunity(now_ticks)
                .map_err(|error| {
                storage_error("inspect physical persistence opportunity", error)
            })? {
                self.ensure_observed_tick(opportunity.ready_ticks, guest_icount)?;
                let coordinate = FaultCoordinate {
                    virtual_ticks: opportunity.ready_ticks,
                    retired_instructions: None,
                };
                let mut flash_rules = Vec::new();
                for target in self.range_targets(opportunity.offset, opportunity.count) {
                    let fault_opportunity = block_persistence_fault_opportunity(
                        target.clone(),
                        &opportunity,
                        coordinate,
                    )
                    .map_err(|error| {
                        storage_error("construct physical persistence opportunity", error)
                    })?;
                    let actions = self.persistent_flash_actions(&target)?;
                    let mut partial = resolve_block_persistence_media_directive(
                        &self.world,
                        &target,
                        &opportunity,
                        &fault_opportunity,
                        self.context,
                        actions.iter(),
                    )
                    .map_err(|error| storage_error("resolve physical persistence", error))?;
                    flash_rules.append(&mut partial.flash_rules);
                }
                flash_rules.sort_by_key(|rule| rule.contributor);
                let directive = crucible_device::block::ResolvedBlockPersistenceMediaDirective {
                    opportunity: opportunity.clone(),
                    flash_rules,
                };
                servicer
                    .install_storage_persistence_media_directive(directive)
                    .map_err(|error| {
                        storage_error("install physical persistence directive", error)
                    })?;
                installed = true;
            }
            let (delivery, completed_ticks) = servicer
                .advance_storage_to_with_completions(guest_icount)
                .map_err(|error| storage_error("advance coordinated block device", error))?;
            if !completed_ticks.is_empty() {
                self.observations
                    .lock()
                    .map_err(|_| {
                        storage_error("record block I/O completions", "journal is poisoned")
                    })?
                    .append_io_completions(completed_ticks.into_iter().map(|completion_ticks| {
                        PendingIoCompletion {
                            completion_ticks,
                            node: self.owner.clone(),
                            kind: crucible_engine::IoEventKind::Any,
                        }
                    }))?;
            }
            absorb_delivery(aggregate, delivery)?;
            self.record_device_outcomes(servicer, guest_icount)?;
            let mut delivery_installed = false;
            let mut delivered_disk_ops = Vec::new();
            while let Some(opportunity) = servicer
                .next_storage_delivery_opportunity(now_ticks)
                .map_err(|error| storage_error("inspect block delivery opportunity", error))?
            {
                // An externally redirected write is not merely delayed by the
                // destination's predicted horizon. Delivery is held until the
                // authoritative destination confirms that the exact cache
                // sequence is inside its actual durable frontier. This also
                // makes equal-coordinate node ordering harmless.
                if !self.external_durability_satisfied(&opportunity)? {
                    break;
                }
                self.ensure_observed_tick(opportunity.ready_ticks, guest_icount)?;
                let trace = StorageOpportunityTraceContext {
                    guest_icount_snapshot,
                    request_icount: opportunity.request_icount,
                    effective_icount: guest_icount,
                    request_sequence: opportunity.request_sequence,
                };
                let coordinate = FaultCoordinate {
                    virtual_ticks: opportunity.ready_ticks,
                    retired_instructions: None,
                };
                let mut directive = opportunity.resolved.clone();
                let targets = self.request_targets(&opportunity.request);
                if matches!(opportunity.request.op, BlockOp::Write | BlockOp::Flush)
                    && self.choice_pause.is_enabled()
                {
                    let mut preview_opportunities = Vec::with_capacity(targets.len());
                    for target in &targets {
                        preview_opportunities.push(
                            block_delivery_fault_opportunity(
                                target.clone(),
                                &opportunity,
                                coordinate,
                            )
                            .map_err(|error| {
                                storage_error("construct block delivery opportunity", error)
                            })?,
                        );
                    }
                    if let Some(pause_tick) = self.preview_storage_choice_pause(
                        opportunity.request.op,
                        opportunity.request_sequence,
                        &preview_opportunities,
                    )? {
                        aggregate.choice_pause_icount = Some(pause_tick);
                        return Ok(());
                    }
                }
                for target in targets {
                    let fault_opportunity =
                        block_delivery_fault_opportunity(target.clone(), &opportunity, coordinate)
                            .map_err(|error| {
                                storage_error("construct block delivery opportunity", error)
                            })?;
                    let evaluation = self.evaluate_phase(&fault_opportunity, Some(trace))?;
                    let mut partial = self.after_evaluation(
                        "resolve block delivery phase",
                        self.resolve_request_directive(
                            &target,
                            &opportunity.request,
                            opportunity.request_sequence,
                            &fault_opportunity,
                            &evaluation.actions,
                        ),
                    )?;
                    bind_recovery_subscription_sequence(
                        &mut partial,
                        evaluation.same_coordinate_sequence,
                    );
                    self.after_evaluation(
                        "compose block delivery phase",
                        merge_block_fault_phase_directive(
                            &mut directive,
                            FaultPhase::Deliver,
                            partial,
                        ),
                    )?;
                }
                let disk_op_record =
                    self.formal_sink.is_enabled(TraceChannel::DISK_IO).then(|| {
                        let (logical_block_bytes, completion_durability, fallback_frontier) =
                            servicer
                                .storage_fault_state()
                                .map(|state| {
                                    (
                                        state.config().atomic_write_bytes,
                                        state.config().completion_durability,
                                        state.actual_durable_frontier(),
                                    )
                                })
                                .unwrap_or((
                                    512,
                                    crucible_device::block::BlockCompletionDurability::VolatileCacheAccepted,
                                    0,
                                ));
                        let block_bytes = u64::from(logical_block_bytes.max(1));
                        let (status_ok, status_code, errno) =
                            block_response_status_fields(&opportunity.response);
                        let fua = block_op_is_fua(
                            opportunity.request.op,
                            opportunity.required_durable_frontier,
                            completion_durability,
                        );
                        let payload_prefix_hex = block_op_payload_prefix_hex(
                            &opportunity.request,
                            &opportunity.response,
                        );
                        (
                            opportunity.ready_ticks,
                            block_op_kind_name(opportunity.request.op),
                            opportunity.request.offset / block_bytes,
                            opportunity.request.count,
                            fallback_frontier,
                            status_ok,
                            status_code,
                            errno,
                            fua,
                            payload_prefix_hex,
                        )
                    });
                self.after_evaluation(
                    "install block delivery directive",
                    servicer.install_storage_delivery_directive(ResolvedBlockDeliveryDirective {
                        opportunity,
                        directive,
                    }),
                )?;
                if let Some(record) = disk_op_record {
                    delivered_disk_ops.push(record);
                }
                delivery_installed = true;
                installed = true;
            }
            if delivery_installed {
                let (delivery, completed_ticks) = servicer
                    .advance_storage_to_with_completions(guest_icount)
                    .map_err(|error| {
                        storage_error("publish coordinated block completion", error)
                    })?;
                if !completed_ticks.is_empty() {
                    self.observations
                        .lock()
                        .map_err(|_| {
                            storage_error("record block I/O completions", "journal is poisoned")
                        })?
                        .append_io_completions(completed_ticks.into_iter().map(
                            |completion_ticks| PendingIoCompletion {
                                completion_ticks,
                                node: self.owner.clone(),
                                kind: crucible_engine::IoEventKind::Any,
                            },
                        ))?;
                }
                absorb_delivery(aggregate, delivery)?;
                self.record_device_outcomes(servicer, guest_icount)?;
                if !delivered_disk_ops.is_empty() {
                    let post_frontier = servicer
                        .storage_fault_state()
                        .ok()
                        .map(|state| state.actual_durable_frontier());
                    for (
                        virtual_time_ticks,
                        op_kind,
                        lba,
                        len_bytes,
                        fallback_frontier,
                        status_ok,
                        status_code,
                        errno,
                        fua,
                        payload_prefix_hex,
                    ) in delivered_disk_ops
                    {
                        let durable_frontier_epoch = post_frontier.unwrap_or(fallback_frontier);
                        self.formal_sink.emit(TraceChannel::DISK_IO, || {
                            FormalTraceEvent::DiskOpObserved {
                                virtual_time_ticks,
                                node_id: self.owner.name.clone(),
                                op_kind: op_kind.to_owned(),
                                lba,
                                len_bytes,
                                epoch: durable_frontier_epoch,
                                status_ok,
                                status_code,
                                errno,
                                durable_frontier_epoch,
                                fua,
                                payload_prefix_hex,
                            }
                        });
                    }
                }
            }
            let has_more_due = servicer
                .next_storage_execution_opportunity(now_ticks)
                .map_err(|error| storage_error("inspect block execution opportunity", error))?
                .is_some()
                || servicer
                    .next_storage_request_persistence_opportunity(now_ticks)
                    .map_err(|error| storage_error("inspect block persistence opportunity", error))?
                    .is_some()
                || servicer
                    .next_storage_persistence_opportunity(now_ticks)
                    .map_err(|error| {
                        storage_error("inspect physical persistence opportunity", error)
                    })?
                    .is_some();
            if !installed && !has_more_due {
                return Ok(());
            }
        }
        Err(storage_error(
            "settle block fault opportunities",
            "storage opportunity transitions exceeded the hard bound",
        ))
    }

    pub(super) fn verify_post_settlement_invariants(
        &self,
        servicer: &QemuLiveBlockIoServicer,
        effective_icount: u64,
        admitted_request_ticks: Option<u64>,
    ) -> Result<(), QemuAsyncDriverRuntimeError> {
        if let Some(request_ticks) = admitted_request_ticks
            && effective_icount < request_ticks
        {
            if let Ok(mut runtime) = self.runtime.lock() {
                runtime.poison();
            }
            return Err(storage_error(
                "verify settled block icount",
                format!(
                    "effective settlement icount {effective_icount} is behind admitted request icount {request_ticks}"
                ),
            ));
        }
        if let Some(opportunity) = servicer
            .next_storage_execution_opportunity(effective_icount)
            .map_err(|error| storage_error("verify settled block execution opportunities", error))?
        {
            if let Ok(mut runtime) = self.runtime.lock() {
                runtime.poison();
            }
            return Err(storage_error(
                "verify settled block execution opportunities",
                format!(
                    "block execution opportunity for request sequence {} at ready_ticks {} remained unsettled at effective_icount {}",
                    opportunity.request_sequence, opportunity.ready_ticks, effective_icount
                ),
            ));
        }
        if let Some(opportunity) = servicer
            .next_storage_request_persistence_opportunity(effective_icount)
            .map_err(|error| {
                storage_error("verify settled block persistence opportunities", error)
            })?
        {
            if let Ok(mut runtime) = self.runtime.lock() {
                runtime.poison();
            }
            return Err(storage_error(
                "verify settled block persistence opportunities",
                format!(
                    "block persistence opportunity for request sequence {} at ready_ticks {} remained unsettled at effective_icount {}",
                    opportunity.request_sequence, opportunity.ready_ticks, effective_icount
                ),
            ));
        }
        if let Some(opportunity) = servicer
            .next_storage_delivery_opportunity(effective_icount)
            .map_err(|error| storage_error("verify settled block delivery opportunities", error))?
            && self.external_durability_satisfied(&opportunity)?
        {
            if let Ok(mut runtime) = self.runtime.lock() {
                runtime.poison();
            }
            return Err(storage_error(
                "verify settled block delivery opportunities",
                format!(
                    "block delivery opportunity for request sequence {} at ready_ticks {} remained unsettled at effective_icount {}",
                    opportunity.request_sequence, opportunity.ready_ticks, effective_icount
                ),
            ));
        }
        Ok(())
    }
}

const fn block_op_kind_name(op: BlockOp) -> &'static str {
    match op {
        BlockOp::Read => "read",
        BlockOp::Write => "write",
        BlockOp::Flush => "flush",
        BlockOp::GetLength => "get_length",
        BlockOp::Discard => "discard",
    }
}
