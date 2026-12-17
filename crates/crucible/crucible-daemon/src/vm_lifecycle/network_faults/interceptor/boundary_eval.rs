//! Boundary evaluation and availability-transition staging for the network interceptor.

use super::*;

impl ProductionFaultNetworkInterceptor {
    /// Evaluates one ordered scheduler boundary through the owned continuation.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the per-coordinate sequence overflows or
    /// the production runtime rejects evaluation.
    #[cfg(test)]
    pub(in crate::vm_lifecycle) fn evaluate_boundary(
        &mut self,
        coordinate: FaultCoordinate,
        scheduler: &mut SingleScheduler,
        backend: &mut QemuNodeSet,
        pending_outputs: &mut Vec<crucible_engine::BackendNetworkOutput>,
    ) -> Result<SchedulerEventLogAppend, SchedulerError> {
        self.evaluate_boundary_with_event_reservation(
            coordinate,
            scheduler,
            backend,
            pending_outputs,
            (0, 0),
        )
    }

    pub(in crate::vm_lifecycle) fn evaluate_boundary_with_event_reservation(
        &mut self,
        coordinate: FaultCoordinate,
        scheduler: &mut SingleScheduler,
        backend: &mut QemuNodeSet,
        pending_outputs: &mut Vec<crucible_engine::BackendNetworkOutput>,
        reserved_event_usage: (u64, u64),
    ) -> Result<SchedulerEventLogAppend, SchedulerError> {
        let mut cursor = self
            .cursor
            .lock()
            .map_err(|_| SchedulerError::BoundaryViolation {
                message: String::from("production fault evaluation cursor lock is poisoned"),
            })?;
        let mut cursor_rollback = cursor.begin_rollback();
        let sequence =
            cursor.next_sequence_recorded(coordinate.virtual_ticks, &mut cursor_rollback)?;
        let mut staged_scheduler = scheduler.clone();
        let mut staged_pending = pending_outputs.clone();
        let mut staged_effect_state = Arc::clone(&self.effect_state);
        let shared_runtime = Arc::clone(&self.runtime);
        let mut runtime = shared_runtime
            .lock()
            .map_err(|_| SchedulerError::BoundaryViolation {
                message: String::from("production fault runtime lock is poisoned"),
            })?;
        let host_before = runtime.host_state().clone();
        let mut evaluation = match runtime.evaluate_boundary_with_event_reservation(
            coordinate,
            sequence.same_coordinate,
            backend,
            reserved_event_usage.0,
            reserved_event_usage.1,
        ) {
            Ok(evaluation) => evaluation,
            Err(error) => {
                cursor.rollback(cursor_rollback);
                return Err(SchedulerError::BoundaryViolation {
                    message: format!("signal fault boundary failed closed: {error}"),
                });
            }
        };
        let staged = (|| {
            let impulses = runtime.drain_host_impulses();
            staged_scheduler
                .record_pending_signal_fault_search_frontiers(runtime.drain_search_choices())?;
            if impulses
                .iter()
                .any(|action| action.phase != FaultPhase::Boundary)
            {
                return Err(SchedulerError::BoundaryViolation {
                    message: String::from("network boundary produced a non-boundary impulse"),
                });
            }
            let network_actions = evaluation
                .actions
                .iter()
                .filter(|action| {
                    matches!(
                        action.effect.specification(),
                        EffectSpecification::Network(_)
                    )
                })
                .cloned()
                .collect::<Vec<_>>();
            super::fault_implementation::require_network_actions_implemented(
                network_actions.iter(),
            )
            .map_err(|error| SchedulerError::BoundaryViolation {
                message: format!(
                    "network action is absent from the production implementation registry: {error}"
                ),
            })?;
            let mut network_boundary_actions = network_actions
                .iter()
                .filter(|action| action.phase == FaultPhase::Boundary)
                .cloned()
                .collect::<Vec<_>>();
            let mut storage_boundary_actions =
                super::super::quantum_loop::collect_coupled_volatile_cache_loss_actions(
                    &evaluation.actions,
                );
            for action in impulses {
                match action.effect.specification() {
                    EffectSpecification::Network(_) => {
                        super::fault_implementation::require_network_actions_implemented([
                            &action,
                        ])
                        .map_err(|error| SchedulerError::BoundaryViolation {
                            message: format!(
                                "network impulse is absent from the production implementation registry: {error}"
                            ),
                        })?;
                        network_boundary_actions.push(action);
                    }
                    EffectSpecification::Storage(_) => storage_boundary_actions.push(action),
                    EffectSpecification::Node(_) => {
                        return Err(SchedulerError::BoundaryViolation {
                            message: String::from(
                                "node action escaped the QEMU boundary adapter as a host impulse",
                            ),
                        });
                    }
                }
            }
            let _custody_release_due =
                if staged_effect_state.custody_queues.is_empty() && network_actions.is_empty() {
                    false
                } else {
                    route::apply_network_custody_removals(
                        Arc::make_mut(&mut staged_effect_state),
                        &mut staged_pending,
                        &network_actions,
                        coordinate.virtual_ticks,
                    )?
                };
            let boundary_due = staged_effect_state
                .boundary
                .next_wakeup_ticks(coordinate.virtual_ticks)
                .is_some_and(|wakeup| wakeup <= coordinate.virtual_ticks);
            let mut boundary_application = if network_boundary_actions.is_empty()
                && !boundary_due
                && staged_effect_state.boundary.is_empty()
            {
                boundary::BoundaryNetworkApplication {
                    next_wakeup_ticks: None,
                    ..Default::default()
                }
            } else {
                Arc::make_mut(&mut staged_effect_state)
                    .boundary
                    .apply_actions(coordinate, network_boundary_actions, &self.topology)?
            };
            let mut ready_control_events =
                std::mem::take(&mut boundary_application.ready_control_events);
            let mut control_index = 0_usize;
            while control_index < ready_control_events.len() {
                if ready_control_events.len() > 262_144 {
                    return Err(SchedulerError::BoundaryViolation {
                        message: String::from(
                            "network control-event batch exceeds the hard action bound",
                        ),
                    });
                }
                let event = ready_control_events[control_index].clone();
                control_index += 1;
                let opportunity_sequence = cursor.next_sequence(coordinate.virtual_ticks)?;
                let opportunity = FaultOpportunity::new(
                    event.action.target.clone(),
                    event.operation,
                    FaultPhase::Resolve,
                    coordinate,
                    opportunity_sequence.same_coordinate,
                    None,
                    OpportunityPayload::NetworkControl {
                        technology: event.technology.clone(),
                        event_sequence: event.sequence,
                        request_digest: event.action.committed_state_id(),
                        result_schema: event.result_schema.clone(),
                        result_digest: event.result_digest,
                    },
                )
                .map_err(|error| SchedulerError::BoundaryViolation {
                    message: format!("construct network control opportunity: {error}"),
                })?;
                let control_evaluation = runtime
                    .evaluate_opportunity(
                        &opportunity,
                        opportunity_sequence.same_coordinate,
                        backend,
                    )
                    .map_err(|error| SchedulerError::BoundaryViolation {
                        message: format!("signal network control opportunity failed: {error}"),
                    })?;
                if !runtime.drain_host_impulses().is_empty() {
                    return Err(SchedulerError::BoundaryViolation {
                        message: String::from(
                            "network control opportunity produced a boundary impulse",
                        ),
                    });
                }
                evaluation
                    .observations
                    .extend(control_evaluation.observations);
                evaluation.next_wakeup_ticks = earliest_wakeup(
                    evaluation.next_wakeup_ticks,
                    control_evaluation.next_wakeup_ticks,
                );
                super::fault_implementation::require_network_actions_implemented(
                    control_evaluation.actions.iter(),
                )
                .map_err(|error| SchedulerError::BoundaryViolation {
                    message: format!(
                        "network control action is absent from the production implementation registry: {error}"
                    ),
                })?;
                let transformed = apply_network_control_transforms(
                    event,
                    &control_evaluation.actions,
                    &self.topology,
                )?;
                let Some(transformed) = transformed else {
                    continue;
                };
                let mut applied = Arc::make_mut(&mut staged_effect_state)
                    .boundary
                    .apply_ready_control_event(coordinate, transformed, &self.topology)?;
                boundary_application.next_wakeup_ticks = earliest_wakeup(
                    boundary_application.next_wakeup_ticks,
                    applied.next_wakeup_ticks,
                );
                boundary_application
                    .clear_queued_targets
                    .append(&mut applied.clear_queued_targets);
                boundary_application
                    .clear_table_targets
                    .append(&mut applied.clear_table_targets);
                boundary_application
                    .address_discontinuities
                    .append(&mut applied.address_discontinuities);
                boundary_application
                    .route_transitions
                    .append(&mut applied.route_transitions);
                boundary_application
                    .control_outcomes
                    .append(&mut applied.control_outcomes);
                ready_control_events.append(&mut applied.ready_control_events);
            }
            for outcome in &boundary_application.control_outcomes {
                evaluation.observations.push(FaultObservation {
                    semantic_version: FAULT_RUNTIME_STATE_VERSION,
                    kind: FaultObservationKind::EffectRejected,
                    coordinate,
                    binding: Some(outcome.action.binding.clone()),
                    target: Some(outcome.action.target.clone()),
                    opportunity: outcome.action.opportunity,
                    evidence: control_plane_outcome_evidence(outcome)?,
                });
            }
            for (target, queue_targets, downtime_nanos) in
                &boundary_application.drain_queued_targets
            {
                let unavailable_from = queue_targets
                    .iter()
                    .filter_map(|queue_target| staged_effect_state.queues.get(queue_target))
                    .flat_map(|queue| queue.reservations.iter())
                    .map(|reservation| reservation.finish_ticks)
                    .max()
                    .unwrap_or(coordinate.virtual_ticks)
                    .max(coordinate.virtual_ticks);
                Arc::make_mut(&mut staged_effect_state)
                    .boundary
                    .defer_outage_until_queues_drain(target, unavailable_from, *downtime_nanos)?;
            }
            boundary_application.next_wakeup_ticks = staged_effect_state
                .boundary
                .next_wakeup_ticks(coordinate.virtual_ticks);
            for target in boundary_application.clear_queued_targets {
                if staged_effect_state.queues.contains_key(&target)
                    && let Some(queue) = Arc::make_mut(&mut staged_effect_state)
                        .queues
                        .remove(&target)
                {
                    let removed = queue
                        .reservations
                        .into_iter()
                        .map(|reservation| reservation.opportunity)
                        .collect::<BTreeSet<_>>();
                    staged_pending.retain(|output| {
                        output
                            .fault_continuation
                            .cursor()
                            .queue_opportunity()
                            .is_none_or(|opportunity| !removed.contains(&opportunity))
                    });
                }
            }
            if !boundary_application.clear_table_targets.is_empty() {
                let state = Arc::make_mut(&mut staged_effect_state);
                for target in boundary_application.clear_table_targets {
                    state
                        .state_machines
                        .retain(|key, _machine| key.target != target);
                    state
                        .connection_tables
                        .retain(|key, _table| key.target != target);
                }
            }
            let mut removed_attachment_opportunities = BTreeSet::new();
            for target in &boundary_application.address_discontinuities {
                let crucible_engine::model::ResolvedFaultTarget::NetworkAttachment {
                    endpoint, ..
                } = target
                else {
                    return Err(SchedulerError::BoundaryViolation {
                        message: String::from(
                            "association address discontinuity did not target an attachment",
                        ),
                    });
                };
                staged_pending.retain(|output| {
                    let affected = output.source.name == endpoint.as_str()
                        || output.destination.name == endpoint.as_str()
                        || output
                            .fault_continuation
                            .cursor()
                            .completed_phases()
                            .iter()
                            .any(|completed| &completed.target == target);
                    if affected
                        && let Some(opportunity) =
                            output.fault_continuation.cursor().queue_opportunity()
                    {
                        removed_attachment_opportunities.insert(opportunity);
                    }
                    !affected
                });
                for link in &self.links {
                    let (endpoint_a, endpoint_b) = link.endpoints();
                    if endpoint_a.name == endpoint.as_str() || endpoint_b.name == endpoint.as_str()
                    {
                        let _a_to_b = staged_scheduler
                            .drop_network_inflight_for_route(endpoint_a, endpoint_b)?;
                        let _b_to_a = staged_scheduler
                            .drop_network_inflight_for_route(endpoint_b, endpoint_a)?;
                    }
                }
            }
            if !removed_attachment_opportunities.is_empty() {
                for queue in Arc::make_mut(&mut staged_effect_state).queues.values_mut() {
                    queue.reservations.retain(|reservation| {
                        !removed_attachment_opportunities.contains(&reservation.opportunity)
                    });
                }
            }
            let mut removed_route_opportunities = BTreeSet::new();
            for transition in &boundary_application.route_transitions {
                staged_pending.retain_mut(|output| {
                    if output.fault_continuation.cursor().route_path_version()
                        != Some(&transition.old_route)
                    {
                        return true;
                    }
                    match transition.policy {
                        NetworkInFlightPolicy::Preserve => true,
                        NetworkInFlightPolicy::Reevaluate => {
                            output
                                .fault_continuation
                                .cursor_mut()
                                .reevaluate_route_path();
                            true
                        }
                        NetworkInFlightPolicy::Drop | NetworkInFlightPolicy::TypedError => {
                            if let Some(opportunity) =
                                output.fault_continuation.cursor().queue_opportunity()
                            {
                                removed_route_opportunities.insert(opportunity);
                            }
                            false
                        }
                    }
                });
                if matches!(
                    transition.policy,
                    NetworkInFlightPolicy::Drop | NetworkInFlightPolicy::TypedError
                ) {
                    let crucible_engine::model::ResolvedFaultTarget::NetworkPath {
                        direction, ..
                    } = &transition.target
                    else {
                        return Err(SchedulerError::BoundaryViolation {
                            message: String::from(
                                "route transition action did not target a network path",
                            ),
                        });
                    };
                    let (source, destination) = self
                        .topology
                        .network_path_endpoints(&transition.old_route, *direction)
                        .map_err(|error| SchedulerError::BoundaryViolation {
                            message: format!("resolve route-transition path endpoints: {error}"),
                        })?;
                    let _dropped = staged_scheduler.drop_network_inflight_for_route(
                        &crucible_engine::NodeId {
                            name: source.as_str().to_owned(),
                        },
                        &crucible_engine::NodeId {
                            name: destination.as_str().to_owned(),
                        },
                    )?;
                }
            }
            if !removed_route_opportunities.is_empty() {
                for queue in Arc::make_mut(&mut staged_effect_state).queues.values_mut() {
                    queue.reservations.retain(|reservation| {
                        !removed_route_opportunities.contains(&reservation.opportunity)
                    });
                }
            }
            let observations = self.stage_availability_transition_drops(
                coordinate,
                &network_actions,
                &host_before,
                &mut staged_scheduler,
                &mut staged_pending,
                None,
            )?;
            evaluation.observations.extend(observations);
            let backpressure_wakeup =
                if staged_effect_state.backpressure.is_empty() && network_actions.is_empty() {
                    None
                } else {
                    route::apply_network_backpressure_transitions(
                        Arc::make_mut(&mut staged_effect_state),
                        &mut staged_pending,
                        &network_actions,
                        &self.topology,
                        coordinate.virtual_ticks,
                    )?
                };
            let pending_network_wakeup = staged_pending
                .iter()
                .map(|output| output.fault_continuation.cursor().not_before_ticks())
                .filter(|ticks| *ticks > staged_scheduler.frontier().ticks)
                .min();
            staged_scheduler.set_signal_fault_wakeup(earliest_wakeup(
                evaluation.next_wakeup_ticks,
                earliest_wakeup(
                    boundary_application.next_wakeup_ticks,
                    earliest_wakeup(backpressure_wakeup, pending_network_wakeup),
                ),
            ))?;
            {
                let mut journal =
                    self.observations
                        .lock()
                        .map_err(|_| SchedulerError::BoundaryViolation {
                            message: String::from(
                                "production fault observation journal lock is poisoned",
                            ),
                        })?;
                if journal.contains_sequence(sequence.journal) {
                    return Err(SchedulerError::BoundaryViolation {
                        message: format!(
                            "fault observation sequence {} was reused at a scheduler boundary",
                            sequence.journal,
                        ),
                    });
                }
                journal
                    .append(sequence.journal, evaluation.observations)
                    .map_err(|error| SchedulerError::BoundaryViolation {
                        message: error.to_string(),
                    })?;
            }
            let block_rollback = if storage_boundary_actions.is_empty() {
                None
            } else {
                let rollback = backend.checkpoint_block_boundary_state().map_err(|error| {
                    SchedulerError::BoundaryViolation {
                        message: format!("capture storage boundary rollback state: {error}"),
                    }
                })?;
                if let Err(error) = backend.apply_block_boundary_actions(
                    coordinate,
                    sequence.journal,
                    &storage_boundary_actions,
                ) {
                    self.observations
                        .lock()
                        .map_err(|_| SchedulerError::BoundaryViolation {
                            message: String::from(
                                "production fault observation journal lock is poisoned",
                            ),
                        })?
                        .rollback_sequence(sequence.journal)
                        .map_err(|rollback_error| SchedulerError::BoundaryViolation {
                            message: rollback_error.to_string(),
                        })?;
                    return Err(SchedulerError::BoundaryViolation {
                        message: format!("apply storage fault boundary: {error}"),
                    });
                }
                Some(rollback)
            };
            let journal_commit = (|| {
                let mut journal =
                    self.observations
                        .lock()
                        .map_err(|_| SchedulerError::BoundaryViolation {
                            message: String::from(
                                "production fault observation journal lock is poisoned",
                            ),
                        })?;
                let committed = staged_scheduler
                    .condition_event_log_prefix()
                    .point()
                    .at()
                    .ticks;
                let append =
                    staged_scheduler.append_fault_observations(journal.drain_ready(committed))?;
                Ok(append)
            })();
            let append = match journal_commit {
                Ok(append) => append,
                Err(error) => {
                    let block_rollback_error = block_rollback
                        .and_then(|rollback| backend.restore_block_boundary_state(rollback).err());
                    self.observations
                        .lock()
                        .map_err(|_| SchedulerError::BoundaryViolation {
                            message: String::from(
                                "production fault observation journal lock is poisoned",
                            ),
                        })?
                        .rollback_sequence(sequence.journal)
                        .map_err(|rollback_error| SchedulerError::BoundaryViolation {
                            message: rollback_error.to_string(),
                        })?;
                    if let Some(rollback_error) = block_rollback_error {
                        return Err(SchedulerError::BoundaryViolation {
                            message: format!(
                                "storage boundary failed and its exact rollback failed: {error}; {rollback_error}"
                            ),
                        });
                    }
                    return Err(error);
                }
            };
            let pending_link_state_events = if staged_scheduler
                .formal_sink_slot()
                .is_enabled(crucible_engine::TraceChannel::NET_FRAMES)
            {
                network_actions
                    .iter()
                    .filter_map(|action| {
                        link_state_event_for_network_action(coordinate.virtual_ticks, action)
                    })
                    .collect::<Vec<_>>()
            } else {
                Vec::new()
            };
            Ok((append, pending_link_state_events))
        })();
        let (append, pending_link_state_events) = match staged {
            Ok(staged) => staged,
            Err(error) => {
                runtime.poison();
                return Err(error);
            }
        };
        *scheduler = staged_scheduler;
        *pending_outputs = staged_pending;
        self.effect_state = staged_effect_state;
        for event in pending_link_state_events {
            scheduler
                .formal_sink_slot()
                .emit(crucible_engine::TraceChannel::NET_FRAMES, || event);
        }
        Ok(append)
    }

    pub(in crate::vm_lifecycle::network_faults) fn stage_availability_transition_drops(
        &self,
        coordinate: FaultCoordinate,
        actions: &[ResolvedBindingAction],
        host_before: &crucible_engine::model::HostFaultActionState,
        scheduler: &mut SingleScheduler,
        queued_outputs: &mut Vec<crucible_engine::BackendNetworkOutput>,
        ready_outputs: Option<&mut Vec<crucible_engine::BackendNetworkOutput>>,
    ) -> Result<Vec<FaultObservation>, SchedulerError> {
        let transitions = actions
            .iter()
            .filter(|action| action.kind == BindingActionKind::UpsertPersistent)
            .filter(|action| {
                matches!(
                    action.effect.specification(),
                    EffectSpecification::Network(NetworkEffectSpecification::Availability {
                        state,
                        ..
                    }) if *state != NetworkAvailabilityState::Up
                )
            })
            .collect::<Vec<_>>();
        if transitions.is_empty() {
            return Ok(Vec::new());
        }

        let mut blockers = BTreeMap::<
            (crucible_engine::NodeId, crucible_engine::NodeId),
            Vec<&ResolvedBindingAction>,
        >::new();
        for link in &self.links {
            let (endpoint_a, endpoint_b) = link.endpoints();
            for (source, destination) in [(endpoint_a, endpoint_b), (endpoint_b, endpoint_a)] {
                let stages = self
                    .topology
                    .network_route_fault_targets(
                        &source.name,
                        &destination.name,
                        coordinate.virtual_ticks,
                    )
                    .map_err(|error| SchedulerError::BoundaryViolation {
                        message: format!(
                            "cannot resolve availability transition route `{}` to `{}`: {error}",
                            source.name, destination.name
                        ),
                    })?;
                let matching = transitions
                    .iter()
                    .copied()
                    .filter(|action| transition_blocks_route(action, &stages))
                    .collect::<Vec<_>>();
                if !matching.is_empty() {
                    blockers.insert((source.clone(), destination.clone()), matching);
                }
            }
        }

        let mut queued_by_route = BTreeMap::<
            (crucible_engine::NodeId, crucible_engine::NodeId),
            Vec<crucible_engine::BackendNetworkOutput>,
        >::new();
        partition_transition_queued_outputs(
            scheduler,
            &blockers,
            queued_outputs,
            &mut queued_by_route,
        )?;
        if let Some(ready_outputs) = ready_outputs {
            partition_transition_queued_outputs(
                scheduler,
                &blockers,
                ready_outputs,
                &mut queued_by_route,
            )?;
        }

        let mut observations = Vec::new();
        for ((source, destination), route_blockers) in blockers {
            let destructive_in_flight = route_blockers.iter().any(|action| {
                let EffectSpecification::Network(NetworkEffectSpecification::Availability {
                    in_flight_policy,
                    ..
                }) = action.effect.specification()
                else {
                    return false;
                };
                matches!(
                    in_flight_policy,
                    NetworkInFlightPolicy::Drop | NetworkInFlightPolicy::TypedError
                )
            });
            let in_flight = if destructive_in_flight {
                scheduler.drop_network_inflight_for_route(&source, &destination)?
            } else {
                let mut preview = scheduler.clone();
                preview.drop_network_inflight_for_route(&source, &destination)?
            };
            let queued = queued_by_route
                .remove(&(source.clone(), destination.clone()))
                .unwrap_or_default();
            if in_flight.frame_count == 0 && queued.is_empty() {
                continue;
            }
            for action in route_blockers {
                let EffectSpecification::Network(NetworkEffectSpecification::Availability {
                    state,
                    queued_policy,
                    in_flight_policy,
                }) = action.effect.specification()
                else {
                    continue;
                };
                let old_state = host_before
                    .matching(&action.target, action.phase)
                    .find(|prior| prior.binding == action.binding)
                    .and_then(|prior| {
                        let EffectSpecification::Network(
                            NetworkEffectSpecification::Availability { state, .. },
                        ) = prior.effect.specification()
                        else {
                            return None;
                        };
                        Some(*state)
                    })
                    .unwrap_or(NetworkAvailabilityState::Up);
                let evidence = availability_transition_evidence(
                    action,
                    old_state,
                    *state,
                    *queued_policy,
                    *in_flight_policy,
                    &source,
                    &destination,
                    &in_flight,
                    &queued,
                )?;
                observations.push(FaultObservation {
                    semantic_version: FAULT_RUNTIME_STATE_VERSION,
                    kind: FaultObservationKind::NetworkProfile,
                    coordinate,
                    binding: Some(action.binding.clone()),
                    target: Some(action.target.clone()),
                    opportunity: action.opportunity,
                    evidence,
                });
                if *queued_policy == NetworkInFlightPolicy::TypedError
                    || *in_flight_policy == NetworkInFlightPolicy::TypedError
                {
                    observations.push(FaultObservation {
                        semantic_version: FAULT_RUNTIME_STATE_VERSION,
                        kind: FaultObservationKind::EffectRejected,
                        coordinate,
                        binding: Some(action.binding.clone()),
                        target: Some(action.target.clone()),
                        opportunity: action.opportunity,
                        evidence,
                    });
                }
            }
        }
        Ok(observations)
    }
}

fn link_state_event_for_network_action(
    virtual_time_ticks: u64,
    action: &ResolvedBindingAction,
) -> Option<crucible_engine::FormalTraceEvent> {
    let EffectSpecification::Network(spec) = action.effect.specification() else {
        return None;
    };
    let link_id = crucible_engine::format_resolved_fault_target(&action.target);
    let active = action.kind != BindingActionKind::RemovePersistent;
    match spec {
        NetworkEffectSpecification::Availability { state, .. } => {
            let up = if active {
                *state == NetworkAvailabilityState::Up
            } else {
                true
            };
            Some(crucible_engine::FormalTraceEvent::LinkStateChanged {
                virtual_time_ticks,
                link_id,
                up,
                bandwidth_bps: 0,
                rtt_us: 0,
                loss_ppm: if up { 0 } else { 1_000_000 },
                beam_id: String::new(),
            })
        }
        NetworkEffectSpecification::Flap { .. } => {
            Some(crucible_engine::FormalTraceEvent::LinkStateChanged {
                virtual_time_ticks,
                link_id,
                up: !active,
                bandwidth_bps: 0,
                rtt_us: 0,
                loss_ppm: if active { 1_000_000 } else { 0 },
                beam_id: String::new(),
            })
        }
        NetworkEffectSpecification::NegotiatedMode { rate_bps, .. } => {
            Some(crucible_engine::FormalTraceEvent::LinkStateChanged {
                virtual_time_ticks,
                link_id,
                up: true,
                bandwidth_bps: if active { rate_bps.get() } else { 0 },
                rtt_us: 0,
                loss_ppm: 0,
                beam_id: String::new(),
            })
        }
        NetworkEffectSpecification::ProfileDelta {
            latency_nanos,
            rate_cap_bps,
            ..
        } => {
            let rtt_us = if active {
                latency_nanos
                    .and_then(|ns| u64::try_from(ns).ok())
                    .map_or(0, |ns| (ns / 1_000).saturating_mul(2))
            } else {
                0
            };
            let bandwidth_bps = if active {
                rate_cap_bps.map_or(0, |cap| cap.get())
            } else {
                0
            };
            Some(crucible_engine::FormalTraceEvent::LinkStateChanged {
                virtual_time_ticks,
                link_id,
                up: true,
                bandwidth_bps,
                rtt_us,
                loss_ppm: 0,
                beam_id: String::new(),
            })
        }
        NetworkEffectSpecification::PropagationDelay { delay_nanos, .. } => {
            let rtt_us = if active {
                delay_nanos.map_or(0, |ns| (ns.get() / 1_000).saturating_mul(2))
            } else {
                0
            };
            Some(crucible_engine::FormalTraceEvent::LinkStateChanged {
                virtual_time_ticks,
                link_id,
                up: true,
                bandwidth_bps: 0,
                rtt_us,
                loss_ppm: 0,
                beam_id: String::new(),
            })
        }
        NetworkEffectSpecification::TokenBucket { rate_bps, .. } => {
            Some(crucible_engine::FormalTraceEvent::LinkStateChanged {
                virtual_time_ticks,
                link_id,
                up: true,
                bandwidth_bps: if active { rate_bps.get() } else { 0 },
                rtt_us: 0,
                loss_ppm: 0,
                beam_id: String::new(),
            })
        }
        NetworkEffectSpecification::FrameLoss { probability, .. } => {
            let loss_ppm = if active {
                probability.map_or(0, |p| p.get())
            } else {
                0
            };
            Some(crucible_engine::FormalTraceEvent::LinkStateChanged {
                virtual_time_ticks,
                link_id,
                up: true,
                bandwidth_bps: 0,
                rtt_us: 0,
                loss_ppm,
                beam_id: String::new(),
            })
        }
        _ => None,
    }
}
