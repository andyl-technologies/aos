//! Boundary action application, live frame evaluation, association handoff, and wakeup derivation.

use super::control_plane::is_control_event;
use super::forwarding::forwarder_queue_targets;
use super::state_types::{
    AssociationPhase, AssociationState, BoundaryNetworkApplication, BoundaryNetworkState,
    BoundaryRouteApplication, ContactPlanState, NegotiatedModeState, RouteTransitionState,
    TimedOutage,
};
use super::{
    BindingActionKind, EffectSpecification, FaultCoordinate, FaultObjectId,
    NetworkEffectSpecification, NetworkEffectStateKey, NetworkInFlightPolicy,
    ResolvedBindingAction, SchedulerError, earliest_wakeup, network_duration_ticks,
    network_effect_application_error, route,
};

impl BoundaryNetworkState {
    /// Applies one atomic boundary batch and expires completed timers.
    pub(in crate::vm_lifecycle::network_faults) fn apply_actions(
        &mut self,
        coordinate: FaultCoordinate,
        actions: impl IntoIterator<Item = ResolvedBindingAction>,
        topology: &crucible_engine::model::WorldFaultTopology,
    ) -> Result<BoundaryNetworkApplication, SchedulerError> {
        let mut application = BoundaryNetworkApplication::default();
        self.expire(coordinate.virtual_ticks, &mut application);
        self.drain_completed_control_work(coordinate.virtual_ticks, &mut application)?;
        let actions = actions.into_iter().collect::<Vec<_>>();
        for action in &actions {
            if matches!(
                action.effect.specification(),
                EffectSpecification::Network(
                    NetworkEffectSpecification::ControlPlaneService { .. }
                )
            ) {
                self.apply_control_service_action(action, topology)?;
            }
        }
        for action in actions {
            if matches!(
                action.effect.specification(),
                EffectSpecification::Network(
                    NetworkEffectSpecification::ControlPlaneService { .. }
                )
            ) {
                continue;
            }
            let key = NetworkEffectStateKey::from_action(&action);
            if is_control_event(&action)
                && self.enqueue_control_event(
                    action.clone(),
                    topology,
                    coordinate.virtual_ticks,
                    &mut application,
                )?
            {
                continue;
            }
            if action.kind == BindingActionKind::RemovePersistent {
                self.outages.remove(&key);
                self.negotiated_modes.remove(&key);
                self.route_transitions.remove(&key);
                self.contact_plans.remove(&key);
                self.associations.remove(&key);
                continue;
            }
            let EffectSpecification::Network(specification) = action.effect.specification() else {
                return Err(network_effect_application_error(
                    &action,
                    "non-network effect reached the boundary network adapter",
                ));
            };
            match specification {
                NetworkEffectSpecification::Flap {
                    down_nanos,
                    training_nanos,
                    recovery_nanos,
                } => {
                    let duration = down_nanos
                        .get()
                        .checked_add(training_nanos.get())
                        .and_then(|value| value.checked_add(recovery_nanos.get()))
                        .ok_or_else(|| {
                            network_effect_application_error(&action, "flap timeline overflowed")
                        })?;
                    let unavailable_until = coordinate
                        .virtual_ticks
                        .checked_add(network_duration_ticks(duration)?)
                        .ok_or_else(|| {
                            network_effect_application_error(&action, "flap coordinate overflowed")
                        })?;
                    self.outages.insert(
                        key,
                        TimedOutage {
                            unavailable_from: coordinate.virtual_ticks,
                            unavailable_until,
                            transition_sequence: action.transition_sequence,
                            queue_policy: crucible_engine::model::NetworkStatePolicy::Preserve,
                            table_policy: crucible_engine::model::NetworkStatePolicy::Preserve,
                        },
                    );
                    application.next_wakeup_ticks =
                        earliest_wakeup(application.next_wakeup_ticks, Some(unavailable_until));
                }
                NetworkEffectSpecification::NegotiatedMode {
                    rate_bps,
                    duplex,
                    lanes,
                    fec,
                    training_nanos,
                } => {
                    let usable_after = coordinate
                        .virtual_ticks
                        .checked_add(network_duration_ticks(training_nanos.get())?)
                        .ok_or_else(|| {
                            network_effect_application_error(
                                &action,
                                "negotiation coordinate overflowed",
                            )
                        })?;
                    self.negotiated_modes.insert(
                        key,
                        NegotiatedModeState {
                            usable_after,
                            rate_bps: rate_bps.get(),
                            duplex: *duplex,
                            lanes: lanes.get(),
                            fec: *fec,
                            transition_sequence: action.transition_sequence,
                        },
                    );
                    application.next_wakeup_ticks =
                        earliest_wakeup(application.next_wakeup_ticks, Some(usable_after));
                }
                NetworkEffectSpecification::ForwarderLifecycle {
                    downtime_nanos,
                    queue_policy,
                    table_policy,
                    ..
                } => {
                    let queue_targets = forwarder_queue_targets(topology, &action)?;
                    let unavailable_until = coordinate
                        .virtual_ticks
                        .checked_add(network_duration_ticks(downtime_nanos.get())?)
                        .ok_or_else(|| {
                            network_effect_application_error(
                                &action,
                                "forwarder downtime coordinate overflowed",
                            )
                        })?;
                    self.outages.insert(
                        key,
                        TimedOutage {
                            unavailable_from: coordinate.virtual_ticks,
                            unavailable_until,
                            transition_sequence: action.transition_sequence,
                            queue_policy: *queue_policy,
                            table_policy: *table_policy,
                        },
                    );
                    match queue_policy {
                        crucible_engine::model::NetworkStatePolicy::Clear => {
                            application.clear_queued_targets.extend(queue_targets);
                        }
                        crucible_engine::model::NetworkStatePolicy::Drain => {
                            application.drain_queued_targets.push((
                                action.target.clone(),
                                queue_targets,
                                downtime_nanos.get(),
                            ));
                        }
                        crucible_engine::model::NetworkStatePolicy::Preserve => {}
                    }
                    if *table_policy == crucible_engine::model::NetworkStatePolicy::Clear {
                        application
                            .clear_table_targets
                            .insert(action.target.clone());
                    }
                    application.next_wakeup_ticks =
                        earliest_wakeup(application.next_wakeup_ticks, Some(unavailable_until));
                }
                NetworkEffectSpecification::RouteTransition {
                    old_route,
                    new_route,
                    convergence_events,
                    in_flight_policy,
                } => {
                    let convergence_nanos =
                        maximum_state_machine_delay(topology, convergence_events, &action)?;
                    let converged_after = coordinate
                        .virtual_ticks
                        .checked_add(network_duration_ticks(convergence_nanos)?)
                        .ok_or_else(|| {
                            network_effect_application_error(
                                &action,
                                "route convergence coordinate overflowed",
                            )
                        })?;
                    self.route_transitions.insert(
                        key,
                        RouteTransitionState {
                            converged_after,
                            old_route: old_route.clone(),
                            new_route: new_route.clone(),
                            in_flight_policy: *in_flight_policy,
                            transition_sequence: action.transition_sequence,
                        },
                    );
                    application
                        .route_transitions
                        .push(BoundaryRouteApplication {
                            target: action.target.clone(),
                            old_route: old_route.clone(),
                            policy: *in_flight_policy,
                        });
                    application.next_wakeup_ticks =
                        earliest_wakeup(application.next_wakeup_ticks, Some(converged_after));
                }
                NetworkEffectSpecification::Association { policy } => {
                    let declaration =
                        topology.network_policy_artifact(policy).ok_or_else(|| {
                            network_effect_application_error(
                                &action,
                                "association policy disappeared after admission",
                            )
                        })?;
                    let crucible_engine::model::NetworkPolicyArtifactKind::Association(
                        policy_fields,
                    ) = &declaration.artifact
                    else {
                        return Err(network_effect_application_error(
                            &action,
                            "association policy changed type after admission",
                        ));
                    };
                    let inputs = route::mapped_network_integers(&action)?;
                    if inputs.len() != 1 && inputs.len() != policy_fields.candidates.len() {
                        return Err(network_effect_application_error(
                            &action,
                            "association mapping must provide one shared input or one input per candidate",
                        ));
                    }
                    let candidates = policy_fields
                        .candidates
                        .iter()
                        .enumerate()
                        .map(|(index, candidate)| {
                            let input = inputs[if inputs.len() == 1 { 0 } else { index }];
                            route::lookup_network_integer_table(
                                &candidate.score,
                                input,
                                candidate.candidate.as_str(),
                            )
                            .map(|score| (candidate.candidate.clone(), score))
                        })
                        .collect::<Result<Vec<_>, _>>()?;
                    let prior = self.associations.remove(&key);
                    self.associations.insert(
                        key,
                        AssociationState {
                            policy: policy.clone(),
                            candidates,
                            phase: prior
                                .as_ref()
                                .map_or(AssociationPhase::Searching, |state| state.phase),
                            current: prior.as_ref().and_then(|state| state.current.clone()),
                            pending: prior.as_ref().and_then(|state| state.pending.clone()),
                            pending_since_ticks: prior
                                .as_ref()
                                .and_then(|state| state.pending_since_ticks),
                            transfer_complete_ticks: prior
                                .as_ref()
                                .and_then(|state| state.transfer_complete_ticks),
                            next_scan_ticks: coordinate.virtual_ticks,
                            preserve_queued: policy_fields.preserve_queued,
                            preserve_address: policy_fields.preserve_address,
                            transition_sequence: action.transition_sequence,
                        },
                    );
                }
                NetworkEffectSpecification::Contact { intervals, .. } => {
                    let declaration =
                        topology.network_policy_artifact(intervals).ok_or_else(|| {
                            network_effect_application_error(
                                &action,
                                "contact plan disappeared after admission",
                            )
                        })?;
                    let crucible_engine::model::NetworkPolicyArtifactKind::ContactPlan {
                        intervals,
                    } = &declaration.artifact
                    else {
                        return Err(network_effect_application_error(
                            &action,
                            "contact plan changed type after admission",
                        ));
                    };
                    let state = ContactPlanState {
                        intervals: intervals.clone(),
                        transition_sequence: action.transition_sequence,
                    };
                    application.next_wakeup_ticks = earliest_wakeup(
                        application.next_wakeup_ticks,
                        state.next_boundary(coordinate.virtual_ticks),
                    );
                    self.contact_plans.insert(key, state);
                }
                NetworkEffectSpecification::Availability { .. }
                | NetworkEffectSpecification::ProfileDelta { .. }
                | NetworkEffectSpecification::PropagationDelay { .. }
                | NetworkEffectSpecification::AccessDelay { .. }
                | NetworkEffectSpecification::Jitter { .. }
                | NetworkEffectSpecification::ServiceCurve { .. }
                | NetworkEffectSpecification::TokenBucket { .. }
                | NetworkEffectSpecification::QueuePolicy { .. }
                | NetworkEffectSpecification::FrameLoss { .. }
                | NetworkEffectSpecification::BurstErrorState { .. }
                | NetworkEffectSpecification::Duplicate { .. }
                | NetworkEffectSpecification::Reorder { .. }
                | NetworkEffectSpecification::PayloadTransform { .. }
                | NetworkEffectSpecification::DetectedFrameError { .. }
                | NetworkEffectSpecification::Mtu { .. }
                | NetworkEffectSpecification::PauseBackpressure { .. }
                | NetworkEffectSpecification::RecipientSubset { .. }
                | NetworkEffectSpecification::ForwardingMutation { .. }
                | NetworkEffectSpecification::ControlPlaneService { .. }
                | NetworkEffectSpecification::FirewallDisposition { .. }
                | NetworkEffectSpecification::ConnectionState { .. }
                | NetworkEffectSpecification::SharedMedium { .. }
                | NetworkEffectSpecification::RfChannel { .. }
                | NetworkEffectSpecification::ControlResultTransform { .. }
                | NetworkEffectSpecification::CustodyQueue { .. } => {
                    return Err(network_effect_application_error(
                        &action,
                        "non-boundary network effect reached boundary execution",
                    ));
                }
            }
        }
        for control in self.control_planes.values() {
            application.next_wakeup_ticks = earliest_wakeup(
                application.next_wakeup_ticks,
                control.events.first().map(|event| event.release_ticks),
            );
            application.next_wakeup_ticks = earliest_wakeup(
                application.next_wakeup_ticks,
                control
                    .overflow_timeouts
                    .first()
                    .map(|timeout| timeout.deadline_ticks),
            );
        }
        application.ready_control_events.sort_by(|left, right| {
            left.release_ticks
                .cmp(&right.release_ticks)
                .then_with(|| left.sequence.cmp(&right.sequence))
                .then_with(|| {
                    left.action
                        .committed_state_id()
                        .cmp(&right.action.committed_state_id())
                })
        });
        self.advance_associations(coordinate.virtual_ticks, topology, &mut application)?;
        application.next_wakeup_ticks = earliest_wakeup(
            application.next_wakeup_ticks,
            self.next_wakeup_ticks(coordinate.virtual_ticks),
        );
        self.validate_bounds()?;
        Ok(application)
    }

    /// Applies active boundary state to a frame crossing one target.
    pub(in crate::vm_lifecycle::network_faults) fn apply_frame(
        &self,
        target: &crucible_engine::model::ResolvedFaultTarget,
        route_path_version: Option<&FaultObjectId>,
        topology: &crucible_engine::model::WorldFaultTopology,
        now: u64,
        effects: &mut crucible_engine::ResolvedNetworkFrameEffects,
    ) -> Result<(), SchedulerError> {
        if self.outages.iter().any(|(key, outage)| {
            &key.target == target
                && outage.unavailable_from <= now
                && now < outage.unavailable_until
        }) || self
            .negotiated_modes
            .iter()
            .any(|(key, mode)| &key.target == target && now < mode.usable_after)
        {
            effects.mark_drop();
        }
        for (key, association) in &self.associations {
            if &key.target != target {
                continue;
            }
            let selected_path_contains_attachment = association.current.as_ref().is_some_and(
                |selected| {
                    route_path_version.is_some_and(|path_version| {
                        topology.network_paths.iter().any(|path| {
                            path.id.as_str() == path_version.as_str()
                                && path.hops.iter().any(|hop| {
                                    matches!(
                                        hop,
                                        crucible_engine::model::WorldNetworkPathHop::Segment { segment, .. }
                                            if segment.as_str() == selected.as_str()
                                    )
                                })
                        })
                    })
                },
            );
            if association.phase != AssociationPhase::Associated
                || !selected_path_contains_attachment
            {
                effects.mark_drop();
            }
        }
        for (key, mode) in &self.negotiated_modes {
            if &key.target == target && now >= mode.usable_after {
                effects.constrain_rate(mode.rate_bps).map_err(|error| {
                    SchedulerError::BoundaryViolation {
                        message: format!("apply negotiated network mode: {error}"),
                    }
                })?;
            }
        }
        for (key, transition) in &self.route_transitions {
            if &key.target == target
                && now < transition.converged_after
                && matches!(
                    transition.in_flight_policy,
                    NetworkInFlightPolicy::Drop | NetworkInFlightPolicy::TypedError
                )
            {
                effects.mark_drop();
            }
        }
        if self
            .contact_plans
            .iter()
            .any(|(key, contact)| &key.target == target && !contact.carries_traffic(now))
        {
            effects.mark_drop();
        }
        Ok(())
    }

    /// Returns the committed path version replacing the canonical static path.
    pub(in crate::vm_lifecycle::network_faults) fn route_path_override(
        &self,
        current_path: &FaultObjectId,
        now: u64,
    ) -> Option<&FaultObjectId> {
        self.route_transitions
            .values()
            .find(|transition| &transition.old_route == current_path)
            .map(|transition| {
                if now < transition.converged_after {
                    &transition.old_route
                } else {
                    &transition.new_route
                }
            })
    }

    fn advance_associations(
        &mut self,
        now: u64,
        topology: &crucible_engine::model::WorldFaultTopology,
        application: &mut BoundaryNetworkApplication,
    ) -> Result<(), SchedulerError> {
        for (key, state) in &mut self.associations {
            let declaration = topology
                .network_policy_artifact(&state.policy)
                .ok_or_else(|| SchedulerError::BoundaryViolation {
                    message: format!(
                        "association policy `{}` disappeared after admission",
                        state.policy
                    ),
                })?;
            let crucible_engine::model::NetworkPolicyArtifactKind::Association(policy) =
                &declaration.artifact
            else {
                return Err(SchedulerError::BoundaryViolation {
                    message: format!(
                        "association policy `{}` changed type after admission",
                        state.policy
                    ),
                });
            };

            if state
                .transfer_complete_ticks
                .is_some_and(|complete| now >= complete)
            {
                state.current = state.pending.take();
                state.pending_since_ticks = None;
                state.transfer_complete_ticks = None;
                state.phase = if state.current.is_some() {
                    AssociationPhase::Associated
                } else {
                    AssociationPhase::Searching
                };
            }
            if state.phase == AssociationPhase::Authenticating {
                application.next_wakeup_ticks = earliest_wakeup(
                    application.next_wakeup_ticks,
                    state
                        .transfer_complete_ticks
                        .filter(|complete| *complete > now),
                );
                continue;
            }
            if now < state.next_scan_ticks {
                application.next_wakeup_ticks =
                    earliest_wakeup(application.next_wakeup_ticks, Some(state.next_scan_ticks));
                continue;
            }

            let best = state
                .candidates
                .iter()
                .max_by(|left, right| left.1.cmp(&right.1).then_with(|| right.0.cmp(&left.0)))
                .map(|(candidate, score)| (candidate.clone(), *score));
            let qualifies = best.as_ref().is_some_and(|(candidate, score)| {
                if state.current.as_ref() == Some(candidate) {
                    return false;
                }
                state.current.as_ref().is_none_or(|current| {
                    state
                        .candidates
                        .iter()
                        .find(|(candidate, _score)| candidate == current)
                        .is_none_or(|(_candidate, current_score)| {
                            i128::from(*score)
                                >= i128::from(*current_score) + i128::from(policy.hysteresis)
                        })
                })
            });
            if qualifies {
                let candidate = best.map(|(candidate, _score)| candidate);
                if state.pending != candidate {
                    state.pending = candidate;
                    state.pending_since_ticks = Some(now);
                    state.phase = AssociationPhase::Candidate;
                }
                let residence_duration = network_duration_ticks(policy.time_to_trigger_nanos)?;
                let residence_complete = state
                    .pending_since_ticks
                    .and_then(|since| since.checked_add(residence_duration))
                    .ok_or_else(|| SchedulerError::BoundaryViolation {
                        message: String::from("association residence coordinate overflowed"),
                    })?;
                if now >= residence_complete {
                    let authentication = network_duration_ticks(policy.authentication_nanos)?;
                    let interruption = network_duration_ticks(policy.interruption_nanos)?;
                    let transfer_complete = now
                        .checked_add(authentication)
                        .and_then(|value| value.checked_add(interruption))
                        .ok_or_else(|| SchedulerError::BoundaryViolation {
                            message: String::from("association transfer coordinate overflowed"),
                        })?;
                    if !state.preserve_queued {
                        application.clear_queued_targets.insert(key.target.clone());
                    }
                    if !state.preserve_address {
                        application
                            .address_discontinuities
                            .insert(key.target.clone());
                    }
                    if transfer_complete == now {
                        state.current = state.pending.take();
                        state.pending_since_ticks = None;
                        state.transfer_complete_ticks = None;
                        state.phase = AssociationPhase::Associated;
                    } else {
                        state.phase = AssociationPhase::Authenticating;
                        state.transfer_complete_ticks = Some(transfer_complete);
                        application.next_wakeup_ticks =
                            earliest_wakeup(application.next_wakeup_ticks, Some(transfer_complete));
                    }
                } else {
                    application.next_wakeup_ticks =
                        earliest_wakeup(application.next_wakeup_ticks, Some(residence_complete));
                }
            } else {
                state.pending = None;
                state.pending_since_ticks = None;
                state.phase = if state.current.is_some() {
                    AssociationPhase::Associated
                } else {
                    AssociationPhase::Searching
                };
            }
            if state.phase != AssociationPhase::Authenticating {
                state.next_scan_ticks = now
                    .checked_add(network_duration_ticks(policy.scan_interval_nanos.get())?)
                    .ok_or_else(|| SchedulerError::BoundaryViolation {
                        message: String::from("association scan coordinate overflowed"),
                    })?;
                application.next_wakeup_ticks =
                    earliest_wakeup(application.next_wakeup_ticks, Some(state.next_scan_ticks));
            }
        }
        Ok(())
    }

    fn expire(&mut self, now: u64, application: &mut BoundaryNetworkApplication) {
        self.outages.retain(|key, outage| {
            let active = outage.unavailable_until > now;
            if !active && outage.table_policy == crucible_engine::model::NetworkStatePolicy::Drain {
                application.clear_table_targets.insert(key.target.clone());
            }
            active
        });
    }

    pub(in crate::vm_lifecycle::network_faults) fn next_wakeup_ticks(
        &self,
        now: u64,
    ) -> Option<u64> {
        self.outages
            .values()
            .flat_map(|outage| [outage.unavailable_from, outage.unavailable_until])
            .filter(|boundary| *boundary > now)
            .chain(self.negotiated_modes.values().map(|mode| mode.usable_after))
            .chain(
                self.route_transitions
                    .values()
                    .map(|transition| transition.converged_after),
            )
            .chain(
                self.contact_plans
                    .values()
                    .filter_map(|contact| contact.next_boundary(now)),
            )
            .chain(self.associations.values().flat_map(|association| {
                [
                    (association.phase != AssociationPhase::Authenticating)
                        .then_some(association.next_scan_ticks),
                    association.transfer_complete_ticks,
                ]
                .into_iter()
                .flatten()
            }))
            .chain(self.control_planes.values().flat_map(|control| {
                [
                    control.events.first().map(|event| event.release_ticks),
                    control
                        .overflow_timeouts
                        .first()
                        .map(|timeout| timeout.deadline_ticks),
                ]
                .into_iter()
                .flatten()
            }))
            .filter(|coordinate| *coordinate > now)
            .min()
    }
}

fn maximum_state_machine_delay(
    topology: &crucible_engine::model::WorldFaultTopology,
    reference: &FaultObjectId,
    action: &ResolvedBindingAction,
) -> Result<u64, SchedulerError> {
    let declaration = topology.network_policy_artifact(reference).ok_or_else(|| {
        network_effect_application_error(action, "state-machine policy disappeared")
    })?;
    let crucible_engine::model::NetworkPolicyArtifactKind::StateMachine { transitions, .. } =
        &declaration.artifact
    else {
        return Err(network_effect_application_error(
            action,
            "state-machine policy changed type after admission",
        ));
    };
    Ok(transitions
        .iter()
        .map(|transition| transition.delay_nanos)
        .max()
        .unwrap_or(0))
}
