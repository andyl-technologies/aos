//! Shared control-plane service curves, bounded queues, overflow policies, and event contracts.

use super::state_types::{
    BoundaryNetworkApplication, BoundaryNetworkState, ControlPlaneContribution,
    ControlPlaneOutcome, ControlPlaneOutcomeKind, ControlPlaneTimeout, QueuedNetworkControlEvent,
};
use super::{
    BindingActionKind, ContentHash, EffectSpecification, FaultCoordinate, FaultObjectId,
    NetworkEffectSpecification, NetworkServiceCurveState, ResolvedBindingAction, SchedulerError,
    earliest_wakeup, network_duration_ticks, network_effect_application_error, route,
};

pub(super) fn validate_control_plane_topology(
    state: &BoundaryNetworkState,
    topology: &crucible_engine::model::WorldFaultTopology,
) -> Result<(), SchedulerError> {
    for (target, control) in &state.control_planes {
        if !matches!(
            target,
            crucible_engine::model::ResolvedFaultTarget::NetworkForwarder { .. }
                | crucible_engine::model::ResolvedFaultTarget::NetworkPath { .. }
                | crucible_engine::model::ResolvedFaultTarget::NetworkAttachment { .. }
                | crucible_engine::model::ResolvedFaultTarget::NetworkContact { .. }
        ) || control.events.windows(2).any(|pair| {
            (pair[0].release_ticks, pair[0].sequence) >= (pair[1].release_ticks, pair[1].sequence)
        }) || control.overflow_timeouts.windows(2).any(|pair| {
            (pair[0].deadline_ticks, pair[0].action.committed_state_id())
                >= (pair[1].deadline_ticks, pair[1].action.committed_state_id())
        }) {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from("restored control-plane state is not canonically ordered"),
            });
        }
        for contribution in control.contributions.values() {
            let service = topology
                .network_policy_artifact(&contribution.service_curve)
                .ok_or_else(|| SchedulerError::BoundaryViolation {
                    message: String::from(
                        "restored control-plane service curve is absent from World",
                    ),
                })?;
            let crucible_engine::model::NetworkPolicyArtifactKind::ServiceCurve { segments } =
                &service.artifact
            else {
                return Err(SchedulerError::BoundaryViolation {
                    message: String::from(
                        "restored control-plane service curve has the wrong class",
                    ),
                });
            };
            if segments.as_slice() != contribution.segments
                || contribution.queue_bound == 0
                || contribution.event_work_bits == 0
            {
                return Err(SchedulerError::BoundaryViolation {
                    message: String::from(
                        "restored control-plane contribution violates its World contract",
                    ),
                });
            }
            let overflow = topology
                .network_policy_artifact(&contribution.overflow_policy)
                .ok_or_else(|| SchedulerError::BoundaryViolation {
                    message: String::from(
                        "restored control-plane overflow policy is absent from World",
                    ),
                })?;
            let crucible_engine::model::NetworkPolicyArtifactKind::Overflow {
                disposition,
                timeout_nanos,
                typed_error,
            } = &overflow.artifact
            else {
                return Err(SchedulerError::BoundaryViolation {
                    message: String::from(
                        "restored control-plane overflow policy has the wrong class",
                    ),
                });
            };
            if contribution.overflow != *disposition
                || contribution.timeout_nanos != timeout_nanos.map(|value| value.get())
                || contribution.typed_error.as_ref() != typed_error.as_ref()
            {
                return Err(SchedulerError::BoundaryViolation {
                    message: String::from(
                        "restored control-plane overflow policy changed semantics",
                    ),
                });
            }
        }
        let mut contributions = control.contributions.values();
        if let Some(first) = contributions.next()
            && contributions.any(|contribution| {
                contribution.overflow != first.overflow
                    || contribution.timeout_nanos != first.timeout_nanos
                    || contribution.typed_error != first.typed_error
            })
        {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "restored control-plane contributors disagree on overflow semantics",
                ),
            });
        }
        if control
            .contributions
            .values()
            .map(|item| item.queue_bound)
            .min()
            .is_some_and(|bound| {
                u64::try_from(control.events.len()).map_or(true, |count| count > bound)
            })
        {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from("restored control-plane queue exceeds its bound"),
            });
        }
        for event in &control.events {
            if &event.action.target != target || !is_control_event(&event.action) {
                return Err(SchedulerError::BoundaryViolation {
                    message: String::from(
                        "restored control event does not belong to its queue target",
                    ),
                });
            }
            let (operation, technology, schema, digest) =
                control_event_contract(&event.action, topology, state, Some(event.operation))?;
            if event.operation != operation
                || event.technology != technology
                || event.result_schema != schema
                || event.result_digest != digest
            {
                return Err(SchedulerError::BoundaryViolation {
                    message: String::from(
                        "restored control event violates its typed operation contract",
                    ),
                });
            }
        }
        if control
            .events
            .iter()
            .any(|event| event.sequence >= control.next_sequence)
            || control.overflow_timeouts.iter().any(|timeout| {
                timeout.action.target != *target || !is_control_event(&timeout.action)
            })
        {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "restored control-plane event sequence or timeout owner is invalid",
                ),
            });
        }
    }
    Ok(())
}

impl BoundaryNetworkState {
    pub(super) fn apply_control_service_action(
        &mut self,
        action: &ResolvedBindingAction,
        topology: &crucible_engine::model::WorldFaultTopology,
    ) -> Result<(), SchedulerError> {
        let target = action.target.clone();
        if action.kind == BindingActionKind::RemovePersistent {
            if let Some(control) = self.control_planes.get_mut(&target) {
                control.contributions.remove(&action.binding);
                if control.contributions.is_empty()
                    && control.events.is_empty()
                    && control.overflow_timeouts.is_empty()
                {
                    self.control_planes.remove(&target);
                }
            }
            return Ok(());
        }
        let EffectSpecification::Network(NetworkEffectSpecification::ControlPlaneService {
            service_curve,
            queue_bound,
            overflow_policy,
            event_work_bits,
        }) = action.effect.specification()
        else {
            return Err(network_effect_application_error(
                action,
                "control-service executor received another effect",
            ));
        };
        let service = topology
            .network_policy_artifact(service_curve)
            .ok_or_else(|| {
                network_effect_application_error(action, "control service curve disappeared")
            })?;
        let crucible_engine::model::NetworkPolicyArtifactKind::ServiceCurve { segments } =
            &service.artifact
        else {
            return Err(network_effect_application_error(
                action,
                "control service curve changed type after admission",
            ));
        };
        let overflow = topology
            .network_policy_artifact(overflow_policy)
            .ok_or_else(|| {
                network_effect_application_error(action, "control overflow policy disappeared")
            })?;
        let crucible_engine::model::NetworkPolicyArtifactKind::Overflow {
            disposition,
            timeout_nanos,
            typed_error,
        } = &overflow.artifact
        else {
            return Err(network_effect_application_error(
                action,
                "control overflow policy changed type after admission",
            ));
        };
        let control = self.control_planes.entry(target).or_default();
        let prior_cursor = control.contributions.get(&action.binding).map_or(
            action.coordinate.virtual_ticks,
            |prior| {
                prior
                    .service_cursor_ticks
                    .max(action.coordinate.virtual_ticks)
            },
        );
        let queue_bound = u64::from(queue_bound.get());
        if control
            .contributions
            .iter()
            .filter(|(binding, _contribution)| *binding != &action.binding)
            .any(|(_binding, contribution)| {
                contribution.overflow != *disposition
                    || contribution.timeout_nanos != timeout_nanos.map(|value| value.get())
                    || contribution.typed_error.as_ref() != typed_error.as_ref()
            })
        {
            return Err(network_effect_application_error(
                action,
                "simultaneous control services disagree on overflow semantics",
            ));
        }
        let effective_queue_bound = control
            .contributions
            .iter()
            .filter(|(binding, _contribution)| *binding != &action.binding)
            .map(|(_binding, contribution)| contribution.queue_bound)
            .chain(std::iter::once(queue_bound))
            .min()
            .ok_or_else(|| {
                network_effect_application_error(action, "control queue has no effective bound")
            })?;
        if u64::try_from(control.events.len()).map_or(true, |length| length > effective_queue_bound)
        {
            return Err(network_effect_application_error(
                action,
                "control service update would shrink the queue below its occupancy",
            ));
        }
        control.contributions.insert(
            action.binding.clone(),
            ControlPlaneContribution {
                service_curve: service_curve.clone(),
                overflow_policy: overflow_policy.clone(),
                activation_ticks: action.coordinate.virtual_ticks,
                segments: segments.as_slice().to_vec(),
                queue_bound,
                overflow: *disposition,
                timeout_nanos: timeout_nanos.map(|timeout| timeout.get()),
                typed_error: typed_error.clone(),
                event_work_bits: event_work_bits.get(),
                service_cursor_ticks: prior_cursor,
                transition_sequence: action.transition_sequence,
            },
        );
        Ok(())
    }

    pub(super) fn enqueue_control_event(
        &mut self,
        action: ResolvedBindingAction,
        topology: &crucible_engine::model::WorldFaultTopology,
        now: u64,
        application: &mut BoundaryNetworkApplication,
    ) -> Result<bool, SchedulerError> {
        if self
            .control_planes
            .get(&action.target)
            .is_none_or(|control| control.contributions.is_empty())
        {
            return Ok(false);
        }
        let contract = control_event_contract(&action, topology, self, None)?;
        let Some(control) = self.control_planes.get_mut(&action.target) else {
            return Ok(false);
        };
        let mut policies = control.contributions.values();
        let first = policies.next().ok_or_else(|| {
            network_effect_application_error(&action, "control service lost all contributors")
        })?;
        let overflow = first.overflow;
        let timeout_nanos = first.timeout_nanos;
        let typed_error = first.typed_error.clone();
        let queue_bound = control
            .contributions
            .values()
            .map(|contribution| contribution.queue_bound)
            .min()
            .ok_or_else(|| {
                network_effect_application_error(&action, "control queue has no bound")
            })?;
        if policies.any(|policy| {
            policy.overflow != overflow
                || policy.timeout_nanos != timeout_nanos
                || policy.typed_error != typed_error
        }) {
            return Err(network_effect_application_error(
                &action,
                "simultaneous control services disagree on overflow semantics",
            ));
        }
        if u64::try_from(control.events.len()).is_ok_and(|length| length >= queue_bound) {
            match overflow {
                crucible_engine::model::NetworkPolicyOverflow::DropNewest => {
                    control.dropped_events =
                        control.dropped_events.checked_add(1).ok_or_else(|| {
                            network_effect_application_error(
                                &action,
                                "control drop count overflowed",
                            )
                        })?;
                    application.control_outcomes.push(ControlPlaneOutcome {
                        action,
                        kind: ControlPlaneOutcomeKind::Dropped,
                        result: None,
                    });
                    return Ok(true);
                }
                crucible_engine::model::NetworkPolicyOverflow::DropOldest => {
                    if !control.events.is_empty() {
                        let dropped = control.events.remove(0);
                        control.dropped_events =
                            control.dropped_events.checked_add(1).ok_or_else(|| {
                                network_effect_application_error(
                                    &action,
                                    "control drop count overflowed",
                                )
                            })?;
                        application.control_outcomes.push(ControlPlaneOutcome {
                            action: dropped.action,
                            kind: ControlPlaneOutcomeKind::Dropped,
                            result: None,
                        });
                    }
                }
                crucible_engine::model::NetworkPolicyOverflow::TypedError => {
                    control.typed_errors =
                        control.typed_errors.checked_add(1).ok_or_else(|| {
                            network_effect_application_error(
                                &action,
                                "control typed-error count overflowed",
                            )
                        })?;
                    application.control_outcomes.push(ControlPlaneOutcome {
                        action,
                        kind: ControlPlaneOutcomeKind::TypedError,
                        result: typed_error,
                    });
                    return Ok(true);
                }
                crucible_engine::model::NetworkPolicyOverflow::Timeout => {
                    let deadline = now
                        .checked_add(network_duration_ticks(timeout_nanos.ok_or_else(|| {
                            network_effect_application_error(
                                &action,
                                "control timeout policy omitted its duration",
                            )
                        })?)?)
                        .ok_or_else(|| {
                            network_effect_application_error(
                                &action,
                                "control timeout coordinate overflowed",
                            )
                        })?;
                    control.overflow_timeouts.push(ControlPlaneTimeout {
                        deadline_ticks: deadline,
                        action,
                    });
                    control.overflow_timeouts.sort_by(|left, right| {
                        left.deadline_ticks
                            .cmp(&right.deadline_ticks)
                            .then_with(|| {
                                left.action
                                    .committed_state_id()
                                    .cmp(&right.action.committed_state_id())
                            })
                    });
                    application.next_wakeup_ticks =
                        earliest_wakeup(application.next_wakeup_ticks, Some(deadline));
                    return Ok(true);
                }
            }
        }

        let (operation, technology, result_schema, result_digest) = contract;
        let mut release_ticks = now;
        for contribution in control.contributions.values_mut() {
            let start = contribution.service_cursor_ticks.max(now);
            let finish = route::network_service_finish(
                start,
                contribution.event_work_bits,
                None,
                &[NetworkServiceCurveState {
                    activation_ticks: contribution.activation_ticks,
                    segments: contribution.segments.clone(),
                }],
                &action,
            )?;
            contribution.service_cursor_ticks = finish;
            release_ticks = release_ticks.max(finish);
        }
        let sequence = control.next_sequence;
        control.next_sequence = control.next_sequence.checked_add(1).ok_or_else(|| {
            network_effect_application_error(&action, "control event sequence overflowed")
        })?;
        control.events.push(QueuedNetworkControlEvent {
            sequence,
            operation,
            technology,
            result_schema,
            result_digest,
            release_ticks,
            action,
        });
        control.events.sort_by(|left, right| {
            left.release_ticks
                .cmp(&right.release_ticks)
                .then_with(|| left.sequence.cmp(&right.sequence))
        });
        application.next_wakeup_ticks = earliest_wakeup(
            application.next_wakeup_ticks,
            (release_ticks > now).then_some(release_ticks),
        );
        Ok(true)
    }

    pub(super) fn drain_completed_control_work(
        &mut self,
        now: u64,
        application: &mut BoundaryNetworkApplication,
    ) -> Result<(), SchedulerError> {
        for control in self.control_planes.values_mut() {
            let expired = control
                .overflow_timeouts
                .partition_point(|timeout| timeout.deadline_ticks <= now);
            control.timed_out_events = control
                .timed_out_events
                .checked_add(u64::try_from(expired).map_err(|_error| {
                    SchedulerError::BoundaryViolation {
                        message: String::from("control timeout count exceeds u64"),
                    }
                })?)
                .ok_or_else(|| SchedulerError::BoundaryViolation {
                    message: String::from("control timeout count overflowed"),
                })?;
            application
                .control_outcomes
                .extend(control.overflow_timeouts.drain(..expired).map(|timeout| {
                    ControlPlaneOutcome {
                        action: timeout.action,
                        kind: ControlPlaneOutcomeKind::TimedOut,
                        result: None,
                    }
                }));
            let ready = control
                .events
                .partition_point(|event| event.release_ticks <= now);
            application
                .ready_control_events
                .extend(control.events.drain(..ready));
        }
        Ok(())
    }

    pub(in crate::vm_lifecycle::network_faults) fn apply_ready_control_event(
        &mut self,
        coordinate: FaultCoordinate,
        event: QueuedNetworkControlEvent,
        topology: &crucible_engine::model::WorldFaultTopology,
    ) -> Result<BoundaryNetworkApplication, SchedulerError> {
        let contributions = self
            .control_planes
            .get_mut(&event.action.target)
            .map(|control| std::mem::take(&mut control.contributions));
        let result = self.apply_actions(coordinate, [event.action.clone()], topology);
        if let Some(contributions) = contributions {
            let Some(control) = self.control_planes.get_mut(&event.action.target) else {
                return Err(SchedulerError::BoundaryViolation {
                    message: String::from(
                        "control target disappeared while applying a serviced event",
                    ),
                });
            };
            control.contributions = contributions;
        }
        result
    }
}

pub(super) fn is_control_event(action: &ResolvedBindingAction) -> bool {
    matches!(
        action.effect.specification(),
        EffectSpecification::Network(
            NetworkEffectSpecification::RouteTransition { .. }
                | NetworkEffectSpecification::Association { .. }
                | NetworkEffectSpecification::Contact { .. }
                | NetworkEffectSpecification::ForwarderLifecycle { .. }
        )
    )
}

pub(super) fn control_event_contract(
    action: &ResolvedBindingAction,
    topology: &crucible_engine::model::WorldFaultTopology,
    state: &BoundaryNetworkState,
    restored_operation: Option<crucible_engine::model::FaultOperation>,
) -> Result<
    (
        crucible_engine::model::FaultOperation,
        FaultObjectId,
        FaultObjectId,
        ContentHash,
    ),
    SchedulerError,
> {
    let parse = |value: &'static str| {
        FaultObjectId::parse(value).map_err(|_error| {
            network_effect_application_error(action, "built-in control schema is invalid")
        })
    };
    match action.effect.specification() {
        EffectSpecification::Network(NetworkEffectSpecification::RouteTransition {
            new_route,
            ..
        }) => Ok((
            crucible_engine::model::FaultOperation::NetworkRoute,
            parse("network-routing-v1")?,
            parse("network-route-id-v1")?,
            ContentHash::from_bytes(new_route.as_str().as_bytes()),
        )),
        EffectSpecification::Network(NetworkEffectSpecification::Association { .. }) => {
            let crucible_engine::model::ResolvedFaultTarget::NetworkAttachment {
                attachment, ..
            } = &action.target
            else {
                return Err(network_effect_application_error(
                    action,
                    "association control event has a non-attachment target",
                ));
            };
            let declaration = topology
                .network_attachments
                .iter()
                .find(|candidate| candidate.id.as_str() == attachment.as_str())
                .ok_or_else(|| {
                    network_effect_application_error(
                        action,
                        "association target disappeared from World",
                    )
                })?;
            let operation = if let Some(operation) = restored_operation {
                if !matches!(
                    operation,
                    crucible_engine::model::FaultOperation::NetworkAssociate
                        | crucible_engine::model::FaultOperation::NetworkHandoff
                ) {
                    return Err(network_effect_application_error(
                        action,
                        "restored association event has an invalid operation",
                    ));
                }
                operation
            } else if state.associations.keys().any(|key| {
                key.target == action.target
                    && state
                        .associations
                        .get(key)
                        .is_some_and(|association| association.current.is_some())
            }) {
                crucible_engine::model::FaultOperation::NetworkHandoff
            } else {
                crucible_engine::model::FaultOperation::NetworkAssociate
            };
            Ok((
                operation,
                FaultObjectId::parse(declaration.technology.as_str().to_owned()).map_err(
                    |_error| {
                        network_effect_application_error(
                            action,
                            "attachment technology is not a control object ID",
                        )
                    },
                )?,
                parse("network-association-inputs-i64-v1")?,
                ContentHash::from_bytes(
                    &route::mapped_network_integers(action)?
                        .into_iter()
                        .flat_map(i64::to_be_bytes)
                        .collect::<Vec<_>>(),
                ),
            ))
        }
        EffectSpecification::Network(NetworkEffectSpecification::Contact { intervals, .. }) => {
            Ok((
                if action.kind == BindingActionKind::RemovePersistent {
                    crucible_engine::model::FaultOperation::NetworkTeardown
                } else {
                    crucible_engine::model::FaultOperation::NetworkAcquire
                },
                parse("network-contact-v1")?,
                parse("network-contact-plan-v1")?,
                ContentHash::from_bytes(intervals.as_str().as_bytes()),
            ))
        }
        EffectSpecification::Network(NetworkEffectSpecification::ForwarderLifecycle {
            transition,
            ..
        }) => Ok((
            crucible_engine::model::FaultOperation::NetworkChange,
            parse("network-forwarder-v1")?,
            parse("network-forwarder-state-v1")?,
            ContentHash::from_bytes(&[*transition as u8]),
        )),
        _ => Err(network_effect_application_error(
            action,
            "non-control effect entered the control queue",
        )),
    }
}
