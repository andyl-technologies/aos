//! Route transition filtering and network control-result transformation helpers.

use super::*;

pub(super) fn transition_blocks_route(
    action: &ResolvedBindingAction,
    stages: &[crucible_engine::model::WorldNetworkRouteFaultTarget],
) -> bool {
    let EffectSpecification::Network(NetworkEffectSpecification::Availability { state, .. }) =
        action.effect.specification()
    else {
        return false;
    };
    stages.iter().any(|stage| {
        stage.target == action.target
            && stage.phases().contains(&action.phase)
            && !availability_allows(*state, stage.direction)
    })
}

pub(super) fn partition_transition_queued_outputs(
    scheduler: &SingleScheduler,
    blockers: &BTreeMap<
        (crucible_engine::NodeId, crucible_engine::NodeId),
        Vec<&ResolvedBindingAction>,
    >,
    outputs: &mut Vec<crucible_engine::BackendNetworkOutput>,
    dropped: &mut BTreeMap<
        (crucible_engine::NodeId, crucible_engine::NodeId),
        Vec<crucible_engine::BackendNetworkOutput>,
    >,
) -> Result<(), SchedulerError> {
    let mut retained = Vec::new();
    for output in std::mem::take(outputs) {
        for route in scheduler.resolve_backend_network_routes(&output)? {
            let key = (output.source.clone(), route.destination.clone());
            let mut routed = output.clone();
            routed.destination = route.destination.clone();
            routed.route = Some(route);
            let Some(route_blockers) = blockers.get(&key) else {
                retained.push(routed);
                continue;
            };
            let mut destructive = false;
            for action in route_blockers {
                let EffectSpecification::Network(NetworkEffectSpecification::Availability {
                    queued_policy,
                    ..
                }) = action.effect.specification()
                else {
                    continue;
                };
                match queued_policy {
                    NetworkInFlightPolicy::Preserve => {
                        routed.fault_continuation.preserve_availability(
                            action.binding.clone(),
                            action.target.clone(),
                            action.phase,
                            action.transition_sequence,
                        )
                    }
                    NetworkInFlightPolicy::Reevaluate => {}
                    NetworkInFlightPolicy::Drop | NetworkInFlightPolicy::TypedError => {
                        destructive = true;
                    }
                }
            }
            dropped.entry(key).or_default().push(routed.clone());
            if !destructive {
                retained.push(routed);
            }
        }
    }
    *outputs = retained;
    Ok(())
}

pub(super) fn apply_network_control_transforms(
    mut event: boundary::QueuedNetworkControlEvent,
    actions: &[ResolvedBindingAction],
    topology: &crucible_engine::model::WorldFaultTopology,
) -> Result<Option<boundary::QueuedNetworkControlEvent>, SchedulerError> {
    for action in actions {
        let EffectSpecification::Network(NetworkEffectSpecification::ControlResultTransform {
            technology,
            operations,
            kind,
            result,
        }) = action.effect.specification()
        else {
            return Err(network_effect_application_error(
                action,
                "non-transform effect matched a network control opportunity",
            ));
        };
        if technology != &event.technology || !operations.contains(event.operation) {
            return Err(network_effect_application_error(
                action,
                "network control transform violated its admitted technology or operation filter",
            ));
        }
        match kind {
            crucible_engine::model::NetworkControlResultKind::Drop
            | crucible_engine::model::NetworkControlResultKind::Stale
            | crucible_engine::model::NetworkControlResultKind::Error => return Ok(None),
            crucible_engine::model::NetworkControlResultKind::Bias => {
                let (schema, bytes) = network_control_result(topology, result.as_ref(), action)?;
                if schema.as_str() != "network-score-bias-i64-v1" || bytes.len() != 8 {
                    return Err(network_effect_application_error(
                        action,
                        "association bias requires network-score-bias-i64-v1 and eight bytes",
                    ));
                }
                let bias = i64::from_be_bytes(bytes.as_slice().try_into().map_err(|_error| {
                    network_effect_application_error(action, "control bias has the wrong width")
                })?);
                bias_control_mapping(&mut event.action, bias, action)?;
                event.result_digest = ContentHash::from_bytes(
                    &route::mapped_network_integers(&event.action)?
                        .into_iter()
                        .flat_map(i64::to_be_bytes)
                        .collect::<Vec<_>>(),
                );
            }
            crucible_engine::model::NetworkControlResultKind::Replace => {
                let (schema, bytes) = network_control_result(topology, result.as_ref(), action)?;
                replace_control_result(&mut event, schema, bytes, topology, action)?;
            }
        }
    }
    Ok(Some(event))
}

pub(super) fn network_control_result<'a>(
    topology: &'a crucible_engine::model::WorldFaultTopology,
    result: Option<&FaultObjectId>,
    action: &ResolvedBindingAction,
) -> Result<(&'a FaultObjectId, &'a Vec<u8>), SchedulerError> {
    let result = result.ok_or_else(|| {
        network_effect_application_error(action, "control transform omitted its result artifact")
    })?;
    let declaration = topology.network_policy_artifact(result).ok_or_else(|| {
        network_effect_application_error(action, "control result disappeared after admission")
    })?;
    let crucible_engine::model::NetworkPolicyArtifactKind::ControlResult { schema, bytes } =
        &declaration.artifact
    else {
        return Err(network_effect_application_error(
            action,
            "control result changed type after admission",
        ));
    };
    Ok((schema, bytes))
}

pub(super) fn bias_control_mapping(
    action: &mut ResolvedBindingAction,
    bias: i64,
    transform: &ResolvedBindingAction,
) -> Result<(), SchedulerError> {
    let mut mapping = action.mapping_output.as_ref().clone();
    let values = match &mut mapping {
        crucible_engine::model::ResolvedMappingOutput::Parameter { value, .. } => {
            std::slice::from_mut(value)
        }
        crucible_engine::model::ResolvedMappingOutput::ServiceProfile { inputs, .. } => {
            inputs.as_mut_slice()
        }
        _ => {
            return Err(network_effect_application_error(
                transform,
                "control bias requires a numeric association mapping",
            ));
        }
    };
    for value in values {
        *value = match value {
            crucible_engine::model::SignalValue::I64(value) => {
                crucible_engine::model::SignalValue::I64(value.checked_add(bias).ok_or_else(
                    || network_effect_application_error(transform, "control bias overflowed i64"),
                )?)
            }
            crucible_engine::model::SignalValue::U64(value) => {
                let biased = i128::from(*value) + i128::from(bias);
                crucible_engine::model::SignalValue::U64(u64::try_from(biased).map_err(
                    |_error| {
                        network_effect_application_error(transform, "control bias overflowed u64")
                    },
                )?)
            }
            crucible_engine::model::SignalValue::DurationNanos(value) => {
                let biased = i128::from(*value) + i128::from(bias);
                crucible_engine::model::SignalValue::DurationNanos(u64::try_from(biased).map_err(
                    |_error| {
                        network_effect_application_error(
                            transform,
                            "control bias overflowed duration",
                        )
                    },
                )?)
            }
            crucible_engine::model::SignalValue::RatePerSecond(value) => {
                let biased = i128::from(*value) + i128::from(bias);
                crucible_engine::model::SignalValue::RatePerSecond(u64::try_from(biased).map_err(
                    |_error| {
                        network_effect_application_error(transform, "control bias overflowed rate")
                    },
                )?)
            }
            crucible_engine::model::SignalValue::ProbabilityMillionths(value) => {
                let biased = i64::from(*value).checked_add(bias).ok_or_else(|| {
                    network_effect_application_error(
                        transform,
                        "control bias overflowed probability",
                    )
                })?;
                crucible_engine::model::SignalValue::ProbabilityMillionths(
                    u32::try_from(biased).map_err(|_error| {
                        network_effect_application_error(
                            transform,
                            "control bias left the probability domain",
                        )
                    })?,
                )
            }
            _ => {
                return Err(network_effect_application_error(
                    transform,
                    "control bias encountered a non-integer mapping",
                ));
            }
        };
    }
    action.mapping_output = Arc::new(mapping);
    action.mapped_digest = ContentHash::from_bytes(
        &serde_json::to_vec(action.mapping_output.as_ref()).map_err(|error| {
            network_effect_application_error(
                transform,
                &format!("encode biased control mapping: {error}"),
            )
        })?,
    );
    Ok(())
}

pub(super) fn replace_control_result(
    event: &mut boundary::QueuedNetworkControlEvent,
    schema: &FaultObjectId,
    bytes: &[u8],
    topology: &crucible_engine::model::WorldFaultTopology,
    transform: &ResolvedBindingAction,
) -> Result<(), SchedulerError> {
    let EffectSpecification::Network(specification) = event.action.effect.specification() else {
        return Err(network_effect_application_error(
            transform,
            "control event lost its network effect",
        ));
    };
    let replacement = match specification {
        NetworkEffectSpecification::RouteTransition {
            old_route,
            convergence_events,
            in_flight_policy,
            ..
        } if schema.as_str() == "network-route-id-v1" => {
            let route = parse_control_object_id(bytes, transform)?;
            if !topology
                .network_paths
                .iter()
                .any(|candidate| candidate.id.as_str() == route.as_str())
            {
                return Err(network_effect_application_error(
                    transform,
                    "replacement route is absent from World",
                ));
            }
            NetworkEffectSpecification::RouteTransition {
                old_route: old_route.clone(),
                new_route: route,
                convergence_events: convergence_events.clone(),
                in_flight_policy: *in_flight_policy,
            }
        }
        NetworkEffectSpecification::Association { policy }
            if schema.as_str() == "network-association-inputs-i64-v1" =>
        {
            if bytes.is_empty() || !bytes.len().is_multiple_of(8) {
                return Err(network_effect_application_error(
                    transform,
                    "replacement association inputs require nonempty packed i64 values",
                ));
            }
            let inputs = bytes
                .as_chunks::<8>()
                .0
                .iter()
                .map(|encoded| {
                    crucible_engine::model::SignalValue::I64(i64::from_be_bytes(*encoded))
                })
                .collect::<Vec<_>>();
            let mut mapping = event.action.mapping_output.as_ref().clone();
            match &mut mapping {
                crucible_engine::model::ResolvedMappingOutput::Parameter { value, .. }
                    if inputs.len() == 1 =>
                {
                    *value = inputs[0].clone();
                }
                crucible_engine::model::ResolvedMappingOutput::ServiceProfile {
                    inputs: current,
                    ..
                } if inputs.len() == 1 || inputs.len() == current.len() => {
                    *current = inputs;
                }
                _ => {
                    return Err(network_effect_application_error(
                        transform,
                        "replacement association input arity is invalid",
                    ));
                }
            }
            event.action.mapping_output = Arc::new(mapping);
            event.action.mapped_digest = ContentHash::from_bytes(
                &serde_json::to_vec(event.action.mapping_output.as_ref()).map_err(|error| {
                    network_effect_application_error(
                        transform,
                        &format!("encode replaced control mapping: {error}"),
                    )
                })?,
            );
            NetworkEffectSpecification::Association {
                policy: policy.clone(),
            }
        }
        NetworkEffectSpecification::Contact {
            range_delay_lookup,
            beams,
            gateways,
            ..
        } if schema.as_str() == "network-contact-plan-v1" => {
            let intervals = parse_control_object_id(bytes, transform)?;
            let Some(declaration) = topology.network_policy_artifact(&intervals) else {
                return Err(network_effect_application_error(
                    transform,
                    "replacement contact plan is absent",
                ));
            };
            let crucible_engine::model::NetworkPolicyArtifactKind::ContactPlan {
                intervals: replacement_intervals,
            } = &declaration.artifact
            else {
                return Err(network_effect_application_error(
                    transform,
                    "replacement contact plan has the wrong class",
                ));
            };
            if replacement_intervals.iter().any(|interval| {
                beams.as_slice().binary_search(&interval.beam).is_err()
                    || gateways
                        .as_slice()
                        .binary_search(&interval.gateway)
                        .is_err()
            }) {
                return Err(network_effect_application_error(
                    transform,
                    "replacement contact plan uses an undeclared beam or gateway",
                ));
            }
            NetworkEffectSpecification::Contact {
                intervals,
                range_delay_lookup: range_delay_lookup.clone(),
                beams: beams.clone(),
                gateways: gateways.clone(),
            }
        }
        NetworkEffectSpecification::ForwarderLifecycle {
            downtime_nanos,
            queue_policy,
            table_policy,
            ..
        } if schema.as_str() == "network-forwarder-state-v1" && bytes.len() == 1 => {
            let transition = match bytes[0] {
                1 => crucible_engine::model::NetworkForwarderTransition::Restart,
                2 => crucible_engine::model::NetworkForwarderTransition::Reset,
                3 => crucible_engine::model::NetworkForwarderTransition::PowerLoss,
                _ => {
                    return Err(network_effect_application_error(
                        transform,
                        "replacement forwarder transition tag is invalid",
                    ));
                }
            };
            NetworkEffectSpecification::ForwarderLifecycle {
                transition,
                downtime_nanos: *downtime_nanos,
                queue_policy: *queue_policy,
                table_policy: *table_policy,
            }
        }
        _ => {
            return Err(network_effect_application_error(
                transform,
                "replacement control-result schema does not match the operation",
            ));
        }
    };
    event.action.effect = Arc::new(
        crucible_engine::model::EffectRequest::new(
            crucible_engine::model::EFFECT_SEMANTIC_VERSION,
            event.action.effect.lifetime(),
            EffectSpecification::Network(replacement),
        )
        .map_err(|error| {
            network_effect_application_error(
                transform,
                &format!("validate replacement control result: {error}"),
            )
        })?,
    );
    event.result_schema = schema.clone();
    event.result_digest = ContentHash::from_bytes(bytes);
    Ok(())
}
