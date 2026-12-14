//! Deterministic network state-machine transitions and typed device responses.

use super::*;

pub(in crate::vm_lifecycle::network_faults) fn network_state_machine_initial(
    topology: &crucible_engine::model::WorldFaultTopology,
    machine: &FaultObjectId,
    action: &ResolvedBindingAction,
) -> Result<FaultObjectId, SchedulerError> {
    let declaration = topology.network_policy_artifact(machine).ok_or_else(|| {
        network_effect_application_error(action, "network state machine disappeared")
    })?;
    let crucible_engine::model::NetworkPolicyArtifactKind::StateMachine { initial, .. } =
        &declaration.artifact
    else {
        return Err(network_effect_application_error(
            action,
            "network state machine changed type after admission",
        ));
    };
    Ok(initial.clone())
}

pub(in crate::vm_lifecycle::network_faults) fn advance_network_state_machine(
    runtime: &mut NetworkStateMachineRuntime,
    topology: &crucible_engine::model::WorldFaultTopology,
    machine: &FaultObjectId,
    event: &FaultObjectId,
    action: &ResolvedBindingAction,
    now: u64,
) -> Result<Option<u64>, SchedulerError> {
    let declaration = topology.network_policy_artifact(machine).ok_or_else(|| {
        network_effect_application_error(action, "network state machine disappeared")
    })?;
    let crucible_engine::model::NetworkPolicyArtifactKind::StateMachine {
        initial,
        transitions,
        ..
    } = &declaration.artifact
    else {
        return Err(network_effect_application_error(
            action,
            "network state machine changed type after admission",
        ));
    };
    if runtime.transition_sequence != action.transition_sequence {
        *runtime = NetworkStateMachineRuntime {
            current: initial.clone(),
            pending: Vec::new(),
            transition_sequence: action.transition_sequence,
        };
    }
    let committed = runtime
        .pending
        .partition_point(|pending| pending.commit_ticks <= now);
    if committed > 0 {
        runtime.current = runtime.pending[committed - 1].state.clone();
        runtime.pending.drain(..committed);
    }
    let (from, service_start) = runtime.pending.last().map_or_else(
        || (runtime.current.clone(), now),
        |pending| (pending.state.clone(), pending.commit_ticks),
    );
    let edge = transitions
        .iter()
        .find(|edge| edge.from == from && &edge.event == event)
        .ok_or_else(|| {
            network_effect_application_error(
                action,
                "network state machine lacks its admitted exhaustive event edge",
            )
        })?;
    let commit = service_start
        .checked_add(network_duration_ticks(edge.delay_nanos)?)
        .ok_or_else(|| {
            network_effect_application_error(
                action,
                "network state transition coordinate overflowed",
            )
        })?;
    if commit <= now {
        runtime.current = edge.to.clone();
        Ok(None)
    } else {
        if runtime.pending.len() >= 65_536 {
            return Err(network_effect_application_error(
                action,
                "network state-machine pending transition bound exceeded",
            ));
        }
        runtime.pending.push(NetworkPendingStateTransition {
            state: edge.to.clone(),
            commit_ticks: commit,
        });
        Ok(Some(commit))
    }
}

/// Rejected-frame identity and response parameters for typed network error staging.
pub(in crate::vm_lifecycle::network_faults) struct TypedNetworkResponseRequest<'a> {
    pub(in crate::vm_lifecycle::network_faults) rejected: &'a crucible_engine::BackendNetworkOutput,
    pub(in crate::vm_lifecycle::network_faults) route: &'a crucible_engine::BackendNetworkRoute,
    pub(in crate::vm_lifecycle::network_faults) response_id: &'a FaultObjectId,
    pub(in crate::vm_lifecycle::network_faults) cause: ContentHash,
    pub(in crate::vm_lifecycle::network_faults) frontier: VirtualTime,
}

pub(in crate::vm_lifecycle::network_faults) fn stage_typed_network_response(
    scheduler: &SingleScheduler,
    pending_outputs: &mut Vec<crucible_engine::BackendNetworkOutput>,
    topology: &crucible_engine::model::WorldFaultTopology,
    request: TypedNetworkResponseRequest<'_>,
    resource_limits: FaultResourceLimits,
) -> Result<Option<u64>, SchedulerError> {
    let TypedNetworkResponseRequest {
        rejected,
        route,
        response_id,
        cause,
        frontier,
    } = request;
    let declaration = topology
        .network_policy_artifact(response_id)
        .ok_or_else(|| SchedulerError::BoundaryViolation {
            message: format!("typed network response `{response_id}` disappeared after admission"),
        })?;
    let crucible_engine::model::NetworkPolicyArtifactKind::TypedResponse(responses) =
        &declaration.artifact
    else {
        return Err(SchedulerError::BoundaryViolation {
            message: format!("network response `{response_id}` changed type after admission"),
        });
    };
    let mut selected = None;
    for response in &responses.responses {
        let specification = device_response_specification(response);
        match crucible_device::generate_network_response(&rejected.payload, &specification) {
            Ok(crucible_device::NetworkResponseOutcome::Frame(payload)) => {
                selected = Some((payload, response.headers.delay_nanos));
                break;
            }
            Ok(crucible_device::NetworkResponseOutcome::Suppressed) => return Ok(None),
            Err(crucible_device::NetworkResponseError::ProtocolMismatch) => {}
            Err(error) => {
                return Err(SchedulerError::BoundaryViolation {
                    message: format!("generate typed network response `{response_id}`: {error}"),
                });
            }
        }
    }
    let Some((payload, delay)) = selected else {
        return match responses.unmatched {
            crucible_engine::model::NetworkPolicyUnmatchedResponse::Suppress => Ok(None),
            crucible_engine::model::NetworkPolicyUnmatchedResponse::FailClosed => {
                Err(SchedulerError::BoundaryViolation {
                    message: format!(
                        "typed network response `{response_id}` has no variant for the rejected frame"
                    ),
                })
            }
        };
    };
    let mut fault_continuation = rejected
        .fault_continuation
        .generated_response(cause)
        .ok_or_else(|| SchedulerError::BoundaryViolation {
            message: format!(
                "typed network response `{response_id}` exceeds response-depth bound {}",
                crucible_engine::model::HARD_NETWORK_RESPONSE_DEPTH
            ),
        })?;
    let delay = delay.map_or(0, |delay| delay.get());
    let release =
        frontier
            .ticks
            .checked_add(delay)
            .ok_or_else(|| SchedulerError::BoundaryViolation {
                message: format!("typed network response `{response_id}` delay overflowed"),
            })?;
    if release > frontier.ticks {
        fault_continuation.cursor_mut().defer_until(release, cause);
    }
    let emit_icount = scheduler.backend_effect_time(&route.destination, frontier)?;
    stage_pending_network_output(
        pending_outputs,
        crucible_engine::BackendNetworkOutput {
            source: route.destination.clone(),
            destination: rejected.source.clone(),
            emit_icount: crucible_engine::Icount {
                retired: emit_icount.ticks,
            },
            sequence: rejected.sequence,
            payload,
            route: None,
            fault_continuation,
        },
        resource_limits,
    )?;
    Ok((release > frontier.ticks).then_some(release))
}

pub(in crate::vm_lifecycle::network_faults) fn device_response_specification(
    response: &crucible_engine::model::NetworkPolicyTypedResponse,
) -> crucible_device::NetworkResponseSpecification {
    use crucible_engine::model::NetworkPolicyTypedResponseKind as Model;
    let kind = match &response.response {
        Model::Icmpv4DestinationUnreachable {
            code,
            quote_payload_bytes,
        } => crucible_device::NetworkResponseKind::Icmpv4DestinationUnreachable {
            code: *code,
            quote_payload_bytes: *quote_payload_bytes,
        },
        Model::Icmpv4PacketTooBig {
            quote_payload_bytes,
            next_hop_mtu,
        } => crucible_device::NetworkResponseKind::Icmpv4PacketTooBig {
            quote_payload_bytes: *quote_payload_bytes,
            next_hop_mtu: *next_hop_mtu,
        },
        Model::Icmpv4TimeExceeded {
            code,
            quote_payload_bytes,
        } => crucible_device::NetworkResponseKind::Icmpv4TimeExceeded {
            code: *code,
            quote_payload_bytes: *quote_payload_bytes,
        },
        Model::Icmpv6DestinationUnreachable {
            code,
            quote_payload_bytes,
        } => crucible_device::NetworkResponseKind::Icmpv6DestinationUnreachable {
            code: *code,
            quote_payload_bytes: *quote_payload_bytes,
        },
        Model::Icmpv6PacketTooBig {
            quote_payload_bytes,
            next_hop_mtu,
        } => crucible_device::NetworkResponseKind::Icmpv6PacketTooBig {
            quote_payload_bytes: *quote_payload_bytes,
            next_hop_mtu: *next_hop_mtu,
        },
        Model::TcpReset => crucible_device::NetworkResponseKind::TcpReset,
        Model::OpaqueEthernet { bytes } => crucible_device::NetworkResponseKind::OpaqueEthernet {
            bytes: bytes.clone(),
        },
    };
    crucible_device::NetworkResponseSpecification {
        kind,
        headers: crucible_device::NetworkResponseHeaders {
            source_mac: response.headers.source_mac,
            source_ipv4: response.headers.source_ipv4,
            source_ipv6: response.headers.source_ipv6,
            hop_limit: response.headers.hop_limit,
            ipv4_identification: response.headers.ipv4_identification,
        },
    }
}

pub(in crate::vm_lifecycle::network_faults) fn request_typed_response(
    selected: &mut Option<FaultObjectId>,
    response: &FaultObjectId,
    action: &ResolvedBindingAction,
) -> Result<(), SchedulerError> {
    if selected
        .as_ref()
        .is_some_and(|existing| existing != response)
    {
        return Err(network_effect_application_error(
            action,
            "simultaneous network rejections selected different typed responses",
        ));
    }
    *selected = Some(response.clone());
    Ok(())
}
