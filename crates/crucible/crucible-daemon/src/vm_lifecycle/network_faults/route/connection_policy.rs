//! Applies bounded connection-state mutations and packet-key extraction.

use super::*;

/// Policy parameters governing one bounded connection-state table mutation.
pub(in super::super) struct NetworkConnectionStatePolicy<'a> {
    pub(in super::super) table_bound: u32,
    pub(in super::super) flow_key: &'a FaultObjectId,
    pub(in super::super) state_machine: &'a FaultObjectId,
    pub(in super::super) transition_event: &'a FaultObjectId,
    pub(in super::super) overflow: &'a crucible_engine::model::NetworkConnectionOverflow,
}

pub(in super::super) fn apply_network_connection_state(
    payload: &[u8],
    effects: &mut crucible_engine::ResolvedNetworkFrameEffects,
    state: &mut NetworkEffectRuntimeState,
    context: FrameActionContext<'_>,
    policy: NetworkConnectionStatePolicy<'_>,
    typed_response: &mut Option<FaultObjectId>,
) -> Result<Option<u64>, SchedulerError> {
    let FrameActionContext {
        action,
        opportunity,
        scenario_seed,
        topology,
        resource_limits,
    } = context;
    let NetworkConnectionStatePolicy {
        table_bound,
        flow_key,
        state_machine,
        transition_event,
        overflow,
    } = policy;
    let flow = network_packet_key(payload, topology, flow_key, action)?;
    let owner = NetworkEffectStateKey::from_action(action);
    let initial = network_state_machine_initial(topology, state_machine, action)?;
    admit_network_connection_entry(state, &owner, &flow, table_bound, resource_limits)?;
    let table = state.connection_tables.entry(owner).or_default();
    if !table.contains_key(&flow)
        && u32::try_from(table.len()).map_or(true, |length| length >= table_bound)
    {
        use crucible_engine::model::NetworkConnectionOverflow as Overflow;
        match overflow {
            Overflow::DropNewest => {
                effects.mark_drop();
                return Ok(None);
            }
            Overflow::TypedError { response } => {
                request_typed_response(typed_response, response, action)?;
                effects.mark_drop();
                return Ok(None);
            }
            Overflow::EvictOldest => {
                let victim = table
                    .iter()
                    .min_by_key(|(identity, entry)| {
                        (entry.last_used_ticks, entry.created_by, **identity)
                    })
                    .map(|(identity, _entry)| *identity)
                    .ok_or_else(|| {
                        network_effect_application_error(
                            action,
                            "connection table reached its bound without an eviction candidate",
                        )
                    })?;
                table.remove(&victim);
            }
            Overflow::KeyedEviction => {
                let count = u64::try_from(table.len()).map_err(|_error| {
                    network_effect_application_error(
                        action,
                        "connection table candidate count exceeds u64",
                    )
                })?;
                let index = usize::try_from(
                    network_effect_draw(
                        scenario_seed,
                        opportunity,
                        action,
                        "connection-eviction",
                        0,
                    ) % count,
                )
                .map_err(|_error| {
                    network_effect_application_error(
                        action,
                        "connection eviction index exceeds host width",
                    )
                })?;
                let victim = table.keys().nth(index).copied().ok_or_else(|| {
                    network_effect_application_error(
                        action,
                        "connection eviction candidate disappeared",
                    )
                })?;
                table.remove(&victim);
            }
        }
    }
    let entry = table.entry(flow).or_insert_with(|| NetworkConnectionEntry {
        machine: NetworkStateMachineRuntime {
            current: initial,
            pending: Vec::new(),
            transition_sequence: action.transition_sequence,
        },
        created_by: opportunity.id(),
        last_used_ticks: opportunity.coordinate().virtual_ticks,
    });
    entry.last_used_ticks = opportunity.coordinate().virtual_ticks;
    advance_network_state_machine(
        &mut entry.machine,
        topology,
        state_machine,
        transition_event,
        action,
        opportunity.coordinate().virtual_ticks,
    )
}

pub(in super::super) fn network_packet_key(
    payload: &[u8],
    topology: &crucible_engine::model::WorldFaultTopology,
    key: &FaultObjectId,
    action: &ResolvedBindingAction,
) -> Result<ContentHash, SchedulerError> {
    Ok(ContentHash::from_bytes(&network_packet_key_bytes(
        payload, topology, key, action,
    )?))
}

pub(in super::super) fn network_packet_key_bytes(
    payload: &[u8],
    topology: &crucible_engine::model::WorldFaultTopology,
    key: &FaultObjectId,
    action: &ResolvedBindingAction,
) -> Result<Vec<u8>, SchedulerError> {
    let declaration = topology.network_policy_artifact(key).ok_or_else(|| {
        network_effect_application_error(action, "network packet key disappeared")
    })?;
    let crucible_engine::model::NetworkPolicyArtifactKind::PacketKey { ranges } =
        &declaration.artifact
    else {
        return Err(network_effect_application_error(
            action,
            "network packet key changed type after admission",
        ));
    };
    let mut material = Vec::new();
    for range in ranges {
        let start = usize::try_from(range.start()).map_err(|_error| {
            network_effect_application_error(action, "packet key offset exceeds host width")
        })?;
        let end = usize::try_from(range.end()).map_err(|_error| {
            network_effect_application_error(action, "packet key end exceeds host width")
        })?;
        let bytes = payload.get(start..end).ok_or_else(|| {
            network_effect_application_error(action, "packet key range is outside the frame")
        })?;
        material.extend_from_slice(&range.length().to_be_bytes());
        material.extend_from_slice(bytes);
    }
    Ok(material)
}
