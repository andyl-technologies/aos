//! Forwarding mutation, firewall matching, and MTU policy for network frames.

use super::*;

// crucible-lint: allow rust-allow -- forwarding admission joins frame, topology, action, opportunity, recipients, and authored limits.
#[allow(
    clippy::too_many_arguments,
    reason = "forwarding admission joins independently authenticated frame and resource owners"
)]
pub(in crate::vm_lifecycle::network_faults) fn apply_network_forwarding_mutation(
    payload: &[u8],
    topology: &crucible_engine::model::WorldFaultTopology,
    action: &ResolvedBindingAction,
    opportunity: &FaultOpportunity,
    selector: &FaultObjectId,
    mutation: &crucible_engine::model::NetworkForwardingMutationKind,
    recipients: &mut Option<Vec<FaultObjectId>>,
    resource_limits: FaultResourceLimits,
) -> Result<(), SchedulerError> {
    if !network_packet_selector_matches(payload, topology, selector, action)? {
        return Ok(());
    }
    use crucible_engine::model::{
        NetworkForwardingMutationKind as Mutation, NetworkStaleEntryDisposition,
    };
    let replacement = match mutation {
        Mutation::WrongPort { recipient } => Some(vec![recipient.clone()]),
        Mutation::Flood { recipients } => Some(recipients.as_slice().to_vec()),
        Mutation::Blackhole => Some(Vec::new()),
        Mutation::Loop {
            next_hop,
            hop_limit,
        } => {
            let OpportunityPayload::NetworkFrame {
                forwarding_mutation_path,
                ..
            } = opportunity.payload()
            else {
                return Err(network_effect_application_error(
                    action,
                    "forwarding mutation received a non-frame opportunity",
                ));
            };
            reserve_network_resource(
                "network_loop_hops",
                0,
                forwarding_mutation_path.len(),
                resource_limits,
            )?;
            let depth = u64::try_from(forwarding_mutation_path.len()).map_err(|_| {
                map_network_resource_limit(
                    FaultResourceLimitError::Representation {
                        field: "network_loop_hops",
                        value: u64::MAX,
                    },
                    resource_limits,
                )
            })?;
            if depth >= hop_limit.get() {
                Some(Vec::new())
            } else {
                reserve_network_resource_u64("network_loop_hops", depth, 1, resource_limits)?;
                Some(vec![next_hop.clone()])
            }
        }
        Mutation::StaleAge {
            age_nanos,
            expiration_nanos,
            expired,
        } if *age_nanos >= expiration_nanos.get() => match expired {
            NetworkStaleEntryDisposition::Preserve => None,
            NetworkStaleEntryDisposition::Blackhole => Some(Vec::new()),
            NetworkStaleEntryDisposition::Flood { recipients } => {
                Some(recipients.as_slice().to_vec())
            }
        },
        Mutation::StaleAge { .. } => None,
    };
    if let Some(replacement) = replacement {
        *recipients = Some(replacement);
    }
    Ok(())
}

// crucible-lint: allow rust-allow -- firewall evaluation joins payload, effects, state, topology, action, and opportunity atomically.
#[allow(clippy::too_many_arguments)]
pub(in crate::vm_lifecycle::network_faults) fn apply_network_firewall(
    payload: &[u8],
    effects: &mut crucible_engine::ResolvedNetworkFrameEffects,
    state: &mut NetworkEffectRuntimeState,
    topology: &crucible_engine::model::WorldFaultTopology,
    action: &ResolvedBindingAction,
    opportunity: &FaultOpportunity,
    disposition: crucible_engine::model::NetworkFirewallAction,
    typed_reject: Option<&FaultObjectId>,
    rule: &FaultObjectId,
    state_machine: &FaultObjectId,
    transition_event: &FaultObjectId,
    typed_response: &mut Option<FaultObjectId>,
) -> Result<Option<u64>, SchedulerError> {
    if !network_packet_selector_matches(payload, topology, rule, action)? {
        return Ok(None);
    }
    let key = NetworkEffectStateKey::from_action(action);
    let initial = network_state_machine_initial(topology, state_machine, action)?;
    let machine = state
        .state_machines
        .entry(key)
        .or_insert_with(|| NetworkStateMachineRuntime {
            current: initial,
            pending: Vec::new(),
            transition_sequence: action.transition_sequence,
        });
    let release = advance_network_state_machine(
        machine,
        topology,
        state_machine,
        transition_event,
        action,
        opportunity.coordinate().virtual_ticks,
    )?;
    match disposition {
        crucible_engine::model::NetworkFirewallAction::Accept => {}
        crucible_engine::model::NetworkFirewallAction::Drop => effects.mark_drop(),
        crucible_engine::model::NetworkFirewallAction::Reject => {
            let response = typed_reject.ok_or_else(|| {
                network_effect_application_error(action, "firewall reject omitted its response")
            })?;
            request_typed_response(typed_response, response, action)?;
            effects.mark_drop();
        }
    }
    Ok(release)
}

pub(in crate::vm_lifecycle::network_faults) fn apply_network_mtu(
    payload: &[u8],
    effects: &mut crucible_engine::ResolvedNetworkFrameEffects,
    action: &ResolvedBindingAction,
    specification: &NetworkEffectSpecification,
    typed_response: &mut Option<FaultObjectId>,
) -> Result<Option<Vec<Vec<u8>>>, SchedulerError> {
    let NetworkEffectSpecification::Mtu {
        mtu_bytes,
        oversize,
        fragmentation_protocol,
        typed_error,
    } = specification
    else {
        return Err(network_effect_application_error(
            action,
            "MTU executor received non-MTU parameters",
        ));
    };
    let mtu = usize::try_from(mtu_bytes.get()).map_err(|_error| {
        network_effect_application_error(action, "MTU exceeds host address width")
    })?;
    if payload.len() <= mtu {
        return Ok(None);
    }
    match oversize {
        crucible_engine::model::NetworkOversizeDisposition::Drop => {
            effects.mark_drop();
            Ok(None)
        }
        crucible_engine::model::NetworkOversizeDisposition::Fragment => {
            let Some(crucible_engine::model::NetworkFragmentationProtocol::EthernetIpv4) =
                fragmentation_protocol
            else {
                return Err(network_effect_application_error(
                    action,
                    "fragment disposition omitted its admitted protocol",
                ));
            };
            match crucible_device::fragment_ethernet_ipv4(payload, mtu)
                .map_err(|error| network_effect_application_error(action, &error.to_string()))?
            {
                crucible_device::Ipv4FragmentationOutcome::DontFragment => {
                    effects.mark_drop();
                    Ok(None)
                }
                crucible_device::Ipv4FragmentationOutcome::Frames(fragments) => Ok(Some(fragments)),
            }
        }
        crucible_engine::model::NetworkOversizeDisposition::TypedError => {
            let response = typed_error.as_ref().ok_or_else(|| {
                network_effect_application_error(action, "typed MTU response omitted its artifact")
            })?;
            request_typed_response(typed_response, response, action)?;
            effects.mark_drop();
            Ok(None)
        }
    }
}
