//! Contact-graph service reservations and deterministic multi-hop route search.
//!
//! Contact reservations are validated and staged against [`NetworkEffectRuntimeState`]
//! so any capacity or counter overflow leaves service cursors untouched.

use super::*;

/// Result of evaluating one custody-queue effect phase on a network frame.
#[derive(Clone, Copy, Debug, Default)]
pub(in super::super) struct NetworkCustodyApplication {
    pub(super) defer_until: Option<u64>,
    pub(super) repeat_phase_on_resume: bool,
}

/// Authenticated inputs for reserving one direct contact-service interval.
pub(in super::super) struct ContactServiceRequest<'a> {
    pub(in super::super) plan: &'a FaultObjectId,
    pub(in super::super) interval: &'a crucible_engine::model::NetworkPolicyContactInterval,
    pub(in super::super) producer: &'a FaultObjectId,
    pub(in super::super) destination: &'a FaultObjectId,
    pub(in super::super) now: u64,
    pub(in super::super) payload_bytes: u64,
    pub(in super::super) opportunity: ContentHash,
}

/// Authenticated inputs for searching and optionally reserving a multi-hop contact route.
pub(in super::super) struct ContactRouteRequest<'a> {
    pub(in super::super) plan: &'a FaultObjectId,
    pub(in super::super) intervals: &'a [crucible_engine::model::NetworkPolicyContactInterval],
    pub(in super::super) producer: &'a FaultObjectId,
    pub(in super::super) destination: &'a FaultObjectId,
    pub(in super::super) now: u64,
    pub(in super::super) expiry_ticks: u64,
    pub(in super::super) payload_bytes: u64,
    pub(in super::super) max_visited_hops: u32,
    pub(in super::super) owner: &'a NetworkEffectStateKey,
    pub(in super::super) opportunity: ContentHash,
    pub(in super::super) commit: bool,
}

pub(in super::super) fn network_bundle_identity(
    opportunity: &FaultOpportunity,
    action: &ResolvedBindingAction,
    priority: crucible_engine::model::NetworkBundlePriority,
) -> Result<NetworkBundleIdentity, SchedulerError> {
    let OpportunityPayload::NetworkFrame {
        producer,
        destination,
        producer_sequence,
        protocol_expansion_path,
        generated_response_depth,
        generated_response_cause,
        forwarding_mutation_path,
        length_bytes,
        payload_digest,
    } = opportunity.payload()
    else {
        return Err(network_effect_application_error(
            action,
            "custody queue received a non-frame opportunity",
        ));
    };
    Ok(NetworkBundleIdentity {
        producer: producer.clone(),
        destination: destination.clone(),
        producer_sequence: *producer_sequence,
        protocol_expansion_path: protocol_expansion_path.clone(),
        generated_response_depth: *generated_response_depth,
        generated_response_cause: *generated_response_cause,
        forwarding_mutation_path: forwarding_mutation_path.clone(),
        length_bytes: *length_bytes,
        payload_digest: *payload_digest,
        priority,
    })
}

pub(in super::super) fn contact_traffic_bounds(
    interval: &crucible_engine::model::NetworkPolicyContactInterval,
    action: &ResolvedBindingAction,
) -> Result<(u64, u64), SchedulerError> {
    let open = interval
        .start_ticks
        .checked_add(network_duration_ticks(interval.acquisition_nanos)?)
        .ok_or_else(|| {
            network_effect_application_error(action, "contact acquisition overflowed")
        })?;
    let end = interval
        .end_ticks
        .checked_sub(network_duration_ticks(interval.teardown_nanos)?)
        .ok_or_else(|| network_effect_application_error(action, "contact teardown underflowed"))?;
    Ok((open, end))
}

pub(in super::super) fn reserve_network_contact_service(
    state: &mut NetworkEffectRuntimeState,
    topology: &crucible_engine::model::WorldFaultTopology,
    request: ContactServiceRequest<'_>,
    action: &ResolvedBindingAction,
    resource_limits: FaultResourceLimits,
) -> Result<Option<(u64, [u8; 32])>, SchedulerError> {
    let ContactServiceRequest {
        plan,
        interval,
        producer,
        destination,
        now,
        payload_bytes,
        opportunity,
    } = request;
    prune_network_contact_services(state, now);
    let (open, traffic_end) = contact_traffic_bounds(interval, action)?;
    if &interval.source != producer
        || &interval.destination != destination
        || now < open
        || now >= traffic_end
    {
        return Ok(None);
    }
    let capacity = topology
        .network_policy_artifact(&interval.capacity_profile)
        .ok_or_else(|| network_effect_application_error(action, "contact capacity disappeared"))?;
    let crucible_engine::model::NetworkPolicyArtifactKind::ServiceCurve { segments } =
        &capacity.artifact
    else {
        return Err(network_effect_application_error(
            action,
            "contact capacity changed type after admission",
        ));
    };
    let key = NetworkContactServiceKey {
        plan: plan.clone(),
        contact: interval.contact.clone(),
        service_resource: interval.service_resource.clone(),
        source: producer.clone(),
        destination: destination.clone(),
        start_ticks: interval.start_ticks,
        end_ticks: interval.end_ticks,
    };
    let identity = network_contact_service_identity(&key);
    let start = state
        .contact_services
        .get(&key)
        .map_or(now.max(open), |service| {
            now.max(open).max(service.service_cursor_ticks)
        });
    if start >= traffic_end {
        return Ok(None);
    }
    let bits = payload_bytes
        .checked_mul(8)
        .ok_or_else(|| network_effect_application_error(action, "contact frame size overflowed"))?;
    let finish = network_service_finish(
        start,
        bits,
        None,
        &[NetworkServiceCurveState {
            activation_ticks: interval.start_ticks,
            segments: segments.as_slice().to_vec(),
        }],
        action,
    )?;
    if finish > traffic_end {
        return Ok(None);
    }
    admit_network_contact_service_keys(state, &BTreeSet::from([key.clone()]), 1, resource_limits)?;
    let (next_served_bundles, next_served_bytes) = state
        .contact_services
        .get(&key)
        .map_or(Some((1, payload_bytes)), |service| {
            service
                .served_bundles
                .checked_add(1)
                .zip(service.served_bytes.checked_add(payload_bytes))
        })
        .ok_or_else(|| {
            network_effect_application_error(
                action,
                "contact service counters overflow before direct reservation",
            )
        })?;
    let key_start = key.start_ticks;
    let service = state
        .contact_services
        .entry(key)
        .or_insert_with(|| NetworkContactServiceState {
            settled_cursor_ticks: key_start,
            service_cursor_ticks: key_start,
            ..NetworkContactServiceState::default()
        });
    service.service_cursor_ticks = finish;
    service.served_bundles = next_served_bundles;
    service.served_bytes = next_served_bytes;
    service.reservations.push(NetworkContactServiceReservation {
        custody_owner: None,
        opportunity,
        start_ticks: start,
        finish_ticks: finish,
        arrival_ticks: finish,
        bytes: payload_bytes,
    });
    service.reservations.sort_by(|left, right| {
        (left.start_ticks, left.finish_ticks, left.opportunity).cmp(&(
            right.start_ticks,
            right.finish_ticks,
            right.opportunity,
        ))
    });
    Ok(Some((finish, identity)))
}

#[derive(Clone, Debug)]
pub(super) struct NetworkContactRouteLabel {
    node: FaultObjectId,
    arrival_ticks: u64,
    cost: u64,
    interval_indexes: Vec<usize>,
    contact_ids: Vec<FaultObjectId>,
    visited_nodes: BTreeSet<FaultObjectId>,
}

#[derive(Clone, Debug)]
pub(in super::super) struct NetworkContactRouteReservation {
    pub(super) first_start_ticks: u64,
    pub(super) finish_ticks: u64,
    pub(super) contacts: Vec<FaultObjectId>,
    pub(super) identities: Vec<[u8; 32]>,
}

pub(super) type NetworkContactServicePreview = (u64, u64, u64, NetworkContactServiceKey, [u8; 32]);

pub(in super::super) fn preview_network_contact_service(
    state: &NetworkEffectRuntimeState,
    topology: &crucible_engine::model::WorldFaultTopology,
    plan: &FaultObjectId,
    interval: &crucible_engine::model::NetworkPolicyContactInterval,
    earliest_ticks: u64,
    payload_bytes: u64,
    action: &ResolvedBindingAction,
) -> Result<Option<NetworkContactServicePreview>, SchedulerError> {
    let (open, traffic_end) = contact_traffic_bounds(interval, action)?;
    let key = NetworkContactServiceKey {
        plan: plan.clone(),
        contact: interval.contact.clone(),
        service_resource: interval.service_resource.clone(),
        source: interval.source.clone(),
        destination: interval.destination.clone(),
        start_ticks: interval.start_ticks,
        end_ticks: interval.end_ticks,
    };
    let start = state
        .contact_services
        .get(&key)
        .map_or(earliest_ticks.max(open), |service| {
            earliest_ticks.max(open).max(service.service_cursor_ticks)
        });
    if start >= traffic_end {
        return Ok(None);
    }
    let capacity = topology
        .network_policy_artifact(&interval.capacity_profile)
        .ok_or_else(|| network_effect_application_error(action, "contact capacity disappeared"))?;
    let crucible_engine::model::NetworkPolicyArtifactKind::ServiceCurve { segments } =
        &capacity.artifact
    else {
        return Err(network_effect_application_error(
            action,
            "contact capacity changed type after admission",
        ));
    };
    let bits = payload_bytes
        .checked_mul(8)
        .ok_or_else(|| network_effect_application_error(action, "contact frame size overflowed"))?;
    let finish = network_service_finish(
        start,
        bits,
        None,
        &[NetworkServiceCurveState {
            activation_ticks: interval.start_ticks,
            segments: segments.as_slice().to_vec(),
        }],
        action,
    )?;
    if finish > traffic_end {
        return Ok(None);
    }
    let arrival = finish
        .checked_add(network_duration_ticks(interval.routing_propagation_nanos)?)
        .ok_or_else(|| {
            network_effect_application_error(action, "contact propagation overflowed")
        })?;
    let identity = network_contact_service_identity(&key);
    Ok(Some((start, finish, arrival, key, identity)))
}

pub(in super::super) fn reserve_network_contact_route(
    state: &mut NetworkEffectRuntimeState,
    topology: &crucible_engine::model::WorldFaultTopology,
    request: ContactRouteRequest<'_>,
    action: &ResolvedBindingAction,
    resource_limits: FaultResourceLimits,
) -> Result<Option<NetworkContactRouteReservation>, SchedulerError> {
    const HARD_CONTACT_ROUTE_LABELS: usize = 262_144;
    let ContactRouteRequest {
        plan,
        intervals,
        producer,
        destination,
        now,
        expiry_ticks,
        payload_bytes,
        max_visited_hops,
        owner,
        opportunity,
        commit,
    } = request;
    let mut visited_nodes = BTreeSet::new();
    visited_nodes.insert(producer.clone());
    let mut frontier = vec![NetworkContactRouteLabel {
        node: producer.clone(),
        arrival_ticks: now,
        cost: 0,
        interval_indexes: Vec::new(),
        contact_ids: Vec::new(),
        visited_nodes,
    }];
    let mut expanded = 0_usize;
    let selected = loop {
        frontier.sort_by(|left, right| {
            (left.cost, &left.contact_ids, left.arrival_ticks, &left.node).cmp(&(
                right.cost,
                &right.contact_ids,
                right.arrival_ticks,
                &right.node,
            ))
        });
        if frontier.is_empty() {
            break None;
        }
        let label = frontier.remove(0);
        if &label.node == destination {
            break Some(label);
        }
        if label.interval_indexes.len()
            >= usize::try_from(max_visited_hops).map_err(|_error| {
                network_effect_application_error(action, "contact hop bound exceeds usize")
            })?
        {
            continue;
        }
        for (index, interval) in intervals.iter().enumerate() {
            if interval.source != label.node || label.visited_nodes.contains(&interval.destination)
            {
                continue;
            }
            let Some((_start, _finish, arrival, _key, _identity)) =
                preview_network_contact_service(
                    state,
                    topology,
                    plan,
                    interval,
                    label.arrival_ticks,
                    payload_bytes,
                    action,
                )?
            else {
                continue;
            };
            if arrival > expiry_ticks {
                continue;
            }
            let mut candidate = label.clone();
            candidate.node = interval.destination.clone();
            candidate.arrival_ticks = arrival;
            candidate.cost = candidate
                .cost
                .checked_add(interval.route_cost.get())
                .ok_or_else(|| {
                    network_effect_application_error(action, "contact route cost overflowed")
                })?;
            candidate.interval_indexes.push(index);
            candidate.contact_ids.push(interval.contact.clone());
            candidate.visited_nodes.insert(interval.destination.clone());
            frontier.push(candidate);
            expanded = expanded.checked_add(1).ok_or_else(|| {
                network_effect_application_error(action, "contact route label count overflowed")
            })?;
            if expanded > HARD_CONTACT_ROUTE_LABELS {
                return Err(network_effect_application_error(
                    action,
                    "contact route search exceeds 262,144 labels",
                ));
            }
        }
    };
    let Some(selected) = selected else {
        return Ok(None);
    };
    if commit {
        let keys = selected
            .interval_indexes
            .iter()
            .map(|index| {
                let interval = &intervals[*index];
                NetworkContactServiceKey {
                    plan: plan.clone(),
                    contact: interval.contact.clone(),
                    service_resource: interval.service_resource.clone(),
                    source: interval.source.clone(),
                    destination: interval.destination.clone(),
                    start_ticks: interval.start_ticks,
                    end_ticks: interval.end_ticks,
                }
            })
            .collect::<BTreeSet<_>>();
        admit_network_contact_service_keys(
            state,
            &keys,
            selected.interval_indexes.len(),
            resource_limits,
        )?;
        for index in &selected.interval_indexes {
            let interval = &intervals[*index];
            let key = NetworkContactServiceKey {
                plan: plan.clone(),
                contact: interval.contact.clone(),
                service_resource: interval.service_resource.clone(),
                source: interval.source.clone(),
                destination: interval.destination.clone(),
                start_ticks: interval.start_ticks,
                end_ticks: interval.end_ticks,
            };
            if state.contact_services.get(&key).is_some_and(|service| {
                service.served_bundles.checked_add(1).is_none()
                    || service.served_bytes.checked_add(payload_bytes).is_none()
            }) {
                return Err(network_effect_application_error(
                    action,
                    "contact service counters overflow during atomic route reservation",
                ));
            }
        }
    }
    let mut cursor = now;
    let mut first_start_ticks = None;
    let mut identities = Vec::with_capacity(selected.interval_indexes.len());
    for index in &selected.interval_indexes {
        let interval = &intervals[*index];
        let Some((start, finish, arrival, key, identity)) = preview_network_contact_service(
            state,
            topology,
            plan,
            interval,
            cursor,
            payload_bytes,
            action,
        )?
        else {
            return Err(network_effect_application_error(
                action,
                "selected contact route changed during atomic reservation",
            ));
        };
        first_start_ticks.get_or_insert(start);
        if commit {
            let key_start = key.start_ticks;
            let service =
                state
                    .contact_services
                    .entry(key)
                    .or_insert_with(|| NetworkContactServiceState {
                        settled_cursor_ticks: key_start,
                        service_cursor_ticks: key_start,
                        ..NetworkContactServiceState::default()
                    });
            service.service_cursor_ticks = finish;
            service.served_bundles = service.served_bundles.checked_add(1).ok_or_else(|| {
                network_effect_application_error(action, "contact served-bundle count overflowed")
            })?;
            service.served_bytes =
                service
                    .served_bytes
                    .checked_add(payload_bytes)
                    .ok_or_else(|| {
                        network_effect_application_error(
                            action,
                            "contact served-byte count overflowed",
                        )
                    })?;
            service.reservations.push(NetworkContactServiceReservation {
                custody_owner: Some(owner.clone()),
                opportunity,
                start_ticks: start,
                finish_ticks: finish,
                arrival_ticks: arrival,
                bytes: payload_bytes,
            });
            service.reservations.sort_by(|left, right| {
                (left.start_ticks, left.finish_ticks, left.opportunity).cmp(&(
                    right.start_ticks,
                    right.finish_ticks,
                    right.opportunity,
                ))
            });
        }
        identities.push(identity);
        cursor = arrival;
    }
    Ok(Some(NetworkContactRouteReservation {
        first_start_ticks: first_start_ticks.ok_or_else(|| {
            network_effect_application_error(action, "selected contact route is empty")
        })?,
        finish_ticks: selected.arrival_ticks,
        contacts: selected.contact_ids,
        identities,
    }))
}

pub(in super::super) fn contact_graph_has_path(
    intervals: &[crucible_engine::model::NetworkPolicyContactInterval],
    producer: &FaultObjectId,
    destination: &FaultObjectId,
    max_visited_hops: u32,
) -> bool {
    let mut frontier = vec![(producer.clone(), 0_u32)];
    let mut visited = BTreeSet::new();
    visited.insert((producer.clone(), 0_u32));
    while let Some((node, hops)) = frontier.pop() {
        if &node == destination {
            return true;
        }
        if hops == max_visited_hops {
            continue;
        }
        for interval in intervals.iter().filter(|interval| interval.source == node) {
            let candidate = (interval.destination.clone(), hops.saturating_add(1));
            if visited.insert(candidate.clone()) {
                frontier.push(candidate);
            }
        }
    }
    false
}
