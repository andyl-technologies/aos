//! Store-and-forward custody queue admission, overflow handling, and release.

use super::*;

/// Mutable runtime state touched while applying one custody-queue effect.
pub(in super::super) struct CustodyQueueRuntime<'a> {
    pub(in super::super) effects: &'a mut crucible_engine::ResolvedNetworkFrameEffects,
    pub(in super::super) state: &'a mut NetworkEffectRuntimeState,
    pub(in super::super) pending_outputs: &'a mut Vec<crucible_engine::BackendNetworkOutput>,
    pub(in super::super) typed_response: &'a mut Option<FaultObjectId>,
}

/// Static policy parameters for one custody-queue admission or resumption pass.
pub(in super::super) struct CustodyQueuePolicy<'a> {
    pub(in super::super) capacity_bytes: u64,
    pub(in super::super) capacity_bundles: u64,
    pub(in super::super) expiry_duration: u64,
    pub(in super::super) custody_policy: &'a FaultObjectId,
    pub(in super::super) route_contact_plan: &'a FaultObjectId,
    pub(in super::super) priority: crucible_engine::model::NetworkBundlePriority,
    pub(in super::super) max_visited_hops: u32,
}

fn network_custody_entry_count(
    state: &NetworkEffectRuntimeState,
    limits: FaultResourceLimits,
) -> Result<u64, SchedulerError> {
    state
        .custody_queues
        .values()
        .try_fold(0_u64, |total, queue| {
            u64::try_from(queue.reservations.len())
                .ok()
                .and_then(|reservations| total.checked_add(reservations))
                .and_then(|total| {
                    u64::try_from(queue.overflow_timeouts.len())
                        .ok()
                        .and_then(|timeouts| total.checked_add(timeouts))
                })
        })
        .ok_or_else(|| {
            map_network_resource_limit(
                FaultResourceLimitError::Representation {
                    field: "network_custody_bundles",
                    value: u64::MAX,
                },
                limits,
            )
        })
}

fn reserve_custody_slot(
    queue_usage: (u64, u64),
    custody_entries: u64,
    payload_bytes: u64,
    limits: FaultResourceLimits,
) -> Result<(), SchedulerError> {
    reserve_network_resource_u64("network_queue_frames", queue_usage.0, 1, limits)?;
    reserve_network_resource_u64("network_queue_bytes", queue_usage.1, payload_bytes, limits)?;
    reserve_network_resource_u64("network_custody_bundles", custody_entries, 1, limits)
}

pub(in super::super) fn apply_network_custody_queue_with_limits(
    payload: &[u8],
    runtime: CustodyQueueRuntime<'_>,
    topology: &crucible_engine::model::WorldFaultTopology,
    action: &ResolvedBindingAction,
    opportunity: &FaultOpportunity,
    policy_params: CustodyQueuePolicy<'_>,
    resource_limits: FaultResourceLimits,
) -> Result<NetworkCustodyApplication, SchedulerError> {
    let CustodyQueueRuntime {
        effects,
        state,
        pending_outputs,
        typed_response,
    } = runtime;
    let CustodyQueuePolicy {
        capacity_bytes,
        capacity_bundles,
        expiry_duration,
        custody_policy,
        route_contact_plan,
        priority,
        max_visited_hops,
    } = policy_params;
    let now = opportunity.coordinate().virtual_ticks;
    prune_network_contact_services(state, now);
    let bundle = network_bundle_identity(opportunity, action, priority)?;
    let payload_bytes = u64::try_from(payload.len()).map_err(|_error| {
        network_effect_application_error(action, "custody bundle length exceeds u64")
    })?;
    reserve_network_resource_u64("network_frame_bytes", 0, payload_bytes, resource_limits)?;
    let initial_queue_usage = network_queue_resource_usage(state, resource_limits)?;
    let initial_custody_entries = network_custody_entry_count(state, resource_limits)?;
    if payload_bytes != bundle.length_bytes {
        return Err(network_effect_application_error(
            action,
            "custody opportunity length differs from the frame payload",
        ));
    }
    let policy = topology
        .network_policy_artifact(custody_policy)
        .ok_or_else(|| {
            network_effect_application_error(action, "custody overflow policy disappeared")
        })?;
    let crucible_engine::model::NetworkPolicyArtifactKind::Overflow {
        disposition,
        timeout_nanos,
        typed_error,
    } = &policy.artifact
    else {
        return Err(network_effect_application_error(
            action,
            "custody overflow policy changed type after admission",
        ));
    };
    let plan = topology
        .network_policy_artifact(route_contact_plan)
        .ok_or_else(|| {
            network_effect_application_error(action, "custody contact plan disappeared")
        })?;
    let crucible_engine::model::NetworkPolicyArtifactKind::ContactPlan { intervals } =
        &plan.artifact
    else {
        return Err(network_effect_application_error(
            action,
            "custody contact plan changed type after admission",
        ));
    };
    let owner = NetworkEffectStateKey::from_action(action);
    let configuration = NetworkCustodyConfiguration {
        owner: owner.clone(),
        capacity_bytes,
        capacity_bundles,
        expiry_ticks: expiry_duration,
        custody_policy: custody_policy.clone(),
        route_contact_plan: route_contact_plan.clone(),
        priority,
        max_visited_hops,
    };
    let queue = state.custody_queues.entry(owner.clone()).or_default();
    match &queue.configuration {
        Some(existing) if existing != &configuration => {
            return Err(network_effect_application_error(
                action,
                "custody queue configuration changed without removal",
            ));
        }
        Some(_existing) => {}
        None => queue.configuration = Some(configuration),
    }

    if let Some(index) = queue
        .overflow_timeouts
        .iter()
        .position(|timeout| timeout.bundle == bundle)
    {
        let timeout = queue.overflow_timeouts.remove(index);
        if now < timeout.deadline_ticks {
            return Err(network_effect_application_error(
                action,
                "custody timeout resumed before its deadline",
            ));
        }
        queue.dropped_bundles = queue.dropped_bundles.checked_add(1).ok_or_else(|| {
            network_effect_application_error(action, "custody drop count overflowed")
        })?;
        effects.mark_drop();
        return Ok(NetworkCustodyApplication::default());
    }

    let existing = queue
        .reservations
        .iter()
        .position(|reservation| reservation.bundle == bundle)
        .map(|index| queue.reservations.remove(index));
    let was_existing = existing.is_some();
    let (enqueue_ticks, expiry_ticks, _prior_contact_path, prior_path_committed) =
        if let Some(existing) = existing {
            if now < existing.release_ticks {
                return Err(network_effect_application_error(
                    action,
                    "custody bundle resumed before its release coordinate",
                ));
            }
            (
                existing.enqueue_ticks,
                existing.expiry_ticks,
                existing.contact_path,
                existing.contact_path_committed,
            )
        } else {
            let expiry_ticks = now.checked_add(expiry_duration).ok_or_else(|| {
                network_effect_application_error(action, "custody expiry overflowed")
            })?;
            (now, expiry_ticks, Vec::new(), false)
        };
    if was_existing && prior_path_committed {
        queue.released_bundles = queue.released_bundles.checked_add(1).ok_or_else(|| {
            network_effect_application_error(action, "custody release count overflowed")
        })?;
        return Ok(NetworkCustodyApplication::default());
    }
    if now >= expiry_ticks {
        queue.expired_bundles = queue.expired_bundles.checked_add(1).ok_or_else(|| {
            network_effect_application_error(action, "custody expiry count overflowed")
        })?;
        queue.dropped_bundles = queue.dropped_bundles.checked_add(1).ok_or_else(|| {
            network_effect_application_error(action, "custody drop count overflowed")
        })?;
        effects.mark_drop();
        return Ok(NetworkCustodyApplication::default());
    }

    if !was_existing {
        let (custody_queues, contact_services) =
            (&mut state.custody_queues, &mut state.contact_services);
        let queue = custody_queues
            .get_mut(&owner)
            .ok_or_else(|| network_effect_application_error(action, "custody queue disappeared"))?;
        let mut occupied_bytes = queue
            .reservations
            .iter()
            .try_fold(0_u64, |total, reservation| {
                total.checked_add(reservation.bytes)
            })
            .ok_or_else(|| {
                network_effect_application_error(action, "custody occupancy overflowed")
            })?;
        let mut over_capacity = occupied_bytes
            .checked_add(payload_bytes)
            .is_none_or(|bytes| bytes > capacity_bytes)
            || u64::try_from(queue.reservations.len())
                .ok()
                .and_then(|count| count.checked_add(1))
                .is_none_or(|count| count > capacity_bundles);
        if over_capacity {
            match disposition {
                crucible_engine::model::NetworkPolicyOverflow::DropNewest => {
                    queue.dropped_bundles =
                        queue.dropped_bundles.checked_add(1).ok_or_else(|| {
                            network_effect_application_error(
                                action,
                                "custody drop count overflowed",
                            )
                        })?;
                    effects.mark_drop();
                    return Ok(NetworkCustodyApplication::default());
                }
                crucible_engine::model::NetworkPolicyOverflow::DropOldest => {
                    while over_capacity {
                        let Some((victim_index, victim)) = queue
                            .reservations
                            .iter()
                            .enumerate()
                            .min_by(|(_left_index, left), (_right_index, right)| {
                                (left.enqueue_ticks, &left.bundle)
                                    .cmp(&(right.enqueue_ticks, &right.bundle))
                            })
                            .map(|(index, reservation)| (index, reservation.clone()))
                        else {
                            queue.dropped_bundles =
                                queue.dropped_bundles.checked_add(1).ok_or_else(|| {
                                    network_effect_application_error(
                                        action,
                                        "custody drop count overflowed",
                                    )
                                })?;
                            effects.mark_drop();
                            return Ok(NetworkCustodyApplication::default());
                        };
                        queue.reservations.remove(victim_index);
                        cancel_network_contact_reservations(
                            contact_services,
                            &owner,
                            &BTreeSet::from([victim.opportunity]),
                            now,
                            action,
                        )?;
                        pending_outputs.retain(|output| {
                            output.fault_continuation.cursor().queue_opportunity()
                                != Some(victim.opportunity)
                        });
                        queue.dropped_bundles =
                            queue.dropped_bundles.checked_add(1).ok_or_else(|| {
                                network_effect_application_error(
                                    action,
                                    "custody drop count overflowed",
                                )
                            })?;
                        occupied_bytes =
                            occupied_bytes.checked_sub(victim.bytes).ok_or_else(|| {
                                network_effect_application_error(
                                    action,
                                    "custody eviction occupancy underflowed",
                                )
                            })?;
                        over_capacity = occupied_bytes
                            .checked_add(payload_bytes)
                            .is_none_or(|bytes| bytes > capacity_bytes)
                            || u64::try_from(queue.reservations.len())
                                .ok()
                                .and_then(|count| count.checked_add(1))
                                .is_none_or(|count| count > capacity_bundles);
                    }
                }
                crucible_engine::model::NetworkPolicyOverflow::TypedError => {
                    let response = typed_error.as_ref().ok_or_else(|| {
                        network_effect_application_error(
                            action,
                            "typed custody overflow omitted its response artifact",
                        )
                    })?;
                    request_typed_response(typed_response, response, action)?;
                    queue.dropped_bundles =
                        queue.dropped_bundles.checked_add(1).ok_or_else(|| {
                            network_effect_application_error(
                                action,
                                "custody drop count overflowed",
                            )
                        })?;
                    effects.mark_drop();
                    return Ok(NetworkCustodyApplication::default());
                }
                crucible_engine::model::NetworkPolicyOverflow::Timeout => {
                    let timeout = timeout_nanos.ok_or_else(|| {
                        network_effect_application_error(
                            action,
                            "custody timeout duration disappeared",
                        )
                    })?;
                    let deadline = now
                        .checked_add(network_duration_ticks(timeout.get())?)
                        .ok_or_else(|| {
                            network_effect_application_error(action, "custody timeout overflowed")
                        })?
                        .min(expiry_ticks);
                    reserve_custody_slot(
                        initial_queue_usage,
                        initial_custody_entries,
                        payload_bytes,
                        resource_limits,
                    )?;
                    queue.overflow_timeouts.push(NetworkCustodyTimeout {
                        bundle,
                        opportunity: opportunity.id(),
                        enqueue_ticks: now,
                        expiry_ticks,
                        deadline_ticks: deadline,
                    });
                    queue.overflow_timeouts.sort_by(|left, right| {
                        (left.deadline_ticks, &left.bundle)
                            .cmp(&(right.deadline_ticks, &right.bundle))
                    });
                    return Ok(NetworkCustodyApplication {
                        defer_until: Some(deadline),
                        repeat_phase_on_resume: true,
                    });
                }
            }
        }
        queue.admitted_bundles = queue.admitted_bundles.checked_add(1).ok_or_else(|| {
            network_effect_application_error(action, "custody admission count overflowed")
        })?;
    }
    if !was_existing {
        reserve_custody_slot(
            network_queue_resource_usage(state, resource_limits)?,
            network_custody_entry_count(state, resource_limits)?,
            payload_bytes,
            resource_limits,
        )?;
    }
    let mut reservation = reserve_network_contact_route(
        state,
        topology,
        ContactRouteRequest {
            plan: route_contact_plan,
            intervals,
            producer: &bundle.producer,
            destination: &bundle.destination,
            now,
            expiry_ticks,
            payload_bytes,
            max_visited_hops,
            owner: &owner,
            opportunity: opportunity.id(),
            commit: was_existing,
        },
        action,
        resource_limits,
    )?;
    if !was_existing
        && reservation
            .as_ref()
            .is_some_and(|reservation| reservation.first_start_ticks <= now)
    {
        reservation = reserve_network_contact_route(
            state,
            topology,
            ContactRouteRequest {
                plan: route_contact_plan,
                intervals,
                producer: &bundle.producer,
                destination: &bundle.destination,
                now,
                expiry_ticks,
                payload_bytes,
                max_visited_hops,
                owner: &owner,
                opportunity: opportunity.id(),
                commit: true,
            },
            action,
            resource_limits,
        )?;
    }
    let (release_ticks, contact_path, contact_path_committed) =
        if let Some(reservation) = reservation {
            let committed = was_existing || reservation.first_start_ticks <= now;
            if committed {
                for identity in reservation.identities {
                    effects
                        .mark_contact_service_accounted(identity)
                        .map_err(|error| {
                            network_effect_application_error(action, &error.to_string())
                        })?;
                }
            }
            (
                if committed {
                    reservation.finish_ticks
                } else {
                    reservation.first_start_ticks
                },
                reservation.contacts,
                committed,
            )
        } else {
            let queue = state.custody_queues.get_mut(&owner).ok_or_else(|| {
                network_effect_application_error(action, "custody queue disappeared")
            })?;
            if contact_graph_has_path(
                intervals,
                &bundle.producer,
                &bundle.destination,
                max_visited_hops,
            ) {
                queue.missed_contact_bundles =
                    queue.missed_contact_bundles.checked_add(1).ok_or_else(|| {
                        network_effect_application_error(action, "missed-contact count overflowed")
                    })?;
            } else {
                queue.stale_plan_bundles =
                    queue.stale_plan_bundles.checked_add(1).ok_or_else(|| {
                        network_effect_application_error(action, "stale-plan count overflowed")
                    })?;
            }
            (expiry_ticks, Vec::new(), false)
        };
    let queue = state
        .custody_queues
        .get_mut(&owner)
        .ok_or_else(|| network_effect_application_error(action, "custody queue disappeared"))?;
    queue.reservations.push(NetworkCustodyReservation {
        bundle,
        opportunity: opportunity.id(),
        enqueue_ticks,
        expiry_ticks,
        release_ticks,
        bytes: payload_bytes,
        contact_path,
        contact_path_committed,
    });
    queue.reservations.sort_by(|left, right| {
        (
            left.bundle.priority.rank(),
            left.enqueue_ticks,
            &left.bundle,
        )
            .cmp(&(
                right.bundle.priority.rank(),
                right.enqueue_ticks,
                &right.bundle,
            ))
    });
    Ok(NetworkCustodyApplication {
        defer_until: Some(release_ticks),
        repeat_phase_on_resume: true,
    })
}

#[cfg(test)]
// crucible-lint: allow rust-allow -- the test adapter preserves the production custody context while supplying default limits.
#[allow(
    clippy::too_many_arguments,
    reason = "the test adapter preserves every authenticated custody input"
)]
pub(in super::super) fn apply_network_custody_queue(
    payload: &[u8],
    effects: &mut crucible_engine::ResolvedNetworkFrameEffects,
    state: &mut NetworkEffectRuntimeState,
    pending_outputs: &mut Vec<crucible_engine::BackendNetworkOutput>,
    topology: &crucible_engine::model::WorldFaultTopology,
    action: &ResolvedBindingAction,
    opportunity: &FaultOpportunity,
    capacity_bytes: u64,
    capacity_bundles: u64,
    expiry_duration: u64,
    custody_policy: &FaultObjectId,
    route_contact_plan: &FaultObjectId,
    priority: crucible_engine::model::NetworkBundlePriority,
    max_visited_hops: u32,
    typed_response: &mut Option<FaultObjectId>,
) -> Result<NetworkCustodyApplication, SchedulerError> {
    apply_network_custody_queue_with_limits(
        payload,
        CustodyQueueRuntime {
            effects,
            state,
            pending_outputs,
            typed_response,
        },
        topology,
        action,
        opportunity,
        CustodyQueuePolicy {
            capacity_bytes,
            capacity_bundles,
            expiry_duration,
            custody_policy,
            route_contact_plan,
            priority,
            max_visited_hops,
        },
        FaultResourceLimits::default(),
    )
}
