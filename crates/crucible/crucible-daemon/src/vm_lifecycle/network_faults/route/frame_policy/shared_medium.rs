//! Shared-medium contention, capture, and pending-output transform helpers.

use super::*;

/// Mutable frame and queue runtime state touched by shared-medium arbitration.
pub(in crate::vm_lifecycle::network_faults) struct NetworkSharedMediumRuntime<'a> {
    pub(in crate::vm_lifecycle::network_faults) payload: &'a mut [u8],
    pub(in crate::vm_lifecycle::network_faults) effects:
        &'a mut crucible_engine::ResolvedNetworkFrameEffects,
    pub(in crate::vm_lifecycle::network_faults) state: &'a mut NetworkEffectRuntimeState,
    pub(in crate::vm_lifecycle::network_faults) pending_outputs:
        &'a mut [crucible_engine::BackendNetworkOutput],
}

/// Resource set, medium-access policy, transmit power, and service rate for shared-medium arbitration.
pub(in crate::vm_lifecycle::network_faults) struct NetworkSharedMediumPolicy<'a> {
    pub(in crate::vm_lifecycle::network_faults) resources: &'a crucible_engine::model::ObjectIdSet,
    pub(in crate::vm_lifecycle::network_faults) policy_id: &'a FaultObjectId,
    pub(in crate::vm_lifecycle::network_faults) transmit_power_femtowatts: u64,
    pub(in crate::vm_lifecycle::network_faults) service_rate_bps: Option<u64>,
}

pub(in crate::vm_lifecycle::network_faults) fn apply_network_shared_medium_with_limits(
    runtime: NetworkSharedMediumRuntime<'_>,
    context: FrameActionContext<'_>,
    policy: NetworkSharedMediumPolicy<'_>,
) -> Result<Option<u64>, SchedulerError> {
    let NetworkSharedMediumRuntime {
        payload,
        effects,
        state,
        pending_outputs,
    } = runtime;
    let FrameActionContext {
        action,
        opportunity,
        scenario_seed,
        topology,
        resource_limits,
    } = context;
    let NetworkSharedMediumPolicy {
        resources,
        policy_id,
        transmit_power_femtowatts,
        service_rate_bps,
    } = policy;
    let owner = NetworkEffectStateKey::from_action(action);
    if action.kind == BindingActionKind::RemovePersistent {
        state.shared_media.remove(&owner);
        return Ok(None);
    }
    let declaration = topology.network_policy_artifact(policy_id).ok_or_else(|| {
        network_effect_application_error(action, "shared-medium policy disappeared")
    })?;
    let crucible_engine::model::NetworkPolicyArtifactKind::MediumAccess(policy) =
        &declaration.artifact
    else {
        return Err(network_effect_application_error(
            action,
            "shared-medium policy changed type after admission",
        ));
    };
    let policy = policy.clone();
    if let Some(contention) = &policy.contention {
        reserve_network_resource_u64(
            "network_retries_per_frame_per_hop",
            0,
            u64::from(contention.maximum_retries),
            resource_limits,
        )?;
    }
    let OpportunityPayload::NetworkFrame { producer, .. } = opportunity.payload() else {
        return Err(network_effect_application_error(
            action,
            "shared-medium effect received a non-frame opportunity",
        ));
    };
    if resources.as_slice().binary_search(producer).is_err() {
        return Err(network_effect_application_error(
            action,
            "frame producer is absent from the shared-medium resource set",
        ));
    }
    let now = opportunity.coordinate().virtual_ticks;
    state.shared_media.retain(|_key, medium| {
        medium
            .reservations
            .retain(|reservation| reservation.finish_ticks > now);
        !medium.reservations.is_empty()
    });
    let (active_reservations, active_bytes) = network_queue_resource_usage(state, resource_limits)?;
    let payload_bytes = u64::try_from(payload.len()).map_err(|_| {
        map_network_resource_limit(
            FaultResourceLimitError::Representation {
                field: "network_frame_bytes",
                value: u64::MAX,
            },
            resource_limits,
        )
    })?;
    reserve_network_resource_u64(
        "network_queue_frames",
        active_reservations,
        1,
        resource_limits,
    )?;
    reserve_network_resource_u64(
        "network_queue_bytes",
        active_bytes,
        payload_bytes,
        resource_limits,
    )?;
    reserve_network_resource_u64("network_frame_bytes", 0, payload_bytes, resource_limits)?;
    let rate_bps = service_rate_bps.filter(|rate| *rate > 0).ok_or_else(|| {
        network_effect_application_error(
            action,
            "shared-medium service has neither a link rate nor a resolved rate cap",
        )
    })?;
    let payload_bits = payload_bytes
        .checked_mul(8)
        .ok_or_else(|| network_effect_application_error(action, "medium frame size overflowed"))?;
    let duration_ticks = ceil_ratio_u128(
        u128::from(payload_bits)
            .checked_mul(NETWORK_TICK_RATE_SCALE)
            .and_then(|value| value.checked_mul(u128::from(policy.duty_cycle_denominator.get())))
            .ok_or_else(|| {
                network_effect_application_error(action, "medium airtime demand overflowed")
            })?,
        u128::from(rate_bps)
            .checked_mul(u128::from(policy.duty_cycle_numerator.get()))
            .ok_or_else(|| {
                network_effect_application_error(action, "medium airtime rate overflowed")
            })?,
    )
    .and_then(|duration| u64::try_from(duration.max(1)).ok())
    .ok_or_else(|| network_effect_application_error(action, "medium airtime exceeds u64"))?;
    let arbitration_key = match policy.arbitration_key.as_ref() {
        Some(key) => network_packet_key_bytes(payload, topology, key, action)?,
        None => Vec::new(),
    };
    let undetected_transform = match policy
        .contention
        .as_ref()
        .and_then(|contention| contention.undetected_transform.as_ref())
    {
        Some(transform) => Some(network_byte_template(topology, transform, action)?.to_vec()),
        None => None,
    };
    let configured_resources = resources.as_slice().to_vec();
    let reset = state
        .shared_media
        .get(&owner)
        .is_none_or(|medium| medium.transition_sequence != action.transition_sequence);
    if reset {
        state.shared_media.insert(
            owner.clone(),
            NetworkMediumState {
                resources: configured_resources.clone(),
                policy: policy_id.clone(),
                transition_sequence: action.transition_sequence,
                service_cursor_ticks: now,
                reservations: Vec::new(),
            },
        );
    }
    let medium = state.shared_media.get_mut(&owner).ok_or_else(|| {
        network_effect_application_error(action, "shared-medium state insertion failed")
    })?;
    if medium.resources != configured_resources || medium.policy != *policy_id {
        return Err(network_effect_application_error(
            action,
            "shared-medium configuration changed without a new transition sequence",
        ));
    }
    let mut reservation = NetworkMediumReservation {
        opportunity: opportunity.id(),
        producer: producer.clone(),
        arbitration_key,
        bytes: payload_bytes,
        arrival_ticks: now,
        start_ticks: now,
        finish_ticks: now,
        duration_ticks,
        transmit_power_femtowatts,
        terminal_collision_applied: false,
    };
    use crucible_engine::model::{NetworkPolicyArbitration, NetworkPolicyCollision};
    let release = match policy.arbitration {
        NetworkPolicyArbitration::Fifo
        | NetworkPolicyArbitration::StrictPriority
        | NetworkPolicyArbitration::CanDominantBit => {
            medium.reservations.push(reservation);
            let current = medium.reservations.len() - 1;
            let mut candidates = medium
                .reservations
                .iter()
                .enumerate()
                .filter_map(|(index, candidate)| (candidate.start_ticks >= now).then_some(index))
                .collect::<Vec<_>>();
            if matches!(
                policy.arbitration,
                NetworkPolicyArbitration::StrictPriority | NetworkPolicyArbitration::CanDominantBit
            ) {
                candidates.sort_by(|left, right| {
                    medium.reservations[*left]
                        .arbitration_key
                        .cmp(&medium.reservations[*right].arbitration_key)
                        .then_with(|| {
                            medium.reservations[*left]
                                .opportunity
                                .cmp(&medium.reservations[*right].opportunity)
                        })
                });
            }
            let mut cursor = medium
                .reservations
                .iter()
                .filter(|candidate| candidate.start_ticks < now)
                .map(|candidate| candidate.finish_ticks)
                .max()
                .unwrap_or(now)
                .max(now);
            for index in candidates {
                let candidate = &mut medium.reservations[index];
                candidate.start_ticks = cursor;
                candidate.finish_ticks =
                    cursor
                        .checked_add(candidate.duration_ticks)
                        .ok_or_else(|| {
                            network_effect_application_error(action, "medium service overflowed")
                        })?;
                cursor = candidate.finish_ticks;
                if index != current {
                    reschedule_medium_output(
                        pending_outputs,
                        candidate.opportunity,
                        candidate.finish_ticks,
                        action,
                    )?;
                }
            }
            medium.service_cursor_ticks = cursor;
            medium.reservations[current].finish_ticks
        }
        NetworkPolicyArbitration::FixedSlots => {
            let slot_nanos = policy.fixed_slot_nanos.ok_or_else(|| {
                network_effect_application_error(action, "fixed-slot policy omitted slot width")
            })?;
            let slot_ticks = network_duration_ticks(slot_nanos.get())?;
            if duration_ticks > slot_ticks {
                return Err(network_effect_application_error(
                    action,
                    "frame airtime exceeds its fixed medium slot",
                ));
            }
            let resource_index =
                resources
                    .as_slice()
                    .binary_search(producer)
                    .map_err(|_error| {
                        network_effect_application_error(action, "fixed-slot producer disappeared")
                    })?;
            let resource_count = u64::try_from(resources.as_slice().len()).map_err(|_error| {
                network_effect_application_error(action, "medium resource count exceeds u64")
            })?;
            let index = u64::try_from(resource_index).map_err(|_error| {
                network_effect_application_error(action, "medium resource index exceeds u64")
            })?;
            let cycle = slot_ticks.checked_mul(resource_count).ok_or_else(|| {
                network_effect_application_error(action, "fixed-slot cycle overflowed")
            })?;
            let phase = slot_ticks.checked_mul(index).ok_or_else(|| {
                network_effect_application_error(action, "fixed-slot phase overflowed")
            })?;
            let mut start = (now / cycle)
                .checked_mul(cycle)
                .and_then(|cycle_start| cycle_start.checked_add(phase))
                .ok_or_else(|| {
                    network_effect_application_error(action, "fixed-slot coordinate overflowed")
                })?;
            if start < now {
                start = start.checked_add(cycle).ok_or_else(|| {
                    network_effect_application_error(action, "fixed-slot advance overflowed")
                })?;
            }
            let mut retries = 0_u64;
            while medium.reservations.iter().any(|existing| {
                existing.producer == *producer
                    && intervals_overlap(
                        start,
                        start.saturating_add(duration_ticks),
                        existing.start_ticks,
                        existing.finish_ticks,
                    )
            }) {
                reserve_network_resource_u64(
                    "network_retries_per_frame_per_hop",
                    retries,
                    1,
                    resource_limits,
                )?;
                retries = retries.checked_add(1).ok_or_else(|| {
                    map_network_resource_limit(
                        FaultResourceLimitError::Representation {
                            field: "network_retries_per_frame_per_hop",
                            value: u64::MAX,
                        },
                        resource_limits,
                    )
                })?;
                start = start.checked_add(cycle).ok_or_else(|| {
                    network_effect_application_error(action, "fixed-slot retry overflowed")
                })?;
            }
            reservation.start_ticks = start;
            reservation.finish_ticks = start.checked_add(duration_ticks).ok_or_else(|| {
                network_effect_application_error(action, "fixed-slot finish overflowed")
            })?;
            let finish = reservation.finish_ticks;
            medium.service_cursor_ticks = medium.service_cursor_ticks.max(finish);
            medium.reservations.push(reservation);
            finish
        }
        NetworkPolicyArbitration::Contention => {
            let contention = policy.contention.as_ref().ok_or_else(|| {
                network_effect_application_error(action, "contention policy is absent")
            })?;
            let mut attempt = 0_u16;
            let (start, overlaps) = loop {
                let exponent =
                    u32::from(attempt.min(u16::from(contention.maximum_backoff_exponent)));
                let maximum_slot = (1_u64 << exponent).saturating_sub(1);
                let slot = uniform_inclusive(
                    network_effect_draw(
                        scenario_seed,
                        opportunity,
                        action,
                        "medium-backoff",
                        u64::from(attempt),
                    ),
                    maximum_slot,
                );
                let slot_delay = network_duration_ticks(contention.backoff_slot_nanos.get())?;
                let start = slot
                    .checked_mul(slot_delay)
                    .and_then(|delay| now.checked_add(delay))
                    .ok_or_else(|| {
                        network_effect_application_error(action, "medium backoff overflowed")
                    })?;
                let finish = start.checked_add(duration_ticks).ok_or_else(|| {
                    network_effect_application_error(action, "medium contention overflowed")
                })?;
                let overlaps = medium
                    .reservations
                    .iter()
                    .enumerate()
                    .filter_map(|(index, existing)| {
                        intervals_overlap(
                            start,
                            finish,
                            existing.start_ticks,
                            existing.finish_ticks,
                        )
                        .then_some(index)
                    })
                    .collect::<Vec<_>>();
                if overlaps.is_empty() || attempt == contention.maximum_retries {
                    break (start, overlaps);
                }
                attempt = attempt.checked_add(1).ok_or_else(|| {
                    network_effect_application_error(action, "medium retry count overflowed")
                })?;
            };
            reservation.start_ticks = start;
            reservation.finish_ticks = start.checked_add(duration_ticks).ok_or_else(|| {
                network_effect_application_error(action, "medium contention finish overflowed")
            })?;
            if !overlaps.is_empty() {
                reservation.terminal_collision_applied = true;
                match contention.collision {
                    NetworkPolicyCollision::DropAll => {
                        effects.mark_drop();
                        for index in overlaps {
                            drop_medium_output(
                                pending_outputs,
                                &mut medium.reservations[index],
                                action,
                            )?;
                        }
                    }
                    NetworkPolicyCollision::Capture => {
                        apply_medium_capture(
                            effects,
                            pending_outputs,
                            MediumCaptureContenders {
                                reservations: &mut medium.reservations,
                                overlaps: &overlaps,
                                current: &reservation,
                                threshold_millionths: contention
                                    .capture_threshold_millionths
                                    .ok_or_else(|| {
                                        network_effect_application_error(
                                            action,
                                            "capture collision omitted its threshold",
                                        )
                                    })?
                                    .get(),
                            },
                            action,
                        )?;
                    }
                    NetworkPolicyCollision::UndetectedTransform => {
                        let transform = undetected_transform.as_deref().ok_or_else(|| {
                            network_effect_application_error(
                                action,
                                "undetected collision omitted its transform",
                            )
                        })?;
                        xor_repeated(payload, transform);
                        for index in overlaps {
                            transform_medium_output(
                                pending_outputs,
                                &mut medium.reservations[index],
                                transform,
                                action,
                            )?;
                        }
                    }
                }
            }
            let finish = reservation.finish_ticks;
            medium.service_cursor_ticks = medium.service_cursor_ticks.max(finish);
            medium.reservations.push(reservation);
            finish
        }
    };
    effects.mark_serialization_accounted();
    Ok(Some(release))
}

#[cfg(test)]
pub(in crate::vm_lifecycle::network_faults) fn apply_network_shared_medium(
    runtime: NetworkSharedMediumRuntime<'_>,
    topology: &crucible_engine::model::WorldFaultTopology,
    action: &ResolvedBindingAction,
    opportunity: &FaultOpportunity,
    scenario_seed: ContentHash,
    policy: NetworkSharedMediumPolicy<'_>,
) -> Result<Option<u64>, SchedulerError> {
    apply_network_shared_medium_with_limits(
        runtime,
        FrameActionContext {
            action,
            opportunity,
            scenario_seed,
            topology,
            resource_limits: FaultResourceLimits::default(),
        },
        policy,
    )
}

pub(in crate::vm_lifecycle::network_faults) fn intervals_overlap(
    left_start: u64,
    left_end: u64,
    right_start: u64,
    right_end: u64,
) -> bool {
    left_start < right_end && right_start < left_end
}

pub(in crate::vm_lifecycle::network_faults) fn reschedule_medium_output(
    pending_outputs: &mut [crucible_engine::BackendNetworkOutput],
    opportunity: ContentHash,
    finish_ticks: u64,
    action: &ResolvedBindingAction,
) -> Result<(), SchedulerError> {
    let output = pending_medium_output(pending_outputs, opportunity, action)?;
    let release = output
        .fault_continuation
        .cursor()
        .not_before_ticks()
        .max(finish_ticks);
    output
        .fault_continuation
        .cursor_mut()
        .reschedule_queue_until(opportunity, release)
        .map_err(|error| {
            network_effect_application_error(
                action,
                &format!("reschedule shared-medium contender: {error}"),
            )
        })
}

pub(in crate::vm_lifecycle::network_faults) fn drop_medium_output(
    pending_outputs: &mut [crucible_engine::BackendNetworkOutput],
    reservation: &mut NetworkMediumReservation,
    action: &ResolvedBindingAction,
) -> Result<(), SchedulerError> {
    let output = pending_medium_output(pending_outputs, reservation.opportunity, action)?;
    let mut effects = output.fault_continuation.resolved_frame_effects().clone();
    effects.mark_drop();
    output
        .fault_continuation
        .set_resolved_frame_effects(effects);
    reservation.terminal_collision_applied = true;
    Ok(())
}

pub(in crate::vm_lifecycle::network_faults) fn transform_medium_output(
    pending_outputs: &mut [crucible_engine::BackendNetworkOutput],
    reservation: &mut NetworkMediumReservation,
    transform: &[u8],
    action: &ResolvedBindingAction,
) -> Result<(), SchedulerError> {
    if reservation.terminal_collision_applied {
        return Ok(());
    }
    let output = pending_medium_output(pending_outputs, reservation.opportunity, action)?;
    xor_repeated(&mut output.payload, transform);
    reservation.terminal_collision_applied = true;
    Ok(())
}

pub(in crate::vm_lifecycle::network_faults) fn pending_medium_output<'a>(
    pending_outputs: &'a mut [crucible_engine::BackendNetworkOutput],
    opportunity: ContentHash,
    action: &ResolvedBindingAction,
) -> Result<&'a mut crucible_engine::BackendNetworkOutput, SchedulerError> {
    pending_outputs
        .iter_mut()
        .find(|output| output.fault_continuation.cursor().queue_opportunity() == Some(opportunity))
        .ok_or_else(|| {
            network_effect_application_error(
                action,
                "shared-medium reservation has no matching pending frame",
            )
        })
}

pub(in crate::vm_lifecycle::network_faults) fn xor_repeated(payload: &mut [u8], transform: &[u8]) {
    for (index, byte) in payload.iter_mut().enumerate() {
        *byte ^= transform[index % transform.len()];
    }
}

/// Contending reservations and capture ratio threshold for one capture collision.
pub(in crate::vm_lifecycle::network_faults) struct MediumCaptureContenders<'a> {
    pub(in crate::vm_lifecycle::network_faults) reservations: &'a mut [NetworkMediumReservation],
    pub(in crate::vm_lifecycle::network_faults) overlaps: &'a [usize],
    pub(in crate::vm_lifecycle::network_faults) current: &'a NetworkMediumReservation,
    pub(in crate::vm_lifecycle::network_faults) threshold_millionths: u64,
}

pub(in crate::vm_lifecycle::network_faults) fn apply_medium_capture(
    current_effects: &mut crucible_engine::ResolvedNetworkFrameEffects,
    pending_outputs: &mut [crucible_engine::BackendNetworkOutput],
    contenders: MediumCaptureContenders<'_>,
    action: &ResolvedBindingAction,
) -> Result<(), SchedulerError> {
    let MediumCaptureContenders {
        reservations,
        overlaps,
        current,
        threshold_millionths,
    } = contenders;
    let mut contenders = overlaps
        .iter()
        .map(|index| {
            (
                Some(*index),
                reservations[*index].transmit_power_femtowatts,
                reservations[*index].opportunity,
            )
        })
        .chain(std::iter::once((
            None,
            current.transmit_power_femtowatts,
            current.opportunity,
        )))
        .collect::<Vec<_>>();
    contenders.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.2.cmp(&right.2)));
    let winner = contenders[0];
    let runner_up = contenders[1];
    let captures = u128::from(winner.1)
        .checked_mul(1_000_000)
        .is_some_and(|power| power >= u128::from(runner_up.1) * u128::from(threshold_millionths));
    for (index, _power, _opportunity) in contenders {
        if captures && index == winner.0 {
            if let Some(index) = index {
                reservations[index].terminal_collision_applied = true;
            }
            continue;
        }
        match index {
            Some(index) => {
                drop_medium_output(pending_outputs, &mut reservations[index], action)?;
            }
            None => current_effects.mark_drop(),
        }
    }
    Ok(())
}
