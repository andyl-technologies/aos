//! Network queue scheduling, service curves, token-bucket shaping, and burst errors.

use super::*;

/// Mutable runtime accumulators updated while applying one network queue policy.
pub(in crate::vm_lifecycle::network_faults) struct NetworkQueuePolicyRuntime<'a> {
    pub(in crate::vm_lifecycle::network_faults) state: &'a mut NetworkEffectRuntimeState,
    pub(in crate::vm_lifecycle::network_faults) pending_outputs:
        &'a mut Vec<crucible_engine::BackendNetworkOutput>,
    pub(in crate::vm_lifecycle::network_faults) effects:
        &'a mut crucible_engine::ResolvedNetworkFrameEffects,
    pub(in crate::vm_lifecycle::network_faults) typed_response: &'a mut Option<FaultObjectId>,
}

/// Capacity, discipline, overflow, and shaping parameters for one queue policy.
pub(in crate::vm_lifecycle::network_faults) struct NetworkQueuePolicySpec<'a> {
    pub(in crate::vm_lifecycle::network_faults) capacity_bytes: u64,
    pub(in crate::vm_lifecycle::network_faults) capacity_frames: u64,
    pub(in crate::vm_lifecycle::network_faults) discipline:
        crucible_engine::model::NetworkQueueDiscipline,
    pub(in crate::vm_lifecycle::network_faults) discipline_parameters: Option<&'a FaultObjectId>,
    pub(in crate::vm_lifecycle::network_faults) overflow:
        crucible_engine::model::NetworkQueueOverflow,
    pub(in crate::vm_lifecycle::network_faults) overflow_response: Option<&'a FaultObjectId>,
    pub(in crate::vm_lifecycle::network_faults) base_rate_bps: Option<u64>,
    pub(in crate::vm_lifecycle::network_faults) service_curves: &'a [NetworkServiceCurveState],
    pub(in crate::vm_lifecycle::network_faults) prerequisite_release: Option<u64>,
}

pub(in crate::vm_lifecycle::network_faults) fn apply_network_queue_policy(
    payload: &[u8],
    runtime: NetworkQueuePolicyRuntime<'_>,
    context: FrameActionContext<'_>,
    policy: NetworkQueuePolicySpec<'_>,
) -> Result<Option<u64>, SchedulerError> {
    let NetworkQueuePolicyRuntime {
        state,
        pending_outputs,
        effects,
        typed_response,
    } = runtime;
    let FrameActionContext {
        action,
        opportunity,
        scenario_seed,
        topology,
        resource_limits,
    } = context;
    let NetworkQueuePolicySpec {
        capacity_bytes,
        capacity_frames,
        discipline,
        discipline_parameters,
        overflow,
        overflow_response,
        base_rate_bps,
        service_curves,
        prerequisite_release,
    } = policy;
    let now = opportunity.coordinate().virtual_ticks;
    let payload_bytes = u64::try_from(payload.len()).map_err(|_error| {
        network_effect_application_error(action, "frame byte length exceeds queue width")
    })?;
    reserve_network_resource_u64("network_frame_bytes", 0, payload_bytes, resource_limits)?;
    let parameters = discipline_parameters
        .map(|_reference| network_queue_discipline(topology, discipline_parameters, action))
        .transpose()?;
    let class = network_queue_class(payload, discipline, parameters, topology, action)?;
    let paused_until =
        network_pause_boundary(&state.backpressure, &action.target, class.as_ref(), now);
    for queue in state.queues.values_mut() {
        retire_network_queue(queue, now, action)?;
    }
    let (current_frames, current_bytes) = network_queue_resource_usage(state, resource_limits)?;
    let queue = state.queues.entry(action.target.clone()).or_default();
    let configuration = NetworkQueueConfiguration {
        owner: NetworkEffectStateKey::from_action(action),
        discipline,
        discipline_parameters: discipline_parameters.cloned(),
    };
    match &queue.configuration {
        Some(existing)
            if existing.discipline != configuration.discipline
                || existing.discipline_parameters != configuration.discipline_parameters =>
        {
            return Err(network_effect_application_error(
                action,
                "queue configuration changed without an explicit queue reset",
            ));
        }
        Some(_existing) => {}
        None => queue.configuration = Some(configuration),
    }
    queue.service_cursor_ticks = queue.service_cursor_ticks.max(now);
    let occupied_bytes = queue
        .reservations
        .iter()
        .try_fold(0_u64, |total, reservation| {
            total.checked_add(reservation.bytes)
        })
        .ok_or_else(|| network_effect_application_error(action, "queue occupancy overflowed"))?;
    let occupied_frames = u64::try_from(queue.reservations.len()).map_err(|_error| {
        network_effect_application_error(action, "queue frame occupancy exceeds u64")
    })?;
    let mut hard_overflow = occupied_bytes
        .checked_add(payload_bytes)
        .is_none_or(|bytes| bytes > capacity_bytes)
        || occupied_frames
            .checked_add(1)
            .is_none_or(|frames| frames > capacity_frames);
    let mut early_drop = false;

    if discipline == crucible_engine::model::NetworkQueueDiscipline::Red {
        let parameters = parameters.ok_or_else(|| {
            network_effect_application_error(action, "RED policy omitted discipline parameters")
        })?;
        let minimum = parameters.red_minimum_bytes.ok_or_else(|| {
            network_effect_application_error(action, "RED policy omitted its minimum threshold")
        })?;
        let maximum = parameters.red_maximum_bytes.ok_or_else(|| {
            network_effect_application_error(action, "RED policy omitted its maximum threshold")
        })?;
        let maximum_probability = parameters.red_maximum_probability.ok_or_else(|| {
            network_effect_application_error(action, "RED policy omitted its maximum probability")
        })?;
        let numerator = parameters.red_weight_numerator.ok_or_else(|| {
            network_effect_application_error(action, "RED policy omitted its EWMA numerator")
        })?;
        let denominator = parameters.red_weight_denominator.ok_or_else(|| {
            network_effect_application_error(action, "RED policy omitted its EWMA denominator")
        })?;
        let old_weight = denominator
            .get()
            .checked_sub(numerator.get())
            .ok_or_else(|| {
                network_effect_application_error(action, "RED EWMA numerator exceeds denominator")
            })?;
        let weighted_old = queue
            .red_average_bytes_q32
            .checked_mul(u128::from(old_weight))
            .ok_or_else(|| network_effect_application_error(action, "RED EWMA overflowed"))?;
        let weighted_sample = u128::from(occupied_bytes)
            .checked_shl(32)
            .and_then(|value| value.checked_mul(u128::from(numerator.get())))
            .ok_or_else(|| network_effect_application_error(action, "RED sample overflowed"))?;
        queue.red_average_bytes_q32 = weighted_old
            .checked_add(weighted_sample)
            .map(|value| value / u128::from(denominator.get()))
            .ok_or_else(|| network_effect_application_error(action, "RED EWMA overflowed"))?;
        let average_bytes = u64::try_from(queue.red_average_bytes_q32 >> 32).map_err(|_error| {
            network_effect_application_error(action, "RED average exceeds u64")
        })?;
        let probability = if average_bytes <= minimum {
            0
        } else if average_bytes >= maximum {
            maximum_probability.get()
        } else {
            let width = maximum - minimum;
            let offset = average_bytes - minimum;
            u32::try_from(
                u128::from(maximum_probability.get()) * u128::from(offset) / u128::from(width),
            )
            .map_err(|_error| {
                network_effect_application_error(action, "RED probability overflowed")
            })?
        };
        let probability =
            crucible_engine::model::ProbabilityMillionths::new(probability).map_err(|_error| {
                network_effect_application_error(action, "RED probability is invalid")
            })?;
        early_drop = probability_fires(
            probability,
            network_effect_draw(scenario_seed, opportunity, action, "queue-red", 0),
        );
    }

    if hard_overflow || early_drop {
        match overflow {
            crucible_engine::model::NetworkQueueOverflow::TailDrop => effects.mark_drop(),
            crucible_engine::model::NetworkQueueOverflow::TypedError => {
                let response = overflow_response.ok_or_else(|| {
                    network_effect_application_error(
                        action,
                        "typed queue overflow omitted its response artifact",
                    )
                })?;
                request_typed_response(typed_response, response, action)?;
                effects.mark_drop();
                return Ok(None);
            }
            crucible_engine::model::NetworkQueueOverflow::HeadDrop
            | crucible_engine::model::NetworkQueueOverflow::KeyedDrop => {
                let mut ordinal = 0_u64;
                while hard_overflow || (early_drop && ordinal == 0) {
                    if queue.reservations.is_empty() {
                        effects.mark_drop();
                        break;
                    }
                    let victim =
                        if overflow == crucible_engine::model::NetworkQueueOverflow::HeadDrop {
                            0
                        } else {
                            usize::try_from(
                                network_effect_draw(
                                    scenario_seed,
                                    opportunity,
                                    action,
                                    "queue-victim",
                                    ordinal,
                                ) % u64::try_from(queue.reservations.len()).map_err(|_error| {
                                    network_effect_application_error(
                                        action,
                                        "queue candidate count exceeds u64",
                                    )
                                })?,
                            )
                            .map_err(|_error| {
                                network_effect_application_error(
                                    action,
                                    "queue victim exceeds host width",
                                )
                            })?
                        };
                    let removed = queue.reservations.remove(victim);
                    pending_outputs.retain(|output| {
                        output.fault_continuation.cursor().queue_opportunity()
                            != Some(removed.opportunity)
                    });
                    ordinal = ordinal.checked_add(1).ok_or_else(|| {
                        network_effect_application_error(
                            action,
                            "queue eviction ordinal overflowed",
                        )
                    })?;
                    let remaining_bytes = queue
                        .reservations
                        .iter()
                        .try_fold(0_u64, |total, reservation| {
                            total.checked_add(reservation.bytes)
                        });
                    hard_overflow = remaining_bytes
                        .and_then(|bytes| bytes.checked_add(payload_bytes))
                        .is_none_or(|bytes| bytes > capacity_bytes)
                        || queue
                            .reservations
                            .len()
                            .checked_add(1)
                            .is_none_or(|frames| {
                                u64::try_from(frames)
                                    .ok()
                                    .is_none_or(|frames| frames > capacity_frames)
                            });
                }
            }
        }
    }
    if effects.is_dropped() || base_rate_bps.is_none() && service_curves.is_empty() {
        return Ok(None);
    }
    reserve_network_resource_u64("network_queue_frames", current_frames, 1, resource_limits)?;
    reserve_network_resource_u64(
        "network_queue_bytes",
        current_bytes,
        payload_bytes,
        resource_limits,
    )?;
    let payload_bits = payload_bytes.checked_mul(8).ok_or_else(|| {
        network_effect_application_error(action, "queue frame bit length overflowed")
    })?;
    let base_ready_ticks = prerequisite_release.unwrap_or(now).max(now);
    let ready_ticks = paused_until.map_or(base_ready_ticks, |pause| base_ready_ticks.max(pause));
    let remaining_tick_bits = u128::from(payload_bits)
        .checked_mul(NETWORK_TICK_RATE_SCALE)
        .ok_or_else(|| network_effect_application_error(action, "queue demand overflowed"))?;
    queue.reservations.push(NetworkQueueReservation {
        enqueue_ticks: now,
        base_ready_ticks,
        ready_ticks,
        service_start_ticks: ready_ticks,
        finish_ticks: 0,
        bytes: payload_bytes,
        payload_bits,
        remaining_tick_bits,
        base_rate_bps,
        service_curves: service_curves.to_vec(),
        class,
        opportunity: opportunity.id(),
    });
    let finish = reschedule_network_queue(
        queue,
        pending_outputs,
        action,
        NetworkQueueRescheduleSpec {
            discipline,
            parameters,
            now,
            arriving: Some(opportunity.id()),
        },
    )?
    .ok_or_else(|| {
        network_effect_application_error(action, "arriving queue reservation disappeared")
    })?;
    effects.mark_serialization_accounted();
    Ok(Some(finish))
}

pub(in crate::vm_lifecycle::network_faults) fn network_queue_discipline<'a>(
    topology: &'a crucible_engine::model::WorldFaultTopology,
    reference: Option<&FaultObjectId>,
    action: &impl NetworkEffectContext,
) -> Result<&'a crucible_engine::model::NetworkPolicyQueueDiscipline, SchedulerError> {
    let reference = reference.ok_or_else(|| {
        network_effect_application_error(action, "queue discipline requires typed parameters")
    })?;
    let declaration = topology.network_policy_artifact(reference).ok_or_else(|| {
        network_effect_application_error(action, "queue discipline policy disappeared")
    })?;
    let crucible_engine::model::NetworkPolicyArtifactKind::QueueDiscipline(parameters) =
        &declaration.artifact
    else {
        return Err(network_effect_application_error(
            action,
            "queue discipline policy changed type after admission",
        ));
    };
    Ok(parameters)
}

pub(in crate::vm_lifecycle::network_faults) fn network_queue_class(
    payload: &[u8],
    discipline: crucible_engine::model::NetworkQueueDiscipline,
    parameters: Option<&crucible_engine::model::NetworkPolicyQueueDiscipline>,
    topology: &crucible_engine::model::WorldFaultTopology,
    action: &ResolvedBindingAction,
) -> Result<Option<FaultObjectId>, SchedulerError> {
    if matches!(
        discipline,
        crucible_engine::model::NetworkQueueDiscipline::Fifo
            | crucible_engine::model::NetworkQueueDiscipline::Red
    ) {
        return Ok(None);
    }
    let parameters = parameters.ok_or_else(|| {
        network_effect_application_error(action, "class queue omitted discipline parameters")
    })?;
    let mut selected = None;
    for class in &parameters.classes {
        if network_packet_selector_matches(payload, topology, &class.selector, action)? {
            if selected.is_some() {
                return Err(network_effect_application_error(
                    action,
                    "frame matches multiple queue-class selectors",
                ));
            }
            selected = Some(class.class.clone());
        }
    }
    selected.map(Some).ok_or_else(|| {
        network_effect_application_error(action, "frame matches no queue-class selector")
    })
}

pub(in crate::vm_lifecycle::network_faults) fn network_pause_boundary(
    pauses: &BTreeMap<NetworkEffectStateKey, NetworkPauseState>,
    target: &crucible_engine::model::ResolvedFaultTarget,
    class: Option<&FaultObjectId>,
    now: u64,
) -> Option<u64> {
    let class = class?;
    pauses
        .iter()
        .filter(|(key, pause)| {
            &key.target == target
                && &pause.class == class
                && pause.paused_until.is_none_or(|until| now < until)
        })
        .map(|(_key, pause)| pause.paused_until.unwrap_or(u64::MAX))
        .max()
}

pub(in crate::vm_lifecycle::network_faults) fn retire_network_queue(
    queue: &mut NetworkQueueState,
    now: u64,
    action: &impl NetworkEffectContext,
) -> Result<(), SchedulerError> {
    let mut completed = Vec::new();
    queue.reservations.retain(|reservation| {
        if reservation.finish_ticks <= now {
            completed.push((reservation.class.clone(), reservation.bytes));
            false
        } else {
            true
        }
    });
    for (class, bytes) in completed {
        if let Some(class) = class {
            let frames = queue
                .served_frames_by_class
                .entry(class.clone())
                .or_default();
            *frames = frames.checked_add(1).ok_or_else(|| {
                network_effect_application_error(action, "queue served-frame count overflowed")
            })?;
            let served = queue.served_bytes_by_class.entry(class).or_default();
            *served = served.checked_add(bytes).ok_or_else(|| {
                network_effect_application_error(action, "queue served-byte count overflowed")
            })?;
        }
    }
    Ok(())
}

/// Scheduling parameters and evaluation timestamp for rescheduling one queue.
pub(in crate::vm_lifecycle::network_faults) struct NetworkQueueRescheduleSpec<'a> {
    pub(in crate::vm_lifecycle::network_faults) discipline:
        crucible_engine::model::NetworkQueueDiscipline,
    pub(in crate::vm_lifecycle::network_faults) parameters:
        Option<&'a crucible_engine::model::NetworkPolicyQueueDiscipline>,
    pub(in crate::vm_lifecycle::network_faults) now: u64,
    pub(in crate::vm_lifecycle::network_faults) arriving: Option<ContentHash>,
}

pub(in crate::vm_lifecycle::network_faults) fn reschedule_network_queue(
    queue: &mut NetworkQueueState,
    pending_outputs: &mut [crucible_engine::BackendNetworkOutput],
    action: &impl NetworkEffectContext,
    spec: NetworkQueueRescheduleSpec<'_>,
) -> Result<Option<u64>, SchedulerError> {
    let NetworkQueueRescheduleSpec {
        discipline,
        parameters,
        now,
        arriving,
    } = spec;
    let mut reservations = std::mem::take(&mut queue.reservations);
    let active_index = reservations
        .iter()
        .enumerate()
        .filter(|(_index, reservation)| {
            reservation.service_start_ticks <= now && now < reservation.finish_ticks
        })
        .min_by_key(|(_index, reservation)| reservation.service_start_ticks)
        .map(|(index, _reservation)| index);
    let mut active = active_index.map(|index| reservations.remove(index));
    if let Some(active) = active.as_mut() {
        let consumed = network_service_capacity(
            active.service_start_ticks,
            now,
            active.base_rate_bps,
            &active.service_curves,
            action,
        )?;
        active.remaining_tick_bits = active
            .remaining_tick_bits
            .checked_sub(consumed)
            .ok_or_else(|| {
                network_effect_application_error(
                    action,
                    "accounted service exceeds reservation demand",
                )
            })?;
        active.service_start_ticks = now;
    }
    if active
        .as_ref()
        .is_some_and(|active| active.ready_ticks > now)
        && let Some(active) = active.take()
    {
        reservations.push(active);
    }
    let mut projected_frames = queue.served_frames_by_class.clone();
    let mut projected_bytes = queue.served_bytes_by_class.clone();
    let mut cursor = now;
    let mut ordered = Vec::with_capacity(reservations.len() + usize::from(active.is_some()));
    if let Some(mut active) = active {
        active.service_start_ticks = now.max(active.ready_ticks);
        active.finish_ticks = network_service_finish_demand(
            active.service_start_ticks,
            active.remaining_tick_bits,
            active.base_rate_bps,
            &active.service_curves,
            action,
        )?;
        cursor = active.finish_ticks;
        add_projected_queue_service(&mut projected_frames, &mut projected_bytes, &active, action)?;
        ordered.push(active);
    }
    while !reservations.is_empty() {
        if reservations
            .iter()
            .all(|reservation| reservation.ready_ticks > cursor)
        {
            cursor = reservations
                .iter()
                .map(|reservation| reservation.ready_ticks)
                .min()
                .ok_or_else(|| {
                    network_effect_application_error(action, "queue readiness selection failed")
                })?;
        }
        let selected = (0..reservations.len())
            .filter(|index| reservations[*index].ready_ticks <= cursor)
            .min_by(|left, right| {
                compare_queue_candidates(
                    &reservations[*left],
                    &reservations[*right],
                    discipline,
                    parameters,
                    &projected_frames,
                    &projected_bytes,
                )
            })
            .ok_or_else(|| {
                network_effect_application_error(action, "queue candidate selection failed")
            })?;
        let mut reservation = reservations.remove(selected);
        let start = cursor.max(reservation.ready_ticks);
        if start == u64::MAX {
            reservation.service_start_ticks = u64::MAX;
            reservation.finish_ticks = u64::MAX;
            ordered.push(reservation);
            cursor = u64::MAX;
            continue;
        }
        reservation.service_start_ticks = start;
        reservation.finish_ticks = network_service_finish_demand(
            start,
            reservation.remaining_tick_bits,
            reservation.base_rate_bps,
            &reservation.service_curves,
            action,
        )?;
        cursor = reservation.finish_ticks;
        add_projected_queue_service(
            &mut projected_frames,
            &mut projected_bytes,
            &reservation,
            action,
        )?;
        ordered.push(reservation);
    }
    let finish = arriving.and_then(|arriving| {
        ordered
            .iter()
            .find(|reservation| reservation.opportunity == arriving)
            .map(|reservation| reservation.finish_ticks)
    });
    for reservation in &ordered {
        for output in pending_outputs.iter_mut().filter(|output| {
            output.fault_continuation.cursor().queue_opportunity() == Some(reservation.opportunity)
        }) {
            output
                .fault_continuation
                .cursor_mut()
                .reschedule_queue_until(reservation.opportunity, reservation.finish_ticks)
                .map_err(|error| network_effect_application_error(action, &error.to_string()))?;
        }
    }
    queue.service_cursor_ticks = cursor;
    queue.reservations = ordered;
    Ok(finish)
}

pub(in crate::vm_lifecycle::network_faults) fn network_service_finish(
    start_ticks: u64,
    payload_bits: u64,
    base_rate_bps: Option<u64>,
    curves: &[NetworkServiceCurveState],
    action: &impl NetworkEffectContext,
) -> Result<u64, SchedulerError> {
    let remaining = u128::from(payload_bits)
        .checked_mul(NETWORK_TICK_RATE_SCALE)
        .ok_or_else(|| network_effect_application_error(action, "service demand overflowed"))?;
    network_service_finish_demand(start_ticks, remaining, base_rate_bps, curves, action)
}

pub(in crate::vm_lifecycle::network_faults) fn network_service_finish_demand(
    start_ticks: u64,
    mut remaining_tick_bits: u128,
    base_rate_bps: Option<u64>,
    curves: &[NetworkServiceCurveState],
    action: &impl NetworkEffectContext,
) -> Result<u64, SchedulerError> {
    if remaining_tick_bits == 0 {
        return Ok(start_ticks);
    }
    let mut cursor = start_ticks;
    loop {
        let mut rate = base_rate_bps;
        let mut next_breakpoint: Option<u64> = None;
        for curve in curves {
            let elapsed = cursor.checked_sub(curve.activation_ticks).ok_or_else(|| {
                network_effect_application_error(
                    action,
                    "service-curve activation follows queued service",
                )
            })?;
            let index = curve
                .segments
                .partition_point(|segment| {
                    segment
                        .at_nanos
                        .checked_mul(crucible_engine::model::SIM_TICKS_PER_NS)
                        .is_some_and(|at| at <= elapsed)
                })
                .checked_sub(1)
                .ok_or_else(|| {
                    network_effect_application_error(action, "service curve has no initial segment")
                })?;
            let curve_rate = curve.segments[index].rate_bps.get();
            rate = Some(rate.map_or(curve_rate, |current| current.min(curve_rate)));
            if let Some(segment) = curve.segments.get(index + 1) {
                let breakpoint = curve
                    .activation_ticks
                    .checked_add(network_duration_ticks(segment.at_nanos)?)
                    .ok_or_else(|| {
                        network_effect_application_error(
                            action,
                            "service-curve breakpoint overflowed",
                        )
                    })?;
                next_breakpoint = match next_breakpoint {
                    Some(current) => Some(current.min(breakpoint)),
                    None => Some(breakpoint),
                };
            }
        }
        let rate = rate.ok_or_else(|| {
            network_effect_application_error(action, "queued service has no finite rate")
        })?;
        if let Some(breakpoint) = next_breakpoint {
            let interval = breakpoint.checked_sub(cursor).ok_or_else(|| {
                network_effect_application_error(action, "service breakpoint regressed")
            })?;
            let capacity = u128::from(interval)
                .checked_mul(u128::from(rate))
                .ok_or_else(|| {
                    network_effect_application_error(action, "service interval overflowed")
                })?;
            if remaining_tick_bits > capacity {
                remaining_tick_bits -= capacity;
                cursor = breakpoint;
                continue;
            }
        }
        let duration = ceil_ratio_u128(remaining_tick_bits, u128::from(rate))
            .and_then(|duration| u64::try_from(duration).ok())
            .ok_or_else(|| {
                network_effect_application_error(action, "service duration exceeds u64")
            })?;
        return cursor.checked_add(duration).ok_or_else(|| {
            network_effect_application_error(action, "service completion coordinate overflowed")
        });
    }
}

pub(in crate::vm_lifecycle::network_faults) fn network_service_capacity(
    start_ticks: u64,
    end_ticks: u64,
    base_rate_bps: Option<u64>,
    curves: &[NetworkServiceCurveState],
    action: &impl NetworkEffectContext,
) -> Result<u128, SchedulerError> {
    if end_ticks < start_ticks {
        return Err(network_effect_application_error(
            action,
            "service accounting interval regressed",
        ));
    }
    let mut cursor = start_ticks;
    let mut capacity = 0_u128;
    while cursor < end_ticks {
        let mut rate = base_rate_bps;
        let mut next_breakpoint = end_ticks;
        for curve in curves {
            let elapsed = cursor.checked_sub(curve.activation_ticks).ok_or_else(|| {
                network_effect_application_error(
                    action,
                    "service-curve activation follows accounted service",
                )
            })?;
            let index = curve
                .segments
                .partition_point(|segment| {
                    segment
                        .at_nanos
                        .checked_mul(crucible_engine::model::SIM_TICKS_PER_NS)
                        .is_some_and(|at| at <= elapsed)
                })
                .checked_sub(1)
                .ok_or_else(|| {
                    network_effect_application_error(action, "service curve has no initial segment")
                })?;
            let curve_rate = curve.segments[index].rate_bps.get();
            rate = Some(rate.map_or(curve_rate, |current| current.min(curve_rate)));
            if let Some(segment) = curve.segments.get(index + 1) {
                next_breakpoint = next_breakpoint.min(
                    curve
                        .activation_ticks
                        .checked_add(network_duration_ticks(segment.at_nanos)?)
                        .ok_or_else(|| {
                            network_effect_application_error(
                                action,
                                "service-curve breakpoint overflowed",
                            )
                        })?,
                );
            }
        }
        let rate = rate.ok_or_else(|| {
            network_effect_application_error(action, "accounted service has no finite rate")
        })?;
        let duration = next_breakpoint.checked_sub(cursor).ok_or_else(|| {
            network_effect_application_error(action, "service breakpoint regressed")
        })?;
        capacity = capacity
            .checked_add(
                u128::from(duration)
                    .checked_mul(u128::from(rate))
                    .ok_or_else(|| {
                        network_effect_application_error(action, "service capacity overflowed")
                    })?,
            )
            .ok_or_else(|| {
                network_effect_application_error(action, "service capacity overflowed")
            })?;
        cursor = next_breakpoint;
    }
    Ok(capacity)
}

pub(in crate::vm_lifecycle::network_faults) fn add_projected_queue_service(
    frames: &mut BTreeMap<FaultObjectId, u64>,
    bytes: &mut BTreeMap<FaultObjectId, u64>,
    reservation: &NetworkQueueReservation,
    action: &impl NetworkEffectContext,
) -> Result<(), SchedulerError> {
    let Some(class) = &reservation.class else {
        return Ok(());
    };
    let frame_count = frames.entry(class.clone()).or_default();
    *frame_count = frame_count.checked_add(1).ok_or_else(|| {
        network_effect_application_error(action, "projected queue frame count overflowed")
    })?;
    let byte_count = bytes.entry(class.clone()).or_default();
    *byte_count = byte_count.checked_add(reservation.bytes).ok_or_else(|| {
        network_effect_application_error(action, "projected queue byte count overflowed")
    })?;
    Ok(())
}

pub(in crate::vm_lifecycle::network_faults) fn compare_queue_candidates(
    left: &NetworkQueueReservation,
    right: &NetworkQueueReservation,
    discipline: crucible_engine::model::NetworkQueueDiscipline,
    parameters: Option<&crucible_engine::model::NetworkPolicyQueueDiscipline>,
    projected_frames: &BTreeMap<FaultObjectId, u64>,
    projected_bytes: &BTreeMap<FaultObjectId, u64>,
) -> std::cmp::Ordering {
    let fallback = || {
        (left.ready_ticks, left.enqueue_ticks, left.opportunity).cmp(&(
            right.ready_ticks,
            right.enqueue_ticks,
            right.opportunity,
        ))
    };
    if matches!(
        discipline,
        crucible_engine::model::NetworkQueueDiscipline::Fifo
            | crucible_engine::model::NetworkQueueDiscipline::Red
    ) {
        return fallback();
    }
    let (Some(parameters), Some(left_class), Some(right_class)) =
        (parameters, left.class.as_ref(), right.class.as_ref())
    else {
        return fallback();
    };
    let left_policy = parameters
        .classes
        .iter()
        .find(|class| &class.class == left_class);
    let right_policy = parameters
        .classes
        .iter()
        .find(|class| &class.class == right_class);
    let (Some(left_policy), Some(right_policy)) = (left_policy, right_policy) else {
        return fallback();
    };
    let order = match discipline {
        crucible_engine::model::NetworkQueueDiscipline::StrictPriority => {
            left_policy.priority.cmp(&right_policy.priority)
        }
        crucible_engine::model::NetworkQueueDiscipline::WeightedRoundRobin => {
            let left_load = u128::from(
                projected_frames
                    .get(left_class)
                    .copied()
                    .unwrap_or_default()
                    .saturating_add(1),
            );
            let right_load = u128::from(
                projected_frames
                    .get(right_class)
                    .copied()
                    .unwrap_or_default()
                    .saturating_add(1),
            );
            (left_load * u128::from(right_policy.weight.get()))
                .cmp(&(right_load * u128::from(left_policy.weight.get())))
        }
        crucible_engine::model::NetworkQueueDiscipline::DeficitRoundRobin => {
            let left_load = u128::from(
                projected_bytes
                    .get(left_class)
                    .copied()
                    .unwrap_or_default()
                    .saturating_add(left.bytes),
            );
            let right_load = u128::from(
                projected_bytes
                    .get(right_class)
                    .copied()
                    .unwrap_or_default()
                    .saturating_add(right.bytes),
            );
            (left_load * u128::from(right_policy.quantum_bytes.get()))
                .cmp(&(right_load * u128::from(left_policy.quantum_bytes.get())))
        }
        crucible_engine::model::NetworkQueueDiscipline::Fifo
        | crucible_engine::model::NetworkQueueDiscipline::Red => std::cmp::Ordering::Equal,
    };
    order
        .then_with(|| left_class.cmp(right_class))
        .then_with(fallback)
}

pub(in crate::vm_lifecycle::network_faults) fn latest_wakeup(
    current: Option<u64>,
    candidate: Option<u64>,
) -> Option<u64> {
    match (current, candidate) {
        (Some(current), Some(candidate)) => Some(current.max(candidate)),
        (Some(current), None) => Some(current),
        (None, candidate) => candidate,
    }
}

/// Rate and burst capacities for one token-bucket shaper.
#[derive(Clone, Copy)]
pub(in crate::vm_lifecycle::network_faults) struct NetworkTokenBucketPolicy {
    pub(in crate::vm_lifecycle::network_faults) rate_bps: u64,
    pub(in crate::vm_lifecycle::network_faults) burst_bits: u64,
    pub(in crate::vm_lifecycle::network_faults) initial_bits: u64,
}

pub(in crate::vm_lifecycle::network_faults) fn apply_network_token_bucket(
    state: &mut NetworkEffectRuntimeState,
    action: &ResolvedBindingAction,
    opportunity: &FaultOpportunity,
    payload_bytes: usize,
    policy: NetworkTokenBucketPolicy,
) -> Result<u64, SchedulerError> {
    let NetworkTokenBucketPolicy {
        rate_bps,
        burst_bits,
        initial_bits,
    } = policy;
    let payload_bits = u64::try_from(payload_bytes)
        .ok()
        .and_then(|bytes| bytes.checked_mul(8))
        .ok_or_else(|| network_effect_application_error(action, "frame bit length overflowed"))?;
    if payload_bits > burst_bits {
        return Err(network_effect_application_error(
            action,
            "frame exceeds token-bucket burst capacity",
        ));
    }
    let now = opportunity.coordinate().virtual_ticks;
    let token_scale = NETWORK_TICK_RATE_SCALE;
    let capacity = u128::from(burst_bits)
        .checked_mul(token_scale)
        .ok_or_else(|| network_effect_application_error(action, "token capacity overflowed"))?;
    let cost = u128::from(payload_bits)
        .checked_mul(token_scale)
        .ok_or_else(|| network_effect_application_error(action, "token cost overflowed"))?;
    let key = NetworkEffectStateKey::from_action(action);
    let bucket = state
        .token_buckets
        .entry(key)
        .or_insert_with(|| NetworkTokenBucketState {
            tokens_tick_bits: u128::from(initial_bits) * token_scale,
            last_refill_ticks: action.coordinate.virtual_ticks,
            transition_sequence: action.transition_sequence,
        });
    if bucket.transition_sequence != action.transition_sequence {
        *bucket = NetworkTokenBucketState {
            tokens_tick_bits: u128::from(initial_bits) * token_scale,
            last_refill_ticks: action.coordinate.virtual_ticks,
            transition_sequence: action.transition_sequence,
        };
    }
    let service_base = bucket.last_refill_ticks.max(now);
    if now >= bucket.last_refill_ticks {
        let added = u128::from(now - bucket.last_refill_ticks)
            .checked_mul(u128::from(rate_bps))
            .ok_or_else(|| network_effect_application_error(action, "token refill overflowed"))?;
        bucket.tokens_tick_bits = bucket.tokens_tick_bits.saturating_add(added).min(capacity);
        bucket.last_refill_ticks = now;
    }
    if bucket.tokens_tick_bits >= cost {
        bucket.tokens_tick_bits -= cost;
        return Ok(service_base - now);
    }
    let deficit = cost - bucket.tokens_tick_bits;
    let delay = ceil_ratio_u128(deficit, u128::from(rate_bps))
        .and_then(|value| u64::try_from(value).ok())
        .ok_or_else(|| network_effect_application_error(action, "token wait exceeds u64"))?;
    let produced = u128::from(delay)
        .checked_mul(u128::from(rate_bps))
        .ok_or_else(|| network_effect_application_error(action, "token service overflowed"))?;
    bucket.tokens_tick_bits = produced - deficit;
    bucket.last_refill_ticks = service_base
        .checked_add(delay)
        .ok_or_else(|| network_effect_application_error(action, "token release overflowed"))?;
    bucket
        .last_refill_ticks
        .checked_sub(now)
        .ok_or_else(|| network_effect_application_error(action, "token delay underflowed"))
}

pub(in crate::vm_lifecycle::network_faults) fn ceil_ratio_u128(
    numerator: u128,
    denominator: u128,
) -> Option<u128> {
    numerator
        .checked_add(denominator.checked_sub(1)?)
        .map(|value| value / denominator)
}

/// Transition probabilities and state-table reference for one burst-error model.
pub(in crate::vm_lifecycle::network_faults) struct NetworkBurstErrorPolicy<'a> {
    pub(in crate::vm_lifecycle::network_faults) good_to_bad:
        crucible_engine::model::ProbabilityMillionths,
    pub(in crate::vm_lifecycle::network_faults) bad_to_good:
        crucible_engine::model::ProbabilityMillionths,
    pub(in crate::vm_lifecycle::network_faults) parameters: &'a FaultObjectId,
}

pub(in crate::vm_lifecycle::network_faults) fn apply_network_burst_error(
    payload: &mut [u8],
    effects: &mut crucible_engine::ResolvedNetworkFrameEffects,
    state: &mut NetworkEffectRuntimeState,
    context: FrameActionContext<'_>,
    policy: NetworkBurstErrorPolicy<'_>,
) -> Result<(), SchedulerError> {
    let FrameActionContext {
        action,
        opportunity,
        scenario_seed,
        topology,
        ..
    } = context;
    let NetworkBurstErrorPolicy {
        good_to_bad,
        bad_to_good,
        parameters,
    } = policy;
    let declaration = topology
        .network_policy_artifact(parameters)
        .ok_or_else(|| {
            network_effect_application_error(action, "burst-error policy disappeared")
        })?;
    let crucible_engine::model::NetworkPolicyArtifactKind::ErrorStateTable {
        good,
        bad,
        initial,
        states,
    } = &declaration.artifact
    else {
        return Err(network_effect_application_error(
            action,
            "burst-error policy changed type after admission",
        ));
    };
    if states.len() != 2 {
        return Err(network_effect_application_error(
            action,
            "burst-error policy must contain exactly good and bad states",
        ));
    }
    let key = NetworkEffectStateKey::from_action(action);
    let current = state
        .burst_states
        .entry(key)
        .or_insert_with(|| initial.clone());
    let transition = if current == bad {
        bad_to_good
    } else if current == good {
        good_to_bad
    } else {
        return Err(network_effect_application_error(
            action,
            "burst-error current state is neither good nor bad",
        ));
    };
    if probability_fires(
        transition,
        network_effect_draw(scenario_seed, opportunity, action, "burst-transition", 0),
    ) {
        *current = if current == bad {
            good.clone()
        } else {
            bad.clone()
        };
    }
    let selected = states
        .iter()
        .find(|candidate| candidate.state == *current)
        .ok_or_else(|| network_effect_application_error(action, "burst-error state disappeared"))?;
    if probability_fires(
        selected.loss,
        network_effect_draw(scenario_seed, opportunity, action, "burst-loss", 0),
    ) {
        effects.mark_drop();
    }
    if !payload.is_empty()
        && probability_fires(
            selected.corruption,
            network_effect_draw(scenario_seed, opportunity, action, "burst-corruption", 0),
        )
    {
        let transform = selected.corruption_transform.as_ref().ok_or_else(|| {
            network_effect_application_error(action, "burst corruption omitted its transform")
        })?;
        let bytes = network_byte_template(topology, transform, action)?;
        if bytes.is_empty() {
            return Err(network_effect_application_error(
                action,
                "burst corruption transform is empty",
            ));
        }
        for (index, byte) in payload.iter_mut().enumerate() {
            *byte ^= bytes[index % bytes.len()];
        }
    }
    Ok(())
}
