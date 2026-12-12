//! Spatial geometry queries and stateful signal-node transitions.

use super::*;

pub(in crate::model::fault_signal) fn evaluate_distance(
    metric: &SignalId,
    rounding: SignalRounding,
    inputs: &[EvaluatedSignal],
) -> Result<EvaluatedSignal, SignalEvaluationError> {
    let left = vector_i64(inputs[0].value()?)?;
    let right = vector_i64(inputs[1].value()?)?;
    if left.len() != right.len() {
        return Err(SignalEvaluationError::TypeMismatch);
    }
    let deltas = left
        .iter()
        .zip(right)
        .map(|(left, right)| i128::from(*left) - i128::from(right))
        .collect::<Vec<_>>();
    let distance = match metric.as_str() {
        "manhattan" => deltas
            .iter()
            .try_fold(0_i128, |total, delta| total.checked_add(delta.abs())),
        "euclidean-squared" => deltas.iter().try_fold(0_i128, |total, delta| {
            delta
                .checked_mul(*delta)
                .and_then(|square| total.checked_add(square))
        }),
        "euclidean" => {
            let squared = deltas
                .iter()
                .try_fold(0_u128, |total, delta| {
                    delta
                        .unsigned_abs()
                        .checked_mul(delta.unsigned_abs())
                        .and_then(|square| total.checked_add(square))
                })
                .ok_or(SignalEvaluationError::ArithmeticOverflow)?;
            Some(
                i128::try_from(integer_square_root(squared, rounding)?)
                    .map_err(|_| SignalEvaluationError::ArithmeticOverflow)?,
            )
        }
        _ => return Err(SignalEvaluationError::UnknownMetric(metric.clone())),
    }
    .ok_or(SignalEvaluationError::ArithmeticOverflow)?;
    Ok(EvaluatedSignal::Value(SignalValue::I64(
        i64::try_from(distance).map_err(|_| SignalEvaluationError::ArithmeticOverflow)?,
    )))
}

pub(in crate::model::fault_signal) fn integer_square_root(
    value: u128,
    rounding: SignalRounding,
) -> Result<u128, SignalEvaluationError> {
    if value < 2 {
        return Ok(value);
    }
    let mut low = 1_u128;
    let mut high = value.min(u128::from(u64::MAX));
    while low <= high {
        let middle = low + (high - low) / 2;
        if middle <= value / middle {
            low = middle + 1;
        } else {
            high = middle - 1;
        }
    }
    let floor = high;
    let exact = floor.checked_mul(floor) == Some(value);
    Ok(match rounding {
        SignalRounding::Ceiling | SignalRounding::AwayFromZero if !exact => floor + 1,
        SignalRounding::NearestTiesToEven if !exact => {
            let lower_delta = value - floor * floor;
            let upper = floor + 1;
            let upper_delta = upper * upper - value;
            if upper_delta < lower_delta || (upper_delta == lower_delta && floor % 2 == 1) {
                upper
            } else {
                floor
            }
        }
        _ => floor,
    })
}

pub(in crate::model::fault_signal) fn vector_i64(
    value: &SignalValue,
) -> Result<Vec<i64>, SignalEvaluationError> {
    let values = match value {
        SignalValue::Vector2(values) | SignalValue::Vector3(values) => values,
        _ => return Err(SignalEvaluationError::TypeMismatch),
    };
    values
        .iter()
        .map(|value| match value {
            SignalValue::I64(value) => Ok(*value),
            _ => Err(SignalEvaluationError::TypeMismatch),
        })
        .collect()
}

pub(in crate::model::fault_signal) fn evaluate_zone_contains(
    zone: &SignalId,
    inputs: &[EvaluatedSignal],
) -> Result<EvaluatedSignal, SignalEvaluationError> {
    let contains = match inputs[0].value()? {
        SignalValue::Enum { variant, .. } => variant == zone,
        SignalValue::Bool(value) => *value,
        _ => return Err(SignalEvaluationError::TypeMismatch),
    };
    Ok(EvaluatedSignal::Value(SignalValue::Bool(contains)))
}

pub(in crate::model::fault_signal) fn position_vector(
    value: &SignalValue,
) -> Result<[i64; 3], SignalEvaluationError> {
    match vector_i64(value)?.as_slice() {
        [x, y] => Ok([*x, *y, 0]),
        [x, y, z] => Ok([*x, *y, *z]),
        _ => Err(SignalEvaluationError::TypeMismatch),
    }
}

pub(in crate::model::fault_signal) fn spatial_frame(
    node: &SignalNode,
) -> Result<SignalId, SignalEvaluationError> {
    match &node.kind {
        SignalNodeKind::Source(
            SignalSourceSpecification::PointSet {
                coordinate_frame, ..
            }
            | SignalSourceSpecification::RegularGrid {
                coordinate_frame, ..
            }
            | SignalSourceSpecification::TiledGrid {
                coordinate_frame, ..
            }
            | SignalSourceSpecification::ZoneMap {
                coordinate_frame, ..
            }
            | SignalSourceSpecification::SeededField {
                coordinate_frame, ..
            },
        ) => Ok(coordinate_frame.clone()),
        _ => Err(SignalEvaluationError::SpatialFieldRequired(node.id.clone())),
    }
}

pub(in crate::model::fault_signal) fn evaluate_orientation_delta(
    convention: &SignalId,
    inputs: &[EvaluatedSignal],
) -> Result<EvaluatedSignal, SignalEvaluationError> {
    if convention.as_str() != "yaw-pitch-roll-millidegrees" {
        return Err(SignalEvaluationError::UnknownOrientationConvention(
            convention.clone(),
        ));
    }
    let left = vector_i64(inputs[0].value()?)?;
    let right = vector_i64(inputs[1].value()?)?;
    let deltas = left
        .iter()
        .zip(right)
        .map(|(left, right)| {
            let raw = (i128::from(*left) - i128::from(right)).rem_euclid(360_000);
            let delta = if raw > 180_000 { raw - 360_000 } else { raw };
            i64::try_from(delta)
                .map(SignalValue::I64)
                .map_err(|_| SignalEvaluationError::ArithmeticOverflow)
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(EvaluatedSignal::Value(if deltas.len() == 2 {
        SignalValue::Vector2(deltas)
    } else {
        SignalValue::Vector3(deltas)
    }))
}

pub(in crate::model::fault_signal) fn merge_events(
    inputs: &[EvaluatedSignal],
) -> Result<EvaluatedSignal, SignalEvaluationError> {
    Ok(inputs
        .iter()
        .find(|input| matches!(input, EvaluatedSignal::Value(_)))
        .cloned()
        .unwrap_or(EvaluatedSignal::Inactive))
}

pub(in crate::model::fault_signal::evaluator) fn state_output(
    node: &SignalNode,
    state: &EvaluatorNodeState,
) -> Result<EvaluatedSignal, SignalEvaluationError> {
    let value = match state {
        EvaluatorNodeState::Hysteresis { value, .. }
        | EvaluatorNodeState::BurstProcess { bad: value, .. } => SignalValue::Bool(*value),
        EvaluatorNodeState::Debounce { committed, .. }
        | EvaluatorNodeState::Integrator {
            accumulator: committed,
            ..
        }
        | EvaluatorNodeState::LeakyIntegrator {
            accumulator: committed,
            ..
        } => committed.clone(),
        EvaluatorNodeState::FiniteStateMachine { state, .. }
        | EvaluatorNodeState::MarkovChain { state, .. } => {
            let SignalValueType::Enum(schema) = &node.output.value_type else {
                return Err(SignalEvaluationError::TypeMismatch);
            };
            SignalValue::Enum {
                schema: schema.clone(),
                variant: state.clone(),
            }
        }
        EvaluatorNodeState::Counter { count } => SignalValue::U64(*count),
        EvaluatorNodeState::QueueModel { backlog, .. } => SignalValue::U64(u64::from(*backlog)),
    };
    Ok(EvaluatedSignal::Value(value))
}

pub(in crate::model::fault_signal::evaluator) fn evaluate_stateful_node(
    node: &SignalNode,
    specification: &StatefulSignalSpecification,
    request: &SignalEvaluationRequest,
    inputs: &[EvaluatedSignal],
    state: &mut EvaluatorNodeState,
    emitted_events: &mut Vec<StatefulSignalEvent>,
    resource_limits: FaultResourceLimits,
) -> Result<EvaluatedSignal, SignalEvaluationError> {
    match (specification, &mut *state) {
        (
            StatefulSignalSpecification::Hysteresis {
                set_when,
                clear_when,
                minimum_residence_nanos,
                ..
            },
            EvaluatorNodeState::Hysteresis {
                value,
                last_transition_ticks,
            },
        ) => {
            let now = coordinate_ticks(&request.coordinate)?;
            let input = inputs[0].value()?;
            let desired = if *value {
                !compare_numeric(input, clear_when)?.is_lt()
            } else {
                !compare_numeric(input, set_when)?.is_lt()
            };
            if desired != *value
                && u128::from(now.saturating_sub(*last_transition_ticks))
                    >= u128::from(*minimum_residence_nanos) * u128::from(SIM_TICKS_PER_NS)
            {
                *value = desired;
                *last_transition_ticks = now;
            }
        }
        (
            StatefulSignalSpecification::Debounce {
                residence_nanos, ..
            },
            EvaluatorNodeState::Debounce {
                committed,
                candidate,
                candidate_since_ticks,
            },
        ) => {
            let now = coordinate_ticks(&request.coordinate)?;
            let input = inputs[0].value()?;
            if input == committed {
                *candidate = None;
                *candidate_since_ticks = None;
            } else if candidate.as_ref() != Some(input) {
                *candidate = Some(input.clone());
                *candidate_since_ticks = Some(now);
            } else if candidate_since_ticks.is_some_and(|since| {
                u128::from(now.saturating_sub(since))
                    >= u128::from(*residence_nanos) * u128::from(SIM_TICKS_PER_NS)
            }) {
                *committed = input.clone();
                *candidate = None;
                *candidate_since_ticks = None;
            }
        }
        (
            StatefulSignalSpecification::Integrator {
                cadence_nanos,
                time_unit_nanos,
                rounding,
                overflow,
                ..
            },
            EvaluatorNodeState::Integrator {
                accumulator,
                pending,
                previous_input,
                last_ticks,
            },
        ) => {
            let now = coordinate_ticks(&request.coordinate)?;
            let current_input = inputs[0].value()?.clone();
            if let Some(last) = *last_ticks {
                let delta = now
                    .checked_sub(last)
                    .ok_or(SignalEvaluationError::NonMonotoneEvaluation)?;
                let prior = previous_input
                    .as_ref()
                    .ok_or(SignalEvaluationError::InvalidState)?;
                if *cadence_nanos == 0 {
                    let contribution = scale_value_fraction(
                        prior,
                        u128::from(delta),
                        u128::from(*time_unit_nanos) * u128::from(SIM_TICKS_PER_NS),
                        *rounding,
                        *overflow,
                    )?;
                    *accumulator = arithmetic_values(accumulator, &contribution, false, *overflow)?;
                } else if delta > 0 {
                    integrate_to_cadence(
                        accumulator,
                        pending,
                        CadenceIntegration {
                            previous_input: prior,
                            last_ticks: last,
                            now_ticks: now,
                            cadence_ticks: cadence_nanos
                                .checked_mul(SIM_TICKS_PER_NS)
                                .ok_or(SignalEvaluationError::ArithmeticOverflow)?,
                            time_unit_ticks: time_unit_nanos
                                .checked_mul(SIM_TICKS_PER_NS)
                                .ok_or(SignalEvaluationError::ArithmeticOverflow)?,
                            rounding: *rounding,
                            overflow: *overflow,
                        },
                    )?;
                }
            }
            *last_ticks = Some(now);
            *previous_input = Some(current_input);
        }
        (
            StatefulSignalSpecification::LeakyIntegrator {
                cadence_nanos,
                time_unit_nanos,
                decay_ratio,
                maximum_catch_up_steps,
                rounding,
                overflow,
                ..
            },
            EvaluatorNodeState::LeakyIntegrator {
                accumulator,
                previous_input,
                last_ticks,
            },
        ) => {
            let now = coordinate_ticks(&request.coordinate)?;
            let current_input = inputs[0].value()?.clone();
            if let Some(last) = *last_ticks {
                let elapsed = now
                    .checked_sub(last)
                    .ok_or(SignalEvaluationError::NonMonotoneEvaluation)?;
                let cadence_ticks = cadence_nanos
                    .checked_mul(SIM_TICKS_PER_NS)
                    .ok_or(SignalEvaluationError::ArithmeticOverflow)?;
                let steps = elapsed / cadence_ticks;
                if steps > u64::from(*maximum_catch_up_steps) {
                    return Err(SignalEvaluationError::CatchUpLimitExceeded {
                        requested: steps,
                        maximum: *maximum_catch_up_steps,
                    });
                }
                let prior = previous_input
                    .as_ref()
                    .ok_or(SignalEvaluationError::InvalidState)?;
                let contribution = scale_value_fraction(
                    prior,
                    u128::from(cadence_ticks),
                    u128::from(*time_unit_nanos) * u128::from(SIM_TICKS_PER_NS),
                    *rounding,
                    *overflow,
                )?;
                for _ in 0..steps {
                    let decayed = scale_value(
                        accumulator,
                        *decay_ratio,
                        ExactRatio::new(0, 1).map_err(SignalEvaluationError::Program)?,
                        *rounding,
                        *overflow,
                    )?;
                    *accumulator = arithmetic_values(&decayed, &contribution, false, *overflow)?;
                }
                *last_ticks = Some(
                    last.checked_add(
                        steps
                            .checked_mul(cadence_ticks)
                            .ok_or(SignalEvaluationError::ArithmeticOverflow)?,
                    )
                    .ok_or(SignalEvaluationError::ArithmeticOverflow)?,
                );
            } else {
                *last_ticks = Some(now);
            }
            *previous_input = Some(current_input);
        }
        (
            StatefulSignalSpecification::FiniteStateMachine {
                transitions,
                unmatched_event,
                ..
            },
            EvaluatorNodeState::FiniteStateMachine { state, timers },
        ) => {
            let now = coordinate_ticks(&request.coordinate)?;
            let expired = timers
                .iter()
                .find_map(|(timer, deadline)| (*deadline <= now).then_some(timer.clone()));
            let input_event = match inputs.first() {
                Some(EvaluatedSignal::Value(SignalValue::Event { schema, .. })) => {
                    Some(schema.clone())
                }
                Some(EvaluatedSignal::Inactive) | None => expired.clone(),
                _ => return Err(SignalEvaluationError::TypeMismatch),
            };
            if let Some(expired) = expired {
                timers.remove(&expired);
            }
            if let Some(event) = input_event {
                let transition = transitions.iter().find(|transition| {
                    transition.from == *state
                        && transition.event == event
                        && transition.guard.as_ref().is_none_or(|guard| {
                            node.inputs
                                .iter()
                                .position(|input| input == guard)
                                .and_then(|index| inputs.get(index))
                                .and_then(|value| value.value().ok())
                                .and_then(|value| bool_value(value).ok())
                                == Some(true)
                        })
                });
                if let Some(transition) = transition {
                    if transition.emit.is_some() {
                        resource_limits
                            .reserve("events_emitted_per_signal_transition", 0, 1)
                            .map_err(SignalEvaluationError::PlanResourceLimit)?;
                    }
                    *state = transition.to.clone();
                    for operation in &transition.timer_operations {
                        match operation {
                            StateMachineTimerOperation::Start {
                                timer,
                                duration_nanos,
                            } => {
                                timers.insert(
                                    timer.clone(),
                                    now.checked_add(
                                        duration_nanos
                                            .checked_mul(SIM_TICKS_PER_NS)
                                            .ok_or(SignalEvaluationError::ArithmeticOverflow)?,
                                    )
                                    .ok_or(SignalEvaluationError::ArithmeticOverflow)?,
                                );
                            }
                            StateMachineTimerOperation::Cancel { timer } => {
                                timers.remove(timer);
                            }
                        }
                    }
                    if let Some(variant) = &transition.emit {
                        emitted_events.push(StatefulSignalEvent {
                            node: node.id.clone(),
                            variant: variant.clone(),
                            coordinate: request.coordinate.clone(),
                            same_coordinate_sequence: request.same_coordinate_sequence,
                        });
                    }
                } else if unmatched_event.as_str() != "ignore" {
                    return Err(SignalEvaluationError::UnmatchedStateMachineEvent {
                        state: state.clone(),
                        event,
                    });
                }
            }
        }
        (
            StatefulSignalSpecification::MarkovChain {
                states,
                opportunity,
                probability_rows,
                ..
            },
            EvaluatorNodeState::MarkovChain {
                state,
                transition_sequence,
            },
        ) => {
            let actual = request
                .choice
                .opportunity
                .as_ref()
                .ok_or(SignalEvaluationError::OpportunityIdentityRequired)?;
            if !operation_matches_signal_id(actual.operation(), opportunity) {
                return Err(SignalEvaluationError::OpportunityKindMismatch);
            }
            let row = states
                .iter()
                .position(|candidate| candidate == state)
                .and_then(|index| probability_rows.get(index))
                .ok_or(SignalEvaluationError::InvalidState)?;
            let draw = keyed_transition_u64(node, request, *transition_sequence) % 1_000_000;
            let mut cumulative = 0_u64;
            let selected = row
                .iter()
                .position(|probability| {
                    cumulative += u64::from(*probability);
                    draw < cumulative
                })
                .ok_or(SignalEvaluationError::InvalidProbabilityRow)?;
            *state = states[selected].clone();
            *transition_sequence = transition_sequence
                .checked_add(1)
                .ok_or(SignalEvaluationError::ArithmeticOverflow)?;
        }
        (
            StatefulSignalSpecification::BurstProcess {
                good_to_bad_millionths,
                bad_to_good_millionths,
                opportunity,
                ..
            },
            EvaluatorNodeState::BurstProcess {
                bad,
                transition_sequence,
            },
        ) => {
            let actual = request
                .choice
                .opportunity
                .as_ref()
                .ok_or(SignalEvaluationError::OpportunityIdentityRequired)?;
            if !operation_matches_signal_id(actual.operation(), opportunity) {
                return Err(SignalEvaluationError::OpportunityKindMismatch);
            }
            let probability = if *bad {
                *bad_to_good_millionths
            } else {
                *good_to_bad_millionths
            };
            if keyed_transition_u64(node, request, *transition_sequence) % 1_000_000
                < u64::from(probability)
            {
                *bad = !*bad;
            }
            *transition_sequence = transition_sequence
                .checked_add(1)
                .ok_or(SignalEvaluationError::ArithmeticOverflow)?;
        }
        (
            StatefulSignalSpecification::Counter {
                maximum,
                overflow,
                reset_event,
                ..
            },
            EvaluatorNodeState::Counter { count },
        ) => {
            if let EvaluatedSignal::Value(SignalValue::Event { schema, .. }) = &inputs[0] {
                if reset_event.as_ref() == Some(schema) {
                    *count = 0;
                } else if *count == *maximum {
                    if *overflow == SignalOverflow::Error {
                        return Err(SignalEvaluationError::ArithmeticOverflow);
                    }
                } else {
                    *count += 1;
                }
            }
        }
        (
            StatefulSignalSpecification::QueueModel {
                capacity, overflow, ..
            },
            EvaluatorNodeState::QueueModel {
                backlog,
                service_remainder,
                last_ticks,
            },
        ) => {
            let now = coordinate_ticks(&request.coordinate)?;
            if let Some(last) = *last_ticks {
                let elapsed = now
                    .checked_sub(last)
                    .ok_or(SignalEvaluationError::NonMonotoneEvaluation)?;
                let rate = match inputs[1].value()? {
                    SignalValue::RatePerSecond(value) | SignalValue::U64(value) => *value,
                    _ => return Err(SignalEvaluationError::TypeMismatch),
                };
                let service = u128::from(rate)
                    .checked_mul(u128::from(elapsed))
                    .and_then(|value| value.checked_add(u128::from(*service_remainder)))
                    .ok_or(SignalEvaluationError::ArithmeticOverflow)?;
                let ticks_per_second = 1_000_000_000 * u128::from(SIM_TICKS_PER_NS);
                let completed = service / ticks_per_second;
                *service_remainder = u64::try_from(service % ticks_per_second)
                    .map_err(|_| SignalEvaluationError::ArithmeticOverflow)?;
                let completed = u32::try_from(completed).unwrap_or(u32::MAX);
                *backlog = backlog.saturating_sub(completed);
            }
            if matches!(inputs[0], EvaluatedSignal::Value(SignalValue::Event { .. })) {
                if *backlog < *capacity {
                    *backlog += 1;
                } else if overflow.as_str() == "error" {
                    return Err(SignalEvaluationError::QueueOverflow);
                } else if !matches!(overflow.as_str(), "drop-newest" | "drop-oldest") {
                    return Err(SignalEvaluationError::UnknownQueueOverflow(
                        overflow.clone(),
                    ));
                }
            }
            *last_ticks = Some(now);
        }
        _ => return Err(SignalEvaluationError::StateVariantMismatch),
    }
    state_output(node, state)
}
