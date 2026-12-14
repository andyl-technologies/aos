//! Deterministic waveform generators and keyed pseudo-random draws.

use super::*;

pub(in crate::model::fault_signal) fn evaluate_step(
    points: &[SignalPoint],
    before: &SignalBoundaryBehavior,
    coordinate: &SignalCoordinate,
) -> Result<EvaluatedSignal, SignalEvaluationError> {
    let repeated_coordinate;
    let coordinate =
        if coordinate < &points[0].coordinate && matches!(before, SignalBoundaryBehavior::Repeat) {
            let first = &points[0].coordinate;
            let last = &points[points.len() - 1].coordinate;
            let extent = coordinate_offset(first, last)?;
            if extent == 0 {
                return Err(SignalEvaluationError::InvalidRepeatExtent);
            }
            let distance = coordinate_offset(coordinate, first)?;
            let remainder = distance % extent;
            repeated_coordinate = if remainder == 0 {
                first.clone()
            } else {
                subtract_coordinate(last, remainder)?
            };
            &repeated_coordinate
        } else {
            coordinate
        };
    let index = points.partition_point(|point| point.coordinate <= *coordinate);
    if let Some(point) = index.checked_sub(1).and_then(|index| points.get(index)) {
        return Ok(EvaluatedSignal::Value(point.value.clone()));
    }
    evaluate_boundary(before, points.first().map(|point| &point.value), None)
}

pub(in crate::model::fault_signal) fn evaluate_boundary(
    behavior: &SignalBoundaryBehavior,
    nearest: Option<&SignalValue>,
    repeated: Option<&SignalValue>,
) -> Result<EvaluatedSignal, SignalEvaluationError> {
    match behavior {
        SignalBoundaryBehavior::Error => Err(SignalEvaluationError::OutsideSourceExtent),
        SignalBoundaryBehavior::Hold => nearest
            .cloned()
            .map(EvaluatedSignal::Value)
            .ok_or(SignalEvaluationError::OutsideSourceExtent),
        SignalBoundaryBehavior::Constant(value) => Ok(EvaluatedSignal::Value(value.clone())),
        SignalBoundaryBehavior::Repeat => repeated
            .cloned()
            .map(EvaluatedSignal::Value)
            .ok_or(SignalEvaluationError::InvalidRepeatExtent),
        SignalBoundaryBehavior::Inactive => Ok(EvaluatedSignal::Inactive),
    }
}

pub(in crate::model::fault_signal) struct RampParameters<'a> {
    pub(in crate::model::fault_signal) start: &'a SignalCoordinate,
    pub(in crate::model::fault_signal) end: &'a SignalCoordinate,
    pub(in crate::model::fault_signal) start_value: &'a SignalValue,
    pub(in crate::model::fault_signal) end_value: &'a SignalValue,
    pub(in crate::model::fault_signal) rounding: SignalRounding,
    pub(in crate::model::fault_signal) overflow: SignalOverflow,
}

pub(in crate::model::fault_signal) fn evaluate_ramp(
    params: RampParameters<'_>,
    coordinate: &SignalCoordinate,
) -> Result<EvaluatedSignal, SignalEvaluationError> {
    let RampParameters {
        start,
        end,
        start_value,
        end_value,
        rounding,
        overflow,
    } = params;
    if coordinate <= start {
        return Ok(EvaluatedSignal::Value(start_value.clone()));
    }
    if coordinate >= end {
        return Ok(EvaluatedSignal::Value(end_value.clone()));
    }
    let elapsed = coordinate_offset(start, coordinate)?;
    let width = coordinate_offset(start, end)?;
    Ok(EvaluatedSignal::Value(interpolate_value(
        start_value,
        end_value,
        elapsed,
        width,
        rounding,
        overflow,
    )?))
}

pub(in crate::model::fault_signal) struct PeriodicWaveform<'a> {
    pub(in crate::model::fault_signal) epoch: &'a SignalCoordinate,
    pub(in crate::model::fault_signal) period: u64,
    pub(in crate::model::fault_signal) phase: u64,
    pub(in crate::model::fault_signal) minimum: &'a SignalValue,
    pub(in crate::model::fault_signal) maximum: &'a SignalValue,
    pub(in crate::model::fault_signal) rounding: SignalRounding,
}

pub(in crate::model::fault_signal) fn evaluate_triangle(
    waveform: PeriodicWaveform<'_>,
    coordinate: &SignalCoordinate,
) -> Result<EvaluatedSignal, SignalEvaluationError> {
    let PeriodicWaveform {
        epoch,
        period,
        phase,
        minimum,
        maximum,
        rounding,
    } = waveform;
    let position = coordinate_offset(epoch, coordinate)?
        .checked_add(phase)
        .ok_or(SignalEvaluationError::ArithmeticOverflow)?
        % period;
    let rising_width = period / 2;
    if rising_width == 0 {
        return Err(SignalEvaluationError::InvalidPeriod);
    }
    if position <= rising_width {
        Ok(EvaluatedSignal::Value(interpolate_value(
            minimum,
            maximum,
            position,
            rising_width,
            rounding,
            SignalOverflow::Error,
        )?))
    } else {
        Ok(EvaluatedSignal::Value(interpolate_value(
            maximum,
            minimum,
            position - rising_width,
            period - rising_width,
            rounding,
            SignalOverflow::Error,
        )?))
    }
}

pub(in crate::model::fault_signal) fn evaluate_sawtooth(
    waveform: PeriodicWaveform<'_>,
    coordinate: &SignalCoordinate,
) -> Result<EvaluatedSignal, SignalEvaluationError> {
    let PeriodicWaveform {
        epoch,
        period,
        phase,
        minimum,
        maximum,
        rounding,
    } = waveform;
    let position = coordinate_offset(epoch, coordinate)?
        .checked_add(phase)
        .ok_or(SignalEvaluationError::ArithmeticOverflow)?
        % period;
    Ok(EvaluatedSignal::Value(interpolate_value(
        minimum,
        maximum,
        position,
        period,
        rounding,
        SignalOverflow::Error,
    )?))
}

pub(in crate::model::fault_signal) fn evaluate_event_sequence(
    events: &[SignalPoint],
    coordinate: &SignalCoordinate,
    sequence: u64,
) -> Result<EvaluatedSignal, SignalEvaluationError> {
    let start = events.partition_point(|event| event.coordinate < *coordinate);
    let Some(event) = events[start..]
        .iter()
        .take_while(|event| event.coordinate == *coordinate)
        .find(|event| event.sequence == sequence)
    else {
        return Ok(EvaluatedSignal::Inactive);
    };
    Ok(EvaluatedSignal::Value(event.value.clone()))
}

/// Reports whether `operation`'s canonical `snake_case` spelling matches a
/// declared kebab-case [`SignalId`] (`_` matches `-`).
pub(in crate::model::fault_signal) fn operation_matches_signal_id(
    operation: FaultOperation,
    declared: &SignalId,
) -> bool {
    let actual = operation.as_str().as_bytes();
    let expected = declared.as_str().as_bytes();
    actual.len() == expected.len()
        && actual
            .iter()
            .zip(expected.iter())
            .all(|(&a, &b)| a == b || (a == b'_' && b == b'-'))
}

pub(in crate::model::fault_signal) fn choice_applies(
    domain: StochasticKeyDomain,
    opportunity_filter: Option<&SignalId>,
    request: &SignalEvaluationRequest,
) -> Result<bool, SignalEvaluationError> {
    match domain {
        StochasticKeyDomain::Opportunity if request.choice.opportunity.is_none() => {
            Err(SignalEvaluationError::OpportunityIdentityRequired)
        }
        StochasticKeyDomain::Transition if request.choice.transition_sequence.is_none() => {
            Err(SignalEvaluationError::TransitionIdentityRequired)
        }
        _ if opportunity_filter.is_some() && request.choice.opportunity.is_none() => {
            Err(SignalEvaluationError::OpportunityIdentityRequired)
        }
        _ => Ok(opportunity_filter.is_none_or(|filter| {
            request
                .choice
                .opportunity
                .as_ref()
                .is_some_and(|opportunity| {
                    operation_matches_signal_id(opportunity.operation(), filter)
                })
        })),
    }
}

pub(in crate::model::fault_signal) fn keyed_u64(
    node: &SignalNode,
    request: &SignalEvaluationRequest,
    domain: StochasticKeyDomain,
    counter: u64,
) -> u64 {
    let mut material = Vec::new();
    material.extend_from_slice(&request.choice.scenario_seed.bytes);
    material.extend_from_slice(node.id.as_str().as_bytes());
    material.extend_from_slice(request.choice.consumer.as_str().as_bytes());
    material.push(match domain {
        StochasticKeyDomain::Opportunity => 0,
        StochasticKeyDomain::Transition => 1,
        StochasticKeyDomain::Coordinate => 2,
    });
    match domain {
        StochasticKeyDomain::Opportunity => {
            if let Some(opportunity) = &request.choice.opportunity {
                material.extend_from_slice(&opportunity.id().bytes);
            }
        }
        StochasticKeyDomain::Transition => material.extend_from_slice(
            &request
                .choice
                .transition_sequence
                .unwrap_or(u64::MAX)
                .to_be_bytes(),
        ),
        StochasticKeyDomain::Coordinate => {
            append_coordinate_bytes(&mut material, &request.coordinate);
            material.extend_from_slice(&request.same_coordinate_sequence.to_be_bytes());
        }
    }
    material.extend_from_slice(&counter.to_be_bytes());
    let hash = ContentHash::from_bytes(&material);
    u64::from_be_bytes(hash.bytes[..8].try_into().unwrap_or([0; 8]))
}

pub(in crate::model::fault_signal) fn keyed_transition_u64(
    node: &SignalNode,
    request: &SignalEvaluationRequest,
    transition_sequence: u64,
) -> u64 {
    let mut keyed_request = request.clone();
    keyed_request.choice.transition_sequence = Some(transition_sequence);
    keyed_u64(node, &keyed_request, StochasticKeyDomain::Transition, 0)
}

pub(in crate::model::fault_signal) fn append_coordinate_bytes(
    output: &mut Vec<u8>,
    coordinate: &SignalCoordinate,
) {
    match coordinate {
        SignalCoordinate::VirtualTime { ticks } => {
            output.push(0);
            output.extend_from_slice(&ticks.to_be_bytes());
        }
        SignalCoordinate::NodeCounter {
            node,
            retired_instructions,
        } => {
            output.push(1);
            output.extend_from_slice(node.as_str().as_bytes());
            output.push(0);
            output.extend_from_slice(&retired_instructions.to_be_bytes());
        }
        SignalCoordinate::Operation {
            adapter,
            target,
            operation,
            producer_sequence,
            suboperation,
        } => {
            output.push(2);
            for id in [adapter, target, operation] {
                output.extend_from_slice(id.as_str().as_bytes());
                output.push(0);
            }
            output.extend_from_slice(&producer_sequence.to_be_bytes());
            output.extend_from_slice(&suboperation.to_be_bytes());
        }
        SignalCoordinate::Spatial {
            frame,
            x_mm,
            y_mm,
            z_mm,
            yaw_mdeg,
            pitch_mdeg,
            roll_mdeg,
        } => {
            output.push(3);
            output.extend_from_slice(frame.as_str().as_bytes());
            output.push(0);
            for value in [x_mm, y_mm, z_mm, yaw_mdeg, pitch_mdeg, roll_mdeg] {
                output.extend_from_slice(&value.to_be_bytes());
            }
        }
        SignalCoordinate::Event { parent, sequence } => {
            output.push(4);
            append_coordinate_bytes(output, parent);
            output.extend_from_slice(&sequence.to_be_bytes());
        }
        SignalCoordinate::State {
            adapter,
            target,
            boundary_sequence,
        } => {
            output.push(5);
            output.extend_from_slice(adapter.as_str().as_bytes());
            output.push(0);
            output.extend_from_slice(target.as_str().as_bytes());
            output.push(0);
            output.extend_from_slice(&boundary_sequence.to_be_bytes());
        }
    }
}

pub(in crate::model::fault_signal) fn uniform_i64(
    node: &SignalNode,
    request: &SignalEvaluationRequest,
    domain: StochasticKeyDomain,
    minimum: i64,
    maximum: i64,
) -> Result<i64, SignalEvaluationError> {
    let width = i128::from(maximum)
        .checked_sub(i128::from(minimum))
        .and_then(|value| value.checked_add(1))
        .ok_or(SignalEvaluationError::ArithmeticOverflow)?;
    let width = u128::try_from(width).map_err(|_| SignalEvaluationError::ArithmeticOverflow)?;
    if width == (u128::from(u64::MAX) + 1) {
        return Ok(i64::from_be_bytes(
            keyed_u64(node, request, domain, 0).to_be_bytes(),
        ));
    }
    let width = u64::try_from(width).map_err(|_| SignalEvaluationError::ArithmeticOverflow)?;
    let rejection = u64::MAX - u64::MAX % width;
    for counter in 0..=u64::MAX {
        let draw = keyed_u64(node, request, domain, counter);
        if draw < rejection {
            let offset = i128::from(draw % width);
            return i64::try_from(i128::from(minimum) + offset)
                .map_err(|_| SignalEvaluationError::ArithmeticOverflow);
        }
    }
    Err(SignalEvaluationError::KeyStreamExhausted)
}
