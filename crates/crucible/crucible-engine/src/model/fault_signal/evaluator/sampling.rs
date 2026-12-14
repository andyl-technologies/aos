//! Seeded spatial field evaluation and trace coordinate mapping/sampling helpers.

use super::*;

pub(super) struct SeededFieldRequest<'a> {
    pub(super) node: &'a SignalNode,
    pub(super) field_seed_domain: &'a SignalId,
    pub(super) coordinate_frame: &'a SignalId,
    pub(super) quantization_mm: [u64; 3],
    pub(super) correlation_mm: [u64; 3],
    pub(super) distribution: &'a SignalId,
    pub(super) parameters: &'a [i64],
    pub(super) coordinate: &'a SignalCoordinate,
    pub(super) choice: &'a SignalChoiceContext,
}

pub(super) fn evaluate_seeded_field(
    request: SeededFieldRequest<'_>,
) -> Result<EvaluatedSignal, SignalEvaluationError> {
    let SeededFieldRequest {
        node,
        field_seed_domain,
        coordinate_frame,
        quantization_mm,
        correlation_mm,
        distribution,
        parameters,
        coordinate,
        choice,
    } = request;
    let SignalCoordinate::Spatial {
        frame,
        x_mm,
        y_mm,
        z_mm,
        ..
    } = coordinate
    else {
        return Err(SignalEvaluationError::SpatialCoordinateRequired);
    };
    if frame != coordinate_frame {
        return Err(SignalEvaluationError::SpatialFrameMismatch);
    }
    let coordinates = [*x_mm, *y_mm, *z_mm];
    let mut material = Vec::new();
    material.extend_from_slice(&choice.scenario_seed.bytes);
    material.extend_from_slice(field_seed_domain.as_str().as_bytes());
    material.push(0);
    for index in 0..3 {
        let quantum = i64::try_from(quantization_mm[index])
            .map_err(|_| SignalEvaluationError::ArithmeticOverflow)?;
        let correlation = i64::try_from(correlation_mm[index])
            .map_err(|_| SignalEvaluationError::ArithmeticOverflow)?;
        let quantized = coordinates[index].div_euclid(quantum);
        let correlated = quantized.div_euclid(correlation.div_euclid(quantum).max(1));
        material.extend_from_slice(&correlated.to_be_bytes());
    }
    let hash = ContentHash::from_bytes(&material);
    let draw = u64::from_be_bytes(hash.bytes[..8].try_into().unwrap_or([0; 8]));
    let value = match distribution.as_str() {
        "uniform-integer" if parameters.len() == 2 => {
            let minimum = parameters[0];
            let maximum = parameters[1];
            if minimum > maximum {
                return Err(SignalEvaluationError::InvalidSpatialDistribution);
            }
            let width = i128::from(maximum) - i128::from(minimum) + 1;
            let offset = if width == i128::from(u64::MAX) + 1 {
                i128::from(draw)
            } else {
                i128::from(
                    draw % u64::try_from(width)
                        .map_err(|_| SignalEvaluationError::InvalidSpatialDistribution)?,
                )
            };
            SignalValue::I64(
                i64::try_from(i128::from(minimum) + offset)
                    .map_err(|_| SignalEvaluationError::ArithmeticOverflow)?,
            )
        }
        "probability-millionths" if parameters.len() == 1 => {
            let maximum = parameters[0];
            if !(0..=1_000_000).contains(&maximum) {
                return Err(SignalEvaluationError::InvalidSpatialDistribution);
            }
            SignalValue::ProbabilityMillionths(
                u32::try_from(draw % (u64::try_from(maximum).unwrap_or(0) + 1))
                    .map_err(|_| SignalEvaluationError::ArithmeticOverflow)?,
            )
        }
        "signed-hash" if parameters.is_empty() => {
            SignalValue::I64(i64::from_be_bytes(draw.to_be_bytes()))
        }
        _ => return Err(SignalEvaluationError::InvalidSpatialDistribution),
    };
    if value.value_type().as_ref() != Some(&node.output.value_type) {
        return Err(SignalEvaluationError::OutputShapeMismatch(node.id.clone()));
    }
    Ok(EvaluatedSignal::Value(value))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct MappedTraceEntry {
    pub(super) coordinate: u64,
    pub(super) event_sequence: Option<u64>,
    pub(super) value: SignalValue,
    pub(super) validity: TraceValidity,
}

pub(super) fn trace_request_coordinate(
    coordinate: &SignalCoordinate,
) -> Result<u64, SignalEvaluationError> {
    match coordinate {
        SignalCoordinate::VirtualTime { ticks } => Ok(*ticks),
        SignalCoordinate::Event { parent, .. } => match parent.as_ref() {
            SignalCoordinate::VirtualTime { ticks } => Ok(*ticks),
            _ => Err(SignalEvaluationError::TraceEventCoordinateMismatch),
        },
        _ => Err(SignalEvaluationError::VirtualTimeRequired),
    }
}

pub(in crate::model::fault_signal) fn map_trace_coordinate(
    coordinate: u64,
    mapping: Option<&TraceTimeMapping>,
) -> Result<u64, SignalEvaluationError> {
    let Some(mapping) = mapping else {
        return Ok(coordinate);
    };
    let delta = i128::from(coordinate)
        .checked_sub(i128::from(mapping.source_epoch))
        .ok_or(SignalEvaluationError::ArithmeticOverflow)?;
    let numerator = delta
        .checked_mul(i128::from(mapping.scale.numerator()))
        .and_then(|value| value.checked_mul(i128::from(SIM_TICKS_PER_NS)))
        .ok_or(SignalEvaluationError::ArithmeticOverflow)?;
    let scaled = round_signed(
        numerator,
        u128::from(mapping.scale.denominator()),
        mapping.rounding,
    )?;
    let result = i128::from(mapping.virtual_epoch_ticks)
        .checked_add(scaled)
        .ok_or(SignalEvaluationError::ArithmeticOverflow)?;
    u64::try_from(result).map_err(|_| SignalEvaluationError::ArithmeticOverflow)
}

pub(super) fn repeat_coordinate(
    coordinate: u64,
    first: u64,
    last: u64,
) -> Result<u64, SignalEvaluationError> {
    let period = last
        .checked_sub(first)
        .ok_or(SignalEvaluationError::InvalidRepeatExtent)?;
    if period == 0 {
        return Err(SignalEvaluationError::InvalidRepeatExtent);
    }
    if coordinate < first {
        let distance = first - coordinate;
        let remainder = distance % period;
        Ok(if remainder == 0 {
            first
        } else {
            last - remainder
        })
    } else {
        Ok(first + (coordinate - first) % period)
    }
}

pub(super) fn sample_mapped_entries(
    entries: &mut [MappedTraceEntry],
    coordinate: u64,
    event_sequence: Option<u64>,
    interpolation: SignalInterpolation,
    missing: MissingSampleBehavior,
) -> Result<EvaluatedSignal, SignalEvaluationError> {
    if let Some(sequence) = event_sequence {
        let exact = entries
            .iter()
            .find(|entry| entry.coordinate == coordinate && entry.event_sequence == Some(sequence));
        return exact.map_or(Ok(EvaluatedSignal::Inactive), |entry| {
            accept_trace_entry(entry, missing)
        });
    }
    let upper = entries.partition_point(|entry| entry.coordinate <= coordinate);
    let exact = upper
        .checked_sub(1)
        .and_then(|index| entries.get(index))
        .filter(|entry| entry.coordinate == coordinate);
    if let Some(exact) = exact {
        if exact.validity == TraceValidity::Valid {
            return Ok(EvaluatedSignal::Value(exact.value.clone()));
        }
        match missing {
            MissingSampleBehavior::Error => return Err(SignalEvaluationError::TraceSampleMissing),
            MissingSampleBehavior::Inactive => return Ok(EvaluatedSignal::Inactive),
            MissingSampleBehavior::Hold | MissingSampleBehavior::Interpolate => {}
        }
    }
    let interpolation = if missing == MissingSampleBehavior::Hold {
        SignalInterpolation::HoldPrevious
    } else {
        interpolation
    };
    match interpolation {
        SignalInterpolation::Exact => handle_missing_trace(entries, upper, missing),
        SignalInterpolation::HoldPrevious => entries[..upper]
            .iter()
            .rev()
            .find(|entry| entry.validity == TraceValidity::Valid)
            .map(|entry| EvaluatedSignal::Value(entry.value.clone()))
            .ok_or(SignalEvaluationError::TraceSampleMissing),
        SignalInterpolation::Nearest => {
            let lower = entries[..upper]
                .iter()
                .rev()
                .find(|entry| entry.validity == TraceValidity::Valid);
            let upper = entries[upper..]
                .iter()
                .find(|entry| entry.validity == TraceValidity::Valid);
            let selected = match (lower, upper) {
                (Some(lower), Some(upper)) => {
                    if coordinate - lower.coordinate <= upper.coordinate - coordinate {
                        lower
                    } else {
                        upper
                    }
                }
                (Some(value), None) | (None, Some(value)) => value,
                (None, None) => {
                    return handle_missing_trace(
                        entries,
                        upper_index(entries, coordinate),
                        missing,
                    );
                }
            };
            Ok(EvaluatedSignal::Value(selected.value.clone()))
        }
        SignalInterpolation::Linear { rounding, overflow } => {
            let lower = entries[..upper]
                .iter()
                .rev()
                .find(|entry| entry.validity == TraceValidity::Valid);
            let upper_entry = entries[upper..]
                .iter()
                .find(|entry| entry.validity == TraceValidity::Valid);
            let (Some(lower), Some(upper_entry)) = (lower, upper_entry) else {
                return handle_missing_trace(entries, upper, missing);
            };
            if entries.iter().any(|entry| {
                entry.coordinate > lower.coordinate
                    && entry.coordinate < upper_entry.coordinate
                    && entry.validity == TraceValidity::Discontinuity
            }) {
                return Err(SignalEvaluationError::TraceDiscontinuity);
            }
            Ok(EvaluatedSignal::Value(interpolate_value(
                &lower.value,
                &upper_entry.value,
                coordinate - lower.coordinate,
                upper_entry.coordinate - lower.coordinate,
                rounding,
                overflow,
            )?))
        }
    }
}

fn upper_index(entries: &[MappedTraceEntry], coordinate: u64) -> usize {
    entries.partition_point(|entry| entry.coordinate <= coordinate)
}

fn accept_trace_entry(
    entry: &MappedTraceEntry,
    missing: MissingSampleBehavior,
) -> Result<EvaluatedSignal, SignalEvaluationError> {
    match entry.validity {
        TraceValidity::Valid => Ok(EvaluatedSignal::Value(entry.value.clone())),
        TraceValidity::InvalidQuality | TraceValidity::Missing | TraceValidity::Discontinuity => {
            match missing {
                MissingSampleBehavior::Inactive => Ok(EvaluatedSignal::Inactive),
                _ => Err(SignalEvaluationError::TraceSampleMissing),
            }
        }
    }
}

pub(super) fn handle_missing_trace(
    entries: &[MappedTraceEntry],
    upper: usize,
    missing: MissingSampleBehavior,
) -> Result<EvaluatedSignal, SignalEvaluationError> {
    match missing {
        MissingSampleBehavior::Inactive => Ok(EvaluatedSignal::Inactive),
        MissingSampleBehavior::Hold => entries[..upper]
            .iter()
            .rev()
            .find(|entry| entry.validity == TraceValidity::Valid)
            .map(|entry| EvaluatedSignal::Value(entry.value.clone()))
            .ok_or(SignalEvaluationError::TraceSampleMissing),
        MissingSampleBehavior::Interpolate => Err(SignalEvaluationError::TraceSampleMissing),
        MissingSampleBehavior::Error => Err(SignalEvaluationError::TraceSampleMissing),
    }
}

pub(super) fn numeric_as_i128(value: &SignalValue) -> Result<i128, SignalEvaluationError> {
    let (numerator, denominator) = numeric_fraction(value)?;
    if denominator != 1 {
        return Err(SignalEvaluationError::TypeMismatch);
    }
    Ok(numerator)
}
