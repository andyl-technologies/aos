//! Deterministic integer policy lookups, interpolation, and packet-field mutation.

use super::*;

pub(in super::super) fn multiply_ratio_millionths(
    value: u64,
    ratio_millionths: u64,
    action: &ResolvedBindingAction,
) -> Result<u64, SchedulerError> {
    let product = u128::from(value)
        .checked_mul(u128::from(ratio_millionths))
        .ok_or_else(|| network_effect_application_error(action, "RF power product overflowed"))?;
    u64::try_from(divide_ties_to_even(product, 1_000_000)).map_err(|_error| {
        network_effect_application_error(action, "RF scaled power exceeds femtowatt width")
    })
}

pub(in super::super) fn divide_ties_to_even(numerator: u128, denominator: u128) -> u128 {
    let quotient = numerator / denominator;
    let remainder = numerator % denominator;
    let half = denominator / 2;
    let above_half = remainder > half;
    let exactly_half = denominator.is_multiple_of(2) && remainder == half;
    if above_half || exactly_half && quotient % 2 == 1 {
        quotient + 1
    } else {
        quotient
    }
}

pub(in super::super) fn mapped_network_integers(
    action: &ResolvedBindingAction,
) -> Result<Vec<i64>, SchedulerError> {
    let values = match action.mapping_output.as_ref() {
        crucible_engine::model::ResolvedMappingOutput::Parameter { value, .. } => {
            std::slice::from_ref(value)
        }
        crucible_engine::model::ResolvedMappingOutput::ServiceProfile { inputs, .. } => {
            inputs.as_slice()
        }
        crucible_engine::model::ResolvedMappingOutput::Activation { .. }
        | crucible_engine::model::ResolvedMappingOutput::Hazard { .. }
        | crucible_engine::model::ResolvedMappingOutput::Impulse { .. }
        | crucible_engine::model::ResolvedMappingOutput::StateTransition { .. } => {
            return Err(network_effect_application_error(
                action,
                "network lookup requires a numeric parameter or service-profile input",
            ));
        }
    };
    if values.is_empty() {
        return Err(network_effect_application_error(
            action,
            "network lookup has no numeric input",
        ));
    }
    values
        .iter()
        .map(|value| mapped_network_scalar(action, value))
        .collect()
}

pub(in super::super) fn mapped_network_scalar(
    action: &ResolvedBindingAction,
    value: &crucible_engine::model::SignalValue,
) -> Result<i64, SchedulerError> {
    match value {
        crucible_engine::model::SignalValue::I64(value) => Ok(*value),
        crucible_engine::model::SignalValue::U64(value)
        | crucible_engine::model::SignalValue::DurationNanos(value)
        | crucible_engine::model::SignalValue::RatePerSecond(value) => i64::try_from(*value)
            .map_err(|_error| {
                network_effect_application_error(action, "network lookup input exceeds i64")
            }),
        crucible_engine::model::SignalValue::ProbabilityMillionths(value) => Ok(i64::from(*value)),
        crucible_engine::model::SignalValue::Bool(_)
        | crucible_engine::model::SignalValue::Ratio(_)
        | crucible_engine::model::SignalValue::Enum { .. }
        | crucible_engine::model::SignalValue::Event { .. }
        | crucible_engine::model::SignalValue::Vector2(_)
        | crucible_engine::model::SignalValue::Vector3(_)
        | crucible_engine::model::SignalValue::Bytes(_) => Err(network_effect_application_error(
            action,
            "network lookup input is not an integer scalar",
        )),
    }
}

pub(in super::super) fn network_policy_lookup(
    topology: &crucible_engine::model::WorldFaultTopology,
    reference: &FaultObjectId,
    input: i64,
) -> Result<i64, SchedulerError> {
    let declaration = topology.network_policy_artifact(reference).ok_or_else(|| {
        SchedulerError::BoundaryViolation {
            message: format!("network policy `{reference}` disappeared after admission"),
        }
    })?;
    let crucible_engine::model::NetworkPolicyArtifactKind::IntegerLookup(table) =
        &declaration.artifact
    else {
        return Err(SchedulerError::BoundaryViolation {
            message: format!(
                "network policy `{reference}` changed from integer_lookup after admission"
            ),
        });
    };
    lookup_network_integer_table(table, input, reference.as_str())
}

pub(in super::super) fn lookup_network_integer_table(
    table: &crucible_engine::model::NetworkPolicyIntegerTable,
    input: i64,
    context: &str,
) -> Result<i64, SchedulerError> {
    let insertion = table.points.partition_point(|point| point.input <= input);
    if insertion == 0 {
        return match table.outside {
            crucible_engine::model::NetworkPolicyOutsideRange::Clamp => Ok(table.points[0].output),
            crucible_engine::model::NetworkPolicyOutsideRange::TypedError => {
                Err(SchedulerError::BoundaryViolation {
                    message: format!(
                        "network policy `{context}` input {input} precedes its domain"
                    ),
                })
            }
        };
    }
    let lower = table.points[insertion - 1];
    let Some(upper) = table.points.get(insertion).copied() else {
        if input == lower.input
            || table.outside == crucible_engine::model::NetworkPolicyOutsideRange::Clamp
        {
            return Ok(lower.output);
        }
        return Err(SchedulerError::BoundaryViolation {
            message: format!("network policy `{context}` input {input} follows its domain"),
        });
    };
    match table.interpolation {
        crucible_engine::model::NetworkPolicyInterpolation::Step => Ok(lower.output),
        crucible_engine::model::NetworkPolicyInterpolation::LinearTiesToEven => {
            interpolate_network_policy(lower, upper, input).ok_or_else(|| {
                SchedulerError::BoundaryViolation {
                    message: format!("network policy `{context}` interpolation overflowed"),
                }
            })
        }
    }
}

pub(in super::super) fn interpolate_network_policy(
    lower: crucible_engine::model::NetworkPolicyIntegerPoint,
    upper: crucible_engine::model::NetworkPolicyIntegerPoint,
    input: i64,
) -> Option<i64> {
    let width = i128::from(upper.input).checked_sub(i128::from(lower.input))?;
    let offset = i128::from(input).checked_sub(i128::from(lower.input))?;
    let delta = i128::from(upper.output).checked_sub(i128::from(lower.output))?;
    let numerator = delta.checked_mul(offset)?;
    let quotient = numerator.div_euclid(width);
    let remainder = numerator.rem_euclid(width);
    let doubled = remainder.checked_mul(2)?;
    let increment = doubled > width || (doubled == width && quotient.rem_euclid(2) == 1);
    let interpolated = i128::from(lower.output)
        .checked_add(quotient)?
        .checked_add(i128::from(increment))?;
    i64::try_from(interpolated).ok()
}

pub(in super::super) fn network_byte_template<'a>(
    topology: &'a crucible_engine::model::WorldFaultTopology,
    reference: &FaultObjectId,
    action: &ResolvedBindingAction,
) -> Result<&'a [u8], SchedulerError> {
    let declaration = topology.network_policy_artifact(reference).ok_or_else(|| {
        network_effect_application_error(action, "network byte template disappeared")
    })?;
    let crucible_engine::model::NetworkPolicyArtifactKind::ByteTemplate { bytes } =
        &declaration.artifact
    else {
        return Err(network_effect_application_error(
            action,
            "network byte template changed type after admission",
        ));
    };
    Ok(bytes)
}

pub(in super::super) fn apply_network_field_mutation(
    payload: &mut [u8],
    topology: &crucible_engine::model::WorldFaultTopology,
    selector: &FaultObjectId,
    replacement: &FaultObjectId,
    action: &ResolvedBindingAction,
) -> Result<(), SchedulerError> {
    let declaration = topology.network_policy_artifact(selector).ok_or_else(|| {
        network_effect_application_error(action, "network field selector disappeared")
    })?;
    let crucible_engine::model::NetworkPolicyArtifactKind::PacketSelector { matches } =
        &declaration.artifact
    else {
        return Err(network_effect_application_error(
            action,
            "network field selector changed type after admission",
        ));
    };
    let replacement = network_byte_template(topology, replacement, action)?;
    let mut selected = Vec::new();
    for predicate in matches {
        let start = usize::try_from(predicate.offset_bytes).map_err(|_error| {
            network_effect_application_error(action, "field selector offset exceeds host width")
        })?;
        let end = start.checked_add(predicate.value.len()).ok_or_else(|| {
            network_effect_application_error(action, "field selector range overflowed")
        })?;
        let bytes = payload.get(start..end).ok_or_else(|| {
            network_effect_application_error(action, "field selector is outside the frame")
        })?;
        if !bytes
            .iter()
            .zip(&predicate.value)
            .zip(&predicate.mask)
            .all(|((actual, expected), mask)| actual & mask == expected & mask)
        {
            return Ok(());
        }
        selected.push((start, end));
    }
    let selected_length = selected.iter().try_fold(0_usize, |total, (start, end)| {
        total.checked_add(end - start)
    });
    if selected_length != Some(replacement.len()) {
        return Err(network_effect_application_error(
            action,
            "field replacement length does not match selected bytes",
        ));
    }
    let mut cursor = 0;
    for (start, end) in selected {
        let length = end - start;
        payload[start..end].copy_from_slice(&replacement[cursor..cursor + length]);
        cursor += length;
    }
    Ok(())
}

pub(in super::super) fn network_packet_selector_matches(
    payload: &[u8],
    topology: &crucible_engine::model::WorldFaultTopology,
    selector: &FaultObjectId,
    action: &ResolvedBindingAction,
) -> Result<bool, SchedulerError> {
    let declaration = topology.network_policy_artifact(selector).ok_or_else(|| {
        network_effect_application_error(action, "network packet selector disappeared")
    })?;
    let crucible_engine::model::NetworkPolicyArtifactKind::PacketSelector { matches } =
        &declaration.artifact
    else {
        return Err(network_effect_application_error(
            action,
            "network packet selector changed type after admission",
        ));
    };
    for predicate in matches {
        let start = usize::try_from(predicate.offset_bytes).map_err(|_error| {
            network_effect_application_error(action, "packet selector offset exceeds host width")
        })?;
        let Some(end) = start.checked_add(predicate.value.len()) else {
            return Err(network_effect_application_error(
                action,
                "packet selector range overflowed",
            ));
        };
        let Some(bytes) = payload.get(start..end) else {
            return Ok(false);
        };
        if !bytes
            .iter()
            .zip(&predicate.value)
            .zip(&predicate.mask)
            .all(|((actual, expected), mask)| actual & mask == expected & mask)
        {
            return Ok(false);
        }
    }
    Ok(true)
}
