//! Deterministic scalar, vector, lookup, and sliding-window signal operators.

use super::*;

pub(in crate::model::fault_signal::evaluator) fn evaluate_simple(
    node: &SignalNode,
    operator: PureSignalOperator,
    overflow: SignalOverflow,
    inputs: &[EvaluatedSignal],
    history: Option<&VecDeque<HistoryEntry>>,
) -> Result<EvaluatedSignal, SignalEvaluationError> {
    if inputs
        .iter()
        .any(|input| input == &EvaluatedSignal::Inactive)
    {
        return Ok(EvaluatedSignal::Inactive);
    }
    let values = inputs
        .iter()
        .map(EvaluatedSignal::value)
        .collect::<Result<Vec<_>, _>>()?;
    let value = match operator {
        PureSignalOperator::Add => {
            let mut result = values[0].clone();
            for value in values.iter().skip(1) {
                result = arithmetic_values(&result, value, false, overflow)?;
            }
            result
        }
        PureSignalOperator::Subtract => arithmetic_values(values[0], values[1], true, overflow)?,
        PureSignalOperator::Absolute => absolute_value(values[0], overflow)?,
        PureSignalOperator::Negate => negate_value(values[0], overflow)?,
        PureSignalOperator::Min => {
            let mut result = values[0];
            for value in values.iter().skip(1) {
                if compare_numeric(value, result)?.is_lt() {
                    result = value;
                }
            }
            result.clone()
        }
        PureSignalOperator::Max => {
            let mut result = values[0];
            for value in values.iter().skip(1) {
                if compare_numeric(value, result)?.is_gt() {
                    result = value;
                }
            }
            result.clone()
        }
        PureSignalOperator::Equal => {
            SignalValue::Bool(compare_numeric(values[0], values[1])?.is_eq())
        }
        PureSignalOperator::NotEqual => {
            SignalValue::Bool(!compare_numeric(values[0], values[1])?.is_eq())
        }
        PureSignalOperator::Less => {
            SignalValue::Bool(compare_numeric(values[0], values[1])?.is_lt())
        }
        PureSignalOperator::LessEqual => {
            SignalValue::Bool(!compare_numeric(values[0], values[1])?.is_gt())
        }
        PureSignalOperator::Greater => {
            SignalValue::Bool(compare_numeric(values[0], values[1])?.is_gt())
        }
        PureSignalOperator::GreaterEqual => {
            SignalValue::Bool(!compare_numeric(values[0], values[1])?.is_lt())
        }
        PureSignalOperator::All => SignalValue::Bool(
            values
                .iter()
                .map(|value| bool_value(value))
                .collect::<Result<Vec<_>, _>>()?
                .into_iter()
                .all(|value| value),
        ),
        PureSignalOperator::Any => SignalValue::Bool(
            values
                .iter()
                .map(|value| bool_value(value))
                .collect::<Result<Vec<_>, _>>()?
                .into_iter()
                .any(|value| value),
        ),
        PureSignalOperator::Not => SignalValue::Bool(!bool_value(values[0])?),
        PureSignalOperator::Select => {
            if bool_value(values[0])? {
                values[1].clone()
            } else {
                values[2].clone()
            }
        }
        PureSignalOperator::EdgeRising | PureSignalOperator::EdgeFalling => {
            let current = bool_value(values[0])?;
            let previous = history
                .and_then(|history| history.back())
                .and_then(|entry| match &entry.output {
                    EvaluatedSignal::Value(SignalValue::Bool(value)) => Some(*value),
                    _ => None,
                })
                .unwrap_or(current);
            let edge = if operator == PureSignalOperator::EdgeRising {
                !previous && current
            } else {
                previous && !current
            };
            if !edge {
                return Ok(EvaluatedSignal::Inactive);
            }
            let SignalValueType::Event(schema) = &node.output.value_type else {
                return Err(SignalEvaluationError::TypeMismatch);
            };
            SignalValue::Event {
                schema: schema.clone(),
                payload: Vec::new(),
            }
        }
        _ => return Err(SignalEvaluationError::InvalidOperator),
    };
    Ok(EvaluatedSignal::Value(value))
}

pub(in crate::model::fault_signal) fn bool_value(
    value: &SignalValue,
) -> Result<bool, SignalEvaluationError> {
    match value {
        SignalValue::Bool(value) => Ok(*value),
        _ => Err(SignalEvaluationError::TypeMismatch),
    }
}

pub(in crate::model::fault_signal) fn arithmetic_values(
    left: &SignalValue,
    right: &SignalValue,
    subtract: bool,
    overflow: SignalOverflow,
) -> Result<SignalValue, SignalEvaluationError> {
    match (left, right) {
        (SignalValue::I64(left), SignalValue::I64(right)) => {
            let value = if subtract {
                i128::from(*left) - i128::from(*right)
            } else {
                i128::from(*left) + i128::from(*right)
            };
            Ok(SignalValue::I64(narrow_i64(value, overflow)?))
        }
        (SignalValue::U64(left), SignalValue::U64(right)) => {
            let value = if subtract {
                i128::from(*left) - i128::from(*right)
            } else {
                i128::from(*left) + i128::from(*right)
            };
            Ok(SignalValue::U64(narrow_u64(value, overflow)?))
        }
        (SignalValue::DurationNanos(left), SignalValue::DurationNanos(right)) => {
            let value = if subtract {
                i128::from(*left) - i128::from(*right)
            } else {
                i128::from(*left) + i128::from(*right)
            };
            Ok(SignalValue::DurationNanos(narrow_u64(value, overflow)?))
        }
        (SignalValue::RatePerSecond(left), SignalValue::RatePerSecond(right)) => {
            let value = if subtract {
                i128::from(*left) - i128::from(*right)
            } else {
                i128::from(*left) + i128::from(*right)
            };
            Ok(SignalValue::RatePerSecond(narrow_u64(value, overflow)?))
        }
        (SignalValue::ProbabilityMillionths(left), SignalValue::ProbabilityMillionths(right)) => {
            let value = if subtract {
                i128::from(*left) - i128::from(*right)
            } else {
                i128::from(*left) + i128::from(*right)
            };
            let maximum = 1_000_000_i128;
            let value = match overflow {
                SignalOverflow::Error if !(0..=maximum).contains(&value) => {
                    return Err(SignalEvaluationError::ArithmeticOverflow);
                }
                SignalOverflow::Saturate => value.clamp(0, maximum),
                SignalOverflow::Error => value,
            };
            Ok(SignalValue::ProbabilityMillionths(
                u32::try_from(value).map_err(|_| SignalEvaluationError::ArithmeticOverflow)?,
            ))
        }
        (SignalValue::Ratio(left), SignalValue::Ratio(right)) => {
            let left_denominator = i128::from(left.denominator());
            let right_denominator = i128::from(right.denominator());
            let left_scaled = i128::from(left.numerator())
                .checked_mul(right_denominator)
                .ok_or(SignalEvaluationError::ArithmeticOverflow)?;
            let right_scaled = i128::from(right.numerator())
                .checked_mul(left_denominator)
                .ok_or(SignalEvaluationError::ArithmeticOverflow)?;
            let numerator = if subtract {
                left_scaled.checked_sub(right_scaled)
            } else {
                left_scaled.checked_add(right_scaled)
            }
            .ok_or(SignalEvaluationError::ArithmeticOverflow)?;
            let denominator = left
                .denominator()
                .checked_mul(right.denominator())
                .ok_or(SignalEvaluationError::ArithmeticOverflow)?;
            Ok(SignalValue::Ratio(ratio_from_i128(
                numerator,
                denominator,
                overflow,
            )?))
        }
        (SignalValue::Vector2(left), SignalValue::Vector2(right)) => Ok(SignalValue::Vector2(
            vector_arithmetic(left, right, subtract, overflow)?,
        )),
        (SignalValue::Vector3(left), SignalValue::Vector3(right)) => Ok(SignalValue::Vector3(
            vector_arithmetic(left, right, subtract, overflow)?,
        )),
        _ => Err(SignalEvaluationError::TypeMismatch),
    }
}

pub(in crate::model::fault_signal) fn vector_arithmetic(
    left: &[SignalValue],
    right: &[SignalValue],
    subtract: bool,
    overflow: SignalOverflow,
) -> Result<Vec<SignalValue>, SignalEvaluationError> {
    if left.len() != right.len() {
        return Err(SignalEvaluationError::TypeMismatch);
    }
    left.iter()
        .zip(right)
        .map(|(left, right)| arithmetic_values(left, right, subtract, overflow))
        .collect()
}

pub(in crate::model::fault_signal) fn absolute_value(
    value: &SignalValue,
    overflow: SignalOverflow,
) -> Result<SignalValue, SignalEvaluationError> {
    match value {
        SignalValue::I64(value) => Ok(SignalValue::I64(match value.checked_abs() {
            Some(value) => value,
            None if overflow == SignalOverflow::Saturate => i64::MAX,
            None => return Err(SignalEvaluationError::ArithmeticOverflow),
        })),
        SignalValue::Ratio(value) => Ok(SignalValue::Ratio(
            ExactRatio::new(
                match value.numerator().checked_abs() {
                    Some(value) => value,
                    None if overflow == SignalOverflow::Saturate => i64::MAX,
                    None => return Err(SignalEvaluationError::ArithmeticOverflow),
                },
                value.denominator(),
            )
            .map_err(SignalEvaluationError::Program)?,
        )),
        _ => Ok(value.clone()),
    }
}

pub(in crate::model::fault_signal) fn negate_value(
    value: &SignalValue,
    overflow: SignalOverflow,
) -> Result<SignalValue, SignalEvaluationError> {
    match value {
        SignalValue::I64(value) => Ok(SignalValue::I64(match value.checked_neg() {
            Some(value) => value,
            None if overflow == SignalOverflow::Saturate => i64::MAX,
            None => return Err(SignalEvaluationError::ArithmeticOverflow),
        })),
        SignalValue::Ratio(value) => Ok(SignalValue::Ratio(
            ExactRatio::new(
                match value.numerator().checked_neg() {
                    Some(value) => value,
                    None if overflow == SignalOverflow::Saturate => i64::MAX,
                    None => return Err(SignalEvaluationError::ArithmeticOverflow),
                },
                value.denominator(),
            )
            .map_err(SignalEvaluationError::Program)?,
        )),
        _ => Err(SignalEvaluationError::TypeMismatch),
    }
}

pub(in crate::model::fault_signal) fn compare_numeric(
    left: &SignalValue,
    right: &SignalValue,
) -> Result<std::cmp::Ordering, SignalEvaluationError> {
    let (left_numerator, left_denominator) = numeric_fraction(left)?;
    let (right_numerator, right_denominator) = numeric_fraction(right)?;
    let left = left_numerator
        .checked_mul(
            i128::try_from(right_denominator)
                .map_err(|_| SignalEvaluationError::ArithmeticOverflow)?,
        )
        .ok_or(SignalEvaluationError::ArithmeticOverflow)?;
    let right = right_numerator
        .checked_mul(
            i128::try_from(left_denominator)
                .map_err(|_| SignalEvaluationError::ArithmeticOverflow)?,
        )
        .ok_or(SignalEvaluationError::ArithmeticOverflow)?;
    Ok(left.cmp(&right))
}

pub(in crate::model::fault_signal) fn numeric_fraction(
    value: &SignalValue,
) -> Result<(i128, u128), SignalEvaluationError> {
    match value {
        SignalValue::I64(value) => Ok((i128::from(*value), 1)),
        SignalValue::U64(value)
        | SignalValue::DurationNanos(value)
        | SignalValue::RatePerSecond(value) => Ok((i128::from(*value), 1)),
        SignalValue::ProbabilityMillionths(value) => Ok((i128::from(*value), 1)),
        SignalValue::Ratio(value) => Ok((
            i128::from(value.numerator()),
            u128::from(value.denominator()),
        )),
        _ => Err(SignalEvaluationError::TypeMismatch),
    }
}

pub(in crate::model::fault_signal) fn scale_value(
    value: &SignalValue,
    ratio: ExactRatio,
    offset: ExactRatio,
    rounding: SignalRounding,
    overflow: SignalOverflow,
) -> Result<SignalValue, SignalEvaluationError> {
    match value {
        SignalValue::Vector2(values) => Ok(SignalValue::Vector2(
            values
                .iter()
                .map(|value| scale_value(value, ratio, offset, rounding, overflow))
                .collect::<Result<Vec<_>, _>>()?,
        )),
        SignalValue::Vector3(values) => Ok(SignalValue::Vector3(
            values
                .iter()
                .map(|value| scale_value(value, ratio, offset, rounding, overflow))
                .collect::<Result<Vec<_>, _>>()?,
        )),
        _ => {
            let (numerator, denominator) = numeric_fraction(value)?;
            let scaled_numerator = numerator
                .checked_mul(i128::from(ratio.numerator()))
                .and_then(|value| value.checked_mul(i128::from(offset.denominator())))
                .ok_or(SignalEvaluationError::ArithmeticOverflow)?;
            let offset_numerator = i128::from(offset.numerator())
                .checked_mul(
                    i128::try_from(denominator)
                        .map_err(|_| SignalEvaluationError::ArithmeticOverflow)?,
                )
                .and_then(|value| value.checked_mul(i128::from(ratio.denominator())))
                .ok_or(SignalEvaluationError::ArithmeticOverflow)?;
            let result_numerator = scaled_numerator
                .checked_add(offset_numerator)
                .ok_or(SignalEvaluationError::ArithmeticOverflow)?;
            let result_denominator = denominator
                .checked_mul(u128::from(ratio.denominator()))
                .and_then(|value| value.checked_mul(u128::from(offset.denominator())))
                .ok_or(SignalEvaluationError::ArithmeticOverflow)?;
            value_from_fraction(
                value,
                result_numerator,
                result_denominator,
                rounding,
                overflow,
            )
        }
    }
}

pub(in crate::model::fault_signal) fn interpolate_value(
    start: &SignalValue,
    end: &SignalValue,
    elapsed: u64,
    width: u64,
    rounding: SignalRounding,
    overflow: SignalOverflow,
) -> Result<SignalValue, SignalEvaluationError> {
    if width == 0 || elapsed > width {
        return Err(SignalEvaluationError::InvalidPeriod);
    }
    let difference = arithmetic_values(end, start, true, overflow)?;
    let divisor = gcd_u64(elapsed, width);
    let scaled = scale_value(
        &difference,
        ExactRatio::new(
            i64::try_from(elapsed / divisor)
                .map_err(|_| SignalEvaluationError::ArithmeticOverflow)?,
            width / divisor,
        )
        .map_err(SignalEvaluationError::Program)?,
        ExactRatio::new(0, 1).map_err(SignalEvaluationError::Program)?,
        rounding,
        overflow,
    )?;
    arithmetic_values(start, &scaled, false, overflow)
}

pub(in crate::model::fault_signal) fn gcd_u64(mut left: u64, mut right: u64) -> u64 {
    while right != 0 {
        let remainder = left % right;
        left = right;
        right = remainder;
    }
    left.max(1)
}

pub(in crate::model::fault_signal) fn value_from_fraction(
    exemplar: &SignalValue,
    numerator: i128,
    denominator: u128,
    rounding: SignalRounding,
    overflow: SignalOverflow,
) -> Result<SignalValue, SignalEvaluationError> {
    if denominator == 0 {
        return Err(SignalEvaluationError::DivisionByZero);
    }
    if matches!(exemplar, SignalValue::Ratio(_)) {
        let denominator =
            u64::try_from(denominator).map_err(|_| SignalEvaluationError::ArithmeticOverflow)?;
        return Ok(SignalValue::Ratio(ratio_from_i128(
            numerator,
            denominator,
            overflow,
        )?));
    }
    let rounded = round_signed(numerator, denominator, rounding)?;
    match exemplar {
        SignalValue::I64(_) => Ok(SignalValue::I64(narrow_i64(rounded, overflow)?)),
        SignalValue::U64(_) => Ok(SignalValue::U64(narrow_u64(rounded, overflow)?)),
        SignalValue::DurationNanos(_) => {
            Ok(SignalValue::DurationNanos(narrow_u64(rounded, overflow)?))
        }
        SignalValue::RatePerSecond(_) => {
            Ok(SignalValue::RatePerSecond(narrow_u64(rounded, overflow)?))
        }
        SignalValue::ProbabilityMillionths(_) => {
            let value = match overflow {
                SignalOverflow::Saturate => rounded.clamp(0, 1_000_000),
                SignalOverflow::Error if !(0..=1_000_000).contains(&rounded) => {
                    return Err(SignalEvaluationError::ArithmeticOverflow);
                }
                SignalOverflow::Error => rounded,
            };
            Ok(SignalValue::ProbabilityMillionths(
                u32::try_from(value).map_err(|_| SignalEvaluationError::ArithmeticOverflow)?,
            ))
        }
        _ => Err(SignalEvaluationError::TypeMismatch),
    }
}

pub(in crate::model::fault_signal) fn round_signed(
    numerator: i128,
    denominator: u128,
    rounding: SignalRounding,
) -> Result<i128, SignalEvaluationError> {
    let denominator =
        i128::try_from(denominator).map_err(|_| SignalEvaluationError::ArithmeticOverflow)?;
    let quotient = numerator / denominator;
    let remainder = numerator % denominator;
    if remainder == 0 {
        return Ok(quotient);
    }
    let direction = if numerator < 0 { -1 } else { 1 };
    let increment = match rounding {
        SignalRounding::TowardZero => 0,
        SignalRounding::AwayFromZero => direction,
        SignalRounding::Floor if numerator < 0 => -1,
        SignalRounding::Floor => 0,
        SignalRounding::Ceiling if numerator > 0 => 1,
        SignalRounding::Ceiling => 0,
        SignalRounding::NearestTiesToEven => {
            let doubled = remainder
                .unsigned_abs()
                .checked_mul(2)
                .ok_or(SignalEvaluationError::ArithmeticOverflow)?;
            let denominator = u128::try_from(denominator)
                .map_err(|_| SignalEvaluationError::ArithmeticOverflow)?;
            if doubled > denominator || (doubled == denominator && quotient % 2 != 0) {
                direction
            } else {
                0
            }
        }
    };
    quotient
        .checked_add(increment)
        .ok_or(SignalEvaluationError::ArithmeticOverflow)
}

fn gcd_u128(mut left: u128, mut right: u128) -> u128 {
    while right != 0 {
        let remainder = left % right;
        left = right;
        right = remainder;
    }
    left
}

pub(in crate::model::fault_signal) fn ratio_from_i128(
    numerator: i128,
    denominator: u64,
    overflow: SignalOverflow,
) -> Result<ExactRatio, SignalEvaluationError> {
    if denominator == 0 {
        return Err(SignalEvaluationError::DivisionByZero);
    }
    // Reduce to lowest terms before `ExactRatio::new` so exact rational arithmetic
    // never rejects valid unreduced sums/products (e.g., 3/2 + 1/4 = 14/8 -> 7/4).
    let divisor = gcd_u128(numerator.unsigned_abs(), u128::from(denominator));
    let divisor_i128 =
        i128::try_from(divisor).map_err(|_| SignalEvaluationError::ArithmeticOverflow)?;
    let reduced_num = numerator / divisor_i128;
    let reduced_den = u64::try_from(u128::from(denominator) / divisor)
        .map_err(|_| SignalEvaluationError::ArithmeticOverflow)?;
    let (numerator, denominator) = match i64::try_from(reduced_num) {
        Ok(value) => (value, reduced_den),
        Err(_) if overflow == SignalOverflow::Saturate && reduced_num < 0 => (i64::MIN, 1),
        Err(_) if overflow == SignalOverflow::Saturate => (i64::MAX, 1),
        Err(_) => return Err(SignalEvaluationError::ArithmeticOverflow),
    };
    ExactRatio::new(numerator, denominator).map_err(SignalEvaluationError::Program)
}

pub(in crate::model::fault_signal) fn narrow_i64(
    value: i128,
    overflow: SignalOverflow,
) -> Result<i64, SignalEvaluationError> {
    match i64::try_from(value) {
        Ok(value) => Ok(value),
        Err(_) if overflow == SignalOverflow::Saturate && value < 0 => Ok(i64::MIN),
        Err(_) if overflow == SignalOverflow::Saturate => Ok(i64::MAX),
        Err(_) => Err(SignalEvaluationError::ArithmeticOverflow),
    }
}

pub(in crate::model::fault_signal) fn narrow_u64(
    value: i128,
    overflow: SignalOverflow,
) -> Result<u64, SignalEvaluationError> {
    match u64::try_from(value) {
        Ok(value) => Ok(value),
        Err(_) if overflow == SignalOverflow::Saturate && value < 0 => Ok(0),
        Err(_) if overflow == SignalOverflow::Saturate => Ok(u64::MAX),
        Err(_) => Err(SignalEvaluationError::ArithmeticOverflow),
    }
}

pub(in crate::model::fault_signal) fn evaluate_lookup_step(
    input: &SignalValue,
    points: &[(SignalValue, SignalValue)],
    before: &SignalBoundaryBehavior,
    after: &SignalBoundaryBehavior,
) -> Result<EvaluatedSignal, SignalEvaluationError> {
    if compare_numeric(input, &points[0].0)?.is_lt() {
        return evaluate_boundary(before, Some(&points[0].1), None);
    }
    if compare_numeric(input, &points[points.len() - 1].0)?.is_gt() {
        return evaluate_boundary(after, Some(&points[points.len() - 1].1), None);
    }
    let mut selected = &points[0].1;
    for (key, output) in points {
        if compare_numeric(key, input)?.is_gt() {
            break;
        }
        selected = output;
    }
    Ok(EvaluatedSignal::Value(selected.clone()))
}

pub(in crate::model::fault_signal) fn evaluate_piecewise_linear(
    input: &SignalValue,
    points: &[(SignalValue, SignalValue)],
    rounding: SignalRounding,
    overflow: SignalOverflow,
) -> Result<EvaluatedSignal, SignalEvaluationError> {
    if !compare_numeric(input, &points[0].0)?.is_gt() {
        return Ok(EvaluatedSignal::Value(points[0].1.clone()));
    }
    if !compare_numeric(input, &points[points.len() - 1].0)?.is_lt() {
        return Ok(EvaluatedSignal::Value(points[points.len() - 1].1.clone()));
    }
    let upper = points.partition_point(|(key, _)| {
        !compare_numeric(key, input).is_ok_and(std::cmp::Ordering::is_gt)
    });
    let (lower_key, lower_value) = &points[upper - 1];
    let (upper_key, upper_value) = &points[upper];
    let (input_numerator, input_denominator) = numeric_fraction(input)?;
    let (lower_numerator, lower_denominator) = numeric_fraction(lower_key)?;
    let (upper_numerator, upper_denominator) = numeric_fraction(upper_key)?;
    let position_numerator = input_numerator
        .checked_mul(
            i128::try_from(lower_denominator)
                .map_err(|_| SignalEvaluationError::ArithmeticOverflow)?,
        )
        .and_then(|value| {
            lower_numerator
                .checked_mul(i128::try_from(input_denominator).ok()?)
                .and_then(|lower| value.checked_sub(lower))
        })
        .ok_or(SignalEvaluationError::ArithmeticOverflow)?;
    let position_denominator = input_denominator
        .checked_mul(lower_denominator)
        .ok_or(SignalEvaluationError::ArithmeticOverflow)?;
    let span_numerator = upper_numerator
        .checked_mul(
            i128::try_from(lower_denominator)
                .map_err(|_| SignalEvaluationError::ArithmeticOverflow)?,
        )
        .and_then(|value| {
            lower_numerator
                .checked_mul(i128::try_from(upper_denominator).ok()?)
                .and_then(|lower| value.checked_sub(lower))
        })
        .ok_or(SignalEvaluationError::ArithmeticOverflow)?;
    let span_denominator = upper_denominator
        .checked_mul(lower_denominator)
        .ok_or(SignalEvaluationError::ArithmeticOverflow)?;
    if position_numerator < 0 || span_numerator <= 0 {
        return Err(SignalEvaluationError::ArithmeticOverflow);
    }
    let numerator = u128::try_from(position_numerator)
        .map_err(|_| SignalEvaluationError::ArithmeticOverflow)?
        .checked_mul(span_denominator)
        .ok_or(SignalEvaluationError::ArithmeticOverflow)?;
    let denominator = position_denominator
        .checked_mul(
            u128::try_from(span_numerator)
                .map_err(|_| SignalEvaluationError::ArithmeticOverflow)?,
        )
        .ok_or(SignalEvaluationError::ArithmeticOverflow)?;
    let difference = arithmetic_values(upper_value, lower_value, true, overflow)?;
    let scaled = scale_value_fraction(&difference, numerator, denominator, rounding, overflow)?;
    Ok(EvaluatedSignal::Value(arithmetic_values(
        lower_value,
        &scaled,
        false,
        overflow,
    )?))
}

pub(in crate::model::fault_signal) fn scale_value_fraction(
    value: &SignalValue,
    numerator: u128,
    denominator: u128,
    rounding: SignalRounding,
    overflow: SignalOverflow,
) -> Result<SignalValue, SignalEvaluationError> {
    match value {
        SignalValue::Vector2(values) => Ok(SignalValue::Vector2(
            values
                .iter()
                .map(|value| {
                    scale_value_fraction(value, numerator, denominator, rounding, overflow)
                })
                .collect::<Result<Vec<_>, _>>()?,
        )),
        SignalValue::Vector3(values) => Ok(SignalValue::Vector3(
            values
                .iter()
                .map(|value| {
                    scale_value_fraction(value, numerator, denominator, rounding, overflow)
                })
                .collect::<Result<Vec<_>, _>>()?,
        )),
        _ => {
            let (value_numerator, value_denominator) = numeric_fraction(value)?;
            let numerator = value_numerator
                .checked_mul(
                    i128::try_from(numerator)
                        .map_err(|_| SignalEvaluationError::ArithmeticOverflow)?,
                )
                .ok_or(SignalEvaluationError::ArithmeticOverflow)?;
            let denominator = value_denominator
                .checked_mul(denominator)
                .ok_or(SignalEvaluationError::ArithmeticOverflow)?;
            value_from_fraction(value, numerator, denominator, rounding, overflow)
        }
    }
}

pub(in crate::model::fault_signal::evaluator) fn history_at(
    history: Option<&VecDeque<HistoryEntry>>,
    target: &SignalCoordinate,
    same_coordinate_sequence: u64,
) -> Result<EvaluatedSignal, SignalEvaluationError> {
    history
        .and_then(|history| {
            history.iter().rev().find(|entry| {
                (&entry.coordinate, entry.same_coordinate_sequence)
                    <= (target, same_coordinate_sequence)
            })
        })
        .map(|entry| entry.output.clone())
        .ok_or(SignalEvaluationError::HistoryUnavailable)
}

pub(in crate::model::fault_signal::evaluator) struct WindowEvaluation<'a> {
    pub(in crate::model::fault_signal::evaluator) operator: PureSignalOperator,
    pub(in crate::model::fault_signal::evaluator) window: u64,
    pub(in crate::model::fault_signal::evaluator) retained_samples: usize,
    pub(in crate::model::fault_signal::evaluator) rounding: SignalRounding,
    pub(in crate::model::fault_signal::evaluator) overflow: SignalOverflow,
    pub(in crate::model::fault_signal::evaluator) coordinate: &'a SignalCoordinate,
    pub(in crate::model::fault_signal::evaluator) same_coordinate_sequence: u64,
    pub(in crate::model::fault_signal::evaluator) history: Option<&'a VecDeque<HistoryEntry>>,
    pub(in crate::model::fault_signal::evaluator) current: &'a EvaluatedSignal,
}

pub(in crate::model::fault_signal::evaluator) fn evaluate_window(
    input: WindowEvaluation<'_>,
) -> Result<EvaluatedSignal, SignalEvaluationError> {
    let WindowEvaluation {
        operator,
        window,
        retained_samples,
        rounding,
        overflow,
        coordinate,
        same_coordinate_sequence,
        history,
        current,
    } = input;
    let start = subtract_coordinate(coordinate, window)?;
    let mut values = history
        .into_iter()
        .flat_map(|history| history.iter())
        .filter(|entry| {
            entry.coordinate >= start
                && (&entry.coordinate, entry.same_coordinate_sequence)
                    < (coordinate, same_coordinate_sequence)
        })
        .filter_map(|entry| match &entry.output {
            EvaluatedSignal::Value(value) => Some(value.clone()),
            EvaluatedSignal::Inactive => None,
        })
        .collect::<Vec<_>>();
    if let EvaluatedSignal::Value(value) = current {
        values.push(value.clone());
    }
    if values.len() > retained_samples {
        values.drain(..values.len() - retained_samples);
    }
    if values.is_empty() {
        return Err(SignalEvaluationError::HistoryUnavailable);
    }
    let mut aggregate = values[0].clone();
    match operator {
        PureSignalOperator::WindowMin => {
            for value in values.iter().skip(1) {
                if compare_numeric(value, &aggregate)?.is_lt() {
                    aggregate = value.clone();
                }
            }
        }
        PureSignalOperator::WindowMax => {
            for value in values.iter().skip(1) {
                if compare_numeric(value, &aggregate)?.is_gt() {
                    aggregate = value.clone();
                }
            }
        }
        PureSignalOperator::WindowMean => {
            for value in values.iter().skip(1) {
                aggregate = arithmetic_values(&aggregate, value, false, overflow)?;
            }
            aggregate = scale_value_fraction(
                &aggregate,
                1,
                u128::try_from(values.len())
                    .map_err(|_| SignalEvaluationError::ArithmeticOverflow)?,
                rounding,
                overflow,
            )?;
        }
        _ => return Err(SignalEvaluationError::InvalidOperator),
    }
    Ok(EvaluatedSignal::Value(aggregate))
}
