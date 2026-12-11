//! Source, pure, and stateful signal operator evaluation on [`SignalEvaluator`].

use super::*;

impl<'a> SignalEvaluator<'a> {
    pub(super) fn evaluate_source(
        &self,
        node: &SignalNode,
        source: &SignalSourceSpecification,
        request: &SignalEvaluationRequest,
        inputs: &[EvaluatedSignal],
    ) -> Result<EvaluatedSignal, SignalEvaluationError> {
        match source {
            SignalSourceSpecification::Step { points, before } => {
                evaluate_step(points, before, &request.coordinate)
            }
            SignalSourceSpecification::Pulse {
                start,
                duration,
                inactive,
                active,
            } => {
                let coordinate = match coordinate_offset(start, &request.coordinate) {
                    Ok(coordinate) => coordinate,
                    // The inactive value covers both sides of the pulse. Keep
                    // incompatible coordinate identities as typed errors.
                    Err(SignalEvaluationError::CoordinateBeforeEpoch) => {
                        return Ok(EvaluatedSignal::Value(inactive.clone()));
                    }
                    Err(error) => return Err(error),
                };
                Ok(EvaluatedSignal::Value(if coordinate < *duration {
                    active.clone()
                } else {
                    inactive.clone()
                }))
            }
            SignalSourceSpecification::PeriodicPulse {
                epoch,
                period,
                width,
                phase,
                inactive,
                active,
            } => {
                let coordinate = coordinate_offset(epoch, &request.coordinate)?;
                let position = coordinate
                    .checked_add(*phase)
                    .ok_or(SignalEvaluationError::ArithmeticOverflow)?
                    % period;
                Ok(EvaluatedSignal::Value(if position < *width {
                    active.clone()
                } else {
                    inactive.clone()
                }))
            }
            SignalSourceSpecification::Ramp {
                start,
                end,
                start_value,
                end_value,
                rounding,
            } => evaluate_ramp(
                RampParameters {
                    start,
                    end,
                    start_value,
                    end_value,
                    rounding: *rounding,
                    overflow: SignalOverflow::Error,
                },
                &request.coordinate,
            ),
            SignalSourceSpecification::Triangle {
                epoch,
                period,
                phase,
                minimum,
                maximum,
                rounding,
            } => evaluate_triangle(
                PeriodicWaveform {
                    epoch,
                    period: *period,
                    phase: *phase,
                    minimum,
                    maximum,
                    rounding: *rounding,
                },
                &request.coordinate,
            ),
            SignalSourceSpecification::Sawtooth {
                epoch,
                period,
                phase,
                minimum,
                maximum,
                rounding,
            } => evaluate_sawtooth(
                PeriodicWaveform {
                    epoch,
                    period: *period,
                    phase: *phase,
                    minimum,
                    maximum,
                    rounding: *rounding,
                },
                &request.coordinate,
            ),
            SignalSourceSpecification::EventSequence { events } => evaluate_event_sequence(
                events,
                &request.coordinate,
                request.same_coordinate_sequence,
            ),
            SignalSourceSpecification::Telemetry {
                adapter,
                target,
                field,
                ..
            } => self
                .boundary
                .telemetry
                .get(&SignalTelemetryKey {
                    adapter: adapter.clone(),
                    target: target.clone(),
                    field: field.clone(),
                })
                .cloned()
                .map(EvaluatedSignal::Value)
                .ok_or_else(|| SignalEvaluationError::MissingTelemetry {
                    adapter: adapter.clone(),
                    target: target.clone(),
                    field: field.clone(),
                }),
            SignalSourceSpecification::Bernoulli {
                probability_millionths,
                key_domain,
                opportunity_filter,
            } => {
                if !choice_applies(*key_domain, opportunity_filter.as_ref(), request)? {
                    return Ok(EvaluatedSignal::Inactive);
                }
                let draw = keyed_u64(node, request, *key_domain, 0) % 1_000_000;
                Ok(EvaluatedSignal::Value(SignalValue::Bool(
                    draw < u64::from(*probability_millionths),
                )))
            }
            SignalSourceSpecification::UniformInteger {
                minimum,
                maximum,
                key_domain,
                opportunity_filter,
            } => {
                if !choice_applies(*key_domain, opportunity_filter.as_ref(), request)? {
                    return Ok(EvaluatedSignal::Inactive);
                }
                let value = uniform_i64(node, request, *key_domain, *minimum, *maximum)?;
                Ok(EvaluatedSignal::Value(SignalValue::I64(value)))
            }
            SignalSourceSpecification::ExponentialWait {
                rate,
                sampler_table,
                key_domain,
                maximum_nanos,
                ..
            } => {
                choice_applies(*key_domain, None, request)?;
                let table = self.artifacts.inverse_cdf_table(sampler_table)?;
                if table.content() != *sampler_table
                    || table.distribution() != (InverseCdfDistribution::Exponential { rate: *rate })
                {
                    return Err(SignalEvaluationError::SamplerContractMismatch(
                        node.id.clone(),
                    ));
                }
                let sampled = table.sample(keyed_u64(node, request, *key_domain, 0));
                Ok(EvaluatedSignal::Value(SignalValue::DurationNanos(
                    maximum_nanos.map_or(sampled, |maximum| sampled.min(maximum)),
                )))
            }
            SignalSourceSpecification::WeibullWait {
                shape,
                scale_nanos,
                sampler_table,
                key_domain,
                maximum_nanos,
                ..
            } => {
                choice_applies(*key_domain, None, request)?;
                let table = self.artifacts.inverse_cdf_table(sampler_table)?;
                if table.content() != *sampler_table
                    || table.distribution()
                        != (InverseCdfDistribution::Weibull {
                            shape: *shape,
                            scale_nanos: *scale_nanos,
                        })
                {
                    return Err(SignalEvaluationError::SamplerContractMismatch(
                        node.id.clone(),
                    ));
                }
                let sampled = table.sample(keyed_u64(node, request, *key_domain, 0));
                Ok(EvaluatedSignal::Value(SignalValue::DurationNanos(
                    maximum_nanos.map_or(sampled, |maximum| sampled.min(maximum)),
                )))
            }
            SignalSourceSpecification::Trace { .. }
            | SignalSourceSpecification::PointSet { .. }
            | SignalSourceSpecification::RegularGrid { .. }
            | SignalSourceSpecification::TiledGrid { .. }
            | SignalSourceSpecification::ZoneMap { .. }
            | SignalSourceSpecification::PathProfile { .. }
            | SignalSourceSpecification::SeededField { .. }
            | SignalSourceSpecification::TransmitterField { .. } => {
                self.artifacts.evaluate_artifact_source(
                    node,
                    source,
                    &request.coordinate,
                    request.same_coordinate_sequence,
                    &request.choice,
                    inputs,
                    self.resource_limits,
                )
            }
        }
    }

    pub(super) fn evaluate_pure(
        &mut self,
        node: &SignalNode,
        specification: &PureSignalSpecification,
        request: &SignalEvaluationRequest,
        inputs: &[EvaluatedSignal],
    ) -> Result<EvaluatedSignal, SignalEvaluationError> {
        match specification {
            PureSignalSpecification::Simple { operator, overflow } => evaluate_simple(
                node,
                *operator,
                *overflow,
                inputs,
                self.history.get(&node.inputs[0]),
            ),
            PureSignalSpecification::RatioArithmetic {
                operator,
                ratio,
                rounding,
                overflow,
            } => {
                let value = inputs[0].value()?;
                let ratio = if *operator == PureSignalOperator::DivideRatio {
                    let magnitude = i64::try_from(ratio.denominator())
                        .map_err(|_| SignalEvaluationError::ArithmeticOverflow)?;
                    let reciprocal_numerator = if ratio.numerator() < 0 {
                        magnitude
                            .checked_neg()
                            .ok_or(SignalEvaluationError::ArithmeticOverflow)?
                    } else {
                        magnitude
                    };
                    ExactRatio::new(reciprocal_numerator, ratio.numerator().unsigned_abs())
                        .map_err(SignalEvaluationError::Program)?
                } else {
                    *ratio
                };
                Ok(EvaluatedSignal::Value(scale_value(
                    value,
                    ratio,
                    ExactRatio::new(0, 1).map_err(SignalEvaluationError::Program)?,
                    *rounding,
                    *overflow,
                )?))
            }
            PureSignalSpecification::Clamp {
                minimum, maximum, ..
            } => {
                let value = inputs[0].value()?;
                let value = if compare_numeric(value, minimum)?.is_lt() {
                    minimum.clone()
                } else if compare_numeric(value, maximum)?.is_gt() {
                    maximum.clone()
                } else {
                    value.clone()
                };
                Ok(EvaluatedSignal::Value(value))
            }
            PureSignalSpecification::LookupStep {
                points,
                before,
                after,
            } => evaluate_lookup_step(inputs[0].value()?, points, before, after),
            PureSignalSpecification::PiecewiseLinear {
                points,
                rounding,
                overflow,
            } => evaluate_piecewise_linear(inputs[0].value()?, points, *rounding, *overflow),
            PureSignalSpecification::EnumMap { entries } => {
                let SignalValue::Enum { variant, .. } = inputs[0].value()? else {
                    return Err(SignalEvaluationError::TypeMismatch);
                };
                entries
                    .iter()
                    .find(|(candidate, _)| candidate == variant)
                    .map(|(_, value)| EvaluatedSignal::Value(value.clone()))
                    .ok_or(SignalEvaluationError::UnmappedEnum)
            }
            PureSignalSpecification::UnitConvert {
                ratio,
                offset,
                rounding,
                overflow,
                ..
            } => Ok(EvaluatedSignal::Value(scale_value(
                inputs[0].value()?,
                *ratio,
                *offset,
                *rounding,
                *overflow,
            )?)),
            PureSignalSpecification::Delay { delay, .. } => {
                let target = subtract_coordinate(&request.coordinate, *delay)?;
                history_at(
                    self.history.get(&node.inputs[0]),
                    &target,
                    request.same_coordinate_sequence,
                )
            }
            PureSignalSpecification::SampleHold { cadence, epoch, .. } => {
                let elapsed = coordinate_offset(epoch, &request.coordinate)?;
                let target = add_coordinate(epoch, elapsed / cadence * cadence)?;
                if target == request.coordinate {
                    Ok(inputs[0].clone())
                } else {
                    history_at(
                        self.history.get(&node.inputs[0]),
                        &target,
                        request.same_coordinate_sequence,
                    )
                }
            }
            PureSignalSpecification::Window {
                operator,
                window,
                retained_samples,
                rounding,
                overflow,
                ..
            } => evaluate_window(WindowEvaluation {
                operator: *operator,
                window: *window,
                retained_samples: usize::try_from(*retained_samples)
                    .map_err(|_| SignalEvaluationError::ResourceLimit)?,
                rounding: *rounding,
                overflow: *overflow,
                coordinate: &request.coordinate,
                same_coordinate_sequence: request.same_coordinate_sequence,
                history: self.history.get(&node.inputs[0]),
                current: &inputs[0],
            }),
            PureSignalSpecification::Distance { metric, rounding } => {
                evaluate_distance(metric, *rounding, inputs)
            }
            PureSignalSpecification::ZoneContains { zone } => evaluate_zone_contains(zone, inputs),
            PureSignalSpecification::FieldSample => inputs
                .first()
                .cloned()
                .ok_or(SignalEvaluationError::TypeMismatch),
            PureSignalSpecification::OrientationDelta { convention } => {
                evaluate_orientation_delta(convention, inputs)
            }
            PureSignalSpecification::MergeEvents { .. } => merge_events(inputs),
            PureSignalSpecification::GateEvents => {
                if bool_value(inputs[1].value()?)? {
                    Ok(inputs[0].clone())
                } else {
                    Ok(EvaluatedSignal::Inactive)
                }
            }
        }
    }

    pub(super) fn evaluate_stateful(
        &mut self,
        node: &SignalNode,
        specification: &StatefulSignalSpecification,
        request: &SignalEvaluationRequest,
        inputs: &[EvaluatedSignal],
    ) -> Result<EvaluatedSignal, SignalEvaluationError> {
        let current = (request.coordinate.clone(), request.same_coordinate_sequence);
        if let Some(previous) = self.state_coordinates.get(&node.id) {
            if current < *previous {
                return Err(SignalEvaluationError::NonMonotoneEvaluation);
            }
            if current == *previous {
                return state_output(
                    node,
                    self.state
                        .get(&node.id)
                        .ok_or_else(|| SignalEvaluationError::MissingState(node.id.clone()))?,
                );
            }
        }
        let output = evaluate_stateful_node(
            node,
            specification,
            request,
            inputs,
            self.state
                .get_mut(&node.id)
                .ok_or_else(|| SignalEvaluationError::MissingState(node.id.clone()))?,
            &mut self.emitted_events,
            self.resource_limits,
        )?;
        self.state_coordinates.insert(node.id.clone(), current);
        Ok(output)
    }
}
