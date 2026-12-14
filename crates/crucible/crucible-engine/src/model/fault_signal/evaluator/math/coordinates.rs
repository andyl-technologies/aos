//! Signal coordinate arithmetic, domain runtime helpers, and initial state setup.

use super::*;

pub(in crate::model::fault_signal) fn history_limits(
    program: &SignalProgram,
) -> BTreeMap<SignalId, usize> {
    let mut limits: BTreeMap<SignalId, usize> = BTreeMap::new();
    for node in program.nodes() {
        let (input, retained) = match &node.kind {
            SignalNodeKind::Pure(
                PureSignalSpecification::Delay {
                    retained_samples, ..
                }
                | PureSignalSpecification::SampleHold {
                    retained_samples, ..
                }
                | PureSignalSpecification::Window {
                    retained_samples, ..
                },
            ) => (node.inputs.first(), *retained_samples),
            SignalNodeKind::Pure(PureSignalSpecification::Simple {
                operator: PureSignalOperator::EdgeRising | PureSignalOperator::EdgeFalling,
                ..
            }) => (node.inputs.first(), 1),
            _ => (None, 0),
        };
        if let Some(input) = input {
            let retained = usize::try_from(retained).unwrap_or(usize::MAX);
            limits
                .entry(input.clone())
                .and_modify(|limit| *limit = (*limit).max(retained))
                .or_insert(retained);
        }
    }
    limits
}

pub(in crate::model::fault_signal::evaluator) fn initial_states(
    program: &SignalProgram,
) -> Result<BTreeMap<SignalId, EvaluatorNodeState>, SignalEvaluationError> {
    let mut states = BTreeMap::new();
    for node in program.nodes() {
        let SignalNodeKind::Stateful { specification, .. } = &node.kind else {
            continue;
        };
        let state = match specification {
            StatefulSignalSpecification::Hysteresis { initial, .. } => {
                EvaluatorNodeState::Hysteresis {
                    value: *initial,
                    last_transition_ticks: 0,
                }
            }
            StatefulSignalSpecification::Debounce { initial, .. } => EvaluatorNodeState::Debounce {
                committed: initial.clone(),
                candidate: None,
                candidate_since_ticks: None,
            },
            StatefulSignalSpecification::Integrator {
                initial,
                rounding,
                overflow,
                ..
            } => EvaluatorNodeState::Integrator {
                accumulator: initial.clone(),
                pending: scale_value_fraction(initial, 0, 1, *rounding, *overflow)?,
                previous_input: None,
                last_ticks: None,
            },
            StatefulSignalSpecification::LeakyIntegrator { initial, .. } => {
                EvaluatorNodeState::LeakyIntegrator {
                    accumulator: initial.clone(),
                    previous_input: None,
                    last_ticks: None,
                }
            }
            StatefulSignalSpecification::FiniteStateMachine { initial, .. } => {
                EvaluatorNodeState::FiniteStateMachine {
                    state: initial.clone(),
                    timers: BTreeMap::new(),
                }
            }
            StatefulSignalSpecification::MarkovChain { initial, .. } => {
                EvaluatorNodeState::MarkovChain {
                    state: initial.clone(),
                    transition_sequence: 0,
                }
            }
            StatefulSignalSpecification::BurstProcess { initial_bad, .. } => {
                EvaluatorNodeState::BurstProcess {
                    bad: *initial_bad,
                    transition_sequence: 0,
                }
            }
            StatefulSignalSpecification::Counter { initial, .. } => {
                EvaluatorNodeState::Counter { count: *initial }
            }
            StatefulSignalSpecification::QueueModel { .. } => EvaluatorNodeState::QueueModel {
                backlog: 0,
                service_remainder: 0,
                last_ticks: None,
            },
        };
        states.insert(node.id.clone(), state);
    }
    Ok(states)
}

pub(in crate::model::fault_signal) struct CadenceIntegration<'a> {
    pub(in crate::model::fault_signal) previous_input: &'a SignalValue,
    pub(in crate::model::fault_signal) last_ticks: u64,
    pub(in crate::model::fault_signal) now_ticks: u64,
    pub(in crate::model::fault_signal) cadence_ticks: u64,
    pub(in crate::model::fault_signal) time_unit_ticks: u64,
    pub(in crate::model::fault_signal) rounding: SignalRounding,
    pub(in crate::model::fault_signal) overflow: SignalOverflow,
}

pub(in crate::model::fault_signal) fn integrate_to_cadence(
    accumulator: &mut SignalValue,
    pending: &mut SignalValue,
    step: CadenceIntegration<'_>,
) -> Result<(), SignalEvaluationError> {
    let CadenceIntegration {
        previous_input,
        last_ticks,
        now_ticks,
        cadence_ticks,
        time_unit_ticks,
        rounding,
        overflow,
    } = step;
    let last_bucket = last_ticks / cadence_ticks;
    let now_bucket = now_ticks / cadence_ticks;
    if last_bucket == now_bucket {
        let contribution = scale_value_fraction(
            previous_input,
            u128::from(now_ticks - last_ticks),
            u128::from(time_unit_ticks),
            rounding,
            overflow,
        )?;
        *pending = arithmetic_values(pending, &contribution, false, overflow)?;
        return Ok(());
    }

    let first_boundary = last_bucket
        .checked_add(1)
        .and_then(|bucket| bucket.checked_mul(cadence_ticks))
        .ok_or(SignalEvaluationError::ArithmeticOverflow)?;
    let first = scale_value_fraction(
        previous_input,
        u128::from(first_boundary - last_ticks),
        u128::from(time_unit_ticks),
        rounding,
        overflow,
    )?;
    *pending = arithmetic_values(pending, &first, false, overflow)?;
    *accumulator = arithmetic_values(accumulator, pending, false, overflow)?;

    *pending = scale_value_fraction(previous_input, 0, 1, rounding, overflow)?;
    let complete_cadences = now_bucket - last_bucket - 1;
    if complete_cadences > 0 {
        let per_cadence = scale_value_fraction(
            previous_input,
            u128::from(cadence_ticks),
            u128::from(time_unit_ticks),
            rounding,
            overflow,
        )?;
        let complete = scale_value_fraction(
            &per_cadence,
            u128::from(complete_cadences),
            1,
            rounding,
            overflow,
        )?;
        *accumulator = arithmetic_values(accumulator, &complete, false, overflow)?;
    }

    let final_boundary = now_bucket
        .checked_mul(cadence_ticks)
        .ok_or(SignalEvaluationError::ArithmeticOverflow)?;
    let tail = scale_value_fraction(
        previous_input,
        u128::from(now_ticks - final_boundary),
        u128::from(time_unit_ticks),
        rounding,
        overflow,
    )?;
    *pending = arithmetic_values(pending, &tail, false, overflow)?;
    Ok(())
}

pub(in crate::model::fault_signal) fn validate_evaluated_shape(
    node: &SignalNode,
    output: &EvaluatedSignal,
) -> Result<(), SignalEvaluationError> {
    let EvaluatedSignal::Value(value) = output else {
        return Ok(());
    };
    if value.value_type().as_ref() != Some(&node.output.value_type) {
        return Err(SignalEvaluationError::OutputShapeMismatch(node.id.clone()));
    }
    Ok(())
}

pub(in crate::model::fault_signal) fn coordinate_domain_runtime(
    coordinate: &SignalCoordinate,
) -> SignalDomain {
    match coordinate {
        SignalCoordinate::VirtualTime { .. } => SignalDomain::VirtualTime,
        SignalCoordinate::NodeCounter { .. } => SignalDomain::NodeCounter,
        SignalCoordinate::Operation { .. } => SignalDomain::Operation,
        SignalCoordinate::Spatial { .. } => SignalDomain::Spatial,
        SignalCoordinate::Event { .. } => SignalDomain::Event,
        SignalCoordinate::State { .. } => SignalDomain::State,
    }
}

pub(in crate::model::fault_signal) fn coordinate_offset(
    epoch: &SignalCoordinate,
    coordinate: &SignalCoordinate,
) -> Result<u64, SignalEvaluationError> {
    match (epoch, coordinate) {
        (
            SignalCoordinate::VirtualTime { ticks: epoch },
            SignalCoordinate::VirtualTime { ticks },
        ) => ticks
            .checked_sub(*epoch)
            .ok_or(SignalEvaluationError::CoordinateBeforeEpoch),
        (
            SignalCoordinate::NodeCounter {
                node: epoch_node,
                retired_instructions: epoch,
            },
            SignalCoordinate::NodeCounter {
                node,
                retired_instructions,
            },
        ) if epoch_node == node => retired_instructions
            .checked_sub(*epoch)
            .ok_or(SignalEvaluationError::CoordinateBeforeEpoch),
        (
            SignalCoordinate::Operation {
                adapter: epoch_adapter,
                target: epoch_target,
                operation: epoch_operation,
                producer_sequence: epoch,
                suboperation: epoch_suboperation,
            },
            SignalCoordinate::Operation {
                adapter,
                target,
                operation,
                producer_sequence,
                suboperation,
            },
        ) if epoch_adapter == adapter
            && epoch_target == target
            && epoch_operation == operation
            && epoch_suboperation == suboperation =>
        {
            producer_sequence
                .checked_sub(*epoch)
                .ok_or(SignalEvaluationError::CoordinateBeforeEpoch)
        }
        (
            SignalCoordinate::State {
                adapter: epoch_adapter,
                target: epoch_target,
                boundary_sequence: epoch,
            },
            SignalCoordinate::State {
                adapter,
                target,
                boundary_sequence,
            },
        ) if epoch_adapter == adapter && epoch_target == target => boundary_sequence
            .checked_sub(*epoch)
            .ok_or(SignalEvaluationError::CoordinateBeforeEpoch),
        _ => Err(SignalEvaluationError::IncompatibleCoordinates),
    }
}

pub(in crate::model::fault_signal) fn coordinate_ticks(
    coordinate: &SignalCoordinate,
) -> Result<u64, SignalEvaluationError> {
    match coordinate {
        SignalCoordinate::VirtualTime { ticks } => Ok(*ticks),
        _ => Err(SignalEvaluationError::VirtualTimeRequired),
    }
}

pub(in crate::model::fault_signal) fn add_coordinate(
    epoch: &SignalCoordinate,
    delta: u64,
) -> Result<SignalCoordinate, SignalEvaluationError> {
    match epoch {
        SignalCoordinate::VirtualTime { ticks } => Ok(SignalCoordinate::VirtualTime {
            ticks: ticks
                .checked_add(delta)
                .ok_or(SignalEvaluationError::ArithmeticOverflow)?,
        }),
        SignalCoordinate::NodeCounter {
            node,
            retired_instructions,
        } => Ok(SignalCoordinate::NodeCounter {
            node: node.clone(),
            retired_instructions: retired_instructions
                .checked_add(delta)
                .ok_or(SignalEvaluationError::ArithmeticOverflow)?,
        }),
        SignalCoordinate::Operation {
            adapter,
            target,
            operation,
            producer_sequence,
            suboperation,
        } => Ok(SignalCoordinate::Operation {
            adapter: adapter.clone(),
            target: target.clone(),
            operation: operation.clone(),
            producer_sequence: producer_sequence
                .checked_add(delta)
                .ok_or(SignalEvaluationError::ArithmeticOverflow)?,
            suboperation: *suboperation,
        }),
        SignalCoordinate::State {
            adapter,
            target,
            boundary_sequence,
        } => Ok(SignalCoordinate::State {
            adapter: adapter.clone(),
            target: target.clone(),
            boundary_sequence: boundary_sequence
                .checked_add(delta)
                .ok_or(SignalEvaluationError::ArithmeticOverflow)?,
        }),
        SignalCoordinate::Spatial { .. } | SignalCoordinate::Event { .. } => {
            Err(SignalEvaluationError::IncompatibleCoordinates)
        }
    }
}

pub(in crate::model::fault_signal) fn subtract_coordinate(
    coordinate: &SignalCoordinate,
    delta: u64,
) -> Result<SignalCoordinate, SignalEvaluationError> {
    match coordinate {
        SignalCoordinate::VirtualTime { ticks } => Ok(SignalCoordinate::VirtualTime {
            ticks: ticks
                .checked_sub(delta)
                .ok_or(SignalEvaluationError::CoordinateBeforeEpoch)?,
        }),
        SignalCoordinate::NodeCounter {
            node,
            retired_instructions,
        } => Ok(SignalCoordinate::NodeCounter {
            node: node.clone(),
            retired_instructions: retired_instructions
                .checked_sub(delta)
                .ok_or(SignalEvaluationError::CoordinateBeforeEpoch)?,
        }),
        SignalCoordinate::Operation {
            adapter,
            target,
            operation,
            producer_sequence,
            suboperation,
        } => Ok(SignalCoordinate::Operation {
            adapter: adapter.clone(),
            target: target.clone(),
            operation: operation.clone(),
            producer_sequence: producer_sequence
                .checked_sub(delta)
                .ok_or(SignalEvaluationError::CoordinateBeforeEpoch)?,
            suboperation: *suboperation,
        }),
        SignalCoordinate::State {
            adapter,
            target,
            boundary_sequence,
        } => Ok(SignalCoordinate::State {
            adapter: adapter.clone(),
            target: target.clone(),
            boundary_sequence: boundary_sequence
                .checked_sub(delta)
                .ok_or(SignalEvaluationError::CoordinateBeforeEpoch)?,
        }),
        SignalCoordinate::Spatial { .. } | SignalCoordinate::Event { .. } => {
            Err(SignalEvaluationError::IncompatibleCoordinates)
        }
    }
}
