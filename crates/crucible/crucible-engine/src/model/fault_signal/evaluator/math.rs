//! Deterministic arithmetic and state transitions for evaluator nodes.
//!
//! These routines implement admitted operators without consulting ambient
//! time, randomness, or device state. All mutable inputs arrive through the
//! parent evaluator's explicit coordinate and boundary snapshot.

use super::*;

mod arithmetic;
mod coordinates;
mod spatial_and_stateful;
mod waveforms;

pub(super) use arithmetic::{WindowEvaluation, evaluate_simple, evaluate_window, history_at};
pub(in crate::model::fault_signal) use arithmetic::{
    arithmetic_values, bool_value, compare_numeric, evaluate_lookup_step,
    evaluate_piecewise_linear, interpolate_value, numeric_fraction, round_signed, scale_value,
    scale_value_fraction, value_from_fraction,
};
pub(super) use coordinates::initial_states;
pub(in crate::model::fault_signal) use coordinates::{
    CadenceIntegration, add_coordinate, coordinate_domain_runtime, coordinate_offset,
    coordinate_ticks, history_limits, integrate_to_cadence, subtract_coordinate,
    validate_evaluated_shape,
};
pub(in crate::model::fault_signal) use spatial_and_stateful::{
    evaluate_distance, evaluate_orientation_delta, evaluate_zone_contains, integer_square_root,
    merge_events, position_vector, spatial_frame,
};
pub(super) use spatial_and_stateful::{evaluate_stateful_node, state_output};
pub(in crate::model::fault_signal) use waveforms::{
    PeriodicWaveform, RampParameters, choice_applies, evaluate_boundary, evaluate_event_sequence,
    evaluate_ramp, evaluate_sawtooth, evaluate_step, evaluate_triangle, keyed_transition_u64,
    keyed_u64, operation_matches_signal_id, uniform_i64,
};
