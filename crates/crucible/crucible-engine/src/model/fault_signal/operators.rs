//! Operator, source, boundary, interpolation, and coordinate vocabularies for signal programs.

use super::signal_id::SignalId;
use super::types::{ExactRatio, SignalOverflow, SignalRounding, SignalValue};

/// Closed pure operator vocabulary for evaluator version 1.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "snake_case")]
pub enum PureSignalOperator {
    /// Adds equal-shaped inputs.
    Add,
    /// Subtracts the second input from the first.
    Subtract,
    /// Multiplies one input by an exact ratio.
    MultiplyRatio,
    /// Divides one input by an exact ratio.
    DivideRatio,
    /// Produces an absolute value.
    Absolute,
    /// Negates a signed value.
    Negate,
    /// Selects the minimum input.
    Min,
    /// Selects the maximum input.
    Max,
    /// Clamps one value to explicit bounds.
    Clamp,
    /// Tests equality.
    Equal,
    /// Tests inequality.
    NotEqual,
    /// Tests strict ordering.
    Less,
    /// Tests less-than-or-equal ordering.
    LessEqual,
    /// Tests greater-than ordering.
    Greater,
    /// Tests greater-than-or-equal ordering.
    GreaterEqual,
    /// Computes Boolean conjunction.
    All,
    /// Computes Boolean disjunction.
    Any,
    /// Computes Boolean negation.
    Not,
    /// Selects between equal-shaped branches using a Boolean condition.
    Select,
    /// Maps ordered breakpoints to piecewise-constant output.
    LookupStep,
    /// Maps ordered breakpoints by exact linear interpolation.
    PiecewiseLinear,
    /// Exhaustively maps enum variants.
    EnumMap,
    /// Performs an explicit compatible-unit conversion.
    UnitConvert,
    /// Delays a value in its declared domain.
    Delay,
    /// Samples and holds at a fixed cadence.
    SampleHold,
    /// Computes a bounded window minimum.
    WindowMin,
    /// Computes a bounded window maximum.
    WindowMax,
    /// Computes a bounded window mean.
    WindowMean,
    /// Computes distance in one coordinate frame.
    Distance,
    /// Tests membership in a declared zone.
    ZoneContains,
    /// Samples a spatial field.
    FieldSample,
    /// Computes an orientation delta.
    OrientationDelta,
    /// Emits an event on a Boolean rising edge.
    EdgeRising,
    /// Emits an event on a Boolean falling edge.
    EdgeFalling,
    /// Merges typed event streams.
    MergeEvents,
    /// Gates a typed event stream with a Boolean signal.
    GateEvents,
}

impl PureSignalOperator {
    /// Returns every accepted pure operator in canonical reference order.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[
            Self::Add,
            Self::Subtract,
            Self::MultiplyRatio,
            Self::DivideRatio,
            Self::Absolute,
            Self::Negate,
            Self::Min,
            Self::Max,
            Self::Clamp,
            Self::Equal,
            Self::NotEqual,
            Self::Less,
            Self::LessEqual,
            Self::Greater,
            Self::GreaterEqual,
            Self::All,
            Self::Any,
            Self::Not,
            Self::Select,
            Self::LookupStep,
            Self::PiecewiseLinear,
            Self::EnumMap,
            Self::UnitConvert,
            Self::Delay,
            Self::SampleHold,
            Self::WindowMin,
            Self::WindowMax,
            Self::WindowMean,
            Self::Distance,
            Self::ZoneContains,
            Self::FieldSample,
            Self::OrientationDelta,
            Self::EdgeRising,
            Self::EdgeFalling,
            Self::MergeEvents,
            Self::GateEvents,
        ]
    }

    /// Returns the exact spelling accepted by the scenario schema.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Subtract => "subtract",
            Self::MultiplyRatio => "multiply_ratio",
            Self::DivideRatio => "divide_ratio",
            Self::Absolute => "absolute",
            Self::Negate => "negate",
            Self::Min => "min",
            Self::Max => "max",
            Self::Clamp => "clamp",
            Self::Equal => "equal",
            Self::NotEqual => "not_equal",
            Self::Less => "less",
            Self::LessEqual => "less_equal",
            Self::Greater => "greater",
            Self::GreaterEqual => "greater_equal",
            Self::All => "all",
            Self::Any => "any",
            Self::Not => "not",
            Self::Select => "select",
            Self::LookupStep => "lookup_step",
            Self::PiecewiseLinear => "piecewise_linear",
            Self::EnumMap => "enum_map",
            Self::UnitConvert => "unit_convert",
            Self::Delay => "delay",
            Self::SampleHold => "sample_hold",
            Self::WindowMin => "window_min",
            Self::WindowMax => "window_max",
            Self::WindowMean => "window_mean",
            Self::Distance => "distance",
            Self::ZoneContains => "zone_contains",
            Self::FieldSample => "field_sample",
            Self::OrientationDelta => "orientation_delta",
            Self::EdgeRising => "edge_rising",
            Self::EdgeFalling => "edge_falling",
            Self::MergeEvents => "merge_events",
            Self::GateEvents => "gate_events",
        }
    }
}

/// Closed stateful operator vocabulary for evaluator version 1.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "snake_case")]
pub enum StatefulSignalOperator {
    /// Boolean hysteresis with optional minimum residence.
    Hysteresis,
    /// Commits an input only after a residence interval.
    Debounce,
    /// Exact bounded integrator.
    Integrator,
    /// Fixed-cadence integrator with rational decay.
    LeakyIntegrator,
    /// Closed finite state machine.
    FiniteStateMachine,
    /// Exact-probability finite Markov chain.
    MarkovChain,
    /// Two-state good/bad burst process.
    BurstProcess,
    /// Bounded event counter.
    Counter,
    /// Bounded service and backlog model.
    QueueModel,
}

impl StatefulSignalOperator {
    /// Returns every accepted stateful operator in canonical reference order.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[
            Self::Hysteresis,
            Self::Debounce,
            Self::Integrator,
            Self::LeakyIntegrator,
            Self::FiniteStateMachine,
            Self::MarkovChain,
            Self::BurstProcess,
            Self::Counter,
            Self::QueueModel,
        ]
    }

    /// Returns the exact spelling accepted by the scenario schema.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hysteresis => "hysteresis",
            Self::Debounce => "debounce",
            Self::Integrator => "integrator",
            Self::LeakyIntegrator => "leaky_integrator",
            Self::FiniteStateMachine => "finite_state_machine",
            Self::MarkovChain => "markov_chain",
            Self::BurstProcess => "burst_process",
            Self::Counter => "counter",
            Self::QueueModel => "queue_model",
        }
    }
}

/// Closed source vocabulary for evaluator version 1.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "snake_case")]
pub enum SignalSourceKind {
    /// One immutable literal.
    Constant,
    /// Piecewise-constant ordered points.
    Step,
    /// One exact active interval.
    Pulse,
    /// Repeating exact active intervals.
    PeriodicPulse,
    /// Exact linear ramp.
    Ramp,
    /// Periodic triangle wave.
    Triangle,
    /// Periodic sawtooth wave.
    Sawtooth,
    /// Ordered typed events.
    EventSequence,
    /// Content-addressed normalized trace channel.
    Trace,
    /// Read-only one-boundary-delayed adapter telemetry.
    Telemetry,
    /// Named spatial samples.
    PointSet,
    /// Dense regular spatial grid.
    RegularGrid,
    /// Content-addressed tiled spatial grid.
    TiledGrid,
    /// Polygon or polyhedron membership map.
    ZoneMap,
    /// Quantity indexed by distance along a path.
    PathProfile,
    /// Counter-keyed deterministic spatial field.
    SeededField,
    /// Transmitter path-loss and antenna contribution.
    TransmitterField,
    /// Keyed independent Boolean probability.
    Bernoulli,
    /// Keyed uniform integer range.
    UniformInteger,
    /// Versioned exact inverse-CDF exponential wait.
    ExponentialWait,
    /// Versioned exact inverse-CDF Weibull wait.
    WeibullWait,
}

impl SignalSourceKind {
    /// Returns every accepted source kind in canonical reference order.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[
            Self::Constant,
            Self::Step,
            Self::Pulse,
            Self::PeriodicPulse,
            Self::Ramp,
            Self::Triangle,
            Self::Sawtooth,
            Self::EventSequence,
            Self::Trace,
            Self::Telemetry,
            Self::PointSet,
            Self::RegularGrid,
            Self::TiledGrid,
            Self::ZoneMap,
            Self::PathProfile,
            Self::SeededField,
            Self::TransmitterField,
            Self::Bernoulli,
            Self::UniformInteger,
            Self::ExponentialWait,
            Self::WeibullWait,
        ]
    }

    /// Returns the exact spelling accepted by the scenario schema.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Constant => "constant",
            Self::Step => "step",
            Self::Pulse => "pulse",
            Self::PeriodicPulse => "periodic_pulse",
            Self::Ramp => "ramp",
            Self::Triangle => "triangle",
            Self::Sawtooth => "sawtooth",
            Self::EventSequence => "event_sequence",
            Self::Trace => "trace",
            Self::Telemetry => "telemetry",
            Self::PointSet => "point_set",
            Self::RegularGrid => "regular_grid",
            Self::TiledGrid => "tiled_grid",
            Self::ZoneMap => "zone_map",
            Self::PathProfile => "path_profile",
            Self::SeededField => "seeded_field",
            Self::TransmitterField => "transmitter_field",
            Self::Bernoulli => "bernoulli",
            Self::UniformInteger => "uniform_integer",
            Self::ExponentialWait => "exponential_wait",
            Self::WeibullWait => "weibull_wait",
        }
    }
}

/// Behavior before or after the defined extent of an ordered source.
#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "snake_case")]
pub enum SignalBoundaryBehavior {
    /// Reject evaluation outside the source extent.
    Error,
    /// Hold the nearest defined value.
    Hold,
    /// Return an explicit constant value.
    Constant(SignalValue),
    /// Repeat the source extent periodically.
    Repeat,
    /// Return the binding's inactive value.
    Inactive,
}

/// Behavior when a normalized trace has no sample at a requested coordinate.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "snake_case")]
pub enum MissingSampleBehavior {
    /// Reject evaluation.
    Error,
    /// Hold the preceding sample.
    Hold,
    /// Interpolate using the trace's declared interpolation rule.
    Interpolate,
    /// Return the binding's inactive value.
    Inactive,
}

/// Interpolation used by traces, spatial samples, and lookup tables.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "snake_case")]
pub enum SignalInterpolation {
    /// Require an exact coordinate match.
    Exact,
    /// Hold the preceding sample.
    HoldPrevious,
    /// Select the nearest sample with deterministic tie-breaking.
    Nearest,
    /// Uses exact rational linear interpolation with explicit arithmetic policy.
    Linear {
        /// Rounding applied when the exact result is not integral.
        rounding: SignalRounding,
        /// Behavior when the interpolated result exceeds its output type.
        overflow: SignalOverflow,
    },
}

/// Stable coordinate for an analytic signal point.
#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(deny_unknown_fields)]
#[serde(tag = "kind", content = "parameters", rename_all = "snake_case")]
pub enum SignalCoordinate {
    /// Global virtual time in exact logical ticks.
    VirtualTime {
        /// Global virtual time in exact logical ticks.
        ticks: u64,
    },
    /// Retired-instruction coordinate for a node.
    NodeCounter {
        /// Node identifier.
        node: SignalId,
        /// Retired instruction count.
        retired_instructions: u64,
    },
    /// Stable hardware operation coordinate.
    Operation {
        /// Adapter identifier.
        adapter: SignalId,
        /// Target identifier.
        target: SignalId,
        /// Closed operation identifier.
        operation: SignalId,
        /// Adapter-owned producer sequence.
        producer_sequence: u64,
        /// Adapter-owned sub-operation ordinal.
        suboperation: u32,
    },
    /// Integer local Cartesian position and orientation.
    Spatial {
        /// Coordinate-frame identifier.
        frame: SignalId,
        /// X coordinate in millimetres.
        x_mm: i64,
        /// Y coordinate in millimetres.
        y_mm: i64,
        /// Z coordinate in millimetres.
        z_mm: i64,
        /// Yaw in millidegrees.
        yaw_mdeg: i64,
        /// Pitch in millidegrees.
        pitch_mdeg: i64,
        /// Roll in millidegrees.
        roll_mdeg: i64,
    },
    /// Typed event sequence coordinate in a parent domain.
    Event {
        /// Parent coordinate encoded by the registered event schema.
        parent: Box<SignalCoordinate>,
        /// Stable same-coordinate sequence.
        sequence: u64,
    },
    /// Delayed adapter-state boundary.
    State {
        /// Adapter identifier.
        adapter: SignalId,
        /// Target identifier.
        target: SignalId,
        /// Stable boundary sequence.
        boundary_sequence: u64,
    },
}

/// One ordered coordinate/value point.
#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(deny_unknown_fields)]
pub struct SignalPoint {
    /// Point coordinate.
    pub coordinate: SignalCoordinate,
    /// Stable same-coordinate order.
    pub sequence: u64,
    /// Point value.
    pub value: SignalValue,
}

/// Exact affine mapping from trace coordinates to virtual ticks.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(deny_unknown_fields)]
pub struct TraceTimeMapping {
    /// Source coordinate corresponding to `virtual_epoch_ticks`.
    pub source_epoch: i64,
    /// Simulation coordinate corresponding to `source_epoch`.
    pub virtual_epoch_ticks: u64,
    /// Virtual nanoseconds per source coordinate before conversion to ticks.
    pub scale: ExactRatio,
    /// Mapping rounding rule.
    pub rounding: SignalRounding,
}
