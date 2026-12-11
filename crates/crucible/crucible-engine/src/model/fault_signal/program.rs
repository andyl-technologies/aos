//! Signal-node specifications and the validated canonical [`SignalProgram`] graph.

use super::canonical::program_material;
use super::error::SignalProgramError;
use super::operators::{
    MissingSampleBehavior, PureSignalOperator, SignalBoundaryBehavior, SignalCoordinate,
    SignalInterpolation, SignalPoint, TraceTimeMapping,
};
use super::signal_id::SignalId;
use super::types::{
    ExactRatio, SignalDomain, SignalOverflow, SignalResourceLimits, SignalRounding, SignalShape,
    SignalUnit, SignalValue,
};
use super::validation::validate_and_order;
use crate::model::ContentHash;

/// Closed source-node schemas for evaluator version 1.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(tag = "kind", content = "parameters", rename_all = "snake_case")]
pub enum SignalSourceSpecification {
    /// Piecewise-constant ordered points.
    Step {
        /// Ordered points.
        points: Vec<SignalPoint>,
        /// Behavior before the first point.
        before: SignalBoundaryBehavior,
    },
    /// One exact active interval.
    Pulse {
        /// Inclusive start coordinate.
        start: SignalCoordinate,
        /// Positive duration in the domain's base coordinate.
        duration: u64,
        /// Value outside the interval.
        inactive: SignalValue,
        /// Value inside the interval.
        active: SignalValue,
    },
    /// Repeating exact active intervals.
    PeriodicPulse {
        /// Period epoch.
        epoch: SignalCoordinate,
        /// Positive period.
        period: u64,
        /// Active width no greater than `period`.
        width: u64,
        /// Offset from the epoch.
        phase: u64,
        /// Value outside each interval.
        inactive: SignalValue,
        /// Value inside each interval.
        active: SignalValue,
    },
    /// Exact linear ramp.
    Ramp {
        /// Inclusive ramp start.
        start: SignalCoordinate,
        /// Exclusive ramp end.
        end: SignalCoordinate,
        /// Value at `start`.
        start_value: SignalValue,
        /// Value at `end`.
        end_value: SignalValue,
        /// Exact division rounding.
        rounding: SignalRounding,
    },
    /// Periodic triangle wave.
    Triangle {
        /// Period epoch.
        epoch: SignalCoordinate,
        /// Positive period.
        period: u64,
        /// Offset from the epoch.
        phase: u64,
        /// Minimum value.
        minimum: SignalValue,
        /// Maximum value.
        maximum: SignalValue,
        /// Exact division rounding.
        rounding: SignalRounding,
    },
    /// Periodic sawtooth wave.
    Sawtooth {
        /// Period epoch.
        epoch: SignalCoordinate,
        /// Positive period.
        period: u64,
        /// Offset from the epoch.
        phase: u64,
        /// Minimum value.
        minimum: SignalValue,
        /// Maximum value.
        maximum: SignalValue,
        /// Exact division rounding.
        rounding: SignalRounding,
    },
    /// Ordered typed events.
    EventSequence {
        /// Ordered event points.
        events: Vec<SignalPoint>,
    },
    /// Content-addressed normalized trace channel.
    Trace {
        /// Normalized trace artifact.
        artifact: ContentHash,
        /// Retained raw provenance artifact.
        raw_provenance: ContentHash,
        /// Channel identifier.
        channel: SignalId,
        /// Optional validity or quality channel.
        quality_channel: Option<SignalId>,
        /// Inclusive minimum accepted quality.
        quality_accept: Option<i64>,
        /// Trace interpolation.
        interpolation: SignalInterpolation,
        /// Behavior before the first sample.
        before: SignalBoundaryBehavior,
        /// Behavior after the last sample.
        after: SignalBoundaryBehavior,
        /// Missing-sample behavior.
        missing: MissingSampleBehavior,
        /// Trace-to-simulation time mapping.
        time_mapping: Option<TraceTimeMapping>,
    },
    /// Read-only one-boundary-delayed adapter telemetry.
    Telemetry {
        /// Adapter identifier.
        adapter: SignalId,
        /// Target identifier.
        target: SignalId,
        /// Registered telemetry field.
        field: SignalId,
        /// Boundary delay; evaluator version 1 accepts only one.
        boundary_delay: u8,
    },
    /// Named spatial samples.
    PointSet {
        /// Normalized point artifact.
        artifact: ContentHash,
        /// Coordinate frame.
        coordinate_frame: SignalId,
        /// Interpolation rule.
        interpolation: SignalInterpolation,
        /// Outside-extent behavior.
        outside: SignalBoundaryBehavior,
    },
    /// Dense regular spatial grid.
    RegularGrid {
        /// Normalized grid artifact.
        artifact: ContentHash,
        /// Coordinate frame.
        coordinate_frame: SignalId,
        /// Integer origin.
        origin_mm: [i64; 3],
        /// Positive cell size for each axis.
        cell_size_mm: [u64; 3],
        /// Positive cell count for each axis.
        dimensions: [u32; 3],
        /// Interpolation rule.
        interpolation: SignalInterpolation,
        /// Outside-extent behavior.
        outside: SignalBoundaryBehavior,
    },
    /// Content-addressed tiled spatial grid.
    TiledGrid {
        /// Content-addressed tile manifest.
        manifest: ContentHash,
        /// Coordinate frame.
        coordinate_frame: SignalId,
        /// Positive tile size for each axis.
        tile_size_mm: [u64; 3],
        /// Interpolation rule.
        interpolation: SignalInterpolation,
        /// Outside-extent behavior.
        outside: SignalBoundaryBehavior,
    },
    /// Polygon or polyhedron membership map.
    ZoneMap {
        /// Normalized zone artifact.
        artifact: ContentHash,
        /// Coordinate frame.
        coordinate_frame: SignalId,
        /// Boundary inclusion rule identifier.
        boundary: SignalId,
        /// Overlap precedence rule identifier.
        overlap: SignalId,
    },
    /// Quantity indexed by distance along a path.
    PathProfile {
        /// Normalized profile artifact.
        artifact: ContentHash,
        /// Path identifier.
        path: SignalId,
        /// Interpolation rule.
        interpolation: SignalInterpolation,
        /// Behavior before the path starts.
        before: SignalBoundaryBehavior,
        /// Behavior after the path ends.
        after: SignalBoundaryBehavior,
    },
    /// Counter-keyed deterministic spatial field.
    SeededField {
        /// Seed domain separator.
        field_seed_domain: SignalId,
        /// Coordinate frame.
        coordinate_frame: SignalId,
        /// Quantization size for each axis.
        quantization_mm: [u64; 3],
        /// Correlation scale for each axis.
        correlation_mm: [u64; 3],
        /// Closed distribution identifier.
        distribution: SignalId,
        /// Distribution-specific exact integer parameters.
        distribution_parameters: Vec<i64>,
    },
    /// Transmitter path-loss and antenna contribution.
    TransmitterField {
        /// Transmitter identifier.
        transmitter: SignalId,
        /// Coordinate frame used by transmitter and receiver positions.
        coordinate_frame: SignalId,
        /// Input containing receiver position.
        position_signal: SignalId,
        /// Optional input containing receiver orientation.
        orientation_signal: Option<SignalId>,
        /// Closed propagation-model identifier.
        model: SignalId,
        /// Content-addressed calibrated model lookup.
        lookup: ContentHash,
        /// Additional environmental input signals.
        environment_signals: Vec<SignalId>,
    },
    /// Keyed independent Boolean probability.
    Bernoulli {
        /// Probability in millionths.
        probability_millionths: u32,
        /// Key domain.
        key_domain: StochasticKeyDomain,
        /// Optional registered opportunity filter.
        opportunity_filter: Option<SignalId>,
    },
    /// Keyed uniform integer range.
    UniformInteger {
        /// Inclusive minimum.
        minimum: i64,
        /// Inclusive maximum.
        maximum: i64,
        /// Key domain.
        key_domain: StochasticKeyDomain,
        /// Optional registered opportunity filter.
        opportunity_filter: Option<SignalId>,
    },
    /// Versioned exact inverse-CDF exponential wait.
    ExponentialWait {
        /// Exact event rate.
        rate: ExactRatio,
        /// Integer sampler semantic version.
        sampler_version: u16,
        /// Content-addressed normalized inverse-CDF table.
        sampler_table: ContentHash,
        /// Key domain.
        key_domain: StochasticKeyDomain,
        /// Optional maximum duration after rounding.
        maximum_nanos: Option<u64>,
    },
    /// Versioned exact inverse-CDF Weibull wait.
    WeibullWait {
        /// Exact shape parameter.
        shape: ExactRatio,
        /// Scale in virtual nanoseconds.
        scale_nanos: u64,
        /// Integer sampler semantic version.
        sampler_version: u16,
        /// Content-addressed normalized inverse-CDF table.
        sampler_table: ContentHash,
        /// Key domain.
        key_domain: StochasticKeyDomain,
        /// Optional maximum duration after rounding.
        maximum_nanos: Option<u64>,
    },
}

/// Stable identity domain for a stochastic keyed choice.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "snake_case")]
pub enum StochasticKeyDomain {
    /// Stable hardware opportunity identity.
    Opportunity,
    /// Stateful-node transition identity.
    Transition,
    /// Explicit signal coordinate.
    Coordinate,
}

/// Closed pure-node schemas for evaluator version 1.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(tag = "kind", content = "parameters", rename_all = "snake_case")]
pub enum PureSignalSpecification {
    /// Operator requiring no parameters beyond its inputs.
    Simple {
        /// Closed operator kind.
        operator: PureSignalOperator,
        /// Overflow policy.
        overflow: SignalOverflow,
    },
    /// Exact rational multiply or divide.
    RatioArithmetic {
        /// Multiply or divide operator.
        operator: PureSignalOperator,
        /// Exact ratio.
        ratio: ExactRatio,
        /// Rounding policy.
        rounding: SignalRounding,
        /// Overflow policy.
        overflow: SignalOverflow,
    },
    /// Explicit clamp bounds.
    Clamp {
        /// Inclusive minimum.
        minimum: SignalValue,
        /// Inclusive maximum.
        maximum: SignalValue,
        /// Overflow policy.
        overflow: SignalOverflow,
    },
    /// Piecewise-constant lookup.
    LookupStep {
        /// Ordered input/output points.
        points: Vec<(SignalValue, SignalValue)>,
        /// Behavior below the first key.
        before: SignalBoundaryBehavior,
        /// Behavior above the last key.
        after: SignalBoundaryBehavior,
    },
    /// Piecewise-linear lookup.
    PiecewiseLinear {
        /// Ordered input/output points.
        points: Vec<(SignalValue, SignalValue)>,
        /// Rounding policy.
        rounding: SignalRounding,
        /// Overflow policy.
        overflow: SignalOverflow,
    },
    /// Exhaustive enum mapping.
    EnumMap {
        /// Input-variant/output entries.
        entries: Vec<(SignalId, SignalValue)>,
    },
    /// Explicit compatible-unit conversion.
    UnitConvert {
        /// Declared source unit.
        from_unit: SignalUnit,
        /// Declared destination unit.
        to_unit: SignalUnit,
        /// Exact conversion scale.
        ratio: ExactRatio,
        /// Exact additive offset after scaling.
        offset: ExactRatio,
        /// Rounding policy.
        rounding: SignalRounding,
        /// Overflow policy.
        overflow: SignalOverflow,
    },
    /// Domain delay.
    Delay {
        /// Positive delay in the domain's base coordinate.
        delay: u64,
        /// Hard maximum retained source samples.
        retained_samples: u32,
    },
    /// Fixed-cadence sample and hold.
    SampleHold {
        /// Positive cadence.
        cadence: u64,
        /// Cadence epoch.
        epoch: SignalCoordinate,
        /// Hard maximum retained source samples.
        retained_samples: u32,
    },
    /// Bounded window aggregation.
    Window {
        /// Minimum, maximum, or mean operator.
        operator: PureSignalOperator,
        /// Positive window width.
        window: u64,
        /// Explicit sampling cadence, or zero for source change points.
        sampling_cadence: u64,
        /// Hard retained-sample bound.
        retained_samples: u32,
        /// Rounding policy used by means.
        rounding: SignalRounding,
        /// Overflow policy.
        overflow: SignalOverflow,
    },
    /// Spatial distance.
    Distance {
        /// Closed metric identifier.
        metric: SignalId,
        /// Rounding policy.
        rounding: SignalRounding,
    },
    /// Zone membership test.
    ZoneContains {
        /// Zone identifier.
        zone: SignalId,
    },
    /// Spatial field sample.
    FieldSample,
    /// Orientation delta.
    OrientationDelta {
        /// Closed orientation convention.
        convention: SignalId,
    },
    /// Event merge with fixed same-coordinate source-then-sequence ordering.
    MergeEvents {
        /// Exclusive upper bound for each source's local same-coordinate sequence.
        source_sequence_limit: u64,
    },
    /// Event gate.
    GateEvents,
}

/// Closed stateful-node schemas for evaluator version 1.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(tag = "kind", content = "parameters", rename_all = "snake_case")]
pub enum StatefulSignalSpecification {
    /// Boolean hysteresis.
    Hysteresis {
        /// Initial Boolean state.
        initial: bool,
        /// Inclusive set threshold.
        set_when: SignalValue,
        /// Inclusive clear threshold.
        clear_when: SignalValue,
        /// Minimum residence after a transition.
        minimum_residence_nanos: u64,
    },
    /// Residence-based debounce.
    Debounce {
        /// Initial committed value.
        initial: SignalValue,
        /// Required residence.
        residence_nanos: u64,
    },
    /// Exact bounded integrator.
    Integrator {
        /// Initial accumulator.
        initial: SignalValue,
        /// Zero selects source change points; otherwise this is a cadence.
        cadence_nanos: u64,
        /// Number of virtual nanoseconds represented by one input-rate unit.
        time_unit_nanos: u64,
        /// Rounding policy.
        rounding: SignalRounding,
        /// Overflow policy.
        overflow: SignalOverflow,
    },
    /// Fixed-cadence leaky integrator.
    LeakyIntegrator {
        /// Initial accumulator.
        initial: SignalValue,
        /// Positive cadence.
        cadence_nanos: u64,
        /// Number of virtual nanoseconds represented by one input-rate unit.
        time_unit_nanos: u64,
        /// Exact decay per cadence.
        decay_ratio: ExactRatio,
        /// Maximum number of cadence transitions processed by one evaluation.
        maximum_catch_up_steps: u32,
        /// Rounding policy.
        rounding: SignalRounding,
        /// Overflow policy.
        overflow: SignalOverflow,
    },
    /// Closed finite state machine.
    FiniteStateMachine {
        /// Closed state identifiers.
        states: Vec<SignalId>,
        /// Initial state.
        initial: SignalId,
        /// Exhaustive transition table.
        transitions: Vec<StateMachineTransition>,
        /// Closed unmatched-event policy.
        unmatched_event: SignalId,
    },
    /// Exact-probability finite Markov chain.
    MarkovChain {
        /// Closed state identifiers.
        states: Vec<SignalId>,
        /// Initial state.
        initial: SignalId,
        /// Transition opportunity identifier.
        opportunity: SignalId,
        /// Row-major exact probabilities in millionths.
        probability_rows: Vec<Vec<u32>>,
    },
    /// Good/bad burst process.
    BurstProcess {
        /// Whether the initial state is bad.
        initial_bad: bool,
        /// Good-to-bad probability in millionths.
        good_to_bad_millionths: u32,
        /// Bad-to-good probability in millionths.
        bad_to_good_millionths: u32,
        /// Transition opportunity identifier.
        opportunity: SignalId,
    },
    /// Bounded event counter.
    Counter {
        /// Initial count.
        initial: u64,
        /// Inclusive maximum count.
        maximum: u64,
        /// Overflow policy.
        overflow: SignalOverflow,
        /// Optional reset-event schema.
        reset_event: Option<SignalId>,
    },
    /// Bounded service and backlog model.
    QueueModel {
        /// Maximum queued entries.
        capacity: u32,
        /// Closed queue discipline.
        discipline: SignalId,
        /// Closed queue-overflow policy.
        overflow: SignalId,
    },
}

/// One finite-state-machine transition.
#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(deny_unknown_fields)]
pub struct StateMachineTransition {
    /// Source state.
    pub from: SignalId,
    /// Input event variant.
    pub event: SignalId,
    /// Optional Boolean guard signal.
    pub guard: Option<SignalId>,
    /// Destination state.
    pub to: SignalId,
    /// Optional emitted event variant.
    pub emit: Option<SignalId>,
    /// Bounded timer operations in stable order.
    pub timer_operations: Vec<StateMachineTimerOperation>,
}

/// One closed finite-state-machine timer operation.
#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(deny_unknown_fields)]
#[serde(tag = "kind", content = "parameters", rename_all = "snake_case")]
pub enum StateMachineTimerOperation {
    /// Starts or replaces a named timer.
    Start {
        /// Timer identifier.
        timer: SignalId,
        /// Positive duration.
        duration_nanos: u64,
    },
    /// Cancels a named timer.
    Cancel {
        /// Timer identifier.
        timer: SignalId,
    },
}

/// Parameters shared by source, pure, and stateful node variants.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(tag = "kind", content = "parameters", rename_all = "snake_case")]
pub enum SignalNodeKind {
    /// Literal constant source.
    Constant {
        /// Immutable literal.
        value: SignalValue,
    },
    /// Registered analytic, trace, spatial, telemetry, or stochastic source.
    Source(SignalSourceSpecification),
    /// Registered pure operator.
    Pure(PureSignalSpecification),
    /// Registered bounded stateful operator.
    Stateful {
        /// Closed stateful-node schema.
        specification: StatefulSignalSpecification,
        /// Maximum serialized state bytes reserved by this node.
        state_bytes: u64,
    },
}

/// One node in a typed signal program.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignalNode {
    /// Stable node identifier.
    pub id: SignalId,
    /// Evaluation domain.
    pub domain: SignalDomain,
    /// Static output shape.
    pub output: SignalShape,
    /// Input node identifiers in semantic order.
    pub inputs: Vec<SignalId>,
    /// Closed node behavior and parameters.
    pub kind: SignalNodeKind,
}

/// A validated, canonical, content-addressed signal graph.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignalProgram {
    nodes: Vec<SignalNode>,
    exported_outputs: Vec<SignalId>,
    limits: SignalResourceLimits,
    canonical_material: String,
    id: ContentHash,
}

impl SignalProgram {
    /// Validates and canonicalizes an authored signal graph.
    ///
    /// Presentation order does not affect the returned node order or identity.
    /// Every node must contribute to an explicitly exported output.
    ///
    /// # Errors
    ///
    /// Returns [`SignalProgramError`] when identifiers, types, units, limits,
    /// parameter tables, graph edges, cycles, depth, or reachability violate the
    /// closed evaluator contract.
    pub fn new(
        nodes: Vec<SignalNode>,
        exported_outputs: Vec<SignalId>,
        limits: SignalResourceLimits,
    ) -> Result<Self, SignalProgramError> {
        limits.validate()?;
        let canonical = validate_and_order(nodes, &exported_outputs, limits)?;
        let mut exports = exported_outputs;
        exports.sort();
        if let Some(pair) = exports.windows(2).find(|pair| pair[0] == pair[1]) {
            return Err(SignalProgramError::DuplicateExport {
                id: pair[0].clone(),
            });
        }
        let material = program_material(&canonical, &exports, limits);
        let id = ContentHash::from_canonical_material("crucible.signal-program.v2", &material);
        Ok(Self {
            nodes: canonical,
            exported_outputs: exports,
            limits,
            canonical_material: material,
            id,
        })
    }

    /// Returns nodes in canonical topological order with stable ID tie-breaking.
    #[must_use]
    pub fn nodes(&self) -> &[SignalNode] {
        &self.nodes
    }

    /// Returns exported outputs in canonical identifier order.
    #[must_use]
    pub fn exported_outputs(&self) -> &[SignalId] {
        &self.exported_outputs
    }

    /// Returns the scenario-declared resource limits.
    #[must_use]
    pub const fn limits(&self) -> SignalResourceLimits {
        self.limits
    }

    /// Returns the content identity of this evaluator-versioned program.
    #[must_use]
    pub const fn id(&self) -> ContentHash {
        self.id
    }

    /// Returns the exact material used to compute [`Self::id`].
    #[must_use]
    pub fn canonical_material(&self) -> &str {
        &self.canonical_material
    }

    /// Returns the static shape of an exported output.
    #[must_use]
    pub fn exported_shape(&self, id: &SignalId) -> Option<&SignalShape> {
        if self.exported_outputs.binary_search(id).is_err() {
            return None;
        }
        self.nodes
            .iter()
            .find(|node| &node.id == id)
            .map(|node| &node.output)
    }

    /// Returns an exported node's complete validated declaration.
    #[must_use]
    pub fn exported_node(&self, id: &SignalId) -> Option<&SignalNode> {
        if self.exported_outputs.binary_search(id).is_err() {
            return None;
        }
        self.nodes.iter().find(|node| &node.id == id)
    }
}
