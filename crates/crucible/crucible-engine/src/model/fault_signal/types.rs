//! Scalar, shape, unit, domain, limit, and arithmetic-policy types for signal programs.

use super::codec_util::hex_bytes;
use super::error::SignalProgramError;
use super::fallible_decode;
use super::signal_id::SignalId;
use super::value_type::SignalVectorElementType;

/// Semantic version of the signal evaluator implemented by this crate.
pub const SIGNAL_EVALUATOR_VERSION: u16 = 2;

/// Hard maximum number of nodes in one signal program.
pub const HARD_SIGNAL_NODE_LIMIT: u32 = 65_536;

/// Hard maximum number of directed input edges in one signal program.
pub const HARD_SIGNAL_EDGE_LIMIT: u32 = 262_144;

/// Hard maximum number of inputs accepted by one signal node.
pub const HARD_SIGNAL_INPUTS_PER_NODE_LIMIT: u16 = 256;

/// Hard maximum depth of a signal graph.
pub const HARD_SIGNAL_GRAPH_DEPTH_LIMIT: u16 = 4_096;

/// Hard maximum bytes retained by all stateful signal nodes.
pub const HARD_SIGNAL_STATE_BYTES_LIMIT: u64 = 268_435_456;

/// Hard maximum encoded authored parameters retained by one signal program.
pub const HARD_SIGNAL_AUTHORED_PAYLOAD_BYTES_LIMIT: u64 = 16_777_216;

/// Hard maximum opaque bytes carried by one literal value.
pub const HARD_SIGNAL_LITERAL_BYTES_PER_VALUE: usize = 16_777_216;

/// Hard maximum state count in one finite state machine or Markov chain.
pub const HARD_SIGNAL_STATES_PER_NODE_LIMIT: u32 = 65_536;

/// Hard maximum transitions in one finite state machine.
pub const HARD_SIGNAL_TRANSITIONS_PER_NODE_LIMIT: u32 = 262_144;

/// Hard maximum lookup points in one source or operator node.
pub const HARD_SIGNAL_LOOKUP_POINTS_PER_NODE_LIMIT: u32 = 1_048_576;

/// Default admission limits for a signal program.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignalResourceLimits {
    /// Maximum number of nodes.
    pub nodes: u32,
    /// Maximum number of directed input edges.
    pub edges: u32,
    /// Maximum inputs accepted by one node.
    pub inputs_per_node: u16,
    /// Maximum graph depth.
    pub graph_depth: u16,
    /// Maximum aggregate state retained by stateful nodes.
    pub state_bytes: u64,
    /// Maximum aggregate encoded authored node parameters.
    pub authored_payload_bytes: u64,
    /// Maximum states in one finite state machine or Markov chain.
    pub states_per_node: u32,
    /// Maximum transitions in one finite state machine.
    pub transitions_per_node: u32,
    /// Maximum explicit lookup or source points in one node.
    pub lookup_points_per_node: u32,
}

impl Default for SignalResourceLimits {
    fn default() -> Self {
        Self {
            nodes: 16_384,
            edges: 65_536,
            inputs_per_node: 64,
            graph_depth: HARD_SIGNAL_GRAPH_DEPTH_LIMIT,
            state_bytes: 67_108_864,
            authored_payload_bytes: 1_048_576,
            states_per_node: 4_096,
            transitions_per_node: 16_384,
            lookup_points_per_node: 65_536,
        }
    }
}

impl SignalResourceLimits {
    /// Validates configured limits against the compiled hard ceilings.
    ///
    /// # Errors
    ///
    /// Returns [`SignalProgramError::LimitAboveHardCeiling`] when any configured
    /// limit exceeds its corresponding compiled ceiling, or
    /// [`SignalProgramError::ZeroLimit`] when a limit is zero.
    pub fn validate(self) -> Result<(), SignalProgramError> {
        check_limit(
            "signal_nodes",
            u64::from(self.nodes),
            u64::from(HARD_SIGNAL_NODE_LIMIT),
        )?;
        check_limit(
            "signal_edges",
            u64::from(self.edges),
            u64::from(HARD_SIGNAL_EDGE_LIMIT),
        )?;
        check_limit(
            "signal_inputs_per_node",
            u64::from(self.inputs_per_node),
            u64::from(HARD_SIGNAL_INPUTS_PER_NODE_LIMIT),
        )?;
        check_limit(
            "signal_graph_depth",
            u64::from(self.graph_depth),
            u64::from(HARD_SIGNAL_GRAPH_DEPTH_LIMIT),
        )?;
        check_limit(
            "signal_state_bytes",
            self.state_bytes,
            HARD_SIGNAL_STATE_BYTES_LIMIT,
        )?;
        check_limit(
            "signal_authored_payload_bytes",
            self.authored_payload_bytes,
            HARD_SIGNAL_AUTHORED_PAYLOAD_BYTES_LIMIT,
        )?;
        check_limit(
            "state_machine_states_per_node",
            u64::from(self.states_per_node),
            u64::from(HARD_SIGNAL_STATES_PER_NODE_LIMIT),
        )?;
        check_limit(
            "state_machine_transitions_per_node",
            u64::from(self.transitions_per_node),
            u64::from(HARD_SIGNAL_TRANSITIONS_PER_NODE_LIMIT),
        )?;
        check_limit(
            "lookup_points_per_node",
            u64::from(self.lookup_points_per_node),
            u64::from(HARD_SIGNAL_LOOKUP_POINTS_PER_NODE_LIMIT),
        )
    }
}

fn check_limit(field: &'static str, configured: u64, hard: u64) -> Result<(), SignalProgramError> {
    if configured == 0 {
        return Err(SignalProgramError::ZeroLimit { field });
    }
    if configured > hard {
        return Err(SignalProgramError::LimitAboveHardCeiling {
            field,
            configured,
            hard,
        });
    }
    Ok(())
}

/// An exact reduced rational number with a positive denominator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
pub struct ExactRatio {
    numerator: i64,
    denominator: u64,
}

impl<'de> serde::Deserialize<'de> for ExactRatio {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            numerator: i64,
            denominator: u64,
        }
        let wire = Wire::deserialize(deserializer)?;
        Self::new(wire.numerator, wire.denominator).map_err(serde::de::Error::custom)
    }
}

impl ExactRatio {
    /// Builds an exact rational that is already in lowest terms.
    ///
    /// # Errors
    ///
    /// Returns [`SignalProgramError::InvalidRatio`] for a zero denominator or a
    /// fraction that is not reduced.
    pub fn new(numerator: i64, denominator: u64) -> Result<Self, SignalProgramError> {
        if denominator == 0 || gcd(numerator.unsigned_abs(), denominator) != 1 {
            return Err(SignalProgramError::InvalidRatio {
                numerator,
                denominator,
            });
        }
        Ok(Self {
            numerator,
            denominator,
        })
    }

    /// Returns the signed numerator.
    #[must_use]
    pub const fn numerator(self) -> i64 {
        self.numerator
    }

    /// Returns the positive denominator.
    #[must_use]
    pub const fn denominator(self) -> u64 {
        self.denominator
    }
}

fn gcd(mut left: u64, mut right: u64) -> u64 {
    while right != 0 {
        let remainder = left % right;
        left = right;
        right = remainder;
    }
    left
}

/// Closed scalar and aggregate value types understood by signal programs.
#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "snake_case")]
pub enum SignalValueType {
    /// Boolean state.
    Bool,
    /// Signed 64-bit integer.
    I64,
    /// Unsigned 64-bit integer.
    U64,
    /// Exact rational.
    Ratio,
    /// Unsigned duration in virtual nanoseconds.
    DurationNanos,
    /// Unsigned rate per second.
    RatePerSecond,
    /// Probability in millionths from zero through one million.
    ProbabilityMillionths,
    /// Variant from a named closed enum schema.
    Enum(SignalId),
    /// Event from a named closed event schema.
    Event(SignalId),
    /// Two scalar quantities of `element`.
    Vector2(SignalVectorElementType),
    /// Three scalar quantities of `element`.
    Vector3(SignalVectorElementType),
    /// Bounded opaque bytes used only by registered event and trace schemas.
    Bytes,
}

impl SignalValueType {
    pub(super) fn material(&self) -> String {
        match self {
            Self::Bool => String::from("bool"),
            Self::I64 => String::from("i64"),
            Self::U64 => String::from("u64"),
            Self::Ratio => String::from("ratio"),
            Self::DurationNanos => String::from("duration_nanos"),
            Self::RatePerSecond => String::from("rate_per_second"),
            Self::ProbabilityMillionths => String::from("probability_millionths"),
            Self::Enum(schema) => format!("enum:{}", schema.as_str()),
            Self::Event(schema) => format!("event:{}", schema.as_str()),
            Self::Vector2(element) => format!("vector2:{}", element.material()),
            Self::Vector3(element) => format!("vector3:{}", element.material()),
            Self::Bytes => String::from("bytes"),
        }
    }

    /// Returns whether this type participates in registered exact arithmetic.
    #[must_use]
    pub const fn is_numeric(&self) -> bool {
        matches!(
            self,
            Self::I64
                | Self::U64
                | Self::Ratio
                | Self::DurationNanos
                | Self::RatePerSecond
                | Self::ProbabilityMillionths
        )
    }

    pub(super) fn is_signed(&self) -> bool {
        matches!(self, Self::I64 | Self::Ratio)
    }
}

/// Closed physical units accepted by signal schema version 1.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "snake_case")]
pub enum SignalUnit {
    /// Unitless quantity.
    Dimensionless,
    /// Virtual nanoseconds.
    VirtualNanoseconds,
    /// Millimetres.
    Millimetres,
    /// Squared millimetres.
    SquareMillimetres,
    /// Millimetres per second.
    MillimetresPerSecond,
    /// Millidegrees.
    Millidegrees,
    /// Millidegrees Celsius.
    Millicelsius,
    /// Microvolts.
    Microvolts,
    /// Microamps.
    Microamps,
    /// Microwatts.
    Microwatts,
    /// Femtowatts.
    Femtowatts,
    /// Microjoules.
    Microjoules,
    /// Millidecibels.
    Millidecibels,
    /// Millidecibel-milliwatts.
    MillidecibelMilliwatts,
    /// Kilohertz.
    Kilohertz,
    /// Bits per second.
    BitsPerSecond,
    /// Bytes per second.
    BytesPerSecond,
    /// Operations per second.
    OperationsPerSecond,
    /// Parts per million.
    PartsPerMillion,
    /// Probability millionths.
    ProbabilityMillionths,
    /// Micrometres per second squared.
    MicrometresPerSecondSquared,
    /// Micrometres per hour.
    MicrometresPerHour,
}

impl SignalUnit {
    pub(super) fn material(self) -> &'static str {
        match self {
            Self::Dimensionless => "dimensionless",
            Self::VirtualNanoseconds => "virtual_nanoseconds",
            Self::Millimetres => "millimetres",
            Self::SquareMillimetres => "square_millimetres",
            Self::MillimetresPerSecond => "millimetres_per_second",
            Self::Millidegrees => "millidegrees",
            Self::Millicelsius => "millicelsius",
            Self::Microvolts => "microvolts",
            Self::Microamps => "microamps",
            Self::Microwatts => "microwatts",
            Self::Femtowatts => "femtowatts",
            Self::Microjoules => "microjoules",
            Self::Millidecibels => "millidecibels",
            Self::MillidecibelMilliwatts => "millidecibel_milliwatts",
            Self::Kilohertz => "kilohertz",
            Self::BitsPerSecond => "bits_per_second",
            Self::BytesPerSecond => "bytes_per_second",
            Self::OperationsPerSecond => "operations_per_second",
            Self::PartsPerMillion => "parts_per_million",
            Self::ProbabilityMillionths => "probability_millionths",
            Self::MicrometresPerSecondSquared => "micrometres_per_second_squared",
            Self::MicrometresPerHour => "micrometres_per_hour",
        }
    }
}

/// Complete static shape of one signal output.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
pub struct SignalShape {
    /// Value representation.
    pub value_type: SignalValueType,
    /// Physical unit.
    pub unit: SignalUnit,
    /// Base-ten exponent applied to the stored integer or rational.
    pub scale_decimal_exponent: i8,
}

impl<'de> serde::Deserialize<'de> for SignalShape {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            value_type: SignalValueType,
            unit: SignalUnit,
            scale_decimal_exponent: i8,
        }
        let wire = Wire::deserialize(deserializer)?;
        Self::new(wire.value_type, wire.unit, wire.scale_decimal_exponent)
            .map_err(serde::de::Error::custom)
    }
}

impl SignalShape {
    /// Builds and validates a signal shape.
    ///
    /// # Errors
    ///
    /// Returns [`SignalProgramError::InvalidShape`] when the type, unit, or
    /// decimal scale combination is not legal in schema version 1.
    pub fn new(
        value_type: SignalValueType,
        unit: SignalUnit,
        scale_decimal_exponent: i8,
    ) -> Result<Self, SignalProgramError> {
        let shape = Self {
            value_type,
            unit,
            scale_decimal_exponent,
        };
        shape.validate()?;
        Ok(shape)
    }

    pub(super) fn validate(&self) -> Result<(), SignalProgramError> {
        let scale_ok = (-18..=18).contains(&self.scale_decimal_exponent);
        let fixed_zero = matches!(self.unit, SignalUnit::VirtualNanoseconds);
        let unit_ok = match &self.value_type {
            SignalValueType::Bool | SignalValueType::Enum(_) | SignalValueType::Event(_) => {
                self.unit == SignalUnit::Dimensionless && self.scale_decimal_exponent == 0
            }
            SignalValueType::Bytes => {
                self.unit == SignalUnit::Dimensionless && self.scale_decimal_exponent == 0
            }
            SignalValueType::DurationNanos => {
                self.unit == SignalUnit::VirtualNanoseconds && self.scale_decimal_exponent == 0
            }
            SignalValueType::ProbabilityMillionths => {
                self.unit == SignalUnit::ProbabilityMillionths && self.scale_decimal_exponent == 0
            }
            SignalValueType::Vector2(_) | SignalValueType::Vector3(_) => true,
            SignalValueType::I64
            | SignalValueType::U64
            | SignalValueType::Ratio
            | SignalValueType::RatePerSecond => !fixed_zero || self.scale_decimal_exponent == 0,
        };
        if !scale_ok || !unit_ok {
            return Err(SignalProgramError::InvalidShape {
                value_type: self.value_type.material(),
                unit: self.unit.material(),
                scale_decimal_exponent: self.scale_decimal_exponent,
            });
        }
        Ok(())
    }

    pub(super) fn material(&self) -> String {
        format!(
            "{}|{}|{}",
            self.value_type.material(),
            self.unit.material(),
            self.scale_decimal_exponent
        )
    }
}

/// Canonical literal carried by a constant or analytic signal node.
#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(deny_unknown_fields)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum SignalValue {
    /// Boolean value.
    Bool(bool),
    /// Signed integer value.
    I64(i64),
    /// Unsigned integer value.
    U64(u64),
    /// Exact rational value.
    Ratio(ExactRatio),
    /// Duration in virtual nanoseconds.
    DurationNanos(u64),
    /// Rate per second.
    RatePerSecond(u64),
    /// Probability in millionths.
    ProbabilityMillionths(u32),
    /// Closed enum variant.
    Enum {
        /// Enum schema.
        schema: SignalId,
        /// Variant identifier.
        variant: SignalId,
    },
    /// Typed canonical event payload.
    Event {
        /// Event schema.
        schema: SignalId,
        /// Canonical bounded payload bytes.
        #[serde(deserialize_with = "fallible_decode::deserialize_vec")]
        payload: Vec<u8>,
    },
    /// Two numeric components.
    Vector2(#[serde(deserialize_with = "fallible_decode::deserialize_vec")] Vec<SignalValue>),
    /// Three numeric components.
    Vector3(#[serde(deserialize_with = "fallible_decode::deserialize_vec")] Vec<SignalValue>),
    /// Bounded opaque bytes.
    Bytes(#[serde(deserialize_with = "fallible_decode::deserialize_vec")] Vec<u8>),
}

impl SignalValue {
    /// Returns the closed value type when this literal is structurally valid.
    #[must_use]
    pub fn value_type(&self) -> Option<SignalValueType> {
        match self {
            Self::Bool(_) => Some(SignalValueType::Bool),
            Self::I64(_) => Some(SignalValueType::I64),
            Self::U64(_) => Some(SignalValueType::U64),
            Self::Ratio(_) => Some(SignalValueType::Ratio),
            Self::DurationNanos(_) => Some(SignalValueType::DurationNanos),
            Self::RatePerSecond(_) => Some(SignalValueType::RatePerSecond),
            Self::ProbabilityMillionths(value) if *value <= 1_000_000 => {
                Some(SignalValueType::ProbabilityMillionths)
            }
            Self::ProbabilityMillionths(_) => None,
            Self::Enum { schema, .. } => Some(SignalValueType::Enum(schema.clone())),
            Self::Event { schema, payload }
                if payload.len() <= HARD_SIGNAL_LITERAL_BYTES_PER_VALUE =>
            {
                Some(SignalValueType::Event(schema.clone()))
            }
            Self::Event { .. } => None,
            Self::Vector2(values) if values.len() == 2 => homogeneous_vector_type(values, true),
            Self::Vector3(values) if values.len() == 3 => homogeneous_vector_type(values, false),
            Self::Vector2(_) | Self::Vector3(_) => None,
            Self::Bytes(value) if value.len() <= HARD_SIGNAL_LITERAL_BYTES_PER_VALUE => {
                Some(SignalValueType::Bytes)
            }
            Self::Bytes(_) => None,
        }
    }

    pub(super) fn material(&self) -> String {
        match self {
            Self::Bool(value) => format!("bool:{value}"),
            Self::I64(value) => format!("i64:{value}"),
            Self::U64(value) => format!("u64:{value}"),
            Self::Ratio(value) => {
                format!("ratio:{}/{}", value.numerator(), value.denominator())
            }
            Self::DurationNanos(value) => format!("duration_nanos:{value}"),
            Self::RatePerSecond(value) => format!("rate_per_second:{value}"),
            Self::ProbabilityMillionths(value) => format!("probability_millionths:{value}"),
            Self::Enum { schema, variant } => {
                format!("enum:{}:{}", schema.as_str(), variant.as_str())
            }
            Self::Event { schema, payload } => {
                format!("event:{}:{}", schema.as_str(), hex_bytes(payload))
            }
            Self::Vector2(values) => vector_material("vector2", values),
            Self::Vector3(values) => vector_material("vector3", values),
            Self::Bytes(value) => format!("bytes:{}", hex_bytes(value)),
        }
    }
}

fn homogeneous_vector_type(values: &[SignalValue], vector2: bool) -> Option<SignalValueType> {
    let first = values.first()?.value_type()?;
    if !first.is_numeric() || matches!(first, SignalValueType::Ratio) {
        return None;
    }
    if values
        .iter()
        .any(|value| value.value_type().as_ref() != Some(&first))
    {
        return None;
    }
    if vector2 {
        Some(SignalValueType::Vector2(first.try_into().ok()?))
    } else {
        Some(SignalValueType::Vector3(first.try_into().ok()?))
    }
}

fn vector_material(kind: &str, values: &[SignalValue]) -> String {
    let components = values
        .iter()
        .map(SignalValue::material)
        .collect::<Vec<_>>()
        .join(",");
    format!("{kind}:[{components}]")
}

/// Coordinate domain in which a signal node may be evaluated.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "snake_case")]
pub enum SignalDomain {
    /// Global virtual time in exact logical ticks.
    VirtualTime,
    /// Node and retired-instruction coordinate.
    NodeCounter,
    /// Stable hardware-operation opportunity.
    Operation,
    /// Position and optional orientation.
    Spatial,
    /// Typed event sequence.
    Event,
    /// Prior checkpointed model state.
    State,
}

impl SignalDomain {
    pub(super) fn material(self) -> &'static str {
        match self {
            Self::VirtualTime => "virtual_time",
            Self::NodeCounter => "node_counter",
            Self::Operation => "operation",
            Self::Spatial => "spatial",
            Self::Event => "event",
            Self::State => "state",
        }
    }
}

/// Explicit behavior when fixed-width arithmetic would overflow.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "snake_case")]
pub enum SignalOverflow {
    /// Stop evaluation with an error.
    Error,
    /// Clamp to the declared output type's boundary.
    Saturate,
}

/// Exact rounding rule for rational arithmetic.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "snake_case")]
pub enum SignalRounding {
    /// Round toward negative infinity.
    Floor,
    /// Round toward positive infinity.
    Ceiling,
    /// Round toward zero.
    TowardZero,
    /// Round away from zero.
    AwayFromZero,
    /// Round to nearest, choosing the even result on a tie.
    NearestTiesToEven,
}
