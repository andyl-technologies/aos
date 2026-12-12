/-!
# Exact-rational fault-signal value types, arithmetic, rounding, and `integerSquareRoot`

Complete closed value system and checked/saturating exact integer/rational
arithmetic matching
`crates/crucible/crucible-engine/src/model/fault_signal/mod.rs`,
`value_type.rs`, `evaluator/math/arithmetic.rs`, and
`evaluator/math/spatial_and_stateful.rs` bit-for-bit.

## Theorems

* `gcd_pos_of_pos`: `Nat.gcd a b > 0` whenever `b > 0`.
* `integerSquareRoot_floor_spec`: for every `n : Nat`,
  `r = integerSquareRoot n .floor` satisfies `r * r ≤ n < (r + 1) * (r + 1)`.
* `ratio_canonical_deterministic`: `ExactRatio.fromInt128` is a deterministic
  function producing canonical lowest-terms fractions with positive denominator.
* `values_closed_enum_count`: exact cardinality and duplicate-free completeness
  of `SignalValueTypeTag.all` (12), `SignalVectorElementType.all` (5),
  `SignalUnit.all` (22), `SignalDomain.all` (6), `SignalRounding.all` (5), and
  `SignalOverflow.all` (2).
-/

namespace Crucible.Engine.FaultSignal.Values

/-! ## Width and scaling constants -/

/-- Simulation logical ticks per virtual nanosecond (`SIM_TICKS_PER_NS = 1000`). -/
def SIM_TICKS_PER_NS : Nat := 1000

/-- Maximum probability in millionths (`1_000_000` = 100%). -/
def PROBABILITY_MAX : Nat := 1000000

/-- Minimum signed 64-bit integer (`i64::MIN`). -/
def I64_MIN : Int := -9223372036854775808

/-- Maximum signed 64-bit integer (`i64::MAX`). -/
def I64_MAX : Int := 9223372036854775807

/-- Maximum unsigned 64-bit integer (`u64::MAX`). -/
def U64_MAX : Nat := 18446744073709551615

/-- Maximum unsigned 32-bit integer (`u32::MAX`). -/
def U32_MAX : Nat := 4294967295

/-- Minimum signed 128-bit integer (`i128::MIN`). -/
def I128_MIN : Int := -170141183460469231731687303715884105728

/-- Maximum signed 128-bit integer (`i128::MAX`). -/
def I128_MAX : Int := 170141183460469231731687303715884105727

/-- Maximum unsigned 128-bit integer (`u128::MAX`). -/
def U128_MAX : Nat := 340282366920938463463374607431768211455

/-- Hard maximum opaque bytes carried by one literal value (`16 MiB`). -/
def HARD_SIGNAL_LITERAL_BYTES_PER_VALUE : Nat := 16777216

/-! ## Closed enumerations -/

/-- Explicit behavior when fixed-width arithmetic would overflow. -/
inductive SignalOverflow where
  /-- Fail closed with an arithmetic overflow error. -/
  | error
  /-- Clamp to the declared output type's boundary. -/
  | saturate
  deriving DecidableEq, Repr, BEq

namespace SignalOverflow

/-- All accepted overflow policies in canonical order. -/
def all : List SignalOverflow := [.error, .saturate]

/-- Canonical schema spelling matching Rust `serde(rename_all = "snake_case")`. -/
def asStr : SignalOverflow → String
  | .error => "error"
  | .saturate => "saturate"

end SignalOverflow

/-- Exact rounding rule for rational division and integer square roots. -/
inductive SignalRounding where
  /-- Round toward negative infinity. -/
  | floor
  /-- Round toward positive infinity. -/
  | ceiling
  /-- Round toward zero (truncate). -/
  | towardZero
  /-- Round away from zero. -/
  | awayFromZero
  /-- Round to nearest, choosing the even integer on an exact tie. -/
  | nearestTiesToEven
  deriving DecidableEq, Repr, BEq

namespace SignalRounding

/-- All accepted rounding policies in canonical order. -/
def all : List SignalRounding :=
  [.floor, .ceiling, .towardZero, .awayFromZero, .nearestTiesToEven]

/-- Canonical schema spelling matching Rust `serde(rename_all = "snake_case")`. -/
def asStr : SignalRounding → String
  | .floor => "floor"
  | .ceiling => "ceiling"
  | .towardZero => "toward_zero"
  | .awayFromZero => "away_from_zero"
  | .nearestTiesToEven => "nearest_ties_to_even"

end SignalRounding

/-- Coordinate domain in which a signal node may be evaluated. -/
inductive SignalDomain where
  /-- Global virtual time in exact logical ticks. -/
  | virtualTime
  /-- Node and retired-instruction coordinate. -/
  | nodeCounter
  /-- Stable hardware-operation opportunity. -/
  | operation
  /-- Position and optional orientation. -/
  | spatial
  /-- Typed event sequence. -/
  | event
  /-- Prior checkpointed model state. -/
  | state
  deriving DecidableEq, Repr, BEq

namespace SignalDomain

/-- All accepted signal domains in canonical order. -/
def all : List SignalDomain :=
  [.virtualTime, .nodeCounter, .operation, .spatial, .event, .state]

/-- Canonical schema spelling matching Rust. -/
def asStr : SignalDomain → String
  | .virtualTime => "virtual_time"
  | .nodeCounter => "node_counter"
  | .operation => "operation"
  | .spatial => "spatial"
  | .event => "event"
  | .state => "state"

end SignalDomain

/-- Closed allocation-free scalar types admitted as vector elements. -/
inductive SignalVectorElementType where
  | i64
  | u64
  | durationNanos
  | ratePerSecond
  | probabilityMillionths
  deriving DecidableEq, Repr, BEq

namespace SignalVectorElementType

/-- All accepted vector element types in canonical order. -/
def all : List SignalVectorElementType :=
  [.i64, .u64, .durationNanos, .ratePerSecond, .probabilityMillionths]

/-- Canonical schema spelling matching Rust. -/
def asStr : SignalVectorElementType → String
  | .i64 => "i64"
  | .u64 => "u64"
  | .durationNanos => "duration_nanos"
  | .ratePerSecond => "rate_per_second"
  | .probabilityMillionths => "probability_millionths"

end SignalVectorElementType

/-- Discriminant tag of `SignalValueType` for closed-world enumeration. -/
inductive SignalValueTypeTag where
  | bool
  | i64
  | u64
  | ratio
  | durationNanos
  | ratePerSecond
  | probabilityMillionths
  | enum
  | event
  | vector2
  | vector3
  | bytes
  deriving DecidableEq, Repr, BEq

namespace SignalValueTypeTag

/-- All 12 closed signal value type tags in canonical order. -/
def all : List SignalValueTypeTag :=
  [.bool, .i64, .u64, .ratio, .durationNanos, .ratePerSecond,
   .probabilityMillionths, .enum, .event, .vector2, .vector3, .bytes]

/-- Canonical schema spelling matching Rust. -/
def asStr : SignalValueTypeTag → String
  | .bool => "bool"
  | .i64 => "i64"
  | .u64 => "u64"
  | .ratio => "ratio"
  | .durationNanos => "duration_nanos"
  | .ratePerSecond => "rate_per_second"
  | .probabilityMillionths => "probability_millionths"
  | .enum => "enum"
  | .event => "event"
  | .vector2 => "vector2"
  | .vector3 => "vector3"
  | .bytes => "bytes"

end SignalValueTypeTag

/-- Closed scalar and aggregate value types understood by signal programs. -/
inductive SignalValueType where
  | bool
  | i64
  | u64
  | ratio
  | durationNanos
  | ratePerSecond
  | probabilityMillionths
  | enum (schema : String)
  | event (schema : String)
  | vector2 (element : SignalVectorElementType)
  | vector3 (element : SignalVectorElementType)
  | bytes
  deriving DecidableEq, Repr, BEq

namespace SignalValueType

/-- Projects a `SignalValueType` to its closed discriminant tag. -/
def tag : SignalValueType → SignalValueTypeTag
  | .bool => .bool
  | .i64 => .i64
  | .u64 => .u64
  | .ratio => .ratio
  | .durationNanos => .durationNanos
  | .ratePerSecond => .ratePerSecond
  | .probabilityMillionths => .probabilityMillionths
  | .enum _ => .enum
  | .event _ => .event
  | .vector2 _ => .vector2
  | .vector3 _ => .vector3
  | .bytes => .bytes

/-- Returns whether this type participates in registered exact arithmetic. -/
def isNumeric : SignalValueType → Bool
  | .i64 | .u64 | .ratio | .durationNanos | .ratePerSecond | .probabilityMillionths => true
  | _ => false

/-- Returns whether this type is signed. -/
def isSigned : SignalValueType → Bool
  | .i64 | .ratio => true
  | _ => false

/-- Converts a scalar `SignalValueType` into a `SignalVectorElementType` when allowed. -/
def toVectorElement? : SignalValueType → Option SignalVectorElementType
  | .i64 => some .i64
  | .u64 => some .u64
  | .durationNanos => some .durationNanos
  | .ratePerSecond => some .ratePerSecond
  | .probabilityMillionths => some .probabilityMillionths
  | _ => none

end SignalValueType

/-- Converts a `SignalVectorElementType` to its corresponding scalar `SignalValueType`. -/
def SignalVectorElementType.valueType : SignalVectorElementType → SignalValueType
  | .i64 => .i64
  | .u64 => .u64
  | .durationNanos => .durationNanos
  | .ratePerSecond => .ratePerSecond
  | .probabilityMillionths => .probabilityMillionths

/-- Closed physical units accepted by signal schema version 1. -/
inductive SignalUnit where
  | dimensionless
  | virtualNanoseconds
  | millimetres
  | squareMillimetres
  | millimetresPerSecond
  | millidegrees
  | millicelsius
  | microvolts
  | microamps
  | microwatts
  | femtowatts
  | microjoules
  | millidecibels
  | millidecibelMilliwatts
  | kilohertz
  | bitsPerSecond
  | bytesPerSecond
  | operationsPerSecond
  | partsPerMillion
  | probabilityMillionths
  | micrometresPerSecondSquared
  | micrometresPerHour
  deriving DecidableEq, Repr, BEq

namespace SignalUnit

/-- All 22 closed physical units in canonical order. -/
def all : List SignalUnit :=
  [.dimensionless, .virtualNanoseconds, .millimetres, .squareMillimetres,
   .millimetresPerSecond, .millidegrees, .millicelsius, .microvolts,
   .microamps, .microwatts, .femtowatts, .microjoules, .millidecibels,
   .millidecibelMilliwatts, .kilohertz, .bitsPerSecond, .bytesPerSecond,
   .operationsPerSecond, .partsPerMillion, .probabilityMillionths,
   .micrometresPerSecondSquared, .micrometresPerHour]

/-- Canonical schema spelling matching Rust. -/
def asStr : SignalUnit → String
  | .dimensionless => "dimensionless"
  | .virtualNanoseconds => "virtual_nanoseconds"
  | .millimetres => "millimetres"
  | .squareMillimetres => "square_millimetres"
  | .millimetresPerSecond => "millimetres_per_second"
  | .millidegrees => "millidegrees"
  | .millicelsius => "millicelsius"
  | .microvolts => "microvolts"
  | .microamps => "microamps"
  | .microwatts => "microwatts"
  | .femtowatts => "femtowatts"
  | .microjoules => "microjoules"
  | .millidecibels => "millidecibels"
  | .millidecibelMilliwatts => "millidecibel_milliwatts"
  | .kilohertz => "kilohertz"
  | .bitsPerSecond => "bits_per_second"
  | .bytesPerSecond => "bytes_per_second"
  | .operationsPerSecond => "operations_per_second"
  | .partsPerMillion => "parts_per_million"
  | .probabilityMillionths => "probability_millionths"
  | .micrometresPerSecondSquared => "micrometres_per_second_squared"
  | .micrometresPerHour => "micrometres_per_hour"

end SignalUnit

/-- Complete static shape of one signal output. -/
structure SignalShape where
  /-- Value representation. -/
  valueType : SignalValueType
  /-- Physical unit. -/
  unit : SignalUnit
  /-- Base-ten exponent applied to the stored integer or rational (`-18..=18`). -/
  scaleDecimalExponent : Int := 0
  deriving DecidableEq, Repr, BEq

namespace SignalShape

/-- Validates that `valueType`, `unit`, and `scaleDecimalExponent` satisfy
schema version 1 rules, matching `SignalShape::validate` in Rust. -/
def isValid (s : SignalShape) : Bool :=
  let scaleOk := decide (-18 ≤ s.scaleDecimalExponent ∧ s.scaleDecimalExponent ≤ 18)
  let fixedZero := s.unit == .virtualNanoseconds
  let unitOk :=
    match s.valueType with
    | .bool | .enum _ | .event _ | .bytes =>
      s.unit == .dimensionless && s.scaleDecimalExponent == 0
    | .durationNanos =>
      s.unit == .virtualNanoseconds && s.scaleDecimalExponent == 0
    | .probabilityMillionths =>
      s.unit == .probabilityMillionths && s.scaleDecimalExponent == 0
    | .vector2 _ | .vector3 _ => true
    | .i64 | .u64 | .ratio | .ratePerSecond =>
      !fixedZero || s.scaleDecimalExponent == 0
  scaleOk && unitOk

end SignalShape

/-! ## Structured evaluation errors -/

/-- Deterministic signal evaluation failure matching Rust `SignalEvaluationError`. -/
inductive SignalEvalError where
  | invalidRatio
  | divisionByZero
  | arithmeticOverflow
  | typeMismatch
  | inactiveInput
  | outputShapeMismatch (node : String)
  | notExported (node : String)
  | missingNode (node : String)
  | domainMismatch (node : String) (expected actual : SignalDomain)
  | missingTelemetry (adapter target field : String)
  | opportunityIdentityRequired
  | transitionIdentityRequired
  | opportunityKindMismatch
  | samplerContractMismatch (node : String)
  | coordinateBeforeEpoch
  | incompatibleCoordinates
  | virtualTimeRequired
  | outsideSourceExtent
  | invalidRepeatExtent
  | invalidPeriod
  | unmappedEnum
  | invalidOperator
  | historyUnavailable
  | nonMonotoneEvaluation
  | nonDeterministicRepeat
  | resourceLimit
  | catchUpLimitExceeded (requested maximum : Nat)
  | keyStreamExhausted
  | unknownMetric (metric : String)
  | unknownOrientationConvention (convention : String)
  | spatialFieldRequired (node : String)
  | spatialCoordinateRequired
  | spatialFrameMismatch
  | invalidSpatialDistribution
  | spatialArtifactMismatch (node : String)
  | spatialTileKind
  | spatialTileBounds
  | spatialOutsideExtent
  | spatialArtifactIndex
  | unknownSpatialBoundary (boundary : String)
  | unknownZoneOverlap (overlap : String)
  | missingState (node : String)
  | stateVariantMismatch
  | invalidState
  | invalidProbabilityRow
  | unmatchedStateMachineEvent (state event : String)
  | queueOverflow
  | unknownQueueOverflow (policy : String)
  | traceSampleMissing
  | traceQualityRejected
  | traceDiscontinuity
  | traceEventCoordinateMismatch
  | nonMonotoneTraceMapping
  | missingTraceChannel (channel : String)
  | bindingError (reason : String)
  deriving DecidableEq, Repr, BEq

namespace SignalEvalError

/-- Stable snake_case error code for JSON serialization. -/
def code : SignalEvalError → String
  | .invalidRatio => "invalid_ratio"
  | .divisionByZero => "division_by_zero"
  | .arithmeticOverflow => "arithmetic_overflow"
  | .typeMismatch => "type_mismatch"
  | .inactiveInput => "inactive_input"
  | .outputShapeMismatch _ => "output_shape_mismatch"
  | .notExported _ => "not_exported"
  | .missingNode _ => "missing_node"
  | .domainMismatch _ _ _ => "domain_mismatch"
  | .missingTelemetry _ _ _ => "missing_telemetry"
  | .opportunityIdentityRequired => "opportunity_identity_required"
  | .transitionIdentityRequired => "transition_identity_required"
  | .opportunityKindMismatch => "opportunity_kind_mismatch"
  | .samplerContractMismatch _ => "sampler_contract_mismatch"
  | .coordinateBeforeEpoch => "coordinate_before_epoch"
  | .incompatibleCoordinates => "incompatible_coordinates"
  | .virtualTimeRequired => "virtual_time_required"
  | .outsideSourceExtent => "outside_source_extent"
  | .invalidRepeatExtent => "invalid_repeat_extent"
  | .invalidPeriod => "invalid_period"
  | .unmappedEnum => "unmapped_enum"
  | .invalidOperator => "invalid_operator"
  | .historyUnavailable => "history_unavailable"
  | .nonMonotoneEvaluation => "non_monotone_evaluation"
  | .nonDeterministicRepeat => "non_deterministic_repeat"
  | .resourceLimit => "resource_limit"
  | .catchUpLimitExceeded _ _ => "catch_up_limit_exceeded"
  | .keyStreamExhausted => "key_stream_exhausted"
  | .unknownMetric _ => "unknown_metric"
  | .unknownOrientationConvention _ => "unknown_orientation_convention"
  | .spatialFieldRequired _ => "spatial_field_required"
  | .spatialCoordinateRequired => "spatial_coordinate_required"
  | .spatialFrameMismatch => "spatial_frame_mismatch"
  | .invalidSpatialDistribution => "invalid_spatial_distribution"
  | .spatialArtifactMismatch _ => "spatial_artifact_mismatch"
  | .spatialTileKind => "spatial_tile_kind"
  | .spatialTileBounds => "spatial_tile_bounds"
  | .spatialOutsideExtent => "spatial_outside_extent"
  | .spatialArtifactIndex => "spatial_artifact_index"
  | .unknownSpatialBoundary _ => "unknown_spatial_boundary"
  | .unknownZoneOverlap _ => "unknown_zone_overlap"
  | .missingState _ => "missing_state"
  | .stateVariantMismatch => "state_variant_mismatch"
  | .invalidState => "invalid_state"
  | .invalidProbabilityRow => "invalid_probability_row"
  | .unmatchedStateMachineEvent _ _ => "unmatched_state_machine_event"
  | .queueOverflow => "queue_overflow"
  | .unknownQueueOverflow _ => "unknown_queue_overflow"
  | .traceSampleMissing => "trace_sample_missing"
  | .traceQualityRejected => "trace_quality_rejected"
  | .traceDiscontinuity => "trace_discontinuity"
  | .traceEventCoordinateMismatch => "trace_event_coordinate_mismatch"
  | .nonMonotoneTraceMapping => "non_monotone_trace_mapping"
  | .missingTraceChannel _ => "missing_trace_channel"
  | .bindingError r => r

end SignalEvalError

/-! ## Checked width guards -/

/-- Verifies `v` fits in signed 128-bit `i128`. -/
def checkI128 (v : Int) : Except SignalEvalError Int :=
  if I128_MIN ≤ v ∧ v ≤ I128_MAX then .ok v else .error .arithmeticOverflow

/-- Verifies `v` fits in unsigned 128-bit `u128`. -/
def checkU128 (v : Nat) : Except SignalEvalError Nat :=
  if v ≤ U128_MAX then .ok v else .error .arithmeticOverflow

/-- Verifies `v` fits in signed 64-bit `i64`. -/
def checkI64 (v : Int) : Except SignalEvalError Int :=
  if I64_MIN ≤ v ∧ v ≤ I64_MAX then .ok v else .error .arithmeticOverflow

/-- Verifies `v` fits in unsigned 64-bit `u64`. -/
def checkU64 (v : Nat) : Except SignalEvalError Nat :=
  if v ≤ U64_MAX then .ok v else .error .arithmeticOverflow

/-- Verifies `v` fits in unsigned 32-bit `u32`. -/
def checkU32 (v : Nat) : Except SignalEvalError Nat :=
  if v ≤ U32_MAX then .ok v else .error .arithmeticOverflow

/-- Checked `i128` addition. -/
def checkedAddI128 (a b : Int) : Except SignalEvalError Int :=
  checkI128 (a + b)

/-- Checked `i128` subtraction. -/
def checkedSubI128 (a b : Int) : Except SignalEvalError Int :=
  checkI128 (a - b)

/-- Checked `i128` multiplication. -/
def checkedMulI128 (a b : Int) : Except SignalEvalError Int :=
  checkI128 (a * b)

/-- Checked `u128` addition. -/
def checkedAddU128 (a b : Nat) : Except SignalEvalError Nat :=
  checkU128 (a + b)

/-- Checked `u128` multiplication. -/
def checkedMulU128 (a b : Nat) : Except SignalEvalError Nat :=
  checkU128 (a * b)

/-- Checked `u64` addition. -/
def checkedAddU64 (a b : Nat) : Except SignalEvalError Nat :=
  checkU64 (a + b)

/-- Checked `u64` multiplication. -/
def checkedMulU64 (a b : Nat) : Except SignalEvalError Nat :=
  checkU64 (a * b)

/-- Narrows an `i128` value to `i64` according to `overflow`. -/
def narrowI64 (v : Int) (overflow : SignalOverflow) : Except SignalEvalError Int :=
  if I64_MIN ≤ v ∧ v ≤ I64_MAX then
    .ok v
  else
    match overflow with
    | .saturate => .ok (if v < 0 then I64_MIN else I64_MAX)
    | .error => .error .arithmeticOverflow

/-- Narrows an `i128` value to `u64` according to `overflow`. -/
def narrowU64 (v : Int) (overflow : SignalOverflow) : Except SignalEvalError Nat :=
  if 0 ≤ v ∧ v ≤ (U64_MAX : Int) then
    .ok v.toNat
  else
    match overflow with
    | .saturate => .ok (if v < 0 then 0 else U64_MAX)
    | .error => .error .arithmeticOverflow

/-- Narrows an `i128` value to `probability_millionths` (`0..=1_000_000`). -/
def narrowProbability (v : Int) (overflow : SignalOverflow) : Except SignalEvalError Nat :=
  if 0 ≤ v ∧ v ≤ (PROBABILITY_MAX : Int) then
    .ok v.toNat
  else
    match overflow with
    | .saturate => .ok (if v < 0 then 0 else PROBABILITY_MAX)
    | .error => .error .arithmeticOverflow

/-! ## Exact reduced rationals (`ExactRatio`) -/

/-- An exact reduced rational number `numerator / denominator` matching Rust
`ExactRatio` (`numerator : i64`, `denominator : u64`, `denominator > 0`,
`gcd(|numerator|, denominator) = 1`). -/
structure ExactRatio where
  /-- Signed numerator in `[I64_MIN, I64_MAX]`. -/
  numerator : Int
  /-- Strictly positive denominator in `[1, U64_MAX]`. -/
  denominator : Nat
  deriving DecidableEq, Repr, BEq

namespace ExactRatio

/-- Canonical reduced-form predicate matching `ExactRatio::new`. -/
def IsCanonical (r : ExactRatio) : Prop :=
  0 < r.denominator ∧
    Nat.gcd r.numerator.natAbs r.denominator = 1 ∧
    I64_MIN ≤ r.numerator ∧ r.numerator ≤ I64_MAX ∧
    r.denominator ≤ U64_MAX

/-- Exact rational zero (`0 / 1`). -/
def zero : ExactRatio := { numerator := 0, denominator := 1 }

/-- Exact rational one (`1 / 1`). -/
def one : ExactRatio := { numerator := 1, denominator := 1 }

/-- Validates an already-reduced `ExactRatio`, matching `ExactRatio::new`. -/
def mkChecked (num : Int) (den : Nat) : Except SignalEvalError ExactRatio :=
  if den == 0 || Nat.gcd num.natAbs den != 1 ||
      !(decide (I64_MIN ≤ num ∧ num ≤ I64_MAX ∧ den ≤ U64_MAX)) then
    .error .invalidRatio
  else
    .ok { numerator := num, denominator := den }

/-- Reduces `(numerator, denominator)` by `gcd` before checking `i64`/`u64`
bounds, matching the M5 bugfix in Rust `ratio_from_i128` (`arithmetic.rs`). -/
def fromInt128 (numerator : Int) (denominator : Nat) (overflow : SignalOverflow) :
    Except SignalEvalError ExactRatio := do
  if denominator == 0 then
    .error .divisionByZero
  else if !(decide (denominator ≤ U64_MAX)) then
    .error .arithmeticOverflow
  else
    let divisor := Nat.gcd numerator.natAbs denominator
    let _ ← checkI128 (divisor : Int)
    let reducedNum := Int.tdiv numerator (divisor : Int)
    let reducedDen := denominator / divisor
    if I64_MIN ≤ reducedNum ∧ reducedNum ≤ I64_MAX then
      mkChecked reducedNum reducedDen
    else
      match overflow with
      | .saturate =>
        if reducedNum < 0 then
          mkChecked I64_MIN 1
        else
          mkChecked I64_MAX 1
      | .error => .error .arithmeticOverflow

end ExactRatio

/-! ## Complete closed `SignalValue` -/

/-- Canonical typed literal value carried by signal nodes, matching all 12
variants of Rust `SignalValue`. -/
inductive SignalValue where
  /-- Boolean value. -/
  | bool (value : Bool)
  /-- Signed 64-bit integer. -/
  | i64 (value : Int)
  /-- Unsigned 64-bit integer. -/
  | u64 (value : Nat)
  /-- Exact reduced rational. -/
  | ratio (value : ExactRatio)
  /-- Unsigned duration in virtual nanoseconds. -/
  | durationNanos (value : Nat)
  /-- Unsigned rate per second. -/
  | ratePerSecond (value : Nat)
  /-- Probability in millionths (`0..=1_000_000`). -/
  | probabilityMillionths (value : Nat)
  /-- Closed enum variant. -/
  | enum (schema variant : String)
  /-- Typed canonical event payload. -/
  | event (schema : String) (payload : ByteArray)
  /-- Two homogeneous numeric components. -/
  | vector2 (x y : SignalValue)
  /-- Three homogeneous numeric components. -/
  | vector3 (x y z : SignalValue)
  /-- Bounded opaque bytes. -/
  | bytes (value : ByteArray)
  deriving DecidableEq, BEq

namespace SignalValue

/-- Returns the closed `SignalValueType` when this literal is structurally
valid, matching `SignalValue::value_type`. -/
def valueType : SignalValue → Option SignalValueType
  | .bool _ => some .bool
  | .i64 v =>
    if I64_MIN ≤ v ∧ v ≤ I64_MAX then some .i64 else none
  | .u64 v =>
    if v ≤ U64_MAX then some .u64 else none
  | .ratio r =>
    if r.denominator > 0 && Nat.gcd r.numerator.natAbs r.denominator == 1 &&
        decide (I64_MIN ≤ r.numerator ∧ r.numerator ≤ I64_MAX ∧ r.denominator ≤ U64_MAX) then
      some .ratio
    else
      none
  | .durationNanos v =>
    if v ≤ U64_MAX then some .durationNanos else none
  | .ratePerSecond v =>
    if v ≤ U64_MAX then some .ratePerSecond else none
  | .probabilityMillionths v =>
    if v ≤ PROBABILITY_MAX then some .probabilityMillionths else none
  | .enum schema _ => some (.enum schema)
  | .event schema payload =>
    if payload.size ≤ HARD_SIGNAL_LITERAL_BYTES_PER_VALUE then
      some (.event schema)
    else
      none
  | .vector2 x y =>
    match x.valueType, y.valueType with
    | some tx, some ty =>
      if tx == ty then
        tx.toVectorElement?.map SignalValueType.vector2
      else
        none
    | _, _ => none
  | .vector3 x y z =>
    match x.valueType, y.valueType, z.valueType with
    | some tx, some ty, some tz =>
      if tx == ty && ty == tz then
        tx.toVectorElement?.map SignalValueType.vector3
      else
        none
    | _, _, _ => none
  | .bytes bs =>
    if bs.size ≤ HARD_SIGNAL_LITERAL_BYTES_PER_VALUE then some .bytes else none

/-- Projects a `SignalValue` to its closed discriminant tag. -/
def tag : SignalValue → SignalValueTypeTag
  | .bool _ => .bool
  | .i64 _ => .i64
  | .u64 _ => .u64
  | .ratio _ => .ratio
  | .durationNanos _ => .durationNanos
  | .ratePerSecond _ => .ratePerSecond
  | .probabilityMillionths _ => .probabilityMillionths
  | .enum _ _ => .enum
  | .event _ _ => .event
  | .vector2 _ _ => .vector2
  | .vector3 _ _ _ => .vector3
  | .bytes _ => .bytes

end SignalValue

/-- A value produced by one node at one explicit coordinate. -/
inductive EvaluatedSignal where
  /-- The node produced a typed value or event. -/
  | value (v : SignalValue)
  /-- The node's explicit boundary or missing-data policy selected inactivity. -/
  | inactive
  deriving DecidableEq, BEq

namespace EvaluatedSignal

/-- Extracts the inner `SignalValue`, failing closed with `inactiveInput`. -/
def requireValue : EvaluatedSignal → Except SignalEvalError SignalValue
  | .value v => .ok v
  | .inactive => .error .inactiveInput

end EvaluatedSignal

/-! ## Boundary, interpolation, and coordinate contracts -/

/-- Behavior before or after the defined extent of an ordered source. -/
inductive SignalBoundaryBehavior where
  | error
  | hold
  | constant (value : SignalValue)
  | repeat
  | inactive
  deriving DecidableEq, BEq

/-- Behavior when a normalized trace has no sample at a requested coordinate. -/
inductive MissingSampleBehavior where
  | error
  | hold
  | interpolate
  | inactive
  deriving DecidableEq, Repr, BEq

/-- Interpolation used by traces, spatial samples, and lookup tables. -/
inductive SignalInterpolation where
  | exact
  | holdPrevious
  | nearest
  | linear (rounding : SignalRounding) (overflow : SignalOverflow)
  deriving DecidableEq, Repr, BEq

/-- Stable coordinate for an analytic, trace, spatial, event, or state signal. -/
inductive SignalCoordinate where
  | virtualTime (ticks : Nat)
  | nodeCounter (node : String) (retiredInstructions : Nat)
  | operation (adapter target operation : String) (producerSequence suboperation : Nat)
  | spatial (frame : String) (xMm yMm zMm yawMdeg pitchMdeg rollMdeg : Int)
  | event (parent : SignalCoordinate) (sequence : Nat)
  | state (adapter target : String) (boundarySequence : Nat)
  deriving DecidableEq, Repr, BEq

namespace SignalCoordinate

/-- Returns the evaluation domain of `c`. -/
def domain : SignalCoordinate → SignalDomain
  | .virtualTime _ => .virtualTime
  | .nodeCounter _ _ => .nodeCounter
  | .operation _ _ _ _ _ => .operation
  | .spatial _ _ _ _ _ _ _ => .spatial
  | .event _ _ => .event
  | .state _ _ _ => .state

/-- Discriminant index matching Rust's derived `Ord` variant order. -/
def variantRank : SignalCoordinate → Nat
  | .virtualTime _ => 0
  | .nodeCounter _ _ => 1
  | .operation _ _ _ _ _ => 2
  | .spatial _ _ _ _ _ _ _ => 3
  | .event _ _ => 4
  | .state _ _ _ => 5

/-- Chain two `Ordering` comparisons lexicographically. -/
@[inline]
private def thenCmp (o : Ordering) (next : Unit → Ordering) : Ordering :=
  match o with
  | .eq => next ()
  | other => other

/-- Exact lexicographic ordering matching Rust `#[derive(PartialOrd, Ord)]` on
`SignalCoordinate`. -/
def cmp : SignalCoordinate → SignalCoordinate → Ordering
  | .virtualTime a, .virtualTime b => compare a b
  | .nodeCounter n1 i1, .nodeCounter n2 i2 =>
    thenCmp (compare n1 n2) fun _ => compare i1 i2
  | .operation a1 t1 o1 p1 s1, .operation a2 t2 o2 p2 s2 =>
    thenCmp (compare a1 a2) fun _ =>
    thenCmp (compare t1 t2) fun _ =>
    thenCmp (compare o1 o2) fun _ =>
    thenCmp (compare p1 p2) fun _ => compare s1 s2
  | .spatial f1 x1 y1 z1 yw1 pt1 rl1, .spatial f2 x2 y2 z2 yw2 pt2 rl2 =>
    thenCmp (compare f1 f2) fun _ =>
    thenCmp (compare x1 x2) fun _ =>
    thenCmp (compare y1 y2) fun _ =>
    thenCmp (compare z1 z2) fun _ =>
    thenCmp (compare yw1 yw2) fun _ =>
    thenCmp (compare pt1 pt2) fun _ => compare rl1 rl2
  | .event p1 s1, .event p2 s2 =>
    thenCmp (cmp p1 p2) fun _ => compare s1 s2
  | .state a1 t1 b1, .state a2 t2 b2 =>
    thenCmp (compare a1 a2) fun _ =>
    thenCmp (compare t1 t2) fun _ => compare b1 b2
  | a, b => compare a.variantRank b.variantRank

instance : Ord SignalCoordinate where
  compare := SignalCoordinate.cmp

/-- Extracts virtual ticks or fails closed with `virtualTimeRequired`. -/
def requireTicks : SignalCoordinate → Except SignalEvalError Nat
  | .virtualTime ticks => .ok ticks
  | _ => .error .virtualTimeRequired

/-- Exact unsigned offset from `epoch` to `coord`, matching Rust
`coordinate_offset`. -/
def offsetFrom (epoch coord : SignalCoordinate) : Except SignalEvalError Nat :=
  match epoch, coord with
  | .virtualTime e, .virtualTime t =>
    if t < e then .error .coordinateBeforeEpoch else .ok (t - e)
  | .nodeCounter en ei, .nodeCounter n i =>
    if en != n then .error .incompatibleCoordinates
    else if i < ei then .error .coordinateBeforeEpoch
    else .ok (i - ei)
  | .operation ea et eo ep es, .operation a t o p s =>
    if ea != a || et != t || eo != o || es != s then .error .incompatibleCoordinates
    else if p < ep then .error .coordinateBeforeEpoch
    else .ok (p - ep)
  | .state ea et eb, .state a t b =>
    if ea != a || et != t then .error .incompatibleCoordinates
    else if b < eb then .error .coordinateBeforeEpoch
    else .ok (b - eb)
  | _, _ => .error .incompatibleCoordinates

/-- Adds `delta` in the coordinate's scalar domain, matching `add_coordinate`. -/
def addDelta (epoch : SignalCoordinate) (delta : Nat) :
    Except SignalEvalError SignalCoordinate :=
  match epoch with
  | .virtualTime ticks => do
    let next ← checkedAddU64 ticks delta
    return .virtualTime next
  | .nodeCounter node retired => do
    let next ← checkedAddU64 retired delta
    return .nodeCounter node next
  | .operation adapter target op prod sub => do
    let next ← checkedAddU64 prod delta
    return .operation adapter target op next sub
  | .state adapter target seq => do
    let next ← checkedAddU64 seq delta
    return .state adapter target next
  | .spatial _ _ _ _ _ _ _ | .event _ _ => .error .incompatibleCoordinates

/-- Subtracts `delta` in the coordinate's scalar domain, matching `subtract_coordinate`. -/
def subDelta (coord : SignalCoordinate) (delta : Nat) :
    Except SignalEvalError SignalCoordinate :=
  match coord with
  | .virtualTime ticks =>
    if ticks < delta then .error .coordinateBeforeEpoch else .ok (.virtualTime (ticks - delta))
  | .nodeCounter node retired =>
    if retired < delta then .error .coordinateBeforeEpoch
    else .ok (.nodeCounter node (retired - delta))
  | .operation adapter target op prod sub =>
    if prod < delta then .error .coordinateBeforeEpoch
    else .ok (.operation adapter target op (prod - delta) sub)
  | .state adapter target seq =>
    if seq < delta then .error .coordinateBeforeEpoch
    else .ok (.state adapter target (seq - delta))
  | .spatial _ _ _ _ _ _ _ | .event _ _ => .error .incompatibleCoordinates

end SignalCoordinate

/-- One ordered coordinate/value point. -/
structure SignalPoint where
  coordinate : SignalCoordinate
  sequence : Nat
  value : SignalValue
  deriving DecidableEq, BEq

/-! ## Exact rounding (`roundSigned`) and binary-search `integerSquareRoot` -/

/-- Exact signed division rounding matching Rust `round_signed` in
`evaluator/math/arithmetic.rs`. Uses truncated-toward-zero division (`Int.tdiv` /
`Int.tmod`) to match Rust `/` and `%` on `i128` bit-for-bit. -/
def roundSigned (numerator : Int) (denominator : Nat) (rounding : SignalRounding) :
    Except SignalEvalError Int := do
  if denominator == 0 then
    .error .divisionByZero
  else
    let denI ← checkI128 (denominator : Int)
    let quotient := Int.tdiv numerator denI
    let remainder := Int.tmod numerator denI
    if remainder == 0 then
      return quotient
    else
      let direction : Int := if numerator < 0 then -1 else 1
      let increment : Int ←
        match rounding with
        | .towardZero => .ok 0
        | .awayFromZero => .ok direction
        | .floor => .ok (if numerator < 0 then -1 else 0)
        | .ceiling => .ok (if numerator > 0 then 1 else 0)
        | .nearestTiesToEven => do
          let doubled ← checkedMulU128 remainder.natAbs 2
          let isOdd := Int.tmod quotient 2 != 0
          if doubled > denominator || (doubled == denominator && isOdd) then
            .ok direction
          else
            .ok 0
      checkedAddI128 quotient increment

/-- Exact binary-search helper computing `floor(sqrt(n))` within `[lo, hi]` under
the invariant `lo ≤ hi ∧ lo * lo ≤ n ∧ n < (hi + 1) * (hi + 1)`. -/
def isqrtSearch (n lo hi : Nat) : Nat :=
  if _h : lo < hi then
    let mid := lo + (hi - lo + 1) / 2
    if mid * mid ≤ n then
      isqrtSearch n mid hi
    else
      isqrtSearch n lo (mid - 1)
  else
    lo
termination_by hi - lo
decreasing_by
  · omega
  · omega

/-- Exact floor integer square root `floor(sqrt(n))` via binary search. -/
def isqrtFloor (n : Nat) : Nat :=
  if n < 2 then n else isqrtSearch n 1 n

/-- Exact integer square root with `SignalRounding`, matching Rust
`integer_square_root` in `evaluator/math/spatial_and_stateful.rs` bit-for-bit. -/
def integerSquareRoot (value : Nat) (rounding : SignalRounding) : Nat :=
  if value < 2 then
    value
  else
    let fl := isqrtFloor value
    let exact := fl * fl == value
    match rounding with
    | .ceiling | .awayFromZero =>
      if !exact then fl + 1 else fl
    | .nearestTiesToEven =>
      if !exact then
        let lowerDelta := value - fl * fl
        let upper := fl + 1
        let upperDelta := upper * upper - value
        if upperDelta < lowerDelta || (upperDelta == lowerDelta && fl % 2 == 1) then
          upper
        else
          fl
      else
        fl
    | .floor | .towardZero => fl

/-! ## Exact scalar & vector arithmetic matching `evaluator/math/arithmetic.rs` -/

/-- Extracts a `Bool` from `SignalValue::bool`. -/
def boolValue : SignalValue → Except SignalEvalError Bool
  | .bool b => .ok b
  | _ => .error .typeMismatch

/-- Extracts a numeric value as an exact `(i128, u128)` fraction. -/
def numericFraction : SignalValue → Except SignalEvalError (Int × Nat)
  | .i64 v => .ok (v, 1)
  | .u64 v | .durationNanos v | .ratePerSecond v | .probabilityMillionths v =>
    .ok ((v : Int), 1)
  | .ratio r => .ok (r.numerator, r.denominator)
  | _ => .error .typeMismatch

/-- Exact cross-multiplied comparison of two numeric `SignalValue`s, matching
Rust `compare_numeric`. -/
def compareNumeric (left right : SignalValue) : Except SignalEvalError Ordering := do
  let (ln, ld) ← numericFraction left
  let (rn, rd) ← numericFraction right
  let rdI ← checkI128 (rd : Int)
  let ldI ← checkI128 (ld : Int)
  let lhs ← checkedMulI128 ln rdI
  let rhs ← checkedMulI128 rn ldI
  return compare lhs rhs

/-- Converts an exact `(numerator, denominator)` fraction back into the concrete
numeric type of `exemplar`, matching Rust `value_from_fraction`. -/
def valueFromFraction
    (exemplar : SignalValue)
    (numerator : Int)
    (denominator : Nat)
    (rounding : SignalRounding)
    (overflow : SignalOverflow) : Except SignalEvalError SignalValue := do
  if denominator == 0 then
    .error .divisionByZero
  else
    match exemplar with
    | .ratio _ =>
      if denominator > U64_MAX then
        .error .arithmeticOverflow
      else do
        let r ← ExactRatio.fromInt128 numerator denominator overflow
        return .ratio r
    | .i64 _ => do
      let rounded ← roundSigned numerator denominator rounding
      return .i64 (← narrowI64 rounded overflow)
    | .u64 _ => do
      let rounded ← roundSigned numerator denominator rounding
      return .u64 (← narrowU64 rounded overflow)
    | .durationNanos _ => do
      let rounded ← roundSigned numerator denominator rounding
      return .durationNanos (← narrowU64 rounded overflow)
    | .ratePerSecond _ => do
      let rounded ← roundSigned numerator denominator rounding
      return .ratePerSecond (← narrowU64 rounded overflow)
    | .probabilityMillionths _ => do
      let rounded ← roundSigned numerator denominator rounding
      return .probabilityMillionths (← narrowProbability rounded overflow)
    | _ => .error .typeMismatch

/-- Exact addition (`subtract = false`) or subtraction (`subtract = true`) of
equal-shaped `SignalValue`s, matching Rust `arithmetic_values`. -/
def arithmeticValues
    (left right : SignalValue)
    (subtract : Bool)
    (overflow : SignalOverflow) : Except SignalEvalError SignalValue :=
  match left, right with
  | .i64 l, .i64 r => do
    let v := if subtract then l - r else l + r
    return .i64 (← narrowI64 v overflow)
  | .u64 l, .u64 r => do
    let v : Int := if subtract then (l : Int) - (r : Int) else (l : Int) + (r : Int)
    return .u64 (← narrowU64 v overflow)
  | .durationNanos l, .durationNanos r => do
    let v : Int := if subtract then (l : Int) - (r : Int) else (l : Int) + (r : Int)
    return .durationNanos (← narrowU64 v overflow)
  | .ratePerSecond l, .ratePerSecond r => do
    let v : Int := if subtract then (l : Int) - (r : Int) else (l : Int) + (r : Int)
    return .ratePerSecond (← narrowU64 v overflow)
  | .probabilityMillionths l, .probabilityMillionths r => do
    let v : Int := if subtract then (l : Int) - (r : Int) else (l : Int) + (r : Int)
    return .probabilityMillionths (← narrowProbability v overflow)
  | .ratio l, .ratio r => do
    let lScaled ← checkedMulI128 l.numerator (r.denominator : Int)
    let rScaled ← checkedMulI128 r.numerator (l.denominator : Int)
    let num ← if subtract then checkedSubI128 lScaled rScaled else checkedAddI128 lScaled rScaled
    let den ← checkedMulU64 l.denominator r.denominator
    return .ratio (← ExactRatio.fromInt128 num den overflow)
  | .vector2 lx ly, .vector2 rx ry => do
    let x ← arithmeticValues lx rx subtract overflow
    let y ← arithmeticValues ly ry subtract overflow
    return .vector2 x y
  | .vector3 lx ly lz, .vector3 rx ry rz => do
    let x ← arithmeticValues lx rx subtract overflow
    let y ← arithmeticValues ly ry subtract overflow
    let z ← arithmeticValues lz rz subtract overflow
    return .vector3 x y z
  | _, _ => .error .typeMismatch

/-- Exact absolute value matching Rust `absolute_value`. -/
def absoluteValue (value : SignalValue) (overflow : SignalOverflow) :
    Except SignalEvalError SignalValue :=
  match value with
  | .i64 v =>
    if v == I64_MIN then
      match overflow with
      | .saturate => .ok (.i64 I64_MAX)
      | .error => .error .arithmeticOverflow
    else
      .ok (.i64 (if v < 0 then -v else v))
  | .ratio r => do
    let num ←
      if r.numerator == I64_MIN then
        match overflow with
        | .saturate => .ok I64_MAX
        | .error => .error .arithmeticOverflow
      else
        .ok (if r.numerator < 0 then -r.numerator else r.numerator)
    return .ratio (← ExactRatio.mkChecked num r.denominator)
  | other => .ok other

/-- Exact negation matching Rust `negate_value`. -/
def negateValue (value : SignalValue) (overflow : SignalOverflow) :
    Except SignalEvalError SignalValue :=
  match value with
  | .i64 v =>
    if v == I64_MIN then
      match overflow with
      | .saturate => .ok (.i64 I64_MAX)
      | .error => .error .arithmeticOverflow
    else
      .ok (.i64 (-v))
  | .ratio r => do
    let num ←
      if r.numerator == I64_MIN then
        match overflow with
        | .saturate => .ok I64_MAX
        | .error => .error .arithmeticOverflow
      else
        .ok (-r.numerator)
    return .ratio (← ExactRatio.mkChecked num r.denominator)
  | _ => .error .typeMismatch

/-- Scales a scalar or vector value by `value * ratio + offset`, matching Rust
`scale_value`. -/
def scaleValue
    (value : SignalValue)
    (ratio offset : ExactRatio)
    (rounding : SignalRounding)
    (overflow : SignalOverflow) : Except SignalEvalError SignalValue :=
  match value with
  | .vector2 x y => do
    return .vector2
      (← scaleValue x ratio offset rounding overflow)
      (← scaleValue y ratio offset rounding overflow)
  | .vector3 x y z => do
    return .vector3
      (← scaleValue x ratio offset rounding overflow)
      (← scaleValue y ratio offset rounding overflow)
      (← scaleValue z ratio offset rounding overflow)
  | _ => do
    let (num, den) ← numericFraction value
    let scaled1 ← checkedMulI128 num ratio.numerator
    let scaledNum ← checkedMulI128 scaled1 (offset.denominator : Int)
    let denI ← checkI128 (den : Int)
    let off1 ← checkedMulI128 offset.numerator denI
    let offNum ← checkedMulI128 off1 (ratio.denominator : Int)
    let resNum ← checkedAddI128 scaledNum offNum
    let den1 ← checkedMulU128 den ratio.denominator
    let resDen ← checkedMulU128 den1 offset.denominator
    valueFromFraction value resNum resDen rounding overflow

/-- Scales a scalar or vector value by an unsigned fraction `numerator / denominator`,
matching Rust `scale_value_fraction`. -/
def scaleValueFraction
    (value : SignalValue)
    (numerator denominator : Nat)
    (rounding : SignalRounding)
    (overflow : SignalOverflow) : Except SignalEvalError SignalValue :=
  match value with
  | .vector2 x y => do
    return .vector2
      (← scaleValueFraction x numerator denominator rounding overflow)
      (← scaleValueFraction y numerator denominator rounding overflow)
  | .vector3 x y z => do
    return .vector3
      (← scaleValueFraction x numerator denominator rounding overflow)
      (← scaleValueFraction y numerator denominator rounding overflow)
      (← scaleValueFraction z numerator denominator rounding overflow)
  | _ => do
    let (vNum, vDen) ← numericFraction value
    let numI ← checkI128 (numerator : Int)
    let resNum ← checkedMulI128 vNum numI
    let resDen ← checkedMulU128 vDen denominator
    valueFromFraction value resNum resDen rounding overflow

/-- Exact linear interpolation `start + (end - start) * (elapsed / width)`,
matching Rust `interpolate_value`. -/
def interpolateValue
    (startVal endVal : SignalValue)
    (elapsed width : Nat)
    (rounding : SignalRounding)
    (overflow : SignalOverflow) : Except SignalEvalError SignalValue := do
  if width == 0 || elapsed > width then
    .error .invalidPeriod
  else
    let diff ← arithmeticValues endVal startVal true overflow
    let divisor := max (Nat.gcd elapsed width) 1
    let redElapsed := elapsed / divisor
    let redWidth := width / divisor
    let redElapsedI ← checkI64 (redElapsed : Int)
    let ratio ← ExactRatio.mkChecked redElapsedI redWidth
    let scaled ← scaleValue diff ratio ExactRatio.zero rounding overflow
    arithmeticValues startVal scaled false overflow

/-- Evaluates an out-of-extent boundary policy matching Rust `evaluate_boundary`. -/
def evaluateBoundary
    (behavior : SignalBoundaryBehavior)
    (nearest : Option SignalValue)
    (repeated : Option SignalValue) : Except SignalEvalError EvaluatedSignal :=
  match behavior with
  | .error => .error .outsideSourceExtent
  | .hold =>
    match nearest with
    | some v => .ok (.value v)
    | none => .error .outsideSourceExtent
  | .constant v => .ok (.value v)
  | .repeat =>
    match repeated with
    | some v => .ok (.value v)
    | none => .error .invalidRepeatExtent
  | .inactive => .ok .inactive

/-! ## Structural theorems -/

/-- `Nat.gcd a b` is strictly positive whenever `b > 0`. -/
theorem gcd_pos_of_pos (a : Nat) {b : Nat} (hb : 0 < b) : 0 < Nat.gcd a b :=
  Nat.gcd_pos_of_pos_right a hb

private theorem isqrtSearch_spec (n lo hi : Nat)
    (hle : lo ≤ hi) (hlo : lo * lo ≤ n) (hhi : n < (hi + 1) * (hi + 1)) :
    isqrtSearch n lo hi * isqrtSearch n lo hi ≤ n ∧
      n < (isqrtSearch n lo hi + 1) * (isqrtSearch n lo hi + 1) := by
  unfold isqrtSearch
  split
  · rename_i hlt
    dsimp only
    let mid := lo + (hi - lo + 1) / 2
    have hmid_gt : lo < mid := by omega
    have hmid_le : mid ≤ hi := by omega
    split
    · rename_i hle_mid
      exact isqrtSearch_spec n mid hi hmid_le hle_mid hhi
    · rename_i hgt_mid
      have hlo' : lo ≤ mid - 1 := by omega
      have hhi' : n < (mid - 1 + 1) * (mid - 1 + 1) := by
        have hsucc : mid - 1 + 1 = mid := by omega
        rw [hsucc]
        exact Nat.lt_of_not_le hgt_mid
      exact isqrtSearch_spec n lo (mid - 1) hlo' hlo hhi'
  · rename_i hnlt
    have heq : lo = hi := by omega
    subst heq
    exact ⟨hlo, hhi⟩
termination_by hi - lo
decreasing_by
  · omega
  · omega

/-- For every `n : Nat`, `r = integerSquareRoot n .floor` is the exact floor
integer square root: `r * r ≤ n ∧ n < (r + 1) * (r + 1)`. -/
theorem integerSquareRoot_floor_spec (n : Nat) :
    let r := integerSquareRoot n .floor
    r * r ≤ n ∧ n < (r + 1) * (r + 1) := by
  dsimp only
  unfold integerSquareRoot
  split
  · rename_i hlt
    match n with
    | 0 => simp
    | 1 => simp
    | k + 2 => omega
  · rename_i hnlt
    dsimp only
    unfold isqrtFloor
    simp only [hnlt, ↓reduceIte]
    have hle : 1 ≤ n := by omega
    have hlo : 1 * 1 ≤ n := by omega
    have hhi : n < (n + 1) * (n + 1) := by
      have : (n + 1) * (n + 1) = n * n + n + n + 1 := by
        rw [Nat.mul_add, Nat.add_mul, Nat.add_mul, Nat.mul_one, Nat.one_mul]
        omega
      omega
    exact isqrtSearch_spec n 1 n hle hlo hhi

/-- Every `ExactRatio` accepted by `mkChecked` satisfies `IsCanonical`. -/
theorem mkChecked_canonical {num : Int} {den : Nat} {r : ExactRatio}
    (h : ExactRatio.mkChecked num den = .ok r) : r.IsCanonical := by
  unfold ExactRatio.mkChecked at h
  split at h
  · cases h
  · rename_i hneg
    injection h with hr
    subst hr
    simp only [Bool.or_eq_true, bne_iff_ne, ne_eq, Bool.not_eq_true',
      beq_iff_eq, decide_eq_false_iff_not, not_or, Decidable.not_not] at hneg
    rcases hneg with ⟨⟨hden0, hgcd⟩, hbounds⟩
    exact ⟨Nat.pos_of_ne_zero hden0, hgcd, hbounds.1, hbounds.2.1, hbounds.2.2⟩

/-- `ExactRatio.fromInt128` is deterministic and every successful result is
canonical (positive denominator, lowest terms, within `i64`/`u64` bounds). -/
theorem ratio_canonical_deterministic
    (n₁ n₂ : Int) (d₁ d₂ : Nat) (o₁ o₂ : SignalOverflow)
    (hn : n₁ = n₂) (hd : d₁ = d₂) (ho : o₁ = o₂) :
    ExactRatio.fromInt128 n₁ d₁ o₁ = ExactRatio.fromInt128 n₂ d₂ o₂ ∧
      ∀ r, ExactRatio.fromInt128 n₁ d₁ o₁ = .ok r → r.IsCanonical := by
  subst hn; subst hd; subst ho
  refine ⟨rfl, ?_⟩
  intro r hr
  unfold ExactRatio.fromInt128 at hr
  split at hr
  · cases hr
  · split at hr
    · cases hr
    · dsimp only [bind, Except.bind] at hr
      cases hc : checkI128 (Nat.gcd n₁.natAbs d₁ : Int) with
      | error e => rw [hc] at hr; cases hr
      | ok _ =>
        rw [hc] at hr
        dsimp only at hr
        split at hr
        · exact mkChecked_canonical hr
        · cases o₁ with
          | error => cases hr
          | saturate =>
            dsimp only at hr
            split at hr
            · exact mkChecked_canonical hr
            · exact mkChecked_canonical hr

/-- Closed-world cardinalities and duplicate-free guarantees for all core value
enumerations (`SignalValueTypeTag`, `SignalVectorElementType`, `SignalUnit`,
`SignalDomain`, `SignalRounding`, `SignalOverflow`). -/
theorem values_closed_enum_count :
    SignalValueTypeTag.all.length = 12 ∧ SignalValueTypeTag.all.Nodup ∧
    SignalVectorElementType.all.length = 5 ∧ SignalVectorElementType.all.Nodup ∧
    SignalUnit.all.length = 22 ∧ SignalUnit.all.Nodup ∧
    SignalDomain.all.length = 6 ∧ SignalDomain.all.Nodup ∧
    SignalRounding.all.length = 5 ∧ SignalRounding.all.Nodup ∧
    SignalOverflow.all.length = 2 ∧ SignalOverflow.all.Nodup := by
  decide +kernel

end Crucible.Engine.FaultSignal.Values
