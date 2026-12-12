import Crucible.Core.RngExec
import Crucible.Crypto.Blake3
import Crucible.Engine.FaultSignal.Values
import Crucible.Engine.FaultSignal.Spatial

/-!
# Closed fault-signal sources (21) and pure operators (36)

Complete closed enumerations and bit-exact executable semantics for all 21
`SignalSourceKind`s and all 36 `PureSignalOperator`s matching:

* `crates/crucible/crucible-engine/src/model/fault_signal/mod.rs`
* `crates/crucible/crucible-engine/src/model/fault_signal/sampler.rs`
* `crates/crucible/crucible-engine/src/model/fault_signal/trace.rs`
* `crates/crucible/crucible-engine/src/model/fault_signal/evaluator.rs`
* `crates/crucible/crucible-engine/src/model/fault_signal/evaluator/math/{arithmetic,waveforms,spatial_and_stateful}.rs`

## Theorems

* `sourceKind_all_length`: `SignalSourceKind.all.length = 21`.
* `sourceKind_all_nodup`: `SignalSourceKind.all.Nodup`.
* `sourceKind_all_complete`: every `SignalSourceKind` appears in `SignalSourceKind.all`.
* `pureOp_all_length`: `PureSignalOperator.all.length = 36`.
* `pureOp_all_nodup`: `PureSignalOperator.all.Nodup`.
* `pureOp_all_complete`: every `PureSignalOperator` appears in `PureSignalOperator.all`.
* `pure_eval_deterministic`: pure operator evaluation is strictly deterministic.
* `source_eval_deterministic`: source evaluation is strictly deterministic.
-/

namespace Crucible.Engine.FaultSignal.SourcesAndPure

open Crucible.Engine.FaultSignal.Values
open Crucible.Engine.FaultSignal.Spatial
open Crucible.Core.RngExec

/-! ## Closed source (21) and pure operator (36) enumerations -/

/-- Closed source vocabulary (all 21 kinds) matching Rust `SignalSourceKind`. -/
inductive SignalSourceKind where
  | constant
  | step
  | pulse
  | periodicPulse
  | ramp
  | triangle
  | sawtooth
  | eventSequence
  | trace
  | telemetry
  | pointSet
  | regularGrid
  | tiledGrid
  | zoneMap
  | pathProfile
  | seededField
  | transmitterField
  | bernoulli
  | uniformInteger
  | exponentialWait
  | weibullWait
  deriving DecidableEq, Repr, BEq

namespace SignalSourceKind

/-- All 21 accepted source kinds in canonical Rust reference order. -/
def all : List SignalSourceKind :=
  [.constant, .step, .pulse, .periodicPulse, .ramp, .triangle, .sawtooth,
   .eventSequence, .trace, .telemetry, .pointSet, .regularGrid, .tiledGrid,
   .zoneMap, .pathProfile, .seededField, .transmitterField, .bernoulli,
   .uniformInteger, .exponentialWait, .weibullWait]

/-- Exact scenario-schema spelling matching Rust `SignalSourceKind::as_str`. -/
def asStr : SignalSourceKind → String
  | .constant => "constant"
  | .step => "step"
  | .pulse => "pulse"
  | .periodicPulse => "periodic_pulse"
  | .ramp => "ramp"
  | .triangle => "triangle"
  | .sawtooth => "sawtooth"
  | .eventSequence => "event_sequence"
  | .trace => "trace"
  | .telemetry => "telemetry"
  | .pointSet => "point_set"
  | .regularGrid => "regular_grid"
  | .tiledGrid => "tiled_grid"
  | .zoneMap => "zone_map"
  | .pathProfile => "path_profile"
  | .seededField => "seeded_field"
  | .transmitterField => "transmitter_field"
  | .bernoulli => "bernoulli"
  | .uniformInteger => "uniform_integer"
  | .exponentialWait => "exponential_wait"
  | .weibullWait => "weibull_wait"

end SignalSourceKind

/-- Closed pure operator vocabulary (all 36 operators) matching Rust
`PureSignalOperator`. -/
inductive PureSignalOperator where
  | add
  | subtract
  | multiplyRatio
  | divideRatio
  | absolute
  | negate
  | min
  | max
  | clamp
  | equal
  | notEqual
  | less
  | lessEqual
  | greater
  | greaterEqual
  | boolAll
  | any
  | not
  | select
  | lookupStep
  | piecewiseLinear
  | enumMap
  | unitConvert
  | delay
  | sampleHold
  | windowMin
  | windowMax
  | windowMean
  | distance
  | zoneContains
  | fieldSample
  | orientationDelta
  | edgeRising
  | edgeFalling
  | mergeEvents
  | gateEvents
  deriving DecidableEq, Repr, BEq

namespace PureSignalOperator

/-- All 36 accepted pure operators in canonical Rust reference order. -/
def all : List PureSignalOperator :=
  [.add, .subtract, .multiplyRatio, .divideRatio, .absolute, .negate,
   .min, .max, .clamp, .equal, .notEqual, .less, .lessEqual, .greater,
   .greaterEqual, .boolAll, .any, .not, .select, .lookupStep, .piecewiseLinear,
   .enumMap, .unitConvert, .delay, .sampleHold, .windowMin, .windowMax,
   .windowMean, .distance, .zoneContains, .fieldSample, .orientationDelta,
   .edgeRising, .edgeFalling, .mergeEvents, .gateEvents]

/-- Exact scenario-schema spelling matching Rust `PureSignalOperator::as_str`. -/
def asStr : PureSignalOperator → String
  | .add => "add"
  | .subtract => "subtract"
  | .multiplyRatio => "multiply_ratio"
  | .divideRatio => "divide_ratio"
  | .absolute => "absolute"
  | .negate => "negate"
  | .min => "min"
  | .max => "max"
  | .clamp => "clamp"
  | .equal => "equal"
  | .notEqual => "not_equal"
  | .less => "less"
  | .lessEqual => "less_equal"
  | .greater => "greater"
  | .greaterEqual => "greater_equal"
  | .boolAll => "all"
  | .any => "any"
  | .not => "not"
  | .select => "select"
  | .lookupStep => "lookup_step"
  | .piecewiseLinear => "piecewise_linear"
  | .enumMap => "enum_map"
  | .unitConvert => "unit_convert"
  | .delay => "delay"
  | .sampleHold => "sample_hold"
  | .windowMin => "window_min"
  | .windowMax => "window_max"
  | .windowMean => "window_mean"
  | .distance => "distance"
  | .zoneContains => "zone_contains"
  | .fieldSample => "field_sample"
  | .orientationDelta => "orientation_delta"
  | .edgeRising => "edge_rising"
  | .edgeFalling => "edge_falling"
  | .mergeEvents => "merge_events"
  | .gateEvents => "gate_events"

end PureSignalOperator

/-! ## Request, choice context, history, telemetry, trace, and inverse-CDF types -/

/-- Stable identity domain for a stochastic keyed choice. -/
inductive StochasticKeyDomain where
  | opportunity
  | transition
  | coordinate
  deriving DecidableEq, Repr, BEq

/-- Resolved hardware opportunity identity passed in `SignalChoiceContext`. -/
structure OpportunityRef where
  /-- Exact 32-byte opportunity content hash. -/
  idBytes : ByteArray
  /-- Stable operation identifier (e.g. `"network.frame.resolve"`). -/
  operation : String
  deriving DecidableEq, BEq

/-- Stable identity supplied for counter-keyed stochastic choices. -/
structure SignalChoiceContext where
  /-- Exact 32-byte scenario-wide deterministic seed (`ContentHash`). -/
  scenarioSeed : ByteArray
  /-- Stable consumer object identifier. -/
  consumer : String
  /-- Optional hardware opportunity identity. -/
  opportunity : Option OpportunityRef := none
  /-- Optional monotone transition sequence. -/
  transitionSequence : Option Nat := none
  deriving DecidableEq, BEq

/-- Derives a 32-byte scenario seed directly from an M7 `DecisionRng` root seed. -/
def scenarioSeedFromRng (rootSeed : UInt64) : ByteArray :=
  (DecisionRng.new rootSeed).worldKey.bytes

/-- Draws a domain-separated `UInt64` from an M7 `DecisionRng` stream. -/
def rngStreamDraw (rootSeed : UInt64) (domain name : String) (pos : UInt64) : UInt64 :=
  ((DecisionRng.new rootSeed).forkInDomain domain name).drawAt pos

/-- One immutable signal evaluation request. -/
structure SignalEvaluationRequest where
  output : String
  coordinate : SignalCoordinate
  sameCoordinateSequence : Nat := 0
  choice : SignalChoiceContext
  deriving DecidableEq, BEq

/-- One retained history observation for `Delay`, `SampleHold`, `Window*`, and
edge operators. -/
structure HistoryEntry where
  coordinate : SignalCoordinate
  sameCoordinateSequence : Nat
  output : EvaluatedSignal
  deriving DecidableEq, BEq

/-- Lookup key for one-boundary-delayed adapter telemetry. -/
structure TelemetryKey where
  adapter : String
  target : String
  field : String
  deriving DecidableEq, Repr, BEq

/-- Immutable delayed telemetry snapshot visible at the start of a boundary. -/
structure SignalBoundarySnapshot where
  telemetry : List (TelemetryKey × SignalValue) := []
  deriving DecidableEq, BEq

/-- Exact distribution contract bound into a normalized inverse-CDF table. -/
inductive InverseCdfDistribution where
  | exponential (rate : ExactRatio)
  | weibull (shape : ExactRatio) (scaleNanos : Nat)
  deriving DecidableEq, Repr, BEq

/-- One inclusive quantile boundary and its monotone rounded duration. -/
structure InverseCdfPoint where
  quantileUpper : Nat
  durationNanos : Nat
  deriving DecidableEq, Repr, BEq

/-- Validated inverse-CDF table matching `sampler.rs`. -/
structure InverseCdfTable where
  content : String
  distribution : InverseCdfDistribution
  points : List InverseCdfPoint
  deriving DecidableEq, Repr, BEq

namespace InverseCdfTable

/-- Samples a keyed `u64` quantile using exact partition-point lookup, matching
Rust `InverseCdfTable::sample`. -/
def sample (table : InverseCdfTable) (quantile : Nat) : Except SignalEvalError Nat :=
  match table.points.find? (fun pt => !(pt.quantileUpper < quantile)) with
  | some pt => .ok pt.durationNanos
  | none => .error .invalidState

end InverseCdfTable

/-- Validity classification of one normalized trace entry. -/
inductive TraceValidity where
  | valid
  | invalidQuality
  | missing
  | discontinuity
  deriving DecidableEq, Repr, BEq

/-- One normalized trace channel entry. -/
structure TraceEntry where
  coordinate : Nat
  eventSequence : Option Nat := none
  value : SignalValue
  validity : TraceValidity := .valid
  deriving DecidableEq, BEq

/-- One channel inside a normalized trace artifact. -/
structure TraceChannelData where
  id : String
  shape : SignalShape
  eventChannel : Bool := false
  entries : List TraceEntry
  deriving DecidableEq, BEq

/-- Normalized trace artifact containing named channels and raw provenance key. -/
structure TraceArtifact where
  content : String
  rawProvenance : String
  channels : List TraceChannelData
  deriving DecidableEq, BEq

/-- Exact affine mapping from source trace coordinates to virtual ticks. -/
structure TraceTimeMapping where
  sourceEpoch : Int
  virtualEpochTicks : Nat
  scale : ExactRatio
  rounding : SignalRounding
  deriving DecidableEq, Repr, BEq

/-- Immutable artifact bundle supplied to the executable signal evaluator. -/
structure SignalArtifactBundle where
  spatial : SpatialArtifactStore := []
  traces : List (String × TraceArtifact) := []
  samplers : List (String × InverseCdfTable) := []
  deriving DecidableEq, BEq

/-! ## Keyed stochastic draws matching `evaluator/math/waveforms.rs` -/

/-- Encodes a `SignalCoordinate` into canonical big-endian hash material,
matching Rust `append_coordinate_bytes` byte-for-byte. -/
def encodeCoordinateBytes : SignalCoordinate → ByteArray
  | .virtualTime ticks =>
    ByteArray.mk #[0] ++ u64BE (UInt64.ofNat ticks)
  | .nodeCounter node retired =>
    ByteArray.mk #[1] ++ node.toUTF8 ++ ByteArray.mk #[0] ++ u64BE (UInt64.ofNat retired)
  | .operation adapter target op prod sub =>
    ByteArray.mk #[2]
      ++ adapter.toUTF8 ++ ByteArray.mk #[0]
      ++ target.toUTF8 ++ ByteArray.mk #[0]
      ++ op.toUTF8 ++ ByteArray.mk #[0]
      ++ u64BE (UInt64.ofNat prod)
      ++ u32BE (UInt32.ofNat sub)
  | .spatial frame x y z yaw pitch roll =>
    ByteArray.mk #[3]
      ++ frame.toUTF8 ++ ByteArray.mk #[0]
      ++ i64BE x ++ i64BE y ++ i64BE z
      ++ i64BE yaw ++ i64BE pitch ++ i64BE roll
  | .event parent seq =>
    ByteArray.mk #[4] ++ encodeCoordinateBytes parent ++ u64BE (UInt64.ofNat seq)
  | .state adapter target seq =>
    ByteArray.mk #[5]
      ++ adapter.toUTF8 ++ ByteArray.mk #[0]
      ++ target.toUTF8 ++ ByteArray.mk #[0]
      ++ u64BE (UInt64.ofNat seq)

/-- Reports whether an opportunity's operation spelling matches a declared
`SignalId` (canonical Rust `FaultOperation::as_str` uses `snake_case` `_`,
while `SignalId` uses kebab-case `-`). -/
def operationMatchesDeclared (actual declared : String) : Bool :=
  let normalize (s : String) : String := s.map fun c => if c == '_' then '-' else c
  normalize actual == normalize declared

/-- Checks whether a keyed stochastic source applies at `request`, matching Rust
`choice_applies`. -/
def choiceApplies
    (domain : StochasticKeyDomain)
    (opportunityFilter : Option String)
    (request : SignalEvaluationRequest) : Except SignalEvalError Bool :=
  match domain with
  | .opportunity =>
    match request.choice.opportunity with
    | none => .error .opportunityIdentityRequired
    | some opp =>
      match opportunityFilter with
      | none => .ok true
      | some f => .ok (operationMatchesDeclared opp.operation f)
  | .transition =>
    match request.choice.transitionSequence with
    | none => .error .transitionIdentityRequired
    | some _ =>
      match opportunityFilter with
      | none => .ok true
      | some f =>
        match request.choice.opportunity with
        | none => .error .opportunityIdentityRequired
        | some opp => .ok (operationMatchesDeclared opp.operation f)
  | .coordinate =>
    match opportunityFilter with
    | none => .ok true
    | some f =>
      match request.choice.opportunity with
      | none => .error .opportunityIdentityRequired
      | some opp => .ok (operationMatchesDeclared opp.operation f)

/-- Computes the exact keyed BLAKE3 `u64` draw matching Rust `keyed_u64`
byte-for-byte. -/
def keyedU64
    (nodeId : String)
    (request : SignalEvaluationRequest)
    (domain : StochasticKeyDomain)
    (counter : Nat) : UInt64 :=
  let domainByte : UInt8 :=
    match domain with
    | .opportunity => 0
    | .transition => 1
    | .coordinate => 2
  let payload : ByteArray :=
    match domain with
    | .opportunity =>
      match request.choice.opportunity with
      | some opp => opp.idBytes
      | none => ByteArray.empty
    | .transition =>
      let seq := request.choice.transitionSequence.getD U64_MAX
      u64BE (UInt64.ofNat seq)
    | .coordinate =>
      encodeCoordinateBytes request.coordinate
        ++ u64BE (UInt64.ofNat request.sameCoordinateSequence)
  let material :=
    request.choice.scenarioSeed
      ++ nodeId.toUTF8
      ++ request.choice.consumer.toUTF8
      ++ ByteArray.mk #[domainByte]
      ++ payload
      ++ u64BE (UInt64.ofNat counter)
  readU64BE (Crucible.Crypto.Blake3.hash material).bytes

/-- Keyed transition draw helper matching Rust `keyed_transition_u64`. -/
def keyedTransitionU64
    (nodeId : String)
    (request : SignalEvaluationRequest)
    (transitionSeq : Nat) : UInt64 :=
  let keyedReq : SignalEvaluationRequest :=
    { request with choice := { request.choice with transitionSequence := some transitionSeq } }
  keyedU64 nodeId keyedReq .transition 0

/-- Exact unbiased rejection-sampled uniform integer in `[minimum, maximum]`,
matching Rust `uniform_i64` bit-for-bit. -/
def uniformI64
    (nodeId : String)
    (request : SignalEvaluationRequest)
    (domain : StochasticKeyDomain)
    (minimum maximum : Int) : Except SignalEvalError Int := do
  let widthI ← checkedAddI128 (← checkedSubI128 maximum minimum) 1
  if widthI ≤ 0 then
    .error .arithmeticOverflow
  else
    let width := widthI.toNat
    if width == U64_MAX + 1 then
      let draw := keyedU64 nodeId request domain 0
      return u64ToI64 draw
    else
      let widthU64 ← checkU64 width
      let rejection := U64_MAX - U64_MAX % widthU64
      let rec loop (counter : Nat) (fuel : Nat) : Except SignalEvalError Int :=
        match fuel with
        | 0 => .error .keyStreamExhausted
        | fuel' + 1 =>
          let draw := (keyedU64 nodeId request domain counter).toNat
          if draw < rejection then
            let offset : Int := (draw % widthU64 : Nat)
            checkI64 (minimum + offset)
          else
            loop (counter + 1) fuel'
      loop 0 1024

/-! ## Waveform and trace helpers -/

/-- Evaluates a `Step` source matching Rust `evaluate_step`. -/
def evaluateStep
    (points : List SignalPoint)
    (before : SignalBoundaryBehavior)
    (coordinate : SignalCoordinate) : Except SignalEvalError EvaluatedSignal := do
  match points with
  | [] => evaluateBoundary before none none
  | firstPt :: _ =>
    let lastPt := points.getLastD firstPt
    let queryCoord ←
      if SignalCoordinate.cmp coordinate firstPt.coordinate == .lt && before == .repeat then
        let extent ← SignalCoordinate.offsetFrom firstPt.coordinate lastPt.coordinate
        if extent == 0 then
          .error .invalidRepeatExtent
        else
          let dist ← SignalCoordinate.offsetFrom coordinate firstPt.coordinate
          let rem := dist % extent
          if rem == 0 then .ok firstPt.coordinate
          else SignalCoordinate.subDelta lastPt.coordinate rem
      else
        .ok coordinate
    let lePts := points.takeWhile (fun pt => SignalCoordinate.cmp pt.coordinate queryCoord != .gt)
    match lePts.getLast? with
    | some pt => return .value pt.value
    | none => evaluateBoundary before (some firstPt.value) none

/-- Evaluates a `Ramp` source matching Rust `evaluate_ramp`. -/
def evaluateRamp
    (startCoord endCoord : SignalCoordinate)
    (startVal endVal : SignalValue)
    (coordinate : SignalCoordinate)
    (rounding : SignalRounding)
    (overflow : SignalOverflow) : Except SignalEvalError EvaluatedSignal := do
  if SignalCoordinate.cmp coordinate startCoord != .gt then
    return .value startVal
  else if SignalCoordinate.cmp coordinate endCoord != .lt then
    return .value endVal
  else
    let elapsed ← SignalCoordinate.offsetFrom startCoord coordinate
    let width ← SignalCoordinate.offsetFrom startCoord endCoord
    return .value (← interpolateValue startVal endVal elapsed width rounding overflow)

/-- Evaluates a `Triangle` wave matching Rust `evaluate_triangle`. -/
def evaluateTriangle
    (epoch : SignalCoordinate)
    (period phase : Nat)
    (minimum maximum : SignalValue)
    (coordinate : SignalCoordinate)
    (rounding : SignalRounding) : Except SignalEvalError EvaluatedSignal := do
  if period == 0 then
    .error .invalidPeriod
  else
    let offset ← SignalCoordinate.offsetFrom epoch coordinate
    let shifted ← checkedAddU64 offset phase
    let pos := shifted % period
    let risingWidth := period / 2
    if risingWidth == 0 then
      .error .invalidPeriod
    else if pos ≤ risingWidth then
      return .value (← interpolateValue minimum maximum pos risingWidth rounding .error)
    else
      return .value (← interpolateValue maximum minimum (pos - risingWidth) (period - risingWidth) rounding .error)

/-- Evaluates a `Sawtooth` wave matching Rust `evaluate_sawtooth`. -/
def evaluateSawtooth
    (epoch : SignalCoordinate)
    (period phase : Nat)
    (minimum maximum : SignalValue)
    (coordinate : SignalCoordinate)
    (rounding : SignalRounding) : Except SignalEvalError EvaluatedSignal := do
  if period == 0 then
    .error .invalidPeriod
  else
    let offset ← SignalCoordinate.offsetFrom epoch coordinate
    let shifted ← checkedAddU64 offset phase
    let pos := shifted % period
    return .value (← interpolateValue minimum maximum pos period rounding .error)

/-- Evaluates an `EventSequence` source matching Rust `evaluate_event_sequence`. -/
def evaluateEventSequence
    (events : List SignalPoint)
    (coordinate : SignalCoordinate)
    (sequence : Nat) : EvaluatedSignal :=
  match events.find? (fun ev => ev.coordinate == coordinate && ev.sequence == sequence) with
  | some ev => .value ev.value
  | none => .inactive

/-- Maps one trace coordinate using an optional affine `TraceTimeMapping`,
matching Rust `map_trace_coordinate`. -/
def mapTraceCoordinate
    (coordinate : Nat)
    (mapping : Option TraceTimeMapping) : Except SignalEvalError Nat :=
  match mapping with
  | none => .ok coordinate
  | some m => do
    let delta ← checkedSubI128 (coordinate : Int) m.sourceEpoch
    let p1 ← checkedMulI128 delta m.scale.numerator
    let num ← checkedMulI128 p1 (SIM_TICKS_PER_NS : Int)
    let scaled ← roundSigned num m.scale.denominator m.rounding
    let res ← checkedAddI128 (m.virtualEpochTicks : Int) scaled
    if res < 0 then .error .arithmeticOverflow else checkU64 res.toNat

private def repeatTraceCoordinate (coord first last : Nat) : Except SignalEvalError Nat :=
  if last ≤ first then
    .error .invalidRepeatExtent
  else
    let period := last - first
    if coord < first then
      let rem := (first - coord) % period
      .ok (if rem == 0 then first else last - rem)
    else
      .ok (first + (coord - first) % period)

private def acceptTraceEntry (entry : TraceEntry) (missing : MissingSampleBehavior) :
    Except SignalEvalError EvaluatedSignal :=
  match entry.validity with
  | .valid => .ok (.value entry.value)
  | .invalidQuality | .missing | .discontinuity =>
    match missing with
    | .inactive => .ok .inactive
    | _ => .error .traceSampleMissing

private def handleMissingTrace
    (prefixEntries : List TraceEntry)
    (missing : MissingSampleBehavior) : Except SignalEvalError EvaluatedSignal :=
  match missing with
  | .inactive => .ok .inactive
  | .hold =>
    match prefixEntries.reverse.find? (fun e => e.validity == .valid) with
    | some e => .ok (.value e.value)
    | none => .error .traceSampleMissing
  | .interpolate | .error => .error .traceSampleMissing

/-- Samples already-mapped trace entries matching Rust `sample_mapped_entries`. -/
def sampleMappedTraceEntries
    (entries : List TraceEntry)
    (coordinate : Nat)
    (eventSequence : Option Nat)
    (interpolation : SignalInterpolation)
    (missing : MissingSampleBehavior) : Except SignalEvalError EvaluatedSignal := do
  match eventSequence with
  | some seq =>
    match entries.find? (fun e => e.coordinate == coordinate && e.eventSequence == some seq) with
    | none => return .inactive
    | some e => acceptTraceEntry e missing
  | none =>
    let lowerSlice := entries.takeWhile (fun e => e.coordinate ≤ coordinate)
    let upperSlice := entries.drop lowerSlice.length
    let exact? := lowerSlice.getLast?.filter (fun e => e.coordinate == coordinate)
    match exact? with
    | some ex =>
      if ex.validity == .valid then
        return .value ex.value
      else
        match missing with
        | .error => throw .traceSampleMissing
        | .inactive => return .inactive
        | .hold | .interpolate => pure ()
    | none => pure ()
    let effInterp := if missing == .hold then .holdPrevious else interpolation
    match effInterp with
    | .exact => handleMissingTrace lowerSlice missing
    | .holdPrevious =>
      match lowerSlice.reverse.find? (fun e => e.validity == .valid) with
      | some e => return .value e.value
      | none => .error .traceSampleMissing
    | .nearest =>
      let lo? := lowerSlice.reverse.find? (fun e => e.validity == .valid)
      let hi? := upperSlice.find? (fun e => e.validity == .valid)
      match lo?, hi? with
      | some lo, some hi =>
        if coordinate - lo.coordinate ≤ hi.coordinate - coordinate then
          return .value lo.value
        else
          return .value hi.value
      | some v, none | none, some v => return .value v.value
      | none, none => handleMissingTrace lowerSlice missing
    | .linear rounding overflow =>
      let lo? := lowerSlice.reverse.find? (fun e => e.validity == .valid)
      let hi? := upperSlice.find? (fun e => e.validity == .valid)
      match lo?, hi? with
      | some lo, some hi =>
        if entries.any (fun e =>
            e.coordinate > lo.coordinate && e.coordinate < hi.coordinate &&
            e.validity == .discontinuity) then
          .error .traceDiscontinuity
        else
          return .value (← interpolateValue lo.value hi.value
            (coordinate - lo.coordinate) (hi.coordinate - lo.coordinate) rounding overflow)
      | _, _ => handleMissingTrace lowerSlice missing

private def sampleTraceChannel
    (channel : TraceChannelData)
    (coordIn : Nat)
    (eventSeq : Option Nat)
    (interpolation : SignalInterpolation)
    (before after : SignalBoundaryBehavior)
    (missing : MissingSampleBehavior)
    (mapping : Option TraceTimeMapping) : Except SignalEvalError EvaluatedSignal := do
  if channel.eventChannel != eventSeq.isSome then
    .error .traceEventCoordinateMismatch
  else if channel.entries.isEmpty then
    .error .traceSampleMissing
  else
    let mapped ← channel.entries.mapM fun e => do
      let mc ← mapTraceCoordinate e.coordinate mapping
      return { e with coordinate := mc }
    -- Check monotonicity of mapped coordinates
    let rec checkMono : List TraceEntry → Bool
      | a :: b :: rest =>
        let ok :=
          if channel.eventChannel then
            a.coordinate < b.coordinate ||
              (a.coordinate == b.coordinate &&
                (a.eventSequence.getD 0) < (b.eventSequence.getD 0))
          else
            a.coordinate < b.coordinate
        ok && checkMono (b :: rest)
      | _ => true
    if !checkMono mapped then
      .error .nonMonotoneTraceMapping
    else
      match mapped.head?, mapped.getLast? with
      | some firstEntry, some lastEntry =>
        let first := firstEntry.coordinate
        let last := lastEntry.coordinate
        let mut coord := coordIn
        if coord < first then
          if before == .repeat then
            coord ← repeatTraceCoordinate coord first last
          else
            let nearest := (mapped.find? (fun e => e.validity == .valid)).map (·.value)
            return (← evaluateBoundary before nearest none)
        else if coord > last then
          if after == .repeat then
            coord ← repeatTraceCoordinate coord first last
          else
            let nearest := (mapped.reverse.find? (fun e => e.validity == .valid)).map (·.value)
            return (← evaluateBoundary after nearest none)
        sampleMappedTraceEntries mapped coord eventSeq interpolation missing
      | _, _ => .error .traceSampleMissing

/-! ## Complete source specifications (all 21 kinds) -/

/-- Closed parameter specification covering all 21 `SignalSourceKind`s. -/
inductive SignalSourceSpec where
  | constant (value : SignalValue)
  | step (points : List SignalPoint) (before : SignalBoundaryBehavior)
  | pulse (start : SignalCoordinate) (duration : Nat) (inactive active : SignalValue)
  | periodicPulse
      (epoch : SignalCoordinate) (period width phase : Nat) (inactive active : SignalValue)
  | ramp
      (start endCoord : SignalCoordinate) (startValue endValue : SignalValue)
      (rounding : SignalRounding)
  | triangle
      (epoch : SignalCoordinate) (period phase : Nat) (minimum maximum : SignalValue)
      (rounding : SignalRounding)
  | sawtooth
      (epoch : SignalCoordinate) (period phase : Nat) (minimum maximum : SignalValue)
      (rounding : SignalRounding)
  | eventSequence (events : List SignalPoint)
  | trace
      (artifact rawProvenance channel : String)
      (qualityChannel : Option String)
      (qualityAccept : Option Int)
      (interpolation : SignalInterpolation)
      (before after : SignalBoundaryBehavior)
      (missing : MissingSampleBehavior)
      (timeMapping : Option TraceTimeMapping)
  | telemetry (adapter target field : String) (boundaryDelay : Nat)
  | pointSet
      (artifact coordinateFrame : String)
      (interpolation : SignalInterpolation)
      (outside : SignalBoundaryBehavior)
  | regularGrid
      (artifact coordinateFrame : String)
      (originMm : Vec3)
      (cellSizeMm dimensions : Nat × Nat × Nat)
      (interpolation : SignalInterpolation)
      (outside : SignalBoundaryBehavior)
  | tiledGrid
      (manifest coordinateFrame : String)
      (tileSizeMm : Nat × Nat × Nat)
      (interpolation : SignalInterpolation)
      (outside : SignalBoundaryBehavior)
  | zoneMap (artifact coordinateFrame boundary overlap : String)
  | pathProfile
      (artifact path : String)
      (interpolation : SignalInterpolation)
      (before after : SignalBoundaryBehavior)
  | seededField
      (fieldSeedDomain coordinateFrame : String)
      (quantizationMm correlationMm : Nat × Nat × Nat)
      (distribution : String)
      (distributionParameters : List Int)
  | transmitterField
      (transmitter coordinateFrame positionSignal : String)
      (orientationSignal : Option String)
      (model lookup : String)
      (environmentSignals : List String)
  | bernoulli
      (probabilityMillionths : Nat)
      (keyDomain : StochasticKeyDomain)
      (opportunityFilter : Option String)
  | uniformInteger
      (minimum maximum : Int)
      (keyDomain : StochasticKeyDomain)
      (opportunityFilter : Option String)
  | exponentialWait
      (rate : ExactRatio)
      (samplerVersion : Nat)
      (samplerTable : String)
      (keyDomain : StochasticKeyDomain)
      (maximumNanos : Option Nat)
  | weibullWait
      (shape : ExactRatio)
      (scaleNanos samplerVersion : Nat)
      (samplerTable : String)
      (keyDomain : StochasticKeyDomain)
      (maximumNanos : Option Nat)
  deriving DecidableEq, BEq

namespace SignalSourceSpec

/-- Projects any `SignalSourceSpec` to its closed `SignalSourceKind`. -/
def kind : SignalSourceSpec → SignalSourceKind
  | .constant _ => .constant
  | .step _ _ => .step
  | .pulse _ _ _ _ => .pulse
  | .periodicPulse _ _ _ _ _ _ => .periodicPulse
  | .ramp _ _ _ _ _ => .ramp
  | .triangle _ _ _ _ _ _ => .triangle
  | .sawtooth _ _ _ _ _ _ => .sawtooth
  | .eventSequence _ => .eventSequence
  | .trace _ _ _ _ _ _ _ _ _ _ => .trace
  | .telemetry _ _ _ _ => .telemetry
  | .pointSet _ _ _ _ => .pointSet
  | .regularGrid _ _ _ _ _ _ _ => .regularGrid
  | .tiledGrid _ _ _ _ _ => .tiledGrid
  | .zoneMap _ _ _ _ => .zoneMap
  | .pathProfile _ _ _ _ _ => .pathProfile
  | .seededField _ _ _ _ _ _ => .seededField
  | .transmitterField _ _ _ _ _ _ _ => .transmitterField
  | .bernoulli _ _ _ => .bernoulli
  | .uniformInteger _ _ _ _ => .uniformInteger
  | .exponentialWait _ _ _ _ _ => .exponentialWait
  | .weibullWait _ _ _ _ _ _ => .weibullWait

/-- Extracts the declared spatial coordinate frame of a spatial field source,
matching Rust `spatial_frame`. -/
def spatialFrame? : SignalSourceSpec → Option String
  | .pointSet _ f _ _ => some f
  | .regularGrid _ f _ _ _ _ _ => some f
  | .tiledGrid _ f _ _ _ => some f
  | .zoneMap _ f _ _ => some f
  | .seededField _ f _ _ _ _ => some f
  | _ => none

end SignalSourceSpec

/-- Evaluates any of the 21 `SignalSourceSpec`s bit-for-bit against Rust
`SignalEvaluator::evaluate_source` and `DagSignalArtifactProvider`. -/
def evaluateSource
    (nodeId : String)
    (outputShape : SignalShape)
    (spec : SignalSourceSpec)
    (request : SignalEvaluationRequest)
    (inputs : List EvaluatedSignal)
    (boundary : SignalBoundarySnapshot)
    (artifacts : SignalArtifactBundle) : Except SignalEvalError EvaluatedSignal :=
  match spec with
  | .constant value => .ok (.value value)
  | .step points before => evaluateStep points before request.coordinate
  | .pulse start duration inactive active =>
    match SignalCoordinate.offsetFrom start request.coordinate with
    | .ok offset => .ok (.value (if offset < duration then active else inactive))
    | .error .coordinateBeforeEpoch => .ok (.value inactive)
    | .error e => .error e
  | .periodicPulse epoch period width phase inactive active => do
    if period == 0 then
      .error .invalidPeriod
    else
      let offset ← SignalCoordinate.offsetFrom epoch request.coordinate
      let shifted ← checkedAddU64 offset phase
      let pos := shifted % period
      return .value (if pos < width then active else inactive)
  | .ramp start endCoord startVal endVal rounding =>
    evaluateRamp start endCoord startVal endVal request.coordinate rounding .error
  | .triangle epoch period phase minV maxV rounding =>
    evaluateTriangle epoch period phase minV maxV request.coordinate rounding
  | .sawtooth epoch period phase minV maxV rounding =>
    evaluateSawtooth epoch period phase minV maxV request.coordinate rounding
  | .eventSequence events =>
    .ok (evaluateEventSequence events request.coordinate request.sameCoordinateSequence)
  | .trace artKey rawProv chanId qualChan qualAccept interp before after missing timeMap => do
    let art ←
      match artifacts.traces.lookup artKey with
      | some a => .ok a
      | none => .error (.missingTraceChannel chanId)
    if art.content != artKey || art.rawProvenance != rawProv then
      throw (.missingTraceChannel chanId)
    let chan ←
      match art.channels.find? (fun c => c.id == chanId) with
      | some c => .ok c
      | none => .error (.missingTraceChannel chanId)
    if chan.shape != outputShape then
      throw (.outputShapeMismatch nodeId)
    let simCoord ←
      match request.coordinate with
      | .virtualTime ticks => .ok ticks
      | .event (.virtualTime ticks) _ => .ok ticks
      | .event _ _ => .error .traceEventCoordinateMismatch
      | _ => .error .virtualTimeRequired
    let evSeq := if chan.eventChannel then some request.sameCoordinateSequence else none
    let res ← sampleTraceChannel chan simCoord evSeq interp before after missing timeMap
    match qualChan, qualAccept with
    | some qId, some qMin =>
      let qChan ←
        match art.channels.find? (fun c => c.id == qId) with
        | some c => .ok c
        | none => .error (.missingTraceChannel qId)
      let qRes ← sampleTraceChannel qChan simCoord none .holdPrevious .error .hold .error timeMap
      let qVal ← qRes.requireValue
      let (qNum, qDen) ← numericFraction qVal
      if qDen != 1 then
        .error .typeMismatch
      else if qNum < qMin then
        match missing with
        | .inactive => .ok .inactive
        | _ => .error .traceQualityRejected
      else
        .ok res
    | _, _ => .ok res
  | .telemetry adapter target field _ =>
    let key : TelemetryKey := { adapter, target, field }
    match boundary.telemetry.lookup key with
    | some v => .ok (.value v)
    | none => .error (.missingTelemetry adapter target field)
  | .pointSet artKey _frame interp outside => do
    let (reqFrame, pos) ←
      match request.coordinate with
      | .spatial f x y z _ _ _ => .ok (f, ({ x, y, z } : Vec3))
      | _ => .error .spatialCoordinateRequired
    let art ←
      match artifacts.spatial.lookup artKey with
      | some a => .ok a
      | none => .error (.spatialArtifactMismatch nodeId)
    if art.content != artKey || art.shape != outputShape then
      throw (.spatialArtifactMismatch nodeId)
    if art.frame != reqFrame then
      throw .spatialFrameMismatch
    match art.kind with
    | .pointSet samples simplices => samplePointSet samples simplices pos interp outside
    | _ => .error (.spatialArtifactMismatch nodeId)
  | .regularGrid artKey _frame origMm cellMm dims interp outside => do
    let (reqFrame, pos) ←
      match request.coordinate with
      | .spatial f x y z _ _ _ => .ok (f, ({ x, y, z } : Vec3))
      | _ => .error .spatialCoordinateRequired
    let art ←
      match artifacts.spatial.lookup artKey with
      | some a => .ok a
      | none => .error (.spatialArtifactMismatch nodeId)
    if art.content != artKey || art.shape != outputShape then
      throw (.spatialArtifactMismatch nodeId)
    if art.frame != reqFrame then
      throw .spatialFrameMismatch
    match art.kind with
    | .regularGrid grid =>
      if grid.originMm != origMm || grid.cellSizeMm != cellMm || grid.dimensions != dims then
        .error (.spatialArtifactMismatch nodeId)
      else
        sampleRegularGrid grid pos interp outside
    | _ => .error (.spatialArtifactMismatch nodeId)
  | .tiledGrid manifestKey _frame tileSizeMm interp outside => do
    let (reqFrame, pos) ←
      match request.coordinate with
      | .spatial f x y z _ _ _ => .ok (f, ({ x, y, z } : Vec3))
      | _ => .error .spatialCoordinateRequired
    let art ←
      match artifacts.spatial.lookup manifestKey with
      | some a => .ok a
      | none => .error (.spatialArtifactMismatch nodeId)
    if art.content != manifestKey || art.shape != outputShape then
      throw (.spatialArtifactMismatch nodeId)
    if art.frame != reqFrame then
      throw .spatialFrameMismatch
    match art.kind with
    | .tiledGrid tiles =>
      sampleTiledGrid artifacts.spatial art.frame tiles tileSizeMm pos interp outside
    | _ => .error (.spatialArtifactMismatch nodeId)
  | .zoneMap artKey _frame bnd overlap => do
    let (reqFrame, pos) ←
      match request.coordinate with
      | .spatial f x y z _ _ _ => .ok (f, ({ x, y, z } : Vec3))
      | _ => .error .spatialCoordinateRequired
    let art ←
      match artifacts.spatial.lookup artKey with
      | some a => .ok a
      | none => .error (.spatialArtifactMismatch nodeId)
    if art.content != artKey || art.shape != outputShape then
      throw (.spatialArtifactMismatch nodeId)
    if art.frame != reqFrame then
      throw .spatialFrameMismatch
    match art.kind, outputShape.valueType with
    | .zoneMap outside zones, .enum schema =>
      sampleZoneMap schema outside zones pos bnd overlap
    | .zoneMap _ _, _ => .error .typeMismatch
    | _, _ => .error (.spatialArtifactMismatch nodeId)
  | .pathProfile artKey pathId interp before after => do
    let (reqFrame, pos) ←
      match request.coordinate with
      | .spatial f x y z _ _ _ => .ok (f, ({ x, y, z } : Vec3))
      | _ => .error .spatialCoordinateRequired
    let art ←
      match artifacts.spatial.lookup artKey with
      | some a => .ok a
      | none => .error (.spatialArtifactMismatch nodeId)
    if art.content != artKey || art.shape != outputShape then
      throw (.spatialArtifactMismatch nodeId)
    if art.frame != reqFrame then
      throw .spatialFrameMismatch
    match art.kind with
    | .pathProfile storedPath points =>
      if storedPath != pathId then
        .error (.spatialArtifactMismatch nodeId)
      else
        samplePathProfile points pos interp before after
    | _ => .error (.spatialArtifactMismatch nodeId)
  | .seededField seedDom frame quantMm corrMm dist params =>
    evaluateSeededField
      outputShape.valueType nodeId seedDom frame quantMm corrMm dist params
      request.choice.scenarioSeed request.coordinate
  | .transmitterField _tx frame _posSig orientSig model lookupKey envSigs => do
    let posInput ←
      match inputs.head? with
      | some s => s.requireValue
      | none => .error .typeMismatch
    let receiver ← positionVector posInput
    let art ←
      match artifacts.spatial.lookup lookupKey with
      | some a => .ok a
      | none => .error (.spatialArtifactMismatch nodeId)
    if art.content != lookupKey || art.shape != outputShape || art.frame != frame then
      throw (.spatialArtifactMismatch nodeId)
    match art.kind with
    | .transmitterLookup storedModel txMm distVals orientVals envCoeffs =>
      if storedModel != model || envSigs.length != envCoeffs.length then
        .error (.spatialArtifactMismatch nodeId)
      else
        let orientIn ←
          match orientSig with
          | none => .ok none
          | some _ =>
            match inputs[1]? with
            | some s => .ok (some s)
            | none => .error .typeMismatch
        let envStart := 1 + if orientSig.isSome then 1 else 0
        if inputs.length < envStart then
          .error .typeMismatch
        else
          sampleTransmitter txMm distVals orientVals envCoeffs receiver orientIn (inputs.drop envStart)
    | _ => .error (.spatialArtifactMismatch nodeId)
  | .bernoulli prob keyDom oppFilter => do
    if !(← choiceApplies keyDom oppFilter request) then
      return .inactive
    let draw := (keyedU64 nodeId request keyDom 0).toNat % PROBABILITY_MAX
    return .value (.bool (draw < prob))
  | .uniformInteger minV maxV keyDom oppFilter => do
    if !(← choiceApplies keyDom oppFilter request) then
      return .inactive
    let v ← uniformI64 nodeId request keyDom minV maxV
    return .value (.i64 v)
  | .exponentialWait rate _ver tableKey keyDom maxNanos => do
    let _ ← choiceApplies keyDom none request
    let table ←
      match artifacts.samplers.lookup tableKey with
      | some t => .ok t
      | none => .error (.samplerContractMismatch nodeId)
    if table.content != tableKey || table.distribution != .exponential rate then
      .error (.samplerContractMismatch nodeId)
    else
      let q := (keyedU64 nodeId request keyDom 0).toNat
      let sampled ← table.sample q
      return .value (.durationNanos (match maxNanos with | some m => min sampled m | none => sampled))
  | .weibullWait shape scaleNanos _ver tableKey keyDom maxNanos => do
    let _ ← choiceApplies keyDom none request
    let table ←
      match artifacts.samplers.lookup tableKey with
      | some t => .ok t
      | none => .error (.samplerContractMismatch nodeId)
    if table.content != tableKey || table.distribution != .weibull shape scaleNanos then
      .error (.samplerContractMismatch nodeId)
    else
      let q := (keyedU64 nodeId request keyDom 0).toNat
      let sampled ← table.sample q
      return .value (.durationNanos (match maxNanos with | some m => min sampled m | none => sampled))

/-! ## Complete pure operator specifications (all 36 operators) -/

/-- Closed parameter specification covering all 36 `PureSignalOperator`s,
matching Rust `PureSignalSpecification`. -/
inductive PureSignalSpec where
  | simple (operator : PureSignalOperator) (overflow : SignalOverflow)
  | ratioArithmetic
      (operator : PureSignalOperator)
      (ratio : ExactRatio)
      (rounding : SignalRounding)
      (overflow : SignalOverflow)
  | clamp (minimum maximum : SignalValue) (overflow : SignalOverflow)
  | lookupStep
      (points : List (SignalValue × SignalValue))
      (before after : SignalBoundaryBehavior)
  | piecewiseLinear
      (points : List (SignalValue × SignalValue))
      (rounding : SignalRounding)
      (overflow : SignalOverflow)
  | enumMap (entries : List (String × SignalValue))
  | unitConvert
      (fromUnit toUnit : SignalUnit)
      (ratio offset : ExactRatio)
      (rounding : SignalRounding)
      (overflow : SignalOverflow)
  | delay (delay : Nat) (retainedSamples : Nat)
  | sampleHold (cadence : Nat) (epoch : SignalCoordinate) (retainedSamples : Nat)
  | window
      (operator : PureSignalOperator)
      (window samplingCadence retainedSamples : Nat)
      (rounding : SignalRounding)
      (overflow : SignalOverflow)
  | distance (metric : String) (rounding : SignalRounding)
  | zoneContains (zone : String)
  | fieldSample
  | orientationDelta (convention : String)
  | mergeEvents (sourceSequenceLimit : Nat)
  | gateEvents
  deriving DecidableEq, BEq

namespace PureSignalSpec

/-- Projects any `PureSignalSpec` to its closed `PureSignalOperator`. -/
def operator : PureSignalSpec → PureSignalOperator
  | .simple op _ => op
  | .ratioArithmetic op _ _ _ => op
  | .clamp _ _ _ => .clamp
  | .lookupStep _ _ _ => .lookupStep
  | .piecewiseLinear _ _ _ => .piecewiseLinear
  | .enumMap _ => .enumMap
  | .unitConvert _ _ _ _ _ _ => .unitConvert
  | .delay _ _ => .delay
  | .sampleHold _ _ _ => .sampleHold
  | .window op _ _ _ _ _ => op
  | .distance _ _ => .distance
  | .zoneContains _ => .zoneContains
  | .fieldSample => .fieldSample
  | .orientationDelta _ => .orientationDelta
  | .mergeEvents _ => .mergeEvents
  | .gateEvents => .gateEvents

end PureSignalSpec

/-- Evaluates the 18 simple pure operators (`Add`, `Subtract`, `Absolute`,
`Negate`, `Min`, `Max`, `Equal`, `NotEqual`, `Less`, `LessEqual`, `Greater`,
`GreaterEqual`, `All`, `Any`, `Not`, `Select`, `EdgeRising`, `EdgeFalling`),
matching Rust `evaluate_simple`. -/
def evaluateSimple
    (outputShape : SignalShape)
    (op : PureSignalOperator)
    (overflow : SignalOverflow)
    (inputs : List EvaluatedSignal)
    (history : Option (List HistoryEntry)) : Except SignalEvalError EvaluatedSignal := do
  if inputs.any (fun i => i == .inactive) then
    return .inactive
  let values ← inputs.mapM EvaluatedSignal.requireValue
  match op with
  | .add =>
    match values with
    | [] => .error .typeMismatch
    | first :: rest => do
      let res ← rest.foldlM (fun acc v => arithmeticValues acc v false overflow) first
      return .value res
  | .subtract =>
    match values with
    | [l, r] => return .value (← arithmeticValues l r true overflow)
    | _ => .error .typeMismatch
  | .absolute =>
    match values with
    | [v] => return .value (← absoluteValue v overflow)
    | _ => .error .typeMismatch
  | .negate =>
    match values with
    | [v] => return .value (← negateValue v overflow)
    | _ => .error .typeMismatch
  | .min =>
    match values with
    | [] => .error .typeMismatch
    | first :: rest => do
      let res ← rest.foldlM (fun acc v => do
        if (← compareNumeric v acc) == .lt then return v else return acc) first
      return .value res
  | .max =>
    match values with
    | [] => .error .typeMismatch
    | first :: rest => do
      let res ← rest.foldlM (fun acc v => do
        if (← compareNumeric v acc) == .gt then return v else return acc) first
      return .value res
  | .equal =>
    match values with
    | [l, r] => return .value (.bool ((← compareNumeric l r) == .eq))
    | _ => .error .typeMismatch
  | .notEqual =>
    match values with
    | [l, r] => return .value (.bool ((← compareNumeric l r) != .eq))
    | _ => .error .typeMismatch
  | .less =>
    match values with
    | [l, r] => return .value (.bool ((← compareNumeric l r) == .lt))
    | _ => .error .typeMismatch
  | .lessEqual =>
    match values with
    | [l, r] => return .value (.bool ((← compareNumeric l r) != .gt))
    | _ => .error .typeMismatch
  | .greater =>
    match values with
    | [l, r] => return .value (.bool ((← compareNumeric l r) == .gt))
    | _ => .error .typeMismatch
  | .greaterEqual =>
    match values with
    | [l, r] => return .value (.bool ((← compareNumeric l r) != .lt))
    | _ => .error .typeMismatch
  | .boolAll => do
    let bs ← values.mapM boolValue
    return .value (.bool (bs.all id))
  | .any => do
    let bs ← values.mapM boolValue
    return .value (.bool (bs.any id))
  | .not =>
    match values with
    | [v] => return .value (.bool (!(← boolValue v)))
    | _ => .error .typeMismatch
  | .select =>
    match values with
    | [cond, tBranch, fBranch] =>
      return .value (if ← boolValue cond then tBranch else fBranch)
    | _ => .error .typeMismatch
  | .edgeRising | .edgeFalling =>
    match values with
    | [v] => do
      let current ← boolValue v
      let prev :=
        match history.bind (·.getLast?) with
        | some { output := .value (.bool b), .. } => b
        | _ => current
      let fired :=
        if op == .edgeRising then !prev && current else prev && !current
      if !fired then
        return .inactive
      else
        match outputShape.valueType with
        | .event schema => return .value (.event schema ByteArray.empty)
        | _ => .error .typeMismatch
    | _ => .error .typeMismatch
  | _ => .error .invalidOperator

/-- Evaluates `LookupStep` matching Rust `evaluate_lookup_step`. -/
def evaluateLookupStep
    (input : SignalValue)
    (points : List (SignalValue × SignalValue))
    (before after : SignalBoundaryBehavior) : Except SignalEvalError EvaluatedSignal := do
  match points with
  | [] => .error .outsideSourceExtent
  | first :: _ =>
    let last := points.getLastD first
    if (← compareNumeric input first.1) == .lt then
      evaluateBoundary before (some first.2) none
    else if (← compareNumeric input last.1) == .gt then
      evaluateBoundary after (some last.2) none
    else
      let mut selected := first.2
      let mut stopped := false
      for (k, outVal) in points do
        if !stopped then
          if (← compareNumeric k input) == .gt then
            stopped := true
          else
            selected := outVal
      return .value selected

/-- Evaluates `PiecewiseLinear` matching Rust `evaluate_piecewise_linear`. -/
def evaluatePiecewiseLinear
    (input : SignalValue)
    (points : List (SignalValue × SignalValue))
    (rounding : SignalRounding)
    (overflow : SignalOverflow) : Except SignalEvalError EvaluatedSignal := do
  let pts := points.toArray
  if pts.isEmpty then
    .error .outsideSourceExtent
  else
    match pts[0]?, pts[pts.size - 1]? with
    | some first, some last =>
      if (← compareNumeric input first.1) != .gt then
        return .value first.2
      if (← compareNumeric input last.1) != .lt then
        return .value last.2
      let mut upper := 0
      let mut found := false
      for idx in List.range pts.size do
        if !found then
          match pts[idx]? with
          | some (k, _) =>
            if (← compareNumeric k input) == .gt then
              upper := idx
              found := true
          | none => pure ()
      if upper == 0 then
        return .value first.2
      match pts[upper - 1]?, pts[upper]? with
      | some (loKey, loVal), some (hiKey, hiVal) =>
        let (inNum, inDen) ← numericFraction input
        let (loNum, loDen) ← numericFraction loKey
        let (hiNum, hiDen) ← numericFraction hiKey
        let inDenI ← checkI128 (inDen : Int)
        let loDenI ← checkI128 (loDen : Int)
        let hiDenI ← checkI128 (hiDen : Int)
        let posNum ← checkedSubI128 (← checkedMulI128 inNum loDenI) (← checkedMulI128 loNum inDenI)
        let posDen ← checkedMulU128 inDen loDen
        let spanNum ← checkedSubI128 (← checkedMulI128 hiNum loDenI) (← checkedMulI128 loNum hiDenI)
        let spanDen ← checkedMulU128 hiDen loDen
        if posNum < 0 || spanNum ≤ 0 then
          throw .arithmeticOverflow
        let num ← checkedMulU128 posNum.toNat spanDen
        let den ← checkedMulU128 posDen spanNum.toNat
        let diff ← arithmeticValues hiVal loVal true overflow
        let scaled ← scaleValueFraction diff num den rounding overflow
        return .value (← arithmeticValues loVal scaled false overflow)
      | _, _ => .error .outsideSourceExtent
    | _, _ => .error .outsideSourceExtent

/-- Looks up the latest history entry at or before `(target, seq)`, matching
Rust `history_at`. -/
def historyAt
    (history : Option (List HistoryEntry))
    (target : SignalCoordinate)
    (sameCoordSeq : Nat) : Except SignalEvalError EvaluatedSignal :=
  match history.bind fun hs =>
    hs.reverse.find? fun e =>
      match SignalCoordinate.cmp e.coordinate target with
      | .lt => true
      | .eq => e.sameCoordinateSequence ≤ sameCoordSeq
      | .gt => false
  with
  | some e => .ok e.output
  | none => .error .historyUnavailable

/-- Evaluates `WindowMin`, `WindowMax`, and `WindowMean`, matching Rust
`evaluate_window`. -/
def evaluateWindow
    (op : PureSignalOperator)
    (window retainedSamples : Nat)
    (rounding : SignalRounding)
    (overflow : SignalOverflow)
    (coordinate : SignalCoordinate)
    (sameCoordSeq : Nat)
    (history : Option (List HistoryEntry))
    (current : EvaluatedSignal) : Except SignalEvalError EvaluatedSignal := do
  let startCoord ← SignalCoordinate.subDelta coordinate window
  let histVals : List SignalValue :=
    (history.getD []).filterMap fun e =>
      let geStart := SignalCoordinate.cmp e.coordinate startCoord != .lt
      let ltCur :=
        match SignalCoordinate.cmp e.coordinate coordinate with
        | .lt => true
        | .eq => e.sameCoordinateSequence < sameCoordSeq
        | .gt => false
      if geStart && ltCur then
        match e.output with
        | .value v => some v
        | .inactive => none
      else
        none
  let allVals :=
    match current with
    | .value v => histVals ++ [v]
    | .inactive => histVals
  let trimmed :=
    if allVals.length > retainedSamples then
      allVals.drop (allVals.length - retainedSamples)
    else
      allVals
  match trimmed with
  | [] => .error .historyUnavailable
  | first :: rest =>
    match op with
    | .windowMin => do
      let res ← rest.foldlM (fun acc v => do
        if (← compareNumeric v acc) == .lt then return v else return acc) first
      return .value res
    | .windowMax => do
      let res ← rest.foldlM (fun acc v => do
        if (← compareNumeric v acc) == .gt then return v else return acc) first
      return .value res
    | .windowMean => do
      let sum ← rest.foldlM (fun acc v => arithmeticValues acc v false overflow) first
      let mean ← scaleValueFraction sum 1 trimmed.length rounding overflow
      return .value mean
    | _ => .error .invalidOperator

/-- Evaluates any of the 36 `PureSignalOperator`s matching Rust
`SignalEvaluator::evaluate_pure` bit-for-bit. -/
def evaluatePure
    (outputShape : SignalShape)
    (spec : PureSignalSpec)
    (request : SignalEvaluationRequest)
    (inputs : List EvaluatedSignal)
    (firstInputHistory : Option (List HistoryEntry)) :
    Except SignalEvalError EvaluatedSignal :=
  match spec with
  | .simple op overflow =>
    evaluateSimple outputShape op overflow inputs firstInputHistory
  | .ratioArithmetic op ratio rounding overflow => do
    let val ←
      match inputs.head? with
      | some s => s.requireValue
      | none => .error .typeMismatch
    let effRatio ←
      if op == .divideRatio then
        let mag ← checkI64 (ratio.denominator : Int)
        let recNum ←
          if ratio.numerator < 0 then
            if mag == I64_MIN then .error .arithmeticOverflow else .ok (-mag)
          else
            .ok mag
        ExactRatio.mkChecked recNum ratio.numerator.natAbs
      else
        .ok ratio
    return .value (← scaleValue val effRatio ExactRatio.zero rounding overflow)
  | .clamp minV maxV _ => do
    let val ←
      match inputs.head? with
      | some s => s.requireValue
      | none => .error .typeMismatch
    if (← compareNumeric val minV) == .lt then
      return .value minV
    else if (← compareNumeric val maxV) == .gt then
      return .value maxV
    else
      return .value val
  | .lookupStep points before after => do
    let val ←
      match inputs.head? with
      | some s => s.requireValue
      | none => .error .typeMismatch
    evaluateLookupStep val points before after
  | .piecewiseLinear points rounding overflow => do
    let val ←
      match inputs.head? with
      | some s => s.requireValue
      | none => .error .typeMismatch
    evaluatePiecewiseLinear val points rounding overflow
  | .enumMap entries => do
    let val ←
      match inputs.head? with
      | some s => s.requireValue
      | none => .error .typeMismatch
    match val with
    | .enum _ variant =>
      match entries.lookup variant with
      | some mapped => return .value mapped
      | none => .error .unmappedEnum
    | _ => .error .typeMismatch
  | .unitConvert _ _ ratio offset rounding overflow => do
    let val ←
      match inputs.head? with
      | some s => s.requireValue
      | none => .error .typeMismatch
    return .value (← scaleValue val ratio offset rounding overflow)
  | .delay d _ => do
    let target ← SignalCoordinate.subDelta request.coordinate d
    historyAt firstInputHistory target request.sameCoordinateSequence
  | .sampleHold cadence epoch _ => do
    if cadence == 0 then
      .error .invalidPeriod
    else
      let elapsed ← SignalCoordinate.offsetFrom epoch request.coordinate
      let target ← SignalCoordinate.addDelta epoch ((elapsed / cadence) * cadence)
      if target == request.coordinate then
        match inputs.head? with
        | some s => .ok s
        | none => .error .typeMismatch
      else
        historyAt firstInputHistory target request.sameCoordinateSequence
  | .window op win _ retained rounding overflow => do
    let cur ←
      match inputs.head? with
      | some s => .ok s
      | none => .error .typeMismatch
    evaluateWindow op win retained rounding overflow
      request.coordinate request.sameCoordinateSequence firstInputHistory cur
  | .distance metric rounding => do
    match inputs with
    | [l, r] => evaluateDistance metric rounding (← l.requireValue) (← r.requireValue)
    | _ => .error .typeMismatch
  | .zoneContains zone => do
    match inputs.head? with
    | some s => evaluateZoneContains zone (← s.requireValue)
    | none => .error .typeMismatch
  | .fieldSample =>
    match inputs.head? with
    | some s => .ok s
    | none => .error .typeMismatch
  | .orientationDelta convention => do
    match inputs with
    | [l, r] => evaluateOrientationDelta convention (← l.requireValue) (← r.requireValue)
    | _ => .error .typeMismatch
  | .mergeEvents _ =>
    match inputs.find? (fun i => match i with | .value _ => true | .inactive => false) with
    | some found => .ok found
    | none => .ok .inactive
  | .gateEvents => do
    match inputs with
    | [evSig, gateSig] =>
      if ← boolValue (← gateSig.requireValue) then
        return evSig
      else
        return .inactive
    | _ => .error .typeMismatch

/-! ## Closed-world catalog and determinism theorems -/

/-- `SignalSourceKind.all` has exact cardinality 21. -/
theorem sourceKind_all_length : SignalSourceKind.all.length = 21 := by
  decide +kernel

/-- `SignalSourceKind.all` has no duplicate variants. -/
theorem sourceKind_all_nodup : SignalSourceKind.all.Nodup := by
  decide +kernel

/-- Every `SignalSourceKind` constructor appears in `SignalSourceKind.all`. -/
theorem sourceKind_all_complete (k : SignalSourceKind) : k ∈ SignalSourceKind.all := by
  cases k <;> simp [SignalSourceKind.all]

/-- `PureSignalOperator.all` has exact cardinality 36. -/
theorem pureOp_all_length : PureSignalOperator.all.length = 36 := by
  decide +kernel

/-- `PureSignalOperator.all` has no duplicate variants. -/
theorem pureOp_all_nodup : PureSignalOperator.all.Nodup := by
  decide +kernel

/-- Every `PureSignalOperator` constructor appears in `PureSignalOperator.all`. -/
theorem pureOp_all_complete (op : PureSignalOperator) : op ∈ PureSignalOperator.all := by
  cases op <;> simp [PureSignalOperator.all]

/-- Pure signal operator evaluation is strictly deterministic. -/
theorem pure_eval_deterministic
    (sh₁ sh₂ : SignalShape) (sp₁ sp₂ : PureSignalSpec)
    (req₁ req₂ : SignalEvaluationRequest) (in₁ in₂ : List EvaluatedSignal)
    (h₁ h₂ : Option (List HistoryEntry))
    (hsh : sh₁ = sh₂) (hsp : sp₁ = sp₂) (hreq : req₁ = req₂)
    (hin : in₁ = in₂) (hh : h₁ = h₂) :
    evaluatePure sh₁ sp₁ req₁ in₁ h₁ = evaluatePure sh₂ sp₂ req₂ in₂ h₂ := by
  subst hsh; subst hsp; subst hreq; subst hin; subst hh; rfl

/-- Signal source evaluation is strictly deterministic. -/
theorem source_eval_deterministic
    (id₁ id₂ : String) (sh₁ sh₂ : SignalShape) (sp₁ sp₂ : SignalSourceSpec)
    (req₁ req₂ : SignalEvaluationRequest) (in₁ in₂ : List EvaluatedSignal)
    (b₁ b₂ : SignalBoundarySnapshot) (a₁ a₂ : SignalArtifactBundle)
    (hid : id₁ = id₂) (hsh : sh₁ = sh₂) (hsp : sp₁ = sp₂)
    (hreq : req₁ = req₂) (hin : in₁ = in₂) (hb : b₁ = b₂) (ha : a₁ = a₂) :
    evaluateSource id₁ sh₁ sp₁ req₁ in₁ b₁ a₁ = evaluateSource id₂ sh₂ sp₂ req₂ in₂ b₂ a₂ := by
  subst hid; subst hsh; subst hsp; subst hreq; subst hin; subst hb; subst ha; rfl

end Crucible.Engine.FaultSignal.SourcesAndPure
