import Crucible.Crypto.Blake3
import Crucible.Engine.FaultSignal.Values
import Crucible.Engine.FaultSignal.Spatial
import Crucible.Engine.FaultSignal.SourcesAndPure
import Crucible.Engine.FaultSignal.Stateful
import Reference.Json
import Reference.Run

/-!
# Reference command `"signal-eval"`

Exposes the `"signal-eval"` vector command dispatching on `"mode"`:

* `"catalog_manifest"` — emits exact canonical lists and counts of all 21
  `SignalSourceKind`s, 36 `PureSignalOperator`s, 9 `StatefulSignalOperator`s,
  12 `SignalValueTypeTag`s, 22 `SignalUnit`s, 5 `SignalRounding` modes,
  2 `SignalOverflow` policies, 4 `ThresholdComparison`s, 8
  `MappedEffectParameter`s, and 10 `CompositionAlgebra`s.
* `"eval_math"` — direct exact-rational arithmetic, `ExactRatio` reduction,
  signed division rounding, interpolation, and binary-search `integerSquareRoot`.
* `"spatial_query"` — direct 3D spatial evaluation (`distance`,
  `orientation_delta`, `regular_grid`, `point_set`, `zone_map`, `path_profile`,
  `seeded_field`, `transmitter`, and multi-point `trajectory`).
* `"eval_program"` — runs a full `SignalProgram` + spatial/trace/sampler
  artifacts + keyed RNG seed over a sequence of sample ticks, returning exact
  `EvaluatedSignal` outputs, side-band `emitted_events`, and final stateful
  node transitions.
* `"binding_map"` — evaluates `BindingMapping` (`Threshold`, `ActiveWhenTrue`,
  `ActiveWhenEqual`, `MapParameter`, `PiecewiseParameter`, `Hazard`,
  `ImpulseOnEvent`, `StateTransition`, `ServiceProfile`), `MappedEffectParameter`
  checks, and `CompositionAlgebra` value composition.
-/

open Lean
open Crucible.Crypto.Blake3
open Crucible.Engine.FaultSignal.Values
open Crucible.Engine.FaultSignal.Spatial
open Crucible.Engine.FaultSignal.SourcesAndPure
open Crucible.Engine.FaultSignal.Stateful

namespace Reference.SignalEval

/-! ## JSON parsers & encoders for `Values` -/

private def parseBytesField (j : Json) (hexKey textKey : String)
    (default : ByteArray := ByteArray.empty) : Except String ByteArray := do
  if let some h := fieldOpt String j hexKey then
    match bytesOfHex? h with
    | some bs => return bs
    | none => throw s!"invalid hex in '{hexKey}'"
  else if let some t := fieldOpt String j textKey then
    return t.toUTF8
  else if let some arr := fieldOpt (List Nat) j "payload" then
    return ByteArray.mk (arr.map UInt8.ofNat).toArray
  else
    return default

private def parseScenarioSeed (j : Json) : Except String ByteArray := do
  if let some h := fieldOpt String j "scenario_seed_hex" then
    match bytesOfHex? h with
    | some bs =>
      if bs.size == 32 then return bs
      else throw s!"scenario_seed_hex must be 32 bytes, got {bs.size}"
    | none => throw "invalid scenario_seed_hex"
  else if let some txt := fieldOpt String j "scenario_seed_text" then
    return (Crucible.Crypto.Blake3.hash txt.toUTF8).bytes
  else if let some seedNat := fieldOpt Nat j "rng_seed" then
    return scenarioSeedFromRng (UInt64.ofNat seedNat)
  else
    return (Crucible.Crypto.Blake3.hash "scenario".toUTF8).bytes

private def parseOverflow (s : String) : Except String SignalOverflow :=
  match s with
  | "error" | "fail_closed" => .ok .error
  | "saturate" => .ok .saturate
  | other => .error s!"unknown SignalOverflow '{other}'"

private def parseRounding (s : String) : Except String SignalRounding :=
  match s with
  | "floor" => .ok .floor
  | "ceiling" => .ok .ceiling
  | "toward_zero" | "truncate" => .ok .towardZero
  | "away_from_zero" => .ok .awayFromZero
  | "nearest_ties_to_even" => .ok .nearestTiesToEven
  | other => .error s!"unknown SignalRounding '{other}'"

private def parseDomain (s : String) : Except String SignalDomain :=
  match s with
  | "virtual_time" => .ok .virtualTime
  | "node_counter" => .ok .nodeCounter
  | "operation" => .ok .operation
  | "spatial" => .ok .spatial
  | "event" => .ok .event
  | "state" => .ok .state
  | other => .error s!"unknown SignalDomain '{other}'"

private def parseVectorElem (s : String) : Except String SignalVectorElementType :=
  match s with
  | "i64" => .ok .i64
  | "u64" => .ok .u64
  | "duration_nanos" => .ok .durationNanos
  | "rate_per_second" => .ok .ratePerSecond
  | "probability_millionths" => .ok .probabilityMillionths
  | other => .error s!"unknown SignalVectorElementType '{other}'"

private def parseValueType (j : Json) : Except String SignalValueType :=
  match j with
  | .str "bool" => .ok .bool
  | .str "i64" => .ok .i64
  | .str "u64" => .ok .u64
  | .str "ratio" => .ok .ratio
  | .str "duration_nanos" => .ok .durationNanos
  | .str "rate_per_second" => .ok .ratePerSecond
  | .str "probability_millionths" => .ok .probabilityMillionths
  | .str "bytes" => .ok .bytes
  | .obj _ => do
    if let some s := fieldOpt String j "enum" then
      return .enum s
    else if let some s := fieldOpt String j "event" then
      return .event s
    else if let some e := fieldOpt String j "vector2" then
      return .vector2 (← parseVectorElem e)
    else if let some e := fieldOpt String j "vector3" then
      return .vector3 (← parseVectorElem e)
    else
      throw s!"unknown SignalValueType object: {j.compress}"
  | other => .error s!"unknown SignalValueType: {other.compress}"

private def parseUnit (s : String) : Except String SignalUnit :=
  match s with
  | "dimensionless" => .ok .dimensionless
  | "virtual_nanoseconds" => .ok .virtualNanoseconds
  | "millimetres" => .ok .millimetres
  | "square_millimetres" => .ok .squareMillimetres
  | "millimetres_per_second" => .ok .millimetresPerSecond
  | "millidegrees" => .ok .millidegrees
  | "millicelsius" => .ok .millicelsius
  | "microvolts" => .ok .microvolts
  | "microamps" => .ok .microamps
  | "microwatts" => .ok .microwatts
  | "femtowatts" => .ok .femtowatts
  | "microjoules" => .ok .microjoules
  | "millidecibels" => .ok .millidecibels
  | "millidecibel_milliwatts" => .ok .millidecibelMilliwatts
  | "kilohertz" => .ok .kilohertz
  | "bits_per_second" => .ok .bitsPerSecond
  | "bytes_per_second" => .ok .bytesPerSecond
  | "operations_per_second" => .ok .operationsPerSecond
  | "parts_per_million" => .ok .partsPerMillion
  | "probability_millionths" => .ok .probabilityMillionths
  | "micrometres_per_second_squared" => .ok .micrometresPerSecondSquared
  | "micrometres_per_hour" => .ok .micrometresPerHour
  | other => .error s!"unknown SignalUnit '{other}'"

private def parseShape (j : Json) : Except String SignalShape := do
  let vtJson ← j.getObjVal? "value_type"
  let vt ← parseValueType vtJson
  let unitStr := fieldOr String j "unit" "dimensionless"
  let unit ← parseUnit unitStr
  let scale := fieldOr Int j "scale_decimal_exponent" 0
  return { valueType := vt, unit, scaleDecimalExponent := scale }

private def parseRatio (j : Json) : Except String ExactRatio := do
  let num ← field Int j "numerator"
  let den ← field Nat j "denominator"
  match ExactRatio.mkChecked num den with
  | .ok r => return r
  | .error e => throw s!"invalid ExactRatio ({num}/{den}): {e.code}"

private def ratioJson (r : ExactRatio) : Json :=
  Json.mkObj [("numerator", Json.num r.numerator), ("denominator", Json.num r.denominator)]

private partial def parseSignalValue (j : Json) : Except String SignalValue := do
  let ty ← field String j "type"
  let val ← j.getObjVal? "value"
  match ty with
  | "bool" => return .bool (← fromJson? val)
  | "i64" => return .i64 (← fromJson? val)
  | "u64" => return .u64 (← fromJson? val)
  | "ratio" => return .ratio (← parseRatio val)
  | "duration_nanos" => return .durationNanos (← fromJson? val)
  | "rate_per_second" => return .ratePerSecond (← fromJson? val)
  | "probability_millionths" => return .probabilityMillionths (← fromJson? val)
  | "enum" => do
    let schema ← field String val "schema"
    let variant ← field String val "variant"
    return .enum schema variant
  | "event" => do
    let schema ← field String val "schema"
    let payload ← parseBytesField val "payload_hex" "payload_text"
    return .event schema payload
  | "vector2" => do
    let elems ← (← fromJson? (α := List Json) val).mapM parseSignalValue
    match elems with
    | [x, y] => return .vector2 x y
    | _ => throw "vector2 requires exactly 2 components"
  | "vector3" => do
    let elems ← (← fromJson? (α := List Json) val).mapM parseSignalValue
    match elems with
    | [x, y, z] => return .vector3 x y z
    | _ => throw "vector3 requires exactly 3 components"
  | "bytes" =>
    match val with
    | .str h =>
      match bytesOfHex? h with
      | some bs => return .bytes bs
      | none => throw "invalid hex in bytes SignalValue"
    | .arr _ =>
      let ns : List Nat ← fromJson? val
      return .bytes (ByteArray.mk (ns.map UInt8.ofNat).toArray)
    | _ => throw "bytes SignalValue must be hex string or byte array"
  | other => throw s!"unknown SignalValue type '{other}'"

private partial def signalValueJson : SignalValue → Json
  | .bool b => Json.mkObj [("type", Json.str "bool"), ("value", Json.bool b)]
  | .i64 v => Json.mkObj [("type", Json.str "i64"), ("value", Json.num v)]
  | .u64 v => Json.mkObj [("type", Json.str "u64"), ("value", Json.num v)]
  | .ratio r => Json.mkObj [("type", Json.str "ratio"), ("value", ratioJson r)]
  | .durationNanos v => Json.mkObj [("type", Json.str "duration_nanos"), ("value", Json.num v)]
  | .ratePerSecond v => Json.mkObj [("type", Json.str "rate_per_second"), ("value", Json.num v)]
  | .probabilityMillionths v =>
    Json.mkObj [("type", Json.str "probability_millionths"), ("value", Json.num v)]
  | .enum schema variant =>
    Json.mkObj
      [("type", Json.str "enum"),
       ("value", Json.mkObj [("schema", Json.str schema), ("variant", Json.str variant)])]
  | .event schema payload =>
    Json.mkObj
      [("type", Json.str "event"),
       ("value", Json.mkObj [("schema", Json.str schema), ("payload_hex", Json.str (bytesToHex payload))])]
  | .vector2 x y =>
    Json.mkObj
      [("type", Json.str "vector2"),
       ("value", Json.arr #[signalValueJson x, signalValueJson y])]
  | .vector3 x y z =>
    Json.mkObj
      [("type", Json.str "vector3"),
       ("value", Json.arr #[signalValueJson x, signalValueJson y, signalValueJson z])]
  | .bytes bs =>
    Json.mkObj [("type", Json.str "bytes"), ("value", Json.str (bytesToHex bs))]

private def evaluatedSignalJson : EvaluatedSignal → Json
  | .value v => Json.mkObj [("status", Json.str "value"), ("value", signalValueJson v)]
  | .inactive => Json.mkObj [("status", Json.str "inactive")]

private def parseVec3 (j : Json) : Except String Vec3 := do
  match j with
  | .arr _ =>
    let xs : List Int ← fromJson? j
    match xs with
    | [x, y, z] => return { x, y, z }
    | _ => throw "Vec3 array must have length 3"
  | .obj _ =>
    return { x := ← field Int j "x", y := ← field Int j "y", z := ← field Int j "z" }
  | _ => throw "Vec3 must be [x, y, z] or {x, y, z}"

private def parseNat3 (j : Json) : Except String (Nat × Nat × Nat) := do
  let xs : List Nat ← fromJson? j
  match xs with
  | [a, b, c] => return (a, b, c)
  | _ => throw "expected 3-element Nat array"

private def parseBoundary (j : Json) : Except String SignalBoundaryBehavior :=
  match j with
  | .str "error" => .ok .error
  | .str "hold" => .ok .hold
  | .str "repeat" => .ok .repeat
  | .str "inactive" => .ok .inactive
  | .obj _ => do
    if let .ok cv := j.getObjVal? "constant" then
      return .constant (← parseSignalValue cv)
    else
      match fieldOpt String j "kind" with
      | some "error" => return .error
      | some "hold" => return .hold
      | some "repeat" => return .repeat
      | some "inactive" => return .inactive
      | some "constant" => return .constant (← parseSignalValue (← j.getObjVal? "value"))
      | _ => throw s!"unknown SignalBoundaryBehavior: {j.compress}"
  | other => .error s!"unknown SignalBoundaryBehavior: {other.compress}"

private def parseMissingSample (s : String) : Except String MissingSampleBehavior :=
  match s with
  | "error" => .ok .error
  | "hold" => .ok .hold
  | "interpolate" => .ok .interpolate
  | "inactive" => .ok .inactive
  | other => .error s!"unknown MissingSampleBehavior '{other}'"

private def parseInterpolation (j : Json) : Except String SignalInterpolation :=
  match j with
  | .str "exact" => .ok .exact
  | .str "hold_previous" => .ok .holdPrevious
  | .str "nearest" => .ok .nearest
  | .obj _ => do
    if let .ok lin := j.getObjVal? "linear" then
      let r ← parseRounding (fieldOr String lin "rounding" "nearest_ties_to_even")
      let o ← parseOverflow (fieldOr String lin "overflow" "error")
      return .linear r o
    else
      match fieldOpt String j "kind" with
      | some "exact" => return .exact
      | some "hold_previous" => return .holdPrevious
      | some "nearest" => return .nearest
      | some "linear" =>
        let r ← parseRounding (fieldOr String j "rounding" "nearest_ties_to_even")
        let o ← parseOverflow (fieldOr String j "overflow" "error")
        return .linear r o
      | _ => throw s!"unknown SignalInterpolation: {j.compress}"
  | other => .error s!"unknown SignalInterpolation: {other.compress}"

private partial def parseCoordinate (j : Json) : Except String SignalCoordinate := do
  let kind ← field String j "kind"
  let p := match j.getObjVal? "parameters" with | .ok v => v | .error _ => j
  match kind with
  | "virtual_time" => return .virtualTime (← field Nat p "ticks")
  | "node_counter" =>
    return .nodeCounter (← field String p "node") (← field Nat p "retired_instructions")
  | "operation" =>
    return .operation
      (← field String p "adapter")
      (← field String p "target")
      (← field String p "operation")
      (← field Nat p "producer_sequence")
      (fieldOr Nat p "suboperation" 0)
  | "spatial" =>
    return .spatial
      (← field String p "frame")
      (← field Int p "x_mm")
      (← field Int p "y_mm")
      (← field Int p "z_mm")
      (fieldOr Int p "yaw_mdeg" 0)
      (fieldOr Int p "pitch_mdeg" 0)
      (fieldOr Int p "roll_mdeg" 0)
  | "event" =>
    let parent ← parseCoordinate (← p.getObjVal? "parent")
    return .event parent (fieldOr Nat p "sequence" 0)
  | "state" =>
    return .state
      (← field String p "adapter")
      (← field String p "target")
      (← field Nat p "boundary_sequence")
  | other => throw s!"unknown SignalCoordinate kind '{other}'"

private partial def coordinateJson : SignalCoordinate → Json
  | .virtualTime ticks =>
    Json.mkObj [("kind", Json.str "virtual_time"), ("ticks", Json.num ticks)]
  | .nodeCounter node retired =>
    Json.mkObj
      [("kind", Json.str "node_counter"),
       ("node", Json.str node),
       ("retired_instructions", Json.num retired)]
  | .operation adapter target op prod sub =>
    Json.mkObj
      [("kind", Json.str "operation"),
       ("adapter", Json.str adapter),
       ("target", Json.str target),
       ("operation", Json.str op),
       ("producer_sequence", Json.num prod),
       ("suboperation", Json.num sub)]
  | .spatial frame x y z yaw pitch roll =>
    Json.mkObj
      [("kind", Json.str "spatial"),
       ("frame", Json.str frame),
       ("x_mm", Json.num x), ("y_mm", Json.num y), ("z_mm", Json.num z),
       ("yaw_mdeg", Json.num yaw), ("pitch_mdeg", Json.num pitch), ("roll_mdeg", Json.num roll)]
  | .event parent seq =>
    Json.mkObj
      [("kind", Json.str "event"),
       ("parent", coordinateJson parent),
       ("sequence", Json.num seq)]
  | .state adapter target seq =>
    Json.mkObj
      [("kind", Json.str "state"),
       ("adapter", Json.str adapter),
       ("target", Json.str target),
       ("boundary_sequence", Json.num seq)]

private def parseSignalPoint (j : Json) : Except String SignalPoint := do
  let coordinate ← parseCoordinate (← j.getObjVal? "coordinate")
  let sequence := fieldOr Nat j "sequence" 0
  let value ← parseSignalValue (← j.getObjVal? "value")
  return { coordinate, sequence, value }

private def parseKeyDomain (s : String) : Except String StochasticKeyDomain :=
  match s with
  | "opportunity" => .ok .opportunity
  | "transition" => .ok .transition
  | "coordinate" => .ok .coordinate
  | other => .error s!"unknown StochasticKeyDomain '{other}'"

private def parseOpportunity (j : Json) : Except String OpportunityRef := do
  let operation ← field String j "operation"
  let idBytes ←
    if let some h := fieldOpt String j "id_hex" then
      match bytesOfHex? h with
      | some bs => pure bs
      | none => throw "invalid opportunity id_hex"
    else if let some txt := fieldOpt String j "id_text" then
      pure (Crucible.Crypto.Blake3.hash txt.toUTF8).bytes
    else
      pure (Crucible.Crypto.Blake3.hash operation.toUTF8).bytes
  return { idBytes, operation }

private def parseChoice (j : Json) (fallback : Option SignalChoiceContext := none) :
    Except String SignalChoiceContext := do
  let seed ←
    if (fieldOpt String j "scenario_seed_hex").isSome ||
       (fieldOpt String j "scenario_seed_text").isSome ||
       (fieldOpt Nat j "rng_seed").isSome then
      parseScenarioSeed j
    else
      match fallback with
      | some fb => pure fb.scenarioSeed
      | none => parseScenarioSeed j
  let consumer :=
    match fieldOpt String j "consumer" with
    | some c => c
    | none => (fallback.map (·.consumer)).getD "consumer"
  let opportunity ←
    match j.getObjVal? "opportunity" with
    | .ok .null | .error _ => pure (fallback.bind (·.opportunity))
    | .ok oj => pure (some (← parseOpportunity oj))
  let transitionSequence :=
    match fieldOpt Nat j "transition_sequence" with
    | some s => some s
    | none => fallback.bind (·.transitionSequence)
  return { scenarioSeed := seed, consumer, opportunity, transitionSequence }

private def parseBoundarySnapshot (j : Json) : Except String SignalBoundarySnapshot := do
  let entries ← (items j "telemetry").mapM fun e => do
    let key : TelemetryKey := {
      adapter := ← field String e "adapter"
      target := ← field String e "target"
      field := ← field String e "field"
    }
    let val ← parseSignalValue (← e.getObjVal? "value")
    return (key, val)
  return { telemetry := entries }

/-! ## Spatial, trace, and sampler artifact parsers -/

private def parseRegularGridData (j : Json) : Except String RegularGridData := do
  let originMm ← parseVec3 (← j.getObjVal? "origin_mm")
  let cellSizeMm ← parseNat3 (← j.getObjVal? "cell_size_mm")
  let dimensions ← parseNat3 (← j.getObjVal? "dimensions")
  let values ← (items j "values").mapM parseSignalValue
  return { originMm, cellSizeMm, dimensions, values := values.toArray }

private def parseSpatialSample (j : Json) : Except String SpatialSample := do
  return {
    positionMm := ← parseVec3 (← j.getObjVal? "position_mm")
    value := ← parseSignalValue (← j.getObjVal? "value")
  }

private def parseSpatialSimplex (j : Json) : Except String SpatialSimplex := do
  return { vertices := ← field (List Nat) j "vertices" }

private def parseSpatialPlane (j : Json) : Except String SpatialPlane := do
  return {
    a := ← field Int j "a"
    b := ← field Int j "b"
    c := ← field Int j "c"
    offset := ← field Int j "offset"
  }

private def parseSpatialZone (j : Json) : Except String SpatialZone := do
  let cells ← (items j "cells").mapM fun cj => do
    let planes ← (items cj "planes").mapM parseSpatialPlane
    return { planes }
  return {
    id := ← field String j "id"
    priority := fieldOr Int j "priority" 0
    cells
  }

private def parseSpatialPathPoint (j : Json) : Except String SpatialPathPoint := do
  return {
    distanceMm := ← field Nat j "distance_mm"
    positionMm := ← parseVec3 (← j.getObjVal? "position_mm")
    value := ← parseSignalValue (← j.getObjVal? "value")
  }

private def parseSpatialArtifact (j : Json) : Except String (String × SpatialArtifact) := do
  let content ← field String j "content"
  let frame ← field String j "frame"
  let shape ← parseShape (← j.getObjVal? "shape")
  let kindStr ← field String j "kind"
  let kind ←
    match kindStr with
    | "point_set" => do
      let samples ← (items j "samples").mapM parseSpatialSample
      let simplices ← (items j "simplices").mapM parseSpatialSimplex
      pure (.pointSet samples simplices)
    | "regular_grid" => do
      pure (.regularGrid (← parseRegularGridData j))
    | "tiled_grid" => do
      let tiles ← (items j "tiles").mapM fun tj => do
        return {
          minimumMm := ← parseVec3 (← tj.getObjVal? "minimum_mm")
          maximumMm := ← parseVec3 (← tj.getObjVal? "maximum_mm")
          content := ← field String tj "content"
        }
      pure (.tiledGrid tiles)
    | "zone_map" => do
      let outside ← field String j "outside"
      let zones ← (items j "zones").mapM parseSpatialZone
      pure (.zoneMap outside zones)
    | "path_profile" => do
      let path ← field String j "path"
      let points ← (items j "points").mapM parseSpatialPathPoint
      pure (.pathProfile path points)
    | "transmitter_lookup" => do
      let model ← field String j "model"
      let tx ← parseVec3 (← j.getObjVal? "transmitter_mm")
      let dv ← (items j "distance_values").mapM fun dj => do
        return (← field Nat dj "distance_mm", ← parseSignalValue (← dj.getObjVal? "value"))
      let ov ← (items j "orientation_values").mapM fun oj => do
        return (← parseVec3 (← oj.getObjVal? "orientation_mdeg"), ← parseSignalValue (← oj.getObjVal? "value"))
      let coeffs ← (items j "environment_coefficients").mapM parseRatio
      pure (.transmitterLookup model tx dv ov coeffs)
    | other => throw s!"unknown SpatialArtifact kind '{other}'"
  return (content, { content, frame, shape, kind })

private def parseTraceValidity (s : String) : Except String TraceValidity :=
  match s with
  | "valid" => .ok .valid
  | "invalid_quality" => .ok .invalidQuality
  | "missing" => .ok .missing
  | "discontinuity" => .ok .discontinuity
  | other => .error s!"unknown TraceValidity '{other}'"

private def parseTraceArtifact (j : Json) : Except String (String × TraceArtifact) := do
  let content ← field String j "content"
  let rawProvenance := fieldOr String j "raw_provenance" content
  let channels ← (items j "channels").mapM fun cj => do
    let entries ← (items cj "entries").mapM fun ej => do
      return {
        coordinate := ← field Nat ej "coordinate"
        eventSequence := fieldOpt Nat ej "event_sequence"
        value := ← parseSignalValue (← ej.getObjVal? "value")
        validity := ← parseTraceValidity (fieldOr String ej "validity" "valid")
      }
    return {
      id := ← field String cj "id"
      shape := ← parseShape (← cj.getObjVal? "shape")
      eventChannel := flag cj "event_channel"
      entries
    }
  return (content, { content, rawProvenance, channels })

private def parseSamplerArtifact (j : Json) : Except String (String × InverseCdfTable) := do
  let content ← field String j "content"
  let distJson ← j.getObjVal? "distribution"
  let distKind ← field String distJson "kind"
  let distribution ←
    match distKind with
    | "exponential" => do
      pure (.exponential (← parseRatio (← distJson.getObjVal? "rate")))
    | "weibull" => do
      pure (.weibull (← parseRatio (← distJson.getObjVal? "shape")) (← field Nat distJson "scale_nanos"))
    | other => throw s!"unknown InverseCdfDistribution '{other}'"
  let points ← (items j "points").mapM fun pj => do
    return {
      quantileUpper := ← field Nat pj "quantile_upper"
      durationNanos := ← field Nat pj "duration_nanos"
    }
  return (content, { content, distribution, points })

private def parseArtifacts (j : Json) : Except String SignalArtifactBundle := do
  match j.getObjVal? "artifacts" with
  | .error _ | .ok .null => return {}
  | .ok aj =>
    let spatial ← (items aj "spatial").mapM parseSpatialArtifact
    let traces ← (items aj "traces").mapM parseTraceArtifact
    let samplers ← (items aj "samplers").mapM parseSamplerArtifact
    return { spatial, traces, samplers }

/-! ## Node parsers (`Source`, `Pure`, `Stateful`) -/

private def parsePureOp (s : String) : Except String PureSignalOperator :=
  match s with
  | "add" => .ok .add
  | "subtract" => .ok .subtract
  | "multiply_ratio" => .ok .multiplyRatio
  | "divide_ratio" => .ok .divideRatio
  | "absolute" => .ok .absolute
  | "negate" => .ok .negate
  | "min" => .ok .min
  | "max" => .ok .max
  | "clamp" => .ok .clamp
  | "equal" => .ok .equal
  | "not_equal" => .ok .notEqual
  | "less" => .ok .less
  | "less_equal" => .ok .lessEqual
  | "greater" => .ok .greater
  | "greater_equal" => .ok .greaterEqual
  | "all" => .ok .boolAll
  | "any" => .ok .any
  | "not" => .ok .not
  | "select" => .ok .select
  | "lookup_step" => .ok .lookupStep
  | "piecewise_linear" => .ok .piecewiseLinear
  | "enum_map" => .ok .enumMap
  | "unit_convert" => .ok .unitConvert
  | "delay" => .ok .delay
  | "sample_hold" => .ok .sampleHold
  | "window_min" => .ok .windowMin
  | "window_max" => .ok .windowMax
  | "window_mean" => .ok .windowMean
  | "distance" => .ok .distance
  | "zone_contains" => .ok .zoneContains
  | "field_sample" => .ok .fieldSample
  | "orientation_delta" => .ok .orientationDelta
  | "edge_rising" => .ok .edgeRising
  | "edge_falling" => .ok .edgeFalling
  | "merge_events" => .ok .mergeEvents
  | "gate_events" => .ok .gateEvents
  | other => .error s!"unknown PureSignalOperator '{other}'"

private def parseSourceSpec (j : Json) : Except String SignalSourceSpec := do
  let kind ← field String j "kind"
  let p := match j.getObjVal? "parameters" with | .ok v => v | .error _ => j
  match kind with
  | "constant" => return .constant (← parseSignalValue (← p.getObjVal? "value"))
  | "step" =>
    return .step
      (← (items p "points").mapM parseSignalPoint)
      (← parseBoundary (← p.getObjVal? "before"))
  | "pulse" =>
    return .pulse
      (← parseCoordinate (← p.getObjVal? "start"))
      (← field Nat p "duration")
      (← parseSignalValue (← p.getObjVal? "inactive"))
      (← parseSignalValue (← p.getObjVal? "active"))
  | "periodic_pulse" =>
    return .periodicPulse
      (← parseCoordinate (← p.getObjVal? "epoch"))
      (← field Nat p "period")
      (← field Nat p "width")
      (fieldOr Nat p "phase" 0)
      (← parseSignalValue (← p.getObjVal? "inactive"))
      (← parseSignalValue (← p.getObjVal? "active"))
  | "ramp" =>
    return .ramp
      (← parseCoordinate (← p.getObjVal? "start"))
      (← parseCoordinate (← p.getObjVal? "end"))
      (← parseSignalValue (← p.getObjVal? "start_value"))
      (← parseSignalValue (← p.getObjVal? "end_value"))
      (← parseRounding (fieldOr String p "rounding" "nearest_ties_to_even"))
  | "triangle" =>
    return .triangle
      (← parseCoordinate (← p.getObjVal? "epoch"))
      (← field Nat p "period")
      (fieldOr Nat p "phase" 0)
      (← parseSignalValue (← p.getObjVal? "minimum"))
      (← parseSignalValue (← p.getObjVal? "maximum"))
      (← parseRounding (fieldOr String p "rounding" "nearest_ties_to_even"))
  | "sawtooth" =>
    return .sawtooth
      (← parseCoordinate (← p.getObjVal? "epoch"))
      (← field Nat p "period")
      (fieldOr Nat p "phase" 0)
      (← parseSignalValue (← p.getObjVal? "minimum"))
      (← parseSignalValue (← p.getObjVal? "maximum"))
      (← parseRounding (fieldOr String p "rounding" "nearest_ties_to_even"))
  | "event_sequence" =>
    return .eventSequence (← (items p "events").mapM parseSignalPoint)
  | "trace" =>
    let tm ←
      match p.getObjVal? "time_mapping" with
      | .error _ | .ok .null => pure none
      | .ok tmj =>
        pure (some {
          sourceEpoch := ← field Int tmj "source_epoch"
          virtualEpochTicks := ← field Nat tmj "virtual_epoch_ticks"
          scale := ← parseRatio (← tmj.getObjVal? "scale")
          rounding := ← parseRounding (fieldOr String tmj "rounding" "nearest_ties_to_even")
        })
    return .trace
      (← field String p "artifact")
      (fieldOr String p "raw_provenance" (← field String p "artifact"))
      (← field String p "channel")
      (fieldOpt String p "quality_channel")
      (fieldOpt Int p "quality_accept")
      (← parseInterpolation (← p.getObjVal? "interpolation"))
      (← parseBoundary (← p.getObjVal? "before"))
      (← parseBoundary (← p.getObjVal? "after"))
      (← parseMissingSample (fieldOr String p "missing" "error"))
      tm
  | "telemetry" =>
    return .telemetry
      (← field String p "adapter")
      (← field String p "target")
      (← field String p "field")
      (fieldOr Nat p "boundary_delay" 1)
  | "point_set" =>
    return .pointSet
      (← field String p "artifact")
      (← field String p "coordinate_frame")
      (← parseInterpolation (← p.getObjVal? "interpolation"))
      (← parseBoundary (← p.getObjVal? "outside"))
  | "regular_grid" =>
    return .regularGrid
      (← field String p "artifact")
      (← field String p "coordinate_frame")
      (← parseVec3 (← p.getObjVal? "origin_mm"))
      (← parseNat3 (← p.getObjVal? "cell_size_mm"))
      (← parseNat3 (← p.getObjVal? "dimensions"))
      (← parseInterpolation (← p.getObjVal? "interpolation"))
      (← parseBoundary (← p.getObjVal? "outside"))
  | "tiled_grid" =>
    return .tiledGrid
      (← field String p "manifest")
      (← field String p "coordinate_frame")
      (← parseNat3 (← p.getObjVal? "tile_size_mm"))
      (← parseInterpolation (← p.getObjVal? "interpolation"))
      (← parseBoundary (← p.getObjVal? "outside"))
  | "zone_map" =>
    return .zoneMap
      (← field String p "artifact")
      (← field String p "coordinate_frame")
      (fieldOr String p "boundary" "inclusive")
      (fieldOr String p "overlap" "priority-then-id")
  | "path_profile" =>
    return .pathProfile
      (← field String p "artifact")
      (← field String p "path")
      (← parseInterpolation (← p.getObjVal? "interpolation"))
      (← parseBoundary (← p.getObjVal? "before"))
      (← parseBoundary (← p.getObjVal? "after"))
  | "seeded_field" =>
    return .seededField
      (← field String p "field_seed_domain")
      (← field String p "coordinate_frame")
      (← parseNat3 (← p.getObjVal? "quantization_mm"))
      (← parseNat3 (← p.getObjVal? "correlation_mm"))
      (← field String p "distribution")
      (fieldOr (List Int) p "distribution_parameters" [])
  | "transmitter_field" =>
    return .transmitterField
      (← field String p "transmitter")
      (← field String p "coordinate_frame")
      (← field String p "position_signal")
      (fieldOpt String p "orientation_signal")
      (← field String p "model")
      (← field String p "lookup")
      (fieldOr (List String) p "environment_signals" [])
  | "bernoulli" =>
    return .bernoulli
      (← field Nat p "probability_millionths")
      (← parseKeyDomain (fieldOr String p "key_domain" "coordinate"))
      (fieldOpt String p "opportunity_filter")
  | "uniform_integer" =>
    return .uniformInteger
      (← field Int p "minimum")
      (← field Int p "maximum")
      (← parseKeyDomain (fieldOr String p "key_domain" "coordinate"))
      (fieldOpt String p "opportunity_filter")
  | "exponential_wait" =>
    return .exponentialWait
      (← parseRatio (← p.getObjVal? "rate"))
      (fieldOr Nat p "sampler_version" 1)
      (← field String p "sampler_table")
      (← parseKeyDomain (fieldOr String p "key_domain" "coordinate"))
      (fieldOpt Nat p "maximum_nanos")
  | "weibull_wait" =>
    return .weibullWait
      (← parseRatio (← p.getObjVal? "shape"))
      (← field Nat p "scale_nanos")
      (fieldOr Nat p "sampler_version" 1)
      (← field String p "sampler_table")
      (← parseKeyDomain (fieldOr String p "key_domain" "coordinate"))
      (fieldOpt Nat p "maximum_nanos")
  | other => throw s!"unknown SignalSourceSpec kind '{other}'"

private def parsePureSpec (j : Json) : Except String PureSignalSpec := do
  let kind ← field String j "kind"
  let p := match j.getObjVal? "parameters" with | .ok v => v | .error _ => j
  match kind with
  | "simple" =>
    return .simple
      (← parsePureOp (← field String p "operator"))
      (← parseOverflow (fieldOr String p "overflow" "error"))
  | "ratio_arithmetic" =>
    return .ratioArithmetic
      (← parsePureOp (← field String p "operator"))
      (← parseRatio (← p.getObjVal? "ratio"))
      (← parseRounding (fieldOr String p "rounding" "nearest_ties_to_even"))
      (← parseOverflow (fieldOr String p "overflow" "error"))
  | "clamp" =>
    return .clamp
      (← parseSignalValue (← p.getObjVal? "minimum"))
      (← parseSignalValue (← p.getObjVal? "maximum"))
      (← parseOverflow (fieldOr String p "overflow" "error"))
  | "lookup_step" =>
    let pts ← (items p "points").mapM fun pt => do
      return (← parseSignalValue (← pt.getObjVal? "input"), ← parseSignalValue (← pt.getObjVal? "output"))
    return .lookupStep pts
      (← parseBoundary (← p.getObjVal? "before"))
      (← parseBoundary (← p.getObjVal? "after"))
  | "piecewise_linear" =>
    let pts ← (items p "points").mapM fun pt => do
      return (← parseSignalValue (← pt.getObjVal? "input"), ← parseSignalValue (← pt.getObjVal? "output"))
    return .piecewiseLinear pts
      (← parseRounding (fieldOr String p "rounding" "nearest_ties_to_even"))
      (← parseOverflow (fieldOr String p "overflow" "error"))
  | "enum_map" =>
    let entries ← (items p "entries").mapM fun e => do
      return (← field String e "variant", ← parseSignalValue (← e.getObjVal? "value"))
    return .enumMap entries
  | "unit_convert" =>
    return .unitConvert
      (← parseUnit (← field String p "from_unit"))
      (← parseUnit (← field String p "to_unit"))
      (← parseRatio (← p.getObjVal? "ratio"))
      (← parseRatio (← p.getObjVal? "offset"))
      (← parseRounding (fieldOr String p "rounding" "nearest_ties_to_even"))
      (← parseOverflow (fieldOr String p "overflow" "error"))
  | "delay" =>
    return .delay (← field Nat p "delay") (fieldOr Nat p "retained_samples" 64)
  | "sample_hold" =>
    return .sampleHold
      (← field Nat p "cadence")
      (← parseCoordinate (← p.getObjVal? "epoch"))
      (fieldOr Nat p "retained_samples" 64)
  | "window" =>
    return .window
      (← parsePureOp (← field String p "operator"))
      (← field Nat p "window")
      (fieldOr Nat p "sampling_cadence" 0)
      (fieldOr Nat p "retained_samples" 64)
      (← parseRounding (fieldOr String p "rounding" "nearest_ties_to_even"))
      (← parseOverflow (fieldOr String p "overflow" "error"))
  | "distance" =>
    return .distance
      (← field String p "metric")
      (← parseRounding (fieldOr String p "rounding" "nearest_ties_to_even"))
  | "zone_contains" =>
    return .zoneContains (← field String p "zone")
  | "field_sample" => return .fieldSample
  | "orientation_delta" =>
    return .orientationDelta (fieldOr String p "convention" "yaw-pitch-roll-millidegrees")
  | "merge_events" =>
    return .mergeEvents (← field Nat p "source_sequence_limit")
  | "gate_events" => return .gateEvents
  | other => throw s!"unknown PureSignalSpec kind '{other}'"

private def parseTimerOp (j : Json) : Except String StateMachineTimerOp := do
  let kind ← field String j "kind"
  let p := match j.getObjVal? "parameters" with | .ok v => v | .error _ => j
  match kind with
  | "start" => return .start (← field String p "timer") (← field Nat p "duration_nanos")
  | "cancel" => return .cancel (← field String p "timer")
  | other => throw s!"unknown StateMachineTimerOp '{other}'"

private def parseStatefulSpec (j : Json) : Except String StatefulSignalSpec := do
  let kind ← field String j "kind"
  let p := match j.getObjVal? "parameters" with | .ok v => v | .error _ => j
  match kind with
  | "hysteresis" =>
    return .hysteresis
      (← field Bool p "initial")
      (← parseSignalValue (← p.getObjVal? "set_when"))
      (← parseSignalValue (← p.getObjVal? "clear_when"))
      (fieldOr Nat p "minimum_residence_nanos" 0)
  | "debounce" =>
    return .debounce
      (← parseSignalValue (← p.getObjVal? "initial"))
      (← field Nat p "residence_nanos")
  | "integrator" =>
    return .integrator
      (← parseSignalValue (← p.getObjVal? "initial"))
      (fieldOr Nat p "cadence_nanos" 0)
      (← field Nat p "time_unit_nanos")
      (← parseRounding (fieldOr String p "rounding" "nearest_ties_to_even"))
      (← parseOverflow (fieldOr String p "overflow" "error"))
  | "leaky_integrator" =>
    return .leakyIntegrator
      (← parseSignalValue (← p.getObjVal? "initial"))
      (← field Nat p "cadence_nanos")
      (← field Nat p "time_unit_nanos")
      (← parseRatio (← p.getObjVal? "decay_ratio"))
      (fieldOr Nat p "maximum_catch_up_steps" 64)
      (← parseRounding (fieldOr String p "rounding" "nearest_ties_to_even"))
      (← parseOverflow (fieldOr String p "overflow" "error"))
  | "finite_state_machine" =>
    let transitions ← (items p "transitions").mapM fun tj => do
      let timerOps ← (items tj "timer_operations").mapM parseTimerOp
      return {
        fromState := ← field String tj "from"
        event := ← field String tj "event"
        guard := fieldOpt String tj "guard"
        toState := ← field String tj "to"
        emit := fieldOpt String tj "emit"
        timerOperations := timerOps
      }
    return .finiteStateMachine
      (← field (List String) p "states")
      (← field String p "initial")
      transitions
      (fieldOr String p "unmatched_event" "ignore")
  | "markov_chain" =>
    return .markovChain
      (← field (List String) p "states")
      (← field String p "initial")
      (← field String p "opportunity")
      (← field (List (List Nat)) p "probability_rows")
  | "burst_process" =>
    return .burstProcess
      (fieldOr Bool p "initial_bad" false)
      (← field Nat p "good_to_bad_millionths")
      (← field Nat p "bad_to_good_millionths")
      (← field String p "opportunity")
  | "counter" =>
    return .counter
      (fieldOr Nat p "initial" 0)
      (← field Nat p "maximum")
      (← parseOverflow (fieldOr String p "overflow" "error"))
      (fieldOpt String p "reset_event")
  | "queue_model" =>
    return .queueModel
      (← field Nat p "capacity")
      (fieldOr String p "discipline" "fifo")
      (fieldOr String p "overflow" "error")
  | other => throw s!"unknown StatefulSignalSpec kind '{other}'"

private def parseSignalNode (j : Json) : Except String SignalNode := do
  let id ← field String j "id"
  let domain ← parseDomain (fieldOr String j "domain" "virtual_time")
  let output ← parseShape (← j.getObjVal? "output")
  let nodeInputs := fieldOr (List String) j "inputs" []
  let kindJson ← j.getObjVal? "kind"
  let outerKind ← field String kindJson "kind"
  let inner := match kindJson.getObjVal? "parameters" with | .ok v => v | .error _ => kindJson
  let kind ←
    match outerKind with
    | "constant" =>
      pure (.source (.constant (← parseSignalValue (← inner.getObjVal? "value"))))
    | "source" =>
      pure (.source (← parseSourceSpec inner))
    | "pure" =>
      pure (.pure (← parsePureSpec inner))
    | "stateful" =>
      let specJson := match inner.getObjVal? "specification" with | .ok v => v | .error _ => inner
      pure (.stateful (← parseStatefulSpec specJson))
    | other => throw s!"unknown SignalNodeKind '{other}'"
  return { id, domain, output, inputs := nodeInputs, kind }

private def nodeStateJson : EvaluatorNodeState → Json
  | .hysteresis v lt =>
    Json.mkObj [("kind", Json.str "hysteresis"), ("value", Json.bool v), ("last_transition_ticks", Json.num lt)]
  | .debounce comm cand since =>
    Json.mkObj
      [("kind", Json.str "debounce"),
       ("committed", signalValueJson comm),
       ("candidate", optJson signalValueJson cand),
       ("candidate_since_ticks", optJson (fun n => Json.num n) since)]
  | .integrator acc pend prev lt =>
    Json.mkObj
      [("kind", Json.str "integrator"),
       ("accumulator", signalValueJson acc),
       ("pending", signalValueJson pend),
       ("previous_input", optJson signalValueJson prev),
       ("last_ticks", optJson (fun n => Json.num n) lt)]
  | .leakyIntegrator acc prev lt =>
    Json.mkObj
      [("kind", Json.str "leaky_integrator"),
       ("accumulator", signalValueJson acc),
       ("previous_input", optJson signalValueJson prev),
       ("last_ticks", optJson (fun n => Json.num n) lt)]
  | .finiteStateMachine st timers =>
    Json.mkObj
      [("kind", Json.str "finite_state_machine"),
       ("state", Json.str st),
       ("timers", Json.mkObj (timers.map fun (t, d) => (t, Json.num d)))]
  | .markovChain st seq =>
    Json.mkObj
      [("kind", Json.str "markov_chain"),
       ("state", Json.str st),
       ("transition_sequence", Json.num seq)]
  | .burstProcess bad seq =>
    Json.mkObj
      [("kind", Json.str "burst_process"),
       ("bad", Json.bool bad),
       ("transition_sequence", Json.num seq)]
  | .counter c =>
    Json.mkObj [("kind", Json.str "counter"), ("count", Json.num c)]
  | .queueModel b rem lt =>
    Json.mkObj
      [("kind", Json.str "queue_model"),
       ("backlog", Json.num b),
       ("service_remainder", Json.num rem),
       ("last_ticks", optJson (fun n => Json.num n) lt)]

private def emittedEventJson (e : StatefulSignalEvent) : Json :=
  Json.mkObj
    [("node", Json.str e.node),
     ("variant", Json.str e.variant),
     ("coordinate", coordinateJson e.coordinate),
     ("same_coordinate_sequence", Json.num e.sameCoordinateSequence)]

/-! ## Binding parsers & encoders -/

private def parseThresholdComparison (s : String) : Except String ThresholdComparison :=
  match s with
  | "less_than" => .ok .lessThan
  | "less_than_or_equal" => .ok .lessThanOrEqual
  | "greater_than" => .ok .greaterThan
  | "greater_than_or_equal" => .ok .greaterThanOrEqual
  | other => .error s!"unknown ThresholdComparison '{other}'"

private def parseMappedEffectParam (s : String) : Except String MappedEffectParameter :=
  match s with
  | "probability" => .ok .probability
  | "duration-nanos" | "duration_nanos" => .ok .durationNanos
  | "bits-per-second" | "bits_per_second" => .ok .bitsPerSecond
  | "bytes-per-second" | "bytes_per_second" => .ok .bytesPerSecond
  | "operations-per-second" | "operations_per_second" => .ok .operationsPerSecond
  | "capacity-ratio" | "capacity_ratio" => .ok .capacityRatio
  | "signed-offset" | "signed_offset" => .ok .signedOffset
  | "unsigned-count" | "unsigned_count" => .ok .unsignedCount
  | other => .error s!"unknown MappedEffectParameter '{other}'"

private def parseCompositionAlgebra (s : String) : Except String CompositionAlgebra :=
  match s with
  | "outage_or" => .ok .outageOr
  | "checked_sum" => .ok .checkedSum
  | "minimum" => .ok .minimum
  | "rational_product" => .ok .rationalProduct
  | "ordered_transform" => .ok .orderedTransform
  | "severity" => .ok .severity
  | "state_machine" => .ok .stateMachine
  | "independent_hazards" => .ok .independentHazards
  | "conflict" => .ok .conflict
  | "composite" => .ok .composite
  | other => .error s!"unknown CompositionAlgebra '{other}'"

private def parseBindingMapping (j : Json) : Except String BindingMapping := do
  let kind ← field String j "kind"
  let p := match j.getObjVal? "parameters" with | .ok v => v | .error _ => j
  match kind with
  | "active_when_true" => return .activeWhenTrue (fieldOr Bool p "invert" false)
  | "active_when_equal" => return .activeWhenEqual (← field String p "value")
  | "threshold" =>
    let clearThr ←
      match p.getObjVal? "clear_threshold" with
      | .error _ | .ok .null => pure none
      | .ok cj => pure (some (← parseSignalValue cj))
    return .threshold
      (← parseThresholdComparison (← field String p "comparison"))
      (← parseSignalValue (← p.getObjVal? "threshold"))
      clearThr
      (fieldOr Nat p "residence_nanos" 0)
  | "map_parameter" =>
    return .mapParameter (← parseMappedEffectParam (← field String p "parameter"))
  | "piecewise_parameter" =>
    let pts ← (items p "points").mapM fun pj => do
      return {
        input := ← parseSignalValue (← pj.getObjVal? "input")
        output := ← parseSignalValue (← pj.getObjVal? "output")
      }
    return .piecewiseParameter
      (← parseMappedEffectParam (← field String p "parameter"))
      pts
      (← parseRounding (fieldOr String p "rounding" "nearest_ties_to_even"))
      (← parseOverflow (fieldOr String p "overflow" "error"))
  | "hazard" => return .hazard
  | "impulse_on_event" => return .impulseOnEvent
  | "state_transition" => return .stateTransition (← field String p "transition_table")
  | "service_profile" => return .serviceProfile (← field String p "service_profile")
  | other => throw s!"unknown BindingMapping kind '{other}'"

private def bindingStateJson (s : BindingRuntimeState) : Json :=
  Json.mkObj
    [("active", Json.bool s.active),
     ("pending_activation", optJson Json.bool s.pendingActivation),
     ("pending_since_ticks", optJson (fun n => Json.num n) s.pendingSinceTicks)]

private def decisionJson : MappingDecision → Json
  | .persistent b => Json.mkObj [("kind", Json.str "persistent"), ("active", Json.bool b)]
  | .apply => Json.mkObj [("kind", Json.str "apply")]
  | .noAction => Json.mkObj [("kind", Json.str "no_action")]

/-! ## Mode runners -/

private def runCatalogManifest : Json :=
  Json.mkObj
    [("mode", Json.str "catalog_manifest"),
     ("source_count", Json.num SignalSourceKind.all.length),
     ("source_kinds", listJson (fun k => Json.str k.asStr) SignalSourceKind.all),
     ("pure_count", Json.num PureSignalOperator.all.length),
     ("pure_operators", listJson (fun op => Json.str op.asStr) PureSignalOperator.all),
     ("stateful_count", Json.num StatefulSignalOperator.all.length),
     ("stateful_operators", listJson (fun op => Json.str op.asStr) StatefulSignalOperator.all),
     ("value_type_count", Json.num SignalValueTypeTag.all.length),
     ("value_types", listJson (fun t => Json.str t.asStr) SignalValueTypeTag.all),
     ("unit_count", Json.num SignalUnit.all.length),
     ("units", listJson (fun u => Json.str u.asStr) SignalUnit.all),
     ("rounding_modes", listJson (fun r => Json.str r.asStr) SignalRounding.all),
     ("overflow_modes", listJson (fun o => Json.str o.asStr) SignalOverflow.all),
     ("threshold_comparisons", listJson (fun c => Json.str c.asStr) ThresholdComparison.all),
     ("mapped_effect_parameters", listJson (fun p => Json.str p.asStr) MappedEffectParameter.all),
     ("composition_algebras", listJson (fun a => Json.str a.asStr) CompositionAlgebra.all)]

private def runEvalMath (input : Json) : Except String Json := do
  let op ← field String input "op"
  match op with
  | "isqrt" =>
    let val ← field Nat input "value"
    let r ← parseRounding (fieldOr String input "rounding" "floor")
    return Json.mkObj
      [("mode", Json.str "eval_math"),
       ("op", Json.str "isqrt"),
       ("result", Json.num (integerSquareRoot val r))]
  | "round_signed" =>
    let num ← field Int input "numerator"
    let den ← field Nat input "denominator"
    let r ← parseRounding (fieldOr String input "rounding" "nearest_ties_to_even")
    match roundSigned num den r with
    | .ok res =>
      return Json.mkObj
        [("mode", Json.str "eval_math"), ("op", Json.str "round_signed"),
         ("ok", Json.bool true), ("result", Json.num res)]
    | .error e =>
      return Json.mkObj
        [("mode", Json.str "eval_math"), ("op", Json.str "round_signed"),
         ("ok", Json.bool false), ("error", Json.str e.code)]
  | "ratio_reduce" =>
    let num ← field Int input "numerator"
    let den ← field Nat input "denominator"
    let ov ← parseOverflow (fieldOr String input "overflow" "error")
    match ExactRatio.fromInt128 num den ov with
    | .ok r =>
      return Json.mkObj
        [("mode", Json.str "eval_math"), ("op", Json.str "ratio_reduce"),
         ("ok", Json.bool true), ("ratio", ratioJson r)]
    | .error e =>
      return Json.mkObj
        [("mode", Json.str "eval_math"), ("op", Json.str "ratio_reduce"),
         ("ok", Json.bool false), ("error", Json.str e.code)]
  | "arithmetic" =>
    let left ← parseSignalValue (← input.getObjVal? "left")
    let right ← parseSignalValue (← input.getObjVal? "right")
    let sub := flag input "subtract"
    let ov ← parseOverflow (fieldOr String input "overflow" "error")
    match arithmeticValues left right sub ov with
    | .ok v =>
      return Json.mkObj
        [("mode", Json.str "eval_math"), ("op", Json.str "arithmetic"),
         ("ok", Json.bool true), ("value", signalValueJson v)]
    | .error e =>
      return Json.mkObj
        [("mode", Json.str "eval_math"), ("op", Json.str "arithmetic"),
         ("ok", Json.bool false), ("error", Json.str e.code)]
  | "interpolate" =>
    let s ← parseSignalValue (← input.getObjVal? "start")
    let e ← parseSignalValue (← input.getObjVal? "end")
    let el ← field Nat input "elapsed"
    let w ← field Nat input "width"
    let r ← parseRounding (fieldOr String input "rounding" "nearest_ties_to_even")
    let ov ← parseOverflow (fieldOr String input "overflow" "error")
    match interpolateValue s e el w r ov with
    | .ok v =>
      return Json.mkObj
        [("mode", Json.str "eval_math"), ("op", Json.str "interpolate"),
         ("ok", Json.bool true), ("value", signalValueJson v)]
    | .error err =>
      return Json.mkObj
        [("mode", Json.str "eval_math"), ("op", Json.str "interpolate"),
         ("ok", Json.bool false), ("error", Json.str err.code)]
  | other => throw s!"unknown eval_math op '{other}'"

private def wrapSpatialRes (query : String) (res : Except SignalEvalError EvaluatedSignal) : Json :=
  match res with
  | .ok ev =>
    Json.mkObj
      [("mode", Json.str "spatial_query"),
       ("query", Json.str query),
       ("ok", Json.bool true),
       ("result", evaluatedSignalJson ev)]
  | .error e =>
    Json.mkObj
      [("mode", Json.str "spatial_query"),
       ("query", Json.str query),
       ("ok", Json.bool false),
       ("error", Json.str e.code)]

private def runSpatialQuery (input : Json) : Except String Json := do
  let query ← field String input "query"
  match query with
  | "distance" =>
    let metric ← field String input "metric"
    let r ← parseRounding (fieldOr String input "rounding" "nearest_ties_to_even")
    let left ← parseSignalValue (← input.getObjVal? "left")
    let right ← parseSignalValue (← input.getObjVal? "right")
    return wrapSpatialRes query (evaluateDistance metric r left right)
  | "orientation_delta" =>
    let conv := fieldOr String input "convention" "yaw-pitch-roll-millidegrees"
    let left ← parseSignalValue (← input.getObjVal? "left")
    let right ← parseSignalValue (← input.getObjVal? "right")
    return wrapSpatialRes query (evaluateOrientationDelta conv left right)
  | "regular_grid" =>
    let grid ← parseRegularGridData (← input.getObjVal? "grid")
    let pos ← parseVec3 (← input.getObjVal? "position")
    let interp ← parseInterpolation (← input.getObjVal? "interpolation")
    let outside ← parseBoundary (← input.getObjVal? "outside")
    return wrapSpatialRes query (sampleRegularGrid grid pos interp outside)
  | "trajectory" =>
    let grid ← parseRegularGridData (← input.getObjVal? "grid")
    let interp ← parseInterpolation (← input.getObjVal? "interpolation")
    let outside ← parseBoundary (← input.getObjVal? "outside")
    let positions ← (items input "positions").mapM parseVec3
    let results := positions.map fun pos =>
      match sampleRegularGrid grid pos interp outside with
      | .ok ev => Json.mkObj [("ok", Json.bool true), ("result", evaluatedSignalJson ev)]
      | .error e => Json.mkObj [("ok", Json.bool false), ("error", Json.str e.code)]
    return Json.mkObj
      [("mode", Json.str "spatial_query"),
       ("query", Json.str "trajectory"),
       ("results", Json.arr results.toArray)]
  | "point_set" =>
    let samples ← (items input "samples").mapM parseSpatialSample
    let simplices ← (items input "simplices").mapM parseSpatialSimplex
    let pos ← parseVec3 (← input.getObjVal? "position")
    let interp ← parseInterpolation (← input.getObjVal? "interpolation")
    let outside ← parseBoundary (← input.getObjVal? "outside")
    return wrapSpatialRes query (samplePointSet samples simplices pos interp outside)
  | "zone_map" =>
    let schema := fieldOr String input "enum_schema" "zone"
    let outside ← field String input "outside"
    let zones ← (items input "zones").mapM parseSpatialZone
    let pos ← parseVec3 (← input.getObjVal? "position")
    let boundary := fieldOr String input "boundary" "inclusive"
    let overlap := fieldOr String input "overlap" "priority-then-id"
    let res := sampleZoneMap schema outside zones pos boundary overlap
    match fieldOpt String input "contains_zone", res with
    | some zName, .ok (.value v) =>
      let containsRes := evaluateZoneContains zName v
      return Json.mkObj
        [("mode", Json.str "spatial_query"),
         ("query", Json.str "zone_map"),
         ("ok", Json.bool true),
         ("result", evaluatedSignalJson (.value v)),
         ("contains",
          match containsRes with
          | .ok (.value (.bool b)) => Json.bool b
          | _ => Json.null)]
    | _, _ => return wrapSpatialRes query res
  | "path_profile" =>
    let points ← (items input "points").mapM parseSpatialPathPoint
    let pos ← parseVec3 (← input.getObjVal? "position")
    let interp ← parseInterpolation (← input.getObjVal? "interpolation")
    let before ← parseBoundary (← input.getObjVal? "before")
    let after ← parseBoundary (← input.getObjVal? "after")
    return wrapSpatialRes query (samplePathProfile points pos interp before after)
  | "seeded_field" =>
    let outType ← parseValueType (← input.getObjVal? "output_type")
    let nodeId := fieldOr String input "node_id" "seeded"
    let dom ← field String input "field_seed_domain"
    let frame := fieldOr String input "coordinate_frame" "world"
    let quant ← parseNat3 (← input.getObjVal? "quantization_mm")
    let corr ← parseNat3 (← input.getObjVal? "correlation_mm")
    let dist ← field String input "distribution"
    let params := fieldOr (List Int) input "parameters" []
    let seed ← parseScenarioSeed input
    let pos ← parseVec3 (← input.getObjVal? "position")
    let coord := SignalCoordinate.spatial frame pos.x pos.y pos.z 0 0 0
    return wrapSpatialRes query
      (evaluateSeededField outType nodeId dom frame quant corr dist params seed coord)
  | "transmitter" =>
    let tx ← parseVec3 (← input.getObjVal? "transmitter_mm")
    let dv ← (items input "distance_values").mapM fun dj => do
      return (← field Nat dj "distance_mm", ← parseSignalValue (← dj.getObjVal? "value"))
    let ov ← (items input "orientation_values").mapM fun oj => do
      return (← parseVec3 (← oj.getObjVal? "orientation_mdeg"), ← parseSignalValue (← oj.getObjVal? "value"))
    let coeffs ← (items input "environment_coefficients").mapM parseRatio
    let rx ← parseVec3 (← input.getObjVal? "receiver_mm")
    let orient? ←
      match input.getObjVal? "orientation" with
      | .error _ | .ok .null => pure none
      | .ok oj => pure (some (EvaluatedSignal.value (← parseSignalValue oj)))
    let env ← (items input "environment").mapM fun ej => do
      return EvaluatedSignal.value (← parseSignalValue ej)
    return wrapSpatialRes query (sampleTransmitter tx dv ov coeffs rx orient? env)
  | other => throw s!"unknown spatial_query '{other}'"

private def runEvalProgram (input : Json) : Except String Json := do
  let nodes ← (items input "nodes").mapM parseSignalNode
  let exported ← field (List String) input "exported_outputs"
  let program : SignalProgram := { nodes, exportedOutputs := exported }
  let artifacts ← parseArtifacts input
  let initBoundary ←
    match input.getObjVal? "boundary" with
    | .ok bj => parseBoundarySnapshot bj
    | .error _ => pure {}
  let defaultChoice ←
    match input.getObjVal? "default_choice" with
    | .ok cj => parseChoice cj
    | .error _ => parseChoice input
  let mut st ←
    match SignalEvaluatorState.init program initBoundary with
    | .ok s => pure s
    | .error e => throw s!"evaluator init failed: {e.code}"
  let mut results : List Json := []
  for rj in items input "requests" do
    -- Allow per-tick delayed boundary telemetry updates
    match rj.getObjVal? "boundary" with
    | .ok bj =>
      let bSnap ← parseBoundarySnapshot bj
      st := { st with boundary := bSnap }
    | .error _ => pure ()
    let outId ← field String rj "output"
    let coord ← parseCoordinate (← rj.getObjVal? "coordinate")
    let seq := fieldOr Nat rj "same_coordinate_sequence" 0
    let choice ←
      match rj.getObjVal? "choice" with
      | .ok cj => parseChoice cj (some defaultChoice)
      | .error _ => pure defaultChoice
    let req : SignalEvaluationRequest := {
      output := outId
      coordinate := coord
      sameCoordinateSequence := seq
      choice
    }
    match SignalEvaluatorState.evaluate program artifacts st req with
    | .ok (ev, nextSt) =>
      st := nextSt
      results := results ++ [Json.mkObj [("ok", Json.bool true), ("output", evaluatedSignalJson ev)]]
    | .error e =>
      results := results ++ [Json.mkObj [("ok", Json.bool false), ("error", Json.str e.code)]]
  let stateObj := Json.mkObj (st.nodeStates.map fun (nid, ns) => (nid, nodeStateJson ns))
  return Json.mkObj
    [("mode", Json.str "eval_program"),
     ("results", Json.arr results.toArray),
     ("emitted_events", listJson emittedEventJson st.emittedEvents),
     ("stateful_nodes", stateObj)]

private def runBindingMap (input : Json) : Except String Json := do
  let op := fieldOr String input "op" "map"
  match op with
  | "map" =>
    let bindingId := fieldOr String input "binding_id" "binding-1"
    let persistent := fieldOr Bool input "persistent_lifetime" true
    let mapping ← parseBindingMapping (← input.getObjVal? "mapping")
    let seed ← parseScenarioSeed input
    let mut state : BindingRuntimeState :=
      match input.getObjVal? "initial_state" with
      | .ok sj =>
        { active := fieldOr Bool sj "active" false
          pendingActivation := fieldOpt Bool sj "pending_activation"
          pendingSinceTicks := fieldOpt Nat sj "pending_since_ticks" }
      | .error _ => {}
    let mut stepResults : List Json := []
    for sj in items input "steps" do
      let nowTicks := fieldOr Nat sj "now_ticks" 0
      let vals ← (items sj "values").mapM parseSignalValue
      let oppId? ←
        if let some h := fieldOpt String sj "opportunity_id_hex" then
          match bytesOfHex? h with
          | some bs => pure (some bs)
          | none => throw "invalid opportunity_id_hex"
        else if let some txt := fieldOpt String sj "opportunity_id_text" then
          pure (some (Crucible.Crypto.Blake3.hash txt.toUTF8).bytes)
        else
          pure none
      match evalBindingMapping mapping persistent bindingId vals state nowTicks oppId? seed with
      | .ok (dec, mappedVals, nextSt) =>
        state := nextSt
        stepResults := stepResults ++ [Json.mkObj
          [("ok", Json.bool true),
           ("decision", decisionJson dec),
           ("mapped_values", listJson signalValueJson mappedVals),
           ("state", bindingStateJson nextSt)]]
      | .error e =>
        stepResults := stepResults ++ [Json.mkObj
          [("ok", Json.bool false), ("error", Json.str e.code)]]
    return Json.mkObj
      [("mode", Json.str "binding_map"),
       ("op", Json.str "map"),
       ("steps", Json.arr stepResults.toArray),
       ("final_state", bindingStateJson state)]
  | "compose" =>
    let alg ← parseCompositionAlgebra (← field String input "algebra")
    let vals ← (items input "values").mapM parseSignalValue
    match alg.composeValues vals with
    | .ok v =>
      return Json.mkObj
        [("mode", Json.str "binding_map"), ("op", Json.str "compose"),
         ("algebra", Json.str alg.asStr), ("ok", Json.bool true), ("value", signalValueJson v)]
    | .error e =>
      return Json.mkObj
        [("mode", Json.str "binding_map"), ("op", Json.str "compose"),
         ("algebra", Json.str alg.asStr), ("ok", Json.bool false), ("error", Json.str e.code)]
  | "parameter_check" =>
    let param ← parseMappedEffectParam (← field String input "parameter")
    let shape ← parseShape (← input.getObjVal? "shape")
    let accVal ←
      match input.getObjVal? "value" with
      | .error _ | .ok .null => pure none
      | .ok vj => pure (some (param.acceptsValue (← parseSignalValue vj)))
    return Json.mkObj
      [("mode", Json.str "binding_map"), ("op", Json.str "parameter_check"),
       ("parameter", Json.str param.asStr),
       ("accepts_shape", Json.bool (param.acceptsShape shape)),
       ("accepts_value", optJson Json.bool accVal)]
  | other => throw s!"unknown binding_map op '{other}'"

/-- Top-level `"signal-eval"` vector command runner. -/
def run (input : Json) : Except String Json := do
  let mode ←
    match fieldOpt String input "mode" with
    | some m => pure m
    | none => field String input "op"
  match mode with
  | "catalog_manifest" => return runCatalogManifest
  | "eval_math" => runEvalMath input
  | "spatial_query" => runSpatialQuery input
  | "eval_program" => runEvalProgram input
  | "binding_map" => runBindingMap input
  | other => .error s!"unknown signal-eval mode '{other}'"

/-- Vector commands exported by `Reference.SignalEval`. -/
def commands : List Reference.Command :=
  [("signal-eval", run)]

end Reference.SignalEval
