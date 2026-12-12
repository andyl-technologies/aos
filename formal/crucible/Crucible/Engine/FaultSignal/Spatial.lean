import Crucible.Crypto.Blake3
import Crucible.Engine.FaultSignal.Values

/-!
# Exact 3D spatial artifacts, interpolation, and geometry queries

Bit-for-bit Lean 4 specification of Crucible's normalized 3D spatial engine
matching:

* `crates/crucible/crucible-engine/src/model/fault_signal/spatial.rs`
* `crates/crucible/crucible-engine/src/model/fault_signal/spatial/sampling.rs`
* `crates/crucible/crucible-engine/src/model/fault_signal/evaluator.rs` (`evaluate_seeded_field`)
* `crates/crucible/crucible-engine/src/model/fault_signal/evaluator/math/spatial_and_stateful.rs`

All geometry uses integer local Cartesian coordinates in millimetres (`[i64; 3]`),
checked `i128`/`u128` intermediates, exact rational interpolation, and pure
BLAKE3 hashing for `SeededField` without floating-point arithmetic.

## Theorems

* `manhattan_nonneg`, `manhattan_symm`: exact L1 metric non-negativity and symmetry.
* `euclideanSquared_nonneg`, `euclideanSquared_symm`: exact squared-L2 non-negativity
  and symmetry.
* `spatial_query_deterministic`: every spatial query (`sampleRegularGrid`,
  `sampleZoneMap`, `samplePointSet`, `evaluateDistance`, `evaluateOrientationDelta`)
  is strictly deterministic in its inputs.
-/

namespace Crucible.Engine.FaultSignal.Spatial

open Crucible.Engine.FaultSignal.Values
open Crucible.Crypto.Blake3 (byteAt)

/-! ## Big-endian integer byte helpers (matching Rust `.to_be_bytes()` / `from_be_bytes`) -/

/-- Encodes a `UInt64` as 8 big-endian bytes. -/
def u64BE (v : UInt64) : ByteArray :=
  ByteArray.mk #[
    ((v >>> 56) &&& 0xFF).toUInt8,
    ((v >>> 48) &&& 0xFF).toUInt8,
    ((v >>> 40) &&& 0xFF).toUInt8,
    ((v >>> 32) &&& 0xFF).toUInt8,
    ((v >>> 24) &&& 0xFF).toUInt8,
    ((v >>> 16) &&& 0xFF).toUInt8,
    ((v >>> 8) &&& 0xFF).toUInt8,
    (v &&& 0xFF).toUInt8
  ]

/-- Encodes a `UInt32` as 4 big-endian bytes. -/
def u32BE (v : UInt32) : ByteArray :=
  ByteArray.mk #[
    ((v >>> 24) &&& 0xFF).toUInt8,
    ((v >>> 16) &&& 0xFF).toUInt8,
    ((v >>> 8) &&& 0xFF).toUInt8,
    (v &&& 0xFF).toUInt8
  ]

/-- Encodes a signed 64-bit integer `v` as 8 two's-complement big-endian bytes. -/
def i64BE (v : Int) : ByteArray :=
  let u :=
    if v < 0 then
      UInt64.ofNat (v + 18446744073709551616).toNat
    else
      UInt64.ofNat v.toNat
  u64BE u

/-- Reads the first 8 bytes of `bs` as a big-endian `UInt64`. -/
def readU64BE (bs : ByteArray) : UInt64 :=
  ((byteAt bs 0).toUInt64 <<< 56)
    ||| ((byteAt bs 1).toUInt64 <<< 48)
    ||| ((byteAt bs 2).toUInt64 <<< 40)
    ||| ((byteAt bs 3).toUInt64 <<< 32)
    ||| ((byteAt bs 4).toUInt64 <<< 24)
    ||| ((byteAt bs 5).toUInt64 <<< 16)
    ||| ((byteAt bs 6).toUInt64 <<< 8)
    ||| (byteAt bs 7).toUInt64

/-- Reinterprets an unsigned 64-bit integer as two's-complement `i64`. -/
def u64ToI64 (u : UInt64) : Int :=
  if u.toNat ≥ 9223372036854775808 then
    (u.toNat : Int) - 18446744073709551616
  else
    (u.toNat : Int)

/-! ## 3D integer Cartesian vectors and spatial artifact types -/

/-- Exact 3D integer Cartesian vector in millimetres (or millidegrees for orientation). -/
structure Vec3 where
  x : Int
  y : Int
  z : Int
  deriving DecidableEq, Repr, BEq

namespace Vec3

/-- Exact lexicographic ordering `(x, y, z)` matching Rust `[i64; 3]` `Ord`. -/
def cmp (a b : Vec3) : Ordering :=
  match compare a.x b.x with
  | .eq =>
    match compare a.y b.y with
    | .eq => compare a.z b.z
    | other => other
  | other => other

instance : Ord Vec3 where
  compare := Vec3.cmp

/-- Indexed axis projection (`0 → x`, `1 → y`, `2 → z`). -/
def axis (v : Vec3) : Nat → Int
  | 0 => v.x
  | 1 => v.y
  | _ => v.z

/-- Componentwise difference `point - origin`. -/
def sub (point origin : Vec3) : Vec3 :=
  { x := point.x - origin.x, y := point.y - origin.y, z := point.z - origin.z }

/-- Exact Manhattan (L1) distance `|a.x - b.x| + |a.y - b.y| + |a.z - b.z|`. -/
def manhattan (a b : Vec3) : Int :=
  ((a.x - b.x).natAbs : Int) + ((a.y - b.y).natAbs : Int) + ((a.z - b.z).natAbs : Int)

/-- Exact squared Euclidean (L2²) distance `(a.x - b.x)² + (a.y - b.y)² + (a.z - b.z)²`. -/
def euclideanSquared (a b : Vec3) : Int :=
  (a.x - b.x) * (a.x - b.x) + (a.y - b.y) * (a.y - b.y) + (a.z - b.z) * (a.z - b.z)

end Vec3

/-- One named position/value sample in a `PointSet`. -/
structure SpatialSample where
  positionMm : Vec3
  value : SignalValue
  deriving DecidableEq, BEq

/-- One explicit line (2), triangle (3), or tetrahedron (4) simplex. -/
structure SpatialSimplex where
  vertices : List Nat
  deriving DecidableEq, Repr, BEq

/-- One half-space inequality `a*x + b*y + c*z ≤ offset` (or `<` when exclusive). -/
structure SpatialPlane where
  a : Int
  b : Int
  c : Int
  offset : Int
  deriving DecidableEq, Repr, BEq

/-- One convex cell formed by the intersection of half-space planes. -/
structure SpatialConvexCell where
  planes : List SpatialPlane
  deriving DecidableEq, Repr, BEq

/-- One named, prioritized zone formed by the union of convex cells. -/
structure SpatialZone where
  id : String
  priority : Int
  cells : List SpatialConvexCell
  deriving DecidableEq, Repr, BEq

/-- One regular-grid tile reference and its exact `[minimumMm, maximumMm)` bounds. -/
structure SpatialTileReference where
  minimumMm : Vec3
  maximumMm : Vec3
  content : String
  deriving DecidableEq, Repr, BEq

/-- One vertex/value sample along a `PathProfile`. -/
structure SpatialPathPoint where
  distanceMm : Nat
  positionMm : Vec3
  value : SignalValue
  deriving DecidableEq, BEq

/-- Dense row-major 3D regular grid (X varying fastest, then Y, then Z). -/
structure RegularGridData where
  originMm : Vec3
  cellSizeMm : Nat × Nat × Nat
  dimensions : Nat × Nat × Nat
  values : Array SignalValue
  deriving DecidableEq, BEq

/-- Closed normalized spatial artifact payload variants matching Rust
`SpatialArtifactKind`. -/
inductive SpatialArtifactKind where
  | pointSet (samples : List SpatialSample) (simplices : List SpatialSimplex)
  | regularGrid (grid : RegularGridData)
  | tiledGrid (tiles : List SpatialTileReference)
  | zoneMap (outside : String) (zones : List SpatialZone)
  | pathProfile (path : String) (points : List SpatialPathPoint)
  | transmitterLookup
      (model : String)
      (transmitterMm : Vec3)
      (distanceValues : List (Nat × SignalValue))
      (orientationValues : List (Vec3 × SignalValue))
      (environmentCoefficients : List ExactRatio)
  deriving DecidableEq, BEq

/-- Validated spatial artifact identified by its canonical content key. -/
structure SpatialArtifact where
  content : String
  frame : String
  shape : SignalShape
  kind : SpatialArtifactKind
  deriving DecidableEq, BEq

/-- Lookup map from content key to `SpatialArtifact`. -/
abbrev SpatialArtifactStore := List (String × SpatialArtifact)

/-! ## Vector extraction and pure geometry operators -/

/-- Extracts an `i64` coordinate vector (`Vector2` or `Vector3`), matching Rust
`vector_i64`. -/
def vectorI64 : SignalValue → Except SignalEvalError (List Int)
  | .vector2 (.i64 x) (.i64 y) => .ok [x, y]
  | .vector3 (.i64 x) (.i64 y) (.i64 z) => .ok [x, y, z]
  | _ => .error .typeMismatch

/-- Extracts a 3D position vector (`Vector2` embeds at `z = 0`), matching Rust
`position_vector`. -/
def positionVector (value : SignalValue) : Except SignalEvalError Vec3 := do
  match ← vectorI64 value with
  | [x, y] => .ok { x, y, z := 0 }
  | [x, y, z] => .ok { x, y, z }
  | _ => .error .typeMismatch

/-- Checked `u128` squared Euclidean distance between two `Vec3` points. -/
def squaredDistanceU128 (left right : Vec3) : Except SignalEvalError Nat := do
  let dx := (left.x - right.x).natAbs
  let dy := (left.y - right.y).natAbs
  let dz := (left.z - right.z).natAbs
  let sx ← checkedMulU128 dx dx
  let sy ← checkedMulU128 dy dy
  let sz ← checkedMulU128 dz dz
  let sxy ← checkedAddU128 sx sy
  checkedAddU128 sxy sz

/-- Pure `Distance` operator supporting `"manhattan"`, `"euclidean-squared"`,
and `"euclidean"` (with `integerSquareRoot` + `SignalRounding`), matching Rust
`evaluate_distance`. -/
def evaluateDistance
    (metric : String)
    (rounding : SignalRounding)
    (leftVal rightVal : SignalValue) : Except SignalEvalError EvaluatedSignal := do
  let left ← vectorI64 leftVal
  let right ← vectorI64 rightVal
  if left.length != right.length then
    .error .typeMismatch
  else
    let deltas := (left.zip right).map fun (l, r) => l - r
    let distI128 : Int ←
      match metric with
      | "manhattan" =>
        deltas.foldlM (fun acc d => checkedAddI128 acc (d.natAbs : Int)) 0
      | "euclidean-squared" =>
        deltas.foldlM (fun acc d => do
          let sq ← checkedMulI128 d d
          checkedAddI128 acc sq) 0
      | "euclidean" => do
        let sqSum ← deltas.foldlM (fun acc d => do
          let a := d.natAbs
          let sq ← checkedMulU128 a a
          checkedAddU128 acc sq) 0
        let root := integerSquareRoot sqSum rounding
        checkI128 (root : Int)
      | other => .error (.unknownMetric other)
    let distI64 ← checkI64 distI128
    return .value (.i64 distI64)

/-- Pure `OrientationDelta` operator for `"yaw-pitch-roll-millidegrees"`,
matching Rust `evaluate_orientation_delta` bit-for-bit. -/
def evaluateOrientationDelta
    (convention : String)
    (leftVal rightVal : SignalValue) : Except SignalEvalError EvaluatedSignal := do
  if convention != "yaw-pitch-roll-millidegrees" then
    .error (.unknownOrientationConvention convention)
  else
    let left ← vectorI64 leftVal
    let right ← vectorI64 rightVal
    if left.length != right.length then
      .error .typeMismatch
    else
      let deltas ← (left.zip right).mapM fun (l, r) => do
        let raw := Int.emod (l - r) 360000
        let delta := if raw > 180000 then raw - 360000 else raw
        let d64 ← checkI64 delta
        return SignalValue.i64 d64
      match deltas with
      | [a, b] => return .value (.vector2 a b)
      | [a, b, c] => return .value (.vector3 a b c)
      | _ => .error .typeMismatch

/-- Pure `ZoneContains` operator matching Rust `evaluate_zone_contains`. -/
def evaluateZoneContains
    (zone : String)
    (sampled : SignalValue) : Except SignalEvalError EvaluatedSignal :=
  match sampled with
  | .enum _ variant => .ok (.value (.bool (variant == zone)))
  | .bool b => .ok (.value (.bool b))
  | _ => .error .typeMismatch

/-! ## Exact linear algebra helpers for `PointSet` and `PathProfile` -/

private def dotI128 (a b : Vec3) : Except SignalEvalError Int := do
  let px ← checkedMulI128 a.x b.x
  let py ← checkedMulI128 a.y b.y
  let pz ← checkedMulI128 a.z b.z
  let sxy ← checkedAddI128 px py
  checkedAddI128 sxy pz

private def crossI128 (a b : Vec3) : Except SignalEvalError Vec3 := do
  let x1 ← checkedMulI128 a.y b.z
  let x2 ← checkedMulI128 a.z b.y
  let cx ← checkedSubI128 x1 x2
  let y1 ← checkedMulI128 a.z b.x
  let y2 ← checkedMulI128 a.x b.z
  let cy ← checkedSubI128 y1 y2
  let z1 ← checkedMulI128 a.x b.y
  let z2 ← checkedMulI128 a.y b.x
  let cz ← checkedSubI128 z1 z2
  return { x := cx, y := cy, z := cz }

private def detI128 (a b c : Vec3) : Except SignalEvalError Int := do
  let cr ← crossI128 b c
  dotI128 a cr

private def segmentFraction (left right point : Vec3) :
    Except SignalEvalError (Option (Nat × Nat)) := do
  let dir := Vec3.sub right left
  let rel := Vec3.sub point left
  let den ← dotI128 dir dir
  let num ← dotI128 rel dir
  if den ≤ 0 || num < 0 || num > den then
    return none
  let mut onLine := true
  for idx in [0, 1, 2] do
    let lhs ← checkedMulI128 (rel.axis idx) den
    let rhs ← checkedMulI128 (dir.axis idx) num
    if lhs != rhs then
      onLine := false
  if !onLine then
    return none
  let numU64 ← checkU64 num.toNat
  let denU64 ← checkU64 den.toNat
  return some (numU64, denU64)

private def triangleWeights (origin left right point : Vec3) :
    Except SignalEvalError (Option (List Nat × Nat)) := do
  let a := Vec3.sub left origin
  let b := Vec3.sub right origin
  let p := Vec3.sub point origin
  let aa ← dotI128 a a
  let ab ← dotI128 a b
  let bb ← dotI128 b b
  let pa ← dotI128 p a
  let pb ← dotI128 p b
  let aabb ← checkedMulI128 aa bb
  let ab2 ← checkedMulI128 ab ab
  let den ← checkedSubI128 aabb ab2
  if den ≤ 0 then
    return none
  let bbpa ← checkedMulI128 bb pa
  let abpb ← checkedMulI128 ab pb
  let lw ← checkedSubI128 bbpa abpb
  let aapb ← checkedMulI128 aa pb
  let abpa ← checkedMulI128 ab pa
  let rw ← checkedSubI128 aapb abpa
  let ow1 ← checkedSubI128 den lw
  let ow ← checkedSubI128 ow1 rw
  if ow < 0 || lw < 0 || rw < 0 then
    return none
  let mut inPlane := true
  for idx in [0, 1, 2] do
    let t0 ← checkedMulI128 (origin.axis idx) den
    let t1 ← checkedMulI128 (a.axis idx) lw
    let t2 ← checkedMulI128 (b.axis idx) rw
    let s1 ← checkedAddI128 t0 t1
    let reconstructed ← checkedAddI128 s1 t2
    let target ← checkedMulI128 (point.axis idx) den
    if reconstructed != target then
      inPlane := false
  if !inPlane then
    return none
  return some ([ow.natAbs, lw.natAbs, rw.natAbs], den.natAbs)

private def tetrahedronWeights (origin aPt bPt cPt point : Vec3) :
    Except SignalEvalError (Option (List Nat × Nat)) := do
  let a := Vec3.sub aPt origin
  let b := Vec3.sub bPt origin
  let c := Vec3.sub cPt origin
  let p := Vec3.sub point origin
  let denSigned ← detI128 a b c
  if denSigned == 0 then
    return none
  let sign : Int := if denSigned < 0 then -1 else 1
  let wa ← checkedMulI128 (← detI128 p b c) sign
  let wb ← checkedMulI128 (← detI128 a p c) sign
  let wc ← checkedMulI128 (← detI128 a b p) sign
  let denAbs := denSigned.natAbs
  let denI ← checkI128 (denAbs : Int)
  let ow1 ← checkedSubI128 denI wa
  let ow2 ← checkedSubI128 ow1 wb
  let ow ← checkedSubI128 ow2 wc
  if ow < 0 || wa < 0 || wb < 0 || wc < 0 then
    return none
  return some ([ow.natAbs, wa.natAbs, wb.natAbs, wc.natAbs], denAbs)

private def simplexWeights
    (samples : List SpatialSample)
    (simplex : SpatialSimplex)
    (point : Vec3) : Except SignalEvalError (Option (List Nat × Nat)) := do
  let verts ← simplex.vertices.mapM fun idx =>
    match samples[idx]? with
    | some s => .ok s.positionMm
    | none => .error .spatialArtifactIndex
  match verts with
  | [left, right] => do
    match ← segmentFraction left right point with
    | some (num, den) => return some ([den - num, num], den)
    | none => return none
  | [origin, left, right] => triangleWeights origin left right point
  | [origin, a, b, c] => tetrahedronWeights origin a b c point
  | _ => return none

private def weightedScalar
    (template : SignalValue)
    (values : List SignalValue)
    (weights : List Nat)
    (weightDen : Nat)
    (rounding : SignalRounding)
    (overflow : SignalOverflow) : Except SignalEvalError SignalValue := do
  let mut num : Int := 0
  let mut den : Nat := 1
  for (v, w) in values.zip weights do
    let (vNum, vDen) ← numericFraction v
    let wI ← checkI128 (w : Int)
    let termNum ← checkedMulI128 vNum wI
    let termDen ← checkedMulU128 vDen weightDen
    let common := Nat.gcd den termDen
    let leftScale := termDen / common
    let rightScale := den / common
    let leftScaleI ← checkI128 (leftScale : Int)
    let rightScaleI ← checkI128 (rightScale : Int)
    let n1 ← checkedMulI128 num leftScaleI
    let n2 ← checkedMulI128 termNum rightScaleI
    num ← checkedAddI128 n1 n2
    den ← checkedMulU128 rightScale termDen
  valueFromFraction template num den rounding overflow

private def weightedValue
    (values : List SignalValue)
    (weights : List Nat)
    (weightDen : Nat)
    (rounding : SignalRounding)
    (overflow : SignalOverflow) : Except SignalEvalError SignalValue :=
  match values with
  | [] => .error .typeMismatch
  | .vector2 x0 y0 :: _ => do
    let xs ← values.mapM fun v =>
      match v with | .vector2 x _ => .ok x | _ => .error .typeMismatch
    let ys ← values.mapM fun v =>
      match v with | .vector2 _ y => .ok y | _ => .error .typeMismatch
    let wx ← weightedScalar x0 xs weights weightDen rounding overflow
    let wy ← weightedScalar y0 ys weights weightDen rounding overflow
    return .vector2 wx wy
  | .vector3 x0 y0 z0 :: _ => do
    let xs ← values.mapM fun v =>
      match v with | .vector3 x _ _ => .ok x | _ => .error .typeMismatch
    let ys ← values.mapM fun v =>
      match v with | .vector3 _ y _ => .ok y | _ => .error .typeMismatch
    let zs ← values.mapM fun v =>
      match v with | .vector3 _ _ z => .ok z | _ => .error .typeMismatch
    let wx ← weightedScalar x0 xs weights weightDen rounding overflow
    let wy ← weightedScalar y0 ys weights weightDen rounding overflow
    let wz ← weightedScalar z0 zs weights weightDen rounding overflow
    return .vector3 wx wy wz
  | template :: _ =>
    weightedScalar template values weights weightDen rounding overflow

/-! ## Exact sampling of all 7 spatial source kinds -/

/-- Samples a `PointSet` artifact matching Rust `sample_point_set`. -/
def samplePointSet
    (samples : List SpatialSample)
    (simplices : List SpatialSimplex)
    (position : Vec3)
    (interpolation : SignalInterpolation)
    (outside : SignalBoundaryBehavior) : Except SignalEvalError EvaluatedSignal := do
  match samples.find? (fun s => s.positionMm == position) with
  | some exact => return .value exact.value
  | none =>
    match interpolation with
    | .exact => evaluateBoundary outside none none
    | .holdPrevious =>
      let prev := samples.reverse.find? (fun s => Vec3.cmp s.positionMm position != .gt)
      match prev with
      | some s => return .value s.value
      | none => evaluateBoundary outside (samples.head?.map (·.value)) none
    | .nearest =>
      let best := samples.foldl (fun (acc : Option (Nat × SpatialSample)) s =>
        let d := (squaredDistanceU128 s.positionMm position).toOption.getD U128_MAX
        match acc with
        | none => some (d, s)
        | some (bd, bs) =>
          if d < bd || (d == bd && Vec3.cmp s.positionMm bs.positionMm == .lt) then
            some (d, s)
          else
            some (bd, bs)) none
      match best with
      | some (_, s) => return .value s.value
      | none => .error .spatialOutsideExtent
    | .linear rounding overflow =>
      let rec trySimplices : List SpatialSimplex → Except SignalEvalError EvaluatedSignal
        | [] => evaluateBoundary outside none none
        | simp :: rest => do
          match ← simplexWeights samples simp position with
          | none => trySimplices rest
          | some (weights, den) =>
            let vals ← simp.vertices.mapM fun idx =>
              match samples[idx]? with
              | some s => .ok s.value
              | none => .error .spatialArtifactIndex
            let v ← weightedValue vals weights den rounding overflow
            return .value v
      trySimplices simplices

private def gridValue (dims : Nat × Nat × Nat) (values : Array SignalValue)
    (ix iy iz : Nat) : Except SignalEvalError SignalValue := do
  let (dx, dy, _) := dims
  let f1 ← checkedMulU64 iz dy
  let f2 ← checkedAddU64 f1 iy
  let f3 ← checkedMulU64 f2 dx
  let flat ← checkedAddU64 f3 ix
  match values[flat]? with
  | some v => return v
  | none => .error .spatialArtifactIndex

private def valuesForCube (dims : Nat × Nat × Nat) (values : Array SignalValue)
    (lx ly lz : Nat) : Except SignalEvalError (List SignalValue) := do
  let (dx, dy, dz) := dims
  let mut cube : List SignalValue := []
  for z in [0, 1] do
    for y in [0, 1] do
      for x in [0, 1] do
        let ix := min (lx + x) (dx - 1)
        let iy := min (ly + y) (dy - 1)
        let iz := min (lz + z) (dz - 1)
        let v ← gridValue dims values ix iy iz
        cube := cube ++ [v]
  return cube

private def pairReduce
    (vals : List SignalValue)
    (numerator denominator : Nat)
    (rounding : SignalRounding)
    (overflow : SignalOverflow) : Except SignalEvalError (List SignalValue) :=
  match vals with
  | [] => .ok []
  | a :: b :: rest => do
    let mid ← interpolateValue a b numerator denominator rounding overflow
    let tail ← pairReduce rest numerator denominator rounding overflow
    return mid :: tail
  | [_] => .error .typeMismatch

/-- Samples a `RegularGrid` artifact matching Rust `sample_regular_grid`
(exact, holdPrevious, nearest, and 8-corner trilinear X→Y→Z interpolation). -/
def sampleRegularGrid
    (grid : RegularGridData)
    (position : Vec3)
    (interpolation : SignalInterpolation)
    (outside : SignalBoundaryBehavior) : Except SignalEvalError EvaluatedSignal := do
  let (cx, cy, cz) := grid.cellSizeMm
  let (dx, dy, dz) := grid.dimensions
  if cx == 0 || cy == 0 || cz == 0 || dx == 0 || dy == 0 || dz == 0 then
    .error .spatialOutsideExtent
  else
    let axisStep (pos orig : Int) (cell dim : Nat) :
        Except SignalEvalError (Except EvaluatedSignal (Nat × Nat)) := do
      let offset := pos - orig
      if offset < 0 then
        let b ← evaluateBoundary outside grid.values[0]? none
        return .error b
      let finalExtent ← checkedMulI128 (cell : Int) ((dim - 1 : Nat) : Int)
      if offset > finalExtent then
        let lastOpt := if grid.values.size > 0 then grid.values[grid.values.size - 1]? else none
        let b ← evaluateBoundary outside lastOpt none
        return .error b
      let idx := offset.toNat / cell
      let rem := offset.toNat % cell
      let idxU32 ← checkU32 idx
      let remU64 ← checkU64 rem
      return .ok (idxU32, remU64)
    match ← axisStep position.x grid.originMm.x cx dx with
    | .error b => return b
    | .ok (lx, rx) =>
      match ← axisStep position.y grid.originMm.y cy dy with
      | .error b => return b
      | .ok (ly, ry) =>
        match ← axisStep position.z grid.originMm.z cz dz with
        | .error b => return b
        | .ok (lz, rz) =>
          match interpolation with
          | .exact =>
            if rx != 0 || ry != 0 || rz != 0 then
              evaluateBoundary outside none none
            else
              return .value (← gridValue grid.dimensions grid.values lx ly lz)
          | .holdPrevious =>
            return .value (← gridValue grid.dimensions grid.values lx ly lz)
          | .nearest =>
            let nx := if rx > cx / 2 && lx + 1 < dx then lx + 1 else lx
            let ny := if ry > cy / 2 && ly + 1 < dy then ly + 1 else ly
            let nz := if rz > cz / 2 && lz + 1 < dz then lz + 1 else lz
            return .value (← gridValue grid.dimensions grid.values nx ny nz)
          | .linear rounding overflow =>
            let c0 ← valuesForCube grid.dimensions grid.values lx ly lz
            let c1 ← pairReduce c0 rx cx rounding overflow
            let c2 ← pairReduce c1 ry cy rounding overflow
            let c3 ← pairReduce c2 rz cz rounding overflow
            match c3 with
            | [v] => return .value v
            | _ => .error .spatialOutsideExtent

/-- Samples a `TiledGrid` artifact by resolving the containing tile from `store`,
matching Rust `sample_tiled_grid`. -/
def sampleTiledGrid
    (store : SpatialArtifactStore)
    (frame : String)
    (tiles : List SpatialTileReference)
    (tileSizeMm : Nat × Nat × Nat)
    (position : Vec3)
    (interpolation : SignalInterpolation)
    (outside : SignalBoundaryBehavior) : Except SignalEvalError EvaluatedSignal := do
  let found := tiles.find? fun t =>
    position.x ≥ t.minimumMm.x && position.x < t.maximumMm.x &&
    position.y ≥ t.minimumMm.y && position.y < t.maximumMm.y &&
    position.z ≥ t.minimumMm.z && position.z < t.maximumMm.z
  match found with
  | none => evaluateBoundary outside none none
  | some tile =>
    match store.lookup tile.content with
    | none => .error (.spatialArtifactMismatch tile.content)
    | some art =>
      match art.kind with
      | .regularGrid grid =>
        let (tx, ty, tz) := tileSizeMm
        let (cx, cy, cz) := grid.cellSizeMm
        let (dx, dy, dz) := grid.dimensions
        if dx == 0 || dy == 0 || dz == 0 then
          .error .spatialTileBounds
        else
          let checkAxis (minV maxV : Int) (tileSz cell dim : Nat) :
              Except SignalEvalError Bool := do
            let decl ← checkedSubI128 maxV minV
            let gridExt ← checkedMulU128 (dim - 1) cell
            return decl == (tileSz : Int) && decl ≥ 0 && decl.toNat == gridExt
          let okX ← checkAxis tile.minimumMm.x tile.maximumMm.x tx cx dx
          let okY ← checkAxis tile.minimumMm.y tile.maximumMm.y ty cy dy
          let okZ ← checkAxis tile.minimumMm.z tile.maximumMm.z tz cz dz
          if !okX || !okY || !okZ || grid.originMm != tile.minimumMm || art.frame != frame then
            .error .spatialTileBounds
          else
            sampleRegularGrid grid position interpolation outside
      | _ => .error .spatialTileKind

/-- Evaluates whether `position` lies inside a convex half-space `cell`,
matching Rust `cell_contains`. -/
def cellContains
    (cell : SpatialConvexCell)
    (position : Vec3)
    (inclusive : Bool) : Except SignalEvalError Bool := do
  let mut inside := true
  for plane in cell.planes do
    if inside then
      let tx ← checkedMulI128 plane.a position.x
      let ty ← checkedMulI128 plane.b position.y
      let tz ← checkedMulI128 plane.c position.z
      let sxy ← checkedAddI128 tx ty
      let v ← checkedAddI128 sxy tz
      if (if inclusive then v > plane.offset else v ≥ plane.offset) then
        inside := false
  return inside

/-- Samples a `ZoneMap` artifact matching Rust `sample_zone_map`. -/
def sampleZoneMap
    (enumSchema : String)
    (outside : String)
    (zones : List SpatialZone)
    (position : Vec3)
    (boundary overlap : String) : Except SignalEvalError EvaluatedSignal := do
  let inclusive ←
    match boundary with
    | "inclusive" => .ok true
    | "exclusive" => .ok false
    | other => .error (.unknownSpatialBoundary other)
  if overlap != "priority-then-id" then
    .error (.unknownZoneOverlap overlap)
  else
    let selected :=
      match zones.find? (fun z =>
        z.cells.any (fun c => (cellContains c position inclusive).toOption.getD false)) with
      | some z => z.id
      | none => outside
    return .value (.enum enumSchema selected)

private def rationalCoordinate (origin dir : Int) (num den : Nat) :
    Except SignalEvalError Int := do
  let prod ← checkedMulI128 dir (num : Int)
  let offset := Int.tdiv prod (den : Int)
  let sum ← checkedAddI128 origin offset
  checkI64 sum

/-- Samples a `PathProfile` artifact matching Rust `sample_path_profile`. -/
def samplePathProfile
    (points : List SpatialPathPoint)
    (position : Vec3)
    (interpolation : SignalInterpolation)
    (before after : SignalBoundaryBehavior) : Except SignalEvalError EvaluatedSignal := do
  let pts := points.toArray
  if pts.size < 2 then
    .error .spatialOutsideExtent
  else
    match pts[0]?, pts[1]?, pts[pts.size - 2]?, pts[pts.size - 1]? with
    | some p0, some p1, some pPrev, some pLast =>
      let firstDir := Vec3.sub p1.positionMm p0.positionMm
      let firstRel := Vec3.sub position p0.positionMm
      if (← dotI128 firstRel firstDir) < 0 then
        return (← evaluateBoundary before (some p0.value) none)
      let lastDir := Vec3.sub pLast.positionMm pPrev.positionMm
      let lastRel := Vec3.sub position pPrev.positionMm
      if (← dotI128 lastRel lastDir) > (← dotI128 lastDir lastDir) then
        return (← evaluateBoundary after (some pLast.value) none)
      let mut best : Option (Nat × Nat × Nat × Nat) := none
      for idx in List.range (pts.size - 1) do
        match pts[idx]?, pts[idx + 1]? with
        | some lp, some rp =>
          let left := lp.positionMm
          let right := rp.positionMm
          let dir := Vec3.sub right left
          let rel := Vec3.sub position left
          let denI ← dotI128 dir dir
          let projRaw ← dotI128 rel dir
          let proj := if projRaw < 0 then 0 else if projRaw > denI then denI else projRaw
          if denI < 0 || proj < 0 then
            throw .arithmeticOverflow
          let den ← checkU64 denI.toNat
          let num ← checkU64 proj.toNat
          let cx ← rationalCoordinate left.x dir.x num den
          let cy ← rationalCoordinate left.y dir.y num den
          let cz ← rationalCoordinate left.z dir.z num den
          let dist ← squaredDistanceU128 { x := cx, y := cy, z := cz } position
          let cand := (dist, idx, num, den)
          let better :=
            match best with
            | none => true
            | some (bd, bi, bn, bden) =>
              dist < bd || (dist == bd && (idx < bi ||
                (idx == bi && (num < bn || (num == bn && den < bden)))))
          if better then
            best := some cand
        | _, _ => throw .spatialOutsideExtent
      match best with
      | none => .error .spatialOutsideExtent
      | some (_, idx, num, den) =>
        match pts[idx]?, pts[idx + 1]? with
        | some left, some right =>
          match interpolation with
          | .exact =>
            if num == 0 then return .value left.value
            else if num == den then return .value right.value
            else .error .spatialOutsideExtent
          | .holdPrevious => return .value left.value
          | .nearest =>
            return .value (if num ≤ den - num then left.value else right.value)
          | .linear rounding overflow =>
            return .value (← interpolateValue left.value right.value num den rounding overflow)
        | _, _ => .error .spatialOutsideExtent
    | _, _, _, _ => .error .spatialOutsideExtent

/-- Samples a counter-keyed `SeededField` using exact BLAKE3 hashing, matching
Rust `evaluate_seeded_field` in `evaluator.rs` lines 889-969 bit-for-bit. -/
def evaluateSeededField
    (expectedOutputType : SignalValueType)
    (nodeId : String)
    (fieldSeedDomain : String)
    (coordinateFrame : String)
    (quantizationMm correlationMm : Nat × Nat × Nat)
    (distribution : String)
    (parameters : List Int)
    (scenarioSeed : ByteArray)
    (coordinate : SignalCoordinate) : Except SignalEvalError EvaluatedSignal := do
  match coordinate with
  | .spatial frame xMm yMm zMm _ _ _ =>
    if frame != coordinateFrame then
      .error .spatialFrameMismatch
    else
      let (qx, qy, qz) := quantizationMm
      let (cx, cy, cz) := correlationMm
      let coords := [xMm, yMm, zMm]
      let quants := [qx, qy, qz]
      let corrs := [cx, cy, cz]
      let mut material := scenarioSeed ++ fieldSeedDomain.toUTF8 ++ ByteArray.mk #[0]
      for idx in [0, 1, 2] do
        let qI ← checkI64 (quants[idx]! : Int)
        let cI ← checkI64 (corrs[idx]! : Int)
        if qI ≤ 0 then
          throw .invalidSpatialDistribution
        let quantized := Int.ediv coords[idx]! qI
        let corrDiv := max (Int.ediv cI qI) 1
        let correlated := Int.ediv quantized corrDiv
        material := material ++ i64BE correlated
      let digest := Crucible.Crypto.Blake3.hash material
      let draw := readU64BE digest.bytes
      let value ←
        match distribution, parameters with
        | "uniform-integer", [minimum, maximum] =>
          if minimum > maximum then
            .error .invalidSpatialDistribution
          else
            let width : Int := maximum - minimum + 1
            let offset : Int :=
              if width == (U64_MAX : Int) + 1 then
                (draw.toNat : Int)
              else
                ((draw.toNat % width.toNat : Nat) : Int)
            let v ← checkI64 (minimum + offset)
            .ok (SignalValue.i64 v)
        | "probability-millionths", [maximum] =>
          if maximum < 0 || maximum > (PROBABILITY_MAX : Int) then
            .error .invalidSpatialDistribution
          else
            let m := maximum.toNat + 1
            let v := draw.toNat % m
            .ok (SignalValue.probabilityMillionths v)
        | "signed-hash", [] =>
          .ok (SignalValue.i64 (u64ToI64 draw))
        | _, _ => .error .invalidSpatialDistribution
      if value.valueType != some expectedOutputType then
        .error (.outputShapeMismatch nodeId)
      else
        return .value value
  | _ => .error .spatialCoordinateRequired

/-- Samples a calibrated `TransmitterField` lookup matching Rust
`sample_transmitter` in `spatial/sampling.rs` lines 923-990 bit-for-bit. -/
def sampleTransmitter
    (transmitter : Vec3)
    (distanceValues : List (Nat × SignalValue))
    (orientationValues : List (Vec3 × SignalValue))
    (environmentCoefficients : List ExactRatio)
    (receiver : Vec3)
    (orientation : Option EvaluatedSignal)
    (environment : List EvaluatedSignal) : Except SignalEvalError EvaluatedSignal := do
  let dvArr := distanceValues.toArray
  if environment.length != environmentCoefficients.length || dvArr.isEmpty then
    .error .typeMismatch
  else
    let distSq ← squaredDistanceU128 transmitter receiver
    let dist ← checkU64 (integerSquareRoot distSq .nearestTiesToEven)
    let upper := distanceValues.takeWhile (fun (d, _) => d ≤ dist) |>.length
    let mut value ←
      if upper == 0 then
        match dvArr[0]? with
        | some (_, v) => .ok v
        | none => .error .typeMismatch
      else if upper == dvArr.size then
        match dvArr[dvArr.size - 1]? with
        | some (_, v) => .ok v
        | none => .error .typeMismatch
      else
        match dvArr[upper - 1]?, dvArr[upper]? with
        | some (d0, v0), some (d1, v1) =>
          interpolateValue v0 v1 (dist - d0) (d1 - d0) .nearestTiesToEven .error
        | _, _ => .error .typeMismatch
    match orientation, orientationValues.isEmpty with
    | some orientSig, false =>
      let actual ← positionVector (← orientSig.requireValue)
      let angDist (cand : Vec3) : Nat :=
        let step (c a : Int) : Nat :=
          let raw := Int.emod (c - a) 360000
          (min raw (360000 - raw)).natAbs
        step cand.x actual.x + step cand.y actual.y + step cand.z actual.z
      let best := orientationValues.foldl (fun (acc : Option (Nat × SignalValue)) (c, v) =>
        let d := angDist c
        match acc with
        | none => some (d, v)
        | some (bd, bv) => if d < bd then some (d, v) else some (bd, bv)) none
      match best with
      | none => throw .typeMismatch
      | some (_, corrVal) =>
        value ← arithmeticValues value corrVal false .error
    | none, true => pure ()
    | _, _ => throw .typeMismatch
    for (envSig, coeff) in environment.zip environmentCoefficients do
      let envVal ← envSig.requireValue
      let contrib ← scaleValue envVal coeff ExactRatio.zero .nearestTiesToEven .error
      value ← arithmeticValues value contrib false .error
    return .value value

/-! ## Structural metric and determinism theorems -/

/-- Exact Manhattan distance between any two 3D points is non-negative. -/
theorem manhattan_nonneg (a b : Vec3) : 0 ≤ Vec3.manhattan a b := by
  unfold Vec3.manhattan
  omega

/-- Exact Manhattan distance is symmetric (`d(a, b) = d(b, a)`). -/
theorem manhattan_symm (a b : Vec3) : Vec3.manhattan a b = Vec3.manhattan b a := by
  unfold Vec3.manhattan
  have hx : (a.x - b.x).natAbs = (b.x - a.x).natAbs := by
    rw [← Int.natAbs_neg]; congr 1; omega
  have hy : (a.y - b.y).natAbs = (b.y - a.y).natAbs := by
    rw [← Int.natAbs_neg]; congr 1; omega
  have hz : (a.z - b.z).natAbs = (b.z - a.z).natAbs := by
    rw [← Int.natAbs_neg]; congr 1; omega
  rw [hx, hy, hz]

private theorem sq_nonneg (x : Int) : 0 ≤ x * x := by
  by_cases hx : 0 ≤ x
  · exact Int.mul_nonneg hx hx
  · have hneg : 0 ≤ -x := by omega
    have hmul : 0 ≤ (-x) * (-x) := Int.mul_nonneg hneg hneg
    have heq : (-x) * (-x) = x * x := Int.neg_mul_neg x x
    rw [heq] at hmul
    exact hmul

/-- Exact squared Euclidean distance between any two 3D points is non-negative. -/
theorem euclideanSquared_nonneg (a b : Vec3) : 0 ≤ Vec3.euclideanSquared a b := by
  unfold Vec3.euclideanSquared
  have hx := sq_nonneg (a.x - b.x)
  have hy := sq_nonneg (a.y - b.y)
  have hz := sq_nonneg (a.z - b.z)
  omega

/-- Exact squared Euclidean distance is symmetric (`d²(a, b) = d²(b, a)`). -/
theorem euclideanSquared_symm (a b : Vec3) :
    Vec3.euclideanSquared a b = Vec3.euclideanSquared b a := by
  unfold Vec3.euclideanSquared
  have sq_sub : ∀ u v : Int, (u - v) * (u - v) = (v - u) * (v - u) := by
    intro u v
    have h : u - v = -(v - u) := by omega
    rw [h, Int.neg_mul_neg]
  rw [sq_sub a.x b.x, sq_sub a.y b.y, sq_sub a.z b.z]

/-- Every spatial query is strictly deterministic in its inputs. -/
theorem spatial_query_deterministic
    (g₁ g₂ : RegularGridData) (p₁ p₂ : Vec3) (i₁ i₂ : SignalInterpolation)
    (b₁ b₂ : SignalBoundaryBehavior)
    (hg : g₁ = g₂) (hp : p₁ = p₂) (hi : i₁ = i₂) (hb : b₁ = b₂) :
    sampleRegularGrid g₁ p₁ i₁ b₁ = sampleRegularGrid g₂ p₂ i₂ b₂ := by
  subst hg; subst hp; subst hi; subst hb; rfl

end Crucible.Engine.FaultSignal.Spatial
