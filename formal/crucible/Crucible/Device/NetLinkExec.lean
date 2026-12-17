import Crucible.Core.RngExec

/-!
# Byte-exact executable `NetLink` reference engine

Concrete, bit-identical Lean 4 reference model of Crucible's directed network
link (`crates/crucible/crucible-device/src/netlink/link/{emit,frame,corruption,delivery}.rs`,
`netlink/fault.rs`, and `fault.rs`).

Driven directly by M7's `Crucible.Core.RngExec` (`DecisionRng`, `DecisionStream`),
this module reproduces:

* `LinkFrameDrawKey` exact 9-byte event encoding (`direction || u64le(producer_sequence)`),
* `Probability` exact integer fraction (`(draw % denominator) < numerator`,
  zero denominator never fires),
* `jitterShiftTicks` and `reorderShiftTicks` (exact `draw % (window + 1)` with
  `u64::MAX` full-range identity),
* `serializationDelayBitsPerSec` (exact `u128` ceiling division
  `ceil(len_bytes * 8 * 1_000_000_000 * TICKS_PER_NS / bits_per_sec)`),
* `LinkFaults` (`partitioned`, `addedLatencyTicks`, `jitterWindowTicks`,
  `reorderWindowTicks`, `bandwidthBitsPerSec`, `loss`, `additionalLoss`,
  `duplicate`, `duplicateGapTicks`, `corrupt`, `corruptionStrategies`),
* `LinkCorruptionStrategy` (`BitFlip`, `FieldMutation`, `Truncation`),
* `FrameDraws` fixed draw order (`jitter`, `reorder`, `loss`, `additional_loss`,
  `duplicate`, `corrupt`, `corruption_selectors`),
* `PastDeliveryPolicy` (`FailLoud`, `ClampToFuture`) including duplicate-gap
  preservation under `ClampToFuture`,
* `InflightQueue` maintained in canonical `FrameDeliveryKey` order
  `(delivery_icount, src_node, seq)`,
* `emit`, `emitFromRng`, `emitWithEventRng`, `deliverDue` (`advanceTo`),
  `nextDelivery`, and `dropInflight`.

## Theorems

* `LinkFrameDrawKey.encode_size`, `LinkFrameDrawKey.encode_injective`:
  every frame draw key encodes injectively to 9 bytes.
* `Probability.never_never_fires`, `Probability.always_always_fires`,
  `Probability.zero_denom_never_fires`: exact boundary behavior of `Probability.fires`.
* `jitterShiftTicks_le_window`, `reorderShiftTicks_le_window`:
  jitter and reorder shifts stay within `0..=window`.
* `bandwidth_serialization_monotone`, `LinkFaults.serializationDelayTicks_monotone`:
  serialization delay is monotone in payload length.
* `partitioned_drops_frame`: a partitioned link produces zero deliveries and
  leaves link state unchanged.
* `emit_delivery_strictly_after_emit`: every delivery emitted on a valid link
  (positive floor, default frame effects, no past-delivery regression) lands
  strictly after `frame.emitIcount`.
* `emit_deterministic`, `emitFromRng_deterministic`: pure functional determinism.
* `deliverDue_clock_monotone`: `deliverDue` advances the clock monotonically.
-/

namespace Crucible.Device.NetLinkExec

open Crucible.Core.RngExec (DecisionRng DecisionStream u64LE)

/-! ## Constants and arithmetic helpers -/

/-- Exact logical ticks per virtual nanosecond (`crucible_qemu_shmem::TICKS_PER_NS`). -/
def TICKS_PER_NS : UInt64 := 1000

/-- Maximum `UInt64` value (`2^64 - 1`). -/
def U64_MAX_NAT : Nat := (1 <<< 64) - 1

/-- Maximum `UInt64` value as `UInt64`. -/
def U64_MAX : UInt64 := UInt64.ofNat U64_MAX_NAT

/-- Maximum `UInt32` value (`2^32 - 1`). -/
def U32_MAX_NAT : Nat := (1 <<< 32) - 1

/-- Maximum `UInt32` value as `UInt32`. -/
def U32_MAX : UInt32 := UInt32.ofNat U32_MAX_NAT

/-- Maximum `UInt128` value (`2^128 - 1`). -/
def U128_MAX_NAT : Nat := (1 <<< 128) - 1

/-- Checked `UInt64` addition returning `none` on overflow. -/
def u64CheckedAdd (a b : UInt64) : Option UInt64 :=
  if a.toNat + b.toNat ≤ U64_MAX_NAT then
    some (UInt64.ofNat (a.toNat + b.toNat))
  else
    none

/-- Checked `UInt64` subtraction returning `none` on underflow. -/
def u64CheckedSub (a b : UInt64) : Option UInt64 :=
  if b.toNat ≤ a.toNat then
    some (UInt64.ofNat (a.toNat - b.toNat))
  else
    none

/-- Saturating `UInt64` addition. -/
def u64SaturatingAdd (a b : UInt64) : UInt64 :=
  if a.toNat + b.toNat ≤ U64_MAX_NAT then
    UInt64.ofNat (a.toNat + b.toNat)
  else
    U64_MAX

/-- Saturating `UInt32` addition. -/
def u32SaturatingAdd (a b : UInt32) : UInt32 :=
  if a.toNat + b.toNat ≤ U32_MAX_NAT then
    UInt32.ofNat (a.toNat + b.toNat)
  else
    U32_MAX

/-- Checked `UInt32` addition returning `none` on overflow. -/
def u32CheckedAdd (a b : UInt32) : Option UInt32 :=
  if a.toNat + b.toNat ≤ U32_MAX_NAT then
    some (UInt32.ofNat (a.toNat + b.toNat))
  else
    none

/-- XORs byte `idx` of `bs` with `mask` when `idx < bs.size`. -/
def xorByteAt (bs : ByteArray) (idx : Nat) (mask : UInt8) : ByteArray :=
  if h : idx < bs.size then
    ByteArray.mk (bs.data.set idx (bs.data[idx] ^^^ mask))
  else
    bs

/-! ## Event draw key (`LinkFrameDrawKey`) and `DeviceRng` helpers -/

/-- Order-independent identity of one frame's draws on a shared link stream.
Matches `crucible_device::fault::LinkFrameDrawKey`. -/
structure LinkFrameDrawKey where
  /-- `0` for endpoint A to B, `1` for endpoint B to A. -/
  direction : UInt8
  /-- Producer's own monotonic frame sequence number. -/
  producerSequence : UInt64
  deriving BEq, DecidableEq, Repr

namespace LinkFrameDrawKey

/-- Fixed width of `LinkFrameDrawKey.encode` (9 bytes). -/
def ENCODED_LEN : Nat := 9

/-- Canonical 9-byte encoding: `direction || u64le(producerSequence)`. -/
def encode (k : LinkFrameDrawKey) : ByteArray :=
  ByteArray.mk #[k.direction] ++ u64LE k.producerSequence

end LinkFrameDrawKey

/-- Forks an ordinal-addressed per-device RNG stream (`DeviceRng::fork`). -/
def forkDeviceRng (rootSeed : UInt64) (domain name : String) : DecisionStream :=
  (DecisionRng.new rootSeed).forkInDomain domain name

/-- Opens an event-addressed per-frame RNG stream (`DeviceRng::for_event`). -/
def eventDeviceRng (rootSeed : UInt64) (domain name : String) (key : LinkFrameDrawKey) :
    DecisionStream :=
  (DecisionRng.new rootSeed).eventInDomain domain name key.encode

/-- Restores an ordinal-addressed device RNG at `position` (`DeviceRng::restore`). -/
def restoreDeviceRng (rootSeed : UInt64) (domain name : String) (position : UInt64) :
    DecisionStream :=
  (forkDeviceRng rootSeed domain name).advanceBy position

/-! ## Exact integer `Probability` and shift/corruption transforms -/

/-- Bernoulli probability expressed as an exact integer fraction `numerator / denominator`.
Matches `crucible_device::fault::Probability`. -/
structure Probability where
  /-- Favorable outcomes. -/
  numerator : UInt64 := 0
  /-- Total outcomes; zero never fires. -/
  denominator : UInt64 := 1
  deriving BEq, DecidableEq, Repr

namespace Probability

/-- Probability that never fires (`0 / 1`). -/
def NEVER : Probability := { numerator := 0, denominator := 1 }

/-- Probability that always fires (`1 / 1`). -/
def ALWAYS : Probability := { numerator := 1, denominator := 1 }

/-- Exact integer fraction check: `(draw % denominator) < numerator` (zero denominator never fires). -/
def fires (p : Probability) (draw : UInt64) : Bool :=
  if p.denominator == 0 then
    false
  else
    decide ((draw % p.denominator) < p.numerator)

/-- Deterministic non-firing draw fallback used for omitted additional loss draws. -/
def nonFiringDraw (p : Probability) : UInt64 :=
  if p.denominator == 0 || p.numerator >= p.denominator then
    0
  else
    p.numerator

end Probability

/-- Deterministic jitter shift in `0..=windowTicks`, with `U64_MAX` full-range identity. -/
def jitterShiftTicks (draw windowTicks : UInt64) : UInt64 :=
  match u64CheckedAdd windowTicks 1 with
  | some modulus => draw % modulus
  | none => draw

/-- Deterministic reorder shift in `0..=windowTicks`, with `U64_MAX` full-range identity. -/
def reorderShiftTicks (draw windowTicks : UInt64) : UInt64 :=
  match u64CheckedAdd windowTicks 1 with
  | some modulus => draw % modulus
  | none => draw

/-- Flips up to `bitFlips` seeded bit positions in `payload`.
Matches `crucible_device::fault::corrupt_payload`. -/
def corruptPayload (payload : ByteArray) (draws : Array UInt64) (bitFlips : UInt32) : ByteArray :=
  if payload.isEmpty then
    payload
  else
    let totalBits : Nat := payload.size * 8
    let count := min bitFlips.toNat draws.size
    (draws.extract 0 count).foldl
      (fun out draw =>
        let bitIndex := draw.toNat % totalBits
        let byteIdx := bitIndex / 8
        let bitOff := (bitIndex % 8).toUInt8
        xorByteAt out byteIdx ((1 : UInt8) <<< bitOff))
      payload

/-- Concrete payload corruption strategies applied when `LinkFaults.corrupt` fires.
Matches `crucible_device::netlink::fault::LinkCorruptionStrategy`. -/
inductive LinkCorruptionStrategy where
  /-- Flip up to `maxBits` seeded bit positions. -/
  | bitFlip (maxBits : UInt32)
  /-- Flip bit 7 (`0x80`) of one seeded payload byte. -/
  | fieldMutation
  /-- Remove `1..=min(maxBytes, payload.size)` trailing bytes. -/
  | truncation (maxBytes : UInt64)
  deriving BEq, DecidableEq, Repr

namespace LinkCorruptionStrategy

/-- Number of selector draws consumed by this corruption strategy. -/
def selectorDraws : LinkCorruptionStrategy → UInt32
  | .bitFlip maxBits => maxBits
  | .fieldMutation => 1
  | .truncation _ => 1

end LinkCorruptionStrategy

/-- Checked `u128` ceiling division for serialization delay in ticks:
`ceil(lenBytes * 8 * 1_000_000_000 * TICKS_PER_NS / bitsPerSec)`.
Returns `none` when `bitsPerSec == 0` or the result overflows `u128` / `u64`. -/
def checkedSerializationDelayBitsPerSec (lenBytes bitsPerSec : UInt64) : Option UInt64 :=
  if bitsPerSec == 0 then
    none
  else if lenBytes.toNat * 8 * 1000000000 * TICKS_PER_NS.toNat > U128_MAX_NAT then
    none
  else if lenBytes.toNat * 8 * 1000000000 * TICKS_PER_NS.toNat + (bitsPerSec.toNat - 1) > U128_MAX_NAT then
    none
  else if (lenBytes.toNat * 8 * 1000000000 * TICKS_PER_NS.toNat + (bitsPerSec.toNat - 1)) / bitsPerSec.toNat ≤ U64_MAX_NAT then
    some (UInt64.ofNat ((lenBytes.toNat * 8 * 1000000000 * TICKS_PER_NS.toNat + (bitsPerSec.toNat - 1)) / bitsPerSec.toNat))
  else
    none

/-- Saturating serialization delay in ticks for one bit-rate cap. -/
def serializationDelayBitsPerSec (lenBytes bitsPerSec : UInt64) : UInt64 :=
  (checkedSerializationDelayBitsPerSec lenBytes bitsPerSec).getD U64_MAX

/-! ## `LinkFaults`, `FrameDraws`, and payload corruption -/

/-- Effective fault table for a directed network link.
Matches `crucible_device::netlink::fault::LinkFaults`. -/
structure LinkFaults where
  partitioned : Bool := false
  addedLatencyTicks : UInt64 := 0
  jitterWindowTicks : UInt64 := 0
  reorderWindowTicks : UInt64 := 0
  bandwidthBitsPerSec : List UInt64 := []
  loss : Probability := Probability.NEVER
  additionalLoss : List Probability := []
  duplicate : Probability := Probability.NEVER
  duplicateGapTicks : UInt64 := 0
  corrupt : Probability := Probability.NEVER
  corruptionStrategies : List LinkCorruptionStrategy := []
  deriving BEq, DecidableEq, Repr

namespace LinkFaults

/-- Fault-free link table. -/
def none : LinkFaults := {}

/-- Whether any active fault raises the conservative minimum latency bound. -/
def affectsLatency (f : LinkFaults) : Bool :=
  f.addedLatencyTicks != 0

/-- Bottleneck active bandwidth cap in bits per second (`min` of active caps),
or `Option.none` when no bandwidth limit is active. -/
def effectiveBandwidthBitsPerSec (f : LinkFaults) : Option UInt64 :=
  f.bandwidthBitsPerSec.foldl
    (fun acc bps =>
      match acc with
      | Option.none => Option.some bps
      | Option.some cur => Option.some (if bps < cur then bps else cur))
    Option.none

/-- Serialization delay in ticks at the bottleneck active bandwidth cap.
Multiple active caps bottleneck on `min(bandwidthBitsPerSec)` rather than
summing separate delays. -/
def serializationDelayTicks (f : LinkFaults) (lenBytes : UInt64) : UInt64 :=
  match f.effectiveBandwidthBitsPerSec with
  | Option.none => 0
  | Option.some bps => serializationDelayBitsPerSec lenBytes bps

/-- Evaluates primary and additional overlapping loss probabilities in stored order. -/
def lossFires (f : LinkFaults) (lossDraw : UInt64) (additionalLossDraws : Array UInt64) : Bool :=
  if f.loss.fires lossDraw then
    true
  else
    let rec go (idx : Nat) : List Probability → Bool
      | [] => false
      | p :: rest =>
        let draw :=
          if h : idx < additionalLossDraws.size then
            additionalLossDraws[idx]
          else
            p.nonFiringDraw
        if p.fires draw then true else go (idx + 1) rest
    go 0 f.additionalLoss

/-- Total number of corruption selector draws needed per frame. -/
def corruptionSelectorDraws (f : LinkFaults) : UInt32 :=
  f.corruptionStrategies.foldl
    (fun total s => u32SaturatingAdd total s.selectorDraws)
    0

end LinkFaults

/-- Applies all configured corruption strategies in declaration order.
Matches `netlink/link/corruption.rs::corrupt_link_payload`. -/
def corruptLinkPayload
    (faults : LinkFaults)
    (payload : ByteArray)
    (bitDraws : Array UInt64) : ByteArray :=
  let step (acc : ByteArray × Nat) (strategy : LinkCorruptionStrategy) : ByteArray × Nat :=
    let (out, drawOffset) := acc
    match strategy with
    | .bitFlip maxBits =>
      let count := maxBits.toNat
      let endIdx := min (drawOffset + count) bitDraws.size
      let slice := bitDraws.extract drawOffset endIdx
      (corruptPayload out slice maxBits, drawOffset + count)
    | .fieldMutation =>
      let draw := if h : drawOffset < bitDraws.size then bitDraws[drawOffset] else 0
      let nextOut :=
        if out.isEmpty then
          out
        else
          xorByteAt out (draw.toNat % out.size) 0x80
      (nextOut, drawOffset + 1)
    | .truncation maxBytes =>
      let draw := if h : drawOffset < bitDraws.size then bitDraws[drawOffset] else 0
      let limit := min maxBytes.toNat out.size
      let nextOut :=
        if limit == 0 then
          out
        else
          let remove := (draw.toNat % limit) + 1
          out.extract 0 (out.size - remove)
      (nextOut, drawOffset + 1)
  (faults.corruptionStrategies.foldl step (payload, 0)).1

/-- Injected RNG draws consumed during one frame's resolution, in fixed model order.
Matches `crucible_device::netlink::link::FrameDraws`. -/
structure FrameDraws where
  jitter : UInt64 := 0
  reorder : UInt64 := 0
  loss : UInt64 := 0
  additionalLoss : Array UInt64 := #[]
  duplicate : UInt64 := 0
  corrupt : UInt64 := 0
  corruptionSelectors : Array UInt64 := #[]
  deriving BEq, DecidableEq, Repr

namespace FrameDraws

/-- Draws `n` consecutive `UInt64` values from `s`. -/
private def drawArray (s : DecisionStream) (n : Nat) : Array UInt64 × DecisionStream :=
  let rec go : Nat → DecisionStream → Array UInt64 → Array UInt64 × DecisionStream
    | 0, cur, acc => (acc, cur)
    | k + 1, cur, acc =>
      let (v, next) := cur.nextU64
      go k next (acc.push v)
  go n s (Array.mkEmpty n)

/-- Draws one frame's complete `FrameDraws` in exact model order:
`jitter`, `reorder`, `loss`, `additional_loss`, `duplicate`, `corrupt`,
`corruption_selectors`. -/
def fromRngForFaults (s : DecisionStream) (faults : LinkFaults) :
    FrameDraws × DecisionStream :=
  let (jitter, s1) := s.nextU64
  let (reorder, s2) := s1.nextU64
  let (loss, s3) := s2.nextU64
  let (additionalLoss, s4) := drawArray s3 faults.additionalLoss.length
  let (duplicate, s5) := s4.nextU64
  let (corrupt, s6) := s5.nextU64
  let (corruptionSelectors, s7) := drawArray s6 faults.corruptionSelectorDraws.toNat
  ({ jitter, reorder, loss, additionalLoss, duplicate, corrupt, corruptionSelectors }, s7)

end FrameDraws

/-! ## Frames, delivery keys, in-flight queue, and `NetLinkState` -/

/-- Pre-resolved signal-adapter effects attached to one emitted frame.
Matches `crucible_device::netlink::link::ResolvedNetworkFrameEffects`. -/
structure ResolvedNetworkFrameEffects where
  latencyDeltaTicks : Int := 0
  additionalDelayTicks : UInt64 := 0
  serializationRateCapBps : Option UInt64 := none
  serializationAccounted : Bool := false
  drop : Bool := false
  duplicateGapsTicks : List UInt64 := []
  deriving BEq, DecidableEq, Repr

/-- A frame emitted by the link's source node at `emitIcount`. -/
structure Frame where
  emitIcount : UInt64
  frameId : UInt32
  payload : ByteArray
  resolvedEffects : ResolvedNetworkFrameEffects := {}
  deriving BEq, DecidableEq

/-- Policy when a resolved delivery lands at or before the consumer frontier. -/
inductive PastDeliveryPolicy where
  | failLoud
  | clampToFuture
  deriving BEq, DecidableEq, Repr

/-- Canonical total-order key for frames delivered to a consumer:
`(deliveryIcount, srcNode, seq)`. Matches `crucible_qemu_shmem::FrameDeliveryKey`. -/
structure FrameDeliveryKey where
  deliveryIcount : UInt64
  srcNode : UInt32
  seq : UInt32
  deriving BEq, DecidableEq, Repr

namespace FrameDeliveryKey

/-- Lexicographical `≤` matching Rust `#[derive(Ord)]` on `FrameDeliveryKey`. -/
def le (a b : FrameDeliveryKey) : Bool :=
  if a.deliveryIcount != b.deliveryIcount then
    a.deliveryIcount < b.deliveryIcount
  else if a.srcNode != b.srcNode then
    a.srcNode < b.srcNode
  else
    a.seq <= b.seq

/-- Lexicographical `<` matching Rust `#[derive(Ord)]` on `FrameDeliveryKey`. -/
def lt (a b : FrameDeliveryKey) : Bool :=
  if a.deliveryIcount != b.deliveryIcount then
    a.deliveryIcount < b.deliveryIcount
  else if a.srcNode != b.srcNode then
    a.srcNode < b.srcNode
  else
    a.seq < b.seq

end FrameDeliveryKey

/-- A scheduled or delivered frame carried by the link. -/
structure Delivery where
  key : FrameDeliveryKey
  frameId : UInt32
  payload : ByteArray
  deriving BEq, DecidableEq

/-- Ordered in-flight queue keyed by `FrameDeliveryKey`.
Matches `crucible_device::inflight::InflightQueue`. -/
structure InflightQueue where
  entries : List Delivery := []
  deriving BEq, DecidableEq

namespace InflightQueue

/-- Empty in-flight queue. -/
def empty : InflightQueue := { entries := [] }

/-- Number of frames currently in flight. -/
def len (q : InflightQueue) : Nat := q.entries.length

/-- Earliest delivery icount in the queue, or `none` if empty. -/
def nextExactLocalEvent (q : InflightQueue) : Option UInt64 :=
  q.entries.head?.map (fun d => d.key.deliveryIcount)

/-- Stable insertion preserving ascending `FrameDeliveryKey` order
(places new entry immediately after all existing entries with `existing.key ≤ d.key`). -/
def insert (q : InflightQueue) (d : Delivery) : InflightQueue :=
  let rec go : List Delivery → List Delivery
    | [] => [d]
    | x :: xs =>
      if x.key.le d.key then
        x :: go xs
      else
        d :: x :: xs
  { entries := go q.entries }

/-- Removes and returns all entries with `deliveryIcount ≤ limit` in delivery order. -/
def drainDue (q : InflightQueue) (limit : UInt64) : List Delivery × InflightQueue :=
  let rec go : List Delivery → List Delivery × List Delivery
    | [] => ([], [])
    | x :: xs =>
      if x.key.deliveryIcount <= limit then
        let (due, future) := go xs
        (x :: due, future)
      else
        ([], x :: xs)
  let (due, future) := go q.entries
  (due, { entries := future })

/-- Removes and returns all entries in delivery order. -/
def drainAll (q : InflightQueue) : List Delivery × InflightQueue :=
  (q.entries, empty)

end InflightQueue

/-- Errors returned by `NetLinkState` operations. -/
inductive NetLinkError where
  | linkLatencyBelowFloor (baseLatencyTicks floorTicks : UInt64)
  | tickOverflow (baseTick deltaTicks : UInt64)
  | responseSequenceOverflow (sequence : UInt32)
  | deliveryReorderedIntoPast (deliveryIcount consumerFrontier : UInt64)
  | clockRegression (currentIcount limitIcount : UInt64)
  deriving BEq, DecidableEq, Repr

/-- Complete deterministic state of one directed network link.
Matches `crucible_device::netlink::link::NetLink`. -/
structure NetLinkState where
  currentIcount : UInt64 := 0
  srcNode : UInt32
  baseLatencyTicks : UInt64
  floorTicks : UInt64
  faults : LinkFaults := LinkFaults.none
  nextSeq : UInt32 := 0
  lookaheadRecomputePending : Bool := false
  rngPosition : UInt64 := 0
  txFreeAt : UInt64 := 0
  inflight : InflightQueue := InflightQueue.empty
  deriving BEq, DecidableEq

namespace NetLinkState

/-- Constructs a directed link, rejecting zero floor or `baseLatencyTicks < floorTicks`. -/
def new
    (srcNode : UInt32)
    (baseLatencyTicks floorTicks : UInt64)
    (faults : LinkFaults := LinkFaults.none) : Except NetLinkError NetLinkState :=
  if floorTicks == 0 || baseLatencyTicks < floorTicks then
    .error (.linkLatencyBelowFloor baseLatencyTicks floorTicks)
  else
    .ok { srcNode, baseLatencyTicks, floorTicks, faults }

/-- Effective conservative minimum latency: `max(base + added, floor)` (saturating add). -/
def effectiveLatencyTicks (s : NetLinkState) : UInt64 :=
  let raised := u64SaturatingAdd s.baseLatencyTicks s.faults.addedLatencyTicks
  if raised < s.floorTicks then s.floorTicks else raised

/-- Replaces the fault table, raising `lookaheadRecomputePending` when `addedLatencyTicks` changes. -/
def setFaults (s : NetLinkState) (faults : LinkFaults) : NetLinkState :=
  let changed := s.faults.addedLatencyTicks != faults.addedLatencyTicks
  { s with
    faults
    lookaheadRecomputePending := s.lookaheadRecomputePending || changed }

/-- Takes and clears `lookaheadRecomputePending`. -/
def takeLookaheadRecompute (s : NetLinkState) : Bool × NetLinkState :=
  (s.lookaheadRecomputePending, { s with lookaheadRecomputePending := false })

/-- Enforces that `deliveryIcount` lies strictly in the consumer's future. -/
def guardFuture
    (s : NetLinkState)
    (deliveryIcount : UInt64)
    (policy : PastDeliveryPolicy) : Except NetLinkError UInt64 :=
  if deliveryIcount > s.currentIcount then
    .ok deliveryIcount
  else
    match policy with
    | .failLoud => .error (.deliveryReorderedIntoPast deliveryIcount s.currentIcount)
    | .clampToFuture => .ok (u64SaturatingAdd s.currentIcount 1)

/-- Appends one delivery to the in-flight queue and increments `nextSeq` (wrapping u32). -/
def enqueueDelivery
    (s : NetLinkState)
    (deliveryIcount : UInt64)
    (frameId : UInt32)
    (payload : ByteArray) : Delivery × NetLinkState :=
  let key : FrameDeliveryKey := {
    deliveryIcount
    srcNode := s.srcNode
    seq := s.nextSeq
  }
  let delivery : Delivery := { key, frameId, payload }
  let nextState := {
    s with
    nextSeq := s.nextSeq + 1
    inflight := s.inflight.insert delivery
  }
  (delivery, nextState)

/-- Enqueues a list of planned `(deliveryIcount, payload)` pairs in order. -/
def enqueuePlanned
    (s : NetLinkState)
    (frameId : UInt32) : List (UInt64 × ByteArray) → List Delivery × NetLinkState
  | [] => ([], s)
  | (icount, bytes) :: rest =>
    let (d, s1) := s.enqueueDelivery icount frameId bytes
    let (ds, s2) := s1.enqueuePlanned frameId rest
    (d :: ds, s2)

/-- Resolves one duplicate delivery coordinate preserving `duplicate_gap_ticks`
relative to the unguarded primary coordinate. -/
def resolveDuplicateIcount
    (s : NetLinkState)
    (emitIcount deliveryIcountRaw deliveryIcount gapTicks : UInt64)
    (policy : PastDeliveryPolicy) : Except NetLinkError UInt64 :=
  match u64CheckedAdd deliveryIcountRaw gapTicks with
  | none => .error (.tickOverflow emitIcount gapTicks)
  | some dupRaw =>
    match s.guardFuture dupRaw policy with
    | .error e => .error e
    | .ok dupGuarded =>
      match u64CheckedSub dupRaw deliveryIcountRaw with
      | none => .error (.tickOverflow emitIcount gapTicks)
      | some rawGap =>
        let gapIcount := if rawGap < 1 then 1 else rawGap
        match u64CheckedAdd deliveryIcount gapIcount with
        | none => .error (.tickOverflow emitIcount gapTicks)
        | some dupFloor =>
          .ok (if dupGuarded < dupFloor then dupFloor else dupGuarded)

/-- Resolves additional duplicate gaps carried on `frame.resolvedEffects`. -/
def resolveExtraDuplicates
    (s : NetLinkState)
    (emitIcount deliveryIcountRaw deliveryIcount : UInt64)
    (payload : ByteArray)
    (policy : PastDeliveryPolicy) :
    List UInt64 → Except NetLinkError (List (UInt64 × ByteArray))
  | [] => .ok []
  | gapTicks :: rest =>
    match s.resolveDuplicateIcount emitIcount deliveryIcountRaw deliveryIcount gapTicks policy with
    | .error e => .error e
    | .ok icount =>
      match s.resolveExtraDuplicates emitIcount deliveryIcountRaw deliveryIcount payload policy rest with
      | .error e => .error e
      | .ok tail => .ok ((icount, payload) :: tail)

/-- Resolves clamped per-frame effective latency in ticks. -/
def resolveEffLatency (s : NetLinkState) (frame : Frame) : Except NetLinkError UInt64 :=
  let baseLatency := s.effectiveLatencyTicks
  let adjustedInt : Int := Int.ofNat baseLatency.toNat + frame.resolvedEffects.latencyDeltaTicks
  let floorInt : Int := Int.ofNat s.floorTicks.toNat
  let clampedInt : Int := if adjustedInt < floorInt then floorInt else adjustedInt
  match clampedInt with
  | Int.ofNat n =>
    if n ≤ U64_MAX_NAT then
      .ok (UInt64.ofNat n)
    else
      .error (.tickOverflow frame.emitIcount baseLatency)
  | Int.negSucc _ => .error (.tickOverflow frame.emitIcount baseLatency)

/-- Resolves per-frame serialization delay in ticks using the bottleneck active
bandwidth cap (combining link faults and per-frame `serializationRateCapBps`). -/
def resolveSerialization (s : NetLinkState) (frame : Frame) : Except NetLinkError UInt64 :=
  let baseLatency := s.effectiveLatencyTicks
  let len : UInt64 := UInt64.ofNat frame.payload.size
  let baseSerialization : UInt64 :=
    if frame.resolvedEffects.serializationAccounted then
      0
    else
      s.faults.serializationDelayTicks len
  if frame.resolvedEffects.serializationAccounted then
    .ok (0 : UInt64)
  else
    match frame.resolvedEffects.serializationRateCapBps with
    | none => .ok baseSerialization
    | some rate =>
      match checkedSerializationDelayBitsPerSec len rate with
      | some capDelay =>
        .ok (if baseSerialization < capDelay then capDelay else baseSerialization)
      | none => .error (.tickOverflow frame.emitIcount baseLatency)

/-- Resolves the transmitter serialization completion tick `tx_end = max(tx_free_at, emit) + ser`. -/
def resolveTxEnd (s : NetLinkState) (emitIcount serialization : UInt64) : Except NetLinkError UInt64 :=
  let txStart : UInt64 := if s.txFreeAt < emitIcount then emitIcount else s.txFreeAt
  match u64CheckedAdd txStart serialization with
  | some v => .ok v
  | none => .error (.tickOverflow txStart serialization)

/-- Resolves and enqueues one emitted frame using injected `FrameDraws`.
Matches `crates/crucible/crucible-device/src/netlink/link/emit.rs::NetLink::emit`. -/
def emit
    (s : NetLinkState)
    (frame : Frame)
    (draws : FrameDraws)
    (policy : PastDeliveryPolicy) : Except NetLinkError (List Delivery × NetLinkState) := do
  if s.faults.partitioned || frame.resolvedEffects.drop then
    return ([], s)

  let baseLatency := s.effectiveLatencyTicks
  let effLatencyTicks ← s.resolveEffLatency frame
  let serialization ← s.resolveSerialization frame
  let txEnd ← s.resolveTxEnd frame.emitIcount serialization

  let jitter := jitterShiftTicks draws.jitter s.faults.jitterWindowTicks
  let reorder := reorderShiftTicks draws.reorder s.faults.reorderWindowTicks

  let deliveryDelayTicks ←
    match u64CheckedAdd jitter reorder with
    | some v => .ok v
    | none => .error (.tickOverflow frame.emitIcount baseLatency)
  let afterLatency ←
    match u64CheckedAdd txEnd effLatencyTicks with
    | some v => .ok v
    | none => .error (.tickOverflow txEnd effLatencyTicks)
  let afterLinkDelay ←
    match u64CheckedAdd afterLatency deliveryDelayTicks with
    | some v => .ok v
    | none => .error (.tickOverflow afterLatency deliveryDelayTicks)
  let deliveryIcountRaw ←
    match u64CheckedAdd afterLinkDelay frame.resolvedEffects.additionalDelayTicks with
    | some v => .ok v
    | none => .error (.tickOverflow afterLinkDelay frame.resolvedEffects.additionalDelayTicks)

  let deliveryIcount ← s.guardFuture deliveryIcountRaw policy

  if s.faults.lossFires draws.loss draws.additionalLoss then
    return ([], s)

  let payload :=
    if s.faults.corrupt.fires draws.corrupt then
      corruptLinkPayload s.faults frame.payload draws.corruptionSelectors
    else
      frame.payload

  let dupPlanned ←
    if s.faults.duplicate.fires draws.duplicate then
      match s.resolveDuplicateIcount frame.emitIcount deliveryIcountRaw deliveryIcount
          s.faults.duplicateGapTicks policy with
      | .error e => .error e
      | .ok dupIcount => .ok [(dupIcount, payload)]
    else
      .ok []

  let extraPlanned ←
    s.resolveExtraDuplicates frame.emitIcount deliveryIcountRaw deliveryIcount payload policy
      frame.resolvedEffects.duplicateGapsTicks

  let planned : List (UInt64 × ByteArray) := (deliveryIcount, payload) :: (dupPlanned ++ extraPlanned)

  if planned.length > U32_MAX_NAT then
    .error (.responseSequenceOverflow s.nextSeq)
  else
    match u32CheckedAdd s.nextSeq (UInt32.ofNat planned.length) with
    | none => .error (.responseSequenceOverflow s.nextSeq)
    | some _ =>
      let sWithTx := { s with txFreeAt := txEnd }
      .ok (sWithTx.enqueuePlanned frame.frameId planned)

/-- Resolves one emitted frame drawing directly from a counter-addressed `DecisionStream`.
Matches `NetLink::emit_with_rng_draws`. -/
def emitFromRng
    (s : NetLinkState)
    (frame : Frame)
    (rng : DecisionStream)
    (policy : PastDeliveryPolicy) :
    Except NetLinkError (List Delivery × FrameDraws × NetLinkState × DecisionStream) := do
  let (draws, nextRng) := FrameDraws.fromRngForFaults rng s.faults
  let (deliveries, nextState) ← s.emit frame draws policy
  return (deliveries, draws, { nextState with rngPosition := nextRng.draws }, nextRng)

/-- Resolves one emitted frame drawing from an event-addressed `DecisionStream`
opened with `LinkFrameDrawKey`. Matches `NetLink::emit_with_event_rng_draws`. -/
def emitWithEventRng
    (s : NetLinkState)
    (frame : Frame)
    (rng : DecisionStream)
    (cursor : UInt64)
    (policy : PastDeliveryPolicy) :
    Except NetLinkError (List Delivery × FrameDraws × NetLinkState) := do
  let (draws, nextRng) := FrameDraws.fromRngForFaults rng s.faults
  let (deliveries, nextState) ← s.emit frame draws policy
  return (deliveries, draws, { nextState with rngPosition := u64SaturatingAdd cursor nextRng.draws })

/-- Advances the link clock to `limit` and drains every delivery with `deliveryIcount ≤ limit`
in canonical `FrameDeliveryKey` order. Matches `NetLink::advance_to`. -/
def deliverDue (s : NetLinkState) (limit : UInt64) :
    Except NetLinkError (List Delivery × NetLinkState) :=
  if limit < s.currentIcount then
    .error (.clockRegression s.currentIcount limit)
  else
    let (due, nextQueue) := s.inflight.drainDue limit
    .ok (due, { s with currentIcount := limit, inflight := nextQueue })

/-- Pops the earliest in-flight frame with `deliveryIcount ≤ limit` without advancing the clock. -/
def nextDelivery (s : NetLinkState) (limit : UInt64) : Option Delivery × NetLinkState :=
  match s.inflight.entries with
  | [] => (none, s)
  | head :: rest =>
    if head.key.deliveryIcount <= limit then
      (some head, { s with inflight := { entries := rest } })
    else
      (none, s)

/-- Drops and returns every in-flight frame in delivery order. -/
def dropInflight (s : NetLinkState) : List Delivery × NetLinkState :=
  let (dropped, nextQueue) := s.inflight.drainAll
  (dropped, { s with inflight := nextQueue })

end NetLinkState

/-! ## Safety and refinement theorems -/

/-- Every `LinkFrameDrawKey` encodes to exactly 9 bytes. -/
theorem LinkFrameDrawKey.encode_size (k : LinkFrameDrawKey) :
    k.encode.size = LinkFrameDrawKey.ENCODED_LEN := by
  simp [LinkFrameDrawKey.encode, LinkFrameDrawKey.ENCODED_LEN, u64LE, ByteArray.size]

private theorem u64_byte_nat (v k : UInt64) (hk : k.toNat < 64) :
    (((v >>> k) &&& 0xFF).toUInt8).toNat = (v.toNat / 2 ^ k.toNat) % 256 := by
  have hk_mod : k.toNat % 64 = k.toNat := Nat.mod_eq_of_lt hk
  have h0 : (((v >>> k) &&& 0xFF).toUInt8).toNat = ((v >>> k) &&& 0xFF).toNat % 256 := by
    rw [UInt64.toNat_toUInt8]
  rw [h0, UInt64.toNat_and, UInt64.toNat_shiftRight, hk_mod, Nat.shiftRight_eq_div_pow]
  have h255 : (0xFF : UInt64).toNat = 2 ^ 8 - 1 := by decide
  rw [h255, Nat.and_two_pow_sub_one_eq_mod]
  exact Nat.mod_eq_of_lt (Nat.mod_lt _ (by decide))

private theorem u64_eq_of_bytes (a b : UInt64)
    (h0 : (a &&& 0xFF).toUInt8 = (b &&& 0xFF).toUInt8)
    (h1 : ((a >>> 8) &&& 0xFF).toUInt8 = ((b >>> 8) &&& 0xFF).toUInt8)
    (h2 : ((a >>> 16) &&& 0xFF).toUInt8 = ((b >>> 16) &&& 0xFF).toUInt8)
    (h3 : ((a >>> 24) &&& 0xFF).toUInt8 = ((b >>> 24) &&& 0xFF).toUInt8)
    (h4 : ((a >>> 32) &&& 0xFF).toUInt8 = ((b >>> 32) &&& 0xFF).toUInt8)
    (h5 : ((a >>> 40) &&& 0xFF).toUInt8 = ((b >>> 40) &&& 0xFF).toUInt8)
    (h6 : ((a >>> 48) &&& 0xFF).toUInt8 = ((b >>> 48) &&& 0xFF).toUInt8)
    (h7 : ((a >>> 56) &&& 0xFF).toUInt8 = ((b >>> 56) &&& 0xFF).toUInt8) :
    a = b := by
  have hb0 : a.toNat % 256 = b.toNat % 256 := by
    have h := congrArg UInt8.toNat h0
    have ha : ((a &&& 0xFF).toUInt8).toNat = a.toNat % 256 := by
      have := u64_byte_nat a 0 (by decide)
      simpa using this
    have hb : ((b &&& 0xFF).toUInt8).toNat = b.toNat % 256 := by
      have := u64_byte_nat b 0 (by decide)
      simpa using this
    omega
  have hb1 : (a.toNat / 2 ^ 8) % 256 = (b.toNat / 2 ^ 8) % 256 := by
    have h := congrArg UInt8.toNat h1
    rw [u64_byte_nat a 8 (by decide), u64_byte_nat b 8 (by decide)] at h; exact h
  have hb2 : (a.toNat / 2 ^ 16) % 256 = (b.toNat / 2 ^ 16) % 256 := by
    have h := congrArg UInt8.toNat h2
    rw [u64_byte_nat a 16 (by decide), u64_byte_nat b 16 (by decide)] at h; exact h
  have hb3 : (a.toNat / 2 ^ 24) % 256 = (b.toNat / 2 ^ 24) % 256 := by
    have h := congrArg UInt8.toNat h3
    rw [u64_byte_nat a 24 (by decide), u64_byte_nat b 24 (by decide)] at h; exact h
  have hb4 : (a.toNat / 2 ^ 32) % 256 = (b.toNat / 2 ^ 32) % 256 := by
    have h := congrArg UInt8.toNat h4
    rw [u64_byte_nat a 32 (by decide), u64_byte_nat b 32 (by decide)] at h; exact h
  have hb5 : (a.toNat / 2 ^ 40) % 256 = (b.toNat / 2 ^ 40) % 256 := by
    have h := congrArg UInt8.toNat h5
    rw [u64_byte_nat a 40 (by decide), u64_byte_nat b 40 (by decide)] at h; exact h
  have hb6 : (a.toNat / 2 ^ 48) % 256 = (b.toNat / 2 ^ 48) % 256 := by
    have h := congrArg UInt8.toNat h6
    rw [u64_byte_nat a 48 (by decide), u64_byte_nat b 48 (by decide)] at h; exact h
  have hb7 : (a.toNat / 2 ^ 56) % 256 = (b.toNat / 2 ^ 56) % 256 := by
    have h := congrArg UInt8.toNat h7
    rw [u64_byte_nat a 56 (by decide), u64_byte_nat b 56 (by decide)] at h; exact h
  have haLt : a.toNat < 2 ^ 64 := a.toNat_lt
  have hbLt : b.toNat < 2 ^ 64 := b.toNat_lt
  exact UInt64.toNat_inj.mp (by omega)

/-- `LinkFrameDrawKey.encode` is injective: distinct keys produce distinct 9-byte encodings. -/
theorem LinkFrameDrawKey.encode_injective (k₁ k₂ : LinkFrameDrawKey)
    (h : k₁.encode = k₂.encode) : k₁ = k₂ := by
  have hdata : k₁.encode.data.toList = k₂.encode.data.toList :=
    congrArg (fun b => b.data.toList) h
  cases k₁ with
  | mk d₁ s₁ =>
    cases k₂ with
    | mk d₂ s₂ =>
      simp only [LinkFrameDrawKey.encode, u64LE, ByteArray.data_append,
        Array.toList_append, List.cons_append, List.nil_append, List.cons.injEq] at hdata
      rcases hdata with ⟨hd, hb0, hb1, hb2, hb3, hb4, hb5, hb6, hb7, _⟩
      have hs : s₁ = s₂ := u64_eq_of_bytes s₁ s₂ hb0 hb1 hb2 hb3 hb4 hb5 hb6 hb7
      subst hd
      subst hs
      rfl

/-- `Probability.NEVER` never fires for any draw. -/
theorem Probability.never_never_fires (draw : UInt64) :
    Probability.NEVER.fires draw = false := by
  simp [Probability.NEVER, Probability.fires]

/-- `Probability.ALWAYS` always fires for any draw. -/
theorem Probability.always_always_fires (draw : UInt64) :
    Probability.ALWAYS.fires draw = true := by
  simp [Probability.ALWAYS, Probability.fires]

/-- A zero denominator never fires regardless of numerator or draw. -/
theorem Probability.zero_denom_never_fires (num draw : UInt64) :
    ({ numerator := num, denominator := 0 } : Probability).fires draw = false := by
  simp [Probability.fires]

private theorem u64_ofNat_toNat_le (n : Nat) (h : n ≤ U64_MAX_NAT) :
    (UInt64.ofNat n).toNat = n := by
  have hlt : n < 2 ^ 64 := by unfold U64_MAX_NAT at h; omega
  rw [UInt64.toNat_ofNat', Nat.mod_eq_of_lt hlt]

private theorem u64_max_toNat : U64_MAX.toNat = U64_MAX_NAT := by
  unfold U64_MAX
  exact u64_ofNat_toNat_le U64_MAX_NAT (Nat.le_refl _)

/-- Every jitter shift stays within `0..=windowTicks`. -/
theorem jitterShiftTicks_le_window (draw windowTicks : UInt64) :
    (jitterShiftTicks draw windowTicks).toNat ≤ windowTicks.toNat := by
  unfold jitterShiftTicks u64CheckedAdd
  have h1 : (1 : UInt64).toNat = 1 := rfl
  rw [h1]
  by_cases hle : windowTicks.toNat + 1 ≤ U64_MAX_NAT
  · simp only [hle, ↓reduceIte]
    rw [UInt64.toNat_mod, u64_ofNat_toNat_le _ hle]
    have hmod : draw.toNat % (windowTicks.toNat + 1) < windowTicks.toNat + 1 :=
      Nat.mod_lt draw.toNat (by omega)
    omega
  · simp only [hle, ↓reduceIte]
    have hmax : windowTicks.toNat = U64_MAX_NAT := by
      have hlt := windowTicks.toNat_lt
      unfold U64_MAX_NAT at hle ⊢
      omega
    have hdraw := draw.toNat_lt
    unfold U64_MAX_NAT at hmax
    omega

/-- Every reorder shift stays within `0..=windowTicks`. -/
theorem reorderShiftTicks_le_window (draw windowTicks : UInt64) :
    (reorderShiftTicks draw windowTicks).toNat ≤ windowTicks.toNat :=
  jitterShiftTicks_le_window draw windowTicks

private theorem u64SaturatingAdd_mono {a₁ a₂ b₁ b₂ : UInt64}
    (ha : a₁.toNat ≤ a₂.toNat) (hb : b₁.toNat ≤ b₂.toNat) :
    (u64SaturatingAdd a₁ b₁).toNat ≤ (u64SaturatingAdd a₂ b₂).toNat := by
  unfold u64SaturatingAdd
  split <;> split
  · rename_i h1 h2
    rw [u64_ofNat_toNat_le _ h1, u64_ofNat_toNat_le _ h2]
    omega
  · rename_i h1 _
    rw [u64_ofNat_toNat_le _ h1, u64_max_toNat]
    exact h1
  · rename_i h1 h2
    omega
  · exact Nat.le_refl _

private theorem toNat_serializationDelayBitsPerSec (lenBytes bitsPerSec : UInt64) :
    (serializationDelayBitsPerSec lenBytes bitsPerSec).toNat =
      if bitsPerSec == 0 then U64_MAX_NAT
      else if lenBytes.toNat * 8 * 1000000000 * TICKS_PER_NS.toNat > U128_MAX_NAT then U64_MAX_NAT
      else if lenBytes.toNat * 8 * 1000000000 * TICKS_PER_NS.toNat + (bitsPerSec.toNat - 1) > U128_MAX_NAT then U64_MAX_NAT
      else min ((lenBytes.toNat * 8 * 1000000000 * TICKS_PER_NS.toNat + (bitsPerSec.toNat - 1)) / bitsPerSec.toNat) U64_MAX_NAT := by
  unfold serializationDelayBitsPerSec checkedSerializationDelayBitsPerSec
  by_cases h0 : (bitsPerSec == 0) = true
  · simp [h0, u64_max_toNat]
  · simp only [h0, Bool.false_eq_true, ↓reduceIte]
    by_cases h1 : lenBytes.toNat * 8 * 1000000000 * TICKS_PER_NS.toNat > U128_MAX_NAT
    · simp [h1, u64_max_toNat]
    · simp only [h1, ↓reduceIte]
      by_cases h2 : lenBytes.toNat * 8 * 1000000000 * TICKS_PER_NS.toNat + (bitsPerSec.toNat - 1) > U128_MAX_NAT
      · simp [h2, u64_max_toNat]
      · simp only [h2, ↓reduceIte]
        by_cases h3 : (lenBytes.toNat * 8 * 1000000000 * TICKS_PER_NS.toNat + (bitsPerSec.toNat - 1)) / bitsPerSec.toNat ≤ U64_MAX_NAT
        · simp only [h3, ↓reduceIte, Option.getD_some]
          rw [u64_ofNat_toNat_le _ h3, Nat.min_eq_left h3]
        · simp only [h3, ↓reduceIte, Option.getD_none, u64_max_toNat]
          rw [Nat.min_eq_right (Nat.le_of_not_ge h3)]

/-- Bandwidth serialization delay for one bit-rate cap is monotone in payload length. -/
theorem bandwidth_serialization_monotone
    (len₁ len₂ bitsPerSec : UInt64)
    (hlen : len₁.toNat ≤ len₂.toNat) :
    (serializationDelayBitsPerSec len₁ bitsPerSec).toNat ≤
      (serializationDelayBitsPerSec len₂ bitsPerSec).toNat := by
  rw [toNat_serializationDelayBitsPerSec, toNat_serializationDelayBitsPerSec]
  by_cases h0 : (bitsPerSec == 0) = true
  · simp [h0]
  · simp only [h0, Bool.false_eq_true, ↓reduceIte]
    have hprod :
        len₁.toNat * 8 * 1000000000 * TICKS_PER_NS.toNat ≤
          len₂.toNat * 8 * 1000000000 * TICKS_PER_NS.toNat :=
      Nat.mul_le_mul_right _ (Nat.mul_le_mul_right _ (Nat.mul_le_mul_right _ hlen))
    have hdiv :
        (len₁.toNat * 8 * 1000000000 * TICKS_PER_NS.toNat + (bitsPerSec.toNat - 1)) /
            bitsPerSec.toNat ≤
          (len₂.toNat * 8 * 1000000000 * TICKS_PER_NS.toNat + (bitsPerSec.toNat - 1)) /
            bitsPerSec.toNat :=
      Nat.div_le_div_right (Nat.add_le_add_right hprod _)
    by_cases hp1 : len₁.toNat * 8 * 1000000000 * TICKS_PER_NS.toNat > U128_MAX_NAT
    · have hp2 : len₂.toNat * 8 * 1000000000 * TICKS_PER_NS.toNat > U128_MAX_NAT :=
        Nat.lt_of_lt_of_le hp1 hprod
      simp [hp1, hp2]
    · simp only [hp1, ↓reduceIte]
      by_cases hr1 : len₁.toNat * 8 * 1000000000 * TICKS_PER_NS.toNat + (bitsPerSec.toNat - 1) > U128_MAX_NAT
      · have hr2 : len₂.toNat * 8 * 1000000000 * TICKS_PER_NS.toNat + (bitsPerSec.toNat - 1) > U128_MAX_NAT :=
          Nat.lt_of_lt_of_le hr1 (Nat.add_le_add_right hprod _)
        by_cases hp2 : len₂.toNat * 8 * 1000000000 * TICKS_PER_NS.toNat > U128_MAX_NAT
        · simp [hr1, hp2]
        · simp [hr1, hp2, hr2]
      · simp only [hr1, ↓reduceIte]
        by_cases hp2 : len₂.toNat * 8 * 1000000000 * TICKS_PER_NS.toNat > U128_MAX_NAT
        · simp [hp2, Nat.min_le_right]
        · simp only [hp2, ↓reduceIte]
          by_cases hr2 : len₂.toNat * 8 * 1000000000 * TICKS_PER_NS.toNat + (bitsPerSec.toNat - 1) > U128_MAX_NAT
          · simp [hr2, Nat.min_le_right]
          · simp only [hr2, ↓reduceIte]
            by_cases hm : (len₂.toNat * 8 * 1000000000 * TICKS_PER_NS.toNat + (bitsPerSec.toNat - 1)) / bitsPerSec.toNat ≤ U64_MAX_NAT
            · rw [Nat.min_eq_left hm]
              exact Nat.le_trans (Nat.min_le_left _ _) hdiv
            · rw [Nat.min_eq_right (Nat.le_of_not_ge hm)]
              exact Nat.min_le_right _ _

/-- Bottleneck serialization delay across active bandwidth caps is monotone in payload length. -/
theorem LinkFaults.serializationDelayTicks_monotone
    (f : LinkFaults) (len₁ len₂ : UInt64)
    (hlen : len₁.toNat ≤ len₂.toNat) :
    (f.serializationDelayTicks len₁).toNat ≤ (f.serializationDelayTicks len₂).toNat := by
  unfold LinkFaults.serializationDelayTicks
  cases f.effectiveBandwidthBitsPerSec with
  | none => exact Nat.le_refl 0
  | some bps => exact bandwidth_serialization_monotone len₁ len₂ bps hlen

/-- A partitioned link drops every frame without modifying link state. -/
theorem partitioned_drops_frame
    (s : NetLinkState) (frame : Frame) (draws : FrameDraws) (policy : PastDeliveryPolicy)
    (hpart : s.faults.partitioned = true) :
    s.emit frame draws policy = .ok ([], s) := by
  simp [NetLinkState.emit, hpart, pure, Except.pure]

/-- Pure functional determinism of `NetLinkState.emit`. -/
theorem emit_deterministic
    (s₁ s₂ : NetLinkState) (f₁ f₂ : Frame) (d₁ d₂ : FrameDraws) (p₁ p₂ : PastDeliveryPolicy)
    (hs : s₁ = s₂) (hf : f₁ = f₂) (hd : d₁ = d₂) (hp : p₁ = p₂) :
    s₁.emit f₁ d₁ p₁ = s₂.emit f₂ d₂ p₂ := by
  subst hs; subst hf; subst hd; subst hp; rfl

/-- Pure functional determinism of `NetLinkState.emitFromRng`. -/
theorem emitFromRng_deterministic
    (s₁ s₂ : NetLinkState) (f₁ f₂ : Frame) (r₁ r₂ : DecisionStream) (p₁ p₂ : PastDeliveryPolicy)
    (hs : s₁ = s₂) (hf : f₁ = f₂) (hr : r₁ = r₂) (hp : p₁ = p₂) :
    s₁.emitFromRng f₁ r₁ p₁ = s₂.emitFromRng f₂ r₂ p₂ := by
  subst hs; subst hf; subst hr; subst hp; rfl

/-- `deliverDue` advances the link clock monotonically to `limit`. -/
theorem deliverDue_clock_monotone
    (s s' : NetLinkState) (limit : UInt64) (due : List Delivery)
    (h : s.deliverDue limit = .ok (due, s')) :
    s.currentIcount.toNat ≤ s'.currentIcount.toNat ∧ s'.currentIcount = limit := by
  unfold NetLinkState.deliverDue at h
  split at h
  · cases h
  · rename_i hnot
    cases h
    have hle : s.currentIcount.toNat ≤ limit.toNat := Nat.le_of_not_lt hnot
    exact ⟨hle, rfl⟩

private theorem guardFuture_eq_of_gt
    (s : NetLinkState) (raw res : UInt64) (policy : PastDeliveryPolicy)
    (h : s.guardFuture raw policy = .ok res)
    (hraw : s.currentIcount.toNat < raw.toNat) :
    res = raw := by
  unfold NetLinkState.guardFuture at h
  have hgt : raw > s.currentIcount := hraw
  simp [hgt] at h
  exact h.symm

private theorem u64CheckedAdd_eq_some {a b c : UInt64} (h : u64CheckedAdd a b = some c) :
    c.toNat = a.toNat + b.toNat := by
  unfold u64CheckedAdd at h
  by_cases hle : a.toNat + b.toNat ≤ U64_MAX_NAT
  · simp only [hle, ↓reduceIte, Option.some.injEq] at h
    subst h
    exact u64_ofNat_toNat_le _ hle
  · simp [hle] at h

private theorem resolveDuplicateIcount_gt_primary
    (s : NetLinkState) (emitIcount raw primary gap res : UInt64) (policy : PastDeliveryPolicy)
    (h : s.resolveDuplicateIcount emitIcount raw primary gap policy = .ok res) :
    primary.toNat < res.toNat := by
  unfold NetLinkState.resolveDuplicateIcount at h
  cases hdupRaw : u64CheckedAdd raw gap with
  | none => simp [hdupRaw] at h
  | some dupRaw =>
    simp only [hdupRaw] at h
    cases hguard : s.guardFuture dupRaw policy with
    | error e => simp [hguard] at h
    | ok dupGuarded =>
      simp only [hguard] at h
      cases hsub : u64CheckedSub dupRaw raw with
      | none => simp [hsub] at h
      | some rawGap =>
        simp only [hsub] at h
        cases hfloor : u64CheckedAdd primary (if rawGap < 1 then 1 else rawGap) with
        | none => rw [hfloor] at h; cases h
        | some dupFloor =>
          rw [hfloor] at h
          have hres : res = (if dupGuarded < dupFloor then dupFloor else dupGuarded) := by
            cases h; rfl
          have hgapGe1 : 1 ≤ (if rawGap < 1 then (1 : UInt64) else rawGap).toNat := by
            split
            · decide
            · rename_i hnot
              have : ¬ (rawGap.toNat < 1) := hnot
              omega
          have hflNat : dupFloor.toNat =
              primary.toNat + (if rawGap < 1 then (1 : UInt64) else rawGap).toNat :=
            u64CheckedAdd_eq_some hfloor
          rw [hres]
          split
          · omega
          · rename_i hnot
            have hge : dupFloor.toNat ≤ dupGuarded.toNat := Nat.le_of_not_lt hnot
            omega

/-- Every delivery produced by `emit` on a valid link (`floorTicks > 0`) with
default frame effects and `currentIcount ≤ emitIcount` lands strictly after
`frame.emitIcount`. -/
theorem emit_delivery_strictly_after_emit
    (s s' : NetLinkState) (frame : Frame) (draws : FrameDraws) (policy : PastDeliveryPolicy)
    (deliveries : List Delivery)
    (hfloor : 0 < s.floorTicks.toNat)
    (heff : frame.resolvedEffects = {})
    (hcur : s.currentIcount.toNat ≤ frame.emitIcount.toNat)
    (hemit : s.emit frame draws policy = .ok (deliveries, s')) :
    ∀ d ∈ deliveries, frame.emitIcount.toNat < d.key.deliveryIcount.toNat := by
  unfold NetLinkState.emit NetLinkState.resolveEffLatency NetLinkState.resolveSerialization
    NetLinkState.resolveTxEnd at hemit
  by_cases hpart : s.faults.partitioned = true
  · simp only [hpart, heff, Bool.true_or, ↓reduceIte, pure, Except.pure, Except.ok.injEq,
      Prod.mk.injEq] at hemit
    rcases hemit with ⟨rfl, _⟩
    intro d hd; cases hd
  · have hEffGeFloor : s.floorTicks.toNat ≤ s.effectiveLatencyTicks.toNat := by
      unfold NetLinkState.effectiveLatencyTicks
      by_cases hlt : u64SaturatingAdd s.baseLatencyTicks s.faults.addedLatencyTicks < s.floorTicks
      · simp [hlt]
      · simp only [hlt, ↓reduceIte]
        exact Nat.le_of_not_lt hlt
    have hClamped :
        (if (Int.ofNat s.effectiveLatencyTicks.toNat + 0) < Int.ofNat s.floorTicks.toNat then
            Int.ofNat s.floorTicks.toNat
          else Int.ofNat s.effectiveLatencyTicks.toNat + 0) =
          Int.ofNat s.effectiveLatencyTicks.toNat := by
      have hge : Int.ofNat s.floorTicks.toNat ≤ Int.ofNat s.effectiveLatencyTicks.toNat :=
        Int.ofNat_le.mpr hEffGeFloor
      rw [Int.add_zero]
      split
      · rename_i hlt; exact absurd hlt (Int.not_lt.mpr hge)
      · rfl
    have hEffLeMax : s.effectiveLatencyTicks.toNat ≤ U64_MAX_NAT := by
      have := s.effectiveLatencyTicks.toNat_lt
      unfold U64_MAX_NAT
      omega
    have hEffVal : UInt64.ofNat s.effectiveLatencyTicks.toNat = s.effectiveLatencyTicks :=
      UInt64.ofNat_toNat
    simp only [hpart, heff, Bool.false_or, Bool.false_eq_true, ↓reduceIte, hClamped, hEffLeMax,
      hEffVal, bind, Except.bind, pure, Except.pure, NetLinkState.resolveExtraDuplicates,
      List.append_nil] at hemit
    split at hemit
    · cases hemit
    · rename_i txEnd hTxEndMatch
      have hTxEnd :
          u64CheckedAdd (if s.txFreeAt < frame.emitIcount then frame.emitIcount else s.txFreeAt)
            (s.faults.serializationDelayTicks (UInt64.ofNat frame.payload.size)) = some txEnd := by
        cases hc : u64CheckedAdd (if s.txFreeAt < frame.emitIcount then frame.emitIcount else s.txFreeAt)
            (s.faults.serializationDelayTicks (UInt64.ofNat frame.payload.size)) with
        | none => simp [hc] at hTxEndMatch
        | some v =>
          simp [hc] at hTxEndMatch
          subst hTxEndMatch
          rfl
      split at hemit
      · rename_i deliveryDelayTicks _
        split at hemit
        · rename_i afterLatency hAfterLat
          split at hemit
          · rename_i afterLinkDelay hAfterLink
            split at hemit
            · rename_i deliveryIcountRaw hRaw
              have hTxEndNat := u64CheckedAdd_eq_some hTxEnd
              have hTxStartGeEmit :
                  frame.emitIcount.toNat ≤
                    (if s.txFreeAt < frame.emitIcount then frame.emitIcount else s.txFreeAt).toNat := by
                split
                · exact Nat.le_refl _
                · rename_i hnot
                  exact Nat.le_of_not_lt hnot
              have hAfterLatNat := u64CheckedAdd_eq_some hAfterLat
              have hAfterLinkNat := u64CheckedAdd_eq_some hAfterLink
              have hRawNat := u64CheckedAdd_eq_some hRaw
              have hZeroNat : (0 : UInt64).toNat = 0 := rfl
              have hRawGtEmit : frame.emitIcount.toNat < deliveryIcountRaw.toNat := by omega
              have hRawGtCur : s.currentIcount.toNat < deliveryIcountRaw.toNat := by omega
              split at hemit
              · cases hemit
              · rename_i deliveryIcount hGuard
                have hPrimaryGt : frame.emitIcount.toNat < deliveryIcount.toNat := by
                  rw [guardFuture_eq_of_gt s deliveryIcountRaw deliveryIcount policy hGuard hRawGtCur]
                  exact hRawGtEmit
                by_cases hLoss : s.faults.lossFires draws.loss draws.additionalLoss = true
                · simp only [hLoss, ↓reduceIte] at hemit
                  cases hemit
                  intro d hd; cases hd
                · simp only [hLoss, Bool.false_eq_true, ↓reduceIte] at hemit
                  generalize (if s.faults.corrupt.fires draws.corrupt = true then
                    corruptLinkPayload s.faults frame.payload draws.corruptionSelectors
                  else frame.payload) = pl at hemit
                  by_cases hDup : s.faults.duplicate.fires draws.duplicate = true
                  · simp only [hDup, ↓reduceIte] at hemit
                    split at hemit
                    · cases hemit
                    · rename_i dupIcount hDupIcount
                      have hDupGt : frame.emitIcount.toNat < dupIcount.toNat :=
                        Nat.lt_trans hPrimaryGt
                          (resolveDuplicateIcount_gt_primary s _ _ _ _ _ _ hDupIcount)
                      split at hemit
                      · cases hemit
                      · split at hemit
                        · cases hemit
                        · cases hemit
                          intro d hd
                          simp only [List.mem_cons, List.not_mem_nil, or_false] at hd
                          rcases hd with rfl | rfl
                          · exact hPrimaryGt
                          · exact hDupGt
                  · simp only [hDup, Bool.false_eq_true, ↓reduceIte] at hemit
                    split at hemit
                    · cases hemit
                    · split at hemit
                      · cases hemit
                      · cases hemit
                        intro d hd
                        simp only [List.mem_cons, List.not_mem_nil, or_false] at hd
                        subst hd
                        exact hPrimaryGt
            · cases hemit
          · cases hemit
        · cases hemit
      · cases hemit

private theorem enqueuePlanned_txFreeAt
    (s : NetLinkState) (frameId : UInt32) (planned : List (UInt64 × ByteArray)) :
    (s.enqueuePlanned frameId planned).2.txFreeAt = s.txFreeAt := by
  induction planned generalizing s with
  | nil => rfl
  | cons hd tl ih =>
    rcases hd with ⟨ic, pl⟩
    simp only [NetLinkState.enqueuePlanned]
    exact ih (s.enqueueDelivery ic frameId pl).2

private theorem except_bind_ok {α β ε : Type} {x : Except ε α} {f : α → Except ε β} {r : β}
    (h : (x >>= f) = .ok r) : ∃ a, x = .ok a ∧ f a = .ok r := by
  cases x with
  | error e => simp [bind, Except.bind] at h
  | ok a => exact ⟨a, rfl, h⟩

private theorem commit_planned_txFreeAt
    (s s' : NetLinkState) (frameId : UInt32) (txEnd : UInt64)
    (planned : List (UInt64 × ByteArray)) (deliveries : List Delivery)
    (h :
      (if planned.length > U32_MAX_NAT then
        Except.error (NetLinkError.responseSequenceOverflow s.nextSeq)
      else
        match u32CheckedAdd s.nextSeq (UInt32.ofNat planned.length) with
        | none => Except.error (NetLinkError.responseSequenceOverflow s.nextSeq)
        | some _ =>
          let sWithTx := { s with txFreeAt := txEnd }
          Except.ok (sWithTx.enqueuePlanned frameId planned)) = .ok (deliveries, s')) :
    s'.txFreeAt = txEnd := by
  by_cases hlen : planned.length > U32_MAX_NAT
  · simp [hlen] at h
  · simp only [hlen, ↓reduceIte] at h
    cases hc : u32CheckedAdd s.nextSeq (UInt32.ofNat planned.length) with
    | none => simp [hc] at h
    | some _ =>
      simp only [hc, Except.ok.injEq] at h
      have hs' : s' = ({ s with txFreeAt := txEnd }.enqueuePlanned frameId planned).2 :=
        (congrArg Prod.snd h).symm
      rw [hs', enqueuePlanned_txFreeAt]

/-- `NetLinkState.emit` never regresses `txFreeAt`: on every successful emission,
`s.txFreeAt ≤ s'.txFreeAt`. -/
theorem emit_txFreeAt_monotone
    (s s' : NetLinkState) (frame : Frame) (draws : FrameDraws) (policy : PastDeliveryPolicy)
    (deliveries : List Delivery)
    (hemit : s.emit frame draws policy = .ok (deliveries, s')) :
    s.txFreeAt.toNat ≤ s'.txFreeAt.toNat := by
  unfold NetLinkState.emit at hemit
  by_cases hskip : (s.faults.partitioned || frame.resolvedEffects.drop) = true
  · simp only [hskip, ↓reduceIte, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hemit
    rcases hemit with ⟨_, rfl⟩
    exact Nat.le_refl _
  · simp only [hskip, Bool.false_eq_true, ↓reduceIte] at hemit
    rcases except_bind_ok hemit with ⟨effLatencyTicks, _, hemit⟩
    rcases except_bind_ok hemit with ⟨serialization, _, hemit⟩
    rcases except_bind_ok hemit with ⟨txEnd, hTxEndOpt, hemit⟩
    unfold NetLinkState.resolveTxEnd at hTxEndOpt
    have hTxEnd :
        u64CheckedAdd (if s.txFreeAt < frame.emitIcount then frame.emitIcount else s.txFreeAt)
          serialization = some txEnd := by
      cases hc : u64CheckedAdd (if s.txFreeAt < frame.emitIcount then frame.emitIcount else s.txFreeAt)
          serialization with
      | none => simp [hc] at hTxEndOpt
      | some v =>
        simp [hc] at hTxEndOpt
        subst hTxEndOpt
        rfl
    have hTxEndNat := u64CheckedAdd_eq_some hTxEnd
    have hTxStartGe :
        s.txFreeAt.toNat ≤
          (if s.txFreeAt < frame.emitIcount then frame.emitIcount else s.txFreeAt).toNat := by
      split
      · rename_i hlt; exact Nat.le_of_lt hlt
      · exact Nat.le_refl _
    simp only [bind, Except.bind] at hemit
    split at hemit
    · split at hemit
      · split at hemit
        · split at hemit
          · split at hemit
            · cases hemit
            · rename_i deliveryIcount _
              by_cases hLoss : s.faults.lossFires draws.loss draws.additionalLoss = true
              · simp only [hLoss, ↓reduceIte, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hemit
                rcases hemit with ⟨_, rfl⟩
                exact Nat.le_refl _
              · simp only [hLoss, Bool.false_eq_true, ↓reduceIte] at hemit
                by_cases hDup : s.faults.duplicate.fires draws.duplicate = true
                · simp only [hDup, ↓reduceIte] at hemit
                  split at hemit
                  · cases hemit
                  · split at hemit
                    · cases hemit
                    · have hs' := commit_planned_txFreeAt s s' frame.frameId txEnd _ deliveries hemit
                      rw [hs']; omega
                · simp only [hDup, Bool.false_eq_true, ↓reduceIte] at hemit
                  split at hemit
                  · cases hemit
                  · have hs' := commit_planned_txFreeAt s s' frame.frameId txEnd _ deliveries hemit
                    rw [hs']; omega
          · cases hemit
        · cases hemit
      · cases hemit
    · cases hemit

end Crucible.Device.NetLinkExec
