import Crucible.Engine.FaultSignal.Catalog
import Crucible.Device.NetLinkExec

/-!
# Executable host-side Network fault adapter (all 31 `PRODUCTION_NETWORK_EFFECTS`)

Executable Lean 4 specification of Crucible's host-side network fault adapter
(`crates/crucible/crucible-engine/src/model/fault_signal/network_effect.rs` and
`crates/crucible/crucible-daemon/src/vm_lifecycle/network_faults/`).

Resolves all **31 `PRODUCTION_NETWORK_EFFECTS`** into M8's canonical
`Crucible.Device.NetLinkExec.ResolvedNetworkFrameEffects` and
`Crucible.Device.NetLinkExec.LinkFaults` alongside payload transforms,
recipient filtering, deferrals, and fail-closed validation:

1. `network.availability`
2. `network.flap`
3. `network.negotiated_mode`
4. `network.profile_delta`
5. `network.propagation_delay`
6. `network.access_delay`
7. `network.jitter`
8. `network.service_curve`
9. `network.token_bucket`
10. `network.queue_policy`
11. `network.frame_loss`
12. `network.burst_error_state`
13. `network.duplicate`
14. `network.reorder`
15. `network.payload_transform`
16. `network.detected_frame_error`
17. `network.mtu`
18. `network.pause_backpressure`
19. `network.recipient_subset`
20. `network.forwarder_lifecycle`
21. `network.forwarding_mutation`
22. `network.route_transition`
23. `network.control_plane_service`
24. `network.firewall_disposition`
25. `network.connection_state`
26. `network.shared_medium`
27. `network.rf_channel`
28. `network.association`
29. `network.control_result_transform`
30. `network.contact`
31. `network.custody_queue`

## Theorems

* `networkAdapter_handles_all_31_effects`: every effect in
  `EffectKind.networkEffects` is supported and executes cleanly.
* `networkAdapter_deterministic`: single-action and batch resolution are pure
  and deterministic.
* `networkAdapter_rejects_non_network_effect`: any storage or node effect
  fails closed with `NetworkAdapterError.nonNetworkEffect`.
* `networkAdapter_rateCap_min`: `applyRateCap` implements exact `Minimum`
  composition over positive bit-rate caps.
-/

namespace Crucible.Engine.FaultSignal.NetworkAdapter

open Crucible.Engine.FaultSignal.Catalog
open Crucible.Device.NetLinkExec
  (LinkFaults ResolvedNetworkFrameEffects Probability TICKS_PER_NS
   u64CheckedAdd u64SaturatingAdd xorByteAt)

/-! ## Constants and arithmetic helpers -/

/-- One million millionths (`1_000_000`) for exact probability denominators. -/
def MILLIONTHS_DENOM : UInt32 := 1_000_000

/-- Converts virtual nanoseconds into exact logical ticks (`nanos * 1000`),
failing closed on `u64` overflow. -/
def nanosToTicksChecked (nanos : UInt64) : Option UInt64 :=
  if nanos.toNat * TICKS_PER_NS.toNat <= Catalog.U64_MAX_NAT then
    some (UInt64.ofNat (nanos.toNat * TICKS_PER_NS.toNat))
  else
    none

/-- Exact probability firing test in millionths (`(draw % 1_000_000) < p`). -/
def probabilityMillionthsFires (p : UInt32) (draw : UInt64) : Bool :=
  if p == 0 then false
  else if p >= MILLIONTHS_DENOM then true
  else (draw % MILLIONTHS_DENOM.toUInt64) < p.toUInt64

/-- `Minimum` composition algebra over positive bit-rate caps. -/
def applyRateCap (current : Option UInt64) (cap : UInt64) : Option UInt64 :=
  if cap == 0 then current
  else match current with
    | none => some cap
    | some prev => some (min prev cap)

/-- Evaluates a piecewise-constant service curve `(atNanos, rateBps)` at `nowNanos`. -/
def serviceCurveRateAt (segments : List (UInt64 × UInt64)) (nowNanos : UInt64) : Option UInt64 :=
  let rec go (best : Option UInt64) : List (UInt64 × UInt64) → Option UInt64
    | [] => best
    | (atNs, rate) :: rest =>
      if atNs <= nowNanos then go (some rate) rest else best
  go none segments

/-! ## Parameter enums matching `network_effect.rs` -/

/-- Directional availability state (`NetworkAvailabilityState`). -/
inductive NetworkAvailabilityState where
  | up | down | receiveOnly | transmitOnly
  deriving BEq, DecidableEq, Repr

/-- Treatment of queued or in-flight operations (`NetworkInFlightPolicy`). -/
inductive NetworkInFlightPolicy where
  | preserve | reevaluate | drop | typedError
  deriving BEq, DecidableEq, Repr

/-- Negotiated duplex mode (`NetworkDuplex`). -/
inductive NetworkDuplex where
  | half | full
  deriving BEq, DecidableEq, Repr

/-- Negotiated FEC mode (`NetworkFecMode`). -/
inductive NetworkFecMode where
  | none | reedSolomon | ldpc | convolutional
  deriving BEq, DecidableEq, Repr

/-- Queue discipline (`NetworkQueueDiscipline`). -/
inductive NetworkQueueDiscipline where
  | fifo | strictPriority | weightedRoundRobin | deficitRoundRobin | red
  deriving BEq, DecidableEq, Repr

/-- Queue overflow disposition (`NetworkQueueOverflow`). -/
inductive NetworkQueueOverflow where
  | tailDrop | headDrop | keyedDrop | typedError
  deriving BEq, DecidableEq, Repr

/-- Payload mutation kind (`NetworkPayloadMutation`). -/
inductive NetworkPayloadMutation where
  | bitFlip (offsetBytes lengthBytes : UInt64) (mask : UInt8)
  | fieldMutation (offsetBytes : UInt64) (xorMask : UInt8)
  | truncate (lengthBytes : UInt64)
  | undetectedCorruption (offsetBytes : UInt64) (xorMask : UInt8)
  deriving BEq, DecidableEq, Repr

/-- Detected frame error class (`DetectedFrameErrorKind`). -/
inductive DetectedFrameErrorKind where
  | crc | fcs | framing | fecUncorrectable
  deriving BEq, DecidableEq, Repr

/-- Receiver action for a detected frame error (`DetectedFrameErrorAction`). -/
inductive DetectedFrameErrorAction where
  | corrected | retry | drop | linkReset
  deriving BEq, DecidableEq, Repr

/-- Oversize MTU disposition (`NetworkOversizeDisposition`). -/
inductive NetworkOversizeDisposition where
  | drop | fragment | typedError
  deriving BEq, DecidableEq, Repr

/-- Forwarder lifecycle transition (`NetworkForwarderTransition`). -/
inductive NetworkForwarderTransition where
  | restart | reset | powerLoss
  deriving BEq, DecidableEq, Repr

/-- Forwarding mutation kind (`NetworkForwardingMutationKind`). -/
inductive NetworkForwardingMutation where
  | wrongPort (recipient : String)
  | flood (recipients : List String)
  | blackhole
  | loop (nextHop : String) (hopLimit : UInt64)
  | staleAge (ageNanos expirationNanos : UInt64) (expiredDrops : Bool)
  deriving BEq, DecidableEq, Repr

/-- Firewall action (`NetworkFirewallAction`). -/
inductive NetworkFirewallAction where
  | accept | reject | drop
  deriving BEq, DecidableEq, Repr

/-- Connection-state table overflow policy (`NetworkConnectionOverflow`). -/
inductive NetworkConnectionOverflow where
  | dropNewest | evictOldest | keyedEviction | typedError (response : String)
  deriving BEq, DecidableEq, Repr

/-- Control-result transform kind (`NetworkControlResultKind`). -/
inductive NetworkControlResultKind where
  | drop | stale | bias | replace | error
  deriving BEq, DecidableEq, Repr

/-! ## Typed parameter specs for all 31 Network effects -/

/-- Closed parameter specification covering every one of the 31
`PRODUCTION_NETWORK_EFFECTS`. -/
inductive NetworkEffectSpec where
  | availability (state : NetworkAvailabilityState) (isTransmit : Bool)
      (inFlightPolicy : NetworkInFlightPolicy)
  | flap (downNanos trainingNanos recoveryNanos elapsedNanos : UInt64)
  | negotiatedMode (rateBps : UInt64) (duplex : NetworkDuplex) (lanes : UInt32)
      (fec : NetworkFecMode) (inTraining : Bool)
  | profileDelta (latencyNanos : Option Int) (rateCapBps : Option UInt64)
      (lossMillionths : Option UInt32) (corruptMillionths : Option UInt32) (draw : UInt64)
  | propagationDelay (delayNanos : UInt64)
  | accessDelay (delayNanos : UInt64) (cause : String)
  | jitter (maximumNanos : UInt64) (draw : UInt64)
  | serviceCurve (segments : List (UInt64 × UInt64)) (elapsedNanos : UInt64)
  | tokenBucket (rateBps burstBits availableBits : UInt64)
  | queuePolicy (capacityBytes : UInt64) (capacityFrames : UInt32)
      (occupiedBytes : UInt64) (occupiedFrames : UInt32)
      (discipline : NetworkQueueDiscipline) (overflow : NetworkQueueOverflow)
      (typedError : Option String)
  | frameLoss (probabilityMillionths : Option UInt32) (explicitDrop : Option Bool) (draw : UInt64)
  | burstErrorState (inBadState : Bool) (goodToBadMillionths badToGoodMillionths : UInt32)
      (badLossMillionths : UInt32) (transitionDraw lossDraw : UInt64)
  | duplicate (probabilityMillionths : UInt32) (gapNanos : UInt64) (copies : UInt32) (draw : UInt64)
  | reorder (windowNanos : UInt64) (draw : UInt64)
  | payloadTransform (mutation : NetworkPayloadMutation)
  | detectedFrameError (kind : DetectedFrameErrorKind) (action : DetectedFrameErrorAction)
      (retryDelayNanos : UInt64) (retryAttempts : UInt32) (retrySucceeds : Bool)
      (resetNanos : UInt64)
  | mtu (mtuBytes : UInt64) (oversize : NetworkOversizeDisposition) (typedError : Option String)
  | pauseBackpressure (classId : String) (pauseNanos : Option UInt64) (active : Bool)
  | recipientSubset (dropMembers : List String) (retainCount : Option Nat)
  | forwarderLifecycle (transition : NetworkForwarderTransition)
      (downtimeNanos elapsedNanos : UInt64)
  | forwardingMutation (mutation : NetworkForwardingMutation) (currentHops : UInt64)
  | routeTransition (oldRoute newRoute : String)
      (inFlightPolicy : NetworkInFlightPolicy) (converged : Bool)
  | controlPlaneService (rateBps : UInt64) (queueBound queuedEvents : UInt32)
      (eventWorkBits : UInt64)
  | firewallDisposition (action : NetworkFirewallAction) (typedReject : Option String)
  | connectionState (tableBound tableSize : UInt32) (flowPresent : Bool)
      (overflow : NetworkConnectionOverflow)
  | sharedMedium (contenders : UInt32) (collision captured : Bool)
      (backoffNanos : UInt64) (dutyCycleExceeded : Bool)
  | rfChannel (carrierHz bandwidthHz txPowerFw noisePowerFw : UInt64)
      (resolvedDelayNanos : UInt64) (resolvedRateBps : Option UInt64)
      (resolvedLossMillionths : UInt32) (draw : UInt64)
  | association (associated handoffPending : Bool) (dropUnassociated : Bool)
  | controlResultTransform (kind : NetworkControlResultKind) (biasNanos : Int)
      (errorCode : Option String)
  | contact (inContactWindow : Bool) (rangeDelayNanos : UInt64)
      (beam gateway : String)
  | custodyQueue (capacityBytes : UInt64) (capacityBundles : UInt32)
      (occupiedBytes : UInt64) (occupiedBundles : UInt32)
      (expired : Bool) (visitedHops maxVisitedHops : UInt32)
  deriving BEq, DecidableEq, Repr

namespace NetworkEffectSpec

/-- Exact `EffectKind` owned by each `NetworkEffectSpec`. -/
def kind : NetworkEffectSpec → EffectKind
  | .availability .. => .networkAvailability
  | .flap .. => .networkFlap
  | .negotiatedMode .. => .networkNegotiatedMode
  | .profileDelta .. => .networkProfileDelta
  | .propagationDelay .. => .networkPropagationDelay
  | .accessDelay .. => .networkAccessDelay
  | .jitter .. => .networkJitter
  | .serviceCurve .. => .networkServiceCurve
  | .tokenBucket .. => .networkTokenBucket
  | .queuePolicy .. => .networkQueuePolicy
  | .frameLoss .. => .networkFrameLoss
  | .burstErrorState .. => .networkBurstErrorState
  | .duplicate .. => .networkDuplicate
  | .reorder .. => .networkReorder
  | .payloadTransform .. => .networkPayloadTransform
  | .detectedFrameError .. => .networkDetectedFrameError
  | .mtu .. => .networkMtu
  | .pauseBackpressure .. => .networkPauseBackpressure
  | .recipientSubset .. => .networkRecipientSubset
  | .forwarderLifecycle .. => .networkForwarderLifecycle
  | .forwardingMutation .. => .networkForwardingMutation
  | .routeTransition .. => .networkRouteTransition
  | .controlPlaneService .. => .networkControlPlaneService
  | .firewallDisposition .. => .networkFirewallDisposition
  | .connectionState .. => .networkConnectionState
  | .sharedMedium .. => .networkSharedMedium
  | .rfChannel .. => .networkRfChannel
  | .association .. => .networkAssociation
  | .controlResultTransform .. => .networkControlResultTransform
  | .contact .. => .networkContact
  | .custodyQueue .. => .networkCustodyQueue

end NetworkEffectSpec

/-! ## Adapter input, output, and fail-closed errors -/

/-- Context of one frame/opportunity evaluated by the host Network adapter. -/
structure NetworkFrameContext where
  nowTicks : UInt64 := 0
  payload : ByteArray := ByteArray.empty
  recipients : List String := []
  deriving BEq, DecidableEq

/-- One submitted action for the host Network adapter. -/
structure NetworkAction where
  effectKind : EffectKind
  targetKind : Option FaultTargetKind := none
  phase : Option FaultPhase := none
  spec : NetworkEffectSpec
  deriving BEq, DecidableEq, Repr

/-- Fail-closed error returned by the host Network adapter. -/
inductive NetworkAdapterError where
  | nonNetworkEffect (kind : EffectKind)
  | specKindMismatch (expected actual : EffectKind)
  | invalidTargetOrPhase (kind : EffectKind) (target : FaultTargetKind) (phase : FaultPhase)
  | invalidParameters (kind : EffectKind) (reason : String)
  | arithmeticOverflow (kind : EffectKind) (field : String)
  deriving BEq, DecidableEq, Repr

/-- Complete resolved output of the host Network adapter, carrying M8's exact
`ResolvedNetworkFrameEffects` and `LinkFaults`. -/
structure NetworkAdapterResolution where
  frameEffects : ResolvedNetworkFrameEffects := {}
  linkFaults : LinkFaults := LinkFaults.none
  transformedPayload : ByteArray := ByteArray.empty
  selectedRecipients : List String := []
  deferUntilTicks : Option UInt64 := none
  typedError : Option String := none
  nextBadState : Option Bool := none
  controlResultKind : Option NetworkControlResultKind := none
  handledEffects : List EffectKind := []
  deriving BEq, DecidableEq

namespace NetworkAdapter

/-- Reports whether the host Network adapter owns `k` (true iff `k` is one of
the 31 `PRODUCTION_NETWORK_EFFECTS`). -/
def supportsEffect (k : EffectKind) : Bool :=
  k.descriptor.adapter == .network

private def addDelayNanos
    (k : EffectKind)
    (res : NetworkAdapterResolution)
    (nanos : UInt64) : Except NetworkAdapterError NetworkAdapterResolution := do
  let ticks ← match nanosToTicksChecked nanos with
    | some t => .ok t
    | none => .error (.arithmeticOverflow k "additional_delay_ticks")
  let next ← match u64CheckedAdd res.frameEffects.additionalDelayTicks ticks with
    | some v => .ok v
    | none => .error (.arithmeticOverflow k "additional_delay_ticks")
  return { res with frameEffects := { res.frameEffects with additionalDelayTicks := next } }

private def applyDeferNanos
    (k : EffectKind)
    (nowTicks : UInt64)
    (res : NetworkAdapterResolution)
    (nanos : UInt64) : Except NetworkAdapterError NetworkAdapterResolution := do
  let ticks ← match nanosToTicksChecked nanos with
    | some t => .ok t
    | none => .error (.arithmeticOverflow k "defer_until_ticks")
  let target ← match u64CheckedAdd nowTicks ticks with
    | some v => .ok v
    | none => .error (.arithmeticOverflow k "defer_until_ticks")
  let nextDefer := match res.deferUntilTicks with
    | none => some target
    | some prev => some (max prev target)
  return { res with deferUntilTicks := nextDefer }

private def markDrop (res : NetworkAdapterResolution) : NetworkAdapterResolution :=
  { res with
    frameEffects := { res.frameEffects with drop := true }
    linkFaults := { res.linkFaults with partitioned := res.linkFaults.partitioned } }

private def applyBitFlip (bs : ByteArray) (offset len : UInt64) (mask : UInt8) : ByteArray :=
  let start := offset.toNat
  let stop := min bs.size (start + len.toNat)
  if start >= stop then bs
  else
    ByteArray.mk <| Array.ofFn (n := bs.size) fun ⟨i, h⟩ =>
      if start <= i && i < stop then bs.data[i] ^^^ mask else bs.data[i]

/-- Applies one validated `NetworkEffectSpec` onto `res`. -/
def applySpec
    (ctx : NetworkFrameContext)
    (res : NetworkAdapterResolution)
    (spec : NetworkEffectSpec) : Except NetworkAdapterError NetworkAdapterResolution := do
  let k := spec.kind
  let updated ← match spec with
    | .availability state isTx inFlightPolicy =>
      let blocked := match state with
        | .up => false
        | .down => true
        | .receiveOnly => isTx
        | .transmitOnly => !isTx
      if blocked then
        let res1 := { res with
          frameEffects := { res.frameEffects with drop := true }
          linkFaults := { res.linkFaults with partitioned := state == .down || res.linkFaults.partitioned } }
        match inFlightPolicy with
        | .typedError => .ok { res1 with typedError := some "network_unavailable" }
        | _ => .ok res1
      else
        .ok res
    | .flap downNs trainNs recovNs elapsedNs =>
      if downNs == 0 || trainNs == 0 || recovNs == 0 then
        .error (.invalidParameters k "flap durations must be positive")
      else if elapsedNs < downNs + trainNs then
        .ok (markDrop res)
      else if elapsedNs < downNs + trainNs + recovNs then
        addDelayNanos k res (downNs + trainNs + recovNs - elapsedNs)
      else
        .ok res
    | .negotiatedMode rateBps _ lanes _ inTraining =>
      if rateBps == 0 || lanes == 0 || lanes > 4096 then
        .error (.invalidParameters k "invalid negotiated mode parameters")
      else if inTraining then
        .ok (markDrop res)
      else
        let cap := applyRateCap res.frameEffects.serializationRateCapBps rateBps
        .ok { res with
          frameEffects := { res.frameEffects with serializationRateCapBps := cap }
          linkFaults := { res.linkFaults with bandwidthBitsPerSec := res.linkFaults.bandwidthBitsPerSec ++ [rateBps] } }
    | .profileDelta latOpt rateOpt lossOpt corruptOpt draw =>
      let res1 := match latOpt with
        | none => res
        | some dNs =>
          let dTicks := dNs * (Int.ofNat TICKS_PER_NS.toNat)
          { res with frameEffects := { res.frameEffects with
              latencyDeltaTicks := res.frameEffects.latencyDeltaTicks + dTicks } }
      let res2 := match rateOpt with
        | none => res1
        | some bps =>
          { res1 with frameEffects := { res1.frameEffects with
              serializationRateCapBps := applyRateCap res1.frameEffects.serializationRateCapBps bps } }
      let res3 := match lossOpt with
        | none => res2
        | some p =>
          let prob : Probability := { numerator := p.toUInt64, denominator := MILLIONTHS_DENOM.toUInt64 }
          let dropped := res2.frameEffects.drop || probabilityMillionthsFires p draw
          { res2 with
            frameEffects := { res2.frameEffects with drop := dropped }
            linkFaults := { res2.linkFaults with additionalLoss := res2.linkFaults.additionalLoss ++ [prob] } }
      let res4 := match corruptOpt with
        | none => res3
        | some p =>
          let prob : Probability := { numerator := p.toUInt64, denominator := MILLIONTHS_DENOM.toUInt64 }
          { res3 with linkFaults := { res3.linkFaults with corrupt := prob } }
      .ok res4
    | .propagationDelay delayNs =>
      if delayNs == 0 then
        .error (.invalidParameters k "propagation delay must be positive")
      else
        let r ← addDelayNanos k res delayNs
        let ticks := (nanosToTicksChecked delayNs).getD 0
        .ok { r with linkFaults := { r.linkFaults with
            addedLatencyTicks := u64SaturatingAdd r.linkFaults.addedLatencyTicks ticks } }
    | .accessDelay delayNs _ =>
      if delayNs == 0 then
        .error (.invalidParameters k "access delay must be positive")
      else
        addDelayNanos k res delayNs
    | .jitter maxNs draw =>
      if maxNs == 0 then
        .error (.invalidParameters k "jitter maximum must be positive")
      else
        let shiftNs := draw % (maxNs + 1)
        let r ← addDelayNanos k res shiftNs
        let winTicks := (nanosToTicksChecked maxNs).getD 0
        .ok { r with linkFaults := { r.linkFaults with
            jitterWindowTicks := u64SaturatingAdd r.linkFaults.jitterWindowTicks winTicks } }
    | .serviceCurve segments elapsedNs =>
      match serviceCurveRateAt segments elapsedNs with
      | none => .error (.invalidParameters k "service curve must start at 0 with positive rate")
      | some rate =>
        if rate == 0 then .error (.invalidParameters k "service curve rate must be positive")
        else
          .ok { res with frameEffects := { res.frameEffects with
            serializationRateCapBps := applyRateCap res.frameEffects.serializationRateCapBps rate } }
    | .tokenBucket rateBps burstBits availableBits =>
      if rateBps == 0 || burstBits == 0 || availableBits > burstBits then
        .error (.invalidParameters k "invalid token bucket parameters")
      else
        let frameBits : UInt64 := UInt64.ofNat (res.transformedPayload.size * 8)
        let cap := applyRateCap res.frameEffects.serializationRateCapBps rateBps
        let res1 := { res with frameEffects := { res.frameEffects with serializationRateCapBps := cap } }
        if frameBits <= availableBits then
          .ok res1
        else
          let deficitBits := frameBits - availableBits
          let waitNs := ((deficitBits.toNat * 1_000_000_000 + rateBps.toNat - 1) / rateBps.toNat).toUInt64
          addDelayNanos k res1 waitNs
    | .queuePolicy capBytes capFrames occBytes occFrames _ overflow errOpt =>
      if capBytes == 0 || capFrames == 0 || capFrames > 1_048_576 then
        .error (.invalidParameters k "invalid queue policy bounds")
      else if (overflow == .typedError) != errOpt.isSome then
        .error (.invalidParameters k "typed_error must match overflow mode")
      else
        let frameLen : UInt64 := UInt64.ofNat res.transformedPayload.size
        let full := occFrames >= capFrames || occBytes.toNat + frameLen.toNat > capBytes.toNat
        if full then
          match overflow with
          | .tailDrop | .keyedDrop => .ok (markDrop res)
          | .headDrop => .ok res
          | .typedError => .ok { (markDrop res) with typedError := errOpt }
        else
          .ok res
    | .frameLoss probOpt explicitOpt draw =>
      match probOpt, explicitOpt with
      | some p, none =>
        if p > MILLIONTHS_DENOM then
          .error (.invalidParameters k "probability exceeds 1_000_000")
        else
          let fired := probabilityMillionthsFires p draw
          let prob : Probability := { numerator := p.toUInt64, denominator := MILLIONTHS_DENOM.toUInt64 }
          .ok { res with
            frameEffects := { res.frameEffects with drop := res.frameEffects.drop || fired }
            linkFaults := { res.linkFaults with additionalLoss := res.linkFaults.additionalLoss ++ [prob] } }
      | none, some shouldDrop =>
        .ok { res with frameEffects := { res.frameEffects with drop := res.frameEffects.drop || shouldDrop } }
      | _, _ => .error (.invalidParameters k "exactly one of probability or outcome must be set")
    | .burstErrorState inBad g2b b2g badLoss transDraw lossDraw =>
      if g2b > MILLIONTHS_DENOM || b2g > MILLIONTHS_DENOM || badLoss > MILLIONTHS_DENOM then
        .error (.invalidParameters k "burst probability exceeds 1_000_000")
      else
        let nextBad :=
          if inBad then !probabilityMillionthsFires b2g transDraw
          else probabilityMillionthsFires g2b transDraw
        let dropped := nextBad && probabilityMillionthsFires badLoss lossDraw
        .ok { res with
          frameEffects := { res.frameEffects with drop := res.frameEffects.drop || dropped }
          nextBadState := some nextBad }
    | .duplicate prob gapNs copies draw =>
      if prob > MILLIONTHS_DENOM || copies == 0 || copies > 256 then
        .error (.invalidParameters k "invalid duplicate parameters")
      else if probabilityMillionthsFires prob draw then
        let gapTicks ← match nanosToTicksChecked gapNs with
          | some t => .ok t
          | none => .error (.arithmeticOverflow k "duplicate_gap_ticks")
        let gaps := (List.range copies.toNat).map fun i => UInt64.ofNat ((i + 1) * gapTicks.toNat)
        .ok { res with frameEffects := { res.frameEffects with
          duplicateGapsTicks := res.frameEffects.duplicateGapsTicks ++ gaps } }
      else
        .ok res
    | .reorder windowNs draw =>
      if windowNs == 0 then
        .error (.invalidParameters k "reorder window must be positive")
      else
        let shiftNs := draw % (windowNs + 1)
        let r ← addDelayNanos k res shiftNs
        let winTicks := (nanosToTicksChecked windowNs).getD 0
        .ok { r with linkFaults := { r.linkFaults with
            reorderWindowTicks := u64SaturatingAdd r.linkFaults.reorderWindowTicks winTicks } }
    | .payloadTransform mutation =>
      match mutation with
      | .bitFlip off len mask =>
        if len == 0 || mask == 0 then
          .error (.invalidParameters k "bitFlip requires positive length and nonzero mask")
        else
          .ok { res with transformedPayload := applyBitFlip res.transformedPayload off len mask }
      | .fieldMutation off mask =>
        .ok { res with transformedPayload := xorByteAt res.transformedPayload off.toNat mask }
      | .truncate newLen =>
        let clamped := min newLen.toNat res.transformedPayload.size
        .ok { res with transformedPayload := res.transformedPayload.extract 0 clamped }
      | .undetectedCorruption off mask =>
        .ok { res with transformedPayload := xorByteAt res.transformedPayload off.toNat mask }
    | .detectedFrameError _ action retryDelayNs retryAttempts retrySucceeds resetNs =>
      match action with
      | .corrected => .ok res
      | .drop => .ok (markDrop res)
      | .retry =>
        if retryDelayNs == 0 || retryAttempts == 0 || retryAttempts > 256 then
          .error (.invalidParameters k "invalid retry parameters")
        else
          let totalNs := retryDelayNs * retryAttempts.toUInt64
          let r ← addDelayNanos k res totalNs
          .ok (if retrySucceeds then r else markDrop r)
      | .linkReset =>
        if resetNs == 0 then
          .error (.invalidParameters k "link reset duration must be positive")
        else
          let r ← applyDeferNanos k ctx.nowTicks res resetNs
          .ok (markDrop r)
    | .mtu mtuBytes oversize errOpt =>
      if mtuBytes == 0 then
        .error (.invalidParameters k "mtu_bytes must be positive")
      else if (oversize == .typedError) != errOpt.isSome then
        .error (.invalidParameters k "typed_error must match oversize mode")
      else if res.transformedPayload.size > mtuBytes.toNat then
        match oversize with
        | .drop => .ok (markDrop res)
        | .fragment => .ok res
        | .typedError => .ok { (markDrop res) with typedError := errOpt }
      else
        .ok res
    | .pauseBackpressure _ pauseOpt active =>
      if !active then .ok res
      else match pauseOpt with
        | some ns =>
          if ns == 0 then .error (.invalidParameters k "pause_nanos must be positive")
          else applyDeferNanos k ctx.nowTicks res ns
        | none => .ok (markDrop res)
    | .recipientSubset dropMembers retainOpt =>
      let filtered := res.selectedRecipients.filter fun r => !dropMembers.contains r
      let final := match retainOpt with
        | none => filtered
        | some n => filtered.take n
      .ok { res with selectedRecipients := final }
    | .forwarderLifecycle _ downtimeNs elapsedNs =>
      if downtimeNs == 0 then
        .error (.invalidParameters k "downtime_nanos must be positive")
      else if elapsedNs < downtimeNs then
        .ok (markDrop res)
      else
        .ok res
    | .forwardingMutation mutation currentHops =>
      match mutation with
      | .wrongPort recipient =>
        .ok { res with selectedRecipients := [recipient] }
      | .flood recipients =>
        .ok { res with selectedRecipients := recipients }
      | .blackhole =>
        .ok { (markDrop res) with selectedRecipients := [] }
      | .loop nextHop hopLimit =>
        if hopLimit == 0 || hopLimit.toNat > HARD_NETWORK_FORWARDING_MUTATION_DEPTH then
          .error (.invalidParameters k "invalid loop hop_limit")
        else if currentHops >= hopLimit then
          .ok (markDrop res)
        else
          .ok { res with selectedRecipients := [nextHop] }
      | .staleAge ageNs expNs expiredDrops =>
        if expNs == 0 then .error (.invalidParameters k "expiration_nanos must be positive")
        else if ageNs >= expNs && expiredDrops then .ok (markDrop res)
        else .ok res
    | .routeTransition _ _ inFlightPolicy converged =>
      if converged then .ok res
      else match inFlightPolicy with
        | .drop => .ok (markDrop res)
        | .typedError => .ok { (markDrop res) with typedError := some "route_unconverged" }
        | .preserve | .reevaluate => .ok res
    | .controlPlaneService rateBps queueBound queuedEvents workBits =>
      if rateBps == 0 || queueBound == 0 || workBits == 0 then
        .error (.invalidParameters k "control plane service bounds must be positive")
      else if queuedEvents >= queueBound then
        .ok (markDrop res)
      else
        let delayNs := ((workBits.toNat * 1_000_000_000 + rateBps.toNat - 1) / rateBps.toNat).toUInt64
        addDelayNanos k res delayNs
    | .firewallDisposition action rejectOpt =>
      if (action == .reject) != rejectOpt.isSome then
        .error (.invalidParameters k "typed_reject required iff action=reject")
      else match action with
        | .accept => .ok res
        | .drop => .ok (markDrop res)
        | .reject => .ok { (markDrop res) with typedError := rejectOpt }
    | .connectionState tableBound tableSize flowPresent overflow =>
      if tableBound == 0 then
        .error (.invalidParameters k "table_bound must be positive")
      else if flowPresent || tableSize < tableBound then
        .ok res
      else match overflow with
        | .dropNewest => .ok (markDrop res)
        | .evictOldest | .keyedEviction => .ok res
        | .typedError resp => .ok { (markDrop res) with typedError := some resp }
    | .sharedMedium _ collision captured backoffNs dutyCycleExceeded =>
      if dutyCycleExceeded then
        .ok (markDrop res)
      else if collision && !captured then
        if backoffNs > 0 then addDelayNanos k res backoffNs else .ok (markDrop res)
      else
        .ok res
    | .rfChannel carrierHz bwHz txFw noiseFw delayNs rateOpt lossP draw =>
      if carrierHz == 0 || bwHz == 0 || txFw == 0 || noiseFw == 0 || lossP > MILLIONTHS_DENOM then
        .error (.invalidParameters k "invalid rf_channel parameters")
      else
        let r1 ← if delayNs > 0 then addDelayNanos k res delayNs else .ok res
        let r2 := match rateOpt with
          | none => r1
          | some bps => { r1 with frameEffects := { r1.frameEffects with
              serializationRateCapBps := applyRateCap r1.frameEffects.serializationRateCapBps bps } }
        let dropped := r2.frameEffects.drop || probabilityMillionthsFires lossP draw
        .ok { r2 with frameEffects := { r2.frameEffects with drop := dropped } }
    | .association associated _ dropUnassoc =>
      if !associated && dropUnassoc then .ok (markDrop res) else .ok res
    | .controlResultTransform kind biasNs errOpt =>
      let r1 := { res with controlResultKind := some kind }
      match kind with
      | .drop => .ok (markDrop r1)
      | .error => .ok { (markDrop r1) with typedError := errOpt.orElse (fun _ => some "control_error") }
      | .bias =>
        let dTicks := biasNs * (Int.ofNat TICKS_PER_NS.toNat)
        .ok { r1 with frameEffects := { r1.frameEffects with
          latencyDeltaTicks := r1.frameEffects.latencyDeltaTicks + dTicks } }
      | .stale | .replace => .ok r1
    | .contact inWindow rangeDelayNs _ _ =>
      if !inWindow then .ok (markDrop res)
      else if rangeDelayNs > 0 then addDelayNanos k res rangeDelayNs
      else .ok res
    | .custodyQueue capBytes capBundles occBytes occBundles expired visitedHops maxHops =>
      if capBytes == 0 || capBundles == 0 || maxHops == 0 || maxHops > 256 then
        .error (.invalidParameters k "invalid custody queue bounds")
      else
        let frameLen : UInt64 := UInt64.ofNat res.transformedPayload.size
        if expired || visitedHops >= maxHops || occBundles >= capBundles ||
            occBytes.toNat + frameLen.toNat > capBytes.toNat then
          .ok (markDrop res)
        else
          .ok res
  return { updated with handledEffects := updated.handledEffects ++ [k] }

/-- Resolves one `NetworkAction`, failing closed on any non-Network `EffectKind`,
spec mismatch, or illegal target/phase pair. -/
def resolveOne
    (ctx : NetworkFrameContext)
    (res : NetworkAdapterResolution)
    (action : NetworkAction) : Except NetworkAdapterError NetworkAdapterResolution := do
  if !supportsEffect action.effectKind then
    throw (.nonNetworkEffect action.effectKind)
  if action.spec.kind != action.effectKind then
    throw (.specKindMismatch action.effectKind action.spec.kind)
  match action.targetKind, action.phase with
  | some t, some p =>
    if !action.effectKind.accepts t p then
      throw (.invalidTargetOrPhase action.effectKind t p)
  | _, _ => pure ()
  applySpec ctx res action.spec

/-- Resolves an ordered batch of `NetworkAction`s for `ctx`. -/
def resolveBatch
    (ctx : NetworkFrameContext)
    (actions : List NetworkAction) : Except NetworkAdapterError NetworkAdapterResolution :=
  let init : NetworkAdapterResolution :=
    { transformedPayload := ctx.payload, selectedRecipients := ctx.recipients }
  actions.foldlM (resolveOne ctx) init

end NetworkAdapter

/-- Exact total witness returning a valid `NetworkEffectSpec` for every
`k ∈ EffectKind.networkEffects` and `none` for all non-network effects. -/
def canonicalNetworkSpec? : EffectKind → Option NetworkEffectSpec
  | .networkAvailability => some (.availability .up true .preserve)
  | .networkFlap => some (.flap 100 100 100 500)
  | .networkNegotiatedMode => some (.negotiatedMode 1_000_000 .full 1 .none false)
  | .networkProfileDelta => some (.profileDelta (some 10) (some 1_000_000) none none 0)
  | .networkPropagationDelay => some (.propagationDelay 50)
  | .networkAccessDelay => some (.accessDelay 25 "arbitration")
  | .networkJitter => some (.jitter 100 42)
  | .networkServiceCurve => some (.serviceCurve [(0, 1_000_000)] 10)
  | .networkTokenBucket => some (.tokenBucket 1_000_000 8192 8192)
  | .networkQueuePolicy => some (.queuePolicy 65536 64 0 0 .fifo .tailDrop none)
  | .networkFrameLoss => some (.frameLoss (some 0) none 0)
  | .networkBurstErrorState => some (.burstErrorState false 0 1_000_000 0 0 0)
  | .networkDuplicate => some (.duplicate 0 10 1 0)
  | .networkReorder => some (.reorder 50 0)
  | .networkPayloadTransform => some (.payloadTransform (.bitFlip 0 1 0x01))
  | .networkDetectedFrameError => some (.detectedFrameError .crc .corrected 0 0 true 0)
  | .networkMtu => some (.mtu 1500 .drop none)
  | .networkPauseBackpressure => some (.pauseBackpressure "best-effort" (some 10) false)
  | .networkRecipientSubset => some (.recipientSubset [] none)
  | .networkForwarderLifecycle => some (.forwarderLifecycle .restart 100 200)
  | .networkForwardingMutation => some (.forwardingMutation (.wrongPort "node-b") 0)
  | .networkRouteTransition => some (.routeTransition "path-a" "path-b" .preserve true)
  | .networkControlPlaneService => some (.controlPlaneService 1_000_000 16 0 64)
  | .networkFirewallDisposition => some (.firewallDisposition .accept none)
  | .networkConnectionState => some (.connectionState 64 0 true .dropNewest)
  | .networkSharedMedium => some (.sharedMedium 1 false false 0 false)
  | .networkRfChannel => some (.rfChannel 2_400_000_000 20_000_000 1_000_000 1_000 10 none 0 0)
  | .networkAssociation => some (.association true false true)
  | .networkControlResultTransform => some (.controlResultTransform .replace 0 none)
  | .networkContact => some (.contact true 10 "beam-1" "gw-1")
  | .networkCustodyQueue => some (.custodyQueue 65536 32 0 0 false 0 8)
  | _ => none

/-! ## Theorems -/

/-- The host Network adapter supports and successfully resolves all 31
`PRODUCTION_NETWORK_EFFECTS`. -/
theorem networkAdapter_handles_all_31_effects :
    EffectKind.networkEffects.length = 31 ∧
      EffectKind.networkEffects.all (fun k =>
        NetworkAdapter.supportsEffect k &&
        match canonicalNetworkSpec? k with
        | some spec =>
          spec.kind == k &&
          (NetworkAdapter.resolveBatch {} [{ effectKind := k, spec := spec }]).isOk
        | none => false) = true := by
  decide +kernel

/-- Network adapter resolution is pure and deterministic. -/
theorem networkAdapter_deterministic
    (ctx₁ ctx₂ : NetworkFrameContext)
    (a₁ a₂ : List NetworkAction)
    (hctx : ctx₁ = ctx₂) (ha : a₁ = a₂) :
    NetworkAdapter.resolveBatch ctx₁ a₁ = NetworkAdapter.resolveBatch ctx₂ a₂ := by
  subst hctx; subst ha; rfl

/-- Any non-Network effect (Storage or Node) is rejected fail-closed with
`NetworkAdapterError.nonNetworkEffect`. -/
theorem networkAdapter_rejects_non_network_effect
    (ctx : NetworkFrameContext)
    (res : NetworkAdapterResolution)
    (action : NetworkAction)
    (hnot : action.effectKind.descriptor.adapter ≠ .network) :
    NetworkAdapter.resolveOne ctx res action =
      .error (.nonNetworkEffect action.effectKind) := by
  have hsup : NetworkAdapter.supportsEffect action.effectKind = false := by
    unfold NetworkAdapter.supportsEffect
    cases h : action.effectKind.descriptor.adapter
    · exact False.elim (hnot h)
    · rfl
    · rfl
  unfold NetworkAdapter.resolveOne
  simp [hsup, throw, throwThe, MonadExceptOf.throw, bind, Except.bind]

/-- `applyRateCap` computes the exact `Minimum` over positive bit-rate caps. -/
theorem networkAdapter_rateCap_min (a b : UInt64) (hb : b ≠ 0) :
    applyRateCap (some a) b = some (min a b) := by
  unfold applyRateCap
  have hb0 : (b == 0) = false := beq_false_of_ne hb
  simp [hb0]

end Crucible.Engine.FaultSignal.NetworkAdapter
