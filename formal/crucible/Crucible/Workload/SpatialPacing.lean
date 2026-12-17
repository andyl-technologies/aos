import Crucible.Workload.Env
import Crucible.Workload.Guidance
import Crucible.Workload.NetQueue
import Crucible.Workload.Spec
import Lean.Data.Json

/-!
# Spatial-network packet pacing & QoS pilot (`Crucible.Workload.SpatialPacing`)

A complete, proven `WorkloadSpec` grounded in Crucible's two-node spatial
networking workload (`sat-tx` → `ground-rx` over a degraded 3D spatial link
topology, `tests/crucible/phase9-spatial-network-workload-vm.nix`):

1. **Link & beam tracking (`link_state_changed`)**: updates link up/down status,
   effective bandwidth and RTT, recomputes the active BDP in-flight ceiling
   (`InFlightWindow.bdpFromLink`), and switches active beam identity while
   preserving delivered sequence history (`HandoverState.switchBeam`).
2. **Token-bucket pacing & BDP in-flight ceiling (`net_frame_observed`)**:
   refills tokens on virtual-time progression and enforces both token-bucket
   budget and `inFlightBytes + bytes ≤ bdpBytes` on every emitted frame.
3. **2-class strict-priority queueing (`priority = 0` telemetry/control ahead of
   `priority > 0` bulk)**: refuses bulk emission whenever Class 0 frames are
   queued (`PriorityQueue.high_priority_not_starved_by_low`).
4. **Handover delivery continuity**: enforces globally duplicate-free and
   per-beam strictly monotonic frame delivery across beam handovers.
5. **Faults & guest markers (`applied_fault_observed`, `guest_marker_observed`,
   `node_lifecycle_observed`)**: tracks active fault IDs, queue depth markers,
   and node resets cleanly.

## Theorems

* `SpatialPacing.inv_init`, `SpatialPacing.inv_step`, `SpatialPacing.inv_reach`:
  every reachable state preserves token-bucket capacity, queue depth bound, BDP
  in-flight ceiling, and duplicate-free handover delivery.
* `SpatialPacing.allowBdpOvershoot_violates_inv`: weakened-rule counterexample
  proving that disabling the BDP guard allows a reachable state with
  `inFlightBytes > bdpBytes`.
* `SpatialPacing.spatialPacing_guidance_margins_nonneg_under_inv`: whenever
  `Inv s` holds, `bdp_headroom ≥ 0`, `queue_headroom ≥ 0`, and every reported
  guidance margin is non-negative.
-/

namespace Crucible.Workload.SpatialPacing

open Lean
open Crucible
open Crucible.Core.Trace
open Crucible.Workload
open Crucible.Workload.NetQueue

/-! ## Part 1: State and policy rules -/

/-- Policy rules controlling safety guards in `SpatialPacing`. -/
structure Rules where
  /-- Enforce `inFlightBytes + bytes ≤ bdpBytes` on frame emission. -/
  enforceBdpCeiling : Bool := true
  /-- Enforce strict Class 0 priority over bulk traffic (`priority > 0`). -/
  enforceStrictPriority : Bool := true
  /-- Enforce token-bucket pacing budget on frame emission. -/
  enforceTokenBucket : Bool := true
  /-- Enforce duplicate-free, per-beam monotonic delivery across handovers. -/
  enforceHandoverContinuity : Bool := true
  deriving DecidableEq, Repr, BEq

/-- Standard fail-closed spatial-pacing rules. -/
def strictRules : Rules := {}

/-- Weakened rules that omit the BDP ceiling check on emit. -/
def allowBdpOvershoot : Rules := { enforceBdpCeiling := false }

/-- Full state of the spatial-network packet pacing and QoS oracle. -/
structure State where
  /-- Active link identifier (`sat-ground-0` by default). -/
  activeLink : String := "sat-ground-0"
  /-- Whether the active link is currently up. -/
  linkUp : Bool := true
  /-- Effective link bandwidth in bits per second. -/
  bandwidthBps : Nat := 8000000
  /-- Effective link round-trip time in microseconds. -/
  rttUs : Nat := 4000
  /-- Effective packet loss probability in parts per million. -/
  lossPpm : Nat := 0
  /-- Highest observed virtual-time tick coordinate. -/
  lastTick : Nat := 0
  /-- Token bucket governing paced transmission rate. -/
  bucket : TokenBucket := TokenBucket.init 4096 1
  /-- Bounded 2-class strict-priority transmit queue. -/
  queue : PriorityQueue := PriorityQueue.init 64
  /-- BDP-bounded in-flight byte window. -/
  window : InFlightWindow := InFlightWindow.init 4000
  /-- Beam handover and delivered-sequence continuity state. -/
  handover : HandoverState := HandoverState.init "beam-0"
  /-- Currently active injected fault identifiers. -/
  activeFaults : List String := []
  /-- Count of emitted Class 0 (high-priority telemetry/control) frames. -/
  class0Emitted : Nat := 0
  /-- Count of delivered Class 0 frames. -/
  class0Delivered : Nat := 0
  /-- Count of emitted Class 1+ (bulk) frames. -/
  class1Emitted : Nat := 0
  /-- Count of delivered Class 1+ frames. -/
  class1Delivered : Nat := 0
  /-- Count of dropped frames. -/
  droppedFrames : Nat := 0
  /-- Count of reordered frames. -/
  reorderedFrames : Nat := 0
  /-- Most recent guest marker tag observed. -/
  lastMarkerTag : String := ""
  /-- Most recent guest marker numeric value observed. -/
  lastMarkerValue : Nat := 0
  deriving DecidableEq, Repr, BEq

namespace State

/-- Default initial spatial-pacing state (8 Mbps, 4 ms RTT → 4000 B BDP). -/
def init : State := {}

end State

/-! ## Part 2: Actions, projection, and refusals -/

/-- Projected actions driving the `SpatialPacing` state machine. -/
inductive Action where
  /-- Link or beam topology/rate/RTT/loss change. -/
  | linkUpdate (tick : Nat) (linkId : String) (up : Bool)
      (bandwidthBps rttUs lossPpm : Nat) (beamId : String)
  /-- Enqueue a frame into the 2-class priority queue. -/
  | enqueueFrame (tick priority seq : Nat)
  /-- Emit a frame onto the active link. -/
  | emitFrame (tick priority seq bytes : Nat)
  /-- Deliver a frame at the receiver on the active beam. -/
  | deliverFrame (tick priority seq bytes : Nat)
  /-- Drop an in-flight frame on the degraded link. -/
  | dropFrame (tick bytes : Nat)
  /-- Observe an in-transit frame reorder. -/
  | reorderFrame (tick : Nat)
  /-- Activate or clear a spatial fault signal. -/
  | faultUpdate (tick : Nat) (faultId kind : String) (active : Bool)
  /-- Record an informational guest white-box marker. -/
  | guestMarker (tick : Nat) (tag : String) (value : Nat)
  /-- Record a node lifecycle transition (`boot`, `crash`, `reboot`, `shutdown`). -/
  | nodeLifecycle (tick : Nat) (phase : String)
  deriving DecidableEq, Repr, BEq

/-- Structured refusal reasons returned when a spatial-pacing guard fails. -/
inductive Refusal where
  /-- Attempted to emit a frame while the active link is down. -/
  | linkDown
  /-- Attempted to emit a frame exceeding available token-bucket budget. -/
  | tokenBucketExhausted
  /-- Attempted to emit a frame pushing `inFlightBytes` above `bdpBytes`. -/
  | bdpCeilingExceeded
  /-- Attempted to emit a bulk frame while Class 0 frames are queued. -/
  | priorityInversion
  /-- Attempted to enqueue into a full transmit queue. -/
  | queueCapacityExceeded
  /-- Receiver delivered a duplicate or non-monotonic sequence across handovers. -/
  | duplicateOrNonMonotonicDelivery
  deriving DecidableEq, Repr, BEq

/-- Maps each `Refusal` to a rich `Violation` for break-on-violation debugging. -/
def describeRefusal : Refusal → Violation
  | .linkDown =>
    { machine := "Crucible.Workload.SpatialPacing"
      invariant := "link_up_before_emit"
      failedGuard := "state.linkUp == true"
      reason := "link_down" }
  | .tokenBucketExhausted =>
    { machine := "Crucible.Workload.SpatialPacing"
      invariant := "token_bucket_budget"
      failedGuard := "bytes <= refilledBucket.tokens"
      reason := "token_bucket_exhausted" }
  | .bdpCeilingExceeded =>
    { machine := "Crucible.Workload.SpatialPacing"
      invariant := "bdp_inflight_ceiling"
      failedGuard := "window.inFlightBytes + bytes <= window.bdpBytes"
      reason := "bdp_ceiling_exceeded" }
  | .priorityInversion =>
    { machine := "Crucible.Workload.SpatialPacing"
      invariant := "strict_priority_class0_first"
      failedGuard := "priority == 0 || queue.highQueue.isEmpty"
      reason := "priority_inversion" }
  | .queueCapacityExceeded =>
    { machine := "Crucible.Workload.SpatialPacing"
      invariant := "queue_depth_bounded"
      failedGuard := "queue.depth < queue.maxDepth"
      reason := "queue_capacity_exceeded" }
  | .duplicateOrNonMonotonicDelivery =>
    { machine := "Crucible.Workload.SpatialPacing"
      invariant := "handover_delivery_continuity"
      failedGuard := "handover.canDeliver activeBeam seq"
      reason := "duplicate_or_nonmonotonic_delivery" }

/-- Projects canonical `WorldObs` records into `SpatialPacing.Action` steps. -/
def project : WorldObs → List Action
  | .linkStateChange o =>
    [.linkUpdate o.virtualTimeTicks o.linkId o.up o.bandwidthBps o.rttUs o.lossPpm o.beamId]
  | .netFrame o =>
    if o.action == "emit" || o.action == "tx" then
      [.emitFrame o.virtualTimeTicks o.priority o.seq o.bytes]
    else if o.action == "deliver" || o.action == "rx" then
      [.deliverFrame o.virtualTimeTicks o.priority o.seq o.bytes]
    else if o.action == "drop" then
      [.dropFrame o.virtualTimeTicks o.bytes]
    else if o.action == "reorder" then
      [.reorderFrame o.virtualTimeTicks]
    else if o.action == "enqueue" then
      [.enqueueFrame o.virtualTimeTicks o.priority o.seq]
    else
      []
  | .appliedFault o =>
    [.faultUpdate o.virtualTimeTicks o.faultId o.kind o.active]
  | .guestMarker o =>
    if o.tag == "enqueue_high" then
      [.enqueueFrame o.virtualTimeTicks 0 o.value]
    else if o.tag == "enqueue_low" || o.tag == "enqueue_bulk" then
      [.enqueueFrame o.virtualTimeTicks 1 o.value]
    else
      [.guestMarker o.virtualTimeTicks o.tag o.value]
  | .nodeLifecycle o =>
    [.nodeLifecycle o.virtualTimeTicks o.phase]
  | .diskOp _ | .guestSyscall _ | .memorySafety _ | .netStreamEvent _ =>
    []

/-! ## Part 3: Guards, transitions, and `StepMachine` -/

/-- Computes the refilled token bucket at `tick`. -/
def refilledBucket (s : State) (tick : Nat) : TokenBucket :=
  let elapsed := if tick ≥ s.lastTick then tick - s.lastTick else 0
  s.bucket.refill elapsed

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (rules : Rules) (s : State) : Action → Prop
  | .linkUpdate _ _ _ _ _ _ _ => True
  | .enqueueFrame _ _ _ => s.queue.canEnqueue = true
  | .emitFrame tick priority _ bytes =>
    let b := refilledBucket s tick
    s.linkUp = true ∧
    (rules.enforceTokenBucket = true → b.canSend bytes = true) ∧
    (rules.enforceBdpCeiling = true → s.window.canEmit bytes = true) ∧
    (rules.enforceStrictPriority = true →
      priority = 0 ∨ s.queue.highQueue = [])
  | .deliverFrame _ _ seq _ =>
    rules.enforceHandoverContinuity = true →
      s.handover.canDeliver s.handover.activeBeam seq = true
  | .dropFrame _ _ => True
  | .reorderFrame _ => True
  | .faultUpdate _ _ _ _ => True
  | .guestMarker _ _ _ => True
  | .nodeLifecycle _ _ => True

instance instDecidableAllowedWith (rules : Rules) (s : State) (a : Action) :
    Decidable (AllowedWith rules s a) := by
  cases a <;> unfold AllowedWith <;> infer_instance

/-- Names the highest-priority failing guard when `AllowedWith` fails. -/
def refusalReason (rules : Rules) (s : State) : Action → Refusal
  | .enqueueFrame _ _ _ => .queueCapacityExceeded
  | .emitFrame tick priority _ bytes =>
    let b := refilledBucket s tick
    firstFailure .bdpCeilingExceeded
      [(s.linkUp, .linkDown),
       (!rules.enforceStrictPriority || priority == 0 || s.queue.highQueue.isEmpty,
         .priorityInversion),
       (!rules.enforceBdpCeiling || s.window.canEmit bytes, .bdpCeilingExceeded),
       (!rules.enforceTokenBucket || b.canSend bytes, .tokenBucketExhausted)]
  | .deliverFrame _ _ _ _ => .duplicateOrNonMonotonicDelivery
  | _ => .linkDown

/-- Executable guard check matching `AllowedWith rules`. -/
def checkWithRules (rules : Rules) (s : State) (a : Action) : Except Refusal Unit :=
  checkWith (AllowedWith rules) (refusalReason rules) s a

/-- Every action accepted by `checkWithRules` satisfies `AllowedWith`. -/
theorem checkWithRules_sound (rules : Rules) (s : State) (a : Action)
    (hok : checkWithRules rules s a = .ok ()) : AllowedWith rules s a :=
  (checkWith_iff).mp hok

/-- Deterministic state transition for one `Action`. -/
def apply (s : State) : Action → State
  | .linkUpdate tick linkId up bandwidthBps rttUs lossPpm beamId =>
    let newBdp := InFlightWindow.bdpFromLink up bandwidthBps rttUs
    let nextHandover :=
      if beamId.isEmpty then s.handover else s.handover.switchBeam beamId
    { s with
      activeLink := if linkId.isEmpty then s.activeLink else linkId
      linkUp := up
      bandwidthBps := bandwidthBps
      rttUs := rttUs
      lossPpm := lossPpm
      lastTick := max s.lastTick tick
      window := s.window.updateBdp newBdp
      handover := nextHandover }
  | .enqueueFrame tick priority seq =>
    { s with
      lastTick := max s.lastTick tick
      queue := s.queue.enqueue priority seq }
  | .emitFrame tick priority _ bytes =>
    let b := refilledBucket s tick
    let nextQueue := s.queue.dequeue priority
    { s with
      lastTick := max s.lastTick tick
      bucket := b.send bytes
      queue := nextQueue
      window := s.window.emit bytes
      class0Emitted := if priority == 0 then s.class0Emitted + 1 else s.class0Emitted
      class1Emitted := if priority == 0 then s.class1Emitted else s.class1Emitted + 1 }
  | .deliverFrame tick priority seq bytes =>
    { s with
      lastTick := max s.lastTick tick
      window := s.window.ack bytes
      handover := s.handover.deliver s.handover.activeBeam seq
      class0Delivered := if priority == 0 then s.class0Delivered + 1 else s.class0Delivered
      class1Delivered := if priority == 0 then s.class1Delivered else s.class1Delivered + 1 }
  | .dropFrame tick bytes =>
    { s with
      lastTick := max s.lastTick tick
      window := s.window.ack bytes
      droppedFrames := s.droppedFrames + 1 }
  | .reorderFrame tick =>
    { s with
      lastTick := max s.lastTick tick
      reorderedFrames := s.reorderedFrames + 1 }
  | .faultUpdate tick faultId _ active =>
    let nextFaults :=
      if active then
        if s.activeFaults.contains faultId then s.activeFaults else s.activeFaults ++ [faultId]
      else
        s.activeFaults.filter (· != faultId)
    { s with
      lastTick := max s.lastTick tick
      activeFaults := nextFaults }
  | .guestMarker tick tag value =>
    { s with
      lastTick := max s.lastTick tick
      lastMarkerTag := tag
      lastMarkerValue := value }
  | .nodeLifecycle tick phase =>
    let resetTransient := phase == "crash" || phase == "crashed" || phase == "shutdown"
    { s with
      lastTick := max s.lastTick tick
      queue := if resetTransient then PriorityQueue.init s.queue.maxDepth else s.queue
      window := if resetTransient then InFlightWindow.init s.window.bdpBytes else s.window }

/-- Guarded step machine parameterized by `rules`. -/
def machineWith (rules : Rules) : StepMachine State Action Refusal where
  Allowed := AllowedWith rules
  apply := apply
  check := checkWithRules rules
  check_sound := checkWithRules_sound rules

/-- Standard fail-closed `SpatialPacing` step machine. -/
def machine : StepMachine State Action Refusal :=
  machineWith strictRules

/-! ## Part 4: Inductive safety invariant and proofs -/

/-- Composite safety invariant composing all four proven `NetQueue` invariants. -/
structure Inv (s : State) : Prop where
  /-- Token bucket never exceeds capacity. -/
  bucket_inv : s.bucket.Inv
  /-- Priority transmit queue never exceeds `maxDepth`. -/
  queue_inv : s.queue.Inv
  /-- In-flight bytes never exceed the active link's BDP ceiling. -/
  window_inv : s.window.Inv
  /-- Delivered sequence numbers remain duplicate-free across beam handovers. -/
  handover_inv : s.handover.Inv

/-- The default initial state satisfies `Inv`. -/
theorem inv_init : Inv State.init where
  bucket_inv := TokenBucket.init_inv 4096 1
  queue_inv := PriorityQueue.init_inv 64
  window_inv := InFlightWindow.init_inv 4000
  handover_inv := HandoverState.init_inv "beam-0"

/-- Every allowed step under `strictRules` preserves `Inv`. -/
theorem inv_step (s : State) (a : Action) (hinv : Inv s)
    (hall : machine.Allowed s a) : Inv (machine.apply s a) := by
  cases a with
  | linkUpdate tick linkId up bandwidthBps rttUs lossPpm beamId =>
    refine ⟨hinv.bucket_inv, hinv.queue_inv, ?_, ?_⟩
    · exact InFlightWindow.updateBdp_preserves_inv s.window _
    · dsimp [machine, machineWith, apply]
      split
      · exact hinv.handover_inv
      · exact HandoverState.switchBeam_preserves_inv s.handover beamId hinv.handover_inv
  | enqueueFrame tick priority seq =>
    refine ⟨hinv.bucket_inv, ?_, hinv.window_inv, hinv.handover_inv⟩
    exact PriorityQueue.queue_depth_bounded s.queue priority seq hinv.queue_inv hall
  | emitFrame tick priority seq bytes =>
    rcases hall with ⟨_, _, hbdp, _⟩
    have hwin : s.window.canEmit bytes = true := hbdp rfl
    refine ⟨?_, ?_, ?_, hinv.handover_inv⟩
    · exact TokenBucket.tokens_le_capacity (refilledBucket s tick) bytes
        (TokenBucket.tokens_le_capacity_refill s.bucket _)
    · exact PriorityQueue.dequeue_preserves_inv s.queue priority hinv.queue_inv
    · exact InFlightWindow.inflight_le_bdp s.window bytes hwin
  | deliverFrame tick priority seq bytes =>
    have hdel : s.handover.canDeliver s.handover.activeBeam seq = true := hall rfl
    refine ⟨hinv.bucket_inv, hinv.queue_inv, ?_, ?_⟩
    · exact InFlightWindow.ack_preserves_inv s.window bytes hinv.window_inv
    · exact HandoverState.deliver_preserves_inv s.handover s.handover.activeBeam seq
        hinv.handover_inv hdel
  | dropFrame tick bytes =>
    refine ⟨hinv.bucket_inv, hinv.queue_inv, ?_, hinv.handover_inv⟩
    exact InFlightWindow.ack_preserves_inv s.window bytes hinv.window_inv
  | reorderFrame tick =>
    exact ⟨hinv.bucket_inv, hinv.queue_inv, hinv.window_inv, hinv.handover_inv⟩
  | faultUpdate tick faultId kind active =>
    exact ⟨hinv.bucket_inv, hinv.queue_inv, hinv.window_inv, hinv.handover_inv⟩
  | guestMarker tick tag value =>
    exact ⟨hinv.bucket_inv, hinv.queue_inv, hinv.window_inv, hinv.handover_inv⟩
  | nodeLifecycle tick phase =>
    dsimp [machine, machineWith, apply]
    refine ⟨hinv.bucket_inv, ?_, ?_, hinv.handover_inv⟩
    · split
      · exact PriorityQueue.init_inv s.queue.maxDepth
      · exact hinv.queue_inv
    · split
      · exact InFlightWindow.init_inv s.window.bdpBytes
      · exact hinv.window_inv

/-- Every state reachable from `State.init` under `strictRules` satisfies `Inv`. -/
theorem inv_reach {s : State} (hreach : Star machine.step State.init s) : Inv s :=
  Star.invariant
    (fun _ _ hi ⟨a, hall, hnext⟩ => hnext ▸ inv_step _ a hi hall)
    hreach
    inv_init

/-! ## Part 5: Weakened-rule counterexample -/

/-- Weakened-rule counterexample: disabling `enforceBdpCeiling` permits a
single oversized frame emission on a 256-byte BDP link that reaches a state
violating `Inv` (`inFlightBytes > bdpBytes`). -/
theorem allowBdpOvershoot_violates_inv :
    ∃ s : State,
      Star (machineWith allowBdpOvershoot).step State.init s ∧ ¬ Inv s := by
  let actions : List Action :=
    [.linkUpdate 10 "sat-ground-0" true 500000 4000 0 "beam-0",
     .emitFrame 20 0 1 512]
  let finalState := run apply State.init actions
  refine ⟨finalState, ?_, ?_⟩
  · exact star_run (allowed := AllowedWith allowBdpOvershoot) (apply := apply)
      (s := State.init) (events := actions) (by decide)
  · intro hinv
    have hwin : finalState.window.inFlightBytes ≤ finalState.window.bdpBytes := hinv.window_inv
    have hgt : finalState.window.inFlightBytes > finalState.window.bdpBytes := by decide
    omega

/-! ## Part 6: `WorkloadSpec` packaging and JSON state rendering -/

/-- Proven `WorkloadSpec` for `spatial-pacing-oracle` and `crucible-model`. -/
def spec : WorkloadSpec State Action Refusal where
  modelName := "spatial-pacing"
  oracleId := "crucible-workload/spatial-pacing"
  oracleDigest := "crucible-workload:v1:spatial-pacing"
  requiredChannels :=
    [{ channel := .netFrames, minPayloadCapBytes := 0 }]
  optionalChannels :=
    [{ channel := .faultSignal, minPayloadCapBytes := 0 },
     { channel := .guestMarkers, minPayloadCapBytes := 0 },
     { channel := .lifecycle, minPayloadCapBytes := 0 }]
  init := State.init
  project := project
  machine := machine
  inv := Inv
  inv_init := inv_init
  inv_step := inv_step
  describeRefusal := describeRefusal

private def cfgOr (τ : Type) [FromJson τ] (j : Json) (key : String) (default : τ) : τ :=
  ((j.getObjValAs? τ key).toOption).getD default

/-- Initializes a `SpatialPacing.State` from optional `reset` config JSON. -/
def initFromJson (cfg : Json) : Except String State :=
  let up := cfgOr Bool cfg "up" true
  let bw := cfgOr Nat cfg "bandwidth_bps" 8000000
  let rtt := cfgOr Nat cfg "rtt_us" 4000
  let loss := cfgOr Nat cfg "loss_ppm" 0
  let bdp := cfgOr Nat cfg "bdp_bytes" (InFlightWindow.bdpFromLink up bw rtt)
  let cap := cfgOr Nat cfg "bucket_capacity" 4096
  let rate := cfgOr Nat cfg "refill_rate_per_tick" 1
  let maxDepth := cfgOr Nat cfg "max_queue_depth" 64
  let linkId := cfgOr String cfg "link_id" "sat-ground-0"
  let beamId := cfgOr String cfg "beam_id" "beam-0"
  .ok
    { activeLink := linkId
      linkUp := up
      bandwidthBps := bw
      rttUs := rtt
      lossPpm := loss
      lastTick := 0
      bucket := TokenBucket.init cap rate
      queue := PriorityQueue.init maxDepth
      window := InFlightWindow.init bdp
      handover := HandoverState.init beamId }

/-- Renders `SpatialPacing.State` as JSON for oracle `step`, `query`, and
`check-trace` responses. -/
def stateJson (s : State) : Json :=
  let faultsJson := Json.arr (s.activeFaults.foldl (fun acc f => acc.push (Json.str f)) #[])
  Json.mkObj
    [("active_link", Json.str s.activeLink),
     ("link_up", Json.bool s.linkUp),
     ("bandwidth_bps", Json.num s.bandwidthBps),
     ("rtt_us", Json.num s.rttUs),
     ("loss_ppm", Json.num s.lossPpm),
     ("last_tick", Json.num s.lastTick),
     ("bucket_capacity", Json.num s.bucket.capacity),
     ("bucket_tokens", Json.num s.bucket.tokens),
     ("queue_max_depth", Json.num s.queue.maxDepth),
     ("queue_high_depth", Json.num s.queue.highQueue.length),
     ("queue_low_depth", Json.num s.queue.lowQueue.length),
     ("bdp_bytes", Json.num s.window.bdpBytes),
     ("in_flight_bytes", Json.num s.window.inFlightBytes),
     ("active_beam", Json.str s.handover.activeBeam),
     ("beam_epoch", Json.num s.handover.beamEpoch),
     ("delivered_count", Json.num s.handover.deliveredSeqs.length),
     ("active_faults", faultsJson),
     ("class0_emitted", Json.num s.class0Emitted),
     ("class0_delivered", Json.num s.class0Delivered),
     ("class1_emitted", Json.num s.class1Emitted),
     ("class1_delivered", Json.num s.class1Delivered),
     ("dropped_frames", Json.num s.droppedFrames),
     ("reordered_frames", Json.num s.reorderedFrames),
     ("last_marker_tag", Json.str s.lastMarkerTag),
     ("last_marker_value", Json.num s.lastMarkerValue)]

/-! ## Part 7: Lean-guided exploration (`WorkloadGuidance`) -/

/-- Buckets in-flight byte utilization relative to the active BDP ceiling so
abstract state keys collapse minor byte jitter while separating BDP cliffs. -/
def inflightBucket (w : InFlightWindow) : String :=
  if w.bdpBytes == 0 then
    "zero_bdp"
  else if w.inFlightBytes == 0 then
    "empty"
  else if w.inFlightBytes * 4 >= w.bdpBytes * 3 then
    "critical"
  else if w.inFlightBytes * 2 >= w.bdpBytes then
    "high"
  else
    "low"

/-- Deterministic canonical abstract-state key summarizing beam identity,
link status, BDP utilization bucket, per-class queue depths, and fault status. -/
def abstractStateKey (s : State) : String :=
  let linkTag := if s.linkUp then "up" else "down"
  let faultTag := if s.activeFaults.isEmpty then "clean" else "fault"
  s!"beam={s.handover.activeBeam}|link={linkTag}|inflight={inflightBucket s.window}|hq={s.queue.highQueue.length}|lq={s.queue.lowQueue.length}|fault={faultTag}"

/-- Canonical snake_case transition kind for a projected `SpatialPacing.Action`. -/
def transitionKind : Action → String
  | .linkUpdate _ _ _ _ _ _ _ => "link_update"
  | .enqueueFrame _ priority _ => if priority == 0 then "enqueue_high" else "enqueue_low"
  | .emitFrame _ priority _ _ => if priority == 0 then "emit_high" else "emit_low"
  | .deliverFrame _ priority _ _ => if priority == 0 then "deliver_high" else "deliver_low"
  | .dropFrame _ _ => "drop_frame"
  | .reorderFrame _ => "reorder_frame"
  | .faultUpdate _ _ _ active => if active then "fault_activate" else "fault_clear"
  | .guestMarker _ tag _ => s!"guest_marker:{tag}"
  | .nodeLifecycle _ phase => s!"node_lifecycle:{phase}"

/-- Signed headroom remaining before the BDP in-flight ceiling is breached. -/
def bdpHeadroom (s : State) : Int :=
  (s.window.bdpBytes : Int) - (s.window.inFlightBytes : Int)

/-- Signed headroom remaining before the combined transmit queue fills. -/
def queueHeadroom (s : State) : Int :=
  (s.queue.maxDepth : Int) - (s.queue.depth : Int)

/-- Signed available token-bucket pacing headroom. -/
def tokenHeadroom (s : State) : Int :=
  (s.bucket.tokens : Int)

/-- Safety-invariant headroom margins reported to Crucible's guided search. -/
def invariantMargins (s : State) : List InvariantMargin :=
  [{ name := "bdp_headroom", margin := bdpHeadroom s },
   { name := "queue_headroom", margin := queueHeadroom s },
   { name := "token_headroom", margin := tokenHeadroom s }]

/-- Deterministic fork-anchor interest heuristic highlighting BDP cliffs,
beam handovers, and 2-class priority contention. -/
def forkInterest (s : State) : ForkInterest :=
  let nearBdpCliff :=
    s.window.bdpBytes > 0 && s.window.inFlightBytes > 0 &&
      (s.window.inFlightBytes * 4 >= s.window.bdpBytes * 3 ||
        s.window.bdpBytes - s.window.inFlightBytes ≤ 256)
  let priorityContention :=
    !s.queue.highQueue.isEmpty && !s.queue.lowQueue.isEmpty
  let beamHandoff := s.handover.beamEpoch > 0
  let highTags : List String :=
    (if nearBdpCliff then ["near_bdp_cliff"] else []) ++
    (if priorityContention then ["priority_contention"] else []) ++
    (if beamHandoff then ["beam_handoff"] else [])
  if !highTags.isEmpty then
    let score :=
      850 +
      (if nearBdpCliff then 50 else 0) +
      (if priorityContention then 25 else 0) +
      (if beamHandoff then 25 else 0)
    { priority := score
      tags := highTags
      recommendedAnchor := true }
  else if !s.linkUp || !s.activeFaults.isEmpty then
    { priority := 700
      tags := (if !s.linkUp then ["link_down"] else []) ++
              (if !s.activeFaults.isEmpty then ["fault_active"] else [])
      recommendedAnchor := true }
  else if s.window.inFlightBytes > 0 || s.queue.depth > 0 then
    { priority := 400
      tags := ["active_traffic"]
      recommendedAnchor := false }
  else
    { priority := 100
      tags := ["idle"]
      recommendedAnchor := false }

/-- Deterministic adversarial seeds driving `SpatialPacing` directly onto the
BDP cliff, handover priority contention, and post-handover duplicate boundary. -/
def adversarialSeeds : List AdversarialSeed :=
  [{ seedId := "spatial-pacing/bdp-cliff"
     targetInvariant := "bdp_inflight_ceiling"
     tags := ["near_bdp_cliff", "bdp_saturation"]
     events :=
       [.linkStateChange
          { virtualTimeTicks := 10
            linkId := "sat-ground-0"
            up := true
            bandwidthBps := 1000000
            rttUs := 4000
            lossPpm := 0
            beamId := "beam-0" },
        .netFrame
          { virtualTimeTicks := 20
            srcNode := "sat-tx"
            dstNode := "ground-rx"
            linkId := "sat-ground-0"
            priority := 0
            seq := 1
            bytes := 256
            action := "emit" },
        .netFrame
          { virtualTimeTicks := 30
            srcNode := "sat-tx"
            dstNode := "ground-rx"
            linkId := "sat-ground-0"
            priority := 0
            seq := 2
            bytes := 200
            action := "emit" }] },
   { seedId := "spatial-pacing/handover-priority-contention"
     targetInvariant := "strict_priority_class0_first"
     tags := ["beam_handoff", "priority_contention"]
     events :=
       [.linkStateChange
          { virtualTimeTicks := 10
            linkId := "sat-ground-0"
            up := true
            bandwidthBps := 2000000
            rttUs := 4000
            lossPpm := 0
            beamId := "beam-a" },
        .guestMarker
          { virtualTimeTicks := 20
            nodeId := "sat-tx"
            tag := "enqueue_high"
            value := 10 },
        .guestMarker
          { virtualTimeTicks := 21
            nodeId := "sat-tx"
            tag := "enqueue_bulk"
            value := 11 },
        .appliedFault
          { virtualTimeTicks := 25
            faultId := "rain-fade-handover"
            target := "sat-ground-0"
            kind := "loss"
            active := true },
        .linkStateChange
          { virtualTimeTicks := 30
            linkId := "sat-ground-0"
            up := true
            bandwidthBps := 2000000
            rttUs := 4000
            lossPpm := 50000
            beamId := "beam-b" }] },
   { seedId := "spatial-pacing/handover-duplicate-delivery"
     targetInvariant := "handover_delivery_continuity"
     tags := ["beam_handoff", "duplicate_delivery"]
     events :=
       [.linkStateChange
          { virtualTimeTicks := 10
            linkId := "sat-ground-0"
            up := true
            bandwidthBps := 8000000
            rttUs := 4000
            lossPpm := 0
            beamId := "beam-a" },
        .netFrame
          { virtualTimeTicks := 20
            srcNode := "sat-tx"
            dstNode := "ground-rx"
            linkId := "sat-ground-0"
            priority := 0
            seq := 1
            bytes := 256
            action := "emit" },
        .netFrame
          { virtualTimeTicks := 30
            srcNode := "sat-tx"
            dstNode := "ground-rx"
            linkId := "sat-ground-0"
            priority := 0
            seq := 1
            bytes := 256
            action := "deliver" },
        .linkStateChange
          { virtualTimeTicks := 40
            linkId := "sat-ground-0"
            up := true
            bandwidthBps := 8000000
            rttUs := 4000
            lossPpm := 0
            beamId := "beam-b" }] }]

/-- Reports whether an action causally affects link, queue, BDP, fault, or
handover state. Benign informational markers (`"heartbeat"`, `"noop"`,
`"metrics"`, `"log"`) are filtered out. -/
def causallyRelevant (_s : State) : Action → Bool
  | .linkUpdate _ _ _ _ _ _ _ => true
  | .enqueueFrame _ _ _ => true
  | .emitFrame _ _ _ _ => true
  | .deliverFrame _ _ _ _ => true
  | .dropFrame _ _ => true
  | .reorderFrame _ => true
  | .faultUpdate _ _ _ _ => true
  | .nodeLifecycle _ _ => true
  | .guestMarker _ tag _ =>
    !(tag == "heartbeat" || tag == "noop" || tag == "metrics" || tag == "log")

/-- Action-conditioned deterministic choice scorer for `SpatialPacing` over
`crucible.formal-oracle.v2` `score_choices`. Scores candidate decisions strictly
from the current `State` using integer fixed-point priors (`0..=1_000_000`). -/
def scoreChoice (s : State) (c : ChoiceCandidate) : SuggestedChoice :=
  let nearBdpCliff :=
    s.window.bdpBytes > 0 && s.window.inFlightBytes > 0 &&
      (s.window.inFlightBytes * 4 >= s.window.bdpBytes * 3 ||
        s.window.bdpBytes - s.window.inFlightBytes ≤ 256)
  let priorityContention :=
    !s.queue.highQueue.isEmpty && !s.queue.lowQueue.isEmpty
  let beamHandoff := s.handover.beamEpoch > 0
  let (priorMicros, reason) :=
    if nearBdpCliff && (c.decisionKind == "fault_injection" || c.decisionKind == "rate_limit" ||
        c.decisionKind == "bandwidth_drop") then
      (950000, "near_bdp_cliff_fault_leverage")
    else if priorityContention && (c.decisionKind == "priority_schedule" ||
        c.decisionKind == "queue_reorder") then
      (920000, "priority_contention_leverage")
    else if beamHandoff && (c.decisionKind == "beam_handoff" ||
        c.decisionKind == "packet_duplicate") then
      (880000, "beam_handoff_continuity_leverage")
    else if !s.activeFaults.isEmpty then
      (700000, "active_fault_exploration")
    else
      (500000, "baseline_uniform_prior")
  { decisionKind := c.decisionKind
    bindingOrNode := c.bindingOrNode
    candidateValue := c.candidateValue
    priorMicros := priorMicros
    reason := reason }

/-- Proven `WorkloadGuidance` configuration paired with `SpatialPacing.spec`. -/
def guidance : WorkloadGuidance State Action where
  abstractStateKey := abstractStateKey
  transitionKind := transitionKind
  invariantMargins := invariantMargins
  forkInterest := forkInterest
  adversarialSeeds := adversarialSeeds
  causallyRelevant := causallyRelevant
  scoreChoice := scoreChoice

/-- Whenever `SpatialPacing.Inv s` holds, both `bdp_headroom` and
`queue_headroom` (and every margin emitted by `guidance.invariantMargins s`)
are non-negative. -/
theorem spatialPacing_guidance_margins_nonneg_under_inv (s : State) (hinv : Inv s) :
    0 ≤ bdpHeadroom s ∧ 0 ≤ queueHeadroom s ∧
      ∀ m ∈ guidance.invariantMargins s, 0 ≤ m.margin := by
  have hbdp : 0 ≤ bdpHeadroom s := by
    have hwin : s.window.inFlightBytes ≤ s.window.bdpBytes := hinv.window_inv
    unfold bdpHeadroom
    omega
  have hq : 0 ≤ queueHeadroom s := by
    have hqueue : s.queue.depth ≤ s.queue.maxDepth := hinv.queue_inv
    unfold queueHeadroom
    omega
  have htok : 0 ≤ tokenHeadroom s := by
    unfold tokenHeadroom
    omega
  refine ⟨hbdp, hq, ?_⟩
  intro m hm
  simp only [guidance, invariantMargins, List.mem_cons, List.not_mem_nil, or_false] at hm
  rcases hm with rfl | rfl | rfl
  · exact hbdp
  · exact hq
  · exact htok

end Crucible.Workload.SpatialPacing
