import Crucible.Core.Machine

/-!
# Reusable networking primitives (`Crucible.Workload.NetQueue`)

Proven building blocks for satellite, robotic, IoT, and mobile networking
workloads built on top of `Crucible.Workload`:

1. **`TokenBucket`**: pacing budget with bounded capacity (`tokens_le_capacity`,
   `send_respects_budget`).
2. **`PriorityQueue`**: bounded-depth 2-class strict-priority queue preventing
   low-priority bulk traffic from starving high-priority control/telemetry
   (`queue_depth_bounded`, `high_priority_not_starved_by_low`), plus weakened
   counterexample `allowLowBeforeHigh_inverts_priority`.
3. **`InFlightWindow`**: bandwidth-delay-product (BDP) in-flight byte ceiling
   (`inflight_le_bdp`, `ack_decreases_inflight`), plus weakened counterexample
   `skipBdpGuard_exceeds_bdp`.
4. **`HandoverState`**: satellite/wireless beam handover continuity tracking
   global delivered sequence uniqueness and per-beam sequence monotonicity
   (`no_duplicate_delivery_across_handover`, `monotonic_seq_per_beam`).

## Theorems

* `TokenBucket.tokens_le_capacity`, `TokenBucket.send_respects_budget`
* `PriorityQueue.queue_depth_bounded`,
  `PriorityQueue.high_priority_not_starved_by_low`,
  `PriorityQueue.allowLowBeforeHigh_inverts_priority`
* `InFlightWindow.inflight_le_bdp`, `InFlightWindow.ack_decreases_inflight`,
  `InFlightWindow.skipBdpGuard_exceeds_bdp`
* `HandoverState.no_duplicate_delivery_across_handover`,
  `HandoverState.monotonic_seq_per_beam`
-/

namespace Crucible.Workload.NetQueue

open Crucible

/-! ## 1. Token bucket pacer -/

/-- Bounded token bucket governing paced frame emission. -/
structure TokenBucket where
  /-- Maximum burst capacity in bytes/tokens. -/
  capacity : Nat
  /-- Currently available tokens (`≤ capacity`). -/
  tokens : Nat
  /-- Refill rate in tokens per virtual-time tick. -/
  refillRatePerTick : Nat
  deriving DecidableEq, Repr, BEq

namespace TokenBucket

/-- Creates a full token bucket with the given capacity and refill rate. -/
def init (capacity refillRatePerTick : Nat) : TokenBucket :=
  { capacity, tokens := capacity, refillRatePerTick }

/-- Safety invariant: available tokens never exceed `capacity`. -/
def Inv (b : TokenBucket) : Prop :=
  b.tokens ≤ b.capacity

/-- Refills tokens for `elapsedTicks`, saturating at `capacity`. -/
def refill (b : TokenBucket) (elapsedTicks : Nat) : TokenBucket :=
  { b with tokens := min b.capacity (b.tokens + elapsedTicks * b.refillRatePerTick) }

/-- Reports whether `b` has enough tokens to send `cost` bytes. -/
def canSend (b : TokenBucket) (cost : Nat) : Bool :=
  decide (cost ≤ b.tokens)

/-- Deducts `cost` tokens from `b`. -/
def send (b : TokenBucket) (cost : Nat) : TokenBucket :=
  { b with tokens := b.tokens - cost }

/-- An initialized token bucket satisfies `Inv`. -/
theorem init_inv (capacity refillRatePerTick : Nat) :
    (init capacity refillRatePerTick).Inv :=
  Nat.le_refl capacity

/-- Refilling never causes `tokens` to exceed `capacity`. -/
theorem tokens_le_capacity_refill (b : TokenBucket) (elapsedTicks : Nat) :
    (b.refill elapsedTicks).Inv := by
  unfold Inv refill
  exact Nat.min_le_left _ _

/-- Sending never causes `tokens` to exceed `capacity`. -/
theorem tokens_le_capacity (b : TokenBucket) (cost : Nat) (hinv : b.Inv) :
    (b.send cost).Inv := by
  dsimp only [Inv, send] at *
  omega

/-- Any send authorized by `canSend` stays within the available budget and
conserves tokens exactly. -/
theorem send_respects_budget (b : TokenBucket) (cost : Nat)
    (hok : b.canSend cost = true) :
    cost ≤ b.tokens ∧ (b.send cost).tokens + cost = b.tokens := by
  dsimp only [canSend, send] at *
  have hle : cost ≤ b.tokens := of_decide_eq_true hok
  exact ⟨hle, by omega⟩

end TokenBucket

/-! ## 2. Bounded 2-class strict-priority queue -/

/-- Policy rules controlling priority dequeue enforcement. -/
structure PriorityRules where
  /-- When `true`, class `> 0` cannot dequeue while class `0` is non-empty. -/
  enforceStrictPriority : Bool := true
  deriving DecidableEq, Repr, BEq

/-- Standard fail-closed strict-priority rules. -/
def strictPriorityRules : PriorityRules := {}

/-- Weakened rules that permit low-priority dequeues while high-priority frames
are waiting. -/
def allowLowBeforeHigh : PriorityRules := { enforceStrictPriority := false }

/-- Bounded-depth 2-class strict-priority queue (`priority = 0` high/control,
`priority > 0` bulk). -/
structure PriorityQueue where
  /-- Maximum combined depth across both priority classes. -/
  maxDepth : Nat
  /-- Queued high-priority (Class 0) sequence numbers in FIFO order. -/
  highQueue : List Nat := []
  /-- Queued bulk (Class 1+) sequence numbers in FIFO order. -/
  lowQueue : List Nat := []
  deriving DecidableEq, Repr, BEq

namespace PriorityQueue

/-- Creates an empty priority queue with capacity `maxDepth`. -/
def init (maxDepth : Nat) : PriorityQueue :=
  { maxDepth, highQueue := [], lowQueue := [] }

/-- Current total queued depth across both classes. -/
def depth (q : PriorityQueue) : Nat :=
  q.highQueue.length + q.lowQueue.length

/-- Safety invariant: combined queue occupancy never exceeds `maxDepth`. -/
def Inv (q : PriorityQueue) : Prop :=
  q.depth ≤ q.maxDepth

/-- Reports whether another frame fits within `maxDepth`. -/
def canEnqueue (q : PriorityQueue) : Bool :=
  decide (q.depth < q.maxDepth)

/-- Appends `seq` to the high-priority (`priority = 0`) or bulk queue. -/
def enqueue (q : PriorityQueue) (priority seq : Nat) : PriorityQueue :=
  if priority == 0 then
    { q with highQueue := q.highQueue ++ [seq] }
  else
    { q with lowQueue := q.lowQueue ++ [seq] }

/-- Reports whether dequeuing a frame of class `priority` is allowed under `rules`. -/
def canDequeueWith (rules : PriorityRules) (q : PriorityQueue) (priority : Nat) : Bool :=
  if priority == 0 then
    !q.highQueue.isEmpty
  else
    (!rules.enforceStrictPriority || q.highQueue.isEmpty) && !q.lowQueue.isEmpty

/-- Strict-priority dequeue check (default rules). -/
def canDequeue (q : PriorityQueue) (priority : Nat) : Bool :=
  canDequeueWith strictPriorityRules q priority

/-- Pops the head frame of class `priority` when non-empty. -/
def dequeue (q : PriorityQueue) (priority : Nat) : PriorityQueue :=
  if priority == 0 then
    { q with highQueue := q.highQueue.tail }
  else
    { q with lowQueue := q.lowQueue.tail }

/-- An empty priority queue satisfies `Inv`. -/
theorem init_inv (maxDepth : Nat) : (init maxDepth).Inv := by
  simp [Inv, depth, init]

/-- Enqueuing when `canEnqueue` holds preserves `queue_depth_bounded`. -/
theorem queue_depth_bounded (q : PriorityQueue) (priority seq : Nat)
    (_hinv : q.Inv) (hfit : q.canEnqueue = true) :
    (q.enqueue priority seq).Inv := by
  dsimp only [Inv, depth, canEnqueue, enqueue] at *
  have hlt : q.highQueue.length + q.lowQueue.length < q.maxDepth := of_decide_eq_true hfit
  split <;> simp <;> omega

/-- Dequeuing never increases queue depth and therefore preserves `Inv`. -/
theorem dequeue_preserves_inv (q : PriorityQueue) (priority : Nat) (hinv : q.Inv) :
    (q.dequeue priority).Inv := by
  unfold Inv depth dequeue at *
  split
  · cases h : q.highQueue with
    | nil => simp [h] at hinv ⊢; omega
    | cons _ _ => simp [h] at hinv ⊢; omega
  · cases h : q.lowQueue with
    | nil => simp [h] at hinv ⊢; omega
    | cons _ _ => simp [h] at hinv ⊢; omega

/-- Under strict priority, whenever at least one high-priority frame is queued,
no lower-priority (`priority > 0`) frame may dequeue ahead of it. -/
theorem high_priority_not_starved_by_low (q : PriorityQueue) (priority : Nat)
    (hhigh : q.highQueue ≠ []) (hlow : priority > 0) :
    q.canDequeue priority = false := by
  unfold canDequeue canDequeueWith strictPriorityRules
  have hp : (priority == 0) = false := by
    cases priority with
    | zero => omega
    | succ _ => rfl
  have hne : q.highQueue.isEmpty = false := by
    cases hq : q.highQueue with
    | nil => exact False.elim (hhigh hq)
    | cons _ _ => rfl
  simp [hp, hne]

/-- Weakened-rule counterexample: under `allowLowBeforeHigh`, a low-priority
frame is permitted to dequeue while a high-priority frame is queued. -/
theorem allowLowBeforeHigh_inverts_priority :
    ∃ q : PriorityQueue,
      q.highQueue ≠ [] ∧ canDequeueWith allowLowBeforeHigh q 1 = true := by
  refine ⟨{ maxDepth := 4, highQueue := [10], lowQueue := [20] }, ?_, ?_⟩
  · decide
  · decide

end PriorityQueue

/-! ## 3. BDP in-flight window -/

/-- Policy rules controlling BDP in-flight ceiling enforcement. -/
structure WindowRules where
  /-- When `true`, emitting a frame requires `inFlightBytes + bytes ≤ bdpBytes`. -/
  enforceBdpGuard : Bool := true
  deriving DecidableEq, Repr, BEq

/-- Standard BDP ceiling enforcement rules. -/
def strictWindowRules : WindowRules := {}

/-- Weakened rules that omit the BDP ceiling check on emit. -/
def skipBdpGuard : WindowRules := { enforceBdpGuard := false }

/-- In-flight byte accounting bounded by the active link's BDP ceiling. -/
structure InFlightWindow where
  /-- Current bandwidth-delay product ceiling in bytes. -/
  bdpBytes : Nat
  /-- Unacknowledged bytes currently in flight. -/
  inFlightBytes : Nat := 0
  deriving DecidableEq, Repr, BEq

namespace InFlightWindow

/-- Initializes an empty window with ceiling `bdpBytes`. -/
def init (bdpBytes : Nat) : InFlightWindow :=
  { bdpBytes, inFlightBytes := 0 }

/-- Computes a link's BDP ceiling in bytes from `(up, bandwidthBps, rttUs)`,
with a single-frame floor of `minFrameBytes` while the link is up with positive
rate and RTT. -/
def bdpFromLink (up : Bool) (bandwidthBps rttUs : Nat) (minFrameBytes : Nat := 256) : Nat :=
  if !up then 0
  else if bandwidthBps == 0 || rttUs == 0 then 0
  else max minFrameBytes ((bandwidthBps * rttUs) / 8000000)

/-- Safety invariant: in-flight bytes never exceed the BDP ceiling. -/
def Inv (w : InFlightWindow) : Prop :=
  w.inFlightBytes ≤ w.bdpBytes

/-- Guard predicate parameterized by `rules`. -/
def canEmitWith (rules : WindowRules) (w : InFlightWindow) (bytes : Nat) : Bool :=
  !rules.enforceBdpGuard || decide (w.inFlightBytes + bytes ≤ w.bdpBytes)

/-- Strict BDP emission guard (`inFlightBytes + bytes ≤ bdpBytes`). -/
def canEmit (w : InFlightWindow) (bytes : Nat) : Bool :=
  canEmitWith strictWindowRules w bytes

/-- Records emission of `bytes` into the in-flight window. -/
def emit (w : InFlightWindow) (bytes : Nat) : InFlightWindow :=
  { w with inFlightBytes := w.inFlightBytes + bytes }

/-- Acknowledges or retires `bytes` from the in-flight window. -/
def ack (w : InFlightWindow) (bytes : Nat) : InFlightWindow :=
  { w with inFlightBytes := w.inFlightBytes - bytes }

/-- Updates the BDP ceiling on link state change, shedding excess in-flight
accounting so the new ceiling takes immediate effect. -/
def updateBdp (w : InFlightWindow) (newBdp : Nat) : InFlightWindow :=
  { bdpBytes := newBdp, inFlightBytes := min w.inFlightBytes newBdp }

/-- An empty in-flight window satisfies `Inv`. -/
theorem init_inv (bdpBytes : Nat) : (init bdpBytes).Inv :=
  Nat.zero_le bdpBytes

/-- Emitting a frame permitted by `canEmit` preserves `inFlightBytes ≤ bdpBytes`. -/
theorem inflight_le_bdp (w : InFlightWindow) (bytes : Nat)
    (hok : w.canEmit bytes = true) :
    (w.emit bytes).Inv := by
  unfold Inv emit canEmit canEmitWith strictWindowRules at *
  simp only [Bool.not_true, Bool.false_or, decide_eq_true_eq] at hok
  exact hok

/-- Acknowledging bytes preserves `Inv`. -/
theorem ack_preserves_inv (w : InFlightWindow) (bytes : Nat) (hinv : w.Inv) :
    (w.ack bytes).Inv := by
  dsimp only [Inv, ack] at *
  omega

/-- Updating BDP via `updateBdp` preserves `Inv`. -/
theorem updateBdp_preserves_inv (w : InFlightWindow) (newBdp : Nat) :
    (w.updateBdp newBdp).Inv := by
  dsimp only [Inv, updateBdp]
  exact Nat.min_le_right _ _

/-- Acknowledging a positive byte count strictly decreases positive in-flight
occupancy. -/
theorem ack_decreases_inflight (w : InFlightWindow) (bytes : Nat)
    (hpos : 0 < bytes) (hin : 0 < w.inFlightBytes) :
    (w.ack bytes).inFlightBytes < w.inFlightBytes := by
  dsimp only [ack]
  omega

/-- Weakened-rule counterexample: under `skipBdpGuard`, emitting a 512-byte
frame on a 256-byte BDP link is accepted and violates `Inv`. -/
theorem skipBdpGuard_exceeds_bdp :
    ∃ (w : InFlightWindow) (bytes : Nat),
      w.Inv ∧ canEmitWith skipBdpGuard w bytes = true ∧ ¬ (w.emit bytes).Inv := by
  refine ⟨init 256, 512, init_inv 256, ?_, ?_⟩
  · decide
  · dsimp only [Inv, emit, init]
    omega

end InFlightWindow

/-! ## 4. Beam / link handover continuity -/

/-- Tracks active beam identity, globally delivered sequence numbers (across
handovers), and per-beam highest delivered sequence numbers. -/
structure HandoverState where
  /-- Identifier of the currently active beam or link segment. -/
  activeBeam : String
  /-- Monotonic handover epoch counter incremented on beam switch. -/
  beamEpoch : Nat := 0
  /-- All sequence numbers delivered so far across every beam. -/
  deliveredSeqs : List Nat := []
  /-- Last delivered sequence number per beam identifier. -/
  lastSeqPerBeam : List (String × Nat) := []
  deriving DecidableEq, Repr, BEq

namespace HandoverState

/-- Initializes handover state on `initialBeam`. -/
def init (initialBeam : String) : HandoverState :=
  { activeBeam := initialBeam, beamEpoch := 0, deliveredSeqs := [], lastSeqPerBeam := [] }

/-- Looks up the highest sequence number previously delivered on `beam`. -/
def lookupBeam (entries : List (String × Nat)) (beam : String) : Option Nat :=
  match entries with
  | [] => none
  | (b, s) :: rest => if b == beam then some s else lookupBeam rest beam

/-- Replaces or inserts `(beam, seq)` into the per-beam map. -/
def setBeamSeq (entries : List (String × Nat)) (beam : String) (seq : Nat) :
    List (String × Nat) :=
  (beam, seq) :: entries.filter (fun p => p.1 != beam)

/-- Lookup immediately after `setBeamSeq` returns the updated sequence number. -/
theorem lookupBeam_setBeamSeq (entries : List (String × Nat)) (beam : String) (seq : Nat) :
    lookupBeam (setBeamSeq entries beam seq) beam = some seq := by
  simp [setBeamSeq, lookupBeam]

/-- Safety invariant: no sequence number is ever delivered twice across beams
or handovers. -/
def Inv (h : HandoverState) : Prop :=
  h.deliveredSeqs.Nodup

/-- Switches the active beam without clearing previously delivered sequence
history. -/
def switchBeam (h : HandoverState) (newBeam : String) : HandoverState :=
  if newBeam == h.activeBeam then
    h
  else
    { h with activeBeam := newBeam, beamEpoch := h.beamEpoch + 1 }

/-- Checks that `seq` has not been delivered on any beam and strictly advances
the last sequence number seen on `beam`. -/
def canDeliver (h : HandoverState) (beam : String) (seq : Nat) : Bool :=
  let fresh := !h.deliveredSeqs.contains seq
  let mono :=
    match lookupBeam h.lastSeqPerBeam beam with
    | none => true
    | some prev => decide (prev < seq)
  fresh && mono

/-- Records delivery of `seq` on `beam`. -/
def deliver (h : HandoverState) (beam : String) (seq : Nat) : HandoverState :=
  { h with
    deliveredSeqs := seq :: h.deliveredSeqs
    lastSeqPerBeam := setBeamSeq h.lastSeqPerBeam beam seq }

/-- Initial handover state satisfies `Inv`. -/
theorem init_inv (beam : String) : (init beam).Inv := by
  simp [Inv, init]

/-- Switching beams preserves `Inv` and retains all delivered sequences. -/
theorem switchBeam_preserves_inv (h : HandoverState) (newBeam : String) (hinv : h.Inv) :
    (h.switchBeam newBeam).Inv := by
  unfold Inv switchBeam at *
  split <;> exact hinv

/-- Any already-delivered sequence is rejected even after switching to a new
beam. -/
theorem no_duplicate_delivery_across_handover (h : HandoverState) (newBeam : String)
    (seq : Nat) (hseen : seq ∈ h.deliveredSeqs) :
    (h.switchBeam newBeam).canDeliver newBeam seq = false := by
  unfold canDeliver switchBeam
  split <;> simp [hseen]

/-- Accepting a delivery preserves duplicate-free `Inv`. -/
theorem deliver_preserves_inv (h : HandoverState) (beam : String) (seq : Nat)
    (hinv : h.Inv) (hok : h.canDeliver beam seq = true) :
    (h.deliver beam seq).Inv := by
  unfold Inv deliver canDeliver at *
  simp only [Bool.and_eq_true, Bool.not_eq_true'] at hok
  have hnotmem : seq ∉ h.deliveredSeqs := by
    intro hmem
    have hc : h.deliveredSeqs.contains seq = true := List.elem_eq_true_of_mem hmem
    rw [hok.1] at hc
    cases hc
  exact List.nodup_cons.mpr ⟨hnotmem, hinv⟩

/-- Every accepted delivery on `beam` strictly increases `beam`'s last delivered
sequence number and records `seq` as the new highest value. -/
theorem monotonic_seq_per_beam (h : HandoverState) (beam : String) (prev seq : Nat)
    (hprev : lookupBeam h.lastSeqPerBeam beam = some prev)
    (hok : h.canDeliver beam seq = true) :
    prev < seq ∧ lookupBeam (h.deliver beam seq).lastSeqPerBeam beam = some seq := by
  unfold canDeliver deliver at *
  rw [hprev] at hok
  simp only [Bool.and_eq_true, decide_eq_true_eq] at hok
  exact ⟨hok.2, lookupBeam_setBeamSeq h.lastSeqPerBeam beam seq⟩

end HandoverState

end Crucible.Workload.NetQueue
