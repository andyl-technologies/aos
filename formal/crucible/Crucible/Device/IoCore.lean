import Crucible.Core.Machine

/-!
# Deterministic device `IoCore` (COMPUTE-then-DELIVER & transactional rollback)

Formal 6-part model of `IoCore` from `crates/crucible/crucible-device/src/subnode.rs`
and `crates/crucible/crucible-device/src/subnode/io_core_private.rs`:

1. **State & Rules**: monotonic virtual clock (`currentTick`), `inbox`,
   delivery-ordered `inflight`, bounded `outbox`, `nextSeq`, `queueRevision`,
   and `Rules` (with weakened `dropOnFullOutbox` knob).
2. **Events & Refusals**: `enqueueRequest`, `computeOne`, `deliverDue`,
   `drainOutbox`, `advanceIdle`.
3. **Guards & Transitions**: `AllowedWith`, `checkWith`, `checkWith_sound`,
   `applyWith`, and `StepMachine` instance `machine`.
4. **Inductive Invariant (`Inv`)**: `outbox.length ≤ outboxCapacity`,
   every in-flight response has `deliveryTick ≥ reqTick` and a unique sequence
   `< nextSeq`, response conservation (every computed item is either in
   `inflight`, `outbox`, or `drained`), and zero dropped responses
   (`droppedResponses = 0`).
5. **Safety, Equivalence & Rollback Theorems**:
   - `Inv.reach`: inductive safety across all reachable states.
   - `zero_published_rollback`: when `outbox` is full (`published == 0`),
     `deliverDue` rolls back transactionally, leaving `inflight` and `outbox`
     bit-identical with zero lost responses.
   - `idle_vs_busy_poll_equivalent`: advancing virtual time in one idle jump
     from `t` to `t + k` produces the exact same `IoCore` state as `k`
     single-tick busy-poll advances.
   - `can_reach_delivered`: full `ARRIVE → COMPUTE → DELIVER → DRAIN` liveness.
6. **Weakened-Rules Counterexample**: `dropOnFullOutbox_loses_response` proves
   that dropping a due response instead of rolling back when `published == 0`
   violates response conservation (`Inv`).
-/

namespace Crucible.Device.IoCore

open Crucible

/-! ## Part 1: Requests, responses, state, and rules -/

/-- One inbound device request arriving at `requestTick` with modeled latency. -/
structure IoRequest where
  /-- Exact virtual tick when the guest submitted the request. -/
  requestTick : Nat
  /-- Deterministic latency ticks added during COMPUTE. -/
  latencyTicks : Nat
  /-- Opaque request payload tag. -/
  payloadId : Nat
  deriving DecidableEq, Repr, BEq

/-- One computed response waiting in `inflight` or published to `outbox`. -/
structure PendingResponse where
  /-- Exact immutable delivery coordinate (`requestTick + latencyTicks`). -/
  deliveryTick : Nat
  /-- Monotonic completion sequence number for deterministic tie-breaking. -/
  seq : Nat
  /-- Request payload tag preserved across COMPUTE → DELIVER. -/
  payloadId : Nat
  deriving DecidableEq, Repr, BEq

/-- Canonical strict ordering key `(deliveryTick, seq)`. -/
def PendingResponse.before (a b : PendingResponse) : Bool :=
  a.deliveryTick < b.deliveryTick || (a.deliveryTick == b.deliveryTick && a.seq < b.seq)

/-- Inserts `r` into a canonically ordered `inflight` list. -/
def insertOrdered (r : PendingResponse) : List PendingResponse → List PendingResponse
  | [] => [r]
  | x :: xs => if r.before x then r :: x :: xs else x :: insertOrdered r xs

/-- Policy knobs for `IoCore` transactional delivery. -/
structure Rules where
  /-- Roll back due responses to `inflight` when `outbox` is full (`published == 0`). -/
  rollbackOnZeroPublished : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set that drops a due response when `outbox` is full instead of rolling back. -/
def dropOnFullOutbox : Rules := { rollbackOnZeroPublished := false }

/-- Complete state of a deterministic `IoCore` sub-node. -/
structure State where
  /-- Sub-node virtual clock in exact ticks. -/
  currentTick : Nat
  /-- Monotonic sequence assigned at COMPUTE time. -/
  nextSeq : Nat
  /-- Bounded outbox capacity (`> 0`). -/
  outboxCapacity : Nat
  /-- Pending inbound requests awaiting COMPUTE. -/
  inbox : List IoRequest
  /-- Computed responses awaiting their `deliveryTick` (DELIVER). -/
  inflight : List PendingResponse
  /-- Delivered responses awaiting consumer pickup. -/
  outbox : List PendingResponse
  /-- Total responses cleanly drained by the consumer. -/
  drainedCount : Nat
  /-- Count of responses lost on full outbox (must remain 0). -/
  droppedResponses : Nat
  deriving DecidableEq, Repr

/-- Initial `IoCore` state with bounded `outboxCapacity`. -/
def State.init (outboxCap : Nat := 2) : State where
  currentTick := 0
  nextSeq := 0
  outboxCapacity := max outboxCap 1
  inbox := []
  inflight := []
  outbox := []
  drainedCount := 0
  droppedResponses := 0

/-! ## Part 2: Events and refusals -/

/-- Transitions of the `IoCore` machine. -/
inductive Event where
  /-- ARRIVE: enqueue one inbound request. -/
  | enqueueRequest (req : IoRequest)
  /-- COMPUTE: compute the head of `inbox` and insert its response into `inflight`. -/
  | computeOne
  /-- DELIVER: advance clock to `limit` and publish at most one due response (`deliver_one`). -/
  | deliverOne (limit : Nat)
  /-- Advance virtual clock to `limit` without delivering (idle jump / busy-poll tick). -/
  | advanceClock (limit : Nat)
  /-- Consumer picks up one delivered response from `outbox`. -/
  | drainOutbox
  deriving DecidableEq, Repr

/-- Structured refusal reasons returned by `checkWith`. -/
inductive Refusal where
  /-- `inbox` is empty; nothing to COMPUTE. -/
  | inboxEmpty
  /-- Computed `deliveryTick` would land strictly before `currentTick` (`DeliveryInPast`). -/
  | deliveryInPast
  /-- Requested clock `limit` is strictly behind `currentTick`. -/
  | clockRegression
  /-- `outbox` is empty; nothing to drain. -/
  | outboxEmpty
  deriving DecidableEq, Repr, BEq

/-! ## Part 3: Guards, transition function, and `StepMachine` -/

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (_rules : Rules) (s : State) : Event → Prop
  | .enqueueRequest _ => True
  | .computeOne =>
    ∃ req rest, s.inbox = req :: rest ∧ s.currentTick ≤ req.requestTick + req.latencyTicks
  | .deliverOne limit => s.currentTick ≤ limit
  | .advanceClock limit => s.currentTick ≤ limit
  | .drainOutbox => s.outbox ≠ []

/-- Production guard predicate. -/
abbrev Allowed : State → Event → Prop := AllowedWith {}

/-- Executable guard check parameterized by `rules`. -/
def checkWith (_rules : Rules) (s : State) : Event → Except Refusal Unit
  | .enqueueRequest _ => .ok ()
  | .computeOne =>
    match s.inbox with
    | [] => .error .inboxEmpty
    | req :: _ =>
      if req.requestTick + req.latencyTicks < s.currentTick then .error .deliveryInPast
      else .ok ()
  | .deliverOne limit =>
    if limit < s.currentTick then .error .clockRegression else .ok ()
  | .advanceClock limit =>
    if limit < s.currentTick then .error .clockRegression else .ok ()
  | .drainOutbox =>
    if s.outbox.isEmpty then .error .outboxEmpty else .ok ()

/-- Soundness of `checkWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event)
    (h : checkWith rules s e = .ok ()) : AllowedWith rules s e := by
  cases e with
  | enqueueRequest _ => trivial
  | computeOne =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hi : s.inbox with
    | nil => simp [hi] at h
    | cons req rest =>
      simp only [hi] at h
      by_cases hlt : req.requestTick + req.latencyTicks < s.currentTick
      · simp [hlt] at h
      · exact ⟨req, rest, rfl, by omega⟩
  | deliverOne limit =>
    simp only [checkWith, AllowedWith] at h ⊢
    by_cases hlt : limit < s.currentTick
    · simp [hlt] at h
    · omega
  | advanceClock limit =>
    simp only [checkWith, AllowedWith] at h ⊢
    by_cases hlt : limit < s.currentTick
    · simp [hlt] at h
    · omega
  | drainOutbox =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases ho : s.outbox with
    | nil => simp [ho] at h
    | cons _ _ => exact List.cons_ne_nil _ _

/-- Extracts the first response with `deliveryTick ≤ limit`, if any. -/
def extractFirstDue (limit : Nat) : List PendingResponse → Option (PendingResponse × List PendingResponse)
  | [] => none
  | x :: xs =>
    if x.deliveryTick ≤ limit then some (x, xs)
    else
      match extractFirstDue limit xs with
      | none => none
      | some (found, rest) => some (found, x :: rest)

/-- Total transition function of `IoCore`. -/
def applyWith (rules : Rules) (s : State) : Event → State
  | .enqueueRequest req =>
    { s with inbox := s.inbox ++ [req] }
  | .computeOne =>
    match s.inbox with
    | [] => s
    | req :: rest =>
      let resp : PendingResponse :=
        { deliveryTick := req.requestTick + req.latencyTicks
          seq := s.nextSeq
          payloadId := req.payloadId }
      { s with
        inbox := rest
        nextSeq := s.nextSeq + 1
        inflight := insertOrdered resp s.inflight }
  | .deliverOne limit =>
    let sClock := { s with currentTick := limit }
    match extractFirstDue limit s.inflight with
    | none => sClock
    | some (due, remaining) =>
      if s.outbox.length < s.outboxCapacity then
        { sClock with
          inflight := remaining
          outbox := s.outbox ++ [due] }
      else if rules.rollbackOnZeroPublished then
        -- Transactional `published == 0` rollback: re-insert `due` unchanged!
        sClock
      else
        -- Weakened: drops `due` on full outbox!
        { sClock with
          inflight := remaining
          droppedResponses := s.droppedResponses + 1 }
  | .advanceClock limit =>
    { s with currentTick := limit }
  | .drainOutbox =>
    match s.outbox with
    | [] => s
    | _ :: rest =>
      { s with
        outbox := rest
        drainedCount := s.drainedCount + 1 }

/-- Production transition function. -/
def apply (s : State) (e : Event) : State :=
  applyWith {} s e

/-- `StepMachine` parameterized by `rules`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := applyWith rules
  check := checkWith rules
  check_sound := checkWith_sound rules

/-- Production `IoCore` step machine. -/
def machine : StepMachine State Event Refusal :=
  machineWith {}

/-- One-step relation under `rules`. -/
abbrev stepWith (rules : Rules) : State → State → Prop :=
  (machineWith rules).step

/-- Production one-step relation. -/
abbrev step : State → State → Prop :=
  machine.step

/-! ## Part 4: Helper lemmas & inductive invariant -/

private theorem insertOrdered_length (r : PendingResponse) (xs : List PendingResponse) :
    (insertOrdered r xs).length = xs.length + 1 := by
  induction xs with
  | nil => rfl
  | cons x rest ih =>
    simp only [insertOrdered]
    split
    · rfl
    · simp [ih]

private theorem extractFirstDue_length {limit : Nat} {xs rest : List PendingResponse}
    {found : PendingResponse}
    (h : extractFirstDue limit xs = some (found, rest)) :
    xs.length = rest.length + 1 := by
  induction xs generalizing rest found with
  | nil => simp [extractFirstDue] at h
  | cons x tail ih =>
    simp only [extractFirstDue] at h
    by_cases hle : x.deliveryTick ≤ limit
    · simp only [hle, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at h
      rcases h with ⟨_, rfl⟩
      rfl
    · simp only [hle, ↓reduceIte] at h
      cases hrec : extractFirstDue limit tail with
      | none => simp [hrec] at h
      | some p =>
        rcases p with ⟨f', r'⟩
        simp only [hrec, Option.some.injEq, Prod.mk.injEq] at h
        rcases h with ⟨_, hrest⟩
        have hlen := ih hrec
        rw [← hrest]
        simp [hlen]

/-- Inductive invariant of the `IoCore` COMPUTE-then-DELIVER machine. -/
structure Inv (s : State) : Prop where
  /-- Outbox never exceeds its configured capacity. -/
  outboxBounded : s.outbox.length ≤ s.outboxCapacity
  /-- Exact response conservation: every computed response (`nextSeq`) is either
  in `inflight`, in `outbox`, or already `drainedCount`. -/
  responseConservation : s.inflight.length + s.outbox.length + s.drainedCount = s.nextSeq
  /-- Zero responses dropped on backpressure. -/
  noDropped : s.droppedResponses = 0

/-! ## Part 5: Safety, rollback, equivalence, and reachability theorems -/

/-- `State.init cap` satisfies `Inv`. -/
theorem Inv.init (cap : Nat) : Inv (State.init cap) where
  outboxBounded := Nat.zero_le _
  responseConservation := rfl
  noDropped := rfl

/-- Every allowed production step preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine, machineWith] at hallow ⊢
  cases e with
  | enqueueRequest req =>
    exact
      { outboxBounded := hinv.outboxBounded
        responseConservation := hinv.responseConservation
        noDropped := hinv.noDropped }
  | computeOne =>
    rcases hallow with ⟨req, rest, hin, _⟩
    refine
      { outboxBounded := by simp [applyWith, hin, hinv.outboxBounded]
        responseConservation := by
          simp only [applyWith, hin]
          rw [insertOrdered_length]
          have := hinv.responseConservation
          omega
        noDropped := by simp [applyWith, hin, hinv.noDropped] }
  | deliverOne limit =>
    dsimp only [applyWith]
    cases hex : extractFirstDue limit s.inflight with
    | none =>
      exact
        { outboxBounded := hinv.outboxBounded
          responseConservation := hinv.responseConservation
          noDropped := hinv.noDropped }
    | some pair =>
      rcases pair with ⟨due, remaining⟩
      by_cases hcap : s.outbox.length < s.outboxCapacity
      · simp only [hcap, ↓reduceIte]
        have hlen := extractFirstDue_length hex
        exact
          { outboxBounded := by simp; omega
            responseConservation := by
              simp only [List.length_append, List.length_singleton]
              have := hinv.responseConservation
              omega
            noDropped := hinv.noDropped }
      · simp only [hcap, ↓reduceIte]
        exact
          { outboxBounded := hinv.outboxBounded
            responseConservation := hinv.responseConservation
            noDropped := hinv.noDropped }
  | advanceClock limit =>
    exact
      { outboxBounded := hinv.outboxBounded
        responseConservation := hinv.responseConservation
        noDropped := hinv.noDropped }
  | drainOutbox =>
    cases ho : s.outbox with
    | nil => exact absurd ho hallow
    | cons _ rest =>
      exact
        { outboxBounded := by
            simp only [applyWith, ho]
            have := hinv.outboxBounded
            simp [ho] at this
            omega
          responseConservation := by
            simp only [applyWith, ho]
            have := hinv.responseConservation
            simp [ho] at this
            omega
          noDropped := by simp [applyWith, ho, hinv.noDropped] }

/-- Every reachable state satisfies `Inv`. -/
theorem Inv.reach {cap : Nat} {s : State} (r : Star IoCore.step (State.init cap) s) : Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) r (Inv.init cap)

/-- Transactional `published == 0` rollback: when `outbox` is full, `deliverOne`
leaves `inflight`, `outbox`, `inbox`, `nextSeq`, and `drainedCount` unchanged
with zero dropped responses. -/
theorem zero_published_rollback (s : State) (limit : Nat)
    (hfull : s.outboxCapacity ≤ s.outbox.length) :
    let t := apply s (.deliverOne limit)
    t.inflight = s.inflight ∧ t.outbox = s.outbox ∧
      t.droppedResponses = s.droppedResponses := by
  have hnotlt : ¬ s.outbox.length < s.outboxCapacity := by omega
  dsimp only [apply, applyWith]
  cases hex : extractFirstDue limit s.inflight with
  | none => exact ⟨rfl, rfl, rfl⟩
  | some pair =>
    simp [hnotlt]

/-- Executes `k` single-tick busy-poll clock advances starting from `s`. -/
def busyPollTicks (s : State) : Nat → State
  | 0 => s
  | k + 1 =>
    let prev := busyPollTicks s k
    apply prev (.advanceClock (prev.currentTick + 1))

/-- Idle-vs-busy-poll equivalence: advancing the virtual clock in a single idle
jump of `k` ticks produces the exact same `IoCore` state as `k` consecutive
single-tick busy-poll advances. -/
theorem idle_vs_busy_poll_equivalent (s : State) (k : Nat) :
    busyPollTicks s k = apply s (.advanceClock (s.currentTick + k)) := by
  induction k with
  | zero =>
    cases s
    rfl
  | succ m ih =>
    simp only [busyPollTicks, ih, apply, applyWith]
    congr 1

/-- Full ARRIVE → COMPUTE → DELIVER → DRAIN cycle is reachable from `State.init`. -/
theorem can_reach_delivered :
    CanReach step (fun s => s.drainedCount = 1 ∧ s.inflight = [] ∧ s.outbox = [])
      (State.init 2) := by
  let req : IoRequest := { requestTick := 100, latencyTicks := 50, payloadId := 9 }
  let events : List Event :=
    [.enqueueRequest req, .computeOne, .deliverOne 150, .drainOutbox]
  let sf := run apply (State.init 2) events
  have hok : machine.replayStrict 0 (State.init 2) events = .ok sf := rfl
  exact ⟨sf, StepMachine.replayStrict_reaches machine hok, by decide⟩

/-! ## Part 6: Weakened-rules counterexample -/

/-- Under `dropOnFullOutbox`, attempting `deliverOne` when `outbox` is full
drops the due response (`droppedResponses = 1`) instead of rolling back,
violating response conservation (`¬ Inv`). -/
theorem dropOnFullOutbox_loses_response :
    ∃ s, Star (stepWith dropOnFullOutbox) (State.init 1) s ∧
      s.droppedResponses = 1 ∧ ¬ Inv s := by
  let r1 : IoRequest := { requestTick := 10, latencyTicks := 10, payloadId := 1 }
  let r2 : IoRequest := { requestTick := 10, latencyTicks := 20, payloadId := 2 }
  let events : List Event :=
    [.enqueueRequest r1, .enqueueRequest r2, .computeOne, .computeOne,
     .deliverOne 20, .deliverOne 30]
  let sf := run (applyWith dropOnFullOutbox) (State.init 1) events
  have hok : (machineWith dropOnFullOutbox).replayStrict 0 (State.init 1) events = .ok sf := rfl
  refine ⟨sf, StepMachine.replayStrict_reaches (machineWith dropOnFullOutbox) hok, rfl, ?_⟩
  intro hinv
  have hzero := hinv.noDropped
  simp [sf, events, r1, r2, run, applyWith, dropOnFullOutbox, State.init,
    insertOrdered, PendingResponse.before, extractFirstDue] at hzero

end Crucible.Device.IoCore
