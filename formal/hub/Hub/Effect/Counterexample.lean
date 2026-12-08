import Hub.Effect.Receipt

/-!
# Why each rule of the guard is there

Each rule of `Hub.Effect.Guard` that makes an unknown outcome wait, or keeps a
record, has a cost, and it is tempting to drop it. This module drops them one
at a time (`Rules`) and exhibits, for each, a short run that ends in a state
the real protocol can never reach. The runs use the proposed constants and
two bodies, `bodyA` and `bodyB`.

* `unboundedLatency`: the platform does not bound how late a dispatched
  request can take effect. The guard waits the settlement wait, reads the
  provider, correctly finds nothing, and clears the intent. The old request
  then lands on top of the next operation. No waiting rule can be sound
  without the bound; the bound is a property of the provider and executor
  that must be established, not a constant to pick.
* `settleEarly`: the guard settles from one HEAD without waiting. The HEAD is
  right about the present and says nothing about the request still in
  flight.
* `fenceExpires`: the pending intent is treated as a lease and cleared when
  it runs out, without reading the provider. The late request overtakes the
  next operation as before; and when the request had in fact taken effect,
  the guard forgets a visible change, leaving an object no incarnation names.
* `retireEarly`: a receipt is removed while the caller may still retry. The
  retry is indistinguishable from a new operation and is sent to the provider
  a second time.

The last theorem is about the real protocol: after a database restore an
operation whose receipt was retired can run again. `Hub.Effect.Receipt`
explains why that is safe for the key and what the restore cannot do.

## Theorems

* `sound_is_protocol`: under the sound rules, the weakened relation is the protocol.
* `sound_star`: a run under the sound rules is a run of the protocol.
* `runIn_star`: a list of events accepted under a rule set is a run under it.
* `unbounded_latency_overwrites`: without the platform bound, a settled PUT
  lands later and overwrites its successor.
* `early_settle_deletes_successor`: settling from a HEAD before the wait lets
  the old DELETE remove the next upload.
* `fence_expiry_overwrites`: clearing the fence on expiry lets the old PUT overwrite its successor.
* `fence_expiry_forgets`: clearing the fence on expiry without reading the
  provider leaves an object with no incarnation.
* `early_retire_repeats`: retiring a receipt before the caller is done sends the
  operation to the provider twice.
* `restore_repeats_retired`: in the real protocol, a restore lets a retired
  operation run again as a new, guarded operation.
-/

namespace Hub.Effect

open Hub.Store (Body)

/-- A set of rules: the protocol, or the protocol with one rule dropped. -/
inductive Rules where
  /-- The protocol of `Hub.Effect.Guard`. -/
  | sound
  /-- A request in flight may land at any time. -/
  | unboundedLatency
  /-- A pending intent may be settled by observation at any time. -/
  | settleEarly
  /-- A pending intent may be cleared at any time without observation. -/
  | fenceExpires
  /-- A receipt may be retired whether or not it was released. -/
  | retireEarly
  deriving DecidableEq, Repr

/-- The check under a rule set. -/
def checkIn (rules : Rules) (cfg : Timing) (s : State) (e : Event) : Except Refusal Unit :=
  match rules, e with
  | .unboundedLatency, .land attempt =>
    match s.flights attempt with
    | some _ => .ok ()
    | none => .error .noFlight
  | .settleEarly, .settle | .fenceExpires, .settle =>
    match s.pending with
    | some _ => .ok ()
    | none => .error .noIntent
  | .retireEarly, .retire id =>
    match s.receipts id with
    | some _ => .ok ()
    | none => .error .noReceipt
  | _, e => check cfg s e

/-- The effect of an event under a rule set. Only `fenceExpires` differs: its
settlement clears the intent and records nothing. -/
def applyIn (rules : Rules) (s : State) (e : Event) : State :=
  match rules, e with
  | .fenceExpires, .settle => { s with pending := none, running := false }
  | _, e => apply s e

/-- One step under a rule set. -/
def StepIn (rules : Rules) (cfg : Timing) (s t : State) : Prop :=
  ∃ e, checkIn rules cfg s e = .ok () ∧ t = applyIn rules s e

/-- Under the sound rules the weakened relation is the protocol. -/
theorem sound_is_protocol (cfg : Timing) (s t : State) : StepIn .sound cfg s t ↔ Step cfg s t := by
  constructor
  · rintro ⟨e, accepted, rfl⟩
    exact ⟨e, (check_iff cfg s e).mp accepted, rfl⟩
  · rintro ⟨e, allowed, rfl⟩
    exact ⟨e, (check_iff cfg s e).mpr allowed, rfl⟩

/-- The state after a list of events under a rule set. -/
def runIn (rules : Rules) (s : State) : List Event → State
  | [] => s
  | e :: rest => runIn rules (applyIn rules s e) rest

/-- Whether every event of a list is accepted in turn under a rule set. -/
def acceptsIn (rules : Rules) (cfg : Timing) (s : State) : List Event → Bool
  | [] => true
  | e :: rest =>
    match checkIn rules cfg s e with
    | .ok () => acceptsIn rules cfg (applyIn rules s e) rest
    | .error _ => false

/-- A list of events accepted under a rule set is a run under it. -/
theorem runIn_star {rules : Rules} {cfg : Timing} {events : List Event} {s : State}
    (accepted : acceptsIn rules cfg s events = true) :
    Star (StepIn rules cfg) s (runIn rules s events) := by
  induction events generalizing s with
  | nil => exact .refl s
  | cons e rest ih =>
    simp only [acceptsIn] at accepted
    split at accepted
    · rename_i ok
      exact .head ⟨e, ok, rfl⟩ (ih accepted)
    · cases accepted

/-! ## The runs -/

/-- The first body. -/
def bodyA : Body := ⟨11, 4⟩

/-- The second body. -/
def bodyB : Body := ⟨22, 4⟩

/-- Operation 10 puts `bodyA` and is interrupted after dispatch; it is
settled after the full wait, correctly, as not performed. Operation 20 puts
`bodyB` and is acknowledged. Then the first request lands. -/
def lateOverwrite : List Event :=
  [.begin 10 (.put bodyA), .dispatch, .crash, .advance 901, .settle,
   .begin 20 (.put bodyB), .dispatch, .land 1, .acknowledge, .land 0]

/-- The platform bound is necessary. If a request may land at any time, then
even after the full settlement wait and a correct reading, the old PUT lands
on top of its successor: the guard holds a receipt saying operation 20 stored
incarnation 1 and a receipt saying operation 10 was not performed, nothing
is pending, and the key holds operation 10's bytes. -/
theorem unbounded_latency_overwrites :
    ∃ t, Star (StepIn .unboundedLatency Timing.standard) .init t ∧
      t.pending = none ∧
      t.receipts 10 = some ⟨.put bodyA, .notPerformed, none⟩ ∧
      t.receipts 20 = some ⟨.put bodyB, .stored 1 0, none⟩ ∧
      t.object.map (·.digest) = some bodyA.digest ∧
      t.landings = 2 ∧ t.incarnation = 1 :=
  ⟨runIn .unboundedLatency .init lateOverwrite, runIn_star (by decide), by decide, by decide,
    by decide, by decide, by decide, by decide⟩

/-- Operation 10 puts `bodyA` and is acknowledged as incarnation 1. Operation
20 deletes incarnation 1 and is interrupted after dispatch; a HEAD at once
shows the object still there and the guard settles it as not performed.
Operation 30 puts `bodyB` and is acknowledged as incarnation 2. Then the
DELETE lands. -/
def earlySettle : List Event :=
  [.begin 10 (.put bodyA), .dispatch, .land 0, .acknowledge,
   .begin 20 (.delete 1), .dispatch, .crash, .settle,
   .begin 30 (.put bodyB), .dispatch, .land 2, .acknowledge, .land 1]

/-- A HEAD before the wait does not settle an unknown outcome. The old DELETE
is still in flight when the guard reads the provider; it lands after the next
upload and removes it. The guard's record says incarnation 2 is live and the
key is empty. -/
theorem early_settle_deletes_successor :
    ∃ t, Star (StepIn .settleEarly Timing.standard) .init t ∧
      t.pending = none ∧
      t.receipts 20 = some ⟨.delete 1, .notPerformed, none⟩ ∧
      t.receipts 30 = some ⟨.put bodyB, .stored 2 1, none⟩ ∧
      t.live = true ∧ t.object = none :=
  ⟨runIn .settleEarly .init earlySettle, runIn_star (by decide), by decide, by decide,
    by decide, by decide, by decide⟩

/-- Operation 10 puts `bodyA` and is interrupted after dispatch; its fence
expires. Operation 20 puts `bodyB` and is acknowledged. Then the first
request lands, still inside the platform bound. -/
def expiryOverwrite : List Event :=
  [.begin 10 (.put bodyA), .dispatch, .crash, .settle,
   .begin 20 (.put bodyB), .dispatch, .land 1, .acknowledge, .land 0]

/-- A fence that expires is not a fence. The old PUT overwrites its
successor: operation 20 holds a receipt for incarnation 1 and the key holds
operation 10's bytes. -/
theorem fence_expiry_overwrites :
    ∃ t, Star (StepIn .fenceExpires Timing.standard) .init t ∧
      t.pending = none ∧
      t.receipts 20 = some ⟨.put bodyB, .stored 1 0, none⟩ ∧
      t.object.map (·.digest) = some bodyA.digest :=
  ⟨runIn .fenceExpires .init expiryOverwrite, runIn_star (by decide), by decide, by decide,
    by decide⟩

/-- Operation 10 puts `bodyA`; the request takes effect, the reply is lost,
and a day later the fence expires. -/
def expiryForgets : List Event :=
  [.begin 10 (.put bodyA), .dispatch, .land 0, .crash, .advance 86400, .settle]

/-- Clearing a fence without reading the provider forgets a change that
happened, however long the lease. The key holds an object, the guard's record
says it is empty, and no incarnation was issued: no deletion can ever be
reviewed for that object. -/
theorem fence_expiry_forgets :
    ∃ t, Star (StepIn .fenceExpires Timing.standard) .init t ∧
      t.pending = none ∧ t.object.isSome = true ∧ t.live = false ∧
      t.incarnation = 0 ∧ t.landings = 1 :=
  ⟨runIn .fenceExpires .init expiryForgets, runIn_star (by decide), by decide, by decide,
    by decide, by decide, by decide⟩

/-- Operation 10 puts `bodyA` and is acknowledged. Its receipt is retired at
once. The caller, whose record is not terminal, retries. -/
def earlyRetire : List Event :=
  [.begin 10 (.put bodyA), .dispatch, .land 0, .acknowledge, .retire 10,
   .begin 10 (.put bodyA), .dispatch, .land 1]

/-- A receipt retired while the caller may still retry lets the retry
through. Operation 10 is dispatched twice and takes effect twice: the upload
the caller was told about has been replaced by a second one. -/
theorem early_retire_repeats :
    ∃ t, Star (StepIn .retireEarly Timing.standard) .init t ∧
      t.runs 10 = 2 ∧ t.landings = 2 ∧ t.object.map (·.upload) = some 1 :=
  ⟨runIn .retireEarly .init earlyRetire, runIn_star (by decide), by decide, by decide,
    by decide⟩

/-- Operation 10 puts `bodyA`, is acknowledged, finished, released, and,
after the wait, retired. The database is then restored to a snapshot in which
operation 10 is not terminal, and the caller submits it again. -/
def restoreRepeats : List Event :=
  [.begin 10 (.put bodyA), .dispatch, .land 0, .acknowledge, .finish 10, .release 10,
   .advance 900, .retire 10, .restoreSql (fun _ => false),
   .begin 10 (.put bodyA), .dispatch]

/-- A run under the sound rules is a run of the protocol. -/
theorem sound_star {cfg : Timing} {s t : State} (run : Star (StepIn .sound cfg) s t) :
    Star (Step cfg) s t := by
  induction run with
  | refl => exact .refl _
  | tail _ h ih => exact .tail ih ((sound_is_protocol cfg _ _).mp h)

/-- In the real protocol, restoring the database can make a retired operation
run again: `dispatched_once` needs its hypothesis. The second run is a new
guarded operation with its own attempt number, and the invariant holds
throughout. -/
theorem restore_repeats_retired :
    ∃ t, Star (Step Timing.standard) .init t ∧ t.runs 10 = 2 ∧ t.attempts = 2 ∧
      Inv Timing.standard t :=
  have run := sound_star (runIn_star (rules := .sound) (cfg := Timing.standard)
    (events := restoreRepeats) (s := .init) (by decide))
  ⟨_, run, by decide, by decide, Inv.reach Timing.standard_valid run⟩

end Hub.Effect
