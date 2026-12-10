import Hub.Effect.Counterexample

/-!
# Caller requests in transit, and why a receipt waits before it is retired

`Hub.Effect.Guard` lets an operation begin only when its caller's record is
not terminal, and checks that in the step the request arrives. A real caller
checks its own record when it *sends*. The request then travels: it can be
queued, retried by a proxy, or delayed by a stalled connection, and it can
reach the guard after the caller has given up on it, after another copy of it
ran, and after the caller's record of the operation went terminal. This
module makes those requests state.

**The model.** A `World` is one key's guard together with the caller requests
in transit to it. A caller whose record of an operation is not terminal may
send a request for it (`Event.send`); the request is stamped with the guard's
clock at that instant. The stamp is bookkeeping that lets the platform bound
be stated; no actor reads it. A request in transit may be delivered
(`Event.deliver`) or lost (`Event.lose`). On delivery the guard knows nothing
about the caller's record. It looks only at its own storage (`arrive`):

* a receipt for the operation: answer from it, change nothing;
* a pending intent: refuse, the caller retries later;
* neither: begin the operation.

Everything else the guard, the provider, and the callers do is a guard event
of `Hub.Effect.Guard` (`Event.guard`), except `begin`, which now happens only
by delivery.

**The platform assumption.** A request sent when the guard's clock read `t`
is delivered while the clock reads at most `t + callLatency`, or never
(`Timing.callLatency`, the guard of `deliver`). It is a bound on the caller's
request deadline plus everything that can hold a request between caller and
guard, and it must be enforced there: a request carries a deadline and the
guard's front end drops one that is past it. `Timing.Valid` requires the
bound to be strictly smaller than the receipt wait `callLag`. Because the
stamp and the delivery are both read on the guard's clock, no bound on the
disagreement between two clocks enters this module.

**The retirement rule.** A receipt is removed only after the caller's record
went terminal, the caller told the guard so (`release`, stamped with the
guard's clock), and `callLag` has passed since on the guard's clock. The
rule is proved in `Hub.Effect.Retirement`; the reasoning is its invariant
`Safe`:

* a request in transit for an operation whose receipt is released was sent no
  later than the release (a caller with a terminal record sends nothing);
* so when the receipt is retired, `callLag` after the release, every such
  request is past its delivery bound;
* and no new one is sent, because the record stays terminal.

Hence, for as long as the database is not restored, every operation is
dispatched at most once (`Transit.dispatched_once`), and after its receipt is gone no
request for it can be delivered at all (`retired_never_arrives`). A request
that arrives while the receipt is still held, however late, is answered from
it (`late_arrival_replays`).

`unwaited_retire_repeats` is the counterexample: with the release kept and
only the wait dropped, a copy of the request that was already in transit
arrives after the retirement and the operation is sent to the provider a
second time.

**The guard's own invariant survives.** A delivery that begins an operation
is a `begin` whose caller check the guard could not make; nothing in
`Hub.Effect.Inv` depends on callers' records, so every reachable world's
guard satisfies it (`inv_reach`) and all the key-safety theorems of
`Hub.Effect.Invariant` hold with requests in transit.

## Theorems

* `Timing.standard_valid`: the proposed constants satisfy the inequalities.
* `current_iff`: the executable currency test means `Kind.Current`.
* `arrive_began_iff`: a delivery begins an operation exactly when the guard
  has no receipt for it, no pending intent, and the request is current.
* `receive_unchanged`: a delivery that begins nothing changes nothing.
* `liftCheck_iff`, `guardCheck_iff`, `check_iff`: the executable checks
  accept exactly the allowed events.
* `replay_star`, `runIn_star`: accepted event lists are runs.
* `sound_is_protocol`: under the sound rules the weakened relation is the
  protocol.
* `guardAllowed_sound`: a guard event allowed under the sound rules is
  allowed by the guard.
* `inv_receive`, `inv_step`, `inv_reach`: the guard's invariant holds in
  every reachable world, database restores included.
-/

namespace Hub.Effect.Transit

open Hub.Effect

/-! ## Timing -/

/-- The guard's durations and the platform bound on a caller's request. -/
structure Timing where
  /-- The guard's own durations. -/
  guard : Effect.Timing
  /-- The longest a caller's request can take to reach the guard, measured on
  the guard's clock from the instant it was sent. A request older than this
  is never delivered. -/
  callLatency : Nat
  deriving Repr

/-- What the durations must satisfy. -/
structure Timing.Valid (tm : Timing) : Prop where
  /-- The guard's settlement wait is sound. -/
  guard : tm.guard.Valid
  /-- The receipt wait outlasts every request that was in transit when the
  receipt was released. -/
  outlasts : tm.callLatency < tm.guard.callLag

/-- The proposed constants: the guard's proposed durations, and five minutes
for a caller's request to arrive or be dropped. -/
def Timing.standard : Timing :=
  { guard := Effect.Timing.standard, callLatency := 300 }

/-- The proposed constants satisfy the inequalities: a 300 second delivery
bound against a 900 second receipt wait. -/
theorem Timing.standard_valid : Timing.standard.Valid :=
  ⟨Effect.Timing.standard_valid, by decide⟩

/-! ## State -/

/-- A caller's request on its way to the guard. -/
structure Request where
  /-- The operation it names. -/
  id : OpId
  /-- What the operation does. -/
  kind : Kind
  /-- The guard's clock when the caller sent it. Bookkeeping for the platform
  bound; no actor reads it. -/
  sent : Nat
  deriving DecidableEq, Repr

/-- One key's guard and the caller requests in transit to it. -/
structure World where
  /-- The guard, the provider, and the callers' records. -/
  guard : State
  /-- The requests sent and neither delivered nor lost. -/
  transit : List Request

/-- A key nobody has written, with nothing in transit. -/
def World.init : World :=
  { guard := .init, transit := [] }

/-- One step of one actor. -/
inductive Event where
  /-- A caller whose record of the operation is not terminal sends a request
  for it. -/
  | send (id : OpId) (kind : Kind)
  /-- A request in transit reaches the guard. -/
  | deliver (request : Request)
  /-- A request in transit is lost. -/
  | lose (request : Request)
  /-- Any step of `Hub.Effect.Guard` other than `begin`. -/
  | guard (event : Effect.Event)

/-- Which rules are in force: the protocol, or the protocol with the receipt
wait dropped. -/
inductive Rules where
  /-- The protocol. -/
  | sound
  /-- A released receipt may be retired at once. -/
  | retireUnwaited
  deriving DecidableEq, Repr

/-! ## Delivery -/

/-- Whether an operation may begin now, as a test. -/
def current (s : State) : Kind → Bool
  | .put _ => true
  | .delete reviewed => s.live && decide (reviewed = s.incarnation)

/-- The test means `Kind.Current`. -/
theorem current_iff (s : State) (kind : Kind) : current s kind = true ↔ kind.Current s := by
  cases kind <;> simp [current, Kind.Current]

/-- What the guard does with a delivered request. -/
inductive Arrival where
  /-- No receipt and no pending intent: the operation begins. -/
  | began
  /-- The operation has a receipt and the request matches it: answered from
  the receipt. -/
  | replayed (receipt : Receipt)
  /-- Refused for the given reason; nothing changes. -/
  | refused (reason : Refusal)
  deriving DecidableEq, Repr

/-- The guard's decision on a delivered request. It reads the guard's own
storage and nothing of the caller's. -/
def arrive (s : State) (r : Request) : Arrival :=
  match s.receipts r.id with
  | some receipt => if receipt.kind = r.kind then .replayed receipt else .refused .changed
  | none =>
    match s.pending with
    | some _ => .refused .busy
    | none => if current s r.kind then .began else .refused .stale

/-- The guard after a delivered request: a begun operation, or no change. -/
def receive (s : State) (r : Request) : State :=
  match arrive s r with
  | .began => apply s (.begin r.id r.kind)
  | _ => s

/-- A delivery begins an operation exactly when the guard holds no receipt
for it, has no pending intent, and the request is current. The caller's
record is not consulted. -/
theorem arrive_began_iff (s : State) (r : Request) :
    arrive s r = .began ↔ s.receipts r.id = none ∧ s.pending = none ∧ r.kind.Current s := by
  rw [← current_iff]
  unfold arrive
  cases s.receipts r.id with
  | some receipt => by_cases same : receipt.kind = r.kind <;> simp [same]
  | none =>
    cases s.pending with
    | some _ => simp
    | none => cases current s r.kind <;> simp

/-- A delivery that does not begin an operation leaves the guard as it was. -/
theorem receive_unchanged {s : State} {r : Request} (other : arrive s r ≠ .began) :
    receive s r = s := by
  unfold receive
  split
  · rename_i began
    exact absurd began other
  · rfl

/-! ## Steps -/

/-- Whether a guard event is one this module routes through delivery. -/
def viaDelivery : Effect.Event → Bool
  | .begin _ _ => true
  | _ => false

/-- The guard of a retirement under a rule set. -/
def retireAllowed (rules : Rules) (cfg : Effect.Timing) (s : State) (id : OpId) : Prop :=
  match rules with
  | .sound => Allowed cfg s (.retire id)
  | .retireUnwaited => ∃ r, s.receipts id = some r ∧ ∃ at_, r.released = some at_

/-- The guard of a guard event under a rule set: the guard's own, except that
`retireUnwaited` drops the wait. -/
def guardAllowed (rules : Rules) (cfg : Effect.Timing) (s : State) : Effect.Event → Prop
  | .retire id => retireAllowed rules cfg s id
  | e => Allowed cfg s e

/-- When a step may happen under a rule set.
* `send`: the caller's record of the operation is not terminal. The caller
  reads its own row; nothing at the guard is consulted.
* `deliver`: the request is in transit and within the platform bound.
* `lose`: the request is in transit.
* `guard`: the guard's own rule for the event, which is one atomic write to
  the guard's storage; `begin` is excluded. -/
def AllowedIn (rules : Rules) (tm : Timing) (w : World) : Event → Prop
  | .send id _ => w.guard.done id = false
  | .deliver r => r ∈ w.transit ∧ w.guard.now ≤ r.sent + tm.callLatency
  | .lose r => r ∈ w.transit
  | .guard e => viaDelivery e = false ∧ guardAllowed rules tm.guard w.guard e

/-- When a step of the protocol may happen. -/
def Allowed (tm : Timing) (w : World) (e : Event) : Prop :=
  AllowedIn .sound tm w e

/-- What a step does. -/
def apply (w : World) : Event → World
  | .send id kind => { w with transit := w.transit ++ [⟨id, kind, w.guard.now⟩] }
  | .deliver r => { guard := receive w.guard r, transit := w.transit.erase r }
  | .lose r => { w with transit := w.transit.erase r }
  | .guard e => { w with guard := Effect.apply w.guard e }

/-- One step under a rule set. -/
def StepIn (rules : Rules) (tm : Timing) (w v : World) : Prop :=
  ∃ e, AllowedIn rules tm w e ∧ v = apply w e

/-- One step of the protocol. -/
def Step (tm : Timing) (w v : World) : Prop :=
  ∃ e, Allowed tm w e ∧ v = apply w e

/-- Whether an event restores the database. -/
def Event.restores : Event → Bool
  | .guard e => e.restores
  | _ => false

/-- One step of the protocol other than a database restore. -/
def StepKept (tm : Timing) (w v : World) : Prop :=
  ∃ e, e.restores = false ∧ Allowed tm w e ∧ v = apply w e

/-- Under the sound rules the weakened relation is the protocol. -/
theorem sound_is_protocol (tm : Timing) (w v : World) : StepIn .sound tm w v ↔ Step tm w v :=
  Iff.rfl

/-! ## The executable check -/

/-- Why a step is refused. -/
inductive Refused where
  /-- Send: the caller's record of the operation is terminal. -/
  | finished
  /-- Deliver or lose: no such request is in transit. -/
  | notInTransit
  /-- Deliver: the platform bound for the request has passed; it is dropped
  before it reaches the guard. -/
  | expired
  /-- Guard: `begin` happens only by delivery. -/
  | viaDelivery
  /-- Guard: the guard's own refusal. -/
  | guard (reason : Refusal)
  deriving DecidableEq, Repr

/-- The guard's own check, with its refusal wrapped. -/
def liftCheck (cfg : Effect.Timing) (s : State) (e : Effect.Event) : Except Refused Unit :=
  match Effect.check cfg s e with
  | .ok () => .ok ()
  | .error reason => .error (.guard reason)

/-- Decides `guardAllowed`, with the reason for a refusal. -/
def guardCheck (rules : Rules) (cfg : Effect.Timing) (s : State) :
    Effect.Event → Except Refused Unit
  | .retire id =>
    match rules with
    | .sound => liftCheck cfg s (.retire id)
    | .retireUnwaited =>
      match s.receipts id with
      | none => .error (.guard .noReceipt)
      | some r =>
        match r.released with
        | none => .error (.guard .notReleased)
        | some _ => .ok ()
  | e => liftCheck cfg s e

/-- Decides `AllowedIn`, with the reason for a refusal. -/
def checkIn (rules : Rules) (tm : Timing) (w : World) : Event → Except Refused Unit
  | .send id _ => if w.guard.done id then .error .finished else .ok ()
  | .deliver r =>
    if r ∈ w.transit then
      if w.guard.now ≤ r.sent + tm.callLatency then .ok () else .error .expired
    else .error .notInTransit
  | .lose r => if r ∈ w.transit then .ok () else .error .notInTransit
  | .guard e => if viaDelivery e then .error .viaDelivery else guardCheck rules tm.guard w.guard e

/-- The check under the sound rules. -/
def check (tm : Timing) (w : World) (e : Event) : Except Refused Unit :=
  checkIn .sound tm w e

/-- The guard's check, lifted, accepts exactly what the guard allows. -/
theorem liftCheck_iff (cfg : Effect.Timing) (s : State) (e : Effect.Event) :
    liftCheck cfg s e = .ok () ↔ Effect.Allowed cfg s e := by
  rw [← Effect.check_iff]
  unfold liftCheck
  cases Effect.check cfg s e <;> simp

/-- The guard-event check accepts exactly what the rule set allows. -/
theorem guardCheck_iff (rules : Rules) (cfg : Effect.Timing) (s : State) (e : Effect.Event) :
    guardCheck rules cfg s e = .ok () ↔ guardAllowed rules cfg s e := by
  cases e with
  | retire id =>
    cases rules with
    | sound => exact liftCheck_iff cfg s (.retire id)
    | retireUnwaited =>
      simp only [guardCheck, guardAllowed, retireAllowed]
      cases s.receipts id with
      | none => simp
      | some r => cases released : r.released <;> simp [released]
  | «begin» id kind => exact liftCheck_iff cfg s (.begin id kind)
  | dispatch => exact liftCheck_iff cfg s .dispatch
  | land attempt => exact liftCheck_iff cfg s (.land attempt)
  | drop attempt => exact liftCheck_iff cfg s (.drop attempt)
  | acknowledge => exact liftCheck_iff cfg s .acknowledge
  | replay id kind => exact liftCheck_iff cfg s (.replay id kind)
  | crash => exact liftCheck_iff cfg s .crash
  | settle => exact liftCheck_iff cfg s .settle
  | advance elapsed => exact liftCheck_iff cfg s (.advance elapsed)
  | finish id => exact liftCheck_iff cfg s (.finish id)
  | release id => exact liftCheck_iff cfg s (.release id)
  | restoreSql done => exact liftCheck_iff cfg s (.restoreSql done)

/-- The check accepts exactly the allowed events. -/
theorem check_iff (rules : Rules) (tm : Timing) (w : World) (e : Event) :
    checkIn rules tm w e = .ok () ↔ AllowedIn rules tm w e := by
  cases e with
  | send id kind =>
    simp only [checkIn, AllowedIn]
    cases w.guard.done id <;> simp
  | deliver r =>
    simp only [checkIn, AllowedIn]
    by_cases present : r ∈ w.transit <;> by_cases timely : w.guard.now ≤ r.sent + tm.callLatency <;>
      simp [present, timely]
  | lose r =>
    simp only [checkIn, AllowedIn]
    by_cases present : r ∈ w.transit <;> simp [present]
  | guard e =>
    simp only [checkIn, AllowedIn]
    cases routed : viaDelivery e with
    | true => simp
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte, true_and]
      exact guardCheck_iff rules tm.guard w.guard e

/-- Whether a step is refused because its request is past its delivery
bound. -/
def expiredAt (tm : Timing) (w : World) (e : Event) : Bool :=
  match check tm w e with
  | .error .expired => true
  | _ => false

/-- The state after a list of events. -/
def run (w : World) : List Event → World
  | [] => w
  | e :: rest => run (apply w e) rest

/-- Whether every event of a list is accepted in turn under a rule set. -/
def acceptsIn (rules : Rules) (tm : Timing) (w : World) : List Event → Bool
  | [] => true
  | e :: rest =>
    match checkIn rules tm w e with
    | .ok () => acceptsIn rules tm (apply w e) rest
    | .error _ => false

/-- A list of events accepted under a rule set is a run under it. -/
theorem runIn_star {rules : Rules} {tm : Timing} {events : List Event} {w : World}
    (accepted : acceptsIn rules tm w events = true) :
    Star (StepIn rules tm) w (run w events) := by
  induction events generalizing w with
  | nil => exact .refl w
  | cons e rest ih =>
    simp only [acceptsIn] at accepted
    split at accepted
    · rename_i ok
      exact .head ⟨e, (check_iff rules tm w e).mp ok, rfl⟩ (ih accepted)
    · cases accepted

/-- Runs events in order under the sound rules and stops at the first
refusal, reporting its position. -/
def replay (tm : Timing) (w : World) (events : List Event) (index : Nat := 0) :
    Except (Nat × Refused) World :=
  match events with
  | [] => .ok w
  | e :: rest =>
    match check tm w e with
    | .ok () => replay tm (apply w e) rest (index + 1)
    | .error reason => .error (index, reason)

/-- Events the check accepts are a run of the protocol. -/
theorem replay_star {tm : Timing} {events : List Event} {w v : World} {index : Nat}
    (h : replay tm w events index = .ok v) : Star (Step tm) w v := by
  induction events generalizing w index with
  | nil =>
    simp only [replay, Except.ok.injEq] at h
    exact h ▸ .refl w
  | cons e rest ih =>
    simp only [replay] at h
    split at h
    · rename_i accepted
      exact .head ⟨e, (check_iff .sound tm w e).mp accepted, rfl⟩ (ih h)
    · cases h

/-! ## The guard's invariant with requests in transit -/

/-- A guard event allowed under the sound rules is allowed by the guard. -/
theorem guardAllowed_sound {cfg : Effect.Timing} {s : State} {e : Effect.Event}
    (allowed : guardAllowed .sound cfg s e) : Effect.Allowed cfg s e := by
  cases e <;> exact allowed

/-- A delivery keeps the guard's invariant. A delivered `begin` is the
guard's `begin` without the caller check, and nothing in the invariant reads
a caller's record. -/
theorem inv_receive {cfg : Effect.Timing} {s : State} (inv : Inv cfg s) (r : Request) :
    Inv cfg (receive s r) := by
  by_cases began : arrive s r = .began
  · obtain ⟨unheld, idle, isCurrent⟩ := (arrive_began_iff s r).mp began
    have opened : Effect.Allowed cfg { s with done := fun _ => false } (.begin r.id r.kind) := by
      refine ⟨idle, unheld, rfl, ?_⟩
      cases kind : r.kind with
      | put body => trivial
      | delete reviewed =>
        rw [kind] at isCurrent
        exact isCurrent
    have after := ((inv.database fun _ => false).begin_ opened).database s.done
    simp only [receive, began]
    exact after
  · rw [receive_unchanged began]
    exact inv

/-- Every step keeps the guard's invariant, a database restore included. -/
theorem inv_step {tm : Timing} (valid : tm.Valid) {w v : World} (inv : Inv tm.guard w.guard)
    (h : Step tm w v) : Inv tm.guard v.guard := by
  obtain ⟨e, allowed, rfl⟩ := h
  cases e with
  | send id kind => exact inv
  | deliver r => exact inv_receive inv r
  | lose r => exact inv
  | guard e => exact inv.step valid.guard ⟨e, guardAllowed_sound allowed.2, rfl⟩

/-- The guard of every reachable world satisfies `Hub.Effect.Inv`, so the
key-safety theorems of `Hub.Effect.Invariant` hold with requests in transit,
delayed, duplicated, and delivered late. -/
theorem inv_reach {tm : Timing} (valid : tm.Valid) {w : World} (reach : Star (Step tm) .init w) :
    Inv tm.guard w.guard :=
  Star.invariant (inv := fun w => Inv tm.guard w.guard) (fun _ _ inv h => inv_step valid inv h)
    reach Inv.init

end Hub.Effect.Transit
