import Hub.Oci.Footprint

/-!
# The OCI registry and its write requests

`Hub.Oci.Gc` lets a write of a canonical object land at any time
(`latePut`), with no record of who sent it. That is the right assumption for
proving that nothing reachable is deleted: the theorem holds whatever
arrives. It is too weak for the two mechanisms that must know a placement is
*empty*: an inventory that says so, and the registry deletion that relies on
it. An object that may still arrive from nowhere can never be ruled out.

This module adds the one fact those mechanisms need. A write request is
**sent before it can land**, and the send is recorded:

* `send d p`: the holder of the materialization claim on `d` sends a write of
  the canonical object to placement `p`. It is recorded in the transaction
  that compares the purge fence on the registry state row, so no request is
  sent under the fence. The request joins `flight`.
* `land`: the provider stores the oldest request in flight. If the claim on
  its digest still exists the write is recorded under it (`put`); if the
  claim is gone the write lands unrecorded (`latePut`).
* `lapse`: the oldest request in flight passes its deadline without
  arriving, and can no longer arrive.
* `gc e`: any step of `Hub.Oci.Gc` other than an object write.

Requests are taken oldest first. That fixes an order among requests in
flight and nothing else: every interleaving of landings with every other
step is still a run.

Every step here is a step of `Hub.Oci.Gc` or leaves the registry as it was
(`refines`), so every theorem of `Hub.Oci.Safety` holds of `State.reg` in
every state this machine reaches (`Inv.wire`, `reachable_present`). What it
adds is `landed_from_flight`: an object appears only by a landing, and a
landing needs a request in flight. With nothing in flight and the fence
held, a placement that is empty stays empty.

## Assumption

A request to the object store carries a deadline and cannot take effect
after it. `lapse` is that fact, the same one `Hub.Oci.Upload.Event.timeout`
and `Hub.Oci.Purge.Event.settle` carry.

## What backs each guard

`send` reads "the claim exists" and "no deletion holds the fence". The claim
is the row the holder owns and only its holder releases; the fence is a
column of the registry state row, which the statement that records the send
locks.

## Theorems

* `landing_allowed`: the write a landing performs is always allowed.
* `refines`, `reaches`: a step is a step of the registry or a stutter, and a
  run projects to a run of the registry.
* `run_reaches`: a list of steps that all commit is a run.
* `Inv.wire`, `reachable_present`: the registry invariant and the headline
  theorem hold in every reachable state.
* `landed_from_flight`: an object appears only by the landing of a request
  in flight.
* `fenced_sends_nothing`: no request is sent under the fence.
* `flight_can_drain`: every request in flight can be settled, leaving the
  registry as it was.
-/

namespace Hub.Oci.Wire

/-- One registry and the write requests sent to its placements and not yet
landed or lapsed. -/
structure State where
  /-- The registry. -/
  reg : Oci.State
  /-- The requests in flight, oldest first: placement and digest. -/
  flight : List (Nat × Nat)

/-- An empty registry with nothing in flight. -/
def State.initial : State :=
  { reg := Oci.State.initial, flight := [] }

/-- One step. -/
inductive Event where
  /-- A step of the registry other than an object write. -/
  | gc (e : Oci.Event)
  /-- The claim holder of `d` sends a write to placement `p`. -/
  | send (d p : Nat)
  /-- The provider stores the oldest request in flight. -/
  | land
  /-- The oldest request in flight passes its deadline without arriving. -/
  | lapse
  deriving DecidableEq, Repr

/-- Whether a registry step is taken directly. Object writes are not: they
happen only as landings. -/
def direct : Oci.Event → Bool
  | .put _ _ | .latePut _ _ => false
  | _ => true

/-- The registry step a landing of `(p, d)` performs: recorded under the
claim if it still exists, unrecorded otherwise. -/
def landing (reg : Oci.State) (p d : Nat) : Oci.Event :=
  if (reg.claims d).isSome then .put d p else .latePut d p

/-- Whether a step may happen.

* `gc e`: the registry allows `e`, and `e` is not an object write.
* `send`: the claim on the digest exists and no deletion holds the fence.
* `land`, `lapse`: a request is in flight. -/
def guard (s : State) : Event → Bool
  | .gc e => Oci.guard s.reg e && direct e
  | .send d _ => (s.reg.claims d).isSome && s.reg.fence.isNone
  | .land | .lapse => !s.flight.isEmpty

/-- A step may happen when its guard holds. -/
def Allowed (s : State) (e : Event) : Prop :=
  guard s e = true

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (s : State) (e : Event) : Decidable (Allowed s e) := by
  unfold Allowed; infer_instance

/-- What a step does. -/
def apply (s : State) : Event → State
  | .gc e => { s with reg := Oci.apply s.reg e }
  | .send d p => { s with flight := s.flight ++ [(p, d)] }
  | .land =>
    match s.flight with
    | (p, d) :: rest => { reg := Oci.apply s.reg (landing s.reg p d), flight := rest }
    | [] => s
  | .lapse => { s with flight := s.flight.tail }

/-- One step of the registry and its requests. -/
def Step (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply s e

/-- Runs steps in order. The result is absent if any of them is refused. One
transaction of a mechanism that shares the registry is such a list. -/
def run (s : State) : List Event → Option State
  | [] => some s
  | e :: rest => if guard s e then run (apply s e) rest else none

/-! ## Refinement -/

variable {s : State}

/-- The write a landing performs is always allowed by the registry. -/
theorem landing_allowed (reg : Oci.State) (p d : Nat) : Oci.Allowed reg (landing reg p d) := by
  unfold landing
  cases held : (reg.claims d).isSome with
  | true => simpa [Oci.Allowed, Oci.guard] using held
  | false => rfl

/-- **Every step is a step of the registry, or leaves it as it was.** -/
theorem refines {t : State} (step : Step s t) : Oci.Step s.reg t.reg ∨ t.reg = s.reg := by
  obtain ⟨e, ok, rfl⟩ := step
  cases e with
  | gc e =>
    simp only [Allowed, guard, Bool.and_eq_true] at ok
    exact .inl ⟨e, ok.1, rfl⟩
  | send d p => exact .inr rfl
  | land =>
    simp only [apply]
    split
    · next p d rest _ => exact .inl ⟨landing s.reg p d, landing_allowed s.reg p d, rfl⟩
    · exact .inr rfl
  | lapse => exact .inr rfl

/-- A run projects to a run of the registry. -/
theorem reaches {t : State} (run : Star Step s t) : Star Oci.Step s.reg t.reg := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih =>
    rcases refines step with moved | same
    · exact .tail ih moved
    · rw [same]; exact ih

/-- A list of steps that all commit is a run. -/
theorem run_reaches : ∀ (events : List Event) (s t : State), run s events = some t → Star Step s t
  | [], s, t, done => by
    simp only [run, Option.some.injEq] at done
    exact done ▸ .refl s
  | e :: rest, s, t, done => by
    simp only [run] at done
    split at done
    · next ok => exact Star.head ⟨e, ok, rfl⟩ (run_reaches rest _ t done)
    · cases done

/-- The registry invariant holds in every state reachable from one whose
registry satisfies it. -/
theorem Inv.wire {t : State} (run : Star Step s t) (inv : Oci.Inv s.reg) : Oci.Inv t.reg :=
  Oci.Inv.reach (reaches run) inv

/-- **Nothing reachable is deleted,** with requests in flight tracked: in
every state reached from the empty registry, a catalogued digest reachable
from a root is active and its object is on every placement the catalog
records. -/
theorem reachable_present {t : State} (run : Star Step State.initial t) {d : Nat} {row : Blob}
    (reach : Reachable t.reg d) (hb : t.reg.blobs d = some row) :
    row.lifecycle = .active ∧ ∀ p ∈ row.placed, (t.reg.store p d).isSome = true :=
  Oci.reachable_present (reaches run) reach hb

/-! ## Objects appear only from requests in flight -/

/-- **An object appears only by the landing of a request in flight.** If a
key holds no object before a step and holds one after it, the step is a
landing and the request for that key was the oldest in flight. -/
theorem landed_from_flight {e : Event} (ok : Allowed s e) {p d : Nat}
    (absent : s.reg.store p d = none) (after : ((apply s e).reg.store p d).isSome = true) :
    e = .land ∧ s.flight.head? = some (p, d) := by
  cases e with
  | gc e =>
    simp only [Allowed, guard, Bool.and_eq_true] at ok
    rcases present_added (s := s.reg) (e := e) after with had | rfl | rfl
    · simp [absent] at had
    · simp [direct] at ok
    · simp [direct] at ok
  | send d' p' => simp [apply, absent] at after
  | land =>
    simp only [apply] at after
    split at after
    · next p' d' rest flying =>
      refine ⟨rfl, ?_⟩
      rcases present_added (s := s.reg) (e := landing s.reg p' d') after with had | put | late
      · simp [absent] at had
      · unfold landing at put
        split at put
        · cases put
          simp [flying]
        · cases put
      · unfold landing at late
        split at late
        · cases late
        · cases late
          simp [flying]
    · simp [absent] at after
  | lapse => simp [apply, absent] at after

/-- No request is sent under the fence. -/
theorem fenced_sends_nothing {op : Nat} (fenced : s.reg.fence = some op) (d p : Nat) :
    ¬ Allowed s (.send d p) := by
  simp [Allowed, guard, fenced]

/-- **Every request in flight can be settled.** Each one lapses in turn; the
registry is as it was. -/
theorem flight_can_drain :
    ∀ (flight : List (Nat × Nat)) (s : State), s.flight = flight →
      Star Step s { s with flight := [] }
  | [], s, settled => by
    have same : s = { s with flight := [] } := by
      cases s
      simp only [State.mk.injEq, true_and] at settled ⊢
      exact settled
    rw [← same]
    exact .refl s
  | _ :: rest, s, flying =>
    Star.head ⟨.lapse, by simp [Allowed, guard, flying], rfl⟩
      (flight_can_drain rest (apply s .lapse) (by simp [apply, flying]))

end Hub.Oci.Wire
