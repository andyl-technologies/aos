import Hub.Oci.Wire
import Hub.Oci.Purge

/-!
# Registry deletion, joined to the registry

`Hub.Oci.Purge` specifies the deletion operation against its own picture of
the registry: a fence flag, a list of stored objects, a list of requests in
flight. `Hub.Oci.Wire` is the registry itself with its write requests. This
module runs the two on one state and proves that they agree, so that what
`Hub.Oci.Purge` proves about its picture is true of the registry.

## The joined machine

The state is the registry (`wire`) and the operation's rows (`loc`). A step
is one of two kinds.

* An **own** step is a step of the deletion operation. Its transaction
  carries the registry statements `emit` lists:

  | operation step | registry statement |
  | --- | --- |
  | `fence` | `fenceTake`: set the fence on the registry state row |
  | `commit`, `fail` | `fenceRelease`: clear it |
  | `inventory`, `cancel`, `retry` | none |

  The step commits only if the operation allows it and the registry allows
  every statement.
* A **wire** step is a step of any other party of the registry. Other parties
  never write the fence, and once the registry is deleted nothing of theirs
  is left to act except a delete request already recorded (`foreign`).

The operation's picture follows each wire step (`env`, `follow`): a request
sent is a `write`, a landing is a `land`, a lapse is a `settle`, a delete
request that removes an object is a `remove`, and the finalization of a
retiring run is a `retire`. So every step of the joined machine is one step
of `Hub.Oci.Purge` or none (`local_step`), every step is zero or one step of
the registry (`refines`), and `Agree` says the picture is exact:

* the registry's fence column names this operation exactly while the
  operation's flag is set;
* the operation's requests in flight are the registry's;
* the operation lists an object exactly where the registry stores one.

## What the join shows

* **The picture was right about writes and wrong about deletes.** The
  operation's `write` is refused under the fence, and so is the registry's
  `send`: the two agree. Its `remove` was refused under the fence too, but
  the registry lets a delete request recorded earlier land at any time. The
  operation was the side that was wrong; `Hub.Oci.Purge.Event.remove` is now
  always allowed, and `Hub.Oci.Purge.delete_keeps_listing` is why that is
  harmless.
* **`fence` needs one thing the operation does not check.** The registry
  takes the fence only while no collection run holds the lock
  (`fence_refused_iff`). `commit` and `fail` are never refused by the
  registry (`commit_allowed`, `fail_allowed`), so the fence always has an
  exit (`fence_can_release`).
* **A deleted registry holds nothing, and that is about the registry.**
  `deleted_leaves_nothing` is stated on the registry's own store and
  requests, and `deleted_stays_empty` says it stays true whatever arrives
  afterwards.
* **"Empty" comes from somewhere.** The operation's `inventory` reads its
  picture. `inventory_allowed_of_empty` restates the guard on the registry:
  fenced, nothing in flight, and no object stored on the placement. An exact
  inventory generation (`Hub.Oci.Refine.Inventory.exact_empty_means_empty`)
  supplies exactly that.

The operation is fixed to identity `op`. The start state has no deletion
requested (phase `cancelled`); `retry` requests one.

## Theorems

* `run_one`, `own_wire_one`, `own_wire_none`, `apply_own_wire`: the registry
  statements of an own step.
* `refines`, `reaches`: a step is zero or one step of the registry, and a
  run projects to a run of the registry.
* `purge_placements`, `env_allowed`, `local_step`: a step is zero or one
  step of the operation's own protocol.
* `landing_store`, `landing_fence`: what a landing does to the registry.
* `Agree.initial`, `Agree.own`, `Agree.unseen`, `Agree.wire`, `Agree.step`,
  `Agree.reach`: the picture stays exact.
* `registry_fence`, `registry_unfenced`: the registry's fence is held
  exactly while the operation is fenced.
* `registry_inv`, `reachable_present`: the registry invariant and the
  headline theorem hold in every reachable state.
* `fenced_blocks_writers`, `fenced_blocks_sends`: under the fence no
  catalog-affecting writer commits and no write request is sent.
* `deleted_leaves_nothing`, `deleted_stays_empty`: a deleted registry holds
  nothing, for good.
* `fence_refused_iff`, `commit_allowed`, `fail_allowed`,
  `inventory_allowed_of_empty`: when the registry refuses an own step.
* `fence_can_release`, `can_drain`, `can_list`, `empty_can_delete`: the
  exits.
-/

namespace Hub.Oci.Refine.Purge

open Hub.Oci

/-- The identity of the deletion operation, as the registry's fence column
records it. -/
def op : Nat := 0

/-! ## State and steps -/

/-- One registry and its deletion operation. -/
structure State where
  /-- The registry and its write requests in flight. -/
  wire : Wire.State
  /-- The operation's rows, and its picture of the registry. -/
  loc : Oci.Purge.State

/-- A registry with nothing in it and no deletion requested. -/
def State.initial (placements : List Nat) : State :=
  { wire := Wire.State.initial
    loc := { Oci.Purge.State.initial placements [] with phase := .cancelled } }

/-- A step of the deletion operation itself. -/
inductive Own where
  /-- Set the fence. -/
  | fence
  /-- Record that a placement was listed complete and empty. -/
  | inventory (placement : Nat)
  /-- Delete the registry. -/
  | commit
  /-- Abandon the attempt and release the fence. -/
  | fail
  /-- Withdraw the request before the fence. -/
  | cancel
  /-- Request the deletion again. -/
  | retry
  deriving DecidableEq, Repr

/-- The step of `Hub.Oci.Purge` an own step is. -/
def Own.event : Own → Oci.Purge.Event
  | .fence => .fence
  | .inventory placement => .inventory placement
  | .commit => .commit
  | .fail => .fail
  | .cancel => .cancel
  | .retry => .retry

/-- The registry statements an own step's transaction carries, in order. -/
def emit : Own → List Wire.Event
  | .fence => [.gc (.fenceTake op)]
  | .commit | .fail => [.gc (.fenceRelease op)]
  | .inventory _ | .cancel | .retry => []

/-- One step of the joined machine. -/
inductive Event where
  /-- A step of the deletion operation. -/
  | own (e : Own)
  /-- A step of any other party of the registry. -/
  | wire (x : Wire.Event)
  deriving DecidableEq, Repr

/-- Which registry steps other parties may take. They never write the fence,
and once the registry is deleted the only thing of theirs that can still
happen is a delete request, recorded earlier, landing. -/
def foreign (s : State) : Wire.Event → Bool
  | .gc (.fenceTake _) | .gc (.fenceRelease _) => false
  | .gc (.providerDelete _ _ _) => true
  | _ => s.loc.phase != .committed

/-- Whether run `r` of a registry is a retiring run. -/
def retiring (reg : Oci.State) (r : Nat) : Bool :=
  match reg.runs r with
  | some run => run.retire
  | none => false

/-- The step of the operation's own protocol that a wire step is, seen from
the operation: a request sent is a write, a landing a landing, a lapse a
settlement, a delete request that removes an object a removal, and the
finalization of a retiring run a retirement. Every other registry step is
invisible to the operation. -/
def env (s : State) : Wire.Event → Option Oci.Purge.Event
  | .gc (.providerDelete p d v) =>
    if s.wire.reg.store p d = some v then some (.remove p d) else none
  | .gc (.finalize r) => if retiring s.wire.reg r && !s.loc.fence then some .retire else none
  | .gc _ => none
  | .send d p => some (.write p d)
  | .land => some .land
  | .lapse => some .settle

/-- The operation's rows after a wire step taken in state `s`. -/
def follow (s : State) (x : Wire.Event) : Oci.Purge.State :=
  match env s x with
  | some e => Oci.Purge.apply s.loc e
  | none => s.loc

/-- Whether a step may happen.

* `own e`: the operation allows `e`, and the registry allows every statement
  the step carries.
* `wire x`: the registry allows `x`, and `x` is a step another party may
  take. -/
def Allowed (s : State) : Event → Prop
  | .own e => Oci.Purge.Allowed s.loc e.event ∧ (Wire.run s.wire (emit e)).isSome = true
  | .wire x => Wire.Allowed s.wire x ∧ foreign s x = true

/-- Whether a step is allowed is decidable. -/
instance (s : State) (e : Event) : Decidable (Allowed s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- What a step does. An own step changes the operation's rows and runs its
registry statements; a wire step changes the registry and the operation's
picture follows. -/
def apply (s : State) : Event → State
  | .own e =>
    { wire := (Wire.run s.wire (emit e)).getD s.wire, loc := Oci.Purge.apply s.loc e.event }
  | .wire x => { wire := Wire.apply s.wire x, loc := follow s x }

/-- One step of the joined machine. -/
def Step (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply s e

variable {s : State}

/-! ## The registry side of a step -/

/-- Running one registry statement. -/
theorem run_one (w : Wire.State) (x : Wire.Event) :
    Wire.run w [x] = if Wire.guard w x then some (Wire.apply w x) else none := by
  simp [Wire.run]

/-- An own step that carries one statement: the registry allowed it, and the
registry afterwards is the registry after that statement. -/
theorem own_wire_one {e : Own} {x : Wire.Event} (one : emit e = [x])
    (ok : Allowed s (.own e)) :
    Wire.Allowed s.wire x ∧ (apply s (.own e)).wire = Wire.apply s.wire x := by
  obtain ⟨_, ran⟩ := ok
  rw [one, run_one] at ran
  have allowed : Wire.guard s.wire x = true := by
    cases g : Wire.guard s.wire x with
    | true => rfl
    | false => simp [g] at ran
  refine ⟨allowed, ?_⟩
  simp [apply, one, run_one, allowed]

/-- An own step that carries no statement leaves the registry as it was. -/
theorem own_wire_none {e : Own} (none : emit e = []) : (apply s (.own e)).wire = s.wire := by
  simp [apply, none, Wire.run]

/-- The registry after an own step is the result of running its
statements. -/
theorem apply_own_wire {e : Own} (ok : Allowed s (.own e)) :
    Wire.run s.wire (emit e) = some (apply s (.own e)).wire := by
  obtain ⟨_, ran⟩ := ok
  cases h : Wire.run s.wire (emit e) with
  | none => simp [h] at ran
  | some w => simp [apply, h]

/-- **Every step is zero or one step of the registry.** -/
theorem refines {t : State} (step : Step s t) : Star Wire.Step s.wire t.wire := by
  obtain ⟨e, ok, rfl⟩ := step
  cases e with
  | own e => exact Wire.run_reaches _ _ _ (apply_own_wire ok)
  | wire x => exact .single ⟨x, ok.1, rfl⟩

/-- A run projects to a run of the registry. -/
theorem reaches {t : State} (run : Star Step s t) : Star Wire.Step s.wire t.wire := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih => exact ih.trans (refines step)

/-! ## The operation side of a step -/

/-- No step of the operation's protocol changes the list of placements. -/
theorem purge_placements (l : Oci.Purge.State) (e : Oci.Purge.Event) :
    (Oci.Purge.apply l e).placements = l.placements := by
  cases e <;>
    first
    | rfl
    | (simp only [Oci.Purge.apply]; split <;> rfl)

/-- The operation's picture of the registry is exact, and the operation's own
invariant holds. -/
structure Agree (s : State) : Prop where
  /-- The operation's own invariant. -/
  inv : Oci.Purge.Inv s.loc
  /-- The registry's fence column names this operation exactly while the
  operation's flag is set, and is empty otherwise. -/
  fence : s.wire.reg.fence = if s.loc.fence then some op else none
  /-- The operation's requests in flight are the registry's. -/
  flight : s.loc.inflight = s.wire.flight
  /-- The operation lists an object exactly where the registry stores one. -/
  objects : ∀ p d, (p, d) ∈ s.loc.objects ↔ (s.wire.reg.store p d).isSome = true

/-- The registry's fence is held, by this operation, exactly while the
operation is fenced. -/
theorem registry_fence (agree : Agree s) : s.wire.reg.fence = some op ↔ s.loc.phase = .fenced := by
  have phase := agree.inv.fence_phase
  rw [agree.fence]
  cases flag : s.loc.fence with
  | true => simpa [flag] using phase
  | false =>
    constructor
    · intro h
      cases h
    · intro fenced
      rw [flag] at phase
      exact absurd (phase.mpr fenced) (by decide)

/-- While the operation is not fenced the registry's fence is free. -/
theorem registry_unfenced (agree : Agree s) (open_ : s.loc.phase ≠ .fenced) :
    s.wire.reg.fence = none := by
  rw [agree.fence]
  cases flag : s.loc.fence with
  | true => exact absurd (agree.inv.fence_phase.mp flag) open_
  | false => rfl

/-- What a wire step looks like to the operation is a step its own protocol
allows. -/
theorem env_allowed (agree : Agree s) {x : Wire.Event} (ok : Wire.Allowed s.wire x)
    (other : foreign s x = true) {e : Oci.Purge.Event} (seen : env s x = some e) :
    Oci.Purge.Allowed s.loc e := by
  have alive : ∀ {y : Wire.Event}, foreign s y = (s.loc.phase != .committed) →
      foreign s y = true → s.loc.phase ≠ .committed := by
    intro y eq h
    rw [eq] at h
    simpa using h
  cases x with
  | gc g =>
    cases g with
    | providerDelete p d v =>
      simp only [env] at seen
      split at seen
      · cases seen
        rfl
      · cases seen
    | finalize r =>
      simp only [env] at seen
      split at seen
      · next retire =>
        cases seen
        simp only [Bool.and_eq_true, Bool.not_eq_true'] at retire
        have notGone := alive (y := .gc (.finalize r)) rfl other
        simp [Oci.Purge.Allowed, Oci.Purge.guard, retire.2, notGone]
      · cases seen
    | _ => cases seen
  | send d p =>
    cases seen
    simp only [Wire.Allowed, Wire.guard, Bool.and_eq_true, Option.isNone_iff_eq_none] at ok
    have notGone := alive (y := .send d p) rfl other
    have flag : s.loc.fence = false := by
      cases flag : s.loc.fence with
      | false => rfl
      | true =>
        have := agree.fence
        rw [flag, ok.2] at this
        cases this
    simp [Oci.Purge.Allowed, Oci.Purge.guard, flag, notGone]
  | land =>
    cases seen
    have flying : Wire.guard s.wire .land = true := ok
    simpa [Oci.Purge.Allowed, Oci.Purge.guard, Wire.guard, agree.flight] using flying
  | lapse =>
    cases seen
    have flying : Wire.guard s.wire .lapse = true := ok
    simpa [Oci.Purge.Allowed, Oci.Purge.guard, Wire.guard, agree.flight] using flying

/-- **Every step is zero or one step of the operation's own protocol.** An
own step is the step it names; a wire step is the step `env` assigns it, or
nothing the operation can see. -/
theorem local_step (agree : Agree s) {e : Event} (ok : Allowed s e) :
    Oci.Purge.Step s.loc (apply s e).loc ∨ (apply s e).loc = s.loc := by
  cases e with
  | own e => exact .inl ⟨e.event, ok.1, rfl⟩
  | wire x =>
    cases seen : env s x with
    | none => exact .inr (by simp [apply, follow, seen])
    | some pe =>
      exact .inl ⟨pe, env_allowed agree ok.1 ok.2 seen, by simp [apply, follow, seen]⟩

/-! ## What a landing does to the registry -/

/-- After a landing the key written holds an object, and every other key is
as it was. -/
theorem landing_store (reg : Oci.State) (p d p' d' : Nat) :
    ((Oci.apply reg (Wire.landing reg p d)).store p' d').isSome = true ↔
      (p' = p ∧ d' = d) ∨ (reg.store p' d').isSome = true := by
  unfold Wire.landing
  cases hc : reg.claims d with
  | none => by_cases here : p' = p ∧ d' = d <;> simp [Oci.apply, setObject, here]
  | some wrote =>
    simp only [Option.isSome_some, ite_true]
    rw [apply_put hc]
    by_cases here : p' = p ∧ d' = d <;> simp [setObject, here]

/-- A landing does not write the fence. -/
theorem landing_fence (reg : Oci.State) (p d : Nat) :
    (Oci.apply reg (Wire.landing reg p d)).fence = reg.fence := by
  refine fence_same ?_ ?_ <;>
    (intro op' h; unfold Wire.landing at h; split at h <;> cases h)

/-! ## The picture stays exact -/

/-- A registry with no deletion requested agrees with its operation. -/
theorem Agree.initial (placements : List Nat) : Agree (State.initial placements) where
  inv :=
    ⟨⟨(fun h => by cases h), (fun h => by cases h)⟩, (by intro p h; cases h),
      (by intro h; cases h)⟩
  fence := rfl
  flight := rfl
  objects := by
    intro p d
    constructor
    · intro h
      cases h
    · intro h
      cases h

/-- An own step keeps the picture exact. -/
theorem Agree.own (agree : Agree s) {e : Own} (ok : Allowed s (.own e)) :
    Agree (apply s (.own e)) := by
  have inv : Oci.Purge.Inv (apply s (.own e)).loc := agree.inv.step ⟨e.event, ok.1, rfl⟩
  cases e with
  | fence =>
    obtain ⟨_, wire⟩ := own_wire_one (x := .gc (.fenceTake op)) rfl ok
    refine ⟨inv, ?_, ?_, ?_⟩
    · rw [wire]; rfl
    · rw [wire]; exact agree.flight
    · rw [wire]; exact agree.objects
  | commit =>
    obtain ⟨_, wire⟩ := own_wire_one (x := .gc (.fenceRelease op)) rfl ok
    refine ⟨inv, ?_, ?_, ?_⟩
    · rw [wire]; rfl
    · rw [wire]; exact agree.flight
    · rw [wire]; exact agree.objects
  | fail =>
    obtain ⟨_, wire⟩ := own_wire_one (x := .gc (.fenceRelease op)) rfl ok
    refine ⟨inv, ?_, ?_, ?_⟩
    · rw [wire]; rfl
    · rw [wire]; exact agree.flight
    · rw [wire]; exact agree.objects
  | inventory placement =>
    refine ⟨inv, ?_, ?_, ?_⟩ <;> rw [own_wire_none rfl]
    · exact agree.fence
    · exact agree.flight
    · exact agree.objects
  | cancel =>
    refine ⟨inv, ?_, ?_, ?_⟩ <;> rw [own_wire_none rfl]
    · exact agree.fence
    · exact agree.flight
    · exact agree.objects
  | retry =>
    refine ⟨inv, ?_, ?_, ?_⟩ <;> rw [own_wire_none rfl]
    · exact agree.fence
    · exact agree.flight
    · exact agree.objects

/-- A registry step that the operation cannot see, and that is not a delete
request removing an object, keeps the picture exact. -/
theorem Agree.unseen (agree : Agree s) {g : Oci.Event} (ok : Wire.Allowed s.wire (.gc g))
    (other : foreign s (.gc g) = true) {loc : Oci.Purge.State} (inv : Oci.Purge.Inv loc)
    (fence : loc.fence = s.loc.fence) (flight : loc.inflight = s.loc.inflight)
    (objects : loc.objects = s.loc.objects)
    (miss : ∀ p d v, g = .providerDelete p d v → s.wire.reg.store p d ≠ some v) :
    Agree { wire := Wire.apply s.wire (.gc g), loc := loc } := by
  simp only [Wire.Allowed, Wire.guard, Bool.and_eq_true] at ok
  refine ⟨inv, ?_, flight.trans agree.flight, ?_⟩
  · show (Oci.apply s.wire.reg g).fence = _
    rw [fence, ← agree.fence]
    refine fence_same ?_ ?_ <;> (intro op' h; subst h; simp [foreign] at other)
  · intro p d
    show (p, d) ∈ loc.objects ↔ ((Oci.apply s.wire.reg g).store p d).isSome = true
    rw [objects, agree.objects]
    constructor
    · intro had
      rcases present_kept (e := g) had with kept | ⟨v, rfl⟩
      · exact kept
      · have same : (Oci.apply s.wire.reg (.providerDelete p d v)).store = s.wire.reg.store := by
          simp [Oci.apply, miss p d v rfl]
        rw [same]
        exact had
    · intro after
      rcases present_added (e := g) after with had | rfl | rfl
      · exact had
      · simp [Wire.direct] at ok
      · simp [Wire.direct] at ok

/-- A wire step keeps the picture exact. -/
theorem Agree.wire (agree : Agree s) {x : Wire.Event} (ok : Allowed s (.wire x)) :
    Agree (apply s (.wire x)) := by
  have inv : Oci.Purge.Inv (apply s (.wire x)).loc := by
    rcases local_step agree ok with step | same
    · exact agree.inv.step step
    · rw [same]; exact agree.inv
  obtain ⟨allowed, other⟩ := ok
  cases x with
  | gc g =>
    cases g with
    | providerDelete p d v =>
      by_cases hit : s.wire.reg.store p d = some v
      · have loc : (apply s (.wire (.gc (.providerDelete p d v)))).loc =
            Oci.Purge.apply s.loc (.remove p d) := by
          simp [apply, follow, env, hit]
        refine ⟨inv, ?_, ?_, ?_⟩
        · rw [loc]
          exact agree.fence
        · rw [loc]
          exact agree.flight
        · intro p' d'
          rw [loc]
          show (p', d') ∈ s.loc.objects.filter (fun o => o != (p, d)) ↔
            ((Oci.apply s.wire.reg (.providerDelete p d v)).store p' d').isSome = true
          have store : (Oci.apply s.wire.reg (.providerDelete p d v)).store =
              setObject s.wire.reg.store p d none := by
            simp [Oci.apply, hit]
          rw [store, List.mem_filter, agree.objects]
          by_cases here : p' = p ∧ d' = d
          · obtain ⟨rfl, rfl⟩ := here
            simp [setObject]
          · have ne : (p', d') ≠ (p, d) := fun eq => here (Prod.mk.inj eq)
            simp [setObject, here, ne]
      · have loc : (apply s (.wire (.gc (.providerDelete p d v)))).loc = s.loc := by
          simp [apply, follow, env, hit]
        rw [loc] at inv
        have := Agree.unseen agree allowed other inv rfl rfl rfl
          (fun p' d' v' eq => by cases eq; exact hit)
        simpa [apply, follow, env, hit] using this
    | finalize r =>
      cases retire : (retiring s.wire.reg r && !s.loc.fence) with
      | true =>
        have loc : (apply s (.wire (.gc (.finalize r)))).loc = Oci.Purge.apply s.loc .retire := by
          simp [apply, follow, env, retire]
        rw [loc] at inv
        have := Agree.unseen agree allowed other inv rfl rfl rfl
          (fun p' d' v' eq => by cases eq)
        simpa [apply, follow, env, retire] using this
      | false =>
        have loc : (apply s (.wire (.gc (.finalize r)))).loc = s.loc := by
          simp [apply, follow, env, retire]
        rw [loc] at inv
        have := Agree.unseen agree allowed other inv rfl rfl rfl
          (fun p' d' v' eq => by cases eq)
        simpa [apply, follow, env, retire] using this
    | _ =>
      exact Agree.unseen agree allowed other agree.inv rfl rfl rfl
        (fun p' d' v' eq => by cases eq)
  | send d p =>
    refine ⟨inv, agree.fence, ?_, agree.objects⟩
    show s.loc.inflight ++ [(p, d)] = s.wire.flight ++ [(p, d)]
    rw [agree.flight]
  | land =>
    cases flying : s.wire.flight with
    | nil => simp [Wire.Allowed, Wire.guard, flying] at allowed
    | cons request rest =>
      obtain ⟨p, d⟩ := request
      have mine : s.loc.inflight = (p, d) :: rest := agree.flight.trans flying
      have eq : apply s (.wire .land) =
          { wire := { reg := Oci.apply s.wire.reg (Wire.landing s.wire.reg p d), flight := rest }
            loc := { s.loc with objects := (p, d) :: s.loc.objects, inflight := rest } } := by
        simp [apply, follow, env, Oci.Purge.apply, Wire.apply, flying, mine]
      rw [eq] at inv ⊢
      refine ⟨inv, ?_, rfl, ?_⟩
      · show (Oci.apply s.wire.reg (Wire.landing s.wire.reg p d)).fence = _
        rw [landing_fence]
        exact agree.fence
      · intro p' d'
        show (p', d') ∈ (p, d) :: s.loc.objects ↔
          ((Oci.apply s.wire.reg (Wire.landing s.wire.reg p d)).store p' d').isSome = true
        rw [landing_store, List.mem_cons, agree.objects, Prod.mk.injEq]
  | lapse =>
    refine ⟨inv, agree.fence, ?_, agree.objects⟩
    show s.loc.inflight.tail = s.wire.flight.tail
    rw [agree.flight]

/-- Every step keeps the picture exact. -/
theorem Agree.step {t : State} (agree : Agree s) (step : Step s t) : Agree t := by
  obtain ⟨e, ok, rfl⟩ := step
  cases e with
  | own e => exact agree.own ok
  | wire x => exact agree.wire ok

/-- The picture is exact in every state reachable from one where it is. -/
theorem Agree.reach {t : State} (run : Star Step s t) (agree : Agree s) : Agree t :=
  Star.invariant (inv := Agree) (fun _ _ a st => a.step st) run agree

/-! ## The registry's theorems hold here -/

/-- The registry invariant holds in every state reachable from one whose
registry satisfies it. -/
theorem registry_inv {t : State} (run : Star Step s t) (inv : Oci.Inv s.wire.reg) :
    Oci.Inv t.wire.reg :=
  Wire.Inv.wire (reaches run) inv

/-- **Nothing reachable is deleted,** with the deletion operation running:
in every state reached from the empty registry, a catalogued digest
reachable from a root is active and its object is on every placement the
catalog records. -/
theorem reachable_present {placements : List Nat} {t : State}
    (run : Star Step (State.initial placements) t) {d : Nat} {row : Blob}
    (reach : Reachable t.wire.reg d) (hb : t.wire.reg.blobs d = some row) :
    row.lifecycle = .active ∧ ∀ p ∈ row.placed, (t.wire.reg.store p d).isSome = true :=
  Wire.reachable_present (reaches run) reach hb

/-! ## Safety -/

/-- **Under the fence no catalog-affecting writer commits.** While the
operation is fenced, the registry refuses every claim, catalog insert, new
root, and policy change. -/
theorem fenced_blocks_writers (agree : Agree s) (fenced : s.loc.phase = .fenced) {e : Oci.Event}
    (isWriter : e.writer = true) : ¬ Oci.Allowed s.wire.reg e := by
  intro ok
  have free := (writer_checks_and_bumps isWriter ok).2.1
  rw [(registry_fence agree).mpr fenced] at free
  cases free

/-- Under the fence no write request is sent. -/
theorem fenced_blocks_sends (agree : Agree s) (fenced : s.loc.phase = .fenced) (d p : Nat) :
    ¬ Wire.Allowed s.wire (.send d p) :=
  Wire.fenced_sends_nothing ((registry_fence agree).mpr fenced) d p

/-- **A deleted registry leaves nothing behind.** After the deletion commits,
no request to the registry is in flight and no placement of the registry
stores an object under any digest. -/
theorem deleted_leaves_nothing (agree : Agree s) (deleted : s.loc.phase = .committed) :
    s.wire.flight = [] ∧ ∀ p ∈ s.loc.placements, ∀ d, s.wire.reg.store p d = none := by
  obtain ⟨settled, empty⟩ := Oci.Purge.deleted_leaves_nothing agree.inv deleted
  refine ⟨agree.flight.symm.trans settled, fun p hp d => ?_⟩
  cases stored : s.wire.reg.store p d with
  | none => rfl
  | some w =>
    have listed := (agree.objects p d).mpr (by simp [stored])
    exact absurd rfl (empty p hp (p, d) listed)

/-- **And it stays that way.** Whatever happens after the deletion commits,
the registry stays deleted, nothing is in flight, and its placements stay
empty: the only step left to any party is a delete request landing late. -/
theorem deleted_stays_empty (agree : Agree s) (deleted : s.loc.phase = .committed) {t : State}
    (run : Star Step s t) :
    t.loc.phase = .committed ∧ t.wire.flight = [] ∧
      ∀ p ∈ s.loc.placements, ∀ d, t.wire.reg.store p d = none := by
  have kept : Agree t ∧ t.loc.phase = .committed ∧ t.loc.placements = s.loc.placements := by
    refine Star.invariant
      (inv := fun u => Agree u ∧ u.loc.phase = .committed ∧ u.loc.placements = s.loc.placements)
      ?_ run ⟨agree, deleted, rfl⟩
    rintro u v ⟨a, gone, places⟩ step
    refine ⟨a.step step, ?_, ?_⟩
    · obtain ⟨e, ok, rfl⟩ := step
      rcases local_step a ok with moved | same
      · exact (Oci.Purge.committed_final a.inv gone moved).2.1
      · rw [same]; exact gone
    · obtain ⟨e, ok, rfl⟩ := step
      rcases local_step a ok with ⟨pe, _, eq⟩ | same
      · rw [eq, purge_placements]; exact places
      · rw [same]; exact places
  obtain ⟨a, gone, places⟩ := kept
  obtain ⟨settled, empty⟩ := deleted_leaves_nothing a gone
  exact ⟨gone, settled, fun p hp d => empty p (by rw [places]; exact hp) d⟩

/-! ## When the registry refuses an own step -/

/-- **`fence` is refused by the registry only while a run holds the lock.**
When the operation allows `fence`, the joined step commits exactly when no
collection run is applying. -/
theorem fence_refused_iff (agree : Agree s) (ok : Oci.Purge.Allowed s.loc .fence) :
    Allowed s (.own .fence) ↔ s.wire.reg.lock = none := by
  have pending : s.loc.phase = .pending := by simpa [Oci.Purge.Allowed, Oci.Purge.guard] using ok
  have unfenced := registry_unfenced agree (by rw [pending]; intro h; cases h)
  constructor
  · intro joined
    obtain ⟨allowed, _⟩ := own_wire_one (x := .gc (.fenceTake op)) rfl joined
    simp only [Wire.Allowed, Wire.guard, Oci.guard, Bool.and_eq_true, State.unlocked_iff] at allowed
    exact allowed.1.1
  · intro free
    refine ⟨ok, ?_⟩
    simp [emit, run_one, Wire.guard, Oci.guard, Wire.direct, State.unlocked, free, unfenced]

/-- `commit` is never refused by the registry: when the operation allows it,
the fence is this operation's to release. -/
theorem commit_allowed (agree : Agree s) (ok : Oci.Purge.Allowed s.loc .commit) :
    Allowed s (.own .commit) := by
  have fenced : s.loc.phase = .fenced := by
    simp only [Oci.Purge.Allowed, Oci.Purge.guard, Bool.and_eq_true, beq_iff_eq] at ok
    exact ok.1.1.1
  refine ⟨ok, ?_⟩
  simp [emit, run_one, Wire.guard, Oci.guard, Wire.direct, (registry_fence agree).mpr fenced]

/-- `fail` is never refused by the registry. -/
theorem fail_allowed (agree : Agree s) (ok : Oci.Purge.Allowed s.loc .fail) :
    Allowed s (.own .fail) := by
  have fenced : s.loc.phase = .fenced := by simpa [Oci.Purge.Allowed, Oci.Purge.guard] using ok
  refine ⟨ok, ?_⟩
  simp [emit, run_one, Wire.guard, Oci.guard, Wire.direct, (registry_fence agree).mpr fenced]

/-- **What `inventory` needs, said of the registry.** The operation may
record a placement as listed empty when it is fenced, no write request to
the registry is in flight, and the registry stores no object on that
placement. An exact inventory generation supplies the last fact. -/
theorem inventory_allowed_of_empty (agree : Agree s) (fenced : s.loc.phase = .fenced)
    (settled : s.wire.flight = []) {p : Nat} (empty : ∀ d, s.wire.reg.store p d = none) :
    Allowed s (.own (.inventory p)) := by
  refine ⟨?_, rfl⟩
  have none : Oci.Purge.emptyAt s.loc p = true := by
    simp only [Oci.Purge.emptyAt, List.all_eq_true, bne_iff_ne, ne_eq]
    rintro ⟨p', d⟩ listed rfl
    have stored := (agree.objects p' d).mp listed
    rw [empty d] at stored
    cases stored
  simp [Own.event, Oci.Purge.Allowed, Oci.Purge.guard, fenced, agree.flight, settled, none]

/-! ## Exits -/

/-- **The fence can always be released.** A fenced operation can be failed
with no other condition, and that frees the registry's fence. -/
theorem fence_can_release (agree : Agree s) (fenced : s.loc.phase = .fenced) :
    CanReach Step (fun t => t.wire.reg.fence = none ∧ t.loc.phase = .failed) s := by
  have ok := fail_allowed agree (by simp [Oci.Purge.Allowed, Oci.Purge.guard, fenced])
  refine CanReach.after ⟨.own .fail, ok, rfl⟩ (CanReach.now ⟨?_, rfl⟩)
  rw [(own_wire_one (x := .gc (.fenceRelease op)) rfl ok).2]
  rfl

/-- Under the fence every request in flight can be settled: each lapses in
turn, and the registry and the operation are otherwise as they were. -/
theorem can_drain :
    ∀ (n : Nat) (s : State), Agree s → s.loc.phase = .fenced → s.wire.flight.length = n →
      ∃ t, Star Step s t ∧ Agree t ∧ t.loc.phase = .fenced ∧ t.wire.flight = [] ∧
        t.wire.reg = s.wire.reg ∧ t.loc.retired = s.loc.retired ∧
        t.loc.placements = s.loc.placements
  | 0, s, agree, fenced, len =>
    ⟨s, .refl s, agree, fenced, List.length_eq_zero_iff.mp len, rfl, rfl, rfl⟩
  | n + 1, s, agree, fenced, len => by
    have flying : s.wire.flight ≠ [] := by
      intro none
      rw [none] at len
      cases len
    have ok : Allowed s (.wire .lapse) :=
      ⟨by simp [Wire.Allowed, Wire.guard, flying], by simp [foreign, fenced]⟩
    have shorter : (apply s (.wire .lapse)).wire.flight.length = n := by
      show s.wire.flight.tail.length = n
      rw [List.length_tail, len]
      rfl
    obtain ⟨t, run, a, f, settled, reg, retired, places⟩ :=
      can_drain n (apply s (.wire .lapse)) (agree.wire ok) fenced shorter
    exact ⟨t, Star.head ⟨.wire .lapse, ok, rfl⟩ run, a, f, settled, reg, retired, places⟩

/-- Under the fence, with nothing in flight, every placement of a list that
stores nothing can be listed empty. -/
theorem can_list :
    ∀ (todo : List Nat) (s : State), Agree s → s.loc.phase = .fenced → s.wire.flight = [] →
      (∀ p ∈ todo, ∀ d, s.wire.reg.store p d = none) →
      ∃ t, Star Step s t ∧ Agree t ∧ t.loc.phase = .fenced ∧ t.wire = s.wire ∧
        t.loc.retired = s.loc.retired ∧ t.loc.placements = s.loc.placements ∧
        (∀ p ∈ todo, p ∈ t.loc.listedEmpty) ∧ ∀ p ∈ s.loc.listedEmpty, p ∈ t.loc.listedEmpty
  | [], s, agree, fenced, _, _ =>
    ⟨s, .refl s, agree, fenced, rfl, rfl, rfl, (by intro p h; cases h), fun _ h => h⟩
  | p :: rest, s, agree, fenced, settled, empty => by
    have ok := inventory_allowed_of_empty agree fenced settled (empty p List.mem_cons_self)
    have same : (apply s (.own (.inventory p))).wire = s.wire := own_wire_none rfl
    obtain ⟨t, run, a, f, wire, retired, places, listed, kept⟩ :=
      can_list rest (apply s (.own (.inventory p))) (agree.own ok) fenced
        (by rw [same]; exact settled)
        (fun q hq d => by rw [same]; exact empty q (List.mem_cons_of_mem _ hq) d)
    refine ⟨t, Star.head ⟨.own (.inventory p), ok, rfl⟩ run, a, f, wire.trans same, retired,
      places, ?_, fun q hq => kept q (List.mem_cons_of_mem _ hq)⟩
    intro q hq
    rcases List.mem_cons.mp hq with rfl | later
    · exact kept q List.mem_cons_self
    · exact listed q later

/-- **An empty, retired registry can be deleted.** From a pending operation
on a registry whose retire run completed, whose lock is free, and whose
placements store nothing, some continuation commits the deletion: take the
fence, let every request in flight lapse, list every placement, commit. -/
theorem empty_can_delete (agree : Agree s) (pending : s.loc.phase = .pending)
    (retired : s.loc.retired = true) (free : s.wire.reg.lock = none)
    (empty : ∀ p ∈ s.loc.placements, ∀ d, s.wire.reg.store p d = none) :
    CanReach Step (fun t => t.loc.phase = .committed) s := by
  -- Take the fence.
  have ok1 : Allowed s (.own .fence) :=
    (fence_refused_iff agree (by simp [Oci.Purge.Allowed, Oci.Purge.guard, pending])).mpr free
  have wire1 := (own_wire_one (x := .gc (.fenceTake op)) rfl ok1).2
  have reg1 : (apply s (.own .fence)).wire.reg.store = s.wire.reg.store := by rw [wire1]; rfl
  -- Let every request in flight lapse.
  obtain ⟨u, run2, agree2, fenced2, settled2, reg2, retired2, places2⟩ :=
    can_drain _ (apply s (.own .fence)) (agree.own ok1) rfl rfl
  -- List every placement.
  obtain ⟨t, run3, agree3, fenced3, wire3, retired3, places3, listed3, _⟩ :=
    can_list s.loc.placements u agree2 fenced2 settled2
      (fun p hp d => by rw [reg2, reg1]; exact empty p hp d)
  -- Commit.
  have every : ∀ p ∈ t.loc.placements, p ∈ t.loc.listedEmpty := by
    rw [places3, places2]
    exact listed3
  have done : t.loc.retired = true := (retired3.trans retired2).trans retired
  have settled : t.loc.inflight = [] := by rw [agree3.flight, wire3]; exact settled2
  have ok4 : Allowed t (.own .commit) :=
    commit_allowed agree3 (by
      simp only [Oci.Purge.Allowed, Oci.Purge.guard, fenced3, done, settled, beq_self_eq_true,
        List.isEmpty_nil, Bool.and_self, Bool.true_and, List.all_eq_true, List.contains_iff_mem]
      exact every)
  exact ⟨apply t (.own .commit),
    ((Star.single ⟨.own .fence, ok1, rfl⟩).trans (run2.trans run3)).tail ⟨.own .commit, ok4, rfl⟩,
    rfl⟩

end Hub.Oci.Refine.Purge
