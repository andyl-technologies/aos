import Hub.Oci.Wire
import Hub.Oci.Inventory

/-!
# Provider inventory, joined to the registry

`Hub.Oci.Inventory` specifies the build of one inventory generation against
its own picture of the placement: a list of objects and a mutation epoch
that every object writer advances. This module runs the build on the
registry itself (`Hub.Oci.Wire`) and finds that the picture is wrong in one
respect that matters, fixes the rule that depended on it, and proves the
fixed rule.

## The joined machine

The state is the registry (`wire`), the placement being listed, and the
build's rows (`loc`). A step is one of two kinds.

* An **own** step is a step of a builder: `begin_`, `append`, `complete`. It
  carries no registry statement (`emit`), so it leaves the registry exactly
  as it was (`own_stutters`). Its guards are those of `Hub.Oci.Inventory`,
  and the epoch they compare is the registry's (`Agree.epoch`,
  `build_compares_registry_epoch`).
* A **wire** step is a step of any other party of the registry, without
  restriction (`foreign`). The build's picture follows it (`follow`): the
  epoch column is the registry's, and an object that lands on the placement
  joins the listing.

## What the join shows

`Hub.Oci.Inventory.Event.mutate` assumes that whoever stores an object
advances the mutation epoch in the same step. In the registry that is false.
The epoch is advanced by the transaction that takes the materialization
claim. The object lands later, when the provider stores it, and the provider
advances nothing; a delete request lands the same way. So a generation can
begin after the claim, list the placement while it is still empty, seal at
an epoch that is still current, and be followed by the landing. It is then
complete, current, and empty, for a placement that holds an object.
`unsettled_begin_seals_incomplete` is that run, under the purge fence, where
registry deletion would read the generation and delete a registry that
still stores an object.

The fix is on the build's side, because nothing can make a provider advance
a database counter:

* **A generation begun under the purge fence begins with nothing in
  flight.** `begin_` is refused while a deletion holds the fence and a write
  request is unsettled. The builder waits for each request to land or to
  pass its deadline.
* **Only such a generation is exact.** `Exact` says the generation's epoch is
  the registry's and the fence is held. Taking the fence advances the epoch,
  so an exact generation was begun under the fence that is held now, and the
  fence has been held ever since. Under the fence no request is sent
  (`Hub.Oci.Wire.fenced_sends_nothing`), and none was in flight at the
  start, so nothing has landed since the build began.

`exact_generation_complete` is the result: an exact, sealed generation lists
every object the placement holds. It may also list an object that a delete
request has since removed. That direction is harmless, and it cannot be
excluded: a delete request recorded earlier lands whenever it lands.
`exact_empty_means_empty` is what registry deletion uses.

A generation that is not exact (built with no fence held) is still useful
for finding untracked objects, because the repair step checks every digest
again when it records its delete request (`Hub.Oci.Preserve.Inv.repair`). It
must not be read as proof that a placement is empty.

The token fence of `Hub.Oci.Inventory` is unchanged and still holds
(`superseded_refused`).

## Theorems

* `own_stutters`, `refines`, `reaches`: a builder's step leaves the registry
  alone, every step is zero or one step of the registry, and a run projects
  to a run of the registry.
* `local_step`: a builder's step is a step of `Hub.Oci.Inventory`.
* `wire_epoch_mono`, `landing_quiet`, `landing_fence`, `objects_grow`: what a
  wire step does to the epoch, the fence, and the listing.
* `exact_back`: a state is exact after a wire step only if it was exact
  before and the step was a registry step with nothing in flight.
* `Agree.initial`, `Agree.own`, `Agree.wire`, `Agree.step`, `Agree.reach`:
  the invariant.
* `registry_inv`, `reachable_present`: the registry invariant and the
  headline theorem hold in every reachable state.
* `exact_generation_complete`, `exact_empty_means_empty`: an exact sealed
  generation misses no object.
* `superseded_refused`: a builder that was taken over is refused.
* `begin_allowed_iff`, `append_allowed_iff`, `complete_allowed_iff`,
  `build_compares_registry_epoch`: when a builder's step commits.
* `unsettled_begin_seals_incomplete`, `settled_begin_refuses`: why a
  generation under the fence begins with nothing in flight.
* `can_drain`, `can_finish`, `can_build`, `can_build_exact`: a sealed,
  current generation can always be built, and an exact one whenever the
  fence is held.
-/

namespace Hub.Oci.Refine.Inventory

open Hub.Oci

/-! ## State and steps -/

/-- One registry, one of its placements, and the inventory build of that
placement. -/
structure State where
  /-- The registry and its write requests in flight. -/
  wire : Wire.State
  /-- The placement being listed. -/
  placement : Nat
  /-- The build's rows, and its picture of the placement. -/
  loc : Oci.Inventory.State

/-- An empty registry and a placement with no generation. -/
def State.initial (placement : Nat) : State :=
  { wire := Wire.State.initial, placement, loc := Oci.Inventory.State.initial [] }

/-- A step of a builder. -/
inductive Own where
  /-- A replica takes the lease and starts a new generation. -/
  | begin_ (replica : Nat)
  /-- A replica appends the next object of the listing. -/
  | append (replica : Nat)
  /-- A replica that has listed everything seals the generation. -/
  | complete (replica : Nat)
  deriving DecidableEq, Repr

/-- The step of `Hub.Oci.Inventory` a builder's step is. -/
def Own.event : Own → Oci.Inventory.Event
  | .begin_ replica => .begin_ replica
  | .append replica => .append replica
  | .complete replica => .complete replica

/-- Whether a builder's step starts a generation. -/
def Own.starts : Own → Bool
  | .begin_ _ => true
  | .append _ | .complete _ => false

/-- The registry statements a builder's step carries: none. The build reads
the registry and writes only its own rows. -/
def emit : Own → List Wire.Event :=
  fun _ => []

/-- One step of the joined machine. -/
inductive Event where
  /-- A step of a builder. -/
  | own (e : Own)
  /-- A step of any other party of the registry. -/
  | wire (x : Wire.Event)
  deriving DecidableEq, Repr

/-- Which registry steps other parties may take: all of them. The build owns
no row of the registry. -/
def foreign : Wire.Event → Bool :=
  fun _ => true

/-- The digest that lands on this placement in a wire step, if one does. -/
def landed (s : State) : Wire.Event → Option Nat
  | .land =>
    match s.wire.flight.head? with
    | some (p, d) => if p = s.placement then some d else none
    | none => none
  | _ => none

/-- The build's rows after a wire step taken in state `s`: the epoch column
is the registry's, and an object that landed on the placement is in the
listing. The listing never shrinks: an object a delete request removed is
still listed, which errs on the side of "not empty". -/
def follow (s : State) (x : Wire.Event) : Oci.Inventory.State :=
  { s.loc with
    epoch := (Wire.apply s.wire x).reg.epoch
    objects :=
      match landed s x with
      | some d => d :: s.loc.objects
      | none => s.loc.objects }

/-- Whether a step may happen.

* `own e`: `Hub.Oci.Inventory` allows it; and a step that starts a
  generation while a deletion holds the purge fence requires that no write
  request is in flight.
* `wire x`: the registry allows it. -/
def Allowed (s : State) : Event → Prop
  | .own e =>
    Oci.Inventory.Allowed s.loc e.event ∧
      (e.starts = true → s.wire.reg.fence.isSome = true → s.wire.flight = [])
  | .wire x => Wire.Allowed s.wire x

/-- Whether a step is allowed is decidable. -/
instance (s : State) (e : Event) : Decidable (Allowed s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- What a step does. -/
def apply (s : State) : Event → State
  | .own e => { s with loc := Oci.Inventory.apply true s.loc e.event }
  | .wire x => { s with wire := Wire.apply s.wire x, loc := follow s x }

/-- One step of the joined machine. -/
def Step (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply s e

variable {s : State}

/-! ## Refinement -/

/-- A builder's step leaves the registry and its requests exactly as they
were. -/
theorem own_stutters (e : Own) : (apply s (.own e)).wire = s.wire :=
  rfl

/-- **Every step is zero or one step of the registry.** -/
theorem refines {t : State} (step : Step s t) : Star Wire.Step s.wire t.wire := by
  obtain ⟨e, ok, rfl⟩ := step
  cases e with
  | own e => exact .refl _
  | wire x => exact .single ⟨x, ok, rfl⟩

/-- A run projects to a run of the registry. -/
theorem reaches {t : State} (run : Star Step s t) : Star Wire.Step s.wire t.wire := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih => exact ih.trans (refines step)

/-- A builder's step is a step of `Hub.Oci.Inventory` on the build's rows. -/
theorem local_step {e : Own} (ok : Allowed s (.own e)) :
    Oci.Inventory.Step true s.loc (apply s (.own e)).loc :=
  ⟨e.event, ok.1, rfl⟩

/-! ## What a wire step does -/

/-- The registry's epoch never goes back in a wire step. -/
theorem wire_epoch_mono {w : Wire.State} {x : Wire.Event} (ok : Wire.Allowed w x) :
    w.reg.epoch ≤ (Wire.apply w x).reg.epoch := by
  cases x with
  | gc g =>
    simp only [Wire.Allowed, Wire.guard, Bool.and_eq_true] at ok
    exact epoch_mono ok.1
  | send d p => exact Nat.le_refl _
  | land =>
    simp only [Wire.apply]
    split
    · exact epoch_mono (Wire.landing_allowed _ _ _)
    · exact Nat.le_refl _
  | lapse => exact Nat.le_refl _

/-- A landing does not advance the epoch. This is the fact
`Hub.Oci.Inventory.Event.mutate` gets wrong. -/
theorem landing_quiet (reg : Oci.State) (p d : Nat) : (Wire.landing reg p d).bumps = false := by
  unfold Wire.landing
  split <;> rfl

/-- A landing does not write the fence. -/
theorem landing_fence (reg : Oci.State) (p d : Nat) :
    (Oci.apply reg (Wire.landing reg p d)).fence = reg.fence := by
  refine fence_same ?_ ?_ <;>
    (intro op h; unfold Wire.landing at h; split at h <;> cases h)

/-- The listing only grows in a wire step. -/
theorem objects_grow (x : Wire.Event) {d : Nat} (listed : d ∈ s.loc.objects) :
    d ∈ (follow s x).objects := by
  show d ∈ (match landed s x with
    | some d' => d' :: s.loc.objects
    | none => s.loc.objects)
  split
  · exact List.mem_cons_of_mem _ listed
  · exact listed

/-! ## The invariant -/

/-- A generation is exact when its epoch is the registry's and a deletion
holds the purge fence. Taking the fence advances the epoch, so the
generation was begun under the fence that is held now. -/
def Exact (s : State) : Prop :=
  s.loc.generation.epoch = s.wire.reg.epoch ∧ s.wire.reg.fence.isSome = true

/-- Whether a generation is exact is decidable. -/
instance (s : State) : Decidable (Exact s) := by
  unfold Exact; infer_instance

/-- What every reachable state of the joined build satisfies. -/
structure Agree (s : State) : Prop where
  /-- The epoch the build compares is the registry's mutation epoch. -/
  epoch : s.loc.epoch = s.wire.reg.epoch
  /-- Every token a replica holds was issued. -/
  issued : ∀ r t, s.loc.granted r = some t → t < s.loc.nextToken
  /-- The generation began at or before the current epoch. -/
  not_ahead : s.loc.generation.epoch ≤ s.loc.epoch
  /-- Every object the registry stores on the placement is in the listing. -/
  listed : ∀ d, (s.wire.reg.store s.placement d).isSome = true → d ∈ s.loc.objects
  /-- While the generation is exact, no write request is in flight. -/
  quiet : Exact s → s.wire.flight = []
  /-- While the generation is exact, the current holder has appended every
  object before its cursor. -/
  progress : Exact s → ∀ r, Oci.Inventory.holds s.loc r = true →
    ∀ (i d : Nat), i < s.loc.cursor r → s.loc.objects[i]? = some d → d ∈ s.loc.generation.pages
  /-- An exact, sealed generation has every object of the listing. -/
  complete : Exact s → s.loc.generation.sealed = true →
    ∀ d ∈ s.loc.objects, d ∈ s.loc.generation.pages

/-- An empty registry and a placement with no generation satisfy the
invariant. -/
theorem Agree.initial (placement : Nat) : Agree (State.initial placement) where
  epoch := rfl
  issued := by intro r t h; cases h
  not_ahead := Nat.le_refl _
  listed := by intro d h; cases h
  quiet := fun _ => rfl
  progress := by intro _ r h; cases h
  complete := by intro _ h; cases h

/-- A builder's step preserves the invariant. -/
theorem Agree.own (agree : Agree s) {e : Own} (ok : Allowed s (.own e)) :
    Agree (apply s (.own e)) := by
  obtain ⟨allowed, settled⟩ := ok
  cases e with
  | begin_ replica =>
    refine ⟨agree.epoch, ?_, Nat.le_refl _, agree.listed, fun exact => settled rfl exact.2, ?_,
      (by intro _ h; cases h)⟩
    · intro r t h
      show t < s.loc.nextToken + 1
      by_cases same : r = replica
      · have : (some s.loc.nextToken : Option Nat) = some t := by
          simpa [apply, Own.event, Oci.Inventory.apply, same] using h
        cases this
        exact Nat.lt_succ_self _
      · have old : s.loc.granted r = some t := by
          simpa [apply, Own.event, Oci.Inventory.apply, same] using h
        exact Nat.lt_succ_of_lt (agree.issued r t old)
    · intro _ r held i d before
      by_cases same : r = replica
      · have : (apply s (.own (.begin_ replica))).loc.cursor r = 0 := by
          simp [apply, Own.event, Oci.Inventory.apply, same]
        omega
      · -- Another replica's token was issued earlier, so it is not the new one.
        exfalso
        obtain ⟨t, mine, current⟩ := Oci.Inventory.holds_iff.mp held
        have old : s.loc.granted r = some t := by
          simpa [apply, Own.event, Oci.Inventory.apply, same] using mine
        have fresh : (some s.loc.nextToken : Option Nat) = some t := by
          simpa [apply, Own.event, Oci.Inventory.apply] using current
        cases fresh
        exact Nat.lt_irrefl _ (agree.issued r _ old)
  | append replica =>
    simp only [Own.event, Oci.Inventory.Allowed, Oci.Inventory.guard, Bool.and_eq_true,
      beq_iff_eq, decide_eq_true_eq, Bool.not_eq_true'] at allowed
    obtain ⟨⟨⟨held, _⟩, open_⟩, more⟩ := allowed
    obtain ⟨d0, next⟩ : ∃ d0, s.loc.objects[s.loc.cursor replica]? = some d0 :=
      ⟨_, List.getElem?_eq_getElem more⟩
    have eq : apply s (.own (.append replica)) =
        { s with
          loc :=
            { s.loc with
              cursor := fun r => if r = replica then s.loc.cursor replica + 1 else s.loc.cursor r
              generation :=
                { s.loc.generation with pages := s.loc.generation.pages ++ [d0] } } } := by
      simp only [apply, Own.event, Oci.Inventory.apply, next]
    rw [eq]
    refine ⟨agree.epoch, agree.issued, agree.not_ahead, agree.listed, agree.quiet, ?_, ?_⟩
    · intro exact r heldR i d before found
      refine List.mem_append.mpr ?_
      by_cases same : r = replica
      · subst same
        have before' : i < s.loc.cursor r + 1 := by simpa using before
        by_cases last : i = s.loc.cursor r
        · subst last
          exact .inr (List.mem_singleton.mpr (Option.some.inj (found.symm.trans next)))
        · exact .inl (agree.progress exact r held i d (by omega) found)
      · have before' : i < s.loc.cursor r := by simpa [same] using before
        exact .inl (agree.progress exact r heldR i d before' found)
    · intro _ sealed
      exact absurd sealed (by simp [open_])
  | complete replica =>
    simp only [Own.event, Oci.Inventory.Allowed, Oci.Inventory.guard, Bool.and_eq_true,
      beq_iff_eq, Bool.not_eq_true'] at allowed
    obtain ⟨⟨⟨held, _⟩, _⟩, done⟩ := allowed
    refine ⟨agree.epoch, agree.issued, agree.not_ahead, agree.listed, agree.quiet,
      agree.progress, ?_⟩
    intro exact _ d (hd : d ∈ s.loc.objects)
    obtain ⟨i, bound, at_⟩ := List.mem_iff_getElem.mp hd
    exact agree.progress exact replica held i d (by omega)
      (at_ ▸ List.getElem?_eq_getElem bound)

/-- **A state is exact after a wire step only if it was exact before, and
the step was a registry step.** The epoch did not move, so nothing took the
fence in the step; the fence is held afterwards, so nothing released it;
and with the fence held and nothing in flight, no request was sent, landed,
or lapsed. -/
theorem exact_back (agree : Agree s) {x : Wire.Event} (ok : Wire.Allowed s.wire x)
    (exact : Exact (apply s (.wire x))) : Exact s ∧ ∃ g, x = .gc g := by
  have behind := agree.not_ahead
  have same := agree.epoch
  cases x with
  | gc g =>
    simp only [Wire.Allowed, Wire.guard, Bool.and_eq_true] at ok
    obtain ⟨current, fenced⟩ := exact
    have current' : s.loc.generation.epoch = (Oci.apply s.wire.reg g).epoch := current
    have fenced' : (Oci.apply s.wire.reg g).fence.isSome = true := fenced
    cases loud : g.bumps with
    | true =>
      rw [epoch_bump loud ok.1] at current'
      omega
    | false =>
      rw [epoch_same loud] at current'
      refine ⟨⟨current', ?_⟩, g, rfl⟩
      by_cases released : ∃ op, g = .fenceRelease op
      · obtain ⟨op, rfl⟩ := released
        cases fenced'
      · rw [← fence_same (s := s.wire.reg) (e := g)
          (fun op h => by subst h; cases loud) (fun op h => released ⟨op, h⟩)]
        exact fenced'
  | send d p =>
    simp only [Wire.Allowed, Wire.guard, Bool.and_eq_true, Option.isNone_iff_eq_none] at ok
    have fenced : s.wire.reg.fence.isSome = true := exact.2
    rw [ok.2] at fenced
    cases fenced
  | land =>
    exfalso
    cases flying : s.wire.flight with
    | nil => simp [Wire.Allowed, Wire.guard, flying] at ok
    | cons request rest =>
      obtain ⟨p, d⟩ := request
      have reg : (apply s (.wire .land)).wire.reg =
          Oci.apply s.wire.reg (Wire.landing s.wire.reg p d) := by
        simp [apply, Wire.apply, flying]
      obtain ⟨current, fenced⟩ := exact
      have current' : s.loc.generation.epoch = (apply s (.wire .land)).wire.reg.epoch := current
      rw [reg, epoch_same (landing_quiet _ _ _)] at current'
      rw [reg, landing_fence] at fenced
      have settled := agree.quiet ⟨current', fenced⟩
      rw [flying] at settled
      cases settled
  | lapse =>
    exfalso
    have settled := agree.quiet exact
    simp [Wire.Allowed, Wire.guard, settled] at ok

/-- A wire step preserves the invariant. -/
theorem Agree.wire (agree : Agree s) {x : Wire.Event} (ok : Allowed s (.wire x)) :
    Agree (apply s (.wire x)) := by
  have allowed : Wire.Allowed s.wire x := ok
  refine ⟨rfl, agree.issued, ?_, ?_, ?_, ?_, ?_⟩
  · show s.loc.generation.epoch ≤ (Wire.apply s.wire x).reg.epoch
    have := agree.not_ahead
    have := agree.epoch
    have := wire_epoch_mono allowed
    omega
  · intro d present
    cases before : s.wire.reg.store s.placement d with
    | some w => exact objects_grow x (agree.listed d (by simp [before]))
    | none =>
      obtain ⟨rfl, head⟩ := Wire.landed_from_flight allowed before present
      show d ∈ (follow s .land).objects
      simp [follow, landed, head]
  · intro exact
    obtain ⟨before, g, rfl⟩ := exact_back agree allowed exact
    exact agree.quiet before
  · intro exact
    obtain ⟨before, g, rfl⟩ := exact_back agree allowed exact
    exact agree.progress before
  · intro exact
    obtain ⟨before, g, rfl⟩ := exact_back agree allowed exact
    exact agree.complete before

/-- Every step preserves the invariant. -/
theorem Agree.step {t : State} (agree : Agree s) (step : Step s t) : Agree t := by
  obtain ⟨e, ok, rfl⟩ := step
  cases e with
  | own e => exact agree.own ok
  | wire x => exact agree.wire ok

/-- The invariant holds in every state reachable from one that satisfies
it. -/
theorem Agree.reach {t : State} (run : Star Step s t) (agree : Agree s) : Agree t :=
  Star.invariant (inv := Agree) (fun _ _ a st => a.step st) run agree

/-! ## The registry's theorems hold here -/

/-- The registry invariant holds in every state reachable from one whose
registry satisfies it. -/
theorem registry_inv {t : State} (run : Star Step s t) (inv : Oci.Inv s.wire.reg) :
    Oci.Inv t.wire.reg :=
  Wire.Inv.wire (reaches run) inv

/-- **Nothing reachable is deleted,** with an inventory build running: in
every state reached from the empty registry, a catalogued digest reachable
from a root is active and its object is on every placement the catalog
records. -/
theorem reachable_present {placement : Nat} {t : State}
    (run : Star Step (State.initial placement) t) {d : Nat} {row : Blob}
    (reach : Reachable t.wire.reg d) (hb : t.wire.reg.blobs d = some row) :
    row.lifecycle = .active ∧ ∀ p ∈ row.placed, (t.wire.reg.store p d).isSome = true :=
  Wire.reachable_present (reaches run) reach hb

/-! ## Safety -/

/-- **An exact, sealed generation misses nothing.** Every object the
registry stores on the placement is one of its rows. -/
theorem exact_generation_complete (agree : Agree s) (exact : Exact s)
    (sealed : s.loc.generation.sealed = true) {d : Nat}
    (stored : (s.wire.reg.store s.placement d).isSome = true) : d ∈ s.loc.generation.pages :=
  agree.complete exact sealed d (agree.listed d stored)

/-- **Empty means empty.** An exact, sealed generation with no rows means the
registry stores no object on the placement. This is the fact registry
deletion reads. -/
theorem exact_empty_means_empty (agree : Agree s) (exact : Exact s)
    (sealed : s.loc.generation.sealed = true) (empty : s.loc.generation.pages = []) (d : Nat) :
    s.wire.reg.store s.placement d = none := by
  cases stored : s.wire.reg.store s.placement d with
  | none => rfl
  | some w =>
    have listed := exact_generation_complete agree exact sealed (d := d) (by simp [stored])
    rw [empty] at listed
    cases listed

/-- **A superseded holder is fenced.** After another replica takes the lease,
the earlier holder's append and seal are refused, however long it stalled. -/
theorem superseded_refused (agree : Agree s) {old new : Nat} (other : old ≠ new) :
    ¬ Allowed (apply s (.own (.begin_ new))) (.own (.append old)) ∧
      ¬ Allowed (apply s (.own (.begin_ new))) (.own (.complete old)) := by
  have fenced : Oci.Inventory.holds (Oci.Inventory.apply true s.loc (.begin_ new)) old = false := by
    cases held : Oci.Inventory.holds (Oci.Inventory.apply true s.loc (.begin_ new)) old with
    | false => rfl
    | true =>
      exfalso
      obtain ⟨t, mine, current⟩ := Oci.Inventory.holds_iff.mp held
      have was : s.loc.granted old = some t := by
        simpa [Oci.Inventory.apply, other] using mine
      have fresh : (some s.loc.nextToken : Option Nat) = some t := by
        simpa [Oci.Inventory.apply] using current
      cases fresh
      exact Nat.lt_irrefl _ (agree.issued old _ was)
  constructor
  · intro h
    have g : Oci.Inventory.guard (Oci.Inventory.apply true s.loc (.begin_ new)) (.append old) =
        true := h.1
    simp [Oci.Inventory.guard, fenced] at g
  · intro h
    have g : Oci.Inventory.guard (Oci.Inventory.apply true s.loc (.begin_ new)) (.complete old) =
        true := h.1
    simp [Oci.Inventory.guard, fenced] at g

/-! ## When a builder's step commits -/

/-- `begin_` is refused only while a deletion holds the fence and a write
request is in flight. -/
theorem begin_allowed_iff (replica : Nat) :
    Allowed s (.own (.begin_ replica)) ↔
      (s.wire.reg.fence.isSome = true → s.wire.flight = []) :=
  ⟨fun ok => ok.2 rfl, fun settled => ⟨rfl, fun _ => settled⟩⟩

/-- `append` commits exactly when `Hub.Oci.Inventory` allows it: the registry
adds no condition. -/
theorem append_allowed_iff (replica : Nat) :
    Allowed s (.own (.append replica)) ↔ Oci.Inventory.Allowed s.loc (.append replica) :=
  ⟨fun ok => ok.1, fun ok => ⟨ok, fun starts => by cases starts⟩⟩

/-- `complete` commits exactly when `Hub.Oci.Inventory` allows it. -/
theorem complete_allowed_iff (replica : Nat) :
    Allowed s (.own (.complete replica)) ↔ Oci.Inventory.Allowed s.loc (.complete replica) :=
  ⟨fun ok => ok.1, fun ok => ⟨ok, fun starts => by cases starts⟩⟩

/-- An append or a seal commits only at the registry's own mutation epoch:
the epoch the build compares is the column every catalog-affecting writer
advances. -/
theorem build_compares_registry_epoch (agree : Agree s) {e : Own} (continues : e.starts = false)
    (ok : Allowed s (.own e)) : s.loc.generation.epoch = s.wire.reg.epoch := by
  rw [← agree.epoch]
  obtain ⟨allowed, _⟩ := ok
  cases e with
  | begin_ replica => cases continues
  | append replica =>
    simp only [Own.event, Oci.Inventory.Allowed, Oci.Inventory.guard, Bool.and_eq_true,
      beq_iff_eq] at allowed
    exact allowed.1.1.2
  | complete replica =>
    simp only [Own.event, Oci.Inventory.Allowed, Oci.Inventory.guard, Bool.and_eq_true,
      beq_iff_eq] at allowed
    exact allowed.1.1.2

/-! ## Why a generation under the fence begins with nothing in flight -/

/-- The joined machine without the rule: a generation may begin at any
time. -/
def LaxStep (s t : State) : Prop :=
  Step s t ∨ ∃ replica, t = apply s (.own (.begin_ replica))

/-- A pusher claims digest 7 and sends its object to placement 0; then a
deletion takes the purge fence while the request is still in flight. -/
def raced : State :=
  apply (apply (apply (State.initial 0) (.wire (.gc (.claim 7)))) (.wire (.send 7 0)))
    (.wire (.gc (.fenceTake 1)))

/-- Replica 1 begins a generation at once, lists the placement, which is
empty, and seals. Then the request lands. -/
def stale : State :=
  apply (apply (apply raced (.own (.begin_ 1))) (.own (.complete 1))) (.wire .land)

/-- **Without the rule, a sealed, current generation under the fence is
empty while the placement holds an object.** Every step is one the registry
and `Hub.Oci.Inventory` allow, except that the generation began with a
request in flight. Registry deletion reading this generation would delete a
registry that still stores digest 7. -/
theorem unsettled_begin_seals_incomplete :
    Star LaxStep (State.initial 0) stale ∧ stale.loc.generation.sealed = true ∧
      stale.loc.generation.epoch = stale.wire.reg.epoch ∧ stale.wire.reg.fence = some 1 ∧
      stale.loc.generation.pages = [] ∧ (stale.wire.reg.store 0 7).isSome = true := by
  refine ⟨?_, by decide, by decide, by decide, by decide, by decide⟩
  have first : Star LaxStep (State.initial 0) raced :=
    ((Star.single (.inl ⟨.wire (.gc (.claim 7)), by decide, rfl⟩)).tail
      (.inl ⟨.wire (.send 7 0), by decide, rfl⟩)).tail
      (.inl ⟨.wire (.gc (.fenceTake 1)), by decide, rfl⟩)
  exact ((first.tail (.inr ⟨1, rfl⟩)).tail (.inl ⟨.own (.complete 1), by decide, rfl⟩)).tail
    (.inl ⟨.wire .land, by decide, rfl⟩)

/-- The protocol on the same schedule refuses to begin while the request is
in flight, and allows it once the request has landed, when the listing
shows the object. -/
theorem settled_begin_refuses :
    ¬ Allowed raced (.own (.begin_ 1)) ∧
      Allowed (apply raced (.wire .land)) (.own (.begin_ 1)) ∧
      (apply raced (.wire .land)).loc.objects = [7] := by
  decide

/-! ## Exits -/

/-- Every request in flight can be settled: each lapses in turn, and the
registry is as it was. -/
theorem can_drain :
    ∀ (n : Nat) (s : State), Agree s → s.wire.flight.length = n →
      ∃ t, Star Step s t ∧ Agree t ∧ t.wire.flight = [] ∧ t.wire.reg = s.wire.reg ∧
        t.placement = s.placement
  | 0, s, agree, len => ⟨s, .refl s, agree, List.length_eq_zero_iff.mp len, rfl, rfl⟩
  | n + 1, s, agree, len => by
    have flying : s.wire.flight ≠ [] := by
      intro none
      rw [none] at len
      cases len
    have ok : Allowed s (.wire .lapse) := by
      show Wire.guard s.wire .lapse = true
      simp [Wire.guard, flying]
    have shorter : (apply s (.wire .lapse)).wire.flight.length = n := by
      show s.wire.flight.tail.length = n
      rw [List.length_tail, len]
      rfl
    obtain ⟨t, run, a, settled, reg, place⟩ :=
      can_drain n (apply s (.wire .lapse)) (agree.wire ok) shorter
    exact ⟨t, Star.head ⟨.wire .lapse, ok, rfl⟩ run, a, settled, reg, place⟩

/-- The holder appends the rest of the listing and seals, with the registry
untouched. -/
theorem can_finish (r : Nat) :
    ∀ (left : Nat) (s : State), Oci.Inventory.holds s.loc r = true →
      s.loc.generation.epoch = s.loc.epoch → s.loc.generation.sealed = false →
      s.loc.cursor r + left = s.loc.objects.length →
      ∃ t, Star Step s t ∧ t.loc.generation.sealed = true ∧
        t.loc.generation.epoch = t.loc.epoch ∧ t.wire = s.wire := by
  intro left
  induction left with
  | zero =>
    intro s held current open_ done
    have ok : Allowed s (.own (.complete r)) :=
      (complete_allowed_iff r).mpr
        (by simp [Oci.Inventory.Allowed, Oci.Inventory.guard, held, current, open_]; omega)
    exact ⟨apply s (.own (.complete r)), .single ⟨.own (.complete r), ok, rfl⟩, rfl, current, rfl⟩
  | succ n ih =>
    intro s held current open_ more
    have bound : s.loc.cursor r < s.loc.objects.length := by omega
    obtain ⟨d0, next⟩ : ∃ d0, s.loc.objects[s.loc.cursor r]? = some d0 :=
      ⟨_, List.getElem?_eq_getElem bound⟩
    have ok : Allowed s (.own (.append r)) :=
      (append_allowed_iff r).mpr
        (by simp [Oci.Inventory.Allowed, Oci.Inventory.guard, held, current, open_, bound])
    have eq : apply s (.own (.append r)) =
        { s with
          loc :=
            { s.loc with
              cursor := fun x => if x = r then s.loc.cursor r + 1 else s.loc.cursor x
              generation :=
                { s.loc.generation with pages := s.loc.generation.pages ++ [d0] } } } := by
      simp only [apply, Own.event, Oci.Inventory.apply, next]
    obtain ⟨t, run, sealed, current', wire⟩ :=
      ih (apply s (.own (.append r))) (by rw [eq]; exact held) (by rw [eq]; exact current)
        (by rw [eq]; exact open_) (by rw [eq]; simp; omega)
    exact ⟨t, Star.head ⟨.own (.append r), ok, rfl⟩ run, sealed, current', wire⟩

/-- **A sealed, current generation can always be built.** From any state,
whoever holds the lease and whatever was half built, some continuation lets
the requests in flight lapse, has a replica take the lease, list the
placement, and seal, with the registry as it was. -/
theorem can_build (agree : Agree s) (r : Nat) :
    CanReach Step
      (fun t => Agree t ∧ t.loc.generation.sealed = true ∧
        t.loc.generation.epoch = t.wire.reg.epoch ∧ t.wire.reg = s.wire.reg) s := by
  obtain ⟨u, drained, agreeU, settled, reg, _⟩ := can_drain _ s agree rfl
  have ok : Allowed u (.own (.begin_ r)) := (begin_allowed_iff r).mpr fun _ => settled
  obtain ⟨t, built, sealed, current, wire⟩ :=
    can_finish r u.loc.objects.length (apply u (.own (.begin_ r)))
      (by simp [apply, Own.event, Oci.Inventory.apply, Oci.Inventory.holds]) rfl rfl
      (by simp [apply, Own.event, Oci.Inventory.apply])
  have run : Star Step u t := Star.head ⟨.own (.begin_ r), ok, rfl⟩ built
  have agreeT := Agree.reach run agreeU
  refine ⟨t, drained.trans run, agreeT, sealed, ?_, ?_⟩
  · rw [current, agreeT.epoch]
  · rw [wire]
    exact reg

/-- **An exact generation can be built whenever the fence is held.** Under
the purge fence, some continuation produces a sealed generation that is
exact, so registry deletion is never left waiting for a listing it could
trust. -/
theorem can_build_exact (agree : Agree s) (fenced : s.wire.reg.fence.isSome = true) (r : Nat) :
    CanReach Step
      (fun t => Agree t ∧ Exact t ∧ t.loc.generation.sealed = true ∧ t.wire.reg = s.wire.reg)
      s := by
  obtain ⟨t, run, agreeT, sealed, current, reg⟩ := can_build agree r
  exact ⟨t, run, agreeT, ⟨current, by rw [reg]; exact fenced⟩, sealed, reg⟩

end Hub.Oci.Refine.Inventory
