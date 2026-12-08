import Sandbox.Authz
import Sandbox.Alloc
import Sandbox.Relation

/-!
# The daemon's state as a whole

`Authz` decides a request and records phases; `Alloc` hands out slots. This
module joins them into the one step `aos-sandboxd` takes per request and
states the invariant that ties them together: **a sandbox holds a slot
exactly while it exists and is not removed** (`Inv.held`). A live sandbox
therefore always has its project ID, user ID range, and address, and a
removed one never keeps another sandbox out of a slot.

A request that creates a sandbox, directly or by a fork, fails with
`exhausted` and changes nothing when no slot is free. `step_inv` proves every
request keeps the invariant, and `step_unchanged` that a failed request
changes nothing.
-/

namespace Sandbox.System

open Lifecycle Authz Alloc

/-- Everything the daemon records. -/
structure State where
  registry : Registry
  slots : Slots

/-- The sandbox a request brings into existence. -/
def creates : Command → Option Nat
  | .create id => some id
  | .operate _ (.fork child) => some child
  | _ => none

/-- The sandbox a request removes. -/
def removes : Command → Option Nat
  | .operate id .remove => some id
  | _ => none

/-- Handles one request: decide it, then allocate a slot for a new sandbox or
release a removed sandbox's slot. -/
def step (pol : Policy) (capacity : Nat) (peer : Peer) (st : State) (cmd : Command) :
    State × Response :=
  match dispatch pol peer st.registry cmd with
  | (registry, .ok) =>
    match creates cmd with
    | some id =>
      match allocate capacity st.slots id with
      | none => (st, .exhausted)
      | some (_, slots) => ({ registry, slots }, .ok)
    | none =>
      match removes cmd with
      | some id => ({ registry, slots := release st.slots id }, .ok)
      | none => ({ registry, slots := st.slots }, .ok)
  | (_, response) => (st, response)

/-- A sandbox that exists and is not removed. -/
def Live (reg : Registry) (id : Nat) : Prop :=
  ∃ rec, reg id = some rec ∧ rec.phase ≠ .removed

/-- The daemon's invariant. -/
structure Inv (capacity : Nat) (st : State) : Prop where
  /-- No two sandboxes share a slot. -/
  wf : Wf capacity st.slots
  /-- A sandbox holds a slot exactly while it is live. -/
  held : ∀ id, (∃ s, st.slots s = some id) ↔ Live st.registry id

theorem live_set_other {reg : Registry} {id j : Nat} {rec : Record} (distinct : j ≠ id) :
    Live (reg.set id rec) j ↔ Live reg j := by
  simp [Live, Registry.set, distinct]

theorem live_set_same {reg : Registry} {id : Nat} {rec : Record} :
    Live (reg.set id rec) id ↔ rec.phase ≠ .removed := by
  simp [Live, Registry.set]

/-- Allocation changes which slots only the new sandbox holds. -/
theorem held_allocate {capacity id slot j : Nat} {slots slots' : Slots}
    (h : allocate capacity slots id = some (slot, slots')) (distinct : j ≠ id) :
    (∃ s, slots' s = some j) ↔ ∃ s, slots s = some j := by
  obtain ⟨_, wasFree, now, frame⟩ := allocate_spec h
  constructor
  · rintro ⟨s, held⟩
    by_cases same : s = slot
    · rw [same, now, Option.some.injEq] at held
      exact absurd held.symm distinct
    · exact ⟨s, frame s same ▸ held⟩
  · rintro ⟨s, held⟩
    have other : s ≠ slot := fun same => by simp [same, wasFree] at held
    exact ⟨s, (frame s other).symm ▸ held⟩

/-- Release changes which slots only the removed sandbox holds. -/
theorem held_release {slots : Slots} {id j : Nat} (distinct : j ≠ id) :
    (∃ s, release slots id s = some j) ↔ ∃ s, slots s = some j := by
  have spec := (release_spec slots id).2
  exact ⟨fun ⟨s, held⟩ => ⟨s, (spec s j distinct).mp held⟩,
    fun ⟨s, held⟩ => ⟨s, (spec s j distinct).mpr held⟩⟩

variable {pol : Policy} {capacity : Nat} {peer : Peer} {st : State}

/-- A request that does not succeed changes nothing. -/
theorem step_unchanged {cmd : Command} (h : (step pol capacity peer st cmd).2 ≠ .ok) :
    (step pol capacity peer st cmd).1 = st := by
  unfold step at h ⊢
  repeat' split
  all_goals simp_all

/-- Every request keeps the daemon's invariant. -/
theorem step_inv {cmd : Command} (inv : Inv capacity st) :
    Inv capacity (step pol capacity peer st cmd).1 := by
  unfold step
  split
  · next registry decided =>
    have isOk : (dispatch pol peer st.registry cmd).2 = .ok := by rw [decided]
    have result : (dispatch pol peer st.registry cmd).1 = registry := by rw [decided]
    have ok := dispatch_ok isOk
    cases cmd with
    | create id =>
      obtain ⟨_, _, written⟩ := ok
      rw [result] at written
      subst written
      simp only [creates]
      split
      · exact inv
      · next slot slots' allocated =>
        refine ⟨allocate_wf inv.wf allocated, fun j => ?_⟩
        by_cases same : j = id
        · subst same
          exact ⟨fun _ => live_set_same.mpr (by simp),
            fun _ => ⟨slot, (allocate_spec allocated).2.2.1⟩⟩
        · rw [held_allocate allocated same, live_set_other same]
          exact inv.held j
    | operate id op =>
      obtain ⟨rec, ph, found, _, accepted, written⟩ := ok
      -- The lifecycle table accepts nothing in `removed`, and only a removal
      -- leads there.
      have wasLive : Live st.registry id :=
        ⟨rec, found, fun removed => by simp [removed, removed_final] at accepted⟩
      have staysLive : op ≠ .remove → ph ≠ .removed :=
        fun other removed => other (removed_only_by_remove (removed ▸ accepted))
      cases op with
      | fork child =>
        obtain ⟨_, free, written⟩ := written
        rw [result] at written
        subst written
        have distinct : child ≠ id := fun same => by simp [same, found] at free
        simp only [creates]
        split
        · exact inv
        · next slot slots' allocated =>
          refine ⟨allocate_wf inv.wf allocated, fun j => ?_⟩
          by_cases isChild : j = child
          · subst isChild
            exact ⟨fun _ => live_set_same.mpr (by simp),
              fun _ => ⟨slot, (allocate_spec allocated).2.2.1⟩⟩
          · rw [held_allocate allocated isChild, live_set_other isChild, inv.held j]
            by_cases isParent : j = id
            · subst isParent
              exact ⟨fun _ => live_set_same.mpr (staysLive (by simp)), fun _ => wasLive⟩
            · rw [live_set_other isParent]
      | remove =>
        simp only at written
        rw [result] at written
        subst written
        simp only [creates, removes]
        refine ⟨release_wf inv.wf id, fun j => ?_⟩
        by_cases same : j = id
        · subst same
          have gone : ph = .removed := (remove_stopped accepted).2
          exact ⟨fun ⟨s, held⟩ => absurd held ((release_spec st.slots j).1 s),
            fun live => absurd gone (live_set_same.mp live)⟩
        · rw [held_release same, live_set_other same]
          exact inv.held j
      | _ =>
        simp only at written
        rw [result] at written
        subst written
        simp only [creates, removes]
        refine ⟨inv.wf, fun j => ?_⟩
        rw [inv.held j]
        by_cases same : j = id
        · subst same
          exact ⟨fun _ => live_set_same.mpr (staysLive (by simp)), fun _ => wasLive⟩
        · rw [live_set_other same]
  · exact inv

/-- A sandbox that holds a slot keeps that same slot until it is removed. -/
theorem slot_stable {cmd : Command} {id slot : Nat}
    (held : st.slots slot = some id) (kept : removes cmd ≠ some id) :
    (step pol capacity peer st cmd).1.slots slot = some id := by
  unfold step
  repeat' split
  · exact held
  · next allocated =>
    obtain ⟨_, wasFree, _, frame⟩ := allocate_spec allocated
    have other : ∀ s, st.slots s = none → slot ≠ s :=
      fun s free same => by simp [same, free] at held
    exact (frame slot (other _ wasFree)).trans held
  · next removed isRemoval =>
    have distinct : id ≠ removed := fun same => kept (by rw [isRemoval, same])
    exact ((release_spec st.slots removed).2 slot id distinct).mpr held
  · exact held
  · exact held

/-! ## Empty state, grant changes, spontaneous events, and multi-step reachability -/

/-- The initial empty daemon state: no sandboxes and no slots held. -/
def empty : State :=
  { registry := fun _ => none, slots := fun _ => none }

/-- The empty state satisfies the invariant for every capacity. -/
theorem inv_empty (capacity : Nat) : Inv capacity empty where
  wf := ⟨fun _ _ h => by simp [empty] at h,
         fun _ _ _ h => by simp [empty] at h⟩
  held id := by simp [empty, Live]

/-- Applies a grant change to the daemon state without moving any slot. -/
def shareStep (pol : Policy) (peer : Peer) (st : State) (id : Nat) (grants : List Grant) :
    State × Response :=
  let res := Authz.share pol peer st.registry id grants
  ({ st with registry := res.1 }, res.2)

/-- A grant change keeps the daemon invariant. -/
theorem shareStep_inv {id : Nat} {grants : List Grant} (inv : Inv capacity st) :
    Inv capacity (shareStep pol peer st id grants).1 := by
  refine ⟨inv.wf, fun j => ?_⟩
  unfold shareStep
  dsimp only
  rw [inv.held j]
  by_cases h : (Authz.share pol peer st.registry id grants).2 = .ok
  · obtain ⟨rec, hrec, notRem, _, written⟩ := share_owner h
    simp only [written]
    by_cases same : j = id
    · subst same
      rw [live_set_same]
      exact ⟨fun _ => notRem, fun _ => ⟨rec, hrec, notRem⟩⟩
    · exact (live_set_other same).symm
  · rw [share_unchanged h]

/-- Spontaneous payload exit on one sandbox: moves its phase along
`Lifecycle.exit` and keeps every slot unchanged. -/
def onExit (st : State) (id : Nat) : State :=
  { st with
    registry := fun j =>
      if j = id then (st.registry j).map fun r => { r with phase := Lifecycle.exit r.phase }
      else st.registry j }

/-- A host reboot: moves every sandbox's phase along `Lifecycle.boot` and keeps
every slot unchanged. -/
def onBoot (st : State) : State :=
  { st with
    registry := fun j => (st.registry j).map fun r => { r with phase := Lifecycle.boot r.phase } }

/-- Payload exit keeps the daemon invariant (a live sandbox stays live; a
removed sandbox stays removed). -/
theorem onExit_inv (inv : Inv capacity st) (id : Nat) : Inv capacity (onExit st id) := by
  refine ⟨inv.wf, fun j => ?_⟩
  unfold onExit
  dsimp only
  rw [inv.held j]
  unfold Live
  by_cases same : j = id
  · subst same
    simp only [↓reduceIte]
    cases h : st.registry j with
    | none => simp
    | some rec =>
      simp only [Option.map_some, Option.some.injEq, exists_eq_left']
      cases rec.phase <;> simp [Lifecycle.exit]
  · simp [same]

/-- Host reboot keeps the daemon invariant. -/
theorem onBoot_inv (inv : Inv capacity st) : Inv capacity (onBoot st) := by
  refine ⟨inv.wf, fun j => ?_⟩
  unfold onBoot
  dsimp only
  rw [inv.held j]
  unfold Live
  cases h : st.registry j with
  | none => simp [h]
  | some rec =>
    simp only [h, Option.map_some, Option.some.injEq, exists_eq_left']
    cases rec.phase <;> simp [Lifecycle.boot]

/-- Any transition the daemon can undergo: a client command, a grant change, a
payload exit, or a host reboot. -/
inductive SystemStep (pol : Policy) (capacity : Nat) : State → State → Prop where
  | cmd (peer : Peer) (cmd : Command) (st : State) :
      SystemStep pol capacity st (step pol capacity peer st cmd).1
  | share (peer : Peer) (id : Nat) (grants : List Grant) (st : State) :
      SystemStep pol capacity st (shareStep pol peer st id grants).1
  | exit (id : Nat) (st : State) : SystemStep pol capacity st (onExit st id)
  | boot (st : State) : SystemStep pol capacity st (onBoot st)

/-- Every state reachable from the empty daemon state by any sequence of
requests, grant updates, exits, and reboots keeps the daemon invariant. -/
theorem star_inv {st : State} (reach : Star (SystemStep pol capacity) empty st) :
    Inv capacity st :=
  Star.invariant
    (fun _ _ inv s => by
      cases s with
      | cmd _ _ _ => exact step_inv inv
      | share _ _ _ _ => exact shareStep_inv inv
      | exit id _ => exact onExit_inv inv id
      | boot _ => exact onBoot_inv inv)
    reach (inv_empty capacity)

end Sandbox.System
