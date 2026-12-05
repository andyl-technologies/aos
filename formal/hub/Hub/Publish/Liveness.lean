import Hub.Publish.Invariant

/-!
# Registry publication: every publication ends

A publication that is not the head must not be able to stay forever in
`preparing`, `writing_pointers`, or `failed`: while it does, the pointer slot
may be held, watermarks may be pending, and the registry's index cannot be
rebuilt. This module proves that it cannot, and that ending it needs nobody
but the Hub.

`AutoStep` is the step relation restricted to what the Hub does by itself:
recovery (`expire`, `restoreDispatch`, `restoreFinish`, `release`, `retire`)
and the fate of pointer writes already sent (`land`, `lose`, `settle`). No
publisher, operator, or client takes part. `can_retire` shows that from every
reachable state, for every publication that is not the head, these steps
alone reach `retired`, with its pointers restored and the slot free.

The head is the one publication with no exit of its own. It is retired by
the commit of its successor, which is how a registry is meant to stay.

A `CanReach` theorem promises no schedule. What turns it into progress is the
recovery job running, and pointer writes in transit being settled; the latter
is the assumption `Hub.Effect` names.

## Theorems

* `AutoStep.step`: a background step is a step.
* `can_settle`: the pointer write in transit to a placement can be settled.
* `can_restore_placement`: a failed publication's pointers on one placement
  can be restored.
* `can_restore_all`: they can be restored on every listed placement.
* `failed_can_retire`: a failed publication can be retired.
* `can_retire`: every publication that is not the head can be retired by
  background steps alone.
-/

namespace Hub.Publish.Publication

variable {tm : Timing}

/-- Whether an event is taken by the Hub itself: recovery, or the fate of a
pointer write already sent. -/
def Auto : Event → Prop
  | .land _ | .lose _ | .settle _ | .expire _ _ | .restoreDispatch _ _ | .restoreFinish _ _
  | .release _ | .retire _ => True
  | _ => False

/-- One step taken by the Hub itself. -/
def AutoStep (tm : Timing) (s t : State) : Prop :=
  ∃ e, Auto e ∧ Allowed s e ∧ t = apply tm s e

/-- A background step is a step. -/
theorem AutoStep.step {s t : State} (h : AutoStep tm s t) : Step tm s t :=
  let ⟨e, _, allowed, eq⟩ := h
  ⟨e, allowed, eq⟩

/-- An allowed background event is a background step. -/
theorem AutoStep.of {s : State} (e : Event) (auto : Auto e) (allowed : Allowed s e) :
    AutoStep tm s (apply tm s e) :=
  ⟨e, auto, allowed, rfl⟩

/-- The pointer write in transit to a placement can be settled, changing no
row. -/
theorem can_settle (s : State) (p : Nat) :
    ∃ t, Star (AutoStep tm) s t ∧ t.op p = none ∧ t.phase = s.phase ∧ t.slot = s.slot ∧
      t.placements = s.placements ∧ t.wm = s.wm := by
  cases hop : s.op p with
  | none => exact ⟨s, .refl s, hop, rfl, rfl, rfl, rfl⟩
  | some o =>
    obtain ⟨v, status⟩ := o
    have settle : ∀ u : State, (∃ w, u.op p = some ⟨w, .landed⟩ ∨ u.op p = some ⟨w, .lost⟩) →
        AutoStep tm u (apply tm u (.settle p)) :=
      fun u h => .of (.settle p) trivial (by simp only [Allowed]; exact h)
    cases status with
    | flying =>
      have landed : AutoStep tm s (apply tm s (.land p)) :=
        .of (.land p) trivial (by simp only [Allowed]; exact ⟨v, hop⟩)
      refine ⟨_, .tail (.single landed) (settle _ ⟨v, .inl ?_⟩), ?_, ?_, ?_, ?_, ?_⟩ <;>
        simp [apply, hop, setOp]
    | landed =>
      refine ⟨_, .single (settle s ⟨v, .inl hop⟩), ?_, ?_, ?_, ?_, ?_⟩ <;> simp [apply, setOp]
    | lost =>
      refine ⟨_, .single (settle s ⟨v, .inr hop⟩), ?_, ?_, ?_, ?_, ?_⟩ <;> simp [apply, setOp]

/-- The pointers a failed publication overwrote on one placement can be
restored: after the run the placement's watermark is no longer pending for
it, and no other placement became pending for it. -/
theorem can_restore_placement (s : State) {id : Nat} (failed : s.phase id = some .failed)
    (p : Nat) :
    ∃ t, Star (AutoStep tm) s t ∧ t.phase = s.phase ∧ t.slot = s.slot ∧
      t.placements = s.placements ∧ (t.wm p).pending ≠ some id ∧
      ∀ q, (s.wm q).pending ≠ some id → (t.wm q).pending ≠ some id := by
  by_cases pending : (s.wm p).pending = some id
  · obtain ⟨a, run, clear, phase, slot, placements, wm⟩ := can_settle (tm := tm) s p
    have failedA : a.phase id = some .failed := by rw [phase]; exact failed
    have pendingA : (a.wm p).pending = some id := by rw [wm]; exact pending
    let b := apply tm a (.restoreDispatch id p)
    have stepB : AutoStep tm a b :=
      .of (.restoreDispatch id p) trivial (by simp only [Allowed]; exact ⟨failedA, pendingA, clear⟩)
    have opB : b.op p = some ⟨(a.wm p).restore, .flying⟩ := by simp [b, apply, setOp]
    let c := apply tm b (.land p)
    have stepC : AutoStep tm b c :=
      .of (.land p) trivial (by simp only [Allowed]; exact ⟨_, opB⟩)
    have shapeC : c = { b with
        pointer := fun q => if q = p then (a.wm p).restore else b.pointer q
        op := setOp b p (some ⟨(a.wm p).restore, .landed⟩) } := by
      simp only [c, apply, opB]
    have opC : c.op p = some ⟨(a.wm p).restore, .landed⟩ := by rw [shapeC]; simp [setOp]
    have pointerC : c.pointer p = (a.wm p).restore := by rw [shapeC]; simp
    have wmC : c.wm = a.wm := by rw [shapeC]; rfl
    have phaseC : c.phase = a.phase := by rw [shapeC]; rfl
    have slotC : c.slot = a.slot := by rw [shapeC]; rfl
    have placementsC : c.placements = a.placements := by rw [shapeC]; rfl
    let d := apply tm c (.settle p)
    have stepD : AutoStep tm c d :=
      .of (.settle p) trivial (by simp only [Allowed]; exact ⟨_, .inl opC⟩)
    have opD : d.op p = none := by simp [d, apply, setOp]
    have allowedE : Allowed d (.restoreFinish id p) := by
      simp only [Allowed]
      exact ⟨phaseC ▸ failedA, wmC ▸ pendingA, opD, wmC ▸ pointerC⟩
    let e := apply tm d (.restoreFinish id p)
    have stepE : AutoStep tm d e := .of (.restoreFinish id p) trivial allowedE
    refine ⟨e, .tail (.tail (.tail (.tail run stepB) stepC) stepD) stepE,
      phaseC.trans phase, slotC.trans slot, placementsC.trans placements, ?_, ?_⟩
    · simp [e, apply, setWm]
    · intro q other
      by_cases same : q = p
      · simp [e, apply, setWm, same]
      · have kept : (e.wm q) = s.wm q := by
          have : e.wm q = c.wm q := by simp [e, d, apply, setWm, same]
          rw [this, wmC, wm]
        rw [kept]; exact other
  · exact ⟨s, .refl s, rfl, rfl, rfl, pending, fun _ h => h⟩

/-- A failed publication's pointers can be restored on every listed
placement. -/
theorem can_restore_all {id : Nat} (l : List Nat) :
    ∀ s : State, s.phase id = some .failed →
      ∃ t, Star (AutoStep tm) s t ∧ t.phase = s.phase ∧ t.slot = s.slot ∧
        t.placements = s.placements ∧ (∀ p ∈ l, (t.wm p).pending ≠ some id) ∧
        ∀ q, (s.wm q).pending ≠ some id → (t.wm q).pending ≠ some id := by
  induction l with
  | nil => exact fun s _ => ⟨s, .refl s, rfl, rfl, rfl, by simp, fun _ h => h⟩
  | cons p rest ih =>
    intro s failed
    obtain ⟨a, runA, phaseA, slotA, placementsA, doneA, keptA⟩ := ih s failed
    obtain ⟨b, runB, phaseB, slotB, placementsB, doneB, keptB⟩ :=
      can_restore_placement (tm := tm) a (id := id) (by rw [phaseA]; exact failed) p
    refine ⟨b, runA.trans runB, phaseB.trans phaseA, slotB.trans slotA,
      placementsB.trans placementsA, ?_, fun q h => keptB q (keptA q h)⟩
    intro q member
    cases List.mem_cons.mp member with
    | inl same => exact same ▸ doneB
    | inr inRest => exact keptB q (doneA q inRest)

/-- A failed publication can be retired by the Hub alone: its pointers are
restored on every placement, the slot is released, and the row is retired. -/
theorem failed_can_retire (s : State) {id : Nat} (failed : s.phase id = some .failed) :
    CanReach (AutoStep tm) (fun t => t.phase id = some .retired) s := by
  have retire : ∀ u : State, u.phase id = some .failed → u.slot ≠ some id →
      CanReach (AutoStep tm) (fun t => t.phase id = some .retired) u :=
    fun u f free =>
      .after (.of (.retire id) trivial (by simp only [Allowed]; exact ⟨f, free⟩))
        (.now (by simp [apply, setPhase]))
  by_cases held : s.slot = some id
  · obtain ⟨a, run, phase, slot, placements, done, _⟩ :=
      can_restore_all (tm := tm) (id := id) s.placements s failed
    have failedA : a.phase id = some .failed := by rw [phase]; exact failed
    have release : AutoStep tm a (apply tm a (.release id)) :=
      .of (.release id) trivial
        (by simp only [Allowed]; exact ⟨failedA, slot.trans held, by rw [placements]; exact done⟩)
    exact .extend run (.after release (retire _ (by simpa [apply] using failedA) (by simp [apply])))
  · exact retire s failed held

/-- Every publication that is not the head can be retired by background steps
alone. A publication abandoned while preparing or while writing pointers is
failed at its deadline, its pointers are put back, and the slot is freed: no
publication blocks a registry forever. -/
theorem can_retire {s : State} {id : Nat} {phase : Phase}
    (exists_ : s.phase id = some phase) (notHead : phase ≠ .ready) :
    CanReach (AutoStep tm) (fun t => t.phase id = some .retired) s := by
  have expire : ∀ now, overdue s id now →
      CanReach (AutoStep tm) (fun t => t.phase id = some .retired) s :=
    fun now due => .after (.of (.expire id now) trivial due)
      (failed_can_retire _ (by simp [apply, Publication.failed, setPhase]))
  cases phase with
  | preparing => exact expire (s.pubs id).deadline (.inl ⟨exists_, Nat.le_refl _⟩)
  | writingPointers => exact expire s.slotExpires (.inr ⟨exists_, Nat.le_refl _⟩)
  | ready => exact absurd rfl notHead
  | failed => exact failed_can_retire s exists_
  | retired => exact .now exists_

end Hub.Publish.Publication
