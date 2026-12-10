import Hub.Publish.Liveness

/-!
# Registry publication: the head can always be replaced

`Hub.Publish.Liveness` shows that every publication other than the head ends
without help. The head is the one row that is retired only by its successor,
so a registry is healthy only while a successor can still be committed. This
module proves that it always can: from every reachable state of a registry
with at least one placement, whatever was abandoned or failed before, there
is a run that creates a new publication, declares and uploads any list of
objects, writes its pointers to every placement, and commits it. The commit
retires the previous head.

## The run

1. **Free the pointer slot.** If a publication holds the slot it is writing
   pointers or failed (`Inv.slot_phase`). The recovery job fails it at its
   deadline, restores the pointers it overwrote, releases the slot, and
   retires it (`can_retire`). These background steps never move the head,
   never create a publication, and never hand the slot to anyone else
   (`AutoStep.keeps`), so afterwards the slot is free (`can_free_slot`).
2. **Create** a publication under an unused identifier against the current
   head, requiring every placement of the registry.
3. **Declare** each object and **record it present** on each required
   placement (`can_declare`, `can_present`).
4. **Open the pointer phase.** The slot is free, the parent is the head, and
   the publication is complete. No watermark is pending and no pointer write
   is in transit, because both exist only for the slot's holder.
5. **Advance each placement** (`can_install`, `can_install_all`): mark the
   watermark pending, send the pointers, let them land, settle the write, and
   record them verified. A placement listed twice is advanced once.
6. **Commit.** The publication becomes the head and the previous head is
   retired in the same step.

## What is needed

* **An unused identifier.** `Bounded` says the registry has a bound above
  which no publication identifier is used. It holds initially and every step
  keeps it (`Bounded.step`), so it holds in every reachable state. An
  implementer gets it from a generation counter on the registry's state row.
* **At least one placement.** A publication must require a non-empty set of
  the registry's placements; a registry with none can publish nothing. The
  placement list never changes (`placements_fixed`).

The theorems promise that a run exists, not that it is scheduled. What makes
it happen is the recovery job running and pointer writes in transit being
settled, as for `can_retire`.

## Theorems

* `Bounded.initial`, `Bounded.step`, `Bounded.reach`: some publication
  identifier is unused in every reachable state.
* `placements_fixed`, `placements_never_change`: no step changes the
  registry's placement list.
* `AutoStep.keeps`, `auto_run_keeps`: background steps leave the head and the
  placements alone, create no publication, and leave the slot free or with
  the holder it had.
* `auto_run_is_run`: a run of background steps is a run.
* `can_free_slot`: the pointer slot can always be freed by background steps,
  retiring the publication that held it.
* `Kept.refl`, `Kept.trans`: doing nothing changes nothing, and unchanged rows
  stay unchanged across two runs.
* `can_declare`: a preparing publication can declare any list of objects.
* `can_present`: a preparing publication can record any list of declared
  objects present on required placements.
* `idle_of_free_slot`: while the slot is free no watermark is pending and no
  pointer write is in transit.
* `can_install`: the slot's holder can install its pointers on one required
  placement.
* `can_install_all`: it can install them on every listed placement.
* `can_commit_successor`: from every state that satisfies the invariant, with
  an unused identifier and a placement, a new publication carrying any list
  of objects can be committed; it becomes the head, the previous head and the
  previous holder of the slot are retired, and every placement serves it.
* `reachable_can_commit_successor`: the same from every state reachable from
  a new registry with at least one placement.
* `head_can_be_replaced`: the head can always be retired by a successor.
* `abandoned_pointer_phase_does_not_block`: a publication abandoned while
  writing pointers does not prevent the next commit.
* `failed_predecessor_does_not_block`: a failed publication that still holds
  the slot does not prevent the next commit.
-/

namespace Hub.Publish.Publication

variable {tm : Timing}

/-! ## An unused identifier -/

/-- Some bound lies above every publication identifier in use. -/
def Bounded (s : State) : Prop :=
  ∃ bound, ∀ id, bound ≤ id → s.phase id = none

/-- A registry with no publication uses no identifier. -/
theorem Bounded.initial (placements : List Nat) : Bounded (State.initial placements) :=
  ⟨0, fun _ _ => rfl⟩

/-- Every step leaves some identifier unused: a step gives a state to at most
the publication it names and the head. -/
theorem Bounded.step {s t : State} (bounded : Bounded s) (step : Step tm s t) : Bounded t := by
  obtain ⟨bound, free⟩ := bounded
  obtain ⟨e, _, rfl⟩ := step
  cases e with
  | create id parent required now =>
    refine ⟨max bound (id + 1), fun j le => ?_⟩
    have := free j (by omega)
    simp only [apply, setPhase]
    grind
  | openPointers id now =>
    refine ⟨max bound (id + 1), fun j le => ?_⟩
    have := free j (by omega)
    simp only [apply, setPhase]
    grind
  | commit id token =>
    refine ⟨max bound (id + 1 + s.head.getD 0 + 1), fun j le => ?_⟩
    have := free j (by omega)
    simp only [apply]
    split
    · exact this
    · cases head : s.head with
      | none => simp only [head, Option.getD_none] at le; grind
      | some h => simp only [head, Option.getD_some] at le; grind
  | abort id token =>
    refine ⟨max bound (id + 1), fun j le => ?_⟩
    have := free j (by omega)
    simp only [apply, failed, setPhase]
    grind
  | expire id now =>
    refine ⟨max bound (id + 1), fun j le => ?_⟩
    have := free j (by omega)
    simp only [apply, failed, setPhase]
    grind
  | retire id =>
    refine ⟨max bound (id + 1), fun j le => ?_⟩
    have := free j (by omega)
    simp only [apply, setPhase]
    grind
  | land p =>
    refine ⟨bound, fun j le => ?_⟩
    simp only [apply]
    split <;> exact free j le
  | lose p =>
    refine ⟨bound, fun j le => ?_⟩
    simp only [apply]
    split <;> exact free j le
  | declare | present | renew | beginAdvance | dispatch | settle | finalize | restoreDispatch
  | restoreFinish | release => exact ⟨bound, fun j le => free j le⟩

/-- Some identifier is unused in every state reachable from one where some
identifier is unused. -/
theorem Bounded.reach {s t : State} (run : Star (Step tm) s t) (bounded : Bounded s) :
    Bounded t := by
  induction run with
  | refl => exact bounded
  | tail _ step ih => exact ih.step step

/-! ## The placement list is fixed -/

/-- No step changes the registry's placement list. -/
theorem placements_fixed (s : State) (e : Event) :
    (apply tm s e).placements = s.placements := by
  cases e <;> simp only [apply, failed] <;> (try split) <;> rfl

/-- The placement list is the same in every reachable state. -/
theorem placements_never_change {s t : State} (run : Star (Step tm) s t) :
    t.placements = s.placements := by
  induction run with
  | refl => rfl
  | tail _ step ih =>
    obtain ⟨e, _, rfl⟩ := step
    rw [placements_fixed, ih]

/-! ## Freeing the slot -/

/-- A background step leaves the head and the placements alone, creates no
publication, and leaves the slot free or with the holder it had. -/
theorem AutoStep.keeps {s t : State} (step : AutoStep tm s t) :
    t.head = s.head ∧ t.placements = s.placements ∧ (∀ j, s.phase j = none → t.phase j = none) ∧
      (t.slot = none ∨ t.slot = s.slot) := by
  obtain ⟨e, auto, allowed, rfl⟩ := step
  cases e <;> simp only [Auto] at auto <;> simp only [Allowed, overdue] at allowed <;>
    simp only [apply, failed] <;> (try split) <;> grind [setPhase]

/-- A run of background steps leaves the head and the placements alone,
creates no publication, and leaves the slot free or with the holder it
had. -/
theorem auto_run_keeps {s t : State} (run : Star (AutoStep tm) s t) :
    t.head = s.head ∧ t.placements = s.placements ∧ (∀ j, s.phase j = none → t.phase j = none) ∧
      (t.slot = none ∨ t.slot = s.slot) := by
  induction run with
  | refl => exact ⟨rfl, rfl, fun _ h => h, .inr rfl⟩
  | tail _ step ih =>
    obtain ⟨head, placements, fresh, slot⟩ := ih
    obtain ⟨head', placements', fresh', slot'⟩ := step.keeps
    refine ⟨head'.trans head, placements'.trans placements, fun j h => fresh' j (fresh j h), ?_⟩
    grind

/-- A run of background steps is a run. -/
theorem auto_run_is_run {s t : State} (run : Star (AutoStep tm) s t) : Star (Step tm) s t := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih => exact .tail ih step.step

/-- The pointer slot can always be freed by background steps alone. The
publication that held it ends retired, the head and the placements are
untouched, and no publication is created. -/
theorem can_free_slot {s : State} (inv : Inv s) :
    ∃ t, Star (AutoStep tm) s t ∧ t.slot = none ∧ t.head = s.head ∧
      t.placements = s.placements ∧ (∀ j, s.phase j = none → t.phase j = none) ∧
      ∀ x, s.slot = some x → t.phase x = some .retired := by
  cases held : s.slot with
  | none => exact ⟨s, .refl s, held, rfl, rfl, fun _ h => h, by simp⟩
  | some x =>
    have phase := inv.slot_phase x held
    have exit : CanReach (AutoStep tm) (fun t => t.phase x = some .retired) s := by
      rcases phase with writing | failed
      · exact can_retire writing (by simp)
      · exact can_retire failed (by simp)
    obtain ⟨t, run, retired⟩ := exit
    obtain ⟨head, placements, fresh, slot⟩ := auto_run_keeps run
    have invT : Inv t := inv.reach (auto_run_is_run run)
    refine ⟨t, run, ?_, head, placements, fresh, ?_⟩
    · rcases slot with free | same
      · exact free
      · rw [held] at same
        have := invT.slot_phase x same
        grind
    · intro y hy
      cases hy
      exact retired

/-! ## Declaring and uploading -/

/-- What a publisher's declarations for publication `n` leave unchanged: the
state of every publication, the registry's state row, every watermark and
pointer write, and the parent and required placements of `n`. -/
structure Kept (n : Nat) (s t : State) : Prop where
  /-- No publication changed state. -/
  phase : t.phase = s.phase
  /-- The head did not move. -/
  head : t.head = s.head
  /-- The slot is with whoever had it. -/
  slot : t.slot = s.slot
  /-- The placement list is the same. -/
  placements : t.placements = s.placements
  /-- No watermark changed. -/
  wm : t.wm = s.wm
  /-- No pointer write was sent or settled. -/
  op : t.op = s.op
  /-- The publication's parent is the same. -/
  parent : (t.pubs n).parent = (s.pubs n).parent
  /-- The publication's required placements are the same. -/
  required : (t.pubs n).required = (s.pubs n).required

/-- Nothing is unchanged by doing nothing. -/
theorem Kept.refl (n : Nat) (s : State) : Kept n s s :=
  ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩

/-- Rows unchanged across two runs are unchanged across both. -/
theorem Kept.trans {n : Nat} {s t u : State} (first : Kept n s t) (second : Kept n t u) :
    Kept n s u :=
  ⟨second.phase.trans first.phase, second.head.trans first.head, second.slot.trans first.slot,
    second.placements.trans first.placements, second.wm.trans first.wm,
    second.op.trans first.op, second.parent.trans first.parent,
    second.required.trans first.required⟩

/-- A preparing publication can declare any list of objects. Afterwards it
declares those objects and the ones it declared before, and nothing else
changed. -/
theorem can_declare {n : Nat} (objects : List Nat) :
    ∀ s : State, s.phase n = some .preparing →
      ∃ t, Star (Step tm) s t ∧ Kept n s t ∧ (t.pubs n).present = (s.pubs n).present ∧
        ∀ o, o ∈ (t.pubs n).objects ↔ o ∈ objects ∨ o ∈ (s.pubs n).objects := by
  induction objects with
  | nil => exact fun s _ => ⟨s, .refl s, .refl n s, rfl, by simp⟩
  | cons o rest ih =>
    intro s preparing
    let u := apply tm s (.declare n o)
    have step : Step tm s u := ⟨.declare n o, by simp only [Allowed]; exact preparing, rfl⟩
    have row : u.pubs n = { s.pubs n with objects := o :: (s.pubs n).objects } := by
      simp [u, apply, setPub]
    have kept : Kept n s u := ⟨rfl, rfl, rfl, rfl, rfl, rfl, by rw [row], by rw [row]⟩
    obtain ⟨t, run, keptT, present, declared⟩ := ih u preparing
    refine ⟨t, .head step run, kept.trans keptT, by rw [present, row], fun x => ?_⟩
    rw [declared x, row]
    simp only [List.mem_cons]
    grind

/-- A preparing publication can record any list of declared objects present
on required placements. Afterwards every listed pair is recorded, every pair
recorded before still is, the declarations are the same, and nothing else
changed. -/
theorem can_present {n : Nat} (pairs : List (Nat × Nat)) :
    ∀ s : State, s.phase n = some .preparing →
      (∀ x ∈ pairs, x.1 ∈ (s.pubs n).required ∧ x.2 ∈ (s.pubs n).objects) →
      ∃ t, Star (Step tm) s t ∧ Kept n s t ∧ (t.pubs n).objects = (s.pubs n).objects ∧
        (∀ x ∈ pairs, x ∈ (t.pubs n).present) ∧
        ∀ x ∈ (s.pubs n).present, x ∈ (t.pubs n).present := by
  induction pairs with
  | nil => exact fun s _ _ => ⟨s, .refl s, .refl n s, rfl, by simp, fun _ h => h⟩
  | cons x rest ih =>
    intro s preparing declared
    obtain ⟨p, o⟩ := x
    have here := declared (p, o) List.mem_cons_self
    let u := apply tm s (.present n p o)
    have step : Step tm s u :=
      ⟨.present n p o, by simp only [Allowed]; exact ⟨preparing, here.1, here.2⟩, rfl⟩
    have row : u.pubs n = { s.pubs n with present := (p, o) :: (s.pubs n).present } := by
      simp [u, apply, setPub]
    have kept : Kept n s u := ⟨rfl, rfl, rfl, rfl, rfl, rfl, by rw [row], by rw [row]⟩
    have declaredU : ∀ y ∈ rest, y.1 ∈ (u.pubs n).required ∧ y.2 ∈ (u.pubs n).objects := by
      intro y member
      rw [row]
      exact declared y (List.mem_cons_of_mem _ member)
    obtain ⟨t, run, keptT, objects, done, before⟩ := ih u preparing declaredU
    refine ⟨t, .head step run, kept.trans keptT, by rw [objects, row], ?_, ?_⟩
    · intro y member
      rcases List.mem_cons.mp member with rfl | inRest
      · exact before _ (by rw [row]; exact List.mem_cons_self)
      · exact done y inRest
    · intro y member
      exact before y (by rw [row]; exact List.mem_cons_of_mem _ member)

/-! ## Writing pointers -/

/-- No watermark is pending and no pointer write is in transit. -/
def Idle (s : State) : Prop :=
  ∀ q, (s.wm q).pending = none ∧ s.op q = none

/-- While the slot is free no watermark is pending and no pointer write is in
transit: both exist only for the slot's holder. -/
theorem idle_of_free_slot {s : State} (inv : Inv s) (free : s.slot = none) : Idle s := by
  intro q
  have pending : (s.wm q).pending = none := by
    cases h : (s.wm q).pending with
    | none => rfl
    | some id =>
      have := (inv.pending_slot q id h).1
      rw [free] at this
      cases this
  refine ⟨pending, ?_⟩
  cases h : s.op q with
  | none => rfl
  | some o => exact absurd pending (inv.op_pending q o h)

/-- The slot's holder can install its pointers on one required placement when
nothing is in progress: it marks the watermark pending, sends the pointers,
they land, the write is settled, and they are recorded verified. Afterwards
nothing is in progress again, and every placement that named the publication
still does. -/
theorem can_install {s : State} {n token p : Nat} (held : holds s n token) (idle : Idle s)
    (required : p ∈ (s.pubs n).required) (placed : p ∈ s.placements) :
    ∃ t, Star (Step tm) s t ∧ holds t n token ∧ Idle t ∧ t.phase = s.phase ∧
      t.head = s.head ∧ t.placements = s.placements ∧ t.pubs = s.pubs ∧
      (t.wm p).mutable = some n ∧
      ∀ q, (s.wm q).mutable = some n → (t.wm q).mutable = some n := by
  by_cases done : (s.wm p).mutable = some n
  · exact ⟨s, .refl s, held, idle, rfl, rfl, rfl, rfl, done, fun _ h => h⟩
  · obtain ⟨slot, epoch, phase⟩ := held
    let a := apply tm s (.beginAdvance n token p)
    have stepA : Step tm s a :=
      ⟨.beginAdvance n token p,
        by simp only [Allowed]; exact ⟨⟨slot, epoch, phase⟩, required, placed, (idle p).1, done⟩,
        rfl⟩
    have shapeA : a = { s with wm := setWm s p ⟨none, some n, (s.wm p).mutable⟩ } := rfl
    have heldA : holds a n token := ⟨slot, epoch, phase⟩
    let b := apply tm a (.dispatch n token p)
    have stepB : Step tm a b :=
      ⟨.dispatch n token p,
        by
          simp only [Allowed]
          exact ⟨heldA, by simp [shapeA, setWm], by rw [shapeA]; exact (idle p).2⟩,
        rfl⟩
    have shapeB : b = { a with op := setOp a p (some ⟨some n, .flying⟩) } := rfl
    have opB : b.op p = some ⟨some n, .flying⟩ := by simp [shapeB, setOp]
    let c := apply tm b (.land p)
    have stepC : Step tm b c := ⟨.land p, by simp only [Allowed]; exact ⟨_, opB⟩, rfl⟩
    have shapeC : c = { b with
        pointer := fun q => if q = p then some n else b.pointer q
        op := setOp b p (some ⟨some n, .landed⟩) } := by
      simp only [c, apply, opB]
    have opC : c.op p = some ⟨some n, .landed⟩ := by rw [shapeC]; simp [setOp]
    let d := apply tm c (.settle p)
    have stepD : Step tm c d := ⟨.settle p, by simp only [Allowed]; exact ⟨_, .inl opC⟩, rfl⟩
    have shapeD : d = { c with op := setOp c p none } := rfl
    have heldD : holds d n token := by rw [shapeD, shapeC]; exact ⟨slot, epoch, phase⟩
    have wmD : d.wm = a.wm := by rw [shapeD, shapeC, shapeB]
    have pendingD : (d.wm p).pending = some n := by rw [wmD, shapeA]; simp [setWm]
    have opD : d.op p = none := by rw [shapeD]; simp [setOp]
    have pointerD : d.pointer p = some n := by rw [shapeD, shapeC]; simp
    let f := apply tm d (.finalize n token p)
    have stepF : Step tm d f :=
      ⟨.finalize n token p,
        by simp only [Allowed]; exact ⟨heldD, pendingD, opD, pointerD⟩, rfl⟩
    have shapeF : f = { d with wm := setWm d p ⟨some n, none, (d.wm p).restore⟩ } := rfl
    have wmF : ∀ q, q ≠ p → f.wm q = s.wm q := by
      intro q other
      have : f.wm q = d.wm q := by rw [shapeF]; simp [setWm, other]
      rw [this, wmD, shapeA]
      simp [setWm, other]
    have wmP : f.wm p = ⟨some n, none, (d.wm p).restore⟩ := by rw [shapeF]; simp [setWm]
    have opF : ∀ q, q ≠ p → f.op q = s.op q := by
      intro q other
      rw [shapeF, shapeD, shapeC, shapeB, shapeA]
      simp [setOp, other]
    refine ⟨f, .tail (.tail (.tail (.tail (.single stepA) stepB) stepC) stepD) stepF,
      by rw [shapeF]; exact heldD, ?_, by rw [shapeF, shapeD, shapeC]; rfl,
      by rw [shapeF, shapeD, shapeC]; rfl, by rw [shapeF, shapeD, shapeC]; rfl,
      by rw [shapeF, shapeD, shapeC]; rfl, by rw [wmP], ?_⟩
    · intro q
      by_cases same : q = p
      · subst same
        exact ⟨by rw [wmP], opD⟩
      · rw [wmF q same, opF q same]
        exact idle q
    · intro q named
      by_cases same : q = p
      · subst same
        rw [wmP]
      · rw [wmF q same]
        exact named

/-- The slot's holder can install its pointers on every listed placement. -/
theorem can_install_all {n token : Nat} (l : List Nat) :
    ∀ s : State, holds s n token → Idle s →
      (∀ p ∈ l, p ∈ (s.pubs n).required ∧ p ∈ s.placements) →
      ∃ t, Star (Step tm) s t ∧ holds t n token ∧ Idle t ∧ t.phase = s.phase ∧
        t.head = s.head ∧ t.placements = s.placements ∧ t.pubs = s.pubs ∧
        (∀ p ∈ l, (t.wm p).mutable = some n) ∧
        ∀ q, (s.wm q).mutable = some n → (t.wm q).mutable = some n := by
  induction l with
  | nil =>
    exact fun s held idle _ =>
      ⟨s, .refl s, held, idle, rfl, rfl, rfl, rfl, by simp, fun _ h => h⟩
  | cons p rest ih =>
    intro s held idle listed
    have here := listed p List.mem_cons_self
    obtain ⟨a, runA, heldA, idleA, phaseA, headA, placementsA, pubsA, doneA, keptA⟩ :=
      can_install (tm := tm) held idle here.1 here.2
    have listedA : ∀ q ∈ rest, q ∈ (a.pubs n).required ∧ q ∈ a.placements := by
      intro q member
      rw [pubsA, placementsA]
      exact listed q (List.mem_cons_of_mem _ member)
    obtain ⟨b, runB, heldB, idleB, phaseB, headB, placementsB, pubsB, doneB, keptB⟩ :=
      ih a heldA idleA listedA
    refine ⟨b, runA.trans runB, heldB, idleB, phaseB.trans phaseA, headB.trans headA,
      placementsB.trans placementsA, pubsB.trans pubsA, ?_, fun q h => keptB q (keptA q h)⟩
    intro q member
    rcases List.mem_cons.mp member with rfl | inRest
    · exact keptB _ doneA
    · exact doneB q inRest

/-! ## Committing a successor -/

/-- What the run of `can_commit_successor` reaches from `s`: publication `n`
carrying `objects` is the head, and what came before it is over. -/
structure Succeeded (s : State) (n : Nat) (objects : List Nat) (t : State) : Prop where
  /-- The new publication is the head. -/
  head : t.head = some n
  /-- The new publication is `ready`. -/
  ready : t.phase n = some .ready
  /-- The head it replaced is retired. -/
  previous : ∀ h, s.head = some h → t.phase h = some .retired
  /-- The publication that held the pointer slot is retired. -/
  holder : ∀ x, s.slot = some x → t.phase x = some .retired
  /-- The new publication was created against the head it replaced. -/
  parent : (t.pubs n).parent = s.head
  /-- The new publication requires every placement of the registry. -/
  required : (t.pubs n).required = s.placements
  /-- The new publication declares exactly the given objects. -/
  declared : ∀ o, o ∈ (t.pubs n).objects ↔ o ∈ objects
  /-- Every declared object is recorded present on every required
  placement. -/
  complete : complete (t.pubs n)
  /-- Every placement of the registry serves the new head. -/
  served : ∀ p ∈ s.placements, servable t p

/-- A new publication can always be committed. From every state that
satisfies the invariant, with an unused identifier and at least one
placement, and for any list of objects, some run frees the pointer slot,
creates a publication under an unused identifier, declares and uploads the
objects, writes its pointers to every placement, and commits it. -/
theorem can_commit_successor {s : State} (inv : Inv s) (bounded : Bounded s)
    (placed : s.placements ≠ []) (objects : List Nat) :
    ∃ n, s.phase n = none ∧ CanReach (Step tm) (Succeeded s n objects) s := by
  obtain ⟨n, free⟩ := bounded
  have fresh : s.phase n = none := free n (Nat.le_refl n)
  refine ⟨n, fresh, ?_⟩
  -- Free the slot.
  obtain ⟨a, autoA, slotA, headA, placementsA, freshA, holderA⟩ := can_free_slot (tm := tm) inv
  have runA : Star (Step tm) s a := auto_run_is_run autoA
  have invA : Inv a := inv.reach runA
  -- Create the publication.
  let b := apply tm a (.create n a.head a.placements 0)
  have stepB : Step tm a b :=
    ⟨.create n a.head a.placements 0,
      by
        simp only [Allowed]
        exact ⟨freshA n fresh, trivial, by rw [placementsA]; exact placed, fun _ h => h⟩,
      rfl⟩
  have phaseB : b.phase = setPhase a n .preparing := rfl
  have rowB : b.pubs n = ⟨a.head, [], a.placements, [], 0 + tm.prepareTtl⟩ := by
    simp [b, apply, setPub]
  have preparingB : b.phase n = some .preparing := by simp [phaseB, setPhase]
  -- Declare the objects and record them present.
  obtain ⟨c, runC, keptC, _, declaredC⟩ := can_declare (tm := tm) objects b preparingB
  have preparingC : c.phase n = some .preparing := by rw [keptC.phase]; exact preparingB
  let pairs := (c.pubs n).required.flatMap fun p => objects.map fun o => (p, o)
  have declaredPairs : ∀ x ∈ pairs, x.1 ∈ (c.pubs n).required ∧ x.2 ∈ (c.pubs n).objects := by
    intro x member
    obtain ⟨p, inRequired, inRow⟩ := List.mem_flatMap.mp member
    obtain ⟨o, inObjects, rfl⟩ := List.mem_map.mp inRow
    exact ⟨inRequired, (declaredC o).mpr (.inl inObjects)⟩
  obtain ⟨d, runD, keptD, objectsD, presentD, _⟩ :=
    can_present (tm := tm) pairs c preparingC declaredPairs
  have keptBD : Kept n b d := keptC.trans keptD
  have preparingD : d.phase n = some .preparing := by rw [keptBD.phase]; exact preparingB
  have declaredD : ∀ o, o ∈ (d.pubs n).objects ↔ o ∈ objects := by
    intro o
    rw [objectsD, declaredC o, rowB]
    simp
  have requiredD : (d.pubs n).required = s.placements := by
    rw [keptBD.required, rowB, placementsA]
  have parentD : (d.pubs n).parent = s.head := by rw [keptBD.parent, rowB, headA]
  have completeD : complete (d.pubs n) := by
    intro p inRequired o inObjects
    apply presentD
    apply List.mem_flatMap.mpr
    refine ⟨p, by rw [keptD.required] at inRequired; exact inRequired, ?_⟩
    exact List.mem_map.mpr ⟨o, (declaredD o).mp inObjects, rfl⟩
  have runSD : Star (Step tm) s d := (runA.trans (.single stepB)).trans (runC.trans runD)
  have invD : Inv d := inv.reach runSD
  have slotD : d.slot = none := by rw [keptBD.slot]; exact slotA
  have headD : d.head = s.head := by rw [keptBD.head]; exact headA
  have placementsD : d.placements = s.placements := by rw [keptBD.placements]; exact placementsA
  have idleD : Idle d := idle_of_free_slot invD slotD
  -- Open the pointer phase.
  let e := apply tm d (.openPointers n 0)
  have stepE : Step tm d e :=
    ⟨.openPointers n 0,
      by simp only [Allowed]; exact ⟨preparingD, slotD, by rw [parentD, headD], completeD⟩, rfl⟩
  have phaseE : e.phase = setPhase d n .writingPointers := rfl
  have heldE : holds e n (d.epoch + 1) := ⟨rfl, rfl, by simp [phaseE, setPhase]⟩
  have idleE : Idle e := idleD
  have listedE : ∀ p ∈ s.placements, p ∈ (e.pubs n).required ∧ p ∈ e.placements := by
    intro p member
    exact ⟨by rw [show e.pubs = d.pubs from rfl, requiredD]; exact member,
      by rw [show e.placements = d.placements from rfl, placementsD]; exact member⟩
  -- Install the pointers on every placement.
  obtain ⟨f, runF, heldF, _, phaseF, headF, _, pubsF, installedF, _⟩ :=
    can_install_all (tm := tm) s.placements e heldE idleE listedE
  have runSF : Star (Step tm) s f := (runSD.trans (.single stepE)).trans runF
  have invF : Inv f := inv.reach runSF
  have headFS : f.head = s.head := headF.trans headD
  have notHead : f.head ≠ some n := by
    intro isHead
    have := invF.head_ready n isHead
    rw [heldF.2.2] at this
    cases this
  have pubsFD : f.pubs = d.pubs := pubsF
  -- Commit.
  let g := apply tm f (.commit n (d.epoch + 1))
  have stepG : Step tm f g :=
    ⟨.commit n (d.epoch + 1),
      by
        simp only [Allowed]
        refine .inr ⟨heldF, by rw [pubsFD, parentD, headFS], fun p member => ?_⟩
        rw [pubsFD, requiredD] at member
        exact installedF p member,
      rfl⟩
  have shapeG : g = { f with
      phase := fun j =>
        if j = n then some .ready else if some j = f.head then some .retired else f.phase j
      head := some n
      slot := none } := by
    simp only [g, apply, notHead, ↓reduceIte]
  have phaseOther : ∀ x, x ≠ n → f.phase x = a.phase x := by
    intro x other
    rw [phaseF, phaseE]
    simp only [setPhase, other, ↓reduceIte]
    rw [keptBD.phase, phaseB]
    simp [setPhase, other]
  refine ⟨g, runSF.trans (.single stepG), ?_⟩
  refine ⟨by rw [shapeG], by rw [shapeG]; simp, ?_, ?_, by rw [shapeG]; exact pubsFD ▸ parentD,
    by rw [shapeG]; exact pubsFD ▸ requiredD, by rw [shapeG]; exact pubsFD ▸ declaredD,
    by rw [shapeG]; exact pubsFD ▸ completeD, ?_⟩
  · intro h isHead
    have other : h ≠ n := by
      intro same
      have := inv.head_ready h isHead
      rw [same, fresh] at this
      cases this
    rw [shapeG]
    simp [other, headFS, isHead]
  · intro x held
    have retired := holderA x held
    have other : x ≠ n := by
      intro same
      rw [same, freshA n fresh] at retired
      cases retired
    rw [shapeG]
    simp only [other, ↓reduceIte]
    split
    · rfl
    · rw [phaseOther x other]; exact retired
  · intro p member
    rw [shapeG]
    exact ⟨rfl, installedF p member⟩

/-- From every state reachable from a new registry with at least one
placement, a new publication carrying any list of objects can be
committed. -/
theorem reachable_can_commit_successor {placements : List Nat} (placed : placements ≠ [])
    {s : State} (run : Star (Step tm) (State.initial placements) s) (objects : List Nat) :
    ∃ n, s.phase n = none ∧ CanReach (Step tm) (Succeeded s n objects) s :=
  can_commit_successor ((Inv.initial placements).reach run)
    ((Bounded.initial placements).reach run)
    (by rw [placements_never_change run]; exact placed) objects

/-- The head can always be retired by a successor: from every reachable
state with a head, some run commits a new publication and leaves the old head
retired. -/
theorem head_can_be_replaced {s : State} (inv : Inv s) (bounded : Bounded s)
    (placed : s.placements ≠ []) {h : Nat} (isHead : s.head = some h) :
    CanReach (Step tm) (fun t => t.phase h = some .retired ∧ t.head ≠ some h) s := by
  obtain ⟨n, fresh, t, run, done⟩ := can_commit_successor (tm := tm) inv bounded placed []
  refine ⟨t, run, done.previous h isHead, ?_⟩
  rw [done.head]
  intro same
  cases same
  have := inv.head_ready h isHead
  rw [fresh] at this
  cases this

/-- A publication abandoned while writing pointers does not block the
registry: the next publication can still be committed, and the abandoned one
ends retired. -/
theorem abandoned_pointer_phase_does_not_block {s : State} (inv : Inv s) (bounded : Bounded s)
    (placed : s.placements ≠ []) {x : Nat} (held : s.slot = some x)
    (_abandoned : s.phase x = some .writingPointers) (objects : List Nat) :
    ∃ n, CanReach (Step tm)
      (fun t => t.head = some n ∧ t.phase n = some .ready ∧ t.phase x = some .retired) s := by
  obtain ⟨n, _, t, run, done⟩ := can_commit_successor (tm := tm) inv bounded placed objects
  exact ⟨n, t, run, done.head, done.ready, done.holder x held⟩

/-- A failed publication that still holds the slot, its pointers not yet
restored, does not block the registry: the next publication can still be
committed, and the failed one ends retired. -/
theorem failed_predecessor_does_not_block {s : State} (inv : Inv s) (bounded : Bounded s)
    (placed : s.placements ≠ []) {x : Nat} (held : s.slot = some x)
    (_failed : s.phase x = some .failed) (objects : List Nat) :
    ∃ n, CanReach (Step tm)
      (fun t => t.head = some n ∧ t.phase n = some .ready ∧ t.phase x = some .retired) s := by
  obtain ⟨n, _, t, run, done⟩ := can_commit_successor (tm := tm) inv bounded placed objects
  exact ⟨n, t, run, done.head, done.ready, done.holder x held⟩

end Hub.Publish.Publication
