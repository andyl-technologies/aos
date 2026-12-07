import Hub.Publish.UpkeepInvariant

/-!
# Publication upkeep: everything is reclaimed, every placement catches up

Two things must not be able to stay undone forever. A publication row that is
no longer needed must be deletable, or the tables grow for as long as the
registry lives. A placement that does not serve the head must be able to
reach it, or a placement left out of one required set stays dark until some
later publisher happens to require it.

`AutoStep` is the step relation restricted to what the Hub does by itself:
recovery, retention, the catch-up job, and the fate of pointer writes already
sent. No publisher, operator, or owner of a pin takes part.

* `retired_can_be_pruned`: from every reachable state, a retired publication
  that is not pinned can be pruned. `finished_can_be_pruned` extends this to
  every publication that is not the head: an abandoned one is failed at its
  deadline, restored, retired, and deleted. A pinned publication stays until
  its pin is dropped; that is what a pin is for.
* `can_catch_up`: from every reachable state with a head, every placement of
  the registry can be brought to serve that head. If the placement's
  watermark is at rest the run consists of catch-up steps only and disturbs
  no publication (`rested_can_catch_up`). If a pointer phase is working on
  the placement, the run first lets recovery end that phase at its deadline.

A `CanReach` theorem promises no schedule. What turns it into progress is the
retention and catch-up jobs running, and pointer writes being settled.

## Theorems

* `Publication.auto_run_keeps_rows`: a run of background steps keeps the
  invariant, the head and its rows, and the placements, and keeps or frees
  the slot.
* `Publication.can_free_slot_keeping_rows`: the pointer slot can always be freed by
  background steps.
* `AutoStep.step`, `AutoStep.of`, `auto_run_steps`: a background step is a
  step.
* `lift_auto`: a background run of the publication protocol is a background
  run of the layer.
* `can_settle_catch`: a catch-up pointer write can be settled.
* `can_quiesce`, `can_quiesce_all`: the catch-up on one placement, or on
  every listed placement, can be ended.
* `retired_can_be_pruned`: every unpinned retired publication can be pruned.
* `finished_can_be_pruned`: every unpinned publication that is not the head
  ends pruned.
* `can_copy`: the head's objects can be copied to a placement.
* `rested_can_catch_up`: a placement at rest reaches the head by catch-up
  steps alone.
* `can_catch_up`: every placement can be brought to serve the head.
-/

namespace Hub.Publish.Publication

variable {tm : Timing}

/-- Over a run of background steps the invariant holds, the head and the
placements stay, the pointer slot stays or is freed, a retired publication
stays retired, and the head's declarations and presence records stay. -/
theorem auto_run_keeps_rows {a b : State} (run : Star (AutoStep tm) a b) (inv : Inv a) :
    Inv b ∧ b.head = a.head ∧ b.placements = a.placements ∧ (b.slot = a.slot ∨ b.slot = none) ∧
      (∀ id, a.phase id = some .retired → b.phase id = some .retired) ∧
      ∀ h, a.head = some h → b.pubs h = a.pubs h := by
  induction run with
  | refl => exact ⟨inv, rfl, rfl, .inl rfl, fun _ h => h, fun _ _ => rfl⟩
  | tail _ step ih =>
    obtain ⟨i, head, placements, slot, retired, rows⟩ := ih
    obtain ⟨e, auto, allowed, rfl⟩ := step
    obtain ⟨keepsHead, keepsSlot⟩ := auto_keeps (tm := tm) auto allowed
    refine ⟨i.step ⟨e, allowed, rfl⟩, keepsHead.trans head,
      (apply_placements _ e).trans placements, ?_,
      fun id h => retired_stays i allowed (retired id h), fun h isHead => ?_⟩
    · rcases keepsSlot with same | freed
      · exact slot.imp same.trans same.trans
      · exact .inr freed
    · have ready := i.head_ready h (head.trans isHead)
      exact (row_frozen allowed ready (by simp)).trans (rows h isHead)

/-- The pointer slot can always be freed by background steps: its holder is
failed at its deadline, its pointers are restored, and it is retired. The
head and its rows are untouched. -/
theorem can_free_slot_keeping_rows {a : State} (inv : Inv a) :
    ∃ b, Star (AutoStep tm) a b ∧ Inv b ∧ b.slot = none ∧ b.head = a.head ∧
      b.placements = a.placements ∧
      (∀ id, a.phase id = some .retired → b.phase id = some .retired) ∧
      ∀ h, a.head = some h → b.pubs h = a.pubs h := by
  cases held : a.slot with
  | none => exact ⟨a, .refl a, inv, held, rfl, rfl, fun _ h => h, fun _ _ => rfl⟩
  | some x =>
    have notHead : ∃ phase, a.phase x = some phase ∧ phase ≠ .ready := by
      rcases inv.slot_phase x held with h | h <;> exact ⟨_, h, by simp⟩
    obtain ⟨phase, row, ne⟩ := notHead
    obtain ⟨b, run, retired⟩ := can_retire (tm := tm) row ne
    obtain ⟨i, head, placements, slot, stays, rows⟩ := auto_run_keeps_rows run inv
    refine ⟨b, run, i, ?_, head, placements, stays, rows⟩
    rcases slot with same | freed
    · rcases i.slot_phase x (same.trans held) with h | h <;> simp [retired] at h
    · exact freed

end Hub.Publish.Publication

namespace Hub.Publish.Upkeep

open Hub.Publish.Publication (Phase Pub Watermark OpStatus Timing setWm setPub servable)

variable {tm : Timing}

/-! ## Steps the Hub takes by itself -/

/-- Whether an event is taken by the Hub itself: recovery, retention, the
catch-up job, or the fate of a pointer write already sent. Taking and
dropping a pin belong to whoever owns the reference. -/
def Auto : Event → Prop
  | .base e => Publication.Auto e
  | .pin _ | .unpin _ => False
  | _ => True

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

/-- A run of background steps is a run. -/
theorem auto_run_steps {s t : State} (run : Star (AutoStep tm) s t) : Star (Step tm) s t := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih => exact .tail ih step.step

/-- A run of the publication protocol's background steps is a run of the
layer's that changes the publication rows and nothing else. -/
theorem lift_auto (s : State) {a b : Publication.State}
    (run : Star (Publication.AutoStep tm) a b) (start : a = s.pub) :
    Star (AutoStep tm) s { s with pub := b } := by
  induction run with
  | refl => subst start; exact .refl _
  | tail _ step ih =>
    obtain ⟨e, auto, allowed, rfl⟩ := step
    refine .tail ih ⟨.base e, auto, ⟨allowed, ?_⟩, ?_⟩
    · cases e <;> simp only [Publication.Auto] at auto <;> trivial
    · cases e <;> simp only [Publication.Auto] at auto <;> rfl

/-! ## Ending a catch-up -/

/-- The catch-up pointer write to a placement can be settled, changing
nothing else. -/
theorem can_settle_catch (s : State) (p : Nat) :
    ∃ t, Star (AutoStep tm) s t ∧ t.cop p = none ∧ t.pub = s.pub ∧ t.catching = s.catching ∧
      t.pins = s.pins ∧ t.minted = s.minted ∧ t.received = s.received := by
  have settle : ∀ u : State, (u.cop p = some .landed ∨ u.cop p = some .lost) →
      AutoStep tm u (apply tm u (.catchSettle p)) := fun u h => .of (.catchSettle p) trivial h
  cases outstanding : s.cop p with
  | none => exact ⟨s, .refl s, outstanding, rfl, rfl, rfl, rfl, rfl⟩
  | some status =>
    cases status with
    | flying =>
      have lost : AutoStep tm s (apply tm s (.catchLose p)) :=
        .of (.catchLose p) trivial outstanding
      refine ⟨_, .tail (.single lost) (settle _ (.inr ?_)), ?_, rfl, rfl, rfl, rfl, rfl⟩ <;>
        simp [apply, setCop]
    | landed =>
      exact ⟨_, .single (settle s (.inl outstanding)), by simp [apply, setCop], rfl, rfl, rfl, rfl,
        rfl⟩
    | lost =>
      exact ⟨_, .single (settle s (.inr outstanding)), by simp [apply, setCop], rfl, rfl, rfl, rfl,
        rfl⟩

/-- A catch-up on a placement can be ended by the Hub alone: its pointer
write is settled and the catch-up is given up. No publication row, pin, or
copy record changes, and no other catch-up starts. -/
theorem can_quiesce (s : State) (p : Nat) :
    ∃ t, Star (AutoStep tm) s t ∧ t.pub = s.pub ∧ t.pins = s.pins ∧ t.minted = s.minted ∧
      t.received = s.received ∧ t.catching p = none ∧ t.cop p = none ∧
      ∀ q, s.catching q = none → t.catching q = none := by
  obtain ⟨a, run, settled, pub, catching, pins, minted, received⟩ := can_settle_catch (tm := tm) s p
  by_cases idle : a.catching p = none
  · exact ⟨a, run, pub, pins, minted, received, idle, settled, fun q h => by rw [catching]; exact h⟩
  · have abort : AutoStep tm a (apply tm a (.catchAbort p)) :=
      .of (.catchAbort p) trivial ⟨idle, settled⟩
    refine ⟨_, .tail run abort, pub, pins, minted, received, by simp [apply, setCatching], settled,
      fun q h => ?_⟩
    have : a.catching q = none := by rw [catching]; exact h
    simp only [apply, setCatching]
    split <;> simp [this]

/-- The catch-ups on every listed placement can be ended by the Hub alone. -/
theorem can_quiesce_all (l : List Nat) :
    ∀ s : State, ∃ t, Star (AutoStep tm) s t ∧ t.pub = s.pub ∧ t.pins = s.pins ∧
      t.minted = s.minted ∧ (∀ p ∈ l, t.catching p = none) ∧
      ∀ q, s.catching q = none → t.catching q = none := by
  induction l with
  | nil => exact fun s => ⟨s, .refl s, rfl, rfl, rfl, by simp, fun _ h => h⟩
  | cons p rest ih =>
    intro s
    obtain ⟨a, runA, pubA, pinsA, mintedA, doneA, keptA⟩ := ih s
    obtain ⟨b, runB, pubB, pinsB, mintedB, _, doneB, _, keptB⟩ := can_quiesce (tm := tm) a p
    refine ⟨b, runA.trans runB, pubB.trans pubA, pinsB.trans pinsA, mintedB.trans mintedA, ?_,
      fun q h => keptB q (keptA q h)⟩
    intro q member
    rcases List.mem_cons.mp member with rfl | inRest
    · exact doneB
    · exact keptB q (doneA q inRest)

/-! ## Every retired publication can be pruned -/

/-- Every retired publication that is not pinned can be pruned by the Hub
alone: the pointer slot's holder, if any, is recovered and retired, any
catch-up is ended, and the row is deleted. -/
theorem retired_can_be_pruned {s : State} (inv : Inv s) {id : Nat}
    (retired : s.pub.phase id = some .retired) (unpinned : id ∉ s.pins) :
    CanReach (AutoStep tm) (fun t => t.pub.phase id = none) s := by
  obtain ⟨b, runB, _, free, _, _, stays, _⟩ := Publication.can_free_slot_keeping_rows (tm := tm) inv.base
  have runA := lift_auto s runB rfl
  obtain ⟨c, runC, pubC, pinsC, _, idle, _⟩ :=
    can_quiesce_all (tm := tm) b.placements { s with pub := b }
  have invC : Inv c := inv.reach (auto_run_steps (runA.trans runC))
  have pubC : c.pub = b := pubC
  have slot : c.pub.slot = none := by rw [pubC]; exact free
  have quiet : ∀ p, (c.pub.wm p).pending = none := by
    intro p
    cases pending : (c.pub.wm p).pending with
    | none => rfl
    | some x =>
      have := (invC.base.pending_slot p x pending).1
      rw [slot] at this
      cases this
  have allowed : Allowed c (.prune id) := by
    refine ⟨by rw [pubC]; exact stays id retired, by rw [pinsC]; exact unpinned, fun p placed => ?_⟩
    refine ⟨by simp [quiet p], by simp [idle p (pubC ▸ placed)], fun _ => ⟨quiet p, ?_⟩⟩
    rw [slot]
    cases (c.pub.wm p).mutable <;> simp
  exact .extend (runA.trans runC)
    (.after (.of (.prune id) trivial allowed) (.now (by simp [apply, pruneRow])))

/-- Every publication that is not the head and is not pinned ends pruned, by
the Hub alone: an abandoned or failed publication is recovered and retired,
then deleted. No publication row outlives its use. -/
theorem finished_can_be_pruned {s : State} (inv : Inv s) {id : Nat} {phase : Phase}
    (row : s.pub.phase id = some phase) (notHead : phase ≠ .ready) (unpinned : id ∉ s.pins) :
    CanReach (AutoStep tm) (fun t => t.pub.phase id = none) s := by
  obtain ⟨b, runB, retired⟩ := Publication.can_retire (tm := tm) row notHead
  have runA := lift_auto s runB rfl
  exact .extend runA
    (retired_can_be_pruned (s := { s with pub := b }) (inv.reach (auto_run_steps runA)) retired
      unpinned)

/-! ## Every placement can catch up -/

/-- Every listed object the head declares can be copied to a placement,
changing nothing else. -/
theorem can_copy (p : Nat) (l : List Nat) :
    ∀ s : State, p ∈ s.pub.placements → (∀ o ∈ l, headDeclares s.pub o) →
      ∃ t, Star (AutoStep tm) s t ∧ t.pub = s.pub ∧ t.catching = s.catching ∧ t.cop = s.cop ∧
        (∀ o ∈ l, (p, o) ∈ t.received) ∧ ∀ x ∈ s.received, x ∈ t.received := by
  induction l with
  | nil => exact fun s _ _ => ⟨s, .refl s, rfl, rfl, rfl, by simp, fun _ h => h⟩
  | cons o rest ih =>
    intro s placed declared
    obtain ⟨a, runA, pubA, catchingA, copA, doneA, keptA⟩ :=
      ih s placed (fun x h => declared x (List.mem_cons_of_mem _ h))
    have copy : AutoStep tm a (apply tm a (.copyObject p o)) :=
      .of (.copyObject p o) trivial
        ⟨by rw [pubA]; exact placed, by rw [pubA]; exact declared o List.mem_cons_self⟩
    refine ⟨_, .tail runA copy, pubA, catchingA, copA, ?_, fun x h => ?_⟩
    · intro x member
      rcases List.mem_cons.mp member with rfl | inRest
      · simp [apply]
      · exact List.mem_cons_of_mem _ (doneA x inRest)
    · exact List.mem_cons_of_mem _ (keptA x h)

/-- A placement of the registry whose watermark is at rest can be brought to
the head by the catch-up job alone: objects first, pointers last. -/
theorem rested_can_catch_up {s : State} (inv : Inv s) {h p : Nat} (head : s.pub.head = some h)
    (placed : p ∈ s.pub.placements) (rested : atRest s.pub p) :
    CanReach (AutoStep tm) (fun t => servable t.pub p ∧ t.pub.head = some h) s := by
  by_cases served : (s.pub.wm p).mutable = s.pub.head
  · exact .now ⟨⟨by simp [head], served⟩, head⟩
  obtain ⟨a, runA, pubA, _, _, receivedA, idleA, settledA, _⟩ := can_quiesce (tm := tm) s p
  have declared : ∀ o ∈ (s.pub.pubs h).objects, headDeclares a.pub o := by
    intro o member
    rw [pubA]
    exact ⟨h, head, member⟩
  obtain ⟨b, runB, pubB, catchingB, copB, copied, _⟩ :=
    can_copy (tm := tm) p (s.pub.pubs h).objects a (by rw [pubA]; exact placed) declared
  have pub : b.pub = s.pub := pubB.trans pubA
  have invB : Inv b := inv.reach (auto_run_steps (runA.trans runB))
  have noOp : b.pub.op p = none := by
    rw [pub]
    cases op : s.pub.op p with
    | none => rfl
    | some o => exact absurd rested.1 (inv.base.op_pending p o op)
  have begin : Allowed b (.catchBegin p) := by
    refine ⟨by rw [pub]; exact placed, by rw [catchingB]; exact idleA, by rw [pub]; exact served,
      by rw [pub]; exact rested, noOp, h, by rw [pub]; exact head, fun o member => .inr ?_⟩
    rw [pub] at member
    exact copied o member
  let c := apply tm b (.catchBegin p)
  have catchingC : c.catching p = some h := by simp [c, apply, setCatching, pub, head]
  have copC : c.cop p = none := by
    simp only [c, apply]
    rw [copB]
    exact settledA
  have headC : c.pub.head = some h := by simp [c, apply, pub, head]
  let d := apply tm c (.catchDispatch p)
  have dispatch : Allowed c (.catchDispatch p) := ⟨by simp [catchingC], copC⟩
  have copD : d.cop p = some .flying := by simp [d, apply, setCop]
  let e := apply tm d (.catchLand p)
  have copE : e.cop p = some .landed := by simp [e, apply, setCop]
  have pointerE : e.pub.pointer p = some h := by
    simp only [e, apply, ↓reduceIte]
    exact catchingC
  let f := apply tm e (.catchSettle p)
  have finish : Allowed f (.catchFinish p) := by
    refine ⟨?_, by simp [f, apply, setCop], ?_⟩
    · show c.catching p ≠ none
      simp [catchingC]
    · show e.pub.pointer p = c.catching p
      rw [pointerE, catchingC]
  refine .extend (runA.trans runB) (.after (.of (.catchBegin p) trivial begin)
    (.after (.of (.catchDispatch p) trivial dispatch) (.after (.of (.catchLand p) trivial copD)
      (.after (.of (.catchSettle p) trivial (.inl copE))
        (.after (.of (.catchFinish p) trivial finish) (.now ?_))))))
  have headG : (apply tm f (.catchFinish p)).pub.head = some h := headC
  refine ⟨⟨(congrArg Option.isSome headG).trans rfl, Eq.trans ?_ headG.symm⟩, headG⟩
  show (setWm f.pub p ⟨f.catching p, none, none⟩ p).mutable = some h
  simp only [setWm, ↓reduceIte]
  exact catchingC

/-- From every reachable state with a head, every placement of the registry
can be brought to serve the head without a publisher. If a pointer phase is
working on the placement, its publication is first recovered at its deadline;
otherwise no publication is disturbed. -/
theorem can_catch_up {s : State} (inv : Inv s) {h p : Nat} (head : s.pub.head = some h)
    (placed : p ∈ s.pub.placements) :
    CanReach (AutoStep tm) (fun t => servable t.pub p ∧ t.pub.head = some h) s := by
  by_cases rested : atRest s.pub p
  · exact rested_can_catch_up inv head placed rested
  · obtain ⟨b, runB, invB, free, headB, placementsB, _, _⟩ :=
      Publication.can_free_slot_keeping_rows (tm := tm) inv.base
    have runA := lift_auto s runB rfl
    have invA : Inv { s with pub := b } := inv.reach (auto_run_steps runA)
    have quiet : atRest b p := by
      refine ⟨?_, ?_⟩
      · cases pending : (b.wm p).pending with
        | none => rfl
        | some x =>
          have := (invB.pending_slot p x pending).1
          rw [free] at this
          cases this
      · rw [free]
        cases (b.wm p).mutable <;> simp
    exact .extend runA
      (rested_can_catch_up (s := { s with pub := b }) invA (headB.trans head)
        (by rw [show ({ s with pub := b } : State).pub.placements = b.placements from rfl,
          placementsB]; exact placed) quiet)

end Hub.Publish.Upkeep
