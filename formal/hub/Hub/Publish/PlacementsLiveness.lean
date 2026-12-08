import Hub.Publish.PlacementsSafety

/-!
# Adding and removing a placement: nothing gets stuck

`AutoStep` is the step relation of `Hub.Publish.Placements` restricted to
what the Hub does by itself: the background steps of the layers below
(recovery, retention, the catch-up job, the fate of writes already sent) and
the two steps of the drain job, `relocate` and `remove`. No publisher and no
operator takes part.

**An attached placement can always be made eligible.** When the registry
has a head, the catch-up job copies the head's objects to the placement and
installs the pointers (`attached_can_become_eligible`); a `create` naming an
eligible placement is then accepted (`eligible_can_be_required`).

**A draining placement can always leave or come back.** `reattach` is
accepted at any time (`draining_can_reattach`). If the registry keeps
another attached placement, the Hub alone can remove the draining one
(`draining_can_be_removed`): every publication still in flight is failed at
its deadline, restored, and retired; a catch-up on the placement is ended;
every object of the head and of every pinned publication is copied to the
other placement; and the placement is removed. With no other attached
placement the last copy has nowhere to go, and the placement stays.

## Theorems

* `Publication.auto_keeps_finished`, `Publication.auto_run_inv`,
  `Publication.auto_run_keeps_finished`: background steps keep the invariant
  and keep a finished publication finished.
* `Publication.can_finish_below`: every publication in flight can be brought
  to an end by the Hub alone.
* `Upkeep.auto_run_placements`: background steps change no placement.
* `AutoStep.step`, `auto_run_steps`: a background run is a run.
* `auto_extra`, `lift_auto`: a background run of the layers below is a
  background run of this layer that changes no membership.
* `can_catch_up`: every placement of the registry can be brought to serve
  the head.
* `attached_can_become_eligible`: every attached placement can be made
  eligible without a publisher.
* `eligible_can_be_required`: a `create` naming an eligible placement is
  accepted.
* `draining_can_reattach`: a drain can always be cancelled.
* `can_relocate`: every protected object can be copied to an attached
  placement.
* `draining_can_be_removed`: a draining placement can always be removed
  while another attached placement remains.
-/

namespace Hub.Publish.Publication

variable {tm : Timing}

/-- A publication that is over stays over under a background step. -/
theorem auto_keeps_finished {s : State} (inv : Inv s) {e : Event} (auto : Auto e)
    (allowed : Allowed s e) {j : Nat}
    (over : ¬ (s.phase j = some .preparing ∨ s.phase j = some .writingPointers ∨
      s.phase j = some .failed)) :
    ¬ ((apply tm s e).phase j = some .preparing ∨
      (apply tm s e).phase j = some .writingPointers ∨ (apply tm s e).phase j = some .failed) := by
  intro after
  rcases unfinished_origin inv allowed after with made | ⟨was, _⟩
  · cases e <;> simp only [Auto] at auto <;> simp only [creates] at made
  · exact over was

/-- A run of background steps keeps the invariant. -/
theorem auto_run_inv {a b : State} (run : Star (AutoStep tm) a b) (inv : Inv a) : Inv b := by
  induction run with
  | refl => exact inv
  | tail _ step ih => exact ih.step step.step

/-- A publication that is over stays over under a run of background steps. -/
theorem auto_run_keeps_finished {a b : State} (run : Star (AutoStep tm) a b) (inv : Inv a)
    {j : Nat}
    (over : ¬ (a.phase j = some .preparing ∨ a.phase j = some .writingPointers ∨
      a.phase j = some .failed)) :
    Inv b ∧ ¬ (b.phase j = some .preparing ∨ b.phase j = some .writingPointers ∨
      b.phase j = some .failed) := by
  induction run with
  | refl => exact ⟨inv, over⟩
  | tail _ step ih =>
    obtain ⟨e, auto, allowed, rfl⟩ := step
    exact ⟨ih.1.step ⟨e, allowed, rfl⟩, auto_keeps_finished ih.1 auto allowed ih.2⟩

/-- Every publication with an id below a bound that is not the head can be
brought to an end by the Hub alone: each one still preparing or writing
pointers is failed at its deadline, and each failed one is restored and
retired. -/
theorem can_finish_below (n : Nat) :
    ∀ a : State, Inv a → ∃ b, Star (AutoStep tm) a b ∧ Inv b ∧
      ∀ j, j < n → ¬ (b.phase j = some .preparing ∨ b.phase j = some .writingPointers ∨
        b.phase j = some .failed) := by
  induction n with
  | zero => exact fun a inv => ⟨a, .refl a, inv, fun j h => absurd h (Nat.not_lt_zero j)⟩
  | succ n ih =>
    intro a inv
    obtain ⟨b, runB, invB, doneB⟩ := ih a inv
    by_cases open_ : b.phase n = some .preparing ∨ b.phase n = some .writingPointers ∨
        b.phase n = some .failed
    · have notHead : ∃ phase, b.phase n = some phase ∧ phase ≠ .ready := by
        rcases open_ with h | h | h <;> exact ⟨_, h, by simp⟩
      obtain ⟨phase, row, ne⟩ := notHead
      obtain ⟨c, runC, retired⟩ := can_retire (tm := tm) row ne
      refine ⟨c, runB.trans runC, auto_run_inv runC invB, fun j below => ?_⟩
      rcases Nat.lt_succ_iff_lt_or_eq.mp below with lower | same
      · exact (auto_run_keeps_finished runC invB (doneB j lower)).2
      · subst same
        simp [retired]
    · refine ⟨b, runB, invB, fun j below => ?_⟩
      rcases Nat.lt_succ_iff_lt_or_eq.mp below with lower | same
      · exact doneB j lower
      · exact same ▸ open_

end Hub.Publish.Publication

namespace Hub.Publish.Upkeep

open Hub.Publish.Publication (Timing)

variable {tm : Timing}

/-- A run of background steps changes no placement of the registry. -/
theorem auto_run_placements {a b : State} (run : Star (AutoStep tm) a b) :
    b.pub.placements = a.pub.placements := by
  induction run with
  | refl => rfl
  | tail _ step ih =>
    obtain ⟨e, _, _, rfl⟩ := step
    exact (apply_placements _ e).trans ih

end Hub.Publish.Upkeep

namespace Hub.Publish.Placements

open Hub.Publish.Publication (Phase Pub Watermark OpStatus Timing setWm setPub servable)
open Hub.Publish.Upkeep (holdsObjects atRest headDeclares)

variable {tm : Timing}

/-! ## Steps the Hub takes by itself -/

/-- Whether an event is taken by the Hub itself: a background step of the
layers below, or a step of the drain job. Attaching, draining, and
reattaching belong to the operator; `carry` to the publisher; `setWriter` to
the surface write authority. -/
def Auto : Event → Prop
  | .up e => Upkeep.Auto e
  | .relocate _ _ | .remove _ => True
  | _ => False

/-- One step taken by the Hub itself. -/
def AutoStep (tm : Timing) (s t : State) : Prop :=
  ∃ e, Auto e ∧ Allowed s e ∧ t = apply tm s e

/-- A background step is a step. -/
theorem AutoStep.step {s t : State} (h : AutoStep tm s t) : Step tm s t :=
  let ⟨e, _, allowed, eq⟩ := h
  ⟨e, allowed, eq⟩

/-- A run of background steps is a run. -/
theorem auto_run_steps {s t : State} (run : Star (AutoStep tm) s t) : Star (Step tm) s t := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih => exact .tail ih step.step

/-- The layer adds no condition to a background step of the layers below. -/
theorem auto_extra (s : State) {e : Upkeep.Event} (auto : Upkeep.Auto e) : upExtra s e := by
  cases e with
  | base b => cases b <;> simp only [Upkeep.Auto, Publication.Auto] at auto <;> trivial
  | pin id => exact absurd auto (by simp [Upkeep.Auto])
  | unpin id => exact absurd auto (by simp [Upkeep.Auto])
  | _ => trivial

/-- A run of background steps of the layers below is a run of background
steps of this layer that changes no membership and no writer. -/
theorem lift_auto (s : State) {a b : Upkeep.State} (run : Star (Upkeep.AutoStep tm) a b)
    (start : a = s.up) :
    ∃ t, Star (AutoStep tm) s t ∧ t.up = b ∧ t.draining = s.draining ∧ t.removed = s.removed ∧
      t.writer = s.writer := by
  induction run with
  | refl => exact ⟨s, .refl s, start.symm, rfl, rfl, rfl⟩
  | tail _ step ih =>
    obtain ⟨t, runT, rows, draining, removed, writer⟩ := ih
    obtain ⟨e, auto, allowed, rfl⟩ := step
    refine ⟨apply tm t (.up e), .tail runT ⟨.up e, auto, ⟨rows ▸ allowed, auto_extra t auto⟩, rfl⟩,
      ?_, draining, removed, writer⟩
    show Upkeep.apply tm t.up e = _
    rw [rows]

/-! ## A placement can become eligible -/

/-- Every placement of the registry can be brought to serve the head by the
Hub alone, with no membership changed. -/
theorem can_catch_up {s : State} (inv : Inv s) {h p : Nat} (head : s.up.pub.head = some h)
    (placed : p ∈ s.up.pub.placements) :
    CanReach (AutoStep tm)
      (fun t => servable t.up.pub p ∧ t.up.pub.head = some h ∧
        t.up.pub.placements = s.up.pub.placements ∧ t.draining = s.draining) s := by
  obtain ⟨b, run, served, headB⟩ := Upkeep.can_catch_up (tm := tm) inv.up head placed
  obtain ⟨t, runT, rows, draining, _, _⟩ := lift_auto s run rfl
  exact ⟨t, runT, rows ▸ served, rows ▸ headB, rows ▸ Upkeep.auto_run_placements run, draining⟩

/-- Every attached placement can be made eligible to be required by the Hub
alone, without a publisher: when the registry has a head, the catch-up job
copies the head's objects to the placement and then installs its pointers. -/
theorem attached_can_become_eligible {s : State} (inv : Inv s) {p : Nat}
    (there : attached s p) : CanReach (AutoStep tm) (fun t => eligible t p) s := by
  cases head : s.up.pub.head with
  | none => exact .now ⟨there, .inl head⟩
  | some h =>
    obtain ⟨t, run, served, _, placements, draining⟩ := can_catch_up (tm := tm) inv head there.1
    exact ⟨t, run, ⟨placements ▸ there.1, draining ▸ there.2⟩, .inr served⟩

/-- A new publication may require an eligible placement: a `create` against
the current head, under an unused id, naming it is accepted. -/
theorem eligible_can_be_required {s : State} (inv : Inv s) {p id : Nat} (ready : eligible s p)
    (unused : s.up.minted ≤ id) (now : Nat) :
    Allowed s (.up (.base (.create id s.up.pub.head [p] now))) := by
  have absent : s.up.pub.phase id = none := by
    cases row : s.up.pub.phase id with
    | none => rfl
    | some phase =>
      exact absurd (inv.up.minted_bound id (by simp [row])) (Nat.not_lt_of_le unused)
  refine ⟨⟨⟨absent, rfl, by simp, ?_⟩, unused⟩, ?_⟩
  · intro q member
    rw [List.mem_singleton.mp member]
    exact ready.1.1
  · intro q member
    rw [List.mem_singleton.mp member]
    exact ready

/-! ## A draining placement can leave or come back -/

/-- A drain can always be cancelled, and the placement is then attached. -/
theorem draining_can_reattach {s : State} (inv : Inv s) {p : Nat} (leaving : p ∈ s.draining) :
    Allowed s (.reattach p) ∧ attached (apply tm s (.reattach p)) p :=
  ⟨leaving, inv.draining_placed p leaving, fun h => by simpa using (List.mem_filter.mp h).2⟩

/-- Every listed object that the head or a pinned publication declares can
be copied to an attached placement by the drain job, changing nothing
else. -/
theorem can_relocate (q : Nat) (l : List Nat) :
    ∀ s : State, attached s q → (∀ o ∈ l, protectedObject s o) →
      ∃ t, Star (AutoStep tm) s t ∧ t.up.pub = s.up.pub ∧ t.up.pins = s.up.pins ∧
        t.up.minted = s.up.minted ∧ t.up.catching = s.up.catching ∧ t.draining = s.draining ∧
        ∀ o ∈ l, (q, o) ∈ t.up.received := by
  induction l with
  | nil => exact fun s _ _ => ⟨s, .refl s, rfl, rfl, rfl, rfl, rfl, by simp⟩
  | cons o rest ih =>
    intro s there guarded
    obtain ⟨a, runA, pubA, pinsA, mintedA, catchingA, drainingA, doneA⟩ :=
      ih s there (fun x h => guarded x (List.mem_cons_of_mem _ h))
    have allowed : Allowed a (.relocate q o) := by
      refine ⟨⟨by rw [pubA]; exact there.1, by rw [drainingA]; exact there.2⟩, ?_⟩
      have := guarded o List.mem_cons_self
      unfold protectedObject protectedIds at this ⊢
      rw [pubA, pinsA]
      exact this
    refine ⟨apply tm a (.relocate q o), .tail runA ⟨.relocate q o, trivial, allowed, rfl⟩, pubA,
      pinsA, mintedA, catchingA, drainingA, fun x member => ?_⟩
    rcases List.mem_cons.mp member with rfl | inRest
    · exact List.mem_cons_self
    · exact List.mem_cons_of_mem _ (doneA x inRest)

/-- A draining placement can always be removed by the Hub alone, provided
the registry keeps another attached placement: the publications still in
flight are failed at their deadlines, restored, and retired; any catch-up on
the placement is ended; every object of the head and of every pinned
publication is copied to the other placement; and the placement is
removed. -/
theorem draining_can_be_removed {s : State} (inv : Inv s) {p q : Nat} (leaving : p ∈ s.draining)
    (other : attached s q) (ne : q ≠ p) : CanReach (AutoStep tm) (fun t => p ∈ t.removed) s := by
  -- End every publication in flight.
  obtain ⟨b, runB, invB, over⟩ :=
    Publication.can_finish_below (tm := tm) s.up.minted s.up.pub inv.up.base
  have placementsB : b.placements = s.up.pub.placements :=
    Upkeep.auto_run_placements (Upkeep.lift_auto s.up runB rfl)
  -- End any catch-up on the placement.
  obtain ⟨c, runC, pubC, pinsC, mintedC, _, idleC, _, _⟩ :=
    Upkeep.can_quiesce (tm := tm) { s.up with pub := b } p
  have pubC : c.pub = b := pubC
  have mintedC : c.minted = s.up.minted := mintedC
  obtain ⟨t, runT, rowsT, drainingT, _, _⟩ :=
    lift_auto s ((Upkeep.lift_auto s.up runB rfl).trans runC) rfl
  have invT : Inv t := inv.reach (auto_run_steps runT)
  have thereT : attached t q := by
    refine ⟨?_, drainingT ▸ other.2⟩
    rw [rowsT, pubC, placementsB]
    exact other.1
  -- Copy every protected object to the other placement.
  let objects := (protectedIds t).flatMap (fun id => (t.up.pub.pubs id).objects)
  obtain ⟨d, runD, pubD, pinsD, mintedD, catchingD, drainingD, copied⟩ :=
    can_relocate (tm := tm) q objects t thereT
      (fun o member =>
        let ⟨id, guarded, declared⟩ := List.mem_flatMap.mp member
        ⟨id, guarded, declared⟩)
  have invD : Inv d := invT.reach (auto_run_steps runD)
  have rowsD : d.up.pub = b := by rw [pubD, rowsT, pubC]
  have finished : ∀ id, ¬ unfinished d id := by
    intro id open_
    unfold unfinished at open_
    have known : id < s.up.minted := by
      rw [← mintedC, ← rowsT, ← mintedD]
      refine invD.up.minted_bound id ?_
      rcases open_ with h | h | h <;> simp [h]
    rw [rowsD] at open_
    exact over id known open_
  have free : d.up.pub.slot = none := by
    cases held : d.up.pub.slot with
    | none => rfl
    | some x =>
      exact absurd ((invD.up.base.slot_phase x held).elim (fun h => .inr (.inl h))
        (fun h => .inr (.inr h))) (finished x)
  have rested : (d.up.pub.wm p).pending = none := by
    cases pending : (d.up.pub.wm p).pending with
    | none => rfl
    | some x =>
      have := (invD.up.base.pending_slot p x pending).1
      rw [free] at this
      cases this
  have allowed : Allowed d (.remove p) := by
    refine ⟨drainingD ▸ drainingT ▸ leaving, fun id _ open_ => absurd open_ (finished id),
      ⟨⟨rested, ?_⟩, ?_, ?_⟩, ?_⟩
    · rw [free]
      cases (d.up.pub.wm p).mutable <;> simp
    · cases op : d.up.pub.op p with
      | none => rfl
      | some o => exact absurd rested (invD.up.base.op_pending p o op)
    · rw [catchingD, rowsT]
      exact idleC
    · intro id guarded o declared
      have guarded : id ∈ protectedIds t := by
        unfold protectedIds at guarded ⊢
        rw [pubD, pinsD] at guarded
        exact guarded
      rw [pubD] at declared
      refine ⟨q, by rw [pubD]; exact thereT.1, ne, drainingD ▸ thereT.2, .inr ?_⟩
      exact copied o (List.mem_flatMap.mpr ⟨id, guarded, declared⟩)
  exact ⟨_, (runT.trans runD).tail ⟨.remove p, trivial, allowed, rfl⟩, List.mem_cons_self⟩

end Hub.Publish.Placements
