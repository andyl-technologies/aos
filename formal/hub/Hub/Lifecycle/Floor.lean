import Hub.Lifecycle.Trace

/-!
# Counters that survive a restore

Three coordination patterns fence a stale actor with a counter kept in the
database: a lease by its generation, a job by its claim number, a collector by
its epoch. Each is safe because the counter never repeats a value. A database
restore breaks exactly that: the restored row carries an older value, the next
increment hands out a number that was already handed out, and the actor that
received it the first time, which is still running, passes the comparison.

The rule that repairs this is the same for every such counter: **on restore
the counter is set above every value it had handed out before the restore.**
The restored row cannot say what that is, so the bound must come from state a
restore does not move back. This module specifies the two sources the Hub
uses and proves each one yields a valid bound. The three patterns
(`Hub.Lifecycle.RestoreLease`, `Hub.Lifecycle.RestoreJob`,
`Hub.Lifecycle.RestoreEpoch`) take the bound as given and prove their own
safety theorems survive a restore that uses it.

## A reserved ceiling outside the database

The deployment authority, which is outside SQL and is never restored, keeps
one number per counter: the **ceiling**. The counter may only take values up
to the ceiling. When it gets close, the holder of the counter raises the
ceiling by a block (`reserve`), outside the database, before using the new
values. An increment therefore needs no write outside the database except
once per block. A restore sets the counter to the ceiling: every value handed
out before the restore was at most the ceiling, so every value handed out
after is larger.

What backs each guard: `bump` is the pattern's own compare-and-swap on the
counter row with the added condition `counter < ceiling`, the ceiling being a
value the process read from the authority and that only ever grows. `reserve`
is a conditional write of the authority's record that never lowers it.
`restore` reads the ceiling from the authority after the restored deployment
has been admitted as the only writer.

## An incarnation component

The other source needs no reservation. Every restore already mints a new
deployment incarnation in the authority (`Hub.Lifecycle.Restore`). A counter
value is then a **stamp**: the pair of the incarnation that issued it and a
count within that incarnation, ordered by incarnation first. A restore starts
the count again under the new incarnation, and every stamp of an earlier
incarnation is below every stamp of the new one. `encode` places stamps in
the natural numbers when the count within one incarnation is bounded, so a
pattern whose counter is a single number can use
`(incarnation + 1) * span` as its bound.

## Theorems

* `Inv.initial`, `Inv.step`, `Inv.reach`: the counter never passes the
  ceiling, and every value handed out is at most the counter.
* `values_never_repeat`: no value is handed out twice, across any number of
  restores.
* `ceiling_is_floor`: the ceiling is at least every value handed out, so it
  is a valid bound for a restore.
* `restore_passes_used`: after a restore the counter is at least every value
  handed out before it, so the next value is new.
* `can_bump`: from any state the counter can be advanced; a restore or an
  exhausted block never stops it for good.
* `unfloored_restore_repeats`: with a restore that installs the image's
  counter, a value is handed out twice.
* `Stamp.newer_incarnation_before`: every stamp of an earlier incarnation is
  below, and different from, every stamp of a later one.
* `Stamp.encode_newer_incarnation`: the same in the natural numbers, for
  counts below the span.
* `Stamp.encode_floor`: the first number of the next incarnation is above
  every encoded stamp of the current and earlier ones.
-/

namespace Hub.Lifecycle.Floor

/-! ## The reserved ceiling -/

/-- A counter in the database and its ceiling outside it. -/
structure State where
  /-- The counter row. In the database: a restore replaces it. -/
  counter : Nat
  /-- The highest value the counter may take. Outside the database: a restore
  does not touch it. -/
  ceiling : Nat
  /-- Every value handed out, newest first. Kept to state the theorems. -/
  used : List Nat
  deriving DecidableEq, Repr

/-- A fresh counter with nothing reserved. -/
def State.initial : State := { counter := 0, ceiling := 0, used := [] }

/-- One step of the counter's owner or of the operator. -/
inductive Event where
  /-- Raise the ceiling to `block` above the counter, outside the database. -/
  | reserve (block : Nat)
  /-- Hand out the next value. -/
  | bump
  /-- Replace the database with a backup whose counter row holds `image`. -/
  | restore (image : Nat)
  deriving DecidableEq, Repr

/-- When a step may happen. An increment needs room under the ceiling. -/
def Allowed (s : State) : Event → Prop
  | .reserve _ => True
  | .bump => s.counter < s.ceiling
  | .restore _ => True

/-- What a step does. A restore ignores the image's counter except that it
never lowers below it: the counter becomes the ceiling. -/
def apply (s : State) : Event → State
  | .reserve block => { s with ceiling := max s.ceiling (s.counter + block) }
  | .bump => { s with counter := s.counter + 1, used := (s.counter + 1) :: s.used }
  | .restore image => { s with counter := max image s.ceiling, ceiling := max image s.ceiling }

/-- Any allowed step. -/
abbrev Step : State → State → Prop := StepOf Allowed apply

/-- Why a step is refused. -/
inductive Refusal where
  /-- Bump: the reserved block is used up; reserve first. -/
  | ceilingReached
  deriving DecidableEq, Repr

/-- Decides whether a step is allowed and says why not. -/
def check (s : State) : Event → Option Refusal
  | .bump => if s.counter < s.ceiling then none else some .ceilingReached
  | _ => none

/-- A step the check accepts is allowed. -/
theorem check_sound {s : State} {e : Event} (accepted : check s e = none) : Allowed s e := by
  cases e with
  | reserve block => trivial
  | bump =>
    simp only [check] at accepted
    split at accepted
    · assumption
    · cases accepted
  | restore image => trivial

/-- An allowed step is accepted. -/
theorem check_complete {s : State} {e : Event} (allowed : Allowed s e) : check s e = none := by
  cases e with
  | reserve block => rfl
  | bump =>
    simp only [check, ite_eq_left_iff]
    exact fun h => absurd allowed h
  | restore image => rfl

/-- What holds in every reachable state. -/
structure Inv (s : State) : Prop where
  /-- The counter never passes the ceiling. -/
  under : s.counter ≤ s.ceiling
  /-- Every value handed out is at most the counter. -/
  bounded : ∀ u ∈ s.used, u ≤ s.counter
  /-- Values were handed out in strictly increasing order. -/
  increasing : s.used.Pairwise (· > ·)

/-- The invariant holds of a fresh counter. -/
theorem Inv.initial : Inv State.initial :=
  ⟨Nat.le_refl _, (fun _ h => nomatch h), .nil⟩

/-- Every step preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (step : Step s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | reserve block =>
    exact ⟨Nat.le_trans inv.under (Nat.le_max_left _ _), inv.bounded, inv.increasing⟩
  | bump =>
    refine ⟨allowed, fun u hu => ?_, List.pairwise_cons.mpr ⟨fun u hu => ?_, inv.increasing⟩⟩
    · rcases List.mem_cons.mp hu with rfl | hu
      · exact Nat.le_refl _
      · exact Nat.le_succ_of_le (inv.bounded u hu)
    · exact Nat.lt_succ_of_le (inv.bounded u hu)
  | restore image =>
    refine ⟨Nat.le_refl _, fun u hu => ?_, inv.increasing⟩
    exact Nat.le_trans (inv.bounded u hu) (Nat.le_trans inv.under (Nat.le_max_right _ _))

/-- The invariant holds in every reachable state. -/
theorem Inv.reach {s : State} (reach : Star Step State.initial s) : Inv s :=
  Star.invariant (fun _ _ inv step => inv.step step) reach Inv.initial

/-- No value is handed out twice, whatever backups are restored. -/
theorem values_never_repeat {s : State} (reach : Star Step State.initial s) : s.used.Nodup :=
  (Inv.reach reach).increasing.imp fun h => Nat.ne_of_gt h

/-- The ceiling is at least every value handed out. A process that restores
the database reads the ceiling from the authority and has a valid bound. -/
theorem ceiling_is_floor {s : State} (reach : Star Step State.initial s) {u : Nat}
    (used : u ∈ s.used) : u ≤ s.ceiling :=
  Nat.le_trans ((Inv.reach reach).bounded u used) (Inv.reach reach).under

/-- After a restore the counter is at least every value handed out before
it, whatever the backup's counter row holds. The next value is new. -/
theorem restore_passes_used {s : State} (reach : Star Step State.initial s) (image : Nat) {u : Nat}
    (used : u ∈ s.used) : u ≤ (apply s (.restore image)).counter :=
  Nat.le_trans (ceiling_is_floor reach used) (Nat.le_max_right _ _)

/-- From any state the counter can be advanced: reserve a block, then bump.
Neither a restore nor a used-up block stops it for good. -/
theorem can_bump (s : State) : CanReach Step (fun t => t.counter = s.counter + 1) s := by
  refine .after ⟨.reserve 1, trivial, rfl⟩ (.after ⟨.bump, ?_, rfl⟩ (.now rfl))
  show s.counter < max s.ceiling (s.counter + 1)
  omega

/-- The restore reported of the current code: the backup's counter row is
installed as it is. -/
def unflooredApply (s : State) : Event → State
  | .restore image => { s with counter := image }
  | e => apply s e

/-- The step relation with the unfloored restore. -/
abbrev UnflooredStep : State → State → Prop := StepOf Allowed unflooredApply

/-- With a restore that installs the backup's counter, a value is handed out
twice: value 1 before the restore and value 1 again after it. -/
theorem unfloored_restore_repeats :
    ∃ t, Star UnflooredStep State.initial t ∧ ¬ t.used.Nodup :=
  ⟨run unflooredApply State.initial [.reserve 4, .bump, .restore 0, .bump],
    run_star (permit := fun s e => (check s e).isNone)
      (fun _ _ h => check_sound (Option.isNone_iff_eq_none.mp h)) (by decide), by decide⟩

/-! ## The incarnation component -/

/-- A counter value that names the deployment incarnation that issued it. -/
structure Stamp where
  /-- The deployment incarnation, minted by the authority at each restore. -/
  incarnation : Nat
  /-- The count within that incarnation. -/
  count : Nat
  deriving DecidableEq, Repr

/-- Stamps are ordered by incarnation, then by count. -/
def Stamp.before (a b : Stamp) : Prop :=
  a.incarnation < b.incarnation ∨ (a.incarnation = b.incarnation ∧ a.count < b.count)

/-- A stamp as one number, for a counter whose count within one incarnation
stays below `span`. -/
def Stamp.encode (span : Nat) (a : Stamp) : Nat :=
  a.incarnation * span + a.count

/-- Every stamp issued under an earlier incarnation is below every stamp
issued under a later one, is different from it, and is not above it. A value
handed out before a restore is never handed out after it. -/
theorem Stamp.newer_incarnation_before {a b : Stamp} (earlier : a.incarnation < b.incarnation) :
    a.before b ∧ ¬ b.before a ∧ a ≠ b := by
  refine ⟨.inl earlier, ?_, ?_⟩
  · rintro (h | ⟨h, _⟩) <;> omega
  · intro same
    rw [same] at earlier
    exact Nat.lt_irrefl _ earlier

/-- The first number of the next incarnation is above every encoded stamp of
this and earlier incarnations whose count is below the span. It is the bound a
restore passes to a pattern whose counter is one number. -/
theorem Stamp.encode_floor {span : Nat} {a : Stamp} {incarnation : Nat}
    (within : a.count < span) (notLater : a.incarnation ≤ incarnation) :
    a.encode span < (incarnation + 1) * span := by
  have step : (a.incarnation + 1) * span ≤ (incarnation + 1) * span :=
    Nat.mul_le_mul_right span (Nat.succ_le_succ notLater)
  have unfold : (a.incarnation + 1) * span = a.incarnation * span + span := Nat.succ_mul _ _
  simp only [Stamp.encode]
  omega

/-- Encoded stamps of an earlier incarnation are below encoded stamps of a
later one. -/
theorem Stamp.encode_newer_incarnation {span : Nat} {a b : Stamp} (within : a.count < span)
    (earlier : a.incarnation < b.incarnation) : a.encode span < b.encode span := by
  have floor := Stamp.encode_floor (incarnation := a.incarnation) within (Nat.le_refl _)
  have step : (a.incarnation + 1) * span ≤ b.incarnation * span :=
    Nat.mul_le_mul_right span earlier
  have : b.incarnation * span ≤ b.encode span := Nat.le_add_right _ _
  omega

end Hub.Lifecycle.Floor
