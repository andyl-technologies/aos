import Hub.Publish.UpkeepLiveness

/-!
# Publication upkeep: why each rule is there

Each section weakens one rule of `Hub.Publish.Upkeep` to a simpler behavior
and exhibits a concrete run that reaches a state the full design excludes.
The reference executable replays the same schedules against the full design,
where the offending step is refused.

* **Pointers before objects.** If a catch-up may begin before the placement
  holds every object the head declares, the placement ends up serving the
  head's pointers while an object they lead to is missing: a reader follows a
  pointer to nothing.
* **Pruning by state alone.** If the retention job deletes every `retired`
  row without looking at the watermarks, it can delete a publication that a
  pending watermark's `restore` slot names. When the publication writing
  pointers there then fails, recovery puts back the pointers of a publication
  whose row is gone, and the watermark names a row that does not exist.
* **Ids checked against rows only.** If `create` only requires that no row
  has the id, the id of a pruned publication can be used again. A publication
  that was retired is then the head once more, and every record that names
  the id (audit rows, a client's cached pointer set) names two different
  publications.

## Theorems

* `pointers_before_objects`: a catch-up that does not wait for the objects
  yields a servable placement that lacks an object the head declares.
* `prune_by_state_strands_restore`: pruning by state alone leaves a
  watermark, and the store, naming a publication whose row is gone.
* `unminted_id_is_reused`: without the counter, a retired and pruned id is
  created again and becomes the head.
-/

namespace Hub.Publish.Upkeep

open Hub.Publish.Publication (Timing servable)

/-! ## Pointers before objects -/

/-- The guard with a catch-up that begins without checking that the
placement holds the head's objects. -/
def AllowedEarly (s : State) : Event → Prop
  | .catchBegin p =>
    p ∈ s.pub.placements ∧ s.catching p = none ∧ (s.pub.wm p).mutable ≠ s.pub.head ∧
      atRest s.pub p ∧ s.pub.op p = none ∧ s.pub.head ≠ none
  | e => Allowed s e

/-- The weakened guard is decided by evaluating it. -/
instance (s : State) (e : Event) : Decidable (AllowedEarly s e) := by
  cases e <;> unfold AllowedEarly <;> infer_instance

/-- One step with the catch-up that does not wait for the objects. -/
def StepEarly (tm : Timing) (s t : State) : Prop :=
  ∃ e, AllowedEarly s e ∧ t = apply tm s e

/-- Publication 1 declares object 7, requires placement 1 only, and commits.
A catch-up then installs its pointers on placement 2 without copying the
object. -/
def earlySchedule : List Event :=
  [ .base (.create 1 none [1] 0), .base (.declare 1 7), .base (.present 1 1 7),
    .base (.openPointers 1 0), .base (.beginAdvance 1 1 1), .base (.dispatch 1 1 1),
    .base (.land 1), .base (.settle 1), .base (.finalize 1 1 1), .base (.commit 1 1),
    .catchBegin 2, .catchDispatch 2, .catchLand 2, .catchSettle 2, .catchFinish 2 ]

/-- With a catch-up that does not wait for the objects, placement 2 serves
the head's pointers and does not hold the object the head declares. -/
theorem pointers_before_objects :
    ∃ s, Star (StepEarly .standard) (State.initial [1, 2]) s ∧
      servable s.pub 2 ∧ ¬ holdsObjects s 2 1 :=
  ⟨run (apply .standard) (State.initial [1, 2]) earlySchedule,
    star_run (allowed := AllowedEarly) (by decide), by decide, by decide⟩

/-! ## Pruning by state alone -/

/-- The guard with a prune that only requires the row to be retired. -/
def AllowedLoose (s : State) : Event → Prop
  | .prune id => s.pub.phase id = some .retired
  | e => Allowed s e

/-- The weakened guard is decided by evaluating it. -/
instance (s : State) (e : Event) : Decidable (AllowedLoose s e) := by
  cases e <;> unfold AllowedLoose <;> infer_instance

/-- The effect with a prune that deletes the row and touches nothing else. -/
def applyLoose (tm : Timing) (s : State) : Event → State
  | .prune id =>
    { s with pub := { s.pub with phase := fun j => if j = id then none else s.pub.phase j } }
  | e => apply tm s e

/-- One step with the prune that looks at the row's state alone. -/
def StepLoose (tm : Timing) (s t : State) : Prop :=
  ∃ e, AllowedLoose s e ∧ t = applyLoose tm s e

/-- Publication 1 is installed on placements 1 and 2. Publication 2 requires
placement 1 only and commits, so publication 1 is retired and placement 2
still names it. Publication 3 requires both placements and marks placement 2
pending, recording publication 1 as what to restore. Publication 1 is pruned.
Publication 3 is aborted and recovery restores placement 2. -/
def looseSchedule : List Event :=
  [ .base (.create 1 none [1, 2] 0), .base (.openPointers 1 0),
    .base (.beginAdvance 1 1 1), .base (.dispatch 1 1 1), .base (.land 1), .base (.settle 1),
    .base (.finalize 1 1 1),
    .base (.beginAdvance 1 1 2), .base (.dispatch 1 1 2), .base (.land 2), .base (.settle 2),
    .base (.finalize 1 1 2), .base (.commit 1 1),
    .base (.create 2 (some 1) [1] 0), .base (.openPointers 2 0),
    .base (.beginAdvance 2 2 1), .base (.dispatch 2 2 1), .base (.land 1), .base (.settle 1),
    .base (.finalize 2 2 1), .base (.commit 2 2),
    .base (.create 3 (some 2) [1, 2] 0), .base (.openPointers 3 0), .base (.beginAdvance 3 3 2),
    .prune 1,
    .base (.abort 3 3), .base (.restoreDispatch 3 2), .base (.land 2), .base (.settle 2),
    .base (.restoreFinish 3 2) ]

/-- With a prune that looks at the row's state alone, recovery reinstalls the
pointers of a publication whose row is gone: placement 2's watermark and its
store name publication 1, and there is no publication 1. -/
theorem prune_by_state_strands_restore :
    ∃ s, Star (StepLoose .standard) (State.initial [1, 2]) s ∧
      s.pub.phase 1 = none ∧ (s.pub.wm 2).mutable = some 1 ∧ s.pub.pointer 2 = some 1 :=
  ⟨run (applyLoose .standard) (State.initial [1, 2]) looseSchedule,
    star_run (allowed := AllowedLoose) (by decide), by decide, by decide, by decide⟩

/-! ## Ids checked against rows only -/

/-- The guard with a `create` that only requires that no row has the id. -/
def AllowedReuse (s : State) : Event → Prop
  | .base (.create id parent required now) =>
    Publication.Allowed s.pub (.create id parent required now)
  | e => Allowed s e

/-- The weakened guard is decided by evaluating it. -/
instance (s : State) (e : Event) : Decidable (AllowedReuse s e) := by
  cases e with
  | base e => cases e <;> unfold AllowedReuse <;> infer_instance
  | _ => unfold AllowedReuse <;> infer_instance

/-- One step with ids checked against rows only. -/
def StepReuse (tm : Timing) (s t : State) : Prop :=
  ∃ e, AllowedReuse s e ∧ t = apply tm s e

/-- Publication 1 commits, publication 2 commits after it, and publication 1,
now retired, is pruned. -/
def retireSchedule : List Event :=
  [ .base (.create 1 none [1] 0), .base (.openPointers 1 0), .base (.beginAdvance 1 1 1),
    .base (.dispatch 1 1 1), .base (.land 1), .base (.settle 1), .base (.finalize 1 1 1),
    .base (.commit 1 1),
    .base (.create 2 (some 1) [1] 0), .base (.openPointers 2 0), .base (.beginAdvance 2 2 1),
    .base (.dispatch 2 2 1), .base (.land 1), .base (.settle 1), .base (.finalize 2 2 1),
    .base (.commit 2 2) ]

/-- The retired publication 1 is pruned, and a new publication is created
under the id 1 and committed. -/
def reuseSchedule : List Event :=
  [ .prune 1,
    .base (.create 1 (some 2) [1] 0), .base (.openPointers 1 0), .base (.beginAdvance 1 3 1),
    .base (.dispatch 1 3 1), .base (.land 1), .base (.settle 1), .base (.finalize 1 3 1),
    .base (.commit 1 3) ]

/-- Without the counter, publication 1 is retired, is pruned, and is then the
head again. -/
theorem unminted_id_is_reused :
    ∃ s t, Star (StepReuse .standard) (State.initial [1]) s ∧
      s.pub.phase 1 = some .retired ∧ Star (StepReuse .standard) s t ∧ t.pub.head = some 1 :=
  ⟨run (apply .standard) (State.initial [1]) retireSchedule,
    run (apply .standard) (run (apply .standard) (State.initial [1]) retireSchedule) reuseSchedule,
    star_run (allowed := AllowedReuse) (by decide), by decide,
    star_run (allowed := AllowedReuse) (by decide), by decide⟩

end Hub.Publish.Upkeep
