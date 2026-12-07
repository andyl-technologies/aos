import Hub.Publish.PlacementsSafety

/-!
# Adding and removing a placement: why each rule is there

Three rules of `Hub.Publish.Placements` are each replaced by a weaker one,
and a run of the weakened system reaches a state the real one never does. In
two of them a placement that reads are routed to serves the head's pointers
while its store lacks an object the head declares. In the third an object a
retained release still needs is in no store at all.

## Theorems

* `required_before_caught_up`: if a new placement may be required before it
  serves the head, a publication that keeps an object of its parent commits
  on a placement that never received the object.
* `caught_up_rule_refuses`: the real rule refuses that `create`.
* `last_copy_removed`: if a removal does not look for another copy, the only
  copy of a pinned publication's object goes with the placement.
* `last_copy_rule_refuses`: the real rule refuses that removal, and accepts
  it once the object was copied to the other placement.
* `reused_id_inherits_records`: if a removed placement's id may be attached
  again, the new placement inherits the old one's presence records and
  catches up without receiving anything.
* `removed_id_refused`: the real rule refuses that `attach`.
-/

namespace Hub.Publish.Placements

open Hub.Publish.Publication (Timing servable)
open Hub.Publish.Upkeep (headDeclares)

/-! ## Required before caught up -/

/-- The guard with a `create` that only requires its placements to be
attached. -/
def AllowedEarly (s : State) : Event → Prop
  | .up (.base (.create id parent required now)) =>
    Upkeep.Allowed s.up (.base (.create id parent required now)) ∧ ∀ p ∈ required, attached s p
  | e => Allowed s e

/-- The weakened guard is decided by evaluating it. -/
instance (s : State) (e : Event) : Decidable (AllowedEarly s e) := by
  cases e with
  | up e =>
    cases e with
    | base b => cases b <;> unfold AllowedEarly <;> infer_instance
    | _ => unfold AllowedEarly <;> infer_instance
  | _ => unfold AllowedEarly <;> infer_instance

/-- One step with the weakened `create`. -/
def StepEarly (tm : Timing) (s t : State) : Prop :=
  ∃ e, AllowedEarly s e ∧ t = apply tm s e

/-- Publication 1 declares object 7, uploads it to placement 1, and becomes
the head. Placement 2 is attached. -/
def firstHead : List Event :=
  [ .up (.base (.create 1 none [1] 0)), .up (.base (.declare 1 7)), .up (.base (.present 1 1 7)),
    .up (.base (.openPointers 1 0)), .up (.base (.beginAdvance 1 1 1)),
    .up (.base (.dispatch 1 1 1)), .up (.base (.land 1)), .up (.base (.settle 1)),
    .up (.base (.finalize 1 1 1)), .up (.base (.commit 1 1)), .attach 2 ]

/-- Publication 2 is created against publication 1 and requires only the new
placement. It keeps object 7 and records it present there without an upload,
as it may for an object of its parent. It installs its pointers on placement
2 and commits. -/
def earlySchedule : List Event :=
  [ .up (.base (.create 2 (some 1) [2] 0)), .up (.base (.declare 2 7)), .carry 2 2 7,
    .up (.base (.openPointers 2 0)), .up (.base (.beginAdvance 2 2 2)),
    .up (.base (.dispatch 2 2 2)), .up (.base (.land 2)), .up (.base (.settle 2)),
    .up (.base (.finalize 2 2 2)), .up (.base (.commit 2 2)) ]

/-- With a `create` that does not wait for the placement to catch up, reads
are routed to placement 2, the head declares object 7, and object 7 is not
in placement 2's store. -/
theorem required_before_caught_up :
    ∃ s, Star (StepEarly .standard) (State.initial [1]) s ∧
      routable s 2 ∧ headDeclares s.up.pub 7 ∧ (2, 7) ∉ s.stored :=
  ⟨run (apply .standard) (State.initial [1]) (firstHead ++ earlySchedule),
    star_run (allowed := AllowedEarly) (by decide), by decide, by decide, by decide⟩

/-- The real rule refuses the `create`: placement 2 does not serve the
head. -/
theorem caught_up_rule_refuses :
    ¬ Allowed (run (apply .standard) (State.initial [1]) firstHead)
      (.up (.base (.create 2 (some 1) [2] 0))) := by
  decide

/-! ## Removing the last copy -/

/-- The guard with a removal that does not look for another copy. -/
def AllowedRash (s : State) : Event → Prop
  | .remove p => p ∈ s.draining ∧ unrequired s p ∧ quiet s p
  | e => Allowed s e

/-- The weakened guard is decided by evaluating it. -/
instance (s : State) (e : Event) : Decidable (AllowedRash s e) := by
  cases e <;> unfold AllowedRash <;> infer_instance

/-- One step with the weakened removal. -/
def StepRash (tm : Timing) (s t : State) : Prop :=
  ∃ e, AllowedRash s e ∧ t = apply tm s e

/-- Publication 1 declares object 7, uploads it to placement 1 only, becomes
the head, and is pinned by a retained release. Publication 2 declares
nothing and replaces it as the head on placement 1. Placement 2 catches up
to publication 2, for which it needs no object. Placement 1 is drained. -/
def pinnedSchedule : List Event :=
  [ .up (.base (.create 1 none [1] 0)), .up (.base (.declare 1 7)), .up (.base (.present 1 1 7)),
    .up (.base (.openPointers 1 0)), .up (.base (.beginAdvance 1 1 1)),
    .up (.base (.dispatch 1 1 1)), .up (.base (.land 1)), .up (.base (.settle 1)),
    .up (.base (.finalize 1 1 1)), .up (.base (.commit 1 1)), .up (.pin 1),
    .up (.base (.create 2 (some 1) [1] 0)), .up (.base (.openPointers 2 0)),
    .up (.base (.beginAdvance 2 2 1)), .up (.base (.dispatch 2 2 1)), .up (.base (.land 1)),
    .up (.base (.settle 1)), .up (.base (.finalize 2 2 1)), .up (.base (.commit 2 2)),
    .up (.catchBegin 2), .up (.catchDispatch 2), .up (.catchLand 2), .up (.catchSettle 2),
    .up (.catchFinish 2), .drain 1 ]

/-- With a removal that does not look for another copy, publication 1 is
still pinned, still declares object 7, and no store holds anything. -/
theorem last_copy_removed :
    ∃ s, Star (StepRash .standard) (State.initial [1, 2]) s ∧
      1 ∈ protectedIds s ∧ 7 ∈ (s.up.pub.pubs 1).objects ∧ s.stored = [] :=
  ⟨run (apply .standard) (State.initial [1, 2]) (pinnedSchedule ++ [.remove 1]),
    star_run (allowed := AllowedRash) (by decide), by decide, by decide, by decide⟩

/-- The real rule refuses the removal while placement 1 holds the only copy,
and accepts it once object 7 was copied to placement 2. -/
theorem last_copy_rule_refuses :
    ¬ Allowed (run (apply .standard) (State.initial [1, 2]) pinnedSchedule) (.remove 1) ∧
      Allowed (run (apply .standard) (State.initial [1, 2]) (pinnedSchedule ++ [.relocate 2 7]))
        (.remove 1) := by
  decide

/-! ## Using a removed id again -/

/-- The guard with an `attach` that only requires the id not to be a
placement of the registry now. -/
def AllowedReuse (s : State) : Event → Prop
  | .attach p => p ∉ s.up.pub.placements
  | e => Allowed s e

/-- The weakened guard is decided by evaluating it. -/
instance (s : State) (e : Event) : Decidable (AllowedReuse s e) := by
  cases e <;> unfold AllowedReuse <;> infer_instance

/-- One step with the weakened `attach`. -/
def StepReuse (tm : Timing) (s t : State) : Prop :=
  ∃ e, AllowedReuse s e ∧ t = apply tm s e

/-- Publication 1 declares object 7, uploads it to placements 1 and 2, and
becomes the head on both. Placement 2 is drained and removed; its store is
gone. -/
def removedSchedule : List Event :=
  [ .up (.base (.create 1 none [1, 2] 0)), .up (.base (.declare 1 7)),
    .up (.base (.present 1 1 7)), .up (.base (.present 1 2 7)), .up (.base (.openPointers 1 0)),
    .up (.base (.beginAdvance 1 1 1)), .up (.base (.dispatch 1 1 1)), .up (.base (.land 1)),
    .up (.base (.settle 1)), .up (.base (.finalize 1 1 1)),
    .up (.base (.beginAdvance 1 1 2)), .up (.base (.dispatch 1 1 2)), .up (.base (.land 2)),
    .up (.base (.settle 2)), .up (.base (.finalize 1 1 2)), .up (.base (.commit 1 1)),
    .drain 2, .remove 2 ]

/-- A new, empty placement is attached under the id 2 and catches up. The
catch-up finds publication 1's record that placement 2 holds object 7 and
copies nothing. -/
def reuseSchedule : List Event :=
  [ .attach 2, .up (.catchBegin 2), .up (.catchDispatch 2), .up (.catchLand 2),
    .up (.catchSettle 2), .up (.catchFinish 2) ]

/-- With an `attach` that accepts a removed id, reads are routed to the new
placement 2, the head declares object 7, and object 7 is not in its
store. -/
theorem reused_id_inherits_records :
    ∃ s, Star (StepReuse .standard) (State.initial [1, 2]) s ∧
      routable s 2 ∧ headDeclares s.up.pub 7 ∧ (2, 7) ∉ s.stored :=
  ⟨run (apply .standard) (State.initial [1, 2]) (removedSchedule ++ reuseSchedule),
    star_run (allowed := AllowedReuse) (by decide), by decide, by decide, by decide⟩

/-- The real rule refuses to attach the removed id. -/
theorem removed_id_refused :
    ¬ Allowed (run (apply .standard) (State.initial [1, 2]) removedSchedule) (.attach 2) := by
  decide

end Hub.Publish.Placements
