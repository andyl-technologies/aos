import Hub.Publish.RestoreInvariant

/-!
# Registry publication across a database restore: why each rule is there

Each section drops one rule of `Hub.Publish.Restore` and exhibits a concrete
run that reaches a state the full design excludes. The reference executable
replays the same schedules against the full design, where the offending step
is refused.

* **A restore that only replaces the rows.** If a restore puts the captured
  rows back and does nothing else (no new incarnation, no reconciling mode,
  no check of where a publication was created), a publication that was
  writing pointers at the capture can be committed again after later heads
  were published. The registry's head then names it while the stores hold
  the pointers of a later head, and the placement is served as if it held
  the head.
* **Steps that name no incarnation.** If the token a publisher presents is
  only the slot's epoch, a publisher from before the restore holds a number
  the restored registry will issue again. Once it does, the old publisher's
  step is accepted on a different publication.
* **No generation floor.** If reconciliation does not raise the generation
  counter above what the stores name, a new publication is given the
  generation of one the database has forgotten. Its pointer write is lost,
  the read-back finds the forgotten publication's pointers under the same
  generation, and the placement is recorded verified.

## Theorems

* `unreconciled_restore_commits_over_newer_head`: with a restore that only
  replaces the rows, a restored `writing_pointers` publication commits over a
  head published after the capture, and a placement is served as the head
  while holding other pointers.
* `incarnation_blind_token_accepted`: when steps do not name an incarnation,
  a token issued before the restore is accepted on a different publication
  created after it.
* `unfloored_generation_verifies_old_pointers`: without the generation floor
  a new publication is verified against the pointers of a lost one.
-/

namespace Hub.Publish.Restore

open Hub.Publish.Publication (Timing)

/-! ## A restore that only replaces the rows -/

/-- The guard with no restore fence: a publication step needs only what the
publication protocol asks. -/
def AllowedNaive (s : State) : Event → Prop
  | .pub _ e => Publication.Allowed s.db e
  | e => Allowed s e

/-- The weakened guard is decided by evaluating it. -/
instance (s : State) (e : Event) : Decidable (AllowedNaive s e) := by
  cases e <;> unfold AllowedNaive <;> infer_instance

/-- The effect with a restore that puts the captured rows back and changes
nothing else. -/
def applyNaive (tm : Timing) (s : State) : Event → State
  | .restore =>
    match s.capture with
    | some c => { s with db := { c.rows with pointer := s.db.pointer, op := s.db.op } }
    | none => s
  | e => apply tm s e

/-- One step with the restore that only replaces the rows. -/
def StepNaive (tm : Timing) (s t : State) : Prop :=
  ∃ e, AllowedNaive s e ∧ t = applyNaive tm s e

/-- Publication 1 installs its pointers and the backup is taken before its
commit. It commits; publication 2 is published on top of it. The backup is
restored and the commit of publication 1 is sent again. -/
def naiveSchedule : List Event :=
  [ .pub 0 (.create 1 none [1] 0), .pub 0 (.openPointers 1 0), .pub 0 (.beginAdvance 1 1 1),
    .pub 0 (.dispatch 1 1 1), .pub 0 (.land 1), .pub 0 (.settle 1), .pub 0 (.finalize 1 1 1),
    .capture, .pub 0 (.commit 1 1),
    .pub 0 (.create 2 (some 1) [1] 0), .pub 0 (.openPointers 2 0), .pub 0 (.beginAdvance 2 2 1),
    .pub 0 (.dispatch 2 2 1), .pub 0 (.land 1), .pub 0 (.settle 1), .pub 0 (.finalize 2 2 1),
    .pub 0 (.commit 2 2),
    .restore, .pub 0 (.commit 1 1) ]

/-- With a restore that only replaces the rows, a publication that was
writing pointers at the capture commits after a later head was published.
The head names publication 1, the placement's store holds the pointers of
publication 2, and the placement is served as holding the head. -/
theorem unreconciled_restore_commits_over_newer_head :
    ∃ s, Star (StepNaive .standard) (State.initial [1]) s ∧
      s.db.head = some 1 ∧ s.db.pointer 1 = some 2 ∧ Publication.servable s.db 1 :=
  ⟨run (applyNaive .standard) (State.initial [1]) naiveSchedule,
    star_run (allowed := AllowedNaive) (by decide), by decide, by decide, by decide⟩

/-! ## Steps that name no incarnation -/

/-- The guard when a step does not name its caller's incarnation: every
caller is taken for the admitted one. -/
def AllowedBlind (s : State) : Event → Prop
  | .pub _ e => gate s s.authority.current e ∧ Publication.Allowed s.db e
  | e => Allowed s e

/-- The weakened guard is decided by evaluating it. -/
instance (s : State) (e : Event) : Decidable (AllowedBlind s e) := by
  cases e <;> unfold AllowedBlind <;> infer_instance

/-- One step when steps name no incarnation. -/
def StepBlind (tm : Timing) (s t : State) : Prop :=
  ∃ e, AllowedBlind s e ∧ t = apply tm s e

/-- The backup is taken of an empty registry. A publisher creates publication
1 and takes the slot with token 1. The backup is restored and reconciled. A
new publisher creates another publication with generation 1, which no store
names, and takes the slot: the restored epoch issues token 1 again. -/
def blindSchedule : List Event :=
  [ .capture, .pub 0 (.create 1 none [1] 0), .pub 0 (.openPointers 1 0), .restore, .reconcile,
    .pub 1 (.create 1 none [1] 0), .pub 1 (.openPointers 1 0) ]

/-- When steps name no incarnation, the token of the publisher from before
the restore is accepted on the publication created after it; the full design
refuses the same step. -/
theorem incarnation_blind_token_accepted :
    ∃ s, Star (StepBlind .standard) (State.initial [1]) s ∧
      s.authority.current = 1 ∧ s.born 1 = 1 ∧
      AllowedBlind s (.pub 0 (.beginAdvance 1 1 1)) ∧
      ¬ Allowed s (.pub 0 (.beginAdvance 1 1 1)) :=
  ⟨run (apply .standard) (State.initial [1]) blindSchedule,
    star_run (allowed := AllowedBlind) (by decide), by decide, by decide, by decide, by decide⟩

/-! ## No generation floor -/

/-- The effect with a reconciliation that leaves the generation counter as
the backup had it. -/
def applyUnfloored (tm : Timing) (s : State) : Event → State
  | .reconcile => { s with db := reconciled s.db, mode := .normal }
  | e => apply tm s e

/-- One step with the reconciliation that sets no generation floor. -/
def StepUnfloored (tm : Timing) (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = applyUnfloored tm s e

/-- The backup is taken of an empty registry. Publication 1 writes its
pointers to placement 1. The backup is restored and reconciled. A new
publication is created with generation 1 again; its pointer write is lost,
and its publisher verifies the placement. -/
def unflooredSchedule : List Event :=
  [ .capture, .pub 0 (.create 1 none [1] 0), .pub 0 (.openPointers 1 0),
    .pub 0 (.beginAdvance 1 1 1), .pub 0 (.dispatch 1 1 1), .pub 0 (.land 1),
    .restore, .reconcile,
    .pub 1 (.create 1 none [1] 0), .pub 1 (.openPointers 1 0), .pub 1 (.beginAdvance 1 1 1),
    .pub 1 (.dispatch 1 1 1), .pub 1 (.lose 1), .pub 1 (.settle 1), .pub 1 (.finalize 1 1 1) ]

/-- Without the generation floor, the new publication with generation 1 is
recorded verified on a placement that never received its pointers: the store
still holds those of the publication the restore forgot. -/
theorem unfloored_generation_verifies_old_pointers :
    ∃ s, Star (StepUnfloored .standard) (State.initial [1]) s ∧
      s.born 1 = 1 ∧ (s.db.wm 1).mutable = some 1 ∧ s.db.op 1 = none :=
  ⟨run (applyUnfloored .standard) (State.initial [1]) unflooredSchedule,
    star_run (allowed := Allowed) (by decide), by decide, by decide, by decide⟩

end Hub.Publish.Restore
