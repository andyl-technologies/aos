import Hub.Publish.RegistryInvariant

/-!
# One registry: why freezing a stage takes the pointer slot

A staged release that is `releasing` must finish: its publication cannot be
aborted or expired (`frozen_publication_cannot_fail`), because the release
may already be public. That rule is only safe if a frozen stage can always
finish. In `Hub.Publish.Registry` it can, because the freeze and the opening
of the pointer phase are one transaction (`stageFreeze`), so a frozen stage's
publication holds the pointer slot (`frozen_holds_slot`) and no other
publication can commit ahead of it.

This module weakens that one rule. `AllowedLoose` also lets the stage be
frozen by itself, leaving its publication `preparing`, as two transactions
would. Another publication, created against the same head, then opens its
pointer phase and commits. The frozen stage's publication now has a parent
that is no longer the head: it can never open its pointer phase
(`stale_parent_cannot_open`), and it can never be failed. The stage is
`releasing` forever and its publication is `preparing` forever, holding a
write ticket that blocks every change of writer.

## Theorems

* `frozen_publication_cannot_fail`: the publication of a frozen stage is
  neither aborted nor expired.
* `stale_parent_cannot_open`: a publication whose parent is not the head
  opens no pointer phase, alone or through the freeze.
* `frozen_before_slot_strands_stage`: with the freeze as its own
  transaction, a run reaches a frozen stage whose publication can neither
  open its pointer phase nor be failed.
-/

namespace Hub.Publish.Registry

variable {tm : Timing}

/-- The publication a frozen stage is bound to cannot be aborted or expired:
the stage's own rule refuses to record the failure. -/
theorem frozen_publication_cannot_fail {s : State} {id : Nat} (bound : s.stagePub = some id)
    (frozen : s.stage.phase = some .releasing) (token now : Nat) :
    ¬ Allowed tm s (.publication (.abort id token)) ∧
      ¬ Allowed tm s (.publication (.expire id now)) := by
  constructor <;> intro allowed <;> have refused := allowed.2.2.2.2.2.2 <;>
    simp [stagedPart, effect, pubEffect, bound, accepted, Staged.Allowed, frozen] at refused

/-- A publication whose parent is no longer the head opens no pointer phase,
by itself or through the stage's freeze. -/
theorem stale_parent_cannot_open {s : State} {id : Nat} (bound : s.stagePub = some id)
    (stale : (s.pub.pubs id).parent ≠ s.pub.head) (now : Nat) :
    ¬ Allowed tm s (.publication (.openPointers id now)) ∧ ¬ Allowed tm s (.stageFreeze now) := by
  constructor <;> intro allowed <;> have refused := allowed.2.1 <;>
    simp [pubPart, bound, accepted, Publication.Allowed, stale] at refused

/-- The guard with the stage's freeze also allowed as a transaction of its
own, which leaves the stage's publication `preparing`. -/
def AllowedLoose (tm : Timing) (s : State) (e : Event) : Prop :=
  Allowed tm s e ∨
    match e with
    | .staged (.freeze now) => Staged.Allowed tm.staged s.stage (.freeze now)
    | _ => False

/-- The weakened guard is decided by evaluating it. -/
instance (tm : Timing) (s : State) (e : Event) : Decidable (AllowedLoose tm s e) := by
  unfold AllowedLoose; split <;> infer_instance

/-- One step with the freeze as a transaction of its own. -/
def StepLoose (tm : Timing) (s t : State) : Prop :=
  ∃ e, AllowedLoose tm s e ∧ t = apply tm s e

/-- The writer is confirmed. The stage gets a revision with publication 1,
and publication 2 is created against the same (empty) head with a sealed
manifest. The stage is frozen by itself. Publication 2 then opens its pointer
phase, installs its pointers, and commits. -/
def looseSchedule : List Event :=
  [ .authority (.fence 1 1), .authority (.recordFence 1), .authority (.confirm 1),
    .stageEdit 1 [1] 0,
    .publication (.create 2 none [1] 0),
    .manifest 2 (.begin 0 []), .manifest 2 (.seal 1 [1]),
    .staged (.freeze 0),
    .publication (.openPointers 2 0), .publication (.beginAdvance 2 1 1),
    .publication (.dispatch 2 1 1), .publication (.land 1), .publication (.settle 1),
    .publication (.finalize 2 1 1), .publication (.commit 2 1) ]

/-- With the freeze as a transaction of its own, a run reaches a registry
whose stage is frozen while its publication is still `preparing` against a
head that has since been replaced. That publication can neither open its
pointer phase nor be aborted or expired, at any token or clock reading: the
stage can never be released and the publication never ends. -/
theorem frozen_before_slot_strands_stage :
    ∃ s, Star (StepLoose .standard) (State.initial [1] ⟨1, 0, 0⟩) s ∧
      s.stage.phase = some .releasing ∧ s.stagePub = some 1 ∧
      s.pub.phase 1 = some .preparing ∧ s.pub.head = some 2 ∧
      ∀ token now,
        ¬ Allowed .standard s (.publication (.abort 1 token)) ∧
          ¬ Allowed .standard s (.publication (.expire 1 now)) ∧
          ¬ Allowed .standard s (.publication (.openPointers 1 now)) ∧
          ¬ Allowed .standard s (.stageFreeze now) := by
  refine ⟨run (apply .standard) (State.initial [1] ⟨1, 0, 0⟩) looseSchedule,
    star_run (allowed := AllowedLoose .standard) (by decide), by decide, by decide, by decide,
    by decide, ?_⟩
  intro token now
  have bound : (run (apply .standard) (State.initial [1] ⟨1, 0, 0⟩) looseSchedule).stagePub =
      some 1 := by decide
  have fail := frozen_publication_cannot_fail (tm := .standard) bound (by decide) token now
  have stuck := stale_parent_cannot_open (tm := .standard) bound (by decide) now
  exact ⟨fail.1, fail.2, stuck.1, stuck.2⟩

end Hub.Publish.Registry
