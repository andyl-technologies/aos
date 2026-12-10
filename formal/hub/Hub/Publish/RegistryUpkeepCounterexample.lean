import Hub.Publish.RegistryUpkeepSafety

/-!
# Registry retention: why a prune reads every reference

The prune rule of `Hub.Publish.RegistryUpkeep` deletes a retired publication
only when no row of the registry refers to it. This module weakens the rule
to "the publication is retired and no recovery needs it", the rule one would
write looking at the publication tables alone, and shows two runs that lose a
publication something still refers to.

## Theorems

* `prune_by_state_loses_floor_source`: with the weakened rule, a run reaches
  a registry whose channel floor and frontier are at a release whose source
  publication has no row. The rule of the model refuses that prune.
* `prune_by_state_loses_stage_publication`: with the weakened rule, a run
  reaches a registry whose stage is bound to a publication that has no row.
  The rule of the model refuses that prune.
-/

namespace Hub.Publish.RegistryUpkeep

/-- The guard with the prune reading the publication tables only. -/
def AllowedLoose (tm : Registry.Timing) (s : State) : Event → Prop
  | .prune id => s.reg.pub.phase id = some .retired ∧ id ∉ s.pruned ∧ restoreDead s id
  | e => Allowed tm s e

/-- The weakened guard is decided by evaluating it. -/
instance (tm : Registry.Timing) (s : State) (e : Event) : Decidable (AllowedLoose tm s e) := by
  unfold AllowedLoose; split <;> infer_instance

/-- One step under the weakened guard. -/
def StepLoose (tm : Registry.Timing) (s t : State) : Prop :=
  ∃ e, AllowedLoose tm s e ∧ t = apply tm s e

/-- The writer is confirmed. -/
def confirmWriter : List Event :=
  [ .registry (.authority (.fence 1 1)), .registry (.authority (.recordFence 1)),
    .registry (.authority (.confirm 1)) ]

/-- A publication is created against a head, its manifest sealed, its
pointers installed on placement 1 under a token, and committed. -/
def publish (id : Nat) (parent : Option Nat) (token : Nat) : List Event :=
  [ .registry (.publication (.create id parent [1] 0)),
    .registry (.manifest id (.begin 0 [])), .registry (.manifest id (.seal 1 [1])),
    .registry (.publication (.openPointers id 0)),
    .registry (.publication (.beginAdvance id token 1)),
    .registry (.publication (.dispatch id token 1)),
    .registry (.publication (.land 1)), .registry (.publication (.settle 1)),
    .registry (.publication (.finalize id token 1)),
    .registry (.publication (.commit id token)) ]

/-- Publication 1 is published and indexed; the index attests release 3 and
the channel advances to it. Publication 2 replaces publication 1, which is
then pruned. -/
def floorSchedule : List Event :=
  confirmWriter ++ publish 1 none 1 ++
    [ .registry (.index (.install 0 ⟨1, 101, 1, true, true⟩)), .registry (.attest 3),
      .registry (.advance 0 3) ] ++
    publish 2 (some 1) 2 ++ [.prune 1]

/-- With the prune reading the publication tables only, a run reaches a
registry whose channel floor and frontier are at release 3 while the
publication whose index attested release 3 has no row. The rule of the model
refuses the prune in the state before it. -/
theorem prune_by_state_loses_floor_source :
    ∃ s, Star (StepLoose .standard) (State.initial [1] ⟨1, 0, 0⟩) s ∧
      s.reg.channel.floor = 3 ∧ s.reg.channel.frontier = some 3 ∧ (3, 1) ∈ s.sources ∧
      (rows s).phase 1 = none ∧
      ¬ Allowed .standard
          (run (apply .standard) (State.initial [1] ⟨1, 0, 0⟩) floorSchedule.dropLast)
          (.prune 1) :=
  ⟨run (apply .standard) (State.initial [1] ⟨1, 0, 0⟩) floorSchedule,
    star_run (allowed := AllowedLoose .standard) (by decide), by decide, by decide, by decide,
    by decide, by decide⟩

/-- The stage gets a revision with publication 1, which is given up and
retired while the stage is still bound to it, and then pruned. -/
def stageSchedule : List Event :=
  confirmWriter ++
    [ .registry (.stageEdit 1 [1] 0), .registry (.publication (.abort 1 0)),
      .registry (.publication (.retire 1)), .prune 1 ]

/-- With the prune reading the publication tables only, a run reaches a
registry whose stage is bound to a publication that has no row. The rule of
the model refuses the prune in the state before it. -/
theorem prune_by_state_loses_stage_publication :
    ∃ s, Star (StepLoose .standard) (State.initial [1] ⟨1, 0, 0⟩) s ∧
      s.reg.stagePub = some 1 ∧ (rows s).phase 1 = none ∧
      ¬ Allowed .standard
          (run (apply .standard) (State.initial [1] ⟨1, 0, 0⟩) stageSchedule.dropLast)
          (.prune 1) :=
  ⟨run (apply .standard) (State.initial [1] ⟨1, 0, 0⟩) stageSchedule,
    star_run (allowed := AllowedLoose .standard) (by decide), by decide, by decide, by decide⟩

end Hub.Publish.RegistryUpkeep
