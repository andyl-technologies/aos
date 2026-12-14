import Crucible.Core.Machine

/-!
# `MirroredFaultActionSink` canonical-shadow mirror invariant

Formal model of `MirroredFaultActionSink` coupling live backend adapter state
with canonical shadow `TransactionalFaultAdapters` state matching
`crates/crucible/crucible-engine/src/model/fault_signal/adapter_runtime/mirrored.rs`.

## Theorems

* `Inv.reach`: every reachable state preserves `liveEffects = shadowEffects`.
* `live_equals_shadow_after_commit`: after any committed transaction on a
  reachable state, `liveEffects = shadowEffects`.
* `abort_preserves_committed_mirror`: aborting a prepared batch leaves both
  `liveEffects` and `shadowEffects` untouched and equal.
* `can_reach_committed_mirror`: reachability of a committed mirrored batch.
* `skipShadowMirror_diverges`: weakened-rules counterexample showing that
  skipping the shadow mirror update on commit causes `liveEffects ≠ shadowEffects`.
-/

namespace Crucible.Engine.FaultSignal.MirroredSink

open Crucible

/-! ## Part 1: Rules, state, events, and machine -/

/-- Policy knobs for mirrored action sink commits. -/
structure Rules where
  /-- Mirror every committed action batch into the canonical shadow state. -/
  mirrorShadowOnCommit : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set that commits to live backend without mirroring to shadow. -/
def skipShadowMirror : Rules := { mirrorShadowOnCommit := false }

/-- State of the mirrored fault action sink. -/
structure State where
  /-- Staged action identifiers awaiting commit or abort (`none` when idle). -/
  preparedBatch : Option (List Nat)
  /-- Committed action log applied to the live backend. -/
  liveEffects : List Nat
  /-- Committed action log mirrored into the canonical shadow adapter state. -/
  shadowEffects : List Nat
  /-- Number of committed mirrored batches. -/
  commitCount : Nat
  /-- Number of aborted prepared batches. -/
  abortCount : Nat
  deriving DecidableEq, Repr

/-- Initial empty mirrored sink state. -/
def State.init : State where
  preparedBatch := none
  liveEffects := []
  shadowEffects := []
  commitCount := 0
  abortCount := 0

/-- Events on the mirrored fault action sink. -/
inductive Event where
  /-- Prepare a non-empty action batch in both backend and shadow. -/
  | prepareBatch (actions : List Nat)
  /-- Commit the prepared action batch to live and shadow. -/
  | commitBatch
  /-- Abort the prepared action batch cleanly on both sides. -/
  | abortBatch
  deriving DecidableEq, Repr

/-- Structured refusals for mirrored sink operations. -/
inductive Refusal where
  /-- Another transaction is already prepared. -/
  | transactionPending
  /-- Cannot prepare an empty action batch. -/
  | emptyBatch
  /-- No prepared transaction exists to commit or abort. -/
  | noPreparedTransaction
  deriving DecidableEq, Repr, BEq

/-- Guard predicate. -/
def AllowedWith (_rules : Rules) (s : State) : Event → Prop
  | .prepareBatch actions => s.preparedBatch = none ∧ actions ≠ []
  | .commitBatch => s.preparedBatch.isSome = true
  | .abortBatch => s.preparedBatch.isSome = true

/-- Executable guard check. -/
def checkWith (_rules : Rules) (s : State) : Event → Except Refusal Unit
  | .prepareBatch actions =>
    if s.preparedBatch.isSome then .error .transactionPending
    else if actions.isEmpty then .error .emptyBatch
    else .ok ()
  | .commitBatch =>
    if s.preparedBatch.isSome then .ok () else .error .noPreparedTransaction
  | .abortBatch =>
    if s.preparedBatch.isSome then .ok () else .error .noPreparedTransaction

/-- Soundness of `checkWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event)
    (h : checkWith rules s e = .ok ()) : AllowedWith rules s e := by
  cases e with
  | prepareBatch actions =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hp : s.preparedBatch with
    | some _ => simp [hp] at h
    | none =>
      simp only [hp, Option.isSome_none, Bool.false_eq_true, ↓reduceIte] at h
      cases actions with
      | nil => simp at h
      | cons _ _ => exact ⟨rfl, by intro hnil; cases hnil⟩
  | commitBatch =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hp : s.preparedBatch <;> simp [hp] at h ⊢
  | abortBatch =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hp : s.preparedBatch <;> simp [hp] at h ⊢

/-- Total transition function parameterized by `rules`. -/
def applyWith (rules : Rules) (s : State) : Event → State
  | .prepareBatch actions =>
    { s with preparedBatch := some actions }
  | .commitBatch =>
    match s.preparedBatch with
    | none => s
    | some actions =>
      { s with
        preparedBatch := none
        liveEffects := s.liveEffects ++ actions
        shadowEffects :=
          if rules.mirrorShadowOnCommit then s.shadowEffects ++ actions else s.shadowEffects
        commitCount := s.commitCount + 1 }
  | .abortBatch =>
    { s with
      preparedBatch := none
      abortCount := s.abortCount + 1 }

/-- Production transition function. -/
def apply (s : State) (e : Event) : State :=
  applyWith {} s e

/-- `StepMachine` parameterized by `rules`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := applyWith rules
  check := checkWith rules
  check_sound := checkWith_sound rules

/-- Production mirrored sink step machine. -/
def machine : StepMachine State Event Refusal :=
  machineWith {}

/-- One-step relation under `rules`. -/
abbrev stepWith (rules : Rules) : State → State → Prop :=
  (machineWith rules).step

/-- Production one-step relation. -/
abbrev step : State → State → Prop :=
  machine.step

/-! ## Part 2: Mirror invariant and safety theorems -/

/-- Inductive invariant: live backend state always equals canonical shadow state. -/
structure Inv (s : State) : Prop where
  /-- Live and shadow committed action logs are bit-identical. -/
  mirrorEqual : s.liveEffects = s.shadowEffects

/-- Initial state satisfies `Inv`. -/
theorem Inv.init : Inv State.init where
  mirrorEqual := rfl

/-- Every production step preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : MirroredSink.step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine, machineWith] at hallow ⊢
  cases e with
  | prepareBatch actions =>
    exact { mirrorEqual := hinv.mirrorEqual }
  | commitBatch =>
    dsimp only [applyWith]
    cases s.preparedBatch with
    | none => exact { mirrorEqual := hinv.mirrorEqual }
    | some actions =>
      exact { mirrorEqual := by simp [hinv.mirrorEqual] }
  | abortBatch =>
    exact { mirrorEqual := hinv.mirrorEqual }

/-- Every reachable state satisfies `Inv`. -/
theorem Inv.reach {s : State} (r : Star MirroredSink.step State.init s) : Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) r Inv.init

/-- Live backend state equals canonical shadow state after any reachable commit. -/
theorem live_equals_shadow_after_commit {s : State} (r : Star MirroredSink.step State.init s)
    (hready : s.preparedBatch.isSome = true) :
    (apply s .commitBatch).liveEffects = (apply s .commitBatch).shadowEffects := by
  have hstep : MirroredSink.step s (apply s .commitBatch) := ⟨.commitBatch, hready, rfl⟩
  exact (Inv.reach (Star.tail r hstep)).mirrorEqual

/-- Aborting a prepared batch preserves both `liveEffects` and `shadowEffects`. -/
theorem abort_preserves_committed_mirror (s : State) :
    (apply s .abortBatch).liveEffects = s.liveEffects ∧
      (apply s .abortBatch).shadowEffects = s.shadowEffects :=
  ⟨rfl, rfl⟩

/-- Liveness: a committed mirrored batch is reachable from `State.init`. -/
theorem can_reach_committed_mirror :
    CanReach MirroredSink.step
      (fun s => s.commitCount = 1 ∧ s.liveEffects = [10, 20] ∧ s.shadowEffects = [10, 20])
      State.init := by
  let s1 := apply State.init (.prepareBatch [10, 20])
  let s2 := apply s1 .commitBatch
  have h1 : MirroredSink.step State.init s1 :=
    ⟨.prepareBatch [10, 20], ⟨rfl, by decide⟩, rfl⟩
  have h2 : MirroredSink.step s1 s2 := ⟨.commitBatch, rfl, rfl⟩
  exact CanReach.after h1 (CanReach.after h2 (CanReach.now ⟨rfl, rfl, rfl⟩))

/-! ## Part 3: Weakened-rules counterexample -/

/-- Under `skipShadowMirror`, committing a batch updates `liveEffects` without
mirroring to `shadowEffects`, diverging the two states and violating `Inv`. -/
theorem skipShadowMirror_diverges :
    ∃ s, Star (stepWith skipShadowMirror) State.init s ∧
      s.liveEffects ≠ s.shadowEffects ∧ ¬ Inv s := by
  let s0 := State.init
  let s1 := applyWith skipShadowMirror s0 (.prepareBatch [7])
  let s2 := applyWith skipShadowMirror s1 .commitBatch
  have h1 : stepWith skipShadowMirror s0 s1 := ⟨.prepareBatch [7], ⟨rfl, by decide⟩, rfl⟩
  have h2 : stepWith skipShadowMirror s1 s2 := ⟨.commitBatch, rfl, rfl⟩
  refine ⟨s2, Star.head h1 (Star.single h2), by decide, ?_⟩
  intro hinv
  have heq := hinv.mirrorEqual
  simp [s2, s1, s0, applyWith, State.init, skipShadowMirror] at heq

end Crucible.Engine.FaultSignal.MirroredSink
