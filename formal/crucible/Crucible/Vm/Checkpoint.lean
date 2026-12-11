import Crucible.Core.Machine

/-!
# Exact checkpoint epochs and `!= PAUSED` invalidation

Formal 6-part model of `QmpCheckpointEpochState` from
`crates/crucible/crucible-qemu-host/src/qmp/ram_delta.rs`:

1. **State & Rules**: QEMU `VmRunState` (`paused`, `running`, `inmigrate`,
   `shutdown`, `internalError`), monotonic `epochGeneration`, committed and
   active candidate checkpoint identities, and `Rules` (with weakened
   `allowUnpausedCommit` knob).
2. **Events & Refusals**: `setRunState`, `beginCapture`, `commitCandidate`,
   `abortCandidate`.
3. **Guards & Transitions**: `AllowedWith`, `checkWith`, `checkWith_sound`,
   `applyWith`, and `StepMachine` instance `machine`.
4. **Inductive Invariant (`Inv`)**: any state with `runState ≠ .paused` has
   `candidateId = none`, `committedId.isSome ↔ epochGeneration > 0`, and zero
   unpaused commits (`unpausedCommitCount = 0`).
5. **Safety & Reachability Theorems**: `Inv.reach`, `epoch_monotonic`,
   `epoch_monotonic_star`, `non_paused_invalidates_candidate`, and
   `can_reach_committed`.
6. **Weakened-Rules Counterexample**: `allowUnpausedCommit_commits_while_running`
   proves that failing to invalidate a candidate on leaving `PAUSED` permits
   committing a torn checkpoint while `runState = .running`, violating `Inv`.
-/

namespace Crucible.Vm.Checkpoint

open Crucible

/-! ## Part 1: QEMU run states, epoch state, and rules -/

/-- QEMU VM run state governing checkpoint epoch validity. -/
inductive VmRunState where
  /-- Exact paused boundary (`RUN_STATE_PAUSED`). -/
  | paused
  /-- Guest actively executing (`RUN_STATE_RUNNING`). -/
  | running
  /-- Incoming migration / restore (`RUN_STATE_INMIGRATE`). -/
  | inmigrate
  /-- Guest shut down (`RUN_STATE_SHUTDOWN`). -/
  | shutdown
  /-- Internal error (`RUN_STATE_INTERNAL_ERROR`). -/
  | internalError
  deriving DecidableEq, Repr, BEq

/-- Policy knobs for checkpoint epoch transitions. -/
structure Rules where
  /-- Invalidate any active candidate when `runState ≠ .paused` and require `paused` to commit. -/
  invalidateOnNonPaused : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set that retains candidates across unpaused transitions and allows unpaused commit. -/
def allowUnpausedCommit : Rules := { invalidateOnNonPaused := false }

/-- State of QEMU's exact checkpoint epoch tracker. -/
structure State where
  /-- Current QEMU `VmRunState`. -/
  runState : VmRunState
  /-- Monotonically increasing committed epoch generation. -/
  epochGeneration : Nat
  /-- Identity of the latest committed checkpoint (`none` before epoch 1). -/
  committedId : Option Nat
  /-- Active uncommitted candidate awaiting commit or abort. -/
  candidateId : Option Nat
  /-- Count of candidates invalidated because QEMU left `PAUSED`. -/
  invalidatedCount : Nat
  /-- Count of commits performed outside `PAUSED` (must remain 0). -/
  unpausedCommitCount : Nat
  deriving DecidableEq, Repr

/-- Initial VM state (paused, epoch 0, no committed or candidate checkpoint). -/
def State.init : State where
  runState := .paused
  epochGeneration := 0
  committedId := none
  candidateId := none
  invalidatedCount := 0
  unpausedCommitCount := 0

/-! ## Part 2: Events and refusals -/

/-- Transitions of the checkpoint epoch machine. -/
inductive Event where
  /-- QEMU transitions to `next` run state; any `next ≠ .paused` invalidates active candidates. -/
  | setRunState (next : VmRunState)
  /-- Begin capturing a new checkpoint candidate while paused. -/
  | beginCapture (candId : Nat)
  /-- Commit the active candidate and advance `epochGeneration`. -/
  | commitCandidate
  /-- Explicitly abort the active candidate without advancing `epochGeneration`. -/
  | abortCandidate
  deriving DecidableEq, Repr

/-- Structured refusal reasons returned by `checkWith`. -/
inductive Refusal where
  /-- Operation requires `runState = .paused`. -/
  | notPaused
  /-- A candidate checkpoint is already active. -/
  | candidateAlreadyActive
  /-- No active candidate checkpoint exists to commit or abort. -/
  | noActiveCandidate
  deriving DecidableEq, Repr, BEq

/-! ## Part 3: Guards, transition function, and `StepMachine` -/

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (rules : Rules) (s : State) : Event → Prop
  | .setRunState _ => True
  | .beginCapture _ => s.runState = .paused ∧ s.candidateId = none
  | .commitCandidate =>
    s.candidateId.isSome = true ∧
      (rules.invalidateOnNonPaused = false ∨ s.runState = .paused)
  | .abortCandidate => s.candidateId.isSome = true

/-- Production guard predicate. -/
abbrev Allowed : State → Event → Prop := AllowedWith {}

/-- Executable guard check parameterized by `rules`. -/
def checkWith (rules : Rules) (s : State) : Event → Except Refusal Unit
  | .setRunState _ => .ok ()
  | .beginCapture _ =>
    if s.runState ≠ .paused then .error .notPaused
    else if s.candidateId.isSome then .error .candidateAlreadyActive
    else .ok ()
  | .commitCandidate =>
    if !s.candidateId.isSome then .error .noActiveCandidate
    else if rules.invalidateOnNonPaused && s.runState ≠ .paused then .error .notPaused
    else .ok ()
  | .abortCandidate =>
    if s.candidateId.isSome then .ok () else .error .noActiveCandidate

/-- Soundness of `checkWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event)
    (h : checkWith rules s e = .ok ()) : AllowedWith rules s e := by
  cases e with
  | setRunState _ => trivial
  | beginCapture _ =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hr : s.runState <;> simp [hr] at h
    cases hc : s.candidateId with
    | none => exact ⟨rfl, rfl⟩
    | some _ => simp [hc] at h
  | commitCandidate =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hc : s.candidateId with
    | none => simp [hc] at h
    | some cid =>
      simp only [hc, Option.isSome_some, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
      refine ⟨rfl, ?_⟩
      cases hi : rules.invalidateOnNonPaused with
      | false => exact .inl rfl
      | true =>
        cases hr : s.runState <;> simp [hi, hr] at h
        exact .inr rfl
  | abortCandidate =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hc : s.candidateId <;> simp_all

/-- Total transition function of the checkpoint epoch machine. -/
def applyWith (rules : Rules) (s : State) : Event → State
  | .setRunState next =>
    if rules.invalidateOnNonPaused && decide (next ≠ .paused) then
      let bumped := if s.candidateId.isSome then 1 else 0
      { s with
        runState := next
        candidateId := none
        invalidatedCount := s.invalidatedCount + bumped }
    else
      { s with runState := next }
  | .beginCapture candId =>
    { s with candidateId := some candId }
  | .commitCandidate =>
    let bad := if s.runState ≠ .paused then 1 else 0
    { s with
      epochGeneration := s.epochGeneration + 1
      committedId := s.candidateId
      candidateId := none
      unpausedCommitCount := s.unpausedCommitCount + bad }
  | .abortCandidate =>
    { s with candidateId := none }

/-- Production transition function. -/
def apply (s : State) (e : Event) : State :=
  applyWith {} s e

/-- `StepMachine` parameterized by `rules`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := applyWith rules
  check := checkWith rules
  check_sound := checkWith_sound rules

/-- Production checkpoint epoch step machine. -/
def machine : StepMachine State Event Refusal :=
  machineWith {}

/-- One-step relation under `rules`. -/
abbrev stepWith (rules : Rules) : State → State → Prop :=
  (machineWith rules).step

/-- Production one-step relation. -/
abbrev step : State → State → Prop :=
  machine.step

/-! ## Part 4: Inductive invariant -/

/-- Inductive invariant of QEMU checkpoint epochs. -/
structure Inv (s : State) : Prop where
  /-- Any non-paused state holds no active checkpoint candidate. -/
  nonPausedNoCandidate : s.runState ≠ .paused → s.candidateId = none
  /-- A committed identity exists iff `epochGeneration > 0`. -/
  committedIffPosEpoch : s.committedId.isSome = true ↔ 0 < s.epochGeneration
  /-- Zero commits occurred while not paused. -/
  noUnpausedCommit : s.unpausedCommitCount = 0

/-! ## Part 5: Safety, monotonicity, and reachability theorems -/

/-- The initial state satisfies `Inv`. -/
theorem Inv.init : Inv State.init where
  nonPausedNoCandidate := fun h => absurd rfl h
  committedIffPosEpoch := by simp [State.init]
  noUnpausedCommit := rfl

/-- Every allowed production step preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine, machineWith] at hallow ⊢
  cases e with
  | setRunState next =>
    cases next with
    | paused =>
      exact
        { nonPausedNoCandidate := fun h => absurd rfl h
          committedIffPosEpoch := hinv.committedIffPosEpoch
          noUnpausedCommit := hinv.noUnpausedCommit }
    | running | inmigrate | shutdown | internalError =>
      exact
        { nonPausedNoCandidate := fun _ => rfl
          committedIffPosEpoch := hinv.committedIffPosEpoch
          noUnpausedCommit := hinv.noUnpausedCommit }
  | beginCapture candId =>
    rcases hallow with ⟨hpaused, _⟩
    exact
      { nonPausedNoCandidate := fun h => absurd hpaused h
        committedIffPosEpoch := hinv.committedIffPosEpoch
        noUnpausedCommit := hinv.noUnpausedCommit }
  | commitCandidate =>
    rcases hallow with ⟨hcand, hrule⟩
    have hpaused : s.runState = .paused := by
      rcases hrule with hfalse | heq
      · cases hfalse
      · exact heq
    exact
      { nonPausedNoCandidate := fun _ => rfl
        committedIffPosEpoch := by
          dsimp only [applyWith]
          simp [hcand]
        noUnpausedCommit := by
          dsimp only [applyWith]
          simp [hpaused, hinv.noUnpausedCommit] }
  | abortCandidate =>
    exact
      { nonPausedNoCandidate := fun _ => rfl
        committedIffPosEpoch := hinv.committedIffPosEpoch
        noUnpausedCommit := hinv.noUnpausedCommit }

/-- Every reachable state satisfies `Inv`. -/
theorem Inv.reach {s : State} (r : Star Checkpoint.step State.init s) : Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) r Inv.init

/-- Every single step leaves `epochGeneration` non-decreasing. -/
theorem epoch_monotonic {s t : State} (hstep : step s t) :
    s.epochGeneration ≤ t.epochGeneration := by
  rcases hstep with ⟨e, _, rfl⟩
  cases e with
  | setRunState next =>
    dsimp only [machine, machineWith, applyWith]
    split <;> exact Nat.le_refl _
  | beginCapture _ => exact Nat.le_refl _
  | commitCandidate => exact Nat.le_succ _
  | abortCandidate => exact Nat.le_refl _

/-- Epoch generations are monotonically non-decreasing along every run. -/
theorem epoch_monotonic_star {s t : State} (r : Star step s t) :
    s.epochGeneration ≤ t.epochGeneration := by
  induction r with
  | refl => exact Nat.le_refl _
  | tail _ hstep ih => exact Nat.le_trans ih (epoch_monotonic hstep)

/-- Leaving `PAUSED` guarantees no active checkpoint candidate remains. -/
theorem non_paused_invalidates_candidate {s : State} (r : Star step State.init s)
    (hrun : s.runState ≠ .paused) : s.candidateId = none :=
  (Inv.reach r).nonPausedNoCandidate hrun

/-- A committed checkpoint epoch is reachable from `State.init`. -/
theorem can_reach_committed :
    CanReach step (fun s => s.epochGeneration = 1 ∧ s.committedId = some 42) State.init := by
  let s1 := apply State.init (.beginCapture 42)
  let s2 := apply s1 .commitCandidate
  have h1 : step State.init s1 := ⟨.beginCapture 42, ⟨rfl, rfl⟩, rfl⟩
  have h2 : step s1 s2 := ⟨.commitCandidate, ⟨rfl, .inr rfl⟩, rfl⟩
  exact CanReach.after h1 (CanReach.after h2 (CanReach.now ⟨rfl, rfl⟩))

/-! ## Part 6: Weakened-rules counterexample -/

/-- Under `allowUnpausedCommit`, transitioning from `paused` to `running` does
not invalidate the candidate and allows committing while `runState = .running`,
violating `Inv`. -/
theorem allowUnpausedCommit_commits_while_running :
    ∃ s, Star (stepWith allowUnpausedCommit) State.init s ∧
      s.runState = .running ∧ s.epochGeneration = 1 ∧ ¬ Inv s := by
  let s1 := applyWith allowUnpausedCommit State.init (.beginCapture 7)
  let s2 := applyWith allowUnpausedCommit s1 (.setRunState .running)
  let s3 := applyWith allowUnpausedCommit s2 .commitCandidate
  have h1 : stepWith allowUnpausedCommit State.init s1 := ⟨.beginCapture 7, ⟨rfl, rfl⟩, rfl⟩
  have h2 : stepWith allowUnpausedCommit s1 s2 := ⟨.setRunState .running, trivial, rfl⟩
  have h3 : stepWith allowUnpausedCommit s2 s3 := ⟨.commitCandidate, ⟨rfl, .inl rfl⟩, rfl⟩
  refine ⟨s3, Star.head h1 (Star.head h2 (Star.single h3)), rfl, rfl, ?_⟩
  intro hinv
  have hzero := hinv.noUnpausedCommit
  simp [s3, s2, s1, applyWith, allowUnpausedCommit, State.init] at hzero

end Crucible.Vm.Checkpoint
