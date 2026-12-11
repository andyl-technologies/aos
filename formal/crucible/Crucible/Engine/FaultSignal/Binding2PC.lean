import Crucible.Core.Machine

/-!
# Fault binding 2PC prepare / commit / rollback / poison state machine

Formal model of the two-phase commit transaction protocol for fault binding
action batches matching
`crates/crucible/crucible-engine/src/model/fault_signal/binding_runtime/transaction.rs`.

## Theorems

* `Inv.reach`: every reachable state keeps `stagedEffects = 0` outside
  `prepared`, `partialEffectLeaks = 0`, and `poisonedCommits = 0`.
* `failed_prepare_zero_committed`: a failed prepare from `State.init` leaves
  zero committed effects, and any `prepareFail` step preserves `committedEffects`.
* `poisoned_rejects_commit`: a poisoned binding rejects all further commits.
* `poisoned_is_absorbing`: once poisoned, no sequence of production steps can
  leave `poisoned` or change `committedEffects`.
* `can_reach_committed`, `can_reach_rolledBack`, `can_reach_poisoned`:
  reachability of every major transaction outcome.
* `commitWithoutPrepare_leaks_partial_effect`: weakened-rules counterexample
  showing that committing without a prepared batch leaks a partial effect and
  violates `Inv`.
-/

namespace Crucible.Engine.FaultSignal.Binding2PC

open Crucible

/-! ## Part 1: Transaction phase, state, events, and rules -/

/-- Lifecycle phase of a fault binding 2PC transaction coordinator. -/
inductive Phase where
  /-- Ready to begin a new transaction. -/
  | idle
  /-- A batch has been prepared and validated, awaiting commit or rollback. -/
  | prepared
  /-- The last prepared batch committed atomically. -/
  | committed
  /-- The last prepare failed or prepared batch rolled back cleanly. -/
  | rolledBack
  /-- Fatal adapter error poisoned this binding permanently fail-closed. -/
  | poisoned
  deriving DecidableEq, Repr

/-- Policy knobs for 2PC binding transactions. -/
structure Rules where
  /-- Require an active `prepared` batch before `commit`. -/
  requirePrepareBeforeCommit : Bool := true
  /-- Reject all commits once the binding is `poisoned`. -/
  rejectCommitsWhenPoisoned : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set permitting `commit` without a preceding `prepare`. -/
def commitWithoutPrepare : Rules := { requirePrepareBeforeCommit := false }

/-- State of one fault binding 2PC coordinator. -/
structure State where
  /-- Current 2PC phase. -/
  phase : Phase
  /-- Number of actions currently staged in the prepared transaction. -/
  stagedEffects : Nat
  /-- Cumulative number of atomically committed effects. -/
  committedEffects : Nat
  /-- Number of completed atomic commits. -/
  commitCount : Nat
  /-- Number of rollbacks or failed prepares. -/
  rollbackCount : Nat
  /-- Number of partial effects leaked by committing without prepare (must be 0). -/
  partialEffectLeaks : Nat
  /-- Number of commits accepted while poisoned (must be 0). -/
  poisonedCommits : Nat
  deriving DecidableEq, Repr

/-- Initial idle state with zero staged or committed effects. -/
def State.init : State where
  phase := .idle
  stagedEffects := 0
  committedEffects := 0
  commitCount := 0
  rollbackCount := 0
  partialEffectLeaks := 0
  poisonedCommits := 0

/-- Events on the fault binding 2PC machine. -/
inductive Event where
  /-- Stage a non-empty batch of `effectCount` effects in phase 1 (`prepare_batch`). -/
  | prepare (effectCount : Nat)
  /-- Phase 1 prepare rejected cleanly without staging or committing any effect. -/
  | prepareFail
  /-- Phase 2 atomic commit (`commit_batch`). -/
  | commit
  /-- Phase 2 rollback/abort of a prepared batch (`abort_batch`). -/
  | rollback
  /-- Fatal adapter failure poisoning the binding fail-closed. -/
  | poison
  /-- Return a cleanly finished (`committed` or `rolledBack`) binding to `idle`. -/
  | resetIdle
  deriving DecidableEq, Repr

/-- Structured refusals for 2PC transitions. -/
inductive Refusal where
  /-- Binding is permanently poisoned and refuses all further transactions. -/
  | bindingPoisoned
  /-- A transaction is already prepared and must commit or rollback first. -/
  | transactionAlreadyPrepared
  /-- Cannot prepare a zero-effect batch. -/
  | emptyBatch
  /-- Cannot commit or rollback without an active prepared transaction. -/
  | noPreparedTransaction
  /-- Can only reset to idle from `committed` or `rolledBack`. -/
  | cannotResetFromPhase
  deriving DecidableEq, Repr, BEq

/-- Whether a phase is ready to accept a new `prepare` or `prepareFail`. -/
def canStartPrepare : Phase → Bool
  | .idle | .committed | .rolledBack => true
  | .prepared | .poisoned => false

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (rules : Rules) (s : State) : Event → Prop
  | .prepare effectCount =>
    canStartPrepare s.phase = true ∧ 0 < effectCount
  | .prepareFail =>
    canStartPrepare s.phase = true
  | .commit =>
    (rules.rejectCommitsWhenPoisoned = false ∨ s.phase ≠ .poisoned) ∧
      (rules.requirePrepareBeforeCommit = false ∨ s.phase = .prepared)
  | .rollback =>
    s.phase = .prepared
  | .poison =>
    s.phase ≠ .poisoned
  | .resetIdle =>
    s.phase = .committed ∨ s.phase = .rolledBack

/-- Executable guard check parameterized by `rules`. -/
def checkWith (rules : Rules) (s : State) : Event → Except Refusal Unit
  | .prepare effectCount =>
    if s.phase == .poisoned then .error .bindingPoisoned
    else if s.phase == .prepared then .error .transactionAlreadyPrepared
    else if effectCount == 0 then .error .emptyBatch
    else .ok ()
  | .prepareFail =>
    if s.phase == .poisoned then .error .bindingPoisoned
    else if s.phase == .prepared then .error .transactionAlreadyPrepared
    else .ok ()
  | .commit =>
    if rules.rejectCommitsWhenPoisoned && s.phase == .poisoned then
      .error .bindingPoisoned
    else if rules.requirePrepareBeforeCommit && s.phase != .prepared then
      .error .noPreparedTransaction
    else
      .ok ()
  | .rollback =>
    if s.phase == .poisoned then .error .bindingPoisoned
    else if s.phase != .prepared then .error .noPreparedTransaction
    else .ok ()
  | .poison =>
    if s.phase == .poisoned then .error .bindingPoisoned
    else .ok ()
  | .resetIdle =>
    if s.phase == .poisoned then .error .bindingPoisoned
    else if s.phase == .committed || s.phase == .rolledBack then .ok ()
    else .error .cannotResetFromPhase

/-- Soundness of `checkWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event)
    (h : checkWith rules s e = .ok ()) : AllowedWith rules s e := by
  cases e with
  | prepare effectCount =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hp : s.phase <;> simp [hp] at h
    · cases effectCount with
      | zero => simp at h
      | succ n => exact ⟨rfl, Nat.succ_pos n⟩
    · cases effectCount with
      | zero => simp at h
      | succ n => exact ⟨rfl, Nat.succ_pos n⟩
    · cases effectCount with
      | zero => simp at h
      | succ n => exact ⟨rfl, Nat.succ_pos n⟩
  | prepareFail =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hp : s.phase <;> simp [hp] at h <;> rfl
  | commit =>
    simp only [checkWith, AllowedWith] at h ⊢
    constructor
    · cases hr : rules.rejectCommitsWhenPoisoned with
      | false => exact .inl rfl
      | true =>
        right
        intro hp
        simp [hr, hp] at h
    · cases hr : rules.requirePrepareBeforeCommit with
      | false => exact .inl rfl
      | true =>
        right
        cases hp : s.phase <;> simp [hr, hp] at h ⊢
        cases hrej : rules.rejectCommitsWhenPoisoned <;> simp [hrej] at h
  | rollback =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hp : s.phase <;> simp [hp] at h ⊢
  | poison =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hp : s.phase <;> simp [hp] at h ⊢
  | resetIdle =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hp : s.phase <;> simp [hp] at h ⊢

/-- Total transition function parameterized by `rules`. -/
def applyWith (_rules : Rules) (s : State) : Event → State
  | .prepare effectCount =>
    { s with phase := .prepared, stagedEffects := effectCount }
  | .prepareFail =>
    { s with
      phase := .rolledBack
      stagedEffects := 0
      rollbackCount := s.rollbackCount + 1 }
  | .commit =>
    if s.phase == .poisoned then
      { s with
        committedEffects := s.committedEffects + 1
        commitCount := s.commitCount + 1
        poisonedCommits := s.poisonedCommits + 1 }
    else if s.phase == .prepared then
      { s with
        phase := .committed
        stagedEffects := 0
        committedEffects := s.committedEffects + s.stagedEffects
        commitCount := s.commitCount + 1 }
    else
      { s with
        phase := .committed
        stagedEffects := 0
        committedEffects := s.committedEffects + 1
        commitCount := s.commitCount + 1
        partialEffectLeaks := s.partialEffectLeaks + 1 }
  | .rollback =>
    { s with
      phase := .rolledBack
      stagedEffects := 0
      rollbackCount := s.rollbackCount + 1 }
  | .poison =>
    { s with
      phase := .poisoned
      stagedEffects := 0 }
  | .resetIdle =>
    { s with phase := .idle, stagedEffects := 0 }

/-- Production transition function. -/
def apply (s : State) (e : Event) : State :=
  applyWith {} s e

/-- `StepMachine` parameterized by `rules`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := applyWith rules
  check := checkWith rules
  check_sound := checkWith_sound rules

/-- Production 2PC step machine. -/
def machine : StepMachine State Event Refusal :=
  machineWith {}

/-- One-step relation under `rules`. -/
abbrev stepWith (rules : Rules) : State → State → Prop :=
  (machineWith rules).step

/-- Production one-step relation. -/
abbrev step : State → State → Prop :=
  machine.step

/-! ## Part 2: Inductive invariant, safety, and reachability theorems -/

/-- Inductive invariant of the fault binding 2PC coordinator. -/
structure Inv (s : State) : Prop where
  /-- Outside `prepared`, no effects are staged. -/
  stagedOnlyWhenPrepared : s.phase ≠ .prepared → s.stagedEffects = 0
  /-- Inside `prepared`, staged batch is strictly non-empty. -/
  preparedNonEmpty : s.phase = .prepared → 0 < s.stagedEffects
  /-- Zero partial effects leaked without prepare. -/
  noPartialLeaks : s.partialEffectLeaks = 0
  /-- Zero commits executed while poisoned. -/
  noPoisonedCommits : s.poisonedCommits = 0

/-- Initial state satisfies `Inv`. -/
theorem Inv.init : Inv State.init where
  stagedOnlyWhenPrepared := by intro _; rfl
  preparedNonEmpty := by intro h; cases h
  noPartialLeaks := rfl
  noPoisonedCommits := rfl

/-- Every production step preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : Binding2PC.step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine, machineWith] at hallow ⊢
  cases e with
  | prepare effectCount =>
    exact
      { stagedOnlyWhenPrepared := by intro hne; exact absurd rfl hne
        preparedNonEmpty := by intro _; exact hallow.2
        noPartialLeaks := hinv.noPartialLeaks
        noPoisonedCommits := hinv.noPoisonedCommits }
  | prepareFail =>
    exact
      { stagedOnlyWhenPrepared := by intro _; rfl
        preparedNonEmpty := by intro h; cases h
        noPartialLeaks := hinv.noPartialLeaks
        noPoisonedCommits := hinv.noPoisonedCommits }
  | commit =>
    have hprep : s.phase = .prepared := by
      rcases hallow.2 with hfalse | heq
      · cases hfalse
      · exact heq
    dsimp only [applyWith]
    rw [hprep]
    exact
      { stagedOnlyWhenPrepared := by intro _; rfl
        preparedNonEmpty := by intro h; cases h
        noPartialLeaks := hinv.noPartialLeaks
        noPoisonedCommits := hinv.noPoisonedCommits }
  | rollback =>
    exact
      { stagedOnlyWhenPrepared := by intro _; rfl
        preparedNonEmpty := by intro h; cases h
        noPartialLeaks := hinv.noPartialLeaks
        noPoisonedCommits := hinv.noPoisonedCommits }
  | poison =>
    exact
      { stagedOnlyWhenPrepared := by intro _; rfl
        preparedNonEmpty := by intro h; cases h
        noPartialLeaks := hinv.noPartialLeaks
        noPoisonedCommits := hinv.noPoisonedCommits }
  | resetIdle =>
    exact
      { stagedOnlyWhenPrepared := by intro _; rfl
        preparedNonEmpty := by intro h; cases h
        noPartialLeaks := hinv.noPartialLeaks
        noPoisonedCommits := hinv.noPoisonedCommits }

/-- Every reachable state satisfies `Inv`. -/
theorem Inv.reach {s : State} (r : Star Binding2PC.step State.init s) : Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) r Inv.init

/-- A failed prepare leaves `committedEffects` unchanged, and from `State.init`
leaves zero committed effects. -/
theorem failed_prepare_zero_committed :
    (apply State.init .prepareFail).committedEffects = 0 ∧
      ∀ s, (apply s .prepareFail).committedEffects = s.committedEffects := by
  exact ⟨rfl, fun _ => rfl⟩

/-- A poisoned binding rejects all further commits. -/
theorem poisoned_rejects_commit {s : State} (hp : s.phase = .poisoned) :
    ¬ machine.Allowed s .commit := by
  intro hallow
  rcases hallow.1 with hfalse | hne
  · cases hfalse
  · exact hne hp

/-- Once poisoned, no production step is possible at all (poisoned is absorbing). -/
theorem poisoned_no_step {s t : State} (hp : s.phase = .poisoned)
    (hstep : Binding2PC.step s t) : False := by
  rcases hstep with ⟨e, hallow, _⟩
  dsimp only [machine, machineWith, AllowedWith] at hallow
  cases e with
  | prepare _ => simp [canStartPrepare, hp] at hallow
  | prepareFail => simp [canStartPrepare, hp] at hallow
  | commit =>
    rcases hallow.1 with hfalse | hne
    · cases hfalse
    · exact hne hp
  | rollback => rw [hp] at hallow; cases hallow
  | poison => exact hallow hp
  | resetIdle => rw [hp] at hallow; rcases hallow with h | h <;> cases h

/-- Once poisoned, every reachable state remains poisoned with identical
`committedEffects`. -/
theorem poisoned_is_absorbing {s t : State} (hp : s.phase = .poisoned)
    (r : Star Binding2PC.step s t) :
    t.phase = .poisoned ∧ t.committedEffects = s.committedEffects := by
  induction r with
  | refl => exact ⟨hp, rfl⟩
  | tail _ hstep ih => exact absurd hstep (poisoned_no_step ih.1)

/-- Liveness: `committed` is reachable from `State.init`. -/
theorem can_reach_committed :
    CanReach Binding2PC.step (fun s => s.phase = .committed ∧ s.committedEffects = 3) State.init := by
  let s1 := apply State.init (.prepare 3)
  let s2 := apply s1 .commit
  have h1 : Binding2PC.step State.init s1 := ⟨.prepare 3, ⟨rfl, by decide⟩, rfl⟩
  have h2 : Binding2PC.step s1 s2 := ⟨.commit, ⟨.inr (by decide), .inr rfl⟩, rfl⟩
  exact CanReach.after h1 (CanReach.after h2 (CanReach.now ⟨rfl, rfl⟩))

/-- Liveness: `rolledBack` with zero committed effects is reachable from `State.init`. -/
theorem can_reach_rolledBack :
    CanReach Binding2PC.step (fun s => s.phase = .rolledBack ∧ s.committedEffects = 0) State.init := by
  let s1 := apply State.init (.prepare 2)
  let s2 := apply s1 .rollback
  have h1 : Binding2PC.step State.init s1 := ⟨.prepare 2, ⟨rfl, by decide⟩, rfl⟩
  have h2 : Binding2PC.step s1 s2 := ⟨.rollback, rfl, rfl⟩
  exact CanReach.after h1 (CanReach.after h2 (CanReach.now ⟨rfl, rfl⟩))

/-- Liveness: `poisoned` is reachable from `State.init`. -/
theorem can_reach_poisoned :
    CanReach Binding2PC.step (fun s => s.phase = .poisoned) State.init := by
  let s1 := apply State.init .poison
  have h1 : Binding2PC.step State.init s1 := ⟨.poison, (by intro h; cases h), rfl⟩
  exact CanReach.after h1 (CanReach.now rfl)

/-! ## Part 3: Weakened-rules counterexample -/

/-- Under `commitWithoutPrepare`, committing directly from `idle` without a
prepared batch leaks a partial effect and violates `Inv.noPartialLeaks`. -/
theorem commitWithoutPrepare_leaks_partial_effect :
    ∃ s, Star (stepWith commitWithoutPrepare) State.init s ∧
      0 < s.partialEffectLeaks ∧ ¬ Inv s := by
  let s0 := State.init
  let s1 := applyWith commitWithoutPrepare s0 .commit
  have h1 : stepWith commitWithoutPrepare s0 s1 :=
    ⟨.commit, ⟨.inr (by decide), .inl rfl⟩, rfl⟩
  refine ⟨s1, Star.single h1, by decide, ?_⟩
  intro hinv
  have hzero := hinv.noPartialLeaks
  simp [s1, s0, applyWith, State.init] at hzero

end Crucible.Engine.FaultSignal.Binding2PC
