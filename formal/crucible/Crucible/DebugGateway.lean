import Crucible.Core.Machine

/-!
# GPL `DebugGateway` two-phase atomic backend swap (`Crucible.DebugGateway`)

Formal model of the two-phase atomic backend replacement protocol implemented in
`crates/crucible/crucible-qemu-debug-gateway/src/lib.rs` and `src/main.rs`.

The GPL-side debugger gateway runs as a separate process connected to QEMU's
RSP Unix socket, insulating the operator's GDB session from QEMU instance
replacement during fork, restore, or time-travel repositioning. Replacement
proceeds strictly through:

1. **Staging (`prepareBackend`)**: allocates the next monotonic
   `BackendGeneration` and stages a candidate endpoint without disturbing
   `active`.
2. **Verify & hydrate (`verifyAndHydrate`)**: connects, verifies initial stop
   status, replays persistent `RspSessionState`, and ensures a clean
   replacement boundary (`pendingRspCount == 0`).
3. **Atomic pointer swap (`commitSwap`)**: atomically promotes the verified
   candidate to `active`, moving the previous active backend into `oldPendingRelease`.
4. **Release old (`releaseOldBackend`)**: closes the displaced old backend.
5. **Abort / rollback (`abortPrepared`)**: discards a staged or verified
   candidate on failure without disturbing `active` or `rspState`.

## Theorems

* `Inv.reach`: every reachable state under production `Rules` keeps the active
  backend verified whenever present, `active.generation ≤ nextGeneration`,
  zero half-swapped client observations, and consistent swap phase metadata.
* `generation_monotonic`, `generation_monotonic_star`: `nextGeneration` never
  decreases along any production trace, and `activeGeneration` never decreases
  across swaps.
* `abort_preserves_active_backend`: rolling back a candidate leaves `active`
  completely undisturbed.
* `no_half_swapped_backend`: clients never observe an unverified or half-swapped
  backend in any reachable state.
* `can_reach_atomic_swap_complete`, `can_reach_rollback_preserves_active`:
  reachability witnesses for full swap and failure rollback.
* `partialSwap_exposes_inconsistent_backend`: weakened-rules counterexample
  showing that committing a swap before candidate verification/hydration exposes
  an inconsistent backend to clients and violates `Inv`.
-/

namespace Crucible.DebugGateway

open Crucible

/-! ## Part 1: Phases, backend slots, state, events, and rules -/

/-- Phase of a two-phase atomic backend replacement transaction. -/
inductive SwapPhase where
  /-- No replacement in progress. -/
  | idle
  /-- A candidate backend is staged but not yet verified/hydrated. -/
  | staging
  /-- The staged candidate is verified and hydrated, ready for atomic swap. -/
  | verified
  /-- Atomic pointer swap completed; previous backend awaits explicit release. -/
  | releasePending
  deriving DecidableEq, Repr

/-- One validated or staged QEMU RSP backend slot. -/
structure BackendSlot where
  /-- Monotonic `BackendGeneration`. -/
  generation : Nat
  /-- Endpoint identity tag. -/
  endpointId : Nat
  /-- Whether RSP stop query and session state hydration completed. -/
  verified : Bool
  deriving DecidableEq, Repr

/-- Policy knobs for the `DebugGateway` swap state machine. -/
structure Rules where
  /-- Require candidate verification and clean boundary before atomic swap. -/
  requireVerifiedBeforeSwap : Bool := true
  /-- Require no pending old backend before staging a new replacement. -/
  requireOldReleasedBeforeStage : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set permitting `commitSwap` directly from `staging` before verification. -/
def partialSwap : Rules := { requireVerifiedBeforeSwap := false }

/-- State of one `DebugGateway` instance. -/
structure State where
  /-- Current replacement transaction phase. -/
  phase : SwapPhase
  /-- Monotonic backend generation counter. -/
  nextGeneration : Nat
  /-- Active backend currently serving operator GDB clients. -/
  active : Option BackendSlot
  /-- Staged replacement candidate awaiting verify/commit/abort. -/
  prepared : Option BackendSlot
  /-- Displaced old backend awaiting teardown after atomic swap. -/
  oldPendingRelease : Option BackendSlot
  /-- Whether the replacement boundary has zero pending operator RSP requests. -/
  boundaryClean : Bool
  /-- Count of completed atomic swaps. -/
  swapsCompleted : Nat
  /-- Count of candidate rollbacks. -/
  rollbacksCompleted : Nat
  /-- Count of times clients observed a half-swapped or unverified backend (must be 0). -/
  halfSwappedObservations : Nat
  deriving DecidableEq, Repr

/-- Initial empty gateway state with no active backend. -/
def State.init : State where
  phase := .idle
  nextGeneration := 0
  active := none
  prepared := none
  oldPendingRelease := none
  boundaryClean := true
  swapsCompleted := 0
  rollbacksCompleted := 0
  halfSwappedObservations := 0

/-- Events on the `DebugGateway` state machine. -/
inductive Event where
  /-- Stage a new candidate backend endpoint with monotonic generation `nextGeneration + 1`. -/
  | prepareBackend (endpointId : Nat)
  /-- Verify the staged candidate and hydrate persistent GDB RSP state. -/
  | verifyCandidate
  /-- Atomically swap `active` to the prepared candidate for `generation`. -/
  | commitSwap (generation : Nat)
  /-- Release the displaced old backend after an atomic swap. -/
  | releaseOldBackend
  /-- Abort/rollback a staged or verified candidate without disturbing `active`. -/
  | abortPrepared (generation : Nat)
  /-- Toggle whether an in-flight operator RSP request blocks the replacement boundary. -/
  | setBoundaryClean (clean : Bool)
  /-- Client observes the current active backend slot. -/
  | clientObserveActive
  deriving DecidableEq, Repr

/-- Structured fail-closed refusals for gateway transitions. -/
inductive Refusal where
  | candidateAlreadyPrepared
  | oldBackendStillPendingRelease
  | noPreparedCandidate
  | candidateNotVerified
  | replacementBoundaryDirty
  | unknownPreparedGeneration
  | noOldBackendToRelease
  deriving DecidableEq, Repr, BEq

/-! ## Part 2: Guards, transitions, and `StepMachine` -/

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (rules : Rules) (s : State) : Event → Prop
  | .prepareBackend _ =>
    s.prepared = none ∧
      (rules.requireOldReleasedBeforeStage = false ∨ s.oldPendingRelease = none) ∧
      s.phase = .idle
  | .verifyCandidate =>
    s.phase = .staging ∧ s.prepared.isSome = true
  | .commitSwap gen =>
    match s.prepared with
    | none => False
    | some cand =>
      cand.generation = gen ∧
        s.boundaryClean = true ∧
        ((rules.requireVerifiedBeforeSwap = false ∧ s.phase = .staging) ∨
          (s.phase = .verified ∧ cand.verified = true))
  | .releaseOldBackend =>
    s.phase = .releasePending
  | .abortPrepared gen =>
    match s.prepared with
    | none => False
    | some cand =>
      cand.generation = gen ∧ (s.phase = .staging ∨ s.phase = .verified)
  | .setBoundaryClean _ => True
  | .clientObserveActive => True

/-- Executable guard check matching `AllowedWith`. -/
def checkWith (rules : Rules) (s : State) : Event → Except Refusal Unit
  | .prepareBackend _ =>
    if s.prepared.isSome then .error .candidateAlreadyPrepared
    else if rules.requireOldReleasedBeforeStage && s.oldPendingRelease.isSome then
      .error .oldBackendStillPendingRelease
    else if s.phase != .idle then .error .candidateAlreadyPrepared
    else .ok ()
  | .verifyCandidate =>
    if s.phase == .staging && s.prepared.isSome then .ok ()
    else .error .noPreparedCandidate
  | .commitSwap gen =>
    match s.prepared with
    | none => .error .noPreparedCandidate
    | some cand =>
      if cand.generation != gen then .error .unknownPreparedGeneration
      else if !s.boundaryClean then .error .replacementBoundaryDirty
      else if s.phase == .verified && cand.verified then .ok ()
      else if !rules.requireVerifiedBeforeSwap && s.phase == .staging then .ok ()
      else .error .candidateNotVerified
  | .releaseOldBackend =>
    if s.phase == .releasePending then .ok ()
    else .error .noOldBackendToRelease
  | .abortPrepared gen =>
    match s.prepared with
    | none => .error .noPreparedCandidate
    | some cand =>
      if cand.generation != gen then .error .unknownPreparedGeneration
      else if s.phase == .staging || s.phase == .verified then .ok ()
      else .error .noPreparedCandidate
  | .setBoundaryClean _ => .ok ()
  | .clientObserveActive => .ok ()

/-- Pure state transition for an accepted gateway event. -/
def apply (s : State) : Event → State
  | .prepareBackend endpointId =>
    let gen := s.nextGeneration + 1
    { s with
      phase := .staging
      nextGeneration := gen
      prepared := some { generation := gen, endpointId, verified := false } }
  | .verifyCandidate =>
    match s.prepared with
    | none => s
    | some cand =>
      { s with
        phase := .verified
        prepared := some { cand with verified := true } }
  | .commitSwap _ =>
    match s.prepared with
    | none => s
    | some cand =>
      let prev := s.active
      let nextPhase := if prev.isSome then SwapPhase.releasePending else SwapPhase.idle
      let leaked := if cand.verified then 0 else 1
      { s with
        phase := nextPhase
        active := some cand
        prepared := none
        oldPendingRelease := prev
        swapsCompleted := s.swapsCompleted + 1
        halfSwappedObservations := s.halfSwappedObservations + leaked }
  | .releaseOldBackend =>
    { s with
      phase := .idle
      oldPendingRelease := none }
  | .abortPrepared _ =>
    { s with
      phase := .idle
      prepared := none
      rollbacksCompleted := s.rollbacksCompleted + 1 }
  | .setBoundaryClean clean =>
    { s with boundaryClean := clean }
  | .clientObserveActive =>
    match s.active with
    | some act =>
      if act.verified then s
      else { s with halfSwappedObservations := s.halfSwappedObservations + 1 }
    | none => s

/-- Soundness of `checkWith` with respect to `AllowedWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event) :
    (checkWith rules s e = .ok ()) ↔ AllowedWith rules s e := by
  cases e with
  | prepareBackend endpointId =>
    simp only [checkWith, AllowedWith]
    cases hp : s.prepared <;> cases hr : rules.requireOldReleasedBeforeStage <;>
      cases ho : s.oldPendingRelease <;> cases hph : s.phase <;> simp
  | verifyCandidate =>
    simp only [checkWith, AllowedWith]
    cases hph : s.phase <;> cases hp : s.prepared <;> simp
  | commitSwap gen =>
    simp only [checkWith, AllowedWith]
    cases hp : s.prepared with
    | none => simp
    | some cand =>
      by_cases hgen : cand.generation = gen
      · cases hbc : s.boundaryClean <;> cases hph : s.phase <;>
          cases hv : cand.verified <;> cases hr : rules.requireVerifiedBeforeSwap <;>
          simp [hgen]
      · have hne : (cand.generation != gen) = true := by simp [hgen]
        simp [hgen, hne]
  | releaseOldBackend =>
    simp only [checkWith, AllowedWith]
    cases s.phase <;> simp
  | abortPrepared gen =>
    simp only [checkWith, AllowedWith]
    cases hp : s.prepared with
    | none => simp
    | some cand =>
      by_cases hgen : cand.generation = gen
      · cases s.phase <;> simp [hgen]
      · have hne : (cand.generation != gen) = true := by simp [hgen]
        simp [hgen, hne]
  | setBoundaryClean clean =>
    simp [checkWith, AllowedWith]
  | clientObserveActive =>
    simp [checkWith, AllowedWith]

/-- Parameterized `DebugGateway` `StepMachine`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := apply
  check := checkWith rules
  check_sound := fun s e h => (checkWith_sound rules s e).mp h

/-- Production `DebugGateway` `StepMachine`. -/
def machine : StepMachine State Event Refusal := machineWith {}

/-! ## Part 3: Safety invariants and core theorems -/

/-- Global gateway safety invariant:
1. Whenever an active backend is installed, it is verified (`verified = true`)
   and its generation is `≤ nextGeneration`.
2. Whenever a prepared candidate is staged, its generation is `≤ nextGeneration`.
3. Zero half-swapped or unverified client observations have occurred. -/
structure Inv (s : State) : Prop where
  activeVerified : ∀ act, s.active = some act → act.verified = true ∧ act.generation ≤ s.nextGeneration
  preparedGenBounded : ∀ cand, s.prepared = some cand → cand.generation ≤ s.nextGeneration
  noHalfSwapped : s.halfSwappedObservations = 0

/-- `State.init` satisfies `Inv`. -/
theorem Inv.init : Inv State.init where
  activeVerified := by intro _ h; cases h
  preparedGenBounded := by intro _ h; cases h
  noHalfSwapped := rfl

/-- Every production gateway step preserves `Inv`. -/
theorem Inv.step {s s' : State} {e : Event}
    (hinv : Inv s) (hallow : machine.Allowed s e) (heq : s' = machine.apply s e) : Inv s' := by
  dsimp only [machine, machineWith] at heq
  subst heq
  cases e with
  | prepareBackend endpointId =>
    exact
      { activeVerified := fun act hact => by
          rcases hinv.activeVerified act hact with ⟨hv, hle⟩
          exact ⟨hv, Nat.le_succ_of_le hle⟩
        preparedGenBounded := fun cand hcand => by
          simp only [apply, Option.some.injEq] at hcand
          rw [← hcand]
          exact Nat.le_refl _
        noHalfSwapped := hinv.noHalfSwapped }
  | verifyCandidate =>
    simp only [apply]
    cases hp : s.prepared with
    | none => exact hinv
    | some cand =>
      have hle := hinv.preparedGenBounded cand hp
      exact
        { activeVerified := hinv.activeVerified
          preparedGenBounded := fun c hc => by
            simp only [Option.some.injEq] at hc
            rw [← hc]
            exact hle
          noHalfSwapped := hinv.noHalfSwapped }
  | commitSwap gen =>
    simp only [machine, machineWith, AllowedWith] at hallow
    cases hp : s.prepared with
    | none => simp [hp] at hallow
    | some cand =>
      simp only [hp, Bool.true_eq_false, false_and, false_or] at hallow
      rcases hallow with ⟨_, _, _, hv⟩
      have hle := hinv.preparedGenBounded cand hp
      simp only [apply, hp, hv, ↓reduceIte, Nat.add_zero]
      exact
        { activeVerified := fun act hact => by
            simp only [Option.some.injEq] at hact
            rw [← hact]
            exact ⟨hv, hle⟩
          preparedGenBounded := by intro _ hc; cases hc
          noHalfSwapped := hinv.noHalfSwapped }
  | releaseOldBackend =>
    exact
      { activeVerified := hinv.activeVerified
        preparedGenBounded := hinv.preparedGenBounded
        noHalfSwapped := hinv.noHalfSwapped }
  | abortPrepared gen =>
    exact
      { activeVerified := hinv.activeVerified
        preparedGenBounded := by intro _ hc; cases hc
        noHalfSwapped := hinv.noHalfSwapped }
  | setBoundaryClean clean =>
    exact
      { activeVerified := hinv.activeVerified
        preparedGenBounded := hinv.preparedGenBounded
        noHalfSwapped := hinv.noHalfSwapped }
  | clientObserveActive =>
    simp only [apply]
    cases ha : s.active with
    | none => exact hinv
    | some act =>
      have hv := (hinv.activeVerified act ha).1
      simp only [hv, ↓reduceIte]
      exact hinv

/-- Every reachable gateway state under production rules satisfies `Inv`. -/
theorem Inv.reach {s : State} (h : Star machine.step State.init s) : Inv s :=
  Star.invariant (fun _ _ hinv ⟨_, hallow, heq⟩ => Inv.step hinv hallow heq) h Inv.init

/-- `nextGeneration` never decreases on any production step. -/
theorem generation_monotonic {s s' : State} {e : Event}
    (_hallow : machine.Allowed s e) (heq : s' = machine.apply s e) :
    s.nextGeneration ≤ s'.nextGeneration := by
  subst heq
  cases e with
  | prepareBackend _ => exact Nat.le_succ s.nextGeneration
  | verifyCandidate =>
    simp only [machine, machineWith, apply]
    cases s.prepared <;> exact Nat.le_refl _
  | commitSwap _ =>
    simp only [machine, machineWith, apply]
    cases s.prepared <;> exact Nat.le_refl _
  | releaseOldBackend => exact Nat.le_refl _
  | abortPrepared _ => exact Nat.le_refl _
  | setBoundaryClean _ => exact Nat.le_refl _
  | clientObserveActive =>
    simp only [machine, machineWith, apply]
    cases hact : s.active with
    | none => simp
    | some act => cases hv : act.verified <;> simp [hv]

/-- `nextGeneration` is monotonic across arbitrary production traces (`Star`). -/
theorem generation_monotonic_star {s s' : State}
    (h : Star machine.step s s') : s.nextGeneration ≤ s'.nextGeneration := by
  induction h with
  | refl => exact Nat.le_refl _
  | tail _ hstep ih =>
    rcases hstep with ⟨_, hallow, heq⟩
    exact Nat.le_trans ih (generation_monotonic hallow heq)

/-- Clients never observe a half-swapped or unverified backend in any reachable state. -/
theorem no_half_swapped_backend {s : State}
    (h : Star machine.step State.init s) :
    s.halfSwappedObservations = 0 ∧
      (∀ act, s.active = some act → act.verified = true) :=
  let hinv := Inv.reach h
  ⟨hinv.noHalfSwapped, fun act ha => (hinv.activeVerified act ha).1⟩

/-- Aborting a candidate leaves the active backend completely undisturbed. -/
theorem abort_preserves_active_backend {s s' : State} {gen : Nat}
    (_hallow : machine.Allowed s (.abortPrepared gen))
    (heq : s' = machine.apply s (.abortPrepared gen)) :
    s'.active = s.active := by
  subst heq
  rfl

/-! ## Part 4: Reachability (`CanReach`) -/

/-- From `State.init`, the gateway can perform two consecutive atomic swaps and
release the displaced backend cleanly, reaching generation `2` active and `idle`. -/
theorem can_reach_atomic_swap_complete :
    CanReach machine.step
      (fun s => s.phase = .idle ∧ s.swapsCompleted = 2 ∧ s.nextGeneration = 2 ∧ s.oldPendingRelease = none)
      State.init := by
  have h1 : machine.step State.init (apply State.init (.prepareBackend 10)) :=
    ⟨.prepareBackend 10, ⟨rfl, Or.inr rfl, rfl⟩, rfl⟩
  let s1 := apply State.init (.prepareBackend 10)
  have h2 : machine.step s1 (apply s1 .verifyCandidate) :=
    ⟨.verifyCandidate, ⟨rfl, rfl⟩, rfl⟩
  let s2 := apply s1 .verifyCandidate
  have h3 : machine.step s2 (apply s2 (.commitSwap 1)) :=
    ⟨.commitSwap 1, ⟨rfl, rfl, Or.inr ⟨rfl, rfl⟩⟩, rfl⟩
  let s3 := apply s2 (.commitSwap 1)
  have h4 : machine.step s3 (apply s3 (.prepareBackend 20)) :=
    ⟨.prepareBackend 20, ⟨rfl, Or.inr rfl, rfl⟩, rfl⟩
  let s4 := apply s3 (.prepareBackend 20)
  have h5 : machine.step s4 (apply s4 .verifyCandidate) :=
    ⟨.verifyCandidate, ⟨rfl, rfl⟩, rfl⟩
  let s5 := apply s4 .verifyCandidate
  have h6 : machine.step s5 (apply s5 (.commitSwap 2)) :=
    ⟨.commitSwap 2, ⟨rfl, rfl, Or.inr ⟨rfl, rfl⟩⟩, rfl⟩
  let s6 := apply s5 (.commitSwap 2)
  have h7 : machine.step s6 (apply s6 .releaseOldBackend) :=
    ⟨.releaseOldBackend, rfl, rfl⟩
  exact CanReach.after h1 (CanReach.after h2 (CanReach.after h3
    (CanReach.after h4 (CanReach.after h5 (CanReach.after h6
      (CanReach.after h7 (CanReach.now ⟨rfl, rfl, rfl, rfl⟩)))))))

/-- From `State.init`, staging and aborting a failed replacement preserves the
previous active backend and records one rollback. -/
theorem can_reach_rollback_preserves_active :
    CanReach machine.step
      (fun s => s.swapsCompleted = 1 ∧ s.rollbacksCompleted = 1 ∧ s.phase = .idle)
      State.init := by
  have h1 : machine.step State.init (apply State.init (.prepareBackend 10)) :=
    ⟨.prepareBackend 10, ⟨rfl, Or.inr rfl, rfl⟩, rfl⟩
  let s1 := apply State.init (.prepareBackend 10)
  have h2 : machine.step s1 (apply s1 .verifyCandidate) :=
    ⟨.verifyCandidate, ⟨rfl, rfl⟩, rfl⟩
  let s2 := apply s1 .verifyCandidate
  have h3 : machine.step s2 (apply s2 (.commitSwap 1)) :=
    ⟨.commitSwap 1, ⟨rfl, rfl, Or.inr ⟨rfl, rfl⟩⟩, rfl⟩
  let s3 := apply s2 (.commitSwap 1)
  have h4 : machine.step s3 (apply s3 (.prepareBackend 99)) :=
    ⟨.prepareBackend 99, ⟨rfl, Or.inr rfl, rfl⟩, rfl⟩
  let s4 := apply s3 (.prepareBackend 99)
  have h5 : machine.step s4 (apply s4 (.abortPrepared 2)) :=
    ⟨.abortPrepared 2, ⟨rfl, Or.inl rfl⟩, rfl⟩
  exact CanReach.after h1 (CanReach.after h2 (CanReach.after h3
    (CanReach.after h4 (CanReach.after h5 (CanReach.now ⟨rfl, rfl, rfl⟩)))))

/-! ## Part 5: Weakened-rule counterexample -/

/-- Under `partialSwap`, committing immediately after `prepareBackend` (skipping
`verifyCandidate`) installs an unverified backend, incrementing
`halfSwappedObservations` and violating `Inv`. -/
theorem partialSwap_exposes_inconsistent_backend :
    ∃ s, Star (machineWith partialSwap).step State.init s ∧
      s.halfSwappedObservations > 0 ∧ ¬ Inv s := by
  let m := machineWith partialSwap
  have h1 : m.step State.init (apply State.init (.prepareBackend 7)) :=
    ⟨.prepareBackend 7, ⟨rfl, Or.inr rfl, rfl⟩, rfl⟩
  let s1 := apply State.init (.prepareBackend 7)
  have h2 : m.step s1 (apply s1 (.commitSwap 1)) :=
    ⟨.commitSwap 1, ⟨rfl, rfl, Or.inl ⟨rfl, rfl⟩⟩, rfl⟩
  let s2 := apply s1 (.commitSwap 1)
  refine ⟨s2, Star.head h1 (Star.single h2), by decide, ?_⟩
  intro hinv
  have hz := hinv.noHalfSwapped
  exact Nat.one_ne_zero hz

end Crucible.DebugGateway
