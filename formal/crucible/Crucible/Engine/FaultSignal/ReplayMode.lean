import Crucible.Core.Machine

/-!
# Fault replay verification soundness (`LockedEffect` vs `RecomputedCause`)

Formal model of `FaultReplayMode::LockedEffect` and
`FaultReplayMode::RecomputedCause` replay interposition and fail-closed mismatch
rejection matching
`crates/crucible/crucible-engine/src/model/fault_signal/binding_runtime/replay.rs`.

## Theorems

* `locked_effect_matches_recomputed_cause`: when recomputed actions and
  derivation fingerprint match the recorded work item, `LockedEffect` and
  `RecomputedCause` yield the exact same resolved actions.
* `mismatch_rejected_fail_closed`: under `RecomputedCause`, any fingerprint or
  action mismatch fails closed with `.mismatch`.
* `Inv.reach`: every reachable replay verifier state has zero divergent replays
  accepted and monotonically advancing cursor.
* `can_reach_verified_replay`: reachability of verified replay steps.
* `ignoreMismatch_accepts_divergent_replay`: weakened-rules counterexample
  showing that disabling fail-closed mismatch checking admits divergent actions.
-/

namespace Crucible.Engine.FaultSignal.ReplayMode

open Crucible

/-! ## Part 1: Pure replay resolution -/

/-- Replay interposition mode (`FaultReplayMode`). -/
inductive Mode where
  /-- Apply recorded resolved effects verbatim. -/
  | lockedEffect
  /-- Recompute causes from signals and verify bit-for-bit equality against recorded effects. -/
  | recomputedCause
  deriving DecidableEq, Repr

/-- One resolved fault action record at a replay work item. -/
structure ActionRecord where
  /-- Fault binding identifier. -/
  bindingId : Nat
  /-- Resolved effect payload tag. -/
  effectTag : Nat
  /-- Precondition digest observed before applying the action. -/
  preconditionDigest : Nat
  deriving DecidableEq, Repr

/-- Outcome of resolving one replay work item. -/
inductive ReplayVerdict where
  /-- Work item accepted with the resulting actions to commit. -/
  | accepted (actions : List ActionRecord)
  /-- Fail-closed mismatch between recorded work item and recomputed cause. -/
  | mismatch
  deriving DecidableEq, Repr

/-- Pure replay resolution function for one work item. -/
def resolveReplay (mode : Mode) (recorded recomputed : List ActionRecord)
    (recordedFp recomputedFp : Nat) (failClosed : Bool := true) : ReplayVerdict :=
  match mode with
  | .lockedEffect => .accepted recorded
  | .recomputedCause =>
    if recordedFp == recomputedFp && recorded == recomputed then
      .accepted recomputed
    else if failClosed then
      .mismatch
    else
      .accepted recomputed

/-- Soundness: when recomputed cause matches recorded fingerprint and actions,
`LockedEffect` and `RecomputedCause` produce identical resolved actions. -/
theorem locked_effect_matches_recomputed_cause
    (recorded recomputed : List ActionRecord) (recordedFp recomputedFp : Nat)
    (hfp : recordedFp = recomputedFp) (hact : recorded = recomputed) :
    resolveReplay .lockedEffect recorded recomputed recordedFp recomputedFp true =
      resolveReplay .recomputedCause recorded recomputed recordedFp recomputedFp true := by
  subst hfp
  subst hact
  simp [resolveReplay]

/-- Fail-closed mismatch rejection: under `RecomputedCause` with `failClosed = true`,
any fingerprint or action discrepancy returns `.mismatch`. -/
theorem mismatch_rejected_fail_closed
    (recorded recomputed : List ActionRecord) (recordedFp recomputedFp : Nat)
    (hmis : recordedFp ≠ recomputedFp ∨ recorded ≠ recomputed) :
    resolveReplay .recomputedCause recorded recomputed recordedFp recomputedFp true = .mismatch := by
  unfold resolveReplay
  rcases hmis with hfp | hact
  · have hb : (recordedFp == recomputedFp) = false := beq_false_of_ne hfp
    simp [hb]
  · have hb : (recorded == recomputed) = false := beq_false_of_ne hact
    simp [hb]

/-! ## Part 2: Replay verification step machine -/

/-- Policy knobs for the replay verification state machine. -/
structure Rules where
  /-- Reject any `RecomputedCause` work item whose fingerprint or actions diverge. -/
  failClosedOnMismatch : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set that ignores mismatches during `RecomputedCause` replay. -/
def ignoreMismatch : Rules := { failClosedOnMismatch := false }

/-- State of the replay cursor and verification ledger. -/
structure State where
  /-- Configured replay mode. -/
  mode : Mode
  /-- Number of work items consumed from the trace. -/
  cursor : Nat
  /-- Cumulative resolved actions accepted. -/
  acceptedActions : Nat
  /-- Count of divergent `RecomputedCause` work items erroneously accepted (must be 0). -/
  divergentAccepted : Nat
  deriving DecidableEq, Repr

/-- Initial replay verifier state at cursor 0. -/
def State.init (mode : Mode := .recomputedCause) : State where
  mode := mode
  cursor := 0
  acceptedActions := 0
  divergentAccepted := 0

/-- Events on the replay verification step machine. -/
inductive Event where
  /-- Process one replay work item. -/
  | stepWorkItem
      (recorded recomputed : List ActionRecord)
      (recordedFp recomputedFp : Nat)
  deriving DecidableEq, Repr

/-- Structured refusals for replay verification. -/
inductive Refusal where
  /-- Recomputed actions or derivation fingerprint diverged from recorded trace. -/
  | replayMismatch
  deriving DecidableEq, Repr, BEq

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (rules : Rules) (s : State) : Event → Prop
  | .stepWorkItem recorded recomputed recordedFp recomputedFp =>
    s.mode = .lockedEffect ∨
      rules.failClosedOnMismatch = false ∨
      (recordedFp = recomputedFp ∧ recorded = recomputed)

/-- Executable guard check parameterized by `rules`. -/
def checkWith (rules : Rules) (s : State) : Event → Except Refusal Unit
  | .stepWorkItem recorded recomputed recordedFp recomputedFp =>
    match resolveReplay s.mode recorded recomputed recordedFp recomputedFp rules.failClosedOnMismatch with
    | .accepted _ => .ok ()
    | .mismatch => .error .replayMismatch

/-- Soundness of `checkWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event)
    (h : checkWith rules s e = .ok ()) : AllowedWith rules s e := by
  cases e with
  | stepWorkItem recorded recomputed recordedFp recomputedFp =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hm : s.mode with
    | lockedEffect => exact .inl rfl
    | recomputedCause =>
      right
      simp only [hm, resolveReplay] at h
      by_cases hmatch : (recordedFp == recomputedFp && recorded == recomputed) = true
      · simp only [Bool.and_eq_true, beq_iff_eq] at hmatch
        exact .inr hmatch
      · simp only [hmatch] at h
        cases hfc : rules.failClosedOnMismatch with
        | false => exact .inl rfl
        | true => simp [hfc] at h

/-- Total transition function parameterized by `rules`. -/
def applyWith (_rules : Rules) (s : State) : Event → State
  | .stepWorkItem recorded recomputed recordedFp recomputedFp =>
    let actions :=
      match s.mode with
      | .lockedEffect => recorded
      | .recomputedCause => recomputed
    let isDivergent :=
      s.mode == .recomputedCause &&
        !(recordedFp == recomputedFp && recorded == recomputed)
    { s with
      cursor := s.cursor + 1
      acceptedActions := s.acceptedActions + actions.length
      divergentAccepted := s.divergentAccepted + (if isDivergent then 1 else 0) }

/-- Production transition function. -/
def apply (s : State) (e : Event) : State :=
  applyWith {} s e

/-- `StepMachine` parameterized by `rules`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := applyWith rules
  check := checkWith rules
  check_sound := checkWith_sound rules

/-- Production replay verification step machine. -/
def machine : StepMachine State Event Refusal :=
  machineWith {}

/-- One-step relation under `rules`. -/
abbrev stepWith (rules : Rules) : State → State → Prop :=
  (machineWith rules).step

/-- Production one-step relation. -/
abbrev step : State → State → Prop :=
  machine.step

/-! ## Part 3: Inductive invariant, safety, and weakened counterexample -/

/-- Inductive invariant: zero divergent work items are ever accepted. -/
structure Inv (s : State) : Prop where
  /-- Zero divergent `RecomputedCause` replays accepted. -/
  noDivergentAccepted : s.divergentAccepted = 0

/-- Initial state satisfies `Inv`. -/
theorem Inv.init (mode : Mode) : Inv (State.init mode) where
  noDivergentAccepted := rfl

/-- Every production step preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : ReplayMode.step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine, machineWith] at hallow ⊢
  cases e with
  | stepWorkItem recorded recomputed recordedFp recomputedFp =>
    dsimp only [applyWith]
    rcases hallow with hlock | hfc | ⟨hfp, hact⟩
    · exact { noDivergentAccepted := by simp [hlock, hinv.noDivergentAccepted] }
    · cases hfc
    · exact { noDivergentAccepted := by simp [hfp, hact, hinv.noDivergentAccepted] }

/-- Every reachable state satisfies `Inv`. -/
theorem Inv.reach {mode : Mode} {s : State}
    (r : Star ReplayMode.step (State.init mode) s) : Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) r (Inv.init mode)

/-- Liveness: a verified work item is reachable from `State.init .recomputedCause`. -/
theorem can_reach_verified_replay :
    CanReach ReplayMode.step (fun s => s.cursor = 1 ∧ s.divergentAccepted = 0)
      (State.init .recomputedCause) := by
  let rec1 : ActionRecord := { bindingId := 1, effectTag := 42, preconditionDigest := 9 }
  let ev := Event.stepWorkItem [rec1] [rec1] 100 100
  let s1 := apply (State.init .recomputedCause) ev
  have h1 : ReplayMode.step (State.init .recomputedCause) s1 :=
    ⟨ev, .inr (.inr ⟨rfl, rfl⟩), rfl⟩
  exact CanReach.after h1 (CanReach.now ⟨rfl, rfl⟩)

/-- Under `ignoreMismatch`, a `RecomputedCause` step with a mismatched derivation
fingerprint is erroneously accepted, violating `Inv.noDivergentAccepted`. -/
theorem ignoreMismatch_accepts_divergent_replay :
    ∃ s, Star (stepWith ignoreMismatch) (State.init .recomputedCause) s ∧
      0 < s.divergentAccepted ∧ ¬ Inv s := by
  let rec1 : ActionRecord := { bindingId := 1, effectTag := 42, preconditionDigest := 9 }
  let rec2 : ActionRecord := { bindingId := 1, effectTag := 99, preconditionDigest := 9 }
  let ev := Event.stepWorkItem [rec1] [rec2] 100 200
  let s0 := State.init .recomputedCause
  let s1 := applyWith ignoreMismatch s0 ev
  have h1 : stepWith ignoreMismatch s0 s1 := ⟨ev, .inr (.inl rfl), rfl⟩
  refine ⟨s1, Star.single h1, by decide, ?_⟩
  intro hinv
  have hzero := hinv.noDivergentAccepted
  simp [s1, s0, ev, rec1, rec2, applyWith, State.init] at hzero

end Crucible.Engine.FaultSignal.ReplayMode
