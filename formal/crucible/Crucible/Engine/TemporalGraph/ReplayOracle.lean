import Crucible.Core.Machine

/-!
# Replay-oracle equivalence (`fat_equals_thin_replay`)

Formal model of fat checkpoint materialization vs thin schedule replay from
root (or cached ancestor checkpoint) matching
`crates/crucible/crucible-engine/src/model/engine/replay.rs` and
`crates/crucible/crucible-engine/src/model/debug/time_travel.rs`.

## Theorems

* `fat_equals_thin_replay`: materializing a state from any valid fat ancestor
  checkpoint and replaying the suffix produces the exact same state digest as
  replaying the full thin schedule from genesis root.
* `fat_materialization_eq_thin_from_root`: a fat checkpoint materialized from
  root matches thin replay bit-for-bit.
* `Inv.reach`: every reachable replay-oracle verifier state has zero
  unverified digest mismatches accepted.
* `skipDigestVerify_accepts_divergent_fat_checkpoint`: weakened-rules
  counterexample showing that skipping replay-oracle verification admits a
  corrupted fat checkpoint whose digest diverges from thin replay.
-/

namespace Crucible.Engine.TemporalGraph.ReplayOracle

open Crucible

/-! ## Part 1: Deterministic reducer, thin replay, and fat checkpoints -/

/-- Pure deterministic state-digest transition for one schedule decision. -/
def stepDecision (digest : Nat) (decision : Nat) : Nat :=
  digest * 3 + decision + 1

/-- Thin replay: reduces a decision schedule starting from `rootDigest`. -/
def replayThin (rootDigest : Nat) (schedule : List Nat) : Nat :=
  schedule.foldl stepDecision rootDigest

/-- A fat checkpoint storing a materialized state digest for `prefixSched`. -/
structure FatCheckpoint where
  /-- Schedule prefix represented by this checkpoint. -/
  prefixSched : List Nat
  /-- Materialized state digest captured at the end of `prefixSched`. -/
  stateDigest : Nat
  deriving DecidableEq, Repr

/-- Materializes a valid fat checkpoint directly from `rootDigest` and `schedule`. -/
def materializeFat (rootDigest : Nat) (schedule : List Nat) : FatCheckpoint where
  prefixSched := schedule
  stateDigest := replayThin rootDigest schedule

/-- Restores a fat checkpoint and replays `suffix` forward. -/
def replayFromFat (ckpt : FatCheckpoint) (suffix : List Nat) : Nat :=
  suffix.foldl stepDecision ckpt.stateDigest

/-- Validity predicate: a fat checkpoint's digest matches thin replay from root. -/
def ValidFat (rootDigest : Nat) (ckpt : FatCheckpoint) : Prop :=
  ckpt.stateDigest = replayThin rootDigest ckpt.prefixSched

/-- Replay-oracle equivalence: restoring any valid fat checkpoint and replaying
`suffix` yields the exact same digest as thin replay of `prefixSched ++ suffix`
from genesis root. -/
theorem fat_equals_thin_replay (rootDigest : Nat) (ckpt : FatCheckpoint)
    (suffix : List Nat) (hvalid : ValidFat rootDigest ckpt) :
    replayFromFat ckpt suffix = replayThin rootDigest (ckpt.prefixSched ++ suffix) := by
  unfold replayFromFat ValidFat at *
  rw [hvalid]
  unfold replayThin
  rw [List.foldl_append]

/-- Direct fat checkpoint materialization equals thin replay from root. -/
theorem fat_materialization_eq_thin_from_root (rootDigest : Nat) (schedule : List Nat) :
    (materializeFat rootDigest schedule).stateDigest = replayThin rootDigest schedule := rfl

/-! ## Part 2: Replay-oracle verification step machine -/

/-- Policy knobs for replay-oracle verification on checkpoint loads. -/
structure Rules where
  /-- Require fat checkpoint digest to equal thin replay digest from root. -/
  verifyOracleMatch : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set that loads fat checkpoints without verifying thin replay match. -/
def skipDigestVerify : Rules := { verifyOracleMatch := false }

/-- State of the replay-oracle verifier. -/
structure State where
  /-- Genesis root digest. -/
  rootDigest : Nat
  /-- Count of verified checkpoints loaded. -/
  verifiedLoads : Nat
  /-- Count of divergent fat checkpoints erroneously loaded (must be 0). -/
  divergentLoads : Nat
  deriving DecidableEq, Repr

/-- Initial verifier state for `rootDigest`. -/
def State.init (rootDigest : Nat := 1) : State where
  rootDigest := rootDigest
  verifiedLoads := 0
  divergentLoads := 0

/-- Events on the replay-oracle verifier. -/
inductive Event where
  /-- Load a fat checkpoint and replay `suffix` against thin replay from root. -/
  | loadAndReplay (ckpt : FatCheckpoint) (suffix : List Nat)
  deriving DecidableEq, Repr

/-- Structured refusals for replay-oracle verification. -/
inductive Refusal where
  /-- Fat checkpoint digest or post-suffix digest diverged from thin replay. -/
  | replayOracleMismatch
  deriving DecidableEq, Repr

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (rules : Rules) (s : State) : Event → Prop
  | .loadAndReplay ckpt suffix =>
    rules.verifyOracleMatch = false ∨
      replayFromFat ckpt suffix = replayThin s.rootDigest (ckpt.prefixSched ++ suffix)

/-- Executable guard check parameterized by `rules`. -/
def checkWith (rules : Rules) (s : State) : Event → Except Refusal Unit
  | .loadAndReplay ckpt suffix =>
    if !rules.verifyOracleMatch then
      .ok ()
    else if replayFromFat ckpt suffix == replayThin s.rootDigest (ckpt.prefixSched ++ suffix) then
      .ok ()
    else
      .error .replayOracleMismatch

/-- Soundness of `checkWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event)
    (h : checkWith rules s e = .ok ()) : AllowedWith rules s e := by
  cases e with
  | loadAndReplay ckpt suffix =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hr : rules.verifyOracleMatch with
    | false => exact .inl rfl
    | true =>
      simp only [hr, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
      split at h
      · rename_i heq
        exact .inr (beq_iff_eq.mp heq)
      · cases h

/-- Total transition function parameterized by `rules`. -/
def applyWith (_rules : Rules) (s : State) : Event → State
  | .loadAndReplay ckpt suffix =>
    let fatOut := replayFromFat ckpt suffix
    let thinOut := replayThin s.rootDigest (ckpt.prefixSched ++ suffix)
    { s with
      verifiedLoads := s.verifiedLoads + (if fatOut == thinOut then 1 else 0)
      divergentLoads := s.divergentLoads + (if fatOut != thinOut then 1 else 0) }

/-- Production transition function. -/
def apply (s : State) (e : Event) : State :=
  applyWith {} s e

/-- `StepMachine` parameterized by `rules`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := applyWith rules
  check := checkWith rules
  check_sound := checkWith_sound rules

/-- Production replay-oracle verifier step machine. -/
def machine : StepMachine State Event Refusal :=
  machineWith {}

/-- One-step relation under `rules`. -/
abbrev stepWith (rules : Rules) : State → State → Prop :=
  (machineWith rules).step

/-- Production one-step relation. -/
abbrev step : State → State → Prop :=
  machine.step

/-- Inductive invariant: zero divergent fat checkpoints are ever loaded. -/
structure Inv (s : State) : Prop where
  /-- Zero divergent loads accepted. -/
  noDivergentLoads : s.divergentLoads = 0

/-- Initial state satisfies `Inv`. -/
theorem Inv.init (rootDigest : Nat) : Inv (State.init rootDigest) where
  noDivergentLoads := rfl

/-- Every production step preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : ReplayOracle.step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine, machineWith] at hallow ⊢
  cases e with
  | loadAndReplay ckpt suffix =>
    rcases hallow with hfalse | heq
    · cases hfalse
    · dsimp only [applyWith]
      exact { noDivergentLoads := by simp [heq, hinv.noDivergentLoads] }

/-- Every reachable state satisfies `Inv`. -/
theorem Inv.reach {rootDigest : Nat} {s : State}
    (r : Star ReplayOracle.step (State.init rootDigest) s) : Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) r (Inv.init rootDigest)

/-- Weakened counterexample: under `skipDigestVerify`, loading a corrupted fat
checkpoint with wrong digest `99` diverges from thin replay and violates `Inv`. -/
theorem skipDigestVerify_accepts_divergent_fat_checkpoint :
    ∃ s, Star (stepWith skipDigestVerify) (State.init 1) s ∧
      0 < s.divergentLoads ∧ ¬ Inv s := by
  let badCkpt : FatCheckpoint := { prefixSched := [1], stateDigest := 99 }
  let ev := Event.loadAndReplay badCkpt [2]
  let s0 := State.init 1
  let s1 := applyWith skipDigestVerify s0 ev
  have h1 : stepWith skipDigestVerify s0 s1 := ⟨ev, .inl rfl, rfl⟩
  refine ⟨s1, Star.single h1, by decide, ?_⟩
  intro hinv
  have hzero := hinv.noDivergentLoads
  simp [s1, s0, ev, badCkpt, applyWith, State.init, replayFromFat, replayThin, stepDecision] at hzero

end Crucible.Engine.TemporalGraph.ReplayOracle
