import Crucible.Core.Machine

/-!
# Host assertion 5-quantifier state machine & terminal verdict absorption

Formal model of all 5 temporal quantifiers (`always`, `never`, `eventually`,
`alwaysBefore`, `leadsTo`) and terminal verdict absorption matching
`crates/crucible/crucible-engine/src/trigger/assertions/state_machine.rs`.

## Theorems

* `terminal_verdict_stable`: once an assertion reaches a terminal verdict
  (`passed` or `failed`), no production step can alter its verdict.
* `terminal_verdict_stable_star`: terminal verdicts remain permanently absorbed
  across arbitrary multi-step runs.
* `Inv.reach`: every reachable assertion state has zero terminal verdict flips.
* `can_reach_terminal`: from any initial quantifier state, a terminal verdict
  is reachable.
* `overwriteTerminalVerdict_flips_outcome`: weakened-rules counterexample
  showing that disabling terminal absorption allows a failed `always` assertion
  to flip to `passed`.
-/

namespace Crucible.Engine.Trigger.Quantifiers

open Crucible

/-! ## Part 1: Quantifiers, verdicts, and rules -/

/-- The five temporal quantifiers supported by Crucible host assertions. -/
inductive Quantifier where
  /-- Predicate `p` must hold at every observed boundary. -/
  | always
  /-- Predicate `p` must never hold at any observed boundary. -/
  | never
  /-- Predicate `p` must hold at least once before finalization. -/
  | eventually
  /-- Predicate `p` must hold at every boundary until milestone `q` becomes true. -/
  | alwaysBefore
  /-- Every occurrence of trigger `p` must eventually be followed by response `q`. -/
  | leadsTo
  deriving DecidableEq, Repr

/-- Evaluation verdict of one host assertion. -/
inductive Verdict where
  /-- Not yet terminally decided. -/
  | pending
  /-- Terminally satisfied / passing. -/
  | passed
  /-- Terminally violated / failed. -/
  | failed
  deriving DecidableEq, Repr

namespace Verdict

/-- Reports whether a verdict is terminal (`passed` or `failed`). -/
def isTerminal : Verdict → Bool
  | .pending => false
  | .passed | .failed => true

end Verdict

/-- Policy knobs for quantifier state transitions. -/
structure Rules where
  /-- Keep terminal verdicts absorbed (immutable) across subsequent events. -/
  absorbTerminalVerdict : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set that permits subsequent events to overwrite terminal verdicts. -/
def overwriteTerminalVerdict : Rules := { absorbTerminalVerdict := false }

/-! ## Part 2: Quantifier step machine -/

/-- State of one host assertion evaluator. -/
structure State where
  /-- Quantifier governing this assertion. -/
  quantifier : Quantifier
  /-- Current assertion verdict. -/
  verdict : Verdict
  /-- Armed obligation bit (used by `leadsTo` when `p` fired without `q` yet). -/
  armed : Bool
  /-- Number of observation samples processed. -/
  samplesObserved : Nat
  /-- Count of illegal terminal verdict flips (must be 0). -/
  terminalFlips : Nat
  deriving DecidableEq, Repr

/-- Initial pending state for `quantifier`. -/
def State.init (quantifier : Quantifier) : State where
  quantifier := quantifier
  verdict := .pending
  armed := false
  samplesObserved := 0
  terminalFlips := 0

/-- Events driving a host assertion state machine. -/
inductive Event where
  /-- Observe predicate pair `(p, q)` at one evaluation boundary. -/
  | observe (p q : Bool)
  /-- Finalize the assertion at end-of-run. -/
  | finalize
  deriving DecidableEq, Repr

/-- Structured refusals (all events are total; absorption handles terminal states). -/
inductive Refusal where
  /-- Placeholder refusal for interface uniformity. -/
  | terminalLocked
  deriving DecidableEq, Repr

/-- Guard predicate: every observation and finalization is permitted; terminal
absorption is enforced by `applyWith`. -/
def AllowedWith (_rules : Rules) (_s : State) (_e : Event) : Prop := True

/-- Executable guard check. -/
def checkWith (_rules : Rules) (_s : State) (_e : Event) : Except Refusal Unit := .ok ()

/-- Soundness of `checkWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event)
    (_h : checkWith rules s e = .ok ()) : AllowedWith rules s e := trivial

/-- Computes the next `(verdict, armed)` pair from an open (`pending`) state
on `observe p q`. -/
def stepPendingObserve (quantifier : Quantifier) (armed p q : Bool) : Verdict × Bool :=
  match quantifier with
  | .always => (if p then .pending else .failed, false)
  | .never => (if p then .failed else .pending, false)
  | .eventually => (if p then .passed else .pending, false)
  | .alwaysBefore =>
    if q then (.passed, false)
    else if p then (.pending, false)
    else (.failed, false)
  | .leadsTo =>
    (.pending, (armed || p) && !q)

/-- Computes the terminal verdict from an open (`pending`) state on `finalize`. -/
def stepPendingFinalize (quantifier : Quantifier) (armed : Bool) : Verdict :=
  match quantifier with
  | .always => .passed
  | .never => .passed
  | .eventually => .failed
  | .alwaysBefore => .passed
  | .leadsTo => if armed then .failed else .passed

/-- Total transition function parameterized by `rules`. -/
def applyWith (rules : Rules) (s : State) : Event → State
  | .observe p q =>
    if rules.absorbTerminalVerdict && s.verdict.isTerminal then
      { s with samplesObserved := s.samplesObserved + 1 }
    else
      let (nextV, nextArmed) := stepPendingObserve s.quantifier s.armed p q
      let flipped := s.verdict.isTerminal && (nextV != s.verdict)
      { s with
        verdict := nextV
        armed := nextArmed
        samplesObserved := s.samplesObserved + 1
        terminalFlips := s.terminalFlips + (if flipped then 1 else 0) }
  | .finalize =>
    if rules.absorbTerminalVerdict && s.verdict.isTerminal then
      s
    else
      let nextV := stepPendingFinalize s.quantifier s.armed
      let flipped := s.verdict.isTerminal && (nextV != s.verdict)
      { s with
        verdict := nextV
        terminalFlips := s.terminalFlips + (if flipped then 1 else 0) }

/-- Production transition function. -/
def apply (s : State) (e : Event) : State :=
  applyWith {} s e

/-- `StepMachine` parameterized by `rules`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := applyWith rules
  check := checkWith rules
  check_sound := checkWith_sound rules

/-- Production quantifier step machine. -/
def machine : StepMachine State Event Refusal :=
  machineWith {}

/-- One-step relation under `rules`. -/
abbrev stepWith (rules : Rules) : State → State → Prop :=
  (machineWith rules).step

/-- Production one-step relation. -/
abbrev step : State → State → Prop :=
  machine.step

/-! ## Part 3: Terminal absorption, invariant, and reachability -/

/-- Inductive invariant: zero terminal verdict flips ever occur. -/
structure Inv (s : State) : Prop where
  /-- Terminal verdicts are never overwritten. -/
  noTerminalFlips : s.terminalFlips = 0

/-- Initial state satisfies `Inv`. -/
theorem Inv.init (q : Quantifier) : Inv (State.init q) where
  noTerminalFlips := rfl

/-- Every production step preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : Quantifiers.step s t) : Inv t := by
  rcases hstep with ⟨e, _, rfl⟩
  dsimp only [machine, machineWith]
  cases e with
  | observe p q =>
    dsimp only [applyWith]
    cases hv : s.verdict <;>
      exact { noTerminalFlips := by simp [Verdict.isTerminal, hinv.noTerminalFlips] }
  | finalize =>
    dsimp only [applyWith]
    cases hv : s.verdict <;>
      exact { noTerminalFlips := by simp [Verdict.isTerminal, hinv.noTerminalFlips] }

/-- Every reachable state satisfies `Inv`. -/
theorem Inv.reach {q : Quantifier} {s : State}
    (r : Star Quantifiers.step (State.init q) s) : Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) r (Inv.init q)

/-- Terminal verdict absorption: once `s.verdict.isTerminal = true`, no
production step can change `verdict`. -/
theorem terminal_verdict_stable {s t : State} (hterm : s.verdict.isTerminal = true)
    (hstep : Quantifiers.step s t) : t.verdict = s.verdict := by
  rcases hstep with ⟨e, _, rfl⟩
  dsimp only [machine, machineWith, applyWith]
  cases e <;> simp [hterm]

/-- Terminal verdicts remain immutable across arbitrary multi-step runs. -/
theorem terminal_verdict_stable_star {s t : State} (hterm : s.verdict.isTerminal = true)
    (r : Star Quantifiers.step s t) : t.verdict = s.verdict := by
  induction r with
  | refl => rfl
  | tail _ hstep ih =>
    have hmid := terminal_verdict_stable (by rw [ih]; exact hterm) hstep
    exact hmid.trans ih

/-- Liveness: from any state `s`, finalizing reaches a terminal verdict. -/
theorem can_reach_terminal (s : State) :
    CanReach Quantifiers.step (fun t => t.verdict.isTerminal = true) s := by
  let s1 := apply s .finalize
  have h1 : Quantifiers.step s s1 := ⟨.finalize, trivial, rfl⟩
  refine CanReach.after h1 (CanReach.now ?_)
  dsimp only [s1, apply, applyWith]
  cases hv : s.verdict with
  | passed => simp [Verdict.isTerminal, hv]
  | failed => simp [Verdict.isTerminal, hv]
  | pending =>
    cases s.quantifier with
    | always => rfl
    | never => rfl
    | eventually => rfl
    | alwaysBefore => rfl
    | leadsTo =>
      cases s.armed <;> rfl

/-! ## Part 4: Weakened-rules counterexample -/

/-- Under `overwriteTerminalVerdict`, finalizing a failed `always` assertion
overwrites its terminal verdict from `failed` to `passed` and violates `Inv`. -/
theorem overwriteTerminalVerdict_flips_outcome :
    ∃ s, Star (stepWith overwriteTerminalVerdict) (State.init .always) s ∧
      s.verdict = .passed ∧ 0 < s.terminalFlips ∧ ¬ Inv s := by
  let s0 := State.init .always
  let s1 := applyWith overwriteTerminalVerdict s0 (.observe false false)
  let s2 := applyWith overwriteTerminalVerdict s1 .finalize
  have h1 : stepWith overwriteTerminalVerdict s0 s1 := ⟨.observe false false, trivial, rfl⟩
  have h2 : stepWith overwriteTerminalVerdict s1 s2 := ⟨.finalize, trivial, rfl⟩
  refine ⟨s2, Star.head h1 (Star.single h2), rfl, by decide, ?_⟩
  intro hinv
  have hzero := hinv.noTerminalFlips
  simp [s2, s1, s0, applyWith, State.init, overwriteTerminalVerdict,
    stepPendingObserve, stepPendingFinalize, Verdict.isTerminal] at hzero

end Crucible.Engine.Trigger.Quantifiers
