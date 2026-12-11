import Crucible.Engine.Trigger.Quantifiers

/-!
# Online-vs-offline 5-quantifier assertion bisimulation

Formal proof that streaming step-by-step online assertion evaluation over a
recorded event log produces the exact same 5-quantifier verdict as offline
batch evaluation (`OfflineAssertionChecker`), matching
`crates/crucible/crucible-engine/src/trigger/assertions/offline.rs` and
`state_machine.rs`.

## Theorems

* `online_equals_offline_verdict`: for every quantifier (`always`, `never`,
  `eventually`, `alwaysBefore`, `leadsTo`) and every finite event log
  `log : List Sample`, `evalOnline quant log = evalOffline quant log`.
* `dropLastSample_diverges_offline_vs_online`: weakened counterexample showing
  that omitting the final sample during offline batch evaluation produces a
  different verdict than online evaluation.
-/

namespace Crucible.Engine.Trigger.OfflineBisim

open Crucible.Engine.Trigger.Quantifiers

/-! ## Part 1: Event-log samples, online streaming evaluator, and offline batch evaluator -/

/-- One observation boundary sample carrying predicate pair `(p, q)`. -/
structure Sample where
  /-- Primary predicate truth value at this boundary. -/
  p : Bool
  /-- Secondary predicate truth value (milestone for `alwaysBefore`, response for `leadsTo`). -/
  q : Bool
  deriving DecidableEq, Repr

/-- Feeds a list of samples step-by-step into the online `Quantifiers.apply`
state machine. -/
def runOnlineSamples (s : State) (log : List Sample) : State :=
  log.foldl (fun st sample => apply st (.observe sample.p sample.q)) s

/-- Online streaming evaluation: starts from `State.init quant`, steps every
sample in `log` through `Quantifiers.apply`, and finalizes. -/
def evalOnline (quant : Quantifier) (log : List Sample) : Verdict :=
  (apply (runOnlineSamples (State.init quant) log) .finalize).verdict

/-- Offline batch semantics for `alwaysBefore`. -/
def offlineAlwaysBefore : List Sample → Verdict
  | [] => .passed
  | s :: rest =>
    if s.q then .passed
    else if !s.p then .failed
    else offlineAlwaysBefore rest

/-- Offline batch semantics for `leadsTo` starting from `armed`. -/
def offlineLeadsTo (armed : Bool) : List Sample → Verdict
  | [] => if armed then .failed else .passed
  | s :: rest => offlineLeadsTo ((armed || s.p) && !s.q) rest

/-- Offline batch evaluation of all 5 quantifiers directly over `log`. -/
def evalOffline (quant : Quantifier) (log : List Sample) : Verdict :=
  match quant with
  | .always => if log.all (·.p) then .passed else .failed
  | .never => if log.all (fun s => !s.p) then .passed else .failed
  | .eventually => if log.any (·.p) then .passed else .failed
  | .alwaysBefore => offlineAlwaysBefore log
  | .leadsTo => offlineLeadsTo false log

/-! ## Part 2: Online-vs-offline bisimulation proof -/

private theorem runOnlineSamples_cons (s : State) (sample : Sample) (rest : List Sample) :
    runOnlineSamples s (sample :: rest) =
      runOnlineSamples (apply s (.observe sample.p sample.q)) rest := rfl

private theorem runOnlineSamples_terminal_stable (s : State) (log : List Sample)
    (hterm : s.verdict.isTerminal = true) :
    (runOnlineSamples s log).verdict = s.verdict := by
  induction log generalizing s with
  | nil => rfl
  | cons sample rest ih =>
    rw [runOnlineSamples_cons]
    have hstep : (apply s (.observe sample.p sample.q)).verdict = s.verdict := by
      simp [apply, applyWith, hterm]
    have hterm' : (apply s (.observe sample.p sample.q)).verdict.isTerminal = true := by
      rw [hstep]; exact hterm
    exact (ih (apply s (.observe sample.p sample.q)) hterm').trans hstep

private theorem finalize_terminal (s : State) (hterm : s.verdict.isTerminal = true) :
    (apply s .finalize).verdict = s.verdict := by
  simp [apply, applyWith, hterm]

private theorem online_always_eq (s : State) (log : List Sample)
    (hq : s.quantifier = .always) (hp : s.verdict = .pending) :
    (apply (runOnlineSamples s log) .finalize).verdict =
      if log.all (·.p) then .passed else .failed := by
  induction log generalizing s with
  | nil =>
    simp [runOnlineSamples, apply, applyWith, hq, hp, Verdict.isTerminal, stepPendingFinalize]
  | cons sample rest ih =>
    rcases sample with ⟨sp, sq⟩
    rw [runOnlineSamples_cons]
    simp only [List.all_cons]
    cases sp with
    | true =>
      simp only [Bool.true_and]
      exact ih (apply s (.observe true sq))
        (by simp [apply, applyWith, hq, hp, Verdict.isTerminal])
        (by simp [apply, applyWith, hq, hp, Verdict.isTerminal, stepPendingObserve])
    | false =>
      simp only [Bool.false_and, Bool.false_eq_true, ↓reduceIte]
      have hv : (apply s (.observe false sq)).verdict = .failed := by
        simp [apply, applyWith, hq, hp, Verdict.isTerminal, stepPendingObserve]
      have hterm : (apply s (.observe false sq)).verdict.isTerminal = true := by
        rw [hv]; rfl
      have hstay := runOnlineSamples_terminal_stable (apply s (.observe false sq)) rest hterm
      have hfin := finalize_terminal (runOnlineSamples (apply s (.observe false sq)) rest)
        (by rw [hstay]; exact hterm)
      rw [hfin, hstay, hv]

private theorem online_never_eq (s : State) (log : List Sample)
    (hq : s.quantifier = .never) (hp : s.verdict = .pending) :
    (apply (runOnlineSamples s log) .finalize).verdict =
      if log.all (fun x => !x.p) then .passed else .failed := by
  induction log generalizing s with
  | nil =>
    simp [runOnlineSamples, apply, applyWith, hq, hp, Verdict.isTerminal, stepPendingFinalize]
  | cons sample rest ih =>
    rcases sample with ⟨sp, sq⟩
    rw [runOnlineSamples_cons]
    simp only [List.all_cons]
    cases sp with
    | false =>
      simp only [Bool.not_false, Bool.true_and]
      exact ih (apply s (.observe false sq))
        (by simp [apply, applyWith, hq, hp, Verdict.isTerminal])
        (by simp [apply, applyWith, hq, hp, Verdict.isTerminal, stepPendingObserve])
    | true =>
      simp only [Bool.not_true, Bool.false_and, Bool.false_eq_true, ↓reduceIte]
      have hv : (apply s (.observe true sq)).verdict = .failed := by
        simp [apply, applyWith, hq, hp, Verdict.isTerminal, stepPendingObserve]
      have hterm : (apply s (.observe true sq)).verdict.isTerminal = true := by
        rw [hv]; rfl
      have hstay := runOnlineSamples_terminal_stable (apply s (.observe true sq)) rest hterm
      have hfin := finalize_terminal (runOnlineSamples (apply s (.observe true sq)) rest)
        (by rw [hstay]; exact hterm)
      rw [hfin, hstay, hv]

private theorem online_eventually_eq (s : State) (log : List Sample)
    (hq : s.quantifier = .eventually) (hp : s.verdict = .pending) :
    (apply (runOnlineSamples s log) .finalize).verdict =
      if log.any (·.p) then .passed else .failed := by
  induction log generalizing s with
  | nil =>
    simp [runOnlineSamples, apply, applyWith, hq, hp, Verdict.isTerminal, stepPendingFinalize]
  | cons sample rest ih =>
    rcases sample with ⟨sp, sq⟩
    rw [runOnlineSamples_cons]
    simp only [List.any_cons]
    cases sp with
    | true =>
      simp only [Bool.true_or, ↓reduceIte]
      have hv : (apply s (.observe true sq)).verdict = .passed := by
        simp [apply, applyWith, hq, hp, Verdict.isTerminal, stepPendingObserve]
      have hterm : (apply s (.observe true sq)).verdict.isTerminal = true := by
        rw [hv]; rfl
      have hstay := runOnlineSamples_terminal_stable (apply s (.observe true sq)) rest hterm
      have hfin := finalize_terminal (runOnlineSamples (apply s (.observe true sq)) rest)
        (by rw [hstay]; exact hterm)
      rw [hfin, hstay, hv]
    | false =>
      simp only [Bool.false_or]
      exact ih (apply s (.observe false sq))
        (by simp [apply, applyWith, hq, hp, Verdict.isTerminal])
        (by simp [apply, applyWith, hq, hp, Verdict.isTerminal, stepPendingObserve])

private theorem online_alwaysBefore_eq (s : State) (log : List Sample)
    (hq : s.quantifier = .alwaysBefore) (hp : s.verdict = .pending) :
    (apply (runOnlineSamples s log) .finalize).verdict = offlineAlwaysBefore log := by
  induction log generalizing s with
  | nil =>
    simp [runOnlineSamples, offlineAlwaysBefore, apply, applyWith, hq, hp,
      Verdict.isTerminal, stepPendingFinalize]
  | cons sample rest ih =>
    rcases sample with ⟨sp, sq⟩
    rw [runOnlineSamples_cons]
    simp only [offlineAlwaysBefore]
    cases sq with
    | true =>
      simp only [↓reduceIte]
      have hv : (apply s (.observe sp true)).verdict = .passed := by
        simp [apply, applyWith, hq, hp, Verdict.isTerminal, stepPendingObserve]
      have hterm : (apply s (.observe sp true)).verdict.isTerminal = true := by
        rw [hv]; rfl
      have hstay := runOnlineSamples_terminal_stable (apply s (.observe sp true)) rest hterm
      have hfin := finalize_terminal (runOnlineSamples (apply s (.observe sp true)) rest)
        (by rw [hstay]; exact hterm)
      rw [hfin, hstay, hv]
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      cases sp with
      | false =>
        simp only [Bool.not_false, ↓reduceIte]
        have hv : (apply s (.observe false false)).verdict = .failed := by
          simp [apply, applyWith, hq, hp, Verdict.isTerminal, stepPendingObserve]
        have hterm : (apply s (.observe false false)).verdict.isTerminal = true := by
          rw [hv]; rfl
        have hstay := runOnlineSamples_terminal_stable (apply s (.observe false false)) rest hterm
        have hfin := finalize_terminal (runOnlineSamples (apply s (.observe false false)) rest)
          (by rw [hstay]; exact hterm)
        rw [hfin, hstay, hv]
      | true =>
        simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        exact ih (apply s (.observe true false))
          (by simp [apply, applyWith, hq, hp, Verdict.isTerminal])
          (by simp [apply, applyWith, hq, hp, Verdict.isTerminal, stepPendingObserve])

private theorem online_leadsTo_eq (s : State) (log : List Sample)
    (hq : s.quantifier = .leadsTo) (hp : s.verdict = .pending) :
    (apply (runOnlineSamples s log) .finalize).verdict = offlineLeadsTo s.armed log := by
  induction log generalizing s with
  | nil =>
    simp [runOnlineSamples, offlineLeadsTo, apply, applyWith, hq, hp,
      Verdict.isTerminal, stepPendingFinalize]
  | cons sample rest ih =>
    rcases sample with ⟨sp, sq⟩
    rw [runOnlineSamples_cons]
    simp only [offlineLeadsTo]
    have harmed : (apply s (.observe sp sq)).armed =
        ((s.armed || sp) && !sq) := by
      simp [apply, applyWith, hq, hp, Verdict.isTerminal, stepPendingObserve]
    rw [← harmed]
    exact ih (apply s (.observe sp sq))
      (by simp [apply, applyWith, hq, hp, Verdict.isTerminal])
      (by simp [apply, applyWith, hq, hp, Verdict.isTerminal, stepPendingObserve])

/-- Online-vs-offline bisimulation: streaming step-by-step evaluation over any
event log produces the exact same 5-quantifier verdict as offline batch evaluation. -/
theorem online_equals_offline_verdict (quant : Quantifier) (log : List Sample) :
    evalOnline quant log = evalOffline quant log := by
  unfold evalOnline evalOffline
  cases quant with
  | always => exact online_always_eq (State.init .always) log rfl rfl
  | never => exact online_never_eq (State.init .never) log rfl rfl
  | eventually => exact online_eventually_eq (State.init .eventually) log rfl rfl
  | alwaysBefore => exact online_alwaysBefore_eq (State.init .alwaysBefore) log rfl rfl
  | leadsTo => exact online_leadsTo_eq (State.init .leadsTo) log rfl rfl

/-! ## Part 3: Weakened counterexample -/

/-- Weakened offline evaluator that omits the last sample of the event log. -/
def evalOfflineDropLast (quant : Quantifier) (log : List Sample) : Verdict :=
  evalOffline quant log.dropLast

/-- Weakened counterexample: dropping the final sample in offline evaluation
diverges from online evaluation on an `always` violation at the tail of the log. -/
theorem dropLastSample_diverges_offline_vs_online :
    ∃ quant log, evalOfflineDropLast quant log ≠ evalOnline quant log := by
  let log : List Sample := [{ p := true, q := false }, { p := false, q := false }]
  refine ⟨.always, log, ?_⟩
  decide

end Crucible.Engine.Trigger.OfflineBisim
