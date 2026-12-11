import Crucible.Core.Machine

/-!
# Controllable-only failure schedule minimization

Formal model of Crucible's failure-schedule minimization matching
`crates/crucible/crucible-engine/src/model/engine/por_minimization.rs`.

Minimization removes only controllable explorer decisions (`preemption`,
`override`, `branch`) that still reproduce the target failure predicate;
uncontrollable replay-re-emitted records (`deliveryOrder`, `rngDraw`) are
strictly preserved in order so minimized schedules never diverge on replay.

## Theorems

* `minimized_preserves_failure`: if `fails sched = true`, then
  `fails (minimizeSchedule fails sched) = true`.
* `uncontrollable_events_preserved`: the subsequence of uncontrollable
  decisions in `minimizeSchedule fails sched` is identical to `sched`.
* `minimized_length_le`: `(minimizeSchedule fails sched).length ≤ sched.length`.
* `dropUncontrollable_invalidates_schedule`: weakened counterexample showing
  that allowing uncontrollable decisions to be dropped violates
  `uncontrollable_events_preserved` and breaks replay validity.
-/

namespace Crucible.Engine.TemporalGraph.Minimization

/-! ## Part 1: Controllable vs uncontrollable decisions -/

/-- Classification of a schedule decision for minimization. -/
inductive DecisionKind where
  /-- Controllable explorer preemption decision. -/
  | preemption
  /-- Controllable fault or parameter override. -/
  | override
  /-- Controllable campaign branch choice. -/
  | branch
  /-- Uncontrollable deterministic delivery-order record. -/
  | deliveryOrder
  /-- Uncontrollable deterministic RNG draw record. -/
  | rngDraw
  deriving DecidableEq, Repr

/-- One schedule decision. -/
structure Decision where
  /-- Decision classification. -/
  kind : DecisionKind
  /-- Decision payload identifier. -/
  payload : Nat
  deriving DecidableEq, Repr

/-- Reports whether a decision is controllable by the explorer and therefore
eligible for removal during minimization. -/
def Decision.isControllable (d : Decision) : Bool :=
  match d.kind with
  | .preemption | .override | .branch => true
  | .deliveryOrder | .rngDraw => false

/-! ## Part 2: Controllable-only greedy minimizer -/

/-- Iterative pass scanning `rest` after committed `prefixAcc`, dropping a
controllable decision whenever the remaining schedule still satisfies `fails`. -/
def minimizeAux (fails : List Decision → Bool) (prefixAcc : List Decision) :
    List Decision → List Decision
  | [] => prefixAcc
  | d :: rest =>
    if d.isControllable && fails (prefixAcc ++ rest) then
      minimizeAux fails prefixAcc rest
    else
      minimizeAux fails (prefixAcc ++ [d]) rest

/-- Minimizes a failing schedule by dropping only redundant controllable decisions. -/
def minimizeSchedule (fails : List Decision → Bool) (sched : List Decision) : List Decision :=
  minimizeAux fails [] sched

/-! ## Part 3: Minimization soundness theorems -/

private theorem minimizeAux_preserves_failure (fails : List Decision → Bool)
    (prefixAcc rest : List Decision) (hf : fails (prefixAcc ++ rest) = true) :
    fails (minimizeAux fails prefixAcc rest) = true := by
  induction rest generalizing prefixAcc with
  | nil =>
    simpa [minimizeAux] using hf
  | cons d tl ih =>
    simp only [minimizeAux]
    by_cases hdrop : (d.isControllable && fails (prefixAcc ++ tl)) = true
    · simp only [hdrop, ↓reduceIte]
      have hsub : fails (prefixAcc ++ tl) = true := (Bool.and_eq_true _ _).mp hdrop |>.2
      exact ih prefixAcc hsub
    · simp only [hdrop, Bool.false_eq_true, ↓reduceIte]
      apply ih (prefixAcc ++ [d])
      simpa [List.append_assoc] using hf

/-- Minimizing a failing schedule preserves the failure predicate. -/
theorem minimized_preserves_failure (fails : List Decision → Bool) (sched : List Decision)
    (hf : fails sched = true) :
    fails (minimizeSchedule fails sched) = true :=
  minimizeAux_preserves_failure fails [] sched hf

private theorem minimizeAux_preserves_uncontrollable (fails : List Decision → Bool)
    (prefixAcc rest : List Decision) :
    (minimizeAux fails prefixAcc rest).filter (fun d => !d.isControllable) =
      (prefixAcc ++ rest).filter (fun d => !d.isControllable) := by
  induction rest generalizing prefixAcc with
  | nil =>
    simp [minimizeAux]
  | cons d tl ih =>
    simp only [minimizeAux]
    by_cases hdrop : (d.isControllable && fails (prefixAcc ++ tl)) = true
    · simp only [hdrop, ↓reduceIte]
      have hc : d.isControllable = true := (Bool.and_eq_true _ _).mp hdrop |>.1
      rw [ih prefixAcc]
      simp [List.filter_append, hc]
    · simp only [hdrop, Bool.false_eq_true, ↓reduceIte]
      rw [ih (prefixAcc ++ [d])]
      simp [List.append_assoc]

/-- Minimization strictly preserves all uncontrollable decisions in order. -/
theorem uncontrollable_events_preserved (fails : List Decision → Bool) (sched : List Decision) :
    (minimizeSchedule fails sched).filter (fun d => !d.isControllable) =
      sched.filter (fun d => !d.isControllable) :=
  minimizeAux_preserves_uncontrollable fails [] sched

private theorem minimizeAux_length_le (fails : List Decision → Bool)
    (prefixAcc rest : List Decision) :
    (minimizeAux fails prefixAcc rest).length ≤ prefixAcc.length + rest.length := by
  induction rest generalizing prefixAcc with
  | nil =>
    simp [minimizeAux]
  | cons d tl ih =>
    simp only [minimizeAux, List.length_cons]
    split
    · have h := ih prefixAcc
      omega
    · have h := ih (prefixAcc ++ [d])
      simp only [List.length_append, List.length_singleton] at h
      omega

/-- Minimizing never increases schedule length. -/
theorem minimized_length_le (fails : List Decision → Bool) (sched : List Decision) :
    (minimizeSchedule fails sched).length ≤ sched.length := by
  simpa [minimizeSchedule] using minimizeAux_length_le fails [] sched

/-! ## Part 4: Weakened counterexample -/

/-- Weakened minimizer that removes decisions regardless of controllability. -/
def minimizeDropAllAux (fails : List Decision → Bool) (prefixAcc : List Decision) :
    List Decision → List Decision
  | [] => prefixAcc
  | d :: rest =>
    if fails (prefixAcc ++ rest) then
      minimizeDropAllAux fails prefixAcc rest
    else
      minimizeDropAllAux fails (prefixAcc ++ [d]) rest

/-- Weakened schedule minimizer ignoring controllability. -/
def minimizeDropAll (fails : List Decision → Bool) (sched : List Decision) : List Decision :=
  minimizeDropAllAux fails [] sched

/-- Weakened counterexample: dropping an uncontrollable `deliveryOrder` record
produces a schedule that violates `uncontrollable_events_preserved` (invalidating
deterministic replay). -/
theorem dropUncontrollable_invalidates_schedule :
    ∃ (fails : List Decision → Bool) (sched : List Decision),
      fails sched = true ∧
        (minimizeDropAll fails sched).filter (fun d => !d.isControllable) ≠
          sched.filter (fun d => !d.isControllable) := by
  let fails : List Decision → Bool := fun s => s.any (fun d => d.payload == 99)
  let sched : List Decision :=
    [{ kind := .deliveryOrder, payload := 1 }, { kind := .preemption, payload := 99 }]
  refine ⟨fails, sched, by decide, by decide⟩

end Crucible.Engine.TemporalGraph.Minimization
