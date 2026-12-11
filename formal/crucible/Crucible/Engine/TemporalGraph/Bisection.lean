import Crucible.Core.Machine

/-!
# Replay divergence bisection completeness

Formal model of binary-search divergence bisection over schedule prefix lengths
matching `DebugReplayOracleBisectionRequest` in
`crates/crucible/crucible-engine/src/model/debug/time_travel.rs`.

Given a matching predicate `matches : Nat → Bool` with `matches 0 = true` and
`matches n = false` (`n > 0`), `bisect matches 0 n` terminates in `O(log n)`
steps and returns an exact boundary index `k < n` satisfying
`matches k = true ∧ matches (k + 1) = false`.

## Theorems

* `bisect_spec`: general invariant for any bracket `[lo, hi]` with `lo < hi`,
  `matches lo = true`, and `matches hi = false`.
* `bisect_finds_first_divergent_index`: for `n > 0` with `matches 0 = true` and
  `matches n = false`, `bisect matches 0 n` locates `k < n` with
  `matches k = true ∧ matches (k + 1) = false`.
* `bisect_unique_first_divergent_of_monotone`: when `matches` is monotone
  (prefix-closed), every index `≤ k` matches and every index `≥ k + 1` diverges.
* `wrongMidpoint_misses_boundary`: weakened counterexample showing that a buggy
  bisection narrowing the wrong half misses the exact divergence boundary.
-/

namespace Crucible.Engine.TemporalGraph.Bisection

/-! ## Part 1: Binary search bisection -/

/-- Binary search locating an adjacent transition `(k, k + 1)` inside `[lo, hi]`
where `matchFn k = true` and `matchFn (k + 1) = false`. -/
def bisect (matchFn : Nat → Bool) (lo hi : Nat) : Nat :=
  if h : lo + 1 < hi then
    let mid := (lo + hi) / 2
    if matchFn mid then
      bisect matchFn mid hi
    else
      bisect matchFn lo mid
  else
    lo
termination_by hi - lo
decreasing_by
  · omega
  · omega

/-! ## Part 2: Bisection completeness theorems -/

/-- General bracket specification for `bisect`. -/
theorem bisect_spec (matchFn : Nat → Bool) (lo hi : Nat)
    (hlt : lo < hi) (hlo : matchFn lo = true) (hhi : matchFn hi = false) :
    let k := bisect matchFn lo hi
    lo ≤ k ∧ k < hi ∧ matchFn k = true ∧ matchFn (k + 1) = false := by
  unfold bisect
  split
  · rename_i hwide
    have hlo_lt_mid : lo < (lo + hi) / 2 := by omega
    have hmid_lt_hi : (lo + hi) / 2 < hi := by omega
    by_cases hmid : matchFn ((lo + hi) / 2) = true
    · simp only [hmid, ↓reduceIte]
      have ih := bisect_spec matchFn ((lo + hi) / 2) hi hmid_lt_hi hmid hhi
      exact ⟨by omega, ih.2.1, ih.2.2.1, ih.2.2.2⟩
    · have hmidFalse : matchFn ((lo + hi) / 2) = false := by
        cases h : matchFn ((lo + hi) / 2) <;> simp_all
      simp only [hmidFalse, Bool.false_eq_true, ↓reduceIte]
      have ih := bisect_spec matchFn lo ((lo + hi) / 2) hlo_lt_mid hlo hmidFalse
      exact ⟨ih.1, by omega, ih.2.2.1, ih.2.2.2⟩
  · rename_i hnotwide
    have hsucc : lo + 1 = hi := by omega
    refine ⟨Nat.le_refl lo, hlt, hlo, ?_⟩
    rw [hsucc]
    exact hhi
termination_by hi - lo
decreasing_by
  · omega
  · omega

/-- Divergence bisection completeness: given `n > 0` with `matchFn 0 = true`
and `matchFn n = false`, binary search locates an exact boundary `k < n` with
`matchFn k = true ∧ matchFn (k + 1) = false`. -/
theorem bisect_finds_first_divergent_index (matchFn : Nat → Bool) (n : Nat)
    (hpos : 0 < n) (h0 : matchFn 0 = true) (hn : matchFn n = false) :
    let k := bisect matchFn 0 n
    k < n ∧ matchFn k = true ∧ matchFn (k + 1) = false := by
  have hspec := bisect_spec matchFn 0 n hpos h0 hn
  exact ⟨hspec.2.1, hspec.2.2.1, hspec.2.2.2⟩

/-- When `matchFn` is prefix-closed (monotone), `k + 1` is uniquely the first
divergent index across the entire range `0..n`. -/
theorem bisect_unique_first_divergent_of_monotone (matchFn : Nat → Bool) (n : Nat)
    (hpos : 0 < n) (h0 : matchFn 0 = true) (hn : matchFn n = false)
    (hmono : ∀ i j, i ≤ j → matchFn j = true → matchFn i = true) :
    let k := bisect matchFn 0 n
    (∀ i, i ≤ k → matchFn i = true) ∧ (∀ j, k + 1 ≤ j → matchFn j = false) := by
  have h := bisect_finds_first_divergent_index matchFn n hpos h0 hn
  refine ⟨fun i hi => hmono i (bisect matchFn 0 n) hi h.2.1, ?_⟩
  intro j hj
  cases hmj : matchFn j with
  | false => rfl
  | true =>
    have htrue := hmono (bisect matchFn 0 n + 1) j hj hmj
    rw [h.2.2] at htrue
    cases htrue

/-! ## Part 3: Weakened counterexample -/

/-- Weakened (buggy) bisection that always discards the upper half `[mid, hi]`
even when `matchFn mid = true`. -/
def buggyBisect (matchFn : Nat → Bool) (lo hi : Nat) : Nat :=
  if h : lo + 1 < hi then
    let mid := (lo + hi) / 2
    buggyBisect matchFn lo mid
  else
    lo
termination_by hi - lo
decreasing_by omega

/-- Weakened counterexample: `buggyBisect` returns `k = 0` on a prefix matching
up to index `3` (diverging at `4`), failing `matchFn (k + 1) = false`. -/
theorem wrongMidpoint_misses_boundary :
    ∃ (matchFn : Nat → Bool) (n : Nat),
      0 < n ∧ matchFn 0 = true ∧ matchFn n = false ∧
        ¬ (matchFn (buggyBisect matchFn 0 n) = true ∧
           matchFn (buggyBisect matchFn 0 n + 1) = false) := by
  let matchFn : Nat → Bool := fun i => decide (i ≤ 3)
  refine ⟨matchFn, 6, by decide, rfl, rfl, ?_⟩
  intro h
  have hbad := h.2
  simp [matchFn, buggyBisect] at hbad

end Crucible.Engine.TemporalGraph.Bisection
