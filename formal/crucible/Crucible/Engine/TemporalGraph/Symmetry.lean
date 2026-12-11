import Crucible.Core.Machine

/-!
# Fail-closed symmetry orbit equivalence

Formal model of Crucible's canonical symmetry reduction key derivation matching
`crates/crucible/crucible-engine/src/model/engine/symmetry.rs`.

Each node belongs to a static symmetry class (`symClass`) and carries a local
state signature (`localSig`). A node permutation is admitted as a symmetry
automorphism iff it is a bijection on the node set that preserves every node's
symmetry class; non-automorphic permutations are rejected fail-closed.

## Theorems

* `orbit_canonical_invariant`: permuting a world by any valid symmetry
  automorphism preserves its canonical orbit key (`canonicalKey`).
* `non_automorphism_rejected`: any permutation that maps a node into a
  different symmetry class is rejected fail-closed by `checkAutomorphism`.
* `admitNonAutomorphism_merges_distinct_worlds`: weakened counterexample
  showing that dropping symmetry-class tagging in canonical key computation
  erroneously merges two non-automorphic worlds with distinct canonical keys.
-/

namespace Crucible.Engine.TemporalGraph.Symmetry

/-! ## Part 1: Canonical key sorting and multiset uniqueness -/

/-- Lexicographic total order on `(symClass, localSig)` pairs. -/
def pairLe (a b : Nat × Nat) : Bool :=
  a.1 < b.1 || (a.1 == b.1 && a.2 ≤ b.2)

theorem pairLe_total (a b : Nat × Nat) : pairLe a b = true ∨ pairLe b a = true := by
  unfold pairLe
  by_cases h1 : a.1 < b.1
  · exact .inl (by simp [h1])
  · by_cases h2 : b.1 < a.1
    · exact .inr (by simp [h2])
    · have heq : a.1 = b.1 := by omega
      by_cases h3 : a.2 ≤ b.2
      · exact .inl (by simp [heq, h3])
      · exact .inr (by simp [heq]; omega)

theorem pairLe_antisymm {a b : Nat × Nat}
    (hab : pairLe a b = true) (hba : pairLe b a = true) : a = b := by
  rcases a with ⟨a1, a2⟩
  rcases b with ⟨b1, b2⟩
  unfold pairLe at hab hba
  simp only [Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hab hba
  have h1 : a1 = b1 := by omega
  have h2 : a2 = b2 := by omega
  subst h1; subst h2; rfl

theorem pairLe_trans {a b c : Nat × Nat}
    (hab : pairLe a b = true) (hbc : pairLe b c = true) : pairLe a c = true := by
  unfold pairLe at *
  simp only [Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at *
  omega

/-- Insertion into a sorted list of `(symClass, localSig)` pairs. -/
def insertPair (x : Nat × Nat) : List (Nat × Nat) → List (Nat × Nat)
  | [] => [x]
  | y :: ys => if pairLe x y then x :: y :: ys else y :: insertPair x ys

/-- Canonical insertion sort for `(symClass, localSig)` multisets. -/
def sortPairs : List (Nat × Nat) → List (Nat × Nat)
  | [] => []
  | x :: xs => insertPair x (sortPairs xs)

private theorem insertPair_comm (x y : Nat × Nat) (xs : List (Nat × Nat)) :
    insertPair x (insertPair y xs) = insertPair y (insertPair x xs) := by
  induction xs with
  | nil =>
    simp only [insertPair]
    by_cases hxy : pairLe x y = true
    · by_cases hyx : pairLe y x = true
      · have heq := pairLe_antisymm hxy hyx
        subst heq
        simp [hxy]
      · simp [hxy, hyx]
    · have hyx : pairLe y x = true := by
        rcases pairLe_total x y with h1 | h2
        · exact absurd h1 hxy
        · exact h2
      simp [hxy, hyx]
  | cons z zs ih =>
    simp only [insertPair]
    by_cases hxz : pairLe x z = true <;> by_cases hyz : pairLe y z = true
    · simp only [hxz, hyz, ↓reduceIte, insertPair]
      by_cases hxy : pairLe x y = true
      · by_cases hyx : pairLe y x = true
        · have heq := pairLe_antisymm hxy hyx; subst heq; simp [hxy]
        · simp [hxy, hyx]
      · have hyx : pairLe y x = true := by
          rcases pairLe_total x y with h1 | h2
          · exact absurd h1 hxy
          · exact h2
        simp [hxy, hyx]
    · have hzy : pairLe z y = true := by
        rcases pairLe_total y z with h1 | h2
        · exact absurd h1 hyz
        · exact h2
      have hxy : pairLe x y = true := pairLe_trans hxz hzy
      have hyx : pairLe y x = false := by
        cases h : pairLe y x with
        | false => rfl
        | true =>
          have hle := pairLe_trans h hxz
          exact absurd hle hyz
      simp [hxz, hyz, hyx, insertPair]
    · have hzx : pairLe z x = true := by
        rcases pairLe_total x z with h1 | h2
        · exact absurd h1 hxz
        · exact h2
      have hyx : pairLe y x = true := pairLe_trans hyz hzx
      have hxy : pairLe x y = false := by
        cases h : pairLe x y with
        | false => rfl
        | true =>
          have hle := pairLe_trans h hyz
          exact absurd hle hxz
      simp [hxz, hyz, hxy, insertPair]
    · simp only [hxz, hyz, Bool.false_eq_true, ↓reduceIte, insertPair, ih]

/-- Two list permutations sort to the exact same canonical sorted list. -/
theorem sortPairs_perm {xs ys : List (Nat × Nat)} (hp : List.Perm xs ys) :
    sortPairs xs = sortPairs ys := by
  induction hp with
  | nil => rfl
  | cons x _ ih => simp only [sortPairs, ih]
  | swap x y l => simp only [sortPairs, insertPair_comm]
  | trans _ _ ih1 ih2 => exact ih1.trans ih2

/-! ## Part 2: World symmetry classes, automorphisms, and orbit invariance -/

/-- A node permutation with an explicit inverse. -/
structure NodePerm where
  /-- Forward bijection on node identifiers. -/
  fwd : Nat → Nat
  /-- Inverse bijection on node identifiers. -/
  inv : Nat → Nat
  /-- Left inverse law. -/
  left_inv : ∀ x, inv (fwd x) = x
  /-- Right inverse law. -/
  right_inv : ∀ x, fwd (inv x) = x

/-- A world observation assigning each node a local signature `sigOf`. -/
abbrev SigMap := Nat → Nat

/-- Static symmetry class assignment mapping each node ID to its symmetry class. -/
abbrev ClassMap := Nat → Nat

/-- Action of a node permutation `π` on a world signature map (pullback along `π.inv`). -/
def applyPerm (π : NodePerm) (sigOf : SigMap) : SigMap :=
  fun i => sigOf (π.inv i)

/-- Canonical symmetry orbit key for a finite node set `ids`, static `classOf`,
and world signature `sigOf`. -/
def canonicalKey (ids : List Nat) (classOf : ClassMap) (sigOf : SigMap) : List (Nat × Nat) :=
  sortPairs (ids.map (fun i => (classOf i, sigOf i)))

/-- A permutation `π` is a valid symmetry automorphism of `(ids, classOf)` iff
it permutes `ids` and preserves every node's symmetry class. -/
def IsAutomorphism (ids : List Nat) (classOf : ClassMap) (π : NodePerm) : Prop :=
  List.Perm (ids.map π.inv) ids ∧ ∀ i, classOf (π.fwd i) = classOf i

/-- Fail-closed orbit canonical invariance: permuting a world by any valid
symmetry automorphism produces the exact same canonical orbit key. -/
theorem orbit_canonical_invariant (ids : List Nat) (classOf : ClassMap)
    (sigOf : SigMap) (π : NodePerm) (hauto : IsAutomorphism ids classOf π) :
    canonicalKey ids classOf (applyPerm π sigOf) = canonicalKey ids classOf sigOf := by
  unfold canonicalKey applyPerm
  have hclassInv : ∀ i, classOf i = classOf (π.inv i) := by
    intro i
    have h := hauto.2 (π.inv i)
    rw [π.right_inv] at h
    exact h
  have hmap : ids.map (fun i => (classOf i, sigOf (π.inv i))) =
      (ids.map π.inv).map (fun j => (classOf j, sigOf j)) := by
    rw [List.map_map]
    apply List.map_congr_left
    intro i _
    simp [Function.comp, hclassInv i]
  rw [hmap]
  exact sortPairs_perm (hauto.1.map (fun j => (classOf j, sigOf j)))

/-! ## Part 3: Executable fail-closed automorphism checker -/

/-- Executable check verifying that `perm` maps `ids` within `ids` without
duplicates and preserves every node's symmetry class. -/
def checkAutomorphism (ids : List Nat) (classOf : ClassMap) (perm : Nat → Nat) : Bool :=
  ids.all (fun i => ids.contains (perm i)) &&
    decide (ids.map perm).Nodup &&
    ids.all (fun i => classOf (perm i) == classOf i)

/-- Fail-closed rejection: any permutation that moves a node `i ∈ ids` into a
different symmetry class is rejected by `checkAutomorphism`. -/
theorem non_automorphism_rejected (ids : List Nat) (classOf : ClassMap) (perm : Nat → Nat)
    (i : Nat) (hmem : i ∈ ids) (hne : classOf (perm i) ≠ classOf i) :
    checkAutomorphism ids classOf perm = false := by
  unfold checkAutomorphism
  cases hall : ids.all (fun j => classOf (perm j) == classOf j) with
  | false => simp
  | true =>
    exfalso
    have hi := List.all_eq_true.mp hall i hmem
    exact hne (beq_iff_eq.mp hi)

/-! ## Part 4: Weakened counterexample -/

/-- Weakened canonical key that ignores symmetry classes (assigns class `0` to
all nodes), admitting non-automorphic cross-class permutations. -/
def weakenedCanonicalKey (ids : List Nat) (sigOf : SigMap) : List (Nat × Nat) :=
  sortPairs (ids.map (fun i => (0, sigOf i)))

/-- Weakened counterexample: ignoring symmetry classes merges two worlds whose
nodes live in distinct symmetry classes (`0` vs `1`), even though their true
canonical orbit keys differ. -/
theorem admitNonAutomorphism_merges_distinct_worlds :
    ∃ (ids : List Nat) (classOf : ClassMap) (sig1 sig2 : SigMap),
      weakenedCanonicalKey ids sig1 = weakenedCanonicalKey ids sig2 ∧
        canonicalKey ids classOf sig1 ≠ canonicalKey ids classOf sig2 := by
  let ids : List Nat := [0, 1]
  let classOf : ClassMap := fun i => if i == 0 then 0 else 1
  let sig1 : SigMap := fun i => if i == 0 then 10 else 20
  let sig2 : SigMap := fun i => if i == 0 then 20 else 10
  refine ⟨ids, classOf, sig1, sig2, by decide, by decide⟩

end Crucible.Engine.TemporalGraph.Symmetry
