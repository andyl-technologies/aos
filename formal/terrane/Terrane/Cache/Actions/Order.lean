import Terrane.Cache.Actions.Key

/-!
# GitHub Actions cache: which candidate wins

A restore key names every entry whose normalized key starts with the
normalized restore key (case-insensitive ASCII prefix matching). This module
is the rule that picks one of them. It is about keys and numbers only; it
reads no tree.

Every entry has a *stamp*, a number that is greater for a more recently
written entry. `Terrane.Cache.Actions` says where stamps come from. Candidate
`a` is preferred to candidate `b` when its stamp is greater, or the stamps
are equal and `a` is the lesser key in byte order (`beats`). This is a strict
total order on keys, so a non-empty set of candidates has exactly one winner
(`best`), whatever order the candidates are listed in.

`restore` takes the restore keys in the order the client gave them. The first
one that has a candidate decides, and its winner is the answer.

## Theorems

* `beats_trans`, `beats_irrefl`, `beats_total`: preference is a strict total
  order.
* `best_mem`, `best_newest`, `best_none`, `best_unique`: the choice is a
  candidate, no candidate is preferred to it, there is a choice whenever
  there is a candidate, and it is the only candidate nothing is preferred to.
* `restore_shrink`: removing entries other than the winner, without changing
  the stamps of those that stay, does not change the winner.
-/

namespace Terrane.Cache.Actions

/-- Whether candidate `a` is preferred to candidate `b`: it was written by a
later commit, or by the same commit and its key is the lesser. -/
def beats (stamp : Bytes → Nat) (a b : Bytes) : Bool :=
  decide (stamp b < stamp a) || (decide (stamp a = stamp b) && decide (a < b))

/-- The preferred candidate of a list. -/
def best (stamp : Bytes → Nat) : List Bytes → Option Bytes
  | [] => none
  | key :: rest =>
    match best stamp rest with
    | none => some key
    | some other => if beats stamp other key then some other else some key

/-- The candidates for a restore key: the keys whose normalized form starts
with the normalized restore key (case-insensitive ASCII prefix matching).
An empty restore key (`[]`) is ignored (returns `[]`) rather than acting as a
wildcard matching every entry in the version. -/
def candidates (keys : List Bytes) (stem : Bytes) : List Bytes :=
  if stem.isEmpty then []
  else
    let normStem := normalizeKey stem
    keys.filter fun key => normStem.isPrefixOf (normalizeKey key)

/-- An empty restore key never matches any candidate. -/
theorem candidates_nil (keys : List Bytes) : candidates keys [] = [] := rfl

/-- Normalization preserves emptiness of a key or restore stem. -/
theorem normalizeKey_isEmpty (key : Bytes) : (normalizeKey key).isEmpty = key.isEmpty := by
  cases key <;> rfl

/-- Preference is transitive. -/
theorem beats_trans {stamp : Bytes → Nat} {a b c : Bytes} (first : beats stamp a b = true)
    (second : beats stamp b c = true) : beats stamp a c = true := by
  simp only [beats, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at first second ⊢
  rcases first with later | ⟨same, less⟩
  · rcases second with later' | ⟨same', _⟩
    · exact .inl (by omega)
    · exact .inl (by omega)
  · rcases second with later' | ⟨same', less'⟩
    · exact .inl (by omega)
    · exact .inr ⟨by omega, List.lt_trans less less'⟩

/-- No candidate is preferred to itself. -/
theorem beats_irrefl (stamp : Bytes → Nat) (a : Bytes) : beats stamp a a = false := by
  simp [beats, List.lt_irrefl]

/-- Of two different candidates, one is preferred to the other. -/
theorem beats_total (stamp : Bytes → Nat) (a b : Bytes) :
    beats stamp a b = true ∨ a = b ∨ beats stamp b a = true := by
  simp only [beats, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq]
  rcases Nat.lt_trichotomy (stamp a) (stamp b) with lt | eq | gt
  · exact .inr (.inr (.inl lt))
  · by_cases less : a < b
    · exact .inl (.inr ⟨eq, less⟩)
    · by_cases same : a = b
      · exact .inr (.inl same)
      · refine .inr (.inr (.inr ⟨eq.symm, ?_⟩))
        rcases List.le_iff_lt_or_eq.mp (List.not_lt.mp less) with lt | eq'
        · exact lt
        · exact absurd eq'.symm same
  · exact .inl (.inl gt)

/-- There is a choice whenever there is a candidate. -/
theorem best_none {stamp : Bytes → Nat} {keys : List Bytes}
    (nothing : best stamp keys = none) : keys = [] := by
  cases keys with
  | nil => rfl
  | cons key rest =>
    simp only [best] at nothing
    split at nothing
    · cases nothing
    · split at nothing <;> cases nothing

/-- The choice is one of the candidates. -/
theorem best_mem {stamp : Bytes → Nat} {keys : List Bytes} {found : Bytes}
    (chosen : best stamp keys = some found) : found ∈ keys := by
  induction keys generalizing found with
  | nil => cases chosen
  | cons key rest ih =>
    simp only [best] at chosen
    split at chosen
    · cases chosen
      exact List.mem_cons_self
    · next other inner =>
      split at chosen
      · cases chosen
        exact List.mem_cons_of_mem _ (ih inner)
      · cases chosen
        exact List.mem_cons_self

/-- No candidate is preferred to the choice: none was written by a later
commit, and none written by the same commit has a lesser key. -/
theorem best_newest {stamp : Bytes → Nat} {keys : List Bytes} {found : Bytes}
    (chosen : best stamp keys = some found) :
    ∀ other ∈ keys, beats stamp other found = false := by
  induction keys generalizing found with
  | nil => cases chosen
  | cons key rest ih =>
    simp only [best] at chosen
    intro other mem
    split at chosen
    · next inner =>
      rw [← Option.some.inj chosen]
      rcases List.mem_cons.mp mem with same | inRest
      · rw [same]
        exact beats_irrefl stamp key
      · rw [best_none inner] at inRest
        cases inRest
    · next winner inner =>
      have none := ih inner other
      split at chosen
      · next wins =>
        rw [← Option.some.inj chosen]
        rcases List.mem_cons.mp mem with same | inRest
        · rw [same]
          cases back : beats stamp key winner with
          | false => rfl
          | true =>
            have loop := beats_trans wins back
            rw [beats_irrefl] at loop
            cases loop
        · exact none inRest
      · next loses =>
        rw [← Option.some.inj chosen]
        rcases List.mem_cons.mp mem with same | inRest
        · rw [same]
          exact beats_irrefl stamp key
        · cases over : beats stamp other key with
          | false => rfl
          | true =>
            rcases beats_total stamp winner other with ahead | same | behind
            · rw [beats_trans ahead over] at loses
              exact absurd rfl loses
            · rw [← same] at over
              rw [over] at loses
              exact absurd rfl loses
            · rw [behind] at none
              exact absurd (none inRest) (by simp)

/-- The choice is the only candidate that no candidate is preferred to. -/
theorem best_unique {stamp : Bytes → Nat} {keys : List Bytes} {found winner : Bytes}
    (chosen : best stamp keys = some found) (member : winner ∈ keys)
    (top : ∀ other ∈ keys, beats stamp other winner = false) : found = winner := by
  have under := best_newest chosen winner member
  have over := top found (best_mem chosen)
  rcases beats_total stamp found winner with ahead | same | behind
  · rw [over] at ahead
    cases ahead
  · exact same
  · rw [under] at behind
    cases behind

/-- Preference between two keys depends only on their two stamps. -/
theorem beats_congr {first second : Bytes → Nat} {a b : Bytes} (sameA : first a = second a)
    (sameB : first b = second b) : beats first a b = beats second a b := by
  simp only [beats, sameA, sameB]

/-- The key the restore keys settle on: the winner among the candidates of
the first restore key that has any. -/
def restore (stamp : Bytes → Nat) (keys stems : List Bytes) : Option Bytes :=
  stems.findSome? fun stem => best stamp (candidates keys stem)

/-- Removing entries does not change the answer, as long as the answer itself
stays and the stamps of the entries that stay are unchanged. `kept` are the
keys that remain of `keys`. -/
theorem restore_shrink {old new : Bytes → Nat} {keys kept stems : List Bytes} {found : Bytes}
    (fewer : ∀ key ∈ kept, key ∈ keys) (same : ∀ key ∈ kept, new key = old key)
    (chosen : restore old keys stems = some found) (survives : found ∈ kept) :
    restore new kept stems = some found := by
  induction stems with
  | nil => cases chosen
  | cons stem rest ih =>
    simp only [restore, List.findSome?_cons] at chosen ⊢
    cases first : best old (candidates keys stem) with
    | none =>
      rw [first] at chosen
      have empty := best_none first
      have nothing : best new (candidates kept stem) = none := by
        cases hStem : stem.isEmpty with
        | true => simp [candidates, hStem, best]
        | false =>
          cases second : best new (candidates kept stem) with
          | none => rfl
          | some other =>
            have listed := best_mem second
            simp only [candidates, hStem, Bool.false_eq_true, ↓reduceIte, List.mem_filter] at listed
            have inOld : other ∈ candidates keys stem := by
              simp only [candidates, hStem, Bool.false_eq_true, ↓reduceIte, List.mem_filter]
              exact ⟨fewer other listed.1, listed.2⟩
            rw [empty] at inOld
            cases inOld
      rw [nothing]
      exact ih chosen
    | some winner =>
      rw [first] at chosen
      rw [Option.some.inj chosen] at first
      have hNotEmpty : stem.isEmpty = false := by
        cases hStem : stem.isEmpty with
        | false => rfl
        | true => simp [candidates, hStem, best] at first
      have hMemFirst := best_mem first
      simp only [candidates, hNotEmpty, Bool.false_eq_true, ↓reduceIte, List.mem_filter] at hMemFirst
      have starts := hMemFirst.2
      have member : found ∈ candidates kept stem := by
        simp only [candidates, hNotEmpty, Bool.false_eq_true, ↓reduceIte, List.mem_filter]
        exact ⟨survives, starts⟩
      cases second : best new (candidates kept stem) with
      | none =>
        rw [best_none second] at member
        cases member
      | some other =>
        have top : ∀ key ∈ candidates kept stem, beats new key found = false := by
          intro key listed
          simp only [candidates, hNotEmpty, Bool.false_eq_true, ↓reduceIte, List.mem_filter] at listed
          have inKept := listed.1
          rw [beats_congr (same key inKept) (same found survives)]
          refine best_newest first key ?_
          simp only [candidates, hNotEmpty, Bool.false_eq_true, ↓reduceIte, List.mem_filter]
          exact ⟨fewer key inKept, listed.2⟩
        rw [best_unique second member top]

end Terrane.Cache.Actions
