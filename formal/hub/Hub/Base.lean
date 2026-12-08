import Hub.Relation

/-!
# Shared vocabulary

The types every module uses for time, versions, and keyed state.

* `Time` is seconds on one actor's wall clock. The Hub has no shared clock:
  every lease expiry and grace comparison uses the clock of the process that
  makes it, passed as a value. `Hub.Clock` bounds how far two clocks differ.
* `Version` is a resource version: the counter a compare-and-swap write names
  to prove it read the row it is replacing.
* `Map κ ν` is keyed state as a function. A module whose state must be printed
  by the reference executable keeps a list of records instead; a module that
  only looks state up uses a `Map`.

## Theorems

* `Map.empty_get`, `Map.set_same`, `Map.set_other`, `Map.erase_same`,
  `Map.erase_other`: what a lookup returns after a write or a delete.
* `Map.set_get`, `Map.erase_get`: the same read backwards, from a lookup that
  found something to where it came from.
-/

namespace Hub

/-- Seconds on one actor's wall clock. -/
abbrev Time := Nat

/-- A resource version, compared for equality by compare-and-swap writes. -/
abbrev Version := Nat

/-- Keyed state as a function from key to the value held, if any. -/
abbrev Map (κ ν : Type) := κ → Option ν

namespace Map

variable {κ ν : Type}

/-- The map holding nothing. -/
def empty : Map κ ν := fun _ => none

/-- The empty map holds nothing at any key. -/
@[simp] theorem empty_get (k : κ) : (empty : Map κ ν) k = none := rfl

variable [DecidableEq κ]

/-- The map after writing `v` at `k`. -/
def set (m : Map κ ν) (k : κ) (v : ν) : Map κ ν :=
  fun j => if j = k then some v else m j

/-- The map after deleting `k`. -/
def erase (m : Map κ ν) (k : κ) : Map κ ν :=
  fun j => if j = k then none else m j

/-- A written key reads back the value written. -/
@[simp] theorem set_same (m : Map κ ν) (k : κ) (v : ν) : m.set k v k = some v := by
  simp [set]

/-- A write leaves every other key alone. -/
@[simp] theorem set_other (m : Map κ ν) {j k : κ} (v : ν) (apart : j ≠ k) :
    m.set k v j = m j := by
  simp [set, apart]

/-- A deleted key reads back nothing. -/
@[simp] theorem erase_same (m : Map κ ν) (k : κ) : m.erase k k = none := by
  simp [erase]

/-- A delete leaves every other key alone. -/
@[simp] theorem erase_other (m : Map κ ν) {j k : κ} (apart : j ≠ k) : m.erase k j = m j := by
  simp [erase, apart]

/-- A lookup that finds something after a write found the written value at
the written key, or the old value at another key. -/
theorem set_get {m : Map κ ν} {j k : κ} {v found : ν} (lookup : m.set k v j = some found) :
    (j = k ∧ found = v) ∨ (j ≠ k ∧ m j = some found) := by
  by_cases same : j = k
  · subst same
    rw [set_same] at lookup
    exact .inl ⟨rfl, (Option.some.inj lookup).symm⟩
  · rw [set_other m v same] at lookup
    exact .inr ⟨same, lookup⟩

/-- A lookup that finds something after a delete is at another key, and found
what was there before. -/
theorem erase_get {m : Map κ ν} {j k : κ} {found : ν} (lookup : m.erase k j = some found) :
    j ≠ k ∧ m j = some found := by
  by_cases same : j = k
  · subst same
    rw [erase_same] at lookup
    cases lookup
  · rw [erase_other m same] at lookup
    exact ⟨same, lookup⟩

end Map

end Hub
