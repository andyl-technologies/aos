import Sandbox.Authz
import Sandbox.Layout

/-!
# Sandbox identifiers

A sandbox's identifier is a number the daemon chooses; a user never picks
one. The file `Layout.nextIdFile` holds the next identifier. Under the
host-wide lock, a create or fork reads it, writes it back one higher
(write, fsync, rename), and only then uses the old value. A crash between
the two steps wastes an identifier and reuses none.

The abstract model keeps a tombstone record for a removed sandbox. On disk
there is none: a removed sandbox has no directory, and its identifier is
simply below `next-id`. `Used` is that correspondence, and it is what makes
the abstract `conflict` answer unreachable for an identifier the daemon chose
(`create_no_conflict`, `fork_no_conflict`).
-/

namespace Sandbox.Ids

open Authz

/-- Takes the next identifier, or `none` when identifiers are exhausted. -/
def take (next : Nat) : Option (Nat × Nat) :=
  if next < Layout.maxId then some (next, next + 1) else none

/-- Every identifier that has ever named a sandbox is below `next`. -/
def Used (reg : Registry) (next : Nat) : Prop :=
  ∀ id, reg id ≠ none → id < next

variable {pol : Policy} {peer : Peer} {reg : Registry} {next : Nat}

/-- An identifier the daemon took is within the bound and one below the new
counter. -/
theorem take_spec {id next' : Nat} (h : take next = some (id, next')) :
    id = next ∧ next' = next + 1 ∧ id < Layout.maxId := by
  unfold take at h
  split at h
  · next small =>
    simp only [Option.some.injEq, Prod.mk.injEq] at h
    exact ⟨h.1.symm, h.2.symm, h.1 ▸ small⟩
  · simp at h

/-- The identifier the daemon took has never named a sandbox. -/
theorem take_fresh {id next' : Nat} (used : Used reg next) (h : take next = some (id, next')) :
    reg id = none := by
  obtain ⟨rfl, _, _⟩ := take_spec h
  cases found : reg id with
  | none => rfl
  | some rec => exact absurd (used id (by simp [found])) (Nat.lt_irrefl _)

/-- Creating with a taken identifier never answers `conflict`. -/
theorem create_no_conflict {id next' : Nat} (used : Used reg next)
    (h : take next = some (id, next')) : (dispatch pol peer reg (.create id)).2 ≠ .conflict := by
  have fresh := take_fresh used h
  simp only [dispatch, fresh]
  split <;> simp

/-- Forking into a taken identifier never answers `conflict`. -/
theorem fork_no_conflict {id child next' : Nat} (used : Used reg next)
    (h : take next = some (child, next')) :
    (dispatch pol peer reg (.operate id (.fork child))).2 ≠ .conflict := by
  have fresh := take_fresh used h
  simp only [dispatch]
  split
  · simp
  · split
    · split
      · simp
      · simp only [commit, fresh]
        split <;> simp
    · simp

/-- After any request that names only identifiers below the new counter, the
correspondence still holds. -/
theorem dispatch_used {cmd : Command} {next' : Nat} (used : Used reg next) (grows : next ≤ next')
    (named : ∀ id ∈ cmd.touches, id < next') : Used (dispatch pol peer reg cmd).1 next' := by
  intro id exists_
  by_cases touched : id ∈ cmd.touches
  · exact named id touched
  · rw [dispatch_frame touched] at exists_
    exact Nat.lt_of_lt_of_le (used id exists_) grows

end Sandbox.Ids
