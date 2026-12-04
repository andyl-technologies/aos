import Terrane.Cache.Retention
import Terrane.Cache.Retention.Side
import Terrane.Cache.Reapi

/-!
# Retention of the REAPI cache

The entries of a REAPI cache are its blobs and its action results. Each is
forgotten freely with `Op.evictBlob` or `Op.evictResult`: neither delete is
refused while its entry is present, and neither disturbs another entry. A
result whose output blob was forgotten is answered as a miss from then on
(`Reapi.getActionResult_incomplete`), so retention needs no order between
blobs and results.

`reapiCommit` is the whole job: read the side file, sweep the expired
entries, and publish the swept tree with the survivors' times in the side
file.

## Theorems

* `reapi_forgets`, `reapi_complete`: the cache meets the conditions of
  `Terrane.Cache.Retention`, and the enumeration lists every entry.
* `reapi_retain_twice`: a second sweep removes nothing.
* `side_ignored_reapi`: the side file is nothing a REAPI client sees.
* `reapi_commit_wellFormed`: the published tree is well formed.
-/

namespace Terrane.Cache.Retention

open Terrane.Tree (Canonical)

/-- An entry of the REAPI cache. -/
inductive ReapiEntry where
  /-- The blob `cas/<hash>`. -/
  | blob (hash : Bytes)
  /-- The action result `ac/<action>`. -/
  | result (action : Bytes)
  deriving DecidableEq, Repr

/-- The entry's path in the tree. Marks and written times are kept by it. -/
def ReapiEntry.path : ReapiEntry → Path
  | .blob hash => [Reapi.casDir, hash]
  | .result action => [Reapi.acDir, action]

/-- The write that forgets an entry. -/
def reapiDelete : ReapiEntry → Reapi.Op
  | .blob hash => .evictBlob hash
  | .result action => .evictResult action

/-- Whether a client sees the entry. -/
def reapiHolds (store : Reapi.Store) : ReapiEntry → Bool
  | .blob hash => (store.blob hash).isSome
  | .result action => (store.result action).isSome

/-- Every entry of the tree: the names in `cas/`, then the names in `ac/`. -/
def reapiEntries (tree : Node) : List ReapiEntry :=
  (dirAt tree [Reapi.casDir]).map (fun entry => .blob entry.1) ++
    (dirAt tree [Reapi.acDir]).map fun entry => .result entry.1

/-- The REAPI cache's deletes are free: none is refused while its entry is
present, and none disturbs another entry. -/
theorem reapi_forgets (contents : Contents) :
    Forgets (Reapi.surface contents) reapiDelete reapiHolds (fun _ => 0) where
  frame := by
    intro key other seen seen' stepped differ
    cases key <;> simp only [Reapi.surface, reapiDelete, Reapi.step] at stepped <;>
      split at stepped <;> cases stepped <;> cases other <;>
      simp only [reapiHolds, assign] <;> split <;> simp_all
  gone := by
    intro key seen seen' stepped
    cases key <;> simp only [Reapi.surface, reapiDelete, Reapi.step] at stepped <;>
      split at stepped <;> cases stepped <;> simp [reapiHolds, assign]
  absent := by
    intro key seen missing
    cases key <;> simp only [reapiHolds, Option.isSome_eq_false_iff, Option.isNone_iff_eq_none]
      at missing <;> exact ⟨.notFound, by simp [Reapi.surface, reapiDelete, Reapi.step, missing]⟩
  pinned := by
    intro key later seen seen' error refusal held
    cases key <;> simp only [Reapi.surface, reapiDelete, Reapi.step] at refusal <;>
      split at refusal <;> simp_all [reapiHolds]

/-- The enumeration lists every entry a client sees. -/
theorem reapi_complete (contents : Contents) (tree : Node) (key : ReapiEntry)
    (held : reapiHolds (Reapi.project contents tree) key = true) : key ∈ reapiEntries tree := by
  cases key with
  | blob hash =>
    simp only [reapiHolds, Reapi.project, fileAt] at held
    have located := find_dirAt tree [Reapi.casDir] hash
    simp only [List.cons_append, List.nil_append] at located
    rw [← located] at held
    cases entry : Tree.find hash (dirAt tree [Reapi.casDir]) with
    | none => simp [entry, bytesOf] at held
    | some node =>
      exact List.mem_append_left _ (List.mem_map.mpr ⟨(hash, node), Tree.mem_of_find entry, rfl⟩)
  | result action =>
    simp only [reapiHolds, Reapi.project, fileAt] at held
    have located := find_dirAt tree [Reapi.acDir] action
    simp only [List.cons_append, List.nil_append] at located
    rw [← located] at held
    cases entry : Tree.find action (dirAt tree [Reapi.acDir]) with
    | none => simp [entry, bytesOf] at held
    | some node =>
      exact List.mem_append_right _ (List.mem_map.mpr ⟨(action, node), Tree.mem_of_find entry, rfl⟩)

/-- Retention of a REAPI cache: the removed entries and the tree to commit. -/
def reapiRetain (contents : Contents) (age now : Nat) (side : Side) (added : Path → Option Nat)
    (tree : Node) : List ReapiEntry × Node :=
  retain (Reapi.apply contents) reapiDelete (fun key => expired age now side added key.path)
    (reapiEntries tree) tree

/-- A second retention of a REAPI cache removes nothing. -/
theorem reapi_retain_twice (contents : Contents) (age now : Nat) (side : Side)
    (added : Path → Option Nat) {tree : Node} (wellFormed : Reapi.WellFormed contents tree) :
    reapiRetain contents age now side added
        (reapiRetain contents age now side added tree).2 =
      ([], (reapiRetain contents age now side added tree).2) :=
  retain_twice (Reapi.lawful contents) (reapi_forgets contents) _ wellFormed
    (List.pairwise_of_forall fun _ _ => Nat.le_refl 0) (reapi_complete contents tree) _

/-- Nothing under `.terrane` is part of what a REAPI client sees. -/
theorem side_ignored_reapi (contents : Contents) (tree : Node) (name : Bytes) (node : Node) :
    Reapi.project contents (setEntry tree sideDir name node) = Reapi.project contents tree := by
  have cas : Reapi.casDir ≠ sideDir := by decide
  have ac : Reapi.acDir ≠ sideDir := by decide
  simp [Reapi.project, fileAt, lookup_setEntry, cas, ac]

/-- The retention commit of a REAPI cache: the removed entries and the tree
to publish as a commit without parents. `added` is history's answer for each
entry's written time. -/
def reapiCommit (contents : Contents) (age now : Nat) (added : Path → Option Nat) (tree : Node) :
    List ReapiEntry × Node :=
  let side := sideOf contents tree
  let swept := reapiRetain contents age now side added tree
  (swept.1, squashTree contents side added ((reapiEntries swept.2).map ReapiEntry.path) swept.2)

/-- The published tree is well formed. -/
theorem reapi_commit_wellFormed (contents : Contents) (age now : Nat) (added : Path → Option Nat)
    {tree : Node} (wellFormed : Reapi.WellFormed contents tree) :
    Reapi.WellFormed contents (reapiCommit contents age now added tree).2 := by
  have swept : Reapi.WellFormed contents
      (reapiRetain contents age now (sideOf contents tree) added tree).2 :=
    retain_wellFormed (Reapi.lawful contents) reapiDelete _ _ wellFormed
  refine ⟨setSide_canonical swept.1 _, ?_⟩
  simp only [reapiCommit, squashTree, setSide, side_ignored_reapi]
  exact swept.2

end Terrane.Cache.Retention
