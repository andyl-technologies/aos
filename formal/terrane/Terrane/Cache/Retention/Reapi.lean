import Terrane.Cache.Retention
import Terrane.Cache.Retention.Side
import Terrane.Cache.Reapi

/-!
# Retention of the REAPI cache

The entries of a REAPI cache are its algorithm-namespaced blobs
(`cas/<alg>/<hash>`) and action results (`ac/<alg>/<action>`). Each is
forgotten freely with `Op.evictBlob` or `Op.evictResult`: neither delete is
refused while its entry is present, and neither disturbs another entry. A
result whose direct or transitive output blob was forgotten is answered as a
miss from then on (`Reapi.getActionResult_incomplete`), so retention needs no
order between blobs and results.

`reapiCommit` is the whole job: read the side file (failing closed with `none`
if `.terrane/used` is corrupt), sweep the expired entries, and publish the
swept tree with the survivors' times in the side file.

## Theorems

* `reapi_forgets`, `reapi_complete`: the cache meets the conditions of
  `Terrane.Cache.Retention`, and the enumeration lists every entry across all
  supported digest algorithms.
* `reapi_retain_twice`: a second sweep removes nothing.
* `side_ignored_reapi`: the side file is nothing a REAPI client sees.
* `reapi_commit_wellFormed`: the published tree is well formed.
* `reapi_corrupt_side_aborts_sweep`: a corrupt `.terrane/used` aborts the
  sweep (`none`).
-/

namespace Terrane.Cache.Retention

open Terrane.Tree (Canonical)

/-- An entry of the REAPI cache. -/
inductive ReapiEntry where
  /-- The blob `cas/<alg>/<hash>`. -/
  | blob (alg : Reapi.DigestAlg) (hash : Bytes)
  /-- The action result `ac/<alg>/<action>`. -/
  | result (alg : Reapi.DigestAlg) (action : Bytes)
  deriving DecidableEq, Repr

/-- The entry's path in the tree. Marks and written times are kept by it. -/
def ReapiEntry.path : ReapiEntry → Path
  | .blob alg hash => [Reapi.casDir, alg.dir, hash]
  | .result alg action => [Reapi.acDir, alg.dir, action]

/-- The write that forgets an entry. -/
def reapiDelete : ReapiEntry → Reapi.Op
  | .blob alg hash => .evictBlob alg hash
  | .result alg action => .evictResult alg action

/-- Whether a client sees the entry. -/
def reapiHolds (store : Reapi.Store) : ReapiEntry → Bool
  | .blob alg hash => (store.blob alg hash).isSome
  | .result alg action => (store.result alg action).isSome

/-- Every entry of the tree across all supported digest algorithms: the blobs
in `cas/<alg>/`, then the action results in `ac/<alg>/`. -/
def reapiEntries (tree : Node) : List ReapiEntry :=
  (Reapi.DigestAlg.all.flatMap fun alg =>
      (dirAt tree [Reapi.casDir, alg.dir]).map fun entry => .blob alg entry.1) ++
    (Reapi.DigestAlg.all.flatMap fun alg =>
      (dirAt tree [Reapi.acDir, alg.dir]).map fun entry => .result alg entry.1)

/-- The REAPI cache's deletes are free: none is refused while its entry is
present, and none disturbs another entry. -/
theorem reapi_forgets (contents : Contents) :
    Forgets (Reapi.surface contents) reapiDelete reapiHolds (fun _ => 0) where
  inv_step := fun _ _ _ _ _ => trivial
  frame := by
    intro key other seen seen' _ stepped differ
    cases key with
    | blob alg hash =>
      simp only [Reapi.surface, reapiDelete, Reapi.step] at stepped
      split at stepped
      · cases stepped
        cases other with
        | blob a h =>
          have apart : ¬ (a = alg ∧ h = hash) := fun same => differ (by rw [same.1, same.2])
          simp [reapiHolds, apart]
        | result a h => rfl
      · cases stepped
    | result alg action =>
      simp only [Reapi.surface, reapiDelete, Reapi.step] at stepped
      split at stepped
      · cases stepped
        cases other with
        | blob a h => rfl
        | result a h =>
          have apart : ¬ (a = alg ∧ h = action) := fun same => differ (by rw [same.1, same.2])
          simp [reapiHolds, apart]
      · cases stepped
  gone := by
    intro key seen seen' _ stepped
    cases key <;> simp only [Reapi.surface, reapiDelete, Reapi.step] at stepped <;>
      split at stepped <;> cases stepped <;> simp [reapiHolds]
  absent := by
    intro key seen _ missing
    cases key <;> simp only [reapiHolds, Option.isSome_eq_false_iff, Option.isNone_iff_eq_none]
      at missing <;> exact ⟨.notFound, by simp [Reapi.surface, reapiDelete, Reapi.step, missing]⟩
  pinned := by
    intro key later seen seen' error _ refusal held
    cases key <;> simp only [Reapi.surface, reapiDelete, Reapi.step] at refusal <;>
      split at refusal <;> simp_all [reapiHolds]

/-- The enumeration lists every entry a client sees. -/
theorem reapi_complete (contents : Contents) (tree : Node) (key : ReapiEntry)
    (held : reapiHolds (Reapi.project contents tree) key = true) : key ∈ reapiEntries tree := by
  cases key with
  | blob alg hash =>
    simp only [reapiHolds, Reapi.project, fileAt] at held
    have located := find_dirAt tree [Reapi.casDir, alg.dir] hash
    simp only [List.cons_append, List.nil_append] at located
    rw [← located] at held
    cases entry : Tree.find hash (dirAt tree [Reapi.casDir, alg.dir]) with
    | none => simp [entry, bytesOf] at held
    | some node =>
      refine List.mem_append_left _ (List.mem_flatMap.mpr ⟨alg, Reapi.DigestAlg.mem_all alg, ?_⟩)
      exact List.mem_map.mpr ⟨(hash, node), Tree.mem_of_find entry, rfl⟩
  | result alg action =>
    simp only [reapiHolds, Reapi.project, fileAt] at held
    have located := find_dirAt tree [Reapi.acDir, alg.dir] action
    simp only [List.cons_append, List.nil_append] at located
    rw [← located] at held
    cases entry : Tree.find action (dirAt tree [Reapi.acDir, alg.dir]) with
    | none => simp [entry, bytesOf] at held
    | some node =>
      refine List.mem_append_right _ (List.mem_flatMap.mpr ⟨alg, Reapi.DigestAlg.mem_all alg, ?_⟩)
      exact List.mem_map.mpr ⟨(action, node), Tree.mem_of_find entry, rfl⟩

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
  retain_twice (Reapi.lawful contents) (reapi_forgets contents) _ wellFormed trivial
    (List.pairwise_of_forall fun _ _ => Nat.le_refl 0) (reapi_complete contents tree) _

/-- Nothing under `.terrane` is part of what a REAPI client sees. -/
theorem side_ignored_reapi (contents : Contents) (tree : Node) (name : Bytes) (node : Node) :
    Reapi.project contents (setEntry tree sideDir name node) = Reapi.project contents tree := by
  have cas : Reapi.casDir ≠ sideDir := by decide
  have ac : Reapi.acDir ≠ sideDir := by decide
  simp [Reapi.project, fileAt, lookup_setEntry_below, cas, ac]

/-- The retention commit of a REAPI cache: the removed entries and the tree
to publish as a commit without parents, or `none` if `.terrane/used` is
corrupt (failing closed so the cache is never wiped). `added` is history's
answer for each entry's written time. -/
def reapiCommit (contents : Contents) (age now : Nat) (added : Path → Option Nat) (tree : Node) :
    Option (List ReapiEntry × Node) :=
  (sideOf contents tree).map fun side =>
    let swept := reapiRetain contents age now side added tree
    (swept.1, squashTree contents side added ((reapiEntries swept.2).map ReapiEntry.path) swept.2)

/-- A corrupt `.terrane/used` aborts the REAPI retention sweep. -/
theorem reapi_corrupt_side_aborts_sweep (contents : Contents) (age now : Nat)
    (added : Path → Option Nat) {tree : Node} (corrupt : sideOf contents tree = none) :
    reapiCommit contents age now added tree = none := by
  simp [reapiCommit, corrupt]

/-- The published tree is well formed. -/
theorem reapi_commit_wellFormed {contents : Contents} {age now : Nat} {added : Path → Option Nat}
    {tree : Node} {removed : List ReapiEntry} {published : Node}
    (wellFormed : Reapi.WellFormed contents tree)
    (committed : reapiCommit contents age now added tree = some (removed, published)) :
    Reapi.WellFormed contents published := by
  unfold reapiCommit at committed
  cases readable : sideOf contents tree with
  | none => simp [readable] at committed
  | some side =>
    simp only [readable, Option.map_some, Option.some.injEq, Prod.mk.injEq] at committed
    have swept : Reapi.WellFormed contents (reapiRetain contents age now side added tree).2 :=
      retain_wellFormed (Reapi.lawful contents) reapiDelete _ _ wellFormed
    rw [← committed.2]
    refine ⟨setSide_canonical swept.1 _, ?_⟩
    simp only [squashTree, setSide, side_ignored_reapi]
    exact swept.2

end Terrane.Cache.Retention
