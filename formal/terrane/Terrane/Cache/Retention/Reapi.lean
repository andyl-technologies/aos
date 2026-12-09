import Terrane.Cache.Retention
import Terrane.Cache.Retention.Side
import Terrane.Cache.Reapi

/-!
# Retention of the REAPI cache (2-rank transitive sweep)

The entries of a REAPI cache are its algorithm-namespaced action results
(`ac/<alg>/<action>`) and blobs (`cas/<alg>/<hash>`). Deletion obeys a 2-phase,
2-rank dependency hierarchy (`reapiRank`):

1. **Rank 0 — Action results (`ac/<alg>/<action>`)**: never referenced by
   another entry, so expired action results are evicted first.
2. **Frozen transitive pin set**: immediately after rank-0 `ac` eviction and
   BEFORE any rank-1 `cas` blob is evicted, retention evaluates
   `transitiveOutputs` against the post-AC / pre-CAS store for every surviving
   action result (`reapiPinnedBlobs`). Computing the pin set once against the
   intact CAS guarantees that lexicographic ordering between an expired
   `Tree`/`Directory` proto blob `D` and a child blob `B` can never cause `D`
   to be evicted before `B` is discovered.
3. **Rank 1 — CAS blobs (`cas/<alg>/<hash>`)**: expired blobs not in the frozen
   pin set are evicted; any blob in the pin set (whether a direct output, a
   `Directory`/`Tree` proto, or a nested child blob) is refused with
   `ReapiRetainError.referenced` and kept, however old it is
   (`reapi_retain_keeps_transitive_blob`, `reapi_retain_keeps_referenced_blob`).

`reapiCommit` is the whole job: read the side file (failing closed with `none`
if `.terrane/used` is corrupt), run the 2-rank transitive sweep, and publish
the swept tree with the survivors' times in the side file.

## Theorems

* `reapiEntries_ranked`: the 2-rank enumeration is in sweep order (`ac` rank 0,
  `cas` rank 1).
* `reapiPinned_lawful`, `reapi_forgets`, `reapi_complete`: the retention
  surface is lawful, meets `Terrane.Cache.Retention.Forgets`, and lists every
  entry across all supported digest algorithms.
* `transitiveOutputs_stable`: `Reapi.transitiveOutputs` is invariant when
  unreferenced blobs are evicted.
* `reapi_retain_twice`: a second sweep removes nothing.
* `reapi_retain_keeps_transitive_blob`, `reapi_retain_keeps_referenced_blob`,
  `reapi_retain_keeps_transitive_tree_child`: retention never evicts a direct
  or transitively reachable CAS blob while a surviving action result needs it.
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

/-- 2-rank sweep order: action results (rank 0) before CAS blobs (rank 1). -/
def reapiRank : ReapiEntry → Nat
  | .result _ _ => 0
  | .blob _ _ => 1

/-- The write that forgets an entry. -/
def reapiDelete : ReapiEntry → Reapi.Op
  | .blob alg hash => .evictBlob alg hash
  | .result alg action => .evictResult alg action

/-- Whether a client sees the entry. -/
def reapiHolds (store : Reapi.Store) : ReapiEntry → Bool
  | .blob alg hash => (store.blob alg hash).isSome
  | .result alg action => (store.result alg action).isSome

/-- All action-result entries under `ac/<alg>/` across supported digest
algorithms (rank 0). -/
def reapiAcEntries (tree : Node) : List ReapiEntry :=
  Reapi.DigestAlg.all.flatMap fun alg =>
    (dirAt tree [Reapi.acDir, alg.dir]).map fun entry => .result alg entry.1

/-- All CAS blob entries under `cas/<alg>/` across supported digest algorithms
(rank 1). -/
def reapiCasEntries (tree : Node) : List ReapiEntry :=
  Reapi.DigestAlg.all.flatMap fun alg =>
    (dirAt tree [Reapi.casDir, alg.dir]).map fun entry => .blob alg entry.1

/-- Every entry of the tree across all supported digest algorithms in 2-rank
sweep order: action results in `ac/<alg>/` (rank 0), then blobs in `cas/<alg>/`
(rank 1). -/
def reapiEntries (tree : Node) : List ReapiEntry :=
  reapiAcEntries tree ++ reapiCasEntries tree

/-- The 2-rank enumeration is in sweep order (`ac` rank 0 ≤ `cas` rank 1). -/
theorem reapiEntries_ranked (tree : Node) :
    (reapiEntries tree).Pairwise fun a b => reapiRank a ≤ reapiRank b := by
  have hRes : ∀ key ∈ reapiAcEntries tree, reapiRank key = 0 := by
    intro key mem
    obtain ⟨alg, _, inAlg⟩ := List.mem_flatMap.mp mem
    obtain ⟨entry, _, rfl⟩ := List.mem_map.mp inAlg
    rfl
  have hBlob : ∀ key ∈ reapiCasEntries tree, reapiRank key = 1 := by
    intro key mem
    obtain ⟨alg, _, inAlg⟩ := List.mem_flatMap.mp mem
    obtain ⟨entry, _, rfl⟩ := List.mem_map.mp inAlg
    rfl
  have pwRes : (reapiAcEntries tree).Pairwise (fun a b => reapiRank a ≤ reapiRank b) :=
    List.Pairwise.imp_of_mem (fun {a b} inA inB _ => by rw [hRes a inA, hRes b inB]; omega)
      (List.pairwise_of_forall (R := fun _ _ => True) fun _ _ => trivial)
  have pwBlob : (reapiCasEntries tree).Pairwise (fun a b => reapiRank a ≤ reapiRank b) :=
    List.Pairwise.imp_of_mem (fun {a b} inA inB _ => by rw [hBlob a inA, hBlob b inB]; omega)
      (List.pairwise_of_forall (R := fun _ _ => True) fun _ _ => trivial)
  refine List.pairwise_append.mpr ⟨pwRes, pwBlob, fun a inA b inB => ?_⟩
  rw [hRes a inA, hBlob b inB]
  omega

/-- Refusal reason during reference-aware REAPI retention. -/
inductive ReapiRetainError where
  /-- An underlying REAPI surface error. -/
  | base (err : Reapi.Error)
  /-- A CAS blob is pinned by at least one live action result (directly or
  transitively through a `Tree`/`Directory` proto). -/
  | referenced
  deriving DecidableEq, Repr

/-- Whether `(alg, hash)` is transitively referenced by any action result in
`refStore` under `transitiveOutputs`. -/
def reapiPinnedIn (transitiveOutputs : Reapi.Store → Bytes → List Reapi.BlobDigest)
    (refStore : Reapi.Store) (alg : Reapi.DigestAlg) (hash : Bytes) : Prop :=
  ∃ a action res, refStore.result a action = some res ∧
    ∃ d ∈ transitiveOutputs refStore res, d.alg = alg ∧ d.hash = hash

/-- Executable pinned-blob set computed ONCE against a post-AC / pre-CAS tree
`refTree`, collecting every `(alg, hash)` transitively needed by any surviving
action result in `refTree`. -/
def reapiPinnedBlobs (contents : Contents)
    (transitiveOutputs : Reapi.Store → Bytes → List Reapi.BlobDigest)
    (refTree : Node) : List (Reapi.DigestAlg × Bytes) :=
  let store := Reapi.project contents refTree
  Reapi.DigestAlg.all.flatMap fun a =>
    (dirAt refTree [Reapi.acDir, a.dir]).flatMap fun entry =>
      match bytesOf contents (some entry.2) with
      | some res => (transitiveOutputs store res).map fun d => (d.alg, d.hash)
      | none => []

/-- On a canonical tree, membership in `reapiPinnedBlobs` agrees exactly with
`reapiPinnedIn` on the projected store. -/
theorem mem_reapiPinnedBlobs_iff {contents : Contents}
    {transitiveOutputs : Reapi.Store → Bytes → List Reapi.BlobDigest}
    {refTree : Node} (canon : Canonical refTree) (alg : Reapi.DigestAlg) (hash : Bytes) :
    (alg, hash) ∈ reapiPinnedBlobs contents transitiveOutputs refTree ↔
      reapiPinnedIn transitiveOutputs (Reapi.project contents refTree) alg hash := by
  simp only [reapiPinnedBlobs, reapiPinnedIn, List.mem_flatMap]
  constructor
  · rintro ⟨a, _, ⟨action, node⟩, hMem, hIn⟩
    cases hBytes : bytesOf contents (some node) with
    | none => simp [hBytes] at hIn
    | some res =>
      simp only [hBytes, List.mem_map, Prod.mk.injEq] at hIn
      obtain ⟨d, hdMem, hdAlg, hdHash⟩ := hIn
      have root := canonical_dirAt canon [Reapi.acDir, a.dir]
      have hFind : Tree.find action (dirAt refTree [Reapi.acDir, a.dir]) = some node :=
        Tree.find_of_mem root.sorted hMem
      have hLoc := find_dirAt refTree [Reapi.acDir, a.dir] action
      simp only [List.cons_append, List.nil_append] at hLoc
      have hRes : (Reapi.project contents refTree).result a action = some res := by
        simp only [Reapi.project, fileAt, ← hLoc, hFind]
        exact hBytes
      exact ⟨a, action, res, hRes, d, hdMem, hdAlg, hdHash⟩
  · rintro ⟨a, action, res, hRes, d, hdMem, hdAlg, hdHash⟩
    have hLoc := find_dirAt refTree [Reapi.acDir, a.dir] action
    simp only [List.cons_append, List.nil_append] at hLoc
    simp only [Reapi.project, fileAt, ← hLoc] at hRes
    cases hFind : Tree.find action (dirAt refTree [Reapi.acDir, a.dir]) with
    | none => simp [hFind, bytesOf] at hRes
    | some node =>
      rw [hFind] at hRes
      refine ⟨a, Reapi.DigestAlg.mem_all a, (action, node), Tree.mem_of_find hFind, ?_⟩
      simp only [hRes, List.mem_map, Prod.mk.injEq]
      exact ⟨d, hdMem, hdAlg, hdHash⟩

/-- Frozen-pin REAPI store transition used by retention: refuses to evict any
CAS blob in `pinned`. -/
def reapiPinnedStep (pinned : List (Reapi.DigestAlg × Bytes)) (op : Reapi.Op)
    (store : Reapi.Store) : Except ReapiRetainError Reapi.Store :=
  match op with
  | .evictBlob alg hash =>
    match store.blob alg hash with
    | none => .error (.base .notFound)
    | some _ =>
      if pinned.contains (alg, hash) then .error .referenced
      else .ok { store with blob := fun a h => if a = alg ∧ h = hash then none else store.blob a h }
  | _ => (Reapi.step op store).mapError .base

/-- Executable frozen-pin REAPI tree transition used by retention. -/
def reapiPinnedApply (contents : Contents) (pinned : List (Reapi.DigestAlg × Bytes))
    (op : Reapi.Op) (tree : Node) : Except ReapiRetainError Node :=
  match op with
  | .evictBlob alg hash =>
    match fileAt contents tree [Reapi.casDir, alg.dir, hash] with
    | none => .error (.base .notFound)
    | some _ =>
      if pinned.contains (alg, hash) then .error .referenced
      else .ok (Reapi.dropAlgEntry tree Reapi.casDir alg hash)
  | _ => (Reapi.apply contents op tree).mapError .base

/-- Frozen-pin REAPI retention surface. -/
def reapiPinnedSurface (contents : Contents) (pinned : List (Reapi.DigestAlg × Bytes)) :
    Surface Reapi.Store Reapi.Op ReapiRetainError where
  project := Reapi.project contents
  apply := reapiPinnedApply contents pinned
  WellFormed := Reapi.WellFormed contents
  step := reapiPinnedStep pinned

/-- The frozen-pin REAPI retention surface is lawful. -/
theorem reapiPinned_lawful (contents : Contents) (pinned : List (Reapi.DigestAlg × Bytes)) :
    Surface.Lawful (reapiPinnedSurface contents pinned) where
  preserves := by
    intro op tree tree' wf applied
    cases op with
    | evictBlob alg hash =>
      simp only [reapiPinnedSurface, reapiPinnedApply] at applied
      cases hFile : fileAt contents tree [Reapi.casDir, alg.dir, hash] with
      | none => simp [hFile] at applied
      | some bytes =>
        rw [hFile] at applied
        simp only at applied
        split at applied
        · cases applied
        · cases applied
          have hBase : Reapi.apply contents (.evictBlob alg hash) tree =
              .ok (Reapi.dropAlgEntry tree Reapi.casDir alg hash) := by
            simp [Reapi.apply, hFile]
          exact (Reapi.lawful contents).preserves (.evictBlob alg hash) tree _ wf hBase
    | writeBlob d b =>
      simp only [reapiPinnedSurface, reapiPinnedApply] at applied
      cases hBase : Reapi.apply contents (.writeBlob d b) tree with
      | error e => simp [hBase, Except.mapError] at applied
      | ok t' =>
        simp only [hBase, Except.mapError, Except.ok.injEq] at applied
        subst applied
        exact (Reapi.lawful contents).preserves (.writeBlob d b) tree t' wf hBase
    | updateActionResult a r =>
      simp only [reapiPinnedSurface, reapiPinnedApply] at applied
      cases hBase : Reapi.apply contents (.updateActionResult a r) tree with
      | error e => simp [hBase, Except.mapError] at applied
      | ok t' =>
        simp only [hBase, Except.mapError, Except.ok.injEq] at applied
        subst applied
        exact (Reapi.lawful contents).preserves (.updateActionResult a r) tree t' wf hBase
    | evictResult a act =>
      simp only [reapiPinnedSurface, reapiPinnedApply] at applied
      cases hBase : Reapi.apply contents (.evictResult a act) tree with
      | error e => simp [hBase, Except.mapError] at applied
      | ok t' =>
        simp only [hBase, Except.mapError, Except.ok.injEq] at applied
        subst applied
        exact (Reapi.lawful contents).preserves (.evictResult a act) tree t' wf hBase
  simulates := by
    intro op tree _
    have apart : Reapi.acDir ≠ Reapi.casDir := by decide
    cases op with
    | evictBlob alg hash =>
      simp only [reapiPinnedSurface, reapiPinnedApply, reapiPinnedStep]
      have hBlobEq : (Reapi.project contents tree).blob alg hash =
          fileAt contents tree [Reapi.casDir, alg.dir, hash] := rfl
      rw [hBlobEq]
      cases hFile : fileAt contents tree [Reapi.casDir, alg.dir, hash] with
      | none => rfl
      | some bytes =>
        cases hPin : pinned.contains (alg, hash) with
        | true => simp [Except.map]
        | false =>
          simp only [Bool.false_eq_true, ↓reduceIte, Except.map]
          congr 1
          simp [Reapi.project, Reapi.fileAt_dropAlgEntry, apart]
    | writeBlob d b =>
      have hSim := Reapi.simulates contents (.writeBlob d b) tree
      simp only [reapiPinnedSurface, reapiPinnedApply, reapiPinnedStep]
      cases hA : Reapi.apply contents (.writeBlob d b) tree <;>
        cases hS : Reapi.step (.writeBlob d b) (Reapi.project contents tree) <;>
        simp_all [Except.map, Except.mapError]
    | updateActionResult a r =>
      have hSim := Reapi.simulates contents (.updateActionResult a r) tree
      simp only [reapiPinnedSurface, reapiPinnedApply, reapiPinnedStep]
      cases hA : Reapi.apply contents (.updateActionResult a r) tree <;>
        cases hS : Reapi.step (.updateActionResult a r) (Reapi.project contents tree) <;>
        simp_all [Except.map, Except.mapError]
    | evictResult a act =>
      have hSim := Reapi.simulates contents (.evictResult a act) tree
      simp only [reapiPinnedSurface, reapiPinnedApply, reapiPinnedStep]
      cases hA : Reapi.apply contents (.evictResult a act) tree <;>
        cases hS : Reapi.step (.evictResult a act) (Reapi.project contents tree) <;>
        simp_all [Except.map, Except.mapError]

/-- The frozen-pin REAPI retention surface satisfies `Forgets` under the 2-rank
order: action results (rank 0) are evicted freely, and pinned CAS blobs (rank 1)
remain refused across any subsequent delete. -/
theorem reapi_forgets (contents : Contents) (pinned : List (Reapi.DigestAlg × Bytes)) :
    Forgets (reapiPinnedSurface contents pinned) reapiDelete reapiHolds reapiRank where
  inv_step := fun _ _ _ _ _ => trivial
  frame := by
    intro key other seen seen' _ stepped differ
    cases key with
    | blob alg hash =>
      simp only [reapiPinnedSurface, reapiDelete, reapiPinnedStep] at stepped
      cases hB : seen.blob alg hash with
      | none => simp [hB] at stepped
      | some _ =>
        rw [hB] at stepped
        simp only at stepped
        split at stepped
        · cases stepped
        · cases stepped
          cases other with
          | blob a h =>
            have apart : ¬ (a = alg ∧ h = hash) := fun same => differ (by rw [same.1, same.2])
            simp [reapiHolds, apart]
          | result a h => rfl
    | result alg action =>
      simp only [reapiPinnedSurface, reapiDelete, reapiPinnedStep, Reapi.step] at stepped
      cases hR : seen.result alg action with
      | none => simp [hR, Except.mapError] at stepped
      | some _ =>
        simp only [hR, Except.mapError, Except.ok.injEq] at stepped
        subst stepped
        cases other with
        | blob a h => rfl
        | result a h =>
          have apart : ¬ (a = alg ∧ h = action) := fun same => differ (by rw [same.1, same.2])
          simp [reapiHolds, apart]
  gone := by
    intro key seen seen' _ stepped
    cases key with
    | blob alg hash =>
      simp only [reapiPinnedSurface, reapiDelete, reapiPinnedStep] at stepped
      cases hB : seen.blob alg hash with
      | none => simp [hB] at stepped
      | some _ =>
        rw [hB] at stepped
        simp only at stepped
        split at stepped
        · cases stepped
        · cases stepped
          simp [reapiHolds]
    | result alg action =>
      simp only [reapiPinnedSurface, reapiDelete, reapiPinnedStep, Reapi.step] at stepped
      cases hR : seen.result alg action with
      | none => simp [hR, Except.mapError] at stepped
      | some _ =>
        simp only [hR, Except.mapError, Except.ok.injEq] at stepped
        subst stepped
        simp [reapiHolds]
  absent := by
    intro key seen _ missing
    cases key with
    | blob alg hash =>
      simp only [reapiHolds, Option.isSome_eq_false_iff, Option.isNone_iff_eq_none] at missing
      exact ⟨.base .notFound, by simp [reapiPinnedSurface, reapiDelete, reapiPinnedStep, missing]⟩
    | result alg action =>
      simp only [reapiHolds, Option.isSome_eq_false_iff, Option.isNone_iff_eq_none] at missing
      exact ⟨.base .notFound, by simp [reapiPinnedSurface, reapiDelete, reapiPinnedStep, Reapi.step, missing, Except.mapError]⟩
  pinned := by
    intro key later seen seen' error _ refusal held stepped order
    cases key with
    | result alg action =>
      simp only [reapiPinnedSurface, reapiDelete, reapiPinnedStep, Reapi.step] at refusal
      cases hR : seen.result alg action with
      | none => simp [reapiHolds, hR] at held
      | some _ => simp [hR, Except.mapError] at refusal
    | blob alg hash =>
      simp only [reapiPinnedSurface, reapiDelete, reapiPinnedStep] at refusal
      cases hB : seen.blob alg hash with
      | none => simp [reapiHolds, hB] at held
      | some bytes =>
        rw [hB] at refusal
        simp only at refusal
        split at refusal
        · next hPin =>
          cases later with
          | result _ _ =>
            simp [reapiRank] at order
          | blob a' h' =>
            simp only [reapiPinnedSurface, reapiDelete, reapiPinnedStep] at stepped
            cases hB' : seen.blob a' h' with
            | none => simp [hB'] at stepped
            | some _ =>
              rw [hB'] at stepped
              simp only at stepped
              split at stepped
              · cases stepped
              · cases stepped
                by_cases hSame : alg = a' ∧ hash = h'
                · refine ⟨.base .notFound, ?_⟩
                  simp only [reapiPinnedSurface, reapiDelete, reapiPinnedStep]
                  simp [hSame]
                · refine ⟨.referenced, ?_⟩
                  simp only [reapiPinnedSurface, reapiDelete, reapiPinnedStep, hSame, hB,
                    hPin, ↓reduceIte]
        · cases refusal

/-- The enumeration lists every entry a client sees. -/
theorem reapi_complete (contents : Contents) (tree : Node) (key : ReapiEntry)
    (held : reapiHolds (Reapi.project contents tree) key = true) : key ∈ reapiEntries tree := by
  cases key with
  | result alg action =>
    simp only [reapiHolds, Reapi.project, fileAt] at held
    have located := find_dirAt tree [Reapi.acDir, alg.dir] action
    simp only [List.cons_append, List.nil_append] at located
    rw [← located] at held
    cases entry : Tree.find action (dirAt tree [Reapi.acDir, alg.dir]) with
    | none => simp [entry, bytesOf] at held
    | some node =>
      refine List.mem_append_left _ (List.mem_flatMap.mpr ⟨alg, Reapi.DigestAlg.mem_all alg, ?_⟩)
      exact List.mem_map.mpr ⟨(action, node), Tree.mem_of_find entry, rfl⟩
  | blob alg hash =>
    simp only [reapiHolds, Reapi.project, fileAt] at held
    have located := find_dirAt tree [Reapi.casDir, alg.dir] hash
    simp only [List.cons_append, List.nil_append] at located
    rw [← located] at held
    cases entry : Tree.find hash (dirAt tree [Reapi.casDir, alg.dir]) with
    | none => simp [entry, bytesOf] at held
    | some node =>
      refine List.mem_append_right _ (List.mem_flatMap.mpr ⟨alg, Reapi.DigestAlg.mem_all alg, ?_⟩)
      exact List.mem_map.mpr ⟨(hash, node), Tree.mem_of_find entry, rfl⟩

/-- Every present action result is listed in `reapiAcEntries`. -/
theorem reapi_ac_complete (contents : Contents) (tree : Node) (alg : Reapi.DigestAlg) (action : Bytes)
    (held : ((Reapi.project contents tree).result alg action).isSome = true) :
    .result alg action ∈ reapiAcEntries tree := by
  simp only [Reapi.project, fileAt] at held
  have located := find_dirAt tree [Reapi.acDir, alg.dir] action
  simp only [List.cons_append, List.nil_append] at located
  rw [← located] at held
  cases entry : Tree.find action (dirAt tree [Reapi.acDir, alg.dir]) with
  | none => simp [entry, bytesOf] at held
  | some node =>
    refine List.mem_flatMap.mpr ⟨alg, Reapi.DigestAlg.mem_all alg, ?_⟩
    exact List.mem_map.mpr ⟨(action, node), Tree.mem_of_find entry, rfl⟩

/-- Every present CAS blob is listed in `reapiCasEntries`. -/
theorem reapi_cas_complete (contents : Contents) (tree : Node) (alg : Reapi.DigestAlg) (hash : Bytes)
    (held : ((Reapi.project contents tree).blob alg hash).isSome = true) :
    .blob alg hash ∈ reapiCasEntries tree := by
  simp only [Reapi.project, fileAt] at held
  have located := find_dirAt tree [Reapi.casDir, alg.dir] hash
  simp only [List.cons_append, List.nil_append] at located
  rw [← located] at held
  cases entry : Tree.find hash (dirAt tree [Reapi.casDir, alg.dir]) with
  | none => simp [entry, bytesOf] at held
  | some node =>
    refine List.mem_flatMap.mpr ⟨alg, Reapi.DigestAlg.mem_all alg, ?_⟩
    exact List.mem_map.mpr ⟨(hash, node), Tree.mem_of_find entry, rfl⟩

/-- 2-rank transitive retention of a REAPI cache:
1. Rank-0 sweep evicts expired action results (`reapiAcEntries`).
2. Computes the frozen transitive pin set (`reapiPinnedBlobs`) ONCE against
   the post-AC / pre-CAS tree via `transitiveOutputs`.
3. Rank-1 sweep evicts expired CAS blobs (`reapiCasEntries`) not in the pin set. -/
def reapiRetain (contents : Contents) (age now : Nat) (side : Side) (added : Path → Option Nat)
    (tree : Node)
    (transitiveOutputs : Reapi.Store → Bytes → List Reapi.BlobDigest := fun _ _ => []) :
    List ReapiEntry × Node :=
  let isExpired : ReapiEntry → Bool := fun key => expired age now side added key.path
  let postAc := retain (reapiPinnedApply contents []) reapiDelete isExpired (reapiAcEntries tree) tree
  let pinned := reapiPinnedBlobs contents transitiveOutputs postAc.2
  let postCas := retain (reapiPinnedApply contents pinned) reapiDelete isExpired
    (reapiCasEntries postAc.2) postAc.2
  (postAc.1 ++ postCas.1, postCas.2)

/-- `reapiRetain` preserves REAPI well-formedness. -/
theorem reapi_retain_wellFormed (contents : Contents) (age now : Nat) (side : Side)
    (added : Path → Option Nat) {tree : Node} (wellFormed : Reapi.WellFormed contents tree)
    (transitiveOutputs : Reapi.Store → Bytes → List Reapi.BlobDigest := fun _ _ => []) :
    Reapi.WellFormed contents (reapiRetain contents age now side added tree transitiveOutputs).2 := by
  unfold reapiRetain
  dsimp only
  have wfAc := retain_wellFormed (reapiPinned_lawful contents []) reapiDelete
    (fun key => expired age now side added key.path) (reapiAcEntries tree) wellFormed
  exact retain_wellFormed (reapiPinned_lawful contents _) reapiDelete
    (fun key => expired age now side added key.path) _ wfAc

private theorem acSweep_preserves_blobs (contents : Contents) (entries : List ReapiEntry)
    (hOnlyAc : ∀ e ∈ entries, ∃ a act, e = .result a act) (tree : Node)
    (wf : Reapi.WellFormed contents tree) :
    (Reapi.project contents (sweep (reapiPinnedApply contents []) reapiDelete entries tree).2).blob =
      (Reapi.project contents tree).blob := by
  induction entries generalizing tree with
  | nil => rfl
  | cons entry rest ih =>
    obtain ⟨a, act, rfl⟩ := hOnlyAc entry List.mem_cons_self
    simp only [sweep]
    cases hApp : reapiPinnedApply contents [] (reapiDelete (.result a act)) tree with
    | error _ => exact ih (fun e he => hOnlyAc e (List.mem_cons_of_mem _ he)) tree wf
    | ok next =>
      have wf' : Reapi.WellFormed contents next :=
        (reapiPinned_lawful contents []).preserves (reapiDelete (.result a act)) tree next wf hApp
      have hSim := (reapiPinned_lawful contents []).simulates (reapiDelete (.result a act)) tree wf
      simp only [reapiPinnedSurface] at hSim
      rw [hApp] at hSim
      have hStep : reapiPinnedStep [] (reapiDelete (.result a act)) (Reapi.project contents tree) =
          .ok (Reapi.project contents next) := hSim.symm
      have hBlobsEq : (Reapi.project contents next).blob = (Reapi.project contents tree).blob := by
        simp only [reapiDelete, reapiPinnedStep, Reapi.step] at hStep
        cases hR : (Reapi.project contents tree).result a act with
        | none => simp [hR, Except.mapError] at hStep
        | some _ =>
          simp only [hR, Except.mapError, Except.ok.injEq] at hStep
          rw [← hStep]
      rw [ih (fun e he => hOnlyAc e (List.mem_cons_of_mem _ he)) next wf', hBlobsEq]

private theorem acSweep_keeps_young (contents : Contents) (age now : Nat) (side : Side)
    (added : Path → Option Nat) (entries : List ReapiEntry)
    (hExp : ∀ e ∈ entries, expired age now side added e.path = true)
    (hOnlyAc : ∀ e ∈ entries, ∃ a act, e = .result a act)
    {resAlg : Reapi.DigestAlg} {action result : Bytes} (tree : Node)
    (wf : Reapi.WellFormed contents tree)
    (hYoung : expired age now side added (ReapiEntry.result resAlg action).path = false)
    (hPresent : (Reapi.project contents tree).result resAlg action = some result) :
    (Reapi.project contents (sweep (reapiPinnedApply contents []) reapiDelete entries tree).2).result
        resAlg action = some result := by
  induction entries generalizing tree with
  | nil => exact hPresent
  | cons entry rest ih =>
    obtain ⟨a, act, rfl⟩ := hOnlyAc entry List.mem_cons_self
    simp only [sweep]
    cases hApp : reapiPinnedApply contents [] (reapiDelete (.result a act)) tree with
    | error _ =>
      exact ih (fun e he => hExp e (List.mem_cons_of_mem _ he))
        (fun e he => hOnlyAc e (List.mem_cons_of_mem _ he)) tree wf hPresent
    | ok next =>
      have wf' : Reapi.WellFormed contents next :=
        (reapiPinned_lawful contents []).preserves (reapiDelete (.result a act)) tree next wf hApp
      have hSim := (reapiPinned_lawful contents []).simulates (reapiDelete (.result a act)) tree wf
      simp only [reapiPinnedSurface] at hSim
      rw [hApp] at hSim
      have hStep : reapiPinnedStep [] (reapiDelete (.result a act)) (Reapi.project contents tree) =
          .ok (Reapi.project contents next) := hSim.symm
      have hPresent' : (Reapi.project contents next).result resAlg action = some result := by
        simp only [reapiDelete, reapiPinnedStep, Reapi.step] at hStep
        cases hR : (Reapi.project contents tree).result a act with
        | none => simp [hR, Except.mapError] at hStep
        | some _ =>
          simp only [hR, Except.mapError, Except.ok.injEq] at hStep
          rw [← hStep]
          by_cases hSame : resAlg = a ∧ action = act
          · obtain ⟨rfl, rfl⟩ := hSame
            have hT := hExp (.result resAlg action) List.mem_cons_self
            rw [hYoung] at hT; cases hT
          · simp [hSame, hPresent]
      exact ih (fun e he => hExp e (List.mem_cons_of_mem _ he))
        (fun e he => hOnlyAc e (List.mem_cons_of_mem _ he)) next wf' hPresent'

private theorem casSweep_preserves_results (contents : Contents) (pinned : List (Reapi.DigestAlg × Bytes))
    (entries : List ReapiEntry) (hOnlyCas : ∀ e ∈ entries, ∃ a h, e = .blob a h) (tree : Node)
    (wf : Reapi.WellFormed contents tree) :
    (Reapi.project contents (sweep (reapiPinnedApply contents pinned) reapiDelete entries tree).2).result =
      (Reapi.project contents tree).result := by
  induction entries generalizing tree with
  | nil => rfl
  | cons entry rest ih =>
    obtain ⟨a, h, rfl⟩ := hOnlyCas entry List.mem_cons_self
    simp only [sweep]
    cases hApp : reapiPinnedApply contents pinned (reapiDelete (.blob a h)) tree with
    | error _ => exact ih (fun e he => hOnlyCas e (List.mem_cons_of_mem _ he)) tree wf
    | ok next =>
      have wf' : Reapi.WellFormed contents next :=
        (reapiPinned_lawful contents pinned).preserves (reapiDelete (.blob a h)) tree next wf hApp
      have hSim := (reapiPinned_lawful contents pinned).simulates (reapiDelete (.blob a h)) tree wf
      simp only [reapiPinnedSurface] at hSim
      rw [hApp] at hSim
      have hStep : reapiPinnedStep pinned (reapiDelete (.blob a h)) (Reapi.project contents tree) =
          .ok (Reapi.project contents next) := hSim.symm
      have hResEq : (Reapi.project contents next).result = (Reapi.project contents tree).result := by
        simp only [reapiDelete, reapiPinnedStep] at hStep
        cases hB : (Reapi.project contents tree).blob a h with
        | none => simp [hB] at hStep
        | some _ =>
          rw [hB] at hStep
          simp only at hStep
          split at hStep
          · cases hStep
          · have hEq := Except.ok.inj hStep
            rw [← hEq]
      rw [ih (fun e he => hOnlyCas e (List.mem_cons_of_mem _ he)) next wf', hResEq]

private theorem casSweep_keeps_pinned (contents : Contents) (pinned : List (Reapi.DigestAlg × Bytes))
    (entries : List ReapiEntry) (hOnlyCas : ∀ e ∈ entries, ∃ a h, e = .blob a h)
    {alg : Reapi.DigestAlg} {hash : Bytes} (hPin : (alg, hash) ∈ pinned) (tree : Node)
    (wf : Reapi.WellFormed contents tree) :
    (Reapi.project contents (sweep (reapiPinnedApply contents pinned) reapiDelete entries tree).2).blob
        alg hash = (Reapi.project contents tree).blob alg hash := by
  induction entries generalizing tree with
  | nil => rfl
  | cons entry rest ih =>
    obtain ⟨a, h, rfl⟩ := hOnlyCas entry List.mem_cons_self
    simp only [sweep]
    cases hApp : reapiPinnedApply contents pinned (reapiDelete (.blob a h)) tree with
    | error _ => exact ih (fun e he => hOnlyCas e (List.mem_cons_of_mem _ he)) tree wf
    | ok next =>
      have wf' : Reapi.WellFormed contents next :=
        (reapiPinned_lawful contents pinned).preserves (reapiDelete (.blob a h)) tree next wf hApp
      have hSim := (reapiPinned_lawful contents pinned).simulates (reapiDelete (.blob a h)) tree wf
      simp only [reapiPinnedSurface] at hSim
      rw [hApp] at hSim
      have hStep : reapiPinnedStep pinned (reapiDelete (.blob a h)) (Reapi.project contents tree) =
          .ok (Reapi.project contents next) := hSim.symm
      have hEqBlob : (Reapi.project contents next).blob alg hash =
          (Reapi.project contents tree).blob alg hash := by
        simp only [reapiDelete, reapiPinnedStep] at hStep
        cases hB : (Reapi.project contents tree).blob a h with
        | none => simp [hB] at hStep
        | some _ =>
          rw [hB] at hStep
          simp only at hStep
          split at hStep
          · cases hStep
          · next hNotPin =>
            have hEq := Except.ok.inj hStep
            rw [← hEq]
            by_cases hSame : alg = a ∧ hash = h
            · obtain ⟨rfl, rfl⟩ := hSame
              have hC : pinned.contains (alg, hash) = true := List.contains_iff_mem.mpr hPin
              exact absurd hC hNotPin
            · simp [hSame]
      rw [ih (fun e he => hOnlyCas e (List.mem_cons_of_mem _ he)) next wf', hEqBlob]

private theorem reapiAcEntries_only_ac (tree : Node) :
    ∀ e ∈ reapiAcEntries tree, ∃ a act, e = .result a act := by
  intro e he
  obtain ⟨alg, _, hIn⟩ := List.mem_flatMap.mp he
  obtain ⟨entry, _, rfl⟩ := List.mem_map.mp hIn
  exact ⟨alg, entry.1, rfl⟩

private theorem reapiCasEntries_only_cas (tree : Node) :
    ∀ e ∈ reapiCasEntries tree, ∃ a h, e = .blob a h := by
  intro e he
  obtain ⟨alg, _, hIn⟩ := List.mem_flatMap.mp he
  obtain ⟨entry, _, rfl⟩ := List.mem_map.mp hIn
  exact ⟨alg, entry.1, rfl⟩

/-- **Transitive CAS Blobs Survive REAPI Retention (`reapi_retain_keeps_transitive_blob`):**
If a CAS blob `(alg, hash)` is present and a non-expired action result at
`(resAlg, action)` transitively references `(alg, hash)` via `transitiveOutputs`
(where `transitiveOutputs` depends only on `store.blob`, as `Reapi.transitiveOutputs`
does), then `reapiRetain` keeps the blob even if BOTH the blob itself AND any
intermediate `Tree`/`Directory` proto blob are expired, regardless of
lexicographic hash order! -/
theorem reapi_retain_keeps_transitive_blob (contents : Contents) (age now : Nat) (side : Side)
    (added : Path → Option Nat) {tree : Node} (wellFormed : Reapi.WellFormed contents tree)
    (transitiveOutputs : Reapi.Store → Bytes → List Reapi.BlobDigest)
    (hBlobOnly : ∀ s₁ s₂ res, s₁.blob = s₂.blob → transitiveOutputs s₁ res = transitiveOutputs s₂ res)
    {resAlg alg : Reapi.DigestAlg} {action result hash bytes : Bytes} {d : Reapi.BlobDigest}
    (hResPresent : (Reapi.project contents tree).result resAlg action = some result)
    (hResYoung : expired age now side added (ReapiEntry.result resAlg action).path = false)
    (hRef : d ∈ transitiveOutputs (Reapi.project contents tree) result)
    (hAlg : d.alg = alg) (hHash : d.hash = hash)
    (hBlobPresent : (Reapi.project contents tree).blob alg hash = some bytes) :
    (Reapi.project contents (reapiRetain contents age now side added tree transitiveOutputs).2).blob
        alg hash = some bytes := by
  unfold reapiRetain
  dsimp only
  let isExpired : ReapiEntry → Bool := fun key => expired age now side added key.path
  let postAc := retain (reapiPinnedApply contents []) reapiDelete isExpired (reapiAcEntries tree) tree
  have hOnlyAc : ∀ e ∈ (reapiAcEntries tree).filter isExpired, ∃ a act, e = .result a act :=
    fun e he => reapiAcEntries_only_ac tree e (List.mem_filter.mp he).1
  have wfAc : Reapi.WellFormed contents postAc.2 :=
    retain_wellFormed (reapiPinned_lawful contents []) reapiDelete isExpired (reapiAcEntries tree) wellFormed
  have hBlobsAc : (Reapi.project contents postAc.2).blob = (Reapi.project contents tree).blob :=
    acSweep_preserves_blobs contents _ hOnlyAc tree wellFormed
  have hResAc : (Reapi.project contents postAc.2).result resAlg action = some result :=
    acSweep_keeps_young contents age now side added _
      (fun e he => (List.mem_filter.mp he).2) hOnlyAc tree wellFormed hResYoung hResPresent
  have hRefAc : d ∈ transitiveOutputs (Reapi.project contents postAc.2) result := by
    rwa [hBlobOnly (Reapi.project contents postAc.2) (Reapi.project contents tree) result hBlobsAc]
  have hPinned : (alg, hash) ∈ reapiPinnedBlobs contents transitiveOutputs postAc.2 :=
    (mem_reapiPinnedBlobs_iff wfAc.1 alg hash).mpr ⟨resAlg, action, result, hResAc, d, hRefAc, hAlg, hHash⟩
  have hOnlyCas : ∀ e ∈ (reapiCasEntries postAc.2).filter isExpired, ∃ a h, e = .blob a h :=
    fun e he => reapiCasEntries_only_cas postAc.2 e (List.mem_filter.mp he).1
  exact (casSweep_keeps_pinned contents (reapiPinnedBlobs contents transitiveOutputs postAc.2)
    ((reapiCasEntries postAc.2).filter isExpired) hOnlyCas hPinned postAc.2 wfAc).trans
    (by rw [hBlobsAc, hBlobPresent])

/-- Direct-output specialization of `reapi_retain_keeps_transitive_blob`. -/
theorem reapi_retain_keeps_referenced_blob (contents : Contents) (age now : Nat) (side : Side)
    (added : Path → Option Nat) {tree : Node} (wellFormed : Reapi.WellFormed contents tree)
    (outputs : Bytes → List Reapi.BlobDigest)
    {resAlg alg : Reapi.DigestAlg} {action result hash bytes : Bytes} {d : Reapi.BlobDigest}
    (hResPresent : (Reapi.project contents tree).result resAlg action = some result)
    (hResYoung : expired age now side added (ReapiEntry.result resAlg action).path = false)
    (hRef : d ∈ outputs result) (hAlg : d.alg = alg) (hHash : d.hash = hash)
    (hBlobPresent : (Reapi.project contents tree).blob alg hash = some bytes) :
    (Reapi.project contents
        (reapiRetain contents age now side added tree (fun _ res => outputs res)).2).blob alg hash =
      some bytes :=
  reapi_retain_keeps_transitive_blob contents age now side added wellFormed (fun _ res => outputs res)
    (fun _ _ _ _ => rfl) hResPresent hResYoung hRef hAlg hHash hBlobPresent

/-- **Transitive `Tree`/`Directory` Child Protection (`reapi_retain_keeps_transitive_tree_child`):**
When `reapiRetain` runs with `Reapi.transitiveOutputs`, EVERY blob `d` transitively
reachable through `output_directories` (`Reapi.ReachableOutput`) — both the
`Directory` proto blob AND every nested child file/subdirectory blob — survives
retention while its owning `ActionResult` is not expired! -/
theorem reapi_retain_keeps_transitive_tree_child (contents : Contents) (age now : Nat) (side : Side)
    (added : Path → Option Nat) {tree : Node} (wellFormed : Reapi.WellFormed contents tree)
    (direct : Bytes → Reapi.ActionOutputs) (children : Bytes → List Reapi.BlobDigest) (depth : Nat)
    {resAlg : Reapi.DigestAlg} {action result bytes : Bytes} {acc : List Reapi.BlobDigest}
    {d : Reapi.BlobDigest}
    (hResPresent : (Reapi.project contents tree).result resAlg action = some result)
    (hResYoung : expired age now side added (ReapiEntry.result resAlg action).path = false)
    (hExpand : Reapi.transitiveOutputs (Reapi.project contents tree) direct children depth result = some acc)
    (hReach : Reapi.ReachableOutput (Reapi.project contents tree) children (direct result).outputTrees d)
    (hBlobPresent : (Reapi.project contents tree).blob d.alg d.hash = some bytes) :
    (Reapi.project contents (reapiRetain contents age now side added tree
        (fun s res => (Reapi.transitiveOutputs s direct children depth res).getD [])).2).blob
        d.alg d.hash = some bytes := by
  have hBlobOnly : ∀ s₁ s₂ res, s₁.blob = s₂.blob →
      (Reapi.transitiveOutputs s₁ direct children depth res).getD [] =
      (Reapi.transitiveOutputs s₂ direct children depth res).getD [] := by
    intro s₁ s₂ res hEq
    have hReadEq : ∀ x, Reapi.readBlob s₁ x = Reapi.readBlob s₂ x := fun x => by
      simp [Reapi.readBlob, hEq]
    have hFront : ∀ f, Reapi.expandFrontier s₁ children f = Reapi.expandFrontier s₂ children f := by
      intro f
      induction f with
      | nil => rfl
      | cons x xs ih => simp [Reapi.expandFrontier, hReadEq x, ih]
    have hTrees : ∀ k f, Reapi.expandTrees s₁ children k f = Reapi.expandTrees s₂ children k f := by
      intro k
      induction k with
      | zero => intro f; simp [Reapi.expandTrees, hFront f]
      | succ k ih =>
        intro f
        simp only [Reapi.expandTrees, hFront f]
        cases Reapi.expandFrontier s₂ children f with
        | none => rfl
        | some nxt => simp [ih nxt]
    simp [Reapi.transitiveOutputs, hTrees]
  unfold Reapi.transitiveOutputs at hExpand
  dsimp only at hExpand
  cases hT : Reapi.expandTrees (Reapi.project contents tree) children depth (direct result).outputTrees with
  | none => simp [hT] at hExpand
  | some treeAcc =>
    rw [hT] at hExpand
    simp only [Option.map_some, Option.some.injEq] at hExpand
    have hdInTree : d ∈ treeAcc := (Reapi.expandTrees_complete hT).2 d hReach |>.1
    have hdInAcc : d ∈ (Reapi.transitiveOutputs (Reapi.project contents tree) direct children depth result).getD [] := by
      simp [Reapi.transitiveOutputs, hT, List.mem_append_right _ hdInTree]
    exact reapi_retain_keeps_transitive_blob contents age now side added wellFormed
      (fun s res => (Reapi.transitiveOutputs s direct children depth res).getD [])
      hBlobOnly hResPresent hResYoung hdInAcc rfl rfl hBlobPresent

/-- `Reapi.transitiveOutputs` is monotone/stable when unreferenced blobs are evicted:
if `s₂` preserves every blob returned by `transitiveOutputs s₁ res`, then every
such blob remains in `transitiveOutputs s₂ res`. -/
theorem transitiveOutputs_stable (direct : Bytes → Reapi.ActionOutputs)
    (children : Bytes → List Reapi.BlobDigest) (depth : Nat)
    {s₁ s₂ : Reapi.Store} {res : Bytes}
    (hAgree : ∀ d ∈ (Reapi.transitiveOutputs s₁ direct children depth res).getD [],
      s₂.blob d.alg d.hash = s₁.blob d.alg d.hash) :
    ∀ d ∈ (Reapi.transitiveOutputs s₁ direct children depth res).getD [],
      d ∈ (Reapi.transitiveOutputs s₂ direct children depth res).getD [] := by
  have hReadAgree : ∀ (l : List Reapi.BlobDigest),
      (∀ d ∈ l, s₂.blob d.alg d.hash = s₁.blob d.alg d.hash) →
      ∀ d ∈ l, Reapi.readBlob s₂ d = Reapi.readBlob s₁ d := fun l hA d hd => by
    simp [Reapi.readBlob, hA d hd]
  have hFrontEq : ∀ (f : List Reapi.BlobDigest),
      (∀ d ∈ f, s₂.blob d.alg d.hash = s₁.blob d.alg d.hash) →
      Reapi.expandFrontier s₂ children f = Reapi.expandFrontier s₁ children f := by
    intro f
    induction f with
    | nil => intro _; rfl
    | cons x xs ih =>
      intro hA
      simp only [Reapi.expandFrontier, hReadAgree (x :: xs) hA x List.mem_cons_self,
        ih fun d hd => hA d (List.mem_cons_of_mem _ hd)]
  have hTreesEq : ∀ (k : Nat) (f acc : List Reapi.BlobDigest),
      Reapi.expandTrees s₁ children k f = some acc →
      (∀ d ∈ acc, s₂.blob d.alg d.hash = s₁.blob d.alg d.hash) →
      Reapi.expandTrees s₂ children k f = some acc := by
    intro k
    induction k with
    | zero =>
      intro f acc hT hA
      have hSub := (Reapi.expandTrees_complete hT).1
      have hF := hFrontEq f (fun d hd => hA d (hSub d hd))
      simpa [Reapi.expandTrees, hF] using hT
    | succ k ih =>
      intro f acc hT hA
      have hSub := (Reapi.expandTrees_complete hT).1
      have hF := hFrontEq f (fun d hd => hA d (hSub d hd))
      simp only [Reapi.expandTrees] at hT ⊢
      rw [hF]
      cases hFr : Reapi.expandFrontier s₁ children f with
      | none => simp [hFr] at hT
      | some nxt =>
        simp only [hFr] at hT ⊢
        cases hRec : Reapi.expandTrees s₁ children k nxt with
        | none => simp [hRec] at hT
        | some restAcc =>
          rw [hRec] at hT
          simp only [Option.map_some, Option.some.injEq] at hT
          subst hT
          have hRestA : ∀ d ∈ restAcc, s₂.blob d.alg d.hash = s₁.blob d.alg d.hash :=
            fun d hd => hA d (List.mem_append_right _ hd)
          rw [ih nxt restAcc hRec hRestA]
          rfl
  unfold Reapi.transitiveOutputs at hAgree ⊢
  dsimp only at hAgree ⊢
  cases hT : Reapi.expandTrees s₁ children depth (direct res).outputTrees with
  | none =>
    simp
  | some acc =>
    rw [hT] at hAgree
    simp only [Option.map_some, Option.getD_some] at hAgree
    rw [hTreesEq depth _ acc hT (fun d hd => hAgree d (List.mem_append_right _ hd))]
    exact fun _ hd => hd

private theorem sweep_no_ops_when_all_refused {Op Error Key : Type}
    {apply : Op → Node → Except Error Node} {delete : Key → Op}
    {entries : List Key} {tree : Node}
    (hRefused : ∀ k ∈ entries, ∃ e, apply (delete k) tree = .error e) :
    sweep apply delete entries tree = ([], tree) := by
  induction entries with
  | nil => rfl
  | cons k rest ih =>
    obtain ⟨e, he⟩ := hRefused k List.mem_cons_self
    simp [sweep, he, ih fun x hx => hRefused x (List.mem_cons_of_mem _ hx)]

private theorem acSweep_preserves_none (contents : Contents) (entries : List ReapiEntry)
    (hOnlyAc : ∀ e ∈ entries, ∃ a act, e = .result a act)
    {alg : Reapi.DigestAlg} {act : Bytes} (tree : Node)
    (wf : Reapi.WellFormed contents tree)
    (hNone : (Reapi.project contents tree).result alg act = none) :
    (Reapi.project contents (sweep (reapiPinnedApply contents []) reapiDelete entries tree).2).result
        alg act = none := by
  induction entries generalizing tree with
  | nil => exact hNone
  | cons entry rest ih =>
    obtain ⟨a, act', rfl⟩ := hOnlyAc entry List.mem_cons_self
    simp only [sweep]
    cases hApp : reapiPinnedApply contents [] (reapiDelete (.result a act')) tree with
    | error _ =>
      exact ih (fun e he => hOnlyAc e (List.mem_cons_of_mem _ he)) tree wf hNone
    | ok next =>
      have wf' : Reapi.WellFormed contents next :=
        (reapiPinned_lawful contents []).preserves (reapiDelete (.result a act')) tree next wf hApp
      have hSim := (reapiPinned_lawful contents []).simulates (reapiDelete (.result a act')) tree wf
      simp only [reapiPinnedSurface] at hSim
      rw [hApp] at hSim
      have hStep : reapiPinnedStep [] (reapiDelete (.result a act')) (Reapi.project contents tree) =
          .ok (Reapi.project contents next) := hSim.symm
      have hNone' : (Reapi.project contents next).result alg act = none := by
        simp only [reapiDelete, reapiPinnedStep, Reapi.step] at hStep
        cases hR : (Reapi.project contents tree).result a act' with
        | none => simp [hR, Except.mapError] at hStep
        | some _ =>
          simp only [hR, Except.mapError, Except.ok.injEq] at hStep
          rw [← hStep]
          by_cases hSame : alg = a ∧ act = act'
          · simp [hSame]
          · simp [hSame, hNone]
      exact ih (fun e he => hOnlyAc e (List.mem_cons_of_mem _ he)) next wf' hNone'

private theorem acSweep_evicts_all (contents : Contents) (entries : List ReapiEntry)
    (hOnlyAc : ∀ e ∈ entries, ∃ a act, e = .result a act)
    {alg : Reapi.DigestAlg} {act : Bytes} (hIn : .result alg act ∈ entries) (tree : Node)
    (wf : Reapi.WellFormed contents tree) :
    (Reapi.project contents (sweep (reapiPinnedApply contents []) reapiDelete entries tree).2).result
        alg act = none := by
  induction entries generalizing tree with
  | nil => cases hIn
  | cons entry rest ih =>
    obtain ⟨a, act', rfl⟩ := hOnlyAc entry List.mem_cons_self
    have hRestAc : ∀ e ∈ rest, ∃ a act, e = .result a act :=
      fun e he => hOnlyAc e (List.mem_cons_of_mem _ he)
    simp only [sweep]
    cases List.mem_cons.mp hIn with
    | inr hRest =>
      cases hApp : reapiPinnedApply contents [] (reapiDelete (.result a act')) tree with
      | error _ => exact ih hRestAc hRest tree wf
      | ok next =>
        have wf' : Reapi.WellFormed contents next :=
          (reapiPinned_lawful contents []).preserves (reapiDelete (.result a act')) tree next wf hApp
        exact ih hRestAc hRest next wf'
    | inl hEq =>
      cases hEq
      cases hApp : reapiPinnedApply contents [] (reapiDelete (.result alg act)) tree with
      | error e =>
        have hSim := (reapiPinned_lawful contents []).simulates (reapiDelete (.result alg act)) tree wf
        simp only [reapiPinnedSurface] at hSim
        rw [hApp] at hSim
        have hNone : (Reapi.project contents tree).result alg act = none := by
          simp only [reapiDelete, reapiPinnedStep, Reapi.step] at hSim
          cases hR : (Reapi.project contents tree).result alg act with
          | none => rfl
          | some _ => simp [hR, Except.map, Except.mapError] at hSim
        exact acSweep_preserves_none contents rest hRestAc tree wf hNone
      | ok next =>
        have wf' : Reapi.WellFormed contents next :=
          (reapiPinned_lawful contents []).preserves (reapiDelete (.result alg act)) tree next wf hApp
        have hSim := (reapiPinned_lawful contents []).simulates (reapiDelete (.result alg act)) tree wf
        simp only [reapiPinnedSurface] at hSim
        rw [hApp] at hSim
        have hStep : reapiPinnedStep [] (reapiDelete (.result alg act)) (Reapi.project contents tree) =
            .ok (Reapi.project contents next) := hSim.symm
        have hNone : (Reapi.project contents next).result alg act = none := by
          simp only [reapiDelete, reapiPinnedStep, Reapi.step] at hStep
          cases hR : (Reapi.project contents tree).result alg act with
          | none => simp [hR, Except.mapError] at hStep
          | some _ =>
            simp only [hR, Except.mapError, Except.ok.injEq] at hStep
            rw [← hStep]; simp
        exact acSweep_preserves_none contents rest hRestAc next wf' hNone

private theorem casSweep_preserves_none (contents : Contents)
    (pinned : List (Reapi.DigestAlg × Bytes)) (entries : List ReapiEntry)
    (hOnlyCas : ∀ e ∈ entries, ∃ a h, e = .blob a h)
    {alg : Reapi.DigestAlg} {hash : Bytes} (tree : Node)
    (wf : Reapi.WellFormed contents tree)
    (hNone : (Reapi.project contents tree).blob alg hash = none) :
    (Reapi.project contents
        (sweep (reapiPinnedApply contents pinned) reapiDelete entries tree).2).blob alg hash =
      none := by
  induction entries generalizing tree with
  | nil => exact hNone
  | cons entry rest ih =>
    obtain ⟨a, h, rfl⟩ := hOnlyCas entry List.mem_cons_self
    simp only [sweep]
    cases hApp : reapiPinnedApply contents pinned (reapiDelete (.blob a h)) tree with
    | error _ =>
      exact ih (fun e he => hOnlyCas e (List.mem_cons_of_mem _ he)) tree wf hNone
    | ok next =>
      have wf' : Reapi.WellFormed contents next :=
        (reapiPinned_lawful contents pinned).preserves (reapiDelete (.blob a h)) tree next wf hApp
      have hSim := (reapiPinned_lawful contents pinned).simulates (reapiDelete (.blob a h)) tree wf
      simp only [reapiPinnedSurface] at hSim
      rw [hApp] at hSim
      have hStep : reapiPinnedStep pinned (reapiDelete (.blob a h)) (Reapi.project contents tree) =
          .ok (Reapi.project contents next) := hSim.symm
      have hNone' : (Reapi.project contents next).blob alg hash = none := by
        simp only [reapiDelete, reapiPinnedStep] at hStep
        cases hB : (Reapi.project contents tree).blob a h with
        | none => simp [hB] at hStep
        | some _ =>
          rw [hB] at hStep; simp only at hStep
          split at hStep
          · cases hStep
          · have hEq := Except.ok.inj hStep
            rw [← hEq]
            by_cases hSame : alg = a ∧ hash = h
            · simp [hSame]
            · simp [hSame, hNone]
      exact ih (fun e he => hOnlyCas e (List.mem_cons_of_mem _ he)) next wf' hNone'

private theorem casSweep_evicts_unpinned (contents : Contents)
    (pinned : List (Reapi.DigestAlg × Bytes)) (entries : List ReapiEntry)
    (hOnlyCas : ∀ e ∈ entries, ∃ a h, e = .blob a h)
    {alg : Reapi.DigestAlg} {hash : Bytes} (hIn : .blob alg hash ∈ entries)
    (hNotPin : (alg, hash) ∉ pinned) (tree : Node)
    (wf : Reapi.WellFormed contents tree) :
    (Reapi.project contents
        (sweep (reapiPinnedApply contents pinned) reapiDelete entries tree).2).blob alg hash =
      none := by
  induction entries generalizing tree with
  | nil => cases hIn
  | cons entry rest ih =>
    obtain ⟨a, h, rfl⟩ := hOnlyCas entry List.mem_cons_self
    have hRestCas : ∀ e ∈ rest, ∃ a h, e = .blob a h :=
      fun e he => hOnlyCas e (List.mem_cons_of_mem _ he)
    simp only [sweep]
    cases List.mem_cons.mp hIn with
    | inr hRest =>
      cases hApp : reapiPinnedApply contents pinned (reapiDelete (.blob a h)) tree with
      | error _ => exact ih hRestCas hRest tree wf
      | ok next =>
        have wf' : Reapi.WellFormed contents next :=
          (reapiPinned_lawful contents pinned).preserves (reapiDelete (.blob a h)) tree next wf hApp
        exact ih hRestCas hRest next wf'
    | inl hEq =>
      cases hEq
      have hNotContains : pinned.contains (alg, hash) = false := by
        cases hc : pinned.contains (alg, hash) with
        | false => rfl
        | true => exact absurd (List.contains_iff_mem.mp hc) hNotPin
      cases hApp : reapiPinnedApply contents pinned (reapiDelete (.blob alg hash)) tree with
      | error e =>
        have hSim := (reapiPinned_lawful contents pinned).simulates
          (reapiDelete (.blob alg hash)) tree wf
        simp only [reapiPinnedSurface] at hSim
        rw [hApp] at hSim
        have hNone : (Reapi.project contents tree).blob alg hash = none := by
          simp only [reapiDelete, reapiPinnedStep, hNotContains] at hSim
          cases hB : (Reapi.project contents tree).blob alg hash with
          | none => rfl
          | some _ => simp [hB, Except.map] at hSim
        exact casSweep_preserves_none contents pinned rest hRestCas tree wf hNone
      | ok next =>
        have wf' : Reapi.WellFormed contents next :=
          (reapiPinned_lawful contents pinned).preserves (reapiDelete (.blob alg hash)) tree next wf hApp
        have hSim := (reapiPinned_lawful contents pinned).simulates
          (reapiDelete (.blob alg hash)) tree wf
        simp only [reapiPinnedSurface] at hSim
        rw [hApp] at hSim
        have hStep : reapiPinnedStep pinned (reapiDelete (.blob alg hash))
            (Reapi.project contents tree) = .ok (Reapi.project contents next) := hSim.symm
        have hNone : (Reapi.project contents next).blob alg hash = none := by
          simp only [reapiDelete, reapiPinnedStep, hNotContains] at hStep
          cases hB : (Reapi.project contents tree).blob alg hash with
          | none => simp [hB] at hStep
          | some _ =>
            simp only [hB, Bool.false_eq_true, ↓reduceIte, Except.ok.injEq] at hStep
            rw [← hStep]; simp
        exact casSweep_preserves_none contents pinned rest hRestCas next wf' hNone

private theorem reapiPinnedApply_error_of_step_error (contents : Contents)
    (pinned : List (Reapi.DigestAlg × Bytes)) (op : Reapi.Op) (tree : Node)
    (wf : Reapi.WellFormed contents tree) {e : ReapiRetainError}
    (hStep : reapiPinnedStep pinned op (Reapi.project contents tree) = .error e) :
    ∃ e', reapiPinnedApply contents pinned op tree = .error e' := by
  have hSim := (reapiPinned_lawful contents pinned).simulates op tree wf
  simp only [reapiPinnedSurface] at hSim
  rw [hStep] at hSim
  cases hApp : reapiPinnedApply contents pinned op tree with
  | error e' => exact ⟨e', rfl⟩
  | ok next => rw [hApp] at hSim; cases hSim

/-- A second 2-rank transitive retention of a REAPI cache removes nothing,
whenever `transitiveOutputs` is stable under eviction of unreferenced blobs
(which holds trivially for `fun _ _ => []`, for direct `outputs`, and for
`Reapi.transitiveOutputs` via `transitiveOutputs_stable`). -/
theorem reapi_retain_twice (contents : Contents) (age now : Nat) (side : Side)
    (added : Path → Option Nat) {tree : Node} (wellFormed : Reapi.WellFormed contents tree)
    (transitiveOutputs : Reapi.Store → Bytes → List Reapi.BlobDigest)
    (hStable : ∀ (s₁ s₂ : Reapi.Store) (res : Bytes),
      (∀ d ∈ transitiveOutputs s₁ res, s₂.blob d.alg d.hash = s₁.blob d.alg d.hash) →
      ∀ d ∈ transitiveOutputs s₁ res, d ∈ transitiveOutputs s₂ res) :
    reapiRetain contents age now side added
        (reapiRetain contents age now side added tree transitiveOutputs).2 transitiveOutputs =
      ([], (reapiRetain contents age now side added tree transitiveOutputs).2) := by
  unfold reapiRetain
  dsimp only
  let isExpired : ReapiEntry → Bool := fun key => expired age now side added key.path
  let postAc := retain (reapiPinnedApply contents []) reapiDelete isExpired (reapiAcEntries tree) tree
  let pinned₁ := reapiPinnedBlobs contents transitiveOutputs postAc.2
  let postCas := retain (reapiPinnedApply contents pinned₁) reapiDelete isExpired
    (reapiCasEntries postAc.2) postAc.2
  have wfAc : Reapi.WellFormed contents postAc.2 :=
    retain_wellFormed (reapiPinned_lawful contents []) reapiDelete isExpired (reapiAcEntries tree) wellFormed
  have wfCas : Reapi.WellFormed contents postCas.2 :=
    retain_wellFormed (reapiPinned_lawful contents pinned₁) reapiDelete isExpired
      (reapiCasEntries postAc.2) wfAc
  have hOnlyAc : ∀ e ∈ (reapiAcEntries tree).filter isExpired, ∃ a act, e = .result a act :=
    fun e he => reapiAcEntries_only_ac tree e (List.mem_filter.mp he).1
  have hOnlyCas : ∀ e ∈ (reapiCasEntries postAc.2).filter isExpired, ∃ a h, e = .blob a h :=
    fun e he => reapiCasEntries_only_cas postAc.2 e (List.mem_filter.mp he).1
  have hResEq : (Reapi.project contents postCas.2).result = (Reapi.project contents postAc.2).result :=
    casSweep_preserves_results contents pinned₁ _ hOnlyCas postAc.2 wfAc
  have hAcRefused : ∀ k ∈ (reapiAcEntries postCas.2).filter isExpired,
      ∃ e, reapiPinnedApply contents [] (reapiDelete k) postCas.2 = .error e := by
    intro k hk
    obtain ⟨hkIn, hkExp⟩ := List.mem_filter.mp hk
    obtain ⟨alg, act, rfl⟩ := reapiAcEntries_only_ac postCas.2 k hkIn
    have hNone : (Reapi.project contents postCas.2).result alg act = none := by
      rw [hResEq]
      cases hR : (Reapi.project contents tree).result alg act with
      | none => exact acSweep_preserves_none contents _ hOnlyAc tree wellFormed hR
      | some _ =>
        have hListed : .result alg act ∈ (reapiAcEntries tree).filter isExpired :=
          List.mem_filter.mpr ⟨reapi_ac_complete contents tree alg act (by simp [hR]), hkExp⟩
        exact acSweep_evicts_all contents _ hOnlyAc hListed tree wellFormed
    exact reapiPinnedApply_error_of_step_error contents [] (reapiDelete (.result alg act))
      postCas.2 wfCas (e := .base .notFound)
      (by simp [reapiDelete, reapiPinnedStep, Reapi.step, hNone, Except.mapError])
  have hPhase1 : retain (reapiPinnedApply contents []) reapiDelete isExpired
      (reapiAcEntries postCas.2) postCas.2 = ([], postCas.2) :=
    sweep_no_ops_when_all_refused hAcRefused
  have hPinSub : ∀ pair ∈ pinned₁, pair ∈ reapiPinnedBlobs contents transitiveOutputs postCas.2 := by
    intro ⟨alg, hash⟩ hMem
    obtain ⟨resAlg, action, result, hResAc, d, hRefAc, hAlg, hHash⟩ :=
      (mem_reapiPinnedBlobs_iff wfAc.1 alg hash).mp hMem
    have hAgree : ∀ d' ∈ transitiveOutputs (Reapi.project contents postAc.2) result,
        (Reapi.project contents postCas.2).blob d'.alg d'.hash =
        (Reapi.project contents postAc.2).blob d'.alg d'.hash := by
      intro d' hd'
      have hPin' : (d'.alg, d'.hash) ∈ pinned₁ :=
        (mem_reapiPinnedBlobs_iff wfAc.1 d'.alg d'.hash).mpr
          ⟨resAlg, action, result, hResAc, d', hd', rfl, rfl⟩
      exact casSweep_keeps_pinned contents pinned₁ _ hOnlyCas hPin' postAc.2 wfAc
    have hRefCas : d ∈ transitiveOutputs (Reapi.project contents postCas.2) result :=
      hStable (Reapi.project contents postAc.2) (Reapi.project contents postCas.2) result
        hAgree d hRefAc
    have hResCas : (Reapi.project contents postCas.2).result resAlg action = some result := by
      rw [hResEq]; exact hResAc
    exact (mem_reapiPinnedBlobs_iff wfCas.1 alg hash).mpr
      ⟨resAlg, action, result, hResCas, d, hRefCas, hAlg, hHash⟩
  let pinned₂ := reapiPinnedBlobs contents transitiveOutputs postCas.2
  have hCasRefused : ∀ k ∈ (reapiCasEntries postCas.2).filter isExpired,
      ∃ e, reapiPinnedApply contents pinned₂ (reapiDelete k) postCas.2 = .error e := by
    intro k hk
    obtain ⟨hkIn, hkExp⟩ := List.mem_filter.mp hk
    obtain ⟨alg, hash, rfl⟩ := reapiCasEntries_only_cas postCas.2 k hkIn
    by_cases hPin : (alg, hash) ∈ pinned₁
    · have hPin2 : pinned₂.contains (alg, hash) = true :=
        List.contains_iff_mem.mpr (hPinSub (alg, hash) hPin)
      cases hB : (Reapi.project contents postCas.2).blob alg hash with
      | none =>
        exact reapiPinnedApply_error_of_step_error contents pinned₂ (reapiDelete (.blob alg hash))
          postCas.2 wfCas (e := .base .notFound) (by simp [reapiDelete, reapiPinnedStep, hB])
      | some _ =>
        exact reapiPinnedApply_error_of_step_error contents pinned₂ (reapiDelete (.blob alg hash))
          postCas.2 wfCas (e := .referenced)
          (by simp only [reapiDelete, reapiPinnedStep, hB, hPin2, ↓reduceIte])
    · have hNone : (Reapi.project contents postCas.2).blob alg hash = none := by
        cases hB : (Reapi.project contents postAc.2).blob alg hash with
        | none => exact casSweep_preserves_none contents pinned₁ _ hOnlyCas postAc.2 wfAc hB
        | some _ =>
          have hListed : .blob alg hash ∈ (reapiCasEntries postAc.2).filter isExpired :=
            List.mem_filter.mpr ⟨reapi_cas_complete contents postAc.2 alg hash (by simp [hB]), hkExp⟩
          exact casSweep_evicts_unpinned contents pinned₁ _ hOnlyCas hListed hPin postAc.2 wfAc
      exact reapiPinnedApply_error_of_step_error contents pinned₂ (reapiDelete (.blob alg hash))
        postCas.2 wfCas (e := .base .notFound) (by simp [reapiDelete, reapiPinnedStep, hNone])
  have hPhase2 : retain (reapiPinnedApply contents pinned₂) reapiDelete isExpired
      (reapiCasEntries postCas.2) postCas.2 = ([], postCas.2) :=
    sweep_no_ops_when_all_refused hCasRefused
  show ((retain (reapiPinnedApply contents []) reapiDelete isExpired
        (reapiAcEntries postCas.2) postCas.2).1 ++
      (retain (reapiPinnedApply contents
          (reapiPinnedBlobs contents transitiveOutputs
            (retain (reapiPinnedApply contents []) reapiDelete isExpired
              (reapiAcEntries postCas.2) postCas.2).2))
        reapiDelete isExpired
        (reapiCasEntries
          (retain (reapiPinnedApply contents []) reapiDelete isExpired
            (reapiAcEntries postCas.2) postCas.2).2)
        (retain (reapiPinnedApply contents []) reapiDelete isExpired
          (reapiAcEntries postCas.2) postCas.2).2).1,
    (retain (reapiPinnedApply contents
        (reapiPinnedBlobs contents transitiveOutputs
          (retain (reapiPinnedApply contents []) reapiDelete isExpired
            (reapiAcEntries postCas.2) postCas.2).2))
      reapiDelete isExpired
      (reapiCasEntries
        (retain (reapiPinnedApply contents []) reapiDelete isExpired
          (reapiAcEntries postCas.2) postCas.2).2)
      (retain (reapiPinnedApply contents []) reapiDelete isExpired
        (reapiAcEntries postCas.2) postCas.2).2).2) = ([], postCas.2)
  rw [hPhase1]
  dsimp only
  change ([] ++ (retain (reapiPinnedApply contents pinned₂) reapiDelete isExpired
      (reapiCasEntries postCas.2) postCas.2).1,
    (retain (reapiPinnedApply contents pinned₂) reapiDelete isExpired
      (reapiCasEntries postCas.2) postCas.2).2) = ([], postCas.2)
  rw [hPhase2]
  rfl

/-- Idempotency of 2-rank transitive REAPI retention instantiated directly with
`Reapi.transitiveOutputs`. -/
theorem reapi_retain_twice_transitive (contents : Contents) (age now : Nat) (side : Side)
    (added : Path → Option Nat) {tree : Node} (wellFormed : Reapi.WellFormed contents tree)
    (direct : Bytes → Reapi.ActionOutputs) (children : Bytes → List Reapi.BlobDigest) (depth : Nat) :
    reapiRetain contents age now side added
        (reapiRetain contents age now side added tree
          (fun s res => (Reapi.transitiveOutputs s direct children depth res).getD [])).2
        (fun s res => (Reapi.transitiveOutputs s direct children depth res).getD []) =
      ([], (reapiRetain contents age now side added tree
        (fun s res => (Reapi.transitiveOutputs s direct children depth res).getD [])).2) :=
  reapi_retain_twice contents age now side added wellFormed
    (fun s res => (Reapi.transitiveOutputs s direct children depth res).getD [])
    (fun _ _ _ hAgree => transitiveOutputs_stable direct children depth hAgree)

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
def reapiCommit (contents : Contents) (age now : Nat) (added : Path → Option Nat) (tree : Node)
    (transitiveOutputs : Reapi.Store → Bytes → List Reapi.BlobDigest := fun _ _ => []) :
    Option (List ReapiEntry × Node) :=
  (sideOf contents tree).map fun side =>
    let swept := reapiRetain contents age now side added tree transitiveOutputs
    (swept.1, squashTree contents side added ((reapiEntries swept.2).map ReapiEntry.path) swept.2)

/-- A corrupt `.terrane/used` aborts the REAPI retention sweep. -/
theorem reapi_corrupt_side_aborts_sweep (contents : Contents) (age now : Nat)
    (added : Path → Option Nat) {tree : Node} (corrupt : sideOf contents tree = none)
    (transitiveOutputs : Reapi.Store → Bytes → List Reapi.BlobDigest := fun _ _ => []) :
    reapiCommit contents age now added tree transitiveOutputs = none := by
  simp [reapiCommit, corrupt]

/-- The published tree is well formed. -/
theorem reapi_commit_wellFormed {contents : Contents} {age now : Nat} {added : Path → Option Nat}
    {tree : Node} {removed : List ReapiEntry} {published : Node}
    {transitiveOutputs : Reapi.Store → Bytes → List Reapi.BlobDigest}
    (wellFormed : Reapi.WellFormed contents tree)
    (committed : reapiCommit contents age now added tree transitiveOutputs = some (removed, published)) :
    Reapi.WellFormed contents published := by
  unfold reapiCommit at committed
  cases readable : sideOf contents tree with
  | none => simp [readable] at committed
  | some side =>
    simp only [readable, Option.map_some, Option.some.injEq, Prod.mk.injEq] at committed
    have swept : Reapi.WellFormed contents
        (reapiRetain contents age now side added tree transitiveOutputs).2 :=
      reapi_retain_wellFormed contents age now side added wellFormed transitiveOutputs
    rw [← committed.2]
    refine ⟨setSide_canonical swept.1 _, ?_⟩
    simp only [squashTree, setSide, side_ignored_reapi]
    exact swept.2

end Terrane.Cache.Retention
