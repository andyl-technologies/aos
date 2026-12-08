import Terrane.Cache.Retention
import Terrane.Cache.Retention.Side
import Terrane.Cache.Reapi

/-!
# Retention of the REAPI cache (2-rank sweep)

The entries of a REAPI cache are its algorithm-namespaced action results
(`ac/<alg>/<action>`) and blobs (`cas/<alg>/<hash>`). Deletion obeys a 2-rank
dependency hierarchy (`reapiRank`):

1. **Rank 0 — Action results (`ac/<alg>/<action>`)**: never referenced by
   another entry, so an expired action result is always evicted first.
2. **Rank 1 — CAS blobs (`cas/<alg>/<hash>`)**: protected against eviction
   while any surviving action result references `(alg, hash)` through `outputs`
   (`reapiBlobReferenced`, failing with `ReapiRetainError.referenced`). Because
   action results are swept at rank 0, a blob whose last referencing action
   result expired is evicted in the same run, while any blob still needed by a
   surviving action result stays, however old it is
   (`reapi_retain_keeps_referenced_blob`).

`reapiCommit` is the whole job: read the side file (failing closed with `none`
if `.terrane/used` is corrupt), run the 2-rank sweep, and publish the swept
tree with the survivors' times in the side file.

## Theorems

* `reapiEntries_ranked`: the 2-rank enumeration is in sweep order (`ac` rank 0,
  `cas` rank 1).
* `reapiRetain_lawful`, `reapi_forgets`, `reapi_complete`: the retention
  surface is lawful, meets `Terrane.Cache.Retention.Forgets`, and lists every
  entry across all supported digest algorithms.
* `reapi_retain_twice`: a second sweep removes nothing.
* `reapi_retain_keeps_referenced_blob`: retention never evicts a CAS blob while
  a surviving action result references it.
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

/-- Every entry of the tree across all supported digest algorithms in 2-rank
sweep order: action results in `ac/<alg>/` (rank 0), then blobs in `cas/<alg>/`
(rank 1). -/
def reapiEntries (tree : Node) : List ReapiEntry :=
  (Reapi.DigestAlg.all.flatMap fun alg =>
      (dirAt tree [Reapi.acDir, alg.dir]).map fun entry => .result alg entry.1) ++
    (Reapi.DigestAlg.all.flatMap fun alg =>
      (dirAt tree [Reapi.casDir, alg.dir]).map fun entry => .blob alg entry.1)

/-- The 2-rank enumeration is in sweep order (`ac` rank 0 ≤ `cas` rank 1). -/
theorem reapiEntries_ranked (tree : Node) :
    (reapiEntries tree).Pairwise fun a b => reapiRank a ≤ reapiRank b := by
  let results := Reapi.DigestAlg.all.flatMap fun alg =>
    (dirAt tree [Reapi.acDir, alg.dir]).map fun entry => ReapiEntry.result alg entry.1
  let blobs := Reapi.DigestAlg.all.flatMap fun alg =>
    (dirAt tree [Reapi.casDir, alg.dir]).map fun entry => ReapiEntry.blob alg entry.1
  have hRes : ∀ key ∈ results, reapiRank key = 0 := by
    intro key mem
    obtain ⟨alg, _, inAlg⟩ := List.mem_flatMap.mp mem
    obtain ⟨entry, _, rfl⟩ := List.mem_map.mp inAlg
    rfl
  have hBlob : ∀ key ∈ blobs, reapiRank key = 1 := by
    intro key mem
    obtain ⟨alg, _, inAlg⟩ := List.mem_flatMap.mp mem
    obtain ⟨entry, _, rfl⟩ := List.mem_map.mp inAlg
    rfl
  have pwRes : results.Pairwise (fun a b => reapiRank a ≤ reapiRank b) :=
    List.Pairwise.imp_of_mem (fun {a b} inA inB _ => by rw [hRes a inA, hRes b inB]; omega)
      (List.pairwise_of_forall (R := fun _ _ => True) fun _ _ => trivial)
  have pwBlob : blobs.Pairwise (fun a b => reapiRank a ≤ reapiRank b) :=
    List.Pairwise.imp_of_mem (fun {a b} inA inB _ => by rw [hBlob a inA, hBlob b inB]; omega)
      (List.pairwise_of_forall (R := fun _ _ => True) fun _ _ => trivial)
  refine List.pairwise_append.mpr ⟨pwRes, pwBlob, fun a inA b inB => ?_⟩
  rw [hRes a inA, hBlob b inB]
  omega

/-- Refusal reason during reference-aware REAPI retention. -/
inductive ReapiRetainError where
  /-- An underlying REAPI surface error. -/
  | base (err : Reapi.Error)
  /-- A CAS blob is still referenced by at least one live action result. -/
  | referenced
  deriving DecidableEq, Repr

/-- Whether any surviving action result in `store` references `(alg, hash)` via
`outputs`. -/
def reapiBlobReferenced (outputs : Bytes → List Reapi.BlobDigest) (store : Reapi.Store)
    (alg : Reapi.DigestAlg) (hash : Bytes) : Prop :=
  ∃ a action res, store.result a action = some res ∧
    ∃ d ∈ outputs res, d.alg = alg ∧ d.hash = hash

/-- Executable tree check for whether any readable action result under
`ac/<alg>/` in `tree` references `(alg, hash)` via `outputs`. -/
def reapiBlobReferencedTree (contents : Contents) (outputs : Bytes → List Reapi.BlobDigest)
    (tree : Node) (alg : Reapi.DigestAlg) (hash : Bytes) : Bool :=
  Reapi.DigestAlg.all.any fun a =>
    (dirAt tree [Reapi.acDir, a.dir]).any fun entry =>
      match bytesOf contents (some entry.2) with
      | some res => (outputs res).any fun d => d.alg == alg && d.hash == hash
      | none => false

/-- On a canonical tree, `reapiBlobReferencedTree` agrees with
`reapiBlobReferenced` on the projected store. -/
theorem reapiBlobReferencedTree_iff {contents : Contents} {outputs : Bytes → List Reapi.BlobDigest}
    {tree : Node} (canon : Canonical tree) (alg : Reapi.DigestAlg) (hash : Bytes) :
    reapiBlobReferencedTree contents outputs tree alg hash = true ↔
      reapiBlobReferenced outputs (Reapi.project contents tree) alg hash := by
  simp only [reapiBlobReferencedTree, reapiBlobReferenced, List.any_eq_true]
  constructor
  · rintro ⟨a, _, ⟨action, node⟩, hMem, hMatch⟩
    cases hBytes : bytesOf contents (some node) with
    | none => simp [hBytes] at hMatch
    | some res =>
      simp only [hBytes, List.any_eq_true, Bool.and_eq_true, beq_iff_eq] at hMatch
      have root := canonical_dirAt canon [Reapi.acDir, a.dir]
      have hFind : Tree.find action (dirAt tree [Reapi.acDir, a.dir]) = some node :=
        Tree.find_of_mem root.sorted hMem
      have hLoc := find_dirAt tree [Reapi.acDir, a.dir] action
      simp only [List.cons_append, List.nil_append] at hLoc
      have hRes : (Reapi.project contents tree).result a action = some res := by
        simp only [Reapi.project, fileAt, ← hLoc, hFind]
        exact hBytes
      exact ⟨a, action, res, hRes, hMatch⟩
  · rintro ⟨a, action, res, hRes, hOut⟩
    have hLoc := find_dirAt tree [Reapi.acDir, a.dir] action
    simp only [List.cons_append, List.nil_append] at hLoc
    simp only [Reapi.project, fileAt, ← hLoc] at hRes
    cases hFind : Tree.find action (dirAt tree [Reapi.acDir, a.dir]) with
    | none => simp [hFind, bytesOf] at hRes
    | some node =>
      rw [hFind] at hRes
      refine ⟨a, Reapi.DigestAlg.mem_all a, (action, node), Tree.mem_of_find hFind, ?_⟩
      simp only [hRes, List.any_eq_true, Bool.and_eq_true, beq_iff_eq]
      exact hOut

/-- Reference-aware REAPI store transition used by retention: refuses to evict
any CAS blob still referenced by a live action result. -/
noncomputable def reapiRetainStep (outputs : Bytes → List Reapi.BlobDigest) (op : Reapi.Op)
    (store : Reapi.Store) : Except ReapiRetainError Reapi.Store :=
  match op with
  | .evictBlob alg hash =>
    match store.blob alg hash with
    | none => .error (.base .notFound)
    | some _ =>
      open Classical in
      if reapiBlobReferenced outputs store alg hash then .error .referenced
      else .ok { store with blob := fun a h => if a = alg ∧ h = hash then none else store.blob a h }
  | _ => (Reapi.step op store).mapError .base

/-- Executable reference-aware REAPI tree transition used by retention. -/
def reapiRetainApply (contents : Contents) (outputs : Bytes → List Reapi.BlobDigest)
    (op : Reapi.Op) (tree : Node) : Except ReapiRetainError Node :=
  match op with
  | .evictBlob alg hash =>
    match fileAt contents tree [Reapi.casDir, alg.dir, hash] with
    | none => .error (.base .notFound)
    | some _ =>
      if reapiBlobReferencedTree contents outputs tree alg hash then .error .referenced
      else .ok (Reapi.dropAlgEntry tree Reapi.casDir alg hash)
  | _ => (Reapi.apply contents op tree).mapError .base

/-- Reference-aware REAPI retention surface. -/
noncomputable def reapiRetainSurface (contents : Contents) (outputs : Bytes → List Reapi.BlobDigest) :
    Surface Reapi.Store Reapi.Op ReapiRetainError where
  project := Reapi.project contents
  apply := reapiRetainApply contents outputs
  WellFormed := Reapi.WellFormed contents
  step := reapiRetainStep outputs

/-- The reference-aware REAPI retention surface is lawful. -/
theorem reapiRetain_lawful (contents : Contents) (outputs : Bytes → List Reapi.BlobDigest) :
    Surface.Lawful (reapiRetainSurface contents outputs) where
  preserves := by
    intro op tree tree' wf applied
    cases op with
    | evictBlob alg hash =>
      simp only [reapiRetainSurface, reapiRetainApply] at applied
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
      simp only [reapiRetainSurface, reapiRetainApply] at applied
      cases hBase : Reapi.apply contents (.writeBlob d b) tree with
      | error e => simp [hBase, Except.mapError] at applied
      | ok t' =>
        simp only [hBase, Except.mapError, Except.ok.injEq] at applied
        subst applied
        exact (Reapi.lawful contents).preserves (.writeBlob d b) tree t' wf hBase
    | updateActionResult a r =>
      simp only [reapiRetainSurface, reapiRetainApply] at applied
      cases hBase : Reapi.apply contents (.updateActionResult a r) tree with
      | error e => simp [hBase, Except.mapError] at applied
      | ok t' =>
        simp only [hBase, Except.mapError, Except.ok.injEq] at applied
        subst applied
        exact (Reapi.lawful contents).preserves (.updateActionResult a r) tree t' wf hBase
    | evictResult a act =>
      simp only [reapiRetainSurface, reapiRetainApply] at applied
      cases hBase : Reapi.apply contents (.evictResult a act) tree with
      | error e => simp [hBase, Except.mapError] at applied
      | ok t' =>
        simp only [hBase, Except.mapError, Except.ok.injEq] at applied
        subst applied
        exact (Reapi.lawful contents).preserves (.evictResult a act) tree t' wf hBase
  simulates := by
    intro op tree wf
    have apart : Reapi.acDir ≠ Reapi.casDir := by decide
    cases op with
    | evictBlob alg hash =>
      simp only [reapiRetainSurface, reapiRetainApply, reapiRetainStep]
      have hBlobEq : (Reapi.project contents tree).blob alg hash =
          fileAt contents tree [Reapi.casDir, alg.dir, hash] := rfl
      rw [hBlobEq]
      cases hFile : fileAt contents tree [Reapi.casDir, alg.dir, hash] with
      | none => rfl
      | some bytes =>
        have hRefIff := reapiBlobReferencedTree_iff (contents := contents) (outputs := outputs)
          wf.1 alg hash
        by_cases hRef : reapiBlobReferenced outputs (Reapi.project contents tree) alg hash
        · have hTreeTrue : reapiBlobReferencedTree contents outputs tree alg hash = true :=
            hRefIff.mpr hRef
          simp only [hTreeTrue, ↓reduceIte, hRef]
          rfl
        · have hTreeFalse : reapiBlobReferencedTree contents outputs tree alg hash = false :=
            Bool.eq_false_iff.mpr fun ht => hRef (hRefIff.mp ht)
          simp only [hTreeFalse, Bool.false_eq_true, ↓reduceIte, hRef, Except.map]
          congr 1
          simp [Reapi.project, Reapi.fileAt_dropAlgEntry, apart]
    | writeBlob d b =>
      have hSim := Reapi.simulates contents (.writeBlob d b) tree
      simp only [reapiRetainSurface, reapiRetainApply, reapiRetainStep]
      cases hA : Reapi.apply contents (.writeBlob d b) tree <;>
        cases hS : Reapi.step (.writeBlob d b) (Reapi.project contents tree) <;>
        simp_all [Except.map, Except.mapError]
    | updateActionResult a r =>
      have hSim := Reapi.simulates contents (.updateActionResult a r) tree
      simp only [reapiRetainSurface, reapiRetainApply, reapiRetainStep]
      cases hA : Reapi.apply contents (.updateActionResult a r) tree <;>
        cases hS : Reapi.step (.updateActionResult a r) (Reapi.project contents tree) <;>
        simp_all [Except.map, Except.mapError]
    | evictResult a act =>
      have hSim := Reapi.simulates contents (.evictResult a act) tree
      simp only [reapiRetainSurface, reapiRetainApply, reapiRetainStep]
      cases hA : Reapi.apply contents (.evictResult a act) tree <;>
        cases hS : Reapi.step (.evictResult a act) (Reapi.project contents tree) <;>
        simp_all [Except.map, Except.mapError]

/-- The REAPI cache's deletes meet retention's conditions under the 2-rank
order: action results (rank 0) are evicted freely, and CAS blobs (rank 1) are
pinned while any live action result references them. -/
theorem reapi_forgets (contents : Contents) (outputs : Bytes → List Reapi.BlobDigest) :
    Forgets (reapiRetainSurface contents outputs) reapiDelete reapiHolds reapiRank where
  inv_step := fun _ _ _ _ _ => trivial
  frame := by
    intro key other seen seen' _ stepped differ
    cases key with
    | blob alg hash =>
      simp only [reapiRetainSurface, reapiDelete, reapiRetainStep] at stepped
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
      simp only [reapiRetainSurface, reapiDelete, reapiRetainStep, Reapi.step] at stepped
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
      simp only [reapiRetainSurface, reapiDelete, reapiRetainStep] at stepped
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
      simp only [reapiRetainSurface, reapiDelete, reapiRetainStep, Reapi.step] at stepped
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
      exact ⟨.base .notFound, by simp [reapiRetainSurface, reapiDelete, reapiRetainStep, missing]⟩
    | result alg action =>
      simp only [reapiHolds, Option.isSome_eq_false_iff, Option.isNone_iff_eq_none] at missing
      exact ⟨.base .notFound, by simp [reapiRetainSurface, reapiDelete, reapiRetainStep, Reapi.step, missing, Except.mapError]⟩
  pinned := by
    intro key later seen seen' error _ refusal held stepped order
    cases key with
    | result alg action =>
      simp only [reapiRetainSurface, reapiDelete, reapiRetainStep, Reapi.step] at refusal
      cases hR : seen.result alg action with
      | none => simp [reapiHolds, hR] at held
      | some _ => simp [hR, Except.mapError] at refusal
    | blob alg hash =>
      simp only [reapiRetainSurface, reapiDelete, reapiRetainStep] at refusal
      cases hB : seen.blob alg hash with
      | none => simp [reapiHolds, hB] at held
      | some bytes =>
        rw [hB] at refusal
        simp only at refusal
        split at refusal
        · next hRef =>
          cases later with
          | result _ _ =>
            simp [reapiRank] at order
          | blob a' h' =>
            simp only [reapiRetainSurface, reapiDelete, reapiRetainStep] at stepped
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
                  simp only [reapiRetainSurface, reapiDelete, reapiRetainStep]
                  simp [hSame]
                · refine ⟨.referenced, ?_⟩
                  have hRef' : reapiBlobReferenced outputs
                      { seen with blob := fun a h => if a = a' ∧ h = h' then none else seen.blob a h }
                      alg hash := hRef
                  simp only [reapiRetainSurface, reapiDelete, reapiRetainStep]
                  simp [hSame, hB, hRef']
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

/-- 2-rank retention of a REAPI cache: sweeps expired action results (rank 0)
first, then expired CAS blobs (rank 1) that are no longer referenced by any
surviving action result according to `outputs`. -/
def reapiRetain (contents : Contents) (age now : Nat) (side : Side) (added : Path → Option Nat)
    (tree : Node) (outputs : Bytes → List Reapi.BlobDigest := fun _ => []) :
    List ReapiEntry × Node :=
  retain (reapiRetainApply contents outputs) reapiDelete
    (fun key => expired age now side added key.path) (reapiEntries tree) tree

/-- A second retention of a REAPI cache removes nothing. -/
theorem reapi_retain_twice (contents : Contents) (age now : Nat) (side : Side)
    (added : Path → Option Nat) {tree : Node} (wellFormed : Reapi.WellFormed contents tree)
    (outputs : Bytes → List Reapi.BlobDigest := fun _ => []) :
    reapiRetain contents age now side added
        (reapiRetain contents age now side added tree outputs).2 outputs =
      ([], (reapiRetain contents age now side added tree outputs).2) :=
  retain_twice (reapiRetain_lawful contents outputs) (reapi_forgets contents outputs) _
    wellFormed trivial (reapiEntries_ranked tree) (reapi_complete contents tree) _

/-- **Referenced CAS Blobs Survive REAPI Retention:**
If a CAS blob `(alg, hash)` is present and a non-expired action result at
`(resAlg, action)` references `(alg, hash)` via `outputs`, then `reapiRetain`
keeps the blob (even if the blob's own timestamp is expired!). -/
theorem reapi_retain_keeps_referenced_blob (contents : Contents) (age now : Nat) (side : Side)
    (added : Path → Option Nat) {tree : Node} (wellFormed : Reapi.WellFormed contents tree)
    (outputs : Bytes → List Reapi.BlobDigest)
    {resAlg alg : Reapi.DigestAlg} {action result hash bytes : Bytes} {d : Reapi.BlobDigest}
    (hResPresent : (Reapi.project contents tree).result resAlg action = some result)
    (hResYoung : expired age now side added (ReapiEntry.result resAlg action).path = false)
    (hRef : d ∈ outputs result) (hAlg : d.alg = alg) (hHash : d.hash = hash)
    (hBlobPresent : (Reapi.project contents tree).blob alg hash = some bytes) :
    (Reapi.project contents (reapiRetain contents age now side added tree outputs).2).blob alg hash =
      some bytes := by
  have hStep : ∀ (entries : List ReapiEntry) (t : Node),
      Reapi.WellFormed contents t →
      (∀ e ∈ entries, expired age now side added e.path = true) →
      (Reapi.project contents t).result resAlg action = some result ∧
        (Reapi.project contents t).blob alg hash = some bytes →
      (Reapi.project contents (sweep (reapiRetainApply contents outputs) reapiDelete entries t).2).result
          resAlg action = some result ∧
        (Reapi.project contents (sweep (reapiRetainApply contents outputs) reapiDelete entries t).2).blob
          alg hash = some bytes := by
    intro entries
    induction entries with
    | nil => intro t _ _ keep; exact keep
    | cons entry rest ih =>
      intro t wf hExp keep
      simp only [sweep]
      cases hApp : reapiRetainApply contents outputs (reapiDelete entry) t with
      | error _ =>
        exact ih t wf (fun e he => hExp e (List.mem_cons_of_mem _ he)) keep
      | ok t' =>
        have wf' := (reapiRetain_lawful contents outputs).preserves _ _ _ wf hApp
        have hSim := (reapiRetain_lawful contents outputs).simulates (reapiDelete entry) t wf
        simp only [reapiRetainSurface] at hSim
        rw [hApp] at hSim
        have stepped : reapiRetainStep outputs (reapiDelete entry) (Reapi.project contents t) =
            .ok (Reapi.project contents t') := hSim.symm
        have keep' : (Reapi.project contents t').result resAlg action = some result ∧
            (Reapi.project contents t').blob alg hash = some bytes := by
          cases entry with
          | result a act =>
            simp only [reapiDelete, reapiRetainStep, Reapi.step] at stepped
            cases hR : (Reapi.project contents t).result a act with
            | none => simp [hR, Except.mapError] at stepped
            | some _ =>
              simp only [hR, Except.mapError, Except.ok.injEq] at stepped
              rw [← stepped]
              refine ⟨?_, keep.2⟩
              by_cases hSame : resAlg = a ∧ action = act
              · obtain ⟨rfl, rfl⟩ := hSame
                have hTrue := hExp (.result resAlg action) List.mem_cons_self
                rw [hResYoung] at hTrue
                cases hTrue
              · simp [hSame, keep.1]
          | blob a h =>
            simp only [reapiDelete, reapiRetainStep] at stepped
            cases hB : (Reapi.project contents t).blob a h with
            | none => simp [hB] at stepped
            | some _ =>
              rw [hB] at stepped
              simp only at stepped
              split at stepped
              · cases stepped
              · next hNotRef =>
                have hEq := Except.ok.inj stepped
                rw [← hEq]
                refine ⟨keep.1, ?_⟩
                by_cases hSame : alg = a ∧ hash = h
                · obtain ⟨rfl, rfl⟩ := hSame
                  exact absurd ⟨resAlg, action, result, keep.1, d, hRef, hAlg, hHash⟩ hNotRef
                · simp [hSame, keep.2]
        exact ih t' wf' (fun e he => hExp e (List.mem_cons_of_mem _ he)) keep'
  exact (hStep ((reapiEntries tree).filter fun key => expired age now side added key.path) tree
    wellFormed (fun e he => (List.mem_filter.mp he).2) ⟨hResPresent, hBlobPresent⟩).2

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
    (outputs : Bytes → List Reapi.BlobDigest := fun _ => []) :
    Option (List ReapiEntry × Node) :=
  (sideOf contents tree).map fun side =>
    let swept := reapiRetain contents age now side added tree outputs
    (swept.1, squashTree contents side added ((reapiEntries swept.2).map ReapiEntry.path) swept.2)

/-- A corrupt `.terrane/used` aborts the REAPI retention sweep. -/
theorem reapi_corrupt_side_aborts_sweep (contents : Contents) (age now : Nat)
    (added : Path → Option Nat) {tree : Node} (corrupt : sideOf contents tree = none)
    (outputs : Bytes → List Reapi.BlobDigest := fun _ => []) :
    reapiCommit contents age now added tree outputs = none := by
  simp [reapiCommit, corrupt]

/-- The published tree is well formed. -/
theorem reapi_commit_wellFormed {contents : Contents} {age now : Nat} {added : Path → Option Nat}
    {tree : Node} {removed : List ReapiEntry} {published : Node}
    {outputs : Bytes → List Reapi.BlobDigest}
    (wellFormed : Reapi.WellFormed contents tree)
    (committed : reapiCommit contents age now added tree outputs = some (removed, published)) :
    Reapi.WellFormed contents published := by
  unfold reapiCommit at committed
  cases readable : sideOf contents tree with
  | none => simp [readable] at committed
  | some side =>
    simp only [readable, Option.map_some, Option.some.injEq, Prod.mk.injEq] at committed
    have swept : Reapi.WellFormed contents (reapiRetain contents age now side added tree outputs).2 :=
      retain_wellFormed (reapiRetain_lawful contents outputs) reapiDelete _ _ wellFormed
    rw [← committed.2]
    refine ⟨setSide_canonical swept.1 _, ?_⟩
    simp only [squashTree, setSide, side_ignored_reapi]
    exact swept.2

end Terrane.Cache.Retention
