import Terrane.Cache.Retention
import Terrane.Cache.Retention.Side
import Terrane.Cache.Oci.Invariant

/-!
# Retention of the OCI registry (3-rank sweep)

The entries of a registry that age are its image indexes, its child/leaf
manifests, and its blobs. Tags, media types, subjects, and reference lists
have no age of their own: they go with their manifest.

Deletion obeys a 3-rank dependency hierarchy (`ociRank`):

1. **Rank 0 — Image indexes** (manifests with non-empty `manifestRefs`): never
   referenced by another manifest, so an expired index is always deleted first.
2. **Rank 1 — Leaf / child manifests** (manifests with empty `manifestRefs`):
   refused by `Op.deleteManifest` while any live parent index in the same
   repository references them (`manifestReferenced`). Because indexes are swept
   at rank 0, a child manifest whose last parent index expired is deleted in
   the same run, while a child manifest referenced by a surviving index stays,
   however old it is (`oci_retain_keeps_referenced_manifest`).
3. **Rank 2 — Blobs**: refused by `Op.deleteBlob` while any surviving manifest
   references them. Because indexes and manifests are swept at ranks 0 and 1,
   a blob whose last referencing manifest expired goes in the same run, while
   any blob needed by a surviving manifest or surviving index's child manifest
   stays (`oci_retain_keeps_referenced_blob`).

`ociCommit` is the whole job: read `.terrane/used` (failing closed with `none`
when corrupt), run the 3-rank sweep, and publish the swept tree with the
survivors' times in the side file.

## Theorems

* `ociEntries_ranked`: the 3-rank enumeration is in sweep order (0 ≤ 1 ≤ 2).
* `oci_forgets`, `oci_complete`: the registry meets the conditions of
  `Terrane.Cache.Retention` under `Matches isIndex`, and the enumeration lists
  every entry.
* `oci_retain_twice`, `oci_retain_wellFormed`: a second sweep removes nothing,
  and the swept tree is well formed.
* `oci_retain_keeps_referenced_manifest`, `oci_retain_keeps_referenced_blob`:
  retention never evicts a child manifest or blob while a live parent index
  still references it.
* `side_ignored_oci`: the side file is nothing a registry client sees.
* `oci_commit_wellFormed`, `oci_corrupt_side_aborts_sweep`: the published tree
  is well formed, and a corrupt `.terrane/used` aborts the sweep (`none`).
-/

namespace Terrane.Cache.Retention

open Terrane.Tree (Canonical)

/-- An entry of the registry that ages. Tags, media types, subjects, and
reference lists go with their manifest. -/
inductive OciEntry where
  /-- The manifest (index or leaf) `repos/<repo>/manifests/<digest>`. -/
  | manifest (repo digest : Bytes)
  /-- The blob `blobs/sha256/<hash>`. -/
  | blob (hash : Bytes)
  deriving DecidableEq, Repr

/-- The entry's path in the tree. -/
def OciEntry.path : OciEntry → Path
  | .manifest repo digest => [Oci.reposDir, repo, Oci.manifestsDir, digest]
  | .blob hash => [Oci.blobsDir, Oci.sha256Dir, hash]

/-- The write that deletes an entry. -/
def ociDelete : OciEntry → Oci.Op
  | .manifest repo digest => .deleteManifest repo digest
  | .blob hash => .deleteBlob hash

/-- Whether a client sees the entry. -/
def ociHolds (registry : Oci.Registry) : OciEntry → Bool
  | .manifest repo digest => (registry.manifest repo digest).isSome
  | .blob hash => (registry.blob hash).isSome

/-- Whether a manifest in `tree` is an image index (has non-empty
`manifestRefs`). -/
def isIndexOf (contents : Contents) (tree : Node) (repo digest : Bytes) : Bool :=
  !((Oci.project contents tree).manifestRefs repo digest).isEmpty

/-- 3-rank sweep order: image indexes (rank 0) → leaf/child manifests
(rank 1) → blobs (rank 2). -/
def ociRank (isIndex : Bytes → Bytes → Bool) : OciEntry → Nat
  | .manifest repo digest => if isIndex repo digest then 0 else 1
  | .blob _ => 2

/-- Sweep invariant: the registry is sound and every present manifest's index
classification agrees with `isIndex`. -/
def Matches (isIndex : Bytes → Bytes → Bool) (registry : Oci.Registry) : Prop :=
  Oci.Sound registry ∧
    ∀ repo digest, (registry.manifest repo digest).isSome = true →
      isIndex repo digest = !(registry.manifestRefs repo digest).isEmpty

/-- The initial tree satisfies `Matches (isIndexOf contents tree)`. -/
theorem matches_init {contents : Contents} {tree : Node} (wf : Oci.WellFormed contents tree) :
    Matches (isIndexOf contents tree) (Oci.project contents tree) :=
  ⟨wf.2, fun _ _ _ => rfl⟩

/-- Every entry of the tree in 3-rank sweep order: image indexes (rank 0),
then leaf/child manifests (rank 1), then blobs (rank 2). -/
def ociEntries (contents : Contents) (tree : Node) : List OciEntry :=
  let repos := dirAt tree [Oci.reposDir]
  let indexes := repos.flatMap fun repo =>
    ((dirAt repo.2 [Oci.manifestsDir]).filter fun entry =>
        isIndexOf contents tree repo.1 entry.1).map fun entry => .manifest repo.1 entry.1
  let manifests := repos.flatMap fun repo =>
    ((dirAt repo.2 [Oci.manifestsDir]).filter fun entry =>
        !isIndexOf contents tree repo.1 entry.1).map fun entry => .manifest repo.1 entry.1
  let blobs := (Oci.blobEntries tree).map fun entry => .blob entry.1
  indexes ++ manifests ++ blobs

/-- The 3-rank enumeration is in sweep order (0 ≤ 1 ≤ 2). -/
theorem ociEntries_ranked (contents : Contents) (tree : Node) :
    (ociEntries contents tree).Pairwise fun a b =>
      ociRank (isIndexOf contents tree) a ≤ ociRank (isIndexOf contents tree) b := by
  let isIdx := isIndexOf contents tree
  let indexes := (dirAt tree [Oci.reposDir]).flatMap fun repo =>
    ((dirAt repo.2 [Oci.manifestsDir]).filter fun entry =>
        isIdx repo.1 entry.1).map fun entry => OciEntry.manifest repo.1 entry.1
  let manifests := (dirAt tree [Oci.reposDir]).flatMap fun repo =>
    ((dirAt repo.2 [Oci.manifestsDir]).filter fun entry =>
        !isIdx repo.1 entry.1).map fun entry => OciEntry.manifest repo.1 entry.1
  let blobs := (Oci.blobEntries tree).map fun entry => OciEntry.blob entry.1
  have hIdx : ∀ key ∈ indexes, ociRank isIdx key = 0 := by
    intro key mem
    obtain ⟨repo, _, inRepo⟩ := List.mem_flatMap.mp mem
    obtain ⟨entry, inFilt, rfl⟩ := List.mem_map.mp inRepo
    have flag := (List.mem_filter.mp inFilt).2
    simp [ociRank, flag]
  have hMan : ∀ key ∈ manifests, ociRank isIdx key = 1 := by
    intro key mem
    obtain ⟨repo, _, inRepo⟩ := List.mem_flatMap.mp mem
    obtain ⟨entry, inFilt, rfl⟩ := List.mem_map.mp inRepo
    have flag : isIdx repo.1 entry.1 = false := by
      simpa using (List.mem_filter.mp inFilt).2
    simp [ociRank, flag]
  have hBlob : ∀ key ∈ blobs, ociRank isIdx key = 2 := by
    intro key mem
    obtain ⟨entry, _, rfl⟩ := List.mem_map.mp mem
    rfl
  have pwIdx : indexes.Pairwise (fun a b => ociRank isIdx a ≤ ociRank isIdx b) :=
    List.Pairwise.imp_of_mem (fun {a b} inA inB _ => by rw [hIdx a inA, hIdx b inB]; omega)
      (List.pairwise_of_forall (R := fun _ _ => True) fun _ _ => trivial)
  have pwMan : manifests.Pairwise (fun a b => ociRank isIdx a ≤ ociRank isIdx b) :=
    List.Pairwise.imp_of_mem (fun {a b} inA inB _ => by rw [hMan a inA, hMan b inB]; omega)
      (List.pairwise_of_forall (R := fun _ _ => True) fun _ _ => trivial)
  have pwBlob : blobs.Pairwise (fun a b => ociRank isIdx a ≤ ociRank isIdx b) :=
    List.Pairwise.imp_of_mem (fun {a b} inA inB _ => by rw [hBlob a inA, hBlob b inB]; omega)
      (List.pairwise_of_forall (R := fun _ _ => True) fun _ _ => trivial)
  have pwIdxMan : (indexes ++ manifests).Pairwise (fun a b => ociRank isIdx a ≤ ociRank isIdx b) :=
    List.pairwise_append.mpr ⟨pwIdx, pwMan, fun a inA b inB => by rw [hIdx a inA, hMan b inB]; omega⟩
  refine List.pairwise_append.mpr ⟨pwIdxMan, pwBlob, fun a inA b inB => ?_⟩
  rw [hBlob b inB]
  rcases List.mem_append.mp inA with inIdx | inMan
  · rw [hIdx a inIdx]; omega
  · rw [hMan a inMan]; omega

/-- The registry's deletes meet retention's conditions under the 3-rank order:
a child manifest is pinned while a rank-0 index references it, and a blob is
pinned while any manifest references it. -/
theorem oci_forgets (contents : Contents) (isIndex : Bytes → Bytes → Bool) :
    Forgets (Oci.surface contents) ociDelete ociHolds (ociRank isIndex) (Matches isIndex) where
  inv_step := by
    intro key seen seen' inv stepped
    have sound' := Oci.step_sound inv.1 stepped
    refine ⟨sound', fun r d present => ?_⟩
    cases key with
    | manifest repo digest =>
      simp only [Oci.surface, ociDelete, Oci.step] at stepped
      split at stepped
      · split at stepped
        · split at stepped
          · split at stepped
            · cases stepped
            · cases stepped
              simp only at present ⊢
              by_cases same : r = repo ∧ d = digest
              · simp [same] at present
              · simp only [same, ↓reduceIte] at present ⊢
                exact inv.2 r d present
          · cases stepped
        · cases stepped
      · cases stepped
    | blob hash =>
      simp only [Oci.surface, ociDelete, Oci.step] at stepped
      split at stepped
      · split at stepped
        · cases stepped
        · cases stepped
          exact inv.2 r d present
      · cases stepped
  frame := by
    intro key other seen seen' _ stepped differ
    cases key with
    | manifest repo digest =>
      simp only [Oci.surface, ociDelete, Oci.step] at stepped
      split at stepped
      · split at stepped
        · split at stepped
          · split at stepped
            · cases stepped
            · cases stepped
              cases other with
              | manifest r d =>
                have apart : ¬ (r = repo ∧ d = digest) := fun same => differ (by rw [same.1, same.2])
                simp [ociHolds, apart]
              | blob hash => rfl
          · cases stepped
        · cases stepped
      · cases stepped
    | blob hash =>
      simp only [Oci.surface, ociDelete, Oci.step] at stepped
      split at stepped
      · split at stepped
        · cases stepped
        · cases stepped
          cases other with
          | manifest r d => rfl
          | blob other =>
            have apart : other ≠ hash := fun same => differ (by rw [same])
            simp [ociHolds, assign, apart]
      · cases stepped
  gone := by
    intro key seen seen' _ stepped
    cases key with
    | manifest repo digest =>
      simp only [Oci.surface, ociDelete, Oci.step] at stepped
      split at stepped
      · split at stepped
        · split at stepped
          · split at stepped
            · cases stepped
            · cases stepped
              simp [ociHolds]
          · cases stepped
        · cases stepped
      · cases stepped
    | blob hash =>
      simp only [Oci.surface, ociDelete, Oci.step] at stepped
      split at stepped
      · split at stepped
        · cases stepped
        · cases stepped
          simp [ociHolds, assign]
      · cases stepped
  absent := by
    intro key seen _ missing
    cases key with
    | manifest repo digest =>
      simp only [ociHolds, Option.isSome_eq_false_iff, Option.isNone_iff_eq_none] at missing
      by_cases valid : validName repo = true
      · by_cases parsed : (Oci.parseDigest digest).isSome = true
        · exact ⟨.manifestUnknown, by simp [Oci.surface, ociDelete, Oci.step, valid, parsed, missing]⟩
        · exact ⟨.digestInvalid, by simp [Oci.surface, ociDelete, Oci.step, valid, parsed]⟩
      · exact ⟨.nameInvalid, by simp [Oci.surface, ociDelete, Oci.step, valid]⟩
    | blob hash =>
      simp only [ociHolds, Option.isSome_eq_false_iff, Option.isNone_iff_eq_none] at missing
      exact ⟨.blobUnknown, by simp [Oci.surface, ociDelete, Oci.step, missing]⟩
  pinned := by
    intro key later seen seen' error inv refusal held stepped ordered
    cases key with
    | manifest repo digest =>
      simp only [Oci.surface, ociDelete, Oci.step] at refusal ⊢
      split at refusal
      · next validR =>
        split at refusal
        · next parsedD =>
          simp only [ociHolds] at held
          split at refusal
          · split at refusal
            · next pinnedEx =>
              obtain ⟨parent, inParent⟩ := pinnedEx
              have parentPresent : (seen.manifest repo parent).isSome = true := by
                cases hP : seen.manifest repo parent with
                | some _ => rfl
                | none =>
                  have empty := inv.1.manifestRefsExist repo parent (by simp [hP])
                  rw [empty] at inParent
                  cases inParent
              have childLeaf : (seen.manifestRefs repo digest).isEmpty = true :=
                (inv.1.manifestComplete repo parent digest parentPresent inParent).2
              have keyRank : ociRank isIndex (.manifest repo digest) = 1 := by
                have cls := inv.2 repo digest held
                simp [ociRank, cls, childLeaf]
              have parentNonEmpty : (seen.manifestRefs repo parent).isEmpty = false := by
                cases hL : seen.manifestRefs repo parent with
                | nil => rw [hL] at inParent; cases inParent
                | cons _ _ => rfl
              have parentRank : ociRank isIndex (.manifest repo parent) = 0 := by
                have cls := inv.2 repo parent parentPresent
                simp [ociRank, cls, parentNonEmpty]
              cases later with
              | manifest r d =>
                have notParent : ¬ (repo = r ∧ parent = d) := fun same => by
                  obtain ⟨rfl, rfl⟩ := same
                  rw [keyRank, parentRank] at ordered
                  omega
                simp only [Oci.surface, ociDelete, Oci.step] at stepped
                split at stepped
                · split at stepped
                  · split at stepped
                    · split at stepped
                      · cases stepped
                      · cases stepped
                        simp only [validR, parsedD, ↓reduceIte]
                        by_cases selfSame : repo = r ∧ digest = d
                        · exact ⟨.manifestUnknown, by simp [selfSame]⟩
                        · simp only [selfSame, ↓reduceIte]
                          cases hM : seen.manifest repo digest with
                          | none => exact ⟨.manifestUnknown, rfl⟩
                          | some _ =>
                            have stillPinned : ∃ p, digest ∈ (if repo = r ∧ p = d then [] else seen.manifestRefs repo p) :=
                              ⟨parent, by simp [notParent, inParent]⟩
                            exact ⟨.denied, by simp only [stillPinned, ↓reduceIte]⟩
                    · cases stepped
                  · cases stepped
                · cases stepped
              | blob hash =>
                simp only [Oci.surface, ociDelete, Oci.step] at stepped
                split at stepped
                · split at stepped
                  · cases stepped
                  · cases stepped
                    simp only [validR, parsedD, ↓reduceIte]
                    cases hM : seen.manifest repo digest with
                    | none => exact ⟨.manifestUnknown, rfl⟩
                    | some _ =>
                      have stillPinned : ∃ p, digest ∈ seen.manifestRefs repo p := ⟨parent, inParent⟩
                      exact ⟨.denied, by simp [stillPinned]⟩
                · cases stepped
            · cases refusal
          · next missing => simp [missing] at held
        · next badD => exact ⟨.digestInvalid, by simp [validR, badD]⟩
      · next invalid => exact ⟨.nameInvalid, by simp [invalid]⟩
    | blob hash =>
      cases later with
      | manifest r d =>
        cases h : isIndex r d <;> simp [ociRank, h] at ordered
      | blob other =>
        simp only [Oci.surface, ociDelete, Oci.step] at refusal stepped ⊢
        split at stepped
        · split at stepped
          · cases stepped
          · cases stepped
            split at refusal
            · split at refusal
              · next referenced =>
                simp only [assign]
                split
                · exact ⟨.denied, by simp [referenced]⟩
                · exact ⟨.blobUnknown, rfl⟩
              · cases refusal
            · next missing => simp [ociHolds, missing] at held
        · cases stepped

/-- The enumeration lists every entry a client sees. -/
theorem oci_complete (contents : Contents) (tree : Node) (key : OciEntry)
    (held : ociHolds (Oci.project contents tree) key = true) : key ∈ ociEntries contents tree := by
  cases key with
  | manifest repo digest =>
    simp only [ociHolds, Oci.project, fileAt] at held
    have below := lookup_below tree [Oci.reposDir] repo [Oci.manifestsDir, digest]
    simp only [List.cons_append, List.nil_append] at below
    rw [below] at held
    cases atRepo : Tree.find repo (dirAt tree [Oci.reposDir]) with
    | none => simp [atRepo, bytesOf] at held
    | some repoNode =>
      have inner : Tree.lookup repoNode [Oci.manifestsDir, digest] =
          Tree.find digest (dirAt repoNode [Oci.manifestsDir]) :=
        (find_dirAt repoNode [Oci.manifestsDir] digest).symm
      rw [atRepo, Option.bind_some, inner] at held
      cases entry : Tree.find digest (dirAt repoNode [Oci.manifestsDir]) with
      | none => simp [entry, bytesOf] at held
      | some node =>
        cases hIdx : isIndexOf contents tree repo digest with
        | true =>
          refine List.mem_append_left _ (List.mem_append_left _ ?_)
          refine List.mem_flatMap.mpr ⟨(repo, repoNode), Tree.mem_of_find atRepo, ?_⟩
          refine List.mem_map.mpr ⟨(digest, node), ?_, rfl⟩
          exact List.mem_filter.mpr ⟨Tree.mem_of_find entry, hIdx⟩
        | false =>
          refine List.mem_append_left _ (List.mem_append_right _ ?_)
          refine List.mem_flatMap.mpr ⟨(repo, repoNode), Tree.mem_of_find atRepo, ?_⟩
          refine List.mem_map.mpr ⟨(digest, node), ?_, rfl⟩
          exact List.mem_filter.mpr ⟨Tree.mem_of_find entry, by simp [hIdx]⟩
  | blob hash =>
    simp only [ociHolds, Oci.blob_eq] at held
    cases entry : Tree.find hash (Oci.blobEntries tree) with
    | none => simp [entry, bytesOf] at held
    | some node =>
      exact List.mem_append_right _ (List.mem_map.mpr ⟨(hash, node), Tree.mem_of_find entry, rfl⟩)

/-- 3-rank retention of a registry: indexes (0) → leaf/child manifests (1) →
blobs (2). -/
def ociRetain (contents : Contents) (age now : Nat) (side : Side) (added : Path → Option Nat)
    (tree : Node) : List OciEntry × Node :=
  retain (Oci.apply contents) ociDelete (fun key => expired age now side added key.path)
    (ociEntries contents tree) tree

/-- A second retention of a registry removes nothing: a child manifest or blob
kept because a surviving parent index or manifest references it is kept again. -/
theorem oci_retain_twice (contents : Contents) (age now : Nat) (side : Side)
    (added : Path → Option Nat) {tree : Node} (wellFormed : Oci.WellFormed contents tree) :
    ociRetain contents age now side added (ociRetain contents age now side added tree).2 =
      ([], (ociRetain contents age now side added tree).2) :=
  retain_twice (Oci.lawful contents) (oci_forgets contents (isIndexOf contents tree)) _
    wellFormed (matches_init wellFormed) (ociEntries_ranked contents tree)
    (oci_complete contents tree) _

/-- Retention of a registry keeps it well formed: every tag still names a
manifest, every live index's child manifests are still present, and every
manifest's blobs are still present. -/
theorem oci_retain_wellFormed (contents : Contents) (age now : Nat) (side : Side)
    (added : Path → Option Nat) {tree : Node} (wellFormed : Oci.WellFormed contents tree) :
    Oci.WellFormed contents (ociRetain contents age now side added tree).2 :=
  retain_wellFormed (Oci.lawful contents) ociDelete _ _ wellFormed

/-- Retention never evicts a child manifest while a live parent index still
references it. -/
theorem oci_retain_keeps_referenced_manifest (contents : Contents) (age now : Nat) (side : Side)
    (added : Path → Option Nat) {tree : Node} (wellFormed : Oci.WellFormed contents tree)
    {repo indexDigest childDigest : Bytes}
    (liveIndex : ((Oci.project contents (ociRetain contents age now side added tree).2).manifest
      repo indexDigest).isSome = true)
    (refsChild : childDigest ∈
      (Oci.project contents (ociRetain contents age now side added tree).2).manifestRefs
        repo indexDigest) :
    ((Oci.project contents (ociRetain contents age now side added tree).2).manifest
      repo childDigest).isSome = true :=
  ((oci_retain_wellFormed contents age now side added wellFormed).2.manifestComplete
    repo indexDigest childDigest liveIndex refsChild).1

/-- Retention never evicts a blob while a live manifest (or a child manifest
of a live parent index) still references it. -/
theorem oci_retain_keeps_referenced_blob (contents : Contents) (age now : Nat) (side : Side)
    (added : Path → Option Nat) {tree : Node} (wellFormed : Oci.WellFormed contents tree)
    {repo indexDigest childDigest hash : Bytes}
    (liveIndex : ((Oci.project contents (ociRetain contents age now side added tree).2).manifest
      repo indexDigest).isSome = true)
    (refsChild : childDigest ∈
      (Oci.project contents (ociRetain contents age now side added tree).2).manifestRefs
        repo indexDigest)
    (refsBlob : hash ∈
      (Oci.project contents (ociRetain contents age now side added tree).2).refs
        repo childDigest) :
    ((Oci.project contents (ociRetain contents age now side added tree).2).blob hash).isSome = true := by
  have wfAfter := oci_retain_wellFormed contents age now side added wellFormed
  have childLive := (wfAfter.2.manifestComplete repo indexDigest childDigest liveIndex refsChild).1
  exact wfAfter.2.complete repo childDigest hash childLive refsBlob

/-- Nothing under `.terrane` is part of what a registry client sees. -/
theorem side_ignored_oci (contents : Contents) (tree : Node) (name : Bytes) (node : Node) :
    Oci.project contents (setEntry tree sideDir name node) = Oci.project contents tree := by
  have blobs : Oci.blobsDir ≠ sideDir := by decide
  have repos : Oci.reposDir ≠ sideDir := by decide
  simp [Oci.project, fileAt, lookup_setEntry_below, blobs, repos]

/-- The retention commit of a registry: the removed entries and the tree to
publish as a commit without parents, or `none` if `.terrane/used` is corrupt
(failing closed so the registry is never wiped). -/
def ociCommit (contents : Contents) (age now : Nat) (added : Path → Option Nat) (tree : Node) :
    Option (List OciEntry × Node) :=
  (sideOf contents tree).map fun side =>
    let swept := ociRetain contents age now side added tree
    (swept.1, squashTree contents side added ((ociEntries contents swept.2).map OciEntry.path) swept.2)

/-- A corrupt `.terrane/used` aborts the OCI retention sweep. -/
theorem oci_corrupt_side_aborts_sweep (contents : Contents) (age now : Nat)
    (added : Path → Option Nat) {tree : Node} (corrupt : sideOf contents tree = none) :
    ociCommit contents age now added tree = none := by
  simp [ociCommit, corrupt]

/-- The published tree is well formed: every tag still names a manifest, every
live index's child manifests are still present, and every manifest's blobs are
still present. -/
theorem oci_commit_wellFormed {contents : Contents} {age now : Nat} {added : Path → Option Nat}
    {tree : Node} {removed : List OciEntry} {published : Node}
    (wellFormed : Oci.WellFormed contents tree)
    (committed : ociCommit contents age now added tree = some (removed, published)) :
    Oci.WellFormed contents published := by
  unfold ociCommit at committed
  cases readable : sideOf contents tree with
  | none => simp [readable] at committed
  | some side =>
    simp only [readable, Option.map_some, Option.some.injEq, Prod.mk.injEq] at committed
    have swept := oci_retain_wellFormed contents age now side added wellFormed
    rw [← committed.2]
    refine ⟨setSide_canonical swept.1 _, ?_⟩
    simp only [squashTree, setSide, side_ignored_oci]
    exact swept.2

end Terrane.Cache.Retention
