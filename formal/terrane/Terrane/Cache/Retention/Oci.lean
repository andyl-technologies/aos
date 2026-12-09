import Terrane.Cache.Retention
import Terrane.Cache.Retention.Side
import Terrane.Cache.Oci.Invariant

/-!
# Retention of the OCI registry (3-rank sweep with referrer-aware liveness)

The entries of a registry that age are its image indexes, its child/leaf
manifests, and its blobs. Tags, media types, subjects, and reference lists
have no age of their own: they go with their manifest.

Before sweeping, `ociLiveManifests` computes the fixed-point live manifest
closure starting from all non-expired manifests and closing under both forward
`manifestRefs` edges (image index -> child manifest) and reverse OCI v1.1
`subject` edges (live subject -> referrer manifest). Any manifest in this
closure is pinned against retention deletion (`ociPinnedApply`), while
explicit registry deletes still use `Oci.step` directly. This ensures that
untagged referrers (such as SBOMs or signatures whose `subject` names a live
manifest or a child of a live index) and their blobs survive retention even
when their own timestamp is older than the retention window, while referrers
attached only to expired manifests are still swept.

Deletion obeys a 3-rank dependency hierarchy (`ociRank`):

1. **Rank 0 — Image indexes** (manifests with non-empty `manifestRefs`): never
   referenced by another manifest, so an expired unpinned index is deleted
   first.
2. **Rank 1 — Leaf / child manifests** (manifests with empty `manifestRefs`):
   refused by `Op.deleteManifest` while any live parent index in the same
   repository references them (`manifestReferenced`), and refused by
   `ociPinnedApply` while pinned by a live subject. Because indexes are swept
   at rank 0, an unpinned child manifest whose last parent index expired is
   deleted in the same run, while a child manifest referenced by a surviving
   index or pinned as a referrer stays, however old it is
   (`oci_retain_keeps_referenced_manifest`, `oci_retain_keeps_live_subject_referrer`).
3. **Rank 2 — Blobs**: refused by `Op.deleteBlob` while any surviving manifest
   references them. Because indexes and manifests are swept at ranks 0 and 1,
   a blob whose last referencing manifest expired goes in the same run, while
   any blob needed by a surviving manifest, child manifest, or live referrer
   stays (`oci_retain_keeps_referenced_blob`,
   `oci_retain_keeps_live_subject_referrer`).

`ociCommit` is the whole job: read `.terrane/used` (failing closed with `none`
when corrupt), run the referrer-aware 3-rank sweep, and publish the swept tree
with the survivors' times in the side file.

## Theorems

* `ociEntries_ranked`: the 3-rank enumeration is in sweep order (0 ≤ 1 ≤ 2).
* `oci_forgets`, `ociPinned_forgets`, `oci_complete`: the registry (and its
  referrer-pinned sweep surface) meets the conditions of
  `Terrane.Cache.Retention` under `Matches isIndex`, and the enumeration lists
  every entry.
* `ociLiveManifests_fixed`, `mem_ociLiveManifests_of_young`,
  `mem_ociLiveManifests_of_manifestRef`, `mem_ociLiveManifests_of_subject`:
  the live-manifest closure reaches a fixed point closed under non-expired
  roots, `manifestRefs`, and OCI v1.1 `subject` referrers.
* `oci_retain_twice`, `oci_retain_wellFormed`: a second sweep removes nothing,
  and the swept tree is well formed.
* `oci_retain_keeps_referenced_manifest`, `oci_retain_keeps_referenced_blob`,
  `oci_retain_keeps_live_subject_referrer`, `oci_retain_keeps_transitive_referrer`:
  retention never evicts a child manifest, a referrer of a live subject, or
  any of their referenced blobs.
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

/-! ## Referrer-aware live manifest closure -/

/-- All `(repo, digest)` pairs whose manifest is actually visible in
`Oci.project contents tree`. -/
def ociManifestPairs (contents : Contents) (tree : Node) : List (Bytes × Bytes) :=
  let reg := Oci.project contents tree
  ((dirAt tree [Oci.reposDir]).flatMap fun repo =>
    (dirAt repo.2 [Oci.manifestsDir]).map fun entry => (repo.1, entry.1)).filter
    fun p => (reg.manifest p.1 p.2).isSome

/-- `ociManifestPairs` characterizes manifest visibility in `Oci.project`. -/
theorem mem_ociManifestPairs_iff {contents : Contents} {tree : Node} {repo digest : Bytes} :
    (repo, digest) ∈ ociManifestPairs contents tree ↔
      ((Oci.project contents tree).manifest repo digest).isSome = true := by
  constructor
  · intro mem
    exact (List.mem_filter.mp mem).2
  · intro held
    refine List.mem_filter.mpr ⟨?_, held⟩
    have held' := held
    simp only [Oci.project, fileAt] at held'
    have below := lookup_below tree [Oci.reposDir] repo [Oci.manifestsDir, digest]
    simp only [List.cons_append, List.nil_append] at below
    rw [below] at held'
    cases atRepo : Tree.find repo (dirAt tree [Oci.reposDir]) with
    | none => simp [atRepo, bytesOf] at held'
    | some repoNode =>
      have inner : Tree.lookup repoNode [Oci.manifestsDir, digest] =
          Tree.find digest (dirAt repoNode [Oci.manifestsDir]) :=
        (find_dirAt repoNode [Oci.manifestsDir] digest).symm
      rw [atRepo, Option.bind_some, inner] at held'
      cases entry : Tree.find digest (dirAt repoNode [Oci.manifestsDir]) with
      | none => simp [entry, bytesOf] at held'
      | some node =>
        refine List.mem_flatMap.mpr ⟨(repo, repoNode), Tree.mem_of_find atRepo, ?_⟩
        exact List.mem_map.mpr ⟨(digest, node), Tree.mem_of_find entry, rfl⟩

/-- One closure step predicate: `p = (repo, digest)` stays live if it is
already in `live`, referenced as a child manifest (`manifestRefs`) by a live
manifest in `repo`, or is an OCI v1.1 referrer whose `subject` is live in
`repo`.

Note on directionality: liveness propagates unidirectionally from live subjects
to their OCI v1.1 referrers (`subject → referrer`); an expired subject is not
revived by a live referrer. This matches OCI Distribution Spec v1.1 (which
permits referrers whose subject has been deleted) while preserving
`Oci.WellFormed` and retention idempotency (`oci_retain_twice`). -/
def ociLivePred (reg : Oci.Registry) (live : List (Bytes × Bytes)) (p : Bytes × Bytes) : Bool :=
  live.contains p ||
    live.any (fun q => q.1 == p.1 && (reg.manifestRefs p.1 q.2).contains p.2) ||
    match reg.subject p.1 p.2 with
    | some subj => live.contains (p.1, subj)
    | none => false

/-- One fixed-point expansion step over the candidate manifest universe `all`. -/
def ociLiveStep (reg : Oci.Registry) (all live : List (Bytes × Bytes)) : List (Bytes × Bytes) :=
  all.filter (ociLivePred reg live)

/-- Iterates `ociLiveStep` `fuel` times. -/
def ociLiveClosureAux (reg : Oci.Registry) (all : List (Bytes × Bytes)) :
    Nat → List (Bytes × Bytes) → List (Bytes × Bytes)
  | 0, live => live
  | k + 1, live => ociLiveClosureAux reg all k (ociLiveStep reg all live)

/-- The fixed-point set of live manifests in `tree`: all non-expired manifests,
closed transitively under forward `manifestRefs` (index → child) and
unidirectional reverse OCI v1.1 `subject` edges (live subject → referrer; an
expired subject is not revived by a live referrer). -/
def ociLiveManifests (contents : Contents) (isExpired : OciEntry → Bool) (tree : Node) :
    List (Bytes × Bytes) :=
  let reg := Oci.project contents tree
  let all := ociManifestPairs contents tree
  let seed := all.filter fun p => !isExpired (.manifest p.1 p.2)
  ociLiveClosureAux reg all all.length seed

private theorem ociLivePred_mono {reg : Oci.Registry} {l₁ l₂ : List (Bytes × Bytes)}
    (sub : ∀ x ∈ l₁, x ∈ l₂) {p : Bytes × Bytes} (h : ociLivePred reg l₁ p = true) :
    ociLivePred reg l₂ p = true := by
  unfold ociLivePred at h ⊢
  simp only [Bool.or_eq_true, List.contains_eq_mem, decide_eq_true_eq, List.any_eq_true,
    Bool.and_eq_true, beq_iff_eq] at h ⊢
  rcases h with (hIn | ⟨q, hq, hEq, hRef⟩) | hSubj
  · exact .inl (.inl (sub p hIn))
  · exact .inl (.inr ⟨q, sub q hq, hEq, hRef⟩)
  · cases hs : reg.subject p.1 p.2 with
    | none => simp [hs] at hSubj
    | some subj =>
      simp only [hs, decide_eq_true_eq] at hSubj ⊢
      exact .inr (sub (p.1, subj) hSubj)

private theorem ociLiveStep_sub_all (reg : Oci.Registry) (all live : List (Bytes × Bytes))
    {p : Bytes × Bytes} (h : p ∈ ociLiveStep reg all live) : p ∈ all :=
  (List.mem_filter.mp h).1

private theorem sub_ociLiveStep {reg : Oci.Registry} {all live : List (Bytes × Bytes)}
    (hSub : ∀ x ∈ live, x ∈ all) {p : Bytes × Bytes} (hp : p ∈ live) :
    p ∈ ociLiveStep reg all live := by
  refine List.mem_filter.mpr ⟨hSub p hp, ?_⟩
  simp [ociLivePred, hp]

private theorem sub_ociLiveClosureAux {reg : Oci.Registry} {all : List (Bytes × Bytes)} :
    ∀ k (live : List (Bytes × Bytes)), (∀ x ∈ live, x ∈ all) →
      ∀ p ∈ live, p ∈ ociLiveClosureAux reg all k live
  | 0, _, _, _, hp => hp
  | k + 1, live, hSub, p, hp =>
    sub_ociLiveClosureAux k (ociLiveStep reg all live) (fun _ hx => ociLiveStep_sub_all _ _ _ hx)
      p (sub_ociLiveStep hSub hp)

private theorem ociLiveClosureAux_sub_all {reg : Oci.Registry} {all : List (Bytes × Bytes)} :
    ∀ k (live : List (Bytes × Bytes)), (∀ x ∈ live, x ∈ all) →
      ∀ p ∈ ociLiveClosureAux reg all k live, p ∈ all
  | 0, _, hSub, p, hp => hSub p hp
  | k + 1, live, _, p, hp =>
    ociLiveClosureAux_sub_all k (ociLiveStep reg all live)
      (fun _ hx => ociLiveStep_sub_all _ _ _ hx) p hp

private theorem ociLiveClosureAux_fixed_of_closed {reg : Oci.Registry} {all : List (Bytes × Bytes)}
    : ∀ k (live : List (Bytes × Bytes)), (∀ x ∈ live, x ∈ all) →
      (∀ p ∈ all, ociLivePred reg live p = true → p ∈ live) →
      ∀ p, p ∈ ociLiveClosureAux reg all k live ↔ p ∈ live
  | 0, _, _, _, _ => Iff.rfl
  | k + 1, live, hSub, hClosed, p => by
    have hEqv : ∀ x, x ∈ ociLiveStep reg all live ↔ x ∈ live := fun x =>
      ⟨fun hx => hClosed x (List.mem_filter.mp hx).1 (List.mem_filter.mp hx).2,
       fun hx => sub_ociLiveStep hSub hx⟩
    have hClosed' : ∀ x ∈ all, ociLivePred reg (ociLiveStep reg all live) x = true →
        x ∈ ociLiveStep reg all live := fun x hx hPred =>
      (hEqv x).mpr (hClosed x hx (ociLivePred_mono (fun y hy => (hEqv y).mp hy) hPred))
    exact (ociLiveClosureAux_fixed_of_closed k (ociLiveStep reg all live)
      (fun _ hx => ociLiveStep_sub_all _ _ _ hx) hClosed' p).trans (hEqv p)

private theorem length_filter_le_of_imp {α : Type} (xs : List α) (P Q : α → Bool)
    (hImp : ∀ x ∈ xs, Q x = true → P x = true) :
    (xs.filter Q).length ≤ (xs.filter P).length := by
  induction xs with
  | nil => simp
  | cons x rest ih =>
    have ih' := ih fun y hy => hImp y (List.mem_cons_of_mem _ hy)
    cases hQ : Q x with
    | false =>
      cases hP : P x <;> simp [hQ, hP] <;> omega
    | true =>
      have hP : P x = true := hImp x List.mem_cons_self hQ
      simp [hQ, hP]
      omega

private theorem length_filter_lt_of_imp {α : Type} (xs : List α) (P Q : α → Bool)
    (hImp : ∀ x ∈ xs, Q x = true → P x = true)
    (hStrict : ∃ q ∈ xs, P q = true ∧ Q q = false) :
    (xs.filter Q).length < (xs.filter P).length := by
  induction xs with
  | nil =>
    obtain ⟨_, hMem, _⟩ := hStrict
    cases hMem
  | cons x rest ih =>
    obtain ⟨q, hq, hPq, hQq⟩ := hStrict
    have hImpRest : ∀ y ∈ rest, Q y = true → P y = true :=
      fun y hy => hImp y (List.mem_cons_of_mem _ hy)
    rcases List.mem_cons.mp hq with rfl | hqRest
    · have hLe := length_filter_le_of_imp rest P Q hImpRest
      simp [hPq, hQq]
      omega
    · have hLt := ih hImpRest ⟨q, hqRest, hPq, hQq⟩
      cases hQ : Q x with
      | false =>
        cases hP : P x <;> simp [hQ, hP] <;> omega
      | true =>
        have hP : P x = true := hImp x List.mem_cons_self hQ
        simp [hQ, hP]
        omega

private theorem ociLiveClosureAux_fixed {reg : Oci.Registry} {all : List (Bytes × Bytes)} :
    ∀ k (live : List (Bytes × Bytes)), (∀ x ∈ live, x ∈ all) →
      (all.filter fun x => !live.contains x).length ≤ k →
      ∀ p ∈ all, ociLivePred reg (ociLiveClosureAux reg all k live) p = true →
        p ∈ ociLiveClosureAux reg all k live
  | 0, live, _, hMiss, p, hp, _ => by
    have hEmpty : all.filter (fun x => !live.contains x) = [] :=
      List.eq_nil_of_length_eq_zero (Nat.eq_zero_of_le_zero hMiss)
    by_cases hIn : p ∈ live
    · exact hIn
    · exfalso
      have hMem : p ∈ all.filter (fun x => !live.contains x) :=
        List.mem_filter.mpr ⟨hp, by simp [hIn]⟩
      rw [hEmpty] at hMem
      cases hMem
  | k + 1, live, hSub, hMiss, p, hp, hPred => by
    let live' := ociLiveStep reg all live
    cases hNew : all.any (fun q => ociLivePred reg live q && !live.contains q) with
    | false =>
      have hClosed : ∀ q ∈ all, ociLivePred reg live q = true → q ∈ live := by
        intro q hq hqPred
        have hF := List.any_eq_false.mp hNew q hq
        simp only [hqPred, Bool.true_and, Bool.not_eq_true', List.contains_eq_mem,
          decide_eq_false_iff_not] at hF
        cases hIn : decide (q ∈ live) with
        | true => exact of_decide_eq_true hIn
        | false =>
          exfalso
          exact hF (by simp [of_decide_eq_false hIn])
      have hEqv := ociLiveClosureAux_fixed_of_closed (k + 1) live hSub hClosed
      exact (hEqv p).mpr (hClosed p hp (ociLivePred_mono (fun y hy => (hEqv y).mp hy) hPred))
    | true =>
      obtain ⟨q, hqAll, hqBoth⟩ := List.any_eq_true.mp hNew
      simp only [Bool.and_eq_true, Bool.not_eq_true', List.contains_eq_mem,
        decide_eq_false_iff_not] at hqBoth
      obtain ⟨hqPred, hqNotIn⟩ := hqBoth
      have hqIn' : q ∈ live' := List.mem_filter.mpr ⟨hqAll, hqPred⟩
      have hStepLt : (all.filter fun x => !live'.contains x).length <
          (all.filter fun x => !live.contains x).length := by
        refine length_filter_lt_of_imp all (fun x => !live.contains x) (fun x => !live'.contains x)
          (fun x _ hx => ?_) ⟨q, hqAll, by simp [hqNotIn], by simp [hqIn']⟩
        simp only [Bool.not_eq_true', List.contains_eq_mem, decide_eq_false_iff_not] at hx ⊢
        exact fun hIn => hx (sub_ociLiveStep hSub hIn)
      exact ociLiveClosureAux_fixed k live' (fun _ hx => ociLiveStep_sub_all _ _ _ hx)
        (by omega) p hp hPred

/-- `ociLiveManifests` is a fixed point of `ociLivePred` over all visible
manifests in `tree`. -/
theorem ociLiveManifests_fixed (contents : Contents) (isExpired : OciEntry → Bool) (tree : Node)
    {p : Bytes × Bytes} (hp : p ∈ ociManifestPairs contents tree)
    (hPred : ociLivePred (Oci.project contents tree)
      (ociLiveManifests contents isExpired tree) p = true) :
    p ∈ ociLiveManifests contents isExpired tree := by
  unfold ociLiveManifests at hPred ⊢
  refine ociLiveClosureAux_fixed _ _ (fun _ hx => (List.mem_filter.mp hx).1) ?_ p hp hPred
  exact List.length_filter_le _ _

/-- Every visible non-expired manifest is in `ociLiveManifests`. -/
theorem mem_ociLiveManifests_of_young (contents : Contents) (isExpired : OciEntry → Bool)
    (tree : Node) {repo digest : Bytes}
    (held : ((Oci.project contents tree).manifest repo digest).isSome = true)
    (young : isExpired (.manifest repo digest) = false) :
    (repo, digest) ∈ ociLiveManifests contents isExpired tree := by
  unfold ociLiveManifests
  refine sub_ociLiveClosureAux _ _ (fun _ hx => (List.mem_filter.mp hx).1) (repo, digest) ?_
  exact List.mem_filter.mpr ⟨mem_ociManifestPairs_iff.mpr held, by simp [young]⟩

/-- Any visible child manifest referenced by a live manifest in the same
repository is also in `ociLiveManifests`. -/
theorem mem_ociLiveManifests_of_manifestRef (contents : Contents) (isExpired : OciEntry → Bool)
    (tree : Node) {repo parent child : Bytes}
    (hParent : (repo, parent) ∈ ociLiveManifests contents isExpired tree)
    (hChildVis : ((Oci.project contents tree).manifest repo child).isSome = true)
    (hRef : child ∈ (Oci.project contents tree).manifestRefs repo parent) :
    (repo, child) ∈ ociLiveManifests contents isExpired tree := by
  refine ociLiveManifests_fixed contents isExpired tree (mem_ociManifestPairs_iff.mpr hChildVis) ?_
  unfold ociLivePred
  simp only [Bool.or_eq_true, List.any_eq_true, Bool.and_eq_true, beq_iff_eq,
    List.contains_eq_mem, decide_eq_true_eq]
  exact .inl (.inr ⟨(repo, parent), hParent, rfl, hRef⟩)

/-- Any visible OCI v1.1 referrer whose `subject` is in `ociLiveManifests` is
also in `ociLiveManifests`. -/
theorem mem_ociLiveManifests_of_subject (contents : Contents) (isExpired : OciEntry → Bool)
    (tree : Node) {repo subj ref : Bytes}
    (hSubj : (repo, subj) ∈ ociLiveManifests contents isExpired tree)
    (hRefVis : ((Oci.project contents tree).manifest repo ref).isSome = true)
    (hSubjEq : (Oci.project contents tree).subject repo ref = some subj) :
    (repo, ref) ∈ ociLiveManifests contents isExpired tree := by
  refine ociLiveManifests_fixed contents isExpired tree (mem_ociManifestPairs_iff.mpr hRefVis) ?_
  unfold ociLivePred
  rw [hSubjEq]
  simp only [Bool.or_eq_true, List.contains_eq_mem, decide_eq_true_eq]
  exact .inr hSubj

/-- Every entry in `ociLiveManifests` is a visible manifest in `tree`. -/
theorem ociLiveManifests_visible (contents : Contents) (isExpired : OciEntry → Bool) (tree : Node)
    {p : Bytes × Bytes} (hp : p ∈ ociLiveManifests contents isExpired tree) :
    ((Oci.project contents tree).manifest p.1 p.2).isSome = true :=
  mem_ociManifestPairs_iff.mp
    (ociLiveClosureAux_sub_all _ _ (fun _ hx => (List.mem_filter.mp hx).1) p hp)

/-! ## Pinned retention surface -/

/-- Registry transition used by retention sweeps: refuses deleting any manifest
in `pinned` (with `.denied`) while delegating every other operation to
`Oci.step`. Explicit registry deletes continue to use `Oci.step` directly. -/
noncomputable def ociPinnedStep (pinned : List (Bytes × Bytes)) :
    Oci.Op → Oci.Registry → Except Oci.Error Oci.Registry
  | .deleteManifest repo digest, registry =>
    if pinned.contains (repo, digest) then .error .denied
    else Oci.step (.deleteManifest repo digest) registry
  | op, registry => Oci.step op registry

/-- Tree-level transition matching `ociPinnedStep`. -/
def ociPinnedApply (contents : Contents) (pinned : List (Bytes × Bytes)) :
    Oci.Op → Node → Except Oci.Error Node
  | .deleteManifest repo digest, tree =>
    if pinned.contains (repo, digest) then .error .denied
    else Oci.apply contents (.deleteManifest repo digest) tree
  | op, tree => Oci.apply contents op tree

/-- Retention surface parameterized by a frozen live-manifest pin set. -/
noncomputable def ociPinnedSurface (contents : Contents) (pinned : List (Bytes × Bytes)) :
    Surface Oci.Registry Oci.Op Oci.Error where
  WellFormed := Oci.WellFormed contents
  project := Oci.project contents
  apply := ociPinnedApply contents pinned
  step := ociPinnedStep pinned

/-- The pinned retention surface is lawful: every accepted tree write is an
ordinary `Oci.apply` write and simulates `ociPinnedStep`. -/
theorem ociPinned_lawful (contents : Contents) (pinned : List (Bytes × Bytes)) :
    Surface.Lawful (ociPinnedSurface contents pinned) where
  preserves := by
    intro op tree next wf applied
    cases op with
    | deleteManifest repo digest =>
      simp only [ociPinnedSurface, ociPinnedApply] at applied
      split at applied
      · cases applied
      · exact (Oci.lawful contents).preserves (.deleteManifest repo digest) tree next wf applied
    | putBlob hash bytes =>
      exact (Oci.lawful contents).preserves (.putBlob hash bytes) tree next wf applied
    | putManifest repo ref bytes mt refs mRefs subj =>
      exact (Oci.lawful contents).preserves (.putManifest repo ref bytes mt refs mRefs subj)
        tree next wf applied
    | deleteTag repo name =>
      exact (Oci.lawful contents).preserves (.deleteTag repo name) tree next wf applied
    | deleteBlob hash =>
      exact (Oci.lawful contents).preserves (.deleteBlob hash) tree next wf applied
  simulates := by
    intro op tree wf
    cases op with
    | deleteManifest repo digest =>
      simp only [ociPinnedSurface, ociPinnedApply, ociPinnedStep]
      split
      · rfl
      · exact (Oci.lawful contents).simulates (.deleteManifest repo digest) tree wf
    | putBlob hash bytes =>
      exact (Oci.lawful contents).simulates (.putBlob hash bytes) tree wf
    | putManifest repo ref bytes mt refs mRefs subj =>
      exact (Oci.lawful contents).simulates (.putManifest repo ref bytes mt refs mRefs subj) tree wf
    | deleteTag repo name =>
      exact (Oci.lawful contents).simulates (.deleteTag repo name) tree wf
    | deleteBlob hash =>
      exact (Oci.lawful contents).simulates (.deleteBlob hash) tree wf

private theorem ociStep_of_pinnedStep {pinned : List (Bytes × Bytes)} {key : OciEntry}
    {seen seen' : Oci.Registry}
    (h : ociPinnedStep pinned (ociDelete key) seen = .ok seen') :
    Oci.step (ociDelete key) seen = .ok seen' := by
  cases key with
  | manifest repo digest =>
    simp only [ociDelete, ociPinnedStep] at h
    split at h
    · cases h
    · exact h
  | blob hash => exact h

/-- The pinned retention surface satisfies `Forgets` under the 3-rank sweep
order. -/
theorem ociPinned_forgets (contents : Contents) (pinned : List (Bytes × Bytes))
    (isIndex : Bytes → Bytes → Bool) :
    Forgets (ociPinnedSurface contents pinned) ociDelete ociHolds (ociRank isIndex)
      (Matches isIndex) where
  inv_step := fun key seen seen' inv h =>
    (oci_forgets contents isIndex).inv_step key seen seen' inv (ociStep_of_pinnedStep h)
  frame := fun key other seen seen' inv h diff =>
    (oci_forgets contents isIndex).frame key other seen seen' inv (ociStep_of_pinnedStep h) diff
  gone := fun key seen seen' inv h =>
    (oci_forgets contents isIndex).gone key seen seen' inv (ociStep_of_pinnedStep h)
  absent := by
    intro key seen inv missing
    cases key with
    | manifest repo digest =>
      simp only [ociPinnedSurface, ociDelete, ociPinnedStep]
      split
      · exact ⟨.denied, rfl⟩
      · exact (oci_forgets contents isIndex).absent (.manifest repo digest) seen inv missing
    | blob hash =>
      exact (oci_forgets contents isIndex).absent (.blob hash) seen inv missing
  pinned := by
    intro key later seen seen' error inv refusal held stepped ordered
    have hLater := ociStep_of_pinnedStep stepped
    cases key with
    | manifest repo digest =>
      simp only [ociPinnedSurface, ociDelete, ociPinnedStep] at refusal ⊢
      split at refusal
      · next hPin => exact ⟨.denied, by rw [ite_eq_left_of_eq_true _ _ (eq_true hPin)]⟩
      · next hNotPin =>
        rw [ite_eq_right_of_eq_false _ _ (eq_false hNotPin)]
        exact (oci_forgets contents isIndex).pinned (.manifest repo digest) later seen seen' error
          inv refusal held hLater ordered
    | blob hash =>
      exact (oci_forgets contents isIndex).pinned (.blob hash) later seen seen' error
        inv refusal held hLater ordered

/-- 3-rank referrer-aware retention of a registry: computes the live manifest
closure (`ociLiveManifests`) and sweeps indexes (0) → leaf/child manifests (1)
→ blobs (2) while refusing deletion of any manifest in the live closure. -/
def ociRetain (contents : Contents) (age now : Nat) (side : Side) (added : Path → Option Nat)
    (tree : Node) : List OciEntry × Node :=
  let isExpired : OciEntry → Bool := fun key => expired age now side added key.path
  let pinned := ociLiveManifests contents isExpired tree
  retain (ociPinnedApply contents pinned) ociDelete isExpired (ociEntries contents tree) tree

/-- Retention of a registry keeps it well formed: every tag still names a
manifest, every live index's child manifests are still present, and every
manifest's blobs are still present. -/
theorem oci_retain_wellFormed (contents : Contents) (age now : Nat) (side : Side)
    (added : Path → Option Nat) {tree : Node} (wellFormed : Oci.WellFormed contents tree) :
    Oci.WellFormed contents (ociRetain contents age now side added tree).2 :=
  retain_wellFormed (ociPinned_lawful contents _) ociDelete _ _ wellFormed

/-- Every manifest in the live closure survives retention with its `manifest`,
`refs`, `manifestRefs`, and `subject` fields unchanged. -/
theorem oci_retain_keeps_pinned_manifest (contents : Contents) (age now : Nat) (side : Side)
    (added : Path → Option Nat) {tree : Node} (wellFormed : Oci.WellFormed contents tree)
    {repo digest : Bytes}
    (hPin : (repo, digest) ∈
      ociLiveManifests contents (fun key => expired age now side added key.path) tree) :
    (Oci.project contents (ociRetain contents age now side added tree).2).manifest repo digest =
        (Oci.project contents tree).manifest repo digest ∧
      (Oci.project contents (ociRetain contents age now side added tree).2).refs repo digest =
        (Oci.project contents tree).refs repo digest ∧
      (Oci.project contents (ociRetain contents age now side added tree).2).manifestRefs repo digest =
        (Oci.project contents tree).manifestRefs repo digest ∧
      (Oci.project contents (ociRetain contents age now side added tree).2).subject repo digest =
        (Oci.project contents tree).subject repo digest := by
  let isExpired : OciEntry → Bool := fun key => expired age now side added key.path
  let pinned := ociLiveManifests contents isExpired tree
  let reg0 := Oci.project contents tree
  let keep : Oci.Registry → Prop := fun reg =>
    reg.manifest repo digest = reg0.manifest repo digest ∧
      reg.refs repo digest = reg0.refs repo digest ∧
      reg.manifestRefs repo digest = reg0.manifestRefs repo digest ∧
      reg.subject repo digest = reg0.subject repo digest
  refine sweep_invariant (ociPinned_lawful contents pinned) ociDelete keep ?_ _ wellFormed
    ⟨rfl, rfl, rfl, rfl⟩
  intro key seen seen' stepped ⟨hM, hR, hMR, hS⟩
  cases key with
  | manifest r d =>
    simp only [ociPinnedSurface, ociDelete, ociPinnedStep] at stepped
    split at stepped
    · cases stepped
    · next hNotPin =>
      have hDiff : ¬ (repo = r ∧ digest = d) := by
        rintro ⟨rfl, rfl⟩
        exact hNotPin (List.contains_iff_mem.mpr hPin)
      simp only [Oci.step] at stepped
      split at stepped
      · split at stepped
        · split at stepped
          · split at stepped
            · cases stepped
            · cases stepped
              simp [keep, hDiff, hM, hR, hMR, hS]
          · cases stepped
        · cases stepped
      · cases stepped
  | blob hash =>
    simp only [ociPinnedSurface, ociDelete, ociPinnedStep, Oci.step] at stepped
    split at stepped
    · split at stepped
      · cases stepped
      · cases stepped
        exact ⟨hM, hR, hMR, hS⟩
    · cases stepped

/-- Any referrer whose `subject` is in the live closure (including transitive
referrer chains and referrers of child manifests of live indexes) survives
retention together with its `subject` and all blobs it references. -/
theorem oci_retain_keeps_transitive_referrer (contents : Contents) (age now : Nat) (side : Side)
    (added : Path → Option Nat) {tree : Node} (wellFormed : Oci.WellFormed contents tree)
    {repo subj ref refBytes : Bytes}
    (subjLive : (repo, subj) ∈
      ociLiveManifests contents (fun key => expired age now side added key.path) tree)
    (refPresent : (Oci.project contents tree).manifest repo ref = some refBytes)
    (refSubject : (Oci.project contents tree).subject repo ref = some subj) :
    (Oci.project contents (ociRetain contents age now side added tree).2).manifest repo ref =
        some refBytes ∧
      (Oci.project contents (ociRetain contents age now side added tree).2).subject repo ref =
        some subj ∧
      ∀ hash ∈ (Oci.project contents tree).refs repo ref,
        ((Oci.project contents (ociRetain contents age now side added tree).2).blob hash).isSome =
          true := by
  have hRefPin : (repo, ref) ∈
      ociLiveManifests contents (fun key => expired age now side added key.path) tree :=
    mem_ociLiveManifests_of_subject contents _ tree subjLive (by simp [refPresent]) refSubject
  obtain ⟨hM, hR, _, hS⟩ :=
    oci_retain_keeps_pinned_manifest contents age now side added wellFormed hRefPin
  have hM' : (Oci.project contents (ociRetain contents age now side added tree).2).manifest repo ref =
      some refBytes := hM.trans refPresent
  have hS' : (Oci.project contents (ociRetain contents age now side added tree).2).subject repo ref =
      some subj := hS.trans refSubject
  refine ⟨hM', hS', fun hash hIn => ?_⟩
  have wfAfter := oci_retain_wellFormed contents age now side added wellFormed
  exact wfAfter.2.complete repo ref hash (by simp [hM']) (hR ▸ hIn)

/-- Retention never evicts an OCI v1.1 referrer (or any of its blobs) while its
`subject` manifest is live (not expired), even if the referrer itself is
untagged and older than the retention window. -/
theorem oci_retain_keeps_live_subject_referrer (contents : Contents) (age now : Nat) (side : Side)
    (added : Path → Option Nat) {tree : Node} (wellFormed : Oci.WellFormed contents tree)
    {repo subj subjBytes ref refBytes : Bytes}
    (subjPresent : (Oci.project contents tree).manifest repo subj = some subjBytes)
    (subjYoung : expired age now side added (OciEntry.manifest repo subj).path = false)
    (refPresent : (Oci.project contents tree).manifest repo ref = some refBytes)
    (refSubject : (Oci.project contents tree).subject repo ref = some subj) :
    (Oci.project contents (ociRetain contents age now side added tree).2).manifest repo ref =
        some refBytes ∧
      (Oci.project contents (ociRetain contents age now side added tree).2).subject repo ref =
        some subj ∧
      ∀ hash ∈ (Oci.project contents tree).refs repo ref,
        ((Oci.project contents (ociRetain contents age now side added tree).2).blob hash).isSome =
          true :=
  oci_retain_keeps_transitive_referrer contents age now side added wellFormed
    (mem_ociLiveManifests_of_young contents _ tree (by simp [subjPresent]) subjYoung)
    refPresent refSubject

/-- A second retention of a registry removes nothing: every child manifest,
live-subject referrer, or blob kept by the first sweep is kept again. -/
theorem oci_retain_twice (contents : Contents) (age now : Nat) (side : Side)
    (added : Path → Option Nat) {tree : Node} (wellFormed : Oci.WellFormed contents tree) :
    ociRetain contents age now side added (ociRetain contents age now side added tree).2 =
      ([], (ociRetain contents age now side added tree).2) := by
  let isExpired : OciEntry → Bool := fun key => expired age now side added key.path
  let pinned₁ := ociLiveManifests contents isExpired tree
  let tree' := (ociRetain contents age now side added tree).2
  let pinned₂ := ociLiveManifests contents isExpired tree'
  have wfAfter : Oci.WellFormed contents tree' :=
    oci_retain_wellFormed contents age now side added wellFormed
  have hPinSub : ∀ p ∈ pinned₁, p ∈ pinned₂ := by
    have hKeep : ∀ p ∈ pinned₁,
        p ∈ ociManifestPairs contents tree' ∧
          (Oci.project contents tree').manifestRefs p.1 p.2 =
            (Oci.project contents tree).manifestRefs p.1 p.2 ∧
          (Oci.project contents tree').subject p.1 p.2 =
            (Oci.project contents tree).subject p.1 p.2 := by
      intro p hp
      obtain ⟨hM, _, hMR, hS⟩ :=
        oci_retain_keeps_pinned_manifest contents age now side added wellFormed hp
      have hVis := ociLiveManifests_visible contents isExpired tree hp
      exact ⟨mem_ociManifestPairs_iff.mpr (by rw [hM]; exact hVis), hMR, hS⟩
    have hAux : ∀ k (live : List (Bytes × Bytes)),
        (∀ p ∈ live, p ∈ pinned₁) → (∀ p ∈ live, p ∈ pinned₂) →
        ∀ p ∈ ociLiveClosureAux (Oci.project contents tree) (ociManifestPairs contents tree) k live,
          p ∈ pinned₂ := by
      intro k
      induction k with
      | zero => intro live _ hIn2 p hp; exact hIn2 p hp
      | succ k ih =>
        intro live hIn1 hIn2
        let live' := ociLiveStep (Oci.project contents tree) (ociManifestPairs contents tree) live
        have hIn1' : ∀ p ∈ live', p ∈ pinned₁ := fun p hp =>
          ociLiveManifests_fixed contents isExpired tree (List.mem_filter.mp hp).1
            (ociLivePred_mono hIn1 (List.mem_filter.mp hp).2)
        have hIn2' : ∀ p ∈ live', p ∈ pinned₂ := by
          intro p hp
          have hp1 : p ∈ pinned₁ := hIn1' p hp
          obtain ⟨hpAll2, _, hpSubjEq⟩ := hKeep p hp1
          have hPred1 := (List.mem_filter.mp hp).2
          unfold ociLivePred at hPred1
          simp only [Bool.or_eq_true, List.contains_eq_mem, decide_eq_true_eq, List.any_eq_true,
            Bool.and_eq_true, beq_iff_eq] at hPred1
          rcases hPred1 with (hSelf | ⟨q, hqLive, hqRepo, hqRef⟩) | hSubj
          · exact hIn2 p hSelf
          · refine ociLiveManifests_fixed contents isExpired tree' hpAll2 ?_
            unfold ociLivePred
            simp only [Bool.or_eq_true, List.any_eq_true, Bool.and_eq_true, beq_iff_eq,
              List.contains_eq_mem, decide_eq_true_eq]
            refine .inl (.inr ⟨q, hIn2 q hqLive, hqRepo, ?_⟩)
            have hMR := (hKeep q (hIn1 q hqLive)).2.1
            rw [← hqRepo, hMR, hqRepo]
            exact hqRef
          · cases hs : (Oci.project contents tree).subject p.1 p.2 with
            | none => simp [hs] at hSubj
            | some subj =>
              simp only [hs, decide_eq_true_eq] at hSubj
              refine ociLiveManifests_fixed contents isExpired tree' hpAll2 ?_
              unfold ociLivePred
              rw [hpSubjEq, hs]
              simp only [Bool.or_eq_true, List.contains_eq_mem, decide_eq_true_eq]
              exact .inr (hIn2 (p.1, subj) hSubj)
        exact ih live' hIn1' hIn2'
    let seed₁ := (ociManifestPairs contents tree).filter fun p => !isExpired (.manifest p.1 p.2)
    refine hAux (ociManifestPairs contents tree).length seed₁
      (fun p hp => sub_ociLiveClosureAux _ _ (fun _ hx => (List.mem_filter.mp hx).1) p hp)
      (fun p hp => ?_)
    have hp1 : p ∈ pinned₁ :=
      sub_ociLiveClosureAux _ _ (fun _ hx => (List.mem_filter.mp hx).1) p hp
    have hYoung : isExpired (.manifest p.1 p.2) = false := by
      simpa using (List.mem_filter.mp hp).2
    exact mem_ociLiveManifests_of_young contents isExpired tree'
      (mem_ociManifestPairs_iff.mp (hKeep p hp1).1) hYoung
  change retain (ociPinnedApply contents pinned₂) ociDelete isExpired
    (ociEntries contents tree') tree' = ([], tree')
  refine sweep_noop _ _ _ _ fun key mem => ?_
  have late : isExpired key = true := (List.mem_filter.mp mem).2
  have settled := retain_settled (ociPinned_lawful contents pinned₁)
    (ociPinned_forgets contents pinned₁ (isIndexOf contents tree)) isExpired wellFormed
    (matches_init wellFormed) (ociEntries_ranked contents tree) (oci_complete contents tree) late
  obtain ⟨err, hRef1⟩ := settled
  refine (refused_iff (ociPinned_lawful contents pinned₂) wfAfter _).mpr ?_
  cases key with
  | manifest repo digest =>
    simp only [ociPinnedSurface, ociDelete, ociPinnedStep] at hRef1 ⊢
    by_cases hP2 : pinned₂.contains (repo, digest) = true
    · exact ⟨.denied, by rw [ite_eq_left_of_eq_true _ _ (eq_true hP2)]⟩
    · rw [ite_eq_right_of_eq_false _ _ (eq_false hP2)]
      have hP1 : pinned₁.contains (repo, digest) = false := by
        cases h : pinned₁.contains (repo, digest) with
        | false => rfl
        | true =>
          have hIn2 : (repo, digest) ∈ pinned₂ := hPinSub _ (List.contains_iff_mem.mp h)
          exact absurd (List.contains_iff_mem.mpr hIn2) hP2
      simp only [hP1, Bool.false_eq_true, ↓reduceIte] at hRef1
      exact ⟨err, hRef1⟩
  | blob hash =>
    exact ⟨err, hRef1⟩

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
