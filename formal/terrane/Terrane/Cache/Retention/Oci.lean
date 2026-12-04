import Terrane.Cache.Retention
import Terrane.Cache.Retention.Side
import Terrane.Cache.Oci.Invariant

/-!
# Retention of the OCI registry

The entries of a registry that age are its manifests and its blobs. Tags and
reference lists have no age of their own: they go with their manifest.

A manifest is deleted with `Op.deleteManifest`, which is never refused while
the manifest is present. A blob is deleted with `Op.deleteBlob`, which is
refused while any manifest references the blob. So the sweep takes manifests
first and blobs second (`ociRank`): a blob whose last manifest expired goes
in the same run, and a blob that a surviving manifest references stays,
however old it is.

`ociCommit` is the whole job: read the side file, sweep, and publish the
swept tree with the survivors' times in the side file.

## Theorems

* `ociEntries_ranked`: the enumeration is in sweep order.
* `oci_forgets`, `oci_complete`: the registry meets the conditions of
  `Terrane.Cache.Retention`, and the enumeration lists every entry.
* `oci_retain_twice`, `oci_retain_wellFormed`: a second sweep removes
  nothing, and the swept tree is well formed.
* `side_ignored_oci`: the side file is nothing a registry client sees.
* `oci_commit_wellFormed`: the published tree is well formed.
-/

namespace Terrane.Cache.Retention

open Terrane.Tree (Canonical)

/-- An entry of the registry that ages. Tags and reference lists go with
their manifest. -/
inductive OciEntry where
  /-- The manifest `repos/<repo>/manifests/<digest>`. -/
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

/-- Manifests are swept before blobs. -/
def ociRank : OciEntry → Nat
  | .manifest _ _ => 0
  | .blob _ => 1

/-- Every entry of the tree: the manifests of every repository, then the
blobs. -/
def ociEntries (tree : Node) : List OciEntry :=
  ((dirAt tree [Oci.reposDir]).flatMap fun repo =>
      (dirAt repo.2 [Oci.manifestsDir]).map fun entry => .manifest repo.1 entry.1) ++
    (Oci.blobEntries tree).map fun entry => .blob entry.1

/-- The enumeration is in sweep order. -/
theorem ociEntries_ranked (tree : Node) :
    (ociEntries tree).Pairwise fun a b => ociRank a ≤ ociRank b := by
  have manifests : ∀ key ∈ (dirAt tree [Oci.reposDir]).flatMap (fun repo =>
      (dirAt repo.2 [Oci.manifestsDir]).map fun entry => OciEntry.manifest repo.1 entry.1),
      ociRank key = 0 := by
    intro key mem
    obtain ⟨repo, _, inRepo⟩ := List.mem_flatMap.mp mem
    obtain ⟨entry, _, rfl⟩ := List.mem_map.mp inRepo
    rfl
  have blobs : ∀ key ∈ (Oci.blobEntries tree).map (fun entry => OciEntry.blob entry.1),
      ociRank key = 1 := by
    intro key mem
    obtain ⟨entry, _, rfl⟩ := List.mem_map.mp mem
    rfl
  refine List.pairwise_append.mpr ⟨?_, ?_, fun a inA b inB => ?_⟩
  · exact List.Pairwise.imp_of_mem (fun {a b} inA inB _ => by
      rw [manifests a inA, manifests b inB]
      exact Nat.le_refl _)
      (List.pairwise_of_forall (R := fun _ _ => True) fun _ _ => trivial)
  · exact List.Pairwise.imp_of_mem (fun {a b} inA inB _ => by
      rw [blobs a inA, blobs b inB]
      exact Nat.le_refl _)
      (List.pairwise_of_forall (R := fun _ _ => True) fun _ _ => trivial)
  · rw [manifests a inA, blobs b inB]
    omega

/-- The registry's deletes meet retention's conditions. A blob's delete is
refused while a manifest references it, and deleting other blobs does not
lift that. -/
theorem oci_forgets (contents : Contents) :
    Forgets (Oci.surface contents) ociDelete ociHolds ociRank where
  frame := by
    intro key other seen seen' stepped differ
    cases key with
    | manifest repo digest =>
      simp only [Oci.surface, ociDelete, Oci.step] at stepped
      split at stepped
      · split at stepped
        · cases stepped
          cases other with
          | manifest r d =>
            have apart : ¬ (r = repo ∧ d = digest) := fun same => differ (by rw [same.1, same.2])
            simp [ociHolds, apart]
          | blob hash => rfl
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
    intro key seen seen' stepped
    cases key with
    | manifest repo digest =>
      simp only [Oci.surface, ociDelete, Oci.step] at stepped
      split at stepped
      · split at stepped
        · cases stepped
          simp [ociHolds]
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
    intro key seen missing
    cases key with
    | manifest repo digest =>
      simp only [ociHolds, Option.isSome_eq_false_iff, Option.isNone_iff_eq_none] at missing
      by_cases valid : validName repo = true
      · exact ⟨.manifestUnknown, by simp [Oci.surface, ociDelete, Oci.step, valid, missing]⟩
      · exact ⟨.nameInvalid, by simp [Oci.surface, ociDelete, Oci.step, valid]⟩
    | blob hash =>
      simp only [ociHolds, Option.isSome_eq_false_iff, Option.isNone_iff_eq_none] at missing
      exact ⟨.blobUnknown, by simp [Oci.surface, ociDelete, Oci.step, missing]⟩
  pinned := by
    intro key later seen seen' error refusal held stepped ordered
    cases key with
    | manifest repo digest =>
      simp only [Oci.surface, ociDelete, Oci.step] at refusal ⊢
      split at refusal
      · simp only [ociHolds] at held
        split at refusal
        · cases refusal
        · next missing => simp [missing] at held
      · next invalid => exact ⟨.nameInvalid, by simp [invalid]⟩
    | blob hash =>
      cases later with
      | manifest r d => simp [ociRank] at ordered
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
    (held : ociHolds (Oci.project contents tree) key = true) : key ∈ ociEntries tree := by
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
        exact List.mem_append_left _ (List.mem_flatMap.mpr ⟨(repo, repoNode),
          Tree.mem_of_find atRepo, List.mem_map.mpr ⟨(digest, node), Tree.mem_of_find entry, rfl⟩⟩)
  | blob hash =>
    simp only [ociHolds, Oci.blob_eq] at held
    cases entry : Tree.find hash (Oci.blobEntries tree) with
    | none => simp [entry, bytesOf] at held
    | some node =>
      exact List.mem_append_right _ (List.mem_map.mpr ⟨(hash, node), Tree.mem_of_find entry, rfl⟩)

/-- Retention of a registry. -/
def ociRetain (contents : Contents) (age now : Nat) (side : Side) (added : Path → Option Nat)
    (tree : Node) : List OciEntry × Node :=
  retain (Oci.apply contents) ociDelete (fun key => expired age now side added key.path)
    (ociEntries tree) tree

/-- A second retention of a registry removes nothing: a blob the first run
kept because a surviving manifest references it is kept again. -/
theorem oci_retain_twice (contents : Contents) (age now : Nat) (side : Side)
    (added : Path → Option Nat) {tree : Node} (wellFormed : Oci.WellFormed contents tree) :
    ociRetain contents age now side added (ociRetain contents age now side added tree).2 =
      ([], (ociRetain contents age now side added tree).2) :=
  retain_twice (Oci.lawful contents) (oci_forgets contents) _ wellFormed (ociEntries_ranked tree)
    (oci_complete contents tree) _

/-- Retention of a registry keeps it well formed: every tag still names a
manifest and every manifest's blobs are still present. -/
theorem oci_retain_wellFormed (contents : Contents) (age now : Nat) (side : Side)
    (added : Path → Option Nat) {tree : Node} (wellFormed : Oci.WellFormed contents tree) :
    Oci.WellFormed contents (ociRetain contents age now side added tree).2 :=
  retain_wellFormed (Oci.lawful contents) ociDelete _ _ wellFormed

/-- Nothing under `.terrane` is part of what a registry client sees. -/
theorem side_ignored_oci (contents : Contents) (tree : Node) (name : Bytes) (node : Node) :
    Oci.project contents (setEntry tree sideDir name node) = Oci.project contents tree := by
  have blobs : Oci.blobsDir ≠ sideDir := by decide
  have repos : Oci.reposDir ≠ sideDir := by decide
  simp [Oci.project, fileAt, lookup_setEntry_below, blobs, repos]

/-- The retention commit of a registry: the removed entries and the tree to
publish as a commit without parents. -/
def ociCommit (contents : Contents) (age now : Nat) (added : Path → Option Nat) (tree : Node) :
    List OciEntry × Node :=
  let side := sideOf contents tree
  let swept := ociRetain contents age now side added tree
  (swept.1, squashTree contents side added ((ociEntries swept.2).map OciEntry.path) swept.2)

/-- The published tree is well formed: every tag still names a manifest and
every manifest's blobs are still present. -/
theorem oci_commit_wellFormed (contents : Contents) (age now : Nat) (added : Path → Option Nat)
    {tree : Node} (wellFormed : Oci.WellFormed contents tree) :
    Oci.WellFormed contents (ociCommit contents age now added tree).2 := by
  have swept := oci_retain_wellFormed contents age now (sideOf contents tree) added wellFormed
  refine ⟨setSide_canonical swept.1 _, ?_⟩
  simp only [ociCommit, squashTree, setSide, side_ignored_oci]
  exact swept.2

end Terrane.Cache.Retention
