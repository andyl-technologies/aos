import Terrane.Cache.Oci

/-!
# OCI registry: the tree simulates the registry

Every write of `Terrane.Cache.Oci.apply` replaces one repository's directory
or the entries of `blobs/sha256`. This module shows what each replacement
does to the projection, and from that the main fact: on a canonical tree, a
write is accepted exactly when the registry's rules accept it, and the new
tree projects to the state those rules produce.

## Theorems

* `blob_eq`, `manifest_eq`, `refs_eq`, `tag_eq`: each read of the projection
  is a search of one directory's entries.
* `project_setRepo`, `project_setBlobs`: a replaced repository or blob
  directory reads from its new entries, and everything else reads as before.
* `tagOf_filter`: removing a manifest's tags removes exactly the tags that
  name it.
* `referenced_iff`: the scan of the reference files finds a blob exactly
  when the projection lists it under some manifest.
* `manifestRefusal_none`: what an accepted manifest push established.
* `simulates`: the tree follows the registry's rules.
-/

namespace Terrane.Cache.Oci

open Terrane.Tree (Entries Canonical lookup_append lookup_dir lookup_one canonical_lookup
  canonical_empty insert_insert find_filter canonical_filter)

/-- The names of a repository's three directories are distinct. -/
theorem dirs_distinct : manifestsDir ≠ refsDir ∧ manifestsDir ≠ tagsDir ∧ refsDir ≠ tagsDir ∧
    blobsDir ≠ reposDir := by decide

/-- A blob read is a search of `blobs/sha256`. -/
theorem blob_eq (contents : Contents) (tree : Node) (hash : Bytes) :
    (project contents tree).blob hash = bytesOf contents (Tree.find hash (blobEntries tree)) := by
  rw [blobEntries, find_dirAt]
  rfl

/-- A manifest read is a search of the repository's `manifests`. -/
theorem manifest_eq (contents : Contents) (tree : Node) (repo digest : Bytes) :
    (project contents tree).manifest repo digest =
      bytesOf contents (Tree.find digest (repoAt tree repo).manifests) := by
  rw [repoAt, find_dirAt]
  rfl

/-- A reference list read is a search of the repository's `refs`. -/
theorem refs_eq (contents : Contents) (tree : Node) (repo digest : Bytes) :
    (project contents tree).refs repo digest =
      linesOf (bytesOf contents (Tree.find digest (repoAt tree repo).refs)) := by
  rw [repoAt, find_dirAt]
  rfl

/-- A tag read is a search of the repository's `tags`. -/
theorem tag_eq (contents : Contents) (tree : Node) (repo name : Bytes) :
    (project contents tree).tag repo name = tagOf (Tree.find name (repoAt tree repo).tags) := by
  rw [repoAt, find_dirAt]
  rfl

/-- Lookups inside a repository's directory node. -/
theorem lookup_node (repo : Repo) (name : Bytes) :
    Tree.lookup repo.node [manifestsDir, name] = Tree.find name repo.manifests ∧
      Tree.lookup repo.node [refsDir, name] = Tree.find name repo.refs ∧
      Tree.lookup repo.node [tagsDir, name] = Tree.find name repo.tags := by
  obtain ⟨mr, mt, rt, _⟩ := dirs_distinct
  refine ⟨?_, ?_, ?_⟩
  · rw [Repo.node, lookup_dir]
    simp [Tree.find, lookup_one]
  · rw [Repo.node, lookup_dir]
    simp [Tree.find, lookup_one, mr]
  · rw [Repo.node, lookup_dir]
    simp [Tree.find, lookup_one, mt, rt]

/-- After a repository is replaced, its reads come from the new directories,
and every other repository and every blob reads as before. -/
theorem project_setRepo (contents : Contents) (tree : Node) (repo : Bytes) (new : Repo) :
    project contents (setRepo tree repo new) =
      { blob := (project contents tree).blob
        manifest := fun r d =>
          if r = repo then bytesOf contents (Tree.find d new.manifests)
          else (project contents tree).manifest r d
        refs := fun r d =>
          if r = repo then linesOf (bytesOf contents (Tree.find d new.refs))
          else (project contents tree).refs r d
        tag := fun r t =>
          if r = repo then tagOf (Tree.find t new.tags) else (project contents tree).tag r t } := by
  have apart : blobsDir ≠ reposDir := dirs_distinct.2.2.2
  simp only [project, fileAt, setRepo, lookup_setEntry_below, apart, false_and, ite_false, true_and,
    Registry.mk.injEq]
  refine ⟨?_, ?_, ?_⟩ <;> funext r x <;> by_cases same : r = repo <;>
    simp [same, lookup_node]

/-- After `blobs/sha256` is replaced, blob reads come from the new entries
and every repository reads as before. -/
theorem project_setBlobs (contents : Contents) (tree : Node) (entries : Entries) :
    project contents (setBlobs tree entries) =
      { project contents tree with blob := fun hash => bytesOf contents (Tree.find hash entries) } := by
  have apart : reposDir ≠ blobsDir := dirs_distinct.2.2.2.symm
  simp only [project, fileAt, setBlobs, lookup_setEntry_below, apart, false_and, ite_false,
    and_self, ite_true, lookup_one]

/-- A tag entry survives the removal of a manifest exactly when it does not
name that manifest. -/
theorem tagOf_filter (entry : Option Node) (digest : Bytes) :
    tagOf (entry.filter fun node => decide (node ≠ .symlink (target digest))) =
      if tagOf entry = some digest then none else tagOf entry := by
  cases entry with
  | none => rfl
  | some node =>
    cases node with
    | symlink link =>
      by_cases same : link = target digest
      · subst same
        simp [Option.filter, tagOf, parseTarget_target]
      · have other : parseTarget link ≠ some digest := fun parsed =>
          same (target_of_parseTarget parsed)
        simp [Option.filter, tagOf, same, other]
    | file executable size content => simp [Option.filter, tagOf]
    | dir entries => simp [Option.filter, tagOf]

/-- The scan for references finds exactly what the projection shows. -/
theorem referenced_iff {contents : Contents} {tree : Node} (canon : Canonical tree) (hash : Bytes) :
    referenced contents tree hash = true ↔
      ∃ repo digest, hash ∈ (project contents tree).refs repo digest := by
  simp only [referenced, List.any_eq_true, List.contains_iff_mem]
  constructor
  · rintro ⟨⟨repo, repoNode⟩, inRepos, ⟨digest, node⟩, inRefs, listed⟩
    have atRepo : Tree.lookup tree [reposDir, repo] = some repoNode :=
      (find_dirAt tree [reposDir] repo).symm.trans
        (Tree.find_of_mem (canonical_dirAt canon [reposDir]).sorted inRepos)
    have canonRepo : Canonical repoNode := canonical_lookup canon atRepo
    have atEntry : Tree.lookup repoNode [refsDir, digest] = some node :=
      (find_dirAt repoNode [refsDir] digest).symm.trans
        (Tree.find_of_mem (canonical_dirAt canonRepo [refsDir]).sorted inRefs)
    refine ⟨repo, digest, ?_⟩
    have joined := lookup_append tree [reposDir, repo] [refsDir, digest]
    rw [atRepo] at joined
    simp only [project, fileAt]
    simp only [List.cons_append, List.nil_append, Option.bind_some, atEntry] at joined
    rw [joined]
    exact listed
  · rintro ⟨repo, digest, listed⟩
    simp only [project, fileAt] at listed
    have below := lookup_below tree [reposDir] repo [refsDir, digest]
    simp only [List.cons_append, List.nil_append] at below
    rw [below] at listed
    cases atRepo : Tree.find repo (dirAt tree [reposDir]) with
    | none => simp [atRepo, bytesOf, linesOf] at listed
    | some repoNode =>
      have inner : Tree.lookup repoNode [refsDir, digest] =
          Tree.find digest (dirAt repoNode [refsDir]) := (find_dirAt repoNode [refsDir] digest).symm
      rw [atRepo, Option.bind_some, inner] at listed
      cases atEntry : Tree.find digest (dirAt repoNode [refsDir]) with
      | none => simp [atEntry, bytesOf, linesOf] at listed
      | some node =>
        rw [atEntry] at listed
        exact ⟨(repo, repoNode), Tree.mem_of_find atRepo, (digest, node), Tree.mem_of_find atEntry,
          listed⟩

/-- What an accepted manifest push established. -/
theorem manifestRefusal_none {blob : Bytes → Option Bytes} {repo : Bytes} {reference : Reference}
    {bytes : Bytes} {refs : List Bytes}
    (accepted : manifestRefusal blob repo reference bytes refs = none) :
    validName repo = true ∧ (∀ name, reference = .tag name → validTag name = true) ∧
      ∀ hash ∈ refs, validHash hash = true ∧ (blob hash).isSome = true := by
  unfold manifestRefusal at accepted
  split at accepted
  · next validRepo =>
    simp only at accepted
    split at accepted
    · cases accepted
    · next named =>
      split at accepted
      · next present =>
        refine ⟨validRepo, ?_, ?_⟩
        · rintro name rfl
          simp only at named
          split at named
          · assumption
          · cases named
        · intro hash mem
          simpa using List.all_eq_true.mp present hash mem
      · cases accepted
  · cases accepted

/-- A write to a canonical tree shows a client what the registry's rules
say. -/
theorem simulates (contents : Contents) (op : Op) {tree : Node} (canon : Canonical tree) :
    (apply contents op tree).map (project contents) = step op (project contents tree) := by
  cases op with
  | putBlob hash bytes =>
    simp only [apply, step]
    split
    · simp only [Except.map, project_setBlobs, Except.ok.injEq, Registry.mk.injEq, and_true]
      funext other
      rw [Tree.find_insert, assign, blob_eq]
      split
      · exact bytesOf_file contents bytes
      · rfl
    · rfl
  | putManifest repo reference bytes refs =>
    simp only [apply, step]
    cases refusal : manifestRefusal (project contents tree).blob repo reference bytes refs with
    | some error => rfl
    | none =>
      have clean : ∀ hash ∈ refs, 0x0A ∉ hash := fun hash mem =>
        validHash_clean ((manifestRefusal_none refusal).2.2 hash mem).1
      simp only [Except.map, project_setRepo, Except.ok.injEq, Registry.mk.injEq, true_and]
      refine ⟨?_, ?_, ?_⟩
      · funext r d
        by_cases same : r = repo
        · subst same
          simp only [ite_true, true_and, Tree.find_insert, manifest_eq]
          split
          · exact bytesOf_file contents bytes
          · rfl
        · simp [same]
      · funext r d
        by_cases same : r = repo
        · subst same
          simp only [ite_true, true_and, Tree.find_insert, refs_eq]
          split
          · rw [bytesOf_file, linesOf, lines_unlines refs clean]
          · rfl
        · simp [same]
      · funext r t
        by_cases same : r = repo
        · subst same
          simp only [ite_true, true_and, tag_eq]
          cases reference with
          | tag name =>
            simp only [Tree.find_insert, Reference.tag.injEq]
            by_cases named : t = name
            · simp [named, tagOf, parseTarget_target]
            · have other : ¬ name = t := fun eq => named eq.symm
              simp [named, other]
          | digest digest => simp
        · simp [same]
  | deleteManifest repo digest =>
    simp only [apply, step]
    split
    · cases (project contents tree).manifest repo digest with
      | none => rfl
      | some _ =>
        have sorted : Tree.Sorted (repoAt tree repo).tags :=
          (canonical_dirAt canon [reposDir, repo, tagsDir]).sorted
        simp only [Except.map, project_setRepo, Except.ok.injEq, Registry.mk.injEq, true_and]
        refine ⟨?_, ?_, ?_⟩
        · funext r d
          by_cases same : r = repo
          · subst same
            simp only [ite_true, true_and, Tree.find_erase, manifest_eq]
            split <;> rfl
          · simp [same]
        · funext r d
          by_cases same : r = repo
          · subst same
            simp only [ite_true, true_and, Tree.find_erase, refs_eq]
            split <;> rfl
          · simp [same]
        · funext r t
          by_cases same : r = repo
          · subst same
            simp only [ite_true, true_and, tag_eq, find_filter sorted, tagOf_filter]
          · simp [same]
    · rfl
  | deleteBlob hash =>
    simp only [apply, step]
    cases (project contents tree).blob hash with
    | none => rfl
    | some _ =>
      by_cases pinned : ∃ repo digest, hash ∈ (project contents tree).refs repo digest
      · simp [pinned, (referenced_iff canon hash).mpr pinned, Except.map]
      · have free : referenced contents tree hash = false := by
          cases scan : referenced contents tree hash with
          | false => rfl
          | true => exact absurd ((referenced_iff canon hash).mp scan) pinned
        simp only [free, pinned, ite_false, Bool.false_eq_true, Except.map, project_setBlobs,
          Except.ok.injEq, Registry.mk.injEq, and_true]
        funext other
        rw [Tree.find_erase, assign, blob_eq]
        split <;> rfl

end Terrane.Cache.Oci
