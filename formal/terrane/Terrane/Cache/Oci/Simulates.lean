import Terrane.Cache.Oci

/-!
# OCI registry: the tree simulates the registry

Every write of `Terrane.Cache.Oci.apply` replaces one repository's directory
or the entries of `blobs/sha256`. This module shows what each replacement
does to the projection, and from that the main fact: on a canonical tree, a
write is accepted exactly when the registry's rules accept it, and the new
tree projects to the state those rules produce.

## Theorems

* `blob_eq`, `manifest_eq`, `mediaType_eq`, `refs_eq`, `manifestRefs_eq`,
  `subject_eq`, `tag_eq`: each read of the projection is a search of one
  directory's entries.
* `project_setRepo`, `project_setBlobs`: a replaced repository or blob
  directory reads from its new entries, and everything else reads as before.
* `tagOf_filter`: removing a manifest's tags removes exactly the tags that
  name it.
* `referenced_iff`, `manifestReferenced_iff`: the scans of the blob and
  child-manifest reference files match the projection.
* `manifestRefusal_none`: what an accepted manifest push established.
* `simulates`: the tree follows the registry's rules.
-/

namespace Terrane.Cache.Oci

open Terrane.Tree (Entries Canonical lookup_append lookup_dir lookup_one canonical_lookup
  canonical_empty insert_insert find_filter canonical_filter)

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

/-- A media-type read is a search of the repository's `media-types`. -/
theorem mediaType_eq (contents : Contents) (tree : Node) (repo digest : Bytes) :
    (project contents tree).mediaType repo digest =
      bytesOf contents (Tree.find digest (repoAt tree repo).mediaTypes) := by
  rw [repoAt, find_dirAt]
  rfl

/-- A blob reference list read is a search of the repository's `refs`. -/
theorem refs_eq (contents : Contents) (tree : Node) (repo digest : Bytes) :
    (project contents tree).refs repo digest =
      linesOf (bytesOf contents (Tree.find digest (repoAt tree repo).refs)) := by
  rw [repoAt, find_dirAt]
  rfl

/-- A child-manifest reference list read is a search of `manifest-refs`. -/
theorem manifestRefs_eq (contents : Contents) (tree : Node) (repo digest : Bytes) :
    (project contents tree).manifestRefs repo digest =
      linesOf (bytesOf contents (Tree.find digest (repoAt tree repo).manifestRefs)) := by
  rw [repoAt, find_dirAt]
  rfl

/-- A subject read is a search of the repository's `subjects`. -/
theorem subject_eq (contents : Contents) (tree : Node) (repo digest : Bytes) :
    (project contents tree).subject repo digest =
      bytesOf contents (Tree.find digest (repoAt tree repo).subjects) := by
  rw [repoAt, find_dirAt]
  rfl

/-- A tag read is a search of the repository's `tags`. -/
theorem tag_eq (contents : Contents) (tree : Node) (repo name : Bytes) :
    (project contents tree).tag repo name = tagOf (Tree.find name (repoAt tree repo).tags) := by
  rw [repoAt, find_dirAt]
  rfl

/-- Lookups inside a repository's directory node. -/
theorem lookup_node (repo : Repo) (name : Bytes) :
    Tree.lookup repo.node [manifestRefsDir, name] = Tree.find name repo.manifestRefs ∧
      Tree.lookup repo.node [manifestsDir, name] = Tree.find name repo.manifests ∧
      Tree.lookup repo.node [mediaTypesDir, name] = Tree.find name repo.mediaTypes ∧
      Tree.lookup repo.node [refsDir, name] = Tree.find name repo.refs ∧
      Tree.lookup repo.node [subjectsDir, name] = Tree.find name repo.subjects ∧
      Tree.lookup repo.node [tagsDir, name] = Tree.find name repo.tags := by
  have h1 : manifestRefsDir ≠ manifestsDir := by decide
  have h2 : manifestRefsDir ≠ mediaTypesDir := by decide
  have h3 : manifestRefsDir ≠ refsDir := by decide
  have h4 : manifestRefsDir ≠ subjectsDir := by decide
  have h5 : manifestRefsDir ≠ tagsDir := by decide
  have h6 : manifestsDir ≠ mediaTypesDir := by decide
  have h7 : manifestsDir ≠ refsDir := by decide
  have h8 : manifestsDir ≠ subjectsDir := by decide
  have h9 : manifestsDir ≠ tagsDir := by decide
  have h10 : mediaTypesDir ≠ refsDir := by decide
  have h11 : mediaTypesDir ≠ subjectsDir := by decide
  have h12 : mediaTypesDir ≠ tagsDir := by decide
  have h13 : refsDir ≠ subjectsDir := by decide
  have h14 : refsDir ≠ tagsDir := by decide
  have h15 : subjectsDir ≠ tagsDir := by decide
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · rw [Repo.node, lookup_dir]; simp [Tree.find, lookup_one]
  · rw [Repo.node, lookup_dir]; simp [Tree.find, lookup_one, h1]
  · rw [Repo.node, lookup_dir]; simp [Tree.find, lookup_one, h2, h6]
  · rw [Repo.node, lookup_dir]; simp [Tree.find, lookup_one, h3, h7, h10]
  · rw [Repo.node, lookup_dir]; simp [Tree.find, lookup_one, h4, h8, h11, h13]
  · rw [Repo.node, lookup_dir]; simp [Tree.find, lookup_one, h5, h9, h12, h14, h15]

/-- After a repository is replaced, its reads come from the new directories,
and every other repository and every blob reads as before. -/
theorem project_setRepo (contents : Contents) (tree : Node) (repo : Bytes) (new : Repo) :
    project contents (setRepo tree repo new) =
      { blob := (project contents tree).blob
        manifest := fun r d =>
          if r = repo then bytesOf contents (Tree.find d new.manifests)
          else (project contents tree).manifest r d
        mediaType := fun r d =>
          if r = repo then bytesOf contents (Tree.find d new.mediaTypes)
          else (project contents tree).mediaType r d
        refs := fun r d =>
          if r = repo then linesOf (bytesOf contents (Tree.find d new.refs))
          else (project contents tree).refs r d
        manifestRefs := fun r d =>
          if r = repo then linesOf (bytesOf contents (Tree.find d new.manifestRefs))
          else (project contents tree).manifestRefs r d
        subject := fun r d =>
          if r = repo then bytesOf contents (Tree.find d new.subjects)
          else (project contents tree).subject r d
        tag := fun r t =>
          if r = repo then tagOf (Tree.find t new.tags) else (project contents tree).tag r t } := by
  have apart : blobsDir ≠ reposDir := by decide
  simp only [project, fileAt, setRepo, lookup_setEntry_below, apart, false_and, ite_false, true_and,
    Registry.mk.injEq]
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩ <;> funext r x <;> by_cases same : r = repo <;>
    simp [same, lookup_node]

/-- After `blobs/sha256` is replaced, blob reads come from the new entries
and every repository reads as before. -/
theorem project_setBlobs (contents : Contents) (tree : Node) (entries : Entries) :
    project contents (setBlobs tree entries) =
      { project contents tree with blob := fun hash => bytesOf contents (Tree.find hash entries) } := by
  have apart : reposDir ≠ blobsDir := by decide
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

/-- The scan for blob references finds exactly what the projection shows. -/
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

/-- The scan for child-manifest references in a repository finds exactly what
the projection shows. -/
theorem manifestReferenced_iff {contents : Contents} {tree : Node} (canon : Canonical tree)
    (repo digest : Bytes) :
    manifestReferenced contents tree repo digest = true ↔
      ∃ parent, digest ∈ (project contents tree).manifestRefs repo parent := by
  simp only [manifestReferenced, List.any_eq_true, List.contains_iff_mem]
  have sorted : Tree.Sorted (repoAt tree repo).manifestRefs :=
    (canonical_dirAt canon [reposDir, repo, manifestRefsDir]).sorted
  constructor
  · rintro ⟨⟨parent, node⟩, inDir, listed⟩
    have found : Tree.find parent (repoAt tree repo).manifestRefs = some node :=
      Tree.find_of_mem sorted inDir
    refine ⟨parent, ?_⟩
    rw [manifestRefs_eq, found]
    exact listed
  · rintro ⟨parent, listed⟩
    rw [manifestRefs_eq] at listed
    cases found : Tree.find parent (repoAt tree repo).manifestRefs with
    | none => simp [found, bytesOf, linesOf] at listed
    | some node =>
      rw [found] at listed
      exact ⟨(parent, node), Tree.mem_of_find found, listed⟩

/-- What an accepted manifest push established. -/
theorem manifestRefusal_none {blob : Bytes → Option Bytes} {manifest : Bytes → Option Bytes}
    {manifestRefsOf : Bytes → List Bytes} {pinnedAsChild : Bool} {repo : Bytes}
    {reference : Reference} {bytes : Bytes} {refs manifestRefs : List Bytes}
    {subject : Option Bytes}
    (accepted : manifestRefusal blob manifest manifestRefsOf pinnedAsChild repo reference bytes
      refs manifestRefs subject = none) :
    validName repo = true ∧
      (∀ name, reference = .tag name → validTag name = true) ∧
      (∀ hash ∈ refs, validHash hash = true ∧ (blob hash).isSome = true) ∧
      (∀ child ∈ manifestRefs, (parseDigest child).isSome = true ∧
        child ≠ digestOf bytes ∧ (manifest child).isSome = true ∧
        (manifestRefsOf child).isEmpty = true) ∧
      (manifestRefs ≠ [] → pinnedAsChild = false) ∧
      (∀ s, subject = some s → (parseDigest s).isSome = true ∧ s ≠ digestOf bytes) := by
  unfold manifestRefusal at accepted
  split at accepted
  · next validRepo =>
    dsimp only at accepted
    split at accepted
    · cases accepted
    · next named =>
      split at accepted
      · cases accepted
      · next hSubj =>
        split at accepted
        · cases accepted
        · next hBlobs =>
          split at accepted
          · cases accepted
          · next hChildDig =>
            split at accepted
            · cases accepted
            · next hChildPres =>
              split at accepted
              · cases accepted
              · next hPin =>
                refine ⟨validRepo, ?_, ?_, ?_, ?_, ?_⟩
                · rintro name rfl
                  simp only at named
                  split at named
                  · assumption
                  · cases named
                · intro hash mem
                  have allBlobs : (refs.all fun hash => validHash hash && (blob hash).isSome) = true := by
                    cases hb : (refs.all fun hash => validHash hash && (blob hash).isSome)
                    · simp [hb] at hBlobs
                    · rfl
                  simpa using List.all_eq_true.mp allBlobs hash mem
                · intro child mem
                  have allDigests : (manifestRefs.all fun child => (parseDigest child).isSome) = true := by
                    cases hc : (manifestRefs.all fun child => (parseDigest child).isSome)
                    · simp [hc] at hChildDig
                    · rfl
                  have allPresent : (manifestRefs.all fun child =>
                      decide (child ≠ digestOf bytes) && (manifest child).isSome &&
                        (manifestRefsOf child).isEmpty) = true := by
                    cases hp : (manifestRefs.all fun child =>
                        decide (child ≠ digestOf bytes) && (manifest child).isSome &&
                          (manifestRefsOf child).isEmpty)
                    · simp only [hp] at hChildPres; simp at hChildPres
                    · rfl
                  have hd := List.all_eq_true.mp allDigests child mem
                  have hp := List.all_eq_true.mp allPresent child mem
                  simp only [Bool.and_eq_true, decide_eq_true_eq] at hp
                  exact ⟨hd, hp.1.1, hp.1.2, hp.2⟩
                · intro nonempty
                  have hne : manifestRefs.isEmpty = false := List.isEmpty_eq_false_iff.mpr nonempty
                  cases hp : pinnedAsChild with
                  | false => rfl
                  | true => simp [hne, hp] at hPin
                · rintro s rfl
                  simp only [Option.all_some, Bool.not_eq_true', Bool.and_eq_false_iff,
                    decide_eq_false_iff_not, not_or, Bool.not_eq_false] at hSubj
                  exact ⟨hSubj.1, fun hEq => hSubj.2 (by simp [hEq])⟩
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
  | putManifest repo reference bytes mediaType refs manifestRefs subject =>
    simp only [apply, step]
    have pinnedEq : manifestReferenced contents tree repo (digestOf bytes) =
        @decide (∃ parent, digestOf bytes ∈ (project contents tree).manifestRefs repo parent)
          (Classical.propDecidable _) := by
      cases h : manifestReferenced contents tree repo (digestOf bytes) with
      | true =>
        have ex := (manifestReferenced_iff canon repo (digestOf bytes)).mp h
        simp [ex]
      | false =>
        have nex : ¬ ∃ parent, digestOf bytes ∈ (project contents tree).manifestRefs repo parent := by
          intro ex
          rw [(manifestReferenced_iff canon repo (digestOf bytes)).mpr ex] at h
          cases h
        simp [nex]
    rw [pinnedEq]
    cases refusal : manifestRefusal (project contents tree).blob
        ((project contents tree).manifest repo) ((project contents tree).manifestRefs repo)
        (@decide (∃ parent, digestOf bytes ∈ (project contents tree).manifestRefs repo parent)
          (Classical.propDecidable _))
        repo reference bytes refs manifestRefs subject with
    | some error => rfl
    | none =>
      have accepted := manifestRefusal_none refusal
      cases hExist : ((project contents tree).manifest repo (digestOf bytes)).isSome with
      | true =>
        simp only [↓reduceIte, Except.map, project_setRepo, Except.ok.injEq,
          Registry.mk.injEq, true_and]
        refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
        · funext r d; by_cases same : r = repo <;> simp [same, manifest_eq]
        · funext r d; by_cases same : r = repo <;> simp [same, mediaType_eq]
        · funext r d; by_cases same : r = repo <;> simp [same, refs_eq]
        · funext r d; by_cases same : r = repo <;> simp [same, manifestRefs_eq]
        · funext r d; by_cases same : r = repo <;> simp [same, subject_eq]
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
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte]
        have cleanRefs : ∀ hash ∈ refs, 0x0A ∉ hash := fun hash mem =>
          validHash_clean (accepted.2.2.1 hash mem).1
        have cleanMRefs : ∀ child ∈ manifestRefs, 0x0A ∉ child := fun child mem => by
          have parsed := (accepted.2.2.2.1 child mem).1
          cases hp : parseDigest child with
          | none => simp [hp] at parsed
          | some h => exact parseDigest_clean hp
        simp only [Except.map, project_setRepo, Except.ok.injEq, Registry.mk.injEq, true_and]
        refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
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
            simp only [ite_true, true_and, Tree.find_insert, mediaType_eq]
            split
            · exact bytesOf_file contents mediaType
            · rfl
          · simp [same]
        · funext r d
          by_cases same : r = repo
          · subst same
            simp only [ite_true, true_and, Tree.find_insert, refs_eq]
            split
            · rw [bytesOf_file, linesOf, lines_unlines refs cleanRefs]
            · rfl
          · simp [same]
        · funext r d
          by_cases same : r = repo
          · subst same
            simp only [ite_true, true_and, manifestRefs_eq]
            cases hEmpty : manifestRefs.isEmpty with
            | true =>
              have hNil : manifestRefs = [] := List.isEmpty_iff.mp hEmpty
              subst hNil
              simp only [ite_true, Tree.find_erase]
              split
              · rfl
              · rfl
            | false =>
              simp only [Bool.false_eq_true, ite_false, Tree.find_insert]
              split
              · rw [bytesOf_file, linesOf, lines_unlines manifestRefs cleanMRefs]
              · rfl
          · simp [same]
        · funext r d
          by_cases same : r = repo
          · subst same
            simp only [ite_true, true_and, subject_eq]
            cases subject with
            | none =>
              simp only [Tree.find_erase]
              split <;> rfl
            | some s =>
              simp only [Tree.find_insert]
              split
              · exact bytesOf_file contents s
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
    · split
      · cases (project contents tree).manifest repo digest with
        | none => rfl
        | some _ =>
          by_cases pinned : ∃ parent, digest ∈ (project contents tree).manifestRefs repo parent
          · simp [pinned, (manifestReferenced_iff canon repo digest).mpr pinned, Except.map]
          · have free : manifestReferenced contents tree repo digest = false := by
              cases scan : manifestReferenced contents tree repo digest with
              | false => rfl
              | true => exact absurd ((manifestReferenced_iff canon repo digest).mp scan) pinned
            have sorted : Tree.Sorted (repoAt tree repo).tags :=
              (canonical_dirAt canon [reposDir, repo, tagsDir]).sorted
            simp only [free, pinned, ite_false, Bool.false_eq_true, Except.map, project_setRepo,
              Except.ok.injEq, Registry.mk.injEq, true_and]
            refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
            · funext r d
              by_cases same : r = repo
              · subst same; simp only [ite_true, true_and, Tree.find_erase, manifest_eq]; split <;> rfl
              · simp [same]
            · funext r d
              by_cases same : r = repo
              · subst same; simp only [ite_true, true_and, Tree.find_erase, mediaType_eq]; split <;> rfl
              · simp [same]
            · funext r d
              by_cases same : r = repo
              · subst same; simp only [ite_true, true_and, Tree.find_erase, refs_eq]; split <;> rfl
              · simp [same]
            · funext r d
              by_cases same : r = repo
              · subst same; simp only [ite_true, true_and, Tree.find_erase, manifestRefs_eq]; split <;> rfl
              · simp [same]
            · funext r d
              by_cases same : r = repo
              · subst same; simp only [ite_true, true_and, Tree.find_erase, subject_eq]; split <;> rfl
              · simp [same]
            · funext r t
              by_cases same : r = repo
              · subst same; simp only [ite_true, true_and, tag_eq, find_filter sorted, tagOf_filter]
              · simp [same]
      · rfl
    · rfl
  | deleteTag repo name =>
    simp only [apply, step]
    split
    · split
      · cases (project contents tree).tag repo name with
        | none => rfl
        | some _ =>
          simp only [Except.map, project_setRepo, Except.ok.injEq, Registry.mk.injEq, true_and]
          refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
          · funext r d; by_cases same : r = repo <;> simp [same, manifest_eq]
          · funext r d; by_cases same : r = repo <;> simp [same, mediaType_eq]
          · funext r d; by_cases same : r = repo <;> simp [same, refs_eq]
          · funext r d; by_cases same : r = repo <;> simp [same, manifestRefs_eq]
          · funext r d; by_cases same : r = repo <;> simp [same, subject_eq]
          · funext r t
            by_cases same : r = repo
            · subst same; simp only [ite_true, true_and, Tree.find_erase, tag_eq]; split <;> rfl
            · simp [same]
      · rfl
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
