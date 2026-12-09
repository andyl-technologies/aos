import Terrane.Cache.Oci.Simulates

/-!
# OCI registry: the invariant and what follows from it

The registry surface is lawful: its writes keep a tree canonical and its
projection sound, and a client sees exactly what the registry's rules
produce. The theorems an implementer and a client rely on follow, and
`check` decides the invariant for a tree that came from elsewhere.

## Theorems

* `step_sound`, `apply_canonical`, `lawful`: the surface is
  `Surface.Lawful` for the registry's rules `step`.
* `pull_by_digest`, `getBlob_digest`: bytes served for a digest have that
  digest.
* `pull_after_push`, `tag_stable`: a tag names the manifest last pushed to
  it (with its persisted `Content-Type`), until that manifest or tag is
  deleted.
* `blobs_present`, `childManifests_present`: after any sequence of accepted
  writes, every blob a present manifest references and every child manifest a
  present image index references is present.
* `deleteBlob_referenced`, `deleteManifest_referenced`,
  `deleteManifest_untags`: a referenced blob or referenced child manifest
  cannot be deleted, and deleting a manifest leaves no tag pointing at it.
* `mount_free`, `mount_miss_fallback`, `blob_shared`: a mount changes nothing,
  a mount miss returns `uploadFallback` (`202 Accepted`), and a blob read does
  not depend on the repository named.
* `mem_tags`: the tag listing is exactly the tags that resolve.
* `check_sound`: a tree the executable check accepts is well formed.
-/

namespace Terrane.Cache.Oci

open Terrane.Tree (Entries Canonical lookup_append lookup_dir lookup_one canonical_lookup
  canonical_empty insert_insert find_filter canonical_filter)

/-! ## Lawfulness -/

/-- The registry's rules keep a sound state sound. -/
theorem step_sound {op : Op} {registry registry' : Registry} (sound : Sound registry)
    (stepped : step op registry = .ok registry') : Sound registry' := by
  cases op with
  | putBlob hash bytes =>
    simp only [step] at stepped
    split at stepped
    · next named =>
      cases stepped
      refine ⟨fun other stored found => ?_, sound.manifests, sound.tags,
        fun repo digest other present listed => ?_, sound.refsExist, sound.manifestRefsExist,
        sound.manifestComplete, sound.subjectsExist, sound.subjectsValid, sound.mediaTypesExist⟩
      · simp only [assign] at found
        split at found
        · next same =>
          cases found
          rw [same, named]
        · exact sound.blobs other stored found
      · have before := sound.complete repo digest other present listed
        simp only [assign]
        split
        · rfl
        · exact before
    · cases stepped
  | putManifest repo reference bytes mediaType refs manifestRefs subject =>
    simp only [step] at stepped
    split at stepped
    · cases stepped
    · next accepted =>
      split at stepped
      · next alreadyPresent =>
        cases stepped
        refine ⟨sound.blobs, sound.manifests, fun r t d bound => ?_, sound.complete,
          sound.refsExist, sound.manifestRefsExist, sound.manifestComplete,
          sound.subjectsExist, sound.subjectsValid, sound.mediaTypesExist⟩
        simp only at bound
        split at bound
        · next same =>
          cases bound
          rw [same.1]
          exact alreadyPresent
        · exact sound.tags r t d bound
      · cases stepped
        have ok := manifestRefusal_none accepted
        have checkedBlobs := ok.2.2.1
        have checkedMRefs := ok.2.2.2.1
        have notPinned := ok.2.2.2.2.1
        have checkedSubj := ok.2.2.2.2.2
        refine ⟨sound.blobs, fun r d stored found => ?_, fun r t d bound => ?_,
          fun r d hash present listed => ?_, fun r d absent => ?_, fun r d absent => ?_,
          fun r d child present listed => ?_, fun r d absent => ?_,
          fun r d s hSubj => ?_, fun r d absent => ?_⟩
        · simp only at found
          split at found
          · next same =>
            cases found
            exact same.2
          · exact sound.manifests r d stored found
        · simp only at bound ⊢
          split at bound
          · next same =>
            cases bound
            simp [same.1]
          · have before := sound.tags r t d bound
            split
            · rfl
            · exact before
        · simp only at present listed
          split at listed
          · exact (checkedBlobs hash listed).2
          · next other =>
            simp only [other, ↓reduceIte] at present
            exact sound.complete r d hash present listed
        · simp only at absent ⊢
          split at absent
          · simp at absent
          · next other =>
            simp only [other, ↓reduceIte]
            exact sound.refsExist r d absent
        · simp only at absent ⊢
          split at absent
          · simp at absent
          · next other =>
            simp only [other, ↓reduceIte]
            exact sound.manifestRefsExist r d absent
        · simp only at present listed ⊢
          split at listed
          · next same =>
            obtain ⟨rfl, rfl⟩ := same
            have childOk := checkedMRefs child listed
            simp only [childOk.2.1, and_false, ↓reduceIte]
            exact ⟨childOk.2.2.1, childOk.2.2.2⟩
          · next other =>
            simp only [other, ↓reduceIte] at present
            have before := sound.manifestComplete r d child present listed
            by_cases hitChild : r = repo ∧ child = digestOf bytes
            · obtain ⟨rfl, rfl⟩ := hitChild
              simp only [and_self, ↓reduceIte, Option.isSome_some, true_and]
              cases hEmpty : manifestRefs.isEmpty with
              | true => rfl
              | false =>
                have hNe : manifestRefs ≠ [] := List.isEmpty_eq_false_iff.mp hEmpty
                have hNotPin := notPinned hNe
                have hPin : ∃ parent, digestOf bytes ∈ registry.manifestRefs r parent := ⟨d, listed⟩
                simp [hPin] at hNotPin
            · simp only [hitChild, ↓reduceIte]
              exact before
        · simp only at absent ⊢
          split at absent
          · simp at absent
          · next other =>
            simp only [other, ↓reduceIte]
            exact sound.subjectsExist r d absent
        · simp only at hSubj
          split at hSubj
          · next same =>
            obtain ⟨rfl, rfl⟩ := same
            exact checkedSubj s hSubj
          · exact sound.subjectsValid r d s hSubj
        · simp only at absent ⊢
          split at absent
          · simp at absent
          · next other =>
            simp only [other, ↓reduceIte]
            exact sound.mediaTypesExist r d absent
  | deleteManifest repo digest =>
    simp only [step] at stepped
    split at stepped
    · split at stepped
      · split at stepped
        · split at stepped
          · cases stepped
          · next notPinned =>
            cases stepped
            refine ⟨sound.blobs, fun r d stored found => ?_, fun r t d bound => ?_,
              fun r d hash present listed => ?_, fun r d absent => ?_, fun r d absent => ?_,
              fun r d child present listed => ?_, fun r d absent => ?_,
              fun r d s hSubj => ?_, fun r d absent => ?_⟩
            · simp only at found
              split at found
              · cases found
              · exact sound.manifests r d stored found
            · simp only at bound ⊢
              split at bound
              · cases bound
              · next kept =>
                have before := sound.tags r t d bound
                have other : ¬ (r = repo ∧ d = digest) := fun same =>
                  kept ⟨same.1, by rw [bound, same.2]⟩
                simp only [other, ↓reduceIte]
                exact before
            · simp only at present listed
              split at listed
              · cases listed
              · next other =>
                simp only [other, ↓reduceIte] at present
                exact sound.complete r d hash present listed
            · simp only at absent ⊢
              split
              · rfl
              · next other =>
                simp only [other, ↓reduceIte] at absent
                exact sound.refsExist r d absent
            · simp only at absent ⊢
              split
              · rfl
              · next other =>
                simp only [other, ↓reduceIte] at absent
                exact sound.manifestRefsExist r d absent
            · simp only at present listed ⊢
              split at listed
              · cases listed
              · next other =>
                simp only [other, ↓reduceIte] at present
                have childNotDeleted : ¬ (r = repo ∧ child = digest) := fun same => by
                  obtain ⟨rfl, rfl⟩ := same
                  exact notPinned ⟨d, listed⟩
                simp only [childNotDeleted, ↓reduceIte]
                exact sound.manifestComplete r d child present listed
            · simp only at absent ⊢
              split
              · rfl
              · next other =>
                simp only [other, ↓reduceIte] at absent
                exact sound.subjectsExist r d absent
            · simp only at hSubj
              split at hSubj
              · cases hSubj
              · exact sound.subjectsValid r d s hSubj
            · simp only at absent ⊢
              split
              · rfl
              · next other =>
                simp only [other, ↓reduceIte] at absent
                exact sound.mediaTypesExist r d absent
        · cases stepped
      · cases stepped
    · cases stepped
  | deleteTag repo name =>
    simp only [step] at stepped
    split at stepped
    · split at stepped
      · split at stepped
        · cases stepped
          refine ⟨sound.blobs, sound.manifests, fun r t d bound => ?_, sound.complete,
            sound.refsExist, sound.manifestRefsExist, sound.manifestComplete,
            sound.subjectsExist, sound.subjectsValid, sound.mediaTypesExist⟩
          simp only at bound
          split at bound
          · cases bound
          · exact sound.tags r t d bound
        · cases stepped
      · cases stepped
    · cases stepped
  | deleteBlob hash =>
    simp only [step] at stepped
    split at stepped
    · split at stepped
      · cases stepped
      · next free =>
        cases stepped
        refine ⟨fun other stored found => ?_, sound.manifests, sound.tags,
          fun repo digest other present listed => ?_, sound.refsExist, sound.manifestRefsExist,
          sound.manifestComplete, sound.subjectsExist, sound.subjectsValid, sound.mediaTypesExist⟩
        · simp only [assign] at found
          split at found
          · cases found
          · exact sound.blobs other stored found
        · have distinct : other ≠ hash := fun same => free ⟨repo, digest, same ▸ listed⟩
          simp only [assign, distinct, ite_false]
          exact sound.complete repo digest other present listed
    · cases stepped

/-- A repository's directory node is canonical when its six directories are. -/
theorem canonical_node {repo : Repo}
    (manifestRefs : Canonical (.dir repo.manifestRefs))
    (manifests : Canonical (.dir repo.manifests))
    (mediaTypes : Canonical (.dir repo.mediaTypes))
    (refs : Canonical (.dir repo.refs))
    (subjects : Canonical (.dir repo.subjects))
    (tags : Canonical (.dir repo.tags)) :
    Canonical repo.node := by
  refine .dir _ ?_ ?_ ?_
  · refine List.Pairwise.cons ?_ (List.Pairwise.cons ?_ (List.Pairwise.cons ?_
      (List.Pairwise.cons ?_ (List.Pairwise.cons ?_ (List.Pairwise.cons ?_ List.Pairwise.nil)))))
    · intro entry mem
      simp only [List.mem_cons, List.not_mem_nil, or_false] at mem
      rcases mem with rfl | rfl | rfl | rfl | rfl <;> (dsimp only; decide)
    · intro entry mem
      simp only [List.mem_cons, List.not_mem_nil, or_false] at mem
      rcases mem with rfl | rfl | rfl | rfl <;> (dsimp only; decide)
    · intro entry mem
      simp only [List.mem_cons, List.not_mem_nil, or_false] at mem
      rcases mem with rfl | rfl | rfl <;> (dsimp only; decide)
    · intro entry mem
      simp only [List.mem_cons, List.not_mem_nil, or_false] at mem
      rcases mem with rfl | rfl <;> (dsimp only; decide)
    · intro entry mem
      simp only [List.mem_cons, List.not_mem_nil, or_false] at mem
      subst mem
      dsimp only
      decide
    · intro entry mem
      cases mem
  · intro name node mem
    simp only [List.mem_cons, Prod.mk.injEq, List.not_mem_nil, or_false] at mem
    rcases mem with ⟨rfl, _⟩ | ⟨rfl, _⟩ | ⟨rfl, _⟩ | ⟨rfl, _⟩ | ⟨rfl, _⟩ | ⟨rfl, _⟩ <;> decide
  · intro name node mem
    simp only [List.mem_cons, Prod.mk.injEq, List.not_mem_nil, or_false] at mem
    rcases mem with ⟨_, rfl⟩ | ⟨_, rfl⟩ | ⟨_, rfl⟩ | ⟨_, rfl⟩ | ⟨_, rfl⟩ | ⟨_, rfl⟩ <;> assumption

/-- An accepted write keeps the tree canonical. -/
theorem apply_canonical {contents : Contents} {op : Op} {tree tree' : Node} (canon : Canonical tree)
    (applied : apply contents op tree = .ok tree') : Canonical tree' := by
  have validBlobs : validName blobsDir = true := by decide
  have validSha : validName sha256Dir = true := by decide
  have validRepos : validName reposDir = true := by decide
  have mRefs := fun repo => canonical_dirAt canon [reposDir, repo, manifestRefsDir]
  have manifests := fun repo => canonical_dirAt canon [reposDir, repo, manifestsDir]
  have mediaTypes := fun repo => canonical_dirAt canon [reposDir, repo, mediaTypesDir]
  have refsDirs := fun repo => canonical_dirAt canon [reposDir, repo, refsDir]
  have subjects := fun repo => canonical_dirAt canon [reposDir, repo, subjectsDir]
  have tags := fun repo => canonical_dirAt canon [reposDir, repo, tagsDir]
  have blobs := canonical_dirAt canon [blobsDir, sha256Dir]
  cases op with
  | putBlob hash bytes =>
    simp only [apply] at applied
    split at applied
    · next named =>
      cases applied
      refine canonical_setEntry canon validBlobs validSha (Tree.canonical_insert blobs ?_ (.file _ _ _))
      rw [named]
      exact validName_of_validHash (validHash_sha256Hex bytes)
    · cases applied
  | putManifest repo reference bytes mediaType refs manifestRefs subject =>
    simp only [apply] at applied
    split at applied
    · cases applied
    · next accepted =>
      obtain ⟨validRepo, validTags, _⟩ := manifestRefusal_none accepted
      split at applied
      · cases applied
        refine canonical_setEntry canon validRepos validRepo
          (canonical_node (mRefs repo) (manifests repo) (mediaTypes repo) (refsDirs repo)
            (subjects repo) ?_)
        cases reference with
        | tag name =>
          exact Tree.canonical_insert (tags repo) (validName_of_validTag (validTags name rfl))
            (.symlink _)
        | digest _ => exact tags repo
      · cases applied
        refine canonical_setEntry canon validRepos validRepo (canonical_node ?_ ?_ ?_ ?_ ?_ ?_)
        · split
          · exact Tree.canonical_erase (digestOf bytes) (mRefs repo)
          · exact Tree.canonical_insert (mRefs repo) (validName_digestOf bytes) (.file _ _ _)
        · exact Tree.canonical_insert (manifests repo) (validName_digestOf bytes) (.file _ _ _)
        · exact Tree.canonical_insert (mediaTypes repo) (validName_digestOf bytes) (.file _ _ _)
        · exact Tree.canonical_insert (refsDirs repo) (validName_digestOf bytes) (.file _ _ _)
        · cases subject with
          | some s => exact Tree.canonical_insert (subjects repo) (validName_digestOf bytes) (.file _ _ _)
          | none => exact Tree.canonical_erase (digestOf bytes) (subjects repo)
        · cases reference with
          | tag name =>
            exact Tree.canonical_insert (tags repo) (validName_of_validTag (validTags name rfl))
              (.symlink _)
          | digest digest => exact tags repo
  | deleteManifest repo digest =>
    simp only [apply] at applied
    split at applied
    · next validRepo =>
      split at applied
      · split at applied
        · split at applied
          · cases applied
          · cases applied
            exact canonical_setEntry canon validRepos validRepo
              (canonical_node
                (Tree.canonical_erase digest (mRefs repo))
                (Tree.canonical_erase digest (manifests repo))
                (Tree.canonical_erase digest (mediaTypes repo))
                (Tree.canonical_erase digest (refsDirs repo))
                (Tree.canonical_erase digest (subjects repo))
                (canonical_filter (tags repo) _))
        · cases applied
      · cases applied
    · cases applied
  | deleteTag repo name =>
    simp only [apply] at applied
    split at applied
    · next validRepo =>
      split at applied
      · split at applied
        · cases applied
          exact canonical_setEntry canon validRepos validRepo
            (canonical_node (mRefs repo) (manifests repo) (mediaTypes repo) (refsDirs repo)
              (subjects repo) (Tree.canonical_erase name (tags repo)))
        · cases applied
      · cases applied
    · cases applied
  | deleteBlob hash =>
    simp only [apply] at applied
    split at applied
    · split at applied
      · cases applied
      · cases applied
        exact canonical_setEntry canon validBlobs validSha (Tree.canonical_erase hash blobs)
    · cases applied

/-- The surface is lawful: writes keep the tree well formed, and a client
sees exactly what the registry's rules produce. -/
theorem lawful (contents : Contents) : Surface.Lawful (surface contents) where
  preserves := by
    intro op tree tree' wellFormed applied
    have applied' : apply contents op tree = .ok tree' := applied
    refine ⟨apply_canonical wellFormed.1 applied', step_sound (op := op) wellFormed.2 ?_⟩
    have sim := simulates contents op wellFormed.1
    rw [applied'] at sim
    exact sim.symm
  simulates := fun op tree wellFormed => simulates contents op wellFormed.1

/-! ## Reads and writes -/

/-- A blob that is served has the hash asked for. -/
theorem getBlob_digest {registry : Registry} (sound : Sound registry) {hash bytes : Bytes}
    (served : getBlob registry hash = some bytes) : sha256Hex bytes = hash :=
  (sound.blobs hash bytes served).symm

/-- A manifest pulled by digest has that digest. -/
theorem pull_by_digest {registry : Registry} (sound : Sound registry)
    {repo digest found bytes mediaType : Bytes}
    (served : getManifest registry repo (.digest digest) = some (found, bytes, mediaType)) :
    found = digest ∧ digestOf bytes = digest := by
  simp only [getManifest, Option.map_eq_some_iff, Prod.mk.injEq] at served
  obtain ⟨stored, present, rfl, rfl, _⟩ := served
  exact ⟨rfl, (sound.manifests repo _ _ present).symm⟩

/-- A pull by tag, right after a fresh push to that tag, returns the manifest
and persisted `Content-Type` pushed. -/
theorem pull_after_push {registry registry' : Registry} {repo name bytes mediaType : Bytes}
    {refs manifestRefs : List Bytes} {subject : Option Bytes}
    (fresh : registry.manifest repo (digestOf bytes) = none)
    (pushed : step (.putManifest repo (.tag name) bytes mediaType refs manifestRefs subject)
      registry = .ok registry') :
    getManifest registry' repo (.tag name) = some (digestOf bytes, bytes, mediaType) := by
  simp only [step, fresh, Option.isSome_none, Bool.false_eq_true, ↓reduceIte] at pushed
  split at pushed
  · cases pushed
  · cases pushed
    simp [getManifest]

/-- Immutability of already-stored manifests: re-pushing an already-stored
manifest digest `d` (even with arbitrary bogus `refs`, `manifestRefs`, or
`subject`) NEVER modifies `manifest`, `mediaType`, `refs`, `manifestRefs`, or
`subject` for `d`, closing the `refs/<d>` overwrite + `deleteBlob` exploit. -/
theorem reput_manifest_preserves_refs {registry registry' : Registry}
    {repo : Bytes} {reference : Reference} {bytes mediaType : Bytes}
    {refs manifestRefs : List Bytes} {subject : Option Bytes} {existing : Bytes}
    (present : registry.manifest repo (digestOf bytes) = some existing)
    (pushed : step (.putManifest repo reference bytes mediaType refs manifestRefs subject)
      registry = .ok registry') :
    registry'.manifest = registry.manifest ∧
      registry'.mediaType = registry.mediaType ∧
      registry'.refs = registry.refs ∧
      registry'.manifestRefs = registry.manifestRefs ∧
      registry'.subject = registry.subject := by
  simp only [step, present, Option.isSome_some, ↓reduceIte] at pushed
  split at pushed
  · cases pushed
  · cases pushed
    exact ⟨rfl, rfl, rfl, rfl, rfl⟩

/-- A tag keeps naming the same manifest through every write except a push
to that tag, deletion of that tag, or deletion of that manifest. -/
theorem tag_stable {op : Op} {registry registry' : Registry} {repo name digest : Bytes}
    (bound : registry.tag repo name = some digest) (stepped : step op registry = .ok registry')
    (notPushed : ∀ bytes mediaType refs manifestRefs subject,
      op ≠ .putManifest repo (.tag name) bytes mediaType refs manifestRefs subject)
    (notDeleted : op ≠ .deleteManifest repo digest)
    (notUntagged : op ≠ .deleteTag repo name) : registry'.tag repo name = some digest := by
  cases op with
  | putBlob hash bytes =>
    simp only [step] at stepped
    split at stepped
    · cases stepped
      exact bound
    · cases stepped
  | putManifest r reference bytes mediaType refs manifestRefs subject =>
    simp only [step] at stepped
    split at stepped
    · cases stepped
    · split at stepped
      · cases stepped
        have other : ¬ (repo = r ∧ reference = .tag name) := fun same =>
          notPushed bytes mediaType refs manifestRefs subject (by rw [same.1, same.2])
        simp [other, bound]
      · cases stepped
        have other : ¬ (repo = r ∧ reference = .tag name) := fun same =>
          notPushed bytes mediaType refs manifestRefs subject (by rw [same.1, same.2])
        simp [other, bound]
  | deleteManifest r d =>
    simp only [step] at stepped
    split at stepped
    · split at stepped
      · split at stepped
        · split at stepped
          · cases stepped
          · cases stepped
            have other : ¬ (repo = r ∧ registry.tag repo name = some d) := fun same =>
              notDeleted (by
                have eq := same.2
                rw [bound] at eq
                rw [same.1, Option.some.inj eq])
            simp only [other, ↓reduceIte]
            exact bound
        · cases stepped
      · cases stepped
    · cases stepped
  | deleteTag r t =>
    simp only [step] at stepped
    split at stepped
    · split at stepped
      · split at stepped
        · cases stepped
          have other : ¬ (repo = r ∧ name = t) := fun same =>
            notUntagged (by rw [same.1, same.2])
          simp only [other, ↓reduceIte]
          exact bound
        · cases stepped
      · cases stepped
    · cases stepped
  | deleteBlob hash =>
    simp only [step] at stepped
    split at stepped
    · split at stepped
      · cases stepped
      · cases stepped
        exact bound
    · cases stepped

/-- Deleting a blob that some manifest references is refused. -/
theorem deleteBlob_referenced {registry : Registry} {repo digest hash : Bytes}
    (listed : hash ∈ registry.refs repo digest) (registry' : Registry) :
    step (.deleteBlob hash) registry ≠ .ok registry' := by
  have pinned : ∃ repo digest, hash ∈ registry.refs repo digest := ⟨repo, digest, listed⟩
  simp only [step]
  split
  · simp [pinned]
  · simp

/-- Deleting a child manifest that an image index in the same repository
references is refused. -/
theorem deleteManifest_referenced {registry : Registry} {repo parent digest : Bytes}
    (listed : digest ∈ registry.manifestRefs repo parent) (registry' : Registry) :
    step (.deleteManifest repo digest) registry ≠ .ok registry' := by
  have pinned : ∃ parent, digest ∈ registry.manifestRefs repo parent := ⟨parent, listed⟩
  simp only [step]
  split
  · split
    · split
      · simp
      · simp
    · simp
  · simp

/-- Deleting a manifest leaves no tag of its repository pointing at it. -/
theorem deleteManifest_untags {registry registry' : Registry} {repo digest : Bytes}
    (deleted : step (.deleteManifest repo digest) registry = .ok registry') (name : Bytes) :
    registry'.tag repo name ≠ some digest := by
  simp only [step] at deleted
  split at deleted
  · split at deleted
    · split at deleted
      · split at deleted
        · cases deleted
        · cases deleted
          by_cases bound : registry.tag repo name = some digest <;> simp [bound]
      · cases deleted
    · cases deleted
  · cases deleted

/-- After any sequence of accepted writes to a well-formed tree, every blob a
present manifest references is present. A pull that got a manifest can get
every layer. -/
theorem blobs_present {contents : Contents} {ops : List Op} {tree tree' : Node}
    (wellFormed : WellFormed contents tree)
    (ran : Surface.run (surface contents) ops tree = .ok tree') {repo digest hash : Bytes}
    (present : ((project contents tree').manifest repo digest).isSome = true)
    (listed : hash ∈ (project contents tree').refs repo digest) :
    (getBlob (project contents tree') hash).isSome = true :=
  (Surface.run_preserves (lawful contents) ops wellFormed ran).2.complete repo digest hash present
    listed

/-- After any sequence of accepted writes to a well-formed tree, every child
manifest referenced by a present image index is present in that repository. -/
theorem childManifests_present {contents : Contents} {ops : List Op} {tree tree' : Node}
    (wellFormed : WellFormed contents tree)
    (ran : Surface.run (surface contents) ops tree = .ok tree') {repo digest child : Bytes}
    (present : ((project contents tree').manifest repo digest).isSome = true)
    (listed : child ∈ (project contents tree').manifestRefs repo digest) :
    ((project contents tree').manifest repo child).isSome = true :=
  ((Surface.run_preserves (lawful contents) ops wellFormed ran).2.manifestComplete
    repo digest child present listed).1

/-- The tag listing holds exactly the tags that resolve. -/
theorem mem_tags {contents : Contents} {tree : Node} (canon : Canonical tree) (repo name : Bytes) :
    name ∈ tags tree repo ↔ ((project contents tree).tag repo name).isSome = true := by
  rw [tag_eq]
  simp only [tags, List.mem_filterMap, Option.map_eq_some_iff]
  constructor
  · rintro ⟨⟨key, node⟩, mem, digest, resolves, rfl⟩
    have found : Tree.find key (repoAt tree repo).tags = some node :=
      Tree.find_of_mem (canonical_dirAt canon [reposDir, repo, tagsDir]).sorted mem
    show (tagOf (Tree.find key (repoAt tree repo).tags)).isSome = true
    rw [found, resolves]
    rfl
  · intro resolves
    cases entry : Tree.find name (repoAt tree repo).tags with
    | none => simp [entry, tagOf] at resolves
    | some node =>
      rw [entry] at resolves
      cases named : tagOf (some node) with
      | none => simp [named] at resolves
      | some digest => exact ⟨(name, node), Tree.mem_of_find entry, digest, named, rfl⟩

/-- A cross-repository mount writes nothing: blobs are already shared by
every repository of the tree. -/
theorem mount_free (contents : Contents) (repo source digest : Bytes) (tree : Node) :
    (serve contents ⟨repo, .mountBlob source digest⟩ tree).2 = tree := by
  simp only [serve]
  repeat' split
  all_goals rfl

/-- On a cross-repository mount miss, the registry returns `uploadFallback`
(`202 Accepted`) instead of `404 blobUnknown`, per OCI Distribution Spec v1.1. -/
theorem mount_miss_fallback (contents : Contents) {repo source digest hash : Bytes} {tree : Node}
    (validTarget : validRepo repo = true) (validSource : validRepo source = true)
    (parsed : parseDigest digest = some hash)
    (absent : getBlob (project contents tree) hash = none) :
    serve contents ⟨repo, .mountBlob source digest⟩ tree = (.uploadFallback, tree) := by
  simp [serve, validTarget, validSource, parsed, absent]

/-- A blob read does not depend on the repository it is addressed to. Read
access to any one repository of a tree is read access to every blob in the
tree; repositories with different readers belong in different trees. -/
theorem blob_shared (contents : Contents) {first second : Bytes} (validFirst : validRepo first = true)
    (validSecond : validRepo second = true) (digest : Bytes) (tree : Node) :
    serve contents ⟨first, .getBlob digest⟩ tree = serve contents ⟨second, .getBlob digest⟩ tree := by
  simp [serve, validFirst, validSecond]

/-! ## Checking a tree -/

/-- A lookup inside a repository is a search of `repos`, then of one of the
repository's directories. -/
theorem lookup_repo (tree : Node) (repo kind name : Bytes) :
    Tree.lookup tree [reposDir, repo, kind, name] =
      (Tree.find repo (dirAt tree [reposDir])).bind fun node =>
        Tree.find name (dirAt node [kind]) := by
  have below := lookup_below tree [reposDir] repo [kind, name]
  simp only [List.cons_append, List.nil_append] at below
  rw [below]
  cases Tree.find repo (dirAt tree [reposDir]) with
  | none => rfl
  | some node => exact (find_dirAt node [kind] name).symm

/-- Checks one repository's directory against the blobs the tree holds:
every readable manifest is named by its digest, every `refs/<d>` entry has a
present readable manifest `<d>` (no orphan `refs/<d>`!) whose blob reference
list names only present blobs, every tag that resolves names a readable
manifest, no absent manifest holds non-empty child-manifest refs, every child
manifest referenced by a readable index is a readable leaf manifest in the same
repository, every readable `subjects/<d>` entry belongs to a present manifest
`<d>` with a valid digest distinct from `<d>`, and every readable
`media-types/<d>` entry belongs to a present manifest `<d>`. -/
def checkRepo (contents : Contents) (blob : Bytes → Option Bytes) (repo : Node) : Bool :=
  ((dirAt repo [manifestsDir]).all fun entry =>
      match bytesOf contents (some entry.2) with
      | some bytes => decide (entry.1 = digestOf bytes)
      | none => true) &&
    ((dirAt repo [refsDir]).all fun entry =>
      if (bytesOf contents (Tree.find entry.1 (dirAt repo [manifestsDir]))).isSome then
        (linesOf (bytesOf contents (some entry.2))).all fun hash => (blob hash).isSome
      else false) &&
    ((dirAt repo [manifestRefsDir]).all fun entry =>
      let children := linesOf (bytesOf contents (some entry.2))
      if (bytesOf contents (Tree.find entry.1 (dirAt repo [manifestsDir]))).isSome then
        children.all fun child =>
          (bytesOf contents (Tree.find child (dirAt repo [manifestsDir]))).isSome &&
            (linesOf (bytesOf contents (Tree.find child (dirAt repo [manifestRefsDir])))).isEmpty
      else children.isEmpty) &&
    ((dirAt repo [tagsDir]).all fun entry =>
      match tagOf (some entry.2) with
      | some digest => (bytesOf contents (Tree.find digest (dirAt repo [manifestsDir]))).isSome
      | none => true) &&
    ((dirAt repo [subjectsDir]).all fun entry =>
      match bytesOf contents (some entry.2) with
      | some subj =>
        (bytesOf contents (Tree.find entry.1 (dirAt repo [manifestsDir]))).isSome &&
          (parseDigest subj).isSome && decide (subj ≠ entry.1)
      | none => false) &&
    ((dirAt repo [mediaTypesDir]).all fun entry =>
      match bytesOf contents (some entry.2) with
      | some _ => (bytesOf contents (Tree.find entry.1 (dirAt repo [manifestsDir]))).isSome
      | none => false)

/-- Decides well-formedness from the tree and the content store alone: the
tree is canonical, every readable blob is named by its SHA-256, and every
repository passes `checkRepo`. No manifest is parsed. -/
def check (contents : Contents) (tree : Node) : Bool :=
  Tree.canonical tree &&
    ((blobEntries tree).all fun entry =>
      match bytesOf contents (some entry.2) with
      | some bytes => decide (entry.1 = sha256Hex bytes)
      | none => true) &&
    (dirAt tree [reposDir]).all fun repo => checkRepo contents (project contents tree).blob repo.2

/-- A tree the check accepts is well formed. -/
theorem check_sound {contents : Contents} {tree : Node} (checked : check contents tree = true) :
    WellFormed contents tree := by
  simp only [check, Bool.and_eq_true, List.all_eq_true] at checked
  obtain ⟨⟨canon, blobs⟩, repos⟩ := checked
  have inRepo : ∀ (repo : Bytes) (node : Node), Tree.find repo (dirAt tree [reposDir]) = some node →
      checkRepo contents (project contents tree).blob node = true := fun repo node found =>
    repos (repo, node) (Tree.mem_of_find found)
  refine ⟨(Tree.canonical_iff tree).mp canon, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro hash bytes found
    rw [blob_eq] at found
    cases entry : Tree.find hash (blobEntries tree) with
    | none => simp [entry, bytesOf] at found
    | some node =>
      rw [entry] at found
      simpa [found] using blobs (hash, node) (Tree.mem_of_find entry)
  · intro repo digest bytes found
    simp only [project, fileAt, lookup_repo] at found
    cases atRepo : Tree.find repo (dirAt tree [reposDir]) with
    | none => simp [atRepo, bytesOf] at found
    | some node =>
      rw [atRepo, Option.bind_some] at found
      have passed := inRepo repo node atRepo
      simp only [checkRepo, Bool.and_eq_true, List.all_eq_true] at passed
      cases entry : Tree.find digest (dirAt node [manifestsDir]) with
      | none => simp [entry, bytesOf] at found
      | some file =>
        rw [entry] at found
        simpa [found] using passed.1.1.1.1.1 (digest, file) (Tree.mem_of_find entry)
  · intro repo name digest bound
    simp only [project, fileAt, lookup_repo] at bound ⊢
    cases atRepo : Tree.find repo (dirAt tree [reposDir]) with
    | none => simp [atRepo, tagOf] at bound
    | some node =>
      rw [atRepo, Option.bind_some] at bound
      rw [Option.bind_some]
      have passed := inRepo repo node atRepo
      simp only [checkRepo, Bool.and_eq_true, List.all_eq_true] at passed
      cases entry : Tree.find name (dirAt node [tagsDir]) with
      | none => simp [entry, tagOf] at bound
      | some link =>
        rw [entry] at bound
        simpa [bound] using passed.1.1.2 (name, link) (Tree.mem_of_find entry)
  · intro repo digest hash present listed
    simp only [project, fileAt, lookup_repo] at present listed
    cases atRepo : Tree.find repo (dirAt tree [reposDir]) with
    | none => simp [atRepo, bytesOf] at present
    | some node =>
      rw [atRepo, Option.bind_some] at present listed
      have passed := inRepo repo node atRepo
      simp only [checkRepo, Bool.and_eq_true, List.all_eq_true] at passed
      cases entry : Tree.find digest (dirAt node [refsDir]) with
      | none => simp [entry, bytesOf, linesOf] at listed
      | some file =>
        rw [entry] at listed
        have row := passed.1.1.1.1.2 (digest, file) (Tree.mem_of_find entry)
        simp only [present, ↓reduceIte, List.all_eq_true] at row
        exact row hash listed
  · intro repo digest absent
    simp only [project, fileAt, lookup_repo] at absent ⊢
    cases atRepo : Tree.find repo (dirAt tree [reposDir]) with
    | none => rfl
    | some node =>
      rw [atRepo, Option.bind_some] at absent
      simp only [Option.bind_some]
      have passed := inRepo repo node atRepo
      simp only [checkRepo, Bool.and_eq_true, List.all_eq_true] at passed
      cases entry : Tree.find digest (dirAt node [refsDir]) with
      | none => rfl
      | some file =>
        have row := passed.1.1.1.1.2 (digest, file) (Tree.mem_of_find entry)
        have notSome : (bytesOf contents (Tree.find digest (dirAt node [manifestsDir]))).isSome = false := by
          rw [Option.isNone_iff_eq_none] at absent
          simp [absent]
        simp [notSome] at row
  · intro repo digest absent
    simp only [project, fileAt, lookup_repo] at absent ⊢
    cases atRepo : Tree.find repo (dirAt tree [reposDir]) with
    | none => rfl
    | some node =>
      rw [atRepo, Option.bind_some] at absent
      simp only [Option.bind_some]
      have passed := inRepo repo node atRepo
      simp only [checkRepo, Bool.and_eq_true, List.all_eq_true] at passed
      cases entry : Tree.find digest (dirAt node [manifestRefsDir]) with
      | none => rfl
      | some file =>
        have row := passed.1.1.1.2 (digest, file) (Tree.mem_of_find entry)
        have notSome : (bytesOf contents (Tree.find digest (dirAt node [manifestsDir]))).isSome = false := by
          rw [Option.isNone_iff_eq_none] at absent
          simp [absent]
        simp only [notSome, Bool.false_eq_true, ↓reduceIte] at row
        exact List.isEmpty_iff.mp row
  · intro repo digest child present listed
    simp only [project, fileAt, lookup_repo] at present listed ⊢
    cases atRepo : Tree.find repo (dirAt tree [reposDir]) with
    | none => simp [atRepo, bytesOf] at present
    | some node =>
      rw [atRepo, Option.bind_some] at present listed
      simp only [Option.bind_some]
      have passed := inRepo repo node atRepo
      simp only [checkRepo, Bool.and_eq_true, List.all_eq_true] at passed
      cases entry : Tree.find digest (dirAt node [manifestRefsDir]) with
      | none => simp [entry, bytesOf, linesOf] at listed
      | some file =>
        rw [entry] at listed
        have row := passed.1.1.1.2 (digest, file) (Tree.mem_of_find entry)
        simp only [present, ↓reduceIte, List.all_eq_true, Bool.and_eq_true] at row
        exact row child listed
  · intro repo digest absent
    simp only [project, fileAt, lookup_repo] at absent ⊢
    cases atRepo : Tree.find repo (dirAt tree [reposDir]) with
    | none => rfl
    | some node =>
      rw [atRepo, Option.bind_some] at absent
      simp only [Option.bind_some]
      have passed := inRepo repo node atRepo
      simp only [checkRepo, Bool.and_eq_true, List.all_eq_true] at passed
      cases entry : Tree.find digest (dirAt node [subjectsDir]) with
      | none => rfl
      | some file =>
        cases hSubj : bytesOf contents (some file) with
        | none => rfl
        | some subj =>
          have row := passed.1.2 (digest, file) (Tree.mem_of_find entry)
          rw [hSubj] at row
          simp only [Bool.and_eq_true] at row
          rw [Option.isNone_iff_eq_none] at absent
          simp [absent] at row
  · intro repo digest subj hSubj
    simp only [project, fileAt, lookup_repo] at hSubj
    cases atRepo : Tree.find repo (dirAt tree [reposDir]) with
    | none => simp [atRepo, bytesOf] at hSubj
    | some node =>
      rw [atRepo, Option.bind_some] at hSubj
      have passed := inRepo repo node atRepo
      simp only [checkRepo, Bool.and_eq_true, List.all_eq_true] at passed
      cases entry : Tree.find digest (dirAt node [subjectsDir]) with
      | none => simp [entry, bytesOf] at hSubj
      | some file =>
        rw [entry] at hSubj
        have row := passed.1.2 (digest, file) (Tree.mem_of_find entry)
        rw [hSubj] at row
        simp only [Bool.and_eq_true, decide_eq_true_eq] at row
        exact ⟨row.1.2, row.2⟩
  · intro repo digest absent
    simp only [project, fileAt, lookup_repo] at absent ⊢
    cases atRepo : Tree.find repo (dirAt tree [reposDir]) with
    | none => rfl
    | some node =>
      rw [atRepo, Option.bind_some] at absent
      simp only [Option.bind_some]
      have passed := inRepo repo node atRepo
      simp only [checkRepo, Bool.and_eq_true, List.all_eq_true] at passed
      cases entry : Tree.find digest (dirAt node [mediaTypesDir]) with
      | none => rfl
      | some file =>
        cases hMt : bytesOf contents (some file) with
        | none => rfl
        | some mt =>
          have row := passed.2 (digest, file) (Tree.mem_of_find entry)
          rw [hMt] at row
          rw [Option.isNone_iff_eq_none] at absent
          simp [absent] at row

end Terrane.Cache.Oci
