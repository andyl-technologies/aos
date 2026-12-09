import Terrane.Cache.Oci.Names
import Terrane.Authz

/-!
# The OCI Distribution Spec v1.1 registry

A container registry stores blobs (layers and image configurations), image
manifests, and image indexes (manifest lists that reference child manifests),
persists each manifest's `Content-Type` (`mediaType`), tracks OCI v1.1
`subject` referrers, and lets tags name manifests. The gateway serves the OCI
Distribution Spec v1.1 API from one tree.

## Layout

```text
blobs/sha256/<hex>                          one blob; <hex> is its SHA-256
repos/<key>/manifest-refs/sha256:<hex>      child manifest digests (for an index)
repos/<key>/manifests/sha256:<hex>          one manifest or image index
repos/<key>/media-types/sha256:<hex>        persisted Content-Type of the manifest
repos/<key>/refs/sha256:<hex>               blob hashes referenced by the manifest
repos/<key>/subjects/sha256:<hex>           optional OCI v1.1 subject digest
repos/<key>/tags/<tag>                      symlink to ../manifests/sha256:<hex>
```

`<key>` is the repository name with every `/` written as `:` (`repoKey`), so
a repository is one directory entry and no repository's name collides with
another's directories. `:` does not occur in a repository name, so different
names have different keys.

A `refs` file holds one line per referenced blob (64 lowercase hex digits); a
`manifest-refs` file holds one line per referenced child manifest digest
(`sha256:<64 hex>`). Keeping both reference lists as sibling files makes the
registry's invariants checkable from the tree alone without parsing manifest
JSON; 3-rank retention (indexes → child manifests → blobs) and `check` rely on
that.

## What the gateway does

* Blob `HEAD` and `GET` read `blobs/`. A blob `PUT` is accepted only when
  the SHA-256 of the bytes is the digest in the request. A chunked upload
  (`POST`, `PATCH`, `PUT` on an upload session) is staged outside the tree;
  the tree sees one `Op.putBlob` when the session completes.
* A manifest `PUT` is refused with `manifestBlobUnknown` unless every blob it
  references is present, and with `manifestUnknown` unless every child manifest
  an image index references is a present leaf manifest in that repository. It
  stores the manifest bytes, its `Content-Type` (`mediaType`), its blob and
  child-manifest reference lists, its optional OCI v1.1 `subject` digest, and
  (when addressed by tag) points the tag at it.
* Manifest `GET` and `HEAD` validate digest syntax via `parseDigest` (returning
  `digestInvalid` on malformed digests) and return the persisted `mediaType`.
* A manifest `DELETE` validates digest syntax via `parseDigest`, refuses
  deletion with `denied` while any other manifest/index in that repository
  references it (`manifestReferenced`), and otherwise removes the manifest,
  its media type, its reference lists, its subject entry, and every tag of
  that repository pointing at it.
* A tag `DELETE` (`deleteTag`) removes only the tag symlink, leaving the
  target manifest intact.
* A blob `DELETE` is refused with `denied` while any manifest in any
  repository references the blob.
* A cross-repository mount (`mountBlob`) writes nothing: when the blob exists
  it returns `mounted` (`201 Created`); when absent it returns
  `uploadFallback` (`202 Accepted` upload session fallback per OCI v1.1).
* The OCI v1.1 Referrers API (`referrers`) lists all present manifests in a
  repository whose `subject` equals the validated subject digest.

## Access

Blobs are not per repository. Anyone who may read one repository of a tree
may read every blob in that tree, whichever repository pushed it
(`blob_shared`). Repositories whose readers differ therefore belong in
different trees, and so on different refs, where the ordinary grants
separate them.

## Modules

* `Terrane.Cache.Oci.Names`: the layout's names and the grammars.
* This module: the registry's state and rules (`Registry`, `step`), the tree
  side (`project`, `apply`), the invariant (`Sound`, `WellFormed`), the reads
  (`getBlob`, `getManifest`, `tags`, `referrers`), and the requests (`serve`).
* `Terrane.Cache.Oci.Simulates`: a write to the tree shows a client what the
  registry's rules say.
* `Terrane.Cache.Oci.Invariant`: the surface is lawful, the theorems about
  pulls, tags, indexes, mounts, and deletes, and the executable check.
-/

namespace Terrane.Cache.Oci

open Terrane.Tree (Entries Canonical)

/-! ## State -/

/-- What a registry client can observe. Blobs are keyed by hash text;
repositories by directory name; manifests by digest. -/
structure Registry where
  /-- The blob with a hash. -/
  blob : Bytes → Option Bytes
  /-- The manifest of a repository with a digest. -/
  manifest : Bytes → Bytes → Option Bytes
  /-- The persisted `Content-Type` (`mediaType`) of a manifest. -/
  mediaType : Bytes → Bytes → Option Bytes
  /-- The hashes of the blobs a repository's manifest references. -/
  refs : Bytes → Bytes → List Bytes
  /-- The digests of child manifests an image index references in the same
  repository. -/
  manifestRefs : Bytes → Bytes → List Bytes
  /-- The optional OCI v1.1 `subject` manifest digest of a manifest. -/
  subject : Bytes → Bytes → Option Bytes
  /-- The manifest digest a repository's tag names. -/
  tag : Bytes → Bytes → Option Bytes

/-- How a request names a manifest. -/
inductive Reference where
  /-- By tag. -/
  | tag (name : Bytes)
  /-- By digest. -/
  | digest (digest : Bytes)
  deriving DecidableEq, Repr

/-- One descriptor returned by the OCI v1.1 Referrers API. -/
structure Referrer where
  /-- The referrer manifest's digest (`sha256:<hex>`). -/
  digest : Bytes
  /-- The referrer manifest's byte length. -/
  size : Nat
  /-- The referrer manifest's persisted `Content-Type`. -/
  mediaType : Bytes
  deriving DecidableEq, Repr

/-- One write. `repo` is a repository's directory name. -/
inductive Op where
  /-- Store a blob whose upload completed, under the hash the client
  stated. -/
  | putBlob (hash : Bytes) (bytes : Bytes)
  /-- Store a manifest or image index with its `Content-Type`, blob hashes,
  child manifest digests, optional OCI v1.1 `subject` digest, and tag
  binding. -/
  | putManifest (repo : Bytes) (reference : Reference) (bytes : Bytes) (mediaType : Bytes)
      (refs : List Bytes) (manifestRefs : List Bytes) (subject : Option Bytes)
  /-- Remove a manifest and the tags that point at it. Refused while any
  index in that repository references it. -/
  | deleteManifest (repo digest : Bytes)
  /-- Remove a tag symlink without removing its target manifest. -/
  | deleteTag (repo name : Bytes)
  /-- Remove a blob. Refused while any manifest references it. -/
  | deleteBlob (hash : Bytes)

/-- Why a request is refused. The names are the registry's error codes. -/
inductive Error where
  /-- The bytes do not have the digest the request states, or the digest is
  not `sha256:` and 64 hexadecimal digits. -/
  | digestInvalid
  /-- The repository name is not valid. -/
  | nameInvalid
  /-- The tag is not valid. -/
  | tagInvalid
  /-- The manifest references a blob the registry does not hold. -/
  | manifestBlobUnknown
  /-- There is no such manifest (or a referenced child manifest is absent). -/
  | manifestUnknown
  /-- There is no such blob. -/
  | blobUnknown
  /-- The blob or child manifest is referenced and cannot be deleted (or a
  referenced child manifest cannot be overwritten as an index). -/
  | denied
  deriving DecidableEq, Repr

/-- Why a manifest push is refused, if it is. `blob` is the registry's blob
store, `manifest` and `manifestRefsOf` read the target repository's manifests
and child-manifest lists, and `pinnedAsChild` says whether any manifest in
that repository currently references `digestOf bytes` as a child manifest. -/
def manifestRefusal (blob : Bytes → Option Bytes) (manifest : Bytes → Option Bytes)
    (manifestRefsOf : Bytes → List Bytes) (pinnedAsChild : Bool) (repo : Bytes)
    (reference : Reference) (bytes : Bytes) (refs : List Bytes) (manifestRefs : List Bytes)
    (subject : Option Bytes) : Option Error :=
  if validName repo then
    let named :=
      match reference with
      | .tag name => if validTag name then none else some Error.tagInvalid
      | .digest digest => if digest = digestOf bytes then none else some Error.digestInvalid
    match named with
    | some error => some error
    | none =>
      if !(subject.all fun s => (parseDigest s).isSome && decide (s ≠ digestOf bytes)) then
        some .digestInvalid
      else if !(refs.all fun hash => validHash hash && (blob hash).isSome) then
        some .manifestBlobUnknown
      else if !(manifestRefs.all fun child => (parseDigest child).isSome) then
        some .digestInvalid
      else if !(manifestRefs.all fun child =>
          decide (child ≠ digestOf bytes) && (manifest child).isSome &&
            (manifestRefsOf child).isEmpty) then
        some .manifestUnknown
      else if !manifestRefs.isEmpty && pinnedAsChild then
        some .denied
      else none
  else some .nameInvalid

/-- Deterministically parsed manifest metadata extracted from manifest `bytes`. -/
structure ParsedManifest where
  /-- Blob SHA-256 hex hashes referenced by the manifest. -/
  refs : List Bytes
  /-- Child manifest digests referenced by an image index. -/
  manifestRefs : List Bytes
  /-- Optional OCI 1.1 `subject` digest. -/
  subject : Option Bytes
  deriving DecidableEq, Repr

/-- Builds a `putManifest` operation whose `refs`, `manifestRefs`, and `subject`
are deterministically extracted from `bytes` by `parse` rather than supplied by
an untrusted caller. -/
def putManifestParsed (parse : Bytes → Option ParsedManifest) (repo : Bytes)
    (reference : Reference) (bytes mediaType : Bytes) : Option Op :=
  (parse bytes).map fun parsed =>
    .putManifest repo reference bytes mediaType parsed.refs parsed.manifestRefs parsed.subject

/-- Two calls to `putManifestParsed` with the same parser and manifest `bytes`
produce identical extracted `(refs, manifestRefs, subject)`. -/
theorem putManifestParsed_deterministic (parse : Bytes → Option ParsedManifest)
    {repo1 repo2 : Bytes} {ref1 ref2 : Reference} {bytes mt1 mt2 : Bytes}
    {r1 r2 m1 m2 : List Bytes} {s1 s2 : Option Bytes}
    (h1 : putManifestParsed parse repo1 ref1 bytes mt1 =
      some (.putManifest repo1 ref1 bytes mt1 r1 m1 s1))
    (h2 : putManifestParsed parse repo2 ref2 bytes mt2 =
      some (.putManifest repo2 ref2 bytes mt2 r2 m2 s2)) :
    r1 = r2 ∧ m1 = m2 ∧ s1 = s2 := by
  unfold putManifestParsed at h1 h2
  cases hp : parse bytes with
  | none => simp [hp] at h1
  | some p =>
    simp only [hp, Option.map_some, Option.some.injEq, Op.putManifest.injEq] at h1 h2
    exact ⟨h1.2.2.2.2.1.symm.trans h2.2.2.2.2.1,
      h1.2.2.2.2.2.1.symm.trans h2.2.2.2.2.2.1,
      h1.2.2.2.2.2.2.symm.trans h2.2.2.2.2.2.2⟩

open Classical in
/-- The registry's own rules. It is a specification, not a procedure: whether
a blob or child manifest is referenced is stated over the projection.
Re-pushing an already-stored manifest digest `d` is immutable: it updates only
the tag (when addressed by tag) and never overwrites `manifest`, `mediaType`,
`refs`, `manifestRefs`, or `subject`. -/
noncomputable def step : Op → Registry → Except Error Registry
  | .putBlob hash bytes, registry =>
    if hash = sha256Hex bytes then
      .ok { registry with blob := assign registry.blob hash (some bytes) }
    else .error .digestInvalid
  | .putManifest repo reference bytes mediaType refs manifestRefs subject, registry =>
    let d := digestOf bytes
    let pinned := decide (∃ parent, d ∈ registry.manifestRefs repo parent)
    match manifestRefusal registry.blob (registry.manifest repo) (registry.manifestRefs repo)
        pinned repo reference bytes refs manifestRefs subject with
    | some error => .error error
    | none =>
      if (registry.manifest repo d).isSome then
        .ok { registry with
          tag := fun r t =>
            if r = repo ∧ reference = .tag t then some d else registry.tag r t }
      else
        .ok { registry with
          manifest := fun r d' => if r = repo ∧ d' = d then some bytes else registry.manifest r d'
          mediaType := fun r d' => if r = repo ∧ d' = d then some mediaType else registry.mediaType r d'
          refs := fun r d' => if r = repo ∧ d' = d then refs else registry.refs r d'
          manifestRefs := fun r d' => if r = repo ∧ d' = d then manifestRefs else registry.manifestRefs r d'
          subject := fun r d' => if r = repo ∧ d' = d then subject else registry.subject r d'
          tag := fun r t =>
            if r = repo ∧ reference = .tag t then some d else registry.tag r t }
  | .deleteManifest repo digest, registry =>
    if validName repo then
      if (parseDigest digest).isSome then
        match registry.manifest repo digest with
        | some _ =>
          if ∃ parent, digest ∈ registry.manifestRefs repo parent then .error .denied
          else
            .ok { registry with
              manifest := fun r d => if r = repo ∧ d = digest then none else registry.manifest r d
              mediaType := fun r d => if r = repo ∧ d = digest then none else registry.mediaType r d
              refs := fun r d => if r = repo ∧ d = digest then [] else registry.refs r d
              manifestRefs := fun r d => if r = repo ∧ d = digest then [] else registry.manifestRefs r d
              subject := fun r d => if r = repo ∧ d = digest then none else registry.subject r d
              tag := fun r t =>
                if r = repo ∧ registry.tag r t = some digest then none else registry.tag r t }
        | none => .error .manifestUnknown
      else .error .digestInvalid
    else .error .nameInvalid
  | .deleteTag repo name, registry =>
    if validName repo then
      if validTag name then
        match registry.tag repo name with
        | some _ =>
          .ok { registry with
            tag := fun r t => if r = repo ∧ t = name then none else registry.tag r t }
        | none => .error .manifestUnknown
      else .error .tagInvalid
    else .error .nameInvalid
  | .deleteBlob hash, registry =>
    match registry.blob hash with
    | some _ =>
      if ∃ repo digest, hash ∈ registry.refs repo digest then .error .denied
      else .ok { registry with blob := assign registry.blob hash none }
    | none => .error .blobUnknown

/-- A manifest whose `subject` points to its own digest is always refused. -/
theorem manifestRefusal_self_subject (blob : Bytes → Option Bytes)
    (manifest : Bytes → Option Bytes) (manifestRefsOf : Bytes → List Bytes)
    (pinnedAsChild : Bool) (repo : Bytes) (reference : Reference) (bytes : Bytes)
    (refs manifestRefs : List Bytes) :
    ∃ err, manifestRefusal blob manifest manifestRefsOf pinnedAsChild repo reference bytes
      refs manifestRefs (some (digestOf bytes)) = some err := by
  unfold manifestRefusal
  by_cases hRepo : validName repo = true
  · simp only [hRepo, ↓reduceIte]
    split
    · next err _ => exact ⟨err, rfl⟩
    · exact ⟨.digestInvalid, by simp⟩
  · exact ⟨.nameInvalid, by simp [hRepo]⟩

open Classical in
/-- `step` refuses every `putManifest` whose `subject` equals its own digest,
preventing trivial self-referential referrer cycles. -/
theorem putManifest_rejects_self_subject (repo : Bytes) (reference : Reference)
    (bytes mediaType : Bytes) (refs manifestRefs : List Bytes) (registry : Registry) :
    ∃ err, step (.putManifest repo reference bytes mediaType refs manifestRefs
      (some (digestOf bytes))) registry = .error err := by
  obtain ⟨err, hRef⟩ := manifestRefusal_self_subject registry.blob (registry.manifest repo)
    (registry.manifestRefs repo) (decide (∃ parent, digestOf bytes ∈ registry.manifestRefs repo parent))
    repo reference bytes refs manifestRefs
  exact ⟨err, by simp [step, hRef]⟩

/-! ## The tree side -/

/-- The lines of a reference file; none when there is no file. -/
def linesOf : Option Bytes → List Bytes
  | some bytes => lines bytes
  | none => []

/-- The manifest digest a tag entry names; none unless the entry is a
symbolic link of the right shape. -/
def tagOf : Option Node → Option Bytes
  | some (.symlink link) => parseTarget link
  | _ => none

/-- What a client sees of a tree. -/
def project (contents : Contents) (tree : Node) : Registry where
  blob hash := fileAt contents tree [blobsDir, sha256Dir, hash]
  manifest repo digest := fileAt contents tree [reposDir, repo, manifestsDir, digest]
  mediaType repo digest := fileAt contents tree [reposDir, repo, mediaTypesDir, digest]
  refs repo digest := linesOf (fileAt contents tree [reposDir, repo, refsDir, digest])
  manifestRefs repo digest := linesOf (fileAt contents tree [reposDir, repo, manifestRefsDir, digest])
  subject repo digest := fileAt contents tree [reposDir, repo, subjectsDir, digest]
  tag repo name := tagOf (Tree.lookup tree [reposDir, repo, tagsDir, name])

/-- The six directories of one repository, in ascending name order. -/
structure Repo where
  /-- The entries of `manifest-refs`. -/
  manifestRefs : Entries
  /-- The entries of `manifests`. -/
  manifests : Entries
  /-- The entries of `media-types`. -/
  mediaTypes : Entries
  /-- The entries of `refs`. -/
  refs : Entries
  /-- The entries of `subjects`. -/
  subjects : Entries
  /-- The entries of `tags`. -/
  tags : Entries

/-- A repository's directories as they stand in a tree; all empty for a
repository the tree does not have. -/
def repoAt (tree : Node) (repo : Bytes) : Repo where
  manifestRefs := dirAt tree [reposDir, repo, manifestRefsDir]
  manifests := dirAt tree [reposDir, repo, manifestsDir]
  mediaTypes := dirAt tree [reposDir, repo, mediaTypesDir]
  refs := dirAt tree [reposDir, repo, refsDir]
  subjects := dirAt tree [reposDir, repo, subjectsDir]
  tags := dirAt tree [reposDir, repo, tagsDir]

/-- A repository's directory node, with entries in strictly ascending byte
order (`manifest-refs < manifests < media-types < refs < subjects < tags`). -/
def Repo.node (repo : Repo) : Node :=
  .dir [
    (manifestRefsDir, .dir repo.manifestRefs),
    (manifestsDir, .dir repo.manifests),
    (mediaTypesDir, .dir repo.mediaTypes),
    (refsDir, .dir repo.refs),
    (subjectsDir, .dir repo.subjects),
    (tagsDir, .dir repo.tags)
  ]

/-- The tree with one repository's directory replaced. -/
def setRepo (tree : Node) (repo : Bytes) (new : Repo) : Node :=
  setEntry tree reposDir repo new.node

/-- The entries of `blobs/sha256`. -/
def blobEntries (tree : Node) : Entries :=
  dirAt tree [blobsDir, sha256Dir]

/-- The tree with the entries of `blobs/sha256` replaced. -/
def setBlobs (tree : Node) (entries : Entries) : Node :=
  setEntry tree blobsDir sha256Dir (.dir entries)

/-- Whether any blob reference file of any repository lists a blob. -/
def referenced (contents : Contents) (tree : Node) (hash : Bytes) : Bool :=
  (dirAt tree [reposDir]).any fun repo =>
    (dirAt repo.2 [refsDir]).any fun entry =>
      (linesOf (bytesOf contents (some entry.2))).contains hash

/-- Whether any image index in `repo` references `digest` as a child
manifest. -/
def manifestReferenced (contents : Contents) (tree : Node) (repo digest : Bytes) : Bool :=
  (repoAt tree repo).manifestRefs.any fun entry =>
    (linesOf (bytesOf contents (some entry.2))).contains digest

/-- What a write does to the tree. -/
def apply (contents : Contents) : Op → Node → Except Error Node
  | .putBlob hash bytes, tree =>
    if hash = sha256Hex bytes then
      .ok (setBlobs tree (Tree.insert hash (contents.file bytes) (blobEntries tree)))
    else .error .digestInvalid
  | .putManifest repo reference bytes mediaType refs manifestRefs subject, tree =>
    let reg := project contents tree
    let d := digestOf bytes
    let pinned := manifestReferenced contents tree repo d
    match manifestRefusal reg.blob (reg.manifest repo) (reg.manifestRefs repo) pinned
        repo reference bytes refs manifestRefs subject with
    | some error => .error error
    | none =>
      let old := repoAt tree repo
      if (reg.manifest repo d).isSome then
        .ok (setRepo tree repo { old with
          tags :=
            match reference with
            | .tag name => Tree.insert name (.symlink (target d)) old.tags
            | .digest _ => old.tags })
      else
        .ok (setRepo tree repo {
          manifestRefs :=
            if manifestRefs.isEmpty then Tree.erase d old.manifestRefs
            else Tree.insert d (contents.file (unlines manifestRefs)) old.manifestRefs
          manifests := Tree.insert d (contents.file bytes) old.manifests
          mediaTypes := Tree.insert d (contents.file mediaType) old.mediaTypes
          refs := Tree.insert d (contents.file (unlines refs)) old.refs
          subjects :=
            match subject with
            | some s => Tree.insert d (contents.file s) old.subjects
            | none => Tree.erase d old.subjects
          tags :=
            match reference with
            | .tag name => Tree.insert name (.symlink (target d)) old.tags
            | .digest _ => old.tags })
  | .deleteManifest repo digest, tree =>
    if validName repo then
      if (parseDigest digest).isSome then
        match (project contents tree).manifest repo digest with
        | some _ =>
          if manifestReferenced contents tree repo digest then .error .denied
          else
            let old := repoAt tree repo
            .ok (setRepo tree repo {
              manifestRefs := Tree.erase digest old.manifestRefs
              manifests := Tree.erase digest old.manifests
              mediaTypes := Tree.erase digest old.mediaTypes
              refs := Tree.erase digest old.refs
              subjects := Tree.erase digest old.subjects
              tags := old.tags.filter fun entry => decide (entry.2 ≠ .symlink (target digest)) })
        | none => .error .manifestUnknown
      else .error .digestInvalid
    else .error .nameInvalid
  | .deleteTag repo name, tree =>
    if validName repo then
      if validTag name then
        match (project contents tree).tag repo name with
        | some _ =>
          let old := repoAt tree repo
          .ok (setRepo tree repo { old with tags := Tree.erase name old.tags })
        | none => .error .manifestUnknown
      else .error .tagInvalid
    else .error .nameInvalid
  | .deleteBlob hash, tree =>
    match (project contents tree).blob hash with
    | some _ =>
      if referenced contents tree hash then .error .denied
      else .ok (setBlobs tree (Tree.erase hash (blobEntries tree)))
    | none => .error .blobUnknown

/-! ## The invariant -/

/-- A registry state is sound when every blob and manifest is stored under
its own digest, every tag names a present manifest, every blob a present
manifest references is present, no absent manifest holds blob/child-manifest
references, subjects, or media types, every stored subject is a valid digest
distinct from its own manifest, and every child manifest an image index
references is a present leaf manifest in that repository. -/
structure Sound (registry : Registry) : Prop where
  /-- A blob's name is the SHA-256 of its bytes. -/
  blobs : ∀ hash bytes, registry.blob hash = some bytes → hash = sha256Hex bytes
  /-- A manifest's name is the digest of its bytes. -/
  manifests : ∀ repo digest bytes, registry.manifest repo digest = some bytes →
    digest = digestOf bytes
  /-- A tag's manifest exists. -/
  tags : ∀ repo name digest, registry.tag repo name = some digest →
    (registry.manifest repo digest).isSome = true
  /-- A present manifest's referenced blobs exist. -/
  complete : ∀ repo digest hash, (registry.manifest repo digest).isSome = true →
    hash ∈ registry.refs repo digest → (registry.blob hash).isSome = true
  /-- An absent manifest holds no blob references (no orphan `refs/<d>`). -/
  refsExist : ∀ repo digest, (registry.manifest repo digest).isNone = true →
    registry.refs repo digest = []
  /-- An absent manifest holds no child-manifest references. -/
  manifestRefsExist : ∀ repo digest, (registry.manifest repo digest).isNone = true →
    registry.manifestRefs repo digest = []
  /-- Every child manifest referenced by a present index exists in that
  repository and is itself a leaf manifest (no index-of-index cycles). -/
  manifestComplete : ∀ repo digest child, (registry.manifest repo digest).isSome = true →
    child ∈ registry.manifestRefs repo digest →
    (registry.manifest repo child).isSome = true ∧ (registry.manifestRefs repo child).isEmpty = true
  /-- An absent manifest holds no subject entry (no orphan `subjects/<d>`). -/
  subjectsExist : ∀ repo digest, (registry.manifest repo digest).isNone = true →
    registry.subject repo digest = none
  /-- Every stored subject is a syntactically valid digest distinct from its own
  manifest digest (no self-subjects). -/
  subjectsValid : ∀ repo digest subj, registry.subject repo digest = some subj →
    (parseDigest subj).isSome = true ∧ subj ≠ digest
  /-- An absent manifest holds no media type entry (no orphan `media-types/<d>`). -/
  mediaTypesExist : ∀ repo digest, (registry.manifest repo digest).isNone = true →
    registry.mediaType repo digest = none

/-- The trees the surface presents: canonical, with a sound projection. -/
def WellFormed (contents : Contents) (tree : Node) : Prop :=
  Canonical tree ∧ Sound (project contents tree)

/-- The OCI registry as a surface. -/
noncomputable def surface (contents : Contents) : Surface Registry Op Error where
  project := project contents
  apply := apply contents
  WellFormed := WellFormed contents
  step := step

/-! ## Reads -/

/-- The blob with a hash. Which repository the request named does not
matter. -/
def getBlob (registry : Registry) (hash : Bytes) : Option Bytes :=
  registry.blob hash

/-- The manifest a reference names in a repository, with its digest and
persisted `Content-Type` (`defaultMediaType` if absent). -/
def getManifest (registry : Registry) (repo : Bytes) : Reference → Option (Bytes × Bytes × Bytes)
  | .tag name =>
    (registry.tag repo name).bind fun digest =>
      (registry.manifest repo digest).map fun bytes =>
        (digest, bytes, (registry.mediaType repo digest).getD defaultMediaType)
  | .digest digest =>
    (registry.manifest repo digest).map fun bytes =>
      (digest, bytes, (registry.mediaType repo digest).getD defaultMediaType)

/-- The tags of a repository that resolve, in byte order. -/
def tags (tree : Node) (repo : Bytes) : List Bytes :=
  (repoAt tree repo).tags.filterMap fun entry => (tagOf (some entry.2)).map fun _ => entry.1

/-- The OCI v1.1 Referrers list for `subject` in `repo`: descriptors of all
present manifests in `repo` whose persisted `subject` equals `subject`, in
digest order. -/
def referrers (contents : Contents) (tree : Node) (repo subject : Bytes) : List Referrer :=
  let reg := project contents tree
  (repoAt tree repo).manifests.filterMap fun entry =>
    match bytesOf contents (some entry.2) with
    | some bytes =>
      if reg.subject repo entry.1 = some subject then
        some ⟨entry.1, bytes.length, (reg.mediaType repo entry.1).getD defaultMediaType⟩
      else none
    | none => none

/-! ## Requests -/

/-- One request on a repository. Digests are in the registry's text form,
`sha256:` and 64 hexadecimal digits. -/
inductive Request where
  /-- `HEAD` of a blob. -/
  | headBlob (digest : Bytes)
  /-- `GET` of a blob. -/
  | getBlob (digest : Bytes)
  /-- The `PUT` that completes a blob upload. -/
  | putBlob (digest : Bytes) (bytes : Bytes)
  /-- A cross-repository mount of a blob from repository `source`. -/
  | mountBlob (source digest : Bytes)
  /-- `HEAD` of a manifest. -/
  | headManifest (reference : Reference)
  /-- `GET` of a manifest. -/
  | getManifest (reference : Reference)
  /-- `PUT` of a manifest or image index, with its `Content-Type`, blob
  digests, child manifest digests, and optional OCI v1.1 `subject` digest. -/
  | putManifest (reference : Reference) (bytes : Bytes) (mediaType : Bytes)
      (refs : List Bytes) (manifestRefs : List Bytes) (subject : Option Bytes)
  /-- The tag list. -/
  | listTags
  /-- OCI v1.1 Referrers API: `GET /v2/<name>/referrers/<digest>`. -/
  | referrers (subject : Bytes)
  /-- `DELETE` of a manifest by digest. -/
  | deleteManifest (digest : Bytes)
  /-- `DELETE` of a tag (`DELETE /v2/<name>/manifests/<tag>`). -/
  | deleteTag (name : Bytes)
  /-- `DELETE` of a blob. -/
  | deleteBlob (digest : Bytes)

/-- A request and the repository name it is addressed to. -/
structure Call where
  /-- The repository name, as in the URL. -/
  repo : Bytes
  /-- The request. -/
  request : Request

/-- The answer to a request. -/
inductive Response where
  /-- The blob exists and has this size. -/
  | found (size : Nat)
  /-- The blob's bytes. -/
  | blob (bytes : Bytes)
  /-- `HEAD` of a manifest: its digest, byte length, and persisted `Content-Type`. -/
  | manifestHead (digest : Bytes) (size : Nat) (mediaType : Bytes)
  /-- `GET` of a manifest: its digest, bytes, and persisted `Content-Type`. -/
  | manifest (digest bytes mediaType : Bytes)
  /-- The repository's tags. -/
  | tags (names : List Bytes)
  /-- OCI v1.1 Referrers descriptors. -/
  | referrers (descriptors : List Referrer)
  /-- The blob or manifest was stored under this digest. -/
  | created (digest : Bytes)
  /-- The blob is available to the repository (`201 Created`); nothing was written. -/
  | mounted
  /-- Cross-repository mount miss: fall back to a regular upload session
  (`202 Accepted` per OCI Distribution Spec v1.1); nothing was written. -/
  | uploadFallback
  /-- The blob, manifest, or tag was deleted. -/
  | deleted
  /-- The request was refused. -/
  | refused (error : Error)

/-- The verb a request's token must grant on the ref the surface serves:
`read` for the read calls, `commit` for everything else, the mount included. -/
def Request.verb : Request → Authz.Verb
  | .headBlob _ | .getBlob _ | .headManifest _ | .getManifest _ | .listTags | .referrers _ => .read
  | _ => .commit

/-- Applies a write and answers `done` when it is accepted. -/
def write (contents : Contents) (op : Op) (done : Response) (tree : Node) : Response × Node :=
  match apply contents op tree with
  | .ok tree' => (done, tree')
  | .error error => (.refused error, tree)

/-- Validates a manifest reference's syntax, returning `tagInvalid` for an
invalid tag and `digestInvalid` for an invalid digest. -/
def manifestRefRefusal : Reference → Option Error
  | .tag name => if validTag name then none else some .tagInvalid
  | .digest d => if (parseDigest d).isSome then none else some .digestInvalid

/-- Validates a manifest reference's syntax (valid tag or valid digest). -/
def validManifestRef (reference : Reference) : Bool :=
  (manifestRefRefusal reference).isNone

/-- Serves one request: the answer, and the tree afterwards. The repository
name, every tag reference, and every digest are validated first. -/
def serve (contents : Contents) (call : Call) (tree : Node) : Response × Node :=
  if validRepo call.repo then
    let repo := repoKey call.repo
    let registry := project contents tree
    let blobOf := fun (digest : Bytes) (answer : Bytes → Bytes → Response × Node) =>
      match parseDigest digest with
      | some hash =>
        match getBlob registry hash with
        | some bytes => answer hash bytes
        | none => (.refused .blobUnknown, tree)
      | none => (.refused .digestInvalid, tree)
    match call.request with
    | .headBlob digest => blobOf digest fun _ bytes => (.found bytes.length, tree)
    | .getBlob digest => blobOf digest fun _ bytes => (.blob bytes, tree)
    | .mountBlob source digest =>
      if validRepo source then
        match parseDigest digest with
        | some hash =>
          match getBlob registry hash with
          | some _ => (.mounted, tree)
          | none => (.uploadFallback, tree)
        | none => (.refused .digestInvalid, tree)
      else (.refused .nameInvalid, tree)
    | .putBlob digest bytes =>
      match parseDigest digest with
      | some hash => write contents (.putBlob hash bytes) (.created digest) tree
      | none => (.refused .digestInvalid, tree)
    | .headManifest reference =>
      match manifestRefRefusal reference with
      | some err => (.refused err, tree)
      | none =>
        match getManifest registry repo reference with
        | some (digest, bytes, mediaType) => (.manifestHead digest bytes.length mediaType, tree)
        | none => (.refused .manifestUnknown, tree)
    | .getManifest reference =>
      match manifestRefRefusal reference with
      | some err => (.refused err, tree)
      | none =>
        match getManifest registry repo reference with
        | some (digest, bytes, mediaType) => (.manifest digest bytes mediaType, tree)
        | none => (.refused .manifestUnknown, tree)
    | .putManifest reference bytes mediaType refs manifestRefs subject =>
      match refs.mapM parseDigest with
      | some hashes =>
        write contents (.putManifest repo reference bytes mediaType hashes manifestRefs subject)
          (.created (digestOf bytes)) tree
      | none => (.refused .digestInvalid, tree)
    | .listTags => (.tags (tags tree repo), tree)
    | .referrers subject =>
      match parseDigest subject with
      | some _ => (.referrers (referrers contents tree repo subject), tree)
      | none => (.refused .digestInvalid, tree)
    | .deleteManifest digest =>
      match parseDigest digest with
      | some _ => write contents (.deleteManifest repo digest) .deleted tree
      | none => (.refused .digestInvalid, tree)
    | .deleteTag name => write contents (.deleteTag repo name) .deleted tree
    | .deleteBlob digest =>
      match parseDigest digest with
      | some hash => write contents (.deleteBlob hash) .deleted tree
      | none => (.refused .digestInvalid, tree)
  else (.refused .nameInvalid, tree)

/-- Serves one request while deriving `putManifest`'s `refs`, `manifestRefs`,
and `subject` deterministically from `bytes` via `parse` instead of trusting
caller-supplied lists. Manifest reference syntax (`manifestRefRefusal`) is
validated before parsing `bytes` so invalid tags return `tagInvalid` rather
than `digestInvalid`; unparseable manifest bytes are refused with
`digestInvalid` without modifying the tree. -/
def serveParsed (parse : Bytes → Option ParsedManifest) (contents : Contents)
    (call : Call) (tree : Node) : Response × Node :=
  if validRepo call.repo then
    match call.request with
    | .putManifest reference bytes mediaType _ _ _ =>
      match manifestRefRefusal reference with
      | some err => (.refused err, tree)
      | none =>
        match putManifestParsed parse (repoKey call.repo) reference bytes mediaType with
        | some op => write contents op (.created (digestOf bytes)) tree
        | none => (.refused .digestInvalid, tree)
    | _ => serve contents call tree
  else (.refused .nameInvalid, tree)

/-- `HEAD` of a manifest with an invalid tag syntax fails with `tagInvalid`
(rather than `manifestUnknown`) and leaves the tree unchanged. -/
theorem headManifest_invalid_tag (contents : Contents) {repo name : Bytes} (tree : Node)
    (hRepo : validRepo repo = true) (hTag : validTag name = false) :
    serve contents ⟨repo, .headManifest (.tag name)⟩ tree = (.refused .tagInvalid, tree) := by
  simp [serve, hRepo, manifestRefRefusal, hTag]

/-- `GET` of a manifest with an invalid tag syntax fails with `tagInvalid`
(rather than `manifestUnknown`) and leaves the tree unchanged. -/
theorem getManifest_invalid_tag (contents : Contents) {repo name : Bytes} (tree : Node)
    (hRepo : validRepo repo = true) (hTag : validTag name = false) :
    serve contents ⟨repo, .getManifest (.tag name)⟩ tree = (.refused .tagInvalid, tree) := by
  simp [serve, hRepo, manifestRefRefusal, hTag]

/-- `serveParsed` ignores caller-supplied `(refs, manifestRefs, subject)` on
`putManifest`: two requests with identical `(repo, reference, bytes, mediaType)`
always yield the exact same response and resulting tree. -/
theorem serveParsed_ignores_caller_refs (parse : Bytes → Option ParsedManifest)
    (contents : Contents) (repo : Bytes) (reference : Reference) (bytes mediaType : Bytes)
    (r1 r2 m1 m2 : List Bytes) (s1 s2 : Option Bytes) (tree : Node) :
    serveParsed parse contents ⟨repo, .putManifest reference bytes mediaType r1 m1 s1⟩ tree =
      serveParsed parse contents ⟨repo, .putManifest reference bytes mediaType r2 m2 s2⟩ tree := by
  simp [serveParsed]

end Terrane.Cache.Oci
