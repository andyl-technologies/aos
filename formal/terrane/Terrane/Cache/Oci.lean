import Terrane.Cache.Reapi
import Terrane.Refs

/-!
# The OCI registry

A container registry stores blobs (layers and image configurations) and
manifests (the lists that name them), and lets a tag name a manifest. The
gateway serves the OCI distribution API from one tree.

## Layout

```text
blobs/sha256/<hex>                    one blob; <hex> is its SHA-256
repos/<key>/manifests/sha256:<hex>    one manifest of a repository
repos/<key>/refs/sha256:<hex>         the blobs that manifest references
repos/<key>/tags/<tag>                symlink to ../manifests/sha256:<hex>
```

`<key>` is the repository name with every `/` written as `:` (`repoKey`), so
a repository is one directory entry and no repository's name collides with
another's `manifests`, `refs`, or `tags` directory. `:` does not occur in a
repository name, so different names have different keys.

A `refs` file holds one line per referenced blob: the blob's 64 hexadecimal
digits and a line feed, in the order the manifest lists them. The gateway
writes it when it accepts a manifest, from the descriptors it parsed (the
configuration and every layer; for an image index, nothing, because an index
references manifests, not blobs). The model takes that list alongside the
manifest and does not parse the manifest. Keeping the list as a sibling file
makes the registry's invariant checkable from the tree alone, without knowing
any manifest media type; retention and the well-formedness check rely on
that.

## What the gateway does

* Blob `HEAD` and `GET` read `blobs/`. A blob `PUT` is accepted only when
  the SHA-256 of the bytes is the digest in the request. A chunked upload
  (`POST`, `PATCH`, `PUT` on an upload session) is staged outside the tree;
  the tree sees one `Op.putBlob` when the session completes.
* A manifest `PUT` is refused with `manifestBlobUnknown` unless every blob it
  references is present. It stores the manifest under its own digest and, when
  the reference is a tag, points the tag at it.
* A manifest `GET` by tag follows the tag; by digest it reads the manifest.
* A manifest `DELETE` removes the manifest, its reference list, and every tag
  of that repository that points at it. A repository whose last manifest was
  deleted keeps its three empty directories.
* A blob `DELETE` is refused while any manifest in any repository references
  the blob.
* A cross-repository mount writes nothing. Blobs are shared by every
  repository in the tree, so mounting is answering whether the blob exists.
  It is still a push to the target repository and needs the `commit` verb,
  as every request that is not a `GET` or `HEAD` does (`Request.verb`).

## Access

Blobs are not per repository. Anyone who may read one repository of a tree
may read every blob in that tree, whichever repository pushed it
(`blob_shared`). Repositories whose readers differ therefore belong in
different trees, and so on different refs, where the ordinary grants
separate them.

## Theorems

* `lawful`: the surface is `Surface.Lawful` for the registry's rules `step`.
* `pull_by_digest`, `getBlob_digest`: bytes served for a digest have that
  digest.
* `pull_after_push`, `tag_stable`: a tag names the manifest last pushed to
  it, until that manifest is deleted.
* `blobs_present`: after any sequence of accepted writes, every blob a
  present manifest references is present.
* `deleteBlob_referenced`, `deleteManifest_untags`: a referenced blob cannot
  be deleted, and deleting a manifest leaves no tag pointing at it.
* `mount_free`, `blob_shared`: a mount changes nothing, and a blob read does
  not depend on the repository named.
* `repoKey_injective`, `validName_repoKey`: repository names map to distinct
  valid directory names.
* `lines_unlines`: a reference list reads back as written.
* `mem_tags`: the tag listing is exactly the tags that resolve.
-/

namespace Terrane.Cache.Oci

open Terrane.Tree (Entries Canonical)

/-! ## Names -/

/-- `blobs`. -/
def blobsDir : Bytes := [0x62, 0x6C, 0x6F, 0x62, 0x73]

/-- `sha256`, the one algorithm directory under `blobs`. -/
def sha256Dir : Bytes := [0x73, 0x68, 0x61, 0x32, 0x35, 0x36]

/-- `repos`. -/
def reposDir : Bytes := [0x72, 0x65, 0x70, 0x6F, 0x73]

/-- `manifests`. -/
def manifestsDir : Bytes := [0x6D, 0x61, 0x6E, 0x69, 0x66, 0x65, 0x73, 0x74, 0x73]

/-- `refs`. -/
def refsDir : Bytes := [0x72, 0x65, 0x66, 0x73]

/-- `tags`. -/
def tagsDir : Bytes := [0x74, 0x61, 0x67, 0x73]

/-- `sha256:`, the start of every digest. -/
def digestPrefix : Bytes := [0x73, 0x68, 0x61, 0x32, 0x35, 0x36, 0x3A]

/-- `../manifests/`, the start of every tag's link target. -/
def targetPrefix : Bytes :=
  [0x2E, 0x2E, 0x2F, 0x6D, 0x61, 0x6E, 0x69, 0x66, 0x65, 0x73, 0x74, 0x73, 0x2F]

/-- The digest of some bytes as the registry writes it: `sha256:` and 64
hexadecimal digits. A manifest is stored under this name. -/
def digestOf (bytes : Bytes) : Bytes :=
  digestPrefix ++ sha256Hex bytes

/-- The hash text of a digest: the digits after `sha256:`. A blob is stored
under this name. Refuses any other algorithm or shape. -/
def parseDigest (digest : Bytes) : Option Bytes :=
  if digestPrefix.isPrefixOf digest && validHash (digest.drop digestPrefix.length) then
    some (digest.drop digestPrefix.length)
  else none

/-- The link target of a tag that names a manifest digest. -/
def target (digest : Bytes) : Bytes :=
  targetPrefix ++ digest

/-- The manifest digest a link target names. -/
def parseTarget (link : Bytes) : Option Bytes :=
  if targetPrefix.isPrefixOf link then some (link.drop targetPrefix.length) else none

/-- A target reads back as the digest it was made from. -/
theorem parseTarget_target (digest : Bytes) : parseTarget (target digest) = some digest := by
  simp [parseTarget, target]

/-- Only the target made from a digest reads as that digest. -/
theorem target_of_parseTarget {link digest : Bytes} (parsed : parseTarget link = some digest) :
    link = target digest := by
  unfold parseTarget at parsed
  split at parsed
  · next starts =>
    obtain ⟨rest, rfl⟩ := List.isPrefixOf_iff_prefix.mp starts
    simp only [List.drop_left, Option.some.injEq] at parsed
    rw [← parsed]
    rfl
  · cases parsed

/-- A lowercase letter or a digit. -/
def isLowerAlnum (b : UInt8) : Bool :=
  (0x30 ≤ b && b ≤ 0x39) || (0x61 ≤ b && b ≤ 0x7A)

/-- A byte that may occur in a repository name. -/
def isRepoByte (b : UInt8) : Bool :=
  isLowerAlnum b || b = 0x2E || b = 0x5F || b = 0x2D || b = 0x2F

/-- Where the scan of one path component of a repository name stands. -/
inductive Scan where
  /-- Nothing read yet. -/
  | start
  /-- The last byte was a letter or digit. A component may end only here. -/
  | word
  /-- A separator is complete; a letter or digit must follow. -/
  | separator
  /-- One `_` was read; a second `_` or a letter or digit may follow. -/
  | underscore
  /-- One or more `-` were read; another `-` or a letter or digit may
  follow. -/
  | dashes

/-- One byte of a path component. The separators between runs of letters and
digits are `.`, `_`, `__`, and any number of `-`. -/
def Scan.next (state : Scan) (b : UInt8) : Option Scan :=
  if isLowerAlnum b then some .word
  else
    match state with
    | .word =>
      if b = 0x2E then some .separator
      else if b = 0x5F then some .underscore
      else if b = 0x2D then some .dashes
      else none
    | .underscore => if b = 0x5F then some .separator else none
    | .dashes => if b = 0x2D then some .dashes else none
    | _ => none

/-- One path component of a repository name:
`[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*`. -/
def validComponent (component : Bytes) : Bool :=
  match component.foldlM Scan.next .start with
  | some .word => true
  | _ => false

/-- A repository name of the distribution specification: path components
joined by `/`, at most 255 bytes in all. The first two checks after the
length follow from the component grammar; they are stated because they are
what makes the name's key a valid directory name. -/
def validRepo (name : Bytes) : Bool :=
  decide (0 < name.length) && decide (name.length ≤ 255) && name.all isRepoByte &&
    name.head?.any isLowerAlnum && (Refs.split name).all validComponent

/-- A letter, a digit, or `_`. -/
def isWord (b : UInt8) : Bool :=
  (0x30 ≤ b && b ≤ 0x39) || (0x41 ≤ b && b ≤ 0x5A) || (0x61 ≤ b && b ≤ 0x7A) || b = 0x5F

/-- A tag of the distribution specification:
`[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}`. -/
def validTag : Bytes → Bool
  | [] => false
  | first :: rest =>
    isWord first && decide (rest.length ≤ 127) &&
      rest.all fun b => isWord b || b = 0x2E || b = 0x2D

/-- The directory name of a repository: its name with `/` written as `:`. -/
def repoKey (name : Bytes) : Bytes :=
  name.map fun b => if b = 0x2F then 0x3A else b

/-- A repository byte is none of the bytes a key must avoid. -/
theorem isRepoByte_clean {b : UInt8} (allowed : isRepoByte b = true) : b ≠ 0x3A ∧ b ≠ 0x00 := by
  refine ⟨?_, ?_⟩ <;> rintro rfl <;> revert allowed <;> decide

/-- Different repository names have different directory names. -/
theorem repoKey_injective {first second : Bytes} (validFirst : validRepo first = true)
    (validSecond : validRepo second = true) (same : repoKey first = repoKey second) :
    first = second := by
  have cleanFirst : ∀ b ∈ first, b ≠ 0x3A := fun b mem => by
    simp only [validRepo, Bool.and_eq_true, List.all_eq_true] at validFirst
    exact (isRepoByte_clean (validFirst.1.1.2 b mem)).1
  have cleanSecond : ∀ b ∈ second, b ≠ 0x3A := fun b mem => by
    simp only [validRepo, Bool.and_eq_true, List.all_eq_true] at validSecond
    exact (isRepoByte_clean (validSecond.1.1.2 b mem)).1
  clear validFirst validSecond
  induction first generalizing second with
  | nil =>
    cases second with
    | nil => rfl
    | cons _ _ => simp [repoKey] at same
  | cons a rest ih =>
    cases second with
    | nil => simp [repoKey] at same
    | cons b rest' =>
      simp only [repoKey, List.map_cons, List.cons.injEq] at same
      have notColonA := cleanFirst a List.mem_cons_self
      have notColonB := cleanSecond b List.mem_cons_self
      have heads : a = b := by
        have eq := same.1
        by_cases slashA : a = 0x2F <;> by_cases slashB : b = 0x2F
        · rw [slashA, slashB]
        · simp only [slashA, slashB, ite_true, ite_false] at eq
          exact absurd eq.symm notColonB
        · simp only [slashA, slashB, ite_true, ite_false] at eq
          exact absurd eq notColonA
        · simpa [slashA, slashB] using eq
      rw [heads, ih same.2 (fun b mem => cleanFirst b (List.mem_cons_of_mem _ mem))
        (fun b mem => cleanSecond b (List.mem_cons_of_mem _ mem))]

/-- A repository's directory name is a valid entry name. -/
theorem validName_repoKey {name : Bytes} (valid : validRepo name = true) :
    validName (repoKey name) = true := by
  simp only [validRepo, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true] at valid
  obtain ⟨⟨⟨⟨nonempty, short⟩, bytes⟩, lead⟩, _⟩ := valid
  refine validName_of (by simpa [repoKey] using nonempty) (by simpa [repoKey] using short) ?_ ?_
  · intro b mem
    simp only [repoKey, List.mem_map] at mem
    obtain ⟨a, inName, rfl⟩ := mem
    by_cases slash : a = 0x2F
    · simp [slash]
    · simp only [slash, ite_false]
      exact ⟨slash, (isRepoByte_clean (bytes a inName)).2⟩
  · cases name with
    | nil => simp at nonempty
    | cons a rest =>
      simp only [List.head?_cons, Option.any_some] at lead
      simp only [repoKey, List.map_cons, List.head?_cons, ne_eq, Option.some.injEq]
      by_cases slash : a = 0x2F
      · simp [slash]
      · simp only [slash, ite_false]
        rintro rfl
        revert lead
        decide

/-- A tag is a valid entry name. -/
theorem validName_of_validTag {tag : Bytes} (valid : validTag tag = true) :
    validName tag = true := by
  cases tag with
  | nil => cases valid
  | cons first rest =>
    simp only [validTag, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true] at valid
    obtain ⟨⟨word, short⟩, tail⟩ := valid
    have cleanWord : ∀ b : UInt8, (isWord b || b = 0x2E || b = 0x2D) = true →
        b ≠ 0x2F ∧ b ≠ 0x00 := by
      intro b allowed
      refine ⟨?_, ?_⟩ <;> rintro rfl <;> revert allowed <;> decide
    refine validName_of (by simp) (by simp only [List.length_cons]; omega) ?_ ?_
    · intro b mem
      rcases List.mem_cons.mp mem with rfl | inRest
      · exact cleanWord b (by simp [word])
      · exact cleanWord b (tail b inRest)
    · simp only [List.head?_cons, ne_eq, Option.some.injEq]
      rintro rfl
      revert word
      decide

/-- A manifest's digest is a valid entry name. -/
theorem validName_digestOf (bytes : Bytes) : validName (digestOf bytes) = true := by
  have valid := validHash_sha256Hex bytes
  simp only [validHash, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true] at valid
  have lead : ∀ b ∈ digestPrefix, b ≠ 0x2F ∧ b ≠ 0x00 := by decide
  refine validName_of ?_ ?_ ?_ ?_
  · simp [digestOf, digestPrefix]
  · simp only [digestOf, List.length_append, valid.1]
    decide
  · intro b mem
    rcases List.mem_append.mp mem with inPrefix | inHash
    · exact lead b inPrefix
    · exact ⟨(isHex_clean (valid.2 b inHash)).1, (isHex_clean (valid.2 b inHash)).2.1⟩
  · simp [digestOf, digestPrefix]

/-! ## Reference lists -/

/-- A reference list as file bytes: each item followed by a line feed. -/
def unlines : List Bytes → Bytes
  | [] => []
  | item :: rest => item ++ 0x0A :: unlines rest

/-- Splits file bytes at line feeds. `current` is the line being read. -/
def linesFrom (current : Bytes) : Bytes → List Bytes
  | [] => if current = [] then [] else [current]
  | b :: rest => if b = 0x0A then current :: linesFrom [] rest else linesFrom (current ++ [b]) rest

/-- The lines of a file. -/
def lines (bytes : Bytes) : List Bytes :=
  linesFrom [] bytes

/-- Reading one written line. -/
theorem linesFrom_line (current item rest : Bytes) (clean : 0x0A ∉ item) :
    linesFrom current (item ++ 0x0A :: rest) = (current ++ item) :: linesFrom [] rest := by
  induction item generalizing current with
  | nil => simp [linesFrom]
  | cons b tail ih =>
    have notFeed : b ≠ 0x0A := fun eq => clean (eq ▸ List.mem_cons_self)
    simp only [List.cons_append, linesFrom, notFeed, ite_false]
    rw [ih _ fun mem => clean (List.mem_cons_of_mem _ mem)]
    simp

/-- A reference list reads back as written, when no item holds a line
feed. -/
theorem lines_unlines (items : List Bytes) (clean : ∀ item ∈ items, 0x0A ∉ item) :
    lines (unlines items) = items := by
  induction items with
  | nil => rfl
  | cons item rest ih =>
    have tail := ih fun other mem => clean other (List.mem_cons_of_mem _ mem)
    unfold lines at tail ⊢
    rw [unlines, linesFrom_line [] item _ (clean item List.mem_cons_self), tail]
    rfl

/-- A hash text holds no line feed. -/
theorem validHash_clean {hash : Bytes} (valid : validHash hash = true) : 0x0A ∉ hash := by
  simp only [validHash, Bool.and_eq_true, List.all_eq_true] at valid
  intro mem
  have hex := valid.2 _ mem
  revert hex
  decide

/-! ## State -/

/-- What a registry client can observe. Blobs are keyed by hash text;
repositories by directory name; manifests by digest. -/
structure Registry where
  /-- The blob with a hash. -/
  blob : Bytes → Option Bytes
  /-- The manifest of a repository with a digest. -/
  manifest : Bytes → Bytes → Option Bytes
  /-- The hashes of the blobs a repository's manifest references. -/
  refs : Bytes → Bytes → List Bytes
  /-- The manifest digest a repository's tag names. -/
  tag : Bytes → Bytes → Option Bytes

/-- How a request names a manifest. -/
inductive Reference where
  /-- By tag. -/
  | tag (name : Bytes)
  /-- By digest. -/
  | digest (digest : Bytes)
  deriving DecidableEq, Repr

/-- One write. `repo` is a repository's directory name. -/
inductive Op where
  /-- Store a blob whose upload completed, under the hash the client
  stated. -/
  | putBlob (hash : Bytes) (bytes : Bytes)
  /-- Store a manifest with the hashes of the blobs it references, and bind
  the tag when the reference is one. -/
  | putManifest (repo : Bytes) (reference : Reference) (bytes : Bytes) (refs : List Bytes)
  /-- Remove a manifest and the tags that point at it. -/
  | deleteManifest (repo digest : Bytes)
  /-- Remove a blob. -/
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
  /-- There is no such manifest. -/
  | manifestUnknown
  /-- There is no such blob. -/
  | blobUnknown
  /-- The blob is referenced by a manifest and cannot be deleted. -/
  | denied
  deriving DecidableEq, Repr

/-- Why a manifest push is refused, if it is. `blob` is the registry's blob
store. Every referenced hash must be well formed and present. -/
def manifestRefusal (blob : Bytes → Option Bytes) (repo : Bytes) (reference : Reference)
    (bytes : Bytes) (refs : List Bytes) : Option Error :=
  if validName repo then
    let named :=
      match reference with
      | .tag name => if validTag name then none else some Error.tagInvalid
      | .digest digest => if digest = digestOf bytes then none else some Error.digestInvalid
    match named with
    | some error => some error
    | none =>
      if refs.all fun hash => validHash hash && (blob hash).isSome then none
      else some .manifestBlobUnknown
  else some .nameInvalid

open Classical in
/-- The registry's own rules. It is a specification, not a procedure: whether
a blob is referenced is stated over every repository and manifest. -/
noncomputable def step : Op → Registry → Except Error Registry
  | .putBlob hash bytes, registry =>
    if hash = sha256Hex bytes then
      .ok { registry with blob := assign registry.blob hash (some bytes) }
    else .error .digestInvalid
  | .putManifest repo reference bytes refs, registry =>
    match manifestRefusal registry.blob repo reference bytes refs with
    | some error => .error error
    | none =>
      .ok { registry with
        manifest := fun r d => if r = repo ∧ d = digestOf bytes then some bytes else registry.manifest r d
        refs := fun r d => if r = repo ∧ d = digestOf bytes then refs else registry.refs r d
        tag := fun r t =>
          if r = repo ∧ reference = .tag t then some (digestOf bytes) else registry.tag r t }
  | .deleteManifest repo digest, registry =>
    if validName repo then
      match registry.manifest repo digest with
      | some _ =>
        .ok { registry with
          manifest := fun r d => if r = repo ∧ d = digest then none else registry.manifest r d
          refs := fun r d => if r = repo ∧ d = digest then [] else registry.refs r d
          tag := fun r t =>
            if r = repo ∧ registry.tag r t = some digest then none else registry.tag r t }
      | none => .error .manifestUnknown
    else .error .nameInvalid
  | .deleteBlob hash, registry =>
    match registry.blob hash with
    | some _ =>
      if ∃ repo digest, hash ∈ registry.refs repo digest then .error .denied
      else .ok { registry with blob := assign registry.blob hash none }
    | none => .error .blobUnknown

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
  refs repo digest := linesOf (fileAt contents tree [reposDir, repo, refsDir, digest])
  tag repo name := tagOf (Tree.lookup tree [reposDir, repo, tagsDir, name])

/-- The three directories of one repository. -/
structure Repo where
  /-- The entries of `manifests`. -/
  manifests : Entries
  /-- The entries of `refs`. -/
  refs : Entries
  /-- The entries of `tags`. -/
  tags : Entries

/-- A repository's directories as they stand in a tree; all empty for a
repository the tree does not have. -/
def repoAt (tree : Node) (repo : Bytes) : Repo where
  manifests := dirAt tree [reposDir, repo, manifestsDir]
  refs := dirAt tree [reposDir, repo, refsDir]
  tags := dirAt tree [reposDir, repo, tagsDir]

/-- A repository's directory node. -/
def Repo.node (repo : Repo) : Node :=
  .dir [(manifestsDir, .dir repo.manifests), (refsDir, .dir repo.refs), (tagsDir, .dir repo.tags)]

/-- The tree with one repository's directory replaced. -/
def setRepo (tree : Node) (repo : Bytes) (new : Repo) : Node :=
  setEntry tree reposDir repo new.node

/-- The entries of `blobs/sha256`. -/
def blobEntries (tree : Node) : Entries :=
  dirAt tree [blobsDir, sha256Dir]

/-- The tree with the entries of `blobs/sha256` replaced. -/
def setBlobs (tree : Node) (entries : Entries) : Node :=
  setEntry tree blobsDir sha256Dir (.dir entries)

/-- Whether any reference file of any repository lists a blob. -/
def referenced (contents : Contents) (tree : Node) (hash : Bytes) : Bool :=
  (dirAt tree [reposDir]).any fun repo =>
    (dirAt repo.2 [refsDir]).any fun entry =>
      (linesOf (bytesOf contents (some entry.2))).contains hash

/-- What a write does to the tree. -/
def apply (contents : Contents) : Op → Node → Except Error Node
  | .putBlob hash bytes, tree =>
    if hash = sha256Hex bytes then
      .ok (setBlobs tree (Tree.insert hash (contents.file bytes) (blobEntries tree)))
    else .error .digestInvalid
  | .putManifest repo reference bytes refs, tree =>
    match manifestRefusal (project contents tree).blob repo reference bytes refs with
    | some error => .error error
    | none =>
      let old := repoAt tree repo
      .ok (setRepo tree repo {
        manifests := Tree.insert (digestOf bytes) (contents.file bytes) old.manifests
        refs := Tree.insert (digestOf bytes) (contents.file (unlines refs)) old.refs
        tags :=
          match reference with
          | .tag name => Tree.insert name (.symlink (target (digestOf bytes))) old.tags
          | .digest _ => old.tags })
  | .deleteManifest repo digest, tree =>
    if validName repo then
      match (project contents tree).manifest repo digest with
      | some _ =>
        let old := repoAt tree repo
        .ok (setRepo tree repo {
          manifests := Tree.erase digest old.manifests
          refs := Tree.erase digest old.refs
          tags := old.tags.filter fun entry => decide (entry.2 ≠ .symlink (target digest)) })
      | none => .error .manifestUnknown
    else .error .nameInvalid
  | .deleteBlob hash, tree =>
    match (project contents tree).blob hash with
    | some _ =>
      if referenced contents tree hash then .error .denied
      else .ok (setBlobs tree (Tree.erase hash (blobEntries tree)))
    | none => .error .blobUnknown

/-! ## How a write shows through the projection -/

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

/-! ## The invariant -/

/-- A registry state is sound when every blob and manifest is stored under
its own digest, every tag names a present manifest, and every blob a present
manifest references is present. -/
structure Sound (registry : Registry) : Prop where
  /-- A blob's name is the SHA-256 of its bytes. -/
  blobs : ∀ hash bytes, registry.blob hash = some bytes → hash = sha256Hex bytes
  /-- A manifest's name is the digest of its bytes. -/
  manifests : ∀ repo digest bytes, registry.manifest repo digest = some bytes →
    digest = digestOf bytes
  /-- A tag's manifest exists. -/
  tags : ∀ repo name digest, registry.tag repo name = some digest →
    (registry.manifest repo digest).isSome = true
  /-- A present manifest's blobs exist. -/
  complete : ∀ repo digest hash, (registry.manifest repo digest).isSome = true →
    hash ∈ registry.refs repo digest → (registry.blob hash).isSome = true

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
        fun repo digest other present listed => ?_⟩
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
  | putManifest repo reference bytes refs =>
    simp only [step] at stepped
    split at stepped
    · cases stepped
    · next accepted =>
      cases stepped
      have checked := (manifestRefusal_none accepted).2.2
      refine ⟨sound.blobs, fun r d stored found => ?_, fun r t d bound => ?_,
        fun r d hash present listed => ?_⟩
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
        · exact (checked hash listed).2
        · next other =>
          simp only [other, ↓reduceIte] at present
          exact sound.complete r d hash present listed
  | deleteManifest repo digest =>
    simp only [step] at stepped
    split at stepped
    · split at stepped
      · cases stepped
        refine ⟨sound.blobs, fun r d stored found => ?_, fun r t d bound => ?_,
          fun r d hash present listed => ?_⟩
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
          fun repo digest other present listed => ?_⟩
        · simp only [assign] at found
          split at found
          · cases found
          · exact sound.blobs other stored found
        · have distinct : other ≠ hash := fun same => free ⟨repo, digest, same ▸ listed⟩
          simp only [assign, distinct, ite_false]
          exact sound.complete repo digest other present listed
    · cases stepped

/-- The trees the surface presents: canonical, with a sound projection. -/
def WellFormed (contents : Contents) (tree : Node) : Prop :=
  Canonical tree ∧ Sound (project contents tree)

/-- The OCI registry as a surface. -/
noncomputable def surface (contents : Contents) : Surface Registry Op Error where
  project := project contents
  apply := apply contents
  WellFormed := WellFormed contents
  step := step

/-- A repository's directory node is canonical when its three directories
are. -/
theorem canonical_node {repo : Repo} (manifests : Canonical (.dir repo.manifests))
    (refs : Canonical (.dir repo.refs)) (tags : Canonical (.dir repo.tags)) :
    Canonical repo.node := by
  refine .dir _ ?_ ?_ ?_
  · refine List.Pairwise.cons ?_ (List.Pairwise.cons ?_ (List.Pairwise.cons ?_ List.Pairwise.nil))
    · intro entry mem
      simp only [List.mem_cons, List.not_mem_nil, or_false] at mem
      rcases mem with rfl | rfl
      · exact (by decide : manifestsDir < refsDir)
      · exact (by decide : manifestsDir < tagsDir)
    · intro entry mem
      simp only [List.mem_cons, List.not_mem_nil, or_false] at mem
      subst mem
      exact (by decide : refsDir < tagsDir)
    · intro entry mem
      cases mem
  · intro name node mem
    simp only [List.mem_cons, Prod.mk.injEq, List.not_mem_nil, or_false] at mem
    rcases mem with ⟨rfl, _⟩ | ⟨rfl, _⟩ | ⟨rfl, _⟩ <;> decide
  · intro name node mem
    simp only [List.mem_cons, Prod.mk.injEq, List.not_mem_nil, or_false] at mem
    rcases mem with ⟨_, rfl⟩ | ⟨_, rfl⟩ | ⟨_, rfl⟩ <;> assumption

/-- An accepted write keeps the tree canonical. -/
theorem apply_canonical {contents : Contents} {op : Op} {tree tree' : Node} (canon : Canonical tree)
    (applied : apply contents op tree = .ok tree') : Canonical tree' := by
  have validBlobs : validName blobsDir = true := by decide
  have validSha : validName sha256Dir = true := by decide
  have validRepos : validName reposDir = true := by decide
  have manifests := fun repo => canonical_dirAt canon [reposDir, repo, manifestsDir]
  have refsDirs := fun repo => canonical_dirAt canon [reposDir, repo, refsDir]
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
  | putManifest repo reference bytes refs =>
    simp only [apply] at applied
    split at applied
    · cases applied
    · next accepted =>
      cases applied
      obtain ⟨validRepo, validTags, _⟩ := manifestRefusal_none accepted
      refine canonical_setEntry canon validRepos validRepo (canonical_node ?_ ?_ ?_)
      · exact Tree.canonical_insert (manifests repo) (validName_digestOf bytes) (.file _ _ _)
      · exact Tree.canonical_insert (refsDirs repo) (validName_digestOf bytes) (.file _ _ _)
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
      · cases applied
        exact canonical_setEntry canon validRepos validRepo
          (canonical_node (Tree.canonical_erase digest (manifests repo))
            (Tree.canonical_erase digest (refsDirs repo)) (canonical_filter (tags repo) _))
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

/-! ## Reads -/

/-- The blob with a hash. Which repository the request named does not
matter. -/
def getBlob (registry : Registry) (hash : Bytes) : Option Bytes :=
  registry.blob hash

/-- The manifest a reference names in a repository, with its digest. -/
def getManifest (registry : Registry) (repo : Bytes) : Reference → Option (Bytes × Bytes)
  | .tag name =>
    (registry.tag repo name).bind fun digest =>
      (registry.manifest repo digest).map fun bytes => (digest, bytes)
  | .digest digest => (registry.manifest repo digest).map fun bytes => (digest, bytes)

/-- The tags of a repository that resolve, in byte order. -/
def tags (tree : Node) (repo : Bytes) : List Bytes :=
  (repoAt tree repo).tags.filterMap fun entry => (tagOf (some entry.2)).map fun _ => entry.1

/-- A blob that is served has the hash asked for. -/
theorem getBlob_digest {registry : Registry} (sound : Sound registry) {hash bytes : Bytes}
    (served : getBlob registry hash = some bytes) : sha256Hex bytes = hash :=
  (sound.blobs hash bytes served).symm

/-- A manifest pulled by digest has that digest. -/
theorem pull_by_digest {registry : Registry} (sound : Sound registry) {repo digest found bytes : Bytes}
    (served : getManifest registry repo (.digest digest) = some (found, bytes)) :
    found = digest ∧ digestOf bytes = digest := by
  simp only [getManifest, Option.map_eq_some_iff, Prod.mk.injEq] at served
  obtain ⟨stored, present, rfl, rfl⟩ := served
  exact ⟨rfl, (sound.manifests repo _ _ present).symm⟩

/-- A pull by tag, right after a push to that tag, returns the manifest
pushed. -/
theorem pull_after_push {registry registry' : Registry} {repo name bytes : Bytes} {refs : List Bytes}
    (pushed : step (.putManifest repo (.tag name) bytes refs) registry = .ok registry') :
    getManifest registry' repo (.tag name) = some (digestOf bytes, bytes) := by
  simp only [step] at pushed
  split at pushed
  · cases pushed
  · cases pushed
    simp [getManifest]

/-- A tag keeps naming the same manifest through every write except a push
to that tag and the deletion of that manifest. Together with
`pull_after_push`: a pull by tag returns the manifest last pushed to it. -/
theorem tag_stable {op : Op} {registry registry' : Registry} {repo name digest : Bytes}
    (bound : registry.tag repo name = some digest) (stepped : step op registry = .ok registry')
    (notPushed : ∀ bytes refs, op ≠ .putManifest repo (.tag name) bytes refs)
    (notDeleted : op ≠ .deleteManifest repo digest) : registry'.tag repo name = some digest := by
  cases op with
  | putBlob hash bytes =>
    simp only [step] at stepped
    split at stepped
    · cases stepped
      exact bound
    · cases stepped
  | putManifest r reference bytes refs =>
    simp only [step] at stepped
    split at stepped
    · cases stepped
    · cases stepped
      have other : ¬ (repo = r ∧ reference = .tag name) := fun same =>
        notPushed bytes refs (by rw [same.1, same.2])
      simp [other, bound]
  | deleteManifest r d =>
    simp only [step] at stepped
    split at stepped
    · split at stepped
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

/-- Deleting a manifest leaves no tag of its repository pointing at it. -/
theorem deleteManifest_untags {registry registry' : Registry} {repo digest : Bytes}
    (deleted : step (.deleteManifest repo digest) registry = .ok registry') (name : Bytes) :
    registry'.tag repo name ≠ some digest := by
  simp only [step] at deleted
  split at deleted
  · split at deleted
    · cases deleted
      by_cases bound : registry.tag repo name = some digest <;> simp [bound]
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
  /-- `GET` of a manifest. -/
  | getManifest (reference : Reference)
  /-- `PUT` of a manifest, with the digests of the blobs it references. -/
  | putManifest (reference : Reference) (bytes : Bytes) (refs : List Bytes)
  /-- The tag list. -/
  | listTags
  /-- `DELETE` of a manifest by digest. -/
  | deleteManifest (digest : Bytes)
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
  /-- The manifest and its digest. -/
  | manifest (digest bytes : Bytes)
  /-- The repository's tags. -/
  | tags (names : List Bytes)
  /-- The blob or manifest was stored under this digest. -/
  | created (digest : Bytes)
  /-- The blob is available to the repository; nothing was written. -/
  | mounted
  /-- The blob or manifest was deleted. -/
  | deleted
  /-- The request was refused. -/
  | refused (error : Error)

/-- The verb a request's token must grant on the ref the surface serves:
`read` for the four reads, `commit` for everything else, the mount
included. -/
def Request.verb : Request → Authz.Verb
  | .headBlob _ | .getBlob _ | .getManifest _ | .listTags => .read
  | _ => .commit

/-- Applies a write and answers `done` when it is accepted. -/
def write (contents : Contents) (op : Op) (done : Response) (tree : Node) : Response × Node :=
  match apply contents op tree with
  | .ok tree' => (done, tree')
  | .error error => (.refused error, tree)

/-- Serves one request: the answer, and the tree afterwards. The repository
name and every digest are validated first. -/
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
      if validRepo source then blobOf digest fun _ _ => (.mounted, tree)
      else (.refused .nameInvalid, tree)
    | .putBlob digest bytes =>
      match parseDigest digest with
      | some hash => write contents (.putBlob hash bytes) (.created digest) tree
      | none => (.refused .digestInvalid, tree)
    | .getManifest reference =>
      match getManifest registry repo reference with
      | some (digest, bytes) => (.manifest digest bytes, tree)
      | none => (.refused .manifestUnknown, tree)
    | .putManifest reference bytes refs =>
      match refs.mapM parseDigest with
      | some hashes =>
        write contents (.putManifest repo reference bytes hashes) (.created (digestOf bytes)) tree
      | none => (.refused .digestInvalid, tree)
    | .listTags => (.tags (tags tree repo), tree)
    | .deleteManifest digest => write contents (.deleteManifest repo digest) .deleted tree
    | .deleteBlob digest =>
      match parseDigest digest with
      | some hash => write contents (.deleteBlob hash) .deleted tree
      | none => (.refused .digestInvalid, tree)
  else (.refused .nameInvalid, tree)

/-- A cross-repository mount writes nothing: blobs are already shared by
every repository of the tree. -/
theorem mount_free (contents : Contents) (repo source digest : Bytes) (tree : Node) :
    (serve contents ⟨repo, .mountBlob source digest⟩ tree).2 = tree := by
  simp only [serve]
  repeat' split
  all_goals rfl

/-- A blob read does not depend on the repository it is addressed to. Read
access to any one repository of a tree is read access to every blob in the
tree; repositories with different readers belong in different trees. -/
theorem blob_shared (contents : Contents) {first second : Bytes} (validFirst : validRepo first = true)
    (validSecond : validRepo second = true) (digest : Bytes) (tree : Node) :
    serve contents ⟨first, .getBlob digest⟩ tree = serve contents ⟨second, .getBlob digest⟩ tree := by
  simp [serve, validFirst, validSecond]

end Terrane.Cache.Oci
