import Terrane.Cache.Oci.Names
import Terrane.Authz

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

## Modules

* `Terrane.Cache.Oci.Names`: the layout's names and the grammars.
* This module: the registry's state and rules (`Registry`, `step`), the tree
  side (`project`, `apply`), the invariant (`Sound`, `WellFormed`), the reads
  (`getBlob`, `getManifest`, `tags`), and the requests (`serve`).
* `Terrane.Cache.Oci.Simulates`: a write to the tree shows a client what the
  registry's rules say.
* `Terrane.Cache.Oci.Invariant`: the surface is lawful, the theorems about
  pulls, tags, and deletes, and the executable check of a tree.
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

/-- The manifest a reference names in a repository, with its digest. -/
def getManifest (registry : Registry) (repo : Bytes) : Reference → Option (Bytes × Bytes)
  | .tag name =>
    (registry.tag repo name).bind fun digest =>
      (registry.manifest repo digest).map fun bytes => (digest, bytes)
  | .digest digest => (registry.manifest repo digest).map fun bytes => (digest, bytes)

/-- The tags of a repository that resolve, in byte order. -/
def tags (tree : Node) (repo : Bytes) : List Bytes :=
  (repoAt tree repo).tags.filterMap fun entry => (tagOf (some entry.2)).map fun _ => entry.1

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

end Terrane.Cache.Oci
