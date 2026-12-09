import Terrane.Cache.Layout
import Terrane.Blake3
import Terrane.Authz

/-!
# The REAPI v2 cache

A build system that speaks the Remote Execution API v2 uses two stores: a
content-addressable store of blobs and an action cache that maps the digest
of an action to its recorded result. The gateway serves both from one tree,
along with `Capabilities.GetCapabilities` for its configured `instance_name`.
It does not execute anything.

## Layout

```text
cas/sha256/<64 lowercase hex>    one SHA-256 blob
cas/blake3/<64 lowercase hex>    one BLAKE3 blob
ac/sha256/<64 lowercase hex>     one SHA-256 action result
ac/blake3/<64 lowercase hex>     one BLAKE3 action result
```

Both SHA-256 and BLAKE3 produce 64 lowercase hexadecimal digits, so blobs and
action results are namespaced by digest algorithm (`DigestAlg.dir`). A write
under one algorithm never collides with or disturbs an entry under another
(`alg_isolated`).

A REAPI digest is an algorithm (`DigestAlg`), a hash, and a size. The hash,
as the 64 hexadecimal digits the protocol sends, is the entry's name below its
algorithm directory; the size is checked against the stored bytes on every
read and write.

## What the gateway does

* `GetCapabilities` answers `capabilities cfg.instanceName cfg.actionCacheUpdateEnabled`,
  advertising both `SHA256` and `BLAKE3`, `IDENTITY` and `ZSTD` compressors,
  and whether `UpdateActionResult` is enabled.
* `FindMissingBlobs` answers `findMissing`; `BatchReadBlobs` and the
  byte-stream read answer `readBlob`; `GetActionResult` answers
  `getActionResult`. These need the `read` verb and never change the tree.
* `BatchUpdateBlobs` and the byte-stream write become `Op.writeBlob`, and
  `UpdateActionResult` becomes `Op.updateActionResult`. A byte-stream upload
  is staged outside the tree and becomes one `writeBlob` when it completes.
  These need the `commit` verb. Each accepted write is an ordinary commit.
* Every request carries an `instance_name` (`Request.instanceName`); requests
  addressed to another instance are refused with `Error.invalidInstance`.
* A blob is accepted only when the digest under `digest.alg` and the length of
  the bytes equal the digest in the request.
* The empty blob for any supported algorithm is never stored and always present.
* An action result names the digests of its outputs, including output files,
  standard output and error, and `output_directories` (`Tree` / root
  `Directory` protos). `outputs` is the **transitive** set of all CAS digests
  needed by an `ActionResult` — every direct blob plus every `Tree`/`Directory`
  proto and every nested file and subdirectory blob reachable through it
  (`transitiveOutputs`). A result is served only while every one of those
  blobs is readable (`getActionResult_complete`,
  `getActionResult_transitive_complete`). When any direct or transitive output
  is missing, the answer is the answer for an action that was never recorded,
  so the client runs the action again instead of failing later on a missing
  file inside an output directory.
* `Op.evictBlob` and `Op.evictResult` are not REAPI calls. Only the retention
  job (`Terrane.Cache.Retention`) issues them.

## Theorems

* `lawful`: the surface is `Surface.Lawful` for the store's own rules `step`.
* `alg_isolated`: writes under one digest algorithm never disturb another.
* `readBlob_digest`: bytes that are served hash to the digest asked for (under
  its algorithm) and have its size.
* `mem_findMissing`: `findMissing` is exactly the digests `readBlob` would
  not serve.
* `getActionResult_complete`, `getActionResult_incomplete`,
  `getActionResult_transitive_complete`: a result is served only with every
  direct and transitive output present; otherwise the answer is that of an
  unknown action.
* `write_idempotent`: an accepted write, repeated, gives the same tree.
* `readBlob_empty`, `empty_not_missing`, `write_empty`: the empty blob is
  present in every store for every algorithm and writing it stores nothing.
* `read_unchanged`, `commit_suffices`: a `read` call leaves the tree as it
  was, and a token that may commit may make every call.
* `check_sound`: the executable check accepts only well-formed trees.
-/

namespace Terrane.Cache.Reapi

open Terrane.Tree (Canonical)

/-! ## Algorithms, digests, and capabilities -/

/-- The name of the blob directory: `cas`. -/
def casDir : Bytes := [0x63, 0x61, 0x73]

/-- The name of the action result directory: `ac`. -/
def acDir : Bytes := [0x61, 0x63]

/-- Supported REAPI v2 digest functions. Both produce 64 lowercase hexadecimal
digits, so entries are namespaced under `cas/<alg>/` and `ac/<alg>/`. -/
inductive DigestAlg where
  /-- SHA-256 (`DigestFunction.Value.SHA256`). -/
  | sha256
  /-- BLAKE3 (`DigestFunction.Value.BLAKE3`). -/
  | blake3
  deriving DecidableEq, Repr

/-- The subdirectory name of a digest algorithm. -/
def DigestAlg.dir : DigestAlg → Bytes
  | .sha256 => Ident.ascii "sha256"
  | .blake3 => Ident.ascii "blake3"

/-- Every supported digest algorithm. -/
def DigestAlg.all : List DigestAlg := [.sha256, .blake3]

/-- Distinct algorithms have distinct directory names. -/
theorem DigestAlg.dir_injective {a b : DigestAlg} (same : a.dir = b.dir) : a = b := by
  cases a <;> cases b <;> first | rfl | exact absurd same (by decide)

/-- Every algorithm directory name is a valid tree entry name. -/
theorem DigestAlg.validName_dir (alg : DigestAlg) : validName alg.dir = true := by
  cases alg <;> decide

/-- Every algorithm is in `DigestAlg.all`. -/
theorem DigestAlg.mem_all (alg : DigestAlg) : alg ∈ DigestAlg.all := by
  cases alg <;> simp [DigestAlg.all]

/-- The 64-hex digest of `bytes` under `alg`. -/
def hashHex : DigestAlg → Bytes → Bytes
  | .sha256, bytes => sha256Hex bytes
  | .blake3, bytes => Ident.hexEncode (Blake3.hash256 bytes)

/-- The digest text of any bytes under any supported algorithm is a valid
64-hex hash. -/
theorem validHash_hashHex (alg : DigestAlg) (bytes : Bytes) : validHash (hashHex alg bytes) = true := by
  cases alg with
  | sha256 => exact validHash_sha256Hex bytes
  | blake3 =>
    simp [validHash, hashHex, Ident.hexEncode_length, Blake3.hash256_length, all_isHex_hexEncode]

/-- Supported REAPI v2 compressors (`Compressor.Value`). -/
inductive Compressor where
  /-- Uncompressed (`IDENTITY`). -/
  | identity
  /-- Zstandard (`ZSTD`). -/
  | zstd
  deriving DecidableEq, Repr

/-- REAPI v2 `ServerCapabilities` returned by `GetCapabilities`. -/
structure Capabilities where
  /-- The `instance_name` this cache instance serves. -/
  instanceName : Bytes
  /-- Supported digest functions. -/
  digestFunctions : List DigestAlg
  /-- Supported CAS compressors. -/
  supportedCompressors : List Compressor
  /-- Whether `UpdateActionResult` is permitted on this instance. -/
  actionCacheUpdateEnabled : Bool
  deriving DecidableEq, Repr

/-- Gateway settings for one REAPI cache instance. -/
structure Config where
  /-- The REAPI v2 `instance_name` served on this ref. -/
  instanceName : Bytes := []
  /-- Whether `UpdateActionResult` is enabled (`actionCacheUpdateEnabled`). -/
  actionCacheUpdateEnabled : Bool := true
  deriving DecidableEq, Repr

/-- Capabilities advertised for a configured instance. -/
def capabilities (cfg : Config) : Capabilities where
  instanceName := cfg.instanceName
  digestFunctions := DigestAlg.all
  supportedCompressors := [.identity, .zstd]
  actionCacheUpdateEnabled := cfg.actionCacheUpdateEnabled

/-- A REAPI digest: the algorithm, the 64 lowercase hexadecimal digits, and
the size in bytes. -/
structure BlobDigest where
  /-- The digest algorithm (`sha256` or `blake3`). Defaults to `sha256`. -/
  alg : DigestAlg := .sha256
  /-- The hash text. It is the entry's name below `cas/<alg>/` or `ac/<alg>/`. -/
  hash : Bytes
  /-- The number of bytes hashed. -/
  size : Nat
  deriving DecidableEq, Repr

/-- The digest of some bytes under an algorithm. -/
def digestOf (alg : DigestAlg) (bytes : Bytes) : BlobDigest :=
  ⟨alg, hashHex alg bytes, bytes.length⟩

/-- The digest of the empty blob under an algorithm. -/
def emptyDigest (alg : DigestAlg := .sha256) : BlobDigest :=
  digestOf alg []

/-- What a REAPI client can observe: the stored blob under each `(alg, hash)`
and the stored result under each `(alg, actionHash)`. -/
structure Store where
  /-- The stored blob of an algorithm and hash. -/
  blob : DigestAlg → Bytes → Option Bytes
  /-- The stored result of an action, as the bytes of its `ActionResult`
  message. -/
  result : DigestAlg → Bytes → Option Bytes

/-- One write. -/
inductive Op where
  /-- Store a blob under the digest the client computed. -/
  | writeBlob (digest : BlobDigest) (bytes : Bytes)
  /-- Record the result of an action. -/
  | updateActionResult (action : BlobDigest) (result : Bytes)
  /-- Forget a blob. Issued only by retention. -/
  | evictBlob (alg : DigestAlg) (hash : Bytes)
  /-- Forget an action result. Issued only by retention. -/
  | evictResult (alg : DigestAlg) (action : Bytes)

/-- Why a request is refused. -/
inductive Error where
  /-- The bytes do not have the digest and length the request states. -/
  | digestMismatch
  /-- The action digest's hash is not 64 lowercase hexadecimal digits. -/
  | invalidDigest
  /-- There is no such entry to forget. -/
  | notFound
  /-- The request's `instance_name` does not match this cache instance. -/
  | invalidInstance
  /-- Action cache updates are disabled on this instance. -/
  | permissionDenied
  deriving DecidableEq, Repr

/-- The store's own rules. A blob is kept under `(digest.alg, digest.hash)`
when the request's digest is the digest of the bytes; the empty blob is
accepted and not kept. A result is kept under `(action.alg, action.hash)`.
Forgetting removes one entry that exists. -/
def step : Op → Store → Except Error Store
  | .writeBlob digest bytes, store =>
    if digestOf digest.alg bytes = digest then
      if bytes = [] then .ok store
      else .ok { store with blob := fun a h => if a = digest.alg ∧ h = digest.hash then some bytes else store.blob a h }
    else .error .digestMismatch
  | .updateActionResult action result, store =>
    if validHash action.hash then
      .ok { store with result := fun a h => if a = action.alg ∧ h = action.hash then some result else store.result a h }
    else .error .invalidDigest
  | .evictBlob alg hash, store =>
    match store.blob alg hash with
    | some _ => .ok { store with blob := fun a h => if a = alg ∧ h = hash then none else store.blob a h }
    | none => .error .notFound
  | .evictResult alg action, store =>
    match store.result alg action with
    | some _ => .ok { store with result := fun a h => if a = alg ∧ h = action then none else store.result a h }
    | none => .error .notFound

/-! ## Algorithm-namespaced tree helpers -/

/-- Sets `top/<alg>/<hash>` to `node`. -/
def setAlgEntry (tree : Node) (top : Bytes) (alg : DigestAlg) (hash : Bytes) (node : Node) : Node :=
  setEntry tree top alg.dir (.dir (Tree.insert hash node (dirAt tree [top, alg.dir])))

/-- Removes `top/<alg>/<hash>`. -/
def dropAlgEntry (tree : Node) (top : Bytes) (alg : DigestAlg) (hash : Bytes) : Node :=
  setEntry tree top alg.dir (.dir (Tree.erase hash (dirAt tree [top, alg.dir])))

/-- Reading any algorithm-namespaced path after `setAlgEntry`. -/
theorem fileAt_setAlgEntry (contents : Contents) (tree : Node) (top : Bytes) (alg : DigestAlg)
    (hash bytes dir : Bytes) (a : DigestAlg) (h : Bytes) :
    fileAt contents (setAlgEntry tree top alg hash (contents.file bytes)) [dir, a.dir, h] =
      if dir = top ∧ a = alg ∧ h = hash then some bytes
      else fileAt contents tree [dir, a.dir, h] := by
  simp only [fileAt, setAlgEntry, lookup_setEntry_below]
  by_cases hdir : dir = top
  · subst hdir
    by_cases halg : a = alg
    · subst halg
      simp only [and_self, ite_true, Tree.lookup_one, Tree.find_insert]
      by_cases hh : h = hash
      · subst hh
        simp [bytesOf_file]
      · simp only [hh, ite_false]
        rw [find_dirAt]
        rfl
    · have hneq : a.dir ≠ alg.dir := fun eq => halg (DigestAlg.dir_injective eq)
      simp [halg, hneq]
  · simp [hdir]

/-- Reading any algorithm-namespaced path after `dropAlgEntry`. -/
theorem fileAt_dropAlgEntry (contents : Contents) (tree : Node) (top : Bytes) (alg : DigestAlg)
    (hash dir : Bytes) (a : DigestAlg) (h : Bytes) :
    fileAt contents (dropAlgEntry tree top alg hash) [dir, a.dir, h] =
      if dir = top ∧ a = alg ∧ h = hash then none
      else fileAt contents tree [dir, a.dir, h] := by
  simp only [fileAt, dropAlgEntry, lookup_setEntry_below]
  by_cases hdir : dir = top
  · subst hdir
    by_cases halg : a = alg
    · subst halg
      simp only [and_self, ite_true, Tree.lookup_one, Tree.find_erase]
      by_cases hh : h = hash
      · subst hh
        simp [bytesOf]
      · simp only [hh, ite_false]
        rw [find_dirAt]
        rfl
    · have hneq : a.dir ≠ alg.dir := fun eq => halg (DigestAlg.dir_injective eq)
      simp [halg, hneq]
  · simp [hdir]

/-- `setAlgEntry` preserves canonicality. -/
theorem canonical_setAlgEntry {tree : Node} {top : Bytes} {alg : DigestAlg} {hash : Bytes}
    {node : Node} (canon : Canonical tree) (validTop : validName top = true)
    (validHashName : validName hash = true) (canonNode : Canonical node) :
    Canonical (setAlgEntry tree top alg hash node) :=
  canonical_setEntry canon validTop (DigestAlg.validName_dir alg)
    (Tree.canonical_insert (canonical_dirAt canon [top, alg.dir]) validHashName canonNode)

/-- `dropAlgEntry` preserves canonicality. -/
theorem canonical_dropAlgEntry {tree : Node} {top : Bytes} (alg : DigestAlg) (hash : Bytes)
    (canon : Canonical tree) (validTop : validName top = true) :
    Canonical (dropAlgEntry tree top alg hash) :=
  canonical_setEntry canon validTop (DigestAlg.validName_dir alg)
    (Tree.canonical_erase hash (canonical_dirAt canon [top, alg.dir]))

/-- `setAlgEntry` is idempotent. -/
theorem setAlgEntry_setAlgEntry (tree : Node) (top : Bytes) (alg : DigestAlg) (hash : Bytes)
    (node : Node) :
    setAlgEntry (setAlgEntry tree top alg hash node) top alg hash node =
      setAlgEntry tree top alg hash node := by
  have inner : dirAt (setAlgEntry tree top alg hash node) [top, alg.dir] =
      Tree.insert hash node (dirAt tree [top, alg.dir]) := by
    simp [dirAt, setAlgEntry, lookup_setEntry]
  show setEntry (setAlgEntry tree top alg hash node) top alg.dir
      (.dir (Tree.insert hash node (dirAt (setAlgEntry tree top alg hash node) [top, alg.dir]))) = _
  rw [inner, Tree.insert_insert]
  exact setEntry_setEntry tree top alg.dir (.dir (Tree.insert hash node (dirAt tree [top, alg.dir])))

/-! ## The surface -/

/-- What a client sees of a tree: the readable files of `cas/<alg>/` and
`ac/<alg>/`. -/
def project (contents : Contents) (tree : Node) : Store where
  blob alg hash := fileAt contents tree [casDir, alg.dir, hash]
  result alg action := fileAt contents tree [acDir, alg.dir, action]

/-- What a write does to the tree. -/
def apply (contents : Contents) : Op → Node → Except Error Node
  | .writeBlob digest bytes, tree =>
    if digestOf digest.alg bytes = digest then
      if bytes = [] then .ok tree
      else .ok (setAlgEntry tree casDir digest.alg digest.hash (contents.file bytes))
    else .error .digestMismatch
  | .updateActionResult action result, tree =>
    if validHash action.hash then
      .ok (setAlgEntry tree acDir action.alg action.hash (contents.file result))
    else .error .invalidDigest
  | .evictBlob alg hash, tree =>
    match fileAt contents tree [casDir, alg.dir, hash] with
    | some _ => .ok (dropAlgEntry tree casDir alg hash)
    | none => .error .notFound
  | .evictResult alg action, tree =>
    match fileAt contents tree [acDir, alg.dir, action] with
    | some _ => .ok (dropAlgEntry tree acDir alg action)
    | none => .error .notFound

/-- Every stored blob is stored under the hash of its bytes for its algorithm. -/
def Sound (store : Store) : Prop :=
  ∀ alg hash bytes, store.blob alg hash = some bytes → hash = hashHex alg bytes

/-- The trees the surface presents: canonical, with every readable file of
`cas/<alg>/` named by the `alg` hash of its bytes. -/
def WellFormed (contents : Contents) (tree : Node) : Prop :=
  Canonical tree ∧ Sound (project contents tree)

/-- The REAPI cache as a surface. -/
def surface (contents : Contents) : Surface Store Op Error where
  project := project contents
  apply := apply contents
  WellFormed := WellFormed contents
  step := step

/-- A write to the tree shows a client what the store's rules say. This holds
for every tree, well formed or not. -/
theorem simulates (contents : Contents) (op : Op) (tree : Node) :
    (apply contents op tree).map (project contents) = step op (project contents tree) := by
  have apart : acDir ≠ casDir := by decide
  cases op with
  | writeBlob digest bytes =>
    simp only [apply, step]
    split
    · split
      · rfl
      · simp only [Except.map, project, fileAt_setAlgEntry, true_and, apart, false_and, ite_false]
    · rfl
  | updateActionResult action result =>
    simp only [apply, step]
    split
    · simp only [Except.map, project, fileAt_setAlgEntry, true_and, apart.symm, false_and, ite_false]
    · rfl
  | evictBlob alg hash =>
    simp only [apply, step, project]
    cases fileAt contents tree [casDir, alg.dir, hash] with
    | none => rfl
    | some _ =>
      simp only [Except.map, project, fileAt_dropAlgEntry, true_and, apart, false_and, ite_false]
  | evictResult alg action =>
    simp only [apply, step, project]
    cases fileAt contents tree [acDir, alg.dir, action] with
    | none => rfl
    | some _ =>
      simp only [Except.map, project, fileAt_dropAlgEntry, true_and, apart.symm, false_and, ite_false]

/-- Writes under one digest algorithm never disturb another algorithm's blobs
or action results (no SHA-256 / BLAKE3 namespace collisions). -/
theorem alg_isolated {store store' : Store} {digest : BlobDigest} {bytes : Bytes}
    (stepped : step (.writeBlob digest bytes) store = .ok store') {other : DigestAlg}
    (diff : other ≠ digest.alg) (hash : Bytes) :
    store'.blob other hash = store.blob other hash := by
  simp only [step] at stepped
  split at stepped
  · split at stepped
    · cases stepped; rfl
    · cases stepped; simp [diff]
  · cases stepped

/-- The store's rules keep every blob under its own algorithm and hash. -/
theorem step_sound {op : Op} {store store' : Store} (sound : Sound store)
    (stepped : step op store = .ok store') : Sound store' := by
  cases op with
  | writeBlob digest bytes =>
    simp only [step] at stepped
    split at stepped
    · next agrees =>
      split at stepped
      · cases stepped
        exact sound
      · cases stepped
        intro alg hash stored found
        simp only at found
        split at found
        · next same =>
          cases found
          rw [same.1, same.2, ← agrees]
          rfl
        · exact sound alg hash stored found
    · cases stepped
  | updateActionResult action result =>
    simp only [step] at stepped
    split at stepped
    · cases stepped
      exact sound
    · cases stepped
  | evictBlob alg hash =>
    simp only [step] at stepped
    split at stepped
    · cases stepped
      intro a other stored found
      simp only at found
      split at found
      · cases found
      · exact sound a other stored found
    · cases stepped
  | evictResult alg action =>
    simp only [step] at stepped
    split at stepped
    · cases stepped
      exact sound
    · cases stepped

/-- An accepted write keeps the tree canonical. -/
theorem apply_canonical {contents : Contents} {op : Op} {tree tree' : Node} (canon : Canonical tree)
    (applied : apply contents op tree = .ok tree') : Canonical tree' := by
  have validCas : validName casDir = true := by decide
  have validAc : validName acDir = true := by decide
  cases op with
  | writeBlob digest bytes =>
    simp only [apply] at applied
    split at applied
    · next agrees =>
      split at applied
      · cases applied
        exact canon
      · cases applied
        refine canonical_setAlgEntry canon validCas ?_ (.file _ _ _)
        rw [← agrees]
        exact validName_of_validHash (validHash_hashHex digest.alg bytes)
    · cases applied
  | updateActionResult action result =>
    simp only [apply] at applied
    split at applied
    · next valid =>
      cases applied
      exact canonical_setAlgEntry canon validAc (validName_of_validHash valid) (.file _ _ _)
    · cases applied
  | evictBlob alg hash =>
    simp only [apply] at applied
    split at applied
    · cases applied
      exact canonical_dropAlgEntry alg hash canon validCas
    · cases applied
  | evictResult alg action =>
    simp only [apply] at applied
    split at applied
    · cases applied
      exact canonical_dropAlgEntry alg action canon validAc
    · cases applied

/-- The surface is lawful: writes keep the tree well formed, and a client
sees exactly what the store's rules produce. -/
theorem lawful (contents : Contents) : Surface.Lawful (surface contents) where
  preserves := by
    intro op tree tree' wellFormed applied
    refine ⟨apply_canonical wellFormed.1 applied, step_sound (op := op) wellFormed.2 ?_⟩
    have applied' : apply contents op tree = .ok tree' := applied
    have sim := simulates contents op tree
    rw [applied'] at sim
    exact sim.symm
  simulates := fun op tree _ => simulates contents op tree

/-! ## Reads and transitive outputs -/

/-- The bytes served for a digest. The empty blob for the requested algorithm
is always served. Any other blob is served when it is stored under
`(digest.alg, digest.hash)` and has the stated size. -/
def readBlob (store : Store) (digest : BlobDigest) : Option Bytes :=
  if digest = emptyDigest digest.alg then some []
  else
    match store.blob digest.alg digest.hash with
    | some bytes => if bytes.length = digest.size then some bytes else none
    | none => none

/-- The digests of a request that the store cannot serve, in request order. -/
def findMissing (store : Store) (digests : List BlobDigest) : List BlobDigest :=
  digests.filter fun digest => (readBlob store digest).isNone

/-- Direct output references extracted from an `ActionResult` message:
* `directBlobs`: output files, `stdout_digest`, `stderr_digest`, and any inline
  blob references directly named in the `ActionResult`.
* `outputTrees`: root `Tree` (`output_directories.tree_digest`) or `Directory`
  (`output_directories.root_directory_digest`) proto digests whose nested files
  and subdirectories must also be present in the CAS. -/
structure ActionOutputs where
  /-- Directly referenced file, stdout, and stderr blob digests. -/
  directBlobs : List BlobDigest
  /-- Root `Tree` / `Directory` proto digests from `output_directories`. -/
  outputTrees : List BlobDigest
  deriving DecidableEq, Repr

/-- Helper: expands one frontier level by reading each blob and collecting its
`children`, failing closed (`none`) if any frontier blob is unreadable. -/
def expandFrontier (store : Store) (children : Bytes → List BlobDigest) :
    List BlobDigest → Option (List BlobDigest)
  | [] => some []
  | d :: rest =>
    match readBlob store d, expandFrontier store children rest with
    | some bytes, some more => some (children bytes ++ more)
    | _, _ => none

/-- Expands a frontier of `Tree` / `Directory` proto digests up to `depth`
levels, failing closed (`none`) if any frontier digest is unreadable OR if at
`depth = 0` any frontier digest still has non-empty `children` (closing silent
depth-truncation holes). -/
def expandTrees (store : Store) (children : Bytes → List BlobDigest) :
    Nat → List BlobDigest → Option (List BlobDigest)
  | 0, frontier =>
    match expandFrontier store children frontier with
    | some [] => some frontier
    | _ => none
  | depth + 1, frontier =>
    match expandFrontier store children frontier with
    | none => none
    | some next =>
      (expandTrees store children depth next).map (frontier ++ ·)

/-- The transitive set of all CAS digests required by an `ActionResult`:
every direct output blob, every `output_directories` `Tree`/`Directory` digest,
and every nested file and subdirectory digest reachable from them. Fails closed
(`none`) if any referenced tree/directory is unreadable or exceeds `depth`. -/
def transitiveOutputs (store : Store) (direct : Bytes → ActionOutputs)
    (children : Bytes → List BlobDigest) (depth : Nat) (result : Bytes) :
    Option (List BlobDigest) :=
  let out := direct result
  (expandTrees store children depth out.outputTrees).map (out.directBlobs ++ ·)

/-- Transitive reachability of CAS blobs through `output_directories` trees to
arbitrary depth. -/
inductive ReachableOutput (store : Store) (children : Bytes → List BlobDigest)
    (roots : List BlobDigest) : BlobDigest → Prop where
  | root {d : BlobDigest} : d ∈ roots → ReachableOutput store children roots d
  | step {p child : BlobDigest} {bytes : Bytes} :
      ReachableOutput store children roots p →
      readBlob store p = some bytes →
      child ∈ children bytes →
      ReachableOutput store children roots child

private theorem expandFrontier_spec {store : Store} {children : Bytes → List BlobDigest}
    {frontier next : List BlobDigest}
    (h : expandFrontier store children frontier = some next) :
    (∀ d ∈ frontier, ∃ bytes, readBlob store d = some bytes ∧
      ∀ c ∈ children bytes, c ∈ next) := by
  induction frontier generalizing next with
  | nil => intro d hd; cases hd
  | cons d rest ih =>
    unfold expandFrontier at h
    cases hRead : readBlob store d with
    | none => simp [hRead] at h
    | some bytes =>
      cases hRest : expandFrontier store children rest with
      | none => simp [hRead, hRest] at h
      | some more =>
        simp only [hRead, hRest, Option.some.injEq] at h
        subst h
        intro x hx
        rcases List.mem_cons.mp hx with rfl | hInRest
        · exact ⟨bytes, hRead, fun c hc => List.mem_append_left _ hc⟩
        · obtain ⟨b', hR', hSub⟩ := ih hRest x hInRest
          exact ⟨b', hR', fun c hc => List.mem_append_right _ (hSub c hc)⟩

/-- If `expandTrees` returns `some acc`, then EVERY blob transitively reachable
from `frontier` to arbitrary depth is contained in `acc` and readable in
`store`. -/
theorem expandTrees_complete {store : Store} {children : Bytes → List BlobDigest}
    {depth : Nat} {frontier acc : List BlobDigest}
    (h : expandTrees store children depth frontier = some acc) :
    (∀ d ∈ frontier, d ∈ acc) ∧
      ∀ d, ReachableOutput store children frontier d → d ∈ acc ∧ (readBlob store d).isSome = true := by
  induction depth generalizing frontier acc with
  | zero =>
    unfold expandTrees at h
    cases hFront : expandFrontier store children frontier with
    | none => simp [hFront] at h
    | some next =>
      cases next with
      | cons _ _ => simp [hFront] at h
      | nil =>
        simp only [hFront, Option.some.injEq] at h
        subst h
        have hRead := expandFrontier_spec hFront
        refine ⟨fun _ hd => hd, fun d hReach => ?_⟩
        induction hReach with
        | root hd =>
          obtain ⟨bytes, hR, _⟩ := hRead _ hd
          exact ⟨hd, by simp [hR]⟩
        | step _ hReadP hChild ih =>
          obtain ⟨bytes, hR, hEmpty⟩ := hRead _ ih.1
          rw [hReadP] at hR
          cases hR
          exact absurd (hEmpty _ hChild) (by simp)
  | succ k ih =>
    unfold expandTrees at h
    cases hFront : expandFrontier store children frontier with
    | none => simp [hFront] at h
    | some next =>
      simp only [hFront] at h
      obtain ⟨rest, hRec, hEq⟩ := Option.map_eq_some_iff.mp h
      subst hEq
      have hRead := expandFrontier_spec hFront
      obtain ⟨hNextIn, hNextComplete⟩ := ih hRec
      refine ⟨fun _ hd => List.mem_append_left _ hd, fun d hReach => ?_⟩
      induction hReach with
      | root hd =>
        obtain ⟨bytes, hR, _⟩ := hRead _ hd
        exact ⟨List.mem_append_left _ hd, by simp [hR]⟩
      | step hReachP hReadP hChild ihStep =>
        cases hReachP with
        | root hp =>
          obtain ⟨bytes, hR, hSub⟩ := hRead _ hp
          rw [hReadP] at hR
          cases hR
          have hInNext := hSub _ hChild
          obtain ⟨hInRest, hRChild⟩ := hNextComplete _ (.root hInNext)
          exact ⟨List.mem_append_right _ hInRest, hRChild⟩
        | step hReachPP hReadPP hChildP =>
          -- Every step past a root reaches `next` at depth 1 and stays inside `ReachableOutput next`
          have hReachNext : ∀ x, ReachableOutput store children frontier x →
              x ∈ frontier ∨ ReachableOutput store children next x := by
            intro x hx
            induction hx with
            | root hr => exact .inl hr
            | step _ hRp hCp ihx =>
              rcases ihx with hInF | hInN
              · obtain ⟨b0, hR0, hSub0⟩ := hRead _ hInF
                rw [hRp] at hR0
                cases hR0
                exact .inr (.root (hSub0 _ hCp))
              · exact .inr (.step hInN hRp hCp)
          rcases hReachNext _ (.step hReachPP hReadPP hChildP) with hInF | hInN
          · obtain ⟨b0, hR0, hSub0⟩ := hRead _ hInF
            rw [hReadP] at hR0
            cases hR0
            obtain ⟨hInRest, hRChild⟩ := hNextComplete _ (.root (hSub0 _ hChild))
            exact ⟨List.mem_append_right _ hInRest, hRChild⟩
          · obtain ⟨hInRest, hRChild⟩ := hNextComplete _ (.step hInN hReadP hChild)
            exact ⟨List.mem_append_right _ hInRest, hRChild⟩

/-- At `depth = 0`, `expandTrees` fails closed (`none`) if any frontier digest
still has non-empty children. -/
theorem expandTrees_depth_zero_fails {store : Store} {children : Bytes → List BlobDigest}
    {frontier : List BlobDigest} {d child : BlobDigest} {bytes : Bytes}
    (hd : d ∈ frontier) (hRead : readBlob store d = some bytes) (hChild : child ∈ children bytes) :
    expandTrees store children 0 frontier = none := by
  unfold expandTrees
  cases hFront : expandFrontier store children frontier with
  | none => rfl
  | some next =>
    cases next with
    | cons _ _ => rfl
    | nil =>
      obtain ⟨b', hR', hSub⟩ := expandFrontier_spec hFront d hd
      rw [hRead] at hR'
      cases hR'
      exact absurd (hSub child hChild) (by simp)

/-! ### Fallible protobuf decoding (fail-closed transitive outputs) -/

/-- Expands one frontier level of `Directory`/`Tree` protos using a typed
fallible decoder `parseDir : Bytes → Option (List BlobDigest × List BlobDigest)`
returning `(files, subdirs)`:
* every `d ∈ frontier` is read from `store` and decoded via `parseDir` (failing
  closed with `none` if any frontier blob is unreadable or corrupt);
* `files` are collected as leaf blob digests without ever recursing into them
  or attempting to parse regular file bytes as `Directory` protos;
* `subdirs` form the next directory frontier. -/
def expandFrontierChecked (store : Store)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) :
    List BlobDigest → Option (List BlobDigest × List BlobDigest)
  | [] => some ([], [])
  | d :: rest =>
    match readBlob store d with
    | none => none
    | some bytes =>
      match parseDir bytes, expandFrontierChecked store parseDir rest with
      | some (files, subdirs), some (moreFiles, moreSubdirs) =>
        some (files ++ moreFiles, subdirs ++ moreSubdirs)
      | _, _ => none

/-- Expands a frontier of `Directory`/`Tree` proto digests up to `depth` levels
with a typed fallible decoder `parseDir` returning `(files, subdirs)`. Every
discovered `FileNode` leaf is added to the returned pinned list without being
recursively parsed as a `Directory`. Fails closed (`none`) if any reachable
directory blob is unreadable, fails protobuf decoding, or still has non-empty
`subdirs` at `depth = 0`. -/
def expandTreesChecked (store : Store)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) :
    Nat → List BlobDigest → Option (List BlobDigest)
  | 0, frontier =>
    match expandFrontierChecked store parseDir frontier with
    | some (files, []) => some (frontier ++ files)
    | _ => none
  | depth + 1, frontier =>
    match expandFrontierChecked store parseDir frontier with
    | none => none
    | some (files, subdirs) =>
      (expandTreesChecked store parseDir depth subdirs).map (frontier ++ files ++ ·)

/-- Fallible-decoder transitive CAS digests required by an `ActionResult`:
fails closed (`none`) if decoding the `ActionResult` fails (`direct result = none`),
or if any reachable `output_directories` `Tree`/`Directory` blob is unreadable,
corrupt (`parseDir bytes = none`), or exceeds `depth`. Regular `FileNode` leaves
returned in the first component of `parseDir` are pinned directly and are NEVER
parsed as `Directory` protos. -/
def transitiveOutputsChecked (store : Store) (direct : Bytes → Option ActionOutputs)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) (depth : Nat) (result : Bytes) :
    Option (List BlobDigest) :=
  match direct result with
  | none => none
  | some out =>
    (expandTreesChecked store parseDir depth out.outputTrees).map (out.directBlobs ++ ·)

/-- Transitive reachability of `Directory`/`Tree` proto blobs along `subdirs`
edges under a typed fallible decoder `parseDir`. -/
inductive ReachableDirChecked (store : Store)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest))
    (roots : List BlobDigest) : BlobDigest → Prop where
  | root {d : BlobDigest} : d ∈ roots → ReachableDirChecked store parseDir roots d
  | subdir {p sub : BlobDigest} {bytes : Bytes} {files subdirs : List BlobDigest} :
      ReachableDirChecked store parseDir roots p →
      readBlob store p = some bytes →
      parseDir bytes = some (files, subdirs) →
      sub ∈ subdirs →
      ReachableDirChecked store parseDir roots sub

/-- Transitive reachability of ANY CAS output blob (either a reachable
`Directory`/`Tree` proto OR a `FileNode` leaf inside a reachable directory)
under a typed fallible decoder `parseDir`. -/
inductive ReachableOutputChecked (store : Store)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest))
    (roots : List BlobDigest) : BlobDigest → Prop where
  | dir {d : BlobDigest} :
      ReachableDirChecked store parseDir roots d →
      ReachableOutputChecked store parseDir roots d
  | file {p f : BlobDigest} {bytes : Bytes} {files subdirs : List BlobDigest} :
      ReachableDirChecked store parseDir roots p →
      readBlob store p = some bytes →
      parseDir bytes = some (files, subdirs) →
      f ∈ files →
      ReachableOutputChecked store parseDir roots f

private theorem expandFrontierChecked_spec {store : Store}
    {parseDir : Bytes → Option (List BlobDigest × List BlobDigest)}
    {frontier filesAll subdirsAll : List BlobDigest}
    (h : expandFrontierChecked store parseDir frontier = some (filesAll, subdirsAll)) :
    ∀ d ∈ frontier, ∃ bytes files subdirs, readBlob store d = some bytes ∧
      parseDir bytes = some (files, subdirs) ∧
      (∀ f ∈ files, f ∈ filesAll) ∧ (∀ s ∈ subdirs, s ∈ subdirsAll) := by
  induction frontier generalizing filesAll subdirsAll with
  | nil => intro _ hd; cases hd
  | cons d rest ih =>
    unfold expandFrontierChecked at h
    cases hRead : readBlob store d with
    | none => simp [hRead] at h
    | some bytes =>
      rw [hRead] at h
      simp only at h
      cases hDir : parseDir bytes with
      | none => simp [hDir] at h
      | some fs =>
        rcases fs with ⟨files, subdirs⟩
        cases hRest : expandFrontierChecked store parseDir rest with
        | none => simp [hDir, hRest] at h
        | some more =>
          rcases more with ⟨moreFiles, moreSubdirs⟩
          simp only [hDir, hRest, Option.some.injEq, Prod.mk.injEq] at h
          obtain ⟨rfl, rfl⟩ := h
          intro x hx
          rcases List.mem_cons.mp hx with rfl | hInRest
          · exact ⟨bytes, files, subdirs, hRead, hDir,
              fun f hf => List.mem_append_left _ hf,
              fun s hs => List.mem_append_left _ hs⟩
          · obtain ⟨b', fs', ss', hR', hD', hSubF, hSubS⟩ := ih hRest x hInRest
            exact ⟨b', fs', ss', hR', hD',
              fun f hf => List.mem_append_right _ (hSubF f hf),
              fun s hs => List.mem_append_right _ (hSubS s hs)⟩

/-- Expanding an empty frontier succeeds at any depth and yields `[]`. -/
theorem expandTreesChecked_nil (store : Store)
    (parseDir : Bytes → Option (List BlobDigest × List BlobDigest)) :
    ∀ depth, expandTreesChecked store parseDir depth [] = some []
  | 0 => rfl
  | k + 1 => by simp [expandTreesChecked, expandFrontierChecked, expandTreesChecked_nil store parseDir k]

/-- If `expandTreesChecked` succeeds with `some acc`, then every reachable
`Directory`/`Tree` proto is in `acc`, readable in `store`, and validly decoded
by `parseDir`, AND every `FileNode` leaf inside any reachable directory is also
in `acc` (`ReachableOutputChecked`). -/
theorem expandTreesChecked_complete {store : Store}
    {parseDir : Bytes → Option (List BlobDigest × List BlobDigest)} {depth : Nat}
    {frontier acc : List BlobDigest}
    (h : expandTreesChecked store parseDir depth frontier = some acc) :
    (∀ d ∈ frontier, d ∈ acc) ∧
      (∀ d, ReachableDirChecked store parseDir frontier d →
        d ∈ acc ∧ ∃ bytes files subdirs,
          readBlob store d = some bytes ∧ parseDir bytes = some (files, subdirs) ∧
          ∀ f ∈ files, f ∈ acc) ∧
      (∀ d, ReachableOutputChecked store parseDir frontier d → d ∈ acc) := by
  have hMain :
      (∀ d ∈ frontier, d ∈ acc) ∧
      (∀ d, ReachableDirChecked store parseDir frontier d →
        d ∈ acc ∧ ∃ bytes files subdirs,
          readBlob store d = some bytes ∧ parseDir bytes = some (files, subdirs) ∧
          ∀ f ∈ files, f ∈ acc) := by
    induction depth generalizing frontier acc with
    | zero =>
      unfold expandTreesChecked at h
      cases hFront : expandFrontierChecked store parseDir frontier with
      | none => simp [hFront] at h
      | some res =>
        rcases res with ⟨filesAll, subdirsAll⟩
        cases subdirsAll with
        | cons _ _ => simp [hFront] at h
        | nil =>
          simp only [hFront, Option.some.injEq] at h
          subst h
          have hRead := expandFrontierChecked_spec hFront
          have hNoSub : ∀ x, ReachableDirChecked store parseDir frontier x → x ∈ frontier := by
            intro x hx
            induction hx with
            | root hr => exact hr
            | subdir _ hRx hDx hSx ihx =>
              obtain ⟨b0, f0, s0, hR0, hD0, _, hSubS0⟩ := hRead _ ihx
              rw [hRx] at hR0; cases hR0
              rw [hDx] at hD0; cases hD0
              exact absurd (hSubS0 _ hSx) (by simp)
          refine ⟨fun _ hd => List.mem_append_left _ hd, fun d hReach => ?_⟩
          have hd := hNoSub d hReach
          obtain ⟨bytes, files, subdirs, hR, hD, hSubF, _⟩ := hRead d hd
          exact ⟨List.mem_append_left _ hd, bytes, files, subdirs, hR, hD,
            fun f hf => List.mem_append_right _ (hSubF f hf)⟩
    | succ k ih =>
      unfold expandTreesChecked at h
      cases hFront : expandFrontierChecked store parseDir frontier with
      | none => simp [hFront] at h
      | some res =>
        rcases res with ⟨filesAll, subdirsAll⟩
        simp only [hFront] at h
        obtain ⟨rest, hRec, hEq⟩ := Option.map_eq_some_iff.mp h
        subst hEq
        have hRead := expandFrontierChecked_spec hFront
        obtain ⟨_, hNextComplete⟩ := ih hRec
        refine ⟨fun _ hd => List.mem_append_left _ (List.mem_append_left _ hd), fun d hReach => ?_⟩
        have hLiftNext : ∀ x, ReachableDirChecked store parseDir subdirsAll x →
            x ∈ frontier ++ filesAll ++ rest ∧
              ∃ bytes files subdirs, readBlob store x = some bytes ∧
                parseDir bytes = some (files, subdirs) ∧
                ∀ f ∈ files, f ∈ frontier ++ filesAll ++ rest := by
          intro x hx
          obtain ⟨hInRest, bytes, files, subdirs, hR, hD, hFilesRest⟩ := hNextComplete x hx
          exact ⟨List.mem_append_right _ hInRest, bytes, files, subdirs, hR, hD,
            fun f hf => List.mem_append_right _ (hFilesRest f hf)⟩
        have hReachNext : ∀ x, ReachableDirChecked store parseDir frontier x →
            x ∈ frontier ∨ ReachableDirChecked store parseDir subdirsAll x := by
          intro x hx
          induction hx with
          | root hr => exact .inl hr
          | subdir _ hRp hDp hSubx ihx =>
            rcases ihx with hInF | hInN
            · obtain ⟨b0, f0, s0, hR0, hD0, _, hSubS0⟩ := hRead _ hInF
              rw [hRp] at hR0; cases hR0
              rw [hDp] at hD0; cases hD0
              exact .inr (.root (hSubS0 _ hSubx))
            · exact .inr (.subdir hInN hRp hDp hSubx)
        rcases hReachNext d hReach with hInF | hInN
        · obtain ⟨bytes, files, subdirs, hR, hD, hSubF, _⟩ := hRead d hInF
          exact ⟨List.mem_append_left _ (List.mem_append_left _ hInF),
            bytes, files, subdirs, hR, hD,
            fun f hf => List.mem_append_left _ (List.mem_append_right _ (hSubF f hf))⟩
        · exact hLiftNext d hInN
  refine ⟨hMain.1, hMain.2, fun d hOut => ?_⟩
  cases hOut with
  | dir hDir => exact (hMain.2 d hDir).1
  | file hDir hRead hParse hFile =>
    obtain ⟨_, b', fs', ss', hR', hD', hFilesAcc⟩ := hMain.2 _ hDir
    rw [hRead] at hR'; cases hR'
    rw [hParse] at hD'; cases hD'
    exact hFilesAcc d hFile

/-- A regular binary `FileNode` leaf whose bytes are unparseable as a
`Directory` proto (`parseDir fileBytes = none`) NEVER fails closed: it is
pinned alongside its containing `Directory` at every depth (including
`depth = 0` when `subdirs = []`) without ever invoking `parseDir` on the file. -/
theorem transitiveOutputsChecked_keeps_unparseable_file_leaf {store : Store}
    {direct : Bytes → Option ActionOutputs}
    {parseDir : Bytes → Option (List BlobDigest × List BlobDigest)}
    {result dirBytes : Bytes} {directBlobs files : List BlobDigest}
    {dirD fileD : BlobDigest}
    (hDirect : direct result = some ⟨directBlobs, [dirD]⟩)
    (hReadDir : readBlob store dirD = some dirBytes)
    (hParseDir : parseDir dirBytes = some (files, []))
    (hFileMem : fileD ∈ files) (depth : Nat) :
    ∃ acc, transitiveOutputsChecked store direct parseDir depth result = some acc ∧
      dirD ∈ acc ∧ fileD ∈ acc := by
  have hFront : expandFrontierChecked store parseDir [dirD] = some (files, []) := by
    simp [expandFrontierChecked, hReadDir, hParseDir]
  cases depth with
  | zero =>
    refine ⟨directBlobs ++ ([dirD] ++ files), ?_, ?_, ?_⟩
    · simp [transitiveOutputsChecked, hDirect, expandTreesChecked, hFront]
    · exact List.mem_append_right _ (List.mem_append_left _ List.mem_cons_self)
    · exact List.mem_append_right _ (List.mem_append_right _ hFileMem)
  | succ k =>
    refine ⟨directBlobs ++ ([dirD] ++ files ++ []), ?_, ?_, ?_⟩
    · simp [transitiveOutputsChecked, hDirect, expandTreesChecked, hFront,
        expandTreesChecked_nil]
    · exact List.mem_append_right _ (List.mem_append_left _ (List.mem_append_left _ List.mem_cons_self))
    · exact List.mem_append_right _ (List.mem_append_left _ (List.mem_append_right _ hFileMem))

/-- A corrupt `ActionResult` (`direct result = none`) fails closed with `none`. -/
theorem transitiveOutputsChecked_none_of_corrupt_result {store : Store}
    {direct : Bytes → Option ActionOutputs}
    {parseDir : Bytes → Option (List BlobDigest × List BlobDigest)}
    {depth : Nat} {result : Bytes} (hCorrupt : direct result = none) :
    transitiveOutputsChecked store direct parseDir depth result = none := by
  simp [transitiveOutputsChecked, hCorrupt]

/-- Any corrupt reachable `Directory`/`Tree` proto blob (`parseDir bytes = none`)
causes `transitiveOutputsChecked` to fail closed with `none`. -/
theorem transitiveOutputsChecked_none_of_corrupt_tree {store : Store}
    {direct : Bytes → Option ActionOutputs}
    {parseDir : Bytes → Option (List BlobDigest × List BlobDigest)}
    {depth : Nat} {result : Bytes} {out : ActionOutputs} {d : BlobDigest} {bytes : Bytes}
    (hDirect : direct result = some out)
    (hReach : ReachableDirChecked store parseDir out.outputTrees d)
    (hRead : readBlob store d = some bytes) (hCorrupt : parseDir bytes = none) :
    transitiveOutputsChecked store direct parseDir depth result = none := by
  unfold transitiveOutputsChecked
  rw [hDirect]
  cases hT : expandTreesChecked store parseDir depth out.outputTrees with
  | none => simp [hT]
  | some acc =>
    exfalso
    obtain ⟨_, b', _, _, hR', hD', _⟩ := (expandTreesChecked_complete hT).2.1 d hReach
    rw [hRead] at hR'; cases hR'
    rw [hCorrupt] at hD'; cases hD'

/-- At `depth = 0`, `expandTreesChecked` fails closed (`none`) if any frontier
`Directory` still has non-empty `subdirs`. -/
theorem expandTreesChecked_depth_zero_fails {store : Store}
    {parseDir : Bytes → Option (List BlobDigest × List BlobDigest)}
    {frontier files subdirs : List BlobDigest} {d sub : BlobDigest} {bytes : Bytes}
    (hd : d ∈ frontier) (hRead : readBlob store d = some bytes)
    (hParse : parseDir bytes = some (files, subdirs)) (hSub : sub ∈ subdirs) :
    expandTreesChecked store parseDir 0 frontier = none := by
  unfold expandTreesChecked
  cases hFront : expandFrontierChecked store parseDir frontier with
  | none => rfl
  | some res =>
    rcases res with ⟨filesAll, subdirsAll⟩
    cases subdirsAll with
    | cons _ _ => rfl
    | nil =>
      obtain ⟨b', fs', ss', hR', hD', _, hSubS⟩ := expandFrontierChecked_spec hFront d hd
      rw [hRead] at hR'; cases hR'
      rw [hParse] at hD'; cases hD'
      exact absurd (hSubS sub hSub) (by simp)

/-- Wrapping total decoders as `parseDir := fun b => some ([], children b)`
recovers `transitiveOutputs` identically. -/
theorem transitiveOutputsChecked_total_eq (store : Store) (direct : Bytes → ActionOutputs)
    (children : Bytes → List BlobDigest) (depth : Nat) (result : Bytes) :
    transitiveOutputsChecked store (fun b => some (direct b)) (fun b => some ([], children b))
      depth result = transitiveOutputs store direct children depth result := by
  have hFront : ∀ f, expandFrontierChecked store (fun b => some ([], children b)) f =
      (expandFrontier store children f).map (fun ns => ([], ns)) := by
    intro f
    induction f with
    | nil => rfl
    | cons d rest ih =>
      simp only [expandFrontierChecked, expandFrontier, ih]
      cases readBlob store d <;> cases expandFrontier store children rest <;> simp
  have hTrees : ∀ k f, expandTreesChecked store (fun b => some ([], children b)) k f =
      expandTrees store children k f := by
    intro k
    induction k with
    | zero =>
      intro f
      simp only [expandTreesChecked, expandTrees, hFront f]
      cases expandFrontier store children f with
      | none => rfl
      | some ns => cases ns <;> simp
    | succ k ih =>
      intro f
      simp only [expandTreesChecked, expandTrees, hFront f]
      cases expandFrontier store children f with
      | none => rfl
      | some nxt => simp [ih nxt]
  simp [transitiveOutputsChecked, transitiveOutputs, hTrees]

/-- The result served for an action: the stored result, when `outputs` succeeds
(does not hit a missing or over-deep directory tree) and every output digest it
names can be served. -/
def getActionResult (outputs : Bytes → Option (List BlobDigest)) (store : Store)
    (action : BlobDigest) : Option Bytes :=
  match store.result action.alg action.hash with
  | some result =>
    match outputs result with
    | some needed =>
      if needed.all fun digest => (readBlob store digest).isSome then some result else none
    | none => none
  | none => none

/-- Bytes that are served are the bytes asked for: they hash to the digest's
hash under its algorithm and have its size. -/
theorem readBlob_digest {store : Store} (sound : Sound store) {digest : BlobDigest} {bytes : Bytes}
    (served : readBlob store digest = some bytes) : digestOf digest.alg bytes = digest := by
  unfold readBlob at served
  split at served
  · next isEmpty =>
    cases served
    exact isEmpty.symm
  · split at served
    · next stored found =>
      split at served
      · next sized =>
        cases served
        cases digest
        simp only [digestOf, BlobDigest.mk.injEq]
        exact ⟨trivial, (sound _ _ _ found).symm, sized⟩
      · cases served
    · cases served

/-- `findMissing` is exactly the complement of what `readBlob` serves. -/
theorem mem_findMissing (store : Store) (digests : List BlobDigest) (digest : BlobDigest) :
    digest ∈ findMissing store digests ↔ digest ∈ digests ∧ readBlob store digest = none := by
  simp [findMissing]

/-- A served result has every output present: `outputs` succeeded and each
digest it names can be read at the moment the result is served. -/
theorem getActionResult_complete {outputs : Bytes → Option (List BlobDigest)} {store : Store}
    {action : BlobDigest} {result : Bytes}
    (served : getActionResult outputs store action = some result) :
    store.result action.alg action.hash = some result ∧
      ∃ needed, outputs result = some needed ∧
        ∀ digest ∈ needed, findMissing store [digest] = [] := by
  unfold getActionResult at served
  split at served
  · next stored found =>
    split at served
    · next needed hOut =>
      split at served
      · next complete =>
        cases served
        refine ⟨found, needed, hOut, fun digest mem => ?_⟩
        have present := List.all_eq_true.mp complete digest mem
        cases read : readBlob store digest with
        | none => simp [read] at present
        | some _ => simp [findMissing, read]
      · cases served
    · cases served
  · cases served

/-- With `transitiveOutputs`, serving an `ActionResult` guarantees every
direct blob AND every blob transitively reachable to ARBITRARY depth from
`output_directories` (`ReachableOutput`) is present in the CAS. -/
theorem getActionResult_transitive_complete {store : Store}
    {direct : Bytes → ActionOutputs} {children : Bytes → List BlobDigest} {depth : Nat}
    {action : BlobDigest} {result : Bytes}
    (served : getActionResult (transitiveOutputs store direct children depth) store action =
      some result) :
    (∀ d ∈ (direct result).directBlobs, findMissing store [d] = []) ∧
      (∀ d, ReachableOutput store children (direct result).outputTrees d →
        findMissing store [d] = []) := by
  obtain ⟨_, needed, hOut, allPresent⟩ := getActionResult_complete served
  unfold transitiveOutputs at hOut
  obtain ⟨acc, hExp, hEq⟩ := Option.map_eq_some_iff.mp hOut
  subst hEq
  obtain ⟨_, hComplete⟩ := expandTrees_complete hExp
  refine ⟨fun d mem => allPresent d (List.mem_append_left _ mem), fun d hReach => ?_⟩
  exact allPresent d (List.mem_append_right _ (hComplete d hReach).1)

/-- With `transitiveOutputsChecked`, serving an `ActionResult` guarantees
`direct result = some out` AND every direct blob, every reachable `Directory`
proto, AND every regular `FileNode` leaf (`ReachableOutputChecked`) is present
and size-verified in the CAS. -/
theorem getActionResult_transitiveChecked_complete {store : Store}
    {direct : Bytes → Option ActionOutputs}
    {parseDir : Bytes → Option (List BlobDigest × List BlobDigest)} {depth : Nat}
    {action : BlobDigest} {result : Bytes}
    (served : getActionResult (transitiveOutputsChecked store direct parseDir depth) store action =
      some result) :
    ∃ out, direct result = some out ∧
      (∀ d ∈ out.directBlobs, findMissing store [d] = []) ∧
      (∀ d, ReachableOutputChecked store parseDir out.outputTrees d →
        findMissing store [d] = []) := by
  obtain ⟨_, needed, hOut, allPresent⟩ := getActionResult_complete served
  unfold transitiveOutputsChecked at hOut
  cases hDir : direct result with
  | none => simp [hDir] at hOut
  | some out =>
    rw [hDir] at hOut
    obtain ⟨acc, hExp, hEq⟩ := Option.map_eq_some_iff.mp hOut
    subst hEq
    have hComp := (expandTreesChecked_complete hExp).2.2
    exact ⟨out, rfl,
      fun d mem => allPresent d (List.mem_append_left _ mem),
      fun d hReach => allPresent d (List.mem_append_right _ (hComp d hReach))⟩

/-- A result that names a missing output is answered exactly like an action
that was never recorded. -/
theorem getActionResult_incomplete {outputs : Bytes → Option (List BlobDigest)} {store : Store}
    {action : BlobDigest} {result : Bytes} {needed : List BlobDigest} {digest : BlobDigest}
    (stored : store.result action.alg action.hash = some result)
    (hOut : outputs result = some needed) (named : digest ∈ needed)
    (missing : readBlob store digest = none) :
    getActionResult outputs store action =
      getActionResult outputs { store with result := fun _ _ => none } action := by
  have incomplete : (needed.all fun digest => (readBlob store digest).isSome) = false := by
    rw [List.all_eq_false]
    exact ⟨digest, named, by simp [missing]⟩
  simp [getActionResult, stored, hOut, incomplete]

/-- The empty blob is served by every store for every algorithm, stored or not. -/
theorem readBlob_empty (store : Store) (alg : DigestAlg) :
    readBlob store (emptyDigest alg) = some [] := by
  simp [readBlob, emptyDigest, digestOf]

/-- The empty blob is never reported missing. -/
theorem empty_not_missing (store : Store) (alg : DigestAlg) (digests : List BlobDigest) :
    emptyDigest alg ∉ findMissing store digests := by
  simp [mem_findMissing, readBlob_empty]

/-- Writing the empty blob is accepted and stores nothing. -/
theorem write_empty (contents : Contents) (alg : DigestAlg) (tree : Node) :
    apply contents (.writeBlob (emptyDigest alg) []) tree = .ok tree := by
  simp [apply, emptyDigest, digestOf]

/-- A protocol write that was accepted, sent again, is accepted and leaves
the tree exactly as it is. A retry therefore produces the same tree
identifier and no new commit is needed. -/
theorem write_idempotent {contents : Contents} {op : Op} {tree tree' : Node}
    (protocol : ∀ alg hash, op ≠ .evictBlob alg hash ∧ op ≠ .evictResult alg hash)
    (applied : apply contents op tree = .ok tree') : apply contents op tree' = .ok tree' := by
  cases op with
  | writeBlob digest bytes =>
    simp only [apply] at applied ⊢
    split at applied
    · next agrees =>
      split at applied
      · next isEmpty =>
        subst isEmpty
        simp [agrees]
      · next nonEmpty =>
        cases applied
        simp [agrees, nonEmpty, setAlgEntry_setAlgEntry]
    · cases applied
  | updateActionResult action result =>
    simp only [apply] at applied ⊢
    split at applied
    · next valid =>
      cases applied
      simp [valid, setAlgEntry_setAlgEntry]
    · cases applied
  | evictBlob alg hash => exact absurd rfl (protocol alg hash).1
  | evictResult alg action => exact absurd rfl (protocol alg action).2

/-! ## Calls -/

/-- One call of the protocol, read or write. -/
inductive Call where
  /-- `Capabilities.GetCapabilities`. -/
  | getCapabilities
  /-- `FindMissingBlobs`. -/
  | findMissing (digests : List BlobDigest)
  /-- `BatchReadBlobs` or a byte-stream read of one blob. -/
  | readBlob (digest : BlobDigest)
  /-- `GetActionResult`. -/
  | getActionResult (action : BlobDigest)
  /-- A write, or one step of retention. -/
  | write (op : Op)

/-- A REAPI v2 request carrying its `instance_name`. -/
structure Request where
  /-- The REAPI `instance_name` routing field. -/
  instanceName : Bytes := []
  /-- The RPC call. -/
  call : Call

/-- The answer to a call. -/
inductive Response where
  /-- `ServerCapabilities`. -/
  | capabilities (caps : Capabilities)
  /-- The digests the store cannot serve. -/
  | missing (digests : List BlobDigest)
  /-- The blob, or not found. -/
  | blob (bytes : Option Bytes)
  /-- The action result, or not found. -/
  | actionResult (result : Option Bytes)
  /-- The write was accepted. -/
  | written
  /-- The request was refused. -/
  | refused (error : Error)

/-- The verb a call's token must grant on the ref the surface serves: `read`
for `GetCapabilities` and the three reads, `commit` for every write. -/
def Call.verb : Call → Authz.Verb
  | .write _ => .commit
  | _ => .read

/-- Serves one request against a configured instance: the answer, and the tree
afterwards. -/
def serve (cfg : Config) (contents : Contents) (outputs : Bytes → Option (List BlobDigest))
    (req : Request) (tree : Node) : Response × Node :=
  if req.instanceName ≠ cfg.instanceName then
    (.refused .invalidInstance, tree)
  else
    match req.call with
    | .getCapabilities => (.capabilities (capabilities cfg), tree)
    | .findMissing digests => (.missing (findMissing (project contents tree) digests), tree)
    | .readBlob digest => (.blob (readBlob (project contents tree) digest), tree)
    | .getActionResult action =>
      (.actionResult (getActionResult outputs (project contents tree) action), tree)
    | .write op =>
      match op with
      | .evictBlob _ _ | .evictResult _ _ => (.refused .permissionDenied, tree)
      | .updateActionResult _ _ =>
        if !cfg.actionCacheUpdateEnabled then (.refused .permissionDenied, tree)
        else
          match apply contents op tree with
          | .ok tree' => (.written, tree')
          | .error error => (.refused error, tree)
      | .writeBlob _ _ =>
        match apply contents op tree with
        | .ok tree' => (.written, tree')
        | .error error => (.refused error, tree)

/-- Internal retention evictions are never reachable through the network
protocol `serve`: any `evictBlob` or `evictResult` request is refused with
`permissionDenied` (or `invalidInstance` when the instance mismatches) and
leaves the tree unchanged. -/
theorem serve_rejects_evict (cfg : Config) (contents : Contents)
    (outputs : Bytes → Option (List BlobDigest)) (tree : Node)
    {req : Request} {op : Op} (hCall : req.call = .write op)
    (hEvict : (∃ alg hash, op = .evictBlob alg hash) ∨ (∃ alg hash, op = .evictResult alg hash)) :
    (serve cfg contents outputs req tree).2 = tree ∧
      ∃ err, (serve cfg contents outputs req tree).1 = .refused err := by
  unfold serve
  split
  · exact ⟨rfl, .invalidInstance, rfl⟩
  · rw [hCall]
    rcases hEvict with ⟨alg, hash, rfl⟩ | ⟨alg, hash, rfl⟩ <;>
      exact ⟨rfl, .permissionDenied, rfl⟩

/-- A call that needs only `read` leaves the tree as it was. -/
theorem read_unchanged (cfg : Config) (contents : Contents)
    (outputs : Bytes → Option (List BlobDigest))
    {req : Request} (tree : Node) (reads : req.call.verb = .read) :
    (serve cfg contents outputs req tree).2 = tree := by
  unfold serve
  split
  · rfl
  · cases h : req.call with
    | write op => simp [h, Call.verb] at reads
    | _ => rfl

/-- A token that may commit may make every call. -/
theorem commit_suffices {verbs : List Authz.Verb} (call : Call)
    (commits : Authz.permits verbs .commit = true) : Authz.permits verbs call.verb = true := by
  cases call with
  | write op => exact commits
  | _ => exact Authz.permits_weaker commits Authz.commit_implies_read

/-! ## Checking a tree -/

/-- Decides well-formedness from the tree and the content store: the tree is
canonical and every readable file of `cas/<alg>/` for every supported `alg` is
named by its `alg` hash. -/
def check (contents : Contents) (tree : Node) : Bool :=
  Tree.canonical tree &&
    DigestAlg.all.all fun alg =>
      (dirAt tree [casDir, alg.dir]).all fun entry =>
        match bytesOf contents (some entry.2) with
        | some bytes => decide (entry.1 = hashHex alg bytes)
        | none => true

/-- A tree the check accepts is well formed. -/
theorem check_sound {contents : Contents} {tree : Node} (checked : check contents tree = true) :
    WellFormed contents tree := by
  simp only [check, Bool.and_eq_true, List.all_eq_true] at checked
  refine ⟨(Tree.canonical_iff tree).mp checked.1, fun alg hash bytes found => ?_⟩
  have algOk := checked.2 alg (DigestAlg.mem_all alg)
  have located : Tree.find hash (dirAt tree [casDir, alg.dir]) =
      Tree.lookup tree [casDir, alg.dir, hash] :=
    find_dirAt tree [casDir, alg.dir] hash
  simp only [project, fileAt, ← located] at found
  cases entry : Tree.find hash (dirAt tree [casDir, alg.dir]) with
  | none => simp [entry, bytesOf] at found
  | some node =>
    rw [entry] at found
    have named := algOk (hash, node) (Tree.mem_of_find entry)
    simpa [found] using named

end Terrane.Cache.Reapi
