import Terrane.Cache.Layout
import Terrane.Authz

/-!
# The REAPI cache

A build system that speaks the Remote Execution API uses two stores: a
content-addressable store of blobs and an action cache that maps the digest
of an action to its recorded result. The gateway serves both from one tree.
It does not execute anything.

## Layout

```text
cas/<64 lowercase hex>    one blob; the name is the SHA-256 of the bytes
ac/<64 lowercase hex>     one action result; the name is the action's digest
```

A REAPI digest is a hash and a size. The hash, as the 64 hexadecimal digits
the protocol sends, is the entry's name; the size is checked against the
stored bytes on every read and write.

## What the gateway does

* `FindMissingBlobs` answers `findMissing`; `BatchReadBlobs` and the
  byte-stream read answer `readBlob`; `GetActionResult` answers
  `getActionResult`. These need the `read` verb and never change the tree.
* `BatchUpdateBlobs` and the byte-stream write become `Op.writeBlob`, and
  `UpdateActionResult` becomes `Op.updateActionResult`. A byte-stream upload
  is staged outside the tree and becomes one `writeBlob` when it completes.
  These need the `commit` verb. Each accepted write is an ordinary commit.
* A blob is accepted only when the SHA-256 and the length of the bytes equal
  the digest in the request.
* The empty blob is never stored and always present.
* An action result names the digests of its outputs. The model does not parse
  the `ActionResult` message; the gateway extracts every digest the message
  names (output files, output directories' tree messages, standard output and
  error) and the model takes that extraction as the function `outputs`. A
  result is served only while every one of those blobs is readable. When one
  is not, the answer is the answer for an action that was never recorded, so
  the client runs the action again instead of failing later on a missing
  output.
* `Op.evictBlob` and `Op.evictResult` are not REAPI calls. Only the retention
  job (`Terrane.Cache.Retention`) issues them.

## Theorems

* `lawful`: the surface is `Surface.Lawful` for the store's own rules `step`.
* `readBlob_digest`: bytes that are served hash to the digest asked for and
  have its size.
* `mem_findMissing`: `findMissing` is exactly the digests `readBlob` would
  not serve.
* `getActionResult_complete`, `getActionResult_incomplete`: a result is
  served only with every output present; otherwise the answer is that of an
  unknown action.
* `write_idempotent`: an accepted write, repeated, gives the same tree.
* `readBlob_empty`, `empty_not_missing`, `write_empty`: the empty blob is
  present in every store and writing it stores nothing.
* `read_unchanged`, `commit_suffices`: a `read` call leaves the tree as it
  was, and a token that may commit may make every call.
* `check_sound`: the executable check accepts only well-formed trees.
-/

namespace Terrane.Cache.Reapi

open Terrane.Tree (Canonical)

/-! ## Digests and state -/

/-- The name of the blob directory: `cas`. -/
def casDir : Bytes := [0x63, 0x61, 0x73]

/-- The name of the action result directory: `ac`. -/
def acDir : Bytes := [0x61, 0x63]

/-- A REAPI digest: the SHA-256 as 64 lowercase hexadecimal digits, and the
size in bytes. -/
structure BlobDigest where
  /-- The hash text. It is the entry's name in the tree. -/
  hash : Bytes
  /-- The number of bytes hashed. -/
  size : Nat
  deriving DecidableEq, Repr

/-- The digest of some bytes. -/
def digestOf (bytes : Bytes) : BlobDigest :=
  ⟨sha256Hex bytes, bytes.length⟩

/-- The digest of the empty blob. -/
def emptyDigest : BlobDigest :=
  digestOf []

/-- What a REAPI client can observe: the stored blob under each hash text and
the stored result under each action hash text. -/
structure Store where
  /-- The stored blob of a hash. -/
  blob : Bytes → Option Bytes
  /-- The stored result of an action, as the bytes of its `ActionResult`
  message. -/
  result : Bytes → Option Bytes

/-- One write. -/
inductive Op where
  /-- Store a blob under the digest the client computed. -/
  | writeBlob (digest : BlobDigest) (bytes : Bytes)
  /-- Record the result of an action. -/
  | updateActionResult (action : BlobDigest) (result : Bytes)
  /-- Forget a blob. Issued only by retention. -/
  | evictBlob (hash : Bytes)
  /-- Forget an action result. Issued only by retention. -/
  | evictResult (action : Bytes)

/-- Why a write is refused. -/
inductive Error where
  /-- The bytes do not have the SHA-256 and length the request states. -/
  | digestMismatch
  /-- The action digest's hash is not 64 lowercase hexadecimal digits. -/
  | invalidDigest
  /-- There is no such entry to forget. -/
  | notFound
  deriving DecidableEq, Repr

/-- The store's own rules. A blob is kept under its hash when the request's
digest is the digest of the bytes; the empty blob is accepted and not kept.
A result is kept under its action's hash. Forgetting removes one entry that
exists. -/
def step : Op → Store → Except Error Store
  | .writeBlob digest bytes, store =>
    if digestOf bytes = digest then
      if bytes = [] then .ok store
      else .ok { store with blob := assign store.blob digest.hash (some bytes) }
    else .error .digestMismatch
  | .updateActionResult action result, store =>
    if validHash action.hash then
      .ok { store with result := assign store.result action.hash (some result) }
    else .error .invalidDigest
  | .evictBlob hash, store =>
    match store.blob hash with
    | some _ => .ok { store with blob := assign store.blob hash none }
    | none => .error .notFound
  | .evictResult action, store =>
    match store.result action with
    | some _ => .ok { store with result := assign store.result action none }
    | none => .error .notFound

/-! ## The surface -/

/-- What a client sees of a tree: the readable files of `cas/` and `ac/`. -/
def project (contents : Contents) (tree : Node) : Store where
  blob hash := fileAt contents tree [casDir, hash]
  result action := fileAt contents tree [acDir, action]

/-- What a write does to the tree. -/
def apply (contents : Contents) : Op → Node → Except Error Node
  | .writeBlob digest bytes, tree =>
    if digestOf bytes = digest then
      if bytes = [] then .ok tree
      else .ok (setEntry tree casDir digest.hash (contents.file bytes))
    else .error .digestMismatch
  | .updateActionResult action result, tree =>
    if validHash action.hash then .ok (setEntry tree acDir action.hash (contents.file result))
    else .error .invalidDigest
  | .evictBlob hash, tree =>
    match fileAt contents tree [casDir, hash] with
    | some _ => .ok (dropEntry tree casDir hash)
    | none => .error .notFound
  | .evictResult action, tree =>
    match fileAt contents tree [acDir, action] with
    | some _ => .ok (dropEntry tree acDir action)
    | none => .error .notFound

/-- Every stored blob is stored under the SHA-256 of its bytes. -/
def Sound (store : Store) : Prop :=
  ∀ hash bytes, store.blob hash = some bytes → hash = sha256Hex bytes

/-- The trees the surface presents: canonical, with every readable file of
`cas/` named by the SHA-256 of its bytes. -/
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
      · simp only [Except.map, project, fileAt_setEntry, true_and, apart, false_and, ite_false]
        rfl
    · rfl
  | updateActionResult action result =>
    simp only [apply, step]
    split
    · simp only [Except.map, project, fileAt_setEntry, true_and, apart.symm, false_and, ite_false]
      rfl
    · rfl
  | evictBlob hash =>
    simp only [apply, step, project]
    cases fileAt contents tree [casDir, hash] with
    | none => rfl
    | some _ =>
      simp only [Except.map, project, fileAt_dropEntry, true_and, apart, false_and, ite_false]
      rfl
  | evictResult action =>
    simp only [apply, step, project]
    cases fileAt contents tree [acDir, action] with
    | none => rfl
    | some _ =>
      simp only [Except.map, project, fileAt_dropEntry, true_and, apart.symm, false_and, ite_false]
      rfl

/-- The store's rules keep every blob under its own hash. -/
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
        intro hash stored found
        simp only [assign] at found
        split at found
        · next same =>
          cases found
          rw [same, ← agrees]
          rfl
        · exact sound hash stored found
    · cases stepped
  | updateActionResult action result =>
    simp only [step] at stepped
    split at stepped
    · cases stepped
      exact sound
    · cases stepped
  | evictBlob hash =>
    simp only [step] at stepped
    split at stepped
    · cases stepped
      intro other stored found
      simp only [assign] at found
      split at found
      · cases found
      · exact sound other stored found
    · cases stepped
  | evictResult action =>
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
        refine canonical_setEntry canon validCas ?_ (.file _ _ _)
        rw [← agrees]
        exact validName_of_validHash (validHash_sha256Hex bytes)
    · cases applied
  | updateActionResult action result =>
    simp only [apply] at applied
    split at applied
    · next valid =>
      cases applied
      exact canonical_setEntry canon validAc (validName_of_validHash valid) (.file _ _ _)
    · cases applied
  | evictBlob hash =>
    simp only [apply] at applied
    split at applied
    · cases applied
      exact canonical_dropEntry hash canon validCas
    · cases applied
  | evictResult action =>
    simp only [apply] at applied
    split at applied
    · cases applied
      exact canonical_dropEntry action canon validAc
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

/-! ## Reads -/

/-- The bytes served for a digest. The empty blob is always served. Any other
blob is served when it is stored under the hash and has the stated size. -/
def readBlob (store : Store) (digest : BlobDigest) : Option Bytes :=
  if digest = emptyDigest then some []
  else
    match store.blob digest.hash with
    | some bytes => if bytes.length = digest.size then some bytes else none
    | none => none

/-- The digests of a request that the store cannot serve, in request order. -/
def findMissing (store : Store) (digests : List BlobDigest) : List BlobDigest :=
  digests.filter fun digest => (readBlob store digest).isNone

/-- The result served for an action: the stored result, when every output
digest it names can be served. `outputs` is the gateway's extraction of the
digests an `ActionResult` message names. -/
def getActionResult (outputs : Bytes → List BlobDigest) (store : Store) (action : BlobDigest) :
    Option Bytes :=
  match store.result action.hash with
  | some result =>
    if (outputs result).all fun digest => (readBlob store digest).isSome then some result else none
  | none => none

/-- Bytes that are served are the bytes asked for: they hash to the digest's
hash and have its size. A client need not trust the gateway for more than
SHA-256. -/
theorem readBlob_digest {store : Store} (sound : Sound store) {digest : BlobDigest} {bytes : Bytes}
    (served : readBlob store digest = some bytes) : digestOf bytes = digest := by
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
        exact ⟨(sound _ _ found).symm, sized⟩
      · cases served
    · cases served

/-- `findMissing` is exactly the complement of what `readBlob` serves. -/
theorem mem_findMissing (store : Store) (digests : List BlobDigest) (digest : BlobDigest) :
    digest ∈ findMissing store digests ↔ digest ∈ digests ∧ readBlob store digest = none := by
  simp [findMissing]

/-- A served result has every output present: each digest it names can be
read at the moment the result is served. -/
theorem getActionResult_complete {outputs : Bytes → List BlobDigest} {store : Store}
    {action : BlobDigest} {result : Bytes}
    (served : getActionResult outputs store action = some result) :
    store.result action.hash = some result ∧
      ∀ digest ∈ outputs result, findMissing store [digest] = [] := by
  unfold getActionResult at served
  split at served
  · next stored found =>
    split at served
    · next complete =>
      cases served
      refine ⟨found, fun digest mem => ?_⟩
      have present := List.all_eq_true.mp complete digest mem
      cases read : readBlob store digest with
      | none => simp [read] at present
      | some _ => simp [findMissing, read]
    · cases served
  · cases served

/-- A result that names a missing output is answered exactly like an action
that was never recorded. -/
theorem getActionResult_incomplete {outputs : Bytes → List BlobDigest} {store : Store}
    {action : BlobDigest} {result : Bytes} {digest : BlobDigest}
    (stored : store.result action.hash = some result) (named : digest ∈ outputs result)
    (missing : readBlob store digest = none) :
    getActionResult outputs store action =
      getActionResult outputs { store with result := fun _ => none } action := by
  have incomplete : ((outputs result).all fun digest => (readBlob store digest).isSome) = false := by
    rw [List.all_eq_false]
    exact ⟨digest, named, by simp [missing]⟩
  simp [getActionResult, stored, incomplete]

/-- The empty blob is served by every store, stored or not. -/
theorem readBlob_empty (store : Store) : readBlob store emptyDigest = some [] := by
  simp [readBlob]

/-- The empty blob is never reported missing. -/
theorem empty_not_missing (store : Store) (digests : List BlobDigest) :
    emptyDigest ∉ findMissing store digests := by
  simp [mem_findMissing, readBlob_empty]

/-- Writing the empty blob is accepted and stores nothing. -/
theorem write_empty (contents : Contents) (tree : Node) :
    apply contents (.writeBlob emptyDigest []) tree = .ok tree := by
  simp [apply, emptyDigest]

/-- A protocol write that was accepted, sent again, is accepted and leaves
the tree exactly as it is. A retry therefore produces the same tree
identifier and no new commit is needed. -/
theorem write_idempotent {contents : Contents} {op : Op} {tree tree' : Node}
    (protocol : ∀ hash, op ≠ .evictBlob hash ∧ op ≠ .evictResult hash)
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
        simp [agrees, nonEmpty, setEntry_setEntry]
    · cases applied
  | updateActionResult action result =>
    simp only [apply] at applied ⊢
    split at applied
    · next valid =>
      cases applied
      simp [valid, setEntry_setEntry]
    · cases applied
  | evictBlob hash => exact absurd rfl (protocol hash).1
  | evictResult action => exact absurd rfl (protocol action).2

/-! ## Calls -/

/-- One call of the protocol, read or write. -/
inductive Call where
  /-- `FindMissingBlobs`. -/
  | findMissing (digests : List BlobDigest)
  /-- `BatchReadBlobs` or a byte-stream read of one blob. -/
  | readBlob (digest : BlobDigest)
  /-- `GetActionResult`. -/
  | getActionResult (action : BlobDigest)
  /-- A write, or one step of retention. -/
  | write (op : Op)

/-- The answer to a call. -/
inductive Response where
  /-- The digests the store cannot serve. -/
  | missing (digests : List BlobDigest)
  /-- The blob, or not found. -/
  | blob (bytes : Option Bytes)
  /-- The action result, or not found. -/
  | actionResult (result : Option Bytes)
  /-- The write was accepted. -/
  | written
  /-- The write was refused. -/
  | refused (error : Error)

/-- The verb a call's token must grant on the ref the surface serves: `read`
for the three reads, `commit` for every write. -/
def Call.verb : Call → Authz.Verb
  | .write _ => .commit
  | _ => .read

/-- Serves one call: the answer, and the tree afterwards. -/
def serve (contents : Contents) (outputs : Bytes → List BlobDigest) : Call → Node → Response × Node
  | .findMissing digests, tree => (.missing (findMissing (project contents tree) digests), tree)
  | .readBlob digest, tree => (.blob (readBlob (project contents tree) digest), tree)
  | .getActionResult action, tree =>
    (.actionResult (getActionResult outputs (project contents tree) action), tree)
  | .write op, tree =>
    match apply contents op tree with
    | .ok tree' => (.written, tree')
    | .error error => (.refused error, tree)

/-- A call that needs only `read` leaves the tree as it was. -/
theorem read_unchanged (contents : Contents) (outputs : Bytes → List BlobDigest) {call : Call}
    (tree : Node) (reads : call.verb = .read) : (serve contents outputs call tree).2 = tree := by
  cases call with
  | write op => cases reads
  | _ => rfl

/-- A token that may commit may make every call. -/
theorem commit_suffices {verbs : List Authz.Verb} (call : Call)
    (commits : Authz.permits verbs .commit = true) : Authz.permits verbs call.verb = true := by
  cases call with
  | write op => exact commits
  | _ => exact Authz.permits_weaker commits Authz.commit_implies_read

/-! ## Checking a tree -/

/-- Decides well-formedness from the tree and the content store: the tree is
canonical and every readable file of `cas/` is named by its SHA-256. -/
def check (contents : Contents) (tree : Node) : Bool :=
  Tree.canonical tree &&
    (dirAt tree [casDir]).all fun entry =>
      match bytesOf contents (some entry.2) with
      | some bytes => decide (entry.1 = sha256Hex bytes)
      | none => true

/-- A tree the check accepts is well formed. -/
theorem check_sound {contents : Contents} {tree : Node} (checked : check contents tree = true) :
    WellFormed contents tree := by
  simp only [check, Bool.and_eq_true, List.all_eq_true] at checked
  refine ⟨(Tree.canonical_iff tree).mp checked.1, fun hash bytes found => ?_⟩
  have located : Tree.find hash (dirAt tree [casDir]) = Tree.lookup tree [casDir, hash] :=
    find_dirAt tree [casDir] hash
  simp only [project, fileAt, ← located] at found
  cases entry : Tree.find hash (dirAt tree [casDir]) with
  | none => simp [entry, bytesOf] at found
  | some node =>
    rw [entry] at found
    have named := checked.2 (hash, node) (Tree.mem_of_find entry)
    simpa [found] using named

end Terrane.Cache.Reapi
