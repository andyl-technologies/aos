import Terrane.Tree
import Terrane.Surface
import Terrane.Sha256
import Terrane.Ident
import Terrane.Authz

/-!
# The REAPI cache, and what every cache surface shares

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

## Shared definitions

The first section holds what the REAPI, OCI, and GitHub Actions surfaces
share. File bytes are abstract: a surface is given `Contents`, a reader and a
writer of file content with one hypothesis, that what was written reads back.
Every write a cache surface makes replaces one top-level directory of the
tree (`setDir`), so two surfaces, or a surface and the side file
`.terrane/used`, never disturb each other when their top-level names differ.

## Theorems

* `lookup_setDir`, `lookup_setEntry`, `lookup_dropEntry`: a write changes one
  entry and nothing else.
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

namespace Terrane.Cache

open Terrane.Tree (Entries Canonical)

/-! ## File contents -/

/-- How a surface reads and writes file bytes. The store behind it is content
addressed: `write` names the bytes and `read` returns the bytes of a name. -/
structure Contents where
  /-- The bytes a content reference names, when the store holds them. -/
  read : ContentRef → Option Bytes
  /-- Stores bytes and returns their reference. -/
  write : Bytes → ContentRef
  /-- What was written reads back. -/
  round : ∀ bytes, read (write bytes) = some bytes

/-- A regular, non-executable file holding `bytes`. -/
def Contents.file (contents : Contents) (bytes : Bytes) : Node :=
  .file false bytes.length (contents.write bytes)

/-- The bytes of a node that is a readable file. A directory, a symbolic
link, a missing entry, and a file whose content the store lacks all read as
nothing. -/
def bytesOf (contents : Contents) : Option Node → Option Bytes
  | some (.file _ _ content) => contents.read content
  | _ => none

/-- The bytes of the file at a path. -/
def fileAt (contents : Contents) (tree : Node) (path : Path) : Option Bytes :=
  bytesOf contents (Tree.lookup tree path)

/-- A file a surface wrote reads back as its bytes. -/
theorem bytesOf_file (contents : Contents) (bytes : Bytes) :
    bytesOf contents (some (contents.file bytes)) = some bytes :=
  contents.round bytes

/-! ## Directories -/

/-- The entries of the directory at a path; none when the path holds no
directory. -/
def dirAt (tree : Node) (path : Path) : Entries :=
  match Tree.lookup tree path with
  | some (.dir entries) => entries
  | _ => []

/-- The tree with the top-level directory `top` replaced by `entries`. Every
other top-level entry is shared with the old tree. A root that is not a
directory is treated as an empty one. -/
def setDir (tree : Node) (top : Bytes) (entries : Entries) : Node :=
  .dir (Tree.insert top (.dir entries) (dirAt tree []))

/-- The tree with `top/name` set to `node`. -/
def setEntry (tree : Node) (top name : Bytes) (node : Node) : Node :=
  setDir tree top (Tree.insert name node (dirAt tree [top]))

/-- The tree with `top/name` removed. -/
def dropEntry (tree : Node) (top name : Bytes) : Node :=
  setDir tree top (Tree.erase name (dirAt tree [top]))

/-- Walking a joined path is walking its first part and then its second. -/
theorem lookup_append (tree : Node) (first second : Path) :
    Tree.lookup tree (first ++ second) = (Tree.lookup tree first).bind (Tree.lookup · second) := by
  induction first generalizing tree with
  | nil => rfl
  | cons name rest ih =>
    simp only [List.cons_append, Tree.lookup]
    cases Tree.child tree name with
    | none => rfl
    | some next => exact ih next

/-- One step down from a directory is a search of its entries. -/
theorem lookup_dir (entries : Entries) (name : Bytes) (rest : Path) :
    Tree.lookup (.dir entries) (name :: rest) =
      (Tree.find name entries).bind (Tree.lookup · rest) := by
  simp only [Tree.lookup, Tree.child]
  cases Tree.find name entries <;> rfl

/-- Searching the directory at a path is looking up one name further. -/
theorem find_dirAt (tree : Node) (path : Path) (name : Bytes) :
    Tree.find name (dirAt tree path) = Tree.lookup tree (path ++ [name]) := by
  rw [lookup_append, dirAt]
  cases Tree.lookup tree path with
  | none => rfl
  | some node =>
    cases node with
    | dir entries =>
      simp only [Option.bind_some, lookup_dir]
      cases Tree.find name entries <;> rfl
    | file executable size content => rfl
    | symlink target => rfl

/-- A lookup that continues below the directory at a path. -/
theorem lookup_below (tree : Node) (path : Path) (name : Bytes) (rest : Path) :
    Tree.lookup tree (path ++ name :: rest) =
      (Tree.find name (dirAt tree path)).bind (Tree.lookup · rest) := by
  have split : path ++ name :: rest = (path ++ [name]) ++ rest := by simp
  rw [split, lookup_append, find_dirAt]

/-- After `setDir`, a path under `top` reads from the new entries and every
other path reads as before. -/
theorem lookup_setDir (tree : Node) (top : Bytes) (entries : Entries) (name : Bytes) (rest : Path) :
    Tree.lookup (setDir tree top entries) (name :: rest) =
      if name = top then Tree.lookup (.dir entries) rest else Tree.lookup tree (name :: rest) := by
  rw [setDir, lookup_dir, Tree.find_insert]
  split
  · rfl
  · exact (lookup_below tree [] name rest).symm

/-- After `setEntry`, `top/name` holds the new node and every other
two-component path reads as before. -/
theorem lookup_setEntry (tree : Node) (top name : Bytes) (node : Node) (dir entry : Bytes) :
    Tree.lookup (setEntry tree top name node) [dir, entry] =
      if dir = top ∧ entry = name then some node else Tree.lookup tree [dir, entry] := by
  rw [setEntry, lookup_setDir]
  by_cases sameDir : dir = top
  · subst sameDir
    simp only [↓reduceIte, true_and, lookup_dir, Tree.find_insert]
    by_cases sameEntry : entry = name
    · simp [sameEntry, Tree.lookup]
    · simp only [sameEntry, ↓reduceIte]
      exact (lookup_below tree [dir] entry []).symm
  · simp [sameDir]

/-- After `setEntry`, a path through `top/name` reads from the new node and
every other path of two or more components reads as before. -/
theorem lookup_setEntry_below (tree : Node) (top name : Bytes) (node : Node) (dir entry : Bytes)
    (rest : Path) :
    Tree.lookup (setEntry tree top name node) (dir :: entry :: rest) =
      if dir = top ∧ entry = name then Tree.lookup node rest
      else Tree.lookup tree (dir :: entry :: rest) := by
  rw [setEntry, lookup_setDir]
  by_cases sameDir : dir = top
  · subst sameDir
    simp only [↓reduceIte, true_and, lookup_dir, Tree.find_insert]
    by_cases sameEntry : entry = name
    · simp [sameEntry]
    · simp only [sameEntry, ↓reduceIte]
      exact (lookup_below tree [dir] entry rest).symm
  · simp [sameDir]

/-- One step down from a directory, and no further, is a search of its
entries. -/
theorem lookup_one (entries : Entries) (name : Bytes) :
    Tree.lookup (.dir entries) [name] = Tree.find name entries := by
  rw [lookup_dir]
  cases Tree.find name entries <;> rfl

/-- Filtering a directory's entries keeps the entry of a name exactly when
the filter keeps it. -/
theorem find_filter {entries : Entries} (sorted : Tree.Sorted entries) (keep : Bytes × Node → Bool)
    (name : Bytes) :
    Tree.find name (entries.filter keep) =
      (Tree.find name entries).filter fun node => keep (name, node) := by
  induction entries with
  | nil => rfl
  | cons head rest ih =>
    obtain ⟨key, node⟩ := head
    obtain ⟨below, sortedRest⟩ := List.pairwise_cons.mp sorted
    have later : key = name → Tree.find name rest = none := fun same =>
      Tree.find_eq_none fun e mem eq => List.lt_irrefl key (by
        have lt := below e mem
        rw [eq, ← same] at lt
        exact lt)
    by_cases kept : keep (key, node) = true
    · by_cases same : key = name
      · subst same
        simp [kept, Tree.find, Option.filter]
      · simp [kept, Tree.find, same, ih sortedRest]
    · by_cases same : key = name
      · subst same
        simp [kept, Tree.find, Option.filter, ih sortedRest, later rfl]
      · simp [kept, Tree.find, same, ih sortedRest]

/-- Filtering a canonical directory's entries leaves a canonical directory. -/
theorem canonical_filter {entries : Entries} (canon : Canonical (.dir entries))
    (keep : Bytes × Node → Bool) : Canonical (.dir (entries.filter keep)) :=
  .dir _ (List.Pairwise.filter _ canon.sorted)
    (fun _ _ mem => (canon.entry (List.mem_filter.mp mem).1).1)
    (fun _ _ mem => (canon.entry (List.mem_filter.mp mem).1).2)

/-- After `dropEntry`, `top/name` is gone and every other two-component path
reads as before. -/
theorem lookup_dropEntry (tree : Node) (top name : Bytes) (dir entry : Bytes) :
    Tree.lookup (dropEntry tree top name) [dir, entry] =
      if dir = top ∧ entry = name then none else Tree.lookup tree [dir, entry] := by
  rw [dropEntry, lookup_setDir]
  by_cases sameDir : dir = top
  · subst sameDir
    simp only [↓reduceIte, true_and, lookup_dir, Tree.find_erase]
    by_cases sameEntry : entry = name
    · simp [sameEntry]
    · simp only [sameEntry, ↓reduceIte]
      exact (lookup_below tree [dir] entry []).symm
  · simp [sameDir]

/-- A file written with `setEntry` reads back at its path; every other
two-component path reads as before. -/
theorem fileAt_setEntry (contents : Contents) (tree : Node) (top name : Bytes) (bytes : Bytes)
    (dir entry : Bytes) :
    fileAt contents (setEntry tree top name (contents.file bytes)) [dir, entry] =
      if dir = top ∧ entry = name then some bytes else fileAt contents tree [dir, entry] := by
  rw [fileAt, lookup_setEntry]
  split
  · exact bytesOf_file contents bytes
  · rfl

/-- After `dropEntry` the removed path reads as nothing; every other
two-component path reads as before. -/
theorem fileAt_dropEntry (contents : Contents) (tree : Node) (top name : Bytes) (dir entry : Bytes) :
    fileAt contents (dropEntry tree top name) [dir, entry] =
      if dir = top ∧ entry = name then none else fileAt contents tree [dir, entry] := by
  rw [fileAt, lookup_dropEntry]
  split <;> rfl

/-- Every node of a canonical tree is canonical. -/
theorem canonical_lookup {tree node : Node} (canon : Canonical tree) :
    ∀ {path : Path}, Tree.lookup tree path = some node → Canonical node := by
  intro path
  induction path generalizing tree with
  | nil =>
    intro found
    cases found
    exact canon
  | cons name rest ih =>
    intro found
    cases tree with
    | dir entries =>
      rw [lookup_dir] at found
      cases step : Tree.find name entries with
      | none => simp [step] at found
      | some next =>
        rw [step] at found
        exact ih (canon.find step) found
    | file executable size content => simp [Tree.lookup, Tree.child] at found
    | symlink target => simp [Tree.lookup, Tree.child] at found

/-- The empty directory is canonical. -/
theorem canonical_empty : Canonical (.dir []) :=
  .dir [] List.Pairwise.nil (fun _ _ mem => nomatch mem) (fun _ _ mem => nomatch mem)

/-- The directory at any path of a canonical tree is canonical. -/
theorem canonical_dirAt {tree : Node} (canon : Canonical tree) (path : Path) :
    Canonical (.dir (dirAt tree path)) := by
  unfold dirAt
  split
  · next entries found => exact canonical_lookup canon found
  · exact canonical_empty

/-- `setDir` with a valid name and canonical entries keeps a tree canonical. -/
theorem canonical_setDir {tree : Node} {top : Bytes} {entries : Entries} (canon : Canonical tree)
    (valid : validName top = true) (canonEntries : Canonical (.dir entries)) :
    Canonical (setDir tree top entries) :=
  Tree.canonical_insert (canonical_dirAt canon []) valid canonEntries

/-- `setEntry` with valid names and a canonical node keeps a tree canonical. -/
theorem canonical_setEntry {tree : Node} {top name : Bytes} {node : Node} (canon : Canonical tree)
    (validTop : validName top = true) (valid : validName name = true) (canonNode : Canonical node) :
    Canonical (setEntry tree top name node) :=
  canonical_setDir canon validTop (Tree.canonical_insert (canonical_dirAt canon [top]) valid canonNode)

/-- `dropEntry` keeps a tree canonical. -/
theorem canonical_dropEntry {tree : Node} {top : Bytes} (name : Bytes) (canon : Canonical tree)
    (validTop : validName top = true) : Canonical (dropEntry tree top name) :=
  canonical_setDir canon validTop (Tree.canonical_erase name (canonical_dirAt canon [top]))

/-- Writing an entry twice is writing it once. -/
theorem insert_insert (name : Bytes) (first second : Node) (entries : Entries) :
    Tree.insert name second (Tree.insert name first entries) = Tree.insert name second entries := by
  induction entries with
  | nil => simp [Tree.insert, List.lt_irrefl]
  | cons head rest ih =>
    obtain ⟨key, old⟩ := head
    by_cases less : name < key
    · simp [Tree.insert, less, List.lt_irrefl]
    · by_cases same : name = key
      · simp [Tree.insert, same, List.lt_irrefl]
      · simp [Tree.insert, less, same, ih]

/-- `setEntry` is idempotent: the second identical write changes nothing, so
a retried write produces the same tree and the same identifier. -/
theorem setEntry_setEntry (tree : Node) (top name : Bytes) (node : Node) :
    setEntry (setEntry tree top name node) top name node = setEntry tree top name node := by
  have root : dirAt (setEntry tree top name node) [] =
      Tree.insert top (.dir (Tree.insert name node (dirAt tree [top]))) (dirAt tree []) := rfl
  have inner : dirAt (setEntry tree top name node) [top] =
      Tree.insert name node (dirAt tree [top]) := by
    rw [dirAt, setEntry, lookup_setDir]
    simp [Tree.lookup]
  rw [setEntry, setDir, root, inner, insert_insert, insert_insert]
  rfl

/-! ## Names -/

/-- A name is valid when it is 1 to 255 bytes, holds no `/` and no NUL, and
does not start with `.`. Every name a cache surface writes is shown valid
this way. -/
theorem validName_of {name : Bytes} (nonempty : 0 < name.length) (short : name.length ≤ 255)
    (clean : ∀ b ∈ name, b ≠ 0x2F ∧ b ≠ 0x00) (lead : name.head? ≠ some 0x2E) :
    validName name = true := by
  have noSlash : ¬ (0x2F : UInt8) ∈ name := fun mem => (clean _ mem).1 rfl
  have noNul : ¬ (0x00 : UInt8) ∈ name := fun mem => (clean _ mem).2 rfl
  have notDot : name ≠ [0x2E] := fun eq => lead (by rw [eq]; rfl)
  have notDotDot : name ≠ [0x2E, 0x2E] := fun eq => lead (by rw [eq]; rfl)
  simp [validName, nonempty, short, noSlash, noNul, notDot, notDotDot]

/-- A lowercase hexadecimal digit: `0`-`9` or `a`-`f`. -/
def isHex (b : UInt8) : Bool :=
  (0x30 ≤ b && b ≤ 0x39) || (0x61 ≤ b && b ≤ 0x66)

/-- A SHA-256 digest as the protocols write it: exactly 64 lowercase
hexadecimal digits. -/
def validHash (text : Bytes) : Bool :=
  text.length = 64 && text.all isHex

/-- The SHA-256 of some bytes as 64 lowercase hexadecimal digits. -/
def sha256Hex (bytes : Bytes) : Bytes :=
  Ident.hexEncode (Sha256.hash bytes)

/-- Every digit `hexEncode` writes is a lowercase hexadecimal digit. -/
theorem all_isHex_hexEncode (bytes : Bytes) : (Ident.hexEncode bytes).all isHex = true := by
  have digit : ∀ n, n < 16 → isHex (Ident.hexDigit n) = true := by decide
  induction bytes with
  | nil => rfl
  | cons b rest ih =>
    have small := b.toNat_lt
    simp only [Ident.hexEncode, List.all_cons, ih, Bool.and_true, Bool.and_eq_true]
    exact ⟨digit _ (by omega), digit _ (by omega)⟩

/-- The text of a SHA-256 is a valid hash text. -/
theorem validHash_sha256Hex (bytes : Bytes) : validHash (sha256Hex bytes) = true := by
  simp [validHash, sha256Hex, Ident.hexEncode_length, Sha256.hash_length, all_isHex_hexEncode]

/-- A hexadecimal digit is none of the bytes a name must avoid. -/
theorem isHex_clean {b : UInt8} (hex : isHex b = true) : b ≠ 0x2F ∧ b ≠ 0x00 ∧ b ≠ 0x2E ∧ b ≠ 0x3A := by
  refine ⟨?_, ?_, ?_, ?_⟩ <;> rintro rfl <;> revert hex <;> decide

/-- A hash text is a valid entry name. -/
theorem validName_of_validHash {text : Bytes} (valid : validHash text = true) :
    validName text = true := by
  simp only [validHash, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true] at valid
  refine validName_of (by omega) (by omega) (fun b mem => ?_) ?_
  · exact ⟨(isHex_clean (valid.2 b mem)).1, (isHex_clean (valid.2 b mem)).2.1⟩
  · intro lead
    cases text with
    | nil => cases lead
    | cons first rest =>
      cases lead
      exact (isHex_clean (valid.2 _ List.mem_cons_self)).2.2.1 rfl

/-- A function that differs from `map` at one key. Cache state is written as
functions from names to contents; this is one write. -/
def assign {Value : Type} (map : Bytes → Option Value) (key : Bytes) (value : Option Value) :
    Bytes → Option Value :=
  fun other => if other = key then value else map other

/-- What a lawful surface's accepted write shows a reader is what the foreign
rules produce. -/
theorem step_of_apply {Foreign Op Error : Type} {surface : Surface Foreign Op Error}
    (lawful : Surface.Lawful surface) {op : Op} {tree tree' : Node}
    (wellFormed : surface.WellFormed tree) (applied : surface.apply op tree = .ok tree') :
    surface.step op (surface.project tree) = .ok (surface.project tree') := by
  rw [← lawful.simulates op tree wellFormed, applied]
  rfl

end Terrane.Cache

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
