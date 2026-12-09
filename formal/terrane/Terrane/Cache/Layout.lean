import Terrane.Tree
import Terrane.Surface
import Terrane.Sha256
import Terrane.Ident

/-!
# What every cache surface shares

The REAPI, OCI, and GitHub Actions surfaces lay files out at fixed paths of
one tree and read them back. This module holds what they share.

* File bytes are abstract. A surface is given `Contents`, a reader and a
  writer of file content with one hypothesis: what was written reads back.
* `fileAt` and `dirAt` read a file or a directory at a path. Anything that is
  not a readable file reads as nothing, and anything that is not a directory
  lists as empty, so a surface never fails on a stray entry.
* Every write replaces one top-level directory of the tree (`setDir`,
  `setEntry`, `dropEntry`), or writes below one (`place`, `unplace`). Two
  surfaces, or a surface and the side file `.terrane/used`, never disturb
  each other when their top-level names differ.
* `place` creates the directories on the way to a file. `unplace` removes
  the file and leaves those directories, empty or not; an empty directory is
  not an entry of any surface.
* `files` lists every readable file below a node to a fixed depth, with its
  path. It is how a surface enumerates entries stored under a path of several
  names.
* A hash is written as 64 lowercase hexadecimal digits (`validHash`,
  `sha256Hex`); such text is a valid entry name.
* A list of byte strings is stored as lines, each ended by a line feed
  (`unlines`, `lines`).

## Theorems

* `lookup_setDir`, `lookup_setEntry`, `lookup_setEntry_below`,
  `lookup_dropEntry`: a write under a top-level name changes that entry and
  nothing else.
* `lookup_place`, `lookup_place_other`, `lookup_unplace`,
  `lookup_unplace_other`: the same for a file at a deeper path.
* `canonical_setDir`, `canonical_setEntry`, `canonical_dropEntry`,
  `canonical_place`, `canonical_unplace`: writes keep a tree canonical.
* `setEntry_setEntry`: a repeated write gives the same tree.
* `mem_files_of_fileAt`, `fileAt_of_mem_files`: `files` lists exactly the
  readable files within its depth.
* `validName_of`, `validName_of_validHash`, `validHash_sha256Hex`: the names
  surfaces write are valid.
* `lines_unlines`: a list of lines reads back as written.
* `step_of_apply`: an accepted write of a lawful surface shows what the
  foreign rules produce.
-/

namespace Terrane.Cache

open Terrane.Tree (Entries Canonical lookup_append lookup_dir lookup_one canonical_lookup
  canonical_empty insert_insert find_filter canonical_filter)

/-! ## File contents -/

/-- How a surface reads and writes file bytes. It is the abstraction of
`Terrane.Content.store` and `Terrane.Content.read`: `write` chunks the bytes,
stores the chunks and the manifest, and returns the content reference;
`read` fetches and verifies what a reference names. A surface needs one fact
of the pair, `round`. `Terrane.Cache.Store.stored` builds one from the
manifest format. -/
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

/-- A lookup from the directory at a path is a lookup from the root. -/
theorem lookup_dirAt (tree : Node) (path : Path) (name : Bytes) (rest : Path) :
    Tree.lookup (.dir (dirAt tree path)) (name :: rest) = Tree.lookup tree (path ++ name :: rest) := by
  rw [lookup_dir, lookup_below]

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

/-! ## Files at deeper paths -/

/-- The entry of a directory under a name, or an empty directory when there
is none. -/
def childOr (tree : Node) (name : Bytes) : Node :=
  (Tree.find name (dirAt tree [])).getD (.dir [])

/-- Writes `node` at a path, creating each directory on the way that does not
exist. Anything on the way that is not a directory is replaced by one. -/
def place : Path → Node → Node → Node
  | [], node, _ => node
  | name :: rest, node, tree =>
    .dir (Tree.insert name (place rest node (childOr tree name)) (dirAt tree []))

/-- Removes the entry at a path. The directories on the way stay. A path that
names nothing or passes through a non-directory (`.file` or `.symlink`) leaves
the tree completely unchanged. -/
def unplace : Path → Node → Node
  | [], tree => tree
  | name :: rest, .dir entries =>
    if rest = [] then .dir (Tree.erase name entries)
    else
      match Tree.find name entries with
      | some child => .dir (Tree.insert name (unplace rest child) entries)
      | none => .dir entries
  | _ :: _, tree => tree

/-- After `place`, the path holds the node. -/
theorem lookup_place (path : Path) (node tree : Node) :
    Tree.lookup (place path node tree) path = some node := by
  induction path generalizing tree with
  | nil => rfl
  | cons name rest ih => simp [place, lookup_dir, Tree.find_insert, ih]

/-- A lookup below a missing entry finds nothing, as it does below an empty
directory. -/
theorem lookup_childOr (tree : Node) (name step : Bytes) (more : Path) :
    Tree.lookup (childOr tree name) (step :: more) = Tree.lookup tree (name :: step :: more) := by
  have below := lookup_below tree [] name (step :: more)
  simp only [List.nil_append] at below
  rw [below, childOr]
  cases Tree.find name (dirAt tree []) with
  | some child => rfl
  | none => simp [lookup_dir, Tree.find]

/-- `place` leaves every path that is neither above nor below the written
path reading as before. -/
theorem lookup_place_other {path other : Path} (node tree : Node) (notBelow : ¬ path <+: other)
    (notAbove : ¬ other <+: path) :
    Tree.lookup (place path node tree) other = Tree.lookup tree other := by
  induction path generalizing other tree with
  | nil => exact absurd List.nil_prefix notBelow
  | cons name rest ih =>
    cases other with
    | nil => exact absurd List.nil_prefix notAbove
    | cons step more =>
      have below := lookup_below tree [] step more
      simp only [List.nil_append] at below
      rw [place, lookup_dir, Tree.find_insert]
      by_cases same : step = name
      · subst same
        have notBelow' : ¬ rest <+: more := fun h => notBelow (List.cons_prefix_cons.mpr ⟨rfl, h⟩)
        have notAbove' : ¬ more <+: rest := fun h => notAbove (List.cons_prefix_cons.mpr ⟨rfl, h⟩)
        simp only [↓reduceIte, Option.bind_some]
        rw [ih _ notBelow' notAbove']
        cases more with
        | nil => exact absurd List.nil_prefix notAbove'
        | cons next deeper => exact lookup_childOr tree step next deeper
      · simp only [same, ↓reduceIte]
        exact below.symm

/-- After `unplace`, nothing is at the path. -/
theorem lookup_unplace {path : Path} (tree : Node) (named : path ≠ []) :
    Tree.lookup (unplace path tree) path = none := by
  induction path generalizing tree with
  | nil => exact absurd rfl named
  | cons name rest ih =>
    cases tree with
    | file _ _ _ => simp [unplace, Tree.lookup, Tree.child]
    | symlink _ => simp [unplace, Tree.lookup, Tree.child]
    | dir entries =>
      simp only [unplace]
      split
      · next last =>
        subst last
        simp [lookup_one, Tree.find_erase]
      · next deeper =>
        split
        · next child found => simp [lookup_dir, Tree.find_insert, ih child deeper]
        · next missing => simp [lookup_dir, missing]

/-- `unplace` leaves every path that is neither above nor below the removed
path reading as before. -/
theorem lookup_unplace_other {path other : Path} (tree : Node) (notBelow : ¬ path <+: other)
    (notAbove : ¬ other <+: path) :
    Tree.lookup (unplace path tree) other = Tree.lookup tree other := by
  induction path generalizing other tree with
  | nil => exact absurd List.nil_prefix notBelow
  | cons name rest ih =>
    cases other with
    | nil => exact absurd List.nil_prefix notAbove
    | cons step more =>
      cases tree with
      | file _ _ _ => rfl
      | symlink _ => rfl
      | dir entries =>
        simp only [unplace]
        split
        · next last =>
          subst last
          have differ : step ≠ name := fun same =>
            notBelow (List.cons_prefix_cons.mpr ⟨same.symm, List.nil_prefix⟩)
          rw [lookup_dir, Tree.find_erase, lookup_dir]
          simp [differ]
        · split
          · next child found =>
            rw [lookup_dir, Tree.find_insert, lookup_dir]
            by_cases same : step = name
            · subst same
              simp only [↓reduceIte, Option.bind_some, found]
              exact ih child (fun h => notBelow (List.cons_prefix_cons.mpr ⟨rfl, h⟩))
                (fun h => notAbove (List.cons_prefix_cons.mpr ⟨rfl, h⟩))
            · simp [same]
          · rfl

private theorem insert_find_eq {entries : List (Bytes × Node)} {name : Bytes} {node : Node}
    (hSorted : entries.Pairwise (fun a b => a.1 < b.1))
    (hFind : Tree.find name entries = some node) :
    Tree.insert name node entries = entries := by
  induction entries with
  | nil => simp [Tree.find] at hFind
  | cons entry tail ih =>
    obtain ⟨hHeadLt, hTailPair⟩ := List.pairwise_cons.mp hSorted
    simp only [Tree.find] at hFind
    simp only [Tree.insert]
    split at hFind
    · next hEq =>
      have hVal : entry.2 = node := Option.some.inj hFind
      have hNotLt : ¬ (name < entry.1) := by rw [← hEq]; exact List.lt_irrefl _
      have hPairEq : (name, node) = entry := by
        cases entry; simp only [Prod.mk.injEq]; exact ⟨hEq.symm, hVal.symm⟩
      split
      · next hLt => exact absurd hLt hNotLt
      · split
        · rw [hPairEq]
        · next hNe2 => exact absurd hEq.symm hNe2
    · next hNe =>
      have hMem := Tree.mem_of_find hFind
      have hLt : entry.1 < name := hHeadLt (name, node) hMem
      have hNotLt : ¬ (name < entry.1) := fun h => List.lt_irrefl _ (List.lt_trans hLt h)
      have hNeSymm : name ≠ entry.1 := fun h => hNe h.symm
      simp only [hNotLt, ↓reduceIte, hNeSymm]
      rw [ih hTailPair hFind]

/-- `unplace` through an arbitrary-depth proper prefix `pref` that lands on a
non-directory (`.file` or `.symlink`) leaves a canonical tree completely intact,
never overwriting a file or symlink at `pref` with an empty directory when
unplacing a nonexistent child path `pref ++ rest` (`rest ≠ []`). -/
theorem unplace_leaves_prefix_non_dir_intact {tree : Node} (canon : Canonical tree)
    {pref rest : Path} {node : Node}
    (hNonDir : ∀ entries, node ≠ .dir entries)
    (hFound : Tree.lookup tree pref = some node)
    (hRest : rest ≠ []) :
    unplace (pref ++ rest) tree = tree := by
  induction pref generalizing tree with
  | nil =>
    simp only [List.nil_append]
    simp only [Tree.lookup, Option.some.injEq] at hFound
    subst hFound
    cases tree with
    | dir entries => exact absurd rfl (hNonDir entries)
    | file _ _ _ =>
      cases rest with
      | nil => exact absurd rfl hRest
      | cons _ _ => rfl
    | symlink _ =>
      cases rest with
      | nil => exact absurd rfl hRest
      | cons _ _ => rfl
  | cons name more ih =>
    cases tree with
    | file _ _ _ => rfl
    | symlink _ => rfl
    | dir entries =>
      simp only [List.cons_append]
      have hTailNe : more ++ rest ≠ [] := fun h => hRest (List.append_eq_nil_iff.mp h).2
      simp only [Tree.lookup, Tree.child] at hFound
      cases hFind : Tree.find name entries with
      | none => simp [hFind] at hFound
      | some child =>
        rw [hFind] at hFound
        have hChildCanon : Canonical child := canon.find hFind
        have hChildUnplace : unplace (more ++ rest) child = child := ih hChildCanon hFound
        simp only [unplace, hTailNe, ↓reduceIte, hFind, hChildUnplace]
        rw [insert_find_eq canon.sorted hFind]

/-- `unplace` through a prefix that lands on a `.file` leaves a canonical tree
completely intact, never overwriting a file at `a` with an empty directory when
unplacing a nonexistent child path `a/b`. -/
theorem unplace_leaves_prefix_file_intact {tree : Node} (canon : Canonical tree)
    (name : Bytes) (rest : Path) (executable : Bool) (size : Nat) (content : ContentRef)
    (hFile : Tree.lookup tree [name] = some (.file executable size content))
    (hRest : rest ≠ []) :
    unplace (name :: rest) tree = tree :=
  unplace_leaves_prefix_non_dir_intact canon (pref := [name]) (rest := rest)
    (fun _ h => by cases h) hFile hRest

/-- `place` with valid names and a canonical node keeps a tree canonical. -/
theorem canonical_place {path : Path} {node tree : Node} (canon : Canonical tree)
    (valid : ∀ name ∈ path, validName name = true) (canonNode : Canonical node) :
    Canonical (place path node tree) := by
  induction path generalizing tree with
  | nil => exact canonNode
  | cons name rest ih =>
    have canonChild : Canonical (childOr tree name) := by
      unfold childOr
      cases found : Tree.find name (dirAt tree []) with
      | some child => exact (canonical_dirAt canon []).find found
      | none => exact canonical_empty
    exact Tree.canonical_insert (canonical_dirAt canon []) (valid name List.mem_cons_self)
      (ih canonChild fun other mem => valid other (List.mem_cons_of_mem _ mem))

/-- `unplace` keeps a tree canonical. -/
theorem canonical_unplace {tree : Node} (canon : Canonical tree) (path : Path) :
    Canonical (unplace path tree) := by
  induction path generalizing tree with
  | nil => exact canon
  | cons name rest ih =>
    cases tree with
    | file _ _ _ => exact canon
    | symlink _ => exact canon
    | dir entries =>
      simp only [unplace]
      split
      · exact Tree.canonical_erase name (canonical_dirAt canon [])
      · split
        · next child found =>
          have root := canonical_dirAt canon []
          exact Tree.canonical_insert root (root.entry (Tree.mem_of_find found)).1 (ih (root.find found))
        · exact canon

/-! ## Enumerating files -/

/-- Every readable file within `depth` names below a node, with its path, in
tree order. A readable file is listed and not entered; everything else is
entered as a directory. -/
def files (contents : Contents) : Nat → Node → List (Path × Bytes)
  | 0, _ => []
  | depth + 1, node =>
    (dirAt node []).flatMap fun entry =>
      match bytesOf contents (some entry.2) with
      | some bytes => [([entry.1], bytes)]
      | none => (files contents depth entry.2).map fun found => (entry.1 :: found.1, found.2)

/-- Every readable file within the depth is listed. -/
theorem mem_files_of_fileAt {contents : Contents} {depth : Nat} {node : Node} {path : Path}
    {bytes : Bytes} (found : fileAt contents node path = some bytes) (named : path ≠ [])
    (near : path.length ≤ depth) : (path, bytes) ∈ files contents depth node := by
  induction depth generalizing node path with
  | zero =>
    cases path with
    | nil => exact absurd rfl named
    | cons _ _ => simp at near
  | succ depth ih =>
    cases path with
    | nil => exact absurd rfl named
    | cons name rest =>
      have below := lookup_below node [] name rest
      simp only [List.nil_append] at below
      rw [fileAt, below] at found
      cases entry : Tree.find name (dirAt node []) with
      | none => simp [entry, bytesOf] at found
      | some child =>
        rw [entry, Option.bind_some] at found
        refine List.mem_flatMap.mpr ⟨(name, child), Tree.mem_of_find entry, ?_⟩
        cases rest with
        | nil =>
          simp only [Tree.lookup] at found
          simp [found]
        | cons step more =>
          have inner : fileAt contents child (step :: more) = some bytes := found
          have closed : bytesOf contents (some child) = none := by
            cases child with
            | dir entries => rfl
            | file executable size content => simp [Tree.lookup, Tree.child, bytesOf] at found
            | symlink target => simp [Tree.lookup, Tree.child, bytesOf] at found
          simp only [closed]
          exact List.mem_map.mpr ⟨(step :: more, bytes),
            ih inner (List.cons_ne_nil _ _) (by simpa using near), rfl⟩

/-- Everything listed is a readable file at its path. -/
theorem fileAt_of_mem_files {contents : Contents} {depth : Nat} {node : Node} {path : Path}
    {bytes : Bytes} (canon : Canonical node) (listed : (path, bytes) ∈ files contents depth node) :
    fileAt contents node path = some bytes := by
  induction depth generalizing node path with
  | zero => cases listed
  | succ depth ih =>
    obtain ⟨⟨name, child⟩, inDir, inner⟩ := List.mem_flatMap.mp listed
    have root := canonical_dirAt canon []
    have entry : Tree.find name (dirAt node []) = some child := Tree.find_of_mem root.sorted inDir
    simp only at inner
    split at inner
    · next stored readable =>
      simp only [List.mem_singleton, Prod.mk.injEq] at inner
      obtain ⟨rfl, rfl⟩ := inner
      have below := lookup_below node [] name []
      simp only [List.nil_append] at below
      rw [fileAt, below, entry]
      exact readable
    · obtain ⟨⟨rest, stored⟩, deeper, same⟩ := List.mem_map.mp inner
      simp only [Prod.mk.injEq] at same
      obtain ⟨rfl, rfl⟩ := same
      have below := lookup_below node [] name rest
      simp only [List.nil_append] at below
      rw [fileAt, below, entry]
      exact ih (root.find entry) deeper

/-! ## Lines -/

/-- A list of byte strings as file bytes: each item followed by a line
feed. -/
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

/-- A list of lines reads back as written, when no item holds a line feed. -/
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
