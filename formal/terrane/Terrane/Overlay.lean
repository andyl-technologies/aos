import Terrane.Surface

/-!
# The writable mount's upper directory

A writable mount is overlayfs with the read-only mount as its lower layer and
a private directory as its upper layer (`Mount.writableData`). Processes in
the mount see the two merged. Nothing they write reaches the store until a
commit, and a commit must publish exactly what they saw.

The upper directory is an ordinary directory tree in which overlayfs records
changes in three ways:

* a *whiteout*, either a character device with device number 0:0
  (`Special.whiteout`) or, on Linux 6.7+, an *xwhiteout* (`Upper.xwhiteout`),
  a 0-byte regular file carrying the `user.overlay.whiteout` extended
  attribute (or `trusted.overlay.whiteout` without `userxattr`), says the
  name is deleted;
* an *opaque directory*, a directory carrying `user.overlay.opaque` with
  value `y` (when mounted with `userxattr`, as `Mount.writableConfig` and
  `Mount.writableCall` specify; or `trusted.overlay.opaque` otherwise),
  replaces the lower directory of that name instead of merging with it;
* any other file, symbolic link, or directory is itself the new content, and
  a directory without the opaque attribute merges with the lower directory.

The mount is made with `userxattr`, `redirect_dir=nofollow`, `metacopy=off`, and
`index=off`. Using `userxattr` places overlayfs metadata in `user.overlay.*`
instead of `trusted.overlay.*`, so an unprivileged committer without
`CAP_SYS_ADMIN` can read opaque and xwhiteout markers without the kernel
silently returning `ENODATA`. `user.overlay.origin`, `user.overlay.impure`,
`trusted.overlay.origin`, and `trusted.overlay.impure` are bookkeeping and
are ignored.

## Reading the upper directory safely

An implementation that scans an upper directory into a `Layer` MUST:

* traverse every directory using `openat` with `O_NOFOLLOW | O_DIRECTORY`
  (and `O_CLOEXEC`) on each component so symlinks in the upper directory
  cannot redirect the walk outside the upper layer;
* read extended attributes only via `fgetxattr` on a descriptor opened with
  `O_NOFOLLOW` or via `lgetxattr` — NEVER `getxattr`, which follows symlinks
  and would read attributes from arbitrary target files;
* fail closed on unexpected overlayfs extended attributes
  (`user.overlay.redirect`, `trusted.overlay.redirect`,
  `user.overlay.metacopy`, `trusted.overlay.metacopy`, or a non-zero-byte
  regular file carrying `user.overlay.whiteout` / `trusted.overlay.whiteout`)
  and on any xattr read error other than `ENODATA`/`ENOATTR` (such as
  `EACCES`, `EPERM`, or `EOPNOTSUPP`, indicating an unreadable xattr
  namespace). Refusing the commit prevents silently turning an opaque
  directory or xwhiteout into normal content.

`merged` is what overlayfs presents, read as a tree. `edits` is the commit
walk: one pass over the upper directory, in the order the directory is read,
that yields `remove`, `put`, and `mkdir` operations and never looks at the
lower tree. `commit` applies those operations to the lower tree. The walk
visits a directory before its contents, so every operation finds its parent
directory in place.

The walk does not sort and does not need a sorted listing. It takes the
entries in whatever order `readdir` gives them; each edit writes its entry
into the tree with `Tree.insert`, which keeps a directory's names ascending,
and that is the only place order is established. What an upper directory
listing must satisfy is this: every name is a valid entry name (`wellNamed`),
which every name a Linux filesystem returns is, and no name repeats, which no
directory listing does. Under the first condition alone the committed tree
is canonical. The second is needed only to read the result name by name
(`lookup_merged`).

Each edit is one operation of the tree algebra: a `put` edit is `Tree.put`
at its path and a `remove` edit is `Tree.remove` (`alter_put`,
`alter_remove`). A `remove` of a name the tree lacks, which `Tree.remove`
refuses, changes nothing; a `mkdir` is a `put` of an empty directory unless a
directory is already there.

A tree holds less than a filesystem does, and the walk reduces accordingly:

* a file's mode becomes the executable bit, which is the owner-execute
  permission bit (`executable`); owner, group, times, and every extended
  attribute are not read;
* hard links are not preserved: each name becomes its own file with the same
  content;
* a device other than a whiteout, a socket, or a FIFO cannot be stored.
  `commit` refuses the whole upper directory and reports the path of every
  such node (`unsupported`). It never leaves one out.

## Theorems

* `commit_eq_merged`: for every lower tree and every upper directory without
  an unsupported node, the committed tree is the merged tree.
* `merged_canonical`, `commit_canonical`: over a canonical lower tree, an
  upper directory with valid names merges and commits to a canonical tree,
  in whatever order its entries are listed.
* `alter_put`, `alter_remove`: an edit is the tree algebra's `put` or
  `remove` at the edit's path.
* `commit_refuses`: an upper directory with an unsupported node anywhere is
  refused, and the refusal names that node's path.
* `commit_empty`: an untouched mount commits to the lower tree unchanged.
* `lookup_merged`: the merged directory, name by name: the upper entry
  decides, and a name the upper directory lacks shows the lower entry.
* `whiteout_absent`, `xwhiteout_absent`, `xwhiteout_eq_whiteout`: a whiteout's
  or xwhiteout's name is absent from the result, and both have identical merge
  and commit semantics. The result is a `Node`, which has no form for a
  whiteout, an opaque marker, or an attribute, so none can be published.
* `surface_lawful`: the writable mount is a lawful surface.
-/

namespace Terrane.Overlay

/-! ## The upper directory -/

/-- A node of a kind a tree cannot hold. -/
inductive Special where
  /-- A character device with its major and minor numbers. -/
  | charDevice (major minor : Nat)
  /-- A block device with its major and minor numbers. -/
  | blockDevice (major minor : Nat)
  /-- A named pipe. -/
  | fifo
  /-- A socket. -/
  | socket
  deriving DecidableEq, Repr

/-- The whiteout: character device 0:0. -/
def Special.whiteout : Special := .charDevice 0 0

/-- A node of the upper directory, as `fstatat(AT_SYMLINK_NOFOLLOW)` / `lstat`
and `fgetxattr` / `lgetxattr` report it (never `getxattr`, which follows
symlinks). -/
inductive Upper where
  /-- A regular file: its permission bits, its size, and the reference its
  bytes are stored under. -/
  | file (mode : Nat) (size : Nat) (content : ContentRef)
  /-- A symbolic link. -/
  | symlink (target : Bytes)
  /-- A directory. `replaces` is whether it carries `user.overlay.opaque`
  (with `userxattr`, or `trusted.overlay.opaque` otherwise) with value `y`. -/
  | dir (replaces : Bool) (entries : List (Bytes × Upper))
  /-- A Linux 6.7+ xattr whiteout: a 0-byte regular file carrying
  `user.overlay.whiteout` (or `trusted.overlay.whiteout`), created by
  overlayfs under `userxattr` when `mknod` of char device 0:0 is not
  permitted. -/
  | xwhiteout
  /-- Anything else (including a character device 0:0 whiteout). -/
  | special (kind : Special)

/-- The entries of an upper directory, in the order the directory is read.
The upper directory itself is the layer of its root. -/
abbrev Layer := List (Bytes × Upper)

/-- The executable bit of a file with the given permission bits: the
owner-execute bit, octal 100. Mode 644 is not executable; mode 755 and mode
700 are. -/
def executable (mode : Nat) : Bool :=
  mode / 64 % 2 = 1

/-- The entries of the directory in a slot; nothing when the slot is empty
or holds a file or a link. -/
def entriesOf : Option Node → List (Bytes × Node)
  | some (.dir entries) => entries
  | _ => []

/-- Fills or empties the slot of a name in a directory. -/
def place (name : Bytes) (slot : Option Node) (entries : List (Bytes × Node)) : List (Bytes × Node) :=
  match slot with
  | some node => Tree.insert name node entries
  | none => Tree.erase name entries

/-! ## What the mount presents -/

mutual

/-- What overlayfs presents under a name whose upper node is given, when
`below` is what the name held before. A file or link is itself. A directory
is its own entries merged over the directory below, or over nothing when it
is opaque or there is no directory below. A whiteout presents nothing. Any
other special node also presents nothing here: a tree has no form for it,
and `commit` refuses an upper directory that holds one. -/
def present (below : Option Node) : Upper → Option Node
  | .file mode size content => some (.file (executable mode) size content)
  | .symlink target => some (.symlink target)
  | .dir replaces entries => some (.dir (mergedEntries (if replaces then [] else entriesOf below) entries))
  | .xwhiteout => none
  | .special _ => none

/-- A directory's entries with an upper directory's entries merged over
them, one upper entry at a time. -/
def mergedEntries (current : List (Bytes × Node)) : Layer → List (Bytes × Node)
  | [] => current
  | (name, node) :: rest => mergedEntries (place name (present (Tree.find name current) node) current) rest

end

/-- What the writable mount presents: the lower tree with the upper
directory merged over it. -/
def merged (lower : Node) (upper : Layer) : Node :=
  .dir (mergedEntries (entriesOf (some lower)) upper)

/-! ## The commit walk -/

/-- What an edit does to one name. -/
inductive Change where
  /-- The name is removed, with everything below it. -/
  | remove
  /-- The name holds this node, replacing whatever it held. -/
  | put (node : Node)
  /-- The name holds a directory: the one already there, or an empty one
  replacing anything else. -/
  | mkdir

/-- One operation of the commit walk: a change to the entry `name` of the
directory at `dir`. -/
structure Edit where
  /-- The directory the entry is in, from the tree's root. -/
  dir : Path
  /-- The entry's name. -/
  name : Bytes
  /-- What happens to the entry. -/
  change : Change

/-- The path an edit changes. -/
def Edit.path (edit : Edit) : Path :=
  edit.dir ++ [edit.name]

/-- The same edit, one directory further down. -/
def Edit.under (name : Bytes) (edit : Edit) : Edit :=
  { edit with dir := name :: edit.dir }

/-- What a slot holds after a change. -/
def Change.result : Change → Option Node → Option Node
  | .remove, _ => none
  | .put node, _ => some node
  | .mkdir, before => some (.dir (entriesOf before))

/-- Applies a change to the entry `name` of the directory at `dir` below a
directory's entries. When `dir` does not name a directory the entries are
unchanged; the walk never produces such an edit. -/
def alter : Path → Bytes → Change → List (Bytes × Node) → List (Bytes × Node)
  | [], name, change, entries => place name (change.result (Tree.find name entries)) entries
  | step :: rest, name, change, entries =>
    match Tree.find step entries with
    | some (.dir below) => Tree.insert step (.dir (alter rest name change below)) entries
    | _ => entries

/-- Applies one edit to a directory's entries. -/
def Edit.apply (edit : Edit) (entries : List (Bytes × Node)) : List (Bytes × Node) :=
  alter edit.dir edit.name edit.change entries

/-- Applies edits in order. -/
def applyAll (edits : List Edit) (entries : List (Bytes × Node)) : List (Bytes × Node) :=
  edits.foldl (fun current edit => edit.apply current) entries

mutual

/-- The edits for one upper node under a name. A whiteout is a removal. A
file, a link, or an opaque directory is a put of the whole node. A directory
that is not opaque is a `mkdir` followed by the edits of its entries, each
moved under the name. -/
def editsOf (name : Bytes) : Upper → List Edit
  | .file mode size content => [⟨[], name, .put (.file (executable mode) size content)⟩]
  | .symlink target => [⟨[], name, .put (.symlink target)⟩]
  | .dir true entries => [⟨[], name, .put (.dir (mergedEntries [] entries))⟩]
  | .dir false entries => ⟨[], name, .mkdir⟩ :: (edits entries).map (Edit.under name)
  | .xwhiteout => [⟨[], name, .remove⟩]
  | .special _ => [⟨[], name, .remove⟩]

/-- The commit walk: the edits of an upper directory's entries, in the order
the directory is read. -/
def edits : Layer → List Edit
  | [] => []
  | (name, node) :: rest => editsOf name node ++ edits rest

end

mutual

/-- The paths of the unsupported nodes at and below an upper node whose own
path is `path`. -/
def unsupportedOf (path : Path) : Upper → List Path
  | .special kind => if kind = .whiteout then [] else [path]
  | .xwhiteout => []
  | .dir _ entries => unsupportedIn path entries
  | .file _ _ _ => []
  | .symlink _ => []

/-- The paths of the unsupported nodes in a directory at `parent`: every
special node that is not a whiteout, at any depth, opaque directories
included. -/
def unsupportedIn (parent : Path) : Layer → List Path
  | [] => []
  | (name, node) :: rest => unsupportedOf (parent ++ [name]) node ++ unsupportedIn parent rest

end

/-- The paths a commit refuses. -/
def unsupported (upper : Layer) : List Path :=
  unsupportedIn [] upper

/-- Commits an upper directory over a lower tree: the edits of the walk
applied to the lower tree, or the paths of the unsupported nodes when there
are any. A refusal changes nothing and publishes nothing. -/
def commit (lower : Node) (upper : Layer) : Except (List Path) Node :=
  match unsupported upper with
  | [] => .ok (.dir (applyAll (edits upper) (entriesOf (some lower))))
  | first :: more => .error (first :: more)

/-! ## Commit equals merge -/

/-- A write replaces an earlier write under the same name. -/
theorem insert_insert (name : Bytes) (first second : Node) (entries : List (Bytes × Node)) :
    Tree.insert name second (Tree.insert name first entries) = Tree.insert name second entries := by
  have irreflexive : ¬name < name := List.lt_irrefl name
  induction entries with
  | nil => simp [Tree.insert, irreflexive]
  | cons head rest ih =>
    obtain ⟨key, old⟩ := head
    by_cases less : name < key
    · simp [Tree.insert, less, irreflexive]
    · by_cases same : name = key
      · subst same
        simp [Tree.insert, irreflexive]
      · simp [Tree.insert, less, same, ih]

/-- Applying one list of edits after another. -/
theorem applyAll_append (first second : List Edit) (entries : List (Bytes × Node)) :
    applyAll (first ++ second) entries = applyAll second (applyAll first entries) := by
  simp [applyAll, List.foldl_append]

/-- Edits moved under a directory's name act on that directory's entries and
on nothing else. -/
theorem applyAll_under (name : Bytes) (inner : List Edit) (below current : List (Bytes × Node)) :
    applyAll (inner.map (Edit.under name)) (Tree.insert name (.dir below) current) =
      Tree.insert name (.dir (applyAll inner below)) current := by
  induction inner generalizing below with
  | nil => rfl
  | cons edit rest ih =>
    simp only [List.map_cons, applyAll, List.foldl_cons]
    have one : (Edit.under name edit).apply (Tree.insert name (.dir below) current) =
        Tree.insert name (.dir (edit.apply below)) current := by
      simp [Edit.apply, Edit.under, alter, Tree.find_insert, insert_insert]
    rw [one]
    exact ih (edit.apply below)

mutual

/-- The edits of one upper node do to a directory exactly what overlayfs
presents for that node. -/
theorem applyAll_editsOf : ∀ (node : Upper) (name : Bytes) (current : List (Bytes × Node)),
    applyAll (editsOf name node) current = place name (present (Tree.find name current) node) current
  | .file _ _ _, _, _ => by simp [editsOf, applyAll, Edit.apply, alter, present, Change.result]
  | .symlink _, _, _ => by simp [editsOf, applyAll, Edit.apply, alter, present, Change.result]
  | .xwhiteout, _, _ => by simp [editsOf, applyAll, Edit.apply, alter, present, Change.result]
  | .special _, _, _ => by simp [editsOf, applyAll, Edit.apply, alter, present, Change.result]
  | .dir true _, _, _ => by simp [editsOf, applyAll, Edit.apply, alter, present, Change.result]
  | .dir false entries, name, current => by
    have made : applyAll [⟨[], name, .mkdir⟩] current =
        Tree.insert name (.dir (entriesOf (Tree.find name current))) current := by
      simp [applyAll, Edit.apply, alter, Change.result, place]
    rw [editsOf, ← List.singleton_append, applyAll_append, made, applyAll_under,
      applyAll_edits entries]
    simp [present, place]

/-- The walk's edits do to a directory exactly what merging the upper
directory over it does. -/
theorem applyAll_edits : ∀ (upper : Layer) (current : List (Bytes × Node)),
    applyAll (edits upper) current = mergedEntries current upper
  | [], _ => rfl
  | (name, node) :: rest, current => by
    rw [edits, applyAll_append, applyAll_editsOf node name current, mergedEntries,
      applyAll_edits rest]

end

/-- Committing publishes exactly what the processes in the mount saw: for
every lower tree and every upper directory with no unsupported node, the
committed tree is the merged tree. -/
theorem commit_eq_merged (lower : Node) (upper : Layer) (supported : unsupported upper = []) :
    commit lower upper = .ok (merged lower upper) := by
  simp [commit, supported, merged, applyAll_edits]

/-- An untouched mount commits to the lower tree unchanged. -/
theorem commit_empty (entries : List (Bytes × Node)) : commit (.dir entries) [] = .ok (.dir entries) :=
  rfl

/-! ## Refusals -/

/-- `Holds node layer path`: the upper directory `layer` holds `node` at
`path`. -/
inductive Holds (node : Upper) : Layer → Path → Prop where
  /-- An entry of the directory itself. -/
  | here {layer : Layer} {name : Bytes} : (name, node) ∈ layer → Holds node layer [name]
  /-- An entry somewhere below one of the directory's subdirectories, opaque
  or not. -/
  | inside {layer inner : Layer} {name : Bytes} {replaces : Bool} {path : Path} :
    (name, .dir replaces inner) ∈ layer → Holds node inner path → Holds node layer (name :: path)

/-- What an entry reports, its directory reports. -/
theorem unsupportedIn_of_mem {parent : Path} {layer : Layer} {name : Bytes} {node : Upper} {path : Path}
    (entry : (name, node) ∈ layer) (reported : path ∈ unsupportedOf (parent ++ [name]) node) :
    path ∈ unsupportedIn parent layer := by
  induction layer with
  | nil => simp at entry
  | cons head rest ih =>
    obtain ⟨key, value⟩ := head
    simp only [unsupportedIn, List.mem_append]
    rcases List.mem_cons.mp entry with first | later
    · simp only [Prod.mk.injEq] at first
      exact .inl (first.1 ▸ first.2 ▸ reported)
    · exact .inr (ih later)

/-- Every special node that is not a whiteout is reported, at its own path,
wherever in the upper directory it is. -/
theorem unsupported_complete {layer : Layer} {path : Path} {kind : Special}
    (holds : Holds (.special kind) layer path) (notWhiteout : kind ≠ .whiteout) (parent : Path) :
    parent ++ path ∈ unsupportedIn parent layer := by
  induction holds generalizing parent with
  | here entry => exact unsupportedIn_of_mem entry (by simp [unsupportedOf, notWhiteout])
  | @inside layer inner name replaces path entry _ ih =>
    refine unsupportedIn_of_mem entry ?_
    have deeper := ih (parent ++ [name])
    rw [unsupportedOf]
    simpa using deeper

/-- An upper directory holding a device that is not a whiteout, a socket, or
a FIFO is refused, and the refusal names that node's path. Nothing is
committed. -/
theorem commit_refuses (lower : Node) {upper : Layer} {path : Path} {kind : Special}
    (holds : Holds (.special kind) upper path) (notWhiteout : kind ≠ .whiteout) :
    ∃ refused, commit lower upper = .error refused ∧ path ∈ refused := by
  have reported : path ∈ unsupported upper := by
    simpa [unsupported] using unsupported_complete holds notWhiteout []
  unfold commit
  split
  · next none => simp [none] at reported
  · next first more some => exact ⟨first :: more, rfl, some ▸ reported⟩

/-! ## The merged directory, name by name -/

/-- The upper entry with a given name. -/
def find (name : Bytes) : Layer → Option Upper
  | [] => none
  | (key, node) :: rest => if name = key then some node else find name rest

/-- A name no entry has finds nothing. -/
theorem find_absent {name : Bytes} {layer : Layer} (absent : name ∉ layer.map (·.1)) :
    find name layer = none := by
  induction layer with
  | nil => rfl
  | cons head rest ih =>
    obtain ⟨key, node⟩ := head
    simp only [List.map_cons, List.mem_cons, not_or] at absent
    simp [find, absent.1, ih absent.2]

/-- A placed slot is what its name finds. -/
theorem lookup_place_self (name : Bytes) (slot : Option Node) (entries : List (Bytes × Node)) :
    Tree.find name (place name slot entries) = slot := by
  cases slot with
  | none => simp [place, Tree.find_erase]
  | some node => simp [place, Tree.find_insert]

/-- Placing a slot does not change what any other name finds. -/
theorem lookup_place_ne {name other : Bytes} (differ : other ≠ name) (slot : Option Node)
    (entries : List (Bytes × Node)) : Tree.find other (place name slot entries) = Tree.find other entries := by
  cases slot with
  | none => simp [place, Tree.find_erase, differ]
  | some node => simp [place, Tree.find_insert, differ]

/-- The merged directory, name by name. A name the upper directory lacks
shows the lower entry. A name it has shows what `present` gives for the
upper node over the lower entry: nothing for a whiteout, the node itself for
a file or link, a merged or replacing directory for a directory. An upper
directory read from a filesystem never repeats a name. -/
theorem lookup_merged (name : Bytes) (upper : Layer) (lower : List (Bytes × Node))
    (distinct : (upper.map (·.1)).Nodup) :
    Tree.find name (mergedEntries lower upper) =
      match find name upper with
      | none => Tree.find name lower
      | some node => present (Tree.find name lower) node := by
  induction upper generalizing lower with
  | nil => rfl
  | cons head rest ih =>
    obtain ⟨key, node⟩ := head
    simp only [List.map_cons, List.nodup_cons] at distinct
    rw [mergedEntries, ih _ distinct.2]
    by_cases same : name = key
    · subst same
      simp [find, find_absent distinct.1, lookup_place_self]
    · simp [find, same, lookup_place_ne same]

/-- A whiteout's name is absent from the merged directory, and so from the
committed tree. -/
theorem whiteout_absent {name : Bytes} {upper : Layer} (lower : List (Bytes × Node))
    (distinct : (upper.map (·.1)).Nodup) (whiteout : find name upper = some (.special .whiteout)) :
    Tree.find name (mergedEntries lower upper) = none := by
  rw [lookup_merged name upper lower distinct, whiteout]
  rfl

/-- An xwhiteout's name is absent from the merged directory, and so from the
committed tree. -/
theorem xwhiteout_absent {name : Bytes} {upper : Layer} (lower : List (Bytes × Node))
    (distinct : (upper.map (·.1)).Nodup) (whiteout : find name upper = some .xwhiteout) :
    Tree.find name (mergedEntries lower upper) = none := by
  rw [lookup_merged name upper lower distinct, whiteout]
  rfl

/-- An xwhiteout has the same merge and commit semantics as a character
device 0:0 whiteout, and is never refused as unsupported. -/
theorem xwhiteout_eq_whiteout (below : Option Node) (name : Bytes) (path : Path) :
    present below .xwhiteout = present below (.special .whiteout) ∧
      editsOf name .xwhiteout = editsOf name (.special .whiteout) ∧
      unsupportedOf path .xwhiteout = unsupportedOf path (.special .whiteout) :=
  ⟨rfl, rfl, rfl⟩

/-! ## Canonical form -/

mutual

/-- Whether every name at and below an upper node is a valid entry name. -/
def wellNamed : Upper → Bool
  | .dir _ entries => wellNamedIn entries
  | .file _ _ _ => true
  | .symlink _ => true
  | .xwhiteout => true
  | .special _ => true

/-- Whether every name in an upper directory, at every depth, is a valid
entry name. This is all a listing must satisfy for the commit to be
canonical; its order does not matter. -/
def wellNamedIn : Layer → Bool
  | [] => true
  | (name, node) :: rest => validName name && wellNamed node && wellNamedIn rest

end

/-- The empty directory is canonical. -/
theorem canonical_empty : Tree.Canonical (.dir []) :=
  .dir [] List.Pairwise.nil (fun _ _ member => by simp at member) (fun _ _ member => by simp at member)

/-- The directory in a slot of a canonical directory is canonical. -/
theorem entriesOf_canonical {slot : Option Node} (canonical : ∀ node, slot = some node → Tree.Canonical node) :
    Tree.Canonical (.dir (entriesOf slot)) := by
  cases slot with
  | none => exact canonical_empty
  | some node =>
    cases node with
    | dir entries => exact canonical _ rfl
    | file executable size content => exact canonical_empty
    | symlink target => exact canonical_empty

mutual

/-- What an upper node with valid names presents over a canonical directory
is canonical. -/
theorem present_canonical : ∀ (node : Upper) (below : Option Node) (result : Node),
    wellNamed node = true → Tree.Canonical (.dir (entriesOf below)) → present below node = some result →
    Tree.Canonical result
  | .file _ _ _, _, _, _, _, shown => by
    simp only [present, Option.some.injEq] at shown
    exact shown ▸ .file _ _ _
  | .symlink _, _, _, _, _, shown => by
    simp only [present, Option.some.injEq] at shown
    exact shown ▸ .symlink _
  | .xwhiteout, _, _, _, _, shown => by simp [present] at shown
  | .special _, _, _, _, _, shown => by simp [present] at shown
  | .dir replaces entries, below, result, named, canonical, shown => by
    simp only [present, Option.some.injEq] at shown
    simp only [wellNamed] at named
    subst shown
    cases replaces
    · exact mergedEntries_canonical entries _ named canonical
    · exact mergedEntries_canonical entries _ named canonical_empty

/-- Merging an upper directory with valid names over a canonical directory
gives a canonical directory, whatever the order of the upper entries. -/
theorem mergedEntries_canonical : ∀ (upper : Layer) (current : List (Bytes × Node)),
    wellNamedIn upper = true → Tree.Canonical (.dir current) →
    Tree.Canonical (.dir (mergedEntries current upper))
  | [], _, _, canonical => canonical
  | (name, node) :: rest, current, named, canonical => by
    simp only [wellNamedIn, Bool.and_eq_true] at named
    rw [mergedEntries]
    refine mergedEntries_canonical rest _ named.2 ?_
    cases shown : present (Tree.find name current) node with
    | none => exact Tree.canonical_erase name canonical
    | some result =>
      exact Tree.canonical_insert canonical named.1.1
        (present_canonical node _ result named.1.2
          (entriesOf_canonical fun child found => canonical.find found) shown)

end

/-- What the mount presents over a canonical lower tree is a canonical tree,
when the upper directory's names are valid. -/
theorem merged_canonical {lower : Node} {upper : Layer} (canonical : Tree.Canonical lower)
    (named : wellNamedIn upper = true) : Tree.Canonical (merged lower upper) :=
  mergedEntries_canonical upper _ named
    (entriesOf_canonical fun _ found => Option.some.inj found ▸ canonical)

/-- A commit over a canonical lower tree is a canonical tree, when the upper
directory's names are valid. The upper directory may be listed in any
order. -/
theorem commit_canonical {lower result : Node} {upper : Layer} (canonical : Tree.Canonical lower)
    (named : wellNamedIn upper = true) (committed : commit lower upper = .ok result) :
    Tree.Canonical result := by
  unfold commit at committed
  split at committed
  · simp only [Except.ok.injEq] at committed
    rw [← committed, applyAll_edits]
    exact merged_canonical canonical named
  · simp at committed

/-! ## Edits in the tree algebra -/

/-- A `put` edit is `Tree.put` at the edit's path: whenever the tree algebra
accepts the put, it gives the directory the edit gives. -/
theorem alter_put (name : Bytes) (node : Node) : ∀ (dir : Path) (entries : List (Bytes × Node))
    (result : Node), Tree.put (.dir entries) (dir ++ [name]) node = some result →
    result = .dir (alter dir name (.put node) entries)
  | [], entries, result, done => by
    simp only [List.nil_append, Tree.put] at done
    split at done
    · split at done <;> simp_all [alter, place, Change.result]
    · simp at done
  | step :: rest, entries, result, done => by
    simp only [List.cons_append, Tree.put] at done
    split at done
    · split at done
      · next next found =>
        cases stepped : Tree.put next (rest ++ [name]) node with
        | none => simp [stepped] at done
        | some below =>
          simp only [stepped, Option.map_some, Option.some.injEq] at done
          cases next with
          | dir inner =>
            rw [alter_put name node rest inner below stepped] at done
            simp [alter, found, ← done]
          | file executable size content => cases rest <;> simp [Tree.put] at stepped
          | symlink target => cases rest <;> simp [Tree.put] at stepped
      · simp at done
    · simp at done

/-- A `remove` edit is `Tree.remove` at the edit's path: whenever the tree
algebra accepts the removal, it gives the directory the edit gives. -/
theorem alter_remove (name : Bytes) : ∀ (dir : Path) (entries : List (Bytes × Node)) (result : Node),
    Tree.remove (.dir entries) (dir ++ [name]) = some result →
    result = .dir (alter dir name .remove entries)
  | [], entries, result, done => by
    simp only [List.nil_append, Tree.remove] at done
    split at done <;> simp_all [alter, place, Change.result]
  | step :: rest, entries, result, done => by
    simp only [List.cons_append, Tree.remove] at done
    split at done
    · next next found =>
      simp only [List.append_eq_nil_iff, List.cons_ne_self, and_false, ↓reduceIte] at done
      cases stepped : Tree.remove next (rest ++ [name]) with
      | none => simp [stepped] at done
      | some below =>
        simp only [stepped, Option.map_some, Option.some.injEq] at done
        cases next with
        | dir inner =>
          rw [alter_remove name rest inner below stepped] at done
          simp [alter, found, ← done]
        | file executable size content => cases rest <;> simp [Tree.remove] at stepped
        | symlink target => cases rest <;> simp [Tree.remove] at stepped
    · simp at done

/-! ## The writable mount as a surface -/

/-- The writable mount as a surface. A reader sees the tree itself. A write
is a whole upper directory, committed. The foreign rule is overlayfs's own:
the reader then sees the upper directory merged over what it saw, unless the
upper directory holds a node no tree can hold. -/
def surface : Surface Node Layer (List Path) where
  project := id
  apply := fun upper lower => commit lower upper
  WellFormed := fun tree => ∃ entries, tree = .dir entries
  step := fun upper seen =>
    match unsupported upper with
    | [] => .ok (merged seen upper)
    | first :: more => .error (first :: more)

/-- The writable mount is a lawful surface: a commit leaves a directory, and
a reader of the ref sees after it what the mount showed before it. -/
theorem surface_lawful : Surface.Lawful surface where
  preserves := by
    intro upper tree tree' _ applied
    simp only [surface, commit] at applied
    split at applied
    · simp only [Except.ok.injEq] at applied
      exact ⟨_, applied.symm⟩
    · simp at applied
  simulates := by
    intro upper tree _
    simp only [surface]
    cases supported : unsupported upper with
    | nil => rw [commit_eq_merged tree upper supported]; rfl
    | cons first more => simp [commit, supported, Except.map]

end Terrane.Overlay
