import Terrane.Surface

/-!
# The writable mount's upper directory

A writable mount is overlayfs with the read-only mount as its lower layer and
a private directory as its upper layer (`Mount.writableData`). Processes in
the mount see the two merged. Nothing they write reaches the store until a
commit, and a commit must publish exactly what they saw.

The upper directory is an ordinary directory tree in which overlayfs records
changes in three ways:

* a *whiteout*, a character device with device number 0:0, says the name is
  deleted;
* a directory carrying the attribute `trusted.overlay.opaque` with value `y`
  replaces the lower directory of that name instead of merging with it;
* any other file, symbolic link, or directory is itself the new content, and
  a directory without the attribute merges with the lower directory.

The mount is made with `redirect_dir=off` and `metacopy=off`, so no other
attribute changes what the mount presents; `trusted.overlay.origin` and
`trusted.overlay.impure` are bookkeeping and are ignored.

`merged` is what overlayfs presents, read as a tree. `edits` is the commit
walk: one pass over the upper directory, in the order the directory is read,
that yields `remove`, `put`, and `mkdir` operations and never looks at the
lower tree. `commit` applies those operations to the lower tree. The walk
visits a directory before its contents, so every operation finds its parent
directory in place.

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
* `commit_refuses`: an upper directory with an unsupported node anywhere is
  refused, and the refusal names that node's path.
* `commit_empty`: an untouched mount commits to the lower tree unchanged.
* `lookup_merged`: the merged directory, name by name: the upper entry
  decides, and a name the upper directory lacks shows the lower entry.
* `whiteout_absent`: a whiteout's name is absent from the result. The result
  is a `Node`, which has no form for a whiteout, an opaque marker, or an
  attribute, so none can be published.
* `surface_lawful`: the writable mount is a lawful surface.
-/

namespace Terrane.Overlay

open Surface (lookup insert erase lookup_insert_self lookup_insert_ne insert_insert lookup_erase_self
  lookup_erase_ne)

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

/-- A node of the upper directory, as `lstat` and `getxattr` report it. -/
inductive Upper where
  /-- A regular file: its permission bits, its size, and the reference its
  bytes are stored under. -/
  | file (mode : Nat) (size : Nat) (content : ContentRef)
  /-- A symbolic link. -/
  | symlink (target : Bytes)
  /-- A directory. `replaces` is whether it carries `trusted.overlay.opaque`
  with value `y`. -/
  | dir (replaces : Bool) (entries : List (Bytes × Upper))
  /-- Anything else. -/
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
  | some node => insert name node entries
  | none => erase name entries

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
  | .special _ => none

/-- A directory's entries with an upper directory's entries merged over
them, one upper entry at a time. -/
def mergedEntries (current : List (Bytes × Node)) : Layer → List (Bytes × Node)
  | [] => current
  | (name, node) :: rest => mergedEntries (place name (present (lookup name current) node) current) rest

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
  | [], name, change, entries => place name (change.result (lookup name entries)) entries
  | step :: rest, name, change, entries =>
    match lookup step entries with
    | some (.dir below) => insert step (.dir (alter rest name change below)) entries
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

/-- Applying one list of edits after another. -/
theorem applyAll_append (first second : List Edit) (entries : List (Bytes × Node)) :
    applyAll (first ++ second) entries = applyAll second (applyAll first entries) := by
  simp [applyAll, List.foldl_append]

/-- Edits moved under a directory's name act on that directory's entries and
on nothing else. -/
theorem applyAll_under (name : Bytes) (inner : List Edit) (below current : List (Bytes × Node)) :
    applyAll (inner.map (Edit.under name)) (insert name (.dir below) current) =
      insert name (.dir (applyAll inner below)) current := by
  induction inner generalizing below with
  | nil => rfl
  | cons edit rest ih =>
    simp only [List.map_cons, applyAll, List.foldl_cons]
    have one : (Edit.under name edit).apply (insert name (.dir below) current) =
        insert name (.dir (edit.apply below)) current := by
      simp only [Edit.apply, Edit.under, alter, lookup_insert_self, insert_insert]
    rw [one]
    exact ih (edit.apply below)

mutual

/-- The edits of one upper node do to a directory exactly what overlayfs
presents for that node. -/
theorem applyAll_editsOf : ∀ (node : Upper) (name : Bytes) (current : List (Bytes × Node)),
    applyAll (editsOf name node) current = place name (present (lookup name current) node) current
  | .file _ _ _, _, _ => by simp [editsOf, applyAll, Edit.apply, alter, present, Change.result]
  | .symlink _, _, _ => by simp [editsOf, applyAll, Edit.apply, alter, present, Change.result]
  | .special _, _, _ => by simp [editsOf, applyAll, Edit.apply, alter, present, Change.result]
  | .dir true _, _, _ => by simp [editsOf, applyAll, Edit.apply, alter, present, Change.result]
  | .dir false entries, name, current => by
    have made : applyAll [⟨[], name, .mkdir⟩] current =
        insert name (.dir (entriesOf (lookup name current))) current := by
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
    lookup name (place name slot entries) = slot := by
  cases slot with
  | none => exact lookup_erase_self name entries
  | some node => exact lookup_insert_self name node entries

/-- Placing a slot does not change what any other name finds. -/
theorem lookup_place_ne {name other : Bytes} (differ : other ≠ name) (slot : Option Node)
    (entries : List (Bytes × Node)) : lookup other (place name slot entries) = lookup other entries := by
  cases slot with
  | none => exact lookup_erase_ne differ entries
  | some node => exact lookup_insert_ne differ node entries

/-- The merged directory, name by name. A name the upper directory lacks
shows the lower entry. A name it has shows what `present` gives for the
upper node over the lower entry: nothing for a whiteout, the node itself for
a file or link, a merged or replacing directory for a directory. An upper
directory read from a filesystem never repeats a name. -/
theorem lookup_merged (name : Bytes) (upper : Layer) (lower : List (Bytes × Node))
    (distinct : (upper.map (·.1)).Nodup) :
    lookup name (mergedEntries lower upper) =
      match find name upper with
      | none => lookup name lower
      | some node => present (lookup name lower) node := by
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
    lookup name (mergedEntries lower upper) = none := by
  rw [lookup_merged name upper lower distinct, whiteout]
  rfl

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
