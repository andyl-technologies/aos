import Terrane.Tree

/-!
# Checkout and import

`terrane checkout` writes a tree into a directory, and `terrane commit`
reads a directory back into a tree. This module fixes both directions and
proves they are inverse.

## Checkout

`materialize` is the directory a tree becomes: a regular file of mode 0644,
or 0755 when executable (an editable working copy); a symbolic link with the
tree's target bytes; a directory. `checkout` is the ordered list of filesystem
operations that builds it (`Op`): the creation of every node of
`materialize tree`, parents before children, entries in name order.

What an implementer must do:

* Check the target first. Checkout writes only into a directory that does
  not exist (it is created) or that exists and is empty. Anything else is
  refused before the first operation: a directory with an entry, a file, a
  symbolic link, even one that points to an empty directory.
* Perform each operation relative to the directory created by the
  operation of its parent path, by descriptor (`mkdirat`, `openat`,
  `symlinkat`), and create exclusively (`O_CREAT|O_EXCL|O_NOFOLLOW` for a
  file). An operation's path is a list of entry names; each is one path
  component (`checkout_beneath`), and each parent is a directory this
  checkout made (`checkout_parents_first`). So no operation leaves the
  target, and no symbolic link is ever followed: links are created, and
  nothing is opened through one.
* Create directories with mode 0755 and set a file's mode after its bytes
  are written. A symbolic link's target is written as given and not
  interpreted.
* Stop at the first failed operation. An exclusive create that finds its
  name taken means something else is writing the directory.

## Import

`ingest` reads what `lstat` and `readlink` show (`Found`) into a tree. A
regular file is executable exactly when its owner-execute bit is set; every
other mode bit, the owner, and the times are dropped. A symbolic link keeps
its target bytes. Anything that is not a regular file, a directory, or a
symbolic link (a device, a socket, a FIFO) is refused, and so is an entry
whose name is not a valid entry name; the refusal is the path of the first
such entry. `readdir` order does not matter: entries are inserted by name.

Theorems:

* `ingest_materialize`, `ingestRoot_materialize`: importing a checked-out tree
  gives the tree back.
* `ingest_canonical`, `ingestRoot_canonical`: every imported tree is canonical
  (and `ingestRoot` always yields a directory).
* `ingest_other`, `ingestRoot_not_dir`: a node of another kind is refused with
  its own path, and a non-directory import root is refused at `[]`.
* `executableBit_fileMode`: the mode checkout writes reads back as the
  executable bit.
* `checkout_beneath`: every operation's path holds only valid entry names.
* `checkout_parents_first`: every operation's parent directory is the
  target or was made by an earlier operation of the same checkout.
* `checkout_occupied`: a target that is not absent or empty is refused.
-/

namespace Terrane.Checkout

open Terrane.Tree

/-! ## The directory a tree becomes -/

/-- A node of a real directory, as `lstat` shows it. -/
inductive Found where
  /-- A regular file: its permission bits, its length, and the reference of
  its bytes. -/
  | file (mode : Nat) (size : Nat) (content : ContentRef)
  /-- A symbolic link and its target. -/
  | symlink (target : Bytes)
  /-- A directory and its entries, in any order. -/
  | dir (entries : List (Bytes × Found))
  /-- Anything else: a device, a socket, a FIFO. -/
  | other

/-- The mode of a checked-out file: `0644` for a regular file, `0755` when
executable, so the working copy is editable by its owner. -/
def fileMode (executable : Bool) : Nat :=
  if executable then 0o755 else 0o644

/-- The mode of a checked-out directory. -/
def dirMode : Nat := 0o755

/-- Whether a mode has the owner-execute bit, 0100. -/
def executableBit (mode : Nat) : Bool :=
  mode / 0o100 % 2 = 1

/-- The mode checkout writes reads back as the executable bit. -/
theorem executableBit_fileMode (executable : Bool) :
    executableBit (fileMode executable) = executable := by
  cases executable <;> decide

mutual

/-- The directory node a tree node becomes. -/
def materialize : Node → Found
  | .file executable size content => .file (fileMode executable) size content
  | .symlink target => .symlink target
  | .dir entries => .dir (materializeEntries entries)

/-- The entries a directory's entries become. -/
def materializeEntries : Entries → List (Bytes × Found)
  | [] => []
  | (name, node) :: rest => (name, materialize node) :: materializeEntries rest

end

/-! ## Operations -/

/-- One filesystem operation of a checkout. A path is entry names from the
target directory down; the empty path is the target itself. -/
inductive Op where
  /-- Create a directory, mode 0755. Fails if the name exists. -/
  | mkdir (path : Path)
  /-- Create a regular file exclusively, write the bytes its reference
  names, and set its mode. -/
  | write (path : Path) (mode : Nat) (size : Nat) (content : ContentRef)
  /-- Create a symbolic link with this target. -/
  | symlink (path : Path) (target : Bytes)
  deriving DecidableEq, Repr

/-- The path an operation creates. -/
def Op.path : Op → Path
  | .mkdir path => path
  | .write path _ _ _ => path
  | .symlink path _ => path

/-- Whether an operation creates a directory. -/
def Op.isMkdir : Op → Bool
  | .mkdir _ => true
  | _ => false

mutual

/-- The operations that create a node at `base` and everything beneath it:
the node first, then its entries in order. -/
def creation (base : Path) : Found → List Op
  | .file mode size content => [.write base mode size content]
  | .symlink target => [.symlink base target]
  | .dir entries => .mkdir base :: creationEntries base entries
  | .other => []

/-- The operations that create the entries of the directory at `base`. -/
def creationEntries (base : Path) : List (Bytes × Found) → List Op
  | [] => []
  | (name, found) :: rest => creation (base ++ [name]) found ++ creationEntries base rest

end

/-- What is at the target path before a checkout, by `lstat`. -/
inductive Target where
  /-- Nothing. -/
  | absent
  /-- A directory with no entry. -/
  | empty
  /-- Anything else: a directory with an entry, a file, a symbolic link. -/
  | occupied
  deriving DecidableEq, Repr

/-- Why a checkout does nothing. -/
inductive Refusal where
  /-- The target exists and is not an empty directory. -/
  | targetNotEmpty
  /-- The view is a file or a symbolic link, not a directory. -/
  | notDirectory
  deriving DecidableEq, Repr

/-- The operations of a checkout, in order. An absent target is created; an
empty one is filled. -/
def checkout (target : Target) (tree : Node) : Except Refusal (List Op) :=
  match target, tree with
  | .occupied, _ => .error .targetNotEmpty
  | .absent, .dir entries => .ok (creation [] (materialize (.dir entries)))
  | .empty, .dir entries => .ok (creationEntries [] (materializeEntries entries))
  | _, _ => .error .notDirectory

/-- A target that exists and is not an empty directory is refused, whatever
the tree. Nothing in it is read, changed, or removed. -/
theorem checkout_occupied (tree : Node) : checkout .occupied tree = .error .targetNotEmpty := by
  cases tree <;> rfl

/-! ## Paths stay beneath the target -/

/-- Every operation that creates a canonical tree at `base` has a path of
`base` followed by valid entry names. -/
theorem creation_beneath (tree : Node) : Canonical tree → ∀ (base : Path) (op : Op),
    op ∈ creation base (materialize tree) →
      ∃ below, op.path = base ++ below ∧ ∀ name ∈ below, validName name = true := by
  induction tree using Node.induct with
  | file executable size content =>
    intro _ base op mem
    simp only [materialize, creation, List.mem_singleton] at mem
    exact ⟨[], by simp [mem, Op.path], by simp⟩
  | symlink target =>
    intro _ base op mem
    simp only [materialize, creation, List.mem_singleton] at mem
    exact ⟨[], by simp [mem, Op.path], by simp⟩
  | dir entries ih =>
    intro canon base op mem
    simp only [materialize, creation, List.mem_cons] at mem
    rcases mem with rfl | inEntries
    · exact ⟨[], by simp [Op.path], by simp⟩
    · induction entries with
      | nil => simp [materializeEntries, creationEntries] at inEntries
      | cons head tail ihTail =>
        obtain ⟨name, node⟩ := head
        simp only [materializeEntries, creationEntries, List.mem_append] at inEntries
        rcases inEntries with first | later
        · have entry := canon.entry (n := name) (x := node) List.mem_cons_self
          obtain ⟨below, path, valid⟩ := ih name node List.mem_cons_self entry.2 _ op first
          refine ⟨name :: below, by simp [path], ?_⟩
          intro n inBelow
          rcases List.mem_cons.mp inBelow with rfl | deeper
          · exact entry.1
          · exact valid n deeper
        · have tailCanon : Canonical (.dir tail) :=
            .dir tail (List.pairwise_cons.mp canon.sorted).2
              (fun n x m => (canon.entry (List.mem_cons_of_mem _ m)).1)
              (fun n x m => (canon.entry (List.mem_cons_of_mem _ m)).2)
          exact ihTail (fun n x m => ih n x (List.mem_cons_of_mem _ m)) tailCanon later

/-- Every operation of a checkout has a path made of valid entry names: each
is one component, not `.` or `..`, and holds no `/`. No operation names
anything outside the target directory. -/
theorem checkout_beneath {target : Target} {tree : Node} {ops : List Op}
    (canon : Canonical tree) (h : checkout target tree = .ok ops) :
    ∀ op ∈ ops, ∀ name ∈ op.path, validName name = true := by
  have whole : ∀ op ∈ creation [] (materialize tree), ∀ name ∈ op.path, validName name = true := by
    intro op mem name inPath
    obtain ⟨below, path, valid⟩ := creation_beneath tree canon [] op mem
    exact valid name (by simpa [path] using inPath)
  intro op mem
  cases tree with
  | file executable size content => cases target <;> simp [checkout] at h
  | symlink link => cases target <;> simp [checkout] at h
  | dir entries =>
    cases target with
    | occupied => simp [checkout] at h
    | absent =>
      simp only [checkout, Except.ok.injEq] at h
      exact whole op (h ▸ mem)
    | empty =>
      simp only [checkout, Except.ok.injEq] at h
      refine whole op ?_
      simp only [materialize, creation, List.mem_cons]
      exact .inr (h ▸ mem)

/-! ## Parents first -/

/-- Whether every operation's parent directory is in `made` or was made by
an earlier operation of the list. An operation on the empty path creates
the target itself and has no parent to check. -/
def parentsFirst (made : List Path) : List Op → Bool
  | [] => true
  | op :: rest =>
    (op.path.isEmpty || decide (op.path.dropLast ∈ made)) &&
      parentsFirst (if op.isMkdir then op.path :: made else made) rest

mutual

/-- The operations that create a node keep parents first, whatever follows,
when the node's own parent is made. -/
theorem creation_parentsFirst (base : Path) (made : List Path) (rest : List Op)
    (parent : base = [] ∨ base.dropLast ∈ made)
    (after : ∀ more, made ⊆ more → parentsFirst more rest = true) :
    ∀ found : Found, parentsFirst made (creation base found ++ rest) = true
  | .file mode size content => by
    rcases parent with root | inside <;>
      simp_all [creation, parentsFirst, Op.path, Op.isMkdir, after made (List.Subset.refl _)]
  | .symlink target => by
    rcases parent with root | inside <;>
      simp_all [creation, parentsFirst, Op.path, Op.isMkdir, after made (List.Subset.refl _)]
  | .dir entries => by
    have inner := creationEntries_parentsFirst base (base :: made) rest List.mem_cons_self
      (fun more sub => after more fun path mem => sub (List.mem_cons_of_mem _ mem)) entries
    rcases parent with root | inside <;>
      simp_all [creation, parentsFirst, Op.path, Op.isMkdir]
  | .other => by simpa [creation] using after made (List.Subset.refl _)

/-- The operations that create a directory's entries keep parents first,
whatever follows, when the directory is made. -/
theorem creationEntries_parentsFirst (base : Path) (made : List Path) (rest : List Op)
    (parent : base ∈ made) (after : ∀ more, made ⊆ more → parentsFirst more rest = true) :
    ∀ entries : List (Bytes × Found),
      parentsFirst made (creationEntries base entries ++ rest) = true
  | [] => by simpa [creationEntries] using after made (List.Subset.refl _)
  | (name, found) :: tail => by
    simp only [creationEntries, List.append_assoc]
    exact creation_parentsFirst (base ++ [name]) made _ (.inr (by simpa using parent))
      (fun more sub => creationEntries_parentsFirst base more rest (sub parent)
        (fun most sub' => after most fun path mem => sub' (sub mem)) tail) found

end

/-- In a checkout every operation's parent directory is the target or a
directory an earlier operation of the same checkout made. Every component
above a created name is therefore a real directory, made by this run, and
never a symbolic link. -/
theorem checkout_parents_first {target : Target} {tree : Node} {ops : List Op}
    (h : checkout target tree = .ok ops) :
    parentsFirst (if target = .empty then [[]] else []) ops = true := by
  cases tree with
  | file executable size content => cases target <;> simp [checkout] at h
  | symlink link => cases target <;> simp [checkout] at h
  | dir entries =>
    cases target with
    | occupied => simp [checkout] at h
    | absent =>
      simp only [checkout, Except.ok.injEq] at h
      subst h
      simpa using creation_parentsFirst [] [] [] (.inl rfl) (fun _ _ => rfl)
        (materialize (.dir entries))
    | empty =>
      simp only [checkout, Except.ok.injEq] at h
      subst h
      simpa using creationEntries_parentsFirst [] [[]] [] List.mem_cons_self (fun _ _ => rfl)
        (materializeEntries entries)

/-! ## Import -/

mutual

/-- Reads a directory node at `base` into a tree node, or answers the path
of the first entry that cannot be stored. -/
def ingest (base : Path) : Found → Except Path Node
  | .file mode size content => .ok (.file (executableBit mode) size content)
  | .symlink target => .ok (.symlink target)
  | .dir entries =>
    match ingestEntries base entries with
    | .ok read => .ok (.dir read)
    | .error path => .error path
  | .other => .error base

/-- Reads the entries of the directory at `base`, in the order listed, into
a sorted entry list. -/
def ingestEntries (base : Path) : List (Bytes × Found) → Except Path Entries
  | [] => .ok []
  | (name, found) :: rest =>
    if !validName name then .error (base ++ [name])
    else
      match ingest (base ++ [name]) found, ingestEntries base rest with
      | .error path, _ => .error path
      | .ok _, .error path => .error path
      | .ok node, .ok read => .ok (Tree.insert name node read)

end

/-- A node that is not a regular file, a directory, or a symbolic link is
refused, and the refusal is its path. -/
theorem ingest_other (base : Path) : ingest base .other = .error base := by
  simp [ingest]

/-- Inserting a name below every name of a sorted list puts it in front. -/
theorem insert_front {name : Bytes} {node : Node} {tail : Entries}
    (sorted : Sorted ((name, node) :: tail)) :
    Tree.insert name node tail = (name, node) :: tail := by
  cases tail with
  | nil => rfl
  | cons head rest =>
    obtain ⟨next, other⟩ := head
    have below : name < next := (List.pairwise_cons.mp sorted).1 _ List.mem_cons_self
    simp [Tree.insert, below]

/-- Importing the directory a canonical tree was checked out to gives the
tree back: `commit (checkout t) = t`. Checkout loses nothing a tree holds,
and import adds nothing. -/
theorem ingest_materialize (tree : Node) : Canonical tree → ∀ base : Path,
    ingest base (materialize tree) = .ok tree := by
  induction tree using Node.induct with
  | file executable size content =>
    intro _ base
    simp [materialize, ingest, executableBit_fileMode]
  | symlink target =>
    intro _ base
    simp [materialize, ingest]
  | dir entries ih =>
    intro canon base
    have read : ingestEntries base (materializeEntries entries) = .ok entries := by
      induction entries with
      | nil => simp [materializeEntries, ingestEntries]
      | cons head tail ihTail =>
        obtain ⟨name, node⟩ := head
        have entry := canon.entry (n := name) (x := node) List.mem_cons_self
        have tailCanon : Canonical (.dir tail) :=
          .dir tail (List.pairwise_cons.mp canon.sorted).2
            (fun n x m => (canon.entry (List.mem_cons_of_mem _ m)).1)
            (fun n x m => (canon.entry (List.mem_cons_of_mem _ m)).2)
        have first := ih name node List.mem_cons_self entry.2 (base ++ [name])
        have later := ihTail (fun n x m => ih n x (List.mem_cons_of_mem _ m)) tailCanon
        simp [materializeEntries, ingestEntries, entry.1, first, later, insert_front canon.sorted]
    simp [materialize, ingest, read]

mutual

/-- Every tree an import produces is canonical. -/
theorem ingest_canonical (base : Path) : ∀ (found : Found) (tree : Node),
    ingest base found = .ok tree → Canonical tree
  | .file mode size content, tree, h => by
    simp only [ingest, Except.ok.injEq] at h
    exact h ▸ .file _ _ _
  | .symlink target, tree, h => by
    simp only [ingest, Except.ok.injEq] at h
    exact h ▸ .symlink _
  | .dir entries, tree, h => by
    simp only [ingest] at h
    split at h
    · next read ok =>
      simp only [Except.ok.injEq] at h
      exact h ▸ ingestEntries_canonical base entries read ok
    · simp at h
  | .other, tree, h => by simp [ingest] at h

/-- The entries an import reads form a canonical directory. -/
theorem ingestEntries_canonical (base : Path) : ∀ (entries : List (Bytes × Found))
    (read : Entries), ingestEntries base entries = .ok read → Canonical (.dir read)
  | [], read, h => by
    simp only [ingestEntries, Except.ok.injEq] at h
    exact h ▸ .dir [] List.Pairwise.nil (fun _ _ m => nomatch m) (fun _ _ m => nomatch m)
  | (name, found) :: rest, read, h => by
    simp only [ingestEntries] at h
    split at h
    · simp at h
    · next valid =>
      split at h
      · simp at h
      · simp at h
      · next node others first later =>
        simp only [Except.ok.injEq] at h
        exact h ▸ canonical_insert (ingestEntries_canonical base rest others later)
          (by simpa using valid) (ingest_canonical (base ++ [name]) found node first)

end

/-- Imports a checkout root directory into a tree, refusing any root that is
not a directory (a regular file, symbolic link, or other special file). -/
def ingestRoot : Found → Except Path Node
  | .dir entries => ingest [] (.dir entries)
  | _ => .error []

/-- Importing a non-directory root is refused at the empty path `[]`. -/
theorem ingestRoot_not_dir {found : Found} (notDir : ∀ entries, found ≠ .dir entries) :
    ingestRoot found = .error [] := by
  cases found with
  | dir entries => exact absurd rfl (notDir entries)
  | file _ _ _ | symlink _ | other => rfl

/-- Every tree `ingestRoot` produces is a canonical directory. -/
theorem ingestRoot_canonical {found : Found} {tree : Node}
    (h : ingestRoot found = .ok tree) : Canonical tree ∧ ∃ entries, tree = .dir entries := by
  cases found with
  | dir entries =>
    refine ⟨ingest_canonical [] (.dir entries) tree h, ?_⟩
    simp only [ingestRoot, ingest] at h
    split at h
    · next read _ =>
      simp only [Except.ok.injEq] at h
      exact ⟨read, h.symm⟩
    · simp at h
  | file _ _ _ | symlink _ | other => simp [ingestRoot] at h

/-- Importing a checked-out canonical directory tree gives the tree back. -/
theorem ingestRoot_materialize {entries : Entries} (canon : Canonical (.dir entries)) :
    ingestRoot (materialize (.dir entries)) = .ok (.dir entries) :=
  ingest_materialize (.dir entries) canon []

end Terrane.Checkout
