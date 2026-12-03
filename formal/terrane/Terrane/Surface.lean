import Terrane.Base
import Terrane.Relation

/-!
# Surfaces and views

A *view* is what a client is shown: one tree, optionally narrowed to a
subdirectory. A *surface* exposes a view through a foreign interface (a
mounted filesystem, a binary cache, a registry). A surface is two pure
functions and a predicate:

* `project` turns a tree into what a reader of the foreign interface sees;
* `apply` turns one foreign write into a new tree, or refuses it;
* `WellFormed` says which trees the surface can present at all.

A surface is correct when it is `Lawful`: a write keeps the tree well formed,
and what a reader sees after a write is what the foreign interface's own
rules (`step`) say follows from what the reader saw before. A surface never
keeps state of its own, so everything it shows can be recomputed from the
tree, and everything it accepts becomes an ordinary commit.

## Confinement

A view narrowed to a subdirectory reaches nothing outside it. Reads go
through `resolve`, the only path resolver a surface may use. It starts at the
view's root, treats `..` at the root as the root, interprets a symbolic
link's target as a path inside the view (an absolute target starts again at
the view's root, not the tree's), and follows at most `maxLinks` links.
Writes replace the view's root with `View.replace`, which changes nothing
outside the subdirectory.

## Modes

A reader is *pinned* to one commit or *following* a ref. A following reader
moves only to a ref record with a higher sequence number than the one it
shows, so a stale answer from a cache or a slow tier never moves it
backwards. A writer publishes its working tree either on an explicit commit
(*manual*) or also on every `fsync` (*on fsync*); nothing else publishes.

## Tree helpers

`lookup`, `insert`, `erase`, `nodeAt`, and `graft` are the few tree
operations this area needs. They are defined on any entry list, canonical or
not, and the theorems about them assume no order.

## Theorems

* `run_simulates`, `run_preserves`: a lawful surface stays lawful over any
  sequence of writes.
* `resolve_inside`, `resolve_confined`: every node a resolution reaches lies
  in the view's subdirectory, whatever `..` components and links it meets.
* `resolve_outside_irrelevant`: a resolution's answer does not depend on
  anything outside the subdirectory.
* `replace_root`, `replace_confined`: a write through a view changes the
  subdirectory and nothing beside it.
* `pinned_fixed`, `reader_monotone`, `reader_shows_published`: a pinned
  reader never moves; a following reader's sequence number never decreases,
  and it always shows exactly one published commit.
* `write_unpublished`, `publish_whole`, `manual_ignores_fsync`: a writer's
  changes are invisible until its mode's trigger, which publishes all of
  them at once.
-/

namespace Terrane.Surface

/-! ## Tree helpers -/

/-- The entry with a given name in a directory's entry list. -/
def lookup (name : Bytes) : List (Bytes × Node) → Option Node
  | [] => none
  | (key, node) :: rest => if name = key then some node else lookup name rest

/-- Sets the entry with a given name, replacing one that exists and otherwise
inserting before the first greater name, so an ascending list stays
ascending. -/
def insert (name : Bytes) (node : Node) : List (Bytes × Node) → List (Bytes × Node)
  | [] => [(name, node)]
  | (key, old) :: rest =>
    if name = key then (name, node) :: rest
    else if name < key then (name, node) :: (key, old) :: rest
    else (key, old) :: insert name node rest

/-- Removes the entry with a given name. -/
def erase (name : Bytes) (entries : List (Bytes × Node)) : List (Bytes × Node) :=
  entries.filter fun entry => entry.1 ≠ name

/-- The node at a path below a node. Only a directory has anything below it;
symbolic links are not followed. -/
def nodeAt : Path → Node → Option Node
  | [], node => some node
  | name :: rest, .dir entries =>
    match lookup name entries with
    | some child => nodeAt rest child
    | none => none
  | _ :: _, _ => none

/-- Replaces the node at a path. A path that does not exist leaves the tree
unchanged. -/
def graft : Path → Node → Node → Node
  | [], new, _ => new
  | name :: rest, new, .dir entries =>
    match lookup name entries with
    | some child => .dir (insert name (graft rest new child) entries)
    | none => .dir entries
  | _ :: _, _, tree => tree

/-- A lookup finds what was just inserted under the same name. -/
theorem lookup_insert_self (name : Bytes) (node : Node) (entries : List (Bytes × Node)) :
    lookup name (insert name node entries) = some node := by
  induction entries with
  | nil => simp [insert, lookup]
  | cons head rest ih =>
    obtain ⟨key, old⟩ := head
    by_cases same : name = key
    · simp [insert, lookup, same]
    · by_cases less : name < key <;> simp [insert, lookup, same, less, ih]

/-- An insertion does not change what any other name finds. -/
theorem lookup_insert_ne {name other : Bytes} (differ : other ≠ name) (node : Node)
    (entries : List (Bytes × Node)) : lookup other (insert name node entries) = lookup other entries := by
  induction entries with
  | nil => simp [insert, lookup, differ]
  | cons head rest ih =>
    obtain ⟨key, old⟩ := head
    by_cases same : name = key
    · subst same
      simp [insert, lookup, differ]
    · by_cases less : name < key <;> simp [insert, lookup, same, less, ih, differ]

/-- An insertion replaces an earlier insertion under the same name. -/
theorem insert_insert (name : Bytes) (first second : Node) (entries : List (Bytes × Node)) :
    insert name second (insert name first entries) = insert name second entries := by
  induction entries with
  | nil => simp [insert]
  | cons head rest ih =>
    obtain ⟨key, old⟩ := head
    by_cases same : name = key
    · simp [insert, same]
    · by_cases less : name < key <;> simp [insert, same, less, ih]

/-- Removal, one entry at a time. -/
theorem erase_cons (name key : Bytes) (old : Node) (rest : List (Bytes × Node)) :
    erase name ((key, old) :: rest) = if key = name then erase name rest else (key, old) :: erase name rest := by
  by_cases same : key = name <;> simp [erase, List.filter, same]

/-- A removed name finds nothing. -/
theorem lookup_erase_self (name : Bytes) (entries : List (Bytes × Node)) :
    lookup name (erase name entries) = none := by
  induction entries with
  | nil => rfl
  | cons head rest ih =>
    obtain ⟨key, old⟩ := head
    rw [erase_cons]
    split
    · exact ih
    · next differ =>
      have skip : ¬name = key := fun h => differ h.symm
      simp only [lookup, skip, ite_false]
      exact ih

/-- A removal does not change what any other name finds. -/
theorem lookup_erase_ne {name other : Bytes} (differ : other ≠ name) (entries : List (Bytes × Node)) :
    lookup other (erase name entries) = lookup other entries := by
  induction entries with
  | nil => rfl
  | cons head rest ih =>
    obtain ⟨key, old⟩ := head
    rw [erase_cons]
    split
    · next same =>
      have skip : ¬other = key := fun h => differ (h.trans same)
      simp only [lookup, skip, ite_false]
      exact ih
    · simp only [lookup, ih]

/-- Walking a joined path is walking its first part and then its second. -/
theorem nodeAt_append (first second : Path) (tree : Node) :
    nodeAt (first ++ second) tree = (nodeAt first tree).bind (nodeAt second) := by
  induction first generalizing tree with
  | nil => rfl
  | cons name rest ih =>
    cases tree with
    | dir entries =>
      simp only [List.cons_append, nodeAt]
      cases lookup name entries with
      | none => rfl
      | some child => exact ih child
    | file executable size content => rfl
    | symlink target => rfl

/-- After a graft at an existing path, that path holds the new node. -/
theorem graft_at {path : Path} {tree old : Node} (new : Node) (found : nodeAt path tree = some old) :
    nodeAt path (graft path new tree) = some new := by
  induction path generalizing tree with
  | nil => rfl
  | cons name rest ih =>
    cases tree with
    | dir entries =>
      simp only [nodeAt] at found
      simp only [graft]
      cases child : lookup name entries with
      | none => simp [child] at found
      | some below =>
        simp only [child] at found
        simp only [nodeAt, lookup_insert_self]
        exact ih found
    | file executable size content => simp [nodeAt] at found
    | symlink target => simp [nodeAt] at found

/-- A graft changes nothing at a path that is neither inside the grafted
path nor on the way to it. -/
theorem graft_elsewhere {path other : Path} (new tree : Node) (outside : ¬path <+: other)
    (notAbove : ¬other <+: path) : nodeAt other (graft path new tree) = nodeAt other tree := by
  induction path generalizing other tree with
  | nil => exact absurd List.nil_prefix outside
  | cons name rest ih =>
    cases other with
    | nil => exact absurd List.nil_prefix notAbove
    | cons step more =>
      cases tree with
      | dir entries =>
        simp only [graft]
        cases child : lookup name entries with
        | none => rfl
        | some below =>
          by_cases same : step = name
          · subst same
            simp only [nodeAt, lookup_insert_self, child]
            exact ih below (fun h => outside (List.cons_prefix_cons.mpr ⟨rfl, h⟩))
              (fun h => notAbove (List.cons_prefix_cons.mpr ⟨rfl, h⟩))
          · simp only [nodeAt, lookup_insert_ne same]
      | file executable size content => rfl
      | symlink target => rfl

/-! ## Views -/

/-- What a client is shown: a tree, narrowed to the directory at `subdir`.
The empty path shows the whole tree. -/
structure View where
  /-- The tree of the commit the view shows. -/
  tree : Node
  /-- The directory the view is narrowed to, from the tree's root. -/
  subdir : Path

/-- The directory a view shows, or nothing when `subdir` does not name a
directory. A surface refuses to open such a view. -/
def View.root (view : View) : Option Node :=
  match nodeAt view.subdir view.tree with
  | some (.dir entries) => some (.dir entries)
  | _ => none

/-- The view after a write replaced its directory with `root`. -/
def View.replace (view : View) (root : Node) : View :=
  { view with tree := graft view.subdir root view.tree }

/-- After a write, the view shows the directory that was written. -/
theorem replace_root {view : View} {old : Node} (root : Node) (opened : view.root = some old) :
    nodeAt view.subdir (view.replace root).tree = some root := by
  unfold View.root at opened
  split at opened
  · next entries found => exact graft_at root found
  · simp at opened

/-- A write through a view changes nothing beside the view's directory. -/
theorem replace_confined (view : View) (root : Node) {other : Path} (outside : ¬view.subdir <+: other)
    (notAbove : ¬other <+: view.subdir) :
    nodeAt other (view.replace root).tree = nodeAt other view.tree :=
  graft_elsewhere root view.tree outside notAbove

/-! ## The surface abstraction -/

/-- A surface: how one tree appears through a foreign interface, and what a
write through that interface does to the tree. `Foreign` is what a reader of
the interface sees, `Op` is one write, and `Error` is a refusal. -/
structure _root_.Terrane.Surface (Foreign Op Error : Type) where
  /-- What a reader sees of a tree. -/
  project : Node → Foreign
  /-- The tree after a write, or the refusal. A refused write changes
  nothing. -/
  apply : Op → Node → Except Error Node
  /-- The trees the surface can present. -/
  WellFormed : Node → Prop
  /-- The foreign interface's own rule: what a reader sees after a write,
  given what it saw before. This is the interface's documented behaviour and
  mentions no tree. -/
  step : Op → Foreign → Except Error Foreign

variable {Foreign Op Error : Type}

/-- The laws of a surface. -/
structure Lawful (surface : Surface Foreign Op Error) : Prop where
  /-- An accepted write leaves a tree the surface can present. -/
  preserves : ∀ op tree tree', surface.WellFormed tree → surface.apply op tree = .ok tree' →
    surface.WellFormed tree'
  /-- A write is accepted exactly when the foreign interface accepts it, and
  the new tree projects to what the interface says the reader now sees. -/
  simulates : ∀ op tree, surface.WellFormed tree →
    (surface.apply op tree).map surface.project = surface.step op (surface.project tree)

/-- A sequence of writes, stopping at the first refusal. -/
def run (surface : Surface Foreign Op Error) : List Op → Node → Except Error Node
  | [], tree => .ok tree
  | op :: ops, tree =>
    match surface.apply op tree with
    | .ok next => run surface ops next
    | .error refusal => .error refusal

/-- The same sequence of writes by the foreign interface's own rules. -/
def stepAll (surface : Surface Foreign Op Error) : List Op → Foreign → Except Error Foreign
  | [], seen => .ok seen
  | op :: ops, seen =>
    match surface.step op seen with
    | .ok next => stepAll surface ops next
    | .error refusal => .error refusal

/-- Every accepted sequence of writes leaves a tree the surface can
present. -/
theorem run_preserves {surface : Surface Foreign Op Error} (lawful : Lawful surface) (ops : List Op)
    {tree tree' : Node} (wellFormed : surface.WellFormed tree) (ran : run surface ops tree = .ok tree') :
    surface.WellFormed tree' := by
  induction ops generalizing tree with
  | nil =>
    simp only [run, Except.ok.injEq] at ran
    exact ran ▸ wellFormed
  | cons op ops ih =>
    simp only [run] at ran
    split at ran
    · next next applied => exact ih (lawful.preserves op tree next wellFormed applied) ran
    · simp at ran

/-- Over any sequence of writes, a reader of a lawful surface sees exactly
what the foreign interface's rules produce: the same refusal at the same
write, or the same final state. -/
theorem run_simulates {surface : Surface Foreign Op Error} (lawful : Lawful surface) (ops : List Op)
    {tree : Node} (wellFormed : surface.WellFormed tree) :
    (run surface ops tree).map surface.project = stepAll surface ops (surface.project tree) := by
  induction ops generalizing tree with
  | nil => rfl
  | cons op ops ih =>
    have one := lawful.simulates op tree wellFormed
    simp only [run, stepAll]
    cases applied : surface.apply op tree with
    | error refusal =>
      rw [applied] at one
      rw [← one]
      rfl
    | ok next =>
      rw [applied] at one
      rw [← one]
      exact ih (lawful.preserves op tree next wellFormed applied)

/-! ## Path resolution -/

/-- Why a path does not resolve. -/
inductive ResolveError where
  /-- A component names nothing. -/
  | notFound
  /-- A component that is not the last names a file. -/
  | notDirectory
  /-- More than `maxLinks` symbolic links were met. -/
  | tooManyLinks
  deriving DecidableEq, Repr

/-- The number of symbolic links one resolution follows before it fails. -/
def maxLinks : Nat := 40

/-- The component `.`, which names the directory it is read in. -/
def dot : Bytes := [0x2E]

/-- The component `..`, which names the parent directory. -/
def dotDot : Bytes := [0x2E, 0x2E]

/-- Splits path text at `/` into its non-empty components. `current` holds
the bytes of the component being read, newest first. -/
def componentsFrom (current : Bytes) : Bytes → List Bytes
  | [] => if current = [] then [] else [current.reverse]
  | byte :: rest =>
    if byte = 0x2F then
      if current = [] then componentsFrom [] rest else current.reverse :: componentsFrom [] rest
    else componentsFrom (byte :: current) rest

/-- The components of path text: the runs of bytes between `/` separators.
Repeated and trailing separators add nothing. -/
def components (text : Bytes) : List Bytes :=
  componentsFrom [] text

/-- Whether path text is absolute: it starts with `/`. -/
def absolute (text : Bytes) : Bool :=
  text.head? = some 0x2F

/-- Resolves components against a view's root directory `root`.

`here` is the directory reached so far, as names from `root`; `links` is how
many more symbolic links may be followed. `.` stays, `..` goes to the parent
and stays at `root` when already there. A name is looked up in `here`. A
directory is entered. A file must be the last component. A symbolic link is
followed wherever it stands, the last component included: its target's
components are resolved in place of it, from `root` when the target is
absolute and from `here` otherwise.

The answer is the place reached, as names from `root`, and the node there.
Every lookup is made in `root`, so no input reaches a node outside it. -/
def resolve (root : Node) : Nat → Path → List Bytes → Except ResolveError (Path × Node)
  | _, here, [] =>
    match nodeAt here root with
    | some node => .ok (here, node)
    | none => .error .notFound
  | links, here, component :: rest =>
    if component = dot then resolve root links here rest
    else if component = dotDot then resolve root links here.dropLast rest
    else
      match nodeAt (here ++ [component]) root with
      | none => .error .notFound
      | some (.dir _) => resolve root links (here ++ [component]) rest
      | some (.file executable size content) =>
        if rest = [] then .ok (here ++ [component], .file executable size content)
        else .error .notDirectory
      | some (.symlink target) =>
        if links = 0 then .error .tooManyLinks
        else
          resolve root (links - 1) (if absolute target then [] else here) (components target ++ rest)
termination_by links _ todo => (links, todo.length)

/-- Whatever a resolution answers is a node of the root it was given, at the
place it reports. -/
theorem resolve_inside (root : Node) (links : Nat) (here : Path) (todo : List Bytes) {place : Path}
    {node : Node} (resolved : resolve root links here todo = .ok (place, node)) :
    nodeAt place root = some node := by
  fun_induction resolve root links here todo <;> simp_all

/-- Resolves path text through a view. The answer is the place reached, as
names from the tree's root, and the node there. A view whose subdirectory is
not a directory resolves nothing. -/
def View.resolve (view : View) (path : Bytes) : Except ResolveError (Path × Node) :=
  match view.root with
  | none => .error .notFound
  | some root =>
    match Surface.resolve root maxLinks [] (components path) with
    | .ok (place, node) => .ok (view.subdir ++ place, node)
    | .error problem => .error problem

/-- Subtree confinement. Whatever path text a client supplies, and whatever
symbolic links the tree holds, the node a view resolves lies inside the
view's subdirectory and is the node of the tree at the place reported. -/
theorem resolve_confined {view : View} {path : Bytes} {place : Path} {node : Node}
    (resolved : view.resolve path = .ok (place, node)) :
    view.subdir <+: place ∧ nodeAt place view.tree = some node := by
  unfold View.resolve at resolved
  split at resolved
  · simp at resolved
  · next root opened =>
    split at resolved
    · next inner found walked =>
      simp only [Except.ok.injEq, Prod.mk.injEq] at resolved
      have inside := resolve_inside root maxLinks [] (components path) walked
      have atRoot : nodeAt view.subdir view.tree = some root := by
        unfold View.root at opened
        split at opened
        · next entries isDir => rw [isDir, ← Option.some.inj opened]
        · simp at opened
      refine ⟨resolved.1 ▸ List.prefix_append _ _, ?_⟩
      rw [← resolved.1, ← resolved.2, nodeAt_append, atRoot]
      exact inside
    · simp at resolved

/-- Two trees that hold the same directory at a view's subdirectory resolve
every path alike through it, up to the node reached: nothing outside the
subdirectory influences a resolution. -/
theorem resolve_outside_irrelevant (first second : Node) (subdir : Path) (path : Bytes)
    (same : nodeAt subdir first = nodeAt subdir second) :
    (View.mk first subdir).resolve path = (View.mk second subdir).resolve path := by
  simp only [View.resolve, View.root, same]

/-! ## Reader modes -/

/-- How a reader chooses the commit it shows. -/
inductive ReaderMode where
  /-- One commit, for the life of the reader. -/
  | pinned
  /-- The head of a ref, as it advances. -/
  | following
  deriving DecidableEq, Repr

/-- A reader: its mode, and the commit it shows with the sequence number of
the ref record that named it. `Commit` is whatever identifies a commit. -/
structure Reader (Commit : Type) where
  /-- The reader's mode. It never changes. -/
  mode : ReaderMode
  /-- The sequence number of the ref record the shown commit came from. -/
  seq : Nat
  /-- The commit whose tree the reader shows. -/
  commit : Commit

variable {Commit : Type}

/-- A reader learns of a ref record: its sequence number and its commit, or
no commit when the record marks the ref deleted. A following reader moves to
the record's commit when the record is newer than the one it shows. In every
other case, a pinned reader, an old record, or a deleted ref, the reader
keeps showing what it shows. -/
def Reader.observe (reader : Reader Commit) (seq : Nat) (head : Option Commit) : Reader Commit :=
  match reader.mode, head with
  | .following, some commit => if reader.seq < seq then { reader with seq := seq, commit := commit } else reader
  | _, _ => reader

/-- One step of a reader: it observes some record. `published seq commit`
says the ref held `commit` at sequence number `seq`; a reader only ever
observes records the ref really held, in any order and any number of
times. -/
def ReaderStep (published : Nat → Commit → Prop) (before after : Reader Commit) : Prop :=
  ∃ seq head, (∀ commit, head = some commit → published seq commit) ∧ after = before.observe seq head

/-- A pinned reader shows the same commit forever. -/
theorem pinned_fixed {published : Nat → Commit → Prop} {start finish : Reader Commit}
    (pinned : start.mode = .pinned) (reach : Star (ReaderStep published) start finish) :
    finish = start := by
  induction reach with
  | refl => rfl
  | tail _ step ih =>
    obtain ⟨seq, head, _, moved⟩ := step
    rw [moved, ih]
    simp [Reader.observe, pinned]

/-- A reader never moves backwards: its sequence number never decreases, and
while the number is unchanged so is the commit. -/
theorem reader_monotone {published : Nat → Commit → Prop} {start finish : Reader Commit}
    (reach : Star (ReaderStep published) start finish) :
    start.seq ≤ finish.seq ∧ (finish.seq = start.seq → finish.commit = start.commit) := by
  induction reach with
  | refl => exact ⟨Nat.le_refl _, fun _ => rfl⟩
  | tail _ step ih =>
    obtain ⟨seq, head, _, moved⟩ := step
    subst moved
    unfold Reader.observe
    split
    · split
      · exact ⟨by simp only; omega, fun same => by simp only at same; omega⟩
      · exact ih
    · exact ih

/-- A reader that starts on a published commit shows a published commit at
every moment: one commit's tree, whole, and never a mixture of two. -/
theorem reader_shows_published {published : Nat → Commit → Prop} {start finish : Reader Commit}
    (reach : Star (ReaderStep published) start finish) (initial : published start.seq start.commit) :
    published finish.seq finish.commit := by
  refine Star.invariant (inv := fun reader => published reader.seq reader.commit) ?_ reach initial
  intro before after holds step
  obtain ⟨seq, head, real, moved⟩ := step
  subst moved
  unfold Reader.observe
  split
  · next commit _ =>
    split
    · exact real commit rfl
    · exact holds
  · exact holds

/-! ## Writer modes -/

/-- When a writer publishes. -/
inductive WriterMode where
  /-- Only on an explicit commit. -/
  | manual
  /-- On an explicit commit and on every `fsync` of a file or directory in
  the view. -/
  | onFsync
  deriving DecidableEq, Repr

/-- What happens to a writer. -/
inductive WriterEvent (Op : Type) where
  /-- A write through the foreign interface. -/
  | write (op : Op)
  /-- An `fsync` through the foreign interface. -/
  | fsync
  /-- An explicit commit. -/
  | commit

/-- Whether an event publishes in a mode. -/
def publishes {Op : Type} : WriterMode → WriterEvent Op → Bool
  | _, .commit => true
  | .onFsync, .fsync => true
  | _, _ => false

/-- A writer: the tree its last commit published, and the tree its own
processes see. -/
structure Writer where
  /-- The tree of the last commit; what readers of the ref see. -/
  committed : Node
  /-- The tree with every write so far applied. -/
  working : Node

/-- One event. A write changes the working tree only. A publishing event
makes the working tree the committed one, with one compare-and-swap of the
ref. Any other event changes nothing. `change` is the surface's write. -/
def Writer.step {Op : Type} (change : Op → Node → Node) (mode : WriterMode) (writer : Writer)
    (event : WriterEvent Op) : Writer :=
  match event with
  | .write op => { writer with working := change op writer.working }
  | _ => if publishes mode event then { writer with committed := writer.working } else writer

/-- A write is not visible to readers. -/
theorem write_unpublished {Op : Type} (change : Op → Node → Node) (mode : WriterMode) (writer : Writer)
    (op : Op) : (writer.step change mode (.write op)).committed = writer.committed :=
  rfl

/-- A publishing event publishes every write so far, and leaves the writer's
own tree as it was. -/
theorem publish_whole {Op : Type} (change : Op → Node → Node) (mode : WriterMode) (writer : Writer)
    {event : WriterEvent Op} (triggers : publishes mode event = true) :
    (writer.step change mode event).committed = writer.working ∧
      (writer.step change mode event).working = writer.working := by
  cases event with
  | write op => cases mode <;> simp [publishes] at triggers
  | fsync => simp [Writer.step, triggers]
  | commit => simp [Writer.step, triggers]

/-- In manual mode an `fsync` publishes nothing. -/
theorem manual_ignores_fsync {Op : Type} (change : Op → Node → Node) (writer : Writer) :
    writer.step change .manual (.fsync : WriterEvent Op) = writer :=
  rfl

end Terrane.Surface
