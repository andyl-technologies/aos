import Terrane.Tree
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

Trees are read with `Tree.lookup` and written with `Tree.put`; this module
adds no tree operation of its own.

## Theorems

* `run_simulates`, `run_preserves`: a lawful surface stays lawful over any
  sequence of writes.
* `resolve_inside`, `resolve_confined`: every node a resolution reaches lies
  in the view's subdirectory, whatever `..` components and links it meets.
* `resolve_outside_irrelevant`: a resolution's answer does not depend on
  anything outside the subdirectory.
* `replace_root`, `replace_confined`, `replace_canonical`: a write through a
  view changes the subdirectory and nothing beside it, and keeps the tree
  canonical.
* `pinned_fixed`, `reader_monotone`, `reader_shows_published`: a pinned
  reader never moves; a following reader's sequence number never decreases,
  and it always shows exactly one published commit.
* `write_unpublished`, `publish_whole`, `manual_ignores_fsync`: a writer's
  changes are invisible until its mode's trigger, which publishes all of
  them at once.
-/

namespace Terrane.Surface

/-! ## Paths in trees -/

/-- Walking a joined path is walking its first part and then its second. -/
theorem lookup_append (first second : Path) (tree : Node) :
    Tree.lookup tree (first ++ second) = (Tree.lookup tree first).bind fun node => Tree.lookup node second := by
  induction first generalizing tree with
  | nil => rfl
  | cons name rest ih =>
    simp only [List.cons_append, Tree.lookup]
    cases Tree.child tree name with
    | none => rfl
    | some next => exact ih next

/-- A `put` at a path that exists in a canonical tree is never refused. -/
theorem put_exists {tree old : Node} {path : Path} (new : Node) (canonical : Tree.Canonical tree)
    (found : Tree.lookup tree path = some old) : ∃ result, Tree.put tree path new = some result := by
  induction path generalizing tree with
  | nil => exact ⟨new, rfl⟩
  | cons name rest ih =>
    cases tree with
    | dir entries =>
      simp only [Tree.lookup, Tree.child] at found
      cases child : Tree.find name entries with
      | none => simp [child] at found
      | some next =>
        simp only [child] at found
        obtain ⟨below, stepped⟩ := ih (canonical.find child) found
        have valid := (canonical.entry (Tree.mem_of_find child)).1
        exact ⟨.dir (Tree.insert name below entries), by simp [Tree.put, valid, child, stepped]⟩
    | file executable size content => simp [Tree.lookup, Tree.child] at found
    | symlink target => simp [Tree.lookup, Tree.child] at found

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
  match Tree.lookup view.tree view.subdir with
  | some (.dir entries) => some (.dir entries)
  | _ => none

/-- The view after a write replaced its directory with `root`: one
`Tree.put` at the subdirectory. A refused `put` leaves the view as it was;
`replace_root` shows that an open view of a canonical tree is never
refused. -/
def View.replace (view : View) (root : Node) : View :=
  { view with tree := (Tree.put view.tree view.subdir root).getD view.tree }

/-- After a write, the view shows the directory that was written. -/
theorem replace_root {view : View} {old : Node} (root : Node) (canonical : Tree.Canonical view.tree)
    (opened : view.root = some old) : Tree.lookup (view.replace root).tree view.subdir = some root := by
  have found : ∃ node, Tree.lookup view.tree view.subdir = some node := by
    unfold View.root at opened
    split at opened
    · next entries found => exact ⟨_, found⟩
    · simp at opened
  obtain ⟨node, found⟩ := found
  obtain ⟨result, done⟩ := put_exists root canonical found
  have read := Tree.lookup_put [] done
  simpa [View.replace, done, Tree.lookup] using read

/-- A write through a view changes nothing beside the view's directory. -/
theorem replace_confined (view : View) (root : Node) {other : Path} (outside : ¬view.subdir <+: other)
    (notAbove : ¬other <+: view.subdir) :
    Tree.lookup (view.replace root).tree other = Tree.lookup view.tree other := by
  unfold View.replace
  cases done : Tree.put view.tree view.subdir root with
  | none => rfl
  | some result => exact Tree.lookup_put_other done outside notAbove

/-- A write of a canonical directory through a view of a canonical tree
leaves a canonical tree. -/
theorem replace_canonical (view : View) {root : Node} (canonical : Tree.Canonical view.tree)
    (rootCanonical : Tree.Canonical root) : Tree.Canonical (view.replace root).tree := by
  unfold View.replace
  cases done : Tree.put view.tree view.subdir root with
  | none => exact canonical
  | some result => exact Tree.put_canonical canonical rootCanonical done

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

/-- Whether path text ends with `/` (requiring the resolved target to be a
directory per POSIX `path_resolution(7)`). -/
def trailingSlash (text : Bytes) : Bool :=
  text.getLast? = some 0x2F

/-- Resolves components against a view's root directory `root`.

`here` is the directory reached so far, as names from `root`; `links` is how
many more symbolic links may be followed; `mustBeDir` tracks whether a trailing
`/` requires the final target to be a directory (per POSIX `path_resolution(7)`).
`.` stays, `..` goes to the parent and stays at `root` when already there. A
name is looked up in `here`. A directory is entered. A file must be the last
component AND must not have `mustBeDir = true` (trailing `/` on a regular file
returns `.error .notDirectory`). A symbolic link with an empty target `[]`
fails with `.error .notFound` (POSIX `ENOENT`); otherwise it is followed
wherever it stands, the last component included, propagating `mustBeDir` from
either the caller or a trailing `/` on the final symlink target.

The answer is the place reached, as names from `root`, and the node there.
Every lookup is made in `root`, so no input reaches a node outside it. -/
def resolve (root : Node) : Nat → Bool → Path → List Bytes → Except ResolveError (Path × Node)
  | _, mustBeDir, here, [] =>
    match Tree.lookup root here with
    | some (.dir entries) => .ok (here, .dir entries)
    | some node => if mustBeDir then .error .notDirectory else .ok (here, node)
    | none => .error .notFound
  | links, mustBeDir, here, component :: rest =>
    if component = dot then resolve root links mustBeDir here rest
    else if component = dotDot then resolve root links mustBeDir here.dropLast rest
    else
      match Tree.lookup root (here ++ [component]) with
      | none => .error .notFound
      | some (.dir _) => resolve root links mustBeDir (here ++ [component]) rest
      | some (.file executable size content) =>
        if rest = [] && !mustBeDir then .ok (here ++ [component], .file executable size content)
        else .error .notDirectory
      | some (.symlink target) =>
        if target.isEmpty then .error .notFound
        else if links = 0 then .error .tooManyLinks
        else
          let nextMustBeDir := mustBeDir || (rest.isEmpty && trailingSlash target)
          resolve root (links - 1) nextMustBeDir (if absolute target then [] else here)
            (components target ++ rest)
termination_by links _ _ todo => (links, todo.length)

/-- Whatever a resolution answers is a node of the root it was given, at the
place it reports. -/
theorem resolve_inside (root : Node) (links : Nat) (mustBeDir : Bool) (here : Path)
    (todo : List Bytes) {place : Path} {node : Node}
    (resolved : resolve root links mustBeDir here todo = .ok (place, node)) :
    Tree.lookup root place = some node := by
  fun_induction resolve root links mustBeDir here todo <;> simp_all

/-- Resolves path text through a view. The answer is the place reached, as
names from the tree's root, and the node there. An empty pathname (`""`) fails
with `.error .notFound` (POSIX `ENOENT`), and a view whose subdirectory is not
a directory resolves nothing. -/
def View.resolve (view : View) (path : Bytes) : Except ResolveError (Path × Node) :=
  if path.isEmpty then .error .notFound
  else
    match view.root with
    | none => .error .notFound
    | some root =>
      match Surface.resolve root maxLinks (trailingSlash path) [] (components path) with
      | .ok (place, node) => .ok (view.subdir ++ place, node)
      | .error problem => .error problem

/-- Resolving an empty pathname `[]` through any view returns `.error .notFound`
(POSIX `ENOENT`, `path_resolution(7)`). -/
theorem View.resolve_empty_notFound (view : View) :
    view.resolve [] = .error .notFound :=
  rfl

/-- Trailing `/` on a regular file is refused with `.error .notDirectory`
(per POSIX `path_resolution(7)`). -/
theorem resolve_trailing_slash_file (root : Node) (links : Nat) (here : Path) (name : Bytes)
    {executable : Bool} {size : Nat} {content : ContentRef}
    (notDot : name ≠ dot) (notDotDot : name ≠ dotDot)
    (isFile : Tree.lookup root (here ++ [name]) = some (.file executable size content)) :
    resolve root links true here [name] = .error .notDirectory := by
  simp [resolve, notDot, notDotDot, isFile]

/-- Following a symbolic link with an empty target `[]` fails with
`.error .notFound` (POSIX `ENOENT`). -/
theorem resolve_empty_symlink_notFound (root : Node) (links : Nat) (mustBeDir : Bool)
    (here : Path) (name : Bytes) (rest : List Bytes)
    (notDot : name ≠ dot) (notDotDot : name ≠ dotDot)
    (isEmptyLink : Tree.lookup root (here ++ [name]) = some (.symlink [])) :
    resolve root links mustBeDir here (name :: rest) = .error .notFound := by
  simp [resolve, notDot, notDotDot, isEmptyLink]

/-- Subtree confinement. Whatever path text a client supplies, and whatever
symbolic links the tree holds, the node a view resolves lies inside the
view's subdirectory and is the node of the tree at the place reported. -/
theorem resolve_confined {view : View} {path : Bytes} {place : Path} {node : Node}
    (resolved : view.resolve path = .ok (place, node)) :
    view.subdir <+: place ∧ Tree.lookup view.tree place = some node := by
  unfold View.resolve at resolved
  split at resolved
  · simp at resolved
  · split at resolved
    · simp at resolved
    · next root opened =>
      split at resolved
      · next inner found walked =>
        simp only [Except.ok.injEq, Prod.mk.injEq] at resolved
        have inside := resolve_inside root maxLinks (trailingSlash path) [] (components path) walked
        have atRoot : Tree.lookup view.tree view.subdir = some root := by
          unfold View.root at opened
          split at opened
          · next entries isDir => rw [isDir, ← Option.some.inj opened]
          · simp at opened
        refine ⟨resolved.1 ▸ List.prefix_append _ _, ?_⟩
        rw [← resolved.1, ← resolved.2, lookup_append, atRoot]
        exact inside
      · simp at resolved

/-- Two trees that hold the same directory at a view's subdirectory resolve
every path alike through it, up to the node reached: nothing outside the
subdirectory influences a resolution. -/
theorem resolve_outside_irrelevant (first second : Node) (subdir : Path) (path : Bytes)
    (same : Tree.lookup first subdir = Tree.lookup second subdir) :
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
