import Terrane.Tree
import Terrane.Relation
import Terrane.Refs

/-!
# Views, confinement, and reader/writer modes

A *view* is what a client is shown: one tree, optionally narrowed to a
subdirectory (`View`).

## Confinement

A view narrowed to a subdirectory reaches nothing outside it. Reads go
through `resolve`, the only path resolver a view may use. It starts at the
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

/-- Catalog position observed by a following reader: the L1 manifest sequence
number together with per-writer L0 WAL watermarks `(writerId, seq)`. -/
structure CatalogCursor where
  /-- L1 manifest sequence number observed (`0` before the first manifest). -/
  manifestSeq : Nat := 0
  /-- Per-writer L0 WAL watermarks `(writerId, seq)`. -/
  watermarks : List (Bytes × Nat) := []
  deriving DecidableEq, Repr

/-- The maximum watermark sequence observed for `writer` (`0` if unseen). -/
def CatalogCursor.watermarkOf (c : CatalogCursor) (writer : Bytes) : Nat :=
  (c.watermarks.filter fun e => e.1 == writer).foldl (fun acc e => max acc e.2) 0

private theorem foldl_max_ge_init (init : Nat) :
    ∀ (xs : List (Bytes × Nat)), init ≤ xs.foldl (fun acc e => max acc e.2) init
  | [] => Nat.le_refl _
  | _ :: rest => Nat.le_trans (Nat.le_max_left _ _) (foldl_max_ge_init _ rest)

private theorem foldl_max_le_bound (bound : Nat) :
    ∀ (xs : List (Bytes × Nat)) (init : Nat),
      init ≤ bound → (∀ e ∈ xs, e.2 ≤ bound) →
      xs.foldl (fun acc e => max acc e.2) init ≤ bound
  | [], _, hInit, _ => hInit
  | x :: rest, init, hInit, hAll =>
    foldl_max_le_bound bound rest (max init x.2)
      (Nat.max_le.mpr ⟨hInit, hAll x List.mem_cons_self⟩)
      (fun e he => hAll e (List.mem_cons_of_mem _ he))

private theorem watermarkOf_le_of_all {a b : CatalogCursor}
    (hAll : ∀ e ∈ a.watermarks, e.2 ≤ b.watermarkOf e.1) (w : Bytes) :
    a.watermarkOf w ≤ b.watermarkOf w := by
  unfold CatalogCursor.watermarkOf
  refine foldl_max_le_bound (b.watermarkOf w) _ 0 (Nat.zero_le _) ?_
  intro e he
  obtain ⟨heIn, hEq⟩ := List.mem_filter.mp he
  have hw := beq_iff_eq.mp hEq
  rw [← hw]
  exact hAll e heIn

/-- Partial order on catalog positions: `a ≤ b` iff `b` is at least as fresh
as `a` in L1 `manifestSeq` AND in every writer's L0 WAL watermark. -/
def CatalogCursor.le (a b : CatalogCursor) : Bool :=
  decide (a.manifestSeq ≤ b.manifestSeq) &&
    a.watermarks.all fun e => decide (e.2 ≤ b.watermarkOf e.1)

/-- Strict advance of catalog position: `a ≤ b` AND either `manifestSeq`
strictly increased OR at least one writer watermark strictly increased. -/
def CatalogCursor.lt (a b : CatalogCursor) : Bool :=
  a.le b &&
    (decide (a.manifestSeq < b.manifestSeq) ||
      b.watermarks.any fun e => decide (a.watermarkOf e.1 < e.2))

theorem CatalogCursor.le_spec {a b : CatalogCursor} (h : a.le b = true) :
    a.manifestSeq ≤ b.manifestSeq ∧ ∀ w, a.watermarkOf w ≤ b.watermarkOf w := by
  simp only [CatalogCursor.le, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true] at h
  exact ⟨h.1, watermarkOf_le_of_all h.2⟩

theorem CatalogCursor.le_refl (a : CatalogCursor) : a.le a = true := by
  simp only [CatalogCursor.le, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true]
  refine ⟨Nat.le_refl _, fun e he => ?_⟩
  unfold CatalogCursor.watermarkOf
  have hIn : e ∈ a.watermarks.filter (fun x => x.1 == e.1) :=
    List.mem_filter.mpr ⟨he, beq_self_eq_true _⟩
  have hAux : ∀ (xs : List (Bytes × Nat)) (init : Nat),
      e ∈ xs → e.2 ≤ xs.foldl (fun acc x => max acc x.2) init := by
    intro xs
    induction xs with
    | nil => intro _ h; cases h
    | cons x rest ih =>
      intro init hMem
      rcases List.mem_cons.mp hMem with rfl | hR
      · exact Nat.le_trans (Nat.le_max_right _ _) (foldl_max_ge_init _ rest)
      · exact ih _ hR
  exact hAux _ 0 hIn

theorem CatalogCursor.le_trans {a b c : CatalogCursor}
    (hab : a.le b = true) (hbc : b.le c = true) : a.le c = true := by
  have ⟨hSeqAB, hWmAB⟩ := le_spec hab
  have ⟨hSeqBC, hWmBC⟩ := le_spec hbc
  simp only [CatalogCursor.le, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true] at hab ⊢
  exact ⟨Nat.le_trans hSeqAB hSeqBC, fun e he => Nat.le_trans (hab.2 e he) (hWmBC e.1)⟩

theorem CatalogCursor.not_lt_of_le {a b : CatalogCursor}
    (hba : b.le a = true) : a.lt b = false := by
  have ⟨hSeqBA, hWmBA⟩ := le_spec hba
  have hRefl := le_refl b
  simp only [CatalogCursor.le, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true] at hRefl
  unfold CatalogCursor.lt
  cases hAB : a.le b with
  | false => rfl
  | true =>
    simp only [Bool.true_and, Bool.or_eq_false_iff, decide_eq_false_iff_not, List.any_eq_false]
    refine ⟨by omega, fun e he => ?_⟩
    have hLeB : e.2 ≤ b.watermarkOf e.1 := hRefl.2 e he
    have hLeA : b.watermarkOf e.1 ≤ a.watermarkOf e.1 := hWmBA e.1
    intro h
    simp only [decide_eq_true_eq] at h
    omega

/-- How a reader chooses the commit it shows. -/
inductive ReaderMode where
  /-- One commit, for the life of the reader. -/
  | pinned
  /-- Following a ref in `ns = "refs"`, advancing monotonically along catalog
  `(manifestSeq, watermarks)` positions. -/
  | following
  deriving DecidableEq, Repr

/-- A reader: its mode, optional followed ref name (`Refs.Name`), current
catalog cursor `(manifestSeq, watermarks)`, and shown commit. -/
structure Reader (Commit : Type) where
  /-- The reader's mode. It never changes. -/
  mode : ReaderMode
  /-- The ref name being followed (present in `.following` mode). -/
  refName : Option Refs.Name := none
  /-- The catalog cursor `(manifestSeq, watermarks)` the shown commit came from. -/
  cursor : CatalogCursor := {}
  /-- The commit whose tree the reader shows. -/
  commit : Commit

variable {Commit : Type}

/-- A reader observes a catalog snapshot at `cursor` resolving its ref to
`head`. A following reader moves to `head` only when `reader.cursor.lt cursor`
holds (monotonically advancing `(manifestSeq, watermarks)`). In every other
case — a pinned reader, a stale/incomparable cursor, or an absent/deleted ref —
the reader keeps showing what it shows. -/
def Reader.observe (reader : Reader Commit) (cursor : CatalogCursor) (head : Option Commit) :
    Reader Commit :=
  match reader.mode, head with
  | .following, some commit =>
    if reader.cursor.lt cursor then { reader with cursor := cursor, commit := commit } else reader
  | _, _ => reader

/-- One step of a reader: it observes a published catalog `(cursor, commit)`
snapshot. -/
def ReaderStep (published : CatalogCursor → Commit → Prop) (before after : Reader Commit) : Prop :=
  ∃ cursor head, (∀ commit, head = some commit → published cursor commit) ∧
    after = before.observe cursor head

/-- A pinned reader shows the same commit forever. -/
theorem pinned_fixed {published : CatalogCursor → Commit → Prop} {start finish : Reader Commit}
    (pinned : start.mode = .pinned) (reach : Star (ReaderStep published) start finish) :
    finish = start := by
  induction reach with
  | refl => rfl
  | tail _ step ih =>
    obtain ⟨cursor, head, _, moved⟩ := step
    rw [moved, ih]
    simp [Reader.observe, pinned]

/-- A reader never moves backwards: its catalog cursor `(manifestSeq, watermarks)`
only advances monotonically (`start.cursor.le finish.cursor`), and while the
cursor is unchanged so is the shown commit. -/
theorem reader_monotone {published : CatalogCursor → Commit → Prop} {start finish : Reader Commit}
    (reach : Star (ReaderStep published) start finish) :
    start.cursor.le finish.cursor = true ∧
      (finish.cursor = start.cursor → finish.commit = start.commit) := by
  induction reach with
  | refl => exact ⟨CatalogCursor.le_refl _, fun _ => rfl⟩
  | tail _ step ih =>
    obtain ⟨cursor, head, _, moved⟩ := step
    subst moved
    unfold Reader.observe
    split
    · split
      · rename_i hLt
        have hStepLe : _ := (Bool.and_eq_true _ _).mp hLt |>.1
        refine ⟨CatalogCursor.le_trans ih.1 hStepLe, fun hEq => ?_⟩
        dsimp only at hEq
        exfalso
        have hNotLt := CatalogCursor.not_lt_of_le (hEq ▸ ih.1)
        rw [hNotLt] at hLt
        cases hLt
      · exact ih
    · exact ih

/-- A reader that starts on a published commit shows a published commit at
every moment: one commit's tree, whole, and never a mixture of two. -/
theorem reader_shows_published {published : CatalogCursor → Commit → Prop} {start finish : Reader Commit}
    (reach : Star (ReaderStep published) start finish) (initial : published start.cursor start.commit) :
    published finish.cursor finish.commit := by
  refine Star.invariant (inv := fun reader => published reader.cursor reader.commit) ?_ reach initial
  intro before after holds step
  obtain ⟨cursor, head, real, moved⟩ := step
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
makes the working tree the committed one, with one create-if-absent WAL append
for the ref. Any other event changes nothing. `change` is the surface's write. -/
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
