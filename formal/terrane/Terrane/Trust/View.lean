import Terrane.Trust
import Terrane.Tree
import Terrane.History

/-!
# Trees seen through a trust selector

`Terrane.Trust` decides, for one introducing commit, whether an entry passes
a selector. This module applies that decision to a whole tree and connects
it to the stored commit graph.

The filtered view of a tree is itself a tree (`viewTree`). Every entry, of
every kind, is judged at its own path by `keep`:

* A file or a symlink is present exactly when its own path passes.
* A directory is present when its own path passes or when at least one
  entry beneath it is present. Its listing holds the present entries only.

The directory rule has two halves for two reasons. A present entry must be
reachable, so every directory above it is shown whatever that directory's
own origin; the directory's name reveals nothing the entry's path does not.
And an empty directory is content in its own right in this data model, so a
directory with nothing present beneath it is shown only on its own merit. A
directory that passes while everything in it fails is shown empty.

The root is always shown: when nothing passes, the view is the empty
directory, which is what a mount of it presents.

The origin of a path comes from blame over the stored history
(`introducer`). For a file or symlink it is the commit that gave the path its
present value. For a directory it is the commit since which the path has
held a directory: blame compares directories by kind only (`shallow`), so
editing a file does not change the origin of the directories above it.

An implementer must: filter bottom-up, deciding each directory after its
entries; never consult a failing entry's content; serve the filtered tree
through the same code as an unfiltered one, so that an absent path and a
hidden path take the same branch.

Theorems:

* `filterNode_canonical`, `viewTree_canonical`: the view of a canonical tree
  is canonical.
* `filterNode_all`, `viewTree_all`: when every path passes, as under `any`,
  the view is the tree.
* `filterNode_narrow`, `viewTree_narrow`: the view under a stricter test is
  the stricter view of the looser view, so it is a subtree of it.
* `filterNode_idempotent`: filtering a view again changes nothing.
* `lookup_filter`: what a view holds at a path is the view of what the tree
  holds there.
* `lookup_hidden`, `lookup_absent`: a hidden path and a path the tree does
  not have both read as nothing.
* `ofStore_reaches`, `admits_store`: the selector test over the stored
  commit graph agrees with the specification in every sound history.
* `keeps_any`, `treeView_any`: under `any` the view of a commit is its tree.
* `introducer_reaches`: a path's origin is the head or an ancestor of it.
-/

namespace Terrane.Trust

open Terrane.Tree (Entries Canonical Sorted find lookup)

/-! ## Filtering a tree -/

mutual

/-- The view of the node at `path`, or `none` when the node is not present.
`keep` says whether the entry at a path passes on its own. -/
def filterNode (keep : Path → Bool) (path : Path) : Node → Option Node
  | .dir es =>
    if (filterEntries keep path es).isEmpty && !keep path then none
    else some (.dir (filterEntries keep path es))
  | .file executable size content =>
    if keep path then some (.file executable size content) else none
  | .symlink target => if keep path then some (.symlink target) else none

/-- The present entries of the directory at `path`, each replaced by its
view, in the directory's order. -/
def filterEntries (keep : Path → Bool) (path : Path) : Entries → Entries
  | [] => []
  | (name, node) :: rest =>
    match filterNode keep (path ++ [name]) node with
    | some shown => (name, shown) :: filterEntries keep path rest
    | none => filterEntries keep path rest

end

/-- The view of a whole tree. When nothing passes it is the empty directory:
a view always has a root. -/
def viewTree (keep : Path → Bool) (root : Node) : Node :=
  (filterNode keep [] root).getD (.dir [])

variable {keep : Path → Bool}

/-- A view lists exactly the present entries, each as its own view. -/
theorem mem_filterEntries {path : Path} {es : Entries} {name : Bytes} {shown : Node} :
    (name, shown) ∈ filterEntries keep path es ↔
      ∃ node, (name, node) ∈ es ∧ filterNode keep (path ++ [name]) node = some shown := by
  induction es with
  | nil => simp [filterEntries]
  | cons head tail ih =>
    obtain ⟨n, x⟩ := head
    simp only [filterEntries]
    cases view : filterNode keep (path ++ [n]) x with
    | none =>
      simp only [ih, List.mem_cons, Prod.mk.injEq]
      constructor
      · rintro ⟨node, mem, found⟩
        exact ⟨node, .inr mem, found⟩
      · rintro ⟨node, (⟨rfl, rfl⟩ | mem), found⟩
        · rw [view] at found
          cases found
        · exact ⟨node, mem, found⟩
    | some y =>
      simp only [ih, List.mem_cons, Prod.mk.injEq]
      constructor
      · rintro (⟨rfl, rfl⟩ | ⟨node, mem, found⟩)
        · exact ⟨x, .inl ⟨rfl, rfl⟩, view⟩
        · exact ⟨node, .inr mem, found⟩
      · rintro ⟨node, (⟨rfl, rfl⟩ | mem), found⟩
        · rw [view] at found
          exact .inl ⟨rfl, (Option.some.inj found).symm⟩
        · exact .inr ⟨node, mem, found⟩

/-- A view keeps the directory's order. -/
theorem sorted_filterEntries {path : Path} {es : Entries} (sorted : Sorted es) :
    Sorted (filterEntries keep path es) := by
  induction es with
  | nil => exact sorted
  | cons head tail ih =>
    obtain ⟨n, x⟩ := head
    obtain ⟨below, sortedTail⟩ := List.pairwise_cons.mp sorted
    simp only [filterEntries]
    split
    · refine List.pairwise_cons.mpr ⟨fun entry mem => ?_, ih sortedTail⟩
      obtain ⟨node, inTail, -⟩ := mem_filterEntries.mp (show (entry.1, entry.2) ∈ _ from mem)
      exact below (entry.1, node) inTail
    · exact ih sortedTail

/-- The view of a canonical tree is canonical: valid names, strictly
ascending, at every depth. It can be stored, hashed, and served like any
other tree. -/
theorem filterNode_canonical {node shown : Node} (canon : Canonical node) {path : Path}
    (view : filterNode keep path node = some shown) : Canonical shown := by
  induction node using Tree.Node.induct generalizing path shown with
  | file executable size content =>
    simp only [filterNode] at view
    split at view <;> cases view
    exact canon
  | symlink target =>
    simp only [filterNode] at view
    split at view <;> cases view
    exact canon
  | dir es ih =>
    simp only [filterNode] at view
    split at view
    · cases view
    · cases view
      refine .dir _ (sorted_filterEntries canon.sorted) (fun n y mem => ?_) fun n y mem => ?_
      · obtain ⟨x, inEs, -⟩ := mem_filterEntries.mp mem
        exact (canon.entry inEs).1
      · obtain ⟨x, inEs, found⟩ := mem_filterEntries.mp mem
        exact ih n x inEs (canon.entry inEs).2 found

/-- The view of a canonical tree is canonical. -/
theorem viewTree_canonical {root : Node} (canon : Canonical root) :
    Canonical (viewTree keep root) := by
  unfold viewTree
  cases view : filterNode keep [] root with
  | none => exact .dir [] List.Pairwise.nil (fun _ _ mem => nomatch mem) fun _ _ mem => nomatch mem
  | some shown => exact filterNode_canonical canon view

/-- Entries that are each their own view are all listed unchanged. -/
theorem filterEntries_same {path : Path} {es : Entries}
    (same : ∀ n x, (n, x) ∈ es → filterNode keep (path ++ [n]) x = some x) :
    filterEntries keep path es = es := by
  induction es with
  | nil => rfl
  | cons head tail ih =>
    obtain ⟨n, x⟩ := head
    simp only [filterEntries, same n x List.mem_cons_self]
    rw [ih fun m y mem => same m y (List.mem_cons_of_mem _ mem)]

/-- When every path passes, the view of a node is the node. -/
theorem filterNode_all (all : ∀ path, keep path = true) (path : Path) (node : Node) :
    filterNode keep path node = some node := by
  induction node using Tree.Node.induct generalizing path with
  | file executable size content => simp [filterNode, all]
  | symlink target => simp [filterNode, all]
  | dir es ih =>
    have same := filterEntries_same (keep := keep) (path := path) fun n x mem => ih n x mem _
    simp [filterNode, same, all]

/-- When every path passes, as under the selector `any`, the view of a tree
is the tree. -/
theorem viewTree_all (all : ∀ path, keep path = true) (root : Node) :
    viewTree keep root = root := by
  simp [viewTree, filterNode_all all]

/-- Narrowing gives a view of the view. Under a stricter test, the view of a
node is the stricter view of its looser view, and is absent when the looser
view is. So the stricter view is a subtree of the looser one: it holds
nothing the looser view lacks. -/
theorem filterNode_narrow {strict loose : Path → Bool}
    (weaker : ∀ path, strict path = true → loose path = true) (path : Path) (node : Node) :
    filterNode strict path node = (filterNode loose path node).bind (filterNode strict path) := by
  have hidden : ∀ p, loose p = false → strict p = false := by
    intro p fails
    cases passes : strict p with
    | false => rfl
    | true => rw [weaker p passes] at fails; cases fails
  induction node using Tree.Node.induct generalizing path with
  | file executable size content =>
    cases passes : loose path <;> simp [filterNode, passes, hidden]
  | symlink target =>
    cases passes : loose path <;> simp [filterNode, passes, hidden]
  | dir es ih =>
    -- The stricter view of the looser listing is the stricter listing.
    have entries : filterEntries strict path (filterEntries loose path es) =
        filterEntries strict path es := by
      clear hidden
      induction es with
      | nil => rfl
      | cons head tail ihTail =>
        obtain ⟨n, x⟩ := head
        have here := ih n x List.mem_cons_self (path ++ [n])
        have deeper := ihTail fun m y mem => ih m y (List.mem_cons_of_mem _ mem)
        cases view : filterNode loose (path ++ [n]) x with
        | none =>
          rw [view] at here
          simp only [filterEntries, view, here, Option.bind_none]
          exact deeper
        | some y =>
          rw [view, Option.bind_some] at here
          simp only [filterEntries, view, here]
          rw [deeper]
    by_cases gone : ((filterEntries loose path es).isEmpty && !loose path) = true
    · simp only [Bool.and_eq_true, List.isEmpty_iff, Bool.not_eq_true'] at gone
      have none : filterEntries strict path es = [] := by
        rw [← entries, gone.1]
        rfl
      simp [filterNode, gone.1, gone.2, none, hidden path gone.2]
    · simp only [filterNode, gone, Bool.false_eq_true, ↓reduceIte, Option.bind_some, entries]

/-- The view under a stricter test is the stricter view of the looser view
of the whole tree. -/
theorem viewTree_narrow {strict loose : Path → Bool}
    (weaker : ∀ path, strict path = true → loose path = true) (root : Node) :
    viewTree strict root = viewTree strict (viewTree loose root) := by
  unfold viewTree
  rw [filterNode_narrow weaker]
  cases view : filterNode loose [] root with
  | some shown => simp
  | none =>
    cases passes : strict [] <;> simp [filterNode, filterEntries, passes]

/-- Filtering is idempotent: the view of a view, under the same test, is the
view. -/
theorem filterNode_idempotent {path : Path} {node shown : Node}
    (view : filterNode keep path node = some shown) : filterNode keep path shown = some shown := by
  have again :=
    filterNode_narrow (strict := keep) (loose := keep) (fun _ passes => passes) path node
  rw [view, Option.bind_some] at again
  exact again.symm

/-! ## Lookups in a view -/

/-- The entry a view lists under a name is the view of the entry the
directory lists under it. -/
theorem find_filterEntries {path : Path} {es : Entries} (sorted : Sorted es) (name : Bytes) :
    find name (filterEntries keep path es) =
      (find name es).bind (filterNode keep (path ++ [name])) := by
  induction es with
  | nil => rfl
  | cons head tail ih =>
    obtain ⟨n, x⟩ := head
    obtain ⟨below, sortedTail⟩ := List.pairwise_cons.mp sorted
    by_cases same : n = name
    · subst same
      cases view : filterNode keep (path ++ [n]) x with
      | some y => simp [filterEntries, view, find]
      | none =>
        simp only [filterEntries, view, find, ↓reduceIte, Option.bind_some]
        refine Tree.find_eq_none fun entry mem same => ?_
        obtain ⟨node, inTail, -⟩ := mem_filterEntries.mp (show (entry.1, entry.2) ∈ _ from mem)
        have lt : n < entry.1 := below (entry.1, node) inTail
        exact List.lt_irrefl n (same ▸ lt)
    · have rest := ih sortedTail
      simp only [filterEntries]
      split <;> simp [find, same, rest]

/-- Nothing beneath an absent node is present. -/
theorem filterNode_none_below {path : Path} {node : Node}
    (gone : filterNode keep path node = none) {below : Path} {inner : Node}
    (found : lookup node below = some inner) : filterNode keep (path ++ below) inner = none := by
  induction below generalizing path node with
  | nil =>
    cases (Option.some.inj found)
    simpa using gone
  | cons name rest ih =>
    cases node with
    | file => simp [lookup, Tree.child] at found
    | symlink => simp [lookup, Tree.child] at found
    | dir es =>
      simp only [lookup, Tree.child] at found
      cases entry : find name es with
      | none => simp [entry] at found
      | some next =>
        rw [entry] at found
        have empty : filterEntries keep path es = [] := by
          simp only [filterNode] at gone
          split at gone
          · next both =>
            simp only [Bool.and_eq_true, List.isEmpty_iff] at both
            exact both.1
          · cases gone
        have nextGone : filterNode keep (path ++ [name]) next = none := by
          cases view : filterNode keep (path ++ [name]) next with
          | none => rfl
          | some y =>
            have listed := mem_filterEntries.mpr ⟨next, Tree.mem_of_find entry, view⟩
            rw [empty] at listed
            cases listed
        have deeper := ih nextGone found
        simpa using deeper

/-- What a view holds at a path is the view of what the tree holds there. A
lookup in a view therefore never depends on any entry off the path. -/
theorem lookup_filter {node shown : Node} (canon : Canonical node) {path : Path}
    (view : filterNode keep path node = some shown) (below : Path) :
    lookup shown below = (lookup node below).bind (filterNode keep (path ++ below)) := by
  induction below generalizing path node shown with
  | nil => simp [lookup, view]
  | cons name rest ih =>
    cases node with
    | file executable size content =>
      simp only [filterNode] at view
      split at view <;> cases view
      simp [lookup, Tree.child]
    | symlink target =>
      simp only [filterNode] at view
      split at view <;> cases view
      simp [lookup, Tree.child]
    | dir es =>
      simp only [filterNode] at view
      split at view
      · cases view
      · cases view
        simp only [lookup, Tree.child, find_filterEntries canon.sorted]
        cases entry : find name es with
        | none => rfl
        | some next =>
          simp only [Option.bind_some]
          cases nextView : filterNode keep (path ++ [name]) next with
          | some nextShown =>
            have deeper := ih (canon.find entry) nextView
            simpa using deeper
          | none =>
            cases inner : lookup next rest with
            | none => rfl
            | some found =>
              have gone := filterNode_none_below nextView inner
              simpa using gone.symm

/-- A hidden path reads as nothing. -/
theorem lookup_hidden {node shown inner : Node} (canon : Canonical node) {path : Path}
    (view : filterNode keep path node = some shown) {below : Path}
    (found : lookup node below = some inner)
    (hidden : filterNode keep (path ++ below) inner = none) : lookup shown below = none := by
  rw [lookup_filter canon view, found, Option.bind_some, hidden]

/-- A path the tree does not have reads as nothing in the view too. With
`lookup_hidden`: a reader of the view gets the same answer for a path that
is hidden as for a path that was never there. -/
theorem lookup_absent {node shown : Node} (canon : Canonical node) {path : Path}
    (view : filterNode keep path node = some shown) {below : Path}
    (absent : lookup node below = none) : lookup shown below = none := by
  rw [lookup_filter canon view, absent, Option.bind_none]

/-! ## The stored commit graph -/

variable {τ : Type}

/-- The commit graph of a commit store, as trust reads it: each stored
commit's signer key and parents. An identifier that is not stored has no
parents. -/
def ofStore (s : History.Store τ) : History Digest Bytes where
  signer c :=
    match s c with
    | some commit => commit.signer
    | none => []
  parents c :=
    match s c with
    | some commit => commit.parents
    | none => []

/-- Parents in the trust graph are parents in the store. -/
theorem ofStore_parent (s : History.Store τ) (p c : Digest) :
    p ∈ (ofStore s).parents c ↔ History.Parent s p c := by
  cases stored : s c <;> simp [ofStore, History.Parent, stored]

/-- Reaching in the trust graph is reaching in the store. -/
theorem ofStore_reaches (s : History.Store τ) (c a : Digest) :
    Reaches (ofStore s) c a ↔ History.Reaches s a c := by
  constructor
  · intro reach
    induction reach with
    | self c => exact .self c
    | step parent _ ih => exact .step ((ofStore_parent s _ _).mp parent) ih
  · intro reach
    induction reach with
    | self => exact .self _
    | step parent _ ih => exact .step ((ofStore_parent s _ _).mpr parent) ih

/-- Over a sound history the executable selector test, given the head's
ancestors and the commit count as fuel, agrees with the specification. -/
theorem admits_store {h : History.History τ} (sound : History.Sound h)
    (resolve : Path → Option Digest) (head : Digest) (selector : Selector Bytes) (c : Digest) :
    selector.admits (ofStore h.store) h.count (History.ancestors h.store h.count head) resolve
        head c = true ↔
      selector.Admits (ofStore h.store) resolve head c := by
  obtain ⟨rank, ranked⟩ := sound
  -- Rank unstored identifiers at zero so that every rank is below the count.
  let bounded : Digest → Nat := fun id => if (h.store id).isSome then rank id else 0
  refine admits_iff bounded ?_ ?_ resolve ?_ selector c
  · intro child p parent
    obtain ⟨commit, stored, mem⟩ := (ofStore_parent h.store p child).mp parent
    have ⟨parentStored, lower⟩ := (ranked child commit stored).2 p mem
    simp [bounded, stored, parentStored, lower]
  · intro id
    cases stored : h.store id with
    | none => simp [bounded, stored]
    | some commit =>
      have := (ranked id commit stored).1
      simp only [bounded, stored, Option.isSome_some, ↓reduceIte]
      omega
  · intro id reach
    exact (History.mem_ancestors ⟨rank, ranked⟩).mpr ((ofStore_reaches h.store head id).mp reach)

/-! ## The view of a commit -/

/-- A node without its contents: a directory becomes the empty directory.
Blame compares these, so a directory's origin is when the path became a
directory, not when something inside it last changed. -/
def shallow : Node → Node
  | .dir _ => .dir []
  | leaf => leaf

/-- What blame compares at a path of a tree. -/
def entryAt (root : Node) (path : Path) : Option Node :=
  (lookup root path).map shallow

/-- The introducing commit of the entry at a path in the tree of `head`, or
`none` when the tree has no such path. -/
def introducer (h : History.History Node) (head : Digest) (path : Path) : Option Digest :=
  (History.blame h entryAt head path).map fun found => found.introduced

/-- Whether the entry at a path passes a selector, given each path's
introducing commit. `any` passes everything; otherwise a path with no known
origin fails. -/
def Selector.keeps {Commit Key : Type} [DecidableEq Commit] [DecidableEq Key]
    (selector : Selector Key) (h : History Commit Key) (fuel : Nat) (commits : List Commit)
    (resolve : Path → Option Commit) (head : Commit) (introducer : Path → Option Commit)
    (path : Path) : Bool :=
  match selector with
  | .any => true
  | other =>
    match introducer path with
    | some c => other.admits h fuel commits resolve head c
    | none => false

/-- The tree of commit `head` seen through a selector, or `none` when the
commit is not stored. `resolve` gives the head of each ref, for the
selector's baseline. -/
def treeView (h : History.History Node) (resolve : Path → Option Digest)
    (selector : Selector Bytes) (head : Digest) : Option Node :=
  (h.store head).map fun commit =>
    viewTree
      (selector.keeps (ofStore h.store) h.count (History.ancestors h.store h.count head) resolve
        head (introducer h head))
      commit.tree

/-- `any` keeps every path. -/
theorem keeps_any {Commit Key : Type} [DecidableEq Commit] [DecidableEq Key]
    (h : History Commit Key) (fuel : Nat) (commits : List Commit)
    (resolve : Path → Option Commit) (head : Commit) (introducer : Path → Option Commit)
    (path : Path) :
    (Selector.any : Selector Key).keeps h fuel commits resolve head introducer path = true := rfl

/-- Under `any` the view of a commit is its tree. -/
theorem treeView_any (h : History.History Node) (resolve : Path → Option Digest) (head : Digest) :
    treeView h resolve .any head = (h.store head).map fun commit => commit.tree := by
  unfold treeView
  cases h.store head with
  | none => rfl
  | some commit => simp [viewTree_all (keeps_any _ _ _ _ _ _)]

/-- The view of a commit with a canonical tree is canonical. -/
theorem treeView_canonical {h : History.History Node} {resolve : Path → Option Digest}
    {selector : Selector Bytes} {head : Digest} {commit : History.Commit Node} {shown : Node}
    (stored : h.store head = some commit) (canon : Canonical commit.tree)
    (view : treeView h resolve selector head = some shown) : Canonical shown := by
  simp only [treeView, stored, Option.map_some, Option.some.injEq] at view
  subst view
  exact viewTree_canonical canon

/-- A path's introducing commit is the head or an ancestor of it, so the
selector test only ever looks at the view's own history. -/
theorem introducer_reaches {h : History.History Node} {head c : Digest} {path : Path}
    (found : introducer h head path = some c) : Reaches (ofStore h.store) head c := by
  unfold introducer at found
  cases answer : History.blame h entryAt head path with
  | none => simp [answer] at found
  | some blamed =>
    simp only [answer, Option.map_some, Option.some.injEq] at found
    subst found
    exact (ofStore_reaches h.store head _).mpr (History.blame_spec answer).1

end Terrane.Trust
