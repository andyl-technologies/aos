import Terrane.Format.TreeId

/-!
# Reading a tree back, and Merkle soundness

`load` reads a directory tree from an untrusted source of bodies, given its
root identifier. This module defines it, proves it returns exactly the tree
that was written or nothing, and proves from that the fact diff and merge
rest on: equal root identifiers mean equal directories.

## The procedure

Every body is hashed and compared with the identifier asked for, and decoded
strictly (`node`). A child node must be one level below its parent, and its
parent's item for it must be the child's own summary: its last name and its
count (`child`). A `dir` entry is read by reading the directory at its root
identifier (`assemble`). After the tree is assembled it must be canonical
and representable, and its `rootId` must be the identifier asked for
(`load`). That last test is the canonical-form check: it holds exactly when
every node read is the node a writer writes, so an implementation makes it
by checking the cut rule node by node as it reads, and never needs the whole
tree in memory.

The `fuel` arguments bound recursion and only make the functions total: a
node's level bounds the descent inside one directory, and `depth` of the
tree bounds the descent through directories.

## What an implementer must do

Never trust a fetched node: do what `load` does, whichever store, cache, or
peer answered. Compare subtrees by identifier and skip equal ones;
`rootId_injective` is why that is sound.

## Theorems

* `node_some`, `child_some`: what a successful fetch of a node, and of a
  child, establishes.
* `top_covers`: the root node written for a directory covers exactly its
  entries (`Covers` is the top-down reading of the levels).
* `dirItems_written`, `dirItems_sound`: one directory's entries are read
  back from its written nodes, and from no source as anything else.
* `rootId_injective`: Merkle soundness. Under collision-freedom, two
  representable directories with the same root identifier are equal.
* `load_written`: reading a tree back from its written nodes returns it.
* `load_exact`: whatever `load` returns is canonical and has the root
  identifier asked for.
* `load_sound`: under collision-freedom, loading a tree's root identifier
  from any source returns that tree or nothing.
-/

namespace Terrane.Format.Node

/-! ## What a root node covers -/

/-- `Covers W node items`: the node tree under `node` holds exactly `items`,
in order, and every node of it satisfies `W`. This is the top-down reading of
the levels that `levels` builds bottom-up; the proofs about reading go
through it. -/
inductive Covers (W : Stored → Prop) : Stored → List Item → Prop where
  /-- A leaf covers its own items. -/
  | leaf (items : List Item) : W (.leaf items) → Covers W (.leaf items) items
  /-- An inner node covers what its children cover, in order. Its items are
  its children's summaries. -/
  | inner (level : Nat) (parts : List (Stored × List Item)) :
    W (.inner (level + 1) (parts.map fun p => summary p.1)) →
    (∀ p ∈ parts, p.1.level = level) → (∀ p ∈ parts, Covers W p.1 p.2) →
    Covers W (.inner (level + 1) (parts.map fun p => summary p.1)) (parts.map (·.2)).flatten

/-- The node at the top of a cover satisfies `W`. -/
theorem Covers.here {W : Stored → Prop} {node : Stored} {items : List Item}
    (covers : Covers W node items) : W node := by
  cases covers with
  | leaf _ ok => exact ok
  | inner _ _ ok _ _ => exact ok

/-- Concatenating group by group is concatenating the whole. -/
theorem flatten_groups {α β : Type} (f : α → List β) : ∀ (groups : List (List α)),
    (groups.map fun g => (g.map f).flatten).flatten = (groups.flatten.map f).flatten := by
  intro groups
  induction groups with
  | nil => rfl
  | cons g rest ih => simp [ih]

/-- If every node of a level covers its share of the items, the single node
at the top of the stack covers all of them. -/
theorem stack_covers {W : Stored → Prop} : ∀ (fuel level : Nat)
    (groups : List (Stored × List Item)),
    (∀ g ∈ groups, g.1.level = level) → (∀ g ∈ groups, Covers W g.1 g.2) →
    (∀ l ∈ stack fuel level (groups.map (·.1)), ∀ node ∈ l, W node) →
    ∀ root, (stack fuel level (groups.map (·.1))).getLast? = some [root] →
      Covers W root (groups.map (·.2)).flatten := by
  have single : ∀ (groups : List (Stored × List Item)) (root : Stored),
      (∀ g ∈ groups, Covers W g.1 g.2) → groups.map (·.1) = [root] →
      Covers W root (groups.map (·.2)).flatten := by
    intro groups root covers only
    cases groups with
    | nil => cases only
    | cons g rest =>
      cases rest with
      | nil =>
        simp only [List.map_cons, List.map_nil, List.cons.injEq, and_true] at only
        simpa [← only] using covers g List.mem_cons_self
      | cons _ _ => cases only
  intro fuel
  induction fuel with
  | zero =>
    intro level groups _ covers _ root last
    simp only [stack, List.getLast?_singleton, Option.some.injEq] at last
    exact single groups root covers last
  | succ fuel ih =>
    intro level groups levelOk covers allW root last
    simp only [stack] at last allW
    split at last
    · simp only [List.getLast?_singleton, Option.some.injEq] at last
      exact single groups root covers last
    · next many =>
      simp only [many, ↓reduceIte] at allW
      -- The next level, with each new node paired with the items it covers.
      let ends := fun p : Stored × List Item => profile.ends (level + 1) (summary p.1).lastName
      let next : List (Stored × List Item) := (Prolly.cut profile.limit ends groups).map fun g =>
        (.inner (level + 1) (g.map fun p => summary p.1), (g.map (·.2)).flatten)
      have nodes : above level (groups.map (·.1)) = next.map (·.1) := by
        simp only [above, next, List.map_map]
        rw [show (fun p : Stored × List Item => summary p.1) = (summary ∘ fun p => p.1) from rfl,
          Prolly.cut_map, List.map_map]
        rfl
      have items : (next.map (·.2)).flatten = (groups.map (·.2)).flatten := by
        simp only [next, List.map_map]
        rw [show ((fun p : Stored × List Item => p.2) ∘ fun g : List (Stored × List Item) =>
            (Stored.inner (level + 1) (g.map fun p => summary p.1), (g.map (·.2)).flatten)) =
            (fun g => (g.map (·.2)).flatten) from rfl,
          flatten_groups, Prolly.cut_flatten]
      obtain ⟨tail, headEq⟩ := stack_head fuel (level + 1) (above level (groups.map (·.1)))
      rw [nodes] at headEq allW last
      have upper : ∀ g ∈ next, Covers W g.1 g.2 := by
        intro g member
        obtain ⟨group, inCut, rfl⟩ := List.mem_map.mp member
        refine .inner level group ?_ (fun p inGroup => levelOk p (mem_of_cut inCut inGroup))
          (fun p inGroup => covers p (mem_of_cut inCut inGroup))
        refine allW _ (List.mem_cons_of_mem _ ?_) _ (List.mem_map_of_mem (f := (·.1)) member)
        rw [headEq]
        exact List.mem_cons_self
      have upperLevel : ∀ g ∈ next, g.1.level = level + 1 := by
        intro g member
        obtain ⟨group, _, rfl⟩ := List.mem_map.mp member
        rfl
      rw [← items]
      refine ih (level + 1) next upperLevel upper
        (fun l member => allW l (List.mem_cons_of_mem _ member)) root ?_
      rw [headEq] at last ⊢
      simpa using last

/-- The root node of a directory covers the directory's items, with every
node of every level satisfying `W`. -/
theorem top_covers {W : Stored → Prop} (items : List Item)
    (all : ∀ l ∈ levels items, ∀ node ∈ l, W node) : Covers W (top items) items := by
  obtain ⟨tail, headEq⟩ := stack_head (profile.naturalLevels + items.length) 0 (leaves items)
  have leafW : ∀ node ∈ leaves items, W node := fun node member =>
    all (leaves items) (by simp only [levels, headEq]; exact List.mem_cons_self) node member
  let groups : List (Stored × List Item) :=
    match items with
    | [] => [(.leaf [], [])]
    | first :: rest =>
      (Prolly.cut profile.limit (fun item : Item => profile.ends 0 item.1) (first :: rest)).map
        fun g => (.leaf g, g)
  have nodes : leaves items = groups.map (·.1) := by
    cases items <;> simp [leaves, groups, List.map_map, Function.comp_def]
  have whole : (groups.map (·.2)).flatten = items := by
    cases items with
    | nil => rfl
    | cons first rest =>
      simp only [groups, List.map_map]
      rw [show ((fun p : Stored × List Item => p.2) ∘ fun g : List Item => (Stored.leaf g, g)) = id
        from rfl, List.map_id, Prolly.cut_flatten]
  have isLeaf : ∀ g ∈ groups, g.1 = .leaf g.2 := by
    intro g member
    cases items with
    | nil =>
      simp only [groups, List.mem_singleton] at member
      rw [member]
    | cons first rest =>
      simp only [groups, List.mem_map] at member
      obtain ⟨group, _, rfl⟩ := member
      rfl
  have covered : ∀ g ∈ groups, Covers W g.1 g.2 := by
    intro g member
    have shape := isLeaf g member
    have ok := leafW g.1 (nodes ▸ List.mem_map_of_mem (f := (·.1)) member)
    rw [shape] at ok ⊢
    exact .leaf g.2 ok
  have result := stack_covers (W := W) (profile.naturalLevels + items.length) 0 groups
    (fun g member => by rw [isLeaf g member]; rfl) covered
    (by rw [← nodes]; exact all) (top items) (by rw [← nodes]; exact levels_top items)
  rwa [whole] at result

/-! ## Reading one directory -/

/-- Fetches a node: the body must hash to the identifier asked for and decode
as exactly one node. -/
def node (fetch : Content.Fetch) (id : Digest) : Option Stored :=
  (Content.fetchVerified Ident.id fetch .node id).bind decode

/-- Reads the items beneath one child of a node at `level`. The child's node
is fetched and verified; it must be one level down, and the parent's item
must be the child's own summary, so its `lastName` and `count` are checked
against what the child holds. -/
def child (fetch : Content.Fetch) (level : Nat) (beneath : Stored → Option (List Item))
    (c : Child) : Option (List Item) :=
  (node fetch c.id).bind fun found =>
    if summary found = c ∧ found.level + 1 = level then beneath found else none

/-- The directory entries at or beneath a node, in order. `fuel` is at least
the node's level; each step down uses one. -/
def itemsAt (fetch : Content.Fetch) : Nat → Stored → Option (List Item)
  | _, .leaf items => some items
  | 0, .inner _ _ => none
  | fuel + 1, .inner level children =>
    (traverse (child fetch level (itemsAt fetch fuel)) children).map List.flatten

/-- The stored entries of the directory whose root node is `id`. -/
def dirItems (fetch : Content.Fetch) (id : Digest) : Option (List Item) :=
  (node fetch id).bind fun root => itemsAt fetch root.level root

/-- A node that was fetched hashes to the identifier asked for and is
valid. -/
theorem node_some {fetch : Content.Fetch} {id : Digest} {found : Stored}
    (h : node fetch id = some found) : idOf found = id ∧ layout.Valid found := by
  simp only [node, Option.bind_eq_some_iff] at h
  obtain ⟨body, verified, decoded⟩ := h
  have ⟨encoded, valid⟩ := encode_of_decode decoded
  exact ⟨by rw [idOf, encoded, (Content.fetchVerified_some verified).2], valid⟩

/-- A child that was read is the node its parent's item names, one level
down, and the item's last name and count are the child's own. -/
theorem child_some {fetch : Content.Fetch} {level : Nat} {beneath : Stored → Option (List Item)}
    {c : Child} {items : List Item} (h : child fetch level beneath c = some items) :
    ∃ found, node fetch c.id = some found ∧ c = summary found ∧ found.level + 1 = level ∧
      beneath found = some items := by
  simp only [child, Option.bind_eq_some_iff] at h
  obtain ⟨found, fetched, checked⟩ := h
  split at checked
  · next ok => exact ⟨found, fetched, ok.1.symm, ok.2, checked⟩
  · cases checked

/-- A source that holds a valid node under its identifier returns it. -/
theorem node_of {fetch : Content.Fetch} {stored : Stored} (valid : layout.Valid stored)
    (held : fetch (idOf stored) = some (encode stored)) : node fetch (idOf stored) = some stored := by
  simp [node, idOf, Content.fetchVerified_of (hash := Ident.id) (kind := .node) held,
    decode_encode valid]

/-- Under collision-freedom, whatever is fetched under a valid node's
identifier is that node. -/
theorem node_sound (free : CollisionFree Ident.id) {fetch : Content.Fetch} {stored found : Stored}
    (valid : layout.Valid stored) (h : node fetch (idOf stored) = some found) : found = stored := by
  have ⟨same, validFound⟩ := node_some h
  exact layout.encode_injective validFound valid (free _ _ _ _ same).2

/-- A leaf's items are its own, whatever the fuel. -/
theorem itemsAt_leaf (fetch : Content.Fetch) (fuel : Nat) (items : List Item) :
    itemsAt fetch fuel (.leaf items) = some items := by
  cases fuel <;> rfl

/-- A source that holds every node of a cover reads the covered items. -/
theorem itemsAt_covers {W : Stored → Prop} {fetch : Content.Fetch}
    (held : ∀ stored, W stored → node fetch (idOf stored) = some stored) :
    ∀ {stored : Stored} {items : List Item}, Covers W stored items →
      itemsAt fetch stored.level stored = some items := by
  intro stored items covers
  induction covers with
  | leaf items _ => exact itemsAt_leaf fetch _ items
  | inner level parts _ levelOk covered ih =>
    have each : ∀ p ∈ parts,
        child fetch (level + 1) (itemsAt fetch level) (summary p.1) = some p.2 := by
      intro p member
      have fetched : node fetch (summary p.1).id = some p.1 := held p.1 (covered p member).here
      have read := ih p member
      rw [levelOk p member] at read
      simp [child, fetched, levelOk p member, read]
    simp [itemsAt, Stored.level, traverse_map each]

/-- Under collision-freedom, reading beneath a covering node from any source
returns the covered items or nothing. -/
theorem itemsAt_sound (free : CollisionFree Ident.id) {W : Stored → Prop}
    (valid : ∀ stored, W stored → layout.Valid stored) {fetch : Content.Fetch} :
    ∀ {stored : Stored} {items : List Item}, Covers W stored items →
      ∀ (fuel : Nat) (found : List Item), itemsAt fetch fuel stored = some found → found = items := by
  intro stored items covers
  induction covers with
  | leaf items _ =>
    intro fuel found h
    rw [itemsAt_leaf] at h
    exact (Option.some.inj h).symm
  | inner level parts _ _ covered ih =>
    intro fuel found h
    cases fuel with
    | zero => cases h
    | succ fuel =>
      simp only [itemsAt, Option.map_eq_some_iff] at h
      obtain ⟨lists, read, rfl⟩ := h
      rw [traverse_unique (h := fun p : Stored × List Item => p.2) read]
      intro p member got readChild
      obtain ⟨fetched, isNode, _, _, beneath⟩ := child_some readChild
      have same := node_sound free (valid p.1 (covered p member).here) isNode
      rw [same] at beneath
      exact ih p member fuel got beneath

/-- A source that holds every node written for a directory's items reads
them back from the root identifier. -/
theorem dirItems_written {fetch : Content.Fetch} {items : List Item}
    (valid : ∀ l ∈ levels items, ∀ stored ∈ l, layout.Valid stored)
    (held : ∀ l ∈ levels items, ∀ stored ∈ l, fetch (idOf stored) = some (encode stored)) :
    dirItems fetch (rootOf items) = some items := by
  let W (stored : Stored) : Prop :=
    layout.Valid stored ∧ fetch (idOf stored) = some (encode stored)
  have covers : Covers W (top items) items :=
    top_covers items fun l member stored inLevel =>
      ⟨valid l member stored inLevel, held l member stored inLevel⟩
  have fetchNode : ∀ stored, W stored → node fetch (idOf stored) = some stored :=
    fun stored ok => node_of ok.1 ok.2
  simp [dirItems, rootOf, fetchNode _ covers.here, itemsAt_covers fetchNode covers]

/-- Under collision-freedom, reading a directory's root identifier from any
source returns its items or nothing. -/
theorem dirItems_sound (free : CollisionFree Ident.id) {fetch : Content.Fetch} {items : List Item}
    (valid : ∀ l ∈ levels items, ∀ stored ∈ l, layout.Valid stored) {found : List Item}
    (h : dirItems fetch (rootOf items) = some found) : found = items := by
  have covers : Covers (fun stored => layout.Valid stored) (top items) items :=
    top_covers items valid
  simp only [dirItems, Option.bind_eq_some_iff] at h
  obtain ⟨root, fetched, read⟩ := h
  have same := node_sound free covers.here fetched
  rw [same] at read
  exact itemsAt_sound free (fun _ ok => ok) covers _ _ read

/-! ## Reading a whole tree -/

mutual

/-- How many directories deep a tree goes: 0 for a file or link, 1 for a
directory of files. -/
def depth : Terrane.Node → Nat
  | .dir entries => depthEntries entries + 1
  | _ => 0

/-- The greatest depth among some entries. -/
def depthEntries : Tree.Entries → Nat
  | [] => 0
  | (_, child) :: rest => max (depth child) (depthEntries rest)

end

/-- An entry is no deeper than the entries it is among. -/
theorem depth_le : ∀ {entries : Tree.Entries} {e : Bytes × Terrane.Node}, e ∈ entries →
    depth e.2 ≤ depthEntries entries := by
  intro entries
  induction entries with
  | nil => intro e member; cases member
  | cons first rest ih =>
    intro e member
    obtain ⟨name, child⟩ := first
    simp only [depthEntries]
    rcases List.mem_cons.mp member with rfl | inRest
    · exact Nat.le_max_left _ _
    · exact Nat.le_trans (ih inRest) (Nat.le_max_right _ _)

/-- Turns a stored entry back into a node, reading a child directory with
`beneath`. -/
def entryNode (beneath : Digest → Option Tree.Entries) : Item → Option (Bytes × Terrane.Node)
  | (name, .file executable size content) => some (name, .file executable size content)
  | (name, .symlink target) => some (name, .symlink target)
  | (name, .dir root) => (beneath root).map fun entries => (name, .dir entries)

/-- Reads the entries of the directory whose root node is `id`, and of every
directory beneath it. `fuel` bounds the directory depth. -/
def assemble (fetch : Content.Fetch) : Nat → Digest → Option Tree.Entries
  | 0, _ => none
  | fuel + 1, id => (dirItems fetch id).bind (traverse (entryNode (assemble fetch fuel)))

/-- Reads the directory tree whose root node is `id` from an untrusted
source. Every node is verified against its identifier and decoded strictly;
the result must be canonical and representable, and its root identifier must
be `id`. `fuel` bounds the directory depth and only makes the function
total: `depth` of the tree is enough. -/
def load (fetch : Digest → Option Bytes) (id : Digest) (fuel : Nat) : Option Terrane.Node :=
  (assemble fetch fuel id).bind fun entries =>
    if Tree.canonical (.dir entries) && representable (.dir entries) &&
        decide (rootId (.dir entries) = id) then
      some (.dir entries)
    else none

/-- A source that holds every node written for a representable tree
assembles the tree from its root identifier. -/
theorem assemble_written {fetch : Content.Fetch} : ∀ (tree : Terrane.Node),
    representable tree = true →
    (∀ stored ∈ nodesOf tree, fetch (idOf stored) = some (encode stored)) →
    ∀ entries, tree = .dir entries → ∀ fuel, depth tree ≤ fuel →
      assemble fetch fuel (rootOf (itemsOf entries)) = some entries := by
  intro tree
  induction tree using Tree.Node.induct with
  | file => intro _ _ entries h; cases h
  | symlink => intro _ _ entries h; cases h
  | dir es ih =>
    intro ok held entries h fuel enough
    cases h
    obtain ⟨fuel, rfl⟩ : ∃ f, fuel = f + 1 := ⟨fuel - 1, by simp only [depth] at enough; omega⟩
    simp only [depth] at enough
    have own : ∀ l ∈ levels (itemsOf es), ∀ stored ∈ l,
        fetch (idOf stored) = some (encode stored) := fun l member stored inLevel =>
      held stored (by
        simp only [nodesOf, List.mem_append]
        exact Or.inr (List.mem_flatten.mpr ⟨l, member, inLevel⟩))
    have each : ∀ e ∈ es, entryNode (assemble fetch fuel) (e.1, entryOf e.2) = some (id e) := by
      intro e member
      obtain ⟨name, child⟩ := e
      cases child with
      | file => rfl
      | symlink => rfl
      | dir below =>
        have deep : depth (.dir below) ≤ depthEntries es := depth_le member
        have read := ih name (.dir below) member (representable_entry ok member)
          (fun stored inChild => held stored (by
            simp only [nodesOf, List.mem_append]
            exact Or.inl (mem_nodesOfEntries.mpr ⟨_, member, inChild⟩)))
          below rfl fuel (by omega)
        simp [entryNode, entryOf, read]
    simp only [assemble, dirItems_written (levels_valid_of ok) own, Option.bind_some]
    rw [itemsOf_eq_map, traverse_map each, List.map_id]

/-- Under collision-freedom, assembling a representable tree's root
identifier from any source returns its entries or nothing. -/
theorem assemble_sound (free : CollisionFree Ident.id) {fetch : Content.Fetch} :
    ∀ (tree : Terrane.Node), representable tree = true →
    ∀ entries, tree = .dir entries → ∀ fuel found,
      assemble fetch fuel (rootOf (itemsOf entries)) = some found → found = entries := by
  intro tree
  induction tree using Tree.Node.induct with
  | file => intro _ entries h; cases h
  | symlink => intro _ entries h; cases h
  | dir es ih =>
    intro ok entries h fuel found read
    cases h
    cases fuel with
    | zero => cases read
    | succ fuel =>
      simp only [assemble, Option.bind_eq_some_iff] at read
      obtain ⟨items, readItems, readEntries⟩ := read
      have same := dirItems_sound free (levels_valid_of ok) readItems
      rw [same, itemsOf_eq_map] at readEntries
      rw [traverse_unique (h := id) readEntries, List.map_id]
      intro e member got readEntry
      obtain ⟨name, child⟩ := e
      cases child with
      | file => exact (Option.some.inj readEntry).symm
      | symlink => exact (Option.some.inj readEntry).symm
      | dir below =>
        simp only [entryOf, entryNode, Option.map_eq_some_iff] at readEntry
        obtain ⟨entries, readBelow, rfl⟩ := readEntry
        rw [ih name (.dir below) member (representable_entry ok member) below rfl fuel entries
          readBelow]
        rfl

/-- A source that holds exactly the given nodes, each under its
identifier. -/
def sourceOf (nodes : List Stored) : Content.Fetch :=
  fun id => (nodes.find? fun stored => idOf stored == id).map encode

/-- Under collision-freedom, `sourceOf` holds each of its nodes. -/
theorem sourceOf_holds (free : CollisionFree Ident.id) {nodes : List Stored} {stored : Stored}
    (member : stored ∈ nodes) : sourceOf nodes (idOf stored) = some (encode stored) := by
  unfold sourceOf
  cases found : nodes.find? fun other => idOf other == idOf stored with
  | none =>
    have absent := List.find?_eq_none.mp found stored member
    simp at absent
  | some other =>
    have same : idOf other = idOf stored := by simpa using List.find?_some found
    simp [(free _ _ _ _ same).2]

/-! ## The theorems an implementation relies on -/

/-- Merkle soundness. Under collision-freedom, two representable directories
with the same root identifier are the same directory, at every depth. An
implementation may therefore treat equal identifiers as equal subtrees: diff
and merge skip them without reading them. -/
theorem rootId_injective (free : CollisionFree Ident.id) {a b : Tree.Entries}
    (okA : representable (.dir a) = true) (okB : representable (.dir b) = true)
    (same : rootId (.dir a) = rootId (.dir b)) : a = b := by
  have read := assemble_written (fetch := sourceOf (nodesOf (.dir a))) (.dir a) okA
    (fun stored member => sourceOf_holds free member) a rfl _ (Nat.le_refl _)
  have shared : rootOf (itemsOf a) = rootOf (itemsOf b) := same
  rw [shared] at read
  exact assemble_sound free (.dir b) okB b rfl _ a read

/-- Reading a tree back from a source that holds its written nodes returns
the tree. -/
theorem load_written {fetch : Digest → Option Bytes} {entries : Tree.Entries}
    (canon : Tree.Canonical (.dir entries)) (ok : representable (.dir entries) = true)
    (holds : ∀ o ∈ written (.dir entries), fetch o.id = some o.body) {fuel : Nat}
    (enough : depth (.dir entries) ≤ fuel) :
    load fetch (rootId (.dir entries)) fuel = some (.dir entries) := by
  have read := assemble_written (fetch := fetch) (.dir entries) ok
    (fun stored member => holds (object stored) (List.mem_map_of_mem member)) entries rfl fuel enough
  have canonical := (Tree.canonical_iff _).mpr canon
  simp only [load, rootId, read, Option.bind_some, canonical, ok, Bool.and_self, decide_true,
    ↓reduceIte]

/-- Whatever `load` returns is a canonical, representable directory whose
root identifier is the identifier asked for. A source cannot make `load`
return a tree under an identifier that is not that tree's. -/
theorem load_exact {fetch : Digest → Option Bytes} {id : Digest} {fuel : Nat} {tree : Terrane.Node}
    (h : load fetch id fuel = some tree) :
    Tree.Canonical tree ∧ representable tree = true ∧ rootId tree = id := by
  simp only [load, Option.bind_eq_some_iff] at h
  obtain ⟨entries, _, checked⟩ := h
  split at checked
  · next ok =>
    cases checked
    simp only [Bool.and_eq_true, decide_eq_true_eq] at ok
    exact ⟨(Tree.canonical_iff _).mp ok.1.1, ok.1.2, ok.2⟩
  · cases checked

/-- Under collision-freedom, loading a representable tree's root identifier
from any source, honest or not, returns that tree or nothing: never a wrong
tree. A node that does not hash to its identifier, does not decode, or does
not match its parent's item makes the read fail. -/
theorem load_sound (free : CollisionFree Ident.id) {fetch : Digest → Option Bytes}
    {entries : Tree.Entries} (ok : representable (.dir entries) = true) {fuel : Nat}
    {tree : Terrane.Node} (h : load fetch (rootId (.dir entries)) fuel = some tree) :
    tree = .dir entries := by
  simp only [load, Option.bind_eq_some_iff] at h
  obtain ⟨found, read, checked⟩ := h
  split at checked
  · cases checked
    rw [assemble_sound free (.dir entries) ok entries rfl fuel found read]
  · cases checked

end Terrane.Format.Node
