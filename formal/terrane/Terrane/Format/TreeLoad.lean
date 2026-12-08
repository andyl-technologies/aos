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

/-- Constructive collision extractor: whatever is fetched under a valid node's
identifier is that node, or exhibits a `Blake3Collision`. -/
theorem node_sound {fetch : Content.Fetch} {stored found : Stored}
    (valid : layout.Valid stored) (h : node fetch (idOf stored) = some found) :
    found = stored ∨ Blake3Collision := by
  have ⟨same, validFound⟩ := node_some h
  rcases Ident.collisionFree same with hEq | hColl
  · exact .inl (layout.encode_injective validFound valid hEq.2)
  · exact .inr hColl

private theorem traverse_unique_or {α β γ : Type} {g : α → γ} {f : γ → Option β} {h : α → β} {P : Prop} :
    ∀ {xs : List α} {ys : List β}, traverse f (xs.map g) = some ys →
      (∀ x ∈ xs, ∀ y, f (g x) = some y → y = h x ∨ P) →
      ys = xs.map h ∨ P
  | [], ys, read, _ => by
    simp only [List.map_nil, traverse, Option.some.injEq] at read
    exact .inl read.symm
  | x :: rest, ys, read, eq => by
    simp only [List.map_cons, traverse] at read
    cases hy : f (g x) with
    | none => simp [hy] at read
    | some y =>
      cases hzs : traverse f (rest.map g) with
      | none => simp [hy, hzs] at read
      | some zs =>
        simp only [hy, hzs, Option.some.injEq] at read
        subst read
        rcases eq x List.mem_cons_self y hy with rfl | hP
        · rcases traverse_unique_or hzs (fun a ha b hb => eq a (List.mem_cons_of_mem _ ha) b hb) with
            rfl | hP
          · exact .inl rfl
          · exact .inr hP
        · exact .inr hP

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

/-- Constructive collision extractor: reading beneath a covering node from any
source returns the covered items, returns nothing, or exhibits a `Blake3Collision`. -/
theorem itemsAt_sound {W : Stored → Prop}
    (valid : ∀ stored, W stored → layout.Valid stored) {fetch : Content.Fetch} :
    ∀ {stored : Stored} {items : List Item}, Covers W stored items →
      ∀ (fuel : Nat) (found : List Item),
        itemsAt fetch fuel stored = some found → found = items ∨ Blake3Collision := by
  intro stored items covers
  induction covers with
  | leaf items _ =>
    intro fuel found h
    rw [itemsAt_leaf] at h
    exact .inl (Option.some.inj h).symm
  | inner level parts _ _ covered ih =>
    intro fuel found h
    cases fuel with
    | zero => cases h
    | succ fuel =>
      simp only [itemsAt, Option.map_eq_some_iff] at h
      obtain ⟨lists, read, rfl⟩ := h
      have hLists : lists = parts.map Prod.snd ∨ Blake3Collision := by
        refine traverse_unique_or (h := fun p : Stored × List Item => p.2) read ?_
        intro p member got readChild
        obtain ⟨fetched, isNode, _, _, beneath⟩ := child_some readChild
        rcases node_sound (valid p.1 (covered p member).here) isNode with same | hColl
        · rw [same] at beneath
          exact ih p member fuel got beneath
        · exact .inr hColl
      rcases hLists with rfl | hColl
      · exact .inl rfl
      · exact .inr hColl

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

/-- Constructive collision extractor: reading a directory's root identifier
from any source returns its items, returns nothing, or exhibits a `Blake3Collision`. -/
theorem dirItems_sound {fetch : Content.Fetch} {items : List Item}
    (valid : ∀ l ∈ levels items, ∀ stored ∈ l, layout.Valid stored) {found : List Item}
    (h : dirItems fetch (rootOf items) = some found) : found = items ∨ Blake3Collision := by
  have covers : Covers (fun stored => layout.Valid stored) (top items) items :=
    top_covers items valid
  simp only [dirItems, Option.bind_eq_some_iff] at h
  obtain ⟨root, fetched, read⟩ := h
  rcases node_sound covers.here fetched with same | hColl
  · rw [same] at read
    exact itemsAt_sound (fun _ ok => ok) covers _ _ read
  · exact .inr hColl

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

/-- Constructive collision extractor: assembling a representable tree's root
identifier from any source returns its entries, returns nothing, or exhibits a
`Blake3Collision`. -/
theorem assemble_sound {fetch : Content.Fetch} :
    ∀ (tree : Terrane.Node), representable tree = true →
    ∀ entries, tree = .dir entries → ∀ fuel found,
      assemble fetch fuel (rootOf (itemsOf entries)) = some found →
        found = entries ∨ Blake3Collision := by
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
      rcases dirItems_sound (levels_valid_of ok) readItems with same | hColl
      · rw [same, itemsOf_eq_map] at readEntries
        have hFound : found = es.map id ∨ Blake3Collision := by
          refine traverse_unique_or (h := id) readEntries ?_
          intro e member got readEntry
          obtain ⟨name, child⟩ := e
          cases child with
          | file => exact .inl (Option.some.inj readEntry).symm
          | symlink => exact .inl (Option.some.inj readEntry).symm
          | dir below =>
            simp only [entryOf, entryNode, Option.map_eq_some_iff] at readEntry
            obtain ⟨entries, readBelow, rfl⟩ := readEntry
            rcases ih name (.dir below) member (representable_entry ok member) below rfl fuel
              entries readBelow with rfl | hColl
            · exact .inl rfl
            · exact .inr hColl
        rcases hFound with hEq | hColl
        · exact .inl (by simpa [List.map_id] using hEq)
        · exact .inr hColl
      · exact .inr hColl

/-- A source that holds exactly the given nodes, each under its
identifier. -/
def sourceOf (nodes : List Stored) : Content.Fetch :=
  fun id => (nodes.find? fun stored => idOf stored == id).map encode

/-- Constructive collision extractor: `sourceOf` holds each of its nodes, or
two nodes in `nodes` collide under BLAKE3. -/
theorem sourceOf_holds {nodes : List Stored} {stored : Stored}
    (member : stored ∈ nodes) :
    sourceOf nodes (idOf stored) = some (encode stored) ∨ Blake3Collision := by
  unfold sourceOf
  cases found : nodes.find? fun other => idOf other == idOf stored with
  | none =>
    have absent := List.find?_eq_none.mp found stored member
    simp at absent
  | some other =>
    have same : idOf other = idOf stored := by simpa using List.find?_some found
    rcases Ident.collisionFree same with hEq | hColl
    · exact .inl (by simp [hEq.2])
    · exact .inr hColl

/-! ## The theorems an implementation relies on -/

/-- Merkle soundness (constructive collision extractor). Two representable
directories with the same root identifier are either the same directory at
every depth, or constructively exhibit a `Blake3Collision`. An implementation
may therefore treat equal identifiers as equal subtrees: diff and merge skip
them without reading them. -/
theorem rootId_injective {a b : Tree.Entries}
    (okA : representable (.dir a) = true) (okB : representable (.dir b) = true)
    (same : rootId (.dir a) = rootId (.dir b)) : a = b ∨ Blake3Collision := by
  let nodes := nodesOf (.dir a)
  cases hAll : nodes.all (fun stored => sourceOf nodes (idOf stored) == some (encode stored)) with
  | false =>
    obtain ⟨stored, member, hBad⟩ := List.all_eq_false.mp hAll
    rcases sourceOf_holds (nodes := nodes) member with hOk | hColl
    · simp [hOk] at hBad
    · exact .inr hColl
  | true =>
    have hHeld : ∀ stored ∈ nodes, sourceOf nodes (idOf stored) = some (encode stored) := by
      intro stored member
      exact beq_iff_eq.mp (List.all_eq_true.mp hAll stored member)
    have read := assemble_written (fetch := sourceOf nodes) (.dir a) okA hHeld a rfl _
      (Nat.le_refl _)
    have shared : rootOf (itemsOf a) = rootOf (itemsOf b) := same
    rw [shared] at read
    exact assemble_sound (.dir b) okB b rfl _ a read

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

/-- Constructive collision extractor: loading a representable tree's root
identifier from any source, honest or not, returns that tree, returns nothing,
or exhibits a `Blake3Collision`. -/
theorem load_sound {fetch : Digest → Option Bytes}
    {entries : Tree.Entries} (ok : representable (.dir entries) = true) {fuel : Nat}
    {tree : Terrane.Node} (h : load fetch (rootId (.dir entries)) fuel = some tree) :
    tree = .dir entries ∨ Blake3Collision := by
  simp only [load, Option.bind_eq_some_iff] at h
  obtain ⟨found, read, checked⟩ := h
  split at checked
  · cases checked
    rcases assemble_sound (.dir entries) ok entries rfl fuel found read with hEq | hColl
    · exact .inl (congrArg Terrane.Node.dir hEq)
    · exact .inr hColl
  · cases checked

/-! ## Content-size verification on load -/

/-- The actual byte length of a file's content reference, obtained by reading
and verifying the content through `Content.read`. -/
def contentSizeOf (p : Chunker.Profile) (hash : Hash) (codec : Content.Codec)
    (fetch : Content.Fetch) (ref : ContentRef) : Option Nat :=
  (Content.read p hash codec fetch ref).map List.length

/-- Fast metadata-only content-size pre-check (strictly weaker than
`contentSizeOf`, since it does not fetch or verify chunk bodies):
* for an inline chunk, fetches and verifies the chunk hash and checks
  `b.length ≤ p.min`;
* for a chunked file, fetches and verifies the manifest object, decodes it,
  checks `m.shaped p` (chunk lengths sum to `m.size` and `p.min < m.size`), and
  returns `m.size` without fetching chunk bodies. -/
def manifestOrChunkSize (p : Chunker.Profile) (hash : Hash) (codec : Content.Codec)
    (fetch : Content.Fetch) : ContentRef → Option Nat
  | .inline id =>
    (Content.fetchVerified hash fetch .chunk id).bind fun b =>
      if b.length ≤ p.min then some b.length else none
  | .chunked id =>
    (Content.fetchVerified hash fetch .manifest id).bind fun b =>
      (codec.decode b).bind fun m =>
        if m.shaped p then some m.size else none

/-- Full content verification (`contentSizeOf`) implies the fast metadata
pre-check (`manifestOrChunkSize`) returns the exact same byte length. -/
theorem contentSizeOf_implies_manifestOrChunkSize (p : Chunker.Profile) (hash : Hash)
    (codec : Content.Codec) (fetch : Content.Fetch) {ref : ContentRef} {n : Nat}
    (h : contentSizeOf p hash codec fetch ref = some n) :
    manifestOrChunkSize p hash codec fetch ref = some n := by
  cases ref with
  | inline id =>
    simp only [contentSizeOf, Content.read, Option.map_eq_some_iff, Option.bind_eq_some_iff] at h
    obtain ⟨bytes, ⟨b, hFetch, hIf⟩, rfl⟩ := h
    split at hIf
    · next hLe =>
      cases hIf
      simp [manifestOrChunkSize, hFetch, hLe]
    · simp at hIf
  | chunked id =>
    simp only [contentSizeOf, Content.read, Option.map_eq_some_iff, Option.bind_eq_some_iff] at h
    obtain ⟨bytes, ⟨b, hFetch, m, hDec, chunks, hChunks, hIf⟩, rfl⟩ := h
    split at hIf
    · next hWf =>
      cases hIf
      have hShaped : m.shaped p = true := by
        simp only [Content.Manifest.wellFormed, Bool.and_eq_true] at hWf
        exact hWf.1.1
      have hEqSize : m.size = chunks.flatten.length := by
        have hMp := Content.wellFormed_mp hWf
        rw [hMp.1]
        simp [Content.Manifest.of]
      simp only [manifestOrChunkSize, hFetch, hDec, hShaped, Option.bind_some, ↓reduceIte,
        Option.some.injEq]
      exact hEqSize
    · simp at hIf

/-- `manifestOrChunkSize` rejects ANY unshaped manifest (`m.shaped p = false`,
such as a corrupt manifest claiming a non-zero size with an empty chunk list
`[]`, or any zero-length / out-of-bounds chunk). -/
theorem manifestOrChunkSize_rejects_unshaped (p : Chunker.Profile) (hash : Hash)
    (codec : Content.Codec) (fetch : Content.Fetch) {id : Digest} {b : Bytes}
    {m : Content.Manifest}
    (hDec : codec.decode b = some m)
    (hUnshaped : m.shaped p = false)
    (hFetch : Content.fetchVerified hash fetch .manifest id = some b) :
    manifestOrChunkSize p hash codec fetch (.chunked id) = none := by
  simp [manifestOrChunkSize, hFetch, hDec, hUnshaped]

/-- Any tree that is `SizeConsistent` under `manifestOrChunkSize` automatically
satisfies `Tree.RefKindConsistent p.min` (`.inline` iff `size ≤ p.min`,
`.chunked` iff `p.min < size`). -/
theorem sizeConsistent_manifestOrChunkSize_implies_refKindConsistent (p : Chunker.Profile)
    (hash : Hash) (codec : Content.Codec) (fetch : Content.Fetch) {tree : Terrane.Node}
    (ok : Tree.SizeConsistent (manifestOrChunkSize p hash codec fetch) tree) :
    Tree.RefKindConsistent p.min tree := by
  induction ok with
  | file executable size content hSize =>
    cases content with
    | inline id =>
      simp only [manifestOrChunkSize, Option.bind_eq_some_iff] at hSize
      obtain ⟨b, _, hIf⟩ := hSize
      split at hIf
      · next hLe =>
        cases hIf
        exact .fileInline executable b.length id hLe
      · simp at hIf
    | chunked id =>
      simp only [manifestOrChunkSize, Option.bind_eq_some_iff] at hSize
      obtain ⟨b, _, m, _, hIf⟩ := hSize
      split at hIf
      · next hShaped =>
        cases hIf
        have hLarge : p.min < m.size := by
          simp only [Content.Manifest.shaped, Bool.and_eq_true, decide_eq_true_eq] at hShaped
          exact hShaped.1.1.2
        exact .fileChunked executable m.size id hLarge
      · simp at hIf
  | symlink target => exact .symlink target
  | dir es _ ih => exact .dir es ih

/-- Any tree that is `SizeConsistent` under full `contentSizeOf` automatically
satisfies `Tree.RefKindConsistent p.min`. -/
theorem sizeConsistent_contentSizeOf_implies_refKindConsistent (p : Chunker.Profile)
    (hash : Hash) (codec : Content.Codec) (fetch : Content.Fetch) {tree : Terrane.Node}
    (ok : Tree.SizeConsistent (contentSizeOf p hash codec fetch) tree) :
    Tree.RefKindConsistent p.min tree := by
  have hFast : Tree.SizeConsistent (manifestOrChunkSize p hash codec fetch) tree := by
    induction ok with
    | file executable size content hSize =>
      exact .file executable size content (contentSizeOf_implies_manifestOrChunkSize p hash codec fetch hSize)
    | symlink target => exact .symlink target
    | dir es _ ih => exact .dir es ih
  exact sizeConsistent_manifestOrChunkSize_implies_refKindConsistent p hash codec fetch hFast

mutual

/-- Decides `Tree.SizeConsistent contentSize`: checks that every file node in
the tree reports the exact byte length returned by `contentSize`. -/
def verifySizes (contentSize : ContentRef → Option Nat) : Terrane.Node → Bool
  | .file _ size content => contentSize content == some size
  | .symlink _ => true
  | .dir es => verifySizesEntries contentSize es

/-- Decides `SizeConsistent` on every entry of a directory. -/
def verifySizesEntries (contentSize : ContentRef → Option Nat) : Tree.Entries → Bool
  | [] => true
  | (_, x) :: rest => verifySizes contentSize x && verifySizesEntries contentSize rest

end

/-- Loads a directory tree with `load` and additionally requires every file
node's declared `size` to match `contentSize`. -/
def loadWithSizes (fetch : Digest → Option Bytes) (contentSize : ContentRef → Option Nat)
    (id : Digest) (fuel : Nat) : Option Terrane.Node :=
  (load fetch id fuel).filter (verifySizes contentSize)

/-- `verifySizes` decides `Tree.SizeConsistent`. -/
theorem verifySizes_iff (contentSize : ContentRef → Option Nat) (tree : Terrane.Node) :
    verifySizes contentSize tree = true ↔ Tree.SizeConsistent contentSize tree := by
  induction tree using Tree.Node.induct with
  | file executable size content =>
    simp only [verifySizes, beq_iff_eq]
    constructor
    · intro h; exact .file executable size content h
    · intro h; cases h with | file _ _ _ ok => exact ok
  | symlink target =>
    simp [verifySizes, Tree.SizeConsistent.symlink]
  | dir es ih =>
    have entries : verifySizesEntries contentSize es = true ↔
        ∀ n x, (n, x) ∈ es → Tree.SizeConsistent contentSize x := by
      induction es with
      | nil => simp [verifySizesEntries]
      | cons head tail ihTail =>
        obtain ⟨n, x⟩ := head
        have hx := ih n x List.mem_cons_self
        have ht := ihTail fun m y hm => ih m y (List.mem_cons_of_mem _ hm)
        simp only [verifySizesEntries, Bool.and_eq_true, hx, ht]
        constructor
        · rintro ⟨okHead, okTail⟩ m y hm
          rcases List.mem_cons.mp hm with eq | inTail
          · cases eq; exact okHead
          · exact okTail m y inTail
        · intro all
          exact ⟨all n x List.mem_cons_self, fun m y hm => all m y (List.mem_cons_of_mem _ hm)⟩
    simp only [verifySizes, entries]
    constructor
    · intro all; exact .dir es all
    · intro ok; cases ok with | dir _ nodes => exact nodes

/-- Whatever `loadWithSizes` returns is canonical, representable, has root
identifier `id`, and is `Tree.SizeConsistent contentSize`. -/
theorem loadWithSizes_exact {fetch : Digest → Option Bytes}
    {contentSize : ContentRef → Option Nat} {id : Digest} {fuel : Nat} {tree : Terrane.Node}
    (h : loadWithSizes fetch contentSize id fuel = some tree) :
    Tree.Canonical tree ∧ representable tree = true ∧ rootId tree = id ∧
      Tree.SizeConsistent contentSize tree := by
  simp only [loadWithSizes, Option.filter_eq_some_iff] at h
  obtain ⟨loaded, verified⟩ := h
  obtain ⟨canon, rep, root⟩ := load_exact loaded
  exact ⟨canon, rep, root, (verifySizes_iff contentSize tree).mp verified⟩

/-- Constructive collision extractor: `loadWithSizes` on a representable tree's
root identifier returns that tree (verified to be `SizeConsistent`), returns
nothing, or exhibits a `Blake3Collision`. -/
theorem loadWithSizes_sound {fetch : Digest → Option Bytes}
    {contentSize : ContentRef → Option Nat} {entries : Tree.Entries}
    (ok : representable (.dir entries) = true) {fuel : Nat} {tree : Terrane.Node}
    (h : loadWithSizes fetch contentSize (rootId (.dir entries)) fuel = some tree) :
    (tree = .dir entries ∧ Tree.SizeConsistent contentSize tree) ∨ Blake3Collision := by
  simp only [loadWithSizes, Option.filter_eq_some_iff] at h
  obtain ⟨loaded, verified⟩ := h
  rcases load_sound ok loaded with hEq | hColl
  · exact .inl ⟨hEq, (verifySizes_iff contentSize tree).mp verified⟩
  · exact .inr hColl

/-- `loadWithSizes` rejects any tree containing a file whose declared `size`
disagrees with `contentSize content`. -/
theorem loadWithSizes_rejects_size_mismatch {fetch : Digest → Option Bytes}
    {contentSize : ContentRef → Option Nat} {id : Digest} {fuel : Nat} {tree : Terrane.Node}
    {path : Path} {executable : Bool} {size : Nat} {content : ContentRef}
    (found : Tree.lookup tree path = some (.file executable size content))
    (mismatch : contentSize content ≠ some size) :
    loadWithSizes fetch contentSize id fuel ≠ some tree := by
  intro h
  have ok := (loadWithSizes_exact h).2.2.2.lookup found
  cases ok with
  | file _ _ _ eq => exact mismatch eq

end Terrane.Format.Node
