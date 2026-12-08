import Terrane.Ident
import Terrane.Prolly
import Terrane.Content
import Terrane.Format.Node

/-!
# Writing a tree: the cut rule and the root identifier

`Terrane.Format.Node` fixes the bytes of one directory node. This module
fixes which nodes a directory is written as, and with that the directory's
root identifier: the value a commit records as its tree and a `dir` entry
holds for a child directory. Reading is in `Terrane.Format.TreeLoad`.

## The cut rule

The shape is `Prolly.build profile`, where `profile` has at most 1024 items
per node, natural cuts at levels 0 to 7, and

```text
boundary L name = u32le(first 4 bytes of BLAKE3-256("terrane-boundary-v1" ++ [0x00] ++ [L] ++ name)) < 2^32 / 64
```

so one name in 64 ends its node, at each level independently. `[L]` is the
level as one byte.

## Writing

`rootId` of a directory: replace each entry by its stored form (a child
directory by its own `rootId`, computed first), cut the entries into leaf
nodes, and stack inner levels until one node remains (`levels`). Each inner
item is its child's `summary`: the child's last name, its identifier, and
the number of entries beneath it. The root identifier is the last node's
identifier. The empty directory is one empty leaf.

`written` lists every node object of a tree, each after the objects it
names, the root last. File chunks and manifests are written by the content
store (`Format.Manifest.store`), not here.

A tree is `representable` when every number in it can be written: file sizes,
name lengths, and twice each directory's entry count are below 2^64, symlink
targets are at most `Format.Node.maxSymlinkTarget` (4095) bytes, and
identifiers are 32 bytes. Every tree an implementation can hold is.

## What an implementer must do

Compute the root identifier as `rootId` does. An edit rewrites only the
nodes whose items changed and their ancestors (`Prolly.cut_edit`); the
result must equal what `rootId` gives for the edited tree, because readers
recompute it.

## Theorems

* `levels_shape`: the nodes written are laid out as `Prolly.build` says.
* `levels_top`: the top level is one node, the root.
* `levels_bounded`, `written_bounded`: no node holds more than 1024 items.
* `levels_valid`, `levels_valid_of`: every node written for a representable
  tree is a valid node.
* `rootId_denote`: the root identifier is a function of what the directory
  contains.

That equal root identifiers mean equal directories (`rootId_injective`) is
proved in `Terrane.Format.TreeLoad`, by reading one tree's nodes back.
-/

namespace Terrane.Format.Node

/-! ## The shape -/

/-- The domain string of the cut rule's hash. -/
def boundaryDomain : Bytes := Ident.ascii "terrane-boundary-v1"

/-- The number four bytes denote, least significant first. -/
def u32le (bytes : Bytes) : Nat :=
  (bytes.take 4).foldr (fun b acc => b.toNat + 256 * acc) 0

/-- Whether a name is a natural cut at a level: the first four bytes of the
BLAKE3 digest of the domain, a zero byte, the level as one byte, and the
name, read as a little-endian number, are below 2^32 / 64. -/
def boundary (level : Nat) (name : Bytes) : Bool :=
  decide (u32le (Blake3.hash256 (boundaryDomain ++ 0x00 :: UInt8.ofNat level :: name)) < 67108864)

/-- The shape parameters of every directory: at most 1024 items per node,
natural cuts at levels 0 to 7, and `boundary`. -/
def profile : Prolly.Profile := ⟨1024, 8, boundary⟩

/-- A node's identifier. -/
def idOf (node : Stored) : Digest :=
  Ident.id .node (encode node)

/-- What a parent holds for a node: its last name, its identifier, and its
count. -/
def summary (node : Stored) : Child :=
  ⟨Prolly.lastName node.names, idOf node, node.count⟩

/-- The leaf nodes of a directory's items: one empty node for an empty
directory, otherwise the cut of the items at level 0. -/
def leaves (items : List Item) : List Stored :=
  match items with
  | [] => [.leaf []]
  | _ :: _ => (Prolly.cut profile.limit (fun item => profile.ends 0 item.1) items).map .leaf

/-- The nodes of the level above `level`, given that level's nodes: the cut
of their summaries. -/
def above (level : Nat) (nodes : List Stored) : List Stored :=
  (Prolly.cut profile.limit (fun c : Child => profile.ends (level + 1) c.lastName)
    (nodes.map summary)).map (.inner (level + 1))

/-- Stacks levels on `nodes`, the nodes of `level`, until one has a single
node. `fuel` bounds the levels added. -/
def stack : Nat → Nat → List Stored → List (List Stored)
  | 0, _, nodes => [nodes]
  | fuel + 1, level, nodes =>
    if nodes.length ≤ 1 then [nodes] else nodes :: stack fuel (level + 1) (above level nodes)

/-- Every node of one directory, level by level: leaves first, root last. -/
def levels (items : List Item) : List (List Stored) :=
  stack (profile.naturalLevels + items.length) 0 (leaves items)

/-- The root node of a directory's items. -/
def top (items : List Item) : Stored :=
  ((levels items).getLast?.bind List.head?).getD (.leaf [])

/-- The root identifier of a directory's items. -/
def rootOf (items : List Item) : Digest :=
  idOf (top items)

/-- The item names of the leaves are the level-0 shape. -/
theorem leaves_names (items : List Item) :
    (leaves items).map Stored.names = Prolly.leaves profile (items.map (·.1)) := by
  cases items with
  | nil => rfl
  | cons first rest =>
    simp only [leaves, Prolly.leaves, List.map_cons, List.map_map]
    rw [← List.map_cons (f := fun item : Item => item.1), Prolly.cut_map]
    rfl

/-- The item names of the next level are the next level of the shape. -/
theorem above_names (level : Nat) (nodes : List Stored) :
    (above level nodes).map Stored.names =
      Prolly.cut profile.limit (profile.ends (level + 1))
        ((nodes.map Stored.names).map Prolly.lastName) := by
  have summaries : (nodes.map Stored.names).map Prolly.lastName =
      (nodes.map summary).map (·.lastName) := by
    simp [summary]
  rw [summaries, Prolly.cut_map, above, List.map_map]
  rfl

/-- The item names of a stack are the stacked shape. -/
theorem stack_names : ∀ (fuel level : Nat) (nodes : List Stored),
    (stack fuel level nodes).map (·.map Stored.names) =
      Prolly.stack profile fuel level (nodes.map Stored.names) := by
  intro fuel
  induction fuel with
  | zero => intro level nodes; rfl
  | succ fuel ih =>
    intro level nodes
    simp only [stack, Prolly.stack, List.length_map]
    split
    · rfl
    · simp only [List.map_cons, ih, above_names]

/-- The nodes written for a directory are laid out exactly as `Prolly.build`
lays out its names: same levels, same nodes, same items in each. -/
theorem levels_shape (items : List Item) :
    (levels items).map (·.map Stored.names) = Prolly.build profile (items.map (·.1)) := by
  simp only [levels, Prolly.build, stack_names, leaves_names, List.length_map]

/-- The top level of a directory is a single node, and it is `top`. -/
theorem levels_top (items : List Item) : (levels items).getLast? = some [top items] := by
  obtain ⟨root, last⟩ := Prolly.build_root profile (by decide) (items.map (·.1))
  rw [← levels_shape, List.getLast?_map] at last
  cases found : (levels items).getLast? with
  | none => simp [found] at last
  | some level =>
    simp only [found, Option.map_some, Option.some.injEq] at last
    cases level with
    | nil => cases last
    | cons node rest =>
      cases rest with
      | nil => simp [top, found]
      | cons _ _ => cases last

/-- The bottom level of a stack is the level it was built on. -/
theorem stack_head (fuel level : Nat) (nodes : List Stored) :
    ∃ rest, stack fuel level nodes = nodes :: rest := by
  cases fuel with
  | zero => exact ⟨[], rfl⟩
  | succ fuel =>
    simp only [stack]
    split
    · exact ⟨[], rfl⟩
    · exact ⟨_, rfl⟩

/-- A property that the first level has and that passes from each level to
the next holds at every level of a stack. -/
theorem stack_all (good : Nat → List Stored → Prop)
    (step : ∀ level nodes, good level nodes → good (level + 1) (above level nodes)) :
    ∀ (fuel level : Nat) (nodes : List Stored), good level nodes →
      ∀ l ∈ stack fuel level nodes, ∃ k, k ≤ level + fuel ∧ good k l := by
  intro fuel
  induction fuel with
  | zero =>
    intro level nodes first l member
    simp only [stack, List.mem_singleton] at member
    exact ⟨level, by omega, member ▸ first⟩
  | succ fuel ih =>
    intro level nodes first l member
    simp only [stack] at member
    split at member
    · simp only [List.mem_singleton] at member
      exact ⟨level, by omega, member ▸ first⟩
    · rcases List.mem_cons.mp member with rfl | later
      · exact ⟨level, by omega, first⟩
      · obtain ⟨k, bound, ok⟩ := ih (level + 1) _ (step level nodes first) l later
        exact ⟨k, by omega, ok⟩

/-- An item of a node of a cut is an item of the level. -/
theorem mem_of_cut {α : Type} {limit : Nat} {ends : α → Bool} {items group : List α} {x : α}
    (inCut : group ∈ Prolly.cut limit ends items) (member : x ∈ group) : x ∈ items := by
  rw [← Prolly.cut_flatten limit ends items]
  exact List.mem_flatten.mpr ⟨group, inCut, member⟩

/-- No node of any level of a directory holds more than 1024 items. -/
theorem levels_bounded (items : List Item) :
    ∀ l ∈ levels items, ∀ node ∈ l, node.names.length ≤ 1024 := by
  intro l member
  have positive : 0 < profile.limit := by decide
  obtain ⟨_, _, ok⟩ := stack_all (fun _ nodes => ∀ node ∈ nodes, node.names.length ≤ 1024)
    (fun level nodes _ node inAbove => by
      simp only [above, List.mem_map] at inAbove
      obtain ⟨group, inCut, rfl⟩ := inAbove
      have short : group.length ≤ 1024 := Prolly.cut_bounded _ _ positive group inCut
      simpa [Stored.names] using short)
    _ 0 (leaves items)
    (fun node inLeaves => by
      cases items with
      | nil =>
        simp only [leaves, List.mem_singleton] at inLeaves
        simp [inLeaves, Stored.names]
      | cons first rest =>
        simp only [leaves, List.mem_map] at inLeaves
        obtain ⟨group, inCut, rfl⟩ := inLeaves
        have short : group.length ≤ 1024 := Prolly.cut_bounded _ _ positive group inCut
        simpa [Stored.names] using short)
    l member
  exact ok

/-! ## Every written node is valid -/

/-- A node's last name satisfies what all of its names and the empty name
satisfy. -/
theorem lastName_of {P : Bytes → Prop} (empty : P []) {names : List Bytes}
    (all : ∀ n ∈ names, P n) : P (Prolly.lastName names) := by
  unfold Prolly.lastName
  cases last : names.getLast? with
  | none => exact empty
  | some n => exact all n (List.mem_of_getLast? last)

/-- One term of a sum is at most the sum. -/
theorem le_sum {α : Type} (f : α → Nat) : ∀ {xs : List α} {x : α}, x ∈ xs →
    f x ≤ (xs.map f).sum := by
  intro xs
  induction xs with
  | nil => intro x member; cases member
  | cons first rest ih =>
    intro x member
    simp only [List.map_cons, List.sum_cons]
    rcases List.mem_cons.mp member with rfl | inRest
    · omega
    · have := ih inRest
      omega

/-- Summing group by group is summing the whole. -/
theorem sum_groups {α : Type} (f : α → Nat) : ∀ (groups : List (List α)),
    (groups.map fun g => (g.map f).sum).sum = (groups.flatten.map f).sum := by
  intro groups
  induction groups with
  | nil => rfl
  | cons g rest ih => simp [ih, List.sum_append]

/-- Every node written for representable items is valid, when the directory
is small enough for its count and its height to be below 2^64. -/
theorem levels_valid {items : List Item}
    (each : ∀ item ∈ items, item.1.length < Cbor.limit ∧ item.2.Representable)
    (small : 2 * items.length < Cbor.limit) :
    ∀ l ∈ levels items, ∀ node ∈ l, layout.Valid node := by
  have positive : 0 < profile.limit := by decide
  have limit : Cbor.limit = 18446744073709551616 := rfl
  have natural : profile.naturalLevels = 8 := rfl
  let good (k : Nat) (nodes : List Stored) : Prop :=
    (∀ node ∈ nodes, (k < Cbor.limit → node.Representable) ∧
      ∀ n ∈ node.names, n.length < Cbor.limit) ∧
    (nodes.map Stored.count).sum ≤ items.length
  have step : ∀ level nodes, good level nodes → good (level + 1) (above level nodes) := by
    intro level nodes ⟨nodesOk, total⟩
    have child : ∀ group ∈ Prolly.cut profile.limit
        (fun c : Child => profile.ends (level + 1) c.lastName) (nodes.map summary),
        ∀ c ∈ group, c.lastName.length < Cbor.limit ∧ c.id.bytes.length = 32 ∧
          c.count < Cbor.limit := by
      intro group inCut c member
      obtain ⟨node, inNodes, rfl⟩ := List.mem_map.mp (mem_of_cut inCut member)
      have counted := le_sum Stored.count inNodes
      exact ⟨lastName_of (P := fun n => n.length < Cbor.limit) (by simp [limit])
        (nodesOk node inNodes).2, Ident.id_length _ _, by simp only [summary]; omega⟩
    refine ⟨?_, ?_⟩
    · intro node inAbove
      simp only [above, List.mem_map] at inAbove
      obtain ⟨group, inCut, rfl⟩ := inAbove
      have short := Prolly.cut_bounded _ _ positive group inCut
      refine ⟨fun levelSmall => ⟨by omega, levelSmall, lt_limit short, child group inCut⟩, ?_⟩
      intro n member
      simp only [Stored.names, List.mem_map] at member
      obtain ⟨c, inGroup, rfl⟩ := member
      exact (child group inCut c inGroup).1
    · have counts : (above level nodes).map Stored.count =
          (Prolly.cut profile.limit (fun c : Child => profile.ends (level + 1) c.lastName)
            (nodes.map summary)).map fun g => (g.map (·.count)).sum := by
        simp [above, Stored.count]
      rw [counts, sum_groups, Prolly.cut_flatten, List.map_map]
      exact total
  have first : good 0 (leaves items) := by
    cases items with
    | nil =>
      refine ⟨fun node member => ?_, by simp [leaves, Stored.count]⟩
      simp only [leaves, List.mem_singleton] at member
      subst member
      exact ⟨fun _ => ⟨by simp [limit], fun item inItems => nomatch inItems⟩,
        fun n inNames => nomatch inNames⟩
    | cons head rest =>
      refine ⟨fun node member => ?_, ?_⟩
      · simp only [leaves, List.mem_map] at member
        obtain ⟨group, inCut, rfl⟩ := member
        have short := Prolly.cut_bounded _ _ positive group inCut
        refine ⟨fun _ => ⟨lt_limit short, fun item inGroup => each item (mem_of_cut inCut inGroup)⟩,
          ?_⟩
        intro n inNames
        simp only [Stored.names, List.mem_map] at inNames
        obtain ⟨item, inGroup, rfl⟩ := inNames
        exact (each item (mem_of_cut inCut inGroup)).1
      · have counts : (leaves (head :: rest)).map Stored.count =
            (Prolly.cut profile.limit (fun item : Item => profile.ends 0 item.1)
              (head :: rest)).map List.length := by
          simp [leaves, Stored.count]
        rw [counts, ← List.length_flatten, Prolly.cut_flatten]
        exact Nat.le_refl _
  intro l member node inLevel
  obtain ⟨k, bound, nodesOk, _⟩ := stack_all good step _ 0 (leaves items) first l member
  exact valid_of ((nodesOk node inLevel).1 (by omega))

/-! ## Whole trees -/

mutual

/-- The stored form of a node as an entry of its parent directory. A child
directory is written first and held by its root identifier. -/
def entryOf : Terrane.Node → Entry
  | .file executable size content => .file executable size content
  | .symlink target => .symlink target
  | .dir entries => .dir (rootOf (itemsOf entries))

/-- The leaf items of a directory's entries, in the same order. -/
def itemsOf : Tree.Entries → List Item
  | [] => []
  | (name, child) :: rest => (name, entryOf child) :: itemsOf rest

end

/-- The root node identifier of a directory. This is what a commit records
as its tree and what a `dir` entry holds. It is defined for directories; a
commit's tree is always one, and any other node is given the empty
directory's identifier. -/
def rootId : Terrane.Node → Digest
  | .dir entries => rootOf (itemsOf entries)
  | _ => rootOf []

mutual

/-- Every node object of a tree: for a directory, the nodes of each child
directory in entry order, then its own levels from the leaves up. Each node
comes after every node it names, and the last is the root. -/
def nodesOf : Terrane.Node → List Stored
  | .dir entries => nodesOfEntries entries ++ (levels (itemsOf entries)).flatten
  | _ => []

/-- The node objects of every directory among some entries. -/
def nodesOfEntries : Tree.Entries → List Stored
  | [] => []
  | (_, child) :: rest => nodesOf child ++ nodesOfEntries rest

end

/-- A node as the object a store holds: its encoding under its identifier. -/
def object (stored : Stored) : Content.Object :=
  Content.Object.of Ident.id .node (encode stored)

/-- The node objects written for a tree, in an order in which each can be
written after everything it names. File chunks and manifests are written by
the content store, not here. -/
def written (tree : Terrane.Node) : List Content.Object :=
  (nodesOf tree).map object

mutual

/-- Whether a tree can be stored: every size, length, and entry count is
small enough to be written, and every identifier is 32 bytes. Every tree an
implementation can hold passes. -/
def representable : Terrane.Node → Bool
  | .file _ size content =>
    decide (size < Cbor.limit) && decide ((contentId content).bytes.length = 32)
  | .symlink target => decide (target.length ≤ maxSymlinkTarget)
  | .dir entries => decide (2 * entries.length < Cbor.limit) && representableEntries entries

/-- Whether every entry has a name short enough to write and a representable
node. -/
def representableEntries : Tree.Entries → Bool
  | [] => true
  | (name, child) :: rest =>
    decide (name.length < Cbor.limit) && representable child && representableEntries rest

end

/-- A directory's items are its entries with each node in stored form. -/
theorem itemsOf_eq_map (entries : Tree.Entries) :
    itemsOf entries = entries.map fun e => (e.1, entryOf e.2) := by
  induction entries with
  | nil => rfl
  | cons e rest ih =>
    obtain ⟨name, child⟩ := e
    simp [itemsOf, ih]

/-- A directory's nodes include each child's. -/
theorem mem_nodesOfEntries {stored : Stored} : ∀ {entries : Tree.Entries},
    stored ∈ nodesOfEntries entries ↔ ∃ e ∈ entries, stored ∈ nodesOf e.2 := by
  intro entries
  induction entries with
  | nil => simp [nodesOfEntries]
  | cons e rest ih =>
    obtain ⟨name, child⟩ := e
    simp [nodesOfEntries, ih]

/-- Each entry of a representable directory has a short name and a
representable node. -/
theorem representableEntries_iff : ∀ {entries : Tree.Entries},
    representableEntries entries = true ↔
      ∀ e ∈ entries, e.1.length < Cbor.limit ∧ representable e.2 = true := by
  intro entries
  induction entries with
  | nil => simp [representableEntries]
  | cons e rest ih =>
    obtain ⟨name, child⟩ := e
    simp [representableEntries, ih, and_assoc]

/-- The items of a representable directory are representable, and few
enough. -/
theorem itemsOf_representable {entries : Tree.Entries}
    (ok : representable (.dir entries) = true) :
    (∀ item ∈ itemsOf entries, item.1.length < Cbor.limit ∧ item.2.Representable) ∧
      2 * (itemsOf entries).length < Cbor.limit := by
  simp only [representable, Bool.and_eq_true, decide_eq_true_eq, representableEntries_iff] at ok
  rw [itemsOf_eq_map]
  refine ⟨?_, by simpa using ok.1⟩
  intro item member
  obtain ⟨e, inEntries, rfl⟩ := List.mem_map.mp member
  have ⟨nameSmall, nodeOk⟩ := ok.2 e inEntries
  refine ⟨nameSmall, ?_⟩
  obtain ⟨name, child⟩ := e
  cases child with
  | file executable size content =>
    simpa [representable, entryOf, Entry.Representable] using nodeOk
  | symlink target => simpa [representable, entryOf, Entry.Representable] using nodeOk
  | dir below => exact Ident.id_length _ _

/-- Every node written for one directory of a representable tree is valid. -/
theorem levels_valid_of {entries : Tree.Entries} (ok : representable (.dir entries) = true) :
    ∀ l ∈ levels (itemsOf entries), ∀ stored ∈ l, layout.Valid stored :=
  levels_valid (itemsOf_representable ok).1 (itemsOf_representable ok).2

/-- An entry of a representable directory is representable. -/
theorem representable_entry {entries : Tree.Entries} (ok : representable (.dir entries) = true)
    {e : Bytes × Terrane.Node} (member : e ∈ entries) : representable e.2 = true := by
  simp only [representable, Bool.and_eq_true, decide_eq_true_eq, representableEntries_iff] at ok
  exact (ok.2 e member).2

/-- The root identifier is a function of what the directory contains: two
canonical directories that map the same names to the same entries have the
same root identifier, whatever sequence of edits produced each. -/
theorem rootId_denote {a b : Tree.Entries} (canonA : Tree.Canonical (.dir a))
    (canonB : Tree.Canonical (.dir b)) (same : Tree.denote a = Tree.denote b) :
    rootId (.dir a) = rootId (.dir b) := by
  rw [Tree.canonical_unique canonA.sorted canonB.sorted same]

/-- No node written for a tree holds more than 1024 items, and each object
is a node's encoding under its identifier. -/
theorem written_bounded : ∀ (tree : Terrane.Node), ∀ o ∈ written tree,
    ∃ stored, o = object stored ∧ stored.names.length ≤ 1024 := by
  have nodes : ∀ (tree : Terrane.Node), ∀ stored ∈ nodesOf tree, stored.names.length ≤ 1024 := by
    intro tree
    induction tree using Tree.Node.induct with
    | file => intro stored member; cases member
    | symlink => intro stored member; cases member
    | dir es ih =>
      intro stored member
      simp only [nodesOf, List.mem_append, mem_nodesOfEntries, List.mem_flatten] at member
      rcases member with ⟨e, inEntries, inChild⟩ | ⟨l, inLevels, inLevel⟩
      · exact ih e.1 e.2 inEntries stored inChild
      · exact levels_bounded _ l inLevels stored inLevel
  intro tree o member
  obtain ⟨stored, inNodes, rfl⟩ := List.mem_map.mp member
  exact ⟨stored, rfl, nodes tree stored inNodes⟩

/-- Every node in every Prolly level built from items with `≤ 255`-byte names
and representable entries encodes within `Pack.maxDecompressed .node`. -/
theorem levels_fit_pack_limit {items : List Item}
    (each : ∀ item ∈ items, item.1.length ≤ 255 ∧ item.2.Representable) :
    ∀ l ∈ levels items, ∀ node ∈ l, (encode node).length ≤ Pack.maxDecompressed .node := by
  have positive : 0 < profile.limit := by decide
  let good (_ : Nat) (nodes : List Stored) : Prop :=
    ∀ node ∈ nodes, (encode node).length ≤ Pack.maxDecompressed .node ∧
      ∀ n ∈ node.names, n.length ≤ 255
  have step : ∀ level nodes, good level nodes → good (level + 1) (above level nodes) := by
    intro level nodes prev node inAbove
    simp only [above, List.mem_map] at inAbove
    obtain ⟨group, inCut, rfl⟩ := inAbove
    have short : group.length ≤ 1024 := Prolly.cut_bounded _ _ positive group inCut
    have eachChild : ∀ c ∈ group, c.lastName.length ≤ 255 ∧ c.id.bytes.length = 32 := by
      intro c member
      obtain ⟨childNode, inNodes, rfl⟩ := List.mem_map.mp (mem_of_cut inCut member)
      exact ⟨lastName_of (P := fun n => n.length ≤ 255) (by simp) (prev childNode inNodes).2,
        Ident.id_length _ _⟩
    refine ⟨prolly_inner_fits_pack_limit short eachChild, ?_⟩
    intro n hn
    simp only [Stored.names, List.mem_map] at hn
    obtain ⟨c, inGroup, rfl⟩ := hn
    exact (eachChild c inGroup).1
  have first : good 0 (leaves items) := by
    cases items with
    | nil =>
      intro node member
      simp only [leaves, List.mem_singleton] at member
      subst member
      exact ⟨prolly_leaf_fits_pack_limit (by simp) (fun _ h => nomatch h),
        fun _ h => nomatch h⟩
    | cons head rest =>
      intro node member
      simp only [leaves, List.mem_map] at member
      obtain ⟨group, inCut, rfl⟩ := member
      have short : group.length ≤ 1024 := Prolly.cut_bounded _ _ positive group inCut
      have eachItem : ∀ item ∈ group, item.1.length ≤ 255 ∧ item.2.Representable :=
        fun item inGroup => each item (mem_of_cut inCut inGroup)
      refine ⟨prolly_leaf_fits_pack_limit short eachItem, ?_⟩
      intro n hn
      simp only [Stored.names, List.mem_map] at hn
      obtain ⟨item, inGroup, rfl⟩ := hn
      exact (eachItem item inGroup).1
  intro l member node inLevel
  obtain ⟨_, _, ok⟩ := stack_all good step _ 0 (leaves items) first l member
  exact (ok node inLevel).1

/-- Every node object written for a canonical, representable tree encodes
within `Pack.maxDecompressed .node` (16 MiB). -/
theorem nodesOf_fit_pack_limit {tree : Terrane.Node} (canon : Tree.Canonical tree)
    (ok : representable tree = true) :
    ∀ node ∈ nodesOf tree, (encode node).length ≤ Pack.maxDecompressed .node := by
  induction tree using Tree.Node.induct with
  | file => intro node h; cases h
  | symlink => intro node h; cases h
  | dir es ih =>
    intro node member
    simp only [nodesOf, List.mem_append, mem_nodesOfEntries, List.mem_flatten] at member
    rcases member with ⟨e, inEntries, inChild⟩ | ⟨l, inLevels, inLevel⟩
    · exact ih e.1 e.2 inEntries (canon.entry inEntries).2 (representable_entry ok inEntries) node inChild
    · refine levels_fit_pack_limit ?_ l inLevels node inLevel
      intro item inItems
      rw [itemsOf_eq_map] at inItems
      obtain ⟨e, inEntries, rfl⟩ := List.mem_map.mp inItems
      have hValidName : validName e.1 = true := (canon.entry inEntries).1
      have hNameLen : e.1.length ≤ 255 := by
        simp only [validName, Bool.and_eq_true, decide_eq_true_eq] at hValidName
        exact hValidName.1.1.1.1.2
      have hRep := (itemsOf_representable ok).1 (e.1, entryOf e.2)
        (by rw [itemsOf_eq_map]; exact List.mem_map.mpr ⟨e, inEntries, rfl⟩)
      exact ⟨hNameLen, hRep.2⟩

end Terrane.Format.Node
