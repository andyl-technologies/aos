import Terrane.Prolly
import Terrane.Format.Manifest

/-!
# Directory nodes

A directory is stored as a search tree of node objects (`Terrane.Prolly`
fixes which entries go in which node). This module fixes the bytes of one
node, the concrete cut rule, how a whole tree is written as nodes, the
directory's root identifier, and how a tree is read back from nodes fetched
by identifier.

## One node

```text
node     = [0, [[name, entry], ...]]                  a leaf: level 0
         | [L, [[lastName, childId, count], ...]]     an inner node at level L >= 1
entry    = [0, executable, size, content]             a file; executable is 0 or 1
         | [1, target]                                a symbolic link
         | [2, rootId]                                a directory, by its root node
content  = [0, chunkId]                               a file of one chunk
         | [1, manifestId]                            a file with a manifest
name, lastName, target = bytes;  size, count, L = uint;  identifiers = bytes (32)
```

An inner node has one item per child node, in order: the last name the child
holds, the child's identifier, and the number of directory entries beneath
it. A lookup descends by comparing its name with `lastName`; `count` lets a
reader find the i-th entry or split a directory into ranges without reading
the leaves. A node's identifier is `Ident.id .node` of its encoding.

## The cut rule

The shape is `Prolly.build profile`, where `profile` has at most 1024 items
per node, natural cuts at levels 0 to 7, and

```text
boundary L name = u32le(first 4 bytes of BLAKE3-256("terrane-boundary-v1" ++ [0x00] ++ [L] ++ name)) < 2^32 / 64
```

so one name in 64 ends its node, at each level independently.

## Writing and reading

`rootId` of a directory: replace each entry by its stored form (a child
directory by its own `rootId`, computed first), cut the entries into leaf
nodes, and stack inner levels until one node remains (`levels`). The root
identifier is that node's identifier. `written` lists every node object of a
tree, each after the objects it names, the root last.

`load` reads a tree from an untrusted source of bodies. Every body is hashed
and compared with the identifier asked for, and decoded strictly. A child
node must be one level below its parent, and its parent's item for it must
be the child's own summary: its last name and its count (`child`). After
the tree is assembled it must be canonical and its `rootId` must be the
identifier asked for. That last test is the canonical-form check: it holds
exactly when every node read is the node a writer writes, so an
implementation makes it by checking the cut rule node by node as it reads.

## What an implementer must do

* Encode a node with `encode`. When decoding, refuse everything `decode`
  refuses: any other array shape, a level-0 node with child items, an
  executable flag other than 0 or 1, an identifier that is not 32 bytes.
* Compute the root identifier as `rootId` does. An edit rewrites only the
  nodes whose items changed and their ancestors (`Prolly.cut_edit`).
* Never trust a fetched node: do what `load` does. Compare subtrees by
  identifier and skip equal ones (`rootId_injective` is why that is sound).

## Theorems

* `exact`, `valid_of`, `decode_encode`, `encode_of_decode`: the node round
  trip, in both directions.
* `levels_shape`: the nodes written are laid out as `Prolly.build` says.
* `levels_bounded`, `written_bounded`: no node holds more than 1024 items.
* `rootId_denote`: the root identifier is a function of what the directory
  contains.
* `rootId_injective`: Merkle soundness. Under collision-freedom, two
  directories with the same root identifier are equal.
* `node_some`, `child_some`: what a successful fetch of a node, and of a
  child, establishes.
* `load_written`: reading a tree back from its written nodes returns it.
* `load_exact`: whatever `load` returns is canonical and has the root
  identifier asked for.
* `load_sound`: under collision-freedom, loading a tree's root identifier
  from any source returns that tree or nothing.
-/

namespace Terrane.Format.Node

/-! ## The stored forms -/

/-- A directory entry as a leaf node holds it. A child directory is held by
its root node's identifier. -/
inductive Entry where
  /-- A regular file. -/
  | file (executable : Bool) (size : Nat) (content : ContentRef)
  /-- A symbolic link. -/
  | symlink (target : Bytes)
  /-- A directory, by the identifier of its root node. -/
  | dir (root : Digest)
  deriving DecidableEq, Repr

/-- An item of a leaf node: a name and its entry. -/
abbrev Item := Bytes × Entry

/-- An item of an inner node: one child node. -/
structure Child where
  /-- The last name the child holds. -/
  lastName : Bytes
  /-- The child node's identifier. -/
  id : Digest
  /-- The number of directory entries beneath the child. -/
  count : Nat
  deriving DecidableEq, Repr

/-- One node object. -/
inductive Stored where
  /-- A level-0 node: entries, in name order. -/
  | leaf (items : List Item)
  /-- A node at `level`, at least 1: child nodes of the level below, in
  order. -/
  | inner (level : Nat) (children : List Child)
  deriving DecidableEq, Repr

/-- The level of a node. -/
def Stored.level : Stored → Nat
  | .leaf _ => 0
  | .inner level _ => level

/-- The names of a node's items: entry names, or the children's last
names. -/
def Stored.names : Stored → List Bytes
  | .leaf items => items.map (·.1)
  | .inner _ children => children.map (·.lastName)

/-- The number of directory entries at or beneath a node. -/
def Stored.count : Stored → Nat
  | .leaf items => items.length
  | .inner _ children => (children.map (·.count)).sum

/-- The identifier a content reference holds. -/
def contentId : ContentRef → Digest
  | .inline chunk => chunk
  | .chunked manifest => manifest

/-! ## The node layout -/

/-- A content reference as a value: `[0, chunkId]` or `[1, manifestId]`. -/
def contentValue : ContentRef → Cbor.Value
  | .inline chunk => .array [.uint 0, digestValue chunk]
  | .chunked manifest => .array [.uint 1, digestValue manifest]

/-- Reads a content reference. -/
def readContent : Cbor.Value → Option ContentRef
  | .array [.uint 0, id] => (readDigest id).map .inline
  | .array [.uint 1, id] => (readDigest id).map .chunked
  | _ => none

/-- An entry as a value. -/
def entryValue : Entry → Cbor.Value
  | .file executable size content =>
    .array [.uint 0, .uint (if executable then 1 else 0), .uint size, contentValue content]
  | .symlink target => .array [.uint 1, .bytes target]
  | .dir root => .array [.uint 2, digestValue root]

/-- Reads an entry. The executable flag is 0 or 1 and nothing else. -/
def readEntry : Cbor.Value → Option Entry
  | .array [.uint 0, .uint 0, .uint size, content] => (readContent content).map (.file false size)
  | .array [.uint 0, .uint 1, .uint size, content] => (readContent content).map (.file true size)
  | .array [.uint 1, .bytes target] => some (.symlink target)
  | .array [.uint 2, root] => (readDigest root).map .dir
  | _ => none

/-- A leaf item as a value: `[name, entry]`. -/
def itemValue (item : Item) : Cbor.Value :=
  .array [.bytes item.1, entryValue item.2]

/-- Reads a leaf item. -/
def readItem : Cbor.Value → Option Item
  | .array [.bytes name, entry] => (readEntry entry).map (name, ·)
  | _ => none

/-- An inner item as a value: `[lastName, childId, count]`. -/
def childValue (c : Child) : Cbor.Value :=
  .array [.bytes c.lastName, digestValue c.id, .uint c.count]

/-- Reads an inner item. -/
def readChild : Cbor.Value → Option Child
  | .array [.bytes lastName, id, .uint count] => (readDigest id).map (⟨lastName, ·, count⟩)
  | _ => none

/-- A node as a value: its level, then its items. -/
def nodeValue : Stored → Cbor.Value
  | .leaf items => .array [.uint 0, .array (items.map itemValue)]
  | .inner level children => .array [.uint level, .array (children.map childValue)]

/-- Reads a node. Level 0 holds leaf items; any other level holds inner
items. -/
def readNode : Cbor.Value → Option Stored
  | .array [.uint 0, .array items] => (traverse readItem items).map .leaf
  | .array [.uint (level + 1), .array children] =>
    (traverse readChild children).map (.inner (level + 1))
  | _ => none

/-- The node layout. -/
def layout : Layout Stored := ⟨nodeValue, readNode⟩

/-- The bytes of a node. -/
def encode (node : Stored) : Bytes := layout.encode node

/-- The node some bytes hold, or `none` if they are not exactly one. -/
def decode (bytes : Bytes) : Option Stored := layout.decode bytes

/-- An entry that can be stored: its size or length is below 2^64 and its
identifier is 32 bytes. -/
def Entry.Representable : Entry → Prop
  | .file _ size content => size < Cbor.limit ∧ (contentId content).bytes.length = 32
  | .symlink target => target.length < Cbor.limit
  | .dir root => root.bytes.length = 32

/-- A node that can be stored: every number and length is below 2^64, every
identifier is 32 bytes, and an inner node's level is at least 1. -/
def Stored.Representable : Stored → Prop
  | .leaf items =>
    items.length < Cbor.limit ∧ ∀ item ∈ items, item.1.length < Cbor.limit ∧ item.2.Representable
  | .inner level children =>
    0 < level ∧ level < Cbor.limit ∧ children.length < Cbor.limit ∧
      ∀ c ∈ children, c.lastName.length < Cbor.limit ∧ c.id.bytes.length = 32 ∧
        c.count < Cbor.limit

/-- A value read as a content reference is that reference's value. -/
theorem contentValue_of_readContent (v : Cbor.Value) (content : ContentRef)
    (h : readContent v = some content) : contentValue content = v := by
  unfold readContent at h
  split at h
  · simp only [Option.map_eq_some_iff] at h
    obtain ⟨id, read, rfl⟩ := h
    simp [contentValue, digestValue_of_readDigest read]
  · simp only [Option.map_eq_some_iff] at h
    obtain ⟨id, read, rfl⟩ := h
    simp [contentValue, digestValue_of_readDigest read]
  · cases h

/-- A value read as an entry is that entry's value. -/
theorem entryValue_of_readEntry (v : Cbor.Value) (entry : Entry) (h : readEntry v = some entry) :
    entryValue entry = v := by
  unfold readEntry at h
  split at h
  · simp only [Option.map_eq_some_iff] at h
    obtain ⟨content, read, rfl⟩ := h
    simp [entryValue, contentValue_of_readContent _ _ read]
  · simp only [Option.map_eq_some_iff] at h
    obtain ⟨content, read, rfl⟩ := h
    simp [entryValue, contentValue_of_readContent _ _ read]
  · cases h
    rfl
  · simp only [Option.map_eq_some_iff] at h
    obtain ⟨root, read, rfl⟩ := h
    simp [entryValue, digestValue_of_readDigest read]
  · cases h

/-- A value read as a leaf item is that item's value. -/
theorem itemValue_of_readItem (v : Cbor.Value) (item : Item) (h : readItem v = some item) :
    itemValue item = v := by
  unfold readItem at h
  split at h
  · simp only [Option.map_eq_some_iff] at h
    obtain ⟨entry, read, rfl⟩ := h
    simp [itemValue, entryValue_of_readEntry _ _ read]
  · cases h

/-- A value read as an inner item is that item's value. -/
theorem childValue_of_readChild (v : Cbor.Value) (c : Child) (h : readChild v = some c) :
    childValue c = v := by
  unfold readChild at h
  split at h
  · simp only [Option.map_eq_some_iff] at h
    obtain ⟨id, read, rfl⟩ := h
    simp [childValue, digestValue_of_readDigest read]
  · cases h

/-- The node layout reads only what it writes. -/
theorem exact : layout.Exact := by
  intro v node h
  simp only [layout] at h
  unfold readNode at h
  split at h
  · simp only [Option.map_eq_some_iff] at h
    obtain ⟨items, read, rfl⟩ := h
    simp [layout, nodeValue, traverse_inv itemValue_of_readItem read]
  · simp only [Option.map_eq_some_iff] at h
    obtain ⟨children, read, rfl⟩ := h
    simp [layout, nodeValue, traverse_inv childValue_of_readChild read]
  · cases h

/-- A representable entry is read back from its value, which can be
written. -/
theorem entry_valid {entry : Entry} (ok : entry.Representable) :
    readEntry (entryValue entry) = some entry ∧ (entryValue entry).wellFormed = true := by
  have four := lt_limit (n := 4) (by omega)
  have digest := lt_limit (n := 32) (by omega)
  cases entry with
  | file executable size content =>
    obtain ⟨small, whole⟩ := ok
    have read : readContent (contentValue content) = some content := by
      cases content <;> simp_all [readContent, contentValue, readDigest, digestValue, contentId]
    have written : (contentValue content).wellFormed = true := by
      cases content <;>
        simp only [contentId] at whole <;>
        simp only [contentValue, digestValue, Cbor.Value.wellFormed, Cbor.wellFormedItems,
          List.length_cons, List.length_nil, Bool.and_true, Bool.and_eq_true, decide_eq_true_eq,
          whole] <;>
        omega
    constructor
    · cases executable <;> simp [readEntry, entryValue, read]
    · cases executable <;>
        simp only [entryValue, written, Cbor.Value.wellFormed, Cbor.wellFormedItems,
          List.length_cons, List.length_nil, Bool.and_true, Bool.and_eq_true, decide_eq_true_eq,
          Bool.false_eq_true, ↓reduceIte] <;>
        omega
  | symlink target =>
    have small : target.length < Cbor.limit := ok
    constructor
    · rfl
    · simp only [entryValue, Cbor.Value.wellFormed, Cbor.wellFormedItems, List.length_cons,
        List.length_nil, Bool.and_true, Bool.and_eq_true, decide_eq_true_eq]
      omega
  | dir root =>
    have whole : root.bytes.length = 32 := ok
    constructor
    · simp [readEntry, entryValue, readDigest, digestValue, whole]
    · simp only [entryValue, digestValue, Cbor.Value.wellFormed, Cbor.wellFormedItems,
        List.length_cons, List.length_nil, Bool.and_true, Bool.and_eq_true, decide_eq_true_eq,
        whole]
      omega

/-- A representable node is valid: it can be written and is read back. -/
theorem valid_of {node : Stored} (ok : node.Representable) : layout.Valid node := by
  have two := lt_limit (n := 2) (by omega)
  have three := lt_limit (n := 3) (by omega)
  have digest := lt_limit (n := 32) (by omega)
  cases node with
  | leaf items =>
    obtain ⟨count, each⟩ := ok
    constructor
    · simp only [layout, nodeValue, Cbor.Value.wellFormed, Cbor.wellFormedItems,
        Cbor.wellFormedItems_iff, List.length_cons, List.length_nil, List.length_map,
        List.mem_map, Bool.and_true, Bool.and_eq_true, decide_eq_true_eq]
      refine ⟨two, by omega, count, ?_⟩
      rintro v ⟨item, member, rfl⟩
      have ⟨nameSmall, entryOk⟩ := each item member
      simp only [itemValue, (entry_valid entryOk).2, Cbor.Value.wellFormed, Cbor.wellFormedItems,
        List.length_cons, List.length_nil, Bool.and_true, Bool.and_eq_true, decide_eq_true_eq]
      omega
    · have read : traverse readItem (items.map itemValue) = some items :=
        traverse_self_iff.mpr fun item member => by
          simp [readItem, itemValue, (entry_valid (each item member).2).1]
      simp [layout, nodeValue, readNode, read]
  | inner level children =>
    obtain ⟨positive, levelSmall, count, each⟩ := ok
    obtain ⟨below, rfl⟩ : ∃ below, level = below + 1 := ⟨level - 1, by omega⟩
    constructor
    · simp only [layout, nodeValue, Cbor.Value.wellFormed, Cbor.wellFormedItems,
        Cbor.wellFormedItems_iff, List.length_cons, List.length_nil, List.length_map,
        List.mem_map, Bool.and_true, Bool.and_eq_true, decide_eq_true_eq]
      refine ⟨two, levelSmall, count, ?_⟩
      rintro v ⟨c, member, rfl⟩
      have ⟨nameSmall, whole, countSmall⟩ := each c member
      simp only [childValue, digestValue, whole, Cbor.Value.wellFormed, Cbor.wellFormedItems,
        List.length_cons, List.length_nil, Bool.and_true, Bool.and_eq_true, decide_eq_true_eq]
      omega
    · have read : traverse readChild (children.map childValue) = some children :=
        traverse_self_iff.mpr fun c member => by
          simp [readChild, childValue, readDigest, digestValue, (each c member).2.1]
      simp [layout, nodeValue, readNode, read]

/-- A valid node is read back from its bytes. -/
theorem decode_encode {node : Stored} (valid : layout.Valid node) :
    decode (encode node) = some node :=
  layout.decode_encode valid

/-- Bytes that decode as a node are its encoding, and it is valid. -/
theorem encode_of_decode {bytes : Bytes} {node : Stored} (h : decode bytes = some node) :
    encode node = bytes ∧ layout.Valid node :=
  Layout.encode_of_decode exact h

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
  | .symlink target => decide (target.length < Cbor.limit)
  | .dir entries => decide (2 * entries.length < Cbor.limit) && representableEntries entries

/-- Whether every entry has a name short enough to write and a representable
node. -/
def representableEntries : Tree.Entries → Bool
  | [] => true
  | (name, child) :: rest =>
    decide (name.length < Cbor.limit) && representable child && representableEntries rest

end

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

/-! ## Reading a whole tree -/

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

/-- The root identifier is a function of what the directory contains: two
canonical directories that map the same names to the same entries have the
same root identifier, whatever sequence of edits produced each. -/
theorem rootId_denote {a b : Tree.Entries} (canonA : Tree.Canonical (.dir a))
    (canonB : Tree.Canonical (.dir b)) (same : Tree.denote a = Tree.denote b) :
    rootId (.dir a) = rootId (.dir b) := by
  rw [Tree.canonical_unique canonA.sorted canonB.sorted same]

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
