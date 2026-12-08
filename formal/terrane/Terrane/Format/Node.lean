import Terrane.Format.Layout

/-!
# Directory nodes

A directory is stored as a search tree of node objects (`Terrane.Prolly`
fixes which entries go in which node). This module fixes the bytes of one
node. The rest of the directory format is in two modules of the same
namespace: `Terrane.Format.TreeId` has the cut rule, how a tree is written
as nodes, and the root identifier; `Terrane.Format.TreeLoad` has how a tree
is read back from fetched nodes, and Merkle soundness.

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

Names and link targets are byte strings, not text: they are arbitrary bytes.
This layer does not check that a name is a valid entry name or that names
ascend; the reader of a whole tree does (`load`).

## What an implementer must do

Encode a node with `encode`. When decoding, refuse everything `decode`
refuses: any other array shape, a level-0 node with child items, an
executable flag other than 0 or 1, an identifier that is not 32 bytes.

## Theorems

* `exact`: the node layout reads only what it writes.
* `valid_iff` (`valid_of`, `representable_of`): a node is valid exactly when
  its numbers and lengths are below 2^64, its identifiers are 32 bytes, and
  an inner node's level is at least 1.
* `decode_encode`, `encode_of_decode`: the node round trip, in both
  directions.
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

/-- An entry that is read back from a value that can be written is
representable. -/
theorem entry_representable {entry : Entry} (read : readEntry (entryValue entry) = some entry)
    (written : (entryValue entry).wellFormed = true) : entry.Representable := by
  cases entry with
  | file executable size content =>
    have whole : (contentId content).bytes.length = 32 := by
      cases executable <;> cases content <;>
        simpa [readEntry, entryValue, readContent, contentValue, readDigest, digestValue,
          contentId] using read
    simp only [entryValue, Cbor.Value.wellFormed, Cbor.wellFormedItems, Bool.and_eq_true,
      decide_eq_true_eq] at written
    exact ⟨written.2.2.2.1, whole⟩
  | symlink target =>
    simp only [entryValue, Cbor.Value.wellFormed, Cbor.wellFormedItems, Bool.and_eq_true,
      decide_eq_true_eq] at written
    exact written.2.2.1
  | dir root =>
    have whole : root.bytes.length = 32 := by
      simpa [readEntry, entryValue, readDigest, digestValue] using read
    exact whole

/-- A valid node is representable. -/
theorem representable_of {node : Stored} (valid : layout.Valid node) : node.Representable := by
  obtain ⟨written, read⟩ := valid
  cases node with
  | leaf items =>
    simp only [layout, nodeValue, readNode, Option.map_eq_some_iff, Stored.leaf.injEq] at read
    obtain ⟨found, readItems, rfl⟩ := read
    have each := traverse_self_iff.mp readItems
    simp only [layout, nodeValue, Cbor.Value.wellFormed, Cbor.wellFormedItems,
      Cbor.wellFormedItems_iff, List.length_map, List.mem_map, Bool.and_true, Bool.and_eq_true,
      decide_eq_true_eq] at written
    obtain ⟨_, _, count, itemsWritten⟩ := written
    refine ⟨count, fun item member => ?_⟩
    have itemWritten := itemsWritten _ ⟨item, member, rfl⟩
    have itemRead := each item member
    simp only [itemValue, Cbor.Value.wellFormed, Cbor.wellFormedItems, Bool.and_true,
      Bool.and_eq_true, decide_eq_true_eq] at itemWritten
    simp only [readItem, itemValue, Option.map_eq_some_iff] at itemRead
    obtain ⟨entry, entryRead, same⟩ := itemRead
    have isEntry : entry = item.2 := congrArg Prod.snd same
    exact ⟨itemWritten.2.1, entry_representable (isEntry ▸ entryRead) itemWritten.2.2⟩
  | inner level children =>
    cases level with
    | zero => simp [layout, nodeValue, readNode] at read
    | succ below =>
      simp only [layout, nodeValue, readNode, Option.map_eq_some_iff, Stored.inner.injEq,
        true_and] at read
      obtain ⟨found, readChildren, rfl⟩ := read
      have each := traverse_self_iff.mp readChildren
      simp only [layout, nodeValue, Cbor.Value.wellFormed, Cbor.wellFormedItems,
        Cbor.wellFormedItems_iff, List.length_map, List.mem_map, Bool.and_true, Bool.and_eq_true,
        decide_eq_true_eq] at written
      obtain ⟨_, levelSmall, count, childrenWritten⟩ := written
      refine ⟨by omega, levelSmall, count, fun c member => ?_⟩
      have childWritten := childrenWritten _ ⟨c, member, rfl⟩
      have childRead := each c member
      simp only [childValue, digestValue, Cbor.Value.wellFormed, Cbor.wellFormedItems,
        Bool.and_true, Bool.and_eq_true, decide_eq_true_eq] at childWritten
      have whole : c.id.bytes.length = 32 := by
        simpa [readChild, childValue, readDigest, digestValue] using childRead
      exact ⟨childWritten.2.1, whole, childWritten.2.2.2⟩

/-- A node is valid exactly when it is representable. -/
theorem valid_iff (node : Stored) : layout.Valid node ↔ node.Representable :=
  ⟨representable_of, valid_of⟩

/-- A valid node is read back from its bytes. -/
theorem decode_encode {node : Stored} (valid : layout.Valid node) :
    decode (encode node) = some node :=
  layout.decode_encode valid

/-- Bytes that decode as a node are its encoding, and it is valid. -/
theorem encode_of_decode {bytes : Bytes} {node : Stored} (h : decode bytes = some node) :
    encode node = bytes ∧ layout.Valid node :=
  Layout.encode_of_decode exact h

end Terrane.Format.Node
