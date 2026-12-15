import Terrane.Format.Layout
import Terrane.Format.Pack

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
This layer enforces strictly ascending names on leaf items and inner children
(`readNode`) and positive child counts, while entry-name validity (`validName`)
and cross-node tree structure are checked by the tree loader (`load`).

## What an implementer must do

Encode a node with `encode`. When decoding, refuse everything `decode`
refuses: any other array shape, a level-0 node with child items, an
executable flag other than 0 or 1, an identifier that is not 32 bytes.

## Theorems

* `exact`: the node layout reads only what it writes.
* `valid_iff` (`valid_of`, `representable_of`): a node is valid exactly when
  its numbers and lengths are below 2^64, its symlink targets are at most
  `maxSymlinkTarget` (4095) bytes, its identifiers are 32 bytes, and an inner
  node's level is at least 1.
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

/-- Maximum byte length of a stored symbolic-link target (matching POSIX
`PATH_MAX - 1` and `Composefs.expressible`'s `< 4096` bound), ensuring every
bounded Prolly leaf node fits well inside `Pack.maxDecompressed .node` (16 MiB). -/
def maxSymlinkTarget : Nat := 4095

/-- Reads an entry. The executable flag is 0 or 1 and nothing else, and a
symbolic link target is at most `maxSymlinkTarget` (4095) bytes. -/
def readEntry : Cbor.Value → Option Entry
  | .array [.uint 0, .uint 0, .uint size, content] => (readContent content).map (.file false size)
  | .array [.uint 0, .uint 1, .uint size, content] => (readContent content).map (.file true size)
  | .array [.uint 1, .bytes target] =>
    if target.length ≤ maxSymlinkTarget then some (.symlink target) else none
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

/-- Maximum number of items in a leaf node or children in an inner node,
matching `Prolly`'s cut limit (`1024`). -/
def maxNodeItems : Nat := 1024

/-- Maximum allowed Prolly inner-node level (`16`), supporting up to `1024^16`
entries per directory while capping tree height against adversarial chains. -/
def maxProllyLevel : Nat := 16

/-- Reads a node. Level 0 holds at most `maxNodeItems` leaf items with strictly
ascending names; any inner level `1 ≤ level ≤ maxProllyLevel` holds 1 to
`maxNodeItems` children with positive counts and strictly ascending `lastName`s. -/
def readNode : Cbor.Value → Option Stored
  | .array [.uint 0, .array items] =>
    if items.length ≤ maxNodeItems then
      (traverse readItem items).bind fun parsed =>
        if (parsed.map Prod.fst).Pairwise (· < ·) then some (.leaf parsed) else none
    else none
  | .array [.uint (level + 1), .array children] =>
    if level + 1 ≤ maxProllyLevel && !children.isEmpty && children.length ≤ maxNodeItems then
      (traverse readChild children).bind fun parsed =>
        if (parsed.all fun c => decide (0 < c.count)) &&
            (parsed.map (·.lastName)).Pairwise (· < ·) then
          some (.inner (level + 1) parsed)
        else none
    else none
  | _ => none

/-- The node layout. -/
def layout : Layout Stored := ⟨nodeValue, readNode⟩

/-- The bytes of a node. -/
def encode (node : Stored) : Bytes := layout.encode node

/-- The node some bytes hold, or `none` if they exceed `Pack.maxDecompressed .node`
or are not the canonical encoding of a valid node. -/
def decode (bytes : Bytes) : Option Stored :=
  if bytes.length ≤ Pack.maxDecompressed .node then layout.decode bytes else none

/-- An entry that can be stored: its file size is below 2^64, its symlink
target is at most `maxSymlinkTarget` (4095) bytes, and its identifier is 32
bytes. -/
def Entry.Representable : Entry → Prop
  | .file _ size content => size < Cbor.limit ∧ (contentId content).bytes.length = 32
  | .symlink target => target.length ≤ maxSymlinkTarget
  | .dir root => root.bytes.length = 32

/-- A node that can be stored:
* Leaf: at most `maxNodeItems` (`1024`) items with strictly ascending names,
  names `< 2^64` bytes, and representable entries.
* Inner: `1 ≤ level ≤ maxProllyLevel` (`16`), 1 to `maxNodeItems` children with
  strictly ascending `lastName`s, 32-byte child identifiers, and positive
  counts `< 2^64`. -/
def Stored.Representable : Stored → Prop
  | .leaf items =>
    items.length ≤ maxNodeItems ∧
      (items.map Prod.fst).Pairwise (· < ·) ∧
      ∀ item ∈ items, item.1.length < Cbor.limit ∧ item.2.Representable
  | .inner level children =>
    0 < level ∧ level ≤ maxProllyLevel ∧
      children ≠ [] ∧ children.length ≤ maxNodeItems ∧
      (children.map (·.lastName)).Pairwise (· < ·) ∧
      ∀ c ∈ children, c.lastName.length < Cbor.limit ∧ c.id.bytes.length = 32 ∧
        0 < c.count ∧ c.count < Cbor.limit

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
  · split at h
    · cases h
      rfl
    · cases h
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
  · split at h
    · simp only [Option.bind_eq_some_iff] at h
      obtain ⟨items, read, checked⟩ := h
      split at checked
      · cases checked
        simp [layout, nodeValue, traverse_inv itemValue_of_readItem read]
      · cases checked
    · cases h
  · split at h
    · simp only [Option.bind_eq_some_iff] at h
      obtain ⟨children, read, checked⟩ := h
      split at checked
      · cases checked
        simp [layout, nodeValue, traverse_inv childValue_of_readChild read]
      · cases checked
    · cases h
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
        simp only [Cbor.depthItems, Cbor.Value.depth, Cbor.maxCborDepth] <;>
        omega
    have hContentDepth : (contentValue content).depth = 2 := by
      cases content <;> simp [contentValue, digestValue, Cbor.Value.depth, Cbor.depthItems]
    constructor
    · cases executable <;> simp [readEntry, entryValue, read]
    · cases executable <;>
        simp only [entryValue, written, Cbor.Value.wellFormed, Cbor.wellFormedItems,
          List.length_cons, List.length_nil, Bool.and_true, Bool.and_eq_true, decide_eq_true_eq,
          Bool.false_eq_true, ↓reduceIte] <;>
        simp only [Cbor.depthItems, Cbor.Value.depth, Cbor.maxCborDepth, hContentDepth] <;>
        omega
  | symlink target =>
    have bound : target.length ≤ maxSymlinkTarget := ok
    have small : target.length < Cbor.limit := by
      simp only [maxSymlinkTarget, Cbor.limit] at bound ⊢
      omega
    constructor
    · simp [readEntry, entryValue, bound]
    · simp only [entryValue, Cbor.Value.wellFormed, Cbor.wellFormedItems, List.length_cons,
        List.length_nil, Bool.and_true, Bool.and_eq_true, decide_eq_true_eq]
      simp only [Cbor.depthItems, Cbor.Value.depth, Cbor.maxCborDepth]
      omega
  | dir root =>
    have whole : root.bytes.length = 32 := ok
    constructor
    · simp [readEntry, entryValue, readDigest, digestValue, whole]
    · simp only [entryValue, digestValue, Cbor.Value.wellFormed, Cbor.wellFormedItems,
        List.length_cons, List.length_nil, Bool.and_true, Bool.and_eq_true, decide_eq_true_eq,
        whole]
      simp only [Cbor.depthItems, Cbor.Value.depth, Cbor.maxCborDepth]
      omega

/-- A representable node is valid: it can be written and is read back. -/
theorem valid_of {node : Stored} (ok : node.Representable) : layout.Valid node := by
  have two := lt_limit (n := 2) (by omega)
  have three := lt_limit (n := 3) (by omega)
  have digest := lt_limit (n := 32) (by omega)
  cases node with
  | leaf items =>
    obtain ⟨count, sorted, each⟩ := ok
    have countLim : items.length < Cbor.limit := by
      simp only [maxNodeItems, Cbor.limit] at count ⊢; omega
    have hEntryDepth : ∀ e : Entry, (entryValue e).depth ≤ 3 := by
      intro e
      cases e with
      | file exec size content =>
        cases content <;> simp [entryValue, contentValue, digestValue, Cbor.Value.depth, Cbor.depthItems]
      | symlink _ | dir _ => simp [entryValue, digestValue, Cbor.Value.depth, Cbor.depthItems]
    have hItemsDepth : Cbor.depthItems (items.map itemValue) ≤ 4 :=
      Cbor.depthItems_map_le itemValue items 4 fun item _ => by
        simp only [itemValue, Cbor.Value.depth, Cbor.depthItems]
        have := hEntryDepth item.2
        omega
    constructor
    · simp only [layout, nodeValue, Cbor.Value.wellFormed, Cbor.wellFormedItems,
        Cbor.wellFormedItems_iff, List.length_cons, List.length_nil, List.length_map,
        List.mem_map, Bool.and_true, Bool.and_eq_true, decide_eq_true_eq]
      have hOuterDepth : 1 + Cbor.depthItems [Cbor.Value.uint 0, Cbor.Value.array (items.map itemValue)] ≤
          Cbor.maxCborDepth := by
        simp only [Cbor.depthItems, Cbor.Value.depth, Cbor.maxCborDepth]
        omega
      refine ⟨⟨two, hOuterDepth⟩, by omega, ⟨countLim, by simp [Cbor.maxCborDepth]; omega⟩, ?_⟩
      rintro v ⟨item, member, rfl⟩
      have ⟨nameSmall, entryOk⟩ := each item member
      have hED := hEntryDepth item.2
      simp only [itemValue, (entry_valid entryOk).2, Cbor.Value.wellFormed, Cbor.wellFormedItems,
        List.length_cons, List.length_nil, Bool.and_true, Bool.and_eq_true, decide_eq_true_eq]
      simp only [Cbor.depthItems, Cbor.Value.depth, Cbor.maxCborDepth]
      omega
    · have read : traverse readItem (items.map itemValue) = some items :=
        traverse_self_iff.mpr fun item member => by
          simp [readItem, itemValue, (entry_valid (each item member).2).1]
      simp [layout, nodeValue, readNode, count, read, sorted]
  | inner level children =>
    obtain ⟨positive, levelLe, nonempty, count, sorted, each⟩ := ok
    have levelSmall : level < Cbor.limit := by
      simp only [maxProllyLevel, Cbor.limit] at levelLe ⊢; omega
    have countLim : children.length < Cbor.limit := by
      simp only [maxNodeItems, Cbor.limit] at count ⊢; omega
    obtain ⟨below, rfl⟩ : ∃ below, level = below + 1 := ⟨level - 1, by omega⟩
    have hChildDepth : Cbor.depthItems (children.map childValue) ≤ 2 :=
      Cbor.depthItems_map_le childValue children 2 fun c _ => by
        simp [childValue, digestValue, Cbor.Value.depth, Cbor.depthItems]
    have hNotEmpty : (children.map childValue).isEmpty = false := by
      cases children with
      | nil => exact absurd rfl nonempty
      | cons _ _ => rfl
    have hAllPos : (children.all fun c => decide (0 < c.count)) = true :=
      List.all_eq_true.mpr fun c hc => decide_eq_true (each c hc).2.2.1
    constructor
    · simp only [layout, nodeValue, Cbor.Value.wellFormed, Cbor.wellFormedItems,
        Cbor.wellFormedItems_iff, List.length_cons, List.length_nil, List.length_map,
        List.mem_map, Bool.and_true, Bool.and_eq_true, decide_eq_true_eq]
      have hOuterDepth : 1 + Cbor.depthItems [Cbor.Value.uint (below + 1),
          Cbor.Value.array (children.map childValue)] ≤ Cbor.maxCborDepth := by
        simp only [Cbor.depthItems, Cbor.Value.depth, Cbor.maxCborDepth]
        omega
      refine ⟨⟨two, hOuterDepth⟩, levelSmall, ⟨countLim, by simp [Cbor.maxCborDepth]; omega⟩, ?_⟩
      rintro v ⟨c, member, rfl⟩
      have ⟨nameSmall, whole, _, countSmall⟩ := each c member
      simp only [childValue, digestValue, whole, Cbor.Value.wellFormed, Cbor.wellFormedItems,
        List.length_cons, List.length_nil, Bool.and_true, Bool.and_eq_true, decide_eq_true_eq]
      simp only [Cbor.depthItems, Cbor.Value.depth, Cbor.maxCborDepth]
      omega
    · have read : traverse readChild (children.map childValue) = some children :=
        traverse_self_iff.mpr fun c member => by
          simp [readChild, childValue, readDigest, digestValue, (each c member).2.1]
      simp [layout, nodeValue, readNode, levelLe, hNotEmpty, count, read, sorted]
      intro x hx
      have := (each x hx).2.2.1
      omega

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
    simp only [readEntry, entryValue] at read
    split at read
    · next bound => exact bound
    · cases read
  | dir root =>
    have whole : root.bytes.length = 32 := by
      simpa [readEntry, entryValue, readDigest, digestValue] using read
    exact whole

/-- A valid node is representable. -/
theorem representable_of {node : Stored} (valid : layout.Valid node) : node.Representable := by
  obtain ⟨written, read⟩ := valid
  cases node with
  | leaf items =>
    simp only [layout, nodeValue, readNode, List.length_map] at read
    split at read
    · next countBound =>
      simp only [Option.bind_eq_some_iff] at read
      obtain ⟨found, readItems, checked⟩ := read
      split at checked
      · next sorted =>
        simp only [Option.some.injEq, Stored.leaf.injEq] at checked
        subst checked
        have each := traverse_self_iff.mp readItems
        simp only [layout, nodeValue, Cbor.Value.wellFormed, Cbor.wellFormedItems,
          Cbor.wellFormedItems_iff, List.length_map, List.mem_map, Bool.and_true, Bool.and_eq_true,
          decide_eq_true_eq] at written
        obtain ⟨_, _, _, itemsWritten⟩ := written
        refine ⟨countBound, sorted, fun item member => ?_⟩
        have itemWritten := itemsWritten _ ⟨item, member, rfl⟩
        have itemRead := each item member
        simp only [itemValue, Cbor.Value.wellFormed, Cbor.wellFormedItems, Bool.and_true,
          Bool.and_eq_true, decide_eq_true_eq] at itemWritten
        simp only [readItem, itemValue, Option.map_eq_some_iff] at itemRead
        obtain ⟨entry, entryRead, same⟩ := itemRead
        have isEntry : entry = item.2 := congrArg Prod.snd same
        exact ⟨itemWritten.2.1, entry_representable (isEntry ▸ entryRead) itemWritten.2.2⟩
      · cases checked
    · cases read
  | inner level children =>
    cases level with
    | zero =>
      simp only [layout, nodeValue, readNode, List.length_map] at read
      split at read
      · simp only [Option.bind_eq_some_iff] at read
        obtain ⟨_, _, hChk⟩ := read
        split at hChk <;> cases hChk
      · cases read
    | succ below =>
      simp only [layout, nodeValue, readNode, List.length_map] at read
      split at read
      · next cond =>
        simp only [Bool.and_eq_true, Bool.not_eq_true', List.isEmpty_eq_false_iff,
          decide_eq_true_eq] at cond
        obtain ⟨⟨levelLe, nonemptyMap⟩, countBound⟩ := cond
        have nonempty : children ≠ [] := by
          intro hNil
          exact nonemptyMap (by simp [hNil])
        simp only [Option.bind_eq_some_iff] at read
        obtain ⟨found, readChildren, checked⟩ := read
        split at checked
        · next ok =>
          simp only [Option.some.injEq, Stored.inner.injEq, true_and] at checked
          subst checked
          simp only [Bool.and_eq_true, List.all_eq_true, decide_eq_true_eq] at ok
          obtain ⟨allPos, sorted⟩ := ok
          have each := traverse_self_iff.mp readChildren
          simp only [layout, nodeValue, Cbor.Value.wellFormed, Cbor.wellFormedItems,
            Cbor.wellFormedItems_iff, List.length_map, List.mem_map, Bool.and_true, Bool.and_eq_true,
            decide_eq_true_eq] at written
          obtain ⟨_, _, _, childrenWritten⟩ := written
          refine ⟨by omega, levelLe, nonempty, countBound, sorted, fun c member => ?_⟩
          have childWritten := childrenWritten _ ⟨c, member, rfl⟩
          have childRead := each c member
          simp only [childValue, digestValue, Cbor.Value.wellFormed, Cbor.wellFormedItems,
            Bool.and_true, Bool.and_eq_true, decide_eq_true_eq] at childWritten
          have whole : c.id.bytes.length = 32 := by
            simpa [readChild, childValue, readDigest, digestValue] using childRead
          exact ⟨childWritten.2.1, whole, allPos c member, childWritten.2.2.2⟩
        · cases checked
      · cases read

/-- A node is valid exactly when it is representable. -/
theorem valid_iff (node : Stored) : layout.Valid node ↔ node.Representable :=
  ⟨representable_of, valid_of⟩

/-- A valid node whose encoding fits within `Pack.maxDecompressed .node` is
read back from its bytes. -/
theorem decode_encode {node : Stored} (valid : layout.Valid node)
    (fit : (encode node).length ≤ Pack.maxDecompressed .node) :
    decode (encode node) = some node := by
  simp only [decode, fit, ↓reduceIte]
  exact layout.decode_encode valid

/-- Bytes that decode as a node are its encoding, it is valid, and its bytes
fit within `Pack.maxDecompressed .node`. -/
theorem encode_of_decode {bytes : Bytes} {node : Stored} (h : decode bytes = some node) :
    encode node = bytes ∧ layout.Valid node := by
  unfold decode at h
  split at h
  · exact Layout.encode_of_decode exact h
  · cases h

/-- Bytes accepted by `decode` never exceed `Pack.maxDecompressed .node`. -/
theorem decode_within_limit {bytes : Bytes} {node : Stored} (h : decode bytes = some node) :
    bytes.length ≤ Pack.maxDecompressed .node := by
  unfold decode at h
  split at h
  · assumption
  · cases h

/-! ## Pack-limit encoded-size bounds -/

/-- A leaf item with a valid directory name (`≤ 255` bytes) and a representable
entry encodes to at most 4,358 bytes. -/
theorem encode_itemValue_le {item : Item} (hName : item.1.length ≤ 255)
    (hEntry : item.2.Representable) :
    (Cbor.encode (itemValue item)).length ≤ 4358 := by
  have hNameHead : (Cbor.head 2 item.1.length).length ≤ 2 :=
    Cbor.head_length_of_lt_256 2 item.1.length (by omega)
  have hEntryLen : (Cbor.encode (entryValue item.2)).length ≤ 4100 := by
    cases h : item.2 with
    | file executable size content =>
      rw [h] at hEntry
      obtain ⟨_, hId⟩ := hEntry
      have hSizeHead : (Cbor.head 0 size).length ≤ 9 := Cbor.head_length_le 0 size
      have hContentLen : (Cbor.encode (contentValue content)).length = 36 := by
        cases content with
        | inline c =>
          simp only [contentId] at hId
          simp [contentValue, digestValue, Cbor.encode, Cbor.encodeItems, Cbor.head, Cbor.bigEndian, hId]
        | chunked m =>
          simp only [contentId] at hId
          simp [contentValue, digestValue, Cbor.encode, Cbor.encodeItems, Cbor.head, Cbor.bigEndian, hId]
      have hExecHead : (Cbor.head 0 (if executable then 1 else 0)).length = 1 := by
        cases executable <;> rfl
      simp only [entryValue, Cbor.encode, Cbor.encodeItems, List.length_append, List.length_cons,
        List.length_nil, Nat.reduceAdd, hContentLen, hExecHead]
      have hArr : (Cbor.head 4 4).length = 1 := rfl
      have hTag : (Cbor.head 0 0).length = 1 := rfl
      omega
    | symlink target =>
      rw [h] at hEntry
      have hTarget : target.length ≤ 4095 := hEntry
      have hTargetHead : (Cbor.head 2 target.length).length ≤ 3 :=
        Cbor.head_length_of_lt_65536 2 target.length (by omega)
      simp only [entryValue, Cbor.encode, Cbor.encodeItems, List.length_append, List.length_cons,
        List.length_nil, Nat.reduceAdd]
      have hArr : (Cbor.head 4 2).length = 1 := rfl
      have hTag : (Cbor.head 0 1).length = 1 := rfl
      omega
    | dir root =>
      rw [h] at hEntry
      have hRoot : root.bytes.length = 32 := hEntry
      simp [entryValue, digestValue, Cbor.encode, Cbor.encodeItems, Cbor.head, Cbor.bigEndian, hRoot]
  simp only [itemValue, Cbor.encode, Cbor.encodeItems, List.length_append, List.length_cons,
    List.length_nil, Nat.reduceAdd]
  have hArr : (Cbor.head 4 2).length = 1 := rfl
  omega

/-- An inner-node child item with a name of at most 255 bytes and a 32-byte
child identifier encodes to at most 301 bytes. -/
theorem encode_childValue_le {c : Child} (hName : c.lastName.length ≤ 255)
    (hId : c.id.bytes.length = 32) :
    (Cbor.encode (childValue c)).length ≤ 301 := by
  have hNameHead : (Cbor.head 2 c.lastName.length).length ≤ 2 :=
    Cbor.head_length_of_lt_256 2 c.lastName.length (by omega)
  have hCountHead : (Cbor.head 0 c.count).length ≤ 9 := Cbor.head_length_le 0 c.count
  have hDigestLen : (Cbor.encode (digestValue c.id)).length = 34 := by
    simp [digestValue, Cbor.encode, Cbor.head, Cbor.bigEndian, hId]
  simp only [childValue, Cbor.encode, Cbor.encodeItems, List.length_append, List.length_cons,
    List.length_nil, Nat.reduceAdd, hDigestLen]
  have hArr : (Cbor.head 4 3).length = 1 := rfl
  omega

/-- Every bounded Prolly leaf node (`items.length ≤ 1024`, valid `≤ 255`-byte
names, representable entries) encodes within `Pack.maxDecompressed .node`
(16 MiB). -/
theorem prolly_leaf_fits_pack_limit {items : List Item} (hCount : items.length ≤ 1024)
    (hEach : ∀ item ∈ items, item.1.length ≤ 255 ∧ item.2.Representable) :
    (encode (.leaf items)).length ≤ Pack.maxDecompressed .node := by
  have hItems : (Cbor.encodeItems (items.map itemValue)).length ≤ (items.map itemValue).length * 4358 := by
    refine Cbor.encodeItems_length_le (items.map itemValue) 4358 ?_
    intro v hv
    obtain ⟨item, hMem, rfl⟩ := List.mem_map.mp hv
    exact encode_itemValue_le (hEach item hMem).1 (hEach item hMem).2
  have hArrHead : (Cbor.head 4 (items.map itemValue).length).length ≤ 3 :=
    Cbor.head_length_of_lt_65536 4 (items.map itemValue).length (by simp; omega)
  simp only [encode, Layout.encode, layout, nodeValue, Cbor.encode, Cbor.encodeItems,
    List.length_append, List.length_cons, List.length_nil, Nat.reduceAdd, List.length_map,
    Pack.maxDecompressed] at hItems hArrHead ⊢
  have hOuter : (Cbor.head 4 2).length = 1 := rfl
  have hZero : (Cbor.head 0 0).length = 1 := rfl
  omega

/-- Every bounded Prolly inner node (`children.length ≤ 1024`, `≤ 255`-byte
names, 32-byte child identifiers) encodes within `Pack.maxDecompressed .node`
(16 MiB). -/
theorem prolly_inner_fits_pack_limit {level : Nat} {children : List Child}
    (hCount : children.length ≤ 1024)
    (hEach : ∀ c ∈ children, c.lastName.length ≤ 255 ∧ c.id.bytes.length = 32) :
    (encode (.inner level children)).length ≤ Pack.maxDecompressed .node := by
  have hChildren : (Cbor.encodeItems (children.map childValue)).length ≤
      (children.map childValue).length * 301 := by
    refine Cbor.encodeItems_length_le (children.map childValue) 301 ?_
    intro v hv
    obtain ⟨c, hMem, rfl⟩ := List.mem_map.mp hv
    exact encode_childValue_le (hEach c hMem).1 (hEach c hMem).2
  have hLevelHead : (Cbor.head 0 level).length ≤ 9 := Cbor.head_length_le 0 level
  have hArrHead : (Cbor.head 4 (children.map childValue).length).length ≤ 3 :=
    Cbor.head_length_of_lt_65536 4 (children.map childValue).length (by simp; omega)
  simp only [encode, Layout.encode, layout, nodeValue, Cbor.encode, Cbor.encodeItems,
    List.length_append, List.length_cons, List.length_nil, Nat.reduceAdd, List.length_map,
    Pack.maxDecompressed] at hChildren hArrHead ⊢
  have hOuter : (Cbor.head 4 2).length = 1 := rfl
  omega

/-- Every representable node with `≤ 255`-byte names encodes within
`Pack.maxDecompressed .node` (16 MiB). -/
theorem encode_within_limit {node : Stored} (ok : node.Representable)
    (names : ∀ n ∈ node.names, n.length ≤ 255) :
    (encode node).length ≤ Pack.maxDecompressed .node := by
  cases node with
  | leaf items =>
    refine prolly_leaf_fits_pack_limit ok.1 fun item hMem => ?_
    exact ⟨names item.1 (List.mem_map.mpr ⟨item, hMem, rfl⟩), (ok.2.2 item hMem).2⟩
  | inner level children =>
    refine prolly_inner_fits_pack_limit ok.2.2.2.1 fun c hMem => ?_
    exact ⟨names c.lastName (List.mem_map.mpr ⟨c, hMem, rfl⟩), (ok.2.2.2.2.2 c hMem).2.1⟩

private theorem bytes_lt_irrefl (b : Bytes) : ¬ (b < b) := by
  induction b with
  | nil => intro h; cases h
  | cons x xs ih =>
    intro h
    cases h with
    | rel hlt => exact Nat.lt_irrefl _ hlt
    | cons htl => exact ih htl

private theorem list_map_inj {α β : Type} {f : α → β} (hf : ∀ a b, f a = f b → a = b) :
    ∀ {xs ys : List α}, xs.map f = ys.map f → xs = ys
  | [], [], _ => rfl
  | _ :: _, [], h => by cases h
  | [], _ :: _, h => by cases h
  | x :: xs, y :: ys, h => by
    simp only [List.map_cons, List.cons.injEq] at h
    rw [hf x y h.1, list_map_inj hf h.2]

/-- **Single-Node DAG-Bomb Defense (`readNode_rejects_duplicate_child_lastName`):**
Any inner node containing duplicate child `lastName`s (such as the single-node
`List.replicate k (summary N)` DAG bomb) is rejected immediately by `readNode`
(unconditionally) and by `decode` (whenever its CBOR value is well-formed)
before `TreeLoad` ever traverses children. -/
theorem readNode_rejects_duplicate_child_lastName (level : Nat) (c : Child)
    (pre mid post : List Child) :
    let children := pre ++ c :: mid ++ c :: post
    readNode (nodeValue (.inner (level + 1) children)) = none ∧
    ((nodeValue (.inner (level + 1) children)).wellFormed = true →
      decode (encode (.inner (level + 1) children)) = none) := by
  intro children
  have hNotSorted : ¬ (children.map (·.lastName)).Pairwise (· < ·) := by
    intro hPw
    have hMap : children.map (·.lastName) =
        pre.map (·.lastName) ++ (c.lastName :: (mid.map (·.lastName) ++ c.lastName :: post.map (·.lastName))) := by
      simp [children]
    rw [hMap, List.pairwise_append] at hPw
    have hCons := (List.pairwise_cons.mp hPw.2.1).1
    have hLt := hCons c.lastName (List.mem_append_right _ List.mem_cons_self)
    exact bytes_lt_irrefl c.lastName hLt
  have hRead : readNode (nodeValue (.inner (level + 1) children)) = none := by
    cases h : readNode (nodeValue (.inner (level + 1) children)) with
    | none => rfl
    | some node =>
      have hEq : nodeValue node = nodeValue (.inner (level + 1) children) := exact _ _ h
      have hNodeEq : node = .inner (level + 1) children := by
        cases node with
        | leaf _ => simp [nodeValue] at hEq
        | inner lv chs =>
          simp only [nodeValue, Cbor.Value.array.injEq, List.cons.injEq, Cbor.Value.uint.injEq,
            and_true] at hEq
          obtain ⟨rfl, hChs⟩ := hEq
          congr 1
          have hChildInj : ∀ {a b : Child}, childValue a = childValue b → a = b := by
            intro ⟨l1, ⟨d1⟩, n1⟩ ⟨l2, ⟨d2⟩, n2⟩ he
            simp [childValue, digestValue] at he
            obtain ⟨rfl, rfl, rfl⟩ := he
            rfl
          exact list_map_inj (fun _ _ he => hChildInj he) hChs
      subst hNodeEq
      simp only [nodeValue, readNode] at h
      split at h
      · simp only [Option.bind_eq_some_iff] at h
        obtain ⟨parsed, _, hChk⟩ := h
        split at hChk
        · next ok =>
          simp only [Option.some.injEq, Stored.inner.injEq, true_and] at hChk
          subst hChk
          simp only [Bool.and_eq_true, decide_eq_true_eq] at ok
          exact absurd ok.2 hNotSorted
        · cases hChk
      · cases h
  refine ⟨hRead, fun hWf => ?_⟩
  unfold decode
  split
  · simp [Layout.decode, encode, Layout.encode, layout, Cbor.decode_encode _ hWf, hRead]
  · rfl

end Terrane.Format.Node
