import Terrane.Ident
import Terrane.Tree
import Terrane.Nar
import Terrane.Mount

/-!
# The structural index

The structural index is one tree written as a flat table. `terrane-fuse`
maps it into memory and answers every metadata request from it: a lookup, a
directory listing, an attribute read, and a link read touch the table and
nothing else. No object store, tree node, or manifest is read while serving.

## Sealed files

A file's bytes are served from its *sealed file*, a whole file under
`sealed/` on the host. A sealed file is named by `fileId`: BLAKE3-256 over
`"terrane-file-v1"`, a zero byte, and the file's bytes. The domain differs
from every object kind's, so a sealed-file id is never an object id
(`fileId_ne_id`). The index is itself sealed and named the same way
(`indexId`).

## The table

Entry 0 is the root. Every directory's children are one contiguous run of
entries in ascending name order, so a listing is one slice of the table and
a lookup is a binary search in it. Runs are laid out depth first: a
directory's run, then, for each child directory in order, everything below
that child (`flatten`). A run of several directories cannot also keep each
child next to its own children, so the table is not in pre-order of nodes; it
is in pre-order of directories.

Each entry records its parent's index, its name, and one of three payloads
(`Payload`): a file's executable bit, size, content reference, and sealed-file
id; a link's target; a directory's run (first index and count) and link
count. An empty directory's first index is where its run would start, which
for the last directory is the entry count.

## Bytes

All integers are little-endian. The buffer is, in order:

```text
header   40 bytes   magic "TRNINDEX", then four u64: entry count,
                    entry table offset (40), arena offset, arena length
entries  104 bytes each, `count` of them
arena    the names and link targets, in entry order, each entry's name
         then its target, with nothing between and nothing left over
padding  zero bytes up to a multiple of 8
```

One entry:

```text
 0  u8   kind: 1 file, 2 link, 3 directory
 1  u8   executable: 0 or 1 (0 unless a file)
 2  u8   content form: 1 one chunk, 2 manifest (0 unless a file)
 3  u8   zero
 4  u32  parent's index (0 for the root)
 8  u64  size: a file's size, a link's target length, 0 for a directory
16  u32  index of the first child (0 unless a directory)
20  u32  number of children (0 unless a directory)
24  u32  name offset in the arena
28  u32  name length (0 for the root)
32  u32  target offset in the arena (0 unless a link)
36  u32  link count: 1, or for a directory 2 plus its subdirectories
40  32 bytes  the content reference's digest (zeros unless a file)
72  32 bytes  the sealed-file id (zeros unless a file)
```

`compile` writes a tree. A tree compiles when every number fits its field
(`fits`): fewer than 2^32 entries and arena bytes, sizes below 2^64, digests
of 32 bytes.

## Validation

`validate` accepts a buffer exactly when it is the compilation of a
canonical tree. It reads the table with bounds checks (`decode`), rebuilds
the tree the table describes (`rebuild`), and compares the tree's
compilation with the buffer byte for byte. Nothing that differs from the
compiler's output in any byte is accepted: an offset out of bounds, a run
out of order or overlapping another, a wrong parent, an unused arena byte, a
nonzero padding byte, two equal content references with different
sealed-file ids. `diagnose` names the first check that fails. An
implementation may run the comparison as direct checks on the mapped
buffer; it must accept the same set of buffers.

Readers (`attrOf`, `readlink`, `readdir`, `lookupChild`, `sealedOf`,
`locate`) take a validated index. They are total, and the only entries they
consult are the one they are given and the run it names.

## Theorems

* `fileId_injective`, `fileId_ne_id`: sealed-file ids are collision free
  when BLAKE3 is, and disjoint from object ids.
* `flatten_reseal`, `compile_agree`: the index depends on the sealed-file
  ids only through the ids of the tree's own files, so one tree has one
  index and one `indexId`.
* `validate_valid`, `validate_exact`: an accepted buffer is the compilation
  of the canonical tree the index holds.
* `validate_compile`: the compilation of a canonical tree that fits is
  accepted, and the index holds that tree.
* `compile_injective`: different trees have different indexes.
* `diagnose_validate`: a buffer is accepted exactly when no check fails.
* `corruption_refused`: a buffer that differs from a valid index and is
  still accepted is the index of a different tree or of different sealed
  files; no change goes unnoticed.
* `shows_root`, `locate_some`, `locate_none`: entry 0 is the root, and
  walking a path through the table finds exactly the tree's node there.
* `attrOf_shows`, `readlink_shows`, `readdir_shows`, `sealedOf_shows`,
  `lookupChild_some`, `lookupChild_none`: every reader answers as the tree
  does (`Mount.attr`, `Mount.listing`, `Tree.child`).
* `record_in_bounds`, `run_in_bounds`, `decode_record`: every record a
  reader consults lies inside the buffer and is one `validate` decoded.
-/

namespace Terrane.Format.Index

open Mount (FileKind Attr)

/-! ## Sealed-file ids -/

/-- The domain string of a sealed file's id. -/
def fileDomain : Bytes := Ident.ascii "terrane-file-v1"

/-- The id of a sealed file: BLAKE3-256 of the domain string, a zero byte,
and the whole file's bytes. It is the file's name under `sealed/`. -/
def fileId (bytes : Bytes) : Digest :=
  ⟨Blake3.hash256 (fileDomain ++ 0x00 :: bytes)⟩

/-- A sealed-file id is 32 bytes. -/
theorem fileId_length (bytes : Bytes) : (fileId bytes).bytes.length = 32 :=
  Blake3.hash256_length _

/-- If BLAKE3 has no collisions, two files with one sealed-file id have the
same bytes. -/
theorem fileId_injective (blake3 : ∀ x y, Blake3.hash256 x = Blake3.hash256 y → x = y) {a b : Bytes}
    (same : fileId a = fileId b) : a = b := by
  have inputs := blake3 _ _ (congrArg Digest.bytes same)
  exact (Ident.zero_terminated_injective (by decide) (by decide) inputs).2

/-- If BLAKE3 has no collisions, a sealed-file id is never the id of a
chunk, manifest, node, commit, pack, or token. -/
theorem fileId_ne_id (blake3 : ∀ x y, Blake3.hash256 x = Blake3.hash256 y → x = y) (kind : Kind)
    (file object : Bytes) : fileId file ≠ Ident.id kind object := by
  intro same
  have inputs := blake3 _ _ (congrArg Digest.bytes same)
  have domains := (Ident.zero_terminated_injective (by decide) (Ident.domain_no_zero kind) inputs).1
  cases kind <;> exact absurd domains (by decide)

/-! ## Entries -/

/-- What an entry holds besides its parent and name. -/
inductive Payload where
  /-- A file: its executable bit, size, content reference, and the id of its
  sealed file. -/
  | file (executable : Bool) (size : Nat) (content : ContentRef) (sealed : Digest)
  /-- A symbolic link and its target. -/
  | symlink (target : Bytes)
  /-- A directory: the index of its first child, the number of children, and
  its link count. -/
  | dir (first count links : Nat)
  deriving DecidableEq, Repr

/-- One entry of the table. -/
structure Row where
  /-- The index of the entry's parent; 0 for the root. -/
  parent : Nat
  /-- The entry's name; empty for the root. -/
  name : Bytes
  /-- The rest. -/
  payload : Payload
  deriving DecidableEq, Repr

/-- The attributes an entry reports. They are `Mount.attr` of the node the
entry stands for (`attr_row`). -/
def Payload.attr : Payload → Attr
  | .file executable size _ _ =>
    { kind := .regular, mode := if executable then 0o555 else 0o444, uid := 0, gid := 0, nlink := 1,
      size := size, blocks := (size + 511) / 512, time := 1 }
  | .symlink target =>
    { kind := .symlink, mode := 0o777, uid := 0, gid := 0, nlink := 1, size := target.length,
      blocks := 0, time := 1 }
  | .dir _ _ links =>
    { kind := .directory, mode := 0o555, uid := 0, gid := 0, nlink := links, size := 0, blocks := 0,
      time := 1 }

/-! ## From a tree to the table -/

mutual

/-- The number of entries below a node: all its descendants. -/
def below : Node → Nat
  | .dir entries => entries.length + inner entries
  | _ => 0

/-- The number of entries below the entries of a directory, not counting
those entries themselves. -/
def inner : List (Bytes × Node) → Nat
  | [] => 0
  | (_, node) :: rest => below node + inner rest

end

/-- The entry of a node. `first` is where the node's run starts; it is used
only for a directory. `sealing` gives a file's sealed-file id. -/
def row (sealing : ContentRef → Digest) (parent : Nat) (name : Bytes) (first : Nat) : Node → Row
  | .file executable size content => ⟨parent, name, .file executable size content (sealing content)⟩
  | .symlink target => ⟨parent, name, .symlink target⟩
  | .dir entries => ⟨parent, name, .dir first entries.length (2 + Mount.subdirectories entries)⟩

/-- A directory's run: one entry per child, in stored order. `childBase` is
where the first child's own run starts; each later child's run starts after
everything below the children before it. -/
def run (sealing : ContentRef → Digest) (parent : Nat) : Nat → List (Bytes × Node) → List Row
  | _, [] => []
  | childBase, (name, node) :: rest =>
    row sealing parent name childBase node :: run sealing parent (childBase + below node) rest

mutual

/-- Every entry below a node. `self` is the node's own index and `base` the
index of the first entry produced. A directory gives its run, then what is
below each child. -/
def descend (sealing : ContentRef → Digest) : Nat → Nat → Node → List Row
  | self, base, .dir entries =>
    run sealing self (base + entries.length) entries ++ blocks sealing base (base + entries.length) entries
  | _, _, _ => []

/-- What is below each of a directory's children, in order. `self` is the
index of the first child and `base` the index of the first entry produced. -/
def blocks (sealing : ContentRef → Digest) : Nat → Nat → List (Bytes × Node) → List Row
  | _, _, [] => []
  | self, base, (_, node) :: rest =>
    descend sealing self base node ++ blocks sealing (self + 1) (base + below node) rest

end

/-- The table of a tree: the root's entry, then everything below it. -/
def flatten (sealing : ContentRef → Digest) (tree : Node) : List Row :=
  row sealing 0 [] 1 tree :: descend sealing 0 1 tree

/-- An entry's attributes are its node's. -/
theorem attr_row (sealing : ContentRef → Digest) (parent : Nat) (name : Bytes) (first : Nat) (node : Node) :
    (row sealing parent name first node).payload.attr = Mount.attr node := by
  cases node <;> rfl

/-- An entry carries the name it was given. -/
theorem name_row (sealing : ContentRef → Digest) (parent : Nat) (name : Bytes) (first : Nat) (node : Node) :
    (row sealing parent name first node).name = name := by
  cases node <;> rfl

/-- A run has one entry per child. -/
theorem length_run (sealing : ContentRef → Digest) (parent : Nat) :
    ∀ (childBase : Nat) (entries : List (Bytes × Node)), (run sealing parent childBase entries).length = entries.length
  | _, [] => rfl
  | _, (_, _) :: rest => by simp [run, length_run sealing parent _ rest]

/-- `descend` produces exactly the entries below the node. -/
theorem length_descend (sealing : ContentRef → Digest) (node : Node) :
    ∀ self base : Nat, (descend sealing self base node).length = below node := by
  induction node using Tree.Node.induct with
  | file executable size content => intro self base; simp [descend, below]
  | symlink target => intro self base; simp [descend, below]
  | dir entries ih =>
    intro self base
    have inside : ∀ self base : Nat, (blocks sealing self base entries).length = inner entries := by
      induction entries with
      | nil => intro _ _; simp [blocks, inner]
      | cons head tail ihTail =>
        obtain ⟨name, node⟩ := head
        intro self base
        simp [blocks, inner, ih name node List.mem_cons_self,
          ihTail fun other child member => ih other child (List.mem_cons_of_mem _ member)]
    simp [descend, below, length_run, inside]

/-- `blocks` produces exactly the entries below the children. -/
theorem length_blocks (sealing : ContentRef → Digest) :
    ∀ (entries : List (Bytes × Node)) (self base : Nat), (blocks sealing self base entries).length = inner entries
  | [], _, _ => by simp [blocks, inner]
  | (_, node) :: rest, self, base => by
    simp [blocks, inner, length_descend, length_blocks sealing rest]

/-- The entries below two lists of children add up. -/
theorem inner_append : ∀ first second : List (Bytes × Node), inner (first ++ second) = inner first + inner second
  | [], _ => by simp [inner]
  | (_, _) :: rest, second => by simp [inner, inner_append rest second, Nat.add_assoc]

/-- A run splits where its children split. -/
theorem run_append (sealing : ContentRef → Digest) (parent : Nat) :
    ∀ (childBase : Nat) (first second : List (Bytes × Node)),
      run sealing parent childBase (first ++ second) =
        run sealing parent childBase first ++ run sealing parent (childBase + inner first) second
  | _, [], _ => by simp [run, inner]
  | childBase, (_, node) :: rest, second => by
    simp [run, inner, run_append sealing parent _ rest second, Nat.add_assoc]

/-- What is below a list of children splits where the children split. -/
theorem blocks_append (sealing : ContentRef → Digest) :
    ∀ (first second : List (Bytes × Node)) (self base : Nat),
      blocks sealing self base (first ++ second) =
        blocks sealing self base first ++ blocks sealing (self + first.length) (base + inner first) second
  | [], _, _, _ => by simp [blocks, inner]
  | (_, node) :: rest, second, self, base => by
    have shifted : self + 1 + rest.length = self + (rest.length + 1) := by omega
    simp [blocks, inner, blocks_append sealing rest second, Nat.add_assoc, shifted]

/-! ## Which node an entry is -/

/-- Everything below `node` sits in the table from index `base` on, laid
out for a node whose own index is `self`. -/
def Placed (sealing : ContentRef → Digest) (table : List Row) (self base : Nat) (node : Node) : Prop :=
  ∃ before after, table = before ++ descend sealing self base node ++ after ∧ before.length = base

/-- Entry `index` of the table is `node`: the entry is the node's, and what
is below the node is where the entry says. -/
def Shows (sealing : ContentRef → Digest) (table : List Row) (index : Nat) (node : Node) : Prop :=
  ∃ parent name first, table[index]? = some (row sealing parent name first node) ∧
    Placed sealing table index first node

/-- Entry 0 of a tree's table is the tree's root. -/
theorem shows_flatten (sealing : ContentRef → Digest) (tree : Node) : Shows sealing (flatten sealing tree) 0 tree :=
  ⟨0, [], 1, rfl, [row sealing 0 [] 1 tree], [], by simp [flatten], rfl⟩

/-- The entry after a prefix. -/
theorem getElem?_after {α : Type} (before : List α) (item : α) (after : List α) {index : Nat}
    (here : before.length = index) : (before ++ item :: after)[index]? = some item := by
  subst here
  simp

/-- A directory's child is the entry at the child's position in the
directory's run, and that entry names the directory as its parent. -/
theorem shows_child {sealing : ContentRef → Digest} {table : List Row} {index first : Nat}
    {childName : Bytes} {earlier later : List (Bytes × Node)} {child : Node}
    (placed : Placed sealing table index first (.dir (earlier ++ (childName, child) :: later))) :
    ∃ childFirst, table[first + earlier.length]? = some (row sealing index childName childFirst child) ∧
      Placed sealing table (first + earlier.length) childFirst child := by
  obtain ⟨before, after, whole, length⟩ := placed
  refine ⟨first + (earlier.length + (later.length + 1)) + inner earlier, ?_, ?_⟩
  · rw [whole]
    simp only [descend, run_append, run, blocks_append, blocks, List.length_append, List.length_cons,
      List.append_assoc, List.cons_append]
    rw [← List.append_assoc]
    exact getElem?_after _ _ _ (by simp [length, length_run])
  · refine ⟨before ++ (run sealing index (first + (earlier ++ (childName, child) :: later).length)
        (earlier ++ (childName, child) :: later) ++
          blocks sealing first (first + (earlier ++ (childName, child) :: later).length) earlier),
      blocks sealing (first + earlier.length + 1)
        (first + (earlier ++ (childName, child) :: later).length + inner earlier + below child) later ++ after,
      ?_, ?_⟩
    · rw [whole]
      simp [descend, blocks_append, blocks, List.append_assoc]
    · simp [length, length_run, length_blocks]
      omega

/-- A directory's run is the slice of the table its entry names. -/
theorem slice_of_placed {sealing : ContentRef → Digest} {table : List Row} {index first : Nat}
    {entries : List (Bytes × Node)} (placed : Placed sealing table index first (.dir entries)) :
    (table.drop first).take entries.length = run sealing index (first + entries.length) entries := by
  obtain ⟨before, after, whole, length⟩ := placed
  rw [whole, descend, List.append_assoc, List.drop_left' length, List.append_assoc,
    List.take_left' (length_run sealing index _ entries)]

/-- A run's names are its children's names, in order. -/
theorem names_run (sealing : ContentRef → Digest) (parent : Nat) :
    ∀ (childBase : Nat) (entries : List (Bytes × Node)),
      (run sealing parent childBase entries).map (·.name) = entries.map (·.1)
  | _, [] => rfl
  | _, (_, _) :: rest => by simp [run, name_row, names_run sealing parent _ rest]

/-- A run's names and file types are its children's, in order. -/
theorem kinds_run (sealing : ContentRef → Digest) (parent : Nat) :
    ∀ (childBase : Nat) (entries : List (Bytes × Node)),
      (run sealing parent childBase entries).map (fun entry => (entry.name, entry.payload.attr.kind)) =
        entries.map fun entry => (entry.1, (Mount.attr entry.2).kind)
  | _, [] => rfl
  | _, (_, _) :: rest => by simp [run, name_row, attr_row, kinds_run sealing parent _ rest]

/-! ## Sealed-file ids in a table -/

/-- An entry with its file's sealed-file id replaced by `sealing`'s. -/
def reseal (sealing : ContentRef → Digest) (entry : Row) : Row :=
  match entry.payload with
  | .file executable size content _ => { entry with payload := .file executable size content (sealing content) }
  | _ => entry

/-- An entry made with one sealing function, resealed with another, is the
entry made with the other. -/
theorem reseal_row (other sealing : ContentRef → Digest) (parent : Nat) (name : Bytes) (first : Nat) (node : Node) :
    reseal sealing (row other parent name first node) = row sealing parent name first node := by
  cases node <;> rfl

/-- A run resealed is the run of the other sealing function. -/
theorem reseal_run (other sealing : ContentRef → Digest) (parent : Nat) :
    ∀ (childBase : Nat) (entries : List (Bytes × Node)),
      (run other parent childBase entries).map (reseal sealing) = run sealing parent childBase entries
  | _, [] => rfl
  | _, (_, _) :: rest => by simp [run, reseal_row, reseal_run other sealing parent _ rest]

/-- Everything below a node, resealed, is what the other sealing function
gives. -/
theorem reseal_descend (other sealing : ContentRef → Digest) (node : Node) :
    ∀ self base : Nat, (descend other self base node).map (reseal sealing) = descend sealing self base node := by
  induction node using Tree.Node.induct with
  | file executable size content => intro self base; simp [descend]
  | symlink target => intro self base; simp [descend]
  | dir entries ih =>
    intro self base
    have inside : ∀ self base : Nat,
        (blocks other self base entries).map (reseal sealing) = blocks sealing self base entries := by
      induction entries with
      | nil => intro _ _; simp [blocks]
      | cons head tail ihTail =>
        obtain ⟨name, node⟩ := head
        intro self base
        simp [blocks, ih name node List.mem_cons_self,
          ihTail fun other child member => ih other child (List.mem_cons_of_mem _ member)]
    simp [descend, reseal_run, inside]

/-- The table depends on the sealing function only through the entries'
sealed-file ids: resealing one tree's table gives the other's. Two sealing
functions that agree on the tree's files give the same table, so a tree has
one index. -/
theorem flatten_reseal (other sealing : ContentRef → Digest) (tree : Node) :
    (flatten other tree).map (reseal sealing) = flatten sealing tree := by
  simp [flatten, reseal_row, reseal_descend]

/-- The sealed-file id a table records for a content reference: that of the
first file entry with the reference. -/
def sealOf (table : List Row) (content : ContentRef) : Digest :=
  match table.findSome? fun entry =>
      match entry.payload with
      | .file _ _ found sealed => if found = content then some sealed else none
      | _ => none with
  | some sealed => sealed
  | none => ⟨[]⟩

/-- A tree's table gives back the sealed-file ids it was made with. -/
theorem flatten_sealOf (sealing : ContentRef → Digest) (tree : Node) :
    flatten (sealOf (flatten sealing tree)) tree = flatten sealing tree := by
  have fixed : ∀ entry ∈ flatten sealing tree, reseal (sealOf (flatten sealing tree)) entry = entry := by
    intro entry member
    have made : ∀ item ∈ flatten sealing tree, reseal sealing item = item := by
      intro item inTable
      rw [← flatten_reseal sealing sealing tree] at inTable
      obtain ⟨source, _, rfl⟩ := List.mem_map.mp inTable
      obtain ⟨sourceParent, sourceName, sourcePayload⟩ := source
      cases sourcePayload <;> rfl
    obtain ⟨parent, name, payload⟩ := entry
    cases payload with
    | symlink target => rfl
    | dir first count links => rfl
    | file executable size content sealed =>
      have own := made _ member
      simp only [reseal, Row.mk.injEq, Payload.file.injEq, true_and] at own
      simp only [reseal, sealOf]
      cases found : (flatten sealing tree).findSome? fun entry =>
          match entry.payload with
          | .file _ _ found sealed => if found = content then some sealed else none
          | _ => none with
      | none =>
        have absent := List.findSome?_eq_none_iff.mp found _ member
        simp at absent
      | some other =>
        obtain ⟨item, inTable, hit⟩ := List.exists_of_findSome?_eq_some found
        obtain ⟨itemParent, itemName, itemPayload⟩ := item
        cases itemPayload with
        | symlink target => simp at hit
        | dir first count links => simp at hit
        | file itemExecutable itemSize itemContent itemSealed =>
          have itemOwn := made _ inTable
          simp only [reseal, Row.mk.injEq, Payload.file.injEq, true_and] at itemOwn
          simp only at hit
          split at hit
          · next same =>
            simp only [Option.some.injEq] at hit
            rw [← hit, ← itemOwn, same, own]
          · cases hit
  conv => rhs; rw [← List.map_id (flatten sealing tree)]
  rw [← flatten_reseal sealing (sealOf (flatten sealing tree)) tree]
  exact List.map_congr_left fun entry member => by simpa using fixed entry member

/-! ## Bytes -/

/-- The first eight bytes of every index. -/
def magic : Bytes := Ident.ascii "TRNINDEX"

/-- The length of the header. The entry table starts here. -/
def headerSize : Nat := 40

/-- The length of one entry. -/
def rowSize : Nat := 104

/-- The widths, in bytes, of an entry's twelve integer fields, in order. -/
def fieldWidths : List Nat := [1, 1, 1, 1, 4, 8, 4, 4, 4, 4, 4, 4]

/-- The widths of the header's four integer fields. -/
def headerWidths : List Nat := [8, 8, 8, 8]

/-- Numbers written one after another, each little-endian in its width. -/
def pack : List Nat → List Nat → Bytes
  | width :: widths, value :: values => Nar.le width value ++ pack widths values
  | _, _ => []

/-- Reads numbers of the given widths from the front of a buffer. Bytes past
the end read as absent, so a short buffer gives small numbers; the caller
checks the buffer's length. -/
def unpack : List Nat → Bytes → List Nat
  | [], _ => []
  | width :: widths, bytes => Nar.unle (bytes.take width) :: unpack widths (bytes.drop width)

/-- Whether each number fits its width. -/
def fitsWidths : List Nat → List Nat → Bool
  | width :: widths, value :: values => decide (value < 256 ^ width) && fitsWidths widths values
  | [], [] => true
  | _, _ => false

/-- Numbers that fit their widths are read back as written. -/
theorem unpack_pack : ∀ (widths values : List Nat) (rest : Bytes), fitsWidths widths values = true →
    unpack widths (pack widths values ++ rest) = values
  | [], [], _, _ => rfl
  | [], _ :: _, _, fit => by simp [fitsWidths] at fit
  | _ :: _, [], _, fit => by simp [fitsWidths] at fit
  | width :: widths, value :: values, rest, fit => by
    simp only [fitsWidths, Bool.and_eq_true, decide_eq_true_eq] at fit
    simp only [pack, unpack, List.append_assoc]
    rw [List.take_left' (Nar.length_le width value), List.drop_left' (Nar.length_le width value),
      Nar.unle_le, Nat.mod_eq_of_lt fit.1, unpack_pack widths values rest fit.2]

/-- The content form field: 1 for one chunk, 2 for a manifest. -/
def contentForm : ContentRef → Nat
  | .inline _ => 1
  | .chunked _ => 2

/-- The digest a content reference carries. -/
def contentDigest : ContentRef → Digest
  | .inline chunk => chunk
  | .chunked manifest => manifest

/-- The content reference of a form field and a digest field. -/
def contentOf (form : Nat) (digest : Bytes) : Option ContentRef :=
  if form = 1 then some (.inline ⟨digest⟩) else if form = 2 then some (.chunked ⟨digest⟩) else none

/-- A digest as a 32-byte field. -/
def digestField (digest : Bytes) : Bytes :=
  (digest ++ List.replicate 32 0).take 32

/-- An entry's bytes in the arena: its name, then its target if it is a
link. -/
def Row.text (entry : Row) : Bytes :=
  match entry.payload with
  | .symlink target => entry.name ++ target
  | _ => entry.name

/-- An entry's twelve integer fields, given where its name starts in the
arena. -/
def numbers (offset : Nat) (entry : Row) : List Nat :=
  match entry.payload with
  | .file executable size content _ =>
    [1, executable.toNat, contentForm content, 0, entry.parent, size, 0, 0, offset, entry.name.length, 0, 1]
  | .symlink target =>
    [2, 0, 0, 0, entry.parent, target.length, 0, 0, offset, entry.name.length, offset + entry.name.length, 1]
  | .dir first count links => [3, 0, 0, 0, entry.parent, 0, first, count, offset, entry.name.length, 0, links]

/-- An entry's two digest fields: 64 bytes. -/
def digests (entry : Row) : Bytes :=
  match entry.payload with
  | .file _ _ content sealed => digestField (contentDigest content).bytes ++ digestField sealed.bytes
  | _ => List.replicate 64 0

/-- One entry's 104 bytes. -/
def encodeRow (offset : Nat) (entry : Row) : Bytes :=
  pack fieldWidths (numbers offset entry) ++ digests entry

/-- The arena: every entry's name and target, in table order. -/
def arena : List Row → Bytes
  | [] => []
  | entry :: rest => entry.text ++ arena rest

/-- The entry table's bytes. `offset` is where the first entry's name starts
in the arena. -/
def encodeRows : Nat → List Row → Bytes
  | _, [] => []
  | offset, entry :: rest => encodeRow offset entry ++ encodeRows (offset + entry.text.length) rest

/-- The header's four integers for a table. -/
def headerNumbers (table : List Row) : List Nat :=
  [table.length, headerSize, headerSize + rowSize * table.length, (arena table).length]

/-- A table's bytes: header, entries, arena, and zero padding to a multiple
of 8. -/
def encode (table : List Row) : Bytes :=
  magic ++ (pack headerWidths (headerNumbers table) ++ (encodeRows 0 table ++ (arena table ++
    List.replicate (Nar.pad (headerSize + rowSize * table.length + (arena table).length)) 0)))

/-- Whether an entry's fields fit: every integer in its width, and a file's
two digests 32 bytes each. -/
def rowFits (offset : Nat) (entry : Row) : Bool :=
  fitsWidths fieldWidths (numbers offset entry) &&
    match entry.payload with
    | .file _ _ content sealed => (contentDigest content).bytes.length == 32 && sealed.bytes.length == 32
    | _ => true

/-- Whether every entry of a table fits. -/
def rowsFit : Nat → List Row → Bool
  | _, [] => true
  | offset, entry :: rest => rowFits offset entry && rowsFit (offset + entry.text.length) rest

/-- Whether a table can be written: every entry and the header fit. -/
def tableFits (table : List Row) : Bool :=
  rowsFit 0 table && fitsWidths headerWidths (headerNumbers table)

/-- Each option of a list, or nothing when one is missing. -/
def traverse {α β : Type} (f : α → Option β) : List α → Option (List β)
  | [] => some []
  | item :: rest =>
    match f item, traverse f rest with
    | some value, some values => some (value :: values)
    | _, _ => none

/-- Reads one entry from its 104 bytes. The name and target are slices of
the arena. Refuses a record of the wrong length, a name or target that does
not lie inside the arena, and an unknown kind or content form. -/
def decodeRow (arenaBytes record : Bytes) : Option Row :=
  match unpack fieldWidths record with
  | [kind, executable, form, _, parent, size, first, count, nameOffset, nameLength, targetOffset, links] =>
    if record.length = rowSize ∧ nameOffset + nameLength ≤ arenaBytes.length then
      let name := (arenaBytes.drop nameOffset).take nameLength
      if kind = 1 then
        (contentOf form ((record.drop 40).take 32)).map fun content =>
          ⟨parent, name, .file (executable != 0) size content ⟨record.drop 72⟩⟩
      else if kind = 2 then
        if targetOffset + size ≤ arenaBytes.length then
          some ⟨parent, name, .symlink ((arenaBytes.drop targetOffset).take size)⟩
        else none
      else if kind = 3 then some ⟨parent, name, .dir first count links⟩
      else none
    else none
  | _ => none

/-- The record of entry `entry` in a buffer: 104 bytes from offset
`40 + 104 * entry`, fewer if the buffer ends. -/
def record (bytes : Bytes) (entry : Nat) : Bytes :=
  (bytes.drop (headerSize + rowSize * entry)).take rowSize

/-- Reads the table from a buffer. Refuses a wrong magic, an entry table
that does not start right after the header, an arena that does not start
right after the entry table, an arena that runs past the buffer, and any
entry `decodeRow` refuses. -/
def decode (bytes : Bytes) : Option (List Row) :=
  match unpack headerWidths (bytes.drop 8) with
  | [count, entries, arenaOffset, arenaLength] =>
    if bytes.take 8 = magic ∧ entries = headerSize ∧ arenaOffset = headerSize + rowSize * count ∧
        arenaOffset + arenaLength ≤ bytes.length then
      traverse (fun entry => decodeRow ((bytes.drop arenaOffset).take arenaLength) (record bytes entry))
        (List.range' 0 count)
    else none
  | _ => none

/-- The integer fields are 40 bytes. -/
theorem length_numbers (offset : Nat) (entry : Row) :
    (pack fieldWidths (numbers offset entry)).length = 40 := by
  obtain ⟨parent, name, payload⟩ := entry
  cases payload <;> simp [numbers, fieldWidths, pack, Nar.length_le]

/-- A digest field is 32 bytes. -/
theorem length_digestField (digest : Bytes) : (digestField digest).length = 32 := by
  simp [digestField]

/-- A 32-byte digest is its own field. -/
theorem digestField_whole {digest : Bytes} (whole : digest.length = 32) : digestField digest = digest :=
  List.take_left' whole

/-- An entry is 104 bytes. -/
theorem length_encodeRow (offset : Nat) (entry : Row) : (encodeRow offset entry).length = rowSize := by
  have integers := length_numbers offset entry
  obtain ⟨parent, name, payload⟩ := entry
  cases payload <;> simp [encodeRow, digests, integers, length_digestField, rowSize]

/-- The entry table is 104 bytes per entry. -/
theorem length_encodeRows : ∀ (table : List Row) (offset : Nat),
    (encodeRows offset table).length = rowSize * table.length
  | [], _ => rfl
  | entry :: rest, offset => by
    simp [encodeRows, length_encodeRow, length_encodeRows rest, Nat.mul_add, Nat.add_comm]

/-- The arena of two tables is their arenas in order. -/
theorem arena_append : ∀ first second : List Row, arena (first ++ second) = arena first ++ arena second
  | [], _ => rfl
  | entry :: rest, second => by simp [arena, arena_append rest second]

/-- The entry table splits where the table splits. -/
theorem encodeRows_append : ∀ (first second : List Row) (offset : Nat),
    encodeRows offset (first ++ second) =
      encodeRows offset first ++ encodeRows (offset + (arena first).length) second
  | [], _, _ => by simp [encodeRows, arena]
  | entry :: rest, second, offset => by
    simp [encodeRows, arena, encodeRows_append rest second, Nat.add_assoc]

/-- A table that fits has every entry fitting at its own offset. -/
theorem rowsFit_split : ∀ (first : List Row) (entry : Row) (second : List Row) (offset : Nat),
    rowsFit offset (first ++ entry :: second) = true → rowFits (offset + (arena first).length) entry = true
  | [], _, _, _, fit => by
    simp only [List.nil_append, rowsFit, Bool.and_eq_true] at fit
    simpa [arena] using fit.1
  | head :: rest, entry, second, offset, fit => by
    simp only [List.cons_append, rowsFit, Bool.and_eq_true] at fit
    have := rowsFit_split rest entry second _ fit.2
    simpa [arena, Nat.add_assoc] using this

/-- The middle of three pieces, cut out by its offset and length. -/
theorem slice_middle {before : Bytes} (middle after : Bytes) {offset : Nat} (here : before.length = offset) :
    ((before ++ (middle ++ after)).drop offset).take middle.length = middle := by
  rw [List.drop_left' here, List.take_left' rfl]

/-- An entry that fits is read back from its bytes, given an arena that
holds its text at its offset. -/
theorem decodeRow_encodeRow {entry : Row} {offset : Nat} {before : Bytes} (after : Bytes)
    (fit : rowFits offset entry = true) (here : before.length = offset) :
    decodeRow (before ++ (entry.text ++ after)) (encodeRow offset entry) = some entry := by
  simp only [rowFits, Bool.and_eq_true] at fit
  have integers : unpack fieldWidths (encodeRow offset entry) = numbers offset entry :=
    unpack_pack fieldWidths (numbers offset entry) (digests entry) fit.1
  have whole := length_encodeRow offset entry
  have packed := length_numbers offset entry
  obtain ⟨parent, name, payload⟩ := entry
  cases payload with
  | file executable size content sealed =>
    have lengths := fit.2
    simp only [Bool.and_eq_true, beq_iff_eq] at lengths
    have first : ((encodeRow offset ⟨parent, name, .file executable size content sealed⟩).drop 40).take 32 =
        (contentDigest content).bytes := by
      rw [encodeRow, List.drop_left' packed]
      simp only [digests]
      rw [List.take_left' (length_digestField _), digestField_whole lengths.1]
    have second : (encodeRow offset ⟨parent, name, .file executable size content sealed⟩).drop 72 =
        sealed.bytes := by
      rw [encodeRow]
      simp only [digests]
      rw [← List.append_assoc, List.drop_left' (by simp [packed, length_digestField]),
        digestField_whole lengths.2]
    have bit : (executable.toNat != 0) = executable := by cases executable <;> rfl
    have reference : contentOf (contentForm content) (contentDigest content).bytes = some content := by
      cases content <;> rfl
    generalize encodeRow offset ⟨parent, name, .file executable size content sealed⟩ = bytes at *
    simp only [numbers] at integers
    simp only [Row.text]
    simp [decodeRow, integers, whole, first, second, bit, reference, here]
  | symlink target =>
    generalize encodeRow offset ⟨parent, name, .symlink target⟩ = bytes at *
    simp only [numbers] at integers
    simp only [Row.text]
    simp [decodeRow, integers, whole, here]
    refine ⟨by omega, ?_⟩
    rw [← List.append_assoc before]
    exact slice_middle target after (by simp [here])
  | dir first count links =>
    generalize encodeRow offset ⟨parent, name, .dir first count links⟩ = bytes at *
    simp only [numbers] at integers
    simp only [Row.text]
    simp [decodeRow, integers, whole, here]

/-- A list whose every item is at its position is what `traverse` gives
over the positions. -/
theorem traverse_range {α : Type} (f : Nat → Option α) : ∀ (items : List α) (start : Nat),
    (∀ earlier item later, items = earlier ++ item :: later → f (start + earlier.length) = some item) →
    traverse f (List.range' start items.length) = some items
  | [], _, _ => rfl
  | item :: rest, start, each => by
    have head := each [] item rest rfl
    have tail := traverse_range f rest (start + 1) fun earlier other later split => by
      have := each (item :: earlier) other later (by rw [split]; rfl)
      simpa [Nat.add_assoc, Nat.add_comm 1] using this
    simp only [List.length_nil, Nat.add_zero] at head
    simp only [List.length_cons, List.range'_succ, traverse, head, tail]

/-- What `traverse` gives over a range holds, at each position, what the
function gives there. -/
theorem traverse_get {α : Type} (f : Nat → Option α) : ∀ (count start : Nat) (items : List α),
    traverse f (List.range' start count) = some items →
    items.length = count ∧ ∀ position, position < count → f (start + position) = items[position]?
  | 0, _, items, done => by
    simp only [List.range'_zero, traverse, Option.some.injEq] at done
    subst done
    exact ⟨rfl, fun _ small => absurd small (Nat.not_lt_zero _)⟩
  | count + 1, start, items, done => by
    simp only [List.range'_succ, traverse] at done
    cases head : f start with
    | none => simp [head] at done
    | some value =>
      cases tail : traverse f (List.range' (start + 1) count) with
      | none => simp [head, tail] at done
      | some values =>
        simp only [head, tail, Option.some.injEq] at done
        subst done
        obtain ⟨length, each⟩ := traverse_get f count (start + 1) values tail
        refine ⟨by simp [length], fun position small => ?_⟩
        cases position with
        | zero => simpa using head
        | succ position =>
          have := each position (by omega)
          simpa [Nat.add_assoc, Nat.add_comm 1] using this

/-- The magic is eight bytes. -/
theorem length_magic : magic.length = 8 := by decide

/-- The header's integers are 32 bytes. -/
theorem length_header (table : List Row) : (pack headerWidths (headerNumbers table)).length = 32 := by
  simp [headerWidths, headerNumbers, pack, Nar.length_le]

/-- A table that fits is read back from its bytes. -/
theorem decode_encode {table : List Row} (fit : tableFits table = true) : decode (encode table) = some table := by
  simp only [tableFits, Bool.and_eq_true] at fit
  have header := unpack_pack headerWidths (headerNumbers table) (encodeRows 0 table ++ (arena table ++
    List.replicate (Nar.pad (headerSize + rowSize * table.length + (arena table).length)) 0)) fit.2
  have arenaAt : ((encode table).drop (headerSize + rowSize * table.length)).take (arena table).length =
      arena table := by
    unfold encode
    rw [← List.append_assoc, ← List.append_assoc]
    exact slice_middle _ _ (by simp [length_magic, length_header, length_encodeRows, headerSize]; omega)
  have each : ∀ earlier entry later, table = earlier ++ entry :: later →
      decodeRow (arena table) (record (encode table) (0 + earlier.length)) = some entry := by
    intro earlier entry later split
    have shape : encode table = (magic ++ pack headerWidths (headerNumbers table) ++ encodeRows 0 earlier) ++
        (encodeRow (0 + (arena earlier).length) entry ++
          (encodeRows (0 + (arena earlier).length + entry.text.length) later ++ (arena table ++
            List.replicate (Nar.pad (headerSize + rowSize * table.length + (arena table).length)) 0))) := by
      rw [encode]
      conv => lhs; arg 2; arg 2; arg 1; rw [split, encodeRows_append]
      simp [encodeRows, List.append_assoc]
    have piece := slice_middle (encodeRow (0 + (arena earlier).length) entry)
      (encodeRows (0 + (arena earlier).length + entry.text.length) later ++ (arena table ++
        List.replicate (Nar.pad (headerSize + rowSize * table.length + (arena table).length)) 0))
      (before := magic ++ pack headerWidths (headerNumbers table) ++ encodeRows 0 earlier)
      (offset := headerSize + rowSize * (0 + earlier.length))
      (by simp [length_magic, length_header, length_encodeRows, headerSize]; omega)
    rw [length_encodeRow, ← shape] at piece
    rw [record, piece, split, arena_append]
    simp only [arena]
    exact decodeRow_encodeRow _ (by simpa using rowsFit_split earlier entry later 0 (split ▸ fit.1)) (by simp)
  have rows := traverse_range (fun entry => decodeRow (arena table) (record (encode table) entry)) table 0 each
  have bound : headerSize + rowSize * table.length + (arena table).length ≤ (encode table).length := by
    simp only [encode, List.length_append, length_magic, length_header, length_encodeRows, headerSize,
      List.length_replicate]
    omega
  have front : (encode table).take 8 = magic := List.take_left' length_magic
  have rest : (encode table).drop 8 = pack headerWidths (headerNumbers table) ++ (encodeRows 0 table ++
      (arena table ++ List.replicate (Nar.pad (headerSize + rowSize * table.length + (arena table).length)) 0)) :=
    List.drop_left' length_magic
  unfold decode
  rw [rest, header]
  simp only [headerNumbers, front, bound, and_self, ↓reduceIte, arenaAt]
  exact rows

/-! ## From the table back to a tree -/

/-- The node an entry stands for, read from the table: a directory's
children are the entries of its run. `fuel` bounds the depth; a table whose
runs loop gives nothing. -/
def rebuildAt (table : List Row) : Nat → Nat → Option Node
  | 0, _ => none
  | fuel + 1, entry =>
    match table[entry]? with
    | none => none
    | some found =>
      match found.payload with
      | .file executable size content _ => some (.file executable size content)
      | .symlink target => some (.symlink target)
      | .dir first count _ =>
        (traverse (fun child =>
          match table[child]?, rebuildAt table fuel child with
          | some childEntry, some node => some (childEntry.name, node)
          | _, _ => none) (List.range' first count)).map Node.dir

/-- The tree a table describes, from entry 0. -/
def rebuild (table : List Row) : Option Node :=
  rebuildAt table table.length 0

/-- A child has fewer entries below it than its directory. -/
theorem below_child (earlier later : List (Bytes × Node)) (name : Bytes) (child : Node) :
    below child < below (.dir (earlier ++ (name, child) :: later)) := by
  simp [below, inner_append, inner]
  omega

/-- An entry that is a node rebuilds to that node. -/
theorem rebuildAt_shows {sealing : ContentRef → Digest} {table : List Row} (node : Node) :
    ∀ fuel entry : Nat, Shows sealing table entry node → below node < fuel →
      rebuildAt table fuel entry = some node := by
  induction node using Tree.Node.induct with
  | file executable size content =>
    intro fuel entry shows enough
    obtain ⟨parent, name, first, found, _⟩ := shows
    cases fuel with
    | zero => omega
    | succ fuel => simp [rebuildAt, found, row]
  | symlink target =>
    intro fuel entry shows enough
    obtain ⟨parent, name, first, found, _⟩ := shows
    cases fuel with
    | zero => omega
    | succ fuel => simp [rebuildAt, found, row]
  | dir entries ih =>
    intro fuel entry shows enough
    obtain ⟨parent, name, first, found, placed⟩ := shows
    cases fuel with
    | zero => omega
    | succ fuel =>
      have children := traverse_range (fun child =>
          match table[child]?, rebuildAt table fuel child with
          | some childEntry, some node => some (childEntry.name, node)
          | _, _ => none) entries first (by
        intro earlier item later split
        obtain ⟨childName, child⟩ := item
        subst split
        obtain ⟨childFirst, childFound, childPlaced⟩ := shows_child placed
        have smaller := below_child earlier later childName child
        have built := ih childName child (by simp) fuel (first + earlier.length)
          ⟨entry, childName, childFirst, childFound, childPlaced⟩ (by omega)
        simp [childFound, built, name_row])
      simp [rebuildAt, found, row, children]

/-! ## Validation -/

/-- A validated index: the buffer, the table read from it, and the tree the
table describes. An implementation keeps the mapped buffer; the table and
tree are what its bytes mean. -/
structure Index where
  /-- The buffer. -/
  bytes : Bytes
  /-- The entries, in order. -/
  table : List Row
  /-- The tree. -/
  tree : Node

/-- The sealed-file id the index records for a content reference. -/
def Index.sealing (index : Index) : ContentRef → Digest :=
  sealOf index.table

/-- What holds of every index `validate` returns. -/
structure Valid (index : Index) : Prop where
  /-- The tree is canonical. -/
  canonical : Tree.Canonical index.tree
  /-- The table is the tree's table. -/
  table : index.table = flatten index.sealing index.tree
  /-- The buffer is the table's bytes. -/
  bytes : index.bytes = encode index.table
  /-- Reading the buffer with bounds checks gives the table. -/
  decoded : decode index.bytes = some index.table

/-- The index of a tree, given each file's sealed-file id. -/
def compile (sealing : ContentRef → Digest) (tree : Node) : Bytes :=
  encode (flatten sealing tree)

/-- Whether a tree can be compiled: every field of its table fits. -/
def fits (sealing : ContentRef → Digest) (tree : Node) : Bool :=
  tableFits (flatten sealing tree)

/-- The index's own sealed-file id. The index is sealed like any file. -/
def indexId (sealing : ContentRef → Digest) (tree : Node) : Digest :=
  fileId (compile sealing tree)

/-- Two sealing functions that agree on every file entry of a tree's table
give the same index: the index is a function of the tree and of its own
files' sealed-file ids, and of nothing else. -/
theorem compile_agree (other sealing : ContentRef → Digest) (tree : Node)
    (agree : ∀ entry ∈ flatten other tree, reseal sealing entry = entry) :
    compile sealing tree = compile other tree := by
  unfold compile
  rw [← flatten_reseal other sealing tree]
  congr 1
  conv => rhs; rw [← List.map_id (flatten other tree)]
  exact List.map_congr_left fun entry member => by simpa using agree entry member

/-- Checks a buffer. It is accepted exactly when it is the compilation of
the canonical tree its table describes. -/
def validate (bytes : Bytes) : Option Index :=
  match decode bytes with
  | none => none
  | some table =>
    match rebuild table with
    | none => none
    | some tree =>
      if Tree.canonical tree = true ∧ flatten (sealOf table) tree = table ∧ encode table = bytes then
        some ⟨bytes, table, tree⟩
      else none

/-- Why a buffer is refused, in the order the checks run. -/
inductive Problem where
  /-- The header or an entry cannot be read: wrong magic, a section out of
  place or out of bounds, a name or target outside the arena, an unknown
  kind or content form. -/
  | unreadable
  /-- The entries' runs do not describe a tree: a run leaves the table or
  loops. -/
  | noTree
  /-- The tree described is not canonical: a name is invalid, or a run is
  not in strictly ascending name order. -/
  | notCanonical
  /-- Some byte differs from the compilation of the tree described. -/
  | notExact
  deriving DecidableEq, Repr

/-- The first reason `validate` refuses a buffer, or nothing when it
accepts. -/
def diagnose (bytes : Bytes) : Option Problem :=
  match decode bytes with
  | none => some .unreadable
  | some table =>
    match rebuild table with
    | none => some .noTree
    | some tree =>
      if Tree.canonical tree = false then some .notCanonical
      else if flatten (sealOf table) tree = table ∧ encode table = bytes then none
      else some .notExact

/-- A buffer has no problem exactly when it is accepted. -/
theorem diagnose_validate (bytes : Bytes) : diagnose bytes = none ↔ (validate bytes).isSome = true := by
  unfold diagnose validate
  cases decoded : decode bytes with
  | none => simp
  | some table =>
    cases rebuilt : rebuild table with
    | none => simp [rebuilt]
    | some tree =>
      cases canonical : Tree.canonical tree
      · simp [rebuilt, canonical]
      · by_cases exact : flatten (sealOf table) tree = table ∧ encode table = bytes <;>
          simp [rebuilt, canonical, exact]

/-- An accepted buffer is a valid index of itself. -/
theorem validate_valid {bytes : Bytes} {index : Index} (accepted : validate bytes = some index) :
    Valid index ∧ index.bytes = bytes := by
  unfold validate at accepted
  cases decoded : decode bytes with
  | none => simp [decoded] at accepted
  | some table =>
    cases rebuilt : rebuild table with
    | none => simp [decoded, rebuilt] at accepted
    | some tree =>
      simp only [decoded, rebuilt] at accepted
      split at accepted
      · next checks =>
        cases accepted
        exact ⟨⟨(Tree.canonical_iff tree).mp checks.1, checks.2.1.symm, checks.2.2.symm, decoded⟩, rfl⟩
      · cases accepted

/-- An accepted buffer is the compilation of the tree the index holds, with
the sealed-file ids the index records. -/
theorem validate_exact {bytes : Bytes} {index : Index} (accepted : validate bytes = some index) :
    bytes = compile index.sealing index.tree := by
  obtain ⟨valid, same⟩ := validate_valid accepted
  rw [← same, valid.bytes, compile, ← valid.table]

/-- The compilation of a canonical tree that fits is accepted, and the index
holds that tree and its table. -/
theorem validate_compile {sealing : ContentRef → Digest} {tree : Node} (fit : fits sealing tree = true)
    (canonical : Tree.Canonical tree) :
    validate (compile sealing tree) = some ⟨compile sealing tree, flatten sealing tree, tree⟩ := by
  have rebuilt : rebuild (flatten sealing tree) = some tree :=
    rebuildAt_shows tree _ 0 (shows_flatten sealing tree) (by simp [flatten, length_descend])
  simp [validate, compile, decode_encode fit, rebuilt, (Tree.canonical_iff tree).mpr canonical, flatten_sealOf]

/-- Two canonical trees with one index are the same tree. -/
theorem compile_injective {sealing : ContentRef → Digest} {first second : Node}
    (fitFirst : fits sealing first = true) (fitSecond : fits sealing second = true)
    (canonicalFirst : Tree.Canonical first) (canonicalSecond : Tree.Canonical second)
    (same : compile sealing first = compile sealing second) : first = second := by
  have one := validate_compile fitFirst canonicalFirst
  have two := validate_compile fitSecond canonicalSecond
  rw [same, two] at one
  simpa using (congrArg (fun result => result.map Index.tree) one).symm

/-- Every byte of a valid index is determined by its tree and sealed-file
ids. So a buffer that differs from a valid index in any byte and is still
accepted is the index of a different tree or of different sealed files; it
is never taken for the original. -/
theorem corruption_refused {bytes other : Bytes} {index otherIndex : Index}
    (accepted : validate bytes = some index) (alsoAccepted : validate other = some otherIndex)
    (sameTree : otherIndex.tree = index.tree) (sameSealing : otherIndex.sealing = index.sealing) :
    other = bytes := by
  rw [validate_exact accepted, validate_exact alsoAccepted, sameTree, sameSealing]

/-! ## Readers -/

/-- Entry `entry` of the index is `node`. -/
def Index.Shows (index : Index) (entry : Nat) (node : Node) : Prop :=
  Format.Index.Shows index.sealing index.table entry node

/-- The attributes of an entry. -/
def attrOf (index : Index) (entry : Nat) : Option Attr :=
  index.table[entry]?.map (·.payload.attr)

/-- The target of a link entry. -/
def readlink (index : Index) (entry : Nat) : Option Bytes :=
  match index.table[entry]? with
  | some ⟨_, _, .symlink target⟩ => some target
  | _ => none

/-- The sealed-file id of a file entry. -/
def sealedOf (index : Index) (entry : Nat) : Option Digest :=
  match index.table[entry]? with
  | some ⟨_, _, .file _ _ _ sealed⟩ => some sealed
  | _ => none

/-- The run of a directory entry: one slice of the table. -/
def children (index : Index) (entry : Nat) : Option (List Row) :=
  match index.table[entry]? with
  | some ⟨_, _, .dir first count _⟩ => some ((index.table.drop first).take count)
  | _ => none

/-- What reading a directory entry returns: `.`, `..`, then the run's names
and file types. -/
def readdir (index : Index) (entry : Nat) : Option (List (Bytes × FileKind)) :=
  (children index entry).map fun rows =>
    (Surface.dot, .directory) :: (Surface.dotDot, .directory) ::
      rows.map fun child => (child.name, child.payload.attr.kind)

/-- Binary search for `name` among positions `low` up to `high`, where `key`
gives the name at a position and the names ascend. -/
def search (key : Nat → Option Bytes) (name : Bytes) (low high : Nat) : Option Nat :=
  if _ : low < high then
    match key ((low + high) / 2) with
    | none => none
    | some other =>
      if name = other then some ((low + high) / 2)
      else if name < other then search key name low ((low + high) / 2)
      else search key name ((low + high) / 2 + 1) high
  else none
termination_by high - low
decreasing_by all_goals omega

/-- The index of the child with a given name under a directory entry: a
binary search in the entry's run. -/
def lookupChild (index : Index) (entry : Nat) (name : Bytes) : Option Nat :=
  match index.table[entry]? with
  | some ⟨_, _, .dir first count _⟩ =>
    (search (fun position => ((index.table.drop first).take count)[position]?.map (·.name)) name 0 count).map
      (first + ·)
  | _ => none

/-- The entry at a path below an entry: one `lookupChild` per name. -/
def walk (index : Index) : Nat → Path → Option Nat
  | entry, [] => some entry
  | entry, name :: rest =>
    match lookupChild index entry name with
    | some child => walk index child rest
    | none => none

/-- The entry at a path from the root. -/
def locate (index : Index) (path : Path) : Option Nat :=
  walk index 0 path

/-- What the search finds is in range and has the name. -/
theorem search_sound (names : List Bytes) (name : Bytes) : ∀ span low high : Nat, high - low ≤ span →
    ∀ position, search (fun at_ => names[at_]?) name low high = some position →
      low ≤ position ∧ position < high ∧ names[position]? = some name
  | 0, low, high, small, position, found => by
    rw [search] at found
    have : ¬low < high := by omega
    simp [this] at found
  | span + 1, low, high, small, position, found => by
    rw [search] at found
    split at found
    · split at found
      · cases found
      · next other middle =>
        split at found
        · next same =>
          simp only [Option.some.injEq] at found
          subst found
          exact ⟨by omega, by omega, by rw [middle, same]⟩
        · split at found
          · obtain ⟨above, under, named⟩ :=
              search_sound names name span low ((low + high) / 2) (by omega) position found
            exact ⟨above, by omega, named⟩
          · obtain ⟨above, under, named⟩ :=
              search_sound names name span ((low + high) / 2 + 1) high (by omega) position found
            exact ⟨by omega, under, named⟩
    · cases found

/-- Among ascending names, a search that finds nothing means the name is at
no position in range. -/
theorem search_complete {names : List Bytes} (sorted : names.Pairwise (· < ·)) (name : Bytes) :
    ∀ span low high : Nat, high - low ≤ span → high ≤ names.length →
      search (fun at_ => names[at_]?) name low high = none →
      ∀ position, low ≤ position → position < high → names[position]? ≠ some name
  | 0, low, high, small, _, _, position, above, under => by omega
  | span + 1, low, high, small, inside, missing, position, above, under => by
    have ascending := List.pairwise_iff_getElem.mp sorted
    rw [search] at missing
    split at missing
    · next nonempty =>
      have middleInside : (low + high) / 2 < names.length := by omega
      have here : names[(low + high) / 2]? = some names[(low + high) / 2] := List.getElem?_eq_getElem middleInside
      simp only [here] at missing
      intro held
      obtain ⟨positionInside, value⟩ := List.getElem?_eq_some_iff.mp held
      split at missing
      · cases missing
      · next differs =>
        split at missing
        · next less =>
          by_cases left : position < (low + high) / 2
          · exact search_complete sorted name span low ((low + high) / 2) (by omega) (by omega) missing
              position above left held
          · by_cases same : position = (low + high) / 2
            · subst same
              exact differs value.symm
            · have order := ascending ((low + high) / 2) position middleInside positionInside (by omega)
              rw [value] at order
              exact List.lt_asymm order less
        · next notLess =>
          by_cases right : (low + high) / 2 < position
          · exact search_complete sorted name span ((low + high) / 2 + 1) high (by omega) inside missing
              position (by omega) under held
          · by_cases same : position = (low + high) / 2
            · subst same
              exact differs value.symm
            · have order := ascending position ((low + high) / 2) positionInside middleInside (by omega)
              rw [value] at order
              exact notLess order
    · omega

/-- The item at a position splits the list around it. -/
theorem split_at {α : Type} : ∀ {list : List α} {position : Nat} {item : α}, list[position]? = some item →
    ∃ earlier later, list = earlier ++ item :: later ∧ earlier.length = position
  | [], _, _, found => by simp at found
  | head :: rest, 0, item, found => by
    simp only [List.getElem?_cons_zero, Option.some.injEq] at found
    exact ⟨[], rest, by simp [found], rfl⟩
  | head :: rest, position + 1, item, found => by
    simp only [List.getElem?_cons_succ] at found
    obtain ⟨earlier, later, split, length⟩ := split_at found
    exact ⟨head :: earlier, later, by simp [split], by simp [length]⟩

/-- The root is entry 0. -/
theorem shows_root {index : Index} (valid : Valid index) : index.Shows 0 index.tree := by
  have root := shows_flatten index.sealing index.tree
  rw [← valid.table] at root
  exact root

/-- An entry reports its node's attributes. -/
theorem attrOf_shows {index : Index} {entry : Nat} {node : Node} (shows : index.Shows entry node) :
    attrOf index entry = some (Mount.attr node) := by
  obtain ⟨parent, name, first, found, _⟩ := shows
  simp [attrOf, found, attr_row]

/-- A link's target; nothing for another node. -/
def targetOf : Node → Option Bytes
  | .symlink target => some target
  | _ => none

/-- A file's content reference; nothing for another node. -/
def referenceOf : Node → Option ContentRef
  | .file _ _ content => some content
  | _ => none

/-- A directory's listing as the mount gives it; nothing for another node. -/
def listingOf : Node → Option (List (Bytes × FileKind))
  | .dir entries => some (Mount.listing (.dir entries))
  | _ => none

/-- A link entry gives its target, and no other entry gives one. -/
theorem readlink_shows {index : Index} {entry : Nat} {node : Node} (shows : index.Shows entry node) :
    readlink index entry = targetOf node := by
  obtain ⟨parent, name, first, found, _⟩ := shows
  cases node <;> simp [readlink, found, row, targetOf]

/-- A file entry gives the sealed-file id the index records for the file's
content, and no other entry gives one. -/
theorem sealedOf_shows {index : Index} {entry : Nat} {node : Node} (shows : index.Shows entry node) :
    sealedOf index entry = (referenceOf node).map index.sealing := by
  obtain ⟨parent, name, first, found, _⟩ := shows
  cases node <;> simp [sealedOf, found, row, referenceOf]

/-- A directory entry's run lies inside the table and has one entry per
child. -/
theorem run_in_bounds {index : Index} {entry : Nat} {entries : List (Bytes × Node)}
    (shows : index.Shows entry (.dir entries)) :
    ∃ rows, children index entry = some rows ∧ rows.length = entries.length := by
  obtain ⟨parent, name, first, found, placed⟩ := shows
  refine ⟨(index.table.drop first).take entries.length, by simp only [children, found, row], ?_⟩
  rw [slice_of_placed placed, length_run]

/-- A directory entry lists what the mount lists for its node, in the same
order; any other entry lists nothing. -/
theorem readdir_shows {index : Index} {entry : Nat} {node : Node} (shows : index.Shows entry node) :
    readdir index entry = listingOf node := by
  obtain ⟨parent, name, first, found, placed⟩ := shows
  cases node with
  | file executable size content => simp [readdir, children, found, row, listingOf]
  | symlink target => simp [readdir, children, found, row, listingOf]
  | dir entries =>
    simp only [readdir, children, found, row, slice_of_placed placed, Option.map_some, kinds_run,
      Mount.listing, listingOf]

/-- A name the lookup finds is a child of the node, and the entry found is
that child. -/
theorem lookupChild_some {index : Index} {entry found : Nat} {node : Node} {name : Bytes}
    (shows : index.Shows entry node) (canonical : Tree.Canonical node)
    (hit : lookupChild index entry name = some found) :
    ∃ child, Tree.child node name = some child ∧ index.Shows found child := by
  obtain ⟨parent, own, first, here, placed⟩ := shows
  cases node with
  | file executable size content => simp [lookupChild, here, row] at hit
  | symlink target => simp [lookupChild, here, row] at hit
  | dir entries =>
    simp only [lookupChild, here, row, slice_of_placed placed] at hit
    have keys : (fun position : Nat =>
        ((run index.sealing entry (first + entries.length) entries)[position]?).map fun child : Row => child.name) =
        fun position : Nat => (entries.map (·.1))[position]? := by
      funext position
      rw [← names_run index.sealing entry (first + entries.length) entries, List.getElem?_map]
    simp only [keys] at hit
    cases searched : search (fun position => (entries.map (·.1))[position]?) name 0 entries.length with
    | none =>
      rw [searched] at hit
      exact absurd hit (by simp)
    | some position =>
      simp only [searched, Option.map_some, Option.some.injEq] at hit
      obtain ⟨_, _, named⟩ := search_sound (entries.map (·.1)) name _ 0 entries.length (Nat.le_refl _)
        position searched
      rw [List.getElem?_map] at named
      cases item : entries[position]? with
      | none => simp [item] at named
      | some pair =>
        obtain ⟨childName, child⟩ := pair
        simp only [item, Option.map_some, Option.some.injEq] at named
        subst named
        obtain ⟨earlier, later, split, length⟩ := split_at item
        subst split
        obtain ⟨childFirst, childFound, childPlaced⟩ := shows_child placed
        subst hit
        subst length
        exact ⟨child, Tree.find_of_mem canonical.sorted (by simp),
          entry, childName, childFirst, childFound, childPlaced⟩

/-- A name the lookup does not find is not a child of the node. -/
theorem lookupChild_none {index : Index} {entry : Nat} {node : Node} {name : Bytes}
    (shows : index.Shows entry node) (canonical : Tree.Canonical node)
    (miss : lookupChild index entry name = none) : Tree.child node name = none := by
  obtain ⟨parent, own, first, here, placed⟩ := shows
  cases node with
  | file executable size content => rfl
  | symlink target => rfl
  | dir entries =>
    simp only [lookupChild, here, row, slice_of_placed placed] at miss
    have keys : (fun position : Nat =>
        ((run index.sealing entry (first + entries.length) entries)[position]?).map fun child : Row => child.name) =
        fun position : Nat => (entries.map (·.1))[position]? := by
      funext position
      rw [← names_run index.sealing entry (first + entries.length) entries, List.getElem?_map]
    simp only [keys] at miss
    simp only [Option.map_eq_none_iff] at miss
    have sorted : (entries.map (·.1)).Pairwise (· < ·) := List.pairwise_map.mpr canonical.sorted
    have absent := search_complete sorted name _ 0 entries.length (Nat.le_refl _) (by simp) miss
    refine Tree.find_eq_none fun item member same => ?_
    obtain ⟨position, at_⟩ := List.mem_iff_getElem?.mp member
    have inside : position < entries.length := (List.getElem?_eq_some_iff.mp at_).1
    exact absent position (Nat.zero_le _) inside (by rw [List.getElem?_map, at_, Option.map_some, same])

/-- An entry the walk reaches is the tree's node at that path. -/
theorem walk_some {index : Index} : ∀ (path : Path) (entry : Nat) (node : Node),
    index.Shows entry node → Tree.Canonical node → ∀ found, walk index entry path = some found →
      ∃ target, Tree.lookup node path = some target ∧ index.Shows found target ∧ Tree.Canonical target
  | [], entry, node, shows, canonical, found, reached => by
    simp only [walk, Option.some.injEq] at reached
    subst reached
    exact ⟨node, rfl, shows, canonical⟩
  | name :: rest, entry, node, shows, canonical, found, reached => by
    simp only [walk] at reached
    cases step : lookupChild index entry name with
    | none => simp [step] at reached
    | some next =>
      simp only [step] at reached
      obtain ⟨child, isChild, childShows⟩ := lookupChild_some shows canonical step
      have childCanonical : Tree.Canonical child := by
        cases node with
        | file executable size content => simp [Tree.child] at isChild
        | symlink target => simp [Tree.child] at isChild
        | dir entries => exact canonical.find isChild
      obtain ⟨target, at_, targetShows, targetCanonical⟩ :=
        walk_some rest next child childShows childCanonical found reached
      exact ⟨target, by simp [Tree.lookup, isChild, at_], targetShows, targetCanonical⟩

/-- A path the walk cannot follow names no node of the tree. -/
theorem walk_none {index : Index} : ∀ (path : Path) (entry : Nat) (node : Node),
    index.Shows entry node → Tree.Canonical node → walk index entry path = none →
      Tree.lookup node path = none
  | [], _, _, _, _, stuck => by simp [walk] at stuck
  | name :: rest, entry, node, shows, canonical, stuck => by
    simp only [walk] at stuck
    cases step : lookupChild index entry name with
    | none => simp [Tree.lookup, lookupChild_none shows canonical step]
    | some next =>
      simp only [step] at stuck
      obtain ⟨child, isChild, childShows⟩ := lookupChild_some shows canonical step
      have childCanonical : Tree.Canonical child := by
        cases node with
        | file executable size content => simp [Tree.child] at isChild
        | symlink target => simp [Tree.child] at isChild
        | dir entries => exact canonical.find isChild
      simp [Tree.lookup, isChild, walk_none rest next child childShows childCanonical stuck]

/-- A path the index locates names a node of the tree, and the entry found
is that node. -/
theorem locate_some {index : Index} (valid : Valid index) {path : Path} {found : Nat}
    (reached : locate index path = some found) :
    ∃ target, Tree.lookup index.tree path = some target ∧ index.Shows found target :=
  let ⟨target, at_, shows, _⟩ := walk_some path 0 index.tree (shows_root valid) valid.canonical found reached
  ⟨target, at_, shows⟩

/-- A path the index does not locate names no node of the tree. -/
theorem locate_none {index : Index} (valid : Valid index) {path : Path} (stuck : locate index path = none) :
    Tree.lookup index.tree path = none :=
  walk_none path 0 index.tree (shows_root valid) valid.canonical stuck

/-! ## Bounds -/

/-- An entry that is a node is inside the table. -/
theorem shows_in_table {index : Index} {entry : Nat} {node : Node} (shows : index.Shows entry node) :
    entry < index.table.length := by
  obtain ⟨parent, name, first, found, _⟩ := shows
  exact (List.getElem?_eq_some_iff.mp found).1

/-- Every entry's 104 bytes lie inside the buffer. -/
theorem record_in_bounds {index : Index} (valid : Valid index) {entry : Nat} (inside : entry < index.table.length) :
    headerSize + rowSize * (entry + 1) ≤ index.bytes.length := by
  rw [valid.bytes]
  simp only [encode, List.length_append, length_magic, length_header, length_encodeRows, headerSize, rowSize,
    List.length_replicate]
  omega

/-- Every entry is the one `validate` decoded from its record, with a name
and target inside the arena: a reader that takes an entry of the table reads
only bytes `validate` checked. -/
theorem decode_record {index : Index} (valid : Valid index) {entry : Nat} (inside : entry < index.table.length) :
    ∃ arenaBytes, decodeRow arenaBytes (record index.bytes entry) = index.table[entry]? := by
  have decoded := valid.decoded
  unfold decode at decoded
  split at decoded
  · split at decoded
    · obtain ⟨length, each⟩ := traverse_get _ _ _ _ decoded
      exact ⟨_, by simpa using each entry (by omega)⟩
    · cases decoded
  · cases decoded

end Terrane.Format.Index
