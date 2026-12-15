import Terrane.Ident
import Terrane.Tree
import Terrane.Mount
import Terrane.Host.Seal

/-!
# The image mount's composefs dump

The image mount serves a tree whose files are all sealed on the host. Its
metadata is a composefs image: an EROFS image that holds every directory,
link, and file inode but no file bytes. Each file inode redirects to the
file's sealed file and records that file's fs-verity digest. Overlayfs
mounts the image over the sealed directory as a data-only layer
(`Mount.imageConfig`) and, with `verity=require`, refuses any file whose
sealed bytes do not have the recorded digest.

The server does not write EROFS. It writes a text dump and runs the
standard builder, `mkcomposefs --from-file DUMP IMAGE`. This module fixes
the dump, byte for byte (`dump`). The image is then a function of the dump
alone, because the builder is deterministic; that is the one thing assumed
of it here.

## The dump

One line per node, depth first: a directory's line, then each child in name
order with everything below it (`walk`). The root's line comes first. A line
is eleven fields separated by one space and ends with a newline (`Line`,
`Line.fields`):

```text
PATH     "/" for the root, else "/" and the names joined by "/"; escaped
SIZE     decimal: a file's size, a link's target length, 0 for a directory
MODE     octal, type and permission bits: 100444 or 100555 for a file,
         120777 for a link, 40555 for a directory
NLINK    decimal link count
UID      0 by default, or mapped host buildUid for userns copy-up
GID      0 by default, or mapped host buildGid for userns copy-up
RDEV     0
MTIME    1.0
PAYLOAD  a file: "aa/<64 hex>", the sealed file's path relative to the
         sealed directory, or "-" for an empty file; a link: its target,
         escaped; a directory: "-"
CONTENT  "-": no file content is stored in the image
DIGEST   a file: the sealed file's fs-verity digest in lowercase hex, or
         "-" for an empty file; otherwise "-"
```

There are no extended attributes, so nothing follows the eleventh field.
Size, mode, link count, owner, and time are `Mount.attr` of the node, so the
image reports what the read-only mount reports, with one exception: the
builder ignores a directory's SIZE and the image reports the size of the
EROFS directory instead (`Realize` states what the two mounts share).

Checked against `mkcomposefs` and `composefs-info` 1.0.8: the builder
accepts these dumps, builds the same image from the same dump, and reads
every field back as written here.

An empty file has no payload and no digest: the builder redirects only
files of nonzero size, and an empty file needs no bytes.

## Escaping

A byte is written as itself when it is printable ASCII other than space and
backslash (`0x21` to `0x7E` except `0x5C`). Every other byte is written as
`\x` and two lowercase hex digits. A value that is exactly `-` is written
`\x2d`, because a lone `-` means the field is not set. The builder reads a
field by splitting the line at spaces and undoing escapes (`unescape`,
which also accepts the builder's `\\`, `\n`, `\r`, and `\t`).

## What the image can hold

`expressible` says which trees have an image: the root is a directory, every
file's size fits Linux's signed `loff_t` (`size < 2^63`), and every link
target is not empty, has no NUL byte, and is shorter than 4096 bytes. The
builder refuses anything else. `resident` says every file that needs bytes
has its sealed file on the host with a 32-byte fs-verity digest, preventing
empty or malformed eleventh fields. `image` gives the dump only when both
hold.

## Theorems

* `unescape_escape`, `unescape_field`, `parseOptional_optional`: the
  builder reads back exactly the bytes that were escaped.
* `fields_split`, `parse_line`: a line splits into exactly its eleven
  fields and parses back to its path, payload, and digest, whatever bytes
  the names and targets hold. No name or target can add, end, or change a
  field.
* `dump_lines`: the dump splits at newlines into exactly its lines. No name
  or target can add or end a line.
* `walk_lookup`: the dump has a line for a path exactly when the tree has a
  node there, and the line is that node's.
* `walk_sorted`, `prefix_lt`: the lines are in strictly ascending path
  order, so each node has one line and every directory's line comes before
  the lines of what is in it.
* `line_attr`: a line carries its node's attributes.
* `payload_inside`: a file's payload is two components of hex digits, so it
  names a file inside the sealed directory and cannot leave it.
* `payloadPath_sealedPath`: `sealed/` followed by a file's payload is the
  path the host cache seals the file at (`Host.sealedPath`).
* `image_requires`, `payload_resident`, `digest_resident`: an image exists
  only when every file is resident with a 32-byte fs-verity digest, every
  payload names a resident sealed file, and every non-empty file's digest
  field is 64 lowercase hex digits.
-/

namespace Terrane.Composefs

open Mount (Attr FileKind)

/-! ## Escaping -/

/-- The byte ` `, which separates fields. -/
def space : UInt8 := 0x20

/-- The byte that ends a line. -/
def newline : UInt8 := 0x0A

/-- The byte `\`, which starts an escape. -/
def backslash : UInt8 := 0x5C

/-- The byte `-`, which alone marks a field as not set. -/
def dash : UInt8 := 0x2D

/-- Whether a byte is written as itself: printable ASCII other than space
and backslash. -/
def plain (byte : UInt8) : Bool :=
  decide (0x20 < byte.toNat) && decide (byte.toNat < 0x7F) && byte != backslash

/-- One byte as written: itself, or `\x` and two lowercase hex digits. -/
def escapeByte (byte : UInt8) : Bytes :=
  if plain byte then [byte]
  else [backslash, 0x78, Ident.hexDigit (byte.toNat / 16), Ident.hexDigit (byte.toNat % 16)]

/-- Bytes as written. -/
def escape : Bytes → Bytes
  | [] => []
  | byte :: rest => escapeByte byte ++ escape rest

/-- A field that is always set: its escaped bytes, or `\x2d` when the value
is exactly `-`. -/
def field (value : Bytes) : Bytes :=
  if value = [dash] then [backslash, 0x78, 0x32, 0x64] else escape value

/-- A field that may be unset: `-` when it is. -/
def optional : Option Bytes → Bytes
  | none => [dash]
  | some value => field value

/-- Where the reader of an escaped field is. -/
inductive Pending where
  /-- Between escapes. -/
  | nothing
  /-- After a backslash. -/
  | escape
  /-- After `\x`. -/
  | high
  /-- After `\x` and one hex digit of the given value. -/
  | low (value : Nat)

/-- How the builder undoes escapes. It refuses a backslash followed by
anything but `\`, `n`, `r`, `t`, or `x` and two hex digits, and a field that
ends inside an escape. -/
def unescapeFrom : Pending → Bytes → Option Bytes
  | .nothing, [] => some []
  | .nothing, byte :: rest =>
    if byte = backslash then unescapeFrom .escape rest else (unescapeFrom .nothing rest).map (byte :: ·)
  | .escape, byte :: rest =>
    if byte = 0x78 then unescapeFrom .high rest
    else if byte = backslash then (unescapeFrom .nothing rest).map (backslash :: ·)
    else if byte = 0x6E then (unescapeFrom .nothing rest).map (0x0A :: ·)
    else if byte = 0x72 then (unescapeFrom .nothing rest).map (0x0D :: ·)
    else if byte = 0x74 then (unescapeFrom .nothing rest).map (0x09 :: ·)
    else none
  | .high, byte :: rest =>
    match Ident.hexValue byte with
    | some value => unescapeFrom (.low value) rest
    | none => none
  | .low high, byte :: rest =>
    match Ident.hexValue byte with
    | some value => (unescapeFrom .nothing rest).map (UInt8.ofNat (high * 16 + value) :: ·)
    | none => none
  | _, [] => none

/-- How the builder reads a field that is always set. -/
def unescape (text : Bytes) : Option Bytes :=
  unescapeFrom .nothing text

/-- How the builder reads a field that may be unset: a lone `-` is unset. -/
def parseOptional (text : Bytes) : Option (Option Bytes) :=
  if text = [dash] then some none else (unescape text).map some

/-- One escaped byte is read back as the byte. -/
theorem unescape_escapeByte (byte : UInt8) (tail : Bytes) :
    unescapeFrom .nothing (escapeByte byte ++ tail) = (unescapeFrom .nothing tail).map (byte :: ·) := by
  cases isPlain : plain byte
  · have high : byte.toNat / 16 < 16 := by have := byte.toNat_lt; omega
    have low : byte.toNat % 16 < 16 := Nat.mod_lt _ (by decide)
    have whole : UInt8.ofNat (byte.toNat / 16 * 16 + byte.toNat % 16) = byte := by
      rw [Nat.div_add_mod' byte.toNat 16]
      exact UInt8.ofNat_toNat
    have marker : (0x78 : UInt8) ≠ backslash := by decide
    simp [escapeByte, isPlain, unescapeFrom, Ident.hexValue_hexDigit high, Ident.hexValue_hexDigit low, whole,
      backslash]
  · have notBackslash : byte ≠ backslash := by
      intro same
      simp [plain, same] at isPlain
    simp [escapeByte, isPlain, unescapeFrom, notBackslash]

/-- Escaped bytes followed by more text are read back as the bytes followed
by what the rest reads as. -/
theorem unescape_escape_append (tail : Bytes) : ∀ value : Bytes,
    unescapeFrom .nothing (escape value ++ tail) = (unescapeFrom .nothing tail).map (value ++ ·)
  | [] => by simp [escape]
  | byte :: rest => by
    rw [escape, List.append_assoc, unescape_escapeByte, unescape_escape_append tail rest]
    cases unescapeFrom .nothing tail <;> rfl

/-- The builder reads escaped bytes back exactly. -/
theorem unescape_escape (value : Bytes) : unescape (escape value) = some value := by
  have := unescape_escape_append [] value
  simpa [unescape, unescapeFrom] using this

/-- The builder reads a field back exactly. -/
theorem unescape_field (value : Bytes) : unescape (field value) = some value := by
  unfold field
  split
  · next lone => rw [lone]; decide
  · exact unescape_escape value

/-- An escaped byte is never empty. -/
theorem escapeByte_ne_nil (byte : UInt8) : escapeByte byte ≠ [] := by
  unfold escapeByte
  split <;> simp

/-- Only a lone `-` is written as a lone `-` by `escape`. -/
theorem escape_eq_dash {value : Bytes} (written : escape value = [dash]) : value = [dash] := by
  cases value with
  | nil => simp [escape] at written
  | cons byte rest =>
    cases rest with
    | cons next more =>
      have first := escapeByte_ne_nil byte
      have second := escapeByte_ne_nil next
      have long := congrArg List.length written
      simp only [escape, List.length_append, List.length_cons, List.length_nil] at long
      have one : 0 < (escapeByte byte).length := List.length_pos_iff.mpr first
      have two : 0 < (escapeByte next).length := List.length_pos_iff.mpr second
      omega
    | nil =>
      simp only [escape, List.append_nil, escapeByte] at written
      split at written
      · simpa using written
      · simp at written

/-- The builder reads an optional field back exactly: a set value is never
taken for unset, even when it is `-`. -/
theorem parseOptional_optional (value : Option Bytes) : parseOptional (optional value) = some value := by
  cases value with
  | none => simp [parseOptional, optional]
  | some bytes =>
    have notUnset : field bytes ≠ [dash] := by
      unfold field
      split
      · decide
      · next other => exact fun written => other (escape_eq_dash written)
    simp [parseOptional, optional, notUnset, unescape_field]

/-- Whether text holds neither a space nor a newline. -/
def Clean (text : Bytes) : Prop :=
  space ∉ text ∧ newline ∉ text

/-- A hex digit is neither a space nor a newline, nor `/`, `.`, or NUL. -/
theorem hexDigit_graphic : ∀ value, value < 16 →
    Ident.hexDigit value ≠ space ∧ Ident.hexDigit value ≠ newline ∧ Ident.hexDigit value ≠ 0x2F ∧
      Ident.hexDigit value ≠ 0x2E ∧ Ident.hexDigit value ≠ 0x00 := by
  decide

/-- A clean byte before clean text is clean text. -/
theorem clean_cons {byte : UInt8} {rest : Bytes} (noSpace : byte ≠ space) (noNewline : byte ≠ newline)
    (clean : Clean rest) : Clean (byte :: rest) :=
  ⟨fun member => (List.mem_cons.mp member).elim (fun same => noSpace same.symm) clean.1,
    fun member => (List.mem_cons.mp member).elim (fun same => noNewline same.symm) clean.2⟩

/-- Clean text after clean text is clean text. -/
theorem clean_append {first second : Bytes} (one : Clean first) (two : Clean second) : Clean (first ++ second) :=
  ⟨fun member => (List.mem_append.mp member).elim one.1 two.1,
    fun member => (List.mem_append.mp member).elim one.2 two.2⟩

/-- The empty text is clean. -/
theorem clean_nil : Clean [] :=
  ⟨List.not_mem_nil, List.not_mem_nil⟩

/-- Escaped bytes hold no space and no newline. -/
theorem escape_clean : ∀ value : Bytes, Clean (escape value)
  | [] => clean_nil
  | byte :: rest => by
    refine clean_append ?_ (escape_clean rest)
    have high : byte.toNat / 16 < 16 := by have := byte.toNat_lt; omega
    have low : byte.toNat % 16 < 16 := Nat.mod_lt _ (by decide)
    have first := hexDigit_graphic _ high
    have second := hexDigit_graphic _ low
    unfold escapeByte
    cases isPlain : plain byte
    · exact clean_cons (by decide) (by decide) (clean_cons (by decide) (by decide)
        (clean_cons first.1 first.2.1 (clean_cons second.1 second.2.1 clean_nil)))
    · refine clean_cons ?_ ?_ clean_nil <;> intro same <;> rw [same] at isPlain <;>
        exact absurd isPlain (by decide)

/-- A field holds no space and no newline. -/
theorem field_clean (value : Bytes) : Clean (field value) := by
  unfold field
  split
  · exact ⟨by decide, by decide⟩
  · exact escape_clean value

/-- An optional field holds no space and no newline. -/
theorem optional_clean (value : Option Bytes) : Clean (optional value) := by
  cases value with
  | none => exact ⟨by decide, by decide⟩
  | some bytes => exact field_clean bytes

/-! ## Numbers -/

/-- The digits of a number, most significant first, before the digits
already written. `fuel` bounds the number of digits. -/
def digitsOf (base : Nat) : Nat → Nat → Bytes → Bytes
  | 0, _, done => done
  | fuel + 1, value, done =>
    if value < base then Ident.hexDigit value :: done
    else digitsOf base fuel (value / base) (Ident.hexDigit (value % base) :: done)

/-- A number in base 8 or 10, without leading zeros; zero is `0`. -/
def numeral (base value : Nat) : Bytes :=
  digitsOf base (value + 1) value []

/-- Digits hold no space and no newline. -/
theorem digitsOf_clean {base : Nat} (positive : 0 < base) (small : base ≤ 16) :
    ∀ (fuel value : Nat) (done : Bytes), Clean done → Clean (digitsOf base fuel value done)
  | 0, _, _, clean => clean
  | fuel + 1, value, done, clean => by
    simp only [digitsOf]
    split
    · next last =>
      have digit := hexDigit_graphic value (by omega)
      exact clean_cons digit.1 digit.2.1 clean
    · have digit := hexDigit_graphic (value % base) (by have := Nat.mod_lt value positive; omega)
      exact digitsOf_clean positive small fuel _ _ (clean_cons digit.1 digit.2.1 clean)

/-- A numeral holds no space and no newline. -/
theorem numeral_clean {base : Nat} (positive : 0 < base) (small : base ≤ 16) (value : Nat) :
    Clean (numeral base value) :=
  digitsOf_clean positive small _ _ _ clean_nil

/-! ## Lines -/

/-- The byte `/`. -/
def slash : UInt8 := 0x2F

/-- A path as the dump writes it before escaping: `/` for the root, else
each name after a `/`. -/
def pathText : Path → Bytes
  | [] => [slash]
  | [name] => slash :: name
  | name :: next :: more => slash :: name ++ pathText (next :: more)

/-- The file type bits of `st_mode`. -/
def typeBits : FileKind → Nat
  | .regular => 0o100000
  | .symlink => 0o120000
  | .directory => 0o040000

/-- A sealed file's path relative to the sealed directory: the first two
hex digits of its id, `/`, and all 64. It is `Host.sealedPath` without the
leading `sealed/`. -/
def payloadPath (id : Digest) : Bytes :=
  (Ident.hexEncode id.bytes).take 2 ++ slash :: Ident.hexEncode id.bytes

/-- One line of the dump, before it is written as text. -/
structure Line where
  /-- The node's path from the root. -/
  path : Path
  /-- Size, permission bits, link count, owner, group, and time. -/
  attr : Attr
  /-- A file's backing path, a link's target, or nothing. -/
  payload : Option Bytes
  /-- A file's fs-verity digest in hex, or nothing. -/
  digest : Option Bytes

/-- The line of a node. `sealing` gives a file's sealed-file id and `verity`
the fs-verity digest of the sealed file with an id. Optional `uid` and `gid`
default to `0` (`Mount.attr`); passing mapped host `(buildUid, buildGid)` emits
composefs lines whose lower-layer inodes satisfy `Mount.UsernsMap.canCopyUp`. -/
def line (sealing : ContentRef → Digest) (verity : Digest → Bytes) (path : Path) (node : Node)
    (uid : Nat := 0) (gid : Nat := 0) : Line :=
  { path := path
    attr := if uid = 0 ∧ gid = 0 then Mount.attr node else { Mount.attr node with uid := uid, gid := gid }
    payload :=
      match node with
      | .file _ size content => if size = 0 then none else some (payloadPath (sealing content))
      | .symlink target => some target
      | .dir _ => none
    digest :=
      match node with
      | .file _ size content => if size = 0 then none else some (Ident.hexEncode (verity (sealing content)))
      | _ => none }

/-- A line with default ownership (`0`, `0`) carries its node's read-only
attributes. -/
theorem line_attr (sealing : ContentRef → Digest) (verity : Digest → Bytes) (path : Path) (node : Node) :
    (line sealing verity path node).attr = Mount.attr node :=
  rfl

/-- A line built with explicit owner `(uid, gid)` reports `attr.uid = uid` and
`attr.gid = gid`. -/
theorem line_attr_owner (sealing : ContentRef → Digest) (verity : Digest → Bytes) (path : Path)
    (node : Node) (uid gid : Nat) :
    (line sealing verity path node uid gid).attr.uid = uid ∧
      (line sealing verity path node uid gid).attr.gid = gid := by
  unfold line
  split
  · next hZero =>
    obtain ⟨rfl, rfl⟩ := hZero
    cases node <;> exact ⟨rfl, rfl⟩
  · exact ⟨rfl, rfl⟩

/-- Every composefs dump line built with mapped host ownership
`(buildUid, buildGid)` reports `attr.uid = buildUid` and `attr.gid = buildGid`,
so Linux 6.x overlayfs copy-up inside a `0 buildUid 1` user namespace
(`Mount.UsernsMap.mk 0 buildUid 0 buildGid`) succeeds without `-EOVERFLOW`. -/
theorem mapped_owner_can_copy_up (sealing : ContentRef → Digest) (verity : Digest → Bytes)
    (path : Path) (node : Node) (buildUid buildGid : Nat) :
    let entry := line sealing verity path node buildUid buildGid
    let m := Mount.UsernsMap.mk 0 buildUid 0 buildGid
    entry.attr.uid = buildUid ∧ entry.attr.gid = buildGid ∧
      m.canCopyUp entry.attr.uid entry.attr.gid = true := by
  have ⟨hUid, hGid⟩ := line_attr_owner sealing verity path node buildUid buildGid
  exact ⟨hUid, hGid, by rw [hUid, hGid]; exact Mount.userns_can_copy_up_mapped_owner buildUid buildGid⟩

/-- The seven numeric fields of a line: size, mode, link count, owner,
group, device, and time. -/
def Line.numbers (entry : Line) : List Bytes :=
  [numeral 10 entry.attr.size, numeral 8 (typeBits entry.attr.kind + entry.attr.mode),
    numeral 10 entry.attr.nlink, numeral 10 entry.attr.uid, numeral 10 entry.attr.gid, numeral 10 0,
    numeral 10 entry.attr.time ++ [0x2E, 0x30]]

/-- The eleven fields of a line, as written. -/
def Line.fields (entry : Line) : List Bytes :=
  escape (pathText entry.path) :: (entry.numbers ++ [optional entry.payload, [dash], optional entry.digest])

/-- A line as written, without its newline. -/
def Line.text (entry : Line) : Bytes :=
  Mount.join space entry.fields

/-- Text cut at every occurrence of a separator, as the builder cuts a
line at spaces and a file at newlines. -/
def splitOn (separator : UInt8) : Bytes → List Bytes
  | [] => [[]]
  | byte :: rest =>
    if byte = separator then [] :: splitOn separator rest
    else
      match splitOn separator rest with
      | piece :: pieces => (byte :: piece) :: pieces
      | [] => [[byte]]

/-- A piece without the separator, followed by the separator, is cut off
whole. -/
theorem splitOn_append (separator : UInt8) (more : Bytes) : ∀ piece : Bytes, separator ∉ piece →
    splitOn separator (piece ++ separator :: more) = piece :: splitOn separator more
  | [], _ => by simp [splitOn]
  | byte :: rest, absent => by
    have differs : byte ≠ separator := fun same => absent (same ▸ List.mem_cons_self)
    have tail := splitOn_append separator more rest fun member => absent (List.mem_cons_of_mem _ member)
    simp [splitOn, differs, tail]

/-- A piece without the separator is one piece. -/
theorem splitOn_whole (separator : UInt8) : ∀ piece : Bytes, separator ∉ piece →
    splitOn separator piece = [piece]
  | [], _ => rfl
  | byte :: rest, absent => by
    have differs : byte ≠ separator := fun same => absent (same ▸ List.mem_cons_self)
    have tail := splitOn_whole separator rest fun member => absent (List.mem_cons_of_mem _ member)
    simp [splitOn, differs, tail]

/-- Pieces without the separator, joined by it, are cut back into the same
pieces. -/
theorem splitOn_join (separator : UInt8) : ∀ pieces : List Bytes, pieces ≠ [] →
    (∀ piece ∈ pieces, separator ∉ piece) → splitOn separator (Mount.join separator pieces) = pieces
  | [], nonempty, _ => absurd rfl nonempty
  | [piece], _, absent => splitOn_whole separator piece (absent piece (by simp))
  | piece :: next :: more, _, absent => by
    rw [Mount.join, splitOn_append separator _ piece (absent piece (by simp)),
      splitOn_join separator (next :: more) (by simp) fun other member =>
        absent other (List.mem_cons_of_mem _ member)]

/-- A byte of joined pieces is the separator or a byte of a piece. -/
theorem mem_join {separator byte : UInt8} : ∀ {pieces : List Bytes}, byte ∈ Mount.join separator pieces →
    byte = separator ∨ ∃ piece ∈ pieces, byte ∈ piece
  | [], member => by simp [Mount.join] at member
  | [piece], member => .inr ⟨piece, by simp, by simpa [Mount.join] using member⟩
  | piece :: next :: more, member => by
    simp only [Mount.join, List.mem_append, List.mem_cons] at member
    rcases member with here | same | later
    · exact .inr ⟨piece, by simp, here⟩
    · exact .inl same
    · rcases mem_join later with same | ⟨other, inRest, inside⟩
      · exact .inl same
      · exact .inr ⟨other, List.mem_cons_of_mem _ inRest, inside⟩

/-- No field of a line holds a space or a newline, whatever bytes its path
and payload hold. -/
theorem fields_clean (entry : Line) : ∀ text ∈ entry.fields, Clean text := by
  intro text member
  have ten : Clean (numeral 10 0) := numeral_clean (by decide) (by decide) 0
  simp only [Line.fields, Line.numbers, List.mem_cons, List.cons_append, List.nil_append, List.not_mem_nil,
    or_false] at member
  rcases member with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  · exact escape_clean _
  · exact numeral_clean (by decide) (by decide) _
  · exact numeral_clean (by decide) (by decide) _
  · exact numeral_clean (by decide) (by decide) _
  · exact numeral_clean (by decide) (by decide) _
  · exact numeral_clean (by decide) (by decide) _
  · exact ten
  · exact clean_append (numeral_clean (by decide) (by decide) _)
      (clean_cons (by decide) (by decide) (clean_cons (by decide) (by decide) clean_nil))
  · exact optional_clean _
  · exact ⟨by decide, by decide⟩
  · exact optional_clean _

/-- A line splits at spaces into exactly its eleven fields. -/
theorem fields_split (entry : Line) : splitOn space entry.text = entry.fields :=
  splitOn_join space _ (by simp [Line.fields]) fun text member => (fields_clean entry text member).1

/-- A line holds no newline. -/
theorem text_clean (entry : Line) : newline ∉ entry.text := by
  intro member
  rcases mem_join member with same | ⟨text, inFields, inside⟩
  · exact absurd same (by decide)
  · exact (fields_clean entry text inFields).2 inside

/-- What the builder reads from one line: the path, the numeric fields as
written, the payload, the content field, and the digest. -/
structure Parsed where
  /-- The path's bytes. -/
  path : Bytes
  /-- The seven numeric fields, still as text. -/
  numbers : List Bytes
  /-- The payload. -/
  payload : Option Bytes
  /-- The inline content. -/
  content : Option Bytes
  /-- The digest's hex text. -/
  digest : Option Bytes
  deriving DecidableEq, Repr

/-- How the builder reads one line: cut at spaces, exactly eleven fields,
escapes undone in the path, payload, content, and digest. -/
def parse (text : Bytes) : Option Parsed :=
  match splitOn space text with
  | [path, size, mode, nlink, uid, gid, rdev, mtime, payload, content, digest] =>
    match unescape path, parseOptional payload, parseOptional content, parseOptional digest with
    | some path, some payload, some content, some digest =>
      some ⟨path, [size, mode, nlink, uid, gid, rdev, mtime], payload, content, digest⟩
    | _, _, _, _ => none
  | _ => none

/-- The builder reads from a line exactly the path, numbers, payload, and
digest the line was made from, and no inline content. -/
theorem parse_line (entry : Line) :
    parse entry.text = some ⟨pathText entry.path, entry.numbers, entry.payload, none, entry.digest⟩ := by
  have unset : parseOptional [dash] = some none := by simp [parseOptional]
  simp [parse, fields_split, Line.fields, Line.numbers, unescape_escape, parseOptional_optional, unset]

/-! ## The dump -/

mutual

/-- Every node of a tree with its path, depth first: a node, then each of
its children in stored order with everything below it. -/
def walk : Node → List (Path × Node)
  | .file executable size content => [([], .file executable size content)]
  | .symlink target => [([], .symlink target)]
  | .dir entries => ([], .dir entries) :: walkEntries entries

/-- The nodes below a directory's entries, each path starting with the
entry's name. -/
def walkEntries : List (Bytes × Node) → List (Path × Node)
  | [] => []
  | (name, node) :: rest => (walk node).map (fun item => (name :: item.1, item.2)) ++ walkEntries rest

end

/-- The lines of a tree, in order. Optional `uid` and `gid` default to `0`. -/
def lines (sealing : ContentRef → Digest) (verity : Digest → Bytes) (tree : Node)
    (uid : Nat := 0) (gid : Nat := 0) : List Line :=
  (walk tree).map fun item => line sealing verity item.1 item.2 uid gid

/-- Lines written one after another, each ended by a newline. -/
def render : List Line → Bytes
  | [] => []
  | entry :: rest => entry.text ++ newline :: render rest

/-- The dump of a tree: the input of `mkcomposefs --from-file`. It is a
function of the tree, the sealed-file ids, the fs-verity digests, and the
optional owner `(uid, gid)`, so equal inputs give byte-identical dumps and one
image. -/
def dump (sealing : ContentRef → Digest) (verity : Digest → Bytes) (tree : Node)
    (uid : Nat := 0) (gid : Nat := 0) : Bytes :=
  render (lines sealing verity tree uid gid)

/-- The dump splits at newlines into exactly its lines, followed by the
empty text after the last newline. -/
theorem dump_lines : ∀ entries : List Line, splitOn newline (render entries) = entries.map Line.text ++ [[]]
  | [] => rfl
  | entry :: rest => by
    rw [render, splitOn_append newline _ entry.text (text_clean entry), dump_lines rest]
    rfl

/-- What is below a directory's entries: a child's name, then a path the
walk of that child gives. -/
theorem mem_walkEntries {path : Path} {node : Node} : ∀ {entries : List (Bytes × Node)},
    (path, node) ∈ walkEntries entries ↔
      ∃ name child rest, path = name :: rest ∧ (name, child) ∈ entries ∧ (rest, node) ∈ walk child
  | [] => by simp [walkEntries]
  | (first, firstNode) :: more => by
    simp only [walkEntries, List.mem_append, List.mem_map, Prod.mk.injEq, mem_walkEntries (entries := more),
      List.mem_cons]
    constructor
    · rintro (⟨item, inside, same, rfl⟩ | ⟨name, child, rest, same, member, inside⟩)
      · exact ⟨first, firstNode, item.1, same.symm, .inl ⟨rfl, rfl⟩, inside⟩
      · exact ⟨name, child, rest, same, .inr member, inside⟩
    · rintro ⟨name, child, rest, same, (⟨rfl, rfl⟩ | member), inside⟩
      · exact .inl ⟨(rest, node), inside, same.symm, rfl⟩
      · exact .inr ⟨name, child, rest, same, member, inside⟩

/-- The dump has a line for a path exactly when the tree has a node there,
and the line is that node's: nothing is left out and nothing is invented. -/
theorem walk_lookup {tree : Node} (canonical : Tree.Canonical tree) (path : Path) (node : Node) :
    (path, node) ∈ walk tree ↔ Tree.lookup tree path = some node := by
  induction tree using Tree.Node.induct generalizing path node with
  | file executable size content =>
    cases path with
    | nil => simp [walk, Tree.lookup, eq_comm]
    | cons name rest => simp [walk, Tree.lookup, Tree.child]
  | symlink target =>
    cases path with
    | nil => simp [walk, Tree.lookup, eq_comm]
    | cons name rest => simp [walk, Tree.lookup, Tree.child]
  | dir entries ih =>
    cases path with
    | nil => simp [walk, Tree.lookup, mem_walkEntries, eq_comm]
    | cons name rest =>
      simp only [walk, List.mem_cons, Prod.mk.injEq, reduceCtorEq, false_and, false_or, mem_walkEntries,
        List.cons.injEq, Tree.lookup, Tree.child]
      constructor
      · rintro ⟨_, child, _, ⟨rfl, rfl⟩, member, inside⟩
        rw [Tree.find_of_mem canonical.sorted member]
        exact (ih name child member (canonical.entry member).2 rest node).mp inside
      · intro found
        cases here : Tree.find name entries with
        | none => simp [here] at found
        | some child =>
          simp only [here] at found
          have member := Tree.mem_of_find here
          exact ⟨name, child, rest, ⟨rfl, rfl⟩, member,
            (ih name child member (canonical.entry member).2 rest node).mpr found⟩

/-- A path comes before every path it is a proper prefix of. -/
theorem prefix_lt : ∀ (path : Path) (name : Bytes) (rest : Path), path < path ++ name :: rest
  | [], _, _ => List.Lex.nil
  | _ :: more, name, rest => List.Lex.cons (prefix_lt more name rest)

/-- The lines are in strictly ascending order of path, names compared by
unsigned byte. So no path has two lines, and with `prefix_lt` every
directory's line comes before the lines of everything in it. -/
theorem walk_sorted {tree : Node} (canonical : Tree.Canonical tree) :
    (walk tree).Pairwise fun first second => first.1 < second.1 := by
  induction tree using Tree.Node.induct with
  | file executable size content => simp [walk]
  | symlink target => simp [walk]
  | dir entries ih =>
    have below : (walkEntries entries).Pairwise fun first second => first.1 < second.1 := by
      have sorted := canonical.sorted
      have nodes : ∀ name child, (name, child) ∈ entries → Tree.Canonical child := fun name child member =>
        (canonical.entry member).2
      clear canonical
      induction entries with
      | nil => simp [walkEntries]
      | cons head tail ihTail =>
        obtain ⟨name, child⟩ := head
        obtain ⟨before, sortedTail⟩ := List.pairwise_cons.mp sorted
        refine List.pairwise_append.mpr ⟨?_, ?_, ?_⟩
        · exact List.pairwise_map.mpr ((ih name child List.mem_cons_self (nodes name child List.mem_cons_self)).imp
            fun order => List.Lex.cons order)
        · exact ihTail (fun other node member => ih other node (List.mem_cons_of_mem _ member)) sortedTail
            fun other node member => nodes other node (List.mem_cons_of_mem _ member)
        · intro first inFirst second inSecond
          obtain ⟨item, _, rfl⟩ := List.mem_map.mp inFirst
          obtain ⟨other, node, rest, same, member, _⟩ :=
            mem_walkEntries.mp (show (second.1, second.2) ∈ _ from inSecond)
          rw [same]
          exact List.Lex.rel (before (other, node) member)
    refine List.pairwise_cons.mpr ⟨?_, below⟩
    intro item member
    obtain ⟨name, node, rest, same, _, _⟩ := mem_walkEntries.mp (show (item.1, item.2) ∈ _ from member)
    rw [same]
    exact List.Lex.nil

/-! ## Payloads -/

/-- Every byte of a hex text is a hex digit. -/
theorem hexEncode_digits : ∀ bytes : Bytes, ∀ byte ∈ Ident.hexEncode bytes, ∃ value, value < 16 ∧
    byte = Ident.hexDigit value
  | [], _, member => by simp [Ident.hexEncode] at member
  | first :: rest, byte, member => by
    simp only [Ident.hexEncode, List.mem_cons] at member
    rcases member with high | low | later
    · exact ⟨first.toNat / 16, by have := first.toNat_lt; omega, high⟩
    · exact ⟨first.toNat % 16, Nat.mod_lt _ (by decide), low⟩
    · exact hexEncode_digits rest byte later

/-- A file's payload is two path components, the fan-out directory and the
sealed file's name, and holds no `.` and no NUL. Resolved in the sealed
directory it names a file two levels down and nothing else: it cannot be
absolute, and it has no `..` to climb with. -/
theorem payload_inside (id : Digest) :
    splitOn slash (payloadPath id) = [(Ident.hexEncode id.bytes).take 2, Ident.hexEncode id.bytes] ∧
      (0x2E : UInt8) ∉ payloadPath id ∧ (0x00 : UInt8) ∉ payloadPath id := by
  have digits : ∀ byte ∈ Ident.hexEncode id.bytes, byte ≠ slash ∧ byte ≠ 0x2E ∧ byte ≠ 0x00 := by
    intro byte member
    obtain ⟨value, small, rfl⟩ := hexEncode_digits _ _ member
    have graphic := hexDigit_graphic value small
    exact ⟨graphic.2.2.1, graphic.2.2.2.1, graphic.2.2.2.2⟩
  have front : ∀ byte ∈ (Ident.hexEncode id.bytes).take 2, byte ≠ slash ∧ byte ≠ 0x2E ∧ byte ≠ 0x00 :=
    fun byte member => digits byte (List.mem_of_mem_take member)
  refine ⟨?_, ?_, ?_⟩
  · rw [payloadPath, splitOn_append slash _ _ fun member => (front _ member).1 rfl,
      splitOn_whole slash _ fun member => (digits _ member).1 rfl]
  · intro member
    simp only [payloadPath, List.mem_append, List.mem_cons] at member
    rcases member with early | same | late
    · exact (front _ early).2.1 rfl
    · exact absurd same (by decide)
    · exact (digits _ late).2.1 rfl
  · intro member
    simp only [payloadPath, List.mem_append, List.mem_cons] at member
    rcases member with early | same | late
    · exact (front _ early).2.2 rfl
    · exact absurd same (by decide)
    · exact (digits _ late).2.2 rfl

/-- The text of two strings joined is their texts joined. -/
theorem ascii_append (first second : String) :
    Ident.ascii (first ++ second) = Ident.ascii first ++ Ident.ascii second := by
  simp [Ident.ascii]

/-- A file's payload is where the host cache put the file: when `hex` is the
id's lowercase hex digits, `Host.sealedPath hex` is `sealed/` followed by
the payload. The image's data directory is therefore the cache's `sealed`
directory and nothing else. -/
theorem payloadPath_sealedPath (id : Digest) (hex : String) (digits : Ident.ascii hex = Ident.hexEncode id.bytes) :
    Ident.ascii (Host.sealedPath hex) = Ident.ascii "sealed/" ++ payloadPath id := by
  have front : Ident.ascii (Host.fanout hex) = (Ident.hexEncode id.bytes).take 2 := by
    rw [← digits]
    simp [Ident.ascii, Host.fanout]
  have whole : Host.sealedPath hex = "sealed/" ++ Host.fanout hex ++ "/" ++ hex := by
    have joined : "sealed" ++ "/" = "sealed/" := by decide
    simp [Host.sealedPath, Host.Dir.name, ToString.toString, joined]
  have bar : Ident.ascii "/" = [slash] := by decide
  rw [whole, ascii_append, ascii_append, ascii_append, front, digits, payloadPath, bar]
  simp

/-! ## When an image exists -/

/-- Whether every file that needs bytes has its sealed file resident on the
host with a 32-byte fs-verity digest. `present` says which sealed-file ids
are resident and `verity` gives each sealed file's raw fs-verity digest.
Requiring `(verity (sealing content)).length = 32` prevents an empty or
wrong-length eleventh field in the dump. An empty file needs neither. -/
def resident (present : Digest → Bool) (sealing : ContentRef → Digest) (verity : Digest → Bytes)
    (tree : Node) : Bool :=
  (walk tree).all fun item =>
    match item.2 with
    | .file _ size content => size == 0 || (present (sealing content) && (verity (sealing content)).length == 32)
    | _ => true

/-- Whether the builder accepts a tree: the root is a directory, every file's
size fits Linux's signed `loff_t` (`size < 2^63`), and every link target is
not empty, has no NUL byte, and is shorter than 4096 bytes. -/
def expressible (tree : Node) : Bool :=
  (match tree with
    | .dir _ => true
    | _ => false) &&
    (walk tree).all fun item =>
      match item.2 with
      | .file _ size _ => decide (size < 2 ^ 63)
      | .symlink target => target != [] && !target.contains 0x00 && decide (target.length < 4096)
      | .dir _ => true

/-- The dump to build the image mount's image from, or nothing when a file
is not resident with a 32-byte fs-verity digest or the tree has no image.
Optional `uid` and `gid` default to `0`. The caller then serves the tree with
the FUSE mount. -/
def image (present : Digest → Bool) (sealing : ContentRef → Digest) (verity : Digest → Bytes) (tree : Node)
    (uid : Nat := 0) (gid : Nat := 0) :
    Option Bytes :=
  if resident present sealing verity tree && expressible tree then some (dump sealing verity tree uid gid) else none

/-- An image exists only for a tree whose files are all resident with valid
32-byte fs-verity digests and which the builder accepts. -/
theorem image_requires {present : Digest → Bool} {sealing : ContentRef → Digest} {verity : Digest → Bytes}
    {tree : Node} {uid gid : Nat} {text : Bytes}
    (built : image present sealing verity tree uid gid = some text) :
    resident present sealing verity tree = true ∧ expressible tree = true ∧
      text = dump sealing verity tree uid gid := by
  unfold image at built
  split at built
  · next holds =>
    simp only [Bool.and_eq_true] at holds
    simp only [Option.some.injEq] at built
    exact ⟨holds.1, holds.2, built.symm⟩
  · cases built

/-- Hex encoding doubles the byte length. -/
theorem length_hexEncode : ∀ bytes : Bytes, (Ident.hexEncode bytes).length = 2 * bytes.length
  | [] => rfl
  | _ :: rest => by
    simp only [Ident.hexEncode, List.length_cons, length_hexEncode rest]
    omega

/-- In the dump of a resident tree, every file line with a payload names a
resident sealed file with a 32-byte fs-verity digest. -/
theorem payload_resident {present : Digest → Bool} {sealing : ContentRef → Digest} {verity : Digest → Bytes}
    {tree : Node} (all : resident present sealing verity tree = true) {path : Path} {executable : Bool} {size : Nat}
    {content : ContentRef} {payload : Bytes} (member : (path, .file executable size content) ∈ walk tree)
    (written : (line sealing verity path (.file executable size content)).payload = some payload) :
    payload = payloadPath (sealing content) ∧ present (sealing content) = true ∧
      (verity (sealing content)).length = 32 := by
  have here := List.all_eq_true.mp all _ member
  simp only [line] at written
  split at written
  · cases written
  · next nonempty =>
    simp only [Option.some.injEq] at written
    simp only [Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq] at here
    have ready := here.resolve_left nonempty
    exact ⟨written.symm, ready.1, ready.2⟩

/-- In the dump of a resident tree, every non-empty file line's fs-verity
digest field is 64 lowercase hex digits (never empty or truncated). -/
theorem digest_resident {present : Digest → Bool} {sealing : ContentRef → Digest} {verity : Digest → Bytes}
    {tree : Node} (all : resident present sealing verity tree = true) {path : Path} {executable : Bool} {size : Nat}
    {content : ContentRef} (member : (path, .file executable size content) ∈ walk tree) (nonempty : size ≠ 0) :
    ∃ hex, (line sealing verity path (.file executable size content)).digest = some hex ∧ hex.length = 64 := by
  have here := List.all_eq_true.mp all _ member
  simp only [Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq] at here
  have len := (here.resolve_left nonempty).2
  refine ⟨Ident.hexEncode (verity (sealing content)), by simp [line, nonempty], ?_⟩
  rw [length_hexEncode, len]

/-- Under `Tree.ResidentSizeConsistent` against the sealed-file store and
`resident present sealing verity tree = true` (where `present` witnesses
presence in `store`), every regular file's composefs dump line agrees with its
backing file in `store`:
* when `size = 0`, the dump line has no payload (`none`), requiring no sealed
  file to exist for empty files;
* when `size ≠ 0`, `store (sealing content)` holds bytes of length `size` and
  the dump line's payload is `some (payloadPath (sealing content))`. -/
theorem line_size_matches_backing_resident {present : Digest → Bool}
    {sealing : ContentRef → Digest} {store : Digest → Option Bytes}
    {verity : Digest → Bytes} {tree : Node}
    (canon : Tree.Canonical tree)
    (all : resident present sealing verity tree = true)
    (presentInStore : ∀ id, present id = true → (store id).isSome = true)
    (consistent : Tree.ResidentSizeConsistent (fun ref => (store (sealing ref)).map List.length) tree)
    {path : Path} {executable : Bool} {size : Nat} {content : ContentRef}
    (found : Tree.lookup tree path = some (.file executable size content)) :
    (size = 0 → (line sealing verity path (.file executable size content)).payload = none) ∧
    (size ≠ 0 →
      ∃ bytes, store (sealing content) = some bytes ∧ bytes.length = size ∧
        (line sealing verity path (.file executable size content)).payload =
          some (payloadPath (sealing content))) := by
  constructor
  · intro hZero
    subst hZero
    simp [line]
  · intro hNe
    have hMem : (path, Node.file executable size content) ∈ walk tree :=
      (walk_lookup canon path (.file executable size content)).mpr found
    have hHere := List.all_eq_true.mp all _ hMem
    simp only [Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq] at hHere
    have hPres : present (sealing content) = true := (hHere.resolve_left hNe).1
    have hSome := presentInStore (sealing content) hPres
    cases hStore : store (sealing content) with
    | none => simp [hStore] at hSome
    | some bytes =>
      have ok := consistent.lookup found
      cases ok with
      | file _ _ _ hSize =>
        exact ⟨bytes, rfl, hSize bytes.length (by simp [hStore]), by simp [line, hNe]⟩

/-- Under `Tree.SizeConsistent` against the sealed-file store, every regular
file's composefs dump line agrees with its backing file in `store`:
* when `size = 0`, the dump line has no payload and `store (sealing content) = some []`;
* when `size ≠ 0`, `store (sealing content)` holds bytes of length `size` and
  the dump line's payload is `some (payloadPath (sealing content))`. -/
theorem line_size_matches_backing {sealing : ContentRef → Digest} {store : Digest → Option Bytes}
    {verity : Digest → Bytes} {tree : Node}
    (consistent : Tree.SizeConsistent (fun ref => (store (sealing ref)).map List.length) tree)
    {path : Path} {executable : Bool} {size : Nat} {content : ContentRef}
    (found : Tree.lookup tree path = some (.file executable size content)) :
    (size = 0 →
      (line sealing verity path (.file executable size content)).payload = none ∧
        store (sealing content) = some []) ∧
    (size ≠ 0 →
      ∃ bytes, store (sealing content) = some bytes ∧ bytes.length = size ∧
        (line sealing verity path (.file executable size content)).payload =
          some (payloadPath (sealing content))) := by
  have ok := consistent.lookup found
  cases ok with
  | file _ _ _ hSize =>
    cases hStore : store (sealing content) with
    | none => simp [hStore] at hSize
    | some bytes =>
      rw [hStore] at hSize
      simp only [Option.map_some, Option.some.injEq] at hSize
      constructor
      · intro hZero
        subst hZero
        exact ⟨by simp [line], by rw [List.eq_nil_of_length_eq_zero hSize]⟩
      · intro hNe
        exact ⟨bytes, rfl, hSize, by simp [line, hNe]⟩

end Terrane.Composefs
