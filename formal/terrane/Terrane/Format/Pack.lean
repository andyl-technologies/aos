import Terrane.Cbor
import Terrane.Ident
import Terrane.Store

/-!
# Packs and pack indexes

A pack is many object bodies stored as one object in the bucket. This module
fixes the bytes of a pack and of its index, the check a gateway runs before a
pack becomes resolvable, and how a reader finds and fetches one body.

## The pack

```text
pack:    header, then one frame per body, then nothing

header:  8 bytes
         54 52 4E 50 41 43 4B     "TRNPACK"
         flag                     00 data pack, 01 metadata pack

frame:   kind      1 byte         00 chunk, 01 manifest, 02 node, 03 commit
         id        32 bytes       the body's identifier
         codec     1 byte         00 raw, 01 zstd
         length    4 bytes        little-endian, the number of stored bytes
         stored    length bytes   the body, as the codec wrote it
```

* A data pack holds chunks only. A metadata pack holds manifests, nodes, and
  commits only. A walk of history or of a tree therefore never downloads file
  bytes.
* Frames are in strictly ascending order of the 33 bytes `kind, id`, compared
  as unsigned bytes from the first; the model compares the big-endian numbers
  those 33 bytes denote (`rankOf`), which is the same order. No `(kind, id)`
  appears twice.
* A pack holds at least one body and is shorter than 2^32 bytes.
* Every frame carries its own kind, identifier, and length, so a pack is read
  from the first byte to the last without its index (`scan`).

The bodies determine the bytes and the bytes determine the bodies
(`scan_eq_some_iff`): `scan` accepts exactly the outputs of `build` on
well-formed lists. A reader refuses a wrong header, an unknown kind or codec
byte, a frame cut short, bytes after the last frame, an empty pack, a pack of
2^32 bytes or more, frames out of order or repeated, and a kind that does not
belong under the header's flag.

The pack's identifier is `hash .pack` of all its bytes; the deployed hash is
`Terrane.Ident.id`. The definitions take the hash as a parameter so that each
theorem shows what it needs of it.

## Codecs

The stored bytes of a body are its bytes (`raw`) or one zstd frame of them
(`zstd`). A body's identifier is the hash of its decoded bytes, so the codec
is not part of identity (`store_id`): a writer chooses per body, and a reader
decodes by the frame's codec byte. zstd is a parameter here: `compress` and
`decompress`, with `decompress (compress b) = some b` as the one hypothesis.
Two writers that compress differently produce different packs with different
identifiers holding the same objects; that is allowed.

## The index

```text
index:   54 52 4E 50 4B 49 44 58  "TRNPKIDX"
         pack id                  32 bytes
         one 42-byte row per body, in the pack's order

row:     kind      1 byte
         id        32 bytes
         codec     1 byte
         offset    4 bytes        little-endian, where the frame starts
         length    4 bytes        little-endian, the frame's stored length
```

The index is a function of the pack (`indexOf`). A reader that wants one body
binary-searches the rows for `(kind, id)` (`lookup`), reads the
`38 + length` bytes at `offset` with one ranged GET, and parses them as one
frame (`extract`). `extract` looks at nothing but those bytes.

## Verification

A gateway that receives a pack and an index under a claimed pack identifier
runs `verify` on the whole of both before either is stored: the pack scans,
every body decodes and hashes to the identifier in its frame under the kind
in its frame, the pack's bytes hash to the claimed identifier, and the index
bytes are exactly `encodeIndex` of `indexOf`. Only then does the pack become
resolvable. An index is never trusted as uploaded.

## Sealing

A writer adds bodies to an open data pack and closes it as soon as its stored
bytes reach 32 MiB (`full`). It closes a metadata pack when the publication
that fills it has no more objects. Closing sorts the bodies and writes
`build`.

## Theorems

* `frame?_frame`: a frame is read back, whatever follows it.
* `scan_eq_some_iff`: `scan` accepts exactly `build` of a well-formed list.
* `scan_build`, `build_of_scan`: the two directions.
* `same_bodies_same_pack`: packs with the same bodies and codecs are the same
  bytes and have the same identifier, so uploading one twice is idempotent.
* `scan_never_mixed`: a pack holds chunks only or no chunk at all.
* `store_content`, `store_sound`, `store_id`: a stored body decodes to what
  was stored under either codec, and its identifier ignores the codec.
* `search_sound`, `search_complete`: the binary search is exact on sorted rows.
* `lookup_finds`: every body of a pack is found, and `extract` at the range
  found returns it.
* `lookup_only`: whatever `lookup` finds is a body of the pack, and `extract`
  at that range returns it.
* `extract_local`: `extract` depends only on the bytes of the range.
* `decodeIndex_eq_some_iff`: `decodeIndex` accepts exactly `encodeIndex` of a
  well-formed index.
* `indexFor_wellFormed`, `decodeIndex_indexOf`: a pack's index is well-formed
  and is read back from its bytes.
* `verify_ok_iff`: exactly what `verify` accepts.
* `verify_sound`: every body of an accepted pack decodes to bytes that hash
  to its identifier.
* `verified_exact`: under a collision-free hash, a body of an accepted pack
  listed under an object's identifier decodes to that object.
* `verified_read`: a lookup and ranged read against an accepted pack returns
  the object asked for and nothing else.
-/

namespace Terrane.Format.Pack

/-! ## Reading helpers -/

/-- Splits off the first `n` bytes. Refuses a shorter input. -/
def take? (n : Nat) (bytes : Bytes) : Option (Bytes × Bytes) :=
  if n ≤ bytes.length then some (bytes.take n, bytes.drop n) else none

/-- A prefix of known length is split off whole. -/
theorem take?_append {n : Nat} {first : Bytes} (rest : Bytes) (length : first.length = n) :
    take? n (first ++ rest) = some (first, rest) := by
  have fits : n ≤ (first ++ rest).length := by
    rw [List.length_append]
    omega
  simp only [take?, fits, ↓reduceIte, List.take_left' length, List.drop_left' length]

/-- Reads items one after another with the reader `one` until the input is
used up. Each item costs one unit of fuel; a caller passes the input's
length, which is enough because every item is at least one byte. -/
def many {α : Type} (one : Bytes → Option (α × Bytes)) : Nat → Bytes → Option (List α)
  | 0, bytes => if bytes = [] then some [] else none
  | fuel + 1, bytes =>
    if bytes = [] then some []
    else
      match one bytes with
      | none => none
      | some (first, rest) =>
        match many one fuel rest with
        | none => none
        | some others => some (first :: others)

/-- Items written one after another are read back in order, when the reader
reads each item back and no item is empty. -/
theorem many_flatMap {α : Type} {one : Bytes → Option (α × Bytes)} {write : α → Bytes} :
    ∀ (items : List α) (fuel : Nat),
      (∀ a ∈ items, ∀ rest, one (write a ++ rest) = some (a, rest)) →
      (∀ a ∈ items, write a ≠ []) → items.length ≤ fuel →
      many one fuel (items.flatMap write) = some items
  | [], fuel, _, _, _ => by cases fuel <;> simp [many]
  | first :: others, 0, _, _, fits => by simp at fits
  | first :: others, fuel + 1, reads, nonempty, fits => by
    have full : write first ++ others.flatMap write ≠ [] := by
      simp [nonempty first List.mem_cons_self]
    have rest := many_flatMap others fuel (fun a mem => reads a (List.mem_cons_of_mem _ mem))
      (fun a mem => nonempty a (List.mem_cons_of_mem _ mem)) (by simpa using fits)
    simp only [List.flatMap_cons, many, full, ↓reduceIte, reads first List.mem_cons_self, rest]

/-- A list of non-empty items has at least as many bytes as items. -/
theorem length_le_flatMap {α : Type} {write : α → Bytes} :
    ∀ (items : List α), (∀ a ∈ items, write a ≠ []) → items.length ≤ (items.flatMap write).length
  | [], _ => by simp
  | first :: others, nonempty => by
    have positive : 0 < (write first).length :=
      List.length_pos_iff.mpr (nonempty first List.mem_cons_self)
    have rest := length_le_flatMap others fun a mem => nonempty a (List.mem_cons_of_mem _ mem)
    simp only [List.flatMap_cons, List.length_cons, List.length_append]
    omega

/-- The bound on a pack's length and on every offset and length in it: 2^32. -/
def limit : Nat := 4294967296

/-- `n` as 4 little-endian bytes, the least significant first. -/
def le32 (n : Nat) : Bytes :=
  (Cbor.bigEndian 4 n).reverse

/-- The number a little-endian byte string denotes. -/
def fromLe (bytes : Bytes) : Nat :=
  Cbor.fromBigEndian bytes.reverse

/-- `le32` writes 4 bytes. -/
theorem le32_length (n : Nat) : (le32 n).length = 4 := by
  simp [le32, Cbor.bigEndian_length]

/-- A number below 2^32 is read back from its 4 bytes. -/
theorem fromLe_le32 {n : Nat} (small : n < limit) : fromLe (le32 n) = n := by
  simp only [limit] at small
  simp only [fromLe, le32, List.reverse_reverse, Cbor.fromBigEndian_bigEndian]
  exact Nat.mod_eq_of_lt (by omega)

/-! ## Kinds, codecs, flags -/

/-- The kinds a pack stores. Packs and tokens are never bodies of a pack. -/
def storable : Kind → Bool
  | .chunk | .manifest | .node | .commit => true
  | .pack | .token => false

/-- The kind byte of a frame and of an index row. Only the four storable
kinds are ever written; the value given to the other two is never read back
(`kindOfByte`) and never written (`Body.wellFormed`). -/
def kindByte : Kind → UInt8
  | .chunk => 0x00
  | .manifest => 0x01
  | .node => 0x02
  | .commit => 0x03
  | .pack => 0xFF
  | .token => 0xFF

/-- The kind a kind byte names. Refuses every byte but `00` to `03`. -/
def kindOfByte (b : UInt8) : Option Kind :=
  if b = 0x00 then some .chunk
  else if b = 0x01 then some .manifest
  else if b = 0x02 then some .node
  else if b = 0x03 then some .commit
  else none

/-- A storable kind is read back from its byte. -/
theorem kindOfByte_kindByte {kind : Kind} (stored : storable kind = true) :
    kindOfByte (kindByte kind) = some kind := by
  cases kind <;> first | rfl | cases stored

/-- How a body's bytes are stored. -/
inductive Codec where
  /-- The stored bytes are the body's bytes. -/
  | raw
  /-- The stored bytes are one zstd frame holding the body's bytes. -/
  | zstd
  deriving DecidableEq, Repr

/-- The codec byte of a frame and of an index row. -/
def Codec.byte : Codec → UInt8
  | .raw => 0x00
  | .zstd => 0x01

/-- The codec a codec byte names. Refuses every byte but `00` and `01`. -/
def Codec.ofByte (b : UInt8) : Option Codec :=
  if b = 0x00 then some .raw
  else if b = 0x01 then some .zstd
  else none

/-- A codec is read back from its byte. -/
theorem Codec.ofByte_byte (codec : Codec) : Codec.ofByte codec.byte = some codec := by
  cases codec <;> rfl

/-- What a pack holds. -/
inductive Flag where
  /-- Chunks only. -/
  | data
  /-- Manifests, nodes, and commits only. -/
  | metadata
  deriving DecidableEq, Repr

/-- The flag byte of the header. -/
def Flag.byte : Flag → UInt8
  | .data => 0x00
  | .metadata => 0x01

/-- The pack a kind is stored in. -/
def flagOfKind : Kind → Flag
  | .chunk => .data
  | _ => .metadata

/-- The first 7 bytes of every pack: `TRNPACK`. -/
def magic : Bytes := [0x54, 0x52, 0x4E, 0x50, 0x41, 0x43, 0x4B]

/-- The 8-byte header of a pack. -/
def header (flag : Flag) : Bytes :=
  magic ++ [flag.byte]

/-- The flag a pack's header carries. Refuses a pack that does not begin with
one of the two headers. -/
def readFlag (pack : Bytes) : Option Flag :=
  if pack.take 8 = header .data then some .data
  else if pack.take 8 = header .metadata then some .metadata
  else none

/-- A header is 8 bytes. -/
theorem header_length (flag : Flag) : (header flag).length = 8 := by
  cases flag <;> rfl

/-! ## Bodies and frames -/

/-- One body as a pack stores it. -/
structure Body where
  /-- What the body is. -/
  kind : Kind
  /-- The body's identifier: the hash of its decoded bytes under `kind`. -/
  id : Digest
  /-- How `stored` encodes the body's bytes. -/
  codec : Codec
  /-- The bytes in the pack. -/
  stored : Bytes
  deriving DecidableEq, Repr

/-- Whether a body can be framed: a storable kind, a 32-byte identifier, and
fewer than 2^32 stored bytes. -/
def Body.wellFormed (b : Body) : Bool :=
  storable b.kind && b.id.bytes.length == 32 && decide (b.stored.length < limit)

/-- The frame of a body: 38 bytes of kind, identifier, codec, and length,
then the stored bytes. -/
def frame (b : Body) : Bytes :=
  kindByte b.kind :: (b.id.bytes ++ b.codec.byte :: (le32 b.stored.length ++ b.stored))

/-- Reads one frame and returns its body with the bytes after it. -/
def frame? : Bytes → Option (Body × Bytes)
  | [] => none
  | k :: bytes =>
    match kindOfByte k, take? 32 bytes with
    | some kind, some (id, c :: bytes) =>
      match Codec.ofByte c, take? 4 bytes with
      | some codec, some (size, bytes) =>
        if fromLe size ≤ bytes.length then
          some (⟨kind, ⟨id⟩, codec, bytes.take (fromLe size)⟩, bytes.drop (fromLe size))
        else none
      | _, _ => none
    | _, _ => none

/-- A frame is 38 bytes longer than what it stores. -/
theorem frame_length {b : Body} (wf : b.wellFormed = true) :
    (frame b).length = 38 + b.stored.length := by
  simp only [Body.wellFormed, Bool.and_eq_true, beq_iff_eq] at wf
  simp only [frame, List.length_cons, List.length_append, le32_length, wf.1.2]
  omega

/-- No frame is empty. -/
theorem frame_ne_nil (b : Body) : frame b ≠ [] := by
  simp [frame]

/-- A frame is read back, whatever follows it. -/
theorem frame?_frame {b : Body} (wf : b.wellFormed = true) (rest : Bytes) :
    frame? (frame b ++ rest) = some (b, rest) := by
  obtain ⟨kind, ⟨id⟩, codec, stored⟩ := b
  simp only [Body.wellFormed, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at wf
  obtain ⟨⟨kindOk, idLength⟩, small⟩ := wf
  have sizeValue := fromLe_le32 small
  have sizeLength := le32_length stored.length
  simp only [frame, List.cons_append, List.append_assoc]
  -- The length field is kept opaque from here on, so that the kernel never
  -- compares two readings of it by computing them.
  generalize le32 stored.length = size at sizeValue sizeLength ⊢
  have readId := take?_append (codec.byte :: (size ++ (stored ++ rest))) idLength
  have readSize := take?_append (stored ++ rest) sizeLength
  have fits : stored.length ≤ (stored ++ rest).length := by
    rw [List.length_append]
    omega
  simp only [frame?, kindOfByte_kindByte kindOk, readId, Codec.ofByte_byte, readSize, sizeValue,
    fits, ↓reduceIte, List.take_left' rfl, List.drop_left' rfl]

/-- The position of a `(kind, id)` in the order of a pack and of its index:
the big-endian number of the kind byte followed by the identifier. For
32-byte identifiers this orders by kind byte, then by identifier bytes. -/
def rankOf (kind : Kind) (id : Digest) : Nat :=
  Cbor.fromBigEndian (kindByte kind :: id.bytes)

/-- A body's position in the order. -/
def Body.rank (b : Body) : Nat :=
  rankOf b.kind b.id

/-! ## Building and scanning -/

/-- The flag of the pack a list of bodies makes: that of its first body. -/
def flagOf : List Body → Flag
  | [] => .data
  | b :: _ => flagOfKind b.kind

/-- The bytes of the pack holding `bodies` in the order given. -/
def build (bodies : List Body) : Bytes :=
  header (flagOf bodies) ++ bodies.flatMap frame

/-- Whether a list of bodies is the content of a pack: at least one body,
each well-formed, all of the same flag, in strictly ascending order, and
fewer than 2^32 bytes in all. -/
def wellFormed (bodies : List Body) : Bool :=
  !bodies.isEmpty && bodies.all Body.wellFormed &&
    bodies.all (fun b => decide (flagOfKind b.kind = flagOf bodies)) &&
    decide ((bodies.map Body.rank).Pairwise (· < ·)) && decide ((build bodies).length < limit)

/-- The frames after the header, read to the end of the input. -/
def frames (pack : Bytes) : Option (List Body) :=
  many frame? pack.length (pack.drop 8)

/-- The bodies of a pack. Accepts exactly the bytes `build` writes for a
well-formed list: it reads the frames, then requires that the list is
well-formed and that building it gives back the input byte for byte. -/
def scan (pack : Bytes) : Option (List Body) :=
  (frames pack).filter fun bodies => wellFormed bodies && decide (build bodies = pack)

/-- The frames of a built pack are read back. -/
theorem frames_build {bodies : List Body} (wf : ∀ b ∈ bodies, b.wellFormed = true) :
    frames (build bodies) = some bodies := by
  have nonempty : ∀ b ∈ bodies, frame b ≠ [] := fun b _ => frame_ne_nil b
  have fuel : bodies.length ≤ (build bodies).length := by
    have := length_le_flatMap bodies nonempty
    simp only [build, List.length_append]
    omega
  rw [frames, build, List.drop_left' (header_length _)]
  exact many_flatMap bodies _ (fun b mem rest => frame?_frame (wf b mem) rest) nonempty fuel

/-- `scan` accepts exactly the packs `build` writes from well-formed lists:
one byte string per pack content and one content per byte string. -/
theorem scan_eq_some_iff (pack : Bytes) (bodies : List Body) :
    scan pack = some bodies ↔ wellFormed bodies = true ∧ build bodies = pack := by
  constructor
  · intro scanned
    unfold scan at scanned
    cases read : frames pack with
    | none => simp [read] at scanned
    | some found =>
      simp only [read, Option.filter] at scanned
      split at scanned
      · rename_i accepted
        cases scanned
        simpa using accepted
      · cases scanned
  · rintro ⟨wf, rfl⟩
    have each : ∀ b ∈ bodies, b.wellFormed = true := by
      simp only [wellFormed, Bool.and_eq_true, List.all_eq_true] at wf
      exact wf.1.1.1.2
    simp [scan, frames_build each, Option.filter, wf]

/-- A well-formed list is read back from its pack. -/
theorem scan_build {bodies : List Body} (wf : wellFormed bodies = true) :
    scan (build bodies) = some bodies :=
  (scan_eq_some_iff _ _).mpr ⟨wf, rfl⟩

/-- A pack is exactly what `build` writes for its bodies. -/
theorem build_of_scan {pack : Bytes} {bodies : List Body} (scanned : scan pack = some bodies) :
    build bodies = pack :=
  ((scan_eq_some_iff _ _).mp scanned).2

/-- The bodies of a scanned pack are a well-formed list. -/
theorem wellFormed_of_scan {pack : Bytes} {bodies : List Body} (scanned : scan pack = some bodies) :
    wellFormed bodies = true :=
  ((scan_eq_some_iff _ _).mp scanned).1

/-- Two packs with the same bodies and codecs are the same bytes, so they
have the same identifier and the same key. A second upload of a pack is a
create-if-absent of bytes already there and changes nothing. -/
theorem same_bodies_same_pack (hash : Hash) {a b : Bytes} {bodies : List Body}
    (first : scan a = some bodies) (second : scan b = some bodies) :
    a = b ∧ hash .pack a = hash .pack b := by
  have same : a = b := (build_of_scan first).symm.trans (build_of_scan second)
  exact ⟨same, by rw [same]⟩

/-- Each body of a scanned pack is well-formed. -/
theorem body_wellFormed {pack : Bytes} {bodies : List Body} (scanned : scan pack = some bodies)
    {b : Body} (mem : b ∈ bodies) : b.wellFormed = true := by
  have wf := wellFormed_of_scan scanned
  simp only [wellFormed, Bool.and_eq_true, List.all_eq_true] at wf
  exact wf.1.1.1.2 b mem

/-- Data and metadata never share a pack: the bodies are all chunks, or none
of them is. -/
theorem scan_never_mixed {pack : Bytes} {bodies : List Body} (scanned : scan pack = some bodies) :
    (∀ b ∈ bodies, b.kind = .chunk) ∨
      (∀ b ∈ bodies, b.kind = .manifest ∨ b.kind = .node ∨ b.kind = .commit) := by
  have wf := wellFormed_of_scan scanned
  simp only [wellFormed, Bool.and_eq_true, List.all_eq_true, decide_eq_true_eq] at wf
  obtain ⟨⟨⟨⟨-, each⟩, uniform⟩, -⟩, -⟩ := wf
  cases flag : flagOf bodies with
  | data =>
    refine .inl fun b mem => ?_
    have agrees := uniform b mem
    rw [flag] at agrees
    cases kind : b.kind <;> simp_all [flagOfKind]
  | metadata =>
    refine .inr fun b mem => ?_
    have agrees := uniform b mem
    have stored := each b mem
    rw [flag] at agrees
    simp only [Body.wellFormed, Bool.and_eq_true] at stored
    cases kind : b.kind <;> simp_all [flagOfKind, storable]

/-! ## Codecs -/

/-- The decoded bytes of a body, or `none` when a zstd body does not
decompress. -/
def Body.content (decompress : Bytes → Option Bytes) (b : Body) : Option Bytes :=
  match b.codec with
  | .raw => some b.stored
  | .zstd => decompress b.stored

/-- Whether a body is what its frame says: it decodes, and the decoded bytes
hash to its identifier under its kind. -/
def Body.sound (hash : Hash) (decompress : Bytes → Option Bytes) (b : Body) : Bool :=
  match b.content decompress with
  | some bytes => decide (hash b.kind bytes = b.id)
  | none => false

/-- The body a writer stores for an object's bytes under a chosen codec. -/
def Body.store (hash : Hash) (compress : Bytes → Bytes) (codec : Codec) (kind : Kind)
    (bytes : Bytes) : Body :=
  { kind := kind
    id := hash kind bytes
    codec := codec
    stored :=
      match codec with
      | .raw => bytes
      | .zstd => compress bytes }

/-- A stored body decodes to the bytes that were stored, under either codec. -/
theorem store_content {compress : Bytes → Bytes} {decompress : Bytes → Option Bytes}
    (inverse : ∀ b, decompress (compress b) = some b) (hash : Hash) (codec : Codec) (kind : Kind)
    (bytes : Bytes) :
    (Body.store hash compress codec kind bytes).content decompress = some bytes := by
  cases codec <;> simp [Body.store, Body.content, inverse]

/-- A stored body passes the check every reader and the gateway apply. -/
theorem store_sound {compress : Bytes → Bytes} {decompress : Bytes → Option Bytes}
    (inverse : ∀ b, decompress (compress b) = some b) (hash : Hash) (codec : Codec) (kind : Kind)
    (bytes : Bytes) : (Body.store hash compress codec kind bytes).sound hash decompress = true := by
  have decoded := store_content inverse hash codec kind bytes
  unfold Body.sound
  rw [decoded]
  simp [Body.store]

/-- The codec is not part of identity: both codecs store an object under the
same kind and identifier. -/
theorem store_id (hash : Hash) (compress : Bytes → Bytes) (first second : Codec) (kind : Kind)
    (bytes : Bytes) :
    (Body.store hash compress first kind bytes).id =
        (Body.store hash compress second kind bytes).id ∧
      (Body.store hash compress first kind bytes).kind =
        (Body.store hash compress second kind bytes).kind :=
  ⟨rfl, rfl⟩

/-! ## The index -/

/-- One row of an index: where one body's frame is. -/
structure Row where
  /-- The body's kind. -/
  kind : Kind
  /-- The body's identifier. -/
  id : Digest
  /-- The codec of the stored bytes. -/
  codec : Codec
  /-- The offset in the pack of the first byte of the body's frame. -/
  offset : Nat
  /-- The number of stored bytes; the frame is 38 bytes longer. -/
  length : Nat
  deriving DecidableEq, Repr

/-- The index of one pack. -/
structure Index where
  /-- The identifier of the pack the rows describe. -/
  pack : Digest
  /-- One row per body, in the pack's order. -/
  rows : List Row
  deriving DecidableEq, Repr

/-- A row's position in the order. -/
def Row.rank (row : Row) : Nat :=
  rankOf row.kind row.id

/-- Whether a row can be written: a storable kind, a 32-byte identifier, and
an offset and length below 2^32. -/
def Row.wellFormed (row : Row) : Bool :=
  storable row.kind && row.id.bytes.length == 32 && decide (row.offset < limit) &&
    decide (row.length < limit)

/-- Whether an index can be written: a 32-byte pack identifier and
well-formed rows in strictly ascending order. -/
def Index.wellFormed (index : Index) : Bool :=
  index.pack.bytes.length == 32 && index.rows.all Row.wellFormed &&
    decide ((index.rows.map Row.rank).Pairwise (· < ·))

/-- The first 8 bytes of every index: `TRNPKIDX`. -/
def indexMagic : Bytes := [0x54, 0x52, 0x4E, 0x50, 0x4B, 0x49, 0x44, 0x58]

/-- The 42 bytes of a row. -/
def rowBytes (row : Row) : Bytes :=
  kindByte row.kind :: (row.id.bytes ++ row.codec.byte :: (le32 row.offset ++ le32 row.length))

/-- Reads one row and returns it with the bytes after it. -/
def row? : Bytes → Option (Row × Bytes)
  | [] => none
  | k :: bytes =>
    match kindOfByte k, take? 32 bytes with
    | some kind, some (id, c :: bytes) =>
      match Codec.ofByte c, take? 4 bytes with
      | some codec, some (offset, bytes) =>
        match take? 4 bytes with
        | some (length, rest) => some (⟨kind, ⟨id⟩, codec, fromLe offset, fromLe length⟩, rest)
        | none => none
      | _, _ => none
    | _, _ => none

/-- A row is read back, whatever follows it. -/
theorem row?_rowBytes {row : Row} (wf : row.wellFormed = true) (rest : Bytes) :
    row? (rowBytes row ++ rest) = some (row, rest) := by
  obtain ⟨kind, ⟨id⟩, codec, offset, length⟩ := row
  simp only [Row.wellFormed, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at wf
  obtain ⟨⟨⟨kindOk, idLength⟩, offsetSmall⟩, lengthSmall⟩ := wf
  have readId := take?_append (codec.byte :: (le32 offset ++ (le32 length ++ rest))) idLength
  have readOffset := take?_append (le32 length ++ rest) (le32_length offset)
  have readLength := take?_append rest (le32_length length)
  simp only [rowBytes, row?, List.cons_append, List.append_assoc, kindOfByte_kindByte kindOk,
    readId,
    Codec.ofByte_byte, readOffset, readLength, fromLe_le32 offsetSmall, fromLe_le32 lengthSmall]

/-- The bytes of an index: the magic, the pack identifier, and the rows. -/
def encodeIndex (index : Index) : Bytes :=
  indexMagic ++ (index.pack.bytes ++ index.rows.flatMap rowBytes)

/-- The index a byte string holds. Accepts exactly the bytes `encodeIndex`
writes for a well-formed index: it reads the pack identifier and the rows,
then requires that the index is well-formed and that encoding it gives back
the input byte for byte. A wrong magic, a row cut short, an unknown kind or
codec byte, and rows out of order are all refused. -/
def decodeIndex (bytes : Bytes) : Option Index :=
  ((many row? bytes.length (bytes.drop 40)).map fun rows =>
    Index.mk ⟨(bytes.drop 8).take 32⟩ rows).filter fun index =>
      index.wellFormed && decide (encodeIndex index = bytes)

/-- `decodeIndex` accepts exactly the encodings of well-formed indexes. -/
theorem decodeIndex_eq_some_iff (bytes : Bytes) (index : Index) :
    decodeIndex bytes = some index ↔ index.wellFormed = true ∧ encodeIndex index = bytes := by
  constructor
  · intro decoded
    unfold decodeIndex at decoded
    cases read : many row? bytes.length (bytes.drop 40) with
    | none => simp [read] at decoded
    | some rows =>
      simp only [read, Option.map_some, Option.filter] at decoded
      split at decoded
      · rename_i accepted
        cases decoded
        simpa using accepted
      · cases decoded
  · rintro ⟨wf, rfl⟩
    obtain ⟨⟨id⟩, rows⟩ := index
    have parts := wf
    simp only [Index.wellFormed, Bool.and_eq_true, beq_iff_eq, List.all_eq_true] at parts
    obtain ⟨⟨idLength, each⟩, -⟩ := parts
    have nonempty : ∀ row ∈ rows, rowBytes row ≠ [] := fun row _ => by simp [rowBytes]
    have fuel : rows.length ≤ (encodeIndex ⟨⟨id⟩, rows⟩).length := by
      have := length_le_flatMap rows nonempty
      simp only [encodeIndex, List.length_append]
      omega
    have lead : (indexMagic ++ id).length = 40 := by
      rw [List.length_append, idLength]
      rfl
    have rowsRead : many row? (encodeIndex ⟨⟨id⟩, rows⟩).length
        ((encodeIndex ⟨⟨id⟩, rows⟩).drop 40) = some rows := by
      have dropped : (encodeIndex ⟨⟨id⟩, rows⟩).drop 40 = rows.flatMap rowBytes := by
        rw [encodeIndex, ← List.append_assoc, List.drop_left' lead]
      rw [dropped]
      exact many_flatMap rows _ (fun row mem rest => row?_rowBytes (each row mem) rest) nonempty
        fuel
    have idRead : ((encodeIndex ⟨⟨id⟩, rows⟩).drop 8).take 32 = id := by
      rw [encodeIndex, List.drop_left' (by rfl : indexMagic.length = 8), List.take_left' idLength]
    simp [decodeIndex, rowsRead, idRead, Option.filter, wf]

/-- The rows of bodies framed one after another, the first frame at `offset`. -/
def rowsFrom : Nat → List Body → List Row
  | _, [] => []
  | offset, b :: rest =>
    ⟨b.kind, b.id, b.codec, offset, b.stored.length⟩ ::
      rowsFrom (offset + 38 + b.stored.length) rest

/-- The index of a pack with the given bodies: the first frame follows the
8-byte header. -/
def indexFor (hash : Hash) (pack : Bytes) (bodies : List Body) : Index :=
  ⟨hash .pack pack, rowsFrom 8 bodies⟩

/-- The index of a pack: a function of the pack's bytes alone. `none` when
the bytes are not a pack. -/
def indexOf (hash : Hash) (pack : Bytes) : Option Index :=
  (scan pack).map (indexFor hash pack)

/-- Rows are in the order of the bodies they describe. -/
theorem rowsFrom_rank : ∀ (offset : Nat) (bodies : List Body),
    (rowsFrom offset bodies).map Row.rank = bodies.map Body.rank
  | _, [] => rfl
  | offset, b :: rest => by
    simp only [rowsFrom, List.map_cons, rowsFrom_rank _ rest]
    rfl

/-! ## Finding and fetching one body -/

/-- The number of bytes a reader fetches for a body of the given stored
length: the 38-byte frame head and the stored bytes. -/
def span (length : Nat) : Nat :=
  38 + length

/-- The bytes of a pack a ranged GET for `offset` and `length` returns. -/
def range (pack : Bytes) (offset length : Nat) : Bytes :=
  (pack.drop offset).take (span length)

/-- The body a fetched range holds: the range must be exactly one frame. -/
def extractFrame (fetched : Bytes) : Option Body :=
  match frame? fetched with
  | some (b, []) => some b
  | _ => none

/-- The body at a range of a pack. -/
def extract (pack : Bytes) (offset length : Nat) : Option Body :=
  extractFrame (range pack offset length)

/-- A ranged read needs only the bytes of the range: two packs that agree
there give the same body. A reader may fetch the range alone. -/
theorem extract_local {a b : Bytes} {offset length : Nat}
    (same : range a offset length = range b offset length) :
    extract a offset length = extract b offset length := by
  simp only [extract, same]

/-- A range that is exactly a body's frame yields that body. -/
theorem extractFrame_frame {b : Body} (wf : b.wellFormed = true) :
    extractFrame (frame b) = some b := by
  have read := frame?_frame wf []
  rw [List.append_nil] at read
  simp [extractFrame, read]

/-- The row with these `(kind, id)` among rows `lo` to `hi - 1`, by binary
search. `fuel` bounds the halvings. -/
def search (rows : List Row) (kind : Kind) (id : Digest) : Nat → Nat → Nat → Option Row
  | 0, _, _ => none
  | fuel + 1, lo, hi =>
    if lo < hi then
      match rows[(lo + hi) / 2]? with
      | none => none
      | some row =>
        if row.kind = kind ∧ row.id = id then some row
        else if row.rank < rankOf kind id then search rows kind id fuel ((lo + hi) / 2 + 1) hi
        else search rows kind id fuel lo ((lo + hi) / 2)
    else none

/-- Where an index says a body is: the offset of its frame, its stored
length, and its codec. `none` when the index does not list it. -/
def lookup (index : Index) (kind : Kind) (id : Digest) : Option (Nat × Nat × Codec) :=
  (search index.rows kind id (index.rows.length + 1) 0 index.rows.length).map fun row =>
    (row.offset, row.length, row.codec)

/-- What the search returns is a row of the index with the `(kind, id)` asked
for. -/
theorem search_sound {rows : List Row} {kind : Kind} {id : Digest} :
    ∀ (fuel lo hi : Nat) {row : Row}, search rows kind id fuel lo hi = some row →
      row ∈ rows ∧ row.kind = kind ∧ row.id = id
  | 0, _, _, _, found => by simp [search] at found
  | fuel + 1, lo, hi, row, found => by
    unfold search at found
    split at found
    · split at found
      · cases found
      · rename_i candidate at_
        split at found
        · rename_i same
          cases found
          exact ⟨List.mem_of_getElem? at_, same⟩
        · split at found
          · exact search_sound fuel _ _ found
          · exact search_sound fuel _ _ found
    · cases found

/-- Rows sorted by rank are in rank order by position. -/
theorem ascending_getElem {rows : List Row} (sorted : (rows.map Row.rank).Pairwise (· < ·)) :
    ∀ (i j : Nat) (a b : Row), rows[i]? = some a → rows[j]? = some b → i < j → a.rank < b.rank := by
  intro i j a b atI atJ before
  obtain ⟨hi, rfl⟩ := List.getElem?_eq_some_iff.mp atI
  obtain ⟨hj, rfl⟩ := List.getElem?_eq_some_iff.mp atJ
  exact List.pairwise_iff_getElem.mp (List.pairwise_map.mp sorted) i j hi hj before

/-- On rows in strictly ascending order the search finds every row. -/
theorem search_complete {rows : List Row}
    (ascending : ∀ (i j : Nat) (a b : Row), rows[i]? = some a → rows[j]? = some b → i < j →
      a.rank < b.rank) :
    ∀ (fuel lo hi i : Nat) {row : Row}, rows[i]? = some row → lo ≤ i → i < hi → hi ≤ rows.length →
      hi - lo ≤ fuel → search rows row.kind row.id fuel lo hi = some row
  | 0, lo, hi, i, _, _, low, high, _, fits => by omega
  | fuel + 1, lo, hi, i, row, found, low, high, inside, fits => by
    have nonempty : lo < hi := by omega
    have middle : (lo + hi) / 2 < rows.length := by omega
    have at_ : rows[(lo + hi) / 2]? = some rows[(lo + hi) / 2] := List.getElem?_eq_getElem middle
    generalize rows[(lo + hi) / 2] = candidate at at_
    unfold search
    simp only [nonempty, ↓reduceIte, at_]
    by_cases same : candidate.kind = row.kind ∧ candidate.id = row.id
    · have rank : candidate.rank = row.rank := by simp [Row.rank, same.1, same.2]
      have here : (lo + hi) / 2 = i := by
        rcases Nat.lt_trichotomy ((lo + hi) / 2) i with before | here | after
        · have := ascending _ _ _ _ at_ found before
          omega
        · exact here
        · have := ascending _ _ _ _ found at_ after
          omega
      rw [here, found] at at_
      simp only [same, and_self, ↓reduceIte]
      exact at_.symm
    · have elsewhere : (lo + hi) / 2 ≠ i := by
        intro here
        rw [here, found] at at_
        cases at_
        exact same ⟨rfl, rfl⟩
      simp only [same, ↓reduceIte]
      by_cases below : candidate.rank < rankOf row.kind row.id
      · have after : (lo + hi) / 2 < i := by
          rcases Nat.lt_trichotomy ((lo + hi) / 2) i with before | here | after
          · exact before
          · exact absurd here elsewhere
          · have := ascending _ _ _ _ found at_ after
            simp only [Row.rank] at this below
            omega
        simp only [below, ↓reduceIte]
        exact search_complete ascending fuel _ _ i found (by omega) high inside (by omega)
      · have before : i < (lo + hi) / 2 := by
          rcases Nat.lt_trichotomy ((lo + hi) / 2) i with before | here | after
          · have := ascending _ _ _ _ at_ found before
            simp only [Row.rank] at this below
            omega
          · exact absurd here elsewhere
          · exact after
        simp only [below, ↓reduceIte]
        exact search_complete ascending fuel _ _ i found low before (by omega) (by omega)

/-- A row describes a body of a pack: it carries the body's kind, identifier,
codec, and stored length, and the range it names is exactly the body's frame. -/
def Describes (pack : Bytes) (row : Row) (b : Body) : Prop :=
  row.kind = b.kind ∧ row.id = b.id ∧ row.codec = b.codec ∧ row.length = b.stored.length ∧
    range pack row.offset row.length = frame b

/-- The rows computed for frames laid one after another describe those
frames: every row describes a body, and every body has its row. -/
theorem rowsFrom_describes : ∀ (bodies : List Body) (before after pack : Bytes) (offset : Nat),
    (∀ b ∈ bodies, b.wellFormed = true) → offset = before.length →
    pack = before ++ (bodies.flatMap frame ++ after) →
    (∀ row ∈ rowsFrom offset bodies, ∃ b ∈ bodies, Describes pack row b) ∧
      (∀ b ∈ bodies, ∃ row ∈ rowsFrom offset bodies, Describes pack row b)
  | [], _, _, _, _, _, _, _ => by simp [rowsFrom]
  | first :: others, before, after, pack, offset, wf, start, shape => by
    have firstWf := wf first List.mem_cons_self
    have width := frame_length firstWf
    have here :
        Describes pack ⟨first.kind, first.id, first.codec, offset, first.stored.length⟩ first := by
      refine ⟨rfl, rfl, rfl, rfl, ?_⟩
      simp only [range, span]
      rw [shape, start, List.flatMap_cons, List.append_assoc, List.drop_left' rfl, ← width,
        List.take_left' rfl]
    have tail := rowsFrom_describes others (before ++ frame first) after pack
      (offset + 38 + first.stored.length) (fun b mem => wf b (List.mem_cons_of_mem _ mem))
      (by rw [List.length_append, width, start]; omega)
      (by rw [shape, List.flatMap_cons, List.append_assoc, List.append_assoc])
    constructor
    · intro row mem
      simp only [rowsFrom, List.mem_cons] at mem
      rcases mem with rfl | mem
      · exact ⟨first, List.mem_cons_self, here⟩
      · obtain ⟨b, inOthers, describes⟩ := tail.1 row mem
        exact ⟨b, List.mem_cons_of_mem _ inOthers, describes⟩
    · intro b mem
      rcases List.mem_cons.mp mem with rfl | mem
      · exact ⟨_, List.mem_cons_self, here⟩
      · obtain ⟨row, inRows, describes⟩ := tail.2 b mem
        exact ⟨row, List.mem_cons_of_mem _ inRows, describes⟩

/-- The rows of a scanned pack's index describe its bodies, one for one. -/
theorem index_describes (hash : Hash) {pack : Bytes} {bodies : List Body}
    (scanned : scan pack = some bodies) :
    (∀ row ∈ (indexFor hash pack bodies).rows, ∃ b ∈ bodies, Describes pack row b) ∧
      (∀ b ∈ bodies, ∃ row ∈ (indexFor hash pack bodies).rows, Describes pack row b) :=
  rowsFrom_describes bodies (header (flagOf bodies)) [] pack 8
    (fun _ mem => body_wellFormed scanned mem) (header_length _).symm
    (by rw [List.append_nil]; exact (build_of_scan scanned).symm)

/-- The rows of a scanned pack's index are in strictly ascending order. -/
theorem index_sorted (hash : Hash) {pack : Bytes} {bodies : List Body}
    (scanned : scan pack = some bodies) :
    ((indexFor hash pack bodies).rows.map Row.rank).Pairwise (· < ·) := by
  have wf := wellFormed_of_scan scanned
  simp only [wellFormed, Bool.and_eq_true, decide_eq_true_eq] at wf
  simpa only [indexFor, rowsFrom_rank] using wf.1.2

/-- Every body of a pack is found in the pack's index, and the range found is
exactly that body's frame: a lookup and one ranged read return the body. -/
theorem lookup_finds (hash : Hash) {pack : Bytes} {bodies : List Body}
    (scanned : scan pack = some bodies) {b : Body} (mem : b ∈ bodies) :
    ∃ offset,
      lookup (indexFor hash pack bodies) b.kind b.id = some (offset, b.stored.length, b.codec) ∧
      extract pack offset b.stored.length = some b := by
  obtain ⟨row, inRows, kind, id, codec, length, fetched⟩ := (index_describes hash scanned).2 b mem
  obtain ⟨i, at_⟩ := List.getElem?_of_mem inRows
  have found := search_complete (ascending_getElem (index_sorted hash scanned))
    ((indexFor hash pack bodies).rows.length + 1) 0 (indexFor hash pack bodies).rows.length i at_
    (Nat.zero_le _) (List.getElem?_eq_some_iff.mp at_).1 (Nat.le_refl _) (by omega)
  rw [kind, id] at found
  refine ⟨row.offset, ?_, ?_⟩
  · simp only [lookup, found, Option.map_some, length, codec]
  · rw [← length, extract, fetched]
    exact extractFrame_frame (body_wellFormed scanned mem)

/-- Whatever a lookup in a pack's index finds is a body of that pack with the
kind and identifier asked for, and the range found is exactly its frame. An
index never points a reader at bytes that are not the listed body. -/
theorem lookup_only (hash : Hash) {pack : Bytes} {bodies : List Body}
    (scanned : scan pack = some bodies) {kind : Kind} {id : Digest} {offset length : Nat}
    {codec : Codec}
    (found : lookup (indexFor hash pack bodies) kind id = some (offset, length, codec)) :
    ∃ b ∈ bodies, b.kind = kind ∧ b.id = id ∧ b.codec = codec ∧ b.stored.length = length ∧
      extract pack offset length = some b := by
  unfold lookup at found
  cases searched : search (indexFor hash pack bodies).rows kind id
      ((indexFor hash pack bodies).rows.length + 1) 0 (indexFor hash pack bodies).rows.length with
  | none => simp [searched] at found
  | some row =>
    simp only [searched, Option.map_some, Option.some.injEq, Prod.mk.injEq] at found
    obtain ⟨rfl, rfl, rfl⟩ := found
    obtain ⟨inRows, rowKind, rowId⟩ := search_sound _ _ _ searched
    obtain ⟨b, mem, sameKind, sameId, sameCodec, sameLength, fetched⟩ :=
      (index_describes hash scanned).1 row inRows
    refine ⟨b, mem, sameKind ▸ rowKind, sameId ▸ rowId, sameCodec.symm, sameLength.symm, ?_⟩
    rw [extract, fetched]
    exact extractFrame_frame (body_wellFormed scanned mem)

/-- The index of a scanned pack is well-formed, given that the hash writes
32-byte digests. -/
theorem indexFor_wellFormed {hash : Hash}
    (sized : ∀ kind bytes, (hash kind bytes).bytes.length = 32)
    {pack : Bytes} {bodies : List Body} (scanned : scan pack = some bodies) :
    (indexFor hash pack bodies).wellFormed = true := by
  have whole := wellFormed_of_scan scanned
  simp only [wellFormed, Bool.and_eq_true, decide_eq_true_eq] at whole
  have short : pack.length < limit := by
    rw [← build_of_scan scanned]
    exact whole.2
  have rows : ∀ row ∈ (indexFor hash pack bodies).rows, row.wellFormed = true := by
    intro row inRows
    obtain ⟨b, mem, kind, id, -, length, fetched⟩ := (index_describes hash scanned).1 row inRows
    have wf := body_wellFormed scanned mem
    have width := frame_length wf
    have taken := congrArg List.length fetched
    simp only [range, span, List.length_take, List.length_drop, width] at taken
    simp only [Body.wellFormed, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at wf
    simp only [Row.wellFormed, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq, kind, id, length]
    exact ⟨⟨wf.1, by omega⟩, wf.2⟩
  simp only [Index.wellFormed, Bool.and_eq_true, beq_iff_eq, List.all_eq_true, decide_eq_true_eq]
  exact ⟨⟨sized _ _, rows⟩, index_sorted hash scanned⟩

/-- A pack's index is read back from its bytes. -/
theorem decodeIndex_indexOf {hash : Hash}
    (sized : ∀ kind bytes, (hash kind bytes).bytes.length = 32)
    {pack : Bytes} {index : Index} (indexed : indexOf hash pack = some index) :
    decodeIndex (encodeIndex index) = some index := by
  unfold indexOf at indexed
  cases scanned : scan pack with
  | none => simp [scanned] at indexed
  | some bodies =>
    simp only [scanned, Option.map_some, Option.some.injEq] at indexed
    subst indexed
    exact (decodeIndex_eq_some_iff _ _).mpr ⟨indexFor_wellFormed sized scanned, rfl⟩

/-! ## Verification -/

/-- Why a gateway refuses an uploaded pack. -/
inductive Refusal where
  /-- The bytes are not a pack: a wrong header, an unknown kind or codec
  byte, a frame cut short, bytes after the last frame, no body at all, or
  2^32 bytes or more. -/
  | malformed
  /-- A body's kind does not belong under the header's flag. -/
  | mixed
  /-- The frames are not in strictly ascending `(kind, id)` order. -/
  | unordered
  /-- A body does not decode, or its decoded bytes do not hash to the
  identifier in its frame under the kind in its frame. -/
  | wrongBody
  /-- The pack's bytes do not hash to the identifier it was uploaded under. -/
  | wrongPackId
  /-- The uploaded index is not the index of the pack. -/
  | wrongIndex
  deriving DecidableEq, Repr

/-- Why `scan` refuses a pack, for the answer to the uploader: `mixed` when
the frames read and some kind is under the wrong flag, `unordered` when they
read and are out of order, `malformed` otherwise. It is consulted only after
`scan` has refused. -/
def scanRefusal (pack : Bytes) : Refusal :=
  match frames pack, readFlag pack with
  | some bodies, some flag =>
    if !bodies.all (fun b => decide (flagOfKind b.kind = flag)) then .mixed
    else if ¬(bodies.map Body.rank).Pairwise (· < ·) then .unordered
    else .malformed
  | _, _ => .malformed

/-- The check a gateway runs on an uploaded pack and index before either is
stored. `claimed` is the pack identifier of the upload's key. The checks run
in this order and the first that fails is the answer; a pack that passes all
of them becomes resolvable, with the bodies returned. -/
def verify (hash : Hash) (decompress : Bytes → Option Bytes) (claimed : Digest)
    (pack index : Bytes) : Except Refusal (List Body) :=
  match scan pack with
  | none => .error (scanRefusal pack)
  | some bodies =>
    if !bodies.all (Body.sound hash decompress) then .error .wrongBody
    else if hash .pack pack ≠ claimed then .error .wrongPackId
    else if index ≠ encodeIndex (indexFor hash pack bodies) then .error .wrongIndex
    else .ok bodies

/-- `verify` accepts exactly a pack that scans, whose every body is sound,
whose bytes hash to the claimed identifier, and whose uploaded index is the
encoding of its own index. -/
theorem verify_ok_iff {hash : Hash} {decompress : Bytes → Option Bytes} {claimed : Digest}
    {pack index : Bytes} {bodies : List Body} :
    verify hash decompress claimed pack index = .ok bodies ↔
      scan pack = some bodies ∧ (∀ b ∈ bodies, b.sound hash decompress = true) ∧
        hash .pack pack = claimed ∧ index = encodeIndex (indexFor hash pack bodies) := by
  unfold verify
  cases scanned : scan pack with
  | none => simp
  | some found =>
    dsimp only
    split
    · rename_i unsound
      constructor
      · intro h; cases h
      · rintro ⟨same, each, -, -⟩
        cases same
        simp [List.all_eq_true.mpr each] at unsound
    · split
      · rename_i misnamed
        constructor
        · intro h; cases h
        · rintro ⟨-, -, named, -⟩
          exact absurd named misnamed
      · split
        · rename_i misindexed
          constructor
          · intro h; cases h
          · rintro ⟨same, -, -, indexed⟩
            cases same
            exact absurd indexed misindexed
        · rename_i sound named indexed
          constructor
          · intro h
            cases h
            exact ⟨rfl, by simpa using sound, by simpa using named, by simpa using indexed⟩
          · rintro ⟨same, -⟩
            cases same
            rfl

/-- Every body of an accepted pack is what its frame says: it decodes, and
the decoded bytes hash to its identifier under its kind. -/
theorem verify_sound {hash : Hash} {decompress : Bytes → Option Bytes} {claimed : Digest}
    {pack index : Bytes} {bodies : List Body}
    (accepted : verify hash decompress claimed pack index = .ok bodies) {b : Body}
    (mem : b ∈ bodies) : ∃ bytes, b.content decompress = some bytes ∧ hash b.kind bytes = b.id := by
  have sound := (verify_ok_iff.mp accepted).2.1 b mem
  unfold Body.sound at sound
  split at sound
  · rename_i bytes decoded
    exact ⟨bytes, decoded, of_decide_eq_true sound⟩
  · cases sound

/-- Under a collision-free hash, a body of an accepted pack that is listed
under an object's identifier is that object: its kind is the object's kind
and it decodes to the object's bytes. A verified pack never makes a wrong
object resolvable. -/
theorem verified_exact {hash : Hash} (free : CollisionFree hash)
    {decompress : Bytes → Option Bytes} {claimed : Digest} {pack index : Bytes}
    {bodies : List Body} (accepted : verify hash decompress claimed pack index = .ok bodies)
    {b : Body} (mem : b ∈ bodies) {kind : Kind} {object : Bytes} (named : hash kind object = b.id) :
    b.kind = kind ∧ b.content decompress = some object := by
  obtain ⟨bytes, decoded, hashed⟩ := verify_sound accepted mem
  obtain ⟨sameKind, sameBytes⟩ := free _ _ _ _ (hashed.trans named.symm)
  exact ⟨sameKind, by rw [decoded, sameBytes]⟩

/-- A reader that looks an object up in an accepted pack's index and fetches
the range found gets a body that decodes to exactly that object. -/
theorem verified_read {hash : Hash} (free : CollisionFree hash)
    {decompress : Bytes → Option Bytes} {claimed : Digest} {pack index : Bytes}
    {bodies : List Body} (accepted : verify hash decompress claimed pack index = .ok bodies)
    {kind : Kind} {object : Bytes} {offset length : Nat} {codec : Codec}
    (found : lookup (indexFor hash pack bodies) kind (hash kind object) =
      some (offset, length, codec)) :
    ∃ b, extract pack offset length = some b ∧ b.content decompress = some object := by
  obtain ⟨b, mem, -, id, -, -, fetched⟩ := lookup_only hash (verify_ok_iff.mp accepted).1 found
  exact ⟨b, fetched, (verified_exact free accepted mem id.symm).2⟩

/-! ## Sealing -/

/-- The stored size at which a writer closes a data pack: 32 MiB. -/
def sealAt : Nat := 33554432

/-- The stored bytes of the bodies in an open pack. Frame heads and the
header do not count. -/
def storedSize (bodies : List Body) : Nat :=
  (bodies.map fun b => b.stored.length).sum

/-- The seal rule. A writer adds bodies to an open data pack; as soon as this
holds it closes the pack (sorts the bodies, writes `build`, uploads the pack
and its index) and starts another. -/
def full (bodies : List Body) : Bool :=
  decide (sealAt ≤ storedSize bodies)

end Terrane.Format.Pack
