import Terrane.Cbor
import Terrane.Ident
import Terrane.Store

/-!
# Packs

A pack is many object bodies stored as one object in the bucket. This module
fixes the bytes of a pack and how a writer closes one.
`Terrane.Format.PackIndex` fixes the pack's index, how a reader finds and
fetches one body, and the check a gateway runs before a pack becomes
resolvable.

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
* Frames are in strictly ascending order of the 33 bytes `kind, id`
  (`Body.sortKey`), compared as unsigned bytes from the first, as `memcmp`
  does. The model compares the big-endian numbers those bytes denote
  (`rankOf`); `rank_lt_iff` proves the two orders are the same. No
  `(kind, id)` appears twice.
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

## Codecs and decompression bomb protection

The stored bytes of a body are its bytes (`raw`) or one zstd frame of them
(`zstd`). A body's identifier is the hash of its decoded bytes, so the codec
is not part of identity (`store_id`): a writer chooses per body, and a reader
decodes by the frame's codec byte. zstd is a parameter here: `compress` and
`decompress`, with `decompress (compress b) = some b` as the one hypothesis.
Two writers that compress differently produce different packs with different
identifiers holding the same objects; that is allowed.

To stop decompression bombs and parser smuggling, every body MUST obey
per-kind decoded size limits (`maxDecompressed`, enforced by `Body.sound`
and `Pack.verify`):

* `chunk`: at most 4 MiB (`4 * 1024 * 1024`)
* `manifest`: at most 16 MiB (`16 * 1024 * 1024`)
* `node`: at most 16 MiB (`16 * 1024 * 1024`)
* `commit`: at most 1 MiB (`1024 * 1024`)
* `pack`, `token`: 0 (never storable inside a pack)

In addition, every concrete RFC 8878 zstd `decompress` implementation MUST
enforce all of the following framing restrictions and return `none` on any
violation:

* Exactly one standard RFC 8878 zstd frame — no concatenated frames and no
  trailing bytes after the frame ends.
* No skippable frames.
* No dictionary ID (`Dictionary_ID_Flag = 0`).
* `WindowLog ≤ maxZstdWindowLog` (`23`, i.e., at most an 8 MiB decoding
  window).
* Streaming / bounded decompression that aborts as soon as output exceeds
  `maxDecompressed body.kind`, before unbounded memory is allocated.

## Closing a pack

A writer adds bodies to an open data pack and closes it as soon as its stored
bytes reach 32 MiB (`full`). It closes a metadata pack when the publication
that fills it has no more objects. `close` is what closing does: put the
bodies in order, keep one copy of a body added twice, refuse two different
bodies with one `(kind, id)` (the same object stored under two codecs, or a
forged body), and write `build`. The result depends on the set of bodies
and not on the order they were added (`close_congr`), so two writers holding
the same bodies produce the same bytes and the same pack identifier.

## Theorems

* `frame?_frame`: a frame is read back, whatever follows it.
* `scan_eq_some_iff`: `scan` accepts exactly `build` of a well-formed list.
* `scan_build`, `build_of_scan`: the two directions.
* `same_bodies_same_pack`: packs with the same bodies and codecs are the same
  bytes and have the same identifier, so uploading one twice is idempotent.
* `scan_never_mixed`: a pack holds chunks only or no chunk at all.
* `store_content`, `store_sound`, `store_id`: a stored body decodes to what
  was stored under either codec, and its identifier ignores the codec.
* `fromBigEndian_lt_iff`, `rank_lt_iff`: the pack order is bytewise
  lexicographic order of the 33-byte key.
* `arrange_some`, `arrange_none`: `arrange` returns the bodies in strictly
  ascending order with the same members, and fails only on two different
  bodies with one `(kind, id)`.
* `arrange_congr`, `close_congr`: neither depends on the input order.
* `close_eq_some_iff`, `scan_close`: a closed pack scans to the arranged
  bodies.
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

/-- The length of a pack's header in bytes: 7-byte magic plus 1-byte flag. -/
def packHeaderSize : Nat := 8

/-- The length of a frame's fixed header in bytes: 1-byte kind, 32-byte
identifier, 1-byte codec, and 4-byte little-endian stored length. -/
def frameHeaderSize : Nat := 38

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

/-- Maximum decoded (decompressed) byte length permitted for a body of each
kind. Enforced by `Body.sound` and `Pack.verify` to bound memory use and
stop decompression bombs. Non-storable kinds (`pack`, `token`) have limit 0. -/
def maxDecompressed : Kind → Nat
  | .chunk => 4 * 1024 * 1024
  | .manifest => 16 * 1024 * 1024
  | .node => 16 * 1024 * 1024
  | .commit => 1024 * 1024
  | .pack => 0
  | .token => 0

/-- Maximum compressed/stored byte length permitted on the wire for a frame of
`(codec, kind)`. Raw bodies may not exceed `maxDecompressed kind`; zstd bodies
allow up to 64 KiB of frame/block header overhead on incompressible payloads
while blocking multi-MB/4 GiB zstd padding bombs (`Raw_Block` / skippable
padding). -/
def maxStored (codec : Codec) (kind : Kind) : Nat :=
  match codec with
  | .raw => maxDecompressed kind
  | .zstd => maxDecompressed kind + 65536

/-- Every per-(codec, kind) stored length bound sits strictly below the 2^32
frame-length wire limit. -/
theorem maxStored_lt_limit (codec : Codec) (kind : Kind) : maxStored codec kind < limit := by
  cases codec <;> cases kind <;> decide

/-- Maximum RFC 8878 zstd `WindowLog` permitted during decompression: 23
(8 MiB maximum decoding window). Concrete `decompress` implementations MUST
also require a single standard RFC 8878 frame, no trailing bytes, no
skippable frames, and no dictionary ID. -/
def maxZstdWindowLog : Nat := 23

/-- Whether a body can be framed: a storable kind, a 32-byte identifier, and
stored length within `maxStored b.codec b.kind` (which also implies `< limit`). -/
def Body.wellFormed (b : Body) : Bool :=
  storable b.kind && b.id.bytes.length == 32 && decide (b.stored.length ≤ maxStored b.codec b.kind)

/-- The frame of a body: 38 bytes of kind, identifier, codec, and length,
then the stored bytes. -/
def frame (b : Body) : Bytes :=
  kindByte b.kind :: (b.id.bytes ++ b.codec.byte :: (le32 b.stored.length ++ b.stored))

/-- Reads one frame and returns its body with the bytes after it, rejecting
frames whose declared stored length exceeds `maxStored codec kind` or the
available input bytes. -/
def frame? : Bytes → Option (Body × Bytes)
  | [] => none
  | k :: bytes =>
    match kindOfByte k, take? 32 bytes with
    | some kind, some (id, c :: bytes) =>
      match Codec.ofByte c, take? 4 bytes with
      | some codec, some (size, bytes) =>
        if fromLe size ≤ maxStored codec kind && fromLe size ≤ bytes.length then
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
  obtain ⟨⟨kindOk, idLength⟩, storedSmall⟩ := wf
  have small : stored.length < limit := Nat.lt_of_le_of_lt storedSmall (maxStored_lt_limit codec kind)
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
    storedSmall, fits, decide_true, Bool.and_self, ↓reduceIte, List.take_left' rfl,
    List.drop_left' rfl]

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

/-- Whether a body is what its frame says: its kind is storable in a pack, its
stored length is within `maxStored b.codec b.kind`, it decodes, its decoded
length does not exceed `maxDecompressed b.kind`, and the decoded bytes hash to
its identifier under its kind. -/
def Body.sound (hash : Hash) (decompress : Bytes → Option Bytes) (b : Body) : Bool :=
  storable b.kind &&
    decide (b.stored.length ≤ maxStored b.codec b.kind) &&
    match b.content decompress with
    | some bytes =>
      decide (bytes.length ≤ maxDecompressed b.kind) && decide (hash b.kind bytes = b.id)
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

/-- A stored body of a storable kind within its per-kind decoded and stored
size bounds passes the check every reader and the gateway apply. -/
theorem store_sound {compress : Bytes → Bytes} {decompress : Bytes → Option Bytes}
    (inverse : ∀ b, decompress (compress b) = some b) (hash : Hash) (codec : Codec) (kind : Kind)
    (bytes : Bytes) (hStorable : storable kind = true)
    (bounded : bytes.length ≤ maxDecompressed kind)
    (storedBounded : (codec = .zstd → (compress bytes).length ≤ maxStored .zstd kind)) :
    (Body.store hash compress codec kind bytes).sound hash decompress = true := by
  have decoded := store_content inverse hash codec kind bytes
  have hStored : (Body.store hash compress codec kind bytes).stored.length ≤ maxStored codec kind := by
    cases codec with
    | raw => simpa [Body.store, maxStored] using bounded
    | zstd => simpa [Body.store] using storedBounded rfl
  unfold Body.sound
  rw [decoded]
  have hStored' : (Body.store hash compress codec kind bytes).stored.length ≤
      maxStored (Body.store hash compress codec kind bytes).codec
        (Body.store hash compress codec kind bytes).kind := hStored
  rw [decide_eq_true hStored']
  simp [Body.store, hStorable, bounded]

/-- A sound body has a storable kind, stored length at most
`maxStored b.codec b.kind`, decodes to at most `maxDecompressed b.kind` bytes,
and hashes to its identifier. -/
theorem Body.sound_bounded {hash : Hash} {decompress : Bytes → Option Bytes} {b : Body}
    (ok : b.sound hash decompress = true) :
    storable b.kind = true ∧
      b.stored.length ≤ maxStored b.codec b.kind ∧
      ∃ bytes, b.content decompress = some bytes ∧
        bytes.length ≤ maxDecompressed b.kind ∧ hash b.kind bytes = b.id := by
  unfold Body.sound at ok
  simp only [Bool.and_eq_true, decide_eq_true_eq] at ok
  obtain ⟨⟨hStorable, hStored⟩, hDec⟩ := ok
  split at hDec
  · rename_i bytes decoded
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hDec
    exact ⟨hStorable, hStored, bytes, decoded, hDec.1, hDec.2⟩
  · cases hDec

/-- Any body whose stored length exceeds `maxStored b.codec b.kind` fails both
`Body.wellFormed` and `Body.sound` (blocking zstd padding bombs before
decompression). -/
theorem Body.stored_bomb_rejected (hash : Hash) (decompress : Bytes → Option Bytes) {b : Body}
    (oversized : maxStored b.codec b.kind < b.stored.length) :
    b.wellFormed = false ∧ b.sound hash decompress = false := by
  have notLe : ¬ b.stored.length ≤ maxStored b.codec b.kind := by omega
  exact ⟨by simp [Body.wellFormed, notLe], by simp [Body.sound, notLe]⟩

/-- Any body whose decoded length exceeds `maxDecompressed b.kind` fails
`Body.sound` (even if its hash matches). -/
theorem Body.sound_oversized_false {hash : Hash} {decompress : Bytes → Option Bytes} {b : Body}
    {bytes : Bytes} (decoded : b.content decompress = some bytes)
    (oversized : maxDecompressed b.kind < bytes.length) :
    b.sound hash decompress = false := by
  unfold Body.sound
  rw [decoded]
  have notLe : ¬ bytes.length ≤ maxDecompressed b.kind := by omega
  simp [notLe]

/-- The codec is not part of identity: both codecs store an object under the
same kind and identifier. -/
theorem store_id (hash : Hash) (compress : Bytes → Bytes) (first second : Codec) (kind : Kind)
    (bytes : Bytes) :
    (Body.store hash compress first kind bytes).id =
        (Body.store hash compress second kind bytes).id ∧
      (Body.store hash compress first kind bytes).kind =
        (Body.store hash compress second kind bytes).kind :=
  ⟨rfl, rfl⟩

/-! ## The order -/

/-- Two numbers written as a high part times `p` plus a low part below `p`
compare by their high parts first. -/
theorem lex_arith {x y low low' p : Nat} (small : low < p) (small' : low' < p) :
    x * p + low < y * p + low' ↔ x < y ∨ (x = y ∧ low < low') := by
  rcases Nat.lt_trichotomy x y with below | same | above
  · have step : (x + 1) * p ≤ y * p := Nat.mul_le_mul_right p below
    rw [Nat.succ_mul] at step
    constructor
    · exact fun _ => .inl below
    · intro _
      omega
  · subst same
    constructor
    · intro lt
      exact .inr ⟨rfl, by omega⟩
    · rintro (lt | ⟨-, lt⟩) <;> omega
  · have step : (y + 1) * p ≤ x * p := Nat.mul_le_mul_right p above
    rw [Nat.succ_mul] at step
    constructor
    · intro lt
      omega
    · rintro (lt | ⟨same, -⟩) <;> omega

/-- Byte strings of one length order as the big-endian numbers they denote:
comparing the numbers is comparing the bytes from the first, as `memcmp`
does. -/
theorem fromBigEndian_lt_iff : ∀ {a b : Bytes}, a.length = b.length →
    (Cbor.fromBigEndian a < Cbor.fromBigEndian b ↔ a < b)
  | [], [], _ => by
    simp only [Cbor.fromBigEndian, Nat.lt_irrefl, false_iff]
    exact List.lt_irrefl []
  | [], _ :: _, length => by simp at length
  | _ :: _, [], length => by simp at length
  | x :: a, y :: b, length => by
    have tails : a.length = b.length := by simpa using length
    have rest := fromBigEndian_lt_iff tails
    have small := Cbor.fromBigEndian_lt a
    have small' := Cbor.fromBigEndian_lt b
    rw [← tails] at small'
    simp only [Cbor.fromBigEndian, ← tails]
    rw [lex_arith small small', List.cons_lt_cons_iff, UInt8.lt_iff_toNat_lt, rest, UInt8.toNat_inj]

/-- The 33 bytes a pack and its index are ordered by: the kind byte, then
the identifier. -/
def Body.sortKey (b : Body) : Bytes :=
  kindByte b.kind :: b.id.bytes

/-- The pack order is bytewise lexicographic order of `(kind, id)`: an
implementation compares the 33 bytes with `memcmp`. -/
theorem rank_lt_iff {kind kind' : Kind} {id id' : Digest}
    (sized : id.bytes.length = id'.bytes.length) :
    rankOf kind id < rankOf kind' id' ↔ kindByte kind :: id.bytes < kindByte kind' :: id'.bytes :=
  fromBigEndian_lt_iff (by simp [sized])

/-- Two well-formed bodies are in pack order exactly when their 33-byte keys
are in bytewise order. -/
theorem Body.rank_lt_iff {a b : Body} (wa : a.wellFormed = true) (wb : b.wellFormed = true) :
    a.rank < b.rank ↔ a.sortKey < b.sortKey := by
  simp only [Body.wellFormed, Bool.and_eq_true, beq_iff_eq] at wa wb
  exact Pack.rank_lt_iff (wa.1.2.trans wb.1.2.symm)

/-! ## Closing a pack -/

/-- The stored size at which a writer closes a data pack: 32 MiB. -/
def sealAt : Nat := 33554432

/-- The stored bytes of the bodies in an open pack. Frame heads and the
header do not count. -/
def storedSize (bodies : List Body) : Nat :=
  (bodies.map fun b => b.stored.length).sum

/-- The seal rule. A writer adds bodies to an open data pack; as soon as this
holds it closes the pack (`close`), uploads the pack and its index, and
starts another. -/
def full (bodies : List Body) : Bool :=
  decide (sealAt ≤ storedSize bodies)

/-- Puts a body into a list that is in pack order. A body already there is
kept once. `none` when the list holds a different body with the same
`(kind, id)`. -/
def place (b : Body) : List Body → Option (List Body)
  | [] => some [b]
  | c :: rest =>
    if b.rank < c.rank then some (b :: c :: rest)
    else if b = c then some (c :: rest)
    else if c.rank < b.rank then (place b rest).map (c :: ·)
    else none

/-- The bodies in pack order, each once. `none` when two different bodies
have one `(kind, id)`. -/
def arrange : List Body → Option (List Body)
  | [] => some []
  | b :: rest => (arrange rest).bind (place b)

/-- Closes a pack: arranges the bodies and builds the pack. `none` when two
different bodies have one `(kind, id)`, or when the arranged bodies are not
a pack's content (none at all, data mixed with metadata, a body that cannot
be framed, 2^32 bytes or more). -/
def close (bodies : List Body) : Option Bytes :=
  ((arrange bodies).filter wellFormed).map build

/-- A list in strict pack order. -/
def Ascending (bodies : List Body) : Prop :=
  bodies.Pairwise fun a b => a.rank < b.rank

/-- Placing a body keeps the order and adds exactly that body. -/
theorem place_some : ∀ {b : Body} {bodies placed : List Body}, Ascending bodies →
    place b bodies = some placed → Ascending placed ∧ ∀ x, x ∈ placed ↔ x = b ∨ x ∈ bodies
  | b, [], placed, _, h => by
    simp only [place, Option.some.injEq] at h
    subst h
    simp [Ascending]
  | b, c :: rest, placed, sorted, h => by
    obtain ⟨first, others⟩ := List.pairwise_cons.mp sorted
    unfold place at h
    split at h
    · rename_i before
      cases h
      refine ⟨List.pairwise_cons.mpr ⟨?_, sorted⟩, fun x => by simp⟩
      intro x mem
      rcases List.mem_cons.mp mem with rfl | mem
      · exact before
      · exact Nat.lt_trans before (first x mem)
    · split at h
      · rename_i same
        cases h
        exact ⟨sorted, fun x => by simp [same]⟩
      · split at h
        · rename_i after
          cases inner : place b rest with
          | none => simp [inner] at h
          | some tail =>
            simp only [inner, Option.map_some, Option.some.injEq] at h
            subst h
            obtain ⟨tailSorted, members⟩ := place_some others inner
            refine ⟨List.pairwise_cons.mpr ⟨?_, tailSorted⟩, fun x => ?_⟩
            · intro x mem
              rcases (members x).mp mem with rfl | mem
              · exact after
              · exact first x mem
            · simp only [List.mem_cons, members]
              constructor
              · rintro (rfl | rfl | mem)
                · exact .inr (.inl rfl)
                · exact .inl rfl
                · exact .inr (.inr mem)
              · rintro (rfl | rfl | mem)
                · exact .inr (.inl rfl)
                · exact .inl rfl
                · exact .inr (.inr mem)
        · cases h

/-- Placing fails only against a different body with the same `(kind, id)`. -/
theorem place_none : ∀ {b : Body} {bodies : List Body}, place b bodies = none →
    ∃ c ∈ bodies, c ≠ b ∧ c.rank = b.rank
  | b, [], h => by simp [place] at h
  | b, c :: rest, h => by
    unfold place at h
    split at h
    · cases h
    · rename_i notBefore
      split at h
      · cases h
      · rename_i different
        split at h
        · cases inner : place b rest with
          | some tail => simp [inner] at h
          | none =>
            obtain ⟨d, mem, ne, rank⟩ := place_none inner
            exact ⟨d, List.mem_cons_of_mem _ mem, ne, rank⟩
        · rename_i notAfter
          exact ⟨c, List.mem_cons_self, fun same => different same.symm, by omega⟩

/-- `arrange` returns the same bodies in strict pack order, each once. -/
theorem arrange_some : ∀ {bodies sorted : List Body}, arrange bodies = some sorted →
    Ascending sorted ∧ ∀ x, x ∈ sorted ↔ x ∈ bodies
  | [], sorted, h => by
    simp only [arrange, Option.some.injEq] at h
    subst h
    simp [Ascending]
  | b :: rest, sorted, h => by
    simp only [arrange, Option.bind_eq_some_iff] at h
    obtain ⟨inner, arranged, placed⟩ := h
    obtain ⟨innerSorted, innerMembers⟩ := arrange_some arranged
    obtain ⟨order, members⟩ := place_some innerSorted placed
    exact ⟨order, fun x => by rw [members, innerMembers, List.mem_cons]⟩

/-- `arrange` fails only when two different bodies have one `(kind, id)`. -/
theorem arrange_none : ∀ {bodies : List Body}, arrange bodies = none →
    ∃ a ∈ bodies, ∃ c ∈ bodies, a ≠ c ∧ a.rank = c.rank
  | [], h => by simp [arrange] at h
  | b :: rest, h => by
    cases arranged : arrange rest with
    | none =>
      obtain ⟨a, memA, c, memC, ne, rank⟩ := arrange_none arranged
      exact ⟨a, List.mem_cons_of_mem _ memA, c, List.mem_cons_of_mem _ memC, ne, rank⟩
    | some inner =>
      simp only [arrange, arranged, Option.bind_some] at h
      obtain ⟨c, mem, ne, rank⟩ := place_none h
      exact ⟨c, List.mem_cons_of_mem _ (((arrange_some arranged).2 c).mp mem), b,
        List.mem_cons_self, ne, rank⟩

/-- In a strictly ascending list no two different bodies have one
`(kind, id)`. -/
theorem Ascending.distinct : ∀ {bodies : List Body}, Ascending bodies → ∀ {a c : Body},
    a ∈ bodies → c ∈ bodies → a.rank = c.rank → a = c
  | [], _, _, _, memA, _, _ => nomatch memA
  | first :: rest, sorted, a, c, memA, memC, rank => by
    obtain ⟨least, others⟩ := List.pairwise_cons.mp sorted
    rcases List.mem_cons.mp memA with headA | tailA <;>
      rcases List.mem_cons.mp memC with headC | tailC
    · rw [headA, headC]
    · have := least c tailC
      rw [headA] at rank
      omega
    · have := least a tailA
      rw [headC] at rank
      omega
    · exact Ascending.distinct others tailA tailC rank

/-- Two strictly ascending lists with the same members are the same list. -/
theorem Ascending.unique : ∀ {xs ys : List Body}, Ascending xs → Ascending ys →
    (∀ b, b ∈ xs ↔ b ∈ ys) → xs = ys
  | [], [], _, _, _ => rfl
  | [], y :: _, _, _, same => nomatch (same y).mpr List.mem_cons_self
  | x :: _, [], _, _, same => nomatch (same x).mp List.mem_cons_self
  | x :: xs, y :: ys, sortedX, sortedY, same => by
    obtain ⟨leastX, restX⟩ := List.pairwise_cons.mp sortedX
    obtain ⟨leastY, restY⟩ := List.pairwise_cons.mp sortedY
    have heads : x = y := by
      rcases List.mem_cons.mp ((same x).mp List.mem_cons_self) with eq | inY
      · exact eq
      · rcases List.mem_cons.mp ((same y).mpr List.mem_cons_self) with eq | inX
        · exact eq.symm
        · have := leastY x inY
          have := leastX y inX
          omega
    subst heads
    have tails : ∀ b, b ∈ xs ↔ b ∈ ys := by
      intro b
      constructor
      · intro mem
        rcases List.mem_cons.mp ((same b).mp (List.mem_cons_of_mem _ mem)) with rfl | inY
        · exact absurd (leastX _ mem) (Nat.lt_irrefl _)
        · exact inY
      · intro mem
        rcases List.mem_cons.mp ((same b).mpr (List.mem_cons_of_mem _ mem)) with rfl | inX
        · exact absurd (leastY _ mem) (Nat.lt_irrefl _)
        · exact inX
    rw [Ascending.unique restX restY tails]

/-- `arrange` depends on the set of bodies, not on their order or on how
often each was added. -/
theorem arrange_congr {xs ys : List Body} (same : ∀ b, b ∈ xs ↔ b ∈ ys) :
    arrange xs = arrange ys := by
  have conflict : ∀ {us vs sorted : List Body}, (∀ b, b ∈ us ↔ b ∈ vs) → arrange us = none →
      arrange vs = some sorted → False := by
    intro us vs sorted members failed arranged
    obtain ⟨a, memA, c, memC, ne, rank⟩ := arrange_none failed
    obtain ⟨order, sortedMembers⟩ := arrange_some arranged
    exact ne (order.distinct ((sortedMembers a).mpr ((members a).mp memA))
      ((sortedMembers c).mpr ((members c).mp memC)) rank)
  cases left : arrange xs with
  | none =>
    cases right : arrange ys with
    | none => rfl
    | some sorted => exact (conflict same left right).elim
  | some sortedX =>
    cases right : arrange ys with
    | none => exact (conflict (fun b => (same b).symm) right left).elim
    | some sortedY =>
      obtain ⟨orderX, membersX⟩ := arrange_some left
      obtain ⟨orderY, membersY⟩ := arrange_some right
      rw [orderX.unique orderY fun b => by rw [membersX, membersY, same]]

/-- Closing depends on the set of bodies alone. Two writers that hold the
same bodies, added in any order and any number of times, close the same
bytes, and so the same pack identifier. -/
theorem close_congr {xs ys : List Body} (same : ∀ b, b ∈ xs ↔ b ∈ ys) : close xs = close ys := by
  rw [close, close, arrange_congr same]

/-- `close` answers exactly the pack built from the arranged bodies, when
those are a pack's content. -/
theorem close_eq_some_iff (bodies : List Body) (pack : Bytes) :
    close bodies = some pack ↔
      ∃ sorted, arrange bodies = some sorted ∧ wellFormed sorted = true ∧ build sorted = pack := by
  unfold close
  cases arranged : arrange bodies with
  | none => simp
  | some sorted =>
    by_cases wf : wellFormed sorted = true
    · simp [Option.filter, wf]
    · simp [Option.filter, wf]

/-- A closed pack scans to the bodies that were added: each once, in strict
pack order. -/
theorem scan_close {bodies : List Body} {pack : Bytes} (closed : close bodies = some pack) :
    ∃ sorted, scan pack = some sorted ∧ Ascending sorted ∧ ∀ b, b ∈ sorted ↔ b ∈ bodies := by
  obtain ⟨sorted, arranged, wf, rfl⟩ := (close_eq_some_iff bodies pack).mp closed
  obtain ⟨order, members⟩ := arrange_some arranged
  exact ⟨sorted, scan_build wf, order, members⟩

end Terrane.Format.Pack
