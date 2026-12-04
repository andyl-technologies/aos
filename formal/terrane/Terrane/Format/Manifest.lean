import Terrane.Content
import Terrane.Format.Gear
import Terrane.Format.Layout

/-!
# The manifest, and the concrete file store

The manifest of a chunked file, as bytes, and then the concrete file store:
`Terrane.Content` with the real hash, the production chunker profile, and
the manifest encoding put in.

```text
manifest = [size, [[chunkId, length], ...]]
size     = uint          the file's size in bytes
chunkId  = bytes (32)    the chunk's identifier
length   = uint          the chunk's length in bytes
```

Nothing else is in a manifest, so a file's identifier is a function of its
bytes. The layout does not judge whether the lengths add up or the
boundaries are the chunker's; `Content.Manifest.wellFormed` does, when the
file is read.

The encoding holds every manifest whose numbers are below 2^64 and whose
identifiers are 32 bytes (`Representable`), which includes the manifest of
every file shorter than 2^64 bytes (`representable_of`). For those it is a
lawful codec (`lawful`), so every theorem of `Terrane.Content` holds for the
stored format. The ones an implementation leans on most are restated here
for the concrete store, with the side condition spelled as the file's size.

## What an implementer must do

* Write a manifest with `encode`. Read one with `decode`, which is a strict
  canonical decode followed by a shape check: an outer array of exactly two
  items, a uint, then an array whose items are each an array of exactly a
  32-byte byte string and a uint. Refuse everything else.
* Store a file with `store` and read it with `read` or `readRange`. They are
  the abstract procedures of `Terrane.Content`; nothing is added here.

## Theorems

* `valid_iff`: a manifest is valid exactly when it is representable.
* `decode_encode`, `encode_of_decode`, `encode_injective`: the manifest
  round trip, in both directions.
* `representable_of`: the manifest of every file shorter than 2^64 bytes is
  representable.
* `lawful`: the manifest encoding is a lawful codec for representable
  manifests.
* `read_store`: reading what was stored returns the bytes.
* `read_canonical`: a reference that reads is the one `store` gives the
  bytes read.
* `read_length`: bytes that were read are shorter than 2^64 bytes.
* `store_ref_injective`: under collision-freedom, equal references mean
  equal files.
* `read_sound`, `readRange_sound`: under collision-freedom a read of a
  stored reference returns the stored bytes, or the matching slice of them,
  or nothing, whatever the source answers.
-/

namespace Terrane.Format

namespace Manifest

open Chunker Content

variable {α : Type}

/-! ## The manifest layout -/

/-- One chunk of a manifest as a value: `[chunkId, length]`. -/
def chunkValue (c : Digest × Nat) : Cbor.Value :=
  .array [digestValue c.1, .uint c.2]

/-- Reads one chunk of a manifest. -/
def readChunk : Cbor.Value → Option (Digest × Nat)
  | .array [id, .uint length] => (readDigest id).map (·, length)
  | _ => none

/-- The manifest layout: `[size, [[chunkId, length], ...]]`. -/
def layout : Layout Content.Manifest where
  toValue m := .array [.uint m.size, .array (m.chunks.map chunkValue)]
  fromValue
    | .array [.uint size, .array chunks] => (traverse readChunk chunks).map (⟨size, ·⟩)
    | _ => none

/-- The bytes of a manifest. -/
def encode (m : Content.Manifest) : Bytes := layout.encode m

/-- The manifest some bytes hold, or `none` if they are not exactly one. -/
def decode (bytes : Bytes) : Option Content.Manifest := layout.decode bytes

/-- The manifest encoding as the codec `Terrane.Content` takes. -/
def codec : Content.Codec := ⟨encode, decode⟩

/-- A manifest that can be stored: the size, the number of chunks, and every
length are below 2^64, and every chunk identifier is 32 bytes. -/
def Representable (m : Content.Manifest) : Prop :=
  m.size < Cbor.limit ∧ m.chunks.length < Cbor.limit ∧
    ∀ c ∈ m.chunks, c.1.bytes.length = 32 ∧ c.2 < Cbor.limit

/-- A chunk is read back exactly when its identifier is 32 bytes. -/
theorem readChunk_chunkValue_iff (c : Digest × Nat) :
    readChunk (chunkValue c) = some c ↔ c.1.bytes.length = 32 := by
  simp [readChunk, chunkValue, readDigest, digestValue]

/-- A value read as a chunk is that chunk's value. -/
theorem chunkValue_of_readChunk (v : Cbor.Value) (c : Digest × Nat) (h : readChunk v = some c) :
    chunkValue c = v := by
  unfold readChunk at h
  split at h
  · simp only [Option.map_eq_some_iff] at h
    obtain ⟨digest, read, rfl⟩ := h
    simp [chunkValue, digestValue_of_readDigest read]
  · cases h

/-- The manifest layout reads only what it writes. -/
theorem exact : layout.Exact := by
  intro v m h
  simp only [layout] at h
  split at h
  · simp only [Option.map_eq_some_iff] at h
    obtain ⟨chunks, read, rfl⟩ := h
    simp [layout, traverse_inv chunkValue_of_readChunk read]
  · cases h

/-- A manifest is valid exactly when it is representable. -/
theorem valid_iff (m : Content.Manifest) : layout.Valid m ↔ Representable m := by
  have back : (traverse readChunk (m.chunks.map chunkValue)).map (Content.Manifest.mk m.size) = some m ↔
      traverse readChunk (m.chunks.map chunkValue) = some m.chunks := by
    cases m
    simp
  simp only [Layout.Valid, layout, back, traverse_self_iff, readChunk_chunkValue_iff,
    Cbor.Value.wellFormed, Cbor.wellFormedItems, Cbor.wellFormedItems_iff, List.length_map,
    List.mem_map, Bool.and_eq_true, decide_eq_true_eq, Representable]
  have chunkWellFormed : ∀ c : Digest × Nat, c.1.bytes.length = 32 →
      ((chunkValue c).wellFormed = true ↔ c.2 < Cbor.limit) := by
    intro c whole
    have two := lt_limit (n := 2) (by omega)
    have digest := lt_limit (n := 32) (by omega)
    simp only [chunkValue, digestValue, Cbor.Value.wellFormed, Cbor.wellFormedItems, whole,
      List.length_cons, List.length_nil, Bool.and_true, Bool.and_eq_true, decide_eq_true_eq]
    omega
  constructor
  · rintro ⟨⟨_, size, ⟨count, each⟩, _⟩, whole⟩
    exact ⟨size, count, fun c member =>
      ⟨whole c member, (chunkWellFormed c (whole c member)).mp (each _ ⟨c, member, rfl⟩)⟩⟩
  · rintro ⟨size, count, each⟩
    refine ⟨⟨lt_limit (by simp), size, ⟨count, ?_⟩, trivial⟩, fun c member => (each c member).1⟩
    rintro v ⟨c, member, rfl⟩
    exact (chunkWellFormed c (each c member).1).mpr (each c member).2

/-- A representable manifest is read back from its bytes. -/
theorem decode_encode {m : Content.Manifest} (ok : Representable m) :
    decode (encode m) = some m :=
  layout.decode_encode ((valid_iff m).mpr ok)

/-- Bytes that decode as a manifest are its encoding, and it is
representable. -/
theorem encode_of_decode {bytes : Bytes} {m : Content.Manifest} (h : decode bytes = some m) :
    encode m = bytes ∧ Representable m :=
  ⟨(Layout.encode_of_decode exact h).1, (valid_iff m).mp (Layout.encode_of_decode exact h).2⟩

/-- Different representable manifests have different bytes. -/
theorem encode_injective {a b : Content.Manifest} (okA : Representable a) (okB : Representable b)
    (same : encode a = encode b) : a = b :=
  layout.encode_injective ((valid_iff a).mpr okA) ((valid_iff b).mpr okB) same

/-! ## Files shorter than 2^64 bytes -/

/-- A list in a list of lists is no longer than their concatenation. -/
theorem length_le_flatten : ∀ {lists : List (List α)} {c : List α}, c ∈ lists →
    c.length ≤ lists.flatten.length := by
  intro lists
  induction lists with
  | nil => intro c member; cases member
  | cons first rest ih =>
    intro c member
    simp only [List.flatten_cons, List.length_append]
    rcases List.mem_cons.mp member with rfl | inRest
    · omega
    · have := ih inRest
      omega

/-- Nonempty lists are no more numerous than the items they hold. -/
theorem count_le_flatten : ∀ {lists : List (List α)}, (∀ c ∈ lists, c ≠ []) →
    lists.length ≤ lists.flatten.length := by
  intro lists
  induction lists with
  | nil => intro _; simp
  | cons first rest ih =>
    intro nonempty
    have positive : 0 < first.length := List.length_pos_iff.mpr (nonempty first List.mem_cons_self)
    have := ih fun c member => nonempty c (List.mem_cons_of_mem first member)
    simp only [List.flatten_cons, List.length_append, List.length_cons]
    omega

/-- The manifest of a file shorter than 2^64 bytes is representable, under
any profile. -/
theorem representable_of (p : Profile) {bytes : Bytes} (small : bytes.length < Cbor.limit) :
    Representable (Content.Manifest.of Ident.id (chunk p bytes)) := by
  have joined := chunk_flatten p bytes
  have count : (chunk p bytes).length < Cbor.limit := by
    by_cases empty : bytes = []
    · subst empty
      simp [chunk_nil, Cbor.limit]
    · have := count_le_flatten (chunk_nonempty p bytes empty)
      rw [joined] at this
      omega
  refine ⟨by simpa [Content.Manifest.of, joined] using small,
    by simpa [Content.Manifest.of] using count, ?_⟩
  intro c member
  simp only [Content.Manifest.of, List.mem_map] at member
  obtain ⟨piece, inChunks, rfl⟩ := member
  have := length_le_flatten inChunks
  rw [joined] at this
  exact ⟨Ident.id_length .chunk piece, by simp only [Content.entry]; omega⟩

/-! ## The concrete file store -/

/-- A file's stored form in a real store: its reference and the objects that
must exist for it to be readable. This is `Content.store` with the real
hash, the production chunker profile, and the manifest encoding. -/
def store (bytes : Bytes) : ContentRef × List Content.Object :=
  Content.store Gear.profile Ident.id codec bytes

/-- Reads a file from a source of bodies, verifying everything fetched. -/
def read (fetch : Content.Fetch) (ref : ContentRef) : Option Bytes :=
  Content.read Gear.profile Ident.id codec fetch ref

/-- Reads `length` bytes of a file from `offset`, fetching only the chunks
that overlap the range. -/
def readRange (fetch : Content.Fetch) (ref : ContentRef) (offset length : Nat) : Option Bytes :=
  Content.readRange Gear.profile Ident.id codec fetch ref offset length

/-- The manifest encoding is lawful for the manifests it can hold. Every
theorem of `Terrane.Content` therefore holds for the stored format, for
files whose manifests are representable. -/
theorem lawful : codec.Lawful Representable where
  decode_encode _ ok := decode_encode ok
  encode_decode _ _ h := (encode_of_decode h).1
  decode_fits _ _ h := (encode_of_decode h).2

/-- The side condition the `Content` theorems ask of a file: its manifest is
representable. It holds for every file shorter than 2^64 bytes. -/
theorem fits {bytes : Bytes} (small : bytes.length < Cbor.limit) :
    Gear.profile.min < bytes.length →
      Representable (Content.Manifest.of Ident.id (chunk Gear.profile bytes)) :=
  fun _ => representable_of Gear.profile small

/-- Reading what was stored returns the bytes, from any source that holds
the objects `store` wrote. -/
theorem read_store {bytes : Bytes} (small : bytes.length < Cbor.limit) {fetch : Content.Fetch}
    (holds : ∀ o ∈ (store bytes).2, fetch o.id = some o.body) :
    read fetch (store bytes).1 = some bytes :=
  Content.read_store Gear.profile Ident.id lawful bytes holds (fits small)

/-- A reference that reads successfully is the reference `store` gives the
bytes read, so no file has two references. -/
theorem read_canonical {fetch : Content.Fetch} {ref : ContentRef} {out : Bytes}
    (h : read fetch ref = some out) : (store out).1 = ref :=
  Content.read_canonical lawful h

/-- Bytes that were read are shorter than 2^64 bytes. -/
theorem read_length {fetch : Content.Fetch} {ref : ContentRef} {out : Bytes}
    (h : read fetch ref = some out) : out.length < Cbor.limit := by
  by_cases large : Gear.profile.min < out.length
  · have size := (Content.read_fits lawful h large).1
    simpa [Content.Manifest.of, chunk_flatten] using size
  · have : Gear.profile.min = 262144 := rfl
    simp only [Cbor.limit]
    omega

/-- Under collision-freedom, files shorter than 2^64 bytes with equal
references are equal. -/
theorem store_ref_injective (free : CollisionFree Ident.id) {a b : Bytes}
    (smallA : a.length < Cbor.limit) (smallB : b.length < Cbor.limit)
    (same : (store a).1 = (store b).1) : a = b :=
  Content.store_ref_injective free lawful same (fits smallA) (fits smallB)

/-- Reading a stored reference never returns wrong data: whatever the source
answers for any identifier, the read returns the stored bytes or nothing. -/
theorem read_sound (free : CollisionFree Ident.id) {fetch : Content.Fetch} {bytes out : Bytes}
    (small : bytes.length < Cbor.limit) (h : read fetch (store bytes).1 = some out) :
    out = bytes :=
  Content.read_sound free lawful h (fits small)

/-- A ranged read of a stored reference never returns wrong data: it returns
the matching slice of the stored bytes or nothing. -/
theorem readRange_sound (free : CollisionFree Ident.id) {fetch : Content.Fetch}
    {bytes out : Bytes} {offset length : Nat} (small : bytes.length < Cbor.limit)
    (h : readRange fetch (store bytes).1 offset length = some out) :
    out = slice offset length bytes :=
  Content.readRange_sound free lawful h (fits small)

end Manifest

end Terrane.Format
