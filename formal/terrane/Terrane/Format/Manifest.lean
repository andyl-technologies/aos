import Terrane.Cbor
import Terrane.Content
import Terrane.Format.Gear

/-!
# Stored layouts, and the manifest

Every structured object in a store is one canonical value (`Terrane.Cbor`)
of a fixed shape. This module first says what a fixed shape is, once, for
all the format modules, and then gives the first of them: the manifest of a
chunked file. It ends with the concrete file store, which is
`Terrane.Content` with the real hash, the production chunker profile, and
the manifest encoding put in.

## Layouts

A `Layout` is a pair of functions between a type and canonical values:
`toValue` writes, `fromValue` reads and refuses every value of another
shape. Its bytes are `encode = Cbor.encode ∘ toValue`, and `decode` is
`Cbor.decode` followed by `fromValue`. An object is `Valid` when it can be
written and is read back as itself; the objects that are not are the ones
with a number or length of 2^64 or more, or an identifier that is not 32
bytes, which no implementation can hold. A layout is `Exact` when
`fromValue` accepts a value only if `toValue` of the result is that value.
For an exact layout, decoding accepts exactly the encodings of valid objects
(`Layout.decode_eq_some_iff`), so an object has one byte string, and its
identifier can be recomputed from what was read.

An identifier inside a value is a byte string of exactly 32 bytes
(`digestValue`, `readDigest`).

## The manifest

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

## What an implementer must do

* Write a manifest with `encode`. Read one with `decode`, which is a strict
  canonical decode followed by a shape check: an outer array of exactly two
  items, a uint, then an array whose items are each an array of exactly a
  32-byte byte string and a uint. Refuse everything else.
* Store a file with `store` and read it with `read` or `readRange`. They are
  the abstract procedures of `Terrane.Content`; nothing is added here.

## A limit of the abstract statement

`Content.Codec.Lawful` asks that every manifest, of any size, is read back
from its encoding. No encoding with 64-bit lengths does that, and this one
does not: a manifest whose size is 2^64 or more is not `Valid`. The theorems
of `Content` that take `Lawful` are therefore proved here again for this
codec, for files shorter than 2^64 bytes. The other `Content` theorems take
no such hypothesis and apply as they are.

## Theorems

* `Layout.decode_encode`, `Layout.encode_of_decode`,
  `Layout.decode_eq_some_iff`: decoding accepts exactly the encodings of
  valid objects.
* `Layout.encode_injective`: different valid objects have different bytes.
* `traverse_map`, `traverse_inv`, `traverse_unique`, `traverse_self_iff`:
  reading a list item by item.
* `readDigest_digestValue_iff`, `digestValue_of_readDigest`: an identifier
  is read back exactly when it is 32 bytes.
* `Manifest.valid_iff`: a manifest is valid exactly when its numbers are
  below 2^64 and its identifiers are 32 bytes.
* `Manifest.decode_encode`, `Manifest.encode_of_decode`: the manifest round
  trip, in both directions.
* `Manifest.representable_of`: the manifest of every file shorter than 2^64
  bytes is valid.
* `Manifest.read_store`: reading what was stored returns the bytes.
* `Manifest.read_canonical`: a reference that reads is the one `store` gives
  the bytes read.
* `Manifest.store_ref_injective`: under collision-freedom, equal references
  mean equal files.
* `Manifest.read_sound`, `Manifest.readRange_sound`: under collision-freedom
  a read of a stored reference returns the stored bytes, or the matching
  slice of them, or nothing, whatever the source answers.
-/

namespace Terrane.Format

/-! ## Layouts -/

/-- The shape of one kind of stored object: how it is written as a canonical
value and how a value is read back. -/
structure Layout (α : Type) where
  /-- The value an object is written as. -/
  toValue : α → Cbor.Value
  /-- Reads an object, refusing a value of any other shape. -/
  fromValue : Cbor.Value → Option α

variable {α β γ : Type}

/-- The bytes of an object. -/
def Layout.encode (l : Layout α) (x : α) : Bytes :=
  Cbor.encode (l.toValue x)

/-- The object some bytes hold, or `none` if they are not one canonical value
of this shape. -/
def Layout.decode (l : Layout α) (bytes : Bytes) : Option α :=
  (Cbor.decode bytes).bind l.fromValue

/-- An object that can be stored: its value can be written, and is read back
as the object. -/
def Layout.Valid (l : Layout α) (x : α) : Prop :=
  (l.toValue x).wellFormed = true ∧ l.fromValue (l.toValue x) = some x

/-- A layout that reads only what it writes: a value that is accepted is the
value of the object returned. -/
def Layout.Exact (l : Layout α) : Prop :=
  ∀ v x, l.fromValue v = some x → l.toValue x = v

/-- A valid object is read back from its bytes. -/
theorem Layout.decode_encode (l : Layout α) {x : α} (valid : l.Valid x) :
    l.decode (l.encode x) = some x := by
  simp [Layout.decode, Layout.encode, Cbor.decode_encode _ valid.1, valid.2]

/-- Bytes that decode are the encoding of the object read, and that object
is valid. Re-encoding what was read never changes an identifier. -/
theorem Layout.encode_of_decode {l : Layout α} (exact : l.Exact) {bytes : Bytes} {x : α}
    (h : l.decode bytes = some x) : l.encode x = bytes ∧ l.Valid x := by
  simp only [Layout.decode, Option.bind_eq_some_iff] at h
  obtain ⟨v, decoded, read⟩ := h
  have back := exact v x read
  subst back
  exact ⟨Cbor.encode_of_decode decoded, Cbor.wellFormed_of_decode decoded, read⟩

/-- Decoding accepts exactly the encodings of valid objects. -/
theorem Layout.decode_eq_some_iff {l : Layout α} (exact : l.Exact) (bytes : Bytes) (x : α) :
    l.decode bytes = some x ↔ l.Valid x ∧ l.encode x = bytes := by
  constructor
  · intro h
    exact ⟨(Layout.encode_of_decode exact h).2, (Layout.encode_of_decode exact h).1⟩
  · rintro ⟨valid, rfl⟩
    exact l.decode_encode valid

/-- Different valid objects have different bytes. -/
theorem Layout.encode_injective (l : Layout α) {x y : α} (validX : l.Valid x) (validY : l.Valid y)
    (same : l.encode x = l.encode y) : x = y := by
  have read := l.decode_encode validX
  rw [same, l.decode_encode validY] at read
  exact (Option.some.inj read).symm

/-! ## Lists -/

/-- Reads every item of a list with `f`, in order. One refusal refuses the
list. -/
def traverse (f : α → Option β) : List α → Option (List β)
  | [] => some []
  | a :: rest =>
    match f a, traverse f rest with
    | some b, some bs => some (b :: bs)
    | _, _ => none

/-- A list whose every item is read is read item by item. -/
theorem traverse_map {f : α → Option β} {g : γ → α} {h : γ → β} : ∀ {xs : List γ},
    (∀ x ∈ xs, f (g x) = some (h x)) → traverse f (xs.map g) = some (xs.map h) := by
  intro xs
  induction xs with
  | nil => intro _; rfl
  | cons x rest ih =>
    intro each
    simp [traverse, each x List.mem_cons_self,
      ih fun y member => each y (List.mem_cons_of_mem x member)]

/-- If `f` reads only what `g` writes, so does reading a list. -/
theorem traverse_inv {f : α → Option β} {g : β → α} (inv : ∀ a b, f a = some b → g b = a) :
    ∀ {as : List α} {bs : List β}, traverse f as = some bs → bs.map g = as := by
  intro as
  induction as with
  | nil => intro bs h; cases h; rfl
  | cons a rest ih =>
    intro bs h
    unfold traverse at h
    split at h
    · next b tail first later =>
      cases h
      simp [inv a b first, ih later]
    · cases h

/-- A read of a written list returns what each item is read as. -/
theorem traverse_unique {f : α → Option β} {g : γ → α} {h : γ → β} : ∀ {xs : List γ} {ys : List β},
    traverse f (xs.map g) = some ys → (∀ x ∈ xs, ∀ y, f (g x) = some y → y = h x) →
    ys = xs.map h := by
  intro xs
  induction xs with
  | nil => intro ys read _; cases read; rfl
  | cons x rest ih =>
    intro ys read each
    simp only [List.map_cons] at read
    unfold traverse at read
    split at read
    · next b tail first later =>
      cases read
      simp [each x List.mem_cons_self b first,
        ih later fun y member => each y (List.mem_cons_of_mem x member)]
    · cases read

/-- A written list is read back as itself exactly when each item is. -/
theorem traverse_self_iff {f : α → Option β} {g : β → α} {xs : List β} :
    traverse f (xs.map g) = some xs ↔ ∀ x ∈ xs, f (g x) = some x := by
  constructor
  · induction xs with
    | nil => intro _ x member; cases member
    | cons x rest ih =>
      intro read
      simp only [List.map_cons] at read
      unfold traverse at read
      split at read
      · next b tail first later =>
        simp only [Option.some.injEq, List.cons.injEq] at read
        obtain ⟨rfl, rfl⟩ := read
        intro y member
        rcases List.mem_cons.mp member with rfl | inRest
        · exact first
        · exact ih later y inRest
      · cases read
  · intro each
    simpa using traverse_map (h := id) each

/-! ## Identifiers inside values -/

/-- An identifier as a value: its 32 bytes as a byte string. -/
def digestValue (digest : Digest) : Cbor.Value :=
  .bytes digest.bytes

/-- Reads an identifier: a byte string of exactly 32 bytes. -/
def readDigest : Cbor.Value → Option Digest
  | .bytes b => if b.length = 32 then some ⟨b⟩ else none
  | _ => none

/-- An identifier is read back exactly when it is 32 bytes. -/
theorem readDigest_digestValue_iff (digest : Digest) :
    readDigest (digestValue digest) = some digest ↔ digest.bytes.length = 32 := by
  simp [readDigest, digestValue]

/-- A value read as an identifier is that identifier's value. -/
theorem digestValue_of_readDigest {v : Cbor.Value} {digest : Digest}
    (h : readDigest v = some digest) : digestValue digest = v := by
  unfold readDigest at h
  split at h
  · split at h
    · cases h; rfl
    · cases h
  · cases h

/-- Every count a node or a small array holds is far below 2^64. -/
theorem lt_limit {n : Nat} (small : n ≤ 1024) : n < Cbor.limit := by
  simp only [Cbor.limit]
  omega

/-- A written identifier is well-formed when it is 32 bytes. -/
theorem digestValue_wellFormed {digest : Digest} (whole : digest.bytes.length = 32) :
    (digestValue digest).wellFormed = true := by
  simp [digestValue, Cbor.Value.wellFormed, whole, lt_limit]

namespace Manifest

open Chunker Content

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

/-- Reading what was stored returns the bytes, from any source that holds
the objects `store` wrote. -/
theorem read_store {bytes : Bytes} (small : bytes.length < Cbor.limit) {fetch : Content.Fetch}
    (holds : ∀ o ∈ (store bytes).2, fetch o.id = some o.body) :
    read fetch (store bytes).1 = some bytes := by
  let m := Content.Manifest.of Ident.id (chunk Gear.profile bytes)
  unfold store Content.store at holds
  unfold read store Content.store
  split
  · next short =>
    simp only [short, ↓reduceIte] at holds
    have held : fetch (Ident.id .chunk bytes) = some bytes := holds _ List.mem_cons_self
    simp [Content.read, fetchVerified_of held, short]
  · next long =>
    simp only [long, ↓reduceIte] at holds
    have manifestHeld : fetch (Ident.id .manifest (codec.encode m)) = some (codec.encode m) :=
      holds _ List.mem_cons_self
    have chunksHeld : ∀ c ∈ chunk Gear.profile bytes, fetch (Ident.id .chunk c) = some c :=
      fun c member => holds _ (List.mem_cons_of_mem _ (List.mem_map_of_mem member))
    have wellFormed : m.wellFormed Gear.profile Ident.id (chunk Gear.profile bytes) = true :=
      (wellFormed_iff Gear.profile Ident.id _ _).mpr
        ⟨rfl, by rw [chunk_flatten]; omega, by rw [chunk_flatten]⟩
    have fetched : fetchChunks Ident.id fetch m.chunks = some (chunk Gear.profile bytes) :=
      fetchChunks_of chunksHeld
    have decoded : codec.decode (codec.encode m) = some m :=
      decode_encode (representable_of Gear.profile small)
    show Content.read Gear.profile Ident.id codec fetch
      (.chunked (Ident.id .manifest (codec.encode m))) = some bytes
    simp only [Content.read]
    rw [fetchVerified_of manifestHeld]
    simp only [Option.bind_some, decoded]
    rw [fetched]
    simp [wellFormed, chunk_flatten]

/-- A reference that reads successfully is the reference `store` gives the
bytes read, so no file has two references. -/
theorem read_canonical {fetch : Content.Fetch} {ref : ContentRef} {out : Bytes}
    (h : read fetch ref = some out) : (store out).1 = ref := by
  cases ref with
  | inline id =>
    have ⟨hashed, short⟩ := read_inline h
    simp [store, Content.store, short, hashed]
  | chunked id =>
    obtain ⟨body, hashed, decoded, long⟩ := read_chunked h
    have notShort : ¬out.length ≤ Gear.profile.min := by omega
    have encoded : codec.encode (Content.Manifest.of Ident.id (chunk Gear.profile out)) = body :=
      (encode_of_decode decoded).1
    simp [store, Content.store, notShort, encoded, hashed]

/-- Bytes that were read are shorter than 2^64 bytes. -/
theorem read_length {fetch : Content.Fetch} {ref : ContentRef} {out : Bytes}
    (h : read fetch ref = some out) : out.length < Cbor.limit := by
  cases ref with
  | inline id =>
    have short := (read_inline h).2
    have : Gear.profile.min = 262144 := rfl
    simp only [Cbor.limit]
    omega
  | chunked id =>
    obtain ⟨body, _, decoded, _⟩ := read_chunked h
    have size := (encode_of_decode decoded).2.1
    simpa [Content.Manifest.of, chunk_flatten] using size

/-- Under collision-freedom, files shorter than 2^64 bytes with equal
references are equal. -/
theorem store_ref_injective (free : CollisionFree Ident.id) {a b : Bytes}
    (smallA : a.length < Cbor.limit) (smallB : b.length < Cbor.limit)
    (same : (store a).1 = (store b).1) : a = b := by
  unfold store Content.store at same
  split at same <;> split at same
  · simp only [ContentRef.inline.injEq] at same
    exact (free _ _ _ _ same).2
  · cases same
  · cases same
  · simp only [ContentRef.chunked.injEq] at same
    have manifests := encode_injective (representable_of Gear.profile smallA)
      (representable_of Gear.profile smallB) (free _ _ _ _ same).2
    have entries : (chunk Gear.profile a).map (entry Ident.id) =
        (chunk Gear.profile b).map (entry Ident.id) := congrArg Content.Manifest.chunks manifests
    have chunks : chunk Gear.profile a = chunk Gear.profile b :=
      map_injective (fun x y h => (free _ _ _ _ (congrArg Prod.fst h)).2) entries
    rw [← chunk_flatten Gear.profile a, chunks, chunk_flatten]

/-- Reading a stored reference never returns wrong data: whatever the source
answers for any identifier, the read returns the stored bytes or nothing. -/
theorem read_sound (free : CollisionFree Ident.id) {fetch : Content.Fetch} {bytes out : Bytes}
    (small : bytes.length < Cbor.limit) (h : read fetch (store bytes).1 = some out) :
    out = bytes :=
  store_ref_injective free (read_length h) small (read_canonical h)

/-- A ranged read of a stored reference never returns wrong data: it returns
the matching slice of the stored bytes or nothing. -/
theorem readRange_sound (free : CollisionFree Ident.id) {fetch : Content.Fetch}
    {bytes out : Bytes} {offset length : Nat} (small : bytes.length < Cbor.limit)
    (h : readRange fetch (store bytes).1 offset length = some out) :
    out = slice offset length bytes := by
  unfold readRange store Content.store at h
  split at h
  · simp only [Content.readRange, Option.map_eq_some_iff] at h
    obtain ⟨whole, wholeRead, sliced⟩ := h
    rw [← sliced, (free _ _ _ _ (read_inline wholeRead).1).2]
  · simp only [Content.readRange, Option.bind_eq_some_iff] at h
    obtain ⟨body, verified, m, decoded, spanned⟩ := h
    have encoded := (free _ _ _ _ (fetchVerified_some verified).2).2
    have known : codec.decode body =
        some (Content.Manifest.of Ident.id (chunk Gear.profile bytes)) := by
      rw [encoded]
      exact decode_encode (representable_of Gear.profile small)
    rw [known] at decoded
    cases decoded
    split at spanned
    · have := readSpan_sound free spanned
      rwa [chunk_flatten] at this
    · cases spanned

end Manifest

end Terrane.Format
