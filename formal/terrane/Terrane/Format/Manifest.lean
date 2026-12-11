import Terrane.Content
import Terrane.Format.Gear
import Terrane.Format.Layout
import Terrane.Format.Pack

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

The encoding holds every manifest whose numbers are below 2^64, whose chunk
count is at most `maxChunks` (381,300, fitting inside `Pack.maxDecompressed
.manifest` = 16 MiB), and whose identifiers are 32 bytes (`Representable`),
which includes the manifest of every file of at most `maxFileSize`
(`381300 * 262144` ≈ 93.1 GiB) bytes (`representable_of`). For those it is a
lawful codec (`lawful`), so every theorem of `Terrane.Content` holds for the
stored format. The ones an implementation leans on most are restated here
for the concrete store, with the side condition spelled as the file's size.

## What an implementer must do

* Write a manifest with `encode`. Read one with `decode`, which is a strict
  canonical decode followed by a shape check: an outer array of exactly two
  items, a uint, then an array of at most `maxChunks` (381,300) items each
  an array of exactly a 32-byte byte string and a uint. Refuse everything else.
* Store a file with `store` and read it with `read` or `readRange`. They are
  the abstract procedures of `Terrane.Content`; nothing is added here.

## Theorems

* `valid_iff`: a manifest is valid exactly when it is representable.
* `decode_encode`, `encode_of_decode`, `encode_injective`: the manifest
  round trip, in both directions.
* `decode_rejects_over_maxChunks`: any manifest listing `maxChunks + 1` chunks
  fails `decode`.
* `representable_of`: the manifest of every file of at most `maxFileSize`
  (`maxChunks * Gear.profile.min` ≈ 93.1 GiB) bytes is representable.
* `lawful`: the manifest encoding is a lawful codec for representable
  manifests.
* `read_store`: reading what was stored returns the bytes.
* `read_canonical`: a reference that reads is the one `store` gives the
  bytes read.
* `read_length`: bytes that were read are shorter than 2^64 bytes (and chunked
  files list at most `maxChunks` chunks).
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

/-- Maximum number of chunks a single manifest may list so its canonical CBOR
encoding (`≤ 15 + 44 * maxChunks = 16,777,215` bytes) always fits inside
`Pack.maxDecompressed .manifest` (16 MiB = `16,777,216` bytes). -/
def maxChunks : Nat := 381300

/-- Maximum file size (`maxChunks * Gear.profile.min ≈ 99.96 GB`) guaranteed to
chunk into at most `maxChunks` chunks under the production chunker profile. -/
def maxFileSize : Nat := maxChunks * Gear.profile.min

/-- The manifest layout: `[size, [[chunkId, length], ...]]`, enforcing
`chunks.length ≤ maxChunks` so every representable manifest fits inside
`Pack.maxDecompressed .manifest`. -/
def layout : Layout Content.Manifest where
  toValue m := .array [.uint m.size, .array (m.chunks.map chunkValue)]
  fromValue
    | .array [.uint size, .array chunks] =>
      if chunks.length ≤ maxChunks then (traverse readChunk chunks).map (⟨size, ·⟩) else none
    | _ => none

/-- The bytes of a manifest. -/
def encode (m : Content.Manifest) : Bytes := layout.encode m

/-- The manifest some bytes hold, or `none` if they are not exactly one. -/
def decode (bytes : Bytes) : Option Content.Manifest := layout.decode bytes

/-- The manifest encoding as the codec `Terrane.Content` takes. -/
def codec : Content.Codec := ⟨encode, decode⟩

/-- A manifest that can be stored: the size and every chunk length are below
2^64, the chunk count is at most `maxChunks` (381,300), and every chunk
identifier is 32 bytes. -/
def Representable (m : Content.Manifest) : Prop :=
  m.size < Cbor.limit ∧ m.chunks.length ≤ maxChunks ∧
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
  · split at h
    · simp only [Option.map_eq_some_iff] at h
      obtain ⟨chunks, read, rfl⟩ := h
      simp [layout, traverse_inv chunkValue_of_readChunk read]
    · cases h
  · cases h

/-- A manifest is valid exactly when it is representable. -/
theorem valid_iff (m : Content.Manifest) : layout.Valid m ↔ Representable m := by
  have back : (if m.chunks.length ≤ maxChunks then
        (traverse readChunk (m.chunks.map chunkValue)).map (Content.Manifest.mk m.size)
      else none) = some m ↔
      m.chunks.length ≤ maxChunks ∧ traverse readChunk (m.chunks.map chunkValue) = some m.chunks := by
    cases m with
    | mk size chunks =>
      by_cases hLen : chunks.length ≤ maxChunks
      · simp [hLen]
      · simp [hLen]
  simp only [Layout.Valid, layout, List.length_map, back, traverse_self_iff, readChunk_chunkValue_iff,
    Cbor.Value.wellFormed, Cbor.wellFormedItems, Cbor.wellFormedItems_iff,
    List.mem_map, Bool.and_eq_true, decide_eq_true_eq, Representable]
  have chunkWellFormed : ∀ c : Digest × Nat, c.1.bytes.length = 32 →
      ((chunkValue c).wellFormed = true ↔ c.2 < Cbor.limit) := by
    intro c whole
    have two := lt_limit (n := 2) (by omega)
    have digest := lt_limit (n := 32) (by omega)
    simp only [chunkValue, digestValue, Cbor.Value.wellFormed, Cbor.wellFormedItems, whole,
      List.length_cons, List.length_nil, Bool.and_true, Bool.and_eq_true, decide_eq_true_eq]
    simp only [Cbor.depthItems, Cbor.Value.depth, Cbor.maxCborDepth]
    omega
  constructor
  · rintro ⟨⟨⟨_, _⟩, size, ⟨⟨_, _⟩, each⟩, _⟩, count, whole⟩
    exact ⟨size, count, fun c member =>
      ⟨whole c member, (chunkWellFormed c (whole c member)).mp (each _ ⟨c, member, rfl⟩)⟩⟩
  · rintro ⟨size, count, each⟩
    have countLim : m.chunks.length < Cbor.limit := by
      simp only [maxChunks, Cbor.limit] at count ⊢
      omega
    have hChunksDepth : Cbor.depthItems (m.chunks.map chunkValue) ≤ 2 :=
      Cbor.depthItems_map_le chunkValue m.chunks 2 fun c _ => by
        simp [chunkValue, digestValue, Cbor.Value.depth, Cbor.depthItems]
    have hOuterDepth : 1 + Cbor.depthItems [Cbor.Value.uint m.size, Cbor.Value.array (m.chunks.map chunkValue)] ≤
        Cbor.maxCborDepth := by
      simp only [Cbor.depthItems, Cbor.Value.depth, Cbor.maxCborDepth]
      omega
    refine ⟨⟨⟨lt_limit (by simp), hOuterDepth⟩, size, ⟨⟨countLim, by simp [Cbor.maxCborDepth]; omega⟩, ?_⟩, trivial⟩, count,
      fun c member => (each c member).1⟩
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

/-! ## Files of at most `maxFileSize` bytes -/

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

/-- Every non-empty file has `((chunk p bytes).length - 1) * p.min + 1 ≤ bytes.length`
because every non-final chunk strictly exceeds `p.min` bytes and the final chunk
is non-empty. -/
private theorem chunk_count_lower_bound (p : Profile) :
    ∀ bytes : Bytes, bytes ≠ [] → ((chunk p bytes).length - 1) * p.min + 1 ≤ bytes.length := by
  intro bytes
  induction bytes using chunk_induct p
  case final bytes h =>
    intro nonempty
    have pos : 0 < bytes.length := List.length_pos_iff.mpr nonempty
    simp [chunk_final h]
    omega
  case atEnd bytes h =>
    intro nonempty
    have pos : 0 < bytes.length := List.length_pos_iff.mpr nonempty
    simp [chunk_atEnd h]
    omega
  case cut bytes n h inside ih =>
    intro _
    have bounds := cutPoint_bounds h
    have restNonempty : bytes.drop n ≠ [] := by
      intro empty
      have : (bytes.drop n).length = 0 := by rw [empty]; rfl
      simp only [List.length_drop] at this
      omega
    have hIh := ih restNonempty
    have hRestLen : (bytes.drop n).length = bytes.length - n := List.length_drop
    have hNeNil : chunk p (bytes.drop n) ≠ [] := chunk_ne_nil p (bytes.drop n)
    have hPos : 1 ≤ (chunk p (bytes.drop n)).length := List.length_pos_iff.mpr hNeNil
    rw [chunk_cut h inside, List.length_cons]
    have hStep : ((chunk p (bytes.drop n)).length) * p.min =
        ((chunk p (bytes.drop n)).length - 1) * p.min + p.min := by
      cases hc : (chunk p (bytes.drop n)).length with
      | zero => omega
      | succ k => simp [Nat.succ_mul]
    simp only [Nat.add_sub_cancel]
    rw [hStep]
    omega

/-- Any file of at most `maxChunks * p.min` bytes chunks into at most
`maxChunks` chunks under any profile with `0 < p.min`. -/
theorem chunk_count_le_of_size (p : Profile) (_hPos : 0 < p.min) (bytes : Bytes)
    (small : bytes.length ≤ maxChunks * p.min) :
    (chunk p bytes).length ≤ maxChunks := by
  by_cases empty : bytes = []
  · subst empty
    simp [chunk_nil, maxChunks]
  · have hLow := chunk_count_lower_bound p bytes empty
    apply Classical.byContradiction
    intro hGt
    have hGe : maxChunks ≤ (chunk p bytes).length - 1 := by omega
    have hMul : maxChunks * p.min ≤ ((chunk p bytes).length - 1) * p.min :=
      Nat.mul_le_mul_right p.min hGe
    omega

/-- The manifest of a file of at most `maxChunks * p.min` bytes (and below 2^64
bytes) is representable, under any profile with `0 < p.min`. -/
theorem representable_of (p : Profile) (hPos : 0 < p.min) {bytes : Bytes}
    (small : bytes.length ≤ maxChunks * p.min) (fitsCbor : bytes.length < Cbor.limit) :
    Representable (Content.Manifest.of Ident.id (chunk p bytes)) := by
  have joined := chunk_flatten p bytes
  have count : (chunk p bytes).length ≤ maxChunks := chunk_count_le_of_size p hPos bytes small
  refine ⟨by simpa [Content.Manifest.of, joined] using fitsCbor,
    by simpa [Content.Manifest.of] using count, ?_⟩
  intro c member
  simp only [Content.Manifest.of, List.mem_map] at member
  obtain ⟨piece, inChunks, rfl⟩ := member
  have := length_le_flatten inChunks
  rw [joined] at this
  exact ⟨Ident.id_length .chunk piece, by simp only [Content.entry]; omega⟩

/-- Every representable manifest encodes within `Pack.maxDecompressed .manifest`
(16 MiB = `16,777,216` bytes). -/
theorem manifest_encode_le_maxDecompressed {m : Content.Manifest} (ok : Representable m) :
    (encode m).length ≤ Pack.maxDecompressed .manifest := by
  obtain ⟨_, hCount, hEach⟩ := ok
  have hChunkLen : ∀ v ∈ m.chunks.map chunkValue, (Cbor.encode v).length ≤ 44 := by
    intro v hv
    obtain ⟨c, hMem, rfl⟩ := List.mem_map.mp hv
    have hId : c.1.bytes.length = 32 := (hEach c hMem).1
    have hLenHead : (Cbor.head 0 c.2).length ≤ 9 := Cbor.head_length_le 0 c.2
    have hDigLen : (Cbor.encode (digestValue c.1)).length = 34 := by
      simp [digestValue, Cbor.encode, Cbor.head, Cbor.bigEndian, hId]
    simp only [chunkValue, Cbor.encode, Cbor.encodeItems, List.length_append, List.length_cons,
      List.length_nil, Nat.reduceAdd, hDigLen]
    have hArr : (Cbor.head 4 2).length = 1 := rfl
    omega
  have hItems := Cbor.encodeItems_length_le (m.chunks.map chunkValue) 44 hChunkLen
  have hSizeHead : (Cbor.head 0 m.size).length ≤ 9 := Cbor.head_length_le 0 m.size
  have hArrHead : (Cbor.head 4 (m.chunks.map chunkValue).length).length ≤ 5 :=
    Cbor.head_length_of_lt_u32 4 (m.chunks.map chunkValue).length
      (by simp only [List.length_map]; simp only [maxChunks] at hCount; omega)
  simp only [encode, Layout.encode, layout, Cbor.encode, Cbor.encodeItems, List.length_append,
    List.length_cons, List.length_nil, Nat.reduceAdd, List.length_map, Pack.maxDecompressed] at hItems hArrHead ⊢
  simp only [maxChunks] at hCount
  have hOuter : (Cbor.head 4 2).length = 1 := rfl
  omega

/-! ## Parameterized and concrete file store -/

/-- A file's stored form under an arbitrary `Hash`, the production chunker
profile, and the manifest encoding. -/
def storeWith (hash : Hash) (bytes : Bytes) : ContentRef × List Content.Object :=
  Content.store Gear.profile hash codec bytes

/-- Reads a file from a source of bodies under an arbitrary `Hash`, verifying
everything fetched. -/
def readWith (hash : Hash) (fetch : Content.Fetch) (ref : ContentRef) : Option Bytes :=
  Content.read Gear.profile hash codec fetch ref

/-- Reads `length` bytes of a file from `offset` under an arbitrary `Hash`,
fetching only the chunks that overlap the range. -/
def readRangeWith (hash : Hash) (fetch : Content.Fetch) (ref : ContentRef)
    (offset length : Nat) : Option Bytes :=
  Content.readRange Gear.profile hash codec fetch ref offset length

/-- A file's stored form in a real store: its reference and the objects that
must exist for it to be readable. This is `storeWith Ident.id`. -/
def store (bytes : Bytes) : ContentRef × List Content.Object :=
  storeWith Ident.id bytes

/-- Reads a file from a source of bodies, verifying everything fetched. -/
def read (fetch : Content.Fetch) (ref : ContentRef) : Option Bytes :=
  readWith Ident.id fetch ref

/-- Reads `length` bytes of a file from `offset`, fetching only the chunks
that overlap the range. -/
def readRange (fetch : Content.Fetch) (ref : ContentRef) (offset length : Nat) : Option Bytes :=
  readRangeWith Ident.id fetch ref offset length

/-- The manifest encoding is lawful for the manifests it can hold. Every
theorem of `Terrane.Content` therefore holds for the stored format, for
files whose manifests are representable. -/
theorem lawful : codec.Lawful Representable where
  decode_encode _ ok := decode_encode ok
  encode_decode _ _ h := (encode_of_decode h).1
  decode_fits _ _ h := (encode_of_decode h).2

/-- The side condition the `Content` theorems ask of a file: its manifest is
representable. It holds for every file of at most `maxFileSize` bytes. -/
theorem fits {bytes : Bytes} (small : bytes.length ≤ maxFileSize) :
    Gear.profile.min < bytes.length →
      Representable (Content.Manifest.of Ident.id (chunk Gear.profile bytes)) := by
  intro _
  have hMin : Gear.profile.min = 262144 := Gear.profile_sizes.1
  have hCbor : bytes.length < Cbor.limit := by
    simp only [maxFileSize, maxChunks, hMin, Cbor.limit] at small ⊢
    omega
  exact representable_of Gear.profile (by omega) small hCbor

/-- Every object emitted by `store bytes` (both chunks and manifest) for any
file of at most `maxFileSize` bytes fits within `Pack.maxDecompressed o.kind`. -/
theorem store_objects_fit_pack_limit {bytes : Bytes} (small : bytes.length ≤ maxFileSize) :
    ∀ o ∈ (store bytes).2, o.body.length ≤ Pack.maxDecompressed o.kind := by
  intro o ho
  simp only [store, storeWith, Content.store] at ho
  split at ho
  · next hInline =>
    simp only [List.mem_singleton] at ho
    subst ho
    have hMin : Gear.profile.min = 262144 := Gear.profile_sizes.1
    simp only [Content.Object.of, Pack.maxDecompressed]
    omega
  · next hLarge =>
    simp only [List.mem_cons, List.mem_map] at ho
    rcases ho with rfl | ⟨piece, hPiece, rfl⟩
    · exact manifest_encode_le_maxDecompressed (fits small (by omega))
    · have hMax : piece.length ≤ Gear.profile.max :=
        chunk_length_le_max Gear.profile_wellFormed bytes piece hPiece
      have hMaxVal : Gear.profile.max = 4194304 := Gear.profile_sizes.2.2
      simp only [Content.Object.of, Pack.maxDecompressed]
      omega

/-- Reading what was stored returns the bytes, from any source that holds
the objects `store` wrote. -/
theorem read_store {bytes : Bytes} (small : bytes.length ≤ maxFileSize) {fetch : Content.Fetch}
    (holds : ∀ o ∈ (store bytes).2, fetch o.id = some o.body) :
    read fetch (store bytes).1 = some bytes :=
  Content.read_store Gear.profile Gear.profile_wellFormed Ident.id lawful bytes holds (fits small)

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

/-- Reading what was stored under `hash` returns the bytes from any source that
holds the objects `storeWith hash` wrote. -/
theorem readWith_store {hash : Hash} {bytes : Bytes}
    (ok : Gear.profile.min < bytes.length →
      Representable (Content.Manifest.of hash (chunk Gear.profile bytes)))
    {fetch : Content.Fetch} (holds : ∀ o ∈ (storeWith hash bytes).2, fetch o.id = some o.body) :
    readWith hash fetch (storeWith hash bytes).1 = some bytes :=
  Content.read_store Gear.profile Gear.profile_wellFormed hash lawful bytes holds ok

/-- A reference that reads successfully under `hash` is the reference
`storeWith hash` gives the bytes read. -/
theorem readWith_canonical {hash : Hash} {fetch : Content.Fetch} {ref : ContentRef} {out : Bytes}
    (h : readWith hash fetch ref = some out) : (storeWith hash out).1 = ref :=
  Content.read_canonical lawful h

/-- Under any collision-free hash function `hash` (inhabited by
`Store.plain_collisionFree`), equal references imply equal files. -/
theorem storeWith_ref_injective {hash : Hash} (free : CollisionFree hash) {a b : Bytes}
    (okA : Gear.profile.min < a.length →
      Representable (Content.Manifest.of hash (chunk Gear.profile a)))
    (okB : Gear.profile.min < b.length →
      Representable (Content.Manifest.of hash (chunk Gear.profile b)))
    (same : (storeWith hash a).1 = (storeWith hash b).1) : a = b :=
  Content.store_ref_injective free lawful same okA okB

/-- Under any collision-free hash function `hash`, reading a stored reference
never returns wrong data: whatever the source answers for any identifier, the
read returns the stored bytes or nothing. -/
theorem readWith_sound {hash : Hash} (free : CollisionFree hash) {fetch : Content.Fetch}
    {bytes out : Bytes}
    (ok : Gear.profile.min < bytes.length →
      Representable (Content.Manifest.of hash (chunk Gear.profile bytes)))
    (h : readWith hash fetch (storeWith hash bytes).1 = some out) : out = bytes :=
  Content.read_sound free lawful h ok

/-- Any canonical CBOR manifest payload whose chunk array has more than
`maxChunks` entries fails `decode` (returns `none`). -/
theorem decode_rejects_over_maxChunks {bytes : Bytes} {size : Nat} {items : List Cbor.Value}
    (cbor : Cbor.decode bytes = some (.array [.uint size, .array items]))
    (over : maxChunks < items.length) :
    decode bytes = none := by
  have hNotLe : ¬ (items.length ≤ maxChunks) := by omega
  simp [decode, Layout.decode, cbor, layout, hNotLe]

/-- Encoding any well-formed manifest with more than `maxChunks` chunks fails
`decode` (returns `none`). -/
theorem decode_encode_rejects_over_maxChunks (size : Nat) (chunks : List (Digest × Nat))
    (wf : (layout.toValue ⟨size, chunks⟩).wellFormed = true)
    (over : maxChunks < chunks.length) :
    decode (encode ⟨size, chunks⟩) = none :=
  decode_rejects_over_maxChunks (Cbor.decode_encode (layout.toValue ⟨size, chunks⟩) wf)
    (by simp [over])

/-- Under any collision-free hash function `hash`, a ranged read of a stored
reference never returns wrong data: it returns the matching slice of the stored
bytes or nothing. -/
theorem readRangeWith_sound {hash : Hash} (free : CollisionFree hash) {fetch : Content.Fetch}
    {bytes out : Bytes} {offset length : Nat}
    (ok : Gear.profile.min < bytes.length →
      Representable (Content.Manifest.of hash (chunk Gear.profile bytes)))
    (h : readRangeWith hash fetch (storeWith hash bytes).1 offset length = some out) :
    out = slice offset length bytes :=
  Content.readRange_sound free lawful h ok

end Manifest

end Terrane.Format
