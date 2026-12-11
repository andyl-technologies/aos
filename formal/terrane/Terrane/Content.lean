import Terrane.Chunker

/-!
# File content

How a file's bytes are stored and read back. A file no larger than the
chunker's `min` is one chunk, and its `ContentRef` is `inline` with that
chunk's id. A larger file is cut by the chunker; its `ContentRef` is
`chunked` with the id of a manifest that lists each chunk's id and length in
order. Nothing else goes into a manifest: no name, time, owner, or
compression choice. A file's reference is therefore a function of its bytes
alone, and two writers that never met give equal files equal references.

A file larger than `min` whose bytes run out before the first cut is a
manifest with one chunk. The inline case is decided by the size alone, so a
reader that knows a file's size knows which kind of reference to expect.

## What an implementer does

Writing (`store`): if the size is at most `min`, write the bytes as one chunk
object. Otherwise chunk the bytes, write each chunk, build `Manifest.of` the
chunks, encode it, and write it as a manifest object. The objects here are
identity bodies, the bytes an id is the hash of; how a body is compressed at
rest and packed is a storage matter.

Reading (`read`): fetch every object by id and check that it hashes to the id
asked for (`fetchVerified`), whichever store or cache answered. For an inline
reference, also check the size is at most `min`. For a manifest, decode it,
fetch each listed chunk, check its length against the manifest, and check the
manifest is well-formed (`Manifest.wellFormed`): the lengths sum to the size,
the size is above `min`, and the boundaries are the chunker's
(`Chunker.validChunking`). Any failure makes the read fail. A read never
returns bytes that differ from what the reference names.

Reading a range (`readRange`): check the manifest's shape, then fetch only
the chunks that overlap the range (`overlapping`) and slice them. The
boundaries of chunks that are not fetched cannot be checked, and need not be:
each fetched chunk is still verified against its id.

The manifest's byte encoding belongs to the encoding module. This module
takes it as a `Codec` and states what it needs of it as `Codec.Lawful`,
relative to the manifests the encoding can hold (`fits`). No encoding holds
every manifest: a real one writes sizes and lengths in 64 bits. A theorem
that needs a file's manifest to be read back therefore asks that the
manifest fits, and only when the file is large enough to have one. For the
stored format that condition is "the file is shorter than 2^64 bytes"
(`Format.Manifest.lawful`, `Format.Manifest.representable_of`). When `fits`
is left out it is "every manifest", and the conditions are then discharged
automatically.

## Theorems

* `wellFormed_iff`: a manifest is well-formed for some chunks exactly when
  it is the manifest `store` builds for their concatenation.
* `read_store`: reading what was stored returns the bytes.
* `read_inline`, `read_chunked`: what a successful read establishes.
* `read_refuses`: a manifest that is not well-formed is refused.
* `read_fits`: the manifest of a file that was read fits the encoding.
* `read_canonical`: a reference that reads successfully is the one `store`
  gives the bytes read. No file has two references.
* `store_ref_injective`: under `CollisionFree`, equal references mean equal
  bytes.
* `read_sound`: under `CollisionFree`, reading a stored reference from any
  source, honest or not, returns the stored bytes or nothing.
* `readRange_of_read`: a ranged read returns the matching slice of the whole
  read.
* `readRange_sound`: under `CollisionFree`, a ranged read of a stored
  reference returns the matching slice of the stored bytes or nothing.
* `readRange_local`: a ranged read depends on the source only at the manifest
  and the overlapping chunks.
* `overlapping_sublist`, `overlapping_whole`: the overlapping chunks are
  listed in manifest order, and a range covering the file overlaps every
  nonempty chunk.
-/

namespace Terrane.Content

open Chunker

/-! ## Manifests -/

/-- The chunk list of one file. -/
structure Manifest where
  /-- The file's size in bytes. -/
  size : Nat
  /-- Each chunk's id and length, in file order. -/
  chunks : List (Digest × Nat)
  deriving DecidableEq, Repr

/-- A chunk's manifest entry: its id and its length. -/
def entry (hash : Hash) (c : Bytes) : Digest × Nat :=
  (hash .chunk c, c.length)

/-- The manifest of a list of chunks. -/
def Manifest.of (hash : Hash) (chunks : List Bytes) : Manifest :=
  ⟨chunks.flatten.length, chunks.map (entry hash)⟩

/-- The part of well-formedness that the manifest alone decides (zero-fetch):
the chunk lengths sum to `m.size`, `p.min < m.size`, every chunk has positive
length `0 < len ≤ p.max`, and every non-final chunk has `p.min < len`. A ranged
read and `manifestOrChunkSize` check this much before fetching any chunk body. -/
def Manifest.shaped (p : Profile) (m : Manifest) : Bool :=
  (m.chunks.map (·.2)).sum == m.size && decide (p.min < m.size) &&
    m.chunks.all (fun e => decide (0 < e.2) && decide (e.2 ≤ p.max)) &&
    m.chunks.dropLast.all (fun e => decide (p.min < e.2))

/-- Whether `m` is the well-formed manifest of `chunks`: it has the right
shape, lists exactly these chunks' ids and lengths, and the chunks are cut
where the chunker cuts. -/
def Manifest.wellFormed (p : Profile) (hash : Hash) (m : Manifest) (chunks : List Bytes) : Bool :=
  m.shaped p && m.chunks == chunks.map (entry hash) && validChunking p chunks

/-- A manifest's byte encoding, supplied by the encoding module. -/
structure Codec where
  /-- The canonical bytes of a manifest. -/
  encode : Manifest → Bytes
  /-- Reads a manifest, refusing bytes the encoder would not produce. -/
  decode : Bytes → Option Manifest

/-- What this module needs of the encoding, relative to the manifests it can
hold (`fits`): a manifest that fits has exactly one encoding, and decoding
accepts the encodings of manifests that fit and nothing else. -/
structure Codec.Lawful (codec : Codec) (fits : Manifest → Prop := fun _ => True) : Prop where
  /-- An encoded manifest that fits decodes to itself. -/
  decode_encode : ∀ m, fits m → codec.decode (codec.encode m) = some m
  /-- Bytes that decode are the canonical encoding of what they decode to. -/
  encode_decode : ∀ bytes m, codec.decode bytes = some m → codec.encode m = bytes
  /-- Whatever decodes fits. -/
  decode_fits : ∀ bytes m, codec.decode bytes = some m → fits m

/-- The entries' lengths sum to the chunks' total length. -/
theorem sum_entry_lengths (hash : Hash) (chunks : List Bytes) :
    ((chunks.map (entry hash)).map (·.2)).sum = chunks.flatten.length := by
  induction chunks with
  | nil => rfl
  | cons c rest ih => simp [entry, ← ih]

private theorem dropLast_map {α β : Type} (f : α → β) :
    ∀ (xs : List α), (xs.map f).dropLast = xs.dropLast.map f
  | [] => rfl
  | [_] => rfl
  | a :: b :: rest => by simp [List.dropLast]

/-- A well-formed manifest for `chunks` is the canonical manifest built from
`chunks`, with `p.min < chunks.flatten.length` and `chunk p chunks.flatten = chunks`. -/
theorem wellFormed_mp {p : Profile} {hash : Hash} {m : Manifest} {chunks : List Bytes}
    (h : m.wellFormed p hash chunks = true) :
    m = Manifest.of hash chunks ∧ p.min < chunks.flatten.length ∧
      chunk p chunks.flatten = chunks := by
  simp only [Manifest.wellFormed, Manifest.shaped, Bool.and_eq_true, beq_iff_eq,
    decide_eq_true_eq, validChunking_iff] at h
  obtain ⟨⟨⟨⟨⟨sum, large⟩, _⟩, _⟩, listed⟩, canonical⟩ := h
  have size : m.size = chunks.flatten.length := by
    rw [← sum, listed, sum_entry_lengths]
  refine ⟨?_, size ▸ large, canonical⟩
  cases m
  simp_all [Manifest.of]

/-- Under a well-formed chunker profile `p.WellFormed`, a manifest is
well-formed for `chunks` exactly when `chunks` is the canonical chunking of a
file larger than `min` and the manifest is the one built from them. -/
theorem wellFormed_iff {p : Profile} (wf : p.WellFormed) (hash : Hash) (m : Manifest)
    (chunks : List Bytes) :
    m.wellFormed p hash chunks = true ↔
      m = Manifest.of hash chunks ∧ p.min < chunks.flatten.length ∧
        chunk p chunks.flatten = chunks := by
  refine ⟨wellFormed_mp, ?_⟩
  intro ⟨built, large, canonical⟩
  subst built
  have hNeNil : chunks.flatten ≠ [] := by
    intro hNil
    simp [hNil] at large
  have hAllBounds : ∀ c ∈ chunks, 0 < c.length ∧ c.length ≤ p.max := by
    intro c hc
    have hIn : c ∈ chunk p chunks.flatten := by rwa [canonical]
    have hPos : c ≠ [] := chunk_nonempty p chunks.flatten hNeNil c hIn
    exact ⟨List.length_pos_iff.mpr hPos, chunk_length_le_max wf chunks.flatten c hIn⟩
  have hInterior : ∀ c ∈ chunks.dropLast, p.min < c.length := by
    cases hRev : chunks.reverse with
    | nil =>
      intro c hc
      have hNil : chunks = [] := List.reverse_eq_nil_iff.mp hRev
      simp [hNil] at hc
    | cons last revFront =>
      have hSplit : chunks = revFront.reverse ++ [last] := by
        have h := congrArg List.reverse hRev
        simpa using h
      have hDrop : chunks.dropLast = revFront.reverse := by
        rw [hSplit, List.dropLast_append_of_ne_nil (by simp)]
        simp
      rw [hDrop]
      intro c hc
      have hInt := chunk_interior_length wf (canonical.trans hSplit) c hc
      omega
  simp only [Manifest.wellFormed, Manifest.shaped, Manifest.of, Bool.and_eq_true, beq_iff_eq,
    List.all_eq_true, List.mem_map, validChunking_iff, dropLast_map, decide_eq_true_eq]
  refine ⟨⟨⟨⟨⟨sum_entry_lengths hash chunks, decide_eq_true large⟩, ?_⟩, ?_⟩, trivial⟩, canonical⟩
  · rintro _ ⟨c, hc, rfl⟩
    exact hAllBounds c hc
  · rintro _ ⟨c, hc, rfl⟩
    exact hInterior c hc

/-! ## Storing -/

/-- An object to write: an identity body under its id. -/
structure Object where
  /-- What the body is. -/
  kind : Kind
  /-- The body's id: its hash as this kind. -/
  id : Digest
  /-- The bytes. -/
  body : Bytes
  deriving DecidableEq, Repr

/-- The object for some bytes of a kind. -/
def Object.of (hash : Hash) (kind : Kind) (body : Bytes) : Object :=
  ⟨kind, hash kind body, body⟩

/-- A file's stored form: its reference and the objects that must exist for
the reference to be readable. A file of at most `min` bytes is one chunk. A
larger one is its manifest followed by its chunks in file order. -/
def store (p : Profile) (hash : Hash) (codec : Codec) (bytes : Bytes) : ContentRef × List Object :=
  if bytes.length ≤ p.min then
    (.inline (hash .chunk bytes), [Object.of hash .chunk bytes])
  else
    let manifest := codec.encode (Manifest.of hash (chunk p bytes))
    (.chunked (hash .manifest manifest),
      Object.of hash .manifest manifest :: (chunk p bytes).map (Object.of hash .chunk))

/-! ## Reading -/

/-- A source of bodies by id: a store, a cache, a peer. It is not trusted. -/
abbrev Fetch := Digest → Option Bytes

/-- Fetches a body and checks it hashes to the id asked for. -/
def fetchVerified (hash : Hash) (fetch : Fetch) (kind : Kind) (id : Digest) : Option Bytes :=
  match fetch id with
  | some body => if hash kind body = id then some body else none
  | none => none

/-- Fetches one listed chunk: verified against its id, and of the listed
length. -/
def fetchChunk (hash : Hash) (fetch : Fetch) (e : Digest × Nat) : Option Bytes :=
  match fetchVerified hash fetch .chunk e.1 with
  | some c => if c.length = e.2 then some c else none
  | none => none

/-- Fetches every listed chunk, in order. -/
def fetchChunks (hash : Hash) (fetch : Fetch) : List (Digest × Nat) → Option (List Bytes)
  | [] => some []
  | e :: rest =>
    match fetchChunk hash fetch e, fetchChunks hash fetch rest with
    | some c, some cs => some (c :: cs)
    | _, _ => none

/-- Reads a file's bytes. Every body is verified against its id; an inline
chunk must be at most `min` bytes; a manifest must be well-formed for the
chunks fetched. Anything else is `none`. -/
def read (p : Profile) (hash : Hash) (codec : Codec) (fetch : Fetch) : ContentRef → Option Bytes
  | .inline id =>
    (fetchVerified hash fetch .chunk id).bind fun body =>
    if body.length ≤ p.min then some body else none
  | .chunked id =>
    (fetchVerified hash fetch .manifest id).bind fun body =>
    (codec.decode body).bind fun m =>
    (fetchChunks hash fetch m.chunks).bind fun chunks =>
    if m.wellFormed p hash chunks then some chunks.flatten else none

/-- A verified fetch returns what the source holds, and it hashes to the id. -/
theorem fetchVerified_some {hash : Hash} {fetch : Fetch} {kind : Kind} {id : Digest} {body : Bytes}
    (h : fetchVerified hash fetch kind id = some body) :
    fetch id = some body ∧ hash kind body = id := by
  unfold fetchVerified at h
  split at h
  · next found held =>
    split at h
    · next agrees => cases h; exact ⟨held, agrees⟩
    · cases h
  · cases h

/-- A source that holds a body under its own id passes verification. -/
theorem fetchVerified_of {hash : Hash} {fetch : Fetch} {kind : Kind} {body : Bytes}
    (held : fetch (hash kind body) = some body) :
    fetchVerified hash fetch kind (hash kind body) = some body := by
  simp [fetchVerified, held]

/-- A fetched chunk is what the source holds, and the entry is its own. -/
theorem fetchChunk_some {hash : Hash} {fetch : Fetch} {e : Digest × Nat} {c : Bytes}
    (h : fetchChunk hash fetch e = some c) : fetch e.1 = some c ∧ e = entry hash c := by
  unfold fetchChunk at h
  split at h
  · next found verified =>
    split at h
    · next sized =>
      cases h
      have ⟨held, agrees⟩ := fetchVerified_some verified
      exact ⟨held, Prod.ext agrees.symm sized.symm⟩
    · cases h
  · cases h

/-- A source that holds a chunk under its id returns it for its entry. -/
theorem fetchChunk_of {hash : Hash} {fetch : Fetch} {c : Bytes}
    (held : fetch (hash .chunk c) = some c) : fetchChunk hash fetch (entry hash c) = some c := by
  simp [fetchChunk, entry, fetchVerified_of held]

/-- A chunk fetch looks at the source only at the chunk's id. -/
theorem fetchChunk_congr {hash : Hash} {fetch other : Fetch} {e : Digest × Nat}
    (same : fetch e.1 = other e.1) : fetchChunk hash fetch e = fetchChunk hash other e := by
  simp [fetchChunk, fetchVerified, same]

/-- Chunks that were all fetched are exactly the chunks the entries list. -/
theorem fetchChunks_some {hash : Hash} {fetch : Fetch} : ∀ {entries : List (Digest × Nat)}
    {chunks : List Bytes}, fetchChunks hash fetch entries = some chunks →
    entries = chunks.map (entry hash) := by
  intro entries
  induction entries with
  | nil => intro chunks h; cases h; rfl
  | cons e rest ih =>
    intro chunks h
    unfold fetchChunks at h
    split at h
    · next c cs first later =>
      cases h
      simp [(fetchChunk_some first).2, ih later]
    · cases h

/-- A source that holds every chunk returns them all. -/
theorem fetchChunks_of {hash : Hash} {fetch : Fetch} : ∀ {chunks : List Bytes},
    (∀ c ∈ chunks, fetch (hash .chunk c) = some c) →
    fetchChunks hash fetch (chunks.map (entry hash)) = some chunks := by
  intro chunks
  induction chunks with
  | nil => intro _; rfl
  | cons c rest ih =>
    intro held
    simp [fetchChunks, fetchChunk_of (held c List.mem_cons_self),
      ih fun d member => held d (List.mem_cons_of_mem c member)]

/-- Reading what was stored returns the bytes, from any source that holds the
objects `store` wrote, when the file's manifest, if it has one, fits the
encoding. -/
theorem read_store (p : Profile) (wf : p.WellFormed) (hash : Hash) {codec : Codec}
    {fits : Manifest → Prop}
    (lawful : codec.Lawful fits) (bytes : Bytes) {fetch : Fetch}
    (holds : ∀ o ∈ (store p hash codec bytes).2, fetch o.id = some o.body)
    (ok : p.min < bytes.length → fits (Manifest.of hash (chunk p bytes)) := by intros; trivial) :
    read p hash codec fetch (store p hash codec bytes).1 = some bytes := by
  unfold store at holds ⊢
  split
  · next small =>
    simp only [small, ↓reduceIte] at holds
    have held := holds _ List.mem_cons_self
    simp [read, fetchVerified_of held, small]
  · next large =>
    simp only [large, ↓reduceIte] at holds
    have manifestHeld : fetch (hash .manifest (codec.encode (Manifest.of hash (chunk p bytes)))) =
        some (codec.encode (Manifest.of hash (chunk p bytes))) := holds _ List.mem_cons_self
    have chunksHeld : ∀ c ∈ chunk p bytes, fetch (hash .chunk c) = some c := fun c member =>
      holds _ (List.mem_cons_of_mem _ (List.mem_map_of_mem member))
    have wellFormed : (Manifest.of hash (chunk p bytes)).wellFormed p hash (chunk p bytes) = true :=
      (wellFormed_iff wf hash _ _).mpr
        ⟨rfl, by rw [chunk_flatten]; omega, by rw [chunk_flatten]⟩
    have fetched : fetchChunks hash fetch (Manifest.of hash (chunk p bytes)).chunks =
        some (chunk p bytes) := fetchChunks_of chunksHeld
    show read p hash codec fetch
      (.chunked (hash .manifest (codec.encode (Manifest.of hash (chunk p bytes))))) = some bytes
    simp only [read]
    rw [fetchVerified_of manifestHeld]
    simp only [Option.bind_some, lawful.decode_encode _ (ok (by omega))]
    rw [fetched]
    simp [wellFormed, chunk_flatten]

/-- A successful inline read returns bytes of at most `min` that hash to the
reference. -/
theorem read_inline {p : Profile} {hash : Hash} {codec : Codec} {fetch : Fetch} {id : Digest}
    {out : Bytes} (h : read p hash codec fetch (.inline id) = some out) :
    hash .chunk out = id ∧ out.length ≤ p.min := by
  simp only [read, Option.bind_eq_some_iff] at h
  obtain ⟨body, verified, sized⟩ := h
  split at sized
  · next small =>
    cases sized
    exact ⟨(fetchVerified_some verified).2, small⟩
  · cases sized

/-- A successful manifest read fetched a body that hashes to the reference
and decodes to the canonical manifest of the bytes returned, which are more
than `min`. -/
theorem read_chunked {p : Profile} {hash : Hash} {codec : Codec} {fetch : Fetch} {id : Digest}
    {out : Bytes} (h : read p hash codec fetch (.chunked id) = some out) :
    ∃ body, hash .manifest body = id ∧
      codec.decode body = some (Manifest.of hash (chunk p out)) ∧ p.min < out.length := by
  simp only [read, Option.bind_eq_some_iff] at h
  obtain ⟨body, verified, m, decoded, chunks, _, checked⟩ := h
  split at checked
  · next wellFormed =>
    cases checked
    obtain ⟨built, large, canonical⟩ := wellFormed_mp wellFormed
    exact ⟨body, (fetchVerified_some verified).2, by rw [canonical, ← built]; exact decoded, large⟩
  · cases checked

/-- A manifest that is not well-formed for the chunks it lists is refused:
wrong sum, size at most `min`, or boundaries that are not the chunker's. -/
theorem read_refuses {p : Profile} {hash : Hash} {codec : Codec} {fetch : Fetch} {id : Digest}
    {body : Bytes} {m : Manifest} {chunks : List Bytes}
    (verified : fetchVerified hash fetch .manifest id = some body)
    (decoded : codec.decode body = some m)
    (fetched : fetchChunks hash fetch m.chunks = some chunks)
    (malformed : m.wellFormed p hash chunks = false) :
    read p hash codec fetch (.chunked id) = none := by
  simp [read, verified, decoded, fetched, malformed]

/-- A reference that reads successfully is the reference `store` gives the
bytes read. So a file has one reference: no source can make a second,
differently shaped reference read as the same file. -/
theorem read_canonical {p : Profile} {hash : Hash} {codec : Codec} {fits : Manifest → Prop}
    (lawful : codec.Lawful fits) {fetch : Fetch} {ref : ContentRef} {out : Bytes}
    (h : read p hash codec fetch ref = some out) : (store p hash codec out).1 = ref := by
  cases ref with
  | inline id =>
    have ⟨hashed, small⟩ := read_inline h
    simp [store, small, hashed]
  | chunked id =>
    obtain ⟨body, hashed, decoded, large⟩ := read_chunked h
    have notSmall : ¬out.length ≤ p.min := by omega
    simp [store, notSmall, lawful.encode_decode body _ decoded, hashed]

/-- The manifest of a file that was read fits the encoding. -/
theorem read_fits {p : Profile} {hash : Hash} {codec : Codec} {fits : Manifest → Prop}
    (lawful : codec.Lawful fits) {fetch : Fetch} {ref : ContentRef} {out : Bytes}
    (h : read p hash codec fetch ref = some out) :
    p.min < out.length → fits (Manifest.of hash (chunk p out)) := by
  intro large
  cases ref with
  | inline id =>
    have small := (read_inline h).2
    omega
  | chunked id =>
    obtain ⟨body, _, decoded, _⟩ := read_chunked h
    exact lawful.decode_fits body _ decoded

/-- Mapping an injective function over two lists gives equal lists only for
equal lists. -/
theorem map_injective {α β : Type} {f : α → β} (injective : ∀ a b, f a = f b → a = b) :
    ∀ {xs ys : List α}, xs.map f = ys.map f → xs = ys := by
  intro xs
  induction xs with
  | nil => intro ys h; cases ys with
    | nil => rfl
    | cons y ys => cases h
  | cons x xs ih =>
    intro ys h
    cases ys with
    | nil => cases h
    | cons y ys =>
      simp only [List.map_cons, List.cons.injEq] at h
      rw [injective x y h.1, ih h.2]

/-- File identity is a function of content alone, and under `CollisionFree`
it is injective: `store` is a function, so equal bytes give an equal
reference, and an equal reference gives equal bytes, for files whose
manifests fit the encoding. -/
theorem store_ref_injective {p : Profile} {hash : Hash} {codec : Codec} {fits : Manifest → Prop}
    (free : CollisionFree hash) (lawful : codec.Lawful fits) {a b : Bytes}
    (same : (store p hash codec a).1 = (store p hash codec b).1)
    (okA : p.min < a.length → fits (Manifest.of hash (chunk p a)) := by intros; trivial)
    (okB : p.min < b.length → fits (Manifest.of hash (chunk p b)) := by intros; trivial) :
    a = b := by
  unfold store at same
  split at same <;> split at same
  · simp only [ContentRef.inline.injEq] at same
    exact (free _ _ _ _ same).2
  · cases same
  · cases same
  · rename_i largeA largeB
    simp only [ContentRef.chunked.injEq] at same
    have encoded := (free _ _ _ _ same).2
    have manifests : Manifest.of hash (chunk p a) = Manifest.of hash (chunk p b) := by
      have decoded := lawful.decode_encode (Manifest.of hash (chunk p a)) (okA (by omega))
      rw [encoded, lawful.decode_encode _ (okB (by omega))] at decoded
      exact (Option.some.inj decoded).symm
    have entries : (chunk p a).map (entry hash) = (chunk p b).map (entry hash) :=
      congrArg Manifest.chunks manifests
    have chunks : chunk p a = chunk p b :=
      map_injective (fun x y h => (free _ _ _ _ (congrArg Prod.fst h)).2) entries
    rw [← chunk_flatten p a, chunks, chunk_flatten]

/-- Reading a stored reference never returns wrong data. Whatever the source
answers for any id, the read returns the stored bytes or nothing. -/
theorem read_sound {p : Profile} {hash : Hash} {codec : Codec} {fits : Manifest → Prop}
    (free : CollisionFree hash) (lawful : codec.Lawful fits) {fetch : Fetch} {bytes out : Bytes}
    (h : read p hash codec fetch (store p hash codec bytes).1 = some out)
    (ok : p.min < bytes.length → fits (Manifest.of hash (chunk p bytes)) := by intros; trivial) :
    out = bytes :=
  store_ref_injective free lawful (read_canonical lawful h) (read_fits lawful h) ok

/-! ## Reading a range -/

/-- `length` bytes of `bytes` from `offset`, fewer where the bytes end. -/
def slice (offset length : Nat) (bytes : Bytes) : Bytes :=
  (bytes.drop offset).take length

/-- The entries of the chunks that hold at least one byte of the range
`offset` to `offset + length`, where `offset` counts from the start of the
first entry. -/
def overlapping : List (Digest × Nat) → Nat → Nat → List (Digest × Nat)
  | [], _, _ => []
  | e :: rest, offset, length =>
    if length = 0 then []
    else if e.2 ≤ offset then overlapping rest (offset - e.2) length
    else e :: overlapping rest 0 (length - (e.2 - offset))

/-- Reads a range across listed chunks: skips chunks before the range without
fetching them, fetches and slices each chunk in it, and stops when the range
is filled. -/
def readSpan (hash : Hash) (fetch : Fetch) : List (Digest × Nat) → Nat → Nat → Option Bytes
  | [], _, _ => some []
  | e :: rest, offset, length =>
    if length = 0 then some []
    else if e.2 ≤ offset then readSpan hash fetch rest (offset - e.2) length
    else
      match fetchChunk hash fetch e, readSpan hash fetch rest 0 (length - (e.2 - offset)) with
      | some c, some tail => some (slice offset length c ++ tail)
      | _, _ => none

/-- Reads `length` bytes of a file from `offset`, fewer where the file ends.
An inline file is read whole and sliced. For a manifest only the overlapping
chunks are fetched. -/
def readRange (p : Profile) (hash : Hash) (codec : Codec) (fetch : Fetch) (ref : ContentRef)
    (offset length : Nat) : Option Bytes :=
  match ref with
  | .inline id => (read p hash codec fetch (.inline id)).map (slice offset length)
  | .chunked id =>
    (fetchVerified hash fetch .manifest id).bind fun body =>
    (codec.decode body).bind fun m =>
    if m.shaped p then readSpan hash fetch m.chunks offset length else none

/-- A range that starts past a chunk is a range of what follows it. -/
theorem slice_append_right {c : Bytes} {offset : Nat} (length : Nat) (rest : Bytes)
    (past : c.length ≤ offset) :
    slice offset length (c ++ rest) = slice (offset - c.length) length rest := by
  simp [slice, List.drop_append, List.drop_eq_nil_of_le past]

/-- A range that starts inside a chunk is the chunk's part, then the start of
what follows it. -/
theorem slice_append_left {c : Bytes} {offset : Nat} (length : Nat) (rest : Bytes)
    (inside : offset < c.length) :
    slice offset length (c ++ rest) =
      slice offset length c ++ slice 0 (length - (c.length - offset)) rest := by
  simp [slice, List.drop_append_of_le_length (Nat.le_of_lt inside), List.take_append]

/-- When every chunk can be fetched, a span is the slice of their
concatenation. -/
theorem readSpan_of_fetchChunks {hash : Hash} {fetch : Fetch} :
    ∀ {entries : List (Digest × Nat)} {chunks : List Bytes} (offset length : Nat),
    fetchChunks hash fetch entries = some chunks →
    readSpan hash fetch entries offset length = some (slice offset length chunks.flatten) := by
  intro entries
  induction entries with
  | nil => intro chunks offset length h; cases h; simp [readSpan, slice]
  | cons e rest ih =>
    intro chunks offset length h
    unfold fetchChunks at h
    split at h
    · next c cs first later =>
      cases h
      have sized : e.2 = c.length := congrArg Prod.snd (fetchChunk_some first).2
      unfold readSpan
      by_cases empty : length = 0
      · simp [empty, slice]
      · by_cases past : e.2 ≤ offset
        · simp only [empty, past, ↓reduceIte, List.flatten_cons]
          rw [ih _ _ later, sized, slice_append_right _ _ (sized ▸ past)]
        · simp only [empty, past, ↓reduceIte, List.flatten_cons, first, ih _ _ later]
          rw [sized, slice_append_left _ _ (by omega)]
    · cases h

/-- A span over the entries of known chunks returns the slice of their
concatenation or nothing, whatever the source answers. -/
theorem readSpan_sound {hash : Hash} (free : CollisionFree hash) {fetch : Fetch} :
    ∀ {chunks : List Bytes} {offset length : Nat} {out : Bytes},
    readSpan hash fetch (chunks.map (entry hash)) offset length = some out →
    out = slice offset length chunks.flatten := by
  intro chunks
  induction chunks with
  | nil => intro offset length out h; simp only [List.map_nil, readSpan] at h; cases h; simp [slice]
  | cons c rest ih =>
    intro offset length out h
    simp only [List.map_cons, readSpan] at h
    by_cases empty : length = 0
    · simp only [empty, ↓reduceIte] at h
      cases h
      simp [empty, slice]
    · by_cases past : (entry hash c).2 ≤ offset
      · simp only [empty, past, ↓reduceIte] at h
        rw [ih h, List.flatten_cons, slice_append_right _ _ past]
        rfl
      · simp only [empty, past, ↓reduceIte] at h
        have inside : offset < c.length := Nat.lt_of_not_le past
        split at h
        · next got tail first later =>
          cases h
          have same : c = got := (free _ _ _ _ (congrArg Prod.fst (fetchChunk_some first).2)).2
          rw [ih later, List.flatten_cons, slice_append_left _ _ inside, same]
          rfl
        · cases h

/-- A span looks at the source only at the overlapping chunks' ids. -/
theorem readSpan_local {hash : Hash} {fetch other : Fetch} :
    ∀ {entries : List (Digest × Nat)} {offset length : Nat},
    (∀ e ∈ overlapping entries offset length, fetch e.1 = other e.1) →
    readSpan hash fetch entries offset length = readSpan hash other entries offset length := by
  intro entries
  induction entries with
  | nil => intro offset length _; rfl
  | cons e rest ih =>
    intro offset length same
    unfold overlapping at same
    unfold readSpan
    by_cases empty : length = 0
    · simp [empty]
    · by_cases past : e.2 ≤ offset
      · simp only [empty, past, ↓reduceIte] at same ⊢
        exact ih same
      · simp only [empty, past, ↓reduceIte] at same ⊢
        rw [fetchChunk_congr (same e List.mem_cons_self),
          ih fun d member => same d (List.mem_cons_of_mem e member)]

/-- A ranged read returns the matching slice of the whole read. It can also
succeed where the whole read fails, because it does not fetch the other
chunks. -/
theorem readRange_of_read {p : Profile} {hash : Hash} {codec : Codec} {fetch : Fetch}
    {ref : ContentRef} {bytes : Bytes} (offset length : Nat)
    (h : read p hash codec fetch ref = some bytes) :
    readRange p hash codec fetch ref offset length = some (slice offset length bytes) := by
  cases ref with
  | inline id => simp [readRange, h]
  | chunked id =>
    simp only [read, Option.bind_eq_some_iff] at h
    obtain ⟨body, verified, m, decoded, chunks, fetched, checked⟩ := h
    split at checked
    · next wellFormed =>
      cases checked
      simp only [Manifest.wellFormed, Bool.and_eq_true] at wellFormed
      simp [readRange, verified, decoded, wellFormed.1.1, readSpan_of_fetchChunks _ _ fetched]
    · cases checked

/-- A ranged read of a stored reference never returns wrong data. Whatever
the source answers for any id, it returns the matching slice of the stored
bytes or nothing. -/
theorem readRange_sound {p : Profile} {hash : Hash} {codec : Codec} {fits : Manifest → Prop}
    (free : CollisionFree hash) (lawful : codec.Lawful fits) {fetch : Fetch} {bytes out : Bytes}
    {offset length : Nat}
    (h : readRange p hash codec fetch (store p hash codec bytes).1 offset length = some out)
    (ok : p.min < bytes.length → fits (Manifest.of hash (chunk p bytes)) := by intros; trivial) :
    out = slice offset length bytes := by
  unfold store at h
  split at h
  · next small =>
    simp only [readRange, Option.map_eq_some_iff] at h
    obtain ⟨whole, wholeRead, sliced⟩ := h
    have hashed := (read_inline wholeRead).1
    rw [← sliced, (free _ _ _ _ hashed).2]
  · next large =>
    simp only [readRange, Option.bind_eq_some_iff] at h
    obtain ⟨body, verified, m, decoded, spanned⟩ := h
    have encoded := (free _ _ _ _ (fetchVerified_some verified).2).2
    rw [encoded, lawful.decode_encode _ (ok (by omega))] at decoded
    cases decoded
    split at spanned
    · have := readSpan_sound free spanned
      rwa [chunk_flatten] at this
    · cases spanned

/-- A ranged read through a manifest depends on the source only at the
manifest's id and the ids of the chunks that overlap the range. No other
chunk is fetched, so none needs to be present. -/
theorem readRange_local {p : Profile} {hash : Hash} {codec : Codec} {fetch other : Fetch}
    {id : Digest} {offset length : Nat} (sameManifest : fetch id = other id)
    (sameChunks : ∀ body m, fetch id = some body → codec.decode body = some m →
      ∀ e ∈ overlapping m.chunks offset length, fetch e.1 = other e.1) :
    readRange p hash codec fetch (.chunked id) offset length =
      readRange p hash codec other (.chunked id) offset length := by
  have verifiedSame : fetchVerified hash fetch .manifest id = fetchVerified hash other .manifest id := by
    simp [fetchVerified, sameManifest]
  simp only [readRange, ← verifiedSame]
  cases verified : fetchVerified hash fetch .manifest id with
  | none => rfl
  | some body =>
    simp only [Option.bind_some]
    cases decoded : codec.decode body with
    | none => rfl
    | some m =>
      simp only [Option.bind_some]
      rw [readSpan_local (sameChunks body m (fetchVerified_some verified).1 decoded)]

/-- The overlapping chunks are entries of the manifest, in manifest order. -/
theorem overlapping_sublist : ∀ (entries : List (Digest × Nat)) (offset length : Nat),
    (overlapping entries offset length).Sublist entries := by
  intro entries
  induction entries with
  | nil => intro offset length; exact List.Sublist.refl _
  | cons e rest ih =>
    intro offset length
    unfold overlapping
    by_cases empty : length = 0
    · simp [empty]
    · by_cases past : e.2 ≤ offset
      · simp only [empty, past, ↓reduceIte]
        exact (ih _ _).cons e
      · simp only [empty, past, ↓reduceIte]
        exact (ih _ _).cons_cons e

/-- A range from the start that is as long as the listed chunks overlaps
every nonempty chunk. -/
theorem overlapping_whole : ∀ (entries : List (Digest × Nat)) (length : Nat),
    (entries.map (·.2)).sum ≤ length →
    overlapping entries 0 length = entries.filter (fun e => 0 < e.2) := by
  intro entries
  induction entries with
  | nil => intro length _; rfl
  | cons e rest ih =>
    intro length covers
    simp only [List.map_cons, List.sum_cons] at covers
    unfold overlapping
    by_cases blank : e.2 = 0
    · by_cases empty : length = 0
      · have none : rest.filter (fun e => 0 < e.2) = [] := by
          rw [← ih 0 (by omega)]
          cases rest <;> simp [overlapping]
        simp [empty, blank, none]
      · simp [empty, blank, ih length (by omega)]
    · have positive : 0 < e.2 := Nat.pos_of_ne_zero blank
      have nonzero : length ≠ 0 := by omega
      have notPast : ¬e.2 ≤ 0 := by omega
      simp [nonzero, notPast, positive, ih (length - e.2) (by omega)]

end Terrane.Content
