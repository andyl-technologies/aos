import Terrane.Format.Pack

/-!
# Pack indexes and pack verification

Every pack has a sibling index object. This module fixes the index's bytes,
how a reader uses it to fetch one body with one ranged read, and the check a
gateway runs on an uploaded pack and index before either becomes visible.
The pack itself is `Terrane.Format.Pack`; the definitions here live in the
same namespace.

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
binary-searches the rows for `(kind, id)` (`lookup`), comparing the first 33
bytes of a row with `memcmp` (`Pack.rank_lt_iff`), reads the `38 + length`
bytes at `offset` with one ranged GET, and parses them as one frame
(`extract`). `extract` looks at nothing but those bytes.

## Verification

A gateway that receives a pack and an index under a claimed pack identifier
runs `verify` on the whole of both before either is stored: the pack scans,
every body decodes and hashes to the identifier in its frame under the kind
in its frame, the pack's bytes hash to the claimed identifier, and the index
bytes are exactly `encodeIndex` of `indexOf`. Only then does the pack become
resolvable. An index is never trusted as uploaded.

## Theorems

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

/-- Whether a row can be written: a storable kind, a 32-byte identifier,
stored length within `maxStored row.codec row.kind`, and non-overflowing frame
bounds (`offset + frameHeaderSize + length < limit`). -/
def Row.wellFormed (row : Row) : Bool :=
  storable row.kind && row.id.bytes.length == 32 &&
    decide (row.length ≤ maxStored row.codec row.kind) &&
    decide (row.offset + frameHeaderSize + row.length < limit)

/-- The pack flag of an index's rows: that of its first row. -/
def rowsFlag : List Row → Flag
  | [] => .data
  | row :: _ => flagOfKind row.kind

/-- Whether rows describe contiguous, non-overflowing frames beginning at
`expectedOffset`: each row starts at `expectedOffset`, its full frame
(`row.offset + frameHeaderSize + row.length`) stays strictly below `limit`
(2^32), and each subsequent row starts immediately where the previous frame
ends. -/
def rowsContiguousFrom : Nat → List Row → Bool
  | _, [] => true
  | expectedOffset, row :: rest =>
    decide (row.offset = expectedOffset) &&
      decide (row.offset + frameHeaderSize + row.length < limit) &&
      rowsContiguousFrom (row.offset + frameHeaderSize + row.length) rest

/-- Whether an index can be written: a 32-byte pack identifier, at least one
well-formed row, uniform pack `Flag` across all rows, strictly ascending
`(kind, id)` order, and contiguous non-overflowing frame bounds starting
immediately after the 8-byte pack header (`packHeaderSize`). -/
def Index.wellFormed (index : Index) : Bool :=
  index.pack.bytes.length == 32 && !index.rows.isEmpty &&
    index.rows.all Row.wellFormed &&
    index.rows.all (fun row => decide (flagOfKind row.kind = rowsFlag index.rows)) &&
    decide ((index.rows.map Row.rank).Pairwise (· < ·)) &&
    rowsContiguousFrom packHeaderSize index.rows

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
  obtain ⟨⟨⟨kindOk, idLength⟩, _⟩, frameSmall⟩ := wf
  have offsetSmall : offset < limit := by omega
  have lengthSmall : length < limit := by omega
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
the input byte for byte. A wrong magic, an empty index, mixed data/metadata
rows, a row cut short, an unknown kind or codec byte, rows out of order, and
non-contiguous or overflowing frame bounds are all refused. -/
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
    obtain ⟨⟨⟨⟨⟨idLength, -⟩, each⟩, -⟩, -⟩, -⟩ := parts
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

/-- The pack flag of `rowsFrom offset bodies` is `flagOf bodies`. -/
theorem rowsFlag_rowsFrom (offset : Nat) : ∀ bodies : List Body,
    rowsFlag (rowsFrom offset bodies) = flagOf bodies
  | [] => rfl
  | _ :: _ => rfl

/-- `rowsFrom` produces contiguous, non-overflowing frame bounds whenever
the bodies are well-formed and their concatenated frames fit below `limit`
starting at `offset`. -/
theorem rowsContiguousFrom_rowsFrom : ∀ (offset : Nat) (bodies : List Body),
    (∀ b ∈ bodies, b.wellFormed = true) →
    offset + (bodies.flatMap frame).length < limit →
    rowsContiguousFrom offset (rowsFrom offset bodies) = true
  | _, [], _, _ => rfl
  | offset, b :: rest, wf, bound => by
    have bWf := wf b List.mem_cons_self
    have bLen := frame_length bWf
    simp only [List.flatMap_cons, List.length_append, bLen] at bound
    have restBound : (offset + 38 + b.stored.length) + (rest.flatMap frame).length < limit := by
      omega
    have fits : offset + 38 + b.stored.length < limit := by omega
    have tail := rowsContiguousFrom_rowsFrom (offset + 38 + b.stored.length) rest
      (fun x mem => wf x (List.mem_cons_of_mem _ mem)) restBound
    simp [rowsFrom, rowsContiguousFrom, frameHeaderSize, fits, tail]

/-- The index of a scanned pack is well-formed, given that the hash writes
32-byte digests. -/
theorem indexFor_wellFormed {hash : Hash}
    (sized : ∀ kind bytes, (hash kind bytes).bytes.length = 32)
    {pack : Bytes} {bodies : List Body} (scanned : scan pack = some bodies) :
    (indexFor hash pack bodies).wellFormed = true := by
  have whole := wellFormed_of_scan scanned
  simp only [wellFormed, Bool.and_eq_true, List.all_eq_true, decide_eq_true_eq] at whole
  obtain ⟨⟨⟨⟨nonemptyBodies, eachWf⟩, uniformFlag⟩, _⟩, buildSmall⟩ := whole
  have short : pack.length < limit := by
    rw [← build_of_scan scanned]
    exact buildSmall
  have nonemptyRows : !(indexFor hash pack bodies).rows.isEmpty = true := by
    cases bodies with
    | nil => simp at nonemptyBodies
    | cons _ _ => rfl
  have rows : ∀ row ∈ (indexFor hash pack bodies).rows, row.wellFormed = true := by
    intro row inRows
    obtain ⟨b, mem, kind, id, codec, length, fetched⟩ := (index_describes hash scanned).1 row inRows
    have wf := body_wellFormed scanned mem
    have width := frame_length wf
    have taken := congrArg List.length fetched
    simp only [range, span, List.length_take, List.length_drop, width] at taken
    simp only [Body.wellFormed, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at wf
    simp only [Row.wellFormed, frameHeaderSize, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq,
      kind, id, codec, length]
    exact ⟨wf, by omega⟩
  have uniformRows : ∀ row ∈ (indexFor hash pack bodies).rows,
      flagOfKind row.kind = rowsFlag (indexFor hash pack bodies).rows := by
    intro row inRows
    obtain ⟨b, mem, kind, -⟩ := (index_describes hash scanned).1 row inRows
    rw [kind, indexFor, rowsFlag_rowsFrom]
    exact uniformFlag b mem
  have contiguous : rowsContiguousFrom packHeaderSize (indexFor hash pack bodies).rows = true := by
    have framesBound : packHeaderSize + (bodies.flatMap frame).length < limit := by
      simp only [build, List.length_append, header_length] at buildSmall
      simpa [packHeaderSize] using buildSmall
    exact rowsContiguousFrom_rowsFrom packHeaderSize bodies eachWf framesBound
  simp only [Index.wellFormed, Bool.and_eq_true, beq_iff_eq, List.all_eq_true, decide_eq_true_eq]
  exact ⟨⟨⟨⟨⟨sized _ _, nonemptyRows⟩, rows⟩, uniformRows⟩, index_sorted hash scanned⟩, contiguous⟩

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

/-- Every body of an accepted pack decodes to at most `maxDecompressed b.kind`
bytes and hashes to its identifier under its kind. -/
theorem verify_bounded {hash : Hash} {decompress : Bytes → Option Bytes} {claimed : Digest}
    {pack index : Bytes} {bodies : List Body}
    (accepted : verify hash decompress claimed pack index = .ok bodies) {b : Body}
    (mem : b ∈ bodies) :
    ∃ bytes, b.content decompress = some bytes ∧
      bytes.length ≤ maxDecompressed b.kind ∧ hash b.kind bytes = b.id :=
  (Body.sound_bounded ((verify_ok_iff.mp accepted).2.1 b mem)).2.2

/-- Every body of an accepted pack is what its frame says: it decodes, and
the decoded bytes hash to its identifier under its kind. -/
theorem verify_sound {hash : Hash} {decompress : Bytes → Option Bytes} {claimed : Digest}
    {pack index : Bytes} {bodies : List Body}
    (accepted : verify hash decompress claimed pack index = .ok bodies) {b : Body}
    (mem : b ∈ bodies) : ∃ bytes, b.content decompress = some bytes ∧ hash b.kind bytes = b.id := by
  obtain ⟨bytes, decoded, -, hashed⟩ := verify_bounded accepted mem
  exact ⟨bytes, decoded, hashed⟩

/-- A pack containing any body whose decoded length exceeds
`maxDecompressed b.kind` is refused by `verify` (decompression-bomb
protection). -/
theorem verify_refuses_oversized {hash : Hash} {decompress : Bytes → Option Bytes}
    {claimed : Digest} {pack index : Bytes} {bodies : List Body}
    (scanned : scan pack = some bodies) {b : Body} (mem : b ∈ bodies) {bytes : Bytes}
    (decoded : b.content decompress = some bytes)
    (oversized : maxDecompressed b.kind < bytes.length) :
    verify hash decompress claimed pack index = .error .wrongBody := by
  have bad : b.sound hash decompress = false := Body.sound_oversized_false decoded oversized
  have notAll : bodies.all (Body.sound hash decompress) = false :=
    List.all_eq_false.mpr ⟨b, mem, by simp [bad]⟩
  simp [verify, scanned, notAll]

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

/-- `decodeIndex` rejects any index containing a row whose stored `length`
exceeds `maxStored row.codec row.kind`. -/
theorem decodeIndex_rejects_oversized_row {bytes : Bytes} {index : Index} {row : Row}
    (hMem : row ∈ index.rows) (oversized : maxStored row.codec row.kind < row.length) :
    decodeIndex bytes ≠ some index := by
  intro hDec
  have wf := ((decodeIndex_eq_some_iff bytes index).mp hDec).1
  simp only [Index.wellFormed, Bool.and_eq_true, List.all_eq_true] at wf
  have hRow := wf.1.1.1.2 row hMem
  simp only [Row.wellFormed, Bool.and_eq_true, decide_eq_true_eq] at hRow
  omega

/-- `verify` rejects any pack containing a body whose stored length exceeds
`maxStored b.codec b.kind` (such as a zstd padding bomb). -/
theorem verify_rejects_stored_bomb (hash : Hash) (decompress : Bytes → Option Bytes)
    (claimed : Digest) {pack index : Bytes} {bodies : List Body} {b : Body}
    (hMem : b ∈ bodies) (oversized : maxStored b.codec b.kind < b.stored.length) :
    verify hash decompress claimed pack index ≠ .ok bodies := by
  intro hOk
  have hSound := ((verify_ok_iff).mp hOk).2.1 b hMem
  have hFalse := (Body.stored_bomb_rejected hash decompress oversized).2
  rw [hFalse] at hSound
  cases hSound

end Terrane.Format.Pack
