import Terrane.Base

/-!
# Canonical encoding

Every structured object Terrane stores or signs (a manifest, a tree node, a
commit, a pack index, a token block, a WAL segment, a catalog manifest) is one `Value` written
with `encode`. An object's identifier is a hash of those bytes, so the
encoding must give one byte string per value and one value per byte string.
This module defines the encoding and proves both.

## The format

The encoding is the deterministic core of CBOR, restricted to five shapes.
An item is a head followed by its content.

```text
head:   one byte, major * 32 + info, then the argument's extra bytes
        argument < 24           info = argument     no extra bytes
        argument < 2^8          info = 24           1 byte
        argument < 2^16         info = 25           2 bytes, big-endian
        argument < 2^32         info = 26           4 bytes, big-endian
        argument < 2^64         info = 27           8 bytes, big-endian

uint n          major 0, argument n
bytes b         major 2, argument = length of b, then b
text b          major 3, argument = length of b, then b
array items     major 4, argument = number of items, then each item
map entries     major 5, argument = number of entries, then for each entry
                its key as a uint and its value, keys strictly ascending
```

Nothing else exists: no negative integers, no floats, no tags, no simple
values, no indefinite lengths, no map keys other than unsigned integers.

## What an implementer must do

* Write the shortest head that holds the argument (`head`). Write map entries
  in ascending key order; a map never holds a key twice.
* When reading, refuse everything the writer would not produce: a head longer
  than needed, an info value of 28 or more, a major type other than the five,
  a map whose keys are not strictly ascending, a truncated item, and any byte
  after the item (`decode`). A reader built on a general CBOR library must
  turn on its strict mode and reject the rest itself.
* Enforce strict RFC 8949 UTF-8 validity on every text string (major type 3):
  both `Value.wellFormed (.text b)` and `decode` check `validUtf8 b` and refuse
  invalid UTF-8 sequences (such as lone surrogates, overlong forms, or bytes
  `0xFF`). Arbitrary binary data belongs in byte strings (major type 2).
* Bound container nesting depth to `maxCborDepth` (32): `decode` runs
  `item maxCborDepth bytes` rather than passing `bytes.length` as fuel, so an
  adversarial multi-megabyte chain of `0x81` headers is rejected after at most
  32 nested levels before any layout decoder runs.

## Theorems

* `decode_encode`: a well-formed value is read back from its encoding.
* `encode_of_decode`: bytes that decode to a value are that value's encoding.
* `wellFormed_of_decode`: a decoded value is well-formed (including `depth ≤ maxCborDepth`).
* `decode_rejects_excessive_depth`: inputs nested deeper than `maxCborDepth`
  (including repeated `0x81` chains) decode to `none`.
* `decode_eq_some_iff`: `decode` accepts exactly the encodings of well-formed
  values.
* `encode_injective`: different well-formed values have different encodings.
* `encode_append_injective`: no encoding is a prefix of another, so items
  written one after another are read back unambiguously.
* `decode_unique`: a value has one byte string.
* `encodeItems_eq_flatMap`, `encodeEntries_eq_flatMap`, `wellFormedItems_iff`,
  `wellFormedEntries_iff`: the list helpers in terms of their elements.
-/

namespace Terrane.Cbor

/-- A value of the canonical encoding. -/
inductive Value where
  /-- An unsigned integer. -/
  | uint (n : Nat)
  /-- A byte string. -/
  | bytes (b : Bytes)
  /-- A text string, held as its bytes. -/
  | text (b : Bytes)
  /-- A sequence of values. -/
  | array (items : List Value)
  /-- A map from unsigned integers to values, as its entries in key order. -/
  | map (entries : List (Nat × Value))
  deriving Repr

/-- The bound on every integer and every length: 2^64. -/
def limit : Nat := 18446744073709551616

/-- Maximum CBOR nesting depth accepted by `decode` and `Value.wellFormed`.
Leaves (`.uint`, `.bytes`, `.text`, empty `.array`/`.map`) have depth 1; each
enclosing non-empty `.array` or `.map` adds 1. Bounding `decode` to 32 levels
prevents stack/recursion-depth DoS on adversarial `0x81` chains while staying
well above every Terrane stored layout. -/
def maxCborDepth : Nat := 32

mutual

/-- Nesting depth of a CBOR value: 1 for primitive scalars (`.uint`, `.bytes`,
`.text`) and `1 + max_child_depth` for containers (`.array`, `.map`). -/
def Value.depth : Value → Nat
  | .uint _ => 1
  | .bytes _ => 1
  | .text _ => 1
  | .array items => 1 + depthItems items
  | .map entries => 1 + depthEntries entries

/-- Maximum nesting depth among the items of an array (0 when empty). -/
def depthItems : List Value → Nat
  | [] => 0
  | item :: rest => max item.depth (depthItems rest)

/-- Maximum nesting depth among the values of a map (0 when empty). -/
def depthEntries : List (Nat × Value) → Nat
  | [] => 0
  | (_, value) :: rest => max value.depth (depthEntries rest)

end

/-! ## Encoding -/

/-- `n` as `width` big-endian bytes, the most significant first. -/
def bigEndian : Nat → Nat → Bytes
  | 0, _ => []
  | width + 1, n => UInt8.ofNat (n / 256 ^ width) :: bigEndian width n

/-- The number a big-endian byte string denotes. -/
def fromBigEndian : Bytes → Nat
  | [] => 0
  | b :: rest => b.toNat * 256 ^ rest.length + fromBigEndian rest

/-- The head of an item: the major type and the argument `n`, in the fewest
bytes that hold `n`. -/
def head (major n : Nat) : Bytes :=
  if n < 24 then [UInt8.ofNat (major * 32 + n)]
  else if n < 256 then UInt8.ofNat (major * 32 + 24) :: bigEndian 1 n
  else if n < 65536 then UInt8.ofNat (major * 32 + 25) :: bigEndian 2 n
  else if n < 4294967296 then UInt8.ofNat (major * 32 + 26) :: bigEndian 4 n
  else UInt8.ofNat (major * 32 + 27) :: bigEndian 8 n

mutual

/-- The bytes of a value. -/
def encode : Value → Bytes
  | .uint n => head 0 n
  | .bytes b => head 2 b.length ++ b
  | .text b => head 3 b.length ++ b
  | .array items => head 4 items.length ++ encodeItems items
  | .map entries => head 5 entries.length ++ encodeEntries entries

/-- The items of an array, one after another. -/
def encodeItems : List Value → Bytes
  | [] => []
  | item :: rest => encode item ++ encodeItems rest

/-- The entries of a map, one after another: each key as a uint, then its
value. -/
def encodeEntries : List (Nat × Value) → Bytes
  | [] => []
  | (key, value) :: rest => head 0 key ++ encode value ++ encodeEntries rest

end

mutual

/-- Whether a value can be written: every integer and length is below 2^64,
every text string is valid UTF-8 (RFC 8949), every map's keys are strictly
ascending, and container nesting depth is at most `maxCborDepth` (32). -/
def Value.wellFormed : Value → Bool
  | .uint n => n < limit
  | .bytes b => b.length < limit
  | .text b => b.length < limit && validUtf8 b
  | .array items =>
    items.length < limit && decide (1 + depthItems items ≤ maxCborDepth) &&
      wellFormedItems items
  | .map entries =>
    entries.length < limit && decide (1 + depthEntries entries ≤ maxCborDepth) &&
      decide ((entries.map (·.1)).Pairwise (· < ·)) && wellFormedEntries entries

/-- Whether every item of an array is well-formed. -/
def wellFormedItems : List Value → Bool
  | [] => true
  | item :: rest => item.wellFormed && wellFormedItems rest

/-- Whether every entry of a map has a key below 2^64 and a well-formed
value. -/
def wellFormedEntries : List (Nat × Value) → Bool
  | [] => true
  | (key, value) :: rest => decide (key < limit) && value.wellFormed && wellFormedEntries rest

end

/-! ## Decoding -/

/-- Reads a `width`-byte argument. Refuses a value below `floor`, which a
shorter head would have held. -/
def readArgument (width floor major : Nat) (rest : Bytes) : Option (Nat × Nat × Bytes) :=
  if rest.length < width then none
  else if fromBigEndian (rest.take width) < floor then none
  else some (major, fromBigEndian (rest.take width), rest.drop width)

/-- Reads one head: the major type, the argument, and the bytes after it. -/
def readHead : Bytes → Option (Nat × Nat × Bytes)
  | [] => none
  | b :: rest =>
    let major := b.toNat / 32
    let info := b.toNat % 32
    if info < 24 then some (major, info, rest)
    else if info = 24 then readArgument 1 24 major rest
    else if info = 25 then readArgument 2 256 major rest
    else if info = 26 then readArgument 4 65536 major rest
    else if info = 27 then readArgument 8 4294967296 major rest
    else none

/-- Reads `count` things one after another with the reader `one`. -/
def sequence {α : Type} (one : Bytes → Option (α × Bytes)) : Nat → Bytes → Option (List α × Bytes)
  | 0, bytes => some ([], bytes)
  | count + 1, bytes =>
    match one bytes with
    | none => none
    | some (first, rest) =>
      match sequence one count rest with
      | none => none
      | some (others, rest) => some (first :: others, rest)

/-- Reads one map entry: a uint key, then a value read by `item`. -/
def entry (item : Bytes → Option (Value × Bytes)) (bytes : Bytes) : Option ((Nat × Value) × Bytes) :=
  match readHead bytes with
  | some (0, key, rest) =>
    match item rest with
    | some (value, rest) => some ((key, value), rest)
    | none => none
  | _ => none

/-- Reads one item and returns it with the bytes after it. `fuel` bounds the
nesting depth. -/
def item : Nat → Bytes → Option (Value × Bytes)
  | 0, _ => none
  | fuel + 1, bytes =>
    match readHead bytes with
    | none => none
    | some (major, n, rest) =>
      match major with
      | 0 => some (.uint n, rest)
      | 2 => if n ≤ rest.length then some (.bytes (rest.take n), rest.drop n) else none
      | 3 =>
        if n ≤ rest.length && validUtf8 (rest.take n) then
          some (.text (rest.take n), rest.drop n)
        else none
      | 4 =>
        match sequence (item fuel) n rest with
        | some (items, rest) => some (.array items, rest)
        | none => none
      | 5 =>
        match sequence (entry (item fuel)) n rest with
        | some (entries, rest) =>
          if (entries.map (·.1)).Pairwise (· < ·) then some (.map entries, rest) else none
        | none => none
      | _ => none

/-- The value a byte string encodes, or `none` if it is not exactly one
canonical item within `maxCborDepth` (32) nesting levels. -/
def decode (bytes : Bytes) : Option Value :=
  match item maxCborDepth bytes with
  | some (value, []) => some value
  | _ => none

/-! ## Heads -/

/-- `bigEndian width n` is `width` bytes. -/
theorem bigEndian_length (width n : Nat) : (bigEndian width n).length = width := by
  induction width with
  | zero => rfl
  | succ width ih => simp [bigEndian, ih]

/-- Reading back a big-endian number gives it modulo the width. -/
theorem fromBigEndian_bigEndian (width n : Nat) :
    fromBigEndian (bigEndian width n) = n % 256 ^ width := by
  induction width with
  | zero => simp [bigEndian, fromBigEndian, Nat.mod_one]
  | succ width ih =>
    rw [bigEndian, fromBigEndian, bigEndian_length, ih, Nat.pow_succ, Nat.mod_mul,
      UInt8.toNat_ofNat', Nat.mul_comm (256 ^ width), Nat.add_comm]

/-- A big-endian byte string denotes a number below 256 to its length. -/
theorem fromBigEndian_lt (bytes : Bytes) : fromBigEndian bytes < 256 ^ bytes.length := by
  induction bytes with
  | nil => simp [fromBigEndian]
  | cons b rest ih =>
    have byte := b.toNat_lt
    have scaled : b.toNat * 256 ^ rest.length ≤ 255 * 256 ^ rest.length :=
      Nat.mul_le_mul_right _ (by omega)
    simp only [fromBigEndian, List.length_cons, Nat.pow_succ]
    omega

/-- The bytes of a number do not depend on what lies above the width. -/
theorem bigEndian_add_mul (width n above : Nat) :
    bigEndian width (n + above * 256 ^ width) = bigEndian width n := by
  induction width generalizing above with
  | zero => rfl
  | succ width ih =>
    have regroup : above * 256 ^ (width + 1) = above * 256 * 256 ^ width := by
      rw [Nat.pow_succ, Nat.mul_assoc, Nat.mul_comm 256]
    have positive : 0 < 256 ^ width := Nat.pow_pos (by decide)
    simp only [bigEndian, regroup, ih, Nat.add_mul_div_right _ _ positive]
    congr 1
    apply UInt8.toNat_inj.mp
    simp only [UInt8.toNat_ofNat']
    omega

/-- Writing back the number a byte string denotes gives the byte string. -/
theorem bigEndian_fromBigEndian (bytes : Bytes) :
    bigEndian bytes.length (fromBigEndian bytes) = bytes := by
  induction bytes with
  | nil => rfl
  | cons b rest ih =>
    have positive : 0 < 256 ^ rest.length := Nat.pow_pos (by decide)
    have lead : (fromBigEndian rest + b.toNat * 256 ^ rest.length) / 256 ^ rest.length = b.toNat := by
      rw [Nat.add_mul_div_right _ _ positive, Nat.div_eq_of_lt (fromBigEndian_lt rest), Nat.zero_add]
    simp only [fromBigEndian, List.length_cons, bigEndian]
    rw [Nat.add_comm, lead, bigEndian_add_mul, ih, UInt8.ofNat_toNat]

/-- An argument written in `width` bytes is read back when it is in range. -/
theorem readArgument_bigEndian {width floor n : Nat} (major : Nat) (rest : Bytes)
    (fits : n < 256 ^ width) (above : floor ≤ n) :
    readArgument width floor major (bigEndian width n ++ rest) = some (major, n, rest) := by
  have taken : (bigEndian width n ++ rest).take width = bigEndian width n :=
    List.take_left' (bigEndian_length width n)
  have dropped : (bigEndian width n ++ rest).drop width = rest :=
    List.drop_left' (bigEndian_length width n)
  have short : ¬(bigEndian width n ++ rest).length < width := by
    simp [bigEndian_length]
  have high : ¬n < floor := by omega
  simp only [readArgument, short, taken, dropped, fromBigEndian_bigEndian, Nat.mod_eq_of_lt fits,
    high, ↓reduceIte]

/-- An argument that is read was written in exactly `width` bytes and is in
range. -/
theorem readArgument_some {width floor major : Nat} {bytes rest : Bytes} {m n : Nat}
    (h : readArgument width floor major bytes = some (m, n, rest)) :
    m = major ∧ bytes = bigEndian width n ++ rest ∧ floor ≤ n ∧ n < 256 ^ width := by
  unfold readArgument at h
  split at h
  · simp at h
  · split at h
    · simp at h
    · rename_i long high
      simp only [Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl, rfl⟩ := h
      have length : (bytes.take width).length = width := by
        rw [List.length_take]
        omega
      have back := bigEndian_fromBigEndian (bytes.take width)
      have bound := fromBigEndian_lt (bytes.take width)
      rw [length] at back bound
      refine ⟨rfl, ?_, by omega, bound⟩
      rw [back, List.take_append_drop]

/-- The first byte of a head splits back into its major type and info. -/
private theorem lead_toNat {major info : Nat} (hm : major < 8) (hi : info < 32) :
    (UInt8.ofNat (major * 32 + info)).toNat = major * 32 + info := by
  rw [UInt8.toNat_ofNat']
  omega

/-- A head is at least one byte. -/
theorem head_length_pos (major n : Nat) : 0 < (head major n).length := by
  unfold head
  repeat' split
  all_goals simp

/-- A head is at most 9 bytes. -/
theorem head_length_le (major n : Nat) : (head major n).length ≤ 9 := by
  unfold head
  repeat' split
  all_goals simp [bigEndian_length]

/-- A head whose argument fits in one byte (`n < 256`) is at most 2 bytes. -/
theorem head_length_of_lt_256 (major n : Nat) (h : n < 256) : (head major n).length ≤ 2 := by
  unfold head
  split
  · simp
  · simp [bigEndian_length]

/-- A head whose argument fits in two bytes (`n < 65536`) is at most 3 bytes. -/
theorem head_length_of_lt_65536 (major n : Nat) (h : n < 65536) : (head major n).length ≤ 3 := by
  unfold head
  split
  · simp
  · split
    · simp [bigEndian_length]
    · simp [bigEndian_length]

/-- A head whose argument fits in four bytes (`n < 2^32`) is at most 5 bytes. -/
theorem head_length_of_lt_u32 (major n : Nat) (h : n < 4294967296) : (head major n).length ≤ 5 := by
  unfold head
  split
  · simp
  · split
    · simp [bigEndian_length]
    · split
      · simp [bigEndian_length]
      · simp [bigEndian_length]

/-- Reading a first byte built from a major type and an info value. -/
private theorem readHead_cons {major info : Nat} (rest : Bytes) (hm : major < 8) (hi : info < 32) :
    readHead (UInt8.ofNat (major * 32 + info) :: rest) =
      if info < 24 then some (major, info, rest)
      else if info = 24 then readArgument 1 24 major rest
      else if info = 25 then readArgument 2 256 major rest
      else if info = 26 then readArgument 4 65536 major rest
      else if info = 27 then readArgument 8 4294967296 major rest
      else none := by
  have quotient : (UInt8.ofNat (major * 32 + info)).toNat / 32 = major := by
    rw [lead_toNat hm hi]
    omega
  have remainder : (UInt8.ofNat (major * 32 + info)).toNat % 32 = info := by
    rw [lead_toNat hm hi]
    omega
  simp only [readHead, quotient, remainder]

/-- A head is read back, whatever follows it. -/
theorem readHead_head {major n : Nat} (rest : Bytes) (hm : major < 8) (hn : n < limit) :
    readHead (head major n ++ rest) = some (major, n, rest) := by
  simp only [limit] at hn
  unfold head
  split
  · rename_i small
    rw [List.cons_append, List.nil_append, readHead_cons rest hm (by omega)]
    simp only [small, ↓reduceIte]
  · split
    · rw [List.cons_append, readHead_cons (info := 24) _ hm (by decide)]
      simp only [Nat.reduceLT, ↓reduceIte]
      exact readArgument_bigEndian major rest (by omega : n < 256 ^ 1) (by omega : 24 ≤ n)
    · split
      · rw [List.cons_append, readHead_cons (info := 25) _ hm (by decide)]
        simp only [Nat.reduceLT, Nat.reduceEqDiff, ↓reduceIte]
        exact readArgument_bigEndian major rest (by omega : n < 256 ^ 2) (by omega : 256 ≤ n)
      · split
        · rw [List.cons_append, readHead_cons (info := 26) _ hm (by decide)]
          simp only [Nat.reduceLT, Nat.reduceEqDiff, ↓reduceIte]
          exact readArgument_bigEndian major rest (by omega : n < 256 ^ 4) (by omega : 65536 ≤ n)
        · rw [List.cons_append, readHead_cons (info := 27) _ hm (by decide)]
          simp only [Nat.reduceLT, Nat.reduceEqDiff, ↓reduceIte]
          exact readArgument_bigEndian major rest (by omega : n < 256 ^ 8)
            (by omega : 4294967296 ≤ n)

/-- A head that is read is the shortest head of its major type and argument,
and both are in range. -/
theorem readHead_some {bytes rest : Bytes} {major n : Nat}
    (h : readHead bytes = some (major, n, rest)) :
    bytes = head major n ++ rest ∧ major < 8 ∧ n < limit := by
  cases bytes with
  | nil => simp [readHead] at h
  | cons b tail =>
    have byte := b.toNat_lt
    have lead : UInt8.ofNat (b.toNat / 32 * 32 + b.toNat % 32) = b := by
      rw [Nat.div_add_mod' b.toNat 32, UInt8.ofNat_toNat]
    simp only [readHead] at h
    repeat' split at h
    · rename_i small
      simp only [Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl, rfl⟩ := h
      simp only [limit]
      refine ⟨?_, by omega, by omega⟩
      simp only [head, small, ↓reduceIte, lead, List.cons_append, List.nil_append]
    -- The four wider heads: the argument's range selects the same branch of
    -- `head` that the info value selected here.
    iterate 4
      · rename_i info
        obtain ⟨rfl, rfl, low, high⟩ := readArgument_some h
        rw [info] at lead
        simp only [limit]
        refine ⟨?_, by omega, by omega⟩
        unfold head
        repeat' split
        all_goals first | omega | (rw [lead]; rfl)
    · simp at h

/-! ## Lists in terms of their elements -/

/-- An array's content is its items' encodings, concatenated. -/
theorem encodeItems_eq_flatMap (items : List Value) : encodeItems items = items.flatMap encode := by
  induction items with
  | nil => simp [encodeItems]
  | cons first rest ih => simp [encodeItems, ih]

/-- If every item in an array encodes to at most `bound` bytes, the array's
encoded items take at most `items.length * bound` bytes. -/
theorem encodeItems_length_le (items : List Value) (bound : Nat)
    (each : ∀ v ∈ items, (encode v).length ≤ bound) :
    (encodeItems items).length ≤ items.length * bound := by
  induction items with
  | nil => simp [encodeItems]
  | cons first rest ih =>
    have hFirst := each first List.mem_cons_self
    have hRest := ih fun v hv => each v (List.mem_cons_of_mem _ hv)
    simp only [encodeItems, List.length_append, List.length_cons, Nat.succ_mul]
    omega

/-- A map's content is its entries' encodings, concatenated: each key's head,
then its value. -/
theorem encodeEntries_eq_flatMap (entries : List (Nat × Value)) :
    encodeEntries entries = entries.flatMap fun e => head 0 e.1 ++ encode e.2 := by
  induction entries with
  | nil => simp [encodeEntries]
  | cons first rest ih =>
    obtain ⟨key, value⟩ := first
    simp [encodeEntries, ih]

/-- An array's items are well-formed when each one is. -/
theorem wellFormedItems_iff (items : List Value) :
    wellFormedItems items = true ↔ ∀ v ∈ items, v.wellFormed = true := by
  induction items with
  | nil => simp [wellFormedItems]
  | cons first rest ih => simp [wellFormedItems, ih]

/-- A map's entries are well-formed when each key is below 2^64 and each value
is well-formed. -/
theorem wellFormedEntries_iff (entries : List (Nat × Value)) :
    wellFormedEntries entries = true ↔ ∀ e ∈ entries, e.1 < limit ∧ e.2.wellFormed = true := by
  induction entries with
  | nil => simp [wellFormedEntries]
  | cons first rest ih =>
    obtain ⟨key, value⟩ := first
    simp [wellFormedEntries, ih, and_assoc]

/-- Every CBOR value has nesting depth at least 1. -/
theorem Value.depth_pos (v : Value) : 1 ≤ v.depth := by
  cases v <;> simp [Value.depth]

/-- An array's child depth is at most `d` iff every item has depth at most `d`. -/
theorem depthItems_le_iff (items : List Value) (d : Nat) :
    depthItems items ≤ d ↔ ∀ v ∈ items, v.depth ≤ d := by
  induction items with
  | nil => simp [depthItems]
  | cons first rest ih =>
    simp only [depthItems, Nat.max_le, ih, List.mem_cons, forall_eq_or_imp]

/-- Mapping a bounded-depth value constructor over a list bounds `depthItems`. -/
theorem depthItems_map_le {α : Type} (f : α → Value) (xs : List α) (d : Nat)
    (h : ∀ x ∈ xs, (f x).depth ≤ d) : depthItems (xs.map f) ≤ d :=
  (depthItems_le_iff _ d).mpr fun _ hv => by
    obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hv
    exact h x hx

/-- A map's child depth is at most `d` iff every entry's value has depth at most `d`. -/
theorem depthEntries_le_iff (entries : List (Nat × Value)) (d : Nat) :
    depthEntries entries ≤ d ↔ ∀ e ∈ entries, e.2.depth ≤ d := by
  induction entries with
  | nil => simp [depthEntries]
  | cons first rest ih =>
    obtain ⟨key, value⟩ := first
    simp only [depthEntries, Nat.max_le, ih, List.mem_cons, forall_eq_or_imp]

/-- Every well-formed CBOR value has nesting depth at most `maxCborDepth`. -/
theorem Value.depth_le_of_wellFormed {v : Value} (wf : v.wellFormed = true) :
    v.depth ≤ maxCborDepth := by
  cases v with
  | uint _ | bytes _ | text _ => simp [Value.depth, maxCborDepth]
  | array items =>
    simp only [Value.wellFormed, Bool.and_eq_true, decide_eq_true_eq] at wf
    exact wf.1.2
  | map entries =>
    simp only [Value.wellFormed, Bool.and_eq_true, decide_eq_true_eq] at wf
    exact wf.1.1.2

/-! ## Reading what was written -/

/-- An encoding is at least one byte. -/
theorem encode_length_pos (v : Value) : 0 < (encode v).length := by
  cases v <;> simp only [encode, List.length_append] <;>
    first
    | exact head_length_pos _ _
    | exact Nat.lt_of_lt_of_le (head_length_pos _ _) (Nat.le_add_right _ _)

mutual

/-- With fuel for its nesting depth, a well-formed value is read back from its
encoding, leaving what follows. -/
theorem item_encode : ∀ (v : Value) (fuel : Nat) (rest : Bytes),
    v.wellFormed = true → v.depth ≤ fuel → item fuel (encode v ++ rest) = some (v, rest)
  | v, 0, _, _, fits => by
    have := Value.depth_pos v
    omega
  | .uint n, fuel + 1, rest, wf, _ => by
    simp only [Value.wellFormed, decide_eq_true_eq] at wf
    simp [encode, item, readHead_head (major := 0) rest (by decide) wf]
  | .bytes b, fuel + 1, rest, wf, _ => by
    simp only [Value.wellFormed, decide_eq_true_eq] at wf
    simp [encode, item, List.append_assoc, readHead_head (major := 2) (b ++ rest) (by decide) wf]
  | .text b, fuel + 1, rest, wf, _ => by
    simp only [Value.wellFormed, Bool.and_eq_true, decide_eq_true_eq] at wf
    simp [encode, item, List.append_assoc, readHead_head (major := 3) (b ++ rest) (by decide) wf.1,
      wf.2]
  | .array items, fuel + 1, rest, wf, fits => by
    simp only [Value.wellFormed, Bool.and_eq_true, decide_eq_true_eq] at wf
    simp only [Value.depth] at fits
    have inner := sequence_encodeItems items fuel rest wf.2 (by omega)
    simp [encode, item, List.append_assoc,
      readHead_head (major := 4) (encodeItems items ++ rest) (by decide) wf.1.1, inner]
  | .map entries, fuel + 1, rest, wf, fits => by
    simp only [Value.wellFormed, Bool.and_eq_true, decide_eq_true_eq] at wf
    simp only [Value.depth] at fits
    have inner := sequence_encodeEntries entries fuel rest wf.2 (by omega)
    simp [encode, item, List.append_assoc,
      readHead_head (major := 5) (encodeEntries entries ++ rest) (by decide) wf.1.1.1, inner, wf.1.2]

/-- The items of an array are read back in order. -/
theorem sequence_encodeItems : ∀ (items : List Value) (fuel : Nat) (rest : Bytes),
    wellFormedItems items = true → depthItems items ≤ fuel →
      sequence (item fuel) items.length (encodeItems items ++ rest) = some (items, rest)
  | [], _, _, _, _ => by simp [encodeItems, sequence]
  | first :: others, fuel, rest, wf, fits => by
    simp only [wellFormedItems, Bool.and_eq_true] at wf
    simp only [depthItems, Nat.max_le] at fits
    have one := item_encode first fuel (encodeItems others ++ rest) wf.1 fits.1
    have more := sequence_encodeItems others fuel rest wf.2 fits.2
    simp [encodeItems, sequence, List.append_assoc, one, more]

/-- The entries of a map are read back in order. -/
theorem sequence_encodeEntries : ∀ (entries : List (Nat × Value)) (fuel : Nat) (rest : Bytes),
    wellFormedEntries entries = true → depthEntries entries ≤ fuel →
      sequence (entry (item fuel)) entries.length (encodeEntries entries ++ rest) =
        some (entries, rest)
  | [], _, _, _, _ => by simp [encodeEntries, sequence]
  | (key, value) :: others, fuel, rest, wf, fits => by
    simp only [wellFormedEntries, Bool.and_eq_true, decide_eq_true_eq] at wf
    simp only [depthEntries, Nat.max_le] at fits
    have one := item_encode value fuel (encodeEntries others ++ rest) wf.1.2 fits.1
    have more := sequence_encodeEntries others fuel rest wf.2 fits.2
    have key := readHead_head (major := 0) (encode value ++ (encodeEntries others ++ rest))
      (by decide) wf.1.1
    simp [encodeEntries, sequence, entry, List.append_assoc, key, one, more]

end

/-! ## Writing what was read -/

/-- If a reader only accepts the encoding of what it returns, so does a
sequence of it. -/
theorem sequence_sound {α : Type} {one : Bytes → Option (α × Bytes)} {write : α → Bytes}
    {good : α → Prop}
    (sound : ∀ bytes a rest, one bytes = some (a, rest) → bytes = write a ++ rest ∧ good a) :
    ∀ count bytes (as : List α) rest, sequence one count bytes = some (as, rest) →
      bytes = as.flatMap write ++ rest ∧ as.length = count ∧ ∀ a ∈ as, good a := by
  intro count
  induction count with
  | zero =>
    intro bytes as rest h
    simp only [sequence, Option.some.injEq, Prod.mk.injEq] at h
    obtain ⟨rfl, rfl⟩ := h
    simp
  | succ count ih =>
    intro bytes as rest h
    simp only [sequence] at h
    split at h
    · simp at h
    · rename_i first middle readFirst
      split at h
      · simp at h
      · rename_i others last readOthers
        simp only [Option.some.injEq, Prod.mk.injEq] at h
        obtain ⟨rfl, rfl⟩ := h
        obtain ⟨rfl, firstGood⟩ := sound _ _ _ readFirst
        obtain ⟨rfl, length, othersGood⟩ := ih _ _ _ readOthers
        simpa [length, firstGood] using othersGood

/-- An item that is read with `fuel ≤ maxCborDepth` is a well-formed value with
`v.depth ≤ fuel`, and the bytes read are its encoding. -/
theorem item_sound : ∀ (fuel : Nat) (bytes : Bytes) (v : Value) (rest : Bytes),
    fuel ≤ maxCborDepth →
    item fuel bytes = some (v, rest) →
      bytes = encode v ++ rest ∧ v.wellFormed = true ∧ v.depth ≤ fuel := by
  intro fuel
  induction fuel with
  | zero =>
    intro bytes v rest _ h
    simp [item] at h
  | succ fuel ih =>
    intro bytes v rest hFuelLe h
    simp only [item] at h
    split at h
    · simp at h
    · rename_i major n after readLead
      obtain ⟨rfl, -, inRange⟩ := readHead_some readLead
      split at h
      · simp only [Option.some.injEq, Prod.mk.injEq] at h
        obtain ⟨rfl, rfl⟩ := h
        simp [encode, Value.wellFormed, Value.depth, inRange]
      · split at h
        · rename_i long
          simp only [Option.some.injEq, Prod.mk.injEq] at h
          obtain ⟨rfl, rfl⟩ := h
          simp [encode, Value.wellFormed, Value.depth, List.length_take, Nat.min_eq_left long, inRange]
        · simp at h
      · split at h
        · rename_i ok
          simp only [Bool.and_eq_true, decide_eq_true_eq] at ok
          simp only [Option.some.injEq, Prod.mk.injEq] at h
          obtain ⟨rfl, rfl⟩ := h
          simp [encode, Value.wellFormed, Value.depth, List.length_take, Nat.min_eq_left ok.1, inRange, ok.2]
        · simp at h
      · split at h
        · rename_i items last readItems
          simp only [Option.some.injEq, Prod.mk.injEq] at h
          obtain ⟨rfl, rfl⟩ := h
          obtain ⟨rfl, length, good⟩ :=
            sequence_sound (write := encode) (fun b a r hr => ih b a r (by omega) hr) _ _ _ _ readItems
          have hDepthItems : depthItems items ≤ fuel :=
            (depthItems_le_iff items fuel).mpr fun x hx => (good x hx).2
          have hDepthCap : 1 + depthItems items ≤ maxCborDepth := by omega
          have hWfItems : wellFormedItems items = true :=
            (wellFormedItems_iff items).mpr fun x hx => (good x hx).1
          refine ⟨by simp [encode, encodeItems_eq_flatMap, length, List.append_assoc], ?_, ?_⟩
          · simp [Value.wellFormed, length, inRange, hDepthCap, hWfItems]
          · simp only [Value.depth]; omega
        · simp at h
      · split at h
        · rename_i entries last readEntries
          split at h
          · rename_i ascending
            simp only [Option.some.injEq, Prod.mk.injEq] at h
            obtain ⟨rfl, rfl⟩ := h
            have entrySound : ∀ bytes (e : Nat × Value) rest, entry (item fuel) bytes = some (e, rest) →
                bytes = (head 0 e.1 ++ encode e.2) ++ rest ∧
                  (e.1 < limit ∧ e.2.wellFormed = true ∧ e.2.depth ≤ fuel) := by
              intro bytes e rest readEntry
              simp only [entry] at readEntry
              split at readEntry
              · rename_i key afterKey readKey
                obtain ⟨rfl, -, keyRange⟩ := readHead_some readKey
                split at readEntry
                · rename_i value afterValue readValue
                  simp only [Option.some.injEq, Prod.mk.injEq] at readEntry
                  obtain ⟨rfl, rfl⟩ := readEntry
                  obtain ⟨rfl, valueGood, valueDepth⟩ := ih _ _ _ (by omega) readValue
                  simp [keyRange, valueGood, valueDepth]
                · simp at readEntry
              · simp at readEntry
            obtain ⟨rfl, length, good⟩ := sequence_sound entrySound _ _ _ _ readEntries
            have hDepthEntries : depthEntries entries ≤ fuel :=
              (depthEntries_le_iff entries fuel).mpr fun e he => (good e he).2.2
            have hDepthCap : 1 + depthEntries entries ≤ maxCborDepth := by omega
            have hWfEntries : wellFormedEntries entries = true :=
              (wellFormedEntries_iff entries).mpr fun e he => ⟨(good e he).1, (good e he).2.1⟩
            refine ⟨by simp [encode, encodeEntries_eq_flatMap, length, List.append_assoc], ?_, ?_⟩
            · simp [Value.wellFormed, length, inRange, hDepthCap, ascending, hWfEntries]
            · simp only [Value.depth]; omega
          · simp at h
        · simp at h
      · simp at h

/-! ## The encoding is canonical -/

/-- A well-formed value is read back from its encoding. -/
theorem decode_encode (v : Value) (wf : v.wellFormed = true) : decode (encode v) = some v := by
  have read := item_encode v maxCborDepth [] wf (Value.depth_le_of_wellFormed wf)
  rw [List.append_nil] at read
  simp [decode, read]

/-- Bytes that decode to a value are exactly that value's encoding, so
re-encoding what was read never changes an identifier. -/
theorem encode_of_decode {bytes : Bytes} {v : Value} (h : decode bytes = some v) :
    encode v = bytes := by
  unfold decode at h
  split at h
  · rename_i value read
    simp only [Option.some.injEq] at h
    subst h
    simpa using (item_sound _ _ _ _ (Nat.le_refl _) read).1.symm
  · simp at h

/-- A decoded value is well-formed (including `v.depth ≤ maxCborDepth`). -/
theorem wellFormed_of_decode {bytes : Bytes} {v : Value} (h : decode bytes = some v) :
    v.wellFormed = true := by
  unfold decode at h
  split at h
  · rename_i value read
    simp only [Option.some.injEq] at h
    subst h
    exact (item_sound _ _ _ _ (Nat.le_refl _) read).2.1
  · simp at h

/-- `decode` accepts exactly the encodings of well-formed values. -/
theorem decode_eq_some_iff (bytes : Bytes) (v : Value) :
    decode bytes = some v ↔ v.wellFormed = true ∧ encode v = bytes := by
  constructor
  · intro h
    exact ⟨wellFormed_of_decode h, encode_of_decode h⟩
  · rintro ⟨wf, rfl⟩
    exact decode_encode v wf

/-- Different well-formed values have different encodings. -/
theorem encode_injective {v w : Value} (hv : v.wellFormed = true) (hw : w.wellFormed = true)
    (same : encode v = encode w) : v = w := by
  have read := decode_encode v hv
  rw [same, decode_encode w hw] at read
  exact (Option.some.inj read).symm

/-- No encoding is a proper prefix of another: if two encodings followed by
anything agree, the values agree and so does what follows. Items written one
after another are therefore read back one way only. -/
theorem encode_append_injective {v w : Value} {rest rest' : Bytes} (hv : v.wellFormed = true)
    (hw : w.wellFormed = true) (same : encode v ++ rest = encode w ++ rest') :
    v = w ∧ rest = rest' := by
  have readV := item_encode v maxCborDepth rest hv (Value.depth_le_of_wellFormed hv)
  have readW := item_encode w maxCborDepth rest' hw (Value.depth_le_of_wellFormed hw)
  rw [same, readW] at readV
  simp only [Option.some.injEq, Prod.mk.injEq] at readV
  exact ⟨readV.1.symm, readV.2.symm⟩

/-- A value has one byte string: two inputs that decode to the same value are
the same bytes. -/
theorem decode_unique {a b : Bytes} {v : Value} (ha : decode a = some v) (hb : decode b = some v) :
    a = b := by
  rw [← encode_of_decode ha, ← encode_of_decode hb]

/-- A chain of `fuel` nested 1-element array headers (`0x81`) exhausts `item fuel`
regardless of what follows. -/
theorem item_rejects_nested_arrays : ∀ (fuel : Nat) (rest : Bytes),
    item fuel (List.replicate fuel 0x81 ++ rest) = none
  | 0, _ => rfl
  | fuel + 1, rest => by
    have hHead : readHead (0x81 :: (List.replicate fuel 0x81 ++ rest)) =
        some (4, 1, List.replicate fuel 0x81 ++ rest) := rfl
    simp only [List.replicate_succ, List.cons_append, item, hHead, sequence,
      item_rejects_nested_arrays fuel rest]

/-- **Bounded CBOR Nesting Depth (`decode_rejects_excessive_depth`):**
`decode` refuses any CBOR structure nested beyond `maxCborDepth` (32) levels:
1. No byte string can decode to any `v : Value` with `maxCborDepth < v.depth`.
2. Both the minimal over-depth chain `List.replicate maxCborDepth 0x81 ++ [0x00]`
   (depth 33) and `List.replicate (maxCborDepth + 1) 0x81 ++ [0x00]` (depth 34)
   decode to `none`. -/
theorem decode_rejects_excessive_depth :
    (∀ (bytes : Bytes) (v : Value), maxCborDepth < v.depth → decode bytes ≠ some v) ∧
    decode (List.replicate maxCborDepth 0x81 ++ [0x00]) = none ∧
    decode (List.replicate (maxCborDepth + 1) 0x81 ++ [0x00]) = none := by
  refine ⟨?_, ?_, ?_⟩
  · intro bytes v hDeep hDec
    have hLe := Value.depth_le_of_wellFormed (wellFormed_of_decode hDec)
    omega
  · simp [decode, item_rejects_nested_arrays maxCborDepth [0x00]]
  · have hEq : List.replicate (maxCborDepth + 1) (0x81 : UInt8) ++ [0x00] =
        List.replicate maxCborDepth 0x81 ++ (0x81 :: [0x00]) := by
      rw [List.replicate_succ', List.append_assoc, List.singleton_append]
    rw [hEq]
    simp [decode, item_rejects_nested_arrays maxCborDepth (0x81 :: [0x00])]

end Terrane.Cbor
