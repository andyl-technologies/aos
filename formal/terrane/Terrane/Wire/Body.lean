import Terrane.Wire

/-!
# The HTTP protocol: bodies

The bytes of every request and response body the gateway composes or reads.
Routes are in `Terrane.Wire`; this module is the other half of the same
namespace.

```text
has request        [bytes id, ...]
has response       bytes bitmap: bit (i mod 8) of byte (i / 8), least
                   significant first, is set when id i is resolvable
presign request    [[bytes pack id, uint offset, uint length], ...]
presign response   [[] | [text url, uint expires], ...]   one per range
ref listing        [[[text component, ...], bytes commit id], ...]
pack, index        the object's bytes
ref GET, ref PUT   the ref record's bytes (`Format.RefRecord`)
```

The structured bodies are canonical CBOR (`Terrane.Cbor`). A digest of the
wrong length in a request names nothing and is answered as absent. The
reader of a `has` response is given the number of identifiers it asked
about, and refuses a bitmap of another length or with a padding bit set.

An implementer must: write each body with the `...Value` function and
`Cbor.encode`; read with strict CBOR decoding and the `...Of` function;
check every pack and index it receives against the identifier it asked for.

Theorems:

* `decodeWith_encode`: a body written as a well-formed value is read back.
* `ids_roundtrip`, `ranges_roundtrip`, `links_roundtrip`,
  `listing_roundtrip`, `bits_roundtrip`, `bitsOf_sound`: each body's value is
  read back, and `bitsOf` accepts only canonical bitmaps of exact bit length.
* `Bitmap.bits_byte`, `Bitmap.unpack_pack`: bits are read back from their
  bytes.
-/

namespace Terrane.Wire

open Terrane.Cbor (Value)

/-! ## Bodies -/

/-- Reads a CBOR body with `read`. -/
def decodeWith {α : Type} (read : Value → Option α) (bytes : Bytes) : Option α :=
  (Cbor.decode bytes).bind read

/-- A body written as a well-formed value is read back by a reader that
inverts the writer. -/
theorem decodeWith_encode {α : Type} {write : α → Value} {read : Value → Option α}
    (inverse : ∀ a, read (write a) = some a) (a : α) (wf : (write a).wellFormed = true) :
    decodeWith read (Cbor.encode (write a)) = some a := by
  simp [decodeWith, Cbor.decode_encode _ wf, inverse]

/-- The body of a `has` request: the identifiers asked about. -/
def idsValue (ids : List Digest) : Value :=
  .array (ids.map fun id => .bytes id.bytes)

/-- Reads one identifier. -/
def idOf : Value → Option Digest
  | .bytes content => some ⟨content⟩
  | _ => none

/-- Reads the body of a `has` request. -/
def idsOf : Value → Option (List Digest)
  | .array items => each idOf items
  | _ => none

/-- The identifiers of a `has` request are read back. -/
theorem ids_roundtrip (ids : List Digest) : idsOf (idsValue ids) = some ids := by
  simp only [idsValue, idsOf]
  exact each_map ids fun _ _ => rfl

/-- One byte range of one pack. -/
structure Range where
  /-- The pack. -/
  pack : Digest
  /-- The first byte wanted. -/
  offset : Nat
  /-- The number of bytes wanted. -/
  length : Nat
  deriving DecidableEq, Repr

/-- A range: pack identifier, offset, length. -/
def rangeValue (range : Range) : Value :=
  .array [.bytes range.pack.bytes, .uint range.offset, .uint range.length]

/-- Reads a range. -/
def rangeOf : Value → Option Range
  | .array [.bytes pack, .uint offset, .uint length] => some ⟨⟨pack⟩, offset, length⟩
  | _ => none

/-- The body of a `presign` request. -/
def rangesValue (ranges : List Range) : Value :=
  .array (ranges.map rangeValue)

/-- Reads the body of a `presign` request. -/
def rangesOf : Value → Option (List Range)
  | .array items => each rangeOf items
  | _ => none

/-- The ranges of a `presign` request are read back. -/
theorem ranges_roundtrip (ranges : List Range) : rangesOf (rangesValue ranges) = some ranges := by
  simp only [rangesValue, rangesOf]
  exact each_map ranges fun _ _ => rfl

/-- A short-lived URL for reading one pack straight from the bucket. The
caller sends its byte range in a `Range` header. -/
structure Link where
  /-- The URL. -/
  url : Bytes
  /-- The time, in seconds, after which the bucket refuses the URL. -/
  expires : Nat
  deriving DecidableEq, Repr

/-- The answer for one range: the empty array when the pack is absent, else
the URL and its expiry. -/
def linkValue : Option Link → Value
  | none => .array []
  | some link => .array [.text link.url, .uint link.expires]

/-- Reads the answer for one range. -/
def linkOf : Value → Option (Option Link)
  | .array [] => some none
  | .array [.text url, .uint expires] => some (some ⟨url, expires⟩)
  | _ => none

/-- The body of a `presign` response: one answer per range, in order. -/
def linksValue (links : List (Option Link)) : Value :=
  .array (links.map linkValue)

/-- Reads the body of a `presign` response. -/
def linksOf : Value → Option (List (Option Link))
  | .array items => each linkOf items
  | _ => none

/-- The answers of a `presign` response are read back. -/
theorem links_roundtrip (links : List (Option Link)) : linksOf (linksValue links) = some links := by
  simp only [linksValue, linksOf]
  exact each_map links fun link _ => by cases link <;> rfl

/-- One row of a ref listing: the name's components and the commit. -/
def rowValue (row : Path × Digest) : Value :=
  .array [.array (row.1.map .text), .bytes row.2.bytes]

/-- Reads one text item. -/
def textOf : Value → Option Bytes
  | .text content => some content
  | _ => none

/-- Reads one row of a ref listing. -/
def rowOf : Value → Option (Path × Digest)
  | .array [.array components, .bytes commit] =>
    (each textOf components).map fun name => (name, ⟨commit⟩)
  | _ => none

/-- The body of a ref listing. -/
def listingValue (rows : List (Path × Digest)) : Value :=
  .array (rows.map rowValue)

/-- Reads the body of a ref listing. -/
def listingOf : Value → Option (List (Path × Digest))
  | .array items => each rowOf items
  | _ => none

/-- The rows of a ref listing are read back. -/
theorem listing_roundtrip (rows : List (Path × Digest)) :
    listingOf (listingValue rows) = some rows := by
  simp only [listingValue, listingOf]
  refine each_map rows fun row _ => ?_
  have name := each_map (write := Value.text) (one := textOf) row.1 fun _ _ => rfl
  simp [rowValue, rowOf, name]

/-! ## The `has` bitmap -/

namespace Bitmap

/-- The number whose binary digits, least significant first, are `bits`. -/
def weigh : List Bool → Nat
  | [] => 0
  | bit :: rest => bit.toNat + 2 * weigh rest

/-- Up to eight bits as one byte, the first bit least significant. -/
def byte (bits : List Bool) : UInt8 :=
  UInt8.ofNat (weigh bits)

/-- Bits as bytes, eight to a byte. A final group of fewer than eight is
padded with zero bits. -/
def pack : List Bool → Bytes
  | a :: b :: c :: d :: e :: f :: g :: h :: rest => byte [a, b, c, d, e, f, g, h] :: pack rest
  | [] => []
  | short => [byte short]

/-- The eight bits of a byte, least significant first. -/
def bits (b : UInt8) : List Bool :=
  (List.range 8).map fun i => b.toNat / 2 ^ i % 2 == 1

/-- The first `count` bits of some bytes. -/
def unpack (count : Nat) (bytes : Bytes) : List Bool :=
  (bytes.flatMap bits).take count

/-- A full byte is read back as its eight bits. -/
theorem bits_byte (a b c d e f g h : Bool) :
    bits (byte [a, b, c, d, e, f, g, h]) = [a, b, c, d, e, f, g, h] := by
  cases a <;> cases b <;> cases c <;> cases d <;> cases e <;> cases f <;> cases g <;> cases h <;>
    decide

/-- Bits are read back from their bytes, given their count. -/
theorem unpack_pack : ∀ bits : List Bool, unpack bits.length (pack bits) = bits
  | a :: b :: c :: d :: e :: f :: g :: h :: rest => by
    have ih := unpack_pack rest
    simp only [unpack] at ih
    simp [pack, unpack, bits_byte, ih]
  | [] => rfl
  | [a] => by cases a <;> decide
  | [a, b] => by cases a <;> cases b <;> decide
  | [a, b, c] => by cases a <;> cases b <;> cases c <;> decide
  | [a, b, c, d] => by cases a <;> cases b <;> cases c <;> cases d <;> decide
  | [a, b, c, d, e] => by cases a <;> cases b <;> cases c <;> cases d <;> cases e <;> decide
  | [a, b, c, d, e, f] => by
    cases a <;> cases b <;> cases c <;> cases d <;> cases e <;> cases f <;> decide
  | [a, b, c, d, e, f, g] => by
    cases a <;> cases b <;> cases c <;> cases d <;> cases e <;> cases f <;> cases g <;> decide

end Bitmap

/-- The body of a `has` response: the bitmap as one byte string. -/
def bitsValue (present : List Bool) : Value :=
  .bytes (Bitmap.pack present)

/-- Reads the body of a `has` response for a request of `count`
identifiers. Refuses bytes that are not the bitmap of exactly `count` bits:
a wrong length or a padding bit that is set. -/
def bitsOf (count : Nat) : Value → Option (List Bool)
  | .bytes content =>
    let present := Bitmap.unpack count content
    if present.length = count ∧ Bitmap.pack present = content then some present else none
  | _ => none

/-- The bitmap of a `has` response is read back. -/
theorem bits_roundtrip (present : List Bool) :
    bitsOf present.length (bitsValue present) = some present := by
  simp [bitsValue, bitsOf, Bitmap.unpack_pack]

/-- Every CBOR value accepted by `bitsOf count` is the canonical bitmap encoding
of a bit list of exact length `count` (no trailing padding bits or length
mismatches). -/
theorem bitsOf_sound {count : Nat} {v : Value} {present : List Bool}
    (parsed : bitsOf count v = some present) :
    v = bitsValue present ∧ present.length = count := by
  cases v with
  | bytes content =>
    simp only [bitsOf] at parsed
    split at parsed
    · next hOk =>
      cases parsed
      exact ⟨by simp [bitsValue, hOk.2], hOk.1⟩
    · cases parsed
  | _ => simp [bitsOf] at parsed

end Terrane.Wire
