import Terrane.Wire

/-!
# The HTTP protocol: bodies

The bytes of every request and response body the gateway composes or reads.
Routes are in `Terrane.Wire`; this module is the other half of the same
namespace.

```text
has request           [bytes id, ...]
has response          bytes bitmap (LSB-first, exact bit length)
presign request       [[bytes pack id, uint offset, uint length], ...]
presign response      [[] | [text url, uint expires], ...]
catalog entry         [bytes key, bytes contentId, bytes variantId, bytes metadata]
catalog scan          [[[bytes key, bytes contentId, bytes variantId, bytes metadata], ...], [] | [bytes nextAfter]]
manifest summary      [uint epoch, uint seq, bytes hotcacheDigest, uint snapshotSeq, [] | [uint tsNow]]
pack, index, wal,     the canonical bytes of each object
endorse, recall
```

All structured bodies are canonical CBOR (`Terrane.Cbor`).

Theorems:

* `decodeWith_encode`: a body written as a well-formed value is read back.
* `ids_roundtrip`, `ranges_roundtrip`, `links_roundtrip`,
  `catalogRow_roundtrip`, `catalogScan_roundtrip`, `manifestSummary_roundtrip`,
  `bits_roundtrip`, `bitsOf_sound`: every body's canonical CBOR round-trips.
* `Bitmap.bits_byte`, `Bitmap.unpack_pack`: bits are read back from their bytes.
-/

namespace Terrane.Wire

open Terrane.Cbor (Value)

/-! ## Bodies -/

def decodeWith {α : Type} (read : Value → Option α) (bytes : Bytes) : Option α :=
  (Cbor.decode bytes).bind read

theorem decodeWith_encode {α : Type} {write : α → Value} {read : Value → Option α}
    (inverse : ∀ a, read (write a) = some a) (a : α) (wf : (write a).wellFormed = true) :
    decodeWith read (Cbor.encode (write a)) = some a := by
  simp [decodeWith, Cbor.decode_encode _ wf, inverse]

def idsValue (ids : List Digest) : Value :=
  .array (ids.map fun id => .bytes id.bytes)

def idOf : Value → Option Digest
  | .bytes content => some ⟨content⟩
  | _ => none

def idsOf : Value → Option (List Digest)
  | .array items => each idOf items
  | _ => none

theorem ids_roundtrip (ids : List Digest) : idsOf (idsValue ids) = some ids := by
  simp only [idsValue, idsOf]
  exact each_map ids fun _ _ => rfl

/-- One byte range of one pack. -/
structure Range where
  pack : Digest
  offset : Nat
  length : Nat
  deriving DecidableEq, Repr

def rangeValue (range : Range) : Value :=
  .array [.bytes range.pack.bytes, .uint range.offset, .uint range.length]

def rangeOf : Value → Option Range
  | .array [.bytes pack, .uint offset, .uint length] => some ⟨⟨pack⟩, offset, length⟩
  | _ => none

def rangesValue (ranges : List Range) : Value :=
  .array (ranges.map rangeValue)

def rangesOf : Value → Option (List Range)
  | .array items => each rangeOf items
  | _ => none

theorem ranges_roundtrip (ranges : List Range) : rangesOf (rangesValue ranges) = some ranges := by
  simp only [rangesValue, rangesOf]
  exact each_map ranges fun _ _ => rfl

/-- A short-lived URL for reading one pack straight from the bucket. -/
structure Link where
  url : Bytes
  expires : Nat
  deriving DecidableEq, Repr

def linkValue : Option Link → Value
  | none => .array []
  | some link => .array [.text link.url, .uint link.expires]

def linkOf : Value → Option (Option Link)
  | .array [] => some none
  | .array [.text url, .uint expires] => some (some ⟨url, expires⟩)
  | _ => none

def linksValue (links : List (Option Link)) : Value :=
  .array (links.map linkValue)

def linksOf : Value → Option (List (Option Link))
  | .array items => each linkOf items
  | _ => none

theorem links_roundtrip (links : List (Option Link)) : linksOf (linksValue links) = some links := by
  simp only [linksValue, linksOf]
  exact each_map links fun link _ => by cases link <;> rfl

/-! ## Catalog Lookup, Prefix Scan, and Manifest Summary Bodies -/

/-- One resolved catalog entry returned by `catalogGet` or `catalogScan`. -/
structure CatalogRow where
  key : Bytes
  contentId : Digest
  variantId : Digest
  metadata : Bytes
  deriving DecidableEq, Repr

def catalogRowValue (row : CatalogRow) : Value :=
  .array [.bytes row.key, .bytes row.contentId.bytes, .bytes row.variantId.bytes, .bytes row.metadata]

def catalogRowOf : Value → Option CatalogRow
  | .array [.bytes key, .bytes cid, .bytes vid, .bytes metaBytes] =>
    some ⟨key, ⟨cid⟩, ⟨vid⟩, metaBytes⟩
  | _ => none

theorem catalogRow_roundtrip (row : CatalogRow) :
    catalogRowOf (catalogRowValue row) = some row := by
  cases row; rfl

/-- Encodes one page of a `catalogScan` response along with its optional keyset
pagination cursor `nextAfter`: `[rows, [] | [bytes nextAfter]]`. -/
def catalogScanValue (rows : List CatalogRow) (nextAfter : Option Bytes) : Value :=
  let cursorVal : Value := match nextAfter with | none => .array [] | some k => .array [.bytes k]
  .array [.array (rows.map catalogRowValue), cursorVal]

/-- Decodes one page of a `catalogScan` response `(rows, nextAfter)`. -/
def catalogScanOf : Value → Option (List CatalogRow × Option Bytes)
  | .array [.array items, .array []] => (each catalogRowOf items).map fun rows => (rows, none)
  | .array [.array items, .array [.bytes k]] => (each catalogRowOf items).map fun rows => (rows, some k)
  | _ => none

theorem catalogScan_roundtrip (rows : List CatalogRow) (nextAfter : Option Bytes) :
    catalogScanOf (catalogScanValue rows nextAfter) = some (rows, nextAfter) := by
  cases nextAfter <;>
    simp [catalogScanValue, catalogScanOf, each_map rows fun row _ => catalogRow_roundtrip row]

/-- Summary returned by `GET /v1/<domain>/catalog/_manifest`: current L1
manifest epoch/seq, Hotcache digest, Snapshot seq, and optional verified Timestamp time. -/
structure ManifestSummary where
  epoch : Nat
  seq : Nat
  hotcacheDigest : Digest
  snapshotSeq : Nat
  timestampNow : Option Nat
  deriving DecidableEq, Repr

def manifestSummaryValue (m : ManifestSummary) : Value :=
  let tsVal : Value := match m.timestampNow with | none => .array [] | some t => .array [.uint t]
  .array [.uint m.epoch, .uint m.seq, .bytes m.hotcacheDigest.bytes, .uint m.snapshotSeq, tsVal]

def manifestSummaryOf : Value → Option ManifestSummary
  | .array [.uint epoch, .uint seq, .bytes hc, .uint snapSeq, .array []] =>
    some ⟨epoch, seq, ⟨hc⟩, snapSeq, none⟩
  | .array [.uint epoch, .uint seq, .bytes hc, .uint snapSeq, .array [.uint ts]] =>
    some ⟨epoch, seq, ⟨hc⟩, snapSeq, some ts⟩
  | _ => none

theorem manifestSummary_roundtrip (m : ManifestSummary) :
    manifestSummaryOf (manifestSummaryValue m) = some m := by
  cases m with
  | mk e s h ss ts => cases ts <;> rfl

/-! ## The `has` bitmap -/

namespace Bitmap

def weigh : List Bool → Nat
  | [] => 0
  | bit :: rest => bit.toNat + 2 * weigh rest

def byte (bits : List Bool) : UInt8 :=
  UInt8.ofNat (weigh bits)

def pack : List Bool → Bytes
  | a :: b :: c :: d :: e :: f :: g :: h :: rest => byte [a, b, c, d, e, f, g, h] :: pack rest
  | [] => []
  | short => [byte short]

def bits (b : UInt8) : List Bool :=
  (List.range 8).map fun i => b.toNat / 2 ^ i % 2 == 1

def unpack (count : Nat) (bytes : Bytes) : List Bool :=
  (bytes.flatMap bits).take count

theorem bits_byte (a b c d e f g h : Bool) :
    bits (byte [a, b, c, d, e, f, g, h]) = [a, b, c, d, e, f, g, h] := by
  cases a <;> cases b <;> cases c <;> cases d <;> cases e <;> cases f <;> cases g <;> cases h <;>
    decide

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

def bitsValue (present : List Bool) : Value :=
  .bytes (Bitmap.pack present)

def bitsOf (count : Nat) : Value → Option (List Bool)
  | .bytes content =>
    let present := Bitmap.unpack count content
    if present.length = count ∧ Bitmap.pack present = content then some present else none
  | _ => none

theorem bits_roundtrip (present : List Bool) :
    bitsOf present.length (bitsValue present) = some present := by
  simp [bitsValue, bitsOf, Bitmap.unpack_pack]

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
