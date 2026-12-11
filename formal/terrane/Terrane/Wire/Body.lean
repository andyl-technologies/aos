import Terrane.Wire
import Terrane.Format.Layout
import Terrane.Provenance.Router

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

/-! ## Canonical CBOR Request Layouts (`recallRequestLayout`, `selectorLayout`) -/

/-- Canonical CBOR layout for `POST /v1/<domain>/provenance/recall`:
`[RecallEntry, [] | [Authz.RootBlock]]`, binding any `.tokenId` root witness
directly into the HTTP request body covered by `Envelope.bodyHash`. -/
def recallRequestLayout : Format.Layout (Provenance.RecallEntry × Option Authz.RootBlock) where
  toValue pair :=
    let rootVal : Value := match pair.2 with
      | none => .array []
      | some root => .array [Format.Token.rootValue root]
    .array [Provenance.recallEntryLayout.toValue pair.1, rootVal]
  fromValue
    | .array [entryV, .array []] =>
      (Provenance.recallEntryLayout.fromValue entryV).map fun e => (e, none)
    | .array [entryV, .array [rootV]] =>
      (Provenance.recallEntryLayout.fromValue entryV).bind fun e =>
        (Format.Token.rootOf rootV).bind fun root =>
          if rootV.wellFormed && (Format.Token.rootValue root).wellFormed &&
              Cbor.encode (Format.Token.rootValue root) == Cbor.encode rootV then
            some (e, some root)
          else none
    | _ => none

/-- `recallRequestLayout` is exact: every decoded value re-encodes to the exact
input CBOR value. -/
theorem recallRequestLayout_exact : recallRequestLayout.Exact := by
  intro v pair hFrom
  cases v with
  | array xs =>
    cases xs with
    | cons entryV rest =>
      cases rest with
      | cons rootArr tail =>
        cases tail with
        | nil =>
          cases rootArr with
          | array ys =>
            cases ys with
            | nil =>
              simp only [recallRequestLayout, Option.map_eq_some_iff] at hFrom
              obtain ⟨e, he, rfl⟩ := hFrom
              have hE := Provenance.recallEntryLayout_exact entryV e he
              simp [recallRequestLayout, hE]
            | cons rootV ys' =>
              cases ys' with
              | nil =>
                simp only [recallRequestLayout, Option.bind_eq_some_iff] at hFrom
                obtain ⟨e, he, root, _, hIf⟩ := hFrom
                split at hIf
                · rename_i hCond
                  cases hIf
                  simp only [Bool.and_eq_true, beq_iff_eq] at hCond
                  have hE := Provenance.recallEntryLayout_exact entryV e he
                  have hR := Cbor.encode_injective hCond.1.2 hCond.1.1 hCond.2
                  simp [recallRequestLayout, hE, hR]
                · cases hIf
              | cons _ _ => simp [recallRequestLayout] at hFrom
          | _ => simp [recallRequestLayout] at hFrom
        | cons _ _ => simp [recallRequestLayout] at hFrom
      | nil => simp [recallRequestLayout] at hFrom
    | nil => simp [recallRequestLayout] at hFrom
  | _ => simp [recallRequestLayout] at hFrom

/-- Canonical CBOR encoding of a recall request `(entry, root?)`. -/
def encodeRecallRequest (req : Provenance.RecallEntry × Option Authz.RootBlock) : Bytes :=
  recallRequestLayout.encode req

/-- Strict canonical CBOR decoding of a recall request `(entry, root?)`. -/
def decodeRecallRequest (bs : Bytes) : Option (Provenance.RecallEntry × Option Authz.RootBlock) :=
  recallRequestLayout.decode bs

/-- Exact roundtrip characterization of `decodeRecallRequest`. -/
theorem decodeRecallRequest_eq_some_iff {bs : Bytes}
    {req : Provenance.RecallEntry × Option Authz.RootBlock} :
    decodeRecallRequest bs = some req ↔
      recallRequestLayout.Valid req ∧ encodeRecallRequest req = bs :=
  recallRequestLayout.decode_eq_some_iff recallRequestLayout_exact bs req

/-- Canonical CBOR encoding of `Provenance.TrustScope`. -/
def trustScopeValue : Provenance.TrustScope → Value
  | .origin => .uint 0
  | .endorsed => .uint 1
  | .localPolicy => .uint 2

/-- Strict canonical CBOR decoding of `Provenance.TrustScope`. -/
def trustScopeOf : Value → Option Provenance.TrustScope
  | .uint 0 => some .origin
  | .uint 1 => some .endorsed
  | .uint 2 => some .localPolicy
  | _ => none

private theorem trustScopeOf_exact :
    ∀ (v : Value) (s : Provenance.TrustScope), trustScopeOf v = some s → trustScopeValue s = v
  | .uint 0, _, h => by cases h; rfl
  | .uint 1, _, h => by cases h; rfl
  | .uint 2, _, h => by cases h; rfl
  | .uint (_ + 3), _, h => by simp [trustScopeOf] at h
  | .bytes _, _, h | .text _, _, h | .array _, _, h | .map _, _, h => by simp [trustScopeOf] at h

/-- Canonical CBOR encoding of `Provenance.ScopedLabel`. -/
def scopedLabelValue (l : Provenance.ScopedLabel) : Value :=
  .array [trustScopeValue l.scope, .bytes l.key, .bytes l.value]

/-- Strict canonical CBOR decoding of `Provenance.ScopedLabel`. -/
def scopedLabelOf : Value → Option Provenance.ScopedLabel
  | .array [sV, .bytes k, .bytes v] =>
    (trustScopeOf sV).map fun s => ⟨s, k, v⟩
  | _ => none

private theorem scopedLabelOf_exact (v : Value) (l : Provenance.ScopedLabel)
    (h : scopedLabelOf v = some l) : scopedLabelValue l = v := by
  unfold scopedLabelOf at h
  split at h
  · rename_i sV k val
    simp only [Option.map_eq_some_iff] at h
    obtain ⟨s, hs, rfl⟩ := h
    simp [scopedLabelValue, trustScopeOf_exact sV s hs]
  · cases h

private theorem each_exact {α : Type} {toV : α → Value} {ofV : Value → Option α}
    (hEx : ∀ v x, ofV v = some x → toV x = v) :
    ∀ (vs : List Value) (xs : List α), each ofV vs = some xs → xs.map toV = vs
  | [], xs, h => by simp [each] at h; subst h; rfl
  | v :: vs, xs, h => by
    simp only [each] at h
    cases hv : ofV v with
    | none => rw [hv] at h; simp at h
    | some head =>
      cases hvs : each ofV vs with
      | none => rw [hv, hvs] at h; simp at h
      | some tail =>
        rw [hv, hvs] at h
        cases h
        simp [hEx v head hv, each_exact hEx vs tail hvs]

/-- Canonical CBOR encoding of `Provenance.Tier`. -/
def tierValue (t : Provenance.Tier) : Value :=
  .array [
    .bytes t.name,
    .array (t.requiredLabels.map scopedLabelValue),
    .uint t.priority,
    .uint (if t.allowFallbackOnMiss then 1 else 0),
    .uint (if t.allowFallbackOnRecall then 1 else 0)
  ]

/-- Strict canonical CBOR decoding of `Provenance.Tier`. -/
def tierOf : Value → Option Provenance.Tier
  | .array [.bytes name, .array lbls, .uint prio, .uint miss, .uint rec] =>
    if (miss == 0 || miss == 1) && (rec == 0 || rec == 1) then
      (each scopedLabelOf lbls).map fun ls =>
        ⟨name, ls, prio, miss == 1, rec == 1⟩
    else none
  | _ => none

private theorem tierOf_exact (v : Value) (t : Provenance.Tier)
    (h : tierOf v = some t) : tierValue t = v := by
  unfold tierOf at h
  split at h
  · rename_i name lbls prio miss rec
    split at h
    · rename_i hBools
      simp only [Option.map_eq_some_iff] at h
      obtain ⟨ls, hLs, rfl⟩ := h
      simp only [Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq] at hBools
      have hM : (if miss = 1 then 1 else 0) = miss := by
        rcases hBools.1 with rfl | rfl <;> rfl
      have hR : (if rec = 1 then 1 else 0) = rec := by
        rcases hBools.2 with rfl | rfl <;> rfl
      simp [tierValue, each_exact scopedLabelOf_exact lbls ls hLs, hM, hR]
    · cases h
  · cases h

/-- Canonical CBOR encoding of `Provenance.FreshnessMode`. -/
def freshnessModeValue : Provenance.FreshnessMode → Value
  | .monotonic => .array [.uint 0]
  | .strict maxAge => .array [.uint 1, .uint maxAge]

/-- Strict canonical CBOR decoding of `Provenance.FreshnessMode`. -/
def freshnessModeOf : Value → Option Provenance.FreshnessMode
  | .array [.uint 0] => some .monotonic
  | .array [.uint 1, .uint maxAge] => some (.strict maxAge)
  | _ => none

private theorem freshnessModeOf_exact (v : Value) (m : Provenance.FreshnessMode)
    (h : freshnessModeOf v = some m) : freshnessModeValue m = v := by
  unfold freshnessModeOf at h
  split at h
  · cases h; rfl
  · cases h; rfl
  · cases h

/-- Canonical CBOR layout for `Provenance.Selector`, carried on catalog
requests via `Request.selectorBytes` and bound into `Terrane-Proof` via
`Envelope.selectorHash`. -/
def selectorLayout : Format.Layout Provenance.Selector where
  toValue sel :=
    .array [
      .array (sel.tiers.map tierValue),
      .array (sel.requiredLocal.map scopedLabelValue),
      freshnessModeValue sel.freshness,
      .uint sel.localFloorSeq
    ]
  fromValue
    | .array [.array ts, .array ls, fmV, .uint floor] =>
      (each tierOf ts).bind fun tiers =>
        (each scopedLabelOf ls).bind fun local_ =>
          (freshnessModeOf fmV).map fun fm =>
            ⟨tiers, local_, fm, floor⟩
    | _ => none

/-- `selectorLayout` is exact: every decoded `Provenance.Selector` re-encodes
to the exact input CBOR value. -/
theorem selectorLayout_exact : selectorLayout.Exact := by
  intro v sel hFrom
  unfold selectorLayout at hFrom
  dsimp only at hFrom
  split at hFrom
  · rename_i ts ls fmV floor
    simp only [Option.bind_eq_some_iff, Option.map_eq_some_iff] at hFrom
    obtain ⟨tiers, hT, local_, hL, fm, hF, rfl⟩ := hFrom
    simp [selectorLayout, each_exact tierOf_exact ts tiers hT,
      each_exact scopedLabelOf_exact ls local_ hL, freshnessModeOf_exact fmV fm hF]
  · cases hFrom

/-- Maximum allowed byte length of an encoded `Terrane-Selector` header payload
(4 KiB), preventing oversized CBOR selector allocations before decoding. -/
def maxSelectorBytes : Nat := Format.Token.maxSelectorBytes

/-- Canonical CBOR encoding of a `Provenance.Selector`. -/
def encodeSelector (sel : Provenance.Selector) : Bytes :=
  selectorLayout.encode sel

/-- Strict canonical CBOR decoding of a `Provenance.Selector`, enforcing the
`maxSelectorBytes` pre-decode size bound. -/
def decodeSelector (bs : Bytes) : Option Provenance.Selector :=
  if bs.length ≤ maxSelectorBytes then selectorLayout.decode bs else none

/-- Encodes a `Provenance.Selector` into its full unpadded base64url
`Terrane-Selector` HTTP header value. -/
def encodeSelectorHeader (sel : Provenance.Selector) : Bytes :=
  Format.Token.selectorHeader (encodeSelector sel)

/-- Parses an unpadded base64url `Terrane-Selector` HTTP header value directly
into a canonical `Provenance.Selector` (enforcing `maxSelectorBytes` before
CBOR decoding). -/
def parseSelectorHeaderValue (headerVal : Bytes) : Option Provenance.Selector :=
  (Format.Token.parseSelectorHeader headerVal).bind decodeSelector

/-- Every valid `Provenance.Selector` whose canonical CBOR encoding fits within
`maxSelectorBytes` round-trips cleanly through `encodeSelectorHeader` /
`parseSelectorHeaderValue`. -/
theorem parseSelectorHeaderValue_encode {sel : Provenance.Selector}
    (hVal : selectorLayout.Valid sel)
    (hLen : (encodeSelector sel).length ≤ maxSelectorBytes) :
    parseSelectorHeaderValue (encodeSelectorHeader sel) = some sel := by
  have hPos : 0 < (encodeSelector sel).length := by
    simp [encodeSelector, Format.Layout.encode, selectorLayout, Cbor.encode, Cbor.head]
  unfold parseSelectorHeaderValue encodeSelectorHeader
  rw [Format.Token.parseSelectorHeader_selectorHeader hPos hLen]
  simp only [Option.bind_some, decodeSelector, hLen, ↓reduceIte]
  exact selectorLayout.decode_encode hVal

/-- Every successfully decoded selector respects `maxSelectorBytes`. -/
theorem decodeSelector_within_limit {bs : Bytes} {sel : Provenance.Selector}
    (h : decodeSelector bs = some sel) :
    bs.length ≤ maxSelectorBytes := by
  unfold decodeSelector at h
  split at h
  · assumption
  · cases h

/-- Exact roundtrip characterization of `decodeSelector`. -/
theorem decodeSelector_eq_some_iff {bs : Bytes} {sel : Provenance.Selector} :
    decodeSelector bs = some sel ↔
      bs.length ≤ maxSelectorBytes ∧ selectorLayout.Valid sel ∧ encodeSelector sel = bs := by
  unfold decodeSelector encodeSelector
  by_cases hLen : bs.length ≤ maxSelectorBytes
  · simp [hLen, selectorLayout.decode_eq_some_iff selectorLayout_exact]
  · simp [hLen]

/-! ## WAL Pack Upload Response, WAL Head, and Multi-Variant Catalog Layouts -/

/-- Canonical CBOR `Format.Layout` for `PUT /v1/<domain>/wal/<writer>/packs/<id>`
response bodies carrying the server-assigned 16-byte delta-pack nonce `[nonce16B]`. -/
def walPackPutResponseLayout : Format.Layout Bytes where
  toValue nonce := .array [.bytes nonce]
  fromValue
    | .array [.bytes nonce] =>
      if nonce.length = 16 then some nonce else none
    | _ => none

/-- `walPackPutResponseLayout` is exact. -/
theorem walPackPutResponseLayout_exact : walPackPutResponseLayout.Exact := by
  intro v nonce hFrom
  unfold walPackPutResponseLayout at hFrom
  dsimp only at hFrom
  split at hFrom
  · split at hFrom
    · cases hFrom; rfl
    · cases hFrom
  · cases hFrom

/-- Encodes a `PUT /v1/<domain>/wal/<writer>/packs/<id>` nonce response body. -/
def encodeWalPackPutResponse (nonce : Bytes) : Bytes :=
  walPackPutResponseLayout.encode nonce

/-- Decodes a `PUT /v1/<domain>/wal/<writer>/packs/<id>` nonce response body. -/
def decodeWalPackPutResponse (bs : Bytes) : Option Bytes :=
  walPackPutResponseLayout.decode bs

/-- Exact roundtrip characterization of `decodeWalPackPutResponse`. -/
theorem decodeWalPackPutResponse_eq_some_iff {bs nonce : Bytes} :
    decodeWalPackPutResponse bs = some nonce ↔
      walPackPutResponseLayout.Valid nonce ∧ encodeWalPackPutResponse nonce = bs :=
  walPackPutResponseLayout.decode_eq_some_iff walPackPutResponseLayout_exact bs nonce

/-- Canonical CBOR `Format.Layout` for `GET /v1/<domain>/wal/<writer>`
response bodies carrying `[nextSeq, expectedPrevWalHash]`. -/
def walHeadLayout : Format.Layout (Nat × Digest) where
  toValue p := .array [.uint p.1, Format.digestValue p.2]
  fromValue
    | .array [.uint nextSeq, hV] =>
      if 0 < nextSeq && nextSeq < Format.Keys.seqLimit then
        (Format.readDigest hV).map fun d => (nextSeq, d)
      else none
    | _ => none

/-- `walHeadLayout` is exact. -/
theorem walHeadLayout_exact : walHeadLayout.Exact := by
  intro v p hFrom
  unfold walHeadLayout at hFrom
  dsimp only at hFrom
  split at hFrom
  · split at hFrom
    · simp only [Option.map_eq_some_iff] at hFrom
      obtain ⟨d, hD, rfl⟩ := hFrom
      simp [walHeadLayout, Format.digestValue_of_readDigest hD]
    · cases hFrom
  · cases hFrom

/-- Encodes a `GET /v1/<domain>/wal/<writer>` WAL head response body. -/
def encodeWalHead (head : Nat × Digest) : Bytes :=
  walHeadLayout.encode head

/-- Decodes a `GET /v1/<domain>/wal/<writer>` WAL head response body. -/
def decodeWalHead (bs : Bytes) : Option (Nat × Digest) :=
  walHeadLayout.decode bs

/-- Exact roundtrip characterization of `decodeWalHead`. -/
theorem decodeWalHead_eq_some_iff {bs : Bytes} {head : Nat × Digest} :
    decodeWalHead bs = some head ↔
      walHeadLayout.Valid head ∧ encodeWalHead head = bs :=
  walHeadLayout.decode_eq_some_iff walHeadLayout_exact bs head

/-- One variant row returned by multi-variant `GET /v1/<domain>/catalog/<ns>/<key>?all=1`. -/
structure CatalogVariantRow where
  /-- Deterministic 32-byte variant identifier. -/
  variantId : Digest
  /-- Content-addressed payload digest (or `Wal.genesisHash` for tombstones). -/
  contentId : Digest
  /-- Whether this variant is `.live` or `.tombstone`. -/
  kind : EntryKind
  /-- Bounded effective attestation timestamp. -/
  attestedAt : Nat
  /-- Surface-specific metadata bytes. -/
  metadata : Bytes
  /-- Effective scoped provenance labels attached to this variant. -/
  labels : List Provenance.ScopedLabel
  deriving DecidableEq, Repr

private def entryKindOf : Nat → Option EntryKind
  | 0 => some .live
  | 1 => some .tombstone
  | _ => none

private theorem entryKindOf_exact {n : Nat} {k : EntryKind} (h : entryKindOf n = some k) :
    k.toNat = n := by
  match n with
  | 0 => cases h; rfl
  | 1 => cases h; rfl
  | _ + 2 => cases h

private def catalogVariantRowValue (r : CatalogVariantRow) : Cbor.Value :=
  .array [
    Format.digestValue r.variantId,
    Format.digestValue r.contentId,
    .uint r.kind.toNat,
    .uint r.attestedAt,
    .bytes r.metadata,
    .array (r.labels.map scopedLabelValue)
  ]

private def catalogVariantRowOf : Cbor.Value → Option CatalogVariantRow
  | .array [vidV, cidV, .uint kindNat, .uint att, .bytes meta_, .array labVs] =>
    (Format.readDigest vidV).bind fun vid =>
      (Format.readDigest cidV).bind fun cid =>
        (entryKindOf kindNat).bind fun kind =>
          (each scopedLabelOf labVs).map fun labs =>
            ⟨vid, cid, kind, att, meta_, labs⟩
  | _ => none

private theorem catalogVariantRowOf_exact :
    ∀ v r, catalogVariantRowOf v = some r → catalogVariantRowValue r = v := by
  intro v r h
  unfold catalogVariantRowOf at h
  split at h
  · rename_i vidV cidV kindNat att meta_ labVs
    simp only [Option.bind_eq_some_iff, Option.map_eq_some_iff] at h
    obtain ⟨vid, hVid, cid, hCid, kind, hKind, labs, hLabs, rfl⟩ := h
    simp [catalogVariantRowValue, Format.digestValue_of_readDigest hVid,
      Format.digestValue_of_readDigest hCid, entryKindOf_exact hKind,
      each_exact scopedLabelOf_exact labVs labs hLabs]
  · cases h

/-- Canonical CBOR `Format.Layout` for multi-variant
`GET /v1/<domain>/catalog/<ns>/<key>?all=1` response bodies carrying all
tier-admitted non-recalled variants for `(ns, key)`. -/
def catalogVariantsLayout : Format.Layout (List CatalogVariantRow) where
  toValue rows := .array (rows.map catalogVariantRowValue)
  fromValue
    | .array vs => each catalogVariantRowOf vs
    | _ => none

/-- `catalogVariantsLayout` is exact. -/
theorem catalogVariantsLayout_exact : catalogVariantsLayout.Exact := by
  intro v rows hFrom
  unfold catalogVariantsLayout at hFrom
  dsimp only at hFrom
  split at hFrom
  · rename_i vs
    simp [catalogVariantsLayout, each_exact catalogVariantRowOf_exact vs rows hFrom]
  · cases hFrom

/-- Encodes a multi-variant `catalogGet?all=1` response body. -/
def encodeCatalogVariants (rows : List CatalogVariantRow) : Bytes :=
  catalogVariantsLayout.encode rows

/-- Decodes a multi-variant `catalogGet?all=1` response body. -/
def decodeCatalogVariants (bs : Bytes) : Option (List CatalogVariantRow) :=
  catalogVariantsLayout.decode bs

/-- Exact roundtrip characterization of `decodeCatalogVariants`. -/
theorem decodeCatalogVariants_eq_some_iff {bs : Bytes} {rows : List CatalogVariantRow} :
    decodeCatalogVariants bs = some rows ↔
      catalogVariantsLayout.Valid rows ∧ encodeCatalogVariants rows = bs :=
  catalogVariantsLayout.decode_eq_some_iff catalogVariantsLayout_exact bs rows

end Terrane.Wire
