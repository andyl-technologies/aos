import Terrane.Base
import Terrane.Cbor
import Terrane.Ident
import Terrane.Store
import Terrane.Domains

/-!
# Store keys

A store is a set of keys in one bucket or one directory. This module is the
complete list of them: `Key` (and `CatalogKey`) has one constructor per kind
of key, `render` writes a key's text, and `parse` reads it back. A program
never builds a key any other way, and a key `parse` refuses is not part of
the store.

```text
STORE                                         the store record
PROBE/<nonce>                                 a per-invocation startup probe key
<domain>/packs/<aa>/<id>-<nonce>.pack         a pack
<domain>/packs/<aa>/<id>-<nonce>.idx          its index
gc/lease                                      the collector's lease
gc/trash/<domain>/<id>-<nonce>                a pack's tombstone
gc/trash-wal/<domain>/<writer>/<id>-<nonce>   a crashed-writer WAL delta pack tombstone

<domain>    public | private/<name>           (<name> obeys Domains.Domain.valid: 1..63 bytes of [a-z0-9.-], ≠ "public", validUtf8Name)
<id>        the pack identifier as 64 lowercase hexadecimal digits
<aa>        the first two of those digits
<nonce>     a 16-byte (128-bit) random nonce as 32 lowercase hexadecimal digits
<seq>       a sequence number (< 2^64) as exactly 20 decimal digits
```

Components are joined with `/`. The name of a private domain obeys the single
canonical `Domains.Domain.valid` predicate (1..63 bytes of `[a-z0-9.-]`,
distinct from `"public"`, and `validUtf8Name`), so it is valid UTF-8 with no
ASCII control characters and exactly one component; that is what makes the text
unambiguous. The pack identifier is written without the `blake3:` scheme so
that a key holds only characters every object store and filesystem accepts in
a name.

**Non-reusable pack keys and per-invocation probe keys.** Every pack upload
draws a fresh 128-bit random `<nonce>` shared by its `.pack`, `.idx`, and
`gc/trash/` keys. Even if identical pack bytes are re-uploaded with the same
content digest `<id>`, the new upload receives a distinct `<nonce>`, so an
unconditional S3 `DELETE` from a stale or delayed collector targeting an old
`<id>-<old_nonce>` can never delete the newly uploaded pack. Likewise, each
startup probe uses a fresh `PROBE/<nonce>` key so concurrent startups never
collide or delete each other's probe key.

**One domain, one prefix.** Everything a domain owns — its packs, indexes,
L0 WAL inboxes, L1 manifests, catalog artifacts, provenance metadata, and
compaction lease — lies under `public/` or `private/<name>/`, and nothing
else does. Tombstones lie under `gc/`, outside every domain's prefix. A
sequence number is below `2^64` (`Cbor.limit`) and written as 20 digits with
leading zeros, so numbered manifests, snapshots, and WAL segments sort as
text in numeric order. `Terrane.Format.KeyListing` defines the prefixes a
program lists by and proves what each listing returns.

**Key classes.** `Key.keyClass` gives the request discipline of
`Terrane.Store.KeyClass` for every key but `PROBE/<nonce>`. `PROBE/<nonce>`
has none: the startup probe creates it, swaps it, and deletes it, which no
class permits, and nothing else ever touches it.

`parse` reads a candidate key out of the components and accepts it only if
the key is valid and renders to the input byte for byte. It therefore
accepts exactly the texts `render` writes (`parse_eq_some_iff`).

## Theorems

* `number_digits`: a number is read back from its digits.
* `parse_eq_some_iff`: `parse` accepts exactly the renderings of valid keys.
* `parse_render`, `render_of_parse`: the two directions.
* `render_injective`: different valid keys have different texts.
* `keyClass_none_iff`: `PROBE` is the only key outside the key classes.
* `seq_order`: sequence numbers sort as text in numeric order.
-/

namespace Terrane.Format.Keys

open Terrane.Domains (Domain)

/-! ## Components -/

/-- `STORE`. -/
def storePart : Bytes := Ident.ascii "STORE"

/-- `PROBE`. -/
def probePart : Bytes := Ident.ascii "PROBE"

/-- `gc`, the first component of the collector's keys. -/
def gcPart : Bytes := Ident.ascii "gc"

/-- `lease`. -/
def leasePart : Bytes := Ident.ascii "lease"

/-- `trash`. -/
def trashPart : Bytes := Ident.ascii "trash"

/-- `trash-wal`, the tombstone area for crashed-writer WAL delta packs,
disjoint from main-store `gc/trash/`. -/
def trashWalPart : Bytes := Ident.ascii "trash-wal"

/-- `trash-meta`, the phase-1 tombstone area for immutable catalog metadata
artifacts (hotcache, hotcache shards, pack-dir nodes). -/
def trashMetaPart : Bytes := Ident.ascii "trash-meta"

/-- `quarantine-wal`, the phase-1 quarantine marker area for stuck/corrupt/gapped
WAL segments awaiting post-quarantine grace before reclamation. -/
def quarantineWalPart : Bytes := Ident.ascii "quarantine-wal"

/-- `public`. -/
def publicPart : Bytes := Ident.ascii "public"

/-- `private`. -/
def privatePart : Bytes := Ident.ascii "private"

/-- `packs`. -/
def packsPart : Bytes := Ident.ascii "packs"

/-- `.pack`, the end of a pack's file name. -/
def packSuffix : Bytes := Ident.ascii ".pack"

/-- `.idx`, the end of an index's file name. -/
def indexSuffix : Bytes := Ident.ascii ".idx"

/-- A list of components none of which holds a `/`. -/
def NoSlash (parts : List Bytes) : Prop :=
  ∀ c ∈ parts, (0x2F : UInt8) ∉ c

/-- The empty list has no slash. -/
theorem NoSlash.nil : NoSlash [] := by
  intro c mem
  cases mem

/-- A component without a slash may be put in front. -/
theorem NoSlash.cons {first : Bytes} {rest : List Bytes} (clean : (0x2F : UInt8) ∉ first)
    (others : NoSlash rest) : NoSlash (first :: rest) := by
  intro c mem
  rcases List.mem_cons.mp mem with rfl | mem
  · exact clean
  · exact others c mem

/-- Two lists without a slash may be joined. -/
theorem NoSlash.append {front back : List Bytes} (first : NoSlash front) (second : NoSlash back) :
    NoSlash (front ++ back) := by
  intro c mem
  rcases List.mem_append.mp mem with mem | mem
  · exact first c mem
  · exact second c mem

/-! ## Domains -/

/-- Canonical disclosure-domain validity (`Domains.Domain.valid`): `.public`, or
a private domain of `1..63` `[a-z0-9.-]` bytes distinct from `"public"` and
satisfying `validUtf8Name`. -/
abbrev domainValid : Domain → Bool := Domain.valid

/-- A domain's path: `public`, or `private` then the domain's name. -/
def domainParts : Domain → List Bytes
  | .public => [publicPart]
  | .private name => [privatePart, name]

/-- A domain's path is never empty. -/
theorem domainParts_ne_nil (d : Domain) : domainParts d ≠ [] := by
  cases d <;> simp [domainParts]

/-- A valid domain's path has no slash inside a component. -/
theorem domainParts_noSlash {d : Domain} (valid : domainValid d = true) :
    NoSlash (domainParts d) := by
  cases d with
  | «public» => exact .cons (by decide) .nil
  | «private» name =>
    exact .cons (by decide) (.cons (validUtf8Name_no_slash (Domain.valid_utf8Name valid)) .nil)

/-- Two paths that begin with a domain's path agree only for the same domain
and the same remainder: no domain's path is the beginning of another's. -/
theorem domainParts_append_inj {a b : Domain} {x y : List Bytes}
    (same : domainParts a ++ x = domainParts b ++ y) : a = b ∧ x = y := by
  have distinct : publicPart ≠ privatePart := by decide
  cases a <;> cases b <;> simp_all [domainParts] <;> exact absurd same.1.symm distinct

/-- A path that begins with a domain's path begins with `public` or `private`. -/
theorem domainParts_head {d : Domain} {first : Bytes} {rest tail : List Bytes}
    (same : first :: rest = domainParts d ++ tail) : first = publicPart ∨ first = privatePart := by
  cases d <;> simp [domainParts] at same
  · exact .inl same.1
  · exact .inr same.1

/-! ## Numbers -/

/-- `n` as `width` decimal digits, most significant first, with leading
zeros. -/
def digits : Nat → Nat → Bytes
  | 0, _ => []
  | width + 1, n => digits width (n / 10) ++ [UInt8.ofNat (48 + n % 10)]

/-- Whether a byte is one of `0` to `9`. -/
def isDigit (c : UInt8) : Bool :=
  decide (48 ≤ c.toNat) && decide (c.toNat ≤ 57)

/-- The number a string of decimal digits denotes. Refuses any other byte. -/
def number (text : Bytes) : Option Nat :=
  if text.all isDigit then some (text.foldl (fun n c => n * 10 + (c.toNat - 48)) 0) else none

/-- The width of a sequence number in a log key. -/
def seqWidth : Nat := 20

/-- The bound on a sequence number in a WAL or manifest key: `2^64` (`Cbor.limit`),
matching the CBOR unsigned integer bound of WAL sequence numbers and catalog records. -/
def seqLimit : Nat := Cbor.limit

/-- Every valid sequence number fits in `seqWidth` decimal digits. -/
theorem seqLimit_lt_pow : seqLimit < 10 ^ seqWidth := by
  decide

/-- The text of a sequence number in a log key. -/
def seqText (seq : Nat) : Bytes :=
  digits seqWidth seq

/-- `digits` writes `width` bytes. -/
theorem digits_length : ∀ (width n : Nat), (digits width n).length = width
  | 0, _ => rfl
  | width + 1, n => by simp [digits, digits_length width]

/-- The byte of one decimal digit. -/
theorem digit_toNat (n : Nat) : (UInt8.ofNat (48 + n % 10)).toNat = 48 + n % 10 := by
  rw [UInt8.toNat_ofNat']
  omega

/-- Digits are digits, and they denote the number modulo the width. -/
theorem digits_spec : ∀ (width n : Nat), (digits width n).all isDigit = true ∧
    (digits width n).foldl (fun n c => n * 10 + (c.toNat - 48)) 0 = n % 10 ^ width
  | 0, n => by simp [digits, Nat.mod_one]
  | width + 1, n => by
    obtain ⟨all, value⟩ := digits_spec width (n / 10)
    have last := digit_toNat n
    constructor
    · simp only [digits, List.all_append, all, List.all_cons, List.all_nil, isDigit, last,
        Bool.and_true, Bool.true_and, Bool.and_eq_true, decide_eq_true_eq]
      omega
    · simp only [digits, List.foldl_append, value, List.foldl_cons, List.foldl_nil, last]
      rw [Nat.pow_succ, Nat.mul_comm (10 ^ width), Nat.mod_mul]
      omega

/-- A number below 10 to the width is read back from its digits. -/
theorem number_digits {width n : Nat} (small : n < 10 ^ width) :
    number (digits width n) = some n := by
  obtain ⟨all, value⟩ := digits_spec width n
  simp [number, all, value, Nat.mod_eq_of_lt small]

/-- No digit string holds a slash. -/
theorem digits_no_slash : ∀ (width n : Nat), (0x2F : UInt8) ∉ digits width n
  | 0, _ => by simp [digits]
  | width + 1, n => by
    intro mem
    simp only [digits, List.mem_append, List.mem_singleton] at mem
    rcases mem with mem | here
    · exact digits_no_slash width _ mem
    · have value := digit_toNat n
      rw [← here] at value
      have slash : (0x2F : UInt8).toNat = 47 := rfl
      omega

/-- A longer string that is smaller on its first part stays smaller whatever
follows, when the first parts have equal length. -/
theorem append_lt_of_lt : ∀ {x y : Bytes} (s t : Bytes), x.length = y.length → x < y →
    x ++ s < y ++ t
  | [], [], _, _, _, lt => absurd lt (List.lt_irrefl [])
  | [], _ :: _, _, _, length, _ => by simp at length
  | _ :: _, [], _, _, length, _ => by simp at length
  | a :: x, b :: y, s, t, length, lt => by
    rcases List.cons_lt_cons_iff.mp lt with head | ⟨rfl, tail⟩
    · exact List.cons_lt_cons_iff.mpr (.inl head)
    · exact List.cons_lt_cons_iff.mpr
        (.inr ⟨rfl, append_lt_of_lt s t (by simpa using length) tail⟩)

/-- A common beginning does not change the order. -/
theorem append_lt_append : ∀ (front : Bytes) {s t : Bytes}, s < t → front ++ s < front ++ t
  | [], _, _, lt => lt
  | _ :: front, _, _, lt => List.cons_lt_cons_iff.mpr (.inr ⟨rfl, append_lt_append front lt⟩)

/-- Digit strings of one width order as their numbers do. -/
theorem digits_lt : ∀ (width a b : Nat), a < 10 ^ width → b < 10 ^ width → a < b →
    digits width a < digits width b
  | 0, a, b, ha, hb, lt => by
    simp only [Nat.pow_zero] at ha hb
    omega
  | width + 1, a, b, ha, hb, lt => by
    rw [Nat.pow_succ] at ha hb
    have split : a / 10 < b / 10 ∨ (a / 10 = b / 10 ∧ a % 10 < b % 10) := by omega
    rcases split with high | ⟨same, low⟩
    · exact append_lt_of_lt _ _ ((digits_length _ _).trans (digits_length _ _).symm)
        (digits_lt width _ _ (by omega) (by omega) high)
    · simp only [digits, same]
      refine append_lt_append _ (List.cons_lt_cons_iff.mpr (.inl ?_))
      rw [UInt8.lt_iff_toNat_lt, digit_toNat, digit_toNat]
      omega

/-- A text form that is strictly increasing in the number orders exactly as
the numbers do. -/
theorem order_iff {form : Nat → Bytes} {bound : Nat}
    (increasing : ∀ a b, a < bound → b < bound → a < b → form a < form b) {a b : Nat}
    (ha : a < bound) (hb : b < bound) : form a < form b ↔ a < b := by
  constructor
  · intro lt
    rcases Nat.lt_trichotomy a b with before | same | after
    · exact before
    · rw [same] at lt
      exact absurd lt (List.lt_irrefl _)
    · exact absurd lt (List.lt_asymm (increasing b a hb ha after))
  · exact increasing a b ha hb

/-- Sequence numbers sort as text in numeric order. -/
theorem seq_order {a b : Nat} (ha : a < seqLimit) (hb : b < seqLimit) :
    seqText a < seqText b ↔ a < b :=
  order_iff (bound := seqLimit)
    (fun a b ha hb lt =>
      digits_lt seqWidth a b (Nat.lt_trans ha seqLimit_lt_pow) (Nat.lt_trans hb seqLimit_lt_pow) lt)
    ha hb

/-! ## Keys -/

/-- The byte length of a key nonce: 16 bytes (128 bits), rendered as 32
lowercase hexadecimal digits. -/
def nonceBytes : Nat := 16

/-- A key of a store. -/
inductive Key where
  /-- `STORE`: the store record. -/
  | store
  /-- `PROBE/<nonce>`: a per-invocation startup probe key. -/
  | probe (nonce : Bytes)
  /-- A pack of a domain, by pack identifier and per-upload nonce. -/
  | pack (domain : Domain) (id : Digest) (nonce : Bytes)
  /-- The index of a pack of a domain. -/
  | index (domain : Domain) (id : Digest) (nonce : Bytes)
  /-- `gc/lease`: the collector's lease. -/
  | lease
  /-- The tombstone of a pack of a domain. -/
  | tombstone (domain : Domain) (id : Digest) (nonce : Bytes)
  /-- The tombstone of a crashed-writer WAL delta pack:
  `gc/trash-wal/<domain>/<writer>/<id>-<nonce>`, disjoint from main-store
  `gc/trash/<domain>/<id>-<nonce>`. -/
  | walTombstone (domain : Domain) (writer : Bytes) (id : Digest) (nonce : Bytes)
  /-- Phase-1 tombstone marker for an immutable catalog metadata artifact:
  `gc/trash-meta/<domain>/<id64>`. -/
  | metaTombstone (domain : Domain) (id : Digest)
  /-- Phase-1 quarantine marker for a stuck/corrupt/gapped WAL segment:
  `gc/quarantine-wal/<domain>/<writer>/<seq20>`. -/
  | walQuarantine (domain : Domain) (writer : Bytes) (seq : Nat)
  deriving DecidableEq, Repr

/-- Whether a WAL writer name is valid: a valid UTF-8 protocol name that is
neither `*` nor `**`. Reuses `Terrane.validWriterName`. -/
abbrev validWriterName : Bytes → Bool := Terrane.validWriterName

/-- Whether a key can be written: a valid domain, a 32-byte identifier, a
16-byte nonce, a bounded positive sequence number, and a valid non-wildcard
writer name for WAL keys. -/
def Key.valid : Key → Bool
  | .store | .lease => true
  | .probe nonce => nonce.length == nonceBytes
  | .pack d id nonce | .index d id nonce | .tombstone d id nonce =>
    domainValid d && id.bytes.length == 32 && nonce.length == nonceBytes
  | .walTombstone d writer id nonce =>
    domainValid d && validWriterName writer && id.bytes.length == 32 && nonce.length == nonceBytes
  | .metaTombstone d id =>
    domainValid d && id.bytes.length == 32
  | .walQuarantine d writer seq =>
    domainValid d && validWriterName writer && decide (0 < seq) && decide (seq < seqLimit)

/-- A pack identifier as it appears in a key: 64 lowercase hexadecimal
digits. -/
def hexId (id : Digest) : Bytes :=
  Ident.hexEncode id.bytes

/-- A nonce as it appears in a key: 32 lowercase hexadecimal digits. -/
def hexNonce (nonce : Bytes) : Bytes :=
  Ident.hexEncode nonce

/-- The `<id>-<nonce>` stem shared by a pack, its index, and its tombstone. -/
def packStem (id : Digest) (nonce : Bytes) : Bytes :=
  hexId id ++ (0x2D :: hexNonce nonce)

/-- The length of a valid `<id>-<nonce>` stem: 64 + 1 + 32 = 97 bytes. -/
def packStemLength : Nat := 64 + 1 + 2 * nonceBytes

/-- The fan-out directory of a pack: the first two digits of its identifier. -/
def fan (id : Digest) : Bytes :=
  (hexId id).take 2

/-- The components of a key. -/
def Key.parts : Key → List Bytes
  | .store => [storePart]
  | .probe nonce => [probePart, hexNonce nonce]
  | .pack d id nonce => domainParts d ++ [packsPart, fan id, packStem id nonce ++ packSuffix]
  | .index d id nonce => domainParts d ++ [packsPart, fan id, packStem id nonce ++ indexSuffix]
  | .lease => [gcPart, leasePart]
  | .tombstone d id nonce => gcPart :: trashPart :: (domainParts d ++ [packStem id nonce])
  | .walTombstone d writer id nonce =>
    gcPart :: trashWalPart :: (domainParts d ++ [writer, packStem id nonce])
  | .metaTombstone d id =>
    gcPart :: trashMetaPart :: (domainParts d ++ [hexId id])
  | .walQuarantine d writer seq =>
    gcPart :: quarantineWalPart :: (domainParts d ++ [writer, seqText seq])

/-- The text of a key: its components joined with `/`. -/
def render (key : Key) : Bytes :=
  SlashPath.join key.parts

/-- The request discipline of a key. `PROBE/<nonce>` has none: the startup
probe sends it every kind of request and nothing else uses it. -/
def Key.keyClass : Key → Option Store.KeyClass
  | .store | .pack _ _ _ | .index _ _ _ => some .immutable
  | .lease => some .swap
  | .tombstone _ _ _ | .walTombstone _ _ _ _
  | .metaTombstone _ _ | .walQuarantine _ _ _ => some .tombstone
  | .probe _ => none

/-- The domain whose prefix a key lies under. The store record, probe keys,
and the collector's keys, tombstones and quarantine markers included, lie under none. -/
def Key.domain? : Key → Option Domain
  | .pack d _ _ | .index d _ _ => some d
  | .store | .probe _ | .lease | .tombstone _ _ _ | .walTombstone _ _ _ _
  | .metaTombstone _ _ | .walQuarantine _ _ _ => none

/-- `PROBE/<nonce>` keys are the only keys outside the key classes. -/
theorem keyClass_none_iff (key : Key) : key.keyClass = none ↔ ∃ nonce, key = .probe nonce := by
  cases key <;> simp [Key.keyClass]

/-! ## Parsing -/

/-- The digest a hexadecimal component denotes. -/
def digest? (text : Bytes) : Option Digest :=
  (Ident.hexDecode text).map Digest.mk

private def parseSeq20 (stem : Bytes) : Option Nat :=
  if stem.length == seqWidth then number stem else none

private theorem parseSeq20_seqText {seq : Nat} (small : seq < seqLimit) :
    parseSeq20 (seqText seq) = some seq := by
  have hLen : (seqText seq).length = seqWidth := digits_length seqWidth seq
  have hNum : number (seqText seq) = some seq :=
    number_digits (Nat.lt_trans small seqLimit_lt_pow)
  simp [parseSeq20, hLen, hNum]

/-- Reads `<id>-<nonce>` from a pack stem: 64 lowercase hexadecimal digits,
`-`, and lowercase hexadecimal nonce digits. -/
def parsePackStem (stem : Bytes) : Option (Digest × Bytes) :=
  match stem.drop 64 with
  | 0x2D :: rest =>
    (digest? (stem.take 64)).bind fun id =>
      (Ident.hexDecode rest).map fun nonce => (id, nonce)
  | _ => none

/-- Reads a domain's path off the front of a component list. -/
def domain? : List Bytes → Option (Domain × List Bytes)
  | [] => none
  | first :: rest =>
    if first = publicPart then some (.public, rest)
    else if first = privatePart then
      match rest with
      | name :: rest => some (.private name, rest)
      | [] => none
    else none

/-- Reads the components after a domain's path as a key of that domain. -/
def within (d : Domain) : List Bytes → Option Key
  | [] => none
  | area :: rest =>
    if area = packsPart then
      match rest with
      | [_, file] =>
        if file.drop packStemLength = packSuffix then
          (parsePackStem (file.take packStemLength)).map fun (id, nonce) => .pack d id nonce
        else if file.drop packStemLength = indexSuffix then
          (parsePackStem (file.take packStemLength)).map fun (id, nonce) => .index d id nonce
        else none
      | _ => none
    else none

/-- The key a component list could be. This reader is loose: `parse` checks
its answer by rendering it. -/
def candidate : List Bytes → Option Key
  | [] => none
  | first :: rest =>
    if first = storePart then some .store
    else if first = probePart then
      match rest with
      | [nonce] => (Ident.hexDecode nonce).map .probe
      | _ => none
    else if first = gcPart then
      match rest with
      | [] => none
      | second :: rest =>
        if second = leasePart then some .lease
        else if second = trashPart then
          match domain? rest with
          | some (d, [stem]) => (parsePackStem stem).map fun (id, nonce) => .tombstone d id nonce
          | _ => none
        else if second = trashWalPart then
          match domain? rest with
          | some (d, [writer, stem]) =>
            (parsePackStem stem).map fun (id, nonce) => .walTombstone d writer id nonce
          | _ => none
        else if second = trashMetaPart then
          match domain? rest with
          | some (d, [idHex]) => (digest? idHex).map (.metaTombstone d)
          | _ => none
        else if second = quarantineWalPart then
          match domain? rest with
          | some (d, [writer, seqStem]) =>
            (parseSeq20 seqStem).map (.walQuarantine d writer)
          | _ => none
        else none
    else
      match domain? (first :: rest) with
      | some (d, rest) => within d rest
      | none => none

/-- The key a text denotes. Accepts exactly the texts `render` writes for
valid keys: it splits the text at every `/`, reads a candidate key, and
requires that the key is valid and renders to the input byte for byte. An
empty component, a doubled or trailing slash, an uppercase digit, a sequence
number that is not 20 digits or is `>= 2^64`, a nonce that is not 32 digits,
and a fan-out directory that does not match the identifier are all refused. -/
def parse (text : Bytes) : Option Key :=
  (candidate (SlashPath.split text)).filter fun key => key.valid && decide (render key = text)

/-- A pack identifier is 64 digits in a key. -/
theorem hexId_length {id : Digest} (whole : id.bytes.length = 32) : (hexId id).length = 64 := by
  rw [hexId, Ident.hexEncode_length, whole]

/-- A pack stem `<id>-<nonce>` is 97 bytes when the id is 32 bytes and the
nonce is 16 bytes. -/
theorem packStem_length {id : Digest} {nonce : Bytes} (whole : id.bytes.length = 32)
    (sized : nonce.length = nonceBytes) : (packStem id nonce).length = packStemLength := by
  simp [packStem, packStemLength, hexId_length whole, hexNonce, Ident.hexEncode_length, sized]
  omega

/-- A pack identifier is read back from its digits. -/
theorem digest?_hexId (id : Digest) : digest? (hexId id) = some id := by
  simp [digest?, hexId, Ident.hexDecode_hexEncode]

/-- A pack stem `<id>-<nonce>` is read back as `(id, nonce)`. -/
theorem parsePackStem_packStem {id : Digest} (whole : id.bytes.length = 32) (nonce : Bytes) :
    parsePackStem (packStem id nonce) = some (id, nonce) := by
  have length := hexId_length whole
  simp [parsePackStem, packStem, List.drop_left' length, List.take_left' length, digest?_hexId,
    hexNonce, Ident.hexDecode_hexEncode]

/-- No hexadecimal digit is a slash. -/
theorem hexDigit_ne_slash : ∀ n, n < 16 → Ident.hexDigit n ≠ 0x2F := by
  decide

/-- No hexadecimal text holds a slash. -/
theorem hexEncode_no_slash : ∀ (bytes : Bytes), (0x2F : UInt8) ∉ Ident.hexEncode bytes
  | [] => by simp [Ident.hexEncode]
  | b :: rest => by
    have byte := b.toNat_lt
    intro mem
    simp only [Ident.hexEncode, List.mem_cons] at mem
    rcases mem with high | low | mem
    · exact hexDigit_ne_slash _ (by omega) high.symm
    · exact hexDigit_ne_slash _ (by omega) low.symm
    · exact hexEncode_no_slash rest mem

/-- No pack stem `<id>-<nonce>` holds a slash. -/
theorem packStem_no_slash (id : Digest) (nonce : Bytes) : (0x2F : UInt8) ∉ packStem id nonce := by
  intro mem
  simp only [packStem, List.mem_append, List.mem_cons] at mem
  rcases mem with inId | dash | inNonce
  · exact hexEncode_no_slash _ inId
  · exact absurd dash (by decide)
  · exact hexEncode_no_slash _ inNonce

/-- A domain's path is read off the front of a component list. -/
theorem domain?_parts (d : Domain) (rest : List Bytes) :
    domain? (domainParts d ++ rest) = some (d, rest) := by
  cases d <;> simp [domain?, domainParts, (by decide : privatePart ≠ publicPart)]

/-- Components that begin with a domain's path are read as a key of that
domain. -/
theorem candidate_domain (d : Domain) (rest : List Bytes) :
    candidate (domainParts d ++ rest) = within d rest := by
  have read := domain?_parts d rest
  cases d with
  | «public» =>
    simp only [domainParts, List.cons_append, List.nil_append] at read ⊢
    simp [candidate, read, (by decide : publicPart ≠ storePart),
      (by decide : publicPart ≠ probePart), (by decide : publicPart ≠ gcPart)]
  | «private» name =>
    simp only [domainParts, List.cons_append, List.nil_append] at read ⊢
    simp [candidate, read, (by decide : privatePart ≠ storePart),
      (by decide : privatePart ≠ probePart), (by decide : privatePart ≠ gcPart)]

/-- The candidate reader recovers a valid key from its components. -/
theorem candidate_parts {key : Key} (valid : key.valid = true) :
    candidate key.parts = some key := by
  cases key with
  | store => simp [Key.parts, candidate]
  | probe nonce =>
    simp [Key.parts, candidate, (by decide : probePart ≠ storePart), hexNonce,
      Ident.hexDecode_hexEncode]
  | lease =>
    simp [Key.parts, candidate, (by decide : gcPart ≠ storePart),
      (by decide : gcPart ≠ probePart)]
  | tombstone d id nonce =>
    simp only [Key.valid, Bool.and_eq_true, beq_iff_eq] at valid
    simp [Key.parts, candidate, (by decide : gcPart ≠ storePart),
      (by decide : gcPart ≠ probePart), (by decide : trashPart ≠ leasePart), domain?_parts,
      parsePackStem_packStem valid.1.2]
  | walTombstone d writer id nonce =>
    simp only [Key.valid, Bool.and_eq_true, beq_iff_eq] at valid
    simp [Key.parts, candidate, (by decide : gcPart ≠ storePart),
      (by decide : gcPart ≠ probePart), (by decide : trashWalPart ≠ leasePart),
      (by decide : trashWalPart ≠ trashPart), domain?_parts, parsePackStem_packStem valid.1.2]
  | metaTombstone d id =>
    simp only [Key.valid, Bool.and_eq_true, beq_iff_eq] at valid
    simp [Key.parts, candidate, (by decide : gcPart ≠ storePart),
      (by decide : gcPart ≠ probePart), (by decide : trashMetaPart ≠ leasePart),
      (by decide : trashMetaPart ≠ trashPart), (by decide : trashMetaPart ≠ trashWalPart),
      domain?_parts, digest?, hexId, Ident.hexDecode_hexEncode]
  | walQuarantine d writer seq =>
    simp only [Key.valid, Bool.and_eq_true, decide_eq_true_eq] at valid
    simp [Key.parts, candidate, (by decide : gcPart ≠ storePart),
      (by decide : gcPart ≠ probePart), (by decide : quarantineWalPart ≠ leasePart),
      (by decide : quarantineWalPart ≠ trashPart), (by decide : quarantineWalPart ≠ trashWalPart),
      (by decide : quarantineWalPart ≠ trashMetaPart), domain?_parts,
      parseSeq20_seqText valid.2]
  | pack d id nonce =>
    simp only [Key.valid, Bool.and_eq_true, beq_iff_eq] at valid
    have length := packStem_length valid.1.2 valid.2
    rw [Key.parts, candidate_domain]
    simp [within, List.drop_left' length, List.take_left' length,
      parsePackStem_packStem valid.1.2]
  | index d id nonce =>
    simp only [Key.valid, Bool.and_eq_true, beq_iff_eq] at valid
    have length := packStem_length valid.1.2 valid.2
    rw [Key.parts, candidate_domain]
    simp [within, List.drop_left' length, List.take_left' length,
      parsePackStem_packStem valid.1.2, (by decide : indexSuffix ≠ packSuffix)]

/-- A key has at least one component. -/
theorem parts_ne_nil (key : Key) : key.parts ≠ [] := by
  cases key <;> simp [Key.parts]

/-- No component of a valid key holds a slash. -/
theorem parts_noSlash {key : Key} (valid : key.valid = true) : NoSlash key.parts := by
  have hex : ∀ id, (0x2F : UInt8) ∉ hexId id := fun id => hexEncode_no_slash _
  have short : ∀ id, (0x2F : UInt8) ∉ fan id := fun id mem => hex id (List.mem_of_mem_take mem)
  have file : ∀ id nonce (suffix : Bytes), (0x2F : UInt8) ∉ suffix →
      (0x2F : UInt8) ∉ packStem id nonce ++ suffix :=
    fun id nonce suffix clean mem => (List.mem_append.mp mem).elim (packStem_no_slash id nonce) clean
  cases key with
  | store => exact .cons (by decide) .nil
  | probe nonce => exact .cons (by decide) (.cons (hexEncode_no_slash nonce) .nil)
  | lease => exact .cons (by decide) (.cons (by decide) .nil)
  | tombstone d id nonce =>
    simp only [Key.valid, Bool.and_eq_true] at valid
    exact .cons (by decide) (.cons (by decide)
      ((domainParts_noSlash valid.1.1).append (.cons (packStem_no_slash id nonce) .nil)))
  | walTombstone d writer id nonce =>
    simp only [Key.valid, Bool.and_eq_true] at valid
    have hWriterUtf8 : validUtf8Name writer = true := validWriterName_utf8 valid.1.1.2
    exact .cons (by decide) (.cons (by decide)
      ((domainParts_noSlash valid.1.1.1).append
        (.cons (validUtf8Name_no_slash hWriterUtf8) (.cons (packStem_no_slash id nonce) .nil))))
  | metaTombstone d id =>
    simp only [Key.valid, Bool.and_eq_true] at valid
    exact .cons (by decide) (.cons (by decide)
      ((domainParts_noSlash valid.1).append (.cons (hex id) .nil)))
  | walQuarantine d writer seq =>
    simp only [Key.valid, Bool.and_eq_true] at valid
    have hWriterUtf8 : validUtf8Name writer = true := validWriterName_utf8 valid.1.1.2
    exact .cons (by decide) (.cons (by decide)
      ((domainParts_noSlash valid.1.1.1).append
        (.cons (validUtf8Name_no_slash hWriterUtf8) (.cons (digits_no_slash seqWidth seq) .nil))))
  | pack d id nonce =>
    simp only [Key.valid, Bool.and_eq_true] at valid
    exact (domainParts_noSlash valid.1.1).append
      (.cons (by decide) (.cons (short id) (.cons (file id nonce _ (by decide)) .nil)))
  | index d id nonce =>
    simp only [Key.valid, Bool.and_eq_true] at valid
    exact (domainParts_noSlash valid.1.1).append
      (.cons (by decide) (.cons (short id) (.cons (file id nonce _ (by decide)) .nil)))

/-- Splitting a valid key's text gives back its components. -/
theorem split_render {key : Key} (valid : key.valid = true) :
    SlashPath.split (render key) = key.parts :=
  SlashPath.split_join (parts_ne_nil key) (parts_noSlash valid)

/-- `parse` accepts exactly the renderings of valid keys: one text per key
and one key per text. -/
theorem parse_eq_some_iff (text : Bytes) (key : Key) :
    parse text = some key ↔ key.valid = true ∧ render key = text := by
  constructor
  · intro parsed
    unfold parse at parsed
    cases read : candidate (SlashPath.split text) with
    | none => simp [read] at parsed
    | some found =>
      simp only [read, Option.filter] at parsed
      split at parsed
      · rename_i accepted
        cases parsed
        simpa using accepted
      · cases parsed
  · rintro ⟨valid, rfl⟩
    simp [parse, split_render valid, candidate_parts valid, Option.filter, valid]

/-- A valid key is read back from its text. -/
theorem parse_render {key : Key} (valid : key.valid = true) : parse (render key) = some key :=
  (parse_eq_some_iff _ _).mpr ⟨valid, rfl⟩

/-- A text that parses is exactly the rendering of the key read, which is
valid. -/
theorem render_of_parse {text : Bytes} {key : Key} (parsed : parse text = some key) :
    render key = text ∧ key.valid = true :=
  ((parse_eq_some_iff _ _).mp parsed).symm

/-- Different valid keys have different texts. -/
theorem render_injective {a b : Key} (va : a.valid = true) (vb : b.valid = true)
    (same : render a = render b) : a = b := by
  have read := parse_render va
  rw [same, parse_render vb] at read
  exact (Option.some.inj read).symm

/-! ## Prefix-scoped key spaces (WAL, manifests, compaction leases) -/

/-- `wal`, the writer-scoped L0 inbox directory under a domain. -/
def walPart : Bytes := Ident.ascii "wal"

/-- `manifests`, the immutable numbered L1 manifest directory under a domain. -/
def manifestsPart : Bytes := Ident.ascii "manifests"

/-- `leases`, the per-domain maintenance lease directory under a domain. -/
def leasesPart : Bytes := Ident.ascii "leases"

/-- `compact`, the per-domain compaction daemon lease name. -/
def compactPart : Bytes := Ident.ascii "compact"

/-- `_latest`, the best-effort manifest hint key. -/
def latestPart : Bytes := Ident.ascii "_latest"

/-- `catalog`, the content-addressed catalog artifact directory under a domain. -/
def catalogPart : Bytes := Ident.ascii "catalog"

/-- `hotcache`, the bundled Hotcache directory under `<domain>/catalog/`. -/
def hotcachePart : Bytes := Ident.ascii "hotcache"

/-- `shards`, the external multimap shard directory under `<domain>/catalog/`. -/
def shardsPart : Bytes := Ident.ascii "shards"

/-- `pack-dir`, the consolidated pack-directory node prefix under `<domain>/catalog/`. -/
def packDirPart : Bytes := Ident.ascii "pack-dir"

/-- `provenance`, the provenance artifact directory under a domain. -/
def provenancePart : Bytes := Ident.ascii "provenance"

/-- `snapshots`, the numbered signed Snapshot directory under `<domain>/provenance/`. -/
def snapshotsPart : Bytes := Ident.ascii "snapshots"

/-- `timestamp.cbor`, the signed Timestamp role key under `<domain>/provenance/`. -/
def timestampPart : Bytes := Ident.ascii "timestamp.cbor"

/-- `endorsements`, the content-addressed Endorsement directory under `<domain>/provenance/`. -/
def endorsementsPart : Bytes := Ident.ascii "endorsements"

/-- `recalls`, the content-addressed Recall directory under `<domain>/provenance/`. -/
def recallsPart : Bytes := Ident.ascii "recalls"

/-- `.wal`, the suffix of an immutable WAL segment file. -/
def walSuffix : Bytes := Ident.ascii ".wal"

/-- `.manifest`, the suffix of an immutable L1 manifest file. -/
def manifestSuffix : Bytes := Ident.ascii ".manifest"

/-- `.cbor`, the suffix of canonical CBOR catalog and provenance objects. -/
def cborSuffix : Bytes := Ident.ascii ".cbor"

/-- Trailing-slash key prefix for one writer's WAL inbox:
`<domain>/wal/<writer>/`. -/
def walPrefix (domain : Domain) (writer : Bytes) : Bytes :=
  SlashPath.join (domainParts domain ++ [walPart, writer]) ++ [0x2F]

/-- Trailing-slash key prefix for immutable L1 manifests under a domain:
`<domain>/manifests/`. -/
def manifestsPrefix (domain : Domain) : Bytes :=
  SlashPath.join (domainParts domain ++ [manifestsPart]) ++ [0x2F]

/-- The per-domain compaction lease key `<domain>/leases/compact`. -/
def compactLeaseKey (domain : Domain) : Bytes :=
  SlashPath.join (domainParts domain ++ [leasesPart, compactPart])

/-! ## Catalog & Provenance Key Grammar (`CatalogKey`) -/

/-- Canonical object-store key grammar for all catalog, Hotcache, provenance,
and per-domain compaction-lease artifacts:

```text
<domain>/manifests/<epoch20>-<seq20>.manifest         immutable L1 manifest (0 < epoch, seq < seqLimit)
<domain>/manifests/_latest                            best-effort latest manifest hint (swap)
<domain>/catalog/hotcache/<digest64>.cbor             bundled Hotcache metadata + Bloom (immutable)
<domain>/catalog/shards/<nodeId64>.cbor               external multimap shard (immutable)
<domain>/catalog/pack-dir/<nodeId64>.cbor             consolidated pack-directory node (immutable)
<domain>/provenance/snapshots/<epoch20>-<seq20>.cbor  signed Snapshot (immutable, 0 < epoch, seq < seqLimit)
<domain>/provenance/timestamp.cbor                    signed Timestamp (swap)
<domain>/provenance/endorsements/<target64>/<id64>.cbor  signed Endorsement (immutable)
<domain>/provenance/recalls/<id64>.cbor                  recall / revocation record (immutable)
<domain>/leases/compact                               per-domain compaction lease (swap)
```
-/
inductive CatalogKey where
  | manifest (domain : Domain) (epoch : Nat) (seq : Nat)
  | manifestLatest (domain : Domain)
  | hotcache (domain : Domain) (digest : Digest)
  | hotcacheShard (domain : Domain) (nodeId : Digest)
  | packDir (domain : Domain) (nodeId : Digest)
  | snapshot (domain : Domain) (epoch : Nat) (seq : Nat)
  | timestamp (domain : Domain)
  | endorsement (domain : Domain) (targetDigest : Digest) (id : Digest)
  | recall (domain : Domain) (id : Digest)
  | globalRecall (id : Digest)
  | compactLease (domain : Domain)
  deriving DecidableEq, Repr

/-- The disclosure domain owning a catalog or provenance key (`none` for
store-wide `globalRecall` keys under `provenance/recalls/`). -/
def CatalogKey.domain? : CatalogKey → Option Domain
  | .manifest d _ _ | .manifestLatest d | .hotcache d _ | .hotcacheShard d _
  | .packDir d _ | .snapshot d _ _ | .timestamp d | .endorsement d _ _
  | .recall d _ | .compactLease d => some d
  | .globalRecall _ => none

/-- Whether a `CatalogKey` is well-formed and writable. -/
def CatalogKey.valid : CatalogKey → Bool
  | .manifest d epoch seq =>
    domainValid d && decide (0 < epoch) && decide (epoch < seqLimit) &&
      decide (0 < seq) && decide (seq < seqLimit)
  | .snapshot d epoch seq =>
    domainValid d && decide (0 < epoch) && decide (epoch < seqLimit) &&
      decide (0 < seq) && decide (seq < seqLimit)
  | .manifestLatest d | .timestamp d | .compactLease d =>
    domainValid d
  | .hotcache d dig | .hotcacheShard d dig | .packDir d dig | .recall d dig =>
    domainValid d && dig.bytes.length == 32
  | .globalRecall dig =>
    dig.bytes.length == 32
  | .endorsement d target id =>
    domainValid d && target.bytes.length == 32 && id.bytes.length == 32

/-- Request discipline (`Terrane.Store.KeyClass`) of each catalog/provenance key. -/
def CatalogKey.keyClass : CatalogKey → Store.KeyClass
  | .manifest _ _ _ | .hotcache _ _ | .hotcacheShard _ _ | .packDir _ _
  | .snapshot _ _ _ | .endorsement _ _ _ | .recall _ _ | .globalRecall _ => .immutable
  | .manifestLatest _ | .timestamp _ | .compactLease _ => .swap

/-- Relative path components of a `CatalogKey` under `<domain>/` (or from store
root for `globalRecall`). -/
def CatalogKey.relParts : CatalogKey → List Bytes
  | .manifest _ epoch seq => [manifestsPart, seqText epoch ++ [0x2D] ++ seqText seq ++ manifestSuffix]
  | .manifestLatest _ => [manifestsPart, latestPart]
  | .hotcache _ dig => [catalogPart, hotcachePart, hexId dig ++ cborSuffix]
  | .hotcacheShard _ nid => [catalogPart, shardsPart, hexId nid ++ cborSuffix]
  | .packDir _ nid => [catalogPart, packDirPart, hexId nid ++ cborSuffix]
  | .snapshot _ epoch seq =>
    [provenancePart, snapshotsPart, seqText epoch ++ [0x2D] ++ seqText seq ++ cborSuffix]
  | .timestamp _ => [provenancePart, timestampPart]
  | .endorsement _ target id =>
    [provenancePart, endorsementsPart, hexId target, hexId id ++ cborSuffix]
  | .recall _ id => [provenancePart, recallsPart, hexId id ++ cborSuffix]
  | .globalRecall id => [provenancePart, recallsPart, hexId id ++ cborSuffix]
  | .compactLease _ => [leasesPart, compactPart]

/-- Full slash-separated components of a `CatalogKey`. -/
def CatalogKey.parts (k : CatalogKey) : List Bytes :=
  match k.domain? with
  | some d => domainParts d ++ k.relParts
  | none => k.relParts

/-- Renders a `CatalogKey` to its canonical byte key. -/
def CatalogKey.render (k : CatalogKey) : Bytes :=
  SlashPath.join k.parts

private def stripKeySuffix (text suffix : Bytes) : Option Bytes :=
  if suffix.length ≤ text.length && text.drop (text.length - suffix.length) == suffix then
    some (text.take (text.length - suffix.length))
  else none

private theorem stripKeySuffix_append (stem suffix : Bytes) :
    stripKeySuffix (stem ++ suffix) suffix = some stem := by
  unfold stripKeySuffix
  simp

private def parseEpochSeq41 (stem : Bytes) : Option (Nat × Nat) :=
  if stem.length == 2 * seqWidth + 1 then
    match stem.drop seqWidth with
    | 0x2D :: rest =>
      match parseSeq20 (stem.take seqWidth), parseSeq20 rest with
      | some epoch, some seq => some (epoch, seq)
      | _, _ => none
    | _ => none
  else none

private theorem parseEpochSeq41_epochSeqText {epoch seq : Nat}
    (hEp : epoch < seqLimit) (hSeq : seq < seqLimit) :
    parseEpochSeq41 (seqText epoch ++ [0x2D] ++ seqText seq) = some (epoch, seq) := by
  have hLenEp : (seqText epoch).length = seqWidth := digits_length seqWidth epoch
  have hLenSeq : (seqText seq).length = seqWidth := digits_length seqWidth seq
  have hTotLen : (seqText epoch ++ [0x2D] ++ seqText seq).length = 2 * seqWidth + 1 := by
    simp [hLenEp, hLenSeq]; omega
  have hTake : (seqText epoch ++ [0x2D] ++ seqText seq).take seqWidth = seqText epoch := by
    rw [List.append_assoc]
    exact List.take_left' hLenEp
  have hDrop : (seqText epoch ++ [0x2D] ++ seqText seq).drop seqWidth = 0x2D :: seqText seq := by
    rw [List.append_assoc]
    simpa using List.drop_left' hLenEp
  unfold parseEpochSeq41
  rw [hTotLen, beq_self_eq_true]
  simp only [↓reduceIte, hDrop, hTake, parseSeq20_seqText hEp, parseSeq20_seqText hSeq]

private def parseDigest64 (stem : Bytes) : Option Digest :=
  if stem.length == 64 then digest? stem else none

private theorem parseDigest64_hexId {d : Digest} (len : d.bytes.length = 32) :
    parseDigest64 (hexId d) = some d := by
  have hLen : (hexId d).length = 64 := hexId_length len
  unfold parseDigest64
  rw [hLen]
  simp [digest?, hexId, Ident.hexDecode_hexEncode]

/-- Candidate parser for `CatalogKey` from slash-split components. -/
def CatalogKey.candidate (parts : List Bytes) : Option CatalogKey :=
  match Format.Keys.domain? parts with
  | some (d, area :: rest) =>
    if area == manifestsPart then
      match rest with
      | [file] =>
        if file == latestPart then some (.manifestLatest d)
        else (stripKeySuffix file manifestSuffix >>= parseEpochSeq41).map fun (ep, s) =>
          .manifest d ep s
      | _ => none
    else if area == catalogPart then
      match rest with
      | [sub, file] =>
        if sub == hotcachePart then
          (stripKeySuffix file cborSuffix >>= parseDigest64).map (.hotcache d)
        else if sub == shardsPart then
          (stripKeySuffix file cborSuffix >>= parseDigest64).map (.hotcacheShard d)
        else if sub == packDirPart then
          (stripKeySuffix file cborSuffix >>= parseDigest64).map (.packDir d)
        else none
      | _ => none
    else if area == provenancePart then
      match rest with
      | [file] =>
        if file == timestampPart then some (.timestamp d) else none
      | [sub, file] =>
        if sub == snapshotsPart then
          (stripKeySuffix file cborSuffix >>= parseEpochSeq41).map fun (ep, s) =>
            .snapshot d ep s
        else if sub == recallsPart then
          (stripKeySuffix file cborSuffix >>= parseDigest64).map (.recall d)
        else none
      | [sub, targetHex, file] =>
        if sub == endorsementsPart then
          match parseDigest64 targetHex, stripKeySuffix file cborSuffix >>= parseDigest64 with
          | some target, some id => some (.endorsement d target id)
          | _, _ => none
        else none
      | _ => none
    else if area == leasesPart then
      match rest with
      | [sub] => if sub == compactPart then some (.compactLease d) else none
      | _ => none
    else none
  | _ =>
    match parts with
    | [area, sub, file] =>
      if area == provenancePart && sub == recallsPart then
        (stripKeySuffix file cborSuffix >>= parseDigest64).map .globalRecall
      else none
    | _ => none

/-- Strict canonical parser for `CatalogKey`. -/
def CatalogKey.parse (text : Bytes) : Option CatalogKey :=
  (CatalogKey.candidate (SlashPath.split text)).filter fun k => k.valid && (k.render == text)

theorem CatalogKey.relParts_ne_nil (k : CatalogKey) : k.relParts ≠ [] := by
  cases k <;> simp [CatalogKey.relParts]

theorem CatalogKey.parts_ne_nil (k : CatalogKey) : k.parts ≠ [] := by
  unfold CatalogKey.parts
  cases k.domain? with
  | none => exact relParts_ne_nil k
  | some d =>
    intro h
    exact relParts_ne_nil k (List.append_eq_nil_iff.mp h).2

private theorem hexId_no_slash (d : Digest) : (0x2F : UInt8) ∉ hexId d :=
  hexEncode_no_slash d.bytes

private theorem append_no_slash {a b : Bytes} (ha : (0x2F : UInt8) ∉ a) (hb : (0x2F : UInt8) ∉ b) :
    (0x2F : UInt8) ∉ a ++ b :=
  fun mem => (List.mem_append.mp mem).elim ha hb

theorem CatalogKey.parts_noSlash {k : CatalogKey} (valid : k.valid = true) : NoSlash k.parts := by
  cases k with
  | manifest d epoch seq =>
    simp only [CatalogKey.valid, Bool.and_eq_true] at valid
    exact (domainParts_noSlash valid.1.1.1.1).append
      (.cons (by decide) (.cons
        (append_no_slash (append_no_slash (append_no_slash (digits_no_slash _ _) (by decide))
          (digits_no_slash _ _)) (by decide)) .nil))
  | manifestLatest d =>
    exact (domainParts_noSlash valid).append (.cons (by decide) (.cons (by decide) .nil))
  | hotcache d dig =>
    simp only [CatalogKey.valid, Bool.and_eq_true] at valid
    exact (domainParts_noSlash valid.1).append
      (.cons (by decide) (.cons (by decide) (.cons (append_no_slash (hexId_no_slash dig) (by decide)) .nil)))
  | hotcacheShard d nid =>
    simp only [CatalogKey.valid, Bool.and_eq_true] at valid
    exact (domainParts_noSlash valid.1).append
      (.cons (by decide) (.cons (by decide) (.cons (append_no_slash (hexId_no_slash nid) (by decide)) .nil)))
  | packDir d nid =>
    simp only [CatalogKey.valid, Bool.and_eq_true] at valid
    exact (domainParts_noSlash valid.1).append
      (.cons (by decide) (.cons (by decide) (.cons (append_no_slash (hexId_no_slash nid) (by decide)) .nil)))
  | snapshot d epoch seq =>
    simp only [CatalogKey.valid, Bool.and_eq_true] at valid
    exact (domainParts_noSlash valid.1.1.1.1).append
      (.cons (by decide) (.cons (by decide) (.cons
        (append_no_slash (append_no_slash (append_no_slash (digits_no_slash _ _) (by decide))
          (digits_no_slash _ _)) (by decide)) .nil)))
  | timestamp d =>
    exact (domainParts_noSlash valid).append (.cons (by decide) (.cons (by decide) .nil))
  | endorsement d target id =>
    simp only [CatalogKey.valid, Bool.and_eq_true] at valid
    exact (domainParts_noSlash valid.1.1).append
      (.cons (by decide) (.cons (by decide) (.cons (hexId_no_slash target)
        (.cons (append_no_slash (hexId_no_slash id) (by decide)) .nil))))
  | «recall» d id =>
    simp only [CatalogKey.valid, Bool.and_eq_true] at valid
    exact (domainParts_noSlash valid.1).append
      (.cons (by decide) (.cons (by decide) (.cons (append_no_slash (hexId_no_slash id) (by decide)) .nil)))
  | globalRecall id =>
    exact .cons (by decide) (.cons (by decide) (.cons (append_no_slash (hexId_no_slash id) (by decide)) .nil))
  | compactLease d =>
    exact (domainParts_noSlash valid).append (.cons (by decide) (.cons (by decide) .nil))

theorem CatalogKey.split_render {k : CatalogKey} (valid : k.valid = true) :
    SlashPath.split k.render = k.parts :=
  SlashPath.split_join (parts_ne_nil k) (parts_noSlash valid)

private theorem epochSeqManifest_ne_latest (epoch seq : Nat) :
    seqText epoch ++ [0x2D] ++ seqText seq ++ manifestSuffix ≠ latestPart := by
  intro h
  have hLen := congrArg List.length h
  have hde : (seqText epoch).length = seqWidth := digits_length seqWidth epoch
  have hds : (seqText seq).length = seqWidth := digits_length seqWidth seq
  simp only [List.length_append, List.length_singleton, hde, hds] at hLen
  have hm : manifestSuffix.length = 9 := by decide
  have hl : latestPart.length = 7 := by decide
  have hw : seqWidth = 20 := rfl
  omega

private theorem CatalogKey.candidate_parts {k : CatalogKey} (valid : k.valid = true) :
    CatalogKey.candidate k.parts = some k := by
  cases k with
  | manifest d epoch seq =>
    simp only [CatalogKey.valid, Bool.and_eq_true, decide_eq_true_eq] at valid
    unfold CatalogKey.candidate
    simp only [CatalogKey.parts, CatalogKey.domain?, CatalogKey.relParts, domain?_parts]
    have hNe : (seqText epoch ++ [0x2D] ++ seqText seq ++ manifestSuffix == latestPart) = false :=
      beq_false_of_ne (epochSeqManifest_ne_latest epoch seq)
    rw [hNe]
    simp only [beq_self_eq_true, ↓reduceIte, Bool.false_eq_true, Option.bind_eq_bind,
      stripKeySuffix_append, Option.bind_some,
      parseEpochSeq41_epochSeqText valid.1.1.2 valid.2, Option.map_some]
  | manifestLatest d =>
    unfold CatalogKey.candidate
    simp [CatalogKey.parts, CatalogKey.domain?, CatalogKey.relParts, domain?_parts]
  | hotcache d dig =>
    simp only [CatalogKey.valid, Bool.and_eq_true, beq_iff_eq] at valid
    unfold CatalogKey.candidate
    simp [CatalogKey.parts, CatalogKey.domain?, CatalogKey.relParts, domain?_parts,
      (by decide : catalogPart ≠ manifestsPart), stripKeySuffix_append,
      parseDigest64_hexId valid.2]
  | hotcacheShard d nid =>
    simp only [CatalogKey.valid, Bool.and_eq_true, beq_iff_eq] at valid
    unfold CatalogKey.candidate
    simp [CatalogKey.parts, CatalogKey.domain?, CatalogKey.relParts, domain?_parts,
      (by decide : catalogPart ≠ manifestsPart), (by decide : shardsPart ≠ hotcachePart),
      stripKeySuffix_append, parseDigest64_hexId valid.2]
  | packDir d nid =>
    simp only [CatalogKey.valid, Bool.and_eq_true, beq_iff_eq] at valid
    unfold CatalogKey.candidate
    simp [CatalogKey.parts, CatalogKey.domain?, CatalogKey.relParts, domain?_parts,
      (by decide : catalogPart ≠ manifestsPart), (by decide : packDirPart ≠ hotcachePart),
      (by decide : packDirPart ≠ shardsPart), stripKeySuffix_append, parseDigest64_hexId valid.2]
  | snapshot d epoch seq =>
    simp only [CatalogKey.valid, Bool.and_eq_true, decide_eq_true_eq] at valid
    unfold CatalogKey.candidate
    simp only [CatalogKey.parts, CatalogKey.domain?, CatalogKey.relParts, domain?_parts,
      (by decide : provenancePart ≠ manifestsPart), (by decide : provenancePart ≠ catalogPart),
      beq_iff_eq, ↓reduceIte, beq_self_eq_true, Option.bind_eq_bind, stripKeySuffix_append,
      Option.bind_some, parseEpochSeq41_epochSeqText valid.1.1.2 valid.2, Option.map_some]
  | timestamp d =>
    unfold CatalogKey.candidate
    simp [CatalogKey.parts, CatalogKey.domain?, CatalogKey.relParts, domain?_parts,
      (by decide : provenancePart ≠ manifestsPart), (by decide : provenancePart ≠ catalogPart)]
  | endorsement d target id =>
    simp only [CatalogKey.valid, Bool.and_eq_true, beq_iff_eq] at valid
    unfold CatalogKey.candidate
    simp [CatalogKey.parts, CatalogKey.domain?, CatalogKey.relParts, domain?_parts,
      (by decide : provenancePart ≠ manifestsPart), (by decide : provenancePart ≠ catalogPart),
      stripKeySuffix_append, parseDigest64_hexId valid.1.2, parseDigest64_hexId valid.2]
  | «recall» d id =>
    simp only [CatalogKey.valid, Bool.and_eq_true, beq_iff_eq] at valid
    unfold CatalogKey.candidate
    simp [CatalogKey.parts, CatalogKey.domain?, CatalogKey.relParts, domain?_parts,
      (by decide : provenancePart ≠ manifestsPart), (by decide : provenancePart ≠ catalogPart),
      (by decide : recallsPart ≠ snapshotsPart), stripKeySuffix_append,
      parseDigest64_hexId valid.2]
  | globalRecall id =>
    simp only [CatalogKey.valid, beq_iff_eq] at valid
    unfold CatalogKey.candidate
    simp [CatalogKey.parts, CatalogKey.domain?, CatalogKey.relParts, Format.Keys.domain?,
      (by decide : provenancePart ≠ publicPart), (by decide : provenancePart ≠ privatePart),
      stripKeySuffix_append, parseDigest64_hexId valid]
  | compactLease d =>
    unfold CatalogKey.candidate
    simp [CatalogKey.parts, CatalogKey.domain?, CatalogKey.relParts, domain?_parts,
      (by decide : leasesPart ≠ manifestsPart), (by decide : leasesPart ≠ catalogPart),
      (by decide : leasesPart ≠ provenancePart)]

/-- `CatalogKey.parse` accepts exactly the renderings of valid catalog/provenance keys. -/
theorem CatalogKey.parse_eq_some_iff (text : Bytes) (k : CatalogKey) :
    CatalogKey.parse text = some k ↔ k.valid = true ∧ k.render = text := by
  constructor
  · intro parsed
    unfold CatalogKey.parse at parsed
    cases read : CatalogKey.candidate (SlashPath.split text) with
    | none => simp [read] at parsed
    | some found =>
      simp only [read, Option.filter] at parsed
      split at parsed
      · rename_i ok
        cases parsed
        simpa using ok
      · cases parsed
  · rintro ⟨valid, rfl⟩
    simp [CatalogKey.parse, split_render valid, candidate_parts valid, Option.filter, valid]

theorem CatalogKey.parse_render {k : CatalogKey} (valid : k.valid = true) :
    CatalogKey.parse k.render = some k :=
  (parse_eq_some_iff _ _).mpr ⟨valid, rfl⟩

theorem CatalogKey.render_of_parse {text : Bytes} {k : CatalogKey}
    (parsed : CatalogKey.parse text = some k) : k.render = text ∧ k.valid = true :=
  ((parse_eq_some_iff _ _).mp parsed).symm

theorem CatalogKey.render_injective {a b : CatalogKey} (va : a.valid = true) (vb : b.valid = true)
    (same : a.render = b.render) : a = b := by
  have h := parse_render va
  rw [same, parse_render vb] at h
  exact (Option.some.inj h).symm

private theorem list_lt_append_left {p a b : Bytes} : p ++ a < p ++ b ↔ a < b := by
  induction p with
  | nil => simp
  | cons x xs ih =>
    constructor
    · intro h
      cases h with
      | rel hlt => exact absurd hlt (UInt8.lt_irrefl x)
      | cons h => exact ih.mp h
    · intro h
      exact List.Lex.cons (ih.mpr h)

private theorem list_lt_append_eq_len {a₁ a₂ b₁ b₂ : Bytes} (hLen : a₁.length = a₂.length) :
    a₁ ++ b₁ < a₂ ++ b₂ ↔ a₁ < a₂ ∨ (a₁ = a₂ ∧ b₁ < b₂) := by
  induction a₁ generalizing a₂ with
  | nil =>
    cases a₂ with
    | nil => simp [List.lt_irrefl]
    | cons _ _ => simp at hLen
  | cons x xs ih =>
    cases a₂ with
    | nil => simp at hLen
    | cons y ys =>
      simp only [List.length_cons, Nat.add_right_cancel_iff] at hLen
      simp only [List.cons_append]
      constructor
      · intro h
        cases h with
        | rel hlt => exact .inl (List.Lex.rel hlt)
        | cons htail =>
          rcases (ih hLen).mp htail with hlt | ⟨rfl, hblt⟩
          · exact .inl (List.Lex.cons hlt)
          · exact .inr ⟨rfl, hblt⟩
      · rintro (hlt | ⟨heq, hblt⟩)
        · cases hlt with
          | rel hxy => exact List.Lex.rel hxy
          | cons htail => exact List.Lex.cons ((ih hLen).mpr (.inl htail))
        · simp only [List.cons.injEq] at heq
          rcases heq with ⟨rfl, rfl⟩
          exact List.Lex.cons ((ih hLen).mpr (.inr ⟨rfl, hblt⟩))

/-- **Lexicographic Manifest Key Order (`manifest_lex_order`):**
Within a domain, two rendered manifest keys `<domain>/manifests/<epoch20>-<seq20>.manifest`
sort lexicographically by UTF-8 byte order if and only if their `(epoch, seq)` pairs
sort lexicographically (`e₁ < e₂ ∨ (e₁ = e₂ ∧ s₁ < s₂)`). -/
theorem CatalogKey.manifest_lex_order (d : Domain) {e₁ e₂ s₁ s₂ : Nat}
    (he₁ : e₁ < seqLimit) (he₂ : e₂ < seqLimit)
    (hs₁ : s₁ < seqLimit) (hs₂ : s₂ < seqLimit) :
    (CatalogKey.manifest d e₁ s₁).render < (CatalogKey.manifest d e₂ s₂).render ↔
      e₁ < e₂ ∨ (e₁ = e₂ ∧ s₁ < s₂) := by
  have hRender : ∀ e s, (CatalogKey.manifest d e s).render =
      manifestsPrefix d ++ (seqText e ++ (0x2D :: (seqText s ++ manifestSuffix))) := by
    intro e s
    match d with
    | .public =>
      simp [CatalogKey.render, CatalogKey.parts, CatalogKey.domain?, CatalogKey.relParts,
        manifestsPrefix, domainParts, SlashPath.join, List.append_assoc]
    | .private name =>
      simp [CatalogKey.render, CatalogKey.parts, CatalogKey.domain?, CatalogKey.relParts,
        manifestsPrefix, domainParts, SlashPath.join, List.append_assoc]
  rw [hRender e₁ s₁, hRender e₂ s₂, list_lt_append_left]
  have hLenE : (seqText e₁).length = (seqText e₂).length := by
    simp only [seqText, digits_length]
  have hLenS : (seqText s₁).length = (seqText s₂).length := by
    simp only [seqText, digits_length]
  rw [list_lt_append_eq_len hLenE]
  have hCons : ∀ (c : UInt8) (x y : Bytes), (c :: x) < (c :: y) ↔ x < y := by
    intro c x y
    constructor
    · intro h
      cases h with
      | rel hlt => exact absurd hlt (UInt8.lt_irrefl c)
      | cons h => exact h
    · exact List.Lex.cons
  rw [hCons 0x2D, list_lt_append_eq_len hLenS]
  have hSufIrrefl : ¬ (manifestSuffix < manifestSuffix) := List.lt_irrefl _
  simp only [hSufIrrefl, and_false, or_false, seq_order he₁ he₂, seq_order hs₁ hs₂]
  have hEqE : seqText e₁ = seqText e₂ ↔ e₁ = e₂ := by
    constructor
    · intro h
      have h1 := parseSeq20_seqText he₁
      rw [h, parseSeq20_seqText he₂] at h1
      exact Option.some.inj h1.symm
    · intro h; rw [h]
  rw [hEqE]

/-- **Lexicographic Snapshot Key Order (`snapshot_lex_order`):**
Within a domain, two rendered signed Snapshot keys
`<domain>/provenance/snapshots/<epoch20>-<seq20>.cbor` sort lexicographically by
UTF-8 byte order if and only if their `(epoch, seq)` pairs sort lexicographically
(`e₁ < e₂ ∨ (e₁ = e₂ ∧ s₁ < s₂)`). Mirroring `manifest_lex_order`, epoch keying
prevents a waking stale-epoch zombie compactor from squatting on the live
compactor's `seq`. -/
theorem CatalogKey.snapshot_lex_order (d : Domain) {e₁ e₂ s₁ s₂ : Nat}
    (he₁ : e₁ < seqLimit) (he₂ : e₂ < seqLimit)
    (hs₁ : s₁ < seqLimit) (hs₂ : s₂ < seqLimit) :
    (CatalogKey.snapshot d e₁ s₁).render < (CatalogKey.snapshot d e₂ s₂).render ↔
      e₁ < e₂ ∨ (e₁ = e₂ ∧ s₁ < s₂) := by
  have hRender : ∀ e s, (CatalogKey.snapshot d e s).render =
      (SlashPath.join (domainParts d ++ [provenancePart, snapshotsPart]) ++ [0x2F]) ++
        (seqText e ++ (0x2D :: (seqText s ++ cborSuffix))) := by
    intro e s
    cases d with
    | «public» =>
      simp [CatalogKey.render, CatalogKey.parts, CatalogKey.domain?, CatalogKey.relParts,
        domainParts, SlashPath.join, List.append_assoc]
    | «private» name =>
      simp [CatalogKey.render, CatalogKey.parts, CatalogKey.domain?, CatalogKey.relParts,
        domainParts, SlashPath.join, List.append_assoc]
  rw [hRender e₁ s₁, hRender e₂ s₂, list_lt_append_left]
  have hLenE : (seqText e₁).length = (seqText e₂).length := by
    simp only [seqText, digits_length]
  have hLenS : (seqText s₁).length = (seqText s₂).length := by
    simp only [seqText, digits_length]
  rw [list_lt_append_eq_len hLenE]
  have hCons : ∀ (c : UInt8) (x y : Bytes), (c :: x) < (c :: y) ↔ x < y := by
    intro c x y
    constructor
    · intro h
      cases h with
      | rel hlt => exact absurd hlt (UInt8.lt_irrefl c)
      | cons h => exact h
    · exact List.Lex.cons
  rw [hCons 0x2D, list_lt_append_eq_len hLenS]
  have hSufIrrefl : ¬ (cborSuffix < cborSuffix) := List.lt_irrefl _
  simp only [hSufIrrefl, and_false, or_false, seq_order he₁ he₂, seq_order hs₁ hs₂]
  have hEqE : seqText e₁ = seqText e₂ ↔ e₁ = e₂ := by
    constructor
    · intro h
      have h1 := parseSeq20_seqText he₁
      rw [h, parseSeq20_seqText he₂] at h1
      exact Option.some.inj h1.symm
    · intro h; rw [h]
  rw [hEqE]

/-- Every valid `CatalogKey` is strictly disjoint from every valid main-store
`Format.Keys.Key` (`manifests`, `catalog`, `provenance`, `leases` never collide
with `packs`, `STORE`, `PROBE`, or `gc`). -/
theorem CatalogKey.disjoint_format_key {ck : CatalogKey} {fk : Key}
    (vck : ck.valid = true) (vfk : fk.valid = true) :
    ck.render ≠ Format.Keys.render fk := by
  intro same
  have hParts : ck.parts = fk.parts := by
    have h := congrArg SlashPath.split same
    rwa [CatalogKey.split_render vck, Format.Keys.split_render vfk] at h
  cases ck with
  | globalRecall id =>
    cases fk with
    | store | probe _ | lease | tombstone _ _ _ | walTombstone _ _ _ _
    | metaTombstone _ _ | walQuarantine _ _ _ =>
      simp only [CatalogKey.parts, CatalogKey.domain?, CatalogKey.relParts, Key.parts,
        List.cons.injEq] at hParts
      exact absurd hParts.1 (by decide)
    | pack d _ _ | index d _ _ =>
      cases d <;> simp only [CatalogKey.parts, CatalogKey.domain?, CatalogKey.relParts,
        Key.parts, domainParts, List.cons_append, List.nil_append, List.cons.injEq] at hParts <;>
        exact absurd hParts.1 (by decide)
  | manifest _ _ _ | manifestLatest _ | hotcache _ _ | hotcacheShard _ _
  | packDir _ _ | snapshot _ _ _ | timestamp _ | endorsement _ _ _
  | «recall» _ _ | compactLease _ =>
    have outside : ∀ {first : Bytes} {rest rest' : List Bytes}, first ≠ publicPart → first ≠ privatePart →
        ∀ d, domainParts d ++ rest' ≠ first :: rest := by
      intro first rest rest' hNotPub hNotPriv d eq
      exact (domainParts_head eq.symm).elim hNotPub hNotPriv
    cases fk with
    | store => exact absurd hParts (outside (by decide) (by decide) _)
    | probe nonce => exact absurd hParts (outside (by decide) (by decide) _)
    | lease => exact absurd hParts (outside (by decide) (by decide) _)
    | tombstone _ _ _ => exact absurd hParts (outside (by decide) (by decide) _)
    | walTombstone _ _ _ _ => exact absurd hParts (outside (by decide) (by decide) _)
    | metaTombstone _ _ => exact absurd hParts (outside (by decide) (by decide) _)
    | walQuarantine _ _ _ => exact absurd hParts (outside (by decide) (by decide) _)
    | pack d id nonce =>
      obtain ⟨_, hRel⟩ := domainParts_append_inj hParts
      simp only [CatalogKey.relParts, List.cons.injEq] at hRel
      exact absurd hRel.1 (by decide)
    | index d id nonce =>
      obtain ⟨_, hRel⟩ := domainParts_append_inj hParts
      simp only [CatalogKey.relParts, List.cons.injEq] at hRel
      exact absurd hRel.1 (by decide)

/-- A prefix-scoped startup probe key `<prefix_>PROBE/<hex-nonce>`. -/
def scopedProbe (prefix_ nonce : Bytes) : Bytes :=
  Store.ScopedStore.prefixProbeKey prefix_ (hexNonce nonce)

/-- Validity predicate for a prefix-scoped startup probe: `prefix_` must end on
a directory boundary (`""` or trailing `/`) and `nonce` must be 16 bytes. -/
def scopedProbeValid (prefix_ nonce : Bytes) : Bool :=
  Store.ScopedStore.probePrefixValid prefix_ && nonce.length == nonceBytes

/-- A prefix-scoped probe key always starts with the caller's writable prefix. -/
theorem scopedProbe_under_prefix (prefix_ nonce : Bytes) :
    Store.bytesPrefix prefix_ (scopedProbe prefix_ nonce) = true := by
  unfold scopedProbe Store.ScopedStore.prefixProbeKey
  rw [List.append_assoc]
  exact Store.bytesPrefix_append prefix_ _

/-- Distinct nonces under the same prefix produce distinct probe keys. -/
theorem scopedProbe_injective {prefix_ n₁ n₂ : Bytes}
    (same : scopedProbe prefix_ n₁ = scopedProbe prefix_ n₂) : n₁ = n₂ := by
  unfold scopedProbe Store.ScopedStore.prefixProbeKey at same
  have h1 : hexNonce n₁ = hexNonce n₂ := List.append_cancel_left same
  unfold hexNonce at h1
  have h2 := Ident.hexDecode_hexEncode n₁
  rw [h1, Ident.hexDecode_hexEncode n₂] at h2
  exact (Option.some.inj h2).symm

/-- Splitting bytes across a `/` after a slash-free component peels off that
component. -/
theorem split_cons_slash {a b : Bytes} (noSlash : (0x2F : UInt8) ∉ a) :
    SlashPath.split (a ++ 0x2F :: b) = a :: SlashPath.split b := by
  induction a with
  | nil => simp [SlashPath.split]
  | cons c cs ih =>
    have hne : c ≠ 0x2F := fun hc => noSlash (hc ▸ List.mem_cons_self)
    have hrest : (0x2F : UInt8) ∉ cs := fun hm => noSlash (List.mem_cons_of_mem _ hm)
    simp [SlashPath.split, hne, ih hrest, SlashPath.pushFront]

/-- Splitting a joined non-empty slash-free prefix followed by `/` and any
suffix yields the prefix components followed by the split suffix. -/
theorem split_join_slash {ps : List Bytes} (hne : ps ≠ []) (hns : NoSlash ps) (r : Bytes) :
    SlashPath.split (SlashPath.join ps ++ [0x2F] ++ r) = ps ++ SlashPath.split r := by
  induction ps with
  | nil => exact absurd rfl hne
  | cons p rest ih =>
    have hNo : (0x2F : UInt8) ∉ p := hns p List.mem_cons_self
    cases rest with
    | nil =>
      have hJoin : SlashPath.join [p] ++ [0x2F] ++ r = p ++ 0x2F :: r := by
        simp [SlashPath.join]
      rw [hJoin, split_cons_slash hNo]
      rfl
    | cons q qs =>
      have hRestNs : NoSlash (q :: qs) := fun c hc => hns c (List.mem_cons_of_mem _ hc)
      have hJoin : SlashPath.join (p :: q :: qs) ++ [0x2F] ++ r =
          p ++ 0x2F :: (SlashPath.join (q :: qs) ++ [0x2F] ++ r) := by
        simp [SlashPath.join, List.append_assoc]
      rw [hJoin, split_cons_slash hNo, ih (by simp) hRestNs]
      rfl

/-- A valid writer's WAL prefix never matches any key under another writer's
WAL prefix: splitting on `/` recovers the unique `(domain, writer)` pair. -/
theorem walPrefix_disjoint {d₁ d₂ : Domain} {w₁ w₂ : Bytes} {rest₁ rest₂ : Bytes}
    (vd₁ : domainValid d₁ = true) (vd₂ : domainValid d₂ = true)
    (vw₁ : validUtf8Name w₁ = true) (vw₂ : validUtf8Name w₂ = true)
    (same : walPrefix d₁ w₁ ++ rest₁ = walPrefix d₂ w₂ ++ rest₂) :
    d₁ = d₂ ∧ w₁ = w₂ ∧ rest₁ = rest₂ := by
  have noSlash₁ : NoSlash (domainParts d₁ ++ [walPart, w₁]) :=
    (domainParts_noSlash vd₁).append (.cons (by decide) (.cons (validUtf8Name_no_slash vw₁) .nil))
  have noSlash₂ : NoSlash (domainParts d₂ ++ [walPart, w₂]) :=
    (domainParts_noSlash vd₂).append (.cons (by decide) (.cons (validUtf8Name_no_slash vw₂) .nil))
  have ne₁ : domainParts d₁ ++ [walPart, w₁] ≠ [] := by
    cases d₁ <;> simp [domainParts]
  have ne₂ : domainParts d₂ ++ [walPart, w₂] ≠ [] := by
    cases d₂ <;> simp [domainParts]
  have hSplit := congrArg SlashPath.split same
  unfold walPrefix at hSplit
  rw [split_join_slash ne₁ noSlash₁ rest₁, split_join_slash ne₂ noSlash₂ rest₂] at hSplit
  rw [List.append_assoc, List.append_assoc] at hSplit
  have ⟨hd, hTail⟩ := domainParts_append_inj hSplit
  subst hd
  simp only [List.cons_append, List.nil_append, List.cons.injEq] at hTail
  obtain ⟨_, rfl, _⟩ := hTail
  exact ⟨rfl, rfl, List.append_cancel_left same⟩

private theorem splitSlash_eq_split : ∀ (bs : Bytes), Store.splitSlash bs = SlashPath.split bs
  | [] => rfl
  | b :: rest => by
    simp only [Store.splitSlash, SlashPath.split, splitSlash_eq_split rest]
    split
    · rfl
    · cases SlashPath.split rest <;> rfl

private theorem split_append_slash_last : ∀ {bs : Bytes}, bs.getLast? = some 0x2F →
    bs = bs.dropLast ++ [0x2F]
  | [], h => by simp at h
  | [x], h => by
    simp only [List.getLast?_singleton, Option.some.injEq] at h
    subst h
    rfl
  | x :: y :: rest, h => by
    simp only [List.getLast?_cons_cons] at h
    have ih := split_append_slash_last h
    simp only [List.dropLast_cons_of_ne_nil (by simp : (y :: rest) ≠ []), List.cons_append]
    exact congrArg (x :: ·) ih

/-- **Prefix-Scoped Probe Disjointness:**
For any valid startup probe `(prefix_, nonce)` (`scopedProbeValid prefix_ nonce = true`),
the rendered probe key `scopedProbe prefix_ nonce` NEVER parses as a non-probe
`Format.Keys.Key` and NEVER parses as any `CatalogKey`. -/
theorem scopedProbe_disjoint_nonprobe_keys {prefix_ nonce : Bytes}
    (hValid : scopedProbeValid prefix_ nonce = true) :
    (∀ k, parse (scopedProbe prefix_ nonce) = some k → ∃ n, k = .probe n) ∧
    CatalogKey.parse (scopedProbe prefix_ nonce) = none := by
  simp only [scopedProbeValid, Store.ScopedStore.probePrefixValid, Bool.and_eq_true,
    Bool.or_eq_true, beq_iff_eq] at hValid
  obtain ⟨hPre, hNonceLen⟩ := hValid
  have hTail : [0x50, 0x52, 0x4F, 0x42, 0x45, 0x2F] ++ hexNonce nonce =
      probePart ++ 0x2F :: hexNonce nonce := rfl
  rcases hPre with hEmpty | ⟨hLast, hMatch⟩
  · have hNil : prefix_ = [] := List.isEmpty_iff.mp hEmpty
    subst hNil
    have hEqProbe : scopedProbe [] nonce = render (.probe nonce) := by
      simp [scopedProbe, Store.ScopedStore.prefixProbeKey, render, Key.parts, SlashPath.join,
        probePart, Ident.ascii]
    rw [hEqProbe]
    constructor
    · intro k hk
      have hKeyValid : (Key.probe nonce).valid = true := by simp [Key.valid, hNonceLen]
      rw [parse_render hKeyValid] at hk
      exact ⟨nonce, (Option.some.inj hk).symm⟩
    · cases hCk : CatalogKey.parse (render (.probe nonce)) with
      | none => rfl
      | some ck =>
        obtain ⟨hCkRender, hCkValid⟩ := CatalogKey.render_of_parse hCk
        exact absurd hCkRender (CatalogKey.disjoint_format_key hCkValid (by simp [Key.valid, hNonceLen]))
  · have hPrefixDecomp := split_append_slash_last hLast
    have hArea : ∃ d head tail, domainValid d = true ∧
        (head = probePart ∨ head = walPart) ∧
        SlashPath.split (scopedProbe prefix_ nonce) = domainParts d ++ head :: tail := by
      cases hParts : Store.splitSlash prefix_.dropLast with
      | nil => simp [hParts] at hMatch
      | cons a rest =>
        cases rest with
        | nil =>
          simp only [hParts, beq_iff_eq] at hMatch
          have hPub : a = publicPart := hMatch
          have hJoinDrop : SlashPath.join [publicPart] = prefix_.dropLast := by
            rw [← hPub, ← hParts, splitSlash_eq_split]
            exact SlashPath.join_split prefix_.dropLast
          have hNoSlash : NoSlash [publicPart] := .cons (by decide) .nil
          refine ⟨.public, probePart, [hexNonce nonce], rfl, .inl rfl, ?_⟩
          unfold scopedProbe Store.ScopedStore.prefixProbeKey
          rw [hPrefixDecomp, ← hJoinDrop, List.append_assoc,
            split_join_slash (by simp) hNoSlash, hTail, split_cons_slash (by decide)]
          unfold hexNonce
          rw [SlashPath.split_of_no_slash (hexEncode_no_slash nonce)]
          rfl
        | cons b rest2 =>
          cases rest2 with
          | nil =>
            simp only [hParts, Bool.and_eq_true, beq_iff_eq] at hMatch
            obtain ⟨ha, hDom⟩ := hMatch
            have hPriv : a = privatePart := ha
            have hDomUtf8 : validUtf8Name b = true := Domain.valid_utf8Name hDom
            have hJoinDrop : SlashPath.join [privatePart, b] = prefix_.dropLast := by
              rw [← hPriv, ← hParts, splitSlash_eq_split]
              exact SlashPath.join_split prefix_.dropLast
            have hNoSlash : NoSlash [privatePart, b] :=
              .cons (by decide) (.cons (validUtf8Name_no_slash hDomUtf8) .nil)
            refine ⟨.private b, probePart, [hexNonce nonce], hDom, .inl rfl, ?_⟩
            unfold scopedProbe Store.ScopedStore.prefixProbeKey
            rw [hPrefixDecomp, ← hJoinDrop, List.append_assoc,
              split_join_slash (by simp) hNoSlash, hTail, split_cons_slash (by decide)]
            unfold hexNonce
            rw [SlashPath.split_of_no_slash (hexEncode_no_slash nonce)]
            rfl
          | cons c rest3 =>
            cases rest3 with
            | nil =>
              simp only [hParts, Bool.and_eq_true, beq_iff_eq] at hMatch
              obtain ⟨⟨ha, hb⟩, hc⟩ := hMatch
              have hPub : a = publicPart := ha
              have hWal : b = walPart := hb
              have hWU : validUtf8Name c = true := validWriterName_utf8 hc
              have hJoinDrop : SlashPath.join [publicPart, walPart, c] = prefix_.dropLast := by
                rw [← hPub, ← hWal, ← hParts, splitSlash_eq_split]
                exact SlashPath.join_split prefix_.dropLast
              have hNoSlash : NoSlash [publicPart, walPart, c] :=
                .cons (by decide) (.cons (by decide) (.cons (validUtf8Name_no_slash hWU) .nil))
              refine ⟨.public, walPart, [c, probePart, hexNonce nonce], rfl, .inr rfl, ?_⟩
              unfold scopedProbe Store.ScopedStore.prefixProbeKey
              rw [hPrefixDecomp, ← hJoinDrop, List.append_assoc,
                split_join_slash (by simp) hNoSlash, hTail, split_cons_slash (by decide)]
              unfold hexNonce
              rw [SlashPath.split_of_no_slash (hexEncode_no_slash nonce)]
              rfl
            | cons d rest4 =>
              cases rest4 with
              | nil =>
                simp only [hParts, Bool.and_eq_true, beq_iff_eq] at hMatch
                obtain ⟨⟨⟨ha, hDom⟩, hc⟩, hd⟩ := hMatch
                have hPriv : a = privatePart := ha
                have hWal : c = walPart := hc
                have hDomUtf8 : validUtf8Name b = true := Domain.valid_utf8Name hDom
                have hWU : validUtf8Name d = true := validWriterName_utf8 hd
                have hJoinDrop : SlashPath.join [privatePart, b, walPart, d] = prefix_.dropLast := by
                  rw [← hPriv, ← hWal, ← hParts, splitSlash_eq_split]
                  exact SlashPath.join_split prefix_.dropLast
                have hNoSlash : NoSlash [privatePart, b, walPart, d] :=
                  .cons (by decide) (.cons (validUtf8Name_no_slash hDomUtf8)
                    (.cons (by decide) (.cons (validUtf8Name_no_slash hWU) .nil)))
                refine ⟨.private b, walPart, [d, probePart, hexNonce nonce], hDom, .inr rfl, ?_⟩
                unfold scopedProbe Store.ScopedStore.prefixProbeKey
                rw [hPrefixDecomp, ← hJoinDrop, List.append_assoc,
                  split_join_slash (by simp) hNoSlash, hTail, split_cons_slash (by decide)]
                unfold hexNonce
                rw [SlashPath.split_of_no_slash (hexEncode_no_slash nonce)]
                rfl
              | cons _ _ => simp [hParts] at hMatch
    obtain ⟨d, head, tail, _, hHead, hSplitProbe⟩ := hArea
    constructor
    · intro k hk
      obtain ⟨hKRender, hKValid⟩ := render_of_parse hk
      have hEqParts := congrArg SlashPath.split hKRender
      rw [split_render hKValid, hSplitProbe] at hEqParts
      cases k with
      | store =>
        rcases domainParts_head hEqParts with h1 | h2
        · exact absurd h1 (by decide)
        · exact absurd h2 (by decide)
      | probe _ =>
        rcases domainParts_head hEqParts with h1 | h2
        · exact absurd h1 (by decide)
        · exact absurd h2 (by decide)
      | lease =>
        rcases domainParts_head hEqParts with h1 | h2
        · exact absurd h1 (by decide)
        · exact absurd h2 (by decide)
      | tombstone _ _ _ =>
        rcases domainParts_head hEqParts with h1 | h2
        · exact absurd h1 (by decide)
        · exact absurd h2 (by decide)
      | walTombstone _ _ _ _ =>
        rcases domainParts_head hEqParts with h1 | h2
        · exact absurd h1 (by decide)
        · exact absurd h2 (by decide)
      | metaTombstone _ _ =>
        rcases domainParts_head hEqParts with h1 | h2
        · exact absurd h1 (by decide)
        · exact absurd h2 (by decide)
      | walQuarantine _ _ _ =>
        rcases domainParts_head hEqParts with h1 | h2
        · exact absurd h1 (by decide)
        · exact absurd h2 (by decide)
      | pack _ _ _ =>
        have ⟨_, hTailEq⟩ := domainParts_append_inj hEqParts
        simp only [List.cons.injEq] at hTailEq
        rcases hHead with rfl | rfl
        · exact absurd hTailEq.1 (by decide)
        · exact absurd hTailEq.1 (by decide)
      | index _ _ _ =>
        have ⟨_, hTailEq⟩ := domainParts_append_inj hEqParts
        simp only [List.cons.injEq] at hTailEq
        rcases hHead with rfl | rfl
        · exact absurd hTailEq.1 (by decide)
        · exact absurd hTailEq.1 (by decide)
    · cases hCk : CatalogKey.parse (scopedProbe prefix_ nonce) with
      | none => rfl
      | some ck =>
        obtain ⟨hCkRender, hCkValid⟩ := CatalogKey.render_of_parse hCk
        have hEqParts := congrArg SlashPath.split hCkRender
        rw [CatalogKey.split_render hCkValid, hSplitProbe] at hEqParts
        cases ck with
        | globalRecall _ =>
          exfalso
          simp only [CatalogKey.parts, CatalogKey.domain?, CatalogKey.relParts] at hEqParts
          exact (domainParts_head hEqParts).elim (by decide) (by decide)
        | manifest _ _ _ | manifestLatest _ | hotcache _ _ | hotcacheShard _ _
        | packDir _ _ | snapshot _ _ _ | timestamp _ | endorsement _ _ _
        | «recall» _ _ | compactLease _ =>
          have ⟨_, hTailEq⟩ := domainParts_append_inj hEqParts
          rcases hHead with rfl | rfl <;>
            simp only [CatalogKey.relParts, List.cons.injEq] at hTailEq <;>
              exact absurd hTailEq.1 (by decide)

end Terrane.Format.Keys
