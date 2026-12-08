import Terrane.Cbor
import Terrane.Ident
import Terrane.Refs
import Terrane.Store
import Terrane.Domains

/-!
# Store keys

A store is a set of keys in one bucket or one directory. This module is the
complete list of them: `Key` has one constructor per kind of key, `render`
writes a key's text, and `parse` reads it back. A program never builds a key
any other way, and a key `parse` refuses is not part of the store.

```text
STORE                                         the store record
PROBE/<nonce>                                 a per-invocation startup probe key
<domain>/packs/<aa>/<id>-<nonce>.pack         a pack
<domain>/packs/<aa>/<id>-<nonce>.idx          its index
<domain>/refs/<ref name>                      a ref record
<domain>/logs/<ref name>/<seq>                one ref log entry
gc/lease                                      the collector's lease
gc/trash/<domain>/<id>-<nonce>                a pack's tombstone

<domain>    public | private/<name>           (<name> is validUtf8Name)
<id>        the pack identifier as 64 lowercase hexadecimal digits
<aa>        the first two of those digits
<nonce>     a 16-byte (128-bit) random nonce as 32 lowercase hexadecimal digits
<ref name>  heads/... | tags/... | jobs/...   (Terrane.Refs.Name)
<seq>       the record's seq (< 2^64) as exactly 20 decimal digits
```

Components are joined with `/`. The name of a private domain is one valid
UTF-8 protocol name (`validUtf8Name`), so it is valid UTF-8 with no ASCII
control characters and exactly one component; that is what makes the text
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

**One domain, one prefix.** Everything a domain owns, its packs, indexes,
refs, and logs, lies under `public/` or `private/<name>/`, and nothing else
does. Tombstones lie under `gc/`, outside every domain's prefix. A sequence
number is below `2^64` (`Cbor.limit`) and written as 20 digits with leading
zeros, so one ref's log keys sort as text in numeric order.
`Terrane.Format.KeyListing` defines the prefixes a program lists by and
proves what each listing returns.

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

/-- `public`. -/
def publicPart : Bytes := Ident.ascii "public"

/-- `private`. -/
def privatePart : Bytes := Ident.ascii "private"

/-- `packs`. -/
def packsPart : Bytes := Ident.ascii "packs"

/-- `refs`. -/
def refsPart : Bytes := Ident.ascii "refs"

/-- `logs`. -/
def logsPart : Bytes := Ident.ascii "logs"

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

/-- Whether a domain can be named in a key: a private domain's name is one
valid UTF-8 protocol name (`validUtf8Name`). -/
def domainValid : Domain → Bool
  | .public => true
  | .private name => validUtf8Name name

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
  | «private» name => exact .cons (by decide) (.cons (Refs.validUtf8Name_no_slash valid) .nil)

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

/-- The bound on a sequence number in a log key: `2^64` (`Cbor.limit`),
matching the CBOR unsigned integer bound of ref records. -/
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
  /-- A ref of a domain. -/
  | ref (domain : Domain) (name : Refs.Name)
  /-- The log entry of a ref for the record with this `seq`. -/
  | log (domain : Domain) (name : Refs.Name) (seq : Nat)
  /-- `gc/lease`: the collector's lease. -/
  | lease
  /-- The tombstone of a pack of a domain. -/
  | tombstone (domain : Domain) (id : Digest) (nonce : Bytes)
  deriving DecidableEq, Repr

/-- Whether a key can be written: a valid domain, a 32-byte identifier, a
16-byte nonce, a valid ref name, a sequence number below `2^64`. -/
def Key.valid : Key → Bool
  | .store | .lease => true
  | .probe nonce => nonce.length == nonceBytes
  | .pack d id nonce | .index d id nonce | .tombstone d id nonce =>
    domainValid d && id.bytes.length == 32 && nonce.length == nonceBytes
  | .ref d name => domainValid d && name.valid
  | .log d name seq => domainValid d && name.valid && decide (seq < seqLimit)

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

/-- The components of a ref name: its kind, then its path. -/
def nameParts (name : Refs.Name) : List Bytes :=
  name.space.text :: name.path

/-- The components of a key. -/
def Key.parts : Key → List Bytes
  | .store => [storePart]
  | .probe nonce => [probePart, hexNonce nonce]
  | .pack d id nonce => domainParts d ++ [packsPart, fan id, packStem id nonce ++ packSuffix]
  | .index d id nonce => domainParts d ++ [packsPart, fan id, packStem id nonce ++ indexSuffix]
  | .ref d name => domainParts d ++ refsPart :: nameParts name
  | .log d name seq => domainParts d ++ logsPart :: (nameParts name ++ [seqText seq])
  | .lease => [gcPart, leasePart]
  | .tombstone d id nonce => gcPart :: trashPart :: (domainParts d ++ [packStem id nonce])

/-- The text of a key: its components joined with `/`. -/
def render (key : Key) : Bytes :=
  Refs.join key.parts

/-- The request discipline of a key. `PROBE/<nonce>` has none: the startup
probe sends it every kind of request and nothing else uses it. -/
def Key.keyClass : Key → Option Store.KeyClass
  | .store | .pack _ _ _ | .index _ _ _ | .log _ _ _ => some .immutable
  | .ref _ _ | .lease => some .swap
  | .tombstone _ _ _ => some .tombstone
  | .probe _ => none

/-- The domain whose prefix a key lies under. The store record, probe keys,
and the collector's keys, tombstones included, lie under none. -/
def Key.domain? : Key → Option Domain
  | .pack d _ _ | .index d _ _ | .ref d _ | .log d _ _ => some d
  | .store | .probe _ | .lease | .tombstone _ _ _ => none

/-- `PROBE/<nonce>` keys are the only keys outside the key classes. -/
theorem keyClass_none_iff (key : Key) : key.keyClass = none ↔ ∃ nonce, key = .probe nonce := by
  cases key <;> simp [Key.keyClass]

/-! ## Parsing -/

/-- The digest a hexadecimal component denotes. -/
def digest? (text : Bytes) : Option Digest :=
  (Ident.hexDecode text).map Digest.mk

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

/-- Reads a ref name from its components. -/
def name? : List Bytes → Option Refs.Name
  | [] => none
  | space :: path => (Refs.Space.parse space).map fun space => ⟨space, path⟩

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
    else if area = refsPart then (name? rest).map (.ref d)
    else if area = logsPart then
      match rest.getLast?, name? rest.dropLast with
      | some seq, some name => (number seq).map (.log d name)
      | _, _ => none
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
        else
          match domain? rest with
          | some (d, [stem]) => (parsePackStem stem).map fun (id, nonce) => .tombstone d id nonce
          | _ => none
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
  (candidate (Refs.split text)).filter fun key => key.valid && decide (render key = text)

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

/-- A ref name is read back from its components. -/
theorem name?_nameParts (name : Refs.Name) : name? (nameParts name) = some name := by
  simp [name?, nameParts, Refs.Space.parse_text]

/-- A valid ref name's components have no slash. -/
theorem nameParts_noSlash {name : Refs.Name} (valid : name.valid = true) :
    NoSlash (nameParts name) := by
  simp only [Refs.Name.valid, Bool.and_eq_true, List.all_eq_true] at valid
  refine .cons (Refs.Space.no_slash _) ?_
  intro c mem
  exact Refs.validUtf8Name_no_slash (valid.2 c mem)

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
  | ref d name =>
    rw [Key.parts, candidate_domain]
    simp [within, name?_nameParts, (by decide : refsPart ≠ packsPart)]
  | log d name seq =>
    simp only [Key.valid, Bool.and_eq_true, decide_eq_true_eq] at valid
    have read : number (seqText seq) = some seq :=
      number_digits (Nat.lt_trans valid.2 seqLimit_lt_pow)
    rw [Key.parts, candidate_domain]
    simp [within, name?_nameParts, read, (by decide : logsPart ≠ packsPart),
      (by decide : logsPart ≠ refsPart)]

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
  | pack d id nonce =>
    simp only [Key.valid, Bool.and_eq_true] at valid
    exact (domainParts_noSlash valid.1.1).append
      (.cons (by decide) (.cons (short id) (.cons (file id nonce _ (by decide)) .nil)))
  | index d id nonce =>
    simp only [Key.valid, Bool.and_eq_true] at valid
    exact (domainParts_noSlash valid.1.1).append
      (.cons (by decide) (.cons (short id) (.cons (file id nonce _ (by decide)) .nil)))
  | ref d name =>
    simp only [Key.valid, Bool.and_eq_true] at valid
    exact (domainParts_noSlash valid.1).append (.cons (by decide) (nameParts_noSlash valid.2))
  | log d name seq =>
    simp only [Key.valid, Bool.and_eq_true] at valid
    exact (domainParts_noSlash valid.1.1).append (.cons (by decide)
      ((nameParts_noSlash valid.1.2).append (.cons (digits_no_slash _ _) .nil)))

/-- Splitting a valid key's text gives back its components. -/
theorem split_render {key : Key} (valid : key.valid = true) :
    Refs.split (render key) = key.parts :=
  Refs.split_join (parts_ne_nil key) (parts_noSlash valid)

/-- `parse` accepts exactly the renderings of valid keys: one text per key
and one key per text. -/
theorem parse_eq_some_iff (text : Bytes) (key : Key) :
    parse text = some key ↔ key.valid = true ∧ render key = text := by
  constructor
  · intro parsed
    unfold parse at parsed
    cases read : candidate (Refs.split text) with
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

end Terrane.Format.Keys
