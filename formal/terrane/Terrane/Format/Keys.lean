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
PROBE                                         the startup probe's scratch key
<domain>/packs/<aa>/<id>.pack                 a pack
<domain>/packs/<aa>/<id>.idx                  its index
<domain>/refs/<ref name>                      a ref record
<domain>/logs/<ref name>/<seq>                one ref log entry
gc/lease                                      the collector's lease
gc/trash/<domain>/<id>                        a pack's tombstone

<domain>    public | private/<name>
<id>        the pack identifier as 64 lowercase hexadecimal digits
<aa>        the first two of those digits
<ref name>  heads/... | tags/... | jobs/...   (Terrane.Refs.Name)
<seq>       the record's seq as exactly 20 decimal digits
```

Components are joined with `/`. The name of a private domain is one valid
entry name (`validName`), so it is exactly one component; that is what makes
the text unambiguous. The pack identifier is written without the `blake3:`
scheme so that a key holds only characters every object store and filesystem
accepts in a name.

**One domain, one prefix.** Everything a domain owns, its packs, indexes,
refs, and logs, lies under `public/` or `private/<name>/`, and nothing else
does (`list_domain`). Tombstones lie under `gc/`, outside every domain's
prefix, so listing or copying a domain never returns the collector's state.
A gateway that serves one domain lists and signs URLs under that domain's
prefix only.

**What the collector lists.** `refsPrefix` finds every ref of a domain
(`list_refs`), `packsPrefix` every pack and index (`list_packs`), and
`trashPrefix` every tombstone of the store (`list_trash`).

**Log order.** A sequence number is 20 digits with leading zeros, which holds
every number below 2^64. The keys of one ref's log therefore sort as text in
the order of their numbers (`log_order`), and a LIST returns them oldest
first.

**Key classes.** `Key.keyClass` gives the request discipline of
`Terrane.Store.KeyClass` for every key but `PROBE`. `PROBE` has none: the
startup probe creates it, swaps it, and deletes it, which no class permits,
and nothing else ever touches it.

`parse` reads a candidate key out of the components and accepts it only if
the key is valid and renders to the input byte for byte. It therefore
accepts exactly the texts `render` writes (`parse_eq_some_iff`).

## Theorems

* `number_digits`: a number is read back from its digits.
* `parse_eq_some_iff`: `parse` accepts exactly the renderings of valid keys.
* `parse_render`, `render_of_parse`: the two directions.
* `render_injective`: different valid keys have different texts.
* `keyClass_none_iff`: `PROBE` is the only key outside the key classes.
* `listed_iff`: a key lies under a component prefix exactly when its
  components begin with that prefix's components.
* `list_domain`: a domain's prefix holds exactly that domain's packs,
  indexes, refs, and logs.
* `list_refs`, `list_packs`, `list_trash`: what each collector listing
  returns.
* `seq_order`, `log_order`: sequence numbers and log keys sort as text in
  numeric order.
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
valid entry name. -/
def domainValid : Domain → Bool
  | .public => true
  | .private name => validName name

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
  | «private» name => exact .cons (by decide) (.cons (Refs.validName_no_slash valid) .nil)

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

/-- The bound on a sequence number in a log key: 10^20, above every 64-bit
number. -/
def seqLimit : Nat := 100000000000000000000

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
  order_iff (bound := seqLimit) (fun a b ha hb lt => digits_lt seqWidth a b ha hb lt) ha hb

/-! ## Keys -/

/-- A key of a store. -/
inductive Key where
  /-- `STORE`: the store record. -/
  | store
  /-- `PROBE`: the startup probe's scratch key. -/
  | probe
  /-- A pack of a domain, by pack identifier. -/
  | pack (domain : Domain) (id : Digest)
  /-- The index of a pack of a domain. -/
  | index (domain : Domain) (id : Digest)
  /-- A ref of a domain. -/
  | ref (domain : Domain) (name : Refs.Name)
  /-- The log entry of a ref for the record with this `seq`. -/
  | log (domain : Domain) (name : Refs.Name) (seq : Nat)
  /-- `gc/lease`: the collector's lease. -/
  | lease
  /-- The tombstone of a pack of a domain. -/
  | tombstone (domain : Domain) (id : Digest)
  deriving DecidableEq, Repr

/-- Whether a key can be written: a valid domain, a 32-byte identifier, a
valid ref name, a sequence number below 10^20. -/
def Key.valid : Key → Bool
  | .store | .probe | .lease => true
  | .pack d id | .index d id | .tombstone d id => domainValid d && id.bytes.length == 32
  | .ref d name => domainValid d && name.valid
  | .log d name seq => domainValid d && name.valid && decide (seq < seqLimit)

/-- A pack identifier as it appears in a key: 64 lowercase hexadecimal
digits. -/
def hexId (id : Digest) : Bytes :=
  Ident.hexEncode id.bytes

/-- The fan-out directory of a pack: the first two digits of its identifier. -/
def fan (id : Digest) : Bytes :=
  (hexId id).take 2

/-- The components of a ref name: its kind, then its path. -/
def nameParts (name : Refs.Name) : List Bytes :=
  name.space.text :: name.path

/-- The components of a key. -/
def Key.parts : Key → List Bytes
  | .store => [storePart]
  | .probe => [probePart]
  | .pack d id => domainParts d ++ [packsPart, fan id, hexId id ++ packSuffix]
  | .index d id => domainParts d ++ [packsPart, fan id, hexId id ++ indexSuffix]
  | .ref d name => domainParts d ++ refsPart :: nameParts name
  | .log d name seq => domainParts d ++ logsPart :: (nameParts name ++ [seqText seq])
  | .lease => [gcPart, leasePart]
  | .tombstone d id => gcPart :: trashPart :: (domainParts d ++ [hexId id])

/-- The text of a key: its components joined with `/`. -/
def render (key : Key) : Bytes :=
  Refs.join key.parts

/-- The request discipline of a key. `PROBE` has none: the startup probe
sends it every kind of request and nothing else uses it. -/
def Key.keyClass : Key → Option Store.KeyClass
  | .store | .pack _ _ | .index _ _ | .log _ _ _ => some .immutable
  | .ref _ _ | .lease => some .swap
  | .tombstone _ _ => some .tombstone
  | .probe => none

/-- The domain whose prefix a key lies under. The store record, the probe
key, and the collector's keys, tombstones included, lie under none. -/
def Key.domain? : Key → Option Domain
  | .pack d _ | .index d _ | .ref d _ | .log d _ _ => some d
  | .store | .probe | .lease | .tombstone _ _ => none

/-- `PROBE` is the only key outside the key classes. -/
theorem keyClass_none_iff (key : Key) : key.keyClass = none ↔ key = .probe := by
  cases key <;> simp [Key.keyClass]

/-! ## Parsing -/

/-- The digest a hexadecimal component denotes. -/
def digest? (text : Bytes) : Option Digest :=
  (Ident.hexDecode text).map Digest.mk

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
        if file.drop 64 = packSuffix then (digest? (file.take 64)).map (.pack d)
        else if file.drop 64 = indexSuffix then (digest? (file.take 64)).map (.index d)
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
    else if first = probePart then some .probe
    else if first = gcPart then
      match rest with
      | [] => none
      | second :: rest =>
        if second = leasePart then some .lease
        else
          match domain? rest with
          | some (d, [id]) => (digest? id).map (.tombstone d)
          | _ => none
    else
      match domain? (first :: rest) with
      | some (d, rest) => within d rest
      | none => none

/-- The key a text denotes. Accepts exactly the texts `render` writes for
valid keys: it splits the text at every `/`, reads a candidate key, and
requires that the key is valid and renders to the input byte for byte. An
empty component, a doubled or trailing slash, an uppercase digit, a sequence
number that is not 20 digits, and a fan-out directory that does not match
the identifier are all refused. -/
def parse (text : Bytes) : Option Key :=
  (candidate (Refs.split text)).filter fun key => key.valid && decide (render key = text)

/-- A pack identifier is 64 digits in a key. -/
theorem hexId_length {id : Digest} (whole : id.bytes.length = 32) : (hexId id).length = 64 := by
  rw [hexId, Ident.hexEncode_length, whole]

/-- A pack identifier is read back from its digits. -/
theorem digest?_hexId (id : Digest) : digest? (hexId id) = some id := by
  simp [digest?, hexId, Ident.hexDecode_hexEncode]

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

/-- A ref name is read back from its components. -/
theorem name?_nameParts (name : Refs.Name) : name? (nameParts name) = some name := by
  simp [name?, nameParts, Refs.Space.parse_text]

/-- A valid ref name's components have no slash. -/
theorem nameParts_noSlash {name : Refs.Name} (valid : name.valid = true) :
    NoSlash (nameParts name) := by
  simp only [Refs.Name.valid, Bool.and_eq_true, List.all_eq_true] at valid
  refine .cons (Refs.Space.no_slash _) ?_
  intro c mem
  exact Refs.validName_no_slash (valid.2 c mem)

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
  | probe => simp [Key.parts, candidate, (by decide : probePart ≠ storePart)]
  | lease =>
    simp [Key.parts, candidate, (by decide : gcPart ≠ storePart),
      (by decide : gcPart ≠ probePart)]
  | tombstone d id =>
    simp [Key.parts, candidate, (by decide : gcPart ≠ storePart),
      (by decide : gcPart ≠ probePart), (by decide : trashPart ≠ leasePart), domain?_parts,
      digest?_hexId]
  | pack d id =>
    simp only [Key.valid, Bool.and_eq_true, beq_iff_eq] at valid
    have length := hexId_length valid.2
    rw [Key.parts, candidate_domain]
    simp [within, List.drop_left' length, List.take_left' length, digest?_hexId]
  | index d id =>
    simp only [Key.valid, Bool.and_eq_true, beq_iff_eq] at valid
    have length := hexId_length valid.2
    rw [Key.parts, candidate_domain]
    simp [within, List.drop_left' length, List.take_left' length, digest?_hexId,
      (by decide : indexSuffix ≠ packSuffix)]
  | ref d name =>
    rw [Key.parts, candidate_domain]
    simp [within, name?_nameParts, (by decide : refsPart ≠ packsPart)]
  | log d name seq =>
    simp only [Key.valid, Bool.and_eq_true, decide_eq_true_eq] at valid
    have read : number (seqText seq) = some seq := number_digits valid.2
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
  have file : ∀ id (suffix : Bytes), (0x2F : UInt8) ∉ suffix →
      (0x2F : UInt8) ∉ hexId id ++ suffix :=
    fun id suffix clean mem => (List.mem_append.mp mem).elim (hex id) clean
  cases key with
  | store => exact .cons (by decide) .nil
  | probe => exact .cons (by decide) .nil
  | lease => exact .cons (by decide) (.cons (by decide) .nil)
  | tombstone d id =>
    simp only [Key.valid, Bool.and_eq_true] at valid
    exact .cons (by decide) (.cons (by decide)
      ((domainParts_noSlash valid.1).append (.cons (hex id) .nil)))
  | pack d id =>
    simp only [Key.valid, Bool.and_eq_true] at valid
    exact (domainParts_noSlash valid.1).append
      (.cons (by decide) (.cons (short id) (.cons (file id _ (by decide)) .nil)))
  | index d id =>
    simp only [Key.valid, Bool.and_eq_true] at valid
    exact (domainParts_noSlash valid.1).append
      (.cons (by decide) (.cons (short id) (.cons (file id _ (by decide)) .nil)))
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

/-! ## Prefixes -/

/-- The text every key under the given leading components begins with: the
components joined with `/`, then one more `/`. -/
def listPrefix (front : List Bytes) : Bytes :=
  Refs.join front ++ [0x2F]

/-- The prefix of everything a domain owns: `public/` or `private/<name>/`. -/
def domainPrefix (d : Domain) : Bytes :=
  listPrefix (domainParts d)

/-- The prefix a collector lists to find every ref of a domain. -/
def refsPrefix (d : Domain) : Bytes :=
  listPrefix (domainParts d ++ [refsPart])

/-- The prefix a collector lists to find every pack and index of a domain. -/
def packsPrefix (d : Domain) : Bytes :=
  listPrefix (domainParts d ++ [packsPart])

/-- The prefix a collector lists to find every tombstone: `gc/trash/`. -/
def trashPrefix : Bytes :=
  listPrefix [gcPart, trashPart]

/-- Joining two non-empty component lists puts one `/` between them. -/
theorem join_append : ∀ {front back : List Bytes}, front ≠ [] → back ≠ [] →
    Refs.join (front ++ back) = Refs.join front ++ 0x2F :: Refs.join back
  | [], _, ne, _ => absurd rfl ne
  | [_], [], _, ne => absurd rfl ne
  | [_], _ :: _, _, _ => rfl
  | first :: second :: rest, back, _, ne => by
    have tail := join_append (front := second :: rest) (List.cons_ne_nil _ _) ne
    simp only [List.cons_append] at tail ⊢
    simp only [Refs.join, tail, List.append_assoc, List.cons_append]

/-- Text that begins with slash-free components and a `/` splits into those
components and the split of the rest. -/
theorem split_join_append : ∀ {front : List Bytes} (tail : Bytes), front ≠ [] → NoSlash front →
    Refs.split (Refs.join front ++ 0x2F :: tail) = front ++ Refs.split tail
  | [], _, ne, _ => absurd rfl ne
  | [only], tail, _, clean => by
    simpa [Refs.join] using Refs.split_append tail (clean only List.mem_cons_self)
  | first :: second :: rest, tail, _, clean => by
    have inner := split_join_append (front := second :: rest) tail (List.cons_ne_nil _ _)
      fun c mem => clean c (List.mem_cons_of_mem _ mem)
    simp only [Refs.join, List.append_assoc, List.cons_append]
    rw [Refs.split_append _ (clean first List.mem_cons_self), inner]
    rfl

/-- A valid key's text begins with a component prefix exactly when its
components begin with the prefix's components and go on. A LIST by such a
prefix therefore returns the keys below those components and no others; in
particular `private/a/` never matches a key of `private/ab`. -/
theorem listed_iff {front : List Bytes} {key : Key} (valid : key.valid = true)
    (nonempty : front ≠ []) (clean : NoSlash front) :
    listPrefix front <+: render key ↔ ∃ back, back ≠ [] ∧ key.parts = front ++ back := by
  constructor
  · rintro ⟨tail, same⟩
    have split := congrArg Refs.split same
    rw [split_render valid, listPrefix, List.append_assoc, List.singleton_append,
      split_join_append tail nonempty clean] at split
    exact ⟨Refs.split tail, Refs.split_ne_nil tail, split.symm⟩
  · rintro ⟨back, more, parts⟩
    refine ⟨Refs.join back, ?_⟩
    rw [render, parts, join_append nonempty more, listPrefix, List.append_assoc,
      List.singleton_append]

/-- The keys whose components begin with a domain's path, and what follows
the path in each. -/
theorem split_domain {key : Key} {d : Domain} {tail : List Bytes}
    (parts : key.parts = domainParts d ++ tail) :
    (∃ id, key = .pack d id ∧ tail = [packsPart, fan id, hexId id ++ packSuffix]) ∨
      (∃ id, key = .index d id ∧ tail = [packsPart, fan id, hexId id ++ indexSuffix]) ∨
      (∃ name, key = .ref d name ∧ tail = refsPart :: nameParts name) ∨
      (∃ name seq, key = .log d name seq ∧
        tail = logsPart :: (nameParts name ++ [seqText seq])) := by
  have outside : ∀ {first : Bytes} {rest : List Bytes}, first ≠ publicPart → first ≠ privatePart →
      first :: rest ≠ domainParts d ++ tail := fun notPublic notPrivate same =>
    (domainParts_head same).elim notPublic notPrivate
  cases key with
  | store => exact absurd parts (outside (by decide) (by decide))
  | probe => exact absurd parts (outside (by decide) (by decide))
  | lease => exact absurd parts (outside (by decide) (by decide))
  | tombstone d' id => exact absurd parts (outside (by decide) (by decide))
  | pack d' id =>
    obtain ⟨rfl, rfl⟩ := domainParts_append_inj parts
    exact .inl ⟨id, rfl, rfl⟩
  | index d' id =>
    obtain ⟨rfl, rfl⟩ := domainParts_append_inj parts
    exact .inr (.inl ⟨id, rfl, rfl⟩)
  | ref d' name =>
    obtain ⟨rfl, rfl⟩ := domainParts_append_inj parts
    exact .inr (.inr (.inl ⟨name, rfl, rfl⟩))
  | log d' name seq =>
    obtain ⟨rfl, rfl⟩ := domainParts_append_inj parts
    exact .inr (.inr (.inr ⟨name, seq, rfl, rfl⟩))

/-- Listing with a domain's prefix returns that domain's packs, indexes,
refs, and log entries, and no key of any other domain or of the collector. -/
theorem list_domain {key : Key} {d : Domain} (valid : key.valid = true)
    (named : domainValid d = true) : domainPrefix d <+: render key ↔ key.domain? = some d := by
  rw [domainPrefix, listed_iff valid (domainParts_ne_nil d) (domainParts_noSlash named)]
  constructor
  · rintro ⟨back, -, parts⟩
    rcases split_domain parts with ⟨_, rfl, -⟩ | ⟨_, rfl, -⟩ | ⟨_, rfl, -⟩ | ⟨_, _, rfl, -⟩ <;> rfl
  · intro owner
    cases key <;> simp only [Key.domain?, Option.some.injEq, reduceCtorEq] at owner <;> subst owner
    all_goals exact ⟨_, List.cons_ne_nil _ _, rfl⟩

/-- Listing with a domain's refs prefix returns exactly that domain's refs. -/
theorem list_refs {key : Key} {d : Domain} (valid : key.valid = true)
    (named : domainValid d = true) : refsPrefix d <+: render key ↔ ∃ name, key = .ref d name := by
  have clean : NoSlash (domainParts d ++ [refsPart]) :=
    (domainParts_noSlash named).append (.cons (by decide) .nil)
  rw [refsPrefix, listed_iff valid (by simp) clean]
  constructor
  · rintro ⟨back, -, parts⟩
    rw [List.append_assoc] at parts
    rcases split_domain parts with ⟨_, -, tail⟩ | ⟨_, -, tail⟩ | ⟨name, rfl, -⟩ | ⟨_, _, -, tail⟩
    · exact absurd (List.cons.inj tail).1 (by decide)
    · exact absurd (List.cons.inj tail).1 (by decide)
    · exact ⟨name, rfl⟩
    · exact absurd (List.cons.inj tail).1 (by decide)
  · rintro ⟨name, rfl⟩
    exact ⟨nameParts name, List.cons_ne_nil _ _, by simp [Key.parts]⟩

/-- Listing with a domain's packs prefix returns exactly that domain's packs
and indexes. -/
theorem list_packs {key : Key} {d : Domain} (valid : key.valid = true)
    (named : domainValid d = true) :
    packsPrefix d <+: render key ↔ ∃ id, key = .pack d id ∨ key = .index d id := by
  have clean : NoSlash (domainParts d ++ [packsPart]) :=
    (domainParts_noSlash named).append (.cons (by decide) .nil)
  rw [packsPrefix, listed_iff valid (by simp) clean]
  constructor
  · rintro ⟨back, -, parts⟩
    rw [List.append_assoc] at parts
    rcases split_domain parts with ⟨id, rfl, -⟩ | ⟨id, rfl, -⟩ | ⟨_, -, tail⟩ | ⟨_, _, -, tail⟩
    · exact ⟨id, .inl rfl⟩
    · exact ⟨id, .inr rfl⟩
    · exact absurd (List.cons.inj tail).1 (by decide)
    · exact absurd (List.cons.inj tail).1 (by decide)
  · rintro ⟨id, rfl | rfl⟩
    · exact ⟨[fan id, hexId id ++ packSuffix], List.cons_ne_nil _ _, by simp [Key.parts]⟩
    · exact ⟨[fan id, hexId id ++ indexSuffix], List.cons_ne_nil _ _, by simp [Key.parts]⟩

/-- Listing with `gc/trash/` returns exactly the tombstones. -/
theorem list_trash {key : Key} (valid : key.valid = true) :
    trashPrefix <+: render key ↔ ∃ d id, key = .tombstone d id := by
  have clean : NoSlash [gcPart, trashPart] := .cons (by decide) (.cons (by decide) .nil)
  rw [trashPrefix, listed_iff valid (List.cons_ne_nil _ _) clean]
  constructor
  · rintro ⟨back, -, parts⟩
    have notPublic : gcPart ≠ publicPart := by decide
    have notPrivate : gcPart ≠ privatePart := by decide
    have inDomain : ∀ (d : Domain) (rest : List Bytes),
        domainParts d ++ rest ≠ [gcPart, trashPart] ++ back := by
      intro d rest same
      exact (domainParts_head same.symm).elim notPublic notPrivate
    cases key with
    | store => exact absurd (List.cons.inj parts).1 (by decide)
    | probe => exact absurd (List.cons.inj parts).1 (by decide)
    | lease => exact absurd (List.cons.inj (List.cons.inj parts).2).1 (by decide)
    | tombstone d id => exact ⟨d, id, rfl⟩
    | pack d id => exact absurd parts (inDomain d _)
    | index d id => exact absurd parts (inDomain d _)
    | ref d name => exact absurd parts (inDomain d _)
    | log d name seq => exact absurd parts (inDomain d _)
  · rintro ⟨d, id, rfl⟩
    exact ⟨domainParts d ++ [hexId id], by simp, rfl⟩

/-- The log keys of one ref sort as text in the order of their sequence
numbers. -/
theorem log_order (d : Domain) (name : Refs.Name) {a b : Nat} (ha : a < seqLimit)
    (hb : b < seqLimit) : render (.log d name a) < render (.log d name b) ↔ a < b := by
  have shape : ∀ seq, render (.log d name seq) =
      (Refs.join (domainParts d ++ logsPart :: nameParts name) ++ [0x2F]) ++ seqText seq := by
    intro seq
    have joined := join_append (front := domainParts d ++ logsPart :: nameParts name)
      (back := [seqText seq]) (by simp) (List.cons_ne_nil _ _)
    simp only [render, Key.parts]
    simpa [Refs.join, List.append_assoc] using joined
  refine order_iff (form := fun seq => render (.log d name seq)) (bound := seqLimit) ?_ ha hb
  intro a b ha hb lt
  simp only [shape]
  exact append_lt_append _ ((seq_order ha hb).mpr lt)

end Terrane.Format.Keys
