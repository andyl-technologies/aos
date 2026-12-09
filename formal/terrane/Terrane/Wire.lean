import Terrane.Refs
import Terrane.Domains
import Terrane.Ident
import Terrane.Authz
import Terrane.Cbor
import Terrane.Format.Keys

/-!
# The HTTP protocol: routes

The gateway speaks plain HTTP. This module fixes every URL it answers and
what each one requires of the caller's token. `Terrane.Wire.Body` fixes the
bytes of each request and response body, `Terrane.Wire.Errors` the status
codes, and `Terrane.Wire.Gateway` what the gateway does.

## Routes

```text
GET  /v1/store                            the store descriptor; no token
POST /v1/<domain>/has                     ids -> bitmap
GET  /v1/<domain>/packs/<id>              pack bytes; honors Range
PUT  /v1/<domain>/packs/<id>              upload a pack
GET  /v1/<domain>/packs/<id>.idx          the pack's index
GET  /v1/<domain>/refs/<name>             the ref record; ETag "<seq>"
PUT  /v1/<domain>/refs/<name>             compare-and-swap the ref record
GET  /v1/<domain>/refs?prefix=<name>      refs under a name prefix
GET  /v1/<domain>/logs/<name>?from=<seq>  ref log entries from a seq on
POST /v1/<domain>/presign                 ranges -> short-lived bucket URLs
```

`<domain>` is `public` or `private/<name>`, where the name is a valid UTF-8
protocol name (`validUtf8Name`): exactly the components a domain has in every
store key (`Format.Keys.domainParts`), read by the same function
(`Format.Keys.domain?`).
A URL path below `/v1/` and the key of the object it serves therefore begin
with the same text (`Route.components_domain`, `key_domain`). `<id>` is an
identifier's text, `blake3:<64 hex>`. `<name>` is a ref name, `heads/...`,
`tags/...`, or `jobs/...`: it is the tail of the path and takes one path
component per name component. The prefix of a listing is zero
or more whole components; it is not a prefix of the text.

## Percent-encoding

A path is split at every `/` first, and each component is percent-decoded
afterwards. A decoded component that contains `/` is refused, so `%2F` can
never smuggle a separator into a name: no decoded component ever holds a `/`
(`component_no_slash`), and the only names with several components are ref
names, which arrive as several path components. The writer leaves letters,
digits, `-`, `.`, `_`, `~`, and `:` as they are and writes every other byte
as `%` and two lowercase hexadecimal digits. The reader accepts either case
of digit and any byte written either way.

The possession signature covers the target as sent, so a client must send
exactly the target it signed.

## Conditional ref writes

A ref PUT carries exactly one of `If-None-Match: *` (create: the name has no
record) and `If-Match: "<seq>"` (swap: the current record has this `seq`).
A PUT with neither or both is refused before anything is read
(`Condition.parse`). The entity tag of a ref is its record's `seq` in
decimal, in double quotes.

## Bodies

Request and response bodies are in `Terrane.Wire.Body`.

## What an implementer must do

* Parse with `parse` and nothing looser: split, then decode, then validate
  each name with the validator of the module that owns it.
* Require a token on every route but `GET /v1/store`, and ask `Authz` for
  exactly `Route.required`.
* Refuse a ref PUT without exactly one condition.

Theorems:

* `each_map`, `each_mem`: reading a list element by element.
* `Method.parse_text`, `Collection.parse_text`: methods and collections are
  read back from their names.
* `pctDecodeFuel_pctEncode`, `pctDecode_pctEncode`, `component_pctEncode`:
  the percent-encoding is read back.
* `hexDigit_ne_slash`, `pctEncode_no_slash`, `component_no_slash`,
  `parsePath_no_slash`: no written and no decoded component holds a `/`.
* `parsePath_renderPath`: components are read back from their path.
* `digit_ofNat`, `readDigits_append`, `readDigits_decimal`,
  `parseDecimal_decimal`, `decimal_of_parseDecimal`, `parseEtag_etag`: a
  number and an entity tag have one text each.
* `parseDomain_domainText`, `parseDomain_valid`: a valid domain is read
  back from its text, and only valid domains are read.
* `Route.components_domain`, `key_domain`, `route_domain`: a route's path
  and a store key spell the domain with the same components, and both are
  read by `Format.Keys.domain?`.
* `idText_length`, `hexEncode_no_slash`, `idText_no_slash`,
  `refPath_no_slash`, `Route.components_clean`, `parsePrefix_query`: what
  `parse_render` needs of each component.
* `parse_render`: a well-formed route is read back from its method, path,
  and query.
* `render_injective`: no two well-formed routes render alike.
* `parsePrefix_valid`, `packRoute_wellFormed`, `resource_wellFormed`,
  `parse_wellFormed`: every name in a parsed route passed its validator.
* `required_none_iff`: `GET /v1/store` is the only route without a token.
* `required_domain`: what a route requires is about the route's domain.
* `Condition.parse_headers`, `Condition.parse_neither`,
  `Condition.parse_both`: exactly one condition.
-/

namespace Terrane.Wire

open Terrane.Domains (Domain)
open Terrane.Cbor (Value)
open Terrane.Ident (ascii)
open Terrane.Format

/-! ## Lists of optional readings -/

/-- Reads every element with `one`; `none` if any is refused. -/
def each {α β : Type} (one : α → Option β) : List α → Option (List β)
  | [] => some []
  | first :: rest =>
    match one first, each one rest with
    | some head, some tail => some (head :: tail)
    | _, _ => none

/-- Elements written with `write` are read back by a reader that inverts it
on them. -/
theorem each_map {α β : Type} {write : β → α} {one : α → Option β} (items : List β)
    (inverse : ∀ b, b ∈ items → one (write b) = some b) :
    each one (items.map write) = some items := by
  induction items with
  | nil => rfl
  | cons first rest ih =>
    simp [each, inverse first (by simp), ih fun b mem => inverse b (List.mem_cons_of_mem _ mem)]

/-- Every element read came from an element that `one` accepts. -/
theorem each_mem {α β : Type} {one : α → Option β} : ∀ {items : List α} {read : List β},
    each one items = some read → ∀ b, b ∈ read → ∃ a, a ∈ items ∧ one a = some b
  | [], _, h, b, mem => by
    cases h
    cases mem
  | first :: rest, read, h, b, mem => by
    unfold each at h
    cases head : one first with
    | none => simp [head] at h
    | some x =>
      cases tail : each one rest with
      | none => simp [head, tail] at h
      | some xs =>
        simp only [head, tail, Option.some.injEq] at h
        subst h
        rcases List.mem_cons.mp mem with rfl | later
        · exact ⟨first, by simp, head⟩
        · obtain ⟨a, inRest, ok⟩ := each_mem tail b later
          exact ⟨a, List.mem_cons_of_mem _ inRest, ok⟩

/-! ## Methods -/

/-- The methods the protocol uses. -/
inductive Method where
  /-- Read. -/
  | get
  /-- Store under the URL. -/
  | put
  /-- Ask a question with a body. -/
  | post
  deriving DecidableEq, Repr

/-- A method's name on the request line. -/
def Method.text : Method → Bytes
  | .get => ascii "GET"
  | .put => ascii "PUT"
  | .post => ascii "POST"

/-- The method a name denotes. Any other method is not part of the
protocol. -/
def Method.parse (text : Bytes) : Option Method :=
  if text = Method.get.text then some .get
  else if text = Method.put.text then some .put
  else if text = Method.post.text then some .post
  else none

/-- A method is read back from its name. -/
theorem Method.parse_text (method : Method) : Method.parse method.text = some method := by
  cases method <;> decide

/-! ## Percent-encoding -/

/-- Whether a byte is written as itself in a path component: an ASCII
letter or digit, or one of `-`, `.`, `_`, `~`, `:`. -/
def literal (b : UInt8) : Bool :=
  decide (65 ≤ b.toNat ∧ b.toNat ≤ 90) || decide (97 ≤ b.toNat ∧ b.toNat ≤ 122) ||
    decide (48 ≤ b.toNat ∧ b.toNat ≤ 57) || b == 45 || b == 46 || b == 95 || b == 126 || b == 58

/-- A component as it is written in a URL. -/
def pctEncode : Bytes → Bytes
  | [] => []
  | b :: rest =>
    if literal b then b :: pctEncode rest
    else 0x25 :: Ident.hexDigit (b.toNat / 16) :: Ident.hexDigit (b.toNat % 16) :: pctEncode rest

/-- The number of a hexadecimal digit of either case. -/
def hexAny (c : UInt8) : Option Nat :=
  match Ident.hexValue c with
  | some n => some n
  | none => if 65 ≤ c.toNat ∧ c.toNat ≤ 70 then some (c.toNat - 55) else none

/-- Percent-decodes text. Refuses a `%` that is not followed by two
hexadecimal digits. `fuel` bounds the recursion; the text's length is
enough. -/
def pctDecodeFuel : Nat → Bytes → Option Bytes
  | _, [] => some []
  | 0, _ :: _ => none
  | fuel + 1, b :: rest =>
    if b = 0x25 then
      match rest with
      | high :: low :: more =>
        match hexAny high, hexAny low, pctDecodeFuel fuel more with
        | some h, some l, some bytes => some (UInt8.ofNat (h * 16 + l) :: bytes)
        | _, _, _ => none
      | _ => none
    else (pctDecodeFuel fuel rest).map (b :: ·)

/-- Percent-decodes text. -/
def pctDecode (text : Bytes) : Option Bytes :=
  pctDecodeFuel text.length text

/-- Decodes one path component. A component whose decoding contains `/` is
refused. -/
def component (text : Bytes) : Option Bytes :=
  (pctDecode text).filter fun decoded => !decoded.contains 0x2F

/-- No hexadecimal digit is `/`. -/
theorem hexDigit_ne_slash : ∀ n, n < 16 → Ident.hexDigit n ≠ 0x2F := by
  decide

/-- A written component is read back, with any fuel that covers it. -/
theorem pctDecodeFuel_pctEncode : ∀ (bytes : Bytes) (fuel : Nat),
    (pctEncode bytes).length ≤ fuel → pctDecodeFuel fuel (pctEncode bytes) = some bytes
  | [], fuel, _ => by cases fuel <;> rfl
  | b :: rest, fuel, enough => by
    have small := b.toNat_lt
    by_cases plain : literal b = true
    · have notPercent : b ≠ 0x25 := by
        rintro rfl
        exact absurd plain (by decide)
      simp only [pctEncode, plain, ↓reduceIte, List.length_cons] at enough ⊢
      cases fuel with
      | zero => omega
      | succ fuel =>
        have ih := pctDecodeFuel_pctEncode rest fuel (by omega)
        simp [pctDecodeFuel, notPercent, ih]
    · simp only [pctEncode, plain, Bool.false_eq_true, ↓reduceIte, List.length_cons] at enough ⊢
      cases fuel with
      | zero => omega
      | succ fuel =>
        have ih := pctDecodeFuel_pctEncode rest fuel (by omega)
        have high : hexAny (Ident.hexDigit (b.toNat / 16)) = some (b.toNat / 16) := by
          simp [hexAny, Ident.hexValue_hexDigit (n := b.toNat / 16) (by omega)]
        have low : hexAny (Ident.hexDigit (b.toNat % 16)) = some (b.toNat % 16) := by
          simp [hexAny, Ident.hexValue_hexDigit (n := b.toNat % 16) (by omega)]
        have whole : b.toNat / 16 * 16 + b.toNat % 16 = b.toNat := by omega
        simp [pctDecodeFuel, high, low, ih, whole]

/-- A written component is read back. -/
theorem pctDecode_pctEncode (bytes : Bytes) : pctDecode (pctEncode bytes) = some bytes :=
  pctDecodeFuel_pctEncode bytes _ (Nat.le_refl _)

/-- A written component holds no `/`: the separator is always written as
`%2f`. -/
theorem pctEncode_no_slash : ∀ bytes : Bytes, 0x2F ∉ pctEncode bytes
  | [] => by simp [pctEncode]
  | b :: rest => by
    have small := b.toNat_lt
    have ih := pctEncode_no_slash rest
    unfold pctEncode
    split
    · next plain =>
      have notSlash : ¬ (0x2F : UInt8) = b := by
        rintro rfl
        exact absurd plain (by decide)
      simp [notSlash, ih]
    · have high := (hexDigit_ne_slash (b.toNat / 16) (by omega)).symm
      have low := (hexDigit_ne_slash (b.toNat % 16) (by omega)).symm
      simp [high, low, ih]

/-- No decoded component contains `/`, however it was written. -/
theorem component_no_slash {text decoded : Bytes} (read : component text = some decoded) :
    0x2F ∉ decoded := by
  simp only [component, Option.filter_eq_some_iff, Bool.not_eq_true', List.contains_eq_mem,
    decide_eq_false_iff_not] at read
  exact read.2

/-- A component without `/` is read back from its written form. -/
theorem component_pctEncode {bytes : Bytes} (clean : 0x2F ∉ bytes) :
    component (pctEncode bytes) = some bytes := by
  simp [component, pctDecode_pctEncode, clean]

/-! ## Paths -/

/-- A path from its decoded components: `/`, then the written components
joined by `/`. -/
def renderPath (components : List Bytes) : Bytes :=
  0x2F :: Refs.join (components.map pctEncode)

/-- The decoded components of a path. The path is split first and decoded
second. Refuses a path that does not start with `/`. -/
def parsePath : Bytes → Option (List Bytes)
  | [] => none
  | first :: rest => if first = 0x2F then each component (Refs.split rest) else none

/-- Components without `/` are read back from their path. -/
theorem parsePath_renderPath {components : List Bytes} (nonempty : components ≠ [])
    (clean : ∀ c, c ∈ components → 0x2F ∉ c) :
    parsePath (renderPath components) = some components := by
  have split : Refs.split (Refs.join (components.map pctEncode)) = components.map pctEncode := by
    refine Refs.split_join (by simpa using nonempty) fun c mem => ?_
    obtain ⟨d, -, rfl⟩ := List.mem_map.mp mem
    exact pctEncode_no_slash d
  simp only [parsePath, renderPath, ↓reduceIte, split]
  exact each_map components fun c mem => component_pctEncode (clean c mem)

/-- No component of a parsed path contains `/`. A name that has several
components, which only a ref name does, is therefore always several path
components. -/
theorem parsePath_no_slash {path : Bytes} {components : List Bytes}
    (parsed : parsePath path = some components) : ∀ c, c ∈ components → 0x2F ∉ c := by
  intro c mem
  unfold parsePath at parsed
  split at parsed
  · cases parsed
  · split at parsed
    · obtain ⟨text, -, read⟩ := each_mem parsed c mem
      exact component_no_slash read
    · cases parsed

/-! ## Numbers and entity tags -/

/-- A number in decimal, without leading zeros. -/
def decimal (n : Nat) : Bytes :=
  if n < 10 then [UInt8.ofNat (48 + n)] else decimal (n / 10) ++ [UInt8.ofNat (48 + n % 10)]
termination_by n
decreasing_by omega

/-- The number of a decimal digit. -/
def digit (c : UInt8) : Option Nat :=
  if 48 ≤ c.toNat ∧ c.toNat ≤ 57 then some (c.toNat - 48) else none

/-- Reads decimal digits onto a number already read. -/
def readDigits : Bytes → Nat → Option Nat
  | [], sofar => some sofar
  | c :: rest, sofar => (digit c).bind fun d => readDigits rest (sofar * 10 + d)

/-- The number a decimal text denotes. Refuses the empty text, any character
that is not a digit, and any text other than the one `decimal` writes, such
as one with leading zeros. -/
def parseDecimal (text : Bytes) : Option Nat :=
  (readDigits text 0).filter fun n => decimal n == text

/-- The digit of a number below ten is read back. -/
theorem digit_ofNat {d : Nat} (small : d < 10) : digit (UInt8.ofNat (48 + d)) = some d := by
  have value : (UInt8.ofNat (48 + d)).toNat = 48 + d := by
    rw [UInt8.toNat_ofNat']
    omega
  simp only [digit, value]
  split
  · congr 1
    omega
  · next outside => exact absurd ⟨by omega, by omega⟩ outside

/-- Reading digits one text after another. -/
theorem readDigits_append : ∀ (a b : Bytes) (sofar : Nat),
    readDigits (a ++ b) sofar = (readDigits a sofar).bind (readDigits b)
  | [], _, _ => rfl
  | c :: a, b, sofar => by
    cases read : digit c with
    | none => simp [readDigits, read]
    | some d => simp [readDigits, read, readDigits_append a b]

/-- The digits `decimal` writes denote the number. -/
theorem readDigits_decimal (n : Nat) : readDigits (decimal n) 0 = some n := by
  induction n using Nat.strongRecOn with
  | _ n ih =>
    unfold decimal
    split
    · next small =>
      simp only [readDigits, digit_ofNat small, Option.bind_some]
      simp
    · next large =>
      have last : digit (UInt8.ofNat (48 + n % 10)) = some (n % 10) := digit_ofNat (by omega)
      have whole : n / 10 * 10 + n % 10 = n := by omega
      rw [readDigits_append, ih (n / 10) (by omega)]
      simp only [Option.bind_some, readDigits, last, whole]

/-- A number is read back from its decimal text. -/
theorem parseDecimal_decimal (n : Nat) : parseDecimal (decimal n) = some n := by
  simp [parseDecimal, readDigits_decimal]

/-- Text that is read is exactly the decimal text of its number: a number
has one text. -/
theorem decimal_of_parseDecimal {text : Bytes} {n : Nat} (read : parseDecimal text = some n) :
    decimal n = text := by
  simp only [parseDecimal, Option.filter_eq_some_iff, beq_iff_eq] at read
  exact read.2

/-- The entity tag of a ref record: its `seq` in decimal, in double
quotes. -/
def etag (seq : Nat) : Bytes :=
  0x22 :: decimal seq ++ [0x22]

/-- The `seq` an entity tag denotes. Refuses anything `etag` does not write
(weak tags included), `seq = 0`, and any `seq ≥ Cbor.limit` (`2^64`). -/
def parseEtag (text : Bytes) : Option Nat :=
  (parseDecimal ((text.drop 1).take (text.length - 2))).filter fun seq =>
    decide (0 < seq ∧ seq < Cbor.limit) && (etag seq == text)

/-- Every entity tag accepted by `parseEtag` has `0 < seq < Cbor.limit`. -/
theorem parseEtag_bounds {text : Bytes} {seq : Nat} (h : parseEtag text = some seq) :
    0 < seq ∧ seq < Cbor.limit := by
  simp only [parseEtag, Option.filter_eq_some_iff, Bool.and_eq_true, decide_eq_true_eq] at h
  exact h.2.1

/-- A positive in-range entity tag is read back. -/
theorem parseEtag_etag {seq : Nat} (pos : 0 < seq) (small : seq < Cbor.limit) :
    parseEtag (etag seq) = some seq := by
  have inner : ((etag seq).drop 1).take ((etag seq).length - 2) = decimal seq := by
    simp [etag]
  simp only [parseEtag, inner, parseDecimal_decimal, Option.filter_some, pos, small, and_self,
    decide_true, beq_self_eq_true, Bool.and_true, ↓reduceIte]

/-- Prefix of an HTTP byte-range header: `bytes=`. -/
def rangePrefix : Bytes := ascii "bytes="

/-- Parses a single HTTP byte-range header `bytes=<first>-<last>` into
`(first, length)` where `length = last - first + 1`, requiring canonical
decimal bounds with `first ≤ last` and `last + 1 < Cbor.limit` (i.e.
`last < Cbor.limit - 1`, preventing empty ranges, `u64` length overflow on
`bytes=0-18446744073709551615`, and `first + len = Cbor.limit` violations). -/
def parseRange (header : Bytes) : Option (Nat × Nat) :=
  if header.take 6 = rangePrefix then
    match (header.drop 6).span (· != 0x2D) with
    | (firstBytes, _ :: lastBytes) =>
      match parseDecimal firstBytes, parseDecimal lastBytes with
      | some first, some last =>
        if first ≤ last ∧ last + 1 < Cbor.limit then some (first, last - first + 1)
        else none
      | _, _ => none
    | _ => none
  else none

/-- Every range accepted by `parseRange` is non-empty (`0 < len`) and satisfies
the strict `u64` endpoint bound `first + len < Cbor.limit`. -/
theorem parseRange_bounds {header : Bytes} {first len : Nat}
    (parsed : parseRange header = some (first, len)) :
    0 < len ∧ first + len < Cbor.limit := by
  unfold parseRange at parsed
  split at parsed
  · cases hSpan : (header.drop 6).span (· != 0x2D) with
    | mk firstBytes tail =>
      rw [hSpan] at parsed
      cases tail with
      | nil => simp at parsed
      | cons _ lastBytes =>
        simp only at parsed
        cases hF : parseDecimal firstBytes with
        | none => simp [hF] at parsed
        | some f =>
          cases hL : parseDecimal lastBytes with
          | none => simp [hF, hL] at parsed
          | some l =>
            rw [hF, hL] at parsed
            simp only at parsed
            split at parsed
            · next hOk =>
              simp only [Option.some.injEq, Prod.mk.injEq] at parsed
              obtain ⟨rfl, rfl⟩ := parsed
              omega
            · cases parsed
  · cases parsed

/-- `parseRange` rejects `bytes=0-18446744073709551615` (`last = u64::MAX =
Cbor.limit - 1`), whose length `2^64` would overflow `u64`. -/
theorem parseRange_rejects_u64_max :
    parseRange (ascii "bytes=0-18446744073709551615") = none := by
  have hTake : (ascii "bytes=0-18446744073709551615").take 6 = rangePrefix := by decide
  have hSpan : ((ascii "bytes=0-18446744073709551615").drop 6).span (· != 0x2D) =
      (ascii "0", 0x2D :: ascii "18446744073709551615") := by decide
  have hReadLast : readDigits (ascii "18446744073709551615") 0 = some (Cbor.limit - 1) := by decide
  have hLast : parseDecimal (ascii "18446744073709551615") = none ∨
      parseDecimal (ascii "18446744073709551615") = some (Cbor.limit - 1) := by
    unfold parseDecimal
    rw [hReadLast]
    simp only [Option.filter_some]
    split <;> simp
  simp only [parseRange, hTake, ↓reduceIte, hSpan]
  rcases hLast with hNone | hSome
  · cases parseDecimal (ascii "0") <;> simp [hNone]
  · cases parseDecimal (ascii "0") with
    | none => simp
    | some f =>
      have hOverflow : ¬ (f ≤ Cbor.limit - 1 ∧ Cbor.limit - 1 + 1 < Cbor.limit) := by
        have hPos : 0 < Cbor.limit := by simp [Cbor.limit]
        omega
      simp [hSome, hOverflow]

/-! ## Domains in URLs -/

/-- Whether a domain can be named in a URL or a key: a private domain's name
is a valid UTF-8 protocol name (`validUtf8Name`). This is
`Format.Keys.domainValid`. -/
abbrev validDomain (domain : Domain) : Bool :=
  Keys.domainValid domain

/-- The text of a domain: `public` or `private/<name>`. These are the
components the domain has in every store key, joined by `/`. -/
def domainText (domain : Domain) : Bytes :=
  Refs.join (Keys.domainParts domain)

/-- The domain a text denotes, read with the reader of store keys. Answers
only for a valid domain (`validUtf8Name` for private domains) and only when
nothing follows it. -/
def parseDomain (text : Bytes) : Option Domain :=
  match Keys.domain? (Refs.split text) with
  | some (domain, []) => if Keys.domainValid domain then some domain else none
  | _ => none

/-- A valid domain is read back from its text. -/
theorem parseDomain_domainText {domain : Domain} (valid : validDomain domain = true) :
    parseDomain (domainText domain) = some domain := by
  have split := Refs.split_join (Keys.domainParts_ne_nil domain) (Keys.domainParts_noSlash valid)
  have read := Keys.domain?_parts domain []
  rw [List.append_nil] at read
  have valid' : Keys.domainValid domain = true := valid
  simp [parseDomain, domainText, split, read, valid']

/-- Whatever is read as a domain is valid. -/
theorem parseDomain_valid {text : Bytes} {domain : Domain} (read : parseDomain text = some domain) :
    validDomain domain = true := by
  unfold parseDomain at read
  split at read
  · split at read
    · next ok =>
      cases read
      exact ok
    · cases read
  · cases read

/-! ## Routes -/

/-- What a domain's URLs are divided into. -/
inductive Collection where
  /-- `has`: existence questions. -/
  | has
  /-- `presign`: bucket URLs. -/
  | presign
  /-- `packs`: packs and their indexes. -/
  | packs
  /-- `refs`: ref records and listings. -/
  | refs
  /-- `logs`: ref logs. -/
  | logs
  deriving DecidableEq, Repr

/-- The path component of a collection. -/
def Collection.text : Collection → Bytes
  | .has => ascii "has"
  | .presign => ascii "presign"
  | .packs => ascii "packs"
  | .refs => ascii "refs"
  | .logs => ascii "logs"

/-- The collection a path component names. -/
def Collection.parse (text : Bytes) : Option Collection :=
  if text = Collection.has.text then some .has
  else if text = Collection.presign.text then some .presign
  else if text = Collection.packs.text then some .packs
  else if text = Collection.refs.text then some .refs
  else if text = Collection.logs.text then some .logs
  else none

/-- A collection is read back from its component. -/
theorem Collection.parse_text (collection : Collection) :
    Collection.parse collection.text = some collection := by
  cases collection <;> decide

/-- The first component of every path: `v1`. -/
def versionText : Bytes := ascii "v1"

/-- The component of the store descriptor: `store`. -/
def storeText : Bytes := ascii "store"

/-- What follows a pack's identifier in the URL of its index: `.idx`. -/
def indexSuffix : Bytes := ascii ".idx"

/-- What the query of a listing begins with: `prefix=`. -/
def prefixKey : Bytes := ascii "prefix="

/-- What the query of a log read begins with: `from=`. -/
def startKey : Bytes := ascii "from="

/-- The length of an identifier's text: `blake3:` and 64 digits. -/
def idTextLength : Nat := 71

/-- One thing a caller can ask of the gateway. -/
inductive Route where
  /-- `GET /v1/store`: the store's identifier and format. -/
  | store
  /-- `POST /v1/<domain>/has`: which of these objects are resolvable. -/
  | has (domain : Domain)
  /-- `GET /v1/<domain>/packs/<id>`: a pack's bytes. -/
  | packGet (domain : Domain) (pack : Digest)
  /-- `PUT /v1/<domain>/packs/<id>`: upload a pack. -/
  | packPut (domain : Domain) (pack : Digest)
  /-- `GET /v1/<domain>/packs/<id>.idx`: a pack's index. -/
  | index (domain : Domain) (pack : Digest)
  /-- `GET /v1/<domain>/refs/<name>`: a ref's record. -/
  | refGet (domain : Domain) (name : Refs.Name)
  /-- `PUT /v1/<domain>/refs/<name>`: compare-and-swap a ref's record. -/
  | refPut (domain : Domain) (name : Refs.Name)
  /-- `GET /v1/<domain>/refs?prefix=`: the refs whose names start with these
  components. -/
  | refList (domain : Domain) (pre : Path)
  /-- `GET /v1/<domain>/logs/<name>?from=`: a ref's log entries with `seq`
  at least `start`. -/
  | log (domain : Domain) (name : Refs.Name) (start : Nat)
  /-- `POST /v1/<domain>/presign`: short-lived URLs for reading packs
  straight from the bucket. -/
  | presign (domain : Domain)
  deriving DecidableEq, Repr

/-- A ref name as the components `Authz` and `Domains` use: the kind, then
the path below it. -/
def refPath (name : Refs.Name) : Path :=
  name.space.text :: name.path

/-- Whether every name in a route is valid: the domain, the ref name, each
component of a listing prefix, and the length of a pack identifier. -/
def Route.wellFormed : Route → Bool
  | .store => true
  | .has domain | .presign domain => validDomain domain
  | .packGet domain pack | .packPut domain pack | .index domain pack =>
    validDomain domain && pack.bytes.length == 32
  | .refGet domain name | .refPut domain name =>
    validDomain domain && name.valid
  | .log domain name start =>
    validDomain domain && name.valid && decide (start < Cbor.limit)
  | .refList domain pre => validDomain domain && pre.all validUtf8Name

/-- The method of a route. -/
def Route.method : Route → Method
  | .store | .packGet _ _ | .index _ _ | .refGet _ _ | .refList _ _ | .log _ _ _ => .get
  | .packPut _ _ | .refPut _ _ => .put
  | .has _ | .presign _ => .post

/-- The decoded path components of a route. -/
def Route.components : Route → List Bytes
  | .store => [versionText, storeText]
  | .has domain => versionText :: (Keys.domainParts domain ++ [Collection.has.text])
  | .presign domain => versionText :: (Keys.domainParts domain ++ [Collection.presign.text])
  | .packGet domain pack | .packPut domain pack =>
    versionText :: (Keys.domainParts domain ++ [Collection.packs.text, Ident.text pack])
  | .index domain pack =>
    versionText ::
      (Keys.domainParts domain ++ [Collection.packs.text, Ident.text pack ++ indexSuffix])
  | .refGet domain name | .refPut domain name =>
    versionText :: (Keys.domainParts domain ++ Collection.refs.text :: refPath name)
  | .refList domain _ => versionText :: (Keys.domainParts domain ++ [Collection.refs.text])
  | .log domain name _ =>
    versionText :: (Keys.domainParts domain ++ Collection.logs.text :: refPath name)

/-- The path of a route. -/
def Route.path (route : Route) : Bytes :=
  renderPath route.components

/-- The query of a route: what follows `?`, empty when there is none. -/
def Route.query : Route → Bytes
  | .refList _ pre => prefixKey ++ Refs.join (pre.map pctEncode)
  | .log _ _ start => startKey ++ decimal start
  | _ => []

/-- The prefix a listing's query names: zero or more valid components. -/
def parsePrefix (query : Bytes) : Option Path :=
  if query.take 7 = prefixKey then
    match each component (Refs.split (query.drop 7)) with
    | some components =>
      if components = [[]] then some []
      else if components.all validUtf8Name then some components
      else none
    | none => none
  else none

/-- The first `seq` a log read's query names (bounded strictly below `Cbor.limit`). -/
def parseStart (query : Bytes) : Option Nat :=
  if query.take 5 = startKey then
    (parseDecimal (query.drop 5)).filter fun n => decide (n < Cbor.limit)
  else none

/-- Every start `seq` accepted by `parseStart` is strictly below `Cbor.limit`. -/
theorem parseStart_lt_limit {query : Bytes} {start : Nat} (h : parseStart query = some start) :
    start < Cbor.limit := by
  unfold parseStart at h
  split at h
  · simp only [Option.filter_eq_some_iff, decide_eq_true_eq] at h
    exact h.2
  · cases h

/-- The route of the last component under `packs`: an identifier for the
pack, or an identifier followed by `.idx` for its index. -/
def packRoute (method : Method) (domain : Domain) (last : Bytes) : Option Route :=
  if last.drop idTextLength = indexSuffix then
    if method = .get then (Ident.parse (last.take idTextLength)).map (.index domain) else none
  else
    match method with
    | .get => (Ident.parse last).map (.packGet domain)
    | .put => (Ident.parse last).map (.packPut domain)
    | .post => none

/-- The route under one domain's collection. -/
def resource (method : Method) (query : Bytes) (domain : Domain) (tail : List Bytes) :
    Collection → Option Route
  | .has => if method = .post ∧ tail = [] ∧ query = [] then some (.has domain) else none
  | .presign => if method = .post ∧ tail = [] ∧ query = [] then some (.presign domain) else none
  | .packs =>
    match tail with
    | [last] => if query = [] then packRoute method domain last else none
    | _ => none
  | .refs =>
    if tail = [] then
      if method = .get then (parsePrefix query).map (.refList domain) else none
    else
      match Refs.Name.parse (Refs.join tail), method with
      | some name, .get => if query = [] then some (.refGet domain name) else none
      | some name, .put => if query = [] then some (.refPut domain name) else none
      | _, _ => none
  | .logs =>
    match Refs.Name.parse (Refs.join tail), method with
    | some name, .get => (parseStart query).map (.log domain name)
    | _, _ => none

/-- The route of a method, decoded path components, and query. After `v1`
comes `store`, or a domain as `Format.Keys.domain?` reads it and then a
collection. -/
def route (method : Method) (query : Bytes) : List Bytes → Option Route
  | [] => none
  | version :: rest =>
    if version ≠ versionText then none
    else if rest = [storeText] then
      if method = .get ∧ query = [] then some .store else none
    else
      match Keys.domain? rest with
      | some (domain, collection :: tail) =>
        if Keys.domainValid domain then
          (Collection.parse collection).bind (resource method query domain tail)
        else none
      | _ => none

/-- The route a request line names, or `none` when it names none. `path` is
the target up to `?` and `query` what follows it, both as sent. -/
def parse (method : Method) (path query : Bytes) : Option Route :=
  (parsePath path).bind (route method query)

/-! ## Routes are read back -/

/-- The text of a 32-byte identifier is 71 bytes. -/
theorem idText_length {id : Digest} (whole : id.bytes.length = 32) :
    (Ident.text id).length = idTextLength := by
  have lead : Ident.scheme.length = 7 := by decide
  simp [Ident.text, Ident.hexEncode_length, whole, lead, idTextLength]

/-- Hexadecimal text holds no `/`. -/
theorem hexEncode_no_slash : ∀ bytes : Bytes, 0x2F ∉ Ident.hexEncode bytes
  | [] => by simp [Ident.hexEncode]
  | b :: rest => by
    have small := b.toNat_lt
    have high := (hexDigit_ne_slash (b.toNat / 16) (by omega)).symm
    have low := (hexDigit_ne_slash (b.toNat % 16) (by omega)).symm
    simp [Ident.hexEncode, high, low, hexEncode_no_slash rest]

/-- An identifier's text holds no `/`. -/
theorem idText_no_slash (id : Digest) : 0x2F ∉ Ident.text id := by
  have lead : 0x2F ∉ Ident.scheme := by decide
  simp [Ident.text, lead, hexEncode_no_slash]

/-- The components of a valid ref name hold no `/`. -/
theorem refPath_no_slash {name : Refs.Name} (valid : name.valid = true) :
    ∀ c, c ∈ refPath name → 0x2F ∉ c := by
  intro c mem
  rcases List.mem_cons.mp mem with rfl | inPath
  · exact name.space.no_slash
  · simp only [Refs.Name.valid, Bool.and_eq_true, List.all_eq_true] at valid
    exact Refs.validUtf8Name_no_slash (valid.2 c inPath)

/-- No component of a well-formed route holds `/`. -/
theorem Route.components_clean {route : Route} (wf : route.wellFormed = true) :
    ∀ c, c ∈ route.components → 0x2F ∉ c := by
  have version : 0x2F ∉ versionText := by decide
  have store : 0x2F ∉ storeText := by decide
  have suffix : 0x2F ∉ indexSuffix := by decide
  have collection : ∀ k : Collection, 0x2F ∉ k.text := by
    intro k
    cases k <;> decide
  have under : ∀ {domain : Domain}, Keys.domainValid domain = true → ∀ {tail : List Bytes},
      Keys.NoSlash tail → Keys.NoSlash (versionText :: (Keys.domainParts domain ++ tail)) :=
    fun valid _ clean => .cons version ((Keys.domainParts_noSlash valid).append clean)
  cases route <;> simp only [Route.wellFormed, Bool.and_eq_true] at wf
  case store => exact Keys.NoSlash.cons version (.cons store .nil)
  case has => exact under wf (.cons (collection _) .nil)
  case presign => exact under wf (.cons (collection _) .nil)
  case refList => exact under wf.1 (.cons (collection _) .nil)
  case packGet => exact under wf.1 (.cons (collection _) (.cons (idText_no_slash _) .nil))
  case packPut => exact under wf.1 (.cons (collection _) (.cons (idText_no_slash _) .nil))
  case index =>
    exact under wf.1 (.cons (collection _) (.cons (by simp [idText_no_slash, suffix]) .nil))
  case refGet => exact under wf.1 (.cons (collection _) (refPath_no_slash wf.2))
  case refPut => exact under wf.1 (.cons (collection _) (refPath_no_slash wf.2))
  case log => exact under wf.1.1 (.cons (collection _) (refPath_no_slash wf.1.2))

/-- Below `v1`, a valid domain's components and a collection are read as
that domain's resource: the URL's domain is read by the reader of store
keys. -/
theorem route_domain (method : Method) (query : Bytes) {domain : Domain}
    (valid : Keys.domainValid domain = true) (collection : Collection) (tail : List Bytes) :
    route method query (versionText :: (Keys.domainParts domain ++ collection.text :: tail)) =
      resource method query domain tail collection := by
  have notStore : Keys.domainParts domain ++ collection.text :: tail ≠ [storeText] := by
    cases domain <;> simp [Keys.domainParts]
  simp [route, notStore, Keys.domain?_parts, valid, Collection.parse_text]

/-- A listing prefix is read back from its query. -/
theorem parsePrefix_query {pre : Path} (valid : pre.all validUtf8Name = true) :
    parsePrefix (prefixKey ++ Refs.join (pre.map pctEncode)) = some pre := by
  have length : prefixKey.length = 7 := by decide
  unfold parsePrefix
  rw [List.take_left' length, List.drop_left' length]
  cases pre with
  | nil =>
    have empty : each component (Refs.split []) = some [[]] := by decide
    simp [Refs.join, empty]
  | cons first rest =>
    have clean : ∀ c, c ∈ first :: rest → 0x2F ∉ c := fun c mem =>
      Refs.validUtf8Name_no_slash (List.all_eq_true.mp valid c mem)
    have split : Refs.split (Refs.join ((first :: rest).map pctEncode)) =
        (first :: rest).map pctEncode := by
      refine Refs.split_join (by simp) fun c mem => ?_
      obtain ⟨d, -, rfl⟩ := List.mem_map.mp mem
      exact pctEncode_no_slash d
    have read := each_map (write := pctEncode) (first :: rest) fun c mem =>
      component_pctEncode (clean c mem)
    have named : first ≠ [] := by
      rintro rfl
      simp [validUtf8Name, validName] at valid
    simp only [↓reduceIte, split, read, valid]
    simp [named]

/-- A well-formed route is read back from its method, path, and query. -/
theorem parse_render {route : Route} (wf : route.wellFormed = true) :
    parse route.method route.path route.query = some route := by
  have path : parsePath route.path = some route.components :=
    parsePath_renderPath (by cases route <;> simp [Route.components])
      (Route.components_clean wf)
  simp only [parse, path, Option.bind_some]
  cases route <;> simp only [Route.wellFormed, Bool.and_eq_true, beq_iff_eq] at wf
  case store => simp [Route.components, Wire.route, Route.method, Route.query]
  case has domain =>
    simp only [Route.components, route_domain _ _ wf]
    simp [Route.method, Route.query, resource]
  case presign domain =>
    simp only [Route.components, route_domain _ _ wf]
    simp [Route.method, Route.query, resource]
  case packGet domain pack =>
    have length := idText_length wf.2
    have noSuffix : (Ident.text pack).drop idTextLength ≠ indexSuffix := by
      rw [List.drop_of_length_le (Nat.le_of_eq length)]
      decide
    simp only [Route.components, route_domain _ _ wf.1]
    simp [Route.method, Route.query, resource, packRoute, noSuffix, Ident.parse_text wf.2]
  case packPut domain pack =>
    have length := idText_length wf.2
    have noSuffix : (Ident.text pack).drop idTextLength ≠ indexSuffix := by
      rw [List.drop_of_length_le (Nat.le_of_eq length)]
      decide
    simp only [Route.components, route_domain _ _ wf.1]
    simp [Route.method, Route.query, resource, packRoute, noSuffix, Ident.parse_text wf.2]
  case index domain pack =>
    have length := idText_length wf.2
    simp only [Route.components, route_domain _ _ wf.1]
    simp [Route.method, Route.query, resource, packRoute, List.drop_left' length,
      List.take_left' length, Ident.parse_text wf.2]
  case refGet domain name =>
    have named : Refs.Name.parse (Refs.join (refPath name)) = some name :=
      Refs.Name.parse_render wf.2
    have nonempty : refPath name ≠ [] := by simp [refPath]
    simp only [Route.components, route_domain _ _ wf.1]
    simp [Route.method, Route.query, resource, named, nonempty]
  case refPut domain name =>
    have named : Refs.Name.parse (Refs.join (refPath name)) = some name :=
      Refs.Name.parse_render wf.2
    have nonempty : refPath name ≠ [] := by simp [refPath]
    simp only [Route.components, route_domain _ _ wf.1]
    simp [Route.method, Route.query, resource, named, nonempty]
  case refList domain pre =>
    simp only [Route.components, route_domain _ _ wf.1]
    simp [Route.method, Route.query, resource, parsePrefix_query wf.2]
  case log domain name start =>
    simp only [decide_eq_true_eq] at wf
    have named : Refs.Name.parse (Refs.join (refPath name)) = some name :=
      Refs.Name.parse_render wf.1.2
    have length : startKey.length = 5 := by decide
    simp only [Route.components, route_domain _ _ wf.1.1]
    simp [Route.method, Route.query, resource, named, parseStart, List.take_left' length,
      List.drop_left' length, parseDecimal_decimal, wf.2]

/-- No two well-formed routes render alike: the method, path, and query
determine the route. -/
theorem render_injective {a b : Route} (wa : a.wellFormed = true) (wb : b.wellFormed = true)
    (method : a.method = b.method) (path : a.path = b.path) (query : a.query = b.query) :
    a = b := by
  have read := parse_render wa
  rw [method, path, query, parse_render wb] at read
  exact (Option.some.inj read).symm

/-- The prefix read from a listing's query is made of valid UTF-8 protocol
components. -/
theorem parsePrefix_valid {query : Bytes} {pre : Path} (read : parsePrefix query = some pre) :
    pre.all validUtf8Name = true := by
  unfold parsePrefix at read
  split at read
  · split at read
    · split at read
      · cases read
        rfl
      · split at read
        · cases read
          assumption
        · cases read
    · cases read
  · cases read

/-- A route read under `packs` names a 32-byte identifier. -/
theorem packRoute_wellFormed {method : Method} {domain : Domain} {last : Bytes} {route : Route}
    (valid : validDomain domain = true) (read : packRoute method domain last = some route) :
    route.wellFormed = true := by
  unfold packRoute at read
  split at read
  · split at read
    · obtain ⟨id, parsed, rfl⟩ := Option.map_eq_some_iff.mp read
      simp [Route.wellFormed, valid, (Ident.text_of_parse parsed).2]
    · cases read
  · split at read
    · obtain ⟨id, parsed, rfl⟩ := Option.map_eq_some_iff.mp read
      simp [Route.wellFormed, valid, (Ident.text_of_parse parsed).2]
    · obtain ⟨id, parsed, rfl⟩ := Option.map_eq_some_iff.mp read
      simp [Route.wellFormed, valid, (Ident.text_of_parse parsed).2]
    · cases read

/-- A route read under a valid domain is well-formed. -/
theorem resource_wellFormed {method : Method} {query : Bytes} {domain : Domain}
    {tail : List Bytes} {collection : Collection} {route : Route}
    (valid : validDomain domain = true)
    (read : resource method query domain tail collection = some route) :
    route.wellFormed = true := by
  cases collection <;> simp only [resource] at read
  case has =>
    split at read
    · cases read
      exact valid
    · cases read
  case presign =>
    split at read
    · cases read
      exact valid
    · cases read
  case packs =>
    split at read
    · split at read
      · exact packRoute_wellFormed valid read
      · cases read
    · cases read
  case refs =>
    split at read
    · split at read
      · obtain ⟨pre, parsed, rfl⟩ := Option.map_eq_some_iff.mp read
        simp [Route.wellFormed, valid, parsePrefix_valid parsed]
      · cases read
    · split at read
      · split at read
        · cases read
          simp [Route.wellFormed, valid, (Refs.Name.render_parse (by assumption)).1]
        · cases read
      · split at read
        · cases read
          simp [Route.wellFormed, valid, (Refs.Name.render_parse (by assumption)).1]
        · cases read
      · cases read
  case logs =>
    split at read
    · obtain ⟨start, parsed, rfl⟩ := Option.map_eq_some_iff.mp read
      simp [Route.wellFormed, valid, (Refs.Name.render_parse (by assumption)).1,
        parseStart_lt_limit parsed]
    · cases read

/-- Every name in a parsed route passed its validator: the domain, the ref
name, the listing prefix, and the pack identifier. A handler never sees a
name it would have to check again. -/
theorem parse_wellFormed {method : Method} {path query : Bytes} {route : Route}
    (parsed : parse method path query = some route) : route.wellFormed = true := by
  obtain ⟨components, -, read⟩ := Option.bind_eq_some_iff.mp parsed
  unfold Wire.route at read
  split at read
  · cases read
  · split at read
    · cases read
    · split at read
      · split at read
        · cases read
          rfl
        · cases read
      · split at read
        · split at read
          · next valid =>
            obtain ⟨collection, -, found⟩ := Option.bind_eq_some_iff.mp read
            exact resource_wellFormed valid found
          · cases read
        · cases read

/-! ## What each route requires -/

/-- The verb a write to a ref of each kind needs: `tag` for a tag, `commit`
for a branch or a job ref. -/
def writeVerb : Refs.Space → Authz.Verb
  | .tags => .tag
  | .heads | .jobs => .commit

/-- The domain a route is about; `none` for the store descriptor. -/
def Route.domain : Route → Option Domain
  | .store => none
  | .has domain | .presign domain | .packGet domain _ | .packPut domain _ | .index domain _
  | .refGet domain _ | .refPut domain _ | .refList domain _ | .log domain _ _ => some domain

/-- What a route asks `Authz` to allow, or `none` when it needs no token.
Object routes name no ref: reading needs `read` somewhere in the domain and
uploading needs `commit`. A listing needs `read` somewhere in the domain and
shows only the refs the token may read. -/
def Route.required : Route → Option Authz.Request
  | .store => none
  | .has domain | .presign domain | .packGet domain _ | .index domain _ | .refList domain _ =>
    some ⟨domain, none, .read⟩
  | .packPut domain _ => some ⟨domain, none, .commit⟩
  | .refGet domain name | .log domain name _ => some ⟨domain, some (refPath name), .read⟩
  | .refPut domain name => some ⟨domain, some (refPath name), writeVerb name.space⟩

/-- `GET /v1/store` is the only route answered without a token. -/
theorem required_none_iff (route : Route) : route.required = none ↔ route = .store := by
  cases route <;> simp [Route.required]

/-- What a route requires is about the route's own domain. -/
theorem required_domain {route : Route} {request : Authz.Request}
    (needed : route.required = some request) : route.domain = some request.domain := by
  cases route <;> simp only [Route.required, Option.some.injEq, reduceCtorEq] at needed <;>
    (subst needed; rfl)

/-- The path of a route about a domain begins, below `v1`, with that
domain's key components. -/
theorem Route.components_domain {route : Route} {domain : Domain}
    (about : route.domain = some domain) :
    ∃ rest, route.components = versionText :: (Keys.domainParts domain ++ rest) := by
  cases route <;> simp only [Route.domain, Option.some.injEq, reduceCtorEq] at about <;>
    subst about <;> exact ⟨_, rfl⟩

/-- Every key of a domain begins with the same components, so the domain
text of a URL and the domain prefix of the key it serves are one spelling,
and `Format.Keys.domain?` reads the same domain from both. -/
theorem key_domain {key : Keys.Key} {domain : Domain} (about : key.domain? = some domain) :
    ∃ rest, key.parts = Keys.domainParts domain ++ rest ∧
      Keys.domain? key.parts = some (domain, rest) := by
  cases key <;> simp only [Keys.Key.domain?, Option.some.injEq, reduceCtorEq] at about <;>
    subst about <;> exact ⟨_, rfl, Keys.domain?_parts _ _⟩

/-! ## Conditions on a ref write -/

/-- The condition a ref PUT carries. -/
inductive Condition where
  /-- `If-None-Match: *`: the name has no record yet. -/
  | create
  /-- `If-Match: "<seq>"`: the current record has this `seq`. -/
  | swap (seq : Nat)
  deriving DecidableEq, Repr

/-- The value of `If-None-Match` on a create: `*`. -/
def anyTag : Bytes := [0x2A]

/-- The condition the two headers state. Exactly one of them must be
present. -/
def Condition.parse (ifMatch ifNoneMatch : Option Bytes) : Option Condition :=
  match ifMatch, ifNoneMatch with
  | none, some value => if value = anyTag then some .create else none
  | some value, none => (parseEtag value).map .swap
  | _, _ => none

/-- The `If-Match` header of a condition. -/
def Condition.ifMatch : Condition → Option Bytes
  | .create => none
  | .swap seq => some (etag seq)

/-- The `If-None-Match` header of a condition. -/
def Condition.ifNoneMatch : Condition → Option Bytes
  | .create => some anyTag
  | .swap _ => none

/-- Whether a ref-write condition has an in-range positive `seq` (when `.swap`). -/
def Condition.wellFormed : Condition → Prop
  | .create => True
  | .swap seq => 0 < seq ∧ seq < Cbor.limit

/-- A well-formed condition is read back from its headers. -/
theorem Condition.parse_headers {condition : Condition} (wf : condition.wellFormed) :
    Condition.parse condition.ifMatch condition.ifNoneMatch = some condition := by
  cases condition with
  | create => simp [Condition.parse, Condition.ifMatch, Condition.ifNoneMatch]
  | swap seq =>
    simp [Condition.parse, Condition.ifMatch, Condition.ifNoneMatch, parseEtag_etag wf.1 wf.2]

/-- A ref PUT with neither header states no condition. -/
theorem Condition.parse_neither : Condition.parse none none = none := rfl

/-- A ref PUT with both headers states no condition. -/
theorem Condition.parse_both (ifMatch ifNoneMatch : Bytes) :
    Condition.parse (some ifMatch) (some ifNoneMatch) = none := rfl

end Terrane.Wire
